use super::*;
use reelback_core::{
    PollBudget, RejectedMessage, SendError, Timestamp, TransportDriver, TransportEvent,
};
use tokio::sync::Semaphore;

type DriverCore = AsyncDriverCore<SessionHandle>;

fn config() -> WebTransportConfig {
    WebTransportConfig {
        max_reliable_message: 32,
        max_inbound_bytes: 64,
        max_outbound_bytes_per_session: 32,
        ..WebTransportConfig::default()
    }
}

fn stage_events(core: &mut DriverCore) {
    let _ = core.poll(
        Timestamp::ZERO,
        &mut Vec::new(),
        PollBudget {
            max_events: 0,
            max_bytes: 0,
        },
    );
}

fn harness() -> Result<(DriverCore, EventSender), &'static str> {
    DriverCore::channel(config().async_limits())
}

fn ready(
    tx: &EventSender,
    session: SessionId,
) -> (InternalEvent, [mpsc::Receiver<QueuedMessage>; 3]) {
    let config = config();
    let limits = PayloadLimits {
        max_reliable_message: 32,
        max_unreliable_payload: 32,
        preferred_bulk_chunk: 16,
        revision: 1,
    };
    let (lane0_tx, fast) = mpsc::channel(8);
    let (lane1_tx, bulk) = mpsc::channel(8);
    let (lane2_tx, ordered) = mpsc::channel(8);
    let handle = SessionHandle {
        peer_id: Some(PeerId(71)),
        lane0_tx,
        lane2_tx,
        gameplay_tx: mpsc::channel(8).0,
        snapshots: Arc::default(),
        bulk_slot_txs: vec![lane1_tx],
        bulk_cursor: AtomicUsize::new(0),
        close_tx: mpsc::channel(1).0,
        capabilities: config.capabilities(),
        connection: Weak::new(),
        stats: Arc::new(SharedSessionStats::new(
            config.max_outbound_bytes_per_session,
            tx.clock.clone(),
        )),
    };
    (
        InternalEvent::SessionReady {
            session,
            handle,
            limits,
        },
        [ordered, fast, bulk],
    )
}

fn budget(max_bytes: usize) -> PollBudget {
    PollBudget {
        max_bytes,
        max_events: 8,
    }
}

#[test]
fn rejects_invalid_capacities_frames_and_timers() {
    let base = config();
    assert!(base.validate().is_ok());
    for bad in [
        WebTransportConfig {
            keepalive_interval_ms: base.max_idle_timeout_ms,
            ..base
        },
        WebTransportConfig {
            max_reliable_message: u32::MAX as usize,
            max_inbound_bytes: u32::MAX as usize,
            max_outbound_bytes_per_session: u32::MAX as usize,
            ..base
        },
        WebTransportConfig {
            max_sessions: Semaphore::MAX_PERMITS + 1,
            ..base
        },
        WebTransportConfig {
            per_lane_queue_capacity: usize::MAX,
            ..base
        },
        WebTransportConfig {
            inbound_event_capacity: usize::MAX,
            ..base
        },
        WebTransportConfig {
            max_inbound_bytes: 31,
            ..base
        },
        WebTransportConfig {
            max_outbound_bytes_per_session: 31,
            ..base
        },
        WebTransportConfig {
            reliable_write_timeout: Duration::MAX,
            ..base
        },
        WebTransportConfig {
            reliable_write_timeout: Duration::ZERO,
            ..base
        },
    ] {
        assert!(matches!(
            bad.validate(),
            Err(WebTransportError::InvalidConfig(_))
        ));
    }
}

#[tokio::test]
async fn zero_mtu_disables_fast_until_a_newer_revision_recovers() -> Result<(), &'static str> {
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    assert!(tx.send_control(ready(&tx, id).0).await.is_ok());
    for (revision, size, expected) in [
        (3, 0, UnreliableCapability::Unsupported),
        (2, 32, UnreliableCapability::Unsupported),
        (4, 32, UnreliableCapability::Datagram),
    ] {
        let limits = PayloadLimits {
            max_unreliable_payload: size,
            max_reliable_message: 32,
            preferred_bulk_chunk: 16,
            revision,
        };
        assert!(
            tx.send_control(InternalEvent::LimitsChanged {
                session: id,
                limits
            })
            .await
            .is_ok()
        );
        let _ = core.poll(Timestamp::ZERO, &mut Vec::new(), budget(0));
        assert_eq!(core.capabilities(id).map(|c| c.unreliable), Some(expected));
        if expected == UnreliableCapability::Unsupported {
            assert!(matches!(
                core.try_send(
                    id,
                    OutboundMessage::fast_input(vec![0], None),
                    Timestamp::ZERO
                ),
                Err(RejectedMessage {
                    error: SendError::UnsupportedLane,
                    ..
                })
            ));
        }
    }
    Ok(())
}

#[tokio::test]
async fn disconnect_then_drop_preserves_rejection_for_the_ordered_writer()
-> Result<(), &'static str> {
    for already_queued in [true, false] {
        let (mut core, tx) = harness()?;
        let mut shutdown = core.shutdown_receiver();
        let id = SessionId::new(1, 1);
        let (mut event, [ordered, _, _]) = ready(&tx, id);
        let (close_tx, mut close_rx) = mpsc::channel(4);
        let InternalEvent::SessionReady { ref mut handle, .. } = event else {
            return Err("missing session");
        };
        handle.close_tx = close_tx;
        let stats = handle.stats.clone();
        assert!(tx.send_control(event).await.is_ok());
        stage_events(&mut core);
        let close = local_close(&mut close_rx, &mut shutdown);
        tokio::pin!(close);
        if !already_queued {
            assert!(tokio::select! {
                biased;
                _ = &mut close => false,
                _ = std::future::ready(()) => true,
            });
        }
        let rejection =
            DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::DuplicatePeer);
        core.disconnect(id, rejection);
        drop(core);
        let (reject_tx, reject_rx) = tokio::sync::oneshot::channel();
        let writer = supervisor::write_data_frames(
            tokio::io::sink(),
            ordered,
            stats,
            32,
            Duration::from_secs(1),
            Some(reject_rx),
        );
        // Poll the writer first, after its data queue closes but before the supervisor forwards the code.
        let (reason, ()) = tokio::join!(biased; writer, async {
            assert_eq!(close.await, rejection);
            assert!(reject_tx.send(reelback_driver_tokio::handshake::AdmissionRejection::Auth(409)).is_ok());
        });
        assert_eq!(reason, rejection);
    }
    Ok(())
}

#[tokio::test]
async fn reliable_writer_fails_closed_on_encoding_error_or_stalled_partial_frame()
-> Result<(), Box<dyn std::error::Error>> {
    for (limit, capacity, expected) in [
        (
            1,
            1,
            DisconnectReason::TransportFault(reelback_core::TransportFaultKind::PayloadTooLarge),
        ),
        (32, 1, DisconnectReason::TimedOut),
        (32, 8, DisconnectReason::TimedOut),
    ] {
        let (mut core, tx) = harness()?;
        let id = SessionId::new(1, 1);
        let (event, [ordered, _, _]) = ready(&tx, id);
        assert!(tx.send_control(event).await.is_ok());
        stage_events(&mut core);
        let Some(handle) = core.handle(id) else {
            return Err("missing handle".into());
        };
        let stats = handle.stats.clone();
        core.try_send(
            id,
            OutboundMessage::reliable_ordered(vec![1; 16]),
            Timestamp::ZERO,
        )
        .map_err(|err| err.error)?;
        core.try_send(
            id,
            OutboundMessage::reliable_ordered(vec![2; 16]),
            Timestamp::ZERO,
        )
        .map_err(|err| err.error)?;
        let (writer, _stalled_peer) = tokio::io::duplex(capacity);
        let reason = supervisor::write_data_frames(
            writer,
            ordered,
            stats.clone(),
            limit,
            Duration::from_millis(10),
            None,
        )
        .await;
        assert_eq!(reason, expected);
        assert_eq!(stats.snapshot_telemetry(Timestamp::ZERO).tx_bytes, 0);
        assert_eq!(stats.queued_bytes(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn limits_changed_coalesces_in_place_without_exhausting_control_permits()
-> Result<(), &'static str> {
    let (tx, rx) = EventSender::channel(
        WebTransportConfig {
            inbound_event_capacity: 4,
            max_sessions: 4,
            ..config()
        }
        .async_limits(),
    )?;
    let mut core = DriverCore::new(rx, tx.clock.clone(), watch::channel(false).0);
    let id = SessionId::new(1, 1);
    assert!(tx.send_control(ready(&tx, id).0).await.is_ok());
    stage_events(&mut core);

    // Send far more MTU updates than `control` semaphore capacity (`inbound_event_capacity = 4`),
    // draining between updates while leaving `pending_events` unpolled by caller.
    for rev in 2..=40u32 {
        let limits = PayloadLimits {
            max_unreliable_payload: 500 + rev as usize,
            max_reliable_message: 32,
            preferred_bulk_chunk: 16,
            revision: rev,
        };
        assert!(
            tx.send_control(InternalEvent::LimitsChanged {
                session: id,
                limits,
            })
            .await
            .is_ok()
        );
        stage_events(&mut core);
        assert_eq!(tx.available_control(), 2);
    }
    let mut events = Vec::new();
    let _ = core.poll(Timestamp::ZERO, &mut events, budget(64));
    assert_eq!(tx.available_control(), 4);
    let limit_events: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            TransportEvent::PayloadLimitsChanged { limits, .. } => Some(*limits),
            _ => None,
        })
        .collect();
    assert_eq!(limit_events.len(), 1);
    assert!(
        matches!(limit_events.as_slice(),[limits] if limits.revision==40 && limits.max_unreliable_payload==540)
    );
    Ok(())
}

#[tokio::test]
async fn established_client_drop_leaves_supervisor_alive_to_take_explicit_code()
-> Result<(), &'static str> {
    let (core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    let (mut event, _channels) = ready(&tx, id);
    let (close_tx, mut close_rx) = mpsc::channel(4);
    let InternalEvent::SessionReady { ref mut handle, .. } = event else {
        return Err("missing session");
    };
    handle.close_tx = close_tx;
    let mut shutdown = core.shutdown_receiver();
    let (sent, observed) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _ = sent.send(local_close(&mut close_rx, &mut shutdown).await);
    });
    let mut core = core.opening(id, task);
    assert!(tx.send_control(event).await.is_ok());
    let _ = core.poll(Timestamp::ZERO, &mut Vec::new(), budget(0));
    use reelback_core::ClientTransport;
    let mut client = WebTransportClientDriver {
        core,
        session_id: id,
    };
    let reason = DisconnectReason::LocalClose(42);
    client.disconnect(reason);
    assert!(client.capabilities().is_none());
    assert!(client.payload_limits().is_none());
    drop(client);
    assert_eq!(observed.await, Ok(reason));
    Ok(())
}

#[tokio::test]
async fn bulk_pool_routes_even_small_chunks_away_from_unordered()
-> Result<(), Box<dyn std::error::Error>> {
    for count in 2..=4 {
        let (mut core, tx) = harness()?;
        let id = SessionId::new(1, 1);
        let (mut event, _lanes) = ready(&tx, id);
        let InternalEvent::SessionReady { ref mut handle, .. } = event else {
            return Err("missing handle".into());
        };
        let (senders, mut receivers): (Vec<_>, Vec<_>) =
            (0..count).map(|_| mpsc::channel(1)).unzip();
        handle.bulk_slot_txs = senders;
        assert!(tx.send_control(event).await.is_ok());
        stage_events(&mut core);
        for slot in (1..count)
            .cycle()
            .take(2 * (count - 1))
            .flat_map(|i| [i, 0])
        {
            let size = if slot == 0 { 17 } else { 16 };
            core.try_send(
                id,
                if slot == 0 {
                    OutboundMessage::reliable_unordered(vec![1; size])
                } else {
                    OutboundMessage::reliable_bulk(vec![1; size])
                },
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
            let rx = receivers.get_mut(slot).ok_or("missing bulk writer")?;
            assert!(
                rx.try_recv()?
                    .dequeue()
                    .is_some_and(|m| m.payload.len() == size)
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn dedicated_queues_and_latest_wins_share_only_the_session_byte_limit()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    let (mut event, [mut ordered, _fast, _bulk]) = ready(&tx, id);
    let InternalEvent::SessionReady { ref mut handle, .. } = event else {
        return Err("missing session".into());
    };
    let (game_tx, mut game) = mpsc::channel(1);
    handle.gameplay_tx = game_tx;
    let snapshots = handle.snapshots.clone();
    tx.send_control(event).await?;
    let _ = core.poll(Timestamp::ZERO, &mut Vec::new(), budget(0));
    for _ in 0..8 {
        core.try_send(
            id,
            OutboundMessage::reliable_ordered(vec![1]),
            Timestamp::ZERO,
        )
        .map_err(|e| e.error)?;
    }
    core.try_send(
        id,
        OutboundMessage::reliable_gameplay(vec![2]),
        Timestamp::ZERO,
    )
    .map_err(|e| e.error)?;
    for i in 0..10 {
        core.try_send(
            id,
            OutboundMessage::fast_snapshot(vec![i; 23], None),
            Timestamp::ZERO,
        )
        .map_err(|e| e.error)?;
    }
    let tel = core
        .telemetry(id, Timestamp::ZERO)
        .ok_or("missing telemetry")?;
    assert_eq!(tel.application_drops, 9);
    for (lane, messages, bytes) in [
        (Lane::ReliableOrdered, 8, 8),
        (Lane::ReliableOrderedGameplay, 1, 1),
        (Lane::UnreliableLatest, 1, 23),
    ] {
        let counters = tel.lanes.get(lane.index()).ok_or("missing lane")?;
        assert_eq!(
            (
                counters.queued_messages,
                counters.queued_bytes,
                counters.software_retransmits
            ),
            (messages, bytes, 0)
        );
    }
    assert_eq!(
        game.try_recv()?.dequeue().ok_or("expired")?.lane,
        Lane::ReliableOrderedGameplay
    );
    assert_eq!(
        ordered.try_recv()?.dequeue().ok_or("expired")?.lane,
        Lane::ReliableOrdered
    );
    assert_eq!(
        snapshots
            .try_take()
            .and_then(QueuedMessage::dequeue)
            .ok_or("no snapshot")?
            .payload
            .as_ref(),
        &[9; 23]
    );
    Ok(())
}

#[tokio::test]
async fn semantic_lane_capacity_is_independent_of_pool_width()
-> Result<(), Box<dyn std::error::Error>> {
    for count in 2..=4 {
        for capacity in [1, 64] {
            let (mut core, tx) = harness()?;
            let id = SessionId::new(1, 1);
            let (mut event, _lanes) = ready(&tx, id);
            let InternalEvent::SessionReady { ref mut handle, .. } = event else {
                return Err("missing handle".into());
            };
            let (senders, mut receivers) = supervisor::pool_queues(count, capacity);
            handle.bulk_slot_txs = senders;
            handle.stats = Arc::new(
                SharedSessionStats::new(1024, tx.clock.clone()).with_lane_capacity(capacity),
            );
            tx.send_control(event).await?;
            stage_events(&mut core);
            for msg in [
                OutboundMessage::reliable_bulk(vec![1]),
                OutboundMessage::reliable_unordered(vec![2]),
            ] {
                for _ in 0..capacity {
                    core.try_send(id, msg.clone(), Timestamp::ZERO)
                        .map_err(|e| e.error)?;
                }
                assert!(
                    matches!(core.try_send(id,msg.clone(),Timestamp::ZERO),Err(e) if e.error==SendError::WouldBlock && e.message==msg)
                );
            }
            let mut queues = receivers.iter_mut();
            assert_eq!(queues.next().ok_or("missing unordered")?.len(), capacity);
            assert_eq!(queues.map(|rx| rx.len()).sum::<usize>(), capacity);
            drop(receivers.get_mut(1).ok_or("missing bulk")?.try_recv()?);
            core.try_send(id, OutboundMessage::reliable_bulk(vec![3]), Timestamp::ZERO)
                .map_err(|e| e.error)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn unmount_stops_unpublished_server_session_with_requested_reason()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    let (mut event, _lanes) = ready(&tx, id);
    let InternalEvent::SessionReady { ref mut handle, .. } = event else {
        return Err("missing session".into());
    };
    let (close, mut reasons) = mpsc::channel(1);
    handle.close_tx = close;
    tx.send_control(event).await?;
    stage_events(&mut core);
    assert_eq!(core.active_session_count(), 1);
    let mut mux = reelback_core::TransportMux::default();
    let key = mux.mount(WebTransportServerDriver {
        local_addr: ([127, 0, 0, 1], 0).into(),
        cert_sha256: [0; 32],
        core,
    });
    let reason = DisconnectReason::LocalClose(77);
    let mut events = Vec::new();
    let mut server = mux
        .unmount(key, reason, &mut events)
        .ok_or("missing driver")?;
    assert_eq!(reasons.try_recv()?, reason);
    let _ = server.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    assert!(events.is_empty());
    assert!(server.capabilities(id).is_none());
    Ok(())
}
