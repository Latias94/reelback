use super::*;
use reelback_core::{
    PollBudget, RejectedMessage, SendError, Timestamp, TransportDriver, TransportEvent,
};
use reelback_driver_tokio::AuthExecutor;
use reelback_driver_tokio::HandshakeStepError;
use tokio::sync::Semaphore;
use tokio::time::Instant as Deadline;

type DriverCore = AsyncDriverCore<SessionHandle>;

fn config() -> WebTransportConfig {
    WebTransportConfig {
        max_reliable_message: 32,
        max_inbound_bytes: 32,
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
        bulk_rr_low: AtomicUsize::new(0),
        close_tx: mpsc::channel(1).0,
        capabilities: config.capabilities(),
        preferred_bulk_chunk: limits.preferred_bulk_chunk,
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

fn inbound(session: SessionId, size: usize) -> InternalEvent {
    InternalEvent::Inbound(InboundMessage {
        session,
        lane: Lane::ReliableOrdered,
        payload: vec![0; size].into(),
        received_at: Timestamp::ZERO,
    })
}

fn terminal(session: SessionId) -> InternalEvent {
    InternalEvent::Disconnected {
        session,
        reason: DisconnectReason::RemoteClose(0),
    }
}

fn budget(max_bytes: usize) -> PollBudget {
    PollBudget {
        max_bytes,
        max_events: 8,
    }
}

#[tokio::test]
async fn churn_reclaims_sessions_and_discards_stale_generations() -> Result<(), &'static str> {
    let (mut core, tx) = harness()?;
    for generation in 1..=512 {
        let id = SessionId::new(7, generation);
        let stale = SessionId::new(7, generation - 1);
        for event in [
            ready(&tx, id).0,
            inbound(stale, 1),
            terminal(stale),
            terminal(id),
            inbound(id, 1),
            terminal(id),
        ] {
            assert!(tx.send(event).await.is_ok());
        }
        let mut events = Vec::new();
        let _ = core.poll(Timestamp::ZERO, &mut events, budget(0));
        assert!(matches!(
            events.as_slice(),
            [
                TransportEvent::Connected {
                    peer_id: Some(PeerId(71)),
                    ..
                },
                TransportEvent::Disconnected { .. }
            ]
        ));
        assert!(
            core.handle(id).is_none()
                && !core
                    .poll(Timestamp::ZERO, &mut events, budget(0))
                    .has_pending_work
        );
    }
    Ok(())
}

#[tokio::test]
async fn cancellation_drops_staged_ready_and_delivers_one_terminal() -> Result<(), &'static str> {
    let (core, tx) = harness()?;
    let session_id = SessionId::new(1, 1);
    let mut core = core.opening(session_id, tokio::spawn(std::future::pending()));
    assert!(tx.send(ready(&tx, session_id).0).await.is_ok());
    stage_events(&mut core);
    use reelback_core::{ClientTransport, ClientTransportEvent};
    let mut client = WebTransportClientDriver { core, session_id };
    client.disconnect(DisconnectReason::LocalClose(5));
    assert!(tx.send(ready(&tx, session_id).0).await.is_err());
    let mut events = Vec::new();
    let _ = client.poll_client(Timestamp::ZERO, &mut events, budget(0));
    client.disconnect(DisconnectReason::LocalClose(6));
    let _ = client.poll_client(Timestamp::ZERO, &mut events, budget(0));
    assert!(matches!(
        events.as_slice(),
        [ClientTransportEvent::Disconnected {
            reason: DisconnectReason::LocalClose(5),
        }]
    ));
    assert!(client.core.handle(session_id).is_none());
    Ok(())
}

#[tokio::test]
async fn poll_skips_blocked_sessions_preserving_fifo_and_cumulative_budget()
-> Result<(), &'static str> {
    let (mut core, tx) = harness()?;
    let a = SessionId::new(1, 1);
    let b = SessionId::new(2, 1);
    for event in [
        ready(&tx, a).0,
        ready(&tx, b).0,
        inbound(a, 16),
        inbound(a, 1),
        terminal(a),
        inbound(b, 3),
        inbound(b, 3),
    ] {
        assert!(tx.send(event).await.is_ok());
    }
    let mut events = Vec::new();
    let outcome = core.poll(Timestamp::ZERO, &mut events, budget(0));
    assert_eq!(events.len(), 2);
    assert_eq!(outcome.blocked_event_min_bytes, Some(3));
    for max_events in [1, 8] {
        events.clear();
        let outcome = core.poll(
            Timestamp::ZERO,
            &mut events,
            PollBudget {
                max_events,
                max_bytes: 5,
            },
        );
        assert!(matches!(events.as_slice(), [TransportEvent::Message(msg)] if msg.session == b));
        assert!(outcome.has_pending_work);
        assert_eq!(outcome.blocked_event_min_bytes, Some(16));
    }
    events.clear();
    let outcome = core.poll(Timestamp::ZERO, &mut events, budget(17));
    assert!(!outcome.has_pending_work);
    assert!(
        matches!(events.as_slice(), [TransportEvent::Message(big),TransportEvent::Message(small),TransportEvent::Disconnected { .. }] if big.payload.len() == 16 && small.payload.len() == 1)
    );
    Ok(())
}

#[tokio::test]
async fn inbound_credits_span_staging_and_leave_control_headroom() -> Result<(), &'static str> {
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    assert!(tx.send(ready(&tx, id).0).await.is_ok());
    assert!(tx.send(inbound(id, 32)).await.is_ok());
    stage_events(&mut core);
    let sibling = tx.for_session();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), sibling.send(inbound(id, 1)))
            .await
            .is_err()
    );
    assert!(
        sibling
            .send(ready(&sibling, SessionId::new(2, 1)).0)
            .await
            .is_ok()
    );
    let mut events = Vec::new();
    let _ = core.poll(Timestamp::ZERO, &mut events, budget(0));
    assert_eq!(events.len(), 2);
    let _ = core.poll(Timestamp::ZERO, &mut events, budget(32));
    assert!(tx.send(inbound(id, 32)).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn outbound_credits_survive_rejection_and_return_on_dequeue_and_close()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    let (event, [mut ordered, _fast, bulk]) = ready(&tx, id);
    assert!(tx.send(event).await.is_ok());
    stage_events(&mut core);
    core.try_send(
        id,
        OutboundMessage::reliable_ordered(vec![1; 30]),
        Timestamp::ZERO,
    )
    .map_err(|err| err.error)?;
    let rejected = core.try_send(
        id,
        OutboundMessage::reliable_bulk(vec![2; 3]),
        Timestamp::ZERO,
    );
    assert!(
        matches!(rejected, Err(RejectedMessage { error: SendError::WouldBlock, message }) if message.payload == vec![2;3])
    );
    let queued = || {
        core.telemetry(id, Timestamp::ZERO)
            .map(|t| t.lanes.iter().map(|l| l.queued_bytes).sum::<usize>())
    };
    assert_eq!(queued(), Some(30));
    assert!(
        ordered
            .recv()
            .await
            .and_then(QueuedMessage::dequeue)
            .is_some()
    );
    assert_eq!(queued(), Some(0));
    core.try_send(
        id,
        OutboundMessage::reliable_bulk(vec![3; 32]),
        Timestamp::ZERO,
    )
    .map_err(|err| err.error)?;
    core.disconnect(id, DisconnectReason::LocalClose(0));
    drop(bulk);
    assert!(core.telemetry(id, Timestamp::ZERO).is_some_and(|t| {
        t.lanes
            .iter()
            .all(|l| l.queued_bytes == 0 && l.queued_messages == 0)
    }));
    Ok(())
}

#[tokio::test]
async fn fast_deadlines_expire_at_enqueue_and_dequeue() -> Result<(), Box<dyn std::error::Error>> {
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    let (event, [_, mut fast, _]) = ready(&tx, id);
    assert!(tx.send(event).await.is_ok());
    let _ = core.poll(Timestamp(5), &mut Vec::new(), budget(0));
    core.try_send(
        id,
        OutboundMessage::fast_input(vec![], Some(Timestamp(5))),
        Timestamp(5),
    )
    .map_err(|err| err.error)?;
    assert!(fast.try_recv().is_ok_and(|msg| msg.dequeue().is_some()));
    core.try_send(
        id,
        OutboundMessage::fast_input(vec![0], Some(Timestamp(4))),
        Timestamp(5),
    )
    .map_err(|err| err.error)?;
    assert!(fast.is_empty());
    core.try_send(
        id,
        OutboundMessage::fast_input(vec![1], Some(Timestamp(6))),
        Timestamp(5),
    )
    .map_err(|err| err.error)?;
    core.flush(Timestamp(7));
    core.flush(Timestamp(1));
    assert!(fast.recv().await.is_some_and(|msg| msg.dequeue().is_none()));
    assert_eq!(
        core.telemetry(id, Timestamp(5))
            .map(|t| t.application_drops),
        Some(2)
    );
    assert!(core.capabilities(id).is_some());
    assert!(tx.send(terminal(id)).await.is_ok());
    core.flush(Timestamp(8));
    assert!(core.capabilities(id).is_some());
    let _ = core.poll(Timestamp(8), &mut Vec::new(), budget(0));
    assert!(core.capabilities(id).is_none());
    assert!(core.payload_limits(id).is_none());
    Ok(())
}

#[test]
fn rejects_invalid_capacities_frames_and_timers() {
    let base = config();
    assert!(base.validate().is_ok());
    for bad in [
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

struct BlockingHook(
    std::sync::mpsc::Receiver<()>,
    Option<tokio::sync::oneshot::Sender<()>>,
);
impl AuthHook for BlockingHook {
    fn authenticate(&mut self, _: &[u8]) -> Result<PeerId, u16> {
        if let Some(tx) = self.1.take() {
            let _ = tx.send(());
        }
        let _ = self.0.recv_timeout(Duration::from_secs(3));
        Ok(PeerId(23))
    }
}

#[tokio::test]
async fn slow_auth_and_queued_wait_share_deadline_without_stalling_runtime() -> std::io::Result<()>
{
    let (release, gate) = std::sync::mpsc::channel();
    let (started, entered) = tokio::sync::oneshot::channel();
    let auth = AuthExecutor::start(BlockingHook(gate, Some(started)), 1)?;
    let (_stop, mut shutdown) = watch::channel(false);
    let mut shutdown2 = shutdown.clone();
    let deadline = Deadline::now() + Duration::from_millis(100);
    let (mut core, tx) = harness().map_err(std::io::Error::other)?;
    let other = async {
        assert!(matches!(
            tokio::time::timeout_at(deadline, entered).await,
            Ok(Ok(()))
        ));
        let id = SessionId::new(1, 1);
        assert!(tx.send(ready(&tx, id).0).await.is_ok());
        assert!(tx.send(inbound(id, 3)).await.is_ok());
        let mut events = Vec::new();
        let _ = core.poll(Timestamp::ZERO, &mut events, budget(3));
        assert_eq!(events.len(), 2);
        assert!(Deadline::now() < deadline);
    };
    let (first, waiting, ()) = tokio::join!(
        run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown,
            auth.authenticate(vec![], deadline.into_std())
        ),
        run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown2,
            auth.authenticate(vec![], deadline.into_std())
        ),
        other
    );
    assert_eq!(first, Err(HandshakeStepError::Deadline));
    assert_eq!(waiting, Err(HandshakeStepError::Deadline));
    drop(release);
    let later = Deadline::now() + Duration::from_secs(1);
    assert_eq!(
        run_until_deadline_or_shutdown(
            later,
            &mut shutdown,
            auth.authenticate(vec![], later.into_std())
        )
        .await,
        Ok(Ok(PeerId(23)))
    );
    Ok(())
}

struct FaultyHook;
impl AuthHook for FaultyHook {
    fn authenticate(&mut self, _: &[u8]) -> Result<PeerId, u16> {
        std::panic::resume_unwind(Box::new("hook failure"))
    }
}

#[tokio::test]
async fn panic_faults_only_the_owning_auth_worker() -> std::io::Result<()> {
    let auth = AuthExecutor::start(FaultyHook, 1)?;
    let deadline = Deadline::now() + Duration::from_secs(1);
    for _ in 0..2 {
        assert_eq!(
            auth.authenticate(vec![], deadline.into_std()).await,
            Err(500)
        );
    }
    let fresh = AuthExecutor::start(reelback_core::SequentialAuthHook::default(), 1)?;
    assert_eq!(
        fresh.authenticate(vec![], deadline.into_std()).await,
        Ok(PeerId(1))
    );
    Ok(())
}

#[tokio::test]
async fn zero_mtu_disables_fast_until_a_newer_revision_recovers() -> Result<(), &'static str> {
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    assert!(tx.send(ready(&tx, id).0).await.is_ok());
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
            tx.send(InternalEvent::LimitsChanged {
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
        assert!(tx.send(event).await.is_ok());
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
        let rejection = DisconnectReason::AuthRejected(409);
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
            assert!(reject_tx.send(409).is_ok());
        });
        assert_eq!(reason, rejection);
    }
    Ok(())
}

#[tokio::test]
async fn reliable_writer_fails_closed_on_encoding_error_or_stalled_partial_frame()
-> Result<(), Box<dyn std::error::Error>> {
    for (limit, expected) in [
        (1, DisconnectReason::TransportFault(10)),
        (32, DisconnectReason::TimedOut),
    ] {
        let (mut core, tx) = harness()?;
        let id = SessionId::new(1, 1);
        let (event, [ordered, _, _]) = ready(&tx, id);
        assert!(tx.send(event).await.is_ok());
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
        let (writer, _stalled_peer) = tokio::io::duplex(1);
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
    assert!(tx.send(ready(&tx, id).0).await.is_ok());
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
            tx.send(InternalEvent::LimitsChanged {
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
    assert!(tx.send(event).await.is_ok());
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
async fn unpolled_ready_blocks_the_next_handshake_ok_until_admission()
-> Result<(), Box<dyn std::error::Error>> {
    let (tx, mut events) = EventSender::channel(
        WebTransportConfig {
            inbound_event_capacity: 1,
            max_sessions: 1,
            ..config()
        }
        .async_limits(),
    )?;
    let active = Arc::new(Semaphore::new(1));
    let a = SessionId::new(1, 1);
    let b = SessionId::new(2, 1);
    tx.reserve_control()
        .await
        .map_err(|_| "driver closed")?
        .send(ready(&tx, a).0)
        .map_err(|_| "invalid control event")?;
    let closing = tx.finish_session(
        active.clone().try_acquire_owned().ok(),
        a,
        DisconnectReason::RemoteClose(1),
    );
    tokio::pin!(closing);
    assert!(
        tokio::select! { biased; _ = &mut closing => false, _ = std::future::ready(()) => true }
    );
    let _b_slot = active.try_acquire_owned()?;
    let (shutdown, mut rx) = watch::channel(false);
    let wrote = std::cell::Cell::new(false);
    let deadline = Deadline::now() + Duration::from_secs(5);
    {
        let handshake = send_handshake_ok(&tx, deadline, &mut rx, async {
            wrote.set(true);
            Ok::<_, ()>(())
        });
        tokio::pin!(handshake);
        assert!(
            tokio::select! { biased; _ = &mut handshake => false, _ = std::future::ready(()) => true }
        );
        assert!(!wrote.get());
        shutdown.send(true)?;
        assert!(matches!(handshake.await, Err(HandshakeStepError::Shutdown)));
        assert!(!wrote.get());
    }
    drop(events.recv().await.ok_or("missing event")?);
    closing.await;
    drop(events.recv().await.ok_or("missing event")?);
    let (_shutdown, mut rx) = watch::channel(false);
    let permit = send_handshake_ok(&tx, deadline, &mut rx, async { Ok::<_, ()>(()) })
        .await
        .map_err(|_| "handshake failed")?;
    assert!(permit.send(ready(&tx, b).0).is_ok());
    assert!(
        matches!(events.try_recv(), Ok((InternalEvent::SessionReady { session, .. }, _)) if session == b)
    );
    Ok(())
}

#[tokio::test]
async fn stalled_terminal_delivery_releases_active_capacity() -> Result<(), &'static str> {
    let (tx, _rx) = EventSender::channel(
        WebTransportConfig {
            inbound_event_capacity: 1,
            max_sessions: 1,
            ..config()
        }
        .async_limits(),
    )?;
    let session = SessionId::new(1, 1);
    assert!(tx.send(ready(&tx, session).0).await.is_ok());
    let active = Arc::new(Semaphore::new(1));
    let permit = active.clone().try_acquire_owned().ok();
    assert_eq!(active.available_permits(), 0);
    let pending = tx.finish_session(permit, session, DisconnectReason::RemoteClose(1));
    tokio::pin!(pending);
    let blocked = tokio::select! {
        biased;
        _ = &mut pending => false,
        _ = tokio::task::yield_now() => true,
    };
    assert!(blocked);
    assert_eq!(active.available_permits(), 1);
    Ok(())
}

#[tokio::test]
async fn handshake_step_distinguishes_io_deadline_and_shutdown() -> Result<(), &'static str> {
    let (shutdown, mut rx) = watch::channel(false);
    let (tx, mut events) = EventSender::channel(config().async_limits())?;
    let id = SessionId::new(1, 1);
    let future = Deadline::now() + Duration::from_secs(10);
    for (deadline, reason) in [
        (future, DisconnectReason::TransportFault(9)),
        (Deadline::now(), DisconnectReason::TimedOut),
    ] {
        let result = handshake_io(deadline, &mut rx, std::future::ready(Err::<(), _>(()))).await;
        assert!(result.is_err());
        if let Err(error) = result {
            report_handshake_error(error, &tx, id, 9).await;
        }
        assert!(
            matches!(events.try_recv(), Ok((InternalEvent::Disconnected {session, reason: actual}, _)) if session == id && actual == reason)
        );
    }
    assert!(shutdown.send(true).is_ok());
    assert_eq!(
        handshake_io(future, &mut rx, std::future::ready(Ok::<(), ()>(()))).await,
        Err(HandshakeStepError::Shutdown)
    );
    Ok(())
}

#[tokio::test]
async fn bulk_pool_reserves_slot_zero_for_small_messages() -> Result<(), Box<dyn std::error::Error>>
{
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
        assert!(tx.send(event).await.is_ok());
        stage_events(&mut core);
        for slot in (1..count)
            .cycle()
            .take(2 * (count - 1))
            .flat_map(|i| [i, 0])
        {
            let size = if slot == 0 { 16 } else { 17 };
            core.try_send(
                id,
                OutboundMessage::reliable_bulk(vec![1; size]),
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
    tx.send(event).await?;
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
async fn client_trait_preserves_budget_and_implicit_session()
-> Result<(), Box<dyn std::error::Error>> {
    use reelback_core::{ClientTransport, ClientTransportEvent};
    let (core, tx) = harness()?;
    let session_id = SessionId::new(1, 1);
    let (event, [mut ordered, _fast, _bulk]) = ready(&tx, session_id);
    tx.send(event).await?;
    tx.send(inbound(session_id, 8)).await?;
    let mut client = WebTransportClientDriver { core, session_id };
    let mut events = Vec::new();
    let now = Timestamp(10);
    ClientTransport::flush(&mut client, now);
    assert!(ClientTransport::capabilities(&client).is_none());
    assert!(
        client
            .poll_client(now, &mut events, budget(4))
            .has_pending_work
    );
    assert!(matches!(
        events.as_slice(),
        [ClientTransportEvent::Connected { .. }]
    ));
    let _ = client.poll_client(now, &mut events, budget(8));
    assert!(matches!(
        events.last(),
        Some(ClientTransportEvent::Message {
            lane: Lane::ReliableOrdered,
            ..
        })
    ));
    ClientTransport::try_send(&mut client, OutboundMessage::reliable_ordered(vec![5]), now)
        .map_err(|e| e.error)?;
    assert!(ordered.try_recv()?.dequeue().is_some());
    ClientTransport::disconnect(&mut client, DisconnectReason::LocalClose(0));
    assert!(ClientTransport::payload_limits(&client).is_none());
    Ok(())
}
