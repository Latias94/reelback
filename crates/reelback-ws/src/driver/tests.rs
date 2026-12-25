use super::*;
use tokio::time::Instant as Deadline;

fn config() -> WebSocketConfig {
    WebSocketConfig {
        max_reliable_message: 32,
        max_unreliable_payload: 32,
        max_inbound_bytes: 32,
        max_outbound_bytes_per_session: 32,
        ..WebSocketConfig::default()
    }
}

fn harness() -> (WsDriverCore, EventSender) {
    let (tx, rx) = EventSender::channel(config());
    (
        WsDriverCore::new(rx, tx.clock.clone(), watch::channel(false).0),
        tx,
    )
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
    let handle = WsSessionHandle {
        peer_id: Some(PeerId(71)),
        lane0_tx,
        lane2_tx,
        lane1_tx,
        backpressure_bytes: 128,
        close_tx: mpsc::channel(1).0,
        capabilities: config.capabilities(false),
        limits,
        stats: Arc::new(SharedWsStats::new(config, tx.clock.clone())),
        connected: true,
        terminal_pending: false,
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
        payload: vec![0; size],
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
async fn churn_reclaims_sessions_and_discards_stale_generations() {
    let (mut core, tx) = harness();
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
            core.sessions.is_empty() && core.opening.is_none() && core.pending_events.is_empty()
        );
    }
}

#[tokio::test]
async fn cancellation_drops_staged_ready_and_delivers_one_terminal() {
    let (mut core, tx) = harness();
    let session_id = SessionId::new(1, 1);
    core.opening = Some(session_id);
    assert!(tx.send(ready(&tx, session_id).0).await.is_ok());
    core.drain_channel_bounded(Timestamp::ZERO);
    let mut client = WebSocketClientDriver { core, session_id };
    client.disconnect(session_id, DisconnectReason::LocalClose(5));
    assert!(tx.send(ready(&tx, session_id).0).await.is_err());
    let mut events = Vec::new();
    let _ = client.poll(Timestamp::ZERO, &mut events, budget(0));
    client.disconnect(session_id, DisconnectReason::LocalClose(6));
    let _ = client.poll(Timestamp::ZERO, &mut events, budget(0));
    assert!(matches!(
        events.as_slice(),
        [TransportEvent::Disconnected {
            reason: DisconnectReason::LocalClose(5),
            ..
        }]
    ));
    assert!(client.core.sessions.is_empty() && client.core.opening.is_none());
}

#[tokio::test]
async fn poll_skips_blocked_sessions_preserving_fifo_and_cumulative_budget() {
    let (mut core, tx) = harness();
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
}

#[tokio::test]
async fn inbound_credits_span_staging_and_leave_control_headroom() {
    let (mut core, tx) = harness();
    let id = SessionId::new(1, 1);
    assert!(tx.send(ready(&tx, id).0).await.is_ok());
    assert!(tx.send(inbound(id, 32)).await.is_ok());
    core.drain_channel_bounded(Timestamp::ZERO);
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
}

#[tokio::test]
async fn outbound_credits_survive_rejection_and_return_on_dequeue_and_close()
-> Result<(), RejectedMessage> {
    let (mut core, tx) = harness();
    let id = SessionId::new(1, 1);
    let (event, [mut ordered, _fast, bulk]) = ready(&tx, id);
    assert!(tx.send(event).await.is_ok());
    core.drain_channel_bounded(Timestamp::ZERO);
    core.try_send(id, OutboundMessage::reliable_ordered(vec![1; 30]))?;
    let rejected = core.try_send(id, OutboundMessage::reliable_bulk(vec![2; 3]));
    assert!(
        matches!(rejected, Err(RejectedMessage { error: SendError::WouldBlock, message }) if message.payload == vec![2;3])
    );
    let queued = || {
        core.telemetry(id)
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
    core.try_send(id, OutboundMessage::reliable_bulk(vec![3; 32]))?;
    core.disconnect(id, DisconnectReason::LocalClose(0));
    drop(bulk);
    assert!(core.telemetry(id).is_some_and(|t| {
        t.lanes
            .iter()
            .all(|l| l.queued_bytes == 0 && l.queued_messages == 0)
    }));
    Ok(())
}

#[tokio::test]
async fn fast_deadlines_expire_at_enqueue_and_dequeue() -> Result<(), RejectedMessage> {
    let (mut core, tx) = harness();
    let id = SessionId::new(1, 1);
    let (event, [_, mut fast, _]) = ready(&tx, id);
    assert!(tx.send(event).await.is_ok());
    core.drain_channel_bounded(Timestamp(5));
    core.try_send(id, OutboundMessage::fast_input(vec![0], Some(Timestamp(5))))?;
    assert!(fast.is_empty());
    core.try_send(id, OutboundMessage::fast_input(vec![1], Some(Timestamp(6))))?;
    core.drain_channel_bounded(Timestamp(6));
    core.drain_channel_bounded(Timestamp(1));
    assert!(fast.recv().await.is_some_and(|msg| msg.dequeue().is_none()));
    assert_eq!(core.telemetry(id).map(|t| t.application_drops), Some(2));
    Ok(())
}

#[test]
fn rejects_invalid_capacities_frames_and_timers() {
    let base = config();
    assert!(base.validate().is_ok());
    for bad in [
        WebSocketConfig {
            max_reliable_message: u32::MAX as usize,
            max_inbound_bytes: u32::MAX as usize,
            max_outbound_bytes_per_session: u32::MAX as usize,
            ..base
        },
        WebSocketConfig {
            max_sessions: Semaphore::MAX_PERMITS + 1,
            ..base
        },
        WebSocketConfig {
            per_lane_queue_capacity: usize::MAX,
            ..base
        },
        WebSocketConfig {
            inbound_event_capacity: usize::MAX,
            ..base
        },
        WebSocketConfig {
            max_inbound_bytes: 31,
            ..base
        },
        WebSocketConfig {
            max_outbound_bytes_per_session: 31,
            ..base
        },
        WebSocketConfig {
            reliable_write_timeout: Duration::MAX,
            ..base
        },
        WebSocketConfig {
            reliable_write_timeout: Duration::ZERO,
            ..base
        },
    ] {
        assert!(matches!(
            bad.validate(),
            Err(WebSocketError::InvalidConfig(_))
        ));
    }
}
struct BlockingHook(std::sync::mpsc::Receiver<()>);
impl AuthHook for BlockingHook {
    fn authenticate(&mut self, _: &[u8]) -> Result<PeerId, u16> {
        let _ = self.0.recv_timeout(Duration::from_secs(3));
        Ok(PeerId(23))
    }
}

#[tokio::test]
async fn slow_auth_and_queued_wait_share_deadline_without_stalling_runtime() -> std::io::Result<()>
{
    let (release, gate) = std::sync::mpsc::channel();
    let auth = AuthExecutor::start(BlockingHook(gate), 1)?;
    let (_stop, mut shutdown) = watch::channel(false);
    let mut shutdown2 = shutdown.clone();
    let deadline = Deadline::now() + Duration::from_millis(100);
    let other = async {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let (mut core, tx) = harness();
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
    assert_eq!(first, Err(false));
    assert_eq!(waiting, Err(false));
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
async fn continuously_busy_lanes_each_win_once_in_three_frames() -> Result<(), RejectedMessage> {
    let (mut core, tx) = harness();
    let id = SessionId::new(1, 1);
    let (event, mut lanes) = ready(&tx, id);
    assert!(tx.send(event).await.is_ok());
    core.drain_channel_bounded(Timestamp::ZERO);
    for _ in 0..2 {
        core.try_send(id, OutboundMessage::reliable_ordered(vec![1]))?;
        core.try_send(id, OutboundMessage::fast_input(vec![2], None))?;
        core.try_send(id, OutboundMessage::reliable_bulk(vec![3]))?;
    }
    for _ in 0..64 {
        for expected in [
            Lane::ReliableOrdered,
            Lane::UnreliableFast,
            Lane::ReliableBulk,
        ] {
            let next = next_data(&mut lanes).await.and_then(QueuedMessage::dequeue);
            assert_eq!(next.as_ref().map(|m| m.lane), Some(expected));
            if let Some(msg) = next {
                core.try_send(id, msg)?;
            }
        }
    }
    Ok(())
}

#[test]
fn explicit_tls_connector_preserves_root_constraints() {
    assert!(matches!(
        tls_connector(),
        Ok(tokio_tungstenite::Connector::Rustls(_))
    ));
    assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());
    assert!(
        webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .any(|r| r.name_constraints.is_some())
    );
}

#[tokio::test]
async fn in_memory_handshake_and_stalled_reliable_write_close_session()
-> Result<(), Box<dyn std::error::Error>> {
    let config = WebSocketConfig {
        reliable_write_timeout: Duration::from_millis(100),
        ..config()
    };
    let (mut core, tx) = harness();
    let id = SessionId::new(3, 1);
    let (server, client) = tokio::io::duplex(32);
    let worker = AuthExecutor::start(reelback_core::SequentialAuthHook::default(), 1)?;
    let session = tokio::spawn(run_server_ws_session(
        server,
        id,
        config,
        worker,
        Arc::new(Semaphore::new(1)).try_acquire_owned()?,
        Arc::new(Semaphore::new(1)),
        core.shutdown_tx.subscribe(),
        tx,
        Handle::current(),
    ));
    let (mut socket, _) = tokio_tungstenite::client_async("ws://localhost/", client).await?;
    socket
        .send(Message::Binary(
            encode_handshake_request(32, 32, b"token")?.into(),
        ))
        .await?;
    let reply = socket.next().await.ok_or("missing handshake response")??;
    assert!(matches!(
        decode_handshake_response(&reply.into_data()),
        Ok(HandshakeResponse::Accepted { .. })
    ));
    let mut events = Vec::new();
    let _ = core.poll(Timestamp::ZERO, &mut events, budget(0));
    assert!(matches!(
        events.as_slice(),
        [TransportEvent::Connected {
            peer_id: Some(PeerId(1)),
            ..
        }]
    ));
    // The whole wire frame cannot fit into the unread duplex buffer.
    assert!(
        core.try_send(id, OutboundMessage::reliable_ordered(vec![1; 32]))
            .is_ok()
    );
    tokio::time::timeout(Duration::from_secs(2), session).await??;
    events.clear();
    let _ = core.poll(Timestamp::ZERO, &mut events, budget(0));
    assert!(matches!(
        events.as_slice(),
        [TransportEvent::Disconnected {
            reason: DisconnectReason::TimedOut,
            ..
        }]
    ));
    assert!(core.sessions.is_empty());
    Ok(())
}

#[tokio::test]
async fn panicking_hook_rejects_current_and_future_ws_handshakes()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut core, tx) = harness();
    let worker = AuthExecutor::start(FaultyHook, 1)?;
    let handshakes = Arc::new(Semaphore::new(1));
    for index in 1..=2 {
        let (server, client) = tokio::io::duplex(1024);
        let session = tokio::spawn(run_server_ws_session(
            server,
            SessionId::new(index, 1),
            config(),
            worker.clone(),
            handshakes.clone().try_acquire_owned()?,
            Arc::new(Semaphore::new(1)),
            core.shutdown_tx.subscribe(),
            tx.for_session(),
            Handle::current(),
        ));
        let (mut socket, _) = tokio_tungstenite::client_async("ws://localhost/", client).await?;
        socket
            .send(Message::Binary(
                encode_handshake_request(32, 32, b"token")?.into(),
            ))
            .await?;
        let reply = socket.next().await.ok_or("missing rejection")??;
        assert!(matches!(
            decode_handshake_response(&reply.into_data()),
            Ok(HandshakeResponse::Rejected {
                reason_code: 500,
                ..
            })
        ));
        tokio::time::timeout(Duration::from_secs(1), session).await??;
        assert_eq!(handshakes.available_permits(), 1);
    }
    core.drain_channel_bounded(Timestamp::ZERO);
    assert!(core.sessions.is_empty() && core.pending_events.is_empty());
    Ok(())
}

#[tokio::test]
async fn replaceable_snapshot_sheds_when_outbound_byte_budget_is_full()
-> Result<(), RejectedMessage> {
    let (mut core, tx) = harness();
    let id = SessionId::new(1, 1);
    let (event, _lanes) = ready(&tx, id);
    assert!(tx.send(event).await.is_ok());
    core.drain_channel_bounded(Timestamp::ZERO);
    // Saturate `max_outbound_bytes_per_session` (32B) via one reliable frame while keeping
    // `backpressure_bytes` (128B) and `lane0_tx` queue slots (8) open.
    core.try_send(id, OutboundMessage::reliable_ordered(vec![1; 32]))?;

    // Replaceable snapshot must shed cleanly (`Ok(())` + `application_drops == 1`) instead of `WouldBlock`.
    assert!(
        core.try_send(id, OutboundMessage::fast_snapshot(vec![3; 16], None))
            .is_ok()
    );
    assert_eq!(core.telemetry(id).map(|t| t.application_drops), Some(1));
    // Non-replaceable input MUST still return ownership-preserving `WouldBlock`.
    assert!(matches!(
        core.try_send(id, OutboundMessage::fast_input(vec![4; 16], None)),
        Err(RejectedMessage {
            error: SendError::WouldBlock,
            message,
        }) if message.payload == vec![4; 16]
    ));
    Ok(())
}
