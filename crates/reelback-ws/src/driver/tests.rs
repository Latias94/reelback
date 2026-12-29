use super::*;
use reelback_core::{
    PollBudget, RejectedMessage, SendError, Timestamp, TransportDriver, TransportEvent,
};
use reelback_driver_tokio::AuthExecutor;
use tokio::sync::Semaphore;
use tokio::time::Instant as Deadline;

type DriverCore = AsyncDriverCore<SessionHandle>;

#[test]
fn auth_close_requires_unsigned_ascii_digits() {
    for reason in ["AUTH:", "AUTH:+409", "AUTH:409 ", "AUTH:65536"] {
        let frame = CloseFrame {
            code: CloseCode::Library(4409),
            reason: reason.into(),
        };
        assert_eq!(
            decode_ws_close_code(Some(frame), true),
            DisconnectReason::RemoteClose(409)
        );
    }
    let auth = DisconnectReason::AuthRejected(409);
    assert_eq!(decode_ws_close_code(Some(ws_close_frame(auth)), true), auth);
}

fn config() -> WebSocketConfig {
    WebSocketConfig {
        max_reliable_message: 32,
        max_unreliable_payload: 32,
        max_inbound_bytes: 32,
        max_outbound_bytes_per_session: 32,
        ..WebSocketConfig::default()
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
    let (handle, lanes) = test_handle(tx);
    (
        InternalEvent::SessionReady {
            session,
            limits: test_limits(),
            handle,
        },
        lanes,
    )
}

fn test_limits() -> PayloadLimits {
    PayloadLimits {
        max_reliable_message: 32,
        max_unreliable_payload: 32,
        preferred_bulk_chunk: 16,
        revision: 1,
    }
}

fn test_handle(tx: &EventSender) -> (SessionHandle, [mpsc::Receiver<QueuedMessage>; 3]) {
    let config = config();
    let (lane0_tx, fast) = mpsc::channel(8);
    let (lane1_tx, bulk) = mpsc::channel(8);
    let (lane2_tx, ordered) = mpsc::channel(8);
    let handle = SessionHandle {
        peer_id: Some(PeerId(71)),
        lane0_tx,
        snapshot_slot: Arc::default(),
        lane2_tx,
        lane1_tx,
        backpressure_bytes: 128,
        close_tx: mpsc::channel(1).0,
        capabilities: config.capabilities(false),
        stats: Arc::new(SharedSessionStats::new(
            config.max_outbound_bytes_per_session,
            tx.clock.clone(),
        )),
    };
    (handle, [ordered, fast, bulk])
}

struct OutboundHarness {
    core: DriverCore,
    id: SessionId,
    lanes: [mpsc::Receiver<QueuedMessage>; 3],
    snapshots: Arc<LatestSnapshotSlot>,
    stats: Arc<SharedSessionStats>,
}

impl OutboundHarness {
    fn new(backpressure_bytes: usize) -> Result<Self, &'static str> {
        use futures_util::FutureExt;
        let (mut core, tx) = harness()?;
        let (mut handle, lanes) = test_handle(&tx);
        let id = SessionId::new(1, 1);
        handle.backpressure_bytes = backpressure_bytes;
        let snapshots = handle.snapshot_slot.clone();
        let stats = handle.stats.clone();
        assert!(matches!(
            tx.send(InternalEvent::SessionReady {
                session: id,
                handle,
                limits: test_limits()
            })
            .now_or_never(),
            Some(Ok(()))
        ));
        stage_events(&mut core);
        Ok(Self {
            core,
            id,
            lanes,
            snapshots,
            stats,
        })
    }
}

fn check_queue(stats: &SharedSessionStats, expected: [(usize, usize); Lane::COUNT], drops: u64) {
    let telemetry = stats.snapshot_telemetry(Timestamp::ZERO);
    assert_eq!(
        telemetry.lanes.map(|l| (l.queued_messages, l.queued_bytes)),
        expected
    );
    assert_eq!(
        stats.queued_bytes(),
        expected.iter().map(|(_, bytes)| bytes).sum::<usize>()
    );
    assert_eq!(telemetry.application_drops, drops);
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
    let mut client = WebSocketClientDriver { core, session_id };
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
async fn continuously_busy_lanes_each_win_once_in_three_frames()
-> Result<(), Box<dyn std::error::Error>> {
    let OutboundHarness {
        mut core,
        id,
        mut lanes,
        snapshots,
        ..
    } = OutboundHarness::new(128)?;
    for _ in 0..2 {
        core.try_send(
            id,
            OutboundMessage::reliable_ordered(vec![1]),
            Timestamp::ZERO,
        )
        .map_err(|err| err.error)?;
        core.try_send(
            id,
            OutboundMessage::fast_input(vec![2], None),
            Timestamp::ZERO,
        )
        .map_err(|err| err.error)?;
        core.try_send(id, OutboundMessage::reliable_bulk(vec![3]), Timestamp::ZERO)
            .map_err(|err| err.error)?;
    }
    let mut cursor = 0;
    for _ in 0..64 {
        for expected in [
            Lane::ReliableOrdered,
            Lane::UnreliableFast,
            Lane::ReliableBulk,
        ] {
            let next = next_data(&mut lanes, &snapshots, &mut cursor)
                .await
                .and_then(QueuedMessage::dequeue);
            assert_eq!(next.as_ref().map(|m| m.lane), Some(expected));
            if let Some(msg) = next {
                core.try_send(id, msg, Timestamp::ZERO)
                    .map_err(|err| err.error)?;
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
#[test]
fn explicit_tls_connector_builds_rustls_client_config() {
    assert!(matches!(
        default_tls_connector(),
        Ok(tokio_tungstenite::Connector::Rustls(_))
    ));
    #[cfg(all(feature = "native-roots", not(feature = "webpki-roots")))]
    {
        assert!(matches!(
            build_root_cert_store(Vec::new()),
            Err(WebSocketError::InvalidConfig(_))
        ));
    }
    #[cfg(feature = "webpki-roots")]
    {
        assert!(
            build_root_cert_store(
                #[cfg(feature = "native-roots")]
                Vec::new(),
            )
            .is_ok()
        );
        assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());
        assert!(
            webpki_roots::TLS_SERVER_ROOTS
                .iter()
                .any(|r| r.name_constraints.is_some())
        );
    }
}

#[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
#[tokio::test]
async fn connect_with_tls_config_rejects_plaintext_ws_scheme()
-> Result<(), Box<dyn std::error::Error>> {
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let res = WebSocketClientDriver::connect_with_tls_config(
        "ws://127.0.0.1:9".to_string(),
        Arc::new(config),
        Vec::new(),
        WebSocketConfig::default(),
        &Handle::current(),
    );
    assert!(matches!(res, Err(WebSocketError::InvalidConfig(_))));
    Ok(())
}

#[cfg(not(any(feature = "native-roots", feature = "webpki-roots")))]
#[tokio::test]
async fn plaintext_only_build_rejects_wss_without_root_store_feature() {
    let res = WebSocketClientDriver::connect(
        "wss://127.0.0.1:9".to_string(),
        Vec::new(),
        WebSocketConfig::default(),
        &Handle::current(),
    );
    assert!(matches!(res, Err(WebSocketError::InvalidConfig(_))));
}

#[tokio::test]
async fn in_memory_handshake_and_stalled_reliable_write_close_session()
-> Result<(), Box<dyn std::error::Error>> {
    let config = WebSocketConfig {
        reliable_write_timeout: Duration::from_millis(100),
        ..config()
    };
    let (mut core, tx) = harness()?;
    let (server, client) = tokio::io::duplex(32);
    let mut admission = ServerAdmission::start(reelback_core::SequentialAuthHook::default(), 1)?;
    let handshake = admission.try_begin().ok_or("handshake capacity")?;
    let id = handshake.session_id;
    let session = tokio::spawn(run_server_ws_session(
        server,
        config,
        handshake,
        core.shutdown_receiver(),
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
        core.try_send(
            id,
            OutboundMessage::reliable_ordered(vec![1; 32]),
            Timestamp::ZERO
        )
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
    assert!(core.handle(id).is_none());
    Ok(())
}

#[tokio::test]
async fn panicking_hook_rejects_current_and_future_ws_handshakes()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut core, tx) = harness()?;
    let mut admission = ServerAdmission::start(FaultyHook, 1)?;
    let initial = admission.available_handshakes();
    for _ in 1..=2 {
        let (server, client) = tokio::io::duplex(1024);
        let session = tokio::spawn(run_server_ws_session(
            server,
            config(),
            admission.try_begin().ok_or("handshake capacity")?,
            core.shutdown_receiver(),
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
        assert_eq!(admission.available_handshakes(), initial);
    }
    stage_events(&mut core);
    assert!(
        !core
            .poll(Timestamp::ZERO, &mut Vec::new(), budget(0))
            .has_pending_work
    );
    Ok(())
}

#[tokio::test]
async fn replaceable_snapshot_sheds_when_outbound_byte_budget_is_full()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    let (event, _lanes) = ready(&tx, id);
    assert!(tx.send(event).await.is_ok());
    stage_events(&mut core);
    // Saturate `max_outbound_bytes_per_session` (32B) via one reliable frame while keeping
    // `backpressure_bytes` (128B) and `lane0_tx` queue slots (8) open.
    core.try_send(
        id,
        OutboundMessage::reliable_ordered(vec![1; 32]),
        Timestamp::ZERO,
    )
    .map_err(|err| err.error)?;

    // Replaceable snapshot must shed cleanly (`Ok(())` + `application_drops == 1`) instead of `WouldBlock`.
    assert!(
        core.try_send(
            id,
            OutboundMessage::fast_snapshot(vec![3; 16], None),
            Timestamp::ZERO
        )
        .is_ok()
    );
    assert_eq!(
        core.telemetry(id, Timestamp::ZERO)
            .map(|t| t.application_drops),
        Some(1)
    );
    // Non-replaceable input MUST still return ownership-preserving `WouldBlock`.
    assert!(matches!(
        core.try_send(id, OutboundMessage::fast_input(vec![4; 16], None), Timestamp::ZERO),
        Err(RejectedMessage {
            error: SendError::WouldBlock,
            message,
        }) if message.payload == vec![4; 16]
    ));
    Ok(())
}

#[test]
fn wan_fallback_only_tightens_queue_limits() {
    let cfg = WebSocketConfig::wan_fallback();
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg,
        WebSocketConfig {
            ws_backpressure_bytes: 16 * 1024,
            per_lane_queue_capacity: 64,
            tcp_send_buffer_bytes: Some(16 * 1024),
            ..WebSocketConfig::default()
        }
    );
    assert!(
        WebSocketConfig {
            tcp_send_buffer_bytes: Some(0),
            ..WebSocketConfig::default()
        }
        .validate()
        .is_err()
    );
}

#[tokio::test]
async fn sixty_snapshots_leave_only_the_latest_credit_and_payload()
-> Result<(), Box<dyn std::error::Error>> {
    let mut h = OutboundHarness::new(1)?;
    for seq in 0..60 {
        h.core
            .try_send(
                h.id,
                OutboundMessage::fast_snapshot(vec![seq], None),
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
        check_queue(
            &h.stats,
            [(0, 0), (1, 1), (0, 0), (0, 0), (0, 0), (0, 0)],
            u64::from(seq),
        );
    }
    let next = next_data(&mut h.lanes, &h.snapshots, &mut 0)
        .await
        .and_then(QueuedMessage::dequeue);
    assert!(next.is_some_and(|m| m.is_replaceable() && m.payload == [59]));
    check_queue(&h.stats, [(0, 0); Lane::COUNT], 59);
    Ok(())
}

#[test]
fn replacement_reuses_the_last_sixteen_bytes_of_credit() -> Result<(), Box<dyn std::error::Error>> {
    let mut h = OutboundHarness::new(32)?;
    h.core
        .try_send(
            h.id,
            OutboundMessage::reliable_ordered(vec![0; 16]),
            Timestamp::ZERO,
        )
        .map_err(|err| err.error)?;
    for seq in 1..=2 {
        h.core
            .try_send(
                h.id,
                OutboundMessage::fast_snapshot(vec![seq; 16], None),
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
        check_queue(
            &h.stats,
            [(0, 0), (1, 16), (0, 0), (0, 0), (1, 16), (0, 0)],
            u64::from(seq - 1),
        );
    }
    let latest = h.snapshots.try_take().and_then(QueuedMessage::dequeue);
    assert!(latest.is_some_and(|m| m.payload == [2; 16]));
    check_queue(
        &h.stats,
        [(0, 0), (0, 0), (0, 0), (0, 0), (1, 16), (0, 0)],
        1,
    );
    drop(h.lanes);
    check_queue(&h.stats, [(0, 0); Lane::COUNT], 1);
    Ok(())
}

#[test]
fn pressure_or_insufficient_credit_sheds_both_snapshots() -> Result<(), Box<dyn std::error::Error>>
{
    for (threshold, size) in [(16, 1), (128, 17)] {
        let mut h = OutboundHarness::new(threshold)?;
        h.core
            .try_send(
                h.id,
                OutboundMessage::fast_snapshot(vec![1; 8], None),
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
        h.core
            .try_send(
                h.id,
                OutboundMessage::reliable_bulk(vec![2; 16]),
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
        h.core
            .try_send(
                h.id,
                OutboundMessage::fast_snapshot(vec![3; size], None),
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
        assert!(h.snapshots.try_take().is_none());
        check_queue(
            &h.stats,
            [(0, 0), (0, 0), (0, 0), (1, 16), (0, 0), (0, 0)],
            2,
        );
    }
    Ok(())
}

#[test]
fn teardown_returns_snapshot_credit_without_writer_progress()
-> Result<(), Box<dyn std::error::Error>> {
    for disconnect in [true, false] {
        let mut h = OutboundHarness::new(128)?;
        h.core
            .try_send(
                h.id,
                OutboundMessage::fast_snapshot(vec![1; 8], None),
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
        if disconnect {
            h.core.disconnect(h.id, DisconnectReason::LocalClose(0));
            check_queue(&h.stats, [(0, 0); Lane::COUNT], 0);
        }
        drop(h.core);
        assert!(h.snapshots.is_closed());
        assert!(
            matches!(h.snapshots.replace_latest(&h.stats, 128, OutboundMessage::fast_snapshot(vec![2], None)),
            Err(RejectedMessage { error: SendError::NotConnected, message }) if message.payload == [2])
        );
        check_queue(&h.stats, [(0, 0); Lane::COUNT], 0);
    }
    Ok(())
}

#[tokio::test]
async fn continuously_busy_sources_each_win_once_in_four_frames()
-> Result<(), Box<dyn std::error::Error>> {
    let mut h = OutboundHarness::new(128)?;
    for msg in [
        OutboundMessage::reliable_ordered(vec![0]),
        OutboundMessage::fast_input(vec![1], None),
        OutboundMessage::fast_snapshot(vec![2], None),
        OutboundMessage::reliable_bulk(vec![3]),
    ] {
        h.core
            .try_send(h.id, msg, Timestamp::ZERO)
            .map_err(|err| err.error)?;
    }
    let mut cursor = 0;
    for expected in (0..4).cycle().take(256) {
        let next = next_data(&mut h.lanes, &h.snapshots, &mut cursor)
            .await
            .and_then(QueuedMessage::dequeue);
        assert!(next.as_ref().is_some_and(|m| m.payload == [expected]));
        if let Some(msg) = next {
            h.core
                .try_send(h.id, msg, Timestamp::ZERO)
                .map_err(|err| err.error)?;
        }
    }
    check_queue(
        &h.stats,
        [(1, 1), (1, 1), (0, 0), (1, 1), (1, 1), (0, 0)],
        0,
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_waiter_wakes_for_data_and_close_after_fifos_close()
-> Result<(), Box<dyn std::error::Error>> {
    let h = OutboundHarness::new(128)?;
    let mut lanes = h.lanes;
    for lane in &mut lanes {
        lane.close();
    }
    let snapshots = h.snapshots.clone();
    let (ack, mut observed) = mpsc::channel(1);
    let reader = tokio::spawn(async move {
        let mut cursor = 0;
        while let Some(q) = next_data(&mut lanes, &snapshots, &mut cursor).await {
            let _ = ack.send(q.dequeue().map(|m| m.payload)).await;
        }
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        for seq in 0..=255 {
            assert!(
                h.snapshots
                    .replace_latest(
                        &h.stats,
                        128,
                        OutboundMessage::fast_snapshot(vec![seq], None)
                    )
                    .is_ok()
            );
            assert_eq!(observed.recv().await, Some(Some(vec![seq].into())));
        }
        h.snapshots.close();
        reader.await
    })
    .await??;
    check_queue(&h.stats, [(0, 0); Lane::COUNT], 0);
    Ok(())
}

#[tokio::test]
async fn full_input_fifo_does_not_block_snapshot_replacement_or_lose_inputs()
-> Result<(), Box<dyn std::error::Error>> {
    let mut h = OutboundHarness::new(128)?;
    for seq in 0..8 {
        h.core
            .try_send(
                h.id,
                OutboundMessage::fast_input(vec![seq], None),
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
    }
    for seq in 8..=9 {
        h.core
            .try_send(
                h.id,
                OutboundMessage::fast_snapshot(vec![seq], None),
                Timestamp::ZERO,
            )
            .map_err(|err| err.error)?;
    }
    assert!(
        matches!(h.core.try_send(h.id, OutboundMessage::fast_input(vec![10], None), Timestamp::ZERO),
        Err(RejectedMessage { error: SendError::WouldBlock, message }) if message.payload == [10])
    );
    check_queue(
        &h.stats,
        [(8, 8), (1, 1), (0, 0), (0, 0), (0, 0), (0, 0)],
        1,
    );
    // Closing only the slot must leave every queued input readable in order.
    h.snapshots.close();
    let mut cursor = 2;
    for seq in 0..8 {
        let msg = next_data(&mut h.lanes, &h.snapshots, &mut cursor)
            .await
            .and_then(QueuedMessage::dequeue);
        assert!(msg.is_some_and(|m| !m.is_replaceable() && m.payload == [seq]));
    }
    check_queue(&h.stats, [(0, 0); Lane::COUNT], 1);
    Ok(())
}

#[test]
fn expired_and_oversized_snapshots_preserve_the_pending_credit()
-> Result<(), Box<dyn std::error::Error>> {
    let mut h = OutboundHarness::new(128)?;
    h.core.flush(Timestamp(1));
    h.core
        .try_send(
            h.id,
            OutboundMessage::fast_snapshot(vec![1; 16], Some(Timestamp(10))),
            Timestamp(1),
        )
        .map_err(|err| err.error)?;
    h.core
        .try_send(
            h.id,
            OutboundMessage::fast_snapshot(vec![2], Some(Timestamp::ZERO)),
            Timestamp(1),
        )
        .map_err(|err| err.error)?;
    assert!(
        matches!(h.core.try_send(h.id, OutboundMessage::fast_snapshot(vec![3; 33], None), Timestamp::ZERO),
        Err(RejectedMessage { error: SendError::TooLarge {actual: 33, maximum: 32}, message }) if message.payload == [3; 33])
    );
    check_queue(
        &h.stats,
        [(0, 0), (1, 16), (0, 0), (0, 0), (0, 0), (0, 0)],
        1,
    );
    h.core.flush(Timestamp(11));
    assert!(
        h.snapshots
            .try_take()
            .is_some_and(|q| q.dequeue().is_none())
    );
    check_queue(&h.stats, [(0, 0); Lane::COUNT], 2);
    Ok(())
}

#[tokio::test]
async fn silent_duplex_socket_releases_the_only_permit_after_idle_timeout()
-> Result<(), Box<dyn std::error::Error>> {
    let config = WebSocketConfig {
        keepalive_interval_ms: 250,
        idle_timeout_ms: 1000,
        ..config()
    };
    let (mut core, tx) = harness()?;
    let (server, client) = tokio::io::duplex(4096);
    let mut admission = ServerAdmission::start(reelback_core::SequentialAuthHook::default(), 1)?;
    let handshake = admission.try_begin().ok_or("handshake capacity")?;
    let id = handshake.session_id;
    let session = tokio::spawn(run_server_ws_session(
        server,
        config,
        handshake,
        core.shutdown_receiver(),
        tx,
        Handle::current(),
    ));
    let (mut socket, _) = tokio_tungstenite::client_async("ws://localhost/", client).await?;
    socket
        .send(Message::Binary(
            encode_handshake_request(32, 32, b"token")?.into(),
        ))
        .await?;
    let reply = socket.next().await.ok_or("missing handshake")??;
    assert!(matches!(
        decode_handshake_response(&reply.into_data()),
        Ok(HandshakeResponse::Accepted { .. })
    ));
    assert_eq!(admission.available_sessions(), 0);
    let mut events = Vec::new();
    let _ = core.poll(Timestamp::ZERO, &mut events, budget(0));
    assert!(core.capabilities(id).is_some());
    // Keep the transport alive but stop reading so there are no automatic Pong replies.
    tokio::time::timeout(Duration::from_secs(3), session).await??;
    assert_eq!(admission.available_sessions(), 1);
    let _ = core.poll(
        Timestamp::from_millis(1001),
        &mut events,
        PollBudget {
            max_events: 0,
            max_bytes: 0,
        },
    );
    assert!(core.payload_limits(id).is_none());
    assert!(core.capabilities(id).is_none());
    events.clear();
    let _ = core.poll(Timestamp::from_millis(1001), &mut events, budget(0));
    assert_eq!(
        events,
        [TransportEvent::Disconnected {
            session: id,
            reason: DisconnectReason::TimedOut
        }]
    );
    drop(socket);
    Ok(())
}

#[tokio::test]
async fn unpolled_ready_blocks_the_next_handshake_ok_until_admission()
-> Result<(), Box<dyn std::error::Error>> {
    let (tx, mut events) = EventSender::channel(
        WebSocketConfig {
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
        WebSocketConfig {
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
async fn explicit_disconnect_survives_immediate_driver_drop()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio_tungstenite::tungstenite::protocol::Role;
    for reason in [
        DisconnectReason::LocalClose(73),
        DisconnectReason::AuthRejected(409),
    ] {
        let (core, tx) = harness()?;
        let id = SessionId::new(1, 1);
        let (a, b) = tokio::io::duplex(4096);
        let socket = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
        let mut peer = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        let task = tokio::spawn(run_active_ws_session(
            tx.reserve_control().await.map_err(|_| "driver closed")?,
            socket,
            id,
            None,
            config(),
            false,
            32,
            32,
            None,
            core.shutdown_receiver(),
            tx,
            Handle::current(),
        ));
        let mut core = core.opening(id, task);
        // Poll until the supervisor is parked, then queue both signals without yielding.
        tokio::time::timeout(Duration::from_secs(2), async {
            while core.handle(id).is_none() {
                let _ = core.poll(Timestamp::ZERO, &mut Vec::new(), budget(0));
                if core.handle(id).is_none() {
                    tokio::task::yield_now().await;
                }
            }
        })
        .await?;
        core.disconnect(id, reason);
        drop(core);
        let frame = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(Ok(message)) = peer.next().await {
                if let Message::Close(frame) = message {
                    return frame;
                }
            }
            None
        })
        .await?
        .ok_or("missing close frame")?;
        assert_eq!(frame, ws_close_frame(reason));
    }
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
async fn client_close_cannot_spoof_server_auth_rejection() -> Result<(), Box<dyn std::error::Error>>
{
    let config = config();
    let (mut core, tx) = harness()?;
    let (server, client) = tokio::io::duplex(32);
    let mut admission = ServerAdmission::start(reelback_core::SequentialAuthHook::default(), 1)?;
    let handshake = admission.try_begin().ok_or("handshake capacity")?;
    let session = tokio::spawn(run_server_ws_session(
        server,
        config,
        handshake,
        core.shutdown_receiver(),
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

    socket
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::Library(4401),
            reason: "AUTH:409".into(),
        })))
        .await?;
    tokio::time::timeout(Duration::from_secs(2), session).await??;
    let mut events = Vec::new();
    let _ = core.poll(Timestamp::ZERO, &mut events, budget(0));
    assert!(matches!(
        events.as_slice(),
        [
            TransportEvent::Connected { .. },
            TransportEvent::Disconnected {
                reason: DisconnectReason::RemoteClose(401),
                ..
            }
        ]
    ));
    Ok(())
}

#[test]
fn matching_pongs_sample_once_per_probe() {
    let start = Instant::now();
    let mut state = PingState {
        pending: Some((1, start)),
        ..Default::default()
    };
    let first = start + Duration::from_millis(8);
    assert_eq!(state.pong(1, first), Some(Duration::from_millis(8)));
    assert_eq!(state.pong(1, first), None);
    state.pending = Some((2, first));
    let next = first + Duration::from_millis(24);
    assert_eq!(state.pong(1, next), None);
    assert_eq!(state.pong(2, next), Some(Duration::from_millis(24)));
}

#[tokio::test]
async fn deferred_duplex_decisions_receive_time_and_pong_goodput()
-> Result<(), Box<dyn std::error::Error>> {
    use reelback_core::ServerTransport;
    let (mut core, tx) = harness()?;
    let (mut admission, auth) = ServerAdmission::deferred(1)?;
    core.set_deferred_auth(auth);
    let mut listener = WebSocketServerDriver {
        local_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        core,
    };
    let cfg = WebSocketConfig {
        keepalive_interval_ms: 50,
        ..config()
    };
    for decision in [Err(403), Ok(PeerId(7))] {
        let (server, client) = tokio::io::duplex(1024);
        let pending = admission.try_begin().ok_or("missing handshake slot")?;
        let id = pending.session_id;
        let task = tokio::spawn(run_server_ws_session(
            server,
            cfg,
            pending,
            listener.core.shutdown_receiver(),
            tx.for_session(),
            Handle::current(),
        ));
        let (mut socket, _) = tokio_tungstenite::client_async("ws://localhost/", client).await?;
        socket
            .send(Message::Binary(
                encode_handshake_request(32, 32, b"token")?.into(),
            ))
            .await?;
        let mut requests = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while requests.is_empty() {
                listener.poll_auth_requests(&mut requests);
                tokio::task::yield_now().await;
            }
        })
        .await?;
        let request = requests.pop().ok_or("missing request")?;
        assert_eq!(request.payload.as_ref(), b"token");
        listener.complete_auth(request.id, decision);
        let reply = socket.next().await.ok_or("missing reply")??;
        let response = decode_handshake_response(&reply.into_data())?;
        if decision.is_err() {
            assert!(matches!(
                response,
                HandshakeResponse::Rejected {
                    reason_code: 403,
                    ..
                }
            ));
            tokio::time::timeout(Duration::from_secs(2), task).await??;
            continue;
        }
        assert!(matches!(response, HandshakeResponse::Accepted { .. }));
        let mut events = Vec::new();
        let start = Timestamp(1_000_000_000);
        let _ = listener.poll(start, &mut events, budget(32));
        assert_eq!(listener.peer_id(id), Some(PeerId(7)));
        listener
            .try_send(id, OutboundMessage::reliable_gameplay(vec![42; 32]), start)
            .map_err(|e| e.error)?;
        socket
            .send(Message::Binary(
                encode_data_frame(Lane::ReliableOrdered, b"hello", 32)?.into(),
            ))
            .await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let frame = socket.next().await.ok_or("closed before pong")??;
                if let Message::Ping(bytes) = frame {
                    socket.send(Message::Pong(bytes)).await?;
                }
                tokio::task::yield_now().await;
                let telemetry = listener.telemetry(id, start).ok_or("closed")?;
                if telemetry.acked_bandwidth_bps.is_some_and(|bps| bps > 0)
                    && telemetry.rx_bytes == 5
                {
                    assert!(telemetry.estimated_bandwidth_bps.is_some_and(|bps| bps > 0));
                    assert!(
                        telemetry.smoothed_rtt_us.is_some()
                            && telemetry.jitter_us.is_some()
                            && telemetry.queue_delay_us.is_some()
                    );
                    break;
                }
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await??;
        let later = Timestamp(2_000_000_000);
        listener.flush(later);
        let _ = listener.poll(later, &mut events, budget(32));
        assert!(events.iter().any(|event| {
            matches!(event, TransportEvent::Message(m) if (start..later).contains(&m.received_at))
        }));
        listener.disconnect(id, DisconnectReason::LocalClose(1));
        assert_eq!(listener.active_session_count(), 0);
        drop(socket);
        tokio::time::timeout(Duration::from_secs(2), task).await??;
    }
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
    let mut client = WebSocketClientDriver { core, session_id };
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
