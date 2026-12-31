use super::*;
use reelback_core::{
    PollBudget, RejectedMessage, SendError, Timestamp, TransportDriver, TransportEvent,
};
use tokio::sync::Semaphore;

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
    let auth = DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::DuplicatePeer);
    assert_eq!(decode_ws_close_code(Some(ws_close_frame(auth)), true), auth);
}

fn config() -> WebSocketConfig {
    WebSocketConfig {
        max_reliable_message: 32,
        max_unreliable_payload: 32,
        max_inbound_bytes: 64,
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
) -> (InternalEvent, [mpsc::Receiver<QueuedMessage>; 5]) {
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

fn test_handle(tx: &EventSender) -> (SessionHandle, [mpsc::Receiver<QueuedMessage>; 5]) {
    let config = config();
    let (fast_tx, fast) = mpsc::channel(8);
    let (bulk_tx, bulk) = mpsc::channel(8);
    let (ordered_tx, ordered) = mpsc::channel(8);
    let (gameplay_tx, gameplay) = mpsc::channel(8);
    let (unordered_tx, unordered) = mpsc::channel(8);
    let handle = SessionHandle {
        gameplay_tx,
        unordered_tx,
        peer_id: Some(PeerId(71)),
        fast_tx,
        snapshot_slot: Arc::default(),
        ordered_tx,
        bulk_tx,
        backpressure_bytes: 128,
        close_tx: mpsc::channel(1).0,
        capabilities: config.capabilities(false),
        stats: Arc::new(SharedSessionStats::new(
            config.max_outbound_bytes_per_session,
            tx.clock.clone(),
        )),
    };
    (handle, [ordered, gameplay, fast, unordered, bulk])
}

struct OutboundHarness {
    core: DriverCore,
    id: SessionId,
    lanes: [mpsc::Receiver<QueuedMessage>; 5],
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
            tx.send_control(InternalEvent::SessionReady {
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
        WebSocketConfig {
            keepalive_interval_ms: 9,
            ..base
        },
        WebSocketConfig {
            keepalive_interval_ms: base.idle_timeout_ms,
            ..base
        },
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

struct FaultyHook;
impl AuthHook for FaultyHook {
    fn authenticate(&mut self, _: &[u8]) -> Result<PeerId, u16> {
        std::panic::resume_unwind(Box::new("hook failure"))
    }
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

#[test]
fn plaintext_config_rejects_wss_scheme() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(rt) = rt else {
        return;
    };
    let res = WebSocketClientDriver::connect(
        "wss://127.0.0.1:9".to_string(),
        WebSocketTlsConfig::Plaintext,
        Vec::new(),
        WebSocketConfig::default(),
        rt.handle(),
    );
    assert!(matches!(res, Err(WebSocketError::InvalidConfig(_))));
}

#[cfg(feature = "native-roots")]
#[tokio::test]
async fn native_roots_is_isolated_from_webpki_and_rejects_plaintext_ws() {
    // Even when `webpki-roots` is simultaneously enabled via Cargo feature unification,
    // an empty native cert list must fail closed instead of silently merging Mozilla roots.
    assert!(matches!(
        build_native_root_store(Vec::new()),
        Err(WebSocketError::InvalidConfig(_))
    ));
    assert!(native_roots_tls_config().is_ok());
    let res = WebSocketClientDriver::connect(
        "ws://127.0.0.1:9".to_string(),
        WebSocketTlsConfig::NativeRoots,
        Vec::new(),
        WebSocketConfig::default(),
        &Handle::current(),
    );
    assert!(matches!(res, Err(WebSocketError::InvalidConfig(_))));
}

#[cfg(feature = "webpki-roots")]
#[tokio::test]
async fn webpki_roots_builds_mozilla_store_and_rejects_plaintext_ws() {
    assert!(webpki_roots_tls_config().is_ok());
    assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());
    assert!(
        webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .any(|r| r.name_constraints.is_some())
    );
    let res = WebSocketClientDriver::connect(
        "ws://127.0.0.1:9".to_string(),
        WebSocketTlsConfig::WebPkiRoots,
        Vec::new(),
        WebSocketConfig::default(),
        &Handle::current(),
    );
    assert!(matches!(res, Err(WebSocketError::InvalidConfig(_))));
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn custom_tls_config_rejects_plaintext_ws_and_fails_closed_against_non_tls_peer()
-> Result<(), Box<dyn std::error::Error>> {
    use reelback_core::{ClientTransport, ClientTransportEvent};
    #[allow(deprecated)]
    let tls_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth(),
    );
    let res = WebSocketClientDriver::connect(
        "ws://127.0.0.1:9".to_string(),
        WebSocketTlsConfig::Custom(Arc::clone(&tls_config)),
        Vec::new(),
        WebSocketConfig::default(),
        &Handle::current(),
    );
    assert!(matches!(res, Err(WebSocketError::InvalidConfig(_))));

    // Dialing a plain TCP listener with `WebSocketTlsConfig::Custom` runs a real tokio-rustls
    // handshake and fails closed with ConnectFailed when the peer closes/sends non-TLS bytes.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let accept_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncWriteExt;
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
    });
    let mut client = WebSocketClientDriver::connect(
        format!("wss://{addr}"),
        WebSocketTlsConfig::Custom(tls_config),
        Vec::new(),
        WebSocketConfig::default(),
        &Handle::current(),
    )?;
    let mut events = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let terminal = loop {
        events.clear();
        let _ = client.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
        if let Some(ev) = events.pop() {
            break Some(ev);
        }
        if tokio::time::Instant::now() >= deadline {
            break None;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    accept_task.abort();
    assert_eq!(
        terminal,
        Some(ClientTransportEvent::Disconnected {
            reason: DisconnectReason::TransportFault(
                reelback_core::TransportFaultKind::ConnectFailed
            ),
        })
    );
    Ok(())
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
    assert!(tx.send_control(event).await.is_ok());
    stage_events(&mut core);
    // Saturate `max_outbound_bytes_per_session` (32B) via one reliable frame while keeping
    // `backpressure_bytes` (128B) and `fast_tx` queue slots (8) open.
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
    for (threshold, size) in [(16, 1), (24, 9), (128, 17)] {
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
async fn continuously_busy_sources_each_win_once_in_six_frames()
-> Result<(), Box<dyn std::error::Error>> {
    let mut h = OutboundHarness::new(128)?;
    for msg in [
        OutboundMessage::reliable_ordered(vec![0]),
        OutboundMessage::reliable_gameplay(vec![1]),
        OutboundMessage::fast_input(vec![2], None),
        OutboundMessage::fast_snapshot(vec![3], None),
        OutboundMessage::reliable_unordered(vec![4]),
        OutboundMessage::reliable_bulk(vec![5]),
    ] {
        h.core
            .try_send(h.id, msg, Timestamp::ZERO)
            .map_err(|err| err.error)?;
    }
    let mut cursor = 0;
    for expected in (0..6).cycle().take(256) {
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
    check_queue(&h.stats, [(1, 1); Lane::COUNT], 0);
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
async fn explicit_disconnect_survives_immediate_driver_drop()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio_tungstenite::tungstenite::protocol::Role;
    for reason in [
        DisconnectReason::LocalClose(73),
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::DuplicatePeer),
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
    let mut state = PingState::default();
    let timeout = Duration::from_secs(1);
    for seq in 1..=16 {
        assert!(state.try_probe(seq, start, seq * 100, timeout));
    }
    let now = start + Duration::from_millis(8);
    assert!(!state.try_probe(17, now, 1700, timeout));
    assert_eq!(state.pending.len(), 16);
    assert_eq!(state.pong(17, now), None);
    assert_eq!(state.pong(99, now), None);
    assert_eq!(state.pong(1, now), Some((Duration::from_millis(8), 100)));
    assert!(state.try_probe(17, now, 1700, timeout));
    assert_eq!(state.pong(15, now), Some((Duration::from_millis(8), 1500)));
    assert_eq!(state.pong(15, now), None);
    assert_eq!(state.pong(2, now), None);
    assert_eq!(state.pending.len(), 2);
    assert!(state.try_probe(18, start + timeout, 1800, timeout));
    assert_eq!(state.pong(16, start + timeout), None);
    assert_eq!(
        state.pong(17, start + timeout),
        Some((Duration::from_millis(992), 1700))
    );
}

#[tokio::test(start_paused = true)]
async fn slow_pongs_keep_sampling_across_full_probe_windows() -> Result<(), &'static str> {
    let stats = SharedSessionStats::new(32, Arc::default());
    let mut probes = PingState::default();
    let mut network = VecDeque::new();
    let mut last = 0;
    for tick in 1..=200_u64 {
        tokio::time::advance(Duration::from_millis(10)).await;
        let now = Instant::now();
        stats.record_sent(100);
        let admitted = probes.try_probe(tick, now, stats.sent_bytes(), Duration::from_secs(1));
        if admitted {
            network.push_back((tick + 20, tick));
        }
        if (17..=20).contains(&tick) {
            assert!(!admitted);
        }
        if network.front().is_some_and(|(due, _)| *due == tick) {
            let (_, id) = network.pop_front().ok_or("missing pong")?;
            let (rtt, bytes) = probes.pong(id, now).ok_or("live probe evicted")?;
            assert_eq!(rtt, Duration::from_millis(200));
            assert!(bytes > last);
            last = bytes;
            stats.store_rtt(rtt);
            stats.confirm_delivery(bytes);
            assert_eq!(probes.pong(id - 1, now), None);
        }
        if tick >= 21 {
            let tel = stats.snapshot_telemetry(Timestamp::ZERO);
            assert_eq!(tel.smoothed_rtt_us, Some(200_000));
            assert!(tel.acked_bandwidth_bps.is_some_and(|rate| rate > 0));
        }
    }
    assert!(last >= 17_500);
    assert!(
        stats
            .snapshot_telemetry(Timestamp::ZERO)
            .acked_bandwidth_bps
            .is_some_and(|rate| rate > 75_000)
    );
    Ok(())
}

#[test]
fn client_refuses_expanded_handshake_limits() {
    for (rel, unrel) in [(33, 16), (32, 17), (u32::MAX, 1), (1, u32::MAX)] {
        assert!(client_response(&encode_handshake_ok(rel, unrel), 32, 16).is_err());
    }
    assert!(client_response(&encode_handshake_ok(32, 16), 32, 16).is_ok());
    let frame = CloseFrame {
        code: CloseCode::Library(4403),
        reason: FULL_REASON.into(),
    };
    assert_eq!(
        decode_ws_close_code(Some(frame), true),
        DisconnectReason::RemoteClose(403)
    );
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
                    assert_eq!(telemetry.estimated_bandwidth_bps, None);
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

#[test]
fn gameplay_and_bulk_saturation_leave_control_and_unordered_slots()
-> Result<(), Box<dyn std::error::Error>> {
    let mut h = OutboundHarness::new(128)?;
    for msg in [
        OutboundMessage::reliable_gameplay(vec![1]),
        OutboundMessage::reliable_bulk(vec![2]),
    ] {
        for _ in 0..8 {
            h.core
                .try_send(h.id, msg.clone(), Timestamp::ZERO)
                .map_err(|e| e.error)?;
        }
        assert!(matches!(
            h.core.try_send(h.id, msg, Timestamp::ZERO),
            Err(RejectedMessage {
                error: SendError::WouldBlock,
                ..
            })
        ));
    }
    for msg in [
        OutboundMessage::reliable_ordered(vec![3]),
        OutboundMessage::reliable_unordered(vec![4]),
    ] {
        h.core
            .try_send(h.id, msg, Timestamp::ZERO)
            .map_err(|e| e.error)?;
    }
    let [mut ordered, _, _, mut unordered, _] = h.lanes;
    assert_eq!(
        ordered
            .try_recv()?
            .dequeue()
            .ok_or("missing control")?
            .payload,
        [3]
    );
    assert_eq!(
        unordered
            .try_recv()?
            .dequeue()
            .ok_or("missing unordered")?
            .payload,
        [4]
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn lost_pong_does_not_stall_twenty_ms_ticks_and_ping_gets_one_reply()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::protocol::Role;
    let (mut core, tx) = harness()?;
    let id = SessionId::new(1, 1);
    let (a, mut peer) = tokio::io::duplex(4096);
    let socket = WebSocketStream::from_raw_socket(a, Role::Server, None).await;
    let cfg = WebSocketConfig {
        keepalive_interval_ms: 20,
        idle_timeout_ms: 100,
        ..config()
    };
    cfg.validate()?;
    let task = tokio::spawn(run_active_ws_session(
        tx.reserve_control().await?,
        socket,
        id,
        Some(PeerId(7)),
        cfg,
        false,
        32,
        32,
        None,
        core.shutdown_receiver(),
        tx,
        Handle::current(),
    ));
    let start = Instant::now();
    // Raw masked Ping. A WebSocket peer would automatically answer our probes.
    peer.write_all(&[0x89, 0x81, 0, 0, 0, 0, 42]).await?;
    let mut pong = [0; 3];
    peer.read_exact(&mut pong).await?;
    assert_eq!(pong, [0x8a, 1, 42]);
    for seq in 1..=3 {
        let mut ping = [0; 10];
        peer.read_exact(&mut ping).await?;
        let [tag, len, a, b, c, d, e, f, g, h] = ping;
        assert_eq!((tag, len), (0x89, 8));
        assert_eq!(u64::from_le_bytes([a, b, c, d, e, f, g, h]), seq);
        assert_eq!(start.elapsed(), Duration::from_millis(20 * seq));
        if seq == 2 {
            peer.write_all(&[0x8a, 0x88, 0, 0, 0, 0, 99, 0, 0, 0, 0, 0, 0, 0])
                .await?;
        }
    }
    stage_events(&mut core);
    assert_eq!(
        core.telemetry(id, Timestamp::ZERO)
            .ok_or("closed")?
            .smoothed_rtt_us,
        None
    );
    drop(peer);
    task.await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn idle_pongs_preserve_goodput_without_estimating_tcp_capacity() -> Result<(), &'static str> {
    let stats = SharedSessionStats::new(32, Arc::default());
    let mut probes = PingState::default();
    stats.record_sent(32);
    for seq in 1..=32 {
        assert!(probes.try_probe(
            seq,
            Instant::now(),
            stats.sent_bytes(),
            Duration::from_secs(1)
        ));
        tokio::time::advance(Duration::from_millis(100)).await;
        let (rtt, bytes) = probes.pong(seq, Instant::now()).ok_or("missing probe")?;
        stats.store_rtt(rtt);
        stats.confirm_delivery(bytes);
        let sample = stats.snapshot_telemetry(Timestamp::ZERO);
        assert_eq!(sample.acked_bandwidth_bps, Some(2560));
        assert_eq!(sample.estimated_bandwidth_bps, None);
    }
    Ok(())
}

#[test]
fn full_and_hook_503_have_distinct_handshake_and_close_reasons()
-> Result<(), Box<dyn std::error::Error>> {
    use reelback_driver_tokio::handshake::AdmissionRejection;
    for (rejection, expected) in [
        (AdmissionRejection::Full, DisconnectReason::ServerFull),
        (
            AdmissionRejection::Auth(503),
            DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(503)),
        ),
    ] {
        let (code, body) = rejection.reason();
        let raw = encode_handshake_reject(code, body);
        let HandshakeResponse::Rejected {
            reason_code,
            reason,
        } = decode_handshake_response(&raw)?
        else {
            return Err("accepted rejection".into());
        };
        assert_eq!(rejection_reason(reason_code, &reason), expected);
        assert_eq!(
            decode_ws_close_code(Some(ws_close_frame(expected)), true),
            expected
        );
        assert_eq!(
            decode_ws_close_code(Some(ws_close_frame(expected)), false),
            DisconnectReason::RemoteClose(503)
        );
    }
    Ok(())
}

#[tokio::test]
async fn client_and_listener_socket_apply_send_buffer() -> std::io::Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let socket = configured_socket(addr, Some(16 * 1024))?;
    // Some platforms double SO_SNDBUF for bookkeeping.
    assert!((16 * 1024..=32 * 1024).contains(&socket.send_buffer_size()?));
    Ok(())
}

#[tokio::test]
async fn exhausted_listener_and_hook_send_distinct_503_frames()
-> Result<(), Box<dyn std::error::Error>> {
    let (core, tx) = harness()?;
    let mut admission = ServerAdmission::start(
        |token: &[u8]| {
            if token.is_empty() {
                Err(503)
            } else {
                Ok(PeerId(7))
            }
        },
        1,
    )?;
    let mut shutdown = core.shutdown_receiver();
    let admitted = admission.try_begin().ok_or("no slot")?;
    let Ok(Ok((_, _active))) = admitted
        .authenticate(
            vec![1],
            Instant::now() + Duration::from_secs(2),
            &mut shutdown,
        )
        .await
    else {
        return Err("could not fill session capacity".into());
    };
    for (token, expected) in [
        (vec![1], DisconnectReason::ServerFull),
        (
            vec![],
            DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(503)),
        ),
    ] {
        let (server, client) = tokio::io::duplex(1024);
        let task = tokio::spawn(run_server_ws_session(
            server,
            config(),
            admission.try_begin().ok_or("handshake busy")?,
            core.shutdown_receiver(),
            tx.for_session(),
            Handle::current(),
        ));
        let (mut ws, _) = tokio_tungstenite::client_async("ws://localhost/", client).await?;
        ws.send(Message::Binary(
            encode_handshake_request(32, 32, &token)?.into(),
        ))
        .await?;
        let raw = ws.next().await.ok_or("missing rejection")??.into_data();
        let HandshakeResponse::Rejected {
            reason_code,
            reason,
        } = decode_handshake_response(&raw)?
        else {
            return Err("unexpected acceptance".into());
        };
        assert_eq!(reason_code, 503);
        assert_eq!(rejection_reason(reason_code, &reason), expected);
        let Message::Close(frame) = ws.next().await.ok_or("missing close")?? else {
            return Err("expected close".into());
        };
        assert_eq!(decode_ws_close_code(frame, true), expected);
        task.await?;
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
    let key = mux.mount(WebSocketServerDriver {
        local_addr: ([127, 0, 0, 1], 0).into(),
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
