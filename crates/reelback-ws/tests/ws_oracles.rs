//! Real loopback WebSocket (`ReliableFallback`) and `TransportMux` cross-driver oracle tests (ADR-0003).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use reelback_core::{
    AuthHook, BeforeFrame, BulkCapability, ClientAsDriver, ClientTransport, ClientTransportEvent,
    DisconnectReason, FastAckMessage, Lane, OutboundMessage, PeerId, PollBudget, SendError,
    SessionId, Timestamp, TransportDriver, TransportEvent, TransportMux, UnreliableCapability,
};
use reelback_webtransport_native::{
    ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
    WebTransportServerDriver,
};
use reelback_ws::protocol::{encode_data_frame, encode_handshake_ok, encode_handshake_request};
use reelback_ws::{
    WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver, WebSocketTlsConfig,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::{
    Frame, FrameHeader,
    coding::{Control, Data, OpCode},
};

struct TokenAuth {
    expected: Vec<u8>,
    next_peer: u32,
}

impl AuthHook for TokenAuth {
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        if auth_payload == self.expected.as_slice() {
            let id = self.next_peer;
            self.next_peer += 1;
            Ok(PeerId(id))
        } else {
            Err(401)
        }
    }
}

fn poll_pause(spins: &mut u32) {
    if *spins < 4 {
        *spins += 1;
        std::thread::yield_now();
    } else {
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn poll_until<D: TransportDriver>(
    driver: &mut D,
    timeout: Duration,
    mut pred: impl FnMut(&TransportEvent) -> bool,
) -> Option<TransportEvent> {
    let deadline = Instant::now() + timeout;
    let mut events = Vec::new();
    let mut spins = 0u32;
    while Instant::now() < deadline {
        events.clear();
        let _ = driver.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        for ev in events.drain(..) {
            if pred(&ev) {
                return Some(ev);
            }
        }
        poll_pause(&mut spins);
    }
    None
}

fn poll_client_until<C: ClientTransport>(
    driver: &mut C,
    timeout: Duration,
    mut pred: impl FnMut(&ClientTransportEvent) -> bool,
) -> Option<ClientTransportEvent> {
    let deadline = Instant::now() + timeout;
    let mut events = Vec::new();
    let mut spins = 0u32;
    while Instant::now() < deadline {
        events.clear();
        let _ = driver.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
        for ev in events.drain(..) {
            if pred(&ev) {
                return Some(ev);
            }
        }
        poll_pause(&mut spins);
    }
    None
}

#[test]
fn ws_reliable_fallback_auth_redundancy_clamp_and_selective_snapshot_drop() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    // Very small `ws_backpressure_bytes` threshold so burst snapshot backpressure is deterministically
    // exercised without racing TCP socket buffer sizes.
    let cfg = WebSocketConfig {
        ws_backpressure_bytes: 512,
        max_reliable_message: 128 * 1024,
        ..WebSocketConfig::default()
    };

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server = WebSocketServerDriver::bind(
        bind,
        cfg,
        TokenAuth {
            expected: b"ws-pass".to_vec(),
            next_peer: 10,
        },
        rt.handle(),
    )
    .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    // 1. Auth rejection returns exact code 401.
    let mut bad_cli = WebSocketClientDriver::connect(
        url.clone(),
        WebSocketTlsConfig::Plaintext,
        b"bad".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    let bad_ev = poll_client_until(&mut bad_cli, Duration::from_secs(5), |ev| {
        matches!(
            ev,
            ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(
                    401
                )),
            }
        )
    });
    assert!(bad_ev.is_some(), "expected AuthRejected(401)");
    drop(bad_cli);

    // 2. Valid client connects and advertises ReliableFallback + redundancy clamp == 1.
    let mut client = WebSocketClientDriver::connect(
        url,
        WebSocketTlsConfig::Plaintext,
        b"ws-pass".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    let cli_ev = poll_client_until(&mut client, Duration::from_secs(5), |ev| {
        matches!(ev, ClientTransportEvent::Connected { .. })
    })
    .expect("ws client must connect");
    let cli_caps = match cli_ev {
        ClientTransportEvent::Connected { capabilities, .. } => capabilities,
        _ => unreachable!(),
    };
    assert_eq!(cli_caps.unreliable, UnreliableCapability::ReliableFallback);
    assert_eq!(cli_caps.bulk, BulkCapability::ReliableOrdered);
    assert_eq!(cli_caps.effective_input_redundancy(4), 1);
    assert!(cli_caps.obeys_zero_double_arq());
    assert!(!cli_caps.encrypted);

    let srv_sid = match poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Connected { .. })
    })
    .expect("ws server must accept client")
    {
        TransportEvent::Connected {
            session,
            peer_id: Some(PeerId(10)),
            ..
        } => session,
        _ => unreachable!(),
    };
    assert_eq!(server.peer_id(srv_sid), Some(PeerId(10)));

    // 3. Ownership-preserving TooLarge rejection.
    let too_big = vec![0xEEu8; 4096];
    let rej = client
        .try_send(
            OutboundMessage::fast_input(too_big.clone(), None),
            Timestamp::ZERO,
        )
        .unwrap_err();
    assert!(matches!(
        rej.error,
        SendError::TooLarge {
            actual: 4096,
            maximum: 1200
        }
    ));
    assert_eq!(rej.message.payload, too_big);

    // 4. Selective snapshot shedding under `ws_backpressure_bytes`:
    // Queue a large Lane 1 bulk payload (> 512 bytes) first, then immediately send:
    // - 16 replaceable snapshots (MUST trigger selective application_drops > 0)
    // - 8 player inputs (MUST NEVER be dropped!)
    // - 4 Lane 2 ordered control messages (MUST NEVER be dropped!)
    let bulk_blob = vec![0x5Au8; 32 * 1024];
    server
        .try_send(
            srv_sid,
            OutboundMessage::reliable_bulk(bulk_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    for i in 0..16u8 {
        server
            .try_send(
                srv_sid,
                OutboundMessage::fast_snapshot(vec![i; 400], None),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    for i in 0..8u8 {
        server
            .try_send(
                srv_sid,
                OutboundMessage::fast_input(vec![0xF0, i], None),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    for i in 0..4u8 {
        server
            .try_send(
                srv_sid,
                OutboundMessage::reliable_ordered(vec![0xC0, i]),
                Timestamp::ZERO,
            )
            .unwrap();
    }

    let srv_tel = server.telemetry(srv_sid, Timestamp::ZERO).unwrap();
    assert!(
        srv_tel.application_drops > 0,
        "expected replaceable snapshots to shed under ws_backpressure_bytes"
    );
    for lane in &srv_tel.lanes {
        assert_eq!(lane.software_retransmits, 0);
    }

    // Verify client receives ALL 8 player inputs, ALL 4 Lane 2 ordered messages, AND the 32 KiB bulk!
    let mut rx_inputs = Vec::new();
    let mut rx_ordered = Vec::new();
    let mut rx_bulk_ok = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut evs = Vec::new();
    while (rx_inputs.len() < 8 || rx_ordered.len() < 4 || !rx_bulk_ok) && Instant::now() < deadline
    {
        evs.clear();
        let _ = client.poll_client(Timestamp::ZERO, &mut evs, PollBudget::default());
        for ev in evs.drain(..) {
            if let ClientTransportEvent::Message { lane, payload, .. } = ev {
                match lane {
                    Lane::UnreliableFast if payload.len() == 2 && payload[0] == 0xF0 => {
                        rx_inputs.push(payload[1]);
                    }
                    Lane::ReliableOrdered if payload.len() == 2 && payload[0] == 0xC0 => {
                        rx_ordered.push(payload[1]);
                    }
                    Lane::ReliableBulk if payload == bulk_blob => {
                        rx_bulk_ok = true;
                    }
                    _ => {}
                }
            }
        }
        std::thread::yield_now();
    }
    assert_eq!(rx_inputs, (0..8u8).collect::<Vec<_>>());
    assert_eq!(rx_ordered, (0..4u8).collect::<Vec<_>>());
    assert!(rx_bulk_ok);

    client.disconnect(DisconnectReason::LocalClose(0));
    let disc = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Disconnected { .. })
    });
    assert!(disc.is_some());
}

#[test]
fn transport_mux_unifies_native_webtransport_quic_and_websocket_fallback_servers() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let wt_cfg = WebTransportConfig::default();
    let ws_cfg = WebSocketConfig::default();

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let wt_srv = WebTransportServerDriver::bind(
        bind_addr,
        &identity,
        wt_cfg,
        TokenAuth {
            expected: b"mux-token".to_vec(),
            next_peer: 1,
        },
        rt.handle(),
    )
    .unwrap();
    let wt_url = format!("https://127.0.0.1:{}", wt_srv.local_addr().port());
    let wt_hash = wt_srv.cert_sha256();

    let ws_srv = WebSocketServerDriver::bind(
        bind_addr,
        ws_cfg,
        TokenAuth {
            expected: b"mux-token".to_vec(),
            next_peer: 100,
        },
        rt.handle(),
    )
    .unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", ws_srv.local_addr().port());

    // Mount BOTH heterogeneous drivers in one unified `TransportMux`!
    let mut mux = TransportMux::new();
    mux.mount(wt_srv);
    mux.mount(ws_srv);

    let mut wt_client = WebTransportClientDriver::connect(
        wt_url,
        ClientTlsConfig::ServerCertificateHashes(vec![wt_hash]),
        b"mux-token".to_vec(),
        wt_cfg,
        rt.handle(),
    )
    .unwrap();
    let mut ws_client = WebSocketClientDriver::connect(
        ws_url,
        WebSocketTlsConfig::Plaintext,
        b"mux-token".to_vec(),
        ws_cfg,
        rt.handle(),
    )
    .unwrap();

    assert!(
        poll_client_until(&mut wt_client, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some()
    );
    assert!(
        poll_client_until(&mut ws_client, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some()
    );

    // Collect BOTH heterogeneous sessions from the single `TransportMux` namespace!
    let mut mux_sessions: Vec<(SessionId, UnreliableCapability)> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut evs = Vec::new();
    while mux_sessions.len() < 2 && Instant::now() < deadline {
        evs.clear();
        let _ = mux.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
        for ev in evs.drain(..) {
            if let TransportEvent::Connected {
                session,
                capabilities,
                ..
            } = ev
            {
                mux_sessions.push((session, capabilities.unreliable));
            }
        }
        std::thread::yield_now();
    }
    assert_eq!(mux_sessions.len(), 2);
    assert_ne!(mux_sessions[0].0, mux_sessions[1].0);
    assert!(
        mux_sessions
            .iter()
            .any(|(_, c)| *c == UnreliableCapability::Datagram)
    );
    assert!(
        mux_sessions
            .iter()
            .any(|(_, c)| *c == UnreliableCapability::ReliableFallback)
    );

    // Send a `FastAckMessage::InputAck` strictly on Lane 0 (`UnreliableFast`) + a structural
    // control frame on Lane 2 (`ReliableOrdered`) and verify `mux` echoes each on its proper lane
    // (ADR-0003 ACK purity: InputAck never pollutes Lane 2!).
    let ack_wt = FastAckMessage::InputAck {
        membership_epoch: 1,
        contiguous_through: Some(BeforeFrame(7)),
        selective_bitmap: 0b11,
    };
    let ack_ws = FastAckMessage::InputAck {
        membership_epoch: 1,
        contiguous_through: Some(BeforeFrame(9)),
        selective_bitmap: 0b101,
    };
    wt_client
        .try_send(ack_wt.into_fast_message().unwrap(), Timestamp::ZERO)
        .unwrap();
    ws_client
        .try_send(ack_ws.into_fast_message().unwrap(), Timestamp::ZERO)
        .unwrap();
    wt_client
        .try_send(
            OutboundMessage::reliable_ordered(b"CTRL:WT".to_vec()),
            Timestamp::ZERO,
        )
        .unwrap();
    ws_client
        .try_send(
            OutboundMessage::reliable_ordered(b"CTRL:WS".to_vec()),
            Timestamp::ZERO,
        )
        .unwrap();

    let mut mux_rx = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while mux_rx < 4 && Instant::now() < deadline {
        evs.clear();
        let _ = mux.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
        for ev in evs.drain(..) {
            if let TransportEvent::Message(m) = ev {
                mux_rx += 1;
                let echo = match m.lane {
                    Lane::UnreliableFast => {
                        let parsed = FastAckMessage::decode(&m.payload).unwrap();
                        parsed.into_fast_message().unwrap()
                    }
                    Lane::ReliableOrdered => OutboundMessage::reliable_ordered(m.payload),
                    lane => OutboundMessage {
                        lane,
                        payload: m.payload,
                        deadline: None,
                    },
                };
                mux.try_send(m.session, echo, Timestamp::ZERO).unwrap();
            }
        }
        std::thread::yield_now();
    }
    assert_eq!(mux_rx, 4);

    let wt_ack_echo = poll_client_until(
        &mut wt_client,
        Duration::from_secs(5),
        |ev| matches!(ev, ClientTransportEvent::Message { lane, .. } if *lane == Lane::UnreliableFast),
    )
    .unwrap();
    let ws_ack_echo = poll_client_until(
        &mut ws_client,
        Duration::from_secs(5),
        |ev| matches!(ev, ClientTransportEvent::Message { lane, .. } if *lane == Lane::UnreliableFast),
    )
    .unwrap();
    if let ClientTransportEvent::Message { payload, .. } = wt_ack_echo {
        assert_eq!(FastAckMessage::decode(&payload).unwrap(), ack_wt);
    }
    if let ClientTransportEvent::Message { payload, .. } = ws_ack_echo {
        assert_eq!(FastAckMessage::decode(&payload).unwrap(), ack_ws);
    }
}

#[test]
fn drop_of_unpolled_ws_server_terminates_active_client_promptly() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let cfg = WebSocketConfig {
        keepalive_interval_ms: 250,
        ..WebSocketConfig::default()
    };
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = WebSocketServerDriver::bind(
        bind,
        cfg,
        TokenAuth {
            expected: b"ws-drop".to_vec(),
            next_peer: 1,
        },
        rt.handle(),
    )
    .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    let mut client = WebSocketClientDriver::connect(
        url,
        WebSocketTlsConfig::Plaintext,
        b"ws-drop".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    assert!(
        poll_client_until(&mut client, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some()
    );

    // Server was NEVER polled; dropping it MUST broadcast shutdown and close the peer socket!
    drop(server);
    assert!(
        poll_client_until(&mut client, Duration::from_secs(3), |ev| {
            matches!(ev, ClientTransportEvent::Disconnected { .. })
        })
        .is_some(),
        "dropping unpolled WS server must close connected peers cleanly"
    );
}

#[test]
fn ws_symmetric_limit_negotiation_and_mux_client_auth_rejection() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let srv_cfg = WebSocketConfig {
        max_reliable_message: 256 * 1024,
        max_unreliable_payload: 1200,
        ..WebSocketConfig::default()
    };
    let cli_cfg = WebSocketConfig {
        max_reliable_message: 32 * 1024,
        max_unreliable_payload: 800,
        ..WebSocketConfig::default()
    };

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server = WebSocketServerDriver::bind(
        bind,
        srv_cfg,
        TokenAuth {
            expected: b"sym-ok".to_vec(),
            next_peer: 1,
        },
        rt.handle(),
    )
    .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    // 1. Client mounted in TransportMux with pre-registered outbound session surfaces AuthRejected!
    let bad_cli = ClientAsDriver::new(
        WebSocketClientDriver::connect(
            url.clone(),
            WebSocketTlsConfig::Plaintext,
            b"nope".to_vec(),
            cli_cfg,
            rt.handle(),
        )
        .unwrap(),
    );
    let bad_local_sid = bad_cli.session_id();
    let mut cli_mux = TransportMux::new();
    let d_idx = cli_mux.mount(bad_cli);
    let mux_sid = cli_mux
        .register_outbound_session_for(d_idx, bad_local_sid)
        .unwrap();
    let mut rejected = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut evs = Vec::new();
    while !rejected && Instant::now() < deadline {
        evs.clear();
        let _ = cli_mux.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
        for ev in evs.drain(..) {
            if matches!(
                ev,
                TransportEvent::Disconnected {
                    session,
                    reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(401)),
                } if session == mux_sid
            ) {
                rejected = true;
            }
        }
        std::thread::yield_now();
    }
    assert!(
        rejected,
        "TransportMux must propagate pre-connect AuthRejected"
    );

    // 2. Asymmetric configs negotiate shared minimum (32 KiB reliable, 800 B fast) on BOTH ends!
    let mut client = WebSocketClientDriver::connect(
        url,
        WebSocketTlsConfig::Plaintext,
        b"sym-ok".to_vec(),
        cli_cfg,
        rt.handle(),
    )
    .unwrap();
    let cli_connected = poll_client_until(&mut client, Duration::from_secs(5), |ev| {
        matches!(ev, ClientTransportEvent::Connected { .. })
    })
    .unwrap();
    let srv_connected = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Connected { .. })
    })
    .unwrap();
    let (srv_sid, srv_limits) = match srv_connected {
        TransportEvent::Connected {
            session, limits, ..
        } => (session, limits),
        _ => unreachable!(),
    };
    let cli_limits = match cli_connected {
        ClientTransportEvent::Connected { limits, .. } => limits,
        _ => unreachable!(),
    };
    assert_eq!(srv_limits.max_reliable_message, 32 * 1024);
    assert_eq!(cli_limits.max_reliable_message, 32 * 1024);
    assert_eq!(srv_limits.max_unreliable_payload, 800);
    assert_eq!(cli_limits.max_unreliable_payload, 800);

    // Server rejects sending 64 KiB locally (ownership preserved) instead of breaking the client!
    let err = server
        .try_send(
            srv_sid,
            OutboundMessage::reliable_bulk(vec![0x77; 64 * 1024]),
            Timestamp::ZERO,
        )
        .unwrap_err();
    assert_eq!(
        err.error,
        SendError::TooLarge {
            actual: 64 * 1024,
            maximum: 32 * 1024,
        }
    );
}

#[test]
fn ws_graceful_close_propagates_rfc6455_close_code_without_transport_fault() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let cfg = WebSocketConfig::default();
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server = WebSocketServerDriver::bind(
        bind,
        cfg,
        TokenAuth {
            expected: b"close-ws".to_vec(),
            next_peer: 1,
        },
        rt.handle(),
    )
    .unwrap();
    let url = format!("ws://127.0.0.1:{}", server.local_addr().port());

    // 1. Client `LocalClose(42)` -> Server observes `RemoteClose(42)` (never `TransportFault(15)`).
    let mut c1 = WebSocketClientDriver::connect(
        url.clone(),
        WebSocketTlsConfig::Plaintext,
        b"close-ws".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    assert!(
        poll_client_until(&mut c1, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some()
    );
    let _ = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Connected { .. })
    })
    .unwrap();
    c1.disconnect(DisconnectReason::LocalClose(42));
    let srv_disc = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Disconnected { .. })
    })
    .unwrap();
    assert!(
        matches!(
            srv_disc,
            TransportEvent::Disconnected {
                reason: DisconnectReason::RemoteClose(42),
                ..
            }
        ),
        "expected RemoteClose(42), got {srv_disc:?}"
    );

    // 2. Server `LocalClose(77)` -> Client observes `RemoteClose(77)`.
    let mut c2 = WebSocketClientDriver::connect(
        url.clone(),
        WebSocketTlsConfig::Plaintext,
        b"close-ws".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    let _ = poll_client_until(&mut c2, Duration::from_secs(5), |ev| {
        matches!(ev, ClientTransportEvent::Connected { .. })
    })
    .unwrap();
    let s2_sid = match poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Connected { .. })
    })
    .unwrap()
    {
        TransportEvent::Connected { session, .. } => session,
        _ => unreachable!(),
    };
    server.disconnect(s2_sid, DisconnectReason::LocalClose(77));
    let cli_disc = poll_client_until(&mut c2, Duration::from_secs(5), |ev| {
        matches!(ev, ClientTransportEvent::Disconnected { .. })
    })
    .unwrap();
    assert!(
        matches!(
            cli_disc,
            ClientTransportEvent::Disconnected {
                reason: DisconnectReason::RemoteClose(77),
            }
        ),
        "expected RemoteClose(77), got {cli_disc:?}"
    );

    // 3. Server `Drop` -> Client observes `RemoteClose(0)` cleanly.
    let mut c3 = WebSocketClientDriver::connect(
        url,
        WebSocketTlsConfig::Plaintext,
        b"close-ws".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    let _ = poll_client_until(&mut c3, Duration::from_secs(5), |ev| {
        matches!(ev, ClientTransportEvent::Connected { .. })
    })
    .unwrap();
    let _ = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Connected { .. })
    })
    .unwrap();
    drop(server);
    let drop_disc = poll_client_until(&mut c3, Duration::from_secs(5), |ev| {
        matches!(ev, ClientTransportEvent::Disconnected { .. })
    })
    .unwrap();
    assert!(
        matches!(
            drop_disc,
            ClientTransportEvent::Disconnected {
                reason: DisconnectReason::RemoteClose(0),
            }
        ),
        "expected RemoteClose(0) on server drop, got {drop_disc:?}"
    );
}

fn loopback_server(config: WebSocketConfig) -> WebSocketServerDriver {
    WebSocketServerDriver::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        config,
        TokenAuth {
            expected: b"oracle".to_vec(),
            next_peer: 1,
        },
        &Handle::current(),
    )
    .unwrap()
}

async fn next_event(driver: &mut impl TransportDriver) -> TransportEvent {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut events = Vec::new();
        loop {
            let _ = driver.poll(
                Timestamp::ZERO,
                &mut events,
                PollBudget {
                    max_events: 1,
                    max_bytes: usize::MAX,
                },
            );
            if let Some(event) = events.pop() {
                return event;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("timed out waiting for a driver event")
}

async fn next_client_event(driver: &mut impl ClientTransport) -> ClientTransportEvent {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut events = Vec::new();
        loop {
            let _ = driver.poll_client(
                Timestamp::ZERO,
                &mut events,
                PollBudget {
                    max_events: 1,
                    max_bytes: usize::MAX,
                },
            );
            if let Some(event) = events.pop() {
                return event;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("timed out waiting for a client driver event")
}

async fn client_connected(driver: &mut impl ClientTransport) {
    match next_client_event(driver).await {
        ClientTransportEvent::Connected { .. } => {}
        other => panic!("expected client connection, got {other:?}"),
    }
}

async fn connected(driver: &mut impl TransportDriver) -> SessionId {
    match next_event(driver).await {
        TransportEvent::Connected { session, .. } => session,
        other => panic!("expected connection, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn ws_loopback_coalesces_only_snapshots_during_a_stalled_writer_burst() {
    // One runtime thread and no await during the burst keep both socket tasks paused.
    // The default 64 KiB threshold leaves room for the latest snapshot above the bulk.
    let config = WebSocketConfig::default();
    let mut server = loopback_server(config);
    let mut client = WebSocketClientDriver::connect(
        format!("ws://{}/", server.local_addr()),
        WebSocketTlsConfig::Plaintext,
        b"oracle".to_vec(),
        config,
        &Handle::current(),
    )
    .unwrap();
    client_connected(&mut client).await;
    let id = connected(&mut server).await;
    let bulk = vec![0x5a; 32 * 1024];
    server
        .try_send(
            id,
            OutboundMessage::reliable_bulk(bulk.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    for seq in 0..60 {
        server
            .try_send(
                id,
                OutboundMessage::fast_snapshot(vec![seq; 400], None),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    for seq in 0..10 {
        server
            .try_send(
                id,
                OutboundMessage::fast_input(vec![seq], None),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    for seq in 0..4 {
        server
            .try_send(
                id,
                OutboundMessage::reliable_ordered(vec![seq]),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    let telemetry = server.telemetry(id, Timestamp::ZERO).unwrap();
    assert_eq!(telemetry.application_drops, 59);
    assert_eq!(
        telemetry.lanes.map(|l| l.queued_messages),
        [10, 1, 0, 1, 4, 0]
    );
    let mut inputs = Vec::new();
    let mut ordered = Vec::new();
    let mut snapshots = Vec::new();
    let mut bulks = Vec::new();
    for _ in 0..16 {
        let ClientTransportEvent::Message { lane, payload, .. } =
            next_client_event(&mut client).await
        else {
            panic!("disconnected during coalesced burst");
        };
        match lane {
            Lane::UnreliableFast if payload.len() == 1 => inputs.push(payload),
            Lane::UnreliableLatest => snapshots.push(payload),
            Lane::ReliableOrdered => ordered.push(payload),
            Lane::ReliableBulk => bulks.push(payload),
            lane => panic!("unexpected lane {lane:?}"),
        }
    }
    assert_eq!(inputs, (0..10).map(|i| vec![i]).collect::<Vec<_>>());
    assert_eq!(ordered, (0..4).map(|i| vec![i]).collect::<Vec<_>>());
    assert_eq!(snapshots, [vec![59; 400]]);
    assert_eq!(bulks, [bulk]);
    assert!(
        server
            .telemetry(id, Timestamp::ZERO)
            .unwrap()
            .lanes
            .iter()
            .all(|l| l.queued_messages == 0 && l.queued_bytes == 0)
    );
}

mod rfc6455 {
    use super::*;

    type Socket = WebSocketStream<TcpStream>;
    const LIMIT: usize = 1024;

    fn server() -> WebSocketServerDriver {
        loopback_server(WebSocketConfig {
            max_sessions: 1,
            max_reliable_message: LIMIT,
            max_unreliable_payload: LIMIT,
            ..WebSocketConfig::wan_fallback()
        })
    }

    #[tokio::test]
    async fn ws_half_open_silent_peer_times_out_and_releases_session_permit() {
        let mut server = loopback_server(WebSocketConfig {
            max_sessions: 1,
            max_reliable_message: LIMIT,
            max_unreliable_payload: LIMIT,
            keepalive_interval_ms: 250,
            idle_timeout_ms: 1000,
            ..WebSocketConfig::wan_fallback()
        });
        // Retain the TCP socket but never drive tungstenite's automatic Pong replies.
        let (silent, id) = open(&mut server).await;
        disconnected(&mut server, id, DisconnectReason::TimedOut).await;
        let (mut next, second) = open(&mut server).await;
        assert_ne!(id, second);
        let frame = encode_data_frame(Lane::ReliableOrdered, b"still live", LIMIT).unwrap();
        next.send(Message::Binary(frame.into())).await.unwrap();
        assert_data(&mut server, second, b"still live").await;
        drop(silent);
    }

    async fn fragmented(ws: &mut Socket, bytes: &[u8]) {
        for (data, opcode, fin) in [
            (&bytes[..1], Data::Binary, false),
            (&bytes[1..3], Data::Continue, false),
            (&bytes[3..], Data::Continue, true),
        ] {
            ws.send(Message::Frame(Frame::message(
                data.to_vec(),
                OpCode::Data(opcode),
                fin,
            )))
            .await
            .unwrap();
        }
    }

    async fn open(server: &mut WebSocketServerDriver) -> (Socket, SessionId) {
        let addr = server.local_addr();
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/"), stream)
            .await
            .unwrap();
        let request = encode_handshake_request(1024, 1024, b"oracle").unwrap();
        fragmented(&mut ws, &request).await;
        let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            reply,
            Message::Binary(encode_handshake_ok(1024, 1024).into())
        );
        (ws, connected(server).await)
    }

    async fn assert_data(server: &mut WebSocketServerDriver, id: SessionId, payload: &[u8]) {
        let event = next_event(server).await;
        assert!(
            matches!(&event, TransportEvent::Message(m)
            if m.session == id && m.lane == Lane::ReliableOrdered && m.payload == payload),
            "{event:?}"
        );
    }

    #[tokio::test]
    async fn reassembles_three_fragment_handshake_and_binary_message() {
        let mut server = server();
        let (mut ws, id) = open(&mut server).await;
        let payload = (0..=255).collect::<Vec<u8>>();
        let data = encode_data_frame(Lane::ReliableOrdered, &payload, LIMIT).unwrap();
        fragmented(&mut ws, &data).await;
        assert_data(&mut server, id, &payload).await;
    }

    #[tokio::test]
    async fn ping_is_answered_before_the_final_continuation() {
        let mut server = server();
        let (mut ws, id) = open(&mut server).await;
        let payload = b"fragmented application data";
        let data = encode_data_frame(Lane::ReliableOrdered, payload, LIMIT).unwrap();
        let (start, end) = data.split_at(8);
        ws.send(Message::Frame(Frame::message(
            start.to_vec(),
            OpCode::Data(Data::Binary),
            false,
        )))
        .await
        .unwrap();
        let ping = b"mid-fragment".to_vec();
        ws.send(Message::Ping(ping.clone().into())).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match ws.next().await.unwrap().unwrap() {
                    Message::Ping(_) => ws.flush().await.unwrap(),
                    Message::Pong(reply) => {
                        assert_eq!(reply.as_ref(), ping);
                        break;
                    }
                    other => panic!("unexpected frame {other:?}"),
                }
            }
        })
        .await
        .unwrap();
        ws.send(Message::Frame(Frame::message(
            end.to_vec(),
            OpCode::Data(Data::Continue),
            true,
        )))
        .await
        .unwrap();
        assert_data(&mut server, id, payload).await;
    }

    async fn disconnected(
        server: &mut WebSocketServerDriver,
        id: SessionId,
        expected: DisconnectReason,
    ) {
        let event = next_event(server).await;
        assert!(
            matches!(&event, TransportEvent::Disconnected {session, reason}
            if *session == id && *reason == expected),
            "expected {expected:?}, got {event:?}"
        );
    }

    fn raw_close(code: u16, reason: &[u8]) -> Message {
        let mut payload = code.to_be_bytes().to_vec();
        payload.extend_from_slice(reason);
        Message::Frame(Frame::from_payload(
            FrameHeader {
                opcode: OpCode::Control(Control::Close),
                ..FrameHeader::default()
            },
            payload.into(),
        ))
    }

    #[tokio::test]
    async fn unmasked_client_binary_and_active_text_fail_closed() {
        let mut server = server();
        let (mut ws, id) = open(&mut server).await;
        // Bypass client masking for an otherwise valid Reelback data message.
        let data = encode_data_frame(Lane::ReliableOrdered, b"hi", LIMIT).unwrap();
        let mut raw = vec![0x82, data.len() as u8];
        raw.extend(data);
        ws.get_mut().write_all(&raw).await.unwrap();
        disconnected(
            &mut server,
            id,
            DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
        )
        .await;

        let (mut ws, id) = open(&mut server).await;
        ws.send(Message::Text("hi".into())).await.unwrap();
        disconnected(
            &mut server,
            id,
            DisconnectReason::TransportFault(reelback_core::TransportFaultKind::ProtocolViolation),
        )
        .await;
    }

    #[tokio::test]
    async fn invalid_closes_release_the_only_permit_and_valid_codes_propagate() {
        let mut server = server();
        // Every new handshake requires the previous session's sole permit.
        for (code, reason, expected) in [
            (
                1000,
                &[0xff][..],
                DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
            ),
            (
                1005,
                &[],
                DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
            ),
            (
                1006,
                &[],
                DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
            ),
            (
                2999,
                &[],
                DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
            ),
            (1000, b"done", DisconnectReason::RemoteClose(0)),
            (4042, &[], DisconnectReason::RemoteClose(42)),
        ] {
            let (mut ws, id) = open(&mut server).await;
            ws.send(raw_close(code, reason)).await.unwrap();
            disconnected(&mut server, id, expected).await;
        }
    }

    #[tokio::test]
    async fn oversized_payload_and_frame_header_release_the_only_permit() {
        let mut server = server();
        let (mut ws, id) = open(&mut server).await;
        let data =
            encode_data_frame(Lane::ReliableOrdered, &vec![1; LIMIT + 1], LIMIT + 1).unwrap();
        ws.send(Message::Binary(data.into())).await.unwrap();
        disconnected(
            &mut server,
            id,
            DisconnectReason::TransportFault(reelback_core::TransportFaultKind::PayloadTooLarge),
        )
        .await;

        // A masked frame declaring 1 GiB must be rejected from the header alone.
        let (mut ws, id) = open(&mut server).await;
        let mut header = vec![0x82, 0xff];
        header.extend_from_slice(&(1u64 << 30).to_be_bytes());
        header.extend_from_slice(&[1, 2, 3, 4]);
        ws.get_mut().write_all(&header).await.unwrap();
        disconnected(
            &mut server,
            id,
            DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
        )
        .await;

        let (mut ws, id) = open(&mut server).await;
        let data = encode_data_frame(Lane::ReliableOrdered, b"ok", LIMIT).unwrap();
        ws.send(Message::Binary(data.into())).await.unwrap();
        assert_data(&mut server, id, b"ok").await;
    }

    #[tokio::test]
    async fn peer_initiated_close_receives_server_rfc6455_close_echo() {
        let mut server = server();
        let (mut ws, id) = open(&mut server).await;
        ws.send(Message::Close(Some(
            tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal,
                reason: "bye".into(),
            },
        )))
        .await
        .unwrap();
        disconnected(&mut server, id, DisconnectReason::RemoteClose(0)).await;
        // Peer MUST receive the server's flushed RFC 6455 Close echo before TCP EOF (P2 #7).
        let mut saw_close_echo = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
                Ok(Some(Ok(Message::Close(_)))) => {
                    saw_close_echo = true;
                    break;
                }
                Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
                _ => break,
            }
        }
        assert!(
            saw_close_echo,
            "expected RFC 6455 Close echo frame from server"
        );
    }

    #[tokio::test]
    async fn post_connect_auth_rejected_preserves_full_u16_code() {
        let rt = tokio::runtime::Handle::current();
        let mut server = server();
        let url = format!("ws://{}", server.local_addr());
        for auth_code in [409u16, 0x5343u16] {
            let mut client = WebSocketClientDriver::connect(
                url.clone(),
                WebSocketTlsConfig::Plaintext,
                b"oracle".to_vec(),
                WebSocketConfig::default(),
                &rt,
            )
            .unwrap();
            let mut srv_sid = None;
            let mut cli_connected = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut evs = Vec::new();
            let mut cli_evs = Vec::new();
            while (srv_sid.is_none() || !cli_connected) && tokio::time::Instant::now() < deadline {
                evs.clear();
                let _ = server.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
                for ev in evs.drain(..) {
                    if let TransportEvent::Connected { session, .. } = ev {
                        srv_sid = Some(session);
                    }
                }
                cli_evs.clear();
                let _ = client.poll_client(Timestamp::ZERO, &mut cli_evs, PollBudget::default());
                if cli_evs
                    .iter()
                    .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
                {
                    cli_connected = true;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let sid = srv_sid.unwrap();
            server.disconnect(sid, DisconnectReason::auth_rejected(auth_code));
            let mut observed = None;
            let mut srv_closed = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while (observed.is_none() || !srv_closed) && tokio::time::Instant::now() < deadline {
                evs.clear();
                let _ = server.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
                if evs
                    .iter()
                    .any(|e| matches!(e, TransportEvent::Disconnected { session, .. } if *session == sid))
                {
                    srv_closed = true;
                }
                cli_evs.clear();
                let _ = client.poll_client(Timestamp::ZERO, &mut cli_evs, PollBudget::default());
                for ev in cli_evs.drain(..) {
                    if let ClientTransportEvent::Disconnected { reason } = ev {
                        observed = Some(reason);
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            assert_eq!(observed, Some(DisconnectReason::auth_rejected(auth_code)));
            assert!(srv_closed);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn immediate_disconnect_after_queued_ordered_rpc_tears_down_without_partial_frame_fault() {
    let cfg = WebSocketConfig::default();
    let mut server = loopback_server(cfg);
    let mut client = WebSocketClientDriver::connect(
        format!("ws://{}/", server.local_addr()),
        WebSocketTlsConfig::Plaintext,
        b"oracle".to_vec(),
        cfg,
        &Handle::current(),
    )
    .unwrap();
    client_connected(&mut client).await;
    let sid = connected(&mut server).await;
    for msg in [
        OutboundMessage::fast_input(vec![], Some(Timestamp::ZERO)),
        OutboundMessage::reliable_bulk(vec![]),
        OutboundMessage::reliable_ordered(vec![]),
    ] {
        let lane = msg.lane;
        client.try_send(msg, Timestamp::ZERO).unwrap();
        assert!(
            matches!(next_event(&mut server).await,TransportEvent::Message(m) if m.session==sid && m.lane==lane && m.payload.is_empty())
        );
    }
    client
        .try_send(
            OutboundMessage::reliable_ordered(vec![42; 8192]),
            Timestamp::ZERO,
        )
        .unwrap();
    client.disconnect(DisconnectReason::LocalClose(42));
    assert!(client.capabilities().is_none() && client.payload_limits().is_none());
    drop(client);
    let mut terminal = next_event(&mut server).await;
    if let TransportEvent::Message(m) = &terminal {
        assert_eq!(m.payload, vec![42; 8192]);
        terminal = next_event(&mut server).await;
    }
    assert_eq!(
        terminal,
        TransportEvent::Disconnected {
            session: sid,
            reason: DisconnectReason::RemoteClose(42)
        }
    );
}

#[tokio::test]
async fn deferred_auth_and_sessionless_client_report_bidirectional_goodput() {
    use reelback_core::{ClientTransport, ClientTransportEvent, ServerTransport};
    let rt = tokio::runtime::Handle::current();
    let cfg = WebSocketConfig {
        keepalive_interval_ms: 50,
        max_sessions: 1,
        ..Default::default()
    };
    let mut server =
        WebSocketServerDriver::bind_deferred_auth((Ipv4Addr::LOCALHOST, 0).into(), cfg, &rt)
            .unwrap();
    let url = format!("ws://{}/", server.local_addr());
    let connect = |payload| {
        WebSocketClientDriver::connect(
            url.clone(),
            WebSocketTlsConfig::Plaintext,
            payload,
            cfg,
            &rt,
        )
        .unwrap()
    };
    let exercise = async {
        let mut rejected = connect(vec![1]);
        let mut client = connect(vec![2]);
        let mut requests = Vec::new();
        while requests.len() < 2 {
            server.poll_auth_requests(&mut requests);
            tokio::task::yield_now().await;
        }
        assert_eq!(server.active_session_count(), 0);
        let accept = requests
            .iter()
            .find(|r| r.payload.as_ref() == [2])
            .unwrap()
            .id;
        let reject = requests
            .iter()
            .find(|r| r.payload.as_ref() == [1])
            .unwrap()
            .id;
        server.complete_auth(accept, Ok(PeerId(77)));
        let now = Timestamp::ZERO;
        let mut remote = Vec::new();
        while remote.is_empty() {
            let _ = client.poll_client(now, &mut remote, PollBudget::default());
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            remote.first(),
            Some(ClientTransportEvent::Connected { .. })
        ));
        assert!(ClientTransport::capabilities(&client).is_some());
        assert!(ClientTransport::payload_limits(&client).is_some());
        let mut local = Vec::new();
        while local.is_empty() {
            let _ = server.poll(now, &mut local, PollBudget::default());
            tokio::task::yield_now().await;
        }
        let id = local.first().unwrap().session_id();
        assert_eq!(ServerTransport::peer_id(&server, id), Some(PeerId(77)));
        assert_eq!(server.active_session_count(), 1);
        server.complete_auth(reject, Err(503));
        server.complete_auth(reject, Ok(PeerId(78)));
        let mut denied = Vec::new();
        while denied.is_empty() {
            let _ = rejected.poll_client(now, &mut denied, PollBudget::default());
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            denied.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(
                    503
                ))
            }]
        ));
        let mut overflow = connect(vec![3]);
        requests.clear();
        while requests.is_empty() {
            server.poll_auth_requests(&mut requests);
            tokio::task::yield_now().await;
        }
        server.complete_auth(requests.pop().unwrap().id, Ok(PeerId(79)));
        denied.clear();
        while denied.is_empty() {
            let _ = overflow.poll_client(now, &mut denied, PollBudget::default());
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            denied.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::ServerFull
            }]
        ));
        assert_eq!(server.active_session_count(), 1);
        ClientTransport::try_send(
            &mut client,
            OutboundMessage::reliable_gameplay(vec![3; 128]),
            now,
        )
        .unwrap();
        ClientTransport::flush(&mut client, now);
        server
            .try_send(id, OutboundMessage::reliable_ordered(vec![4; 128]), now)
            .unwrap();
        let measured = |sample: reelback_core::TransportTelemetry| {
            assert!(sample.lanes.iter().all(|l| l.software_retransmits == 0));
            sample.smoothed_rtt_us.is_some()
                && sample.jitter_us.is_some()
                && sample.queue_delay_us.is_some()
                && sample.packet_loss_ppm.is_some()
                && sample.estimated_bandwidth_bps.is_none()
                && sample.acked_bandwidth_bps.is_some_and(|v| v > 0)
                && sample.rx_bytes == 128
        };
        loop {
            let _ = server.poll(now, &mut local, PollBudget::default());
            let _ = client.poll_client(now, &mut remote, PollBudget::default());
            if measured(server.telemetry(id, now).unwrap())
                && measured(ClientTransport::telemetry(&client, now).unwrap())
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(local.iter().any(|event| {
            matches!(event, TransportEvent::Message(m) if m.lane == Lane::ReliableOrderedGameplay)
        }));
        assert!(remote.iter().any(|event| matches!(
            event,
            ClientTransportEvent::Message {
                lane: Lane::ReliableOrdered,
                ..
            }
        )));
        server.disconnect(id, DisconnectReason::LocalClose(1));
        assert_eq!(server.active_session_count(), 0);
        ClientTransport::disconnect(&mut client, DisconnectReason::LocalClose(1));
    };
    tokio::time::timeout(Duration::from_secs(6), exercise)
        .await
        .unwrap();
}
