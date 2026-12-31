//! Real Multi-Transport Mixed Load & Soak Benchmark Generator (`reelback_loadgen`).
//!
//! Hosts ONE unified `TransportMux` server running real UDP, `WebTransport` (QUIC), `WebSocket` (TCP),
//! and `WebRTC` (`str0m` UDP) sockets simultaneously under configurable concurrent client load,
//! connection churn, and invalid-auth storms. Reports P50/P95/P99 server tick latency, end-to-end
//! message throughput, wire-to-app efficiency, Zero Double-ARQ compliance, and zero-leak teardown.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use reelback_core::{
    AppMessage, AuthHook, ClientRoom, ClientRoomConfig, ClientRoomEvent, ClientTransport,
    ClientTransportEvent, CompletedTick, DisconnectReason, DistanceSendRatePolicy,
    DualRadiusInterest, EntityKey, Lane, NetworkEntityId, NoopTelemetrySink, OutboundMessage,
    PeerId, PeerStage, PollBudget, PollOutcome, PriorityCandidate, ReliabilityOwner, ServerRoom,
    ServerRoomConfig, SessionId, SpatialGridConfig, SpatialGridInterest, SpatialPos, Timestamp,
    TransportEvent, TransportMux, decode_typed_app_message,
};
use reelback_stress::webrtc_udp::{UdpWebRtcClientAdapter, UdpWebRtcServerAdapter};
use reelback_stress::{LatencyRecorder, format_ns};
use reelback_udp::{UdpClientDriver, UdpConfig, UdpPsk, UdpServerDriver, UdpServerKeypair};
use reelback_webrtc::WebRtcConfig;
use reelback_webtransport_native::{
    ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
    WebTransportServerDriver,
};
use reelback_wire::{
    ComponentSchema, DecodeError, EncodeError, FieldDesc, FieldKind, SchemaTable, ViewMask,
};
use reelback_ws::{WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver};

struct TokenAuth {
    next_peer: u32,
}

impl AuthHook for TokenAuth {
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        if auth_payload.starts_with(b"LOADGEN:") {
            let id = self.next_peer;
            self.next_peer += 1;
            Ok(PeerId(id))
        } else {
            Err(403)
        }
    }
}

type ClientDriver = Box<dyn ClientTransport>;
type Probes = Vec<(ClientDriver, bool)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TransportKind {
    Udp,
    Quic,
    Ws,
    WebRtc,
    #[cfg(test)]
    Memory,
}

struct ClientState {
    kind: TransportKind,
    driver: ClientDriver,
    connected: bool,
    alive: bool,
    app_rx: u64,
    retiring: bool,
    planned: u64,
    accepted: u64,
    unique_acked: u64,
    duplicate_acked: u64,
    pending_echo_ts: BTreeMap<u32, Instant>,
}

fn wait_for_poll(now: Timestamp, outcome: PollOutcome, deadline: Instant) {
    let delay = outcome.next_wakeup.map_or(1000, |wake| {
        wake.as_micros()
            .saturating_sub(now.as_micros())
            .clamp(50, 1000)
    });
    let delay = if outcome.has_pending_work { 50 } else { delay };
    std::thread::sleep(
        Duration::from_micros(delay).min(deadline.saturating_duration_since(Instant::now())),
    );
}

fn poll_probes(probes: &mut Probes, now: Timestamp) -> PollOutcome {
    let mut outcome = PollOutcome::default();
    let mut events = Vec::new();
    for (driver, rejected) in probes {
        if *rejected {
            continue;
        }
        outcome.merge(driver.poll_client(now, &mut events, PollBudget::default()));
        for ev in events.drain(..) {
            match ev {
                ClientTransportEvent::Disconnected {
                    reason:
                        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
                } => *rejected = true,
                ClientTransportEvent::Connected { .. }
                | ClientTransportEvent::Disconnected { .. } => {
                    panic!("invalid token: {ev:?}")
                }
                _ => {}
            }
        }
        driver.flush(now);
    }
    outcome
}

fn write_report(path: Option<PathBuf>, json: &str) {
    if let Some(path) = path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, json).expect("write loadgen json");
        println!("Wrote loadgen JSON report -> {}", path.display());
    }
}

struct EchoStats {
    fast: LatencyRecorder,
    ordered: LatencyRecorder,
    wire_rx: u64,
    app_rx: u64,
}

impl ClientState {
    fn capture_bytes(&self, now: Timestamp, by_kind: &mut BTreeMap<TransportKind, EchoStats>) {
        let stats = by_kind.get_mut(&self.kind).unwrap();
        stats.app_rx += self.app_rx;
        stats.wire_rx += self.driver.telemetry(now).unwrap().rx_bytes;
    }
}

fn main() {
    let mut with_server_room = false;
    let mut entities = 256usize;
    let mut parallel_threads = 4usize;
    let mut udp_n = 8usize;
    let mut quic_n = 8usize;
    let mut ws_n = 8usize;
    let mut webrtc_n = 8usize;
    let mut bad_auth_n = 0usize;
    let mut churn_n = 0usize;
    let mut ticks = 100usize;
    let mut pace_ms = 16u64;
    let mut unthrottled = false;
    let mut json_out: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--with-server-room" => with_server_room = true,
            "--entities" => entities = args.next().unwrap().parse().unwrap(),
            "--parallel-threads" => parallel_threads = args.next().unwrap().parse().unwrap(),
            "--udp" => udp_n = args.next().unwrap().parse().unwrap(),
            "--unthrottled" => unthrottled = true,
            "--quic" => quic_n = args.next().and_then(|s| s.parse().ok()).unwrap_or(quic_n),
            "--ws" => ws_n = args.next().and_then(|s| s.parse().ok()).unwrap_or(ws_n),
            "--webrtc" => webrtc_n = args.next().and_then(|s| s.parse().ok()).unwrap_or(webrtc_n),
            "--bad-auth" => {
                bad_auth_n = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(bad_auth_n)
            }
            "--churn" => churn_n = args.next().and_then(|s| s.parse().ok()).unwrap_or(churn_n),
            "--ticks" => ticks = args.next().and_then(|s| s.parse().ok()).unwrap_or(ticks),
            "--pace-ms" => pace_ms = args.next().and_then(|s| s.parse().ok()).unwrap_or(pace_ms),
            "--json" => json_out = args.next().map(PathBuf::from),
            _ => {}
        }
    }

    if unthrottled {
        pace_ms = 0;
    }
    let total_clients = udp_n + quic_n + ws_n + webrtc_n;
    assert!(
        total_clients > 0 && ticks > 0 && u32::try_from(ticks).is_ok(),
        "expected nonzero clients and ticks in sequence range"
    );
    println!(
        "=== Reelback Real Multi-Transport LoadGen: {total_clients} clients ({udp_n} UDP + {quic_n} QUIC + {ws_n} WS + {webrtc_n} WebRTC), {bad_auth_n} auth-reject probes, {churn_n} churn, {ticks} ticks ==="
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .expect("tokio runtime");

    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let wt_cfg = WebTransportConfig::default();
    let ws_cfg = WebSocketConfig::default();
    let rtc_cfg = WebRtcConfig::default();

    let wt_srv = WebTransportServerDriver::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &identity,
        wt_cfg,
        TokenAuth { next_peer: 1 },
        rt.handle(),
    )
    .unwrap();
    let wt_url = format!("https://127.0.0.1:{}", wt_srv.local_addr().port());
    let wt_hash = wt_srv.cert_sha256();

    let ws_srv = WebSocketServerDriver::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ws_cfg,
        TokenAuth { next_peer: 10_000 },
        rt.handle(),
    )
    .unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", ws_srv.local_addr().port());

    let (rtc_srv, rtc_sig) =
        UdpWebRtcServerAdapter::bind_loopback(rtc_cfg.clone(), TokenAuth { next_peer: 20_000 })
            .unwrap();

    let t0 = Instant::now();
    let now_ts = || Timestamp::from_micros(t0.elapsed().as_micros().max(1) as u64);
    let psk = UdpPsk::new([0x42; 32]); // Loopback fixture only.
    let udp_cfg = UdpConfig {
        max_sessions: (udp_n + bad_auth_n).max(128),
        max_pending_per_ip: (udp_n + bad_auth_n).max(16),
        ..UdpConfig::default()
    };
    let udp_srv = UdpServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0),
        UdpServerKeypair::from_secret_bytes([0x43; 32]),
        psk.clone(),
        TokenAuth { next_peer: 30_000 },
        udp_cfg.clone(),
        now_ts(),
    )
    .unwrap();
    let udp_addr = udp_srv.local_addr().unwrap();
    let udp_pk = udp_srv.public_key();
    let mut mux = TransportMux::new();
    let udp_key = mux.mount(udp_srv);
    mux.mount(wt_srv);
    mux.mount(ws_srv);
    mux.mount(rtc_srv);
    let connect = |kind, token: Vec<u8>| -> ClientDriver {
        match kind {
            #[cfg(test)]
            TransportKind::Memory => unreachable!(),
            TransportKind::Udp => Box::new(
                UdpClientDriver::connect(
                    udp_addr,
                    udp_pk,
                    psk.clone(),
                    token,
                    udp_cfg.clone(),
                    now_ts(),
                )
                .unwrap(),
            ),
            TransportKind::Quic => Box::new(
                WebTransportClientDriver::connect(
                    wt_url.clone(),
                    ClientTlsConfig::ServerCertificateHashes(vec![wt_hash]),
                    token,
                    wt_cfg,
                    rt.handle(),
                )
                .unwrap(),
            ),
            TransportKind::Ws => Box::new(
                WebSocketClientDriver::connect(
                    ws_url.clone(),
                    reelback_ws::WebSocketTlsConfig::Plaintext,
                    token,
                    ws_cfg,
                    rt.handle(),
                )
                .unwrap(),
            ),
            TransportKind::WebRtc => Box::new(
                UdpWebRtcClientAdapter::connect_loopback(
                    rtc_cfg.clone(),
                    token,
                    &rtc_sig,
                    now_ts(),
                )
                .unwrap()
                .0,
            ),
        }
    };
    let counts = [
        (TransportKind::Udp, udp_n),
        (TransportKind::Quic, quic_n),
        (TransportKind::Ws, ws_n),
        (TransportKind::WebRtc, webrtc_n),
    ];
    // Interleave transports so the first churn victims cover each enabled driver.
    let mut drivers = Vec::with_capacity(total_clients);
    for i in 0..counts.iter().map(|&(_, n)| n).max().unwrap() {
        for (kind, n) in counts {
            if i < n {
                drivers.push((
                    kind,
                    connect(kind, format!("LOADGEN:{kind:?}:{i}").into_bytes()),
                ));
            }
        }
    }
    let mut bad_clients: Probes = counts
        .iter()
        .filter(|(_, n)| *n > 0)
        .cycle()
        .take(bad_auth_n)
        .map(|&(kind, _)| (connect(kind, b"FORGED".to_vec()), false))
        .collect();
    if with_server_room {
        let config = RoomLoad {
            entities,
            parallel_threads,
            ticks,
            pace_ms,
            churn: churn_n,
        };
        let (server, report) = run_room(config, mux, drivers, bad_clients, now_ts);
        assert_eq!(
            server.mux().driver(udp_key).unwrap().active_session_count(),
            0
        );
        assert_eq!(rtc_sig.error_counts(), (0, 0));
        println!("{report}");
        write_report(json_out, &report);
        return;
    }
    let mut clients: Vec<_> = drivers
        .into_iter()
        .map(|(kind, driver)| ClientState {
            kind,
            driver,
            connected: false,
            alive: true,
            app_rx: 0,
            retiring: false,
            planned: 0,
            accepted: 0,
            unique_acked: 0,
            duplicate_acked: 0,
            pending_echo_ts: BTreeMap::new(),
        })
        .collect();
    let mut srv_sessions: BTreeMap<SessionId, u64> = BTreeMap::new();
    let mut srv_evs = Vec::new();
    let mut cli_evs = Vec::new();

    // 1. Handshake phase.
    let hs_start = Instant::now();
    let hs_deadline = hs_start + Duration::from_secs(30);
    while Instant::now() < hs_deadline {
        let now = now_ts();
        srv_evs.clear();
        let mut outcome = mux.poll(now, &mut srv_evs, PollBudget::default());
        for ev in srv_evs.drain(..) {
            match ev {
                TransportEvent::Connected { session, .. } => {
                    srv_sessions.insert(session, 0);
                }
                TransportEvent::Disconnected { session, .. } => {
                    srv_sessions.remove(&session);
                }
                _ => {}
            }
        }
        mux.flush(now);
        for c in &mut clients {
            cli_evs.clear();
            outcome.merge(
                c.driver
                    .poll_client(now, &mut cli_evs, PollBudget::default()),
            );
            for ev in cli_evs.drain(..) {
                if let ClientTransportEvent::Disconnected { reason } = ev {
                    panic!("valid {:?} client failed handshake: {reason:?}", c.kind);
                }
                if matches!(ev, ClientTransportEvent::Connected { .. }) {
                    c.connected = true;
                }
            }
            c.driver.flush(now);
        }
        outcome.merge(poll_probes(&mut bad_clients, now));
        if clients.iter().all(|c| c.connected)
            && srv_sessions.len() == total_clients
            && bad_clients.iter().all(|(_, r)| *r)
        {
            break;
        }
        wait_for_poll(now, outcome, hs_deadline);
    }
    let hs_elapsed = hs_start.elapsed();
    let (udp_errors, signaling_errors) = rtc_sig.error_counts();
    eprintln!("Handshake UDP errors={udp_errors}, signaling errors={signaling_errors}");
    assert!(
        clients.iter().all(|c| c.connected),
        "incomplete client handshake, connected {} of {total_clients}, server sessions {}",
        clients.iter().filter(|c| c.connected).count(),
        srv_sessions.len()
    );
    assert_eq!(
        srv_sessions.len(),
        total_clients,
        "failed to establish all {total_clients} mixed sessions within 30s (got {})",
        srv_sessions.len()
    );
    let rejected_bad = bad_clients.iter().filter(|(_, r)| *r).count();
    assert_eq!(rejected_bad, bad_auth_n);
    drop(bad_clients);

    // 2. Active tick loop: clients send 48-byte Lane 0 input every tick + 32-byte Lane 4 ordered every 6 ticks;
    //    server polls TransportMux, returns 96-byte timestamped snapshots back on Lane 1, echoes Lane 4 ordered,
    //    and records server tick CPU latency.
    let mut tick_lat = LatencyRecorder::with_capacity(ticks);
    let mut by_kind: BTreeMap<_, _> = counts
        .into_iter()
        .map(|(kind, n)| {
            (
                kind,
                EchoStats {
                    fast: LatencyRecorder::with_capacity(ticks * n),
                    ordered: LatencyRecorder::with_capacity(ticks * n / 6),
                    wire_rx: 0,
                    app_rx: 0,
                },
            )
        })
        .collect();
    let mut app_tx_bytes = 0u64;
    let mut app_rx_bytes = 0u64;
    let mut srv_msg_rx = 0u64;
    let mut srv_msg_tx = 0u64;
    let mut churned = 0usize;

    let run_start = Instant::now();
    let mut tick = 0usize;
    let mut next_tick = run_start;
    let mut drain_deadline = None;
    let mut echo_rejected = 0u64;
    loop {
        let wall = Instant::now();
        let now = now_ts();
        let active = tick < ticks && wall >= next_tick;
        if active {
            for (idx, c) in clients.iter_mut().enumerate() {
                if tick == ticks / 2 && idx < churn_n {
                    c.retiring = true;
                }
                if !c.alive || c.retiring {
                    continue;
                }
                let mut input = vec![0x11; 48];
                input[0] = idx as u8;
                input[1] = tick as u8;
                input[2..10].copy_from_slice(&now_ts().as_micros().to_le_bytes());
                if c.driver
                    .try_send(OutboundMessage::fast_input(input, None), now)
                    .is_ok()
                {
                    app_tx_bytes += 48;
                }
                if tick.is_multiple_of(6) {
                    c.planned += 1;
                    let seq = tick as u32;
                    let mut ping = vec![0x22; 32];
                    ping[..4].copy_from_slice(&seq.to_le_bytes());
                    if c.driver
                        .try_send(OutboundMessage::reliable_ordered(ping), now)
                        .is_ok()
                    {
                        c.accepted += 1;
                        c.pending_echo_ts.insert(seq, Instant::now());
                        app_tx_bytes += 32;
                    }
                }
                c.driver.flush(now);
            }
            tick += 1;
            next_tick = run_start + Duration::from_millis(tick as u64 * pace_ms);
            if tick == ticks {
                drain_deadline = Some(next_tick + Duration::from_secs(25));
            }
        }
        let srv_t0 = Instant::now();
        srv_evs.clear();
        let mut outcome = mux.poll(now, &mut srv_evs, PollBudget::default());
        for ev in srv_evs.drain(..) {
            match ev {
                TransportEvent::Message(msg) => {
                    srv_msg_rx += 1;
                    app_rx_bytes += msg.payload.len() as u64;
                    let reply = match msg.lane {
                        Lane::ReliableOrdered => OutboundMessage::reliable_ordered(msg.payload),
                        Lane::UnreliableFast => {
                            let mut snapshot = msg.payload.into_vec();
                            snapshot.resize(96, 0x55);
                            OutboundMessage::fast_snapshot(snapshot, None)
                        }
                        _ => continue,
                    };
                    match mux.try_send(msg.session, reply, now) {
                        Ok(()) => srv_msg_tx += 1,
                        Err(_) if msg.lane == Lane::ReliableOrdered => echo_rejected += 1,
                        Err(_) => {}
                    }
                }
                TransportEvent::Disconnected { session, .. } => {
                    srv_sessions.remove(&session);
                }
                _ => {}
            }
        }
        mux.flush(now);
        if active {
            tick_lat.record(srv_t0.elapsed());
        }
        for c in &mut clients {
            if !c.alive {
                continue;
            }
            cli_evs.clear();
            outcome.merge(
                c.driver
                    .poll_client(now, &mut cli_evs, PollBudget::default()),
            );
            for ev in cli_evs.drain(..) {
                if let ClientTransportEvent::Message { lane, payload, .. } = ev {
                    c.app_rx += payload.len() as u64;
                    let stats = by_kind.get_mut(&c.kind).unwrap();
                    match lane {
                        Lane::ReliableOrdered => {
                            assert_eq!(payload.len(), 32, "unexpected ordered echo size");
                            let seq = u32::from_le_bytes(payload[..4].try_into().unwrap());
                            if let Some(sent_at) = c.pending_echo_ts.remove(&seq) {
                                c.unique_acked += 1;
                                let rtt = sent_at.elapsed();
                                stats.ordered.record(rtt);
                            } else {
                                c.duplicate_acked += 1;
                            }
                        }
                        Lane::UnreliableLatest => {
                            let sent = u64::from_le_bytes(payload[2..10].try_into().unwrap());
                            stats
                                .fast
                                .record(Duration::from_micros(now_ts().as_micros() - sent));
                        }
                        _ => {}
                    }
                }
            }
            // Stop producing work at churn time, but keep polling until every accepted seq settles.
            if c.retiring && c.pending_echo_ts.is_empty() {
                c.capture_bytes(now_ts(), &mut by_kind);
                c.driver.disconnect(DisconnectReason::LocalClose(0));
                c.alive = false;
                churned += 1;
            }
            c.driver.flush(now);
        }
        if let Some(deadline) = drain_deadline
            && wall >= next_tick
        {
            if wall >= deadline || clients.iter().all(|c| c.pending_echo_ts.is_empty()) {
                break;
            }
            wait_for_poll(now, outcome, deadline);
        } else if pace_ms > 0 {
            wait_for_poll(now, outcome, next_tick);
        }
    }
    let run_elapsed = run_start.elapsed();

    // Collect telemetry across all surviving sessions BEFORE teardown!
    let mut total_sw_retransmits = 0u64;
    let mut udp_arq_retransmits = 0u64;
    let mut srv_tel_tx_bytes = 0u64;
    let mut srv_tel_rx_bytes = 0u64;
    for &sid in srv_sessions.keys() {
        if let Some(tel) = mux.telemetry(sid, now_ts()) {
            srv_tel_tx_bytes += tel.tx_bytes;
            srv_tel_rx_bytes += tel.rx_bytes;
            let caps = mux.capabilities(sid).unwrap();
            assert!(caps.obeys_zero_double_arq());
            for (lane, owner) in tel.lanes.iter().zip(caps.reliability_owner) {
                if owner == ReliabilityOwner::Software {
                    udp_arq_retransmits += lane.software_retransmits;
                } else {
                    total_sw_retransmits += lane.software_retransmits;
                }
            }
        }
    }
    assert_eq!(
        total_sw_retransmits, 0,
        "Zero Double-ARQ violated: saw {total_sw_retransmits} software retransmits"
    );

    let planned: u64 = clients.iter().map(|c| c.planned).sum();
    let accepted: u64 = clients.iter().map(|c| c.accepted).sum();
    let rejected = planned - accepted;
    let unique_acked: u64 = clients.iter().map(|c| c.unique_acked).sum();
    let duplicate_acked: u64 = clients.iter().map(|c| c.duplicate_acked).sum();
    let timed_out: usize = clients.iter().map(|c| c.pending_echo_ts.len()).sum();

    // 3. Clean teardown -> assert zero leaked server sessions!
    let now = now_ts();
    for c in &mut clients {
        if c.alive && c.connected {
            c.capture_bytes(now_ts(), &mut by_kind);
            c.driver.disconnect(DisconnectReason::LocalClose(0));
            c.driver.flush(now);
        }
    }
    let close_deadline = Instant::now() + Duration::from_secs(10);
    while !srv_sessions.is_empty() && Instant::now() < close_deadline {
        let now = now_ts();
        srv_evs.clear();
        let mut outcome = mux.poll(now, &mut srv_evs, PollBudget::default());
        for ev in srv_evs.drain(..) {
            if let TransportEvent::Disconnected { session, .. } = ev {
                srv_sessions.remove(&session);
            }
        }
        for c in &mut clients {
            cli_evs.clear();
            outcome.merge(
                c.driver
                    .poll_client(now, &mut cli_evs, PollBudget::default()),
            );
        }
        mux.flush(now);
        wait_for_poll(now, outcome, close_deadline);
    }
    assert_eq!(mux.driver(udp_key).unwrap().active_session_count(), 0);
    let leaked_sessions = srv_sessions.len();
    assert_eq!(
        leaked_sessions, 0,
        "server leaked {leaked_sessions} sessions after teardown"
    );

    let (udp_errors, signaling_errors) = rtc_sig.error_counts();
    println!(
        "Ordered planned={planned} accepted={accepted} rejected={rejected} unique_acked={unique_acked} duplicate_acked={duplicate_acked} timed_out={timed_out} echo_rejected={echo_rejected} udp_errors={udp_errors} signaling_errors={signaling_errors}"
    );
    let stats = tick_lat.stats();
    let total_msgs = srv_msg_rx + srv_msg_tx;
    let run_secs = run_elapsed.as_secs_f64();
    let msgs_per_sec = total_msgs as f64 / if run_secs > 1e-6 { run_secs } else { 1e-6 };

    println!(
        "Handshake ({total_clients} valid + {bad_auth_n} rejected): {:.1} ms",
        hs_elapsed.as_secs_f64() * 1e3
    );
    println!(
        "Server Mux Tick Latency ({ticks} ticks, pace={pace_ms}ms): p50={}, p95={}, p99={}, max={}",
        format_ns(stats.p50_ns),
        format_ns(stats.p95_ns),
        format_ns(stats.p99_ns),
        format_ns(stats.max_ns)
    );
    let mut reports = Vec::new();
    for (kind, connected) in counts {
        let transport = &by_kind[&kind];
        let fast = transport.fast.stats();
        let ordered = transport.ordered.stats();
        let efficiency = transport.app_rx as f64 / transport.wire_rx.max(1) as f64;
        let report = format!(
            r#"{{"transport":"{kind:?}","connected":{connected},"fast_rx":{},"fast_p50_ns":{},"fast_p99_ns":{},"ordered_p50_ns":{},"ordered_p99_ns":{},"wire_rx_bytes":{},"wire_efficiency":{efficiency:.5}}}"#,
            fast.samples,
            fast.p50_ns,
            fast.p99_ns,
            ordered.p50_ns,
            ordered.p99_ns,
            transport.wire_rx
        );
        println!("{report}");
        reports.push(report);
    }
    let transports = reports.join(",");
    println!(
        "Throughput: {total_msgs} msgs in {:.2}s ({:.0} msg/s)",
        run_elapsed.as_secs_f64(),
        msgs_per_sec
    );
    println!(
        "Telemetry bytes (surviving): srv_tx={srv_tel_tx_bytes} B, srv_rx={srv_tel_rx_bytes} B (client app_tx={app_tx_bytes} B, srv app_rx={app_rx_bytes} B)"
    );
    println!(
        "Invariants: udp_arq_retransmits={udp_arq_retransmits} software_retransmits={total_sw_retransmits} (Zero Double-ARQ PASS), leaked_sessions={leaked_sessions} (PASS), churned={churned}"
    );

    let json = format!(
        "{{\n  \"total_clients\": {total_clients},\n  \"udp\": {udp_n},\n  \"transports\": [{transports}],\n  \"quic\": {quic_n},\n  \"ws\": {ws_n},\n  \"webrtc\": {webrtc_n},\n  \"bad_auth_rejected\": {rejected_bad},\n  \"churned\": {churned},\n  \"ticks\": {ticks},\n  \"handshake_ms\": {:.3},\n  \"tick_p50_ns\": {:.3},\n  \"tick_p95_ns\": {:.3},\n  \"tick_p99_ns\": {:.3},\n  \"tick_max_ns\": {:.3},\n  \"msgs_per_sec\": {:.1},\n  \"pace_ms\": {pace_ms},\n  \"elapsed_s\": {run_secs},\n  \"planned\": {planned},\n  \"accepted\": {accepted},\n  \"rejected\": {rejected},\n  \"unique_acked\": {unique_acked},\n  \"duplicate_acked\": {duplicate_acked},\n  \"timed_out\": {timed_out},\n  \"echo_rejected\": {echo_rejected},\n  \"udp_errors\": {udp_errors},\n  \"signaling_errors\": {signaling_errors},\n  \"udp_arq_retransmits\": {udp_arq_retransmits},\n  \"software_retransmits\": {total_sw_retransmits},\n  \"leaked_sessions\": {leaked_sessions}\n}}\n",
        hs_elapsed.as_secs_f64() * 1e3,
        stats.p50_ns,
        stats.p95_ns,
        stats.p99_ns,
        stats.max_ns,
        msgs_per_sec,
    );
    write_report(json_out, &json);
    assert!(stats.samples > 0 && unique_acked > 0, "no samples");
    assert_eq!(timed_out, 0, "unacknowledged sequences");
    assert_eq!(planned, unique_acked, "ordered delivery incomplete");
    assert_eq!(
        (duplicate_acked, echo_rejected, udp_errors, signaling_errors),
        (0, 0, 0, 0)
    );
}

struct RoomLoad {
    entities: usize,
    ticks: usize,
    pace_ms: u64,
    parallel_threads: usize,
    churn: usize,
}

struct Pulse(u64);

impl AppMessage for Pulse {
    const ID: u16 = 1;
    const LANE: Lane = Lane::ReliableOrdered;
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.0.to_le_bytes());
        Ok(())
    }
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self(u64::from_le_bytes(
            bytes.try_into().map_err(|_| DecodeError::SchemaMismatch)?,
        )))
    }
}

struct RoomPeer {
    kind: TransportKind,
    room: ClientRoom<ClientDriver>,
    closed: bool,
    spawns: usize,
    despawns: usize,
    updates: usize,
    pulses: usize,
}

impl RoomPeer {
    fn poll(&mut self, now: Timestamp, events: &mut Vec<ClientRoomEvent>) -> PollOutcome {
        let outcome = self.room.poll(now, PollBudget::default(), events);
        for event in events.drain(..) {
            match event {
                ClientRoomEvent::Connected { .. } => self.room.signal_in_game().unwrap(),
                ClientRoomEvent::Disconnected { reason } => assert!(
                    self.closed,
                    "unexpected {:?} disconnect: {reason:?}",
                    self.kind
                ),
                ClientRoomEvent::EntitySpawned { .. } => self.spawns += 1,
                ClientRoomEvent::EntityDespawned { .. } => self.despawns += 1,
                ClientRoomEvent::ComponentUpdated { .. } => self.updates += 1,
                ClientRoomEvent::AppMessageReceived { lane, payload } => {
                    let Pulse(seq) = decode_typed_app_message(lane, &payload).unwrap();
                    assert_eq!(seq, self.pulses as u64);
                    self.pulses += 1;
                }
                _ => {}
            }
        }
        self.room.driver_mut().flush(now);
        outcome
    }

    fn close(&mut self, now: Timestamp) {
        self.room
            .driver_mut()
            .disconnect(DisconnectReason::LocalClose(0));
        self.room.driver_mut().flush(now);
        self.closed = true;
    }
}

fn rss_kib() -> Option<u64> {
    // VmRSS is already in KiB, including on Linux hosts with non-4 KiB pages.
    if !cfg!(target_os = "linux") {
        return None;
    }
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn run_room(
    load: RoomLoad,
    mux: TransportMux,
    drivers: Vec<(TransportKind, ClientDriver)>,
    mut probes: Probes,
    now_ts: impl Fn() -> Timestamp,
) -> (ServerRoom, String) {
    let RoomLoad {
        entities,
        ticks,
        pace_ms,
        parallel_threads,
        churn,
    } = load;
    assert!(entities > 0 && entities <= u16::MAX as usize);
    static FIELDS: [FieldDesc; 2] = [
        FieldDesc::new(
            "x",
            FieldKind::BoundedU32 {
                min: 0,
                max: 131_071,
            },
        )
        .with_view(ViewMask::PUBLIC),
        FieldDesc::new("z", FieldKind::BoundedU32 { min: 0, max: 63 }).with_view(ViewMask::PUBLIC),
    ];
    let schema = ComponentSchema::new("Position", 1, &FIELDS).unwrap();
    let component = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();
    let mut server = ServerRoom::new(
        schemas.clone(),
        ServerRoomConfig {
            parallel_peer_threshold: 2,
            parallel_max_threads: parallel_threads,
            ..ServerRoomConfig::default()
        },
    );
    *server.mux_mut() = mux;
    let mut peers: Vec<_> = drivers
        .into_iter()
        .map(|(kind, driver)| RoomPeer {
            kind,
            room: ClientRoom::new(driver, schemas.clone(), ClientRoomConfig::default()),
            closed: false,
            spawns: 0,
            despawns: 0,
            updates: 0,
            pulses: 0,
        })
        .collect();
    let count = peers.len();
    let budget = PollBudget {
        max_events: 4096,
        max_bytes: 4 * 1024 * 1024,
    };
    let mut server_events = Vec::new();
    let mut client_events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = now_ts();
        server_events.clear();
        let mut outcome = server.poll(now, budget, &mut server_events);
        for peer in &mut peers {
            outcome.merge(peer.poll(now, &mut client_events));
        }
        outcome.merge(poll_probes(&mut probes, now));
        if server.in_game_peer_count() == count
            && peers.iter().all(|p| p.room.stage() == PeerStage::InGame)
            && probes.iter().all(|(_, rejected)| *rejected)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "InGame handshake timeout: {}/{count}",
            server.in_game_peer_count()
        );
        wait_for_poll(now, outcome, deadline);
    }
    assert_eq!(server.peer_count(), count);
    let rejected = probes.len();
    drop(probes);

    let keys: Vec<_> = (1..=entities as u64)
        .map(|id| EntityKey::new(NetworkEntityId::new(id).unwrap(), 0))
        .collect();
    let mut grid = SpatialGridInterest::new(SpatialGridConfig {
        cell_size: 16,
        max_entities: entities,
        max_query_cells: 128,
    })
    .unwrap();
    let interest = DualRadiusInterest::new(18 * 18, 22 * 22);
    let rates = DistanceSendRatePolicy {
        near_dist_sq: 36,
        mid_dist_sq: 144,
        mid_interval_ticks: 2,
        far_interval_ticks: 4,
    };
    let mut hits = Vec::new();
    let mut latency = LatencyRecorder::with_capacity(ticks);
    let mut pulses = 0;
    let mut churned = 0;
    let mut tick = 0;
    let start_rss = rss_kib();
    let mut next_tick = Instant::now();
    let mut deadline = next_tick + Duration::from_secs(10);
    // Warm up through the first spawn ACK and state update on *every* transport.
    // Repeat state packing while waiting so a lost fast datagram cannot stall startup.
    let mut warming = true;
    loop {
        let now = now_ts();
        let due = Instant::now() >= next_tick && tick < ticks;
        let current = CompletedTick(if warming { 0 } else { tick as u64 + 1 });
        if due && !warming {
            if tick == ticks / 2 {
                for peer in peers.iter_mut().take(churn) {
                    peer.close(now);
                    churned += 1;
                }
            }
            for peer in peers.iter_mut().filter(|p| !p.closed) {
                peer.room
                    .send_input(current, &current.get().to_le_bytes())
                    .unwrap();
                peer.room.driver_mut().flush(now);
            }
        }
        let start = Instant::now();
        server_events.clear();
        let mut outcome = server.poll(now, budget, &mut server_events);
        if due {
            if pulses == 0 || (!warming && tick.is_multiple_of(30)) {
                server
                    .broadcast_typed_app_message(&Pulse(pulses), None, |_, result| result.unwrap())
                    .unwrap();
                pulses += 1;
            }
            // A moving row passes fixed observers. Groups also leave and re-enter on Z.
            for (i, &entity) in keys.iter().enumerate() {
                let x = (2 * i + current.get() as usize) % (2 * entities);
                let z = if i.is_multiple_of(4) && (tick / 8) % 2 == 1 {
                    32
                } else {
                    0
                };
                grid.upsert_entity(entity, SpatialPos::xz(x as i64, z))
                    .unwrap();
                server
                    .upsert_component(entity, component, current, &[x as u32, z as u32], false)
                    .unwrap();
            }
            server
                .broadcast_tick_with_interest(
                    current,
                    now,
                    |_, peer, scope, priority, visible, candidates| {
                        let center = SpatialPos::xz((2 * (peer.0 as usize % entities)) as i64, 0);
                        grid.query_hysteresis_into(center, &interest, scope, &mut hits)
                            .unwrap();
                        for &(entity, distance) in &hits {
                            visible.push((entity, ViewMask::PUBLIC));
                            priority.set_min_send_interval(
                                entity,
                                component,
                                rates.interval_for_dist_sq(distance),
                            );
                            candidates.push(PriorityCandidate {
                                entity,
                                component,
                                view: ViewMask::PUBLIC,
                                base_relevance: 2000,
                                spawn_gen: 0,
                            });
                        }
                    },
                    &mut NoopTelemetrySink,
                )
                .unwrap();
            if warming {
                next_tick = start + Duration::from_millis(4);
            } else {
                latency.record(start.elapsed());
                tick += 1;
                next_tick += Duration::from_millis(pace_ms);
                deadline = next_tick + Duration::from_secs(10);
            }
        }
        for peer in &mut peers {
            outcome.merge(peer.poll(now, &mut client_events));
        }
        if warming
            && peers
                .iter()
                .all(|p| p.spawns > 0 && p.updates > 0 && p.pulses > 0)
        {
            warming = false;
            next_tick = Instant::now();
        }
        if tick == ticks
            && server.peer_count() == count - churned
            && peers
                .iter()
                .all(|p| p.closed || p.pulses == pulses as usize)
            && Instant::now() >= next_tick
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "room stalled at tick {tick}, warming={warming}"
        );
        wait_for_poll(
            now,
            outcome,
            if tick == ticks { deadline } else { next_tick },
        );
    }

    let mut connected = BTreeMap::new();
    for peer in &peers {
        *connected.entry(peer.kind).or_insert(0usize) += 1;
    }
    let connected = connected
        .into_iter()
        .map(|(kind, n)| format!(r#""{kind:?}": {n}"#))
        .collect::<Vec<_>>()
        .join(", ");
    let in_game_peers = server.in_game_peer_count();
    assert_eq!(in_game_peers, count - churned);
    let end_rss = rss_kib();
    let stats = latency.stats();
    assert_eq!(stats.samples, ticks);
    let total = |metric: fn(&RoomPeer) -> usize| peers.iter().map(metric).sum::<usize>();
    let spawns = total(|p| p.spawns);
    let despawns = total(|p| p.despawns);
    let updates = total(|p| p.updates);
    let messages = total(|p| p.pulses);
    let now = now_ts();
    for peer in peers.iter_mut().filter(|p| !p.closed) {
        peer.close(now);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.peer_count() > 0 && Instant::now() < deadline {
        let now = now_ts();
        server_events.clear();
        let mut outcome = server.poll(now, budget, &mut server_events);
        for peer in &mut peers {
            outcome.merge(peer.poll(now, &mut client_events));
        }
        wait_for_poll(now, outcome, deadline);
    }
    let leaked = server.peer_count();
    assert_eq!(leaked, 0, "leaked room sessions");
    let rss = |v: Option<u64>| v.map_or_else(|| "null".to_string(), |n| n.to_string());
    let report = format!(
        r#"{{
  "connected": {{{connected}}},
  "total_clients": {count}, "entities": {entities}, "ticks": {ticks}, "parallel_threads": {parallel_threads},
  "server_tick_p50_ms": {:.6}, "server_tick_p95_ms": {:.6}, "server_tick_p99_ms": {:.6},
  "in_game_peers": {in_game_peers}, "total_component_updates_received": {updates},
  "total_spawns": {spawns}, "total_despawns": {despawns}, "app_messages_received": {messages},
  "rss_start_kib": {}, "rss_end_kib": {},
  "bad_auth_rejected": {rejected}, "churned": {churned}, "leaked_sessions": {leaked}
}}"#,
        stats.p50_ns / 1e6,
        stats.p95_ns / 1e6,
        stats.p99_ns / 1e6,
        rss(start_rss),
        rss(end_rss)
    );
    (server, report)
}

#[test]
fn room_workload_exercises_aoi_and_churn() {
    use reelback_core::{InMemoryConfig, InMemoryServerDriver};
    // All 64 players and 8 probes reserve a slot before the first admission poll.
    let config = InMemoryConfig {
        max_sessions: 64 + 8,
        ..Default::default()
    };
    let driver = InMemoryServerDriver::new(config, TokenAuth { next_peer: 1 });
    let connector = driver.connector();
    let mut mux = TransportMux::new();
    mux.mount(driver);
    let probes = (0..8)
        .map(|_| {
            (
                Box::new(connector.connect_local_client(b"BAD".to_vec())) as ClientDriver,
                false,
            )
        })
        .collect();
    let drivers = (0..64)
        .map(|_| {
            (
                TransportKind::Memory,
                Box::new(connector.connect_local_client(b"LOADGEN:local".to_vec())) as ClientDriver,
            )
        })
        .collect();
    let start = Instant::now();
    let (_, report) = run_room(
        RoomLoad {
            entities: 128,
            ticks: 120,
            pace_ms: 0,
            parallel_threads: 4,
            churn: 4,
        },
        mux,
        drivers,
        probes,
        || Timestamp::from_micros(start.elapsed().as_micros() as u64),
    );
    assert!(!report.contains(r#""total_despawns": 0"#));
    assert!(report.contains(r#""in_game_peers": 60"#));
    assert!(report.contains(r#""bad_auth_rejected": 8"#));
}
