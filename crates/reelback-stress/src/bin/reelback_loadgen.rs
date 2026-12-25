//! Real Multi-Transport Mixed Load & Soak Benchmark Generator (`reelback_loadgen`).
//!
//! Hosts ONE unified `TransportMux` server running real `WebTransport` (QUIC), `WebSocket` (TCP),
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
    AuthHook, DisconnectReason, Lane, OutboundMessage, PeerId, PollBudget, SessionId, Timestamp,
    TransportDriver, TransportEvent, TransportMux,
};
use reelback_stress::webrtc_udp::{UdpWebRtcClientAdapter, UdpWebRtcServerAdapter};
use reelback_stress::{LatencyRecorder, format_ns};
use reelback_webrtc::WebRtcConfig;
use reelback_webtransport_native::{
    ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
    WebTransportServerDriver,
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

enum ClientDriver {
    Quic(WebTransportClientDriver),
    Ws(WebSocketClientDriver),
    WebRtc(Box<UdpWebRtcClientAdapter>),
}

impl ClientDriver {
    fn as_driver_mut(&mut self) -> &mut dyn TransportDriver {
        match self {
            Self::Quic(d) => d,
            Self::Ws(d) => d,
            Self::WebRtc(d) => d.as_mut(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransportKind {
    Quic,
    Ws,
    WebRtc,
}

struct ClientState {
    kind: TransportKind,
    driver: ClientDriver,
    sid: Option<SessionId>,
    connected: bool,
    alive: bool,
    fast_rx: u64,
    ordered_sent: u64,
    ordered_echoed: u64,
    pending_echo_ts: BTreeMap<u32, Instant>,
}

fn main() {
    let mut quic_n = 24usize;
    let mut ws_n = 20usize;
    let mut webrtc_n = 20usize;
    let mut bad_auth_n = 9usize;
    let mut churn_n = 6usize;
    let mut ticks = 180usize;
    let mut pace_ms = 0u64;
    let mut json_out: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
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

    let total_clients = quic_n + ws_n + webrtc_n;
    println!(
        "=== Reelback Real Multi-Transport LoadGen: {total_clients} clients ({quic_n} QUIC + {ws_n} WS + {webrtc_n} WebRTC), {bad_auth_n} auth-reject probes, {churn_n} churn, {ticks} ticks ==="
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
        UdpWebRtcServerAdapter::bind_loopback(rtc_cfg, TokenAuth { next_peer: 20_000 }).unwrap();

    let mut mux = TransportMux::new();
    mux.add_driver(Box::new(wt_srv));
    mux.add_driver(Box::new(ws_srv));
    mux.add_driver(Box::new(rtc_srv));

    let t0 = Instant::now();
    let now_ts = || Timestamp::from_micros(t0.elapsed().as_micros().max(1) as u64);

    let mut clients = Vec::with_capacity(total_clients);
    for i in 0..quic_n {
        let d = WebTransportClientDriver::connect(
            wt_url.clone(),
            ClientTlsConfig::ServerCertificateHashes(vec![wt_hash]),
            format!("LOADGEN:quic:{i}").into_bytes(),
            wt_cfg,
            rt.handle(),
        )
        .unwrap();
        clients.push(ClientState {
            kind: TransportKind::Quic,
            driver: ClientDriver::Quic(d),
            sid: None,
            connected: false,
            alive: true,
            fast_rx: 0,
            ordered_sent: 0,
            ordered_echoed: 0,
            pending_echo_ts: BTreeMap::new(),
        });
    }
    for i in 0..ws_n {
        let d = WebSocketClientDriver::connect(
            ws_url.clone(),
            format!("LOADGEN:ws:{i}").into_bytes(),
            ws_cfg,
            rt.handle(),
        )
        .unwrap();
        clients.push(ClientState {
            kind: TransportKind::Ws,
            driver: ClientDriver::Ws(d),
            sid: None,
            connected: false,
            alive: true,
            fast_rx: 0,
            ordered_sent: 0,
            ordered_echoed: 0,
            pending_echo_ts: BTreeMap::new(),
        });
    }
    for i in 0..webrtc_n {
        let (d, _) = UdpWebRtcClientAdapter::connect_loopback(
            rtc_cfg,
            format!("LOADGEN:rtc:{i}").into_bytes(),
            &rtc_sig,
            now_ts(),
        )
        .unwrap();
        clients.push(ClientState {
            kind: TransportKind::WebRtc,
            driver: ClientDriver::WebRtc(Box::new(d)),
            sid: None,
            connected: false,
            alive: true,
            fast_rx: 0,
            ordered_sent: 0,
            ordered_echoed: 0,
            pending_echo_ts: BTreeMap::new(),
        });
    }

    let mut bad_clients: Vec<(ClientDriver, bool)> = Vec::with_capacity(bad_auth_n);
    for i in 0..bad_auth_n {
        let drv = match i % 3 {
            0 => ClientDriver::Quic(
                WebTransportClientDriver::connect(
                    wt_url.clone(),
                    ClientTlsConfig::ServerCertificateHashes(vec![wt_hash]),
                    b"FORGED".to_vec(),
                    wt_cfg,
                    rt.handle(),
                )
                .unwrap(),
            ),
            1 => ClientDriver::Ws(
                WebSocketClientDriver::connect(
                    ws_url.clone(),
                    b"FORGED".to_vec(),
                    ws_cfg,
                    rt.handle(),
                )
                .unwrap(),
            ),
            _ => {
                let (d, _) = UdpWebRtcClientAdapter::connect_loopback(
                    rtc_cfg,
                    b"FORGED".to_vec(),
                    &rtc_sig,
                    now_ts(),
                )
                .unwrap();
                ClientDriver::WebRtc(Box::new(d))
            }
        };
        bad_clients.push((drv, false));
    }

    let mut srv_sessions: BTreeMap<SessionId, u64> = BTreeMap::new();
    let mut srv_evs = Vec::new();
    let mut cli_evs = Vec::new();

    // 1. Handshake phase.
    let hs_start = Instant::now();
    let hs_deadline = hs_start + Duration::from_secs(30);
    while Instant::now() < hs_deadline {
        let now = now_ts();
        srv_evs.clear();
        let _ = mux.poll(now, &mut srv_evs, PollBudget::default());
        for ev in srv_evs.drain(..) {
            if let TransportEvent::Connected { session, .. } = ev {
                srv_sessions.insert(session, 0);
            }
        }
        mux.flush(now);
        for c in &mut clients {
            cli_evs.clear();
            let _ = c
                .driver
                .as_driver_mut()
                .poll(now, &mut cli_evs, PollBudget::default());
            for ev in cli_evs.drain(..) {
                if let TransportEvent::Connected { session, .. } = ev {
                    c.sid = Some(session);
                    c.connected = true;
                }
            }
            c.driver.as_driver_mut().flush(now);
        }
        for (bad, rej) in &mut bad_clients {
            if *rej {
                continue;
            }
            cli_evs.clear();
            let _ = bad
                .as_driver_mut()
                .poll(now, &mut cli_evs, PollBudget::default());
            if cli_evs.iter().any(|e| {
                matches!(
                    e,
                    TransportEvent::Disconnected {
                        reason: DisconnectReason::AuthRejected(403),
                        ..
                    }
                )
            }) {
                *rej = true;
            }
            bad.as_driver_mut().flush(now);
        }
        if clients.iter().all(|c| c.connected)
            && srv_sessions.len() == total_clients
            && bad_clients.iter().all(|(_, r)| *r)
        {
            break;
        }
        std::thread::yield_now();
    }
    let hs_elapsed = hs_start.elapsed();
    assert_eq!(
        srv_sessions.len(),
        total_clients,
        "failed to establish all {total_clients} mixed sessions within 30s (got {})",
        srv_sessions.len()
    );
    let rejected_bad = bad_clients.iter().filter(|(_, r)| *r).count();
    assert_eq!(rejected_bad, bad_auth_n);
    drop(bad_clients);

    // 2. Active tick loop: clients send 48-byte Lane 0 input every tick + 32-byte Lane 2 ordered every 6 ticks;
    //    server polls TransportMux, broadcasts 96-byte snapshots back on Lane 0, echoes Lane 2 ordered,
    //    and records server tick CPU latency.
    let mut tick_lat = LatencyRecorder::with_capacity(ticks);
    let mut quic_rtt = LatencyRecorder::with_capacity(ticks * quic_n.max(1));
    let mut ws_rtt = LatencyRecorder::with_capacity(ticks * ws_n.max(1));
    let mut webrtc_rtt = LatencyRecorder::with_capacity(ticks * webrtc_n.max(1));
    let mut app_tx_bytes = 0u64;
    let mut app_rx_bytes = 0u64;
    let mut srv_msg_rx = 0u64;
    let mut srv_msg_tx = 0u64;
    let mut churned = 0usize;

    let run_start = Instant::now();
    for t in 0..ticks {
        let tick_wall_start = Instant::now();
        let now = now_ts();
        for (idx, c) in clients.iter_mut().enumerate() {
            if !c.alive {
                continue;
            }
            if t == ticks / 2 && churned < churn_n && idx % 5 == 0 {
                if let Some(sid) = c.sid {
                    c.driver
                        .as_driver_mut()
                        .disconnect(sid, DisconnectReason::LocalClose(0));
                    c.driver.as_driver_mut().flush(now);
                }
                c.alive = false;
                churned += 1;
                continue;
            }
            if let Some(sid) = c.sid {
                let mut fast_buf = vec![0x11u8; 48];
                fast_buf[0] = (idx & 0xFF) as u8;
                fast_buf[1] = (t & 0xFF) as u8;
                if c.driver
                    .as_driver_mut()
                    .try_send(sid, OutboundMessage::fast_input(fast_buf, None))
                    .is_ok()
                {
                    app_tx_bytes += 48;
                }
                if t % 6 == 0 {
                    let seq = t as u32;
                    let mut ord_buf = vec![0x22u8; 32];
                    ord_buf[0..4].copy_from_slice(&seq.to_le_bytes());
                    if c.driver
                        .as_driver_mut()
                        .try_send(sid, OutboundMessage::reliable_ordered(ord_buf))
                        .is_ok()
                    {
                        app_tx_bytes += 32;
                        c.ordered_sent += 1;
                        c.pending_echo_ts.insert(seq, Instant::now());
                    }
                }
                c.driver.as_driver_mut().flush(now);
            }
        }

        // Measure pure server `TransportMux` poll + dispatch + broadcast + flush latency!
        let srv_t0 = Instant::now();
        srv_evs.clear();
        let _ = mux.poll(now, &mut srv_evs, PollBudget::default());
        for ev in srv_evs.drain(..) {
            match ev {
                TransportEvent::Message(msg) => {
                    srv_msg_rx += 1;
                    app_rx_bytes += msg.payload.len() as u64;
                    if msg.lane == Lane::ReliableOrdered
                        && mux
                            .try_send(msg.session, OutboundMessage::reliable_ordered(msg.payload))
                            .is_ok()
                    {
                        srv_msg_tx += 1;
                    }
                }
                TransportEvent::Disconnected { session, .. } => {
                    srv_sessions.remove(&session);
                }
                _ => {}
            }
        }
        // Server broadcasts 96-byte state snapshot to every active session.
        let active_sids: Vec<SessionId> = srv_sessions.keys().copied().collect();
        for sid in active_sids {
            if mux
                .try_send(sid, OutboundMessage::fast_snapshot(vec![0x55u8; 96], None))
                .is_ok()
            {
                srv_msg_tx += 1;
            }
        }
        mux.flush(now);
        tick_lat.record(srv_t0.elapsed());

        for c in &mut clients {
            if !c.alive {
                continue;
            }
            cli_evs.clear();
            let _ = c
                .driver
                .as_driver_mut()
                .poll(now, &mut cli_evs, PollBudget::default());
            for ev in cli_evs.drain(..) {
                if let TransportEvent::Message(m) = ev {
                    match m.lane {
                        Lane::ReliableOrdered => {
                            c.ordered_echoed += 1;
                            if m.payload.len() >= 4 {
                                let seq = u32::from_le_bytes(m.payload[0..4].try_into().unwrap());
                                if let Some(sent_at) = c.pending_echo_ts.remove(&seq) {
                                    let rtt = sent_at.elapsed();
                                    match c.kind {
                                        TransportKind::Quic => quic_rtt.record(rtt),
                                        TransportKind::Ws => ws_rtt.record(rtt),
                                        TransportKind::WebRtc => webrtc_rtt.record(rtt),
                                    }
                                }
                            }
                        }
                        Lane::UnreliableFast => c.fast_rx += 1,
                        Lane::ReliableBulk => {}
                    }
                }
            }
            c.driver.as_driver_mut().flush(now);
        }

        if pace_ms > 0 {
            let target = Duration::from_millis(pace_ms);
            while tick_wall_start.elapsed() < target {
                let now_p = now_ts();
                srv_evs.clear();
                let _ = mux.poll(now_p, &mut srv_evs, PollBudget::default());
                for ev in srv_evs.drain(..) {
                    match ev {
                        TransportEvent::Message(msg) => {
                            srv_msg_rx += 1;
                            app_rx_bytes += msg.payload.len() as u64;
                            if msg.lane == Lane::ReliableOrdered
                                && mux
                                    .try_send(
                                        msg.session,
                                        OutboundMessage::reliable_ordered(msg.payload),
                                    )
                                    .is_ok()
                            {
                                srv_msg_tx += 1;
                            }
                        }
                        TransportEvent::Disconnected { session, .. } => {
                            srv_sessions.remove(&session);
                        }
                        _ => {}
                    }
                }
                mux.flush(now_p);
                for c in &mut clients {
                    if !c.alive {
                        continue;
                    }
                    cli_evs.clear();
                    let _ =
                        c.driver
                            .as_driver_mut()
                            .poll(now_p, &mut cli_evs, PollBudget::default());
                    for ev in cli_evs.drain(..) {
                        if let TransportEvent::Message(m) = ev {
                            match m.lane {
                                Lane::ReliableOrdered => {
                                    c.ordered_echoed += 1;
                                    if m.payload.len() >= 4 {
                                        let seq =
                                            u32::from_le_bytes(m.payload[0..4].try_into().unwrap());
                                        if let Some(sent_at) = c.pending_echo_ts.remove(&seq) {
                                            let rtt = sent_at.elapsed();
                                            match c.kind {
                                                TransportKind::Quic => quic_rtt.record(rtt),
                                                TransportKind::Ws => ws_rtt.record(rtt),
                                                TransportKind::WebRtc => webrtc_rtt.record(rtt),
                                            }
                                        }
                                    }
                                }
                                Lane::UnreliableFast => c.fast_rx += 1,
                                Lane::ReliableBulk => {}
                            }
                        }
                    }
                    c.driver.as_driver_mut().flush(now_p);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        } else {
            std::thread::yield_now();
        }
    }

    // Drain remaining ordered echoes (generous 25s ceiling for impaired netem links).
    let drain_deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < drain_deadline {
        let now = now_ts();
        srv_evs.clear();
        let _ = mux.poll(now, &mut srv_evs, PollBudget::default());
        for ev in srv_evs.drain(..) {
            match ev {
                TransportEvent::Message(msg) if msg.lane == Lane::ReliableOrdered => {
                    let _ =
                        mux.try_send(msg.session, OutboundMessage::reliable_ordered(msg.payload));
                }
                TransportEvent::Disconnected { session, .. } => {
                    srv_sessions.remove(&session);
                }
                _ => {}
            }
        }
        mux.flush(now);
        for c in &mut clients {
            if !c.alive {
                continue;
            }
            cli_evs.clear();
            let _ = c
                .driver
                .as_driver_mut()
                .poll(now, &mut cli_evs, PollBudget::default());
            for ev in cli_evs.drain(..) {
                if let TransportEvent::Message(m) = ev {
                    match m.lane {
                        Lane::ReliableOrdered => {
                            c.ordered_echoed += 1;
                            if m.payload.len() >= 4 {
                                let seq = u32::from_le_bytes(m.payload[0..4].try_into().unwrap());
                                if let Some(sent_at) = c.pending_echo_ts.remove(&seq) {
                                    let rtt = sent_at.elapsed();
                                    match c.kind {
                                        TransportKind::Quic => quic_rtt.record(rtt),
                                        TransportKind::Ws => ws_rtt.record(rtt),
                                        TransportKind::WebRtc => webrtc_rtt.record(rtt),
                                    }
                                }
                            }
                        }
                        Lane::UnreliableFast => c.fast_rx += 1,
                        Lane::ReliableBulk => {}
                    }
                }
            }
            c.driver.as_driver_mut().flush(now);
        }
        if clients
            .iter()
            .filter(|c| c.alive)
            .all(|c| c.ordered_echoed >= c.ordered_sent)
        {
            break;
        }
        std::thread::yield_now();
    }
    let run_elapsed = run_start.elapsed();

    // Collect telemetry across all surviving sessions BEFORE teardown!
    let mut total_sw_retransmits = 0u64;
    let mut srv_tel_tx_bytes = 0u64;
    let mut srv_tel_rx_bytes = 0u64;
    for &sid in srv_sessions.keys() {
        if let Some(tel) = mux.telemetry(sid) {
            srv_tel_tx_bytes += tel.tx_bytes;
            srv_tel_rx_bytes += tel.rx_bytes;
            for lane in &tel.lanes {
                total_sw_retransmits += lane.software_retransmits;
            }
        }
    }
    assert_eq!(
        total_sw_retransmits, 0,
        "Zero Double-ARQ violated: saw {total_sw_retransmits} software retransmits"
    );

    let ordered_sent_total: u64 = clients
        .iter()
        .filter(|c| c.alive)
        .map(|c| c.ordered_sent)
        .sum();
    let ordered_echo_total: u64 = clients
        .iter()
        .filter(|c| c.alive)
        .map(|c| c.ordered_echoed)
        .sum();
    assert_eq!(
        ordered_echo_total, ordered_sent_total,
        "missed ReliableOrdered echoes ({ordered_echo_total}/{ordered_sent_total})"
    );

    // 3. Clean teardown -> assert zero leaked server sessions!
    let now = now_ts();
    for c in &mut clients {
        if c.alive
            && let Some(sid) = c.sid
        {
            c.driver
                .as_driver_mut()
                .disconnect(sid, DisconnectReason::LocalClose(0));
            c.driver.as_driver_mut().flush(now);
        }
    }
    let close_deadline = Instant::now() + Duration::from_secs(10);
    while !srv_sessions.is_empty() && Instant::now() < close_deadline {
        let now = now_ts();
        srv_evs.clear();
        let _ = mux.poll(now, &mut srv_evs, PollBudget::default());
        for ev in srv_evs.drain(..) {
            if let TransportEvent::Disconnected { session, .. } = ev {
                srv_sessions.remove(&session);
            }
        }
        for c in &mut clients {
            cli_evs.clear();
            let _ = c
                .driver
                .as_driver_mut()
                .poll(now, &mut cli_evs, PollBudget::default());
        }
        std::thread::yield_now();
    }
    let leaked_sessions = srv_sessions.len();
    assert_eq!(
        leaked_sessions, 0,
        "server leaked {leaked_sessions} sessions after teardown"
    );

    let stats = tick_lat.stats();
    let total_msgs = srv_msg_rx + srv_msg_tx;
    let run_secs = run_elapsed.as_secs_f64();
    let msgs_per_sec = total_msgs as f64 / if run_secs > 1e-6 { run_secs } else { 1e-6 };

    let q_rtt = quic_rtt.stats();
    let w_rtt = ws_rtt.stats();
    let r_rtt = webrtc_rtt.stats();
    let fast_rx_by = |k: TransportKind| -> u64 {
        clients
            .iter()
            .filter(|c| c.alive && c.kind == k)
            .map(|c| c.fast_rx)
            .sum()
    };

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
    println!(
        "Per-Transport Ordered RTT: QUIC(p50={}, p99={}, fast_rx={}) | WS(p50={}, p99={}, fast_rx={}) | WebRTC(p50={}, p99={}, fast_rx={})",
        format_ns(q_rtt.p50_ns),
        format_ns(q_rtt.p99_ns),
        fast_rx_by(TransportKind::Quic),
        format_ns(w_rtt.p50_ns),
        format_ns(w_rtt.p99_ns),
        fast_rx_by(TransportKind::Ws),
        format_ns(r_rtt.p50_ns),
        format_ns(r_rtt.p99_ns),
        fast_rx_by(TransportKind::WebRtc),
    );
    println!(
        "Throughput: {total_msgs} msgs in {:.2}s ({:.0} msg/s) | Ordered echoes: {ordered_echo_total}/{ordered_sent_total} (100%)",
        run_elapsed.as_secs_f64(),
        msgs_per_sec
    );
    println!(
        "Telemetry bytes (surviving): srv_tx={srv_tel_tx_bytes} B, srv_rx={srv_tel_rx_bytes} B (client app_tx={app_tx_bytes} B, srv app_rx={app_rx_bytes} B)"
    );
    println!(
        "Invariants: software_retransmits={total_sw_retransmits} (Zero Double-ARQ PASS), leaked_sessions={leaked_sessions} (PASS), churned={churned}"
    );

    if let Some(path) = json_out {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let json = format!(
            "{{\n  \"total_clients\": {total_clients},\n  \"quic\": {quic_n},\n  \"ws\": {ws_n},\n  \"webrtc\": {webrtc_n},\n  \"bad_auth_rejected\": {rejected_bad},\n  \"churned\": {churned},\n  \"ticks\": {ticks},\n  \"handshake_ms\": {:.3},\n  \"tick_p50_ns\": {:.3},\n  \"tick_p95_ns\": {:.3},\n  \"tick_p99_ns\": {:.3},\n  \"tick_max_ns\": {:.3},\n  \"msgs_per_sec\": {:.1},\n  \"ordered_echoed\": {ordered_echo_total},\n  \"ordered_sent\": {ordered_sent_total},\n  \"software_retransmits\": {total_sw_retransmits},\n  \"leaked_sessions\": {leaked_sessions}\n}}\n",
            hs_elapsed.as_secs_f64() * 1e3,
            stats.p50_ns,
            stats.p95_ns,
            stats.p99_ns,
            stats.max_ns,
            msgs_per_sec,
        );
        fs::write(&path, json).expect("write loadgen json");
        println!("Wrote loadgen JSON report -> {}", path.display());
    }
}
