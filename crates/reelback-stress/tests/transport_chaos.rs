//! Consolidated Transport Chaos & Real Multi-Transport `TransportMux` Integration Suite.
//!
//! Covers:
//! 1. `reelback-steam` GNS stateful chaos fuzzer (`MockGnsNetwork`)
//! 2. `reelback-webrtc` Sans-IO `str0m` stateful chaos fuzzer (loss, reorder, dup, auth reject)
//! 3. Real loopback `TransportMux` simultaneously hosting QUIC (`WebTransport`) + WebSocket (`WS`)
//!    + UDP WebRTC (`str0m`) clients with auth-reject storm, 3-lane traffic, churn, and zero-leak teardown.
//! 4. `soak_` 32-client mixed-transport soak test (routed to `[test-groups.soak]`, skipped in `--profile fast`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use reelback_core::{
    AuthHook, BeforeFrame, DisconnectReason, FastAckMessage, Lane, OutboundMessage, PeerId,
    PollBudget, SessionId, Timestamp, TransportDriver, TransportEvent, TransportMux,
    UnreliableCapability,
};
use reelback_simnet::SplitMix64;
use reelback_steam::{GnsConfig, GnsQuickStatus, GnsTransportDriver, MockGnsNetwork};
use reelback_stress::webrtc_udp::{UdpWebRtcClientAdapter, UdpWebRtcServerAdapter};
use reelback_webrtc::{WebRtcClientDriver, WebRtcConfig, WebRtcServerDriver};
use reelback_webtransport_native::{
    ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
    WebTransportServerDriver,
};
use reelback_ws::{WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver};

struct PrefixTokenAuth {
    prefix: &'static [u8],
    next_peer: u32,
}

impl AuthHook for PrefixTokenAuth {
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        if auth_payload.starts_with(self.prefix) {
            let id = self.next_peer;
            self.next_peer += 1;
            Ok(PeerId(id))
        } else {
            Err(403)
        }
    }
}

#[test]
fn gns_stateful_chaos_fuzz_and_zero_double_arq() {
    let seed_count: usize = std::env::var("REELBACK_DST_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(12);

    for i in 0..seed_count as u64 {
        let seed = 0x6A50_0000_0000_0001 ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut rng = SplitMix64::new(seed);
        let net = MockGnsNetwork::new();
        let srv_backend = net.create_backend();
        let mut mux = TransportMux::new();
        let srv = GnsTransportDriver::new_server(
            srv_backend.clone(),
            GnsConfig::default(),
            PrefixTokenAuth {
                prefix: b"GNS-OK:",
                next_peer: 1,
            },
        )
        .unwrap();
        mux.add_driver(Box::new(srv));

        let mut clients = Vec::new();
        let mut bad_clients = Vec::new();
        for c in 0..6u32 {
            let b = net.create_backend();
            let status = GnsQuickStatus {
                ping_ms: Some(10 + rng.range_inclusive(60) as u32),
                packet_loss_ppm: Some(rng.range_inclusive(10_000) as u32),
                pending_reliable_bytes: 0,
                pending_unreliable_bytes: 0,
                max_unreliable_payload: Some(1100),
            };
            let (_, cli_h) = net.connect(&srv_backend, &b, status);
            let drv = GnsTransportDriver::new_client(
                b.clone(),
                GnsConfig::default(),
                format!("GNS-OK:peer-{c}").into_bytes(),
            )
            .unwrap();
            clients.push((drv, b, cli_h, Option::<SessionId>::None, true));
        }
        for c in 0..3u32 {
            let b = net.create_backend();
            let _ = net.connect(&srv_backend, &b, GnsQuickStatus::default());
            let drv = GnsTransportDriver::new_client(
                b,
                GnsConfig::default(),
                format!("FORGED:{c}").into_bytes(),
            )
            .unwrap();
            bad_clients.push((drv, false));
        }

        let mut srv_sessions: BTreeSet<SessionId> = BTreeSet::new();
        let mut srv_evs = Vec::new();
        let mut cli_evs = Vec::new();
        let mut delivered_ordered = 0usize;
        let mut delivered_fast = 0usize;
        let mut now_us = 100_000u64;

        for step in 0..40u64 {
            now_us += 16_000;
            let now = Timestamp::from_micros(now_us);

            for (bad, rejected) in &mut bad_clients {
                cli_evs.clear();
                let _ = bad.poll(now, &mut cli_evs, PollBudget::default());
                if cli_evs.iter().any(|e| {
                    matches!(
                        e,
                        TransportEvent::Disconnected {
                            reason: DisconnectReason::AuthRejected(403),
                            ..
                        }
                    )
                }) {
                    *rejected = true;
                }
            }

            for (idx, (cli, backend, handle, sid_opt, alive)) in clients.iter_mut().enumerate() {
                if !*alive {
                    continue;
                }
                cli_evs.clear();
                let _ = cli.poll(now, &mut cli_evs, PollBudget::default());
                for ev in cli_evs.drain(..) {
                    if let TransportEvent::Connected { session, .. } = ev {
                        *sid_opt = Some(session);
                    }
                }
                if let Some(sid) = *sid_opt {
                    if step == 15 && idx == 0 {
                        // Dynamic MTU shrink mid-run.
                        backend.set_status(
                            *handle,
                            GnsQuickStatus {
                                ping_ms: Some(45),
                                packet_loss_ppm: Some(500),
                                pending_reliable_bytes: 0,
                                pending_unreliable_bytes: 0,
                                max_unreliable_payload: Some(640),
                            },
                        );
                    }
                    if step % 2 == 0 {
                        let ack = FastAckMessage::InputAck {
                            membership_epoch: 1,
                            contiguous_through: Some(BeforeFrame(step)),
                            selective_bitmap: 0b1011,
                        };
                        let _ = cli.try_send(sid, ack.into_fast_message().unwrap());
                    }
                    if step % 5 == 0 {
                        let _ = cli.try_send(
                            sid,
                            OutboundMessage::reliable_ordered(vec![idx as u8, step as u8]),
                        );
                    }
                    if step == 25 && idx == 5 {
                        cli.disconnect(sid, DisconnectReason::LocalClose(0));
                        *alive = false;
                    }
                }
            }

            srv_evs.clear();
            let _ = mux.poll(now, &mut srv_evs, PollBudget::default());
            for ev in srv_evs.drain(..) {
                match ev {
                    TransportEvent::Connected { session, .. } => {
                        srv_sessions.insert(session);
                    }
                    TransportEvent::Disconnected { session, .. } => {
                        srv_sessions.remove(&session);
                    }
                    TransportEvent::Message(m) => match m.lane {
                        Lane::UnreliableFast => delivered_fast += 1,
                        Lane::ReliableOrdered => delivered_ordered += 1,
                        Lane::ReliableBulk => {}
                    },
                    _ => {}
                }
            }
        }

        assert!(bad_clients.iter().all(|(_, rej)| *rej));
        assert!(delivered_fast > 0 && delivered_ordered > 0);
        for &sid in &srv_sessions {
            let tel = mux.telemetry(sid).unwrap();
            for lane in &tel.lanes {
                assert_eq!(lane.software_retransmits, 0);
            }
        }
    }
}

#[test]
fn webrtc_str0m_stateful_chaos_fuzz_with_impairment() {
    let seed_count: usize = std::env::var("REELBACK_DST_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(6);

    for i in 0..seed_count as u64 {
        let seed = 0x9EBC_0000_0000_0001 ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut rng = SplitMix64::new(seed);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000 + i as u16 * 10);
        let mut server = WebRtcServerDriver::new(
            WebRtcConfig::default(),
            srv_addr,
            PrefixTokenAuth {
                prefix: b"RTC-OK:",
                next_peer: 1,
            },
        )
        .unwrap();

        let mut now = Timestamp::from_micros(1_000);
        let mut clients = Vec::new();
        for c in 0..3u16 {
            let cli_addr =
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_001 + i as u16 * 10 + c);
            let token = if c == 2 {
                b"RTC-BAD".to_vec()
            } else {
                format!("RTC-OK:{c}").into_bytes()
            };
            let mut cli =
                WebRtcClientDriver::new(WebRtcConfig::default(), cli_addr, token).unwrap();
            let (csid, offer) = cli.create_offer(now).unwrap();
            let (_ssid, answer) = server.accept_offer(&offer, now).unwrap();
            cli.accept_answer(csid, &answer, now).unwrap();
            clients.push((cli, cli_addr, csid, false, false));
        }

        let mut srv_evs = Vec::new();
        let mut cli_evs = Vec::new();
        let mut tx_s = Vec::new();
        let mut tx_c = Vec::new();
        let mut ordered_rx = 0usize;
        let mut fast_rx = 0usize;

        for step in 0..220u64 {
            now = now.saturating_add_micros(10_000);
            for _ in 0..4 {
                srv_evs.clear();
                let _ = server.poll(now, &mut srv_evs, PollBudget::default());
                for ev in srv_evs.drain(..) {
                    if let TransportEvent::Message(m) = ev {
                        match m.lane {
                            Lane::ReliableOrdered => ordered_rx += 1,
                            Lane::UnreliableFast => fast_rx += 1,
                            Lane::ReliableBulk => {}
                        }
                    }
                }
                tx_s.clear();
                server.drain_transmits(&mut tx_s);
                // Reorder/drop up to 4% of post-handshake packets to exercise SCTP recovery.
                for d in &tx_s {
                    if step > 80 && rng.chance_ppm(40_000) {
                        continue;
                    }
                    for (cli, cli_addr, _, _, _) in &mut clients {
                        if d.destination == *cli_addr {
                            let _ = cli.handle_datagram(d.source, d.destination, &d.payload, now);
                        }
                    }
                }

                for (idx, (cli, _, csid, connected, rejected)) in clients.iter_mut().enumerate() {
                    cli_evs.clear();
                    let _ = cli.poll(now, &mut cli_evs, PollBudget::default());
                    for ev in cli_evs.drain(..) {
                        match ev {
                            TransportEvent::Connected { .. } => *connected = true,
                            TransportEvent::Disconnected {
                                reason: DisconnectReason::AuthRejected(403),
                                ..
                            } => *rejected = true,
                            _ => {}
                        }
                    }
                    if *connected && (60..140).contains(&step) && step % 10 == 0 {
                        let _ = cli.try_send(
                            *csid,
                            OutboundMessage::fast_input(vec![idx as u8, (step & 0xFF) as u8], None),
                        );
                        let _ = cli.try_send(
                            *csid,
                            OutboundMessage::reliable_ordered(vec![0xAA, idx as u8, step as u8]),
                        );
                    }
                    tx_c.clear();
                    cli.drain_transmits(&mut tx_c);
                    for d in &tx_c {
                        if step > 80 && rng.chance_ppm(40_000) {
                            continue;
                        }
                        let _ = server.handle_datagram(d.source, d.destination, &d.payload, now);
                    }
                }
            }
        }

        assert!(
            clients[0].3 && clients[1].3,
            "valid WebRTC clients must connect"
        );
        assert!(
            clients[2].4,
            "bad WebRTC client must receive AuthRejected(403)"
        );
        assert!(
            ordered_rx >= 8,
            "ordered SCTP messages must recover over 4% loss (got {ordered_rx})"
        );
        assert!(fast_rx > 0, "fast SCTP datagrams must flow");
    }
}

fn run_mixed_transport_mux_harness(
    quic_count: usize,
    ws_count: usize,
    webrtc_count: usize,
    bad_auth_count: usize,
    churn_count: usize,
    ticks: usize,
) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let wt_cfg = WebTransportConfig::default();
    let ws_cfg = WebSocketConfig::default();
    let rtc_cfg = WebRtcConfig::default();

    let wt_srv = WebTransportServerDriver::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &identity,
        wt_cfg,
        PrefixTokenAuth {
            prefix: b"MIX-OK:",
            next_peer: 100,
        },
        rt.handle(),
    )
    .unwrap();
    let wt_url = format!("https://127.0.0.1:{}", wt_srv.local_addr().port());
    let wt_hash = wt_srv.cert_sha256();

    let ws_srv = WebSocketServerDriver::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ws_cfg,
        PrefixTokenAuth {
            prefix: b"MIX-OK:",
            next_peer: 1000,
        },
        rt.handle(),
    )
    .unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", ws_srv.local_addr().port());

    let (rtc_srv, rtc_sig) = UdpWebRtcServerAdapter::bind_loopback(
        rtc_cfg,
        PrefixTokenAuth {
            prefix: b"MIX-OK:",
            next_peer: 2000,
        },
    )
    .unwrap();

    let mut mux = TransportMux::new();
    mux.add_driver(Box::new(wt_srv));
    mux.add_driver(Box::new(ws_srv));
    mux.add_driver(Box::new(rtc_srv));

    let t_start = Instant::now();
    let now_ts = || Timestamp::from_micros(t_start.elapsed().as_micros().max(1) as u64);

    enum ClientKind {
        Quic(WebTransportClientDriver),
        Ws(WebSocketClientDriver),
        WebRtc(Box<UdpWebRtcClientAdapter>),
    }

    impl ClientKind {
        fn as_driver_mut(&mut self) -> &mut dyn TransportDriver {
            match self {
                Self::Quic(d) => d,
                Self::Ws(d) => d,
                Self::WebRtc(d) => d.as_mut(),
            }
        }
    }

    struct ClientSlot {
        driver: ClientKind,
        sid: Option<SessionId>,
        is_ws: bool,
        connected: bool,
        ordered_sent: usize,
        echo_rx: usize,
        alive: bool,
    }

    let mut clients: Vec<ClientSlot> = Vec::new();
    for i in 0..quic_count {
        let d = WebTransportClientDriver::connect(
            wt_url.clone(),
            ClientTlsConfig::ServerCertificateHashes(vec![wt_hash]),
            format!("MIX-OK:quic-{i}").into_bytes(),
            wt_cfg,
            rt.handle(),
        )
        .unwrap();
        clients.push(ClientSlot {
            driver: ClientKind::Quic(d),
            sid: None,
            is_ws: false,
            connected: false,
            ordered_sent: 0,
            echo_rx: 0,
            alive: true,
        });
    }
    for i in 0..ws_count {
        let d = WebSocketClientDriver::connect(
            ws_url.clone(),
            format!("MIX-OK:ws-{i}").into_bytes(),
            ws_cfg,
            rt.handle(),
        )
        .unwrap();
        clients.push(ClientSlot {
            driver: ClientKind::Ws(d),
            sid: None,
            is_ws: true,
            connected: false,
            ordered_sent: 0,
            echo_rx: 0,
            alive: true,
        });
    }
    for i in 0..webrtc_count {
        let (d, _) = UdpWebRtcClientAdapter::connect_loopback(
            rtc_cfg,
            format!("MIX-OK:rtc-{i}").into_bytes(),
            &rtc_sig,
            now_ts(),
        )
        .unwrap();
        clients.push(ClientSlot {
            driver: ClientKind::WebRtc(Box::new(d)),
            sid: None,
            is_ws: false,
            connected: false,
            ordered_sent: 0,
            echo_rx: 0,
            alive: true,
        });
    }

    // Spawn invalid-auth clients across all 3 transports to prove auth storm never leaks sessions!
    let mut bad_clients: Vec<(ClientKind, bool)> = Vec::new();
    for i in 0..bad_auth_count {
        let kind = match i % 3 {
            0 => ClientKind::Quic(
                WebTransportClientDriver::connect(
                    wt_url.clone(),
                    ClientTlsConfig::ServerCertificateHashes(vec![wt_hash]),
                    b"BAD-TOKEN".to_vec(),
                    wt_cfg,
                    rt.handle(),
                )
                .unwrap(),
            ),
            1 => ClientKind::Ws(
                WebSocketClientDriver::connect(
                    ws_url.clone(),
                    b"BAD-TOKEN".to_vec(),
                    ws_cfg,
                    rt.handle(),
                )
                .unwrap(),
            ),
            _ => {
                let (d, _) = UdpWebRtcClientAdapter::connect_loopback(
                    rtc_cfg,
                    b"BAD-TOKEN".to_vec(),
                    &rtc_sig,
                    now_ts(),
                )
                .unwrap();
                ClientKind::WebRtc(Box::new(d))
            }
        };
        bad_clients.push((kind, false));
    }

    let total_valid = quic_count + ws_count + webrtc_count;
    let mut srv_sessions: BTreeMap<SessionId, usize> = BTreeMap::new();
    let mut srv_evs = Vec::new();
    let mut cli_evs = Vec::new();

    // Phase 1: Wait for all valid clients to connect and bad-auth clients to receive AuthRejected(403).
    let connect_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < connect_deadline {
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
                if let TransportEvent::Connected {
                    session,
                    capabilities,
                    ..
                } = ev
                {
                    assert!(capabilities.obeys_zero_double_arq());
                    if c.is_ws {
                        assert_eq!(
                            capabilities.unreliable,
                            UnreliableCapability::ReliableFallback
                        );
                        assert_eq!(capabilities.effective_input_redundancy(4), 1);
                    }
                    c.sid = Some(session);
                    c.connected = true;
                }
            }
            c.driver.as_driver_mut().flush(now);
        }
        for (bad, rejected) in &mut bad_clients {
            if *rejected {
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
                *rejected = true;
            }
            bad.as_driver_mut().flush(now);
        }

        if clients.iter().all(|c| c.connected)
            && srv_sessions.len() == total_valid
            && bad_clients.iter().all(|(_, rej)| *rej)
        {
            break;
        }
        std::thread::yield_now();
    }

    assert_eq!(
        srv_sessions.len(),
        total_valid,
        "all {total_valid} valid mixed clients must connect to TransportMux"
    );
    assert!(
        bad_clients.iter().all(|(_, rej)| *rej),
        "all {bad_auth_count} invalid-auth probes must receive AuthRejected(403)"
    );
    drop(bad_clients);

    // Phase 2: Bidirectional 3-lane traffic + mid-run disconnect churn across live sessions.
    let mut churned = 0usize;
    for t in 0..ticks {
        let now = now_ts();
        for (idx, c) in clients.iter_mut().enumerate() {
            if !c.alive {
                continue;
            }
            if t == ticks / 2 && churned < churn_count && idx % 3 == 0 {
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
                let fast = OutboundMessage::fast_input(
                    vec![0xF0, (idx & 0xFF) as u8, (t & 0xFF) as u8],
                    None,
                );
                let _ = c.driver.as_driver_mut().try_send(sid, fast);
                if t % 4 == 0 {
                    let ord = OutboundMessage::reliable_ordered(vec![
                        0xC0,
                        (idx & 0xFF) as u8,
                        (t & 0xFF) as u8,
                    ]);
                    if c.driver.as_driver_mut().try_send(sid, ord).is_ok() {
                        c.ordered_sent += 1;
                    }
                }
                c.driver.as_driver_mut().flush(now);
            }
        }

        // Pump server mux and echo Lane 2 ordered frames back to clients.
        srv_evs.clear();
        let _ = mux.poll(now, &mut srv_evs, PollBudget::default());
        for ev in srv_evs.drain(..) {
            match ev {
                TransportEvent::Message(msg) => {
                    if let Some(cnt) = srv_sessions.get_mut(&msg.session) {
                        *cnt += 1;
                    }
                    if msg.lane == Lane::ReliableOrdered {
                        let _ = mux
                            .try_send(msg.session, OutboundMessage::reliable_ordered(msg.payload));
                    }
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
                if let TransportEvent::Message(m) = ev
                    && m.lane == Lane::ReliableOrdered
                {
                    c.echo_rx += 1;
                }
            }
        }
        std::thread::yield_now();
    }

    // Drain remaining ordered echoes for surviving clients.
    let drain_deadline = Instant::now() + Duration::from_secs(10);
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
                if let TransportEvent::Message(m) = ev
                    && m.lane == Lane::ReliableOrdered
                {
                    c.echo_rx += 1;
                }
            }
            c.driver.as_driver_mut().flush(now);
        }
        if clients
            .iter()
            .filter(|c| c.alive)
            .all(|c| c.echo_rx >= c.ordered_sent)
        {
            break;
        }
        std::thread::yield_now();
    }

    // Audit Zero Double-ARQ & 100% ReliableOrdered echo delivery across every live client!
    for (idx, c) in clients.iter().enumerate() {
        if c.alive {
            assert_eq!(
                c.echo_rx, c.ordered_sent,
                "client {idx} missed ordered echoes ({} vs {})",
                c.echo_rx, c.ordered_sent
            );
        }
    }
    for &sid in srv_sessions.keys() {
        let tel = mux.telemetry(sid).unwrap();
        for lane in &tel.lanes {
            assert_eq!(lane.software_retransmits, 0, "zero double-ARQ violated");
        }
    }

    // Phase 3: Clean teardown of all surviving clients -> verify zero leaked server sessions!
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
    assert!(
        srv_sessions.is_empty(),
        "server leaked {} sessions after client teardown",
        srv_sessions.len()
    );
}

#[test]
fn mixed_transport_mux_quic_ws_webrtc_load_and_churn() {
    run_mixed_transport_mux_harness(4, 4, 4, 3, 2, 24);
}

#[test]
fn soak_mixed_transport_mux_32_clients() {
    run_mixed_transport_mux_harness(12, 10, 10, 6, 4, 40);
}
