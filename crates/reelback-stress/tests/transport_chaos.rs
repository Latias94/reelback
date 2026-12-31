//! Consolidated Transport Chaos & Real Multi-Transport `TransportMux` Integration Suite.
//!
//! Covers:
//! 1. `reelback-steam` GNS stateful chaos fuzzer (`MockGnsNetwork`)
//! 2. `reelback-webrtc` Sans-IO `str0m` stateful chaos fuzzer (loss, reorder, dup, auth reject)
//! 3. Real loopback `TransportMux` simultaneously hosting UDP + QUIC (`WebTransport`) + WebSocket (`WS`)
//!    + UDP WebRTC (`str0m`) clients with auth-reject storm, 3-lane traffic, churn, and zero-leak teardown.
//! 4. `soak_` 32-client mixed-transport soak test (routed to `[test-groups.soak]`, skipped in `--profile fast`).
//! 5. Endurance, slot retirement, high-uptime packet recovery and full room loopback.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use reelback_core::{
    AuthHook, BeforeFrame, ClientRoom, ClientRoomConfig, ClientRoomEvent, ClientTransport,
    ClientTransportEvent, CompletedTick, DisconnectReason, EntityKey, FastAckMessage,
    InMemoryConfig, InMemoryServerDriver, Lane, NetworkEntityId, NoopTelemetrySink,
    OutboundMessage, PeerId, PeerStage, PollBudget, PriorityCandidate, ReliabilityOwner,
    ScopedEntities, SequentialAuthHook, ServerRoom, ServerRoomConfig, SessionEntitySlot, SessionId,
    Timestamp, TransportDriver, TransportEvent, TransportMux, UnreliableCapability,
};
use reelback_simnet::SplitMix64;
use reelback_steam::{
    GnsClientDriver, GnsConfig, GnsQuickStatus, GnsTransportDriver, MockGnsNetwork,
};
use reelback_stress::webrtc_udp::{UdpWebRtcClientAdapter, UdpWebRtcServerAdapter};
use reelback_trace::{TraceRecorder, TraceSseServer, frame_to_json};
use reelback_udp::{
    UdpClientCore, UdpClientDriver, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerCore, UdpServerDriver,
    UdpServerKeypair,
};
use reelback_webrtc::{WebRtcClientDriver, WebRtcConfig, WebRtcServerDriver};
use reelback_webtransport_native::{
    ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
    WebTransportServerDriver,
};
use reelback_wire::{ComponentId, ComponentSchema, FieldDesc, FieldKind, SchemaTable, ViewMask};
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
        mux.mount(srv);

        let mut clients = Vec::new();
        let mut bad_clients = Vec::new();
        for c in 0..6u32 {
            let b = net.create_backend();
            let status = GnsQuickStatus {
                ping_ms: Some(10 + rng.range_inclusive(60) as u32),
                packet_loss_ppm: Some(rng.range_inclusive(10_000) as u32),
                max_unreliable_payload: Some(1100),
                ..Default::default()
            };
            let (_, cli_h) = net.connect(&srv_backend, &b, status);
            let drv = GnsClientDriver::new(
                b.clone(),
                GnsConfig::default(),
                format!("GNS-OK:peer-{c}").into_bytes(),
            )
            .unwrap();
            clients.push((drv, b, cli_h, false, true));
        }
        for c in 0..3u32 {
            let b = net.create_backend();
            let _ = net.connect(&srv_backend, &b, GnsQuickStatus::default());
            let drv =
                GnsClientDriver::new(b, GnsConfig::default(), format!("FORGED:{c}").into_bytes())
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
                let _ = bad.poll_client(now, &mut cli_evs, PollBudget::default());
                if cli_evs.iter().any(|e| {
                    matches!(
                        e,
                        ClientTransportEvent::Disconnected {
                            reason: DisconnectReason::AuthRejected(
                                reelback_core::AuthRejectReason::Custom(403)
                            ),
                        }
                    )
                }) {
                    *rejected = true;
                }
            }

            for (idx, (cli, backend, handle, connected, alive)) in clients.iter_mut().enumerate() {
                if !*alive {
                    continue;
                }
                cli_evs.clear();
                let _ = cli.poll_client(now, &mut cli_evs, PollBudget::default());
                for ev in cli_evs.drain(..) {
                    if matches!(ev, ClientTransportEvent::Connected { .. }) {
                        *connected = true;
                    }
                }
                if *connected {
                    if step == 15 && idx == 0 {
                        // Dynamic MTU shrink mid-run.
                        backend.set_status(
                            *handle,
                            GnsQuickStatus {
                                ping_ms: Some(45),
                                packet_loss_ppm: Some(500),
                                max_unreliable_payload: Some(640),
                                ..Default::default()
                            },
                        );
                    }
                    if step % 2 == 0 {
                        let ack = FastAckMessage::InputAck {
                            membership_epoch: 1,
                            contiguous_through: Some(BeforeFrame(step)),
                            selective_bitmap: 0b1011,
                        };
                        let _ = cli.try_send(ack.into_fast_message().unwrap(), now);
                    }
                    if step % 5 == 0 {
                        let _ = cli.try_send(
                            OutboundMessage::reliable_ordered(vec![idx as u8, step as u8]),
                            now,
                        );
                    }
                    if step == 25 && idx == 5 {
                        cli.disconnect(DisconnectReason::LocalClose(0));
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
                        _ => {}
                    },
                    _ => {}
                }
            }
        }

        assert!(bad_clients.iter().all(|(_, rej)| *rej));
        assert!(delivered_fast > 0 && delivered_ordered > 0);
        for &sid in &srv_sessions {
            let tel = mux.telemetry(sid, Timestamp::ZERO).unwrap();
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
            clients.push((cli, cli_addr, false, false));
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
                            _ => {}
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
                    for (cli, cli_addr, _, _) in &mut clients {
                        if d.destination == *cli_addr {
                            let _ = cli.handle_datagram(d.source, d.destination, &d.payload, now);
                        }
                    }
                }

                for (idx, (cli, _, connected, rejected)) in clients.iter_mut().enumerate() {
                    cli_evs.clear();
                    let _ = cli.poll_client(now, &mut cli_evs, PollBudget::default());
                    for ev in cli_evs.drain(..) {
                        match ev {
                            ClientTransportEvent::Connected { .. } => *connected = true,
                            ClientTransportEvent::Disconnected {
                                reason:
                                    DisconnectReason::AuthRejected(
                                        reelback_core::AuthRejectReason::Custom(403),
                                    ),
                            } => *rejected = true,
                            _ => {}
                        }
                    }
                    if *connected && (60..140).contains(&step) && step % 10 == 0 {
                        let _ = cli.try_send(
                            OutboundMessage::fast_input(vec![idx as u8, (step & 0xFF) as u8], None),
                            now,
                        );
                        let _ = cli.try_send(
                            OutboundMessage::reliable_ordered(vec![0xAA, idx as u8, step as u8]),
                            now,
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
            clients[0].2 && clients[1].2,
            "valid WebRTC clients must connect"
        );
        assert!(
            clients[2].3,
            "bad WebRTC client must receive AuthRejected(403)"
        );
        assert!(
            ordered_rx >= 8,
            "ordered SCTP messages must recover over 4% loss (got {ordered_rx})"
        );
        assert!(fast_rx > 0, "fast SCTP datagrams must flow");
    }
}

fn run_mixed_transport_mux_harness(per_transport: usize, bad_auth_count: usize, ticks: usize) {
    let total_valid = 4 * per_transport;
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
        rtc_cfg.clone(),
        PrefixTokenAuth {
            prefix: b"MIX-OK:",
            next_peer: 2000,
        },
    )
    .unwrap();

    let mut mux = TransportMux::new();
    let psk = UdpPsk::new([0x19; 32]);
    let udp_srv = UdpServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0),
        UdpServerKeypair::from_secret_bytes([0x20; 32]),
        psk.clone(),
        PrefixTokenAuth {
            prefix: b"MIX-OK:",
            next_peer: 3000,
        },
        UdpConfig::default(),
        Timestamp::ZERO,
    )
    .unwrap();
    let addr = udp_srv.local_addr().unwrap();
    let udp_pk = udp_srv.public_key();
    let udp_key = mux.mount(udp_srv);
    mux.mount(wt_srv);
    mux.mount(ws_srv);
    mux.mount(rtc_srv);

    let t_start = Instant::now();
    let now_ts = || Timestamp::from_micros(t_start.elapsed().as_micros().max(1) as u64);

    struct ClientSlot {
        driver: Box<dyn ClientTransport>,
        connected: bool,
        is_ws: bool,
        ordered_sent: usize,
        echo_rx: usize,
        alive: bool,
    }
    let connect = |kind, token: Vec<u8>| -> Box<dyn ClientTransport> {
        match kind {
            0 => Box::new(
                UdpClientDriver::connect(
                    addr,
                    udp_pk,
                    psk.clone(),
                    token,
                    UdpConfig::default(),
                    now_ts(),
                )
                .unwrap(),
            ),
            1 => Box::new(
                WebTransportClientDriver::connect(
                    wt_url.clone(),
                    ClientTlsConfig::ServerCertificateHashes(vec![wt_hash]),
                    token,
                    wt_cfg,
                    rt.handle(),
                )
                .unwrap(),
            ),
            2 => Box::new(
                WebSocketClientDriver::connect(
                    ws_url.clone(),
                    reelback_ws::WebSocketTlsConfig::Plaintext,
                    token,
                    ws_cfg,
                    rt.handle(),
                )
                .unwrap(),
            ),
            _ => Box::new(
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
    let mut clients: Vec<_> = (0..total_valid)
        .map(|i| ClientSlot {
            driver: connect(i % 4, format!("MIX-OK:{i}").into_bytes()),
            connected: false,
            is_ws: i % 4 == 2,
            ordered_sent: 0,
            echo_rx: 0,
            alive: true,
        })
        .collect();
    let mut bad_clients: Vec<_> = (0..bad_auth_count)
        .map(|i| (connect(i % 4, b"BAD-TOKEN".to_vec()), false))
        .collect();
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
                .poll_client(now, &mut cli_evs, PollBudget::default());
            for ev in cli_evs.drain(..) {
                if let ClientTransportEvent::Disconnected { reason } = ev {
                    panic!("valid client disconnected during handshake: {reason:?}");
                }
                if let ClientTransportEvent::Connected { capabilities, .. } = ev {
                    assert!(capabilities.obeys_zero_double_arq());
                    if c.is_ws {
                        assert_eq!(
                            capabilities.unreliable,
                            UnreliableCapability::ReliableFallback
                        );
                        assert_eq!(capabilities.effective_input_redundancy(4), 1);
                    }
                    c.connected = true;
                }
            }
            c.driver.flush(now);
        }
        for (bad, rejected) in &mut bad_clients {
            if *rejected {
                continue;
            }
            cli_evs.clear();
            let _ = bad.poll_client(now, &mut cli_evs, PollBudget::default());
            if cli_evs.iter().any(|e| {
                matches!(
                    e,
                    ClientTransportEvent::Disconnected {
                        reason: DisconnectReason::AuthRejected(
                            reelback_core::AuthRejectReason::Custom(403)
                        ),
                    }
                )
            }) {
                *rejected = true;
            }
            bad.flush(now);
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
    assert!(clients.iter().all(|c| c.connected));
    assert_eq!(
        mux.driver(udp_key).unwrap().active_session_count(),
        per_transport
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
            if t == ticks / 2 && idx < 4 {
                if c.connected {
                    c.driver.disconnect(DisconnectReason::LocalClose(0));
                    c.driver.flush(now);
                }
                c.alive = false;
                churned += 1;
                continue;
            }
            if c.connected {
                let fast = OutboundMessage::fast_input(
                    vec![0xF0, (idx & 0xFF) as u8, (t & 0xFF) as u8],
                    None,
                );
                let _ = c.driver.try_send(fast, now);
                if t % 4 == 0 {
                    let ord = OutboundMessage::reliable_ordered(vec![
                        0xC0,
                        (idx & 0xFF) as u8,
                        (t & 0xFF) as u8,
                    ]);
                    if c.driver.try_send(ord, now).is_ok() {
                        c.ordered_sent += 1;
                    }
                }
                c.driver.flush(now);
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
                        let _ = mux.try_send(
                            msg.session,
                            OutboundMessage::reliable_ordered(msg.payload),
                            now,
                        );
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
                .poll_client(now, &mut cli_evs, PollBudget::default());
            for ev in cli_evs.drain(..) {
                if let ClientTransportEvent::Message {
                    lane: Lane::ReliableOrdered,
                    ..
                } = ev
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
                    let _ = mux.try_send(
                        msg.session,
                        OutboundMessage::reliable_ordered(msg.payload),
                        now,
                    );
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
                .poll_client(now, &mut cli_evs, PollBudget::default());
            for ev in cli_evs.drain(..) {
                if let ClientTransportEvent::Message {
                    lane: Lane::ReliableOrdered,
                    ..
                } = ev
                {
                    c.echo_rx += 1;
                }
            }
            c.driver.flush(now);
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

    assert_eq!(churned, 4);
    // Audit Zero Double-ARQ & 100% ReliableOrdered echo delivery across every live client!
    for (idx, c) in clients.iter().enumerate() {
        if c.alive {
            assert!(c.ordered_sent > 0);
            assert_eq!(
                c.echo_rx, c.ordered_sent,
                "client {idx} missed ordered echoes ({} vs {})",
                c.echo_rx, c.ordered_sent
            );
        }
    }
    for &sid in srv_sessions.keys() {
        let tel = mux.telemetry(sid, Timestamp::ZERO).unwrap();
        let caps = mux.capabilities(sid).unwrap();
        for (lane, owner) in tel.lanes.iter().zip(caps.reliability_owner) {
            if owner != ReliabilityOwner::Software {
                assert_eq!(lane.software_retransmits, 0, "zero double-ARQ violated");
            }
        }
    }

    // Phase 3: Clean teardown of all surviving clients -> verify zero leaked server sessions!
    let now = now_ts();
    for c in &mut clients {
        if c.alive && c.connected {
            c.driver.disconnect(DisconnectReason::LocalClose(0));
            c.driver.flush(now);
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
                .poll_client(now, &mut cli_evs, PollBudget::default());
        }
        std::thread::yield_now();
    }
    assert_eq!(mux.driver(udp_key).unwrap().active_session_count(), 0);
    assert!(
        srv_sessions.is_empty(),
        "server leaked {} sessions after client teardown",
        srv_sessions.len()
    );
}

#[test]
fn mixed_transport_mux_udp_quic_ws_webrtc_load_and_churn() {
    run_mixed_transport_mux_harness(4, 4, 24);
}

#[test]
fn soak_mixed_transport_mux_32_clients() {
    run_mixed_transport_mux_harness(8, 8, 40);
}

fn actor(id: u64) -> EntityKey {
    EntityKey::new(NetworkEntityId::new(id).unwrap(), 0)
}

fn room_fixture() -> (ServerRoom, ComponentId) {
    static FIELDS: [FieldDesc; 1] =
        [
            FieldDesc::new("x", FieldKind::BoundedU32 { min: 0, max: 65535 })
                .with_view(ViewMask::PUBLIC),
        ];
    let schema = ComponentSchema::new("Actor", 1, &FIELDS).unwrap();
    let component = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();
    (
        ServerRoom::new(schemas, ServerRoomConfig::default()),
        component,
    )
}

fn replicate(
    server: &mut ServerRoom,
    tick: CompletedTick,
    now: Timestamp,
    entity: EntityKey,
    component: ComponentId,
    x: Option<u32>,
) {
    if let Some(word) = x {
        server
            .upsert_component(entity, component, tick, &[word], false)
            .unwrap();
    } else {
        server.despawn_entity(entity);
    }
    server
        .broadcast_tick(
            tick,
            now,
            |_, _, visible, candidates| {
                if x.is_some() {
                    visible.push((entity, ViewMask::PUBLIC));
                    candidates.push(PriorityCandidate {
                        entity,
                        component,
                        view: ViewMask::PUBLIC,
                        base_relevance: 100,
                        spawn_gen: 0,
                    });
                }
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
}

fn check_slot_retirement() {
    let mut scope = ScopedEntities::new();
    // Occupy all but one fresh index. Repeated re-entry now forces generation reuse.
    for i in 1..=SessionEntitySlot::MAX_SLOT {
        scope.on_enter_or_update(actor(u64::from(i)), ViewMask::PUBLIC);
    }
    let entity = actor(100_000);
    let mut seen = BTreeSet::new();
    for generation in 0..=SessionEntitySlot::MAX_GEN {
        let spawn = scope.on_enter_or_update(entity, ViewMask::PUBLIC);
        let slot = scope.slot_for(entity).unwrap();
        assert_eq!(
            (slot.slot(), slot.generation()),
            (SessionEntitySlot::MAX_SLOT, generation)
        );
        assert!(seen.insert(slot));
        assert!(scope.confirm_spawn_acked(entity, spawn));
        assert_eq!(scope.on_exit(entity), Some(spawn));
        assert!(!scope.confirm_despawn_acked(entity, spawn - 1));
        assert!(scope.confirm_despawn_acked(entity, spawn));
    }
    // Generation 15 retires permanently. No compact slot until another index is released.
    let exhausted = scope.on_enter_or_update(entity, ViewMask::PUBLIC);
    assert_eq!(scope.slot_for(entity), None);
    scope.on_exit(entity);
    assert!(scope.confirm_despawn_acked(entity, exhausted));
    let old = scope.on_exit(actor(1)).unwrap();
    assert!(scope.confirm_despawn_acked(actor(1), old));
    for _ in 0..8 {
        let spawn = scope.on_enter_or_update(entity, ViewMask::PUBLIC);
        let slot = scope.slot_for(entity).unwrap();
        assert_eq!(slot.slot(), 0);
        assert!(seen.insert(slot));
        scope.on_exit(entity);
        assert!(scope.confirm_despawn_acked(entity, spawn));
    }
    scope.clear();
    assert!(scope.is_empty());
    scope.on_enter_or_update(entity, ViewMask::PUBLIC);
    assert_eq!(scope.slot_for(entity), SessionEntitySlot::new(0, 0));
    scope.clear();
    assert_eq!(scope.len(), 0);
}

fn churn_memory_rooms() {
    let (mut server, component) = room_fixture();
    let mem = InMemoryServerDriver::new(
        InMemoryConfig {
            max_sessions: 1,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let connector = mem.connector();
    server.mount_driver(mem);
    let mut se = Vec::new();
    let mut ce = Vec::new();
    let mut step = 0;
    let mut bound = None;
    for cycle in 0..3_000 {
        let mut client = ClientRoom::new(
            connector.connect_local_client(Vec::new()),
            server.schemas().clone(),
            ClientRoomConfig::default(),
        );
        let budget = PollBudget::default();
        let mut now = Timestamp::from_millis(step * 16);
        se.clear();
        ce.clear();
        let _ = server.poll(now, budget, &mut se);
        let _ = client.poll(now, budget, &mut ce);
        client.signal_in_game().unwrap();
        let _ = server.poll(now, budget, &mut se);
        let _ = client.poll(now, budget, &mut ce);
        assert_eq!(client.stage(), PeerStage::InGame);
        assert_eq!(server.in_game_peer_count(), 1);
        let (sid, peer) = server.in_game_peers().next().unwrap();
        let entity = actor(cycle + 1);
        let mut slots = BTreeSet::new();
        for incarnation in 0..if cycle == 0 { 24 } else { 1 } {
            for x in [Some(incarnation), Some(incarnation + 1), None] {
                step += 1;
                now = Timestamp::from_millis(step * 16);
                replicate(&mut server, CompletedTick(step), now, entity, component, x);
                se.clear();
                ce.clear();
                let _ = client.poll(now, budget, &mut ce);
                let _ = server.poll(now, budget, &mut se);
                let scope = server.peer_scope(sid).unwrap();
                match x {
                    Some(value) if value == incarnation => {
                        assert!(client.is_entity_spawned(entity));
                        assert_eq!(scope.len(), 1);
                        assert!(slots.insert(scope.slot_for(entity).unwrap()));
                    }
                    Some(value) => assert_eq!(
                        client.latest_component_words(entity, component),
                        Some([value].as_slice())
                    ),
                    None => {
                        assert!(scope.is_empty());
                        assert_eq!(scope.slot_for(entity), None);
                        assert_eq!(client.spawned_entity_count(), 0);
                        assert!(client.latest_component_words(entity, component).is_none());
                        assert!(server.shadow().slot_of(entity, component).is_none());
                    }
                }
            }
        }
        assert!(client.is_connected());
        client
            .driver_mut()
            .disconnect(DisconnectReason::LocalClose(0));
        let _ = client.poll(now, budget, &mut ce);
        let _ = server.poll(now, budget, &mut se);
        assert!(!client.is_connected());
        assert_eq!(server.peer_count(), 0);
        assert_eq!(server.in_game_peer_count(), 0);
        assert_eq!(server.session_for_peer(peer), None);
        assert!(server.peer_scope(sid).is_none());
        assert!(server.peer_replication(sid).is_none());
        assert!(server.mux().capabilities(sid).is_none());
        // Compare retained arena storage and reusable event buffers throughout the extra 1,000 cycles.
        let retained = (
            server.shadow().arena_word_len(),
            se.capacity(),
            ce.capacity(),
        );
        if cycle == 1999 {
            bound = Some(retained);
        }
        if let Some(expected) = bound {
            assert_eq!(retained, expected);
        }
    }
}

const SERVER_ADDR: UdpPeerAddr = UdpPeerAddr::Virtual(1);
const CLIENT_ADDR: UdpPeerAddr = UdpPeerAddr::Virtual(2);

type UdpHub = UdpServerCore<SequentialAuthHook>;

fn udp_server(now: Timestamp) -> UdpHub {
    UdpServerCore::new(
        UdpServerKeypair::from_secret_bytes([0x12; 32]),
        UdpPsk::new([0x11; 32]),
        [0x28; 32],
        SequentialAuthHook::default(),
        UdpConfig::default(),
        now,
    )
}
fn udp_client(id: u64, now: Timestamp) -> UdpClientCore {
    let mut entropy = [0; 32];
    entropy[..8].copy_from_slice(&id.to_le_bytes());
    UdpClientCore::new(
        SERVER_ADDR,
        UdpServerKeypair::from_secret_bytes([0x12; 32]).public_key(),
        UdpPsk::new([0x11; 32]),
        entropy,
        b"soak".to_vec(),
        UdpConfig::default(),
        now,
    )
    .unwrap()
}

fn transfer(server: &mut UdpHub, client: &mut UdpClientCore, now: Timestamp, lose: bool) -> usize {
    let mut dropped = 0;
    while let Some(packet) = client.pop_outbound() {
        if lose {
            dropped += 1;
        } else {
            server.receive_datagram(CLIENT_ADDR, &packet.payload, now);
        }
    }
    while let Some(packet) = server.pop_outbound() {
        if lose {
            dropped += 1;
        } else {
            client.receive_datagram(SERVER_ADDR, &packet.payload, now);
        }
    }
    dropped
}

fn churn_udp() {
    let mut now = Timestamp::ZERO;
    let mut server = udp_server(now);
    let mut se = Vec::new();
    let mut ce = Vec::new();
    for id in 1..=500 {
        let mut client = udp_client(id, now);
        se.clear();
        ce.clear();
        for _ in 0..12 {
            now = now.saturating_add_micros(1000);
            transfer(&mut server, &mut client, now, false);
            let _ = server.poll(now, &mut se, PollBudget::default());
            let _ = client.poll_client(now, &mut ce, PollBudget::default());
            if server.active_session_count() == 1
                && ce
                    .iter()
                    .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
            {
                break;
            }
        }
        assert!(
            se.iter()
                .any(|e| matches!(e, TransportEvent::Connected { .. }))
        );
        assert!(
            ce.iter()
                .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
        );
        assert_eq!(server.active_session_count(), 1);
        client.disconnect(DisconnectReason::LocalClose(0));
        transfer(&mut server, &mut client, now, false);
        let _ = server.poll(now, &mut se, PollBudget::default());
        assert!(
            se.iter()
                .any(|e| matches!(e, TransportEvent::Disconnected { .. }))
        );
        assert_eq!(
            (
                server.pending_handshake_count(),
                server.active_session_count()
            ),
            (0, 0)
        );
    }
}

// Keep the OS loopback requirement independent of the deterministic churn checks.
#[test]
fn soak_sse_loopback_slot_retirement() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{Shutdown, TcpStream};
    // Reuse twenty slots in waves. EOF synchronizes with each worker releasing its slot.
    let server = TraceSseServer::bind((Ipv4Addr::LOCALHOST, 0).into(), 20).unwrap();
    let mut recorder = TraceRecorder::new("soak", 60, &SchemaTable::new(), 16);
    let expected_header = format!("event: header\ndata: {}\n\n", recorder.header_to_json());
    server.publish_header(&recorder).unwrap();
    for wave in 0..5u64 {
        let mut readers = Vec::new();
        for _ in 0..20 {
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(b"GET /stream HTTP/1.1\r\n\r\n").unwrap();
            readers.push(BufReader::new(stream));
        }
        for reader in &mut readers {
            let mut response = String::new();
            while !response.ends_with(&expected_header) {
                assert_ne!(reader.read_line(&mut response).unwrap(), 0);
            }
            assert!(response.contains("text/event-stream"));
        }
        recorder.begin_tick(CompletedTick(wave), wave * 16_000);
        let frame = recorder.finish_tick().unwrap().clone();
        let expected_frame = format!(
            "event: frame\ndata: {}\n\n",
            frame_to_json(&frame, recorder.dict())
        );
        server.publish_frame(frame).unwrap();
        for reader in &mut readers {
            let mut line_buf = String::new();
            while !line_buf.ends_with(&expected_frame) {
                assert_ne!(reader.read_line(&mut line_buf).unwrap(), 0);
            }
            reader.get_ref().shutdown(Shutdown::Write).unwrap();
        }
        for mut reader in readers {
            assert_eq!(reader.read(&mut [0]).unwrap(), 0);
        }
    }
}

#[test]
fn soak_high_churn_slot_retirement_and_memory_flatness() {
    check_slot_retirement();
    churn_memory_rooms();
    churn_udp();
}

#[test]
fn soak_long_uptime_timestamps_and_high_sequence_boundaries() {
    const BASE: u64 = 1_000_000_000;
    let mut now = Timestamp::from_micros(30 * 86_400 * 1_000_000);
    let (mut server, component) = room_fixture();
    let key = server.mount_driver(udp_server(now));
    let mut client = ClientRoom::new(
        udp_client(1, now),
        server.schemas().clone(),
        ClientRoomConfig::default(),
    );
    let entity = actor(1);
    let mut se = Vec::new();
    let mut ce = Vec::new();
    let budget = PollBudget::default();
    let mut pongs = 0;
    let mut pump = |server: &mut ServerRoom, client: &mut ClientRoom<UdpClientCore>, now, lose| {
        let dropped = transfer(
            server.mux_mut().driver_mut(key).unwrap(),
            client.driver_mut(),
            now,
            lose,
        );
        se.clear();
        ce.clear();
        let _ = server.poll(now, budget, &mut se);
        let _ = client.poll(now, budget, &mut ce);
        for event in &ce {
            if let ClientRoomEvent::ClockPongReceived {
                rtt_us,
                server_tick,
            } = event
            {
                assert!(*rtt_us > 0 && *rtt_us < 1_000_000);
                assert!(server_tick.get() >= BASE);
                pongs += 1;
            }
        }
        if client.stage() == PeerStage::Loading && client.is_connected() {
            client.signal_in_game().unwrap();
        }
        dropped
    };
    server.set_simulation_tick(CompletedTick(BASE));
    for _ in 0..20 {
        pump(&mut server, &mut client, now, false);
        now = now.saturating_add_micros(1000);
        if client.stage() == PeerStage::InGame {
            break;
        }
    }
    assert_eq!(server.in_game_peer_count(), 1);
    assert_eq!(client.stage(), PeerStage::InGame);
    let (sid, _) = server.in_game_peers().next().unwrap();
    let mut dropped = 0;
    let mut progress = 0;
    for step in 0..500 {
        let tick = CompletedTick(BASE + step);
        now = now.saturating_add_micros(16_667);
        server.set_simulation_tick(tick);
        client.send_input(tick, &step.to_le_bytes()).unwrap();
        if step.is_multiple_of(50) {
            client.send_clock_ping(now).unwrap();
        }
        client.driver_mut().flush(now);
        replicate(&mut server, tick, now, entity, component, Some(step as u32));
        let lose = step < 450 && step % 17 < 2;
        dropped += pump(&mut server, &mut client, now, lose);
        if client.latest_component_words(entity, component) == Some([step as u32].as_slice()) {
            progress += 1;
        }
    }
    for _ in 0..12 {
        now = now.saturating_add_micros(16_667);
        pump(&mut server, &mut client, now, false);
    }
    assert!(
        dropped > 0 && progress > 350,
        "dropped={dropped} current={progress}"
    );
    assert_eq!(client.last_server_tick(), Some(CompletedTick(BASE + 499)));
    assert_eq!(
        client.latest_component_words(entity, component),
        Some([499].as_slice())
    );
    assert_eq!(client.pending_input_count(), 0);
    assert!(server.disconnect_peer(sid, DisconnectReason::LocalClose(0)));
    for _ in 0..3 {
        pump(&mut server, &mut client, now, false);
    }
    assert_eq!(server.peer_count(), 0);
    assert!(!client.is_connected());
    assert!(pongs >= 5, "clock stalled: {pongs} responses");
    let hub = server.mux().driver(key).unwrap();
    assert_eq!(
        (hub.pending_handshake_count(), hub.active_session_count()),
        (0, 0)
    );
}

#[test]
fn soak_four_transport_full_stack_server_room_loopback() {
    // Exercise the shipped CLI, including its per-client InGame, spawn, update, typed RPC
    // and post-disconnect checks. One peer per transport prevents aggregate-only passes.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_reelback_loadgen"))
        .args([
            "--with-server-room",
            "--udp",
            "1",
            "--quic",
            "1",
            "--ws",
            "1",
            "--webrtc",
            "1",
            "--entities",
            "32",
            "--ticks",
            "24",
            "--parallel-threads",
            "2",
            "--pace-ms",
            "2",
            "--bad-auth",
            "4",
        ])
        .output()
        .unwrap();
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{report}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(report.contains(r#""in_game_peers": 4"#));
    assert!(report.contains(r#""leaked_sessions": 0"#));
    assert!(report.contains(r#""bad_auth_rejected": 4"#));
    assert!(!report.contains(r#""total_despawns": 0"#));
}
