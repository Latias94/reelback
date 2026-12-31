//! Wave B.3 Ergonomics & Adversarial Contract Suite:
//! 1. Zero `E0034` method ambiguity under `use reelback::prelude::*;` across ALL client/server drivers.
//! 2. 64-peer zero-copy `Payload` fan-out (`as_ptr` identity) + `BulkTransferManager::enqueue_broadcast`.
//! 3. Live loopback anti-priority-inversion over `wt-native`/`udp` + `ReliableFallback` WS admission
//!    (sheds `UnreliableLatest`, backpressures `UnreliableFast` with zero silent drops).
//! 4. 3-layer browser visibility pass-through (`ClientRoom` -> `FallbackTransportDriver` -> `BrowserCore`).
//! 5. Live non-`None` RTT / bandwidth telemetry across all 4 real drivers + `ServerRoom` egress budgeting.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

// Deliberately import the full user-facing prelude (brings BOTH `TransportDriver`,
// `ClientTransport`, AND `ServerTransport` into scope simultaneously!).
use reelback::prelude::*;
use reelback_core::{OutboundMessage, TransportEvent};
use reelback_simnet::{LinkProfile, SimNetwork};
use reelback_steam::{GnsClientDriver, GnsConfig, MockGnsNetwork};
use reelback_stress::webrtc_udp::{UdpWebRtcClientAdapter, UdpWebRtcServerAdapter};
use reelback_udp::{
    UdpClientCore, UdpClientDriver, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerDriver,
    UdpServerKeypair,
};
use reelback_webrtc::{WebRtcClientDriver, WebRtcConfig};
use reelback_webtransport_native::{
    ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
    WebTransportServerDriver,
};
use reelback_webtransport_web::{
    WebSocketWebConfig, WebSocketWebCore, WebTransportWebConfig, WebTransportWebCore, WorkerEvent,
};
use reelback_wire::{ComponentSchema, FieldDesc, FieldKind, SchemaTable, ViewMask};
use reelback_ws::{WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver};

#[test]
fn prelude_zero_e0034_ambiguity_across_all_client_and_server_drivers() {
    let now = Timestamp::from_millis(10);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // 1. InMemoryClientDriver: call ALL methods directly WITHOUT UFCS while prelude is in scope!
    let srv = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let mut mem_cli = srv.connect_local_client(Vec::new());
    let _ = mem_cli.capabilities();
    let _ = mem_cli.payload_limits();
    let _ = mem_cli.telemetry(now);
    let _ = mem_cli.try_send(OutboundMessage::fast_input(vec![1], None), now);
    mem_cli.flush(now);
    mem_cli.notify_visibility(true, now);
    assert!(!mem_cli.take_resync_needed());
    mem_cli.disconnect(DisconnectReason::LocalClose(0));

    // 2. FallbackTransportDriver: direct unqualified calls + mount_client into TransportMux!
    let connector = srv.connector();
    let mut fb = FallbackTransportDriver::boxed(
        vec![CandidateSpec::new("mem", 100)],
        ReconnectPolicy::no_reconnect(),
        move |_| Ok(Box::new(connector.connect_local_client(Vec::new()))),
    )
    .unwrap();
    let _ = fb.capabilities();
    let _ = fb.payload_limits();
    let _ = fb.telemetry(now);
    let _ = fb.try_send(OutboundMessage::fast_input(vec![1], None), now);
    fb.flush(now);
    fb.notify_visibility(false, now);
    let _ = fb.take_resync_needed();
    fb.disconnect(DisconnectReason::LocalClose(0));

    // TransportMux::mount_client mounts any ClientTransport cleanly without manual ClientAsDriver.
    let connector2 = srv.connector();
    let mut mux = TransportMux::new();
    let cli_key = mux.mount_client(connector2.connect_local_client(Vec::new()));
    let assigned_sid = mux.driver(cli_key).unwrap().session_id();
    assert_eq!(assigned_sid, SessionId::new(1, 1));

    // 3. UdpClientCore & UdpClientDriver: direct unqualified calls.
    let kp = UdpServerKeypair::from_secret_bytes([0x11; 32]);
    let pk = kp.public_key();
    let psk = UdpPsk::new([0x22; 32]);
    let mut udp_core = UdpClientCore::new(
        UdpPeerAddr::Virtual(1),
        pk,
        psk.clone(),
        [0x33; 32],
        Vec::new(),
        UdpConfig::default(),
        now,
    )
    .unwrap();
    let _ = udp_core.capabilities();
    let _ = udp_core.payload_limits();
    let _ = udp_core.telemetry(now);
    let _ = udp_core.try_send(OutboundMessage::fast_input(vec![1], None), now);
    udp_core.flush(now);
    udp_core.disconnect(DisconnectReason::LocalClose(0));

    let udp_srv = UdpServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0),
        kp,
        psk.clone(),
        SequentialAuthHook::default(),
        UdpConfig::default(),
        now,
    )
    .unwrap();
    let mut udp_drv = UdpClientDriver::connect(
        udp_srv.local_addr().unwrap(),
        udp_srv.public_key(),
        psk,
        Vec::new(),
        UdpConfig::default(),
        now,
    )
    .unwrap();
    let _ = udp_drv.capabilities();
    let _ = udp_drv.payload_limits();
    let _ = udp_drv.telemetry(now);
    let _ = udp_drv.try_send(OutboundMessage::fast_input(vec![1], None), now);
    udp_drv.flush(now);
    udp_drv.disconnect(DisconnectReason::LocalClose(0));

    // 4. WebSocketClientDriver & WebTransportClientDriver: direct unqualified calls.
    let ws_srv = WebSocketServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        WebSocketConfig::default(),
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .unwrap();
    let mut ws_cli = WebSocketClientDriver::connect(
        format!("ws://{}", ws_srv.local_addr()),
        reelback_ws::WebSocketTlsConfig::Plaintext,
        Vec::new(),
        WebSocketConfig::default(),
        rt.handle(),
    )
    .unwrap();
    let _ = ws_cli.capabilities();
    let _ = ws_cli.payload_limits();
    let _ = ws_cli.telemetry(now);
    let _ = ws_cli.try_send(OutboundMessage::fast_input(vec![1], None), now);
    ws_cli.flush(now);
    ws_cli.disconnect(DisconnectReason::LocalClose(0));

    let id = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let wt_srv = WebTransportServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        &id,
        WebTransportConfig::default(),
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .unwrap();
    let mut wt_cli = WebTransportClientDriver::connect(
        format!("https://{}", wt_srv.local_addr()),
        ClientTlsConfig::ServerCertificateHashes(vec![wt_srv.cert_sha256()]),
        Vec::new(),
        WebTransportConfig::default(),
        rt.handle(),
    )
    .unwrap();
    let _ = wt_cli.capabilities();
    let _ = wt_cli.payload_limits();
    let _ = wt_cli.telemetry(now);
    let _ = wt_cli.try_send(OutboundMessage::fast_input(vec![1], None), now);
    wt_cli.flush(now);
    wt_cli.disconnect(DisconnectReason::LocalClose(0));

    // 5. WebRtcClientDriver, GnsClientDriver, WebTransportWebCore, WebSocketWebCore —
    //    call every ClientTransport method directly on concrete types (never generic `C`) so
    //    any E0034 method ambiguity under `use reelback::prelude::*;` is caught at compile time!
    let mut rtc_cli = WebRtcClientDriver::new(
        WebRtcConfig::default(),
        SocketAddr::from(([127, 0, 0, 1], 45_001)),
        Vec::new(),
    )
    .unwrap();
    let mut ev_buf = Vec::new();
    let _ = rtc_cli.poll_client(now, &mut ev_buf, PollBudget::default());
    let _ = rtc_cli.capabilities();
    let _ = rtc_cli.payload_limits();
    let _ = rtc_cli.telemetry(now);
    let _ = rtc_cli.try_send(OutboundMessage::fast_input(vec![1], None), now);
    rtc_cli.flush(now);
    rtc_cli.notify_visibility(false, now);
    rtc_cli.notify_visibility(true, now);
    let _ = rtc_cli.take_resync_needed();
    rtc_cli.disconnect(DisconnectReason::LocalClose(0));

    let gns_net = MockGnsNetwork::new();
    let mut gns_cli =
        GnsClientDriver::new(gns_net.create_backend(), GnsConfig::default(), Vec::new()).unwrap();
    let _ = gns_cli.poll_client(now, &mut ev_buf, PollBudget::default());
    let _ = gns_cli.capabilities();
    let _ = gns_cli.payload_limits();
    let _ = gns_cli.telemetry(now);
    let _ = gns_cli.try_send(OutboundMessage::fast_input(vec![1], None), now);
    gns_cli.flush(now);
    gns_cli.notify_visibility(false, now);
    gns_cli.notify_visibility(true, now);
    let _ = gns_cli.take_resync_needed();
    gns_cli.disconnect(DisconnectReason::LocalClose(0));

    let mut wt_web = WebTransportWebCore::connect(
        "https://example.test".into(),
        Vec::new(),
        WebTransportWebConfig::default(),
    )
    .unwrap();
    let _ = wt_web.capabilities();
    let _ = wt_web.payload_limits();
    let _ = wt_web.telemetry(now);
    let _ = wt_web.try_send(OutboundMessage::fast_input(vec![1], None), now);
    wt_web.flush(now);
    wt_web.notify_visibility(false, now);
    let _ = wt_web.take_resync_needed();
    wt_web.disconnect(DisconnectReason::LocalClose(0));

    let mut ws_web = WebSocketWebCore::connect(
        "wss://example.test".into(),
        Vec::new(),
        WebSocketWebConfig::default(),
    )
    .unwrap();
    let _ = ws_web.capabilities();
    let _ = ws_web.payload_limits();
    let _ = ws_web.telemetry(now);
    let _ = ws_web.try_send(OutboundMessage::fast_input(vec![1], None), now);
    ws_web.flush(now);
    ws_web.notify_visibility(false, now);
    let _ = ws_web.take_resync_needed();
    ws_web.disconnect(DisconnectReason::LocalClose(0));
}

#[test]
fn sixty_four_peer_zero_copy_payload_fanout_and_bulk_broadcast() {
    const PEERS: usize = 64;
    const BLOB_BYTES: usize = 64 * 1024;
    let now = Timestamp::from_millis(10);

    let mut server = InMemoryServerDriver::new(
        InMemoryConfig {
            max_sessions: PEERS,
            max_pending_messages: 256,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let mut clients: Vec<_> = (0..PEERS)
        .map(|_| server.connect_local_client(Vec::new()))
        .collect();

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let _ = server.poll(now, &mut s_evs, PollBudget::default());
    let mut sids = Vec::with_capacity(PEERS);
    for ev in s_evs.drain(..) {
        if let TransportEvent::Connected { session, .. } = ev {
            sids.push(session);
        }
    }
    assert_eq!(sids.len(), PEERS);
    for c in &mut clients {
        c_evs.clear();
        let _ = c.poll_client(now, &mut c_evs, PollBudget::default());
        assert!(matches!(
            c_evs.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));
    }

    // 1. Direct O(1) zero-copy Payload broadcast across all 64 peers:
    //    every single client receives the EXACT same backing heap pointer!
    let shared = Payload::from((0..2048usize).map(|i| (i & 0xFF) as u8).collect::<Vec<_>>());
    let shared_ptr = shared.as_ptr();
    for &sid in &sids {
        server
            .try_send(sid, OutboundMessage::reliable_ordered(shared.clone()), now)
            .unwrap();
    }
    for c in &mut clients {
        c_evs.clear();
        let _ = c.poll_client(now, &mut c_evs, PollBudget::default());
        let [ClientTransportEvent::Message { payload, .. }] = c_evs.as_slice() else {
            panic!("expected single zero-copy broadcast message, got {c_evs:?}");
        };
        assert_eq!(payload.as_ptr(), shared_ptr);
        assert_eq!(payload.as_slice(), shared.as_slice());
    }

    // 2. 64-peer 64 KiB `BulkTransferManager::enqueue_broadcast` + full chunked reassembly.
    let mut mgr = BulkTransferManager::new(BulkManagerConfig {
        framing_overhead_bytes: 0,
        ..BulkManagerConfig::default()
    })
    .unwrap();
    let limits = PayloadLimits {
        max_unreliable_payload: 1150,
        max_reliable_message: 64 * 1024,
        preferred_bulk_chunk: 4096,
        revision: 1,
    };
    for &sid in &sids {
        mgr.register_peer(sid, limits).unwrap();
    }
    let big_blob = Payload::from(
        (0..BLOB_BYTES)
            .map(|i| ((i * 37 + 11) & 0xFF) as u8)
            .collect::<Vec<_>>(),
    );
    let results = mgr.enqueue_broadcast(sids.iter().copied(), big_blob.clone());
    assert_eq!(results.len(), PEERS);
    assert!(results.iter().all(|(_, r)| r.is_ok()));

    let mut reassemblers: Vec<_> = (0..PEERS)
        .map(|_| {
            BulkReassembler::new(BulkReassemblerConfig::from_payload_limits(limits, 0)).unwrap()
        })
        .collect();
    let mut completed = vec![None; PEERS];
    let mut total_transfers_done = 0usize;

    for round in 0..64 {
        let t = now.saturating_add_micros(round * 1000);
        let outcome = mgr.drive_all(4, |sid, frame| {
            server
                .try_send(sid, OutboundMessage::reliable_bulk(frame), t)
                .map_err(|r| r.error)
        });
        total_transfers_done += outcome.transfers_completed;
        assert!(outcome.errors.is_empty());
        for (idx, c) in clients.iter_mut().enumerate() {
            c_evs.clear();
            let _ = c.poll_client(t, &mut c_evs, PollBudget::default());
            for ev in c_evs.drain(..) {
                if let ClientTransportEvent::Message {
                    lane: Lane::ReliableBulk,
                    payload,
                    ..
                } = ev
                    && let Some(done) = reassemblers[idx].ingest(&payload, t).unwrap()
                {
                    completed[idx] = Some(done.payload);
                }
            }
        }
        if completed.iter().all(Option::is_some) {
            break;
        }
    }

    assert_eq!(total_transfers_done, PEERS);
    for (idx, got) in completed.into_iter().enumerate() {
        let got = got.unwrap_or_else(|| panic!("peer {idx} did not finish 64 KiB bulk broadcast"));
        assert_eq!(got.as_slice(), big_blob.as_slice());
    }
}

#[test]
fn live_anti_priority_inversion_and_ws_reliable_fallback_admission() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros().max(1) as u64);

    // Part A: Live WebSocket (`ReliableFallback`) under small inbound queue (cap = 4):
    //   1) Flood 24 `UnreliableLatest` snapshots while server holds PollBudget(0, 0) -> MUST shed cleanly!
    //   2) Send 16 `UnreliableFast` inputs while server holds PollBudget(0, 0) -> MUST backpressure TCP
    //      and deliver ALL 16 with ZERO silent drops once server resumes polling!
    let ws_cfg = WebSocketConfig {
        inbound_event_capacity: 4,
        ..Default::default()
    };
    let mut ws_srv = WebSocketServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        ws_cfg,
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .unwrap();
    let mut ws_cli = WebSocketClientDriver::connect(
        format!("ws://{}", ws_srv.local_addr()),
        reelback_ws::WebSocketTlsConfig::Plaintext,
        Vec::new(),
        ws_cfg,
        rt.handle(),
    )
    .unwrap();

    let (mut s_evs, mut c_evs) = (Vec::new(), Vec::new());
    let mut ws_sid = None;
    let mut ws_cli_connected = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while (ws_sid.is_none() || !ws_cli_connected) && Instant::now() < deadline {
        let t = now();
        s_evs.clear();
        let _ = ws_srv.poll(t, &mut s_evs, PollBudget::default());
        for ev in s_evs.drain(..) {
            if let TransportEvent::Connected { session, .. } = ev {
                ws_sid = Some(session);
            }
        }
        c_evs.clear();
        let _ = ws_cli.poll_client(t, &mut c_evs, PollBudget::default());
        if c_evs
            .iter()
            .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
        {
            ws_cli_connected = true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let ws_sid = ws_sid.expect("WS server connected");
    assert!(ws_cli_connected);

    // Hold server with zero budget while sending `UnreliableLatest` snapshots across TCP.
    // Wait until each snapshot is handed off from the client's `LatestSnapshotSlot` to TCP before
    // submitting the next one so the stream genuinely saturates the server's 4-slot inbound queue
    // (instead of coalescing locally on the client) and deterministically proves server shedding!
    let mut sent_to_tcp = 0usize;
    for i in 0..24u8 {
        ws_cli
            .try_send(OutboundMessage::fast_snapshot(vec![i; 64], None), now())
            .unwrap();
        ws_cli.flush(now());
        sent_to_tcp += 1;
        let handoff_deadline = Instant::now() + Duration::from_secs(2);
        while ws_cli
            .telemetry(now())
            .is_some_and(|t| t.lanes[Lane::UnreliableLatest.index()].queued_messages > 0)
            && Instant::now() < handoff_deadline
        {
            let _ = ws_srv.poll(
                now(),
                &mut s_evs,
                PollBudget {
                    max_events: 0,
                    max_bytes: 0,
                },
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        if ws_srv.telemetry(ws_sid, now()).unwrap().application_drops > 0 && sent_to_tcp >= 12 {
            break;
        }
    }
    let drop_deadline = Instant::now() + Duration::from_secs(4);
    while ws_srv.telemetry(ws_sid, now()).unwrap().application_drops == 0
        && Instant::now() < drop_deadline
    {
        let _ = ws_srv.poll(
            now(),
            &mut s_evs,
            PollBudget {
                max_events: 0,
                max_bytes: 0,
            },
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        ws_srv.telemetry(ws_sid, now()).unwrap().application_drops > 0,
        "WS server must deterministically observe UnreliableLatest shedding while paused"
    );
    ws_cli
        .try_send(
            OutboundMessage::reliable_ordered(b"ws-marker".to_vec()),
            now(),
        )
        .unwrap();
    ws_cli.flush(now());
    let mut saw_marker = false;
    let mut latest_rx = 0usize;
    let deadline = Instant::now() + Duration::from_secs(4);
    while !saw_marker && Instant::now() < deadline {
        s_evs.clear();
        let _ = ws_srv.poll(now(), &mut s_evs, PollBudget::default());
        for ev in s_evs.drain(..) {
            if let TransportEvent::Message(m) = ev {
                if m.lane == Lane::UnreliableLatest {
                    latest_rx += 1;
                } else if m.lane == Lane::ReliableOrdered && m.payload == b"ws-marker" {
                    saw_marker = true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(saw_marker);
    assert!(
        latest_rx < sent_to_tcp,
        "WS ReliableFallback must shed stale UnreliableLatest snapshots under saturation (got {latest_rx}/{sent_to_tcp})"
    );
    let srv_drops = ws_srv.telemetry(ws_sid, now()).unwrap().application_drops;
    let cli_drops = ws_cli.telemetry(now()).unwrap().application_drops;
    assert!(
        srv_drops + cli_drops >= (sent_to_tcp - latest_rx) as u64 && srv_drops > 0,
        "shedding UnreliableLatest must account application_drops on server (srv={srv_drops}, cli={cli_drops}, rx={latest_rx}, sent={sent_to_tcp})"
    );

    // Now send 16 `UnreliableFast` inputs while holding server with zero budget -> MUST NOT drop ANY!
    // Because `reelback-ws` round-robins across lanes (anti-HoL), the `ReliableOrdered` marker may
    // legitimately overtake queued `UnreliableFast` inputs; wait for both the marker and all 16 inputs,
    // and verify server `application_drops` does not increase during the `UnreliableFast` burst.
    let drops_before_fast = ws_srv.telemetry(ws_sid, now()).unwrap().application_drops;
    for i in 0..16u8 {
        ws_cli
            .try_send(OutboundMessage::fast_input(vec![0xE0 + i], None), now())
            .unwrap();
    }
    ws_cli
        .try_send(
            OutboundMessage::reliable_ordered(b"ws-inputs-done".to_vec()),
            now(),
        )
        .unwrap();
    ws_cli.flush(now());
    for _ in 0..20 {
        let _ = ws_srv.poll(
            now(),
            &mut s_evs,
            PollBudget {
                max_events: 0,
                max_bytes: 0,
            },
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut fast_inputs = Vec::new();
    let mut inputs_done = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while !(inputs_done && fast_inputs.len() >= 16) && Instant::now() < deadline {
        s_evs.clear();
        let _ = ws_srv.poll(now(), &mut s_evs, PollBudget::default());
        for ev in s_evs.drain(..) {
            if let TransportEvent::Message(m) = ev {
                if m.lane == Lane::UnreliableFast {
                    fast_inputs.push(m.payload[0]);
                } else if m.lane == Lane::ReliableOrdered && m.payload == b"ws-inputs-done" {
                    inputs_done = true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(inputs_done);
    assert_eq!(
        ws_srv.telemetry(ws_sid, now()).unwrap().application_drops,
        drops_before_fast,
        "WS ReliableFallback MUST NOT count any application_drops on UnreliableFast inputs"
    );
    assert_eq!(
        fast_inputs,
        (0..16u8).map(|i| 0xE0 + i).collect::<Vec<_>>(),
        "WS ReliableFallback MUST backpressure UnreliableFast inputs instead of silently dropping them"
    );

    // Part B: Live QUIC WebTransport anti-priority-inversion:
    //   Flood 32 `UnreliableFast` datagrams while holding server at zero budget, then send
    //   `ReliableOrdered` + `ReliableOrderedGameplay` -> both MUST arrive intact!
    let wt_cfg = WebTransportConfig {
        inbound_event_capacity: 4,
        ..Default::default()
    };
    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let mut wt_srv = WebTransportServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        &identity,
        wt_cfg,
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .unwrap();
    let mut wt_cli = WebTransportClientDriver::connect(
        format!("https://{}", wt_srv.local_addr()),
        ClientTlsConfig::ServerCertificateHashes(vec![wt_srv.cert_sha256()]),
        Vec::new(),
        wt_cfg,
        rt.handle(),
    )
    .unwrap();
    let mut wt_connected = (false, false);
    let deadline = Instant::now() + Duration::from_secs(4);
    while !(wt_connected.0 && wt_connected.1) && Instant::now() < deadline {
        s_evs.clear();
        let _ = wt_srv.poll(now(), &mut s_evs, PollBudget::default());
        if s_evs
            .iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
        {
            wt_connected.0 = true;
        }
        c_evs.clear();
        let _ = wt_cli.poll_client(now(), &mut c_evs, PollBudget::default());
        if c_evs
            .iter()
            .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
        {
            wt_connected.1 = true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(wt_connected.0 && wt_connected.1);

    for i in 0..32u8 {
        let _ = wt_cli.try_send(OutboundMessage::fast_input(vec![i; 64], None), now());
    }
    wt_cli
        .try_send(
            OutboundMessage::reliable_ordered(b"wt-struct".to_vec()),
            now(),
        )
        .unwrap();
    wt_cli
        .try_send(
            OutboundMessage::reliable_gameplay(b"wt-gameplay".to_vec()),
            now(),
        )
        .unwrap();
    wt_cli.flush(now());
    for _ in 0..20 {
        let _ = wt_srv.poll(
            now(),
            &mut s_evs,
            PollBudget {
                max_events: 0,
                max_bytes: 0,
            },
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let (mut got_struct, mut got_gameplay) = (false, false);
    let deadline = Instant::now() + Duration::from_secs(4);
    while !(got_struct && got_gameplay) && Instant::now() < deadline {
        s_evs.clear();
        let _ = wt_srv.poll(now(), &mut s_evs, PollBudget::default());
        for ev in s_evs.drain(..) {
            if let TransportEvent::Message(m) = ev {
                if m.lane == Lane::ReliableOrdered && m.payload == b"wt-struct" {
                    got_struct = true;
                }
                if m.lane == Lane::ReliableOrderedGameplay && m.payload == b"wt-gameplay" {
                    got_gameplay = true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        got_struct && got_gameplay,
        "datagram flood must never starve ReliableOrdered or ReliableOrderedGameplay on QUIC WT"
    );
}

#[test]
fn browser_visibility_resync_passthrough_through_client_room_and_fallback() {
    for is_ws in [false, true] {
        let t0 = Timestamp::from_millis(100);
        let fallback = FallbackTransportDriver::boxed(
            vec![CandidateSpec::new(if is_ws { "ws" } else { "wt" }, 1_000)],
            ReconnectPolicy::no_reconnect(),
            move |_| -> Result<Box<dyn ClientTransport>, DisconnectReason> {
                if is_ws {
                    let mut core = WebSocketWebCore::connect(
                        "wss://example.test".into(),
                        Vec::new(),
                        WebSocketWebConfig {
                            hidden_resync_threshold_us: 1_000_000,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                    core.push_worker_event(
                        WorkerEvent::Connected {
                            bulk_streams: 1,
                            max_reliable_message: 65_536,
                            max_unreliable_payload: 1200,
                            preferred_bulk_chunk: 16_384,
                        },
                        t0,
                    );
                    Ok(Box::new(core))
                } else {
                    let mut core = WebTransportWebCore::connect(
                        "https://example.test".into(),
                        Vec::new(),
                        WebTransportWebConfig {
                            hidden_resync_threshold_us: 1_000_000,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                    core.push_worker_event(
                        WorkerEvent::Connected {
                            bulk_streams: 2,
                            max_reliable_message: 65_536,
                            max_unreliable_payload: 1200,
                            preferred_bulk_chunk: 16_384,
                        },
                        t0,
                    );
                    Ok(Box::new(core))
                }
            },
        )
        .unwrap();

        let mut room = ClientRoom::new(fallback, SchemaTable::new(), ClientRoomConfig::default());
        let mut events = Vec::new();
        let _ = room.poll(t0, PollBudget::default(), &mut events);
        assert!(room.is_connected());
        assert!(!room.take_resync_needed());

        // Real browser background-tab pause: hide at t0, do NOT call room.poll while hidden
        // (simulating suspended rAF), then return visible 1.5s later!
        room.notify_visibility(false, t0);
        room.notify_visibility(true, t0.saturating_add_micros(1_500_000));
        assert!(
            room.take_resync_needed(),
            "ClientRoom -> FallbackTransportDriver -> BrowserCore (is_ws={is_ws}) must propagate resync even with zero polls while hidden"
        );
        assert!(!room.take_resync_needed());
    }
}

#[test]
fn live_telemetry_non_none_and_server_room_egress_adapts() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros().max(1) as u64);

    static FIELDS: [FieldDesc; 1] =
        [
            FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1000 })
                .with_view(ViewMask::PUBLIC),
        ];
    let schema = ComponentSchema::new("Unit", 1, &FIELDS).unwrap();
    let comp = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let mut srv_cfg = ServerRoomConfig::wan_tuned(EgressBudgetConfig::default());
    srv_cfg.max_datagram_bytes = 1200;
    let mut server = ServerRoom::new(schemas.clone(), srv_cfg);

    // Mount all 4 real drivers into one ServerRoom with disjoint PeerIds.
    let psk = UdpPsk::new([0x7A; 32]);
    let udp_srv = UdpServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0),
        UdpServerKeypair::from_secret_bytes([0x7B; 32]),
        psk.clone(),
        |_: &[u8]| Ok(PeerId(1)),
        UdpConfig::default(),
        now(),
    )
    .unwrap();
    let udp_addr = udp_srv.local_addr().unwrap();
    let udp_pk = udp_srv.public_key();
    server.mount_driver(udp_srv);

    let id = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let wt_cfg = WebTransportConfig::default();
    let wt_srv = WebTransportServerDriver::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &id,
        wt_cfg,
        |_: &[u8]| Ok(PeerId(2)),
        rt.handle(),
    )
    .unwrap();
    let wt_url = format!("https://{}", wt_srv.local_addr());
    let wt_hash = wt_srv.cert_sha256();
    server.mount_driver(wt_srv);

    let ws_cfg = WebSocketConfig {
        keepalive_interval_ms: 20,
        ..Default::default()
    };
    let ws_srv = WebSocketServerDriver::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ws_cfg,
        |_: &[u8]| Ok(PeerId(3)),
        rt.handle(),
    )
    .unwrap();
    let ws_url = format!("ws://{}", ws_srv.local_addr());
    server.mount_driver(ws_srv);

    let rtc_cfg = WebRtcConfig::default();
    let (rtc_srv, rtc_sig) =
        UdpWebRtcServerAdapter::bind_loopback(rtc_cfg.clone(), |_: &[u8]| Ok(PeerId(4))).unwrap();
    server.mount_driver(rtc_srv);

    let mut clients: Vec<(&'static str, ClientRoom<Box<dyn ClientTransport>>)> = vec![
        (
            "udp",
            ClientRoom::new(
                Box::new(
                    UdpClientDriver::connect(
                        udp_addr,
                        udp_pk,
                        psk,
                        Vec::new(),
                        UdpConfig::default(),
                        now(),
                    )
                    .unwrap(),
                ),
                schemas.clone(),
                ClientRoomConfig::default(),
            ),
        ),
        (
            "wt-native",
            ClientRoom::new(
                Box::new(
                    WebTransportClientDriver::connect(
                        wt_url,
                        ClientTlsConfig::ServerCertificateHashes(vec![wt_hash]),
                        Vec::new(),
                        wt_cfg,
                        rt.handle(),
                    )
                    .unwrap(),
                ),
                schemas.clone(),
                ClientRoomConfig::default(),
            ),
        ),
        (
            "ws",
            ClientRoom::new(
                Box::new(
                    WebSocketClientDriver::connect(
                        ws_url,
                        reelback_ws::WebSocketTlsConfig::Plaintext,
                        Vec::new(),
                        ws_cfg,
                        rt.handle(),
                    )
                    .unwrap(),
                ),
                schemas.clone(),
                ClientRoomConfig::default(),
            ),
        ),
        (
            "webrtc",
            ClientRoom::new(
                Box::new(
                    UdpWebRtcClientAdapter::connect_loopback(rtc_cfg, Vec::new(), &rtc_sig, now())
                        .unwrap()
                        .0,
                ),
                schemas,
                ClientRoomConfig::default(),
            ),
        ),
    ];

    let entity = EntityKey::try_from_raw(1, 0).unwrap();
    let (mut s_evs, mut c_evs) = (Vec::new(), Vec::new());
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut tick = 0u64;
    let mut observed_non_none = [false; 4];

    while Instant::now() < deadline {
        let t = now();
        s_evs.clear();
        let _ = server.poll(t, PollBudget::default(), &mut s_evs);
        for (idx, (_, room)) in clients.iter_mut().enumerate() {
            c_evs.clear();
            let _ = room.poll(t, PollBudget::default(), &mut c_evs);
            if room.is_connected() && room.stage() == PeerStage::Loading {
                let _ = room.signal_in_game();
            }
            if room.stage() == PeerStage::InGame {
                let _ = room.send_input(CompletedTick(tick.max(1)), &tick.to_le_bytes());
                room.driver_mut().flush(t);
            }
            if let Some(tel) = room.telemetry(t)
                && tel.smoothed_rtt_us.is_some()
            {
                observed_non_none[idx] = true;
            }
        }
        if server.in_game_peer_count() == clients.len() {
            tick += 1;
            let ct = CompletedTick(tick);
            server
                .upsert_component(entity, comp, ct, &[(tick as u32) % 1000], false)
                .unwrap();
            let _ = server.broadcast_tick(
                ct,
                t,
                |_, _, vis, cands| {
                    vis.push((entity, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity,
                        component: comp,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1500,
                        spawn_gen: 0,
                    });
                },
                &mut NoopTelemetrySink,
            );
            if tick >= 12 && observed_non_none.iter().all(|&ok| ok) {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(server.in_game_peer_count(), 4);
    for (idx, (name, room)) in clients.iter().enumerate() {
        let tel = room.telemetry(now()).expect("connected telemetry");
        assert!(
            observed_non_none[idx] || tel.smoothed_rtt_us.is_some(),
            "{name} driver must report non-None smoothed_rtt_us (got {tel:?})"
        );
        if *name == "udp" || *name == "wt-native" {
            assert!(
                tel.estimated_bandwidth_bps.is_some(),
                "{name} driver must report non-None estimated_bandwidth_bps (got {tel:?})"
            );
        }
        // Clean loopback MUST NEVER suffer phantom 50%/100% loss telemetry!
        if let Some(loss) = tel.packet_loss_ppm {
            assert!(
                loss <= 10_000,
                "{name} driver reported phantom loss on clean loopback: {loss} ppm ({tel:?})"
            );
        }
    }
    let status = server.egress_status();
    assert!(
        status.active_peer_budget_bytes > 0,
        "wan_tuned ServerRoom must compute active per-peer egress budget (got {status:?})"
    );
    for (sid, _) in server.in_game_peers() {
        let s_tel = server
            .peer_telemetry(sid, now())
            .expect("server peer telemetry");
        if let Some(loss) = s_tel.packet_loss_ppm {
            assert!(
                loss <= 10_000,
                "server reported phantom loss on clean loopback for {sid:?}: {loss} ppm ({s_tel:?})"
            );
        }
    }
}

#[test]
fn server_room_egress_adapts_downward_under_lower_bandwidth_capacity() {
    static FIELDS: [FieldDesc; 1] =
        [
            FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1000 })
                .with_view(ViewMask::PUBLIC),
        ];
    let schema = ComponentSchema::new("Unit", 1, &FIELDS).unwrap();
    let comp = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let run_with_bw = |bw_bytes_per_sec: u64| -> (usize, usize) {
        let net = SimNetwork::new(77);
        let srv_drv = net.create_endpoint();
        let cli_drv = net.create_endpoint();
        let mut profile = LinkProfile::lan();
        profile.jitter_us = 0;
        profile.one_way_latency_us = 10_000;
        profile.bandwidth_bytes_per_sec = Some(bw_bytes_per_sec);
        let (_sa, sb) = net
            .try_connect_pair(&srv_drv, &cli_drv, profile, profile)
            .unwrap();

        let mut cfg = ServerRoomConfig::wan_tuned(EgressBudgetConfig {
            max_room_egress_bps: 10_000_000,
            max_peer_egress_bps: 0,
            nominal_tick_hz: 60,
            min_peer_datagram_bytes: 64,
            per_packet_overhead_bytes: 0,
            respect_peer_telemetry: true,
        });
        cfg.max_datagram_bytes = 1200;
        let mut server = ServerRoom::new(schemas.clone(), cfg);
        server.mount_driver(srv_drv);
        let mut client = ClientRoom::new(
            SingleSessionClient::new(cli_drv, sb),
            schemas.clone(),
            ClientRoomConfig::default(),
        );

        // Bring client into PeerStage::InGame so ServerRoom actively budgets egress for it.
        let mut now = Timestamp::from_millis(10);
        let mut s_evs = Vec::new();
        let mut c_evs = Vec::new();
        for _ in 0..8 {
            let _ = server.poll(now, PollBudget::default(), &mut s_evs);
            let _ = client.poll(now, PollBudget::default(), &mut c_evs);
            if client.is_connected() && client.stage() == PeerStage::Loading {
                let _ = client.signal_in_game();
            }
            client.driver_mut().flush(now);
            now = now.saturating_add_micros(20_000);
            if server.in_game_peer_count() == 1 {
                break;
            }
        }
        assert_eq!(server.in_game_peer_count(), 1);

        // Populate 24 distinct entities and broadcast 30 ticks (0.5s at 60 Hz) to observe sustained
        // token-bucket budgeting, throttling, and total emitted bytes under link capacity.
        let entities: Vec<EntityKey> = (1..=24u64)
            .map(|id| EntityKey::try_from_raw(id, 0).unwrap())
            .collect();
        let mut total_packets = 0usize;
        for step in 1..=30u64 {
            now = now.saturating_add_micros(16_667);
            let ct = CompletedTick(step);
            for (idx, &e) in entities.iter().enumerate() {
                server
                    .upsert_component(e, comp, ct, &[(idx as u32 + step as u32) % 1000], false)
                    .unwrap();
            }
            total_packets += server
                .broadcast_tick(
                    ct,
                    now,
                    |_, _, vis, cands| {
                        for &e in &entities {
                            vis.push((e, ViewMask::PUBLIC));
                            cands.push(PriorityCandidate {
                                entity: e,
                                component: comp,
                                view: ViewMask::PUBLIC,
                                base_relevance: 1200,
                                spawn_gen: 0,
                            });
                        }
                    },
                    &mut NoopTelemetrySink,
                )
                .unwrap();
            let _ = client.poll(now, PollBudget::default(), &mut c_evs);
            client.driver_mut().flush(now);
            let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        }
        let bytes_sent = server
            .in_game_peers()
            .next()
            .and_then(|(sid, _)| server.peer_telemetry(sid, now))
            .map(|t| t.tx_bytes as usize)
            .unwrap_or(0);
        assert!(
            total_packets >= 1,
            "expected state batches to be transmitted at bw={bw_bytes_per_sec} B/s"
        );
        (server.egress_status().active_peer_budget_bytes, bytes_sent)
    };

    // High-capacity 120 KB/s link vs constrained 12 KB/s link at 60 Hz:
    // `ServerRoom` MUST scale its per-peer egress budget and emitted bytes strictly downward!
    let (high_budget, high_sent) = run_with_bw(120_000);
    let (low_budget, low_sent) = run_with_bw(12_000);
    assert!(
        high_budget > low_budget * 4,
        "ServerRoom egress budget did not adapt downward: high={high_budget} low={low_budget}"
    );
    assert!(
        high_sent > low_sent,
        "ServerRoom emitted bytes did not adapt downward: high_sent={high_sent} low_sent={low_sent} low_budget={low_budget}"
    );
}
