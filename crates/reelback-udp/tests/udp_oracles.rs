//! Security, anti-amplification, anti-replay, 3-lane KCP ARQ, and real OS UDP loopback oracles.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Key, KeyInit, Nonce};
use reelback_core::{
    AuthHook, DisconnectReason, Lane, OutboundMessage, PeerId, PollBudget, ReliabilityOwner,
    SequentialAuthHook, SessionId, Timestamp, TransportDriver, TransportEvent, TransportMux,
    UnreliableCapability,
};
use reelback_udp::crypto::{CookieSecret, CryptoError, Direction, ReplayWindow, SessionKeys};
use reelback_udp::wire::{
    COOKIE_CHALLENGE_BYTES, DATA_HEADER_BYTES, MIN_CLIENT_HELLO_BYTES, TAG_DATA,
    encode_client_hello,
};
use reelback_udp::{
    UdpClientCore, UdpClientDriver, UdpConfig, UdpDatagram, UdpPeerAddr, UdpPsk, UdpServerCore,
    UdpServerDriver,
};

struct RejectingAuth(u16);

impl AuthHook for RejectingAuth {
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        if auth_payload == b"valid-token" {
            Ok(PeerId(77))
        } else {
            Err(self.0)
        }
    }
}

fn pump_virtual(
    server: &mut UdpServerCore<impl AuthHook>,
    client: &mut UdpClientCore,
    addrs: (UdpPeerAddr, UdpPeerAddr),
    now: Timestamp,
    drop_filter: impl Fn(bool, usize, &UdpDatagram) -> bool,
    server_events: &mut Vec<TransportEvent>,
    client_events: &mut Vec<TransportEvent>,
) {
    let (server_addr, client_addr) = addrs;
    let mut c2s_idx = 0usize;
    for d in client.drain_outbound() {
        c2s_idx += 1;
        if !drop_filter(true, c2s_idx, &d) {
            server.receive_datagram(client_addr, &d.payload, now);
        }
    }
    server.poll(now, server_events, PollBudget::default());

    let mut s2c_idx = 0usize;
    for d in server.drain_outbound() {
        s2c_idx += 1;
        if !drop_filter(false, s2c_idx, &d) {
            client.receive_datagram(server_addr, &d.payload, now);
        }
    }
    client.poll(now, client_events, PollBudget::default());
}

#[test]
fn rfc8439_aead_vector_and_directional_key_separation() {
    // Official RFC 8439 Section 2.8.2 ChaCha20-Poly1305 test vector.
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];

    let cipher = ChaCha20Poly1305::new(&Key::from(key));
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(
            &Nonce::from(nonce),
            &aad,
            InOutBuf::from(buf.as_mut_slice()),
        )
        .unwrap();
    assert_eq!(buf.as_slice(), expected_ct.as_slice());
    assert_eq!(tag.as_slice(), expected_tag.as_slice());

    // SessionKeys directional separation & AAD/tag tamper rejection.
    let keys = SessionKeys::derive(&UdpPsk::new([0x5Au8; 32]), &[0x11u8; 24], &[0x22u8; 24]);
    let mut msg = b"reelback-udp-payload".to_vec();
    let tag = keys
        .encrypt_in_place_detached(Direction::ClientToServer, 42, b"header-aad", &mut msg)
        .unwrap();

    // Wrong direction MUST fail.
    let mut wrong_dir = msg.clone();
    assert_eq!(
        keys.decrypt_in_place_detached(
            Direction::ServerToClient,
            42,
            b"header-aad",
            &mut wrong_dir,
            &tag
        ),
        Err(CryptoError::AuthFailed)
    );
    // Tampered AAD MUST fail.
    let mut wrong_aad = msg.clone();
    assert_eq!(
        keys.decrypt_in_place_detached(
            Direction::ClientToServer,
            42,
            b"header-BAD",
            &mut wrong_aad,
            &tag
        ),
        Err(CryptoError::AuthFailed)
    );
    // Bit-flipped ciphertext MUST fail.
    let mut tampered = msg.clone();
    tampered[0] ^= 0x01;
    assert_eq!(
        keys.decrypt_in_place_detached(
            Direction::ClientToServer,
            42,
            b"header-aad",
            &mut tampered,
            &tag
        ),
        Err(CryptoError::AuthFailed)
    );
    // Valid decrypt succeeds.
    keys.decrypt_in_place_detached(Direction::ClientToServer, 42, b"header-aad", &mut msg, &tag)
        .unwrap();
    assert_eq!(msg.as_slice(), b"reelback-udp-payload");
}

#[test]
fn anti_amplification_cookie_rotation_and_zero_pre_auth_state() {
    let psk = UdpPsk::new([0x33u8; 32]);
    let cfg = UdpConfig {
        cookie_rotation_us: 10_000_000,
        ..UdpConfig::default()
    };
    let mut server = UdpServerCore::new(
        psk.clone(),
        [0xAAu8; 32],
        RejectingAuth(401),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let client_addr = UdpPeerAddr::V4([10, 0, 0, 5], 40001);
    let spoofed_addr = UdpPeerAddr::V4([10, 0, 0, 99], 40001);

    // 1. Undersized ClientHello (< 128 B) MUST get ZERO reply (anti-amplification).
    let mut short_hello = encode_client_hello(&[0x44u8; 24]);
    short_hello.truncate(MIN_CLIENT_HELLO_BYTES - 1);
    server.receive_datagram(client_addr, &short_hello, Timestamp::from_millis(10));
    assert!(server.drain_outbound().is_empty());
    assert_eq!(server.active_session_count(), 0);

    // 2. Valid 128 B ClientHello gets 73 B CookieChallenge (< 0.58x) and allocates 0 sessions.
    let valid_hello = encode_client_hello(&[0x44u8; 24]);
    assert_eq!(valid_hello.len(), MIN_CLIENT_HELLO_BYTES);
    server.receive_datagram(client_addr, &valid_hello, Timestamp::from_millis(10));
    let challenges = server.drain_outbound();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].payload.len(), COOKIE_CHALLENGE_BYTES);
    assert!(challenges[0].payload.len() < valid_hello.len());
    assert_eq!(server.active_session_count(), 0);

    // 3. Build a ClientConnect from that challenge and test address binding + epoch rotation.
    let server_addr = UdpPeerAddr::V4([10, 0, 0, 1], 9000);
    let mut client = UdpClientCore::new(
        server_addr,
        psk.clone(),
        [0x44u8; 24],
        b"valid-token".to_vec(),
        cfg.clone(),
        Timestamp::from_millis(10),
    );
    let _ = client.drain_outbound(); // discard client's initial hello
    client.receive_datagram(
        server_addr,
        &challenges[0].payload,
        Timestamp::from_millis(20),
    );
    let connect_pkts = client.drain_outbound();
    assert_eq!(connect_pkts.len(), 1);

    // Cookie replayed from a DIFFERENT source IP MUST be rejected with 0 sessions allocated.
    server.receive_datagram(
        spoofed_addr,
        &connect_pkts[0].payload,
        Timestamp::from_millis(25),
    );
    assert_eq!(server.active_session_count(), 0);
    assert!(server.drain_outbound().is_empty());

    // Advance by ONE rotation period (epoch 1 -> 2): cookie from epoch 1 MUST still succeed via grace window!
    server.receive_datagram(
        client_addr,
        &connect_pkts[0].payload,
        Timestamp::from_micros(10_000_000),
    );
    assert_eq!(server.cookie_epoch(), 2);
    assert_eq!(server.active_session_count(), 1);
    let accept_pkts = server.drain_outbound();
    assert_eq!(accept_pkts.len(), 1);

    // Verify CookieSecret rejects cookies older than previous epoch (2 rotations).
    let mut secret = CookieSecret::new([0xBBu8; 32], 0);
    let sn = secret.derive_server_nonce(client_addr, &[1u8; 24]);
    let c1 = secret.compute_current(client_addr, &[1u8; 24], &sn);
    assert!(secret.verify(1, client_addr, &[1u8; 24], &sn, &c1));
    secret.maybe_rotate(10_000_000, 10_000_000); // epoch 2
    assert!(secret.verify(1, client_addr, &[1u8; 24], &sn, &c1));
    secret.maybe_rotate(20_000_000, 10_000_000); // epoch 3
    assert!(!secret.verify(1, client_addr, &[1u8; 24], &sn, &c1));

    // Wrong auth token returns authenticated AuthRejected(401) and allocates 0 extra sessions.
    let mut bad_client = UdpClientCore::new(
        server_addr,
        psk,
        [0x55u8; 24],
        b"bad-token".to_vec(),
        cfg,
        Timestamp::from_millis(50),
    );
    let mut sev = Vec::new();
    let mut cev = Vec::new();
    for step in 0..4 {
        let now = Timestamp::from_millis(50 + step * 10);
        pump_virtual(
            &mut server,
            &mut bad_client,
            (server_addr, UdpPeerAddr::V4([10, 0, 0, 6], 40002)),
            now,
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    assert!(cev.iter().any(|e| matches!(
        e,
        TransportEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(401),
            ..
        }
    )));
    assert_eq!(server.active_session_count(), 1);
}

#[test]
fn anti_replay_window_and_unauthenticated_high_seq_dos_defense() {
    let mut win = ReplayWindow::new();
    assert!(!win.check(0));
    assert_eq!(win.accept(0), Err(CryptoError::ReplayedOrStale));
    assert_eq!(win.accept(1), Ok(0));
    assert_eq!(win.accept(1), Err(CryptoError::ReplayedOrStale));
    assert_eq!(win.accept(10), Ok(8));
    assert_eq!(win.accept(5), Ok(0));
    assert_eq!(win.accept(5), Err(CryptoError::ReplayedOrStale));
    assert_eq!(win.accept(80), Ok(69));
    // `80 - 64 = 16` is now outside the 64-packet window.
    assert_eq!(win.accept(16), Err(CryptoError::ReplayedOrStale));
    assert_eq!(win.accept(17), Ok(0));

    // End-to-end spoofed `seq = u64::MAX - 5` packet MUST NOT wedge real session traffic!
    let psk = UdpPsk::new([0x77u8; 32]);
    let cfg = UdpConfig::default();
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);
    let mut server = UdpServerCore::new(
        psk.clone(),
        [0x11u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        psk,
        [0x22u8; 24],
        b"ok".to_vec(),
        cfg,
        Timestamp::ZERO,
    );
    let mut sev = Vec::new();
    let mut cev = Vec::new();
    for i in 0..4 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(i * 10),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    let client_sid = client.session_id();
    assert!(
        cev.iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );

    // Send 1 authentic fast packet to capture valid wire `conn_id`.
    client
        .try_send(
            client_sid,
            OutboundMessage::fast_input(b"pkt-1".to_vec(), None),
        )
        .unwrap();
    client.flush(Timestamp::from_millis(50));
    let real_pkt = client.drain_outbound().pop().unwrap();
    let conn_id_bytes = real_pkt.payload[1..9].to_vec();

    // Inject spoofed packet with `seq = u64::MAX - 5` and bogus AEAD tag BEFORE real packet.
    let mut spoof = vec![0u8; DATA_HEADER_BYTES + 24];
    spoof[0] = TAG_DATA;
    spoof[1..9].copy_from_slice(&conn_id_bytes);
    spoof[9..17].copy_from_slice(&(u64::MAX - 5).to_le_bytes());
    server.receive_datagram(client_addr, &spoof, Timestamp::from_millis(55));

    // Authentic packet `seq = 1` MUST still succeed!
    server.receive_datagram(client_addr, &real_pkt.payload, Timestamp::from_millis(56));
    sev.clear();
    server.poll(Timestamp::from_millis(56), &mut sev, PollBudget::default());
    assert!(sev.iter().any(|e| matches!(
        e,
        TransportEvent::Message(m) if m.lane == Lane::UnreliableFast && m.payload == b"pkt-1"
    )));

    // Replaying `real_pkt` MUST be rejected!
    server.receive_datagram(client_addr, &real_pkt.payload, Timestamp::from_millis(57));
    sev.clear();
    server.poll(Timestamp::from_millis(57), &mut sev, PollBudget::default());
    assert!(sev.is_empty());
}

#[test]
fn three_lane_isolation_kcp_fast_retransmit_and_lazy_bulk_recovery() {
    let psk = UdpPsk::new([0x99u8; 32]);
    let mut cfg = UdpConfig::default();
    cfg.reliable.initial_rto_us = 40_000;
    cfg.reliable.min_rto_us = 20_000;
    cfg.reliable.fast_resend_threshold = 2;
    cfg.keepalive_interval_us = 50_000;

    let server_addr = UdpPeerAddr::Virtual(10);
    let client_addr = UdpPeerAddr::Virtual(20);
    let mut server = UdpServerCore::new(
        psk.clone(),
        [0xCCu8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        psk,
        [0xDDu8; 24],
        b"player-1".to_vec(),
        cfg,
        Timestamp::ZERO,
    );

    let mut sev = Vec::new();
    let mut cev = Vec::new();
    for i in 0..4 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(i * 10),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    let server_sid = sev
        .iter()
        .find_map(|e| match e {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .expect("server connected");
    let client_sid = client.session_id();
    let caps = client.capabilities(client_sid).unwrap();
    assert_eq!(caps.unreliable, UnreliableCapability::Datagram);
    assert_eq!(caps.reliability_owner[0], ReliabilityOwner::None);
    assert_eq!(caps.reliability_owner[1], ReliabilityOwner::Software);
    assert_eq!(caps.reliability_owner[2], ReliabilityOwner::Software);
    assert!(caps.obeys_zero_double_arq());
    assert!(caps.encrypted);

    // Enqueue 1 expired fast message (must be dropped via deadline), 1 live fast message,
    // 1 large 24 KiB ReliableBulk checkpoint, and 6 sequential ReliableOrdered messages!
    client
        .try_send(
            client_sid,
            OutboundMessage::fast_snapshot(b"stale".to_vec(), Some(Timestamp::from_millis(50))),
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::fast_input(b"fresh-input".to_vec(), Some(Timestamp::from_millis(500))),
        )
        .unwrap();
    let bulk_payload: Vec<u8> = (0..(24 * 1024)).map(|i| ((i * 31) & 0xFF) as u8).collect();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_bulk(bulk_payload.clone()),
        )
        .unwrap();
    for idx in 0u32..6 {
        client
            .try_send(
                client_sid,
                OutboundMessage::reliable_ordered(format!("ordered-{idx}").into_bytes()),
            )
            .unwrap();
    }

    // Simulate deterministic packet loss on early C2S packets (dropping every 4th packet during first 6 ticks)
    // to force both KCP fast-retransmit and RTO backoff recovery across Lanes 1 & 2.
    let mut received_bulk: Vec<Vec<u8>> = Vec::new();
    let mut received_ordered: Vec<String> = Vec::new();
    let mut received_fast: Vec<Vec<u8>> = Vec::new();

    for step in 0u64..80 {
        let now = Timestamp::from_millis(100 + step * 15);
        sev.clear();
        cev.clear();
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            now,
            |is_c2s, idx, _| is_c2s && step < 12 && (idx % 4 == 2),
            &mut sev,
            &mut cev,
        );
        for ev in &sev {
            if let TransportEvent::Message(msg) = ev {
                match msg.lane {
                    Lane::UnreliableFast => received_fast.push(msg.payload.clone()),
                    Lane::ReliableBulk => received_bulk.push(msg.payload.clone()),
                    Lane::ReliableOrdered => {
                        received_ordered.push(String::from_utf8(msg.payload.clone()).unwrap());
                    }
                }
            }
        }
        if received_bulk.len() == 1 && received_ordered.len() == 6 {
            break;
        }
    }

    // Expired fast snapshot dropped; Lane 0 NEVER retransmitted.
    let c_tel = client.telemetry(client_sid).unwrap();
    assert_eq!(c_tel.application_drops, 1);
    assert_eq!(c_tel.lanes[0].software_retransmits, 0);
    assert!(c_tel.lanes[1].software_retransmits + c_tel.lanes[2].software_retransmits > 0);
    assert!(c_tel.smoothed_rtt_us.is_some());

    // Exact 24 KiB bulk payload & strict FIFO order on Lane 2 despite packet loss!
    assert_eq!(received_bulk.len(), 1);
    assert_eq!(received_bulk[0], bulk_payload);
    assert_eq!(
        received_ordered,
        vec![
            "ordered-0",
            "ordered-1",
            "ordered-2",
            "ordered-3",
            "ordered-4",
            "ordered-5"
        ]
    );
    assert!(!received_fast.iter().any(|p| p == b"stale"));
    assert!(server.telemetry(server_sid).is_some());
}

#[test]
fn real_os_udp_socket_loopback_and_transport_mux_interop() {
    let psk = UdpPsk::new([0x42u8; 32]);
    let cfg = UdpConfig::default();
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros() as u64);

    let server = UdpServerDriver::bind(
        "127.0.0.1:0",
        psk.clone(),
        SequentialAuthHook::default(),
        cfg.clone(),
        now(),
    )
    .expect("bind server udp");
    let server_addr: SocketAddr = server.local_addr().expect("local_addr");

    let mut mux = TransportMux::new();
    let _driver_idx = mux.add_driver(Box::new(server));

    let mut client =
        UdpClientDriver::connect(server_addr, psk, b"loopback-client".to_vec(), cfg, now())
            .expect("connect client udp");
    let client_sid = client.session_id();

    let mut server_sid: Option<SessionId> = None;
    let mut client_connected = false;
    let mut sev = Vec::new();
    let mut cev = Vec::new();

    for _ in 0..200 {
        let t = now();
        sev.clear();
        cev.clear();
        mux.poll(t, &mut sev, PollBudget::default());
        client.poll(t, &mut cev, PollBudget::default());

        for ev in &sev {
            if let TransportEvent::Connected {
                session,
                peer_id: Some(PeerId(1)),
                ..
            } = ev
            {
                server_sid = Some(*session);
            }
        }
        for ev in &cev {
            if matches!(ev, TransportEvent::Connected { .. }) {
                client_connected = true;
            }
        }
        if server_sid.is_some() && client_connected {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    let server_sid = server_sid.expect("server accepted UDP client via TransportMux");
    assert!(client_connected);

    // Send bidirectional traffic across all 3 lanes over real loopback UDP sockets!
    client
        .try_send(
            client_sid,
            OutboundMessage::fast_input(b"hello-fast".to_vec(), None),
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(b"hello-ordered".to_vec()),
        )
        .unwrap();
    mux.try_send(
        server_sid,
        OutboundMessage::reliable_bulk(vec![0xABu8; 4096]),
    )
    .unwrap();

    let mut got_fast = false;
    let mut got_ordered = false;
    let mut got_bulk = false;

    for _ in 0..200 {
        let t = now();
        sev.clear();
        cev.clear();
        client.poll(t, &mut cev, PollBudget::default());
        mux.poll(t, &mut sev, PollBudget::default());

        for ev in &sev {
            if let TransportEvent::Message(m) = ev {
                if m.lane == Lane::UnreliableFast && m.payload == b"hello-fast" {
                    got_fast = true;
                }
                if m.lane == Lane::ReliableOrdered && m.payload == b"hello-ordered" {
                    got_ordered = true;
                }
            }
        }
        for ev in &cev {
            if let TransportEvent::Message(m) = ev
                && m.lane == Lane::ReliableBulk
                && m.payload.len() == 4096
                && m.payload.iter().all(|&b| b == 0xAB)
            {
                got_bulk = true;
            }
        }
        if got_fast && got_ordered && got_bulk {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    assert!(got_fast, "server received fast UDP datagram");
    assert!(got_ordered, "server received ordered reliable UDP message");
    assert!(got_bulk, "client received 4 KiB bulk UDP message");

    // Clean authenticated disconnect propagates to server.
    client.disconnect(client_sid, DisconnectReason::LocalClose(7));
    let mut server_saw_disconnect = false;
    for _ in 0..100 {
        sev.clear();
        mux.poll(now(), &mut sev, PollBudget::default());
        if sev.iter().any(|e| {
            matches!(
                e,
                TransportEvent::Disconnected {
                    session,
                    reason: DisconnectReason::RemoteClose(7),
                } if *session == server_sid
            )
        }) {
            server_saw_disconnect = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(server_saw_disconnect);
}

#[test]
fn audit_p0_post_disconnect_replay_blocked_and_ordered_hol_never_deadlocks() {
    // 1. A1: Replaying captured `ClientConnect` after session disconnect within the 60s cookie
    //    window MUST NOT resurrect the session or reset `tx_seq = 1` (prevents nonce reuse).
    let psk = UdpPsk::new([0x61u8; 32]);
    let mut cfg = UdpConfig::default();
    cfg.reliable.max_ordered_pending_bytes = 256;
    cfg.reliable.initial_rto_us = 25_000;
    cfg.reliable.min_rto_us = 15_000;
    let server_addr = UdpPeerAddr::Virtual(100);
    let client_addr = UdpPeerAddr::Virtual(200);

    let mut server = UdpServerCore::new(
        psk.clone(),
        [0x88u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        psk.clone(),
        [0x77u8; 24],
        b"tok".to_vec(),
        cfg.clone(),
        Timestamp::ZERO,
    );

    // Step handshake manually to capture the exact `ClientConnect` packet.
    let hello = client.drain_outbound().pop().unwrap();
    server.receive_datagram(client_addr, &hello.payload, Timestamp::from_millis(5));
    let challenge = server.drain_outbound().pop().unwrap();
    client.receive_datagram(server_addr, &challenge.payload, Timestamp::from_millis(10));
    let connect_pkt = client.drain_outbound().pop().unwrap();

    server.receive_datagram(
        client_addr,
        &connect_pkt.payload,
        Timestamp::from_millis(15),
    );
    let mut sev = Vec::new();
    let mut cev = Vec::new();
    server.poll(Timestamp::from_millis(15), &mut sev, PollBudget::default());
    let server_sid = sev
        .iter()
        .find_map(|e| match e {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .expect("server accepted initial ClientConnect");
    let accept = server.drain_outbound().pop().unwrap();
    client.receive_datagram(server_addr, &accept.payload, Timestamp::from_millis(20));
    client.poll(Timestamp::from_millis(20), &mut cev, PollBudget::default());
    assert_eq!(server.active_session_count(), 1);

    // 2. A2: Fill `ReliableOrdered` reorder buffer to its exact 256 B cap with out-of-order
    //    messages (msg 2 & msg 3 arriving while msg 1 is dropped). When msg 1 retransmits and
    //    arrives, it MUST NOT deadlock against `max_ordered_pending_bytes` and MUST drain 1, 2, 3!
    let client_sid = client.session_id();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(vec![0x11; 128]),
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(vec![0x22; 128]),
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(vec![0x33; 128]),
        )
        .unwrap();

    // Flush packets separately so msg 1 is dropped once while msg 2 & 3 fill the 256 B reorder cap.
    let mut delivered = Vec::new();
    let mut dropped_first = false;
    for step in 0u64..25 {
        let now = Timestamp::from_millis(30 + step * 20);
        sev.clear();
        cev.clear();
        client.poll(now, &mut cev, PollBudget::default());
        for d in client.drain_outbound() {
            if !dropped_first {
                dropped_first = true;
                continue; // drop packet carrying msg 1 first
            }
            server.receive_datagram(client_addr, &d.payload, now);
        }
        server.poll(now, &mut sev, PollBudget::default());
        for ev in &sev {
            if let TransportEvent::Message(m) = ev
                && m.lane == Lane::ReliableOrdered
            {
                delivered.push(m.payload[0]);
            }
        }
        for d in server.drain_outbound() {
            client.receive_datagram(server_addr, &d.payload, now);
        }
        if delivered.len() == 3 {
            break;
        }
    }
    assert_eq!(
        delivered,
        vec![0x11, 0x22, 0x33],
        "head-of-line msg 1 must drain full ordered_pending buffer without deadlocking"
    );

    // Now disconnect session and replay the captured `ClientConnect` within the same cookie epoch!
    server.disconnect(server_sid, DisconnectReason::LocalClose(0));
    let _ = server.drain_outbound();
    assert_eq!(server.active_session_count(), 0);
    server.receive_datagram(
        client_addr,
        &connect_pkt.payload,
        Timestamp::from_millis(600),
    );
    assert_eq!(
        server.active_session_count(),
        0,
        "replayed ClientConnect after disconnect MUST NOT resurrect session"
    );
    assert!(server.drain_outbound().is_empty());

    // 3. A10: Spoofed CookieChallenge followed by real server responses recovers automatically!
    let mut client2 = UdpClientCore::new(
        server_addr,
        psk,
        [0x55u8; 24],
        b"recover".to_vec(),
        cfg,
        Timestamp::from_millis(1000),
    );
    let _ = client2.drain_outbound();
    // Feed bogus CookieChallenge matching client_nonce -> forces ConnectSent with invalid cookie.
    let bogus =
        reelback_udp::wire::encode_cookie_challenge(1, &[0x55u8; 24], &[0xAAu8; 24], &[0xFFu8; 16]);
    client2.receive_datagram(server_addr, &bogus, Timestamp::from_millis(1010));
    let mut recovered = false;
    for step in 1u64..15 {
        let now = Timestamp::from_millis(1010 + step * 210);
        sev.clear();
        cev.clear();
        pump_virtual(
            &mut server,
            &mut client2,
            (server_addr, UdpPeerAddr::Virtual(201)),
            now,
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
        if cev
            .iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
        {
            recovered = true;
            break;
        }
    }
    assert!(
        recovered,
        "UdpClientCore must recover from spoofed CookieChallenge by falling back to ClientHello"
    );
}
