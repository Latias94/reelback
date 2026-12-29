//! Security, anti-amplification, anti-replay, six-lane transport with KCP ARQ, and real OS UDP loopback oracles.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Key, KeyInit, Nonce};
use reelback_core::{
    AuthHook, DisconnectReason, Lane, OutboundMessage, PeerId, PollBudget, ReliabilityOwner,
    SequentialAuthHook, SessionId, Timestamp, TransportDriver, TransportEvent, TransportMux,
    UnreliableCapability,
};
use reelback_udp::crypto::{
    CookieSecret, CryptoError, DataDirection, HandshakeContext, HandshakeKeys, HandshakeTranscript,
    ReplayWindow, SessionKeys,
};
use reelback_udp::wire::{
    COOKIE_CHALLENGE_BYTES, DATA_HEADER_BYTES, MIN_CLIENT_HELLO_BYTES, TAG_CLIENT_HELLO, TAG_DATA,
    decode_client_connect, decode_client_hello, encode_client_hello,
};
use reelback_udp::{
    BLACKHOLE_FLOOR_DATAGRAM_BYTES, CongestionConfig, UdpClientCore, UdpClientDriver, UdpConfig,
    UdpDatagram, UdpEndpoint, UdpPeerAddr, UdpPsk, UdpPublicKey, UdpServerCore, UdpServerDriver,
    UdpServerKeypair, UdpSocketBridge,
};

fn test_server_kp() -> UdpServerKeypair {
    UdpServerKeypair::from_secret_bytes([0x99u8; 32])
}

fn test_server_pk() -> UdpPublicKey {
    test_server_kp().public_key()
}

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
    mut drop_filter: impl FnMut(bool, usize, &UdpDatagram) -> bool,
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
    let _ = server.poll(now, server_events, PollBudget::default());

    let mut s2c_idx = 0usize;
    for d in server.drain_outbound() {
        s2c_idx += 1;
        if !drop_filter(false, s2c_idx, &d) {
            client.receive_datagram(server_addr, &d.payload, now);
        }
    }
    let _ = client.poll(now, client_events, PollBudget::default());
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

    // SessionKeys directional separation, full transcript uniqueness (including ServerAccept
    // negotiated params & tag), and AAD/tag tamper rejection.
    let dh_s = [0xA1u8; 32];
    let dh_e = [0xB2u8; 32];
    let ctx = HandshakeContext {
        epoch: 1,
        client_nonce: [0x11u8; 24],
        cookie_nonce: [0x22u8; 24],
        cookie: [0x33u8; 16],
        client_ephemeral_pk: UdpPublicKey::from_bytes([0xC3u8; 32]),
        server_static_pk: test_server_pk(),
    };
    let mut t1 = HandshakeTranscript::new(&ctx);
    t1.mix_client_connect(b"connect-aad", b"connect-ct", &[0x44u8; 16]);
    t1.mix_server_accept(b"accept-aad-1", b"params-1", &[0x55u8; 16]);

    let mut t2 = HandshakeTranscript::new(&ctx);
    t2.mix_client_connect(b"connect-aad", b"connect-ct", &[0x44u8; 16]);
    t2.mix_server_accept(b"accept-aad-2", b"params-1", &[0x55u8; 16]);

    let mut t3 = HandshakeTranscript::new(&ctx);
    t3.mix_client_connect(b"connect-aad", b"connect-ct", &[0x44u8; 16]);
    t3.mix_server_accept(b"accept-aad-1", b"params-2", &[0x55u8; 16]);

    let mut t4 = HandshakeTranscript::new(&ctx);
    t4.mix_client_connect(b"connect-aad", b"connect-ct", &[0x44u8; 16]);
    t4.mix_server_accept(b"accept-aad-1", b"params-1", &[0x56u8; 16]);

    let keys = SessionKeys::derive(&UdpPsk::new([0x5Au8; 32]), &dh_s, &dh_e, &t1.digest());
    let keys_diff_accept_aad =
        SessionKeys::derive(&UdpPsk::new([0x5Au8; 32]), &dh_s, &dh_e, &t2.digest());
    let keys_diff_params =
        SessionKeys::derive(&UdpPsk::new([0x5Au8; 32]), &dh_s, &dh_e, &t3.digest());
    let keys_diff_accept_tag =
        SessionKeys::derive(&UdpPsk::new([0x5Au8; 32]), &dh_s, &dh_e, &t4.digest());
    assert_ne!(keys.conn_id(), keys_diff_accept_aad.conn_id());
    assert_ne!(keys.conn_id(), keys_diff_params.conn_id());
    assert_ne!(keys.conn_id(), keys_diff_accept_tag.conn_id());
    let mut msg = b"reelback-udp-payload".to_vec();
    let tag = keys
        .encrypt_in_place_detached(DataDirection::ClientToServer, 42, b"header-aad", &mut msg)
        .unwrap();

    // Wrong direction MUST fail.
    let mut wrong_dir = msg.clone();
    assert_eq!(
        keys.decrypt_in_place_detached(
            DataDirection::ServerToClient,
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
            DataDirection::ClientToServer,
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
            DataDirection::ClientToServer,
            42,
            b"header-aad",
            &mut tampered,
            &tag
        ),
        Err(CryptoError::AuthFailed)
    );
    // Valid decrypt succeeds.
    keys.decrypt_in_place_detached(
        DataDirection::ClientToServer,
        42,
        b"header-aad",
        &mut msg,
        &tag,
    )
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
        test_server_kp(),
        psk.clone(),
        [0xAAu8; 32],
        RejectingAuth(401),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let client_addr = UdpPeerAddr::V4([10, 0, 0, 5], 40001);
    let spoofed_addr = UdpPeerAddr::V4([10, 0, 0, 99], 40001);

    // Construct client first so `valid_hello` carries its real X25519 ephemeral public key.
    let server_addr = UdpPeerAddr::V4([10, 0, 0, 1], 9000);
    let mut client = UdpClientCore::new(
        server_addr,
        server.public_key(),
        psk.clone(),
        [0x44u8; 32],
        b"valid-token".to_vec(),
        cfg.clone(),
        Timestamp::from_millis(10),
    )
    .expect("valid UDP auth payload");
    let valid_hello = client
        .drain_outbound()
        .pop()
        .expect("initial hello")
        .payload;

    // 1. Undersized ClientHello (< 128 B) MUST get ZERO reply (anti-amplification).
    let mut short_hello = valid_hello.clone();
    short_hello.truncate(MIN_CLIENT_HELLO_BYTES - 1);
    server.receive_datagram(client_addr, &short_hello, Timestamp::from_millis(10));
    assert!(server.drain_outbound().is_empty());
    assert_eq!(server.active_session_count(), 0);

    // 2. Valid 128 B ClientHello gets 73 B CookieChallenge (< 0.58x) and allocates 0 sessions.
    assert_eq!(valid_hello.len(), MIN_CLIENT_HELLO_BYTES);
    server.receive_datagram(client_addr, &valid_hello, Timestamp::from_millis(10));
    let challenges = server.drain_outbound();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].payload.len(), COOKIE_CHALLENGE_BYTES);
    assert!(challenges[0].payload.len() < valid_hello.len());
    assert_eq!(server.active_session_count(), 0);

    // 3. Build a ClientConnect from that challenge and test address binding + epoch rotation.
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
    // Server must keep session half-open (active == 0, pending == 1) until 3-way HandshakeConfirm arrives.
    server.receive_datagram(
        client_addr,
        &connect_pkts[0].payload,
        Timestamp::from_micros(10_000_000),
    );
    assert_eq!(server.cookie_epoch(), 2);
    assert_eq!(server.active_session_count(), 0);
    assert_eq!(server.pending_handshake_count(), 1);
    let accept_pkts = server.drain_outbound();
    assert_eq!(accept_pkts.len(), 1);

    // Client completes 3-way HandshakeConfirm under the fresh `server_session_salt` data keys.
    client.receive_datagram(
        server_addr,
        &accept_pkts[0].payload,
        Timestamp::from_micros(10_005_000),
    );
    let confirm_pkts = client.drain_outbound();
    assert_eq!(confirm_pkts.len(), 1);
    server.receive_datagram(
        client_addr,
        &confirm_pkts[0].payload,
        Timestamp::from_micros(10_010_000),
    );
    assert_eq!(server.pending_handshake_count(), 0);
    assert_eq!(server.active_session_count(), 1);
    let auth_accept_pkts = server.drain_outbound();
    assert_eq!(auth_accept_pkts.len(), 1);
    client.receive_datagram(
        server_addr,
        &auth_accept_pkts[0].payload,
        Timestamp::from_micros(10_015_000),
    );
    let mut client_connect_evs = Vec::new();
    let _ = client.poll(
        Timestamp::from_micros(10_015_000),
        &mut client_connect_evs,
        PollBudget::default(),
    );
    assert!(
        client_connect_evs
            .iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );

    // Verify CookieSecret rejects cookies older than previous epoch (2 rotations).
    let mut secret = CookieSecret::new([0xBBu8; 32], 0);
    let test_pk = UdpPublicKey::from_bytes([0xCCu8; 32]);
    let other_pk = UdpPublicKey::from_bytes([0xCDu8; 32]);
    let sn = secret.derive_server_nonce(client_addr, &[1u8; 24], &test_pk);
    let c1 = secret.compute_current(client_addr, &[1u8; 24], &sn, &test_pk);
    assert!(secret.verify(1, client_addr, &[1u8; 24], &sn, &test_pk, &c1));
    assert!(!secret.verify(1, client_addr, &[1u8; 24], &sn, &other_pk, &c1));
    secret.maybe_rotate(10_000_000, 10_000_000); // epoch 2
    assert!(secret.verify(1, client_addr, &[1u8; 24], &sn, &test_pk, &c1));
    secret.maybe_rotate(20_000_000, 10_000_000); // epoch 3
    assert!(!secret.verify(1, client_addr, &[1u8; 24], &sn, &test_pk, &c1));

    // Wrong auth token returns authenticated AuthRejected(401) and allocates 0 extra sessions.
    let mut bad_client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x55u8; 32],
        b"bad-token".to_vec(),
        cfg,
        Timestamp::from_millis(50),
    )
    .expect("valid UDP auth payload");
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
        test_server_kp(),
        psk.clone(),
        [0x11u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x22u8; 32],
        b"ok".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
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
            Timestamp::ZERO,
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
    let _ = server.poll(Timestamp::from_millis(56), &mut sev, PollBudget::default());
    assert!(sev.iter().any(|e| matches!(
        e,
        TransportEvent::Message(m) if m.lane == Lane::UnreliableFast && m.payload == b"pkt-1"
    )));

    // Replaying `real_pkt` MUST be rejected!
    server.receive_datagram(client_addr, &real_pkt.payload, Timestamp::from_millis(57));
    sev.clear();
    let _ = server.poll(Timestamp::from_millis(57), &mut sev, PollBudget::default());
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
        test_server_kp(),
        psk.clone(),
        [0xCCu8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0xDDu8; 32],
        b"player-1".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");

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
    assert_eq!(
        caps.reliability_owner,
        reelback_core::TransportCapabilities::software_reliable_owners()
    );
    assert_eq!(caps.reliability_owner[2], ReliabilityOwner::Software);
    assert!(caps.obeys_zero_double_arq());
    assert!(caps.encrypted);

    // Enqueue 1 expired fast message (must be dropped via deadline), 1 live fast message,
    // 1 large 24 KiB ReliableBulk checkpoint, and 6 sequential ReliableOrdered messages!
    client
        .try_send(
            client_sid,
            OutboundMessage::fast_snapshot(b"stale".to_vec(), Some(Timestamp::from_millis(50))),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::fast_input(b"fresh-input".to_vec(), Some(Timestamp::from_millis(500))),
            Timestamp::ZERO,
        )
        .unwrap();
    let bulk_payload: Vec<u8> = (0..(24 * 1024)).map(|i| ((i * 31) & 0xFF) as u8).collect();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_bulk(bulk_payload.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    for idx in 0u32..6 {
        client
            .try_send(
                client_sid,
                OutboundMessage::reliable_ordered(format!("ordered-{idx}").into_bytes()),
                Timestamp::ZERO,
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
                    Lane::UnreliableLatest | Lane::UnreliableFast => {
                        received_fast.push(msg.payload.to_vec())
                    }
                    Lane::ReliableBulk => received_bulk.push(msg.payload.to_vec()),
                    Lane::ReliableOrderedGameplay | Lane::ReliableUnordered => {
                        panic!("unexpected lane")
                    }
                    Lane::ReliableOrdered => {
                        received_ordered.push(String::from_utf8(msg.payload.to_vec()).unwrap());
                    }
                }
            }
        }
        if received_bulk.len() == 1 && received_ordered.len() == 6 {
            break;
        }
    }

    // Expired fast snapshot dropped; Lane 0 NEVER retransmitted.
    let c_tel = client.telemetry(client_sid, Timestamp::ZERO).unwrap();
    assert_eq!(c_tel.application_drops, 1);
    assert_eq!(c_tel.lanes[0].software_retransmits, 0);
    assert!(
        c_tel.lanes[Lane::ReliableBulk.index()].software_retransmits
            + c_tel.lanes[Lane::ReliableOrdered.index()].software_retransmits
            > 0
    );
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
    assert!(server.telemetry(server_sid, Timestamp::ZERO).is_some());
}

fn connected_session(events: &[TransportEvent]) -> Option<SessionId> {
    events.iter().find_map(|event| match event {
        TransportEvent::Connected { session, .. } => Some(*session),
        _ => None,
    })
}

#[test]
fn post_connect_close_burst_preserves_auth_rejection_only_from_server() {
    use DisconnectReason::{AuthRejected, LocalClose, RemoteClose};
    let now = Timestamp::ZERO;
    let addrs = (UdpPeerAddr::Virtual(1), UdpPeerAddr::Virtual(2));
    for code in [0x5343, 409] {
        for (from_server, sent, expected) in [
            (true, AuthRejected(code), AuthRejected(code)),
            (true, LocalClose(code), RemoteClose(code)),
            (false, AuthRejected(code), RemoteClose(code)),
        ] {
            let psk = UdpPsk::new([42; 32]);
            let mut server = UdpServerCore::new(
                test_server_kp(),
                psk.clone(),
                [1; 32],
                SequentialAuthHook::default(),
                UdpConfig::default(),
                now,
            );
            let mut client = UdpClientCore::new(
                addrs.0,
                test_server_pk(),
                psk,
                [2; 32],
                Vec::new(),
                UdpConfig::default(),
                now,
            )
            .expect("valid UDP auth payload");
            let (mut se, mut ce) = (Vec::new(), Vec::new());
            for _ in 0..3 {
                pump_virtual(
                    &mut server,
                    &mut client,
                    addrs,
                    now,
                    |_, _, _| false,
                    &mut se,
                    &mut ce,
                );
            }
            let sid = connected_session(&se).unwrap();
            let cid = connected_session(&ce).unwrap();
            se.clear();
            ce.clear();
            if from_server {
                server.disconnect(sid, sent);
            } else {
                client.disconnect(cid, sent);
            }
            // Lose the first two copies. The final packet alone must carry the typed reason.
            let mut copies = 0;
            pump_virtual(
                &mut server,
                &mut client,
                addrs,
                now,
                |c2s, index, _| {
                    assert_ne!(c2s, from_server);
                    copies += 1;
                    index < 3
                },
                &mut se,
                &mut ce,
            );
            assert_eq!(copies, 3);
            assert_eq!(
                se,
                [TransportEvent::Disconnected {
                    session: sid,
                    reason: if from_server { sent } else { expected },
                }]
            );
            assert_eq!(
                ce,
                [TransportEvent::Disconnected {
                    session: cid,
                    reason: if from_server { expected } else { sent },
                }]
            );
            assert_eq!(server.active_session_count(), 0);
            assert!(client.capabilities(cid).is_none());
        }
    }
}

#[test]
fn socket_post_connect_auth_rejection_is_server_only() {
    for code in [0x5343, 409] {
        for from_server in [true, false] {
            let psk = UdpPsk::new([42; 32]);
            let mut server = UdpServerDriver::bind(
                "127.0.0.1:0",
                test_server_kp(),
                psk.clone(),
                SequentialAuthHook::default(),
                UdpConfig::default(),
                Timestamp::ZERO,
            )
            .unwrap();
            let mut client = UdpClientDriver::connect(
                server.local_addr().unwrap(),
                server.public_key(),
                psk,
                Vec::new(),
                UdpConfig::default(),
                Timestamp::ZERO,
            )
            .unwrap();
            let start = Instant::now();
            let (mut se, mut ce) = (Vec::new(), Vec::new());
            let now = || {
                assert!(
                    start.elapsed() < Duration::from_secs(4),
                    "UDP loopback deadline"
                );
                Timestamp::from_micros(start.elapsed().as_micros() as u64)
            };
            let (sid, cid) = loop {
                let _ = server.poll(now(), &mut se, PollBudget::default());
                let _ = client.poll(now(), &mut ce, PollBudget::default());
                if let (Some(sid), Some(cid)) = (connected_session(&se), connected_session(&ce)) {
                    break (sid, cid);
                }
                std::thread::yield_now();
            };
            let sent = DisconnectReason::AuthRejected(code);
            let (peer, session, reason): (&mut dyn TransportDriver, _, _) = if from_server {
                server.disconnect(sid, sent);
                (&mut client, cid, sent)
            } else {
                client.disconnect(cid, sent);
                (&mut server, sid, DisconnectReason::RemoteClose(code))
            };
            let mut events = Vec::new();
            while events.is_empty() {
                let _ = peer.poll(now(), &mut events, PollBudget::default());
                std::thread::yield_now();
            }
            assert_eq!(events, [TransportEvent::Disconnected { session, reason }]);
        }
    }
}

#[test]
fn real_os_udp_socket_loopback_and_transport_mux_interop() {
    let psk = UdpPsk::new([0x42u8; 32]);
    let cfg = UdpConfig::default();
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros() as u64);

    let server = UdpServerDriver::bind(
        "127.0.0.1:0",
        test_server_kp(),
        psk.clone(),
        SequentialAuthHook::default(),
        cfg.clone(),
        now(),
    )
    .expect("bind server udp");
    let server_addr: SocketAddr = server.local_addr().expect("local_addr");
    let server_pk = server.public_key();

    let mut mux = TransportMux::new();
    let _driver_idx = mux.mount(server);

    let mut client = UdpClientDriver::connect(
        server_addr,
        server_pk,
        psk,
        b"loopback-client".to_vec(),
        cfg,
        now(),
    )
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
        let _ = mux.poll(t, &mut sev, PollBudget::default());
        let _ = client.poll(t, &mut cev, PollBudget::default());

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
            now(),
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(b"hello-ordered".to_vec()),
            now(),
        )
        .unwrap();
    mux.try_send(
        server_sid,
        OutboundMessage::reliable_bulk(vec![0xABu8; 4096]),
        now(),
    )
    .unwrap();

    let mut got_fast = false;
    let mut got_ordered = false;
    let mut got_bulk = false;

    for _ in 0..200 {
        let t = now();
        sev.clear();
        cev.clear();
        let _ = client.poll(t, &mut cev, PollBudget::default());
        let _ = mux.poll(t, &mut sev, PollBudget::default());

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
        let _ = mux.poll(now(), &mut sev, PollBudget::default());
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
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct CountingAuth {
        inner: SequentialAuthHook,
        calls: Arc<AtomicUsize>,
    }
    impl AuthHook for CountingAuth {
        fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.inner.authenticate(auth_payload)
        }
    }

    // 1. Fresh `server_session_salt` + 3-way confirmation guarantees zero AEAD nonce reuse,
    //    zero post-disconnect resurrection, and zero AuthHook calls on replayed `ClientConnect`.
    let psk = UdpPsk::new([0x61u8; 32]);
    let mut cfg = UdpConfig::default();
    // 2 OOO messages × (128 B payload + 128 B slot + 64 B part) = 640 B exact cap.
    cfg.reliable.max_ordered_pending_bytes = 640;
    cfg.reliable.initial_rto_us = 25_000;
    cfg.reliable.min_rto_us = 15_000;
    cfg.handshake_timeout_us = 2_000_000;
    let server_addr = UdpPeerAddr::Virtual(100);
    let client_addr = UdpPeerAddr::Virtual(200);

    let auth_calls = Arc::new(AtomicUsize::new(0));
    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x88u8; 32],
        CountingAuth {
            inner: SequentialAuthHook::default(),
            calls: Arc::clone(&auth_calls),
        },
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk.clone(),
        [0x77u8; 32],
        b"tok".to_vec(),
        cfg.clone(),
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");

    // Step 3-way handshake manually to capture the exact `ClientConnect` and first `ServerAccept`.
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
    assert_eq!(server.active_session_count(), 0);
    assert_eq!(server.pending_handshake_count(), 1);
    assert_eq!(auth_calls.load(Ordering::Relaxed), 0);

    let accept1 = server.drain_outbound().pop().unwrap();
    let salt1 = accept1.payload[9..33].to_vec();
    client.receive_datagram(server_addr, &accept1.payload, Timestamp::from_millis(20));
    let confirm_pkt = client.drain_outbound().pop().unwrap();
    server.receive_datagram(
        client_addr,
        &confirm_pkt.payload,
        Timestamp::from_millis(25),
    );

    let mut sev = Vec::new();
    let mut cev = Vec::new();
    let _ = server.poll(Timestamp::from_millis(25), &mut sev, PollBudget::default());
    let server_sid = sev
        .iter()
        .find_map(|e| match e {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .expect("server promoted session after 3-way HandshakeConfirm");
    assert_eq!(auth_calls.load(Ordering::Relaxed), 1);
    let auth_accept = server.drain_outbound().pop().unwrap();
    client.receive_datagram(
        server_addr,
        &auth_accept.payload,
        Timestamp::from_millis(28),
    );
    let _ = client.poll(Timestamp::from_millis(28), &mut cev, PollBudget::default());
    assert!(
        cev.iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );
    assert_eq!(server.active_session_count(), 1);

    // 2. Unified OrderedStreamReceiver: fill reorder cap (256 B) with out-of-order messages 2 & 3
    //    while msg 1 is dropped. Retransmitted head-of-line msg 1 MUST NOT deadlock and MUST drain 1, 2, 3.
    let client_sid = client.session_id();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(vec![0x11; 128]),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(vec![0x22; 128]),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(vec![0x33; 128]),
            Timestamp::ZERO,
        )
        .unwrap();

    let mut delivered = Vec::new();
    let mut dropped_first = false;
    for step in 0u64..25 {
        let now = Timestamp::from_millis(30 + step * 20);
        sev.clear();
        cev.clear();
        let _ = client.poll(now, &mut cev, PollBudget::default());
        for d in client.drain_outbound() {
            if !dropped_first {
                dropped_first = true;
                continue; // drop packet carrying msg 1 first
            }
            server.receive_datagram(client_addr, &d.payload, now);
        }
        let _ = server.poll(now, &mut sev, PollBudget::default());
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

    // 3. Disconnect and replay captured `ClientConnect` within the same cookie epoch:
    //    - Must generate a strictly fresh `server_session_salt` (zero AEAD nonce reuse)
    //    - Must NEVER resurrect an active session or invoke `AuthHook`
    //    - Must expire cleanly after `handshake_timeout_us` with zero tombstone cache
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
        "replayed ClientConnect after disconnect MUST NOT resurrect active session"
    );
    assert_eq!(
        auth_calls.load(Ordering::Relaxed),
        1,
        "replayed ClientConnect MUST NOT invoke AuthHook before 3-way confirmation"
    );
    let replay_accept = server.drain_outbound().pop().unwrap();
    let salt2 = replay_accept.payload[9..33].to_vec();
    assert_ne!(
        salt1, salt2,
        "post-disconnect ServerAccept must use a strictly unique server_session_salt"
    );
    // Repeated replay hits the single existing PendingAccept (no duplicate allocation, identical bytes).
    server.receive_datagram(
        client_addr,
        &connect_pkt.payload,
        Timestamp::from_millis(650),
    );
    assert_eq!(server.pending_handshake_count(), 1);
    let replay_accept_retry = server.drain_outbound().pop().unwrap();
    assert_eq!(replay_accept_retry.payload, replay_accept.payload);
    // Expires automatically after `handshake_timeout_us`.
    let _ = server.poll(
        Timestamp::from_millis(2700),
        &mut sev,
        PollBudget::default(),
    );
    assert_eq!(server.pending_handshake_count(), 0);

    // 4. Spoofed CookieChallenge followed by real server responses recovers automatically!
    let mut client2 = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x55u8; 32],
        b"recover".to_vec(),
        cfg,
        Timestamp::from_millis(3000),
    )
    .expect("valid UDP auth payload");
    let _ = client2.drain_outbound();
    let bogus =
        reelback_udp::wire::encode_cookie_challenge(1, &[0x55u8; 24], &[0xAAu8; 24], &[0xFFu8; 16]);
    client2.receive_datagram(server_addr, &bogus, Timestamp::from_millis(3010));
    let mut recovered = false;
    for step in 1u64..15 {
        let now = Timestamp::from_millis(3010 + step * 210);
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

#[test]
fn ordered_multipart_survives_delayed_head_and_enforces_unified_budget() {
    let psk = UdpPsk::new([0x92u8; 32]);
    // 256-byte payload. Each partial reserves 600 + 128 + 13 * 64 = 1560 bytes.
    let mut cfg = UdpConfig {
        max_datagram_bytes: 256
            + reelback_udp::DATA_OVERHEAD_BYTES
            + reelback_udp::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES,
        ..Default::default()
    };
    cfg.reliable.max_ordered_pending_bytes = 1560;
    cfg.reliable.initial_rto_us = 500_000; // slow RTO so msg 1 stays missing for several polls
    cfg.reliable.min_rto_us = 400_000;
    cfg.idle_timeout_us = 5_000_000;

    let server_addr = UdpPeerAddr::Virtual(300);
    let client_addr = UdpPeerAddr::Virtual(301);
    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x44u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x33u8; 32],
        b"multi".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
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
    assert_eq!(server.active_session_count(), 1);
    let client_sid = client.session_id();

    // Send 3 multi-part ordered messages (600 B each = 3 chunks each).
    // Msg 1 is head-of-line; Msg 2 (600 B) fits inside 1560 B OOO cap; Msg 3 (600 B) exceeds 1560 B
    // until Msg 1 completes and drains Msg 2!
    let m1 = vec![0xA1u8; 600];
    let m2 = vec![0xB2u8; 600];
    let m3 = vec![0xC3u8; 600];
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(m1.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(m2.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            client_sid,
            OutboundMessage::reliable_ordered(m3.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    // Drop the very first data packet (carrying msg 1 chunks) so msg 2 partial/complete sits
    // in OrderedStreamReceiver for > 250ms, then
    // let RTO retransmit msg 1 & msg 3 and verify all 3 deliver intact in exact FIFO order!
    let mut received: Vec<Vec<u8>> = Vec::new();
    let mut dropped_first = false;
    for step in 0u64..40 {
        let now = Timestamp::from_millis(50 + step * 50);
        sev.clear();
        cev.clear();
        let _ = client.poll(now, &mut cev, PollBudget::default());
        for d in client.drain_outbound() {
            if !dropped_first {
                dropped_first = true;
                continue;
            }
            server.receive_datagram(client_addr, &d.payload, now);
        }
        let _ = server.poll(now, &mut sev, PollBudget::default());
        for ev in &sev {
            match ev {
                TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered => {
                    received.push(m.payload.to_vec());
                }
                TransportEvent::Disconnected { reason, .. } => {
                    panic!(
                        "ordered stream must never fault/disconnect while waiting for the head: {reason:?}"
                    );
                }
                _ => {}
            }
        }
        for d in server.drain_outbound() {
            client.receive_datagram(server_addr, &d.payload, now);
        }
        if received.len() == 3 {
            break;
        }
    }
    assert_eq!(received, vec![m1, m2, m3]);
}

#[test]
fn p0_fallback_ratchets_client_nonce_and_lost_auth_reject_recovers_cached() {
    let psk = UdpPsk::new([0x51u8; 32]);
    let cfg = UdpConfig::default();
    let server_addr = UdpPeerAddr::Virtual(400);
    let client_addr = UdpPeerAddr::Virtual(401);

    // 1. P0-1: Fallback from ConnectSent -> HelloSent MUST ratchet `client_nonce` so MITM
    //    flipping a bit in `CookieChallenge.cookie` can NEVER observe two `ClientConnect`s
    //    with the same `client_nonce` or AEAD key!
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk.clone(),
        [0x12u8; 32],
        b"secret-claim".to_vec(),
        cfg.clone(),
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let hello1 = client.drain_outbound().pop().unwrap();
    let parsed1 = decode_client_hello(&hello1.payload).unwrap();
    let fake_ch = reelback_udp::wire::encode_cookie_challenge(
        1,
        &parsed1.client_nonce,
        &[0xAAu8; 24],
        &[0xFFu8; 16],
    );
    client.receive_datagram(server_addr, &fake_ch, Timestamp::from_millis(10));
    let _connect1 = client.drain_outbound().pop().unwrap();

    // Advance past 3 retry intervals so client falls back to HelloSent.
    let mut cev = Vec::new();
    let mut fallback_hello = None;
    for step in 1u64..=4 {
        let _ = client.poll(
            Timestamp::from_millis(10 + step * 210),
            &mut cev,
            PollBudget::default(),
        );
        for d in client.drain_outbound() {
            if d.payload.first() == Some(&reelback_udp::wire::TAG_CLIENT_HELLO) {
                fallback_hello = Some(d);
            }
        }
    }
    let hello2 = fallback_hello.expect("client must fall back to ClientHello");
    let parsed2 = decode_client_hello(&hello2.payload).unwrap();
    assert_ne!(
        parsed1.client_nonce, parsed2.client_nonce,
        "ConnectSent -> HelloSent fallback MUST ratchet client_nonce to prevent AEAD key reuse"
    );
    assert_ne!(
        parsed1.client_ephemeral_pk, parsed2.client_ephemeral_pk,
        "ConnectSent -> HelloSent fallback MUST ratchet client_ephemeral_pk for forward secrecy"
    );

    // 2. P1-6: If the server's first `AuthReject` datagram is dropped in flight, the client's
    //    retried `HandshakeConfirm` must still receive the cached `AuthReject(403)` verbatim!
    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x77u8; 32],
        RejectingAuth(403),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut bad_client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x88u8; 32],
        b"wrong-token".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let mut sev = Vec::new();
    cev.clear();
    let mut dropped_first_reject = false;
    for step in 0u64..10 {
        let now = Timestamp::from_millis(step * 210);
        pump_virtual(
            &mut server,
            &mut bad_client,
            (server_addr, client_addr),
            now,
            |c2s, _, d| {
                // Drop the very first server TAG_DATA (which carries AuthReject(403))!
                if !c2s && d.payload.first() == Some(&TAG_DATA) && !dropped_first_reject {
                    dropped_first_reject = true;
                    return true;
                }
                false
            },
            &mut sev,
            &mut cev,
        );
    }
    assert!(dropped_first_reject);
    assert!(
        cev.iter().any(|e| matches!(
            e,
            TransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(403),
                ..
            }
        )),
        "lost AuthReject must be recovered verbatim via cached Rejected pending entry"
    );
}

#[test]
fn audit_p1_asymmetric_mtu_clamps_tx_coalescing_and_chunk_size() {
    let psk = UdpPsk::new([0xABu8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    let srv_cfg = UdpConfig {
        max_datagram_bytes: 512,
        ..UdpConfig::default()
    };
    let cli_cfg = UdpConfig {
        max_datagram_bytes: 1200,
        ..UdpConfig::default()
    };

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x11u8; 32],
        SequentialAuthHook::default(),
        srv_cfg,
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x22u8; 32],
        b"asym-mtu".to_vec(),
        cli_cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    assert!(
        cev.iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );

    let csid = client.session_id();
    let lim = client.payload_limits(csid).unwrap();
    assert!(lim.max_unreliable_payload <= 512 - 33 - 3);
    assert!(lim.preferred_bulk_chunk <= 512 - 33 - 20);

    // Queue two 300B fast datagrams in the same tick (must NOT coalesce past 512B wire limit!)
    // plus a 2048B ordered and 2048B bulk transfer.
    client
        .try_send(
            csid,
            OutboundMessage::fast_input(vec![0xA1; 300], None),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            csid,
            OutboundMessage::fast_input(vec![0xB2; 300], None),
            Timestamp::ZERO,
        )
        .unwrap();
    let ordered_blob: Vec<u8> = (0..2048).map(|i| (i & 0xFF) as u8).collect();
    let bulk_blob: Vec<u8> = (0..2048).map(|i| ((i * 3) & 0xFF) as u8).collect();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_ordered(ordered_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_bulk(bulk_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    sev.clear();
    let mut max_c2s_wire = 0usize;
    for step in 8u64..40 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 15),
            |c2s, _, d| {
                if c2s {
                    max_c2s_wire = max_c2s_wire.max(d.payload.len());
                }
                false
            },
            &mut sev,
            &mut cev,
        );
    }
    assert!(
        max_c2s_wire <= 512,
        "client exceeded server 512B wire MTU: observed {max_c2s_wire}B"
    );
    let fast_rx = sev
        .iter()
        .filter(|e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::UnreliableFast))
        .count();
    assert_eq!(fast_rx, 2, "both 300B fast datagrams must arrive cleanly");
    assert!(sev.iter().any(
        |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered && m.payload == ordered_blob)
    ));
    assert!(sev.iter().any(
        |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableBulk && m.payload == bulk_blob)
    ));
}

#[test]
fn audit_p1_rejected_pending_requires_aead_and_blocks_reflection() {
    let psk = UdpPsk::new([0xABu8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);
    let victim_addr = UdpPeerAddr::V4([203, 0, 113, 9], 5555);

    let cfg = UdpConfig {
        allow_address_migration: true,
        handshake_timeout_us: 5_000_000,
        ..UdpConfig::default()
    };
    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x55u8; 32],
        RejectingAuth(403),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut bad_client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x66u8; 32],
        b"bad".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    let mut observed_data_cid = None;
    for step in 0u64..4 {
        pump_virtual(
            &mut server,
            &mut bad_client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
            |c2s, _, d| {
                if c2s && d.payload.first() == Some(&TAG_DATA) && d.payload.len() >= 9 {
                    let cid = u64::from_le_bytes(d.payload[1..9].try_into().unwrap());
                    observed_data_cid = Some(cid);
                }
                false
            },
            &mut sev,
            &mut cev,
        );
    }
    let data_cid = observed_data_cid.expect("must observe cleartext data_conn_id");
    // Drain any server outbound packets from the real rejection first.
    while server.pop_outbound().is_some() {}

    // Forge an unauthenticated 33-byte TAG_DATA packet from `victim_addr`.
    let mut forged = vec![0u8; 33];
    forged[0] = TAG_DATA;
    forged[1..9].copy_from_slice(&data_cid.to_le_bytes());
    forged[9..17].copy_from_slice(&1u64.to_le_bytes());
    server.receive_datagram(victim_addr, &forged, Timestamp::from_millis(50));
    assert!(
        server.pop_outbound().is_none(),
        "unauthenticated forged TAG_DATA must never trigger reflection to victim_addr"
    );
}

#[test]
fn audit_p1_kcp_second_fast_retransmit_works_on_multichunk_transfer() {
    let psk = UdpPsk::new([0xABu8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    // Use a huge RTO (5 seconds) so any recovery within 200ms MUST come from fast-retransmit!
    let mut cfg = UdpConfig::default();
    cfg.reliable.min_rto_us = 5_000_000;
    cfg.reliable.max_rto_us = 10_000_000;
    cfg.reliable.fast_resend_threshold = 2;
    cfg.max_packets_per_flush = 8;

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x33u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x44u8; 32],
        b"kcp-fast".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..6 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 5),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    let csid = client.session_id();
    // 100 KiB > 64-chunk ARQ window (`next_chunk_seq` advances past 95 immediately on enqueue).
    let big_blob: Vec<u8> = (0..(100 * 1024)).map(|i| ((i * 7) & 0xFF) as u8).collect();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_bulk(big_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    // Drop the 1st c2s data packet (contains chunk 1) AND drop the 1st fast-retransmit packet
    // (detected once `software_retransmits` increments to 1!), while advancing time only 5ms/step
    // (total < 300ms << 5000ms RTO!).
    let mut dropped_initial = false;
    let mut dropped_first_fast = false;
    sev.clear();
    for step in 6u64..80 {
        let now = Timestamp::from_millis(step * 5);
        let prior_retx = client.telemetry(csid, now).map_or(0, |t| {
            t.lanes[Lane::ReliableBulk.index()].software_retransmits
        });
        let _ = client.poll(now, &mut cev, PollBudget::default());
        let after_retx = client.telemetry(csid, now).map_or(0, |t| {
            t.lanes[Lane::ReliableBulk.index()].software_retransmits
        });
        let is_first_fast_batch = prior_retx == 0 && after_retx >= 1 && !dropped_first_fast;
        let mut first_in_batch = true;
        while let Some(d) = client.pop_outbound() {
            let mut drop_pkt = false;
            if !dropped_initial && d.payload.first() == Some(&TAG_DATA) {
                dropped_initial = true;
                drop_pkt = true;
            } else if is_first_fast_batch && first_in_batch && d.payload.first() == Some(&TAG_DATA)
            {
                dropped_first_fast = true;
                drop_pkt = true;
            }
            first_in_batch = false;
            if !drop_pkt {
                server.receive_datagram(client_addr, &d.payload, now);
            }
        }
        let _ = server.poll(now, &mut sev, PollBudget::default());
        while let Some(d) = server.pop_outbound() {
            client.receive_datagram(server_addr, &d.payload, now);
        }
    }
    assert!(dropped_initial && dropped_first_fast);
    let final_retx = client.telemetry(csid, Timestamp::ZERO).map_or(0, |t| {
        t.lanes[Lane::ReliableBulk.index()].software_retransmits
    });
    assert!(
        final_retx >= 2,
        "chunk 1 must execute 2nd fast-retransmit before 5s RTO (retx={final_retx})"
    );
    assert!(
        sev.iter().any(
            |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableBulk && m.payload == big_blob)
        ),
        "100 KiB bulk transfer must finish cleanly via 2nd fast-retransmit well before 5s RTO"
    );
}

#[test]
fn m7_gns_pacer_throttles_bulk_burst_while_lane0_bypasses_zero_stall() {
    let psk = UdpPsk::new([0xC1u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    let cfg = UdpConfig {
        congestion: CongestionConfig {
            enabled: true,
            initial_rate_bps: 8 * 64 * 1024, // 64 KiB/s (~18ms per 1150B chunk)
            min_rate_bps: 8 * 16 * 1024,
            max_rate_bps: 8 * 64 * 1024,
            ..CongestionConfig::default()
        },
        ..UdpConfig::default()
    };

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x12u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x34u8; 32],
        b"pacer-test".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    assert!(
        cev.iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );

    let csid = client.session_id();
    let bulk_blob: Vec<u8> = (0..(24 * 1024)).map(|i| ((i * 5) & 0xFF) as u8).collect();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_bulk(bulk_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    // First paced flush at t=100ms MUST NOT blast all 23 chunks at once (GNS 1-MTU burst cap).
    let t0 = Timestamp::from_millis(100);
    let out = client.poll(t0, &mut cev, PollBudget::default());
    let mut first_burst = Vec::new();
    while let Some(d) = client.pop_outbound() {
        first_burst.push(d);
    }
    assert!(
        first_burst.len() <= 3,
        "GNS token bucket must bound initial burst to <=3 packets, emitted {}",
        first_burst.len()
    );
    // Spin-free pacing wakeup must point strictly into the future (> t0).
    assert!(
        out.next_wakeup.is_some_and(|w| w > t0),
        "paced session must return future next_wakeup, got {:?}",
        out.next_wakeup
    );

    // Deliver the first burst and verify Lane 0 UnreliableFast bypasses pacing immediately on
    // every 16ms tick while the 24 KiB Bulk transfer completes smoothly over ~600ms.
    for d in first_burst {
        server.receive_datagram(client_addr, &d.payload, t0);
    }
    sev.clear();
    let mut fast_sent = 0usize;
    for step in 1u64..=60 {
        let now = Timestamp::from_millis(100 + step * 16);
        if step <= 10 {
            let tag_bytes = (step as u32).to_le_bytes().to_vec();
            client
                .try_send(csid, OutboundMessage::fast_input(tag_bytes, None), now)
                .unwrap();
            client.flush(now);
            fast_sent += 1;
        }
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            now,
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
        if step <= 10 {
            // Every Lane 0 fast packet must arrive on the EXACT same tick (zero pacing stall!).
            let fast_rx = sev
                .iter()
                .filter(
                    |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::UnreliableFast),
                )
                .count();
            assert_eq!(
                fast_rx, fast_sent,
                "Lane 0 UnreliableFast stalled behind paced Bulk on step {step}"
            );
        }
    }

    assert!(
        sev.iter().any(
            |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableBulk && m.payload == bulk_blob)
        ),
        "24 KiB paced bulk transfer must complete cleanly"
    );
    let tel = client
        .telemetry(csid, Timestamp::ZERO)
        .expect("connected client must expose telemetry");
    assert_eq!(tel.estimated_bandwidth_bps, Some(64 * 1024 * 8));
    assert!(
        tel.acked_bandwidth_bps.unwrap_or(0) > 0,
        "yojimbo-style acked_bandwidth_bps must report positive goodput"
    );
}

#[test]
fn m7_blackhole_mtu_shrinks_and_refragments_inflight_ordered_and_bulk() {
    let psk = UdpPsk::new([0xD2u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    let mut cfg = UdpConfig {
        keepalive_interval_us: 100_000, // 100ms small pings prove path liveness across blackhole
        ..UdpConfig::default()
    };
    cfg.reliable.initial_rto_us = 60_000;
    cfg.reliable.min_rto_us = 40_000;
    cfg.reliable.max_rto_us = 120_000;

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x55u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x66u8; 32],
        b"blackhole-mtu".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    let csid = client.session_id();

    // 2500 B ordered message splits at 1147 B into parts [1147, 1147, 206]:
    // The tiny 340 B tail WILL sneak past the 800 B blackhole and get ACKed first, exercising
    // the hardest possible Valve-GNS deal-breaker edge case (in-flight re-fragmentation +
    // OrderedStreamReceiver bounded part_count upgrade + recycled chunk_seq with zero rx_una gap)!
    let ordered_blob: Vec<u8> = (0..2500).map(|i| ((i * 11 + 3) & 0xFF) as u8).collect();
    let bulk_blob: Vec<u8> = (0..6400).map(|i| ((i * 7 + 1) & 0xFF) as u8).collect();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_ordered(ordered_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_bulk(bulk_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    sev.clear();
    cev.clear();
    let mut blackholed_drops = 0usize;
    for step in 1u64..=120 {
        let now = Timestamp::from_millis(100 + step * 30);
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            now,
            |c2s, _, d| {
                // Path MTU blackhole: silently drop every c2s datagram > 800 B!
                if c2s && d.payload.len() > 800 {
                    blackholed_drops += 1;
                    return true;
                }
                false
            },
            &mut sev,
            &mut cev,
        );
    }

    assert!(
        blackholed_drops >= 3,
        "expected oversized datagrams to hit blackhole first (drops={blackholed_drops})"
    );
    assert!(
        cev.iter().any(|e| matches!(
            e,
            TransportEvent::PayloadLimitsChanged { limits, .. }
                if limits.max_unreliable_payload <= BLACKHOLE_FLOOR_DATAGRAM_BYTES
                    && limits.revision >= 1
        )),
        "blackhole MTU shrink must notify upper layers via PayloadLimitsChanged"
    );
    assert!(
        sev.iter().any(
            |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered && m.payload == ordered_blob)
        ),
        "in-flight ReliableOrdered message (with sneaky small tail!) must survive blackhole re-fragmentation intact"
    );
    assert!(
        sev.iter().any(
            |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableBulk && m.payload == bulk_blob)
        ),
        "in-flight ReliableBulk message must survive blackhole re-fragmentation intact"
    );
}

#[test]
fn m7_str0m_delay_bloat_triggers_gentle_backoff_and_telemetry() {
    let psk = UdpPsk::new([0xE3u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    let cfg = UdpConfig {
        keepalive_interval_us: 80_000,
        congestion: CongestionConfig {
            enabled: true,
            initial_rate_bps: 8 * 400_000,
            min_rate_bps: 8 * 32_000,
            max_rate_bps: 8 * 2_000_000,
            ..CongestionConfig::default()
        },
        ..UdpConfig::default()
    };

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x77u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x88u8; 32],
        b"delay-cc".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());

    // Simulated delayed wire queue: `(deliver_at, c2s, payload)`.
    let mut wire: Vec<(Timestamp, bool, Vec<u8>)> = Vec::new();
    let deliver_due = |now: Timestamp,
                       wire: &mut Vec<(Timestamp, bool, Vec<u8>)>,
                       server: &mut UdpServerCore<SequentialAuthHook>,
                       client: &mut UdpClientCore| {
        let mut i = 0;
        while i < wire.len() {
            if wire[i].0 <= now {
                let (_, c2s, payload) = wire.remove(i);
                if c2s {
                    server.receive_datagram(client_addr, &payload, now);
                } else {
                    client.receive_datagram(server_addr, &payload, now);
                }
            } else {
                i += 1;
            }
        }
    };

    // Phase 1: Establish connection & baseline 20ms RTT (10ms one-way).
    for step in 0u64..60 {
        let now = Timestamp::from_millis(step * 10);
        deliver_due(now, &mut wire, &mut server, &mut client);
        let _ = client.poll(now, &mut cev, PollBudget::default());
        while let Some(d) = client.pop_outbound() {
            wire.push((now.saturating_add_micros(10_000), true, d.payload));
        }
        let _ = server.poll(now, &mut sev, PollBudget::default());
        while let Some(d) = server.pop_outbound() {
            wire.push((now.saturating_add_micros(10_000), false, d.payload));
        }
    }
    let csid = client.session_id();
    let initial_bps = client
        .telemetry(csid, Timestamp::from_millis(590))
        .and_then(|t| t.estimated_bandwidth_bps)
        .unwrap();
    assert_eq!(initial_bps, 400_000 * 8);

    // Phase 2: Inject +60ms router queue bloat (one-way 40ms -> RTT 80ms => queue_delay 60ms > 25ms)
    // while sending a 32 KiB Bulk burst.
    let blob: Vec<u8> = (0..(32 * 1024)).map(|i| (i & 0xFF) as u8).collect();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_bulk(blob),
            Timestamp::from_millis(590),
        )
        .unwrap();

    for step in 60u64..160 {
        let now = Timestamp::from_millis(step * 10);
        deliver_due(now, &mut wire, &mut server, &mut client);
        let _ = client.poll(now, &mut cev, PollBudget::default());
        while let Some(d) = client.pop_outbound() {
            wire.push((now.saturating_add_micros(40_000), true, d.payload));
        }
        let _ = server.poll(now, &mut sev, PollBudget::default());
        while let Some(d) = server.pop_outbound() {
            wire.push((now.saturating_add_micros(40_000), false, d.payload));
        }
    }

    let tel = client
        .telemetry(csid, Timestamp::from_millis(1590))
        .unwrap();
    assert!(
        tel.queue_delay_us.unwrap_or(0) >= 25_000,
        "expected queue_delay_us >= 25ms under router bloat, got {:?}",
        tel.queue_delay_us
    );
    assert!(
        tel.estimated_bandwidth_bps.unwrap() < initial_bps,
        "delay-based CC must back off smoothly under bufferbloat ({:?} vs {initial_bps})",
        tel.estimated_bandwidth_bps
    );
    assert!(
        tel.acked_bandwidth_bps.unwrap_or(0) > 0,
        "acked_bandwidth_bps must track receiver-confirmed goodput"
    );
}

#[test]
fn m7_audit_p0_full_cwnd_next_wakeup_is_strictly_future_zero_spin() {
    let psk = UdpPsk::new([0xA1u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    let mut cfg = UdpConfig::default();
    cfg.congestion.enabled = true;
    cfg.congestion.initial_rate_bps = 8 * 16 * 1024;
    cfg.congestion.min_rate_bps = 8 * 16 * 1024;
    cfg.congestion.max_rate_bps = 8 * 16 * 1024;
    cfg.reliable.initial_rto_us = 200_000;
    cfg.reliable.min_rto_us = 200_000;
    cfg.keepalive_interval_us = 2_000_000;

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x19u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x29u8; 32],
        b"cwnd-spin".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    let csid = client.session_id();
    // Enqueue 32 KiB Bulk so pending_chunks stays non-empty once cwnd (4*MTU = 4800 B) fills!
    let blob = vec![0x5Au8; 32 * 1024];
    client
        .try_send(csid, OutboundMessage::reliable_bulk(blob), Timestamp::ZERO)
        .unwrap();

    // Advance in 20ms steps while dropping all S2C ACKs until cwnd is saturated.
    let mut saw_cwnd_full_future_wakeup = false;
    for step in 1u64..=40 {
        let now = Timestamp::from_millis(100 + step * 20);
        // Drain C2S packets without delivering ACKs back so `unacked_bytes` stays >= cwnd.
        let _ = client.poll(now, &mut cev, PollBudget::default());
        let sent = client.drain_outbound().len();
        let tel = client.telemetry(csid, now).unwrap();
        let unacked = tel.lanes[Lane::ReliableBulk.index()]
            .unacked_bytes
            .unwrap_or(0);
        let queued = tel.lanes[Lane::ReliableBulk.index()].queued_bytes;
        if sent == 0 && unacked >= 4000 && queued > unacked {
            // Re-poll at the EXACT same `now` (simulating an event loop waking up):
            // `next_wakeup` MUST be strictly > `now` (never busy-spinning at `now`!).
            let out = client.poll(now, &mut cev, PollBudget::default());
            assert!(
                out.next_wakeup.is_some_and(|w| w > now),
                "full cwnd with pending chunks MUST NOT busy-spin at now={now:?}, got {:?}",
                out.next_wakeup
            );
            saw_cwnd_full_future_wakeup = true;
            break;
        }
    }
    assert!(
        saw_cwnd_full_future_wakeup,
        "expected cwnd to saturate and yield a strictly future wakeup"
    );
}

#[test]
fn m7_audit_p0_blackhole_same_part_count_1000b_and_delayed_tail_ack_never_deadlocks() {
    let psk = UdpPsk::new([0xB2u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    // `max_datagram_bytes = 1024` => `max_chunk_payload = 971`.
    // A 1000 B message splits into 2 parts `[971, 29]`.
    // After blackhole shrinks wire MTU to `576` (`max_chunk_payload = 523`), naive
    // `1000.div_ceil(523)` is STILL `2` — exercising both `new_part_count > old_part_count`
    // AND non-recycled `ReliableSkip` with an in-flight delayed ACK for the 29 B tail!
    let mut cfg = UdpConfig {
        max_datagram_bytes: 1024,
        keepalive_interval_us: 80_000,
        ..UdpConfig::default()
    };
    cfg.reliable.initial_rto_us = 50_000;
    cfg.reliable.min_rto_us = 40_000;
    cfg.reliable.max_rto_us = 100_000;

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x31u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x41u8; 32],
        b"same-part-count".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    let csid = client.session_id();
    let ordered_1000: Vec<u8> = (0..1000).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    let bulk_1000: Vec<u8> = (0..1000).map(|i| ((i * 17 + 5) & 0xFF) as u8).collect();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_ordered(ordered_1000.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_bulk(bulk_1000.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    sev.clear();
    cev.clear();
    let mut delayed_s2c_acks: Vec<UdpDatagram> = Vec::new();
    let mut shrunk_yet = false;

    for step in 1u64..=140 {
        let now = Timestamp::from_millis(100 + step * 30);
        let _ = client.poll(now, &mut cev, PollBudget::default());
        for d in client.drain_outbound() {
            // Blackhole drops every C2S datagram > 800 B (the 971 B part 0s), letting 29 B tails pass!
            if d.payload.len() <= 800 {
                server.receive_datagram(client_addr, &d.payload, now);
            }
        }
        let _ = server.poll(now, &mut sev, PollBudget::default());

        let was_shrunk = shrunk_yet;
        if cev
            .iter()
            .any(|e| matches!(e, TransportEvent::PayloadLimitsChanged { .. }))
        {
            shrunk_yet = true;
        }

        // Hold back the VERY FIRST S2C ACK for the 29 B tail until RIGHT AFTER blackhole shrink,
        // so that stale tail ACK hits the client AFTER re-fragmentation (would corrupt recycled seqs!).
        for d in server.drain_outbound() {
            if !was_shrunk && delayed_s2c_acks.is_empty() && step <= 3 {
                delayed_s2c_acks.push(d);
            } else {
                client.receive_datagram(server_addr, &d.payload, now);
            }
        }
        if shrunk_yet && !delayed_s2c_acks.is_empty() {
            for old_ack in delayed_s2c_acks.drain(..) {
                client.receive_datagram(server_addr, &old_ack.payload, now);
            }
        }
        let _ = client.poll(now, &mut cev, PollBudget::default());
    }

    assert!(shrunk_yet, "expected blackhole MTU shrink to 576B");
    assert!(
        sev.iter().any(
            |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered && m.payload == ordered_1000)
        ),
        "1000 B ReliableOrdered must survive equal-naive-part-count blackhole + delayed tail ACK"
    );
    assert!(
        sev.iter().any(
            |e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableBulk && m.payload == bulk_1000)
        ),
        "1000 B ReliableBulk must survive equal-naive-part-count blackhole + delayed tail ACK"
    );
    let tel = client.telemetry(csid, Timestamp::ZERO).unwrap();
    assert_eq!(tel.lanes[Lane::ReliableBulk.index()].queued_bytes, 0);
    assert_eq!(tel.lanes[Lane::ReliableOrdered.index()].queued_bytes, 0);
}

#[test]
fn m7_audit_p0_head_with_180_queued_rpcs_and_oversized_fast_tx_survive_blackhole() {
    let psk = UdpPsk::new([0xC3u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    let mut cfg = UdpConfig {
        keepalive_interval_us: 80_000,
        ..UdpConfig::default()
    };
    cfg.reliable.initial_rto_us = 50_000;
    cfg.reliable.min_rto_us = 40_000;
    cfg.reliable.max_rto_us = 100_000;
    cfg.reliable.max_ordered_window = 64;
    cfg.reliable.max_queued_messages = 256;

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x51u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x61u8; 32],
        b"fifo-hol".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    let csid = client.session_id();
    let head_blob: Vec<u8> = (0..2500).map(|i| ((i * 7 + 2) & 0xFF) as u8).collect();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_ordered(head_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    // Queue 150 small RPCs behind the oversized head (> max_ordered_window=64!).
    for idx in 1u32..=150 {
        client
            .try_send(
                csid,
                OutboundMessage::reliable_ordered(format!("rpc-{idx}").into_bytes()),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    // Also queue 3 oversized 900 B UnreliableFast datagrams that will exceed narrowed 576 B MTU!
    for _ in 0..3 {
        client
            .try_send(
                csid,
                OutboundMessage::fast_snapshot(vec![0xEEu8; 900], None),
                Timestamp::ZERO,
            )
            .unwrap();
    }

    sev.clear();
    cev.clear();
    let mut sent_small_fast_after_shrink = false;
    for step in 1u64..=200 {
        let now = Timestamp::from_millis(100 + step * 30);
        if !sent_small_fast_after_shrink
            && cev.iter().any(|e| {
                matches!(
                    e,
                    TransportEvent::PayloadLimitsChanged { limits, .. }
                        if limits.max_unreliable_payload <= BLACKHOLE_FLOOR_DATAGRAM_BYTES
                )
            })
        {
            // Once shrunk to 576 B, queue another oversized fast (must be rejected TooLarge) and
            // a valid 64 B fast datagram (must pass cleanly with zero Lane 0 wedge!).
            assert!(
                client
                    .try_send(
                        csid,
                        OutboundMessage::fast_snapshot(vec![0xFFu8; 700], None),
                        now
                    )
                    .is_err()
            );
            client
                .try_send(
                    csid,
                    OutboundMessage::fast_input(b"post-shrink".to_vec(), None),
                    now,
                )
                .unwrap();
            sent_small_fast_after_shrink = true;
        }
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            now,
            |c2s, _, d| c2s && d.payload.len() > 800,
            &mut sev,
            &mut cev,
        );
    }

    let ordered_msgs: Vec<&[u8]> = sev
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered => {
                Some(m.payload.as_slice())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        ordered_msgs.len(),
        151,
        "head 2500B + all 150 queued RPCs must deliver without HoL window deadlock"
    );
    assert_eq!(ordered_msgs[0], head_blob.as_slice());
    for (idx, msg) in ordered_msgs.iter().enumerate().skip(1) {
        assert_eq!(*msg, format!("rpc-{idx}").as_bytes());
    }
    assert!(
        sev.iter().any(|e| matches!(
            e,
            TransportEvent::Message(m) if m.lane == Lane::UnreliableFast && m.payload == b"post-shrink"
        )),
        "Lane 0 must stay unwedged after oversized fast_tx pruning"
    );
    // And once everything is delivered, `next_wakeup` must point strictly into the future (no spin).
    let t_idle = Timestamp::from_millis(10_000);
    let out = client.poll(t_idle, &mut cev, PollBudget::default());
    assert!(
        out.next_wakeup.is_some_and(|w| w > t_idle),
        "idle post-blackhole client must not spin"
    );
}

#[test]
fn m7_audit_p1_bulk_blackhole_70_partial_transfers_zero_zombie_leak_and_large_rx_liveness() {
    let psk = UdpPsk::new([0xD4u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    let mut cfg = UdpConfig {
        // Disable small keepalive pings so ONLY coalesced 700 B server fast snapshots prove liveness!
        keepalive_interval_us: 0,
        ..UdpConfig::default()
    };
    cfg.reliable.initial_rto_us = 50_000;
    cfg.reliable.min_rto_us = 40_000;
    cfg.reliable.max_rto_us = 100_000;
    cfg.congestion.initial_rate_bps = 8 * 512 * 1024;

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x71u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x81u8; 32],
        b"bulk-no-zombie".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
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
        .unwrap();
    let csid = client.session_id();

    // Trigger 1 blackhole shrink with ONLY 700 B (> 576 B) inbound server snapshots proving liveness,
    // and transfer 70 multi-part bulk messages (exceeding BulkReceiver's 64-entry peer limit!)
    // to confirm zero zombie slots are leaked!
    sev.clear();
    cev.clear();
    let expected: Vec<Vec<u8>> = (0usize..70).map(|i| vec![(i & 0xFF) as u8; 1300]).collect();
    for blob in &expected {
        client
            .try_send(
                csid,
                OutboundMessage::reliable_bulk(blob.clone()),
                Timestamp::ZERO,
            )
            .unwrap();
    }

    for step in 1u64..=300 {
        let now = Timestamp::from_millis(100 + step * 30);
        // Server emits 700 B fast snapshots (> 576 B floor) — must still prove reverse-path liveness!
        if step % 3 == 0 {
            let _ = server.try_send(
                server_sid,
                OutboundMessage::fast_snapshot(vec![0x42u8; 700], None),
                now,
            );
        }
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            now,
            |c2s, _, d| c2s && d.payload.len() > 800,
            &mut sev,
            &mut cev,
        );
        let bulk_done = sev
            .iter()
            .filter(|e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableBulk))
            .count();
        if bulk_done == 70 {
            break;
        }
    }

    let got_bulk: Vec<Vec<u8>> = sev
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Message(m) if m.lane == Lane::ReliableBulk => Some(m.payload.to_vec()),
            _ => None,
        })
        .collect();
    assert_eq!(
        got_bulk.len(),
        70,
        "all 70 multi-part bulk messages must complete without BulkReceiver zombie exhaustion"
    );
    assert!(
        cev.iter()
            .any(|e| matches!(e, TransportEvent::PayloadLimitsChanged { .. })),
        "700 B inbound snapshots must prove path liveness and trigger blackhole MTU fallback"
    );
}

#[test]
fn asym_p1_bulk_single_part_ack_drop_plus_blackhole_refragment_delivers_once() {
    let psk = UdpPsk::new([0xE1u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    let mut cfg = UdpConfig::default();
    cfg.reliable.initial_rto_us = 40_000;
    cfg.reliable.min_rto_us = 30_000;
    cfg.reliable.max_rto_us = 80_000;
    cfg.congestion.initial_rate_bps = 8 * 512 * 1024;

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x82u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk,
        [0x92u8; 32],
        b"bulk-dedup".to_vec(),
        cfg,
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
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
        .unwrap();
    let csid = client.session_id();
    sev.clear();
    cev.clear();

    // 900 B fits inside initial 1200 B MTU as `part_count == 1`.
    let blob: Vec<u8> = (0..900).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_bulk(blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    // Step 1: Flush and allow the initial `part_count == 1` packet to reach server, then advance
    // past `delayed_ack_us` while dropping s2c ACKs so the client genuinely loses the ACK!
    client.flush(Timestamp::from_millis(100));
    pump_virtual(
        &mut server,
        &mut client,
        (server_addr, client_addr),
        Timestamp::from_millis(100),
        |c2s, _, _| !c2s,
        &mut sev,
        &mut cev,
    );
    // Flush & drop the server's delayed ReliableAck (~10ms later) without letting c2s resend yet.
    pump_virtual(
        &mut server,
        &mut client,
        (server_addr, client_addr),
        Timestamp::from_millis(120),
        |_, _, _| true,
        &mut sev,
        &mut cev,
    );
    assert_eq!(
        sev.iter()
            .filter(|e| matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableBulk))
            .count(),
        1,
        "initial single-part bulk message must deliver once"
    );

    // Step 2: Now impose an 800 B blackhole on c2s so the client's 900 B retransmits RTO,
    // shrink MTU to 576 B, refragment the SAME `msg_id` to `part_count == 2`, and retransmit!
    for step in 1u64..=120 {
        let now = Timestamp::from_millis(100 + step * 35);
        if step % 2 == 0 {
            let _ = server.try_send(
                server_sid,
                OutboundMessage::fast_input(b"alive".to_vec(), None),
                now,
            );
        }
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            now,
            |c2s, _, d| c2s && d.payload.len() > 800,
            &mut sev,
            &mut cev,
        );
    }

    assert!(
        cev.iter().any(|e| matches!(
            e,
            TransportEvent::PayloadLimitsChanged { limits, .. }
                if limits.max_unreliable_payload <= BLACKHOLE_FLOOR_DATAGRAM_BYTES
        )),
        "client must shrink MTU to floor and refragment single-part bulk transfer"
    );
    let delivered: Vec<&[u8]> = sev
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Message(m) if m.lane == Lane::ReliableBulk => {
                Some(m.payload.as_slice())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        delivered,
        vec![blob.as_slice()],
        "single-part bulk message must NEVER be delivered twice after ACK drop + blackhole refragmentation"
    );
}

#[test]
fn asym_p1_blackhole_mtu_shrink_never_emits_oversized_or_retired_packet_and_honors_per_ip_cap() {
    let psk = UdpPsk::new([0xE2u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);

    // Part A: Coalesce an ordered chunk + fast datagram alongside a bulk chunk about to hit
    // the blackhole MTU threshold; verify zero packets exceed the shrunk MTU once shrunk!
    let mut cfg = UdpConfig::default();
    cfg.reliable.initial_rto_us = 40_000;
    cfg.reliable.min_rto_us = 30_000;
    cfg.reliable.max_rto_us = 80_000;
    cfg.congestion.initial_rate_bps = 8 * 512 * 1024;

    let mut server = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x83u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        test_server_pk(),
        psk.clone(),
        [0x93u8; 32],
        b"shrink-clean".to_vec(),
        cfg.clone(),
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for step in 0u64..8 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            Timestamp::from_millis(step * 10),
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
        .unwrap();
    let csid = client.session_id();
    sev.clear();
    cev.clear();

    // 1900 B splits at 1024 B into 3x634 B (~684 B on wire > 600 B blackhole), forcing BOTH
    // `1200 -> 1024 -> 576` shrinks while <= 576 B packets pass the 600 B link cleanly!
    let ord_blob = vec![0x33u8; 1900];
    let bulk_blob = vec![0x77u8; 1900];
    client
        .try_send(
            csid,
            OutboundMessage::reliable_ordered(ord_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    client
        .try_send(
            csid,
            OutboundMessage::reliable_bulk(bulk_blob.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    let mut current_mtu_cap = 1200usize;
    for step in 1u64..=160 {
        let now = Timestamp::from_millis(100 + step * 35);
        // Continuously inject a small fast datagram so `frame_count > 0` races against RTO shrinks!
        let _ = client.try_send(
            csid,
            OutboundMessage::fast_input(b"ping".to_vec(), None),
            now,
        );
        let _ = server.try_send(
            server_sid,
            OutboundMessage::fast_input(b"pong".to_vec(), None),
            now,
        );
        client.flush(now);
        let mut step_cev = Vec::new();
        let _ = client.poll(now, &mut step_cev, PollBudget::default());
        for ev in &step_cev {
            if let TransportEvent::PayloadLimitsChanged { limits, .. } = ev {
                // `max_unreliable_payload + DATA_OVERHEAD + INNER_FAST_HEADER` <= new wire MTU.
                if limits.max_unreliable_payload <= BLACKHOLE_FLOOR_DATAGRAM_BYTES {
                    current_mtu_cap = BLACKHOLE_FLOOR_DATAGRAM_BYTES;
                } else if limits.max_unreliable_payload <= 1024 {
                    current_mtu_cap = 1024;
                }
            }
        }
        cev.extend(step_cev);
        while let Some(d) = client.pop_outbound() {
            // Once shrunk, NO packet emitted in the same flush or later may exceed the shrunk wire cap!
            assert!(
                d.payload.len() <= current_mtu_cap,
                "emitted {} B packet exceeding shrunk MTU cap {} B at step {step}",
                d.payload.len(),
                current_mtu_cap
            );
            if d.payload.len() <= 600 {
                server.receive_datagram(client_addr, &d.payload, now);
            }
        }
        server.flush(now);
        let _ = server.poll(now, &mut sev, PollBudget::default());
        while let Some(d) = server.pop_outbound() {
            client.receive_datagram(server_addr, &d.payload, now);
        }
    }
    assert_eq!(current_mtu_cap, BLACKHOLE_FLOOR_DATAGRAM_BYTES);
    assert!(sev.iter().any(|e| matches!(
        e,
        TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered && m.payload == ord_blob
    )));
    assert!(sev.iter().any(|e| matches!(
        e,
        TransportEvent::Message(m) if m.lane == Lane::ReliableBulk && m.payload == bulk_blob
    )));

    // Part B: Configurable `UdpConfig::max_pending_per_ip` admits >16 simultaneous loopback handshakes.
    let burst_cfg = UdpConfig {
        max_sessions: 64,
        max_pending_per_ip: 24,
        ..UdpConfig::default()
    };
    let mut burst_srv = UdpServerCore::new(
        test_server_kp(),
        psk.clone(),
        [0x84u8; 32],
        SequentialAuthHook::default(),
        burst_cfg.clone(),
        Timestamp::ZERO,
    );
    let mut clients: Vec<(UdpPeerAddr, UdpClientCore)> = (0u16..24)
        .map(|i| {
            let addr = UdpPeerAddr::V4([127, 0, 0, 1], 40_000 + i);
            let mut nonce = [0u8; 32];
            nonce[0] = (i as u8).wrapping_add(1);
            let cli = UdpClientCore::new(
                UdpPeerAddr::V4([127, 0, 0, 1], 9000),
                test_server_pk(),
                psk.clone(),
                nonce,
                format!("burst-{i}").into_bytes(),
                burst_cfg.clone(),
                Timestamp::ZERO,
            )
            .expect("valid UDP auth payload");
            (addr, cli)
        })
        .collect();
    let mut connected_count = 0usize;
    let mut s_ev = Vec::new();
    for step in 0u64..12 {
        let now = Timestamp::from_millis(step * 10);
        for (addr, cli) in &mut clients {
            cli.flush(now);
            while let Some(d) = cli.pop_outbound() {
                burst_srv.receive_datagram(*addr, &d.payload, now);
            }
        }
        burst_srv.flush(now);
        s_ev.clear();
        let _ = burst_srv.poll(now, &mut s_ev, PollBudget::default());
        connected_count += s_ev
            .iter()
            .filter(|e| matches!(e, TransportEvent::Connected { .. }))
            .count();
        while let Some(d) = burst_srv.pop_outbound() {
            if let Some((_, cli)) = clients.iter_mut().find(|(a, _)| *a == d.peer) {
                cli.receive_datagram(UdpPeerAddr::V4([127, 0, 0, 1], 9000), &d.payload, now);
            }
        }
    }
    assert_eq!(connected_count, 24);
}

mod transport_regressions {
    use super::*;
    use reelback_core::SendError;
    const SERVER: UdpPeerAddr = UdpPeerAddr::Virtual(101);
    const CLIENT: UdpPeerAddr = UdpPeerAddr::Virtual(102);
    type Server = UdpServerCore<SequentialAuthHook>;
    fn config() -> UdpConfig {
        let mut cfg = UdpConfig {
            keepalive_interval_us: 50_000,
            max_packets_per_flush: 128,
            congestion: CongestionConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        cfg.reliable.max_in_flight_chunks = 64;
        cfg.reliable.max_rto_us = 120_000;
        cfg.reliable.delayed_ack_us = 0;
        cfg.max_messages_per_packet = 1;
        cfg
    }

    fn dial(cfg: UdpConfig, nonce: u8) -> UdpClientCore {
        UdpClientCore::new(
            SERVER,
            test_server_pk(),
            UdpPsk::new([33; 32]),
            [nonce; 32],
            vec![],
            cfg,
            Timestamp::ZERO,
        )
        .expect("valid UDP auth payload")
    }

    fn admit(server: &mut Server, client: &mut UdpClientCore, addr: UdpPeerAddr) -> SessionId {
        let mut events = vec![];
        for _ in 0..3 {
            pump_virtual(
                server,
                client,
                (SERVER, addr),
                Timestamp::ZERO,
                |_, _, _| false,
                &mut events,
                &mut vec![],
            );
        }
        assert!(client.capabilities(client.session_id()).is_some());
        connected_session(&events).unwrap()
    }

    fn pair(sc: UdpConfig, cc: UdpConfig) -> (Server, UdpClientCore, SessionId) {
        let mut server = Server::new(
            test_server_kp(),
            UdpPsk::new([33; 32]),
            [44; 32],
            SequentialAuthHook::default(),
            sc,
            Timestamp::ZERO,
        );
        let mut client = dial(cc, 1);
        let sid = admit(&mut server, &mut client, CLIENT);
        (server, client, sid)
    }

    fn fast_packet(client: &mut UdpClientCore, byte: u8) -> UdpDatagram {
        client
            .try_send(
                client.session_id(),
                OutboundMessage::fast_input(vec![byte], None),
                Timestamp::ZERO,
            )
            .unwrap();
        client.flush(Timestamp::ZERO);
        client.pop_outbound().unwrap()
    }

    fn messages(events: &[TransportEvent]) -> Vec<(Lane, usize)> {
        events
            .iter()
            .filter_map(|ev| match ev {
                TransportEvent::Message(m) => Some((m.lane, m.payload.len())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn symmetric_v1_negotiates_datagrams_reliable_and_frame_count_in_both_directions() {
        let mut small = config();
        small.max_datagram_bytes = 700;
        small.max_reliable_message = 1800;
        let large = UdpConfig::default();
        for (sc, cc) in [(large.clone(), small.clone()), (small, large)] {
            let (mut s, mut c, sid) = pair(sc, cc);
            let cid = c.session_id();
            for (d, id) in [(&mut s as &mut dyn TransportDriver, sid), (&mut c, cid)] {
                let limits = d.payload_limits(id).unwrap();
                assert_eq!(
                    (limits.max_unreliable_payload, limits.max_reliable_message),
                    (664, 1800)
                );
                assert_eq!(d.payload_limits(id).unwrap().max_reliable_message, 1800);
                for size in [0, 664] {
                    d.try_send(
                        id,
                        OutboundMessage::fast_input(vec![1; size], None),
                        Timestamp::ZERO,
                    )
                    .unwrap();
                }
                for size in [0, 1800] {
                    d.try_send(
                        id,
                        OutboundMessage::reliable_ordered(vec![2; size]),
                        Timestamp::ZERO,
                    )
                    .unwrap();
                    d.try_send(
                        id,
                        OutboundMessage::reliable_bulk(vec![3; size]),
                        Timestamp::ZERO,
                    )
                    .unwrap();
                }
                for m in [
                    OutboundMessage::fast_input(vec![0; 665], None),
                    OutboundMessage::reliable_bulk(vec![0; 1801]),
                    OutboundMessage::reliable_ordered(vec![0; 1801]),
                ] {
                    assert!(matches!(
                        d.try_send(id, m, Timestamp::ZERO).unwrap_err().error,
                        SendError::TooLarge { .. }
                    ));
                }
                d.flush(Timestamp::ZERO);
            }
            let (mut se, mut ce) = (vec![], vec![]);
            for i in 0..60 {
                pump_virtual(
                    &mut s,
                    &mut c,
                    (SERVER, CLIENT),
                    Timestamp::from_millis(i * 5),
                    |_, _, d| {
                        assert!(d.payload.len() <= 700);
                        false
                    },
                    &mut se,
                    &mut ce,
                );
            }
            for events in [&se, &ce] {
                let received = messages(events);
                assert_eq!(received.len(), 6);
                for (lane, limit) in [
                    (Lane::ReliableOrdered, 1800),
                    (Lane::ReliableBulk, 1800),
                    (Lane::UnreliableFast, 664),
                ] {
                    assert!(received.contains(&(lane, 0)) && received.contains(&(lane, limit)));
                }
            }
        }
    }

    #[test]
    fn v1_client_params_strict_bounds_and_oversized_auth_fail_closed() {
        let mut c = dial(config(), 2);
        let mut server = Server::new(
            test_server_kp(),
            UdpPsk::new([33; 32]),
            [44; 32],
            SequentialAuthHook::default(),
            config(),
            Timestamp::ZERO,
        );
        server.receive_datagram(CLIENT, &c.pop_outbound().unwrap().payload, Timestamp::ZERO);
        c.receive_datagram(
            SERVER,
            &server.pop_outbound().unwrap().payload,
            Timestamp::ZERO,
        );
        let connect = c.pop_outbound().unwrap().payload;
        assert_eq!(&connect[107..115], &[176, 4, 0, 0, 4, 0, 1, 0]);
        for (offset, value) in [(107, 0u16), (107, 116), (107, u16::MAX), (113, 0)] {
            let mut bad = connect.clone();
            bad[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
            assert!(decode_client_connect(&bad).is_err());
        }
        let oversized = UdpClientCore::new(
            SERVER,
            test_server_pk(),
            UdpPsk::new([33; 32]),
            [2; 32],
            vec![1; 1025],
            config(),
            Timestamp::ZERO,
        );
        assert!(matches!(
            oversized,
            Err(reelback_udp::WireError::OutOfBounds)
        ));
    }

    #[test]
    fn uncontested_bulk_does_not_spend_intermittent_fast_priority() {
        let mut cfg = config();
        cfg.max_packets_per_flush = 1;
        cfg.keepalive_interval_us = 0;
        cfg.max_messages_per_packet = 1;
        let (mut server, mut client, _) = pair(cfg.clone(), cfg);
        let id = client.session_id();
        for _ in 0..8 {
            client
                .try_send(
                    id,
                    OutboundMessage::reliable_bulk(vec![2; 900]),
                    Timestamp::ZERO,
                )
                .unwrap();
        }
        for (send_fast, expected) in [
            (false, Lane::ReliableBulk),
            (true, Lane::UnreliableFast),
            (true, Lane::ReliableBulk),
            (false, Lane::UnreliableFast),
        ] {
            if send_fast {
                client
                    .try_send(
                        id,
                        OutboundMessage::fast_input(vec![3], None),
                        Timestamp::ZERO,
                    )
                    .unwrap();
            }
            client.flush(Timestamp::ZERO);
            let packets = client.drain_outbound();
            assert_eq!(packets.len(), 1);
            server.receive_datagram(CLIENT, &packets[0].payload, Timestamp::ZERO);
            let mut events = vec![];
            let _ = server.poll(Timestamp::ZERO, &mut events, PollBudget::default());
            assert_eq!(messages(&events).first().unwrap().0, expected);
        }
    }

    #[test]
    fn fast_flood_cannot_starve_either_reliable_lane() {
        let mut cfg = config();
        cfg.congestion = CongestionConfig {
            enabled: true,
            initial_rate_bps: 8 * 8192,
            min_rate_bps: 8 * 8192,
            max_rate_bps: 8 * 8192,
            ..Default::default()
        };
        cfg.max_packets_per_flush = 1;
        cfg.keepalive_interval_us = 0;
        let (mut server, mut client, _) = pair(cfg.clone(), cfg);
        let id = client.session_id();
        for _ in 0..4 {
            client
                .try_send(
                    id,
                    OutboundMessage::reliable_ordered(vec![1; 900]),
                    Timestamp::ZERO,
                )
                .unwrap();
            client
                .try_send(
                    id,
                    OutboundMessage::reliable_bulk(vec![2; 900]),
                    Timestamp::ZERO,
                )
                .unwrap();
        }
        let mut events = vec![];
        for step in 1..=150 {
            let _ = client.try_send(
                id,
                OutboundMessage::fast_input(vec![3; 1100], None),
                Timestamp::ZERO,
            );
            pump_virtual(
                &mut server,
                &mut client,
                (SERVER, CLIENT),
                Timestamp::from_millis(step * 10),
                |_, _, _| false,
                &mut events,
                &mut vec![],
            );
        }
        for lane in [Lane::ReliableOrdered, Lane::ReliableBulk] {
            assert_eq!(
                messages(&events).iter().filter(|(l, _)| *l == lane).count(),
                4
            );
        }
        assert!(messages(&events).len() > 100);
    }

    #[test]
    fn replay_window_backfills_loss_and_counts_only_payload() {
        let (mut server, mut client, sid) = pair(config(), config());
        let packets: Vec<_> = (1..=5).map(|n| fast_packet(&mut client, n)).collect();
        for (i, expected) in [(0, 0), (4, 3), (1, 2), (2, 1), (3, 0), (3, 0)] {
            server.receive_datagram(CLIENT, &packets[i].payload, Timestamp::ZERO);
            assert_eq!(
                server
                    .telemetry(sid, Timestamp::ZERO)
                    .unwrap()
                    .max_consecutive_lost_run,
                expected
            );
        }
        assert_eq!(
            client
                .telemetry(client.session_id(), Timestamp::ZERO)
                .unwrap()
                .tx_bytes,
            5
        );
        assert_eq!(server.telemetry(sid, Timestamp::ZERO).unwrap().rx_bytes, 5);
    }

    #[test]
    fn confirming_restarts_after_idle_eviction_without_overall_timeout() {
        let mut cfg = config();
        cfg.handshake_timeout_us = 0;
        cfg.keepalive_interval_us = 0;
        cfg.handshake_retry_us = 10_000;
        cfg.idle_timeout_us = 100_000;
        let mut server = Server::new(
            test_server_kp(),
            UdpPsk::new([33; 32]),
            [44; 32],
            SequentialAuthHook::default(),
            cfg.clone(),
            Timestamp::ZERO,
        );
        let mut client = dial(cfg, 1);
        let initial_hello = client.pop_outbound().unwrap();
        let initial_hello_bytes = initial_hello.payload.clone();
        let initial_parsed = decode_client_hello(&initial_hello_bytes).unwrap();
        server.receive_datagram(CLIENT, &initial_hello.payload, Timestamp::ZERO);
        let mut events = vec![];
        let mut remote = vec![];
        for round in 0..3 {
            pump_virtual(
                &mut server,
                &mut client,
                (SERVER, CLIENT),
                Timestamp::ZERO,
                |c2s, _, _| round == 2 && !c2s,
                &mut remote,
                &mut events,
            );
        }
        assert!(connected_session(&remote).is_some());
        assert!(events.is_empty());
        let _ = server.poll(
            Timestamp::from_millis(200),
            &mut remote,
            PollBudget::default(),
        );
        assert!(remote.iter().any(|e| matches!(
            e,
            TransportEvent::Disconnected {
                reason: DisconnectReason::TimedOut,
                ..
            }
        )));
        let _ = server.drain_outbound();
        let mut fresh = false;
        for step in 1..=20 {
            pump_virtual(
                &mut server,
                &mut client,
                (SERVER, CLIENT),
                Timestamp::from_millis(200 + step * 10),
                |c2s, _, d| {
                    if c2s && d.payload.first() == Some(&TAG_CLIENT_HELLO) {
                        assert_ne!(d.payload, initial_hello_bytes);
                        let retried = decode_client_hello(&d.payload).unwrap();
                        assert_ne!(retried.client_nonce, initial_parsed.client_nonce);
                        assert_ne!(
                            retried.client_ephemeral_pk,
                            initial_parsed.client_ephemeral_pk
                        );
                        fresh = true;
                    }
                    false
                },
                &mut remote,
                &mut events,
            );
            if connected_session(&events).is_some() {
                break;
            }
        }
        assert!(fresh && connected_session(&events).is_some());
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, TransportEvent::Disconnected { .. }))
        );
    }

    #[test]
    fn zero_handshake_timeout_keeps_both_endpoints_live() {
        let mut cfg = config();
        cfg.handshake_timeout_us = 0;
        let mut server = Server::new(
            test_server_kp(),
            UdpPsk::new([33; 32]),
            [44; 32],
            SequentialAuthHook::default(),
            cfg.clone(),
            Timestamp::ZERO,
        );
        let mut client = dial(cfg, 1);
        for _ in 0..2 {
            pump_virtual(
                &mut server,
                &mut client,
                (SERVER, CLIENT),
                Timestamp::ZERO,
                |_, _, _| false,
                &mut vec![],
                &mut vec![],
            );
        }
        assert_eq!(server.pending_handshake_count(), 1);
        let late = Timestamp::from_millis(60_000);
        let _ = server.poll(late, &mut vec![], PollBudget::default());
        assert_eq!(server.pending_handshake_count(), 1);
        let mut events = vec![];
        let result = client.poll(late, &mut events, PollBudget::default());
        assert!(result.next_wakeup.is_some_and(|t| t > late));
        assert!(events.is_empty());
        pump_virtual(
            &mut server,
            &mut client,
            (SERVER, CLIENT),
            late,
            |_, _, _| false,
            &mut vec![],
            &mut events,
        );
        assert!(connected_session(&events).is_some());
    }

    #[test]
    fn inverted_rto_and_permanent_queue_limits_do_not_spin() {
        for disabled in [false, true] {
            let mut cfg = config();
            cfg.reliable.min_rto_us = 90_000;
            cfg.reliable.max_rto_us = 30_000;
            cfg.reliable.max_queued_bytes = 25;
            cfg.max_fast_queued_bytes = 12;
            if disabled {
                cfg.reliable.max_queued_messages = 0;
                cfg.max_fast_queued_messages = 0;
            }
            let (_, mut c, _) = pair(config(), cfg);
            let cid = c.session_id();
            let lim = c.payload_limits(cid).unwrap();
            assert_eq!(
                (lim.max_unreliable_payload, lim.max_reliable_message),
                if disabled { (0, 0) } else { (12, 25) }
            );
            for m in [
                OutboundMessage::reliable_bulk(vec![0; 26]),
                OutboundMessage::reliable_ordered(vec![0; 26]),
            ] {
                let error = c.try_send(cid, m, Timestamp::ZERO).unwrap_err().error;
                assert_eq!(
                    error,
                    if disabled {
                        SendError::UnsupportedLane
                    } else {
                        SendError::TooLarge {
                            actual: 26,
                            maximum: 25,
                        }
                    }
                );
            }
            let fast_error = c
                .try_send(
                    cid,
                    OutboundMessage::fast_input(vec![0; 13], None),
                    Timestamp::ZERO,
                )
                .unwrap_err()
                .error;
            if disabled {
                assert_eq!(
                    c.capabilities(cid).unwrap().unreliable,
                    reelback_core::UnreliableCapability::Unsupported
                );
                assert_eq!(fast_error, SendError::UnsupportedLane);
                assert_eq!(
                    c.try_send(
                        cid,
                        OutboundMessage::fast_input(vec![], None),
                        Timestamp::ZERO
                    )
                    .unwrap_err()
                    .error,
                    SendError::UnsupportedLane
                );
                assert!(matches!(
                    c.try_send(
                        cid,
                        OutboundMessage::reliable_ordered(vec![]),
                        Timestamp::ZERO
                    )
                    .unwrap_err()
                    .error,
                    SendError::UnsupportedLane
                ));
            } else {
                assert!(matches!(fast_error, SendError::TooLarge { .. }));
                c.try_send(
                    cid,
                    OutboundMessage::reliable_bulk(vec![0; 25]),
                    Timestamp::ZERO,
                )
                .unwrap();
                assert_eq!(
                    c.try_send(
                        cid,
                        OutboundMessage::reliable_bulk(vec![1]),
                        Timestamp::ZERO
                    )
                    .unwrap_err()
                    .error,
                    SendError::WouldBlock
                );
                for ms in [0, 100, 200] {
                    let _ = c.poll(
                        Timestamp::from_millis(ms),
                        &mut vec![],
                        PollBudget::default(),
                    );
                }
                assert!(
                    c.telemetry(cid, Timestamp::ZERO).unwrap().lanes[Lane::ReliableBulk.index()]
                        .software_retransmits
                        > 0
                );
            }
        }
    }

    #[test]
    fn bulk_recovers_a_lost_head_across_the_sack_window_with_one_layout() {
        let mut cfg = config();
        cfg.max_datagram_bytes = 1200;
        cfg.max_reliable_message = 73_728;
        cfg.reassembly_budget.max_per_peer_reassembly_bytes = 147_776;
        cfg.congestion.enable_pmtu_discovery = false;
        let (mut s, mut c, _) = pair(cfg.clone(), cfg);
        let id = c.session_id();
        assert_eq!(c.payload_limits(id).unwrap().max_reliable_message, 73_728);
        for payload in [vec![1; 2048], vec![2; 73_728]] {
            c.try_send(id, OutboundMessage::reliable_bulk(payload), Timestamp::ZERO)
                .unwrap();
        }
        c.flush(Timestamp::ZERO);
        let mut events = vec![];
        let mut first_flight = 0;
        for tick in 0..500 {
            let now = Timestamp::from_millis(tick * 10);
            pump_virtual(
                &mut s,
                &mut c,
                (SERVER, CLIENT),
                now,
                |from_client, seq, _| {
                    if tick == 0 && from_client {
                        first_flight += 1;
                        return seq <= 2;
                    }
                    false
                },
                &mut events,
                &mut vec![],
            );
            if c.telemetry(id, now).unwrap().lanes[Lane::ReliableBulk.index()].queued_messages == 0
            {
                break;
            }
        }
        assert_eq!(first_flight, 64);
        assert_eq!(
            messages(&events),
            [(Lane::ReliableBulk, 2048), (Lane::ReliableBulk, 73_728)]
        );
        assert_eq!(
            c.telemetry(id, Timestamp::ZERO).unwrap().lanes[Lane::ReliableBulk.index()]
                .queued_messages,
            0
        );
    }

    #[test]
    fn ordered_window_one_full_flight_cascades_after_blackhole() {
        let mut cfg = config();
        cfg.reliable.max_ordered_window = 1;
        let (mut s, mut c, _) = pair(cfg.clone(), cfg);
        let id = c.session_id();
        for i in 1..=64 {
            c.try_send(
                id,
                OutboundMessage::reliable_ordered(vec![i; if i == 1 { 1050 } else { 1 }]),
                Timestamp::ZERO,
            )
            .unwrap();
        }
        c.flush(Timestamp::ZERO);
        let mut se = vec![];
        for i in 0..500 {
            let now = Timestamp::from_millis(i * 10);
            let mut count = 0;
            pump_virtual(
                &mut s,
                &mut c,
                (SERVER, CLIENT),
                now,
                |from_client, _, d| {
                    if from_client {
                        count += 1;
                    }
                    from_client && d.payload.len() > 800
                },
                &mut se,
                &mut vec![],
            );
            if i == 0 {
                assert_eq!(count, 64);
            }
            if c.telemetry(id, now).unwrap().lanes[Lane::ReliableOrdered.index()].queued_messages
                == 0
            {
                break;
            }
        }
        assert!(c.payload_limits(id).unwrap().revision > 1);
        assert_eq!(
            c.telemetry(id, Timestamp::ZERO).unwrap().lanes[Lane::ReliableOrdered.index()]
                .queued_bytes,
            0
        );
        let actual = se
            .iter()
            .filter_map(|e| {
                if let TransportEvent::Message(m) = e {
                    Some(m.payload[0])
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, (1..=64).collect::<Vec<_>>());
    }

    #[test]
    fn smaller_ordered_acks_cannot_mask_bulk_blackhole() {
        let (mut s, mut c, _) = pair(config(), config());
        let id = c.session_id();
        let mut se = vec![];
        c.try_send(
            id,
            OutboundMessage::reliable_bulk(vec![3; 4320]),
            Timestamp::ZERO,
        )
        .unwrap();
        for i in 0..150 {
            c.try_send(
                id,
                OutboundMessage::reliable_ordered(vec![2; 600]),
                Timestamp::ZERO,
            )
            .unwrap();
            pump_virtual(
                &mut s,
                &mut c,
                (SERVER, CLIENT),
                Timestamp::from_millis(i * 15),
                |from_client, _, d| from_client && d.payload.len() > 800,
                &mut se,
                &mut vec![],
            );
            if c.telemetry(id, Timestamp::ZERO).unwrap().lanes[Lane::ReliableBulk.index()]
                .queued_messages
                == 0
            {
                break;
            }
        }
        assert!(c.payload_limits(id).unwrap().revision >= 3);
        assert!(messages(&se).contains(&(Lane::ReliableBulk, 4320)));
        assert!(
            messages(&se)
                .iter()
                .filter(|&&(l, _)| l == Lane::ReliableOrdered)
                .count()
                > 3
        );
    }

    // Regression scenario from quinn #1371 and GNS #398.
    #[test]
    fn nat_rebinding_migration_blocks_spoof_and_resists_stale_old_path_snapback() {
        let mut cfg = config();
        cfg.allow_address_migration = true;
        let (mut s, mut c, sid) = pair(cfg, config());
        let stale = fast_packet(&mut c, 1);
        let new = fast_packet(&mut c, 2);
        let migrated = UdpPeerAddr::Virtual(103);
        let mut invalid = new.clone();
        *invalid.payload.last_mut().unwrap() ^= 1;
        for (addr, wire, expected) in [
            (migrated, invalid, CLIENT),
            (migrated, new, migrated),
            (CLIENT, stale, migrated),
        ] {
            s.receive_datagram(addr, &wire.payload, Timestamp::ZERO);
            s.try_send(
                sid,
                OutboundMessage::fast_input(vec![9], None),
                Timestamp::ZERO,
            )
            .unwrap();
            s.flush(Timestamp::ZERO);
            assert_eq!(s.pop_outbound().unwrap().peer, expected);
        }
        let mut ev = vec![];
        let _ = s.poll(Timestamp::ZERO, &mut ev, PollBudget::default());
        assert_eq!(messages(&ev).len(), 2);
    }

    // Regression scenario from GNS #476 and renet #59.
    #[test]
    fn rapid_same_addr_reconnect_after_silent_crash_isolates_old_conn_id_and_restarts_cleanly() {
        let (mut s, mut c, old) = pair(config(), config());
        let stale = fast_packet(&mut c, 1);
        drop(c);
        let mut c = dial(config(), 2);
        let new = admit(&mut s, &mut c, CLIENT);
        assert_ne!(old, new);
        let fresh = fast_packet(&mut c, 2);
        assert_ne!(&stale.payload[1..9], &fresh.payload[1..9]);
        for d in [fresh, stale] {
            s.receive_datagram(CLIENT, &d.payload, Timestamp::ZERO);
        }
        let mut ev = vec![];
        let _ = s.poll(Timestamp::ZERO, &mut ev, PollBudget::default());
        let got = ev
            .iter()
            .filter_map(|e| {
                if let TransportEvent::Message(m) = e {
                    Some((m.session, m.payload[0]))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(got, [(new, 2), (old, 1)]);
    }

    // Regression scenario from quinn #2350 and KCP #411.
    #[test]
    fn silent_peer_death_triggers_idle_timeout_and_reclaims_inflight_and_reassembly_state() {
        let mut cfg = config();
        cfg.idle_timeout_us = 200_000;
        cfg.max_sessions = 1;
        let (mut s, mut c, sid) = pair(cfg, config());
        c.try_send(
            c.session_id(),
            OutboundMessage::reliable_bulk(vec![1; 3000]),
            Timestamp::ZERO,
        )
        .unwrap();
        c.flush(Timestamp::ZERO);
        s.receive_datagram(CLIENT, &c.pop_outbound().unwrap().payload, Timestamp::ZERO);
        drop(c);
        s.try_send(
            sid,
            OutboundMessage::reliable_ordered(vec![2; 2000]),
            Timestamp::ZERO,
        )
        .unwrap();
        s.flush(Timestamp::ZERO);
        assert_eq!(
            s.telemetry(sid, Timestamp::ZERO).unwrap().lanes[Lane::ReliableOrdered.index()]
                .queued_bytes,
            2000
        );
        let mut ev = vec![];
        let _ = s.poll(Timestamp::from_millis(201), &mut ev, PollBudget::default());
        assert!(matches!(
            ev.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::TimedOut,
                ..
            }]
        ));
        assert_eq!(s.active_session_count(), 0);
        assert!(s.telemetry(sid, Timestamp::ZERO).is_none());
        s.drain_outbound();
        assert_ne!(admit(&mut s, &mut dial(config(), 3), CLIENT), sid);
    }

    // Regression scenario from yojimbo fragment accounting and GNS CVE-2020-6016.
    #[test]
    fn adversarial_malformed_and_orphan_bulk_fragments_stay_memory_bounded_without_panicking() {
        let mut cfg = config();
        cfg.max_reliable_message = 2200;
        cfg.reassembly_budget.max_per_peer_reassembly_bytes = 16384;
        let (mut s, mut a, aid) = pair(cfg, config());
        let mut b = dial(config(), 3);
        let addr = UdpPeerAddr::Virtual(107);
        let bid = admit(&mut s, &mut b, addr);
        for _ in 0..32 {
            a.try_send(
                a.session_id(),
                OutboundMessage::reliable_bulk(vec![9; 2160]),
                Timestamp::ZERO,
            )
            .unwrap();
        }
        a.flush(Timestamp::ZERO);
        let packets = a.drain_outbound();
        assert_eq!(packets.len(), 64);
        for packet in packets.iter().step_by(2) {
            for len in [0, 1, 17, 33, packet.payload.len() - 1, packet.payload.len()] {
                s.receive_datagram(CLIENT, &packet.payload[..len], Timestamp::ZERO);
            }
        }
        b.try_send(
            b.session_id(),
            OutboundMessage::reliable_bulk(vec![4; 2160]),
            Timestamp::ZERO,
        )
        .unwrap();
        b.flush(Timestamp::ZERO);
        let mut events = vec![];
        pump_virtual(
            &mut s,
            &mut b,
            (SERVER, addr),
            Timestamp::ZERO,
            |_, _, _| false,
            &mut events,
            &mut vec![],
        );
        assert_eq!(messages(&events), [(Lane::ReliableBulk, 2160)]);
        assert!(
            events
                .iter()
                .any(|e| matches!(e,TransportEvent::Message(m) if m.session==bid))
        );
        assert!(s.telemetry(aid, Timestamp::ZERO).is_some());
    }

    // Regression scenario from KCP #438 and quinn #1889.
    #[test]
    fn asymmetric_ack_loss_and_deep_reordering_avoid_retransmit_storm_and_false_mtu_shrink() {
        for reorder in [false, true] {
            let cfg = UdpConfig {
                keepalive_interval_us: 10_000_000,
                ..config()
            };
            let (mut s, mut c, _) = pair(cfg.clone(), cfg);
            let cid = c.session_id();
            let mut ev = vec![];
            let mut ack_count = 0;
            let mut lost = 0;
            for step in 0..80 {
                let now = Timestamp::from_millis(step * 10);
                for i in 0..4 {
                    c.try_send(
                        cid,
                        OutboundMessage::reliable_ordered(vec![(step * 4 + i) as u8; 700]),
                        now,
                    )
                    .unwrap();
                }
                c.flush(now);
                let mut batch = c.drain_outbound();
                if reorder {
                    assert_eq!(batch.len(), 4);
                    batch.reverse();
                }
                for p in batch {
                    s.receive_datagram(CLIENT, &p.payload, now);
                }
                let _ = s.poll(now, &mut ev, PollBudget::default());
                for p in s.drain_outbound() {
                    ack_count += 1;
                    if !reorder && (ack_count * 7) % 20 < 7 {
                        lost += 1;
                        continue;
                    }
                    c.receive_datagram(SERVER, &p.payload, now);
                }
                let _ = c.poll(now, &mut vec![], PollBudget::default());
            }
            for i in 80..120 {
                pump_virtual(
                    &mut s,
                    &mut c,
                    (SERVER, CLIENT),
                    Timestamp::from_millis(i * 10),
                    |_, _, _| false,
                    &mut ev,
                    &mut vec![],
                );
            }
            if !reorder {
                assert_eq!(ack_count, 80);
                assert_eq!(lost, ack_count * 7 / 20);
            }
            assert_eq!(messages(&ev).len(), 320);
            let lane =
                c.telemetry(cid, Timestamp::ZERO).unwrap().lanes[Lane::ReliableOrdered.index()];
            assert_eq!(lane.queued_bytes, 0);
            assert!(lane.software_retransmits < 32);
            assert_eq!(c.payload_limits(cid).unwrap().revision, 1);
        }
    }

    #[test]
    fn immediate_disconnect_after_queued_ordered_rpc_tears_down_without_partial_frame_fault() {
        let (mut s, mut c, _) = pair(config(), config());
        let id = c.session_id();
        c.try_send(
            id,
            OutboundMessage::reliable_ordered(vec![5; 4000]),
            Timestamp::ZERO,
        )
        .unwrap();
        c.disconnect(id, DisconnectReason::LocalClose(47));
        let mut ev = vec![];
        pump_virtual(
            &mut s,
            &mut c,
            (SERVER, CLIENT),
            Timestamp::ZERO,
            |_, _, _| false,
            &mut ev,
            &mut vec![],
        );
        assert!(matches!(
            ev.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::RemoteClose(47),
                ..
            }]
        ));
    }
}

#[test]
fn noise_nkpsk_blocks_same_psk_peer_eavesdropping_and_active_mitm() {
    let psk = UdpPsk::new([0x5Au8; 32]);
    let real_server_kp = UdpServerKeypair::from_secret_bytes([0x11u8; 32]);
    let rogue_peer_kp = UdpServerKeypair::from_secret_bytes([0xEEu8; 32]);
    let server_addr = UdpPeerAddr::V4([10, 0, 0, 1], 9000);
    let client_addr = UdpPeerAddr::V4([10, 0, 0, 2], 41000);
    let now = Timestamp::from_millis(10);

    let mut server = UdpServerCore::new(
        real_server_kp.clone(),
        psk.clone(),
        [0x22u8; 32],
        RejectingAuth(401),
        UdpConfig::default(),
        now,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        real_server_kp.public_key(),
        psk.clone(),
        [0x33u8; 32],
        b"valid-token".to_vec(),
        UdpConfig::default(),
        now,
    )
    .expect("valid handshake init");

    // Step 1: Capture full cleartext handshake transcript on the wire.
    let hello = client.pop_outbound().expect("hello");
    server.receive_datagram(client_addr, &hello.payload, now);
    let challenge = server.pop_outbound().expect("challenge");
    client.receive_datagram(server_addr, &challenge.payload, now);
    let connect = client.pop_outbound().expect("connect");

    // Passive eavesdropper possessing the EXACT room `UdpPsk`, `server_public_key`, and full
    // cleartext `ClientConnect` transcript CANNOT decrypt `auth_payload` using any public-only or
    // rogue-keypair DH output.
    let view = decode_client_connect(&connect.payload).expect("valid connect");
    let client_pk = UdpPublicKey::from_bytes(view.client_ephemeral_pk);
    let ctx = HandshakeContext {
        epoch: view.epoch,
        client_nonce: view.client_nonce,
        cookie_nonce: view.server_nonce,
        cookie: view.cookie,
        client_ephemeral_pk: client_pk,
        server_static_pk: real_server_kp.public_key(),
    };
    let rogue_dh = rogue_peer_kp.diffie_hellman(&client_pk).expect("rogue dh");
    let forged_hs = HandshakeKeys::derive(&psk, &rogue_dh, &ctx);
    let mut ct_copy = view.ciphertext.to_vec();
    assert_eq!(
        forged_hs.decrypt_client_connect(view.aad, &mut ct_copy, &view.tag),
        Err(CryptoError::AuthFailed)
    );
    let zero_dh_hs = HandshakeKeys::derive(&psk, &[0u8; 32], &ctx);
    let mut ct_copy2 = view.ciphertext.to_vec();
    assert_eq!(
        zero_dh_hs.decrypt_client_connect(view.aad, &mut ct_copy2, &view.tag),
        Err(CryptoError::AuthFailed)
    );

    // Active MITM rogue server with the SAME room `UdpPsk` cannot accept or impersonate the server.
    let mut rogue_server = UdpServerCore::new(
        rogue_peer_kp,
        psk,
        [0x22u8; 32],
        SequentialAuthHook::default(),
        UdpConfig::default(),
        now,
    );
    rogue_server.receive_datagram(client_addr, &hello.payload, now);
    let rogue_challenge = rogue_server.pop_outbound().expect("rogue challenge");
    let mut victim = UdpClientCore::new(
        server_addr,
        real_server_kp.public_key(),
        UdpPsk::new([0x5Au8; 32]),
        [0x33u8; 32],
        b"valid-token".to_vec(),
        UdpConfig::default(),
        now,
    )
    .unwrap();
    let _ = victim.drain_outbound();
    victim.receive_datagram(server_addr, &rogue_challenge.payload, now);
    let victim_connect = victim.pop_outbound().expect("victim connect");
    rogue_server.receive_datagram(client_addr, &victim_connect.payload, now);
    assert!(
        rogue_server.drain_outbound().is_empty(),
        "rogue MITM server must fail AEAD decryption of ClientConnect"
    );
    assert_eq!(rogue_server.pending_handshake_count(), 0);
}

#[test]
fn noise_nkpsk_forward_secrecy_survives_static_key_and_psk_compromise() {
    let psk = UdpPsk::new([0x5Au8; 32]);
    let server_kp = UdpServerKeypair::from_secret_bytes([0x11u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);
    let now = Timestamp::from_millis(10);

    let mut server = UdpServerCore::new(
        server_kp.clone(),
        psk.clone(),
        [0x44u8; 32],
        SequentialAuthHook::default(),
        UdpConfig::default(),
        now,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        server_kp.public_key(),
        psk.clone(),
        [0x55u8; 32],
        b"secret-jwt".to_vec(),
        UdpConfig::default(),
        now,
    )
    .unwrap();

    // Record the entire wire transcript from ClientHello through first data packet.
    let hello = client.pop_outbound().unwrap();
    server.receive_datagram(client_addr, &hello.payload, now);
    let challenge = server.pop_outbound().unwrap();
    client.receive_datagram(server_addr, &challenge.payload, now);
    let connect = client.pop_outbound().unwrap();
    server.receive_datagram(client_addr, &connect.payload, now);
    let accept = server.pop_outbound().unwrap();
    client.receive_datagram(server_addr, &accept.payload, now);
    let confirm = client.pop_outbound().unwrap();
    server.receive_datagram(client_addr, &confirm.payload, now);
    let auth_accept = server.pop_outbound().unwrap();
    client.receive_datagram(server_addr, &auth_accept.payload, now);
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    let _ = server.poll(now, &mut sev, PollBudget::default());
    let _ = client.poll(now, &mut cev, PollBudget::default());
    assert!(
        sev.iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );
    assert!(
        cev.iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );

    // Send an encrypted application packet after handshake completion.
    client
        .try_send(
            client.session_id(),
            OutboundMessage::fast_input(b"classified-gameplay-move".to_vec(), None),
            now,
        )
        .unwrap();
    client.flush(now);
    let data_pkt = client.pop_outbound().unwrap().payload;

    // Post-compromise attacker steals BOTH `psk` AND `server_kp` (static secret), plus the full
    // recorded transcript (`connect`, `accept`, `data_pkt`), and reconstructs `dh_static` and the
    // exact 256-bit `transcript_hash`, but NOT the zeroized ephemeral private keys.
    let view = decode_client_connect(&connect.payload).unwrap();
    let client_pk = UdpPublicKey::from_bytes(view.client_ephemeral_pk);
    let dh_static = server_kp.diffie_hellman(&client_pk).unwrap();
    let ctx = HandshakeContext {
        epoch: view.epoch,
        client_nonce: view.client_nonce,
        cookie_nonce: view.server_nonce,
        cookie: view.cookie,
        client_ephemeral_pk: client_pk,
        server_static_pk: server_kp.public_key(),
    };
    let mut transcript = HandshakeTranscript::new(&ctx);
    transcript.mix_client_connect(view.aad, view.ciphertext, &view.tag);
    let accept_hdr = reelback_udp::wire::SERVER_ACCEPT_HEADER_BYTES;
    let accept_aad = &accept.payload[..accept_hdr];
    let accept_ct = &accept.payload[accept_hdr..accept_hdr + 8];
    let accept_tag: [u8; 16] = accept.payload[accept_hdr + 8..].try_into().unwrap();
    transcript.mix_server_accept(accept_aad, accept_ct, &accept_tag);

    // Without `dh_ephemeral`, deriving keys with zeroed/guessed ephemeral secret CANNOT decrypt `data_pkt`.
    let guessed = SessionKeys::derive(&psk, &dh_static, &[0u8; 32], &transcript.digest());
    let aad = &data_pkt[..DATA_HEADER_BYTES];
    let seq = u64::from_le_bytes(data_pkt[9..17].try_into().unwrap());
    let ct_end = data_pkt.len() - 16;
    let mut ct = data_pkt[DATA_HEADER_BYTES..ct_end].to_vec();
    let tag: [u8; 16] = data_pkt[ct_end..].try_into().unwrap();
    assert_eq!(
        guessed.decrypt_in_place_detached(DataDirection::ClientToServer, seq, aad, &mut ct, &tag),
        Err(CryptoError::AuthFailed)
    );
}

#[test]
fn noise_nkpsk_rejects_low_order_x25519_points_and_cookie_pk_swap() {
    let server_kp = UdpServerKeypair::from_secret_bytes([0x11u8; 32]);
    let psk = UdpPsk::new([0x22u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);
    let now = Timestamp::from_millis(10);

    // 1. Client rejects all-zero / low-order `server_public_key` immediately at construction.
    let low_order_points: [[u8; 32]; 2] = [
        [0u8; 32],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
    ];
    for weak_pk in low_order_points {
        assert!(matches!(
            UdpClientCore::new(
                server_addr,
                UdpPublicKey::from_bytes(weak_pk),
                psk.clone(),
                [0x33u8; 32],
                Vec::new(),
                UdpConfig::default(),
                now,
            ),
            Err(reelback_udp::WireError::OutOfBounds)
        ));
    }

    // 2. Server rejects a ClientConnect carrying a low-order `client_ephemeral_pk` even with valid cookie.
    let mut server = UdpServerCore::new(
        server_kp.clone(),
        psk.clone(),
        [0x44u8; 32],
        SequentialAuthHook::default(),
        UdpConfig::default(),
        now,
    );
    let weak_hello = encode_client_hello(&[0x77u8; 24], &[0u8; 32]);
    server.receive_datagram(client_addr, &weak_hello, now);
    let weak_challenge = server.pop_outbound().expect("stateless challenge");
    let ch = reelback_udp::wire::decode_cookie_challenge(&weak_challenge.payload).unwrap();
    let mut forged_connect = vec![0u8; reelback_udp::wire::CLIENT_CONNECT_HEADER_BYTES + 16];
    forged_connect[0] = reelback_udp::wire::TAG_CLIENT_CONNECT;
    forged_connect[1..9].copy_from_slice(&ch.epoch.to_le_bytes());
    forged_connect[9..33].copy_from_slice(&ch.client_nonce);
    forged_connect[33..57].copy_from_slice(&ch.server_nonce);
    forged_connect[57..73].copy_from_slice(&ch.cookie);
    // [73..105] remains all-zero low-order public key; params = default valid values.
    forged_connect[107..115].copy_from_slice(&[176, 4, 0, 0, 4, 0, 1, 0]);
    server.receive_datagram(client_addr, &forged_connect, now);
    assert!(server.drain_outbound().is_empty());
    assert_eq!(server.pending_handshake_count(), 0);

    // 3. Swapping `client_ephemeral_pk` between ClientHello and ClientConnect invalidates cookie.
    let mut real_client = UdpClientCore::new(
        server_addr,
        server_kp.public_key(),
        psk,
        [0x88u8; 32],
        b"ok".to_vec(),
        UdpConfig::default(),
        now,
    )
    .unwrap();
    let hello = real_client.pop_outbound().unwrap();
    server.receive_datagram(client_addr, &hello.payload, now);
    let challenge = server.pop_outbound().unwrap();
    real_client.receive_datagram(server_addr, &challenge.payload, now);
    let mut connect = real_client.pop_outbound().unwrap().payload;
    connect[73] ^= 0x01; // flip bit in client_ephemeral_pk
    server.receive_datagram(client_addr, &connect, now);
    assert!(server.drain_outbound().is_empty());
    assert_eq!(server.pending_handshake_count(), 0);
}

#[test]
fn noise_nkpsk_public_server_with_psk_none_authenticates_and_protects_tokens() {
    let kp = UdpServerKeypair::from_secret_bytes([0x66u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(10);
    let client_addr = UdpPeerAddr::Virtual(20);
    let now = Timestamp::from_millis(16);

    let mut server = UdpServerCore::new(
        kp.clone(),
        UdpPsk::NONE,
        [0x12u8; 32],
        RejectingAuth(403),
        UdpConfig::default(),
        now,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        kp.public_key(),
        UdpPsk::NONE,
        [0x34u8; 32],
        b"valid-token".to_vec(),
        UdpConfig::default(),
        now,
    )
    .unwrap();
    let (mut sev, mut cev) = (Vec::new(), Vec::new());
    for _ in 0..4 {
        pump_virtual(
            &mut server,
            &mut client,
            (server_addr, client_addr),
            now,
            |_, _, _| false,
            &mut sev,
            &mut cev,
        );
    }
    assert!(sev.iter().any(|e| matches!(
        e,
        TransportEvent::Connected {
            peer_id: Some(PeerId(77)),
            ..
        }
    )));
    assert!(
        cev.iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );
}

#[test]
fn noise_nkpsk_rejects_legacy_v1_packets_fail_closed() {
    let kp = test_server_kp();
    let mut server = UdpServerCore::new(
        kp,
        UdpPsk::new([0x11u8; 32]),
        [0x22u8; 32],
        SequentialAuthHook::default(),
        UdpConfig::default(),
        Timestamp::ZERO,
    );
    // Legacy v1 ClientHello had tag 0x11 (`(1 << 4) | 0x01`).
    let mut legacy_v1_hello = vec![0u8; MIN_CLIENT_HELLO_BYTES];
    legacy_v1_hello[0] = 0x11;
    server.receive_datagram(UdpPeerAddr::Virtual(9), &legacy_v1_hello, Timestamp::ZERO);
    assert!(server.drain_outbound().is_empty());
    assert_eq!(server.active_session_count(), 0);
}

#[test]
fn replayed_client_connect_after_auth_reject_allocates_zero_pending_entries() {
    struct CountingRejectAuth {
        calls: usize,
    }
    impl AuthHook for CountingRejectAuth {
        fn authenticate(&mut self, _auth_payload: &[u8]) -> Result<PeerId, u16> {
            self.calls += 1;
            Err(401)
        }
    }

    let kp = test_server_kp();
    let psk = UdpPsk::new([0x33u8; 32]);
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);
    let now = Timestamp::from_millis(10);

    let mut server = UdpServerCore::new(
        kp.clone(),
        psk.clone(),
        [0x44u8; 32],
        CountingRejectAuth { calls: 0 },
        UdpConfig::default(),
        now,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        kp.public_key(),
        psk,
        [0x55u8; 32],
        b"bad-token".to_vec(),
        UdpConfig::default(),
        now,
    )
    .unwrap();

    // Complete handshake through AuthReject, saving `connect` and `confirm`.
    let hello = client.pop_outbound().unwrap();
    server.receive_datagram(client_addr, &hello.payload, now);
    let challenge = server.pop_outbound().unwrap();
    client.receive_datagram(server_addr, &challenge.payload, now);
    let connect = client.pop_outbound().unwrap();
    server.receive_datagram(client_addr, &connect.payload, now);
    let accept = server.pop_outbound().unwrap();
    assert_eq!(server.pending_handshake_count(), 1);
    client.receive_datagram(server_addr, &accept.payload, now);
    let confirm = client.pop_outbound().unwrap();
    server.receive_datagram(client_addr, &confirm.payload, now);
    let reject_pkt = server.pop_outbound().expect("AuthReject packet");
    assert_eq!(server.pending_handshake_count(), 0);
    assert_eq!(server.active_session_count(), 0);

    // Replaying the original `ClientConnect` MUST be absorbed by the cached `RejectedPending`
    // entry before DH: zero new `ServerAccept`, zero pending accepts, and cached reject survives.
    server.receive_datagram(client_addr, &connect.payload, now);
    assert!(server.drain_outbound().is_empty());
    assert_eq!(server.pending_handshake_count(), 0);

    // Retried `HandshakeConfirm` STILL gets the cached `AuthReject` verbatim without re-running `AuthHook`.
    server.receive_datagram(client_addr, &confirm.payload, now);
    let resent_reject = server.pop_outbound().expect("cached AuthReject");
    assert_eq!(resent_reject.payload, reject_pkt.payload);
}

#[test]
fn socket_bridge_exposes_core_and_socket_accessors_without_private_bounds() {
    fn inspect_bridge<C>(bridge: &UdpSocketBridge<C>) -> std::io::Result<SocketAddr> {
        bridge.socket().local_addr()
    }
    fn poll_generic_endpoint<C: UdpEndpoint>(
        bridge: &mut UdpSocketBridge<C>,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
    ) {
        let _ = bridge.poll(now, events, PollBudget::default());
    }

    let kp = UdpServerKeypair::generate().expect("OS CSPRNG server keypair");
    let pk = kp.public_key();
    let mut server = UdpServerDriver::bind(
        "127.0.0.1:0",
        kp,
        UdpPsk::NONE,
        SequentialAuthHook::default(),
        UdpConfig::default(),
        Timestamp::ZERO,
    )
    .expect("bind");
    assert_eq!(server.public_key(), pk);
    assert_eq!(server.core().public_key(), pk);
    assert_eq!(server.core_mut().active_session_count(), 0);
    assert!(inspect_bridge(&server).is_ok());
    let mut events = Vec::new();
    poll_generic_endpoint(&mut server, Timestamp::ZERO, &mut events);
    assert!(events.is_empty());
}
