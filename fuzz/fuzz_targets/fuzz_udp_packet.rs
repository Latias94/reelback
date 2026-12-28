#![no_main]

use libfuzzer_sys::fuzz_target;
use reelback_core::{PollBudget, SequentialAuthHook, Timestamp, TransportDriver};
use reelback_udp::crypto::{DataDirection, SessionKeys};
use reelback_udp::wire::{
    AEAD_TAG_BYTES, DATA_HEADER_BYTES, NONCE_ENTROPY_BYTES, TAG_DATA, decode_client_connect,
    decode_client_hello, decode_cookie_challenge, decode_inner_frames_bounded,
};
use reelback_udp::{UdpClientCore, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerCore};

fn encrypt_c2s_data(keys: &SessionKeys, seq: u64, plaintext: &[u8]) -> Option<Vec<u8>> {
    let mut aad = [0u8; DATA_HEADER_BYTES];
    aad[0] = TAG_DATA;
    aad[1..9].copy_from_slice(&keys.conn_id().to_le_bytes());
    aad[9..17].copy_from_slice(&seq.to_le_bytes());
    let mut buf = plaintext.to_vec();
    let tag = keys
        .encrypt_in_place_detached(DataDirection::ClientToServer, seq, &aad, &mut buf)
        .ok()?;
    let mut out = Vec::with_capacity(DATA_HEADER_BYTES + buf.len() + AEAD_TAG_BYTES);
    out.extend_from_slice(&aad);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    Some(out)
}

fuzz_target!(|data: &[u8]| {
    let _ = decode_client_hello(data);
    let _ = decode_cookie_challenge(data);
    let _ = decode_client_connect(data);
    let mut frames = Vec::new();
    let _ = decode_inner_frames_bounded(
        data,
        usize::from(UdpConfig::default().max_messages_per_packet),
        &mut frames,
    );

    let psk = UdpPsk::new([0x42u8; 32]);
    let cfg = UdpConfig::default();

    // 1. Feed untrusted bytes directly to UdpServerCore; must never panic or allocate a session
    //    without a valid stateless BLAKE3 cookie + valid AEAD tag.
    let mut unauth_server = UdpServerCore::new(
        psk.clone(),
        [0x99u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    unauth_server.receive_datagram(
        UdpPeerAddr::V4([192, 0, 2, 1], 12345),
        data,
        Timestamp::from_millis(10),
    );
    assert_eq!(
        unauth_server.active_session_count(),
        0,
        "unauthenticated fuzzed single packet must never allocate a UDP session"
    );
    assert_eq!(
        unauth_server.pending_handshake_count(),
        0,
        "unauthenticated fuzzed single packet must never allocate a pending handshake"
    );

    // 2. Authenticated session fuzzing: establish one clean 3-way handshake, then inject a
    //    sequence of valid AEAD-encrypted TAG_DATA packets containing fuzzed inner frames so
    //    libFuzzer exercises OrderedStreamReceiver (including part_count upgrade), ReliableSkip,
    //    BulkReceiver, ReliableAck, and UdpCongestionControl end-to-end.
    if data.is_empty() {
        return;
    }
    let server_addr = UdpPeerAddr::Virtual(1);
    let client_addr = UdpPeerAddr::Virtual(2);
    let client_nonce = [0x11u8; NONCE_ENTROPY_BYTES];
    let mut server = UdpServerCore::new(
        psk.clone(),
        [0x77u8; 32],
        SequentialAuthHook::default(),
        cfg.clone(),
        Timestamp::ZERO,
    );
    let mut client = UdpClientCore::new(
        server_addr,
        psk.clone(),
        client_nonce,
        b"fuzz".to_vec(),
        cfg.clone(),
        Timestamp::ZERO,
    )
    .expect("valid UDP auth payload");

    let Some(hello) = client.drain_outbound().pop() else {
        return;
    };
    server.receive_datagram(client_addr, &hello.payload, Timestamp::from_millis(1));
    let Some(challenge) = server.drain_outbound().pop() else {
        return;
    };
    let Ok(parsed_challenge) = decode_cookie_challenge(&challenge.payload) else {
        return;
    };
    client.receive_datagram(server_addr, &challenge.payload, Timestamp::from_millis(2));
    let Some(connect) = client.drain_outbound().pop() else {
        return;
    };
    let Ok(parsed_connect) = decode_client_connect(&connect.payload) else {
        return;
    };
    server.receive_datagram(client_addr, &connect.payload, Timestamp::from_millis(3));
    let Some(accept) = server.drain_outbound().pop() else {
        return;
    };
    if accept.payload.len() < 9 + NONCE_ENTROPY_BYTES {
        return;
    }
    let mut server_salt = [0u8; NONCE_ENTROPY_BYTES];
    server_salt.copy_from_slice(&accept.payload[9..9 + NONCE_ENTROPY_BYTES]);
    client.receive_datagram(server_addr, &accept.payload, Timestamp::from_millis(4));
    let Some(confirm) = client.drain_outbound().pop() else {
        return;
    };
    server.receive_datagram(client_addr, &confirm.payload, Timestamp::from_millis(5));
    let mut evs = Vec::new();
    let _ = server.poll(Timestamp::from_millis(5), &mut evs, PollBudget::default());
    if server.active_session_count() != 1 {
        return;
    }

    let keys = SessionKeys::derive(
        &psk,
        &client_nonce,
        &parsed_challenge.server_nonce,
        &server_salt,
        &parsed_connect.tag,
    );

    let max_pt = cfg.max_plaintext_bytes();
    let mut pos = 0usize;
    let mut seq = 2u64; // seq 1 was HandshakeConfirm
    let mut now_ms = 10u64;
    for _ in 0..8 {
        if pos >= data.len() {
            break;
        }
        let chunk_len = usize::from(data[pos]).min(max_pt);
        pos += 1;
        let end = pos.saturating_add(chunk_len).min(data.len());
        let slice = &data[pos..end];
        pos = end;
        if let Some(pkt) = encrypt_c2s_data(&keys, seq, slice) {
            server.receive_datagram(client_addr, &pkt, Timestamp::from_millis(now_ms));
            evs.clear();
            let _ = server.poll(
                Timestamp::from_millis(now_ms),
                &mut evs,
                PollBudget::default(),
            );
            let _ = server.drain_outbound();
        }
        seq = seq.saturating_add(1);
        now_ms = now_ms.saturating_add(25);
    }
});
