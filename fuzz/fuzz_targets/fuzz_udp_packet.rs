#![no_main]

use libfuzzer_sys::fuzz_target;
use reelback_core::{SequentialAuthHook, Timestamp};
use reelback_udp::wire::{
    decode_client_connect, decode_client_hello, decode_cookie_challenge, decode_inner_frames,
};
use reelback_udp::{UdpConfig, UdpPeerAddr, UdpPsk, UdpServerCore};

fuzz_target!(|data: &[u8]| {
    let _ = decode_client_hello(data);
    let _ = decode_cookie_challenge(data);
    let _ = decode_client_connect(data);
    let mut frames = Vec::new();
    let _ = decode_inner_frames(data, &mut frames);

    // Feed untrusted bytes directly to UdpServerCore; must never panic or allocate a session
    // without a valid stateless BLAKE3 cookie + valid AEAD tag.
    let mut server = UdpServerCore::new(
        UdpPsk::new([0x42u8; 32]),
        [0x99u8; 32],
        SequentialAuthHook::default(),
        UdpConfig::default(),
        Timestamp::ZERO,
    );
    server.receive_datagram(UdpPeerAddr::V4([192, 0, 2, 1], 12345), data, Timestamp::from_millis(10));
    assert_eq!(
        server.active_session_count(),
        0,
        "unauthenticated fuzzed single packet must never allocate a UDP session"
    );
    assert_eq!(
        server.pending_handshake_count(),
        0,
        "unauthenticated fuzzed single packet must never allocate a pending handshake"
    );
});
