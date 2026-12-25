#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. WebTransport Native wire decoders.
    let _ = reelback_webtransport_native::decode_handshake_request(data);
    if let Some((&tag, body)) = data.split_first() {
        let _ = reelback_webtransport_native::decode_handshake_response(tag, body);
    }
    let _ = reelback_webtransport_native::decode_datagram(data);

    // 2. WebSocket fallback wire decoders.
    let _ = reelback_ws::protocol::decode_handshake_request(data);
    let _ = reelback_ws::protocol::decode_handshake_response(data);
    let _ = reelback_ws::protocol::decode_data_frame(data, 1200, 64 * 1024);

    // 3. WebRTC DataChannel ordered handshake/frame decoder.
    let _ = reelback_webrtc::protocol::decode_ordered_frame(data, 64 * 1024);
});
