//! Pure `#![no_std]` WebTransport wire framing (ADR-0003), re-exported from
//! [`reelback_core::transport_framing::wt`] so native QUIC and browser Wasm32 share a single
//! source of truth.

pub use reelback_core::transport_framing::wt::{
    DATAGRAM_TAG_DATA, DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedWtDatagram as DecodedDatagram,
    FRAME_TAG_DATA, FRAME_TAG_HANDSHAKE_OK, FRAME_TAG_HANDSHAKE_REJECT, FRAME_TAG_HANDSHAKE_REQ,
    MAX_AUTH_PAYLOAD_BYTES, MAX_BULK_STREAMS, MAX_REASON_BYTES, MIN_BULK_STREAMS,
    STREAM_ROLE_BULK_BASE, STREAM_ROLE_ORDERED, WT_PROTOCOL_VERSION,
    WtHandshakeRequest as HandshakeRequest, WtHandshakeResponse as HandshakeResponse,
    WtProtocolError as ProtocolError, bulk_role_for_slot, clamp_bulk_streams, decode_datagram,
    decode_handshake_request, decode_handshake_response, decode_stream_frame, encode_datagram_data,
    encode_handshake_ok, encode_handshake_reject, encode_handshake_request,
    encode_keepalive_datagram, encode_stream_frame, parse_stream_role,
};
