//! Native QUIC/WebTransport semantic 3-lane [`reelback_core::TransportDriver`] (ADR-0003).
//!
//! Features:
//! - Isolated `tokio` + `wtransport` crate (keeps `reelback-core` and root `reelback` 100% `#![no_std]` and runtime-free).
//! - Fixed `2..=4` long-lived multiplexed `Lane::ReliableBulk` streams (`BulkHigh` / `BulkLow`),
//!   eliminating dynamic per-transfer stream creation and Safari WebKit `#317084` stalls.
//! - Clock-skew-safe [`SelfSignedIdentity`] (`not_before = now - 1h`, `10..=13` days validity)
//!   plus SHA-256 certificate hash pinning and ACME/PEM loader.
//! - Zero Double-ARQ (`software_retransmits == 0`), `AuthHook` handshake gating, dynamic
//!   `PayloadLimits` updates, and ownership-preserving `try_send`.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing
    )
)]

pub mod bootstrap;
pub mod driver;
pub mod identity;
pub mod protocol;

pub use bootstrap::CertBootstrapServer;
pub use driver::{
    ClientTlsConfig, WebTransportClientDriver, WebTransportConfig, WebTransportError,
    WebTransportServerDriver,
};
pub use identity::{
    CLOCK_SKEW_BACKDATE_HOURS, IdentityError, MAX_SELF_SIGNED_VALIDITY_DAYS,
    MIN_SELF_SIGNED_VALIDITY_DAYS, SelfSignedIdentity,
};
pub use protocol::{
    DATAGRAM_TAG_DATA, DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedDatagram, FRAME_TAG_DATA,
    FRAME_TAG_HANDSHAKE_OK, FRAME_TAG_HANDSHAKE_REJECT, FRAME_TAG_HANDSHAKE_REQ, HandshakeRequest,
    HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES, MAX_BULK_STREAMS, MIN_BULK_STREAMS, ProtocolError,
    STREAM_ROLE_BULK_BASE, STREAM_ROLE_ORDERED, WT_PROTOCOL_VERSION, bulk_role_for_slot,
    clamp_bulk_streams, decode_datagram, decode_handshake_request, decode_handshake_response,
    encode_datagram_data, encode_handshake_ok, encode_handshake_reject, encode_handshake_request,
    encode_keepalive_datagram, encode_stream_frame, parse_stream_role,
};
