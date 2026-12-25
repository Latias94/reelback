//! Isolated native `ws://` / `wss://` `ReliableFallback` [`reelback_core::TransportDriver`]
//! implementation for Reelback (ADR-0003).
//!
//! # Key Guarantees
//! - Pure Rust TLS (`rustls` + `webpki-roots`) with zero `openssl-sys` dependencies.
//! - Reports [`reelback_core::UnreliableCapability::ReliableFallback`] so `reelback-core`
//!   automatically clamps rollback input redundancy to `1` (anti-TCP-meltdown).
//! - Selectively drops outbound [`reelback_core::OutboundMessage`]s marked
//!   `is_replaceable_snapshot` when queued outbound bytes exceed
//!   [`WebSocketConfig::ws_backpressure_bytes`], incrementing
//!   [`reelback_core::TransportTelemetry::application_drops`] while **never** dropping player
//!   inputs or `Lane::ReliableOrdered` control messages.
//! - Zero Double-ARQ (`software_retransmits == 0` across all lanes) and `TCP_NODELAY` enabled.
//! - Seamless [`reelback_core::TransportMux`] interop alongside `reelback-webtransport-native`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::indexing_slicing
)]

pub mod driver;
pub mod protocol;

pub use driver::{WebSocketClientDriver, WebSocketConfig, WebSocketError, WebSocketServerDriver};
pub use protocol::{
    HandshakeRequest, HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES, ProtocolError, WS_PROTOCOL_VERSION,
};
