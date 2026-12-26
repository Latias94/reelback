//! Isolated native `ws://` / `wss://` `ReliableFallback` [`reelback_core::TransportDriver`]
//! implementation for Reelback (ADR-0003).
//!
//! # Key Guarantees
//! - Pure Rust TLS (`rustls` + `webpki-roots`) with zero `openssl-sys` dependencies.
//! - Reports [`reelback_core::UnreliableCapability::ReliableFallback`] so `reelback-core`
//!   automatically clamps rollback input redundancy to `1` (anti-TCP-meltdown).
//! - Keeps only the latest pending replaceable fast snapshot per session. When other queued
//!   bytes reach [`WebSocketConfig::ws_backpressure_bytes`] or the replacement cannot fit,
//!   both snapshots are shed. Each discarded snapshot contributes to
//!   [`reelback_core::TransportTelemetry::application_drops`]. Inputs and reliable lanes
//!   retain independent FIFO queues. See [`WebSocketConfig::wan_fallback`] for WAN limits.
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
