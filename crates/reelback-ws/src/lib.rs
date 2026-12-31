//! Isolated native `ws://` / `wss://` `ReliableFallback` [`reelback_core::TransportDriver`]
//! implementation for Reelback (ADR-0003).
//!
//! # Key Guarantees
//! - **Compile-time TLS policy via [`WebSocketTlsConfig`]**: callers pass
//!   [`WebSocketTlsConfig::Plaintext`] for `ws://`, or a feature-gated TLS variant (`NativeRoots`
//!   via default `native-roots`, `WebPkiRoots` via `webpki-roots`, or
//!   `Custom(Arc<rustls::ClientConfig>)` via `tls`) for `wss://`. Workspace
//!   `default-features = false` misconfigurations fail at **compile time** at the call site
//!   instead of at runtime, Cargo feature unification never merges trust stores implicitly, and
//!   mismatched `ws://`/`wss://` schemes fail closed.
//! - Zero `openssl-sys` and zero `CDLA-Permissive-2.0` default dependencies (`native-roots` uses
//!   MIT/Apache-2.0 `rustls` + `tokio-rustls` + `rustls-native-certs` with `ring`).
//! - Server endpoints support serial `AuthHook` (`bind`), bounded concurrent logins
//!   (`bind_concurrent`), or two-phase non-blocking deferred auth (`bind_deferred_auth` via
//!   `ServerTransport::{poll_auth_requests, complete_auth}`).
//! - Reports [`reelback_core::UnreliableCapability::ReliableFallback`] so `reelback-core`
//!   automatically clamps rollback input redundancy to `1` (anti-TCP-meltdown).
//! - Keeps only the latest pending replaceable fast snapshot per session. When the new total
//!   would exceed [`WebSocketConfig::ws_backpressure_bytes`] or the replacement cannot fit,
//!   both snapshots are shed. Each discarded snapshot contributes to
//!   [`reelback_core::TransportTelemetry::application_drops`]. Inputs and reliable lanes
//!   retain independent FIFO queues. See [`WebSocketConfig::wan_fallback`] for WAN limits.
//! - Zero Double-ARQ (`software_retransmits == 0` across all lanes) and `TCP_NODELAY` enabled.
//! - Seamless [`reelback_core::TransportMux`] interop alongside `reelback-webtransport-native`.
//!
//! # Example — Native WebSocket Fallback Server & Client
//!
//! ```rust,no_run
//! use std::net::Ipv4Addr;
//! use reelback_core::PeerId;
//! use reelback_ws::{
//!     WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver, WebSocketTlsConfig,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let rt = tokio::runtime::Runtime::new()?;
//! let cfg = WebSocketConfig::wan_fallback();
//! let server = WebSocketServerDriver::bind(
//!     (Ipv4Addr::LOCALHOST, 0).into(),
//!     cfg,
//!     |token: &[u8]| if token == b"ok" { Ok(PeerId(1)) } else { Err(401) },
//!     rt.handle(),
//! )?;
//!
//! let url = format!("ws://{}", server.local_addr());
//! let _client = WebSocketClientDriver::connect(
//!     url,
//!     WebSocketTlsConfig::Plaintext,
//!     b"ok".to_vec(),
//!     cfg,
//!     rt.handle(),
//! )?;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![doc(html_logo_url = "https://frankorz.com/reelback/mark.svg")]
#![doc(html_favicon_url = "https://frankorz.com/reelback/mark.svg")]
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

pub use driver::{
    WebSocketClientDriver, WebSocketConfig, WebSocketError, WebSocketServerDriver,
    WebSocketTlsConfig,
};
pub use protocol::{
    HandshakeRequest, HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES, ProtocolError, WS_PROTOCOL_VERSION,
};
