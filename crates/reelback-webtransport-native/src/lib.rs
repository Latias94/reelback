//! Native QUIC/WebTransport semantic six-lane [`reelback_core::ClientTransport`] &
//! [`reelback_core::ServerTransport`] (`TransportDriver`) (ADR-0003).
//!
//! Features:
//! - Isolated `tokio` + `wtransport` crate (keeps `reelback-core` and root `reelback` 100% `#![no_std]` and runtime-free).
//! - Six-lane framing maps `UnreliableFast` and `UnreliableLatest` to QUIC datagrams, opens dedicated
//!   `ReliableOrdered` (`0x01`) and `ReliableOrderedGameplay` (`0x06`) streams, and allocates a
//!   fixed `2..=4` pool (`0x02..=0x05`) reserving slot zero for `ReliableUnordered` while
//!   `ReliableBulk` chunks rotate across the remaining streams.
//! - Clock-skew-safe [`SelfSignedIdentity`] (`not_before = now - 1h`, `10..=13` days validity),
//!   [`CertBootstrapServer`] HTTP `/cert-hash` dev discovery, SHA-256 certificate hash pinning,
//!   and ACME/PEM loading.
//! - Zero Double-ARQ (`software_retransmits == 0`), serial `AuthHook` (`bind`), bounded
//!   concurrent logins (`bind_concurrent`), or two-phase deferred auth (`bind_deferred_auth` via
//!   `ServerTransport::{poll_auth_requests, complete_auth}`), dynamic `PayloadLimits` updates,
//!   and ownership-preserving `try_send`.
//!
//! # Example — Dev Self-Signed WebTransport Server & SHA-256 Pinned Client
//!
//! ```rust,no_run
//! use std::net::Ipv4Addr;
//! use reelback_core::PeerId;
//! use reelback_webtransport_native::{
//!     ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
//!     WebTransportServerDriver,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let rt = tokio::runtime::Runtime::new()?;
//! let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12)?;
//! let cfg = WebTransportConfig::default();
//! let server = WebTransportServerDriver::bind(
//!     (Ipv4Addr::LOCALHOST, 0).into(),
//!     &identity,
//!     cfg,
//!     |token: &[u8]| if token == b"ok" { Ok(PeerId(1)) } else { Err(401) },
//!     rt.handle(),
//! )?;
//!
//! let url = format!("https://{}", server.local_addr());
//! let tls = ClientTlsConfig::ServerCertificateHashes(vec![server.cert_sha256()]);
//! let _client =
//!     WebTransportClientDriver::connect(url, tls, b"ok".to_vec(), cfg, rt.handle())?;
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
pub use protocol::*;
pub use protocol::{
    DecodedWtDatagram as DecodedDatagram, WtHandshakeRequest as HandshakeRequest,
    WtHandshakeResponse as HandshakeResponse, WtProtocolError as ProtocolError,
};
