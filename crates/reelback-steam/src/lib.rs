//! Isolated `#![no_std]` Valve GameNetworkingSockets (GNS) / Steamworks semantic six-lane
//! [`reelback_core::TransportDriver`] adapter (ADR-0003).
//!
//! # Architecture
//! Keeps proprietary C++ Steamworks SDK binaries out of the open-source dependency graph:
//! - Games bind their `steamworks::NetworkingSockets` or Open-Source `GameNetworkingSockets`
//!   handle via the minimal [`GnsSocketBackend`] trait.
//! - [`GnsTransportDriver`] (server) and [`GnsClientDriver`] (`ClientTransport`) map Reelback's
//!   six semantic lanes natively onto GNS flags & lane priorities with **Zero Double-ARQ**
//!   (`software_retransmits == 0`):
//!   - `Lane::UnreliableFast` and `Lane::UnreliableLatest` -> `k_nSteamNetworkingSend_UnreliableNoDelay` (`UnreliableCapability::Datagram`)
//!   - Control, gameplay, independent reliable messages and bulk use GNS lanes 0 through 3.
//!     Native ordering is scoped to one lane. Only bulk uses Nagle buffering.
//! - Maps native `SteamNetConnectionRealTimeStatus_t` ([`GnsQuickStatus`]) directly into
//!   [`reelback_core::TransportTelemetry`].
//! - The `mock` feature provides `MockGnsBackend` for deterministic in-process loopback and `TransportMux` tests.
//!
//! # Authentication failures
//! The server uses a synchronous ticket hook or defers verification to the host via
//! `ServerTransport::{poll_auth_requests, complete_auth}`. A rejected ticket
//! creates no public server session. The client receives
//! `DisconnectReason::AuthRejected(AuthRejectReason)` for a decoded handshake rejection,
//! including a rejection buffered at native close.
//! A native close without that frame carries the backend reason (typically RemoteClose).
//! After admission the native close code alone cannot identify an authentication error.

#![no_std]
#![forbid(unsafe_code)]
#![doc(html_logo_url = "https://frankorz.com/reelback/mark.svg")]
#![doc(html_favicon_url = "https://frankorz.com/reelback/mark.svg")]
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

extern crate alloc;

pub mod driver;
pub mod protocol;
pub mod steamworks_bridge;

pub use driver::{
    GnsClientDriver, GnsConfig, GnsConnHandle, GnsError, GnsInboundFrame, GnsLaneSpec,
    GnsQuickStatus, GnsSendError, GnsSendFlags, GnsSocketBackend, GnsTransportDriver,
};
pub use protocol::{
    GNS_PROTOCOL_VERSION, HandshakeRequest, HandshakeResponse, MAX_STEAM_TICKET_BYTES,
    ProtocolError, TAG_HANDSHAKE_REJECT,
};
pub use steamworks_bridge::SteamworksGnsBackend;

#[cfg(any(test, feature = "mock"))]
mod mock;
#[cfg(any(test, feature = "mock"))]
pub use mock::{MockGnsBackend, MockGnsNetwork};
