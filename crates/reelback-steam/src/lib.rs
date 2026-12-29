//! Isolated `#![no_std]` Valve GameNetworkingSockets (GNS) / Steamworks semantic six-lane
//! [`reelback_core::TransportDriver`] adapter (ADR-0003).
//!
//! # Architecture
//! Keeps proprietary C++ Steamworks SDK binaries out of the open-source dependency graph:
//! - Games bind their `steamworks::NetworkingSockets` or Open-Source `GameNetworkingSockets`
//!   handle via the minimal [`GnsSocketBackend`] trait.
//! - [`GnsTransportDriver`] maps Reelback's six semantic lanes natively onto GNS flags & lane
//!   priorities with **Zero Double-ARQ** (`software_retransmits == 0`):
//!   - `Lane::UnreliableFast` and `Lane::UnreliableLatest` -> `k_nSteamNetworkingSend_UnreliableNoDelay` (`UnreliableCapability::Datagram`)
//!   - `Lane::ReliableBulk` and `Lane::ReliableUnordered` -> GNS Lane 3 (`k_nSteamNetworkingSend_Reliable`, lower weight, `BulkCapability::ReliableOrdered`)
//!   - `Lane::ReliableOrdered` and `Lane::ReliableOrderedGameplay` -> GNS Lane 0 (`k_nSteamNetworkingSend_Reliable`, highest priority, carries symmetric `AuthHook` Steam Auth Session Ticket handshake)
//! - Maps native `SteamNetConnectionRealTimeStatus_t` ([`GnsQuickStatus`]) directly into
//!   [`reelback_core::TransportTelemetry`].
//! - The `mock` feature provides `MockGnsBackend` for deterministic in-process loopback and `TransportMux` tests.
//!
//! # Authentication failures
//! The server invokes the ticket hook synchronously during poll. A rejected ticket
//! creates no public server session. The client receives AuthRejected(code) for
//! a decoded handshake rejection, including a rejection buffered at native close.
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
    GnsConfig, GnsConnHandle, GnsError, GnsInboundFrame, GnsLaneSpec, GnsQuickStatus, GnsSendError,
    GnsSendFlags, GnsSocketBackend, GnsTransportDriver,
};
pub use protocol::{
    GNS_PROTOCOL_VERSION, HandshakeRequest, HandshakeResponse, MAX_STEAM_TICKET_BYTES,
    ProtocolError,
};
pub use steamworks_bridge::SteamworksGnsBackend;

#[cfg(any(test, feature = "mock"))]
mod mock;
#[cfg(any(test, feature = "mock"))]
pub use mock::{MockGnsBackend, MockGnsNetwork};
