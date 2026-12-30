//! Zero-physics Mode C `SharedRelayAuthority` room relay server & client (ADR-0004).
//!
//! Runs strictly `#![no_std]` (`alloc`-only) and `#![forbid(unsafe_code)]`, driving any
//! [`reelback_core::TransportDriver`], [`reelback_core::TransportMux`], or
//! [`reelback_core::ClientTransport`] without pulling any physics engine or async runtime.
//!
//! Configure rooms with [`RelayConfig::cooperative`], enforce per-entity ownership and contact
//! island leases via [`AuthorityPolicy`] and [`RelayAuthorityTable`], drive clients via
//! [`RelayClient`], and exchange room/entity properties, targeted RPC events, and atomic
//! [`TopologyBarrier`] host migrations over zero-copy [`reelback_core::Payload`] frames.
//!
//! # Example
//!
//! ```rust
//! use reelback_core::PeerId;
//! use reelback_relay::{RelayConfig, RoomRelayServer};
//!
//! let relay = RoomRelayServer::new(RelayConfig::cooperative(), PeerId(1))?;
//! assert_eq!(relay.stats().forwarded_states, 0);
//! # Ok::<(), reelback_relay::RelayError>(())
//! ```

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

pub mod authority;
pub mod client;
pub mod protocol;
pub mod server;

pub use authority::{
    AuthorityLease, AuthorityPolicy, BarrierTimeoutReport, CollaboratorPull, KinematicSample,
    OwnerPullBatch, PeerDisconnectReport, RelayAuthorityTable, RelayConfig, RelayError,
    TopologyBarrier, UnregisterOutcome,
};
pub use client::{
    AuthorityStatus, RelayClient, RelayClientEvent, RelayClientState, RelaySyncDiagnostics,
};
pub use protocol::*;
pub use server::{RelayRejectNotice, RelayServerConfig, RelayServerStats, RoomRelayServer};
