//! Zero-physics Mode C `SharedRelayAuthority` room relay server (ADR-0004).
//!
//! Runs strictly `#![no_std]` (`alloc`-only) and `#![forbid(unsafe_code)]`, driving any
//! [`reelback_core::TransportDriver`] or [`reelback_core::TransportMux`] without pulling any
//! physics engine or async runtime.
//!
//! # Example
//!
//! ```rust
//! use reelback_core::PeerId;
//! use reelback_relay::{RelayConfig, RoomRelayServer};
//!
//! let relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1))?;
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
    AuthorityLease, BarrierTimeoutReport, CollaboratorPull, KinematicSample, OwnerPullBatch,
    PeerDisconnectReport, RelayAuthorityTable, RelayConfig, RelayError, RelayPreset,
    TopologyBarrier, UnregisterOutcome,
};
pub use client::{
    AckStatus, AuthorityStatus, BarrierWait, RelayClient, RelayClientEvent, RelayClientState,
};
pub use protocol::{
    MAX_RELAY_STATE_PAYLOAD, RelayStateSample, RelayWireMessage, decode_relay_message,
    encode_relay_message, encode_state_update,
};
pub use server::{RelayRejectNotice, RelayServerConfig, RelayServerStats, RoomRelayServer};
