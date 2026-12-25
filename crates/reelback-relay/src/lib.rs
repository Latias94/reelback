//! Zero-physics Mode C `SharedRelayAuthority` room relay server (ADR-0004).
//!
//! Runs strictly `#![no_std]` (`alloc`-only) and `#![forbid(unsafe_code)]`, driving any
//! [`reelback_core::TransportDriver`] or [`reelback_core::TransportMux`] without pulling any
//! physics engine or async runtime.

#![no_std]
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

extern crate alloc;

pub mod protocol;
pub mod server;

pub use protocol::{
    MAX_RELAY_STATE_PAYLOAD, RelayCodecError, RelayWireMessage, decode_relay_message,
    encode_relay_message,
};
pub use server::{RelayRejectNotice, RelayServerStats, RoomRelayServer};
