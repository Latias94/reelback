//! Structured `#![no_std]` NetTrace recorder/reader (`RBTRC01`) and optional live `std` SSE
//! streaming server for Reelback's browser `NetDbg` timeline viewer.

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

#[cfg(feature = "std")]
extern crate std;
