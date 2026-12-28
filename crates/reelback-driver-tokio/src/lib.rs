//! Shared native Tokio transport infrastructure.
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
pub mod auth;
/// Host-side transport state and worker events.
pub mod core;
/// Deadline, cancellation and capacity checks shared by the native drivers.
pub mod handshake;
pub mod queue;
pub mod stats;
pub use auth::AuthExecutor;
pub use core::{AsyncDriverCore, AsyncSessionHandle, DriverEvent};
pub use handshake::{AsyncTransportLimits, HandshakeStepError, validate_async_limits};
pub use queue::{
    ControlPermit, EventReceiver, EventSender, InboundCredit, OutboundCredit, QueuedMessage,
};
pub use stats::{AtomicLaneCounters, SharedSessionStats};
