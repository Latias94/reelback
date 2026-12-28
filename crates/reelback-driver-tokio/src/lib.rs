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

/// Forward the transport API of a native endpoint to its shared driver field.
#[macro_export]
macro_rules! delegate_transport_driver {
    ($driver:ty, $field:ident) => {
        impl ::reelback_core::TransportDriver for $driver {
            fn poll(
                &mut self,
                now: ::reelback_core::Timestamp,
                events: &mut Vec<::reelback_core::TransportEvent>,
                budget: ::reelback_core::PollBudget,
            ) -> ::reelback_core::PollOutcome {
                self.$field.poll(now, events, budget)
            }

            fn try_send(
                &mut self,
                session: ::reelback_core::SessionId,
                message: ::reelback_core::OutboundMessage,
                now: ::reelback_core::Timestamp,
            ) -> Result<(), ::reelback_core::RejectedMessage> {
                self.$field.try_send(session, message, now)
            }

            fn capabilities(
                &self,
                session: ::reelback_core::SessionId,
            ) -> Option<::reelback_core::TransportCapabilities> {
                self.$field.capabilities(session)
            }

            fn payload_limits(
                &self,
                session: ::reelback_core::SessionId,
            ) -> Option<::reelback_core::PayloadLimits> {
                self.$field.payload_limits(session)
            }

            fn telemetry(
                &self,
                session: ::reelback_core::SessionId,
                now: ::reelback_core::Timestamp,
            ) -> Option<::reelback_core::TransportTelemetry> {
                self.$field.telemetry(session, now)
            }

            fn flush(&mut self, now: ::reelback_core::Timestamp) {
                self.$field.flush(now);
            }

            fn disconnect(
                &mut self,
                session: ::reelback_core::SessionId,
                reason: ::reelback_core::DisconnectReason,
            ) {
                self.$field.disconnect(session, reason);
            }
        }
    };
}
