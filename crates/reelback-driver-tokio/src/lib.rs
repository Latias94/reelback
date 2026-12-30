//! Shared native Tokio transport infrastructure for `reelback-webtransport-native` and
//! `reelback-ws`.
//!
//! Provides bounded per-session queues ([`LatestSnapshotSlot`], [`EventSender`], [`EventReceiver`]),
//! non-blocking deferred authentication ([`AuthExecutor`]), typed handshake fault propagation
//! ([`HandshakeStepError`]), deterministic monotonic clock anchoring ([`ClockAnchor`]),
//! [`AsyncDriverCore`], and trait-delegation macros ([`delegate_transport_driver!`],
//! [`delegate_endpoints!`]) so native async drivers share one audited admission and telemetry core
//! while keeping `reelback-core` and root `reelback` strictly `#![no_std]` and runtime-free.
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
    ControlPermit, EventReceiver, EventSender, InboundCredit, LatestSnapshotSlot, OutboundCredit,
    QueuedMessage,
};
pub use stats::{ClockAnchor, SendHandoff, SharedSessionStats};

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

            fn close_all_sessions(&mut self, reason: ::reelback_core::DisconnectReason) {
                self.$field.close_all_sessions(reason);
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

/// Implement the sessionless client and multi-session server interfaces on native endpoints.
#[macro_export]
macro_rules! delegate_endpoints {
    ($client:ty, $server:ty) => {
        impl ::reelback_core::ClientTransport for $client {
            fn poll_client(
                &mut self,
                now: ::reelback_core::Timestamp,
                out: &mut Vec<::reelback_core::ClientTransportEvent>,
                budget: ::reelback_core::PollBudget,
            ) -> ::reelback_core::PollOutcome {
                self.core.poll_client(now, out, budget)
            }
            fn try_send(
                &mut self,
                message: ::reelback_core::OutboundMessage,
                now: ::reelback_core::Timestamp,
            ) -> Result<(), ::reelback_core::RejectedMessage> {
                ::reelback_core::TransportDriver::try_send(
                    &mut self.core,
                    self.session_id,
                    message,
                    now,
                )
            }
            fn capabilities(&self) -> Option<::reelback_core::TransportCapabilities> {
                ::reelback_core::TransportDriver::capabilities(&self.core, self.session_id)
            }
            fn payload_limits(&self) -> Option<::reelback_core::PayloadLimits> {
                ::reelback_core::TransportDriver::payload_limits(&self.core, self.session_id)
            }
            fn telemetry(
                &self,
                now: ::reelback_core::Timestamp,
            ) -> Option<::reelback_core::TransportTelemetry> {
                ::reelback_core::TransportDriver::telemetry(&self.core, self.session_id, now)
            }
            fn flush(&mut self, now: ::reelback_core::Timestamp) {
                ::reelback_core::TransportDriver::flush(&mut self.core, now);
            }
            fn disconnect(&mut self, reason: ::reelback_core::DisconnectReason) {
                ::reelback_core::TransportDriver::disconnect(
                    &mut self.core,
                    self.session_id,
                    reason,
                );
            }
        }
        impl ::reelback_core::ServerTransport for $server {
            fn peer_id(&self, id: ::reelback_core::SessionId) -> Option<::reelback_core::PeerId> {
                self.core.peer_id(id)
            }
            fn active_session_count(&self) -> usize {
                self.core.active_session_count()
            }
            fn poll_auth_requests(&mut self, out: &mut Vec<::reelback_core::PendingAuthRequest>) {
                self.core.poll_auth_requests(out);
            }
            fn complete_auth(
                &mut self,
                id: ::reelback_core::PendingAuthId,
                result: Result<::reelback_core::PeerId, u16>,
            ) {
                self.core.complete_auth(id, result);
            }
        }
    };
}
