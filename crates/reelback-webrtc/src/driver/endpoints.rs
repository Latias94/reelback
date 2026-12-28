//! Public [`WebRtcServerDriver`] and [`WebRtcClientDriver`] `TransportDriver` wrappers.

use std::net::{SocketAddr, UdpSocket};

use reelback_core::{
    AuthHook, DisconnectReason, OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome,
    RejectedMessage, SessionId, Timestamp, TransportCapabilities, TransportDriver, TransportEvent,
    TransportTelemetry,
};

use super::engine::WebRtcEngine;
use super::{Role, WebRtcConfig, WebRtcDatagram, WebRtcError};

macro_rules! endpoints {
    ($(#[$doc:meta] $driver:ident { $($method:item)* }),+ $(,)?) => {$(
        #[$doc]
        pub struct $driver { engine: WebRtcEngine }

        impl $driver {
            $($method)*

            /// Route a UDP datagram to its matching session.
            pub fn handle_datagram(&mut self, source: SocketAddr, destination: SocketAddr,
                payload: &[u8], now: Timestamp) -> Result<bool, WebRtcError> {
                self.engine.handle_datagram(source, destination, payload, now)
            }
            /// Pop the next outbound UDP datagram.
            #[must_use]
            pub fn poll_transmit(&mut self) -> Option<WebRtcDatagram> { self.engine.poll_transmit() }
            /// Drain all outbound UDP datagrams.
            pub fn drain_transmits(&mut self, out: &mut Vec<WebRtcDatagram>) { self.engine.drain_transmits(out); }
            /// Pump up to 256 packets each way. Leaves the socket and its clones nonblocking.
            pub fn pump_udp_socket(&mut self, socket: &UdpSocket, now: Timestamp) -> Result<(), WebRtcError> {
                self.engine.pump_udp_socket(socket, now)
            }
        }

        impl TransportDriver for $driver {
            fn poll(&mut self, now: Timestamp, events: &mut Vec<TransportEvent>, budget: PollBudget) -> PollOutcome {
                self.engine.poll(now, events, budget)
            }
            fn try_send(&mut self, session: SessionId, message: OutboundMessage, now: Timestamp) -> Result<(), RejectedMessage> {
                self.engine.try_send(session, message, now)
            }
            fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> { self.engine.capabilities_for(id) }
            fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> { self.engine.payload_limits_for(id) }
            fn telemetry(&self, id: SessionId, now: Timestamp) -> Option<TransportTelemetry> { self.engine.telemetry_for(id, now) }
            fn flush(&mut self, now: Timestamp) { self.engine.flush(now); }
            fn disconnect(&mut self, id: SessionId, reason: DisconnectReason) { self.engine.disconnect(id, reason); }
        }
    )+};
}

endpoints! {
    /// Sans-IO ICE-Lite server authenticating client tickets on the ordered channel.
    WebRtcServerDriver {
        /// Create a server bound logically to the local address.
        pub fn new(config: WebRtcConfig, local_addr: SocketAddr, auth: impl AuthHook + 'static)
            -> Result<Self, WebRtcError> {
            let engine = WebRtcEngine::new(Role::Server, config, local_addr, Some(Box::new(auth)), Vec::new())?;
            Ok(Self { engine })
        }
        /// Accept an offer and return the session ID and SDP answer.
        pub fn accept_offer(&mut self, offer: &str, now: Timestamp) -> Result<(SessionId, String), WebRtcError> {
            self.engine.accept_offer(offer, now)
        }
        /// Return the authenticated peer assigned by the server hook.
        #[must_use]
        pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
            self.engine.sessions.get(&session).and_then(|s| s.peer_id)
        }
        /// Count active and handshaking sessions.
        #[must_use]
        pub fn session_count(&self) -> usize { self.engine.sessions.len() }
    },
    /// Sans-IO full-ICE client opening all three channels and presenting its ticket over SCTP.
    WebRtcClientDriver {
        /// Create a client bound logically to the local address.
        pub fn new(config: WebRtcConfig, local_addr: SocketAddr, auth_payload: Vec<u8>) -> Result<Self, WebRtcError> {
            let engine = WebRtcEngine::new(Role::Client, config, local_addr, None, auth_payload)?;
            Ok(Self { engine })
        }
        /// Create an SDP offer negotiating all three data channels.
        pub fn create_offer(&mut self, now: Timestamp) -> Result<(SessionId, String), WebRtcError> {
            self.engine.create_offer(now)
        }
        /// Apply the remote SDP answer and drain the session.
        pub fn accept_answer(&mut self, session: SessionId, answer: &str, now: Timestamp) -> Result<(), WebRtcError> {
            self.engine.accept_answer(session, answer, now)
        }
    },
}
