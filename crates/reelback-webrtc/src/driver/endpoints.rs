//! Public [`WebRtcServerDriver`] and [`WebRtcClientDriver`] `TransportDriver` wrappers.

use std::net::{SocketAddr, UdpSocket};

use reelback_core::{
    AuthHook, ClientTransportEvent, DisconnectReason, OutboundMessage, PayloadLimits, PeerId,
    PendingAuthId, PendingAuthRequest, PollBudget, PollOutcome, RejectedMessage, SendError,
    SessionId, Timestamp, TransportCapabilities, TransportDriver, TransportEvent,
    TransportTelemetry,
};

use super::engine::WebRtcEngine;
use super::{Role, WebRtcConfig, WebRtcDatagram, WebRtcError};
use str0m::{Candidate, net::Protocol};

macro_rules! endpoints {
    ($(#[$doc:meta] $driver:ident $( [ $field:ident : $ty:ty ] )? { $($method:item)* }),+ $(,)?) => {$(
        #[$doc]
        pub struct $driver { engine: WebRtcEngine, $($field: $ty,)? }

        impl $driver {
            $($method)*

            /// STUN/TURN configuration for the host's gatherer.
            pub fn ice_servers(&self) -> &[super::IceServerConfig] {
                &self.engine.config.ice_servers
            }
            /// Apply a trickled remote candidate from the authenticated signaling channel.
            pub fn add_remote_candidate(&mut self, session: SessionId, candidate_sdp: &str)
                -> Result<(), WebRtcError> {
                self.engine.trickle(session, |s| s.register_remote(candidate_sdp))
            }
            /// Register a local UDP socket for trickle signaling.
            pub fn add_local_candidate(&mut self, session: SessionId, addr: SocketAddr)
                -> Result<(), WebRtcError> {
                let candidate = Candidate::host(addr, Protocol::Udp)
                    .map_err(|e| WebRtcError::InvalidCandidate(e.to_string()))?;
                self.engine.trickle(session, |s| s.register_local(candidate))
            }
            /// Local candidate SDP values including the initial host address.
            pub fn local_candidates(&self, session: SessionId) -> Result<&[String], WebRtcError> {
                let sess = self.engine.sessions.get(&session).ok_or(WebRtcError::UnknownSession(session))?;
                Ok(&sess.local_candidates)
            }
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
            /// Pump all local candidate sockets, preserving each datagram's source address.
            pub fn pump_udp_sockets(&mut self, sockets: &[&UdpSocket], now: Timestamp) -> Result<(), WebRtcError> {
                self.engine.pump_udp_sockets(sockets, now)
            }
            /// Pump up to 256 packets each way. Leaves the socket and its clones nonblocking.
            pub fn pump_udp_socket(&mut self, socket: &UdpSocket, now: Timestamp) -> Result<(), WebRtcError> {
                self.engine.pump_udp_socket(socket, now)
            }
        }
    )+};
}

impl TransportDriver for WebRtcServerDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.engine.poll(now, events, budget)
    }
    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.engine.try_send(session, message, now)
    }
    fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> {
        self.engine.capabilities_for(id)
    }
    fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> {
        self.engine.payload_limits_for(id)
    }
    fn telemetry(&self, id: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.engine.telemetry_for(id, now)
    }
    fn flush(&mut self, now: Timestamp) {
        self.engine.flush(now);
    }
    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        let ids: Vec<_> = self.engine.sessions.keys().copied().collect();
        for id in ids {
            self.engine.disconnect(id, reason);
        }
    }
    fn disconnect(&mut self, id: SessionId, reason: DisconnectReason) {
        self.engine.disconnect(id, reason);
    }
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
        /// Queue credentials until the host resolves each request through ServerTransport.
        pub fn new_deferred_auth(config: WebRtcConfig, local_addr: SocketAddr) -> Result<Self, WebRtcError> {
            let engine = WebRtcEngine::new(Role::Server, config, local_addr, None, Vec::new())?;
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
    /// Sans-IO full-ICE client opening all six channels and presenting its ticket over SCTP.
    WebRtcClientDriver [events: Vec<TransportEvent>] {
        /// Create a client bound logically to the local address.
        pub fn new(config: WebRtcConfig, local_addr: SocketAddr, auth_payload: Vec<u8>) -> Result<Self, WebRtcError> {
            let engine = WebRtcEngine::new(Role::Client, config, local_addr, None, auth_payload)?;
            Ok(Self { engine, events: Vec::new() })
        }
        /// Create an SDP offer after any prior session and its events have drained.
        pub fn create_offer(&mut self, now: Timestamp) -> Result<(SessionId, String), WebRtcError> {
            if self.engine.client_busy() { return Err(WebRtcError::SessionLimitReached); }
            self.engine.create_offer(now)
        }
        /// Apply the remote SDP answer and drain the session.
        pub fn accept_answer(&mut self, session: SessionId, answer: &str, now: Timestamp) -> Result<(), WebRtcError> {
            self.engine.accept_answer(session, answer, now)
        }
    },
}

impl reelback_core::ServerTransport for WebRtcServerDriver {
    fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.peer_id(session)
    }
    fn active_session_count(&self) -> usize {
        self.engine
            .sessions
            .values()
            .filter(|s| s.peer_id.is_some())
            .count()
    }
    fn poll_auth_requests(&mut self, out: &mut Vec<PendingAuthRequest>) {
        for (&sid, sess) in &mut self.engine.sessions {
            if let Some(payload) = sess.deferred.as_mut().and_then(|a| a.payload.take()) {
                out.push(PendingAuthRequest {
                    id: PendingAuthId::from_session(sid),
                    payload,
                });
            }
        }
    }
    fn complete_auth(&mut self, id: PendingAuthId, result: Result<PeerId, u16>) {
        // One ticket per generation. Stale decisions cannot match a reused slot.
        if let Some(sess) = self.engine.sessions.get_mut(&id.to_session())
            && sess.deferred.as_ref().is_some_and(|a| a.payload.is_none())
        {
            sess.pending_decision.get_or_insert(result);
        }
    }
}

impl WebRtcClientDriver {
    /// Register a STUN mapping and its local base socket.
    pub fn add_server_reflexive_candidate(
        &mut self,
        session: SessionId,
        addr: SocketAddr,
        base: SocketAddr,
    ) -> Result<(), WebRtcError> {
        let candidate = Candidate::server_reflexive(addr, base, Protocol::Udp)
            .map_err(|e| WebRtcError::InvalidCandidate(e.to_string()))?;
        self.engine
            .trickle(session, |s| s.register_local(candidate))
    }
    /// Register a TURN allocation. The host routes relay traffic via TURN.
    pub fn add_relayed_candidate(
        &mut self,
        session: SessionId,
        addr: SocketAddr,
        local: SocketAddr,
    ) -> Result<(), WebRtcError> {
        let candidate = Candidate::relayed(addr, local, Protocol::Udp)
            .map_err(|e| WebRtcError::InvalidCandidate(e.to_string()))?;
        self.engine
            .trickle(session, |s| s.register_local(candidate))
    }

    fn session(&self) -> Option<SessionId> {
        self.engine.sessions.keys().next().copied()
    }
}
impl reelback_core::ClientTransport for WebRtcClientDriver {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let outcome = self.engine.poll(now, &mut self.events, budget);
        events.extend(self.events.drain(..).map(ClientTransportEvent::from));
        outcome
    }
    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        let Some(sid) = self.session() else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        self.engine.try_send(sid, message, now)
    }
    fn capabilities(&self) -> Option<TransportCapabilities> {
        self.engine.capabilities_for(self.session()?)
    }
    fn payload_limits(&self) -> Option<PayloadLimits> {
        self.engine.payload_limits_for(self.session()?)
    }
    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        self.engine.telemetry_for(self.session()?, now)
    }
    fn flush(&mut self, now: Timestamp) {
        self.engine.flush(now);
    }
    fn disconnect(&mut self, reason: DisconnectReason) {
        if let Some(sid) = self.session() {
            self.engine.disconnect(sid, reason);
        }
    }
}
