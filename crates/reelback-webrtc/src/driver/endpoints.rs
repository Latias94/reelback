//! Public [`WebRtcServerDriver`] and [`WebRtcClientDriver`] `TransportDriver` wrappers.

use std::net::{SocketAddr, UdpSocket};

use reelback_core::{
    AuthHook, DisconnectReason, OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome,
    RejectedMessage, SessionId, Timestamp, TransportCapabilities, TransportDriver, TransportEvent,
    TransportTelemetry,
};

use super::engine::WebRtcEngine;
use super::{Role, WebRtcConfig, WebRtcDatagram, WebRtcError};

/// Sans-IO ICE-Lite WebRTC server [`TransportDriver`] powered by `str0m` (ADR-0003).
///
/// Accepts SDP offers from browsers or native WebRTC clients over any signaling channel (HTTP POST,
/// WebSocket, matchmaking service), validates `AuthHook` tickets on `"rb-ordered"`, and exposes
/// all 3 Reelback semantic lanes over DTLS + SCTP without requiring `tokio` or `openssl-sys`.
pub struct WebRtcServerDriver {
    engine: WebRtcEngine,
}

impl WebRtcServerDriver {
    /// Creates an ICE-Lite WebRTC server driver bound logically to `local_addr`.
    pub fn new(
        config: WebRtcConfig,
        local_addr: SocketAddr,
        auth: impl AuthHook + 'static,
    ) -> Result<Self, WebRtcError> {
        Ok(Self {
            engine: WebRtcEngine::new(
                Role::Server,
                config,
                local_addr,
                Some(Box::new(auth)),
                Vec::new(),
            )?,
        })
    }

    /// Accepts a client SDP offer and returns `(SessionId, answer_sdp)`.
    pub fn accept_offer(
        &mut self,
        offer_sdp: &str,
        now: Timestamp,
    ) -> Result<(SessionId, String), WebRtcError> {
        self.engine.accept_offer(offer_sdp, now)
    }

    /// Feeds one incoming UDP datagram from `source` to `destination` into the matching `Rtc` session.
    pub fn handle_datagram(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        now: Timestamp,
    ) -> Result<bool, WebRtcError> {
        self.engine
            .handle_datagram(source, destination, payload, now)
    }

    /// Pops the next outbound UDP datagram produced by `str0m`.
    #[must_use]
    pub fn poll_transmit(&mut self) -> Option<WebRtcDatagram> {
        self.engine.poll_transmit()
    }

    /// Drains all queued outbound UDP datagrams into `out`.
    pub fn drain_transmits(&mut self, out: &mut Vec<WebRtcDatagram>) {
        self.engine.drain_transmits(out);
    }

    /// Optional non-blocking `std::net::UdpSocket` pump for hosts running without an async runtime.
    /// Enables nonblocking mode before any I/O and leaves it enabled (including on
    /// cloned socket handles). Pumps up to 256 packets in each direction per call.
    pub fn pump_udp_socket(
        &mut self,
        socket: &UdpSocket,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        self.engine.pump_udp_socket(socket, now)
    }

    /// Returns the authenticated [`PeerId`] assigned by [`AuthHook`], once connected.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.engine.sessions.get(&session).and_then(|s| s.peer_id)
    }

    /// Number of active (handshaking + connected) WebRTC sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.engine.sessions.len()
    }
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

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.engine.capabilities_for(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.engine.payload_limits_for(session)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.engine.telemetry_for(session, now)
    }

    fn flush(&mut self, now: Timestamp) {
        self.engine.flush(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.engine.disconnect(session, reason);
    }
}

/// Sans-IO WebRTC client [`TransportDriver`] powered by `str0m` (ADR-0003).
///
/// Opens the three canonical Reelback DataChannels (`"rb-fast"`, `"rb-bulk"`, `"rb-ordered"`),
/// presents `auth_payload` over `"rb-ordered"` upon SCTP establishment, and exchanges raw UDP
/// datagrams through [`Self::handle_datagram`] / [`Self::poll_transmit`].
pub struct WebRtcClientDriver {
    engine: WebRtcEngine,
}

impl WebRtcClientDriver {
    /// Creates a full-ICE WebRTC client driver bound logically to `local_addr`.
    pub fn new(
        config: WebRtcConfig,
        local_addr: SocketAddr,
        auth_payload: Vec<u8>,
    ) -> Result<Self, WebRtcError> {
        Ok(Self {
            engine: WebRtcEngine::new(Role::Client, config, local_addr, None, auth_payload)?,
        })
    }

    /// Creates an SDP offer negotiating all three Reelback SCTP DataChannels.
    pub fn create_offer(&mut self, now: Timestamp) -> Result<(SessionId, String), WebRtcError> {
        self.engine.create_offer(now)
    }

    /// Applies the remote server's SDP answer to `session` and immediately drains `str0m`.
    pub fn accept_answer(
        &mut self,
        session: SessionId,
        answer_sdp: &str,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        self.engine.accept_answer(session, answer_sdp, now)
    }

    /// Feeds one incoming UDP datagram from `source` to `destination` into the matching `Rtc` session.
    pub fn handle_datagram(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        now: Timestamp,
    ) -> Result<bool, WebRtcError> {
        self.engine
            .handle_datagram(source, destination, payload, now)
    }

    /// Pops the next outbound UDP datagram produced by `str0m`.
    #[must_use]
    pub fn poll_transmit(&mut self) -> Option<WebRtcDatagram> {
        self.engine.poll_transmit()
    }

    /// Drains all queued outbound UDP datagrams into `out`.
    pub fn drain_transmits(&mut self, out: &mut Vec<WebRtcDatagram>) {
        self.engine.drain_transmits(out);
    }

    /// Optional non-blocking `std::net::UdpSocket` pump for hosts running without an async runtime.
    /// Enables nonblocking mode before any I/O and leaves it enabled (including on
    /// cloned socket handles). Pumps up to 256 packets in each direction per call.
    pub fn pump_udp_socket(
        &mut self,
        socket: &UdpSocket,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        self.engine.pump_udp_socket(socket, now)
    }
}

impl TransportDriver for WebRtcClientDriver {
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

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.engine.capabilities_for(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.engine.payload_limits_for(session)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.engine.telemetry_for(session, now)
    }

    fn flush(&mut self, now: Timestamp) {
        self.engine.flush(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.engine.disconnect(session, reason);
    }
}
