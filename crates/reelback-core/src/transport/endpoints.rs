//! Single-session client and multi-session server interfaces.
use super::*;

/// Event for a client whose session is implicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientTransportEvent {
    /// The handshake completed.
    Connected {
        /// Negotiated features.
        capabilities: TransportCapabilities,
        /// Initial payload limits.
        limits: PayloadLimits,
    },
    /// Application bytes arrived.
    Message {
        /// Original semantic lane.
        lane: Lane,
        /// Local receive time.
        received_at: Timestamp,
        /// Shared message bytes.
        payload: Payload,
    },
    /// Path limits changed.
    PayloadLimitsChanged {
        /// Updated limits.
        limits: PayloadLimits,
    },
    /// The session terminated.
    Disconnected {
        /// Local or remote cause.
        reason: DisconnectReason,
    },
}
impl ClientTransportEvent {
    /// Canonical [`PollBudget::max_bytes`] cost for this event (`payload.len()` for messages,
    /// and `0` for fixed-size control events).
    #[inline]
    #[must_use]
    pub fn budget_bytes(&self) -> usize {
        match self {
            Self::Message { payload, .. } => payload.len(),
            Self::Connected { .. }
            | Self::PayloadLimitsChanged { .. }
            | Self::Disconnected { .. } => 0,
        }
    }
}
impl From<TransportEvent> for ClientTransportEvent {
    fn from(event: TransportEvent) -> Self {
        match event {
            TransportEvent::Connected {
                capabilities,
                limits,
                ..
            } => Self::Connected {
                capabilities,
                limits,
            },
            TransportEvent::Message(InboundMessage {
                lane,
                received_at,
                payload,
                ..
            }) => Self::Message {
                lane,
                received_at,
                payload,
            },
            TransportEvent::PayloadLimitsChanged { limits, .. } => {
                Self::PayloadLimitsChanged { limits }
            }
            TransportEvent::Disconnected { reason, .. } => Self::Disconnected { reason },
        }
    }
}
/// Non-blocking transport for a client connected to one server.
pub trait ClientTransport {
    /// Append events up to the supplied budget.
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome;
    /// Enqueue a message or return ownership on rejection.
    fn try_send(&mut self, message: OutboundMessage, now: Timestamp)
    -> Result<(), RejectedMessage>;
    /// Negotiated features while connected.
    fn capabilities(&self) -> Option<TransportCapabilities>;
    /// Current negotiated limits.
    fn payload_limits(&self) -> Option<PayloadLimits>;
    /// Sample session statistics.
    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry>;
    /// Drive pending writes.
    fn flush(&mut self, now: Timestamp);
    /// Initiate session teardown.
    fn disconnect(&mut self, reason: DisconnectReason);
    /// Notify the transport of page visibility changes.
    fn notify_visibility(&mut self, _visible: bool) {}
    /// Consume a pending resynchronization request.
    fn take_resync_needed(&mut self) -> bool {
        false
    }
}
impl<T: ClientTransport + ?Sized> ClientTransport for Box<T> {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        ClientTransport::poll_client(&mut **self, now, events, budget)
    }
    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        ClientTransport::try_send(&mut **self, message, now)
    }
    fn capabilities(&self) -> Option<TransportCapabilities> {
        ClientTransport::capabilities(&**self)
    }
    fn payload_limits(&self) -> Option<PayloadLimits> {
        ClientTransport::payload_limits(&**self)
    }
    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        ClientTransport::telemetry(&**self, now)
    }
    fn flush(&mut self, now: Timestamp) {
        ClientTransport::flush(&mut **self, now)
    }
    fn disconnect(&mut self, reason: DisconnectReason) {
        ClientTransport::disconnect(&mut **self, reason)
    }
    fn notify_visibility(&mut self, visible: bool) {
        ClientTransport::notify_visibility(&mut **self, visible)
    }
    fn take_resync_needed(&mut self) -> bool {
        ClientTransport::take_resync_needed(&mut **self)
    }
}
/// Opaque handle for a pending server authentication decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingAuthId(pub u64);
/// Authentication payload awaiting host review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAuthRequest {
    /// Handle passed back to the transport.
    pub id: PendingAuthId,
    /// Opaque credentials supplied by the connecting client.
    pub payload: Payload,
}
/// Server driver with peer lookup and optional deferred authentication.
pub trait ServerTransport: TransportDriver {
    /// Look up an authenticated, active peer.
    fn peer_id(&self, session: SessionId) -> Option<PeerId>;
    /// Count active sessions, excluding pending handshakes.
    fn active_session_count(&self) -> usize;
    /// Drain authentication requests when using deferred admission.
    fn poll_auth_requests(&mut self, _out: &mut Vec<PendingAuthRequest>) {}
    /// Resolve a previously issued authentication request.
    fn complete_auth(&mut self, _id: PendingAuthId, _result: Result<PeerId, u16>) {}
}
/// Adapts a driver dedicated to one session. Events for other handles are discarded.
pub struct SingleSessionClient<D> {
    driver: D,
    session: SessionId,
    scratch: Vec<TransportEvent>,
}
impl<D> SingleSessionClient<D> {
    /// Bind a local session handle.
    pub const fn new(driver: D, session: SessionId) -> Self {
        Self {
            driver,
            session,
            scratch: Vec::new(),
        }
    }
    /// Recover the driver.
    pub fn into_inner(self) -> D {
        self.driver
    }
    /// Borrow the underlying driver.
    pub const fn inner(&self) -> &D {
        &self.driver
    }
    /// Access the underlying driver.
    pub fn inner_mut(&mut self) -> &mut D {
        &mut self.driver
    }
}
impl<D: TransportDriver> ClientTransport for SingleSessionClient<D> {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let outcome = self.driver.poll(now, &mut self.scratch, budget);
        events.extend(
            self.scratch
                .drain(..)
                .filter(|e| e.session_id() == self.session)
                .map(ClientTransportEvent::from),
        );
        outcome
    }
    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.driver.try_send(self.session, message, now)
    }
    fn capabilities(&self) -> Option<TransportCapabilities> {
        self.driver.capabilities(self.session)
    }
    fn payload_limits(&self) -> Option<PayloadLimits> {
        self.driver.payload_limits(self.session)
    }
    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        self.driver.telemetry(self.session, now)
    }
    fn flush(&mut self, now: Timestamp) {
        self.driver.flush(now)
    }
    fn disconnect(&mut self, reason: DisconnectReason) {
        self.driver.disconnect(self.session, reason)
    }
}
/// Mount a sessionless client in a transport multiplexer.
pub struct ClientAsDriver<C> {
    client: C,
    scratch: Vec<ClientTransportEvent>,
}
impl<C> ClientAsDriver<C> {
    /// Stable local handle used for all events and operations.
    pub const SESSION_ID: SessionId = SessionId::new(1, 1);
    /// Wrap a client without initiating a new connection.
    pub const fn new(client: C) -> Self {
        Self {
            client,
            scratch: Vec::new(),
        }
    }
    /// Local handle for early route registration.
    pub const fn session_id(&self) -> SessionId {
        Self::SESSION_ID
    }
    /// Recover the client.
    pub fn into_inner(self) -> C {
        self.client
    }
    /// Borrow the underlying client.
    pub const fn inner(&self) -> &C {
        &self.client
    }
    /// Access client-specific controls.
    pub fn inner_mut(&mut self) -> &mut C {
        &mut self.client
    }
}
impl<C: ClientTransport> TransportDriver for ClientAsDriver<C> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let outcome = self.client.poll_client(now, &mut self.scratch, budget);
        let session = Self::SESSION_ID;
        events.extend(self.scratch.drain(..).map(|event| match event {
            ClientTransportEvent::Connected {
                capabilities,
                limits,
            } => TransportEvent::Connected {
                session,
                peer_id: None,
                capabilities,
                limits,
            },
            ClientTransportEvent::Message {
                lane,
                received_at,
                payload,
            } => TransportEvent::Message(InboundMessage {
                session,
                lane,
                received_at,
                payload,
            }),
            ClientTransportEvent::PayloadLimitsChanged { limits } => {
                TransportEvent::PayloadLimitsChanged { session, limits }
            }
            ClientTransportEvent::Disconnected { reason } => {
                TransportEvent::Disconnected { session, reason }
            }
        }));
        outcome
    }
    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if session != Self::SESSION_ID {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        self.client.try_send(message, now)
    }
    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        (session == Self::SESSION_ID)
            .then(|| self.client.capabilities())
            .flatten()
    }
    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        (session == Self::SESSION_ID)
            .then(|| self.client.payload_limits())
            .flatten()
    }
    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        (session == Self::SESSION_ID)
            .then(|| self.client.telemetry(now))
            .flatten()
    }
    fn flush(&mut self, now: Timestamp) {
        self.client.flush(now)
    }
    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if session == Self::SESSION_ID {
            self.client.disconnect(reason)
        }
    }
}
