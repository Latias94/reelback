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
    /// Notify the transport of page visibility changes at monotonic host time `now`.
    fn notify_visibility(&mut self, _visible: bool, _now: Timestamp) {}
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
    fn notify_visibility(&mut self, visible: bool, now: Timestamp) {
        ClientTransport::notify_visibility(&mut **self, visible, now)
    }
    fn take_resync_needed(&mut self) -> bool {
        ClientTransport::take_resync_needed(&mut **self)
    }
}
/// Opaque handle for a pending server authentication decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingAuthId(pub u64);

impl PendingAuthId {
    /// Encodes a generational [`SessionId`] into a unique [`PendingAuthId`].
    #[inline]
    #[must_use]
    pub const fn from_session(session: SessionId) -> Self {
        Self((session.generation as u64) << 32 | (session.index as u64))
    }

    /// Decodes a [`PendingAuthId`] previously built with [`Self::from_session`].
    #[inline]
    #[must_use]
    pub const fn to_session(self) -> SessionId {
        SessionId::new(self.0 as u32, (self.0 >> 32) as u32)
    }
}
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
        if budget.max_events == 0 {
            self.scratch.clear();
            return self.driver.poll(now, &mut self.scratch, budget);
        }
        const MAX_FOREIGN_SCAN_PASSES: usize = 64;
        let mut remaining = budget;
        let mut combined = PollOutcome::default();
        for _ in 0..MAX_FOREIGN_SCAN_PASSES {
            self.scratch.clear();
            let outcome = self.driver.poll(now, &mut self.scratch, remaining);
            let mut dropped_foreign = 0usize;
            for ev in self.scratch.drain(..) {
                if ev.session_id() == self.session {
                    let cost = ev.budget_bytes();
                    remaining.max_events = remaining.max_events.saturating_sub(1);
                    remaining.max_bytes = remaining.max_bytes.saturating_sub(cost);
                    events.push(ClientTransportEvent::from(ev));
                } else {
                    dropped_foreign += 1;
                }
            }
            combined.next_wakeup = match (combined.next_wakeup, outcome.next_wakeup) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            combined.has_pending_work = outcome.has_pending_work;
            combined.blocked_event_min_bytes = outcome
                .blocked_event_min_bytes
                .filter(|&b| b > budget.max_bytes);
            // Keep scanning within our bounded budget only when foreign events occupied the
            // underlying poll window while the driver still reports pending work.
            if !outcome.has_pending_work || remaining.max_events == 0 || dropped_foreign == 0 {
                break;
            }
        }
        combined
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
///
/// Assigns a fresh generational [`SessionId`] per connection lifecycle so reconnecting clients
/// (such as [`crate::FallbackTransportDriver`]) never reuse retired session handles.
pub struct ClientAsDriver<C> {
    client: C,
    ids: SessionIdAllocator,
    current: SessionId,
    scratch: Vec<ClientTransportEvent>,
}
impl<C> ClientAsDriver<C> {
    /// Wrap a client without initiating a new connection.
    pub fn new(client: C) -> Self {
        let mut ids = SessionIdAllocator::new();
        let current = ids.alloc();
        Self {
            client,
            ids,
            current,
            scratch: Vec::new(),
        }
    }
    /// Current local handle for early route registration or pre-connect cancellation.
    pub const fn session_id(&self) -> SessionId {
        self.current
    }
    /// Recover the client.
    pub fn into_inner(self) -> C {
        self.client
    }
    /// Borrow the underlying client.
    pub const fn inner(&self) -> &C {
        &self.client
    }
    /// Access client-specific Sans-IO pumps (such as `receive_datagram`, `drain_outbound`, or
    /// `push_worker_event`).
    ///
    /// Callers must continue polling exclusively through [`TransportDriver::poll`] on the adapter
    /// so generational [`SessionId`] transitions remain synchronized.
    pub fn inner_mut(&mut self) -> &mut C {
        &mut self.client
    }
}
impl<C: ClientTransport> ClientAsDriver<C> {
    /// Forwards page/window visibility transitions to the adapted [`ClientTransport`].
    pub fn notify_visibility(&mut self, visible: bool, now: Timestamp) {
        self.client.notify_visibility(visible, now);
    }
    /// Consumes a pending transport-level hard-resync request from the adapted [`ClientTransport`].
    pub fn take_resync_needed(&mut self) -> bool {
        self.client.take_resync_needed()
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
        for event in self.scratch.drain(..) {
            let session = self.current;
            match event {
                ClientTransportEvent::Connected {
                    capabilities,
                    limits,
                } => events.push(TransportEvent::Connected {
                    session,
                    peer_id: None,
                    capabilities,
                    limits,
                }),
                ClientTransportEvent::Message {
                    lane,
                    received_at,
                    payload,
                } => events.push(TransportEvent::Message(InboundMessage {
                    session,
                    lane,
                    received_at,
                    payload,
                })),
                ClientTransportEvent::PayloadLimitsChanged { limits } => {
                    events.push(TransportEvent::PayloadLimitsChanged { session, limits });
                }
                ClientTransportEvent::Disconnected { reason } => {
                    events.push(TransportEvent::Disconnected { session, reason });
                    self.current = self.ids.alloc();
                }
            }
        }
        outcome
    }
    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if session != self.current {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        self.client.try_send(message, now)
    }
    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        (session == self.current)
            .then(|| self.client.capabilities())
            .flatten()
    }
    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        (session == self.current)
            .then(|| self.client.payload_limits())
            .flatten()
    }
    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        (session == self.current)
            .then(|| self.client.telemetry(now))
            .flatten()
    }
    fn flush(&mut self, now: Timestamp) {
        self.client.flush(now)
    }
    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if session == self.current {
            self.client.disconnect(reason)
        }
    }
    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        self.client.disconnect(reason);
    }
}
