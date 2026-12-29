//! Zero-network, `#![no_std]` Mirror-style Listen-Server `InMemoryTransport` (M4.3).
//!
//! Lets a Host player run the exact same [`crate::ClientRoom`] / [`TransportDriver`] codepath as
//! remote players while mounting [`InMemoryServerDriver`] directly inside [`crate::TransportMux`]
//! alongside real WebTransport, WebRTC, WebSocket, or Steam SDR drivers.
//!
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::identity::{PeerId, SessionId};
use crate::timeline::Timestamp;
use crate::transport::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, OutboundMessage,
    OutboundSendDisposition, PayloadLimits, PollBudget, PollBudgetDecision, PollBudgetTracker,
    PollOutcome, RejectedMessage, ReliabilityOwner, SendError, SessionIdAllocator,
    TransportCapabilities, TransportDriver, TransportEvent, TransportTelemetry,
    UnreliableCapability, validate_outbound_send,
};

/// Configuration governing [`InMemoryServerDriver`] and its paired [`InMemoryClientDriver`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InMemoryConfig {
    /// Initial dynamic payload limits enforced on both server and local client directions.
    pub limits: PayloadLimits,
    /// Maximum buffered unread messages per direction per session before `SendError::WouldBlock`.
    pub max_pending_messages: usize,
    /// Maximum concurrent live local sessions admitted by one server driver.
    pub max_sessions: usize,
}

impl Default for InMemoryConfig {
    fn default() -> Self {
        Self {
            limits: PayloadLimits::default(),
            max_pending_messages: 1024,
            max_sessions: 64,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum Side {
    Server = 0,
    Client = 1,
}
#[derive(Default, PartialEq, Eq)]
enum HalfPhase {
    #[default]
    Open,
    Closing,
    Closed,
    Dropped,
}
#[derive(Default)]
struct EndpointHalf {
    phase: HalfPhase,
    inbox: VecDeque<TransportEvent>,
    stats: TransportTelemetry,
    pending: usize,
}
impl EndpointHalf {
    fn close(&mut self, session: SessionId, reason: DisconnectReason) {
        if self.phase == HalfPhase::Open {
            self.phase = HalfPhase::Closing;
            self.inbox
                .push_back(TransportEvent::Disconnected { session, reason });
        }
    }
}
struct Session {
    peer: Option<PeerId>,
    limits: PayloadLimits,
    halves: [EndpointHalf; 2],
}
impl Session {
    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: if self.limits.max_unreliable_payload == 0 {
                UnreliableCapability::Unsupported
            } else {
                UnreliableCapability::Datagram
            },
            bulk: BulkCapability::IndependentStreams,
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
            encrypted: true,
            native_telemetry: true,
        }
    }
    fn half(&self, side: Side) -> &EndpointHalf {
        let [server, client] = &self.halves;
        match side {
            Side::Server => server,
            Side::Client => client,
        }
    }
    fn split(&mut self, side: Side) -> (&mut EndpointHalf, &mut EndpointHalf) {
        let [server, client] = &mut self.halves;
        match side {
            Side::Server => (server, client),
            Side::Client => (client, server),
        }
    }
    fn open(&self) -> bool {
        self.halves.iter().all(|h| h.phase == HalfPhase::Open)
    }
    fn close(&mut self, id: SessionId, side: Side, reason: DisconnectReason, dropped: bool) {
        let admitted = self.peer.is_some();
        let (local, remote) = self.split(side);
        if dropped {
            local.phase = HalfPhase::Dropped;
            local.inbox.clear();
            remote.stats.lanes = Default::default();
            remote.pending = 0;
        } else {
            local.close(id, reason);
        }
        if !admitted && side == Side::Client {
            remote.phase = HalfPhase::Closed;
            return;
        }
        remote.close(
            id,
            match reason {
                DisconnectReason::LocalClose(code) => DisconnectReason::RemoteClose(code),
                other => other,
            },
        );
    }
    fn send(
        &mut self,
        id: SessionId,
        side: Side,
        max: usize,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if !self.open() {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        let limits = self.limits;
        let (local, remote) = self.split(side);
        let OutboundSendDisposition::Send(message) = validate_outbound_send(limits, message, now)?
        else {
            local.stats.application_drops = local.stats.application_drops.saturating_add(1);
            return Ok(());
        };
        if local.pending >= max {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        let len = message.payload.len();
        local.pending += 1;
        local.stats.tx_bytes = local.stats.tx_bytes.saturating_add(len as u64);
        if let Some(l) = local.stats.lanes.get_mut(message.lane.index()) {
            l.queued_messages += 1;
            l.queued_bytes = l.queued_bytes.saturating_add(len);
        }
        remote
            .inbox
            .push_back(TransportEvent::Message(InboundMessage {
                session: id,
                lane: message.lane,
                payload: message.payload,
                received_at: now,
            }));
        Ok(())
    }
    fn pop(&mut self, side: Side, now: Timestamp) -> Option<TransportEvent> {
        let (local, remote) = self.split(side);
        let mut ev = local.inbox.pop_front()?;
        match &mut ev {
            TransportEvent::Disconnected { .. } => local.phase = HalfPhase::Closed,
            TransportEvent::Message(m) => {
                m.received_at = now;
                let n = m.payload.len();
                local.stats.rx_bytes = local.stats.rx_bytes.saturating_add(n as u64);
                remote.pending = remote.pending.saturating_sub(1);
                if let Some(l) = remote.stats.lanes.get_mut(m.lane.index()) {
                    l.queued_messages = l.queued_messages.saturating_sub(1);
                    l.queued_bytes = l.queued_bytes.saturating_sub(n);
                }
            }
            _ => {}
        }
        Some(ev)
    }
}
struct Hub {
    config: InMemoryConfig,
    alive: bool,
    ids: SessionIdAllocator,
    sessions: BTreeMap<SessionId, Session>,
    pending: VecDeque<(SessionId, Vec<u8>)>,
    order: VecDeque<SessionId>,
}
impl Hub {
    fn reap(&mut self) {
        self.sessions.retain(|_, s| {
            s.halves
                .iter()
                .any(|h| matches!(h.phase, HalfPhase::Open | HalfPhase::Closing))
        });
        self.order.retain(|id| self.sessions.contains_key(id));
        self.pending
            .retain(|(id, _)| self.sessions.get(id).is_some_and(Session::open));
    }
    fn drain(
        &mut self,
        client: Option<SessionId>,
        now: Timestamp,
        out: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let mut tracker = PollBudgetTracker::new(budget);
        let side = if client.is_some() {
            Side::Client
        } else {
            Side::Server
        };
        let mut misses = 0;
        let mut delivered_close = false;
        let count = client.map_or(self.order.len(), |_| 1);
        let mut first_blocked = None;
        while misses < count && !tracker.events_exhausted() {
            let Some(id) = client.or_else(|| self.order.front().copied()) else {
                break;
            };
            if client.is_none() {
                self.order.rotate_left(1);
            }
            misses += 1;
            let Some(s) = self.sessions.get_mut(&id) else {
                continue;
            };
            let Some(front) = s.half(side).inbox.front() else {
                continue;
            };
            match tracker.try_consume(front.budget_bytes()) {
                PollBudgetDecision::Accept => {}
                PollBudgetDecision::BytesExhausted => {
                    first_blocked.get_or_insert(id);
                    continue;
                }
                PollBudgetDecision::OversizedForBudget { .. } => continue,
                PollBudgetDecision::EventsExhausted => break,
            }
            if let Some(ev) = s.pop(side, now) {
                delivered_close |= matches!(ev, TransportEvent::Disconnected { .. });
                out.push(ev);
                misses = 0;
            }
        }
        if let (None, Some(blocked)) = (client, first_blocked)
            && let Some(i) = self.order.iter().position(|id| *id == blocked)
        {
            self.order.rotate_left(i);
        }
        let has_pending_work = if let Some(id) = client {
            self.sessions
                .get(&id)
                .is_some_and(|s| !s.half(side).inbox.is_empty())
        } else {
            // Report oversized heads even when the event budget ran out before their turn.
            let mut pending = !self.pending.is_empty();
            for front in self
                .sessions
                .values()
                .filter_map(|s| s.half(side).inbox.front())
            {
                pending = true;
                let bytes = front.budget_bytes();
                if bytes > budget.max_bytes {
                    tracker.record_blocked(bytes);
                }
            }
            pending
        };
        // Only consuming a terminal event can make a session reclaimable here.
        if delivered_close {
            self.reap();
        }
        PollOutcome {
            has_pending_work,
            blocked_event_min_bytes: tracker.blocked_event_min_bytes(),
            next_wakeup: None,
        }
    }
}
/// Cloneable handle for requesting admission after mounting the server.
#[derive(Clone)]
pub struct InMemoryConnector {
    hub: Rc<RefCell<Hub>>,
}
impl InMemoryConnector {
    /// Reserve a session. The next server poll runs authentication.
    pub fn connect_local_client(&self, auth_payload: Vec<u8>) -> InMemoryClientDriver {
        let mut h = self.hub.borrow_mut();
        let id = h.ids.alloc();
        let config = h.config;
        let rejected = if !h.alive {
            Some(DisconnectReason::TransportFault(2))
        } else if h.sessions.len() >= config.max_sessions.saturating_mul(4).max(16)
            || h.sessions.values().filter(|s| s.open()).count() >= config.max_sessions
        {
            Some(DisconnectReason::TransportFault(1))
        } else {
            h.sessions.insert(
                id,
                Session {
                    peer: None,
                    limits: config.limits,
                    halves: Default::default(),
                },
            );
            h.pending.push_back((id, auth_payload));
            h.order.push_back(id);
            None
        };
        InMemoryClientDriver {
            endpoint: Endpoint {
                hub: self.hub.clone(),
                client: Some(id),
            },
            session_id: id,
            scratch: Vec::new(),
            rejected,
        }
    }
    /// Update both endpoints and coalesce pending notifications.
    pub fn set_payload_limits(&self, session: SessionId, mut limits: PayloadLimits) -> bool {
        let mut h = self.hub.borrow_mut();
        let Some(s) = h.sessions.get_mut(&session).filter(|s| s.open()) else {
            return false;
        };
        limits.revision = limits.revision.max(s.limits.revision.saturating_add(1));
        s.limits = limits;
        if s.peer.is_some() {
            for half in &mut s.halves {
                half.inbox
                    .retain(|e| !matches!(e, TransportEvent::PayloadLimitsChanged { .. }));
                half.inbox
                    .push_back(TransportEvent::PayloadLimitsChanged { session, limits });
            }
        }
        true
    }
    /// Authenticated identity of an open session.
    pub fn peer_id(&self, id: SessionId) -> Option<PeerId> {
        self.hub
            .borrow()
            .sessions
            .get(&id)
            .filter(|s| s.open())?
            .peer
    }
}
struct Endpoint {
    hub: Rc<RefCell<Hub>>,
    client: Option<SessionId>,
}
impl Endpoint {
    fn side(&self) -> Side {
        if self.client.is_some() {
            Side::Client
        } else {
            Side::Server
        }
    }
    fn accepts(&self, id: SessionId) -> bool {
        self.client.is_none_or(|own| own == id)
    }
    fn inspect<T>(&self, id: SessionId, f: impl FnOnce(&Session) -> T) -> Option<T> {
        let h = self.hub.borrow();
        let s = h.sessions.get(&id)?;
        (self.accepts(id) && s.peer.is_some() && s.half(self.side()).phase == HalfPhase::Open)
            .then(|| f(s))
    }
    fn send(
        &self,
        id: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        let mut h = self.hub.borrow_mut();
        let max = h.config.max_pending_messages;
        let Some(s) = h
            .sessions
            .get_mut(&id)
            .filter(|s| self.accepts(id) && s.peer.is_some())
        else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        s.send(id, self.side(), max, message, now)
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Ok(mut h) = self.hub.try_borrow_mut() {
            if self.client.is_none() {
                h.alive = false;
                h.pending.clear();
            }
            for (&id, s) in &mut h.sessions {
                if self.accepts(id) {
                    s.close(id, self.side(), DisconnectReason::LocalClose(0), true);
                }
            }
            h.reap();
        }
    }
}
/// Server with sole ownership of its admission hook.
pub struct InMemoryServerDriver {
    endpoint: Endpoint,
    auth: Box<dyn AuthHook>,
}
impl InMemoryServerDriver {
    /// Create a local server.
    pub fn new(config: InMemoryConfig, auth: impl AuthHook + 'static) -> Self {
        Self {
            endpoint: Endpoint {
                hub: Rc::new(RefCell::new(Hub {
                    config,
                    alive: true,
                    ids: SessionIdAllocator::new(),
                    sessions: BTreeMap::new(),
                    pending: VecDeque::new(),
                    order: VecDeque::new(),
                })),
                client: None,
            },
            auth: Box::new(auth),
        }
    }
    /// Get a handle independent of the server's ownership.
    pub fn connector(&self) -> InMemoryConnector {
        InMemoryConnector {
            hub: self.endpoint.hub.clone(),
        }
    }
    /// Queue a local connection request.
    pub fn connect_local_client(&self, payload: Vec<u8>) -> InMemoryClientDriver {
        self.connector().connect_local_client(payload)
    }
    /// Look up the authenticated peer.
    pub fn peer_id(&self, id: SessionId) -> Option<PeerId> {
        self.connector().peer_id(id)
    }
    /// Publish new limits.
    pub fn set_payload_limits(&self, id: SessionId, limits: PayloadLimits) -> bool {
        self.connector().set_payload_limits(id, limits)
    }
    fn prepare(&mut self, _: &mut Vec<TransportEvent>, budget: PollBudget) -> bool {
        // Progress one handshake even when the host defers all event delivery.
        let count = self
            .endpoint
            .hub
            .borrow()
            .pending
            .len()
            .min(budget.max_events.max(1));
        for _ in 0..count {
            let Some((session, payload)) = self.endpoint.hub.borrow_mut().pending.pop_front()
            else {
                break;
            };
            let result = self.auth.authenticate(&payload);
            let mut hub = self.endpoint.hub.borrow_mut();
            let Some(s) = hub.sessions.get_mut(&session).filter(|s| s.open()) else {
                continue;
            };
            let peer = match result {
                Ok(peer) => peer,
                Err(code) => {
                    s.close(
                        session,
                        Side::Client,
                        DisconnectReason::AuthRejected(code),
                        false,
                    );
                    continue;
                }
            };
            s.peer = Some(peer);
            let limits = s.limits;
            let capabilities = s.capabilities();
            for side in [Side::Server, Side::Client] {
                let peer_id = (side == Side::Server).then_some(peer);
                s.split(side).0.inbox.push_back(TransportEvent::Connected {
                    session,
                    peer_id,
                    capabilities,
                    limits,
                });
            }
        }
        false
    }
}
/// Local client with one stable session handle.
pub struct InMemoryClientDriver {
    endpoint: Endpoint,
    session_id: SessionId,
    scratch: Vec<TransportEvent>,
    rejected: Option<DisconnectReason>,
}
impl InMemoryClientDriver {
    /// Session reserved at connection time.
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }
    fn prepare(&mut self, out: &mut Vec<TransportEvent>, budget: PollBudget) -> bool {
        if budget.max_events > 0
            && let Some(reason) = self.rejected.take()
        {
            out.push(TransportEvent::Disconnected {
                session: self.session_id,
                reason,
            });
        }
        self.rejected.is_some()
    }
}
macro_rules! endpoint_driver {
    ($ty:ty) => {
        impl TransportDriver for $ty {
            fn poll(
                &mut self,
                now: Timestamp,
                out: &mut Vec<TransportEvent>,
                budget: PollBudget,
            ) -> PollOutcome {
                if self.prepare(out, budget) {
                    return PollOutcome {
                        has_pending_work: true,
                        ..Default::default()
                    };
                }
                self.endpoint
                    .hub
                    .borrow_mut()
                    .drain(self.endpoint.client, now, out, budget)
            }
            fn try_send(
                &mut self,
                id: SessionId,
                msg: OutboundMessage,
                now: Timestamp,
            ) -> Result<(), RejectedMessage> {
                self.endpoint.send(id, msg, now)
            }
            fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> {
                self.endpoint.inspect(id, |s| s.limits)
            }
            fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> {
                self.endpoint.inspect(id, Session::capabilities)
            }
            fn telemetry(&self, id: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
                self.endpoint.inspect(id, |s| TransportTelemetry {
                    sampled_at: now,
                    ..s.half(self.endpoint.side()).stats
                })
            }
            fn flush(&mut self, _: Timestamp) {}
            fn disconnect(&mut self, id: SessionId, reason: DisconnectReason) {
                if !self.endpoint.accepts(id) {
                    return;
                }
                let mut hub = self.endpoint.hub.borrow_mut();
                if let Some(s) = hub.sessions.get_mut(&id) {
                    s.close(id, self.endpoint.side(), reason, false);
                    if s.peer.is_none() {
                        hub.pending.retain(|(session, _)| *session != id);
                    }
                }
            }
        }
    };
}
endpoint_driver!(InMemoryServerDriver);

impl crate::ServerTransport for InMemoryServerDriver {
    fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.peer_id(session)
    }
    fn active_session_count(&self) -> usize {
        self.endpoint
            .hub
            .borrow()
            .sessions
            .values()
            .filter(|s| s.open() && s.peer.is_some())
            .count()
    }
}
impl crate::ClientTransport for InMemoryClientDriver {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<crate::ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let mut scratch = core::mem::take(&mut self.scratch);
        scratch.clear();
        let outcome = if self.prepare(&mut scratch, budget) {
            PollOutcome {
                has_pending_work: true,
                ..Default::default()
            }
        } else {
            self.endpoint
                .hub
                .borrow_mut()
                .drain(self.endpoint.client, now, &mut scratch, budget)
        };
        events.extend(scratch.drain(..).map(crate::ClientTransportEvent::from));
        self.scratch = scratch;
        outcome
    }
    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.endpoint.send(self.session_id, message, now)
    }
    fn capabilities(&self) -> Option<TransportCapabilities> {
        self.endpoint
            .inspect(self.session_id, Session::capabilities)
    }
    fn payload_limits(&self) -> Option<PayloadLimits> {
        self.endpoint.inspect(self.session_id, |s| s.limits)
    }
    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        self.endpoint
            .inspect(self.session_id, |s| TransportTelemetry {
                sampled_at: now,
                ..s.half(self.endpoint.side()).stats
            })
    }
    fn flush(&mut self, _now: Timestamp) {}
    fn disconnect(&mut self, reason: DisconnectReason) {
        if !self.endpoint.accepts(self.session_id) {
            return;
        }
        let mut hub = self.endpoint.hub.borrow_mut();
        if let Some(s) = hub.sessions.get_mut(&self.session_id) {
            s.close(self.session_id, self.endpoint.side(), reason, false);
            if s.peer.is_none() {
                hub.pending
                    .retain(|(session, _)| *session != self.session_id);
            }
        }
    }
}
