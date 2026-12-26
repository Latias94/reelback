//! Zero-network, `#![no_std]` Mirror-style Listen-Server `InMemoryTransport` (M4.3).
//!
//! Lets a Host player run the exact same [`crate::ClientRoom`] / [`TransportDriver`] codepath as
//! remote players while mounting [`InMemoryServerDriver`] directly inside [`crate::TransportMux`]
//! alongside real WebTransport, WebRTC, WebSocket, or Steam SDR drivers.
//!
//! Guarantees:
//! - Re-entrancy safe: `AuthHook` lives in a separate `RefCell` outside `InMemoryHub`, and `Drop`
//!   uses fallible `try_borrow_mut`, so callbacks inspecting connectors never panic.
//! - Causal single-stream per direction: `Connecting -> Connected -> Message* -> Disconnected`
//!   never delivers queued messages after `Disconnected` and never emits duplicate disconnects.
//! - Fair round-robin server polling across local sessions with strict `PollBudget` enforcement.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::{Rc, Weak};
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::identity::{PeerId, SessionId};
use crate::timeline::Timestamp;
use crate::transport::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, OutboundMessage,
    PayloadLimits, PollBudget, PollBudgetDecision, PollBudgetTracker, PollOutcome, RejectedMessage,
    ReliabilityOwner, SendError, SessionIdAllocator, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry, UnreliableCapability,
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

#[derive(Debug, Clone)]
enum DirectedEvent {
    Connecting(Vec<u8>),
    Connected {
        peer_id: Option<PeerId>,
        capabilities: TransportCapabilities,
        limits: PayloadLimits,
    },
    PayloadLimitsChanged(PayloadLimits),
    Message {
        lane: Lane,
        payload: Vec<u8>,
    },
    Disconnected(DisconnectReason),
}

impl DirectedEvent {
    fn byte_cost(&self) -> usize {
        match self {
            Self::Connecting(p) => p.len(),
            Self::Message { payload, .. } => payload.len(),
            Self::Connected { .. } | Self::PayloadLimitsChanged(_) | Self::Disconnected(_) => 0,
        }
    }
}

struct InMemorySession {
    peer_id: PeerId,
    server_open: bool,
    client_open: bool,
    server_disconnect_queued: bool,
    client_disconnect_queued: bool,
    server_disconnect_delivered: bool,
    client_disconnect_delivered: bool,
    client_dropped: bool,
    limits: PayloadLimits,
    /// Single causally ordered event stream delivered to server `poll`.
    to_server_events: VecDeque<DirectedEvent>,
    /// Single causally ordered event stream delivered to client `poll`.
    to_client_events: VecDeque<DirectedEvent>,
    pending_to_server_msgs: usize,
    pending_to_client_msgs: usize,
    server_telemetry: TransportTelemetry,
    client_telemetry: TransportTelemetry,
}

impl InMemorySession {
    fn new(peer_id: PeerId, limits: PayloadLimits) -> Self {
        let base_tel = TransportTelemetry {
            smoothed_rtt_us: Some(0),
            jitter_us: Some(0),
            packet_loss_ppm: Some(0),
            ..TransportTelemetry::default()
        };
        Self {
            peer_id,
            server_open: true,
            client_open: true,
            server_disconnect_queued: false,
            client_disconnect_queued: false,
            server_disconnect_delivered: false,
            client_disconnect_delivered: false,
            client_dropped: false,
            limits,
            to_server_events: VecDeque::new(),
            to_client_events: VecDeque::new(),
            pending_to_server_msgs: 0,
            pending_to_client_msgs: 0,
            server_telemetry: base_tel,
            client_telemetry: base_tel,
        }
    }

    fn is_live(&self) -> bool {
        self.server_open && self.client_open
    }

    fn enqueue_server_disconnect(&mut self, reason: DisconnectReason) {
        self.server_open = false;
        if !self.server_disconnect_queued {
            self.server_disconnect_queued = true;
            // Barrier: once Disconnected is queued, no subsequent Messages may be pushed after it.
            self.to_server_events
                .push_back(DirectedEvent::Disconnected(reason));
        }
    }

    fn enqueue_client_disconnect(&mut self, reason: DisconnectReason) {
        self.client_open = false;
        if !self.client_disconnect_queued {
            self.client_disconnect_queued = true;
            self.to_client_events
                .push_back(DirectedEvent::Disconnected(reason));
        }
    }

    fn can_reap(&self, server_alive: bool) -> bool {
        let server_done =
            !server_alive || (self.server_disconnect_delivered && self.to_server_events.is_empty());
        let client_done = self.client_dropped
            || (self.client_disconnect_delivered && self.to_client_events.is_empty());
        !self.server_open && !self.client_open && server_done && client_done
    }

    fn record_to_client_enqueue(&mut self, lane: Lane, bytes: usize) {
        self.pending_to_client_msgs = self.pending_to_client_msgs.saturating_add(1);
        if let Some(lt) = self.server_telemetry.lanes.get_mut(lane.index()) {
            lt.queued_messages = lt.queued_messages.saturating_add(1);
            lt.queued_bytes = lt.queued_bytes.saturating_add(bytes);
            lt.software_retransmits = 0;
        }
    }

    fn record_to_client_dequeue(&mut self, lane: Lane, bytes: usize) {
        self.pending_to_client_msgs = self.pending_to_client_msgs.saturating_sub(1);
        if let Some(lt) = self.server_telemetry.lanes.get_mut(lane.index()) {
            lt.queued_messages = lt.queued_messages.saturating_sub(1);
            lt.queued_bytes = lt.queued_bytes.saturating_sub(bytes);
        }
    }

    fn clear_to_client_lane_queues(&mut self) {
        self.pending_to_client_msgs = 0;
        for lt in &mut self.server_telemetry.lanes {
            lt.queued_messages = 0;
            lt.queued_bytes = 0;
        }
    }

    fn record_to_server_enqueue(&mut self, lane: Lane, bytes: usize) {
        self.pending_to_server_msgs = self.pending_to_server_msgs.saturating_add(1);
        if let Some(lt) = self.client_telemetry.lanes.get_mut(lane.index()) {
            lt.queued_messages = lt.queued_messages.saturating_add(1);
            lt.queued_bytes = lt.queued_bytes.saturating_add(bytes);
            lt.software_retransmits = 0;
        }
    }

    fn record_to_server_dequeue(&mut self, lane: Lane, bytes: usize) {
        self.pending_to_server_msgs = self.pending_to_server_msgs.saturating_sub(1);
        if let Some(lt) = self.client_telemetry.lanes.get_mut(lane.index()) {
            lt.queued_messages = lt.queued_messages.saturating_sub(1);
            lt.queued_bytes = lt.queued_bytes.saturating_sub(bytes);
        }
    }

    fn clear_to_server_lane_queues(&mut self) {
        self.pending_to_server_msgs = 0;
        for lt in &mut self.client_telemetry.lanes {
            lt.queued_messages = 0;
            lt.queued_bytes = 0;
        }
    }
}

struct InMemoryHub {
    config: InMemoryConfig,
    id_alloc: SessionIdAllocator,
    server_alive: bool,
    poll_cursor: usize,
    sessions: BTreeMap<SessionId, InMemorySession>,
    poll_ids_scratch: Vec<SessionId>,
}

impl InMemoryHub {
    fn capabilities_for(&self, limits: PayloadLimits) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: if limits.max_unreliable_payload == 0 {
                UnreliableCapability::Unsupported
            } else {
                UnreliableCapability::Datagram
            },
            bulk: BulkCapability::IndependentStreams,
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
            max_reliable_message: limits.max_reliable_message,
            encrypted: true,
            native_telemetry: true,
        }
    }

    fn live_session_count(&self) -> usize {
        self.sessions.values().filter(|s| s.is_live()).count()
    }

    fn max_retained_sessions(&self) -> usize {
        self.config.max_sessions.saturating_mul(4).max(16)
    }

    fn alloc_session_id(&mut self) -> SessionId {
        let sessions = &self.sessions;
        self.id_alloc
            .alloc_unused(|idx| sessions.keys().any(|s| s.index == idx))
            .unwrap_or_else(|| self.id_alloc.alloc())
    }

    fn validate_send_limits(
        limits: PayloadLimits,
        message: OutboundMessage,
    ) -> Result<OutboundMessage, RejectedMessage> {
        if message.lane == Lane::UnreliableFast && limits.max_unreliable_payload == 0 {
            return Err(RejectedMessage {
                error: SendError::UnsupportedLane,
                message,
            });
        }
        let max_len = match message.lane {
            Lane::UnreliableFast => limits.max_unreliable_payload,
            Lane::ReliableBulk | Lane::ReliableOrdered => limits.max_reliable_message,
        };
        if message.payload.len() > max_len {
            return Err(RejectedMessage {
                error: SendError::TooLarge {
                    actual: message.payload.len(),
                    maximum: max_len,
                },
                message,
            });
        }
        Ok(message)
    }

    fn reap_closed(&mut self) {
        let server_alive = self.server_alive;
        self.sessions.retain(|_, s| !s.can_reap(server_alive));
    }
}

/// Server-side in-memory Listen-Server [`TransportDriver`] mountable directly inside
/// [`crate::TransportMux`] alongside remote network transports (M4.3).
pub struct InMemoryServerDriver {
    now: Timestamp,
    hub: Rc<RefCell<InMemoryHub>>,
    auth: Rc<RefCell<Box<dyn AuthHook>>>,
}

/// Handle cloned from [`InMemoryServerDriver::connector`] allowing local Host clients to attach
/// even after [`InMemoryServerDriver`] has been moved into a [`crate::TransportMux`].
///
/// Holds a [`Weak`] reference to the server's [`AuthHook`] so an [`AuthHook`] inspecting or
/// holding an [`InMemoryConnector`] can never create a strong `Rc` reference cycle.
#[derive(Clone)]
pub struct InMemoryConnector {
    hub: Rc<RefCell<InMemoryHub>>,
    auth: Weak<RefCell<Box<dyn AuthHook>>>,
}

impl InMemoryConnector {
    /// Connects a new local client directly to the owning [`InMemoryServerDriver`], validating
    /// `auth_payload` via its registered [`AuthHook`] without holding `hub` borrowed across the
    /// external callback (re-entrancy safe).
    #[must_use]
    pub fn connect_local_client(&self, auth_payload: Vec<u8>) -> InMemoryClientDriver {
        // 1. Pre-check capacity & server liveness, allocate session ID, then release hub borrow.
        let precheck = {
            let Ok(mut hub) = self.hub.try_borrow_mut() else {
                return Self::rejected_client(
                    Rc::clone(&self.hub),
                    SessionId::new(0, 1),
                    DisconnectReason::TransportFault(3),
                );
            };
            let sid = hub.alloc_session_id();
            if !hub.server_alive {
                Err((sid, DisconnectReason::TransportFault(2)))
            } else if hub.live_session_count() >= hub.config.max_sessions
                || hub.sessions.len() >= hub.max_retained_sessions()
            {
                Err((sid, DisconnectReason::TransportFault(1)))
            } else {
                Ok(sid)
            }
        };
        let session_id = match precheck {
            Ok(sid) => sid,
            Err((sid, reason)) => {
                return Self::rejected_client(Rc::clone(&self.hub), sid, reason);
            }
        };

        // 2. Invoke external AuthHook with ZERO borrow held on `hub` (prevents RefCell panic!).
        let auth_result = {
            let Some(auth_rc) = self.auth.upgrade() else {
                return Self::rejected_client(
                    Rc::clone(&self.hub),
                    session_id,
                    DisconnectReason::TransportFault(2),
                );
            };
            let Ok(mut auth) = auth_rc.try_borrow_mut() else {
                return Self::rejected_client(
                    Rc::clone(&self.hub),
                    session_id,
                    DisconnectReason::TransportFault(3),
                );
            };
            auth.authenticate(&auth_payload)
        };

        let peer_id = match auth_result {
            Ok(pid) => pid,
            Err(code) => {
                return Self::rejected_client(
                    Rc::clone(&self.hub),
                    session_id,
                    DisconnectReason::AuthRejected(code),
                );
            }
        };

        // 3. Re-borrow hub, re-verify server liveness & capacity, and commit session atomically.
        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return Self::rejected_client(
                Rc::clone(&self.hub),
                session_id,
                DisconnectReason::TransportFault(3),
            );
        };
        if !hub.server_alive {
            return Self::rejected_client(
                Rc::clone(&self.hub),
                session_id,
                DisconnectReason::TransportFault(2),
            );
        }
        if hub.live_session_count() >= hub.config.max_sessions
            || hub.sessions.len() >= hub.max_retained_sessions()
        {
            return Self::rejected_client(
                Rc::clone(&self.hub),
                session_id,
                DisconnectReason::TransportFault(1),
            );
        }

        let limits = hub.config.limits;
        let caps = hub.capabilities_for(limits);
        let mut sess = InMemorySession::new(peer_id, limits);
        sess.to_client_events.push_back(DirectedEvent::Connected {
            peer_id: None,
            capabilities: caps,
            limits,
        });
        sess.to_server_events
            .push_back(DirectedEvent::Connecting(auth_payload));
        sess.to_server_events.push_back(DirectedEvent::Connected {
            peer_id: Some(peer_id),
            capabilities: caps,
            limits,
        });
        hub.sessions.insert(session_id, sess);

        InMemoryClientDriver {
            hub: Rc::clone(&self.hub),
            session_id,
            rejected_events: VecDeque::new(),
            now: Timestamp::ZERO,
            admitted: true,
        }
    }

    fn rejected_client(
        hub: Rc<RefCell<InMemoryHub>>,
        session_id: SessionId,
        reason: DisconnectReason,
    ) -> InMemoryClientDriver {
        let mut rejected_events = VecDeque::new();
        rejected_events.push_back(TransportEvent::Disconnected {
            session: session_id,
            reason,
        });
        InMemoryClientDriver {
            hub,
            session_id,
            rejected_events,
            now: Timestamp::ZERO,
            admitted: false,
        }
    }

    /// Updates dynamic [`PayloadLimits`] for an active local session (bumps `revision` and emits
    /// `TransportEvent::PayloadLimitsChanged` to both endpoints).
    pub fn set_payload_limits(&self, session: SessionId, mut new_limits: PayloadLimits) -> bool {
        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return false;
        };
        let Some(sess) = hub.sessions.get_mut(&session) else {
            return false;
        };
        if !sess.is_live() {
            return false;
        }
        new_limits.revision = sess
            .limits
            .revision
            .saturating_add(1)
            .max(new_limits.revision);
        sess.limits = new_limits;
        sess.to_client_events
            .push_back(DirectedEvent::PayloadLimitsChanged(new_limits));
        sess.to_server_events
            .push_back(DirectedEvent::PayloadLimitsChanged(new_limits));
        true
    }

    /// Returns the authenticated [`PeerId`] assigned by [`AuthHook`] for an active local session.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        let hub = self.hub.try_borrow().ok()?;
        hub.sessions
            .get(&session)
            .filter(|s| s.is_live())
            .map(|s| s.peer_id)
    }
}

impl InMemoryServerDriver {
    /// Creates a new in-memory Listen-Server driver enforcing `config` and `auth`.
    #[must_use]
    pub fn new(config: InMemoryConfig, auth: impl AuthHook + 'static) -> Self {
        Self {
            now: Timestamp::ZERO,
            hub: Rc::new(RefCell::new(InMemoryHub {
                config,
                id_alloc: SessionIdAllocator::new(),
                server_alive: true,
                poll_cursor: 0,
                sessions: BTreeMap::new(),
                poll_ids_scratch: Vec::new(),
            })),
            auth: Rc::new(RefCell::new(Box::new(auth))),
        }
    }

    /// Returns a lightweight cloneable [`InMemoryConnector`] usable after moving this driver into
    /// a [`crate::TransportMux`].
    #[must_use]
    pub fn connector(&self) -> InMemoryConnector {
        InMemoryConnector {
            hub: Rc::clone(&self.hub),
            auth: Rc::downgrade(&self.auth),
        }
    }

    /// Connects a local client directly (convenience wrapper around [`InMemoryConnector::connect_local_client`]).
    #[must_use]
    pub fn connect_local_client(&self, auth_payload: Vec<u8>) -> InMemoryClientDriver {
        self.connector().connect_local_client(auth_payload)
    }

    /// Returns the authenticated [`PeerId`] assigned by [`AuthHook`] for an active local session.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.connector().peer_id(session)
    }

    /// Updates dynamic [`PayloadLimits`] for an active local session.
    pub fn set_payload_limits(&self, session: SessionId, new_limits: PayloadLimits) -> bool {
        self.connector().set_payload_limits(session, new_limits)
    }
}

impl Drop for InMemoryServerDriver {
    fn drop(&mut self) {
        if let Ok(mut hub) = self.hub.try_borrow_mut() {
            hub.server_alive = false;
            for sess in hub.sessions.values_mut() {
                sess.server_open = false;
                sess.enqueue_client_disconnect(DisconnectReason::RemoteClose(0));
            }
            hub.reap_closed();
        }
    }
}

impl TransportDriver for InMemoryServerDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.now = self.now.max(now);
        let now = self.now;
        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return PollOutcome::default();
        };
        let mut session_ids = core::mem::take(&mut hub.poll_ids_scratch);
        session_ids.clear();
        session_ids.extend(hub.sessions.keys().copied());
        let count = session_ids.len();
        if count == 0 {
            hub.poll_ids_scratch = session_ids;
            return PollOutcome::default();
        }

        let mut tracker = PollBudgetTracker::new(budget);
        let mut has_pending_work = false;
        let start = hub.poll_cursor % count;
        let mut next_cursor = (start + 1) % count;
        let mut first_byte_blocked: Option<usize> = None;

        // Round-robin fair polling across sessions: each session pops 1 event per round;
        // if a session's front event exceeds remaining byte budget, skip it cleanly and continue
        // serving sibling sessions so one large payload never starves other clients (`TD-07`).
        let mut made_progress = true;
        while made_progress && !tracker.events_exhausted() {
            made_progress = false;
            for offset in 0..count {
                let idx = (start + offset) % count;
                let Some(&sid) = session_ids.get(idx) else {
                    continue;
                };
                let Some(sess) = hub.sessions.get_mut(&sid) else {
                    continue;
                };
                sess.server_telemetry.sampled_at = now;
                let Some(front) = sess.to_server_events.front() else {
                    continue;
                };
                let cost = front.byte_cost();
                match tracker.try_consume(cost) {
                    PollBudgetDecision::Accept => {}
                    PollBudgetDecision::EventsExhausted => {
                        has_pending_work = true;
                        next_cursor = idx;
                        made_progress = false;
                        break;
                    }
                    PollBudgetDecision::BytesExhausted => {
                        has_pending_work = true;
                        if first_byte_blocked.is_none() {
                            first_byte_blocked = Some(idx);
                        }
                        continue;
                    }
                    PollBudgetDecision::OversizedForBudget { .. } => {
                        has_pending_work = true;
                        continue;
                    }
                }
                if let Some(ev) = sess.to_server_events.pop_front() {
                    made_progress = true;
                    next_cursor = (idx + 1) % count;
                    match ev {
                        DirectedEvent::Connecting(auth_payload) => {
                            events.push(TransportEvent::Connecting {
                                session: sid,
                                auth_payload,
                            });
                        }
                        DirectedEvent::Connected {
                            peer_id,
                            capabilities,
                            limits,
                        } => {
                            events.push(TransportEvent::Connected {
                                session: sid,
                                peer_id,
                                capabilities,
                                limits,
                            });
                        }
                        DirectedEvent::PayloadLimitsChanged(limits) => {
                            events.push(TransportEvent::PayloadLimitsChanged {
                                session: sid,
                                limits,
                            });
                        }
                        DirectedEvent::Message { lane, payload } => {
                            let len = payload.len();
                            sess.record_to_server_dequeue(lane, len);
                            sess.server_telemetry.rx_bytes =
                                sess.server_telemetry.rx_bytes.saturating_add(len as u64);
                            events.push(TransportEvent::Message(InboundMessage {
                                session: sid,
                                lane,
                                received_at: now,
                                payload,
                            }));
                        }
                        DirectedEvent::Disconnected(reason) => {
                            sess.server_disconnect_delivered = true;
                            sess.to_server_events.clear();
                            sess.clear_to_server_lane_queues();
                            events.push(TransportEvent::Disconnected {
                                session: sid,
                                reason,
                            });
                        }
                    }
                }
            }
        }

        if !has_pending_work {
            has_pending_work = hub
                .sessions
                .values()
                .any(|s| !s.to_server_events.is_empty());
        }
        hub.poll_cursor = first_byte_blocked.unwrap_or(next_cursor);
        hub.poll_ids_scratch = session_ids;
        hub.reap_closed();

        PollOutcome {
            next_wakeup: None,
            has_pending_work,
            blocked_event_min_bytes: tracker.blocked_event_min_bytes(),
        }
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        };
        let max_pending = hub.config.max_pending_messages;
        let Some(sess) = hub.sessions.get_mut(&session) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        if !sess.is_live() || sess.client_disconnect_queued {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        let message = InMemoryHub::validate_send_limits(sess.limits, message)?;
        if message.lane == Lane::UnreliableFast && message.is_expired(self.now) {
            let drops = &mut sess.server_telemetry.application_drops;
            *drops = drops.saturating_add(1);
            return Ok(());
        }
        if sess.pending_to_client_msgs >= max_pending {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        let len = message.payload.len();
        sess.server_telemetry.tx_bytes = sess.server_telemetry.tx_bytes.saturating_add(len as u64);
        sess.record_to_client_enqueue(message.lane, len);
        sess.to_client_events.push_back(DirectedEvent::Message {
            lane: message.lane,
            payload: message.payload,
        });
        Ok(())
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        let hub = self.hub.try_borrow().ok()?;
        let sess = hub.sessions.get(&session)?;
        if !sess.server_open {
            return None;
        }
        Some(hub.capabilities_for(sess.limits))
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        let hub = self.hub.try_borrow().ok()?;
        let sess = hub.sessions.get(&session)?;
        if !sess.server_open {
            return None;
        }
        Some(sess.limits)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        let hub = self.hub.try_borrow().ok()?;
        hub.sessions
            .get(&session)
            .filter(|s| s.server_open)
            .map(|s| s.server_telemetry)
    }

    fn flush(&mut self, now: Timestamp) {
        self.now = self.now.max(now);
        let now = self.now;
        if let Ok(mut hub) = self.hub.try_borrow_mut() {
            for sess in hub.sessions.values_mut() {
                sess.server_telemetry.sampled_at = now;
            }
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return;
        };
        if let Some(sess) = hub.sessions.get_mut(&session) {
            let peer_reason = match reason {
                DisconnectReason::LocalClose(code) => DisconnectReason::RemoteClose(code),
                other => other,
            };
            sess.enqueue_server_disconnect(reason);
            sess.enqueue_client_disconnect(peer_reason);
        }
    }
}

/// Local Host client-side [`TransportDriver`] paired with an [`InMemoryServerDriver`] (M4.3).
pub struct InMemoryClientDriver {
    hub: Rc<RefCell<InMemoryHub>>,
    session_id: SessionId,
    rejected_events: VecDeque<TransportEvent>,
    now: Timestamp,
    admitted: bool,
}

impl InMemoryClientDriver {
    /// Session handle assigned to this local client.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }
}

impl Drop for InMemoryClientDriver {
    fn drop(&mut self) {
        if !self.admitted {
            return;
        }
        if let Ok(mut hub) = self.hub.try_borrow_mut() {
            if let Some(sess) = hub.sessions.get_mut(&self.session_id) {
                sess.client_dropped = true;
                sess.client_open = false;
                sess.enqueue_server_disconnect(DisconnectReason::RemoteClose(0));
            }
            hub.reap_closed();
        }
    }
}

impl TransportDriver for InMemoryClientDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.now = self.now.max(now);
        let now = self.now;
        let mut tracker = PollBudgetTracker::new(budget);
        let mut has_pending_work = false;

        if !self.admitted {
            while let Some(ev) = self.rejected_events.pop_front() {
                if !matches!(tracker.try_consume(0), PollBudgetDecision::Accept) {
                    self.rejected_events.push_front(ev);
                    has_pending_work = true;
                    break;
                }
                events.push(ev);
            }
            return PollOutcome {
                next_wakeup: None,
                has_pending_work,
                blocked_event_min_bytes: tracker.blocked_event_min_bytes(),
            };
        }

        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return PollOutcome::default();
        };
        if let Some(sess) = hub.sessions.get_mut(&self.session_id) {
            sess.client_telemetry.sampled_at = now;
            while let Some(front) = sess.to_client_events.front() {
                let cost = front.byte_cost();
                if !matches!(tracker.try_consume(cost), PollBudgetDecision::Accept) {
                    has_pending_work = true;
                    break;
                }
                if let Some(ev) = sess.to_client_events.pop_front() {
                    match ev {
                        DirectedEvent::Connected {
                            peer_id,
                            capabilities,
                            limits,
                        } => {
                            events.push(TransportEvent::Connected {
                                session: self.session_id,
                                peer_id,
                                capabilities,
                                limits,
                            });
                        }
                        DirectedEvent::PayloadLimitsChanged(limits) => {
                            events.push(TransportEvent::PayloadLimitsChanged {
                                session: self.session_id,
                                limits,
                            });
                        }
                        DirectedEvent::Message { lane, payload } => {
                            let len = payload.len();
                            sess.record_to_client_dequeue(lane, len);
                            sess.client_telemetry.rx_bytes =
                                sess.client_telemetry.rx_bytes.saturating_add(len as u64);
                            events.push(TransportEvent::Message(InboundMessage {
                                session: self.session_id,
                                lane,
                                received_at: now,
                                payload,
                            }));
                        }
                        DirectedEvent::Disconnected(reason) => {
                            sess.client_disconnect_delivered = true;
                            sess.to_client_events.clear();
                            sess.clear_to_client_lane_queues();
                            events.push(TransportEvent::Disconnected {
                                session: self.session_id,
                                reason,
                            });
                            break;
                        }
                        DirectedEvent::Connecting(_) => {}
                    }
                }
            }
        }
        hub.reap_closed();

        PollOutcome {
            next_wakeup: None,
            has_pending_work,
            blocked_event_min_bytes: tracker.blocked_event_min_bytes(),
        }
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        if !self.admitted || session != self.session_id {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        };
        let max_pending = hub.config.max_pending_messages;
        let Some(sess) = hub.sessions.get_mut(&session) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        if !sess.is_live() || sess.server_disconnect_queued {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        let message = InMemoryHub::validate_send_limits(sess.limits, message)?;
        if message.lane == Lane::UnreliableFast && message.is_expired(self.now) {
            let drops = &mut sess.client_telemetry.application_drops;
            *drops = drops.saturating_add(1);
            return Ok(());
        }
        if sess.pending_to_server_msgs >= max_pending {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        let len = message.payload.len();
        sess.client_telemetry.tx_bytes = sess.client_telemetry.tx_bytes.saturating_add(len as u64);
        sess.record_to_server_enqueue(message.lane, len);
        sess.to_server_events.push_back(DirectedEvent::Message {
            lane: message.lane,
            payload: message.payload,
        });
        Ok(())
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        if !self.admitted || session != self.session_id {
            return None;
        }
        let hub = self.hub.try_borrow().ok()?;
        let sess = hub.sessions.get(&session)?;
        if !sess.client_open {
            return None;
        }
        Some(hub.capabilities_for(sess.limits))
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        if !self.admitted || session != self.session_id {
            return None;
        }
        let hub = self.hub.try_borrow().ok()?;
        let sess = hub.sessions.get(&session)?;
        if !sess.client_open {
            return None;
        }
        Some(sess.limits)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        if !self.admitted || session != self.session_id {
            return None;
        }
        let hub = self.hub.try_borrow().ok()?;
        hub.sessions
            .get(&session)
            .filter(|s| s.client_open)
            .map(|s| s.client_telemetry)
    }

    fn flush(&mut self, now: Timestamp) {
        self.now = self.now.max(now);
        let now = self.now;
        if !self.admitted {
            return;
        }
        if let Ok(mut hub) = self.hub.try_borrow_mut()
            && let Some(sess) = hub.sessions.get_mut(&self.session_id)
        {
            sess.client_telemetry.sampled_at = now;
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if !self.admitted || session != self.session_id {
            return;
        }
        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return;
        };
        if let Some(sess) = hub.sessions.get_mut(&session) {
            let peer_reason = match reason {
                DisconnectReason::LocalClose(code) => DisconnectReason::RemoteClose(code),
                other => other,
            };
            sess.enqueue_client_disconnect(reason);
            sess.enqueue_server_disconnect(peer_reason);
        }
    }
}
