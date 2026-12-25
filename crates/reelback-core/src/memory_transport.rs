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
    PayloadLimits, PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner, SendError,
    TransportCapabilities, TransportDriver, TransportEvent, TransportTelemetry,
    UnreliableCapability,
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

    fn is_message(&self) -> bool {
        matches!(self, Self::Message { .. })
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

    fn sync_lane_queues(&mut self) {
        let mut s_cnt = [0usize; 3];
        let mut s_bytes = [0usize; 3];
        for ev in &self.to_client_events {
            if let DirectedEvent::Message { lane, payload } = ev {
                let i = lane.index();
                if let Some(c) = s_cnt.get_mut(i) {
                    *c += 1;
                }
                if let Some(b) = s_bytes.get_mut(i) {
                    *b = b.saturating_add(payload.len());
                }
            }
        }
        for i in 0..3 {
            if let (Some(lt), Some(&c), Some(&b)) = (
                self.server_telemetry.lanes.get_mut(i),
                s_cnt.get(i),
                s_bytes.get(i),
            ) {
                lt.queued_messages = c;
                lt.queued_bytes = b;
                lt.software_retransmits = 0;
            }
        }

        let mut c_cnt = [0usize; 3];
        let mut c_bytes = [0usize; 3];
        for ev in &self.to_server_events {
            if let DirectedEvent::Message { lane, payload } = ev {
                let i = lane.index();
                if let Some(c) = c_cnt.get_mut(i) {
                    *c += 1;
                }
                if let Some(b) = c_bytes.get_mut(i) {
                    *b = b.saturating_add(payload.len());
                }
            }
        }
        for i in 0..3 {
            if let (Some(lt), Some(&c), Some(&b)) = (
                self.client_telemetry.lanes.get_mut(i),
                c_cnt.get(i),
                c_bytes.get(i),
            ) {
                lt.queued_messages = c;
                lt.queued_bytes = b;
                lt.software_retransmits = 0;
            }
        }
    }
}

struct InMemoryHub {
    config: InMemoryConfig,
    next_session_index: u32,
    next_session_gen: u32,
    server_alive: bool,
    poll_cursor: usize,
    sessions: BTreeMap<SessionId, InMemorySession>,
}

impl InMemoryHub {
    fn capabilities_for(&self, limits: PayloadLimits) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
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

    fn alloc_session_id(&mut self) -> SessionId {
        let mut idx = self.next_session_index.max(1);
        while self.sessions.keys().any(|s| s.index == idx) {
            idx = idx.wrapping_add(1).max(1);
        }
        self.next_session_index = idx.wrapping_add(1).max(1);
        let gen_val = self.next_session_gen.max(1);
        self.next_session_gen = gen_val.wrapping_add(1).max(1);
        SessionId::new(idx, gen_val)
    }

    fn validate_send_limits(
        limits: PayloadLimits,
        message: OutboundMessage,
    ) -> Result<OutboundMessage, RejectedMessage> {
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
            } else if hub.live_session_count() >= hub.config.max_sessions {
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
        if hub.live_session_count() >= hub.config.max_sessions {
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
            capabilities: caps,
            limits,
        });
        sess.to_server_events
            .push_back(DirectedEvent::Connecting(auth_payload));
        sess.to_server_events.push_back(DirectedEvent::Connected {
            capabilities: caps,
            limits,
        });
        hub.sessions.insert(session_id, sess);

        InMemoryClientDriver {
            hub: Rc::clone(&self.hub),
            session_id,
            rejected_events: VecDeque::new(),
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
            hub: Rc::new(RefCell::new(InMemoryHub {
                config,
                next_session_index: 1,
                next_session_gen: 1,
                server_alive: true,
                poll_cursor: 0,
                sessions: BTreeMap::new(),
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
        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return PollOutcome::default();
        };
        let session_ids: Vec<SessionId> = hub.sessions.keys().copied().collect();
        let count = session_ids.len();
        if count == 0 {
            return PollOutcome::default();
        }

        let mut emitted_events = 0usize;
        let mut emitted_bytes = 0usize;
        let mut has_pending_work = false;
        let start = hub.poll_cursor % count;
        let mut next_cursor = (start + 1) % count;

        // Round-robin fair polling across sessions: each session pops 1 event per round so
        // no busy session can starve higher-ID sessions under tight `PollBudget`.
        let mut made_progress = true;
        while made_progress {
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
                if emitted_events >= budget.max_events
                    || (cost > 0 && emitted_bytes.saturating_add(cost) > budget.max_bytes)
                {
                    has_pending_work = true;
                    next_cursor = idx;
                    made_progress = false;
                    break;
                }
                if let Some(ev) = sess.to_server_events.pop_front() {
                    made_progress = true;
                    emitted_events += 1;
                    emitted_bytes = emitted_bytes.saturating_add(cost);
                    next_cursor = (idx + 1) % count;
                    match ev {
                        DirectedEvent::Connecting(auth_payload) => {
                            events.push(TransportEvent::Connecting {
                                session: sid,
                                auth_payload,
                            });
                        }
                        DirectedEvent::Connected {
                            capabilities,
                            limits,
                        } => {
                            events.push(TransportEvent::Connected {
                                session: sid,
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
                            sess.pending_to_server_msgs =
                                sess.pending_to_server_msgs.saturating_sub(1);
                            sess.server_telemetry.rx_bytes = sess
                                .server_telemetry
                                .rx_bytes
                                .saturating_add(payload.len() as u64);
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
                            sess.pending_to_server_msgs = 0;
                            events.push(TransportEvent::Disconnected {
                                session: sid,
                                reason,
                            });
                        }
                    }
                    sess.sync_lane_queues();
                }
            }
        }

        if !has_pending_work {
            has_pending_work = hub
                .sessions
                .values()
                .any(|s| !s.to_server_events.is_empty());
        }
        hub.poll_cursor = next_cursor;
        hub.reap_closed();

        PollOutcome {
            next_wakeup: None,
            has_pending_work,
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
        if sess.pending_to_client_msgs >= max_pending {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        sess.server_telemetry.tx_bytes = sess
            .server_telemetry
            .tx_bytes
            .saturating_add(message.payload.len() as u64);
        sess.pending_to_client_msgs += 1;
        sess.to_client_events.push_back(DirectedEvent::Message {
            lane: message.lane,
            payload: message.payload,
        });
        sess.sync_lane_queues();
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
        let mut emitted_events = 0usize;
        let mut emitted_bytes = 0usize;
        let mut has_pending_work = false;

        if !self.admitted {
            while let Some(ev) = self.rejected_events.pop_front() {
                if emitted_events >= budget.max_events {
                    self.rejected_events.push_front(ev);
                    has_pending_work = true;
                    break;
                }
                emitted_events += 1;
                events.push(ev);
            }
            return PollOutcome {
                next_wakeup: None,
                has_pending_work,
            };
        }

        let Ok(mut hub) = self.hub.try_borrow_mut() else {
            return PollOutcome::default();
        };
        if let Some(sess) = hub.sessions.get_mut(&self.session_id) {
            sess.client_telemetry.sampled_at = now;
            while let Some(front) = sess.to_client_events.front() {
                let cost = front.byte_cost();
                if emitted_events >= budget.max_events
                    || (cost > 0 && emitted_bytes.saturating_add(cost) > budget.max_bytes)
                {
                    has_pending_work = true;
                    break;
                }
                if let Some(ev) = sess.to_client_events.pop_front() {
                    emitted_events += 1;
                    emitted_bytes = emitted_bytes.saturating_add(cost);
                    let was_msg = ev.is_message();
                    match ev {
                        DirectedEvent::Connected {
                            capabilities,
                            limits,
                        } => {
                            events.push(TransportEvent::Connected {
                                session: self.session_id,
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
                            if was_msg {
                                sess.pending_to_client_msgs =
                                    sess.pending_to_client_msgs.saturating_sub(1);
                            }
                            sess.client_telemetry.rx_bytes = sess
                                .client_telemetry
                                .rx_bytes
                                .saturating_add(payload.len() as u64);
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
                            sess.pending_to_client_msgs = 0;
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
            sess.sync_lane_queues();
        }
        hub.reap_closed();

        PollOutcome {
            next_wakeup: None,
            has_pending_work,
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
        if sess.pending_to_server_msgs >= max_pending {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        sess.client_telemetry.tx_bytes = sess
            .client_telemetry
            .tx_bytes
            .saturating_add(message.payload.len() as u64);
        sess.pending_to_server_msgs += 1;
        sess.to_server_events.push_back(DirectedEvent::Message {
            lane: message.lane,
            payload: message.payload,
        });
        sess.sync_lane_queues();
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
