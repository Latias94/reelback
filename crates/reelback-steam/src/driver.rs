//! Sans-IO Valve GameNetworkingSockets transport (ADR-0003).

use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use core::fmt;

use reelback_core::{
    AuthHook, BoundedEventQueue, BulkCapability, DisconnectReason, EarlyFrameBuffer,
    InboundMessage, IngressError, Lane, LaneTelemetry, OutboundMessage, OutboundSendDisposition,
    PayloadLimits, PeerId, PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner, SendError,
    SessionId, SessionIdAllocator, Timestamp, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry, UnreliableCapability, validate_outbound_send,
};

use crate::protocol::{
    GNS_DATA_FRAME_OVERHEAD, HandshakeResponse, MAX_STEAM_TICKET_BYTES, decode_data_frame,
    decode_handshake_request, decode_handshake_response, encode_data_frame, encode_handshake_ok,
    encode_handshake_reject, encode_handshake_request,
};

/// Retry wakeup cadence (`5 ms`) when handshake send encounters transient `BufferFull`.
const HANDSHAKE_RETRY_WAKEUP_US: u64 = 5_000;
/// Leading wire tag identifying application data frames (`protocol::TAG_DATA`).
const WIRE_TAG_DATA: u8 = 0x10;

/// Opaque Valve `HSteamNetConnection` handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GnsConnHandle(pub u32);

/// Valve `k_nSteamNetworkingSend_*` bitflags mapped per semantic lane (`steamnetworkingtypes.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnsSendFlags(pub u32);

impl GnsSendFlags {
    /// `k_nSteamNetworkingSend_UnreliableNoDelay = Unreliable (0) | NoNagle (1) | NoDelay (4) = 0x05`.
    pub const UNRELIABLE_NO_DELAY: Self = Self(0x05);
    /// `k_nSteamNetworkingSend_Reliable = 0x08` (`Lane::ReliableBulk`).
    pub const RELIABLE: Self = Self(0x08);
    /// `k_nSteamNetworkingSend_ReliableNoNagle = Reliable (8) | NoNagle (1) = 0x09` (`Lane::ReliableOrdered`).
    pub const RELIABLE_NO_NAGLE: Self = Self(0x09);
}

/// GNS lane scheduling specification configured via `ConfigureConnectionLanes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnsLaneSpec {
    /// GNS lane index (`0` = Ordered control / Fast datagrams, `1` = ReliableBulk).
    pub lane_idx: u16,
    /// Valve priority (lower numeric value = higher priority).
    pub priority: i32,
    /// Relative scheduling weight among equal-priority lanes.
    pub weight: u16,
}

/// Telemetry snapshot mirroring `SteamNetConnectionRealTimeStatus_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GnsQuickStatus {
    /// Native smoothed ping in milliseconds (`None` if unavailable).
    pub ping_ms: Option<u32>,
    /// Recent packet loss in parts-per-million (`0..=1_000_000`).
    pub packet_loss_ppm: Option<u32>,
    /// Unacked reliable bytes currently in flight across the GNS connection.
    pub pending_reliable_bytes: usize,
    /// Unsent unreliable bytes buffered inside GNS.
    pub pending_unreliable_bytes: usize,
    /// Dynamic wire-level max unreliable message size reported by GNS (before Reelback's 2-byte
    /// data-frame header overhead).
    pub max_unreliable_payload: Option<usize>,
}

/// Error returned by [`GnsSocketBackend::send_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GnsSendError {
    /// GNS send buffer full (`k_EResultLimitExceeded`).
    BufferFull,
    /// Handle is closed or invalid.
    NotConnected,
    /// Message exceeded GNS send ceiling.
    TooLarge,
}

/// Inbound event yielded by [`GnsSocketBackend::poll_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GnsInboundFrame {
    /// New GNS connection established at transport level (ready for Reelback `AuthHook` handshake).
    Connected {
        /// GNS connection handle.
        handle: GnsConnHandle,
        /// `true` for server-accepted inbound peers, `false` for locally initiated client dials.
        inbound: bool,
    },
    /// Inbound GNS message payload delivered on `gns_lane`.
    Message {
        /// Sender GNS connection handle.
        handle: GnsConnHandle,
        /// GNS lane index (`0` = Ordered/Fast/Handshake, `1` = ReliableBulk).
        gns_lane: u16,
        /// Raw message bytes.
        payload: Vec<u8>,
    },
    /// GNS connection closed or timed out.
    Closed {
        /// Closed handle.
        handle: GnsConnHandle,
        /// Close reason code.
        reason: DisconnectReason,
    },
}

/// Thin bridge trait implemented by hosts over `steamworks-rs` or `GameNetworkingSockets`.
/// The backend owns unreported connections. Returning Connected transfers exclusive
/// close responsibility to the driver until Closed or close_connection. In particular,
/// close_connection with linger=false must release the handle without waiting for I/O.
pub trait GnsSocketBackend {
    /// True while draining a terminal callback with a native handle that is no longer writable.
    fn close_pending(&self, _handle: GnsConnHandle) -> bool {
        false
    }

    /// Configures GNS native lane scheduling (`ConfigureConnectionLanes`) on a new connection.
    fn configure_lanes(
        &mut self,
        handle: GnsConnHandle,
        lanes: &[GnsLaneSpec],
    ) -> Result<(), GnsSendError>;
    /// Sends one raw frame on `gns_lane` with `flags`.
    fn send_message(
        &mut self,
        handle: GnsConnHandle,
        gns_lane: u16,
        flags: GnsSendFlags,
        payload: &[u8],
    ) -> Result<(), GnsSendError>;
    /// Polls pending GNS connection/message events into `out` up to `max_events`.
    /// Direct backends implement this. Hosts wrapped in [crate::SteamworksGnsBackend]
    /// supply per-connection reads via [Self::receive_message] instead.
    fn poll_events(&mut self, _out: &mut Vec<GnsInboundFrame>, _max_events: usize) {}
    /// Pull a single owned native message for the Steamworks callback bridge.
    /// Copy bytes before releasing the SDK message.
    fn receive_message(&mut self, _handle: GnsConnHandle) -> Option<(u16, Vec<u8>)> {
        None
    }
    /// Queries native GNS real-time connection status (`GetConnectionRealTimeStatus`).
    fn quick_status(&self, handle: GnsConnHandle) -> Option<GnsQuickStatus>;
    /// Flushes queued GNS messages (`FlushMessagesOnConnection`).
    fn flush_connection(&mut self, handle: GnsConnHandle);
    /// Closes a GNS connection (`CloseConnection(handle, code, debug, bEnableLinger)`).
    ///
    /// When `linger` is `true`, GNS attempts to flush pending reliable control frames (such as
    /// `HandshakeReject`) before terminating the connection.
    fn close_connection(&mut self, handle: GnsConnHandle, code: u16, linger: bool);
}

/// Configuration for [`GnsTransportDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnsConfig {
    /// Maximum single reliable message byte length (default `256 KiB`).
    pub max_reliable_message: usize,
    /// Maximum single unreliable fast payload byte length (default `1200`).
    pub max_unreliable_payload: usize,
    /// Preferred bulk chunk size advertised in [`PayloadLimits`].
    pub preferred_bulk_chunk: usize,
    /// Maximum concurrent active + handshaking sessions (default `128`).
    pub max_sessions: usize,
    /// Handshake completion timeout in microseconds (default `10_000_000` = 10 s).
    pub handshake_timeout_us: u64,
    /// Shared data-event budget and backend work limit per poll (minimum four).
    /// Multi-session mode caps each peer at half the slots, rounded up.
    /// Reliable overflow closes that peer with TransportFault(13).
    /// Connection and terminal callbacks have independent reserved credits.
    pub max_pending_events: usize,
}

impl Default for GnsConfig {
    fn default() -> Self {
        Self {
            max_reliable_message: 256 * 1024,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 16 * 1024,
            max_sessions: 128,
            handshake_timeout_us: 10_000_000,
            max_pending_events: 4096,
        }
    }
}

impl GnsConfig {
    fn peer_quota(self) -> usize {
        if self.max_sessions == 1 {
            self.max_pending_events
        } else {
            self.max_pending_events.div_ceil(2)
        }
    }

    fn event_queue(self) -> BoundedEventQueue {
        // Each live peer owns one Connected and one terminal credit. Bound
        // additional terminals from churn and failed dials independently.
        let controls = self
            .max_sessions
            .saturating_mul(2)
            .saturating_add(self.max_pending_events);
        BoundedEventQueue::new(self.max_pending_events, self.peer_quota(), controls)
    }
}

/// Errors returned when constructing [`GnsTransportDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GnsError {
    /// Invalid configuration or oversized auth ticket.
    InvalidConfig(&'static str),
}

impl fmt::Display for GnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid GNS config: {msg}"),
        }
    }
}

struct PendingGnsAccept {
    peer_id: PeerId,
    neg_rel: usize,
    neg_unrel: usize,
    ok_frame: Vec<u8>,
}

enum PeerLifecycle {
    Handshaking {
        created_at: Timestamp,
        client_handshake_sent: bool,
        early_frames: EarlyFrameBuffer<u16>,
        pending_server_accept: Option<PendingGnsAccept>,
    },
    Connected,
}

struct GnsSession {
    handle: GnsConnHandle,
    peer_id: Option<PeerId>,
    lifecycle: PeerLifecycle,
    connected_delivered: bool,
    mtu_dirty: bool,
    capabilities: TransportCapabilities,
    /// Symmetric handshake-negotiated inbound/outbound fast-lane ceiling (never shrinks inbound
    /// decoding gate below what the peer was authorized to send).
    negotiated_unreliable_ceiling: usize,
    limits: PayloadLimits,
    tx_bytes: u64,
    rx_bytes: u64,
    application_drops: u64,
}

impl GnsSession {
    // Never narrow the negotiated RX ceiling when only the local TX path shrinks.
    fn apply_wire_mtu(&mut self, wire_mtu: usize) -> bool {
        let usable = wire_mtu
            .saturating_sub(GNS_DATA_FRAME_OVERHEAD)
            .min(self.negotiated_unreliable_ceiling);
        let changed = self.limits.max_unreliable_payload != usable;
        self.limits.max_unreliable_payload = usable;
        self.capabilities.unreliable = if usable == 0 {
            UnreliableCapability::Unsupported
        } else {
            UnreliableCapability::Datagram
        };
        changed
    }

    fn negotiate(&mut self, reliable: usize, fast: usize, wire_mtu: Option<usize>) {
        self.limits.max_reliable_message = reliable;
        self.limits.preferred_bulk_chunk = self.limits.preferred_bulk_chunk.min(reliable);
        self.negotiated_unreliable_ceiling = fast;
        self.apply_wire_mtu(wire_mtu.unwrap_or(usize::MAX));
    }
}

/// Valve GameNetworkingSockets / Steamworks [`TransportDriver`] implementing ADR-0003.
pub struct GnsTransportDriver<B: GnsSocketBackend> {
    backend: B,
    config: GnsConfig,
    auth_hook: Option<Box<dyn AuthHook>>,
    client_auth_payload: Vec<u8>,
    sessions: BTreeMap<SessionId, GnsSession>,
    handle_to_session: BTreeMap<GnsConnHandle, SessionId>,
    ids: SessionIdAllocator,
    pending_events: BoundedEventQueue,
    queued_terminals: usize,
    retry_control: Option<TransportEvent>,
    raw_scratch: Vec<GnsInboundFrame>,
    replay: Option<(SessionId, EarlyFrameBuffer<u16>)>,
}

impl<B: GnsSocketBackend> GnsTransportDriver<B> {
    /// Creates a server-role GNS driver validating inbound Steam tickets via `auth`.
    pub fn new_server(
        backend: B,
        config: GnsConfig,
        auth: impl AuthHook + 'static,
    ) -> Result<Self, GnsError> {
        Self::new(backend, config, Some(Box::new(auth)), Vec::new())
    }

    /// Creates a client-role GNS driver presenting `auth_payload` (e.g. Steam Auth Session Ticket)
    /// once the underlying GNS connection opens.
    pub fn new_client(
        backend: B,
        config: GnsConfig,
        auth_payload: Vec<u8>,
    ) -> Result<Self, GnsError> {
        Self::new(backend, config, None, auth_payload)
    }

    fn new(
        backend: B,
        config: GnsConfig,
        auth_hook: Option<Box<dyn AuthHook>>,
        client_auth_payload: Vec<u8>,
    ) -> Result<Self, GnsError> {
        Self::validate_cfg(&config)?;
        if client_auth_payload.len() > MAX_STEAM_TICKET_BYTES {
            return Err(GnsError::InvalidConfig(
                "auth_payload exceeds MAX_STEAM_TICKET_BYTES",
            ));
        }
        Ok(Self {
            backend,
            config,
            auth_hook,
            client_auth_payload,
            sessions: BTreeMap::new(),
            handle_to_session: BTreeMap::new(),
            ids: SessionIdAllocator::new(),
            pending_events: config.event_queue(),
            queued_terminals: 0,
            retry_control: None,
            raw_scratch: Vec::new(),
            replay: None,
        })
    }

    fn validate_cfg(config: &GnsConfig) -> Result<(), GnsError> {
        if config.max_reliable_message == 0
            || config.max_unreliable_payload == 0
            || config.preferred_bulk_chunk == 0
            || config.max_sessions == 0
            || config.handshake_timeout_us == 0
            || config.max_pending_events < 4
        {
            return Err(GnsError::InvalidConfig(
                "limits/capacities/timeouts must be > 0 and max_pending_events >= 4",
            ));
        }
        Ok(())
    }

    /// Mutable reference to the underlying GNS backend (e.g. to initiate dials or step mocks).
    #[inline]
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Authenticated [`PeerId`] assigned by [`AuthHook`] on a server session.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.sessions.get(&session).and_then(|s| s.peer_id)
    }

    /// Number of currently tracked (handshaking + connected) GNS sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    fn alloc_session_id(&mut self) -> Option<SessionId> {
        self.ids
            .alloc_unused(|i| self.sessions.keys().any(|s| s.index == i))
    }

    fn capabilities_for() -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
            bulk: BulkCapability::ReliableOrdered,
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
            encrypted: true,
            native_telemetry: true,
        }
    }

    /// Close tracked connections immediately, including incomplete handshakes.
    pub fn close_all(&mut self) {
        while let Some(&sid) = self.sessions.keys().next() {
            self.teardown_session(sid, DisconnectReason::LocalClose(0), true, false, true);
        }
    }

    fn record_drop(&mut self, sid: SessionId) {
        if let Some(sess) = self.sessions.get_mut(&sid) {
            sess.application_drops = sess.application_drops.saturating_add(1);
        }
    }

    // The backend has transferred ownership by this point. A reliable overflow
    // must be observable and must not stall reads from the other connections.
    fn queue_event(&mut self, event: TransportEvent) {
        let sid = event.session_id();
        let terminal = matches!(event, TransportEvent::Disconnected { .. });
        match self.pending_events.push(event) {
            Ok(Some(evicted)) => self.record_drop(evicted.session),
            Ok(None) => self.queued_terminals += usize::from(terminal),
            Err((IngressError::FastDropped, _)) => self.record_drop(sid),
            Err((IngressError::CloseSession(id), _)) => {
                self.teardown_session(id, DisconnectReason::TransportFault(13), true, false, true);
            }
            // Every tracked session reserves both controls before admission.
            Err((IngressError::ControlFull, event)) => self.retry_control = Some(event),
        }
    }

    fn cancel_unpublished(&mut self, sid: SessionId) {
        let mut queued = Vec::with_capacity(self.pending_events.len());
        let _ = self.pending_events.drain_with_budget(
            PollBudget {
                max_bytes: usize::MAX,
                max_events: usize::MAX,
            },
            &mut queued,
        );
        self.queued_terminals = 0;
        for event in queued {
            if event.session_id() != sid {
                self.queue_event(event);
            }
        }
    }

    fn teardown_session(
        &mut self,
        sid: SessionId,
        reason: DisconnectReason,
        close_backend: bool,
        linger: bool,
        emit_event: bool,
    ) {
        if let Some(sess) = self.sessions.remove(&sid) {
            if self.handle_to_session.get(&sess.handle) == Some(&sid) {
                self.handle_to_session.remove(&sess.handle);
            }
            if self.replay.as_ref().is_some_and(|(id, _)| *id == sid) {
                self.replay = None;
            }
            // A published session owns its received FIFO through the terminal event.
            if !sess.connected_delivered && matches!(sess.lifecycle, PeerLifecycle::Connected) {
                self.cancel_unpublished(sid);
            }
            if close_backend {
                let code = match reason {
                    DisconnectReason::LocalClose(c)
                    | DisconnectReason::RemoteClose(c)
                    | DisconnectReason::AuthRejected(c)
                    | DisconnectReason::TransportFault(c) => c,
                    DisconnectReason::TimedOut => 0,
                };
                if linger {
                    self.backend.flush_connection(sess.handle);
                }
                self.backend.close_connection(sess.handle, code, linger);
            }
            // Outbound callers also need pre-connect failures (ticket rejection, timeout).
            if sess.connected_delivered || (emit_event && self.auth_hook.is_none()) {
                self.queue_event(TransportEvent::Disconnected {
                    session: sid,
                    reason,
                });
            }
        }
    }

    fn try_send_client_handshake(&mut self, sid: SessionId) {
        let Some((handle, already_sent)) = self.sessions.get(&sid).map(|s| {
            let sent = matches!(
                s.lifecycle,
                PeerLifecycle::Handshaking {
                    client_handshake_sent: true,
                    ..
                }
            );
            (s.handle, sent)
        }) else {
            return;
        };
        if already_sent || self.auth_hook.is_some() || self.backend.close_pending(handle) {
            return;
        }
        let max_rel = u32::try_from(self.config.max_reliable_message).unwrap_or(u32::MAX);
        let max_unrel = u32::try_from(self.config.max_unreliable_payload).unwrap_or(u32::MAX);
        let Ok(req) = encode_handshake_request(max_rel, max_unrel, &self.client_auth_payload)
        else {
            self.teardown_session(sid, DisconnectReason::TransportFault(4), true, false, true);
            return;
        };
        match self
            .backend
            .send_message(handle, 0, GnsSendFlags::RELIABLE_NO_NAGLE, &req)
        {
            Ok(()) => {
                if let Some(sess) = self.sessions.get_mut(&sid)
                    && let PeerLifecycle::Handshaking {
                        client_handshake_sent,
                        ..
                    } = &mut sess.lifecycle
                {
                    *client_handshake_sent = true;
                }
            }
            Err(GnsSendError::BufferFull) => {
                // Retry on subsequent `poll()` until sent or handshake times out.
            }
            Err(GnsSendError::NotConnected | GnsSendError::TooLarge) => {
                self.teardown_session(sid, DisconnectReason::TransportFault(4), true, false, true);
            }
        }
    }

    fn try_finish_server_accept(&mut self, sid: SessionId) {
        let Some((handle, ok_frame)) = self.sessions.get(&sid).and_then(|s| match &s.lifecycle {
            PeerLifecycle::Handshaking {
                pending_server_accept: Some(pending),
                ..
            } => Some((s.handle, pending.ok_frame.as_slice())),
            _ => None,
        }) else {
            return;
        };
        match self
            .backend
            .send_message(handle, 0, GnsSendFlags::RELIABLE_NO_NAGLE, ok_frame)
        {
            Ok(()) => {
                let effective_unrel_opt = self
                    .backend
                    .quick_status(handle)
                    .and_then(|st| st.max_unreliable_payload);
                if let Some(sess) = self.sessions.get_mut(&sid)
                    && let PeerLifecycle::Handshaking {
                        pending_server_accept: Some(accepted),
                        ..
                    } = core::mem::replace(&mut sess.lifecycle, PeerLifecycle::Connected)
                {
                    sess.peer_id = Some(accepted.peer_id);
                    sess.negotiate(accepted.neg_rel, accepted.neg_unrel, effective_unrel_opt);
                    let caps = sess.capabilities;
                    let limits = sess.limits;
                    self.queue_event(TransportEvent::Connected {
                        session: sid,
                        peer_id: Some(accepted.peer_id),
                        capabilities: caps,
                        limits,
                    });
                }
            }
            Err(GnsSendError::BufferFull) => {
                // Retry sending the already-authenticated `HandshakeOk` on next `poll()`.
            }
            Err(GnsSendError::NotConnected | GnsSendError::TooLarge) => {
                self.teardown_session(sid, DisconnectReason::TransportFault(5), true, false, false);
            }
        }
    }

    fn deliver_connected_data_frame(
        &mut self,
        sid: SessionId,
        gns_lane: u16,
        payload: &[u8],
        now: Timestamp,
    ) {
        // Validate inbound frames against the symmetric *negotiated* ceiling (never against a
        // locally shrunk outbound MTU, so asymmetric path MTU changes never falsely drop peers).
        let Some((max_unrel, max_rel)) = self.sessions.get(&sid).map(|s| {
            (
                s.negotiated_unreliable_ceiling,
                s.limits.max_reliable_message,
            )
        }) else {
            return;
        };
        match decode_data_frame(payload, max_unrel, max_rel) {
            Ok((lane, data)) => {
                let expected_gns_lane = match lane {
                    Lane::UnreliableFast | Lane::ReliableOrdered => 0u16,
                    Lane::ReliableBulk => 1u16,
                };
                if gns_lane != expected_gns_lane {
                    self.teardown_session(
                        sid,
                        DisconnectReason::TransportFault(11),
                        true,
                        false,
                        true,
                    );
                    return;
                }
                if let Some(sess) = self.sessions.get_mut(&sid) {
                    sess.rx_bytes = sess.rx_bytes.saturating_add(data.len() as u64);
                }
                self.queue_event(TransportEvent::Message(InboundMessage {
                    session: sid,
                    lane,
                    received_at: now,
                    payload: data.to_vec(),
                }));
            }
            Err(_) => {
                self.teardown_session(sid, DisconnectReason::TransportFault(12), true, false, true);
            }
        }
    }

    fn refresh_dynamic_mtu(&mut self, sid: SessionId) {
        let Some(sess) = self
            .sessions
            .get_mut(&sid)
            .filter(|s| matches!(s.lifecycle, PeerLifecycle::Connected))
        else {
            return;
        };
        let wire_mtu = self
            .backend
            .quick_status(sess.handle)
            .and_then(|s| s.max_unreliable_payload);
        if wire_mtu.is_some_and(|mtu| sess.apply_wire_mtu(mtu)) {
            sess.limits.revision = sess.limits.revision.saturating_add(1);
            sess.mtu_dirty = true;
        }
        // A local TX path change must never overflow reliable ingress. Retry
        // even if quick_status no longer reports a sample on the next poll.
        if sess.mtu_dirty && self.pending_events.can_accept_data(sid) {
            sess.mtu_dirty = false;
            let limits = sess.limits;
            self.queue_event(TransportEvent::PayloadLimitsChanged {
                session: sid,
                limits,
            });
        }
    }

    // Replay precedes native reads and can wait for the host to free actual queue credits.
    fn pump_backend(&mut self, now: Timestamp) -> bool {
        if let Some(event) = self.retry_control.take() {
            self.queue_event(event);
        }
        for _ in 0..self.config.max_pending_events {
            if let Some((sid, frames)) = &mut self.replay {
                if frames.is_empty() {
                    self.replay = None;
                } else if !self.pending_events.can_accept_data(*sid) {
                    return true;
                } else if let Some((lane, payload)) = frames.pop_front() {
                    let sid = *sid;
                    self.deliver_connected_data_frame(sid, lane, &payload, now);
                    continue;
                }
            }
            // Outbound dials can fail before Connected, requiring a terminal
            // without a live session credit. Servers can keep reading existing
            // peers even when churn has temporarily stopped admission.
            if self.retry_control.is_some()
                || (self.auth_hook.is_none()
                    && self.queued_terminals >= self.config.max_pending_events)
            {
                return true;
            }
            self.backend.poll_events(&mut self.raw_scratch, 1);
            let Some(frame) = self.raw_scratch.pop() else {
                return false;
            };
            match frame {
                GnsInboundFrame::Connected { handle, inbound } => {
                    let is_server = self.auth_hook.is_some();
                    if inbound != is_server {
                        self.backend.close_connection(handle, 2, false);
                        continue;
                    }
                    if let Some(&old_sid) = self.handle_to_session.get(&handle) {
                        self.teardown_session(
                            old_sid,
                            DisconnectReason::RemoteClose(0),
                            false,
                            false,
                            true,
                        );
                    }
                    if self.sessions.len() >= self.config.max_sessions
                        || self.queued_terminals >= self.config.max_pending_events
                    {
                        self.backend.close_connection(handle, 8, false);
                        continue;
                    }
                    if self
                        .backend
                        .configure_lanes(
                            handle,
                            &[
                                GnsLaneSpec {
                                    lane_idx: 0,
                                    priority: 0,
                                    weight: 4,
                                },
                                GnsLaneSpec {
                                    lane_idx: 1,
                                    priority: 1,
                                    weight: 1,
                                },
                            ],
                        )
                        .is_err()
                    {
                        self.backend.close_connection(handle, 0, false);
                        if !inbound && let Some(session) = self.alloc_session_id() {
                            self.queue_event(TransportEvent::Disconnected {
                                session,
                                reason: DisconnectReason::TransportFault(0),
                            });
                        }
                        continue;
                    }
                    let Some(sid) = self.alloc_session_id() else {
                        self.backend.close_connection(handle, 8, false);
                        continue;
                    };
                    let limits = PayloadLimits {
                        max_unreliable_payload: self.config.max_unreliable_payload,
                        max_reliable_message: self.config.max_reliable_message,
                        preferred_bulk_chunk: self
                            .config
                            .preferred_bulk_chunk
                            .min(self.config.max_reliable_message),
                        revision: 1,
                    };
                    self.sessions.insert(
                        sid,
                        GnsSession {
                            handle,
                            peer_id: None,
                            connected_delivered: false,
                            mtu_dirty: false,
                            lifecycle: PeerLifecycle::Handshaking {
                                created_at: now,
                                client_handshake_sent: false,
                                early_frames: EarlyFrameBuffer::new(
                                    self.config.max_reliable_message,
                                ),
                                pending_server_accept: None,
                            },
                            capabilities: Self::capabilities_for(),
                            negotiated_unreliable_ceiling: self.config.max_unreliable_payload,
                            limits,
                            tx_bytes: 0,
                            rx_bytes: 0,
                            application_drops: 0,
                        },
                    );
                    self.handle_to_session.insert(handle, sid);

                    if !inbound {
                        self.try_send_client_handshake(sid);
                    }
                }
                GnsInboundFrame::Message {
                    handle,
                    gns_lane,
                    payload,
                } => {
                    let Some(&sid) = self.handle_to_session.get(&handle) else {
                        continue;
                    };
                    let is_connected = self
                        .sessions
                        .get(&sid)
                        .is_some_and(|s| matches!(s.lifecycle, PeerLifecycle::Connected));
                    if is_connected {
                        self.deliver_connected_data_frame(sid, gns_lane, &payload, now);
                        continue;
                    }

                    // Handshaking path:
                    // On client after `HandshakeReq` was sent, cross-lane Bulk (`gns_lane == 1`)
                    // or Fast data (`TAG_DATA`) sent immediately after server's `HandshakeOk` may
                    // race ahead of `HandshakeOk`. Buffer bounded early frames and replay once
                    // `HandshakeOk` arrives!
                    let is_client = self.auth_hook.is_none();
                    let is_early_client_data = is_client
                        && self.sessions.get(&sid).is_some_and(|s| {
                            matches!(
                                s.lifecycle,
                                PeerLifecycle::Handshaking {
                                    client_handshake_sent: true,
                                    ..
                                }
                            )
                        })
                        && (gns_lane == 1
                            || (gns_lane == 0 && payload.first() == Some(&WIRE_TAG_DATA)));
                    if is_early_client_data {
                        if let Some(sess) = self.sessions.get_mut(&sid)
                            && let PeerLifecycle::Handshaking { early_frames, .. } =
                                &mut sess.lifecycle
                            && early_frames.push(gns_lane, payload).is_err()
                        {
                            self.teardown_session(
                                sid,
                                DisconnectReason::TransportFault(11),
                                true,
                                false,
                                true,
                            );
                        }
                        continue;
                    }

                    if gns_lane != 0 {
                        self.teardown_session(
                            sid,
                            DisconnectReason::TransportFault(11),
                            true,
                            false,
                            is_client,
                        );
                        continue;
                    }
                    self.handle_handshake_frame(sid, handle, &payload);
                }
                GnsInboundFrame::Closed { handle, reason } => {
                    if let Some(&sid) = self.handle_to_session.get(&handle) {
                        let emit = self.sessions.get(&sid).is_some_and(|s| {
                            self.auth_hook.is_none()
                                || matches!(s.lifecycle, PeerLifecycle::Connected)
                        });
                        self.teardown_session(sid, reason, false, false, emit);
                    } else if self.auth_hook.is_none()
                        && let Some(session) = self.alloc_session_id()
                    {
                        // A native outbound dial may fail before ever yielding Connected.
                        self.queue_event(TransportEvent::Disconnected { session, reason });
                    }
                }
            }
        }
        true
    }

    fn handle_handshake_frame(&mut self, sid: SessionId, handle: GnsConnHandle, payload: &[u8]) {
        if let Some(auth) = self.auth_hook.as_mut() {
            // Reject duplicate handshake requests while `HandshakeOk` is already queued.
            let already_authed = self.sessions.get(&sid).is_some_and(|s| {
                matches!(
                    s.lifecycle,
                    PeerLifecycle::Handshaking {
                        pending_server_accept: Some(_),
                        ..
                    }
                )
            });
            if already_authed {
                self.teardown_session(sid, DisconnectReason::TransportFault(3), true, false, false);
                return;
            }
            let Ok(req) = decode_handshake_request(payload) else {
                self.teardown_session(sid, DisconnectReason::TransportFault(3), true, false, false);
                return;
            };
            let auth_result = auth.authenticate(&req.auth_payload);
            match auth_result {
                Ok(peer_id) => {
                    let neg_rel = self
                        .config
                        .max_reliable_message
                        .min(req.max_reliable_message as usize);
                    let neg_unrel = self
                        .config
                        .max_unreliable_payload
                        .min(req.max_unreliable_payload as usize);
                    if neg_rel == 0 || neg_unrel == 0 {
                        self.teardown_session(
                            sid,
                            DisconnectReason::TransportFault(3),
                            true,
                            false,
                            false,
                        );
                        return;
                    }
                    let ok_frame = encode_handshake_ok(
                        u32::try_from(neg_rel).unwrap_or(u32::MAX),
                        u32::try_from(neg_unrel).unwrap_or(u32::MAX),
                    );
                    if let Some(sess) = self.sessions.get_mut(&sid)
                        && let PeerLifecycle::Handshaking {
                            pending_server_accept,
                            ..
                        } = &mut sess.lifecycle
                    {
                        *pending_server_accept = Some(PendingGnsAccept {
                            peer_id,
                            neg_rel,
                            neg_unrel,
                            ok_frame,
                        });
                    }
                    self.try_finish_server_accept(sid);
                }
                Err(code) => {
                    let rej = encode_handshake_reject(code, "steam ticket rejected");
                    // One bounded retry after asking the native queue to make progress.
                    // Always carry the rejection code on the terminal callback as well.
                    let mut result =
                        self.backend
                            .send_message(handle, 0, GnsSendFlags::RELIABLE_NO_NAGLE, &rej);
                    if matches!(result, Err(GnsSendError::BufferFull)) {
                        self.backend.flush_connection(handle);
                        result = self.backend.send_message(
                            handle,
                            0,
                            GnsSendFlags::RELIABLE_NO_NAGLE,
                            &rej,
                        );
                    }
                    self.teardown_session(
                        sid,
                        DisconnectReason::AuthRejected(code),
                        true,
                        result.is_ok(),
                        false,
                    );
                }
            }
        } else {
            let sent = self.sessions.get(&sid).is_some_and(|s| {
                matches!(
                    s.lifecycle,
                    PeerLifecycle::Handshaking {
                        client_handshake_sent: true,
                        ..
                    }
                )
            });
            if !sent && self.backend.close_pending(handle) {
                // A terminal ticket rejection can precede the first host poll. Accept
                // only the rejection, never an unsolicited successful handshake.
                if let Ok(HandshakeResponse::Rejected { reason_code, .. }) =
                    decode_handshake_response(payload)
                {
                    self.teardown_session(
                        sid,
                        DisconnectReason::AuthRejected(reason_code),
                        true,
                        false,
                        true,
                    );
                }
                return;
            }
            if !sent {
                self.teardown_session(sid, DisconnectReason::TransportFault(6), true, false, true);
                return;
            }
            match decode_handshake_response(payload) {
                Ok(HandshakeResponse::Accepted {
                    max_reliable_message,
                    max_unreliable_payload,
                    ..
                }) => {
                    let neg_rel = self
                        .config
                        .max_reliable_message
                        .min(max_reliable_message as usize);
                    let neg_unrel = self
                        .config
                        .max_unreliable_payload
                        .min(max_unreliable_payload as usize);
                    if neg_rel == 0 || neg_unrel == 0 {
                        self.teardown_session(
                            sid,
                            DisconnectReason::TransportFault(6),
                            true,
                            false,
                            true,
                        );
                        return;
                    }
                    let wire_mtu = self
                        .backend
                        .quick_status(handle)
                        .and_then(|st| st.max_unreliable_payload);
                    if let Some(sess) = self.sessions.get_mut(&sid) {
                        if let PeerLifecycle::Handshaking { early_frames, .. } =
                            core::mem::replace(&mut sess.lifecycle, PeerLifecycle::Connected)
                            && !early_frames.is_empty()
                        {
                            self.replay = Some((sid, early_frames));
                        }
                        sess.negotiate(neg_rel, neg_unrel, wire_mtu);
                        let caps = sess.capabilities;
                        let limits = sess.limits;
                        self.queue_event(TransportEvent::Connected {
                            session: sid,
                            peer_id: None,
                            capabilities: caps,
                            limits,
                        });
                    }
                }
                Ok(HandshakeResponse::Rejected { reason_code, .. }) => {
                    self.teardown_session(
                        sid,
                        DisconnectReason::AuthRejected(reason_code),
                        true,
                        false,
                        true,
                    );
                }
                Err(_) => {
                    self.teardown_session(
                        sid,
                        DisconnectReason::TransportFault(6),
                        true,
                        false,
                        true,
                    );
                }
            }
        }
    }
}

impl<B: GnsSocketBackend> Drop for GnsTransportDriver<B> {
    fn drop(&mut self) {
        for sess in self.sessions.values() {
            self.backend.close_connection(sess.handle, 0, false);
        }
    }
}

impl<B: GnsSocketBackend> TransportDriver for GnsTransportDriver<B> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let backend_had_more = self.pump_backend(now);

        let sids: Vec<SessionId> = self.sessions.keys().copied().collect();
        let is_client = self.auth_hook.is_none();
        for sid in sids {
            let action = self.sessions.get(&sid).map(|s| match &s.lifecycle {
                PeerLifecycle::Handshaking {
                    created_at,
                    client_handshake_sent,
                    pending_server_accept,
                    ..
                } => {
                    let elapsed = now.as_micros().saturating_sub(created_at.as_micros());
                    if elapsed >= self.config.handshake_timeout_us {
                        1u8
                    } else if is_client && !*client_handshake_sent {
                        2u8
                    } else if !is_client && pending_server_accept.is_some() {
                        3u8
                    } else {
                        0u8
                    }
                }
                PeerLifecycle::Connected => 4u8,
            });
            match action {
                Some(1) => {
                    self.teardown_session(sid, DisconnectReason::TimedOut, true, false, is_client);
                }
                Some(2) => self.try_send_client_handshake(sid),
                Some(3) => self.try_finish_server_accept(sid),
                Some(4) => self.refresh_dynamic_mtu(sid),
                _ => {}
            }
        }

        let start = events.len();
        let drain_out = self.pending_events.drain_with_budget(budget, events);
        for event in events.iter_mut().skip(start) {
            match event {
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    // A previously queued marker may be occupying the last credit.
                    if let Some(sess) = self.sessions.get_mut(session) {
                        *limits = sess.limits;
                        sess.mtu_dirty = false;
                    }
                }
                TransportEvent::Connected { session, .. } => {
                    if let Some(sess) = self.sessions.get_mut(session) {
                        sess.connected_delivered = true;
                    }
                }
                TransportEvent::Disconnected { .. } => self.queued_terminals -= 1,
                _ => {}
            }
        }
        let blocked_event_min_bytes = drain_out.blocked_event_min_bytes;

        let mut next_wakeup: Option<Timestamp> = None;
        let mut pending_mtu = false;
        for sess in self.sessions.values() {
            pending_mtu |= sess.mtu_dirty;
            if let PeerLifecycle::Handshaking {
                created_at,
                client_handshake_sent,
                pending_server_accept,
                ..
            } = &sess.lifecycle
            {
                let deadline = created_at.saturating_add_micros(self.config.handshake_timeout_us);
                let retry_needed = (is_client && !*client_handshake_sent)
                    || (!is_client && pending_server_accept.is_some());
                let candidate = if retry_needed {
                    let retry_at = now.saturating_add_micros(HANDSHAKE_RETRY_WAKEUP_US);
                    if retry_at < deadline {
                        retry_at
                    } else {
                        deadline
                    }
                } else {
                    deadline
                };
                next_wakeup = Some(match next_wakeup {
                    Some(cur) if cur < candidate => cur,
                    _ => candidate,
                });
            }
        }

        PollOutcome {
            next_wakeup,
            has_pending_work: !self.pending_events.is_empty() || backend_had_more || pending_mtu,
            blocked_event_min_bytes,
        }
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        let Some(sess) = self.sessions.get_mut(&session) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        if !matches!(sess.lifecycle, PeerLifecycle::Connected) {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        let max_len = match message.lane {
            Lane::UnreliableFast => sess.limits.max_unreliable_payload,
            Lane::ReliableBulk | Lane::ReliableOrdered => sess.limits.max_reliable_message,
        };
        let OutboundSendDisposition::Send(message) =
            validate_outbound_send(sess.limits, message, now)?
        else {
            sess.application_drops = sess.application_drops.saturating_add(1);
            return Ok(());
        };
        let actual = message.payload.len();
        let Ok(wire) = encode_data_frame(message.lane, &message.payload, max_len) else {
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual,
                    maximum: max_len,
                },
            });
        };
        let (gns_lane, flags) = match message.lane {
            Lane::UnreliableFast => (0u16, GnsSendFlags::UNRELIABLE_NO_DELAY),
            Lane::ReliableBulk => (1u16, GnsSendFlags::RELIABLE),
            Lane::ReliableOrdered => (0u16, GnsSendFlags::RELIABLE_NO_NAGLE),
        };
        match self
            .backend
            .send_message(sess.handle, gns_lane, flags, &wire)
        {
            Ok(()) => {
                sess.tx_bytes = sess.tx_bytes.saturating_add(actual as u64);
                Ok(())
            }
            Err(GnsSendError::BufferFull) => Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            }),
            Err(GnsSendError::TooLarge) => Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual,
                    maximum: max_len,
                },
            }),
            Err(GnsSendError::NotConnected) => Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            }),
        }
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.sessions
            .get(&session)
            .filter(|s| matches!(s.lifecycle, PeerLifecycle::Connected))
            .map(|s| s.capabilities)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.sessions
            .get(&session)
            .filter(|s| matches!(s.lifecycle, PeerLifecycle::Connected))
            .map(|s| s.limits)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        let sess = self
            .sessions
            .get(&session)
            .filter(|s| matches!(s.lifecycle, PeerLifecycle::Connected))?;
        let quick = self.backend.quick_status(sess.handle);
        let mut lanes = [LaneTelemetry::default(); 3];
        if let Some(q) = quick {
            // `pending_unreliable_bytes` represents unsent local queue depth on Lane 0.
            if let Some(l0) = lanes.get_mut(Lane::UnreliableFast.index()) {
                l0.queued_bytes = q.pending_unreliable_bytes;
                l0.unacked_bytes = None;
                l0.software_retransmits = 0;
            }
            // Valve GNS reports connection-wide `pending_reliable_bytes`; attribute once on Lane 2
            // (`ReliableOrdered`) and keep Lane 1 (`ReliableBulk`) as `None` to avoid double-counting.
            if let Some(l1) = lanes.get_mut(Lane::ReliableBulk.index()) {
                l1.unacked_bytes = None;
                l1.software_retransmits = 0;
            }
            if let Some(l2) = lanes.get_mut(Lane::ReliableOrdered.index()) {
                l2.unacked_bytes = Some(q.pending_reliable_bytes);
                l2.software_retransmits = 0;
            }
        }
        Some(TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us: quick
                .and_then(|q| q.ping_ms)
                .map(|ms| u64::from(ms) * 1_000),
            jitter_us: None,
            packet_loss_ppm: quick.and_then(|q| q.packet_loss_ppm),
            max_consecutive_lost_run: 0,
            tx_bytes: sess.tx_bytes,
            rx_bytes: sess.rx_bytes,
            application_drops: sess.application_drops,
            lanes,
            ..TransportTelemetry::default()
        })
    }

    fn flush(&mut self, _: Timestamp) {
        for sess in self.sessions.values() {
            if matches!(sess.lifecycle, PeerLifecycle::Connected) {
                self.backend.flush_connection(sess.handle);
            }
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.teardown_session(session, reason, true, true, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MockGnsNetwork;

    #[test]
    fn mtu_revision_saturates_even_after_coalescing() -> Result<(), GnsError> {
        let net = MockGnsNetwork::new();
        let backend = net.create_backend();
        let socket = net.create_backend();
        let (handle, _) = net.connect(&backend, &socket, GnsQuickStatus::default());
        let mut server =
            GnsTransportDriver::new_server(backend.clone(), GnsConfig::default(), |_: &[u8]| {
                Ok(PeerId(1))
            })?;
        let mut client = GnsTransportDriver::new_client(socket, GnsConfig::default(), Vec::new())?;
        let mut events = Vec::new();
        let now = Timestamp::ZERO;
        let _ = client.poll(now, &mut events, PollBudget::default());
        let _ = server.poll(now, &mut events, PollBudget::default());
        let Some((&sid, sess)) = server.sessions.iter_mut().next() else {
            return Err(GnsError::InvalidConfig("missing test session"));
        };
        sess.limits.revision = u32::MAX - 1;
        events.clear();
        for size in [502, 602] {
            backend.set_status(
                handle,
                GnsQuickStatus {
                    max_unreliable_payload: Some(size),
                    ..Default::default()
                },
            );
            let _ = server.poll(
                now,
                &mut events,
                PollBudget {
                    max_events: 0,
                    max_bytes: 0,
                },
            );
            assert_eq!(
                server.payload_limits(sid).map(|l| l.revision),
                Some(u32::MAX)
            );
        }
        let _ = server.poll(now, &mut events, PollBudget::default());
        assert!(
            matches!(events.as_slice(), [TransportEvent::PayloadLimitsChanged { limits, .. }] if limits.revision == u32::MAX && limits.max_unreliable_payload == 600)
        );
        Ok(())
    }
}
