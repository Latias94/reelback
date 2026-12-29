//! Sans-IO Valve GameNetworkingSockets transport (ADR-0003).

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::{cell::Cell, fmt};
use reelback_core::{
    AuthHook, BoundedEventQueue, BulkCapability, ClientTransport, ClientTransportEvent,
    DisconnectReason, EarlyFrameBuffer, EarlyPushOutcome, InboundMessage, IngressError, Lane,
    LaneTelemetry, OutboundMessage, OutboundSendDisposition, Payload, PayloadLimits, PeerId,
    PendingAuthId, PendingAuthRequest, PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner,
    SERVER_FULL_CODE, SERVER_FULL_MARKER, SendError, ServerTransport, SessionId,
    SessionIdAllocator, Timestamp, TransportCapabilities, TransportDriver, TransportEvent,
    TransportTelemetry, UnreliableCapability, is_server_full_handshake_reject,
    validate_outbound_send,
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
    /// GNS lane index (0 control and datagrams, 1 gameplay, 2 unordered, 3 bulk).
    pub lane_idx: u16,
    /// Valve priority (lower numeric value = higher priority).
    pub priority: i32,
    /// Relative scheduling weight among equal-priority lanes.
    pub weight: u16,
}

// Control preempts all other traffic. The other three streams share capacity by weight.
const LANES: [GnsLaneSpec; 4] = [
    GnsLaneSpec {
        lane_idx: 0,
        priority: 0,
        weight: 8,
    },
    GnsLaneSpec {
        lane_idx: 1,
        priority: 1,
        weight: 8,
    },
    GnsLaneSpec {
        lane_idx: 2,
        priority: 1,
        weight: 4,
    },
    GnsLaneSpec {
        lane_idx: 3,
        priority: 1,
        weight: 1,
    },
];

fn route(lane: Lane) -> (u16, GnsSendFlags) {
    match lane {
        Lane::UnreliableFast | Lane::UnreliableLatest => (0, GnsSendFlags::UNRELIABLE_NO_DELAY),
        Lane::ReliableOrdered => (0, GnsSendFlags::RELIABLE_NO_NAGLE),
        Lane::ReliableOrderedGameplay => (1, GnsSendFlags::RELIABLE_NO_NAGLE),
        Lane::ReliableUnordered => (2, GnsSendFlags::RELIABLE_NO_NAGLE),
        Lane::ReliableBulk => (3, GnsSendFlags::RELIABLE),
    }
}

/// Telemetry snapshot mirroring `SteamNetConnectionRealTimeStatus_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GnsQuickStatus {
    /// Native smoothed ping in milliseconds (`None` if unavailable).
    pub ping_ms: Option<u32>,
    /// Native jitter in microseconds, when reported by the binding.
    pub jitter_us: Option<u64>,
    /// Native congestion controller send rate in bytes per second.
    pub send_rate_bytes_per_sec: Option<u64>,
    /// Time required to flush the current send queue, in microseconds.
    pub queue_time_us: Option<u64>,
    /// Recent packet loss in parts-per-million (`0..=1_000_000`).
    pub packet_loss_ppm: Option<u32>,
    /// Unsent reliable bytes across all native lanes, including queued native retries.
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
        /// GNS lane index (0 control and datagrams, 1 gameplay, 2 unordered, 3 bulk).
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
    /// Shed snapshots above this connection-wide native unreliable backlog (default 32 KiB).
    pub latest_shed_pending_bytes: usize,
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
            latest_shed_pending_bytes: 32 * 1024,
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

enum Role {
    Client,
    Server(Box<dyn AuthHook>),
    Deferred,
}

struct PendingTicket {
    payload: Option<Payload>,
    neg_rel: usize,
    neg_unrel: usize,
}

fn rejection_reason(code: u16, reason: &str) -> DisconnectReason {
    if is_server_full_handshake_reject(code, reason) {
        DisconnectReason::ServerFull
    } else {
        DisconnectReason::auth_rejected(code)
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
    Rejecting {
        reason: DisconnectReason,
        frame: Vec<u8>,
        deadline: Option<Timestamp>,
    },
}

struct GnsSession {
    pending_ticket: Option<PendingTicket>,
    min_rtt_us: Cell<Option<u64>>,
    handle: GnsConnHandle,
    peer_id: Option<PeerId>,
    lifecycle: PeerLifecycle,
    connected_delivered: bool,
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
    fn sample_rtt(&self, q: GnsQuickStatus) -> Option<u64> {
        let rtt = u64::from(q.ping_ms?) * 1000;
        self.min_rtt_us
            .set(Some(self.min_rtt_us.get().map_or(rtt, |min| min.min(rtt))));
        Some(rtt)
    }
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
    role: Role,
    client_auth_payload: Vec<u8>,
    sessions: BTreeMap<SessionId, GnsSession>,
    handle_to_session: BTreeMap<GnsConnHandle, SessionId>,
    ids: SessionIdAllocator,
    pending_events: BoundedEventQueue,
    queued_terminals: usize,
    capacity_rejection: Option<SessionId>,
    retry_control: VecDeque<TransportEvent>,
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
        Self::new(backend, config, Role::Server(Box::new(auth)), Vec::new())
    }

    /// Queue each Steam ticket for asynchronous verification by the host.
    pub fn new_server_deferred_auth(backend: B, config: GnsConfig) -> Result<Self, GnsError> {
        Self::new(backend, config, Role::Deferred, Vec::new())
    }

    /// Creates a client-role GNS driver presenting `auth_payload` (e.g. Steam Auth Session Ticket)
    /// once the underlying GNS connection opens.
    pub(crate) fn new_client(
        backend: B,
        config: GnsConfig,
        auth_payload: Vec<u8>,
    ) -> Result<Self, GnsError> {
        Self::new(backend, config, Role::Client, auth_payload)
    }

    fn new(
        backend: B,
        config: GnsConfig,
        role: Role,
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
            role,
            client_auth_payload,
            sessions: BTreeMap::new(),
            handle_to_session: BTreeMap::new(),
            ids: SessionIdAllocator::new(),
            pending_events: config.event_queue(),
            queued_terminals: 0,
            capacity_rejection: None,
            retry_control: VecDeque::new(),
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

    /// Number of tracked GNS sessions, including any pending rejection.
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
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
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
                self.teardown_session(
                    id,
                    DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::IngressOverflow,
                    ),
                    true,
                    false,
                    true,
                );
            }
            // Every tracked session reserves both controls before admission.
            Err((IngressError::ControlFull, event)) => {
                // Admission stops until retries drain. Each tracked peer can add only one
                // connection, one coalesced limit update and one terminal in the meantime.
                if let TransportEvent::PayloadLimitsChanged { session, .. } = &event
                    && let Some(old) = self.retry_control.iter_mut().find(|e| matches!(e, TransportEvent::PayloadLimitsChanged {session:id,..} if id==session)) {
                    *old = event;
                } else {
                    self.retry_control.push_back(event);
                }
            }
        }
    }

    fn cancel_unpublished(&mut self, sid: SessionId) {
        self.retry_control.retain(|e| e.session_id() != sid);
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
            if self.capacity_rejection == Some(sid) {
                self.capacity_rejection = None;
            }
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
                let code = reason.wire_code();
                if linger {
                    self.backend.flush_connection(sess.handle);
                }
                self.backend.close_connection(sess.handle, code, linger);
            }
            // Outbound callers also need pre-connect failures (ticket rejection, timeout).
            if sess.connected_delivered || (emit_event && matches!(self.role, Role::Client)) {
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
        if already_sent || !matches!(self.role, Role::Client) || self.backend.close_pending(handle)
        {
            return;
        }
        let max_rel = u32::try_from(self.config.max_reliable_message).unwrap_or(u32::MAX);
        let max_unrel = u32::try_from(self.config.max_unreliable_payload).unwrap_or(u32::MAX);
        let Ok(req) = encode_handshake_request(max_rel, max_unrel, &self.client_auth_payload)
        else {
            self.teardown_session(
                sid,
                DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::HandshakeFailed,
                ),
                true,
                false,
                true,
            );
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
                self.teardown_session(
                    sid,
                    DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::HandshakeFailed,
                    ),
                    true,
                    false,
                    true,
                );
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
                self.teardown_session(
                    sid,
                    DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::HandshakeFailed,
                    ),
                    true,
                    false,
                    false,
                );
            }
        }
    }

    fn deliver_connected_data_frame(
        &mut self,
        sid: SessionId,
        gns_lane: u16,
        payload: Vec<u8>,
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
        let frame = reelback_core::Payload::from(payload);
        match decode_data_frame(&frame, max_unrel, max_rel) {
            Ok((lane, _)) => {
                let Some(data) = frame.try_slice(GNS_DATA_FRAME_OVERHEAD..frame.len()) else {
                    self.teardown_session(
                        sid,
                        DisconnectReason::TransportFault(
                            reelback_core::TransportFaultKind::PayloadTooLarge,
                        ),
                        true,
                        false,
                        true,
                    );
                    return;
                };
                let (expected_gns_lane, _) = route(lane);
                if gns_lane != expected_gns_lane {
                    self.teardown_session(
                        sid,
                        DisconnectReason::TransportFault(
                            reelback_core::TransportFaultKind::ProtocolViolation,
                        ),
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
                    payload: data,
                }));
            }
            Err(err) => {
                let fault = match err {
                    crate::ProtocolError::PayloadTooLarge => {
                        reelback_core::TransportFaultKind::PayloadTooLarge
                    }
                    _ => reelback_core::TransportFaultKind::ProtocolViolation,
                };
                self.teardown_session(
                    sid,
                    DisconnectReason::TransportFault(fault),
                    true,
                    false,
                    true,
                );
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
        let wire_mtu = self.backend.quick_status(sess.handle).and_then(|s| {
            sess.sample_rtt(s);
            s.max_unreliable_payload
        });
        if wire_mtu.is_some_and(|mtu| sess.apply_wire_mtu(mtu)) {
            sess.limits.revision = sess.limits.revision.saturating_add(1);
            let limits = sess.limits;
            self.queue_event(TransportEvent::PayloadLimitsChanged {
                session: sid,
                limits,
            });
        }
    }

    // Stop reading native callbacks between generations until all prior events are published.
    fn client_busy(&self) -> bool {
        matches!(self.role, Role::Client)
            && self.sessions.is_empty()
            && (!self.pending_events.is_empty() || !self.retry_control.is_empty())
    }

    fn refill_control(&mut self) {
        while let Some(event) = self.retry_control.pop_front() {
            let terminal = matches!(event, TransportEvent::Disconnected { .. });
            if let Err((_, event)) = self.pending_events.push(event) {
                self.retry_control.push_front(event);
                break;
            }
            self.queued_terminals += usize::from(terminal);
        }
    }

    fn pump_backend(&mut self, now: Timestamp) -> bool {
        self.refill_control();
        for _ in 0..self.config.max_pending_events {
            if let Some((sid, frames)) = &mut self.replay {
                if frames.is_empty() {
                    self.replay = None;
                } else if !self.pending_events.can_accept_data(*sid) {
                    return true;
                } else if let Some((lane, payload)) = frames.pop_front() {
                    let sid = *sid;
                    self.deliver_connected_data_frame(sid, lane, payload, now);
                    continue;
                }
            }
            // Outbound dials can fail before Connected, requiring a terminal
            // without a live session credit. Servers can keep reading existing
            // peers even when churn has temporarily stopped admission.
            if !self.retry_control.is_empty() || self.client_busy() {
                return true;
            }
            self.backend.poll_events(&mut self.raw_scratch, 1);
            let Some(frame) = self.raw_scratch.pop() else {
                return false;
            };
            match frame {
                GnsInboundFrame::Connected { handle, inbound } => {
                    let is_server = !matches!(self.role, Role::Client);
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
                    if self.client_busy() {
                        self.backend.close_connection(handle, 8, false);
                        continue;
                    }
                    let normal =
                        self.sessions.len() - usize::from(self.capacity_rejection.is_some());
                    let full = normal >= self.config.max_sessions
                        || self.queued_terminals >= self.config.max_pending_events;
                    // One additional association can hold a blocked capacity rejection.
                    if full && (!is_server || self.capacity_rejection.is_some()) {
                        self.backend.close_connection(
                            handle,
                            if is_server { SERVER_FULL_CODE } else { 8 },
                            false,
                        );
                        continue;
                    }
                    if self.backend.configure_lanes(handle, &LANES).is_err() {
                        self.backend.close_connection(handle, 0, false);
                        if !inbound && let Some(session) = self.alloc_session_id() {
                            self.queue_event(TransportEvent::Disconnected {
                                session,
                                reason: DisconnectReason::TransportFault(
                                    reelback_core::TransportFaultKind::ConnectFailed,
                                ),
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
                            pending_ticket: None,
                            min_rtt_us: Cell::new(None),
                            handle,
                            peer_id: None,
                            connected_delivered: false,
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

                    if full {
                        self.capacity_rejection = Some(sid);
                        self.disconnect(sid, DisconnectReason::ServerFull);
                    } else if !inbound {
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
                    if self
                        .sessions
                        .get(&sid)
                        .is_some_and(|s| matches!(s.lifecycle, PeerLifecycle::Rejecting { .. }))
                    {
                        continue;
                    }
                    let is_connected = self
                        .sessions
                        .get(&sid)
                        .is_some_and(|s| matches!(s.lifecycle, PeerLifecycle::Connected));
                    if is_connected
                        && matches!(self.role, Role::Client)
                        && gns_lane == 0
                        && payload.first() == Some(&crate::TAG_HANDSHAKE_REJECT)
                    {
                        let reason = match decode_handshake_response(&payload) {
                            Ok(HandshakeResponse::Rejected {
                                reason_code,
                                reason,
                            }) => rejection_reason(reason_code, &reason),
                            _ => DisconnectReason::TransportFault(
                                reelback_core::TransportFaultKind::HandshakeFailed,
                            ),
                        };
                        self.teardown_session(sid, reason, true, false, true);
                        continue;
                    }
                    if is_connected {
                        self.deliver_connected_data_frame(sid, gns_lane, payload, now);
                        continue;
                    }

                    // Handshaking path:
                    // On client after `HandshakeReq` was sent, independent reliable lanes
                    // or Fast data (`TAG_DATA`) sent immediately after server's `HandshakeOk` may
                    // race ahead of `HandshakeOk`. Buffer bounded early frames and replay once
                    // `HandshakeOk` arrives!
                    let is_client = matches!(self.role, Role::Client);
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
                        && ((1..=3).contains(&gns_lane)
                            || (gns_lane == 0 && payload.first() == Some(&WIRE_TAG_DATA)));
                    if is_early_client_data {
                        let semantic = payload
                            .get(1)
                            .and_then(|&b| Lane::from_u8(b))
                            .filter(|&lane| route(lane).0 == gns_lane)
                            .unwrap_or(Lane::ReliableOrdered);
                        if let Some(sess) = self.sessions.get_mut(&sid)
                            && let PeerLifecycle::Handshaking { early_frames, .. } =
                                &mut sess.lifecycle
                        {
                            let before = early_frames.len();
                            match early_frames.push_semantic(gns_lane, semantic, payload) {
                                Ok(EarlyPushOutcome::Buffered) => {}
                                Ok(_) => {
                                    sess.application_drops = sess
                                        .application_drops
                                        .saturating_add((before + 1 - early_frames.len()) as u64)
                                }
                                Err(_) => self.teardown_session(
                                    sid,
                                    DisconnectReason::TransportFault(
                                        reelback_core::TransportFaultKind::IngressOverflow,
                                    ),
                                    true,
                                    false,
                                    true,
                                ),
                            }
                        }
                        continue;
                    }

                    if gns_lane != 0 {
                        self.teardown_session(
                            sid,
                            DisconnectReason::TransportFault(
                                reelback_core::TransportFaultKind::ProtocolViolation,
                            ),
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
                            matches!(self.role, Role::Client)
                                || matches!(s.lifecycle, PeerLifecycle::Connected)
                        });
                        self.teardown_session(sid, reason, false, false, emit);
                    } else if matches!(self.role, Role::Client)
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
        if !matches!(self.role, Role::Client) {
            if self.sessions.get(&sid).is_none_or(|s| {
                s.pending_ticket.is_some()
                    || matches!(
                        s.lifecycle,
                        PeerLifecycle::Handshaking {
                            pending_server_accept: Some(_),
                            ..
                        }
                    )
            }) {
                self.teardown_session(
                    sid,
                    DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::ProtocolViolation,
                    ),
                    true,
                    false,
                    false,
                );
                return;
            }
            let req = match decode_handshake_request(payload) {
                Ok(req) => req,
                Err(err) => {
                    let fault = match err {
                        crate::ProtocolError::UnsupportedVersion(_) => {
                            reelback_core::TransportFaultKind::ProtocolMismatch
                        }
                        _ => reelback_core::TransportFaultKind::ProtocolViolation,
                    };
                    self.teardown_session(
                        sid,
                        DisconnectReason::TransportFault(fault),
                        true,
                        false,
                        false,
                    );
                    return;
                }
            };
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
                    DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::ProtocolViolation,
                    ),
                    true,
                    false,
                    false,
                );
                return;
            }

            if let Role::Server(hook) = &mut self.role {
                let decision = hook.authenticate(&req.auth_payload);
                self.resolve_ticket(sid, neg_rel, neg_unrel, decision);
            } else if let Some(sess) = self.sessions.get_mut(&sid) {
                sess.pending_ticket = Some(PendingTicket {
                    payload: Some(req.auth_payload.into()),
                    neg_rel,
                    neg_unrel,
                });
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
            match decode_handshake_response(payload) {
                Ok(HandshakeResponse::Accepted {
                    max_reliable_message,
                    max_unreliable_payload,
                    ..
                }) => {
                    let neg_rel = max_reliable_message as usize;
                    let neg_unrel = max_unreliable_payload as usize;
                    if !sent
                        || neg_rel == 0
                        || neg_unrel == 0
                        || neg_rel > self.config.max_reliable_message
                        || neg_unrel > self.config.max_unreliable_payload
                    {
                        self.teardown_session(
                            sid,
                            DisconnectReason::TransportFault(
                                reelback_core::TransportFaultKind::HandshakeFailed,
                            ),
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
                Ok(HandshakeResponse::Rejected {
                    reason_code,
                    reason,
                }) => {
                    self.teardown_session(
                        sid,
                        rejection_reason(reason_code, &reason),
                        true,
                        false,
                        true,
                    );
                }
                Err(err) => {
                    let fault = match err {
                        crate::ProtocolError::UnsupportedVersion(_) => {
                            reelback_core::TransportFaultKind::ProtocolMismatch
                        }
                        _ => reelback_core::TransportFaultKind::HandshakeFailed,
                    };
                    self.teardown_session(
                        sid,
                        DisconnectReason::TransportFault(fault),
                        true,
                        false,
                        true,
                    );
                }
            }
        }
    }
    fn drive_rejection(&mut self, sid: SessionId, now: Option<Timestamp>) {
        let Some(sess) = self.sessions.get_mut(&sid) else {
            return;
        };
        let PeerLifecycle::Rejecting {
            reason,
            frame,
            deadline,
        } = &mut sess.lifecycle
        else {
            return;
        };
        let reason = *reason;
        if let Some(now) = now
            && now
                >= *deadline.get_or_insert_with(|| {
                    now.saturating_add_micros(self.config.handshake_timeout_us)
                })
        {
            self.teardown_session(sid, reason, true, false, true);
            return;
        }
        match self
            .backend
            .send_message(sess.handle, 0, GnsSendFlags::RELIABLE_NO_NAGLE, frame)
        {
            Err(GnsSendError::BufferFull) => self.backend.flush_connection(sess.handle),
            result => self.teardown_session(sid, reason, true, result.is_ok(), true),
        }
    }

    fn resolve_ticket(
        &mut self,
        sid: SessionId,
        neg_rel: usize,
        neg_unrel: usize,
        decision: Result<PeerId, u16>,
    ) {
        match decision {
            Ok(peer_id) => {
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
                self.disconnect(sid, DisconnectReason::auth_rejected(code));
            }
        }
    }
}

impl<B: GnsSocketBackend> ServerTransport for GnsTransportDriver<B> {
    fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.peer_id(session)
    }
    fn active_session_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.peer_id.is_some())
            .count()
    }
    fn poll_auth_requests(&mut self, out: &mut Vec<PendingAuthRequest>) {
        for (&sid, sess) in &mut self.sessions {
            if let Some(payload) = sess.pending_ticket.as_mut().and_then(|t| t.payload.take()) {
                out.push(PendingAuthRequest {
                    id: PendingAuthId::from_session(sid),
                    payload,
                });
            }
        }
    }
    fn complete_auth(&mut self, id: PendingAuthId, result: Result<PeerId, u16>) {
        // One ticket per generation. Stale decisions cannot match a reused slot.
        let sid = id.to_session();
        let Some(sess) = self.sessions.get_mut(&sid) else {
            return;
        };
        if sess
            .pending_ticket
            .as_ref()
            .is_some_and(|t| t.payload.is_none())
            && let Some(ticket) = sess.pending_ticket.take()
        {
            self.resolve_ticket(sid, ticket.neg_rel, ticket.neg_unrel, result);
        }
    }
}

/// Single outbound GNS connection. The backend supplies the native dial callback.
pub struct GnsClientDriver<B: GnsSocketBackend> {
    driver: GnsTransportDriver<B>,
    events: Vec<TransportEvent>,
    cancelled_pending_dial: bool,
}
impl<B: GnsSocketBackend> GnsClientDriver<B> {
    /// Present a Steam ticket when the dedicated backend connects.
    pub fn new(backend: B, mut config: GnsConfig, auth_payload: Vec<u8>) -> Result<Self, GnsError> {
        config.max_sessions = config.max_sessions.min(1);
        Ok(Self {
            driver: GnsTransportDriver::new_client(backend, config, auth_payload)?,
            events: Vec::new(),
            cancelled_pending_dial: false,
        })
    }
    /// Access the native callback bridge.
    pub fn backend_mut(&mut self) -> &mut B {
        self.driver.backend_mut()
    }
    fn session(&self) -> Option<SessionId> {
        self.driver.sessions.keys().next().copied()
    }
}
impl<B: GnsSocketBackend> ClientTransport for GnsClientDriver<B> {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        if self.cancelled_pending_dial && !self.driver.client_busy() {
            // The host may still deliver native callbacks for a cancelled dial.
            let driver = &mut self.driver;
            driver
                .backend
                .poll_events(&mut driver.raw_scratch, driver.config.max_pending_events);
            let more = driver.raw_scratch.len() >= driver.config.max_pending_events;
            for frame in driver.raw_scratch.drain(..) {
                if let GnsInboundFrame::Connected { handle, .. } = frame {
                    driver.backend.close_connection(handle, 0, false);
                }
            }
            return PollOutcome {
                has_pending_work: more,
                ..Default::default()
            };
        }
        let outcome = self.driver.poll(now, &mut self.events, budget);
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
        self.driver.try_send(sid, message, now)
    }
    fn capabilities(&self) -> Option<TransportCapabilities> {
        self.driver.capabilities(self.session()?)
    }
    fn payload_limits(&self) -> Option<PayloadLimits> {
        self.driver.payload_limits(self.session()?)
    }
    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        self.driver.telemetry(self.session()?, now)
    }
    fn flush(&mut self, now: Timestamp) {
        self.driver.flush(now);
    }
    fn disconnect(&mut self, reason: DisconnectReason) {
        if let Some(sid) = self.session() {
            self.driver.disconnect(sid, reason);
        } else {
            self.cancelled_pending_dial = true;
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
        let is_client = matches!(self.role, Role::Client);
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
                PeerLifecycle::Rejecting { .. } => 5u8,
            });
            match action {
                Some(1) => {
                    self.teardown_session(sid, DisconnectReason::TimedOut, true, false, is_client);
                }
                Some(2) => self.try_send_client_handshake(sid),
                Some(3) => self.try_finish_server_accept(sid),
                Some(4) => self.refresh_dynamic_mtu(sid),
                Some(5) => self.drive_rejection(sid, Some(now)),
                _ => {}
            }
        }

        let mut remaining = budget;
        let mut blocked_min: Option<usize> = None;
        let drain_out = loop {
            let start = events.len();
            let outcome = self.pending_events.drain_with_budget(remaining, events);
            if let Some(min_bytes) = outcome.blocked_event_min_bytes {
                blocked_min = Some(blocked_min.map_or(min_bytes, |old| old.min(min_bytes)));
            }
            for event in events.iter().skip(start) {
                remaining.max_events = remaining.max_events.saturating_sub(1);
                remaining.max_bytes = remaining.max_bytes.saturating_sub(event.budget_bytes());
                match event {
                    TransportEvent::Connected { session, .. } => {
                        if let Some(sess) = self.sessions.get_mut(session) {
                            sess.connected_delivered = true;
                        }
                    }
                    TransportEvent::Disconnected { .. } => self.queued_terminals -= 1,
                    _ => {}
                }
            }
            let waiting = self.retry_control.len();
            self.refill_control();
            if remaining.max_events == 0 || self.retry_control.len() == waiting {
                break outcome;
            }
        };
        let mut next_wakeup: Option<Timestamp> = None;
        for sess in self.sessions.values() {
            if let PeerLifecycle::Rejecting {
                deadline: Some(end),
                ..
            } = sess.lifecycle
            {
                let retry = end.min(now.saturating_add_micros(HANDSHAKE_RETRY_WAKEUP_US));
                next_wakeup = Some(next_wakeup.map_or(retry, |old| old.min(retry)));
            }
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
            has_pending_work: drain_out.has_pending_work
                || backend_had_more
                || !self.retry_control.is_empty()
                || !self.pending_events.is_empty(),
            blocked_event_min_bytes: blocked_min.filter(|&b| b > budget.max_bytes),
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
            Lane::UnreliableFast | Lane::UnreliableLatest => sess.limits.max_unreliable_payload,
            Lane::ReliableBulk
            | Lane::ReliableUnordered
            | Lane::ReliableOrdered
            | Lane::ReliableOrderedGameplay => sess.limits.max_reliable_message,
        };
        let OutboundSendDisposition::Send(message) =
            validate_outbound_send(sess.limits, message, now)?
        else {
            sess.application_drops = sess.application_drops.saturating_add(1);
            return Ok(());
        };
        if message.is_replaceable()
            && self.backend.quick_status(sess.handle).is_some_and(|q| {
                q.pending_unreliable_bytes >= self.config.latest_shed_pending_bytes
            })
        {
            sess.application_drops = sess.application_drops.saturating_add(1);
            return Ok(());
        }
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
        let (gns_lane, flags) = route(message.lane);
        match self
            .backend
            .send_message(sess.handle, gns_lane, flags, &wire)
        {
            Ok(()) => {
                sess.tx_bytes = sess.tx_bytes.saturating_add(actual as u64);
                Ok(())
            }
            Err(GnsSendError::BufferFull) if message.is_replaceable() => {
                sess.application_drops = sess.application_drops.saturating_add(1);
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
        let mut lanes = [LaneTelemetry::default(); Lane::COUNT];
        if let Some(q) = quick {
            // Native pending counters are connection-wide send backlogs. Report each
            // exactly once. GNS exposes in-flight unacked data in a different field.
            if let Some(fast) = lanes.get_mut(Lane::UnreliableFast.index()) {
                fast.queued_bytes = q.pending_unreliable_bytes;
            }
            if let Some(ordered) = lanes.get_mut(Lane::ReliableOrdered.index()) {
                ordered.queued_bytes = q.pending_reliable_bytes;
            }
        }
        let smoothed_rtt_us = quick.and_then(|q| sess.sample_rtt(q));
        Some(TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us,
            jitter_us: quick.and_then(|q| q.jitter_us),
            estimated_bandwidth_bps: quick
                .and_then(|q| q.send_rate_bytes_per_sec)
                .map(|v| v.saturating_mul(8)),
            queue_delay_us: quick.and_then(|q| q.queue_time_us).max(
                smoothed_rtt_us
                    .zip(sess.min_rtt_us.get())
                    .map(|(r, m)| r.saturating_sub(m)),
            ),
            packet_loss_ppm: quick
                .and_then(|q| q.packet_loss_ppm)
                .map(|loss| loss.min(1_000_000)),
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
        let Some(sess) = self.sessions.get_mut(&session) else {
            return;
        };
        if matches!(sess.lifecycle, PeerLifecycle::Rejecting { .. }) {
            return;
        }
        let rejection = match reason {
            DisconnectReason::ServerFull => Some((SERVER_FULL_CODE, SERVER_FULL_MARKER)),
            DisconnectReason::AuthRejected(auth) => Some((auth.code(), "steam ticket rejected")),
            _ => None,
        };
        if !matches!(self.role, Role::Client)
            && let Some((code, marker)) = rejection
        {
            let unpublished =
                !sess.connected_delivered && matches!(sess.lifecycle, PeerLifecycle::Connected);
            sess.pending_ticket = None;
            sess.peer_id = None;
            sess.lifecycle = PeerLifecycle::Rejecting {
                reason,
                frame: encode_handshake_reject(code, marker),
                deadline: None,
            };
            if unpublished {
                self.cancel_unpublished(session);
            }
            self.drive_rejection(session, None);
        } else {
            self.teardown_session(session, reason, true, true, true);
        }
    }

    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        while let Some(&sid) = self.sessions.keys().next() {
            self.teardown_session(sid, reason, true, false, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MockGnsNetwork;

    #[test]
    fn control_pressure_preserves_multiple_terminals() -> Result<(), GnsError> {
        let net = MockGnsNetwork::new();
        let mut driver =
            GnsTransportDriver::new_server_deferred_auth(net.create_backend(), Default::default())?;
        driver.pending_events = BoundedEventQueue::new(1, 1, 1);
        for n in 1..=3 {
            driver.queue_event(TransportEvent::Disconnected {
                session: SessionId::new(n, 1),
                reason: DisconnectReason::TimedOut,
            });
        }
        assert_eq!(driver.retry_control.len(), 2);
        let mut events = Vec::new();
        for i in 0..3 {
            let out = driver.poll(
                Timestamp::ZERO,
                &mut events,
                PollBudget {
                    max_events: 1,
                    max_bytes: 1,
                },
            );
            assert_eq!(events.len(), i + 1);
            assert_eq!(out.has_pending_work, i < 2);
        }
        assert!(events.iter().map(|e| e.session_id().index).eq(1..=3));
        assert_eq!(driver.queued_terminals, 0);
        for n in 4..=6 {
            driver.queue_event(TransportEvent::Disconnected {
                session: SessionId::new(n, 1),
                reason: DisconnectReason::TimedOut,
            });
        }
        let _ = driver.poll(
            Timestamp::ZERO,
            &mut events,
            PollBudget {
                max_events: 2,
                max_bytes: 0,
            },
        );
        assert!(events.iter().map(|e| e.session_id().index).eq(1..=5));
        let out = driver.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        assert!(!out.has_pending_work);
        assert_eq!(events.len(), 6);
        Ok(())
    }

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
        let mut client = GnsClientDriver::new(socket, GnsConfig::default(), Vec::new())?;
        let mut events = Vec::new();
        let now = Timestamp::ZERO;
        let _ = client.poll_client(now, &mut Vec::new(), PollBudget::default());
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
