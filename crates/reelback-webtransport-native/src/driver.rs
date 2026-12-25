//! Native QUIC/WebTransport server and client implementations of `reelback_core::TransportDriver`.
//!
//! Enforces ADR-0003:
//! - Semantic 3-lane isolation (`UnreliableFast` QUIC datagrams, `ReliableBulk` fixed 2..=4
//!   long-lived multiplexed streams with direct per-slot routing, `ReliableOrdered` single
//!   long-lived control stream).
//! - Zero Double-ARQ (`software_retransmits == 0`).
//! - Ownership-preserving non-blocking `try_send -> Result<(), RejectedMessage>`.
//! - Dynamic `PayloadLimits` updates synchronized with QUIC `max_datagram_size()`.
//! - `AuthHook` handshake gating on Lane 2 with single-deadline timeout and separate handshake vs
//!   authenticated session semaphores.
//! - Leak-free cancellation on `Drop` via `watch` shutdown signal, `JoinSet`, and RAII conn close.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, LaneTelemetry,
    OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome, RejectedMessage,
    ReliabilityOwner, SendError, SessionId, Timestamp, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry, UnreliableCapability,
};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use wtransport::tls::Sha256Digest;
use wtransport::{
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, VarInt,
};

use crate::identity::SelfSignedIdentity;
use crate::protocol::{
    DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedDatagram, FRAME_TAG_DATA, FRAME_TAG_HANDSHAKE_REQ,
    HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES, STREAM_ROLE_ORDERED, bulk_role_for_slot,
    clamp_bulk_streams, decode_datagram, decode_handshake_request, decode_handshake_response,
    encode_datagram_data, encode_handshake_ok, encode_handshake_reject, encode_handshake_request,
    encode_keepalive_datagram, encode_stream_frame, parse_stream_role, read_stream_frame,
};

/// Errors returned when starting a native WebTransport server or client driver.
#[derive(Debug)]
pub enum WebTransportError {
    /// Underlying socket bind or endpoint startup I/O error.
    Io(std::io::Error),
    /// Invalid configuration parameter.
    InvalidConfig(&'static str),
}

impl fmt::Display for WebTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "webtransport I/O error: {e}"),
            Self::InvalidConfig(msg) => write!(f, "invalid webtransport config: {msg}"),
        }
    }
}

impl std::error::Error for WebTransportError {}

/// Configuration shared by [`WebTransportServerDriver`] and [`WebTransportClientDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebTransportConfig {
    /// Fixed number of long-lived multiplexed `Lane::ReliableBulk` streams (`2..=4`, default `2`).
    pub bulk_stream_pool_size: u8,
    /// Maximum single reliable message payload size in bytes (default `256 KiB`).
    pub max_reliable_message: usize,
    /// Threshold separating priority `BulkHigh` (slot 0) from round-robin `BulkLow` (slots `1..pool`).
    pub preferred_bulk_chunk: usize,
    /// Bounded outbound message queue capacity per lane per session (backpressure triggers `WouldBlock`).
    pub per_lane_queue_capacity: usize,
    /// Bounded inbound event channel capacity shared across sessions.
    pub inbound_event_capacity: usize,
    /// Maximum concurrent authenticated sessions on a server endpoint.
    pub max_sessions: usize,
    /// Overall handshake completion deadline in milliseconds.
    pub handshake_timeout_ms: u64,
    /// QUIC keepalive interval in milliseconds.
    pub keepalive_interval_ms: u64,
    /// QUIC idle timeout in milliseconds.
    pub max_idle_timeout_ms: u64,
}

impl Default for WebTransportConfig {
    fn default() -> Self {
        Self {
            bulk_stream_pool_size: 2,
            max_reliable_message: 256 * 1024,
            preferred_bulk_chunk: 16 * 1024,
            per_lane_queue_capacity: 256,
            inbound_event_capacity: 4096,
            max_sessions: 64,
            handshake_timeout_ms: 5_000,
            keepalive_interval_ms: 2_000,
            max_idle_timeout_ms: 30_000,
        }
    }
}

impl WebTransportConfig {
    /// Validates config parameters before starting an endpoint.
    pub fn validate(&self) -> Result<(), WebTransportError> {
        if self.max_reliable_message == 0 {
            return Err(WebTransportError::InvalidConfig(
                "max_reliable_message must be > 0",
            ));
        }
        if self.per_lane_queue_capacity == 0 || self.inbound_event_capacity == 0 {
            return Err(WebTransportError::InvalidConfig(
                "queue capacities must be > 0",
            ));
        }
        if self.max_sessions == 0 {
            return Err(WebTransportError::InvalidConfig("max_sessions must be > 0"));
        }
        Ok(())
    }

    /// Capabilities advertised by native QUIC/WebTransport sessions.
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
            bulk: BulkCapability::MultiplexedLongStreams,
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
            max_reliable_message: self.max_reliable_message,
            encrypted: true,
            native_telemetry: true,
        }
    }
}

/// Client TLS trust configuration for [`WebTransportClientDriver`].
#[derive(Debug, Clone)]
pub enum ClientTlsConfig {
    /// System/native root certificates (for production ACME/CA HTTPS domains).
    NativeRoots,
    /// Explicit SHA-256 certificate hash pinning (for dev/LAN [`SelfSignedIdentity`]).
    ServerCertificateHashes(Vec<[u8; 32]>),
}

#[derive(Debug, Default)]
struct AtomicLaneCounters {
    queued_messages: AtomicUsize,
    queued_bytes: AtomicUsize,
}

impl AtomicLaneCounters {
    fn record_enqueue(&self, bytes: usize) {
        self.queued_messages.fetch_add(1, Ordering::Relaxed);
        self.queued_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_dequeue(&self, bytes: usize) {
        saturating_sub_atomic(&self.queued_messages, 1);
        saturating_sub_atomic(&self.queued_bytes, bytes);
    }
}

fn saturating_sub_atomic(atom: &AtomicUsize, delta: usize) {
    let mut cur = atom.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(delta);
        match atom.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

#[derive(Debug)]
struct SharedSessionStats {
    rtt_us: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    application_drops: AtomicU64,
    limits_state: Mutex<PayloadLimits>,
    lanes: [AtomicLaneCounters; 3],
}

impl SharedSessionStats {
    const RTT_UNSET: u64 = u64::MAX;

    fn new(initial_limits: PayloadLimits) -> Self {
        Self {
            rtt_us: AtomicU64::new(Self::RTT_UNSET),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            application_drops: AtomicU64::new(0),
            limits_state: Mutex::new(initial_limits),
            lanes: [
                AtomicLaneCounters::default(),
                AtomicLaneCounters::default(),
                AtomicLaneCounters::default(),
            ],
        }
    }

    fn store_rtt(&self, rtt: Duration) {
        let micros = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX - 1);
        self.rtt_us.store(micros, Ordering::Relaxed);
    }

    /// Atomically checks QUIC `max_datagram_size()` under a single lock so concurrent observers
    /// can never regress `PayloadLimits.revision`.
    fn check_mtu_update(&self, conn: &Connection) -> Option<PayloadLimits> {
        let new_max = current_max_unreliable_payload(conn);
        let mut guard = self.limits_state.lock().ok()?;
        if new_max == guard.max_unreliable_payload {
            return None;
        }
        guard.max_unreliable_payload = new_max;
        guard.revision = guard.revision.saturating_add(1);
        Some(*guard)
    }

    fn snapshot_telemetry(&self, sampled_at: Timestamp) -> TransportTelemetry {
        let mut lanes = [LaneTelemetry::default(); 3];
        for i in 0..3 {
            if let (Some(dst), Some(src)) = (lanes.get_mut(i), self.lanes.get(i)) {
                dst.queued_messages = src.queued_messages.load(Ordering::Relaxed);
                dst.queued_bytes = src.queued_bytes.load(Ordering::Relaxed);
                dst.unacked_bytes = None;
                // Zero Double-ARQ: native QUIC handles reliability on Lanes 1 & 2.
                dst.software_retransmits = 0;
            }
        }
        let raw_rtt = self.rtt_us.load(Ordering::Relaxed);
        TransportTelemetry {
            sampled_at,
            smoothed_rtt_us: (raw_rtt != Self::RTT_UNSET).then_some(raw_rtt),
            jitter_us: None,
            packet_loss_ppm: None,
            max_consecutive_lost_run: 0,
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            application_drops: self.application_drops.load(Ordering::Relaxed),
            lanes,
        }
    }
}

struct SessionHandle {
    peer_id: Option<PeerId>,
    lane0_tx: mpsc::Sender<OutboundMessage>,
    /// Direct per-slot senders for the fixed `2..=4` bulk stream pool (zero double-buffering,
    /// zero `BulkHigh` HoL blocking behind `BulkLow`).
    bulk_slot_txs: Vec<mpsc::Sender<OutboundMessage>>,
    bulk_rr_low: AtomicUsize,
    lane2_tx: mpsc::Sender<OutboundMessage>,
    close_tx: mpsc::Sender<DisconnectReason>,
    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    stats: Arc<SharedSessionStats>,
    connected: bool,
}

enum InternalEvent {
    SessionReady {
        session: SessionId,
        handle: SessionHandle,
        limits: PayloadLimits,
    },
    Inbound(InboundMessage),
    LimitsChanged {
        session: SessionId,
        limits: PayloadLimits,
    },
    Disconnected {
        session: SessionId,
        reason: DisconnectReason,
    },
}

/// Ensures the underlying QUIC `Connection` is always closed even when the session task is aborted
/// or cancelled by `Drop`.
struct CloseConnOnDrop {
    conn: Arc<Connection>,
    closed_explicitly: bool,
}

impl CloseConnOnDrop {
    fn new(conn: Arc<Connection>) -> Self {
        Self {
            conn,
            closed_explicitly: false,
        }
    }

    fn close_now(&mut self, code: u32, reason: &[u8]) {
        if !self.closed_explicitly {
            self.closed_explicitly = true;
            self.conn.close(VarInt::from_u32(code), reason);
        }
    }
}

impl Drop for CloseConnOnDrop {
    fn drop(&mut self) {
        if !self.closed_explicitly {
            self.conn.close(VarInt::from_u32(0), b"session dropped");
        }
    }
}

/// Core shared Sans-IO state machine backing both server and client drivers.
struct DriverCore {
    sessions: BTreeMap<SessionId, SessionHandle>,
    terminated_sessions: BTreeSet<SessionId>,
    inbound_rx: mpsc::Receiver<InternalEvent>,
    pending_events: VecDeque<TransportEvent>,
    max_pending_events: usize,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    last_now: Timestamp,
}

impl DriverCore {
    fn new(
        inbound_rx: mpsc::Receiver<InternalEvent>,
        max_pending_events: usize,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            sessions: BTreeMap::new(),
            terminated_sessions: BTreeSet::new(),
            inbound_rx,
            pending_events: VecDeque::new(),
            max_pending_events: max_pending_events.max(1),
            shutdown_tx,
            tasks: Vec::new(),
            last_now: Timestamp::ZERO,
        }
    }

    fn drain_channel_bounded(&mut self, now: Timestamp) {
        self.last_now = now;
        while self.pending_events.len() < self.max_pending_events {
            let Ok(ev) = self.inbound_rx.try_recv() else {
                break;
            };
            match ev {
                InternalEvent::SessionReady {
                    session,
                    handle,
                    limits,
                } => {
                    if self.terminated_sessions.contains(&session) {
                        let _ = handle.close_tx.try_send(DisconnectReason::LocalClose(0));
                        continue;
                    }
                    let peer_id = handle.peer_id;
                    let capabilities = handle.capabilities;
                    self.sessions.insert(session, handle);
                    self.pending_events.push_back(TransportEvent::Connected {
                        session,
                        peer_id,
                        capabilities,
                        limits,
                    });
                }
                InternalEvent::Inbound(mut msg) => {
                    if self.terminated_sessions.contains(&msg.session) {
                        continue;
                    }
                    msg.received_at = now;
                    if let Some(sess) = self.sessions.get(&msg.session) {
                        sess.stats
                            .rx_bytes
                            .fetch_add(msg.payload.len() as u64, Ordering::Relaxed);
                    }
                    self.pending_events.push_back(TransportEvent::Message(msg));
                }
                InternalEvent::LimitsChanged { session, limits } => {
                    if self.terminated_sessions.contains(&session) {
                        continue;
                    }
                    if let Some(sess) = self.sessions.get_mut(&session) {
                        if limits.revision <= sess.limits.revision {
                            continue;
                        }
                        sess.limits = limits;
                    }
                    self.pending_events
                        .push_back(TransportEvent::PayloadLimitsChanged { session, limits });
                }
                InternalEvent::Disconnected { session, reason } => {
                    if !self.terminated_sessions.insert(session) {
                        continue;
                    }
                    // Mark disconnected immediately to reject further `try_send`, while keeping
                    // metadata/telemetry readable until `TransportEvent::Disconnected` is popped.
                    if let Some(sess) = self.sessions.get_mut(&session) {
                        sess.connected = false;
                    }
                    self.pending_events
                        .push_back(TransportEvent::Disconnected { session, reason });
                }
            }
        }
    }

    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.drain_channel_bounded(now);
        let mut emitted_events = 0usize;
        let mut emitted_bytes = 0usize;

        while emitted_events < budget.max_events {
            let Some(front) = self.pending_events.front() else {
                break;
            };
            let msg_bytes = match front {
                TransportEvent::Message(m) => m.payload.len(),
                _ => 0,
            };
            if msg_bytes > 0 && emitted_bytes.saturating_add(msg_bytes) > budget.max_bytes {
                break;
            }
            if let Some(ev) = self.pending_events.pop_front() {
                if let TransportEvent::Disconnected { session, .. } = ev {
                    self.sessions.remove(&session);
                }
                emitted_events += 1;
                emitted_bytes = emitted_bytes.saturating_add(msg_bytes);
                events.push(ev);
            }
        }

        // Refill remaining headroom so `has_pending_work` reflects any channel backlog.
        if self.pending_events.len() < self.max_pending_events {
            self.drain_channel_bounded(now);
        }

        PollOutcome {
            next_wakeup: None,
            has_pending_work: !self.pending_events.is_empty() || !self.inbound_rx.is_empty(),
            blocked_event_min_bytes: None,
        }
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        let Some(handle) = self.sessions.get(&session) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        if !handle.connected {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        let max_len = match message.lane {
            Lane::UnreliableFast => {
                if handle.limits.max_unreliable_payload == 0 {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::UnsupportedLane,
                    });
                }
                handle.limits.max_unreliable_payload
            }
            Lane::ReliableBulk | Lane::ReliableOrdered => handle.limits.max_reliable_message,
        };
        if message.payload.len() > max_len {
            let actual = message.payload.len();
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual,
                    maximum: max_len,
                },
            });
        }

        let payload_len = message.payload.len();
        let lane_idx = message.lane.index();
        let tx = match message.lane {
            Lane::UnreliableFast => &handle.lane0_tx,
            Lane::ReliableOrdered => &handle.lane2_tx,
            Lane::ReliableBulk => {
                let pool_len = handle.bulk_slot_txs.len();
                let slot_idx = if pool_len <= 1 || payload_len <= handle.limits.preferred_bulk_chunk
                {
                    0
                } else {
                    let low_slots = pool_len - 1;
                    let rr = handle.bulk_rr_low.fetch_add(1, Ordering::Relaxed);
                    1 + (rr % low_slots)
                };
                let Some(slot_tx) = handle.bulk_slot_txs.get(slot_idx) else {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::NotConnected,
                    });
                };
                slot_tx
            }
        };

        // Reserve capacity BEFORE recording enqueue and publishing so consumer tasks can NEVER
        // run `record_dequeue` ahead of `record_enqueue`.
        match tx.try_reserve() {
            Ok(permit) => {
                if let Some(c) = handle.stats.lanes.get(lane_idx) {
                    c.record_enqueue(payload_len);
                }
                permit.send(message);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            }),
            Err(mpsc::error::TrySendError::Closed(())) => Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            }),
        }
    }

    fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.sessions.get(&session).and_then(|s| s.peer_id)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.sessions.get(&session).map(|s| s.capabilities)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.sessions.get(&session).map(|s| s.limits)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        let now = self.last_now;
        self.sessions
            .get(&session)
            .map(|s| s.stats.snapshot_telemetry(now))
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) -> bool {
        if let Some(sess) = self.sessions.get_mut(&session) {
            sess.connected = false;
            let _ = sess.close_tx.try_send(reason);
            true
        } else {
            false
        }
    }
}

impl Drop for DriverCore {
    fn drop(&mut self) {
        // Broadcast shutdown first so ALL active, unpolled, and handshaking sessions terminate
        // cleanly even if they have not been inserted into `self.sessions` yet.
        let _ = self.shutdown_tx.send(true);
        for sess in self.sessions.values() {
            let _ = sess.close_tx.try_send(DisconnectReason::LocalClose(0));
        }
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Native QUIC/WebTransport server implementing [`TransportDriver`].
pub struct WebTransportServerDriver {
    local_addr: SocketAddr,
    cert_sha256: [u8; 32],
    core: DriverCore,
}

impl WebTransportServerDriver {
    /// Binds a native WebTransport server endpoint on `bind_addr` using `identity`, `config`,
    /// `auth`, and Tokio runtime handle `rt`.
    pub fn bind(
        bind_addr: SocketAddr,
        identity: &SelfSignedIdentity,
        config: WebTransportConfig,
        auth: impl AuthHook + Send + 'static,
        rt: &Handle,
    ) -> Result<Self, WebTransportError> {
        config.validate()?;
        let server_cfg = ServerConfig::builder()
            .with_bind_address(bind_addr)
            .with_identity(identity.clone_identity())
            .keep_alive_interval(Some(Duration::from_millis(config.keepalive_interval_ms)))
            .max_idle_timeout(Some(Duration::from_millis(config.max_idle_timeout_ms)))
            .map_err(|_| WebTransportError::InvalidConfig("invalid max_idle_timeout_ms"))?
            .build();

        let _enter = rt.enter();
        let endpoint = Endpoint::server(server_cfg).map_err(WebTransportError::Io)?;
        let local_addr = endpoint.local_addr().map_err(WebTransportError::Io)?;
        let (event_tx, event_rx) = mpsc::channel(config.inbound_event_capacity);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut core = DriverCore::new(event_rx, config.inbound_event_capacity, shutdown_tx);

        let rt_clone = rt.clone();
        // Separate bounded pools: unauthenticated handshakes cannot starve authenticated sessions,
        // and `try_acquire_owned()` eliminates TOCTOU bursts and panic slot leaks.
        let handshake_sem = Arc::new(Semaphore::new(config.max_sessions.max(16)));
        let session_sem = Arc::new(Semaphore::new(config.max_sessions));
        let auth_shared: Arc<Mutex<Box<dyn AuthHook + Send>>> =
            Arc::new(Mutex::new(Box::new(auth)));

        let accept_task = rt.spawn(async move {
            let mut next_slot: u32 = 1;
            let mut generation: u32 = 1;
            loop {
                let incoming = tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    inc = endpoint.accept() => inc,
                };
                let Ok(hs_permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                    drop(incoming);
                    continue;
                };
                let session_id = SessionId::new(next_slot, generation);
                next_slot = next_slot.wrapping_add(1).max(1);
                if next_slot == 1 {
                    generation = generation.wrapping_add(1).max(1);
                }

                let tx = event_tx.clone();
                let auth_hook = Arc::clone(&auth_shared);
                let sess_sem = Arc::clone(&session_sem);
                let sess_shutdown = shutdown_rx.clone();
                let rt_inner = rt_clone.clone();
                rt_clone.spawn(async move {
                    run_server_session(
                        incoming,
                        session_id,
                        config,
                        auth_hook,
                        hs_permit,
                        sess_sem,
                        sess_shutdown,
                        tx,
                        rt_inner,
                    )
                    .await;
                });
            }
        });
        core.tasks.push(accept_task);

        Ok(Self {
            local_addr,
            cert_sha256: identity.cert_sha256(),
            core,
        })
    }

    /// Actual bound UDP socket address (useful when binding port `0` in tests).
    #[inline]
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Leaf certificate SHA-256 hash (`serverCertificateHashes` for browser & native clients).
    #[inline]
    #[must_use]
    pub const fn cert_sha256(&self) -> [u8; 32] {
        self.cert_sha256
    }

    /// Authenticated [`PeerId`] assigned by [`AuthHook`] for an active server session.
    #[inline]
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.core.peer_id(session)
    }
}

impl TransportDriver for WebTransportServerDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.core.poll(now, events, budget)
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        self.core.try_send(session, message)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.core.capabilities(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.core.payload_limits(session)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.core.telemetry(session)
    }

    fn flush(&mut self, now: Timestamp) {
        self.core.drain_channel_bounded(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        let _ = self.core.disconnect(session, reason);
    }
}

/// Native QUIC/WebTransport client implementing [`TransportDriver`].
pub struct WebTransportClientDriver {
    session_id: SessionId,
    core: DriverCore,
    cancelled_before_connect: bool,
}

impl WebTransportClientDriver {
    /// Initiates an asynchronous WebTransport connection to `url` (e.g. `"https://127.0.0.1:4433"`),
    /// presenting `auth_payload` on Lane 2 during handshake and emitting `TransportEvent::Connected`
    /// once the server accepts and the fixed `2..=4` bulk stream pool is established.
    pub fn connect(
        url: String,
        tls: ClientTlsConfig,
        auth_payload: Vec<u8>,
        config: WebTransportConfig,
        rt: &Handle,
    ) -> Result<Self, WebTransportError> {
        config.validate()?;
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WebTransportError::InvalidConfig(
                "auth_payload exceeds MAX_AUTH_PAYLOAD_BYTES",
            ));
        }
        let builder = ClientConfig::builder().with_bind_default();
        let client_cfg = match tls {
            ClientTlsConfig::NativeRoots => builder
                .with_native_certs()
                .keep_alive_interval(Some(Duration::from_millis(config.keepalive_interval_ms)))
                .max_idle_timeout(Some(Duration::from_millis(config.max_idle_timeout_ms)))
                .map_err(|_| WebTransportError::InvalidConfig("invalid max_idle_timeout_ms"))?
                .build(),
            ClientTlsConfig::ServerCertificateHashes(hashes) => {
                if hashes.is_empty() {
                    return Err(WebTransportError::InvalidConfig(
                        "server certificate hashes must not be empty",
                    ));
                }
                let wt_hashes: Vec<Sha256Digest> =
                    hashes.into_iter().map(Sha256Digest::new).collect();
                builder
                    .with_server_certificate_hashes(wt_hashes)
                    .keep_alive_interval(Some(Duration::from_millis(config.keepalive_interval_ms)))
                    .max_idle_timeout(Some(Duration::from_millis(config.max_idle_timeout_ms)))
                    .map_err(|_| WebTransportError::InvalidConfig("invalid max_idle_timeout_ms"))?
                    .build()
            }
        };

        let _enter = rt.enter();
        let endpoint = Endpoint::client(client_cfg).map_err(WebTransportError::Io)?;
        let (event_tx, event_rx) = mpsc::channel(config.inbound_event_capacity);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut core = DriverCore::new(event_rx, config.inbound_event_capacity, shutdown_tx);
        let session_id = SessionId::new(1, 1);

        let rt_inner = rt.clone();
        let conn_task = rt.spawn(async move {
            run_client_session(
                endpoint,
                url,
                auth_payload,
                session_id,
                config,
                shutdown_rx,
                event_tx,
                rt_inner,
            )
            .await;
        });
        core.tasks.push(conn_task);

        Ok(Self {
            session_id,
            core,
            cancelled_before_connect: false,
        })
    }

    /// Assigned client [`SessionId`].
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }
}

impl TransportDriver for WebTransportClientDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.core.poll(now, events, budget)
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        self.core.try_send(session, message)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.core.capabilities(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.core.payload_limits(session)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.core.telemetry(session)
    }

    fn flush(&mut self, now: Timestamp) {
        self.core.drain_channel_bounded(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if self.core.disconnect(session, reason) {
            return;
        }
        // Handle disconnect requested while client handshake is still in flight (or SessionReady
        // is still sitting undrained in `inbound_rx`): record in `terminated_sessions` so late
        // `SessionReady` / `Connected` can NEVER resurrect the cancelled session.
        if session == self.session_id && !self.cancelled_before_connect {
            self.cancelled_before_connect = true;
            let _ = self.core.shutdown_tx.send(true);
            for task in &self.core.tasks {
                task.abort();
            }
            if self.core.terminated_sessions.insert(session) {
                self.core
                    .pending_events
                    .retain(|ev| !matches!(ev, TransportEvent::Connected { session: s, .. } if *s == session));
                self.core
                    .pending_events
                    .push_back(TransportEvent::Disconnected { session, reason });
            }
        }
    }
}

fn current_max_unreliable_payload(conn: &Connection) -> usize {
    // Subtract 1 byte for `DATAGRAM_TAG_DATA`; report `0` if peer disabled QUIC datagrams.
    conn.max_datagram_size()
        .map_or(0, |raw| raw.saturating_sub(1))
}

fn current_payload_limits(
    conn: &Connection,
    max_reliable_message: usize,
    preferred_bulk_chunk: usize,
    revision: u32,
) -> PayloadLimits {
    PayloadLimits {
        max_unreliable_payload: current_max_unreliable_payload(conn),
        max_reliable_message,
        preferred_bulk_chunk,
        revision,
    }
}

/// Runs `fut` bounded by a shared `deadline` and immediate cancellation on `shutdown_rx`.
async fn run_until_deadline_or_shutdown<F>(
    deadline: tokio::time::Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
    fut: F,
) -> Result<F::Output, bool>
where
    F: std::future::IntoFuture,
{
    if *shutdown_rx.borrow() {
        return Err(true);
    }
    tokio::select! {
        biased;
        _ = shutdown_rx.changed() => Err(true),
        res = tokio::time::timeout_at(deadline, fut.into_future()) => {
            match res {
                Ok(val) => Ok(val),
                Err(_) => Err(false),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_server_session(
    incoming: wtransport::endpoint::IncomingSession,
    session_id: SessionId,
    config: WebTransportConfig,
    auth: Arc<Mutex<Box<dyn AuthHook + Send>>>,
    handshake_permit: OwnedSemaphorePermit,
    session_sem: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: mpsc::Sender<InternalEvent>,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let Ok(Ok(session_req)) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, incoming).await
    else {
        return;
    };
    let Ok(Ok(conn)) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, session_req.accept()).await
    else {
        return;
    };
    let conn = Arc::new(conn);
    let mut conn_guard = CloseConnOnDrop::new(Arc::clone(&conn));

    // Accept Lane 2 Ordered control stream first.
    let Ok(Ok((mut ord_send, mut ord_recv))) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, conn.accept_bi()).await
    else {
        conn_guard.close_now(1, b"handshake timeout");
        return;
    };
    let mut role_buf = [0u8; 1];
    if !matches!(
        run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown_rx,
            ord_recv.read_exact(&mut role_buf)
        )
        .await,
        Ok(Ok(()))
    ) || role_buf[0] != STREAM_ROLE_ORDERED
    {
        conn_guard.close_now(2, b"expected ordered stream");
        return;
    }

    let Ok(Ok((tag, body))) = run_until_deadline_or_shutdown(
        deadline,
        &mut shutdown_rx,
        read_stream_frame(&mut ord_recv, 7 + MAX_AUTH_PAYLOAD_BYTES),
    )
    .await
    else {
        conn_guard.close_now(3, b"invalid handshake frame");
        return;
    };
    if tag != FRAME_TAG_HANDSHAKE_REQ {
        conn_guard.close_now(3, b"unexpected handshake tag");
        return;
    }
    let Ok(req) = decode_handshake_request(&body) else {
        conn_guard.close_now(3, b"malformed handshake");
        return;
    };

    let auth_result = {
        match auth.lock() {
            Ok(mut guard) => guard.authenticate(&req.auth_payload),
            Err(_) => Err(500),
        }
    };
    let peer_id = match auth_result {
        Ok(id) => id,
        Err(code) => {
            if let Ok(rej) = encode_handshake_reject(code, "auth rejected") {
                let _ = run_until_deadline_or_shutdown(
                    deadline,
                    &mut shutdown_rx,
                    ord_send.write_all(&rej),
                )
                .await;
                let _ =
                    run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, ord_send.finish())
                        .await;
                let close_wait =
                    deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
                let _ = run_until_deadline_or_shutdown(close_wait, &mut shutdown_rx, conn.closed())
                    .await;
            }
            conn_guard.close_now(4, b"auth rejected");
            return;
        }
    };

    // Acquire authenticated session capacity AFTER auth succeeds.
    let Ok(session_permit) = session_sem.try_acquire_owned() else {
        if let Ok(rej) = encode_handshake_reject(503, "server full") {
            let _ = run_until_deadline_or_shutdown(
                deadline,
                &mut shutdown_rx,
                ord_send.write_all(&rej),
            )
            .await;
            let _ =
                run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, ord_send.finish()).await;
            let close_wait = deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
            let _ =
                run_until_deadline_or_shutdown(close_wait, &mut shutdown_rx, conn.closed()).await;
        }
        conn_guard.close_now(5, b"server full");
        return;
    };

    // Symmetric limit negotiation: both sides adopt the shared minimum `max_reliable_message`.
    let negotiated_pool = clamp_bulk_streams(config.bulk_stream_pool_size).min(req.bulk_streams);
    let negotiated_max_rel_usize = config
        .max_reliable_message
        .min(req.max_reliable_message as usize);
    let negotiated_max_rel = u32::try_from(negotiated_max_rel_usize).unwrap_or(u32::MAX);
    let Ok(ok_frame) = encode_handshake_ok(negotiated_pool, negotiated_max_rel) else {
        conn_guard.close_now(5, b"encode handshake ok failed");
        return;
    };
    if !matches!(
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, ord_send.write_all(&ok_frame))
            .await,
        Ok(Ok(()))
    ) {
        return;
    }

    // Accept the fixed pool of `negotiated_pool` (2..=4) long-lived bulk streams ONCE.
    let mut bulk_slots: Vec<Option<(SendStream, RecvStream)>> =
        (0..usize::from(negotiated_pool)).map(|_| None).collect();
    for _ in 0..negotiated_pool {
        let Ok(Ok((s, mut r))) =
            run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, conn.accept_bi()).await
        else {
            conn_guard.close_now(6, b"bulk pool setup timeout");
            return;
        };
        let mut b_role = [0u8; 1];
        if !matches!(
            run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, r.read_exact(&mut b_role))
                .await,
            Ok(Ok(()))
        ) {
            conn_guard.close_now(6, b"bulk role read failed");
            return;
        }
        let Ok(Some(slot)) = parse_stream_role(b_role[0], negotiated_pool) else {
            conn_guard.close_now(7, b"invalid bulk role");
            return;
        };
        let Some(slot_entry) = bulk_slots.get_mut(usize::from(slot)) else {
            conn_guard.close_now(7, b"bulk slot out of range");
            return;
        };
        if slot_entry.is_some() {
            conn_guard.close_now(7, b"duplicate bulk role");
            return;
        }
        *slot_entry = Some((s, r));
    }

    let mut bulk_streams = Vec::with_capacity(usize::from(negotiated_pool));
    for opt in bulk_slots {
        let Some(pair) = opt else {
            conn_guard.close_now(7, b"incomplete bulk pool");
            return;
        };
        bulk_streams.push(pair);
    }

    // Release handshake permit now that the authenticated session permit is held.
    drop(handshake_permit);

    run_active_session(
        conn,
        conn_guard,
        session_id,
        Some(peer_id),
        config,
        negotiated_max_rel_usize,
        (ord_send, ord_recv),
        bulk_streams,
        Some(session_permit),
        shutdown_rx,
        event_tx,
        rt,
        true,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_client_session(
    endpoint: Endpoint<wtransport::endpoint::endpoint_side::Client>,
    url: String,
    auth_payload: Vec<u8>,
    session_id: SessionId,
    config: WebTransportConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: mpsc::Sender<InternalEvent>,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let conn =
        match run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, endpoint.connect(&url))
            .await
        {
            Ok(Ok(c)) => Arc::new(c),
            Ok(Err(_)) => {
                let _ = event_tx
                    .send(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::TransportFault(1),
                    })
                    .await;
                return;
            }
            Err(true) => return,
            Err(false) => {
                let _ = event_tx
                    .send(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::TimedOut,
                    })
                    .await;
                return;
            }
        };
    let mut conn_guard = CloseConnOnDrop::new(Arc::clone(&conn));

    let Ok(Ok(opening)) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, conn.open_bi()).await
    else {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TimedOut,
            })
            .await;
        return;
    };
    let Ok(Ok((mut ord_send, mut ord_recv))) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, opening).await
    else {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(2),
            })
            .await;
        return;
    };

    if !matches!(
        run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown_rx,
            ord_send.write_all(&[STREAM_ROLE_ORDERED])
        )
        .await,
        Ok(Ok(()))
    ) {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(3),
            })
            .await;
        return;
    }
    let req_pool = clamp_bulk_streams(config.bulk_stream_pool_size);
    let client_max_rel = u32::try_from(config.max_reliable_message).unwrap_or(u32::MAX);
    let Ok(req_frame) = encode_handshake_request(req_pool, client_max_rel, &auth_payload) else {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(4),
            })
            .await;
        return;
    };
    if !matches!(
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, ord_send.write_all(&req_frame))
            .await,
        Ok(Ok(()))
    ) {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(5),
            })
            .await;
        return;
    }

    let (resp_tag, resp_body) = match run_until_deadline_or_shutdown(
        deadline,
        &mut shutdown_rx,
        read_stream_frame(&mut ord_recv, 4096),
    )
    .await
    {
        Ok(Ok(frame)) => frame,
        Ok(Err(_)) => {
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(10),
                })
                .await;
            return;
        }
        Err(true) => return,
        Err(false) => {
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TimedOut,
                })
                .await;
            return;
        }
    };

    let (negotiated_pool, negotiated_max_rel) =
        match decode_handshake_response(resp_tag, &resp_body) {
            Ok(HandshakeResponse::Accepted {
                bulk_streams,
                max_reliable_message,
                ..
            }) => (
                bulk_streams,
                (max_reliable_message as usize).min(config.max_reliable_message),
            ),
            Ok(HandshakeResponse::Rejected { reason_code, .. }) => {
                conn_guard.close_now(4, b"auth rejected");
                let _ = event_tx
                    .send(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::AuthRejected(reason_code),
                    })
                    .await;
                return;
            }
            Err(_) => {
                conn_guard.close_now(3, b"invalid handshake response");
                let _ = event_tx
                    .send(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::TransportFault(6),
                    })
                    .await;
                return;
            }
        };

    // Open the fixed `2..=4` bulk stream pool ONCE for the lifetime of the connection!
    let mut bulk_streams = Vec::with_capacity(usize::from(negotiated_pool));
    for slot in 0..negotiated_pool {
        let Ok(Ok(opening_b)) =
            run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, conn.open_bi()).await
        else {
            conn_guard.close_now(6, b"bulk open failed");
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(7),
                })
                .await;
            return;
        };
        let Ok(Ok((mut s, r))) =
            run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, opening_b).await
        else {
            conn_guard.close_now(6, b"bulk open failed");
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(8),
                })
                .await;
            return;
        };
        if !matches!(
            run_until_deadline_or_shutdown(
                deadline,
                &mut shutdown_rx,
                s.write_all(&[bulk_role_for_slot(slot)])
            )
            .await,
            Ok(Ok(()))
        ) {
            conn_guard.close_now(6, b"bulk role write failed");
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(9),
                })
                .await;
            return;
        }
        bulk_streams.push((s, r));
    }

    run_active_session(
        conn,
        conn_guard,
        session_id,
        None,
        config,
        negotiated_max_rel,
        (ord_send, ord_recv),
        bulk_streams,
        None,
        shutdown_rx,
        event_tx,
        rt,
        false,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_active_session(
    conn: Arc<Connection>,
    mut conn_guard: CloseConnOnDrop,
    session_id: SessionId,
    peer_id: Option<PeerId>,
    config: WebTransportConfig,
    max_reliable_message: usize,
    ordered_stream: (SendStream, RecvStream),
    bulk_streams: Vec<(SendStream, RecvStream)>,
    _session_permit: Option<OwnedSemaphorePermit>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: mpsc::Sender<InternalEvent>,
    rt: Handle,
    reject_extra_peer_streams: bool,
) {
    let limits =
        current_payload_limits(&conn, max_reliable_message, config.preferred_bulk_chunk, 1);
    let mut caps = config.capabilities();
    caps.max_reliable_message = max_reliable_message;

    let stats = Arc::new(SharedSessionStats::new(limits));
    stats.store_rtt(conn.rtt());

    let (lane0_tx, mut lane0_rx) = mpsc::channel::<OutboundMessage>(config.per_lane_queue_capacity);
    let (lane2_tx, mut lane2_rx) = mpsc::channel::<OutboundMessage>(config.per_lane_queue_capacity);
    let (close_tx, mut close_rx) = mpsc::channel::<DisconnectReason>(4);

    // Direct per-slot channels for the fixed 2..=4 bulk pool (zero double-buffering and zero
    // BulkHigh HoL blocking behind BulkLow).
    let pool_len = bulk_streams.len().max(1);
    let per_slot_cap = (config.per_lane_queue_capacity / pool_len).max(1);
    let mut bulk_slot_txs = Vec::with_capacity(pool_len);
    let mut bulk_slot_rxs = Vec::with_capacity(pool_len);
    for _ in 0..bulk_streams.len() {
        let (tx, rx) = mpsc::channel::<OutboundMessage>(per_slot_cap);
        bulk_slot_txs.push(tx);
        bulk_slot_rxs.push(rx);
    }

    let handle = SessionHandle {
        peer_id,
        lane0_tx,
        bulk_slot_txs,
        bulk_rr_low: AtomicUsize::new(0),
        lane2_tx,
        close_tx,
        capabilities: caps,
        limits,
        stats: Arc::clone(&stats),
        connected: true,
    };
    if event_tx
        .send(InternalEvent::SessionReady {
            session: session_id,
            handle,
            limits,
        })
        .await
        .is_err()
    {
        conn_guard.close_now(0, b"driver dropped");
        return;
    }

    // `JoinSet` automatically aborts EVERY spawned child task on Drop (zero leaks on cancel!).
    let mut sub_tasks: JoinSet<()> = JoinSet::new();
    let (mut ord_send, mut ord_recv) = ordered_stream;

    // 1. Lane 0 Datagram sender task.
    {
        let c = Arc::clone(&conn);
        let st = Arc::clone(&stats);
        let ev_tx = event_tx.clone();
        sub_tasks.spawn_on(
            async move {
                while let Some(msg) = lane0_rx.recv().await {
                    let len = msg.payload.len();
                    let wire = encode_datagram_data(&msg.payload);
                    let send_res = c.send_datagram(wire);
                    if let Some(counter) = st.lanes.get(Lane::UnreliableFast.index()) {
                        counter.record_dequeue(len);
                    }
                    if send_res.is_ok() {
                        st.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
                    } else {
                        st.application_drops.fetch_add(1, Ordering::Relaxed);
                        if let Some(updated) = st.check_mtu_update(&c) {
                            let _ = ev_tx
                                .send(InternalEvent::LimitsChanged {
                                    session: session_id,
                                    limits: updated,
                                })
                                .await;
                        }
                    }
                }
            },
            &rt,
        );
    }

    // 2. Lane 0 Datagram receiver + dynamic MTU / RTT telemetry observer.
    {
        let c = Arc::clone(&conn);
        let ev_tx = event_tx.clone();
        let st = Arc::clone(&stats);
        sub_tasks.spawn_on(
            async move {
                while let Ok(dgram) = c.receive_datagram().await {
                    st.store_rtt(c.rtt());
                    if let Some(updated) = st.check_mtu_update(&c) {
                        let _ = ev_tx
                            .send(InternalEvent::LimitsChanged {
                                session: session_id,
                                limits: updated,
                            })
                            .await;
                    }
                    match decode_datagram(dgram.payload().as_ref()) {
                        Ok(DecodedDatagram::Data(bytes)) => {
                            if ev_tx
                                .send(InternalEvent::Inbound(InboundMessage {
                                    session: session_id,
                                    lane: Lane::UnreliableFast,
                                    payload: bytes.to_vec(),
                                    received_at: Timestamp::ZERO,
                                }))
                                .await
                                .is_err()
                            {
                                c.close(VarInt::from_u32(0), b"driver dropped");
                                break;
                            }
                        }
                        Ok(DecodedDatagram::Ping(seq)) => {
                            let pong = encode_keepalive_datagram(DATAGRAM_TAG_PONG, seq);
                            let _ = c.send_datagram(pong.as_slice());
                        }
                        Ok(DecodedDatagram::Pong(_)) | Err(_) => {}
                    }
                }
            },
            &rt,
        );
    }

    // 3. Lane 2 Ordered sender task (strictly single ordered FIFO stream).
    {
        let c = Arc::clone(&conn);
        let st = Arc::clone(&stats);
        sub_tasks.spawn_on(
            async move {
                while let Some(msg) = lane2_rx.recv().await {
                    let len = msg.payload.len();
                    let encoded =
                        encode_stream_frame(FRAME_TAG_DATA, &msg.payload, max_reliable_message);
                    let write_ok = match encoded {
                        Ok(frame) => {
                            let ok = ord_send.write_all(&frame).await.is_ok();
                            if ok {
                                st.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
                            }
                            ok
                        }
                        Err(_) => true,
                    };
                    if let Some(counter) = st.lanes.get(Lane::ReliableOrdered.index()) {
                        counter.record_dequeue(len);
                    }
                    if !write_ok {
                        c.close(VarInt::from_u32(10), b"lane2 write error");
                        break;
                    }
                }
            },
            &rt,
        );
    }

    // 4. Lane 2 Ordered receiver task (fails closed on malformed frame or unexpected EOF/RESET!).
    {
        let c = Arc::clone(&conn);
        let ev_tx = event_tx.clone();
        sub_tasks.spawn_on(
            async move {
                loop {
                    match read_stream_frame(&mut ord_recv, max_reliable_message).await {
                        Ok((tag, payload)) => {
                            if tag != FRAME_TAG_DATA {
                                c.close(VarInt::from_u32(11), b"invalid lane2 frame tag");
                                break;
                            }
                            if ev_tx
                                .send(InternalEvent::Inbound(InboundMessage {
                                    session: session_id,
                                    lane: Lane::ReliableOrdered,
                                    payload,
                                    received_at: Timestamp::ZERO,
                                }))
                                .await
                                .is_err()
                            {
                                c.close(VarInt::from_u32(0), b"driver dropped");
                                break;
                            }
                        }
                        Err(_) => {
                            c.close(VarInt::from_u32(11), b"lane2 stream closed");
                            break;
                        }
                    }
                }
            },
            &rt,
        );
    }

    // 5. Lane 1 Fixed Bulk Stream Pool (`2..=4` direct per-slot tasks, ZERO dynamic opens!).
    for ((mut b_send, mut b_recv), mut slot_rx) in bulk_streams.into_iter().zip(bulk_slot_rxs) {
        let c_tx = Arc::clone(&conn);
        let st_tx = Arc::clone(&stats);
        sub_tasks.spawn_on(
            async move {
                while let Some(msg) = slot_rx.recv().await {
                    let len = msg.payload.len();
                    let encoded =
                        encode_stream_frame(FRAME_TAG_DATA, &msg.payload, max_reliable_message);
                    let write_ok = match encoded {
                        Ok(frame) => {
                            let ok = b_send.write_all(&frame).await.is_ok();
                            if ok {
                                st_tx.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
                            }
                            ok
                        }
                        Err(_) => true,
                    };
                    if let Some(counter) = st_tx.lanes.get(Lane::ReliableBulk.index()) {
                        counter.record_dequeue(len);
                    }
                    if !write_ok {
                        c_tx.close(VarInt::from_u32(12), b"lane1 write error");
                        break;
                    }
                }
            },
            &rt,
        );

        let c_rx = Arc::clone(&conn);
        let ev_tx = event_tx.clone();
        sub_tasks.spawn_on(
            async move {
                loop {
                    match read_stream_frame(&mut b_recv, max_reliable_message).await {
                        Ok((tag, payload)) => {
                            if tag != FRAME_TAG_DATA {
                                c_rx.close(VarInt::from_u32(13), b"invalid lane1 frame tag");
                                break;
                            }
                            if ev_tx
                                .send(InternalEvent::Inbound(InboundMessage {
                                    session: session_id,
                                    lane: Lane::ReliableBulk,
                                    payload,
                                    received_at: Timestamp::ZERO,
                                }))
                                .await
                                .is_err()
                            {
                                c_rx.close(VarInt::from_u32(0), b"driver dropped");
                                break;
                            }
                        }
                        Err(_) => {
                            c_rx.close(VarInt::from_u32(13), b"lane1 stream closed");
                            break;
                        }
                    }
                }
            },
            &rt,
        );
    }

    // 6. Keepalive ping & periodic RTT/MTU sampler (keeps MTU fresh even for outbound-only peers).
    {
        let c = Arc::clone(&conn);
        let st = Arc::clone(&stats);
        let ev_tx = event_tx.clone();
        let interval_ms = config.keepalive_interval_ms.max(250);
        sub_tasks.spawn_on(
            async move {
                let mut seq: u64 = 1;
                let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
                loop {
                    ticker.tick().await;
                    st.store_rtt(c.rtt());
                    if let Some(updated) = st.check_mtu_update(&c) {
                        let _ = ev_tx
                            .send(InternalEvent::LimitsChanged {
                                session: session_id,
                                limits: updated,
                            })
                            .await;
                    }
                    let ping = encode_keepalive_datagram(DATAGRAM_TAG_PING, seq);
                    seq = seq.wrapping_add(1);
                    let _ = c.send_datagram(ping.as_slice());
                }
            },
            &rt,
        );
    }

    // 7. Server-side anti-stream-spam guard (closes peer trying to open streams beyond fixed pool;
    // binds full `Result` so closing connection exits cleanly without `select!` panic).
    if reject_extra_peer_streams {
        let c = Arc::clone(&conn);
        sub_tasks.spawn_on(
            async move {
                tokio::select! {
                    res = c.accept_bi() => {
                        if res.is_ok() {
                            c.close(VarInt::from_u32(14), b"unexpected extra bi stream");
                        }
                    }
                    res = c.accept_uni() => {
                        if res.is_ok() {
                            c.close(VarInt::from_u32(15), b"unexpected extra uni stream");
                        }
                    }
                }
            },
            &rt,
        );
    }

    // Wait for local disconnect, driver shutdown (`watch`), channel drop (`None`), or remote close.
    let disconnect_reason = if *shutdown_rx.borrow() {
        conn_guard.close_now(0, b"driver shutdown");
        DisconnectReason::LocalClose(0)
    } else {
        tokio::select! {
            res = close_rx.recv() => {
                conn_guard.close_now(0, b"local disconnect");
                res.unwrap_or(DisconnectReason::LocalClose(0))
            }
            _ = shutdown_rx.changed() => {
                conn_guard.close_now(0, b"driver shutdown");
                DisconnectReason::LocalClose(0)
            }
            _ = conn.closed() => DisconnectReason::RemoteClose(0),
        }
    };

    sub_tasks.abort_all();
    drop(sub_tasks);
    let _ = event_tx
        .send(InternalEvent::Disconnected {
            session: session_id,
            reason: disconnect_reason,
        })
        .await;
}
