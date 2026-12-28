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

mod auth;
mod handshake;
mod queue;
mod supervisor;
#[cfg(test)]
mod tests;

use auth::AuthExecutor;
use handshake::{run_client_session, run_server_session};
use queue::{EventReceiver, EventSender, InboundCredit, QueuedMessage};

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, LaneTelemetry,
    OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome, RejectedMessage,
    ReliabilityOwner, SendError, SessionId, SessionIdAllocator, Timestamp, TransportCapabilities,
    TransportDriver, TransportEvent, TransportTelemetry, UnreliableCapability,
    drain_session_fenced_events,
};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use wtransport::tls::Sha256Digest;
use wtransport::{
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, VarInt,
};

use crate::identity::SelfSignedIdentity;
use crate::protocol::MAX_AUTH_PAYLOAD_BYTES;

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
    /// Payload bytes shared by the inbound channel and staged events (default 16 MiB).
    /// Control events have separate slot credits and consume no payload bytes.
    pub max_inbound_bytes: usize,
    /// Total payload bytes queued across all lanes of one session (default 4 MiB).
    pub max_outbound_bytes_per_session: usize,
    /// Maximum time between successful writes on a reliable stream.
    pub reliable_write_timeout: Duration,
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
            max_inbound_bytes: 16 * 1024 * 1024,
            max_outbound_bytes_per_session: 4 * 1024 * 1024,
            reliable_write_timeout: Duration::from_secs(5),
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
        let largest = self.max_reliable_message;
        if largest > (u32::MAX as usize).saturating_sub(1) {
            return Err(WebTransportError::InvalidConfig("frame length exceeds u32"));
        }
        if [
            self.per_lane_queue_capacity,
            self.inbound_event_capacity,
            self.max_sessions,
            self.max_inbound_bytes,
            self.max_outbound_bytes_per_session,
        ]
        .iter()
        .any(|&n| n > Semaphore::MAX_PERMITS)
        {
            return Err(WebTransportError::InvalidConfig(
                "capacity exceeds semaphore limit",
            ));
        }
        if self.max_inbound_bytes < largest || self.max_outbound_bytes_per_session < largest {
            return Err(WebTransportError::InvalidConfig(
                "byte budget cannot hold a maximum payload",
            ));
        }
        let now = std::time::Instant::now();
        if [
            self.reliable_write_timeout,
            Duration::from_millis(self.handshake_timeout_ms),
            Duration::from_millis(self.keepalive_interval_ms),
            Duration::from_millis(self.max_idle_timeout_ms),
        ]
        .iter()
        .any(|&timeout| timeout.is_zero() || now.checked_add(timeout).is_none())
        {
            return Err(WebTransportError::InvalidConfig("invalid timeout"));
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
        self.queued_messages.fetch_sub(1, Ordering::Relaxed);
        self.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct SharedSessionStats {
    rtt_us: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    application_drops: AtomicU64,
    max_fast_bytes: usize,
    total_queued_bytes: AtomicUsize,
    limits_state: Mutex<PayloadLimits>,
    lanes: [AtomicLaneCounters; 3],
    clock: Arc<AtomicU64>,
    max_outbound_bytes: usize,
}

impl SharedSessionStats {
    const RTT_UNSET: u64 = u64::MAX;

    fn new(
        initial_limits: PayloadLimits,
        config: WebTransportConfig,
        clock: Arc<AtomicU64>,
    ) -> Self {
        Self {
            rtt_us: AtomicU64::new(Self::RTT_UNSET),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            application_drops: AtomicU64::new(0),
            max_fast_bytes: config
                .max_inbound_bytes
                .min(config.max_outbound_bytes_per_session),
            total_queued_bytes: AtomicUsize::new(0),
            limits_state: Mutex::new(initial_limits),
            clock,
            max_outbound_bytes: config.max_outbound_bytes_per_session,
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
        let mut guard = self
            .limits_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let new_max = current_max_unreliable_payload(conn).min(self.max_fast_bytes);
        if new_max == guard.max_unreliable_payload {
            return None;
        }
        guard.max_unreliable_payload = new_max;
        guard.revision = guard.revision.saturating_add(1);
        Some(*guard)
    }

    fn record_enqueue(&self, lane: Lane, bytes: usize) {
        if let Some(c) = self.lanes.get(lane.index()) {
            c.record_enqueue(bytes);
        }
        self.total_queued_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_dequeue(&self, lane: Lane, bytes: usize) {
        if let Some(c) = self.lanes.get(lane.index()) {
            c.record_dequeue(bytes);
        }
        self.total_queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }

    fn drop_expired(&self, message: &OutboundMessage) -> bool {
        if message.lane == Lane::UnreliableFast
            && message.is_expired(Timestamp::from_micros(self.clock.load(Ordering::Acquire)))
        {
            self.application_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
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
            ..TransportTelemetry::default()
        }
    }
}

struct SessionHandle {
    peer_id: Option<PeerId>,
    lane0_tx: mpsc::Sender<QueuedMessage>,
    /// Direct per-slot senders for the fixed `2..=4` bulk stream pool (zero double-buffering,
    /// zero `BulkHigh` HoL blocking behind `BulkLow`).
    bulk_slot_txs: Vec<mpsc::Sender<QueuedMessage>>,
    bulk_rr_low: AtomicUsize,
    lane2_tx: mpsc::Sender<QueuedMessage>,
    close_tx: mpsc::Sender<DisconnectReason>,
    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    stats: Arc<SharedSessionStats>,
    connected: bool,
    terminal_pending: bool,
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

/// Core shared Sans-IO state machine backing both server and client drivers.
struct DriverCore {
    sessions: BTreeMap<SessionId, SessionHandle>,
    // A client can cancel its sole connection until Connected is delivered.
    opening: Option<SessionId>,
    inbound_rx: EventReceiver,
    pending_events: VecDeque<(TransportEvent, Option<InboundCredit>)>,
    clock: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    client_task: Option<JoinHandle<()>>,
}

impl DriverCore {
    fn new(
        inbound_rx: EventReceiver,
        clock: Arc<AtomicU64>,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            sessions: BTreeMap::new(),
            opening: None,
            inbound_rx,
            pending_events: VecDeque::new(),
            clock,
            shutdown_tx,
            tasks: Vec::new(),
            client_task: None,
        }
    }

    fn drain_channel_bounded(&mut self, now: Timestamp) {
        self.clock.fetch_max(now.as_micros(), Ordering::Release);
        // Each staged event still owns its admission credits. Bound the work of one
        // drain even if producers keep refilling the channel with stale events.
        for _ in 0..self.inbound_rx.len() {
            let Ok((ev, credit)) = self.inbound_rx.try_recv() else {
                break;
            };
            let event = match ev {
                InternalEvent::SessionReady {
                    session,
                    handle,
                    limits,
                } => {
                    let peer_id = handle.peer_id;
                    let capabilities = handle.capabilities;
                    self.sessions.insert(session, handle);
                    TransportEvent::Connected {
                        session,
                        peer_id,
                        capabilities,
                        limits,
                    }
                }
                InternalEvent::Inbound(mut msg) => {
                    // SessionId includes the generation. Late data from a retired slot
                    // cannot match a new connection with the same index.
                    let Some(sess) = self.sessions.get(&msg.session).filter(|s| s.connected) else {
                        continue;
                    };
                    msg.received_at = now;
                    sess.stats
                        .rx_bytes
                        .fetch_add(msg.payload.len() as u64, Ordering::Relaxed);
                    TransportEvent::Message(msg)
                }
                InternalEvent::LimitsChanged { session, limits } => {
                    let Some(sess) = self.sessions.get_mut(&session).filter(|s| s.connected) else {
                        continue;
                    };
                    if limits.revision <= sess.limits.revision {
                        continue;
                    }
                    sess.limits = limits;
                    sess.capabilities.unreliable = unreliable_capability(limits);
                    // Coalesce repeated per-session MTU updates in place and release the new
                    // control permit immediately so oscillating paths cannot starve `control`.
                    if let Some((
                        TransportEvent::PayloadLimitsChanged {
                            limits: pending, ..
                        },
                        _,
                    )) = self.pending_events.iter_mut().find(|(ev, _)| {
                        matches!(
                            ev,
                            TransportEvent::PayloadLimitsChanged { session: s, .. } if *s == session
                        )
                    }) {
                        *pending = limits;
                        continue;
                    }
                    TransportEvent::PayloadLimitsChanged { session, limits }
                }
                InternalEvent::Disconnected { session, reason } => {
                    if let Some(sess) = self.sessions.get_mut(&session) {
                        if sess.terminal_pending {
                            continue;
                        }
                        sess.connected = false;
                        sess.terminal_pending = true;
                    } else if self.opening == Some(session) {
                        self.opening = None;
                    } else {
                        continue;
                    }
                    TransportEvent::Disconnected { session, reason }
                }
            };
            self.pending_events.push_back((event, Some(credit)));
        }
    }

    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.drain_channel_bounded(now);
        let sessions = &mut self.sessions;
        let opening = &mut self.opening;
        let mut outcome = drain_session_fenced_events(
            &mut self.pending_events,
            budget,
            |(event, _)| event.session_id(),
            |(event, _)| event.budget_bytes(),
            |(event, _credit)| {
                let session = event.session_id();
                if matches!(event, TransportEvent::Disconnected { .. }) {
                    sessions.remove(&session);
                } else if matches!(event, TransportEvent::Connected { .. }) {
                    *opening = None;
                }
                events.push(event);
            },
        );
        outcome.has_pending_work = !self.pending_events.is_empty() || !self.inbound_rx.is_empty();
        outcome
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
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
        handle
            .stats
            .clock
            .fetch_max(now.as_micros(), Ordering::Release);
        if message.lane == Lane::UnreliableFast && message.is_expired(now) {
            handle
                .stats
                .application_drops
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        let payload_len = message.payload.len();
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
                permit.send(QueuedMessage::reserve(&handle.stats, message)?);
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
        self.sessions
            .get(&session)
            .filter(|s| s.connected)
            .map(|s| s.capabilities)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.sessions
            .get(&session)
            .filter(|s| s.connected)
            .map(|s| s.limits)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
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
            if sess.connected {
                let _ = sess.close_tx.try_send(DisconnectReason::LocalClose(0));
            }
        }
        for task in &self.tasks {
            task.abort();
        }
        // An established client supervisor drains the explicit close reason first.
        // Detach it so its Connection guard cannot replace the code with zero.
        if self.opening.is_some()
            && let Some(task) = self.client_task.take()
        {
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
    ///
    /// One dedicated OS thread per server invokes the synchronous AuthHook serially,
    /// outside the Tokio runtime and the polling thread. Queueing and execution share
    /// the handshake deadline. Cancellation skips queued work but cannot interrupt a
    /// running hook, so callbacks should bound their own I/O. Dropping the last sender
    /// lets the worker exit after its current callback without joining on the caller.
    /// A panic retires the worker and subsequent requests fail closed with code 500.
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
        let (event_tx, event_rx) = EventSender::channel(config);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut core = DriverCore::new(event_rx, event_tx.clock.clone(), shutdown_tx);

        let rt_clone = rt.clone();
        // Separate bounded pools: unauthenticated handshakes cannot starve authenticated sessions,
        // and `try_acquire_owned()` eliminates TOCTOU bursts and panic slot leaks.
        let handshake_sem = Arc::new(Semaphore::new(config.max_sessions.max(16)));
        let session_sem = Arc::new(Semaphore::new(config.max_sessions));
        let auth_shared = AuthExecutor::start(auth, config.max_sessions.max(16))
            .map_err(WebTransportError::Io)?;

        let accept_task = rt.spawn(async move {
            let mut ids = SessionIdAllocator::new();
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
                let session_id = ids.alloc();
                let tx = event_tx.for_session();
                let auth_hook = auth_shared.clone();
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
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.core.try_send(session, message, now)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.core.capabilities(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.core.payload_limits(session)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.core.telemetry(session, now)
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
        let (event_tx, event_rx) = EventSender::channel(config);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut core = DriverCore::new(event_rx, event_tx.clock.clone(), shutdown_tx);
        let session_id = SessionId::new(1, 1);
        core.opening = Some(session_id);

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
        core.client_task = Some(conn_task);

        Ok(Self { session_id, core })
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
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.core.try_send(session, message, now)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.core.capabilities(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.core.payload_limits(session)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.core.telemetry(session, now)
    }

    fn flush(&mut self, now: Timestamp) {
        self.core.drain_channel_bounded(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if self.core.opening == Some(session) {
            // A client owns exactly one producer. Drop its receiver as well as aborting
            // the task, so even a previously reserved SessionReady cannot resurrect it.
            self.core.opening = None;
            let _ = self.core.shutdown_tx.send(true);
            if let Some(task) = self.core.client_task.take() {
                task.abort();
            }
            self.core.inbound_rx = mpsc::channel(1).1;
            self.core.sessions.clear();
            self.core.pending_events.clear();
            self.core
                .pending_events
                .push_back((TransportEvent::Disconnected { session, reason }, None));
        } else {
            self.core.disconnect(session, reason);
        }
    }
}

fn unreliable_capability(limits: PayloadLimits) -> UnreliableCapability {
    if limits.max_unreliable_payload == 0 {
        UnreliableCapability::Unsupported
    } else {
        UnreliableCapability::Datagram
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
