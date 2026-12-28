//! Native `ws://` / `wss://` `ReliableFallback` server and client drivers implementing
//! `reelback_core::TransportDriver` (ADR-0003).
//!
//! Hardened against standalone `wss://` Rustls provider panics, slow-reader stalls, transient
//! `accept()` errors, unauthenticated slot exhaustion, queue-counter races, and leaked tasks
//! on `Drop`.

mod auth;
mod queue;
#[cfg(test)]
mod tests;
use auth::AuthExecutor;
use queue::{EventReceiver, EventSender, InboundCredit, LatestSnapshotSlot, QueuedMessage};

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, LaneTelemetry,
    OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome, RejectedMessage,
    ReliabilityOwner, SendError, SessionId, SessionIdAllocator, Timestamp, TransportCapabilities,
    TransportDriver, TransportEvent, TransportTelemetry, UnreliableCapability,
    drain_session_fenced_events,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpSocket;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
#[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
use tokio_tungstenite::connect_async_tls_with_config;
#[cfg(not(any(feature = "native-roots", feature = "webpki-roots")))]
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig as TungsteniteConfig};
use tokio_tungstenite::{WebSocketStream, accept_async_with_config};

use crate::protocol::{
    HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES, decode_data_frame, decode_handshake_request,
    decode_handshake_response, encode_data_frame, encode_handshake_ok, encode_handshake_reject,
    encode_handshake_request,
};

/// Errors returned when binding or connecting a [`WebSocketServerDriver`] or [`WebSocketClientDriver`].
#[derive(Debug)]
pub enum WebSocketError {
    /// Underlying TCP listener or I/O error.
    Io(std::io::Error),
    /// Invalid driver configuration.
    InvalidConfig(&'static str),
}

impl fmt::Display for WebSocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "websocket I/O error: {e}"),
            Self::InvalidConfig(msg) => write!(f, "invalid websocket config: {msg}"),
        }
    }
}

impl std::error::Error for WebSocketError {}

/// Configuration shared by [`WebSocketServerDriver`] and [`WebSocketClientDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketConfig {
    /// Maximum single reliable message payload in bytes (default `256 KiB`).
    pub max_reliable_message: usize,
    /// Advertised `Lane::UnreliableFast` payload ceiling (default `1200` bytes).
    pub max_unreliable_payload: usize,
    /// Preferred bulk chunk size advertised in [`PayloadLimits`] (default `16 KiB`).
    pub preferred_bulk_chunk: usize,
    /// At this many queued bytes excluding the pending snapshot (default 64 KiB),
    /// shed both pending and incoming replaceable snapshots. Other messages retain FIFO order.
    pub ws_backpressure_bytes: usize,
    /// Per-lane FIFO capacity per session. Fast snapshots have a separate single slot.
    pub per_lane_queue_capacity: usize,
    /// Shared inbound event queue capacity.
    pub inbound_event_capacity: usize,
    /// Maximum concurrent authenticated sessions on a server listener.
    pub max_sessions: usize,
    /// Payload bytes shared by the inbound channel and staged events (default 16 MiB).
    /// Control events have separate slot credits and consume no payload bytes.
    pub max_inbound_bytes: usize,
    /// Total payload bytes queued across all lanes of one session (default 4 MiB).
    pub max_outbound_bytes_per_session: usize,
    /// Maximum time to send and flush one WebSocket frame.
    pub reliable_write_timeout: Duration,
    /// Overall handshake completion deadline in milliseconds.
    pub handshake_timeout_ms: u64,
    /// WebSocket ping keepalive interval in milliseconds.
    pub keepalive_interval_ms: u64,
    /// Idle / slow-write timeout in milliseconds if no traffic/pong/progress occurs.
    pub idle_timeout_ms: u64,
    /// Whether the server listener sits behind a TLS reverse proxy (advertises `encrypted: true`).
    pub behind_tls_proxy: bool,
    /// Optional OS TCP send buffer (`SO_SNDBUF`) ceiling in bytes applied to server sockets.
    ///
    /// Leaving this `None` uses the OS default (often 256 KiB–4 MiB with Linux `tcp_wmem`
    /// autotuning), which lets the kernel swallow hundreds of stale 60 Hz snapshots before
    /// user-space `LatestSnapshotSlot` backpressure can engage. Setting a tight bound (e.g.
    /// `Some(16 * 1024)` in [`Self::wan_fallback`]) forces congestion backpressure up into
    /// Latest-Wins snapshot coalescing promptly.
    pub tcp_send_buffer_bytes: Option<u32>,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            max_reliable_message: 256 * 1024,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 16 * 1024,
            ws_backpressure_bytes: 64 * 1024,
            per_lane_queue_capacity: 256,
            inbound_event_capacity: 4096,
            max_sessions: 128,
            max_inbound_bytes: 16 * 1024 * 1024,
            max_outbound_bytes_per_session: 4 * 1024 * 1024,
            reliable_write_timeout: Duration::from_secs(5),
            handshake_timeout_ms: 5_000,
            keepalive_interval_ms: 2_000,
            idle_timeout_ms: 30_000,
            behind_tls_proxy: false,
            tcp_send_buffer_bytes: None,
        }
    }
}

impl WebSocketConfig {
    /// Tighter FIFO, snapshot backlog, and OS `SO_SNDBUF` limits for public WAN fallback links.
    #[must_use]
    pub fn wan_fallback() -> Self {
        Self {
            ws_backpressure_bytes: 16 * 1024,
            per_lane_queue_capacity: 64,
            tcp_send_buffer_bytes: Some(16 * 1024),
            ..Self::default()
        }
    }

    /// Validates configuration invariants before starting a server or client driver.
    pub fn validate(&self) -> Result<(), WebSocketError> {
        if self.max_reliable_message == 0 || self.max_unreliable_payload == 0 {
            return Err(WebSocketError::InvalidConfig(
                "payload size limits must be > 0",
            ));
        }
        if self.per_lane_queue_capacity == 0 || self.inbound_event_capacity == 0 {
            return Err(WebSocketError::InvalidConfig(
                "queue capacities must be > 0",
            ));
        }
        if self.max_sessions == 0 {
            return Err(WebSocketError::InvalidConfig("max_sessions must be > 0"));
        }
        let largest = self.max_reliable_message.max(self.max_unreliable_payload);
        if largest > (u32::MAX as usize).saturating_sub(3) {
            return Err(WebSocketError::InvalidConfig("frame length exceeds u32"));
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
            return Err(WebSocketError::InvalidConfig(
                "capacity exceeds semaphore limit",
            ));
        }
        if self.max_inbound_bytes < largest || self.max_outbound_bytes_per_session < largest {
            return Err(WebSocketError::InvalidConfig(
                "byte budget cannot hold a maximum payload",
            ));
        }
        let now = std::time::Instant::now();
        if [
            self.reliable_write_timeout,
            Duration::from_millis(self.handshake_timeout_ms),
            Duration::from_millis(self.keepalive_interval_ms),
            Duration::from_millis(self.idle_timeout_ms),
        ]
        .iter()
        .any(|&timeout| timeout.is_zero() || now.checked_add(timeout).is_none())
        {
            return Err(WebSocketError::InvalidConfig("invalid timeout"));
        }
        if self.tcp_send_buffer_bytes == Some(0) {
            return Err(WebSocketError::InvalidConfig(
                "tcp_send_buffer_bytes must be > 0",
            ));
        }
        Ok(())
    }

    /// Capabilities advertised by WebSocket `ReliableFallback` sessions.
    #[must_use]
    pub const fn capabilities(&self, encrypted: bool) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::ReliableFallback,
            bulk: BulkCapability::ReliableOrdered,
            reliability_owner: [
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
            encrypted,
            native_telemetry: true,
        }
    }

    fn tungstenite_config(&self) -> TungsteniteConfig {
        // Cover the largest legal auth, fast, or reliable frame + header overhead.
        let max_payload = self
            .max_reliable_message
            .max(self.max_unreliable_payload)
            .max(MAX_AUTH_PAYLOAD_BYTES);
        let max_msg = max_payload.saturating_add(16);
        let mut cfg = TungsteniteConfig::default();
        cfg.max_message_size = Some(max_msg);
        cfg.max_frame_size = Some(max_msg);
        cfg
    }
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
struct SharedWsStats {
    rtt_us: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    application_drops: AtomicU64,
    total_queued_bytes: AtomicUsize,
    lanes: [AtomicLaneCounters; 3],
    clock: Arc<AtomicU64>,
    max_outbound_bytes: usize,
}

impl SharedWsStats {
    const RTT_UNSET: u64 = u64::MAX;

    fn new(config: WebSocketConfig, clock: Arc<AtomicU64>) -> Self {
        Self {
            rtt_us: AtomicU64::new(Self::RTT_UNSET),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            application_drops: AtomicU64::new(0),
            total_queued_bytes: AtomicUsize::new(0),
            clock,
            max_outbound_bytes: config.max_outbound_bytes_per_session,
            lanes: [
                AtomicLaneCounters::default(),
                AtomicLaneCounters::default(),
                AtomicLaneCounters::default(),
            ],
        }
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
                // Zero Double-ARQ: TCP/WebSocket owns wire reliability natively.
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

struct WsSessionHandle {
    peer_id: Option<PeerId>,
    lane0_tx: mpsc::Sender<QueuedMessage>,
    snapshot_slot: Arc<LatestSnapshotSlot>,
    lane1_tx: mpsc::Sender<QueuedMessage>,
    lane2_tx: mpsc::Sender<QueuedMessage>,
    close_tx: mpsc::Sender<DisconnectReason>,
    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    backpressure_bytes: usize,
    stats: Arc<SharedWsStats>,
    connected: bool,
    terminal_pending: bool,
}

impl Drop for WsSessionHandle {
    fn drop(&mut self) {
        self.snapshot_slot.close();
    }
}

enum InternalEvent {
    SessionReady {
        session: SessionId,
        handle: WsSessionHandle,
        limits: PayloadLimits,
    },
    Inbound(InboundMessage),
    Disconnected {
        session: SessionId,
        reason: DisconnectReason,
    },
}

struct WsDriverCore {
    sessions: BTreeMap<SessionId, WsSessionHandle>,
    // A client can cancel its sole connection until Connected is delivered.
    opening: Option<SessionId>,
    inbound_rx: EventReceiver,
    pending_events: VecDeque<(TransportEvent, Option<InboundCredit>)>,
    clock: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    /// Tasks that must abort immediately on Drop (e.g. server `accept_task`).
    tasks: Vec<JoinHandle<()>>,
    /// Client session task: aborted on pre-connect cancellation, but allowed to finish its
    /// bounded RFC 6455 closing handshake once established (`P1 #5`).
    client_task: Option<JoinHandle<()>>,
}

impl WsDriverCore {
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
            Lane::UnreliableFast => handle.limits.max_unreliable_payload,
            Lane::ReliableBulk | Lane::ReliableOrdered => handle.limits.max_reliable_message,
        };
        if message.lane == Lane::UnreliableFast && max_len == 0 {
            return Err(RejectedMessage {
                message,
                error: SendError::UnsupportedLane,
            });
        }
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

        if message.lane == Lane::UnreliableFast && message.is_replaceable_snapshot {
            return handle.snapshot_slot.replace_latest(
                &handle.stats,
                handle.backpressure_bytes,
                message,
            );
        }

        let tx = match message.lane {
            Lane::UnreliableFast => &handle.lane0_tx,
            Lane::ReliableBulk => &handle.lane1_tx,
            Lane::ReliableOrdered => &handle.lane2_tx,
        };

        // Reserve capacity BEFORE recording enqueue and publishing so writer tasks can NEVER
        // run `record_dequeue` ahead of `record_enqueue` on a multi-threaded runtime.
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
            sess.snapshot_slot.close();
            let _ = sess.close_tx.try_send(reason);
            true
        } else {
            false
        }
    }
}

impl Drop for WsDriverCore {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for sess in self.sessions.values() {
            sess.snapshot_slot.close();
            if sess.connected {
                let _ = sess.close_tx.try_send(DisconnectReason::LocalClose(0));
            }
        }
        for task in &self.tasks {
            task.abort();
        }
        // Only abort a client task if it has not yet established a session; established
        // sessions flush their bounded RFC 6455 Close frame via `shutdown_tx` / `close_tx`.
        if self.opening.is_some()
            && let Some(task) = self.client_task.take()
        {
            task.abort();
        }
    }
}

/// Native WebSocket server implementing [`TransportDriver`] (`ReliableFallback`).
pub struct WebSocketServerDriver {
    local_addr: SocketAddr,
    core: WsDriverCore,
}

impl WebSocketServerDriver {
    /// Binds a TCP WebSocket server listener on `bind_addr` (plain `ws://` for dev/LAN or behind a
    /// TLS reverse proxy when `config.behind_tls_proxy = true`).
    ///
    /// One dedicated OS thread per server invokes the synchronous AuthHook serially,
    /// outside the Tokio runtime and the polling thread. Queueing and execution share
    /// the handshake deadline. Cancellation skips queued work but cannot interrupt a
    /// running hook, so callbacks should bound their own I/O. Dropping the last sender
    /// lets the worker exit after its current callback without joining on the caller.
    /// A panic retires the worker and subsequent requests fail closed with code 500.
    pub fn bind(
        bind_addr: SocketAddr,
        config: WebSocketConfig,
        auth: impl AuthHook + Send + 'static,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        config.validate()?;
        let _enter = rt.enter();
        let socket = match bind_addr {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .map_err(WebSocketError::Io)?;
        #[cfg(not(windows))]
        let _ = socket.set_reuseaddr(true);
        if let Some(sndbuf) = config.tcp_send_buffer_bytes {
            let _ = socket.set_send_buffer_size(sndbuf);
        }
        socket.bind(bind_addr).map_err(WebSocketError::Io)?;
        let listener = socket.listen(1024).map_err(WebSocketError::Io)?;
        let local_addr = listener.local_addr().map_err(WebSocketError::Io)?;
        let (event_tx, event_rx) = EventSender::channel(config);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut core = WsDriverCore::new(event_rx, event_tx.clock.clone(), shutdown_tx);

        let handshake_sem = Arc::new(Semaphore::new(config.max_sessions.max(16)));
        let session_sem = Arc::new(Semaphore::new(config.max_sessions));
        let auth_shared =
            AuthExecutor::start(auth, config.max_sessions.max(16)).map_err(WebSocketError::Io)?;
        let rt_clone = rt.clone();

        let accept_task = rt.spawn(async move {
            let mut ids = SessionIdAllocator::new();
            loop {
                let accept_res = tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };
                let (stream, _addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                };
                let Ok(hs_permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                if stream.set_nodelay(true).is_err() || !matches!(stream.nodelay(), Ok(true)) {
                    continue;
                }
                let session_id = ids.alloc();
                let tx = event_tx.for_session();
                let auth_hook = auth_shared.clone();
                let sess_sem = Arc::clone(&session_sem);
                let sess_shutdown = shutdown_rx.clone();
                let rt_inner = rt_clone.clone();
                rt_clone.spawn(async move {
                    run_server_ws_session(
                        stream,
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

        Ok(Self { local_addr, core })
    }

    /// Actual bound local TCP address.
    #[inline]
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Authenticated [`PeerId`] assigned by [`AuthHook`] for an active server session.
    #[inline]
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.core.peer_id(session)
    }
}

impl TransportDriver for WebSocketServerDriver {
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

/// Native `ws://` / `wss://` client implementing [`TransportDriver`] (`ReliableFallback`).
pub struct WebSocketClientDriver {
    session_id: SessionId,
    core: WsDriverCore,
}

impl WebSocketClientDriver {
    /// Connects asynchronously to `url` (`ws://` or `wss://`), sends `auth_payload` during
    /// handshake, and emits `TransportEvent::Connected` upon acceptance.
    ///
    /// For `wss://`, builds a Rustls connector using the enabled root-store feature
    /// (`native-roots` by default, or opt-in `webpki-roots`). To supply a custom certificate
    /// store or pinning verifier, call `WebSocketClientDriver::connect_with_tls_config`
    /// (available when `native-roots` or `webpki-roots` is enabled).
    pub fn connect(
        url: String,
        auth_payload: Vec<u8>,
        config: WebSocketConfig,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        let encrypted = url.starts_with("wss://");
        #[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
        let connector = encrypted.then(default_tls_connector).transpose()?;
        #[cfg(not(any(feature = "native-roots", feature = "webpki-roots")))]
        let connector: Option<()> = {
            if encrypted {
                return Err(WebSocketError::InvalidConfig(
                    "wss:// requires the `native-roots` or `webpki-roots` feature on reelback-ws",
                ));
            }
            None
        };
        Self::connect_inner(url, connector, auth_payload, config, rt)
    }

    /// Connects asynchronously to `wss://` using a caller-supplied [`rustls::ClientConfig`]
    /// (e.g. custom CA bundle, certificate pinning, or private root store).
    #[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
    pub fn connect_with_tls_config(
        url: String,
        tls_config: Arc<rustls::ClientConfig>,
        auth_payload: Vec<u8>,
        config: WebSocketConfig,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        if !url.starts_with("wss://") {
            return Err(WebSocketError::InvalidConfig(
                "connect_with_tls_config requires a wss:// url",
            ));
        }
        Self::connect_inner(
            url,
            Some(tokio_tungstenite::Connector::Rustls(tls_config)),
            auth_payload,
            config,
            rt,
        )
    }

    fn connect_inner(
        url: String,
        #[cfg(any(feature = "native-roots", feature = "webpki-roots"))] connector: Option<
            tokio_tungstenite::Connector,
        >,
        #[cfg(not(any(feature = "native-roots", feature = "webpki-roots")))] _connector: Option<()>,
        auth_payload: Vec<u8>,
        config: WebSocketConfig,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        config.validate()?;
        if !(url.starts_with("ws://") || url.starts_with("wss://")) {
            return Err(WebSocketError::InvalidConfig(
                "url must begin with ws:// or wss://",
            ));
        }
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WebSocketError::InvalidConfig(
                "auth_payload exceeds MAX_AUTH_PAYLOAD_BYTES",
            ));
        }
        let (event_tx, event_rx) = EventSender::channel(config);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut core = WsDriverCore::new(event_rx, event_tx.clock.clone(), shutdown_tx);
        let session_id = SessionId::new(1, 1);
        core.opening = Some(session_id);

        let rt_inner = rt.clone();
        let conn_task = rt.spawn(async move {
            run_client_ws_session(
                url,
                #[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
                connector,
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

impl TransportDriver for WebSocketClientDriver {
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
            for task in &self.core.tasks {
                task.abort();
            }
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

#[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
fn build_root_cert_store(
    #[cfg(feature = "native-roots")] native_certs: Vec<rustls::pki_types::CertificateDer<'static>>,
) -> Result<rustls::RootCertStore, WebSocketError> {
    let mut roots = rustls::RootCertStore::empty();
    #[cfg(feature = "native-roots")]
    {
        let _ = roots.add_parsable_certificates(native_certs);
    }
    #[cfg(feature = "webpki-roots")]
    {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    if roots.is_empty() {
        return Err(WebSocketError::InvalidConfig(
            "no trusted TLS root certificates loaded",
        ));
    }
    Ok(roots)
}

#[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
fn default_tls_connector() -> Result<tokio_tungstenite::Connector, WebSocketError> {
    #[cfg(feature = "native-roots")]
    let native_certs = rustls_native_certs::load_native_certs().certs;
    let roots = build_root_cert_store(
        #[cfg(feature = "native-roots")]
        native_certs,
    )?;
    // Ring is the explicitly selected provider for this crate.
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| WebSocketError::InvalidConfig("invalid TLS protocol versions"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tokio_tungstenite::Connector::Rustls(Arc::new(config)))
}

pub(super) use reelback_driver_tokio::handshake::HandshakeStepError;

async fn report_handshake_error(
    error: HandshakeStepError,
    tx: &EventSender,
    session: SessionId,
    stage: u16,
) {
    let Some(reason) = error.disconnect_reason(stage) else {
        return;
    };
    let _ = tx
        .send(InternalEvent::Disconnected { session, reason })
        .await;
}

async fn send_handshake_ok<E>(
    tx: &EventSender,
    deadline: tokio::time::Instant,
    shutdown: &mut watch::Receiver<bool>,
    write: impl std::future::Future<Output = Result<(), E>>,
) -> Result<queue::ControlPermit, HandshakeStepError> {
    let ready = handshake_io(deadline, shutdown, tx.reserve_control()).await?;
    handshake_io(deadline, shutdown, write).await?;
    Ok(ready)
}

async fn handshake_io<T, E>(
    deadline: tokio::time::Instant,
    shutdown: &mut watch::Receiver<bool>,
    operation: impl std::future::IntoFuture<Output = Result<T, E>>,
) -> Result<T, HandshakeStepError> {
    run_until_deadline_or_shutdown(deadline, shutdown, operation)
        .await?
        .map_err(|_| HandshakeStepError::Io)
}

async fn run_until_deadline_or_shutdown<F>(
    deadline: tokio::time::Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
    fut: F,
) -> Result<F::Output, HandshakeStepError>
where
    F: std::future::IntoFuture,
{
    if *shutdown_rx.borrow() {
        return Err(HandshakeStepError::Shutdown);
    }
    if tokio::time::Instant::now() >= deadline {
        return Err(HandshakeStepError::Deadline);
    }
    tokio::select! {
        biased;
        _ = shutdown_rx.changed() => Err(HandshakeStepError::Shutdown),
        res = tokio::time::timeout_at(deadline, fut.into_future()) => {
            match res {
                Ok(val) if tokio::time::Instant::now() < deadline => Ok(val),
                _ => Err(HandshakeStepError::Deadline),
            }
        }
    }
}

async fn close_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    deadline: tokio::time::Instant,
    shutdown: &mut watch::Receiver<bool>,
) {
    let end = deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
    let _ = run_until_deadline_or_shutdown(end, shutdown, ws.close(None)).await;
}

async fn read_handshake_binary<S>(
    ws: &mut WebSocketStream<S>,
    deadline: tokio::time::Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
    max_bytes: usize,
) -> Result<Vec<u8>, HandshakeStepError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let next = run_until_deadline_or_shutdown(deadline, shutdown_rx, ws.next()).await?;
        match next {
            Some(Ok(Message::Binary(raw))) => {
                if raw.len() > max_bytes {
                    return Err(HandshakeStepError::Io);
                }
                return Ok(raw.to_vec());
            }
            Some(Ok(Message::Ping(data))) => {
                handshake_io(deadline, shutdown_rx, ws.send(Message::Pong(data))).await?;
            }
            Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Close(_) | Message::Text(_))) | Some(Err(_)) | None => {
                return Err(HandshakeStepError::Io);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_server_ws_session(
    tcp: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    session_id: SessionId,
    config: WebSocketConfig,
    auth: AuthExecutor,
    handshake_permit: OwnedSemaphorePermit,
    session_sem: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let ws_cfg = config.tungstenite_config();
    let Ok(mut ws) = handshake_io(
        deadline,
        &mut shutdown_rx,
        accept_async_with_config(tcp, Some(ws_cfg)),
    )
    .await
    else {
        return;
    };

    let Ok(raw) = read_handshake_binary(
        &mut ws,
        deadline,
        &mut shutdown_rx,
        MAX_AUTH_PAYLOAD_BYTES + 16,
    )
    .await
    else {
        close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
        return;
    };
    let Ok(req) = decode_handshake_request(&raw) else {
        close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
        return;
    };

    let Ok(auth_result) = run_until_deadline_or_shutdown(
        deadline,
        &mut shutdown_rx,
        auth.authenticate(req.auth_payload, deadline.into_std()),
    )
    .await
    else {
        return;
    };
    // Release the auth-channel sender immediately so active sessions cannot keep the blocking
    // auth worker thread alive after driver shutdown/drop.
    drop(auth);
    let peer_id = match auth_result {
        Ok(id) => id,
        Err(code) => {
            let rej = encode_handshake_reject(code, "auth rejected");
            let _ = run_until_deadline_or_shutdown(
                deadline,
                &mut shutdown_rx,
                ws.send(Message::Binary(rej.into())),
            )
            .await;
            close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
            return;
        }
    };

    let Ok(session_permit) = session_sem.try_acquire_owned() else {
        let rej = encode_handshake_reject(503, "server full");
        let _ = run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown_rx,
            ws.send(Message::Binary(rej.into())),
        )
        .await;
        close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
        return;
    };

    // Symmetric limit negotiation: adopt the shared minimum for BOTH reliable and fast lanes.
    let negotiated_max_rel_usize = config
        .max_reliable_message
        .min(req.max_reliable_message as usize);
    let negotiated_max_unrel_usize = config
        .max_unreliable_payload
        .min(req.max_unreliable_payload as usize);
    let max_rel_u32 = u32::try_from(negotiated_max_rel_usize).unwrap_or(u32::MAX);
    let max_unrel_u32 = u32::try_from(negotiated_max_unrel_usize).unwrap_or(u32::MAX);
    let ok_msg = encode_handshake_ok(max_rel_u32, max_unrel_u32);
    let Ok(ready) = send_handshake_ok(
        &event_tx,
        deadline,
        &mut shutdown_rx,
        ws.send(Message::Binary(ok_msg.into())),
    )
    .await
    else {
        return;
    };

    drop(handshake_permit);

    run_active_ws_session(
        ready,
        ws,
        session_id,
        Some(peer_id),
        config,
        config.behind_tls_proxy,
        negotiated_max_rel_usize,
        negotiated_max_unrel_usize,
        Some(session_permit),
        shutdown_rx,
        event_tx,
        rt,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_client_ws_session(
    url: String,
    #[cfg(any(feature = "native-roots", feature = "webpki-roots"))] connector: Option<
        tokio_tungstenite::Connector,
    >,
    auth_payload: Vec<u8>,
    session_id: SessionId,
    config: WebSocketConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let ws_cfg = config.tungstenite_config();
    #[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
    let encrypted = connector.is_some();
    #[cfg(not(any(feature = "native-roots", feature = "webpki-roots")))]
    let encrypted = false;
    #[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
    let connect_fut = connect_async_tls_with_config(&url, Some(ws_cfg), true, connector);
    #[cfg(not(any(feature = "native-roots", feature = "webpki-roots")))]
    let connect_fut = connect_async_with_config(&url, Some(ws_cfg), true);
    let mut ws = match handshake_io(deadline, &mut shutdown_rx, connect_fut).await {
        #[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
        Ok((s, _resp)) if matches!(s.get_ref().get_ref().nodelay(), Ok(true)) => s,
        #[cfg(not(any(feature = "native-roots", feature = "webpki-roots")))]
        Ok((s, _resp))
            if matches!(
                s.get_ref(),
                tokio_tungstenite::MaybeTlsStream::Plain(tcp) if matches!(tcp.nodelay(), Ok(true))
            ) =>
        {
            s
        }
        Ok(_) => {
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(1),
                })
                .await;
            return;
        }
        Err(error) => {
            report_handshake_error(error, &event_tx, session_id, 1).await;
            return;
        }
    };

    let cli_max_rel = u32::try_from(config.max_reliable_message).unwrap_or(u32::MAX);
    let cli_max_unrel = u32::try_from(config.max_unreliable_payload).unwrap_or(u32::MAX);
    let Ok(req_bytes) = encode_handshake_request(cli_max_rel, cli_max_unrel, &auth_payload) else {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(2),
            })
            .await;
        return;
    };
    if let Err(error) = handshake_io(
        deadline,
        &mut shutdown_rx,
        ws.send(Message::Binary(req_bytes.into())),
    )
    .await
    {
        report_handshake_error(error, &event_tx, session_id, 3).await;
        return;
    }
    let resp_raw = match read_handshake_binary(&mut ws, deadline, &mut shutdown_rx, 4096).await {
        Ok(bytes) => bytes,
        Err(error) => {
            report_handshake_error(error, &event_tx, session_id, 4).await;
            return;
        }
    };

    let (negotiated_max_rel, negotiated_max_unrel) = match decode_handshake_response(&resp_raw) {
        Ok(HandshakeResponse::Accepted {
            max_reliable_message,
            max_unreliable_payload,
            ..
        }) => (
            (max_reliable_message as usize).min(config.max_reliable_message),
            (max_unreliable_payload as usize).min(config.max_unreliable_payload),
        ),
        Ok(HandshakeResponse::Rejected { reason_code, .. }) => {
            close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::AuthRejected(reason_code),
                })
                .await;
            return;
        }
        Err(_) => {
            close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(5),
                })
                .await;
            return;
        }
    };

    let ready = match handshake_io(deadline, &mut shutdown_rx, event_tx.reserve_control()).await {
        Ok(ready) => ready,
        Err(error) => {
            report_handshake_error(error, &event_tx, session_id, 6).await;
            return;
        }
    };
    run_active_ws_session(
        ready,
        ws,
        session_id,
        None,
        config,
        encrypted,
        negotiated_max_rel,
        negotiated_max_unrel,
        None,
        shutdown_rx,
        event_tx,
        rt,
    )
    .await;
}

const AUTH_CLOSE_PREFIX: &str = "AUTH:";

fn ws_close_frame(reason: DisconnectReason) -> CloseFrame {
    match reason {
        DisconnectReason::AuthRejected(c) => {
            // Preserve the full `u16` rejection code unambiguously across RFC 6455 close frames
            // (including `0x5343` schema mismatch & `409` duplicate identity) so clients never
            // confuse post-connect auth rejection with a retryable `RemoteClose`.
            let code = if (1..=899).contains(&c) {
                CloseCode::Library(4000 + c)
            } else {
                CloseCode::Library(4900)
            };
            CloseFrame {
                code,
                reason: format!("{AUTH_CLOSE_PREFIX}{c}").into(),
            }
        }
        DisconnectReason::LocalClose(c)
        | DisconnectReason::RemoteClose(c)
        | DisconnectReason::TransportFault(c)
            if (1..=999).contains(&c) =>
        {
            CloseFrame {
                code: CloseCode::Library(4000 + c),
                reason: Default::default(),
            }
        }
        _ => CloseFrame {
            code: CloseCode::Normal,
            reason: Default::default(),
        },
    }
}

fn decode_ws_close_code(frame: Option<CloseFrame>) -> DisconnectReason {
    match frame {
        // Tungstenite normalizes forbidden wire codes to a protocol error.
        Some(CloseFrame {
            code: CloseCode::Protocol,
            ..
        }) => DisconnectReason::TransportFault(15),
        Some(CloseFrame {
            code: CloseCode::Library(code),
            reason,
        }) if (4000..=4999).contains(&code) => {
            if let Some(raw) = reason.as_str().strip_prefix(AUTH_CLOSE_PREFIX)
                && !raw.is_empty()
                && raw.bytes().all(|b| b.is_ascii_digit())
                && let Ok(auth_code) = raw.parse::<u16>()
            {
                return DisconnectReason::AuthRejected(auth_code);
            }
            if (4001..=4999).contains(&code) {
                DisconnectReason::RemoteClose(code - 4000)
            } else {
                DisconnectReason::RemoteClose(0)
            }
        }
        _ => DisconnectReason::RemoteClose(0),
    }
}

enum WriterCloseCmd {
    SendAndClose(CloseFrame),
    FlushPeerClose,
}

// Poll in rotating order and advance only on delivery. A closed source must
// neither starve another source nor end the session while data can still arrive.
async fn next_data(
    lanes: &mut [mpsc::Receiver<QueuedMessage>; 3],
    snapshots: &LatestSnapshotSlot,
    cursor: &mut usize,
) -> Option<QueuedMessage> {
    use std::task::Poll;

    let [ordered, input, bulk] = lanes;
    // Give the slot the same cooperative task budget as Tokio's channel receivers.
    let mut latest = std::pin::pin!(tokio::task::coop::cooperative(snapshots.recv_latest()));
    std::future::poll_fn(|cx| {
        let mut result = Poll::Ready(None);
        for offset in 0..4 {
            let source = (*cursor + offset) % 4;
            let polled = match source {
                0 => ordered.poll_recv(cx),
                1 => input.poll_recv(cx),
                2 if snapshots.is_closed() => continue,
                2 => latest.as_mut().poll(cx),
                _ => bulk.poll_recv(cx),
            };
            match polled {
                Poll::Ready(Some(message)) => {
                    *cursor = (source + 1) % 4;
                    return Poll::Ready(Some(message));
                }
                Poll::Ready(None) => (),
                Poll::Pending => result = Poll::Pending,
            }
        }
        result
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_active_ws_session<S>(
    ready: queue::ControlPermit,
    ws: WebSocketStream<S>,
    session_id: SessionId,
    peer_id: Option<PeerId>,
    config: WebSocketConfig,
    encrypted: bool,
    max_reliable_message: usize,
    max_unreliable_payload: usize,
    session_permit: Option<OwnedSemaphorePermit>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let caps = config.capabilities(encrypted);

    let limits = PayloadLimits {
        max_unreliable_payload,
        max_reliable_message,
        preferred_bulk_chunk: config.preferred_bulk_chunk,
        revision: 1,
    };

    let stats = Arc::new(SharedWsStats::new(config, event_tx.clock.clone()));
    let snapshot_slot = Arc::new(LatestSnapshotSlot::default());
    let (lane0_tx, lane0_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (lane1_tx, lane1_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (lane2_tx, lane2_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (close_tx, mut close_rx) = mpsc::channel::<DisconnectReason>(4);

    let handle = WsSessionHandle {
        peer_id,
        lane0_tx,
        snapshot_slot: snapshot_slot.clone(),
        lane1_tx,
        lane2_tx,
        close_tx,
        capabilities: caps,
        limits,
        backpressure_bytes: config.ws_backpressure_bytes,
        stats: Arc::clone(&stats),
        connected: true,
        terminal_pending: false,
    };
    ready.send(InternalEvent::SessionReady {
        session: session_id,
        handle,
        limits,
    });

    let ping_interval = Duration::from_millis(config.keepalive_interval_ms.max(250));
    let idle_limit = Duration::from_millis(config.idle_timeout_ms.max(1_000));
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Message>(16);
    let (graceful_close_tx, mut graceful_close_rx) = oneshot::channel::<WriterCloseCmd>();
    let (close_flushed_tx, close_flushed_rx) = oneshot::channel::<()>();
    let pending_ping: Arc<Mutex<Option<(u64, Instant)>>> = Arc::new(Mutex::new(None));

    let mut sub_tasks: JoinSet<(DisconnectReason, bool)> = JoinSet::new();

    // Control traffic has priority over the round-robin data scheduler.
    {
        let snapshots = snapshot_slot.clone();
        let st = Arc::clone(&stats);
        let ping_state = Arc::clone(&pending_ping);
        sub_tasks.spawn_on(async move {
            let mut lanes = [lane2_rx, lane0_rx, lane1_rx];
            let mut cursor = 0;
            let mut ping_ticker = tokio::time::interval(ping_interval);
            ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut ping_seq = 1u64;
            loop {
                let (wire_msg, payload_len) = tokio::select! {
                    biased;
                    Ok(cmd) = &mut graceful_close_rx => {
                        let _ = tokio::time::timeout(Duration::from_millis(100), async {
                            match cmd {
                                WriterCloseCmd::SendAndClose(frame) => {
                                    let _ = ws_tx.send(Message::Close(Some(frame))).await;
                                    let _ = ws_tx.close().await;
                                }
                                WriterCloseCmd::FlushPeerClose => {
                                    let _ = ws_tx.close().await;
                                }
                            }
                        })
                        .await;
                        let _ = close_flushed_tx.send(());
                        return (DisconnectReason::LocalClose(0), false);
                    }
                    Some(ctrl) = ctrl_rx.recv() => (ctrl, 0),
                    _ = ping_ticker.tick() => {
                        let seq = ping_seq;
                        ping_seq = ping_seq.wrapping_add(1);
                        *ping_state.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((seq, Instant::now()));
                        (Message::Ping(seq.to_le_bytes().to_vec().into()), 0)
                    }
                    // After all senders drop, keep the sink alive for the coordinator's Close.
                    Some(queued) = next_data(&mut lanes, &snapshots, &mut cursor) => {
                        let Some(msg) = queued.dequeue() else { continue };
                        let max = if msg.lane == Lane::UnreliableFast { max_unreliable_payload } else { max_reliable_message };
                        let Ok(bytes) = encode_data_frame(msg.lane, msg.is_replaceable_snapshot, &msg.payload, max) else {
                            return (DisconnectReason::TransportFault(11), false);
                        };
                        (Message::Binary(bytes.into()), msg.payload.len())
                    }
                };
                match tokio::time::timeout(config.reliable_write_timeout, ws_tx.send(wire_msg)).await {
                    Ok(Ok(())) => { st.tx_bytes.fetch_add(payload_len as u64, Ordering::Relaxed); }
                    Ok(Err(_)) => return (DisconnectReason::TransportFault(10), false),
                    Err(_) => return (DisconnectReason::TimedOut, false),
                }
            }
        }, &rt);
    }

    // Reader task: bounded by `idle_limit`, enforces negotiated per-lane payload ceilings.
    {
        let st = Arc::clone(&stats);
        let ping_state = Arc::clone(&pending_ping);
        let ev_tx = event_tx.clone();
        sub_tasks.spawn_on(
            async move {
                loop {
                    let inbound = match tokio::time::timeout(idle_limit, ws_rx.next()).await {
                        Ok(item) => item,
                        Err(_) => return (DisconnectReason::TimedOut, false),
                    };
                    match inbound {
                        Some(Ok(Message::Binary(raw))) => {
                            match decode_data_frame(
                                raw.as_ref(),
                                max_unreliable_payload,
                                max_reliable_message,
                            ) {
                                Ok(frame) => {
                                    let inbound_msg = InboundMessage {
                                        session: session_id,
                                        lane: frame.lane,
                                        received_at: Timestamp::ZERO,
                                        payload: frame.payload.to_vec(),
                                    };
                                    if ev_tx
                                        .send(InternalEvent::Inbound(inbound_msg))
                                        .await
                                        .is_err()
                                    {
                                        return (DisconnectReason::LocalClose(0), false);
                                    }
                                }
                                Err(_) => return (DisconnectReason::TransportFault(12), false),
                            }
                        }
                        Some(Ok(Message::Ping(data))) => {
                            let _ = ctrl_tx.try_send(Message::Pong(data));
                        }
                        Some(Ok(Message::Pong(data))) => {
                            if data.len() == 8
                                && let Ok(arr) = <[u8; 8]>::try_from(data.as_ref())
                            {
                                let rx_seq = u64::from_le_bytes(arr);
                                let mut guard = ping_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some((sent_seq, sent_at)) = *guard
                                    && sent_seq == rx_seq
                                {
                                    let rtt = u64::try_from(sent_at.elapsed().as_micros())
                                        .unwrap_or(u64::MAX - 1);
                                    st.rtt_us.store(rtt, Ordering::Relaxed);
                                    *guard = None;
                                }
                            }
                        }
                        Some(Ok(Message::Close(frame))) => {
                            return (decode_ws_close_code(frame), true);
                        }
                        None => {
                            return (DisconnectReason::RemoteClose(0), false);
                        }
                        Some(Ok(Message::Text(_))) => {
                            return (DisconnectReason::TransportFault(14), false);
                        }
                        Some(Ok(Message::Frame(_))) => {}
                        Some(Err(_)) => return (DisconnectReason::TransportFault(15), false),
                    }
                }
            },
            &rt,
        );
    }

    // Coordinator: sends bounded RFC 6455 Close frame on local close/shutdown, or flushes
    // tungstenite's auto-queued Close reply on peer-initiated close, then cleans up tasks.
    let (disconnect_reason, close_cmd) = tokio::select! {
        biased;
        reason = local_close(&mut close_rx, &mut shutdown_rx) => explicit_close(reason),
        done = sub_tasks.join_next() => {
            // Drop can wake a lane between polling local_close and joining the task.
            if let Ok(reason) = close_rx.try_recv() {
                explicit_close(reason)
            } else {
                match done {
                    Some(Ok((reason, true))) => (reason, Some(WriterCloseCmd::FlushPeerClose)),
                    Some(Ok((reason, false))) => (reason, None),
                    _ => (DisconnectReason::TransportFault(16), None),
                }
            }
        },
    };

    snapshot_slot.close();
    if let Some(cmd) = close_cmd {
        let wait_for_peer_echo = matches!(cmd, WriterCloseCmd::SendAndClose(_));
        if graceful_close_tx.send(cmd).is_ok() {
            let _ = tokio::time::timeout(Duration::from_millis(120), close_flushed_rx).await;
            if wait_for_peer_echo {
                // Complete the RFC 6455 closing handshake briefly so in-flight peer frames/Close
                // echoes drain cleanly instead of triggering an OS TCP RST on unread socket bytes.
                let _ = tokio::time::timeout(Duration::from_millis(80), async {
                    while sub_tasks.join_next().await.is_some() {}
                })
                .await;
            }
        }
    }

    sub_tasks.shutdown().await;
    event_tx
        .finish_session(session_permit, session_id, disconnect_reason)
        .await;
}

fn explicit_close(reason: DisconnectReason) -> (DisconnectReason, Option<WriterCloseCmd>) {
    (
        reason,
        Some(WriterCloseCmd::SendAndClose(ws_close_frame(reason))),
    )
}

async fn local_close(
    close_rx: &mut mpsc::Receiver<DisconnectReason>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> DisconnectReason {
    if let Ok(reason) = close_rx.try_recv() {
        return reason;
    }
    if *shutdown_rx.borrow() {
        return close_rx
            .try_recv()
            .unwrap_or(DisconnectReason::LocalClose(0));
    }
    tokio::select! {
        biased;
        reason = close_rx.recv() => reason.unwrap_or(DisconnectReason::LocalClose(0)),
        _ = shutdown_rx.changed() => close_rx.try_recv().unwrap_or(DisconnectReason::LocalClose(0)),
    }
}
