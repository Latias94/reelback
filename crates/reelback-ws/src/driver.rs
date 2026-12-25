//! Native `ws://` / `wss://` `ReliableFallback` server and client drivers implementing
//! `reelback_core::TransportDriver` (ADR-0003).
//!
//! Hardened against standalone `wss://` Rustls provider panics, slow-reader stalls, transient
//! `accept()` errors, unauthenticated slot exhaustion, queue-counter races, and leaked tasks
//! on `Drop`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, LaneTelemetry,
    OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome, RejectedMessage,
    ReliabilityOwner, SendError, SessionId, Timestamp, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry, UnreliableCapability,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig as TungsteniteConfig;
use tokio_tungstenite::{WebSocketStream, accept_async_with_config, connect_async_with_config};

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
    /// Outbound queued byte ceiling above which replaceable `Lane::UnreliableFast` snapshots
    /// (`is_replaceable_snapshot`) are proactively dropped to prevent TCP bufferbloat while
    /// preserving inputs and Lane 2 control messages (ADR-0003, default `64 KiB`).
    pub ws_backpressure_bytes: usize,
    /// Per-lane bounded queue capacity per session (backpressure triggers `WouldBlock`).
    pub per_lane_queue_capacity: usize,
    /// Shared inbound event queue capacity.
    pub inbound_event_capacity: usize,
    /// Maximum concurrent authenticated sessions on a server listener.
    pub max_sessions: usize,
    /// Overall handshake completion deadline in milliseconds.
    pub handshake_timeout_ms: u64,
    /// WebSocket ping keepalive interval in milliseconds.
    pub keepalive_interval_ms: u64,
    /// Idle / slow-write timeout in milliseconds if no traffic/pong/progress occurs.
    pub idle_timeout_ms: u64,
    /// Whether the server listener sits behind a TLS reverse proxy (advertises `encrypted: true`).
    pub behind_tls_proxy: bool,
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
            handshake_timeout_ms: 5_000,
            keepalive_interval_ms: 2_000,
            idle_timeout_ms: 30_000,
            behind_tls_proxy: false,
        }
    }
}

impl WebSocketConfig {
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
            max_reliable_message: self.max_reliable_message,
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
struct SharedWsStats {
    rtt_us: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    application_drops: AtomicU64,
    total_queued_bytes: AtomicUsize,
    lanes: [AtomicLaneCounters; 3],
}

impl SharedWsStats {
    const RTT_UNSET: u64 = u64::MAX;

    fn new() -> Self {
        Self {
            rtt_us: AtomicU64::new(Self::RTT_UNSET),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            application_drops: AtomicU64::new(0),
            total_queued_bytes: AtomicUsize::new(0),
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
        saturating_sub_atomic(&self.total_queued_bytes, bytes);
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
        }
    }
}

struct WsSessionHandle {
    peer_id: Option<PeerId>,
    lane0_tx: mpsc::Sender<OutboundMessage>,
    lane1_tx: mpsc::Sender<OutboundMessage>,
    lane2_tx: mpsc::Sender<OutboundMessage>,
    close_tx: mpsc::Sender<DisconnectReason>,
    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    backpressure_bytes: usize,
    stats: Arc<SharedWsStats>,
    connected: bool,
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
    terminated_sessions: BTreeSet<SessionId>,
    inbound_rx: mpsc::Receiver<InternalEvent>,
    pending_events: VecDeque<TransportEvent>,
    max_pending_events: usize,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    last_now: Timestamp,
}

impl WsDriverCore {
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
                InternalEvent::Disconnected { session, reason } => {
                    if !self.terminated_sessions.insert(session) {
                        continue;
                    }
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
            Lane::UnreliableFast => handle.limits.max_unreliable_payload,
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

        // ADR-0003 ReliableFallback Backpressure Rule:
        // Shed ONLY `Lane::UnreliableFast` replaceable snapshots when queued bytes exceed
        // `ws_backpressure_bytes`; player inputs and Lanes 1/2 are NEVER shed here.
        let is_sheddable = message.lane == Lane::UnreliableFast && message.is_replaceable_snapshot;
        if is_sheddable {
            let queued = handle.stats.total_queued_bytes.load(Ordering::Relaxed);
            if queued >= handle.backpressure_bytes {
                handle
                    .stats
                    .application_drops
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }

        let tx = match message.lane {
            Lane::UnreliableFast => &handle.lane0_tx,
            Lane::ReliableBulk => &handle.lane1_tx,
            Lane::ReliableOrdered => &handle.lane2_tx,
        };
        let lane = message.lane;
        let payload_len = message.payload.len();

        // Reserve capacity BEFORE recording enqueue and publishing so writer tasks can NEVER
        // run `record_dequeue` ahead of `record_enqueue` on a multi-threaded runtime.
        match tx.try_reserve() {
            Ok(permit) => {
                handle.stats.record_enqueue(lane, payload_len);
                permit.send(message);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                if is_sheddable {
                    handle
                        .stats
                        .application_drops
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(())
                } else {
                    Err(RejectedMessage {
                        message,
                        error: SendError::WouldBlock,
                    })
                }
            }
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

impl Drop for WsDriverCore {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for sess in self.sessions.values() {
            let _ = sess.close_tx.try_send(DisconnectReason::LocalClose(0));
        }
        for task in &self.tasks {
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
    pub fn bind(
        bind_addr: SocketAddr,
        config: WebSocketConfig,
        auth: impl AuthHook + Send + 'static,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        config.validate()?;
        let std_listener = std::net::TcpListener::bind(bind_addr).map_err(WebSocketError::Io)?;
        std_listener
            .set_nonblocking(true)
            .map_err(WebSocketError::Io)?;
        let local_addr = std_listener.local_addr().map_err(WebSocketError::Io)?;

        let _enter = rt.enter();
        let listener = TcpListener::from_std(std_listener).map_err(WebSocketError::Io)?;
        let (event_tx, event_rx) = mpsc::channel(config.inbound_event_capacity);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut core = WsDriverCore::new(event_rx, config.inbound_event_capacity, shutdown_tx);

        let handshake_sem = Arc::new(Semaphore::new(config.max_sessions.max(16)));
        let session_sem = Arc::new(Semaphore::new(config.max_sessions));
        let auth_shared: Arc<Mutex<Box<dyn AuthHook + Send>>> =
            Arc::new(Mutex::new(Box::new(auth)));
        let rt_clone = rt.clone();

        let accept_task = rt.spawn(async move {
            let mut next_slot: u32 = 1;
            let mut generation: u32 = 1;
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
                let _ = stream.set_nodelay(true);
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

/// Native `ws://` / `wss://` client implementing [`TransportDriver`] (`ReliableFallback`).
pub struct WebSocketClientDriver {
    session_id: SessionId,
    core: WsDriverCore,
    cancelled_before_connect: bool,
}

impl WebSocketClientDriver {
    /// Connects asynchronously to `url` (`ws://` or `wss://` with Rustls WebPKI roots), sends
    /// `auth_payload` during handshake, and emits `TransportEvent::Connected` upon acceptance.
    pub fn connect(
        url: String,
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
        let encrypted = url.starts_with("wss://");
        if encrypted {
            // Ensure standalone downstream users (including workspaces that also enable
            // `aws-lc-rs` elsewhere) never panic inside `rustls::ClientConfig::builder()`
            // without requiring a C/NASM toolchain.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let (event_tx, event_rx) = mpsc::channel(config.inbound_event_capacity);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut core = WsDriverCore::new(event_rx, config.inbound_event_capacity, shutdown_tx);
        let session_id = SessionId::new(1, 1);

        let rt_inner = rt.clone();
        let conn_task = rt.spawn(async move {
            run_client_ws_session(
                url,
                encrypted,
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

async fn read_handshake_binary<S>(
    ws: &mut WebSocketStream<S>,
    deadline: tokio::time::Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let next = run_until_deadline_or_shutdown(deadline, shutdown_rx, ws.next()).await?;
        match next {
            Some(Ok(Message::Binary(raw))) => {
                if raw.len() > max_bytes {
                    return Ok(None);
                }
                return Ok(Some(raw.to_vec()));
            }
            Some(Ok(Message::Ping(data))) => {
                let _ = run_until_deadline_or_shutdown(
                    deadline,
                    shutdown_rx,
                    ws.send(Message::Pong(data)),
                )
                .await?;
            }
            Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Close(_) | Message::Text(_))) | Some(Err(_)) | None => {
                return Ok(None);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_server_ws_session(
    tcp: tokio::net::TcpStream,
    session_id: SessionId,
    config: WebSocketConfig,
    auth: Arc<Mutex<Box<dyn AuthHook + Send>>>,
    handshake_permit: OwnedSemaphorePermit,
    session_sem: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: mpsc::Sender<InternalEvent>,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let ws_cfg = config.tungstenite_config();
    let Ok(Ok(mut ws)) = run_until_deadline_or_shutdown(
        deadline,
        &mut shutdown_rx,
        accept_async_with_config(tcp, Some(ws_cfg)),
    )
    .await
    else {
        return;
    };

    let Ok(Some(raw)) = read_handshake_binary(
        &mut ws,
        deadline,
        &mut shutdown_rx,
        MAX_AUTH_PAYLOAD_BYTES + 16,
    )
    .await
    else {
        let _ = tokio::time::timeout(Duration::from_millis(250), ws.close(None)).await;
        return;
    };
    let Ok(req) = decode_handshake_request(&raw) else {
        let _ = tokio::time::timeout(Duration::from_millis(250), ws.close(None)).await;
        return;
    };

    let auth_res = match auth.lock() {
        Ok(mut guard) => guard.authenticate(&req.auth_payload),
        Err(_) => Err(500),
    };
    let peer_id = match auth_res {
        Ok(id) => id,
        Err(code) => {
            let rej = encode_handshake_reject(code, "auth rejected");
            let _ = run_until_deadline_or_shutdown(
                deadline,
                &mut shutdown_rx,
                ws.send(Message::Binary(rej.into())),
            )
            .await;
            let close_wait = deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
            let _ =
                run_until_deadline_or_shutdown(close_wait, &mut shutdown_rx, ws.close(None)).await;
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
        let close_wait = deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
        let _ = run_until_deadline_or_shutdown(close_wait, &mut shutdown_rx, ws.close(None)).await;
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
    if !matches!(
        run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown_rx,
            ws.send(Message::Binary(ok_msg.into()))
        )
        .await,
        Ok(Ok(()))
    ) {
        return;
    }

    drop(handshake_permit);

    run_active_ws_session(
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
    encrypted: bool,
    auth_payload: Vec<u8>,
    session_id: SessionId,
    config: WebSocketConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: mpsc::Sender<InternalEvent>,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let ws_cfg = config.tungstenite_config();
    let mut ws = match run_until_deadline_or_shutdown(
        deadline,
        &mut shutdown_rx,
        connect_async_with_config(&url, Some(ws_cfg), true),
    )
    .await
    {
        Ok(Ok((s, _resp))) => s,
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
    if !matches!(
        run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown_rx,
            ws.send(Message::Binary(req_bytes.into()))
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

    let resp_raw = match read_handshake_binary(&mut ws, deadline, &mut shutdown_rx, 4096).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(4),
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
            let _ = tokio::time::timeout(Duration::from_millis(250), ws.close(None)).await;
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::AuthRejected(reason_code),
                })
                .await;
            return;
        }
        Err(_) => {
            let _ = tokio::time::timeout(Duration::from_millis(250), ws.close(None)).await;
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(5),
                })
                .await;
            return;
        }
    };

    run_active_ws_session(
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

#[allow(clippy::too_many_arguments)]
async fn run_active_ws_session<S>(
    ws: WebSocketStream<S>,
    session_id: SessionId,
    peer_id: Option<PeerId>,
    config: WebSocketConfig,
    encrypted: bool,
    max_reliable_message: usize,
    max_unreliable_payload: usize,
    _session_permit: Option<OwnedSemaphorePermit>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: mpsc::Sender<InternalEvent>,
    rt: Handle,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut caps = config.capabilities(encrypted);
    caps.max_reliable_message = max_reliable_message;
    let limits = PayloadLimits {
        max_unreliable_payload,
        max_reliable_message,
        preferred_bulk_chunk: config.preferred_bulk_chunk,
        revision: 1,
    };

    let stats = Arc::new(SharedWsStats::new());
    let (lane0_tx, mut lane0_rx) = mpsc::channel::<OutboundMessage>(config.per_lane_queue_capacity);
    let (lane1_tx, mut lane1_rx) = mpsc::channel::<OutboundMessage>(config.per_lane_queue_capacity);
    let (lane2_tx, mut lane2_rx) = mpsc::channel::<OutboundMessage>(config.per_lane_queue_capacity);
    let (close_tx, mut close_rx) = mpsc::channel::<DisconnectReason>(4);

    let handle = WsSessionHandle {
        peer_id,
        lane0_tx,
        lane1_tx,
        lane2_tx,
        close_tx,
        capabilities: caps,
        limits,
        backpressure_bytes: config.ws_backpressure_bytes,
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
        return;
    }

    let ping_interval = Duration::from_millis(config.keepalive_interval_ms.max(250));
    let idle_limit = Duration::from_millis(config.idle_timeout_ms.max(1_000));
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Message>(16);
    let pending_ping: Arc<Mutex<Option<(u64, Instant)>>> = Arc::new(Mutex::new(None));

    let mut sub_tasks: JoinSet<DisconnectReason> = JoinSet::new();

    // Writer task: prioritizes keepalive Pong & Ping first so RTT/liveness never starve, then
    // serves Lane 2 Ordered & Lane 0 Fast with a bounded burst streak (8) before yielding a slot
    // to Lane 1 Bulk so bulk transfers always make guaranteed forward progress.
    {
        let st = Arc::clone(&stats);
        let ping_state = Arc::clone(&pending_ping);
        sub_tasks.spawn_on(
            async move {
                const MAX_FAST_BURST_STREAK: u8 = 8;
                let mut ping_ticker = tokio::time::interval(ping_interval);
                ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut ping_seq: u64 = 1;
                let mut fast_streak: u8 = 0;

                loop {
                    // Fairness yield: if high-priority lanes ran 8 consecutive frames, grant 1 slot
                    // to Lane 1 Bulk if queued.
                    let chosen: Option<(Message, Option<(Lane, usize)>)> =
                        if fast_streak >= MAX_FAST_BURST_STREAK {
                            fast_streak = 0;
                            match lane1_rx.try_recv() {
                                Ok(msg) => {
                                    let len = msg.payload.len();
                                    match encode_data_frame(
                                        msg.lane,
                                        msg.is_replaceable_snapshot,
                                        &msg.payload,
                                        max_reliable_message,
                                    ) {
                                        Ok(bytes) => Some((
                                            Message::Binary(bytes.into()),
                                            Some((Lane::ReliableBulk, len)),
                                        )),
                                        Err(_) => {
                                            st.record_dequeue(Lane::ReliableBulk, len);
                                            continue;
                                        }
                                    }
                                }
                                Err(_) => None,
                            }
                        } else {
                            None
                        };

                    let (wire_msg, dequeued): (Message, Option<(Lane, usize)>) =
                        if let Some(pair) = chosen {
                            pair
                        } else {
                            tokio::select! {
                                biased;

                                Some(ctrl) = ctrl_rx.recv() => (ctrl, None),

                                _ = ping_ticker.tick() => {
                                    let seq = ping_seq;
                                    ping_seq = ping_seq.wrapping_add(1);
                                    if let Ok(mut guard) = ping_state.lock() {
                                        *guard = Some((seq, Instant::now()));
                                    }
                                    (Message::Ping(seq.to_le_bytes().to_vec().into()), None)
                                }

                                Some(msg) = lane2_rx.recv() => {
                                    fast_streak = fast_streak.saturating_add(1);
                                    let len = msg.payload.len();
                                    match encode_data_frame(msg.lane, msg.is_replaceable_snapshot, &msg.payload, max_reliable_message) {
                                        Ok(bytes) => (Message::Binary(bytes.into()), Some((Lane::ReliableOrdered, len))),
                                        Err(_) => {
                                            st.record_dequeue(Lane::ReliableOrdered, len);
                                            continue;
                                        }
                                    }
                                }

                                Some(msg) = lane0_rx.recv() => {
                                    fast_streak = fast_streak.saturating_add(1);
                                    let len = msg.payload.len();
                                    match encode_data_frame(msg.lane, msg.is_replaceable_snapshot, &msg.payload, max_unreliable_payload) {
                                        Ok(bytes) => (Message::Binary(bytes.into()), Some((Lane::UnreliableFast, len))),
                                        Err(_) => {
                                            st.record_dequeue(Lane::UnreliableFast, len);
                                            continue;
                                        }
                                    }
                                }

                                Some(msg) = lane1_rx.recv() => {
                                    fast_streak = 0;
                                    let len = msg.payload.len();
                                    match encode_data_frame(msg.lane, msg.is_replaceable_snapshot, &msg.payload, max_reliable_message) {
                                        Ok(bytes) => (Message::Binary(bytes.into()), Some((Lane::ReliableBulk, len))),
                                        Err(_) => {
                                            st.record_dequeue(Lane::ReliableBulk, len);
                                            continue;
                                        }
                                    }
                                }
                            }
                        };

                    let send_res = tokio::time::timeout(idle_limit, ws_tx.send(wire_msg)).await;
                    if let Some((lane, len)) = dequeued {
                        st.record_dequeue(lane, len);
                        if matches!(send_res, Ok(Ok(()))) {
                            st.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
                        }
                    }
                    match send_res {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return DisconnectReason::TransportFault(10),
                        Err(_) => return DisconnectReason::TimedOut,
                    }
                }
            },
            &rt,
        );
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
                        Err(_) => return DisconnectReason::TimedOut,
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
                                        return DisconnectReason::LocalClose(0);
                                    }
                                }
                                Err(_) => return DisconnectReason::TransportFault(12),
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
                                if let Ok(mut guard) = ping_state.lock()
                                    && let Some((sent_seq, sent_at)) = *guard
                                    && sent_seq == rx_seq
                                {
                                    let rtt = u64::try_from(sent_at.elapsed().as_micros())
                                        .unwrap_or(u64::MAX - 1);
                                    st.rtt_us.store(rtt, Ordering::Relaxed);
                                    *guard = None;
                                }
                            }
                        }
                        Some(Ok(Message::Close(_))) | None => {
                            return DisconnectReason::RemoteClose(0);
                        }
                        Some(Ok(Message::Text(_))) => {
                            return DisconnectReason::TransportFault(14);
                        }
                        Some(Ok(Message::Frame(_))) => {}
                        Some(Err(_)) => return DisconnectReason::TransportFault(15),
                    }
                }
            },
            &rt,
        );
    }

    // Coordinator: aborts BOTH reader and writer immediately on local close, driver Drop, or fault.
    let disconnect_reason = if *shutdown_rx.borrow() {
        DisconnectReason::LocalClose(0)
    } else {
        tokio::select! {
            res = close_rx.recv() => res.unwrap_or(DisconnectReason::LocalClose(0)),
            _ = shutdown_rx.changed() => DisconnectReason::LocalClose(0),
            done = sub_tasks.join_next() => {
                match done {
                    Some(Ok(reason)) => reason,
                    _ => DisconnectReason::TransportFault(16),
                }
            }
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
