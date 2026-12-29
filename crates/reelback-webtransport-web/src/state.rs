//! Pure `#![no_std]` Sans-IO state machine and background-tab visibility resilience controller
//! backing the Wasm32 WebTransport and WebSocket drivers (ADR-0003).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use reelback_core::{
    BoundedEventQueue, BulkCapability, DisconnectReason, GoodputEstimator, InboundMessage, Lane,
    LaneTelemetry, OutboundMessage, OutboundSendDisposition, PayloadLimits, PollBudget,
    PollOutcome, RejectedMessage, ReliabilityOwner, RttEstimator, SendError, SessionId, Timestamp,
    TransportCapabilities, TransportEvent, TransportTelemetry, UnreliableCapability,
    validate_outbound_send,
};

use crate::protocol::{MAX_AUTH_PAYLOAD_BYTES, clamp_bulk_streams};

/// Errors returned when validating config or starting the browser WebTransport worker driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebTransportWebError {
    /// Invalid configuration parameter.
    InvalidConfig(&'static str),
    /// Browser Web Worker or Blob API failure (Wasm32 target).
    BrowserError(String),
}

impl fmt::Display for WebTransportWebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid webtransport-web config: {msg}"),
            Self::BrowserError(msg) => write!(f, "browser webtransport worker error: {msg}"),
        }
    }
}

/// Configuration for [`WebTransportWebCore`] and the Wasm32 Web Worker driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebTransportWebConfig {
    /// Fixed number of long-lived multiplexed `Lane::ReliableBulk` streams (`2..=4`, default `2`).
    pub bulk_stream_pool_size: u8,
    /// Maximum single reliable message size in bytes (default `256 KiB`).
    pub max_reliable_message: usize,
    /// Preferred size for application-level bulk chunks in bytes.
    pub preferred_bulk_chunk: usize,
    /// Maximum concurrent in-flight outbound sends before `try_send` returns `WouldBlock`.
    pub max_outbound_commands: usize,
    /// Receive window for messages and an undelivered connection event. Coalesced limits
    /// consume no credits. This window also caps Worker reliable RX credits.
    pub max_pending_events: usize,
    /// Worker-side QUIC keepalive datagram interval in milliseconds (runs independent of rAF).
    pub keepalive_interval_ms: u32,
    /// Write-progress timeout for each reliable stream and the datagram writer in milliseconds.
    pub write_stall_timeout_ms: u32,
    /// Cumulative deadline for establishing all streams, in milliseconds.
    pub handshake_timeout_ms: u32,
    /// Minimum hidden-tab duration in microseconds before foreground return triggers `HardResync`
    /// (default `1_500_000` us = 1.5 s).
    pub hidden_resync_threshold_us: u64,
    /// Optional dev/LAN `serverCertificateHashes` (each 32-byte SHA-256 leaf cert digest).
    pub server_certificate_hashes: Vec<[u8; 32]>,
}

impl Default for WebTransportWebConfig {
    fn default() -> Self {
        Self {
            bulk_stream_pool_size: 2,
            max_reliable_message: 256 * 1024,
            preferred_bulk_chunk: 16 * 1024,
            max_outbound_commands: 512,
            max_pending_events: 4096,
            keepalive_interval_ms: 2_000,
            write_stall_timeout_ms: 5000,
            handshake_timeout_ms: 10_000,
            hidden_resync_threshold_us: 1_500_000,
            server_certificate_hashes: Vec::new(),
        }
    }
}

impl WebTransportWebConfig {
    /// Validates configuration parameters.
    pub fn validate(&self) -> Result<(), WebTransportWebError> {
        if !(1..=i32::MAX as u32).contains(&self.write_stall_timeout_ms) {
            return Err(WebTransportWebError::InvalidConfig(
                "invalid WT write stall timeout",
            ));
        }
        if self.handshake_timeout_ms == 0 || self.handshake_timeout_ms > i32::MAX as u32 {
            return Err(WebTransportWebError::InvalidConfig(
                "invalid WT handshake timeout",
            ));
        }
        if self.max_reliable_message == 0 {
            return Err(WebTransportWebError::InvalidConfig(
                "max_reliable_message must be > 0",
            ));
        }
        if self.max_outbound_commands == 0 {
            return Err(WebTransportWebError::InvalidConfig(
                "max_outbound_commands must be > 0",
            ));
        }
        if self.max_pending_events < 2 {
            return Err(WebTransportWebError::InvalidConfig(
                "max_pending_events must be >= 2",
            ));
        }
        Ok(())
    }

    /// Advertised capabilities matching `reelback-webtransport-native` (Zero Double-ARQ).
    #[must_use]
    pub const fn capabilities(&self, datagrams_supported: bool) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: if datagrams_supported {
                UnreliableCapability::Datagram
            } else {
                UnreliableCapability::Unsupported
            },
            bulk: BulkCapability::MultiplexedLongStreams,
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
            encrypted: true,
            native_telemetry: true,
        }
    }

    /// Initial reliable RX credit window granted to the Dedicated Web Worker.
    #[must_use]
    pub fn initial_rx_credits(&self) -> usize {
        (self.max_pending_events / 2).clamp(1, 256)
    }
}

/// Browser WebSocket limits. The browser manages TCP buffers and ping/pong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketWebConfig {
    /// Maximum bulk or ordered payload size in bytes.
    pub max_reliable_message: usize,
    /// Maximum fast payload size in bytes.
    pub max_unreliable_payload: usize,
    /// Preferred chunk size advertised to the host.
    pub preferred_bulk_chunk: usize,
    /// Hold only the newest snapshot while WebSocket bufferedAmount reaches this threshold.
    pub ws_backpressure_bytes: usize,
    /// Maximum time without write progress before closing a stalled socket. Zero uses 5000 ms.
    pub ws_write_stall_timeout_ms: u32,
    /// Maximum sends in flight to the Worker across all lanes.
    pub max_outbound_commands: usize,
    /// Inbound event capacity, also used to derive RX credits.
    pub max_pending_events: usize,
    /// Overall open and application handshake deadline.
    pub handshake_timeout_ms: u32,
    /// Minimum background duration before a foreground resync.
    pub hidden_resync_threshold_us: u64,
}

impl Default for WebSocketWebConfig {
    fn default() -> Self {
        Self {
            max_reliable_message: 256 * 1024,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 16 * 1024,
            ws_backpressure_bytes: 64 * 1024,
            ws_write_stall_timeout_ms: 5000,
            max_outbound_commands: 256,
            max_pending_events: 4096,
            handshake_timeout_ms: 5000,
            hidden_resync_threshold_us: 1_500_000,
        }
    }
}

impl WebSocketWebConfig {
    /// Match the native WAN snapshot threshold and tighter command capacity.
    #[must_use]
    pub fn wan_fallback() -> Self {
        Self {
            ws_backpressure_bytes: 16 * 1024,
            max_outbound_commands: 64,
            ..Self::default()
        }
    }

    /// Validate wire lengths, timers and Worker queue capacities.
    pub fn validate(&self) -> Result<(), WebTransportWebError> {
        if self.max_reliable_message == 0
            || self.max_unreliable_payload == 0
            || self.max_reliable_message.max(self.max_unreliable_payload) > u32::MAX as usize - 3
        {
            return Err(WebTransportWebError::InvalidConfig(
                "invalid WS payload limits",
            ));
        }
        if self.max_outbound_commands == 0 || self.max_pending_events < 2 {
            return Err(WebTransportWebError::InvalidConfig(
                "invalid WS queue capacities",
            ));
        }
        if self.handshake_timeout_ms == 0 || self.handshake_timeout_ms > i32::MAX as u32 {
            return Err(WebTransportWebError::InvalidConfig(
                "invalid WS handshake timeout",
            ));
        }
        Ok(())
    }

    /// Initial reliable RX credit window.
    #[must_use]
    pub fn initial_rx_credits(&self) -> usize {
        (self.max_pending_events / 2).clamp(1, 256)
    }

    /// One ordered TCP stream carries all six lanes, including fast traffic.
    #[must_use]
    pub const fn capabilities(&self, encrypted: bool) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::ReliableFallback,
            bulk: BulkCapability::ReliableOrdered,
            reliability_owner: [ReliabilityOwner::Native; Lane::COUNT],
            encrypted,
            native_telemetry: false,
        }
    }
}

/// Browser `document.visibilityState` tracked for background-tab resilience (ADR-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageVisibility {
    /// Tab is foregrounded and main loop runs at normal frame cadence.
    Visible,
    /// Tab is backgrounded (`requestAnimationFrame` may be throttled to `<= 1 Hz` or suspended).
    Hidden,
}

/// State machine coordinating background-tab keepalive mode and foreground `HardResync` triggers
/// (ADR-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisibilityResilienceController {
    visibility: PageVisibility,
    hidden_since: Option<Timestamp>,
    hidden_resync_threshold_us: u64,
    worker_coalesced_while_hidden: bool,
    foreground_resync_pending: bool,
}

impl VisibilityResilienceController {
    /// Creates a new controller initialized in [`PageVisibility::Visible`].
    #[must_use]
    pub const fn new(hidden_resync_threshold_us: u64) -> Self {
        Self {
            visibility: PageVisibility::Visible,
            hidden_since: None,
            hidden_resync_threshold_us,
            worker_coalesced_while_hidden: false,
            foreground_resync_pending: false,
        }
    }

    /// Current page visibility state.
    #[inline]
    #[must_use]
    pub const fn visibility(&self) -> PageVisibility {
        self.visibility
    }

    /// Returns `true` when the browser tab is currently hidden/backgrounded.
    #[inline]
    #[must_use]
    pub const fn is_hidden(&self) -> bool {
        matches!(self.visibility, PageVisibility::Hidden)
    }

    /// Records a visibility transition at monotonic timestamp `now`.
    /// Returns `true` if visibility actually changed (so a `SetVisibility` command should be sent
    /// to the Dedicated Web Worker).
    pub fn set_visibility(&mut self, next: PageVisibility, now: Timestamp) -> bool {
        if self.visibility == next {
            return false;
        }
        match next {
            PageVisibility::Hidden => {
                self.visibility = PageVisibility::Hidden;
                self.hidden_since = Some(now);
                self.worker_coalesced_while_hidden = false;
            }
            PageVisibility::Visible => {
                let elapsed_us = self
                    .hidden_since
                    .map_or(0, |start| now.as_micros().saturating_sub(start.as_micros()));
                if self.worker_coalesced_while_hidden
                    || elapsed_us >= self.hidden_resync_threshold_us
                {
                    self.foreground_resync_pending = true;
                }
                self.visibility = PageVisibility::Visible;
                self.hidden_since = None;
                self.worker_coalesced_while_hidden = false;
            }
        }
        true
    }

    /// Notes that the Dedicated Web Worker coalesced/shed inbound fast datagrams while hidden.
    /// Even if this notice arrives one microtask after `set_visibility(Visible)`, it safely flags
    /// `foreground_resync_pending` so no dropped background window is ever missed.
    pub fn mark_worker_hidden_coalesced(&mut self) {
        if self.is_hidden() {
            self.worker_coalesced_while_hidden = true;
        } else {
            self.foreground_resync_pending = true;
        }
    }

    /// Consumes and returns whether the host should trigger a foreground `HardResync`
    /// (`PortableCheckpoint` refresh) instead of rolling back across a background-throttled gap.
    pub fn take_foreground_resync_needed(&mut self) -> bool {
        let needed = self.foreground_resync_pending;
        self.foreground_resync_pending = false;
        needed
    }
}

/// Command sent from the Wasm32 main thread to `reelback_wt_worker.js` via `postMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerCommand {
    /// Start WebTransport session (`allowPooling: false` enforced by worker).
    Connect {
        /// Target `https://...` WebTransport URL.
        url: String,
        /// Requested fixed bulk stream pool size (`2..=4`).
        bulk_streams: u8,
        /// Maximum reliable message byte ceiling.
        max_reliable_message: usize,
        /// Preferred bulk chunk size separating priority slot `0` from round-robin slots `1..N`.
        preferred_bulk_chunk: usize,
        /// Worker-side keepalive ping interval in milliseconds.
        keepalive_interval_ms: u32,
        /// Write-progress timeout for each reliable stream and the datagram writer in milliseconds.
        write_stall_timeout_ms: u32,
        /// Overall handshake deadline.
        handshake_timeout_ms: u32,
        /// Initial reliable RX credit window preventing Worker -> main-thread OOM.
        initial_rx_credits: usize,
        /// Opaque authentication payload forwarded to server `AuthHook`.
        auth_payload: Vec<u8>,
        /// Optional dev/LAN leaf certificate SHA-256 hashes.
        server_certificate_hashes: Vec<[u8; 32]>,
    },
    /// Start a binary WebSocket fallback session.
    ConnectWebSocket {
        /// Target ws:// or wss:// URL.
        url: String,
        /// Reliable lane payload ceiling.
        max_reliable_message: usize,
        /// Fast lane payload ceiling.
        max_unreliable_payload: usize,
        /// Preferred bulk chunk size.
        preferred_bulk_chunk: usize,
        /// Backlog threshold for replaceable snapshots.
        ws_backpressure_bytes: usize,
        /// Maximum time without socket write progress.
        ws_write_stall_timeout_ms: u32,
        /// Overall handshake deadline.
        handshake_timeout_ms: u32,
        /// Reliable RX credit window.
        initial_rx_credits: usize,
        /// Opaque authentication payload.
        auth_payload: Vec<u8>,
    },
    /// Send a semantic-lane payload (`payload` transferred as `ArrayBuffer` on Wasm32).
    Send {
        /// Target semantic lane.
        lane: Lane,
        /// Remaining Fast deadline budget at dispatch, in microseconds.
        remaining_us: Option<u64>,
        /// Raw payload bytes.
        payload: reelback_core::Payload,
    },
    /// Replenish reliable RX flow-control credits after `poll()` drains reliable frames.
    GrantRxCredit {
        /// Number of reliable frames consumed by `poll()`.
        count: usize,
    },
    /// Inform worker of browser tab visibility transition.
    SetVisibility {
        /// `true` if tab is hidden/backgrounded.
        hidden: bool,
    },
    /// Request graceful transport close.
    Disconnect {
        /// Application close code.
        code: u16,
    },
}

/// Event posted from `reelback_wt_worker.js` back to the Wasm32 main thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerEvent {
    /// Session handshake and stream initialization succeeded.
    Connected {
        /// Negotiated bulk stream count (1 for WS, `2..=4`).
        bulk_streams: u8,
        /// Negotiated maximum reliable message byte length.
        max_reliable_message: usize,
        /// Current maximum `Lane::UnreliableFast` datagram payload length (`0` = unsupported).
        max_unreliable_payload: usize,
        /// Preferred bulk chunk size.
        preferred_bulk_chunk: usize,
    },
    /// Inbound semantic-lane application payload (received via Transferable `ArrayBuffer`).
    Message {
        /// Delivery lane.
        lane: Lane,
        /// Raw payload bytes.
        payload: Vec<u8>,
    },
    /// The socket closed but previously received messages are still draining.
    WsClosing,
    /// Peer-reported WT payload watermark, independent of Worker write completion.
    PeerReceivedBytes {
        /// Cumulative payload bytes received by the peer.
        bytes: u64,
        /// Worker monotonic microseconds since connection establishment.
        ts_us: u64,
    },
    /// Updated keepalive datagram RTT sample in microseconds.
    RttSample {
        /// Measured round-trip time in microseconds.
        rtt_us: u64,
    },
    /// Updated dynamic datagram payload ceiling (`0` = datagrams unavailable).
    PayloadLimitsChanged {
        /// Updated maximum `Lane::UnreliableFast` datagram payload length.
        max_unreliable_payload: usize,
    },
    /// Worker completed writing (or shedding/dropping) one outbound message, freeing in-flight credit.
    TxAck {
        /// Semantic lane of the acknowledged send.
        lane: Lane,
        /// Payload size in bytes.
        bytes: usize,
        /// `true` only if the payload was actually accepted by the underlying browser transport.
        delivered: bool,
    },
    /// Worker proactively dropped replaceable snapshot(s) or oversized datagram(s).
    AppDrop {
        /// Number of dropped packets.
        count: u64,
    },
    /// Worker shed/coalesced inbound datagrams while background-tabbed (triggers `HardResync`).
    HiddenCoalesced,
    /// Session disconnected or failed handshake.
    Disconnected {
        /// Structured disconnect cause.
        reason: DisconnectReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionLifecycle {
    Connecting,
    Connected,
    Closed,
}

/// Browser WebTransport state machine with a fixed bulk stream pool.
pub type WebTransportWebCore = BrowserCore<false>;
/// Browser WebSocket state machine with a single ordered stream.
pub type WebSocketWebCore = BrowserCore<true>;

/// Pure `#![no_std]` Sans-IO [`reelback_core::ClientTransport`] state machine bridging
/// `reelback-core` and the Dedicated Web Worker message channel.
pub struct BrowserCore<const WS: bool> {
    session_id: SessionId,
    max_pending_events: usize,
    pub(crate) max_outbound_commands: usize,
    lifecycle: SessionLifecycle,
    ws_closing: bool,
    queued_latest: usize,
    negotiated_bulk_streams: u8,
    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    outbound_commands: VecDeque<WorkerCommand>,
    pending_events: BoundedEventQueue,
    visibility: VisibilityResilienceController,
    rtt: RttEstimator,
    min_rtt_us: Option<u64>,
    goodput: GoodputEstimator,
    client_events: Vec<TransportEvent>,
    tx_bytes: u64,
    rx_bytes: u64,
    application_drops: u64,
    in_flight_sends: usize,
    lanes: [LaneTelemetry; Lane::COUNT],
}

impl WebTransportWebCore {
    /// Initializes a new client WebTransport core and enqueues the initial [`WorkerCommand::Connect`].
    pub fn connect(
        url: String,
        auth_payload: Vec<u8>,
        config: WebTransportWebConfig,
    ) -> Result<Self, WebTransportWebError> {
        config.validate()?;
        if !url.starts_with("https://") {
            return Err(WebTransportWebError::InvalidConfig(
                "WebTransport URL must start with https://",
            ));
        }
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WebTransportWebError::InvalidConfig(
                "auth_payload exceeds MAX_AUTH_PAYLOAD_BYTES",
            ));
        }
        let clamped_pool = clamp_bulk_streams(config.bulk_stream_pool_size);
        let capabilities = config.capabilities(true);
        let limits = PayloadLimits {
            max_unreliable_payload: 1199,
            max_reliable_message: config.max_reliable_message,
            preferred_bulk_chunk: config.preferred_bulk_chunk,
            revision: 0,
        };
        let initial_rx_credits = config.initial_rx_credits();
        let command = WorkerCommand::Connect {
            url,
            bulk_streams: clamped_pool,
            max_reliable_message: config.max_reliable_message,
            preferred_bulk_chunk: config.preferred_bulk_chunk,
            write_stall_timeout_ms: config.write_stall_timeout_ms,
            keepalive_interval_ms: config.keepalive_interval_ms.min(i32::MAX as u32),
            handshake_timeout_ms: config.handshake_timeout_ms,
            initial_rx_credits,
            auth_payload,
            server_certificate_hashes: config.server_certificate_hashes,
        };
        Ok(Self::new(
            command,
            capabilities,
            limits,
            clamped_pool,
            config.max_pending_events,
            config.max_outbound_commands,
            config.hidden_resync_threshold_us,
        ))
    }
}

impl WebSocketWebCore {
    /// Enqueue a WebSocket session. The browser validates the full URL when opening it.
    pub fn connect(
        url: String,
        auth_payload: Vec<u8>,
        config: WebSocketWebConfig,
    ) -> Result<Self, WebTransportWebError> {
        config.validate()?;
        let target = url
            .strip_prefix("wss://")
            .or_else(|| url.strip_prefix("ws://"));
        if target.is_none_or(|s| {
            s.is_empty()
                || s.starts_with(['/', '?', ':'])
                || s.contains('#')
                || s.contains(char::is_whitespace)
        }) {
            return Err(WebTransportWebError::InvalidConfig(
                "expected ws:// or wss:// URL with a host",
            ));
        }
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WebTransportWebError::InvalidConfig(
                "auth_payload exceeds MAX_AUTH_PAYLOAD_BYTES",
            ));
        }
        let capabilities = config.capabilities(url.starts_with("wss://"));
        let limits = PayloadLimits {
            max_unreliable_payload: config.max_unreliable_payload,
            max_reliable_message: config.max_reliable_message,
            preferred_bulk_chunk: config.preferred_bulk_chunk,
            revision: 0,
        };
        let command = WorkerCommand::ConnectWebSocket {
            url,
            auth_payload,
            max_reliable_message: config.max_reliable_message,
            max_unreliable_payload: config.max_unreliable_payload,
            preferred_bulk_chunk: config.preferred_bulk_chunk,
            ws_backpressure_bytes: config.ws_backpressure_bytes,
            ws_write_stall_timeout_ms: config.ws_write_stall_timeout_ms,
            handshake_timeout_ms: config.handshake_timeout_ms,
            initial_rx_credits: config.initial_rx_credits(),
        };
        Ok(Self::new(
            command,
            capabilities,
            limits,
            1,
            config.max_pending_events,
            config.max_outbound_commands,
            config.hidden_resync_threshold_us,
        ))
    }
}

impl<const WS: bool> BrowserCore<WS> {
    fn new(
        command: WorkerCommand,
        capabilities: TransportCapabilities,
        limits: PayloadLimits,
        negotiated_bulk_streams: u8,
        max_pending_events: usize,
        max_outbound_commands: usize,
        hidden_resync_threshold_us: u64,
    ) -> Self {
        Self {
            session_id: SessionId::new(1, 1),
            visibility: VisibilityResilienceController::new(hidden_resync_threshold_us),
            max_pending_events,
            max_outbound_commands,
            lifecycle: SessionLifecycle::Connecting,
            ws_closing: false,
            queued_latest: 0,
            negotiated_bulk_streams,
            capabilities,
            limits,
            outbound_commands: VecDeque::from([command]),
            pending_events: BoundedEventQueue::new(max_pending_events, max_pending_events, 2),
            rtt: RttEstimator::default(),
            min_rtt_us: None,
            goodput: GoodputEstimator::default(),
            client_events: Vec::new(),
            tx_bytes: 0,
            rx_bytes: 0,
            application_drops: 0,
            in_flight_sends: 0,
            lanes: [LaneTelemetry::default(); Lane::COUNT],
        }
    }

    /// Negotiated stream count (1 for WS, `2..=4`).
    #[inline]
    #[must_use]
    pub const fn negotiated_bulk_streams(&self) -> u8 {
        self.negotiated_bulk_streams
    }

    pub(crate) fn notify_page_visibility(&mut self, visible: bool, now: Timestamp) {
        let next = if visible {
            PageVisibility::Visible
        } else {
            PageVisibility::Hidden
        };
        self.set_visibility(next, now);
    }

    /// Updates browser tab visibility and enqueues [`WorkerCommand::SetVisibility`] when changed.
    pub fn set_visibility(&mut self, visibility: PageVisibility, now: Timestamp) {
        self.apply_visibility(visibility, now);
    }

    fn apply_visibility(&mut self, visibility: PageVisibility, now: Timestamp) {
        if self.visibility.set_visibility(visibility, now)
            && !matches!(self.lifecycle, SessionLifecycle::Closed)
        {
            self.outbound_commands
                .push_back(WorkerCommand::SetVisibility {
                    hidden: self.visibility.is_hidden(),
                });
        }
    }

    /// Returns `true` once after returning from a background-throttled tab so the host triggers a
    /// `HardResync` (`PortableCheckpoint`) rather than attempting multi-second rollback.
    pub fn take_foreground_resync_needed(&mut self) -> bool {
        self.visibility.take_foreground_resync_needed()
    }

    /// Pops the next queued [`WorkerCommand`] to post to the Dedicated Web Worker.
    pub fn pop_worker_command(&mut self) -> Option<WorkerCommand> {
        self.outbound_commands.pop_front()
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn post_commands<E>(
        &mut self,
        mut post: impl FnMut(&WorkerCommand) -> Result<(), E>,
    ) -> Result<(), E> {
        while let Some(cmd) = self.outbound_commands.front() {
            post(cmd)?;
            self.outbound_commands.pop_front();
        }
        Ok(())
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn ipc_failed(&mut self) {
        self.outbound_commands.clear();
        // Replace an unreported local close if its Disconnect command failed.
        if self.lifecycle == SessionLifecycle::Closed && self.pending_events.is_empty() {
            return;
        }
        self.reset_ingress();
        self.stage_disconnect(DisconnectReason::TransportFault(
            reelback_core::TransportFaultKind::ControlEgressOverflow,
        ));
    }

    /// Validate before taking a worker credit. Preserve ownership on every rejection.
    pub fn prepare_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<Option<OutboundMessage>, RejectedMessage> {
        if self.ws_closing {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        if self.lifecycle != SessionLifecycle::Connected {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        match validate_outbound_send(self.limits, message, now)? {
            OutboundSendDisposition::Send(message)
                if !(self.visibility.is_hidden() && message.is_replaceable()) =>
            {
                // Reserve one credit per idle lane. Small windows keep one shared slot.
                let reserved = [
                    Lane::UnreliableFast,
                    Lane::ReliableOrdered,
                    Lane::ReliableOrderedGameplay,
                    Lane::ReliableUnordered,
                    Lane::UnreliableLatest,
                    Lane::ReliableBulk,
                ]
                .into_iter()
                .take(if self.max_outbound_commands >= Lane::COUNT {
                    Lane::COUNT
                } else {
                    self.max_outbound_commands.saturating_sub(1)
                })
                .filter(|&lane| {
                    lane != message.lane
                        && self
                            .lanes
                            .get(lane.index())
                            .is_some_and(|q| q.queued_messages == 0)
                })
                .count();
                if self.in_flight_sends >= self.max_outbound_commands.saturating_sub(reserved) {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::WouldBlock,
                    });
                }
                Ok(Some(message))
            }
            _ => {
                self.application_drops = self.application_drops.saturating_add(1);
                Ok(None)
            }
        }
    }

    /// Records a message handed off to the Worker (credits freed upon `WorkerEvent::TxAck`;
    /// `tx_bytes` is accumulated ONLY when `TxAck { delivered: true, .. }` confirms transmission).
    pub fn record_dispatched(&mut self, lane: Lane, bytes: usize) {
        self.in_flight_sends = self.in_flight_sends.saturating_add(1);
        if let Some(dst) = self.lanes.get_mut(lane.index()) {
            dst.queued_messages = dst.queued_messages.saturating_add(1);
            dst.queued_bytes = dst.queued_bytes.saturating_add(bytes);
        }
    }

    /// Feeds an inbound [`WorkerEvent`] from the Dedicated Web Worker into the Sans-IO state machine.
    ///
    /// Returns `true` if the session was still open and processed the event, or `false` if the
    /// session was already closed (in which case callers must NOT post acks back to a terminated
    /// worker).
    pub fn push_worker_event(&mut self, event: WorkerEvent, now: Timestamp) -> bool {
        self.process_worker_event(event, now)
    }

    // Return port credits synchronously in the callback, even when the host is not polling.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn handle_callback(&mut self, event: WorkerEvent) -> Option<&'static str> {
        let ack = match &event {
            WorkerEvent::Message { lane, .. } if !WS && lane.is_unreliable() => "fast_ack",
            WorkerEvent::PeerReceivedBytes { .. } if !WS => "feedback_ack",
            WorkerEvent::PayloadLimitsChanged { .. } if !WS => "mtu_ack",
            _ => {
                self.process_worker_event(event, Timestamp::ZERO);
                return None;
            }
        };
        self.process_worker_event(event, Timestamp::ZERO)
            .then_some(ack)
    }

    // Wasm callbacks have no host timestamp. Feedback uses only the Worker clock.
    pub(crate) fn process_worker_event(&mut self, event: WorkerEvent, now: Timestamp) -> bool {
        if matches!(self.lifecycle, SessionLifecycle::Closed) {
            return false;
        }
        match event {
            WorkerEvent::Connected {
                bulk_streams,
                max_reliable_message,
                max_unreliable_payload,
                preferred_bulk_chunk,
            } => {
                if !matches!(self.lifecycle, SessionLifecycle::Connecting) {
                    return true;
                }
                if max_reliable_message == 0
                    || max_reliable_message > self.limits.max_reliable_message
                    || (WS
                        && (bulk_streams != 1
                            || max_unreliable_payload == 0
                            || max_unreliable_payload > self.limits.max_unreliable_payload))
                    || (!WS && !(2..=self.negotiated_bulk_streams).contains(&bulk_streams))
                {
                    self.fail_closed(DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::HandshakeFailed,
                    ));
                    return true;
                }
                self.lifecycle = SessionLifecycle::Connected;
                // Feedback timestamps are relative to the Worker's connection instant.
                self.goodput.anchor_baseline(0, 0, Timestamp::ZERO);
                self.negotiated_bulk_streams = bulk_streams;
                if max_unreliable_payload == 0 {
                    self.capabilities.unreliable = UnreliableCapability::Unsupported;
                }
                self.limits = PayloadLimits {
                    max_unreliable_payload,
                    max_reliable_message,
                    preferred_bulk_chunk,
                    revision: 1,
                };
                let _ = self.pending_events.push(TransportEvent::Connected {
                    session: self.session_id,
                    peer_id: None,
                    capabilities: self.capabilities,
                    limits: self.limits,
                });
            }
            WorkerEvent::Message { lane, payload } => {
                if !matches!(self.lifecycle, SessionLifecycle::Connected) {
                    return true;
                }
                let bytes = payload.len();
                let message = InboundMessage {
                    session: self.session_id,
                    lane,
                    received_at: now,
                    payload: payload.into(),
                };
                if self.admit_message(message) {
                    self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);
                }
            }
            WorkerEvent::RttSample { rtt_us } => {
                // Ignore suspended timers and bound the influence of short scheduling spikes.
                if !self.visibility.is_hidden() && rtt_us < 5_000_000 {
                    let sample = self
                        .rtt
                        .srtt_us()
                        .map_or(rtt_us, |old| rtt_us.min((old * 8).max(250_000)));
                    self.rtt.observe(sample);
                    self.min_rtt_us = Some(self.min_rtt_us.map_or(sample, |min| min.min(sample)));
                }
            }
            WorkerEvent::PayloadLimitsChanged {
                max_unreliable_payload,
            } => {
                if !WS
                    && self.lifecycle == SessionLifecycle::Connected
                    && max_unreliable_payload != self.limits.max_unreliable_payload
                {
                    self.limits.max_unreliable_payload = max_unreliable_payload;
                    self.limits.revision = self.limits.revision.saturating_add(1);
                    self.capabilities.unreliable = if max_unreliable_payload > 0 {
                        UnreliableCapability::Datagram
                    } else {
                        UnreliableCapability::Unsupported
                    };
                    // Keep the latest worker update behind messages that preceded it.
                    let _ = self
                        .pending_events
                        .push_latest_limits(self.session_id, self.limits);
                }
            }
            WorkerEvent::WsClosing => {
                self.ws_closing = WS && self.lifecycle == SessionLifecycle::Connected;
            }
            WorkerEvent::PeerReceivedBytes { bytes, ts_us } => {
                if !WS && self.lifecycle == SessionLifecycle::Connected {
                    self.goodput.observe_confirmed(
                        bytes,
                        self.tx_bytes,
                        Timestamp::from_micros(ts_us),
                    );
                }
            }
            WorkerEvent::TxAck {
                lane,
                bytes,
                delivered,
            } => {
                self.in_flight_sends = self.in_flight_sends.saturating_sub(1);
                if let Some(dst) = self.lanes.get_mut(lane.index()) {
                    dst.queued_messages = dst.queued_messages.saturating_sub(1);
                    dst.queued_bytes = dst.queued_bytes.saturating_sub(bytes);
                }
                if delivered {
                    self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);
                }
            }
            WorkerEvent::AppDrop { count } => {
                self.application_drops = self.application_drops.saturating_add(count);
            }
            WorkerEvent::HiddenCoalesced => {
                self.visibility.mark_worker_hidden_coalesced();
            }
            WorkerEvent::Disconnected { reason } => {
                self.stage_disconnect(reason);
            }
        }
        true
    }

    fn reset_ingress(&mut self) {
        self.queued_latest = 0;
        self.pending_events =
            BoundedEventQueue::new(self.max_pending_events, self.max_pending_events, 2);
    }

    fn record_ingress_drop(&mut self) {
        self.application_drops = self.application_drops.saturating_add(1);
        // Worker callbacks can return port credits while host polling is suspended.
        if self.visibility.is_hidden() {
            self.visibility.mark_worker_hidden_coalesced();
        }
    }

    fn admit_message(&mut self, message: InboundMessage) -> bool {
        // Connected occupies one browser credit until delivered. Limits use none.
        let window = self
            .max_pending_events
            .saturating_sub(self.pending_events.control_len());
        if self.pending_events.data_len() >= window {
            // Every WS message already consumed a reliable credit, even on Lane 0.
            if WS {
                self.fail_closed(DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::IngressOverflow,
                ));
                return false;
            }
            if message.lane.is_unreliable()
                && (message.lane.is_replaceable() || self.queued_latest == 0)
            {
                self.record_ingress_drop();
                return false;
            }
        }
        let latest = message.lane.is_replaceable();
        match self.pending_events.push_message(message, window) {
            Ok(evicted) => {
                self.queued_latest += usize::from(latest);
                if let Some(victim) = evicted {
                    self.queued_latest -= usize::from(victim.lane.is_replaceable());
                    self.record_ingress_drop();
                }
                true
            }
            Err(_) => {
                self.fail_closed(DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::IngressOverflow,
                ));
                false
            }
        }
    }

    pub(crate) fn remaining_us(&self, message: &OutboundMessage, now: Timestamp) -> Option<u64> {
        if message.lane.is_reliable() {
            return None;
        }
        message
            .deadline
            .map(|deadline| deadline.saturating_sub(now))
    }

    fn stage_disconnect(&mut self, reason: DisconnectReason) {
        if self.lifecycle == SessionLifecycle::Connected
            && self.pending_events.control_len() != 0
            && self.pending_events.data_len() == 0
        {
            self.reset_ingress();
        }
        self.lifecycle = SessionLifecycle::Closed;
        self.in_flight_sends = 0;
        self.lanes = [LaneTelemetry::default(); Lane::COUNT];
        let _ = self.pending_events.push(TransportEvent::Disconnected {
            session: self.session_id,
            reason,
        });
    }

    fn fail_closed(&mut self, reason: DisconnectReason) {
        if matches!(self.lifecycle, SessionLifecycle::Closed) {
            return;
        }
        self.stage_disconnect(reason);
        self.outbound_commands.push_back(WorkerCommand::Disconnect {
            code: reason.wire_code(),
        });
    }
}

impl<const WS: bool> reelback_core::ClientTransport for BrowserCore<WS> {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<reelback_core::ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let mut batch = core::mem::take(&mut self.client_events);
        batch.clear();
        let outcome = self.pending_events.drain_with_budget(budget, &mut batch);
        let mut drained_reliable = 0usize;
        for mut ev in batch.drain(..) {
            if let TransportEvent::Message(ref mut m) = ev {
                if m.received_at == Timestamp::ZERO && now != Timestamp::ZERO {
                    m.received_at = now;
                }
                self.queued_latest -= usize::from(m.lane.is_replaceable());
                if WS || m.lane.is_reliable() {
                    drained_reliable = drained_reliable.saturating_add(1);
                }
            }
            events.push(reelback_core::ClientTransportEvent::from(ev));
        }
        self.client_events = batch;
        if drained_reliable > 0 && matches!(self.lifecycle, SessionLifecycle::Connected) {
            self.outbound_commands
                .push_back(WorkerCommand::GrantRxCredit {
                    count: drained_reliable,
                });
        }

        outcome
    }

    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if let Some(message) = self.prepare_send(message, now)? {
            self.record_dispatched(message.lane, message.payload.len());
            self.outbound_commands.push_back(WorkerCommand::Send {
                remaining_us: self.remaining_us(&message, now),
                lane: message.lane,
                payload: message.payload,
            });
        }
        Ok(())
    }

    fn capabilities(&self) -> Option<TransportCapabilities> {
        matches!(self.lifecycle, SessionLifecycle::Connected).then_some(self.capabilities)
    }

    fn payload_limits(&self) -> Option<PayloadLimits> {
        matches!(self.lifecycle, SessionLifecycle::Connected).then_some(self.limits)
    }

    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        if !matches!(self.lifecycle, SessionLifecycle::Connected) {
            return None;
        }
        // Zero Double-ARQ: the browser handles reliability natively.
        Some(TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us: self.rtt.srtt_us(),
            jitter_us: self.rtt.jitter_us(),
            queue_delay_us: self
                .rtt
                .srtt_us()
                .zip(self.min_rtt_us)
                .map(|(rtt, min)| rtt.saturating_sub(min)),
            estimated_bandwidth_bps: None,
            acked_bandwidth_bps: self.goodput.bps(),
            packet_loss_ppm: None,
            max_consecutive_lost_run: 0,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            application_drops: self.application_drops,
            lanes: self.lanes,
        })
    }

    fn flush(&mut self, _now: Timestamp) {}

    fn disconnect(&mut self, reason: DisconnectReason) {
        if matches!(self.lifecycle, SessionLifecycle::Closed) {
            return;
        }
        self.fail_closed(reason);
    }

    fn notify_visibility(&mut self, visible: bool, now: Timestamp) {
        self.notify_page_visibility(visible, now);
    }

    fn take_resync_needed(&mut self) -> bool {
        self.take_foreground_resync_needed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reelback_core::ClientTransport;
    #[test]
    fn feedback_credits_and_worker_time_are_independent_of_host_polling()
    -> Result<(), WebTransportWebError> {
        let mut core = WebTransportWebCore::connect(
            "https://example.test".into(),
            Vec::new(),
            Default::default(),
        )?;
        core.pop_worker_command();
        core.handle_callback(WorkerEvent::Connected {
            bulk_streams: 2,
            max_reliable_message: 1024,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 1024,
        });
        let host = Timestamp::from_millis(100_000);
        core.set_visibility(PageVisibility::Hidden, host);
        core.pop_worker_command();
        core.record_dispatched(Lane::ReliableOrdered, 256);
        core.handle_callback(WorkerEvent::TxAck {
            lane: Lane::ReliableOrdered,
            bytes: 256,
            delivered: true,
        });
        for (bytes, ts_us) in [(1, 1_000), (256, 256_000)] {
            assert_eq!(
                core.handle_callback(WorkerEvent::PeerReceivedBytes { bytes, ts_us }),
                Some("feedback_ack")
            );
        }
        assert_eq!(
            core.telemetry(host).and_then(|t| t.acked_bandwidth_bps),
            Some(8000)
        );
        assert_eq!(core.pop_worker_command(), None);
        core.disconnect(DisconnectReason::LocalClose(0));
        assert_eq!(
            core.handle_callback(WorkerEvent::PeerReceivedBytes {
                bytes: 256,
                ts_us: 300_000
            }),
            None
        );
        Ok(())
    }

    #[test]
    fn ipc_post_commits_only_on_success_and_fault_is_terminal() -> Result<(), WebTransportWebError>
    {
        let mut core = WebTransportWebCore::connect(
            "https://example.test".into(),
            Vec::new(),
            WebTransportWebConfig::default(),
        )?;
        core.set_visibility(PageVisibility::Hidden, Timestamp::ZERO);
        let result = core.post_commands(|cmd| {
            if matches!(cmd, WorkerCommand::Connect { .. }) {
                Ok(())
            } else {
                Err(())
            }
        });
        assert!(result.is_err());
        assert!(matches!(
            core.outbound_commands.front(),
            Some(WorkerCommand::SetVisibility { .. })
        ));
        core.disconnect(DisconnectReason::LocalClose(7));
        core.ipc_failed();
        let mut events = Vec::new();
        for _ in 0..2 {
            let _ = core.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
            core.ipc_failed();
        }
        assert!(matches!(
            events.as_slice(),
            [reelback_core::ClientTransportEvent::Disconnected {
                reason: DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::ControlEgressOverflow,
                ),
            }]
        ));
        assert!(core.pop_worker_command().is_none());
        Ok(())
    }
}
