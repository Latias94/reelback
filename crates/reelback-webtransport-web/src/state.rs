//! Pure `#![no_std]` Sans-IO state machine and background-tab visibility resilience controller
//! backing the Wasm32 WebTransport and WebSocket drivers (ADR-0003).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use reelback_core::{
    BoundedEventQueue, BulkCapability, DisconnectReason, InboundMessage, Lane, LaneTelemetry,
    OutboundMessage, OutboundSendDisposition, PayloadLimits, PollBudget, PollOutcome,
    RejectedMessage, ReliabilityOwner, RttSmoother, SendError, SessionId, Timestamp,
    TransportCapabilities, TransportDriver, TransportEvent, TransportTelemetry,
    UnreliableCapability, validate_outbound_send,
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
    /// Preferred bulk chunk size separating priority slot `0` from round-robin slots `1..N`.
    pub preferred_bulk_chunk: usize,
    /// Maximum concurrent in-flight outbound sends before `try_send` returns `WouldBlock`.
    pub max_outbound_commands: usize,
    /// Maximum buffered inbound [`TransportEvent`]s before oldest `UnreliableFast` messages shed
    /// (and caps Worker reliable RX flow-control credits).
    pub max_pending_events: usize,
    /// Worker-side QUIC keepalive datagram interval in milliseconds (runs independent of rAF).
    pub keepalive_interval_ms: u32,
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
            handshake_timeout_ms: 10_000,
            hidden_resync_threshold_us: 1_500_000,
            server_certificate_hashes: Vec::new(),
        }
    }
}

impl WebTransportWebConfig {
    /// Validates configuration parameters.
    pub fn validate(&self) -> Result<(), WebTransportWebError> {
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
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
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
    /// Shed replaceable snapshots at this WebSocket bufferedAmount threshold.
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

    /// One ordered TCP stream carries all three lanes, including fast traffic.
    #[must_use]
    pub const fn capabilities(&self, encrypted: bool) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::ReliableFallback,
            bulk: BulkCapability::ReliableOrdered,
            reliability_owner: [ReliabilityOwner::Native; 3],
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
        /// Whether this packet may be dropped while background-tabbed.
        is_replaceable_snapshot: bool,
        /// Raw payload bytes.
        payload: Vec<u8>,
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

/// Pure `#![no_std]` Sans-IO [`TransportDriver`] state machine bridging `reelback-core` and the
/// Dedicated Web Worker message channel.
pub struct BrowserCore<const WS: bool> {
    session_id: SessionId,
    max_pending_events: usize,
    pub(crate) max_outbound_commands: usize,
    lifecycle: SessionLifecycle,
    negotiated_bulk_streams: u8,
    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    outbound_commands: VecDeque<WorkerCommand>,
    pending_events: BoundedEventQueue,
    last_delivered_mtu_rev: u32,
    mtu_queued: bool,
    visibility: VisibilityResilienceController,
    rtt: RttSmoother,
    tx_bytes: u64,
    rx_bytes: u64,
    application_drops: u64,
    in_flight_sends: usize,
    lanes: [LaneTelemetry; 3],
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
    const CONNECTED_REVISION: u32 = 1;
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
            negotiated_bulk_streams,
            capabilities,
            limits,
            outbound_commands: VecDeque::from([command]),
            pending_events: BoundedEventQueue::new(max_pending_events, max_pending_events, 2),
            last_delivered_mtu_rev: 0,
            mtu_queued: false,
            rtt: RttSmoother::default(),
            tx_bytes: 0,
            rx_bytes: 0,
            application_drops: 0,
            in_flight_sends: 0,
            lanes: [LaneTelemetry::default(); 3],
        }
    }

    /// Assigned client [`SessionId`].
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Negotiated stream count (1 for WS, `2..=4`).
    #[inline]
    #[must_use]
    pub const fn negotiated_bulk_streams(&self) -> u8 {
        self.negotiated_bulk_streams
    }

    /// Updates browser tab visibility and enqueues [`WorkerCommand::SetVisibility`] when changed.
    pub fn set_visibility(&mut self, visibility: PageVisibility, now: Timestamp) {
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
        self.stage_disconnect(DisconnectReason::TransportFault(23));
    }

    /// Validate before taking a worker credit. Preserve ownership on every rejection.
    pub fn prepare_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<Option<OutboundMessage>, RejectedMessage> {
        if self.lifecycle != SessionLifecycle::Connected || session != self.session_id {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        match validate_outbound_send(self.limits, message, now)? {
            OutboundSendDisposition::Send(message)
                if !(message.lane == Lane::UnreliableFast
                    && self.visibility.is_hidden()
                    && message.is_replaceable_snapshot) =>
            {
                if self.in_flight_sends >= self.max_outbound_commands {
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
        // Once closed/cancelled, ignore ALL stale in-flight worker events so a terminated session
        // can NEVER resurrect or emit duplicate `Disconnected` events.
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
                if WS && (max_reliable_message == 0 || max_unreliable_payload == 0) {
                    self.fail_closed(DisconnectReason::TransportFault(6));
                    return true;
                }
                self.lifecycle = SessionLifecycle::Connected;
                let effective_max_rel = max_reliable_message.min(self.limits.max_reliable_message);

                let max_unreliable_payload = if WS {
                    max_unreliable_payload.min(self.limits.max_unreliable_payload)
                } else {
                    self.negotiated_bulk_streams = clamp_bulk_streams(bulk_streams);
                    if max_unreliable_payload == 0 {
                        self.capabilities.unreliable = UnreliableCapability::Unsupported;
                    }
                    max_unreliable_payload
                };
                self.limits = PayloadLimits {
                    max_unreliable_payload,
                    max_reliable_message: effective_max_rel,
                    preferred_bulk_chunk,
                    revision: Self::CONNECTED_REVISION,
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
                let event = TransportEvent::Message(InboundMessage {
                    session: self.session_id,
                    lane,
                    received_at: now,
                    payload,
                });
                if self.admit_message(event, lane) {
                    self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);
                }
            }
            WorkerEvent::RttSample { rtt_us } => {
                // Ignore suspended timers and bound the influence of short scheduling spikes.
                if !self.visibility.is_hidden() && rtt_us < 5_000_000 {
                    let sample = self
                        .rtt
                        .smoothed_us()
                        .map_or(rtt_us, |old| rtt_us.min((old * 8).max(250_000)));
                    self.rtt.observe(sample);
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
                    self.queue_latest_mtu();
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
        self.pending_events =
            BoundedEventQueue::new(self.max_pending_events, self.max_pending_events, 2);
        self.mtu_queued = false;
    }

    fn admit_message(&mut self, event: TransportEvent, lane: Lane) -> bool {
        if self.pending_events.len() >= self.max_pending_events {
            // Every WS message already consumed a reliable credit, even on Lane 0.
            if WS {
                self.fail_closed(DisconnectReason::TransportFault(22));
                return false;
            }
            // Keep the original datagram when the browser's receive window is full.
            if lane == Lane::UnreliableFast {
                self.application_drops = self.application_drops.saturating_add(1);
                return false;
            }
            // The browser counts Connected against its data window. The shared
            // queue counts it separately until the first poll delivers it.
            if self.last_delivered_mtu_rev == 0 && !self.reclaim_browser_slot() {
                self.fail_closed(DisconnectReason::TransportFault(22));
                return false;
            }
        }
        match self.pending_events.push(event) {
            Ok(evicted) => {
                if evicted.is_some() {
                    self.application_drops = self.application_drops.saturating_add(1);
                }
                return true;
            }
            // Only displace a marker if the shared queue found no fast victim.
            Err((_, event)) if self.mtu_queued && self.reclaim_browser_slot() => {
                if self.pending_events.push(event).is_ok() {
                    return true;
                }
            }
            Err(_) => {}
        }
        self.fail_closed(DisconnectReason::TransportFault(22));
        false
    }

    // The core queue exposes no arbitrary removal. Only the two exceptional
    // browser control cases above need to inspect the undelivered FIFO.
    fn reclaim_browser_slot(&mut self) -> bool {
        let mut staged = Vec::with_capacity(self.pending_events.len());
        let _ = self.pending_events.drain_with_budget(
            PollBudget {
                max_events: usize::MAX,
                max_bytes: usize::MAX,
            },
            &mut staged,
        );
        let victim = staged
            .iter()
            .position(
                |ev| matches!(ev, TransportEvent::Message(m) if m.lane == Lane::UnreliableFast),
            )
            .or_else(|| {
                staged
                    .iter()
                    .position(|ev| matches!(ev, TransportEvent::PayloadLimitsChanged { .. }))
            });
        if let Some(pos) = victim {
            if matches!(
                staged.remove(pos),
                TransportEvent::PayloadLimitsChanged { .. }
            ) {
                self.mtu_queued = false;
            } else {
                self.application_drops = self.application_drops.saturating_add(1);
            }
        }
        for ev in staged {
            let _ = self.pending_events.push(ev);
        }
        victim.is_some()
    }

    fn queue_latest_mtu(&mut self) {
        let latest_mtu_rev = self.limits.revision;
        if WS
            || self.lifecycle != SessionLifecycle::Connected
            // Connected already carries the initial limits, even while queued.
            || latest_mtu_rev <= self.last_delivered_mtu_rev.max(Self::CONNECTED_REVISION)
        {
            return;
        }
        // Queue at most one marker. The poller reads the latest limits at delivery.
        if !self.mtu_queued && self.pending_events.len() < self.max_pending_events {
            self.mtu_queued = self
                .pending_events
                .push(TransportEvent::PayloadLimitsChanged {
                    session: self.session_id,
                    limits: self.limits,
                })
                .is_ok();
        }
    }

    pub(crate) fn remaining_us(&self, message: &OutboundMessage, now: Timestamp) -> Option<u64> {
        if message.lane != Lane::UnreliableFast {
            return None;
        }
        message
            .deadline
            .map(|deadline| deadline.saturating_sub(now))
    }

    fn stage_disconnect(&mut self, reason: DisconnectReason) {
        if self.lifecycle == SessionLifecycle::Connected
            && self.last_delivered_mtu_rev == 0
            && self.pending_events.len() == 1 + usize::from(self.mtu_queued)
        {
            self.reset_ingress();
        }
        self.lifecycle = SessionLifecycle::Closed;
        self.in_flight_sends = 0;
        self.lanes = [LaneTelemetry::default(); 3];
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
        let code = match reason {
            DisconnectReason::LocalClose(c)
            | DisconnectReason::RemoteClose(c)
            | DisconnectReason::AuthRejected(c)
            | DisconnectReason::TransportFault(c) => c,
            DisconnectReason::TimedOut => 0,
        };
        self.outbound_commands
            .push_back(WorkerCommand::Disconnect { code });
    }
}

impl<const WS: bool> TransportDriver for BrowserCore<WS> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let start = events.len();
        let mut outcome = self.pending_events.drain_with_budget(budget, events);
        let mut drained_reliable = 0usize;
        for ev in events.iter_mut().skip(start) {
            if let TransportEvent::Message(m) = ev {
                if m.received_at == Timestamp::ZERO && now != Timestamp::ZERO {
                    m.received_at = now;
                }
                if WS || matches!(m.lane, Lane::ReliableOrdered | Lane::ReliableBulk) {
                    drained_reliable = drained_reliable.saturating_add(1);
                }
            }
            match ev {
                TransportEvent::Connected { limits, .. } => {
                    self.last_delivered_mtu_rev = limits.revision
                }
                TransportEvent::PayloadLimitsChanged { limits, .. } => {
                    self.mtu_queued = false;
                    *limits = self.limits;
                    self.last_delivered_mtu_rev = limits.revision;
                }
                _ => {}
            }
        }
        self.queue_latest_mtu();
        // A marker displaced by a reliable credit can fit in the same poll.
        if !outcome.has_pending_work && self.mtu_queued && events.len() - start < budget.max_events
        {
            self.mtu_queued = false;
            self.last_delivered_mtu_rev = self.limits.revision;
            outcome = self.pending_events.drain_with_budget(
                PollBudget {
                    max_events: 1,
                    max_bytes: 0,
                },
                events,
            );
        }
        outcome.has_pending_work = !self.pending_events.is_empty();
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
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if let Some(message) = self.prepare_send(session, message, now)? {
            self.record_dispatched(message.lane, message.payload.len());
            self.outbound_commands.push_back(WorkerCommand::Send {
                remaining_us: self.remaining_us(&message, now),
                lane: message.lane,
                is_replaceable_snapshot: message.is_replaceable_snapshot,
                payload: message.payload,
            });
        }
        Ok(())
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        (matches!(self.lifecycle, SessionLifecycle::Connected) && session == self.session_id)
            .then_some(self.capabilities)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        (matches!(self.lifecycle, SessionLifecycle::Connected) && session == self.session_id)
            .then_some(self.limits)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        if !matches!(self.lifecycle, SessionLifecycle::Connected) || session != self.session_id {
            return None;
        }
        // Zero Double-ARQ: the browser handles reliability natively.
        Some(TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us: self.rtt.smoothed_us(),
            jitter_us: None,
            packet_loss_ppm: None,
            max_consecutive_lost_run: 0,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            application_drops: self.application_drops,
            lanes: self.lanes,
            ..TransportTelemetry::default()
        })
    }

    fn flush(&mut self, _: Timestamp) {}

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if session != self.session_id || matches!(self.lifecycle, SessionLifecycle::Closed) {
            return;
        }
        self.fail_closed(reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        core.disconnect(core.session_id(), DisconnectReason::LocalClose(7));
        core.ipc_failed();
        let mut events = Vec::new();
        for _ in 0..2 {
            let _ = core.poll(Timestamp::ZERO, &mut events, PollBudget::default());
            core.ipc_failed();
        }
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::TransportFault(23),
                ..
            }]
        ));
        assert!(core.pop_worker_command().is_none());
        Ok(())
    }
}
