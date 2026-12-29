//! Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) [`reelback_core::TransportDriver`] built on `str0m`
//! (ADR-0001, ADR-0003).

mod metrics;
mod signaling;
pub use signaling::{IceServerConfig, SignalingMessage};
mod endpoints;
mod engine;

pub use endpoints::{WebRtcClientDriver, WebRtcServerDriver};

use core::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use reelback_core::{
    EarlyFrameBuffer, Lane, PayloadLimits, PeerId, SessionId, Timestamp, TransportCapabilities,
    TransportTelemetry,
};
use str0m::Rtc;
use str0m::change::SdpPendingOffer;
use str0m::channel::{ChannelConfig, ChannelId, Reliability};

use crate::protocol::HandshakeRequest;

/// Upper bound on synthetic timestamp span anchored against a process `Instant` (~100 years).
pub(super) const MAX_ANCHOR_SPAN_US: u64 = 100 * 365 * 24 * 3600 * 1_000_000;
/// Timeout values farther than 24 hours ahead are treated as `str0m`'s sentinel "not happening".
pub(super) const MAX_REPORTED_WAKEUP_HORIZON_US: u64 = 24 * 3600 * 1_000_000;
/// Per-session upper bound on `Rtc::poll_output` iterations inside one drain cycle.
pub(super) const MAX_POLL_STEPS_PER_SESSION: usize = 4096;
/// Maximum drain steps during graceful `Rtc::close()` to capture DTLS `close_notify` datagrams.
pub(super) const MAX_GRACEFUL_CLOSE_STEPS: usize = 32;
/// Grace linger duration (`250 ms`) after writing `HandshakeReject` before tearing down DTLS/SCTP.
pub(super) const REJECT_LINGER_US: u64 = 250_000;
/// Maximum UDP packet receive buffer size for the optional `UdpSocket` helper.
pub(super) const MAX_UDP_RECV_BYTES: usize = 65_535;
/// Maximum UDP packets pumped per direction in one `pump_udp_socket` call.
pub(super) const MAX_UDP_PUMP_PACKETS: usize = 256;
/// RFC 8841 default `a=max-message-size` when omitted from remote SDP (`64 KiB`).
pub(super) const DEFAULT_SDP_MAX_MESSAGE_SIZE: usize = 65_536;
/// Framing header overhead on `"rb-ordered"` (`[TAG_ORDERED_DATA]`).
pub(super) const ORDERED_FRAME_OVERHEAD: usize = 1;
/// Framing header overhead on client handshake request (`[TAG, version:2, max_rel:4, max_unrel:4]`).
pub(super) const HANDSHAKE_REQ_HEADER_BYTES: usize = 11;

/// Configuration for [`WebRtcServerDriver`] and [`WebRtcClientDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRtcConfig {
    /// STUN/TURN services for host-driven gathering. See [IceServerConfig].
    pub ice_servers: Vec<IceServerConfig>,
    /// Maximum single reliable message byte length (`Lane::ReliableBulk` / `Lane::ReliableOrdered`).
    pub max_reliable_message: usize,
    /// Maximum single unreliable fast payload byte length (`Lane::UnreliableFast`).
    pub max_unreliable_payload: usize,
    /// Preferred bulk chunk size advertised in [`PayloadLimits`].
    pub preferred_bulk_chunk: usize,
    /// Total SCTP send buffer ceiling across all DataChannels (must be `>= max(max_reliable, max_unreliable) + 16`).
    pub sctp_max_buffered_amount: usize,
    /// Maximum concurrent admitted sessions. A server may temporarily negotiate one
    /// additional association solely to deliver a typed capacity rejection over SCTP.
    pub max_sessions: usize,
    /// Maximum time allowed for ICE + DTLS + SCTP + `AuthHook` handshake completion in microseconds.
    pub handshake_timeout_us: u64,
    /// Maximum queued outbound UDP datagrams (top 25% reserved for STUN/DTLS/control packets).
    pub max_outbound_datagrams: usize,
    /// Shared inbound event capacity (at least four). Disconnects are accounted separately.
    /// When retained messages block the queue, active sessions have one extra slot each.
    pub max_pending_events: usize,
    /// Statistics interval in milliseconds. Active probes have a 20 ms minimum interval.
    /// Zero disables periodic stats and probes.
    pub stats_interval_ms: u64,
}

impl Default for WebRtcConfig {
    fn default() -> Self {
        Self {
            ice_servers: Vec::new(),
            max_reliable_message: 64 * 1024,
            max_unreliable_payload: 1150,
            preferred_bulk_chunk: 8 * 1024,
            sctp_max_buffered_amount: 256 * 1024,
            max_sessions: 128,
            handshake_timeout_us: 10_000_000,
            max_outbound_datagrams: 2048,
            max_pending_events: 4096,
            stats_interval_ms: 1000,
        }
    }
}

/// Errors returned by WebRTC driver setup, SDP signaling, or UDP packet ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebRtcError {
    /// Invalid driver configuration or oversized auth ticket.
    InvalidConfig(&'static str),
    /// Server reached `WebRtcConfig::max_sessions` or event queue saturation.
    SessionLimitReached,
    /// SDP string exceeded [`crate::protocol::MAX_SDP_BYTES`] or failed SDP parsing/negotiation.
    InvalidSdp(String),
    /// Local host ICE candidate construction failed.
    InvalidCandidate(String),
    /// Referenced session does not exist or has no pending offer.
    UnknownSession(SessionId),
    /// Underlying `str0m` protocol engine returned an error.
    Rtc(String),
    /// Non-blocking `UdpSocket` helper encountered an I/O error.
    Io(String),
}

impl fmt::Display for WebRtcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid WebRTC config: {msg}"),
            Self::SessionLimitReached => f.write_str("WebRTC server session capacity reached"),
            Self::InvalidSdp(msg) => write!(f, "invalid SDP: {msg}"),
            Self::InvalidCandidate(msg) => write!(f, "invalid ICE candidate: {msg}"),
            Self::UnknownSession(id) => write!(f, "unknown WebRTC session {id:?}"),
            Self::Rtc(msg) => write!(f, "str0m engine error: {msg}"),
            Self::Io(msg) => write!(f, "UDP I/O error: {msg}"),
        }
    }
}

impl std::error::Error for WebRtcError {}

/// Outbound UDP datagram emitted by `str0m` for transmission on the host's UDP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRtcDatagram {
    /// Owning session, including its generation.
    pub session: SessionId,
    /// Local UDP source socket address.
    pub source: SocketAddr,
    /// Remote UDP destination socket address.
    pub destination: SocketAddr,
    /// Encrypted DTLS/SCTP or STUN wire datagram payload.
    pub payload: Vec<u8>,
}

/// Parses RFC 8841 `a=max-message-size:<N>` from a remote SDP string.
///
/// Per RFC 8841 §6.1:
/// - Missing attribute defaults to `65_536` bytes.
/// - `0` indicates no arbitrary size cap (`usize::MAX`, subject to local buffers).
pub(super) fn parse_sdp_max_message_size(sdp: &str) -> usize {
    for raw_line in sdp.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("a=max-message-size:")
            && let Ok(val) = rest.trim().parse::<u64>()
        {
            return if val == 0 {
                usize::MAX
            } else {
                usize::try_from(val).unwrap_or(usize::MAX)
            };
        }
    }
    DEFAULT_SDP_MAX_MESSAGE_SIZE
}

/// Maps Reelback's monotonic microsecond [`Timestamp`] cleanly onto `std::time::Instant`
/// so `str0m` advances deterministically without wall-clock sleeps.
#[derive(Debug, Clone, Copy)]
pub(super) struct TimeAnchor {
    origin_instant: Instant,
    origin_ts: Option<Timestamp>,
    pub(super) last_ts: Timestamp,
}

impl TimeAnchor {
    pub(super) fn new() -> Self {
        Self {
            origin_instant: Instant::now(),
            origin_ts: None,
            last_ts: Timestamp::ZERO,
        }
    }

    fn instant_for(&mut self, ts: Timestamp) -> Instant {
        let origin = match self.origin_ts {
            Some(base) => base,
            None => {
                self.origin_ts = Some(ts);
                self.last_ts = ts;
                return self.origin_instant;
            }
        };
        let effective = if ts < self.last_ts { self.last_ts } else { ts };
        self.last_ts = effective;
        let delta_us = effective
            .as_micros()
            .saturating_sub(origin.as_micros())
            .min(MAX_ANCHOR_SPAN_US);
        self.origin_instant
            .checked_add(Duration::from_micros(delta_us))
            .unwrap_or(self.origin_instant)
    }

    fn wakeup_for(&self, timeout: Instant, now: Timestamp) -> Option<Timestamp> {
        let base = self.origin_ts.unwrap_or(Timestamp::ZERO);
        let delta_us = timeout
            .saturating_duration_since(self.origin_instant)
            .as_micros();
        let delta_u64 = u64::try_from(delta_us).unwrap_or(u64::MAX);
        let ts = Timestamp::from_micros(base.as_micros().saturating_add(delta_u64));
        let horizon = Timestamp::from_micros(
            now.as_micros()
                .saturating_add(MAX_REPORTED_WAKEUP_HORIZON_US),
        );
        if ts > horizon {
            None
        } else if ts < now {
            Some(now)
        } else {
            Some(ts)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Server,
    Client,
}

#[derive(Debug, Clone)]
pub(super) struct PendingServerAccept {
    pub(super) peer_id: PeerId,
    pub(super) limits: PayloadLimits,
}

pub(super) enum PeerLifecycle {
    Handshaking {
        created_at: Timestamp,
        client_handshake_sent: bool,
        early_frames: EarlyFrameBuffer<Lane>,
        pending_req: Option<HandshakeRequest>,
        pending_accept: Option<PendingServerAccept>,
    },
    Connected,
    PendingReject {
        reason: reelback_core::DisconnectReason,
        frame: Vec<u8>,
        deadline: Option<Timestamp>,
    },
    Rejecting {
        reason: reelback_core::DisconnectReason,
        close_at: Timestamp,
    },
    Closed,
}

pub(super) struct DeferredAuth {
    payload: Option<reelback_core::Payload>,
    limits: PayloadLimits,
}

pub(super) struct WebRtcSession {
    pending_decision: Option<Result<PeerId, u16>>,
    reject_full: bool,
    local_candidates: Vec<String>,
    deferred: Option<DeferredAuth>,
    pub(super) rtc: Rtc,
    pub(super) pending_offer: Option<SdpPendingOffer>,
    pub(super) peer_id: Option<PeerId>,
    pub(super) lifecycle: PeerLifecycle,
    pub(super) connected_delivered: bool,
    pub(super) pending_normal: usize,
    pub(super) channels: [Option<ChannelId>; Lane::COUNT],
    pub(super) capabilities: TransportCapabilities,
    pub(super) remote_sdp_max_message_size: usize,
    pub(super) limits: PayloadLimits,
    pub(super) remote_addr: Option<SocketAddr>,
    pub(super) next_timeout: Option<Instant>,
    /// True whenever `Rtc` has pending output because `drain_session` hit its per-step ceiling.
    pub(super) needs_drain: bool,
    metrics: metrics::Metrics,
    pub(super) tx_bytes: u64,
    pub(super) rx_bytes: u64,
    pub(super) application_drops: u64,
    queues: [metrics::Queue; Lane::COUNT],
}

impl WebRtcSession {
    fn new_handshaking(
        rtc: Rtc,
        (next_timeout, host): (Option<Instant>, String),
        now: Timestamp,
        config: &WebRtcConfig,
        capabilities: TransportCapabilities,
        pending_offer: Option<SdpPendingOffer>,
        remote_sdp_max_message_size: usize,
    ) -> Self {
        Self {
            rtc,
            local_candidates: vec![host],
            deferred: None,
            pending_decision: None,
            reject_full: false,
            next_timeout,
            pending_offer,
            capabilities,
            remote_sdp_max_message_size,
            peer_id: None,
            connected_delivered: false,
            pending_normal: 0,
            lifecycle: PeerLifecycle::Handshaking {
                created_at: now,
                client_handshake_sent: false,
                early_frames: EarlyFrameBuffer::new(config.max_reliable_message),
                pending_req: None,
                pending_accept: None,
            },
            channels: [None; Lane::COUNT],
            limits: PayloadLimits {
                max_unreliable_payload: config.max_unreliable_payload,
                max_reliable_message: config.max_reliable_message,
                preferred_bulk_chunk: config.preferred_bulk_chunk.min(config.max_reliable_message),
                revision: 0,
            },
            remote_addr: None,
            needs_drain: true,
            metrics: metrics::Metrics::default(),
            tx_bytes: 0,
            rx_bytes: 0,
            application_drops: 0,
            queues: Default::default(),
        }
    }

    pub(super) fn channel_id(&self, lane: Lane) -> Option<ChannelId> {
        self.channels.get(lane.index()).copied().flatten()
    }

    pub(super) fn set_channel_id(&mut self, lane: Lane, id: ChannelId) {
        if let Some(slot) = self.channels.get_mut(lane.index()) {
            *slot = Some(id);
        }
    }

    pub(super) fn lane_for_channel(&self, id: ChannelId) -> Option<Lane> {
        Lane::ALL
            .into_iter()
            .find(|&lane| self.channel_id(lane) == Some(id))
    }

    pub(super) fn all_channels_open(&self) -> bool {
        self.channels.iter().all(Option::is_some)
    }

    pub(super) fn refresh_buffered_amounts(&mut self) {
        for (channel, queue) in self.channels.iter().zip(&mut self.queues) {
            queue.observe(
                channel
                    .and_then(|id| self.rtc.channel(id))
                    .map_or(0, |mut ch| ch.buffered_amount()),
            );
        }
    }

    pub(super) fn telemetry(&self, now: Timestamp) -> TransportTelemetry {
        // `str0m::Channel::buffered_amount()` reports combined queued + in-flight bytes; expose it
        // once under `queued_bytes` and keep `unacked_bytes: None` so callers never double-count.
        TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us: self.metrics.rtt.srtt_us(),
            jitter_us: self.metrics.rtt.jitter_us(),
            packet_loss_ppm: self.metrics.loss(),
            estimated_bandwidth_bps: self.metrics.native_bps,
            acked_bandwidth_bps: self.metrics.goodput.bps(),
            queue_delay_us: self.metrics.delay(),
            max_consecutive_lost_run: self.metrics.longest_loss_run(),
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            application_drops: self.application_drops,
            lanes: self.queues.each_ref().map(metrics::Queue::telemetry),
        }
    }
}

pub(super) fn channel_config_matches_lane(lane: Lane, cfg: &ChannelConfig) -> bool {
    match lane {
        Lane::UnreliableFast | Lane::UnreliableLatest => {
            !cfg.ordered
                && matches!(
                    cfg.reliability,
                    Reliability::MaxRetransmits { retransmits: 0 }
                )
        }
        Lane::ReliableBulk | Lane::ReliableUnordered => {
            !cfg.ordered && matches!(cfg.reliability, Reliability::Reliable)
        }
        Lane::ReliableOrdered | Lane::ReliableOrderedGameplay => {
            cfg.ordered && matches!(cfg.reliability, Reliability::Reliable)
        }
    }
}

pub(super) fn validate_config(config: &WebRtcConfig) -> Result<(), WebRtcError> {
    if config.max_reliable_message == 0
        || config.max_unreliable_payload == 0
        || config.preferred_bulk_chunk == 0
        || config.max_sessions == 0
        || config.handshake_timeout_us == 0
        || config.max_outbound_datagrams == 0
        || config.max_pending_events < 4
    {
        return Err(WebRtcError::InvalidConfig(
            "capacities/limits/timeouts must be non-zero and max_pending_events >= 4",
        ));
    }
    let min_sctp_buf = config
        .max_reliable_message
        .max(config.max_unreliable_payload)
        .saturating_add(16);
    if config.sctp_max_buffered_amount < min_sctp_buf {
        return Err(WebRtcError::InvalidConfig(
            "sctp_max_buffered_amount must be >= max(max_reliable_message, max_unreliable_payload) + 16",
        ));
    }
    Ok(())
}
