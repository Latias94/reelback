//! Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) [`TransportDriver`] built on `str0m`
//! (ADR-0001, ADR-0003).

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, LaneTelemetry,
    OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome, RejectedMessage,
    ReliabilityOwner, SendError, SessionId, Timestamp, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry, UnreliableCapability,
};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

use crate::protocol::{
    HandshakeRequest, HandshakeResponse, LABEL_BULK, LABEL_FAST, LABEL_ORDERED,
    MAX_AUTH_PAYLOAD_BYTES, MAX_SDP_BYTES, OrderedFrame, decode_ordered_frame, encode_handshake_ok,
    encode_handshake_reject, encode_handshake_request, encode_ordered_data, lane_from_label,
};

/// Upper bound on synthetic timestamp span anchored against a process `Instant` (~100 years).
const MAX_ANCHOR_SPAN_US: u64 = 100 * 365 * 24 * 3600 * 1_000_000;
/// Timeout values farther than 24 hours ahead are treated as `str0m`'s sentinel "not happening".
const MAX_REPORTED_WAKEUP_HORIZON_US: u64 = 24 * 3600 * 1_000_000;
/// Per-session upper bound on `Rtc::poll_output` iterations inside one drain cycle.
const MAX_POLL_STEPS_PER_SESSION: usize = 4096;
/// Maximum drain steps during graceful `Rtc::close()` to capture DTLS `close_notify` datagrams.
const MAX_GRACEFUL_CLOSE_STEPS: usize = 32;
/// Grace linger duration (`250 ms`) after writing `HandshakeReject` before tearing down DTLS/SCTP.
const REJECT_LINGER_US: u64 = 250_000;
/// Maximum UDP packet receive buffer size for the optional `UdpSocket` helper.
const MAX_UDP_RECV_BYTES: usize = 65_535;
/// Maximum UDP packets pumped per direction in one `pump_udp_socket` call.
const MAX_UDP_PUMP_PACKETS: usize = 256;
/// RFC 8841 default `a=max-message-size` when omitted from remote SDP (`64 KiB`).
const DEFAULT_SDP_MAX_MESSAGE_SIZE: usize = 65_536;
/// Framing header overhead on `"rb-ordered"` (`[TAG_ORDERED_DATA]`).
const ORDERED_FRAME_OVERHEAD: usize = 1;
/// Framing header overhead on client handshake request (`[TAG, version:2, max_rel:4, max_unrel:4]`).
const HANDSHAKE_REQ_HEADER_BYTES: usize = 11;
/// Maximum early cross-channel frames buffered on a client while awaiting `HandshakeOk` (P1-10).
const MAX_EARLY_FRAMES: usize = 32;

/// Configuration for [`WebRtcServerDriver`] and [`WebRtcClientDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebRtcConfig {
    /// Maximum single reliable message byte length (`Lane::ReliableBulk` / `Lane::ReliableOrdered`).
    pub max_reliable_message: usize,
    /// Maximum single unreliable fast payload byte length (`Lane::UnreliableFast`).
    pub max_unreliable_payload: usize,
    /// Preferred bulk chunk size advertised in [`PayloadLimits`].
    pub preferred_bulk_chunk: usize,
    /// Total SCTP send buffer ceiling across all DataChannels (must be `>= max(max_reliable, max_unreliable) + 16`).
    pub sctp_max_buffered_amount: usize,
    /// Maximum concurrent sessions (server capacity bound; client typically uses `1` per offer).
    pub max_sessions: usize,
    /// Maximum time allowed for ICE + DTLS + SCTP + `AuthHook` handshake completion in microseconds.
    pub handshake_timeout_us: u64,
    /// Maximum queued outbound UDP datagrams (top 25% reserved for STUN/DTLS/control packets).
    pub max_outbound_datagrams: usize,
    /// Hard cap on queued inbound [`TransportEvent`]s (must be `>= 4`).
    pub max_pending_events: usize,
    /// Statistics emission interval in milliseconds (`0` disables periodic `PeerStats`).
    pub stats_interval_ms: u64,
}

impl Default for WebRtcConfig {
    fn default() -> Self {
        Self {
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
    /// SDP string exceeded [`MAX_SDP_BYTES`] or failed SDP parsing/negotiation.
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
fn parse_sdp_max_message_size(sdp: &str) -> usize {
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
struct TimeAnchor {
    origin_instant: Instant,
    origin_ts: Option<Timestamp>,
    last_ts: Timestamp,
}

impl TimeAnchor {
    fn new() -> Self {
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
enum Role {
    Server,
    Client,
}

#[derive(Debug, Clone)]
struct PendingServerAccept {
    peer_id: PeerId,
    limits: PayloadLimits,
}

#[derive(Debug, Clone)]
enum PeerLifecycle {
    Handshaking {
        created_at: Timestamp,
        client_handshake_sent: bool,
        early_frames: VecDeque<(Lane, Vec<u8>)>,
        early_bytes: usize,
        pending_req: Option<HandshakeRequest>,
        pending_accept: Option<PendingServerAccept>,
    },
    Connected,
    Rejecting {
        reason_code: u16,
        close_at: Timestamp,
    },
    Closed,
}

struct WebRtcSession {
    rtc: Rtc,
    pending_offer: Option<SdpPendingOffer>,
    peer_id: Option<PeerId>,
    lifecycle: PeerLifecycle,
    channels: [Option<ChannelId>; 3],
    capabilities: TransportCapabilities,
    remote_sdp_max_message_size: usize,
    limits: PayloadLimits,
    remote_addr: Option<SocketAddr>,
    next_timeout: Option<Instant>,
    /// True whenever `Rtc` has pending output because `drain_session` hit its per-step ceiling.
    needs_drain: bool,
    smoothed_rtt_us: Option<u64>,
    packet_loss_ppm: Option<u32>,
    tx_bytes: u64,
    rx_bytes: u64,
    application_drops: u64,
    lane_buffered_bytes: [usize; 3],
}

impl WebRtcSession {
    fn channel_id(&self, lane: Lane) -> Option<ChannelId> {
        match lane {
            Lane::UnreliableFast => self.channels[0],
            Lane::ReliableBulk => self.channels[1],
            Lane::ReliableOrdered => self.channels[2],
        }
    }

    fn set_channel_id(&mut self, lane: Lane, id: ChannelId) {
        match lane {
            Lane::UnreliableFast => self.channels[0] = Some(id),
            Lane::ReliableBulk => self.channels[1] = Some(id),
            Lane::ReliableOrdered => self.channels[2] = Some(id),
        }
    }

    fn lane_for_channel(&self, id: ChannelId) -> Option<Lane> {
        if self.channels[0] == Some(id) {
            Some(Lane::UnreliableFast)
        } else if self.channels[1] == Some(id) {
            Some(Lane::ReliableBulk)
        } else if self.channels[2] == Some(id) {
            Some(Lane::ReliableOrdered)
        } else {
            None
        }
    }

    fn all_channels_open(&self) -> bool {
        self.channels[0].is_some() && self.channels[1].is_some() && self.channels[2].is_some()
    }

    fn refresh_buffered_amounts(&mut self) {
        for (idx, lane) in [
            (0usize, Lane::UnreliableFast),
            (1usize, Lane::ReliableBulk),
            (2usize, Lane::ReliableOrdered),
        ] {
            let buffered = self
                .channel_id(lane)
                .and_then(|id| self.rtc.channel(id))
                .map_or(0, |mut ch| ch.buffered_amount());
            if let Some(slot) = self.lane_buffered_bytes.get_mut(idx) {
                *slot = buffered;
            }
        }
    }

    fn telemetry(&self, now: Timestamp) -> TransportTelemetry {
        // `str0m::Channel::buffered_amount()` reports combined queued + in-flight bytes; expose it
        // once under `queued_bytes` and keep `unacked_bytes: None` so callers never double-count.
        TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us: self.smoothed_rtt_us,
            jitter_us: None,
            packet_loss_ppm: self.packet_loss_ppm,
            max_consecutive_lost_run: 0,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            application_drops: self.application_drops,
            lanes: [
                LaneTelemetry {
                    queued_messages: 0,
                    queued_bytes: self.lane_buffered_bytes[0],
                    unacked_bytes: None,
                    software_retransmits: 0,
                },
                LaneTelemetry {
                    queued_messages: 0,
                    queued_bytes: self.lane_buffered_bytes[1],
                    unacked_bytes: None,
                    software_retransmits: 0,
                },
                LaneTelemetry {
                    queued_messages: 0,
                    queued_bytes: self.lane_buffered_bytes[2],
                    unacked_bytes: None,
                    software_retransmits: 0,
                },
            ],
        }
    }
}

fn channel_config_matches_lane(lane: Lane, cfg: &ChannelConfig) -> bool {
    match lane {
        Lane::UnreliableFast => {
            !cfg.ordered
                && matches!(
                    cfg.reliability,
                    Reliability::MaxRetransmits { retransmits: 0 }
                )
        }
        Lane::ReliableBulk => !cfg.ordered && matches!(cfg.reliability, Reliability::Reliable),
        Lane::ReliableOrdered => cfg.ordered && matches!(cfg.reliability, Reliability::Reliable),
    }
}

struct WebRtcEngine {
    role: Role,
    config: WebRtcConfig,
    local_addr: SocketAddr,
    auth_hook: Option<Box<dyn AuthHook>>,
    client_auth_payload: Vec<u8>,
    time: TimeAnchor,
    sessions: BTreeMap<SessionId, WebRtcSession>,
    remote_index: BTreeMap<SocketAddr, SessionId>,
    outbound_datagrams: VecDeque<WebRtcDatagram>,
    pending_events: VecDeque<TransportEvent>,
    udp_recv_buf: Vec<u8>,
    next_slot: u32,
    next_gen: u32,
}

impl WebRtcEngine {
    fn new(
        role: Role,
        config: WebRtcConfig,
        local_addr: SocketAddr,
        auth_hook: Option<Box<dyn AuthHook>>,
        client_auth_payload: Vec<u8>,
    ) -> Result<Self, WebRtcError> {
        validate_config(&config)?;
        if client_auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WebRtcError::InvalidConfig(
                "auth_payload exceeds MAX_AUTH_PAYLOAD_BYTES",
            ));
        }
        if role == Role::Client {
            let min_hs_buf = client_auth_payload
                .len()
                .saturating_add(HANDSHAKE_REQ_HEADER_BYTES);
            if config.sctp_max_buffered_amount < min_hs_buf {
                return Err(WebRtcError::InvalidConfig(
                    "sctp_max_buffered_amount must be >= auth_payload.len() + 11",
                ));
            }
        }
        let _ = Candidate::host(local_addr, Protocol::Udp)
            .map_err(|e| WebRtcError::InvalidCandidate(e.to_string()))?;
        Ok(Self {
            role,
            config,
            local_addr,
            auth_hook,
            client_auth_payload,
            time: TimeAnchor::new(),
            sessions: BTreeMap::new(),
            remote_index: BTreeMap::new(),
            outbound_datagrams: VecDeque::new(),
            pending_events: VecDeque::new(),
            udp_recv_buf: Vec::new(),
            next_slot: 1,
            next_gen: 1,
        })
    }

    fn capabilities(max_reliable_message: usize) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::PartialReliability,
            bulk: BulkCapability::ReliableUnordered,
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
            max_reliable_message,
            encrypted: true,
            native_telemetry: true,
        }
    }

    /// Constructs an `Rtc` instance, registers `local_addr` as a host ICE candidate, and
    /// immediately drains `poll_output()` to `Output::Timeout` so subsequent `sdp_api()` mutations
    /// strictly satisfy `str0m`'s single-mutation-before-drain contract (P1-13).
    fn build_rtc(&mut self, now: Timestamp) -> Result<(Rtc, Option<Instant>), WebRtcError> {
        let start = self.time.instant_for(now);
        // Ensure SCTP receive ceiling always accommodates valid handshake frames (up to 16 KiB auth
        // payload + 11-byte header) as well as configured application payloads + 1-byte ordered tag.
        let max_handshake_bytes = MAX_AUTH_PAYLOAD_BYTES.saturating_add(HANDSHAKE_REQ_HEADER_BYTES);
        let max_app_bytes = self
            .config
            .max_reliable_message
            .max(self.config.max_unreliable_payload)
            .saturating_add(ORDERED_FRAME_OVERHEAD);
        let sctp_max_msg_usize = max_app_bytes.max(max_handshake_bytes);
        let sctp_max_msg = u32::try_from(sctp_max_msg_usize).unwrap_or(u32::MAX);
        let sctp_buf = self.config.sctp_max_buffered_amount.max(max_app_bytes).max(
            self.client_auth_payload
                .len()
                .saturating_add(HANDSHAKE_REQ_HEADER_BYTES),
        );
        let stats_interval = if self.config.stats_interval_ms == 0 {
            None
        } else {
            Some(Duration::from_millis(self.config.stats_interval_ms))
        };
        let mut rtc = Rtc::builder()
            .set_ice_lite(self.role == Role::Server)
            .clear_codecs()
            .set_stats_interval(stats_interval)
            .set_sctp_max_message_size(sctp_max_msg)
            .set_sctp_max_buffered_amount(sctp_buf)
            .build(start);
        let cand = Candidate::host(self.local_addr, Protocol::Udp)
            .map_err(|e| WebRtcError::InvalidCandidate(e.to_string()))?;
        rtc.add_local_candidate(cand);

        // Drain initial candidate registration to `Output::Timeout` before any `sdp_api()` call.
        let mut next_timeout = None;
        for _ in 0..MAX_POLL_STEPS_PER_SESSION {
            match rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    next_timeout = Some(t);
                    break;
                }
                Ok(Output::Transmit(tx)) => {
                    if self.outbound_datagrams.len() < self.config.max_outbound_datagrams {
                        self.outbound_datagrams.push_back(WebRtcDatagram {
                            source: tx.source,
                            destination: tx.destination,
                            payload: Vec::from(tx.contents),
                        });
                    }
                }
                Ok(Output::Event(_)) => {}
                Err(e) => return Err(WebRtcError::Rtc(e.to_string())),
            }
        }
        Ok((rtc, next_timeout))
    }

    fn alloc_session_id(&mut self) -> SessionId {
        let id = SessionId {
            index: self.next_slot,
            generation: self.next_gen,
        };
        self.next_slot = self.next_slot.wrapping_add(1).max(1);
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        id
    }

    fn effective_reliable_limit(
        config: &WebRtcConfig,
        peer_advertised: usize,
        remote_sdp_max_msg: usize,
    ) -> usize {
        config
            .max_reliable_message
            .min(peer_advertised)
            .min(remote_sdp_max_msg.saturating_sub(ORDERED_FRAME_OVERHEAD))
            .min(
                config
                    .sctp_max_buffered_amount
                    .saturating_sub(ORDERED_FRAME_OVERHEAD),
            )
    }

    fn create_offer(&mut self, now: Timestamp) -> Result<(SessionId, String), WebRtcError> {
        if self.sessions.len() >= self.config.max_sessions
            || self.pending_events.len() >= self.config.max_pending_events
        {
            return Err(WebRtcError::SessionLimitReached);
        }
        let (mut rtc, init_timeout) = self.build_rtc(now)?;
        let mut change = rtc.sdp_api();
        let _fast = change.add_channel_with_config(ChannelConfig {
            label: LABEL_FAST.to_owned(),
            ordered: false,
            reliability: Reliability::MaxRetransmits { retransmits: 0 },
            negotiated: None,
            protocol: String::new(),
        });
        let _bulk = change.add_channel_with_config(ChannelConfig {
            label: LABEL_BULK.to_owned(),
            ordered: false,
            reliability: Reliability::Reliable,
            negotiated: None,
            protocol: String::new(),
        });
        let _ordered = change.add_channel_with_config(ChannelConfig {
            label: LABEL_ORDERED.to_owned(),
            ordered: true,
            reliability: Reliability::Reliable,
            negotiated: None,
            protocol: String::new(),
        });
        let (offer, pending) = change
            .apply()
            .ok_or_else(|| WebRtcError::InvalidSdp("SDP offer produced no changes".to_owned()))?;
        let sdp = offer.to_sdp_string();
        let session_id = self.alloc_session_id();
        let limits = PayloadLimits {
            max_unreliable_payload: self.config.max_unreliable_payload,
            max_reliable_message: self.config.max_reliable_message,
            preferred_bulk_chunk: self
                .config
                .preferred_bulk_chunk
                .min(self.config.max_reliable_message),
            revision: 0,
        };
        self.sessions.insert(
            session_id,
            WebRtcSession {
                rtc,
                pending_offer: Some(pending),
                peer_id: None,
                lifecycle: PeerLifecycle::Handshaking {
                    created_at: now,
                    client_handshake_sent: false,
                    early_frames: VecDeque::new(),
                    early_bytes: 0,
                    pending_req: None,
                    pending_accept: None,
                },
                channels: [None, None, None],
                capabilities: Self::capabilities(self.config.max_reliable_message),
                remote_sdp_max_message_size: DEFAULT_SDP_MAX_MESSAGE_SIZE,
                limits,
                remote_addr: None,
                next_timeout: init_timeout,
                needs_drain: true,
                smoothed_rtt_us: None,
                packet_loss_ppm: None,
                tx_bytes: 0,
                rx_bytes: 0,
                application_drops: 0,
                lane_buffered_bytes: [0; 3],
            },
        );
        self.drain_session(session_id, now);
        Ok((session_id, sdp))
    }

    fn accept_answer(
        &mut self,
        session: SessionId,
        answer_sdp: &str,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        if answer_sdp.len() > MAX_SDP_BYTES {
            return Err(WebRtcError::InvalidSdp(
                "answer SDP exceeds MAX_SDP_BYTES".to_owned(),
            ));
        }
        let remote_sdp_max_msg = parse_sdp_max_message_size(answer_sdp);
        let answer = SdpAnswer::from_sdp_string(answer_sdp)
            .map_err(|e| WebRtcError::InvalidSdp(e.to_string()))?;
        let _ = self.time.instant_for(now);
        let Some(sess) = self.sessions.get_mut(&session) else {
            return Err(WebRtcError::UnknownSession(session));
        };
        let Some(pending) = sess.pending_offer.take() else {
            return Err(WebRtcError::UnknownSession(session));
        };
        sess.remote_sdp_max_message_size = remote_sdp_max_msg;
        sess.rtc
            .sdp_api()
            .accept_answer(pending, answer)
            .map_err(|e| WebRtcError::InvalidSdp(e.to_string()))?;
        sess.needs_drain = true;
        self.drain_session(session, now);
        Ok(())
    }

    fn accept_offer(
        &mut self,
        offer_sdp: &str,
        now: Timestamp,
    ) -> Result<(SessionId, String), WebRtcError> {
        if self.sessions.len() >= self.config.max_sessions
            || self.pending_events.len() >= self.config.max_pending_events
        {
            return Err(WebRtcError::SessionLimitReached);
        }
        if offer_sdp.len() > MAX_SDP_BYTES {
            return Err(WebRtcError::InvalidSdp(
                "offer SDP exceeds MAX_SDP_BYTES".to_owned(),
            ));
        }
        let remote_sdp_max_msg = parse_sdp_max_message_size(offer_sdp);
        let offer = SdpOffer::from_sdp_string(offer_sdp)
            .map_err(|e| WebRtcError::InvalidSdp(e.to_string()))?;
        let (mut rtc, init_timeout) = self.build_rtc(now)?;
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| WebRtcError::InvalidSdp(e.to_string()))?;
        let sdp = answer.to_sdp_string();
        let session_id = self.alloc_session_id();
        let limits = PayloadLimits {
            max_unreliable_payload: self.config.max_unreliable_payload,
            max_reliable_message: self.config.max_reliable_message,
            preferred_bulk_chunk: self
                .config
                .preferred_bulk_chunk
                .min(self.config.max_reliable_message),
            revision: 0,
        };
        self.sessions.insert(
            session_id,
            WebRtcSession {
                rtc,
                pending_offer: None,
                peer_id: None,
                lifecycle: PeerLifecycle::Handshaking {
                    created_at: now,
                    client_handshake_sent: false,
                    early_frames: VecDeque::new(),
                    early_bytes: 0,
                    pending_req: None,
                    pending_accept: None,
                },
                channels: [None, None, None],
                capabilities: Self::capabilities(self.config.max_reliable_message),
                remote_sdp_max_message_size: remote_sdp_max_msg,
                limits,
                remote_addr: None,
                next_timeout: init_timeout,
                needs_drain: true,
                smoothed_rtt_us: None,
                packet_loss_ppm: None,
                tx_bytes: 0,
                rx_bytes: 0,
                application_drops: 0,
                lane_buffered_bytes: [0; 3],
            },
        );
        self.drain_session(session_id, now);
        Ok((session_id, sdp))
    }

    fn handle_datagram(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        now: Timestamp,
    ) -> Result<bool, WebRtcError> {
        let recv_instant = self.time.instant_for(now);
        let Ok(receive) = Receive::new(Protocol::Udp, source, destination, payload) else {
            return Ok(false);
        };
        let input = Input::Receive(recv_instant, receive);

        let mut target: Option<SessionId> = None;
        if let Some(&cached) = self.remote_index.get(&source)
            && let Some(sess) = self.sessions.get(&cached)
            && sess.rtc.is_alive()
            && sess.rtc.accepts(&input)
        {
            target = Some(cached);
        }
        if target.is_none() {
            for (&sid, sess) in &self.sessions {
                if sess.rtc.is_alive() && sess.rtc.accepts(&input) {
                    target = Some(sid);
                    break;
                }
            }
        }
        let Some(session_id) = target else {
            return Ok(false);
        };

        if self
            .sessions
            .get(&session_id)
            .is_some_and(|s| s.needs_drain)
        {
            self.drain_session(session_id, now);
            if !self.sessions.contains_key(&session_id) {
                return Ok(true);
            }
            if self
                .sessions
                .get(&session_id)
                .is_some_and(|s| s.needs_drain)
            {
                return Ok(false);
            }
        }

        let mut disconnect_reason: Option<DisconnectReason> = None;
        if let Some(sess) = self.sessions.get_mut(&session_id) {
            if sess.remote_addr != Some(source) {
                if let Some(old) = sess.remote_addr
                    && self.remote_index.get(&old) == Some(&session_id)
                {
                    self.remote_index.remove(&old);
                }
                sess.remote_addr = Some(source);
                self.remote_index.insert(source, session_id);
            }
            if sess.rtc.handle_input(input).is_err() {
                disconnect_reason = Some(DisconnectReason::TransportFault(1));
            } else {
                sess.needs_drain = true;
            }
        }
        if let Some(reason) = disconnect_reason {
            self.teardown_session(session_id, reason);
        } else {
            self.drain_session(session_id, now);
        }
        Ok(true)
    }

    fn poll_transmit(&mut self) -> Option<WebRtcDatagram> {
        self.outbound_datagrams.pop_front()
    }

    fn drain_transmits(&mut self, out: &mut Vec<WebRtcDatagram>) {
        out.extend(self.outbound_datagrams.drain(..));
    }

    fn pump_udp_socket(&mut self, socket: &UdpSocket, now: Timestamp) -> Result<(), WebRtcError> {
        let local = socket
            .local_addr()
            .map_err(|e| WebRtcError::Io(e.to_string()))?;
        if self.udp_recv_buf.len() < MAX_UDP_RECV_BYTES {
            self.udp_recv_buf.resize(MAX_UDP_RECV_BYTES, 0);
        }
        let mut buf = core::mem::take(&mut self.udp_recv_buf);
        let mut result = Ok(());
        for _ in 0..MAX_UDP_PUMP_PACKETS {
            match socket.recv_from(&mut buf) {
                Ok((len, src)) => {
                    if let Some(slice) = buf.get(..len)
                        && let Err(e) = self.handle_datagram(src, local, slice, now)
                    {
                        result = Err(e);
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    result = Err(WebRtcError::Io(err.to_string()));
                    break;
                }
            }
        }
        self.udp_recv_buf = buf;
        result?;

        self.flush(now);
        for _ in 0..MAX_UDP_PUMP_PACKETS {
            let Some(dgram) = self.outbound_datagrams.front() else {
                break;
            };
            match socket.send_to(&dgram.payload, dgram.destination) {
                Ok(_) => {
                    let _ = self.outbound_datagrams.pop_front();
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(WebRtcError::Io(err.to_string())),
            }
        }
        Ok(())
    }

    /// Pushes `event` into `pending_events` while bounding queue growth against reliable floods.
    fn push_event(&mut self, event: TransportEvent) -> bool {
        if matches!(event, TransportEvent::Disconnected { .. }) {
            // Bound terminal events to `max_pending_events + max_sessions` (at most one per session).
            self.pending_events.push_back(event);
            return true;
        }
        if self.pending_events.len() < self.config.max_pending_events {
            self.pending_events.push_back(event);
            return true;
        }
        if let TransportEvent::Message(m) = &event
            && m.lane == Lane::UnreliableFast
        {
            if let Some(sess) = self.sessions.get_mut(&m.session) {
                sess.application_drops = sess.application_drops.saturating_add(1);
            }
            return true;
        }
        if let Some(pos) = self.pending_events.iter().position(|e| {
            matches!(
                e,
                TransportEvent::Message(m) if m.lane == Lane::UnreliableFast
            )
        }) {
            if let Some(TransportEvent::Message(evicted)) = self.pending_events.remove(pos)
                && let Some(sess) = self.sessions.get_mut(&evicted.session)
            {
                sess.application_drops = sess.application_drops.saturating_add(1);
            }
            self.pending_events.push_back(event);
            return true;
        }
        false
    }

    fn process_pending_server_auth(&mut self, session_id: SessionId, now: Timestamp) -> bool {
        if self.role != Role::Server {
            return false;
        }
        let (req, remote_sdp_max_msg) = {
            let Some(sess) = self.sessions.get_mut(&session_id) else {
                return false;
            };
            if !sess.all_channels_open() {
                return false;
            }
            let sdp_max = sess.remote_sdp_max_message_size;
            let PeerLifecycle::Handshaking {
                pending_req,
                pending_accept,
                ..
            } = &mut sess.lifecycle
            else {
                return false;
            };
            if pending_accept.is_some() {
                return self.try_finish_server_accept(session_id);
            }
            let Some(req) = pending_req.take() else {
                return false;
            };
            (req, sdp_max)
        };

        let negotiated_rel = Self::effective_reliable_limit(
            &self.config,
            req.max_reliable_message as usize,
            remote_sdp_max_msg,
        );
        let negotiated_unrel = self
            .config
            .max_unreliable_payload
            .min(req.max_unreliable_payload as usize)
            .min(remote_sdp_max_msg);
        if negotiated_rel == 0 || negotiated_unrel == 0 {
            self.teardown_session(session_id, DisconnectReason::TransportFault(2));
            return false;
        }

        if !self.push_event(TransportEvent::Connecting {
            session: session_id,
            auth_payload: req.auth_payload.clone(),
        }) {
            self.teardown_session(session_id, DisconnectReason::TransportFault(7));
            return false;
        }

        let auth_result = match self.auth_hook.as_mut() {
            Some(hook) => hook.authenticate(&req.auth_payload),
            None => Err(1),
        };
        match auth_result {
            Ok(peer_id) => {
                let limits = PayloadLimits {
                    max_unreliable_payload: negotiated_unrel,
                    max_reliable_message: negotiated_rel,
                    preferred_bulk_chunk: self.config.preferred_bulk_chunk.min(negotiated_rel),
                    revision: 0,
                };
                if let Some(sess) = self.sessions.get_mut(&session_id)
                    && let PeerLifecycle::Handshaking { pending_accept, .. } = &mut sess.lifecycle
                {
                    *pending_accept = Some(PendingServerAccept { peer_id, limits });
                }
                self.try_finish_server_accept(session_id)
            }
            Err(code) => {
                let reject_frame = encode_handshake_reject(code, "authentication rejected");
                let mut wrote = false;
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    if let Some(ord_id) = sess.channel_id(Lane::ReliableOrdered)
                        && let Some(mut ch) = sess.rtc.channel(ord_id)
                    {
                        wrote = matches!(ch.write(true, &reject_frame), Ok(true));
                    }
                    if wrote {
                        sess.needs_drain = true;
                        sess.lifecycle = PeerLifecycle::Rejecting {
                            reason_code: code,
                            close_at: Timestamp::from_micros(
                                now.as_micros().saturating_add(REJECT_LINGER_US),
                            ),
                        };
                    }
                }
                if !wrote {
                    self.teardown_session(session_id, DisconnectReason::AuthRejected(code));
                }
                wrote
            }
        }
    }

    fn try_finish_server_accept(&mut self, session_id: SessionId) -> bool {
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return false;
        };
        if !sess.all_channels_open() {
            return false;
        }
        let PeerLifecycle::Handshaking {
            pending_accept: Some(pending),
            ..
        } = &sess.lifecycle
        else {
            return false;
        };
        let Some(ord_id) = sess.channel_id(Lane::ReliableOrdered) else {
            return false;
        };
        let max_rel = u32::try_from(pending.limits.max_reliable_message).unwrap_or(u32::MAX);
        let max_unrel = u32::try_from(pending.limits.max_unreliable_payload).unwrap_or(u32::MAX);
        let ok_frame = encode_handshake_ok(max_rel, max_unrel);
        let Some(mut ch) = sess.rtc.channel(ord_id) else {
            return false;
        };
        match ch.write(true, &ok_frame) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(_) => {
                self.teardown_session(session_id, DisconnectReason::TransportFault(3));
                return false;
            }
        }
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return false;
        };
        sess.needs_drain = true;
        let PeerLifecycle::Handshaking {
            pending_accept: Some(accepted),
            ..
        } = core::mem::replace(&mut sess.lifecycle, PeerLifecycle::Connected)
        else {
            return false;
        };
        sess.peer_id = Some(accepted.peer_id);
        sess.limits = accepted.limits;
        sess.capabilities.max_reliable_message = accepted.limits.max_reliable_message;
        let caps = sess.capabilities;
        let limits = sess.limits;
        if !self.push_event(TransportEvent::Connected {
            session: session_id,
            capabilities: caps,
            limits,
        }) {
            self.teardown_session(session_id, DisconnectReason::TransportFault(7));
            return false;
        }
        true
    }

    fn try_send_client_handshake(&mut self, session_id: SessionId) -> bool {
        if self.role != Role::Client {
            return false;
        }
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return false;
        };
        if !sess.all_channels_open() {
            return false;
        }
        let PeerLifecycle::Handshaking {
            client_handshake_sent: false,
            ..
        } = sess.lifecycle
        else {
            return false;
        };
        let Some(ord_id) = sess.channel_id(Lane::ReliableOrdered) else {
            return false;
        };
        let eff_rel = Self::effective_reliable_limit(
            &self.config,
            self.config.max_reliable_message,
            sess.remote_sdp_max_message_size,
        );
        let eff_unrel = self
            .config
            .max_unreliable_payload
            .min(sess.remote_sdp_max_message_size);
        let max_rel = u32::try_from(eff_rel).unwrap_or(u32::MAX);
        let max_unrel = u32::try_from(eff_unrel).unwrap_or(u32::MAX);
        let Ok(frame) = encode_handshake_request(max_rel, max_unrel, &self.client_auth_payload)
        else {
            self.teardown_session(session_id, DisconnectReason::TransportFault(4));
            return false;
        };
        let Some(mut ch) = sess.rtc.channel(ord_id) else {
            return false;
        };
        match ch.write(true, &frame) {
            Ok(true) => {
                sess.needs_drain = true;
                if let PeerLifecycle::Handshaking {
                    client_handshake_sent,
                    ..
                } = &mut sess.lifecycle
                {
                    *client_handshake_sent = true;
                }
                true
            }
            Ok(false) => false,
            Err(_) => {
                self.teardown_session(session_id, DisconnectReason::TransportFault(4));
                false
            }
        }
    }

    fn handle_server_handshake_req(
        &mut self,
        session_id: SessionId,
        req: HandshakeRequest,
        now: Timestamp,
    ) {
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return;
        };
        let PeerLifecycle::Handshaking {
            pending_req,
            pending_accept,
            ..
        } = &mut sess.lifecycle
        else {
            self.teardown_session(session_id, DisconnectReason::TransportFault(2));
            return;
        };
        if pending_req.is_some() || pending_accept.is_some() {
            self.teardown_session(session_id, DisconnectReason::TransportFault(2));
            return;
        }
        *pending_req = Some(req);
        let _ = self.process_pending_server_auth(session_id, now);
    }

    fn handle_client_handshake_resp(
        &mut self,
        session_id: SessionId,
        resp: HandshakeResponse,
        now: Timestamp,
    ) {
        let Some((sent, all_open, remote_sdp_max_msg)) =
            self.sessions.get(&session_id).map(|sess| {
                let sent = matches!(
                    sess.lifecycle,
                    PeerLifecycle::Handshaking {
                        client_handshake_sent: true,
                        ..
                    }
                );
                (
                    sent,
                    sess.all_channels_open(),
                    sess.remote_sdp_max_message_size,
                )
            })
        else {
            return;
        };
        if !sent || !all_open {
            self.teardown_session(session_id, DisconnectReason::TransportFault(2));
            return;
        }
        match resp {
            HandshakeResponse::Accepted {
                max_reliable_message,
                max_unreliable_payload,
                ..
            } => {
                let negotiated_rel = Self::effective_reliable_limit(
                    &self.config,
                    max_reliable_message as usize,
                    remote_sdp_max_msg,
                );
                let negotiated_unrel = self
                    .config
                    .max_unreliable_payload
                    .min(max_unreliable_payload as usize)
                    .min(remote_sdp_max_msg);
                if negotiated_rel == 0 || negotiated_unrel == 0 {
                    self.teardown_session(session_id, DisconnectReason::TransportFault(2));
                    return;
                }
                let mut early_replay = VecDeque::new();
                let (caps, limits) = {
                    let Some(sess) = self.sessions.get_mut(&session_id) else {
                        return;
                    };
                    if let PeerLifecycle::Handshaking { early_frames, .. } =
                        core::mem::replace(&mut sess.lifecycle, PeerLifecycle::Connected)
                    {
                        early_replay = early_frames;
                    }
                    sess.limits = PayloadLimits {
                        max_unreliable_payload: negotiated_unrel,
                        max_reliable_message: negotiated_rel,
                        preferred_bulk_chunk: self.config.preferred_bulk_chunk.min(negotiated_rel),
                        revision: 0,
                    };
                    sess.capabilities.max_reliable_message = negotiated_rel;
                    (sess.capabilities, sess.limits)
                };
                if !self.push_event(TransportEvent::Connected {
                    session: session_id,
                    capabilities: caps,
                    limits,
                }) {
                    self.teardown_session(session_id, DisconnectReason::TransportFault(7));
                    return;
                }
                // Replay any early cross-channel frames that raced ahead of `HandshakeOk` (P1-10).
                for (lane, payload) in early_replay {
                    let ceiling = if lane == Lane::UnreliableFast {
                        limits.max_unreliable_payload
                    } else {
                        limits.max_reliable_message
                    };
                    if payload.len() > ceiling {
                        self.teardown_session(session_id, DisconnectReason::TransportFault(2));
                        return;
                    }
                    if let Some(sess) = self.sessions.get_mut(&session_id) {
                        sess.rx_bytes = sess.rx_bytes.saturating_add(payload.len() as u64);
                    }
                    if !self.push_event(TransportEvent::Message(InboundMessage {
                        session: session_id,
                        lane,
                        received_at: now,
                        payload,
                    })) {
                        self.teardown_session(session_id, DisconnectReason::TransportFault(7));
                        return;
                    }
                }
            }
            HandshakeResponse::Rejected { reason_code, .. } => {
                self.teardown_session(session_id, DisconnectReason::AuthRejected(reason_code));
            }
        }
    }

    fn drain_session(&mut self, session_id: SessionId, now: Timestamp) {
        let mut reached_timeout = false;
        for _ in 0..MAX_POLL_STEPS_PER_SESSION {
            let output = {
                let Some(sess) = self.sessions.get_mut(&session_id) else {
                    return;
                };
                if !sess.rtc.is_alive() {
                    let reason = match sess.lifecycle {
                        PeerLifecycle::Rejecting { reason_code, .. } => {
                            DisconnectReason::AuthRejected(reason_code)
                        }
                        _ => DisconnectReason::RemoteClose(0),
                    };
                    self.teardown_session(session_id, reason);
                    return;
                }
                match sess.rtc.poll_output() {
                    Ok(out) => out,
                    Err(_) => {
                        self.teardown_session(session_id, DisconnectReason::TransportFault(5));
                        return;
                    }
                }
            };

            match output {
                Output::Timeout(t) => {
                    if let Some(sess) = self.sessions.get_mut(&session_id) {
                        sess.next_timeout = Some(t);
                        sess.needs_drain = false;
                        sess.refresh_buffered_amounts();
                    }
                    reached_timeout = true;
                    break;
                }
                Output::Transmit(tx) => {
                    if self.outbound_datagrams.len() < self.config.max_outbound_datagrams {
                        self.outbound_datagrams.push_back(WebRtcDatagram {
                            source: tx.source,
                            destination: tx.destination,
                            payload: Vec::from(tx.contents),
                        });
                    } else if let Some(sess) = self.sessions.get_mut(&session_id) {
                        sess.application_drops = sess.application_drops.saturating_add(1);
                    }
                }
                Output::Event(ev) => {
                    self.handle_rtc_event(session_id, ev, now);
                    if !self.sessions.contains_key(&session_id) {
                        return;
                    }
                }
            }
        }
        if !reached_timeout && let Some(sess) = self.sessions.get_mut(&session_id) {
            sess.needs_drain = true;
            sess.refresh_buffered_amounts();
        }
    }

    fn handle_rtc_event(&mut self, session_id: SessionId, event: Event, now: Timestamp) {
        match event {
            Event::ChannelOpen(id, label) => {
                let Some(lane) = lane_from_label(&label) else {
                    self.teardown_session(session_id, DisconnectReason::TransportFault(2));
                    return;
                };
                let valid_open = {
                    let Some(sess) = self.sessions.get_mut(&session_id) else {
                        return;
                    };
                    if sess.channel_id(lane).is_some() {
                        false
                    } else {
                        let cfg_ok = sess
                            .rtc
                            .channel(id)
                            .and_then(|c| c.config().cloned())
                            .is_some_and(|cfg| channel_config_matches_lane(lane, &cfg));
                        if cfg_ok {
                            sess.set_channel_id(lane, id);
                            true
                        } else {
                            false
                        }
                    }
                };
                if !valid_open {
                    self.teardown_session(session_id, DisconnectReason::TransportFault(2));
                    return;
                }
                match self.role {
                    Role::Client => {
                        let _ = self.try_send_client_handshake(session_id);
                    }
                    Role::Server => {
                        let _ = self.process_pending_server_auth(session_id, now);
                    }
                }
            }
            Event::ChannelData(data) => {
                let Some((lane, is_connected, is_rejecting, is_client_waiting_resp, limits)) =
                    self.sessions.get(&session_id).and_then(|s| {
                        s.lane_for_channel(data.id).map(|l| {
                            let waiting_resp = self.role == Role::Client
                                && matches!(
                                    s.lifecycle,
                                    PeerLifecycle::Handshaking {
                                        client_handshake_sent: true,
                                        ..
                                    }
                                );
                            (
                                l,
                                matches!(s.lifecycle, PeerLifecycle::Connected),
                                matches!(s.lifecycle, PeerLifecycle::Rejecting { .. }),
                                waiting_resp,
                                s.limits,
                            )
                        })
                    })
                else {
                    return;
                };

                if is_rejecting {
                    return;
                }
                if !data.binary {
                    self.teardown_session(session_id, DisconnectReason::TransportFault(2));
                    return;
                }

                match lane {
                    Lane::UnreliableFast | Lane::ReliableBulk => {
                        if !is_connected {
                            // On client awaiting `HandshakeOk`, buffer cross-channel early frames
                            // so ReliableBulk sent right after `HandshakeOk` is never lost (P1-10).
                            if is_client_waiting_resp {
                                let max_early_bytes = self
                                    .config
                                    .max_reliable_message
                                    .saturating_mul(2)
                                    .max(256 * 1024);
                                let mut fatal_overflow = false;
                                if let Some(sess) = self.sessions.get_mut(&session_id)
                                    && let PeerLifecycle::Handshaking {
                                        early_frames,
                                        early_bytes,
                                        ..
                                    } = &mut sess.lifecycle
                                {
                                    if early_frames.len() < MAX_EARLY_FRAMES
                                        && early_bytes.saturating_add(data.data.len())
                                            <= max_early_bytes
                                    {
                                        *early_bytes = early_bytes.saturating_add(data.data.len());
                                        early_frames.push_back((lane, data.data));
                                    } else if lane == Lane::UnreliableFast {
                                        sess.application_drops =
                                            sess.application_drops.saturating_add(1);
                                    } else {
                                        fatal_overflow = true;
                                    }
                                }
                                if fatal_overflow {
                                    self.teardown_session(
                                        session_id,
                                        DisconnectReason::TransportFault(7),
                                    );
                                }
                            }
                            return;
                        }
                        let ceiling = if lane == Lane::UnreliableFast {
                            limits.max_unreliable_payload
                        } else {
                            limits.max_reliable_message
                        };
                        if data.data.len() > ceiling {
                            self.teardown_session(session_id, DisconnectReason::TransportFault(2));
                            return;
                        }
                        let len = data.data.len() as u64;
                        if let Some(sess) = self.sessions.get_mut(&session_id) {
                            sess.rx_bytes = sess.rx_bytes.saturating_add(len);
                        }
                        if !self.push_event(TransportEvent::Message(InboundMessage {
                            session: session_id,
                            lane,
                            received_at: now,
                            payload: data.data,
                        })) {
                            self.teardown_session(session_id, DisconnectReason::TransportFault(7));
                        }
                    }
                    Lane::ReliableOrdered => {
                        let max_rel = limits.max_reliable_message;
                        let Ok(frame) = decode_ordered_frame(&data.data, max_rel) else {
                            self.teardown_session(session_id, DisconnectReason::TransportFault(2));
                            return;
                        };
                        match frame {
                            OrderedFrame::HandshakeReq(req) => {
                                if self.role != Role::Server {
                                    self.teardown_session(
                                        session_id,
                                        DisconnectReason::TransportFault(2),
                                    );
                                    return;
                                }
                                self.handle_server_handshake_req(session_id, req, now);
                            }
                            OrderedFrame::HandshakeResp(resp) => {
                                if self.role != Role::Client {
                                    self.teardown_session(
                                        session_id,
                                        DisconnectReason::TransportFault(2),
                                    );
                                    return;
                                }
                                self.handle_client_handshake_resp(session_id, resp, now);
                            }
                            OrderedFrame::AppData(payload) => {
                                if !is_connected {
                                    self.teardown_session(
                                        session_id,
                                        DisconnectReason::TransportFault(2),
                                    );
                                    return;
                                }
                                let payload_vec = payload.to_vec();
                                let len = payload_vec.len() as u64;
                                if let Some(sess) = self.sessions.get_mut(&session_id) {
                                    sess.rx_bytes = sess.rx_bytes.saturating_add(len);
                                }
                                if !self.push_event(TransportEvent::Message(InboundMessage {
                                    session: session_id,
                                    lane: Lane::ReliableOrdered,
                                    received_at: now,
                                    payload: payload_vec,
                                })) {
                                    self.teardown_session(
                                        session_id,
                                        DisconnectReason::TransportFault(7),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Event::ChannelClose(id) => {
                let is_core_channel = self
                    .sessions
                    .get(&session_id)
                    .is_some_and(|s| s.lane_for_channel(id).is_some());
                if is_core_channel {
                    let reason = self.sessions.get(&session_id).map_or(
                        DisconnectReason::RemoteClose(0),
                        |s| match s.lifecycle {
                            PeerLifecycle::Rejecting { reason_code, .. } => {
                                DisconnectReason::AuthRejected(reason_code)
                            }
                            _ => DisconnectReason::RemoteClose(0),
                        },
                    );
                    self.teardown_session(session_id, reason);
                }
            }
            Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                let reason =
                    self.sessions
                        .get(&session_id)
                        .map_or(DisconnectReason::TimedOut, |s| match s.lifecycle {
                            PeerLifecycle::Rejecting { reason_code, .. } => {
                                DisconnectReason::AuthRejected(reason_code)
                            }
                            _ => DisconnectReason::TimedOut,
                        });
                self.teardown_session(session_id, reason);
            }
            Event::Closed => {
                let reason =
                    self.sessions
                        .get(&session_id)
                        .map_or(DisconnectReason::RemoteClose(0), |s| match s.lifecycle {
                            PeerLifecycle::Rejecting { reason_code, .. } => {
                                DisconnectReason::AuthRejected(reason_code)
                            }
                            _ => DisconnectReason::RemoteClose(0),
                        });
                self.teardown_session(session_id, reason);
            }
            Event::PeerStats(stats) => {
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    let rtt = stats.rtt.or_else(|| {
                        stats
                            .selected_candidate_pair
                            .as_ref()
                            .and_then(|p| p.current_round_trip_time)
                    });
                    if let Some(rtt) = rtt {
                        sess.smoothed_rtt_us =
                            Some(u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX));
                    }
                    if let Some(loss) = stats.egress_loss_fraction.or(stats.ingress_loss_fraction)
                        && loss.is_finite()
                    {
                        let clamped = loss.clamp(0.0, 1.0);
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let ppm = (clamped * 1_000_000.0) as u32;
                        sess.packet_loss_ppm = Some(ppm.min(1_000_000));
                    }
                }
            }
            _ => {}
        }
    }

    fn teardown_session(&mut self, session_id: SessionId, reason: DisconnectReason) {
        if let Some(mut sess) = self.sessions.remove(&session_id) {
            if let Some(addr) = sess.remote_addr
                && self.remote_index.get(&addr) == Some(&session_id)
            {
                self.remote_index.remove(&addr);
            }
            // Cancel any queued undelivered activity events for this dead session (P2-12).
            self.pending_events.retain(|ev| match ev {
                TransportEvent::Connected { session, .. }
                | TransportEvent::PayloadLimitsChanged { session, .. }
                | TransportEvent::Connecting { session, .. }
                    if *session == session_id =>
                {
                    false
                }
                TransportEvent::Message(m) if m.session == session_id => false,
                _ => true,
            });
            if matches!(reason, DisconnectReason::LocalClose(_)) && sess.rtc.is_alive() {
                let _ = sess.rtc.close();
                for _ in 0..MAX_GRACEFUL_CLOSE_STEPS {
                    if !sess.rtc.is_alive() {
                        break;
                    }
                    match sess.rtc.poll_output() {
                        Ok(Output::Transmit(tx)) => {
                            if self.outbound_datagrams.len() < self.config.max_outbound_datagrams {
                                self.outbound_datagrams.push_back(WebRtcDatagram {
                                    source: tx.source,
                                    destination: tx.destination,
                                    payload: Vec::from(tx.contents),
                                });
                            }
                        }
                        Ok(Output::Event(_)) => {}
                        Ok(Output::Timeout(_)) | Err(_) => break,
                    }
                }
            }
            sess.lifecycle = PeerLifecycle::Closed;
            sess.rtc.disconnect();
            let _ = self.push_event(TransportEvent::Disconnected {
                session: session_id,
                reason,
            });
        }
    }

    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let now_instant = self.time.instant_for(now);
        let session_ids: Vec<SessionId> = self.sessions.keys().copied().collect();

        for sid in session_ids {
            if self.sessions.get(&sid).is_some_and(|s| s.needs_drain) {
                self.drain_session(sid, now);
                if self.sessions.get(&sid).is_none_or(|s| s.needs_drain) {
                    continue;
                }
            }

            let mut action_timeout_reason: Option<DisconnectReason> = None;
            let mut retry_client_hs = false;
            let mut retry_server_auth = false;

            if let Some(sess) = self.sessions.get(&sid) {
                match &sess.lifecycle {
                    PeerLifecycle::Handshaking {
                        created_at,
                        client_handshake_sent,
                        pending_req,
                        pending_accept,
                        ..
                    } => {
                        let elapsed = now.as_micros().saturating_sub(created_at.as_micros());
                        if elapsed >= self.config.handshake_timeout_us {
                            action_timeout_reason = Some(DisconnectReason::TimedOut);
                        } else {
                            if self.role == Role::Client
                                && !*client_handshake_sent
                                && sess.all_channels_open()
                            {
                                retry_client_hs = true;
                            }
                            if self.role == Role::Server
                                && (pending_req.is_some() || pending_accept.is_some())
                                && sess.all_channels_open()
                            {
                                retry_server_auth = true;
                            }
                        }
                    }
                    PeerLifecycle::Rejecting {
                        reason_code,
                        close_at,
                    } => {
                        if now >= *close_at {
                            action_timeout_reason =
                                Some(DisconnectReason::AuthRejected(*reason_code));
                        }
                    }
                    PeerLifecycle::Connected | PeerLifecycle::Closed => {}
                }
            }

            if let Some(reason) = action_timeout_reason {
                self.teardown_session(sid, reason);
                continue;
            }
            if retry_client_hs && self.try_send_client_handshake(sid) {
                self.drain_session(sid, now);
                if self.sessions.get(&sid).is_none_or(|s| s.needs_drain) {
                    continue;
                }
            }
            if retry_server_auth && self.process_pending_server_auth(sid, now) {
                self.drain_session(sid, now);
                if self.sessions.get(&sid).is_none_or(|s| s.needs_drain) {
                    continue;
                }
            }

            let needs_rtc_timeout = self
                .sessions
                .get(&sid)
                .is_some_and(|s| s.next_timeout.is_none_or(|t| now_instant >= t));
            if needs_rtc_timeout {
                let mut fault = false;
                if let Some(sess) = self.sessions.get_mut(&sid) {
                    if sess.rtc.handle_input(Input::Timeout(now_instant)).is_err() {
                        fault = true;
                    } else {
                        sess.needs_drain = true;
                    }
                }
                if fault {
                    self.teardown_session(sid, DisconnectReason::TransportFault(5));
                    continue;
                }
                self.drain_session(sid, now);
            }
        }

        let mut emitted_events = 0usize;
        let mut emitted_bytes = 0usize;
        while emitted_events < budget.max_events {
            let Some(front) = self.pending_events.front() else {
                break;
            };
            let ev_bytes = match front {
                TransportEvent::Message(m) => m.payload.len(),
                TransportEvent::Connecting { auth_payload, .. } => auth_payload.len(),
                _ => 0,
            };
            if emitted_events > 0 && emitted_bytes.saturating_add(ev_bytes) > budget.max_bytes {
                break;
            }
            let Some(ev) = self.pending_events.pop_front() else {
                break;
            };
            emitted_events += 1;
            emitted_bytes = emitted_bytes.saturating_add(ev_bytes);
            events.push(ev);
        }

        let mut next_wakeup: Option<Timestamp> = None;
        let mut any_undrained = false;
        for sess in self.sessions.values() {
            if sess.needs_drain {
                any_undrained = true;
            }
            if let Some(t) = sess.next_timeout
                && let Some(w) = self.time.wakeup_for(t, now)
            {
                next_wakeup = Some(match next_wakeup {
                    Some(cur) if cur < w => cur,
                    _ => w,
                });
            }
            match sess.lifecycle {
                PeerLifecycle::Handshaking { created_at, .. } => {
                    let deadline = Timestamp::from_micros(
                        created_at
                            .as_micros()
                            .saturating_add(self.config.handshake_timeout_us),
                    );
                    next_wakeup = Some(match next_wakeup {
                        Some(cur) if cur < deadline => cur,
                        _ => deadline,
                    });
                }
                PeerLifecycle::Rejecting { close_at, .. } => {
                    next_wakeup = Some(match next_wakeup {
                        Some(cur) if cur < close_at => cur,
                        _ => close_at,
                    });
                }
                PeerLifecycle::Connected | PeerLifecycle::Closed => {}
            }
        }

        PollOutcome {
            next_wakeup,
            has_pending_work: !self.pending_events.is_empty() || any_undrained,
        }
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        let data_queue_cap = (self.config.max_outbound_datagrams.saturating_mul(3) / 4).max(1);
        if self.outbound_datagrams.len() >= data_queue_cap {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        if self.sessions.get(&session).is_some_and(|s| s.needs_drain) {
            self.drain_session(session, self.time.last_ts);
            if self.sessions.get(&session).is_some_and(|s| s.needs_drain) {
                return Err(RejectedMessage {
                    message,
                    error: SendError::WouldBlock,
                });
            }
        }

        let Some(sess) = self.sessions.get_mut(&session) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        match sess.lifecycle {
            PeerLifecycle::Connected => {}
            PeerLifecycle::Handshaking { .. } => {
                return Err(RejectedMessage {
                    message,
                    error: SendError::NotConnected,
                });
            }
            PeerLifecycle::Rejecting { .. } | PeerLifecycle::Closed => {
                return Err(RejectedMessage {
                    message,
                    error: SendError::Closed,
                });
            }
        }

        let max_payload = match message.lane {
            Lane::UnreliableFast => sess.limits.max_unreliable_payload,
            Lane::ReliableBulk | Lane::ReliableOrdered => sess.limits.max_reliable_message,
        };
        let actual = message.payload.len();
        if actual > max_payload {
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual,
                    maximum: max_payload,
                },
            });
        }
        let Some(chan_id) = sess.channel_id(message.lane) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };

        let wire_len = if message.lane == Lane::ReliableOrdered {
            actual.saturating_add(ORDERED_FRAME_OVERHEAD)
        } else {
            actual
        };
        let sctp_ceiling = sess.remote_sdp_max_message_size;

        let write_result = match message.lane {
            Lane::UnreliableFast | Lane::ReliableBulk => {
                let Some(mut ch) = sess.rtc.channel(chan_id) else {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::Closed,
                    });
                };
                ch.write(true, &message.payload)
            }
            Lane::ReliableOrdered => {
                let Ok(framed) = encode_ordered_data(&message.payload, max_payload) else {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::TooLarge {
                            actual,
                            maximum: max_payload,
                        },
                    });
                };
                let Some(mut ch) = sess.rtc.channel(chan_id) else {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::Closed,
                    });
                };
                ch.write(true, &framed)
            }
        };

        match write_result {
            Ok(true) => {
                sess.tx_bytes = sess.tx_bytes.saturating_add(actual as u64);
                sess.needs_drain = true;
                let now = self.time.last_ts;
                self.drain_session(session, now);
                Ok(())
            }
            Ok(false) => Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            }),
            Err(_) => {
                let error = if wire_len > sctp_ceiling {
                    SendError::TooLarge {
                        actual,
                        maximum: max_payload,
                    }
                } else {
                    SendError::Closed
                };
                Err(RejectedMessage { message, error })
            }
        }
    }

    fn capabilities_for(&self, session: SessionId) -> Option<TransportCapabilities> {
        let sess = self.sessions.get(&session)?;
        matches!(sess.lifecycle, PeerLifecycle::Connected).then_some(sess.capabilities)
    }

    fn payload_limits_for(&self, session: SessionId) -> Option<PayloadLimits> {
        let sess = self.sessions.get(&session)?;
        matches!(sess.lifecycle, PeerLifecycle::Connected).then_some(sess.limits)
    }

    fn telemetry_for(&self, session: SessionId) -> Option<TransportTelemetry> {
        let sess = self.sessions.get(&session)?;
        Some(sess.telemetry(self.time.last_ts))
    }

    fn flush(&mut self, now: Timestamp) {
        let _ = self.time.instant_for(now);
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for sid in ids {
            self.drain_session(sid, now);
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.teardown_session(session, reason);
    }
}

fn validate_config(config: &WebRtcConfig) -> Result<(), WebRtcError> {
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

/// Sans-IO ICE-Lite WebRTC server [`TransportDriver`] powered by `str0m` (ADR-0003).
///
/// Accepts SDP offers from browsers or native WebRTC clients over any signaling channel (HTTP POST,
/// WebSocket, matchmaking service), validates `AuthHook` tickets on `"rb-ordered"`, and exposes
/// all 3 Reelback semantic lanes over DTLS + SCTP without requiring `tokio` or `openssl-sys`.
pub struct WebRtcServerDriver {
    engine: WebRtcEngine,
}

impl WebRtcServerDriver {
    /// Creates an ICE-Lite WebRTC server driver bound logically to `local_addr`.
    pub fn new(
        config: WebRtcConfig,
        local_addr: SocketAddr,
        auth: impl AuthHook + 'static,
    ) -> Result<Self, WebRtcError> {
        Ok(Self {
            engine: WebRtcEngine::new(
                Role::Server,
                config,
                local_addr,
                Some(Box::new(auth)),
                Vec::new(),
            )?,
        })
    }

    /// Accepts a client SDP offer and returns `(SessionId, answer_sdp)`.
    pub fn accept_offer(
        &mut self,
        offer_sdp: &str,
        now: Timestamp,
    ) -> Result<(SessionId, String), WebRtcError> {
        self.engine.accept_offer(offer_sdp, now)
    }

    /// Feeds one incoming UDP datagram from `source` to `destination` into the matching `Rtc` session.
    pub fn handle_datagram(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        now: Timestamp,
    ) -> Result<bool, WebRtcError> {
        self.engine
            .handle_datagram(source, destination, payload, now)
    }

    /// Pops the next outbound UDP datagram produced by `str0m`.
    #[must_use]
    pub fn poll_transmit(&mut self) -> Option<WebRtcDatagram> {
        self.engine.poll_transmit()
    }

    /// Drains all queued outbound UDP datagrams into `out`.
    pub fn drain_transmits(&mut self, out: &mut Vec<WebRtcDatagram>) {
        self.engine.drain_transmits(out);
    }

    /// Optional non-blocking `std::net::UdpSocket` pump for hosts running without an async runtime.
    pub fn pump_udp_socket(
        &mut self,
        socket: &UdpSocket,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        self.engine.pump_udp_socket(socket, now)
    }

    /// Returns the authenticated [`PeerId`] assigned by [`AuthHook`], once connected.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.engine.sessions.get(&session).and_then(|s| s.peer_id)
    }

    /// Number of active (handshaking + connected) WebRTC sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.engine.sessions.len()
    }
}

impl TransportDriver for WebRtcServerDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.engine.poll(now, events, budget)
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        self.engine.try_send(session, message)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.engine.capabilities_for(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.engine.payload_limits_for(session)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.engine.telemetry_for(session)
    }

    fn flush(&mut self, now: Timestamp) {
        self.engine.flush(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.engine.disconnect(session, reason);
    }
}

/// Sans-IO WebRTC client [`TransportDriver`] powered by `str0m` (ADR-0003).
///
/// Opens the three canonical Reelback DataChannels (`"rb-fast"`, `"rb-bulk"`, `"rb-ordered"`),
/// presents `auth_payload` over `"rb-ordered"` upon SCTP establishment, and exchanges raw UDP
/// datagrams through [`Self::handle_datagram`] / [`Self::poll_transmit`].
pub struct WebRtcClientDriver {
    engine: WebRtcEngine,
}

impl WebRtcClientDriver {
    /// Creates a full-ICE WebRTC client driver bound logically to `local_addr`.
    pub fn new(
        config: WebRtcConfig,
        local_addr: SocketAddr,
        auth_payload: Vec<u8>,
    ) -> Result<Self, WebRtcError> {
        Ok(Self {
            engine: WebRtcEngine::new(Role::Client, config, local_addr, None, auth_payload)?,
        })
    }

    /// Creates an SDP offer negotiating all three Reelback SCTP DataChannels.
    pub fn create_offer(&mut self, now: Timestamp) -> Result<(SessionId, String), WebRtcError> {
        self.engine.create_offer(now)
    }

    /// Applies the remote server's SDP answer to `session` and immediately drains `str0m`.
    pub fn accept_answer(
        &mut self,
        session: SessionId,
        answer_sdp: &str,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        self.engine.accept_answer(session, answer_sdp, now)
    }

    /// Feeds one incoming UDP datagram from `source` to `destination` into the matching `Rtc` session.
    pub fn handle_datagram(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        now: Timestamp,
    ) -> Result<bool, WebRtcError> {
        self.engine
            .handle_datagram(source, destination, payload, now)
    }

    /// Pops the next outbound UDP datagram produced by `str0m`.
    #[must_use]
    pub fn poll_transmit(&mut self) -> Option<WebRtcDatagram> {
        self.engine.poll_transmit()
    }

    /// Drains all queued outbound UDP datagrams into `out`.
    pub fn drain_transmits(&mut self, out: &mut Vec<WebRtcDatagram>) {
        self.engine.drain_transmits(out);
    }

    /// Optional non-blocking `std::net::UdpSocket` pump for hosts running without an async runtime.
    pub fn pump_udp_socket(
        &mut self,
        socket: &UdpSocket,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        self.engine.pump_udp_socket(socket, now)
    }
}

impl TransportDriver for WebRtcClientDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.engine.poll(now, events, budget)
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        self.engine.try_send(session, message)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.engine.capabilities_for(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.engine.payload_limits_for(session)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.engine.telemetry_for(session)
    }

    fn flush(&mut self, now: Timestamp) {
        self.engine.flush(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.engine.disconnect(session, reason);
    }
}
