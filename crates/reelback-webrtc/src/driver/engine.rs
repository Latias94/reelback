//! Core Sans-IO `str0m` WebRTC state machine (`WebRtcEngine`).

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, OutboundMessage,
    PayloadLimits, PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner, SendError,
    SessionId, Timestamp, TransportCapabilities, TransportEvent, TransportTelemetry,
    UnreliableCapability,
};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::{ChannelConfig, Reliability};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

use crate::protocol::{
    HandshakeRequest, HandshakeResponse, LABEL_BULK, LABEL_FAST, LABEL_ORDERED,
    MAX_AUTH_PAYLOAD_BYTES, MAX_SDP_BYTES, OrderedFrame, decode_ordered_frame, encode_handshake_ok,
    encode_handshake_reject, encode_handshake_request, encode_ordered_data, lane_from_label,
};

use super::{
    DEFAULT_SDP_MAX_MESSAGE_SIZE, HANDSHAKE_REQ_HEADER_BYTES, MAX_EARLY_FRAMES,
    MAX_GRACEFUL_CLOSE_STEPS, MAX_POLL_STEPS_PER_SESSION, MAX_UDP_PUMP_PACKETS, MAX_UDP_RECV_BYTES,
    ORDERED_FRAME_OVERHEAD, PeerLifecycle, PendingServerAccept, REJECT_LINGER_US, Role, TimeAnchor,
    WebRtcConfig, WebRtcDatagram, WebRtcError, WebRtcSession, channel_config_matches_lane,
    parse_sdp_max_message_size, validate_config,
};

pub(super) struct WebRtcEngine {
    role: Role,
    config: WebRtcConfig,
    local_addr: SocketAddr,
    auth_hook: Option<Box<dyn AuthHook>>,
    client_auth_payload: Vec<u8>,
    time: TimeAnchor,
    pub(super) sessions: BTreeMap<SessionId, WebRtcSession>,
    remote_index: BTreeMap<SocketAddr, SessionId>,
    outbound_datagrams: VecDeque<WebRtcDatagram>,
    pending_events: VecDeque<TransportEvent>,
    udp_recv_buf: Vec<u8>,
    next_slot: u32,
    next_gen: u32,
}

impl WebRtcEngine {
    pub(super) fn new(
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

    pub(super) fn create_offer(
        &mut self,
        now: Timestamp,
    ) -> Result<(SessionId, String), WebRtcError> {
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

    pub(super) fn accept_answer(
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

    pub(super) fn accept_offer(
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

    pub(super) fn handle_datagram(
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

    pub(super) fn poll_transmit(&mut self) -> Option<WebRtcDatagram> {
        self.outbound_datagrams.pop_front()
    }

    pub(super) fn drain_transmits(&mut self, out: &mut Vec<WebRtcDatagram>) {
        out.extend(self.outbound_datagrams.drain(..));
    }

    pub(super) fn pump_udp_socket(
        &mut self,
        socket: &UdpSocket,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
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
            peer_id: Some(accepted.peer_id),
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
                    peer_id: None,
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

    pub(super) fn poll(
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
            blocked_event_min_bytes: None,
        }
    }

    pub(super) fn try_send(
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

    pub(super) fn capabilities_for(&self, session: SessionId) -> Option<TransportCapabilities> {
        let sess = self.sessions.get(&session)?;
        matches!(sess.lifecycle, PeerLifecycle::Connected).then_some(sess.capabilities)
    }

    pub(super) fn payload_limits_for(&self, session: SessionId) -> Option<PayloadLimits> {
        let sess = self.sessions.get(&session)?;
        matches!(sess.lifecycle, PeerLifecycle::Connected).then_some(sess.limits)
    }

    pub(super) fn telemetry_for(&self, session: SessionId) -> Option<TransportTelemetry> {
        let sess = self.sessions.get(&session)?;
        Some(sess.telemetry(self.time.last_ts))
    }

    pub(super) fn flush(&mut self, now: Timestamp) {
        let _ = self.time.instant_for(now);
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for sid in ids {
            self.drain_session(sid, now);
        }
    }

    pub(super) fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.teardown_session(session, reason);
    }
}
