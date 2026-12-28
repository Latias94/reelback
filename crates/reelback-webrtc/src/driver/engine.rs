//! Core Sans-IO `str0m` WebRTC state machine (`WebRtcEngine`).

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, OutboundMessage,
    PayloadLimits, PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner, SendError,
    SessionId, SessionIdAllocator, Timestamp, TransportCapabilities, TransportEvent,
    TransportTelemetry, UnreliableCapability, drain_session_fenced_events,
};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::{ChannelConfig, Reliability};
use str0m::net::Protocol;
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

use crate::protocol::{
    LABEL_BULK, LABEL_FAST, LABEL_ORDERED, MAX_AUTH_PAYLOAD_BYTES, MAX_SDP_BYTES, OrderedFrame,
    decode_ordered_frame, encode_ordered_data, lane_from_label,
};

use super::{
    DEFAULT_SDP_MAX_MESSAGE_SIZE, HANDSHAKE_REQ_HEADER_BYTES, MAX_EARLY_FRAMES,
    MAX_GRACEFUL_CLOSE_STEPS, MAX_POLL_STEPS_PER_SESSION, ORDERED_FRAME_OVERHEAD, PeerLifecycle,
    Role, TimeAnchor, WebRtcConfig, WebRtcDatagram, WebRtcError, WebRtcSession,
    channel_config_matches_lane, parse_sdp_max_message_size, validate_config,
};

#[path = "handshake.rs"]
mod handshake;
#[path = "routing.rs"]
mod routing;

// Keep transport-only metadata out of the public Sans-IO datagram.
struct QueuedDatagram {
    packet: WebRtcDatagram,
    terminal_deadline: Option<Timestamp>,
}

pub(super) struct WebRtcEngine {
    role: Role,
    config: WebRtcConfig,
    local_addr: SocketAddr,
    auth_hook: Option<Box<dyn AuthHook>>,
    client_auth_payload: Vec<u8>,
    time: TimeAnchor,
    pub(super) sessions: BTreeMap<SessionId, WebRtcSession>,
    remote_index: BTreeMap<SocketAddr, SessionId>,
    outbound_datagrams: VecDeque<QueuedDatagram>,
    pending_events: VecDeque<TransportEvent>,
    normal_pending_events: usize,
    udp_recv_buf: Vec<u8>,
    ids: SessionIdAllocator,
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
            normal_pending_events: 0,
            udp_recv_buf: Vec::new(),
            ids: SessionIdAllocator::new(),
        })
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::PartialReliability,
            bulk: BulkCapability::ReliableUnordered,
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
            encrypted: true,
            native_telemetry: self.config.stats_interval_ms > 0,
        }
    }

    /// Constructs an `Rtc` instance, registers `local_addr` as a host ICE candidate, and
    /// immediately drains `poll_output()` to `Output::Timeout` so subsequent `sdp_api()` mutations
    /// strictly satisfy `str0m`'s single-mutation-before-drain contract (P1-13).
    fn build_rtc(
        &mut self,
        session_id: SessionId,
        now: Timestamp,
    ) -> Result<(Rtc, Option<Instant>), WebRtcError> {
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
                        self.outbound_datagrams.push_back(QueuedDatagram {
                            packet: WebRtcDatagram {
                                session: session_id,
                                source: tx.source,
                                destination: tx.destination,
                                payload: Vec::from(tx.contents),
                            },
                            terminal_deadline: None,
                        });
                    }
                }
                Ok(Output::Event(_)) => {}
                Err(e) => return Err(WebRtcError::Rtc(e.to_string())),
            }
        }
        Ok((rtc, next_timeout))
    }

    fn alloc_session_id(&mut self) -> Option<SessionId> {
        self.ids
            .alloc_unused(|i| self.sessions.keys().any(|s| s.index == i))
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

    fn can_start_session(&self) -> bool {
        // Bound disconnected-session churn even if the host never polls the terminal FIFO.
        let terminals = self.pending_events.len() - self.normal_pending_events;
        self.sessions.len() < self.config.max_sessions
            && self.normal_pending_events < self.config.max_pending_events
            && terminals < self.config.max_pending_events
    }

    pub(super) fn create_offer(
        &mut self,
        now: Timestamp,
    ) -> Result<(SessionId, String), WebRtcError> {
        if !self.can_start_session() {
            return Err(WebRtcError::SessionLimitReached);
        }
        let session_id = self
            .alloc_session_id()
            .ok_or(WebRtcError::SessionLimitReached)?;
        let (mut rtc, init_timeout) = self.build_rtc(session_id, now)?;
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
                connected_delivered: false,
                lifecycle: PeerLifecycle::Handshaking {
                    created_at: now,
                    client_handshake_sent: false,
                    early_frames: VecDeque::new(),
                    early_bytes: 0,
                    pending_req: None,
                    pending_accept: None,
                },
                channels: [None, None, None],
                capabilities: self.capabilities(),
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
                timed_fast: VecDeque::new(),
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
        if !self.can_start_session() {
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
        let session_id = self
            .alloc_session_id()
            .ok_or(WebRtcError::SessionLimitReached)?;
        let (mut rtc, init_timeout) = self.build_rtc(session_id, now)?;
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| WebRtcError::InvalidSdp(e.to_string()))?;
        let sdp = answer.to_sdp_string();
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
                connected_delivered: false,
                lifecycle: PeerLifecycle::Handshaking {
                    created_at: now,
                    client_handshake_sent: false,
                    early_frames: VecDeque::new(),
                    early_bytes: 0,
                    pending_req: None,
                    pending_accept: None,
                },
                channels: [None, None, None],
                capabilities: self.capabilities(),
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
                timed_fast: VecDeque::new(),
            },
        );
        self.drain_session(session_id, now);
        Ok((session_id, sdp))
    }

    // A closed session's messages may be byte-fenced indefinitely. Allow each active
    // session one event in that case, with a global bound even across session churn.
    fn has_reserved_slot(&self, session: SessionId) -> bool {
        let limit = self
            .config
            .max_pending_events
            .saturating_add(self.config.max_sessions);
        self.normal_pending_events < limit
            && self.sessions.contains_key(&session)
            && !self.pending_events.iter().any(|e| e.session_id() == session)
            && self.pending_events.iter().any(|e| {
                matches!(e, TransportEvent::Message(m) if !self.sessions.contains_key(&m.session))
            })
    }

    /// Pushes `event` into `pending_events` while bounding queue growth against reliable floods.
    fn push_event(&mut self, event: TransportEvent) -> bool {
        if matches!(event, TransportEvent::Disconnected { .. }) {
            // Bound terminal events to `max_pending_events + max_sessions` (at most one per session).
            self.pending_events.push_back(event);
            return true;
        }
        if self.normal_pending_events < self.config.max_pending_events
            || self.has_reserved_slot(event.session_id())
        {
            self.normal_pending_events += 1;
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
                        // Once SCTP has accepted the reject, allow one more linger window
                        // for the host's UDP socket to become writable after teardown.
                        let terminal_deadline =
                            self.sessions
                                .get(&session_id)
                                .and_then(|s| match s.lifecycle {
                                    PeerLifecycle::Rejecting { close_at, .. } => Some(
                                        close_at.saturating_add_micros(super::REJECT_LINGER_US),
                                    ),
                                    _ => None,
                                });
                        self.outbound_datagrams.push_back(QueuedDatagram {
                            packet: WebRtcDatagram {
                                session: session_id,
                                source: tx.source,
                                destination: tx.destination,
                                payload: Vec::from(tx.contents),
                            },
                            terminal_deadline,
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
            Event::ChannelData(mut data) => {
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
                if !data.binary && lane != Lane::ReliableOrdered && data.data == [0] {
                    // Text and binary use distinct SCTP PPIDs, so binary [0] stays intact.
                    data.data.clear();
                } else if !data.binary {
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
            // Retire stale data before optionally producing a fresh DTLS close notification.
            self.outbound_datagrams.retain(|queued| {
                queued.packet.session != session_id || queued.terminal_deadline.is_some()
            });
            // Once Connected is published, the event FIFO owns all accepted messages.
            if !sess.connected_delivered {
                let before = self.pending_events.len();
                self.pending_events
                    .retain(|ev| ev.session_id() != session_id);
                self.normal_pending_events -= before - self.pending_events.len();
            }
            if matches!(reason, DisconnectReason::LocalClose(_)) && sess.rtc.is_alive() {
                let _ = sess.rtc.close();
                for _ in 0..MAX_GRACEFUL_CLOSE_STEPS {
                    if !sess.rtc.is_alive() {
                        break;
                    }
                    match sess.rtc.poll_output() {
                        Ok(Output::Transmit(tx)) => {
                            if self.outbound_datagrams.len() < self.config.max_outbound_datagrams {
                                self.outbound_datagrams.push_back(QueuedDatagram {
                                    packet: WebRtcDatagram {
                                        session: session_id,
                                        source: tx.source,
                                        destination: tx.destination,
                                        payload: Vec::from(tx.contents),
                                    },
                                    terminal_deadline: Some(
                                        self.time
                                            .last_ts
                                            .saturating_add_micros(super::REJECT_LINGER_US),
                                    ),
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

    fn expire_terminal_datagrams(&mut self) {
        let now = self.time.last_ts;
        self.outbound_datagrams
            .retain(|d| d.terminal_deadline.is_none_or(|end| end > now));
    }

    pub(super) fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let now_instant = self.time.instant_for(now);
        self.expire_terminal_datagrams();
        self.drain_timed_fast();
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

        self.drain_timed_fast();
        let drain_out = drain_session_fenced_events(
            &mut self.pending_events,
            budget,
            TransportEvent::session_id,
            TransportEvent::budget_bytes,
            |ev| {
                if !matches!(ev, TransportEvent::Disconnected { .. }) {
                    self.normal_pending_events -= 1;
                }
                if let TransportEvent::Connected { session, .. } = &ev
                    && let Some(sess) = self.sessions.get_mut(session)
                {
                    sess.connected_delivered = true;
                }
                events.push(ev);
            },
        );

        let mut next_wakeup = self
            .outbound_datagrams
            .iter()
            .filter_map(|d| d.terminal_deadline)
            .min();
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
            for msg in &sess.timed_fast {
                if let Some(dl) = msg.deadline {
                    let expiry_wake = dl.saturating_add_micros(1);
                    next_wakeup = Some(match next_wakeup {
                        Some(cur) if cur < expiry_wake => cur,
                        _ => expiry_wake,
                    });
                }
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
            // Do not spin `has_pending_work` on `timed_fast` blocked on external UDP/SCTP draining;
            // their earliest deadline is already surfaced via `next_wakeup`.
            has_pending_work: !self.pending_events.is_empty() || any_undrained,
            blocked_event_min_bytes: drain_out.blocked_event_min_bytes,
        }
    }

    pub(super) fn try_send(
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
        if message.lane == Lane::UnreliableFast && max_payload == 0 {
            return Err(RejectedMessage {
                message,
                error: SendError::UnsupportedLane,
            });
        }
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
        if message.lane == Lane::UnreliableFast && message.deadline.is_some() {
            let per_session_cap = if self.config.max_sessions <= 1 {
                self.config.max_outbound_datagrams
            } else {
                (self.config.max_outbound_datagrams / 2).clamp(1, 256)
            };
            if message.is_expired(now) {
                sess.application_drops = sess.application_drops.saturating_add(1);
                return Ok(());
            }
            if sess.timed_fast.len() >= per_session_cap {
                return Err(RejectedMessage {
                    message,
                    error: SendError::WouldBlock,
                });
            }
            sess.timed_fast.push_back(message);
            return Ok(());
        }
        self.write_channel(session, message)
    }

    fn drain_timed_fast(&mut self) {
        let sids: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.timed_fast.is_empty())
            .map(|(&id, _)| id)
            .collect();
        for sid in sids {
            // Deadlines need not follow FIFO order. Expire the entire queue before
            // attempting a blocked head so a stale tail cannot schedule a past wakeup.
            if let Some(sess) = self.sessions.get_mut(&sid) {
                let before = sess.timed_fast.len();
                sess.timed_fast.retain(|m| !m.is_expired(self.time.last_ts));
                sess.application_drops = sess
                    .application_drops
                    .saturating_add((before - sess.timed_fast.len()) as u64);
            }
            loop {
                let next = self
                    .sessions
                    .get_mut(&sid)
                    .and_then(|s| s.timed_fast.pop_front());
                let Some(message) = next else {
                    break;
                };
                if let Err(rejected) = self.write_channel(sid, message) {
                    if let Some(sess) = self.sessions.get_mut(&sid) {
                        if rejected.error == SendError::WouldBlock {
                            sess.timed_fast.push_front(rejected.message);
                            break;
                        }
                        sess.application_drops = sess.application_drops.saturating_add(1);
                    } else {
                        break;
                    }
                }
            }
        }
    }

    fn write_channel(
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
        if !matches!(sess.lifecycle, PeerLifecycle::Connected) {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        let actual = message.payload.len();
        let max_payload = match message.lane {
            Lane::UnreliableFast => sess.limits.max_unreliable_payload,
            _ => sess.limits.max_reliable_message,
        };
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
                // str0m 0.26 accepts a zero-byte write but emits no SCTP DATA chunk.
                if message.payload.is_empty() {
                    ch.write(false, &[0])
                } else {
                    ch.write(true, &message.payload)
                }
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

    pub(super) fn telemetry_for(
        &self,
        session: SessionId,
        now: Timestamp,
    ) -> Option<TransportTelemetry> {
        let sess = self.sessions.get(&session)?;
        let mut telemetry = sess.telemetry(now);
        if let Some(fast) = telemetry.lanes.get_mut(Lane::UnreliableFast.index()) {
            for m in &sess.timed_fast {
                fast.queued_messages += 1;
                fast.queued_bytes = fast.queued_bytes.saturating_add(m.payload.len());
            }
        }
        Some(telemetry)
    }

    pub(super) fn flush(&mut self, now: Timestamp) {
        let _ = self.time.instant_for(now);
        self.expire_terminal_datagrams();
        self.drain_timed_fast();
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for sid in ids {
            self.drain_session(sid, now);
        }
    }

    pub(super) fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.teardown_session(session, reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_events_leave_room_for_another_sessions_reliable_input()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = WebRtcConfig {
            max_sessions: 2,
            max_pending_events: 4,
            ..Default::default()
        };
        for retained in [2, 3, 4] {
            let mut engine = WebRtcEngine::new(
                Role::Client,
                config,
                "127.0.0.1:3456".parse()?,
                None,
                vec![],
            )?;
            let now = Timestamp::ZERO;
            let (a, _) = engine.create_offer(now)?;
            let (b, _) = engine.create_offer(now)?;
            for id in [a, b] {
                let session = engine.sessions.get_mut(&id).ok_or("missing session")?;
                session.lifecycle = PeerLifecycle::Connected;
                session.connected_delivered = true;
            }
            let message = |session, bytes| {
                TransportEvent::Message(InboundMessage {
                    session,
                    lane: Lane::ReliableOrdered,
                    received_at: now,
                    payload: vec![1; bytes],
                })
            };
            for _ in 0..retained {
                assert!(engine.push_event(message(a, 2)));
            }
            engine.teardown_session(a, DisconnectReason::RemoteClose(9));
            let accepted = (4usize - retained).max(1);
            for _ in 0..accepted {
                assert!(engine.push_event(message(b, 1)));
            }
            assert!(!engine.push_event(message(b, 1)));
            let mut events = Vec::new();
            let _ = engine.poll(
                now,
                &mut events,
                PollBudget {
                    max_events: 4,
                    max_bytes: 1,
                },
            );
            assert_eq!(events, [message(b, 1)]);
            events.clear();
            let _ = engine.poll(now, &mut events, PollBudget::default());
            let mut expected = vec![message(a, 2); retained];
            expected.push(TransportEvent::Disconnected {
                session: a,
                reason: DisconnectReason::RemoteClose(9),
            });
            expected.extend(vec![message(b, 1); accepted - 1]);
            assert_eq!(events, expected);
            assert_eq!(engine.normal_pending_events, 0);
            assert!(engine.sessions.contains_key(&b));
        }
        Ok(())
    }

    #[test]
    fn reject_datagram_survives_would_block_past_session_teardown()
    -> Result<(), Box<dyn std::error::Error>> {
        for expire in [false, true] {
            // A server without an auth hook rejects the real SCTP handshake with code 1.
            let mut server = WebRtcEngine::new(
                Role::Server,
                WebRtcConfig::default(),
                "127.0.0.1:3456".parse()?,
                None,
                vec![],
            )?;
            let mut client = WebRtcEngine::new(
                Role::Client,
                WebRtcConfig::default(),
                "127.0.0.1:3457".parse()?,
                None,
                vec![],
            )?;
            let mut now = Timestamp::ZERO;
            let (client_id, offer) = client.create_offer(now)?;
            let (server_id, answer) = server.accept_offer(&offer, now)?;
            client.accept_answer(client_id, &answer, now)?;
            let mut events = Vec::new();
            for _ in 0..200 {
                let _ = client.poll(now, &mut events, PollBudget::default());
                while let Some(d) = client.poll_transmit() {
                    server.handle_datagram(d.source, d.destination, &d.payload, now)?;
                }
                let _ = server.poll(now, &mut Vec::new(), PollBudget::default());
                if server
                    .outbound_datagrams
                    .iter()
                    .any(|d| d.terminal_deadline.is_some())
                {
                    break;
                }
                while let Some(d) = server.poll_transmit() {
                    client.handle_datagram(d.source, d.destination, &d.payload, now)?;
                }
                now = now.saturating_add_micros(10_000);
            }
            let deadline = server
                .outbound_datagrams
                .iter()
                .find_map(|d| d.terminal_deadline)
                .ok_or("no rejection generated")?;
            server.pump_sends(|_| Err(std::io::ErrorKind::WouldBlock.into()))?;
            now = now.saturating_add_micros(260_000);
            let outcome = server.poll(now, &mut Vec::new(), PollBudget::default());
            assert!(!server.sessions.contains_key(&server_id));
            assert_eq!(outcome.next_wakeup, Some(deadline));
            if expire {
                let _ = server.poll(deadline, &mut Vec::new(), PollBudget::default());
                assert!(server.outbound_datagrams.is_empty());
                continue;
            }
            let mut sent = Vec::new();
            server.pump_sends(|d| {
                sent.push(d.clone());
                Ok(d.payload.len())
            })?;
            assert!(!sent.is_empty());
            for d in sent {
                client.handle_datagram(d.source, d.destination, &d.payload, now)?;
            }
            let _ = client.poll(now, &mut events, PollBudget::default());
            assert!(events.iter().any(|e| matches!(
            e, TransportEvent::Disconnected { session, reason: DisconnectReason::AuthRejected(1) }
                if *session == client_id
        )));
        }
        Ok(())
    }

    #[test]
    fn published_messages_precede_disconnect_even_across_tight_polls() {
        for tight in [false, true] {
            let mut engine = WebRtcEngine::new(
                Role::Client,
                WebRtcConfig {
                    stats_interval_ms: 0,
                    ..Default::default()
                },
                "127.0.0.1:3456".parse().unwrap(),
                None,
                vec![],
            )
            .unwrap();
            let now = Timestamp::ZERO;
            let (session, _) = engine.create_offer(now).unwrap();
            let sess = engine.sessions.get_mut(&session).unwrap();
            sess.lifecycle = PeerLifecycle::Connected;
            assert!(!sess.capabilities.native_telemetry);
            let connected = TransportEvent::Connected {
                session,
                capabilities: sess.capabilities,
                limits: sess.limits,
                peer_id: None,
            };
            assert!(engine.push_event(connected));
            let mut published = vec![];
            let _ = engine.poll(now, &mut published, PollBudget::default());
            assert!(matches!(
                published.as_slice(),
                [TransportEvent::Connected { .. }]
            ));
            for n in 1..=2 {
                assert!(engine.push_event(TransportEvent::Message(InboundMessage {
                    session,
                    lane: Lane::ReliableOrdered,
                    received_at: now,
                    payload: vec![n]
                })));
            }
            let mut events = vec![];
            if tight {
                let _ = engine.poll(
                    now,
                    &mut events,
                    PollBudget {
                        max_events: 1,
                        max_bytes: 1,
                    },
                );
                assert_eq!(events.len(), 1);
            }
            engine.teardown_session(session, DisconnectReason::RemoteClose(9));
            if tight {
                let _ = engine.poll(
                    now,
                    &mut events,
                    PollBudget {
                        max_events: 5,
                        max_bytes: 0,
                    },
                );
                assert_eq!(events.len(), 1);
            }
            let _ = engine.poll(now, &mut events, PollBudget::default());
            assert!(
                matches!(events.as_slice(), [TransportEvent::Message(a), TransportEvent::Message(b), TransportEvent::Disconnected { .. }] if a.payload == [1] && b.payload == [2])
            );
        }
    }

    #[test]
    fn teardown_cancels_unpublished_connected_and_early_messages() {
        let local = "127.0.0.1:3456".parse().unwrap();
        let mut engine =
            WebRtcEngine::new(Role::Client, WebRtcConfig::default(), local, None, vec![]).unwrap();
        let (session, _) = engine.create_offer(Timestamp::ZERO).unwrap();
        let sess = engine.sessions.get_mut(&session).unwrap();
        sess.lifecycle = PeerLifecycle::Connected;
        let connected = TransportEvent::Connected {
            session,
            capabilities: sess.capabilities,
            limits: sess.limits,
            peer_id: None,
        };
        assert!(engine.push_event(connected));
        assert!(engine.push_event(TransportEvent::Message(InboundMessage {
            session,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp::ZERO,
            payload: vec![1]
        })));
        engine.teardown_session(session, DisconnectReason::RemoteClose(9));
        let mut events = vec![];
        let _ = engine.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected { .. }]
        ));
    }

    #[test]
    fn failed_datagram_cannot_wedge_other_sessions() {
        let local = "127.0.0.1:3456".parse().unwrap();
        let mut engine =
            WebRtcEngine::new(Role::Server, WebRtcConfig::default(), local, None, vec![]).unwrap();
        let (a, _) = engine.create_offer(Timestamp::ZERO).unwrap();
        let (b, _) = engine.create_offer(Timestamp::ZERO).unwrap();
        for session in [a, b, a] {
            engine.outbound_datagrams.push_back(QueuedDatagram {
                packet: WebRtcDatagram {
                    session,
                    source: local,
                    destination: local,
                    payload: vec![7],
                },
                terminal_deadline: None,
            });
        }
        assert!(
            engine
                .pump_sends(|_| Err(std::io::ErrorKind::WouldBlock.into()))
                .is_ok()
        );
        assert_eq!(engine.outbound_datagrams.len(), 3);
        let mut sent = vec![];
        assert!(
            engine
                .pump_sends(|packet| {
                    if packet.session == a {
                        return Err(std::io::ErrorKind::InvalidInput.into());
                    }
                    sent.push(packet.session);
                    Ok(packet.payload.len())
                })
                .is_err()
        );
        assert_eq!(sent, [b]);
        assert_eq!(
            engine
                .telemetry_for(a, Timestamp::ZERO)
                .unwrap()
                .application_drops,
            2
        );
        engine.outbound_datagrams.push_back(QueuedDatagram {
            packet: WebRtcDatagram {
                session: a,
                source: local,
                destination: local,
                payload: vec![8],
            },
            terminal_deadline: None,
        });
        engine.teardown_session(a, DisconnectReason::RemoteClose(1));
        assert!(engine.outbound_datagrams.is_empty());
    }

    #[test]
    fn strict_poll_budget_skips_only_blocked_sessions() {
        let mut engine = WebRtcEngine::new(
            Role::Server,
            WebRtcConfig::default(),
            "127.0.0.1:3456".parse().unwrap(),
            None,
            vec![],
        )
        .unwrap();
        let a = SessionId::new(1, 1);
        let b = SessionId::new(2, 1);
        let now = Timestamp::ZERO;
        let zero = PollBudget {
            max_events: 10,
            max_bytes: 0,
        };
        let mut events = Vec::new();
        engine.push_event(TransportEvent::Message(InboundMessage {
            session: a,
            lane: Lane::ReliableOrdered,
            payload: vec![1; 10],
            received_at: now,
        }));
        engine.push_event(TransportEvent::Connected {
            session: a,
            peer_id: None,
            capabilities: engine.capabilities(),
            limits: PayloadLimits {
                max_unreliable_payload: 128,
                max_reliable_message: 256,
                preferred_bulk_chunk: 128,
                revision: 0,
            },
        });
        for (sid, len) in [(a, 9), (a, 1), (b, 2), (b, 2)] {
            engine.push_event(TransportEvent::Message(InboundMessage {
                session: sid,
                lane: Lane::ReliableOrdered,
                received_at: now,
                payload: vec![0; len],
            }));
        }
        // `Message` carries 10 data bytes so under `max_bytes: 0` it fences session `a`
        // consistently with `TransportMux`, reporting smallest blocker `2` from session `b`.
        let out = engine.poll(now, &mut events, zero);
        assert!(events.is_empty());
        assert_eq!(out.blocked_event_min_bytes, Some(2));
        for _ in 0..2 {
            events.clear();
            let out = engine.poll(
                now,
                &mut events,
                PollBudget {
                    max_bytes: 3,
                    ..zero
                },
            );
            assert!(out.has_pending_work);
            assert_eq!(out.blocked_event_min_bytes, Some(10));
            assert!(matches!(events.as_slice(),[TransportEvent::Message(m)] if m.session==b));
        }
        engine.push_event(TransportEvent::Disconnected {
            session: b,
            reason: DisconnectReason::LocalClose(0),
        });
        events.clear();
        let _ = engine.poll(now, &mut events, zero);
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected { .. }]
        ));
        events.clear();
        let _ = engine.poll(now, &mut events, PollBudget::default());
        assert_eq!(events.len(), 4);
    }

    #[test]
    fn timed_fast_is_isolated_per_session_and_exposes_deadline_wakeup() {
        let cfg = WebRtcConfig {
            max_outbound_datagrams: 8,
            max_sessions: 4,
            ..WebRtcConfig::default()
        };
        let mut engine = WebRtcEngine::new(
            Role::Server,
            cfg,
            "127.0.0.1:3457".parse().unwrap(),
            None,
            vec![],
        )
        .unwrap();
        let now = Timestamp::from_micros(1_000);
        let (s1, _) = engine.create_offer(now).unwrap();
        let (s2, _) = engine.create_offer(now).unwrap();
        for sid in [s1, s2] {
            if let Some(sess) = engine.sessions.get_mut(&sid) {
                sess.lifecycle = PeerLifecycle::Connected;
            }
        }
        // Saturate outbound datagrams so `write_channel` hits `WouldBlock`.
        while engine.outbound_datagrams.len() < cfg.max_outbound_datagrams {
            engine.outbound_datagrams.push_back(QueuedDatagram {
                packet: WebRtcDatagram {
                    session: s1,
                    source: engine.local_addr,
                    destination: SocketAddr::new(engine.local_addr.ip(), 3458),
                    payload: vec![0u8; 4],
                },
                terminal_deadline: None,
            });
        }
        let dl1 = Timestamp::from_micros(5_000);
        let dl2 = Timestamp::from_micros(4_000);
        // Fill s1's per-session cap (`max_outbound_datagrams / 2 == 4`).
        for deadline in [dl1, dl2, dl1, dl1] {
            engine
                .try_send(
                    s1,
                    OutboundMessage::fast_snapshot(vec![1; 8], Some(deadline)),
                    now,
                )
                .unwrap();
        }
        assert_eq!(
            engine
                .try_send(
                    s1,
                    OutboundMessage::fast_snapshot(vec![1; 8], Some(dl1)),
                    now
                )
                .unwrap_err()
                .error,
            SendError::WouldBlock
        );
        // Sibling s2 MUST NOT be starved by s1's full `timed_fast` queue!
        engine
            .try_send(
                s2,
                OutboundMessage::fast_snapshot(vec![2; 8], Some(dl2)),
                now,
            )
            .unwrap();

        let mut events = Vec::new();
        let out = engine.poll(now, &mut events, PollBudget::default());
        assert!(
            !out.has_pending_work,
            "stalled timed_fast must not spin has_pending_work"
        );
        assert!(
            out.next_wakeup
                .is_some_and(|w| w <= dl2.saturating_add_micros(1)),
            "earliest timed_fast deadline must be surfaced via next_wakeup"
        );

        let mid = Timestamp::from_micros(4_500);
        let out = engine.poll(mid, &mut events, PollBudget::default());
        assert_eq!(engine.telemetry_for(s1, mid).unwrap().application_drops, 1);
        assert!(out.next_wakeup.is_some_and(|wake| wake > mid));
        // Advance past both deadlines -> expired datagrams drop cleanly!
        let later = Timestamp::from_micros(6_000);
        let _ = engine.poll(later, &mut events, PollBudget::default());
        assert_eq!(
            engine.telemetry_for(s1, later).unwrap().application_drops,
            4
        );
        assert_eq!(
            engine.telemetry_for(s2, later).unwrap().application_drops,
            1
        );
    }
}
