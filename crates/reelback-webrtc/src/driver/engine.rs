//! Core Sans-IO `str0m` WebRTC state machine (`WebRtcEngine`).

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use reelback_core::{
    AuthHook, BoundedEventQueue, BulkCapability, DisconnectReason, InboundMessage, IngressError,
    Lane, OutboundMessage, OutboundSendDisposition, PayloadLimits, PollBudget, PollOutcome,
    RejectedMessage, ReliabilityOwner, SendError, SessionId, SessionIdAllocator, Timestamp,
    TransportCapabilities, TransportEvent, TransportTelemetry, UnreliableCapability,
    validate_outbound_send,
};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::{ChannelConfig, Reliability};
use str0m::net::Protocol;
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

use crate::protocol::{
    MAX_AUTH_PAYLOAD_BYTES, MAX_SDP_BYTES, OrderedFrame, decode_ordered_frame, encode_ordered_data,
    lane_from_label, lane_label,
};

use super::{
    DEFAULT_SDP_MAX_MESSAGE_SIZE, HANDSHAKE_REQ_HEADER_BYTES, MAX_GRACEFUL_CLOSE_STEPS,
    MAX_POLL_STEPS_PER_SESSION, ORDERED_FRAME_OVERHEAD, PeerLifecycle, Role, TimeAnchor,
    WebRtcConfig, WebRtcDatagram, WebRtcError, WebRtcSession, channel_config_matches_lane,
    parse_sdp_max_message_size, validate_config,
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
    pub(super) config: WebRtcConfig,
    local_addr: SocketAddr,
    auth_hook: Option<Box<dyn AuthHook>>,
    client_auth_payload: Vec<u8>,
    time: TimeAnchor,
    pub(super) sessions: BTreeMap<SessionId, WebRtcSession>,
    remote_index: BTreeMap<SocketAddr, SessionId>,
    outbound_datagrams: VecDeque<QueuedDatagram>,
    pending_events: BoundedEventQueue,
    normal_pending_events: usize,
    pending_connections: usize,
    data_capacity: usize,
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
            local_addr,
            auth_hook,
            client_auth_payload,
            time: TimeAnchor::new(),
            sessions: BTreeMap::new(),
            remote_index: BTreeMap::new(),
            outbound_datagrams: VecDeque::new(),
            pending_events: Self::event_queue(&config, config.max_pending_events),
            data_capacity: config.max_pending_events,
            config,
            pending_connections: 0,
            normal_pending_events: 0,
            udp_recv_buf: Vec::new(),
            ids: SessionIdAllocator::new(),
        })
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::PartialReliability,
            bulk: BulkCapability::ReliableUnordered,
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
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
    ) -> Result<(Rtc, Option<Instant>, String), WebRtcError> {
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
        let host = rtc
            .add_local_candidate(cand)
            .ok_or_else(|| WebRtcError::InvalidCandidate("initial host candidate rejected".into()))?
            .to_sdp_string();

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
        Ok((rtc, next_timeout, host))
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

    pub(super) fn trickle(
        &mut self,
        session: SessionId,
        apply: impl FnOnce(&mut WebRtcSession) -> Result<(), WebRtcError>,
    ) -> Result<(), WebRtcError> {
        let sess = self
            .sessions
            .get_mut(&session)
            .ok_or(WebRtcError::UnknownSession(session))?;
        apply(sess)?;
        self.drain_session(session, self.time.last_ts);
        Ok(())
    }

    pub(super) fn client_busy(&self) -> bool {
        !self.sessions.is_empty() || !self.pending_events.is_empty()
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
        let (mut rtc, init_timeout, host) = self.build_rtc(session_id, now)?;
        let mut change = rtc.sdp_api();
        for lane in Lane::ALL {
            change.add_channel_with_config(ChannelConfig {
                label: lane_label(lane).to_owned(),
                ordered: lane.is_ordered(),
                reliability: if lane.is_unreliable() {
                    Reliability::MaxRetransmits { retransmits: 0 }
                } else {
                    Reliability::Reliable
                },
                negotiated: None,
                protocol: String::new(),
            });
        }
        let (offer, pending) = change
            .apply()
            .ok_or_else(|| WebRtcError::InvalidSdp("SDP offer produced no changes".to_owned()))?;
        let sdp = offer.to_sdp_string();
        self.sessions.insert(
            session_id,
            WebRtcSession::new_handshaking(
                rtc,
                (init_timeout, host),
                now,
                &self.config,
                self.capabilities(),
                Some(pending),
                DEFAULT_SDP_MAX_MESSAGE_SIZE,
            ),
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
        if self.sessions.get(&session).is_some_and(|s| s.needs_drain) {
            self.drain_session(session, now);
        }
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
        // A single extra association can transport a typed capacity rejection over SCTP.
        let reject_full = !self.can_start_session();
        if reject_full
            && (self.sessions.len() != self.config.max_sessions
                || self.sessions.values().any(|s| s.reject_full)
                || self.pending_events.len() >= self.config.max_pending_events)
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
        let session_id = self
            .alloc_session_id()
            .ok_or(WebRtcError::SessionLimitReached)?;
        let (mut rtc, init_timeout, host) = self.build_rtc(session_id, now)?;
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| WebRtcError::InvalidSdp(e.to_string()))?;
        let sdp = answer.to_sdp_string();
        self.sessions.insert(
            session_id,
            WebRtcSession::new_handshaking(
                rtc,
                (init_timeout, host),
                now,
                &self.config,
                self.capabilities(),
                None,
                remote_sdp_max_msg,
            ),
        );
        if let Some(sess) = self.sessions.get_mut(&session_id) {
            sess.reject_full = reject_full;
        }
        self.drain_session(session_id, now);
        Ok((session_id, sdp))
    }

    fn record_drop(&mut self, id: SessionId) {
        if let Some(sess) = self.sessions.get_mut(&id) {
            sess.application_drops = sess.application_drops.saturating_add(1);
        }
    }

    fn event_queue(config: &WebRtcConfig, data_capacity: usize) -> BoundedEventQueue {
        // Each active session can emit one Connected and one terminal. Churn
        // can leave at most max_pending_events additional terminals behind.
        let controls = config
            .max_sessions
            .saturating_mul(2)
            .saturating_add(1) // terminal from the reject-only association
            .saturating_add(config.max_pending_events);
        BoundedEventQueue::new(data_capacity, config.max_pending_events, controls)
    }

    // Core charges Connected to control credits. Here it also consumes a normal
    // slot. Change the data ceiling only when that split matters at saturation,
    // or when a retained FIFO requires an extra live-peer slot.
    fn repack(&mut self, capacity: usize, cancel: Option<SessionId>, evict_fast: bool) -> bool {
        let mut queued = Vec::with_capacity(self.pending_events.len());
        let _ = self.pending_events.drain_with_budget(
            PollBudget {
                max_events: usize::MAX,
                max_bytes: usize::MAX,
            },
            &mut queued,
        );
        self.pending_events = Self::event_queue(&self.config, capacity);
        self.data_capacity = capacity;
        let victim = if evict_fast && queued.iter().any(|event| matches!(event, TransportEvent::Message(m) if m.lane == Lane::UnreliableLatest)) {
            Lane::UnreliableLatest
        } else { Lane::UnreliableFast };
        let mut evicted = false;
        for event in queued {
            if cancel == Some(event.session_id()) {
                self.normal_pending_events -= 1;
                self.pending_connections -=
                    usize::from(matches!(event, TransportEvent::Connected { .. }));
            } else if evict_fast
                && !evicted
                && matches!(&event, TransportEvent::Message(m) if m.lane == victim)
            {
                self.evict_fast(event.session_id());
                self.normal_pending_events -= 1;
                evicted = true;
            } else {
                // Replaying a subset into at least its previous occupancy always fits.
                if self.pending_events.push(event).is_err() {
                    return false;
                }
            }
        }
        !evict_fast || evicted
    }

    fn evict_fast(&mut self, sid: SessionId) {
        if let Some(sess) = self.sessions.get_mut(&sid) {
            sess.pending_normal -= 1;
            sess.application_drops = sess.application_drops.saturating_add(1);
        }
    }

    fn push_event(&mut self, event: TransportEvent) -> bool {
        if matches!(event, TransportEvent::Disconnected { .. }) {
            return self.pending_events.push(event).is_ok();
        }
        let sid = event.session_id();
        let cap = self.config.max_pending_events;
        let normal = self.normal_pending_events;
        let connected = matches!(event, TransportEvent::Connected { .. });
        let reserved = normal >= cap
            && normal < cap.saturating_add(self.config.max_sessions)
            && self
                .sessions
                .get(&sid)
                .is_some_and(|s| s.pending_normal == 0)
            && self
                .sessions
                .values()
                .map(|s| s.pending_normal)
                .sum::<usize>()
                < normal;
        if connected {
            if normal >= cap && !reserved && !self.repack(self.data_capacity, None, true) {
                return false;
            }
        } else {
            let data = normal - self.pending_connections;
            let capacity = cap.max(normal + usize::from(reserved)) - self.pending_connections;
            if self.data_capacity != capacity
                && (normal >= cap || data >= self.data_capacity)
                && !self.repack(capacity, None, false)
            {
                return false;
            }
        }
        match self.pending_events.push(event) {
            Ok(Some(evicted)) => self.evict_fast(evicted.session),
            Ok(None) => self.normal_pending_events += 1,
            Err((IngressError::FastDropped, _)) => {
                self.record_drop(sid);
                return true;
            }
            Err(_) => return false,
        }
        self.pending_connections += usize::from(connected);
        if let Some(sess) = self.sessions.get_mut(&sid) {
            sess.pending_normal += 1;
        }
        true
    }

    fn expire_handshake(&mut self, id: SessionId, now: Timestamp) -> bool {
        let expired = self.sessions.get(&id).is_some_and(|s| {
            matches!(s.lifecycle, PeerLifecycle::Handshaking { created_at, .. }
                if now.saturating_sub(created_at) >= self.config.handshake_timeout_us)
        });
        if expired {
            self.teardown_session(id, DisconnectReason::TimedOut);
            return true;
        }
        false
    }

    fn drain_session(&mut self, session_id: SessionId, now: Timestamp) {
        if self.expire_handshake(session_id, now) {
            return;
        }
        let mut reached_timeout = false;
        for _ in 0..MAX_POLL_STEPS_PER_SESSION {
            let output = {
                let Some(sess) = self.sessions.get_mut(&session_id) else {
                    return;
                };
                if !sess.rtc.is_alive() {
                    let reason = match sess.lifecycle {
                        PeerLifecycle::Rejecting { reason, .. } => reason,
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
                if !data.binary
                    && lane == Lane::UnreliableFast
                    && data.data != [0]
                    && self
                        .sessions
                        .get_mut(&session_id)
                        .is_some_and(|s| s.control(&data.data, now))
                {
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
                    Lane::UnreliableFast
                    | Lane::UnreliableLatest
                    | Lane::ReliableBulk
                    | Lane::ReliableUnordered
                    | Lane::ReliableOrderedGameplay => {
                        if !is_connected {
                            // On client awaiting `HandshakeOk`, buffer cross-channel early frames
                            // so ReliableBulk sent right after `HandshakeOk` is never lost (P1-10).
                            if is_client_waiting_resp
                                && let Some(sess) = self.sessions.get_mut(&session_id)
                                && let PeerLifecycle::Handshaking { early_frames, .. } =
                                    &mut sess.lifecycle
                                && early_frames.push(lane, data.data).is_err()
                            {
                                if lane.is_unreliable() {
                                    self.record_drop(session_id);
                                } else {
                                    self.teardown_session(
                                        session_id,
                                        DisconnectReason::TransportFault(7),
                                    );
                                }
                            }
                            return;
                        }
                        let ceiling = if lane.is_unreliable() {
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
                            payload: data.data.into(),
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
                                let len = payload.len() as u64;
                                let Some((_, payload_vec)) =
                                    reelback_core::Payload::from(data.data).strip_prefix_byte()
                                else {
                                    return;
                                };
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
                            PeerLifecycle::Rejecting { reason, .. } => reason,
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
                            PeerLifecycle::Rejecting { reason, .. } => reason,
                            _ => DisconnectReason::TimedOut,
                        });
                self.teardown_session(session_id, reason);
            }
            Event::Closed => {
                let reason =
                    self.sessions
                        .get(&session_id)
                        .map_or(DisconnectReason::RemoteClose(0), |s| match s.lifecycle {
                            PeerLifecycle::Rejecting { reason, .. } => reason,
                            _ => DisconnectReason::RemoteClose(0),
                        });
                self.teardown_session(session_id, reason);
            }
            Event::EgressBitrateEstimate(
                str0m::bwe::BweKind::Twcc { estimate, .. }
                | str0m::bwe::BweKind::Remb { estimate, .. },
            ) => {
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    sess.metrics.native_bps = Some(estimate.as_u64());
                }
            }
            Event::PeerStats(stats) => {
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    // PeerStats repeats the last ICE measurement between STUN responses.
                    let rtt = stats.rtt.or_else(|| {
                        let pair = stats.selected_candidate_pair.as_ref()?;
                        let rtt = pair.current_round_trip_time?;
                        let sample = (pair.local.addr, pair.remote.addr, pair.responses_received);
                        (sess.metrics.last_ice.replace(sample) != Some(sample)).then_some(rtt)
                    });
                    if let Some(rtt) = rtt {
                        sess.metrics
                            .observe_rtt(u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX));
                    }
                    if let Some(rate) = stats.bwe_tx {
                        sess.metrics.native_bps = Some(rate.as_u64());
                    }
                    if let Some(loss) = stats.egress_loss_fraction.or(stats.ingress_loss_fraction)
                        && loss.is_finite()
                    {
                        let clamped = loss.clamp(0.0, 1.0);
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let ppm = (clamped * 1_000_000.0) as u32;
                        sess.metrics.native_loss = Some(ppm.min(1_000_000));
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
            if !sess.connected_delivered && sess.pending_normal > 0 {
                self.repack(self.data_capacity, Some(session_id), false);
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
        let session_ids: Vec<SessionId> = self.sessions.keys().copied().collect();

        for sid in session_ids {
            if self.expire_handshake(sid, now) {
                continue;
            }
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
                        client_handshake_sent,
                        pending_req,
                        pending_accept,
                        ..
                    } if sess.all_channels_open() => {
                        retry_client_hs = self.role == Role::Client && !client_handshake_sent;
                        retry_server_auth = self.role == Role::Server
                            && (pending_req.is_some() || pending_accept.is_some());
                    }
                    PeerLifecycle::Rejecting { reason, close_at } if now >= *close_at => {
                        action_timeout_reason = Some(*reason)
                    }
                    _ => {}
                }
            }
            if let Some((auth, decision)) = self.sessions.get_mut(&sid).and_then(|s| {
                let decision = s.pending_decision.take()?;
                Some((s.deferred.take()?, decision))
            }) && self.apply_auth(sid, auth.limits, decision, now)
            {
                self.drain_session(sid, now);
                if self.sessions.get(&sid).is_none_or(|s| s.needs_drain) {
                    continue;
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

            let room =
                self.outbound_datagrams.len() < self.config.max_outbound_datagrams.div_ceil(2);
            if self
                .sessions
                .get_mut(&sid)
                .is_some_and(|sess| sess.probe(now, self.config.stats_interval_ms, room))
            {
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

        let start = events.len();
        let drain_out = self.pending_events.drain_with_budget(budget, events);
        for ev in events.iter().skip(start) {
            if matches!(ev, TransportEvent::Disconnected { .. }) {
                continue;
            }
            self.normal_pending_events -= 1;
            let connected = matches!(ev, TransportEvent::Connected { .. });
            self.pending_connections -= usize::from(connected);
            if let Some(sess) = self.sessions.get_mut(&ev.session_id()) {
                sess.pending_normal -= 1;
                sess.connected_delivered |= connected;
            }
        }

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
            if let Some(due) = sess.metrics.next_probe {
                next_wakeup = Some(next_wakeup.map_or(due, |t| t.min(due)));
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

        match validate_outbound_send(sess.limits, message, now)? {
            OutboundSendDisposition::ExpiredDrop => {
                self.record_drop(session);
                Ok(())
            }
            OutboundSendDisposition::Send(message) => {
                // Protect the shared association and UDP queue before snapshots can fill either.
                if message.is_replaceable() {
                    let buffered = sess
                        .queues
                        .iter()
                        .fold(0usize, |n, q| n.saturating_add(q.bytes));
                    // Even a minimal association must admit one negotiated snapshot when idle.
                    let snapshot_budget = (self.config.sctp_max_buffered_amount / 2)
                        .max(sess.limits.max_unreliable_payload);
                    if self.outbound_datagrams.len()
                        >= self.config.max_outbound_datagrams.div_ceil(2)
                        || buffered.saturating_add(message.payload.len().max(1)) > snapshot_budget
                    {
                        self.record_drop(session);
                        return Ok(());
                    }
                }
                match self.write_channel(session, message) {
                    Err(rejected)
                        if rejected.error == SendError::WouldBlock
                            && rejected.message.is_replaceable() =>
                    {
                        self.record_drop(session);
                        Ok(())
                    }
                    other => other,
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
            if self.outbound_datagrams.len() >= data_queue_cap
                || self.sessions.get(&session).is_some_and(|s| s.needs_drain)
            {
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
            Lane::UnreliableFast | Lane::UnreliableLatest => sess.limits.max_unreliable_payload,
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
            Lane::UnreliableFast
            | Lane::UnreliableLatest
            | Lane::ReliableBulk
            | Lane::ReliableUnordered
            | Lane::ReliableOrderedGameplay => {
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
                if let Some(q) = sess.queues.get_mut(message.lane.index()) {
                    q.sent(wire_len.max(1));
                }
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
        Some(sess.telemetry(now))
    }

    pub(super) fn flush(&mut self, now: Timestamp) {
        let _ = self.time.instant_for(now);
        self.expire_terminal_datagrams();
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for sid in ids {
            self.drain_session(sid, now);
        }
    }

    pub(super) fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if self.role == Role::Server
            && matches!(
                reason,
                DisconnectReason::AuthRejected(_) | DisconnectReason::ServerFull
            )
            && self
                .sessions
                .get(&session)
                .is_some_and(|s| matches!(s.lifecycle, PeerLifecycle::Connected))
        {
            let now = self.time.last_ts;
            if self.reject(session, reason, now) {
                self.drain_session(session, now);
            }
        } else {
            self.teardown_session(session, reason);
        }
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
                config.clone(),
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
                    payload: vec![1; bytes].into(),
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
            // Explicitly reject the real SCTP handshake with code 1.
            let mut server = WebRtcEngine::new(
                Role::Server,
                WebRtcConfig::default(),
                "127.0.0.1:3456".parse()?,
                Some(Box::new(|_: &[u8]| Err(1))),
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
            server.pump_sends(None, |_| Err(std::io::ErrorKind::WouldBlock.into()))?;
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
            server.pump_sends(None, |d| {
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
    fn published_messages_precede_disconnect_even_across_tight_polls()
    -> Result<(), Box<dyn std::error::Error>> {
        for tight in [false, true] {
            let mut engine = WebRtcEngine::new(
                Role::Client,
                WebRtcConfig {
                    stats_interval_ms: 0,
                    ..Default::default()
                },
                "127.0.0.1:3456".parse()?,
                None,
                vec![],
            )?;
            let now = Timestamp::ZERO;
            let (session, _) = engine.create_offer(now)?;
            let sess = engine.sessions.get_mut(&session).ok_or("missing session")?;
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
                    payload: vec![n].into()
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
        Ok(())
    }

    #[test]
    fn teardown_cancels_unpublished_connected_and_early_messages()
    -> Result<(), Box<dyn std::error::Error>> {
        let local = "127.0.0.1:3456".parse()?;
        let mut engine =
            WebRtcEngine::new(Role::Client, WebRtcConfig::default(), local, None, vec![])?;
        let (session, _) = engine.create_offer(Timestamp::ZERO)?;
        let sess = engine.sessions.get_mut(&session).ok_or("missing session")?;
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
            payload: vec![1].into()
        })));
        engine.teardown_session(session, DisconnectReason::RemoteClose(9));
        let mut events = vec![];
        let _ = engine.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected { .. }]
        ));
        Ok(())
    }

    #[test]
    fn failed_datagram_cannot_wedge_other_sessions() -> Result<(), Box<dyn std::error::Error>> {
        let local = "127.0.0.1:3456".parse()?;
        let mut engine =
            WebRtcEngine::new(Role::Server, WebRtcConfig::default(), local, None, vec![])?;
        let (a, _) = engine.create_offer(Timestamp::ZERO)?;
        let (b, _) = engine.create_offer(Timestamp::ZERO)?;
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
        for kind in [
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::Interrupted,
        ] {
            assert!(engine.pump_sends(None, |_| Err(kind.into())).is_ok());
            assert_eq!(engine.outbound_datagrams.len(), 3);
        }
        let mut sent = vec![];
        assert!(
            engine
                .pump_sends(None, |packet| {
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
                .ok_or("missing telemetry")?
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
        Ok(())
    }

    #[test]
    fn strict_poll_budget_skips_only_blocked_sessions() -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = WebRtcEngine::new(
            Role::Server,
            WebRtcConfig::default(),
            "127.0.0.1:3456".parse()?,
            None,
            vec![],
        )?;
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
            payload: vec![1; 10].into(),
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
                payload: vec![0; len].into(),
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
        Ok(())
    }

    #[test]
    fn connected_uses_normal_credit_and_pressure_evicts_fast_first()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = WebRtcConfig {
            max_pending_events: 4,
            ..Default::default()
        };
        let mut engine =
            WebRtcEngine::new(Role::Client, cfg, "127.0.0.1:3457".parse()?, None, vec![])?;
        let now = Timestamp::ZERO;
        let (sid, _) = engine.create_offer(now)?;
        let sess = engine.sessions.get_mut(&sid).ok_or("missing session")?;
        sess.lifecycle = PeerLifecycle::Connected;
        let connected = TransportEvent::Connected {
            session: sid,
            capabilities: sess.capabilities,
            limits: sess.limits,
            peer_id: None,
        };
        assert!(engine.push_event(connected.clone()));
        let message = |lane, n| {
            TransportEvent::Message(InboundMessage {
                session: sid,
                lane,
                payload: vec![n].into(),
                received_at: now,
            })
        };
        for n in 1..=4 {
            assert!(engine.push_event(message(Lane::UnreliableFast, n)));
        }
        assert!(engine.push_event(message(Lane::ReliableOrdered, 5)));
        assert_eq!(
            engine
                .telemetry_for(sid, now)
                .ok_or("missing telemetry")?
                .application_drops,
            2
        );
        let mut events = Vec::new();
        let _ = engine.poll(now, &mut events, PollBudget::default());
        assert_eq!(
            events,
            [
                connected,
                message(Lane::UnreliableFast, 3),
                message(Lane::UnreliableFast, 4),
                message(Lane::ReliableOrdered, 5)
            ]
        );
        for lane in [
            Lane::UnreliableFast,
            Lane::UnreliableLatest,
            Lane::ReliableOrdered,
            Lane::ReliableBulk,
        ] {
            assert!(engine.push_event(message(lane, 1)));
        }
        assert!(engine.push_event(events.first().ok_or("missing connection")?.clone()));
        events.clear();
        let _ = engine.poll(now, &mut events, PollBudget::default());
        assert!(events.contains(&message(Lane::UnreliableFast, 1)));
        assert!(!events.contains(&message(Lane::UnreliableLatest, 1)));
        for n in 1..=4 {
            assert!(engine.push_event(message(Lane::ReliableBulk, n)));
        }
        assert!(!engine.push_event(message(Lane::ReliableBulk, 5)));
        Ok(())
    }

    #[test]
    fn fast_deadline_does_not_bypass_udp_backpressure() -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = WebRtcEngine::new(
            Role::Client,
            WebRtcConfig {
                max_outbound_datagrams: 1,
                ..Default::default()
            },
            "127.0.0.1:3457".parse()?,
            None,
            vec![],
        )?;
        let now = Timestamp::from_micros(1000);
        let (sid, _) = engine.create_offer(now)?;
        engine
            .sessions
            .get_mut(&sid)
            .ok_or("missing session")?
            .lifecycle = PeerLifecycle::Connected;
        engine.outbound_datagrams.push_back(QueuedDatagram {
            packet: WebRtcDatagram {
                session: sid,
                source: engine.local_addr,
                destination: engine.local_addr,
                payload: vec![1],
            },
            terminal_deadline: None,
        });
        for deadline in [Some(now), None] {
            assert!(
                engine
                    .try_send(
                        sid,
                        OutboundMessage::fast_snapshot(vec![1; 8], deadline),
                        now
                    )
                    .is_ok()
            );
            assert_eq!(engine.outbound_datagrams.len(), 1);
            let msg = OutboundMessage::fast_input(vec![1; 8], deadline);
            assert_eq!(
                engine.try_send(sid, msg.clone(), now),
                Err(RejectedMessage {
                    message: msg,
                    error: SendError::WouldBlock
                })
            );
        }
        assert!(
            engine
                .try_send(
                    sid,
                    OutboundMessage::fast_snapshot(vec![1], Some(Timestamp::ZERO)),
                    now
                )
                .is_ok()
        );
        assert_eq!(
            engine
                .telemetry_for(sid, now)
                .ok_or("missing telemetry")?
                .application_drops,
            3
        );
        Ok(())
    }
}
