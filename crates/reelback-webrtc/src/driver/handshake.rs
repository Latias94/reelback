//! Handshake transitions for the single engine owner.

use super::super::{PendingServerAccept, REJECT_LINGER_US};
use super::*;
use crate::protocol::{
    HandshakeRequest, HandshakeResponse, encode_handshake_ok, encode_handshake_reject,
    encode_handshake_request,
};

impl WebRtcEngine {
    pub(super) fn process_pending_server_auth(
        &mut self,
        session_id: SessionId,
        now: Timestamp,
    ) -> bool {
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

        if self
            .sessions
            .get(&session_id)
            .is_some_and(|s| s.reject_full)
        {
            return self.reject(session_id, DisconnectReason::ServerFull, now);
        }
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

        let limits = PayloadLimits {
            max_unreliable_payload: negotiated_unrel,
            max_reliable_message: negotiated_rel,
            preferred_bulk_chunk: self.config.preferred_bulk_chunk.min(negotiated_rel),
            revision: 0,
        };
        let Some(hook) = self.auth_hook.as_mut() else {
            if let Some(sess) = self.sessions.get_mut(&session_id) {
                sess.deferred = Some(super::super::DeferredAuth {
                    payload: Some(req.auth_payload.into()),
                    limits,
                });
            }
            return false;
        };
        let result = hook.authenticate(&req.auth_payload);
        self.apply_auth(session_id, limits, result, now)
    }

    pub(super) fn apply_auth(
        &mut self,
        session_id: SessionId,
        limits: PayloadLimits,
        auth_result: Result<reelback_core::PeerId, u16>,
        now: Timestamp,
    ) -> bool {
        match auth_result {
            Ok(peer_id) => {
                if let Some(sess) = self.sessions.get_mut(&session_id)
                    && let PeerLifecycle::Handshaking { pending_accept, .. } = &mut sess.lifecycle
                {
                    *pending_accept = Some(PendingServerAccept { peer_id, limits });
                }
                self.try_finish_server_accept(session_id)
            }
            Err(code) => self.reject(session_id, DisconnectReason::AuthRejected(code), now),
        }
    }

    pub(super) fn reject(
        &mut self,
        id: SessionId,
        reason: DisconnectReason,
        now: Timestamp,
    ) -> bool {
        let frame = match reason {
            DisconnectReason::ServerFull => encode_handshake_reject(503, "FULL:503"),
            DisconnectReason::AuthRejected(code) => {
                encode_handshake_reject(code, "authentication rejected")
            }
            _ => return false,
        };
        if let Some(sess) = self.sessions.get_mut(&id)
            && let Some(ord) = sess.channel_id(Lane::ReliableOrdered)
            && let Some(mut ch) = sess.rtc.channel(ord)
            && matches!(ch.write(true, &frame), Ok(true))
        {
            sess.needs_drain = true;
            if let Some(q) = sess.queues.get_mut(Lane::ReliableOrdered.index()) {
                q.sent(frame.len());
            }
            sess.metrics.next_probe = None;
            sess.lifecycle = PeerLifecycle::Rejecting {
                reason,
                close_at: now.saturating_add_micros(REJECT_LINGER_US),
            };
            return true;
        }
        self.teardown_session(id, reason);
        false
    }

    pub(super) fn try_finish_server_accept(&mut self, session_id: SessionId) -> bool {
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
            Ok(true) => {
                if let Some(q) = sess.queues.get_mut(Lane::ReliableOrdered.index()) {
                    q.sent(ok_frame.len());
                }
            }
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

    pub(super) fn try_send_client_handshake(&mut self, session_id: SessionId) -> bool {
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
                if let Some(q) = sess.queues.get_mut(Lane::ReliableOrdered.index()) {
                    q.sent(frame.len());
                }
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

    pub(super) fn handle_server_handshake_req(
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
        if pending_req.is_some() || pending_accept.is_some() || sess.deferred.is_some() {
            self.teardown_session(session_id, DisconnectReason::TransportFault(2));
            return;
        }
        *pending_req = Some(req);
        let _ = self.process_pending_server_auth(session_id, now);
    }

    pub(super) fn handle_client_handshake_resp(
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
        let connected = self
            .sessions
            .get(&session_id)
            .is_some_and(|s| matches!(s.lifecycle, PeerLifecycle::Connected));
        if !(sent && all_open || connected && matches!(resp, HandshakeResponse::Rejected { .. })) {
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
                let (caps, limits, mut early_replay) = {
                    let Some(sess) = self.sessions.get_mut(&session_id) else {
                        return;
                    };
                    let PeerLifecycle::Handshaking { early_frames, .. } =
                        core::mem::replace(&mut sess.lifecycle, PeerLifecycle::Connected)
                    else {
                        return;
                    };
                    sess.limits = PayloadLimits {
                        max_unreliable_payload: negotiated_unrel,
                        max_reliable_message: negotiated_rel,
                        preferred_bulk_chunk: self.config.preferred_bulk_chunk.min(negotiated_rel),
                        revision: 0,
                    };

                    (sess.capabilities, sess.limits, early_frames)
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
                while let Some((lane, payload)) = early_replay.pop_front() {
                    let ceiling = if lane.is_unreliable() {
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
                        payload: payload.into(),
                    })) {
                        self.teardown_session(session_id, DisconnectReason::TransportFault(7));
                        return;
                    }
                }
            }
            HandshakeResponse::Rejected {
                reason_code,
                reason,
            } => {
                self.teardown_session(
                    session_id,
                    if reason.starts_with("FULL:") {
                        DisconnectReason::ServerFull
                    } else {
                        DisconnectReason::AuthRejected(reason_code)
                    },
                );
            }
        }
    }
}
