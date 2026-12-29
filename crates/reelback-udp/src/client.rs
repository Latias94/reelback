//! Client handshake phases, retry timers and lifecycle.
use super::*;
use zeroize::Zeroizing;

const MAX_CONNECT_RETRIES_BEFORE_HELLO: u8 = 2;
const MAX_CONFIRMING_RETRIES_BEFORE_HELLO: u8 = 8;

enum ClientPhase {
    HelloSent {
        started_at: Timestamp,
        last_sent_at: Timestamp,
        client_nonce: [u8; NONCE_ENTROPY_BYTES],
        client_ephemeral: EphemeralKeypair,
        dh_static: Zeroizing<[u8; X25519_KEY_BYTES]>,
    },
    ConnectSent {
        started_at: Timestamp,
        last_sent_at: Timestamp,
        retries: u8,
        client_ephemeral: EphemeralKeypair,
        dh_static: Zeroizing<[u8; X25519_KEY_BYTES]>,
        hs_keys: HandshakeKeys,
        transcript: HandshakeTranscript,
        connect_packet: Vec<u8>,
    },
    Confirming {
        retries: u8,
        started_at: Timestamp,
        last_sent_at: Timestamp,
        sess: Box<UdpSessionState>,
    },
    Connected(Box<UdpSessionState>),
    Closed,
}

/// Pure `#![no_std]` Sans-IO authenticated UDP client implementing [`TransportDriver`].
pub struct UdpClientCore {
    session_id: SessionId,
    server_addr: UdpPeerAddr,
    server_public_key: UdpPublicKey,
    psk: Option<UdpPsk>,
    entropy: Option<ClientEntropyRng>,
    auth_payload: Option<Zeroizing<Vec<u8>>>,
    config: UdpConfig,
    phase: ClientPhase,
    events: BoundedEventQueue,
    global: ReassemblyLedger,
    outbound: OutboundDatagrams,
    client_poll_scratch: Vec<TransportEvent>,
}

impl UdpClientCore {
    /// Starts an authenticated UDP client handshake against `server_public_key`, returning
    /// `Err(WireError::OutOfBounds)` if `auth_payload` exceeds [`MAX_AUTH_PAYLOAD_BYTES`] or
    /// `server_public_key` is a non-contributory low-order X25519 point.
    ///
    /// `client_entropy` must be 32 bytes of fresh high-entropy randomness (supplied by OS CSPRNG
    /// in [`crate::UdpClientDriver::connect`], or a deterministic seed in Sans-IO tests). The
    /// internal PRNG ratchets forward on every attempt and all handshake secrets (`psk`,
    /// `auth_payload`, `entropy`) are scrubbed upon entering `Connected` or `Closed`.
    pub fn new(
        server_addr: UdpPeerAddr,
        server_public_key: UdpPublicKey,
        psk: UdpPsk,
        client_entropy: [u8; 32],
        auth_payload: Vec<u8>,
        config: UdpConfig,
        now: Timestamp,
    ) -> Result<Self, WireError> {
        let client_entropy = Zeroizing::new(client_entropy);
        let auth_payload = Zeroizing::new(auth_payload);
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WireError::OutOfBounds);
        }
        let mut rng = ClientEntropyRng::new(&client_entropy);
        let (client_nonce, client_ephemeral) = rng.next_attempt();
        let dh_static = client_ephemeral
            .diffie_hellman(&server_public_key)
            .map_err(|_| WireError::OutOfBounds)?;
        let mut outbound = OutboundDatagrams::default();
        let session_id = SessionId::new(1, 1);
        outbound.push_back(UdpDatagram {
            peer: server_addr,
            payload: encode_client_hello(&client_nonce, client_ephemeral.public_key().as_bytes()),
        });
        let phase = ClientPhase::HelloSent {
            started_at: now,
            last_sent_at: now,
            client_nonce,
            client_ephemeral,
            dh_static,
        };
        Ok(Self {
            global: ReassemblyLedger::new(config.reassembly_budget.max_global_reassembly_bytes),
            session_id,
            server_addr,
            server_public_key,
            psk: Some(psk),
            entropy: Some(rng),
            auth_payload: Some(auth_payload),
            events: config.event_queue(1),
            config,
            phase,
            outbound,
            client_poll_scratch: Vec::new(),
        })
    }

    /// Stable local [`SessionId`] of this client session (for `TransportMux::register_outbound_session_for`).
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Feeds one received UDP datagram into the client state machine.
    pub fn receive_datagram(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        let pre_auth = !matches!(self.phase, ClientPhase::Connected(_));
        if (pre_auth || !self.config.allow_address_migration) && from != self.server_addr {
            return;
        }
        let Some(&tag) = data.first() else {
            return;
        };
        match tag {
            TAG_COOKIE_CHALLENGE => self.handle_cookie_challenge(data, now),
            TAG_SERVER_ACCEPT => self.handle_server_accept(data, now),
            TAG_DATA => self.handle_data(from, data, now),
            _ => {}
        }
    }

    /// Pops the next queued outbound UDP datagram.
    pub fn pop_outbound(&mut self) -> Option<UdpDatagram> {
        self.outbound.pop_front()
    }

    /// Drains all queued outbound UDP datagrams.
    pub fn drain_outbound(&mut self) -> Vec<UdpDatagram> {
        self.outbound.drain_all()
    }

    fn handle_cookie_challenge(&mut self, data: &[u8], now: Timestamp) {
        let Ok(ch) = decode_cookie_challenge(data) else {
            return;
        };
        let phase = core::mem::replace(&mut self.phase, ClientPhase::Closed);
        let ClientPhase::HelloSent {
            started_at,
            last_sent_at,
            client_nonce,
            client_ephemeral,
            dh_static,
        } = phase
        else {
            self.phase = phase;
            return;
        };
        if ch.client_nonce != client_nonce {
            self.phase = ClientPhase::HelloSent {
                started_at,
                last_sent_at,
                client_nonce,
                client_ephemeral,
                dh_static,
            };
            return;
        }
        let Some(psk) = self.psk.as_ref() else {
            self.close_with_reason(DisconnectReason::TransportFault(14));
            return;
        };
        let client_pk = client_ephemeral.public_key();
        let ctx = HandshakeContext {
            epoch: ch.epoch,
            client_nonce,
            cookie_nonce: ch.server_nonce,
            cookie: ch.cookie,
            client_ephemeral_pk: client_pk,
            server_static_pk: self.server_public_key,
        };
        let hs_keys = HandshakeKeys::derive(psk, &dh_static, &ctx);
        let Some((connect_packet, transcript)) = self.build_client_connect(&ch, &ctx, &hs_keys)
        else {
            self.phase = ClientPhase::HelloSent {
                started_at,
                last_sent_at,
                client_nonce,
                client_ephemeral,
                dh_static,
            };
            return;
        };
        self.outbound.push_back(UdpDatagram {
            peer: self.server_addr,
            payload: connect_packet.clone(),
        });
        self.phase = ClientPhase::ConnectSent {
            started_at,
            last_sent_at: now,
            retries: 0,
            client_ephemeral,
            dh_static,
            hs_keys,
            transcript,
            connect_packet,
        };
    }

    fn build_client_connect(
        &self,
        ch: &CookieChallenge,
        ctx: &HandshakeContext,
        hs_keys: &HandshakeKeys,
    ) -> Option<(Vec<u8>, HandshakeTranscript)> {
        let auth_payload = self.auth_payload.as_ref()?;
        let auth_len = u16::try_from(auth_payload.len()).ok()?;
        let mut aad = [0u8; CLIENT_CONNECT_HEADER_BYTES];
        aad[0] = TAG_CLIENT_CONNECT;
        if let Some(dst) = aad.get_mut(1..9) {
            dst.copy_from_slice(&ch.epoch.to_le_bytes());
        }
        if let Some(dst) = aad.get_mut(9..33) {
            dst.copy_from_slice(&ch.client_nonce);
        }
        if let Some(dst) = aad.get_mut(33..57) {
            dst.copy_from_slice(&ch.server_nonce);
        }
        if let Some(dst) = aad.get_mut(57..73) {
            dst.copy_from_slice(&ch.cookie);
        }
        if let Some(dst) = aad.get_mut(73..105) {
            dst.copy_from_slice(ctx.client_ephemeral_pk.as_bytes());
        }
        if let Some(dst) = aad.get_mut(105..107) {
            dst.copy_from_slice(&auth_len.to_le_bytes());
        }
        aad.get_mut(107..)?
            .copy_from_slice(&self.config.params().encode());
        let mut pkt =
            Vec::with_capacity(CLIENT_CONNECT_HEADER_BYTES + auth_payload.len() + AEAD_TAG_BYTES);
        pkt.extend_from_slice(&aad);
        pkt.extend_from_slice(auth_payload);
        let ct_slice = pkt.get_mut(CLIENT_CONNECT_HEADER_BYTES..)?;
        let tag = hs_keys.encrypt_client_connect(&aad, ct_slice).ok()?;
        let mut transcript = HandshakeTranscript::new(ctx);
        transcript.mix_client_connect(&aad, ct_slice, &tag);
        pkt.extend_from_slice(&tag);
        Some((pkt, transcript))
    }

    fn handle_server_accept(&mut self, data: &[u8], now: Timestamp) {
        if data.len() != SERVER_ACCEPT_HEADER_BYTES + 8 + AEAD_TAG_BYTES {
            return;
        }
        let Ok(hs_conn_id) = read_u64_le(data, 1) else {
            return;
        };
        let Ok(server_session_salt) = read_array::<NONCE_ENTROPY_BYTES>(data, 9) else {
            return;
        };
        let Ok(server_ephemeral_pk_bytes) =
            read_array::<X25519_KEY_BYTES>(data, 9 + NONCE_ENTROPY_BYTES)
        else {
            return;
        };
        let server_ephemeral_pk = UdpPublicKey::from_bytes(server_ephemeral_pk_bytes);
        let Some(aad) = data.get(..SERVER_ACCEPT_HEADER_BYTES) else {
            return;
        };
        let ct_end = SERVER_ACCEPT_HEADER_BYTES + 8;
        let Some(ciphertext) = data.get(SERVER_ACCEPT_HEADER_BYTES..ct_end) else {
            return;
        };
        let Ok(tag) = read_array::<AEAD_TAG_BYTES>(data, ct_end) else {
            return;
        };

        let (started_at, params, data_keys) = {
            let ClientPhase::ConnectSent {
                started_at,
                client_ephemeral,
                dh_static,
                hs_keys,
                transcript,
                ..
            } = &self.phase
            else {
                return;
            };
            let Some(psk) = self.psk.as_ref() else {
                return;
            };
            if hs_conn_id != hs_keys.hs_conn_id() {
                return;
            }
            let mut pt = [0u8; 8];
            pt.copy_from_slice(ciphertext);
            if hs_keys
                .decrypt_server_accept(
                    &server_session_salt,
                    &server_ephemeral_pk,
                    transcript,
                    aad,
                    &mut pt,
                    &tag,
                )
                .is_err()
            {
                return;
            }
            let Ok(params) = UdpTransportParams::decode(&pt) else {
                return;
            };
            if params != self.config.params().negotiate(params) {
                return;
            }
            let Ok(dh_ephemeral) = client_ephemeral.diffie_hellman(&server_ephemeral_pk) else {
                return;
            };
            let mut full_transcript = transcript.clone();
            full_transcript.mix_server_accept(aad, ciphertext, &tag);
            let transcript_hash = full_transcript.digest();
            let data_keys = SessionKeys::derive(psk, dh_static, &dh_ephemeral, &transcript_hash);
            (*started_at, params, data_keys)
        };

        // Transitioning out of `ConnectSent` immediately drops and zeroizes `client_ephemeral`,
        // `dh_static`, and `hs_keys` for immediate per-session forward secrecy.
        let mut sess = Box::new(UdpSessionState::new(
            self.session_id,
            hs_conn_id,
            self.server_addr,
            None,
            data_keys,
            DataDirection::ClientToServer,
            DataDirection::ServerToClient,
            &self.config,
            params,
            now,
        ));
        sess.pending_handshake_confirm = true;
        sess.flush(now, &self.config, &mut self.outbound, &mut self.events);

        self.phase = ClientPhase::Confirming {
            retries: 0,
            started_at,
            last_sent_at: now,
            sess,
        };
    }

    fn handle_data(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        let Ok(conn_id) = read_u64_le(data, 1) else {
            return;
        };
        let phase = core::mem::replace(&mut self.phase, ClientPhase::Closed);
        match phase {
            ClientPhase::Confirming {
                retries,
                started_at,
                last_sent_at,
                mut sess,
            } => {
                if sess.keys.conn_id() != conn_id {
                    self.phase = ClientPhase::Confirming {
                        retries,
                        started_at,
                        last_sent_at,
                        sess,
                    };
                    return;
                }
                let outcome =
                    sess.receive_confirming_packet(from, data, now, &self.config, &mut self.global);
                if let Some(code) = outcome.auth_reject {
                    sess.release_reassembly(&mut self.global);
                    self.close_with_reason(DisconnectReason::AuthRejected(code));
                } else if outcome.auth_accept.is_some() {
                    self.scrub_handshake_secrets();
                    let _ = self.events.push(TransportEvent::Connected {
                        session: self.session_id,
                        peer_id: None,
                        capabilities: sess.caps,
                        limits: sess.limits,
                    });
                    self.finish_packet(sess, outcome);
                } else if let Some(reason) = outcome.remote_disconnect {
                    sess.release_reassembly(&mut self.global);
                    self.close_with_reason(reason);
                } else {
                    self.phase = ClientPhase::Confirming {
                        retries,
                        started_at,
                        last_sent_at,
                        sess,
                    };
                }
            }
            ClientPhase::Connected(mut sess) => {
                if sess.keys.conn_id() == conn_id {
                    let outcome =
                        sess.receive_data_packet(from, data, now, &self.config, &mut self.global);
                    self.finish_packet(sess, outcome);
                } else {
                    self.phase = ClientPhase::Connected(sess);
                }
            }
            other => {
                self.phase = other;
            }
        }
    }

    fn finish_packet(&mut self, mut sess: Box<UdpSessionState>, mut outcome: DataPacketOutcome) {
        if outcome
            .admit_messages(&mut self.events, |_| sess.record_drop())
            .is_err()
        {
            self.phase = ClientPhase::Connected(sess);
            self.disconnect(self.session_id, DisconnectReason::TransportFault(13));
        } else if let Some(reason) = outcome.remote_disconnect {
            sess.release_reassembly(&mut self.global);
            self.close_with_reason(reason);
        } else {
            self.phase = ClientPhase::Connected(sess);
        }
    }

    fn scrub_handshake_secrets(&mut self) {
        self.entropy = None;
        self.psk = None;
        self.auth_payload = None;
    }

    fn close_with_reason(&mut self, reason: DisconnectReason) {
        self.scrub_handshake_secrets();
        self.phase = ClientPhase::Closed;
        let _ = self.events.push(TransportEvent::Disconnected {
            session: self.session_id,
            reason,
        });
    }

    fn restart_hello(&mut self, started_at: Timestamp, now: Timestamp) {
        let Some(rng) = self.entropy.as_mut() else {
            self.close_with_reason(DisconnectReason::TransportFault(14));
            return;
        };
        let (client_nonce, client_ephemeral) = rng.next_attempt();
        let Ok(dh_static) = client_ephemeral.diffie_hellman(&self.server_public_key) else {
            self.close_with_reason(DisconnectReason::TransportFault(14));
            return;
        };
        self.outbound.push_back(UdpDatagram {
            peer: self.server_addr,
            payload: encode_client_hello(&client_nonce, client_ephemeral.public_key().as_bytes()),
        });
        self.phase = ClientPhase::HelloSent {
            started_at,
            last_sent_at: now,
            client_nonce,
            client_ephemeral,
            dh_static,
        };
    }

    fn drive_timers(&mut self, now: Timestamp) {
        match &mut self.phase {
            ClientPhase::HelloSent {
                started_at,
                last_sent_at,
                client_nonce,
                client_ephemeral,
                ..
            } => {
                if self.config.handshake_timeout_us != 0
                    && now.saturating_sub(*started_at) >= self.config.handshake_timeout_us
                {
                    self.close_with_reason(DisconnectReason::TimedOut);
                } else if now.saturating_sub(*last_sent_at) >= self.config.handshake_retry_us {
                    *last_sent_at = now;
                    self.outbound.push_back(UdpDatagram {
                        peer: self.server_addr,
                        payload: encode_client_hello(
                            client_nonce,
                            client_ephemeral.public_key().as_bytes(),
                        ),
                    });
                }
            }
            ClientPhase::ConnectSent {
                started_at,
                last_sent_at,
                retries,
                connect_packet,
                ..
            } => {
                if self.config.handshake_timeout_us != 0
                    && now.saturating_sub(*started_at) >= self.config.handshake_timeout_us
                {
                    self.close_with_reason(DisconnectReason::TimedOut);
                } else if now.saturating_sub(*last_sent_at) >= self.config.handshake_retry_us {
                    if *retries >= MAX_CONNECT_RETRIES_BEFORE_HELLO {
                        let origin = *started_at;
                        self.restart_hello(origin, now);
                    } else {
                        *retries = retries.saturating_add(1);
                        *last_sent_at = now;
                        self.outbound.push_back(UdpDatagram {
                            peer: self.server_addr,
                            payload: connect_packet.clone(),
                        });
                    }
                }
            }
            ClientPhase::Confirming {
                retries,
                started_at,
                last_sent_at,
                sess,
            } => {
                if self.config.handshake_timeout_us != 0
                    && now.saturating_sub(*started_at) >= self.config.handshake_timeout_us
                {
                    sess.release_reassembly(&mut self.global);
                    self.close_with_reason(DisconnectReason::TimedOut);
                } else if now.saturating_sub(*last_sent_at) >= self.config.handshake_retry_us {
                    // The server may have discarded this session while AuthAccept
                    // was lost. Retry a fresh attempt even without an overall timeout.
                    if *retries >= MAX_CONFIRMING_RETRIES_BEFORE_HELLO {
                        let origin = *started_at;
                        sess.release_reassembly(&mut self.global);
                        self.restart_hello(origin, now);
                        return;
                    }
                    *retries += 1;
                    *last_sent_at = now;
                    sess.pending_handshake_confirm = true;
                    sess.flush(now, &self.config, &mut self.outbound, &mut self.events);
                }
            }
            ClientPhase::Connected(sess) => {
                if self.config.idle_timeout_us > 0
                    && now.saturating_sub(sess.last_rx_at) >= self.config.idle_timeout_us
                {
                    sess.release_reassembly(&mut self.global);
                    self.close_with_reason(DisconnectReason::TimedOut);
                }
            }
            ClientPhase::Closed => {}
        }
    }
}

impl TransportDriver for UdpClientCore {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.drive_timers(now);
        if !self.outbound.blocked {
            self.flush(now);
        }

        let mut outcome = self.events.drain_with_budget(budget, events);
        let wakeup = match &self.phase {
            ClientPhase::HelloSent {
                started_at,
                last_sent_at,
                ..
            }
            | ClientPhase::ConnectSent {
                started_at,
                last_sent_at,
                ..
            }
            | ClientPhase::Confirming {
                started_at,
                last_sent_at,
                ..
            } => {
                let retry_at = last_sent_at.saturating_add_micros(self.config.handshake_retry_us);
                let timeout_at = started_at.saturating_add_micros(self.config.handshake_timeout_us);
                Some(
                    if self.config.handshake_timeout_us == 0 || retry_at < timeout_at {
                        retry_at
                    } else {
                        timeout_at
                    },
                )
            }
            ClientPhase::Connected(sess) => sess.next_wakeup(now, &self.config),
            ClientPhase::Closed => None,
        };
        if let Some(ts) = wakeup {
            outcome.merge(PollOutcome {
                next_wakeup: Some(ts),
                has_pending_work: false,
                blocked_event_min_bytes: None,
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
        if session != self.session_id {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        match &mut self.phase {
            ClientPhase::Connected(sess) => sess.try_send(message, &self.config, now),
            ClientPhase::Closed => Err(RejectedMessage {
                message,
                error: SendError::Closed,
            }),
            ClientPhase::HelloSent { .. }
            | ClientPhase::ConnectSent { .. }
            | ClientPhase::Confirming { .. } => Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            }),
        }
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        if session != self.session_id {
            return None;
        }
        match &self.phase {
            ClientPhase::Connected(sess) => Some(sess.caps),
            _ => None,
        }
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        if session != self.session_id {
            return None;
        }
        match &self.phase {
            ClientPhase::Connected(sess) => Some(sess.limits),
            _ => None,
        }
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        if session != self.session_id {
            return None;
        }
        match &self.phase {
            ClientPhase::Connected(sess) => Some(sess.telemetry(now)),
            _ => None,
        }
    }

    fn flush(&mut self, now: Timestamp) {
        if let ClientPhase::Connected(sess) = &mut self.phase {
            sess.flush(now, &self.config, &mut self.outbound, &mut self.events);
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if session != self.session_id || matches!(self.phase, ClientPhase::Closed) {
            return;
        }
        match &mut self.phase {
            ClientPhase::Connected(sess) | ClientPhase::Confirming { sess, .. } => {
                sess.send_close(reason, &mut self.outbound);
                sess.release_reassembly(&mut self.global);
            }
            _ => {}
        }
        self.close_with_reason(reason);
    }
}

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
impl crate::socket::sealed::Sealed for UdpClientCore {
    socket_endpoint_methods!();
}

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
impl crate::socket::UdpEndpoint for UdpClientCore {}

impl reelback_core::ClientTransport for UdpClientCore {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<reelback_core::ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let mut scratch = core::mem::take(&mut self.client_poll_scratch);
        scratch.clear();
        let outcome = TransportDriver::poll(self, now, &mut scratch, budget);
        events.extend(
            scratch
                .drain(..)
                .map(reelback_core::ClientTransportEvent::from),
        );
        self.client_poll_scratch = scratch;
        outcome
    }

    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        TransportDriver::try_send(self, self.session_id, message, now)
    }

    fn capabilities(&self) -> Option<TransportCapabilities> {
        TransportDriver::capabilities(self, self.session_id)
    }

    fn payload_limits(&self) -> Option<PayloadLimits> {
        TransportDriver::payload_limits(self, self.session_id)
    }

    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        TransportDriver::telemetry(self, self.session_id, now)
    }

    fn flush(&mut self, now: Timestamp) {
        TransportDriver::flush(self, now)
    }

    fn disconnect(&mut self, reason: DisconnectReason) {
        TransportDriver::disconnect(self, self.session_id, reason)
    }
}

#[cfg(test)]
mod tests {
    use super::super::server::tests::connected_pair;
    use super::*;
    #[test]
    fn client_drops_fast_behind_reliable_then_closes_on_reliable_overflow() -> Result<(), WireError>
    {
        let mut cfg = UdpConfig {
            max_pending_events: 1,
            ..Default::default()
        };
        cfg.congestion.enabled = false;
        let (mut server, mut client) = connected_pair(cfg)?;
        let now = Timestamp::ZERO;
        let id = client.session_id();
        for (i, message) in [
            OutboundMessage::reliable_ordered(alloc::vec![1]),
            OutboundMessage::fast_input(alloc::vec![2], None),
            OutboundMessage::reliable_bulk(alloc::vec![3]),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(server.try_send(SessionId::new(1, 1), message, now).is_ok());
            server.flush(now);
            for d in server.drain_outbound() {
                client.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
            }
            if i == 1 {
                assert_eq!(client.events.len(), 1);
                assert_eq!(
                    client.telemetry(id, now).map(|t| t.application_drops),
                    Some(1)
                );
            }
        }
        let mut events = Vec::new();
        let _ = client.poll(now, &mut events, PollBudget::default());
        assert!(
            matches!(events.as_slice(), [TransportEvent::Message(m), TransportEvent::Disconnected {session, reason: DisconnectReason::TransportFault(13)}] if m.payload == [1] && *session == id)
        );
        assert_eq!(client.drain_outbound().len(), 3);
        Ok(())
    }

    #[test]
    fn blocked_socket_does_not_consume_fast_queue_and_expiry_precedes_capacity()
    -> Result<(), WireError> {
        let (_, mut client) = connected_pair(UdpConfig {
            max_fast_queued_messages: 1,
            ..Default::default()
        })?;
        let id = client.session_id();
        let now = Timestamp::from_micros(10);
        client.flush(now);
        client.drain_outbound();
        client.outbound.blocked = true;
        client
            .try_send(
                id,
                OutboundMessage::fast_input(alloc::vec![1], Some(Timestamp::ZERO)),
                now,
            )
            .map_err(|_| WireError::OutOfBounds)?;
        client
            .try_send(id, OutboundMessage::fast_input(alloc::vec![2], None), now)
            .map_err(|_| WireError::OutOfBounds)?;
        for _ in 0..128 {
            let _ = client.poll(now, &mut Vec::new(), PollBudget::default());
            assert!(client.pop_outbound().is_none());
            assert!(matches!(
                client.try_send(id, OutboundMessage::fast_input(alloc::vec![3], None), now),
                Err(RejectedMessage {
                    error: SendError::WouldBlock,
                    ..
                })
            ));
        }
        client.outbound.blocked = false;
        client.flush(now);
        assert_eq!(client.drain_outbound().len(), 1);
        Ok(())
    }

    #[test]
    fn client_scrubs_handshake_secrets_on_connect_and_close() -> Result<(), WireError> {
        let now = Timestamp::ZERO;
        let server_kp = UdpServerKeypair::from_secret_bytes([7; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([42; 32]);
        let cfg = UdpConfig::default();
        let mut server = UdpServerCore::new(
            server_kp,
            psk.clone(),
            [1; 32],
            reelback_core::SequentialAuthHook::default(),
            cfg.clone(),
            now,
        );
        let mut client = UdpClientCore::new(
            UdpPeerAddr::Virtual(1),
            server_pk,
            psk.clone(),
            [2; 32],
            b"secret-session-jwt".to_vec(),
            cfg.clone(),
            now,
        )?;
        assert!(client.psk.is_some());
        assert!(client.auth_payload.is_some());
        assert!(client.entropy.is_some());
        for _ in 0..3 {
            for d in client.drain_outbound() {
                server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
            }
            for d in server.drain_outbound() {
                client.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
            }
        }
        assert!(matches!(client.phase, ClientPhase::Connected(_)));
        assert!(client.psk.is_none());
        assert!(client.auth_payload.is_none());
        assert!(client.entropy.is_none());

        // Closing before handshake completion MUST also scrub all handshake secrets.
        let mut aborted = UdpClientCore::new(
            UdpPeerAddr::Virtual(1),
            server_pk,
            psk,
            [3; 32],
            b"aborted-secret".to_vec(),
            cfg,
            now,
        )?;
        let sid = aborted.session_id();
        aborted.disconnect(sid, DisconnectReason::LocalClose(0));
        assert!(matches!(aborted.phase, ClientPhase::Closed));
        assert!(aborted.psk.is_none());
        assert!(aborted.auth_payload.is_none());
        assert!(aborted.entropy.is_none());
        Ok(())
    }
}
