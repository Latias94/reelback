//! Server routing, authentication and session lifecycle.
use super::handshake_table::{Confirmed, PendingAccept, PendingHandshakeTable};
use super::*;
use reelback_core::{Payload, PendingAuthId, PendingAuthRequest, ServerTransport};

const CODE_AUTH_TIMEOUT: u16 = 408;

/// Marker [`AuthHook`] for [`UdpServerCore::new_deferred_auth`] /
/// [`crate::UdpServerDriver::bind_deferred_auth`], delegating peer admission to non-blocking
/// [`ServerTransport::poll_auth_requests`] + [`ServerTransport::complete_auth`] calls.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeferredAuthHook;

impl AuthHook for DeferredAuthHook {
    fn authenticate(&mut self, _auth_payload: &[u8]) -> Result<PeerId, u16> {
        Err(CODE_SERVER_FULL)
    }
}

struct DeferredPendingAuth {
    from: UdpPeerAddr,
    pending: Box<PendingAccept>,
    seq: u64,
    created_at: Timestamp,
}

#[derive(Default)]
struct DeferredAuthQueue {
    next_id: u64,
    by_id: BTreeMap<PendingAuthId, DeferredPendingAuth>,
    by_conn_id: BTreeMap<u64, PendingAuthId>,
    by_hs_id: BTreeMap<u64, PendingAuthId>,
    outgoing: VecDeque<PendingAuthRequest>,
}

impl DeferredAuthQueue {
    fn alloc_id(&mut self) -> PendingAuthId {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        PendingAuthId(self.next_id)
    }

    fn len(&self) -> usize {
        self.by_id.len()
    }

    fn contains_hs(&self, hs_id: u64) -> bool {
        self.by_hs_id.contains_key(&hs_id)
    }

    fn contains_conn(&self, conn_id: u64) -> bool {
        self.by_conn_id.contains_key(&conn_id)
    }

    fn stage(
        &mut self,
        from: UdpPeerAddr,
        pending: Box<PendingAccept>,
        seq: u64,
        now: Timestamp,
    ) -> PendingAuthId {
        let id = self.alloc_id();
        let conn_id = pending.data_keys.conn_id();
        let hs_id = pending.hs_conn_id;
        let payload = Payload::copy_from_slice(pending.auth_payload.as_slice());
        self.by_conn_id.insert(conn_id, id);
        self.by_hs_id.insert(hs_id, id);
        self.by_id.insert(
            id,
            DeferredPendingAuth {
                from,
                pending,
                seq,
                created_at: now,
            },
        );
        self.outgoing.push_back(PendingAuthRequest { id, payload });
        id
    }

    fn take(&mut self, id: PendingAuthId) -> Option<DeferredPendingAuth> {
        let entry = self.by_id.remove(&id)?;
        self.by_conn_id.remove(&entry.pending.data_keys.conn_id());
        self.by_hs_id.remove(&entry.pending.hs_conn_id);
        Some(entry)
    }

    fn prune_expired(
        &mut self,
        now: Timestamp,
        timeout_us: u64,
        pending_table: &mut PendingHandshakeTable,
        outbound: &mut OutboundDatagrams,
    ) {
        if timeout_us == 0 || self.by_id.is_empty() {
            return;
        }
        let expired: Vec<PendingAuthId> = self
            .by_id
            .iter()
            .filter(|(_, item)| now.saturating_sub(item.created_at) >= timeout_us)
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            if let Some(item) = self.take(id) {
                pending_table.reject(item.from, *item.pending, CODE_AUTH_TIMEOUT, now, outbound);
            }
        }
        if !self.outgoing.is_empty() {
            let live = &self.by_id;
            self.outgoing.retain(|req| live.contains_key(&req.id));
        }
    }

    fn next_expiry(&self, timeout_us: u64) -> Option<Timestamp> {
        if timeout_us == 0 {
            return None;
        }
        self.by_id
            .values()
            .map(|item| item.created_at.saturating_add_micros(timeout_us))
            .min()
    }
}

#[derive(Default)]
struct SessionRegistry {
    id_alloc: SessionIdAllocator,
    sessions: BTreeMap<SessionId, UdpSessionState>,
    conn_id_to_session: BTreeMap<u64, SessionId>,
    active_hs_ids: BTreeMap<u64, SessionId>,
}
impl SessionRegistry {
    fn allocate(&mut self) -> Option<SessionId> {
        self.id_alloc
            .alloc_unused(|idx| self.sessions.keys().any(|s| s.index == idx))
    }
    fn insert(&mut self, state: UdpSessionState) {
        let id = state.session_id;
        self.conn_id_to_session.insert(state.keys.conn_id(), id);
        self.active_hs_ids.insert(state.hs_conn_id, id);
        self.sessions.insert(id, state);
    }
    fn remove(&mut self, id: SessionId, global: &mut ReassemblyLedger) -> bool {
        let Some(mut session) = self.sessions.remove(&id) else {
            return false;
        };
        self.conn_id_to_session.remove(&session.keys.conn_id());
        self.active_hs_ids.remove(&session.hs_conn_id);
        session.release_reassembly(global);
        true
    }
}
/// Pure `#![no_std]` Sans-IO authenticated UDP server implementing [`TransportDriver`].
pub struct UdpServerCore<A: AuthHook> {
    server_keypair: UdpServerKeypair,
    psk: UdpPsk,
    cookie_secret: CookieSecret,
    ephemeral_rng: ServerEphemeralRng,
    auth_hook: A,
    config: UdpConfig,
    registry: SessionRegistry,
    pending: PendingHandshakeTable,
    deferred_auth: Option<DeferredAuthQueue>,
    global: ReassemblyLedger,
    events: BoundedEventQueue,
    outbound: OutboundDatagrams,
    last_now: Timestamp,
    rx_scratch: zeroize::Zeroizing<Vec<u8>>,
}

impl UdpServerCore<DeferredAuthHook> {
    /// Creates a Sans-IO UDP server core configured for non-blocking 2-phase deferred
    /// authentication via [`ServerTransport::poll_auth_requests`] and
    /// [`ServerTransport::complete_auth`].
    #[must_use]
    pub fn new_deferred_auth(
        server_keypair: UdpServerKeypair,
        psk: UdpPsk,
        cookie_seed: [u8; 32],
        config: UdpConfig,
        now: Timestamp,
    ) -> Self {
        let mut core = Self::new(
            server_keypair,
            psk,
            cookie_seed,
            DeferredAuthHook,
            config,
            now,
        );
        core.deferred_auth = Some(DeferredAuthQueue::default());
        core
    }
}

impl<A: AuthHook> UdpServerCore<A> {
    /// Creates a new Sans-IO UDP server core from a static X25519 `server_keypair`, optional
    /// room `psk` (use [`UdpPsk::NONE`] for public servers relying purely on keypair + `AuthHook`),
    /// and 32-byte `cookie_seed` (also seeding the forward-secure ephemeral handshake PRNG).
    #[must_use]
    pub fn new(
        server_keypair: UdpServerKeypair,
        psk: UdpPsk,
        cookie_seed: [u8; 32],
        auth_hook: A,
        config: UdpConfig,
        now: Timestamp,
    ) -> Self {
        let cookie_seed = zeroize::Zeroizing::new(cookie_seed);
        let rx_cap = config.max_plaintext_bytes();
        Self {
            server_keypair,
            psk,
            cookie_secret: CookieSecret::from_seed(&cookie_seed, now.as_micros()),
            ephemeral_rng: ServerEphemeralRng::new(&cookie_seed),
            auth_hook,
            registry: SessionRegistry::default(),
            pending: PendingHandshakeTable::new(&config, &cookie_seed),
            deferred_auth: None,
            global: ReassemblyLedger::new(config.reassembly_budget.max_global_reassembly_bytes),
            events: config.event_queue(config.max_sessions),
            config,
            outbound: OutboundDatagrams::default(),
            last_now: now,
            rx_scratch: zeroize::Zeroizing::new(Vec::with_capacity(rx_cap)),
        }
    }

    /// Public static X25519 identity key that clients pin when dialing this server.
    #[inline]
    #[must_use]
    pub const fn public_key(&self) -> UdpPublicKey {
        self.server_keypair.public_key()
    }

    /// Authenticated [`PeerId`] assigned to `session`, if connected.
    #[inline]
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.registry.sessions.get(&session)?.peer_id
    }

    /// Number of currently authenticated active sessions (0 prior to valid 3-way confirmation).
    #[inline]
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.registry.sessions.len()
    }

    /// Number of half-open handshakes awaiting 3-way `HandshakeConfirm` (excludes cached rejects).
    #[inline]
    #[must_use]
    pub fn pending_handshake_count(&self) -> usize {
        self.pending.count()
    }

    /// Current stateless cookie epoch (useful for tests & observability).
    #[inline]
    #[must_use]
    pub const fn cookie_epoch(&self) -> u64 {
        self.cookie_secret.epoch()
    }

    /// Feeds one received UDP datagram into the Sans-IO server state machine.
    pub fn receive_datagram(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        self.last_now = self.last_now.max(now);
        self.cookie_secret
            .maybe_rotate(now.as_micros(), self.config.cookie_rotation_us);
        self.pending.prune(now);
        if let Some(deferred) = &mut self.deferred_auth {
            deferred.prune_expired(
                now,
                self.config.handshake_timeout_us,
                &mut self.pending,
                &mut self.outbound,
            );
        }

        let Some(&tag) = data.first() else {
            return;
        };
        match tag {
            TAG_CLIENT_HELLO => self.handle_client_hello(from, data),
            TAG_CLIENT_CONNECT => self.handle_client_connect(from, data, now),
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

    fn handle_client_hello(&mut self, from: UdpPeerAddr, data: &[u8]) {
        let Ok(ClientHelloView {
            client_nonce,
            client_ephemeral_pk,
        }) = decode_client_hello(data)
        else {
            return;
        };
        let client_pk = UdpPublicKey::from_bytes(client_ephemeral_pk);
        let cookie_nonce = self
            .cookie_secret
            .derive_server_nonce(from, &client_nonce, &client_pk);
        let cookie =
            self.cookie_secret
                .compute_current(from, &client_nonce, &cookie_nonce, &client_pk);
        let challenge = encode_cookie_challenge(
            self.cookie_secret.epoch(),
            &client_nonce,
            &cookie_nonce,
            &cookie,
        );
        self.outbound.push_back(UdpDatagram {
            peer: from,
            payload: challenge,
        });
    }

    fn handle_client_connect(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        if !self.outbound.has_space() {
            return;
        }
        let Ok(view) = decode_client_connect(data) else {
            return;
        };
        let client_pk = UdpPublicKey::from_bytes(view.client_ephemeral_pk);
        if !self.cookie_secret.verify(
            view.epoch,
            from,
            &view.client_nonce,
            &view.server_nonce,
            &client_pk,
            &view.cookie,
        ) {
            return;
        }

        let ctx = HandshakeContext {
            epoch: view.epoch,
            client_nonce: view.client_nonce,
            cookie_nonce: view.server_nonce,
            cookie: view.cookie,
            client_ephemeral_pk: client_pk,
            server_static_pk: self.server_keypair.public_key(),
        };
        let hs_cid = ctx.hs_conn_id();
        // Filter replays of active/rejected handshakes, cache-hit resends, and table saturation
        // BEFORE performing any X25519 scalar multiplication.
        if self.registry.active_hs_ids.contains_key(&hs_cid)
            || self
                .deferred_auth
                .as_ref()
                .is_some_and(|d| d.contains_hs(hs_cid))
            || self
                .pending
                .resend(hs_cid, from, view.client_nonce, &mut self.outbound)
            || !self.pending.has_space(from)
        {
            return;
        }

        // Only perform X25519 DH after stateless cookie proof and pre-DH table filters pass.
        let Ok(dh_static) = self.server_keypair.diffie_hellman(&client_pk) else {
            return;
        };
        let hs_keys = HandshakeKeys::derive(&self.psk, &dh_static, &ctx);
        let mut auth_payload = zeroize::Zeroizing::new(view.ciphertext.to_vec());
        if hs_keys
            .decrypt_client_connect(view.aad, auth_payload.as_mut_slice(), &view.tag)
            .is_err()
        {
            return;
        }

        let mut base_transcript = HandshakeTranscript::new(&ctx);
        base_transcript.mix_client_connect(view.aad, view.ciphertext, &view.tag);
        let params = self.config.params().negotiate(view.params);

        // Draw a strictly fresh salt + single-use ephemeral X25519 keypair with explicit
        // `data_cid` collision guard, scrubbing the ephemeral private key immediately after DH
        // and binding the full `ServerAccept` wire message (including negotiated `params`) into
        // `SessionKeys`.
        let mut chosen = None;
        for _ in 0..8 {
            let (salt, server_ephemeral) = self.ephemeral_rng.next_handshake_ephemeral();
            let server_ephemeral_pk = server_ephemeral.public_key();
            let Ok(dh_ephemeral) = server_ephemeral.diffie_hellman(&client_pk) else {
                return;
            };
            drop(server_ephemeral);
            let Some((accept_packet, full_transcript)) = build_server_accept_packet(
                &hs_keys,
                &salt,
                &server_ephemeral_pk,
                &base_transcript,
                params,
            ) else {
                return;
            };
            let transcript_hash = full_transcript.digest();
            let candidate_keys =
                SessionKeys::derive(&self.psk, &dh_static, &dh_ephemeral, &transcript_hash);
            let cid = candidate_keys.conn_id();
            if !self.pending.contains(cid)
                && !self.registry.conn_id_to_session.contains_key(&cid)
                && !self
                    .deferred_auth
                    .as_ref()
                    .is_some_and(|d| d.contains_conn(cid))
            {
                chosen = Some((accept_packet, candidate_keys));
                break;
            }
        }
        let Some((accept_packet, data_keys)) = chosen else {
            return;
        };

        self.outbound.push_back(UdpDatagram {
            peer: from,
            payload: accept_packet.clone(),
        });
        self.pending.admit(PendingAccept {
            params,
            hs_conn_id: hs_cid,
            remote_addr: from,
            client_nonce: view.client_nonce,
            data_keys,
            auth_payload,
            accept_packet,
            created_at: now,
        });
    }

    fn handle_data(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        let Ok(conn_id) = read_u64_le(data, 1) else {
            return;
        };

        if let Some(&session_id) = self.registry.conn_id_to_session.get(&conn_id) {
            let outcome = if let Some(sess) = self.registry.sessions.get_mut(&session_id) {
                let outcome =
                    sess.receive_data_packet(from, data, now, &self.config, &mut self.global);
                if outcome.saw_handshake_confirm
                    && let Some(pid) = sess.peer_id
                {
                    sess.pending_auth_accept = Some(pid);
                    sess.flush(now, &self.config, &mut self.outbound, &mut self.events);
                }
                outcome
            } else {
                DataPacketOutcome::default()
            };
            self.finish_packet(session_id, outcome);
            return;
        }

        if self
            .deferred_auth
            .as_ref()
            .is_some_and(|d| d.contains_conn(conn_id))
        {
            return;
        }

        let mut rx_scratch = core::mem::take(&mut self.rx_scratch);
        let Some(Confirmed {
            pending,
            seq,
            frames,
        }) = self.pending.confirm(
            from,
            data,
            &self.config,
            &mut rx_scratch,
            &mut self.outbound,
        )
        else {
            crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
            self.rx_scratch = rx_scratch;
            return;
        };
        // Reserve both controls before admission, including a future terminal
        // for each live peer even under repeated churn without host polls.
        let deferred_len = self
            .deferred_auth
            .as_ref()
            .map_or(0, DeferredAuthQueue::len);
        let occupied = self.registry.sessions.len().saturating_add(deferred_len);
        let free = self
            .config
            .control_slots()
            .saturating_sub(self.events.control_len());
        let has_capacity =
            occupied < self.config.max_sessions && free.saturating_sub(occupied) >= 2;

        if self.deferred_auth.is_some() {
            drop(frames);
            crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
            self.rx_scratch = rx_scratch;
            if !has_capacity {
                self.pending
                    .reject(from, *pending, CODE_SERVER_FULL, now, &mut self.outbound);
                return;
            }
            if let Some(deferred) = &mut self.deferred_auth {
                deferred.stage(from, pending, seq, now);
            }
            return;
        }

        let auth = if !has_capacity {
            Err(CODE_SERVER_FULL)
        } else {
            self.auth_hook.authenticate(pending.auth_payload.as_slice())
        };
        let (peer_id, session_id) = match auth.and_then(|peer| {
            self.registry
                .allocate()
                .map(|id| (peer, id))
                .ok_or(CODE_SERVER_FULL)
        }) {
            Ok(pair) => pair,
            Err(code) => {
                drop(frames);
                crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
                self.rx_scratch = rx_scratch;
                self.pending
                    .reject(from, *pending, code, now, &mut self.outbound);
                return;
            }
        };
        self.admit_confirmed_session(from, *pending, seq, peer_id, session_id, Some(&frames), now);
        drop(frames);
        crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
        self.rx_scratch = rx_scratch;
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_confirmed_session(
        &mut self,
        from: UdpPeerAddr,
        pending: PendingAccept,
        seq: u64,
        peer_id: PeerId,
        session_id: SessionId,
        initial_frames: Option<&[InnerFrame<'_>]>,
        now: Timestamp,
    ) {
        let peer_addr = if self.config.allow_address_migration {
            from
        } else {
            pending.remote_addr
        };
        let mut state = UdpSessionState::new(
            session_id,
            pending.hs_conn_id,
            peer_addr,
            Some(peer_id),
            pending.data_keys,
            DataDirection::ServerToClient,
            DataDirection::ClientToServer,
            &self.config,
            pending.params,
            now,
        );
        if state.replay.accept(seq).is_err() {
            return;
        }

        state.last_rx_at = now;
        state.pending_auth_accept = Some(peer_id);

        let _ = self.events.push(TransportEvent::Connected {
            session: session_id,
            peer_id: Some(peer_id),
            capabilities: state.caps,
            limits: state.limits,
        });

        let mut outcome = DataPacketOutcome::default();
        if let Some(frames) = initial_frames {
            state.process_decoded_frames(frames, now, &mut outcome, &mut self.global);
        }
        state.flush(now, &self.config, &mut self.outbound, &mut self.events);
        self.registry.insert(state);
        self.finish_packet(session_id, outcome);
    }

    fn finish_packet(&mut self, session: SessionId, mut outcome: DataPacketOutcome) {
        let sessions = &mut self.registry.sessions;
        if let Err(sid) = outcome.admit_messages(&mut self.events, |id| {
            if let Some(sess) = sessions.get_mut(&id) {
                sess.record_drop();
            }
        }) {
            self.disconnect(sid, DisconnectReason::TransportFault(13));
        } else if let Some(reason) = outcome.remote_disconnect {
            self.remove_session(session, reason);
        }
    }

    fn remove_session(&mut self, session_id: SessionId, reason: DisconnectReason) {
        if self.registry.remove(session_id, &mut self.global) {
            let _ = self.events.push(TransportEvent::Disconnected {
                session: session_id,
                reason,
            });
        }
    }

    fn check_idle_timeouts(&mut self, now: Timestamp) {
        if self.config.idle_timeout_us == 0 {
            return;
        }
        let mut to_remove = Vec::new();
        for (&sid, sess) in &self.registry.sessions {
            if now.saturating_sub(sess.last_rx_at) >= self.config.idle_timeout_us {
                to_remove.push((sid, DisconnectReason::TimedOut));
            }
        }
        for (sid, reason) in to_remove {
            self.remove_session(sid, reason);
        }
    }
}

fn build_server_accept_packet(
    hs_keys: &HandshakeKeys,
    server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
    server_ephemeral_pk: &UdpPublicKey,
    base_transcript: &HandshakeTranscript,
    params: UdpTransportParams,
) -> Option<(Vec<u8>, HandshakeTranscript)> {
    let mut aad = [0u8; SERVER_ACCEPT_HEADER_BYTES];
    if let Some(t) = aad.first_mut() {
        *t = TAG_SERVER_ACCEPT;
    }
    if let Some(cid) = aad.get_mut(1..9) {
        cid.copy_from_slice(&hs_keys.hs_conn_id().to_le_bytes());
    }
    if let Some(salt) = aad.get_mut(9..9 + NONCE_ENTROPY_BYTES) {
        salt.copy_from_slice(server_session_salt);
    }
    if let Some(epk) = aad.get_mut(9 + NONCE_ENTROPY_BYTES..SERVER_ACCEPT_HEADER_BYTES) {
        epk.copy_from_slice(server_ephemeral_pk.as_bytes());
    }
    let mut ct = params.encode();
    let tag = hs_keys
        .encrypt_server_accept(
            server_session_salt,
            server_ephemeral_pk,
            base_transcript,
            &aad,
            &mut ct,
        )
        .ok()?;
    let mut full_transcript = base_transcript.clone();
    full_transcript.mix_server_accept(&aad, &ct, &tag);
    let mut pkt = Vec::with_capacity(SERVER_ACCEPT_HEADER_BYTES + ct.len() + AEAD_TAG_BYTES);
    pkt.extend_from_slice(&aad);
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&tag);
    Some((pkt, full_transcript))
}

impl<A: AuthHook> TransportDriver for UdpServerCore<A> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.last_now = self.last_now.max(now);
        self.cookie_secret
            .maybe_rotate(now.as_micros(), self.config.cookie_rotation_us);
        self.pending.prune(now);
        if let Some(deferred) = &mut self.deferred_auth {
            deferred.prune_expired(
                now,
                self.config.handshake_timeout_us,
                &mut self.pending,
                &mut self.outbound,
            );
        }
        self.check_idle_timeouts(now);
        if !self.outbound.blocked {
            self.flush(now);
        }

        let mut outcome = self.events.drain_with_budget(budget, events);
        for sess in self.registry.sessions.values() {
            if let Some(ts) = sess.next_wakeup(now, &self.config) {
                outcome.merge(PollOutcome {
                    next_wakeup: Some(ts),
                    has_pending_work: false,
                    blocked_event_min_bytes: None,
                });
            }
        }
        if let Some(expiry) = self.pending.next_expiry() {
            outcome.merge(PollOutcome {
                next_wakeup: Some(expiry),
                has_pending_work: false,
                blocked_event_min_bytes: None,
            });
        }
        if let Some(deferred) = &self.deferred_auth
            && let Some(expiry) = deferred.next_expiry(self.config.handshake_timeout_us)
        {
            outcome.merge(PollOutcome {
                next_wakeup: Some(expiry),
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
        let Some(sess) = self.registry.sessions.get_mut(&session) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        sess.try_send(message, &self.config, now)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.registry.sessions.get(&session).map(|s| s.caps)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.registry.sessions.get(&session).map(|s| s.limits)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.registry
            .sessions
            .get(&session)
            .map(|s| s.telemetry(now))
    }

    fn flush(&mut self, now: Timestamp) {
        for sess in self.registry.sessions.values_mut() {
            sess.flush(now, &self.config, &mut self.outbound, &mut self.events);
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if let Some(sess) = self.registry.sessions.get_mut(&session) {
            sess.send_close(reason, &mut self.outbound);
        }
        self.remove_session(session, reason);
    }
}

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
impl<A: AuthHook> crate::socket::sealed::Sealed for UdpServerCore<A> {
    socket_endpoint_methods!();
}

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
impl<A: AuthHook> crate::socket::UdpEndpoint for UdpServerCore<A> {}

impl<A: AuthHook> ServerTransport for UdpServerCore<A> {
    fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        UdpServerCore::peer_id(self, session)
    }

    fn active_session_count(&self) -> usize {
        UdpServerCore::active_session_count(self)
    }

    fn poll_auth_requests(&mut self, out: &mut Vec<PendingAuthRequest>) {
        if let Some(deferred) = &mut self.deferred_auth {
            out.extend(deferred.outgoing.drain(..));
        }
    }

    fn complete_auth(&mut self, id: PendingAuthId, result: Result<PeerId, u16>) {
        let Some(entry) = self.deferred_auth.as_mut().and_then(|d| d.take(id)) else {
            return;
        };
        let now = self.last_now.max(entry.created_at);
        match result {
            Ok(peer_id) => {
                let active = self.registry.sessions.len();
                let free = self
                    .config
                    .control_slots()
                    .saturating_sub(self.events.control_len());
                let Some(session_id) = (active < self.config.max_sessions
                    && free.saturating_sub(active) >= 2)
                    .then(|| self.registry.allocate())
                    .flatten()
                else {
                    self.pending.reject(
                        entry.from,
                        *entry.pending,
                        CODE_SERVER_FULL,
                        now,
                        &mut self.outbound,
                    );
                    return;
                };
                self.admit_confirmed_session(
                    entry.from,
                    *entry.pending,
                    entry.seq,
                    peer_id,
                    session_id,
                    None,
                    now,
                );
            }
            Err(code) => {
                self.pending
                    .reject(entry.from, *entry.pending, code, now, &mut self.outbound);
            }
        }
    }
}
#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::endpoint) fn connected_pair(
        cfg: UdpConfig,
    ) -> Result<
        (
            UdpServerCore<reelback_core::SequentialAuthHook>,
            UdpClientCore,
        ),
        WireError,
    > {
        let now = Timestamp::ZERO;
        let server_kp = UdpServerKeypair::from_secret_bytes([7; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([42; 32]);
        let server_addr = UdpPeerAddr::Virtual(1);
        let client_addr = UdpPeerAddr::Virtual(2);
        let mut server = UdpServerCore::new(
            server_kp,
            psk.clone(),
            [1; 32],
            reelback_core::SequentialAuthHook::default(),
            cfg.clone(),
            now,
        );
        let mut client =
            UdpClientCore::new(server_addr, server_pk, psk, [2; 32], Vec::new(), cfg, now)?;
        for _ in 0..3 {
            for packet in client.drain_outbound() {
                server.receive_datagram(client_addr, &packet.payload, now);
            }
            let _ = server.poll(now, &mut Vec::new(), PollBudget::default());
            for packet in server.drain_outbound() {
                client.receive_datagram(server_addr, &packet.payload, now);
            }
            let _ = client.poll(now, &mut Vec::new(), PollBudget::default());
        }
        Ok((server, client))
    }
    #[test]
    fn largest_admitted_message_survives_downshift_to_minimum_mtu() -> Result<(), WireError> {
        let mut cfg = UdpConfig {
            max_reliable_message: 128 * 1024 * 1024,
            ..Default::default()
        };
        cfg.reliable.max_queued_bytes = cfg.max_reliable_message;
        cfg.reassembly_budget.max_reliable_message_bytes = cfg.max_reliable_message;
        cfg.reassembly_budget.max_per_peer_reassembly_bytes =
            cfg.reassembly_budget.max_global_reassembly_bytes;
        let initial = cfg.payload_limits();
        assert_eq!(
            initial.max_reliable_message,
            max_refragmentable_message_bytes(MIN_PMTU_PAYLOAD)
        );
        let (mut server, client) = connected_pair(cfg)?;
        assert_eq!(client.payload_limits(client.session_id()), Some(initial));
        let sess = server
            .registry
            .sessions
            .values_mut()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        let mut events = Vec::new();
        sess.reliable[1]
            .tx
            .enqueue(OutboundMessage::reliable_bulk(
                alloc::vec![42; initial.max_reliable_message],
            ))
            .map_err(|_| WireError::OutOfBounds)?;
        assert!(
            sess.apply_blackhole_mtu_shrink(UdpTransportParams::MIN_DATAGRAM, &mut server.events)
        );
        let tightened = sess.limits;
        assert_eq!(tightened.preferred_bulk_chunk, MIN_PMTU_PAYLOAD);
        assert_eq!(tightened.max_reliable_message, initial.max_reliable_message);
        assert!(sess.reliable[1].tx.has_backlog());
        assert_eq!(
            sess.limits.max_reliable_message,
            tightened.max_reliable_message
        );
        let _ = server.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        assert!(
            matches!(events.pop(),Some(TransportEvent::PayloadLimitsChanged{limits,..}) if limits==tightened)
        );
        Ok(())
    }
    #[test]
    fn client_auth_rejection_sends_only_disconnect_frames() -> Result<(), WireError> {
        let client_addr = UdpPeerAddr::Virtual(2);
        let cfg = UdpConfig::default();
        let (mut server, mut client) = connected_pair(cfg.clone())?;
        let session = client.session_id();
        let reason = DisconnectReason::AuthRejected(409);
        client.disconnect(session, reason);
        assert_eq!(
            {
                let mut events = Vec::new();
                let _ = client.poll(Timestamp::ZERO, &mut events, PollBudget::default());
                events.pop()
            },
            Some(TransportEvent::Disconnected { session, reason })
        );
        let packets = client.drain_outbound();
        assert_eq!(packets.len(), 3);
        let peer = server
            .registry
            .sessions
            .values_mut()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        for packet in packets {
            assert!(
                peer.decrypt_into_scratch(client_addr, &packet.payload, &cfg)
                    .is_some()
            );
            let mut frames = Vec::new();
            crate::wire::decode_inner_frames_bounded(&peer.rx_scratch, 1, &mut frames)?;
            assert!(matches!(frames.as_slice(), [InnerFrame::Disconnect(409)]));
        }
        Ok(())
    }

    fn connect_second(
        server: &mut UdpServerCore<reelback_core::SequentialAuthHook>,
        cfg: UdpConfig,
    ) -> Result<UdpClientCore, WireError> {
        let now = Timestamp::ZERO;
        let mut second = UdpClientCore::new(
            UdpPeerAddr::Virtual(1),
            server.public_key(),
            UdpPsk::new([42; 32]),
            [3; 32],
            Vec::new(),
            cfg,
            now,
        )?;
        for _ in 0..3 {
            for d in second.drain_outbound() {
                server.receive_datagram(UdpPeerAddr::Virtual(3), &d.payload, now);
            }
            for d in server.drain_outbound() {
                second.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
            }
        }
        assert_eq!(server.active_session_count(), 2);
        Ok(second)
    }

    #[test]
    fn fast_flood_is_bounded_and_charges_evictions_under_zero_host_budget() -> Result<(), WireError>
    {
        let cfg = UdpConfig {
            max_pending_events: 4,
            max_sessions: 1,
            ..Default::default()
        };
        let (mut server, mut client) = connected_pair(cfg)?;
        let now = Timestamp::ZERO;
        let sid = *server
            .registry
            .sessions
            .keys()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        let mut events = Vec::new();
        for i in 0..64 {
            assert!(
                client
                    .try_send(
                        client.session_id(),
                        OutboundMessage::fast_input(alloc::vec![i], None),
                        now
                    )
                    .is_ok()
            );
            client.flush(now);
            for d in client.drain_outbound() {
                server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
            }
            let out = server.poll(
                now,
                &mut events,
                PollBudget {
                    max_events: 0,
                    max_bytes: 0,
                },
            );
            assert!(out.has_pending_work && events.is_empty());
            assert!(server.events.len() <= server.config.max_pending_events);
        }
        #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
        assert!(crate::socket::sealed::Sealed::is_ingress_saturated(&server));
        assert_eq!(
            server.telemetry(sid, now).map(|t| t.application_drops),
            Some(60)
        );
        let _ = server.poll(now, &mut events, PollBudget::default());
        assert_eq!(events.len(), 4);
        assert!(matches!(events.first(), Some(TransportEvent::Message(m)) if m.payload == [60]));
        Ok(())
    }

    #[test]
    fn reliable_overflow_releases_reassembly_and_closes_only_the_sender() -> Result<(), WireError> {
        let mut cfg = UdpConfig {
            max_pending_events: 4,
            max_sessions: 2,
            ..Default::default()
        };
        cfg.congestion.enabled = false;
        let (mut server, mut first) = connected_pair(cfg.clone())?;
        let sid = *server
            .registry
            .sessions
            .keys()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        let mut second = connect_second(&mut server, cfg)?;
        let now = Timestamp::ZERO;
        let mut events = Vec::new();
        let _ = server.poll(now, &mut events, PollBudget::default());
        let other = events.pop().ok_or(WireError::OutOfBounds)?.session_id();
        assert_ne!(sid, other);
        assert!(
            first
                .try_send(
                    first.session_id(),
                    OutboundMessage::reliable_bulk(alloc::vec![1;2048]),
                    now
                )
                .is_ok()
        );
        first.flush(now);
        let part = first.pop_outbound().ok_or(WireError::OutOfBounds)?;
        server.receive_datagram(UdpPeerAddr::Virtual(2), &part.payload, now);
        first.drain_outbound();
        assert!(server.global.used() > 0);
        for (client, addr, count) in [(&mut first, 2, 3), (&mut second, 3, 1)] {
            for _ in 0..count {
                assert!(
                    client
                        .try_send(
                            client.session_id(),
                            OutboundMessage::reliable_ordered(alloc::vec![addr]),
                            now
                        )
                        .is_ok()
                );
            }
            client.flush(now);
            for d in client.drain_outbound() {
                server.receive_datagram(UdpPeerAddr::Virtual(addr.into()), &d.payload, now);
            }
        }
        assert_eq!(server.global.used(), 0);
        assert_eq!(server.active_session_count(), 1);
        assert!(server.capabilities(other).is_some());
        let _ = server.poll(now, &mut events, PollBudget::default());
        assert!(
            matches!(events.as_slice(), [TransportEvent::Message(a), TransportEvent::Message(b),
            TransportEvent::Disconnected{session, reason: DisconnectReason::TransportFault(13)}, TransportEvent::Message(c)]
            if a.session == sid && b.session == sid && *session == sid && c.session == other)
        );
        for d in server.drain_outbound() {
            if d.peer == UdpPeerAddr::Virtual(2) {
                first.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
            }
        }
        events.clear();
        let _ = first.poll(now, &mut events, PollBudget::default());
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::RemoteClose(13),
                ..
            }]
        ));
        Ok(())
    }

    #[test]
    fn full_reliable_ingress_coalesces_udp_limits_without_deferral() -> Result<(), WireError> {
        let (mut server, mut client) = connected_pair(UdpConfig {
            max_pending_events: 1,
            ..Default::default()
        })?;
        let now = Timestamp::ZERO;
        assert!(
            client
                .try_send(
                    client.session_id(),
                    OutboundMessage::reliable_bulk(alloc::vec![1]),
                    now
                )
                .is_ok()
        );
        client.flush(now);
        for d in client.drain_outbound() {
            server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
        }
        let sess = server
            .registry
            .sessions
            .values_mut()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        assert!(sess.apply_blackhole_mtu_shrink(1024, &mut server.events));
        assert_eq!(server.events.len(), 2);
        assert_eq!(server.events.data_len(), 1);
        assert!(sess.apply_blackhole_mtu_shrink(576, &mut server.events));
        let latest = sess.limits;
        let mut events = Vec::new();
        let result = server.poll(
            now,
            &mut events,
            PollBudget {
                max_events: 1,
                ..PollBudget::default()
            },
        );
        assert!(result.has_pending_work);
        assert!(matches!(events.as_slice(), [TransportEvent::Message(_)]));
        #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
        assert!(!crate::socket::sealed::Sealed::is_ingress_saturated(
            &server
        ));
        events.clear();
        let result = server.poll(now, &mut events, PollBudget::default());
        assert!(!result.has_pending_work);
        assert!(
            matches!(events.as_slice(), [TransportEvent::PayloadLimitsChanged {limits, ..}] if *limits == latest)
        );
        assert_eq!(server.active_session_count(), 1);
        Ok(())
    }

    #[test]
    fn server_shares_one_reassembly_cap_across_sessions_and_lanes() -> Result<(), WireError> {
        let mut cfg = UdpConfig {
            max_messages_per_packet: 1,
            max_reliable_message: 2048,
            ..Default::default()
        };
        let charge = 2048 + 128 + (2048 / 64 + 3) * 64;
        cfg.reassembly_budget.max_global_reassembly_bytes = charge;
        let (mut server, mut first) = connected_pair(cfg.clone())?;
        let now = Timestamp::ZERO;
        let mut second = connect_second(&mut server, cfg)?;
        let start = |client: &mut UdpClientCore, msg| -> Result<_, WireError> {
            client
                .try_send(client.session_id(), msg, now)
                .map_err(|_| WireError::OutOfBounds)?;
            client.flush(now);
            client.pop_outbound().ok_or(WireError::OutOfBounds)
        };
        let a = start(
            &mut first,
            OutboundMessage::reliable_bulk(alloc::vec![1;2048]),
        )?;
        let b = start(
            &mut second,
            OutboundMessage::reliable_ordered(alloc::vec![2;2048]),
        )?;
        server.receive_datagram(UdpPeerAddr::Virtual(2), &a.payload, now);
        assert_eq!(server.global.used(), charge);
        server.receive_datagram(UdpPeerAddr::Virtual(3), &b.payload, now);
        assert_eq!(server.global.used(), charge);
        let id = *server
            .registry
            .sessions
            .keys()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        server.disconnect(id, DisconnectReason::LocalClose(0));
        assert_eq!(server.global.used(), 0);
        let later = Timestamp::from_millis(200);
        second.drain_outbound();
        second.flush(later);
        for d in second.drain_outbound() {
            server.receive_datagram(UdpPeerAddr::Virtual(3), &d.payload, later);
        }
        assert_eq!(server.global.used(), 0);
        let mut events = Vec::new();
        let _ = server.poll(later, &mut events, PollBudget::default());
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev,TransportEvent::Message(m) if m.payload==[2;2048]))
        );
        Ok(())
    }

    #[test]
    fn full_ciphertext_queue_does_not_allocate_a_pending_accept() -> Result<(), WireError> {
        let cfg = UdpConfig::default();
        let now = Timestamp::ZERO;
        let server_kp = UdpServerKeypair::from_secret_bytes([7; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([42; 32]);
        let from = UdpPeerAddr::Virtual(2);
        let to = UdpPeerAddr::Virtual(1);
        let mut server = UdpServerCore::new(
            server_kp,
            psk.clone(),
            [1; 32],
            reelback_core::SequentialAuthHook::default(),
            cfg.clone(),
            now,
        );
        let mut client = UdpClientCore::new(to, server_pk, psk, [2; 32], Vec::new(), cfg, now)?;
        let hello = client.pop_outbound().ok_or(WireError::OutOfBounds)?;
        server.receive_datagram(from, &hello.payload, now);
        let cookie = server.pop_outbound().ok_or(WireError::OutOfBounds)?;
        client.receive_datagram(to, &cookie.payload, now);
        let connect = client.pop_outbound().ok_or(WireError::OutOfBounds)?;
        server.outbound.slot_limit = Some(1);
        server.receive_datagram(from, &hello.payload, now);
        server.receive_datagram(from, &connect.payload, now);
        assert_eq!(server.pending_handshake_count(), 0);
        server.pop_outbound();
        server.receive_datagram(from, &connect.payload, now);
        assert_eq!(server.pending_handshake_count(), 1);
        let accept = server.pop_outbound().ok_or(WireError::OutOfBounds)?;
        server.receive_datagram(from, &connect.payload, now);
        assert_eq!(server.pop_outbound(), Some(accept));
        assert_eq!(server.pending_handshake_count(), 1);
        Ok(())
    }

    #[test]
    fn rx_scratch_is_scrubbed_after_handshake_and_data_packets() -> Result<(), WireError> {
        let cfg = UdpConfig::default();
        let (mut server, mut client) = connected_pair(cfg)?;
        let now = Timestamp::from_millis(10);
        // Server handshake scratch MUST be empty after HandshakeConfirm completed.
        assert!(server.rx_scratch.is_empty());
        assert!(
            client
                .try_send(
                    client.session_id(),
                    OutboundMessage::fast_input(b"classified-gameplay-payload".to_vec(), None),
                    now,
                )
                .is_ok()
        );
        client.flush(now);
        for d in client.drain_outbound() {
            server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
        }
        let sess = server
            .registry
            .sessions
            .values()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        assert!(sess.rx_scratch.is_empty());
        assert!(sess.rx_scratch.capacity() > 0);
        Ok(())
    }

    #[test]
    fn latest_snapshot_flood_sheds_without_starving_fast_inputs() -> Result<(), WireError> {
        let cfg = UdpConfig {
            max_fast_queued_messages: 4,
            max_fast_queued_bytes: 128,
            ..Default::default()
        };
        let (mut server, mut client) = connected_pair(cfg)?;
        let now = Timestamp::from_millis(10);
        let sid = client.session_id();
        // Saturate with 16 replaceable snapshots -> older snapshots coalesce/shed cleanly!
        for i in 0..16u8 {
            assert!(
                TransportDriver::try_send(
                    &mut client,
                    sid,
                    OutboundMessage::fast_snapshot(alloc::vec![i; 16], None),
                    now,
                )
                .is_ok()
            );
        }
        // Now push 4 UnreliableFast inputs -> ALL 4 MUST succeed by evicting stale snapshots!
        for i in 0..4u8 {
            assert!(
                TransportDriver::try_send(
                    &mut client,
                    sid,
                    OutboundMessage::fast_input(alloc::vec![0xA0 + i; 8], None),
                    now,
                )
                .is_ok()
            );
        }
        // Another snapshot while fast_tx fills the cap sheds cleanly (Ok(())) with application_drops!
        assert!(
            TransportDriver::try_send(
                &mut client,
                sid,
                OutboundMessage::fast_snapshot(alloc::vec![0xFF; 8], None),
                now,
            )
            .is_ok()
        );
        let tel = TransportDriver::telemetry(&client, sid, now).ok_or(WireError::OutOfBounds)?;
        assert_eq!(tel.lanes[0].queued_messages, 4);
        assert_eq!(tel.lanes[1].queued_messages, 0);
        assert!(tel.application_drops >= 17);

        // Flush and verify all 4 fast inputs arrive intact at server!
        TransportDriver::flush(&mut client, now);
        for d in client.drain_outbound() {
            server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
        }
        let mut events = Vec::new();
        let _ = server.poll(now, &mut events, PollBudget::default());
        let fast_payloads: Vec<u8> = events
            .iter()
            .filter_map(|e| match e {
                TransportEvent::Message(m) if m.lane == Lane::UnreliableFast => {
                    m.payload.first().copied()
                }
                _ => None,
            })
            .collect();
        assert_eq!(fast_payloads, alloc::vec![0xA0, 0xA1, 0xA2, 0xA3]);
        Ok(())
    }

    #[test]
    fn reliable_ordered_and_gameplay_lanes_have_zero_head_of_line_blocking() -> Result<(), WireError>
    {
        let mut cfg = UdpConfig::default();
        cfg.congestion.enabled = false;
        let (mut server, mut client) = connected_pair(cfg)?;
        let now = Timestamp::from_millis(10);
        let c_sid = client.session_id();
        // Send structural ordered #1 (will be dropped in transit!), then #2 on ReliableOrdered.
        assert!(
            TransportDriver::try_send(
                &mut client,
                c_sid,
                OutboundMessage::reliable_ordered(b"struct-1".to_vec()),
                now,
            )
            .is_ok()
        );
        TransportDriver::flush(&mut client, now);
        let dropped_struct_1 = client.drain_outbound();
        assert!(!dropped_struct_1.is_empty()); // Dropped on wire!

        // Send structural #2 AND gameplay #1 on ReliableOrderedGameplay.
        assert!(
            TransportDriver::try_send(
                &mut client,
                c_sid,
                OutboundMessage::reliable_ordered(b"struct-2".to_vec()),
                now,
            )
            .is_ok()
        );
        assert!(
            TransportDriver::try_send(
                &mut client,
                c_sid,
                OutboundMessage::reliable_gameplay(b"rpc-1".to_vec()),
                now,
            )
            .is_ok()
        );
        TransportDriver::flush(&mut client, now);
        for d in client.drain_outbound() {
            server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
        }
        let mut s_evs = Vec::new();
        let _ = server.poll(now, &mut s_evs, PollBudget::default());
        // Gameplay RPC MUST deliver immediately even though ReliableOrdered is blocked waiting on struct-1!
        assert!(s_evs.iter().any(|e| matches!(
            e,
            TransportEvent::Message(m)
                if m.lane == Lane::ReliableOrderedGameplay && m.payload == b"rpc-1"
        )));
        assert!(!s_evs.iter().any(|e| matches!(
            e,
            TransportEvent::Message(m)
                if m.lane == Lane::ReliableOrdered && m.payload == b"struct-2"
        )));

        // Re-deliver struct-1 -> both struct-1 and struct-2 now deliver in order!
        for d in dropped_struct_1 {
            server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
        }
        s_evs.clear();
        let _ = server.poll(now, &mut s_evs, PollBudget::default());
        let ordered: Vec<&[u8]> = s_evs
            .iter()
            .filter_map(|e| match e {
                TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered => {
                    Some(m.payload.as_slice())
                }
                _ => None,
            })
            .collect();
        assert_eq!(ordered, alloc::vec![&b"struct-1"[..], &b"struct-2"[..]]);
        Ok(())
    }

    #[test]
    fn telemetry_reports_real_packet_loss_ppm_on_dropped_datagrams() -> Result<(), WireError> {
        let cfg = UdpConfig::default();
        let (mut server, mut client) = connected_pair(cfg)?;
        let c_sid = client.session_id();
        let s_sid = *server
            .registry
            .sessions
            .keys()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        let mut now = Timestamp::from_millis(10);
        // Send 20 packets, dropping every 4th packet (25% loss).
        for i in 0..20u8 {
            now = now.saturating_add_micros(5_000);
            assert!(
                TransportDriver::try_send(
                    &mut client,
                    c_sid,
                    OutboundMessage::fast_input(alloc::vec![i], None),
                    now,
                )
                .is_ok()
            );
            TransportDriver::flush(&mut client, now);
            for d in client.drain_outbound() {
                if i % 4 != 1 {
                    server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
                }
            }
        }
        let tel = server.telemetry(s_sid, now).ok_or(WireError::OutOfBounds)?;
        let loss = tel.packet_loss_ppm.ok_or(WireError::OutOfBounds)?;
        assert!(
            (150_000..=400_000).contains(&loss),
            "unexpected loss ppm: {loss}"
        );
        Ok(())
    }

    #[test]
    fn deferred_auth_accept_reject_and_client_server_transport_contracts() -> Result<(), WireError>
    {
        use reelback_core::{ClientTransport, ClientTransportEvent};
        let cfg = UdpConfig::default();
        let now = Timestamp::from_millis(10);
        let server_kp = UdpServerKeypair::from_secret_bytes([7; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([42; 32]);
        let server_addr = UdpPeerAddr::Virtual(1);
        let mut server =
            UdpServerCore::new_deferred_auth(server_kp, psk.clone(), [1; 32], cfg.clone(), now);

        let mut ok_client = UdpClientCore::new(
            server_addr,
            server_pk,
            psk.clone(),
            [2; 32],
            b"good-ticket".to_vec(),
            cfg.clone(),
            now,
        )?;
        let mut bad_client = UdpClientCore::new(
            server_addr,
            server_pk,
            psk,
            [3; 32],
            b"bad-ticket".to_vec(),
            cfg,
            now,
        )?;

        let pump = |server: &mut UdpServerCore<DeferredAuthHook>,
                    cli: &mut UdpClientCore,
                    addr: UdpPeerAddr| {
            for d in cli.drain_outbound() {
                server.receive_datagram(addr, &d.payload, now);
            }
            for d in server.drain_outbound() {
                if d.peer == addr {
                    cli.receive_datagram(server_addr, &d.payload, now);
                }
            }
        };
        for _ in 0..3 {
            pump(&mut server, &mut ok_client, UdpPeerAddr::Virtual(2));
            pump(&mut server, &mut bad_client, UdpPeerAddr::Virtual(3));
        }

        // Neither peer is admitted until host resolves deferred auth!
        assert_eq!(server.active_session_count(), 0);
        let mut reqs = Vec::new();
        server.poll_auth_requests(&mut reqs);
        assert_eq!(reqs.len(), 2);
        for req in reqs {
            if req.payload == b"good-ticket" {
                server.complete_auth(req.id, Ok(PeerId(77)));
            } else {
                server.complete_auth(req.id, Err(403));
            }
        }
        assert_eq!(server.active_session_count(), 1);

        // Pump AuthAccept / AuthReject packets back to both clients.
        for d in server.drain_outbound() {
            if d.peer == UdpPeerAddr::Virtual(2) {
                ok_client.receive_datagram(server_addr, &d.payload, now);
            } else if d.peer == UdpPeerAddr::Virtual(3) {
                bad_client.receive_datagram(server_addr, &d.payload, now);
            }
        }

        let mut s_evs = Vec::new();
        let _ = server.poll(now, &mut s_evs, PollBudget::default());
        let ok_sid = match s_evs.as_slice() {
            [
                TransportEvent::Connected {
                    session,
                    peer_id: Some(PeerId(77)),
                    ..
                },
            ] => *session,
            other => panic!("expected connected peer 77, got {other:?}"),
        };
        assert_eq!(ServerTransport::peer_id(&server, ok_sid), Some(PeerId(77)));

        let mut ok_evs = Vec::new();
        let _ = ok_client.poll_client(now, &mut ok_evs, PollBudget::default());
        assert!(matches!(
            ok_evs.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));

        let mut bad_evs = Vec::new();
        let _ = bad_client.poll_client(now, &mut bad_evs, PollBudget::default());
        assert_eq!(
            bad_evs,
            alloc::vec![ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(403)
            }]
        );
        Ok(())
    }
}
