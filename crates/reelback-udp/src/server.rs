//! Server routing, authentication and session lifecycle.
use super::handshake_table::{Confirmed, PendingAccept, PendingHandshakeTable};
use super::*;
use reelback_core::{Payload, PendingAuthId, PendingAuthRequest, ServerTransport};

/// Default timeout for staged deferred authentication requests when `handshake_timeout_us == 0`,
/// preventing abandoned half-open auth entries from pinning session capacity indefinitely.
const DEFAULT_DEFERRED_AUTH_TIMEOUT_US: u64 = 5_000_000;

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
    host_key: UdpPeerAddr,
    pending: Box<PendingAccept>,
    /// Sequence number of the initial `HandshakeConfirm` that staged deferred auth (used for
    /// Karn's-rule RTT seeding, independent of subsequent liveness retries while auth is pending).
    initial_confirm_seq: u64,
    /// Highest authenticated `ClientToServer` sequence seen prior to session admission (used as
    /// the replay/loss baseline so post-admission traffic reports zero phantom gaps).
    seq: u64,
    /// Next unused `ServerToClient` AEAD packet sequence number so `INNER_AUTH_PENDING` progress
    /// packets never reuse a nonce with subsequent `AuthAccept` / `AuthReject` / `ServerFull` /
    /// `AuthTimeout` packets.
    server_tx_seq: u64,
    created_at: Timestamp,
}

#[derive(Default)]
struct DeferredAuthQueue {
    next_id: u64,
    by_id: BTreeMap<PendingAuthId, DeferredPendingAuth>,
    by_conn_id: BTreeMap<u64, PendingAuthId>,
    by_hs_id: BTreeMap<u64, PendingAuthId>,
    by_host: BTreeMap<UdpPeerAddr, usize>,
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

    fn host_count(&self, addr: UdpPeerAddr) -> usize {
        let key = super::handshake_table::host_key(addr);
        self.by_host.get(&key).copied().unwrap_or(0)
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
        outbound: &mut OutboundDatagrams,
    ) -> PendingAuthId {
        let id = self.alloc_id();
        let conn_id = pending.data_keys.conn_id();
        let hs_id = pending.hs_conn_id;
        let host_key = super::handshake_table::host_key(from);
        let payload = Payload::copy_from_slice(pending.auth_payload.as_slice());
        let mut server_tx_seq = 1u64;
        let mut pt = [crate::wire::INNER_AUTH_PENDING];
        if outbound.has_space()
            && let Some(pkt) = encrypt_small_data_packet(
                &pending.data_keys,
                DataDirection::ServerToClient,
                server_tx_seq,
                &mut pt,
            )
        {
            outbound.push_back(UdpDatagram {
                peer: from,
                payload: pkt,
            });
            server_tx_seq = server_tx_seq.saturating_add(1);
        }
        self.by_conn_id.insert(conn_id, id);
        self.by_hs_id.insert(hs_id, id);
        *self.by_host.entry(host_key).or_default() += 1;
        self.by_id.insert(
            id,
            DeferredPendingAuth {
                from,
                host_key,
                pending,
                initial_confirm_seq: seq,
                seq,
                server_tx_seq,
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
        if let Some(count) = self.by_host.get_mut(&entry.host_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.by_host.remove(&entry.host_key);
            }
        }
        Some(entry)
    }

    /// Processes an authenticated `TAG_DATA` packet arriving for a peer still awaiting deferred
    /// authentication: cancels the pending request immediately if the client sent
    /// `InnerFrame::Disconnect`, advances `entry.seq` on any authenticated packet so admission
    /// starts cleanly without phantom gaps, enforces combined per-host quota across NAT migration,
    /// and echoes `INNER_AUTH_PENDING` on retried `HandshakeConfirm` packets.
    #[allow(clippy::too_many_arguments)]
    fn handle_data_packet(
        &mut self,
        conn_id: u64,
        from: UdpPeerAddr,
        data: &[u8],
        config: &UdpConfig,
        pending_table: &PendingHandshakeTable,
        outbound: &mut OutboundDatagrams,
        rx_scratch: &mut zeroize::Zeroizing<Vec<u8>>,
    ) {
        if !(DATA_OVERHEAD_BYTES..=config.max_wire_data_bytes()).contains(&data.len()) {
            return;
        }
        let Ok(seq) = read_u64_le(data, 9) else {
            return;
        };
        let Some(&id) = self.by_conn_id.get(&conn_id) else {
            return;
        };
        let Some(entry) = self.by_id.get_mut(&id) else {
            return;
        };
        if seq <= entry.seq
            || (!config.allow_address_migration && from != entry.from)
            || data.len() > usize::from(entry.pending.params.max_datagram_bytes)
        {
            return;
        }
        let end = data.len() - AEAD_TAG_BYTES;
        let (Ok(tag), Some(aad), Some(ct)) = (
            read_array::<AEAD_TAG_BYTES>(data, end),
            data.get(..DATA_HEADER_BYTES),
            data.get(DATA_HEADER_BYTES..end),
        ) else {
            return;
        };
        crate::crypto::scrub_vec_preserve_capacity(rx_scratch);
        rx_scratch.extend_from_slice(ct);
        if entry
            .pending
            .data_keys
            .decrypt_in_place_detached(
                DataDirection::ClientToServer,
                seq,
                aad,
                rx_scratch.as_mut_slice(),
                &tag,
            )
            .is_err()
        {
            return;
        }
        let mut frames = Vec::new();
        if decode_inner_frames_bounded(
            rx_scratch.as_slice(),
            usize::from(entry.pending.params.max_messages_per_packet),
            &mut frames,
        )
        .is_err()
        {
            return;
        }
        let saw_disconnect = frames
            .iter()
            .any(|f| matches!(f, InnerFrame::Disconnect(_)));
        let saw_confirm = frames
            .iter()
            .any(|f| matches!(f, InnerFrame::HandshakeConfirm));
        drop(frames);
        if saw_disconnect {
            let _ = self.take(id);
            self.outgoing.retain(|req| req.id != id);
            return;
        }

        let old_hk = entry.host_key;
        let new_hk = super::handshake_table::host_key(from);
        let migrated_host = config.allow_address_migration && new_hk != old_hk;
        let can_migrate_host = if migrated_host {
            let target_used = pending_table
                .host_count(from)
                .saturating_add(self.by_host.get(&new_hk).copied().unwrap_or(0));
            target_used < pending_table.per_host_limit()
        } else {
            true
        };

        let Some(entry) = self.by_id.get_mut(&id) else {
            return;
        };
        entry.seq = seq;
        if config.allow_address_migration && can_migrate_host {
            entry.from = from;
            if migrated_host {
                entry.host_key = new_hk;
                if let Some(count) = self.by_host.get_mut(&old_hk) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.by_host.remove(&old_hk);
                    }
                }
                *self.by_host.entry(new_hk).or_default() += 1;
            }
        }
        if saw_confirm
            && outbound.has_space()
            && entry.server_tx_seq < u64::MAX
            && let Some(pkt) = encrypt_small_data_packet(
                &entry.pending.data_keys,
                DataDirection::ServerToClient,
                entry.server_tx_seq,
                &mut [crate::wire::INNER_AUTH_PENDING],
            )
        {
            outbound.push_back(UdpDatagram {
                peer: entry.from,
                payload: pkt,
            });
            entry.server_tx_seq = entry.server_tx_seq.saturating_add(1);
        }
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
                pending_table.reject_timeout(
                    item.from,
                    *item.pending,
                    item.server_tx_seq,
                    now,
                    outbound,
                );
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

    #[inline]
    const fn deferred_timeout_us(&self) -> u64 {
        if self.config.handshake_timeout_us == 0 {
            DEFAULT_DEFERRED_AUTH_TIMEOUT_US
        } else {
            self.config.handshake_timeout_us
        }
    }

    #[inline]
    fn deferred_host_count(&self, from: UdpPeerAddr) -> usize {
        self.deferred_auth
            .as_ref()
            .map_or(0, |deferred| deferred.host_count(from))
    }

    /// Feeds one received UDP datagram into the Sans-IO server state machine.
    pub fn receive_datagram(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        self.last_now = self.last_now.max(now);
        self.cookie_secret
            .maybe_rotate(now.as_micros(), self.config.cookie_rotation_us);
        self.pending.prune(now);
        let deferred_timeout = self.deferred_timeout_us();
        if let Some(deferred) = &mut self.deferred_auth {
            deferred.prune_expired(now, deferred_timeout, &mut self.pending, &mut self.outbound);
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
        // Filter replays of active/rejected handshakes, cache-hit resends, per-host deferred
        // quotas, and table saturation BEFORE performing any X25519 scalar multiplication.
        let deferred_for_host = self.deferred_host_count(from);
        let per_host_limit = self.pending.per_host_limit();
        if self.registry.active_hs_ids.contains_key(&hs_cid)
            || self
                .deferred_auth
                .as_ref()
                .is_some_and(|d| d.contains_hs(hs_cid))
            || self
                .pending
                .resend(hs_cid, from, view.client_nonce, &mut self.outbound)
            || deferred_for_host >= per_host_limit
        {
            return;
        }
        while deferred_for_host > 0
            && self
                .pending
                .host_count(from)
                .saturating_add(deferred_for_host)
                >= per_host_limit
        {
            if !self.pending.evict_oldest_rejected_for_host(from) {
                return;
            }
        }
        if !self.pending.has_space(from) {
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
            accept_resends: 0,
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

        if let Some(deferred) = &mut self.deferred_auth
            && deferred.contains_conn(conn_id)
        {
            let mut rx_scratch = core::mem::take(&mut self.rx_scratch);
            deferred.handle_data_packet(
                conn_id,
                from,
                data,
                &self.config,
                &self.pending,
                &mut self.outbound,
                &mut rx_scratch,
            );
            crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
            self.rx_scratch = rx_scratch;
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
        // Reserve full control slots before admission: 1 future terminal per active peer,
        // 2 (`Connected` + terminal) per already-staged deferred peer, and 2 for this new peer.
        let active_len = self.registry.sessions.len();
        let deferred_len = self
            .deferred_auth
            .as_ref()
            .map_or(0, DeferredAuthQueue::len);
        let occupied = active_len.saturating_add(deferred_len);
        let free = self
            .config
            .control_slots()
            .saturating_sub(self.events.control_len());
        let required_control = active_len
            .saturating_add(deferred_len.saturating_mul(2))
            .saturating_add(2);
        let has_capacity = occupied < self.config.max_sessions && free >= required_control;

        if self.deferred_auth.is_some() {
            drop(frames);
            crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
            self.rx_scratch = rx_scratch;
            // Combined host quota check across remaining pending + deferred (handles NAT migration),
            // reclaiming stale cached rejects for this host before rejecting a legitimate dial.
            let deferred_host = self.deferred_host_count(from);
            let per_host_limit = self.pending.per_host_limit();
            while deferred_host < per_host_limit
                && self.pending.host_count(from).saturating_add(deferred_host) >= per_host_limit
            {
                if !self.pending.evict_oldest_rejected_for_host(from) {
                    break;
                }
            }
            let host_has_quota =
                self.pending.host_count(from).saturating_add(deferred_host) < per_host_limit;
            if !has_capacity || !host_has_quota {
                self.pending
                    .reject_full(from, *pending, 1, now, &mut self.outbound);
                return;
            }
            if let Some(deferred) = &mut self.deferred_auth {
                deferred.stage(from, pending, seq, now, &mut self.outbound);
            }
            return;
        }

        if !has_capacity {
            drop(frames);
            crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
            self.rx_scratch = rx_scratch;
            self.pending
                .reject_full(from, *pending, 1, now, &mut self.outbound);
            return;
        }
        let peer_id = match self.auth_hook.authenticate(pending.auth_payload.as_slice()) {
            Ok(peer) => peer,
            Err(code) => {
                drop(frames);
                crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
                self.rx_scratch = rx_scratch;
                self.pending
                    .reject(from, *pending, code, 1, now, &mut self.outbound);
                return;
            }
        };
        let Some(session_id) = self.registry.allocate() else {
            drop(frames);
            crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
            self.rx_scratch = rx_scratch;
            self.pending
                .reject_full(from, *pending, 1, now, &mut self.outbound);
            return;
        };
        self.admit_confirmed_session(
            from,
            *pending,
            seq,
            seq,
            1,
            peer_id,
            session_id,
            Some(&frames),
            now,
            now,
        );
        drop(frames);
        crate::crypto::scrub_vec_preserve_capacity(&mut rx_scratch);
        self.rx_scratch = rx_scratch;
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_confirmed_session(
        &mut self,
        from: UdpPeerAddr,
        pending: PendingAccept,
        initial_confirm_seq: u64,
        replay_baseline_seq: u64,
        initial_tx_seq: u64,
        peer_id: PeerId,
        session_id: SessionId,
        initial_frames: Option<&[InnerFrame<'_>]>,
        confirm_at: Timestamp,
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
        state.tx_seq = initial_tx_seq.max(1);
        if state.replay.accept_initial(replay_baseline_seq).is_err() {
            return;
        }
        // Register the latest accepted pre-admission sequence as the receiver loss baseline so
        // subsequent packets (`replay_baseline_seq + 1`, ...) never suffer phantom loss or false
        // consecutive-loss runs. Only seed initial SRTT when neither `ServerAccept` nor the
        // initial `HandshakeConfirm` was retried (Karn's rule).
        state.cc.on_packet_received(now, replay_baseline_seq, 0);
        let hs_rtt_us = confirm_at.saturating_sub(pending.created_at);
        if initial_confirm_seq == 1
            && pending.accept_resends == 0
            && hs_rtt_us > 0
            && hs_rtt_us < 5_000_000
        {
            state.rtt.observe(hs_rtt_us);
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
            self.disconnect(
                sid,
                DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::IngressOverflow,
                ),
            );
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
        let deferred_timeout = self.deferred_timeout_us();
        if let Some(deferred) = &mut self.deferred_auth {
            deferred.prune_expired(now, deferred_timeout, &mut self.pending, &mut self.outbound);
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
            && let Some(expiry) = deferred.next_expiry(deferred_timeout)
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

    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        self.pending.cancel_all_awaiting();
        let ids: Vec<SessionId> = self.registry.sessions.keys().copied().collect();
        for sid in ids {
            self.disconnect(sid, reason);
        }
        if let Some(deferred) = &mut self.deferred_auth {
            let now = self.last_now;
            let pending_ids: Vec<PendingAuthId> = deferred.by_id.keys().copied().collect();
            for id in pending_ids {
                if let Some(item) = deferred.take(id) {
                    self.pending.reject_full(
                        item.from,
                        *item.pending,
                        item.server_tx_seq,
                        now,
                        &mut self.outbound,
                    );
                }
            }
            deferred.outgoing.clear();
        }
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
                let remaining_deferred = self
                    .deferred_auth
                    .as_ref()
                    .map_or(0, DeferredAuthQueue::len);
                let free = self
                    .config
                    .control_slots()
                    .saturating_sub(self.events.control_len());
                let required_control = active
                    .saturating_add(remaining_deferred.saturating_mul(2))
                    .saturating_add(2);
                let Some(session_id) = (active < self.config.max_sessions
                    && free >= required_control)
                    .then(|| self.registry.allocate())
                    .flatten()
                else {
                    self.pending.reject_full(
                        entry.from,
                        *entry.pending,
                        entry.server_tx_seq,
                        now,
                        &mut self.outbound,
                    );
                    return;
                };
                self.admit_confirmed_session(
                    entry.from,
                    *entry.pending,
                    entry.initial_confirm_seq,
                    entry.seq,
                    entry.server_tx_seq,
                    peer_id,
                    session_id,
                    None,
                    entry.created_at,
                    now,
                );
            }
            Err(code) => {
                self.pending.reject(
                    entry.from,
                    *entry.pending,
                    code,
                    entry.server_tx_seq,
                    now,
                    &mut self.outbound,
                );
            }
        }
    }
}
#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use reelback_core::{ClientTransport, ClientTransportEvent};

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
            let _ = client.poll_client(now, &mut Vec::new(), PollBudget::default());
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
        assert_eq!(client.payload_limits(), Some(initial));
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
        let reason = DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::DuplicatePeer);
        client.disconnect(reason);
        assert_eq!(
            {
                let mut events = Vec::new();
                let _ = client.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
                events.pop()
            },
            Some(ClientTransportEvent::Disconnected { reason })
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
                    .try_send(OutboundMessage::fast_input(alloc::vec![i], None), now)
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
                .try_send(OutboundMessage::reliable_bulk(alloc::vec![1;2048]), now)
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
                        .try_send(OutboundMessage::reliable_ordered(alloc::vec![addr]), now)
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
            TransportEvent::Disconnected{session, reason: DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IngressOverflow)}, TransportEvent::Message(c)]
            if a.session == sid && b.session == sid && *session == sid && c.session == other)
        );
        for d in server.drain_outbound() {
            if d.peer == UdpPeerAddr::Virtual(2) {
                first.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
            }
        }
        let mut client_events = Vec::new();
        let _ = first.poll_client(now, &mut client_events, PollBudget::default());
        let expected_code = reelback_core::TransportFaultKind::IngressOverflow.wire_code();
        assert!(matches!(
            client_events.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::RemoteClose(code),
            }] if *code == expected_code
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
                .try_send(OutboundMessage::reliable_bulk(alloc::vec![1]), now)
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
                .try_send(msg, now)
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
        // Saturate with 16 replaceable snapshots -> older snapshots coalesce/shed cleanly!
        for i in 0..16u8 {
            assert!(
                client
                    .try_send(
                        OutboundMessage::fast_snapshot(alloc::vec![i; 16], None),
                        now,
                    )
                    .is_ok()
            );
        }
        // Now push 4 UnreliableFast inputs -> ALL 4 MUST succeed by evicting stale snapshots!
        for i in 0..4u8 {
            assert!(
                client
                    .try_send(
                        OutboundMessage::fast_input(alloc::vec![0xA0 + i; 8], None),
                        now,
                    )
                    .is_ok()
            );
        }
        // Another snapshot while fast_tx fills the cap sheds cleanly (Ok(())) with application_drops!
        assert!(
            client
                .try_send(
                    OutboundMessage::fast_snapshot(alloc::vec![0xFF; 8], None),
                    now,
                )
                .is_ok()
        );
        let tel = client.telemetry(now).ok_or(WireError::OutOfBounds)?;
        assert_eq!(tel.lanes[0].queued_messages, 4);
        assert_eq!(tel.lanes[1].queued_messages, 0);
        assert!(tel.application_drops >= 17);

        // Flush and verify all 4 fast inputs arrive intact at server!
        client.flush(now);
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
        // Send structural ordered #1 (will be dropped in transit!), then #2 on ReliableOrdered.
        assert!(
            client
                .try_send(OutboundMessage::reliable_ordered(b"struct-1".to_vec()), now)
                .is_ok()
        );
        client.flush(now);
        let dropped_struct_1 = client.drain_outbound();
        assert!(!dropped_struct_1.is_empty()); // Dropped on wire!

        // Send structural #2 AND gameplay #1 on ReliableOrderedGameplay.
        assert!(
            client
                .try_send(OutboundMessage::reliable_ordered(b"struct-2".to_vec()), now)
                .is_ok()
        );
        assert!(
            client
                .try_send(OutboundMessage::reliable_gameplay(b"rpc-1".to_vec()), now)
                .is_ok()
        );
        client.flush(now);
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
                client
                    .try_send(OutboundMessage::fast_input(alloc::vec![i], None), now)
                    .is_ok()
            );
            client.flush(now);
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
                reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(
                    403
                ))
            }]
        );
        Ok(())
    }

    #[test]
    fn four_lane_concurrent_large_messages_complete_without_reassembly_deadlock()
    -> Result<(), WireError> {
        // Case 1: exact Codex P0-1 repro (4 lanes x 192 KiB @ 576B MTU, default 1 MiB reassembly).
        // Case 2: theoretical extreme — 4 concurrent messages each at 100% of max_reliable_message
        //         where ONLY 1 single message can fit inside the entire per-peer reassembly cap!
        for (per_peer_budget, requested_size) in [(1024 * 1024, 192 * 1024), (420 * 1024, 0)] {
            let mut cfg = UdpConfig {
                max_datagram_bytes: 576,
                max_reliable_message: 256 * 1024,
                ..Default::default()
            };
            cfg.congestion.enabled = false;
            cfg.reliable.max_queued_bytes = 512 * 1024;
            cfg.reassembly_budget.max_reliable_message_bytes = 256 * 1024;
            cfg.reassembly_budget.max_per_peer_reassembly_bytes = per_peer_budget;
            cfg.reassembly_budget.max_global_reassembly_bytes = per_peer_budget;

            let (mut server, mut client) = connected_pair(cfg)?;
            let max_msg = client
                .payload_limits()
                .ok_or(WireError::OutOfBounds)?
                .max_reliable_message;
            let msg_size = if requested_size == 0 {
                max_msg
            } else {
                requested_size
            };
            assert!(msg_size <= max_msg);
            let mut now = Timestamp::from_millis(10);
            let lanes = [
                (Lane::ReliableUnordered, 0x11u8),
                (Lane::ReliableBulk, 0x22u8),
                (Lane::ReliableOrdered, 0x33u8),
                (Lane::ReliableOrderedGameplay, 0x44u8),
            ];
            for (lane, fill) in lanes {
                assert!(
                    client
                        .try_send(
                            OutboundMessage {
                                lane,
                                payload: alloc::vec![fill; msg_size].into(),
                                deadline: None,
                            },
                            now,
                        )
                        .is_ok()
                );
            }

            let mut received = [false; 4];
            for _ in 0..8_000 {
                now = now.saturating_add_micros(5_000);
                client.flush(now);
                for d in client.drain_outbound() {
                    server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
                }
                let mut s_evs = Vec::new();
                let _ = server.poll(now, &mut s_evs, PollBudget::default());
                for ev in s_evs {
                    if let TransportEvent::Message(m) = ev {
                        assert_eq!(m.payload.len(), msg_size);
                        if let Some(pos) = lanes.iter().position(|(l, _)| *l == m.lane) {
                            assert_eq!(m.payload.first().copied(), Some(lanes[pos].1));
                            received[pos] = true;
                        }
                    }
                }
                for d in server.drain_outbound() {
                    client.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
                }
                let mut c_evs = Vec::new();
                let _ = client.poll_client(now, &mut c_evs, PollBudget::default());
                if received.iter().all(|&done| done) {
                    break;
                }
            }
            assert!(
                received.iter().all(|&done| done),
                "4-lane lossless transfer stalled under per_peer_budget={per_peer_budget} msg_size={msg_size}: {received:?}"
            );
            assert_eq!(server.global.used(), 0);
        }
        Ok(())
    }

    #[test]
    fn deferred_auth_per_ip_quota_timeout_disconnect_cancel_and_server_full()
    -> Result<(), WireError> {
        let server_kp = UdpServerKeypair::from_secret_bytes([7; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([42; 32]);
        let server_addr = UdpPeerAddr::V4([10, 0, 0, 1], 9000);
        let attacker_ip = [10, 0, 0, 9];
        let now = Timestamp::from_millis(10);

        let cfg = UdpConfig {
            max_sessions: 8,
            max_pending_per_ip: 2,
            handshake_timeout_us: 0, // Must still fall back to DEFAULT_DEFERRED_AUTH_TIMEOUT_US!
            ..Default::default()
        };
        let mut server = UdpServerCore::new_deferred_auth(
            server_kp.clone(),
            psk.clone(),
            [1; 32],
            cfg.clone(),
            now,
        );

        let drive_hs = |server: &mut UdpServerCore<DeferredAuthHook>,
                        cli: &mut UdpClientCore,
                        addr: UdpPeerAddr,
                        t: Timestamp| {
            for _ in 0..3 {
                for d in cli.drain_outbound() {
                    server.receive_datagram(addr, &d.payload, t);
                }
                for d in server.drain_outbound() {
                    if d.peer == addr {
                        cli.receive_datagram(server_addr, &d.payload, t);
                    }
                }
            }
        };

        // 1. Single IP cannot stage more than `max_pending_per_ip` (2) deferred requests.
        let mut attacker_clients = Vec::new();
        for i in 0..5u8 {
            let mut cli = UdpClientCore::new(
                server_addr,
                server_pk,
                psk.clone(),
                [20 + i; 32],
                alloc::vec![i],
                cfg.clone(),
                now,
            )?;
            let addr = UdpPeerAddr::V4(attacker_ip, 40_000 + u16::from(i));
            drive_hs(&mut server, &mut cli, addr, now);
            attacker_clients.push((cli, addr));
        }
        let mut reqs = Vec::new();
        server.poll_auth_requests(&mut reqs);
        assert_eq!(
            reqs.len(),
            2,
            "single IP must be capped at max_pending_per_ip"
        );

        // 2. Client disconnect during deferred auth cancels request -> late complete_auth creates 0 ghost sessions.
        let (ref mut first_cli, first_addr) = attacker_clients[0];
        first_cli.disconnect(DisconnectReason::LocalClose(9));
        for d in first_cli.drain_outbound() {
            server.receive_datagram(first_addr, &d.payload, now.saturating_add_micros(5_000));
        }
        server.complete_auth(reqs[0].id, Ok(PeerId(88)));
        assert_eq!(server.active_session_count(), 0);

        // 3. Even with handshake_timeout_us == 0, remaining deferred auth expires after 5s default.
        let expired_t = now.saturating_add_micros(DEFAULT_DEFERRED_AUTH_TIMEOUT_US + 1_000);
        let _ = server.poll(expired_t, &mut Vec::new(), PollBudget::default());
        server.complete_auth(reqs[1].id, Ok(PeerId(89)));
        assert_eq!(server.active_session_count(), 0);

        // 4. Slow 2s deferred auth succeeds on first handshake with true network RTT & 0 loss!
        let slow_cfg = UdpConfig {
            max_sessions: 1,
            handshake_timeout_us: 5_000_000,
            handshake_retry_us: 250_000,
            ..Default::default()
        };
        let mut slow_srv = UdpServerCore::new_deferred_auth(
            server_kp,
            psk.clone(),
            [2; 32],
            slow_cfg.clone(),
            Timestamp::ZERO,
        );
        let mut slow_cli = UdpClientCore::new(
            server_addr,
            server_pk,
            psk.clone(),
            [90; 32],
            b"slow".to_vec(),
            slow_cfg.clone(),
            Timestamp::ZERO,
        )?;
        let slow_addr = UdpPeerAddr::V4([10, 0, 0, 50], 50000);
        // Simulate 10ms one-way latency during handshake (20ms RTT).
        for (i, t_ms) in [10u64, 20, 30, 40, 50].into_iter().enumerate() {
            let t = Timestamp::from_millis(t_ms);
            if i % 2 == 0 {
                for d in slow_cli.drain_outbound() {
                    slow_srv.receive_datagram(slow_addr, &d.payload, t);
                }
            } else {
                for d in slow_srv.drain_outbound() {
                    slow_cli.receive_datagram(server_addr, &d.payload, t);
                }
            }
        }
        let mut slow_reqs = Vec::new();
        slow_srv.poll_auth_requests(&mut slow_reqs);
        assert_eq!(slow_reqs.len(), 1);
        // Client retries HandshakeConfirm for 2 full seconds while DB auth runs (bidirectional
        // link delivers server INNER_AUTH_PENDING liveness feedback)!
        for step in 1..=8u64 {
            let t = Timestamp::from_millis(50 + step * 250);
            let _ = slow_cli.poll_client(t, &mut Vec::new(), PollBudget::default());
            for d in slow_cli.drain_outbound() {
                slow_srv.receive_datagram(slow_addr, &d.payload, t);
            }
            let _ = slow_srv.poll(t, &mut Vec::new(), PollBudget::default());
            for d in slow_srv.drain_outbound() {
                if d.peer == slow_addr {
                    slow_cli.receive_datagram(server_addr, &d.payload, t);
                }
            }
        }
        let auth_done = Timestamp::from_millis(2_060);
        slow_srv.complete_auth(slow_reqs[0].id, Ok(PeerId(101)));
        assert_eq!(slow_srv.active_session_count(), 1);
        for d in slow_srv.drain_outbound() {
            slow_cli.receive_datagram(server_addr, &d.payload, auth_done);
        }
        let mut s_evs = Vec::new();
        let _ = slow_srv.poll(auth_done, &mut s_evs, PollBudget::default());
        let mut c_evs = Vec::new();
        let _ = slow_cli.poll_client(auth_done, &mut c_evs, PollBudget::default());
        assert!(
            c_evs
                .iter()
                .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
        );
        let sid = *slow_srv
            .registry
            .sessions
            .keys()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        // Network handshake RTT must be ~20ms (NOT 2000ms DB delay!) and loss must be 0!
        let s_tel = slow_srv
            .telemetry(sid, auth_done)
            .ok_or(WireError::OutOfBounds)?;
        assert_eq!(s_tel.smoothed_rtt_us, Some(20_000));
        assert_eq!(s_tel.packet_loss_ppm, Some(0));
        assert_eq!(s_tel.max_consecutive_lost_run, 0);

        // 5. Capacity full sends typed DisconnectReason::ServerFull (retryable), NOT AuthRejected!
        let mut overflow_cli = UdpClientCore::new(
            server_addr,
            server_pk,
            psk,
            [91; 32],
            b"overflow".to_vec(),
            slow_cfg,
            auth_done,
        )?;
        let overflow_addr = UdpPeerAddr::V4([10, 0, 0, 51], 50001);
        for _ in 0..4 {
            for d in overflow_cli.drain_outbound() {
                slow_srv.receive_datagram(overflow_addr, &d.payload, auth_done);
            }
            for d in slow_srv.drain_outbound() {
                if d.peer == overflow_addr {
                    overflow_cli.receive_datagram(server_addr, &d.payload, auth_done);
                }
            }
        }
        let mut ov_evs = Vec::new();
        let _ = overflow_cli.poll_client(auth_done, &mut ov_evs, PollBudget::default());
        assert_eq!(
            ov_evs,
            alloc::vec![ClientTransportEvent::Disconnected {
                reason: DisconnectReason::ServerFull,
            }]
        );
        assert!(DisconnectReason::ServerFull.is_retryable());
        assert!(
            !DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(503))
                .is_retryable()
        );
        Ok(())
    }

    #[test]
    fn zero_loss_link_reports_zero_ppm_decays_reliable_loss_and_seeds_handshake_rtt()
    -> Result<(), WireError> {
        let cfg = UdpConfig::default();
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
            Timestamp::ZERO,
        );
        let mut client = UdpClientCore::new(
            server_addr,
            server_pk,
            psk,
            [2; 32],
            Vec::new(),
            cfg,
            Timestamp::ZERO,
        )?;

        // Handshake with 10ms one-way latency (20ms RTT).
        for (i, t_ms) in [10u64, 20, 30, 40, 50, 60].into_iter().enumerate() {
            let t = Timestamp::from_millis(t_ms);
            if i % 2 == 0 {
                for d in client.drain_outbound() {
                    server.receive_datagram(client_addr, &d.payload, t);
                }
            } else {
                for d in server.drain_outbound() {
                    client.receive_datagram(server_addr, &d.payload, t);
                }
            }
        }
        let sid = *server
            .registry
            .sessions
            .keys()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        let t0 = Timestamp::from_millis(70);
        // Both endpoints immediately have handshake-seeded RTT and 0 ppm loss!
        assert_eq!(
            server.telemetry(sid, t0).and_then(|t| t.smoothed_rtt_us),
            Some(20_000)
        );
        assert_eq!(
            client.telemetry(t0).and_then(|t| t.smoothed_rtt_us),
            Some(20_000)
        );
        assert_eq!(
            server.telemetry(sid, t0).and_then(|t| t.packet_loss_ppm),
            Some(0)
        );
        assert_eq!(
            client.telemetry(t0).and_then(|t| t.packet_loss_ppm),
            Some(0)
        );

        // 32 clean datagrams in both directions -> strictly 0 ppm loss (no phantom loss).
        let mut now = t0;
        for i in 0..32u8 {
            now = now.saturating_add_micros(5_000);
            assert!(
                client
                    .try_send(OutboundMessage::fast_input(alloc::vec![i], None), now)
                    .is_ok()
            );
            assert!(
                server
                    .try_send(sid, OutboundMessage::fast_input(alloc::vec![i], None), now)
                    .is_ok()
            );
            client.flush(now);
            server.flush(now);
            for d in client.drain_outbound() {
                server.receive_datagram(client_addr, &d.payload, now);
            }
            for d in server.drain_outbound() {
                client.receive_datagram(server_addr, &d.payload, now);
            }
        }
        assert_eq!(
            server.telemetry(sid, now).and_then(|t| t.packet_loss_ppm),
            Some(0)
        );
        assert_eq!(
            client.telemetry(now).and_then(|t| t.packet_loss_ppm),
            Some(0)
        );

        // Force one reliable retransmit on client, then confirm tx loss decays back to 0 after 5s!
        assert!(
            client
                .try_send(OutboundMessage::reliable_ordered(b"drop-me".to_vec()), now)
                .is_ok()
        );
        client.flush(now);
        let _dropped = client.drain_outbound();
        now = now.saturating_add_micros(500_000);
        client.flush(now);
        for d in client.drain_outbound() {
            server.receive_datagram(client_addr, &d.payload, now);
        }
        let _ = server.poll(
            now.saturating_add_micros(30_000),
            &mut Vec::new(),
            PollBudget::default(),
        );
        for d in server.drain_outbound() {
            client.receive_datagram(server_addr, &d.payload, now.saturating_add_micros(30_000));
        }
        assert!(
            client
                .telemetry(now.saturating_add_micros(30_000))
                .and_then(|t| t.packet_loss_ppm)
                .unwrap_or(0)
                > 0
        );
        // Advance 5 seconds and send clean traffic -> stale reliable loss bucket expires back to 0!
        let later = now.saturating_add_micros(5_500_000);
        assert!(
            client
                .try_send(OutboundMessage::fast_input(b"clean".to_vec(), None), later)
                .is_ok()
        );
        assert!(
            server
                .try_send(
                    sid,
                    OutboundMessage::fast_input(b"clean".to_vec(), None),
                    later
                )
                .is_ok()
        );
        client.flush(later);
        server.flush(later);
        for d in client.drain_outbound() {
            server.receive_datagram(client_addr, &d.payload, later);
        }
        for d in server.drain_outbound() {
            client.receive_datagram(server_addr, &d.payload, later);
        }
        assert_eq!(
            client.telemetry(later).and_then(|t| t.packet_loss_ppm),
            Some(0)
        );
        Ok(())
    }

    #[test]
    fn due_ack_rotation_does_not_starve_ordered_or_gameplay_lanes() -> Result<(), WireError> {
        let mut cfg = UdpConfig {
            max_packets_per_flush: 1,
            max_messages_per_packet: 1,
            keepalive_interval_us: 0,
            ..Default::default()
        };
        cfg.congestion.enabled = false;
        let (mut server, mut client) = connected_pair(cfg)?;
        let now = Timestamp::from_millis(10);
        for lane in [
            Lane::ReliableUnordered,
            Lane::ReliableBulk,
            Lane::ReliableOrdered,
            Lane::ReliableOrderedGameplay,
        ] {
            assert!(
                client
                    .try_send(
                        OutboundMessage {
                            lane,
                            payload: alloc::vec![7; 16].into(),
                            deadline: None,
                        },
                        now,
                    )
                    .is_ok()
            );
            client.flush(now);
            for d in client.drain_outbound() {
                server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
            }
        }
        // Advance past delayed-ACK deadline; 4 single-frame flushes MUST rotate across all 4 lanes!
        let ack_time = now.saturating_add_micros(30_000);
        for _ in 0..4 {
            server.flush(ack_time);
            for d in server.drain_outbound() {
                client.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, ack_time);
            }
        }
        let tel = client.telemetry(ack_time).ok_or(WireError::OutOfBounds)?;
        for lane in [
            Lane::ReliableUnordered,
            Lane::ReliableBulk,
            Lane::ReliableOrdered,
            Lane::ReliableOrderedGameplay,
        ] {
            assert_eq!(
                tel.lanes[lane.index()].queued_messages,
                0,
                "ACK starved on lane {lane:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn would_block_fast_send_preserves_latest_snapshots_atomically() -> Result<(), WireError> {
        let cfg = UdpConfig {
            max_fast_queued_messages: 4,
            max_fast_queued_bytes: 32,
            ..Default::default()
        };
        let (mut server, mut client) = connected_pair(cfg)?;
        let now = Timestamp::from_millis(10);
        // Queue 24B non-replaceable fast input + 8B replaceable snapshot (fills 32B cap).
        assert!(
            client
                .try_send(OutboundMessage::fast_input(alloc::vec![1; 24], None), now)
                .is_ok()
        );
        assert!(
            client
                .try_send(OutboundMessage::fast_snapshot(alloc::vec![2; 8], None), now)
                .is_ok()
        );
        // Attempt 16B fast input -> even evicting the 8B snapshot leaves 24 + 16 = 40 > 32, so it
        // MUST fail with WouldBlock WITHOUT evicting the existing 8B snapshot!
        let err = client
            .try_send(OutboundMessage::fast_input(alloc::vec![3; 16], None), now)
            .err();
        assert_eq!(err.map(|e| e.error), Some(SendError::WouldBlock));
        let tel = client.telemetry(now).ok_or(WireError::OutOfBounds)?;
        assert_eq!(tel.lanes[Lane::UnreliableLatest.index()].queued_messages, 1);
        assert_eq!(tel.application_drops, 0);
        // Flush and verify the preserved snapshot still delivers!
        client.flush(now);
        for d in client.drain_outbound() {
            server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
        }
        let mut s_evs = Vec::new();
        let _ = server.poll(now, &mut s_evs, PollBudget::default());
        assert!(s_evs.iter().any(|e| matches!(
            e,
            TransportEvent::Message(m) if m.lane == Lane::UnreliableLatest && m.payload == [2; 8]
        )));
        Ok(())
    }

    #[test]
    fn wave_b5_udp_codex_p0_admitted_bulk_not_starved_by_ordered_single_chunks_with_cc()
    -> Result<(), WireError> {
        // Exact Codex P0 repro WITH congestion control ENABLED:
        // MTU = 576, max_reliable_message = 8192, reassembly = 16_704.
        // Bulk 8192 B chunk 0 arrives first and fills receiver reassembly budget; Ordered 1046 B +
        // 4 x 523 B single-chunk successors MUST NOT starve admitted Bulk under cwnd!
        let mut cfg = UdpConfig {
            max_datagram_bytes: 576,
            max_reliable_message: 8_192,
            reassembly_budget: crate::ReassemblyBudget {
                max_per_peer_reassembly_bytes: 16_704,
                max_global_reassembly_bytes: 16_704,
                ..Default::default()
            },
            ..Default::default()
        };
        cfg.congestion.enabled = true;
        let (mut server, mut client) = connected_pair(cfg)?;
        let mut now = Timestamp::from_millis(10);

        // Queue Ordered 1046B + 4x523B + Bulk 8192B on client.
        assert!(
            client
                .try_send(OutboundMessage::reliable_ordered(alloc::vec![1; 1046]), now)
                .is_ok()
        );
        for i in 0..4u8 {
            assert!(
                client
                    .try_send(
                        OutboundMessage::reliable_ordered(alloc::vec![2 + i; 523]),
                        now,
                    )
                    .is_ok()
            );
        }
        assert!(
            client
                .try_send(OutboundMessage::reliable_bulk(alloc::vec![9; 8_192]), now)
                .is_ok()
        );

        // First flush: drop initial Ordered packets so Bulk chunk 0 reaches server first and claims
        // the EXACT 16_704 B reassembly budget, then drive cleanly with CC enabled!
        client.flush(now);
        let first_burst = client.drain_outbound();
        let mut delivered_any_bulk = false;
        for d in first_burst.into_iter().rev() {
            if !delivered_any_bulk {
                server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
                if server.global.used() == 16_704 {
                    delivered_any_bulk = true;
                }
            }
        }
        assert!(
            delivered_any_bulk,
            "bulk chunk 0 must occupy exact 16_704 B receiver reassembly budget (used={})",
            server.global.used()
        );

        let mut received_ordered = 0usize;
        let mut received_bulk = 0usize;
        for _ in 0..400 {
            now = now.saturating_add_micros(20_000);
            let mut c_evs = Vec::new();
            let mut s_evs = Vec::new();
            let _ = client.poll_client(now, &mut c_evs, PollBudget::default());
            for d in client.drain_outbound() {
                server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
            }
            let _ = server.poll(now, &mut s_evs, PollBudget::default());
            for ev in s_evs {
                if let TransportEvent::Message(m) = ev {
                    match m.lane {
                        Lane::ReliableOrdered => received_ordered += 1,
                        Lane::ReliableBulk => {
                            assert_eq!(m.payload.len(), 8_192);
                            received_bulk += 1;
                        }
                        _ => {}
                    }
                }
            }
            for d in server.drain_outbound() {
                client.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
            }
            if received_ordered == 5 && received_bulk == 1 {
                break;
            }
        }
        assert_eq!(received_ordered, 5, "all ordered messages must deliver");
        assert_eq!(
            received_bulk, 1,
            "admitted bulk must never deadlock under CC"
        );
        assert_eq!(server.global.used(), 0, "reassembly ledger must drain to 0");
        Ok(())
    }

    #[test]
    fn wave_b5_udp_continuous_single_chunks_do_not_starve_admitted_bulk() -> Result<(), WireError> {
        let mut cfg = UdpConfig {
            max_datagram_bytes: 576,
            max_reliable_message: 8_192,
            max_packets_per_flush: 1,
            max_messages_per_packet: 1,
            ..Default::default()
        };
        cfg.congestion.enabled = true;
        let (mut server, mut client) = connected_pair(cfg)?;
        let mut now = Timestamp::from_millis(10);
        assert!(
            client
                .try_send(OutboundMessage::reliable_bulk(alloc::vec![7; 8_192]), now)
                .is_ok()
        );
        let mut bulk_done = false;
        let mut ordered_enqueued = 0usize;
        let mut ordered_delivered = 0usize;
        for step in 0..300u32 {
            now = now.saturating_add_micros(15_000);
            // Continuously inject fresh single-chunk Ordered messages every tick!
            if client
                .try_send(
                    OutboundMessage::reliable_ordered(alloc::vec![(step & 0xFF) as u8; 256]),
                    now,
                )
                .is_ok()
            {
                ordered_enqueued += 1;
            }
            let _ = client.poll_client(now, &mut Vec::new(), PollBudget::default());
            for d in client.drain_outbound() {
                server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
            }
            let mut s_evs = Vec::new();
            let _ = server.poll(now, &mut s_evs, PollBudget::default());
            for e in &s_evs {
                if let TransportEvent::Message(m) = e {
                    if m.lane == Lane::ReliableOrdered {
                        ordered_delivered += 1;
                    } else if m.lane == Lane::ReliableBulk {
                        bulk_done = true;
                    }
                }
            }
            if bulk_done {
                break;
            }
            for d in server.drain_outbound() {
                client.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
            }
        }
        assert!(
            bulk_done && ordered_enqueued >= 16 && ordered_delivered >= 1,
            "continuous single-chunk Ordered traffic (enq={ordered_enqueued}, del={ordered_delivered}) must advance alongside admitted Bulk without starving it"
        );
        // After admitted Bulk releases receiver reassembly memory, all queued Ordered messages drain!
        for _ in 0..80 {
            if ordered_delivered == ordered_enqueued {
                break;
            }
            now = now.saturating_add_micros(15_000);
            let _ = client.poll_client(now, &mut Vec::new(), PollBudget::default());
            for d in client.drain_outbound() {
                server.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
            }
            let mut s_evs = Vec::new();
            let _ = server.poll(now, &mut s_evs, PollBudget::default());
            for e in &s_evs {
                if matches!(e, TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered) {
                    ordered_delivered += 1;
                }
            }
            for d in server.drain_outbound() {
                client.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
            }
        }
        assert_eq!(ordered_delivered, ordered_enqueued);
        Ok(())
    }

    #[test]
    fn wave_b5_udp_zero_timeout_deferred_reject_ttl_and_new_peer_admission() -> Result<(), WireError>
    {
        let server_kp = UdpServerKeypair::from_secret_bytes([31; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([32; 32]);
        let server_addr = UdpPeerAddr::Virtual(1);
        let cfg = UdpConfig {
            max_sessions: 64,
            handshake_timeout_us: 0,
            ..Default::default()
        };
        let mut server = UdpServerCore::new_deferred_auth(
            server_kp,
            psk.clone(),
            [33; 32],
            cfg.clone(),
            Timestamp::ZERO,
        );

        // Stage 64 distinct peers into deferred auth, then let all 64 expire at 5s!
        for i in 0..64u8 {
            let mut cli = UdpClientCore::new(
                server_addr,
                server_pk,
                psk.clone(),
                [100 + i; 32],
                alloc::vec![i],
                cfg.clone(),
                Timestamp::ZERO,
            )?;
            let addr = UdpPeerAddr::V4([10, 1, 0, i + 1], 40_000);
            for _ in 0..3 {
                for d in cli.drain_outbound() {
                    server.receive_datagram(addr, &d.payload, Timestamp::ZERO);
                }
                for d in server.drain_outbound() {
                    if d.peer == addr {
                        cli.receive_datagram(server_addr, &d.payload, Timestamp::ZERO);
                    }
                }
            }
        }
        let mut reqs = Vec::new();
        server.poll_auth_requests(&mut reqs);
        assert_eq!(reqs.len(), 64);

        let expired_t = Timestamp::from_micros(DEFAULT_DEFERRED_AUTH_TIMEOUT_US + 1_000);
        let _ = server.poll(expired_t, &mut Vec::new(), PollBudget::default());
        server.drain_outbound();

        // Even BEFORE reject cache TTL expires, a 65th peer MUST be admitted immediately by
        // evicting an oldest cached Rejected entry!
        let mut cli65 = UdpClientCore::new(
            server_addr,
            server_pk,
            psk,
            [200; 32],
            b"peer65".to_vec(),
            cfg,
            expired_t,
        )?;
        let addr65 = UdpPeerAddr::V4([10, 2, 0, 1], 41_000);
        for _ in 0..3 {
            for d in cli65.drain_outbound() {
                server.receive_datagram(addr65, &d.payload, expired_t);
            }
            for d in server.drain_outbound() {
                if d.peer == addr65 {
                    cli65.receive_datagram(server_addr, &d.payload, expired_t);
                }
            }
        }
        reqs.clear();
        server.poll_auth_requests(&mut reqs);
        assert_eq!(
            reqs.len(),
            1,
            "65th peer must not be locked out by cached rejects"
        );
        server.complete_auth(reqs[0].id, Ok(PeerId(65)));
        assert_eq!(server.active_session_count(), 1);
        Ok(())
    }

    #[test]
    fn wave_b5_udp_slow_deferred_auth_fast_retry_timeout_vs_408_and_nat_eviction()
    -> Result<(), WireError> {
        let server_kp = UdpServerKeypair::from_secret_bytes([41; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([42; 32]);
        let server_addr = UdpPeerAddr::Virtual(1);

        // 1. Slow deferred auth (2000ms) with fast retry (50ms) and handshake_timeout_us = 0:
        // INNER_AUTH_PENDING keeps the client on its FIRST handshake; dropping the first
        // AuthAccept recovers on next retry with 0 phantom loss and 0 consecutive lost run!
        let cfg = UdpConfig {
            max_sessions: 4,
            handshake_retry_us: 50_000,
            handshake_timeout_us: 0,
            ..Default::default()
        };
        let mut server = UdpServerCore::new_deferred_auth(
            server_kp,
            psk.clone(),
            [43; 32],
            cfg.clone(),
            Timestamp::ZERO,
        );
        let mut client = UdpClientCore::new(
            server_addr,
            server_pk,
            psk.clone(),
            [44; 32],
            b"jwt".to_vec(),
            cfg.clone(),
            Timestamp::ZERO,
        )?;
        let caddr = UdpPeerAddr::V4([10, 3, 0, 1], 42_000);
        for _ in 0..3 {
            for d in client.drain_outbound() {
                server.receive_datagram(caddr, &d.payload, Timestamp::ZERO);
            }
            for d in server.drain_outbound() {
                if d.peer == caddr {
                    client.receive_datagram(server_addr, &d.payload, Timestamp::ZERO);
                }
            }
        }
        let mut reqs = Vec::new();
        server.poll_auth_requests(&mut reqs);
        assert_eq!(reqs.len(), 1);
        // Run 40 retry intervals (2000ms) while auth is pending!
        for step in 1..=40u64 {
            let t = Timestamp::from_millis(step * 50);
            let _ = client.poll_client(t, &mut Vec::new(), PollBudget::default());
            for d in client.drain_outbound() {
                server.receive_datagram(caddr, &d.payload, t);
            }
            for d in server.drain_outbound() {
                if d.peer == caddr {
                    client.receive_datagram(server_addr, &d.payload, t);
                }
            }
        }
        // Still the exact same single pending auth request (zero premature ClientHello restarts!).
        let mut more_reqs = Vec::new();
        server.poll_auth_requests(&mut more_reqs);
        assert!(more_reqs.is_empty());

        server.complete_auth(reqs[0].id, Ok(PeerId(77)));
        // Drop the server's first AuthAccept packet to prove retry recovery!
        let dropped_accept = server.drain_outbound();
        assert!(!dropped_accept.is_empty());

        let t_retry = Timestamp::from_millis(2_060);
        let _ = client.poll_client(t_retry, &mut Vec::new(), PollBudget::default());
        for d in client.drain_outbound() {
            server.receive_datagram(caddr, &d.payload, t_retry);
        }
        for d in server.drain_outbound() {
            if d.peer == caddr {
                client.receive_datagram(server_addr, &d.payload, t_retry);
            }
        }
        let mut cevs = Vec::new();
        let _ = client.poll_client(t_retry, &mut cevs, PollBudget::default());
        assert!(
            cevs.iter()
                .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
        );
        let c_tel = client.telemetry(t_retry).ok_or(WireError::OutOfBounds)?;
        assert_eq!(c_tel.max_consecutive_lost_run, 0);
        assert_eq!(c_tel.packet_loss_ppm, Some(0));
        let sid = *server
            .registry
            .sessions
            .keys()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        let s_tel = server
            .telemetry(sid, t_retry)
            .ok_or(WireError::OutOfBounds)?;
        assert_eq!(s_tel.max_consecutive_lost_run, 0);
        assert_eq!(s_tel.packet_loss_ppm, Some(0));

        // 2. Server auth timeout emits DisconnectReason::TimedOut (retryable), distinct from
        // host complete_auth(Err(408)) -> DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(408))!
        let mut cli_to = UdpClientCore::new(
            server_addr,
            server_pk,
            psk.clone(),
            [45; 32],
            b"timeout".to_vec(),
            cfg.clone(),
            t_retry,
        )?;
        let mut cli_408 = UdpClientCore::new(
            server_addr,
            server_pk,
            psk.clone(),
            [46; 32],
            b"host408".to_vec(),
            cfg.clone(),
            t_retry,
        )?;
        let addr_to = UdpPeerAddr::V4([10, 3, 0, 2], 42_001);
        let addr_408 = UdpPeerAddr::V4([10, 3, 0, 3], 42_002);
        for (cli, addr) in [(&mut cli_to, addr_to), (&mut cli_408, addr_408)] {
            for _ in 0..3 {
                for d in cli.drain_outbound() {
                    server.receive_datagram(addr, &d.payload, t_retry);
                }
                for d in server.drain_outbound() {
                    if d.peer == addr {
                        cli.receive_datagram(server_addr, &d.payload, t_retry);
                    }
                }
            }
        }
        reqs.clear();
        server.poll_auth_requests(&mut reqs);
        assert_eq!(reqs.len(), 2);
        // Host explicitly rejects second request with HTTP 408 -> AuthRejected(408)!
        server.complete_auth(reqs[1].id, Err(408));
        for d in server.drain_outbound() {
            if d.peer == addr_408 {
                cli_408.receive_datagram(server_addr, &d.payload, t_retry);
            }
        }
        cevs.clear();
        let _ = cli_408.poll_client(t_retry, &mut cevs, PollBudget::default());
        assert_eq!(
            cevs,
            alloc::vec![ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(
                    408
                )),
            }]
        );
        // Let first request expire on server -> INNER_AUTH_TIMEOUT -> DisconnectReason::TimedOut!
        let t_exp = t_retry.saturating_add_micros(DEFAULT_DEFERRED_AUTH_TIMEOUT_US + 1_000);
        let _ = server.poll(t_exp, &mut Vec::new(), PollBudget::default());
        for d in server.drain_outbound() {
            if d.peer == addr_to {
                cli_to.receive_datagram(server_addr, &d.payload, t_exp);
            }
        }
        cevs.clear();
        let _ = cli_to.poll_client(t_exp, &mut cevs, PollBudget::default());
        assert_eq!(
            cevs,
            alloc::vec![ClientTransportEvent::Disconnected {
                reason: DisconnectReason::TimedOut,
            }]
        );

        // 3. NAT eviction (no AuthPending reply): client restarts ClientHello after 4 retries!
        let mut cli_ev = UdpClientCore::new(
            server_addr,
            server_pk,
            psk,
            [47; 32],
            b"evicted".to_vec(),
            cfg,
            t_exp,
        )?;
        let addr_ev = UdpPeerAddr::V4([10, 3, 0, 4], 42_003);
        // Deliver Hello -> Challenge -> Connect -> Accept so client enters Confirming, then drop
        // all client confirms & clear server pending entry!
        for _ in 0..2 {
            for d in cli_ev.drain_outbound() {
                server.receive_datagram(addr_ev, &d.payload, t_exp);
            }
            for d in server.drain_outbound() {
                if d.peer == addr_ev {
                    cli_ev.receive_datagram(server_addr, &d.payload, t_exp);
                }
            }
        }
        let _ = cli_ev.drain_outbound(); // drop initial HandshakeConfirm
        let mut saw_hello_restart = false;
        for step in 1..=6u64 {
            let t = t_exp.saturating_add_micros(step * 50_000);
            let _ = cli_ev.poll_client(t, &mut Vec::new(), PollBudget::default());
            for d in cli_ev.drain_outbound() {
                if d.payload.first() == Some(&TAG_CLIENT_HELLO) {
                    saw_hello_restart = true;
                }
            }
        }
        assert!(
            saw_hello_restart,
            "unacknowledged Confirming must restart ClientHello after 4 retries"
        );
        Ok(())
    }

    #[test]
    fn wave_b5_udp_out_of_order_disconnect_retires_pending_handshake() -> Result<(), WireError> {
        let server_kp = UdpServerKeypair::from_secret_bytes([51; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([52; 32]);
        let server_addr = UdpPeerAddr::Virtual(1);
        let client_addr = UdpPeerAddr::Virtual(2);
        let cfg = UdpConfig::default();
        let mut server = UdpServerCore::new(
            server_kp,
            psk.clone(),
            [53; 32],
            reelback_core::SequentialAuthHook::default(),
            cfg.clone(),
            Timestamp::ZERO,
        );
        let mut client = UdpClientCore::new(
            server_addr,
            server_pk,
            psk,
            [54; 32],
            Vec::new(),
            cfg,
            Timestamp::ZERO,
        )?;
        // Hello -> Challenge -> Connect -> Accept (client now queues HandshakeConfirm seq=1).
        for _ in 0..2 {
            for d in client.drain_outbound() {
                server.receive_datagram(client_addr, &d.payload, Timestamp::ZERO);
            }
            for d in server.drain_outbound() {
                client.receive_datagram(server_addr, &d.payload, Timestamp::ZERO);
            }
        }
        assert_eq!(server.pending_handshake_count(), 1);
        // Hold back HandshakeConfirm (seq=1), then client disconnects sending Disconnect(2,3,4).
        let delayed_confirm = client.drain_outbound();
        assert_eq!(delayed_confirm.len(), 1);
        client.disconnect(DisconnectReason::LocalClose(12));
        let close_pkts = client.drain_outbound();
        assert!(!close_pkts.is_empty());
        // Deliver Disconnect BEFORE delayed HandshakeConfirm!
        for d in close_pkts {
            server.receive_datagram(client_addr, &d.payload, Timestamp::from_millis(5));
        }
        assert_eq!(
            server.pending_handshake_count(),
            0,
            "out-of-order Disconnect must retire pending handshake"
        );
        // Delayed HandshakeConfirm MUST NOT resurrect the cancelled dial!
        for d in delayed_confirm {
            server.receive_datagram(client_addr, &d.payload, Timestamp::from_millis(10));
        }
        assert_eq!(server.active_session_count(), 0);
        Ok(())
    }

    #[test]
    fn wave_b5_udp_karns_rule_unemitted_timeout_and_atomic_latest_oracles() -> Result<(), WireError>
    {
        let server_kp = UdpServerKeypair::from_secret_bytes([61; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([62; 32]);
        let server_addr = UdpPeerAddr::Virtual(1);
        let client_addr = UdpPeerAddr::Virtual(2);
        let cfg = UdpConfig::default();
        let mut server = UdpServerCore::new(
            server_kp,
            psk.clone(),
            [63; 32],
            reelback_core::SequentialAuthHook::default(),
            cfg.clone(),
            Timestamp::ZERO,
        );
        let mut client = UdpClientCore::new(
            server_addr,
            server_pk,
            psk,
            [64; 32],
            Vec::new(),
            cfg,
            Timestamp::ZERO,
        )?;
        // Hello -> Challenge -> Connect -> drop first ServerAccept -> retry Connect -> Server resends Accept!
        for d in client.drain_outbound() {
            server.receive_datagram(client_addr, &d.payload, Timestamp::ZERO);
        }
        for d in server.drain_outbound() {
            client.receive_datagram(server_addr, &d.payload, Timestamp::from_millis(10));
        }
        for d in client.drain_outbound() {
            server.receive_datagram(client_addr, &d.payload, Timestamp::from_millis(20));
        }
        let _dropped_first_accept = server.drain_outbound();
        // Client retries ClientConnect at 270ms -> server resends cached ServerAccept (accept_resends = 1)!
        let _ = client.poll_client(
            Timestamp::from_millis(270),
            &mut Vec::new(),
            PollBudget::default(),
        );
        for d in client.drain_outbound() {
            server.receive_datagram(client_addr, &d.payload, Timestamp::from_millis(280));
        }
        for d in server.drain_outbound() {
            client.receive_datagram(server_addr, &d.payload, Timestamp::from_millis(290));
        }
        for d in client.drain_outbound() {
            server.receive_datagram(client_addr, &d.payload, Timestamp::from_millis(300));
        }
        let sid = *server
            .registry
            .sessions
            .keys()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        // Karn's rule: server resent ServerAccept so handshake RTT is ambiguous and MUST NOT be seeded!
        assert_eq!(
            server
                .telemetry(sid, Timestamp::from_millis(300))
                .and_then(|t| t.smoothed_rtt_us),
            None
        );

        // 2. Unemitted timeout while outbound socket is blocked MUST NOT pollute TxLossWindow!
        let (mut s2, mut c2) = connected_pair(UdpConfig {
            max_fast_queued_messages: 2,
            max_fast_queued_bytes: 32,
            ..Default::default()
        })?;
        let t0 = Timestamp::from_millis(10);
        assert!(
            c2.try_send(OutboundMessage::reliable_ordered(b"hello".to_vec()), t0)
                .is_ok()
        );
        c2.flush(t0);
        let _dropped = c2.drain_outbound();
        // Block outbound socket and advance past RTO -> timer fires, but chunk is NOT emitted yet!
        c2.outbound.blocked = true;
        let t1 = t0.saturating_add_micros(600_000);
        let _ = c2.poll_client(t1, &mut Vec::new(), PollBudget::default());
        assert_eq!(
            c2.telemetry(t1).and_then(|t| t.packet_loss_ppm),
            Some(0),
            "unemitted timeout must not record TxLossWindow loss before retransmit is emitted"
        );
        // Unblock and flush -> now retransmit emits and records loss!
        c2.outbound.blocked = false;
        c2.flush(t1);
        assert!(
            c2.telemetry(t1)
                .and_then(|t| t.packet_loss_ppm)
                .unwrap_or(0)
                > 0
        );

        // 3. Atomic UnreliableLatest pre-check: oversized Latest sheds itself (Ok + drop count 1)
        // WITHOUT evicting the existing valid 8B Latest snapshot!
        assert!(
            c2.try_send(OutboundMessage::fast_input(alloc::vec![1; 24], None), t1)
                .is_ok()
        );
        assert!(
            c2.try_send(OutboundMessage::fast_snapshot(alloc::vec![2; 8], None), t1)
                .is_ok()
        );
        assert!(
            c2.try_send(OutboundMessage::fast_snapshot(alloc::vec![3; 16], None), t1)
                .is_ok()
        );
        let tel = c2.telemetry(t1).ok_or(WireError::OutOfBounds)?;
        assert_eq!(tel.lanes[Lane::UnreliableLatest.index()].queued_messages, 1);
        assert_eq!(tel.application_drops, 1);
        c2.flush(t1);
        for d in c2.drain_outbound() {
            s2.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, t1);
        }
        let mut s2_evs = Vec::new();
        let _ = s2.poll(t1, &mut s2_evs, PollBudget::default());
        assert!(s2_evs.iter().any(|e| matches!(
            e,
            TransportEvent::Message(m) if m.lane == Lane::UnreliableLatest && m.payload == [2; 8]
        )));

        // 4. Sustained due-ACK pressure on lane 0 (Unordered) MUST NOT starve lane 3 (Gameplay)!
        let mut ack_cfg = UdpConfig {
            max_packets_per_flush: 1,
            max_messages_per_packet: 1,
            keepalive_interval_us: 0,
            ..Default::default()
        };
        ack_cfg.congestion.enabled = false;
        let (mut s3, mut c3) = connected_pair(ack_cfg)?;
        let mut t = Timestamp::from_millis(10);
        assert!(
            c3.try_send(OutboundMessage::reliable_gameplay(alloc::vec![9; 16]), t)
                .is_ok()
        );
        c3.flush(t);
        for d in c3.drain_outbound() {
            s3.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, t);
        }
        // On EVERY round, re-trigger a due ACK on lane 0 (ReliableUnordered) while flushing s3!
        let mut unordered_enqueued = 0usize;
        for round in 0..8u64 {
            let t_send = t.saturating_add_micros(round * 40_000);
            assert!(
                c3.try_send(
                    OutboundMessage::reliable_unordered(alloc::vec![1; 16]),
                    t_send,
                )
                .is_ok()
            );
            unordered_enqueued += 1;
            c3.flush(t_send);
            for d in c3.drain_outbound() {
                s3.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, t_send);
            }
            let t_ack = t_send.saturating_add_micros(30_000);
            s3.flush(t_ack);
            for d in s3.drain_outbound() {
                c3.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, t_ack);
            }
            t = t_ack;
        }
        assert_eq!(unordered_enqueued, 8);
        let tel3 = c3.telemetry(t).ok_or(WireError::OutOfBounds)?;
        assert_eq!(
            tel3.lanes[Lane::ReliableOrderedGameplay.index()].queued_messages,
            0,
            "sustained due-ACK pressure on lane 0 must never starve Gameplay ACK"
        );
        Ok(())
    }

    #[test]
    fn wave_b5_udp_close_all_retires_pending_and_replayed_auth_pending_cannot_stall()
    -> Result<(), WireError> {
        let server_kp = UdpServerKeypair::from_secret_bytes([71; 32]);
        let server_pk = server_kp.public_key();
        let psk = UdpPsk::new([72; 32]);
        let server_addr = UdpPeerAddr::Virtual(1);
        let client_addr = UdpPeerAddr::Virtual(2);
        let cfg = UdpConfig {
            handshake_retry_us: 50_000,
            handshake_timeout_us: 0,
            ..Default::default()
        };

        // 1. Codex P1-4: close_all_sessions between ServerAccept and HandshakeConfirm retires
        // pending handshake so delayed HandshakeConfirm creates 0 sessions!
        let mut s1 = UdpServerCore::new(
            server_kp.clone(),
            psk.clone(),
            [73; 32],
            reelback_core::SequentialAuthHook::default(),
            cfg.clone(),
            Timestamp::ZERO,
        );
        let mut c1 = UdpClientCore::new(
            server_addr,
            server_pk,
            psk.clone(),
            [74; 32],
            Vec::new(),
            cfg.clone(),
            Timestamp::ZERO,
        )?;
        for _ in 0..2 {
            for d in c1.drain_outbound() {
                s1.receive_datagram(client_addr, &d.payload, Timestamp::ZERO);
            }
            for d in s1.drain_outbound() {
                c1.receive_datagram(server_addr, &d.payload, Timestamp::ZERO);
            }
        }
        assert_eq!(s1.pending_handshake_count(), 1);
        let in_flight_confirm = c1.drain_outbound();
        assert_eq!(in_flight_confirm.len(), 1);
        s1.close_all_sessions(DisconnectReason::LocalClose(9));
        assert_eq!(s1.pending_handshake_count(), 0);
        for d in in_flight_confirm {
            s1.receive_datagram(client_addr, &d.payload, Timestamp::from_millis(5));
        }
        assert_eq!(s1.active_session_count(), 0);

        // 2. Gemini P1-5: replaying a single captured INNER_AUTH_PENDING (seq = 1) packet MUST
        // NOT reset `unacked_retries` indefinitely or block ClientHello recovery!
        let mut s2 = UdpServerCore::new_deferred_auth(
            server_kp,
            psk.clone(),
            [75; 32],
            cfg.clone(),
            Timestamp::ZERO,
        );
        let mut c2 = UdpClientCore::new(
            server_addr,
            server_pk,
            psk,
            [76; 32],
            b"replay-test".to_vec(),
            cfg,
            Timestamp::ZERO,
        )?;
        let mut captured_pending = Vec::new();
        for _ in 0..3 {
            for d in c2.drain_outbound() {
                s2.receive_datagram(client_addr, &d.payload, Timestamp::ZERO);
            }
            for d in s2.drain_outbound() {
                if d.payload.first() == Some(&TAG_DATA) {
                    captured_pending.push(d.payload.clone());
                }
                c2.receive_datagram(server_addr, &d.payload, Timestamp::ZERO);
            }
        }
        assert_eq!(captured_pending.len(), 1);
        // Now server disappears, and an attacker replays the captured seq=1 AuthPending every tick!
        let mut saw_hello_restart = false;
        for step in 1..=8u64 {
            let t = Timestamp::from_millis(step * 50);
            c2.receive_datagram(server_addr, &captured_pending[0], t);
            let _ = c2.poll_client(t, &mut Vec::new(), PollBudget::default());
            for d in c2.drain_outbound() {
                if d.payload.first() == Some(&TAG_CLIENT_HELLO) {
                    saw_hello_restart = true;
                }
            }
        }
        assert!(
            saw_hello_restart,
            "replayed INNER_AUTH_PENDING (seq=1) must never reset unacked_retries or stall ClientHello recovery"
        );
        Ok(())
    }
}
