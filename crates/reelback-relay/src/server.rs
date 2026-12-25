//! Zero-physics Mode C `RoomRelayServer` driving any [`reelback_core::TransportDriver`]
//! (including [`reelback_core::TransportMux`]).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use reelback_core::{
    BeforeFrame, DisconnectReason, KinematicSample, Lane, OutboundMessage, PeerId, PollBudget,
    PollOutcome, RelayAuthorityTable, RelayConfig, RelayError, SendError, SessionId, Timestamp,
    TransportDriver, TransportEvent,
};

use crate::protocol::{RelayWireMessage, decode_relay_message, encode_relay_message};

/// Maximum queued reliable control messages per peer awaiting `WouldBlock` retry.
const MAX_PENDING_CONTROL_PER_PEER: usize = 256;

/// Diagnostic record emitted whenever the relay rejects an invalid or unauthorized peer message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayRejectNotice {
    /// Sender peer whose message was rejected.
    pub peer: PeerId,
    /// Structured rejection cause.
    pub error: RelayError,
}

/// Cumulative relay counters for observability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RelayServerStats {
    /// Accepted authoritative state updates successfully enqueued to at least one remote peer.
    pub forwarded_states: u64,
    /// Aggregated collaborator pull batches successfully enqueued to their authoritative owner.
    pub forwarded_pulls: u64,
    /// Rejected updates (stale epoch, unauthorized peer, speedhack envelope, active barrier).
    pub rejected_messages: u64,
    /// Initiated `session_owner` failover migrations.
    pub owner_migrations: u64,
    /// Peers evicted for failing to acknowledge `TopologyBarrier` within timeout.
    pub barrier_evictions: u64,
}

/// Zero-physics Mode C room relay server enforcing single-owner `AuthorityBinding`,
/// leaky-bucket `KinematicEnvelopeSentinel`, simulation-tick-coupled aggregated collaborator pulls,
/// and timeout-guarded atomic `TopologyBarrier` failover.
pub struct RoomRelayServer {
    authority: RelayAuthorityTable,
    session_to_peer: BTreeMap<SessionId, PeerId>,
    peer_to_session: BTreeMap<PeerId, SessionId>,
    pending_control: BTreeMap<PeerId, VecDeque<RelayWireMessage>>,
    last_pull_tick: Option<BeforeFrame>,
    next_peer_id: u32,
    stats: RelayServerStats,
    recent_rejects: Vec<RelayRejectNotice>,
    event_scratch: Vec<TransportEvent>,
}

impl RoomRelayServer {
    /// Creates a new Mode C relay server starting with an empty live-peer set (no phantom
    /// pre-joined owner). The first peer connecting (or bound via [`Self::bind_session_peer`])
    /// becomes the live `session_owner`.
    pub fn new(config: RelayConfig, initial_owner: PeerId) -> Result<Self, RelayError> {
        let authority = RelayAuthorityTable::new_empty(config, initial_owner)?;
        Ok(Self {
            authority,
            session_to_peer: BTreeMap::new(),
            peer_to_session: BTreeMap::new(),
            pending_control: BTreeMap::new(),
            last_pull_tick: None,
            next_peer_id: initial_owner.0.wrapping_add(1).max(1),
            stats: RelayServerStats::default(),
            recent_rejects: Vec::new(),
            event_scratch: Vec::new(),
        })
    }

    /// Read-only view of the underlying Mode C [`RelayAuthorityTable`].
    #[inline]
    #[must_use]
    pub const fn authority(&self) -> &RelayAuthorityTable {
        &self.authority
    }

    /// Cumulative relay statistics.
    #[inline]
    #[must_use]
    pub const fn stats(&self) -> RelayServerStats {
        self.stats
    }

    /// Drains diagnostic rejection notices accumulated since the previous call.
    pub fn drain_rejects(&mut self) -> Vec<RelayRejectNotice> {
        core::mem::take(&mut self.recent_rejects)
    }

    /// Explicitly binds an authenticated `(session, peer)` pair (for hosts that assign `PeerId`
    /// externally via `AuthHook`).
    ///
    /// Rejects silent rebinding of an already-bound `session` or `peer` to a different identity
    /// (`RelayError::UnauthorizedPeer`) so no live peer can be orphaned in `RelayAuthorityTable`.
    /// Any entity bindings reassigned on empty-room join are queued for delivery on the next `tick`.
    pub fn bind_session_peer(
        &mut self,
        session: SessionId,
        peer: PeerId,
    ) -> Result<(), RelayError> {
        if let Some(&existing_peer) = self.session_to_peer.get(&session) {
            if existing_peer != peer {
                return Err(RelayError::UnauthorizedPeer);
            }
            return Ok(());
        }
        if let Some(&existing_session) = self.peer_to_session.get(&peer)
            && existing_session != session
        {
            return Err(RelayError::UnauthorizedPeer);
        }
        self.session_to_peer.insert(session, peer);
        self.peer_to_session.insert(peer, session);
        let reassigned = self.authority.join_peer(peer);
        if !reassigned.is_empty() {
            let queue = self.pending_control.entry(peer).or_default();
            for binding in reassigned {
                if queue.len() < MAX_PENDING_CONTROL_PER_PEER {
                    queue.push_back(RelayWireMessage::AuthorityGrant { binding });
                }
            }
        }
        Ok(())
    }

    /// Looks up the [`PeerId`] bound to `session`.
    #[must_use]
    pub fn peer_for_session(&self, session: SessionId) -> Option<PeerId> {
        self.session_to_peer.get(&session).copied()
    }

    /// Allocates an unoccupied non-zero [`PeerId`], avoiding collisions with externally bound peers.
    fn alloc_peer_id(&mut self) -> Option<PeerId> {
        let start = self.next_peer_id.max(1);
        let mut candidate = start;
        loop {
            let pid = PeerId(candidate);
            let occupied =
                self.peer_to_session.contains_key(&pid) || self.authority.is_peer_live(pid);
            let next = candidate.wrapping_add(1).max(1);
            if !occupied {
                self.next_peer_id = next;
                return Some(pid);
            }
            candidate = next;
            if candidate == start {
                return None;
            }
        }
    }

    /// Unified, idempotent peer disconnect path ensuring session maps, pending control queues,
    /// `RelayAuthorityTable` live-peer & failover state, and transport teardown always stay atomic.
    fn disconnect_peer<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        close_transport_reason: Option<DisconnectReason>,
        now: Timestamp,
        sim_tick: BeforeFrame,
    ) {
        let session = self.peer_to_session.remove(&peer);
        if let Some(sess) = session {
            if self.session_to_peer.get(&sess) == Some(&peer) {
                self.session_to_peer.remove(&sess);
            }
            if let Some(reason) = close_transport_reason {
                driver.disconnect(sess, reason);
            }
        }
        self.pending_control.remove(&peer);
        if !self.authority.is_peer_live(peer) {
            return;
        }
        let report = self.authority.on_peer_disconnected_at(peer, sim_tick, now);
        if let Some((new_owner, epoch)) = report.owner_migration {
            self.stats.owner_migrations = self.stats.owner_migrations.saturating_add(1);
            let _ = self.broadcast(
                driver,
                None,
                &RelayWireMessage::TopologySync {
                    topology_epoch: epoch,
                    session_owner: new_owner,
                },
                now,
                sim_tick,
            );
        }
        for binding in report.released_entities {
            let _ = self.broadcast(
                driver,
                None,
                &RelayWireMessage::AuthorityGrant { binding },
                now,
                sim_tick,
            );
        }
    }

    /// Sends current topology epoch, all active entity `AuthorityGrant`s, and active
    /// `TeleportAuthorized` epochs to a newly connected peer so late joiners and empty-room
    /// reconnects start with exact authority state.
    fn sync_peer_snapshot<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        now: Timestamp,
        sim_tick: BeforeFrame,
    ) {
        let sync = RelayWireMessage::TopologySync {
            topology_epoch: self.authority.topology_epoch(),
            session_owner: self.authority.session_owner(),
        };
        if !self.send_to_peer(driver, peer, &sync, now, sim_tick) {
            return;
        }
        let snapshots: Vec<(reelback_core::AuthorityBinding, u32)> = self
            .authority
            .leases()
            .map(|l| (l.binding, l.teleport_epoch))
            .collect();
        for (binding, teleport_epoch) in snapshots {
            let entity = binding.entity;
            if !self.send_to_peer(
                driver,
                peer,
                &RelayWireMessage::AuthorityGrant { binding },
                now,
                sim_tick,
            ) {
                return;
            }
            if teleport_epoch > 0
                && !self.send_to_peer(
                    driver,
                    peer,
                    &RelayWireMessage::TeleportAuthorized {
                        entity,
                        teleport_epoch,
                    },
                    now,
                    sim_tick,
                )
            {
                return;
            }
        }
    }

    /// Advances the relay server by flushing pending reliable control messages, enforcing
    /// `TopologyBarrier` timeout eviction, expiring timed-out guest leases, polling `driver` up
    /// to `budget`, validating inbound Mode C packets, and forwarding simulation-tick-coupled
    /// aggregated collaborator pulls.
    pub fn tick<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        now: Timestamp,
        sim_tick: BeforeFrame,
        budget: PollBudget,
    ) -> PollOutcome {
        // 0. Retry any reliable control frames deferred by transient `WouldBlock`.
        self.flush_pending_controls(driver, now, sim_tick);

        // 1. Evict stalled peers if `TopologyBarrier` exceeded `topology_barrier_timeout_us`.
        let timeout_report = self.authority.poll_barrier_timeout(now, sim_tick);
        if !timeout_report.evicted_peers.is_empty() {
            self.stats.barrier_evictions = self
                .stats
                .barrier_evictions
                .saturating_add(timeout_report.evicted_peers.len() as u64);
            for evicted in timeout_report.evicted_peers {
                self.pending_control.remove(&evicted);
                if let Some(sess) = self.peer_to_session.remove(&evicted) {
                    if self.session_to_peer.get(&sess) == Some(&evicted) {
                        self.session_to_peer.remove(&sess);
                    }
                    driver.disconnect(sess, DisconnectReason::TimedOut);
                }
            }
            if let Some((new_owner, epoch)) = timeout_report.owner_migration {
                self.stats.owner_migrations = self.stats.owner_migrations.saturating_add(1);
                let _ = self.broadcast(
                    driver,
                    None,
                    &RelayWireMessage::TopologySync {
                        topology_epoch: epoch,
                        session_owner: new_owner,
                    },
                    now,
                    sim_tick,
                );
            }
            for binding in timeout_report.released_entities {
                let _ = self.broadcast(
                    driver,
                    None,
                    &RelayWireMessage::AuthorityGrant { binding },
                    now,
                    sim_tick,
                );
            }
        }

        // 2. Auto-release expired guest leases back to `session_owner` and broadcast new epochs.
        let expired = self.authority.expire_guest_leases(now, sim_tick);
        for binding in expired {
            let _ = self.broadcast(
                driver,
                None,
                &RelayWireMessage::AuthorityGrant { binding },
                now,
                sim_tick,
            );
        }

        // 3. Poll transport events reusing `self.event_scratch` allocation capacity.
        self.event_scratch.clear();
        let mut outcome = driver.poll(now, &mut self.event_scratch, budget);
        let mut events = core::mem::take(&mut self.event_scratch);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connected { session, .. } => {
                    let (peer, reassigned) =
                        if let Some(&existing) = self.session_to_peer.get(&session) {
                            let reassigned = if !self.authority.is_peer_live(existing) {
                                self.authority.join_peer(existing)
                            } else {
                                Vec::new()
                            };
                            (existing, reassigned)
                        } else {
                            let preferred = self.authority.session_owner();
                            let assigned = if self.session_to_peer.is_empty()
                                && !self.authority.is_peer_live(preferred)
                            {
                                preferred
                            } else if let Some(pid) = self.alloc_peer_id() {
                                pid
                            } else {
                                driver.disconnect(session, DisconnectReason::TransportFault(8));
                                continue;
                            };
                            self.session_to_peer.insert(session, assigned);
                            self.peer_to_session.insert(assigned, session);
                            let reassigned = self.authority.join_peer(assigned);
                            (assigned, reassigned)
                        };
                    // Sync complete room topology + existing authority bindings to the new peer.
                    self.sync_peer_snapshot(driver, peer, now, sim_tick);
                    // Broadcast any empty-room reassignments to other peers if any exist.
                    for binding in reassigned {
                        let _ = self.broadcast(
                            driver,
                            Some(peer),
                            &RelayWireMessage::AuthorityGrant { binding },
                            now,
                            sim_tick,
                        );
                    }
                }
                TransportEvent::Disconnected { session, .. } => {
                    if let Some(&peer) = self.session_to_peer.get(&session) {
                        self.disconnect_peer(driver, peer, None, now, sim_tick);
                    }
                }
                TransportEvent::Message(msg) => {
                    let Some(&peer) = self.session_to_peer.get(&msg.session) else {
                        continue;
                    };
                    let Ok(wire_msg) = decode_relay_message(&msg.payload) else {
                        self.record_reject(peer, RelayError::InvalidVector);
                        continue;
                    };
                    // Enforce semantic lane purity (structural control on Lane 2, states/pulls on Lane 0).
                    if msg.lane != wire_msg.required_lane() {
                        self.record_reject(peer, RelayError::UnauthorizedPeer);
                        continue;
                    }
                    self.handle_message(driver, peer, wire_msg, now, sim_tick);
                }
                TransportEvent::Connecting { .. } | TransportEvent::PayloadLimitsChanged { .. } => {
                }
            }
        }
        self.event_scratch = events;

        // 4. Advance collaborator pull TTL strictly by simulation tick `BeforeFrame` (never
        //    double-decaying when `tick()` is polled multiple times within the same `BeforeFrame`).
        let elapsed_sim_ticks = match self.last_pull_tick {
            None => 1u64,
            Some(prev) if sim_tick.get() > prev.get() => sim_tick.get() - prev.get(),
            Some(_) => 0u64,
        };
        if elapsed_sim_ticks > 0 {
            self.last_pull_tick = Some(sim_tick);
            let pull_batches = self
                .authority
                .tick_and_collect_owner_pulls_for_ticks(elapsed_sim_ticks);
            for batch in pull_batches {
                let fwd = RelayWireMessage::CollaboratorPull {
                    entity: batch.entity,
                    pull_xyz: batch.pull_xyz,
                    ttl_ticks: batch.ttl_ticks,
                };
                if self.send_to_peer(driver, batch.owner, &fwd, now, sim_tick) {
                    self.stats.forwarded_pulls = self.stats.forwarded_pulls.saturating_add(1);
                }
            }
        }

        // Report pending control retries, barrier timeout, and earliest guest lease expiry.
        if self.pending_control.values().any(|q| !q.is_empty()) {
            outcome.has_pending_work = true;
        }
        if let Some(started) = self.authority.barrier().started_at() {
            let deadline =
                started.saturating_add_micros(self.authority.config().topology_barrier_timeout_us);
            outcome.next_wakeup = Some(match outcome.next_wakeup {
                Some(cur) if cur < deadline => cur,
                _ => deadline,
            });
        }
        if let Some(expiry) = self.authority.next_lease_expiry() {
            outcome.next_wakeup = Some(match outcome.next_wakeup {
                Some(cur) if cur < expiry => cur,
                _ => expiry,
            });
        }
        outcome
    }

    fn handle_message<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        msg: RelayWireMessage,
        now: Timestamp,
        sim_tick: BeforeFrame,
    ) {
        match msg {
            RelayWireMessage::RegisterEntity { entity, position_m } => {
                match self
                    .authority
                    .register_entity(entity, peer, sim_tick, Some(position_m), now)
                {
                    Ok(binding) => {
                        let _ = self.broadcast(
                            driver,
                            None,
                            &RelayWireMessage::AuthorityGrant { binding },
                            now,
                            sim_tick,
                        );
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::RequestGuestLease { entity, hop_depth } => {
                match self
                    .authority
                    .request_guest_island_lease(entity, peer, hop_depth, sim_tick, now)
                {
                    Ok(binding) => {
                        let _ = self.broadcast(
                            driver,
                            None,
                            &RelayWireMessage::AuthorityGrant { binding },
                            now,
                            sim_tick,
                        );
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::ReleaseAuthority { entity } => {
                match self
                    .authority
                    .release_to_session_owner(entity, peer, sim_tick)
                {
                    Ok(binding) => {
                        let _ = self.broadcast(
                            driver,
                            None,
                            &RelayWireMessage::AuthorityGrant { binding },
                            now,
                            sim_tick,
                        );
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::AuthorizeTeleport { entity } => {
                match self.authority.authorize_teleport(entity, peer) {
                    Ok(teleport_epoch) => {
                        let _ = self.broadcast(
                            driver,
                            None,
                            &RelayWireMessage::TeleportAuthorized {
                                entity,
                                teleport_epoch,
                            },
                            now,
                            sim_tick,
                        );
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::TopologyAck { topology_epoch } => {
                match self.authority.ack_topology_epoch(peer, topology_epoch) {
                    Ok(barrier_lifted) => {
                        if barrier_lifted {
                            // Immediately reclaim any guest leases that expired while the barrier
                            // was active before processing subsequent messages in this same poll!
                            let expired = self.authority.expire_guest_leases(now, sim_tick);
                            for binding in expired {
                                let _ = self.broadcast(
                                    driver,
                                    None,
                                    &RelayWireMessage::AuthorityGrant { binding },
                                    now,
                                    sim_tick,
                                );
                            }
                        }
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::StateUpdate {
                entity,
                authority_epoch,
                teleport_epoch,
                position_m,
                payload,
            } => {
                let sample = KinematicSample {
                    position_m,
                    observed_at: now,
                    teleport_epoch,
                };
                match self.authority.validate_and_accept_state(
                    peer,
                    entity,
                    authority_epoch,
                    sample,
                ) {
                    Ok(()) => {
                        let fwd = RelayWireMessage::StateUpdate {
                            entity,
                            authority_epoch,
                            teleport_epoch,
                            position_m,
                            payload,
                        };
                        if self.broadcast(driver, Some(peer), &fwd, now, sim_tick) > 0 {
                            self.stats.forwarded_states =
                                self.stats.forwarded_states.saturating_add(1);
                        }
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::CollaboratorPull {
                entity,
                pull_xyz,
                ttl_ticks,
            } => {
                if let Err(err) = self
                    .authority
                    .submit_collaborator_pull(peer, entity, pull_xyz, ttl_ticks)
                {
                    self.record_reject(peer, err);
                }
            }
            RelayWireMessage::AuthorityGrant { .. }
            | RelayWireMessage::TeleportAuthorized { .. }
            | RelayWireMessage::TopologySync { .. } => {
                // Server-only outbound control messages rejected if spoofed by a client.
                self.record_reject(peer, RelayError::UnauthorizedPeer);
            }
        }
    }

    fn record_reject(&mut self, peer: PeerId, error: RelayError) {
        self.stats.rejected_messages = self.stats.rejected_messages.saturating_add(1);
        if self.recent_rejects.len() < 256 {
            self.recent_rejects.push(RelayRejectNotice { peer, error });
        }
    }

    fn flush_pending_controls<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        now: Timestamp,
        sim_tick: BeforeFrame,
    ) {
        let peers: Vec<PeerId> = self.pending_control.keys().copied().collect();
        for peer in peers {
            let Some(&session) = self.peer_to_session.get(&peer) else {
                self.pending_control.remove(&peer);
                continue;
            };
            let mut fatal_error = false;
            let mut empty_queue = false;
            if let Some(queue) = self.pending_control.get_mut(&peer) {
                while let Some(msg) = queue.front() {
                    let Ok(bytes) = encode_relay_message(msg) else {
                        let _ = queue.pop_front();
                        continue;
                    };
                    let out = OutboundMessage::reliable_ordered(bytes);
                    match driver.try_send(session, out) {
                        Ok(()) => {
                            let _ = queue.pop_front();
                        }
                        Err(rej) if rej.error == SendError::WouldBlock => break,
                        Err(_) => {
                            fatal_error = true;
                            break;
                        }
                    }
                }
                empty_queue = queue.is_empty();
            }
            if fatal_error {
                self.disconnect_peer(
                    driver,
                    peer,
                    Some(DisconnectReason::TransportFault(9)),
                    now,
                    sim_tick,
                );
            } else if empty_queue {
                self.pending_control.remove(&peer);
            }
        }
    }

    fn broadcast<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        exclude: Option<PeerId>,
        msg: &RelayWireMessage,
        now: Timestamp,
        sim_tick: BeforeFrame,
    ) -> usize {
        let peers: Vec<PeerId> = self.peer_to_session.keys().copied().collect();
        let mut sent = 0usize;
        for peer in peers {
            if exclude == Some(peer) {
                continue;
            }
            if self.send_to_peer(driver, peer, msg, now, sim_tick) {
                sent += 1;
            }
        }
        sent
    }

    /// Sends `msg` to `peer`, returning `true` if successfully enqueued to transport or deferred in
    /// the bounded reliable-control retry queue. Permanent Lane-2 control failures or retry-queue
    /// overflow invoke [`Self::disconnect_peer`] atomically so authority tables never retain ghosts.
    fn send_to_peer<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        msg: &RelayWireMessage,
        now: Timestamp,
        sim_tick: BeforeFrame,
    ) -> bool {
        let Some(&session) = self.peer_to_session.get(&peer) else {
            return false;
        };
        let lane = msg.required_lane();
        if lane == Lane::ReliableOrdered
            && self
                .pending_control
                .get(&peer)
                .is_some_and(|q| !q.is_empty())
        {
            // Preserve strict FIFO ordering on Lane 2 when earlier control frames await retry.
            let queue = self.pending_control.entry(peer).or_default();
            if queue.len() < MAX_PENDING_CONTROL_PER_PEER {
                queue.push_back(msg.clone());
                return true;
            }
            self.disconnect_peer(
                driver,
                peer,
                Some(DisconnectReason::TransportFault(9)),
                now,
                sim_tick,
            );
            return false;
        }
        let Ok(bytes) = encode_relay_message(msg) else {
            return false;
        };
        let out = match lane {
            Lane::UnreliableFast => {
                if matches!(msg, RelayWireMessage::StateUpdate { .. }) {
                    OutboundMessage::fast_snapshot(bytes, None)
                } else {
                    OutboundMessage::fast_input(bytes, None)
                }
            }
            Lane::ReliableBulk => OutboundMessage::reliable_bulk(bytes),
            Lane::ReliableOrdered => OutboundMessage::reliable_ordered(bytes),
        };
        match driver.try_send(session, out) {
            Ok(()) => true,
            Err(rej) if lane == Lane::ReliableOrdered && rej.error == SendError::WouldBlock => {
                let queue = self.pending_control.entry(peer).or_default();
                if queue.len() < MAX_PENDING_CONTROL_PER_PEER {
                    queue.push_back(msg.clone());
                    true
                } else {
                    self.disconnect_peer(
                        driver,
                        peer,
                        Some(DisconnectReason::TransportFault(9)),
                        now,
                        sim_tick,
                    );
                    false
                }
            }
            Err(_) if lane == Lane::ReliableOrdered => {
                // Permanent Lane-2 structural control failure: fail closed and migrate ownership.
                self.disconnect_peer(
                    driver,
                    peer,
                    Some(DisconnectReason::TransportFault(9)),
                    now,
                    sim_tick,
                );
                false
            }
            Err(_) => false,
        }
    }
}
