//! Zero-physics Mode C `RoomRelayServer` driving any [`reelback_core::TransportDriver`]
//! (including [`reelback_core::TransportMux`]).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use reelback_core::{
    BeforeFrame, DisconnectReason, EntityKey, KinematicSample, Lane, OutboundMessage, PeerId,
    PollBudget, PollBudgetDecision, PollBudgetTracker, PollOutcome, RelayAuthorityTable,
    RelayConfig, RelayError, SendError, SessionId, Timestamp, TransportDriver, TransportEvent,
};

use crate::protocol::{
    MAX_RELAY_STATE_PAYLOAD, RelayCodecError, RelayStateSample, RelayWireMessage,
    decode_relay_message, encode_post_teleport_state, encode_relay_message, encode_snapshot,
};

/// Maximum queued reliable control messages per peer awaiting `WouldBlock` retry.
const MAX_PENDING_CONTROL_PER_PEER: usize = 256;

// Per tick, shared by all joining peers. Keep headroom for live control traffic.
const SNAPSHOT_MESSAGES: usize = 64;
const SNAPSHOT_BYTES: usize = 16 * 1024;

/// Room limits for verified state payloads. Metadata is bounded by RelayConfig::max_entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayServerConfig {
    /// Per-entity payload ceiling, up to MAX_RELAY_STATE_PAYLOAD.
    pub max_state_payload_bytes: usize,
    /// Total retained application bytes in this room.
    pub max_cached_state_bytes: usize,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            max_state_payload_bytes: MAX_RELAY_STATE_PAYLOAD,
            max_cached_state_bytes: 4 * 1024 * 1024,
        }
    }
}

#[derive(Default, Clone, Copy)]
struct SnapshotCursor {
    topology_sent: bool,
    ready_sent: bool,
    // High-water mark of the forward scan, unchanged by a dirty replay.
    last_grant: Option<EntityKey>,
    sent_teleport: Option<EntityKey>,
    state_pending: Option<EntityKey>,
    sent_refresh: Option<EntityKey>,
}

#[derive(Default)]
struct DeferredReadyUpdate {
    frozen_page_sample: Option<RelayStateSample>,
    latest_post_teleport_sample: Option<RelayStateSample>,
}

#[derive(Default)]
struct SnapshotSyncState {
    cursor: SnapshotCursor,
    // A subset of registered keys (bounded by max_entities). Despawn removes the key.
    dirty_behind_cursor: BTreeSet<EntityKey>,
    // Coalesce datagrams lost during the forward scan into one state-only pass.
    refresh: BTreeSet<EntityKey>,
    refreshed_once: BTreeSet<EntityKey>,
    // One bootstrap authorization per grant. Later epochs coalesce until Ready.
    teleports: BTreeSet<EntityKey>,
    authorized: BTreeSet<EntityKey>,
    // Preserve the last authorized sample only if a later teleport would overtake
    // a pending page. Never replay a bootstrap-only StateSnapshot after Ready.
    after_ready: BTreeMap<EntityKey, DeferredReadyUpdate>,
}

impl SnapshotSyncState {
    fn invalidate(&mut self, entity: EntityKey) {
        if self.cursor.state_pending == Some(entity) {
            self.cursor.state_pending = None;
        }
        self.refresh.remove(&entity);
        self.refreshed_once.remove(&entity);
        self.teleports.remove(&entity);
        self.authorized.remove(&entity);
        self.after_ready.remove(&entity);
    }

    // Return true when the cursor will deliver this change on the reliable lane.
    fn on_control(
        &mut self,
        message: &RelayWireMessage,
        states: &BTreeMap<EntityKey, RelayStateSample>,
    ) -> bool {
        if self.cursor.ready_sent {
            match message {
                RelayWireMessage::TeleportAuthorized { entity, .. } => {
                    if self.cursor.state_pending == Some(*entity) {
                        self.cursor.state_pending = None;
                    }
                    return self.after_ready.contains_key(entity);
                }
                RelayWireMessage::AuthorityGrant { binding } => self.invalidate(binding.entity),
                RelayWireMessage::EntityDespawned { entity, .. } => self.invalidate(*entity),
                _ => {}
            }
            return false;
        }
        let entity = match message {
            RelayWireMessage::AuthorityGrant { binding } => binding.entity,
            RelayWireMessage::TeleportAuthorized { entity, .. } => {
                if Some(*entity) <= self.cursor.last_grant
                    && !self.dirty_behind_cursor.contains(entity)
                {
                    if self.authorized.contains(entity) {
                        let pending = self.cursor.state_pending == Some(*entity)
                            || self.refresh.contains(entity);
                        self.after_ready
                            .entry(*entity)
                            .or_insert_with(|| DeferredReadyUpdate {
                                frozen_page_sample: if pending {
                                    states.get(entity).cloned()
                                } else {
                                    None
                                },
                                latest_post_teleport_sample: None,
                            });
                    } else {
                        self.teleports.insert(*entity);
                    }
                }
                return true;
            }
            RelayWireMessage::EntityDespawned { entity, .. } => {
                self.invalidate(*entity);
                self.dirty_behind_cursor.remove(entity);
                return Some(*entity) > self.cursor.last_grant;
            }
            RelayWireMessage::TopologyReady { .. } => return true,
            _ => return false,
        };
        if Some(entity) <= self.cursor.last_grant {
            self.invalidate(entity);
            self.dirty_behind_cursor.insert(entity);
        }
        true
    }

    fn on_state(
        &mut self,
        entity: EntityKey,
        first: bool,
        states: &BTreeMap<EntityKey, RelayStateSample>,
    ) -> bool {
        if let Some(deferred) = self.after_ready.get_mut(&entity) {
            deferred.latest_post_teleport_sample = states.get(&entity).cloned();
            return true;
        }
        if self.cursor.ready_sent {
            return false;
        }
        // Pending samples read the live cache. Start datagrams only once the
        // recipient has a grant and the corresponding teleport authorization.
        if Some(entity) > self.cursor.last_grant
            || self.cursor.state_pending == Some(entity)
            || self.dirty_behind_cursor.contains(&entity)
        {
            return true;
        }
        if first || !self.refreshed_once.contains(&entity) {
            self.refresh.insert(entity);
        }
        self.teleports.contains(&entity)
    }

    fn sample<'a>(
        &'a self,
        key: EntityKey,
        states: &'a BTreeMap<EntityKey, RelayStateSample>,
    ) -> Option<&'a RelayStateSample> {
        match self.after_ready.get(&key) {
            Some(deferred) => deferred.frozen_page_sample.as_ref(),
            None => states.get(&key),
        }
    }
}

// Probe a copy so backpressure cannot spend another peer's allowance. Preserve
// oversized-frame diagnostics even when the frame never reaches the driver.
fn provisional_budget(budget: &mut PollBudgetTracker, bytes: usize) -> Option<PollBudgetTracker> {
    let mut next = *budget;
    match next.try_consume(bytes) {
        PollBudgetDecision::Accept => Some(next),
        PollBudgetDecision::OversizedForBudget { min_bytes } => {
            budget.record_blocked(min_bytes);
            None
        }
        _ => None,
    }
}

enum SendStep {
    Skipped,
    Sent,
    SentWithMore,
}

// Start after the previous successful send, even if that peer has since left.
// Only peers that made progress and have more work enter the next round.
fn drain_round_robin(
    peers: &mut Vec<PeerId>,
    mut after: Option<PeerId>,
    budget: &mut PollBudgetTracker,
    mut send_one: impl FnMut(PeerId, &mut PollBudgetTracker) -> SendStep,
) -> Option<PeerId> {
    let split = peers.partition_point(|&peer| Some(peer) <= after);
    peers.rotate_left(split);
    while !peers.is_empty() && !budget.events_exhausted() {
        peers.retain(|&peer| {
            if budget.events_exhausted() {
                return false;
            }
            let step = send_one(peer, budget);
            if matches!(step, SendStep::Skipped) {
                return false;
            }
            after = Some(peer);
            matches!(step, SendStep::SentWithMore)
        });
    }
    after
}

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
    frame_time: Timestamp,
    authority: RelayAuthorityTable,
    session_to_peer: BTreeMap<SessionId, PeerId>,
    peer_to_session: BTreeMap<PeerId, SessionId>,
    pending_control: BTreeMap<PeerId, VecDeque<(u32, OutboundMessage)>>,
    control_after: Option<PeerId>,
    snapshot_after: Option<PeerId>,
    blocked_this_tick: BTreeSet<PeerId>,
    limits: RelayServerConfig,
    states: BTreeMap<EntityKey, RelayStateSample>,
    cached_bytes: usize,
    barrier_announced: bool,
    // Range seeks avoid materializing a room-sized lease vector for every new peer.
    registered: BTreeSet<EntityKey>,
    snapshots: BTreeMap<PeerId, SnapshotSyncState>,
    recipients: Vec<PeerId>,
    failures: BTreeMap<PeerId, SessionId>,
    last_sim_tick: BeforeFrame,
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
        Self::with_config(config, initial_owner, RelayServerConfig::default())
    }

    /// Creates a room with explicit application payload limits.
    pub fn with_config(
        config: RelayConfig,
        initial_owner: PeerId,
        limits: RelayServerConfig,
    ) -> Result<Self, RelayError> {
        if initial_owner == PeerId::SERVER
            || limits.max_state_payload_bytes > MAX_RELAY_STATE_PAYLOAD
            || u32::try_from(config.max_entities).is_err()
        {
            return Err(RelayError::InvalidConfig);
        }
        let authority = RelayAuthorityTable::new_empty(config, initial_owner)?;
        Ok(Self {
            frame_time: Timestamp::ZERO,
            authority,
            limits,
            states: BTreeMap::new(),
            cached_bytes: 0,
            barrier_announced: false,
            session_to_peer: BTreeMap::new(),
            peer_to_session: BTreeMap::new(),
            pending_control: BTreeMap::new(),
            control_after: None,
            snapshot_after: None,
            blocked_this_tick: BTreeSet::new(),
            registered: BTreeSet::new(),
            snapshots: BTreeMap::new(),
            failures: BTreeMap::new(),
            last_sim_tick: BeforeFrame::ZERO,
            recipients: Vec::new(),
            last_pull_tick: None,
            next_peer_id: initial_owner.0.wrapping_add(1).max(1),
            stats: RelayServerStats::default(),
            recent_rejects: Vec::new(),
            event_scratch: Vec::new(),
        })
    }

    /// Latest accepted state, retained across owner changes until despawn.
    pub fn latest_state(&self, entity: EntityKey) -> Option<&RelayStateSample> {
        self.states.get(&entity)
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
    /// Empty-room reassignments use the highest simulation tick observed by [`Self::tick`]
    /// (zero before the first tick). To stamp a rejoin with a new frame, deliver the authenticated
    /// [`TransportEvent::Connected`] during that frame's [`Self::tick`].
    pub fn bind_session_peer(
        &mut self,
        session: SessionId,
        peer: PeerId,
    ) -> Result<(), RelayError> {
        if peer == PeerId::SERVER {
            return Err(RelayError::UnauthorizedPeer);
        }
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
        // Reassignments on the first join are stamped with the room's current simulation tick.
        self.authority.join_peer(peer, self.last_sim_tick);
        self.snapshots.insert(peer, SnapshotSyncState::default());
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
        self.snapshots.remove(&peer);
        if !self.authority.is_peer_live(peer) {
            return;
        }
        let report = self.authority.on_peer_disconnected_at(peer, sim_tick, now);
        if report.owner_migration.is_some() {
            self.restart_topology();
        }
        for binding in report
            .released_entities
            .into_iter()
            .chain(self.authority.expire_guest_leases(now, sim_tick))
        {
            let _ = self.broadcast(driver, None, &RelayWireMessage::AuthorityGrant { binding });
        }
    }

    fn drain_failures<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        now: Timestamp,
        tick: BeforeFrame,
    ) {
        while let Some((peer, session)) = self.failures.pop_first() {
            if self.peer_to_session.get(&peer) == Some(&session) {
                self.disconnect_peer(
                    driver,
                    peer,
                    Some(DisconnectReason::TransportFault(9)),
                    now,
                    tick,
                );
            }
        }
    }

    // A stale control FIFO may hold the only copy of a grant or despawn. Replace the
    // entire mirror on a new topology, including peers interrupted during bootstrap.
    fn restart_topology(&mut self) {
        self.stats.owner_migrations = self.stats.owner_migrations.saturating_add(1);
        self.pending_control.clear();
        self.barrier_announced = false;
        for &peer in self.peer_to_session.keys() {
            self.snapshots.insert(peer, SnapshotSyncState::default());
        }
    }

    // Build one ordered frame without committing the cursor. Missing pending components
    // are skipped if the entity was despawned between pages.
    fn next_snapshot_frame(
        &self,
        peer: PeerId,
        sync: &SnapshotSyncState,
    ) -> Result<(Vec<u8>, SnapshotCursor), RelayCodecError> {
        use core::ops::Bound::{Excluded, Unbounded};
        let mut cursor = sync.cursor;
        cursor.sent_refresh = None;
        cursor.sent_teleport = None;
        let topology_epoch = self.authority.topology_epoch();
        if cursor.ready_sent {
            let (&key, update) = sync
                .after_ready
                .first_key_value()
                .ok_or(RelayCodecError::Malformed)?;
            if cursor.state_pending.take() == Some(key) {
                let sample = update
                    .latest_post_teleport_sample
                    .as_ref()
                    .ok_or(RelayCodecError::Malformed)?;
                return Ok((encode_post_teleport_state(sample)?, cursor));
            }
            cursor.state_pending = update.latest_post_teleport_sample.as_ref().map(|_| key);
            let teleport = RelayWireMessage::TeleportAuthorized {
                entity: key,
                teleport_epoch: self
                    .authority
                    .lease(key)
                    .ok_or(RelayCodecError::Malformed)?
                    .teleport_epoch,
            };
            return Ok((encode_relay_message(&teleport)?, cursor));
        }
        if !cursor.topology_sent {
            cursor.topology_sent = true;
            let header = RelayWireMessage::TopologySync {
                topology_epoch,
                session_owner: self.authority.session_owner(),
                local_peer_id: peer,
            };
            return Ok((encode_relay_message(&header)?, cursor));
        }
        if let Some(&key) = sync.teleports.first() {
            let lease = self
                .authority
                .lease(key)
                .ok_or(RelayCodecError::Malformed)?;
            cursor.sent_teleport = Some(key);
            let teleport = RelayWireMessage::TeleportAuthorized {
                entity: key,
                teleport_epoch: lease.teleport_epoch,
            };
            return Ok((encode_relay_message(&teleport)?, cursor));
        }
        if let Some(key) = cursor.state_pending.take()
            && let Some(state) = sync.sample(key, &self.states)
        {
            return Ok((encode_snapshot(state)?, cursor));
        }
        let start = cursor.last_grant.map_or(Unbounded, Excluded);
        if let Some(&key) = self
            .registered
            .range((start, Unbounded))
            .next()
            .or_else(|| sync.dirty_behind_cursor.first())
        {
            let lease = self
                .authority
                .lease(key)
                .ok_or(RelayCodecError::Malformed)?;
            cursor.last_grant = cursor.last_grant.max(Some(key));

            cursor.state_pending = Some(key);
            let grant = RelayWireMessage::AuthorityGrant {
                binding: lease.binding,
            };
            return Ok((encode_relay_message(&grant)?, cursor));
        }
        if let Some(&key) = sync.refresh.first() {
            let state = sync
                .sample(key, &self.states)
                .ok_or(RelayCodecError::Malformed)?;
            cursor.sent_refresh = Some(key);
            return Ok((encode_snapshot(state)?, cursor));
        }
        let ready = RelayWireMessage::InitialStateReady {
            topology_epoch,
            entity_count: self.registered.len() as u32,
            migrating: self.authority.barrier().is_active(),
        };
        cursor.ready_sent = true;
        Ok((encode_relay_message(&ready)?, cursor))
    }

    fn sync_peer_snapshots<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        budget: &mut PollBudgetTracker,
    ) {
        let mut peers = core::mem::take(&mut self.recipients);
        // A live grant or despawn can invalidate the final deferred update between ticks.
        self.snapshots
            .retain(|_, sync| !sync.cursor.ready_sent || !sync.after_ready.is_empty());
        // Complete one header round before spending any remaining slots on pages.
        for headers_only in [true, false] {
            if budget.events_exhausted() {
                break;
            }
            peers.clear();
            peers.extend(self.snapshots.iter().filter_map(|(&peer, sync)| {
                (headers_only != sync.cursor.topology_sent
                    && !self.pending_control.contains_key(&peer)
                    && !self.failures.contains_key(&peer)
                    && !self.blocked_this_tick.contains(&peer))
                .then_some(peer)
            }));
            self.snapshot_after =
                drain_round_robin(&mut peers, self.snapshot_after, budget, |peer, budget| {
                    self.send_snapshot_frame(driver, peer, budget)
                });
        }
        self.recipients = peers;
    }

    fn send_snapshot_frame<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        budget: &mut PollBudgetTracker,
    ) -> SendStep {
        let Some(&session) = self.peer_to_session.get(&peer) else {
            self.snapshots.remove(&peer);
            return SendStep::Skipped;
        };
        let Some(sync) = self.snapshots.get(&peer) else {
            return SendStep::Skipped;
        };
        let header = !sync.cursor.topology_sent;
        let Ok((payload, next)) = self.next_snapshot_frame(peer, sync) else {
            self.failures.insert(peer, session);
            return SendStep::Skipped;
        };
        let Some(charged) = provisional_budget(budget, payload.len()) else {
            return SendStep::Skipped;
        };
        // The cursor itself is the retry record. A frozen frame could replay a stale
        // sample after a handoff or despawn.
        if let Err(rejected) = driver.try_send(
            session,
            OutboundMessage::reliable_ordered(payload),
            self.frame_time,
        ) {
            if rejected.error == SendError::WouldBlock {
                self.blocked_this_tick.insert(peer);
            } else {
                self.failures.insert(peer, session);
            }
            return SendStep::Skipped;
        }
        *budget = charged;
        let Some(sync) = self.snapshots.get_mut(&peer) else {
            return SendStep::Sent;
        };
        if sync.cursor.ready_sent {
            // Keep the entry until both its authorization and optional sample are accepted.
            if next.state_pending.is_none() {
                sync.after_ready.pop_first();
            }
        } else if next.ready_sent {
            self.barrier_announced |= self.authority.barrier().is_active();
        } else if let Some(key) = next.sent_teleport {
            sync.teleports.remove(&key);
            sync.authorized.insert(key);
        } else if let Some(key) = next.sent_refresh {
            sync.refresh.remove(&key);
            sync.refreshed_once.insert(key);
        } else if let Some(key) = next.state_pending {
            sync.dirty_behind_cursor.remove(&key);
            if self
                .authority
                .lease(key)
                .is_some_and(|lease| lease.teleport_epoch > 0)
            {
                sync.teleports.insert(key);
            }
        }
        sync.cursor = next;
        if next.ready_sent && sync.after_ready.is_empty() {
            self.snapshots.remove(&peer);
            SendStep::Sent
        } else if header {
            SendStep::Sent
        } else {
            SendStep::SentWithMore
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
        self.frame_time = now;
        self.last_sim_tick = self.last_sim_tick.max(sim_tick);
        self.blocked_this_tick.clear();
        let elapsed_sim_ticks = self
            .last_pull_tick
            .map_or(1, |prev| sim_tick.get().saturating_sub(prev.get()));
        self.authority
            .decay_pulls_without_emit(elapsed_sim_ticks.saturating_sub(1));
        // Respect positive caller budgets while preserving control-only polling (zero
        // inbound bytes). The room caps are shared by all cursors and their retries.
        let mut snapshot_budget =
            PollBudgetTracker::new(if budget.max_bytes == 0 && budget.max_events > 0 {
                PollBudget {
                    max_events: SNAPSHOT_MESSAGES,
                    max_bytes: SNAPSHOT_BYTES,
                }
            } else {
                PollBudget {
                    max_events: budget.max_events.min(SNAPSHOT_MESSAGES),
                    max_bytes: budget.max_bytes.min(SNAPSHOT_BYTES),
                }
            });
        self.flush_pending_controls(driver, &mut snapshot_budget);
        self.drain_failures(driver, now, sim_tick);

        // 1. Evict stalled peers if `TopologyBarrier` exceeded `topology_barrier_timeout_us`.
        let timeout_report = self.authority.poll_barrier_timeout(now, sim_tick);
        if !timeout_report.evicted_peers.is_empty() {
            self.stats.barrier_evictions = self
                .stats
                .barrier_evictions
                .saturating_add(timeout_report.evicted_peers.len() as u64);
            for evicted in timeout_report.evicted_peers {
                self.pending_control.remove(&evicted);
                self.snapshots.remove(&evicted);
                if let Some(sess) = self.peer_to_session.remove(&evicted) {
                    if self.session_to_peer.get(&sess) == Some(&evicted) {
                        self.session_to_peer.remove(&sess);
                    }
                    driver.disconnect(sess, DisconnectReason::TimedOut);
                }
            }
            if timeout_report.owner_migration.is_some() {
                self.restart_topology();
            }
            for binding in timeout_report.released_entities {
                let _ = self.broadcast(driver, None, &RelayWireMessage::AuthorityGrant { binding });
            }
        }

        self.drain_failures(driver, now, sim_tick);
        // 2. Auto-release expired guest leases back to `session_owner` and broadcast new epochs.
        let expired = self.authority.expire_guest_leases(now, sim_tick);
        for binding in expired {
            let _ = self.broadcast(driver, None, &RelayWireMessage::AuthorityGrant { binding });
        }

        self.drain_failures(driver, now, sim_tick);
        // 3. Poll transport events reusing `self.event_scratch` allocation capacity.
        self.event_scratch.clear();
        let mut outcome = driver.poll(now, &mut self.event_scratch, budget);
        let mut events = core::mem::take(&mut self.event_scratch);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connected {
                    session, peer_id, ..
                } => {
                    if !self.session_to_peer.contains_key(&session) {
                        // Preserve AuthHook-authenticated PeerId when supplied; reject reserved
                        // `PeerId::SERVER` (0) and fail closed on duplicate live identities.
                        let peer = match peer_id {
                            Some(auth_peer) => {
                                if auth_peer == PeerId::SERVER {
                                    driver.disconnect(session, DisconnectReason::AuthRejected(403));
                                    continue;
                                }
                                if self.peer_to_session.contains_key(&auth_peer) {
                                    driver.disconnect(session, DisconnectReason::AuthRejected(409));
                                    continue;
                                }
                                Some(auth_peer)
                            }
                            None => {
                                if self.session_to_peer.is_empty() {
                                    Some(self.authority.session_owner())
                                } else {
                                    self.alloc_peer_id()
                                }
                            }
                        };
                        if peer.is_none_or(|id| self.bind_session_peer(session, id).is_err()) {
                            driver.disconnect(session, DisconnectReason::TransportFault(8));
                        }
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
                    self.handle_message(driver, peer, wire_msg, msg.payload, now, sim_tick);
                }
                TransportEvent::PayloadLimitsChanged { .. } => {}
            }
            self.drain_failures(driver, now, sim_tick);
        }
        self.event_scratch = events;
        self.sync_peer_snapshots(driver, &mut snapshot_budget);
        if let Some(min) = snapshot_budget.blocked_event_min_bytes() {
            outcome.blocked_event_min_bytes =
                Some(outcome.blocked_event_min_bytes.map_or(min, |n| n.min(min)));
        }
        self.drain_failures(driver, now, sim_tick);

        if elapsed_sim_ticks > 0 {
            self.last_pull_tick = Some(sim_tick);
            let pull_batches = self.authority.tick_and_collect_owner_pulls();
            for batch in pull_batches {
                let fwd = RelayWireMessage::CollaboratorPull {
                    entity: batch.entity,
                    pull_xyz: batch.pull_xyz,
                    ttl_ticks: batch.ttl_ticks,
                };
                if let Ok(payload) = encode_relay_message(&fwd)
                    && self.send_to_peer(
                        driver,
                        batch.owner,
                        OutboundMessage::fast_input(payload, None),
                    )
                {
                    self.stats.forwarded_pulls = self.stats.forwarded_pulls.saturating_add(1);
                }
            }
        }

        if self.barrier_announced && !self.authority.barrier().is_active() {
            self.barrier_announced = false;
            self.broadcast(
                driver,
                None,
                &RelayWireMessage::TopologyReady {
                    topology_epoch: self.authority.topology_epoch(),
                },
            );
            self.drain_failures(driver, now, sim_tick);
        }
        driver.flush(now);

        // Report pending control retries, barrier timeout, and earliest guest lease expiry.
        if !self.snapshots.is_empty() || !self.pending_control.is_empty() {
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
        frame: Vec<u8>,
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
                        self.registered.insert(entity);
                        let _ = self.broadcast(
                            driver,
                            None,
                            &RelayWireMessage::AuthorityGrant { binding },
                        );
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::EntityDespawn {
                entity,
                authority_epoch,
            } => {
                match self
                    .authority
                    .unregister_entity(entity, peer, authority_epoch)
                {
                    Ok(_) => {
                        self.registered.remove(&entity);
                        if let Some(old) = self.states.remove(&entity) {
                            self.cached_bytes -= old.payload.len();
                        }
                        self.broadcast(
                            driver,
                            None,
                            &RelayWireMessage::EntityDespawned {
                                entity,
                                authority_epoch,
                            },
                        );
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::RequestGuestLease { entity, hop_depth } => {
                let previous = self.authority.lease(entity).map(|lease| lease.binding);
                match self
                    .authority
                    .request_guest_island_lease(entity, peer, hop_depth, sim_tick, now)
                {
                    // TTL-only renewals do not change the mirrored grant.
                    Ok(binding) if Some(binding) == previous => {}
                    Ok(binding) => {
                        let _ = self.broadcast(
                            driver,
                            None,
                            &RelayWireMessage::AuthorityGrant { binding },
                        );
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::ReleaseAuthority {
                entity,
                authority_epoch,
            } => {
                match self.authority.release_to_session_owner(
                    entity,
                    peer,
                    authority_epoch,
                    sim_tick,
                ) {
                    Ok(binding) if u64::from(binding.authority_epoch) == authority_epoch => {}
                    Ok(binding) => {
                        let _ = self.broadcast(
                            driver,
                            None,
                            &RelayWireMessage::AuthorityGrant { binding },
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
                state_seq,
                teleport_epoch,
                position_m,
                payload,
            } => {
                let Some(lease) = self.authority.lease(entity) else {
                    self.record_reject(peer, RelayError::UnknownEntity);
                    return;
                };
                let binding = lease.binding;
                if binding.owner != peer {
                    self.record_reject(peer, RelayError::UnauthorizedPeer);
                    return;
                }
                if binding.authority_epoch != authority_epoch {
                    self.record_reject(
                        peer,
                        RelayError::StaleAuthorityEpoch {
                            expected: binding.authority_epoch,
                            received: u64::from(authority_epoch),
                        },
                    );
                    return;
                }
                let sample = RelayStateSample {
                    binding,
                    state_seq,
                    teleport_epoch,
                    position_m,
                    payload,
                };
                if let Err(error) = self.accept_state(driver, sample, frame, now) {
                    self.record_reject(peer, error);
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
            | RelayWireMessage::EntityDespawned { .. }
            | RelayWireMessage::PostTeleportState(_)
            | RelayWireMessage::StateSnapshot(_)
            | RelayWireMessage::InitialStateReady { .. }
            | RelayWireMessage::TopologyReady { .. }
            | RelayWireMessage::TopologySync { .. } => {
                // Server-only outbound control messages rejected if spoofed by a client.
                self.record_reject(peer, RelayError::UnauthorizedPeer);
            }
        }
    }

    fn accept_state<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        sample: RelayStateSample,
        frame: Vec<u8>,
        now: Timestamp,
    ) -> Result<(), RelayError> {
        let binding = sample.binding;
        let entity = binding.entity;
        let previous = self.latest_state(entity);
        if previous.is_some_and(|s| {
            s.binding.authority_epoch == binding.authority_epoch && s.state_seq >= sample.state_seq
        }) {
            return Err(RelayError::StaleStateSequence);
        }
        let other_bytes = self.cached_bytes - previous.map_or(0, |s| s.payload.len());
        let total = other_bytes
            .checked_add(sample.payload.len())
            .ok_or(RelayError::StateCapacityExceeded)?;
        if sample.payload.len() > self.limits.max_state_payload_bytes
            || total > self.limits.max_cached_state_bytes
        {
            return Err(RelayError::StateCapacityExceeded);
        }
        self.authority.validate_and_accept_state(
            binding.owner,
            entity,
            binding.authority_epoch,
            KinematicSample {
                position_m: sample.position_m,
                observed_at: now,
                teleport_epoch: sample.teleport_epoch,
            },
        )?;
        // The strict decoder validated the entire original frame. Keep the decoded
        // payload in the cache and transfer the original allocation to fanout.
        self.cached_bytes = total;
        let first = self.states.insert(entity, sample).is_none();
        let sent = self.fanout(
            driver,
            Some(binding.owner),
            OutboundMessage::fast_input(frame, None),
            |sync, states| sync.on_state(entity, first, states),
        );
        if sent > 0 {
            self.stats.forwarded_states = self.stats.forwarded_states.saturating_add(1);
        }
        Ok(())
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
        budget: &mut PollBudgetTracker,
    ) {
        let epoch = self.authority.topology_epoch();
        let mut peers = core::mem::take(&mut self.recipients);
        peers.clear();
        peers.extend(self.pending_control.keys().copied());
        self.control_after =
            drain_round_robin(&mut peers, self.control_after, budget, |peer, budget| {
                let Some(queue) = self.pending_control.get_mut(&peer) else {
                    return SendStep::Skipped;
                };
                let Some(&session) = self.peer_to_session.get(&peer) else {
                    queue.clear();
                    return SendStep::Skipped;
                };
                while let Some((tag, message)) = queue.pop_front() {
                    if tag != epoch {
                        continue;
                    }
                    let Some(charged) = provisional_budget(budget, message.payload.len()) else {
                        queue.push_front((tag, message));
                        return SendStep::Skipped;
                    };
                    if let Err(rejected) = driver.try_send(session, message, self.frame_time) {
                        if rejected.error == SendError::WouldBlock {
                            self.blocked_this_tick.insert(peer);
                            queue.push_front((tag, rejected.message));
                        } else {
                            self.failures.insert(peer, session);
                        }
                        return SendStep::Skipped;
                    }
                    *budget = charged;
                    return if queue.is_empty() {
                        SendStep::Sent
                    } else {
                        SendStep::SentWithMore
                    };
                }
                SendStep::Skipped
            });
        self.pending_control.retain(|_, queue| !queue.is_empty());
        self.recipients = peers;
    }

    fn broadcast<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        exclude: Option<PeerId>,
        msg: &RelayWireMessage,
    ) -> usize {
        let Ok(payload) = encode_relay_message(msg) else {
            return 0;
        };
        self.fanout(
            driver,
            exclude,
            OutboundMessage::reliable_ordered(payload),
            |sync, states| sync.on_control(msg, states),
        )
    }

    fn fanout<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        exclude: Option<PeerId>,
        out: OutboundMessage,
        covered: impl Fn(&mut SnapshotSyncState, &BTreeMap<EntityKey, RelayStateSample>) -> bool,
    ) -> usize {
        let mut peers = core::mem::take(&mut self.recipients);
        peers.clear();
        peers.extend(self.peer_to_session.keys().copied().filter(|peer| {
            Some(*peer) != exclude
                && !self.failures.contains_key(peer)
                && !self
                    .snapshots
                    .get_mut(peer)
                    .is_some_and(|sync| covered(sync, &self.states))
        }));
        let mut sent = 0;
        if let Some((&last, rest)) = peers.split_last() {
            for &peer in rest {
                sent += usize::from(self.send_to_peer(driver, peer, out.clone()));
            }
            sent += usize::from(self.send_to_peer(driver, last, out));
        }
        self.recipients = peers;
        sent
    }

    fn send_to_peer<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        mut out: OutboundMessage,
    ) -> bool {
        let Some(&session) = self.peer_to_session.get(&peer) else {
            return false;
        };
        if out.lane != Lane::ReliableOrdered {
            return driver.try_send(session, out, self.frame_time).is_ok();
        }
        if !self.pending_control.contains_key(&peer) && !self.blocked_this_tick.contains(&peer) {
            match driver.try_send(session, out, self.frame_time) {
                Ok(()) => return true,
                Err(rej) if rej.error == SendError::WouldBlock => {
                    self.blocked_this_tick.insert(peer);
                    out = rej.message;
                }
                Err(_) => {
                    self.failures.insert(peer, session);
                    return false;
                }
            }
        }
        let queue = self.pending_control.entry(peer).or_default();
        if queue.len() >= MAX_PENDING_CONTROL_PER_PEER {
            self.failures.insert(peer, session);
            return false;
        }
        queue.push_back((self.authority.topology_epoch(), out));
        true
    }
}
