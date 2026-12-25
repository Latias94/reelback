//! Zero-physics Mode C `RoomRelayServer` driving any [`reelback_core::TransportDriver`]
//! (including [`reelback_core::TransportMux`]).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use reelback_core::{
    BeforeFrame, DisconnectReason, EntityKey, KinematicSample, Lane, OutboundMessage, PeerId,
    PollBudget, PollBudgetDecision, PollBudgetTracker, PollOutcome, RelayAuthorityTable,
    RelayConfig, RelayError, SendError, SessionId, Timestamp, TransportDriver, TransportEvent,
};

use crate::protocol::{RelayWireMessage, decode_relay_message, encode_relay_message};

/// Maximum queued reliable control messages per peer awaiting `WouldBlock` retry.
const MAX_PENDING_CONTROL_PER_PEER: usize = 256;

// Per tick, shared by all joining peers. Keep headroom for live control traffic.
const SNAPSHOT_MESSAGES: usize = 64;
const SNAPSHOT_BYTES: usize = 16 * 1024;

#[derive(Default)]
struct SnapshotCursor {
    epoch: u32,
    topology_sent: bool,
    last_grant: Option<EntityKey>,
    teleport_pending: bool,
}

impl SnapshotCursor {
    fn covers(&self, message: &RelayWireMessage) -> bool {
        match message {
            RelayWireMessage::AuthorityGrant { binding } => Some(binding.entity) > self.last_grant,
            RelayWireMessage::TeleportAuthorized { entity, .. } => {
                Some(*entity) > self.last_grant
                    || (self.teleport_pending && Some(*entity) == self.last_grant)
            }
            _ => false,
        }
    }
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
    authority: RelayAuthorityTable,
    session_to_peer: BTreeMap<SessionId, PeerId>,
    peer_to_session: BTreeMap<PeerId, SessionId>,
    pending_control: BTreeMap<PeerId, VecDeque<(u32, OutboundMessage)>>,
    // Registered entities are never removed from the authority table. This index allows
    // range seeks without materializing a room-sized lease vector for every new peer.
    registered: BTreeSet<EntityKey>,
    snapshots: BTreeMap<PeerId, SnapshotCursor>,
    recipients: Vec<PeerId>,
    failures: BTreeMap<PeerId, SessionId>,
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
            registered: BTreeSet::new(),
            snapshots: BTreeMap::new(),
            failures: BTreeMap::new(),
            recipients: Vec::new(),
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
        // Reassignments on the first join are already included in the cursor.
        self.authority.join_peer(peer);
        self.snapshots.insert(
            peer,
            SnapshotCursor {
                epoch: self.authority.topology_epoch(),
                ..Default::default()
            },
        );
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
        if let Some((new_owner, epoch)) = report.owner_migration {
            self.stats.owner_migrations = self.stats.owner_migrations.saturating_add(1);
            let _ = self.broadcast(
                driver,
                None,
                &RelayWireMessage::TopologySync {
                    topology_epoch: epoch,
                    session_owner: new_owner,
                },
            );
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

    fn sync_peer_snapshots<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        budget: &mut PollBudgetTracker,
    ) {
        use core::ops::Bound::{Excluded, Unbounded};
        let epoch = self.authority.topology_epoch();
        let mut peers = core::mem::take(&mut self.recipients);
        peers.clear();
        peers.extend(self.snapshots.keys().copied());
        for peer in peers.iter().copied() {
            if budget.events_exhausted() {
                break;
            }
            let Some(mut cursor) = self.snapshots.remove(&peer) else {
                continue;
            };
            if cursor.epoch != epoch {
                cursor = SnapshotCursor {
                    epoch,
                    ..Default::default()
                };
            }
            let mut done = false;
            while !self.pending_control.contains_key(&peer) {
                let message = if !cursor.topology_sent {
                    RelayWireMessage::TopologySync {
                        topology_epoch: epoch,
                        session_owner: self.authority.session_owner(),
                    }
                } else if cursor.teleport_pending {
                    let Some(lease) = cursor.last_grant.and_then(|k| self.authority.lease(k))
                    else {
                        break;
                    };
                    RelayWireMessage::TeleportAuthorized {
                        entity: lease.binding.entity,
                        teleport_epoch: lease.teleport_epoch,
                    }
                } else {
                    let start = cursor.last_grant.map_or(Unbounded, Excluded);
                    let Some(&key) = self.registered.range((start, Unbounded)).next() else {
                        done = true;
                        break;
                    };
                    let Some(lease) = self.authority.lease(key) else {
                        break;
                    };
                    RelayWireMessage::AuthorityGrant {
                        binding: lease.binding,
                    }
                };
                if budget.events_exhausted() {
                    break;
                }
                let Ok(payload) = encode_relay_message(&message) else {
                    break;
                };
                if budget.try_consume(payload.len()) != PollBudgetDecision::Accept {
                    break;
                }
                if !self.send_to_peer(driver, peer, OutboundMessage::reliable_ordered(payload)) {
                    break;
                }
                if let RelayWireMessage::AuthorityGrant { binding } = message {
                    cursor.last_grant = Some(binding.entity);
                    cursor.teleport_pending = self
                        .authority
                        .lease(binding.entity)
                        .is_some_and(|l| l.teleport_epoch > 0);
                } else {
                    cursor.topology_sent = true;
                    cursor.teleport_pending = false;
                }
            }
            if !done {
                self.snapshots.insert(peer, cursor);
            }
        }
        self.recipients = peers;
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
        let elapsed_sim_ticks = self
            .last_pull_tick
            .map_or(1, |prev| sim_tick.get().saturating_sub(prev.get()));
        self.authority
            .decay_pulls_without_emit(elapsed_sim_ticks.saturating_sub(1));
        // Decouple outbound late-join snapshot pacing from the caller's inbound `PollBudget` so
        // control-only polls (`max_bytes: 0`) never stall snapshots or leak outbound sizes into
        // `PollOutcome::blocked_event_min_bytes`.
        let mut snapshot_budget = PollBudgetTracker::new(PollBudget {
            max_events: SNAPSHOT_MESSAGES,
            max_bytes: SNAPSHOT_BYTES,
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
            if let Some((new_owner, epoch)) = timeout_report.owner_migration {
                self.stats.owner_migrations = self.stats.owner_migrations.saturating_add(1);
                let _ = self.broadcast(
                    driver,
                    None,
                    &RelayWireMessage::TopologySync {
                        topology_epoch: epoch,
                        session_owner: new_owner,
                    },
                );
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
                    self.handle_message(driver, peer, wire_msg, now, sim_tick);
                }
                TransportEvent::Connecting { .. } | TransportEvent::PayloadLimitsChanged { .. } => {
                }
            }
            self.drain_failures(driver, now, sim_tick);
        }
        self.event_scratch = events;
        self.sync_peer_snapshots(driver, &mut snapshot_budget);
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
                        if self.broadcast(driver, Some(peer), &fwd) > 0 {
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
        budget: &mut PollBudgetTracker,
    ) {
        let epoch = self.authority.topology_epoch();
        self.pending_control.retain(|peer, queue| {
            let Some(&session) = self.peer_to_session.get(peer) else {
                return false;
            };
            while let Some((tag, message)) = queue.pop_front() {
                if tag != epoch {
                    continue;
                }
                // A joining peer's FIFO and cursor share one allowance, including retries.
                if self.snapshots.contains_key(peer)
                    && budget.try_consume(message.payload.len()) != PollBudgetDecision::Accept
                {
                    queue.push_front((tag, message));
                    return true;
                }
                if let Err(rejected) = driver.try_send(session, message) {
                    if rejected.error == SendError::WouldBlock {
                        queue.push_front((tag, rejected.message));
                        return true;
                    }
                    self.failures.insert(*peer, session);
                    return false;
                }
            }
            false
        });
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
        let out = if msg.required_lane() == Lane::ReliableOrdered {
            OutboundMessage::reliable_ordered(payload)
        } else {
            OutboundMessage::fast_snapshot(payload, None)
        };
        let mut peers = core::mem::take(&mut self.recipients);
        peers.clear();
        peers.extend(self.peer_to_session.keys().copied());
        let mut sent = 0;
        for peer in peers.iter().copied() {
            if exclude == Some(peer) || self.failures.contains_key(&peer) {
                continue;
            }
            if let RelayWireMessage::TopologySync { topology_epoch, .. } = msg {
                // An interrupted cursor or stale FIFO may contain the only copy of a grant.
                // Rebuild from current leases after sending the new epoch header.
                if self.pending_control.remove(&peer).is_some()
                    || self.snapshots.contains_key(&peer)
                {
                    self.snapshots.insert(
                        peer,
                        SnapshotCursor {
                            epoch: *topology_epoch,
                            topology_sent: true,
                            ..Default::default()
                        },
                    );
                }
            } else if self
                .snapshots
                .get(&peer)
                .is_some_and(|cursor| cursor.covers(msg))
            {
                continue;
            }
            if self.send_to_peer(driver, peer, out.clone()) {
                sent += 1;
            }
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
            return driver.try_send(session, out).is_ok();
        }
        if !self.pending_control.contains_key(&peer) {
            match driver.try_send(session, out) {
                Ok(()) => return true,
                Err(rej) if rej.error == SendError::WouldBlock => out = rej.message,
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
