//! Zero-physics Mode C `RoomRelayServer` driving any [`reelback_core::TransportDriver`]
//! (including [`reelback_core::TransportMux`]).

mod leases;
mod properties;
mod routing;
use crate::{
    AuthorityPolicy, LeaseDecisionOutcome as Decision, LeaseDenyReason, RelayWireMessage as Wire,
};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use leases::PendingLeaseApproval;
use properties::{Properties, PropertyId};
use routing::CommandHistory;

use reelback_core::{
    AuthorityBinding, BeforeFrame, DisconnectReason, EntityKey, Lane, OutboundMessage,
    PayloadLimits, PeerId, PollBudget, PollBudgetDecision, PollBudgetTracker, PollOutcome,
    SendError, SessionId, Timestamp, TransportDriver, TransportEvent,
};

use crate::protocol::{
    MAX_RELAY_STATE_PAYLOAD, MAX_SNAPSHOT_OVERHEAD, RelayStateSample, RelayWireMessage,
    decode_frame, encode_relay_message, encode_snapshot,
};
use crate::{
    KinematicSample, RelayAuthorityTable, RelayConfig, RelayError, authority::StateUpdate,
};

/// Maximum queued reliable control messages per peer awaiting `WouldBlock` retry.
const MAX_PENDING_CONTROL_PER_PEER: usize = 256;

// Per tick, shared by all joining peers. Keep headroom for live control traffic.
const SNAPSHOT_MESSAGES: usize = 64;
const SNAPSHOT_BYTES: usize = 16 * 1024;

/// Per-room retention and per-peer routing limits for application data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayServerConfig {
    /// Per-entity payload ceiling, up to MAX_RELAY_STATE_PAYLOAD.
    pub max_state_payload_bytes: usize,
    /// Total retained state payload bytes in this room.
    pub max_cached_state_bytes: usize,
    /// Number of completed command responses retained per requester.
    pub max_dedup_commands_per_peer: usize,
    /// Unanswered commands allowed per requester.
    pub max_inflight_commands_per_peer: usize,
    /// Time allowed for a routed command response in microseconds.
    pub command_timeout_us: u64,
    /// Maximum distinct keys in the room scope.
    pub max_room_properties: usize,
    /// Maximum distinct keys per incarnation.
    pub max_properties_per_entity: usize,
    /// Maximum opaque bytes per value, also constrained by the bootstrap page.
    pub max_property_value_bytes: usize,
    /// Aggregate retained property value bytes.
    pub max_cached_property_bytes: usize,
    /// Maximum body size of a single application message, event or command.
    pub max_app_message_bytes: usize,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            max_state_payload_bytes: MAX_RELAY_STATE_PAYLOAD,
            max_cached_state_bytes: 4 * 1024 * 1024,
            max_dedup_commands_per_peer: 64,
            max_inflight_commands_per_peer: 32,
            command_timeout_us: 10_000_000,
            max_room_properties: 256,
            max_properties_per_entity: 32,
            max_property_value_bytes: 8192,
            max_cached_property_bytes: 4 * 1024 * 1024,
            max_app_message_bytes: 256 * 1024 - 64,
        }
    }
}

#[derive(Clone, Copy)]
enum PendingSnapshot {
    Refresh,
    Despawn { authority_epoch: u32 },
}

impl PendingSnapshot {
    fn encode(
        self,
        authority: &RelayAuthorityTable,
        entity: EntityKey,
    ) -> Result<Vec<u8>, RelayError> {
        match self {
            Self::Refresh => {
                let lease = authority.lease(entity).ok_or(RelayError::UnknownEntity)?;
                encode_snapshot(
                    lease.binding,
                    lease.teleport_epoch,
                    authority.latest_state(entity),
                )
            }
            Self::Despawn { authority_epoch } => {
                encode_relay_message(&RelayWireMessage::EntityDespawned {
                    entity,
                    authority_epoch,
                })
            }
        }
    }
}

// Keep a blocked handoff in reliable order without retaining a stale grant or payload.
enum PendingControl {
    Frame(OutboundMessage),
    // These frames are outside the snapshot stream and must survive a restart.
    Application(OutboundMessage),
    Approval(u32, OutboundMessage),
    // Request results survive a topology restart even when controls are rebuilt.
    Decision {
        request_id: u32,
        entity: EntityKey,
        outcome: Decision,
    },
    Snapshot(EntityKey, PendingSnapshot),
}

enum PeerSyncPhase {
    Syncing {
        header_sent: bool,
        scan_cursor: Option<EntityKey>,
        dirty: BTreeMap<EntityKey, PendingSnapshot>,
        refresh_closed: bool,
        property_cursor: Option<PropertyId>,
        dirty_properties: BTreeMap<PropertyId, u64>,
    },
    Live,
    Failed,
}

impl PeerSyncPhase {
    fn start() -> Self {
        Self::Syncing {
            header_sent: false,
            scan_cursor: None,
            dirty: BTreeMap::new(),
            refresh_closed: false,
            property_cursor: None,
            dirty_properties: BTreeMap::new(),
        }
    }
}

struct RelayPeer {
    session: SessionId,
    phase: PeerSyncPhase,
    control_outbox: VecDeque<PendingControl>,
    backpressured: bool,
    reliable_limit: Option<usize>,
    unreliable_limit: Option<usize>,
    pending_data_bytes: usize,
    commands: CommandHistory,
    data_outboxes: [VecDeque<OutboundMessage>; Lane::COUNT],
}

impl RelayPeer {
    fn new(session: SessionId) -> Self {
        Self {
            session,
            phase: PeerSyncPhase::start(),
            control_outbox: VecDeque::new(),
            backpressured: false,
            reliable_limit: None,
            unreliable_limit: None,
            pending_data_bytes: 0,
            commands: CommandHistory::default(),
            data_outboxes: Default::default(),
        }
    }

    fn is_live(&self) -> bool {
        matches!(self.phase, PeerSyncPhase::Live)
    }

    // A replacement inherits the new mutation's position relative to other
    // entities and TopologyReady. Never coalesce across a queued despawn.
    fn supersede_refresh(&mut self, entity: EntityKey, pending: PendingSnapshot) -> bool {
        let Some(index) = self.control_outbox.iter().position(|item| {
            matches!(item, PendingControl::Snapshot(key, PendingSnapshot::Refresh) if *key == entity)
        }) else {
            return false;
        };
        self.control_outbox.remove(index);
        self.control_outbox
            .push_back(PendingControl::Snapshot(entity, pending));
        // Positive decisions must follow the state barrier even if the snapshot
        // moves past other controls. Validate the grant again at actual send time.
        let mut moved = Vec::new();
        for _ in 0..self.control_outbox.len() {
            if let Some(item) = self.control_outbox.pop_front() {
                if matches!(
                    item,
                    PendingControl::Decision {
                        entity: key,
                        outcome: Decision::Granted { .. } | Decision::Renewed { .. },
                        ..
                    } if key == entity
                ) {
                    moved.push(item);
                } else {
                    self.control_outbox.push_back(item);
                }
            }
        }
        self.control_outbox.extend(moved);
        true
    }

    fn send_control<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        authority: &RelayAuthorityTable,
        now: Timestamp,
        control: PendingControl,
        folding_expiries: bool,
    ) {
        // Spend each fresh send on the FIFO head so fanout cannot outgrow
        // the shared retry pass. During expiry folding only do this at capacity.
        if self.is_live() && !self.backpressured {
            if self.control_outbox.is_empty() {
                self.try_control(driver, authority, now, control, None);
                return;
            }
            if (!folding_expiries || self.control_outbox.len() >= MAX_PENDING_CONTROL_PER_PEER)
                && let Some(front) = self.control_outbox.pop_front()
            {
                self.try_control(driver, authority, now, front, None);
            }
        }
        if self.control_outbox.len() >= MAX_PENDING_CONTROL_PER_PEER {
            self.phase = PeerSyncPhase::Failed;
        } else if !matches!(self.phase, PeerSyncPhase::Failed) {
            self.control_outbox.push_back(control);
        }
    }

    fn try_control<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        authority: &RelayAuthorityTable,
        now: Timestamp,
        control: PendingControl,
        budget: Option<&mut PollBudgetTracker>,
    ) -> SendStep {
        let (message, snapshot) = match control {
            PendingControl::Frame(message) => (message, None),
            PendingControl::Approval(_, ref message) | PendingControl::Application(ref message) => {
                (message.clone(), Some(control))
            }
            PendingControl::Decision {
                request_id,
                entity,
                mut outcome,
            } => {
                if let Decision::Granted { binding, .. } | Decision::Renewed { binding } = outcome {
                    outcome = match authority.lease(entity) {
                        Some(lease) if lease.binding == binding => match outcome {
                            Decision::Granted { .. } => Decision::Granted {
                                binding,
                                teleport_epoch: lease.teleport_epoch,
                            },
                            _ => outcome,
                        },
                        _ => Decision::Denied(LeaseDenyReason::OwnerChanged),
                    };
                }
                let Ok(bytes) = encode_relay_message(&Wire::LeaseDecision {
                    request_id,
                    entity,
                    outcome,
                }) else {
                    self.phase = PeerSyncPhase::Failed;
                    return SendStep::Skipped;
                };
                (OutboundMessage::reliable_ordered(bytes), Some(control))
            }
            PendingControl::Snapshot(key, pending) => {
                let Ok(bytes) = pending.encode(authority, key) else {
                    self.phase = PeerSyncPhase::Failed;
                    return SendStep::Skipped;
                };
                (OutboundMessage::reliable_ordered(bytes), Some(control))
            }
        };
        let restore = |message| snapshot.unwrap_or(PendingControl::Frame(message));
        let charge = if let Some(page) = budget {
            let Some(charged) = provisional_budget(page, message.payload.len()) else {
                self.control_outbox.push_front(restore(message));
                return SendStep::Skipped;
            };
            Some((page, charged))
        } else {
            None
        };
        if let Err(rejected) = driver.try_send(self.session, message, now) {
            self.send_failed(rejected.error);
            if self.backpressured {
                self.control_outbox.push_front(restore(rejected.message));
            }
            return SendStep::Skipped;
        }
        if let Some((page, charged)) = charge {
            *page = charged;
        }
        if self.control_outbox.is_empty() {
            SendStep::Sent
        } else {
            SendStep::SentWithMore
        }
    }

    fn set_limits(
        &mut self,
        limits: PayloadLimits,
        authority: &RelayAuthorityTable,
        properties: &Properties,
    ) {
        self.unreliable_limit = Some(limits.max_unreliable_payload);
        let limit = limits.max_reliable_message;
        if self.reliable_limit != Some(limit)
            && (!snapshots_fit(authority, limit) || !properties.fit(limit))
        {
            self.phase = PeerSyncPhase::Failed;
        }
        self.reliable_limit = Some(limit);
    }

    fn send_failed(&mut self, error: SendError) {
        if error == SendError::WouldBlock {
            self.backpressured = true;
        } else {
            self.phase = PeerSyncPhase::Failed;
        }
    }
}

fn snapshots_fit(authority: &RelayAuthorityTable, limit: usize) -> bool {
    limit >= MAX_SNAPSHOT_OVERHEAD + MAX_RELAY_STATE_PAYLOAD
        || limit
            .checked_sub(MAX_SNAPSHOT_OVERHEAD)
            .is_some_and(|max| authority.cached_states_fit(max))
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
    properties: Properties,
    approvals: BTreeMap<u32, PendingLeaseApproval>,
    last_approval: u32,
    command_dispatches: BTreeMap<u32, (SessionId, PeerId, u32)>,
    last_command_dispatch: u32,
    session_to_peer: BTreeMap<SessionId, PeerId>,
    peers: BTreeMap<PeerId, RelayPeer>,
    folding_expiries: bool,
    control_after: Option<PeerId>,
    data_after: [Option<PeerId>; Lane::COUNT],
    snapshot_after: Option<PeerId>,
    limits: RelayServerConfig,
    barrier_announced: bool,
    recipients: Vec<PeerId>,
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
            || limits.max_dedup_commands_per_peer == 0
            || limits.command_timeout_us == 0
            || limits.max_state_payload_bytes > MAX_RELAY_STATE_PAYLOAD
            || u32::try_from(config.max_entities).is_err()
        {
            return Err(RelayError::InvalidConfig);
        }
        let authority = RelayAuthorityTable::new_empty(config, initial_owner)?;
        Ok(Self {
            frame_time: Timestamp::ZERO,
            authority,
            properties: Properties::default(),
            approvals: BTreeMap::new(),
            last_approval: 0,
            command_dispatches: BTreeMap::new(),
            last_command_dispatch: 0,
            limits,
            barrier_announced: false,
            session_to_peer: BTreeMap::new(),
            peers: BTreeMap::new(),
            folding_expiries: false,
            control_after: None,
            data_after: Default::default(),
            snapshot_after: None,
            last_sim_tick: BeforeFrame::ZERO,
            recipients: Vec::new(),
            last_pull_tick: None,
            next_peer_id: initial_owner.0.wrapping_add(1).max(1),
            stats: RelayServerStats::default(),
            recent_rejects: Vec::new(),
            event_scratch: Vec::new(),
        })
    }

    /// Latest accepted state retained while its grant is valid snapshot history.
    pub fn latest_state(&self, entity: EntityKey) -> Option<&RelayStateSample> {
        self.authority.latest_state(entity)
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
        if self.peers.contains_key(&peer) {
            return Err(RelayError::UnauthorizedPeer);
        }
        self.session_to_peer.insert(session, peer);
        self.peers.insert(peer, RelayPeer::new(session));
        // Reassignments on the first join are stamped with the room's current simulation tick.
        self.authority.join_peer(peer, self.last_sim_tick);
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
            let occupied = self.peers.contains_key(&pid);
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
        let Some(connection) = self.peers.remove(&peer) else {
            return;
        };
        self.session_to_peer.remove(&connection.session);
        if let Some(reason) = close_transport_reason {
            driver.disconnect(connection.session, reason);
        }
        self.discard_requests_from(peer);
        self.fail_commands(driver, Some(peer));
        if !self.authority.is_peer_live(peer) {
            return;
        }
        let report = self.authority.on_peer_disconnected_at(peer, sim_tick, now);
        if report.owner_migration.is_some() {
            self.restart_topology(driver);
        }
        for binding in report
            .released_entities
            .into_iter()
            .chain(self.authority.expire_guest_leases(now, sim_tick))
        {
            self.broadcast_grant(driver, binding);
        }
    }

    fn drain_failures<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        now: Timestamp,
        tick: BeforeFrame,
    ) {
        while let Some((&peer, _)) = self
            .peers
            .iter()
            .find(|(_, p)| matches!(p.phase, PeerSyncPhase::Failed))
        {
            self.disconnect_peer(
                driver,
                peer,
                Some(DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::ControlEgressOverflow,
                )),
                now,
                tick,
            );
        }
    }

    fn restart_topology<D: TransportDriver>(&mut self, driver: &mut D) {
        self.stats.owner_migrations = self.stats.owner_migrations.saturating_add(1);
        self.barrier_announced = false;
        for peer in self.peers.values_mut() {
            if !matches!(peer.phase, PeerSyncPhase::Failed) {
                peer.control_outbox.retain(|item| {
                    matches!(
                        item,
                        PendingControl::Decision { .. } | PendingControl::Application(_)
                    )
                });
                peer.phase = PeerSyncPhase::start();
            }
        }
        self.fail_commands(driver, None);
        self.cancel_approvals(driver, None, LeaseDenyReason::BarrierActive);
    }

    fn sync_peer_snapshots<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        page: &mut PollBudgetTracker,
        page_limit: PollBudget,
    ) {
        let mut peers = core::mem::take(&mut self.recipients);
        // Give every joiner a chance to ACK before spending slots on entity pages.
        for want_header in [true, false] {
            peers.clear();
            peers.extend(
                self.peers
                    .iter()
                    .filter_map(|(&id, peer)| match peer.phase {
                        PeerSyncPhase::Syncing { header_sent, .. }
                            if header_sent != want_header && !peer.backpressured =>
                        {
                            Some(id)
                        }
                        _ => None,
                    }),
            );
            self.snapshot_after =
                drain_round_robin(&mut peers, self.snapshot_after, page, |id, budget| {
                    self.send_snapshot_frame(driver, id, budget, false, page_limit.max_bytes)
                });
        }
        // A one-event forward page would never catch up with even one change per
        // tick. Charge replacements and their Ready marker against the remaining
        // room quota. Keep the individual frame ceiling and oversized diagnostics.
        if page_limit.max_events > 0 {
            let mut remaining = PollBudgetTracker::new(PollBudget {
                max_events: SNAPSHOT_MESSAGES - page.emitted_events(),
                max_bytes: SNAPSHOT_BYTES - (page_limit.max_bytes - page.remaining().max_bytes),
            });
            peers.clear();
            peers.extend(
                self.peers
                    .iter()
                    .filter_map(|(&id, peer)| match &peer.phase {
                        PeerSyncPhase::Syncing {
                            scan_cursor,
                            dirty,
                            property_cursor,
                            dirty_properties,
                            ..
                        } if !peer.backpressured
                            && (!dirty.is_empty() || !dirty_properties.is_empty())
                            && self.properties.next(*property_cursor).is_none()
                            && self.authority.next_entity(*scan_cursor).is_none() =>
                        {
                            Some(id)
                        }
                        _ => None,
                    }),
            );
            self.snapshot_after = drain_round_robin(
                &mut peers,
                self.snapshot_after,
                &mut remaining,
                |id, budget| {
                    self.send_snapshot_frame(driver, id, budget, true, page_limit.max_bytes)
                },
            );
            if let Some(min) = remaining.blocked_event_min_bytes()
                && min > page_limit.max_bytes
            {
                page.record_blocked(min);
            }
        }
        self.recipients = peers;
    }

    fn send_snapshot_frame<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        id: PeerId,
        budget: &mut PollBudgetTracker,
        replay: bool,
        frame_limit: usize,
    ) -> SendStep {
        let Some(peer) = self.peers.get_mut(&id) else {
            return SendStep::Skipped;
        };
        let PeerSyncPhase::Syncing {
            header_sent,
            scan_cursor,
            dirty,
            refresh_closed,
            property_cursor,
            dirty_properties,
        } = &mut peer.phase
        else {
            return SendStep::Skipped;
        };
        let topology_epoch = self.authority.topology_epoch();
        let page_key = if !*header_sent {
            None
        } else if replay {
            dirty.keys().next().copied()
        } else {
            self.authority.next_entity(*scan_cursor)
        };
        let property = if !*header_sent || page_key.is_some() {
            None
        } else if replay {
            dirty_properties.keys().next().copied()
        } else {
            self.properties.next(*property_cursor)
        };
        // An entity inserted behind the cursor can have properties ahead of it.
        // Publish its structural refresh (including any old despawn) first.
        let dependency = property.and_then(|(scope, _)| match scope {
            crate::PropertyScope::Entity(key) if dirty.contains_key(&key) => Some(key),
            _ => None,
        });
        let page_key = page_key.or(dependency);
        let frame = if !*header_sent {
            encode_relay_message(&RelayWireMessage::TopologySync {
                topology_epoch,
                session_owner: self.authority.session_owner(),
                local_peer_id: id,
            })
        } else if let Some(entity) = page_key {
            dirty
                .get(&entity)
                .copied()
                .unwrap_or(PendingSnapshot::Refresh)
                .encode(&self.authority, entity)
        } else if let Some(id) = property {
            self.properties
                .encode(id, dirty_properties.get(&id).copied())
        } else if !dirty.is_empty() || !dirty_properties.is_empty() {
            return SendStep::Skipped;
        } else {
            encode_relay_message(&RelayWireMessage::InitialStateReady {
                topology_epoch,
                entity_count: self.authority.leases().len() as u32,
                property_count: self.properties.count(),
                migrating: self.authority.barrier().is_active(),
            })
        };
        let Ok(payload) = frame else {
            peer.phase = PeerSyncPhase::Failed;
            return SendStep::Skipped;
        };
        if payload.len() > frame_limit {
            budget.record_blocked(payload.len());
            return SendStep::Skipped;
        }
        let Some(charged) = provisional_budget(budget, payload.len()) else {
            return SendStep::Skipped;
        };
        // Reconstruct from the current lease on retry. Only a successful send moves the cursor.
        if let Err(rejected) = driver.try_send(
            peer.session,
            OutboundMessage::reliable_ordered(payload),
            self.frame_time,
        ) {
            peer.send_failed(rejected.error);
            return SendStep::Skipped;
        }
        *budget = charged;
        if !*header_sent {
            *header_sent = true;
            SendStep::Sent
        } else if let Some(key) = page_key {
            *scan_cursor = (*scan_cursor).max(Some(key));
            // Freeze the state refresh set on its first successful replay. Each
            // pending key still reads the newest sample on retry. Structural
            // changes always queue, even after the cut.
            *refresh_closed |= replay || dependency.is_some();
            if matches!(dirty.remove(&key), Some(PendingSnapshot::Despawn { .. }))
                && self.authority.lease(key).is_some()
            {
                // Key reuse after global eviction must follow the old despawn.
                dirty.insert(key, PendingSnapshot::Refresh);
            }
            SendStep::SentWithMore
        } else {
            if let Some(id) = property {
                *property_cursor = (*property_cursor).max(Some(id));
                dirty_properties.remove(&id);
                return SendStep::SentWithMore;
            }
            self.barrier_announced |= self.authority.barrier().is_active();
            peer.phase = PeerSyncPhase::Live;
            SendStep::Sent
        }
    }

    /// Advances the relay server by enforcing topology and guest lease timeouts, polling
    /// `driver` up to `budget`, validating inbound packets, retrying ordered controls and
    /// forwarding simulation-tick-coupled aggregated collaborator pulls.
    ///
    /// Positive poll limits pace the initial scan and bound each snapshot frame.
    /// Changed entities can use the remaining room allowance after the scan.
    /// The first refresh seals the set of state updates to replay. Further
    /// structural changes remain ordered until live fanout takes over.
    /// Joiners share 64 frames and 16 KiB per tick. Live control FIFOs get a
    /// separate round-robin retry pass up to the poll budget before new input.
    pub fn tick<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        now: Timestamp,
        sim_tick: BeforeFrame,
        budget: PollBudget,
    ) -> PollOutcome {
        // 0. Recheck negotiated limits before accepting updates or retrying snapshots.
        self.frame_time = now;
        self.folding_expiries = true;
        self.last_sim_tick = self.last_sim_tick.max(sim_tick);
        for peer in self.peers.values_mut() {
            peer.backpressured = false;
            // Manually bound sessions do not necessarily produce a Connected event.
            if let Some(limits) = driver.payload_limits(peer.session) {
                peer.set_limits(limits, &self.authority, &self.properties);
            }
        }
        self.drain_failures(driver, now, sim_tick);
        let elapsed_sim_ticks = self
            .last_pull_tick
            .map_or(1, |prev| sim_tick.get().saturating_sub(prev.get()));
        // The barrier can lift before the elected owner finishes paging. Freeze
        // both skipped and current ticks until the owner can receive fast traffic.
        self.authority
            .decay_eligible_pulls(elapsed_sim_ticks.saturating_sub(1), |id| {
                self.peers.get(&id).is_some_and(RelayPeer::is_live)
            });
        // Respect positive caller budgets while preserving control-only polling (zero
        // inbound bytes). Only bootstrap scans share the smaller room caps.
        let retry_limit = if budget.max_bytes == 0 && budget.max_events > 0 {
            PollBudget::default()
        } else {
            budget
        };
        let page_limit = PollBudget {
            max_events: retry_limit.max_events.min(SNAPSHOT_MESSAGES),
            max_bytes: retry_limit.max_bytes.min(SNAPSHOT_BYTES),
        };
        let mut snapshot_budget = PollBudgetTracker::new(page_limit);

        // 1. Evict stalled peers if `TopologyBarrier` exceeded `topology_barrier_timeout_us`.
        let timeout_report = self.authority.poll_barrier_timeout(now, sim_tick);
        if !timeout_report.evicted_peers.is_empty() {
            self.stats.barrier_evictions = self
                .stats
                .barrier_evictions
                .saturating_add(timeout_report.evicted_peers.len() as u64);
            for evicted in timeout_report.evicted_peers {
                self.disconnect_peer(
                    driver,
                    evicted,
                    Some(DisconnectReason::TimedOut),
                    now,
                    sim_tick,
                );
            }
            if timeout_report.owner_migration.is_some() {
                self.restart_topology(driver);
            }
            for binding in timeout_report.released_entities {
                self.broadcast_grant(driver, binding);
            }
        }

        self.drain_failures(driver, now, sim_tick);
        // 2. Auto-release expired guest leases back to `session_owner` and broadcast new epochs.
        let expired = self.authority.expire_guest_leases(now, sim_tick);
        for binding in expired {
            self.broadcast_grant(driver, binding);
        }

        self.drain_failures(driver, now, sim_tick);
        // Fold expired handoffs before encoding retries, then free FIFO space
        // before poll can fan out another batch of reliable controls.
        self.folding_expiries = false;
        let mut retries = PollBudgetTracker::new(retry_limit);
        self.poll_lease_approval_timeouts(driver, now);
        self.expire_commands(driver);
        self.flush_pending_controls(driver, &mut retries);
        let data_blocked = self.flush_data(driver, retry_limit);
        self.drain_failures(driver, now, sim_tick);
        // 3. Poll transport events reusing `self.event_scratch` allocation capacity.
        self.event_scratch.clear();
        let mut outcome = driver.poll(now, &mut self.event_scratch, budget);
        let mut events = core::mem::take(&mut self.event_scratch);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connected {
                    session,
                    peer_id,
                    limits,
                    ..
                } => {
                    let limit = limits.max_reliable_message;
                    if let Some(peer) = self
                        .session_to_peer
                        .get(&session)
                        .and_then(|id| self.peers.get_mut(id))
                    {
                        peer.set_limits(limits, &self.authority, &self.properties);
                    } else {
                        if !snapshots_fit(&self.authority, limit) || !self.properties.fit(limit) {
                            driver.disconnect(
                                session,
                                DisconnectReason::TransportFault(
                                    reelback_core::TransportFaultKind::ControlEgressOverflow,
                                ),
                            );
                            continue;
                        }
                        // Preserve AuthHook-authenticated PeerId when supplied; reject reserved
                        // `PeerId::SERVER` (0) and fail closed on duplicate live identities.
                        let peer = match peer_id {
                            Some(auth_peer) => {
                                if auth_peer == PeerId::SERVER {
                                    driver.disconnect(
                                        session,
                                        DisconnectReason::AuthRejected(
                                            reelback_core::AuthRejectReason::Custom(403),
                                        ),
                                    );
                                    continue;
                                }
                                if self.peers.contains_key(&auth_peer) {
                                    driver.disconnect(
                                        session,
                                        DisconnectReason::AuthRejected(
                                            reelback_core::AuthRejectReason::DuplicatePeer,
                                        ),
                                    );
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
                        if let Some(id) = peer
                            && self.bind_session_peer(session, id).is_ok()
                            && let Some(bound) = self.peers.get_mut(&id)
                        {
                            bound.reliable_limit = Some(limit);
                            bound.unreliable_limit = Some(limits.max_unreliable_payload);
                        } else {
                            driver.disconnect(
                                session,
                                DisconnectReason::TransportFault(
                                    reelback_core::TransportFaultKind::ProtocolViolation,
                                ),
                            );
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
                    let wire_msg = match decode_frame(&msg.payload) {
                        Ok(message) => message,
                        Err(error) => {
                            self.record_reject(peer, error);
                            continue;
                        }
                    };
                    // Application frames inherit the transport lane. All typed frames have a fixed lane.
                    if !wire_msg.accepts_lane(msg.lane) {
                        self.record_reject(peer, RelayError::UnauthorizedPeer);
                        continue;
                    }
                    self.handle_message(driver, peer, wire_msg, msg.payload, msg.lane, sim_tick);
                }
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    if let Some(peer) = self
                        .session_to_peer
                        .get(&session)
                        .and_then(|id| self.peers.get_mut(id))
                    {
                        peer.set_limits(limits, &self.authority, &self.properties);
                    }
                }
            }
            self.drain_failures(driver, now, sim_tick);
        }
        self.event_scratch = events;
        self.sync_peer_snapshots(driver, &mut snapshot_budget, page_limit);
        outcome.blocked_event_min_bytes = [
            outcome.blocked_event_min_bytes,
            retries.blocked_event_min_bytes(),
            data_blocked,
            snapshot_budget.blocked_event_min_bytes(),
        ]
        .into_iter()
        .flatten()
        .min();
        self.drain_failures(driver, now, sim_tick);

        if elapsed_sim_ticks > 0 {
            self.last_pull_tick = Some(sim_tick);
            let pull_batches = self.authority.collect_eligible_pulls(1, |id| {
                self.peers.get(&id).is_some_and(RelayPeer::is_live)
            });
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
                &RelayWireMessage::TopologyReady {
                    topology_epoch: self.authority.topology_epoch(),
                },
            );
            self.drain_failures(driver, now, sim_tick);
        }
        driver.flush(now);

        // Report pending control retries, barrier timeout, and earliest guest lease expiry.
        if self.peers.values().any(|p| {
            !p.control_outbox.is_empty()
                || p.data_outboxes.iter().any(|q| !q.is_empty())
                || matches!(p.phase, PeerSyncPhase::Syncing { .. })
        }) {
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
        if let Some(expiry) = self
            .authority
            .next_lease_expiry()
            .into_iter()
            .chain(self.next_command_deadline())
            .chain(self.approvals.values().map(|p| {
                p.created_at
                    .saturating_add_micros(self.authority.config().lease_approval_timeout_us)
            }))
            .min()
        {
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
        frame: reelback_core::Payload,
        lane: Lane,
        sim_tick: BeforeFrame,
    ) {
        let now = self.frame_time;
        match msg {
            // ACKs advance the barrier. Lease and command requests have their own
            // correlated denials. Property validation checks the barrier before readiness.
            _ if !matches!(
                msg,
                Wire::TopologyAck { .. }
                    | Wire::RequestGuestLease { .. }
                    | Wire::SetProperty { .. }
                    | Wire::RemoveProperty { .. }
                    | Wire::RelayCommand { .. }
            ) && !self.peers.get(&peer).is_some_and(RelayPeer::is_live) =>
            {
                self.record_reject(peer, RelayError::NotReady);
            }
            Wire::SetEntityParent { entity, parent } => {
                if let Err(err) = self.set_entity_parent(entity, parent, peer) {
                    self.record_reject(peer, err);
                }
            }
            Wire::RegisterEntity { entity, position_m }
            | Wire::RegisterEntityWithPolicy {
                entity, position_m, ..
            } => {
                let policy = match msg {
                    Wire::RegisterEntityWithPolicy { policy, .. } => policy,
                    _ => self.authority.config().default_authority_policy,
                };
                match self.authority.register_entity_with_policy(
                    entity,
                    peer,
                    sim_tick,
                    Some(position_m),
                    now,
                    policy,
                ) {
                    Ok(binding) => {
                        // Registration has no previous writer or retained sample.
                        self.broadcast(
                            driver,
                            &RelayWireMessage::AuthorityGrant {
                                binding,
                                teleport_epoch: 0,
                            },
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
                        self.purge_properties(entity);
                        self.invalidate_entity_commands(driver, entity, None);
                        self.cancel_approvals(driver, Some(entity), LeaseDenyReason::OwnerChanged);
                        self.broadcast(
                            driver,
                            &RelayWireMessage::EntityDespawned {
                                entity,
                                authority_epoch,
                            },
                        );
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            Wire::RequestGuestLease {
                entity,
                hop_depth,
                request_id,
            } => self.request_lease(driver, peer, request_id, entity, hop_depth, sim_tick),
            Wire::LeaseApprovalResponse {
                request_id,
                approve,
            } => self.answer_approval(driver, peer, request_id, approve, sim_tick),
            Wire::SetEntityAuthorityPolicy { entity, policy } => match self
                .authority
                .set_entity_authority_policy(entity, policy, peer, sim_tick)
            {
                Ok(reclaim) => {
                    if policy != AuthorityPolicy::OwnerApproval {
                        self.cancel_approvals(driver, Some(entity), LeaseDenyReason::OwnerChanged);
                    }
                    if let Some(binding) = reclaim {
                        self.broadcast_grant(driver, binding);
                    }
                }
                Err(err) => self.record_reject(peer, err),
            },
            Wire::SetProperty {
                scope,
                key,
                authority_epoch,
                value,
            } => self.write_property(driver, peer, (scope, key), authority_epoch, Some(value)),
            Wire::RemoveProperty {
                scope,
                key,
                authority_epoch,
            } => self.write_property(driver, peer, (scope, key), authority_epoch, None),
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
                    Ok(binding) if binding.authority_epoch == authority_epoch => {}
                    Ok(binding) => {
                        self.broadcast_grant(driver, binding);
                    }
                    Err(err) => self.record_reject(peer, err),
                }
            }
            RelayWireMessage::AuthorizeTeleport { entity } => {
                match self.authority.authorize_teleport(entity, peer) {
                    Ok(teleport_epoch) => {
                        self.broadcast(
                            driver,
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
                                self.broadcast_grant(driver, binding);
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
                let update = StateUpdate {
                    entity,
                    authority_epoch,
                    state_seq,
                    payload,
                    sample: KinematicSample {
                        position_m,
                        observed_at: now,
                        teleport_epoch,
                    },
                };
                let max_payload = self
                    .peers
                    .values()
                    .filter_map(|p| p.reliable_limit)
                    .map(|limit| limit.saturating_sub(MAX_SNAPSHOT_OVERHEAD))
                    .fold(self.limits.max_state_payload_bytes, usize::min);
                if let Err(error) = self.authority.accept_update(
                    peer,
                    update,
                    max_payload,
                    self.limits.max_cached_state_bytes,
                ) {
                    self.record_reject(peer, error);
                    return;
                }
                // Share the validated frame across recipients.
                if self.fanout(
                    driver,
                    Some(peer),
                    OutboundMessage::fast_input(frame, None),
                    Some((entity, PendingSnapshot::Refresh)),
                ) > 0
                {
                    self.stats.forwarded_states = self.stats.forwarded_states.saturating_add(1);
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
            other => {
                if let Err(err) = self.route(driver, peer, lane, other) {
                    self.record_reject(peer, err);
                }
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
        let mut peers = core::mem::take(&mut self.recipients);
        peers.clear();
        peers.extend(self.peers.iter().filter_map(|(&id, p)| {
            (p.is_live() && !p.backpressured && !p.control_outbox.is_empty()).then_some(id)
        }));
        self.control_after =
            drain_round_robin(&mut peers, self.control_after, budget, |id, budget| {
                let Some(peer) = self.peers.get_mut(&id) else {
                    return SendStep::Skipped;
                };
                let Some(control) = peer.control_outbox.pop_front() else {
                    return SendStep::Skipped;
                };
                peer.try_control(
                    driver,
                    &self.authority,
                    self.frame_time,
                    control,
                    Some(budget),
                )
            });
        self.recipients = peers;
    }

    fn broadcast_grant<D: TransportDriver>(&mut self, driver: &mut D, binding: AuthorityBinding) {
        let entity = binding.entity;
        self.cancel_approvals(driver, Some(entity), LeaseDenyReason::OwnerChanged);
        self.invalidate_entity_commands(driver, entity, Some(binding));
        let Some(lease) = self.authority.lease(entity) else {
            return;
        };
        let grant = RelayWireMessage::AuthorityGrant {
            binding,
            teleport_epoch: lease.teleport_epoch,
        };
        // Syncing peers already get the complete record through their scan or dirty set.
        if let Some(peer) = self.peers.get_mut(&binding.owner)
            && peer.is_live()
            && !peer.supersede_refresh(entity, PendingSnapshot::Refresh)
        {
            peer.send_control(
                driver,
                &self.authority,
                self.frame_time,
                PendingControl::Snapshot(entity, PendingSnapshot::Refresh),
                self.folding_expiries,
            );
        }
        if let Ok(payload) = encode_relay_message(&grant) {
            self.fanout(
                driver,
                Some(binding.owner),
                OutboundMessage::reliable_ordered(payload),
                Some((entity, PendingSnapshot::Refresh)),
            );
        }
    }

    fn broadcast<D: TransportDriver>(&mut self, driver: &mut D, msg: &RelayWireMessage) {
        let entity = match msg {
            RelayWireMessage::AuthorityGrant { binding, .. } => {
                Some((binding.entity, PendingSnapshot::Refresh))
            }
            RelayWireMessage::TeleportAuthorized { entity, .. } => {
                Some((*entity, PendingSnapshot::Refresh))
            }
            RelayWireMessage::EntityDespawned {
                entity,
                authority_epoch,
            } => Some((
                *entity,
                PendingSnapshot::Despawn {
                    authority_epoch: *authority_epoch,
                },
            )),
            _ => None,
        };
        if let Ok(payload) = encode_relay_message(msg) {
            self.fanout(
                driver,
                None,
                OutboundMessage::reliable_ordered(payload),
                entity,
            );
        }
    }

    fn fanout<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        exclude: Option<PeerId>,
        out: OutboundMessage,
        entity: Option<(EntityKey, PendingSnapshot)>,
    ) -> usize {
        let mut peers = core::mem::take(&mut self.recipients);
        peers.clear();
        for (&id, peer) in &mut self.peers {
            match &mut peer.phase {
                PeerSyncPhase::Live if Some(id) != exclude => {
                    if out.lane == Lane::ReliableOrdered
                        && let Some((key, pending)) = entity
                        && peer.supersede_refresh(key, pending)
                    {
                        continue;
                    }
                    peers.push(id);
                }
                PeerSyncPhase::Syncing {
                    scan_cursor,
                    dirty,
                    refresh_closed,
                    ..
                } => {
                    // Even the sender needs a consistent bootstrap if it writes before Ready.
                    if let Some((key, pending)) = entity
                        && Some(key) <= *scan_cursor
                        && (!*refresh_closed || out.lane == Lane::ReliableOrdered)
                    {
                        let queued = dirty.entry(key).or_insert(pending);
                        if let PendingSnapshot::Despawn { authority_epoch } = pending {
                            // A reused key can restart at epoch 1 while the joiner
                            // still holds the previous incarnation's higher grant.
                            match queued {
                                PendingSnapshot::Refresh => *queued = pending,
                                PendingSnapshot::Despawn {
                                    authority_epoch: prev,
                                } => {
                                    *prev = (*prev).max(authority_epoch);
                                }
                            }
                        }
                        // Bound structural churn independently of the global tombstone window.
                        if dirty.len() > self.authority.config().max_entities.saturating_mul(3) {
                            peer.phase = PeerSyncPhase::Failed;
                        }
                    }
                }
                _ => {}
            }
        }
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
        id: PeerId,
        out: OutboundMessage,
    ) -> bool {
        let Some(peer) = self.peers.get_mut(&id) else {
            return false;
        };
        if !peer.is_live() {
            return false;
        }
        if out.lane.is_reliable() && out.lane != Lane::ReliableOrdered {
            return peer.send_data(driver, out, self.frame_time);
        }
        if out.lane != Lane::ReliableOrdered {
            return driver.try_send(peer.session, out, self.frame_time).is_ok();
        }
        peer.send_control(
            driver,
            &self.authority,
            self.frame_time,
            PendingControl::Frame(out),
            self.folding_expiries,
        );
        peer.is_live()
    }
}
