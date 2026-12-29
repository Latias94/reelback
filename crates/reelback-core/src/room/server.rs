//! Authoritative Sans-IO `ServerRoom` orchestrating `TransportMux`, `ShadowTable`, per-peer
//! `ScopedEntities`, `PriorityAccumulator`, `MtuStateDatagramPacker`, authenticated `PeerId`
//! preservation, versioned despawn tombstones, and the `Loading -> InGame` schema fence.

use super::{DeliveryDependency, EventAudience, GameplayEvent};
use crate::{
    ApplyGroupId, ExitReason, InterestRoomId, LifecycleStamp, PackingGroupId, PredictionKey,
    ScopeId, SendPolicy, SpawnLayout, SpawnLayoutId, SpawnLayoutRegistry, StaticRoomInterest,
};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use reelback_wire::schema::MAX_FIELDS_PER_SCHEMA;
use reelback_wire::{
    ComponentId, EncodeError, ReplicateShadow, SchemaTable, TypedComponent, ViewMask,
};

use crate::diagnostics::{TelemetryEvent, TelemetrySink};
use crate::identity::{EntityKey, NetworkEntityId, PeerId, SessionEntitySlot, SessionId};
use crate::replication::{
    MtuStateDatagramPacker, PackRequest, PackedBatchSummary, PriorityAccumulator,
    PriorityCandidate, ScopeLifecycleCmd, ScopedEntities, ScopedEntityPhase,
};
use crate::replication::{PeerReplicationState, ReplicationError, ShadowTable};
use crate::timeline::{CompletedTick, Timestamp};
use crate::transport::{
    DisconnectReason, DriverKey, FastAckMessage, Lane, OutboundMessage, PayloadLimits, PollBudget,
    PollOutcome, SendError, TransportCapabilities, TransportDriver, TransportEvent, TransportMux,
    TransportTelemetry, UnreliableCapability,
};

use super::input_buffer::{InputIngestOutcome, PeerInputBuffer};
use super::wire::{
    build_app_outbound_message, decode_client_input_bundle_into, decode_scope_ack_batch_into,
    encode_scope_lifecycle_batch, encode_server_input_ack,
};
use super::{
    EgressBudgetConfig, EgressBudgetStatus, InputAckPolicy, MAX_SCOPE_RECORDS_PER_MSG, PeerStage,
    SCOPE_BATCH_HEADER_BYTES, SERVER_INPUT_ACK_BYTES, ServerRoomConfig, ServerRoomEvent,
    WIRE_TAG_APP_MESSAGE, WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT_BUNDLE,
    WIRE_TAG_CLOCK_PING, WIRE_TAG_CLOCK_PONG, WIRE_TAG_FAST_ACK, WIRE_TAG_SCOPE_ACK,
    WIRE_TAG_SERVER_IN_GAME_ACK, WIRE_TAG_SERVER_INPUT_ACK, WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
};

/// Frozen projection bound to one room and session. Retain it across send backpressure.
#[derive(Debug)]
pub struct ConfirmationCutPlan {
    room_id: u64,
    session: SessionId,
    cut_gen: u32,
    scope: crate::ScopeId,
    tick: CompletedTick,
    epoch: u32,
    parts: Vec<Vec<u8>>,
    next_part_index: usize,
}
impl ConfirmationCutPlan {
    /// Bound target session.
    #[must_use]
    pub const fn session(&self) -> SessionId {
        self.session
    }
    /// Projection scope.
    #[must_use]
    pub const fn scope(&self) -> crate::ScopeId {
        self.scope
    }
    /// Authoritative tick.
    #[must_use]
    pub const fn tick(&self) -> CompletedTick {
        self.tick
    }
    /// Structural fence.
    #[must_use]
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }
    /// Frozen wire generation.
    #[must_use]
    pub const fn cut_gen(&self) -> u32 {
        self.cut_gen
    }
    /// First unsent part index.
    #[must_use]
    pub const fn next_part_index(&self) -> usize {
        self.next_part_index
    }
    /// Total packet count, including already sent packets.
    #[must_use]
    pub fn part_count(&self) -> usize {
        self.parts.len()
    }
}

/// Bounded server tombstone retention preventing stale host AOI lists from undoing global despawns.
const MAX_GLOBAL_DESPAWN_TOMBSTONES: usize = 4096;
type GlobalDespawns = super::BoundedTombstoneMap<EntityKey, (), MAX_GLOBAL_DESPAWN_TOMBSTONES>;

const EGRESS_WINDOW: usize = 16;
/// Outbound accounting categories, independent of physical transport streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrafficClass {
    /// Readiness, clock and input feedback.
    CriticalControl,
    /// Ordered lifecycle and fences.
    Structural,
    /// Gameplay lane messages.
    GameplayEvent,
    /// Authoritative projections.
    ConfirmationCut,
    /// Packed snapshots.
    StateDelta,
    /// Other application traffic.
    Bulk,
}
impl TrafficClass {
    fn app(lane: Lane) -> Self {
        if lane == Lane::ReliableOrderedGameplay {
            Self::GameplayEvent
        } else {
            Self::Bulk
        }
    }
}
/// Decision before handing ownership to the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetAdmission {
    /// Within the available credit.
    Admit,
    /// Control or pre-authorized critical traffic may incur debt.
    Borrow,
    /// Retry after refill.
    Defer,
}
/// Per-peer token account. Only accepted messages incur a debit, including framing costs.
#[derive(Debug, Default)]
pub struct EgressLedger {
    tokens: i64,
    burst: i64,
    unlimited: bool,
    rem_bits: u64,
    overhead: usize,
    pending: usize,
    totals: [u64; 6],
}
impl EgressLedger {
    fn new(config: &ServerRoomConfig, limits: PayloadLimits) -> Self {
        let tokens = safe_mtu_tokens(config.packet_bytes(config.peer_mtu(limits)));
        Self {
            tokens,
            burst: tokens.saturating_mul(2).max(safe_mtu_tokens(
                config
                    .egress_budget
                    .map_or(0, |cfg| cfg.min_peer_datagram_bytes),
            )),
            unlimited: config
                .egress_budget
                .is_none_or(|c| c.max_peer_egress_bps == 0 && c.max_room_egress_bps == 0),
            overhead: config.packet_bytes(0),
            ..Self::default()
        }
    }
    /// Total accepted bytes of this class including packet overhead.
    pub fn accepted_bytes(&self, class: TrafficClass) -> u64 {
        self.totals.get(class as usize).copied().unwrap_or_default()
    }
    /// Signed available credit, or no cap.
    pub fn available_bytes(&self) -> Option<i64> {
        (!self.unlimited).then_some(self.tokens)
    }
    /// Control and structural traffic may borrow. State already passed the MTU planner.
    /// A message larger than the entire burst may spend positive credit once, then
    /// its full deficit must be repaid before the next such send.
    pub fn admission(&self, class: TrafficClass, payload_bytes: usize) -> BudgetAdmission {
        let cost = safe_mtu_tokens(payload_bytes.saturating_add(self.overhead));
        if self.unlimited || self.tokens >= cost {
            BudgetAdmission::Admit
        } else if matches!(
            class,
            TrafficClass::CriticalControl | TrafficClass::Structural | TrafficClass::StateDelta
        ) || (cost > self.burst && self.tokens > 0)
        {
            BudgetAdmission::Borrow
        } else {
            BudgetAdmission::Defer
        }
    }
    fn send(
        &mut self,
        mux: &mut TransportMux,
        class: TrafficClass,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), crate::RejectedMessage> {
        if self.admission(class, message.payload.len()) == BudgetAdmission::Defer {
            return Err(crate::RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        let bytes = message.payload.len().saturating_add(self.overhead);
        mux.try_send(session, message, now)?;
        self.pending = self.pending.saturating_add(bytes);
        if !self.unlimited {
            self.tokens = self
                .tokens
                .saturating_sub(i64::try_from(bytes).unwrap_or(i64::MAX));
        }
        if let Some(total) = self.totals.get_mut(class as usize) {
            *total = total.saturating_add(bytes as u64);
        }
        Ok(())
    }
}

#[derive(Default)]
struct EgressMeter {
    bytes: [u32; EGRESS_WINDOW],
    timestamps: [Timestamp; EGRESS_WINDOW],
    head: usize,
    len: usize,
    room_share_cursor: u64,

    status: EgressBudgetStatus,
}

impl EgressMeter {
    fn record(&mut self, cfg: EgressBudgetConfig, now: Timestamp, bytes: usize, paced: bool) {
        if let Some((slot, timestamp)) = self
            .bytes
            .get_mut(self.head)
            .zip(self.timestamps.get_mut(self.head))
        {
            *slot = bytes.min(u32::MAX as usize) as u32;
            *timestamp = now;
        }
        self.head = (self.head + 1) % EGRESS_WINDOW;
        self.len = (self.len + 1).min(EGRESS_WINDOW);
        let oldest = (self.head + EGRESS_WINDOW - self.len) % EGRESS_WINDOW;
        let elapsed = self
            .timestamps
            .get(oldest)
            .map_or(0, |ts| now.as_micros().saturating_sub(ts.as_micros()));
        let tick_us = 1_000_000 / u128::from(cfg.nominal_tick_hz.max(1));
        let window_us = if self.len >= 2 && elapsed > 0 {
            u128::from(elapsed) + tick_us
        } else {
            self.len as u128 * tick_us
        };
        let sum: u128 = self.bytes.iter().copied().map(u128::from).sum();
        self.status.estimated_room_egress_bps = (sum * 8_000_000 / window_us.max(1)) as u64;
        if paced {
            self.status.throttled_ticks = self.status.throttled_ticks.saturating_add(1);
        }
    }
}
enum PeerPhase {
    Loading,
    Entering,
    InGame(Box<InGamePeerState>),
    /// Temporarily checked out to a parallel pack worker (`ServerRoom::prepare_pooled`).
    /// Never treated as `Entering`, and fail-closed disconnected if a worker exits abnormally.
    #[cfg(feature = "parallel")]
    Packing,
    Disconnecting,
}
impl PeerPhase {
    fn stage(&self) -> Option<PeerStage> {
        Some(match self {
            Self::Loading => PeerStage::Loading,
            Self::Entering => PeerStage::Entering,
            Self::InGame(_) => PeerStage::InGame,
            #[cfg(feature = "parallel")]
            Self::Packing => PeerStage::InGame,
            Self::Disconnecting => return None,
        })
    }
}

impl ServerRoomConfig {
    fn packet_bytes(&self, payload_len: usize) -> usize {
        payload_len.saturating_add(
            self.egress_budget
                .map_or(0, |cfg| cfg.per_packet_overhead_bytes),
        )
    }

    fn peer_mtu(&self, limits: PayloadLimits) -> usize {
        self.max_datagram_bytes.min(limits.max_unreliable_payload)
    }
}

fn safe_mtu_tokens(mtu: usize) -> i64 {
    i64::try_from(mtu).unwrap_or(i64::MAX / 4).min(i64::MAX / 4)
}

use alloc::boxed::Box;
struct ServerPeerState {
    peer: PeerId,
    state: PeerPhase,
    limits: PayloadLimits,
    capabilities: TransportCapabilities,
}
impl ServerPeerState {
    fn game(&self) -> Option<&InGamePeerState> {
        if let PeerPhase::InGame(g) = &self.state {
            Some(g)
        } else {
            None
        }
    }
    fn game_mut(&mut self) -> Option<&mut InGamePeerState> {
        if let PeerPhase::InGame(g) = &mut self.state {
            Some(g)
        } else {
            None
        }
    }
    fn promote(&mut self, config: &ServerRoomConfig) {
        let peer = self.peer;
        let limits = self.limits;
        let capabilities = self.capabilities;
        let mut repl = PeerReplicationState::new(peer);
        repl.reserve_batch_ring_capacity(config.batch_ring_record_capacity);
        self.state = PeerPhase::InGame(Box::new(InGamePeerState {
            peer,
            limits,
            capabilities,
            scope_epochs: crate::ScopeEpochTracker::new(),
            next_cut_gen: 1,
            replication: repl,
            scoped: ScopedEntities::new(),
            priority: PriorityAccumulator::new(),

            edits: VecDeque::new(),
            last_component_epoch: 0,
            lifecycle_cursor: None,
            input_buffer: PeerInputBuffer::new(config.input_buffer),
            input_ack_dirty: false,
            last_input_ack_at: None,
            ledger: EgressLedger::new(config, limits),
            work: PeerWork::new(config, limits),
        }));
    }
}
const MAX_PENDING_COMPONENT_EDITS: usize = 4096;
struct ComponentEdit {
    scope: ScopeId,
    cmd: ScopeLifecycleCmd,
    min_rev: u64,
    sent: bool,
}
struct InGamePeerState {
    edits: VecDeque<ComponentEdit>,
    last_component_epoch: u32,
    scope_epochs: crate::ScopeEpochTracker,
    next_cut_gen: u32,
    peer: PeerId,

    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    replication: PeerReplicationState,
    scoped: ScopedEntities,
    priority: PriorityAccumulator,
    /// Round-robin cursor preventing low-key AOI flapping from starving higher-key lifecycle cmds.
    lifecycle_cursor: Option<EntityKey>,
    /// Server-side Mode B input jitter buffer, deduplicator, and arrival-lead clock estimator.
    input_buffer: PeerInputBuffer,
    /// Cleared only when the transport accepts an ACK, standalone or piggybacked.
    input_ack_dirty: bool,
    last_input_ack_at: Option<Timestamp>,
    ledger: EgressLedger,
    work: PeerWork,
}

struct PeerWork {
    pack_budget_bytes: usize,
    fence_budget_bytes: usize,

    edit_count: usize,
    lifecycle_oversized: Option<(usize, usize)>,
    piggybacked_input_ack: bool,
    visible_scratch: Vec<(EntityKey, ViewMask)>,
    candidates_scratch: Vec<PriorityCandidate>,
    to_send_cmds_scratch: Vec<(ScopeLifecycleCmd, Option<SessionEntitySlot>)>,
    unsent_despawns_scratch: Vec<EntityKey>,
    closure: ClosureScratch,
    packer: MtuStateDatagramPacker,
    datagram_buf: Vec<u8>,
    events: Vec<TelemetryEvent>,
    prepared: Option<Result<PackedBatchSummary, ReplicationError>>,
}
impl PeerWork {
    fn new(config: &ServerRoomConfig, limits: PayloadLimits) -> Self {
        let n = config
            .batch_ring_record_capacity
            .min(crate::MAX_RECORDS_PER_STATE_BATCH);
        let mut packer = MtuStateDatagramPacker::new();
        packer.reserve_candidates(n);
        packer.reserve_mtu(config.peer_mtu(limits));
        Self {
            pack_budget_bytes: usize::MAX,
            fence_budget_bytes: usize::MAX,

            edit_count: 0,
            lifecycle_oversized: None,
            piggybacked_input_ack: false,
            visible_scratch: Vec::with_capacity(n),
            candidates_scratch: Vec::with_capacity(n),
            to_send_cmds_scratch: Vec::with_capacity(
                config
                    .max_lifecycle_cmds_per_tick
                    .min(MAX_SCOPE_RECORDS_PER_MSG),
            ),
            unsent_despawns_scratch: Vec::with_capacity(n),
            closure: ClosureScratch {
                visited: Vec::with_capacity(n),
                next: Vec::with_capacity(n),
            },
            packer,
            datagram_buf: vec![0; config.peer_mtu(limits)],
            events: Vec::with_capacity(2),
            prepared: None,
        }
    }
}

struct EntityMetaRecord {
    scope: crate::ScopeId,
    owner: Option<PeerId>,
    layout: Option<SpawnLayoutId>,
    prediction: Option<PredictionKey>,
    packing_group: PackingGroupId,
    interval: u16,
    parent: Option<EntityKey>,
    component_policies: Vec<(ComponentId, ComponentPolicy)>,
}

impl Default for EntityMetaRecord {
    fn default() -> Self {
        Self {
            scope: crate::ScopeId::DEFAULT,
            owner: None,
            layout: None,
            prediction: None,
            packing_group: PackingGroupId::default(),
            interval: 0,
            parent: None,
            component_policies: Vec::new(),
        }
    }
}

impl EntityMetaRecord {
    fn is_empty(&self) -> bool {
        self.scope == crate::ScopeId::DEFAULT
            && self.owner.is_none()
            && self.layout.is_none()
            && self.prediction.is_none()
            && self.packing_group.0 == 0
            && self.interval == 0
            && self.parent.is_none()
            && self.component_policies.is_empty()
    }
}

#[derive(Default, Clone, Copy)]
struct ComponentPolicy {
    packing_group: PackingGroupId,
    apply_group: ApplyGroupId,
}

impl ComponentPolicy {
    fn is_empty(&self) -> bool {
        self.packing_group.0 == 0 && self.apply_group.0 == 0
    }
}

/// Room-wide replication policies and cached dependency edges.
pub struct EntityMetaTable {
    entities: BTreeMap<EntityKey, EntityMetaRecord>,
    rooms: StaticRoomInterest,
    edges: Vec<(EntityKey, ViewMask, EntityKey)>,
    live_entity_by_net_id: BTreeMap<NetworkEntityId, EntityKey>,
    parent_count: usize,
    auto_entity_ref_closure: bool,
    has_entity_refs: bool,
}

struct ClosureScratch {
    visited: Vec<EntityKey>,
    next: Vec<EntityKey>,
}

impl EntityMetaTable {
    fn update_entity(&mut self, entity: EntityKey, f: impl FnOnce(&mut EntityMetaRecord)) {
        let entry = self.entities.entry(entity).or_default();
        f(entry);
        if entry.is_empty() {
            self.entities.remove(&entity);
        }
    }

    fn update_component(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        f: impl FnOnce(&mut ComponentPolicy),
    ) {
        self.update_entity(entity, |rec| {
            if let Some(pos) = rec
                .component_policies
                .iter()
                .position(|&(c, _)| c == component)
            {
                if let Some(slot) = rec.component_policies.get_mut(pos) {
                    f(&mut slot.1);
                    if slot.1.is_empty() {
                        rec.component_policies.swap_remove(pos);
                    }
                }
            } else {
                let mut policy = ComponentPolicy::default();
                f(&mut policy);
                if !policy.is_empty() {
                    rec.component_policies.push((component, policy));
                }
            }
        });
    }

    /// Set the structural fence domain used on the next visibility reconciliation.
    pub fn set_entity_scope(&mut self, entity: EntityKey, scope: crate::ScopeId) {
        self.update_entity(entity, |r| r.scope = scope);
    }
    /// Includes the parent in the child's visible scope. Passing None removes the link.
    pub fn set_entity_parent(&mut self, child: EntityKey, parent: Option<EntityKey>) {
        let had_parent = self
            .entities
            .get(&child)
            .is_some_and(|r| r.parent.is_some());
        if had_parent && parent.is_none() {
            self.parent_count = self.parent_count.saturating_sub(1);
        } else if !had_parent && parent.is_some() {
            self.parent_count = self.parent_count.saturating_add(1);
        }
        self.update_entity(child, |r| r.parent = parent);
    }

    /// Returns the child's explicit parent, if any.
    #[must_use]
    pub fn entity_parent(&self, child: EntityKey) -> Option<EntityKey> {
        self.entities.get(&child).and_then(|r| r.parent)
    }

    /// Follows live entity references during scope expansion (enabled by default).
    /// Explicit parent links remain active independently. Both share an eight-hop limit.
    pub fn set_auto_entity_ref_closure(&mut self, enabled: bool) {
        self.auto_entity_ref_closure = enabled;
    }

    /// Overrides the entity's packing group for one component. Zero clears the override.
    pub fn set_packing_group(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        group_id: PackingGroupId,
    ) {
        self.update_component(entity, component, |p| p.packing_group = group_id);
    }

    /// Select an atomic receiver group. Zero clears the group.
    pub fn set_apply_group(&mut self, e: EntityKey, c: ComponentId, g: ApplyGroupId) {
        self.update_component(e, c, |p| p.apply_group = g);
    }

    /// Sets the default group for current and future components. Zero clears the default.
    pub fn set_entity_packing_group(&mut self, entity: EntityKey, group_id: PackingGroupId) {
        self.update_entity(entity, |r| r.packing_group = group_id);
    }

    /// Sets the default send interval for all components of an entity across peers.
    pub fn set_entity_min_send_interval(&mut self, entity: EntityKey, ticks: u16) {
        self.update_entity(entity, |r| r.interval = ticks.max(1));
    }
    /// Removes the room default, revealing any per-peer entity interval.
    pub fn clear_entity_min_send_interval(&mut self, entity: EntityKey) {
        self.update_entity(entity, |r| r.interval = 0);
    }

    fn mark_live(&mut self, entity: EntityKey) {
        let should_update = self
            .live_entity_by_net_id
            .get(&entity.network_id)
            .is_none_or(|cur| entity.spawn_incarnation >= cur.spawn_incarnation);
        if should_update {
            self.live_entity_by_net_id.insert(entity.network_id, entity);
        }
    }

    fn remove(&mut self, entity: EntityKey) {
        let live = &mut self.live_entity_by_net_id;
        if live.get(&entity.network_id) == Some(&entity) {
            live.remove(&entity.network_id);
        }
        if let Some(removed) = self.entities.remove(&entity)
            && removed.parent.is_some()
        {
            self.parent_count = self.parent_count.saturating_sub(1);
        }
        if self.parent_count > 0 {
            let mut cleared = 0usize;
            self.entities.retain(|_, r| {
                if r.parent == Some(entity) {
                    r.parent = None;
                    cleared += 1;
                }
                !r.is_empty()
            });
            self.parent_count = self.parent_count.saturating_sub(cleared);
        }
        self.rooms.clear_entity(entity);
    }
    fn policy(&self, entity: EntityKey, component: ComponentId) -> SendPolicy {
        let ent = self.entities.get(&entity);
        let comp = ent.and_then(|e| {
            e.component_policies
                .iter()
                .find(|&&(c, _)| c == component)
                .map(|&(_, p)| p)
        });
        let packing_group = comp
            .map(|c| c.packing_group)
            .filter(|g| g.0 != 0)
            .or_else(|| ent.map(|e| e.packing_group))
            .unwrap_or_default();
        SendPolicy {
            apply_group: comp.map(|c| c.apply_group).unwrap_or_default(),
            packing_group,
            min_interval_ticks: ent.map(|e| e.interval).filter(|&i| i != 0).unwrap_or(1),
        }
    }

    fn new(schemas: &SchemaTable) -> Self {
        Self {
            entities: BTreeMap::new(),
            rooms: StaticRoomInterest::default(),
            edges: Vec::new(),
            live_entity_by_net_id: BTreeMap::new(),
            parent_count: 0,
            auto_entity_ref_closure: true,
            has_entity_refs: schemas.schemas().iter().any(|s| s.entity_ref_mask() != 0),
        }
    }

    fn cache_edges(
        &mut self,
        schemas: &SchemaTable,
        shadow: &ShadowTable,
    ) -> Result<(), EncodeError> {
        self.edges.clear();
        if !self.auto_entity_ref_closure || !self.has_entity_refs {
            return Ok(());
        }
        let mut refs = [0; MAX_FIELDS_PER_SCHEMA];
        for (entity, component) in shadow.keys() {
            let Some(schema) = schemas.get(component) else {
                continue;
            };
            if schema.entity_ref_mask() == 0 {
                continue;
            }
            let Some(words) = shadow.latest_words(entity, component) else {
                continue;
            };
            for mask in [
                ViewMask::PUBLIC,
                ViewMask::INTERPOLATED,
                ViewMask::PREDICTED,
                ViewMask::OWNER,
            ] {
                let n = schema.collect_entity_refs_for_view(words, mask, &mut refs)?;
                for &raw in refs.iter().take(n) {
                    if let Some(id) = NetworkEntityId::new(raw)
                        && let Some(&target) = self.live_entity_by_net_id.get(&id)
                    {
                        self.edges.push((entity, mask, target));
                    }
                }
            }
        }
        Ok(())
    }
    /// Breadth-first expansion preserves the shortest path to each dependency across cycles.
    fn expand(
        &self,
        scratch: &mut ClosureScratch,
        visible: &mut Vec<(EntityKey, ViewMask)>,
        despawned: &GlobalDespawns,
    ) -> Result<(), EncodeError> {
        let follow_refs = self.auto_entity_ref_closure && self.has_entity_refs;
        if visible.is_empty() || (self.parent_count == 0 && !follow_refs) {
            return Ok(());
        }
        scratch.visited.clear();
        scratch
            .visited
            .extend(visible.iter().map(|&(entity, _)| entity));
        scratch.visited.sort_unstable();
        scratch.visited.dedup();

        let mut start = 0;
        for _ in 0..8 {
            scratch.next.clear();
            for &(entity, view) in visible.iter().skip(start) {
                if let Some(parent) = self.entity_parent(entity) {
                    scratch.next.push(parent);
                }
                if !follow_refs {
                    continue;
                }
                let start = self.edges.partition_point(|e| e.0 < entity);
                for &(_, mask, target) in
                    self.edges.iter().skip(start).take_while(|e| e.0 == entity)
                {
                    if !mask.intersection(view).is_empty() {
                        scratch.next.push(target);
                    }
                }
            }
            scratch.next.sort_unstable();
            scratch.next.dedup();
            start = visible.len();
            for &target in &scratch.next {
                if despawned.get(&target).is_none()
                    && scratch.visited.binary_search(&target).is_err()
                {
                    visible.push((target, ViewMask::PUBLIC));
                }
            }
            if visible.len() == start {
                break;
            }
            scratch
                .visited
                .extend(visible.iter().skip(start).map(|&(key, _)| key));
            scratch.visited.sort_unstable();
        }
        Ok(())
    }
}

/// Authoritative Sans-IO server room orchestrating [`TransportMux`], [`ShadowTable`],
/// per-peer [`ScopedEntities`], [`PriorityAccumulator`], [`MtuStateDatagramPacker`], and the
/// `Loading -> InGame` readiness + schema fingerprint fence (M4.4).
pub struct ServerRoom {
    room_id: u64,
    #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
    workers: pool::WorkerPool,
    config: ServerRoomConfig,
    egress: EgressMeter,

    frame_time: Timestamp,
    mux: TransportMux,
    schemas: SchemaTable,
    shadow: ShadowTable,
    dependencies: EntityMetaTable,
    globally_despawned: GlobalDespawns,
    peers: BTreeMap<SessionId, ServerPeerState>,
    ids: super::PeerIdRegistry,
    timeline: ServerTimeline,
    layouts: SpawnLayoutRegistry,

    transport_events_scratch: Vec<TransportEvent>,
    scope_acks_scratch: Vec<(bool, EntityKey, u64)>,
    input_bundle_scratch: Vec<(CompletedTick, usize, usize)>,
    replicated_words_scratch: Vec<u32>,
}

impl ServerRoom {
    /// Creates an authoritative server room for `schemas` governed by `config`.
    #[must_use]
    pub fn new(schemas: SchemaTable, mut config: ServerRoomConfig) -> Self {
        config.input_buffer = config.input_buffer.normalized();
        let max_words = schemas
            .schemas()
            .iter()
            .map(|s| s.word_count())
            .max()
            .unwrap_or(16);
        static NEXT_ROOM_ID: AtomicU64 = AtomicU64::new(1);
        let room_id = NEXT_ROOM_ID.update(Ordering::Relaxed, Ordering::Relaxed, |id| {
            id.wrapping_add(1).max(1)
        });
        Self {
            room_id,
            #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
            workers: pool::WorkerPool::default(),
            config,
            egress: EgressMeter::default(),

            frame_time: Timestamp::ZERO,
            mux: TransportMux::new(),
            dependencies: EntityMetaTable::new(&schemas),
            schemas,
            shadow: ShadowTable::new(),
            globally_despawned: Default::default(),
            peers: BTreeMap::new(),
            ids: Default::default(),
            timeline: ServerTimeline::default(),
            layouts: SpawnLayoutRegistry::new(),

            transport_events_scratch: Vec::new(),
            scope_acks_scratch: Vec::new(),
            input_bundle_scratch: Vec::new(),
            replicated_words_scratch: Vec::with_capacity(max_words),
        }
    }

    /// Copy the configured AOI policy before evaluating host distances during broadcast.
    #[must_use]
    pub const fn interest(&self) -> crate::DualRadiusInterest {
        self.config.interest
    }

    /// Mounts a driver for typed access through the room mux.
    pub fn mount_driver<D: TransportDriver + 'static>(&mut self, driver: D) -> crate::DriverKey<D> {
        self.mux.mount(driver)
    }
    /// Inspect per-class accepted traffic for a session.
    pub fn egress_ledger(&self, id: SessionId) -> Option<&EgressLedger> {
        Some(&self.peers.get(&id)?.game()?.ledger)
    }
    /// Stamp each recipient’s lifecycle generation when delivery depends on spawn.
    /// Returns the number accepted by the transport. Backpressured recipients are excluded.
    pub fn emit_gameplay_event(
        &mut self,
        audience: EventAudience,
        dependency: DeliveryDependency,
        tick: CompletedTick,
        event_id: u16,
        payload: impl Into<crate::Payload>,
    ) -> usize {
        self.emit_gameplay_event_with_report(
            audience,
            dependency,
            tick,
            event_id,
            payload,
            |_, _| {},
        )
    }
    /// Report every selected recipient's transport or budget decision.
    pub fn emit_gameplay_event_with_report(
        &mut self,
        audience: EventAudience,
        dependency: DeliveryDependency,
        tick: CompletedTick,
        event_id: u16,
        payload: impl Into<crate::Payload>,
        mut report: impl FnMut(SessionId, Result<(), SendError>),
    ) -> usize {
        let mut event = GameplayEvent {
            spawn_gen: 0,
            event_id,
            tick,
            dependency,
            payload: payload.into(),
        };
        let mut framed = None;
        let target_owner = match audience {
            EventAudience::Owner(e) => self.entity_owner(e),
            _ => None,
        };
        let mut sent = 0;
        for (&id, p) in &mut self.peers {
            let Some(peer) = p.game_mut() else { continue };
            let selected = match audience {
                EventAudience::Broadcast => true,
                EventAudience::Peer(s) => id == s,
                EventAudience::Observers(e) => peer.scoped.visible_view(e).is_some(),
                EventAudience::Owner(_) => target_owner == Some(peer.peer),
            };
            if !selected {
                continue;
            }
            let generation = match dependency {
                DeliveryDependency::AfterSpawn(e) => match peer.scoped.phase(e) {
                    Some(
                        ScopedEntityPhase::Active { spawn_gen, .. }
                        | ScopedEntityPhase::PendingSpawn { spawn_gen, .. }
                        | ScopedEntityPhase::PendingDespawn { spawn_gen },
                    ) => spawn_gen,
                    None => 0,
                },
                _ => 0,
            };
            if event.spawn_gen != generation {
                event.spawn_gen = generation;
                framed = None;
            }
            let msg = framed.get_or_insert_with(|| super::wire::gameplay_message(&event));
            let result = peer
                .ledger
                .send(
                    &mut self.mux,
                    TrafficClass::GameplayEvent,
                    id,
                    msg.clone(),
                    self.frame_time,
                )
                .map_err(|r| r.error);
            sent += usize::from(result.is_ok());
            report(id, result);
        }
        sent
    }
    /// Sends to every ready peer except the optional excluded session, reporting each result.
    pub fn broadcast_app_message(
        &mut self,
        lane: Lane,
        payload: &[u8],
        exclude: Option<SessionId>,
        mut report: impl FnMut(SessionId, Result<(), SendError>),
    ) {
        let msg = build_app_outbound_message(lane, payload);
        for (&id, p) in &mut self.peers {
            if Some(id) != exclude
                && let Some(peer) = p.game_mut()
            {
                let result = peer
                    .ledger
                    .send(
                        &mut self.mux,
                        TrafficClass::app(lane),
                        id,
                        msg.clone(),
                        self.frame_time,
                    )
                    .map_err(|r| r.error);
                report(id, result);
            }
        }
    }
    /// Encodes once before fan-out.
    pub fn broadcast_typed_app_message<M: super::AppMessage>(
        &mut self,
        message: &M,
        exclude: Option<SessionId>,
        report: impl FnMut(SessionId, Result<(), SendError>),
    ) -> Result<(), super::AppMessageError> {
        let bytes = super::encode_app(message)?;
        self.broadcast_app_message(M::LANE, &bytes, exclude, report);
        Ok(())
    }
    /// Sends a typed message to a ready session.
    pub fn send_typed_app_message<M: super::AppMessage>(
        &mut self,
        session: SessionId,
        message: &M,
    ) -> Result<(), super::AppMessageError> {
        let bytes = super::encode_app(message)?;
        self.send_app_message(session, M::LANE, &bytes)
            .map_err(super::AppMessageError::Send)
    }
    /// Read-only access to the underlying [`TransportMux`].
    #[inline]
    #[must_use]
    pub const fn mux(&self) -> &TransportMux {
        &self.mux
    }

    /// Mutable access to the underlying [`TransportMux`].
    #[inline]
    pub fn mux_mut(&mut self) -> &mut TransportMux {
        &mut self.mux
    }

    /// Unmounts a mounted transport driver from the room, running full per-peer teardown
    /// (releasing `PeerId`s, replication state, and emitting [`ServerRoomEvent::PeerDisconnected`])
    /// for every live session owned by that driver.
    pub fn unmount_driver<D: TransportDriver + 'static>(
        &mut self,
        key: DriverKey<D>,
        reason: DisconnectReason,
        out_events: &mut Vec<ServerRoomEvent>,
    ) -> Option<D> {
        let mut synthetic = Vec::new();
        let driver = self.mux.unmount(key, reason, &mut synthetic)?;
        for ev in synthetic {
            if let TransportEvent::Disconnected { session, reason } = ev
                && let Some(removed) = self.peers.remove(&session)
            {
                self.ids.remove(removed.peer);
                self.dependencies.rooms.clear_peer(removed.peer);
                out_events.push(ServerRoomEvent::PeerDisconnected {
                    session,
                    peer: removed.peer,
                    reason,
                });
            }
        }
        Some(driver)
    }

    /// Read-only access to the room's [`SchemaTable`].
    #[inline]
    #[must_use]
    pub const fn schemas(&self) -> &SchemaTable {
        &self.schemas
    }

    /// Read-only access to the authoritative shared [`ShadowTable`].
    #[inline]
    #[must_use]
    pub const fn shadow(&self) -> &ShadowTable {
        &self.shadow
    }

    /// Start writing the authoritative world at this simulation boundary.
    pub fn begin_replication(&mut self, tick: CompletedTick) -> ReplicationWorld<'_> {
        self.set_simulation_tick(tick);
        ReplicationWorld { room: self, tick }
    }
    /// Simulation and last broadcast clocks.
    pub fn timeline(&self) -> ServerTimeline {
        self.timeline
    }
    /// Register a layout before negotiating with peers.
    pub fn register_spawn_layout(&mut self, l: SpawnLayout) -> bool {
        self.peers
            .values()
            .all(|p| matches!(p.state, PeerPhase::Loading))
            && l.required_components
                .iter()
                .all(|c| self.schemas.get(*c).is_some())
            && self.layouts.register(l)
    }
    /// Registers a versioned application/gameplay event contract into this room's canonical
    /// [`reelback_wire::ProtocolManifest`] before peers enter `InGame`.
    pub fn register_manifest_event(
        &mut self,
        event: reelback_wire::ManifestEvent,
    ) -> Result<bool, reelback_wire::SchemaError> {
        if !self
            .peers
            .values()
            .all(|p| matches!(p.state, PeerPhase::Loading))
        {
            return Ok(false);
        }
        self.layouts.register_event(event)?;
        Ok(true)
    }
    /// Exports this room's canonical [`reelback_wire::ProtocolManifest`] (schemas + events + spawn
    /// layouts under [`crate::ROOM_PROTOCOL_VERSION`]) matching the wire readiness fingerprint.
    #[must_use]
    pub fn protocol_manifest(&self) -> reelback_wire::ProtocolManifest {
        self.layouts.protocol_manifest(&self.schemas)
    }
    /// Attach a registered initial component contract.
    pub fn set_spawn_layout(&mut self, e: EntityKey, id: SpawnLayoutId) -> bool {
        if self.layouts.get(id).is_none() {
            return false;
        }
        self.dependencies.update_entity(e, |r| r.layout = Some(id));
        true
    }
    /// Attach an owner-private prediction echo.
    pub fn set_prediction_key(&mut self, e: EntityKey, key: PredictionKey) {
        self.dependencies
            .update_entity(e, |r| r.prediction = Some(key));
    }
    /// Set the authenticated owner.
    pub fn set_owner(&mut self, e: EntityKey, p: PeerId) {
        self.dependencies.update_entity(e, |r| r.owner = Some(p));
    }
    /// Current authenticated owner.
    pub fn entity_owner(&self, e: EntityKey) -> Option<PeerId> {
        self.dependencies.entities.get(&e).and_then(|r| r.owner)
    }
    /// Current incarnation for reference expansion.
    pub fn live_entity(&self, id: NetworkEntityId) -> Option<EntityKey> {
        self.dependencies.live_entity_by_net_id.get(&id).copied()
    }
    /// Static room membership for composing host interest predicates.
    pub fn interest_rooms(&self) -> &StaticRoomInterest {
        &self.dependencies.rooms
    }
    /// Edit peer subscriptions and entity memberships.
    pub fn interest_rooms_mut(&mut self) -> &mut StaticRoomInterest {
        &mut self.dependencies.rooms
    }
    /// Remove one component at the simulation frontier.
    pub fn remove_component(&mut self, e: EntityKey, c: ComponentId) -> bool {
        self.remove_at(e, c, self.timeline.simulation_tick)
    }
    fn remove_at(&mut self, e: EntityKey, c: ComponentId, t: CompletedTick) -> bool {
        if !self.shadow.remove_component(e, c) {
            return false;
        }
        self.component_edit(e, c, t, None);
        true
    }
    fn component_edit(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        tick: CompletedTick,
        revision: Option<u64>,
    ) {
        let scope = self
            .dependencies
            .entities
            .get(&entity)
            .map_or(ScopeId::DEFAULT, |m| m.scope);
        for (&session, state) in &mut self.peers {
            let Some(peer) = state.game_mut() else {
                continue;
            };
            let Some(phase) = peer.scoped.phase(entity) else {
                continue;
            };
            if revision.is_none() {
                peer.replication.clear_component(entity, component);
                peer.priority.clear_component(entity, component);
            }
            let (ScopedEntityPhase::Active { spawn_gen, view }
            | ScopedEntityPhase::PendingSpawn { spawn_gen, view }) = phase
            else {
                continue;
            };
            if !peer.scoped.is_spawn_sent(entity, spawn_gen) {
                continue;
            }
            // A peer that never acknowledges structural traffic must resynchronize
            // instead of silently losing edits or growing an unbounded history.
            if peer.edits.len() >= MAX_PENDING_COMPONENT_EDITS
                || peer
                    .scope_epochs
                    .epoch(scope)
                    .max(peer.last_component_epoch)
                    == u32::MAX
            {
                state.state = PeerPhase::Disconnecting;
                self.mux.disconnect(
                    session,
                    DisconnectReason::TransportFault(
                        crate::TransportFaultKind::ControlEgressOverflow,
                    ),
                );
                continue;
            }
            // A component can migrate between scope domains within a lifetime.
            // Allocate monotonically across migrations, publishing only in its domain.
            peer.scope_epochs
                .advance_to(scope, peer.last_component_epoch);
            let stamp = LifecycleStamp {
                effective_tick: tick,
                spawn_gen,
                structural_epoch: peer.scope_epochs.bump(scope),
            };
            peer.last_component_epoch = stamp.structural_epoch;
            let cmd = if revision.is_some() {
                ScopeLifecycleCmd::InsertComponent {
                    entity,
                    stamp,
                    component,
                    view,
                }
            } else {
                ScopeLifecycleCmd::RemoveComponent {
                    entity,
                    stamp,
                    component,
                }
            };
            peer.edits.push_back(ComponentEdit {
                scope,
                cmd,
                min_rev: revision.unwrap_or(0),
                sent: false,
            });
        }
    }
    /// Current readiness stage of `session`, if connected and not disconnecting.
    #[must_use]
    pub fn peer_stage(&self, session: SessionId) -> Option<PeerStage> {
        self.peers.get(&session).and_then(|p| p.state.stage())
    }

    /// Authenticated (when supplied by `AuthHook`) or assigned [`PeerId`] for `session`.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.peers.get(&session).map(|p| p.peer)
    }

    /// Current number of connected sessions (both `Loading` and `InGame`).
    #[inline]
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Number of peers currently in [`PeerStage::InGame`].
    #[must_use]
    pub fn in_game_peer_count(&self) -> usize {
        self.peers
            .values()
            .filter(|p| matches!(p.state, PeerPhase::InGame(_)))
            .count()
    }

    /// Iterates over all active `(SessionId, PeerId)` pairs currently in [`PeerStage::InGame`]
    /// in deterministic `SessionId` order (useful for broadcasting host RPCs or bulk checkpoints).
    pub fn in_game_peers(&self) -> impl Iterator<Item = (SessionId, PeerId)> + '_ {
        self.peers
            .iter()
            .filter(|(_, p)| matches!(p.state, PeerPhase::InGame(_)))
            .map(|(&sid, p)| (sid, p.peer))
    }

    /// Looks up the active [`SessionId`] assigned to `peer`, if connected and not disconnecting.
    #[must_use]
    pub fn session_for_peer(&self, peer: PeerId) -> Option<SessionId> {
        let sid = self.ids.get(peer)?;
        self.peers
            .get(&sid)
            .filter(|p| !matches!(p.state, PeerPhase::Disconnecting))
            .map(|_| sid)
    }

    /// Returns the most recent broadcast budget and utilization.
    #[must_use]
    pub fn egress_status(&self) -> EgressBudgetStatus {
        self.egress.status
    }

    /// Live transport telemetry (RTT, jitter, loss, lane queues) for `session`, if connected.
    #[must_use]
    pub fn peer_telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.mux.telemetry(session, now)
    }

    /// Current dynamic [`PayloadLimits`] (path MTU & reliable message cap) for `session`.
    #[must_use]
    pub fn peer_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.peers
            .get(&session)
            .filter(|p| !matches!(p.state, PeerPhase::Disconnecting))
            .map(|p| p.limits)
    }

    /// Sets the authoritative simulation tick used by per-peer [`PeerInputBuffer`] instances when
    /// measuring client input arrival lead and bounding future lookahead (also updated
    /// automatically by [`Self::broadcast_tick`]). When simulation runs faster than broadcasts,
    /// call this before polling inputs on every simulation step. A delayed broadcast cannot
    /// rewind the simulation clock used for lead measurement, ACKs or pongs.
    #[inline]
    pub fn set_simulation_tick(&mut self, tick: CompletedTick) {
        self.timeline.simulation_tick = self.timeline.simulation_tick.max(tick);
    }

    /// Consumes the buffered client input for `(session, sim_tick)` from that peer's
    /// [`PeerInputBuffer`], advancing the peer's consumed simulation frontier.
    pub fn take_peer_input(
        &mut self,
        session: SessionId,
        sim_tick: CompletedTick,
    ) -> Option<Vec<u8>> {
        let peer = self
            .peers
            .get_mut(&session)
            .and_then(ServerPeerState::game_mut)?;
        peer.update_input_frontier(|buffer| buffer.take_for_tick(sim_tick))
    }

    /// Explicitly retire obsolete inputs and refresh the selective ACK frontier.
    pub fn prune_peer_inputs_before(
        &mut self,
        session: SessionId,
        min_tick: CompletedTick,
    ) -> Result<(), SendError> {
        let peer = self
            .peers
            .get_mut(&session)
            .and_then(ServerPeerState::game_mut)
            .ok_or(SendError::NotConnected)?;
        peer.update_input_frontier(|buffer| buffer.prune_before(min_tick));
        Ok(())
    }
    /// Read-only view of `session`'s Mode B [`PeerInputBuffer`] (jitter stats, contiguous frontier,
    /// and arrival-lead clock error).
    #[must_use]
    pub fn peer_input_buffer(&self, session: SessionId) -> Option<&PeerInputBuffer> {
        self.peers
            .get(&session)
            .and_then(ServerPeerState::game)
            .map(|p| &p.input_buffer)
    }

    /// Immediately marks `session` disconnecting (blocking further inbound inputs/RPCs and
    /// outbound broadcasts fail-closed) and initiates transport teardown with `reason`.
    pub fn disconnect_peer(&mut self, session: SessionId, reason: DisconnectReason) -> bool {
        let Some(p) = self.peers.get_mut(&session) else {
            return false;
        };
        if matches!(p.state, PeerPhase::Disconnecting) {
            return false;
        }
        p.state = PeerPhase::Disconnecting;
        self.mux.disconnect(session, reason);
        true
    }

    /// Pre-warms a peer's [`PriorityAccumulator`] map entry for `(entity, component)` so tight-MTU
    /// deferred ticks perform strictly zero heap allocations even on the first deferral.
    pub fn warm_peer_priority(
        &mut self,
        session: SessionId,
        entity: EntityKey,
        component: ComponentId,
    ) -> bool {
        let Some(p) = self
            .peers
            .get_mut(&session)
            .and_then(ServerPeerState::game_mut)
        else {
            return false;
        };
        p.priority.warm_entity(entity, component);
        p.replication.warm_entity(entity, component);
        true
    }

    /// Read-only ACK baselines and sent history for one peer.
    #[must_use]
    pub fn peer_replication(&self, session: SessionId) -> Option<&PeerReplicationState> {
        self.peers.get(&session)?.game().map(|p| &p.replication)
    }

    /// Current resolved scope, including pending lifecycle transitions.
    #[must_use]
    pub fn peer_scope(&self, session: SessionId) -> Option<&ScopedEntities> {
        self.peers.get(&session)?.game().map(|p| &p.scoped)
    }

    /// Sends an opaque host application payload (game RPC on `Lane::ReliableOrdered`,
    /// `PortableCheckpoint` / hot-join blob on `Lane::ReliableBulk`, or custom unreliable cue on
    /// `Lane::UnreliableFast`) to an `InGame` peer.
    ///
    /// Fails closed with [`SendError::NotConnected`] if `session` is still in [`PeerStage::Loading`],
    /// [`PeerStage::Entering`], disconnecting, or unknown.
    pub fn send_app_message(
        &mut self,
        session: SessionId,
        lane: Lane,
        payload: &[u8],
    ) -> Result<(), SendError> {
        let peer = self
            .peers
            .get_mut(&session)
            .and_then(ServerPeerState::game_mut)
            .ok_or(SendError::NotConnected)?;
        let msg = build_app_outbound_message(lane, payload);
        peer.ledger
            .send(
                &mut self.mux,
                TrafficClass::app(lane),
                session,
                msg,
                self.frame_time,
            )
            .map_err(|r| r.error)
    }

    /// Returns the current structural frontier, including queued edits.
    #[must_use]
    pub fn peer_scope_epoch(&self, session: SessionId, scope: crate::ScopeId) -> Option<u32> {
        Some(self.peers.get(&session)?.game()?.scope_epochs.epoch(scope))
    }

    /// Queues an ordered fence after structural changes and advances only on acceptance.
    ///
    /// Fails closed with [`SendError::WouldBlock`] if the peer still has unsent `Spawn` or
    /// `Despawn` lifecycle commands queued in [`ScopedEntities`], ensuring Lane 4
    /// `WIRE_TAG_SCOPE_EPOCH` never overtakes pending structural lifecycle frames.
    pub fn bump_scope_epoch(
        &mut self,
        session: SessionId,
        scope: crate::ScopeId,
    ) -> Result<u32, SendError> {
        let peer = self
            .peers
            .get_mut(&session)
            .and_then(ServerPeerState::game_mut)
            .ok_or(SendError::NotConnected)?;
        let has_unsent_lifecycle = peer.scoped.iter_pending_commands().any(|cmd| {
            let (entity, stamp) = cmd.identity();
            let mark = (
                stamp.spawn_gen,
                matches!(cmd, ScopeLifecycleCmd::Despawn { .. }),
            );
            peer.scoped.scope_id(entity) == scope
                && peer.scoped.sent_lifecycle(entity) != Some(mark)
        });
        if has_unsent_lifecycle || peer.edits.iter().any(|e| e.scope == scope && !e.sent) {
            return Err(SendError::WouldBlock);
        }
        let next = peer
            .scope_epochs
            .epoch(scope)
            .checked_add(1)
            .ok_or(SendError::WouldBlock)?;
        let mut bytes = vec![super::WIRE_TAG_SCOPE_EPOCH];
        bytes.extend_from_slice(&scope.0.to_le_bytes());
        bytes.extend_from_slice(&next.to_le_bytes());
        peer.ledger
            .send(
                &mut self.mux,
                TrafficClass::Structural,
                session,
                OutboundMessage::reliable_ordered(bytes),
                self.frame_time,
            )
            .map_err(|r| r.error)?;
        Ok(peer.scope_epochs.bump(scope))
    }

    /// Prepares a complete projection of the latest shadow values for this scope and tick.
    ///
    /// Fails closed with [`SendError::WouldBlock`] if any referenced entity is currently
    /// `PendingDespawn` (or `PendingSpawn` before its spawn is sent/acknowledged under
    /// `require_spawn_ack_before_state`). Each prepared plan stamps a monotonic non-zero
    /// `cut_gen` so retries across MTU changes never mix parts.
    pub fn prepare_confirmation_cut(
        &mut self,
        session: SessionId,
        scope: crate::ScopeId,
        tick: CompletedTick,
        entries: &[(EntityKey, ComponentId, ViewMask)],
    ) -> Result<ConfirmationCutPlan, ReplicationError> {
        let (mtu, epoch, cut_gen) = {
            let peer = self
                .peers
                .get(&session)
                .and_then(ServerPeerState::game)
                .ok_or(SendError::NotConnected)?;
            for &(entity, component, _) in entries {
                if peer.has_pending_insert(entity, component) {
                    return Err(SendError::WouldBlock.into());
                }
                match peer.scoped.phase(entity) {
                    Some(ScopedEntityPhase::PendingDespawn { .. }) => {
                        return Err(SendError::WouldBlock.into());
                    }
                    Some(ScopedEntityPhase::PendingSpawn { spawn_gen, .. }) => {
                        if self.config.require_spawn_ack_before_state
                            || !peer.scoped.is_spawn_sent(entity, spawn_gen)
                        {
                            return Err(SendError::WouldBlock.into());
                        }
                    }
                    Some(ScopedEntityPhase::Active { .. }) | None => {}
                }
            }
            (
                self.config.peer_mtu(peer.limits),
                peer.scope_epochs.epoch(scope),
                peer.next_cut_gen.max(1),
            )
        };
        let parts = super::cut::encode_parts(
            &self.schemas,
            &self.shadow,
            mtu,
            super::cut::CutEncodeMeta {
                scope,
                tick,
                epoch,
                cut_gen,
            },
            entries,
        )?;
        self.peers
            .get_mut(&session)
            .and_then(ServerPeerState::game_mut)
            .ok_or(SendError::NotConnected)?
            .next_cut_gen = cut_gen.wrapping_add(1).max(1);
        Ok(ConfirmationCutPlan {
            room_id: self.room_id,
            session,
            scope,
            tick,
            epoch,
            cut_gen,
            parts,
            next_part_index: 0,
        })
    }

    /// Sends remaining parts in order to `plan.session()`. On backpressure (`SendError::WouldBlock`),
    /// retain `plan` and call this method again to resume from `plan.next_part_index()`.
    pub fn drive_confirmation_cut(
        &mut self,
        plan: &mut ConfirmationCutPlan,
    ) -> Result<(), SendError> {
        if plan.room_id != self.room_id {
            return Err(SendError::NotConnected);
        }
        let session = plan.session;
        if !self
            .peers
            .get(&session)
            .is_some_and(|p| matches!(p.state, PeerPhase::InGame(_)))
        {
            return Err(SendError::NotConnected);
        }
        while let Some(packet) = plan.parts.get_mut(plan.next_part_index) {
            let peer = self
                .peers
                .get_mut(&session)
                .and_then(ServerPeerState::game_mut)
                .ok_or(SendError::NotConnected)?;
            if let Err(rejected) = peer.ledger.send(
                &mut self.mux,
                TrafficClass::ConfirmationCut,
                session,
                OutboundMessage::fast_input(core::mem::take(packet), None),
                self.frame_time,
            ) {
                *packet = rejected.message.payload.into_vec();
                return Err(rejected.error);
            }

            plan.next_part_index += 1;
        }
        Ok(())
    }

    /// Entity policy, dependency and scope metadata. Despawn clears all overrides together.
    pub fn entity_meta(&mut self) -> &mut EntityMetaTable {
        &mut self.dependencies
    }

    /// Encodes a typed `#[derive(Replicate)]` / [`ReplicateShadow`] component bound via
    /// [`TypedComponent<T>`] directly into a reused scratch buffer (zero heap allocations once
    /// warmed) and upserts it into the shared [`ShadowTable`].
    pub fn upsert_replicated<T: ReplicateShadow>(
        &mut self,
        entity: EntityKey,
        component: TypedComponent<T>,
        tick: CompletedTick,
        value: &T,
        is_sleeping: bool,
    ) -> Result<u64, ReplicationError> {
        let word_len = T::word_count()?;
        let mut words = core::mem::take(&mut self.replicated_words_scratch);
        words.clear();
        words.resize(word_len, 0);
        let result = value
            .encode_shadow(&mut words)
            .map_err(ReplicationError::from)
            .and_then(|()| {
                self.upsert_component(entity, component.id(), tick, &words, is_sleeping)
            });
        self.replicated_words_scratch = words;
        result
    }

    /// Upserts pre-quantized words for `(entity, component)` into the shared [`ShadowTable`].
    ///
    /// Clears any global despawn tombstone for `entity` ONLY if `ShadowTable::upsert` succeeds.
    pub fn upsert_component(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        tick: CompletedTick,
        raw_words: &[u32],
        is_sleeping: bool,
    ) -> Result<u64, ReplicationError> {
        if let Some(live) = self.live_entity(entity.network_id)
            && live.spawn_incarnation > entity.spawn_incarnation
        {
            return Err(ReplicationError::StaleIncarnation(entity));
        }
        let inserted = self.shadow.metadata(entity, component).is_none();
        let rev = self.shadow.upsert(
            &self.schemas,
            entity,
            component,
            tick,
            raw_words,
            is_sleeping,
        )?;
        if let Some(old) = self.live_entity(entity.network_id)
            && old.spawn_incarnation < entity.spawn_incarnation
        {
            self.despawn_at(old, tick, ExitReason::Replaced);
        }
        if inserted {
            self.component_edit(entity, component, tick, Some(rev));
        }
        self.globally_despawned.remove(&entity);
        self.dependencies.mark_live(entity);
        Ok(rev)
    }

    /// Despawns `entity` globally: removes its shadow entries, records a versioned tombstone so
    /// stale host AOI lists cannot accidentally re-spawn it, and transitions every peer that had
    /// it in scope to `PendingDespawn` (or immediately cancels unsent `PendingSpawn` entries).
    pub fn despawn_entity(&mut self, entity: EntityKey) {
        self.despawn_at(entity, self.timeline.simulation_tick, ExitReason::Destroyed);
    }
    fn despawn_at(&mut self, entity: EntityKey, tick: CompletedTick, reason: ExitReason) {
        self.shadow.remove_entity(entity);
        self.dependencies.remove(entity);
        self.globally_despawned.insert(entity, ());
        for peer in self
            .peers
            .values_mut()
            .filter_map(ServerPeerState::game_mut)
        {
            let epoch = peer.scope_epochs.epoch(peer.scoped.scope_id(entity));
            if peer.scoped.exit_at(entity, tick, epoch, reason).is_some()
                && peer.scoped.sent_lifecycle(entity).is_none()
            {
                peer.scoped.cancel_unsent_despawn(entity);
            }
            peer.replication.clear_entity(entity);
            peer.priority.clear_entity(entity);
        }
    }

    fn try_send_in_game_ack(
        config: &ServerRoomConfig,
        now: Timestamp,
        mux: &mut TransportMux,
        session: SessionId,
        peer_state: &mut ServerPeerState,
        out_events: &mut Vec<ServerRoomEvent>,
    ) {
        if !matches!(peer_state.state, PeerPhase::Entering) {
            return;
        }
        let msg = OutboundMessage::reliable_ordered(vec![
            WIRE_TAG_SERVER_IN_GAME_ACK,
            super::ROOM_PROTOCOL_VERSION,
            config.input_buffer.target_buffer_ticks,
            config
                .input_buffer
                .max_future_ticks
                .clamp(1, u64::from(u8::MAX)) as u8,
        ]);
        let mut ledger = EgressLedger::new(config, peer_state.limits);
        match ledger.send(mux, TrafficClass::CriticalControl, session, msg, now) {
            Ok(()) => {
                peer_state.promote(config);
                if let Some(game) = peer_state.game_mut() {
                    // The in-game rate window starts after readiness negotiation.
                    // Preserve lifetime class totals without charging pre-game setup to tick one.
                    game.ledger.totals = ledger.totals;
                }
                out_events.push(ServerRoomEvent::PeerInGame {
                    session,
                    peer: peer_state.peer,
                });
            }
            Err(rej) if rej.error == SendError::WouldBlock => {}
            Err(_) => {
                // Fail closed on fatal non-`WouldBlock` error (e.g. `TooLarge`/`UnsupportedLane`)
                // instead of promoting to `InGame` while the client stays stuck in `Entering`.
                peer_state.state = PeerPhase::Disconnecting;
                mux.disconnect(
                    session,
                    DisconnectReason::TransportFault(
                        crate::TransportFaultKind::ControlEgressOverflow,
                    ),
                );
            }
        }
    }

    fn flush_pending_in_game_acks(&mut self, out_events: &mut Vec<ServerRoomEvent>) {
        for (&session, peer) in &mut self.peers {
            Self::try_send_in_game_ack(
                &self.config,
                self.frame_time,
                &mut self.mux,
                session,
                peer,
                out_events,
            );
        }
    }

    /// Polls all mounted transports, preserves authenticated [`PeerId`]s, handles handshake
    /// readiness + schema verification + `WIRE_TAG_SERVER_IN_GAME_ACK`, Lane 0
    /// `StateAck`/`BaselineMissing`/`ClockPing`/`ClientInput`, and Lane 4 `ScopeAck`, then
    /// flushes mounted transports so handshake ACKs and clock pongs never stall when
    /// `broadcast_tick` is not called.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out_events: &mut Vec<ServerRoomEvent>,
    ) -> PollOutcome {
        self.frame_time = now;
        self.flush_pending_in_game_acks(out_events);
        let mut events = core::mem::take(&mut self.transport_events_scratch);
        events.clear();
        let mut outcome = self.mux.poll(now, &mut events, budget);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connected {
                    session,
                    peer_id,
                    capabilities,
                    limits,
                } => {
                    if self.peers.contains_key(&session) {
                        continue;
                    }
                    if limits.max_unreliable_payload < SERVER_INPUT_ACK_BYTES {
                        self.mux.disconnect(
                            session,
                            DisconnectReason::TransportFault(
                                crate::TransportFaultKind::PayloadTooLarge,
                            ),
                        );
                        continue;
                    }
                    // Preserve AuthHook-authenticated PeerId when supplied; reject reserved
                    // `PeerId::SERVER` (0) and fail closed on duplicate live identities (`TD-02`).
                    let resolved_peer = match peer_id {
                        Some(auth_peer) => {
                            if auth_peer == PeerId::SERVER {
                                self.mux.disconnect(
                                    session,
                                    DisconnectReason::AuthRejected(
                                        crate::AuthRejectReason::Custom(403),
                                    ),
                                );
                                continue;
                            }
                            if self.ids.contains(auth_peer) {
                                self.mux.disconnect(
                                    session,
                                    DisconnectReason::AuthRejected(
                                        crate::AuthRejectReason::DuplicatePeer,
                                    ),
                                );
                                continue;
                            }
                            Some(auth_peer)
                        }
                        None => self.ids.allocate(),
                    };
                    if let Some(peer) = resolved_peer {
                        self.peers.insert(
                            session,
                            ServerPeerState {
                                peer,
                                state: PeerPhase::Loading,
                                capabilities,
                                limits,
                            },
                        );
                        self.ids.insert(peer, session);
                        out_events.push(ServerRoomEvent::PeerConnected {
                            session,
                            peer,
                            limits,
                        });
                    } else {
                        self.mux.disconnect(
                            session,
                            DisconnectReason::TransportFault(
                                crate::TransportFaultKind::ProtocolViolation,
                            ),
                        );
                    }
                }
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    if let Some(p) = self.peers.get_mut(&session) {
                        if limits.revision < p.limits.revision {
                            continue;
                        }
                        if limits.max_unreliable_payload < SERVER_INPUT_ACK_BYTES {
                            p.state = PeerPhase::Disconnecting;
                            self.mux.disconnect(
                                session,
                                DisconnectReason::TransportFault(
                                    crate::TransportFaultKind::PayloadTooLarge,
                                ),
                            );
                            continue;
                        }
                        p.limits = limits;
                        if let Some(g) = p.game_mut() {
                            g.limits = limits;
                        }
                        if let Some(capabilities) = self.mux.capabilities(session) {
                            p.capabilities = capabilities;
                            if let Some(g) = p.game_mut() {
                                g.capabilities = capabilities;
                            }
                        }
                    }
                }
                TransportEvent::Disconnected { session, reason } => {
                    if let Some(removed) = self.peers.remove(&session) {
                        self.ids.remove(removed.peer);
                        self.dependencies.rooms.clear_peer(removed.peer);
                        out_events.push(ServerRoomEvent::PeerDisconnected {
                            session,
                            peer: removed.peer,
                            reason,
                        });
                    }
                }
                TransportEvent::Message(msg) => {
                    self.handle_inbound_message(msg.session, msg.lane, &msg.payload, out_events);
                }
            }
        }
        self.transport_events_scratch = events;
        if self.config.input_ack_policy == InputAckPolicy::Immediate {
            for (&session, peer) in &mut self.peers {
                if let Some(peer) = peer.game_mut()
                    && peer.input_ack_dirty
                    && let Err(SendError::WouldBlock) = peer.send_input_ack(
                        session,
                        &mut self.mux,
                        now,
                        self.timeline.simulation_tick,
                    )
                {
                    outcome.has_pending_work = true;
                }
            }
        }
        if self
            .peers
            .values()
            .any(|p| matches!(p.state, PeerPhase::Entering))
        {
            outcome.has_pending_work = true;
        }
        self.mux.flush(now);
        outcome
    }

    /// Reconciles AOI scopes, emits pending `Spawn`/`Despawn` commands on `Lane::ReliableOrdered`
    /// respecting per-peer `PayloadLimits::max_reliable_message`, packs MTU-bounded prioritized
    /// dirty deltas on `Lane::UnreliableLatest` (two-phase send-then-commit so `WouldBlock` preserves
    /// priority debt), and flushes all mounted transports.
    ///
    /// Peers still in [`PeerStage::Loading`] or [`PeerStage::Entering`] are skipped completely
    /// (zero packets sent before schema-verified `InGame`).
    pub fn broadcast_tick<F>(
        &mut self,
        tick: CompletedTick,
        now: Timestamp,
        mut interest_and_candidates: F,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<usize, ReplicationError>
    where
        F: FnMut(SessionId, PeerId, &mut Vec<(EntityKey, ViewMask)>, &mut Vec<PriorityCandidate>),
    {
        self.broadcast_tick_with_interest(
            tick,
            now,
            |session, peer, _, _, visible, candidates| {
                interest_and_candidates(session, peer, visible, candidates);
            },
            telemetry,
        )
    }

    /// Like [Self::broadcast_tick], also exposing the prior scope for hysteresis and the
    /// per-peer scheduler for distance-based rates. A peer component interval overrides the entity default.
    pub fn broadcast_tick_with_interest<F>(
        &mut self,
        tick: CompletedTick,
        now: Timestamp,
        interest: F,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<usize, ReplicationError>
    where
        F: FnMut(
            SessionId,
            PeerId,
            &ScopedEntities,
            &mut PriorityAccumulator,
            &mut Vec<(EntityKey, ViewMask)>,
            &mut Vec<PriorityCandidate>,
        ),
    {
        self.broadcast_impl(tick, now, interest, None, telemetry)
    }
    /// Broadcast with host scheduling. Prepare disjoint chunks concurrently and join
    /// them before returning. Skipped units run on the caller. Dispatch stays ordered.
    pub fn broadcast_tick_with_executor<F, Ex>(
        &mut self,
        tick: CompletedTick,
        now: Timestamp,
        mut interest: F,
        mut executor: Ex,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<usize, ReplicationError>
    where
        F: FnMut(SessionId, PeerId, &mut Vec<(EntityKey, ViewMask)>, &mut Vec<PriorityCandidate>),
        Ex: FnMut(&mut [PeerPrepareUnit<'_>]),
    {
        self.broadcast_impl(
            tick,
            now,
            |sid, peer, _, _, visible, candidates| interest(sid, peer, visible, candidates),
            Some(&mut executor),
            telemetry,
        )
    }
    fn broadcast_impl<F>(
        &mut self,
        tick: CompletedTick,
        now: Timestamp,
        mut interest: F,
        executor: Option<&mut PrepareExecutor<'_>>,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<usize, ReplicationError>
    where
        F: FnMut(
            SessionId,
            PeerId,
            &ScopedEntities,
            &mut PriorityAccumulator,
            &mut Vec<(EntityKey, ViewMask)>,
            &mut Vec<PriorityCandidate>,
        ),
    {
        self.frame_time = now;
        self.timeline.simulation_tick = self.timeline.simulation_tick.max(tick);
        self.timeline.broadcast_tick = tick;
        self.dependencies.cache_edges(&self.schemas, &self.shadow)?;
        // Phase 1: callbacks never cross a thread boundary, even when the host captures Rc.
        for (&session, peer) in &mut self.peers {
            let Some(peer) = peer.game_mut() else {
                continue;
            };
            let work = &mut peer.work;
            work.visible_scratch.clear();
            work.candidates_scratch.clear();
            work.events.clear();
            work.prepared = None;
            interest(
                session,
                peer.peer,
                &peer.scoped,
                &mut peer.priority,
                &mut work.visible_scratch,
                &mut work.candidates_scratch,
            );
        }
        if let Some(cfg) = self.config.egress_budget {
            self.plan_egress(cfg);
        }
        // Phase 2: exclusively owned peer state, immutable world and configuration.
        #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
        if executor.is_none() && self.prepare_pooled(tick)? {
            return self.dispatch_prepared(now, telemetry);
        }
        let context = PackContext {
            simulation_tick: self.timeline.simulation_tick,
            tick,
            config: &self.config,
            schemas: &self.schemas,
            shadow: &self.shadow,
            dependencies: &self.dependencies,
            globally_despawned: &self.globally_despawned,
        };
        context.prepare_all(&mut self.peers, executor);
        self.dispatch_prepared(now, telemetry)
    }

    // Sample telemetry in session order only after all host views have passed validation.
    fn plan_egress(&mut self, cfg: EgressBudgetConfig) {
        let count = self.in_game_peer_count().max(1) as u64;
        let (base_share, rem_bps) = if cfg.max_room_egress_bps == 0 {
            (u64::MAX, 0)
        } else {
            (
                cfg.max_room_egress_bps / count,
                cfg.max_room_egress_bps % count,
            )
        };
        let cursor = self.egress.room_share_cursor % count;
        let mut allowance = None;
        let mut peer_idx = 0u64;
        for (&session, peer) in &mut self.peers {
            let Some(peer) = peer.game_mut() else {
                continue;
            };
            let mut cap = if base_share == u64::MAX {
                u64::MAX
            } else {
                let extra = u64::from(((peer_idx + cursor) % count) < rem_bps);
                base_share.saturating_add(extra)
            };
            peer_idx += 1;
            if cfg.max_peer_egress_bps > 0 {
                cap = cap.min(cfg.max_peer_egress_bps);
            }
            let sample = if cfg.respect_peer_telemetry {
                self.mux.telemetry(session, self.frame_time)
            } else {
                None
            };
            if let Some(refill) =
                peer.plan_egress(cfg, self.config.peer_mtu(peer.limits), cap, sample)
            {
                allowance = Some(refill.min(allowance.unwrap_or(refill)));
            }
        }
        if rem_bps > 0 {
            self.egress.room_share_cursor = (cursor + rem_bps) % count;
        }
        self.egress.status.active_peer_budget_bytes = allowance.unwrap_or(0);
    }

    fn discard(&mut self) {
        for peer in self
            .peers
            .values_mut()
            .filter_map(ServerPeerState::game_mut)
        {
            peer.work.packer.discard();
            peer.work.prepared = None;
        }
    }

    fn dispatch_prepared(
        &mut self,
        now: Timestamp,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<usize, ReplicationError> {
        // Validate the entire tick before allowing the first irreversible send.
        let mut paced = false;
        for peer in self.peers.values() {
            let Some(peer) = peer.game() else {
                continue;
            };
            paced |= peer.work.pack_budget_bytes < self.config.peer_mtu(peer.limits)
                && !peer.work.candidates_scratch.is_empty();
            let error = match peer.work.prepared {
                Some(Ok(_)) => continue,
                Some(Err(error)) => error,
                None => ReplicationError::PreparedBatchMismatch,
            };
            self.discard();
            return Err(error);
        }

        // Phase 3: the BTreeMap preserves session order for both the mux and telemetry.
        let mut batches_sent = 0;
        let mut total_bytes = 0usize;
        let mut result = Ok(());
        for (&session, state) in &mut self.peers {
            let Some(peer) = state.game_mut() else {
                continue;
            };
            let dispatched = peer.dispatch(
                session,
                &mut self.mux,
                telemetry,
                &self.config,
                now,
                self.timeline.simulation_tick,
            );
            // A commit can fail after the transport has already accepted the payload.
            total_bytes = total_bytes.saturating_add(core::mem::take(&mut peer.ledger.pending));
            match dispatched {
                Ok(sent) => batches_sent += usize::from(sent),
                Err(ReplicationError::Send(_)) => {
                    state.state = PeerPhase::Disconnecting;
                    self.mux.disconnect(
                        session,
                        DisconnectReason::TransportFault(
                            crate::TransportFaultKind::ControlEgressOverflow,
                        ),
                    );
                }
                Err(error) => {
                    self.discard();
                    result = Err(error);
                    break;
                }
            }
        }
        if let Some(cfg) = self.config.egress_budget {
            self.egress.record(cfg, now, total_bytes, paced);
        }
        self.mux.flush(now);
        result.map(|()| batches_sent)
    }

    fn handle_inbound_message(
        &mut self,
        session: SessionId,
        lane: Lane,
        payload: &crate::Payload,
        out_events: &mut Vec<ServerRoomEvent>,
    ) {
        let Some(&tag) = payload.first() else {
            return;
        };
        if self
            .peers
            .get(&session)
            .is_some_and(|p| matches!(p.state, PeerPhase::Disconnecting))
        {
            return;
        }
        match (lane, tag) {
            (Lane::ReliableOrdered, WIRE_TAG_CLIENT_IN_GAME) => {
                let fp_bytes = payload.get(1..).unwrap_or_default();
                let expected = self.layouts.readiness_fingerprint(&self.schemas);
                if fp_bytes != expected.as_slice() {
                    if let Some(p) = self.peers.get_mut(&session) {
                        p.state = PeerPhase::Disconnecting;
                        out_events.push(ServerRoomEvent::SchemaMismatchRejected {
                            session,
                            peer: p.peer,
                        });
                    }
                    self.mux.disconnect(
                        session,
                        DisconnectReason::AuthRejected(crate::AuthRejectReason::SchemaMismatch),
                    );
                    return;
                }
                if let Some(peer) = self.peers.get_mut(&session)
                    && matches!(peer.state, PeerPhase::Loading)
                {
                    peer.state = PeerPhase::Entering;
                    Self::try_send_in_game_ack(
                        &self.config,
                        self.frame_time,
                        &mut self.mux,
                        session,
                        peer,
                        out_events,
                    );
                }
            }
            (Lane::ReliableOrdered, super::WIRE_TAG_COMPONENT_ACK) if payload.len() == 9 => {
                if let Some(p) = self
                    .peers
                    .get_mut(&session)
                    .and_then(ServerPeerState::game_mut)
                    && let Ok(mut r) = reelback_wire::ByteReader::at(payload, 1)
                    && let (Ok(scope), Ok(epoch)) = (r.read_u32_le(), r.read_u32_le())
                {
                    p.edits.retain(|e| {
                        !e.sent
                            || e.scope != ScopeId(scope)
                            || e.cmd.identity().1.structural_epoch > epoch
                    });
                }
            }
            (Lane::ReliableOrdered, WIRE_TAG_SCOPE_ACK) => {
                if self
                    .peers
                    .get(&session)
                    .is_none_or(|p| !matches!(p.state, PeerPhase::InGame(_)))
                {
                    return;
                }
                let mut acks = core::mem::take(&mut self.scope_acks_scratch);
                if decode_scope_ack_batch_into(payload, &mut acks).is_ok()
                    && let Some(p) = self
                        .peers
                        .get_mut(&session)
                        .and_then(ServerPeerState::game_mut)
                {
                    for &(is_spawn, entity, spawn_gen) in &acks {
                        if is_spawn {
                            if p.scoped.is_spawn_sent(entity, spawn_gen) {
                                p.scoped.confirm_spawn_acked(entity, spawn_gen);
                            }
                        } else if p.scoped.sent_lifecycle(entity) == Some((spawn_gen, true)) {
                            p.scoped.confirm_despawn_acked(entity, spawn_gen);
                        }
                    }
                }
                self.scope_acks_scratch = acks;
            }
            (Lane::UnreliableFast, WIRE_TAG_FAST_ACK) => {
                let Some(p) = self.peers.get_mut(&session) else {
                    return;
                };
                let Some(p) = p.game_mut() else {
                    return;
                };
                let Some(body) = payload.get(1..) else {
                    return;
                };
                if let Ok(ack) = FastAckMessage::decode(body) {
                    match ack {
                        FastAckMessage::StateAck {
                            batch_id,
                            applied_mask,
                        } => {
                            let _ = p.replication.on_state_ack(batch_id, applied_mask);
                        }
                        FastAckMessage::BaselineMissing { entity, component } => {
                            if p.scoped.visible_view(entity).is_some()
                                && self.schemas.get(component).is_some()
                            {
                                p.replication.on_baseline_missing(entity, component);
                            }
                        }
                        FastAckMessage::InputAck { .. } => {}
                    }
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_CLIENT_INPUT_BUNDLE) => {
                let sim_tick = self.timeline.simulation_tick;
                let mut spans = core::mem::take(&mut self.input_bundle_scratch);
                if decode_client_input_bundle_into(payload, &mut spans).is_ok()
                    && let Some(p) = self.peers.get_mut(&session)
                    && let Some(p) = p.game_mut()
                {
                    // Bundle entries arrive newest-first; ingest oldest-to-newest so emitted
                    // `ClientInputReceived` events preserve chronological tick order while
                    // observing arrival lead strictly on the newest frame (`idx == 0`).
                    for (idx, &(tick, start, end)) in spans.iter().enumerate().rev() {
                        let Some(data) = payload.get(start..end) else {
                            continue;
                        };
                        let outcome = p.input_buffer.ingest(tick, data, sim_tick, idx == 0);
                        if outcome == InputIngestOutcome::Accepted {
                            out_events.push(ServerRoomEvent::ClientInputReceived {
                                session,
                                peer: p.peer,
                                tick,
                                payload: data.to_vec(),
                            });
                        }
                    }
                    p.input_ack_dirty = true;
                }
                self.input_bundle_scratch = spans;
            }
            (Lane::UnreliableFast, WIRE_TAG_CLOCK_PING) => {
                if payload.len() != 9 || !self.peers.contains_key(&session) {
                    return;
                }
                if let Ok(client_sent_us) =
                    reelback_wire::ByteReader::at(payload, 1).and_then(|mut r| r.read_u64_le())
                {
                    let mut pong = Vec::with_capacity(17);
                    pong.push(WIRE_TAG_CLOCK_PONG);
                    pong.extend_from_slice(&client_sent_us.to_le_bytes());
                    pong.extend_from_slice(&self.timeline.simulation_tick.get().to_le_bytes());
                    if let Some(peer) = self
                        .peers
                        .get_mut(&session)
                        .and_then(ServerPeerState::game_mut)
                    {
                        let _ = peer.ledger.send(
                            &mut self.mux,
                            TrafficClass::CriticalControl,
                            session,
                            OutboundMessage::fast_input(pong, None),
                            self.frame_time,
                        );
                    }
                }
            }
            (lane, WIRE_TAG_APP_MESSAGE) => {
                let Some(p) = self.peers.get(&session) else {
                    return;
                };
                if !matches!(p.state, PeerPhase::InGame(_)) {
                    return;
                }
                if let Some((_, body)) = payload.strip_prefix_byte() {
                    out_events.push(ServerRoomEvent::AppMessageReceived {
                        session,
                        peer: p.peer,
                        lane,
                        payload: body,
                    });
                }
            }
            _ => {}
        }
    }
}

#[cfg(all(feature = "parallel", not(target_family = "wasm")))]
mod pool;

type PrepareExecutor<'a> = dyn FnMut(&mut [PeerPrepareUnit<'_>]) + 'a;
/// Exclusive preparation work for one in-game peer. Safe to send to a scoped task pool.
pub struct PeerPrepareUnit<'a> {
    context: &'a PackContext<'a>,
    peer: &'a mut InGamePeerState,
}
impl PeerPrepareUnit<'_> {
    /// Prepare this peer at most once, retaining any error for ordered dispatch.
    pub fn prepare(&mut self) {
        if self.peer.work.prepared.is_none() {
            self.peer.work.prepared = Some(self.context.prepare(self.peer));
        }
    }
}
struct PackContext<'a> {
    simulation_tick: CompletedTick,
    tick: CompletedTick,
    config: &'a ServerRoomConfig,
    schemas: &'a SchemaTable,
    shadow: &'a ShadowTable,
    dependencies: &'a EntityMetaTable,
    globally_despawned: &'a GlobalDespawns,
}

impl PackContext<'_> {
    fn prepare_all(
        &self,
        peers: &mut BTreeMap<SessionId, ServerPeerState>,
        executor: Option<&mut PrepareExecutor<'_>>,
    ) {
        let eligible = peers.values_mut().filter_map(ServerPeerState::game_mut);
        if let Some(execute) = executor {
            let mut tasks: Vec<_> = eligible
                .map(|peer| PeerPrepareUnit {
                    context: self,
                    peer,
                })
                .collect();
            execute(&mut tasks);
            for task in &mut tasks {
                task.prepare();
            }
        } else {
            for peer in eligible {
                peer.work.prepared = Some(self.prepare(peer));
            }
        }
    }

    fn prepare(
        &self,
        peer_state: &mut InGamePeerState,
    ) -> Result<PackedBatchSummary, ReplicationError> {
        let work = &mut peer_state.work;
        // Guard against stale host AOI lists re-entering globally despawned entities.
        if !self.globally_despawned.is_empty() {
            work.visible_scratch
                .retain(|(e, _)| self.globally_despawned.get(e).is_none());
        }

        work.visible_scratch.sort_unstable_by_key(|v| v.0);
        work.visible_scratch.dedup_by(|next, prev| {
            if next.0 != prev.0 {
                return false;
            }
            prev.1 = prev.1.intersection(next.1);
            true
        });
        self.dependencies.expand(
            &mut work.closure,
            &mut work.visible_scratch,
            self.globally_despawned,
        )?;

        self.reconcile_scope(peer_state);
        self.pack_state(peer_state)
    }

    fn reconcile_scope(&self, peer_state: &mut InGamePeerState) {
        let work = &mut peer_state.work;
        let mut max_cmds_cfg = self
            .config
            .max_lifecycle_cmds_per_tick
            .min(MAX_SCOPE_RECORDS_PER_MSG);
        // Reserve the reliable edit frames before the state planner grants credit.
        work.edit_count = 0;
        for edit in peer_state
            .edits
            .iter()
            .filter(|e| !e.sent)
            .take(max_cmds_cfg)
        {
            let len = super::wire::component_edit_bytes(edit.cmd);
            if len > peer_state.limits.max_reliable_message {
                // Include the rejected edit for peer-local failure during dispatch.
                work.edit_count += 1;
                break;
            }
            let bytes = self.config.packet_bytes(len);
            work.pack_budget_bytes = work.pack_budget_bytes.saturating_sub(bytes);
            work.fence_budget_bytes = work.fence_budget_bytes.saturating_sub(bytes);
            work.edit_count += 1;
        }
        max_cmds_cfg -= work.edit_count;

        peer_state.scoped.sync_visible_at(
            &work.visible_scratch,
            self.tick,
            |entity| {
                self.dependencies
                    .entities
                    .get(&entity)
                    .map_or(crate::ScopeId::DEFAULT, |r| r.scope)
            },
            |scope| peer_state.scope_epochs.epoch(scope),
            |entity| {
                self.dependencies
                    .entities
                    .get(&entity)
                    .map_or((None, None), |r| {
                        (
                            r.layout,
                            r.prediction.filter(|k| k.owner == peer_state.peer),
                        )
                    })
            },
        );
        work.unsent_despawns_scratch.clear();
        for cmd in peer_state.scoped.iter_pending_commands() {
            if let ScopeLifecycleCmd::Despawn { entity, .. } = cmd
                && peer_state.scoped.sent_lifecycle(entity).is_none()
            {
                work.unsent_despawns_scratch.push(entity);
            }
        }
        for &entity in &work.unsent_despawns_scratch {
            if peer_state.scoped.cancel_unsent_despawn(entity) {
                peer_state.replication.clear_entity(entity);
                peer_state.priority.clear_entity(entity);
            }
        }

        work.to_send_cmds_scratch.clear();
        work.lifecycle_oversized = None;
        let reliable_limit = peer_state.limits.max_reliable_message;
        let mut batch_bytes = SCOPE_BATCH_HEADER_BYTES;

        for cmd in peer_state
            .scoped
            .iter_pending_commands_from(peer_state.lifecycle_cursor)
        {
            let (entity, stamp) = cmd.identity();
            let spawn_gen = stamp.spawn_gen;
            let mark = (spawn_gen, matches!(cmd, ScopeLifecycleCmd::Despawn { .. }));
            let rec_bytes = super::wire::lifecycle_record_bytes(cmd);
            if peer_state.scoped.sent_lifecycle(entity) == Some(mark) {
                continue;
            }
            if work.to_send_cmds_scratch.len() >= max_cmds_cfg {
                break;
            }
            if batch_bytes.saturating_add(rec_bytes) > reliable_limit {
                if work.to_send_cmds_scratch.is_empty() {
                    let needed = SCOPE_BATCH_HEADER_BYTES.saturating_add(rec_bytes);
                    work.lifecycle_oversized = Some((needed, reliable_limit));
                    work.events.push(TelemetryEvent::BudgetDrop {
                        lane: Lane::ReliableOrdered,
                        bytes: needed,
                    });
                }
                break;
            }
            match cmd {
                ScopeLifecycleCmd::Spawn { entity, .. } => {
                    if peer_state
                        .scoped
                        .sent_lifecycle(entity)
                        .is_some_and(|(gen_val, _)| gen_val != spawn_gen)
                    {
                        peer_state.replication.clear_entity(entity);
                        peer_state.priority.reset_entity_scheduling(entity);
                    }
                }
                _ => {
                    peer_state.replication.clear_entity(entity);
                    peer_state.priority.clear_entity(entity);
                }
            }
            batch_bytes += rec_bytes;
            let slot = match cmd {
                ScopeLifecycleCmd::Spawn { entity, .. } => peer_state.scoped.slot_for(entity),
                _ => None,
            };
            work.to_send_cmds_scratch.push((cmd, slot));
        }
        if self.config.egress_budget.is_some() && !work.to_send_cmds_scratch.is_empty() {
            let reserved = self.config.packet_bytes(batch_bytes);
            work.pack_budget_bytes = work.pack_budget_bytes.saturating_sub(reserved);
            work.fence_budget_bytes = work.fence_budget_bytes.saturating_sub(reserved);
        }
    }

    fn pack_state(
        &self,
        peer_state: &mut InGamePeerState,
    ) -> Result<PackedBatchSummary, ReplicationError> {
        let work = &mut peer_state.work;
        let tick = self.tick;
        work.piggybacked_input_ack = false;
        // The room owns generations. Leave view intersection and deduplication to the packer.
        let edits = &peer_state.edits;
        let scoped = &peer_state.scoped;
        // Keep blocked keys until the scheduler has joined both group domains.
        for cand in &mut work.candidates_scratch {
            cand.spawn_gen = 0;
            let eligible = match scoped.phase(cand.entity) {
                Some(ScopedEntityPhase::Active { .. }) => true,
                Some(ScopedEntityPhase::PendingSpawn { spawn_gen, .. }) => {
                    !self.config.require_spawn_ack_before_state
                        && scoped.is_spawn_sent(cand.entity, spawn_gen)
                }
                _ => false,
            };
            if !eligible || has_pending_insert(edits, scoped, cand.entity, cand.component) {
                cand.view = ViewMask::NONE;
            }
        }
        if let Some(c) = work
            .candidates_scratch
            .iter()
            .find(|c| c.view != ViewMask::NONE && self.schemas.get(c.component).is_none())
        {
            return Err(ReplicationError::UnknownSchema(c.component));
        }
        if work
            .candidates_scratch
            .iter()
            .all(|c| c.view == ViewMask::NONE)
        {
            work.candidates_scratch.clear();
            return Ok(PackedBatchSummary::default());
        }

        // Two-phase pack -> try_send -> commit (preserves starvation debt on WouldBlock).
        let peer_mtu = self.config.peer_mtu(peer_state.limits);
        if work.datagram_buf.len() < peer_mtu {
            work.datagram_buf.resize(peer_mtu, 0);
        }
        let datagram = work
            .datagram_buf
            .get_mut(..peer_mtu)
            .ok_or(EncodeError::BufferFull)?;
        let (prefix, batch) = if matches!(
            self.config.input_ack_policy,
            InputAckPolicy::PiggybackOnState { .. }
        ) && peer_state.input_ack_dirty
            // On ReliableFallback (`ws://`), keep standalone `InputAck` on `UnreliableFast` and
            // pure state snapshots on `UnreliableLatest` so snapshots remain independently sheddable.
            && peer_state.capabilities.unreliable != UnreliableCapability::ReliableFallback
            && peer_mtu > SERVER_INPUT_ACK_BYTES + crate::wire_tags::STATE_BATCH_HEADER_BYTES
        {
            let (prefix, batch) = datagram
                .split_first_chunk_mut::<SERVER_INPUT_ACK_BYTES>()
                .ok_or(EncodeError::BufferFull)?;
            (Some(prefix), batch)
        } else {
            (None, &mut *datagram)
        };
        let prepare = |packer: &mut MtuStateDatagramPacker, batch: &mut [u8]| {
            let reserved = peer_mtu.saturating_sub(batch.len());
            let policy = |entity, component| self.dependencies.policy(entity, component);
            packer.prepare_bounded(
                PackRequest {
                    shadow: self.shadow,
                    schemas: self.schemas,
                    peer: &peer_state.replication,
                    priority: &peer_state.priority,
                    scoped: Some(&peer_state.scoped),
                    candidates: &work.candidates_scratch,
                    tick,
                    policy: &policy,
                    pack_budget_bytes: work
                        .pack_budget_bytes
                        .min(peer_mtu)
                        .saturating_sub(reserved),
                    mtu: work
                        .fence_budget_bytes
                        .min(peer_mtu)
                        .saturating_sub(reserved),
                },
                batch,
                peer_mtu,
                reserved,
            )
        };
        let mut summary = prepare(&mut work.packer, batch)?;
        if prefix.is_some() && work.packer.retry_without_prefix() {
            // Retry even a partially filled batch so continuous inputs cannot starve a group.
            // Only dispatch may commit the batch or clear the pending standalone ACK.
            work.packer.discard();
            summary = prepare(&mut work.packer, datagram)?;
        } else if summary.record_count > 0
            && let Some(prefix) = prefix
        {
            encode_server_input_ack(
                prefix,
                WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
                self.simulation_tick,
                peer_state.input_buffer.feedback_seq,
                peer_state.input_buffer.build_ack_summary(),
            );
            summary.bytes_written += SERVER_INPUT_ACK_BYTES;
            work.piggybacked_input_ack = true;
        }
        if let Some(report) = summary.oversized_unit {
            work.events.push(TelemetryEvent::OversizedUnit(report));
        }
        Ok(summary)
    }
}

fn has_pending_insert(
    edits: &VecDeque<ComponentEdit>,
    scoped: &ScopedEntities,
    entity: EntityKey,
    component: ComponentId,
) -> bool {
    if edits.is_empty() {
        return false;
    }
    let active_gen = match scoped.phase(entity) {
        Some(ScopedEntityPhase::Active { spawn_gen, .. })
        | Some(ScopedEntityPhase::PendingSpawn { spawn_gen, .. }) => spawn_gen,
        _ => return false,
    };
    edits.iter().any(|e| {
        matches!(
            e.cmd,
            ScopeLifecycleCmd::InsertComponent {
                entity: e2,
                component: c2,
                stamp,
                ..
            } if e2 == entity && c2 == component && stamp.spawn_gen == active_gen
        )
    })
}

impl InGamePeerState {
    fn has_pending_insert(&self, entity: EntityKey, component: ComponentId) -> bool {
        has_pending_insert(&self.edits, &self.scoped, entity, component)
    }

    fn is_unlimited(&self) -> bool {
        self.ledger.unlimited
    }

    /// Reserve reliable traffic before clamping the remaining payload budget to the MTU.
    fn plan_egress(
        &mut self,
        cfg: EgressBudgetConfig,
        mtu: usize,
        cap: u64,
        sample: Option<TransportTelemetry>,
    ) -> Option<usize> {
        let mtu_tokens = safe_mtu_tokens(mtu.saturating_add(cfg.per_packet_overhead_bytes));
        let bits_per_tick_byte = 8 * u128::from(cfg.nominal_tick_hz.max(1));
        let mut bps = cap;
        if let Some(rate) = sample.and_then(|s| s.estimated_bandwidth_bps.filter(|&n| n > 0)) {
            bps = bps.min(rate);
        }
        self.ledger.unlimited = bps == u64::MAX;
        if self.is_unlimited() {
            // Unlimited ticks must not accumulate debt against a future bandwidth sample.
            self.ledger.tokens = mtu_tokens;
            self.ledger.rem_bits = 0;
            self.work.pack_budget_bytes = usize::MAX;
            self.work.fence_budget_bytes = usize::MAX;
            return None;
        }
        let total_bits = u128::from(self.ledger.rem_bits).saturating_add(u128::from(bps));
        let refill = i64::try_from(total_bits / bits_per_tick_byte)
            .unwrap_or(i64::MAX / 4)
            .min(i64::MAX / 4);
        self.ledger.rem_bits = (total_bits % bits_per_tick_byte) as u64;
        let floor_tokens = safe_mtu_tokens(cfg.min_peer_datagram_bytes);
        let burst = mtu_tokens.saturating_mul(2).max(floor_tokens);
        self.ledger.burst = burst;
        let next_tokens = self.ledger.tokens.saturating_add(refill);
        if next_tokens >= burst {
            self.ledger.tokens = burst;
            self.ledger.rem_bits = 0;
        } else {
            self.ledger.tokens = next_tokens;
        }
        let available = |n: i64| {
            usize::try_from(n)
                .unwrap_or(0)
                .saturating_sub(cfg.per_packet_overhead_bytes)
        };
        self.work.pack_budget_bytes = available(self.ledger.tokens);
        self.work.fence_budget_bytes = available(self.ledger.tokens.saturating_add(mtu_tokens));
        let steady_bytes =
            usize::try_from(u128::from(bps) / bits_per_tick_byte).unwrap_or(usize::MAX);
        Some(steady_bytes)
    }

    // Closing a gap changes the selective bitmap. Avoid idle ACKs once all received
    // inputs are covered by the previous contiguous frontier.
    fn update_input_frontier<T>(&mut self, update: impl FnOnce(&mut PeerInputBuffer) -> T) -> T {
        let before = self.input_buffer.contiguous_through();
        let result = update(&mut self.input_buffer);
        self.input_ack_dirty |= self
            .input_buffer
            .highest_received_tick()
            .is_some_and(|highest| before.is_none_or(|old| old < highest))
            && before != self.input_buffer.contiguous_through();
        result
    }

    fn send_input_ack(
        &mut self,
        session: SessionId,
        mux: &mut TransportMux,
        now: Timestamp,
        simulation_tick: CompletedTick,
    ) -> Result<(), SendError> {
        let mut ack = [0; SERVER_INPUT_ACK_BYTES];
        encode_server_input_ack(
            &mut ack,
            WIRE_TAG_SERVER_INPUT_ACK,
            simulation_tick,
            self.input_buffer.feedback_seq,
            self.input_buffer.build_ack_summary(),
        );
        self.ledger
            .send(
                mux,
                TrafficClass::CriticalControl,
                session,
                OutboundMessage::fast_input(ack.to_vec(), None),
                now,
            )
            .map_err(|rej| rej.error)?;
        self.input_ack_dirty = false;
        self.last_input_ack_at = Some(now);
        Ok(())
    }

    fn dispatch(
        &mut self,
        session: SessionId,
        mux: &mut TransportMux,
        telemetry: &mut impl TelemetrySink,
        config: &ServerRoomConfig,
        now: Timestamp,
        simulation_tick: CompletedTick,
    ) -> Result<bool, ReplicationError> {
        let work = &mut self.work;

        let summary = work
            .prepared
            .take()
            .ok_or(ReplicationError::PreparedBatchMismatch)??;
        // A reliable transport owns retransmission after acceptance. Retain the
        // edit until its cumulative scope ACK, retry only rejected submissions.
        let mut blocked = false;
        for edit in self
            .edits
            .iter_mut()
            .filter(|edit| !edit.sent)
            .take(work.edit_count)
        {
            let actual = super::wire::component_edit_bytes(edit.cmd);
            if actual > self.limits.max_reliable_message {
                telemetry.on_event(TelemetryEvent::BudgetDrop {
                    lane: Lane::ReliableOrdered,
                    bytes: actual,
                });
                return Err(SendError::TooLarge {
                    actual,
                    maximum: self.limits.max_reliable_message,
                }
                .into());
            }
            let frame = super::wire::encode_component_edit(edit.scope, edit.min_rev, edit.cmd);
            match self.ledger.send(
                mux,
                TrafficClass::Structural,
                session,
                OutboundMessage::reliable_ordered(frame),
                now,
            ) {
                Ok(()) => edit.sent = true,
                Err(r) if r.error == SendError::WouldBlock => {
                    blocked = true;
                    break;
                }
                Err(r) => {
                    telemetry.on_event(TelemetryEvent::BudgetDrop {
                        lane: Lane::ReliableOrdered,
                        bytes: actual,
                    });
                    return Err(r.error.into());
                }
            }
        }
        if let Some((actual, maximum)) = work.lifecycle_oversized.take() {
            for event in work.events.drain(..) {
                telemetry.on_event(event);
            }
            return Err(SendError::TooLarge { actual, maximum }.into());
        }
        if !blocked
            && !work.to_send_cmds_scratch.is_empty()
            && let Ok(payload) = encode_scope_lifecycle_batch(&work.to_send_cmds_scratch)
        {
            let msg = OutboundMessage::reliable_ordered(payload);
            match self
                .ledger
                .send(mux, TrafficClass::Structural, session, msg, now)
            {
                Ok(()) => {
                    for &(cmd, _) in &work.to_send_cmds_scratch {
                        let (entity, stamp) = cmd.identity();
                        let spawn_gen = stamp.spawn_gen;
                        let is_despawn = matches!(cmd, ScopeLifecycleCmd::Despawn { .. });
                        self.scoped
                            .mark_lifecycle_sent(entity, spawn_gen, is_despawn);
                        self.lifecycle_cursor = Some(entity);
                    }
                }
                Err(rej) => {
                    telemetry.on_event(TelemetryEvent::BudgetDrop {
                        lane: Lane::ReliableOrdered,
                        bytes: rej.message.payload.len(),
                    });
                    if rej.error != SendError::WouldBlock {
                        return Err(rej.error.into());
                    }
                }
            }
        }

        for event in work.events.drain(..) {
            telemetry.on_event(event);
        }
        let mut state_sent = false;
        if summary.record_count > 0
            && let Some(slice) = work.datagram_buf.get(..summary.bytes_written)
        {
            // Packets carrying a piggybacked `InputAck` (`0x55`) MUST travel on
            // `Lane::UnreliableFast` (never replaceable `UnreliableLatest`) so a newer pure state
            // snapshot in a driver's latest-wins slot can never overwrite and drop the final ACK.
            let msg = if work.piggybacked_input_ack {
                OutboundMessage::fast_input(slice.to_vec(), None)
            } else {
                OutboundMessage::fast_snapshot(slice.to_vec(), None)
            };
            match self
                .ledger
                .send(mux, TrafficClass::StateDelta, session, msg, now)
            {
                Ok(()) => {
                    if work.piggybacked_input_ack {
                        self.input_ack_dirty = false;
                        self.last_input_ack_at = Some(now);
                    }
                    let _ = work
                        .packer
                        .commit(&mut self.replication, &mut self.priority)?;
                    for t in work.packer.prepared_telemetry() {
                        telemetry.on_event(TelemetryEvent::ComponentEncoded {
                            component: t.component,
                            encoding: t.encoding,
                            bits: t.bits_written,
                        });
                    }
                    state_sent = true;
                }
                Err(rej) => {
                    work.packer.discard();
                    telemetry.on_event(TelemetryEvent::BudgetDrop {
                        lane: rej.message.lane,
                        bytes: rej.message.payload.len(),
                    });
                }
            }
        } else if summary.deferred_count > 0 {
            work.packer
                .commit(&mut self.replication, &mut self.priority)?;
        }
        if self.input_ack_dirty
            && let InputAckPolicy::PiggybackOnState {
                max_standalone_interval_us,
            } = config.input_ack_policy
            && self
                .last_input_ack_at
                .is_none_or(|prev| now.saturating_sub(prev) >= max_standalone_interval_us)
        {
            let _ = self.send_input_ack(session, mux, now, simulation_tick);
        }
        Ok(state_sent)
    }
}

// Only a test inside the room can invalidate a batch between preparation and dispatch.
#[cfg(test)]
#[test]
fn dispatch_errors_release_all_bindings_and_flush_accepted_sends() -> Result<(), ReplicationError> {
    use crate::{InMemoryConfig, InMemoryServerDriver, NoopTelemetrySink, SequentialAuthHook};
    use reelback_wire::{ComponentSchema, FieldDesc, FieldKind};

    static FIELDS: [FieldDesc; 1] = [FieldDesc::new("active", FieldKind::Bool)];
    let mut schemas = SchemaTable::new();
    let component = schemas.register(ComponentSchema::new("Flag", 1, &FIELDS)?)?;
    let mut server = ServerRoom::new(schemas, ServerRoomConfig::default());
    let driver =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let _clients: Vec<_> = (0..3)
        .map(|_| driver.connect_local_client(Vec::new()))
        .collect();
    server.mount_driver(driver);
    let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut Vec::new());
    assert_eq!(server.peers.len(), 3);
    let entity = EntityKey::new(
        NetworkEntityId::new(1).ok_or(EncodeError::InvalidSchema)?,
        0,
    );
    server.upsert_component(entity, component, CompletedTick(1), &[1], false)?;
    let candidate = PriorityCandidate {
        entity,
        component,
        view: ViewMask::PUBLIC,
        base_relevance: 1,
        spawn_gen: 0,
    };
    for fail_before_dispatch in [true, false] {
        for (i, peer) in server.peers.values_mut().enumerate() {
            peer.promote(&server.config);
            let peer = peer
                .game_mut()
                .ok_or(ReplicationError::PreparedBatchMismatch)?;
            let work = &mut peer.work;
            let summary = work.packer.prepare(
                crate::PackRequest {
                    shadow: &server.shadow,
                    schemas: &server.schemas,
                    peer: &peer.replication,
                    priority: &peer.priority,
                    candidates: &[candidate],
                    scoped: None,
                    tick: CompletedTick(1),
                    mtu: work.datagram_buf.len(),
                    pack_budget_bytes: work.datagram_buf.len(),
                    policy: &|_, _| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(0),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut work.datagram_buf,
            )?;
            assert_eq!(summary.record_count, 1);
            work.prepared = Some(Ok(summary));
            if i == 1 {
                if fail_before_dispatch {
                    work.prepared = Some(Err(ReplicationError::MissingShadowEntry));
                } else {
                    // Advance the batch ID to force a commit error after the mux accepts the send.
                    peer.replication.record_sent_batch_slice(&[])?;
                }
            }
        }
        let now = Timestamp::from_millis(16);
        let error = if fail_before_dispatch {
            ReplicationError::MissingShadowEntry
        } else {
            ReplicationError::PreparedBatchMismatch
        };
        assert_eq!(
            server.dispatch_prepared(now, &mut NoopTelemetrySink),
            Err(error)
        );
        for (i, (&session, peer)) in server.peers.iter_mut().enumerate() {
            let peer = peer
                .game_mut()
                .ok_or(ReplicationError::PreparedBatchMismatch)?;
            assert!(peer.work.prepared.is_none());
            assert_eq!(
                peer.work
                    .packer
                    .commit(&mut peer.replication, &mut peer.priority)?,
                0
            );
            let stats = server
                .mux
                .telemetry(session, now)
                .ok_or(ReplicationError::PreparedBatchMismatch)?;
            assert_eq!(stats.tx_bytes > 0, !fail_before_dispatch && i < 2);
            if !fail_before_dispatch {
                assert_eq!(stats.sampled_at, now);
            }
        }
    }
    Ok(())
}

/// Separate simulation progress and snapshot publication time.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ServerTimeline {
    /// Latest simulation frontier.
    pub simulation_tick: CompletedTick,
    /// Most recent broadcast time.
    pub broadcast_tick: CompletedTick,
}
/// Tick-bound writes shared with the room's authoritative mutation paths.
pub struct ReplicationWorld<'a> {
    room: &'a mut ServerRoom,
    tick: CompletedTick,
}
impl ReplicationWorld<'_> {
    /// Encode and upsert a typed component.
    pub fn upsert_replicated<T: ReplicateShadow>(
        &mut self,
        e: EntityKey,
        c: TypedComponent<T>,
        value: &T,
        sleeping: bool,
    ) -> Result<u64, ReplicationError> {
        self.room
            .upsert_replicated(e, c, self.tick, value, sleeping)
    }
    /// Publish quantized words.
    pub fn upsert_component(
        &mut self,
        e: EntityKey,
        c: ComponentId,
        words: &[u32],
        sleeping: bool,
    ) -> Result<u64, ReplicationError> {
        self.room.upsert_component(e, c, self.tick, words, sleeping)
    }
    /// Fence off a deleted component.
    pub fn remove_component(&mut self, e: EntityKey, c: ComponentId) -> bool {
        self.room.remove_at(e, c, self.tick)
    }
    /// Tear down all state for this incarnation.
    pub fn despawn(&mut self, e: EntityKey, reason: ExitReason) {
        self.room.despawn_at(e, self.tick, reason);
    }
    /// Set the authenticated owner.
    pub fn set_owner(&mut self, e: EntityKey, p: PeerId) {
        self.room.set_owner(e, p);
    }
    /// Select the structural fence domain.
    pub fn set_scope(&mut self, e: EntityKey, s: ScopeId) {
        self.room.dependencies.set_entity_scope(e, s);
    }
    /// Define a parent visibility edge.
    pub fn set_parent(&mut self, e: EntityKey, parent: Option<EntityKey>) {
        self.room.dependencies.set_entity_parent(e, parent);
    }
    /// Assign the initial component contract.
    pub fn set_spawn_layout(&mut self, e: EntityKey, l: SpawnLayoutId) -> bool {
        self.room.set_spawn_layout(e, l)
    }
    /// Attach an owner-only echo.
    pub fn set_prediction_key(&mut self, e: EntityKey, k: PredictionKey) {
        self.room.set_prediction_key(e, k);
    }
    /// Set a component co-packing constraint.
    pub fn set_packing_group(&mut self, e: EntityKey, c: ComponentId, g: PackingGroupId) {
        self.room.dependencies.set_packing_group(e, c, g);
    }
    /// Select a receiver commit group.
    pub fn set_apply_group(&mut self, e: EntityKey, c: ComponentId, g: ApplyGroupId) {
        self.room.dependencies.set_apply_group(e, c, g);
    }
    /// Set the default interval for this entity.
    pub fn set_min_send_interval(&mut self, e: EntityKey, ticks: u16) {
        self.room
            .dependencies
            .set_entity_min_send_interval(e, ticks);
    }
    /// Add static room membership.
    pub fn assign_interest_room(&mut self, e: EntityKey, r: InterestRoomId) {
        self.room.dependencies.rooms.assign(e, r);
    }
    /// Drop static room membership.
    pub fn remove_interest_room(&mut self, e: EntityKey, r: InterestRoomId) {
        self.room.dependencies.rooms.remove(e, r);
    }
    /// Change observer subscriptions.
    pub fn interest_rooms_mut(&mut self) -> &mut StaticRoomInterest {
        &mut self.room.dependencies.rooms
    }
}
