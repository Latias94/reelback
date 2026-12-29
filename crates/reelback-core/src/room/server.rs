//! Authoritative Sans-IO `ServerRoom` orchestrating `TransportMux`, `ShadowTable`, per-peer
//! `ScopedEntities`, `PriorityAccumulator`, `MtuStateDatagramPacker`, authenticated `PeerId`
//! preservation, versioned despawn tombstones, and the `Loading -> InGame` schema fence.

use alloc::collections::BTreeMap;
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
    DUPLICATE_PEER_DISCONNECT_CODE, EgressBudgetConfig, EgressBudgetStatus, InputAckPolicy,
    MAX_SCOPE_RECORDS_PER_MSG, PeerStage, SCHEMA_MISMATCH_DISCONNECT_CODE,
    SCOPE_BATCH_HEADER_BYTES, SCOPE_DESPAWN_OR_ACK_RECORD_BYTES, SCOPE_SPAWN_RECORD_BYTES,
    SERVER_INPUT_ACK_BYTES, ServerRoomConfig, ServerRoomEvent, WIRE_TAG_APP_MESSAGE,
    WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT_BUNDLE, WIRE_TAG_CLOCK_PING,
    WIRE_TAG_CLOCK_PONG, WIRE_TAG_FAST_ACK, WIRE_TAG_SCOPE_ACK, WIRE_TAG_SERVER_IN_GAME_ACK,
    WIRE_TAG_SERVER_INPUT_ACK, WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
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
/// Disconnect fault code raised if `WIRE_TAG_SERVER_IN_GAME_ACK` hits a fatal non-`WouldBlock`
/// transport error so server and client can never split-brain across `Entering` / `InGame`.
const IN_GAME_ACK_FAULT_CODE: u16 = 0x4947;

const EGRESS_WINDOW: usize = 16;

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
#[derive(Clone, Copy, PartialEq, Eq)]
struct SentLifecycleMark {
    spawn_gen: u64,
    is_despawn: bool,
}

enum PeerPhase {
    Loading,
    Entering,
    InGame(Box<InGamePeerState>),
    Disconnecting,
}
impl PeerPhase {
    fn stage(&self) -> Option<PeerStage> {
        Some(match self {
            Self::Loading => PeerStage::Loading,
            Self::Entering => PeerStage::Entering,
            Self::InGame(_) => PeerStage::InGame,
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
            sent_lifecycle: BTreeMap::new(),
            lifecycle_cursor: None,
            input_buffer: PeerInputBuffer::new(config.input_buffer),
            input_ack_dirty: false,
            last_input_ack_at: None,
            egress_tokens: safe_mtu_tokens(config.packet_bytes(config.peer_mtu(limits))),
            unlimited: config
                .egress_budget
                .is_none_or(|cfg| cfg.max_peer_egress_bps == 0 && cfg.max_room_egress_bps == 0),
            egress_rem_bits: 0,

            work: PeerWork::new(config, limits),
        }));
    }
}
struct InGamePeerState {
    scope_epochs: crate::ScopeEpochTracker,
    next_cut_gen: u32,
    peer: PeerId,

    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    replication: PeerReplicationState,
    scoped: ScopedEntities,
    priority: PriorityAccumulator,
    /// Tracks which `(spawn_gen, is_despawn)` was already enqueued on reliable Lane 4 to prevent
    /// redundant reliable resends while waiting for `WIRE_TAG_SCOPE_ACK`.
    sent_lifecycle: BTreeMap<EntityKey, SentLifecycleMark>,
    /// Round-robin cursor preventing low-key AOI flapping from starving higher-key lifecycle cmds.
    lifecycle_cursor: Option<EntityKey>,
    /// Server-side Mode B input jitter buffer, deduplicator, and arrival-lead clock estimator.
    input_buffer: PeerInputBuffer,
    /// Cleared only when the transport accepts an ACK, standalone or piggybacked.
    input_ack_dirty: bool,
    last_input_ack_at: Option<Timestamp>,
    egress_tokens: i64,
    unlimited: bool,
    egress_rem_bits: u64,

    work: PeerWork,
}

struct PeerWork {
    pack_budget_bytes: usize,
    fence_budget_bytes: usize,
    dispatched_bytes: usize,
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
            dispatched_bytes: 0,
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

/// Room-wide replication policies and cached dependency edges.
pub struct EntityMetaTable {
    scopes: BTreeMap<EntityKey, crate::ScopeId>,
    entity_groups: BTreeMap<EntityKey, u32>,
    component_groups: BTreeMap<(EntityKey, ComponentId), u32>,
    entity_intervals: BTreeMap<EntityKey, u16>,
    edges: Vec<(EntityKey, ViewMask, EntityKey)>,
    entity_parents: BTreeMap<EntityKey, EntityKey>,
    live_entity_by_net_id: BTreeMap<NetworkEntityId, EntityKey>,
    auto_entity_ref_closure: bool,
    has_entity_refs: bool,
}

struct ClosureScratch {
    visited: Vec<EntityKey>,
    next: Vec<EntityKey>,
}

impl EntityMetaTable {
    /// Set the structural fence domain used on the next visibility reconciliation.
    pub fn set_entity_scope(&mut self, entity: EntityKey, scope: crate::ScopeId) {
        self.scopes.insert(entity, scope);
    }
    /// Includes the parent in the child's visible scope. Passing None removes the link.
    pub fn set_entity_parent(&mut self, child: EntityKey, parent: Option<EntityKey>) {
        if let Some(parent) = parent {
            self.entity_parents.insert(child, parent);
        } else {
            self.entity_parents.remove(&child);
        }
    }

    /// Returns the child's explicit parent, if any.
    #[must_use]
    pub fn entity_parent(&self, child: EntityKey) -> Option<EntityKey> {
        self.entity_parents.get(&child).copied()
    }

    /// Follows live entity references during scope expansion (enabled by default).
    /// Explicit parent links remain active independently. Both share an eight-hop limit.
    pub fn set_auto_entity_ref_closure(&mut self, enabled: bool) {
        self.auto_entity_ref_closure = enabled;
    }

    /// Overrides the entity's atomic group for one component. Zero clears the override.
    pub fn set_replication_group(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        group_id: u32,
    ) {
        if group_id == 0 {
            self.component_groups.remove(&(entity, component));
        } else {
            self.component_groups.insert((entity, component), group_id);
        }
    }

    /// Sets the default group for current and future components. Zero clears the default.
    pub fn set_entity_replication_group(&mut self, entity: EntityKey, group_id: u32) {
        if group_id == 0 {
            self.entity_groups.remove(&entity);
        } else {
            self.entity_groups.insert(entity, group_id);
        }
    }

    /// Sets the default send interval for all components of an entity across peers.
    pub fn set_entity_min_send_interval(&mut self, entity: EntityKey, ticks: u16) {
        self.entity_intervals.insert(entity, ticks.max(1));
    }
    /// Removes the room default, revealing any per-peer entity interval.
    pub fn clear_entity_min_send_interval(&mut self, entity: EntityKey) {
        self.entity_intervals.remove(&entity);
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
        self.entity_parents
            .retain(|&child, parent| child != entity && *parent != entity);
        self.entity_groups.remove(&entity);
        self.component_groups.retain(|&(key, _), _| key != entity);
        self.entity_intervals.remove(&entity);
        self.scopes.remove(&entity);
    }
    fn policy(&self, entity: EntityKey, component: ComponentId) -> (u32, u16) {
        (
            self.component_groups
                .get(&(entity, component))
                .or_else(|| self.entity_groups.get(&entity))
                .copied()
                .unwrap_or(0),
            self.entity_intervals.get(&entity).copied().unwrap_or(1),
        )
    }

    fn new(schemas: &SchemaTable) -> Self {
        Self {
            scopes: BTreeMap::new(),
            entity_groups: BTreeMap::new(),
            component_groups: BTreeMap::new(),
            entity_intervals: BTreeMap::new(),
            edges: Vec::new(),
            entity_parents: BTreeMap::new(),
            live_entity_by_net_id: BTreeMap::new(),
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
        despawned: &BTreeMap<EntityKey, u64>,
    ) -> Result<(), EncodeError> {
        let follow_refs = self.auto_entity_ref_closure && !!self.has_entity_refs;
        if visible.is_empty() || (self.entity_parents.is_empty() && !follow_refs) {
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
                if let Some(&parent) = self.entity_parents.get(&entity) {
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
                if !despawned.contains_key(&target)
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
    config: ServerRoomConfig,
    egress: EgressMeter,
    pending_poll_egress_bytes: usize,
    frame_time: Timestamp,
    mux: TransportMux,
    schemas: SchemaTable,
    shadow: ShadowTable,
    dependencies: EntityMetaTable,
    globally_despawned: super::BoundedTombstoneMap<EntityKey, u64, MAX_GLOBAL_DESPAWN_TOMBSTONES>,
    next_despawn_seq: u64,
    peers: BTreeMap<SessionId, ServerPeerState>,
    ids: super::PeerIdRegistry,
    simulation_tick: CompletedTick,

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
            config,
            egress: EgressMeter::default(),
            pending_poll_egress_bytes: 0,
            frame_time: Timestamp::ZERO,
            mux: TransportMux::new(),
            dependencies: EntityMetaTable::new(&schemas),
            schemas,
            shadow: ShadowTable::new(),
            globally_despawned: Default::default(),
            next_despawn_seq: 1,
            peers: BTreeMap::new(),
            ids: Default::default(),
            simulation_tick: CompletedTick(0),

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
                let msg = msg.clone();
                let bytes = self.config.packet_bytes(msg.payload.len());
                let result = self
                    .mux
                    .try_send(id, msg, self.frame_time)
                    .map_err(|r| r.error);
                if result.is_ok() {
                    peer.charge_control(&self.config, bytes, &mut self.pending_poll_egress_bytes);
                }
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
                self.ids.sessions.remove(&removed.peer);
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

    /// Mutable access to the authoritative shared [`ShadowTable`].
    /// Register new reference targets with a room upsert so the live ID index is updated.
    #[inline]
    pub fn shadow_mut(&mut self) -> &mut ShadowTable {
        &mut self.shadow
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
        let &sid = self.ids.sessions.get(&peer)?;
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
        self.simulation_tick = self.simulation_tick.max(tick);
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
        let bytes = self.config.packet_bytes(msg.payload.len());
        self.mux
            .try_send(session, msg, self.frame_time)
            .map_err(|r| r.error)?;
        peer.charge_control(&self.config, bytes, &mut self.pending_poll_egress_bytes);
        Ok(())
    }

    /// Returns the last successfully queued structural epoch for a known peer.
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
            let (entity, mark) = match cmd {
                ScopeLifecycleCmd::Spawn {
                    entity, spawn_gen, ..
                } => (
                    entity,
                    SentLifecycleMark {
                        spawn_gen,
                        is_despawn: false,
                    },
                ),
                ScopeLifecycleCmd::Despawn { entity, spawn_gen } => (
                    entity,
                    SentLifecycleMark {
                        spawn_gen,
                        is_despawn: true,
                    },
                ),
            };
            peer.scoped.scope_id(entity) == scope
                && peer.sent_lifecycle.get(&entity).copied() != Some(mark)
        });
        if has_unsent_lifecycle {
            return Err(SendError::WouldBlock);
        }
        let next = peer.scope_epochs.epoch(scope).saturating_add(1);
        let mut bytes = vec![super::WIRE_TAG_SCOPE_EPOCH];
        bytes.extend_from_slice(&scope.0.to_le_bytes());
        bytes.extend_from_slice(&next.to_le_bytes());
        let charge = self.config.packet_bytes(bytes.len());
        self.mux
            .try_send(
                session,
                OutboundMessage::reliable_ordered(bytes),
                self.frame_time,
            )
            .map_err(|r| r.error)?;
        peer.charge_control(&self.config, charge, &mut self.pending_poll_egress_bytes);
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
            for &(entity, _, _) in entries {
                match peer.scoped.phase(entity) {
                    Some(ScopedEntityPhase::PendingDespawn { .. }) => {
                        return Err(SendError::WouldBlock.into());
                    }
                    Some(ScopedEntityPhase::PendingSpawn { spawn_gen, .. }) => {
                        if self.config.require_spawn_ack_before_state
                            || !spawn_sent(&peer.sent_lifecycle, entity, spawn_gen)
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
            let bytes = self.config.packet_bytes(packet.len());
            let peer = self
                .peers
                .get_mut(&session)
                .and_then(ServerPeerState::game_mut)
                .ok_or(SendError::NotConnected)?;
            if !peer.is_unlimited() && peer.egress_tokens < safe_mtu_tokens(bytes) {
                return Err(SendError::WouldBlock);
            }
            if let Err(rejected) = self.mux.try_send(
                session,
                OutboundMessage::fast_input(core::mem::take(packet), None),
                self.frame_time,
            ) {
                *packet = rejected.message.payload.into_vec();
                return Err(rejected.error);
            }
            peer.charge_control(&self.config, bytes, &mut self.pending_poll_egress_bytes);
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
        self.replicated_words_scratch.clear();
        self.replicated_words_scratch.resize(word_len, 0);
        value.encode_shadow(&mut self.replicated_words_scratch)?;
        let rev = self.shadow.upsert(
            &self.schemas,
            entity,
            component.id(),
            tick,
            &self.replicated_words_scratch,
            is_sleeping,
        )?;
        self.globally_despawned.remove(&entity);
        self.dependencies.mark_live(entity);
        Ok(rev)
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
        let rev = self.shadow.upsert(
            &self.schemas,
            entity,
            component,
            tick,
            raw_words,
            is_sleeping,
        )?;
        self.globally_despawned.remove(&entity);
        self.dependencies.mark_live(entity);
        Ok(rev)
    }

    /// Despawns `entity` globally: removes its shadow entries, records a versioned tombstone so
    /// stale host AOI lists cannot accidentally re-spawn it, and transitions every peer that had
    /// it in scope to `PendingDespawn` (or immediately cancels unsent `PendingSpawn` entries).
    pub fn despawn_entity(&mut self, entity: EntityKey) {
        self.shadow.remove_entity(entity);
        self.dependencies.remove(entity);
        let seq = self.next_despawn_seq;
        self.next_despawn_seq = seq.saturating_add(1);
        self.globally_despawned.insert(entity, seq);
        for peer in self
            .peers
            .values_mut()
            .filter_map(ServerPeerState::game_mut)
        {
            if peer.scoped.on_exit(entity).is_some() && !peer.sent_lifecycle.contains_key(&entity) {
                let _ = peer.scoped.cancel_unsent_despawn(entity);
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
        match mux.try_send(session, msg, now) {
            Ok(()) => {
                peer_state.promote(config);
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
                    DisconnectReason::TransportFault(IN_GAME_ACK_FAULT_CODE),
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
                            DisconnectReason::TransportFault(super::CONTROL_MTU_FAULT),
                        );
                        continue;
                    }
                    // Preserve AuthHook-authenticated PeerId when supplied; reject reserved
                    // `PeerId::SERVER` (0) and fail closed on duplicate live identities (`TD-02`).
                    let resolved_peer = match peer_id {
                        Some(auth_peer) => {
                            if auth_peer == PeerId::SERVER {
                                self.mux
                                    .disconnect(session, DisconnectReason::AuthRejected(403));
                                continue;
                            }
                            if self.ids.sessions.contains_key(&auth_peer) {
                                self.mux.disconnect(
                                    session,
                                    DisconnectReason::AuthRejected(DUPLICATE_PEER_DISCONNECT_CODE),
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
                        self.ids.sessions.insert(peer, session);
                        out_events.push(ServerRoomEvent::PeerConnected {
                            session,
                            peer,
                            limits,
                        });
                    } else {
                        self.mux
                            .disconnect(session, DisconnectReason::TransportFault(8));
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
                                DisconnectReason::TransportFault(super::CONTROL_MTU_FAULT),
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
                        self.ids.sessions.remove(&removed.peer);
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
                {
                    match peer.send_input_ack(session, &mut self.mux, now, self.simulation_tick) {
                        Ok(()) if self.config.egress_budget.is_some() => {
                            let bytes = self.config.packet_bytes(SERVER_INPUT_ACK_BYTES);
                            peer.charge_control(
                                &self.config,
                                bytes,
                                &mut self.pending_poll_egress_bytes,
                            );
                        }
                        Err(SendError::WouldBlock) => outcome.has_pending_work = true,
                        _ => {}
                    }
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
        mut interest: F,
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
        self.simulation_tick = self.simulation_tick.max(tick);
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
        let context = PackContext {
            simulation_tick: self.simulation_tick,
            tick,
            config: &self.config,
            schemas: &self.schemas,
            shadow: &self.shadow,
            dependencies: &self.dependencies,
            globally_despawned: &self.globally_despawned.entries,
        };
        context.prepare_all(&mut self.peers);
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
        let mut total_bytes = core::mem::take(&mut self.pending_poll_egress_bytes);
        let mut result = Ok(());
        for (&session, peer) in &mut self.peers {
            let Some(peer) = peer.game_mut() else {
                continue;
            };
            let dispatched = peer.dispatch(
                session,
                &mut self.mux,
                telemetry,
                &self.config,
                now,
                self.simulation_tick,
            );
            // A commit can fail after the transport has already accepted the payload.
            if self.config.egress_budget.is_some() {
                total_bytes = total_bytes.saturating_add(peer.work.dispatched_bytes);
                peer.spend_tokens(peer.work.dispatched_bytes);
            }
            match dispatched {
                Ok(sent) => batches_sent += usize::from(sent),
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
                let expected = super::readiness_fingerprint(&self.schemas);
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
                        DisconnectReason::AuthRejected(SCHEMA_MISMATCH_DISCONNECT_CODE),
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
                            let _ = p.scoped.confirm_spawn_acked(entity, spawn_gen);
                        } else if p.scoped.confirm_despawn_acked(entity, spawn_gen) {
                            p.sent_lifecycle.remove(&entity);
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
                            p.replication.on_baseline_missing(entity, component);
                        }
                        FastAckMessage::InputAck { .. } => {}
                    }
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_CLIENT_INPUT_BUNDLE) => {
                let sim_tick = self.simulation_tick;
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
                    pong.extend_from_slice(&self.simulation_tick.get().to_le_bytes());
                    let bytes = self.config.packet_bytes(pong.len());
                    if self
                        .mux
                        .try_send(
                            session,
                            OutboundMessage::fast_input(pong, None),
                            self.frame_time,
                        )
                        .is_ok()
                        && let Some(peer) = self
                            .peers
                            .get_mut(&session)
                            .and_then(ServerPeerState::game_mut)
                    {
                        peer.charge_control(
                            &self.config,
                            bytes,
                            &mut self.pending_poll_egress_bytes,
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

struct PackContext<'a> {
    simulation_tick: CompletedTick,
    tick: CompletedTick,
    config: &'a ServerRoomConfig,
    schemas: &'a SchemaTable,
    shadow: &'a ShadowTable,
    dependencies: &'a EntityMetaTable,
    globally_despawned: &'a BTreeMap<EntityKey, u64>,
}

impl PackContext<'_> {
    fn prepare_all(&self, peers: &mut BTreeMap<SessionId, ServerPeerState>) {
        #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
        if peers.len() >= self.config.parallel_peer_threshold
            && self.config.parallel_max_threads != 1
        {
            let count = peers
                .values()
                .filter(|p| matches!(p.state, PeerPhase::InGame(_)))
                .count();
            if count >= self.config.parallel_peer_threshold.max(2) {
                let workers = match self.config.parallel_max_threads {
                    0 => {
                        static WORKERS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
                        *WORKERS.get_or_init(|| {
                            std::thread::available_parallelism().map_or(1, usize::from)
                        })
                    }
                    n => n,
                }
                .clamp(1, count);
                if workers > 1 {
                    let mut eligible: Vec<_> = peers
                        .values_mut()
                        .filter_map(ServerPeerState::game_mut)
                        .collect();
                    std::thread::scope(|scope| {
                        let mut chunks = eligible.chunks_mut(count.div_ceil(workers));
                        let local = chunks.next();
                        for chunk in chunks {
                            // Resource exhaustion leaves this chunk for the caller after joining.
                            let _ = std::thread::Builder::new().spawn_scoped(scope, move || {
                                for peer in chunk {
                                    peer.work.prepared = Some(self.prepare(peer));
                                }
                            });
                        }
                        if let Some(chunk) = local {
                            for peer in chunk {
                                peer.work.prepared = Some(self.prepare(peer));
                            }
                        }
                    });
                }
            }
        }
        for peer in peers.values_mut() {
            if let Some(peer) = peer.game_mut()
                && peer.work.prepared.is_none()
            {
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
                .retain(|(e, _)| !self.globally_despawned.contains_key(e));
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
        let max_cmds_cfg = self
            .config
            .max_lifecycle_cmds_per_tick
            .min(MAX_SCOPE_RECORDS_PER_MSG);
        // Cancel pending despawns whose spawn was never transmitted.
        peer_state.scoped.sync_visible(&work.visible_scratch);
        for &(entity, _) in &work.visible_scratch {
            let scope = self
                .dependencies
                .scopes
                .get(&entity)
                .copied()
                .unwrap_or(crate::ScopeId::DEFAULT);
            peer_state.scoped.tag_scope(entity, scope);
        }
        work.unsent_despawns_scratch.clear();
        for cmd in peer_state.scoped.iter_pending_commands() {
            if let ScopeLifecycleCmd::Despawn { entity, .. } = cmd
                && !peer_state.sent_lifecycle.contains_key(&entity)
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
        let reliable_limit = peer_state.limits.max_reliable_message;
        let mut batch_bytes = SCOPE_BATCH_HEADER_BYTES;

        for cmd in peer_state
            .scoped
            .iter_pending_commands_from(peer_state.lifecycle_cursor)
        {
            let (entity, mark, rec_bytes) = match cmd {
                ScopeLifecycleCmd::Spawn {
                    entity, spawn_gen, ..
                } => (
                    entity,
                    SentLifecycleMark {
                        spawn_gen,
                        is_despawn: false,
                    },
                    SCOPE_SPAWN_RECORD_BYTES,
                ),
                ScopeLifecycleCmd::Despawn { entity, spawn_gen } => (
                    entity,
                    SentLifecycleMark {
                        spawn_gen,
                        is_despawn: true,
                    },
                    SCOPE_DESPAWN_OR_ACK_RECORD_BYTES,
                ),
            };

            if peer_state.sent_lifecycle.get(&entity).copied() == Some(mark) {
                continue;
            }
            if work.to_send_cmds_scratch.len() >= max_cmds_cfg {
                break;
            }
            if batch_bytes.saturating_add(rec_bytes) > reliable_limit {
                if work.to_send_cmds_scratch.is_empty() {
                    work.events.push(TelemetryEvent::BudgetDrop {
                        lane: Lane::ReliableOrdered,
                        bytes: SCOPE_BATCH_HEADER_BYTES + rec_bytes,
                    });
                }
                break;
            }
            match cmd {
                ScopeLifecycleCmd::Spawn {
                    entity, spawn_gen, ..
                } => {
                    if peer_state
                        .sent_lifecycle
                        .get(&entity)
                        .is_some_and(|m| m.spawn_gen != spawn_gen)
                    {
                        peer_state.replication.clear_entity(entity);
                        peer_state.priority.reset_entity_scheduling(entity);
                    }
                }
                ScopeLifecycleCmd::Despawn { entity, .. } => {
                    peer_state.replication.clear_entity(entity);
                    peer_state.priority.clear_entity(entity);
                }
            }
            batch_bytes += rec_bytes;
            let slot = match cmd {
                ScopeLifecycleCmd::Spawn { entity, .. } => peer_state.scoped.slot_for(entity),
                ScopeLifecycleCmd::Despawn { .. } => None,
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
        work.candidates_scratch.retain_mut(|cand| {
            cand.spawn_gen = 0;
            match peer_state.scoped.phase(cand.entity) {
                Some(ScopedEntityPhase::Active { .. }) => true,
                Some(ScopedEntityPhase::PendingSpawn { spawn_gen, .. }) => {
                    !self.config.require_spawn_ack_before_state
                        && spawn_sent(&peer_state.sent_lifecycle, cand.entity, spawn_gen)
                }
                _ => false,
            }
        });
        if work.candidates_scratch.is_empty() {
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
        if summary.oversized_count > 0 {
            work.events.push(TelemetryEvent::BudgetDrop {
                lane: Lane::UnreliableLatest,
                bytes: peer_mtu,
            });
        }

        Ok(summary)
    }
}

fn spawn_sent(
    sent: &BTreeMap<EntityKey, SentLifecycleMark>,
    entity: EntityKey,
    spawn_gen: u64,
) -> bool {
    sent.get(&entity)
        == Some(&SentLifecycleMark {
            spawn_gen,
            is_despawn: false,
        })
}

impl InGamePeerState {
    fn is_unlimited(&self) -> bool {
        self.unlimited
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
        self.unlimited = bps == u64::MAX;
        if self.is_unlimited() {
            // Unlimited ticks must not accumulate debt against a future bandwidth sample.
            self.egress_tokens = mtu_tokens;
            self.egress_rem_bits = 0;
            self.work.pack_budget_bytes = usize::MAX;
            self.work.fence_budget_bytes = usize::MAX;
            return None;
        }
        let total_bits = u128::from(self.egress_rem_bits).saturating_add(u128::from(bps));
        let refill = i64::try_from(total_bits / bits_per_tick_byte)
            .unwrap_or(i64::MAX / 4)
            .min(i64::MAX / 4);
        self.egress_rem_bits = (total_bits % bits_per_tick_byte) as u64;
        let floor_tokens = safe_mtu_tokens(cfg.min_peer_datagram_bytes);
        let burst = mtu_tokens.saturating_mul(2).max(floor_tokens);
        let next_tokens = self.egress_tokens.saturating_add(refill);
        if next_tokens >= burst {
            self.egress_tokens = burst;
            self.egress_rem_bits = 0;
        } else {
            self.egress_tokens = next_tokens;
        }
        let available = |n: i64| {
            usize::try_from(n)
                .unwrap_or(0)
                .saturating_sub(cfg.per_packet_overhead_bytes)
        };
        self.work.pack_budget_bytes = available(self.egress_tokens);
        self.work.fence_budget_bytes = available(self.egress_tokens.saturating_add(mtu_tokens));
        let steady_bytes =
            usize::try_from(u128::from(bps) / bits_per_tick_byte).unwrap_or(usize::MAX);
        Some(steady_bytes)
    }

    fn charge_control(&mut self, config: &ServerRoomConfig, bytes: usize, total: &mut usize) {
        if config.egress_budget.is_some() {
            self.spend_tokens(bytes);
            *total = total.saturating_add(bytes);
        }
    }

    // A reliable message can span multiple MTUs. Keep its entire cost until refilled.
    // The one-MTU credit is applied exclusively when packing critical records.
    fn spend_tokens(&mut self, bytes: usize) {
        if self.is_unlimited() {
            return;
        }
        let spent = i64::try_from(bytes).unwrap_or(i64::MAX);
        self.egress_tokens = self.egress_tokens.saturating_sub(spent);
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
        mux.try_send(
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
        work.dispatched_bytes = 0;
        let summary = work
            .prepared
            .take()
            .ok_or(ReplicationError::PreparedBatchMismatch)??;
        if !work.to_send_cmds_scratch.is_empty()
            && let Ok(payload) = encode_scope_lifecycle_batch(&work.to_send_cmds_scratch)
        {
            let bytes = payload.len();
            let msg = OutboundMessage::reliable_ordered(payload);
            match mux.try_send(session, msg, now) {
                Ok(()) => {
                    work.dispatched_bytes = config.packet_bytes(bytes);
                    for &(cmd, _) in &work.to_send_cmds_scratch {
                        let (entity, spawn_gen, is_despawn) = match cmd {
                            ScopeLifecycleCmd::Spawn {
                                entity, spawn_gen, ..
                            } => (entity, spawn_gen, false),
                            ScopeLifecycleCmd::Despawn { entity, spawn_gen } => {
                                (entity, spawn_gen, true)
                            }
                        };
                        self.sent_lifecycle.insert(
                            entity,
                            SentLifecycleMark {
                                spawn_gen,
                                is_despawn,
                            },
                        );
                        self.lifecycle_cursor = Some(entity);
                    }
                }
                Err(rej) => {
                    telemetry.on_event(TelemetryEvent::BudgetDrop {
                        lane: Lane::ReliableOrdered,
                        bytes: rej.message.payload.len(),
                    });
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
            match mux.try_send(session, msg, now) {
                Ok(()) => {
                    work.dispatched_bytes = work
                        .dispatched_bytes
                        .saturating_add(config.packet_bytes(summary.bytes_written));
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
            && self
                .send_input_ack(session, mux, now, simulation_tick)
                .is_ok()
        {
            self.work.dispatched_bytes = self
                .work
                .dispatched_bytes
                .saturating_add(config.packet_bytes(SERVER_INPUT_ACK_BYTES));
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
                    policy: &|_, _| (0, 1),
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
