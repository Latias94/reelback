//! Authoritative Sans-IO `ServerRoom` orchestrating `TransportMux`, `ShadowTable`, per-peer
//! `ScopedEntities`, `PriorityAccumulator`, `MtuStateDatagramPacker`, authenticated `PeerId`
//! preservation, versioned despawn tombstones, and the `Loading -> InGame` schema fence.

use alloc::boxed::Box;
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
use crate::priority::{
    MtuStateDatagramPacker, PackedBatchSummary, PriorityAccumulator, PriorityCandidate,
    RoomIntervals, ScopeLifecycleCmd, ScopedEntities, ScopedEntityPhase, normalize_candidates,
};
use crate::replication::{PeerReplicationState, ReplicationError, ShadowTable};
use crate::timeline::{CompletedTick, Timestamp};
use crate::transport::{
    DisconnectReason, FastAckMessage, Lane, OutboundMessage, PayloadLimits, PollBudget,
    PollOutcome, SendError, TransportCapabilities, TransportDriver, TransportEvent, TransportMux,
    TransportTelemetry, UnreliableCapability,
};

use super::input_buffer::{InputIngestOutcome, PeerInputBuffer};
use super::wire::{
    build_app_outbound_message, decode_client_input, decode_client_input_bundle_into,
    decode_scope_ack_batch_into, encode_scope_lifecycle_batch, encode_server_input_ack,
    read_u64_le,
};
use super::{
    DUPLICATE_PEER_DISCONNECT_CODE, EgressBudgetConfig, EgressBudgetStatus, InputAckPolicy,
    MAX_SCOPE_RECORDS_PER_MSG, PeerStage, SCHEMA_MISMATCH_DISCONNECT_CODE,
    SCOPE_BATCH_HEADER_BYTES, SCOPE_DESPAWN_OR_ACK_RECORD_BYTES, SCOPE_SPAWN_RECORD_BYTES,
    SERVER_INPUT_ACK_BYTES, ServerRoomConfig, ServerRoomEvent, WIRE_TAG_APP_MESSAGE,
    WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT, WIRE_TAG_CLIENT_INPUT_BUNDLE,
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
/// Disconnect fault code raised if `WIRE_TAG_SERVER_IN_GAME_ACK` hits a fatal non-`WouldBlock`
/// transport error so server and client can never split-brain across `Entering` / `InGame`.
const IN_GAME_ACK_FAULT_CODE: u16 = 0x4947;

const EGRESS_WINDOW: usize = 16;

#[derive(Default)]
struct RoomEgressController {
    bytes: [u32; EGRESS_WINDOW],
    timestamps: [Timestamp; EGRESS_WINDOW],
    head: usize,
    len: usize,
    room_share_cursor: u64,
    above_high_ticks: u16,
    below_low_ticks: u16,
    status: EgressBudgetStatus,
}

impl RoomEgressController {
    fn record(
        &mut self,
        cfg: EgressBudgetConfig,
        now: Timestamp,
        bytes: usize,
        peers: u64,
        paced: bool,
    ) {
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
        let cap = if cfg.max_room_egress_bps > 0 {
            cfg.max_room_egress_bps
        } else {
            cfg.max_peer_egress_bps.saturating_mul(peers.max(1))
        };
        self.adapt(cfg, cap);
        if paced || self.status.room_interval_multiplier > 1 {
            self.status.throttled_ticks = self.status.throttled_ticks.saturating_add(1);
        }
    }

    fn adapt(&mut self, cfg: EgressBudgetConfig, cap: u64) {
        let rate = u128::from(self.status.estimated_room_egress_bps) * 1000;
        let (high, low) = cfg.thresholds();
        let multiplier = &mut self.status.room_interval_multiplier;
        if cap > 0 && rate >= u128::from(cap) * u128::from(high) {
            self.below_low_ticks = 0;
            self.above_high_ticks = self.above_high_ticks.saturating_add(1);
            if self.above_high_ticks >= cfg.scale_up_hold_ticks.max(1) {
                *multiplier = multiplier
                    .saturating_mul(2)
                    .min(cfg.max_interval_multiplier.max(1));
                self.above_high_ticks = 0;
            }
        } else if cap > 0 && rate <= u128::from(cap) * u128::from(low) {
            self.above_high_ticks = 0;
            self.below_low_ticks = self.below_low_ticks.saturating_add(1);
            if self.below_low_ticks >= cfg.recovery_hold_ticks.max(1) {
                *multiplier = (*multiplier / 2).max(1);
                self.below_low_ticks = 0;
            }
        } else {
            self.above_high_ticks = 0;
            self.below_low_ticks = 0;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SentLifecycleMark {
    spawn_gen: u64,
    is_despawn: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerLifecycle {
    Loading,
    Entering,
    InGame,
    Disconnecting,
}
impl ServerLifecycle {
    fn stage(self) -> Option<PeerStage> {
        Some(match self {
            Self::Loading => PeerStage::Loading,
            Self::Entering => PeerStage::Entering,
            Self::InGame => PeerStage::InGame,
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

struct ServerPeerState {
    scope_epochs: crate::ScopeEpochTracker,
    next_cut_gen: u32,
    peer: PeerId,
    state: ServerLifecycle,
    capabilities: TransportCapabilities,
    limits: PayloadLimits,
    replication: PeerReplicationState,
    scoped: ScopedEntities,
    priority: PriorityAccumulator,
    /// Tracks which `(spawn_gen, is_despawn)` was already enqueued on reliable Lane 2 to prevent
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
    egress_rem_bits: u64,
    last_interval_multiplier: u16,
    work: PeerWork,
}

struct PeerWork {
    effective_interval_multiplier: u16,
    state_egress_allowed: bool,
    dispatched_bytes: usize,
    piggybacked_input_ack: bool,
    visible_scratch: Vec<(EntityKey, ViewMask)>,
    candidates_scratch: Vec<PriorityCandidate>,
    filtered_candidates_scratch: Vec<PriorityCandidate>,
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
        Self {
            effective_interval_multiplier: 1,
            state_egress_allowed: true,
            dispatched_bytes: 0,
            piggybacked_input_ack: false,
            visible_scratch: Vec::with_capacity(n),
            candidates_scratch: Vec::with_capacity(n),
            filtered_candidates_scratch: Vec::with_capacity(n),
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

struct ScopeDependencies {
    entity_parents: BTreeMap<EntityKey, EntityKey>,
    live_entity_by_net_id: BTreeMap<NetworkEntityId, EntityKey>,
    auto_entity_ref_closure: bool,
    ref_schema_indices: Vec<usize>,
}

struct ClosureScratch {
    visited: Vec<EntityKey>,
    next: Vec<EntityKey>,
}

impl ScopeDependencies {
    fn new(schemas: &SchemaTable) -> Self {
        Self {
            entity_parents: BTreeMap::new(),
            live_entity_by_net_id: BTreeMap::new(),
            auto_entity_ref_closure: true,
            // Schemas are immutable. Probe only reference-bearing types, including
            // components updated through shadow_mut().
            ref_schema_indices: schemas
                .schemas()
                .iter()
                .enumerate()
                .filter_map(|(i, schema)| (schema.entity_ref_mask() != 0).then_some(i))
                .collect(),
        }
    }

    /// Breadth-first expansion preserves the shortest path to each dependency across cycles.
    fn expand(
        &self,
        scratch: &mut ClosureScratch,
        visible: &mut Vec<(EntityKey, ViewMask)>,
        despawned: &BTreeMap<EntityKey, u64>,
        schemas: &SchemaTable,
        shadow: &ShadowTable,
    ) -> Result<(), EncodeError> {
        let follow_refs = self.auto_entity_ref_closure && !self.ref_schema_indices.is_empty();
        if visible.is_empty() || (self.entity_parents.is_empty() && !follow_refs) {
            return Ok(());
        }
        scratch.visited.clear();
        scratch
            .visited
            .extend(visible.iter().map(|&(entity, _)| entity));
        scratch.visited.sort_unstable();
        scratch.visited.dedup();
        let mut refs = [0; MAX_FIELDS_PER_SCHEMA];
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
                for &index in &self.ref_schema_indices {
                    let schema = schemas
                        .schemas()
                        .get(index)
                        .ok_or(EncodeError::InvalidSchema)?;
                    let Some(words) = shadow.latest_words(entity, schema.id()) else {
                        continue;
                    };
                    let count = schema.collect_entity_refs_for_view(words, view, &mut refs)?;
                    for &raw in refs.iter().take(count) {
                        if let Some(id) = NetworkEntityId::new(raw)
                            && let Some(&target) = self.live_entity_by_net_id.get(&id)
                        {
                            scratch.next.push(target);
                        }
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
    egress: RoomEgressController,
    pending_poll_egress_bytes: usize,
    mux: TransportMux,
    schemas: SchemaTable,
    shadow: ShadowTable,
    dependencies: ScopeDependencies,
    entity_groups: BTreeMap<EntityKey, u32>,
    component_groups: BTreeMap<(EntityKey, ComponentId), u32>,
    entity_intervals: BTreeMap<EntityKey, u16>,
    component_intervals: BTreeMap<(EntityKey, ComponentId), u16>,
    /// Versioned despawn tombstones (`EntityKey -> monotonic seq`) preventing repeated
    /// `despawn -> upsert -> despawn` cycles from inflating the FIFO or evicting active tombstones
    /// (`TD-06`).
    globally_despawned: BTreeMap<EntityKey, u64>,
    globally_despawned_order: VecDeque<(EntityKey, u64)>,
    next_despawn_seq: u64,
    peers: BTreeMap<SessionId, ServerPeerState>,
    peer_to_session: BTreeMap<PeerId, SessionId>,
    last_broadcast_tick: CompletedTick,
    next_peer_id: u32,
    transport_events_scratch: Vec<TransportEvent>,
    scope_acks_scratch: Vec<(bool, EntityKey, u64)>,
    input_bundle_scratch: Vec<(CompletedTick, usize, usize)>,
    replicated_words_scratch: Vec<u32>,
}

impl ServerRoom {
    /// Creates an authoritative server room for `schemas` governed by `config`.
    #[must_use]
    pub fn new(schemas: SchemaTable, config: ServerRoomConfig) -> Self {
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
            egress: RoomEgressController::default(),
            pending_poll_egress_bytes: 0,
            mux: TransportMux::new(),
            dependencies: ScopeDependencies::new(&schemas),
            entity_groups: BTreeMap::new(),
            component_groups: BTreeMap::new(),
            entity_intervals: BTreeMap::new(),
            component_intervals: BTreeMap::new(),
            schemas,
            shadow: ShadowTable::new(),
            globally_despawned: BTreeMap::new(),
            globally_despawned_order: VecDeque::new(),
            next_despawn_seq: 1,
            peers: BTreeMap::new(),
            peer_to_session: BTreeMap::new(),
            last_broadcast_tick: CompletedTick(0),
            next_peer_id: 1,
            transport_events_scratch: Vec::new(),
            scope_acks_scratch: Vec::new(),
            input_bundle_scratch: Vec::new(),
            replicated_words_scratch: Vec::with_capacity(max_words),
        }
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
        for (&id, p) in &self.peers {
            if p.state == ServerLifecycle::InGame && Some(id) != exclude {
                report(
                    id,
                    self.mux
                        .try_send(id, build_app_outbound_message(lane, payload))
                        .map_err(|r| r.error),
                );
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
    /// Mounts a [`TransportDriver`] (e.g., `InMemoryServerDriver`, WebTransport, WebRTC, Steam)
    /// into this room's internal [`TransportMux`].
    pub fn add_driver(&mut self, driver: Box<dyn TransportDriver>) -> usize {
        self.mux.add_driver(driver)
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
            .filter(|p| p.state == ServerLifecycle::InGame)
            .count()
    }

    /// Iterates over all active `(SessionId, PeerId)` pairs currently in [`PeerStage::InGame`]
    /// in deterministic `SessionId` order (useful for broadcasting host RPCs or bulk checkpoints).
    pub fn in_game_peers(&self) -> impl Iterator<Item = (SessionId, PeerId)> + '_ {
        self.peers
            .iter()
            .filter(|(_, p)| p.state == ServerLifecycle::InGame)
            .map(|(&sid, p)| (sid, p.peer))
    }

    /// Looks up the active [`SessionId`] assigned to `peer`, if connected and not disconnecting.
    #[must_use]
    pub fn session_for_peer(&self, peer: PeerId) -> Option<SessionId> {
        let &sid = self.peer_to_session.get(&peer)?;
        self.peers
            .get(&sid)
            .filter(|p| p.state != ServerLifecycle::Disconnecting)
            .map(|_| sid)
    }

    /// Returns the most recent broadcast budget and utilization.
    #[must_use]
    pub fn egress_status(&self) -> EgressBudgetStatus {
        self.egress.status
    }

    /// Returns the interval factor applied on the last broadcast, or one for unknown peers.
    #[must_use]
    pub fn peer_interval_multiplier(&self, session: SessionId) -> u16 {
        self.peers
            .get(&session)
            .map_or(1, |peer| peer.last_interval_multiplier)
    }

    /// Live transport telemetry (RTT, jitter, loss, lane queues) for `session`, if connected.
    #[must_use]
    pub fn peer_telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.mux.telemetry(session)
    }

    /// Current dynamic [`PayloadLimits`] (path MTU & reliable message cap) for `session`.
    #[must_use]
    pub fn peer_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.peers
            .get(&session)
            .filter(|p| p.state != ServerLifecycle::Disconnecting)
            .map(|p| p.limits)
    }

    /// Sets the authoritative simulation tick used by per-peer [`PeerInputBuffer`] instances when
    /// measuring client input arrival lead and bounding future lookahead (also updated
    /// automatically by [`Self::broadcast_tick`]).
    #[inline]
    pub fn set_simulation_tick(&mut self, tick: CompletedTick) {
        self.last_broadcast_tick = tick;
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
            .filter(|p| p.state != ServerLifecycle::Disconnecting)?;
        peer.update_input_frontier(|buffer| buffer.take_for_tick(sim_tick))
    }

    /// Read-only view of `session`'s Mode B [`PeerInputBuffer`] (jitter stats, contiguous frontier,
    /// and arrival-lead clock error).
    #[must_use]
    pub fn peer_input_buffer(&self, session: SessionId) -> Option<&PeerInputBuffer> {
        self.peers
            .get(&session)
            .filter(|p| p.state != ServerLifecycle::Disconnecting)
            .map(|p| &p.input_buffer)
    }

    /// Immediately marks `session` disconnecting (blocking further inbound inputs/RPCs and
    /// outbound broadcasts fail-closed) and initiates transport teardown with `reason`.
    pub fn disconnect_peer(&mut self, session: SessionId, reason: DisconnectReason) -> bool {
        let Some(p) = self.peers.get_mut(&session) else {
            return false;
        };
        if p.state == ServerLifecycle::Disconnecting {
            return false;
        }
        p.state = ServerLifecycle::Disconnecting;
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
            .filter(|p| p.state != ServerLifecycle::Disconnecting)
        else {
            return false;
        };
        p.priority.warm_entity(entity, component);
        true
    }

    /// Read-only ACK baselines and sent history for one peer.
    #[must_use]
    pub fn peer_replication(&self, session: SessionId) -> Option<&PeerReplicationState> {
        self.peers.get(&session).map(|p| &p.replication)
    }

    /// Current resolved scope, including pending lifecycle transitions.
    #[must_use]
    pub fn peer_scope(&self, session: SessionId) -> Option<&ScopedEntities> {
        self.peers.get(&session).map(|p| &p.scoped)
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
        let Some(p) = self.peers.get(&session) else {
            return Err(SendError::NotConnected);
        };
        if p.state != ServerLifecycle::InGame {
            return Err(SendError::NotConnected);
        }
        let msg = build_app_outbound_message(lane, payload);
        self.mux.try_send(session, msg).map_err(|r| r.error)
    }

    /// Returns the last successfully queued structural epoch for a known peer.
    #[must_use]
    pub fn peer_scope_epoch(&self, session: SessionId, scope: crate::ScopeId) -> Option<u32> {
        Some(self.peers.get(&session)?.scope_epochs.epoch(scope))
    }

    /// Queues an ordered fence after structural changes and advances only on acceptance.
    ///
    /// Fails closed with [`SendError::WouldBlock`] if the peer still has unsent `Spawn` or
    /// `Despawn` lifecycle commands queued in [`ScopedEntities`], ensuring Lane 2
    /// `WIRE_TAG_SCOPE_EPOCH` never overtakes pending structural lifecycle frames.
    pub fn bump_scope_epoch(
        &mut self,
        session: SessionId,
        scope: crate::ScopeId,
    ) -> Result<u32, SendError> {
        let peer = self
            .peers
            .get_mut(&session)
            .filter(|p| p.state == ServerLifecycle::InGame)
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
            peer.sent_lifecycle.get(&entity).copied() != Some(mark)
        });
        if has_unsent_lifecycle {
            return Err(SendError::WouldBlock);
        }
        let next = peer.scope_epochs.epoch(scope).saturating_add(1);
        let mut bytes = vec![super::WIRE_TAG_SCOPE_EPOCH];
        bytes.extend_from_slice(&scope.0.to_le_bytes());
        bytes.extend_from_slice(&next.to_le_bytes());
        self.mux
            .try_send(session, OutboundMessage::reliable_ordered(bytes))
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
                .filter(|p| p.state == ServerLifecycle::InGame)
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
            .is_some_and(|p| p.state == ServerLifecycle::InGame)
        {
            return Err(SendError::NotConnected);
        }
        while let Some(packet) = plan.parts.get_mut(plan.next_part_index) {
            if let Err(rejected) = self.mux.try_send(
                session,
                OutboundMessage::fast_input(core::mem::take(packet), None),
            ) {
                *packet = rejected.message.payload;
                return Err(rejected.error);
            }
            plan.next_part_index += 1;
        }
        Ok(())
    }

    /// Includes the parent in the child's visible scope. Passing None removes the link.
    pub fn set_entity_parent(&mut self, child: EntityKey, parent: Option<EntityKey>) {
        if let Some(parent) = parent {
            self.dependencies.entity_parents.insert(child, parent);
        } else {
            self.dependencies.entity_parents.remove(&child);
        }
    }

    /// Returns the child's explicit parent, if any.
    #[must_use]
    pub fn entity_parent(&self, child: EntityKey) -> Option<EntityKey> {
        self.dependencies.entity_parents.get(&child).copied()
    }

    /// Follows live entity references during scope expansion (enabled by default).
    /// Explicit parent links remain active independently. Both share an eight-hop limit.
    pub fn set_auto_entity_ref_closure(&mut self, enabled: bool) {
        self.dependencies.auto_entity_ref_closure = enabled;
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

    /// Sets a component override across current and future peers. Zero and one mean full rate.
    pub fn set_min_send_interval(&mut self, entity: EntityKey, component: ComponentId, ticks: u16) {
        self.component_intervals
            .insert((entity, component), ticks.max(1));
    }
    /// Removes the room override, revealing the peer component interval or entity default.
    pub fn clear_min_send_interval(&mut self, entity: EntityKey, component: ComponentId) {
        self.component_intervals.remove(&(entity, component));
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
        self.globally_despawned.remove(&entity);
        let should_update = self
            .dependencies
            .live_entity_by_net_id
            .get(&entity.network_id)
            .is_none_or(|cur| entity.spawn_incarnation >= cur.spawn_incarnation);
        if should_update {
            self.dependencies
                .live_entity_by_net_id
                .insert(entity.network_id, entity);
        }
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
        self.mark_live(entity);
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
        self.mark_live(entity);
        Ok(rev)
    }

    /// Despawns `entity` globally: removes its shadow entries, records a versioned tombstone so
    /// stale host AOI lists cannot accidentally re-spawn it, and transitions every peer that had
    /// it in scope to `PendingDespawn` (or immediately cancels unsent `PendingSpawn` entries).
    pub fn despawn_entity(&mut self, entity: EntityKey) {
        self.shadow.remove_entity(entity);
        let live = &mut self.dependencies.live_entity_by_net_id;
        if live.get(&entity.network_id) == Some(&entity) {
            live.remove(&entity.network_id);
        }
        self.dependencies
            .entity_parents
            .retain(|&child, parent| child != entity && *parent != entity);
        self.entity_groups.remove(&entity);
        self.component_groups.retain(|&(key, _), _| key != entity);
        self.entity_intervals.remove(&entity);
        self.component_intervals
            .retain(|&(key, _), _| key != entity);
        let seq = self.next_despawn_seq;
        self.next_despawn_seq = seq.saturating_add(1);
        self.globally_despawned.insert(entity, seq);
        self.globally_despawned_order.push_back((entity, seq));

        while self.globally_despawned.len() > MAX_GLOBAL_DESPAWN_TOMBSTONES {
            let Some((old_entity, old_seq)) = self.globally_despawned_order.pop_front() else {
                break;
            };
            if self.globally_despawned.get(&old_entity).copied() == Some(old_seq) {
                self.globally_despawned.remove(&old_entity);
            }
        }
        // Compact superseded queue items using exact version matching so repeated
        // `despawn -> upsert -> despawn` cycles stay strictly O(1) bounded (`TD-06`).
        if self.globally_despawned_order.len() > MAX_GLOBAL_DESPAWN_TOMBSTONES * 2 {
            self.globally_despawned_order
                .retain(|&(e, s)| self.globally_despawned.get(&e).copied() == Some(s));
        }

        for peer in self.peers.values_mut() {
            if peer.scoped.on_exit(entity).is_some() && !peer.sent_lifecycle.contains_key(&entity) {
                let _ = peer.scoped.cancel_unsent_despawn(entity);
            }
            peer.replication.clear_entity(entity);
            peer.priority.clear_entity(entity);
        }
    }

    fn try_send_in_game_ack(
        mux: &mut TransportMux,
        session: SessionId,
        peer_state: &mut ServerPeerState,
        out_events: &mut Vec<ServerRoomEvent>,
    ) {
        if peer_state.state != ServerLifecycle::Entering {
            return;
        }
        let msg = OutboundMessage::reliable_ordered(vec![WIRE_TAG_SERVER_IN_GAME_ACK]);
        match mux.try_send(session, msg) {
            Ok(()) => {
                peer_state.state = ServerLifecycle::InGame;
                out_events.push(ServerRoomEvent::PeerInGame {
                    session,
                    peer: peer_state.peer,
                });
            }
            Err(rej) if rej.error == SendError::WouldBlock => {}
            Err(_) => {
                // Fail closed on fatal non-`WouldBlock` error (e.g. `TooLarge`/`UnsupportedLane`)
                // instead of promoting to `InGame` while the client stays stuck in `Entering`.
                peer_state.state = ServerLifecycle::Disconnecting;
                mux.disconnect(
                    session,
                    DisconnectReason::TransportFault(IN_GAME_ACK_FAULT_CODE),
                );
            }
        }
    }

    fn flush_pending_in_game_acks(&mut self, out_events: &mut Vec<ServerRoomEvent>) {
        for (&session, peer) in &mut self.peers {
            Self::try_send_in_game_ack(&mut self.mux, session, peer, out_events);
        }
    }

    /// Polls all mounted transports, preserves authenticated [`PeerId`]s, handles handshake
    /// readiness + schema verification + `WIRE_TAG_SERVER_IN_GAME_ACK`, Lane 0
    /// `StateAck`/`BaselineMissing`/`ClockPing`/`ClientInput`, and Lane 2 `ScopeAck`, then
    /// flushes mounted transports so handshake ACKs and clock pongs never stall when
    /// `broadcast_tick` is not called.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out_events: &mut Vec<ServerRoomEvent>,
    ) -> PollOutcome {
        self.flush_pending_in_game_acks(out_events);
        let mut events = core::mem::take(&mut self.transport_events_scratch);
        events.clear();
        let mut outcome = self.mux.poll(now, &mut events, budget);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connecting { .. } => {}
                TransportEvent::Connected {
                    session,
                    peer_id,
                    capabilities,
                    limits,
                } => {
                    if self.peers.contains_key(&session) {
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
                            if self.peer_to_session.contains_key(&auth_peer) {
                                self.mux.disconnect(
                                    session,
                                    DisconnectReason::AuthRejected(DUPLICATE_PEER_DISCONNECT_CODE),
                                );
                                continue;
                            }
                            Some(auth_peer)
                        }
                        None => self.alloc_peer_id(),
                    };
                    if let Some(peer) = resolved_peer {
                        let mut repl = PeerReplicationState::new(peer);
                        repl.reserve_batch_ring_capacity(self.config.batch_ring_record_capacity);
                        self.peers.insert(
                            session,
                            ServerPeerState {
                                peer,
                                state: ServerLifecycle::Loading,
                                capabilities,
                                limits,
                                scope_epochs: crate::ScopeEpochTracker::new(),
                                next_cut_gen: 1,
                                replication: repl,
                                scoped: ScopedEntities::new(),
                                priority: PriorityAccumulator::new(),
                                sent_lifecycle: BTreeMap::new(),
                                lifecycle_cursor: None,
                                input_buffer: PeerInputBuffer::new(self.config.input_buffer),
                                input_ack_dirty: false,
                                last_input_ack_at: None,
                                egress_tokens: safe_mtu_tokens(self.config.peer_mtu(limits)),
                                egress_rem_bits: 0,
                                last_interval_multiplier: 1,
                                work: PeerWork::new(&self.config, limits),
                            },
                        );
                        self.peer_to_session.insert(peer, session);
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
                        p.limits = limits;
                        if let Some(capabilities) = self.mux.capabilities(session) {
                            p.capabilities = capabilities;
                        }
                    }
                }
                TransportEvent::Disconnected { session, reason } => {
                    if let Some(removed) = self.peers.remove(&session) {
                        self.peer_to_session.remove(&removed.peer);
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
                if peer.state == ServerLifecycle::InGame && peer.input_ack_dirty {
                    match peer.send_input_ack(session, &mut self.mux, now) {
                        Ok(()) if self.config.egress_budget.is_some() => {
                            let bytes = self.config.packet_bytes(SERVER_INPUT_ACK_BYTES);
                            peer.spend_tokens(&self.config, bytes);
                            self.pending_poll_egress_bytes =
                                self.pending_poll_egress_bytes.saturating_add(bytes);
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
            .any(|p| p.state == ServerLifecycle::Entering)
        {
            outcome.has_pending_work = true;
        }
        self.mux.flush(now);
        outcome
    }

    /// Reconciles AOI scopes, emits pending `Spawn`/`Despawn` commands on `Lane::ReliableOrdered`
    /// respecting per-peer `PayloadLimits::max_reliable_message`, packs MTU-bounded prioritized
    /// dirty deltas on `Lane::UnreliableFast` (two-phase send-then-commit so `WouldBlock` preserves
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
    /// per-peer scheduler for distance-based rates. Component intervals override entity defaults.
    /// At each level a room setting takes precedence over the corresponding per-peer setting.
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
        self.last_broadcast_tick = tick;
        // Phase 1: callbacks never cross a thread boundary, even when the host captures Rc.
        for (&session, peer) in &mut self.peers {
            if peer.state != ServerLifecycle::InGame {
                continue;
            }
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
            // Enforce strict 4-bit ViewMask contract on host AOI & candidates (`TD-05`).
            for &(_, view) in &work.visible_scratch {
                if !view.is_valid() {
                    return Err(ReplicationError::Encode(EncodeError::InvalidSchema));
                }
            }
            for cand in &work.candidates_scratch {
                if !cand.view.is_valid() {
                    return Err(ReplicationError::Encode(EncodeError::InvalidSchema));
                }
            }
        }
        if let Some(cfg) = self.config.egress_budget {
            self.plan_egress(cfg);
        }
        // Phase 2: exclusively owned peer state, immutable world and configuration.
        let context = PackContext {
            tick,
            config: &self.config,
            schemas: &self.schemas,
            shadow: &self.shadow,
            dependencies: &self.dependencies,
            globally_despawned: &self.globally_despawned,
            entity_groups: &self.entity_groups,
            component_groups: &self.component_groups,
            intervals: RoomIntervals {
                entities: &self.entity_intervals,
                components: &self.component_intervals,
                interval_multiplier: 1,
                priority_bypass_threshold: self
                    .config
                    .egress_budget
                    .map_or(0, |cfg| cfg.priority_bypass_threshold),
            },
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
            if peer.state != ServerLifecycle::InGame {
                continue;
            }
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
                self.mux.telemetry(session)
            } else {
                None
            };
            if let Some(refill) = peer.plan_egress(
                cfg,
                self.config.peer_mtu(peer.limits),
                cap,
                self.egress.status.room_interval_multiplier,
                sample,
            ) {
                allowance = Some(refill.min(allowance.unwrap_or(refill)));
            }
        }
        if rem_bps > 0 {
            self.egress.room_share_cursor = (cursor + rem_bps) % count;
        }
        self.egress.status.active_peer_budget_bytes = allowance.unwrap_or(0);
    }

    fn discard_prepared(&mut self) {
        for peer in self.peers.values_mut() {
            peer.work.packer.discard_prepared();
            peer.work.prepared = None;
        }
    }

    fn dispatch_prepared(
        &mut self,
        now: Timestamp,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<usize, ReplicationError> {
        // Validate the entire tick before allowing the first irreversible send.
        let mut count = 0;
        let mut paced = false;
        for peer in self.peers.values() {
            if peer.state != ServerLifecycle::InGame {
                continue;
            }
            count += 1;
            paced |= !peer.work.state_egress_allowed;
            let error = match peer.work.prepared {
                Some(Ok(_)) => continue,
                Some(Err(error)) => error,
                None => ReplicationError::PreparedBatchMismatch,
            };
            self.discard_prepared();
            return Err(error);
        }

        // Phase 3: the BTreeMap preserves session order for both the mux and telemetry.
        let mut batches_sent = 0;
        let mut total_bytes = core::mem::take(&mut self.pending_poll_egress_bytes);
        let mut result = Ok(());
        for (&session, peer) in &mut self.peers {
            if peer.state != ServerLifecycle::InGame {
                continue;
            }
            let dispatched = peer.dispatch(session, &mut self.mux, telemetry, &self.config, now);
            // A commit can fail after the transport has already accepted the payload.
            if self.config.egress_budget.is_some() {
                total_bytes = total_bytes.saturating_add(peer.work.dispatched_bytes);
                peer.spend_tokens(&self.config, peer.work.dispatched_bytes);
            }
            match dispatched {
                Ok(sent) => batches_sent += usize::from(sent),
                Err(error) => {
                    self.discard_prepared();
                    result = Err(error);
                    break;
                }
            }
        }
        if let Some(cfg) = self.config.egress_budget {
            self.egress.record(cfg, now, total_bytes, count, paced);
        }
        self.mux.flush(now);
        result.map(|()| batches_sent)
    }

    fn handle_inbound_message(
        &mut self,
        session: SessionId,
        lane: Lane,
        payload: &[u8],
        out_events: &mut Vec<ServerRoomEvent>,
    ) {
        let Some(&tag) = payload.first() else {
            return;
        };
        if self
            .peers
            .get(&session)
            .is_some_and(|p| p.state == ServerLifecycle::Disconnecting)
        {
            return;
        }
        match (lane, tag) {
            (Lane::ReliableOrdered, WIRE_TAG_CLIENT_IN_GAME) => {
                let Some(fp_bytes) = payload.get(1..33) else {
                    return;
                };
                if payload.len() != 33 {
                    return;
                }
                let expected = self.schemas.fingerprint().0;
                if fp_bytes != expected.as_slice() {
                    if let Some(p) = self.peers.get_mut(&session) {
                        p.state = ServerLifecycle::Disconnecting;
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
                    && peer.state == ServerLifecycle::Loading
                {
                    peer.state = ServerLifecycle::Entering;
                    Self::try_send_in_game_ack(&mut self.mux, session, peer, out_events);
                }
            }
            (Lane::ReliableOrdered, WIRE_TAG_SCOPE_ACK) => {
                if self
                    .peers
                    .get(&session)
                    .is_none_or(|p| p.state != ServerLifecycle::InGame)
                {
                    return;
                }
                let mut acks = core::mem::take(&mut self.scope_acks_scratch);
                if decode_scope_ack_batch_into(payload, &mut acks).is_ok()
                    && let Some(p) = self.peers.get_mut(&session)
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
                if p.state != ServerLifecycle::InGame {
                    return;
                }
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
            (Lane::UnreliableFast, WIRE_TAG_CLIENT_INPUT) => {
                let sim_tick = self.last_broadcast_tick;
                let Some(p) = self.peers.get_mut(&session) else {
                    return;
                };
                if p.state != ServerLifecycle::InGame {
                    return;
                }
                if let Ok((tick, data)) = decode_client_input(payload) {
                    let outcome = p.input_buffer.ingest(tick, data, sim_tick, true);
                    p.input_ack_dirty = true;
                    if outcome == InputIngestOutcome::Accepted {
                        out_events.push(ServerRoomEvent::ClientInputReceived {
                            session,
                            peer: p.peer,
                            tick,
                            payload: data.to_vec(),
                        });
                    }
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_CLIENT_INPUT_BUNDLE) => {
                let sim_tick = self.last_broadcast_tick;
                let mut spans = core::mem::take(&mut self.input_bundle_scratch);
                if decode_client_input_bundle_into(payload, &mut spans).is_ok()
                    && let Some(p) = self.peers.get_mut(&session)
                    && p.state == ServerLifecycle::InGame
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
                if let Ok(client_sent_us) = read_u64_le(payload, 1) {
                    let mut pong = Vec::with_capacity(17);
                    pong.push(WIRE_TAG_CLOCK_PONG);
                    pong.extend_from_slice(&client_sent_us.to_le_bytes());
                    pong.extend_from_slice(&self.last_broadcast_tick.get().to_le_bytes());
                    let _ = self
                        .mux
                        .try_send(session, OutboundMessage::fast_input(pong, None));
                }
            }
            (lane, WIRE_TAG_APP_MESSAGE) => {
                let Some(p) = self.peers.get(&session) else {
                    return;
                };
                if p.state != ServerLifecycle::InGame {
                    return;
                }
                if let Some(body) = payload.get(1..) {
                    out_events.push(ServerRoomEvent::AppMessageReceived {
                        session,
                        peer: p.peer,
                        lane,
                        payload: body.to_vec(),
                    });
                }
            }
            _ => {}
        }
    }

    fn alloc_peer_id(&mut self) -> Option<PeerId> {
        let start = self.next_peer_id.max(1);
        let mut candidate = start;
        loop {
            let pid = PeerId(candidate);
            if !self.peer_to_session.contains_key(&pid) {
                self.next_peer_id = candidate.wrapping_add(1).max(1);
                return Some(pid);
            }
            candidate = candidate.wrapping_add(1).max(1);
            if candidate == start {
                return None;
            }
        }
    }
}

struct PackContext<'a> {
    tick: CompletedTick,
    config: &'a ServerRoomConfig,
    schemas: &'a SchemaTable,
    shadow: &'a ShadowTable,
    dependencies: &'a ScopeDependencies,
    globally_despawned: &'a BTreeMap<EntityKey, u64>,
    entity_groups: &'a BTreeMap<EntityKey, u32>,
    component_groups: &'a BTreeMap<(EntityKey, ComponentId), u32>,
    intervals: RoomIntervals<'a>,
}

impl PackContext<'_> {
    fn prepare_all(&self, peers: &mut BTreeMap<SessionId, ServerPeerState>) {
        #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
        if peers.len() >= self.config.parallel_peer_threshold
            && self.config.parallel_max_threads != 1
        {
            let count = peers
                .values()
                .filter(|p| p.state == ServerLifecycle::InGame)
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
                        .filter(|p| p.state == ServerLifecycle::InGame)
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
            if peer.state == ServerLifecycle::InGame && peer.work.prepared.is_none() {
                peer.work.prepared = Some(self.prepare(peer));
            }
        }
    }

    fn prepare(
        &self,
        peer_state: &mut ServerPeerState,
    ) -> Result<PackedBatchSummary, ReplicationError> {
        let tick = self.tick;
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
            prev.1.0 &= next.1.0;
            true
        });
        self.dependencies.expand(
            &mut work.closure,
            &mut work.visible_scratch,
            self.globally_despawned,
            self.schemas,
            self.shadow,
        )?;

        // Keep event-driven hosts (which read `ClientInputReceived` without calling
        // `take_peer_input`) from hitting `max_buffered_ticks` after 32 frames.
        peer_state.update_input_frontier(|buffer| buffer.prune_before(tick));

        self.reconcile_scope(peer_state);
        self.pack_state(peer_state)
    }

    fn reconcile_scope(&self, peer_state: &mut ServerPeerState) {
        let work = &mut peer_state.work;
        let max_cmds_cfg = self
            .config
            .max_lifecycle_cmds_per_tick
            .min(MAX_SCOPE_RECORDS_PER_MSG);
        // Cancel pending despawns whose spawn was never transmitted.
        peer_state.scoped.sync_visible(&work.visible_scratch);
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
                        lane: Lane::ReliableOrdered as u8,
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
    }

    fn pack_state(
        &self,
        peer_state: &mut ServerPeerState,
    ) -> Result<PackedBatchSummary, ReplicationError> {
        let work = &mut peer_state.work;
        let tick = self.tick;
        work.piggybacked_input_ack = false;
        // A zero intersection must veto its whole key before any debt or deficit decisions.
        normalize_candidates(
            &mut work.filtered_candidates_scratch,
            &work.candidates_scratch,
            Some(&peer_state.scoped),
            !self.config.require_spawn_ack_before_state,
            false,
        )?;
        if !self.config.require_spawn_ack_before_state {
            work.filtered_candidates_scratch.retain(|cand| {
                match peer_state.scoped.phase(cand.entity) {
                    Some(ScopedEntityPhase::PendingSpawn { spawn_gen, .. }) => {
                        spawn_sent(&peer_state.sent_lifecycle, cand.entity, spawn_gen)
                    }
                    _ => true,
                }
            });
        }
        for cand in &work.filtered_candidates_scratch {
            peer_state
                .replication
                .refresh_sleeping_debt(self.shadow, cand.entity, cand.component);
        }
        if work.filtered_candidates_scratch.is_empty() {
            return Ok(PackedBatchSummary::default());
        }

        if !work.state_egress_allowed {
            // Under token deficit, still honor `requires_immediate_send` (sleep final state,
            // view upgrades, baseline repair) along with their complete atomic replication groups.
            let group_of = |entity: EntityKey, component: ComponentId| {
                self.component_groups
                    .get(&(entity, component))
                    .or_else(|| self.entity_groups.get(&entity))
                    .copied()
                    .unwrap_or(0)
            };
            let mut immediate_groups = [0u32; 64];
            let mut group_count = 0usize;
            let mut groups_overflow = false;
            let mut has_immediate = false;
            for cand in &work.filtered_candidates_scratch {
                if peer_state.replication.requires_deficit_bypass(
                    self.shadow,
                    cand.entity,
                    cand.component,
                    cand.view,
                ) {
                    has_immediate = true;
                    let g = group_of(cand.entity, cand.component);
                    if g != 0 && !immediate_groups.iter().take(group_count).any(|&id| id == g) {
                        if let Some(slot) = immediate_groups.get_mut(group_count) {
                            *slot = g;
                            group_count += 1;
                        } else {
                            groups_overflow = true;
                        }
                    }
                }
            }
            if !has_immediate {
                // Preserve debt, send clocks and batch IDs while reliable lifecycle traffic proceeds.
                return Ok(PackedBatchSummary::default());
            }
            work.filtered_candidates_scratch.retain(|cand| {
                if peer_state.replication.requires_deficit_bypass(
                    self.shadow,
                    cand.entity,
                    cand.component,
                    cand.view,
                ) {
                    return true;
                }
                let g = group_of(cand.entity, cand.component);
                g != 0
                    && (groups_overflow
                        || immediate_groups.iter().take(group_count).any(|&id| id == g))
            });
            if work.filtered_candidates_scratch.is_empty() {
                return Ok(PackedBatchSummary::default());
            }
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
            // A fallback writer may shed an accepted snapshot before it reaches the wire.
            && peer_state.capabilities.unreliable != UnreliableCapability::ReliableFallback
            && peer_mtu > SERVER_INPUT_ACK_BYTES + crate::STATE_BATCH_HEADER_BYTES
        {
            let (prefix, batch) = datagram
                .split_first_chunk_mut::<SERVER_INPUT_ACK_BYTES>()
                .ok_or(EncodeError::BufferFull)?;
            (Some(prefix), batch)
        } else {
            (None, &mut *datagram)
        };
        let prepare = |packer: &mut MtuStateDatagramPacker, batch: &mut [u8]| {
            packer.prepare_normalized_grouped(
                self.shadow,
                self.schemas,
                &peer_state.replication,
                &peer_state.priority,
                Some(&peer_state.scoped),
                Some(RoomIntervals {
                    interval_multiplier: work.effective_interval_multiplier,
                    ..self.intervals
                }),
                &work.filtered_candidates_scratch,
                tick,
                batch.len(),
                batch,
                |entity, component| {
                    self.component_groups
                        .get(&(entity, component))
                        .or_else(|| self.entity_groups.get(&entity))
                        .copied()
                        .unwrap_or(0)
                },
            )
        };
        let mut summary = prepare(&mut work.packer, batch)?;
        if prefix.is_some() && summary.oversized_count > 0 {
            // Retry even a partially filled batch so continuous inputs cannot starve a group.
            // Only dispatch may commit the batch or clear the pending standalone ACK.
            work.packer.discard_prepared();
            summary = prepare(&mut work.packer, datagram)?;
        } else if summary.record_count > 0
            && let Some(prefix) = prefix
        {
            encode_server_input_ack(
                prefix,
                WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
                peer_state.input_buffer.build_ack_summary(),
            );
            summary.bytes_written += SERVER_INPUT_ACK_BYTES;
            work.piggybacked_input_ack = true;
        }
        if summary.oversized_count > 0 {
            work.events.push(TelemetryEvent::BudgetDrop {
                lane: Lane::UnreliableFast as u8,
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

impl ServerPeerState {
    /// Tokens gate whole datagrams. The packer's hard MTU stays independent of the refill.
    fn plan_egress(
        &mut self,
        cfg: EgressBudgetConfig,
        mtu: usize,
        cap: u64,
        room_multiplier: u16,
        sample: Option<TransportTelemetry>,
    ) -> Option<usize> {
        let mtu_tokens = safe_mtu_tokens(mtu);
        let bits_per_tick_byte = 8 * u128::from(cfg.nominal_tick_hz.max(1));
        let mut bps = cap;
        let mut multiplier = room_multiplier;
        if let Some(tel) = sample {
            // Prefer positive CC capacity estimate over sliding goodput so light-traffic healthy
            // peers never self-throttle; ignore zero placeholders before falling back to ACK rate.
            if let Some(rate) = tel
                .estimated_bandwidth_bps
                .filter(|&n| n > 0)
                .or_else(|| tel.acked_bandwidth_bps.filter(|&n| n > 0))
            {
                bps = bps.min(rate);
                let allowance = u128::from(rate) / bits_per_tick_byte;
                let floor = cfg.min_peer_datagram_bytes as u128;
                if allowance < floor {
                    multiplier = multiplier.max(4);
                } else if allowance < floor * 2 || (cap != u64::MAX && rate < cap) {
                    multiplier = multiplier.saturating_mul(2);
                }
            }
            if tel.packet_loss_ppm.is_some_and(|loss| loss >= 100_000)
                || tel.queue_delay_us.is_some_and(|q| q >= 50_000)
            {
                multiplier = multiplier.max(2);
            }
        }
        self.last_interval_multiplier = multiplier.min(cfg.max_interval_multiplier.max(1));
        self.work.effective_interval_multiplier = self.last_interval_multiplier;
        if bps == u64::MAX {
            // Unlimited ticks must not accumulate debt against a future bandwidth sample.
            self.egress_tokens = mtu_tokens;
            self.egress_rem_bits = 0;
            self.work.state_egress_allowed = true;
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
        self.work.state_egress_allowed = self.egress_tokens > 0;
        let steady_bytes =
            usize::try_from(u128::from(bps) / bits_per_tick_byte).unwrap_or(usize::MAX);
        Some(steady_bytes)
    }

    fn spend_tokens(&mut self, config: &ServerRoomConfig, bytes: usize) {
        let mtu_tokens = safe_mtu_tokens(config.packet_bytes(config.peer_mtu(self.limits)));
        let spent = i64::try_from(bytes).unwrap_or(i64::MAX);
        self.egress_tokens = self.egress_tokens.saturating_sub(spent).max(-mtu_tokens);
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
    ) -> Result<(), SendError> {
        let mut ack = [0; SERVER_INPUT_ACK_BYTES];
        encode_server_input_ack(
            &mut ack,
            WIRE_TAG_SERVER_INPUT_ACK,
            self.input_buffer.build_ack_summary(),
        );
        mux.try_send(session, OutboundMessage::fast_input(ack.to_vec(), None))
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
            match mux.try_send(session, msg) {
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
                        lane: Lane::ReliableOrdered as u8,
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
            let msg = OutboundMessage::fast_snapshot(slice.to_vec(), None);
            match mux.try_send(session, msg) {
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
                        .commit_prepared(&mut self.replication, &mut self.priority)?;
                    for t in work.packer.prepared_telemetry() {
                        telemetry.on_event(TelemetryEvent::ComponentEncoded {
                            component: t.component,
                            encoding: t.encoding as u8,
                            bits: t.bits_written,
                        });
                    }
                    state_sent = true;
                }
                Err(rej) => {
                    work.packer.discard_prepared();
                    telemetry.on_event(TelemetryEvent::BudgetDrop {
                        lane: Lane::UnreliableFast as u8,
                        bytes: rej.message.payload.len(),
                    });
                }
            }
        } else if summary.deferred_count > 0 {
            work.packer.commit_deferred_only(&mut self.priority);
        }
        if self.input_ack_dirty
            && let InputAckPolicy::PiggybackOnState {
                max_standalone_interval_us,
            } = config.input_ack_policy
            && self
                .last_input_ack_at
                .is_none_or(|prev| now.saturating_sub(prev) >= max_standalone_interval_us)
            && self.send_input_ack(session, mux, now).is_ok()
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
    server.add_driver(Box::new(driver));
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
            peer.state = ServerLifecycle::InGame;
            let work = &mut peer.work;
            let summary = work.packer.prepare_for_peer(
                &server.shadow,
                &server.schemas,
                &peer.replication,
                &mut peer.priority,
                &[candidate],
                CompletedTick(1),
                work.datagram_buf.len(),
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
            assert!(peer.work.prepared.is_none());
            assert_eq!(
                peer.work
                    .packer
                    .commit_prepared(&mut peer.replication, &mut peer.priority)?,
                0
            );
            let stats = server
                .mux
                .telemetry(session)
                .ok_or(ReplicationError::PreparedBatchMismatch)?;
            assert_eq!(stats.tx_bytes > 0, !fail_before_dispatch && i < 2);
            if !fail_before_dispatch {
                assert_eq!(stats.sampled_at, now);
            }
        }
    }
    Ok(())
}
