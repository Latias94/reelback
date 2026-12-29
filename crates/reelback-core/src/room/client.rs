//! Sans-IO single-session `ClientRoom` runtime pairing any `ClientTransport` with
//! `Loading -> Entering -> InGame` server-confirmed readiness, `spawn_gen`-verified revision-keyed
//! baseline history, wakeup-scheduled `BaselineMissing` recovery, bounded `ScopeAck` flushing,
//! automatic Lane 0 `StateAck`, RTT/clock dilation, browser visibility pass-through, and
//! `SnapshotInterpolationBuffer`.

use core::num::NonZeroU64;

/// Latest validated observation of the authoritative simulation clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServerTimelineEstimate {
    /// Server tick at transmission, before network transit.
    pub server_tick: CompletedTick,
    /// Local receipt time of that tick.
    pub observed_at: Timestamp,
    /// Monotone feedback generation within this connection (zero before first sample).
    pub sample_seq: u64,
    /// Desired lead on arrival, negotiated during readiness.
    pub target_buffer_ticks: u8,
    /// Largest accepted future offset negotiated at readiness.
    pub max_future_ticks: u8,
}
struct InputLead {
    ticks: u16,
    budget_us: i128,
    saturated: bool,
}
/// Feedback consumed by this pacing call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacingSource {
    /// Fresh server measurement of input arrival error.
    ServerInputAck,
    /// Advancing server stamp with measured RTT and no pending arrival error.
    TimelineEstimate,
    /// No new sample. The speed controller was left untouched.
    #[default]
    Held,
}
/// Fixed-step input target and suggested local simulation speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputPacingAdvice {
    /// Current server tick estimated from age and half the measured round trip.
    /// Before any transit measurement, only the age of the server stamp is known.
    pub predicted_server_tick: CompletedTick,
    /// Input label allowing for outbound transit, jitter and server buffer.
    pub target_input_tick: CompletedTick,
    /// The transit and buffering budget exceeded the executable prediction window.
    pub saturated: bool,
    /// Suggested speed, where 1000 is nominal.
    pub speed_permille: u16,
    /// Positive when the client is behind the target.
    pub error_milli_ticks: i32,
    /// Microseconds since receipt of the clock anchor.
    pub feedback_age_us: u64,
    /// Newly consumed feedback, if any.
    pub source: PacingSource,
}
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use reelback_wire::{
    BudgetTracker, ComponentId, DecodeError, ReplicateShadow, SchemaTable, StateEncoding,
    TypedComponent, ViewMask,
};

use crate::identity::{EntityKey, SessionEntitySlot};
use crate::replication::{
    DecodedRecordAction, RecordApplyOutcome, ScopeLifecycleCmd, StateBatchDecodeScratch,
    StateBatchSink, decode_compact_state_batch_datagram,
};
use crate::timeline::{ClockDilationController, CompletedTick, RttEstimator, Timestamp};
use crate::transport::{
    ClientTransport, ClientTransportEvent, DisconnectReason, FastAckMessage, Lane, OutboundMessage,
    PayloadLimits, PollBudget, PollOutcome, SendError, TransportCapabilities, TransportTelemetry,
};
use crate::wire_tags::WIRE_TAG_STATE_BATCH_COMPACT;
use crate::{BeforeFrame, CutAssembler, ScopeEpochTracker, ScopeId};

use super::baseline::{BaselineInsertOutcome, ClientBaselineRing};
use super::wire::{
    build_app_outbound_message, decode_scope_lifecycle_batch_into, decode_server_input_ack_body,
    encode_scope_ack_batch, encode_tagged_fast_ack,
};
use super::{
    ClientEventRef, ClientRoomConfig, ClientRoomEvent, DEFAULT_MAX_DATAGRAM_BYTES,
    MAX_CLIENT_INPUT_PAYLOAD_BYTES, MAX_INPUT_BUNDLE_ENTRIES, MAX_SCOPE_RECORDS_PER_MSG, PeerStage,
    SCOPE_ACK_RECORD_BYTES, SCOPE_BATCH_HEADER_BYTES, SERVER_INPUT_ACK_BYTES, WIRE_TAG_APP_MESSAGE,
    WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT_BUNDLE, WIRE_TAG_CLOCK_PING,
    WIRE_TAG_CLOCK_PONG, WIRE_TAG_SCOPE_LIFECYCLE, WIRE_TAG_SERVER_IN_GAME_ACK,
    WIRE_TAG_SERVER_INPUT_ACK, WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
};

/// Maximum early Lane 0 confirmation cut parts buffered while awaiting `WIRE_TAG_SERVER_IN_GAME_ACK`.
const MAX_EARLY_CUT_PARTS: usize = 64;
/// Maximum cumulative bytes of early confirmation cut parts buffered during `PeerStage::Entering`.
const MAX_EARLY_CUT_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy)]
struct Connection {
    capabilities: TransportCapabilities,
    limits: PayloadLimits,
}
enum ClientLifecycle {
    Offline,
    Loading(Connection),
    Entering {
        connection: Connection,
        early_app_messages: VecDeque<(Lane, crate::Payload)>,
        early_app_bytes: usize,
        early_cuts: VecDeque<crate::Payload>,
        early_cut_bytes: usize,
    },
    InGame(Connection),
    Closing,
}
impl ClientLifecycle {
    const fn connection(&self) -> Option<&Connection> {
        match self {
            Self::Loading(c) | Self::Entering { connection: c, .. } | Self::InGame(c) => Some(c),
            _ => None,
        }
    }
    fn connection_mut(&mut self) -> Option<&mut Connection> {
        match self {
            Self::Loading(c) | Self::Entering { connection: c, .. } | Self::InGame(c) => Some(c),
            _ => None,
        }
    }
}
/// Bounded client tombstone retention for despawned entities so long sessions stay O(1) bounded.
const MAX_DESPAWN_TOMBSTONES: usize = 1024;
/// Maximum deduplicated pending `BaselineMissing` recovery hints queued on `ClientRoom`.
const MAX_PENDING_BASELINE_MISSING: usize = 256;
/// Hard bound on queued unacknowledged `ScopeAck` entries under sustained backpressure (`TD-09`).
const MAX_PENDING_SCOPE_ACKS: usize = 4096;
/// Minimum retry backoff for unhealed Lane 0 `BaselineMissing` recovery requests (100 ms).
const MIN_BASELINE_RESYNC_RETRY_US: u64 = 100_000;
/// Maximum retry backoff for unhealed Lane 0 `BaselineMissing` recovery requests (1 s).
const MAX_BASELINE_RESYNC_RETRY_US: u64 = 1_000_000;
/// Maximum cross-lane early `AppMessage`s buffered while awaiting `WIRE_TAG_SERVER_IN_GAME_ACK`.
const MAX_EARLY_APP_MESSAGES: usize = 16;
/// Maximum cumulative bytes of early `AppMessage`s buffered during `PeerStage::Entering`.
const MAX_EARLY_APP_BYTES: usize = 512 * 1024;
/// Maximum unacknowledged client inputs retained in the sliding redundancy ring.
const MAX_RETAINED_CLIENT_INPUTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BaselineRecoveryState {
    next_send_at: Option<Timestamp>,
    retry_delay_us: u64,
    paused_for_mtu: bool,
}

use super::{
    DeliveryDependency, GameplayEvent, MAX_PENDING_GAMEPLAY_EVENT_BYTES,
    MAX_PENDING_GAMEPLAY_EVENTS,
};
use crate::{
    ExitReason, LifecycleStamp, PredictionKey, SpawnLayout, SpawnLayoutId, SpawnLayoutRegistry,
};
const GAMEPLAY_TTL_US: u64 = 10_000_000;
struct PendingReady {
    stamp: LifecycleStamp,
    layout: SpawnLayoutId,
    prediction_key: Option<PredictionKey>,
    missing: Vec<ComponentId>,
}
struct ClientEntityState {
    spawn_gen: u64,
    slot: Option<SessionEntitySlot>,
    pending_ready: Option<PendingReady>,
}
type Entities = BTreeMap<EntityKey, ClientEntityState>;
fn materialize(
    entities: &mut Entities,
    entity: EntityKey,
    component: ComponentId,
    tick: CompletedTick,
    out: &mut dyn FnMut(ClientEventRef<'static>),
) {
    if let Some(ent) = entities.get_mut(&entity)
        && let Some(p) = ent.pending_ready.as_mut()
        && tick >= p.stamp.effective_tick
        && let Some(pos) = p.missing.iter().position(|&c| c == component)
    {
        p.missing.swap_remove(pos);
        if p.missing.is_empty()
            && let Some(done) = ent.pending_ready.take()
        {
            out(ClientEventRef::EntityReady {
                entity,
                stamp: done.stamp,
                layout: Some(done.layout),
                prediction_key: done.prediction_key,
            });
        }
    }
}
#[derive(Clone, Copy)]
struct ComponentFence {
    stamp: LifecycleStamp,
    min_rev: Option<u64>,
}
impl ComponentFence {
    fn permits(self, rev: u64, tick: CompletedTick) -> bool {
        self.min_rev
            .is_some_and(|min| rev >= min && tick >= self.stamp.effective_tick)
    }
}
const MAX_EARLY_COMPONENTS: usize = 4096;
#[derive(Default)]
struct ClientComponentState {
    baseline: Option<ClientBaselineRing>,
    fence: Option<ComponentFence>,
}
type Components = BTreeMap<(EntityKey, ComponentId), ClientComponentState>;
#[derive(Default)]
struct ClientScopeIndex {
    gameplay: VecDeque<(Timestamp, GameplayEvent)>,
    gameplay_bytes: usize,
    scope_epochs: ScopeEpochTracker,
    confirmation_cuts: CutAssembler,
    // Evict oldest credits if Lane 4 stalls or the projection includes unscoped entities.
    early_components: super::BoundedTombstoneMap<
        (EntityKey, ComponentId),
        (ScopeId, CompletedTick, u64),
        MAX_EARLY_COMPONENTS,
    >,
    confirmed_ready: Vec<ClientEventRef<'static>>,
    /// Currently spawned entities with their active `spawn_gen`, slot, and layout readiness.
    entities: Entities,
    /// O(1) slot lookup table mapping 14-bit `SessionEntitySlot` -> `(gen, EntityKey, spawn_gen)`.
    slot_bindings: Vec<Option<(u8, EntityKey, u64)>>,
    max_despawn_gen: super::BoundedTombstoneMap<EntityKey, u64, MAX_DESPAWN_TOMBSTONES>,
    components: Components,
}
type PendingBaselineMissing = Vec<((EntityKey, ComponentId), BaselineRecoveryState)>;

fn remove_pending_missing(list: &mut PendingBaselineMissing, key: (EntityKey, ComponentId)) {
    if let Some(pos) = list.iter().position(|&(k, _)| k == key) {
        list.swap_remove(pos);
    }
}

#[derive(Default)]
struct ClientControlOutbox {
    component_acks: Vec<(ScopeId, u32)>,
    /// Coalesced per-entity reliable `ScopeAck` table dynamically chunked by `max_reliable_message`.
    pending_scope_acks: BTreeMap<EntityKey, (bool, u64)>,
    /// Retryable `BaselineMissing` recovery table retained with exponential backoff until healed.
    pending_baseline_missing: PendingBaselineMissing,
    scope_ack_chunk_scratch: Vec<(bool, EntityKey, u64)>,
    resync_sent_scratch: Vec<((EntityKey, ComponentId), u64)>,
}
impl ClientScopeIndex {
    fn bind_entity_slot(&mut self, entity: EntityKey, spawn_gen: u64, slot: SessionEntitySlot) {
        self.unbind_entity_slot(entity);
        let idx = usize::from(slot.slot());
        if idx >= self.slot_bindings.len() {
            self.slot_bindings.resize(idx + 1, None);
        }
        if let Some(entry) = self.slot_bindings.get_mut(idx) {
            if let Some((old_gen, old_entity, _)) = *entry
                && old_entity != entity
                && let Some(old_ent) = self.entities.get_mut(&old_entity)
                && old_ent
                    .slot
                    .is_some_and(|s| s.slot() == slot.slot() && s.generation() == old_gen)
            {
                old_ent.slot = None;
            }
            *entry = Some((slot.generation(), entity, spawn_gen));
        }
        if let Some(ent) = self.entities.get_mut(&entity) {
            ent.slot = Some(slot);
        }
    }

    fn unbind_entity_slot(&mut self, entity: EntityKey) {
        if let Some(old_slot) = self.entities.get_mut(&entity).and_then(|e| e.slot.take()) {
            self.clear_slot_binding(entity, old_slot);
        }
    }

    fn clear_slot_binding(&mut self, entity: EntityKey, old_slot: SessionEntitySlot) {
        let idx = usize::from(old_slot.slot());
        if let Some(entry) = self.slot_bindings.get_mut(idx)
            && matches!(*entry, Some((g, e, _)) if g == old_slot.generation() && e == entity)
        {
            *entry = None;
        }
    }

    fn record_despawn_tombstone(&mut self, entity: EntityKey, spawn_gen: u64) {
        if self
            .max_despawn_gen
            .get(&entity)
            .is_none_or(|&gen_id| spawn_gen > gen_id)
        {
            self.max_despawn_gen.insert(entity, spawn_gen);
        }
    }
}
impl ClientControlOutbox {
    fn can_record_pending_scope_ack(&self, entity: EntityKey) -> bool {
        self.pending_scope_acks.contains_key(&entity)
            || self.pending_scope_acks.len() < MAX_PENDING_SCOPE_ACKS
    }

    fn record_pending_scope_ack(
        &mut self,
        entity: EntityKey,
        is_spawn: bool,
        spawn_gen: u64,
    ) -> bool {
        if !self.pending_scope_acks.contains_key(&entity) {
            if self.pending_scope_acks.len() >= MAX_PENDING_SCOPE_ACKS {
                return false;
            }
            self.pending_scope_acks
                .insert(entity, (is_spawn, spawn_gen));
            return true;
        }
        let replace = match self.pending_scope_acks.get(&entity).copied() {
            Some((prev_is_spawn, prev_gen)) => {
                spawn_gen > prev_gen || (spawn_gen == prev_gen && prev_is_spawn && !is_spawn)
            }
            None => true,
        };
        if replace {
            self.pending_scope_acks
                .insert(entity, (is_spawn, spawn_gen));
        }
        true
    }
}
/// High-level Sans-IO single-session client room runtime pairing any [`ClientTransport`]
/// (including [`crate::InMemoryClientDriver`] for Listen-Server Host Player 0, WebTransport,
/// WebRTC, [`crate::FallbackTransportDriver`], or [`crate::SingleSessionClient`]) with
/// schema-checked `InGame` readiness, `spawn_gen`-verified revision-keyed local baseline history,
/// wakeup-scheduled `BaselineMissing` recovery, automatic Lane 0 `StateAck` replies, RTT/clock
/// controllers, visibility pass-through, and presentation handoff to [`crate::ClientPresentation`] /
/// [`crate::SampleHistory`].
pub struct ClientRoom<D: ClientTransport> {
    frame_time: Timestamp,
    layouts: SpawnLayoutRegistry,
    defer_cut_readiness: bool,
    driver: D,
    schemas: SchemaTable,
    config: ClientRoomConfig,
    lifecycle: ClientLifecycle,
    outbox: ClientControlOutbox,
    scope: ClientScopeIndex,
    timeline: ServerTimelineEstimate,
    last_fed_timeline_seq: u64,
    ack_feedback_seq: u64,
    // Measured target offset from the server anchor when no RTT estimate is available.
    arrival_lead_milli: Option<u32>,
    last_fed_ack_seq: u64,
    rtt: RttEstimator,
    clock: ClockDilationController,
    /// Bounded sliding ring of recent unacknowledged local inputs for Lane 0 redundancy bundling.
    pending_inputs: VecDeque<(CompletedTick, Vec<u8>)>,
    evicted_unacked_through: Option<CompletedTick>,
    /// Latest Mode B `WIRE_TAG_SERVER_INPUT_ACK` summary (`(contiguous_through, selective_bitmap)`).
    last_input_ack: Option<(Option<CompletedTick>, u64)>,
    /// Latest server-observed input arrival-lead clock error in milli-ticks (`> 0` = speed up).
    last_clock_error_milli: Option<i16>,
    transport_events_scratch: Vec<ClientTransportEvent>,
    decode_scratch: StateBatchDecodeScratch,
    missing_baselines_scratch: Vec<(EntityKey, ComponentId)>,
    scope_cmds_scratch: Vec<(ScopeLifecycleCmd, Option<SessionEntitySlot>)>,
}

impl<D: ClientTransport> ClientRoom<D> {
    /// Creates a new client room wrapping `driver` and `schemas`.
    #[must_use]
    pub fn new(driver: D, schemas: SchemaTable, config: ClientRoomConfig) -> Self {
        let max_words = schemas
            .schemas()
            .iter()
            .map(|s| s.word_count())
            .max()
            .unwrap_or(16);
        Self {
            frame_time: Timestamp::ZERO,
            driver,
            layouts: SpawnLayoutRegistry::new(),
            defer_cut_readiness: false,
            schemas,
            config,
            lifecycle: ClientLifecycle::Offline,
            outbox: Default::default(),
            scope: Default::default(),
            timeline: Default::default(),
            last_fed_timeline_seq: 0,
            ack_feedback_seq: 0,
            arrival_lead_milli: None,
            last_fed_ack_seq: 0,
            rtt: RttEstimator::default(),
            clock: ClockDilationController::new(config.clock).unwrap_or_default(),
            pending_inputs: VecDeque::new(),
            evicted_unacked_through: None,
            last_input_ack: None,
            last_clock_error_milli: None,
            transport_events_scratch: Vec::new(),
            decode_scratch: StateBatchDecodeScratch::with_capacity(max_words),
            missing_baselines_scratch: Vec::new(),
            scope_cmds_scratch: Vec::new(),
        }
    }

    fn disconnecting(&self) -> bool {
        matches!(self.lifecycle, ClientLifecycle::Closing)
    }
    /// Encodes and sends a typed message on its declared lane.
    pub fn send_typed_app_message<M: super::AppMessage>(
        &mut self,
        message: &M,
    ) -> Result<(), super::AppMessageError> {
        let bytes = super::encode_app(message)?;
        self.send_app_message(M::LANE, &bytes)
            .map_err(super::AppMessageError::Send)
    }
    fn reset_session_state(&mut self) {
        self.lifecycle = ClientLifecycle::Offline;
        self.scope.gameplay.clear();
        self.scope.gameplay_bytes = 0;
        self.outbox.component_acks.clear();
        self.scope.scope_epochs = ScopeEpochTracker::new();
        self.scope.confirmation_cuts.reset_for_reconnect();
        self.scope.early_components.clear();
        self.scope.confirmed_ready.clear();
        self.timeline = Default::default();
        self.last_fed_timeline_seq = 0;
        self.ack_feedback_seq = 0;
        self.arrival_lead_milli = None;
        self.last_fed_ack_seq = 0;
        self.scope.entities.clear();
        self.scope.slot_bindings.clear();
        self.scope.max_despawn_gen.clear();
        self.scope.components.clear();
        self.rtt = RttEstimator::default();
        self.clock = ClockDilationController::new(self.config.clock).unwrap_or_default();
        self.pending_inputs.clear();
        self.evicted_unacked_through = None;
        self.last_input_ack = None;
        self.last_clock_error_milli = None;
        self.outbox.pending_scope_acks.clear();
        self.outbox.pending_baseline_missing.clear();
    }

    /// Read-only access to the underlying [`ClientTransport`].
    #[inline]
    #[must_use]
    pub const fn driver(&self) -> &D {
        &self.driver
    }

    /// Mutable access to the underlying [`ClientTransport`].
    #[inline]
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Whether the underlying transport session is currently established (and not closing).
    #[inline]
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.lifecycle.connection().is_some()
    }

    /// Samples transport telemetry for the active connection.
    #[inline]
    #[must_use]
    pub fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        self.driver.telemetry(now)
    }

    /// Forwards page/window visibility transitions at monotonic host time `now` to the underlying
    /// [`ClientTransport`].
    #[inline]
    pub fn notify_visibility(&mut self, visible: bool, now: Timestamp) {
        self.driver.notify_visibility(visible, now);
    }

    /// Consumes any pending transport-level hard-resync request (e.g. after background tab throttling).
    #[inline]
    pub fn take_resync_needed(&mut self) -> bool {
        self.driver.take_resync_needed()
    }
    /// Negotiated transport capabilities, once connected.
    #[inline]
    #[must_use]
    pub const fn capabilities(&self) -> Option<TransportCapabilities> {
        match self.lifecycle.connection() {
            Some(c) => Some(c.capabilities),
            None => None,
        }
    }

    /// Current dynamic payload limits, once connected.
    #[inline]
    #[must_use]
    pub const fn payload_limits(&self) -> Option<PayloadLimits> {
        match self.lifecycle.connection() {
            Some(c) => Some(c.limits),
            None => None,
        }
    }

    /// Current local readiness stage (`Loading` -> `Entering` on `signal_in_game` -> `InGame` upon
    /// server confirmation).
    #[inline]
    #[must_use]
    pub const fn stage(&self) -> PeerStage {
        match self.lifecycle {
            ClientLifecycle::Entering { .. } => PeerStage::Entering,
            ClientLifecycle::InGame(_) => PeerStage::InGame,
            _ => PeerStage::Loading,
        }
    }

    /// Client's [`SchemaTable`].
    #[inline]
    #[must_use]
    pub const fn schemas(&self) -> &SchemaTable {
        &self.schemas
    }

    /// Latest server tick observed from state batches, input ACKs or clock pongs.
    #[inline]
    #[must_use]
    pub const fn last_server_tick(&self) -> Option<CompletedTick> {
        if self.timeline.sample_seq == 0 {
            None
        } else {
            Some(self.timeline.server_tick)
        }
    }

    /// Loop 1 RTT & jitter estimator fed by [`Self::send_clock_ping`].
    #[inline]
    #[must_use]
    pub const fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }

    /// Loop 2 bounded anti-oscillation clock dilation controller.
    #[inline]
    #[must_use]
    pub const fn clock_dilation(&self) -> &ClockDilationController {
        &self.clock
    }

    /// Mutable access to the Loop 2 clock dilation controller.
    #[inline]
    pub fn clock_dilation_mut(&mut self) -> &mut ClockDilationController {
        &mut self.clock
    }

    /// Returns whether `entity` is currently spawned in this client's scope.
    #[must_use]
    pub fn is_entity_spawned(&self, entity: EntityKey) -> bool {
        self.scope.entities.contains_key(&entity)
    }

    /// Total number of entities currently spawned on this client.
    #[inline]
    #[must_use]
    pub fn spawned_entity_count(&self) -> usize {
        self.scope.entities.len()
    }

    /// Reads the latest materialized quantized words for `(entity, component)`.
    #[must_use]
    pub fn latest_component_words(
        &self,
        entity: EntityKey,
        component: ComponentId,
    ) -> Option<&[u32]> {
        self.scope
            .components
            .get(&(entity, component))
            .and_then(|c| c.baseline.as_ref())
            .and_then(ClientBaselineRing::latest_words)
    }

    /// Reads materialized quantized words at an exact `rev` (e.g. matching
    /// [`ClientRoomEvent::ComponentUpdated::rev`] when multiple packets arrive in one poll).
    #[must_use]
    pub fn component_words_at_rev(
        &self,
        entity: EntityKey,
        component: ComponentId,
        rev: u64,
    ) -> Option<&[u32]> {
        self.scope
            .components
            .get(&(entity, component))
            .and_then(|c| c.baseline.as_ref())
            .and_then(|ring| ring.lookup_rev(rev))
    }

    /// Decodes a typed `#[derive(Replicate)]` / [`ReplicateShadow`] component bound via
    /// [`TypedComponent<T>`] from the exact historical `rev` materialized on this client.
    pub fn decode_replicated_at_rev<T: ReplicateShadow>(
        &self,
        entity: EntityKey,
        component: TypedComponent<T>,
        rev: u64,
    ) -> Result<Option<T>, DecodeError> {
        self.decode_at(entity, component, Some(rev))
    }

    /// Decodes a typed `#[derive(Replicate)]` / [`ReplicateShadow`] component bound via
    /// [`TypedComponent<T>`] from the latest materialized revision on this client.
    pub fn decode_latest_replicated<T: ReplicateShadow>(
        &self,
        entity: EntityKey,
        component: TypedComponent<T>,
    ) -> Result<Option<T>, DecodeError> {
        self.decode_at(entity, component, None)
    }

    fn decode_at<T: ReplicateShadow>(
        &self,
        entity: EntityKey,
        component: TypedComponent<T>,
        rev: Option<u64>,
    ) -> Result<Option<T>, DecodeError> {
        let id = component.id();
        let Some(ring) = self
            .scope
            .components
            .get(&(entity, id))
            .and_then(|c| c.baseline.as_ref())
        else {
            return Ok(None);
        };
        let Some(words) = (match rev {
            Some(n) => ring.lookup_rev(n),
            None => ring.latest_words(),
        }) else {
            return Ok(None);
        };
        let view = ring.view_at(rev).ok_or(DecodeError::SchemaMismatch)?;
        let schema = self.schemas.get(id).ok_or(DecodeError::SchemaMismatch)?;
        reelback_wire::ComponentProjection::from_schema(schema, view, words)
            .decode(component, schema)
            .map(Some)
    }

    /// Borrows the latest materialized [`reelback_wire::ComponentProjection`] for
    /// `(entity, component)`, bound to its registered schema fingerprint, if present.
    #[must_use]
    pub fn latest_projection(
        &self,
        entity: EntityKey,
        component: ComponentId,
    ) -> Option<reelback_wire::ComponentProjection<'_>> {
        let schema = self.schemas.get(component)?;
        let ring = self
            .scope
            .components
            .get(&(entity, component))?
            .baseline
            .as_ref()?;
        let words = ring.latest_words()?;
        let view = ring.view_at(None)?;
        Some(reelback_wire::ComponentProjection::from_schema(
            schema, view, words,
        ))
    }

    /// Borrows the materialized [`reelback_wire::ComponentProjection`] at `rev` for
    /// `(entity, component)`, bound to its registered schema fingerprint, if still retained in the
    /// client baseline ring.
    #[must_use]
    pub fn projection_at_rev(
        &self,
        entity: EntityKey,
        component: ComponentId,
        rev: u64,
    ) -> Option<reelback_wire::ComponentProjection<'_>> {
        let schema = self.schemas.get(component)?;
        let ring = self
            .scope
            .components
            .get(&(entity, component))?
            .baseline
            .as_ref()?;
        let words = ring.lookup_rev(rev)?;
        let view = ring.view_at(Some(rev))?;
        Some(reelback_wire::ComponentProjection::from_schema(
            schema, view, words,
        ))
    }
    /// Applies ONLY the fields visible under `view` from materialized revision `rev` onto `target`,
    /// preserving hidden fields unchanged (recommended for partial-view spectators receiving
    /// `ViewMask::PUBLIC` updates on structs containing `ViewMask::OWNER` fields).
    pub fn apply_replicated_at_rev<T: ReplicateShadow>(
        &self,
        entity: EntityKey,
        component: TypedComponent<T>,
        rev: u64,
        view: ViewMask,
        target: &mut T,
    ) -> Result<bool, DecodeError> {
        let Some(words) = self.component_words_at_rev(entity, component.id(), rev) else {
            return Ok(false);
        };
        let id = component.id();
        let schema = self.schemas.get(id).ok_or(DecodeError::SchemaMismatch)?;
        let available = self
            .scope
            .components
            .get(&(entity, id))
            .and_then(|c| c.baseline.as_ref())
            .and_then(|r| r.view_at(Some(rev)))
            .ok_or(DecodeError::SchemaMismatch)?;
        if schema.fields_for_view(view) & !schema.fields_for_view(available) != 0 {
            return Err(DecodeError::SchemaMismatch);
        }
        reelback_wire::ComponentProjection::from_schema(schema, view, words)
            .apply_with_schema(component, schema, target)?;
        Ok(true)
    }

    /// Returns the local prediction policy, including the match seed for session initialization.
    #[must_use]
    pub const fn prediction(&self) -> Option<&super::PredictionConfig> {
        self.config.prediction.as_ref()
    }

    /// Bounded lead from the server tick at receipt. Without pings the first
    /// pacing update with arrival feedback calibrates this offset.
    #[must_use]
    pub fn recommended_input_lead_ticks(&self, tick_duration_us: u64) -> u16 {
        let Some(dt) = NonZeroU64::new(tick_duration_us) else {
            return 1;
        };
        self.input_lead(dt).ticks
    }

    /// Convenience render-cursor base tick (`last_server_tick`) for feeding into
    /// [`crate::SnapshotInterpolationBuffer::sample`].
    #[inline]
    #[must_use]
    pub const fn recommended_render_tick(&self) -> Option<u64> {
        match self.last_server_tick() {
            Some(t) => Some(t.get()),
            None => None,
        }
    }

    /// Latest server Mode B input acknowledgment `(contiguous_through, selective_bitmap)`.
    #[inline]
    #[must_use]
    pub const fn last_input_ack(&self) -> Option<(Option<CompletedTick>, u64)> {
        self.last_input_ack
    }

    /// Latest server-measured input arrival-lead clock error in milli-ticks (`> 0` = client behind
    /// target → speed up; `< 0` = client ahead of target → slow down).
    #[inline]
    #[must_use]
    pub const fn last_clock_error_milli(&self) -> Option<i16> {
        self.last_clock_error_milli
    }

    /// Number of unacknowledged local inputs currently retained in the client redundancy ring.
    #[inline]
    #[must_use]
    pub fn pending_input_count(&self) -> usize {
        self.pending_inputs.len()
    }

    /// Returns the last authoritative clock anchor, once available.
    #[must_use]
    pub fn server_timeline(&self) -> Option<ServerTimelineEstimate> {
        (self.timeline.sample_seq != 0).then_some(self.timeline)
    }

    fn observe_server(&mut self, tick: CompletedTick, at: Timestamp) {
        if self.last_server_tick().is_some_and(|old| tick <= old) {
            return;
        }
        self.timeline.server_tick = tick;
        self.timeline.observed_at = self.timeline.observed_at.max(at);
        self.timeline.sample_seq = self.timeline.sample_seq.saturating_add(1);
    }

    // Keep the fractional budget for control. Only the input label rounds up.
    fn input_lead(&self, duration: NonZeroU64) -> InputLead {
        let dt = i128::from(duration.get());
        let future = match self.timeline.max_future_ticks {
            0 => 16,
            limit => u16::from(limit),
        };
        let limit = self
            .prediction()
            .map_or(16, |p| p.rollback.max_prediction)
            .min(future);
        let buffer = i128::from(self.timeline.target_buffer_ticks) * dt;
        let raw = match self.rtt.srtt_us() {
            Some(rtt) => {
                buffer
                    + i128::from(rtt)
                    + i128::from(self.rtt.jitter_us().unwrap_or_default()).min(2 * dt)
            }
            // Before the first measurement only the negotiated minimum is known.
            None => self
                .arrival_lead_milli
                .map_or(buffer, |lead| (i128::from(lead) * dt / 1000).max(buffer)),
        };
        let ceiling = i128::from(limit) * dt;
        let budget_us = raw.min(ceiling);
        InputLead {
            ticks: ((budget_us + dt - 1) / dt) as u16,
            budget_us,
            saturated: raw > ceiling,
        }
    }

    /// Consume a measured arrival error once. Between ACKs a fresh server anchor
    /// can drive feedforward control only when transit has actually been measured.
    pub fn update_input_pacing(
        &mut self,
        now: Timestamp,
        local_predicted_tick: CompletedTick,
        tick_duration_us: NonZeroU64,
    ) -> InputPacingAdvice {
        let dt = i128::from(tick_duration_us.get());
        let fresh_error = self
            .last_clock_error_milli
            .filter(|_| self.ack_feedback_seq > self.last_fed_ack_seq);
        if self.rtt.srtt_us().is_none()
            && let Some(error) = fresh_error
        {
            // The measured correction is relative to the client's live input label.
            // Translate it to the same server-relative offset as the RTT-based target.
            let offset = i128::from(local_predicted_tick.get())
                - i128::from(self.timeline.server_tick.get());
            let age = i128::from(now.saturating_sub(self.timeline.observed_at));
            self.arrival_lead_milli = Some(
                (offset * 1000 + i128::from(error) - age * 1000 / dt).clamp(0, i128::from(u32::MAX))
                    as u32,
            );
        }
        let lead = self.input_lead(tick_duration_us);
        let mut predicted_server_tick = local_predicted_tick;
        let mut target_input_tick = local_predicted_tick;
        let mut feedback_age_us = 0;
        let mut error_milli_ticks = 0;
        if let Some(anchor) = self.server_timeline() {
            feedback_age_us = now.saturating_sub(anchor.observed_at);
            let age = i128::from(feedback_age_us);
            let stamp = anchor.server_tick.get();
            // Without a ping the part of the measured lead beyond the server's
            // buffer estimates round-trip transit. Never feed this back as RTT.
            let transit = self
                .rtt
                .srtt_us()
                .map(|rtt| i128::from(rtt) / 2)
                .or_else(|| {
                    let buffer = u32::from(anchor.target_buffer_ticks) * 1000;
                    self.arrival_lead_milli
                        .map(|lead| i128::from(lead.saturating_sub(buffer)) * dt / 2000)
                });
            let elapsed =
                (transit.map_or(age, |us| age + us) / dt).min(i128::from(u64::MAX)) as u64;
            predicted_server_tick = CompletedTick(stamp.saturating_add(elapsed));
            target_input_tick = CompletedTick(
                stamp
                    .saturating_add(feedback_age_us / tick_duration_us)
                    .saturating_add(u64::from(lead.ticks)),
            );
            let offset = i128::from(stamp) - i128::from(local_predicted_tick.get());
            error_milli_ticks = (offset * 1000 + (age + lead.budget_us) * 1000 / dt)
                .clamp(i128::from(i32::MIN), i128::from(i32::MAX))
                as i32;
        }
        let source = if let Some(error) = fresh_error {
            self.last_fed_ack_seq = self.ack_feedback_seq;
            error_milli_ticks = i32::from(error);
            PacingSource::ServerInputAck
        } else if self.rtt.srtt_us().is_some()
            && self.timeline.sample_seq > self.last_fed_timeline_seq
        {
            PacingSource::TimelineEstimate
        } else {
            PacingSource::Held
        };
        if source != PacingSource::Held {
            self.last_fed_timeline_seq = self.timeline.sample_seq;
            // Keep the measured error visible, but never accelerate toward an unreachable lead.
            self.clock.update(if lead.saturated {
                error_milli_ticks.min(0)
            } else {
                error_milli_ticks
            });
        }
        InputPacingAdvice {
            predicted_server_tick,
            target_input_tick,
            saturated: lead.saturated,
            speed_permille: self.clock.speed_permille(),
            error_milli_ticks,
            feedback_age_us,
            source,
        }
    }

    /// Convenience pacing update at the last poll time. Zero duration holds speed.
    pub fn update_clock_dilation(
        &mut self,
        local_predicted_tick: u64,
        tick_duration_us: u64,
    ) -> u16 {
        let Some(dt) = NonZeroU64::new(tick_duration_us) else {
            return self.clock.speed_permille();
        };
        self.update_input_pacing(self.frame_time, CompletedTick(local_predicted_tick), dt)
            .speed_permille
    }

    /// Sends an opaque host application payload (reliable RPC on `Lane::ReliableOrdered`, bulk
    /// payload on `Lane::ReliableBulk`, or custom unreliable cue on `Lane::UnreliableFast`) to
    /// the server.
    ///
    /// Fails closed with [`SendError::NotConnected`] until server confirms [`PeerStage::InGame`]
    /// so cross-lane gameplay messages can never arrive while the server is still in `Loading`
    /// (`TD-09`).
    pub fn send_app_message(&mut self, lane: Lane, payload: &[u8]) -> Result<(), SendError> {
        if !self.is_connected() || self.stage() != PeerStage::InGame {
            return Err(SendError::NotConnected);
        }
        let msg = build_app_outbound_message(lane, payload);
        self.driver
            .try_send(msg, self.frame_time)
            .map_err(|r| r.error)
    }

    /// Evicts cached local baseline words for `(entity, component)` while preserving its revision
    /// high-watermark so delayed older `Full` packets can never roll back materialized state.
    #[cfg(test)]
    pub(crate) fn evict_local_baseline(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
    ) -> bool {
        self.scope
            .components
            .get_mut(&(entity, component))
            .and_then(|c| c.baseline.as_mut())
            .is_some_and(ClientBaselineRing::evict_words)
    }

    /// Proactively queues a retryable Lane 0 `FastAckMessage::BaselineMissing` recovery request
    /// (retried with bounded exponential backoff until healed or despawned).
    pub fn request_baseline_resync(&mut self, entity: EntityKey, component: ComponentId) -> bool {
        if self
            .scope
            .components
            .get(&(entity, component))
            .is_some_and(|c| c.fence.is_some_and(|f| f.min_rev.is_none()))
        {
            return false;
        }
        let initial_delay = self.initial_resync_retry_us();
        let key = (entity, component);
        if let Some((_, state)) = self
            .outbox
            .pending_baseline_missing
            .iter_mut()
            .find(|(k, _)| *k == key)
        {
            state.next_send_at = None;
            state.retry_delay_us = initial_delay;
            state.paused_for_mtu = false;
            return true;
        }
        if self.outbox.pending_baseline_missing.len() >= MAX_PENDING_BASELINE_MISSING {
            return false;
        }
        self.outbox.pending_baseline_missing.push((
            key,
            BaselineRecoveryState {
                next_send_at: None,
                retry_delay_us: initial_delay,
                paused_for_mtu: false,
            },
        ));
        true
    }

    fn initial_resync_retry_us(&self) -> u64 {
        self.rtt
            .srtt_us()
            .map_or(MIN_BASELINE_RESYNC_RETRY_US, |s| {
                s.saturating_mul(2).clamp(
                    MIN_BASELINE_RESYNC_RETRY_US,
                    MAX_BASELINE_RESYNC_RETRY_US / 2,
                )
            })
    }

    /// Signals that the client has loaded its level/assets and is ready to receive AOI spawns and
    /// state snapshots, transmitting the version-bound schema fingerprint on
    /// `Lane::ReliableOrdered` and entering [`PeerStage::Entering`] until the server replies with
    /// `WIRE_TAG_SERVER_IN_GAME_ACK` (promoting to [`PeerStage::InGame`] and emitting
    /// [`ClientRoomEvent::InGameConfirmed`]).
    ///
    /// Idempotent when already `Entering` or `InGame`.
    pub fn signal_in_game(&mut self) -> Result<(), SendError> {
        if !self.is_connected() {
            return Err(SendError::NotConnected);
        }
        if matches!(self.stage(), PeerStage::Entering | PeerStage::InGame) {
            return Ok(());
        }
        let fp = self.layouts.readiness_fingerprint(&self.schemas);
        let mut payload = Vec::with_capacity(33);
        payload.push(WIRE_TAG_CLIENT_IN_GAME);
        payload.extend_from_slice(&fp);
        self.driver
            .try_send(OutboundMessage::reliable_ordered(payload), self.frame_time)
            .map_err(|r| r.error)?;
        if let ClientLifecycle::Loading(connection) = self.lifecycle {
            self.lifecycle = ClientLifecycle::Entering {
                connection,
                early_app_messages: VecDeque::new(),
                early_app_bytes: 0,
                early_cuts: VecDeque::new(),
                early_cut_bytes: 0,
            };
        }
        Ok(())
    }

    /// Sends one tick-stamped opaque client input payload on `Lane::UnreliableFast`
    /// (`non-replaceable`, never dropped by `wss://` snapshot backpressure).
    ///
    /// Automatically packs up to `effective_input_redundancy(desired_input_redundancy)` recent
    /// unacknowledged inputs newest-first within the current path MTU (`WIRE_TAG_CLIENT_INPUT_BUNDLE`)
    /// on datagram transports, and clamps redundancy strictly to `1` on
    /// `ReliableFallback` transports (`ws://`/`wss://`, ADR-0003).
    ///
    /// Fails closed with [`SendError::NotConnected`] until server confirms [`PeerStage::InGame`]
    /// (`TD-09`). An unacknowledged tick can only be resent with identical bytes.
    pub fn send_input(
        &mut self,
        tick: CompletedTick,
        input_bytes: &[u8],
    ) -> Result<(), super::InputSubmitError> {
        if !self.is_connected() || self.stage() != PeerStage::InGame {
            return Err(SendError::NotConnected.into());
        }
        let existing = self.pending_inputs.iter().find(|(t, _)| *t == tick);
        if existing.is_some_and(|(_, bytes)| bytes != input_bytes)
            || (existing.is_none() && self.evicted_unacked_through.is_some_and(|t| tick <= t))
        {
            return Err(super::InputSubmitError::ConflictingInput(tick));
        }
        if input_bytes.len() > MAX_CLIENT_INPUT_PAYLOAD_BYTES {
            return Err(SendError::TooLarge {
                actual: input_bytes.len(),
                maximum: MAX_CLIENT_INPUT_PAYLOAD_BYTES,
            }
            .into());
        }
        let redundancy = self.capabilities().map_or(1usize, |caps| {
            usize::from(
                caps.effective_input_redundancy(self.config.desired_input_redundancy.max(1)),
            )
        });
        let mtu = self
            .payload_limits()
            .map_or(DEFAULT_MAX_DATAGRAM_BYTES, |l| l.max_unreliable_payload);

        // Reserve space for the submitted tick even when it falls outside the retained window.
        let mut used = 12 + input_bytes.len();
        let mut count = 1;
        for (_, data) in self
            .pending_inputs
            .iter()
            .rev()
            .filter(|(t, _)| *t != tick)
            .take(redundancy.min(MAX_INPUT_BUNDLE_ENTRIES).saturating_sub(1))
        {
            let next = used + 10 + data.len();
            if next > mtu {
                break;
            }
            used = next;
            count += 1;
        }
        let mut payload = Vec::with_capacity(used);
        payload.extend_from_slice(&[WIRE_TAG_CLIENT_INPUT_BUNDLE, count as u8]);
        let mut append = |t: CompletedTick, data: &[u8]| {
            payload.extend_from_slice(&t.get().to_le_bytes());
            payload.extend_from_slice(&(data.len() as u16).to_le_bytes());
            payload.extend_from_slice(data);
        };
        let mut submitted = false;
        for (t, data) in self
            .pending_inputs
            .iter()
            .rev()
            .filter(|(t, _)| *t != tick)
            .take(count - 1)
        {
            if !submitted && *t < tick {
                append(tick, input_bytes);
                submitted = true;
            }
            append(*t, data);
        }
        if !submitted {
            append(tick, input_bytes);
        }
        self.driver
            .try_send(OutboundMessage::fast_input(payload, None), self.frame_time)
            .map_err(|r| r.error)?;
        if existing.is_none() {
            let pos = self.pending_inputs.partition_point(|(t, _)| *t < tick);
            self.pending_inputs
                .insert(pos, (tick, input_bytes.to_vec()));
            if self.pending_inputs.len() > MAX_RETAINED_CLIENT_INPUTS
                && let Some((old, _)) = self.pending_inputs.pop_front()
            {
                self.evicted_unacked_through =
                    Some(self.evicted_unacked_through.map_or(old, |t| t.max(old)));
            }
        }
        Ok(())
    }

    /// Sends one Lane 0 clock ping carrying `now` microseconds to measure RTT and server tick.
    pub fn send_clock_ping(&mut self, now: Timestamp) -> Result<(), SendError> {
        if !self.is_connected() {
            return Err(SendError::NotConnected);
        }
        let mut payload = Vec::with_capacity(9);
        payload.push(WIRE_TAG_CLOCK_PING);
        payload.extend_from_slice(&now.as_micros().to_le_bytes());
        self.driver
            .try_send(OutboundMessage::fast_input(payload, None), now)
            .map_err(|r| r.error)
    }

    /// Polls the underlying transport, enforces single-session isolation, processes
    /// `InGameAck`/`ScopeLifecycle`/`StateBatch`/`ClockPong`/`AppMessage`, prioritizes
    /// `BaselineMissing` recovery before `StateAck`, merges recovery deadlines into
    /// [`PollOutcome::next_wakeup`], and flushes.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out_events: &mut Vec<ClientRoomEvent>,
    ) -> PollOutcome {
        self.poll_with(now, budget, |ev| out_events.push(ev.into_owned()))
    }
    /// Visits events synchronously before later packets can overwrite the borrowed words.
    pub fn poll_with(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        mut visit: impl for<'a> FnMut(ClientEventRef<'a>),
    ) -> PollOutcome {
        self.poll_inner(now, budget, &mut visit)
    }
    fn poll_inner(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out_events: &mut dyn FnMut(ClientEventRef<'_>),
    ) -> PollOutcome {
        self.frame_time = now;
        self.scope.confirmation_cuts.expire(now);
        self.drain_confirmed_ready(out_events);
        self.drain_gameplay(out_events);
        if !self.disconnecting() {
            let _ = self.flush_pending_scope_acks();
            let _ = self.flush_pending_baseline_missing(now, out_events);
        }

        let mut events = core::mem::take(&mut self.transport_events_scratch);
        events.clear();
        let mut outcome = self.driver.poll_client(now, &mut events, budget);

        for ev in events.drain(..) {
            match ev {
                ClientTransportEvent::Connected {
                    capabilities,
                    limits,
                } => {
                    if self.is_connected() || self.disconnecting() {
                        continue;
                    }
                    self.reset_session_state();
                    self.lifecycle = ClientLifecycle::Loading(Connection {
                        capabilities,
                        limits,
                    });
                    out_events(ClientEventRef::Connected { limits });
                }
                ClientTransportEvent::PayloadLimitsChanged { limits } => {
                    if let Some(c) = self.lifecycle.connection_mut() {
                        if limits.revision < c.limits.revision {
                            continue;
                        }
                        c.limits = limits;
                        if let Some(caps) = self.driver.capabilities() {
                            c.capabilities = caps;
                        }
                        if limits.max_unreliable_payload > 0 {
                            for (_, state) in &mut self.outbox.pending_baseline_missing {
                                if state.paused_for_mtu {
                                    state.paused_for_mtu = false;
                                    state.next_send_at = None;
                                }
                            }
                        }
                    }
                }
                ClientTransportEvent::Disconnected { reason } => {
                    self.reset_session_state();
                    out_events(ClientEventRef::Disconnected { reason });
                }
                ClientTransportEvent::Message {
                    lane,
                    received_at,
                    payload,
                } => {
                    if !self.is_connected() {
                        continue;
                    }
                    self.handle_inbound_message(received_at.min(now), lane, &payload, out_events);
                }
            }
        }
        self.transport_events_scratch = events;
        if !self.defer_cut_readiness {
            for cut in self
                .scope
                .confirmation_cuts
                .drain_notifications(&self.scope.scope_epochs)
            {
                out_events(ClientEventRef::ConfirmationCutReady(cut));
            }
        }

        let scope_retryable = self.is_connected() && self.flush_pending_scope_acks();
        let resync_retryable =
            self.is_connected() && self.flush_pending_baseline_missing(now, out_events);
        self.driver.flush(now);

        // Merge client-side retryable control/recovery work & earliest retry deadline into
        // `PollOutcome` so wakeup-driven event loops never stall (`TD-09`).
        if scope_retryable || resync_retryable {
            outcome.has_pending_work = true;
        }
        if self.is_connected() {
            if let Some(expiry) = self
                .scope
                .gameplay
                .iter()
                .map(|(at, _)| at.saturating_add_micros(GAMEPLAY_TTL_US))
                .min()
            {
                outcome.next_wakeup = Some(outcome.next_wakeup.map_or(expiry, |w| w.min(expiry)));
            }
            for (_, state) in &self.outbox.pending_baseline_missing {
                if state.paused_for_mtu {
                    continue;
                }
                match state.next_send_at {
                    Some(due) => {
                        outcome.next_wakeup = Some(match outcome.next_wakeup {
                            Some(cur) if cur < due => cur,
                            _ => due,
                        });
                    }
                    None => {
                        outcome.has_pending_work = true;
                    }
                }
            }
        }

        outcome
    }

    fn clear_entity_state(&mut self, entity: EntityKey) {
        self.scope.unbind_entity_slot(entity);
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));
        while let Some((&key, _)) = self.scope.components.range(range.clone()).next() {
            self.scope.components.remove(&key);
        }
        self.outbox
            .pending_baseline_missing
            .retain(|&((e, _), _)| e != entity);
    }

    /// Structural epochs received on the ordered lane.
    #[must_use]
    pub const fn scope_epochs(&self) -> &ScopeEpochTracker {
        &self.scope.scope_epochs
    }

    /// Per-scope pending and materialized confirmation frontiers.
    #[must_use]
    pub const fn cut_assembler(&self) -> &CutAssembler {
        &self.scope.confirmation_cuts
    }

    /// Register before readiness negotiation. All required schemas must exist.
    pub fn register_spawn_layout(&mut self, layout: SpawnLayout) -> bool {
        matches!(
            self.lifecycle,
            ClientLifecycle::Offline | ClientLifecycle::Loading(_)
        ) && layout
            .required_components
            .iter()
            .all(|c| self.schemas.get(*c).is_some())
            && self.layouts.register(layout)
    }
    /// Registers a versioned application/gameplay event contract into this room's canonical
    /// [`reelback_wire::ProtocolManifest`] before calling [`Self::signal_in_game`].
    pub fn register_manifest_event(
        &mut self,
        event: reelback_wire::ManifestEvent,
    ) -> Result<bool, reelback_wire::SchemaError> {
        if !matches!(
            self.lifecycle,
            ClientLifecycle::Offline | ClientLifecycle::Loading(_)
        ) {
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
    /// Low-level assembly access. Use [Self::confirm_cut_applied] for layout readiness.
    pub fn cut_assembler_mut(&mut self) -> &mut CutAssembler {
        &mut self.scope.confirmation_cuts
    }
    /// Number of messages blocked on structural progress.
    pub fn pending_gameplay_events(&self) -> usize {
        self.scope.gameplay.len()
    }
    fn obsolete(&self, event: &GameplayEvent) -> bool {
        let DeliveryDependency::AfterSpawn(e) = event.dependency else {
            return false;
        };
        event.spawn_gen != 0
            && (self
                .scope
                .max_despawn_gen
                .get(&e)
                .is_some_and(|&g| g >= event.spawn_gen)
                || self
                    .scope
                    .entities
                    .get(&e)
                    .is_some_and(|ent| ent.spawn_gen > event.spawn_gen))
    }
    fn satisfied(&self, event: &GameplayEvent) -> bool {
        self.stage() == PeerStage::InGame
            && match event.dependency {
                DeliveryDependency::Immediate => true,
                DeliveryDependency::AfterSpawn(e) => self
                    .scope
                    .entities
                    .get(&e)
                    .is_some_and(|ent| event.spawn_gen == 0 || ent.spawn_gen == event.spawn_gen),
                DeliveryDependency::AtStructuralEpoch { scope, epoch } => {
                    self.scope.scope_epochs.epoch(scope) >= epoch
                }
            }
    }
    fn drain_gameplay(&mut self, out: &mut dyn FnMut(ClientEventRef<'_>)) {
        for _ in 0..self.scope.gameplay.len() {
            if let Some((at, event)) = self.scope.gameplay.pop_front() {
                let expired =
                    self.frame_time.saturating_sub(at) >= GAMEPLAY_TTL_US || self.obsolete(&event);
                let ready = self.satisfied(&event);
                if expired || ready {
                    self.scope.gameplay_bytes -= event.payload.len();
                    if !expired {
                        out(ClientEventRef::GameplayEventReceived(event));
                    }
                } else {
                    self.scope.gameplay.push_back((at, event));
                }
            }
        }
    }
    fn gameplay(
        &mut self,
        at: Timestamp,
        event: GameplayEvent,
        out: &mut dyn FnMut(ClientEventRef<'_>),
    ) {
        if self.obsolete(&event) {
            return;
        }
        if self.satisfied(&event) {
            out(ClientEventRef::GameplayEventReceived(event));
            return;
        }
        let n = event.payload.len();
        if n > MAX_PENDING_GAMEPLAY_EVENT_BYTES
            || self.frame_time.saturating_sub(at) >= GAMEPLAY_TTL_US
        {
            return;
        }
        while self.scope.gameplay.len() >= MAX_PENDING_GAMEPLAY_EVENTS
            || self.scope.gameplay_bytes + n > MAX_PENDING_GAMEPLAY_EVENT_BYTES
        {
            if let Some((_, old)) = self.scope.gameplay.pop_front() {
                self.scope.gameplay_bytes -= old.payload.len();
            } else {
                return;
            }
        }
        self.scope.gameplay.push_back((at, event));
        self.scope.gameplay_bytes += n;
    }
    // Predicted hosts materialize cut entries only after the transaction commits.
    pub(super) fn defer_cut_readiness(&mut self) {
        self.defer_cut_readiness = true;
    }
    /// Confirm host application. Newly ready entities are delivered on the next poll.
    pub fn confirm_cut_applied(&mut self, token: super::CutToken) -> bool {
        let Some(entries) = self.scope.confirmation_cuts.take_confirmed(token) else {
            return false;
        };
        for entry in entries {
            let key = (entry.entity, entry.component);
            if self
                .scope
                .components
                .get(&key)
                .and_then(|c| c.fence)
                .is_some_and(|f| !f.permits(entry.record_rev, token.tick))
            {
                continue;
            }
            if !self.scope.entities.contains_key(&entry.entity) {
                let credits = &mut self.scope.early_components;
                let credit = (token.scope, token.tick, entry.record_rev);
                if credits.get(&key).is_none_or(|&(_, old_tick, old_rev)| {
                    (old_tick, old_rev) < (token.tick, entry.record_rev)
                }) {
                    credits.insert(key, credit);
                }
                continue;
            }
            materialize(
                &mut self.scope.entities,
                entry.entity,
                entry.component,
                token.tick,
                &mut |event| self.scope.confirmed_ready.push(event),
            );
        }
        true
    }
    /// Drop a rejected generation without publishing readiness.
    pub fn discard_cut(&mut self, token: super::CutToken) -> bool {
        self.scope.confirmation_cuts.discard_cut(token)
    }
    pub(super) fn drain_confirmed_ready(&mut self, out: &mut dyn FnMut(ClientEventRef<'_>)) {
        for event in self.scope.confirmed_ready.drain(..) {
            out(event);
        }
    }
    pub(super) fn invalidate_cut_readiness(&mut self, invalidated: &[(ScopeId, CompletedTick)]) {
        if invalidated.is_empty() {
            return;
        }
        self.scope
            .early_components
            .retain(|_, &(scope, tick, _)| !invalidated.contains(&(scope, tick)));
    }
    fn clear_early_components(&mut self, entity: EntityKey) {
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));
        self.scope.early_components.remove_range(range);
    }
    fn pending_layout(
        &self,
        entity: EntityKey,
        stamp: LifecycleStamp,
        layout: SpawnLayoutId,
        prediction_key: Option<PredictionKey>,
    ) -> Option<PendingReady> {
        let mut missing = self.layouts.get(layout)?.required_components.clone();
        missing.retain(|&component| {
            let key = (entity, component);
            !self
                .scope
                .early_components
                .get(&key)
                .is_some_and(|&(_, tick, rev)| {
                    tick >= stamp.effective_tick
                        && self
                            .scope
                            .components
                            .get(&key)
                            .and_then(|c| c.fence)
                            .is_none_or(|f| f.permits(rev, tick))
                })
        });
        (!missing.is_empty()).then_some(PendingReady {
            stamp,
            layout,
            prediction_key,
            missing,
        })
    }
    /// Drops the discarded branch's payloads and rewinds its confirmation frontiers.
    pub fn rewind_confirmation_cuts(&mut self, restore_frame: BeforeFrame) {
        self.scope.confirmation_cuts.rewind_to(restore_frame);
    }
    fn receive_cut(&mut self, now: Timestamp, payload: &[u8]) -> Result<(), DecodeError> {
        let mut budget = BudgetTracker::new(self.config.decode_budget);
        self.scope
            .confirmation_cuts
            .ingest_part(payload, &self.schemas, &mut budget, now)?;
        Ok(())
    }

    fn handle_inbound_message(
        &mut self,
        now: Timestamp,
        lane: Lane,
        payload: &crate::Payload,
        out_events: &mut dyn FnMut(ClientEventRef<'_>),
    ) {
        let Some((&tag, body)) = payload.split_first() else {
            return;
        };
        match (lane, tag) {
            (Lane::ReliableOrderedGameplay, super::WIRE_TAG_GAMEPLAY_EVENT)
                if self.stage() != PeerStage::Loading =>
            {
                if let Ok(event) = super::wire::decode_gameplay(payload) {
                    self.gameplay(now, event, out_events);
                }
            }
            (Lane::ReliableOrdered, super::WIRE_TAG_SCOPE_EPOCH) if payload.len() == 9 => {
                if self.stage() != PeerStage::InGame {
                    return;
                }
                let mut reader = reelback_wire::ByteReader::new(body);
                if let (Ok(scope), Ok(epoch)) = (reader.read_u32_le(), reader.read_u32_le()) {
                    let scope = ScopeId(scope);
                    self.scope.scope_epochs.advance_to(scope, epoch);
                    self.drain_gameplay(out_events);
                }
            }
            (Lane::UnreliableFast, super::WIRE_TAG_CONFIRMATION_CUT) => match self.stage() {
                PeerStage::Loading => {}
                PeerStage::Entering => {
                    let ClientLifecycle::Entering {
                        early_cuts,
                        early_cut_bytes,
                        ..
                    } = &mut self.lifecycle
                    else {
                        return;
                    };
                    let next_bytes = early_cut_bytes.saturating_add(payload.len());
                    if early_cuts.len() < MAX_EARLY_CUT_PARTS && next_bytes <= MAX_EARLY_CUT_BYTES {
                        *early_cut_bytes = next_bytes;
                        early_cuts.push_back(payload.clone());
                    }
                }
                PeerStage::InGame => {
                    let _ = self.receive_cut(self.frame_time, payload);
                }
            },
            (Lane::ReliableOrdered, WIRE_TAG_SERVER_IN_GAME_ACK) => {
                if self.stage() != PeerStage::Entering {
                    return;
                }
                let [
                    super::ROOM_PROTOCOL_VERSION,
                    target_buffer_ticks,
                    max_future_ticks @ 1..=255,
                ] = body
                else {
                    self.fail_closed(crate::TransportFaultKind::ProtocolMismatch);
                    return;
                };
                if let ClientLifecycle::Entering {
                    connection,
                    early_app_messages,
                    early_cuts,
                    ..
                } = &mut self.lifecycle
                {
                    self.timeline.target_buffer_ticks = *target_buffer_ticks;
                    self.timeline.max_future_ticks = *max_future_ticks;
                    let apps = core::mem::take(early_app_messages);
                    let cuts = core::mem::take(early_cuts);
                    self.lifecycle = ClientLifecycle::InGame(*connection);
                    out_events(ClientEventRef::InGameConfirmed);
                    for (lane, payload) in apps {
                        out_events(ClientEventRef::AppMessageReceived {
                            lane,
                            payload: &payload,
                        });
                    }
                    self.drain_gameplay(out_events);
                    for payload in cuts {
                        let _ = self.receive_cut(self.frame_time, &payload);
                    }
                }
            }
            (Lane::ReliableOrdered, WIRE_TAG_SCOPE_LIFECYCLE | super::WIRE_TAG_COMPONENT_EDIT) => {
                if self.stage() != PeerStage::InGame {
                    return;
                }

                let mut cmds = core::mem::take(&mut self.scope_cmds_scratch);
                let mut ack_overflow = false;
                let decoded = if tag == super::WIRE_TAG_COMPONENT_EDIT {
                    super::wire::decode_component_edit(payload, &mut cmds)
                } else {
                    decode_scope_lifecycle_batch_into(payload, &mut cmds)
                        .map(|()| (ScopeId::DEFAULT, 1))
                };
                if let Ok((domain, min_rev)) = decoded {
                    for (cmd, slot) in cmds.drain(..) {
                        let (entity, stamp) = cmd.identity();
                        let spawn_gen = stamp.spawn_gen;
                        if matches!(
                            cmd,
                            ScopeLifecycleCmd::Spawn { .. } | ScopeLifecycleCmd::Despawn { .. }
                        ) && !self.outbox.can_record_pending_scope_ack(entity)
                        {
                            ack_overflow = true;
                            break;
                        }
                        match cmd {
                            ScopeLifecycleCmd::Spawn {
                                view,
                                layout,
                                prediction_key,
                                ..
                            } => {
                                if layout.is_some_and(|id| self.layouts.get(id).is_none()) {
                                    self.fail_closed(crate::TransportFaultKind::ProtocolMismatch);
                                    break;
                                }
                                if self
                                    .scope
                                    .max_despawn_gen
                                    .get(&entity)
                                    .is_none_or(|&g| spawn_gen > g)
                                    && self
                                        .scope
                                        .entities
                                        .get(&entity)
                                        .is_none_or(|e| spawn_gen > e.spawn_gen)
                                {
                                    if let Some(prev_ent) = self.scope.entities.remove(&entity) {
                                        if let Some(old_slot) = prev_ent.slot {
                                            self.scope.clear_slot_binding(entity, old_slot);
                                        }
                                        self.scope
                                            .record_despawn_tombstone(entity, prev_ent.spawn_gen);
                                        self.clear_entity_state(entity);
                                        out_events(ClientEventRef::EntityDespawned {
                                            entity,
                                            stamp: LifecycleStamp {
                                                spawn_gen: prev_ent.spawn_gen,
                                                ..stamp
                                            },
                                            reason: ExitReason::Replaced,
                                        });
                                    }
                                    let pending_ready = layout.and_then(|id| {
                                        self.pending_layout(entity, stamp, id, prediction_key)
                                    });
                                    self.clear_early_components(entity);
                                    let emit_ready_now = pending_ready.is_none();
                                    self.scope.entities.insert(
                                        entity,
                                        ClientEntityState {
                                            spawn_gen,
                                            slot: None,
                                            pending_ready,
                                        },
                                    );
                                    if let Some(slot) = slot {
                                        self.scope.bind_entity_slot(entity, spawn_gen, slot);
                                    }
                                    out_events(ClientEventRef::EntitySpawned {
                                        entity,
                                        stamp,
                                        view,
                                        layout,
                                        prediction_key,
                                    });
                                    if emit_ready_now {
                                        out_events(ClientEventRef::EntityReady {
                                            entity,
                                            stamp,
                                            layout,
                                            prediction_key,
                                        });
                                    }
                                    self.drain_gameplay(out_events);
                                }
                                self.outbox
                                    .record_pending_scope_ack(entity, true, spawn_gen);
                            }
                            ScopeLifecycleCmd::Despawn { reason, .. } => {
                                self.scope.record_despawn_tombstone(entity, spawn_gen);
                                if self
                                    .scope
                                    .entities
                                    .get(&entity)
                                    .is_none_or(|e| e.spawn_gen <= spawn_gen)
                                {
                                    self.clear_early_components(entity);
                                    self.scope.gameplay.retain(|(_, ev)| {
                                        ev.dependency != DeliveryDependency::AfterSpawn(entity)
                                            || ev.spawn_gen > spawn_gen
                                    });
                                    self.scope.gameplay_bytes = self
                                        .scope
                                        .gameplay
                                        .iter()
                                        .map(|(_, ev)| ev.payload.len())
                                        .sum();
                                    if let Some(removed) = self.scope.entities.remove(&entity) {
                                        if let Some(old_slot) = removed.slot {
                                            self.scope.clear_slot_binding(entity, old_slot);
                                        }
                                        self.clear_entity_state(entity);
                                        out_events(ClientEventRef::EntityDespawned {
                                            entity,
                                            stamp,
                                            reason,
                                        });
                                    }
                                }
                                self.outbox
                                    .record_pending_scope_ack(entity, false, spawn_gen);
                            }
                            ScopeLifecycleCmd::InsertComponent { component, .. }
                            | ScopeLifecycleCmd::RemoveComponent { component, .. } => {
                                if self.schemas.get(component).is_none()
                                    || self.outbox.component_acks.len() >= MAX_PENDING_SCOPE_ACKS
                                        && self
                                            .outbox
                                            .component_acks
                                            .binary_search_by_key(&domain, |&(s, _)| s)
                                            .is_err()
                                {
                                    ack_overflow = true;
                                    break;
                                }
                                let key = (entity, component);
                                if self
                                    .scope
                                    .entities
                                    .get(&entity)
                                    .is_some_and(|e| e.spawn_gen == spawn_gen)
                                    && self
                                        .scope
                                        .components
                                        .get(&key)
                                        .and_then(|c| c.fence)
                                        .is_none_or(|f| {
                                            stamp.structural_epoch > f.stamp.structural_epoch
                                        })
                                {
                                    remove_pending_missing(
                                        &mut self.outbox.pending_baseline_missing,
                                        key,
                                    );
                                    let comp = self.scope.components.entry(key).or_default();
                                    comp.baseline = None;
                                    if let ScopeLifecycleCmd::InsertComponent { view, .. } = cmd {
                                        comp.fence = Some(ComponentFence {
                                            stamp,
                                            min_rev: Some(min_rev),
                                        });
                                        out_events(ClientEventRef::ComponentInserted {
                                            entity,
                                            stamp,
                                            component,
                                            view,
                                        });
                                    } else {
                                        comp.fence = Some(ComponentFence {
                                            stamp,
                                            min_rev: None,
                                        });
                                        if let Some(p) = self
                                            .scope
                                            .entities
                                            .get_mut(&entity)
                                            .and_then(|e| e.pending_ready.as_mut())
                                            && self.layouts.get(p.layout).is_some_and(|l| {
                                                l.required_components.contains(&component)
                                            })
                                            && !p.missing.contains(&component)
                                        {
                                            p.missing.push(component);
                                        }
                                        out_events(ClientEventRef::ComponentRemoved {
                                            entity,
                                            stamp,
                                            component,
                                        });
                                    }
                                }
                                self.scope
                                    .scope_epochs
                                    .advance_to(domain, stamp.structural_epoch);
                                let epoch = self.scope.scope_epochs.epoch(domain);
                                match self
                                    .outbox
                                    .component_acks
                                    .binary_search_by_key(&domain, |&(s, _)| s)
                                {
                                    Ok(i) => {
                                        if let Some(slot) = self.outbox.component_acks.get_mut(i) {
                                            slot.1 = epoch;
                                        }
                                    }
                                    Err(i) => self.outbox.component_acks.insert(i, (domain, epoch)),
                                }
                                self.drain_gameplay(out_events);
                            }
                        }
                    }
                }
                self.scope_cmds_scratch = cmds;
                if ack_overflow {
                    self.fail_closed(crate::TransportFaultKind::ControlEgressOverflow);
                }
            }
            (Lane::UnreliableLatest | Lane::UnreliableFast, WIRE_TAG_STATE_BATCH_COMPACT) => {
                let _ = self.handle_state_batch_datagram(now, payload, out_events);
            }
            (Lane::UnreliableFast, WIRE_TAG_SERVER_INPUT_ACK) => {
                if let Ok((contig, bitmap, clock_err, server_tick, seq)) =
                    decode_server_input_ack_body(body)
                {
                    self.apply_server_input_ack(contig, bitmap, clock_err, server_tick, seq, now);
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK) => {
                if payload.len() > self.config.decode_budget.max_packet_bytes {
                    return;
                }
                // Validate both frames before advancing the input or clock frontier.
                if let Some((ack, batch)) = body.split_at_checked(SERVER_INPUT_ACK_BYTES - 1)
                    && let Some(&WIRE_TAG_STATE_BATCH_COMPACT) = batch.first()
                    && let Ok((contig, bitmap, clock_err, server_tick, seq)) =
                        decode_server_input_ack_body(ack)
                    && self
                        .handle_state_batch_datagram(now, batch, out_events)
                        .is_ok()
                {
                    self.apply_server_input_ack(contig, bitmap, clock_err, server_tick, seq, now);
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_CLOCK_PONG) => {
                if payload.len() != 17 {
                    return;
                }
                let mut reader = reelback_wire::ByteReader::new(body);
                if let (Ok(sent_us), Ok(raw_tick)) = (reader.read_u64_le(), reader.read_u64_le()) {
                    if sent_us > now.as_micros() {
                        return;
                    }
                    let rtt_us = now.saturating_sub(Timestamp::from_micros(sent_us));
                    self.rtt.observe(rtt_us);
                    let server_tick = CompletedTick(raw_tick);
                    self.observe_server(server_tick, now);
                    out_events(ClientEventRef::ClockPongReceived {
                        rtt_us,
                        server_tick,
                    });
                }
            }
            (lane, WIRE_TAG_APP_MESSAGE) => {
                if let Some((_, body)) = payload.strip_prefix_byte() {
                    match self.stage() {
                        PeerStage::Loading => {}
                        PeerStage::Entering => {
                            let ClientLifecycle::Entering {
                                early_app_messages,
                                early_app_bytes,
                                ..
                            } = &mut self.lifecycle
                            else {
                                return;
                            };
                            let next_bytes = early_app_bytes.saturating_add(body.len());
                            if early_app_messages.len() >= MAX_EARLY_APP_MESSAGES
                                || next_bytes > MAX_EARLY_APP_BYTES
                            {
                                self.fail_closed(crate::TransportFaultKind::IngressOverflow);
                            } else {
                                *early_app_bytes = next_bytes;
                                early_app_messages.push_back((lane, body));
                            }
                        }
                        PeerStage::InGame => {
                            out_events(ClientEventRef::AppMessageReceived {
                                lane,
                                payload: &body,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_state_batch_datagram(
        &mut self,
        now: Timestamp,
        payload: &[u8],
        out_events: &mut dyn FnMut(ClientEventRef<'_>),
    ) -> Result<(), DecodeError> {
        let mut budget = BudgetTracker::new(self.config.decode_budget);
        self.missing_baselines_scratch.clear();
        let slot_bindings = &self.scope.slot_bindings;
        let mut sink = ClientBatchSink {
            schemas: &self.schemas,
            entities: &mut self.scope.entities,
            components: &mut self.scope.components,
            pending_baseline_missing: &mut self.outbox.pending_baseline_missing,
            missing: &mut self.missing_baselines_scratch,
            out_events,
        };
        let decoded = decode_compact_state_batch_datagram(
            &self.schemas,
            payload,
            &mut budget,
            &mut self.decode_scratch,
            |slot| {
                slot_bindings
                    .get(usize::from(slot.slot()))
                    .copied()
                    .flatten()
                    .and_then(|(g, entity, spawn_gen)| {
                        (g == slot.generation()).then_some((entity, spawn_gen))
                    })
            },
            &mut sink,
        );
        let (header, applied_mask) = decoded?;
        self.observe_server(header.tick, now);
        // Timers and outbound ACK timestamps use dispatch time, even on delayed polls.
        let now = self.frame_time;
        let initial_delay = self.initial_resync_retry_us();
        for idx in 0..self.missing_baselines_scratch.len() {
            if let Some(&key) = self.missing_baselines_scratch.get(idx)
                && !self
                    .outbox
                    .pending_baseline_missing
                    .iter()
                    .any(|&(k, _)| k == key)
                && self.outbox.pending_baseline_missing.len() < MAX_PENDING_BASELINE_MISSING
            {
                self.outbox.pending_baseline_missing.push((
                    key,
                    BaselineRecoveryState {
                        next_send_at: None,
                        retry_delay_us: initial_delay,
                        paused_for_mtu: false,
                    },
                ));
            }
        }
        let _ = self.flush_pending_baseline_missing(now, out_events);

        if applied_mask != 0
            && self.is_connected()
            && let Ok(ack_msg) = encode_tagged_fast_ack(FastAckMessage::StateAck {
                batch_id: header.batch_id,
                applied_mask,
            })
        {
            let _ = self.driver.try_send(ack_msg, now);
        }
        Ok(())
    }

    fn apply_server_input_ack(
        &mut self,
        contig: Option<CompletedTick>,
        bitmap: u64,
        clock_err: i16,
        server_tick: CompletedTick,
        feedback_seq: u64,
        now: Timestamp,
    ) {
        self.observe_server(server_tick, now);
        if feedback_seq > self.ack_feedback_seq {
            self.ack_feedback_seq = feedback_seq;
            self.last_clock_error_milli = Some(clock_err);
        }
        match self.last_input_ack {
            Some((old, _)) if old > contig => {}
            Some((old, bits)) if old == contig => {
                self.last_input_ack = Some((contig, bits | bitmap))
            }
            _ => self.last_input_ack = Some((contig, bitmap)),
        }
        let (eff_contig, eff_bitmap) = self.last_input_ack.unwrap_or((contig, bitmap));
        if eff_contig >= self.evicted_unacked_through {
            self.evicted_unacked_through = None;
        }
        let base = eff_contig.map_or(0, |c| c.get().saturating_add(1));
        self.pending_inputs.retain(|(t, _)| {
            if eff_contig.is_some_and(|c| *t <= c) {
                return false;
            }
            if let Some(delta) = t.get().checked_sub(base)
                && delta < 64
                && ((eff_bitmap >> delta) & 1) != 0
            {
                return false;
            }
            true
        });
    }

    fn fail_closed(&mut self, fault: crate::TransportFaultKind) {
        if self.is_connected() {
            self.lifecycle = ClientLifecycle::Closing;
            self.driver
                .disconnect(DisconnectReason::TransportFault(fault));
        }
    }

    /// Flushes queued `ScopeAck` batches, returning `true` only if retryable `WouldBlock` backlog
    /// remains.
    fn flush_pending_scope_acks(&mut self) -> bool {
        while self.is_connected()
            && let Some(&(scope, epoch)) = self.outbox.component_acks.first()
        {
            let mut bytes = alloc::vec![super::WIRE_TAG_COMPONENT_ACK];
            bytes.extend(scope.0.to_le_bytes());
            bytes.extend(epoch.to_le_bytes());
            if let Err(rej) = self
                .driver
                .try_send(OutboundMessage::reliable_ordered(bytes), self.frame_time)
            {
                if rej.error == SendError::WouldBlock {
                    return true;
                }
                self.fail_closed(crate::TransportFaultKind::ControlEgressOverflow);
                return false;
            }
            self.outbox.component_acks.remove(0);
        }
        if !self.is_connected() || self.outbox.pending_scope_acks.is_empty() {
            return false;
        }
        let reliable_limit = self
            .payload_limits()
            .map_or(PayloadLimits::default().max_reliable_message, |l| {
                l.max_reliable_message
            });
        let max_per_msg =
            reliable_limit.saturating_sub(SCOPE_BATCH_HEADER_BYTES) / SCOPE_ACK_RECORD_BYTES;
        let chunk_cap = max_per_msg.min(MAX_SCOPE_RECORDS_PER_MSG);
        if chunk_cap == 0 {
            return false;
        }

        let mut chunk = core::mem::take(&mut self.outbox.scope_ack_chunk_scratch);
        let mut retryable = false;
        while !self.outbox.pending_scope_acks.is_empty() {
            chunk.clear();
            for (&entity, &(is_spawn, spawn_gen)) in &self.outbox.pending_scope_acks {
                if chunk.len() >= chunk_cap {
                    break;
                }
                chunk.push((is_spawn, entity, spawn_gen));
            }
            let Ok(payload) = encode_scope_ack_batch(&chunk) else {
                break;
            };
            match self
                .driver
                .try_send(OutboundMessage::reliable_ordered(payload), self.frame_time)
            {
                Ok(()) => {
                    for &(_, entity, _) in &chunk {
                        self.outbox.pending_scope_acks.remove(&entity);
                    }
                }
                Err(rej) if rej.error == SendError::WouldBlock => {
                    retryable = true;
                    break;
                }
                Err(_) => break,
            }
        }
        self.outbox.scope_ack_chunk_scratch = chunk;
        retryable
    }

    /// Flushes due `BaselineMissing` recovery hints, returning `true` if retryable `WouldBlock`
    /// backpressure deferred remaining due hints.
    fn flush_pending_baseline_missing(
        &mut self,
        now: Timestamp,
        out_events: &mut dyn FnMut(ClientEventRef<'_>),
    ) -> bool {
        if !self.is_connected() || self.outbox.pending_baseline_missing.is_empty() {
            return false;
        }
        let mut sent_updates = core::mem::take(&mut self.outbox.resync_sent_scratch);
        sent_updates.clear();
        let mut retryable = false;
        let mut pause_for_mtu = false;
        for &((entity, component), state) in &self.outbox.pending_baseline_missing {
            if state.paused_for_mtu || state.next_send_at.is_some_and(|due| now < due) {
                continue;
            }
            let Ok(bm_msg) =
                encode_tagged_fast_ack(FastAckMessage::BaselineMissing { entity, component })
            else {
                continue;
            };
            match self.driver.try_send(bm_msg, now) {
                Ok(()) => {
                    sent_updates.push(((entity, component), state.retry_delay_us));
                    out_events(ClientEventRef::BaselineMissingSent { entity, component });
                }
                Err(rej) if rej.error == SendError::WouldBlock => {
                    retryable = true;
                    break;
                }
                Err(rej)
                    if matches!(
                        rej.error,
                        SendError::UnsupportedLane | SendError::TooLarge { .. }
                    ) =>
                {
                    pause_for_mtu = true;
                    break;
                }
                Err(_) => break,
            }
        }
        for (key, delay_us) in sent_updates.drain(..) {
            if let Some(ring) = self
                .scope
                .components
                .get_mut(&key)
                .and_then(|c| c.baseline.as_mut())
            {
                ring.on_resync_sent();
            }
            if let Some((_, state)) = self
                .outbox
                .pending_baseline_missing
                .iter_mut()
                .find(|(k, _)| *k == key)
            {
                state.next_send_at = Some(now.saturating_add_micros(delay_us));
                state.retry_delay_us = delay_us
                    .saturating_mul(2)
                    .clamp(MIN_BASELINE_RESYNC_RETRY_US, MAX_BASELINE_RESYNC_RETRY_US);
            }
        }
        if pause_for_mtu {
            for (_, state) in &mut self.outbox.pending_baseline_missing {
                state.paused_for_mtu = true;
                state.next_send_at = None;
            }
        }
        self.outbox.resync_sent_scratch = sent_updates;
        retryable
    }
}

struct ClientBatchSink<'a> {
    schemas: &'a SchemaTable,
    entities: &'a mut Entities,
    components: &'a mut Components,
    pending_baseline_missing: &'a mut PendingBaselineMissing,
    missing: &'a mut Vec<(EntityKey, ComponentId)>,
    out_events: &'a mut dyn FnMut(ClientEventRef<'_>),
}

impl ClientBatchSink<'_> {
    fn authorized(&self, r: &crate::DecodedRecord<'_>) -> bool {
        r.spawn_gen != 0
            && self
                .entities
                .get(&r.entity)
                .is_some_and(|e| e.spawn_gen == r.spawn_gen)
            && self
                .components
                .get(&(r.entity, r.component))
                .and_then(|c| c.fence)
                .is_none_or(|f| f.permits(r.record_rev, r.tick))
    }
}
impl StateBatchSink for ClientBatchSink<'_> {
    fn preflight_record(&self, r: &crate::DecodedRecord<'_>) -> crate::PreflightDecision {
        if !self.authorized(r) {
            return crate::PreflightDecision::Reject;
        }
        self.components
            .get(&(r.entity, r.component))
            .and_then(|c| c.baseline.as_ref())
            .map_or(crate::PreflightDecision::Ready, |b| b.preflight(r))
    }
    fn materialized_fields(&self, entity: EntityKey, component: ComponentId, rev: u64) -> u64 {
        self.components
            .get(&(entity, component))
            .and_then(|c| c.baseline.as_ref())
            .and_then(|b| b.materialized_view(rev))
            .and_then(|v| self.schemas.get(component).map(|s| s.fields_for_view(v)))
            .unwrap_or(0)
    }
    fn load_baseline(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        base_rev: u64,
        out_words: &mut Vec<u32>,
    ) -> bool {
        if let Some(ring) = self
            .components
            .get(&(entity, component))
            .and_then(|c| c.baseline.as_ref())
            && let Some(words) = ring.lookup_rev(base_rev)
        {
            out_words.clear();
            out_words.extend_from_slice(words);
            true
        } else {
            false
        }
    }

    fn on_record(&mut self, record: crate::DecodedRecord<'_>) -> RecordApplyOutcome {
        let crate::DecodedRecord {
            batch_id,
            entity,
            component,
            record_rev,
            view,
            tick,
            action,
            decoded_words,
            ..
        } = record;
        if !self.authorized(&record) {
            return RecordApplyOutcome::Rejected;
        }
        match action {
            DecodedRecordAction::Applied(encoding) => {
                let Some(schema) = self.schemas.get(component) else {
                    return RecordApplyOutcome::Rejected;
                };
                let ring = self
                    .components
                    .entry((entity, component))
                    .or_default()
                    .baseline
                    .get_or_insert_with(|| ClientBaselineRing::new(decoded_words.len()));
                match ring.insert(
                    schema,
                    batch_id,
                    record_rev,
                    view,
                    matches!(encoding, StateEncoding::Full),
                    decoded_words,
                ) {
                    BaselineInsertOutcome::Applied { emit_updated } => {
                        remove_pending_missing(self.pending_baseline_missing, (entity, component));
                        if emit_updated {
                            (self.out_events)(ClientEventRef::ComponentUpdated {
                                entity,
                                component,
                                rev: record_rev,
                                view,
                                tick,
                                encoding,
                                words: decoded_words,
                            });
                            materialize(self.entities, entity, component, tick, &mut |event| {
                                (self.out_events)(event)
                            });
                        }
                        RecordApplyOutcome::Applied
                    }
                    BaselineInsertOutcome::AlreadyMaterialized => {
                        if ring.latest_words().is_some() {
                            remove_pending_missing(
                                self.pending_baseline_missing,
                                (entity, component),
                            );
                        }
                        RecordApplyOutcome::AlreadyMaterialized
                    }
                    BaselineInsertOutcome::NeedsBaselineResync => {
                        self.missing.push((entity, component));
                        RecordApplyOutcome::Rejected
                    }
                    BaselineInsertOutcome::Rejected => RecordApplyOutcome::Rejected,
                }
            }
            DecodedRecordAction::MissingBaseline => {
                self.missing.push((entity, component));
                RecordApplyOutcome::Rejected
            }
        }
    }
}
