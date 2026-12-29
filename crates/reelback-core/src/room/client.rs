//! Sans-IO single-session `ClientRoom` runtime pairing any `TransportDriver` with
//! `Loading -> Entering -> InGame` server-confirmed readiness, `spawn_gen`-verified revision-keyed
//! baseline history, wakeup-scheduled `BaselineMissing` recovery, bounded `ScopeAck` flushing,
//! automatic Lane 0 `StateAck`, RTT/clock dilation, and `SnapshotInterpolationBuffer`.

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
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use reelback_wire::{
    BudgetTracker, ComponentId, DecodeError, ReplicateShadow, SchemaTable, StateEncoding,
    TypedComponent, ViewMask,
};

use crate::identity::{EntityKey, SessionEntitySlot, SessionId};
use crate::interp::{InterpOutput, SnapshotInterpolationBuffer};
use crate::replication::{
    DecodedRecordAction, RecordApplyOutcome, ScopeLifecycleCmd, StateBatchDecodeScratch,
    StateBatchSink, decode_compact_state_batch_datagram,
};
use crate::timeline::{ClockDilationController, CompletedTick, RttEstimator, Timestamp};
use crate::transport::{
    DisconnectReason, FastAckMessage, Lane, OutboundMessage, PayloadLimits, PollBudget,
    PollOutcome, SendError, TransportCapabilities, TransportDriver, TransportEvent,
};
use crate::wire_tags::WIRE_TAG_STATE_BATCH_COMPACT;
use crate::{BeforeFrame, ConfirmationCutTracker, ScopeEpochTracker, ScopeId};

use super::baseline::{BaselineInsertOutcome, ClientBaselineRing};
use super::wire::{
    build_app_outbound_message, decode_scope_lifecycle_batch_into, decode_server_input_ack_body,
    encode_scope_ack_batch, encode_tagged_fast_ack,
};
use super::{
    ClientEventRef, ClientRoomConfig, ClientRoomEvent, DEFAULT_MAX_DATAGRAM_BYTES,
    MAX_CLIENT_INPUT_PAYLOAD_BYTES, MAX_INPUT_BUNDLE_ENTRIES, MAX_SCOPE_RECORDS_PER_MSG, PeerStage,
    SCOPE_BATCH_HEADER_BYTES, SCOPE_DESPAWN_OR_ACK_RECORD_BYTES, SERVER_INPUT_ACK_BYTES,
    WIRE_TAG_APP_MESSAGE, WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT_BUNDLE,
    WIRE_TAG_CLOCK_PING, WIRE_TAG_CLOCK_PONG, WIRE_TAG_SCOPE_LIFECYCLE,
    WIRE_TAG_SERVER_IN_GAME_ACK, WIRE_TAG_SERVER_INPUT_ACK, WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
};

/// Maximum early Lane 0 confirmation cut parts buffered while awaiting `WIRE_TAG_SERVER_IN_GAME_ACK`.
const MAX_EARLY_CUT_PARTS: usize = 64;
/// Maximum cumulative bytes of early confirmation cut parts buffered during `PeerStage::Entering`.
const MAX_EARLY_CUT_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy)]
struct Connection {
    session: SessionId,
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
        early_cuts: VecDeque<Vec<u8>>,
        early_cut_bytes: usize,
    },
    InGame(Connection),
    Closing(SessionId),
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
/// Disconnect fault code raised if `pending_scope_acks` exceeds `MAX_PENDING_SCOPE_ACKS`.
const SCOPE_ACK_OVERFLOW_FAULT_CODE: u16 = 0x5341;
/// Minimum retry backoff for unhealed Lane 0 `BaselineMissing` recovery requests (100 ms).
const MIN_BASELINE_RESYNC_RETRY_US: u64 = 100_000;
/// Maximum retry backoff for unhealed Lane 0 `BaselineMissing` recovery requests (1 s).
const MAX_BASELINE_RESYNC_RETRY_US: u64 = 1_000_000;
/// Bounded tracking cap for extra rejected sessions on muxed `ClientRoom` drivers.
const MAX_REJECTED_SESSIONS: usize = 64;
/// Maximum cross-lane early `AppMessage`s buffered while awaiting `WIRE_TAG_SERVER_IN_GAME_ACK`.
const MAX_EARLY_APP_MESSAGES: usize = 16;
/// Maximum cumulative bytes of early `AppMessage`s buffered during `PeerStage::Entering`.
const MAX_EARLY_APP_BYTES: usize = 512 * 1024;
/// Disconnect fault code raised if early `AppMessage` buffering overflows during `Entering`.
const EARLY_APP_OVERFLOW_FAULT_CODE: u16 = 0x4150;
/// Maximum unacknowledged client inputs retained in the sliding redundancy ring.
const MAX_RETAINED_CLIENT_INPUTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BaselineRecoveryState {
    next_send_at: Option<Timestamp>,
    retry_delay_us: u64,
    paused_for_mtu: bool,
}

#[derive(Default)]
struct ClientScopeIndex {
    scope_epochs: ScopeEpochTracker,
    confirmation_cuts: ConfirmationCutTracker,
    /// Currently spawned entities mapped to their active per-peer `spawn_gen` (`P2-13`).
    spawned: BTreeMap<EntityKey, u64>,
    /// O(1) slot lookup table mapping 14-bit `SessionEntitySlot` -> `(gen, EntityKey, spawn_gen)`.
    slot_bindings: Vec<Option<(u8, EntityKey, u64)>>,
    /// Reverse map from `EntityKey` to its active `SessionEntitySlot` for O(log N) despawn cleanup.
    entity_slots: BTreeMap<EntityKey, SessionEntitySlot>,
    max_despawn_gen: super::BoundedTombstoneMap<EntityKey, u64, MAX_DESPAWN_TOMBSTONES>,
    baselines: BTreeMap<(EntityKey, ComponentId), ClientBaselineRing>,
}
#[derive(Default)]
struct ClientControlOutbox {
    /// Coalesced per-entity reliable `ScopeAck` table dynamically chunked by `max_reliable_message`.
    pending_scope_acks: BTreeMap<EntityKey, (bool, u64)>,
    /// Retryable `BaselineMissing` recovery table retained with exponential backoff until healed.
    pending_baseline_missing: BTreeMap<(EntityKey, ComponentId), BaselineRecoveryState>,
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
                && self
                    .entity_slots
                    .get(&old_entity)
                    .is_some_and(|s| s.slot() == slot.slot() && s.generation() == old_gen)
            {
                self.entity_slots.remove(&old_entity);
            }
            *entry = Some((slot.generation(), entity, spawn_gen));
        }
        self.entity_slots.insert(entity, slot);
    }

    fn unbind_entity_slot(&mut self, entity: EntityKey) {
        if let Some(old_slot) = self.entity_slots.remove(&entity) {
            let idx = usize::from(old_slot.slot());
            if let Some(entry) = self.slot_bindings.get_mut(idx)
                && matches!(*entry, Some((g, e, _)) if g == old_slot.generation() && e == entity)
            {
                *entry = None;
            }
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
/// High-level Sans-IO single-session client room runtime pairing any [`TransportDriver`]
/// (including [`crate::InMemoryClientDriver`] for Listen-Server Host Player 0, WebTransport,
/// WebRTC, or `SimNetwork`) with schema-checked `InGame` readiness, `spawn_gen`-verified
/// revision-keyed local baseline history, wakeup-scheduled `BaselineMissing` recovery, automatic
/// Lane 0 `StateAck` replies, RTT/clock controllers, and [`SnapshotInterpolationBuffer`] (M4.4).
pub struct ClientRoom<D: TransportDriver> {
    frame_time: Timestamp,
    driver: D,
    schemas: SchemaTable,
    config: ClientRoomConfig,
    lifecycle: ClientLifecycle,
    outbox: ClientControlOutbox,
    scope: ClientScopeIndex,
    rejected_sessions: BTreeSet<SessionId>,
    timeline: ServerTimelineEstimate,
    last_fed_timeline_seq: u64,
    ack_feedback_seq: u64,
    // Measured target offset from the server anchor when no RTT estimate is available.
    arrival_lead_milli: Option<u32>,
    last_fed_ack_seq: u64,
    interpolation: SnapshotInterpolationBuffer,
    rtt: RttEstimator,
    clock: ClockDilationController,
    render_clock: crate::InterpolationClock,
    /// Bounded sliding ring of recent unacknowledged local inputs for Lane 0 redundancy bundling.
    pending_inputs: VecDeque<(CompletedTick, Vec<u8>)>,
    evicted_unacked_through: Option<CompletedTick>,
    /// Latest Mode B `WIRE_TAG_SERVER_INPUT_ACK` summary (`(contiguous_through, selective_bitmap)`).
    last_input_ack: Option<(Option<CompletedTick>, u64)>,
    /// Latest server-observed input arrival-lead clock error in milli-ticks (`> 0` = speed up).
    last_clock_error_milli: Option<i16>,
    transport_events_scratch: Vec<TransportEvent>,
    decode_scratch: StateBatchDecodeScratch,
    missing_baselines_scratch: Vec<(EntityKey, ComponentId)>,
    scope_cmds_scratch: Vec<(ScopeLifecycleCmd, Option<SessionEntitySlot>)>,
}

impl<D: TransportDriver> ClientRoom<D> {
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
            schemas,
            config,
            lifecycle: ClientLifecycle::Offline,
            outbox: Default::default(),
            scope: Default::default(),
            rejected_sessions: BTreeSet::new(),
            timeline: Default::default(),
            last_fed_timeline_seq: 0,
            ack_feedback_seq: 0,
            arrival_lead_milli: None,
            last_fed_ack_seq: 0,
            interpolation: SnapshotInterpolationBuffer::new(config.interp),
            rtt: RttEstimator::default(),
            clock: ClockDilationController::new(config.clock).unwrap_or_default(),
            render_clock: crate::InterpolationClock::new(),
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
        matches!(self.lifecycle, ClientLifecycle::Closing(_))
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
        self.scope.scope_epochs = ScopeEpochTracker::new();
        self.scope.confirmation_cuts = ConfirmationCutTracker::new();
        self.timeline = Default::default();
        self.last_fed_timeline_seq = 0;
        self.ack_feedback_seq = 0;
        self.arrival_lead_milli = None;
        self.last_fed_ack_seq = 0;
        self.scope.spawned.clear();
        self.scope.slot_bindings.clear();
        self.scope.entity_slots.clear();
        self.scope.max_despawn_gen.clear();
        self.scope.baselines.clear();
        self.interpolation.clear();
        self.rtt = RttEstimator::default();
        self.clock = ClockDilationController::new(self.config.clock).unwrap_or_default();
        self.render_clock = crate::InterpolationClock::new();
        self.pending_inputs.clear();
        self.evicted_unacked_through = None;
        self.last_input_ack = None;
        self.last_clock_error_milli = None;
        self.outbox.pending_scope_acks.clear();
        self.outbox.pending_baseline_missing.clear();
    }

    /// Read-only access to the underlying [`TransportDriver`].
    #[inline]
    #[must_use]
    pub const fn driver(&self) -> &D {
        &self.driver
    }

    /// Mutable access to the underlying [`TransportDriver`].
    #[inline]
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Active client [`SessionId`], once connected.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> Option<SessionId> {
        match self.lifecycle.connection() {
            Some(c) => Some(c.session),
            None => {
                if let ClientLifecycle::Closing(id) = self.lifecycle {
                    Some(id)
                } else {
                    None
                }
            }
        }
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

    /// Remote entity presentation-space [`SnapshotInterpolationBuffer`].
    #[inline]
    #[must_use]
    pub const fn interpolation(&self) -> &SnapshotInterpolationBuffer {
        &self.interpolation
    }

    /// Mutable access to [`SnapshotInterpolationBuffer`].
    #[inline]
    pub fn interpolation_mut(&mut self) -> &mut SnapshotInterpolationBuffer {
        &mut self.interpolation
    }

    /// Samples available tracks in input order, reusing the caller's output allocation.
    pub fn sample_interpolated_batch(
        &self,
        entities: &[EntityKey],
        render_tick: u64,
        render_frac: f32,
        dt_secs: f32,
        out: &mut Vec<(EntityKey, InterpOutput)>,
    ) {
        out.clear();
        for &entity in entities {
            if let Some(sample) = self.interpolation.sample(
                entity,
                crate::RenderTime {
                    whole: CompletedTick(render_tick),
                    fraction: render_frac,
                },
                dt_secs,
            ) {
                out.push((entity, sample));
            }
        }
    }

    /// Returns whether `entity` is currently spawned in this client's scope.
    #[must_use]
    pub fn is_entity_spawned(&self, entity: EntityKey) -> bool {
        self.scope.spawned.contains_key(&entity)
    }

    /// Total number of entities currently spawned on this client.
    #[inline]
    #[must_use]
    pub fn spawned_entity_count(&self) -> usize {
        self.scope.spawned.len()
    }

    /// Reads the latest materialized quantized words for `(entity, component)`.
    #[must_use]
    pub fn latest_component_words(
        &self,
        entity: EntityKey,
        component: ComponentId,
    ) -> Option<&[u32]> {
        self.scope
            .baselines
            .get(&(entity, component))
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
            .baselines
            .get(&(entity, component))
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
        let Some(ring) = self.scope.baselines.get(&(entity, id)) else {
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
        super::ViewFilteredWords { id, view, words }
            .decode(component, schema)
            .map(Some)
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
            .baselines
            .get(&(entity, id))
            .and_then(|r| r.view_at(Some(rev)))
            .ok_or(DecodeError::SchemaMismatch)?;
        if schema.fields_for_view(view) & !schema.fields_for_view(available) != 0 {
            return Err(DecodeError::SchemaMismatch);
        }
        super::ViewFilteredWords { id, view, words }.apply(component, target)?;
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

    /// Fractional render cursor anchored by validated snapshots and clock replies.
    pub fn advance_render_time(
        &mut self,
        now: Timestamp,
        tick_duration_us: core::num::NonZeroU64,
    ) -> Option<crate::RenderTime> {
        self.render_clock.advance_render_time(now, tick_duration_us)
    }

    /// Convenience render-cursor base tick (`last_server_tick`) for feeding into
    /// [`SnapshotInterpolationBuffer::sample`].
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
        self.render_clock.observe(tick, self.timeline.observed_at);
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
        let session = self.session_id().ok_or(SendError::NotConnected)?;
        if self.disconnecting() || self.stage() != PeerStage::InGame {
            return Err(SendError::NotConnected);
        }
        let msg = build_app_outbound_message(lane, payload);
        self.driver
            .try_send(session, msg, self.frame_time)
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
            .baselines
            .get_mut(&(entity, component))
            .is_some_and(ClientBaselineRing::evict_words)
    }

    /// Proactively queues a retryable Lane 0 `FastAckMessage::BaselineMissing` recovery request
    /// (retried with bounded exponential backoff until healed or despawned).
    pub fn request_baseline_resync(&mut self, entity: EntityKey, component: ComponentId) -> bool {
        let initial_delay = self.initial_resync_retry_us();
        if let Some(state) = self
            .outbox
            .pending_baseline_missing
            .get_mut(&(entity, component))
        {
            state.next_send_at = None;
            state.retry_delay_us = initial_delay;
            state.paused_for_mtu = false;
            return true;
        }
        if self.outbox.pending_baseline_missing.len() >= MAX_PENDING_BASELINE_MISSING {
            return false;
        }
        self.outbox.pending_baseline_missing.insert(
            (entity, component),
            BaselineRecoveryState {
                next_send_at: None,
                retry_delay_us: initial_delay,
                paused_for_mtu: false,
            },
        );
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
        let session = self.session_id().ok_or(SendError::NotConnected)?;
        if self.disconnecting() {
            return Err(SendError::NotConnected);
        }
        if matches!(self.stage(), PeerStage::Entering | PeerStage::InGame) {
            return Ok(());
        }
        let fp = super::readiness_fingerprint(&self.schemas);
        let mut payload = Vec::with_capacity(33);
        payload.push(WIRE_TAG_CLIENT_IN_GAME);
        payload.extend_from_slice(&fp);
        self.driver
            .try_send(
                session,
                OutboundMessage::reliable_ordered(payload),
                self.frame_time,
            )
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
        let session = self.session_id().ok_or(SendError::NotConnected)?;
        if self.disconnecting() || self.stage() != PeerStage::InGame {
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
            .try_send(
                session,
                OutboundMessage::fast_input(payload, None),
                self.frame_time,
            )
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
        let session = self.session_id().ok_or(SendError::NotConnected)?;
        if self.disconnecting() {
            return Err(SendError::NotConnected);
        }
        let mut payload = Vec::with_capacity(9);
        payload.push(WIRE_TAG_CLOCK_PING);
        payload.extend_from_slice(&now.as_micros().to_le_bytes());
        self.driver
            .try_send(session, OutboundMessage::fast_input(payload, None), now)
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
        if !self.disconnecting() {
            let _ = self.flush_pending_scope_acks();
            let _ = self.flush_pending_baseline_missing(now, out_events);
        }

        let mut events = core::mem::take(&mut self.transport_events_scratch);
        events.clear();
        let mut outcome = self.driver.poll(now, &mut events, budget);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connected {
                    session,
                    capabilities,
                    limits,
                    ..
                } => {
                    if let Some(active) = self.session_id() {
                        if active == session {
                            continue;
                        }
                        if self.rejected_sessions.len() >= MAX_REJECTED_SESSIONS
                            && let Some(&oldest) = self.rejected_sessions.first()
                        {
                            self.rejected_sessions.remove(&oldest);
                        }
                        self.rejected_sessions.insert(session);
                        self.driver
                            .disconnect(session, DisconnectReason::LocalClose(0));
                        continue;
                    }
                    self.reset_session_state();
                    self.rejected_sessions.remove(&session);
                    self.lifecycle = ClientLifecycle::Loading(Connection {
                        session,
                        capabilities,
                        limits,
                    });
                    out_events(ClientEventRef::Connected { session, limits });
                }
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    if self.session_id() == Some(session) && !self.disconnecting() {
                        if let Some(c) = self.lifecycle.connection_mut() {
                            if limits.revision < c.limits.revision {
                                continue;
                            }
                            c.limits = limits;
                            if let Some(caps) = self.driver.capabilities(session) {
                                c.capabilities = caps;
                            }
                        }
                        if limits.max_unreliable_payload > 0 {
                            for state in self.outbox.pending_baseline_missing.values_mut() {
                                if state.paused_for_mtu {
                                    state.paused_for_mtu = false;
                                    state.next_send_at = None;
                                }
                            }
                        }
                    }
                }
                TransportEvent::Disconnected { session, reason } => {
                    if self.rejected_sessions.remove(&session) {
                        continue;
                    }
                    if self.session_id().is_some() && self.session_id() != Some(session) {
                        continue;
                    }
                    self.reset_session_state();
                    out_events(ClientEventRef::Disconnected { reason });
                }
                TransportEvent::Message(msg) => {
                    if self.session_id() != Some(msg.session) || self.disconnecting() {
                        continue;
                    }
                    self.handle_inbound_message(
                        msg.received_at.min(now),
                        msg.lane,
                        &msg.payload,
                        out_events,
                    );
                }
            }
        }
        self.transport_events_scratch = events;

        let scope_retryable = !self.disconnecting() && self.flush_pending_scope_acks();
        let resync_retryable =
            !self.disconnecting() && self.flush_pending_baseline_missing(now, out_events);
        self.driver.flush(now);

        // Merge client-side retryable control/recovery work & earliest retry deadline into
        // `PollOutcome` so wakeup-driven event loops never stall (`TD-09`).
        if scope_retryable || resync_retryable {
            outcome.has_pending_work = true;
        }
        if self.session_id().is_some() && !self.disconnecting() {
            for state in self.outbox.pending_baseline_missing.values() {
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
        while let Some((&key, _)) = self.scope.baselines.range(range.clone()).next() {
            self.scope.baselines.remove(&key);
        }
        while let Some((&key, _)) = self
            .outbox
            .pending_baseline_missing
            .range(range.clone())
            .next()
        {
            self.outbox.pending_baseline_missing.remove(&key);
        }
        self.interpolation.remove_entity(entity);
    }

    /// Structural epochs received on the ordered lane.
    #[must_use]
    pub const fn scope_epochs(&self) -> &ScopeEpochTracker {
        &self.scope.scope_epochs
    }

    /// Per-scope pending and materialized confirmation frontiers.
    #[must_use]
    pub const fn confirmation_cut_tracker(&self) -> &ConfirmationCutTracker {
        &self.scope.confirmation_cuts
    }

    /// Drops the discarded branch's payloads and rewinds its confirmation frontiers.
    pub fn rewind_confirmation_cuts(&mut self, restore_frame: BeforeFrame) {
        self.scope.confirmation_cuts.rewind_to(restore_frame);
    }
    fn receive_cut(
        &mut self,
        now: Timestamp,
        payload: &[u8],
        out: &mut dyn FnMut(ClientEventRef<'_>),
    ) -> Result<(), DecodeError> {
        let mut budget = BudgetTracker::new(self.config.decode_budget);
        let (part, generation) = super::cut::decode_header(payload, &mut budget)?;
        if let Some(cut) = self.scope.confirmation_cuts.receive(
            part,
            generation,
            now,
            &self.scope.scope_epochs,
            || super::cut::measure_entries(payload, &self.schemas),
            || super::cut::decode_entries(payload, &self.schemas, &mut budget),
        )? {
            out(ClientEventRef::ConfirmationCutReady(cut));
        }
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
            (Lane::ReliableOrdered, super::WIRE_TAG_SCOPE_EPOCH) if payload.len() == 9 => {
                if self.stage() != PeerStage::InGame {
                    return;
                }
                let mut reader = reelback_wire::ByteReader::new(body);
                if let (Ok(scope), Ok(epoch)) = (reader.read_u32_le(), reader.read_u32_le()) {
                    let scope = ScopeId(scope);
                    self.scope.scope_epochs.advance_to(scope, epoch);
                    if let Some(cut) = self
                        .scope
                        .confirmation_cuts
                        .try_materialize_scope(scope, &self.scope.scope_epochs)
                    {
                        out_events(ClientEventRef::ConfirmationCutReady(cut));
                    }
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
                        early_cuts.push_back(payload.to_vec());
                    }
                }
                PeerStage::InGame => {
                    let _ = self.receive_cut(self.frame_time, payload, out_events);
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
                    self.fail_closed(super::PROTOCOL_MISMATCH);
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
                    for payload in cuts {
                        let _ = self.receive_cut(self.frame_time, &payload, out_events);
                    }
                }
            }
            (Lane::ReliableOrdered, WIRE_TAG_SCOPE_LIFECYCLE) => {
                let mut cmds = core::mem::take(&mut self.scope_cmds_scratch);
                let mut ack_overflow = false;
                let ok = decode_scope_lifecycle_batch_into(payload, &mut cmds).is_ok();
                if ok {
                    for (cmd, slot) in cmds.drain(..) {
                        let cmd_entity = match cmd {
                            ScopeLifecycleCmd::Spawn { entity, .. }
                            | ScopeLifecycleCmd::Despawn { entity, .. } => entity,
                        };
                        // Check ScopeAck capacity BEFORE mutating local scope or emitting events
                        // so overflow fails closed cleanly without leaving unacknowledged state.
                        if !self.outbox.can_record_pending_scope_ack(cmd_entity) {
                            ack_overflow = true;
                            break;
                        }
                        match cmd {
                            ScopeLifecycleCmd::Spawn {
                                entity,
                                spawn_gen,
                                view,
                            } => {
                                let stale_despawn = self
                                    .scope
                                    .max_despawn_gen
                                    .get(&entity)
                                    .is_some_and(|&d| spawn_gen <= d);
                                let already_newer = self
                                    .scope
                                    .spawned
                                    .get(&entity)
                                    .is_some_and(|&cur_gen| spawn_gen < cur_gen);
                                if !stale_despawn && !already_newer {
                                    if let Some(&prev_gen) = self.scope.spawned.get(&entity) {
                                        if prev_gen < spawn_gen {
                                            self.scope.record_despawn_tombstone(entity, prev_gen);
                                            self.clear_entity_state(entity);
                                            out_events(ClientEventRef::EntityDespawned {
                                                entity,
                                                spawn_gen: prev_gen,
                                            });
                                            self.scope.spawned.insert(entity, spawn_gen);
                                            if let Some(s) = slot {
                                                self.scope.bind_entity_slot(entity, spawn_gen, s);
                                            }
                                            out_events(ClientEventRef::EntitySpawned {
                                                entity,
                                                spawn_gen,
                                                view,
                                            });
                                        }
                                    } else {
                                        self.scope.spawned.insert(entity, spawn_gen);
                                        if let Some(s) = slot {
                                            self.scope.bind_entity_slot(entity, spawn_gen, s);
                                        }
                                        out_events(ClientEventRef::EntitySpawned {
                                            entity,
                                            spawn_gen,
                                            view,
                                        });
                                    }
                                }
                                let _ = self
                                    .outbox
                                    .record_pending_scope_ack(entity, true, spawn_gen);
                            }
                            ScopeLifecycleCmd::Despawn { entity, spawn_gen } => {
                                self.scope.record_despawn_tombstone(entity, spawn_gen);
                                let should_remove = self
                                    .scope
                                    .spawned
                                    .get(&entity)
                                    .is_some_and(|&cur_gen| cur_gen <= spawn_gen);
                                if should_remove {
                                    self.scope.spawned.remove(&entity);
                                    self.clear_entity_state(entity);
                                    out_events(ClientEventRef::EntityDespawned {
                                        entity,
                                        spawn_gen,
                                    });
                                }
                                let _ = self
                                    .outbox
                                    .record_pending_scope_ack(entity, false, spawn_gen);
                            }
                        }
                    }
                }
                self.scope_cmds_scratch = cmds;
                if ack_overflow {
                    self.fail_closed(SCOPE_ACK_OVERFLOW_FAULT_CODE);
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
            (
                Lane::UnreliableLatest | Lane::UnreliableFast,
                WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
            ) => {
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
                                self.fail_closed(EARLY_APP_OVERFLOW_FAULT_CODE);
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
            spawned: &self.scope.spawned,
            baselines: &mut self.scope.baselines,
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
                && !self.outbox.pending_baseline_missing.contains_key(&key)
                && self.outbox.pending_baseline_missing.len() < MAX_PENDING_BASELINE_MISSING
            {
                self.outbox.pending_baseline_missing.insert(
                    key,
                    BaselineRecoveryState {
                        next_send_at: None,
                        retry_delay_us: initial_delay,
                        paused_for_mtu: false,
                    },
                );
            }
        }
        let _ = self.flush_pending_baseline_missing(now, out_events);

        if applied_mask != 0
            && let Some(session) = self.session_id()
            && let Ok(ack_msg) = encode_tagged_fast_ack(FastAckMessage::StateAck {
                batch_id: header.batch_id,
                applied_mask,
            })
        {
            let _ = self.driver.try_send(session, ack_msg, now);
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

    fn fail_closed(&mut self, fault_code: u16) {
        if let Some(session) = self.session_id() {
            self.lifecycle = ClientLifecycle::Closing(session);
        }
        if let Some(session) = self.session_id() {
            self.driver
                .disconnect(session, DisconnectReason::TransportFault(fault_code));
        }
    }

    /// Flushes queued `ScopeAck` batches, returning `true` only if retryable `WouldBlock` backlog
    /// remains.
    fn flush_pending_scope_acks(&mut self) -> bool {
        let Some(session) = self.session_id() else {
            return false;
        };
        if self.outbox.pending_scope_acks.is_empty() {
            return false;
        }
        let reliable_limit = self
            .payload_limits()
            .map_or(PayloadLimits::default().max_reliable_message, |l| {
                l.max_reliable_message
            });
        let max_per_msg = reliable_limit.saturating_sub(SCOPE_BATCH_HEADER_BYTES)
            / SCOPE_DESPAWN_OR_ACK_RECORD_BYTES;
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
            match self.driver.try_send(
                session,
                OutboundMessage::reliable_ordered(payload),
                self.frame_time,
            ) {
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
        let Some(session) = self.session_id() else {
            return false;
        };
        if self.outbox.pending_baseline_missing.is_empty() {
            return false;
        }
        let mut sent_updates = core::mem::take(&mut self.outbox.resync_sent_scratch);
        sent_updates.clear();
        let mut retryable = false;
        let mut pause_for_mtu = false;
        for (&(entity, component), state) in &self.outbox.pending_baseline_missing {
            if state.paused_for_mtu || state.next_send_at.is_some_and(|due| now < due) {
                continue;
            }
            let Ok(bm_msg) =
                encode_tagged_fast_ack(FastAckMessage::BaselineMissing { entity, component })
            else {
                continue;
            };
            match self.driver.try_send(session, bm_msg, now) {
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
            if let Some(ring) = self.scope.baselines.get_mut(&key) {
                ring.on_resync_sent();
            }
            if let Some(state) = self.outbox.pending_baseline_missing.get_mut(&key) {
                state.next_send_at = Some(now.saturating_add_micros(delay_us));
                state.retry_delay_us = delay_us
                    .saturating_mul(2)
                    .clamp(MIN_BASELINE_RESYNC_RETRY_US, MAX_BASELINE_RESYNC_RETRY_US);
            }
        }
        if pause_for_mtu {
            for state in self.outbox.pending_baseline_missing.values_mut() {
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
    spawned: &'a BTreeMap<EntityKey, u64>,
    baselines: &'a mut BTreeMap<(EntityKey, ComponentId), ClientBaselineRing>,
    pending_baseline_missing: &'a mut BTreeMap<(EntityKey, ComponentId), BaselineRecoveryState>,
    missing: &'a mut Vec<(EntityKey, ComponentId)>,
    out_events: &'a mut dyn FnMut(ClientEventRef<'_>),
}

impl StateBatchSink for ClientBatchSink<'_> {
    fn materialized_fields(&self, entity: EntityKey, component: ComponentId, rev: u64) -> u64 {
        self.baselines
            .get(&(entity, component))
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
        if let Some(ring) = self.baselines.get(&(entity, component))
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
            spawn_gen,
            component,
            record_rev,
            view,
            tick,
            action,
            decoded_words,
            ..
        } = record;
        let Some(&cur_spawn_gen) = self.spawned.get(&entity) else {
            return RecordApplyOutcome::Rejected;
        };
        if spawn_gen == 0 || cur_spawn_gen != spawn_gen {
            return RecordApplyOutcome::Rejected;
        }

        match action {
            DecodedRecordAction::Applied(encoding) => {
                let Some(schema) = self.schemas.get(component) else {
                    return RecordApplyOutcome::Rejected;
                };
                let ring = self
                    .baselines
                    .entry((entity, component))
                    .or_insert_with(|| ClientBaselineRing::new(decoded_words.len()));
                match ring.insert(
                    schema,
                    batch_id,
                    record_rev,
                    view,
                    matches!(encoding, StateEncoding::Full),
                    decoded_words,
                ) {
                    BaselineInsertOutcome::Applied { emit_updated } => {
                        self.pending_baseline_missing.remove(&(entity, component));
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
                        }
                        RecordApplyOutcome::Applied
                    }
                    BaselineInsertOutcome::AlreadyMaterialized => {
                        if ring.latest_words().is_some() {
                            self.pending_baseline_missing.remove(&(entity, component));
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
