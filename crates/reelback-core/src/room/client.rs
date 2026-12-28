//! Sans-IO single-session `ClientRoom` runtime pairing any `TransportDriver` with
//! `Loading -> Entering -> InGame` server-confirmed readiness, `spawn_gen`-verified revision-keyed
//! baseline history, wakeup-scheduled `BaselineMissing` recovery, bounded `ScopeAck` flushing,
//! automatic Lane 0 `StateAck`, RTT/clock dilation, and `SnapshotInterpolationBuffer`.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use reelback_wire::{
    BudgetTracker, ComponentId, DecodeError, ReplicateShadow, SchemaFingerprint, SchemaTable,
    StateEncoding, TypedComponent, ViewMask,
};

use crate::identity::{EntityKey, SessionEntitySlot, SessionId};
use crate::interp::{InterpOutput, SnapshotInterpolationBuffer};
use crate::priority::{
    DecodedRecordAction, RecordApplyOutcome, ScopeLifecycleCmd, StateBatchDecodeScratch,
    StateBatchSink, WIRE_TAG_STATE_BATCH, WIRE_TAG_STATE_BATCH_COMPACT,
    decode_compact_state_batch_datagram, decode_state_batch_datagram,
};
use crate::timeline::{ClockDilationController, CompletedTick, RttEstimator, Timestamp};
use crate::transport::{
    DisconnectReason, FastAckMessage, Lane, OutboundMessage, PayloadLimits, PollBudget,
    PollOutcome, SendError, TransportCapabilities, TransportDriver, TransportEvent,
};
use crate::{
    BeforeFrame, ConfirmationCut, ConfirmationCutEntry, ConfirmationCutTracker, ScopeEpochTracker,
    ScopeId,
};

use super::baseline::{BaselineInsertOutcome, ClientBaselineRing};
use super::wire::{
    build_app_outbound_message, decode_scope_lifecycle_batch_into, decode_server_input_ack_body,
    encode_scope_ack_batch, encode_tagged_fast_ack, read_u64_le,
};
use super::{
    ClientRoomConfig, ClientRoomEvent, DEFAULT_MAX_DATAGRAM_BYTES, MAX_CLIENT_INPUT_PAYLOAD_BYTES,
    MAX_INPUT_BUNDLE_ENTRIES, MAX_SCOPE_RECORDS_PER_MSG, PeerStage, SCOPE_BATCH_HEADER_BYTES,
    SCOPE_DESPAWN_OR_ACK_RECORD_BYTES, SERVER_INPUT_ACK_BYTES, WIRE_TAG_APP_MESSAGE,
    WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT, WIRE_TAG_CLIENT_INPUT_BUNDLE,
    WIRE_TAG_CLOCK_PING, WIRE_TAG_CLOCK_PONG, WIRE_TAG_SCOPE_LIFECYCLE,
    WIRE_TAG_SERVER_IN_GAME_ACK, WIRE_TAG_SERVER_INPUT_ACK, WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
};

const MAX_PENDING_CUT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum early Lane 0 confirmation cut parts buffered while awaiting `WIRE_TAG_SERVER_IN_GAME_ACK`.
const MAX_EARLY_CUT_PARTS: usize = 16;
/// Maximum cumulative bytes of early confirmation cut parts buffered during `PeerStage::Entering`.
const MAX_EARLY_CUT_BYTES: usize = 64 * 1024;

struct PendingCutBuffer {
    epoch: u32,
    cut_gen: u32,
    expected: u8,
    parts: BTreeMap<u8, Vec<ConfirmationCutEntry>>,
    bytes: usize,
}

#[inline]
fn cut_gen_cmp(a: u32, b: u32) -> core::cmp::Ordering {
    if a == b {
        core::cmp::Ordering::Equal
    } else if a.wrapping_sub(b) < (1u32 << 31) {
        core::cmp::Ordering::Greater
    } else {
        core::cmp::Ordering::Less
    }
}

enum ClientLifecycle {
    Offline,
    Active {
        session: SessionId,
        capabilities: TransportCapabilities,
        limits: PayloadLimits,
        stage: PeerStage,
    },
    Closing(SessionId),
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

/// High-level Sans-IO single-session client room runtime pairing any [`TransportDriver`]
/// (including [`crate::InMemoryClientDriver`] for Listen-Server Host Player 0, WebTransport,
/// WebRTC, or `SimNetwork`) with schema-checked `InGame` readiness, `spawn_gen`-verified
/// revision-keyed local baseline history, wakeup-scheduled `BaselineMissing` recovery, automatic
/// Lane 0 `StateAck` replies, RTT/clock controllers, and [`SnapshotInterpolationBuffer`] (M4.4).
pub struct ClientRoom<D: TransportDriver> {
    driver: D,
    schemas: SchemaTable,
    config: ClientRoomConfig,
    lifecycle: ClientLifecycle,
    scope_epochs: ScopeEpochTracker,
    confirmation_cuts: ConfirmationCutTracker,
    pending_cut_parts: BTreeMap<(ScopeId, CompletedTick), PendingCutBuffer>,
    pending_cut_bytes: usize,
    rejected_sessions: BTreeSet<SessionId>,
    /// Bounded FIFO buffering cross-lane (`ReliableBulk`/`UnreliableFast`) `AppMessage`s arriving
    /// during `PeerStage::Entering` ahead of `ReliableOrdered` `WIRE_TAG_SERVER_IN_GAME_ACK`.
    early_app_messages: VecDeque<(Lane, Vec<u8>)>,
    early_app_bytes: usize,
    /// Bounded FIFO buffering early Lane 0 confirmation cut parts arriving during
    /// `PeerStage::Entering` ahead of `WIRE_TAG_SERVER_IN_GAME_ACK`.
    early_cuts: VecDeque<Vec<u8>>,
    early_cut_bytes: usize,
    last_server_tick: Option<CompletedTick>,
    /// Currently spawned entities mapped to their active per-peer `spawn_gen` (`P2-13`).
    spawned: BTreeMap<EntityKey, u64>,
    /// O(1) slot lookup table mapping 14-bit `SessionEntitySlot` -> `(gen, EntityKey, spawn_gen)`.
    slot_bindings: Vec<Option<(u8, EntityKey, u64)>>,
    /// Reverse map from `EntityKey` to its active `SessionEntitySlot` for O(log N) despawn cleanup.
    entity_slots: BTreeMap<EntityKey, SessionEntitySlot>,
    max_despawn_gen: BTreeMap<EntityKey, u64>,
    despawn_order: VecDeque<(EntityKey, u64)>,
    baselines: BTreeMap<(EntityKey, ComponentId), ClientBaselineRing>,
    interpolation: SnapshotInterpolationBuffer,
    rtt: RttEstimator,
    clock: ClockDilationController,
    render_clock: crate::InterpolationClock,
    /// Bounded sliding ring of recent unacknowledged local inputs for Lane 0 redundancy bundling.
    pending_inputs: VecDeque<(CompletedTick, Vec<u8>)>,
    /// Latest Mode B `WIRE_TAG_SERVER_INPUT_ACK` summary (`(contiguous_through, selective_bitmap)`).
    last_input_ack: Option<(Option<CompletedTick>, u64)>,
    /// Latest server-observed input arrival-lead clock error in milli-ticks (`> 0` = speed up).
    last_clock_error_milli: Option<i16>,
    pending_clock_error_milli: Option<i16>,
    /// Coalesced per-entity reliable `ScopeAck` table dynamically chunked by `max_reliable_message`.
    pending_scope_acks: BTreeMap<EntityKey, (bool, u64)>,
    /// Retryable `BaselineMissing` recovery table retained with exponential backoff until healed.
    pending_baseline_missing: BTreeMap<(EntityKey, ComponentId), BaselineRecoveryState>,
    transport_events_scratch: Vec<TransportEvent>,
    decode_scratch: StateBatchDecodeScratch,
    missing_baselines_scratch: Vec<(EntityKey, ComponentId)>,
    scope_cmds_scratch: Vec<(ScopeLifecycleCmd, Option<SessionEntitySlot>)>,
    scope_ack_chunk_scratch: Vec<(bool, EntityKey, u64)>,
    resync_sent_scratch: Vec<((EntityKey, ComponentId), u64)>,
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
            driver,
            schemas,
            config,
            lifecycle: ClientLifecycle::Offline,
            scope_epochs: ScopeEpochTracker::new(),
            confirmation_cuts: ConfirmationCutTracker::new(),
            pending_cut_parts: BTreeMap::new(),
            pending_cut_bytes: 0,
            rejected_sessions: BTreeSet::new(),
            early_app_messages: VecDeque::new(),
            early_app_bytes: 0,
            early_cuts: VecDeque::new(),
            early_cut_bytes: 0,
            last_server_tick: None,
            spawned: BTreeMap::new(),
            slot_bindings: Vec::new(),
            entity_slots: BTreeMap::new(),
            max_despawn_gen: BTreeMap::new(),
            despawn_order: VecDeque::new(),
            baselines: BTreeMap::new(),
            interpolation: SnapshotInterpolationBuffer::new(config.interp),
            rtt: RttEstimator::default(),
            clock: config.clock,
            render_clock: crate::InterpolationClock::new(),
            pending_inputs: VecDeque::new(),
            last_input_ack: None,
            last_clock_error_milli: None,
            pending_clock_error_milli: None,
            pending_scope_acks: BTreeMap::new(),
            pending_baseline_missing: BTreeMap::new(),
            transport_events_scratch: Vec::new(),
            decode_scratch: StateBatchDecodeScratch::with_capacity(max_words),
            missing_baselines_scratch: Vec::new(),
            scope_cmds_scratch: Vec::new(),
            scope_ack_chunk_scratch: Vec::new(),
            resync_sent_scratch: Vec::new(),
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
        self.scope_epochs = ScopeEpochTracker::new();
        self.confirmation_cuts = ConfirmationCutTracker::new();
        self.pending_cut_parts.clear();
        self.pending_cut_bytes = 0;
        self.early_app_messages.clear();
        self.early_app_bytes = 0;
        self.early_cuts.clear();
        self.early_cut_bytes = 0;
        self.last_server_tick = None;
        self.spawned.clear();
        self.slot_bindings.clear();
        self.entity_slots.clear();
        self.max_despawn_gen.clear();
        self.despawn_order.clear();
        self.baselines.clear();
        self.interpolation.clear();
        self.rtt = RttEstimator::default();
        self.clock = self.config.clock;
        self.render_clock = crate::InterpolationClock::new();
        self.pending_inputs.clear();
        self.last_input_ack = None;
        self.last_clock_error_milli = None;
        self.pending_clock_error_milli = None;
        self.pending_scope_acks.clear();
        self.pending_baseline_missing.clear();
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
        match self.lifecycle {
            ClientLifecycle::Offline => None,
            ClientLifecycle::Closing(id) | ClientLifecycle::Active { session: id, .. } => Some(id),
        }
    }

    /// Negotiated transport capabilities, once connected.
    #[inline]
    #[must_use]
    pub const fn capabilities(&self) -> Option<TransportCapabilities> {
        if let ClientLifecycle::Active { capabilities, .. } = self.lifecycle {
            Some(capabilities)
        } else {
            None
        }
    }

    /// Current dynamic payload limits, once connected.
    #[inline]
    #[must_use]
    pub const fn payload_limits(&self) -> Option<PayloadLimits> {
        if let ClientLifecycle::Active { limits, .. } = self.lifecycle {
            Some(limits)
        } else {
            None
        }
    }

    /// Current local readiness stage (`Loading` -> `Entering` on `signal_in_game` -> `InGame` upon
    /// server confirmation).
    #[inline]
    #[must_use]
    pub const fn stage(&self) -> PeerStage {
        if let ClientLifecycle::Active { stage, .. } = self.lifecycle {
            stage
        } else {
            PeerStage::Loading
        }
    }

    /// Client's [`SchemaTable`].
    #[inline]
    #[must_use]
    pub const fn schemas(&self) -> &SchemaTable {
        &self.schemas
    }

    /// Latest server tick observed from state batches or clock pongs.
    #[inline]
    #[must_use]
    pub const fn last_server_tick(&self) -> Option<CompletedTick> {
        self.last_server_tick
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
            if let Some(sample) =
                self.interpolation
                    .sample_at(entity, render_tick, render_frac, dt_secs)
            {
                out.push((entity, sample));
            }
        }
    }

    /// Returns whether `entity` is currently spawned in this client's scope.
    #[must_use]
    pub fn is_entity_spawned(&self, entity: EntityKey) -> bool {
        self.spawned.contains_key(&entity)
    }

    /// Total number of entities currently spawned on this client.
    #[inline]
    #[must_use]
    pub fn spawned_entity_count(&self) -> usize {
        self.spawned.len()
    }

    /// Reads the latest materialized quantized words for `(entity, component)`.
    #[must_use]
    pub fn latest_component_words(
        &self,
        entity: EntityKey,
        component: ComponentId,
    ) -> Option<&[u32]> {
        self.baselines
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
        self.baselines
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
        let Some(words) = self.component_words_at_rev(entity, component.id(), rev) else {
            return Ok(None);
        };
        self.check_view(entity, component.id(), Some(rev), None)?;
        T::decode_shadow(words).map(Some)
    }

    /// Decodes a typed `#[derive(Replicate)]` / [`ReplicateShadow`] component bound via
    /// [`TypedComponent<T>`] from the latest materialized revision on this client.
    pub fn decode_latest_replicated<T: ReplicateShadow>(
        &self,
        entity: EntityKey,
        component: TypedComponent<T>,
    ) -> Result<Option<T>, DecodeError> {
        let Some(words) = self.latest_component_words(entity, component.id()) else {
            return Ok(None);
        };
        self.check_view(entity, component.id(), None, None)?;
        T::decode_shadow(words).map(Some)
    }
    fn check_view(
        &self,
        entity: EntityKey,
        id: ComponentId,
        rev: Option<u64>,
        requested: Option<ViewMask>,
    ) -> Result<(), DecodeError> {
        let schema = self.schemas.get(id).ok_or(DecodeError::SchemaMismatch)?;
        let available = self
            .baselines
            .get(&(entity, id))
            .and_then(|ring| ring.view_at(rev))
            .ok_or(DecodeError::SchemaMismatch)?;
        let fields = schema.fields_for_view(available);
        let covered = match requested {
            Some(view) => view.is_valid() && schema.fields_for_view(view) & !fields == 0,
            None => fields.count_ones() as usize == schema.fields().len(),
        };
        if !covered {
            return Err(DecodeError::SchemaMismatch);
        }
        Ok(())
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
        self.check_view(entity, component.id(), Some(rev), Some(view))?;
        target.apply_shadow_for_view(words, view)?;
        Ok(true)
    }

    /// Recommended prediction lead ahead of authoritative `last_server_tick` in fixed ticks
    /// (`ceil((srtt / 2 + jitter) / tick_duration_us)`, clamped to `1..=16`).
    #[must_use]
    pub fn recommended_input_lead_ticks(&self, tick_duration_us: u64) -> u16 {
        if tick_duration_us == 0 {
            return 1;
        }
        let half_rtt = self.rtt.srtt_us().unwrap_or(0) / 2;
        let jitter = self.rtt.jitter_us().unwrap_or(0);
        let lead_us = half_rtt.saturating_add(jitter);
        let ticks = lead_us.saturating_add(tick_duration_us - 1) / tick_duration_us;
        ticks.clamp(1, 16) as u16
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
    /// [`SnapshotInterpolationBuffer::sample_at`].
    #[inline]
    #[must_use]
    pub const fn recommended_render_tick(&self) -> Option<u64> {
        match self.last_server_tick {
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

    /// Consumes a fresh server-measured lead error once per advancing ACK, or falls back to `(last_server_tick + recommended_input_lead_ticks) -
    /// local_predicted_tick` into [`ClockDilationController`], returning the bounded speed
    /// multiplier in per-mille (`1000` = `1.000x`, `> 1000` = speed up, `< 1000` = slow down).
    pub fn update_clock_dilation(
        &mut self,
        local_predicted_tick: u64,
        tick_duration_us: u64,
    ) -> u16 {
        if let Some(server_err) = self.pending_clock_error_milli.take() {
            return self.clock.update(i32::from(server_err));
        }
        let Some(server_tick) = self.last_server_tick else {
            return self.clock.speed_permille();
        };
        let lead = u64::from(self.recommended_input_lead_ticks(tick_duration_us));
        let target_tick = server_tick.get().saturating_add(lead);
        let diff_ticks = i128::from(target_tick) - i128::from(local_predicted_tick);
        let err_milli = diff_ticks
            .saturating_mul(1000)
            .clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32;
        self.clock.update(err_milli)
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
        self.driver.try_send(session, msg).map_err(|r| r.error)
    }

    /// Evicts cached local baseline words for `(entity, component)` while preserving its revision
    /// high-watermark so delayed older `Full` packets can never roll back materialized state.
    pub fn evict_local_baseline(&mut self, entity: EntityKey, component: ComponentId) -> bool {
        self.baselines
            .get_mut(&(entity, component))
            .is_some_and(ClientBaselineRing::evict_words)
    }

    /// Proactively queues a retryable Lane 0 `FastAckMessage::BaselineMissing` recovery request
    /// (retried with bounded exponential backoff until healed or despawned).
    pub fn request_baseline_resync(&mut self, entity: EntityKey, component: ComponentId) -> bool {
        let initial_delay = self.initial_resync_retry_us();
        if let Some(state) = self.pending_baseline_missing.get_mut(&(entity, component)) {
            state.next_send_at = None;
            state.retry_delay_us = initial_delay;
            state.paused_for_mtu = false;
            return true;
        }
        if self.pending_baseline_missing.len() >= MAX_PENDING_BASELINE_MISSING {
            return false;
        }
        self.pending_baseline_missing.insert(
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
    /// state snapshots, transmitting the 32-byte BLAKE3 [`SchemaFingerprint`] on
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
        let fp: SchemaFingerprint = self.schemas.fingerprint();
        let mut payload = Vec::with_capacity(33);
        payload.push(WIRE_TAG_CLIENT_IN_GAME);
        payload.extend_from_slice(&fp.0);
        self.driver
            .try_send(session, OutboundMessage::reliable_ordered(payload))
            .map_err(|r| r.error)?;
        if let ClientLifecycle::Active { stage, .. } = &mut self.lifecycle {
            *stage = PeerStage::Entering;
        }
        Ok(())
    }

    /// Sends one tick-stamped opaque client input payload on `Lane::UnreliableFast`
    /// (`is_replaceable_snapshot = false`, never dropped by `wss://` snapshot backpressure).
    ///
    /// Automatically packs up to `effective_input_redundancy(desired_input_redundancy)` recent
    /// unacknowledged inputs newest-first within the current path MTU (`WIRE_TAG_CLIENT_INPUT_BUNDLE`)
    /// on datagram transports, and clamps redundancy strictly to `1` (`WIRE_TAG_CLIENT_INPUT`) on
    /// `ReliableFallback` transports (`ws://`/`wss://`, ADR-0003).
    ///
    /// Fails closed with [`SendError::NotConnected`] until server confirms [`PeerStage::InGame`]
    /// (`TD-09`).
    pub fn send_input(&mut self, tick: CompletedTick, input_bytes: &[u8]) -> Result<(), SendError> {
        let session = self.session_id().ok_or(SendError::NotConnected)?;
        if self.disconnecting() || self.stage() != PeerStage::InGame {
            return Err(SendError::NotConnected);
        }
        if input_bytes.len() > MAX_CLIENT_INPUT_PAYLOAD_BYTES {
            return Err(SendError::TooLarge {
                actual: input_bytes.len(),
                maximum: MAX_CLIENT_INPUT_PAYLOAD_BYTES,
            });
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
        if count == 1 {
            payload.push(WIRE_TAG_CLIENT_INPUT);
        } else {
            payload.extend_from_slice(&[WIRE_TAG_CLIENT_INPUT_BUNDLE, count as u8]);
        }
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
            .try_send(session, OutboundMessage::fast_input(payload, None))
            .map_err(|r| r.error)?;
        // Record into bounded sliding redundancy ring (replacing if same tick, trimming oldest).
        if let Some(pos) = self.pending_inputs.iter().position(|(t, _)| *t == tick) {
            if let Some(entry) = self.pending_inputs.get_mut(pos) {
                entry.1.clear();
                entry.1.extend_from_slice(input_bytes);
            }
        } else {
            let pos = self.pending_inputs.partition_point(|(t, _)| *t < tick);
            self.pending_inputs
                .insert(pos, (tick, input_bytes.to_vec()));
            if self.pending_inputs.len() > MAX_RETAINED_CLIENT_INPUTS {
                self.pending_inputs.pop_front();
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
            .try_send(session, OutboundMessage::fast_input(payload, None))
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
        self.poll_inner(now, budget, out_events)
    }
    /// Visits events synchronously before later packets can overwrite the borrowed words.
    pub fn poll_with(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        visit: impl for<'a> FnMut(ClientEventRef<'a>),
    ) -> PollOutcome {
        self.poll_inner(now, budget, &mut Visitor(visit))
    }
    fn poll_inner(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out_events: &mut dyn ClientEvents,
    ) -> PollOutcome {
        if !self.disconnecting() {
            let _ = self.flush_pending_scope_acks();
            let _ = self.flush_pending_baseline_missing(now, out_events);
        }

        let mut events = core::mem::take(&mut self.transport_events_scratch);
        events.clear();
        let mut outcome = self.driver.poll(now, &mut events, budget);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connecting { .. } => {}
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
                    self.lifecycle = ClientLifecycle::Active {
                        session,
                        capabilities,
                        limits,
                        stage: PeerStage::Loading,
                    };
                    out_events.push(ClientRoomEvent::Connected { session, limits });
                }
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    if self.session_id() == Some(session) && !self.disconnecting() {
                        if let ClientLifecycle::Active {
                            limits: current,
                            capabilities,
                            ..
                        } = &mut self.lifecycle
                        {
                            *current = limits;
                            if let Some(caps) = self.driver.capabilities(session) {
                                *capabilities = caps;
                            }
                        }
                        if limits.max_unreliable_payload > 0 {
                            for state in self.pending_baseline_missing.values_mut() {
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
                    out_events.push(ClientRoomEvent::Disconnected { reason });
                }
                TransportEvent::Message(msg) => {
                    if self.session_id() != Some(msg.session) || self.disconnecting() {
                        continue;
                    }
                    self.handle_inbound_message(now, msg.lane, &msg.payload, out_events);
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
            for state in self.pending_baseline_missing.values() {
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
        self.unbind_entity_slot(entity);
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));
        let base_keys: Vec<(EntityKey, ComponentId)> = self
            .baselines
            .range(range.clone())
            .map(|(&k, _)| k)
            .collect();
        for k in base_keys {
            self.baselines.remove(&k);
        }
        let resync_keys: Vec<(EntityKey, ComponentId)> = self
            .pending_baseline_missing
            .range(range)
            .map(|(&k, _)| k)
            .collect();
        for k in resync_keys {
            self.pending_baseline_missing.remove(&k);
        }
        self.interpolation.remove_entity(entity);
    }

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

    /// Structural epochs received on the ordered lane.
    #[must_use]
    pub const fn scope_epochs(&self) -> &ScopeEpochTracker {
        &self.scope_epochs
    }

    /// Per-scope pending and materialized confirmation frontiers.
    #[must_use]
    pub const fn confirmation_cut_tracker(&self) -> &ConfirmationCutTracker {
        &self.confirmation_cuts
    }

    /// Drops the discarded branch's payloads and rewinds its confirmation frontiers.
    pub fn rewind_confirmation_cuts(&mut self, restore_frame: BeforeFrame) {
        self.confirmation_cuts.rewind_to(restore_frame);
        self.pending_cut_parts
            .retain(|&(_, tick), _| tick.get() < restore_frame.get());
        self.pending_cut_bytes = self.pending_cut_parts.values().map(|b| b.bytes).sum();
    }

    fn receive_cut(
        &mut self,
        payload: &[u8],
        out: &mut dyn ClientEvents,
    ) -> Result<(), DecodeError> {
        let mut budget = BudgetTracker::new(self.config.decode_budget);
        let (part, cut_gen) = super::cut::decode_header(payload, &mut budget)?;
        let key = (part.scope, part.tick);
        if self
            .confirmation_cuts
            .materialized_tick(part.scope)
            .is_some_and(|m| part.tick <= m)
        {
            return Ok(());
        }
        let mut supersede_bytes = None;
        if let Some(buffer) = self.pending_cut_parts.get(&key) {
            match cut_gen_cmp(cut_gen, buffer.cut_gen) {
                core::cmp::Ordering::Less => return Ok(()),
                core::cmp::Ordering::Equal => {
                    if buffer.expected != part.expected_parts
                        || buffer.epoch != part.required_structural_epoch
                    {
                        return Err(DecodeError::ValueOutOfRange);
                    }
                    if buffer.parts.contains_key(&part.part_index) {
                        return Ok(());
                    }
                }
                core::cmp::Ordering::Greater => {
                    supersede_bytes = Some(buffer.bytes);
                }
            }
        }
        let effective_used = self
            .pending_cut_bytes
            .saturating_sub(supersede_bytes.unwrap_or(0));
        let (entries, bytes) = super::cut::decode_entries(
            payload,
            &self.schemas,
            &mut budget,
            MAX_PENDING_CUT_BYTES.saturating_sub(effective_used),
        )?;
        if supersede_bytes.is_some() {
            if let Some(old) = self.pending_cut_parts.remove(&key) {
                self.pending_cut_bytes = self.pending_cut_bytes.saturating_sub(old.bytes);
            }
            self.confirmation_cuts.clear_pending(part.scope, part.tick);
        }
        let ready = self.confirmation_cuts.record_part(part, &self.scope_epochs);
        // The tracker can reject an old tick when the per-scope window is full.
        if ready != Some(part.tick) && !self.confirmation_cuts.is_pending(&key) {
            return Ok(());
        }
        let buffer = self
            .pending_cut_parts
            .entry(key)
            .or_insert_with(|| PendingCutBuffer {
                epoch: part.required_structural_epoch,
                cut_gen,
                expected: part.expected_parts,
                parts: BTreeMap::new(),
                bytes: 0,
            });
        buffer.parts.insert(part.part_index, entries);
        buffer.bytes += bytes;
        self.pending_cut_bytes += bytes;
        self.finish_cut(part.scope, ready, out);
        Ok(())
    }

    fn finish_cut(
        &mut self,
        scope: ScopeId,
        ready: Option<CompletedTick>,
        out: &mut dyn ClientEvents,
    ) {
        // Only this scope can change. Mirror both window eviction and materialization.
        let obsolete: Vec<_> = self
            .pending_cut_parts
            .range((scope, CompletedTick(0))..=(scope, CompletedTick(u64::MAX)))
            .filter_map(|(key, _)| (!self.confirmation_cuts.is_pending(key)).then_some(*key))
            .collect();
        for key in obsolete {
            let Some(buffer) = self.pending_cut_parts.remove(&key) else {
                continue;
            };
            self.pending_cut_bytes -= buffer.bytes;
            if Some(key.1) == ready {
                out.push(ClientRoomEvent::ConfirmationCutReady(ConfirmationCut {
                    scope,
                    tick: key.1,
                    required_structural_epoch: buffer.epoch,
                    entries: buffer.parts.into_values().flatten().collect(),
                }));
            }
        }
    }

    fn handle_inbound_message(
        &mut self,
        now: Timestamp,
        lane: Lane,
        payload: &[u8],
        out_events: &mut dyn ClientEvents,
    ) {
        let Some((&tag, body)) = payload.split_first() else {
            return;
        };
        match (lane, tag) {
            (Lane::ReliableOrdered, super::WIRE_TAG_SCOPE_EPOCH) if payload.len() == 9 => {
                if self.stage() != PeerStage::InGame {
                    return;
                }
                if let (Ok(scope), Ok(epoch)) = (
                    super::wire::read_u32_le(body, 0),
                    super::wire::read_u32_le(body, 4),
                ) {
                    let scope = ScopeId(scope);
                    self.scope_epochs.advance_to(scope, epoch);
                    let ready = self
                        .confirmation_cuts
                        .try_materialize_scope(scope, &self.scope_epochs);
                    self.finish_cut(scope, ready, out_events);
                }
            }
            (Lane::UnreliableFast, super::WIRE_TAG_CONFIRMATION_CUT) => match self.stage() {
                PeerStage::Loading => {}
                PeerStage::Entering => {
                    let next_bytes = self.early_cut_bytes.saturating_add(payload.len());
                    if self.early_cuts.len() < MAX_EARLY_CUT_PARTS
                        && next_bytes <= MAX_EARLY_CUT_BYTES
                    {
                        self.early_cut_bytes = next_bytes;
                        self.early_cuts.push_back(payload.to_vec());
                    }
                }
                PeerStage::InGame => {
                    let _ = self.receive_cut(payload, out_events);
                }
            },
            (Lane::ReliableOrdered, WIRE_TAG_SERVER_IN_GAME_ACK) => {
                if payload.len() != 1 {
                    return;
                }
                if self.stage() == PeerStage::Entering {
                    if let ClientLifecycle::Active { stage, .. } = &mut self.lifecycle {
                        *stage = PeerStage::InGame;
                    }
                    out_events.push(ClientRoomEvent::InGameConfirmed);
                    while let Some((early_lane, early_payload)) =
                        self.early_app_messages.pop_front()
                    {
                        out_events.push(ClientRoomEvent::AppMessageReceived {
                            lane: early_lane,
                            payload: early_payload,
                        });
                    }
                    self.early_app_bytes = 0;
                    let mut early_cuts = core::mem::take(&mut self.early_cuts);
                    self.early_cut_bytes = 0;
                    for cut_payload in early_cuts.drain(..) {
                        let _ = self.receive_cut(&cut_payload, out_events);
                    }
                    self.early_cuts = early_cuts;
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
                        if !self.can_record_pending_scope_ack(cmd_entity) {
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
                                    .max_despawn_gen
                                    .get(&entity)
                                    .is_some_and(|&d| spawn_gen <= d);
                                let already_newer = self
                                    .spawned
                                    .get(&entity)
                                    .is_some_and(|&cur_gen| spawn_gen < cur_gen);
                                if !stale_despawn && !already_newer {
                                    if let Some(&prev_gen) = self.spawned.get(&entity) {
                                        if prev_gen < spawn_gen {
                                            self.record_despawn_tombstone(entity, prev_gen);
                                            self.clear_entity_state(entity);
                                            out_events.push(ClientRoomEvent::EntityDespawned {
                                                entity,
                                                spawn_gen: prev_gen,
                                            });
                                            self.spawned.insert(entity, spawn_gen);
                                            if let Some(s) = slot {
                                                self.bind_entity_slot(entity, spawn_gen, s);
                                            }
                                            out_events.push(ClientRoomEvent::EntitySpawned {
                                                entity,
                                                spawn_gen,
                                                view,
                                            });
                                        }
                                    } else {
                                        self.spawned.insert(entity, spawn_gen);
                                        if let Some(s) = slot {
                                            self.bind_entity_slot(entity, spawn_gen, s);
                                        }
                                        out_events.push(ClientRoomEvent::EntitySpawned {
                                            entity,
                                            spawn_gen,
                                            view,
                                        });
                                    }
                                }
                                let _ = self.record_pending_scope_ack(entity, true, spawn_gen);
                            }
                            ScopeLifecycleCmd::Despawn { entity, spawn_gen } => {
                                self.record_despawn_tombstone(entity, spawn_gen);
                                let should_remove = self
                                    .spawned
                                    .get(&entity)
                                    .is_some_and(|&cur_gen| cur_gen <= spawn_gen);
                                if should_remove {
                                    self.spawned.remove(&entity);
                                    self.clear_entity_state(entity);
                                    out_events.push(ClientRoomEvent::EntityDespawned {
                                        entity,
                                        spawn_gen,
                                    });
                                }
                                let _ = self.record_pending_scope_ack(entity, false, spawn_gen);
                            }
                        }
                    }
                }
                self.scope_cmds_scratch = cmds;
                if ack_overflow {
                    self.fail_closed(SCOPE_ACK_OVERFLOW_FAULT_CODE);
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_STATE_BATCH | WIRE_TAG_STATE_BATCH_COMPACT) => {
                let _ = self.handle_state_batch_datagram(now, tag, payload, out_events);
            }
            (Lane::UnreliableFast, WIRE_TAG_SERVER_INPUT_ACK) => {
                if let Ok((contig, bitmap, clock_err)) = decode_server_input_ack_body(body) {
                    self.apply_server_input_ack(contig, bitmap, clock_err);
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK) => {
                if payload.len() > self.config.decode_budget.max_datagram_bytes {
                    return;
                }
                // Validate both frames before advancing the input or clock frontier.
                if let Some((ack, batch)) = body.split_at_checked(SERVER_INPUT_ACK_BYTES - 1)
                    && let Some(&inner_tag @ (WIRE_TAG_STATE_BATCH | WIRE_TAG_STATE_BATCH_COMPACT)) =
                        batch.first()
                    && let Ok((contig, bitmap, clock_err)) = decode_server_input_ack_body(ack)
                    && self
                        .handle_state_batch_datagram(now, inner_tag, batch, out_events)
                        .is_ok()
                {
                    self.apply_server_input_ack(contig, bitmap, clock_err);
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_CLOCK_PONG) => {
                if payload.len() != 17 {
                    return;
                }
                if let (Ok(sent_us), Ok(raw_tick)) =
                    (read_u64_le(payload, 1), read_u64_le(payload, 9))
                {
                    let rtt_us = now.saturating_sub(Timestamp::from_micros(sent_us));
                    self.rtt.observe(rtt_us);
                    let server_tick = CompletedTick(raw_tick);
                    if self.last_server_tick.is_none_or(|t| server_tick > t) {
                        self.last_server_tick = Some(server_tick);
                        self.render_clock.observe(server_tick, now);
                    }
                    out_events.push(ClientRoomEvent::ClockPongReceived {
                        rtt_us,
                        server_tick,
                    });
                }
            }
            (lane, WIRE_TAG_APP_MESSAGE) => {
                if let Some(body) = payload.get(1..) {
                    match self.stage() {
                        PeerStage::Loading => {}
                        PeerStage::Entering => {
                            let next_bytes = self.early_app_bytes.saturating_add(body.len());
                            if self.early_app_messages.len() >= MAX_EARLY_APP_MESSAGES
                                || next_bytes > MAX_EARLY_APP_BYTES
                            {
                                self.fail_closed(EARLY_APP_OVERFLOW_FAULT_CODE);
                            } else {
                                self.early_app_bytes = next_bytes;
                                self.early_app_messages.push_back((lane, body.to_vec()));
                            }
                        }
                        PeerStage::InGame => {
                            out_events.app(lane, body);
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
        tag: u8,
        payload: &[u8],
        out_events: &mut dyn ClientEvents,
    ) -> Result<(), DecodeError> {
        let mut budget = BudgetTracker::new(self.config.decode_budget);
        self.missing_baselines_scratch.clear();
        let slot_bindings = &self.slot_bindings;
        let mut sink = ClientBatchSink {
            schemas: &self.schemas,
            spawned: &self.spawned,
            baselines: &mut self.baselines,
            pending_baseline_missing: &mut self.pending_baseline_missing,
            missing: &mut self.missing_baselines_scratch,
            out_events,
        };
        let decoded = if tag == WIRE_TAG_STATE_BATCH_COMPACT {
            decode_compact_state_batch_datagram(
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
            )
        } else {
            decode_state_batch_datagram(
                &self.schemas,
                payload,
                &mut budget,
                &mut self.decode_scratch,
                &mut sink,
            )
        };
        let (header, applied_mask) = decoded?;
        if self.last_server_tick.is_none_or(|t| header.tick > t) {
            self.last_server_tick = Some(header.tick);
            self.render_clock.observe(header.tick, now);
        }
        let initial_delay = self.initial_resync_retry_us();
        for idx in 0..self.missing_baselines_scratch.len() {
            if let Some(&key) = self.missing_baselines_scratch.get(idx)
                && !self.pending_baseline_missing.contains_key(&key)
                && self.pending_baseline_missing.len() < MAX_PENDING_BASELINE_MISSING
            {
                self.pending_baseline_missing.insert(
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
            let _ = self.driver.try_send(session, ack_msg);
        }
        Ok(())
    }

    fn apply_server_input_ack(
        &mut self,
        contig: Option<CompletedTick>,
        bitmap: u64,
        clock_err: i16,
    ) {
        // Reject out-of-order Lane 0 InputAck regression so `last_input_ack` and
        // `last_clock_error_milli` never move backward on reordered datagrams.
        let accept_clock = match self.last_input_ack {
            Some((prev_contig, prev_bitmap)) => {
                if contig < prev_contig {
                    false
                } else if contig == prev_contig {
                    let merged = prev_bitmap | bitmap;
                    let advanced = merged != prev_bitmap;
                    self.last_input_ack = Some((contig, merged));
                    advanced
                } else {
                    self.last_input_ack = Some((contig, bitmap));
                    true
                }
            }
            None => {
                self.last_input_ack = Some((contig, bitmap));
                true
            }
        };
        if accept_clock {
            self.last_clock_error_milli = Some(clock_err);
            self.pending_clock_error_milli = Some(clock_err);
        }
        let (eff_contig, eff_bitmap) = self.last_input_ack.unwrap_or((contig, bitmap));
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
        self.early_app_messages.clear();
        self.early_app_bytes = 0;
        self.early_cuts.clear();
        self.early_cut_bytes = 0;
        if let Some(session) = self.session_id() {
            self.driver
                .disconnect(session, DisconnectReason::TransportFault(fault_code));
        }
    }

    fn record_despawn_tombstone(&mut self, entity: EntityKey, spawn_gen: u64) {
        if let Some(cur) = self.max_despawn_gen.get_mut(&entity) {
            if spawn_gen <= *cur {
                return;
            }
            *cur = spawn_gen;
        } else {
            self.max_despawn_gen.insert(entity, spawn_gen);
        }
        self.despawn_order.push_back((entity, spawn_gen));
        while self.max_despawn_gen.len() > MAX_DESPAWN_TOMBSTONES {
            let Some((old_entity, old_gen)) = self.despawn_order.pop_front() else {
                break;
            };
            if self.max_despawn_gen.get(&old_entity).copied() == Some(old_gen) {
                self.max_despawn_gen.remove(&old_entity);
            }
        }
        if self.despawn_order.len() > MAX_DESPAWN_TOMBSTONES * 2 {
            self.despawn_order
                .retain(|&(e, g)| self.max_despawn_gen.get(&e).copied() == Some(g));
        }
    }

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

    /// Flushes queued `ScopeAck` batches, returning `true` only if retryable `WouldBlock` backlog
    /// remains.
    fn flush_pending_scope_acks(&mut self) -> bool {
        let Some(session) = self.session_id() else {
            return false;
        };
        if self.pending_scope_acks.is_empty() {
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

        let mut chunk = core::mem::take(&mut self.scope_ack_chunk_scratch);
        let mut retryable = false;
        while !self.pending_scope_acks.is_empty() {
            chunk.clear();
            for (&entity, &(is_spawn, spawn_gen)) in &self.pending_scope_acks {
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
                .try_send(session, OutboundMessage::reliable_ordered(payload))
            {
                Ok(()) => {
                    for &(_, entity, _) in &chunk {
                        self.pending_scope_acks.remove(&entity);
                    }
                }
                Err(rej) if rej.error == SendError::WouldBlock => {
                    retryable = true;
                    break;
                }
                Err(_) => break,
            }
        }
        self.scope_ack_chunk_scratch = chunk;
        retryable
    }

    /// Flushes due `BaselineMissing` recovery hints, returning `true` if retryable `WouldBlock`
    /// backpressure deferred remaining due hints.
    fn flush_pending_baseline_missing(
        &mut self,
        now: Timestamp,
        out_events: &mut dyn ClientEvents,
    ) -> bool {
        let Some(session) = self.session_id() else {
            return false;
        };
        if self.pending_baseline_missing.is_empty() {
            return false;
        }
        let mut sent_updates = core::mem::take(&mut self.resync_sent_scratch);
        sent_updates.clear();
        let mut retryable = false;
        let mut pause_for_mtu = false;
        for (&(entity, component), state) in &self.pending_baseline_missing {
            if state.paused_for_mtu || state.next_send_at.is_some_and(|due| now < due) {
                continue;
            }
            let Ok(bm_msg) =
                encode_tagged_fast_ack(FastAckMessage::BaselineMissing { entity, component })
            else {
                continue;
            };
            match self.driver.try_send(session, bm_msg) {
                Ok(()) => {
                    sent_updates.push(((entity, component), state.retry_delay_us));
                    out_events.push(ClientRoomEvent::BaselineMissingSent { entity, component });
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
            if let Some(ring) = self.baselines.get_mut(&key) {
                ring.on_resync_sent();
            }
            if let Some(state) = self.pending_baseline_missing.get_mut(&key) {
                state.next_send_at = Some(now.saturating_add_micros(delay_us));
                state.retry_delay_us = delay_us
                    .saturating_mul(2)
                    .clamp(MIN_BASELINE_RESYNC_RETRY_US, MAX_BASELINE_RESYNC_RETRY_US);
            }
        }
        if pause_for_mtu {
            for state in self.pending_baseline_missing.values_mut() {
                state.paused_for_mtu = true;
                state.next_send_at = None;
            }
        }
        self.resync_sent_scratch = sent_updates;
        retryable
    }
}

struct ClientBatchSink<'a> {
    schemas: &'a SchemaTable,
    spawned: &'a BTreeMap<EntityKey, u64>,
    baselines: &'a mut BTreeMap<(EntityKey, ComponentId), ClientBaselineRing>,
    pending_baseline_missing: &'a mut BTreeMap<(EntityKey, ComponentId), BaselineRecoveryState>,
    missing: &'a mut Vec<(EntityKey, ComponentId)>,
    out_events: &'a mut dyn ClientEvents,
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

    fn on_record(
        &mut self,
        batch_id: u32,
        entity: EntityKey,
        spawn_gen: u64,
        component: ComponentId,
        record_rev: u64,
        view: ViewMask,
        tick: CompletedTick,
        action: DecodedRecordAction,
        decoded_words: &[u32],
    ) -> RecordApplyOutcome {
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
                            self.out_events.update(ComponentUpdate {
                                entity,
                                component,
                                rev: record_rev,
                                view,
                                tick,
                                encoding,
                                words: decoded_words,
                                schema,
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

/// A validated component view borrowed for one callback.
#[derive(Debug, Clone, Copy)]
pub struct ComponentUpdate<'a> {
    /// Target entity.
    pub entity: EntityKey,
    /// Schema identifier.
    pub component: ComponentId,
    /// Materialized revision.
    pub rev: u64,
    /// Observer permissions for this record.
    pub view: ViewMask,
    /// Server simulation tick.
    pub tick: CompletedTick,
    /// Encoding on the wire.
    pub encoding: StateEncoding,
    /// View-filtered quantized words.
    pub words: &'a [u32],
    schema: &'a reelback_wire::ComponentSchema,
}
impl ComponentUpdate<'_> {
    /// Applies visible fields, preserving all others.
    pub fn apply<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
        target: &mut T,
    ) -> Result<(), DecodeError> {
        if self.component != component.id() {
            return Err(DecodeError::SchemaMismatch);
        }
        target.apply_shadow_for_view(self.words, self.view)
    }
    /// Decodes only complete components.
    pub fn decode<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
    ) -> Result<T, DecodeError> {
        if self.component != component.id()
            || self.schema.fields_for_view(self.view).count_ones() as usize
                != self.schema.fields().len()
        {
            return Err(DecodeError::SchemaMismatch);
        }
        T::decode_shadow(self.words)
    }
}
/// Borrowed event stream for synchronous visitors.
#[derive(Debug, Clone, Copy)]
pub enum ClientEventRef<'a> {
    /// A newly materialized component.
    ComponentUpdated(ComponentUpdate<'a>),
    /// Application bytes without the transport tag.
    AppMessageReceived {
        /// Delivery lane.
        lane: Lane,
        /// Application payload.
        payload: &'a [u8],
    },
    /// Lifecycle, clock, or recovery notification.
    Event(&'a ClientRoomEvent),
}
trait ClientEvents {
    fn push(&mut self, event: ClientRoomEvent);
    fn update(&mut self, u: ComponentUpdate<'_>);
    fn app(&mut self, lane: Lane, payload: &[u8]);
}
impl ClientEvents for Vec<ClientRoomEvent> {
    fn push(&mut self, event: ClientRoomEvent) {
        Vec::push(self, event)
    }
    fn update(&mut self, u: ComponentUpdate<'_>) {
        self.push(ClientRoomEvent::ComponentUpdated {
            entity: u.entity,
            component: u.component,
            rev: u.rev,
            view: u.view,
            tick: u.tick,
            encoding: u.encoding,
            words: u.words.to_vec(),
        });
    }
    fn app(&mut self, lane: Lane, payload: &[u8]) {
        self.push(ClientRoomEvent::AppMessageReceived {
            lane,
            payload: payload.to_vec(),
        });
    }
}
struct Visitor<F>(F);
impl<F: for<'a> FnMut(ClientEventRef<'a>)> ClientEvents for Visitor<F> {
    fn push(&mut self, event: ClientRoomEvent) {
        if let ClientRoomEvent::AppMessageReceived { lane, payload } = event {
            self.app(lane, &payload);
        } else {
            (self.0)(ClientEventRef::Event(&event));
        }
    }
    fn update(&mut self, u: ComponentUpdate<'_>) {
        (self.0)(ClientEventRef::ComponentUpdated(u));
    }
    fn app(&mut self, lane: Lane, payload: &[u8]) {
        (self.0)(ClientEventRef::AppMessageReceived { lane, payload });
    }
}
