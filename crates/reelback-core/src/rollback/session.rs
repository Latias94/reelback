//! Single-owner transactional `DeterministicSession` and `RollbackConfig`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::diagnostics::{DesyncReport, TelemetryEvent, TelemetrySink};
use crate::identity::ScopeId;
use crate::timeline::{BeforeFrame, CompletedTick, VerificationFrontier};
use crate::transport::FastAckMessage;

use super::ring::FrameRing;
use super::*;
use core::num::NonZeroU32;
fn verify_boundary<B: RollbackBackend>(
    backend: &B,
    expected: BeforeFrame,
) -> Result<(), RollbackAbortReason<B::Error>> {
    let actual = backend.tick().map_err(RollbackAbortReason::Backend)?;
    if actual != expected {
        return Err(RollbackAbortReason::TickMismatch { expected, actual });
    }
    Ok(())
}
fn verified_step<B: RollbackBackend>(
    backend: &mut B,
    frame: BeforeFrame,
    inputs: &[B::Input],
    context: &mut StepContext<'_, B::Effect>,
) -> Result<(), RollbackAbortReason<B::Error>> {
    let next = frame
        .checked_add(1)
        .ok_or(RollbackAbortReason::FrameOverflow)?;
    backend
        .step(frame, inputs, context)
        .map_err(RollbackAbortReason::Backend)?;
    verify_boundary(backend, next)
}
/// Configuration for [`DeterministicSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackConfig {
    /// Number of player input slots.
    pub player_count: usize,
    /// Dense index of the local player (`0..player_count`).
    pub local_player: usize,
    /// Maximum speculative prediction horizon in ticks. Only deterministic lockstep allows zero.
    /// Mode B must predict before reconciling. Use [`crate::ClientRoom`] alone for interpolation.
    pub max_prediction: u16,
    /// Maximum permitted discrete input delay in ticks.
    pub max_input_delay: u8,
    /// Initial discrete input delay in ticks.
    pub initial_input_delay: u8,
    /// Ring capacity (must be `>= max_prediction + 1`).
    pub snapshot_capacity: usize,
    /// Per-player input queue capacity (must be `>= max_prediction + max_input_delay + 1`).
    pub input_capacity: usize,
    /// Settled prefix log retention size.
    pub settled_log_capacity: usize,
    /// Deterministic state-digest cadence in ticks (`1` = every tick, `N > 1` = every `N`-th tick
    /// where `tick % N == 0`, None = skip per-tick `state_digest()` for maximum rollback FPS).
    pub digest_interval: Option<NonZeroU32>,
    /// Action taken upon confirmed desync.
    pub desync_policy: DesyncPolicy,
}

/// Maximum supported players per [`DeterministicSession`] (bounds staging capacity safely).
const MAX_ROLLBACK_PLAYERS: usize = 256;
/// Maximum supported snapshot ring capacity per [`DeterministicSession`].
const MAX_SNAPSHOT_CAPACITY: usize = 4096;
/// Maximum supported input queue capacity per [`DeterministicSession`].
pub(super) const MAX_INPUT_CAPACITY: usize = 8192;
/// Maximum supported settled prefix log retention per [`DeterministicSession`].
const MAX_SETTLED_LOG_CAPACITY: usize = 65_536;

impl RollbackConfig {
    /// Create a deterministic configuration with automatically sized history.
    pub const fn new(
        player_count: usize,
        local_player: usize,
        max_prediction: u16,
        max_input_delay: u8,
    ) -> Self {
        Self {
            player_count,
            local_player,
            max_prediction,
            max_input_delay,
            initial_input_delay: 0,
            snapshot_capacity: 0,
            input_capacity: 0,
            settled_log_capacity: 256,
            digest_interval: Some(NonZeroU32::MIN),
            desync_policy: DesyncPolicy::Halt,
        }
        .with_minimum_capacities()
    }
    /// Derive the minimal safe capacities for the configured horizons.
    pub const fn with_minimum_capacities(mut self) -> Self {
        self.snapshot_capacity = self.max_prediction as usize + 1;
        self.input_capacity = self.snapshot_capacity + self.max_input_delay as usize;
        self
    }

    /// Validates invariants required before constructing a session.
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        if self.player_count == 0 {
            return Err(SessionConfigError::ZeroPlayers);
        }
        if self.player_count > MAX_ROLLBACK_PLAYERS {
            return Err(SessionConfigError::CapacityLimitExceeded);
        }
        if self.local_player >= self.player_count {
            return Err(SessionConfigError::InvalidLocalPlayer);
        }
        if self.initial_input_delay > self.max_input_delay {
            return Err(SessionConfigError::InvalidInitialDelay);
        }
        let minimum = self.with_minimum_capacities();
        let min_snap = minimum.snapshot_capacity;
        if self.snapshot_capacity < min_snap {
            return Err(SessionConfigError::InsufficientSnapshotCapacity);
        }
        if self.snapshot_capacity > MAX_SNAPSHOT_CAPACITY {
            return Err(SessionConfigError::CapacityLimitExceeded);
        }
        let min_input = minimum.input_capacity;
        if self.input_capacity < min_input {
            return Err(SessionConfigError::InsufficientInputCapacity);
        }
        if self.input_capacity > MAX_INPUT_CAPACITY
            || self.settled_log_capacity > MAX_SETTLED_LOG_CAPACITY
        {
            return Err(SessionConfigError::CapacityLimitExceeded);
        }
        if usize::from(self.max_prediction)
            .checked_add(1)
            .and_then(|steps| steps.checked_mul(self.player_count))
            .is_none()
        {
            return Err(SessionConfigError::CapacityLimitExceeded);
        }
        Ok(())
    }

    /// Maximum simultaneous backend snapshots held across all transactional paths (covers both
    /// full-depth replay AND `max_prediction == 0` checkpoint install requiring ring + rescue + staged).
    #[inline]
    #[must_use]
    pub const fn peak_snapshot_slots(&self) -> usize {
        self.snapshot_capacity
            .saturating_add(2)
            .saturating_add(self.max_prediction as usize)
    }
}

/// Outcome of one [`DeterministicSession::execute_reconcile`] transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// No pending misprediction needed rollback; confirmed frontier may still have advanced.
    UpToDate {
        /// Current committed frontier, if any.
        committed: Option<CompletedTick>,
    },
    /// Successfully restored `restore_frame` and replayed `replayed_steps` frames atomically.
    Replayed {
        /// Historical frame restored.
        restore_frame: BeforeFrame,
        /// Number of deterministic replay steps executed.
        replayed_steps: u32,
        /// Updated committed frontier, if any.
        committed: Option<CompletedTick>,
    },
}

/// Outcome of one [`DeterministicSession::execute_advance`] tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvanceOutcome {
    /// Prediction horizon reached; simulation paused waiting for remote inputs.
    WaitingForInputs,
    /// Advanced one frame cleanly from `stepped_frame` to `stepped_frame + 1`.
    Advanced {
        /// Frame just stepped.
        stepped_frame: BeforeFrame,
        /// Completed tick digest computed after stepping (`None` when skipped by `digest_interval`).
        digest: Option<[u8; 32]>,
        /// Optional rollback replay steps executed prior to advancing.
        replayed_steps: u32,
        /// Updated committed frontier, if any.
        committed: Option<CompletedTick>,
    },
}

/// Input-confirmed rollback or lockstep.
pub struct DeterministicSession<S, I, E = ()> {
    core: RollbackCore<S, I, E>,
}
/// Rollback gated by materialized, reconciled authoritative scopes.
pub struct AuthoritativeSession<S, I, E = ()> {
    core: RollbackCore<S, I, E>,
    cuts: ScopeCutState,
}
struct RollbackCore<S, I, E> {
    state: CoreState<S, I, E>,
    scratch: PlanScratch<S, I>,
}
/// One irreversible simulation step in player slot order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledFrame<I> {
    /// Completed simulation tick.
    pub tick: CompletedTick,
    /// Confirmed inputs, including replacements and predictions ratified by a Mode B cut.
    pub inputs: Vec<I>,
    /// Post-step digest when enabled for this tick.
    pub state_digest: Option<[u8; 32]>,
    /// True when an authoritative Mode B state patch or digest correction altered this tick after
    /// prediction, meaning input-only replay from a prior anchor will not reproduce `state_digest`.
    pub authoritative_correction: bool,
}

/// Hard byte budget for the pre-allocated settled frame ring (`16 MiB`).
const MAX_SETTLED_FRAME_RING_BYTES: usize = 16 * 1024 * 1024;

/// Pre-allocated flat ring retaining committed frames without per-frame heap allocations.
struct SettledFrameRing<I> {
    player_count: usize,
    capacity: usize,
    head: usize,
    len: usize,
    meta: Vec<(CompletedTick, Option<[u8; 32]>, bool)>,
    inputs: Vec<I>,
}

impl<I: Clone + PartialEq> SettledFrameRing<I> {
    fn try_new(
        capacity: usize,
        player_count: usize,
        default_input: &I,
    ) -> Result<Self, SessionConfigError> {
        let mut ring = Self {
            player_count,
            capacity: 0,
            head: 0,
            len: 0,
            meta: Vec::new(),
            inputs: Vec::new(),
        };
        ring.try_resize(capacity, default_input)?;
        Ok(ring)
    }

    fn max_budget_capacity(player_count: usize) -> usize {
        let per_frame = core::mem::size_of::<(CompletedTick, Option<[u8; 32]>, bool)>()
            .saturating_add(player_count.saturating_mul(core::mem::size_of::<I>()))
            .max(1);
        (MAX_SETTLED_FRAME_RING_BYTES / per_frame).min(MAX_SETTLED_LOG_CAPACITY)
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    fn try_resize(
        &mut self,
        requested_capacity: usize,
        default_input: &I,
    ) -> Result<(), SessionConfigError> {
        if requested_capacity > MAX_SETTLED_LOG_CAPACITY {
            return Err(SessionConfigError::CapacityLimitExceeded);
        }
        let total_inputs = requested_capacity
            .checked_mul(self.player_count)
            .ok_or(SessionConfigError::CapacityLimitExceeded)?;
        let meta_bytes = requested_capacity
            .checked_mul(core::mem::size_of::<(CompletedTick, Option<[u8; 32]>, bool)>())
            .ok_or(SessionConfigError::CapacityLimitExceeded)?;
        let input_bytes = total_inputs
            .checked_mul(core::mem::size_of::<I>())
            .ok_or(SessionConfigError::CapacityLimitExceeded)?;
        if meta_bytes
            .checked_add(input_bytes)
            .is_none_or(|bytes| bytes > MAX_SETTLED_FRAME_RING_BYTES)
        {
            return Err(SessionConfigError::CapacityLimitExceeded);
        }
        if requested_capacity == self.capacity {
            return Ok(());
        }
        let keep = self.len.min(requested_capacity);
        let skip = self.len.saturating_sub(keep);
        let mut new_meta = Vec::new();
        new_meta
            .try_reserve_exact(requested_capacity)
            .map_err(|_| SessionConfigError::CapacityLimitExceeded)?;
        new_meta.resize(requested_capacity, (CompletedTick(0), None, false));
        let mut new_inputs = Vec::new();
        new_inputs
            .try_reserve_exact(total_inputs)
            .map_err(|_| SessionConfigError::CapacityLimitExceeded)?;
        new_inputs.resize(total_inputs, default_input.clone());
        if self.capacity > 0 {
            for dst in 0..keep {
                let src = (self.head + skip + dst) % self.capacity;
                if let (Some(dst_m), Some(src_m)) = (new_meta.get_mut(dst), self.meta.get(src)) {
                    *dst_m = *src_m;
                }
                let src_start = src.saturating_mul(self.player_count);
                let dst_start = dst.saturating_mul(self.player_count);
                if let (Some(dst_slice), Some(src_slice)) = (
                    new_inputs.get_mut(dst_start..dst_start + self.player_count),
                    self.inputs.get(src_start..src_start + self.player_count),
                ) {
                    dst_slice.clone_from_slice(src_slice);
                }
            }
        }
        self.capacity = requested_capacity;
        self.head = 0;
        self.len = keep;
        self.meta = new_meta;
        self.inputs = new_inputs;
        Ok(())
    }

    fn push_from_queues(
        &mut self,
        tick: CompletedTick,
        frame: BeforeFrame,
        queues: &[InputQueue<I>],
        default_input: &I,
        state_digest: Option<[u8; 32]>,
        authoritative_correction: bool,
    ) {
        if self.capacity == 0 {
            return;
        }
        let slot = if self.len == self.capacity {
            let s = self.head;
            self.head = (self.head + 1) % self.capacity;
            s
        } else {
            let s = (self.head + self.len) % self.capacity;
            self.len += 1;
            s
        };
        if let Some(m) = self.meta.get_mut(slot) {
            *m = (tick, state_digest, authoritative_correction);
        }
        let start = slot.saturating_mul(self.player_count);
        if let Some(dst_slice) = self.inputs.get_mut(start..start + self.player_count) {
            for (dst, q) in dst_slice.iter_mut().zip(queues.iter()) {
                if let Some(val) = q.settled_input(frame, default_input) {
                    dst.clone_from(val);
                }
            }
        }
    }

    fn pop_front_owned(&mut self) -> Option<SettledFrame<I>> {
        if self.len == 0 || self.capacity == 0 {
            return None;
        }
        let slot = self.head;
        self.head = (self.head + 1) % self.capacity;
        self.len -= 1;
        let (tick, state_digest, authoritative_correction) = *self.meta.get(slot)?;
        let start = slot.saturating_mul(self.player_count);
        let inputs = self.inputs.get(start..start + self.player_count)?.to_vec();
        Some(SettledFrame {
            tick,
            inputs,
            state_digest,
            authoritative_correction,
        })
    }

    fn drain_with(&mut self, mut f: impl FnMut(CompletedTick, &[I], Option<[u8; 32]>)) {
        while self.len > 0 && self.capacity > 0 {
            let slot = self.head;
            self.head = (self.head + 1) % self.capacity;
            self.len -= 1;
            let Some(&(tick, state_digest, _)) = self.meta.get(slot) else {
                continue;
            };
            let start = slot.saturating_mul(self.player_count);
            if let Some(slice) = self.inputs.get(start..start + self.player_count) {
                f(tick, slice, state_digest);
            }
        }
    }
}

struct CoreState<S, I, E> {
    config: RollbackConfig,
    status: SessionStatus,
    current_frame: BeforeFrame,
    floor_frame: BeforeFrame,
    input_delay: u8,
    default_input: I,
    ring: SnapshotRing<S>,
    queues: Vec<InputQueue<I>>,
    speculative_digests: FrameRing<[u8; 32]>,
    speculative_stages: FrameRing<Vec<StageDigestEntry>>,
    first_incorrect_frame: Option<BeforeFrame>,
    frontier: VerificationFrontier,
    notified_committed: Option<CompletedTick>,
    timeline_initialized: bool,
    basis: ChecksumBasis,
    settled_log: SettledPrefixLog,
    settled_frames: SettledFrameRing<I>,
    effects: ConfirmedEffectQueue<E>,
    total_replay_steps: u64,
}
struct PlanScratch<S, I> {
    inputs: Vec<I>,
    predictions: Vec<(usize, BeforeFrame, Option<I>)>,
    snaps: Vec<(BeforeFrame, Option<S>)>,
    digests: Vec<(CompletedTick, [u8; 32])>,
    stages: Vec<(CompletedTick, Vec<StageDigestEntry>)>,
}
#[derive(Default)]
struct ScopeCutState {
    required: BTreeSet<ScopeId>,
    materialized: BTreeMap<ScopeId, CompletedTick>,
    reconciled: BTreeMap<ScopeId, CompletedTick>,
    applied: BTreeSet<(ScopeId, CompletedTick)>,
    corrected_ticks: BTreeSet<CompletedTick>,
    invalidated: Vec<(ScopeId, CompletedTick)>,
    restore_frame: Option<BeforeFrame>,
}
impl ScopeCutState {
    fn minimum(&self, map: &BTreeMap<ScopeId, CompletedTick>) -> Option<CompletedTick> {
        self.required
            .iter()
            .try_fold(CompletedTick(u64::MAX), |m, s| Some(m.min(*map.get(s)?)))
    }
    fn reset(&mut self) {
        self.materialized.clear();
        self.reconciled.clear();
        self.applied.clear();
        self.corrected_ticks.clear();
        self.invalidated.clear();
        self.restore_frame = None;
    }
    fn invalidate(&mut self, restore_frame: BeforeFrame, floor: BeforeFrame) {
        self.restore_frame = Some(
            self.restore_frame
                .map_or(restore_frame, |f| f.min(restore_frame)),
        );
        let prev_safe = restore_frame
            .checked_sub(1)
            .filter(|&p| p >= floor)
            .map(BeforeFrame::after_step);
        self.applied.retain(|&(scope, tick)| {
            if tick.get() < restore_frame.get() {
                return true;
            }
            self.invalidated.push((scope, tick));
            false
        });
        self.corrected_ticks
            .retain(|tick| tick.get() < restore_frame.get());
        let clamp = |_: &ScopeId, tick: &mut CompletedTick| {
            if tick.get() < restore_frame.get() {
                return true;
            }
            if let Some(safe) = prev_safe {
                *tick = safe;
                true
            } else {
                false
            }
        };
        self.reconciled.retain(clamp);
        self.materialized.retain(clamp);
    }
}

/// A captured host snapshot lives outside the ring until the operation succeeds.
enum RescueTxn {
    Forward,
    Replace,
    Temporary,
}
impl<S, I: Clone + PartialEq, E> RollbackCore<S, I, E> {
    fn new(config: RollbackConfig, default_input: I) -> Result<Self, SessionConfigError> {
        config.validate()?;
        let steps = usize::from(config.max_prediction) + 1;
        let n = steps * config.player_count;
        let initial_settled =
            config
                .settled_log_capacity
                .min(256)
                .min(SettledFrameRing::<I>::max_budget_capacity(
                    config.player_count,
                ));
        let settled_frames =
            SettledFrameRing::try_new(initial_settled, config.player_count, &default_input)?;
        Ok(Self {
            state: CoreState {
                config,
                default_input,
                status: SessionStatus::Synchronizing,
                current_frame: BeforeFrame::ZERO,
                floor_frame: BeforeFrame::ZERO,
                input_delay: config.initial_input_delay,
                ring: SnapshotRing::new(config.snapshot_capacity),
                queues: (0..config.player_count)
                    .map(|_| InputQueue::new(config.input_capacity, BeforeFrame::ZERO))
                    .collect(),
                speculative_digests: FrameRing::new(steps),
                speculative_stages: FrameRing::new(steps),
                first_incorrect_frame: None,
                frontier: VerificationFrontier::default(),
                notified_committed: None,
                timeline_initialized: false,
                basis: ChecksumBasis::default(),
                settled_frames,
                settled_log: SettledPrefixLog::new(config.settled_log_capacity),
                effects: ConfirmedEffectQueue::new(),
                total_replay_steps: 0,
            },
            scratch: PlanScratch {
                inputs: Vec::with_capacity(n),
                predictions: Vec::with_capacity(n),
                snaps: Vec::with_capacity(steps),
                digests: Vec::with_capacity(steps),
                stages: Vec::new(),
            },
        })
    }
    fn with_rescue<B: RollbackBackend<Snapshot = S>, R>(
        &mut self,
        b: &mut B,
        t: &mut impl TelemetrySink,
        txn: RescueTxn,
        tx_meta: RollbackTransaction,
        operation: impl FnOnce(
            &mut CoreState<S, I, E>,
            &mut PlanScratch<S, I>,
            &mut B,
        ) -> Result<R, RollbackAbortReason<B::Error>>,
    ) -> Result<R, RollbackAbort<B::Error>> {
        let Self { state, scratch } = self;
        let mut rescue = None;
        let expected = if state.status == SessionStatus::Poisoned {
            state.current_frame
        } else {
            let live = b
                .tick()
                .map_err(|e| RollbackAbort::clean(RollbackAbortReason::Backend(e)))?;
            if state.runnable() && live != state.current_frame {
                return Err(RollbackAbort::clean(RollbackAbortReason::TickMismatch {
                    expected: state.current_frame,
                    actual: live,
                }));
            }
            if let Err(e) = b.capture(&mut rescue) {
                b.recycle_slot(&mut rescue);
                t.on_event(TelemetryEvent::RollbackAborted { rescued: true });
                return Err(RollbackAbort::clean(RollbackAbortReason::Backend(e)));
            }
            if rescue.is_none() {
                t.on_event(TelemetryEvent::RollbackAborted { rescued: true });
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::SnapshotUnreachable { required: live },
                ));
            }
            live
        };
        b.on_transaction_begin(tx_meta);
        let result = operation(state, scratch, b);
        if result.is_ok() && !matches!(txn, RescueTxn::Temporary) {
            if matches!(txn, RescueTxn::Forward) {
                state.ring.install_committed(b, expected, rescue);
            } else {
                b.recycle_slot(&mut rescue);
            }
            return result.map_err(RollbackAbort::clean);
        }
        for (_, mut snap) in scratch.snaps.drain(..) {
            b.recycle_slot(&mut snap);
        }
        scratch.stages.clear();
        state.effects.discard_staged();
        let restored = rescue
            .as_ref()
            .ok_or(RescueFailure::MissingRescueSlot)
            .and_then(|snap| {
                b.restore(snap).map_err(RescueFailure::Backend)?;
                let actual = b.tick().map_err(RescueFailure::Backend)?;
                if actual != expected {
                    return Err(RescueFailure::TickMismatch { expected, actual });
                }
                Ok(())
            });
        b.recycle_slot(&mut rescue);
        if let Err(failure) = restored {
            state.status = SessionStatus::Poisoned;
            t.on_event(TelemetryEvent::RollbackAborted { rescued: false });
            let (reason, secondary) = match (result, failure) {
                (Err(reason), failure) => (reason, Some(failure)),
                (Ok(_), RescueFailure::Backend(e)) => (RollbackAbortReason::Backend(e), None),
                (Ok(_), f @ RescueFailure::TickMismatch { expected, actual }) => (
                    RollbackAbortReason::TickMismatch { expected, actual },
                    Some(f),
                ),
                (Ok(_), f @ RescueFailure::MissingRescueSlot) => (
                    RollbackAbortReason::SnapshotUnreachable { required: expected },
                    Some(f),
                ),
            };
            let abort = RollbackAbort::unrescued(reason, secondary, b.tick().ok());
            b.on_transaction_aborted(tx_meta, abort.disposition);
            return Err(abort);
        }
        match result {
            Ok(val) => Ok(val),
            Err(reason) => {
                t.on_event(TelemetryEvent::RollbackAborted { rescued: true });
                let abort = RollbackAbort::rescued(reason);
                b.on_transaction_aborted(tx_meta, abort.disposition);
                Err(abort)
            }
        }
    }
    fn prepare<P: InputPredictor<I>, Err>(
        &mut self,
        start: BeforeFrame,
        end: BeforeFrame,
        p: &P,
    ) -> Result<(), RollbackAbort<Err>> {
        let Self { state, scratch } = self;
        scratch.inputs.clear();
        scratch.predictions.clear();
        scratch.digests.clear();
        scratch.stages.clear();
        for raw in start.get()..end.get() {
            let frame = BeforeFrame(raw);
            for (i, q) in state.queues.iter().enumerate() {
                let (input, pred) =
                    q.peek_for_sim(i, frame, p, &state.default_input)
                        .map_err(|_| {
                            state.status = SessionStatus::Resynchronizing(ResyncReason::InputGap);
                            RollbackAbort::clean(RollbackAbortReason::MissingInputCoverage {
                                frame,
                            })
                        })?;
                scratch.inputs.push(input);
                scratch.predictions.push((i, frame, pred));
            }
        }
        Ok(())
    }
    fn publish<B: RollbackBackend<Snapshot = S>>(&mut self, b: &mut B) {
        let Self { state, scratch } = self;
        for (f, snap) in scratch.snaps.drain(..) {
            state.ring.install_committed(b, f, snap);
        }
        for (i, f, pred) in scratch.predictions.drain(..) {
            if let Some(q) = state.queues.get_mut(i) {
                q.apply_prediction_record(f, pred);
            }
        }
        for (tick, d) in scratch.digests.drain(..) {
            state.speculative_digests.insert(tick.get(), d);
        }
        for (tick, s) in scratch.stages.drain(..) {
            state.speculative_stages.insert(tick.get(), s);
        }
    }
    fn reconcile<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        mut cuts: Option<&mut ScopeCutState>,
        b: &mut B,
        p: &impl InputPredictor<I>,
        t: &mut impl TelemetrySink,
        mut patch: Option<Correction<'_, '_, B>>,
        extract_stages: fn(&B) -> Option<&[StageDigestEntry]>,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>> {
        let state = &self.state;
        if !state.runnable() {
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                state.status,
            )));
        }
        verify_boundary(b, state.current_frame).map_err(RollbackAbort::clean)?;
        let mut required = state.pending_rollback_frame();
        if let Some(Correction { scopes, tick, .. }) = &patch {
            if scopes.is_empty() {
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::InvalidAuthoritativeCut,
                ));
            }
            for (i, scope) in scopes.iter().enumerate() {
                if scopes.iter().take(i).any(|s| s == scope)
                    || cuts
                        .as_ref()
                        .is_some_and(|c| c.applied.contains(&(*scope, *tick)))
                {
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::DuplicateAuthoritativePatch {
                            scope: *scope,
                            tick: *tick,
                        },
                    ));
                }
            }
            let anchor = tick
                .next_before()
                .ok_or_else(|| RollbackAbort::clean(RollbackAbortReason::FrameOverflow))?;
            if tick.get() < state.floor_frame.get()
                || anchor > state.current_frame
                || state.frontier.committed().is_some_and(|c| *tick <= c)
                || required.is_some_and(|bad| bad < anchor)
            {
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::InvalidAuthoritativeCut,
                ));
            }
            required = Some(anchor);
        }
        let Some(start) = required else {
            self.state.finish(cuts, b);
            self.state.flush_frontier_committed(b);
            return Ok(ReconcileOutcome::UpToDate {
                committed: self.state.frontier.committed(),
            });
        };
        let end = state.current_frame;
        if start != end && !state.ring.contains(start) {
            self.state.status = SessionStatus::Resynchronizing(ResyncReason::SnapshotUnreachable);
            return Err(RollbackAbort::clean(
                RollbackAbortReason::SnapshotUnreachable { required: start },
            ));
        }
        let has_authoritative_patch = patch.is_some();
        self.prepare(start, end, p)?;
        self.with_rescue(
            b,
            t,
            RescueTxn::Replace,
            RollbackTransaction::Reconcile {
                restore_frame: start,
                end_frame: end,
                has_authoritative_patch,
            },
            |state, scratch, b| {
                if start != end {
                    state.restore(b, start)?;
                }
                if let Some(c) = &mut patch {
                    (c.apply)(c.tick, b).map_err(RollbackAbortReason::Backend)?;
                    verify_boundary(b, start)?;
                    state.stage_digest(
                        b,
                        c.tick,
                        &mut scratch.digests,
                        &mut scratch.stages,
                        extract_stages,
                    )?;
                    stage_snapshot(b, start, &mut scratch.snaps)?;
                }
                for (offset, row) in scratch
                    .inputs
                    .chunks_exact(state.config.player_count)
                    .enumerate()
                {
                    let frame = BeforeFrame(start.get() + offset as u64);
                    if offset > 0 {
                        stage_snapshot(b, frame, &mut scratch.snaps)?;
                    }
                    verified_step(
                        b,
                        frame,
                        row,
                        &mut StepContext {
                            frame,
                            pass: SimulationPass::Replay,
                            effects: &mut state.effects,
                        },
                    )?;
                    state.stage_digest(
                        b,
                        frame.after_step(),
                        &mut scratch.digests,
                        &mut scratch.stages,
                        extract_stages,
                    )?;
                }
                Ok(())
            },
        )?;
        if let Some(c) = &patch {
            self.state.speculative_stages.remove(c.tick.get());
        }
        self.state.speculative_stages.clear_from(start.get());
        self.publish(b);
        let state = &mut self.state;
        state.effects.commit_staged(start);
        state.first_incorrect_frame = None;
        let steps = end.get() - start.get();
        state.total_replay_steps = state.total_replay_steps.saturating_add(steps);
        if let Some(c) = cuts.as_deref_mut() {
            c.invalidate(start, state.floor_frame);
            if let Some(Correction {
                scopes,
                tick,
                effects,
                ..
            }) = patch
            {
                let mut edit = AuthoritativeEffects {
                    tick,
                    queue: &mut state.effects,
                };
                match effects {
                    EffectReconcile::Keep => {}
                    EffectReconcile::ClearTick => edit.clear(),
                    EffectReconcile::Custom(f) => f(&mut edit),
                }
                c.corrected_ticks.insert(tick);
                for &scope in scopes {
                    c.applied.insert((scope, tick));
                    c.materialized.insert(scope, tick);
                    c.reconciled.insert(scope, tick);
                }
            }
        }
        state.finish(cuts, b);
        let committed = state.frontier.committed();
        b.on_transaction_committed(RollbackCommit::Reconcile {
            restore_frame: start,
            end_frame: end,
            replayed_steps: steps as u32,
            has_authoritative_patch,
            committed,
        });
        state.flush_frontier_committed(b);
        t.on_event(TelemetryEvent::RollbackExecuted {
            restore_frame: start,
            steps: steps as u32,
        });
        Ok(ReconcileOutcome::Replayed {
            restore_frame: start,
            replayed_steps: steps as u32,
            committed,
        })
    }
    fn advance_forward<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        cuts: Option<&mut ScopeCutState>,
        b: &mut B,
        p: &impl InputPredictor<I>,
        t: &mut impl TelemetrySink,
        reconciled: ReconcileOutcome,
        extract_stages: fn(&B) -> Option<&[StageDigestEntry]>,
    ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>> {
        if self.state.full(cuts.as_deref()) {
            self.state.status = SessionStatus::WaitingForInputs;
            return Ok(AdvanceOutcome::WaitingForInputs);
        }
        let frame = self.state.current_frame;
        let next = frame
            .checked_add(1)
            .ok_or_else(|| RollbackAbort::clean(RollbackAbortReason::FrameOverflow))?;
        self.prepare(frame, next, p)?;
        self.with_rescue(
            b,
            t,
            RescueTxn::Forward,
            RollbackTransaction::LiveAdvance {
                frame,
                pass: SimulationPass::Live,
            },
            |state, scratch, b| {
                verified_step(
                    b,
                    frame,
                    &scratch.inputs,
                    &mut StepContext {
                        frame,
                        pass: SimulationPass::Live,
                        effects: &mut state.effects,
                    },
                )?;
                state.stage_digest(
                    b,
                    frame.after_step(),
                    &mut scratch.digests,
                    &mut scratch.stages,
                    extract_stages,
                )
            },
        )?;
        let digest = self.scratch.digests.last().map(|(_, d)| *d);
        self.publish(b);
        self.state.effects.publish_staged();
        self.state.current_frame = next;
        self.state.status = SessionStatus::Running;
        self.state.finish(cuts, b);
        let committed = self.state.frontier.committed();
        b.on_transaction_committed(RollbackCommit::LiveAdvance {
            stepped_frame: frame,
            pass: SimulationPass::Live,
            committed,
        });
        self.state.flush_frontier_committed(b);
        let replayed_steps = match reconciled {
            ReconcileOutcome::Replayed { replayed_steps, .. } => replayed_steps,
            _ => 0,
        };
        Ok(AdvanceOutcome::Advanced {
            stepped_frame: frame,
            digest,
            replayed_steps,
            committed,
        })
    }

    fn export<
        B: RollbackBackend<Snapshot = S, Error = Err> + PortableCheckpoint<Error = Err>,
        Err,
    >(
        &mut self,
        b: &mut B,
        out: &mut Vec<u8>,
        t: &mut impl TelemetrySink,
    ) -> Result<(BeforeFrame, CheckpointAnchor), RollbackAbort<Err>> {
        let state = &self.state;
        if !state.runnable() {
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                state.status,
            )));
        }
        verify_boundary(b, state.current_frame).map_err(RollbackAbort::clean)?;
        let return_frame = state.current_frame;
        let (frame, anchor) = state.checkpoint_anchor();
        let mut staged = Vec::new();
        let mut encode = |b: &B| {
            let actual = b
                .encode_checkpoint(&mut staged)
                .map_err(RollbackAbortReason::Backend)?;
            if actual != frame {
                return Err(RollbackAbortReason::TickMismatch {
                    expected: frame,
                    actual,
                });
            }
            Ok(())
        };
        let used_temp_restore = return_frame != frame;
        if !used_temp_restore {
            encode(b).map_err(RollbackAbort::clean)?;
        } else {
            if !state.ring.contains(frame) {
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::SnapshotUnreachable { required: frame },
                ));
            }
            self.with_rescue(
                b,
                t,
                RescueTxn::Temporary,
                RollbackTransaction::TemporaryCheckpointExport {
                    target_frame: frame,
                    return_frame,
                },
                |state, _, b| {
                    state.restore(b, frame)?;
                    encode(b)
                },
            )?;
        }
        *out = staged;
        if used_temp_restore {
            b.on_transaction_committed(RollbackCommit::TemporaryCheckpointExport {
                target_frame: frame,
                return_frame,
            });
        }
        Ok((frame, anchor))
    }
    fn install<
        B: RollbackBackend<Snapshot = S, Error = Err> + PortableCheckpoint<Error = Err>,
        Err,
    >(
        &mut self,
        cuts: Option<&mut ScopeCutState>,
        b: &mut B,
        bytes: &[u8],
        checkpoint: (Option<CheckpointAnchor>, Option<&SessionMembership<I>>),
        policy: CheckpointDelayPolicy<'_, I>,
        t: &mut impl TelemetrySink,
    ) -> Result<BeforeFrame, RollbackAbort<Err>> {
        let state = &self.state;
        if matches!(state.status, SessionStatus::Closed | SessionStatus::Halted) {
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                state.status,
            )));
        }
        let delay = if matches!(policy, CheckpointDelayPolicy::JoinAsObserver) {
            0
        } else {
            state.input_delay
        };
        let mut bridge = BTreeMap::new();
        if let CheckpointDelayPolicy::BridgeInputs(inputs) = policy {
            for (frame, input) in inputs {
                if bridge
                    .insert(*frame, input.clone())
                    .is_some_and(|v| v != *input)
                    || bridge.len() > (state.config.input_capacity * 2).max(16)
                {
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::InvalidBridgeInputs,
                    ));
                }
            }
            if delay != 0 && bridge.is_empty() {
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::InvalidBridgeInputs,
                ));
            }
        }
        let (anchor, membership) = checkpoint;
        let same = state.matches_timeline(anchor);
        let (frame, basis, prefix, slots) = self.with_rescue(
            b,
            t,
            RescueTxn::Replace,
            RollbackTransaction::CheckpointInstall,
            |state, scratch, b| {
                let frame = b
                    .decode_checkpoint(bytes)
                    .map_err(RollbackAbortReason::Backend)?;
                verify_boundary(b, frame)?;
                if same
                    && let Some(committed) = state.confirmed_effect_horizon()
                    && frame.get() <= committed.get()
                {
                    return Err(RollbackAbortReason::StaleCheckpointRewind {
                        committed,
                        checkpoint_frame: frame,
                    });
                }
                let slots = state.validate_membership(frame, same, membership)?;
                let digest = b.state_digest().map_err(RollbackAbortReason::Backend)?;
                stage_snapshot(b, frame, &mut scratch.snaps)?;
                frame
                    .checked_add(u64::from(delay))
                    .ok_or(RollbackAbortReason::FrameOverflow)?;
                let prior = state.queues.get(state.config.local_player).filter(|_| same);
                let valid = match policy {
                    CheckpointDelayPolicy::BridgeInputs(_) => {
                        bridge.len() >= usize::from(delay)
                            && bridge.iter().enumerate().all(|(offset, (&f, v))| {
                                frame.checked_add(offset as u64) == Some(f)
                                    && f.get() != u64::MAX
                                    && prior
                                        .and_then(|q| q.get_confirmed(f))
                                        .is_none_or(|old| old == v)
                            })
                    }
                    CheckpointDelayPolicy::NoLocalSeed if cuts.is_none() => (0..u64::from(delay))
                        .all(|i| {
                            frame
                                .checked_add(i)
                                .and_then(|f| prior?.get_confirmed(f))
                                .is_some()
                        }),
                    _ => true,
                };
                if !valid {
                    return Err(RollbackAbortReason::InvalidBridgeInputs);
                }
                let a = anchor.unwrap_or_else(|| CheckpointAnchor {
                    basis: state.basis.rotate(frame, &digest),
                    running_prefix: [0; 32],
                });
                Ok((frame, a.basis, a.running_prefix, slots))
            },
        )?;
        let state = &mut self.state;
        state.ring.clear(b);
        for (f, snap) in self.scratch.snaps.drain(..) {
            state.ring.install_committed(b, f, snap);
        }
        state.input_delay = delay;
        state.reset_timeline(frame, basis, prefix, same);
        for (q, slot) in state.queues.iter_mut().zip(slots) {
            q.disposition = slot.disposition;
            q.repeat_value = slot.repeat_value;
        }
        if let Some(c) = cuts {
            c.reset();
        }
        if matches!(policy, CheckpointDelayPolicy::SeedWithDefault) {
            state.seed_local_delay_window(frame);
        }
        if let Some(q) = state.queues.get_mut(state.config.local_player) {
            for (f, v) in bridge {
                q.insert_confirmed(f, v);
            }
        }
        state.status = SessionStatus::Running;
        b.on_transaction_committed(RollbackCommit::CheckpointInstalled {
            frame,
            basis: Some(basis),
            same_timeline: same,
        });
        if same {
            state.flush_frontier_committed(b);
        }
        Ok(frame)
    }
}
type ApplyCorrection<'a, B> =
    dyn FnMut(CompletedTick, &mut B) -> Result<(), <B as RollbackBackend>::Error> + 'a;
struct Correction<'a, 'e, B: RollbackBackend> {
    scopes: &'a [ScopeId],
    tick: CompletedTick,
    apply: &'a mut ApplyCorrection<'a, B>,
    effects: EffectReconcile<'e, B::Effect>,
}
fn stage_snapshot<B: RollbackBackend>(
    b: &mut B,
    f: BeforeFrame,
    snaps: &mut Vec<(BeforeFrame, Option<B::Snapshot>)>,
) -> Result<(), RollbackAbortReason<B::Error>> {
    let mut snap = None;
    let result = b.capture(&mut snap);
    if result.is_ok() && snap.is_none() {
        return Err(RollbackAbortReason::SnapshotUnreachable { required: f });
    }
    snaps.push((f, snap));
    result.map_err(RollbackAbortReason::Backend)
}
impl<S, I: Clone + PartialEq, E> CoreState<S, I, E> {
    fn runnable(&self) -> bool {
        matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        )
    }
    fn restore<B: RollbackBackend<Snapshot = S>>(
        &self,
        b: &mut B,
        frame: BeforeFrame,
    ) -> Result<(), RollbackAbortReason<B::Error>> {
        let snap = self
            .ring
            .get(frame)
            .ok_or(RollbackAbortReason::SnapshotUnreachable { required: frame })?;
        b.restore(snap).map_err(RollbackAbortReason::Backend)?;
        verify_boundary(b, frame)
    }
    fn should_digest_tick(&self, tick: CompletedTick) -> bool {
        self.config
            .digest_interval
            .is_some_and(|n| tick.get().is_multiple_of(u64::from(n.get())))
    }
    fn stage_digest<B: RollbackBackend>(
        &self,
        b: &B,
        tick: CompletedTick,
        digests: &mut Vec<(CompletedTick, [u8; 32])>,
        stages_out: &mut Vec<(CompletedTick, Vec<StageDigestEntry>)>,
        extract_stages: fn(&B) -> Option<&[StageDigestEntry]>,
    ) -> Result<(), RollbackAbortReason<B::Error>> {
        if self.should_digest_tick(tick) {
            digests.push((
                tick,
                b.state_digest().map_err(RollbackAbortReason::Backend)?,
            ));
            if let Some(entries) = extract_stages(b)
                && !entries.is_empty()
            {
                let mut dedup: [Option<StageDigestEntry>; MAX_FORENSICS_STAGES] =
                    [None; MAX_FORENSICS_STAGES];
                let mut valid = 0usize;
                for entry in entries {
                    if let Some(slot) = dedup.get_mut(usize::from(entry.stage_id)) {
                        if slot.is_none() {
                            valid += 1;
                        }
                        *slot = Some(*entry);
                    }
                }
                if valid > 0 {
                    let mut canonical = Vec::with_capacity(valid);
                    for entry in dedup.into_iter().flatten() {
                        canonical.push(entry);
                    }
                    stages_out.push((tick, canonical));
                }
            }
        }
        Ok(())
    }
    fn flush_frontier_committed<B: RollbackBackend>(&mut self, b: &mut B) {
        if let Some(committed) = self.frontier.committed()
            && self.notified_committed.is_none_or(|prev| committed > prev)
        {
            self.notified_committed = Some(committed);
            b.on_frontier_committed(committed);
        }
    }
    fn horizon(&self, cuts: Option<&ScopeCutState>) -> Option<CompletedTick> {
        match cuts {
            Some(c) => c.minimum(&c.reconciled),
            None => self
                .all_players_confirmed_through()
                .map(BeforeFrame::after_step),
        }
    }
    fn safe_horizon(&self, cuts: Option<&ScopeCutState>) -> Option<CompletedTick> {
        let horizon = self.horizon(cuts);
        match self.pending_rollback_frame() {
            Some(pending) => horizon.min(pending.checked_sub(1).map(BeforeFrame::after_step)),
            None => horizon,
        }
    }
    fn full(&self, cuts: Option<&ScopeCutState>) -> bool {
        let base = self
            .safe_horizon(cuts)
            .max(self.frontier.committed())
            .and_then(CompletedTick::next_before)
            .unwrap_or(self.floor_frame);
        self.current_frame.get()
            >= base
                .get()
                .saturating_add(u64::from(self.config.max_prediction))
    }
    fn finish<B: RollbackBackend<Snapshot = S>>(
        &mut self,
        cuts: Option<&mut ScopeCutState>,
        b: &mut B,
    ) {
        self.commit(cuts);
        if let Some(keep) = self
            .frontier
            .committed()
            .and_then(CompletedTick::next_before)
        {
            self.ring.prune_before(b, keep);
        }
    }
    fn commit(&mut self, cuts: Option<&mut ScopeCutState>) {
        if !self.runnable() {
            return;
        }
        let materialized = match cuts.as_deref() {
            Some(c) => c.minimum(&c.materialized),
            None => self.horizon(None),
        };
        if let Some(t) = materialized {
            self.frontier.mark_materialized(t);
        }
        let pending = self.pending_rollback_frame();
        // Mode A may have confirmed inputs ahead of the last simulated tick.
        let safe = self.safe_horizon(cuts.as_deref()).min(
            self.current_frame
                .checked_sub(1)
                .map(BeforeFrame::after_step),
        );
        // Mode B can publish an authoritative prefix while its suffix awaits replay.
        if pending.is_none() || cuts.is_some() {
            if let Some(target) = safe {
                self.frontier.mark_reconciled(target);
            }
            if self.status == SessionStatus::WaitingForInputs && !self.full(cuts.as_deref()) {
                self.status = SessionStatus::Running;
            }
        }
        if pending.is_some() {
            return;
        }
        if let Some(target) = safe {
            let start = self
                .frontier
                .committed()
                .and_then(CompletedTick::next_before)
                .unwrap_or(self.floor_frame);
            for raw in start.get()..=target.get() {
                let tick = CompletedTick(raw);
                let frame = BeforeFrame(raw);
                if !self
                    .queues
                    .iter()
                    .all(|q| q.settled_input(frame, &self.default_input).is_some())
                {
                    self.status = SessionStatus::Resynchronizing(ResyncReason::InputGap);
                    break;
                }
                let digest = self.speculative_digests.get(raw).copied();
                if (self.should_digest_tick(tick) && digest.is_none())
                    || !self.frontier.mark_committed(tick)
                {
                    break;
                }
                let _ = self.speculative_digests.remove(raw);
                let stages = self.speculative_stages.remove(raw);
                let authoritative_correction = cuts
                    .as_deref()
                    .is_some_and(|c| c.corrected_ticks.contains(&tick));
                if self.settled_frames.capacity > 0 {
                    self.settled_frames.push_from_queues(
                        tick,
                        frame,
                        &self.queues,
                        &self.default_input,
                        digest,
                        authoritative_correction,
                    );
                }
                if let Some(d) = digest {
                    self.settled_log.record_settled_with_stages(
                        tick,
                        d,
                        self.basis.token,
                        stages.as_deref(),
                    );
                }
            }
        }
        if let Some(keep) = self
            .frontier
            .committed()
            .and_then(CompletedTick::next_before)
        {
            for q in &mut self.queues {
                q.prune_to(keep);
            }
        }
        if let Some(c) = cuts
            && let Some(comm) = self.frontier.committed()
        {
            c.applied.retain(|(_, t)| *t > comm);
            c.corrected_ticks.retain(|t| *t > comm);
        }
    }
    /// Starts a fresh match transactionally. Peers reusing a connection must agree
    /// on a new seed for each match so stale input bundles and ACKs can be discarded.
    pub fn initialize<B>(
        &mut self,
        backend: &mut B,
        match_seed: u64,
    ) -> Result<BeforeFrame, SessionError<B::Error>>
    where
        B: RollbackBackend<Snapshot = S, Input = I>,
    {
        if matches!(
            self.status,
            SessionStatus::Poisoned | SessionStatus::Halted | SessionStatus::Closed
        ) {
            return Err(SessionError::InvalidStatus(self.status));
        }
        let start = backend.tick().map_err(SessionError::Backend)?;
        let mut staged: Option<S> = None;
        if let Err(err) = backend.capture(&mut staged) {
            backend.recycle_slot(&mut staged);
            return Err(SessionError::Backend(err));
        }
        if staged.is_none() {
            return Err(SessionError::MissingSnapshot);
        }
        self.ring.clear(backend);

        self.input_delay = self.config.initial_input_delay;
        self.reset_timeline(
            start,
            ChecksumBasis::new(match_seed, start),
            [0u8; 32],
            false,
        );
        self.ring.install_committed(backend, start, staged);
        self.seed_local_delay_window(start);
        self.status = SessionStatus::Running;
        Ok(start)
    }

    /// Earliest frame requiring rollback replay, if any.
    #[inline]
    #[must_use]
    pub fn pending_rollback_frame(&self) -> Option<BeforeFrame> {
        self.first_incorrect_frame
            .filter(|&f| f < self.current_frame)
    }

    /// Minimum contiguous confirmed input frame across all players (`None` if any player lacks `floor_frame`).
    #[must_use]
    pub fn all_players_confirmed_through(&self) -> Option<BeforeFrame> {
        let mut min_frame: Option<BeforeFrame> = None;
        for q in &self.queues {
            if q.suffix_confirmed() {
                continue;
            }
            let c = q.confirmed_contiguous()?;
            min_frame = Some(match min_frame {
                Some(cur) if cur < c => cur,
                _ => c,
            });
        }
        min_frame
    }
    /// Submits local player's input for `current_frame + input_delay`, returning the assigned frame.
    ///
    /// Identical submissions are idempotent. Conflicts preserve the first confirmed value.
    pub fn submit_local_input(&mut self, input: I) -> Result<(BeforeFrame, I), SubmitInputError> {
        let target = self
            .current_frame
            .checked_add(u64::from(self.input_delay))
            .ok_or(SubmitInputError::FrameOverflow)?;
        let Some(q) = self.queues.get_mut(self.config.local_player) else {
            return Err(SubmitInputError::OutOfWindow);
        };
        match q.insert_confirmed(target, input.clone()) {
            InsertInputOutcome::Inserted { mispredicted } => {
                if mispredicted {
                    self.mark_incorrect(target);
                }
                Ok((target, input))
            }
            InsertInputOutcome::IdenticalDuplicate => {
                let canonical = q.get_confirmed(target).cloned().unwrap_or(input);
                Ok((target, canonical))
            }
            InsertInputOutcome::ConflictingDuplicate => Err(SubmitInputError::ConflictingDuplicate),
            InsertInputOutcome::IgnoredRetired | InsertInputOutcome::OutOfWindow => {
                Err(SubmitInputError::OutOfWindow)
            }
        }
    }

    /// Atomically increases local input delay and fills the newly created gap frames with `filler`
    /// so no permanent input hole is ever created mid-session (ADR-0004).
    pub fn increase_input_delay(&mut self, new_delay: u8, filler: &I) -> Vec<(BeforeFrame, I)> {
        let clamped = new_delay.min(self.config.max_input_delay);
        if clamped <= self.input_delay {
            return Vec::new();
        }
        let old = self.input_delay;
        self.input_delay = clamped;
        let mut emitted = Vec::new();
        let local_player = self.config.local_player;
        for offset in u64::from(old)..u64::from(clamped) {
            if let Some(f) = self.current_frame.checked_add(offset) {
                let outcome = self.queues.get_mut(local_player).map(|q| {
                    if q.get_confirmed(f).is_none() {
                        Some(q.insert_confirmed(f, filler.clone()))
                    } else {
                        None
                    }
                });
                if let Some(Some(InsertInputOutcome::Inserted { mispredicted })) = outcome {
                    if mispredicted {
                        self.mark_incorrect(f);
                    }
                    emitted.push((f, filler.clone()));
                }
            }
        }
        emitted
    }

    /// Inserts an authenticated remote input with explicit rejection diagnostics.
    pub fn receive_remote_input(
        &mut self,
        player: usize,
        frame: BeforeFrame,
        input: I,
    ) -> Result<InsertInputOutcome, RemoteInputError> {
        if !matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return Err(RemoteInputError::InvalidStatus(self.status));
        }
        if self.queues.get(player).is_some_and(|q| q.replaced(frame)) {
            return Ok(InsertInputOutcome::IgnoredRetired);
        }
        if self
            .frontier
            .committed()
            .is_some_and(|c| frame.get() <= c.get())
        {
            return Err(RemoteInputError::Committed);
        }
        if frame < self.floor_frame {
            return Err(RemoteInputError::OutOfWindow);
        }
        let q = self
            .queues
            .get_mut(player)
            .ok_or(RemoteInputError::InvalidPlayer)?;
        // Membership may supply a resolved suffix before its predecessor arrives locally.
        if let PlayerDisposition::Retired {
            effective_frame,
            replacement: ReplacementInput::RepeatLast,
        } = q.disposition
            && frame.checked_add(1) == Some(effective_frame)
            && q.repeat_value.as_ref().is_some_and(|value| *value != input)
        {
            return Err(RemoteInputError::ConflictingDuplicate);
        }
        let outcome = q.insert_confirmed(frame, input);
        let mispredicted = match outcome {
            InsertInputOutcome::Inserted { mispredicted } => mispredicted,
            InsertInputOutcome::IgnoredRetired | InsertInputOutcome::IdenticalDuplicate => false,
            InsertInputOutcome::ConflictingDuplicate => {
                return Err(RemoteInputError::ConflictingDuplicate);
            }
            InsertInputOutcome::OutOfWindow => return Err(RemoteInputError::OutOfWindow),
        };
        // The predecessor can match its prediction yet change a previously
        // simulated RepeatLast suffix. Invalidate that suffix independently.
        if let PlayerDisposition::Retired {
            effective_frame,
            replacement: ReplacementInput::RepeatLast,
        } = q.disposition
            && frame.checked_add(1) == Some(effective_frame)
            && q.repeat_value.is_none()
        {
            q.repeat_value = q.get_confirmed(frame).cloned();
            self.mark_incorrect(effective_frame);
        }
        if mispredicted {
            self.mark_incorrect(frame);
        }
        Ok(outcome)
    }
    /// Returns true if the session is runnable, has zero pending rollbacks, and every stepped tick
    /// up to `current_frame` is committed.
    #[must_use]
    pub fn is_live_world_settled(&self) -> bool {
        if !matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) || self.pending_rollback_frame().is_some()
        {
            return false;
        }
        if self.current_frame == self.floor_frame {
            return true;
        }
        self.current_frame
            .checked_sub(1)
            .is_some_and(|prev| self.frontier.committed() == Some(prev.after_step()))
    }
    pub(crate) fn confirmed_effect_horizon(&self) -> Option<CompletedTick> {
        self.frontier
            .committed()
            .or_else(|| self.floor_frame.checked_sub(1).map(BeforeFrame::after_step))
    }
    fn checkpoint_anchor(&self) -> (BeforeFrame, CheckpointAnchor) {
        let frame = self
            .frontier
            .committed()
            .and_then(CompletedTick::next_before)
            .unwrap_or(self.floor_frame);
        let anchor = CheckpointAnchor {
            basis: self.basis,
            running_prefix: self
                .settled_log
                .running_prefix_before(frame, self.floor_frame),
        };
        (frame, anchor)
    }
    fn validate_membership<Err>(
        &self,
        frame: BeforeFrame,
        same: bool,
        snapshot: Option<&SessionMembership<I>>,
    ) -> Result<Vec<MembershipSlot<I>>, RollbackAbortReason<Err>> {
        if snapshot.is_some_and(|m| m.frame != frame || m.slots.len() != self.queues.len()) {
            return Err(RollbackAbortReason::InvalidMembership);
        }
        // Resolve before reset_timeline can prune the exact predecessor. Without a
        // roster, same-timeline recovery preserves the existing decisions in place.
        let mut slots = snapshot.map(|m| m.slots.clone()).unwrap_or_default();
        for (index, q) in self.queues.iter().enumerate() {
            let slot = slots.get_mut(index);
            let (decision, value) = if let Some(slot) = slot.as_deref() {
                if (index == self.config.local_player
                    && slot.disposition != PlayerDisposition::Active)
                    || (same
                        && matches!(q.disposition, PlayerDisposition::Retired { .. })
                        && q.disposition != slot.disposition)
                {
                    return Err(RollbackAbortReason::InvalidMembership);
                }
                (&slot.disposition, slot.repeat_value.as_ref())
            } else if same {
                (&q.disposition, q.repeat_value.as_ref())
            } else {
                continue;
            };
            if let PlayerDisposition::Retired {
                effective_frame,
                replacement: ReplacementInput::RepeatLast,
            } = decision
            {
                let known = if *effective_frame == BeforeFrame::ZERO {
                    Some(&self.default_input)
                } else if same {
                    q.repeat_value
                        .as_ref()
                        .or_else(|| q.predecessor(*effective_frame))
                } else {
                    None
                };
                if let (Some(local), Some(remote)) = (known, value)
                    && local != remote
                {
                    return Err(RollbackAbortReason::InvalidMembership);
                }
                if value.is_none() && frame >= *effective_frame && (!same || known.is_none()) {
                    return Err(RollbackAbortReason::MissingPredecessor);
                }
                if same
                    && value.is_none()
                    && let (Some(slot), Some(local)) = (slot, known)
                {
                    slot.repeat_value = Some(local.clone());
                }
            } else if value.is_some() {
                return Err(RollbackAbortReason::InvalidMembership);
            }
        }
        Ok(slots)
    }
    fn matches_timeline(&self, anchor: Option<CheckpointAnchor>) -> bool {
        self.timeline_initialized && anchor.is_some_and(|a| a.basis == self.basis)
    }
    fn reset_timeline(
        &mut self,
        start: BeforeFrame,
        basis: ChecksumBasis,
        running_prefix: [u8; 32],
        same_epoch: bool,
    ) {
        let confirmed = self.confirmed_effect_horizon();
        self.current_frame = start;
        self.floor_frame = start;
        for q in &mut self.queues {
            if same_epoch {
                q.resume_confirmed(start);
            } else {
                q.reset(start);
            }
        }
        self.speculative_digests.clear();
        self.speculative_stages.clear();
        self.settled_frames.clear();
        self.first_incorrect_frame = None;
        if !same_epoch {
            self.frontier = VerificationFrontier::default();
            self.notified_committed = None;
        }
        if same_epoch && let Some(prev) = start.checked_sub(1) {
            let tick = prev.after_step();
            self.frontier.mark_materialized(tick);
            self.frontier.mark_reconciled(tick);
            self.frontier.mark_committed(tick);
        }
        self.timeline_initialized = true;
        self.basis = basis;
        self.settled_log.reset_with_prefix(running_prefix);
        if same_epoch {
            self.effects.retain_confirmed(confirmed);
        } else {
            self.effects.reset_all();
        }
    }

    fn seed_local_delay_window(&mut self, start: BeforeFrame) {
        for offset in 0..u64::from(self.input_delay) {
            if let Some(f) = start.checked_add(offset)
                && let Some(q) = self.queues.get_mut(self.config.local_player)
                && q.get_confirmed(f).is_none()
            {
                q.insert_confirmed(f, self.default_input.clone());
            }
        }
    }

    fn mark_incorrect(&mut self, frame: BeforeFrame) {
        if self
            .frontier
            .committed()
            .is_some_and(|c| frame.get() <= c.get())
        {
            return;
        }
        if frame < self.current_frame && self.first_incorrect_frame.is_none_or(|cur| frame < cur) {
            self.first_incorrect_frame = Some(frame);
        }
    }
}

// The public session types share only operations valid for both protocols.
macro_rules! common_api {
    ($name:ident) => {
        impl<S, I: Clone + PartialEq, E> $name<S, I, E> {
            /// Capture the initial world and begin a fresh match with the shared seed.
            pub fn initialize<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
                &mut self,
                b: &mut B,
                match_seed: u64,
            ) -> Result<BeforeFrame, SessionError<B::Error>> {
                let (core, cuts) = self.parts();
                let start = core.state.initialize(b, match_seed)?;
                if let Some(c) = cuts {
                    c.reset();
                }
                Ok(start)
            }
            /// Current lifecycle status.
            pub const fn status(&self) -> SessionStatus {
                self.core.state.status
            }
            /// Validated session settings.
            pub const fn config(&self) -> &RollbackConfig {
                &self.core.state.config
            }
            /// Next frame to simulate.
            pub const fn current_frame(&self) -> BeforeFrame {
                self.core.state.current_frame
            }
            /// Active local input delay in ticks.
            pub const fn input_delay(&self) -> u8 {
                self.core.state.input_delay
            }
            /// Fallback used before a player has any confirmed input.
            pub const fn default_input(&self) -> &I {
                &self.core.state.default_input
            }
            /// Monotonic confirmation high-water marks on this basis.
            pub const fn frontier(&self) -> VerificationFrontier {
                self.core.state.frontier
            }
            /// Checksum identity of this timeline.
            pub const fn basis(&self) -> ChecksumBasis {
                self.core.state.basis
            }
            /// Consume committed frames oldest first. Stopping early preserves unread frames.
            /// Installing a checkpoint resets the stream.
            pub fn drain_settled_frames(&mut self) -> impl Iterator<Item = SettledFrame<I>> + '_ {
                core::iter::from_fn(|| self.core.state.settled_frames.pop_front_owned())
            }
            /// Zero-allocation streaming drain of committed frames oldest first.
            pub fn drain_settled_frames_with(
                &mut self,
                f: impl FnMut(CompletedTick, &[I], Option<[u8; 32]>),
            ) {
                self.core.state.settled_frames.drain_with(f);
            }
            /// Retain at most this many frames (default `config.settled_log_capacity.min(256)`).
            /// Zero disables capture; excessive capacities fail cleanly without aborting.
            pub fn set_settled_frame_capacity(
                &mut self,
                cap: usize,
            ) -> Result<(), SessionConfigError> {
                let state = &mut self.core.state;
                state.settled_frames.try_resize(cap, &state.default_input)
            }
            /// Settled state digests, stage digests, and long-window forensics rollups.
            pub const fn settled_log(&self) -> &SettledPrefixLog {
                &self.core.state.settled_log
            }
            /// Configures long-window forensics rollup cadence (`stride` in ticks, `0` disables)
            /// and bounded retention capacity (`0` disables) on [`Self::settled_log`].
            pub fn set_forensics_rollup_config(&mut self, stride: u32, capacity: usize) {
                self.core
                    .state
                    .settled_log
                    .set_rollup_config(stride, capacity);
            }
            /// Retained per-stage diagnostics for a speculative or settled tick captured via
            /// `*_diagnosed` methods.
            #[must_use]
            pub fn stage_digests_at(&self, tick: CompletedTick) -> Option<&[StageDigestEntry]> {
                self.core.state.settled_log.stage_digests(tick).or_else(|| {
                    self.core
                        .state
                        .speculative_stages
                        .get(tick.get())
                        .map(Vec::as_slice)
                })
            }
            /// Read-only view of the effect queue.
            pub const fn effects(&self) -> &ConfirmedEffectQueue<E> {
                &self.core.state.effects
            }
            /// Cumulative count of replayed steps.
            pub const fn total_replay_steps(&self) -> u64 {
                self.core.state.total_replay_steps
            }
            /// Earliest prediction requiring correction.
            pub fn pending_rollback_frame(&self) -> Option<BeforeFrame> {
                self.core.state.pending_rollback_frame()
            }
            /// Whether the live host is exactly at the settled boundary.
            pub fn is_live_world_settled(&self) -> bool {
                self.core.state.is_live_world_settled()
            }
            /// Deliver only irreversible effects, at most once per effect ID.
            pub fn drain_confirmed_effects(
                &mut self,
            ) -> impl Iterator<Item = (crate::EffectId, E)> {
                let s = &mut self.core.state;
                s.confirmed_effect_horizon()
                    .map(|tick| s.effects.drain_confirmed(tick))
                    .into_iter()
                    .flatten()
            }
            /// Confirm the local sample at the active delay offset.
            pub fn submit_local_input(
                &mut self,
                input: I,
            ) -> Result<(BeforeFrame, I), SubmitInputError> {
                self.core.state.submit_local_input(input)
            }
            /// Fill new delay slots and return the newly confirmed inputs.
            pub fn increase_input_delay(&mut self, delay: u8, filler: &I) -> Vec<(BeforeFrame, I)> {
                self.core.state.increase_input_delay(delay, filler)
            }
            /// Insert an authenticated remote sample and report conflicting duplicates.
            pub fn receive_remote_input(
                &mut self,
                player: usize,
                frame: BeforeFrame,
                input: I,
            ) -> Result<InsertInputOutcome, RemoteInputError> {
                let (core, cuts) = self.parts();
                let result = core.state.receive_remote_input(player, frame, input)?;
                if cuts.is_none()
                    && let Some(f) = core.state.all_players_confirmed_through()
                {
                    core.state.frontier.mark_materialized(f.after_step());
                }
                Ok(result)
            }
            /// Replay pending corrections without advancing live time.
            pub fn execute_reconcile<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
                &mut self,
                b: &mut B,
                p: &impl InputPredictor<I>,
                t: &mut impl TelemetrySink,
            ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>> {
                let (core, cuts) = self.parts();
                core.reconcile(cuts, b, p, t, None, |_| None)
            }
            /// Replay pending corrections while capturing per-stage [`DeterminismDiagnostics`]
            /// into the session's transactional stage history and [`SettledPrefixLog`] rollups.
            pub fn execute_reconcile_diagnosed<
                B: RollbackBackend<Snapshot = S, Input = I, Effect = E> + DeterminismDiagnostics,
            >(
                &mut self,
                b: &mut B,
                p: &impl InputPredictor<I>,
                t: &mut impl TelemetrySink,
            ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>> {
                let (core, cuts) = self.parts();
                core.reconcile(cuts, b, p, t, None, |backend| Some(backend.stage_digests()))
            }
            /// Reconcile pending corrections and attempt one new step.
            pub fn execute_advance<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
                &mut self,
                b: &mut B,
                p: &impl InputPredictor<I>,
                t: &mut impl TelemetrySink,
            ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>> {
                let reconciled = self.execute_reconcile(b, p, t)?;
                self.advance_reconciled(b, p, t, reconciled)
            }
            /// Reconcile pending corrections and attempt one new step while capturing per-stage
            /// [`DeterminismDiagnostics`] into the session's transactional stage history and
            /// [`SettledPrefixLog`] rollups.
            pub fn execute_advance_diagnosed<
                B: RollbackBackend<Snapshot = S, Input = I, Effect = E> + DeterminismDiagnostics,
            >(
                &mut self,
                b: &mut B,
                p: &impl InputPredictor<I>,
                t: &mut impl TelemetrySink,
            ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>> {
                let reconciled = self.execute_reconcile_diagnosed(b, p, t)?;
                self.advance_reconciled_with_stages(b, p, t, reconciled, |backend| {
                    Some(backend.stage_digests())
                })
            }
            pub(crate) fn advance_reconciled<
                B: RollbackBackend<Snapshot = S, Input = I, Effect = E>,
            >(
                &mut self,
                b: &mut B,
                p: &impl InputPredictor<I>,
                t: &mut impl TelemetrySink,
                reconciled: ReconcileOutcome,
            ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>> {
                self.advance_reconciled_with_stages(b, p, t, reconciled, |_| None)
            }
            pub(crate) fn advance_reconciled_with_stages<
                B: RollbackBackend<Snapshot = S, Input = I, Effect = E>,
            >(
                &mut self,
                b: &mut B,
                p: &impl InputPredictor<I>,
                t: &mut impl TelemetrySink,
                reconciled: ReconcileOutcome,
                extract_stages: fn(&B) -> Option<&[StageDigestEntry]>,
            ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>> {
                let (core, cuts) = self.parts();
                core.advance_forward(cuts, b, p, t, reconciled, extract_stages)
                    .map_err(|mut abort| {
                        abort.reconciled_before_abort = Some(reconciled);
                        abort
                    })
            }
            /// Export the settled checkpoint while preserving the speculative host.
            pub fn export_portable_checkpoint<
                B: RollbackBackend<Snapshot = S, Input = I, Effect = E, Error = Err>
                    + PortableCheckpoint<Error = Err>,
                Err,
            >(
                &mut self,
                b: &mut B,
                out: &mut Vec<u8>,
                t: &mut impl TelemetrySink,
            ) -> Result<(BeforeFrame, CheckpointAnchor), RollbackAbort<Err>> {
                self.core.export(b, out, t)
            }
            /// Install a checkpoint transactionally and establish its delay line.
            pub fn apply_portable_checkpoint<
                B: RollbackBackend<Snapshot = S, Input = I, Effect = E, Error = Err>
                    + PortableCheckpoint<Error = Err>,
                Err,
            >(
                &mut self,
                b: &mut B,
                bytes: &[u8],
                anchor: Option<CheckpointAnchor>,
                policy: CheckpointDelayPolicy<'_, I>,
                t: &mut impl TelemetrySink,
            ) -> Result<BeforeFrame, RollbackAbort<Err>> {
                let (core, cuts) = self.parts();
                core.install(cuts, b, bytes, (anchor, None), policy, t)
            }
            /// Recycle retained snapshots and permanently close the session.
            pub fn close<B: RollbackBackend<Snapshot = S>>(&mut self, b: &mut B) {
                self.core.state.ring.clear(b);
                self.core.state.status = SessionStatus::Closed;
            }
        }
    };
}
common_api!(DeterministicSession);
common_api!(AuthoritativeSession);
impl<S, I: Clone + PartialEq, E> DeterministicSession<S, I, E> {
    /// Create an uninitialized deterministic session with validated bounds.
    pub fn new(config: RollbackConfig, default_input: I) -> Result<Self, SessionConfigError> {
        Ok(Self {
            core: RollbackCore::new(config, default_input)?,
        })
    }
    fn parts(&mut self) -> (&mut RollbackCore<S, I, E>, Option<&mut ScopeCutState>) {
        (&mut self.core, None)
    }
    pub(crate) fn reconcile_with_stages<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        b: &mut B,
        p: &impl InputPredictor<I>,
        t: &mut impl TelemetrySink,
        extract_stages: fn(&B) -> Option<&[StageDigestEntry]>,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>> {
        self.core.reconcile(None, b, p, t, None, extract_stages)
    }
    /// Export alongside the settled checkpoint before accepting any further commands.
    pub fn export_membership(&self) -> SessionMembership<I> {
        let state = &self.core.state;
        let (frame, anchor) = state.checkpoint_anchor();
        SessionMembership {
            frame,
            anchor,
            slots: state
                .queues
                .iter()
                .map(|q| MembershipSlot {
                    disposition: q.disposition.clone(),
                    repeat_value: q.repeat_value.clone(),
                })
                .collect(),
        }
    }
    /// Install a coordinator-authenticated snapshot and its membership in one rescue transaction.
    pub fn install_portable_checkpoint_with_membership<B, Err>(
        &mut self,
        b: &mut B,
        bytes: &[u8],
        membership: &SessionMembership<I>,
        policy: CheckpointDelayPolicy<'_, I>,
        t: &mut impl TelemetrySink,
    ) -> Result<BeforeFrame, RollbackAbort<Err>>
    where
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E, Error = Err>
            + PortableCheckpoint<Error = Err>,
    {
        self.core.install(
            None,
            b,
            bytes,
            (Some(membership.anchor), Some(membership)),
            policy,
            t,
        )
    }
    /// Current membership of a slot, including disconnected and retired players.
    pub fn player_disposition(&self, player: usize) -> Option<&PlayerDisposition<I>> {
        Some(&self.core.state.queues.get(player)?.disposition)
    }
    fn remote_queue(
        &mut self,
        player: usize,
    ) -> Result<&mut InputQueue<I>, PlayerDispositionError> {
        if player == self.config().local_player {
            return Err(PlayerDispositionError::LocalPlayer);
        }
        self.core
            .state
            .queues
            .get_mut(player)
            .ok_or(PlayerDispositionError::InvalidPlayer)
    }
    fn set_membership(
        &mut self,
        player: usize,
        disposition: PlayerDisposition<I>,
    ) -> Result<(), PlayerDispositionError> {
        let queue = self.remote_queue(player)?;
        if matches!(queue.disposition, PlayerDisposition::Retired { .. }) {
            return Err(PlayerDispositionError::AlreadyRetired);
        }
        queue.disposition = disposition;
        Ok(())
    }
    /// Preserve all predictions and confirmations while waiting for reconnection.
    pub fn set_player_reconnecting(&mut self, player: usize) -> Result<(), PlayerDispositionError> {
        self.set_membership(player, PlayerDisposition::Reconnecting)
    }
    /// Reattach a remote slot without clearing history.
    pub fn reactivate_player(&mut self, player: usize) -> Result<(), PlayerDispositionError> {
        self.set_membership(player, PlayerDisposition::Active)
    }
    /// Install a host-coordinated retirement. Every surviving host must agree on
    /// the frame and policy. Missing inputs before the boundary still gate commit.
    pub fn retire_player(
        &mut self,
        player: usize,
        effective_frame: BeforeFrame,
        replacement: ReplacementInput<I>,
    ) -> Result<RetireOutcome, PlayerDispositionError> {
        let decision = PlayerDisposition::Retired {
            effective_frame,
            replacement,
        };
        let old = &self.remote_queue(player)?.disposition;
        if *old == decision {
            return Ok(RetireOutcome::AlreadyRetired);
        }
        if matches!(old, PlayerDisposition::Retired { .. }) {
            return Err(PlayerDispositionError::AlreadyRetired);
        }
        if !self.core.state.runnable() {
            return Err(PlayerDispositionError::InvalidSession);
        }
        if effective_frame < self.input_window_origin()
            || self
                .frontier()
                .committed()
                .is_some_and(|t| effective_frame.get() <= t.get())
        {
            return Err(PlayerDispositionError::Committed);
        }
        let origin = self.input_window_origin();
        let default = (effective_frame == BeforeFrame::ZERO).then(|| self.default_input().clone());
        let q = self.remote_queue(player)?;
        if matches!(
            decision,
            PlayerDisposition::Retired {
                replacement: ReplacementInput::RepeatLast,
                ..
            }
        ) {
            let value = default.or_else(|| q.predecessor(effective_frame).cloned());
            if effective_frame == origin && value.is_none() {
                return Err(PlayerDispositionError::MissingPredecessor);
            }
            q.repeat_value = value;
        }
        q.disposition = decision;
        self.core.state.mark_incorrect(effective_frame);
        Ok(RetireOutcome::Retired)
    }
    /// Highest input frame confirmed continuously by every player.
    pub fn all_players_confirmed_through(&self) -> Option<BeforeFrame> {
        self.core.state.all_players_confirmed_through()
    }
    pub(crate) const fn timeline_initialized(&self) -> bool {
        self.core.state.timeline_initialized
    }
    pub(crate) fn matches_timeline(&self, anchor: Option<CheckpointAnchor>) -> bool {
        self.core.state.matches_timeline(anchor)
    }
    pub(crate) fn local_input_floor(&self) -> BeforeFrame {
        self.core
            .state
            .queues
            .get(self.config().local_player)
            .map_or(self.current_frame(), InputQueue::floor_frame)
    }
    /// Read a retained local confirmation from the simulation queue.
    pub fn local_input(&self, f: BeforeFrame) -> Option<&I> {
        self.core
            .state
            .queues
            .get(self.config().local_player)?
            .get_confirmed(f)
    }

    /// Builds a semantic Mode A [`FastAckMessage::InputAck`] for remote `player`.
    #[must_use]
    pub fn build_input_ack_for(
        &self,
        player: usize,
        membership_epoch: u32,
    ) -> Option<FastAckMessage> {
        self.core
            .state
            .queues
            .get(player)
            .map(|q| q.build_input_ack(membership_epoch))
    }

    /// First input frame of the active window, independent of the checksum epoch's origin.
    #[must_use]
    pub const fn input_window_origin(&self) -> BeforeFrame {
        self.core.state.floor_frame
    }
    /// Verifies a remote peer's settled digest at `tick` against [`SettledPrefixLog`].
    ///
    /// Returns explicit [`DigestVerifyOutcome`] distinguishing match, divergence, basis mismatch,
    /// and missing local entry. `first_divergent_tick` / `first_divergent_stage` remain `None`
    /// unless separately proven via prefix bisection or remote stage-digest comparison.
    pub fn verify_remote_digest<T: TelemetrySink>(
        &mut self,
        sample: RemoteDigestSample<'_>,
        diagnostics: Option<&dyn DeterminismDiagnostics>,
        telemetry: &mut T,
    ) -> DigestVerifyOutcome {
        self.verify_remote_stages(
            sample,
            diagnostics.map(DeterminismDiagnostics::stage_digests),
            telemetry,
        )
    }
    pub(crate) fn verify_remote_stages<T: TelemetrySink>(
        &mut self,
        sample: RemoteDigestSample<'_>,
        diagnostics: Option<&[StageDigestEntry]>,
        telemetry: &mut T,
    ) -> DigestVerifyOutcome {
        let (local_basis, local_digest, remote_digest) = match sample.digest {
            DigestKind::PerTick(d) => {
                let Some(local) = self.core.state.settled_log.get(sample.tick) else {
                    return DigestVerifyOutcome::MissingLocalEntry;
                };
                (local.basis_token, local.state_digest, d)
            }
            DigestKind::CumulativePrefix(d) => {
                let Some((basis, prefix)) = self.core.state.settled_log.prefix_at(sample.tick)
                else {
                    return DigestVerifyOutcome::MissingLocalEntry;
                };
                (basis, prefix, d)
            }
        };
        if local_basis != sample.basis_token {
            return DigestVerifyOutcome::BasisMismatch {
                local_basis,
                remote_basis: sample.basis_token,
            };
        }
        if local_digest == remote_digest {
            return DigestVerifyOutcome::Match;
        }
        let local_stages =
            diagnostics.or_else(|| self.core.state.settled_log.stage_digests(sample.tick));
        let div_stage = match (local_stages, sample.stage_digests) {
            (Some(d), Some(rem)) => first_divergent_stage(d, rem),
            _ => None,
        };
        let report = DesyncReport {
            peer: sample.peer,
            detected_tick: sample.tick,
            last_matched_tick: None,
            first_divergent_tick: None,
            local_digest,
            remote_digest,
            basis_token: local_basis,
            first_divergent_stage: div_stage,
        };
        telemetry.on_event(TelemetryEvent::DesyncDetected {
            peer: sample.peer,
            tick: sample.tick,
        });
        self.record_desync_detected();
        DigestVerifyOutcome::Diverged(report)
    }
    /// Applies the configured policy to a verified digest mismatch.
    pub fn record_desync_detected(&mut self) {
        // Terminal/fault statuses (`Closed`, `Poisoned`, `Halted`) MUST NOT be overwritten by a
        // late arriving digest comparison.
        if matches!(
            self.core.state.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs | SessionStatus::Synchronizing
        ) {
            match self.config().desync_policy {
                DesyncPolicy::DetectAndReport => {}
                DesyncPolicy::TriggerResync => {
                    self.core.state.status = SessionStatus::Resynchronizing(ResyncReason::Desync)
                }
                DesyncPolicy::Halt => self.core.state.status = SessionStatus::Halted,
            }
        }
    }
}
impl<S, I: Clone + PartialEq, E> AuthoritativeSession<S, I, E> {
    /// Create an authoritative session with a nonzero prediction window.
    pub fn new(config: RollbackConfig, default_input: I) -> Result<Self, SessionConfigError> {
        if config.max_prediction == 0 {
            return Err(SessionConfigError::InvalidPredictionHorizon);
        }
        let mut cuts = ScopeCutState::default();
        cuts.required.insert(ScopeId::DEFAULT);
        Ok(Self {
            core: RollbackCore::new(config, default_input)?,
            cuts,
        })
    }
    fn parts(&mut self) -> (&mut RollbackCore<S, I, E>, Option<&mut ScopeCutState>) {
        (&mut self.core, Some(&mut self.cuts))
    }
    /// Earliest input frame still eligible for an authoritative correction.
    pub(crate) const fn floor_frame(&self) -> BeforeFrame {
        self.core.state.floor_frame
    }
    /// Corrections invalidated by a later replay.
    pub fn invalidated_authoritative_patches(&self) -> &[(ScopeId, CompletedTick)] {
        &self.cuts.invalidated
    }
    pub(crate) fn pending_cut_rewind(&self) -> Option<BeforeFrame> {
        self.cuts.restore_frame
    }
    /// Consume pending invalidation notifications.
    pub fn drain_invalidated_authoritative_patches(
        &mut self,
    ) -> impl Iterator<Item = (ScopeId, CompletedTick)> {
        self.cuts.restore_frame = None;
        self.cuts.invalidated.drain(..)
    }
    /// Replace the required scopes, falling back to the default scope for an empty set.
    pub fn set_required_scopes(&mut self, scopes: &[ScopeId]) {
        self.cuts.required.clear();
        self.cuts.required.extend(scopes.iter().copied());
        if scopes.is_empty() {
            self.cuts.required.insert(ScopeId::DEFAULT);
        }
        self.core.state.commit(Some(&mut self.cuts));
    }
    /// Historical high-water mark. Branch eligibility is always recomputed from current scope cuts.
    pub fn effective_mode_b_materialized(&self) -> Option<CompletedTick> {
        self.frontier().materialized()
    }
    /// Current scope coverage, which can lag the high-water mark after replay or a scope change.
    pub fn branch_materialized(&self) -> Option<CompletedTick> {
        self.cuts.minimum(&self.cuts.materialized)
    }
    /// Minimum reconciled tick on the current branch across required scopes.
    pub fn effective_mode_b_reconciled(&self) -> Option<CompletedTick> {
        self.core.state.safe_horizon(Some(&self.cuts))
    }
    /// Record materialization of a complete authoritative scope cut.
    pub fn record_authoritative_cut(&mut self, scope: ScopeId, tick: CompletedTick) -> bool {
        let state = &mut self.core.state;
        if !state.runnable() || tick.get() < state.floor_frame.get() {
            return false;
        }
        self.cuts
            .materialized
            .entry(scope)
            .and_modify(|v| *v = (*v).max(tick))
            .or_insert(tick);
        if let Some(t) = self.cuts.minimum(&self.cuts.materialized) {
            state.frontier.mark_materialized(t);
        }
        true
    }
    /// Confirm reconciliation of a simulated tick on the active branch.
    pub fn confirm_authoritative_reconciled(
        &mut self,
        scope: ScopeId,
        tick: CompletedTick,
        digest: AuthoritativeDigest,
    ) -> bool {
        let state = &mut self.core.state;
        if !state.runnable()
            || tick.get() < state.floor_frame.get()
            || tick.get() >= state.current_frame.get()
            || state
                .pending_rollback_frame()
                .is_some_and(|f| f.get() <= tick.get())
            || self.cuts.materialized.get(&scope).is_none_or(|&v| v < tick)
        {
            return false;
        }
        self.cuts
            .reconciled
            .entry(scope)
            .and_modify(|v| *v = (*v).max(tick))
            .or_insert(tick);
        if let AuthoritativeDigest::Corrected(d) = digest {
            self.cuts.corrected_ticks.insert(tick);
            if state.frontier.committed().is_none_or(|c| c < tick) {
                state.speculative_stages.remove(tick.get());
                if state.should_digest_tick(tick) {
                    state.speculative_digests.insert(tick.get(), d);
                }
            }
        }
        state.commit(Some(&mut self.cuts));
        true
    }
    #[allow(clippy::too_many_arguments)]
    /// Correct the boundary after a tick and replay its suffix atomically.
    pub fn execute_authoritative_reconcile<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E>,
    >(
        &mut self,
        b: &mut B,
        scope: ScopeId,
        tick: CompletedTick,
        apply: impl FnMut(CompletedTick, &mut B) -> Result<(), B::Error>,
        effects: EffectReconcile<'_, E>,
        p: &impl InputPredictor<I>,
        t: &mut impl TelemetrySink,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>> {
        self.execute_authoritative_reconcile_scopes(b, &[scope], tick, apply, effects, p, t)
    }
    #[allow(clippy::too_many_arguments)]
    /// Correct the boundary after a tick and replay its suffix atomically while capturing
    /// per-stage [`DeterminismDiagnostics`].
    pub fn execute_authoritative_reconcile_diagnosed<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E> + DeterminismDiagnostics,
    >(
        &mut self,
        b: &mut B,
        scope: ScopeId,
        tick: CompletedTick,
        apply: impl FnMut(CompletedTick, &mut B) -> Result<(), B::Error>,
        effects: EffectReconcile<'_, E>,
        p: &impl InputPredictor<I>,
        t: &mut impl TelemetrySink,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>> {
        self.execute_authoritative_reconcile_scopes_diagnosed(
            b,
            &[scope],
            tick,
            apply,
            effects,
            p,
            t,
        )
    }
    #[allow(clippy::too_many_arguments)]
    /// Correct all listed scopes together at the boundary after a tick and replay its suffix atomically.
    pub fn execute_authoritative_reconcile_scopes<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E>,
    >(
        &mut self,
        b: &mut B,
        scopes: &[ScopeId],
        tick: CompletedTick,
        mut apply: impl FnMut(CompletedTick, &mut B) -> Result<(), B::Error>,
        effects: EffectReconcile<'_, E>,
        p: &impl InputPredictor<I>,
        t: &mut impl TelemetrySink,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>> {
        self.core.reconcile(
            Some(&mut self.cuts),
            b,
            p,
            t,
            Some(Correction {
                scopes,
                tick,
                apply: &mut apply,
                effects,
            }),
            |_| None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    /// Correct all listed scopes together at the boundary after a tick and replay its suffix
    /// atomically while capturing per-stage [`DeterminismDiagnostics`].
    pub fn execute_authoritative_reconcile_scopes_diagnosed<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E> + DeterminismDiagnostics,
    >(
        &mut self,
        b: &mut B,
        scopes: &[ScopeId],
        tick: CompletedTick,
        mut apply: impl FnMut(CompletedTick, &mut B) -> Result<(), B::Error>,
        effects: EffectReconcile<'_, E>,
        p: &impl InputPredictor<I>,
        t: &mut impl TelemetrySink,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>> {
        self.core.reconcile(
            Some(&mut self.cuts),
            b,
            p,
            t,
            Some(Correction {
                scopes,
                tick,
                apply: &mut apply,
                effects,
            }),
            |backend| Some(backend.stage_digests()),
        )
    }
}
