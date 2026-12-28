//! Single-owner transactional `RollbackSession` and `RollbackConfig`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::diagnostics::{DesyncReport, TelemetryEvent, TelemetrySink};
use crate::identity::ScopeId;
use crate::timeline::{BeforeFrame, CompletedTick, VerificationFrontier};
use crate::transport::FastAckMessage;

use super::{
    AuthoritativeDigest, AuthoritativePatch, CheckpointAnchor, CheckpointDelayPolicy,
    ChecksumBasis, ConfirmedEffectQueue, DesyncPolicy, DeterminismDiagnostics, DigestVerifyOutcome,
    EffectfulBackend, InputPredictor, InputQueue, InsertInputOutcome, PortableCheckpoint,
    RemoteDigestSample, RemoteInputError, RescueFailure, RollbackAbort, RollbackAbortReason,
    RollbackBackend, SessionConfigError, SessionError, SessionMode, SessionStatus,
    SettledPrefixLog, SimulationPass, SnapshotRing, StepContext, SubmitInputError,
    first_divergent_stage,
};

type StepFn<B, E> = fn(
    &mut B,
    BeforeFrame,
    &[<B as RollbackBackend>::Input],
    &mut StepContext<'_, E>,
) -> Result<(), <B as RollbackBackend>::Error>;
fn plain_step<B: RollbackBackend, E>(
    backend: &mut B,
    f: BeforeFrame,
    inputs: &[B::Input],
    _: &mut StepContext<'_, E>,
) -> Result<(), B::Error> {
    backend.step(f, inputs)
}
type Patch<'a, B, E> = (ScopeId, CompletedTick, &'a mut dyn AuthoritativePatch<B, E>);
/// Configuration for [`RollbackSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackConfig {
    /// Correctness mode contract (`DeterministicRollback` or `AuthoritativeState`; Mode C uses
    /// [`crate::RelayAuthorityTable`] or `reelback-relay` outside this session).
    pub mode: SessionMode,
    /// Number of player input slots.
    pub player_count: usize,
    /// Dense index of the local player (`0..player_count`).
    pub local_player: usize,
    /// Maximum speculative prediction horizon in ticks (`0` = lockstep).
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
    /// where `tick % N == 0`, `0` = skip per-tick `state_digest()` for maximum rollback FPS).
    pub digest_interval: u32,
    /// Deterministic seed initializing [`ChecksumBasis`].
    pub match_seed: u64,
    /// Action taken upon confirmed desync.
    pub desync_policy: DesyncPolicy,
}

/// Maximum supported players per [`RollbackSession`] (bounds staging capacity safely).
const MAX_ROLLBACK_PLAYERS: usize = 256;
/// Maximum supported snapshot ring capacity per [`RollbackSession`].
const MAX_SNAPSHOT_CAPACITY: usize = 4096;
/// Maximum supported input queue capacity per [`RollbackSession`].
const MAX_INPUT_CAPACITY: usize = 8192;
/// Maximum supported settled prefix log retention per [`RollbackSession`].
const MAX_SETTLED_LOG_CAPACITY: usize = 65_536;

impl RollbackConfig {
    /// Validates invariants required before constructing a session.
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        if matches!(self.mode, SessionMode::SharedRelayAuthority) {
            return Err(SessionConfigError::UnsupportedMode(self.mode));
        }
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
        let min_snap = usize::from(self.max_prediction) + 1;
        if self.snapshot_capacity < min_snap {
            return Err(SessionConfigError::InsufficientSnapshotCapacity);
        }
        if self.snapshot_capacity > MAX_SNAPSHOT_CAPACITY {
            return Err(SessionConfigError::CapacityLimitExceeded);
        }
        let min_input = usize::from(self.max_prediction) + usize::from(self.max_input_delay) + 1;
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

/// Outcome of one [`RollbackSession::execute_reconcile`] transaction.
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

/// Outcome of one [`RollbackSession::execute_advance`] tick.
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

/// Single-owner transactional rollback session coordinating snapshots, inputs, effects,
/// mode-gated commits, and settled BLAKE3 verification (ADR-0004).
pub struct RollbackSession<S, I, E = ()> {
    config: RollbackConfig,
    status: SessionStatus,
    current_frame: BeforeFrame,
    floor_frame: BeforeFrame,
    input_delay: u8,
    default_input: I,
    ring: SnapshotRing<S>,
    rescue_slot: Option<S>,
    queues: Vec<InputQueue<I>>,
    local_sent_history: BTreeMap<BeforeFrame, I>,
    trimmed_through: Option<BeforeFrame>,
    speculative_digests: BTreeMap<CompletedTick, [u8; 32]>,
    first_incorrect_frame: Option<BeforeFrame>,
    required_mode_b_scopes: BTreeSet<ScopeId>,
    scope_materialized: BTreeMap<ScopeId, CompletedTick>,
    scope_reconciled: BTreeMap<ScopeId, CompletedTick>,
    applied_authoritative_patches: BTreeSet<(ScopeId, CompletedTick)>,
    invalidated_authoritative_patches: Vec<(ScopeId, CompletedTick)>,
    frontier: VerificationFrontier,
    basis: ChecksumBasis,
    timeline_generation: u64,
    settled_log: SettledPrefixLog,
    effectful_active: bool,
    effects: ConfirmedEffectQueue<E>,
    total_replay_steps: u64,
    /// Reusable hot-path scratch buffers eliminating steady-state heap allocations in
    /// `execute_advance` and `execute_reconcile` (`P2-22`).
    frame_inputs_scratch: Vec<I>,
    staged_preds_scratch: Vec<(usize, BeforeFrame, Option<I>)>,
    reconcile_inputs_scratch: Vec<I>,
    staged_snaps_scratch: Vec<(BeforeFrame, Option<S>)>,
    staged_digests_scratch: Vec<(CompletedTick, [u8; 32])>,
}

impl<S, I: Clone + PartialEq, E> RollbackSession<S, I, E> {
    /// Constructs a validated session starting in [`SessionStatus::Synchronizing`].
    pub fn new(config: RollbackConfig, default_input: I) -> Result<Self, SessionConfigError> {
        config.validate()?;
        let mut queues = Vec::with_capacity(config.player_count);
        for _ in 0..config.player_count {
            queues.push(InputQueue::new(config.input_capacity, BeforeFrame::ZERO));
        }
        let mut required_mode_b_scopes = BTreeSet::new();
        required_mode_b_scopes.insert(ScopeId::DEFAULT);
        let max_steps = usize::from(config.max_prediction).saturating_add(1);
        let max_step_inputs = max_steps.saturating_mul(config.player_count);
        Ok(Self {
            status: SessionStatus::Synchronizing,
            current_frame: BeforeFrame::ZERO,
            floor_frame: BeforeFrame::ZERO,
            input_delay: config.initial_input_delay,
            default_input,
            ring: SnapshotRing::new(config.snapshot_capacity),
            rescue_slot: None,
            queues,
            local_sent_history: BTreeMap::new(),
            trimmed_through: None,
            speculative_digests: BTreeMap::new(),
            first_incorrect_frame: None,
            required_mode_b_scopes,
            scope_materialized: BTreeMap::new(),
            scope_reconciled: BTreeMap::new(),
            applied_authoritative_patches: BTreeSet::new(),
            invalidated_authoritative_patches: Vec::new(),
            frontier: VerificationFrontier::default(),
            basis: ChecksumBasis::new(config.match_seed, BeforeFrame::ZERO),
            timeline_generation: 0,
            settled_log: SettledPrefixLog::new(config.settled_log_capacity),
            effectful_active: false,
            effects: ConfirmedEffectQueue::new(),
            total_replay_steps: 0,
            frame_inputs_scratch: Vec::with_capacity(config.player_count),
            staged_preds_scratch: Vec::with_capacity(max_step_inputs),
            reconcile_inputs_scratch: Vec::with_capacity(max_step_inputs),
            staged_snaps_scratch: Vec::with_capacity(max_steps),
            staged_digests_scratch: Vec::with_capacity(max_steps),
            config,
        })
    }

    /// Captures the host's initial state transactionally, seeds initial delay frames with
    /// `default_input`, and transitions to [`SessionStatus::Running`].
    ///
    /// Stages `backend.capture` BEFORE clearing any prior ring/metadata so a capture error leaves
    /// existing session state intact.
    pub fn initialize_from_host<B>(
        &mut self,
        backend: &mut B,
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
        self.ring.clear(backend);
        backend.recycle_slot(&mut self.rescue_slot);
        self.reset_timeline(
            start,
            ChecksumBasis::new(self.config.match_seed, start),
            [0u8; 32],
            false,
        );
        self.ring.install_committed(backend, start, staged);
        self.seed_local_delay_window(start);
        self.status = SessionStatus::Running;
        Ok(start)
    }

    /// Current session lifecycle status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> SessionStatus {
        self.status
    }

    /// Session configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &RollbackConfig {
        &self.config
    }

    /// Current pre-step simulation frame.
    #[inline]
    #[must_use]
    pub const fn current_frame(&self) -> BeforeFrame {
        self.current_frame
    }

    /// Active discrete input delay in ticks.
    #[inline]
    #[must_use]
    pub const fn input_delay(&self) -> u8 {
        self.input_delay
    }

    /// Four-stage verification frontier.
    #[inline]
    #[must_use]
    pub const fn frontier(&self) -> VerificationFrontier {
        self.frontier
    }

    /// Active [`ChecksumBasis`].
    #[inline]
    #[must_use]
    pub const fn basis(&self) -> ChecksumBasis {
        self.basis
    }

    /// Settled confirmed BLAKE3 prefix log.
    #[inline]
    #[must_use]
    pub const fn settled_log(&self) -> &SettledPrefixLog {
        &self.settled_log
    }

    /// Mutable access to the transactional confirmed effect queue.
    #[inline]
    pub fn effects_mut(&mut self) -> &mut ConfirmedEffectQueue<E> {
        &mut self.effects
    }

    /// Read-only access to the confirmed effect queue.
    #[inline]
    #[must_use]
    pub const fn effects(&self) -> &ConfirmedEffectQueue<E> {
        &self.effects
    }

    /// Cumulative rollback replay steps executed across the session.
    #[inline]
    #[must_use]
    pub const fn total_replay_steps(&self) -> u64 {
        self.total_replay_steps
    }

    /// Local player's sent input history for [`super::pack_adaptive_input_bundle`].
    #[inline]
    #[must_use]
    pub const fn local_sent_history(&self) -> &BTreeMap<BeforeFrame, I> {
        &self.local_sent_history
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
            let c = q.confirmed_contiguous()?;
            min_frame = Some(match min_frame {
                Some(cur) if cur < c => cur,
                _ => c,
            });
        }
        min_frame
    }

    /// Builds a semantic Mode A [`FastAckMessage::InputAck`] for remote `player`.
    #[must_use]
    pub fn build_input_ack_for(
        &self,
        player: usize,
        membership_epoch: u32,
    ) -> Option<FastAckMessage> {
        self.queues
            .get(player)
            .map(|q| q.build_input_ack(membership_epoch))
    }

    /// First input frame of the active window, independent of the checksum epoch's origin.
    #[must_use]
    pub const fn input_window_origin(&self) -> BeforeFrame {
        self.floor_frame
    }

    /// Corrections lost to replay since the last drain or checkpoint installation.
    #[must_use]
    pub fn invalidated_authoritative_patches(&self) -> &[(ScopeId, CompletedTick)] {
        &self.invalidated_authoritative_patches
    }

    /// Takes the invalidation notifications. Reapply needed corrections in tick order.
    pub fn drain_invalidated_authoritative_patches(&mut self) -> Vec<(ScopeId, CompletedTick)> {
        core::mem::take(&mut self.invalidated_authoritative_patches)
    }

    /// Mode B: Declares the set of required authoritative [`ScopeId`]s that must ALL materialize
    /// and reconcile before the Mode B committed frontier advances (ADR-0004).
    ///
    /// Passing an empty slice falls back safely to `[ScopeId::DEFAULT]`.
    pub fn set_required_mode_b_scopes(&mut self, scopes: &[ScopeId]) {
        self.required_mode_b_scopes.clear();
        if scopes.is_empty() {
            self.required_mode_b_scopes.insert(ScopeId::DEFAULT);
        } else {
            for &s in scopes {
                self.required_mode_b_scopes.insert(s);
            }
        }
        if matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            if let Some(min_mat) =
                Self::min_scope_tick(&self.required_mode_b_scopes, &self.scope_materialized)
            {
                self.frontier.mark_materialized(min_mat);
            }
            if let Some(min_rec) = self.effective_mode_b_reconciled() {
                self.frontier.mark_reconciled(min_rec);
                self.try_advance_committed();
                self.refresh_waiting_status();
            }
        }
    }

    /// Mode B: Records that an authoritative [`crate::replication::ConfirmationCutTracker`]
    /// completed materialization for `(scope, tick)`.
    ///
    /// Advances `frontier.materialized` strictly to the minimum materialized tick across all
    /// required Mode B scopes. Ignored if the session is not in Mode B or not runnable.
    pub fn record_authoritative_cut_for_scope(
        &mut self,
        scope: ScopeId,
        tick: CompletedTick,
    ) -> bool {
        if self.config.mode != SessionMode::AuthoritativeState
            || !matches!(
                self.status,
                SessionStatus::Running | SessionStatus::WaitingForInputs
            )
        {
            return false;
        }
        if self
            .scope_materialized
            .get(&scope)
            .is_none_or(|&cur| tick > cur)
        {
            self.scope_materialized.insert(scope, tick);
        }
        if let Some(min_mat) =
            Self::min_scope_tick(&self.required_mode_b_scopes, &self.scope_materialized)
        {
            self.frontier.mark_materialized(min_mat);
        }
        true
    }

    /// Mode B: Convenience single-scope wrapper delegating to [`ScopeId::DEFAULT`].
    pub fn record_authoritative_cut(&mut self, tick: CompletedTick) {
        let _ = self.record_authoritative_cut_for_scope(ScopeId::DEFAULT, tick);
    }

    /// Mode B: Confirms that authoritative state for `(scope, tick)` (`<= scope materialized`)
    /// has been reconciled against the local world, optionally supplying the post-reconciliation
    /// `reconciled_digest` to record into [`SettledPrefixLog`] when `tick` commits.
    ///
    /// Advances `frontier.reconciled` and `committed` strictly to the minimum reconciled tick
    /// across all required Mode B scopes.
    pub fn confirm_authoritative_reconciled_for_scope(
        &mut self,
        scope: ScopeId,
        tick: CompletedTick,
        reconciled_digest: Option<[u8; 32]>,
    ) -> bool {
        if self.config.mode != SessionMode::AuthoritativeState
            || !matches!(
                self.status,
                SessionStatus::Running | SessionStatus::WaitingForInputs
            )
        {
            return false;
        }
        if self
            .scope_materialized
            .get(&scope)
            .is_none_or(|&mat| tick > mat)
        {
            return false;
        }
        if self
            .scope_reconciled
            .get(&scope)
            .is_none_or(|&cur| tick > cur)
        {
            self.scope_reconciled.insert(scope, tick);
        }
        if let Some(digest) = reconciled_digest
            && self.should_digest_tick(tick)
            && self.frontier.committed.is_none_or(|c| tick > c)
        {
            self.speculative_digests.insert(tick, digest);
        }
        if let Some(min_rec) = self.effective_mode_b_reconciled() {
            self.frontier.mark_reconciled(min_rec);
            self.try_advance_committed();
            self.refresh_waiting_status();
        }
        true
    }

    /// Mode B: Convenience single-scope wrapper delegating to [`ScopeId::DEFAULT`].
    pub fn confirm_authoritative_reconciled(&mut self, tick: CompletedTick) -> bool {
        self.confirm_authoritative_reconciled_for_scope(ScopeId::DEFAULT, tick, None)
    }

    /// Confirms an unchanged or corrected single-scope world.
    pub fn confirm_authoritative_reconciled_with_digest(
        &mut self,
        tick: CompletedTick,
        digest: AuthoritativeDigest,
    ) -> bool {
        self.confirm_authoritative_reconciled_for_scope(
            ScopeId::DEFAULT,
            tick,
            match digest {
                AuthoritativeDigest::Unchanged => None,
                AuthoritativeDigest::Corrected(d) => Some(d),
            },
        )
    }
    fn min_scope_tick(
        required: &BTreeSet<ScopeId>,
        map: &BTreeMap<ScopeId, CompletedTick>,
    ) -> Option<CompletedTick> {
        if required.is_empty() {
            return None;
        }
        let mut min_tick: Option<CompletedTick> = None;
        for scope in required {
            let &t = map.get(scope)?;
            min_tick = Some(match min_tick {
                Some(cur) if cur < t => cur,
                _ => t,
            });
        }
        min_tick
    }

    /// Mode B: Current minimum materialized tick across all active `required_mode_b_scopes`
    /// (`None` if any newly added required scope has not yet materialized).
    #[must_use]
    pub fn effective_mode_b_materialized(&self) -> Option<CompletedTick> {
        Self::min_scope_tick(&self.required_mode_b_scopes, &self.scope_materialized)
    }

    /// Mode B: Current minimum reconciled tick across all active `required_mode_b_scopes`
    /// (`None` if any newly added required scope has not yet reconciled).
    #[must_use]
    pub fn effective_mode_b_reconciled(&self) -> Option<CompletedTick> {
        Self::min_scope_tick(&self.required_mode_b_scopes, &self.scope_reconciled)
    }

    /// Submits local player's input for `current_frame + input_delay`, returning the assigned frame.
    ///
    /// Identical duplicate submissions are idempotent; conflicting duplicates for the same frame
    /// return [`SubmitInputError::ConflictingDuplicate`] without corrupting `local_sent_history`.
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
                self.local_sent_history.insert(target, input.clone());
                self.trim_local_sent_history();
                Ok((target, input))
            }
            InsertInputOutcome::IdenticalDuplicate => {
                let canonical = q.get_confirmed(target).cloned().unwrap_or(input);
                Ok((target, canonical))
            }
            InsertInputOutcome::ConflictingDuplicate => Err(SubmitInputError::ConflictingDuplicate),
            InsertInputOutcome::OutOfWindow => Err(SubmitInputError::OutOfWindow),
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
                    self.local_sent_history.insert(f, filler.clone());
                    emitted.push((f, filler.clone()));
                }
            }
        }
        self.trim_local_sent_history();
        emitted
    }

    /// Receives an authoritative remote input for `(player, frame)`.
    ///
    /// Returns `true` if the input contradicted a previously simulated prediction and scheduled a
    /// rollback. Inputs targeting an already-committed tick (`frame <= committed`) are ignored to
    /// preserve irreversible commit semantics.
    pub fn receive_remote_input(&mut self, player: usize, frame: BeforeFrame, input: I) -> bool {
        matches!(
            self.try_receive_remote_input(player, frame, input),
            Ok(InsertInputOutcome::Inserted { mispredicted: true })
        )
    }
    /// Inserts an authenticated remote input with explicit rejection diagnostics.
    pub fn try_receive_remote_input(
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
        if self
            .frontier
            .committed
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
        let outcome = q.insert_confirmed(frame, input);
        let mispredicted = match outcome {
            InsertInputOutcome::Inserted { mispredicted } => mispredicted,
            InsertInputOutcome::IdenticalDuplicate => false,
            InsertInputOutcome::ConflictingDuplicate => {
                return Err(RemoteInputError::ConflictingDuplicate);
            }
            InsertInputOutcome::OutOfWindow => return Err(RemoteInputError::OutOfWindow),
        };
        if mispredicted {
            self.mark_incorrect(frame);
        }
        if self.config.mode == SessionMode::DeterministicRollback
            && let Some(all_conf) = self.all_players_confirmed_through()
        {
            self.frontier.mark_received(all_conf.after_step());
            self.frontier.mark_materialized(all_conf.after_step());
        }
        Ok(outcome)
    }

    /// Executes pending reconciliation independently of [`Self::execute_advance`].
    ///
    /// Can run even when the session is paused or in [`SessionStatus::WaitingForInputs`].
    /// Enforces `INV-06` (`restore_frame <= first_incorrect_frame`) and full atomic staging
    /// of snapshots, digests, predictions, and effects with off-ring `pre_plan_rescue` (ADR-0004).
    pub fn execute_reconcile<B, P, T>(
        &mut self,
        backend: &mut B,
        predictor: &P,
        telemetry: &mut T,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>>
    where
        B: RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        self.require_plain_api()?;
        self.reconcile_inner::<false, _, _, _>(backend, predictor, telemetry, None, plain_step)
    }
    /// Replays pending predictions with transactional host effects.
    pub fn execute_reconcile_effectful<B, P, T>(
        &mut self,
        backend: &mut B,
        predictor: &P,
        telemetry: &mut T,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>>
    where
        B: EffectfulBackend<E> + RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        self.reconcile_inner::<true, _, _, _>(
            backend,
            predictor,
            telemetry,
            None,
            B::step_with_context,
        )
    }
    /// Applies a materialized Mode B patch after tick, then replays the speculative suffix.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_authoritative_reconcile<B, P, T>(
        &mut self,
        backend: &mut B,
        scope: ScopeId,
        tick: CompletedTick,
        mut patch: impl AuthoritativePatch<B, E>,
        predictor: &P,
        telemetry: &mut T,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>>
    where
        B: RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        self.require_plain_api()?;
        self.reconcile_inner::<false, _, _, _>(
            backend,
            predictor,
            telemetry,
            Some((scope, tick, &mut patch)),
            plain_step,
        )
    }
    /// Applies an authoritative patch with context-aware replay of the predicted suffix.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_authoritative_reconcile_effectful<B, P, T>(
        &mut self,
        backend: &mut B,
        scope: ScopeId,
        tick: CompletedTick,
        mut patch: impl AuthoritativePatch<B, E>,
        predictor: &P,
        telemetry: &mut T,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>>
    where
        B: EffectfulBackend<E> + RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        self.reconcile_inner::<true, _, _, _>(
            backend,
            predictor,
            telemetry,
            Some((scope, tick, &mut patch)),
            B::step_with_context,
        )
    }
    pub(crate) fn require_plain_api<Err>(&self) -> Result<(), RollbackAbort<Err>> {
        if self.effectful_active || self.effects.recorded {
            Err(RollbackAbort::clean(
                RollbackAbortReason::EffectfulApiMismatch,
            ))
        } else {
            Ok(())
        }
    }

    fn reconcile_inner<const EFFECTFUL: bool, B, P, T>(
        &mut self,
        backend: &mut B,
        predictor: &P,
        telemetry: &mut T,
        mut patch: Option<Patch<'_, B, E>>,
        step: StepFn<B, E>,
    ) -> Result<ReconcileOutcome, RollbackAbort<B::Error>>
    where
        B: RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        if !matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            self.effects.discard_staged();
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                self.status,
            )));
        }

        let live_tick = match backend.tick() {
            Ok(t) => t,
            Err(e) => {
                self.effects.discard_staged();
                return Err(RollbackAbort::clean(RollbackAbortReason::Backend(e)));
            }
        };
        if live_tick != self.current_frame {
            self.effects.discard_staged();
            return Err(RollbackAbort::clean(RollbackAbortReason::TickMismatch {
                expected: self.current_frame,
                actual: live_tick,
            }));
        }

        let mut required = self.pending_rollback_frame();
        if let Some((scope, tick, _)) = &patch {
            if self
                .applied_authoritative_patches
                .contains(&(*scope, *tick))
            {
                self.effects.discard_staged();
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::DuplicateAuthoritativePatch {
                        scope: *scope,
                        tick: *tick,
                    },
                ));
            }
            let Some(anchor) = tick.next_before() else {
                self.effects.discard_staged();
                return Err(RollbackAbort::clean(RollbackAbortReason::FrameOverflow));
            };
            if self.config.mode != SessionMode::AuthoritativeState
                || tick.get() < self.floor_frame.get()
                || anchor > self.current_frame
                || self.frontier.committed.is_some_and(|t| *tick <= t)
                || required.is_some_and(|bad| bad < anchor)
            {
                self.effects.discard_staged();
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::InvalidAuthoritativeCut,
                ));
            }
            required = Some(anchor);
        }
        let Some(first_bad) = required else {
            self.effects.discard_staged();
            self.try_advance_committed();
            self.prune_committed_snapshots(backend);
            self.refresh_waiting_status();
            return Ok(ReconcileOutcome::UpToDate {
                committed: self.frontier.committed,
            });
        };

        // INV-06 fail-closed: restore_frame MUST satisfy `restore_frame <= first_bad` and exist in ring.
        let restore_frame = first_bad;
        if restore_frame != self.current_frame && !self.ring.contains(restore_frame) {
            self.effects.discard_staged();
            self.status = SessionStatus::Resynchronizing;
            return Err(RollbackAbort::clean(
                RollbackAbortReason::SnapshotUnreachable {
                    required: restore_frame,
                },
            ));
        }

        // Pre-validate complete input coverage before mutating host world (reusing flat scratch).
        let steps = self.current_frame.get().saturating_sub(restore_frame.get());
        let steps_usize = usize::try_from(steps).unwrap_or(usize::MAX);
        let player_count = self.config.player_count;
        let Some(total_inputs) = steps_usize.checked_mul(player_count) else {
            self.effects.discard_staged();
            self.status = SessionStatus::Resynchronizing;
            return Err(RollbackAbort::clean(
                RollbackAbortReason::MissingInputCoverage {
                    frame: restore_frame,
                },
            ));
        };
        let mut reconcile_inputs = core::mem::take(&mut self.reconcile_inputs_scratch);
        let mut staged_preds = core::mem::take(&mut self.staged_preds_scratch);
        reconcile_inputs.clear();
        staged_preds.clear();
        if reconcile_inputs.capacity() < total_inputs {
            reconcile_inputs.reserve(total_inputs - reconcile_inputs.len());
        }
        if staged_preds.capacity() < total_inputs {
            staged_preds.reserve(total_inputs - staged_preds.len());
        }

        for offset in 0..steps {
            let f = BeforeFrame(restore_frame.get() + offset);
            for p in 0..player_count {
                let Some(q) = self.queues.get(p) else {
                    self.reconcile_inputs_scratch = reconcile_inputs;
                    self.staged_preds_scratch = staged_preds;
                    self.effects.discard_staged();
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::MissingInputCoverage { frame: f },
                    ));
                };
                match q.peek_for_sim(p, f, predictor, &self.default_input) {
                    Ok((inp, pred_opt)) => {
                        reconcile_inputs.push(inp);
                        staged_preds.push((p, f, pred_opt));
                    }
                    Err(_) => {
                        self.reconcile_inputs_scratch = reconcile_inputs;
                        self.staged_preds_scratch = staged_preds;
                        self.effects.discard_staged();
                        self.status = SessionStatus::Resynchronizing;
                        return Err(RollbackAbort::clean(
                            RollbackAbortReason::MissingInputCoverage { frame: f },
                        ));
                    }
                }
            }
        }

        // Step 1: Capture off-ring `pre_plan_rescue` BEFORE mutating the host world.
        if let Err(err) = backend.capture(&mut self.rescue_slot) {
            backend.recycle_slot(&mut self.rescue_slot);
            self.reconcile_inputs_scratch = reconcile_inputs;
            self.staged_preds_scratch = staged_preds;
            self.effects.discard_staged();
            telemetry.on_event(TelemetryEvent::RollbackAborted { rescued: true });
            return Err(RollbackAbort::clean(RollbackAbortReason::Backend(err)));
        }

        // Step 2: Restore historical anchor `restore_frame`.
        let restore_res = if restore_frame == self.current_frame {
            Ok(())
        } else {
            match self.ring.get(restore_frame) {
                Some((snap, _)) => backend.restore(snap),
                None => {
                    backend.recycle_slot(&mut self.rescue_slot);
                    self.reconcile_inputs_scratch = reconcile_inputs;
                    self.staged_preds_scratch = staged_preds;
                    self.effects.discard_staged();
                    self.status = SessionStatus::Resynchronizing;
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::SnapshotUnreachable {
                            required: restore_frame,
                        },
                    ));
                }
            }
        };
        if let Err(err) = restore_res {
            self.reconcile_inputs_scratch = reconcile_inputs;
            self.staged_preds_scratch = staged_preds;
            return Err(self.abort_with_rescue(
                backend,
                telemetry,
                RollbackAbortReason::Backend(err),
                Vec::new(),
            ));
        }

        // Step 3: Stage replay captures and digests across `[restore_frame .. current_frame)`.
        let mut staged_snaps = core::mem::take(&mut self.staged_snaps_scratch);
        let mut staged_digests = core::mem::take(&mut self.staged_digests_scratch);
        staged_snaps.clear();
        staged_digests.clear();

        if let Some((_, tick, correction)) = patch.as_mut() {
            let result = (|| {
                let verify = |backend: &B| {
                    let actual = backend.tick().map_err(RollbackAbortReason::Backend)?;
                    if actual != restore_frame {
                        return Err(RollbackAbortReason::TickMismatch {
                            expected: restore_frame,
                            actual,
                        });
                    }
                    Ok(())
                };
                verify(backend)?;
                correction
                    .apply_after_step(*tick, backend)
                    .map_err(RollbackAbortReason::Backend)?;
                verify(backend)?;
                if self.should_digest_tick(*tick) {
                    staged_digests.push((
                        *tick,
                        backend
                            .state_digest()
                            .map_err(RollbackAbortReason::Backend)?,
                    ));
                }
                let mut snap = None;
                if let Err(e) = backend.capture(&mut snap) {
                    backend.recycle_slot(&mut snap);
                    return Err(RollbackAbortReason::Backend(e));
                }
                staged_snaps.push((restore_frame, snap));
                Ok(())
            })();
            if let Err(reason) = result {
                self.reconcile_inputs_scratch = reconcile_inputs;
                self.staged_preds_scratch = staged_preds;
                self.staged_digests_scratch = staged_digests;
                return Err(self.abort_with_rescue(backend, telemetry, reason, staged_snaps));
            }
        }
        for offset in 0..steps_usize {
            let f = BeforeFrame(restore_frame.get() + offset as u64);
            if offset > 0 {
                let mut slot: Option<S> = None;
                if let Err(err) = backend.capture(&mut slot) {
                    backend.recycle_slot(&mut slot);
                    self.reconcile_inputs_scratch = reconcile_inputs;
                    self.staged_preds_scratch = staged_preds;
                    self.staged_digests_scratch = staged_digests;
                    return Err(self.abort_with_rescue(
                        backend,
                        telemetry,
                        RollbackAbortReason::Backend(err),
                        staged_snaps,
                    ));
                }
                staged_snaps.push((f, slot));
            }

            let row_start = offset * player_count;
            let row_end = row_start + player_count;
            let Some(row) = reconcile_inputs.get(row_start..row_end) else {
                self.reconcile_inputs_scratch = reconcile_inputs;
                self.staged_preds_scratch = staged_preds;
                self.staged_digests_scratch = staged_digests;
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::MissingInputCoverage { frame: f },
                    staged_snaps,
                ));
            };

            self.effectful_active |= EFFECTFUL;
            if let Err(err) = step(
                backend,
                f,
                row,
                &mut StepContext {
                    pass: SimulationPass::Replay,
                    frame: f,
                    effects: &mut self.effects,
                },
            ) {
                self.reconcile_inputs_scratch = reconcile_inputs;
                self.staged_preds_scratch = staged_preds;
                self.staged_digests_scratch = staged_digests;
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::Backend(err),
                    staged_snaps,
                ));
            }

            let completed_tick = f.after_step();
            if self.should_digest_tick(completed_tick) {
                let digest = match backend.state_digest() {
                    Ok(d) => d,
                    Err(err) => {
                        self.reconcile_inputs_scratch = reconcile_inputs;
                        self.staged_preds_scratch = staged_preds;
                        self.staged_digests_scratch = staged_digests;
                        return Err(self.abort_with_rescue(
                            backend,
                            telemetry,
                            RollbackAbortReason::Backend(err),
                            staged_snaps,
                        ));
                    }
                };
                staged_digests.push((completed_tick, digest));
            }
        }

        match backend.tick() {
            Ok(end_tick) if end_tick == self.current_frame => {}
            Ok(actual) => {
                self.reconcile_inputs_scratch = reconcile_inputs;
                self.staged_preds_scratch = staged_preds;
                self.staged_digests_scratch = staged_digests;
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::TickMismatch {
                        expected: self.current_frame,
                        actual,
                    },
                    staged_snaps,
                ));
            }
            Err(err) => {
                self.reconcile_inputs_scratch = reconcile_inputs;
                self.staged_preds_scratch = staged_preds;
                self.staged_digests_scratch = staged_digests;
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::Backend(err),
                    staged_snaps,
                ));
            }
        }

        // Step 4: Atomic infallible commit of snapshots, prediction ledger, digests, effects, and frontier.
        for (f, snap) in staged_snaps.drain(..) {
            self.ring.install_committed(backend, f, snap);
        }
        backend.recycle_slot(&mut self.rescue_slot);
        for (p, f, pred_opt) in staged_preds.drain(..) {
            if let Some(q) = self.queues.get_mut(p) {
                q.apply_prediction_record(f, pred_opt);
            }
        }
        self.speculative_digests
            .retain(|&t, _| t.get() < restore_frame.get());
        for (tick, digest) in staged_digests.drain(..) {
            self.speculative_digests.insert(tick, digest);
        }
        self.reconcile_inputs_scratch = reconcile_inputs;
        self.staged_preds_scratch = staged_preds;
        self.staged_snaps_scratch = staged_snaps;
        self.staged_digests_scratch = staged_digests;
        self.effects.commit_staged(restore_frame);
        self.first_incorrect_frame = None;
        self.total_replay_steps = self.total_replay_steps.saturating_add(steps);

        // Replaying inputs replaces all corrections at and beyond the restore frame.
        if self.config.mode == SessionMode::AuthoritativeState {
            let prev_safe = restore_frame
                .checked_sub(1)
                .filter(|&p| p >= self.floor_frame)
                .map(BeforeFrame::after_step);
            self.applied_authoritative_patches.retain(|&(scope, tick)| {
                if tick.get() < restore_frame.get() {
                    return true;
                }
                self.invalidated_authoritative_patches.push((scope, tick));
                false
            });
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
            self.scope_reconciled.retain(clamp);
            self.scope_materialized.retain(clamp);
            self.frontier.materialized = self.effective_mode_b_materialized();
            if let Some((scope, tick, correction)) = patch {
                correction.reconcile_effects(&mut super::AuthoritativeEffects {
                    tick,
                    queue: &mut self.effects,
                });
                self.applied_authoritative_patches.insert((scope, tick));
                self.record_authoritative_cut_for_scope(scope, tick);
                self.scope_reconciled.insert(scope, tick);
            }
            self.frontier.reconciled = self.effective_mode_b_reconciled();
        }

        // Advance `frontier.reconciled` strictly within confirmed/materialized bounds (never speculative!).
        if let Some(last_replayed) = self.current_frame.checked_sub(1) {
            let max_reconciled = match self.config.mode {
                SessionMode::DeterministicRollback => self
                    .all_players_confirmed_through()
                    .map(|c| if c < last_replayed { c } else { last_replayed }.after_step()),
                SessionMode::AuthoritativeState => self.effective_mode_b_reconciled().map(|r| {
                    let lr = last_replayed.after_step();
                    if r < lr { r } else { lr }
                }),
                SessionMode::SharedRelayAuthority => None,
            };
            if let Some(rec_tick) = max_reconciled {
                self.frontier.mark_reconciled(rec_tick);
            }
        }

        self.try_advance_committed();
        self.prune_committed_snapshots(backend);
        self.refresh_waiting_status();

        telemetry.on_event(TelemetryEvent::RollbackExecuted {
            restore_frame,
            steps: steps as u32,
        });

        Ok(ReconcileOutcome::Replayed {
            restore_frame,
            replayed_steps: steps as u32,
            committed: self.frontier.committed,
        })
    }

    /// Reconciles any pending mispredictions and advances the simulation by one tick if within
    /// the bounded prediction window.
    pub fn execute_advance<B, P, T>(
        &mut self,
        backend: &mut B,
        predictor: &P,
        telemetry: &mut T,
    ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>>
    where
        B: RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        self.require_plain_api()?;
        self.advance_inner::<false, _, _, _>(backend, predictor, telemetry, plain_step)
    }
    /// Advances using context-aware steps for both replay and live simulation.
    pub fn execute_advance_effectful<B, P, T>(
        &mut self,
        backend: &mut B,
        predictor: &P,
        telemetry: &mut T,
    ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>>
    where
        B: EffectfulBackend<E> + RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        self.advance_inner::<true, _, _, _>(backend, predictor, telemetry, B::step_with_context)
    }
    fn advance_inner<const EFFECTFUL: bool, B, P, T>(
        &mut self,
        backend: &mut B,
        predictor: &P,
        telemetry: &mut T,
        step: StepFn<B, E>,
    ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>>
    where
        B: RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        if !matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                self.status,
            )));
        }

        let reconciled =
            self.reconcile_inner::<EFFECTFUL, _, _, _>(backend, predictor, telemetry, None, step)?;
        self.advance_forward::<EFFECTFUL, _, _, _>(backend, predictor, telemetry, step, reconciled)
            .map_err(|mut abort| {
                abort.reconciled_before_abort = Some(reconciled);
                abort
            })
    }
    fn advance_forward<const EFFECTFUL: bool, B, P, T>(
        &mut self,
        backend: &mut B,
        predictor: &P,
        telemetry: &mut T,
        step: StepFn<B, E>,
        reconciled: ReconcileOutcome,
    ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>>
    where
        B: RollbackBackend<Snapshot = S, Input = I>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    {
        let replayed_steps = match reconciled {
            ReconcileOutcome::UpToDate { .. } => 0,
            ReconcileOutcome::Replayed { replayed_steps, .. } => replayed_steps,
        };

        if self.is_prediction_window_full() {
            self.status = SessionStatus::WaitingForInputs;
            return Ok(AdvanceOutcome::WaitingForInputs);
        }
        self.status = SessionStatus::Running;

        let frame = self.current_frame;
        let Some(next_frame) = frame.checked_add(1) else {
            return Err(RollbackAbort::clean(RollbackAbortReason::FrameOverflow));
        };

        let live_tick = backend
            .tick()
            .map_err(|e| RollbackAbort::clean(RollbackAbortReason::Backend(e)))?;
        if live_tick != frame {
            return Err(RollbackAbort::clean(RollbackAbortReason::TickMismatch {
                expected: frame,
                actual: live_tick,
            }));
        }

        // Pre-resolve inputs WITHOUT mutating `predicted_used` before commit (reusing scratch).
        let mut frame_inputs = core::mem::take(&mut self.frame_inputs_scratch);
        let mut staged_preds = core::mem::take(&mut self.staged_preds_scratch);
        frame_inputs.clear();
        staged_preds.clear();
        for p in 0..self.config.player_count {
            let Some(q) = self.queues.get(p) else {
                self.frame_inputs_scratch = frame_inputs;
                self.staged_preds_scratch = staged_preds;
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::MissingInputCoverage { frame },
                ));
            };
            match q.peek_for_sim(p, frame, predictor, &self.default_input) {
                Ok((inp, pred_opt)) => {
                    frame_inputs.push(inp);
                    staged_preds.push((p, frame, pred_opt));
                }
                Err(_) => {
                    self.frame_inputs_scratch = frame_inputs;
                    self.staged_preds_scratch = staged_preds;
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::MissingInputCoverage { frame },
                    ));
                }
            }
        }

        // Capture pre-step snapshot into off-ring rescue slot before mutating host.
        if let Err(err) = backend.capture(&mut self.rescue_slot) {
            backend.recycle_slot(&mut self.rescue_slot);
            self.frame_inputs_scratch = frame_inputs;
            self.staged_preds_scratch = staged_preds;
            return Err(RollbackAbort::clean(RollbackAbortReason::Backend(err)));
        }

        self.effectful_active |= EFFECTFUL;
        if let Err(err) = step(
            backend,
            frame,
            &frame_inputs,
            &mut StepContext {
                frame,
                pass: SimulationPass::Live,
                effects: &mut self.effects,
            },
        ) {
            self.frame_inputs_scratch = frame_inputs;
            self.staged_preds_scratch = staged_preds;
            return Err(self.abort_with_rescue(
                backend,
                telemetry,
                RollbackAbortReason::Backend(err),
                Vec::new(),
            ));
        }

        match backend.tick() {
            Ok(actual) if actual == next_frame => {}
            Ok(actual) => {
                self.frame_inputs_scratch = frame_inputs;
                self.staged_preds_scratch = staged_preds;
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::TickMismatch {
                        expected: next_frame,
                        actual,
                    },
                    Vec::new(),
                ));
            }
            Err(err) => {
                self.frame_inputs_scratch = frame_inputs;
                self.staged_preds_scratch = staged_preds;
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::Backend(err),
                    Vec::new(),
                ));
            }
        }

        let completed_tick = frame.after_step();
        let digest = if self.should_digest_tick(completed_tick) {
            match backend.state_digest() {
                Ok(d) => Some(d),
                Err(err) => {
                    self.frame_inputs_scratch = frame_inputs;
                    self.staged_preds_scratch = staged_preds;
                    return Err(self.abort_with_rescue(
                        backend,
                        telemetry,
                        RollbackAbortReason::Backend(err),
                        Vec::new(),
                    ));
                }
            }
        } else {
            None
        };

        // Atomic commit: install pre-step snapshot, publish predictions, advance frame & frontiers.
        self.effects.publish_staged();
        let pre_step = self.rescue_slot.take();
        self.ring.install_committed(backend, frame, pre_step);
        for (p, f, pred_opt) in staged_preds.drain(..) {
            if let Some(q) = self.queues.get_mut(p) {
                q.apply_prediction_record(f, pred_opt);
            }
        }
        self.frame_inputs_scratch = frame_inputs;
        self.staged_preds_scratch = staged_preds;
        if let Some(d) = digest {
            self.speculative_digests.insert(completed_tick, d);
        }
        self.current_frame = next_frame;
        self.try_advance_committed();
        self.prune_committed_snapshots(backend);

        Ok(AdvanceOutcome::Advanced {
            stepped_frame: frame,
            digest,
            replayed_steps,
            committed: self.frontier.committed,
        })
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
        let Some(local) = self.settled_log.get(sample.tick) else {
            return DigestVerifyOutcome::MissingLocalEntry;
        };
        if local.basis_token != sample.basis_token {
            return DigestVerifyOutcome::BasisMismatch {
                local_basis: local.basis_token,
                remote_basis: sample.basis_token,
            };
        }
        if local.state_digest == sample.digest {
            return DigestVerifyOutcome::Match;
        }
        let div_stage = match (diagnostics, sample.stage_digests) {
            (Some(d), Some(rem)) => first_divergent_stage(d.stage_digests(), rem),
            _ => None,
        };
        let report = DesyncReport {
            detected_tick: sample.tick,
            first_divergent_tick: None,
            local_digest: local.state_digest,
            remote_digest: sample.digest,
            basis_token: local.basis_token,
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
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs | SessionStatus::Synchronizing
        ) {
            match self.config.desync_policy {
                DesyncPolicy::DetectAndReport => {}
                DesyncPolicy::TriggerResync => self.status = SessionStatus::Resynchronizing,
                DesyncPolicy::Halt => self.status = SessionStatus::Halted,
            }
        }
    }

    /// Exports a Tier-3 [`PortableCheckpoint`] from the live host world paired with this session's
    /// current [`CheckpointAnchor`] (basis + cumulative `SettledPrefixLog` prefix).
    ///
    /// Stages into a temporary buffer so `out` is only replaced on success. Callers MUST ensure the
    /// live world is settled (`is_live_world_settled() == true`), or prefer
    /// [`Self::export_confirmed_portable_checkpoint`] when exporting while speculatively ahead.
    pub fn export_portable_checkpoint<B, Err>(
        &self,
        backend: &B,
        out: &mut Vec<u8>,
    ) -> Result<(BeforeFrame, CheckpointAnchor), Err>
    where
        B: RollbackBackend<Snapshot = S, Input = I, Error = Err> + PortableCheckpoint<Error = Err>,
    {
        let mut staged = Vec::new();
        let frame = backend.encode_checkpoint(&mut staged)?;
        *out = staged;
        let anchor = CheckpointAnchor {
            basis: self.basis,
            running_prefix: self
                .settled_log
                .running_prefix_before(frame, self.floor_frame),
        };
        Ok((frame, anchor))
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
            .is_some_and(|prev| self.frontier.committed == Some(prev.after_step()))
    }

    /// Exports a guaranteed-settled (non-speculative) Tier-3 [`PortableCheckpoint`] at
    /// `committed + 1` WITHOUT pausing live prediction!
    ///
    /// Verifies `backend.tick() == self.current_frame` upfront, encodes into a staged buffer,
    /// temporarily restores `SnapshotRing[settled_frame]` with off-ring `pre_plan_rescue` when
    /// speculatively ahead, verifies `encoded_frame == settled_frame`, and replaces `out` ONLY
    /// after both encode and live world rescue succeed.
    pub fn export_confirmed_portable_checkpoint<B, T, Err>(
        &mut self,
        backend: &mut B,
        out: &mut Vec<u8>,
        telemetry: &mut T,
    ) -> Result<(BeforeFrame, CheckpointAnchor), RollbackAbort<Err>>
    where
        B: RollbackBackend<Snapshot = S, Input = I, Error = Err> + PortableCheckpoint<Error = Err>,
        T: TelemetrySink,
    {
        if !matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                self.status,
            )));
        }

        let live_tick = backend
            .tick()
            .map_err(|e| RollbackAbort::clean(RollbackAbortReason::Backend(e)))?;
        if live_tick != self.current_frame {
            return Err(RollbackAbort::clean(RollbackAbortReason::TickMismatch {
                expected: self.current_frame,
                actual: live_tick,
            }));
        }

        let settled_frame = match self.frontier.committed {
            Some(c) => match c.next_before() {
                Some(f) => f,
                None => return Err(RollbackAbort::clean(RollbackAbortReason::FrameOverflow)),
            },
            None => self.floor_frame,
        };
        if settled_frame > self.current_frame {
            return Err(RollbackAbort::clean(RollbackAbortReason::TickMismatch {
                expected: settled_frame,
                actual: self.current_frame,
            }));
        }

        let anchor = CheckpointAnchor {
            basis: self.basis,
            running_prefix: self
                .settled_log
                .running_prefix_before(settled_frame, self.floor_frame),
        };
        let mut staged = Vec::new();

        if settled_frame == self.current_frame {
            let encoded = backend
                .encode_checkpoint(&mut staged)
                .map_err(|e| RollbackAbort::clean(RollbackAbortReason::Backend(e)))?;
            if encoded != settled_frame {
                return Err(RollbackAbort::clean(RollbackAbortReason::TickMismatch {
                    expected: settled_frame,
                    actual: encoded,
                }));
            }
            *out = staged;
            return Ok((encoded, anchor));
        }

        if !self.ring.contains(settled_frame) {
            return Err(RollbackAbort::clean(
                RollbackAbortReason::SnapshotUnreachable {
                    required: settled_frame,
                },
            ));
        }

        // Capture live speculative state before temporarily restoring `settled_frame`.
        if let Err(err) = backend.capture(&mut self.rescue_slot) {
            backend.recycle_slot(&mut self.rescue_slot);
            return Err(RollbackAbort::clean(RollbackAbortReason::Backend(err)));
        }

        let restore_res = match self.ring.get(settled_frame) {
            Some((snap, _)) => backend.restore(snap),
            None => {
                backend.recycle_slot(&mut self.rescue_slot);
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::SnapshotUnreachable {
                        required: settled_frame,
                    },
                ));
            }
        };
        if let Err(err) = restore_res {
            return Err(self.abort_with_rescue(
                backend,
                telemetry,
                RollbackAbortReason::Backend(err),
                Vec::new(),
            ));
        }

        let encode_outcome: Result<BeforeFrame, RollbackAbortReason<Err>> = match backend.tick() {
            Ok(actual) if actual == settled_frame => match backend.encode_checkpoint(&mut staged) {
                Ok(encoded) if encoded == settled_frame => Ok(encoded),
                Ok(actual_enc) => Err(RollbackAbortReason::TickMismatch {
                    expected: settled_frame,
                    actual: actual_enc,
                }),
                Err(e) => Err(RollbackAbortReason::Backend(e)),
            },
            Ok(actual) => Err(RollbackAbortReason::TickMismatch {
                expected: settled_frame,
                actual,
            }),
            Err(e) => Err(RollbackAbortReason::Backend(e)),
        };

        // Always restore live speculative world back from `rescue_slot`, preserving BOTH original
        // encode failure and rescue failure on double fault!
        let rescue_failure: Option<RescueFailure<Err>> = match self.rescue_slot.as_ref() {
            Some(rescue) => match backend.restore(rescue) {
                Ok(()) => match backend.tick() {
                    Ok(actual) if actual == self.current_frame => None,
                    Ok(actual) => Some(RescueFailure::TickMismatch {
                        expected: self.current_frame,
                        actual,
                    }),
                    Err(e) => Some(RescueFailure::Backend(e)),
                },
                Err(e) => Some(RescueFailure::Backend(e)),
            },
            None => Some(RescueFailure::MissingRescueSlot),
        };
        backend.recycle_slot(&mut self.rescue_slot);

        if let Some(rf) = rescue_failure {
            self.status = SessionStatus::Poisoned;
            telemetry.on_event(TelemetryEvent::RollbackAborted { rescued: false });
            let (final_reason, secondary) = match (encode_outcome, rf) {
                (Err(enc_err), rf) => (enc_err, Some(rf)),
                (Ok(_), RescueFailure::Backend(e)) => (RollbackAbortReason::Backend(e), None),
                (Ok(_), RescueFailure::TickMismatch { expected, actual }) => (
                    RollbackAbortReason::TickMismatch { expected, actual },
                    Some(RescueFailure::TickMismatch { expected, actual }),
                ),
                (Ok(_), RescueFailure::MissingRescueSlot) => (
                    RollbackAbortReason::TickMismatch {
                        expected: self.current_frame,
                        actual: settled_frame,
                    },
                    Some(RescueFailure::MissingRescueSlot),
                ),
            };
            return Err(RollbackAbort::unrescued(
                final_reason,
                secondary,
                backend.tick().ok(),
            ));
        }

        match encode_outcome {
            Ok(f) => {
                *out = staged;
                Ok((f, anchor))
            }
            Err(reason) => {
                telemetry.on_event(TelemetryEvent::RollbackAborted { rescued: true });
                Err(RollbackAbort::rescued(reason))
            }
        }
    }

    /// Transactionally installs a Tier-3 [`PortableCheckpoint`] (hot-join or hard recovery).
    ///
    /// - Rejects [`SessionStatus::Closed`] and [`SessionStatus::Halted`] pre-mutation (failing
    ///   closed once halted; open a fresh session or clear poison only via a new checkpoint path).
    /// - Captures off-ring `pre_plan_rescue` across live non-`Poisoned` statuses (`Synchronizing`,
    ///   `Resynchronizing`, `Running`, `WaitingForInputs`) so malformed packets, incomplete
    ///   `BridgeInputs`, or same-epoch `StaleCheckpointRewind` restore the host world atomically
    ///   and verify `backend.tick() == pre_tick` without poisoning, while any failed rescue fails
    ///   closed into `Poisoned` + `WorldMutated`.
    /// - Preserves delivered side-effect watermarks and confirmed inputs for all players at or beyond
    ///   the new window origin across forward same-epoch catch-ups.
    pub fn apply_portable_checkpoint<B, T, Err>(
        &mut self,
        backend: &mut B,
        bytes: &[u8],
        shared_anchor: Option<CheckpointAnchor>,
        delay_policy: CheckpointDelayPolicy<'_, I>,
        telemetry: &mut T,
    ) -> Result<BeforeFrame, RollbackAbort<Err>>
    where
        B: RollbackBackend<Snapshot = S, Input = I, Error = Err> + PortableCheckpoint<Error = Err>,
        T: TelemetrySink,
    {
        if matches!(self.status, SessionStatus::Closed | SessionStatus::Halted) {
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                self.status,
            )));
        }

        // Bound and canonicalize before touching the host. Validate the exact origin
        // once the checkpoint reveals its frame, then install this same ledger.
        let mut validated_bridge = BTreeMap::new();
        if let CheckpointDelayPolicy::BridgeInputs(bridge) = delay_policy {
            let window = self.config.input_capacity.saturating_mul(2).max(16);
            for (f, input) in bridge {
                if validated_bridge
                    .insert(*f, input.clone())
                    .is_some_and(|old| old != *input)
                    || validated_bridge.len() > window
                {
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::InvalidBridgeInputs,
                    ));
                }
            }
            if self.input_delay > 0 && validated_bridge.is_empty() {
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::InvalidBridgeInputs,
                ));
            }
        }

        // Capture a verified pre-plan rescue snapshot for EVERY non-Poisoned state so
        // Synchronizing/Resynchronizing sessions never poison on rejected BridgeInputs or bad wire
        // bytes, YET always fail-closed to Poisoned if rescue restoration actually fails!
        let can_rescue = self.status != SessionStatus::Poisoned;
        let pre_tick = if can_rescue {
            let live_tick = backend
                .tick()
                .map_err(|e| RollbackAbort::clean(RollbackAbortReason::Backend(e)))?;
            if matches!(
                self.status,
                SessionStatus::Running | SessionStatus::WaitingForInputs
            ) && live_tick != self.current_frame
            {
                return Err(RollbackAbort::clean(RollbackAbortReason::TickMismatch {
                    expected: self.current_frame,
                    actual: live_tick,
                }));
            }
            if let Err(err) = backend.capture(&mut self.rescue_slot) {
                backend.recycle_slot(&mut self.rescue_slot);
                telemetry.on_event(TelemetryEvent::RollbackAborted { rescued: true });
                return Err(RollbackAbort::clean(RollbackAbortReason::Backend(err)));
            }
            live_tick
        } else {
            backend.recycle_slot(&mut self.rescue_slot);
            self.current_frame
        };

        let checkpoint_frame = match backend.decode_checkpoint(bytes) {
            Ok(f) => f,
            Err(err) => {
                return Err(self.abort_with_rescue_to_tick(
                    backend,
                    telemetry,
                    pre_tick,
                    RollbackAbortReason::Backend(err),
                    Vec::new(),
                ));
            }
        };

        match backend.tick() {
            Ok(actual) if actual == checkpoint_frame => {}
            Ok(actual) => {
                return Err(self.abort_with_rescue_to_tick(
                    backend,
                    telemetry,
                    pre_tick,
                    RollbackAbortReason::TickMismatch {
                        expected: checkpoint_frame,
                        actual,
                    },
                    Vec::new(),
                ));
            }
            Err(err) => {
                return Err(self.abort_with_rescue_to_tick(
                    backend,
                    telemetry,
                    pre_tick,
                    RollbackAbortReason::Backend(err),
                    Vec::new(),
                ));
            }
        }

        // Reject rewinding past the irreversible same-epoch horizon (`max(floor_frame, committed + 1)`)
        // so consecutive same-basis checkpoint installs can NEVER rewind past prior commits or
        // delivered side-effect watermarks even when `frontier.committed` was reset to `None` (`TD-01`).
        if let Some(anchor) = shared_anchor
            && anchor.basis == self.basis
        {
            let min_same_basis_frame = match self.frontier.committed {
                Some(committed) => match committed.next_before() {
                    Some(next_f) if next_f > self.floor_frame => next_f,
                    Some(_) => self.floor_frame,
                    None => BeforeFrame(u64::MAX),
                },
                None => self.floor_frame,
            };
            if checkpoint_frame < min_same_basis_frame {
                let effective_committed = self
                    .frontier
                    .committed
                    .unwrap_or_else(|| CompletedTick(min_same_basis_frame.get().saturating_sub(1)));
                return Err(self.abort_with_rescue_to_tick(
                    backend,
                    telemetry,
                    pre_tick,
                    RollbackAbortReason::StaleCheckpointRewind {
                        committed: effective_committed,
                        checkpoint_frame,
                    },
                    Vec::new(),
                ));
            }
        }

        let digest = match backend.state_digest() {
            Ok(d) => d,
            Err(err) => {
                return Err(self.abort_with_rescue_to_tick(
                    backend,
                    telemetry,
                    pre_tick,
                    RollbackAbortReason::Backend(err),
                    Vec::new(),
                ));
            }
        };

        let mut staged_ckpt: Option<S> = None;
        if let Err(err) = backend.capture(&mut staged_ckpt) {
            backend.recycle_slot(&mut staged_ckpt);
            return Err(self.abort_with_rescue_to_tick(
                backend,
                telemetry,
                pre_tick,
                RollbackAbortReason::Backend(err),
                Vec::new(),
            ));
        }

        let (next_basis, next_prefix, same_epoch) = match shared_anchor {
            Some(anchor) => (
                anchor.basis,
                anchor.running_prefix,
                anchor.basis == self.basis,
            ),
            None => (
                self.basis.rotate(checkpoint_frame, &digest),
                [0u8; 32],
                false,
            ),
        };
        // A same-basis broadcast cannot be changed, even by a successful restore.
        let local = self
            .queues
            .get(self.config.local_player)
            .filter(|_| same_epoch);
        // On first attachment only, an observer of an existing shared timeline
        // receives every player's inputs externally and has no local delay line.
        let joining_observer = self.status == SessionStatus::Synchronizing
            && self.config.mode == SessionMode::DeterministicRollback
            && shared_anchor.is_some_and(|anchor| checkpoint_frame > anchor.basis.origin_frame)
            && self.local_sent_history.is_empty()
            && matches!(delay_policy, CheckpointDelayPolicy::NoLocalSeed);
        let delay = if joining_observer {
            0
        } else {
            self.input_delay
        };
        if checkpoint_frame.checked_add(u64::from(delay)).is_none() {
            backend.recycle_slot(&mut staged_ckpt);
            return Err(self.abort_with_rescue_to_tick(
                backend,
                telemetry,
                pre_tick,
                RollbackAbortReason::FrameOverflow,
                Vec::new(),
            ));
        }
        let valid = match delay_policy {
            CheckpointDelayPolicy::BridgeInputs(_) => {
                validated_bridge.len() >= usize::from(self.input_delay)
                    && validated_bridge
                        .iter()
                        .enumerate()
                        .all(|(offset, (&frame, input))| {
                            checkpoint_frame.checked_add(offset as u64) == Some(frame)
                                && frame.get() != u64::MAX
                                && local
                                    .and_then(|q| q.get_confirmed(frame))
                                    .is_none_or(|prior| prior == input)
                                && (!same_epoch
                                    || self
                                        .local_sent_history
                                        .get(&frame)
                                        .is_none_or(|prior| prior == input))
                        })
            }
            CheckpointDelayPolicy::NoLocalSeed
                if self.config.mode == SessionMode::DeterministicRollback =>
            {
                (0..u64::from(delay)).all(|offset| {
                    checkpoint_frame
                        .checked_add(offset)
                        .and_then(|f| local?.get_confirmed(f))
                        .is_some()
                })
            }
            _ => true,
        };
        if !valid {
            backend.recycle_slot(&mut staged_ckpt);
            return Err(self.abort_with_rescue_to_tick(
                backend,
                telemetry,
                pre_tick,
                RollbackAbortReason::InvalidBridgeInputs,
                Vec::new(),
            ));
        }

        // Atomic infallible commit: clear old ring, install checkpoint snapshot, apply delay policy.
        self.ring.clear(backend);
        backend.recycle_slot(&mut self.rescue_slot);
        self.ring
            .install_committed(backend, checkpoint_frame, staged_ckpt);

        self.input_delay = delay;
        self.reset_timeline(checkpoint_frame, next_basis, next_prefix, same_epoch);
        match delay_policy {
            CheckpointDelayPolicy::SeedWithDefault => {
                self.seed_local_delay_window(checkpoint_frame)
            }
            CheckpointDelayPolicy::BridgeInputs(_) => {
                for (f, inp) in validated_bridge {
                    if let Some(q) = self.queues.get_mut(self.config.local_player) {
                        let _ = q.insert_confirmed(f, inp.clone());
                    }
                    self.local_sent_history.insert(f, inp);
                }
                self.trim_local_sent_history();
            }
            CheckpointDelayPolicy::NoLocalSeed => {}
        }
        self.status = SessionStatus::Running;
        Ok(checkpoint_frame)
    }

    /// Cleanly closes the session and recycles every retained snapshot back to `backend`.
    pub fn close<B>(&mut self, backend: &mut B)
    where
        B: RollbackBackend<Snapshot = S>,
    {
        self.ring.clear(backend);
        backend.recycle_slot(&mut self.rescue_slot);
        self.status = SessionStatus::Closed;
    }

    pub(crate) const fn timeline_generation(&self) -> u64 {
        self.timeline_generation
    }

    pub(crate) fn confirmed_effect_horizon(&self) -> Option<CompletedTick> {
        self.frontier
            .committed
            .or_else(|| self.floor_frame.checked_sub(1).map(BeforeFrame::after_step))
    }
    fn reset_timeline(
        &mut self,
        start: BeforeFrame,
        basis: ChecksumBasis,
        running_prefix: [u8; 32],
        same_epoch: bool,
    ) {
        self.timeline_generation = self.timeline_generation.wrapping_add(1);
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
        if !same_epoch {
            self.trimmed_through = None;
        }
        self.local_sent_history
            .retain(|&f, _| same_epoch && f >= start);
        self.speculative_digests.clear();
        self.first_incorrect_frame = None;
        self.scope_materialized.clear();
        self.scope_reconciled.clear();
        self.applied_authoritative_patches.clear();
        self.invalidated_authoritative_patches.clear();
        self.frontier = VerificationFrontier::default();
        self.basis = basis;
        self.settled_log.reset_with_prefix(running_prefix);
        if same_epoch {
            self.effects.retain_confirmed(confirmed);
        } else {
            self.effects.reset_all();
            self.effectful_active = false;
        }
    }

    fn seed_local_delay_window(&mut self, start: BeforeFrame) {
        for offset in 0..u64::from(self.input_delay) {
            if let Some(f) = start.checked_add(offset)
                && let Some(q) = self.queues.get_mut(self.config.local_player)
            {
                let value = q.get_confirmed(f).unwrap_or(&self.default_input).clone();
                let _ = q.insert_confirmed(f, value.clone());
                self.local_sent_history.insert(f, value);
            }
        }
    }

    fn mark_incorrect(&mut self, frame: BeforeFrame) {
        if self
            .frontier
            .committed
            .is_some_and(|c| frame.get() <= c.get())
        {
            return;
        }
        if frame < self.current_frame && self.first_incorrect_frame.is_none_or(|cur| frame < cur) {
            self.first_incorrect_frame = Some(frame);
        }
    }

    fn is_prediction_window_full(&self) -> bool {
        let next_unconfirmed = match self.config.mode {
            SessionMode::DeterministicRollback => match self.all_players_confirmed_through() {
                Some(c) => c.get().saturating_add(1),
                None => self.floor_frame.get(),
            },
            SessionMode::AuthoritativeState => match self.effective_mode_b_reconciled() {
                Some(r) => r.get().saturating_add(1),
                None => self.floor_frame.get(),
            },
            SessionMode::SharedRelayAuthority => self.floor_frame.get(),
        };
        // Check whether executing `current_frame` (moving to `current_frame + 1`) exceeds `max_prediction`.
        // Allows `max_prediction == 0` (lockstep) to advance cleanly whenever `current_frame` is confirmed!
        self.current_frame.get().saturating_add(1)
            > next_unconfirmed.saturating_add(u64::from(self.config.max_prediction))
    }

    fn refresh_waiting_status(&mut self) {
        if self.status == SessionStatus::WaitingForInputs && !self.is_prediction_window_full() {
            self.status = SessionStatus::Running;
        }
    }

    #[inline]
    const fn should_digest_tick(&self, tick: CompletedTick) -> bool {
        self.config.digest_interval > 0
            && tick
                .get()
                .is_multiple_of(self.config.digest_interval as u64)
    }

    fn try_advance_committed(&mut self) {
        if !matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) || self.pending_rollback_frame().is_some()
        {
            return;
        }
        let Some(latest_stepped) = self.current_frame.checked_sub(1) else {
            return;
        };
        let target_tick = match self.config.mode {
            SessionMode::DeterministicRollback => {
                let Some(all_conf) = self.all_players_confirmed_through() else {
                    return;
                };
                let target_frame = if all_conf < latest_stepped {
                    all_conf
                } else {
                    latest_stepped
                };
                target_frame.after_step()
            }
            SessionMode::AuthoritativeState => {
                let Some(auth_rec) = self.effective_mode_b_reconciled() else {
                    return;
                };
                let ls = latest_stepped.after_step();
                if auth_rec < ls { auth_rec } else { ls }
            }
            SessionMode::SharedRelayAuthority => return,
        };

        let start_tick = match self.frontier.committed {
            Some(c) => c.get().saturating_add(1),
            None => self.floor_frame.get(),
        };

        for raw in start_tick..=target_tick.get() {
            let tick = CompletedTick(raw);
            let digest_opt = self.speculative_digests.get(&tick).copied();
            if self.should_digest_tick(tick) && digest_opt.is_none() {
                break;
            }
            if self.config.mode == SessionMode::DeterministicRollback {
                self.frontier.mark_materialized(tick);
                self.frontier.mark_reconciled(tick);
            }
            if self.frontier.mark_committed(tick)
                && let Some(digest) = digest_opt
            {
                self.settled_log
                    .record_settled(tick, digest, self.basis.token);
            }
        }

        // Safely prune speculative digests and committed input history strictly behind `committed + 1`
        // in place (avoiding per-tick `BTreeMap::split_off` root allocations).
        if let Some(comm) = self.frontier.committed {
            self.applied_authoritative_patches
                .retain(|&(_, tick)| tick > comm);
            let keep_tick = CompletedTick(comm.get().saturating_add(1));
            while let Some((&oldest, _)) = self.speculative_digests.first_key_value() {
                if oldest < keep_tick {
                    let _ = self.speculative_digests.pop_first();
                } else {
                    break;
                }
            }
            let mut keep_frame = BeforeFrame(comm.get().saturating_add(1));
            if let Some(bad) = self.first_incorrect_frame
                && bad < keep_frame
            {
                keep_frame = bad;
            }
            if self.current_frame < keep_frame {
                keep_frame = self.current_frame;
            }
            for q in &mut self.queues {
                if self.config.mode == SessionMode::AuthoritativeState {
                    q.prune_before_committed(keep_frame);
                } else {
                    q.prune_before(keep_frame);
                }
            }
        }
    }

    fn prune_committed_snapshots<B>(&mut self, backend: &mut B)
    where
        B: RollbackBackend<Snapshot = S>,
    {
        let Some(comm) = self.frontier.committed else {
            return;
        };
        let Some(mut keep_frame) = comm.next_before() else {
            return;
        };
        if let Some(bad) = self.first_incorrect_frame
            && bad < keep_frame
        {
            keep_frame = bad;
        }
        if self.current_frame < keep_frame {
            keep_frame = self.current_frame;
        }
        self.ring.prune_before(backend, keep_frame);
    }

    pub(crate) fn was_local_frame_trimmed(&self, required: BeforeFrame) -> bool {
        self.trimmed_through.is_some_and(|last| required <= last)
            && !self.local_sent_history.contains_key(&required)
    }

    fn trim_local_sent_history(&mut self) {
        let max_keep = self.config.input_capacity.saturating_mul(2).max(64);
        while self.local_sent_history.len() > max_keep {
            if let Some((&oldest, _)) = self.local_sent_history.iter().next() {
                self.local_sent_history.remove(&oldest);
                self.trimmed_through = Some(oldest);
            } else {
                break;
            }
        }
    }

    fn abort_with_rescue<B, T>(
        &mut self,
        backend: &mut B,
        telemetry: &mut T,
        reason: RollbackAbortReason<B::Error>,
        staged_snaps: Vec<(BeforeFrame, Option<S>)>,
    ) -> RollbackAbort<B::Error>
    where
        B: RollbackBackend<Snapshot = S>,
        T: TelemetrySink,
    {
        self.abort_with_rescue_to_tick(backend, telemetry, self.current_frame, reason, staged_snaps)
    }

    fn abort_with_rescue_to_tick<B, T>(
        &mut self,
        backend: &mut B,
        telemetry: &mut T,
        expected_tick: BeforeFrame,
        reason: RollbackAbortReason<B::Error>,
        mut staged_snaps: Vec<(BeforeFrame, Option<S>)>,
    ) -> RollbackAbort<B::Error>
    where
        B: RollbackBackend<Snapshot = S>,
        T: TelemetrySink,
    {
        for (_, snap) in &mut staged_snaps {
            backend.recycle_slot(snap);
        }
        staged_snaps.clear();
        if staged_snaps.capacity() > self.staged_snaps_scratch.capacity() {
            self.staged_snaps_scratch = staged_snaps;
        }
        self.effects.discard_staged();

        let rescue_failure = match self.rescue_slot.as_ref() {
            Some(rescue) => match backend.restore(rescue) {
                Ok(()) => match backend.tick() {
                    Ok(actual) if actual == expected_tick => None,
                    Ok(actual) => Some(RescueFailure::TickMismatch {
                        expected: expected_tick,
                        actual,
                    }),
                    Err(e) => Some(RescueFailure::Backend(e)),
                },
                Err(e) => Some(RescueFailure::Backend(e)),
            },
            None => Some(RescueFailure::MissingRescueSlot),
        };
        backend.recycle_slot(&mut self.rescue_slot);
        let rescued = rescue_failure.is_none();
        telemetry.on_event(TelemetryEvent::RollbackAborted { rescued });

        match rescue_failure {
            None => RollbackAbort::rescued(reason),
            Some(rf) => {
                self.status = SessionStatus::Poisoned;
                RollbackAbort::unrescued(reason, Some(rf), backend.tick().ok())
            }
        }
    }
}
