//! Single-owner snapshot ring, atomic transactional rollback with off-ring rescue,
//! Mode A semantic `InputAck` gap-repair, Mode B cut-gated commit, and settled BLAKE3
//! prefix verification (ADR-0004).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::diagnostics::{DesyncReport, StageDigestEntry, TelemetryEvent, TelemetrySink};
use crate::identity::{EffectId, EntityKey, PeerId, ScopeId};
use crate::timeline::{BeforeFrame, CompletedTick, VerificationFrontier};
use crate::transport::{FastAckMessage, TransportCapabilities, UnreliableCapability};

/// Replication and synchronization correctness contract (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    /// Mode A: bit-exact deterministic simulation with input rollback and `InputAck` liveness.
    DeterministicRollback,
    /// Mode B: server-authoritative quantized projection with scoped `ConfirmationCut` and 3-zone reconciliation.
    AuthoritativeState,
    /// Mode C (M3+): single-owner per-entity/bounded-island shared relay authority.
    SharedRelayAuthority,
}

/// Lifecycle state of a [`RollbackSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// Waiting for initial host snapshot or handshake readiness.
    Synchronizing,
    /// Healthy live simulation.
    Running,
    /// Prediction window reached capacity; host stepping paused while reconciliation remains active.
    WaitingForInputs,
    /// Historical anchor unreachable or desync recovery requested; awaiting [`PortableCheckpoint`].
    Resynchronizing,
    /// Fail-closed state entered when mid-plan failure left host world unrescued.
    Poisoned,
    /// Halted due to confirmed desync policy or fatal operator stop.
    Halted,
    /// Cleanly terminated session.
    Closed,
}

/// Policy applied when confirmed state digests disagree across peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesyncPolicy {
    /// Emit [`DesyncReport`] and continue running for telemetry collection.
    DetectAndReport,
    /// Emit [`DesyncReport`] and transition to [`SessionStatus::Resynchronizing`].
    TriggerResync,
    /// Emit [`DesyncReport`] and halt the session fail-closed.
    Halt,
}

/// Typed host-state consistency verdict returned whenever a rollback, advance, or checkpoint plan aborts (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortDisposition {
    /// Plan aborted before mutating the host world; ring, predictions, and host remain untouched.
    CleanPreMutation,
    /// Plan aborted after mutating the host world, and `pre_plan_rescue` restored exact pre-plan state.
    RescuedToPrePlan,
    /// Plan aborted after mutating the host world AND rescue failed; session transitioned to `Poisoned`.
    WorldMutated {
        /// Host tick reported after failed rescue, if readable.
        live_tick: Option<BeforeFrame>,
    },
}

/// Reason a transactional rollback, advance, or checkpoint operation aborted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackAbortReason<E> {
    /// Session is in a non-runnable state (`Poisoned`, `Halted`, `Closed`, `Resynchronizing`, etc.).
    InvalidStatus(SessionStatus),
    /// Host backend reported an error while querying tick, capturing, restoring, stepping, or digesting.
    Backend(E),
    /// Host world tick disagreed with the session's expected `BeforeFrame`.
    TickMismatch {
        /// Frame expected by `reelback-core`.
        expected: BeforeFrame,
        /// Frame reported by the host world.
        actual: BeforeFrame,
    },
    /// Required historical snapshot (`restore_frame <= first_incorrect_frame`, `INV-06`) is missing.
    SnapshotUnreachable {
        /// Earliest frame that needed restoration.
        required: BeforeFrame,
    },
    /// Required input coverage for a confirmed replay frame was unavailable.
    MissingInputCoverage {
        /// Frame lacking complete inputs.
        frame: BeforeFrame,
    },
    /// Frame counter reached `u64::MAX` and cannot advance further.
    FrameOverflow,
    /// Supplied `CheckpointDelayPolicy::BridgeInputs` had missing delay frames, conflicts, or out-of-window entries.
    InvalidBridgeInputs,
    /// Attempted to install an older checkpoint on the same [`ChecksumBasis`] epoch behind `committed + 1`.
    StaleCheckpointRewind {
        /// Currently committed irreversible tick.
        committed: CompletedTick,
        /// Rejected older checkpoint frame.
        checkpoint_frame: BeforeFrame,
    },
}

/// Specific cause explaining why `pre_plan_rescue` failed to restore pre-plan host state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RescueFailure<E> {
    /// Host `restore` or post-restore `tick` returned an error.
    Backend(E),
    /// Host `restore` succeeded, yet post-restore `tick` disagreed with pre-plan frame.
    TickMismatch {
        /// Pre-plan host frame expected after rescue.
        expected: BeforeFrame,
        /// Actual host frame observed after rescue.
        actual: BeforeFrame,
    },
    /// No valid `pre_plan_rescue` snapshot was available (e.g. session was already `Poisoned`).
    MissingRescueSlot,
}

/// Full structured abort result pairing original cause, host-state [`AbortDisposition`], and any
/// secondary [`RescueFailure`] when rescue itself failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackAbort<E> {
    /// Underlying failure cause.
    pub reason: RollbackAbortReason<E>,
    /// Verified consistency disposition of the host world.
    pub disposition: AbortDisposition,
    /// Secondary rescue failure details populated whenever `disposition` is `WorldMutated`.
    pub rescue_failure: Option<RescueFailure<E>>,
}

impl<E> RollbackAbort<E> {
    #[inline]
    const fn clean(reason: RollbackAbortReason<E>) -> Self {
        Self {
            reason,
            disposition: AbortDisposition::CleanPreMutation,
            rescue_failure: None,
        }
    }

    #[inline]
    const fn rescued(reason: RollbackAbortReason<E>) -> Self {
        Self {
            reason,
            disposition: AbortDisposition::RescuedToPrePlan,
            rescue_failure: None,
        }
    }

    #[inline]
    const fn unrescued(
        reason: RollbackAbortReason<E>,
        rescue_failure: Option<RescueFailure<E>>,
        live_tick: Option<BeforeFrame>,
    ) -> Self {
        Self {
            reason,
            disposition: AbortDisposition::WorldMutated { live_tick },
            rescue_failure,
        }
    }
}

/// Configuration validation error when constructing a [`RollbackSession`] or validating a preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionConfigError {
    /// Requested mode is not yet implemented by [`RollbackSession`] (e.g. Mode C in M3+).
    UnsupportedMode(SessionMode),
    /// `player_count` must be `>= 1`.
    ZeroPlayers,
    /// `local_player` must be `< player_count`.
    InvalidLocalPlayer,
    /// `snapshot_capacity` must be `>= max_prediction + 1`.
    InsufficientSnapshotCapacity,
    /// `input_capacity` must be `>= max_prediction + max_input_delay + 1`.
    InsufficientInputCapacity,
    /// `initial_input_delay` exceeds `max_input_delay`.
    InvalidInitialDelay,
    /// Cross-field preset constraint violated (AOI hysteresis, delay bounds, clock bounds, or thresholds).
    InvalidPresetConstraint,
}

impl fmt::Display for SessionConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMode(mode) => write!(f, "unsupported session mode: {mode:?}"),
            Self::ZeroPlayers => f.write_str("player_count must be at least 1"),
            Self::InvalidLocalPlayer => f.write_str("local_player index out of bounds"),
            Self::InsufficientSnapshotCapacity => {
                f.write_str("snapshot_capacity must be >= max_prediction + 1")
            }
            Self::InsufficientInputCapacity => {
                f.write_str("input_capacity must be >= max_prediction + max_input_delay + 1")
            }
            Self::InvalidInitialDelay => f.write_str("initial_input_delay exceeds max_input_delay"),
            Self::InvalidPresetConstraint => {
                f.write_str("cross-field room preset constraint violated")
            }
        }
    }
}

/// Error returned when submitting a local player input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitInputError {
    /// Target frame `current_frame + input_delay` overflowed `u64`.
    FrameOverflow,
    /// Target frame fell outside the queue's bounded future window.
    OutOfWindow,
    /// Target frame was already confirmed locally with a DIFFERENT input value.
    ConflictingDuplicate,
}

/// Outcome of inserting a confirmed input into an [`InputQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertInputOutcome {
    /// Newly inserted confirmed input; `mispredicted` is `true` if a simulated prediction differed.
    Inserted {
        /// True when a previously simulated prediction for this frame disagreed with the confirmed input.
        mispredicted: bool,
    },
    /// Frame was already confirmed with an identical value (or strictly below `floor_frame`).
    IdenticalDuplicate,
    /// Frame was already confirmed with a conflicting value (ignored to prevent branch corruption).
    ConflictingDuplicate,
    /// Frame exceeded the bounded future lookahead window (rejected to prevent OOM DoS).
    OutOfWindow,
}

/// Error indicating a confirmed frame is no longer retained in an [`InputQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingConfirmedInput {
    /// Confirmed frame missing from retained history.
    pub frame: BeforeFrame,
}

/// Remote peer digest payload submitted to [`RollbackSession::verify_remote_digest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteDigestSample<'a> {
    /// Remote peer identifier.
    pub peer: PeerId,
    /// Settled completed tick being compared.
    pub tick: CompletedTick,
    /// Remote 256-bit state digest at `tick`.
    pub digest: [u8; 32],
    /// Remote [`ChecksumBasis`] token active at `tick`.
    pub basis_token: u64,
    /// Optional per-stage digests for `tick` enabling first-divergent-stage identification.
    pub stage_digests: Option<&'a [StageDigestEntry]>,
}

/// Portable checkpoint verification anchor pairing [`ChecksumBasis`] with the exact cumulative
/// `SettledPrefixLog` running prefix at `checkpoint_frame - 1` so hot-joining peers continue the
/// exact same cumulative BLAKE3 chain (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointAnchor {
    /// Active [`ChecksumBasis`] epoch.
    pub basis: ChecksumBasis,
    /// Cumulative `SettledPrefixLog` running prefix immediately prior to the checkpoint frame.
    pub running_prefix: [u8; 32],
}

/// Strategy for populating `[checkpoint_frame .. checkpoint_frame + input_delay)` when
/// installing a [`PortableCheckpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointDelayPolicy<'a, I> {
    /// Fill `[checkpoint_frame .. checkpoint_frame + input_delay)` with `default_input`
    /// (appropriate for synchronized resets where all peers start from default inputs).
    SeedWithDefault,
    /// Install authoritative bridge inputs covering the local delay horizon (appropriate for
    /// mid-match hot-join where live peers already emitted inputs for `[ckpt .. ckpt + delay)`).
    BridgeInputs(&'a [(BeforeFrame, I)]),
    /// Do not pre-seed local delay frames (appropriate for spectators or replay observers
    /// receiving every player's authoritative inputs externally).
    NoLocalSeed,
}

/// Explicit outcome returned by [`RollbackSession::verify_remote_digest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestVerifyOutcome {
    /// Local and remote settled digests and basis tokens matched identically.
    Match,
    /// Basis tokens matched and digests diverged; report carries exact forensic metadata.
    Diverged(DesyncReport),
    /// Basis tokens differed; peers are on different checkpoint epochs and cannot be compared.
    BasisMismatch {
        /// Local [`ChecksumBasis`] token at `tick`.
        local_basis: u64,
        /// Remote [`ChecksumBasis`] token supplied.
        remote_basis: u64,
    },
    /// Local [`SettledPrefixLog`] does not hold a settled entry for `tick`.
    MissingLocalEntry,
}

/// Tier-2 Rollback simulation backend trait (ADR-0001, ADR-0004).
///
/// Intentionally omits `Default`, `Clone`, `Serialize`, and `Send + Sync` so deterministic
/// CoW physics engines (`baryx`), custom ECS worlds, and Wasm `!Send` hosts integrate with
/// zero-allocation snapshot reuse and explicit page-pool recycling.
///
/// Hosts whose `Snapshot` relies on pooled resources SHOULD call [`RollbackSession::close`]
/// before dropping the session, and `Snapshot::drop` MUST remain leak-safe if dropped early.
pub trait RollbackBackend {
    /// Opaque local rollback checkpoint owned by `reelback-core`'s [`SnapshotRing`].
    type Snapshot;
    /// Deterministic per-player input type for one simulation frame.
    type Input: Clone + PartialEq;
    /// Host error type surfaced to transactional rollback handling.
    type Error;

    /// Returns the host world's current pre-step [`BeforeFrame`].
    fn tick(&self) -> Result<BeforeFrame, Self::Error>;

    /// Captures live state immediately *before* stepping `self.tick()` into caller-owned `slot`.
    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error>;

    /// Restores the host world to the exact [`BeforeFrame`] captured in `snapshot`.
    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error>;

    /// Recycles an evicted or discarded snapshot back into backend-owned pools (e.g. `baryx` CoW pages).
    fn recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>) {
        *slot = None;
    }

    /// Steps the host world from `BeforeFrame(F)` to `BeforeFrame(F + 1)` using ordered player `inputs`.
    fn step(&mut self, frame: BeforeFrame, inputs: &[Self::Input]) -> Result<(), Self::Error>;

    /// Computes a deterministic 256-bit state digest (`BLAKE3`) at the current host boundary.
    fn state_digest(&self) -> Result<[u8; 32], Self::Error>;
}

/// Outcome returned by a Tier-3 [`NonDestructiveReconcile`] operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonDestructiveOutcome {
    /// State was within deadband; zero physics writes performed and sleep state preserved.
    SkippedNoOp,
    /// Entity was skipped because it is disabled/quarantined or static.
    SkippedDisabledOrStatic,
    /// Non-destructive state adjustment applied while preserving contacts and sleeping islands.
    ReconciledPreservingWarmStart {
        /// True if the adjustment exceeded sleep tolerance and woke the body.
        woke_body: bool,
    },
    /// Correction exceeded non-destructive envelope BEFORE any physics mutation; caller must fall
    /// back to hard rollback.
    RequiresHardRollback,
    /// Correction exceeded non-destructive envelope AND the adapter was configured to apply a
    /// destructive teleport directly (contact warm-start cache cleared).
    Teleported,
}

/// Quantized target kinematics passed to Tier-3 [`NonDestructiveReconcile`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReconcileKinematics {
    /// Authoritative world-space or origin-relative position `[x, y, z]`.
    pub position: [f64; 3],
    /// Authoritative unit quaternion `[x, y, z, w]`.
    pub rotation: [f32; 4],
    /// Authoritative linear velocity `[vx, vy, vz]`.
    pub linear_velocity: [f32; 3],
    /// Authoritative angular velocity `[wx, wy, wz]`.
    pub angular_velocity: [f32; 3],
    /// Whether the server reports this body as sleeping.
    pub authoritative_sleeping: bool,
}

/// Tier-3 optional backend capability applying Mode B corrections without invalidating contact
/// warm-start caches or waking sleeping resting stacks (ADR-0001).
pub trait NonDestructiveReconcile {
    /// Host error type.
    type Error;

    /// Reconciles `entity` toward `target` non-destructively, returning a typed outcome.
    fn reconcile_entity(
        &mut self,
        entity: EntityKey,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, Self::Error>;
}

/// Tier-3 optional backend capability for portable wire-serialized checkpoints (`BARYXWLD v1`).
pub trait PortableCheckpoint {
    /// Host error type.
    type Error;

    /// Magic format tag identifying the portable checkpoint format (e.g. `b"BARYXWLD\x01"`).
    fn checkpoint_format_tag(&self) -> &'static [u8];

    /// Encodes full deterministic world state into `out`, returning its [`BeforeFrame`].
    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error>;

    /// Decodes a portable checkpoint from `bytes`, replacing live host state and returning its [`BeforeFrame`].
    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error>;
}

/// Tier-3 optional backend capability exposing per-stage determinism digests for desync bisection.
pub trait DeterminismDiagnostics {
    /// Returns per-stage digests captured during the most recent deterministic step.
    fn stage_digests(&self) -> &[StageDigestEntry];

    /// Returns the combined 256-bit parity digest of the current world.
    fn parity_digest(&self) -> [u8; 32];
}

/// Compares local and remote stage digests for the same step, returning the earliest divergent `stage_id`.
#[must_use]
pub fn first_divergent_stage(
    local: &[StageDigestEntry],
    remote: &[StageDigestEntry],
) -> Option<u8> {
    for (l, r) in local.iter().zip(remote.iter()) {
        if l.step_index == r.step_index && l.stage_id == r.stage_id && l.digest != r.digest {
            return Some(l.stage_id);
        }
    }
    None
}

#[derive(Debug)]
struct RingSlot<S> {
    frame: Option<BeforeFrame>,
    generation: u64,
    snapshot: Option<S>,
}

impl<S> RingSlot<S> {
    const fn empty() -> Self {
        Self {
            frame: None,
            generation: 0,
            snapshot: None,
        }
    }
}

/// Single-owner rollback snapshot ring indexed by `frame % capacity` with generational validation (ADR-0004).
#[derive(Debug)]
pub struct SnapshotRing<S> {
    slots: Vec<RingSlot<S>>,
    next_generation: u64,
}

impl<S> SnapshotRing<S> {
    /// Creates a snapshot ring with `capacity` pre-allocated empty slots.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(RingSlot::empty());
        }
        Self {
            slots,
            next_generation: 1,
        }
    }

    /// Ring capacity in frames.
    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Computes slot index in `u64` BEFORE converting to `usize` so Wasm32 never aliases across `2^32`.
    #[inline]
    fn slot_index(&self, frame: BeforeFrame) -> usize {
        (frame.get() % (self.slots.len() as u64)) as usize
    }

    /// Captures the backend's current state into the ring slot for `frame`.
    pub fn capture_from_backend<B>(
        &mut self,
        backend: &mut B,
        frame: BeforeFrame,
    ) -> Result<u64, B::Error>
    where
        B: RollbackBackend<Snapshot = S>,
    {
        let idx = self.slot_index(frame);
        let Some(slot) = self.slots.get_mut(idx) else {
            return Ok(0);
        };
        slot.frame = None;
        backend.capture(&mut slot.snapshot)?;
        let gen_val = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        slot.frame = Some(frame);
        slot.generation = gen_val;
        Ok(gen_val)
    }

    /// Returns a reference to the snapshot stored at `frame`, if still retained.
    #[must_use]
    pub fn get(&self, frame: BeforeFrame) -> Option<(&S, u64)> {
        let idx = self.slot_index(frame);
        let slot = self.slots.get(idx)?;
        if slot.frame == Some(frame) {
            slot.snapshot.as_ref().map(|s| (s, slot.generation))
        } else {
            None
        }
    }

    /// Returns whether `frame` is currently retained in the ring.
    #[must_use]
    pub fn contains(&self, frame: BeforeFrame) -> bool {
        self.get(frame).is_some()
    }

    /// Installs a pre-captured snapshot atomically on commit, recycling any displaced snapshot.
    pub fn install_committed<B>(
        &mut self,
        backend: &mut B,
        frame: BeforeFrame,
        mut snap: Option<S>,
    ) -> u64
    where
        B: RollbackBackend<Snapshot = S>,
    {
        let idx = self.slot_index(frame);
        let Some(slot) = self.slots.get_mut(idx) else {
            backend.recycle_slot(&mut snap);
            return 0;
        };
        let mut displaced = core::mem::replace(&mut slot.snapshot, snap);
        backend.recycle_slot(&mut displaced);
        let gen_val = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        slot.frame = Some(frame);
        slot.generation = gen_val;
        gen_val
    }

    /// Discards and recycles all snapshots with `slot_frame > max_frame`.
    pub fn truncate_after<B>(&mut self, backend: &mut B, max_frame: BeforeFrame)
    where
        B: RollbackBackend<Snapshot = S>,
    {
        for slot in &mut self.slots {
            if slot.frame.is_some_and(|f| f > max_frame) {
                slot.frame = None;
                backend.recycle_slot(&mut slot.snapshot);
            }
        }
    }

    /// Clears and recycles every slot back into the backend's pool.
    pub fn clear<B>(&mut self, backend: &mut B)
    where
        B: RollbackBackend<Snapshot = S>,
    {
        for slot in &mut self.slots {
            slot.frame = None;
            backend.recycle_slot(&mut slot.snapshot);
        }
    }
}

/// Deterministic input prediction strategy used when remote inputs have not arrived yet.
pub trait InputPredictor<I> {
    /// Produces a predicted input for `(player, frame)` given the latest confirmed input strictly
    /// before `frame` (if any).
    fn predict(
        &self,
        player: usize,
        frame: BeforeFrame,
        last_confirmed: Option<&I>,
        default_input: &I,
    ) -> I;
}

/// Standard Mode A predictor repeating the player's last confirmed input strictly before `frame`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RepeatLastInputPredictor;

impl<I: Clone> InputPredictor<I> for RepeatLastInputPredictor {
    fn predict(
        &self,
        _player: usize,
        _frame: BeforeFrame,
        last_confirmed: Option<&I>,
        default_input: &I,
    ) -> I {
        last_confirmed
            .cloned()
            .unwrap_or_else(|| default_input.clone())
    }
}

/// Per-player bounded input queue enforcing causal prediction, hard OOM lookahead bounds,
/// and commit-gated pruning (never evicting un-committed replay frames).
#[derive(Debug, Clone)]
pub struct InputQueue<I> {
    max_future_window: u64,
    floor_frame: BeforeFrame,
    confirmed_contiguous: Option<BeforeFrame>,
    confirmed: BTreeMap<BeforeFrame, I>,
    predicted_used: BTreeMap<BeforeFrame, I>,
    /// Most recent confirmed input strictly older than `floor_frame`, retained across pruning.
    evicted_predecessor: Option<(BeforeFrame, I)>,
}

impl<I: Clone + PartialEq> InputQueue<I> {
    /// Creates an empty queue with bounded future lookahead derived from `capacity`.
    #[must_use]
    pub fn new(capacity: usize, floor_frame: BeforeFrame) -> Self {
        let cap = capacity.max(1);
        let max_future_window = (cap as u64).saturating_mul(2).max(16);
        Self {
            max_future_window,
            floor_frame,
            confirmed_contiguous: None,
            confirmed: BTreeMap::new(),
            predicted_used: BTreeMap::new(),
            evicted_predecessor: None,
        }
    }

    /// Resets the queue cleanly to `new_floor` (e.g. after applying a [`PortableCheckpoint`]).
    pub fn reset(&mut self, new_floor: BeforeFrame) {
        self.floor_frame = new_floor;
        self.confirmed_contiguous = None;
        self.confirmed.clear();
        self.predicted_used.clear();
        self.evicted_predecessor = None;
    }

    /// Earliest frame still eligible for retention and replay.
    #[inline]
    #[must_use]
    pub const fn floor_frame(&self) -> BeforeFrame {
        self.floor_frame
    }

    /// Highest frame `F` such that every frame in `[initial_floor ..= F]` has a confirmed input.
    #[inline]
    #[must_use]
    pub const fn confirmed_contiguous(&self) -> Option<BeforeFrame> {
        self.confirmed_contiguous
    }

    /// Returns the confirmed input for `frame`, if still retained.
    #[must_use]
    pub fn get_confirmed(&self, frame: BeforeFrame) -> Option<&I> {
        self.confirmed.get(&frame)
    }

    /// Inserts an authoritative confirmed input for `frame` without ever evicting un-committed frames.
    pub fn insert_confirmed(&mut self, frame: BeforeFrame, input: I) -> InsertInputOutcome {
        if frame < self.floor_frame {
            return InsertInputOutcome::IdenticalDuplicate;
        }
        let max_allowed = self
            .floor_frame
            .get()
            .saturating_add(self.max_future_window);
        if frame.get() >= max_allowed {
            return InsertInputOutcome::OutOfWindow;
        }
        if let Some(existing) = self.confirmed.get(&frame) {
            return if *existing == input {
                InsertInputOutcome::IdenticalDuplicate
            } else {
                InsertInputOutcome::ConflictingDuplicate
            };
        }

        self.confirmed.insert(frame, input.clone());
        self.advance_contiguous();

        let mispredicted = self
            .predicted_used
            .remove(&frame)
            .is_some_and(|pred| pred != input);
        InsertInputOutcome::Inserted { mispredicted }
    }

    /// Resolves the input to simulate for `frame` WITHOUT mutating `predicted_used` (staging-safe).
    ///
    /// Returns `Ok((input, used_prediction))` where `used_prediction == Some(input)` if predicted,
    /// or `Err(())` if `frame` was marked confirmed-contiguous yet lacks actual retained input data.
    pub fn peek_for_sim<P: InputPredictor<I>>(
        &self,
        player: usize,
        frame: BeforeFrame,
        predictor: &P,
        default_input: &I,
    ) -> Result<(I, Option<I>), MissingConfirmedInput> {
        if let Some(conf) = self.confirmed.get(&frame) {
            return Ok((conf.clone(), None));
        }
        // Fail-closed: if `frame` is supposedly confirmed but missing from retention, refuse to
        // substitute a prediction as authoritative!
        if frame < self.floor_frame || self.confirmed_contiguous.is_some_and(|c| frame <= c) {
            return Err(MissingConfirmedInput { frame });
        }
        // Strictly causal predecessor: ONLY consider confirmed inputs at `< frame`.
        let pred_source = self
            .confirmed
            .range(..frame)
            .next_back()
            .map(|(_, v)| v)
            .or_else(|| {
                self.evicted_predecessor
                    .as_ref()
                    .and_then(|(f, v)| if *f < frame { Some(v) } else { None })
            });
        let predicted = predictor.predict(player, frame, pred_source, default_input);
        Ok((predicted.clone(), Some(predicted)))
    }

    /// Commits a staged prediction ledger update atomically after simulation succeeds.
    pub fn apply_prediction_record(&mut self, frame: BeforeFrame, predicted: Option<I>) {
        match predicted {
            Some(val) => {
                if !self.confirmed.contains_key(&frame) {
                    self.predicted_used.insert(frame, val);
                }
            }
            None => {
                self.predicted_used.remove(&frame);
            }
        }
    }

    /// Convenience non-staged resolver combining [`Self::peek_for_sim`] + [`Self::apply_prediction_record`].
    pub fn resolve_for_sim<P: InputPredictor<I>>(
        &mut self,
        player: usize,
        frame: BeforeFrame,
        predictor: &P,
        default_input: &I,
    ) -> Result<I, MissingConfirmedInput> {
        let (input, pred) = self.peek_for_sim(player, frame, predictor, default_input)?;
        self.apply_prediction_record(frame, pred);
        Ok(input)
    }

    /// Builds a semantic Mode A [`FastAckMessage::InputAck`] summarizing receipt gaps.
    #[must_use]
    pub fn build_input_ack(&self, membership_epoch: u32) -> FastAckMessage {
        let base = match self.confirmed_contiguous {
            Some(c) => BeforeFrame(c.get().saturating_add(1)),
            None => self.floor_frame,
        };
        let mut bitmap = 0u64;
        for bit in 0..64u64 {
            let f = BeforeFrame(base.get().saturating_add(bit));
            if self.confirmed.contains_key(&f) {
                bitmap |= 1u64 << bit;
            }
        }
        FastAckMessage::InputAck {
            membership_epoch,
            contiguous_through: self.confirmed_contiguous,
            selective_bitmap: bitmap,
        }
    }

    /// Prunes entries strictly older than `keep_from` (clamped safely to `<= confirmed_contiguous + 1`),
    /// monotonically advancing `floor_frame` and preserving the causal predecessor for predictions.
    pub fn prune_before(&mut self, keep_from: BeforeFrame) {
        let safe_max = match self.confirmed_contiguous {
            Some(c) => BeforeFrame(c.get().saturating_add(1)),
            None => self.floor_frame,
        };
        let target = if keep_from < safe_max {
            keep_from
        } else {
            safe_max
        };
        if target <= self.floor_frame {
            return;
        }
        let kept = self.confirmed.split_off(&target);
        if let Some((last_f, last_v)) = self.confirmed.iter().next_back()
            && self
                .evicted_predecessor
                .as_ref()
                .is_none_or(|(pf, _)| *last_f >= *pf)
        {
            self.evicted_predecessor = Some((*last_f, last_v.clone()));
        }
        self.confirmed = kept;
        self.predicted_used = self.predicted_used.split_off(&target);
        self.floor_frame = target;
    }

    /// Mode B: Prunes entries strictly older than `keep_from` based on authoritative irreversible
    /// commitment, allowing the queue to advance past unconfirmed remote input gaps while preserving
    /// the latest causal predecessor strictly before `keep_from`.
    pub fn prune_before_committed(&mut self, keep_from: BeforeFrame) {
        if keep_from <= self.floor_frame {
            return;
        }
        let kept = self.confirmed.split_off(&keep_from);
        if let Some((last_f, last_v)) = self.confirmed.iter().next_back()
            && self
                .evicted_predecessor
                .as_ref()
                .is_none_or(|(pf, _)| *last_f >= *pf)
        {
            self.evicted_predecessor = Some((*last_f, last_v.clone()));
        }
        self.confirmed = kept;
        self.predicted_used = self.predicted_used.split_off(&keep_from);
        self.floor_frame = keep_from;
        if self.confirmed_contiguous.is_some_and(|c| c < keep_from) {
            self.confirmed_contiguous = None;
        }
        self.advance_contiguous();
    }

    fn advance_contiguous(&mut self) {
        let mut next = match self.confirmed_contiguous {
            Some(c) => BeforeFrame(c.get().saturating_add(1)),
            None => self.floor_frame,
        };
        while self.confirmed.contains_key(&next) {
            self.confirmed_contiguous = Some(next);
            let Some(n) = next.checked_add(1) else {
                break;
            };
            next = n;
        }
    }
}

/// Peer's last reported Mode A input receipt state + reliable-send cursor used by the gap-repair scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerInputAckState {
    /// Active membership epoch.
    pub membership_epoch: u32,
    /// Highest contiguous frame acknowledged by the remote peer.
    pub contiguous_through: Option<BeforeFrame>,
    /// Selective bitmap for the 64 frames immediately following `contiguous_through`.
    pub selective_bitmap: u64,
    /// Highest frame successfully handed to a `ReliableFallback` (`wss://`) transport via `try_send`.
    ///
    /// Prevents stop-and-wait retransmission of in-flight frames already owned by TCP.
    pub last_sent_reliable: Option<BeforeFrame>,
}

impl PeerInputAckState {
    /// Updates receipt state monotonically from an incoming [`FastAckMessage::InputAck`].
    pub fn apply_ack(&mut self, ack: FastAckMessage) {
        if let FastAckMessage::InputAck {
            membership_epoch,
            contiguous_through,
            selective_bitmap,
        } = ack
        {
            if membership_epoch < self.membership_epoch {
                return;
            }
            if membership_epoch > self.membership_epoch {
                let initial_handshake = self.membership_epoch == 0;
                self.membership_epoch = membership_epoch;
                self.contiguous_through = contiguous_through;
                self.selective_bitmap = selective_bitmap;
                if initial_handshake {
                    // First non-zero ACK on a fresh connection must NOT rewind in-flight reliable cursor.
                    if let Some(c) = contiguous_through
                        && self.last_sent_reliable.is_none_or(|cur| c > cur)
                    {
                        self.last_sent_reliable = Some(c);
                    }
                } else {
                    self.last_sent_reliable = contiguous_through;
                }
                return;
            }
            match (self.contiguous_through, contiguous_through) {
                (None, Some(new_c)) => {
                    self.contiguous_through = Some(new_c);
                    self.selective_bitmap = selective_bitmap;
                }
                (Some(old_c), Some(new_c)) if new_c > old_c => {
                    self.contiguous_through = Some(new_c);
                    self.selective_bitmap = selective_bitmap;
                }
                (Some(old_c), Some(new_c)) if new_c == old_c => {
                    self.selective_bitmap |= selective_bitmap;
                }
                (None, None) => {
                    self.selective_bitmap |= selective_bitmap;
                }
                _ => {}
            }
        }
    }

    /// Advances the reliable-stream send cursor strictly after `try_send` succeeds on `ReliableFallback`.
    pub fn mark_reliable_sent(&mut self, frame: BeforeFrame) {
        if self.last_sent_reliable.is_none_or(|cur| frame > cur) {
            self.last_sent_reliable = Some(frame);
        }
    }

    /// Returns whether `frame` has already been acknowledged by this peer.
    #[must_use]
    pub const fn is_acked(&self, floor_frame: BeforeFrame, frame: BeforeFrame) -> bool {
        if frame.get() < floor_frame.get() {
            return true;
        }
        let base = match self.contiguous_through {
            Some(c) => {
                if frame.get() <= c.get() {
                    return true;
                }
                c.get().saturating_add(1)
            }
            None => floor_frame.get(),
        };
        let offset = frame.get().saturating_sub(base);
        if offset >= 64 {
            return false;
        }
        ((self.selective_bitmap >> offset) & 1) != 0
    }
}

/// Wire framing and redundancy parameters for [`pack_adaptive_input_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputBundleLimits {
    /// Desired redundancy frames on datagram transports (auto-clamped to `1` on `ReliableFallback`).
    pub desired_redundancy: u8,
    /// Active dynamic `PayloadLimits::max_unreliable_payload`.
    pub max_payload_bytes: usize,
    /// Encoded size of one input frame in bytes.
    pub per_frame_bytes: usize,
    /// Fixed datagram header overhead in bytes.
    pub header_bytes: usize,
}

/// MTU-adaptive Mode A input bundle packer prioritizing oldest missing gaps + newest live frame.
///
/// Automatically respects `TransportCapabilities::effective_input_redundancy`: on `ReliableFallback`
/// (`wss://`), emits strictly frames strictly greater than `peer_ack.last_sent_reliable` (`1` frame
/// per send) so reliable TCP never suffers stop-and-wait stalls or duplicate retransmissions.
#[must_use]
pub fn pack_adaptive_input_bundle<I: Clone>(
    local_history: &BTreeMap<BeforeFrame, I>,
    floor_frame: BeforeFrame,
    peer_ack: &PeerInputAckState,
    capabilities: &TransportCapabilities,
    limits: InputBundleLimits,
) -> Vec<(BeforeFrame, I)> {
    if local_history.is_empty()
        || limits.per_frame_bytes == 0
        || limits.max_payload_bytes < limits.header_bytes + limits.per_frame_bytes
    {
        return Vec::new();
    }
    let mtu_cap = (limits.max_payload_bytes - limits.header_bytes) / limits.per_frame_bytes;
    let eff_redundancy =
        usize::from(capabilities.effective_input_redundancy(limits.desired_redundancy));
    let is_reliable_fallback = matches!(
        capabilities.unreliable,
        UnreliableCapability::ReliableFallback
    );
    let budget = if is_reliable_fallback {
        1.min(mtu_cap)
    } else {
        mtu_cap.min(eff_redundancy.max(2))
    };
    if budget == 0 {
        return Vec::new();
    }

    if is_reliable_fallback {
        // TCP/WebSocket is already reliable & ordered: emit strictly the next unsent frame
        // (`> last_sent_reliable`) without re-sending in-flight frames awaiting `InputAck`.
        for (&frame, input) in local_history {
            if frame < floor_frame {
                continue;
            }
            if peer_ack.last_sent_reliable.is_none_or(|sent| frame > sent)
                && !peer_ack.is_acked(floor_frame, frame)
            {
                return vec![(frame, input.clone())];
            }
        }
        return Vec::new();
    }

    let mut unacked: Vec<(BeforeFrame, I)> = Vec::new();
    for (&frame, input) in local_history {
        if !peer_ack.is_acked(floor_frame, frame) {
            unacked.push((frame, input.clone()));
        }
    }

    if unacked.is_empty() {
        return local_history
            .iter()
            .next_back()
            .map(|(&f, v)| vec![(f, v.clone())])
            .unwrap_or_default();
    }

    let mut out = Vec::with_capacity(budget);
    if let Some(oldest) = unacked.first() {
        out.push(oldest.clone());
    }
    if budget >= 2
        && let Some(newest) = unacked.last()
        && out.first().is_none_or(|(f, _)| *f != newest.0)
    {
        out.push(newest.clone());
    }
    for item in unacked.into_iter().skip(1) {
        if out.len() >= budget {
            break;
        }
        if !out.iter().any(|(f, _)| *f == item.0) {
            out.push(item);
        }
    }
    out.sort_by_key(|(f, _)| *f);
    out
}

/// Transactional side-effect deduplication queue safe against mid-rollback aborts and bounded
/// against unbounded `delivered` memory growth (ADR-0004).
#[derive(Debug, Clone)]
pub struct ConfirmedEffectQueue<E> {
    delivered_through: Option<CompletedTick>,
    delivered_boundary: BTreeSet<EffectId>,
    pending: BTreeMap<EffectId, E>,
    staged: Vec<(EffectId, E)>,
}

impl<E> Default for ConfirmedEffectQueue<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> ConfirmedEffectQueue<E> {
    /// Creates an empty effect queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            delivered_through: None,
            delivered_boundary: BTreeSet::new(),
            pending: BTreeMap::new(),
            staged: Vec::new(),
        }
    }

    fn is_already_delivered(&self, id: EffectId) -> bool {
        if let Some(through) = self.delivered_through {
            if id.frame.get() < through.get() {
                return true;
            }
            if id.frame.get() == through.get() {
                return self.delivered_boundary.contains(&id);
            }
        }
        false
    }

    /// Records a speculative effect during live advance (deduplicated against delivered watermark).
    pub fn emit_live(&mut self, id: EffectId, effect: E) {
        if !self.is_already_delivered(id) {
            self.pending.insert(id, effect);
        }
    }

    /// Stages an effect emitted during a transactional rollback replay without mutating `pending`.
    pub fn stage_replay(&mut self, id: EffectId, effect: E) {
        self.staged.push((id, effect));
    }

    /// Atomically replaces the pending suffix `[restore_frame..]` with staged replay effects.
    pub fn commit_staged(&mut self, restore_frame: BeforeFrame) {
        self.pending.retain(|id, _| id.frame < restore_frame);
        let staged = core::mem::take(&mut self.staged);
        for (id, eff) in staged {
            if !self.is_already_delivered(id) {
                self.pending.insert(id, eff);
            }
        }
    }

    /// Discards staged replay effects on abort, preserving pre-plan `pending` and delivered watermark.
    pub fn discard_staged(&mut self) {
        self.staged.clear();
    }

    /// Drains all confirmed effects whose `frame <= committed`, advancing the watermark and keeping
    /// delivered tracking bounded strictly to the current `committed` tick boundary.
    pub fn drain_confirmed(&mut self, committed: CompletedTick) -> Vec<(EffectId, E)> {
        if self.delivered_through.is_none_or(|cur| committed > cur) {
            self.delivered_through = Some(committed);
            self.delivered_boundary
                .retain(|id| id.frame.get() == committed.get());
        }
        let mut ready = Vec::new();
        let mut keep = BTreeMap::new();
        let pending = core::mem::take(&mut self.pending);
        for (id, eff) in pending {
            if id.frame.get() <= committed.get() {
                if id.frame.get() == committed.get() {
                    if self.delivered_boundary.insert(id) {
                        ready.push((id, eff));
                    }
                } else {
                    ready.push((id, eff));
                }
            } else {
                keep.insert(id, eff);
            }
        }
        self.pending = keep;
        ready
    }

    /// Number of unconfirmed pending effects.
    #[inline]
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Number of delivered IDs retained at the current committed watermark boundary (always bounded).
    #[inline]
    #[must_use]
    pub fn delivered_boundary_len(&self) -> usize {
        self.delivered_boundary.len()
    }

    /// Resets pending, staged, and delivered queues (e.g. on a brand-new checkpoint epoch hard reset).
    pub fn reset_all(&mut self) {
        self.delivered_through = None;
        self.delivered_boundary.clear();
        self.pending.clear();
        self.staged.clear();
    }

    /// Discards unconfirmed pending/staged effects while advancing or preserving the delivered
    /// watermark across a forward same-epoch checkpoint catch-up so already-delivered irreversible
    /// side effects are never re-emitted.
    pub fn advance_watermark_reset_pending(&mut self, through: Option<CompletedTick>) {
        self.pending.clear();
        self.staged.clear();
        if let Some(t) = through
            && self.delivered_through.is_none_or(|cur| t > cur)
        {
            self.delivered_through = Some(t);
            self.delivered_boundary
                .retain(|id| id.frame.get() == t.get());
        }
    }
}

/// Fortress-style deterministic freeze-boundary token isolating checksum epochs across checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChecksumBasis {
    /// Deterministic wrapping 64-bit basis token.
    pub token: u64,
    /// Boundary frame where this basis became active.
    pub origin_frame: BeforeFrame,
}

impl Default for ChecksumBasis {
    fn default() -> Self {
        Self::new(0, BeforeFrame::ZERO)
    }
}

impl ChecksumBasis {
    /// Creates an initial basis from a match seed and starting frame.
    #[must_use]
    pub fn new(match_seed: u64, origin_frame: BeforeFrame) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"reelback.checksum_basis.v1");
        hasher.update(&match_seed.to_le_bytes());
        hasher.update(&origin_frame.get().to_le_bytes());
        let hash = hasher.finalize();
        let bytes = hash.as_bytes();
        let token = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        Self {
            token,
            origin_frame,
        }
    }

    /// Rotates the basis deterministically when installing a portable checkpoint digest.
    #[must_use]
    pub fn rotate(&self, new_origin: BeforeFrame, checkpoint_digest: &[u8; 32]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"reelback.checksum_basis.rotate.v1");
        hasher.update(&self.token.to_le_bytes());
        hasher.update(&new_origin.get().to_le_bytes());
        hasher.update(checkpoint_digest);
        let hash = hasher.finalize();
        let bytes = hash.as_bytes();
        let token = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        Self {
            token,
            origin_frame: new_origin,
        }
    }
}

/// One settled confirmed tick digest entry in [`SettledPrefixLog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledPrefixEntry {
    /// Confirmed completed tick.
    pub tick: CompletedTick,
    /// Per-tick 256-bit state digest.
    pub state_digest: [u8; 32],
    /// Cumulative BLAKE3 prefix hash across all settled ticks in this basis epoch.
    pub cumulative_prefix: [u8; 32],
    /// Active [`ChecksumBasis`] token at `tick`.
    pub basis_token: u64,
}

/// Bounded log of cumulative BLAKE3 prefixes computed strictly on settled confirmed ticks (ADR-0004).
#[derive(Debug, Clone)]
pub struct SettledPrefixLog {
    capacity: usize,
    entries: Vec<SettledPrefixEntry>,
    origin_prefix: [u8; 32],
    running_prefix: [u8; 32],
}

impl SettledPrefixLog {
    /// Creates an empty settled prefix log retaining up to `capacity` recent settled ticks.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            entries: Vec::new(),
            origin_prefix: [0u8; 32],
            running_prefix: [0u8; 32],
        }
    }

    /// Appends one newly settled confirmed tick. Non-monotonic ticks are ignored.
    pub fn record_settled(
        &mut self,
        tick: CompletedTick,
        state_digest: [u8; 32],
        basis_token: u64,
    ) -> Option<SettledPrefixEntry> {
        if let Some(last) = self.entries.last()
            && tick <= last.tick
        {
            return None;
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"reelback.settled_prefix.v1");
        hasher.update(&self.running_prefix);
        hasher.update(&basis_token.to_le_bytes());
        hasher.update(&tick.get().to_le_bytes());
        hasher.update(&state_digest);
        let cumulative_prefix = *hasher.finalize().as_bytes();
        self.running_prefix = cumulative_prefix;

        let entry = SettledPrefixEntry {
            tick,
            state_digest,
            cumulative_prefix,
            basis_token,
        };
        if self.entries.len() >= self.capacity {
            self.entries.remove(0);
        }
        self.entries.push(entry);
        Some(entry)
    }

    /// Looks up a settled entry by `tick` via binary search.
    #[must_use]
    pub fn get(&self, tick: CompletedTick) -> Option<&SettledPrefixEntry> {
        let idx = self.entries.binary_search_by_key(&tick, |e| e.tick).ok()?;
        self.entries.get(idx)
    }

    /// Latest recorded settled entry.
    #[must_use]
    pub fn latest(&self) -> Option<&SettledPrefixEntry> {
        self.entries.last()
    }

    /// Binary-searches remote `(tick, cumulative_prefix)` pairs matching `expected_basis` to locate
    /// the earliest tick where local and remote cumulative prefixes disagree.
    ///
    /// Sorts overlapping ticks defensively so unsorted wire inputs never break bisection.
    #[must_use]
    pub fn locate_first_divergence(
        &self,
        expected_basis: u64,
        remote_prefixes: &[(CompletedTick, [u8; 32])],
    ) -> Option<CompletedTick> {
        let mut common: Vec<(CompletedTick, bool)> = Vec::new();
        for &(tick, remote_prefix) in remote_prefixes {
            if let Some(local) = self.get(tick)
                && local.basis_token == expected_basis
            {
                common.push((tick, local.cumulative_prefix == remote_prefix));
            }
        }
        if common.is_empty() {
            return None;
        }
        common.sort_by_key(|(tick, _)| *tick);
        common.dedup_by_key(|(tick, _)| *tick);

        let mut lo = 0usize;
        let mut hi = common.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if common.get(mid).is_some_and(|(_, eq)| *eq) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        common.get(lo).map(|(tick, _)| *tick)
    }

    /// Returns the latest cumulative running prefix.
    #[inline]
    #[must_use]
    pub const fn running_prefix(&self) -> [u8; 32] {
        self.running_prefix
    }

    /// Returns the cumulative running prefix immediately prior to `frame` (`frame - 1`),
    /// preserving the epoch's anchored `origin_prefix` when `frame == floor_frame`.
    #[must_use]
    pub fn running_prefix_before(&self, frame: BeforeFrame, floor_frame: BeforeFrame) -> [u8; 32] {
        if frame == floor_frame {
            return self.origin_prefix;
        }
        let Some(prev) = frame.checked_sub(1) else {
            return self.origin_prefix;
        };
        self.get(prev.after_step())
            .map_or(self.origin_prefix, |e| e.cumulative_prefix)
    }

    /// Resets the log to a fresh prefix anchor (e.g. `[0u8; 32]` or an exported [`CheckpointAnchor`]).
    pub fn reset_with_prefix(&mut self, prefix: [u8; 32]) {
        self.entries.clear();
        self.origin_prefix = prefix;
        self.running_prefix = prefix;
    }

    /// Resets the log when switching to a fresh checkpoint basis.
    pub fn reset(&mut self) {
        self.reset_with_prefix([0u8; 32]);
    }
}

/// Configuration for [`RollbackSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackConfig {
    /// Correctness mode contract (`DeterministicRollback` or `AuthoritativeState`; Mode C planned M3+).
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
    /// Deterministic seed initializing [`ChecksumBasis`].
    pub match_seed: u64,
    /// Action taken upon confirmed desync.
    pub desync_policy: DesyncPolicy,
}

impl RollbackConfig {
    /// Validates invariants required before constructing a session.
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        if matches!(self.mode, SessionMode::SharedRelayAuthority) {
            return Err(SessionConfigError::UnsupportedMode(self.mode));
        }
        if self.player_count == 0 {
            return Err(SessionConfigError::ZeroPlayers);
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
        let min_input = usize::from(self.max_prediction) + usize::from(self.max_input_delay) + 1;
        if self.input_capacity < min_input {
            return Err(SessionConfigError::InsufficientInputCapacity);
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
        /// Completed tick digest computed after stepping.
        digest: [u8; 32],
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
    speculative_digests: BTreeMap<CompletedTick, [u8; 32]>,
    first_incorrect_frame: Option<BeforeFrame>,
    required_mode_b_scopes: BTreeSet<ScopeId>,
    scope_materialized: BTreeMap<ScopeId, CompletedTick>,
    scope_reconciled: BTreeMap<ScopeId, CompletedTick>,
    frontier: VerificationFrontier,
    basis: ChecksumBasis,
    settled_log: SettledPrefixLog,
    effects: ConfirmedEffectQueue<E>,
    total_replay_steps: u64,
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
            speculative_digests: BTreeMap::new(),
            first_incorrect_frame: None,
            required_mode_b_scopes,
            scope_materialized: BTreeMap::new(),
            scope_reconciled: BTreeMap::new(),
            frontier: VerificationFrontier::default(),
            basis: ChecksumBasis::new(config.match_seed, BeforeFrame::ZERO),
            settled_log: SettledPrefixLog::new(config.settled_log_capacity),
            effects: ConfirmedEffectQueue::new(),
            total_replay_steps: 0,
            config,
        })
    }

    /// Captures the host's initial state transactionally, seeds initial delay frames with
    /// `default_input`, and transitions to [`SessionStatus::Running`].
    ///
    /// Stages `backend.capture` BEFORE clearing any prior ring/metadata so a capture error leaves
    /// existing session state intact.
    pub fn initialize_from_host<B>(&mut self, backend: &mut B) -> Result<BeforeFrame, B::Error>
    where
        B: RollbackBackend<Snapshot = S, Input = I>,
    {
        let start = backend.tick()?;
        let mut staged: Option<S> = None;
        if let Err(err) = backend.capture(&mut staged) {
            backend.recycle_slot(&mut staged);
            return Err(err);
        }
        self.ring.clear(backend);
        backend.recycle_slot(&mut self.rescue_slot);
        self.reset_metadata_to(
            start,
            ChecksumBasis::new(self.config.match_seed, start),
            [0u8; 32],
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

    /// Local player's sent input history for [`pack_adaptive_input_bundle`].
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

    fn effective_mode_b_reconciled(&self) -> Option<CompletedTick> {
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
        if self
            .frontier
            .committed
            .is_some_and(|c| frame.get() <= c.get())
        {
            return false;
        }
        let Some(q) = self.queues.get_mut(player) else {
            return false;
        };
        let mispredicted = matches!(
            q.insert_confirmed(frame, input),
            InsertInputOutcome::Inserted { mispredicted: true }
        );
        if mispredicted {
            self.mark_incorrect(frame);
        }
        if self.config.mode == SessionMode::DeterministicRollback
            && let Some(all_conf) = self.all_players_confirmed_through()
        {
            self.frontier.mark_received(all_conf.after_step());
            self.frontier.mark_materialized(all_conf.after_step());
        }
        mispredicted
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

        let Some(first_bad) = self.pending_rollback_frame() else {
            self.effects.discard_staged();
            self.try_advance_committed();
            self.refresh_waiting_status();
            return Ok(ReconcileOutcome::UpToDate {
                committed: self.frontier.committed,
            });
        };

        // INV-06 fail-closed: restore_frame MUST satisfy `restore_frame <= first_bad` and exist in ring.
        let restore_frame = first_bad;
        if !self.ring.contains(restore_frame) {
            self.effects.discard_staged();
            self.status = SessionStatus::Resynchronizing;
            return Err(RollbackAbort::clean(
                RollbackAbortReason::SnapshotUnreachable {
                    required: restore_frame,
                },
            ));
        }

        // Pre-validate complete input coverage before mutating host world.
        let steps = self.current_frame.get().saturating_sub(restore_frame.get());
        let mut staged_inputs: Vec<Vec<I>> = Vec::with_capacity(steps as usize);
        let mut staged_preds: Vec<(usize, BeforeFrame, Option<I>)> =
            Vec::with_capacity((steps as usize) * self.config.player_count);
        for offset in 0..steps {
            let f = BeforeFrame(restore_frame.get() + offset);
            let mut row = Vec::with_capacity(self.config.player_count);
            for p in 0..self.config.player_count {
                let Some(q) = self.queues.get(p) else {
                    self.effects.discard_staged();
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::MissingInputCoverage { frame: f },
                    ));
                };
                match q.peek_for_sim(p, f, predictor, &self.default_input) {
                    Ok((inp, pred_opt)) => {
                        row.push(inp);
                        staged_preds.push((p, f, pred_opt));
                    }
                    Err(_) => {
                        self.effects.discard_staged();
                        self.status = SessionStatus::Resynchronizing;
                        return Err(RollbackAbort::clean(
                            RollbackAbortReason::MissingInputCoverage { frame: f },
                        ));
                    }
                }
            }
            staged_inputs.push(row);
        }

        // Step 1: Capture off-ring `pre_plan_rescue` BEFORE mutating the host world.
        if let Err(err) = backend.capture(&mut self.rescue_slot) {
            backend.recycle_slot(&mut self.rescue_slot);
            self.effects.discard_staged();
            telemetry.on_event(TelemetryEvent::RollbackAborted { rescued: true });
            return Err(RollbackAbort::clean(RollbackAbortReason::Backend(err)));
        }

        // Step 2: Restore historical anchor `restore_frame`.
        let restore_res = match self.ring.get(restore_frame) {
            Some((snap, _)) => backend.restore(snap),
            None => {
                backend.recycle_slot(&mut self.rescue_slot);
                self.effects.discard_staged();
                self.status = SessionStatus::Resynchronizing;
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::SnapshotUnreachable {
                        required: restore_frame,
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

        // Step 3: Stage replay captures and digests across `[restore_frame .. current_frame)`.
        let mut staged_snaps: Vec<(BeforeFrame, Option<S>)> = Vec::with_capacity(steps as usize);
        let mut staged_digests: Vec<(CompletedTick, [u8; 32])> = Vec::with_capacity(steps as usize);

        for (offset, row) in staged_inputs.iter().enumerate() {
            let f = BeforeFrame(restore_frame.get() + offset as u64);
            if offset > 0 {
                let mut slot: Option<S> = None;
                if let Err(err) = backend.capture(&mut slot) {
                    backend.recycle_slot(&mut slot);
                    return Err(self.abort_with_rescue(
                        backend,
                        telemetry,
                        RollbackAbortReason::Backend(err),
                        staged_snaps,
                    ));
                }
                staged_snaps.push((f, slot));
            }

            if let Err(err) = backend.step(f, row) {
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::Backend(err),
                    staged_snaps,
                ));
            }

            let digest = match backend.state_digest() {
                Ok(d) => d,
                Err(err) => {
                    return Err(self.abort_with_rescue(
                        backend,
                        telemetry,
                        RollbackAbortReason::Backend(err),
                        staged_snaps,
                    ));
                }
            };
            staged_digests.push((f.after_step(), digest));
        }

        match backend.tick() {
            Ok(end_tick) if end_tick == self.current_frame => {}
            Ok(actual) => {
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
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::Backend(err),
                    staged_snaps,
                ));
            }
        }

        // Step 4: Atomic infallible commit of snapshots, prediction ledger, digests, effects, and frontier.
        for (f, snap) in staged_snaps {
            self.ring.install_committed(backend, f, snap);
        }
        backend.recycle_slot(&mut self.rescue_slot);
        for (p, f, pred_opt) in staged_preds {
            if let Some(q) = self.queues.get_mut(p) {
                q.apply_prediction_record(f, pred_opt);
            }
        }
        for (tick, digest) in staged_digests {
            self.speculative_digests.insert(tick, digest);
        }
        self.effects.commit_staged(restore_frame);
        self.first_incorrect_frame = None;
        self.total_replay_steps = self.total_replay_steps.saturating_add(steps);

        // Mode B branch safety: rollback replay re-stepped `[restore_frame .. current_frame)` from
        // inputs alone, overwriting any un-committed authoritative reconciliations applied to the
        // old branch. Clamp `scope_reconciled` strictly behind `restore_frame` so affected scopes
        // MUST re-apply authoritative reconciliation on the new branch before committing!
        if self.config.mode == SessionMode::AuthoritativeState {
            let prev_safe = restore_frame
                .checked_sub(1)
                .filter(|&p| p >= self.floor_frame)
                .map(BeforeFrame::after_step);
            let mut updated = BTreeMap::new();
            for (&scope, &tick) in &self.scope_reconciled {
                if tick.get() < restore_frame.get() {
                    updated.insert(scope, tick);
                } else if let Some(safe_t) = prev_safe {
                    updated.insert(scope, safe_t);
                }
            }
            self.scope_reconciled = updated;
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
        if !matches!(
            self.status,
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                self.status,
            )));
        }

        let replayed_steps = match self.execute_reconcile(backend, predictor, telemetry)? {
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

        // Pre-resolve inputs WITHOUT mutating `predicted_used` before commit.
        let mut frame_inputs = Vec::with_capacity(self.config.player_count);
        let mut staged_preds: Vec<(usize, BeforeFrame, Option<I>)> =
            Vec::with_capacity(self.config.player_count);
        for p in 0..self.config.player_count {
            let Some(q) = self.queues.get(p) else {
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
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::MissingInputCoverage { frame },
                    ));
                }
            }
        }

        // Capture pre-step snapshot into off-ring rescue slot before mutating host.
        if let Err(err) = backend.capture(&mut self.rescue_slot) {
            backend.recycle_slot(&mut self.rescue_slot);
            return Err(RollbackAbort::clean(RollbackAbortReason::Backend(err)));
        }

        if let Err(err) = backend.step(frame, &frame_inputs) {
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
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::Backend(err),
                    Vec::new(),
                ));
            }
        }

        let digest = match backend.state_digest() {
            Ok(d) => d,
            Err(err) => {
                return Err(self.abort_with_rescue(
                    backend,
                    telemetry,
                    RollbackAbortReason::Backend(err),
                    Vec::new(),
                ));
            }
        };

        // Atomic commit: install pre-step snapshot, publish predictions, advance frame & frontiers.
        let pre_step = self.rescue_slot.take();
        self.ring.install_committed(backend, frame, pre_step);
        for (p, f, pred_opt) in staged_preds {
            if let Some(q) = self.queues.get_mut(p) {
                q.apply_prediction_record(f, pred_opt);
            }
        }
        self.speculative_digests.insert(frame.after_step(), digest);
        self.current_frame = next_frame;
        self.try_advance_committed();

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
        DigestVerifyOutcome::Diverged(report)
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
        out.clear();
        out.extend_from_slice(&staged);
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
            out.clear();
            out.extend_from_slice(&staged);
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
                out.clear();
                out.extend_from_slice(&staged);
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
    /// - Rejects [`SessionStatus::Closed`] pre-mutation.
    /// - Captures off-ring `pre_plan_rescue` across all non-`Poisoned` statuses (`Synchronizing`,
    ///   `Resynchronizing`, `Running`, `WaitingForInputs`, `Halted`) so malformed packets,
    ///   incomplete `BridgeInputs`, or same-epoch `StaleCheckpointRewind` restore the host world
    ///   atomically and verify `backend.tick() == pre_tick` without poisoning, while any failed
    ///   rescue fails closed into `Poisoned` + `WorldMutated`.
    /// - Preserves delivered side-effect watermarks across forward same-epoch catch-ups.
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
        if self.status == SessionStatus::Closed {
            return Err(RollbackAbort::clean(RollbackAbortReason::InvalidStatus(
                SessionStatus::Closed,
            )));
        }

        // Pre-validate BridgeInputs internal consistency before mutating backend.
        if let CheckpointDelayPolicy::BridgeInputs(bridge) = delay_policy {
            if self.input_delay > 0 && bridge.is_empty() {
                return Err(RollbackAbort::clean(
                    RollbackAbortReason::InvalidBridgeInputs,
                ));
            }
            let mut seen: BTreeMap<BeforeFrame, &I> = BTreeMap::new();
            for &(f, ref inp) in bridge {
                if let Some(&prev) = seen.get(&f)
                    && prev != inp
                {
                    return Err(RollbackAbort::clean(
                        RollbackAbortReason::InvalidBridgeInputs,
                    ));
                }
                seen.insert(f, inp);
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

        // Reject rewinding past `committed` within the SAME checksum epoch so irreversible
        // commits and delivered side-effects can never be silently undone!
        if let Some(anchor) = shared_anchor
            && anchor.basis == self.basis
            && let Some(committed) = self.frontier.committed
            && checkpoint_frame.get() <= committed.get()
        {
            return Err(self.abort_with_rescue_to_tick(
                backend,
                telemetry,
                pre_tick,
                RollbackAbortReason::StaleCheckpointRewind {
                    committed,
                    checkpoint_frame,
                },
                Vec::new(),
            ));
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

        // Validate BridgeInputs against exact `checkpoint_frame` horizon BEFORE wiping `self.ring`.
        let mut validated_bridge: BTreeMap<BeforeFrame, I> = BTreeMap::new();
        if let CheckpointDelayPolicy::BridgeInputs(bridge) = delay_policy {
            let Some(delay_end) = checkpoint_frame.checked_add(u64::from(self.input_delay)) else {
                backend.recycle_slot(&mut staged_ckpt);
                return Err(self.abort_with_rescue_to_tick(
                    backend,
                    telemetry,
                    pre_tick,
                    RollbackAbortReason::FrameOverflow,
                    Vec::new(),
                ));
            };
            let max_future_window = (self.config.input_capacity.max(1) as u64)
                .saturating_mul(2)
                .max(16);
            let max_allowed = checkpoint_frame.get().saturating_add(max_future_window);
            let mut valid = true;
            for &(f, ref inp) in bridge {
                if f < checkpoint_frame || f.get() >= max_allowed {
                    valid = false;
                    break;
                }
                validated_bridge.insert(f, inp.clone());
            }
            if valid {
                for raw in checkpoint_frame.get()..delay_end.get() {
                    if !validated_bridge.contains_key(&BeforeFrame(raw)) {
                        valid = false;
                        break;
                    }
                }
            }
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
        }

        // Atomic infallible commit: clear old ring, install checkpoint snapshot, apply delay policy.
        self.ring.clear(backend);
        backend.recycle_slot(&mut self.rescue_slot);
        self.ring
            .install_committed(backend, checkpoint_frame, staged_ckpt);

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
        self.reset_metadata_with_effect_policy(
            checkpoint_frame,
            next_basis,
            next_prefix,
            same_epoch,
        );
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

    fn reset_metadata_to(
        &mut self,
        start: BeforeFrame,
        basis: ChecksumBasis,
        running_prefix: [u8; 32],
    ) {
        self.reset_metadata_with_effect_policy(start, basis, running_prefix, false);
    }

    fn reset_metadata_with_effect_policy(
        &mut self,
        start: BeforeFrame,
        basis: ChecksumBasis,
        running_prefix: [u8; 32],
        preserve_same_epoch_effects: bool,
    ) {
        self.current_frame = start;
        self.floor_frame = start;
        for q in &mut self.queues {
            q.reset(start);
        }
        self.local_sent_history.clear();
        self.speculative_digests.clear();
        self.first_incorrect_frame = None;
        self.scope_materialized.clear();
        self.scope_reconciled.clear();
        self.frontier = VerificationFrontier::default();
        self.basis = basis;
        self.settled_log.reset_with_prefix(running_prefix);
        if preserve_same_epoch_effects {
            let through = start.checked_sub(1).map(BeforeFrame::after_step);
            self.effects.advance_watermark_reset_pending(through);
        } else {
            self.effects.reset_all();
        }
    }

    fn seed_local_delay_window(&mut self, start: BeforeFrame) {
        for offset in 0..u64::from(self.input_delay) {
            if let Some(f) = start.checked_add(offset) {
                if let Some(q) = self.queues.get_mut(self.config.local_player) {
                    let _ = q.insert_confirmed(f, self.default_input.clone());
                }
                self.local_sent_history
                    .insert(f, self.default_input.clone());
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
            let Some(&digest) = self.speculative_digests.get(&tick) else {
                break;
            };
            if self.config.mode == SessionMode::DeterministicRollback {
                self.frontier.mark_materialized(tick);
                self.frontier.mark_reconciled(tick);
            }
            if self.frontier.mark_committed(tick) {
                self.settled_log
                    .record_settled(tick, digest, self.basis.token);
            }
        }

        // Safely prune speculative digests and committed input history strictly behind `committed + 1`.
        if let Some(comm) = self.frontier.committed {
            let keep_tick = CompletedTick(comm.get().saturating_add(1));
            self.speculative_digests = self.speculative_digests.split_off(&keep_tick);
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

    fn trim_local_sent_history(&mut self) {
        let max_keep = self.config.input_capacity.saturating_mul(2).max(64);
        while self.local_sent_history.len() > max_keep {
            if let Some((&oldest, _)) = self.local_sent_history.iter().next() {
                self.local_sent_history.remove(&oldest);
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
