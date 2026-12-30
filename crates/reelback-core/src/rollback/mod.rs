//! Single-owner snapshot ring, atomic transactional rollback with off-ring rescue,
//! Mode A semantic `InputAck` gap-repair, Mode B cut-gated commit, and settled BLAKE3
//! prefix verification (ADR-0004).

mod input_queue;
mod prefix_log;
mod ring;
mod session;
mod spectator;
pub use spectator::{SpectatorAdvanceOutcome, SpectatorConfig, SpectatorError, SpectatorSession};

use alloc::vec::Vec;
use core::fmt;

use crate::diagnostics::{DesyncReport, StageDigestEntry};
use crate::identity::{EntityKey, PeerId, ScopeId};
use crate::timeline::{BeforeFrame, CompletedTick};

pub use input_queue::{InputPredictor, InputQueue, PredictionContext, RepeatLastInputPredictor};
pub use prefix_log::{
    AuthoritativeEffects, ChecksumBasis, ConfirmedEffectQueue, DEFAULT_ROLLUP_CAPACITY,
    DEFAULT_ROLLUP_STRIDE, DivergenceInterval, EffectSyncError, MAX_FORENSICS_STAGES,
    RollupDivergence, SettledPrefixEntry, SettledPrefixLog, SettledRollupCheckpoint,
    SpeculativeEffectEvent, SpeculativeEffectReconciler,
};
pub(crate) use ring::SnapshotRing;
pub use session::{
    AdvanceOutcome, AuthoritativeSession, DeterministicSession, ReconcileOutcome, RollbackConfig,
    SettledFrame,
};

/// Agreed input for a retired player's entire suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplacementInput<I> {
    /// Use the session default.
    DefaultInput,
    /// Repeat the confirmation immediately before retirement, or the default at origin.
    RepeatLast,
    /// Use an explicit host-agreed value.
    Fixed(I),
}
/// Membership of one deterministic input queue.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PlayerDisposition<I> {
    /// Connected or awaiting initial binding.
    #[default]
    Active,
    /// Preserve history and require confirmations during the reconnect grace period.
    Reconnecting,
    /// Irrevocable decision for this match, agreed by the hosts.
    Retired {
        /// First replaced input, inclusive.
        effective_frame: BeforeFrame,
        /// Deterministic suffix policy.
        replacement: ReplacementInput<I>,
    },
}
/// Agreed membership accompanying a portable checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMembership<I> {
    /// First frame after the settled prefix.
    pub frame: BeforeFrame,
    /// Matching checksum basis and prefix.
    pub anchor: CheckpointAnchor,
    /// Every player, in slot order.
    pub slots: Vec<MembershipSlot<I>>,
}
/// Coordinator decision and exact replacement for one slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipSlot<I> {
    /// Membership decision.
    pub disposition: PlayerDisposition<I>,
    /// Present only for resolved repeat policies.
    pub repeat_value: Option<I>,
}
/// Outcome of a coordinator retirement command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetireOutcome {
    /// Installed the replacement, scheduling replay if necessary.
    Retired,
    /// Idempotent retransmission of the same command.
    AlreadyRetired,
}
/// Invalid change to a deterministic remote slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayerDispositionError {
    /// Slot outside the match.
    InvalidPlayer,
    /// Local input ownership cannot be transferred.
    LocalPlayer,
    /// A different policy is already final.
    AlreadyRetired,
    /// Frame precedes the checkpoint or belongs to the committed prefix.
    Committed,
    /// Predecessor unavailable. Supply a fixed value or explicit default.
    MissingPredecessor,
    /// No runnable timeline.
    InvalidSession,
}
impl fmt::Display for PlayerDispositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "player disposition failed ({self:?})")
    }
}
impl core::error::Error for PlayerDispositionError {}

/// Cause of a requested checkpoint recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncReason {
    /// A confirmed digest diverged.
    Desync,
    /// The required rollback anchor has been evicted.
    SnapshotUnreachable,
    /// Required input history is unavailable.
    InputGap,
    /// A frozen input still exceeds the link budget after probing.
    MtuExceeded,
}
/// Lifecycle state of a [`DeterministicSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// Waiting for initial host snapshot or handshake readiness.
    Synchronizing,
    /// Healthy live simulation.
    Running,
    /// Prediction window reached capacity; host stepping paused while reconciliation remains active.
    WaitingForInputs,
    /// Historical anchor unreachable or desync recovery requested; awaiting [`PortableCheckpoint`].
    Resynchronizing(ResyncReason),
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
    /// Patch would rewrite committed history or skip pending corrections.
    InvalidAuthoritativeCut,
    /// The active branch already includes this uncommitted correction.
    DuplicateAuthoritativePatch {
        /// Corrected scope.
        scope: ScopeId,
        /// Corrected tick.
        tick: CompletedTick,
    },
    /// Checkpoint would make an unresolved retirement predecessor immutable.
    MissingPredecessor,
    /// Membership conflicts with the checkpoint, player layout or irrevocable decisions.
    InvalidMembership,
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
    /// Committed reconciliation preceding a failed forward step. Disposition describes that step.
    pub reconciled_before_abort: Option<ReconcileOutcome>,
    /// Underlying failure cause.
    pub reason: RollbackAbortReason<E>,
    /// Verified consistency disposition of the host world.
    pub disposition: AbortDisposition,
    /// Secondary rescue failure details populated whenever `disposition` is `WorldMutated`.
    pub rescue_failure: Option<RescueFailure<E>>,
}

impl<E> RollbackAbort<E> {
    #[inline]
    pub(crate) const fn clean(reason: RollbackAbortReason<E>) -> Self {
        Self {
            reason,
            reconciled_before_abort: None,
            disposition: AbortDisposition::CleanPreMutation,
            rescue_failure: None,
        }
    }

    #[inline]
    const fn rescued(reason: RollbackAbortReason<E>) -> Self {
        Self {
            reason,
            reconciled_before_abort: None,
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
            reconciled_before_abort: None,
            disposition: AbortDisposition::WorldMutated { live_tick },
            rescue_failure,
        }
    }
}

/// Configuration validation error when constructing a [`DeterministicSession`] or validating a preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionConfigError {
    /// `player_count` must be `>= 1`.
    ZeroPlayers,
    /// `local_player` must be `< player_count`.
    InvalidLocalPlayer,
    /// `snapshot_capacity` must be `>= max_prediction + 1`.
    InsufficientSnapshotCapacity,
    /// Mode B requires prediction before the first reconciliation.
    InvalidPredictionHorizon,
    /// `input_capacity` must be `>= max_prediction + max_input_delay + 1`.
    InsufficientInputCapacity,
    /// `initial_input_delay` exceeds `max_input_delay`.
    InvalidInitialDelay,
    /// Configured capacity or player count exceeded safe allocation bounds (`P2-16`).
    CapacityLimitExceeded,
    /// Cross-field preset constraint violated (AOI hysteresis, delay bounds, clock bounds, or thresholds).
    InvalidPresetConstraint,
}

impl fmt::Display for SessionConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroPlayers => f.write_str("player_count must be at least 1"),
            Self::InvalidLocalPlayer => f.write_str("local_player index out of bounds"),
            Self::InvalidPredictionHorizon => {
                f.write_str("AuthoritativeState requires max_prediction >= 1")
            }
            Self::InsufficientSnapshotCapacity => {
                f.write_str("snapshot_capacity must be >= max_prediction + 1")
            }
            Self::InsufficientInputCapacity => {
                f.write_str("input_capacity must be >= max_prediction + max_input_delay + 1")
            }
            Self::InvalidInitialDelay => f.write_str("initial_input_delay exceeds max_input_delay"),
            Self::CapacityLimitExceeded => {
                f.write_str("configured player_count or ring/queue capacity exceeds safe ceiling")
            }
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
impl core::fmt::Display for SubmitInputError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SubmitInputError ({self:?})")
    }
}
impl core::error::Error for SubmitInputError {}

/// Outcome of inserting a confirmed input into an [`InputQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertInputOutcome {
    /// Retired suffix is owned by the agreed replacement policy.
    IgnoredRetired,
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

/// An input cannot be retrieved or safely predicted in an [`InputQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingConfirmedInput {
    /// Frame outside retained history or the recordable prediction window.
    pub frame: BeforeFrame,
}

/// Either a single settled state or its cumulative history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestKind {
    /// Digest of a single completed step.
    PerTick([u8; 32]),
    /// Running BLAKE3 prefix through this step.
    CumulativePrefix([u8; 32]),
}
/// Remote peer digest payload submitted to [`DeterministicSession::verify_remote_digest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteDigestSample<'a> {
    /// Remote peer identifier.
    pub peer: PeerId,
    /// Settled completed tick being compared.
    pub tick: CompletedTick,
    /// Remote 256-bit state digest at `tick`.
    pub digest: DigestKind,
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
    /// Attach without a local delay line and source every input externally.
    JoinAsObserver,
    /// Retain the existing delay line on the same basis.
    NoLocalSeed,
}

/// Explicit outcome returned by [`DeterministicSession::verify_remote_digest`].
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

/// Transactional bracket delivered to [`crate::TelemetrySink::on_transaction_begin`] and
/// [`crate::TelemetrySink::on_transaction_aborted`].
///
/// Every `on_transaction_begin` fires strictly after pre-flight validation and pre-plan rescue
/// capture succeed (clean pre-mutation rejections never fire `begin` or `aborted`), and is paired
/// with **exactly one** [`crate::TelemetrySink::on_transaction_committed`] or
/// [`crate::TelemetrySink::on_transaction_aborted`] notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackTransaction {
    /// Restoring `restore_frame` (when `restore_frame < end_frame`) and replaying
    /// `[restore_frame, end_frame)` atomically, optionally applying a Mode B authoritative patch
    /// at `restore_frame`.
    Reconcile {
        /// Historical frame restored and first frame replayed.
        restore_frame: BeforeFrame,
        /// Exclusive live boundary targeted by replay.
        end_frame: BeforeFrame,
        /// True when a Mode B authoritative patch closure runs at `restore_frame`.
        has_authoritative_patch: bool,
    },
    /// Stepping one simulation frame forward (`frame -> frame + 1`).
    LiveAdvance {
        /// Pre-step frame being executed.
        frame: BeforeFrame,
        /// Simulation pass executed (`Live` for rollback sessions, `Replay` for [`SpectatorSession`]).
        pass: SimulationPass,
    },
    /// Decoding and validating a portable checkpoint to replace the live host world.
    CheckpointInstall,
    /// Temporarily restoring `target_frame` to serialize a portable checkpoint, then restoring
    /// the speculative live world back to `return_frame`.
    ///
    /// Hosts can distinguish temporary export restores from real simulation rollbacks so rollback
    /// generation counters and presentation smoothing are not disturbed.
    TemporaryCheckpointExport {
        /// Settled checkpoint boundary temporarily restored for serialization.
        target_frame: BeforeFrame,
        /// Speculative live boundary restored before returning.
        return_frame: BeforeFrame,
    },
}

/// Committed outcome delivered to [`crate::TelemetrySink::on_transaction_committed`] strictly after
/// every fallible operation in the transaction succeeded and `reelback-core` published its
/// snapshots, predictions, digests, and effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackCommit {
    /// Replay reconciliation committed `[restore_frame, end_frame)` (`replayed_steps` steps).
    Reconcile {
        /// Historical frame restored.
        restore_frame: BeforeFrame,
        /// Exclusive live boundary reached after replay.
        end_frame: BeforeFrame,
        /// Number of deterministic replay steps executed (`end_frame - restore_frame`).
        replayed_steps: u32,
        /// True when a Mode B authoritative patch was applied at `restore_frame`.
        has_authoritative_patch: bool,
        /// Updated committed irreversible frontier after publishing, if any.
        committed: Option<CompletedTick>,
    },
    /// Single-frame forward step committed (`stepped_frame -> stepped_frame + 1`).
    LiveAdvance {
        /// Pre-step frame just executed.
        stepped_frame: BeforeFrame,
        /// Simulation pass executed (`Live` for rollback sessions, `Replay` for [`SpectatorSession`]).
        pass: SimulationPass,
        /// Updated committed irreversible frontier after publishing, if any.
        committed: Option<CompletedTick>,
    },
    /// Portable checkpoint committed at `frame`.
    CheckpointInstalled {
        /// Post-install pre-step boundary.
        frame: BeforeFrame,
        /// Active [`ChecksumBasis`] after install (`None` for standalone [`SpectatorSession`]).
        basis: Option<ChecksumBasis>,
        /// True when the checkpoint stayed on the previous timeline epoch.
        same_timeline: bool,
    },
    /// Temporary restore/encode/restore completed and the live world is back at `return_frame`.
    TemporaryCheckpointExport {
        /// Settled checkpoint boundary serialized.
        target_frame: BeforeFrame,
        /// Speculative live boundary restored before returning.
        return_frame: BeforeFrame,
    },
}

/// Tier-2 Rollback simulation backend trait (ADR-0001, ADR-0004).
///
/// Intentionally omits `Default`, `Clone`, `Serialize`, and `Send + Sync` so deterministic
/// CoW physics engines (`baryx`), custom ECS worlds, and Wasm `!Send` hosts integrate with
/// zero-allocation snapshot reuse and explicit page-pool recycling.
///
/// Hosts whose `Snapshot` relies on pooled resources SHOULD call [`DeterministicSession::close`]
/// before dropping the session, and `Snapshot::drop` MUST remain leak-safe if dropped early.
pub trait RollbackBackend {
    /// Opaque local rollback checkpoint owned by `reelback-core`'s internal snapshot ring.
    type Snapshot;
    /// Effect emitted during live and replay steps. Pure hosts use ().
    type Effect;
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
    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[Self::Input],
        ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), Self::Error>;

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

impl ReconcileKinematics {
    /// Constructs a 2D planar reconciliation target (`z = 0`, yaw around `+Z`) deterministically
    /// without requiring `std` trigonometry.
    #[inline]
    #[must_use]
    pub fn from_2d(
        position: [f64; 2],
        angle_rad: f32,
        linear_velocity: [f32; 2],
        angular_velocity_rad_s: f32,
        authoritative_sleeping: bool,
    ) -> Self {
        let (sz, cw) = crate::math::sin_cos_f32(angle_rad * 0.5);
        Self {
            position: [position[0], position[1], 0.0],
            rotation: [0.0, 0.0, sz, cw],
            linear_velocity: [linear_velocity[0], linear_velocity[1], 0.0],
            angular_velocity: [0.0, 0.0, angular_velocity_rad_s],
            authoritative_sleeping,
        }
    }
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

/// Compares local and remote stage digests for a common step, matching by `(step_index, stage_id)`
/// across canonical stage ordinals `0..MAX_FORENSICS_STAGES` independent of slice ordering.
///
/// Returns the lowest `stage_id` where digests disagree, or where one side recorded that stage
/// for the common step while the other omitted it (or recorded conflicting duplicates).
#[must_use]
pub fn first_divergent_stage(
    local: &[StageDigestEntry],
    remote: &[StageDigestEntry],
) -> Option<u8> {
    let step = local.first()?.step_index;
    if local.iter().any(|e| e.step_index != step)
        || remote.is_empty()
        || remote.iter().any(|e| e.step_index != step)
    {
        return None;
    }
    let mut l_slots: [Option<[u8; 32]>; MAX_FORENSICS_STAGES] = [None; MAX_FORENSICS_STAGES];
    let mut r_slots: [Option<[u8; 32]>; MAX_FORENSICS_STAGES] = [None; MAX_FORENSICS_STAGES];
    let mut l_dup_conflict = 0u16;
    let mut r_dup_conflict = 0u16;
    for e in local {
        let idx = usize::from(e.stage_id);
        if let Some(slot) = l_slots.get_mut(idx) {
            if let Some(prev) = *slot
                && prev != e.digest
            {
                l_dup_conflict |= 1u16 << u32::from(e.stage_id);
            }
            *slot = Some(e.digest);
        }
    }
    for e in remote {
        let idx = usize::from(e.stage_id);
        if let Some(slot) = r_slots.get_mut(idx) {
            if let Some(prev) = *slot
                && prev != e.digest
            {
                r_dup_conflict |= 1u16 << u32::from(e.stage_id);
            }
            *slot = Some(e.digest);
        }
    }
    for stage_id in 0..MAX_FORENSICS_STAGES {
        let bit = 1u16 << (stage_id as u32);
        let l = l_slots.get(stage_id).copied().flatten();
        let r = r_slots.get(stage_id).copied().flatten();
        if (l_dup_conflict & bit) != (r_dup_conflict & bit) || l != r {
            return Some(stage_id as u8);
        }
    }
    None
}

/// Host initialization failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError<E = ()> {
    /// Terminal lifecycle state.
    InvalidStatus(SessionStatus),
    /// The backend reported a successful capture without filling the slot.
    MissingSnapshot,
    /// Capture or tick failure.
    Backend(E),
}
impl<E: fmt::Debug> fmt::Display for SessionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session initialization failed ({self:?})")
    }
}
impl<E: fmt::Debug> core::error::Error for SessionError<E> {}
impl core::error::Error for SessionConfigError {}
/// Reason a remote confirmation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteInputError {
    /// Session cannot accept input.
    InvalidStatus(SessionStatus),
    /// No queue for this player.
    InvalidPlayer,
    /// Frame is irreversible.
    Committed,
    /// Frame falls outside retained history or lookahead.
    OutOfWindow,
    /// A conflicting value was already confirmed.
    ConflictingDuplicate,
}
impl core::fmt::Display for RemoteInputError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RemoteInputError ({self:?})")
    }
}
impl core::error::Error for RemoteInputError {}

/// Digest policy for explicit Mode B confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthoritativeDigest {
    /// Host world is unchanged.
    Unchanged,
    /// Digest of the corrected world at this tick.
    Corrected([u8; 32]),
}
/// Commit-time handling of the corrected tick's effects.
pub enum EffectReconcile<'a, E> {
    /// Preserve predicted effects.
    Keep,
    /// Cancel all effects at the patched tick.
    ClearTick,
    /// Edit the patched tick after all fallible operations succeed.
    Custom(&'a mut dyn FnMut(&mut AuthoritativeEffects<'_, E>)),
}
/// Simulation phase observed by effectful hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimulationPass {
    /// New frame.
    Live,
    /// Recomputing historical frames.
    Replay,
}
/// Fixed-capacity per-step stage digest collector reused across simulation steps with zero heap
/// allocations on non-diagnosed hot paths.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StepStageBuffer {
    slots: [Option<StageDigestEntry>; MAX_FORENSICS_STAGES],
    count: usize,
}

impl StepStageBuffer {
    #[inline]
    pub(crate) fn clear(&mut self) {
        if self.count > 0 {
            self.slots = [None; MAX_FORENSICS_STAGES];
            self.count = 0;
        }
    }

    #[inline]
    pub(crate) const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub(crate) fn record(&mut self, entry: StageDigestEntry) -> bool {
        let Some(slot) = self.slots.get_mut(usize::from(entry.stage_id)) else {
            return false;
        };
        if slot.is_none() {
            self.count += 1;
        }
        *slot = Some(entry);
        true
    }

    pub(crate) fn drain_into(&mut self, out: &mut Vec<StageDigestEntry>) {
        out.clear();
        if self.count > 0 {
            if out.capacity() < self.count {
                out.reserve(self.count - out.capacity());
            }
            for slot in &mut self.slots {
                if let Some(entry) = slot.take() {
                    out.push(entry);
                }
            }
            self.count = 0;
        }
    }
}

/// Transactional per-step effect and optional per-stage digest collector passed to
/// [`RollbackBackend::step`].
pub struct StepContext<'a, E> {
    pass: SimulationPass,
    frame: BeforeFrame,
    effects: &'a mut ConfirmedEffectQueue<E>,
    stages: Option<&'a mut StepStageBuffer>,
}
impl<'a, E> StepContext<'a, E> {
    /// Construct a context for a standalone host step outside a rollback session.
    pub fn new(
        frame: BeforeFrame,
        pass: SimulationPass,
        effects: &'a mut ConfirmedEffectQueue<E>,
    ) -> Self {
        Self {
            frame,
            pass,
            effects,
            stages: None,
        }
    }

    pub(crate) fn with_stages(
        frame: BeforeFrame,
        pass: SimulationPass,
        effects: &'a mut ConfirmedEffectQueue<E>,
        stages: Option<&'a mut StepStageBuffer>,
    ) -> Self {
        Self {
            frame,
            pass,
            effects,
            stages,
        }
    }

    /// Current simulation pass (read-only so drivers cannot forge live/replay phase).
    #[inline]
    #[must_use]
    pub const fn pass(&self) -> SimulationPass {
        self.pass
    }

    /// Current pre-step frame (read-only so drivers cannot misattribute emitted effects).
    #[inline]
    #[must_use]
    pub const fn frame(&self) -> BeforeFrame {
        self.frame
    }

    /// Stages an effect until the plan succeeds.
    pub fn emit(&mut self, source: EntityKey, ordinal: u16, effect: E) {
        self.effects.stage_replay(
            crate::EffectId {
                frame: self.frame,
                source,
                ordinal,
            },
            effect,
        );
    }

    /// Returns `true` when the owning session will sample digests on this tick and is accepting
    /// per-stage digests via [`Self::record_stage_digest`] or [`Self::record_stage_entries`].
    ///
    /// Hosts can check this flag to skip expensive intermediate stage hashing on non-sampled ticks.
    #[inline]
    #[must_use]
    pub const fn wants_stage_digests(&self) -> bool {
        self.stages.is_some()
    }

    /// Records one deterministic pipeline stage digest (`stage_id < MAX_FORENSICS_STAGES`) for the
    /// current step.
    ///
    /// Returns `true` when accepted, or `false` when stage sampling is inactive for this tick or
    /// `stage_id >= MAX_FORENSICS_STAGES`. Duplicate `stage_id` writes within the same step keep
    /// the last value and are stored in canonical ascending `stage_id` order.
    #[inline]
    pub fn record_stage_digest(&mut self, stage_id: u8, digest: [u8; 32]) -> bool {
        let Some(buf) = self.stages.as_deref_mut() else {
            return false;
        };
        buf.record(StageDigestEntry {
            step_index: self.frame.get(),
            stage_id,
            digest,
        })
    }

    /// Records a batch of pre-built [`StageDigestEntry`] values (for adapters such as `BaryxHost`
    /// that forward engine determinism logs). No-op when stage sampling is inactive or `entries`
    /// is empty; entries with `step_index != self.frame().get()` or
    /// `stage_id >= MAX_FORENSICS_STAGES` are ignored so stale cached entries never overwrite
    /// current-step digests.
    #[inline]
    pub fn record_stage_entries(&mut self, entries: &[StageDigestEntry]) {
        if entries.is_empty() {
            return;
        }
        let Some(buf) = self.stages.as_deref_mut() else {
            return;
        };
        let expected = self.frame.get();
        for &entry in entries {
            if entry.step_index == expected {
                let _ = buf.record(entry);
            }
        }
    }
}
