//! Rollback, portable checkpoints and reconciliation shared by both local worlds.
use crate::engine::{BaryxDim, BodyType, Engine, ReconcileOutcome, ReconcilePolicy};
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use baryx_foundation::binary::BinaryLimits;
use baryx_foundation::{error::PhysicsError, id::BodyId};
use reelback_core::{
    AbortDisposition, BeforeFrame, CompletedTick, DeterminismDiagnostics, EntityKey,
    NonDestructiveOutcome, NonDestructiveReconcile, PortableCheckpoint, QuarantineTable,
    ReconcileKinematics, ReconcileThresholds, RollbackBackend, RollbackCommit, RollbackTransaction,
    StageDigestEntry, StepContext,
};
use verim::fp_guard::DeterministicFpGuard;

use crate::metadata::{
    Deadbands, Metadata, TxError, compose_state_digest, finish_reconcile, validate_bindings,
    verify_step_index, verim_parity_digest,
};
use crate::origin::{
    BaryxCapacityParity, BaryxError, DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES, EnvelopeEncodeInputs,
    MAX_RECYCLED_SNAPSHOT_POOL, OriginRegistry, decode_adapter_envelope, encode_adapter_envelope,
    next_host_id,
};

/// Gameplay state included in local snapshots and the deterministic state digest.
pub trait RollbackState {
    /// Complete local before-image.
    type Snapshot;
    /// Set to false only for stateless participants with no digest or snapshot data.
    const IS_STATEFUL: bool = true;
    /// Write a complete before-image, reusing existing storage. Stateful implementations
    /// must populate the slot on success. Failure invalidates the entire slot.
    fn capture_into(&self, slot: &mut Option<Self::Snapshot>) -> Result<(), BaryxError>;
    /// Restore a previously captured before-image or report failure to the session.
    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), BaryxError>;
    /// Return a deterministic digest covering all gameplay state.
    fn digest(&self) -> [u8; 32];
    /// Take reusable storage before a local snapshot is discarded.
    fn recycle_slot(&self, _slot: &mut Option<Self::Snapshot>) {}
}

/// Optional codec for the gameplay trailer in a portable checkpoint.
///
/// Both [`encode_portable`](Self::encode_portable) and [`decode_portable`](Self::decode_portable)
/// receive `&Dim::World` so world-owned controller handles (such as `baryx_vehicle`
/// `UserConstraintId` ordinals) can be serialized and atomically rebound against the freshly
/// decoded world inside the checkpoint transaction.
pub trait PortableState<Dim: BaryxDim>: RollbackState {
    /// Append the complete trailer for `world`.
    fn encode_portable(&self, world: &Dim::World, out: &mut Vec<u8>) -> Result<(), BaryxError>;
    /// Validate and restore the complete trailer against the freshly decoded `world`.
    ///
    /// Runs as the final fallible step inside the same composite transaction as `world.decode`;
    /// returning `Err` atomically rolls back both `world` and `self`.
    fn decode_portable(&mut self, world: &Dim::World, bytes: &[u8]) -> Result<(), BaryxError>;
}

/// Gameplay state that can rebase local coordinates alongside the world.
pub trait OriginShiftable<Delta>: RollbackState {
    /// Apply the displacement after a successful world shift.
    fn shift_origin(&mut self, delta: Delta) -> Result<(), BaryxError>;
}

impl RollbackState for () {
    type Snapshot = ();
    const IS_STATEFUL: bool = false;
    fn capture_into(&self, slot: &mut Option<()>) -> Result<(), BaryxError> {
        *slot = None;
        Ok(())
    }
    fn restore(&mut self, _: &()) -> Result<(), BaryxError> {
        Ok(())
    }
    fn digest(&self) -> [u8; 32] {
        [0; 32]
    }
}
impl<Dim: BaryxDim> PortableState<Dim> for () {
    fn encode_portable(&self, _: &Dim::World, _: &mut Vec<u8>) -> Result<(), BaryxError> {
        Ok(())
    }
    fn decode_portable(&mut self, _: &Dim::World, bytes: &[u8]) -> Result<(), BaryxError> {
        if bytes.is_empty() {
            Ok(())
        } else {
            Err(BaryxError::MalformedCheckpointFrame)
        }
    }
}
impl<Delta> OriginShiftable<Delta> for () {
    fn shift_origin(&mut self, _: Delta) -> Result<(), BaryxError> {
        Ok(())
    }
}

pub(crate) fn run_world_tx<Dim: BaryxDim, T, E: From<PhysicsError>>(
    world: &mut Dim::World,
    parity: Option<BaryxCapacityParity>,
    run: impl FnOnce(&mut Dim::World) -> Result<T, E>,
) -> Result<T, TxError<E>> {
    let result = world.transaction(|world| {
        let value = run(world).map_err(TxError::Op)?;
        // Reapply the local budget before publishing a replacement world. A failed
        // reservation must still be able to roll back the entire operation.
        world
            .reserve_rollback_capacity(parity)
            .map_err(|e| TxError::Op(e.into()))?;
        Ok(value)
    });
    // Ensure local rollback reservations remain active even if the transaction aborted.
    if result.is_err() {
        world
            .reserve_rollback_capacity(parity)
            .map_err(TxError::Rescue)?;
    }
    result
}

pub(crate) fn validate_kinematics(target: &ReconcileKinematics) -> Result<(), BaryxError> {
    if target.position.iter().all(|v| v.is_finite())
        && target
            .rotation
            .iter()
            .chain(&target.linear_velocity)
            .chain(&target.angular_velocity)
            .all(|v| v.is_finite())
    {
        Ok(())
    } else {
        Err(BaryxError::InvalidKinematics)
    }
}

fn capture_extra<E: RollbackState>(
    extra: &E,
    slot: &mut Option<E::Snapshot>,
) -> Result<(), BaryxError> {
    if E::IS_STATEFUL {
        extra.capture_into(slot)?;
        if slot.is_none() {
            return Err(BaryxError::InvalidExtraSnapshot);
        }
    }
    Ok(())
}

// Baryx owns the world's before-image and query publication. Rescue gameplay
// even if the engine failed to restore its own snapshot.
fn run_composite_tx<Dim: BaryxDim, E: RollbackState>(
    world: &mut Dim::World,
    parity: Option<BaryxCapacityParity>,
    extra: &mut E,
    run: impl FnOnce(&mut Dim::World, &mut E) -> Result<(), BaryxError>,
) -> Result<(), BaryxError> {
    let mut before = None;
    let result = capture_extra(extra, &mut before).and_then(|()| {
        let result = run_world_tx::<Dim, _, _>(world, parity, |world| run(world, extra));
        if result.is_err()
            && let Some(snapshot) = &before
        {
            extra
                .restore(snapshot)
                .map_err(|_| BaryxError::RollbackRescueFailed)?;
        }
        result.map_err(BaryxError::from)
    });
    if before.is_some() {
        extra.recycle_slot(&mut before);
    }
    result
}

/// Stateless tick logic. Keep mutable simulation state in the world or in E.
pub trait BaryxSimDriver<Dim: BaryxDim, E = ()> {
    /// Deterministic input for one player.
    type Input: Clone + PartialEq;
    /// Event staged for confirmation by the session.
    type Effect;
    /// Applies ordered player `inputs` and steps `world` forward by one fixed `dt` tick.
    ///
    /// Executed strictly inside [`DeterministicFpGuard::enter`]. Implementations MUST advance
    /// `world.step_index()` by strictly `+1` (`BaryxHost::step` returns
    /// [`BaryxError::StepIndexMismatch`] otherwise).
    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim, E>,
        frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
        ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), BaryxError>;

    /// Register the solver extension codecs needed by portable checkpoints.
    fn register_custom_constraints(
        &self,
        _extra: &E,
        _registry: &mut Dim::ConstraintRegistry,
    ) -> Result<(), PhysicsError> {
        Ok(())
    }

    /// Optional hook invoked when a rollback, live-advance, checkpoint-install, or temporary
    /// checkpoint-export transaction begins after pre-plan rescue capture succeeds.
    ///
    /// Receives read-only `&Dim::World` so side-channel audio/VFX/forensics state in `extra`
    /// cannot mutate physics state outside the deterministic step.
    ///
    /// **Snapshot discipline**: Side-channel fields mutated inside `on_transaction_*` /
    /// `on_frontier_committed` MUST be excluded from [`RollbackState::capture_into`],
    /// [`RollbackState::restore`], and [`RollbackState::digest`] so rollback or temporary export
    /// restores never overwrite hook state or perturb cross-peer digests.
    #[inline]
    fn on_transaction_begin(&self, _world: &Dim::World, _extra: &mut E, _txn: RollbackTransaction) {
    }

    /// Optional hook invoked strictly after a transaction commits and `reelback-core` publishes
    /// its snapshots, predictions, digests, and effects (strictly before
    /// [`Self::on_frontier_committed`] if the frontier also advanced).
    #[inline]
    fn on_transaction_committed(
        &self,
        _world: &Dim::World,
        _extra: &mut E,
        _commit: RollbackCommit,
    ) {
    }

    /// Optional hook invoked when an active transaction aborts (strictly after off-ring rescue
    /// restores pre-plan state or fails closed to `Poisoned`).
    #[inline]
    fn on_transaction_aborted(
        &self,
        _world: &Dim::World,
        _extra: &mut E,
        _txn: RollbackTransaction,
        _disposition: AbortDisposition,
    ) {
    }

    /// Optional hook invoked whenever the irreversible committed simulation frontier strictly
    /// advances (always strictly after [`Self::on_transaction_committed`] when both occur).
    #[inline]
    fn on_frontier_committed(
        &self,
        _world: &Dim::World,
        _extra: &mut E,
        _committed: CompletedTick,
    ) {
    }
}

/// Composite rollback snapshot pairing a pooled world snapshot with full adapter
/// entity/quarantine/origin/diagnostic state and optional external controller state.
pub struct BaryxSnapshot<Dim: BaryxDim, X = ()> {
    world_snap: Dim::WorldSnapshot,
    reserved_parity: Option<BaryxCapacityParity>,
    host_id: u64,
    meta: Metadata,
    extra: Option<X>,
}

impl<Dim: BaryxDim, X> BaryxSnapshot<Dim, X> {
    /// Pooled Baryx CoW world snapshot recycled via `Dim::World::recycle_snapshot`.
    pub fn world_snap(&self) -> &Dim::WorldSnapshot {
        &self.world_snap
    }
    /// Snapshotted `EntityKey -> BodyId` registry.
    pub fn entities(&self) -> &BTreeMap<EntityKey, BodyId> {
        &self.meta.bindings.entities
    }
    /// Snapshotted zero-phantom-wall quarantine table.
    pub fn quarantine(&self) -> &QuarantineTable {
        &self.meta.visibility.quarantine
    }
    /// Snapshotted single-owner floating-origin registry.
    pub fn origin(&self) -> &OriginRegistry {
        &self.meta.origin
    }
    /// Snapshotted per-stage determinism digests (preserved across `export_portable_checkpoint`).
    pub fn cached_stages(&self) -> &[StageDigestEntry] {
        &self.meta.cached_stages
    }
    /// Optional external controller snapshot (e.g. `CharacterVirtual3d`).
    pub fn extra(&self) -> Option<&X> {
        self.extra.as_ref()
    }
}

/// Owning host for applications that keep physics and gameplay together.
pub struct BaryxHost<Dim: BaryxDim, D, E = ()> {
    pub(crate) world: Dim::World,
    pub(crate) adapter: BaryxAdapter<Dim>,
    driver: D,
    extra: E,
}

/// Short-lived backend borrowing independent ECS resources for one or more operations.
pub struct BaryxBackendRef<'a, Dim: BaryxDim, D, E = ()> {
    adapter: &'a mut BaryxAdapter<Dim>,
    world: &'a mut Dim::World,
    driver: &'a D,
    extra: &'a mut E,
}

impl<Dim: BaryxDim, D, E> BaryxBackendRef<'_, Dim, D, E> {
    /// Edit bindings, visibility, the world and gameplay at a restored session boundary.
    /// The enclosing session owns rollback if the patch returns an error.
    pub fn with_patch_context<R>(
        &mut self,
        run: impl FnOnce(&mut BaryxStep<'_, Dim, E>) -> R,
    ) -> R {
        run(&mut BaryxStep {
            adapter: self.adapter,
            world: self.world,
            extra: self.extra,
        })
    }

    /// Apply an authoritative patch to resources at the restored session boundary.
    pub fn with_reconcile_context<R>(
        &mut self,
        run: impl FnOnce(ReconcileContext<'_, Dim, E>) -> R,
    ) -> R {
        self.adapter
            .with_reconcile_context(self.world, self.extra, run)
    }
}

/// Simulation view. Entity changes are captured and restored with the world.
pub struct BaryxStep<'a, Dim: BaryxDim, E = ()> {
    adapter: &'a mut BaryxAdapter<Dim>,
    world: &'a mut Dim::World,
    extra: &'a mut E,
}

/// Disjoint controller and world borrows with access to origin and reconciliation policy.
pub struct ReconcileContext<'a, Dim: BaryxDim, E> {
    /// Live local physics world.
    pub world: &'a mut Dim::World,
    /// Gameplay state containing the controllers.
    pub extra: &'a mut E,
    /// Shared reconciliation helpers and binding metadata.
    pub adapter: &'a BaryxAdapter<Dim>,
    /// Current local frame of reference.
    pub origin: &'a OriginRegistry,
    /// Current Baryx correction policy.
    pub policy: &'a ReconcilePolicy,
}

/// Persistent adapter metadata and snapshot pool, independent of the live world and gameplay.
pub struct BaryxAdapter<Dim: BaryxDim> {
    pub(crate) reserved_parity: Option<BaryxCapacityParity>,
    dt: f32,
    entities_rev: u64,
    host_id: u64,
    meta: Metadata,
    pub(crate) deadbands: Deadbands,
    binary_limits: BinaryLimits,
    max_envelope_bytes: usize,
    reconcile_policy: ReconcilePolicy,
    recycled_pool: Vec<(Dim::WorldSnapshot, Vec<StageDigestEntry>)>,
}

impl<Dim: BaryxDim> BaryxAdapter<Dim> {
    /// Create a binding registry and snapshot pool for a fixed timestep in seconds.
    #[must_use]
    pub fn new(dt: f32) -> Self {
        Self {
            reserved_parity: None,
            dt,
            entities_rev: 0,
            host_id: next_host_id(),
            meta: Metadata::default(),
            deadbands: Deadbands::default(),
            binary_limits: BinaryLimits::default(),
            max_envelope_bytes: DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES,
            reconcile_policy: ReconcilePolicy::default(),
            recycled_pool: Vec::new(),
        }
    }

    /// Borrow the same live world and gameplay resources on each session call.
    pub fn bind_backend<'a, D, E>(
        &'a mut self,
        world: &'a mut Dim::World,
        driver: &'a D,
        extra: &'a mut E,
    ) -> BaryxBackendRef<'a, Dim, D, E> {
        BaryxBackendRef {
            adapter: self,
            world,
            driver,
            extra,
        }
    }
    /// Reconcile a controller inside gameplay state without overlapping world borrows.
    pub fn with_reconcile_context<E, R>(
        &self,
        world: &mut Dim::World,
        extra: &mut E,
        run: impl FnOnce(ReconcileContext<'_, Dim, E>) -> R,
    ) -> R {
        run(ReconcileContext {
            world,
            extra,
            adapter: self,
            origin: self.origin(),
            policy: &self.reconcile_policy,
        })
    }
    /// Adapter-local change counter for ECS binding caches. Compare for equality only.
    /// Replacing bindings during restore or import invalidates the cache even across branches.
    /// The counter is excluded from portable data and deterministic digests.
    pub const fn entities_rev(&self) -> u64 {
        self.entities_rev
    }

    fn invalidate_bindings(&mut self) {
        self.entities_rev = self.entities_rev.wrapping_add(1);
    }

    /// Reverse lookup for a bound physics handle.
    pub fn reverse_entities(&self) -> &BTreeMap<BodyId, EntityKey> {
        &self.meta.bindings.reverse
    }
    /// Check whether this binding is waiting for final reclamation.
    pub fn is_quarantined(&self, entity: EntityKey) -> bool {
        self.quarantine().is_quarantined(entity)
    }
    /// Hashes ordered entity/body bindings, quarantine exit ticks, and the origin offset and epoch.
    pub fn adapter_metadata_digest(&self) -> [u8; 32] {
        self.meta.digest(Dim::MAGIC)
    }

    /// Computes the raw Baryx `ExactInternal` physics-only digest without adapter metadata
    /// or rollback extension state.
    pub fn world_state_digest(&self, world: &Dim::World) -> Result<[u8; 32], BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        Ok(world.digest()?)
    }

    /// Reserve a local rollback budget for the bound 2D or 3D world and retain it across
    /// portable checkpoint imports.
    pub fn reserve_capacity_parity(
        &mut self,
        world: &mut Dim::World,
        parity: BaryxCapacityParity,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        world.reserve_rollback_capacity(Some(parity))?;
        self.reserved_parity = Some(parity);
        Ok(())
    }

    /// Enables or disables `baryx` 6-stage `DeterminismLog` capture.
    pub fn set_determinism_log_enabled(
        &mut self,
        world: &mut Dim::World,
        enabled: bool,
    ) -> Result<(), BaryxError> {
        Ok(world.set_log(enabled)?)
    }

    /// Returns the currently active `baryx` non-destructive [`ReconcilePolicy`].
    pub const fn reconcile_policy(&self) -> ReconcilePolicy {
        self.reconcile_policy
    }

    // Use identical eligibility, deadband, wake and transaction rules for rigid bodies
    // and registered vehicle chassis. Wheel state participates in the world transaction.
    pub(crate) fn reconcile_body(
        &self,
        world: &mut Dim::World,
        id: BodyId,
        target: &ReconcileKinematics,
        auxiliary_matches: bool,
        apply: impl FnOnce(
            &mut Dim::World,
            crate::engine::Correction<Dim>,
            ReconcilePolicy,
        ) -> Result<ReconcileOutcome, PhysicsError>,
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        validate_kinematics(target)?;
        let body_type = world.body_type(id);
        // Quarantine & static safety: baryx::reconcile_body_state rejects Static and SET_DISABLED.
        if !world
            .is_body_enabled(id)
            .ok_or(BaryxError::UnknownBody(id))?
            || self.is_body_quarantined(id)
            || body_type == Some(BodyType::Static)
        {
            return Ok(NonDestructiveOutcome::SkippedDisabledOrStatic);
        }

        let local_pos = self.meta.origin.global_to_local(target.position);
        let correction = Dim::correction(world, id, local_pos, target)?;
        let was_awake = world.is_body_awake(id) == Some(true);
        let is_dynamic = body_type == Some(BodyType::Dynamic);
        let sleep_matches = !is_dynamic || was_awake != target.authoritative_sleeping;

        if let Some(outcome) = self.preflight(&correction, sleep_matches && auxiliary_matches) {
            return Ok(outcome);
        }
        let db = &self.deadbands;
        // Apply small velocities even when an authoritative wake breaks sleep.
        let mut step_policy = self.reconcile_policy;
        if is_dynamic && !was_awake && !target.authoritative_sleeping {
            step_policy.preserve_sleep = false;
        }

        let result = run_world_tx::<Dim, _, _>(world, self.reserved_parity, |world| {
            let outcome = apply(world, correction, step_policy)?;
            // Baryx normalizes again, which can move a rotation across the threshold.
            db.check_outcome(outcome)?;
            let sleep_changed =
                is_dynamic && world.is_body_awake(id) == Some(target.authoritative_sleeping);
            if sleep_changed {
                world.set_body_sleeping(id, target.authoritative_sleeping)?;
            }
            if matches!(outcome, ReconcileOutcome::Skipped) && !sleep_changed {
                return Ok(NonDestructiveOutcome::SkippedNoOp);
            }
            world.sync_queries()?;
            Ok(match outcome {
                ReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
                _ => NonDestructiveOutcome::ReconciledPreservingWarmStart {
                    woke_body: !was_awake && world.is_body_awake(id) == Some(true),
                },
            })
        });
        finish_reconcile(result)
    }

    // Preflight uses the original f64 target. CharacterVirtual 0.5 checks
    // the narrowed pose instead. Back up only if that check can teleport,
    // keeping ordinary soft updates allocation-free and the adapter Sync.
    #[cfg(feature = "character")]
    pub(crate) fn apply_character<C>(
        &self,
        character: &mut C,
        local_pos_sq: f64,
        angle: f32,
        capture: impl FnOnce(&C, &mut Vec<u8>),
        apply: impl FnOnce(&mut C) -> Result<ReconcileOutcome, PhysicsError>,
        restore: impl FnOnce(&mut C, &[u8]) -> Result<(), PhysicsError>,
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        let backup = (self.deadbands.escalate
            && !self.reconcile_policy.allows_soft(local_pos_sq, angle))
        .then(|| {
            let mut bytes = Vec::new();
            capture(character, &mut bytes);
            bytes
        });
        let outcome = apply(character)?;
        if self.deadbands.check_outcome(outcome).is_err() {
            let bytes = backup.ok_or(BaryxError::RollbackRescueFailed)?;
            restore(character, &bytes).map_err(|_| BaryxError::RollbackRescueFailed)?;
            return Ok(NonDestructiveOutcome::RequiresHardRollback);
        }
        Ok(map_reconcile_outcome(outcome, false))
    }

    pub(crate) fn preflight(
        &self,
        c: &crate::engine::Correction<Dim>,
        other_state_matches: bool,
    ) -> Option<NonDestructiveOutcome> {
        let db = &self.deadbands;
        if other_state_matches
            && c.pos_sq <= db.pos_sq
            && c.angle <= db.thresholds.deadband_rot_rad
            && c.vel_sq <= db.vel_sq
            && c.ang_vel_sq <= db.ang_vel_sq
        {
            return Some(NonDestructiveOutcome::SkippedNoOp);
        }
        if db.escalate && !self.reconcile_policy.allows_soft(c.pos_sq, c.angle) {
            return Some(NonDestructiveOutcome::RequiresHardRollback);
        }
        None
    }

    /// Export the same Mode B thresholds used by `reconcile_entity`.
    pub fn reconcile_thresholds(&self) -> ReconcileThresholds {
        ReconcileThresholds {
            hard_rollback_pos_m: self.reconcile_policy.position_snap_threshold,
            hard_rollback_rot_rad: self.reconcile_policy.rotation_snap_threshold,
            supports_non_destructive: self.reconcile_policy.preserve_warm_start,
            ..self.deadbands.thresholds
        }
    }

    /// Configures `baryx` non-destructive [`ReconcilePolicy`] and Mode B deadband thresholds.
    ///
    /// Sets both linear and angular velocity deadbands to `deadband_vel_mps` (use
    /// [`Self::set_deadband_ang_vel_rad_s`] afterwards if angular deadband should differ).
    pub fn set_reconcile_policy(
        &mut self,
        policy: ReconcilePolicy,
        deadband_pos_m: f32,
        deadband_rot_rad: f32,
        deadband_vel_mps: f32,
        escalate_teleport_to_hard_rollback: bool,
    ) -> Result<(), BaryxError> {
        policy.validate()?;
        self.deadbands.update(
            ReconcileThresholds {
                deadband_pos_m,
                deadband_rot_rad,
                deadband_vel_mps,
                deadband_ang_vel_rad_s: deadband_vel_mps,
                hard_rollback_pos_m: policy.position_snap_threshold,
                hard_rollback_rot_rad: policy.rotation_snap_threshold,
                supports_non_destructive: policy.preserve_warm_start,
            },
            escalate_teleport_to_hard_rollback,
        )?;
        self.reconcile_policy = policy;
        Ok(())
    }

    /// Overrides the angular velocity deadband (rad/s) independently of linear velocity deadband.
    pub fn set_deadband_ang_vel_rad_s(&mut self, rad_s: f32) -> Result<(), BaryxError> {
        self.deadbands.update(
            ReconcileThresholds {
                deadband_ang_vel_rad_s: rad_s,
                ..self.deadbands.thresholds
            },
            self.deadbands.escalate,
        )
    }

    /// Configures defensive `BinaryLimits` enforced when decoding `BARYXWLD v1` checkpoints.
    pub fn set_binary_limits(&mut self, limits: BinaryLimits) {
        self.binary_limits = limits;
    }

    /// Limit reassembled checkpoint envelopes in bytes (default 4 MiB).
    pub fn set_max_checkpoint_envelope_bytes(&mut self, max_bytes: usize) {
        self.max_envelope_bytes = max_bytes;
    }

    /// Read-only access to the `EntityKey -> BodyId` mapping.
    pub fn entities(&self) -> &BTreeMap<EntityKey, BodyId> {
        &self.meta.bindings.entities
    }

    /// Read-only access to the zero-phantom-wall [`QuarantineTable`].
    pub fn quarantine(&self) -> &QuarantineTable {
        &self.meta.visibility.quarantine
    }

    /// Read-only access to the single-owner [`OriginRegistry`].
    pub const fn origin(&self) -> &OriginRegistry {
        &self.meta.origin
    }

    /// Number of warmed snapshot shells currently cached in the host recycle pool.
    pub fn recycled_pool_len(&self) -> usize {
        self.recycled_pool.len()
    }

    /// Creates a body in `Dim::World` while enforcing unique `EntityKey` binding and canonical
    /// `user_data = entity.network_id.get()` so `ExactInternal` digests match across peers (ADR-0001).
    pub fn create_replicated_body(
        &mut self,
        world: &mut Dim::World,
        entity: EntityKey,
        desc: Dim::BodyDesc,
    ) -> Result<BodyId, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        self.meta.ensure_unbound(entity)?;
        let id = world.create(desc, entity.network_id.get())?;
        self.meta.bind(entity, id);
        self.invalidate_bindings();
        Ok(id)
    }

    /// Bind a live body after checking uniqueness and its canonical network ID.
    pub fn bind_existing_body(
        &mut self,
        world: &Dim::World,
        entity: EntityKey,
        id: BodyId,
    ) -> Result<(), BaryxError> {
        self.check_live(world, id)?;
        self.meta.ensure_unbound(entity)?;
        self.bind_checked(world, entity, id)
    }

    fn check_live(&self, world: &Dim::World, id: BodyId) -> Result<(), BaryxError> {
        if id.is_null() || !world.exists(id) {
            return Err(BaryxError::UnknownBody(id));
        }
        Ok(())
    }

    fn bind_checked(
        &mut self,
        world: &Dim::World,
        entity: EntityKey,
        id: BodyId,
    ) -> Result<(), BaryxError> {
        if let Some(&owner) = self.meta.bindings.reverse.get(&id)
            && owner != entity
        {
            return Err(BaryxError::DuplicateBody(id));
        }
        if world.body_user_data(id) != Some(entity.network_id.get()) {
            return Err(BaryxError::UserDataMismatch);
        }
        if self.body_id(entity) != Some(id) {
            self.meta.bind(entity, id);
            self.invalidate_bindings();
        }
        Ok(())
    }

    /// Destroy an active body and publish its removal only after query synchronization.
    pub fn destroy_replicated_body(
        &mut self,
        world: &mut Dim::World,
        entity: EntityKey,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let id = self.meta.active_body(entity)?;
        self.check_live(world, id)?;
        run_world_tx::<Dim, _, BaryxError>(world, self.reserved_parity, |world| {
            world.destroy_body(id)?;
            Ok(world.sync_queries()?)
        })?;
        self.meta.unbind(entity, id);
        self.invalidate_bindings();
        Ok(())
    }

    /// Unbind a non-quarantined entity without destroying its physics body.
    pub fn unbind_replicated_body(&mut self, entity: EntityKey) -> Result<BodyId, BaryxError> {
        let id = self.meta.active_body(entity)?;
        self.meta.unbind(entity, id);
        self.invalidate_bindings();
        Ok(id)
    }

    /// Replace a non-quarantined binding after validating the new body's identity.
    pub fn rebind_replicated_body(
        &mut self,
        world: &Dim::World,
        entity: EntityKey,
        new_body: BodyId,
    ) -> Result<BodyId, BaryxError> {
        let old = self.meta.active_body(entity)?;
        self.check_live(world, new_body)?;
        self.bind_checked(world, entity, new_body)?;
        Ok(old)
    }

    /// Resolves the `BodyId` for `entity`.
    pub fn body_id(&self, entity: EntityKey) -> Option<BodyId> {
        self.entities().get(&entity).copied()
    }

    fn is_body_quarantined(&self, id: BodyId) -> bool {
        self.meta
            .bindings
            .reverse
            .get(&id)
            .is_some_and(|&entity| self.quarantine().is_quarantined(entity))
    }

    /// Immediately disables live collision (`set_body_enabled(false)`) and places `entity` into
    /// rollback-safe quarantine at `exit_tick`, eliminating phantom solid walls on AOI exit (ADR-0005).
    pub fn quarantine_entity(
        &mut self,
        world: &mut Dim::World,
        entity: EntityKey,
        exit_tick: CompletedTick,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let id = self.meta.body(entity)?;
        let enabled = world
            .is_body_enabled(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        self.set_enabled_checked(world, id, false)?;
        let visibility = Arc::make_mut(&mut self.meta.visibility);
        if !enabled && !visibility.quarantine.is_quarantined(entity) {
            visibility.previously_disabled.insert(entity);
        }
        visibility.quarantine.quarantine_on_exit(entity, exit_tick);
        Ok(())
    }

    /// Restore the original enabled flag. Return false for an already active binding.
    pub fn reenter_entity(
        &mut self,
        world: &mut Dim::World,
        entity: EntityKey,
    ) -> Result<bool, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let id = self.meta.body(entity)?;
        if !self.quarantine().is_quarantined(entity) {
            return Ok(false);
        }
        self.set_enabled_checked(
            world,
            id,
            !self.meta.visibility.previously_disabled.contains(&entity),
        )?;
        let visibility = Arc::make_mut(&mut self.meta.visibility);
        visibility.quarantine.cancel_on_reentry(entity);
        visibility.previously_disabled.remove(&entity);
        Ok(true)
    }
    fn set_enabled_checked(
        &mut self,
        world: &mut Dim::World,
        id: BodyId,
        enabled: bool,
    ) -> Result<(), BaryxError> {
        Ok(run_world_tx::<Dim, _, BaryxError>(
            world,
            self.reserved_parity,
            |world| {
                world.set_body_enabled(id, enabled)?;
                world.sync_queries()?;
                Ok(())
            },
        )?)
    }

    /// Destroy eligible bindings atomically via `destroy_bodies_batch` after validating all handles.
    pub fn reclaim_quarantined(
        &mut self,
        world: &mut Dim::World,
        committed: CompletedTick,
    ) -> Result<Vec<EntityKey>, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let eligible = self.quarantine().eligible_for_reclaim(committed);
        if eligible.is_empty() {
            return Ok(Vec::new());
        }
        // Every quarantine entry owns a binding until this batch commits.
        let mut bodies = Vec::with_capacity(eligible.len());
        for &(entity, _) in &eligible {
            let id = self.meta.body(entity)?;
            self.check_live(world, id)?;
            bodies.push(id);
        }
        run_world_tx::<Dim, _, BaryxError>(world, self.reserved_parity, |world| {
            world.destroy_bodies_batch(&bodies)?;
            Ok(world.sync_queries()?)
        })?;
        let mut destroyed = Vec::with_capacity(eligible.len());
        for ((entity, exit_tick), id) in eligible.into_iter().zip(bodies) {
            let visibility = Arc::make_mut(&mut self.meta.visibility);
            visibility.quarantine.confirm_reclaimed(entity, exit_tick);
            visibility.previously_disabled.remove(&entity);
            self.meta.unbind(entity, id);
            destroyed.push(entity);
        }
        self.invalidate_bindings();
        Ok(destroyed)
    }

    /// Rebase the world and gameplay together before publishing the new origin.
    pub fn shift_origin<E: OriginShiftable<Dim::ShiftDelta>>(
        &mut self,
        world: &mut Dim::World,
        extra: &mut E,
        delta: Dim::ShiftDelta,
    ) -> Result<u32, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let delta_f64 = Dim::displacement(delta);
        if !delta_f64.iter().all(|x| x.is_finite()) {
            return Err(BaryxError::InvalidKinematics);
        }
        let next_origin = self.meta.origin.prepare_shift(delta_f64)?;

        run_composite_tx::<Dim, _>(world, self.reserved_parity, extra, |world, extra| {
            world
                .shift_origin(delta)
                .map_err(|_| BaryxError::OriginShiftFailed)?;
            extra
                .shift_origin(delta)
                .map_err(|_| BaryxError::OriginShiftFailed)?;
            world
                .sync_queries()
                .map_err(|_| BaryxError::OriginShiftFailed)
        })?;
        self.meta.origin = next_origin;
        Ok(next_origin.epoch())
    }

    fn state_digest<E: RollbackState>(
        &self,
        world: &Dim::World,
        extra: &E,
    ) -> Result<[u8; 32], BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        Ok(compose_state_digest(
            Dim::DOMAIN,
            world.digest()?,
            self.adapter_metadata_digest(),
            E::IS_STATEFUL.then(|| extra.digest()),
        ))
    }
    fn encode_checkpoint<D: BaryxSimDriver<Dim, E>, E: PortableState<Dim>>(
        &self,
        world: &Dim::World,
        driver: &D,
        extra: &E,
        out: &mut Vec<u8>,
    ) -> Result<BeforeFrame, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        validate_bindings(self.entities(), self.quarantine(), |id| {
            (world.is_body_enabled(id), world.body_user_data(id))
        })?;
        let registry = constraint_registry::<Dim, _, _>(driver, extra)?;
        let mut world_bytes = Vec::new();
        world.encode(&mut world_bytes, &registry)?;
        let mut extra_bytes = Vec::new();
        extra.encode_portable(world, &mut extra_bytes)?;

        encode_adapter_envelope(
            EnvelopeEncodeInputs {
                magic: Dim::MAGIC,
                origin: self.origin(),
                entities: self.entities(),
                quarantine: self.quarantine(),
                previously_disabled: &self.meta.visibility.previously_disabled,
                world_bytes: &world_bytes,
                extra_bytes: &extra_bytes,
                max_envelope_bytes: self.max_envelope_bytes,
            },
            out,
        )?;
        Ok(BeforeFrame(world.step_index()))
    }
}

fn constraint_registry<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E>(
    driver: &D,
    extra: &E,
) -> Result<Dim::ConstraintRegistry, PhysicsError> {
    let mut registry = Dim::ConstraintRegistry::default();
    driver.register_custom_constraints(extra, &mut registry)?;
    Ok(registry)
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim>> BaryxHost<Dim, D> {
    /// Own a local physics world without additional gameplay state.
    pub fn new(world: Dim::World, driver: D, dt: f32) -> Self {
        Self::with_extra(world, driver, (), dt)
    }
}
impl<Dim: BaryxDim, D, E> BaryxHost<Dim, D, E> {
    /// Own the world, simulation driver, and gameplay state.
    pub fn with_extra(world: Dim::World, driver: D, extra: E, dt: f32) -> Self {
        Self {
            world,
            adapter: BaryxAdapter::new(dt),
            driver,
            extra,
        }
    }
    /// Borrow this host through the ECS backend API.
    pub fn as_backend_ref(&mut self) -> BaryxBackendRef<'_, Dim, D, E> {
        self.adapter
            .bind_backend(&mut self.world, &self.driver, &mut self.extra)
    }
    /// Access adapter metadata.
    pub fn adapter(&self) -> &BaryxAdapter<Dim> {
        &self.adapter
    }
    /// Borrow gameplay controllers and the world together for reconciliation.
    pub fn with_reconcile_context<R>(
        &mut self,
        run: impl FnOnce(ReconcileContext<'_, Dim, E>) -> R,
    ) -> R {
        self.adapter
            .with_reconcile_context(&mut self.world, &mut self.extra, run)
    }
    /// Rebase local physics and gameplay together.
    pub fn shift_origin(&mut self, delta: Dim::ShiftDelta) -> Result<u32, BaryxError>
    where
        E: OriginShiftable<Dim::ShiftDelta>,
    {
        self.adapter
            .shift_origin(&mut self.world, &mut self.extra, delta)
    }
    /// Access extension state.
    pub fn extra(&self) -> &E {
        &self.extra
    }
    /// Update extension state.
    pub fn extra_mut(&mut self) -> &mut E {
        &mut self.extra
    }

    /// Read-only access to the underlying physics world.
    pub const fn world(&self) -> &Dim::World {
        &self.world
    }

    /// Mutable access to the underlying physics world.
    pub fn world_mut(&mut self) -> &mut Dim::World {
        &mut self.world
    }

    /// Read-only access to the gameplay simulation driver.
    pub const fn driver(&self) -> &D {
        &self.driver
    }

    /// Mutable access to the gameplay simulation driver.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Hashes ordered entity/body bindings, quarantine exit ticks, and the origin offset and epoch.
    pub fn adapter_metadata_digest(&self) -> [u8; 32] {
        self.adapter.adapter_metadata_digest()
    }
    /// Computes the raw Baryx `ExactInternal` physics-only digest without adapter metadata
    /// or rollback extension state.
    pub fn world_state_digest(&self) -> Result<[u8; 32], BaryxError> {
        self.adapter.world_state_digest(&self.world)
    }
    /// Set a local hard rollback budget retained across portable checkpoint imports (2D and 3D).
    pub fn reserve_capacity_parity(
        &mut self,
        parity: BaryxCapacityParity,
    ) -> Result<(), BaryxError> {
        self.adapter
            .reserve_capacity_parity(&mut self.world, parity)
    }
    /// Enables or disables `baryx` 6-stage `DeterminismLog` capture.
    pub fn set_determinism_log_enabled(&mut self, enabled: bool) -> Result<(), BaryxError> {
        self.adapter
            .set_determinism_log_enabled(&mut self.world, enabled)
    }
    /// Returns the currently active `baryx` non-destructive [`ReconcilePolicy`].
    pub const fn reconcile_policy(&self) -> ReconcilePolicy {
        self.adapter.reconcile_policy()
    }
    /// Export the same Mode B thresholds used by `reconcile_entity`.
    pub fn reconcile_thresholds(&self) -> ReconcileThresholds {
        self.adapter.reconcile_thresholds()
    }
    /// Configures `baryx` non-destructive [`ReconcilePolicy`] and Mode B deadband thresholds.
    ///
    /// Sets both linear and angular velocity deadbands to `deadband_vel_mps` (use
    /// [`Self::set_deadband_ang_vel_rad_s`] afterwards if angular deadband should differ).
    pub fn set_reconcile_policy(
        &mut self,
        policy: ReconcilePolicy,
        deadband_pos_m: f32,
        deadband_rot_rad: f32,
        deadband_vel_mps: f32,
        escalate_teleport_to_hard_rollback: bool,
    ) -> Result<(), BaryxError> {
        self.adapter.set_reconcile_policy(
            policy,
            deadband_pos_m,
            deadband_rot_rad,
            deadband_vel_mps,
            escalate_teleport_to_hard_rollback,
        )
    }
    /// Overrides the angular velocity deadband (rad/s) independently of linear velocity deadband.
    pub fn set_deadband_ang_vel_rad_s(&mut self, rad_s: f32) -> Result<(), BaryxError> {
        self.adapter.set_deadband_ang_vel_rad_s(rad_s)
    }
    /// Configures defensive `BinaryLimits` enforced when decoding `BARYXWLD v1` checkpoints.
    pub fn set_binary_limits(&mut self, limits: BinaryLimits) {
        self.adapter.set_binary_limits(limits)
    }
    /// Limit reassembled checkpoint envelopes in bytes (default 4 MiB).
    pub fn set_max_checkpoint_envelope_bytes(&mut self, max_bytes: usize) {
        self.adapter.set_max_checkpoint_envelope_bytes(max_bytes)
    }
    /// Read-only access to the `EntityKey -> BodyId` mapping.
    pub fn entities(&self) -> &BTreeMap<EntityKey, BodyId> {
        self.adapter.entities()
    }
    /// Read-only access to the zero-phantom-wall [`QuarantineTable`].
    pub fn quarantine(&self) -> &QuarantineTable {
        self.adapter.quarantine()
    }
    /// Read-only access to the single-owner [`OriginRegistry`].
    pub const fn origin(&self) -> &OriginRegistry {
        self.adapter.origin()
    }
    /// Number of warmed snapshot shells currently cached in the host recycle pool.
    pub fn recycled_pool_len(&self) -> usize {
        self.adapter.recycled_pool_len()
    }
    /// Creates a body in `Dim::World` while enforcing unique `EntityKey` binding and canonical
    /// `user_data = entity.network_id.get()` so `ExactInternal` digests match across peers (ADR-0001).
    pub fn create_replicated_body(
        &mut self,
        entity: EntityKey,
        desc: Dim::BodyDesc,
    ) -> Result<BodyId, BaryxError> {
        self.adapter
            .create_replicated_body(&mut self.world, entity, desc)
    }
    /// Bind a live body after checking uniqueness and its canonical network ID.
    pub fn bind_existing_body(&mut self, entity: EntityKey, id: BodyId) -> Result<(), BaryxError> {
        self.adapter.bind_existing_body(&self.world, entity, id)
    }
    /// Destroy an active body and remove its binding atomically.
    pub fn destroy_replicated_body(&mut self, entity: EntityKey) -> Result<(), BaryxError> {
        self.adapter
            .destroy_replicated_body(&mut self.world, entity)
    }
    /// Unbind a non-quarantined entity without destroying its physics body.
    pub fn unbind_replicated_body(&mut self, entity: EntityKey) -> Result<BodyId, BaryxError> {
        self.adapter.unbind_replicated_body(entity)
    }
    /// Replace a non-quarantined binding after validating the new body's identity.
    pub fn rebind_replicated_body(
        &mut self,
        entity: EntityKey,
        new_body: BodyId,
    ) -> Result<BodyId, BaryxError> {
        self.adapter
            .rebind_replicated_body(&self.world, entity, new_body)
    }
    /// Resolves the `BodyId` for `entity`.
    pub fn body_id(&self, entity: EntityKey) -> Option<BodyId> {
        self.adapter.body_id(entity)
    }
    /// Immediately disables live collision (`set_body_enabled(false)`) and places `entity` into
    /// rollback-safe quarantine at `exit_tick`, eliminating phantom solid walls on AOI exit (ADR-0005).
    pub fn quarantine_entity(
        &mut self,
        entity: EntityKey,
        exit_tick: CompletedTick,
    ) -> Result<(), BaryxError> {
        self.adapter
            .quarantine_entity(&mut self.world, entity, exit_tick)
    }
    /// Restore the original enabled flag. Return false for an already active binding.
    pub fn reenter_entity(&mut self, entity: EntityKey) -> Result<bool, BaryxError> {
        self.adapter.reenter_entity(&mut self.world, entity)
    }
    /// Destroy eligible bindings atomically after validating all handles.
    pub fn reclaim_quarantined(
        &mut self,
        committed: CompletedTick,
    ) -> Result<Vec<EntityKey>, BaryxError> {
        self.adapter.reclaim_quarantined(&mut self.world, committed)
    }
}
impl<Dim: BaryxDim, E> BaryxStep<'_, Dim, E> {
    /// Read the local physics world.
    pub fn world(&self) -> &Dim::World {
        self.world
    }
    /// Mutate the local physics world.
    pub fn world_mut(&mut self) -> &mut Dim::World {
        self.world
    }
    /// Read gameplay state.
    pub fn extra(&self) -> &E {
        self.extra
    }
    /// Mutate gameplay state.
    pub fn extra_mut(&mut self) -> &mut E {
        self.extra
    }
    /// Borrow both independent resources for controller updates.
    pub fn parts_mut(&mut self) -> (&mut Dim::World, &mut E) {
        (self.world, self.extra)
    }
    /// Borrow the world alongside the ordered bindings for input application.
    pub fn world_and_entities(&mut self) -> (&mut Dim::World, &BTreeMap<EntityKey, BodyId>) {
        (self.world, self.adapter.entities())
    }
    /// Check quarantine before issuing simulation commands.
    pub fn is_quarantined(&self, entity: EntityKey) -> bool {
        self.adapter.is_quarantined(entity)
    }
    /// Read-only access to the `EntityKey -> BodyId` mapping.
    pub fn entities(&self) -> &BTreeMap<EntityKey, BodyId> {
        self.adapter.entities()
    }
    /// Read-only access to the single-owner [`OriginRegistry`].
    pub const fn origin(&self) -> &OriginRegistry {
        self.adapter.origin()
    }
    /// Creates a body in `Dim::World` while enforcing unique `EntityKey` binding and canonical
    /// `user_data = entity.network_id.get()` so `ExactInternal` digests match across peers (ADR-0001).
    pub fn create_replicated_body(
        &mut self,
        entity: EntityKey,
        desc: Dim::BodyDesc,
    ) -> Result<BodyId, BaryxError> {
        self.adapter
            .create_replicated_body(self.world, entity, desc)
    }
    /// Bind a live body after checking uniqueness and its canonical network ID.
    pub fn bind_existing_body(&mut self, entity: EntityKey, id: BodyId) -> Result<(), BaryxError> {
        self.adapter.bind_existing_body(self.world, entity, id)
    }
    /// Destroy an active body and remove its binding atomically.
    pub fn destroy_replicated_body(&mut self, entity: EntityKey) -> Result<(), BaryxError> {
        self.adapter.destroy_replicated_body(self.world, entity)
    }
    /// Disable collisions and record the visibility exit.
    pub fn quarantine_entity(
        &mut self,
        entity: EntityKey,
        exit_tick: CompletedTick,
    ) -> Result<(), BaryxError> {
        self.adapter
            .quarantine_entity(self.world, entity, exit_tick)
    }
    /// Restore visibility and the previous collision flag.
    pub fn reenter_entity(&mut self, entity: EntityKey) -> Result<bool, BaryxError> {
        self.adapter.reenter_entity(self.world, entity)
    }
    /// Unbind a non-quarantined entity without destroying its physics body.
    pub fn unbind_replicated_body(&mut self, entity: EntityKey) -> Result<BodyId, BaryxError> {
        self.adapter.unbind_replicated_body(entity)
    }
    /// Replace a non-quarantined binding after validating the new body's identity.
    pub fn rebind_replicated_body(
        &mut self,
        entity: EntityKey,
        new_body: BodyId,
    ) -> Result<BodyId, BaryxError> {
        self.adapter
            .rebind_replicated_body(self.world, entity, new_body)
    }
    /// Resolves the `BodyId` for `entity`.
    pub fn body_id(&self, entity: EntityKey) -> Option<BodyId> {
        self.adapter.body_id(entity)
    }
}
impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: RollbackState> RollbackBackend
    for BaryxBackendRef<'_, Dim, D, E>
{
    type Effect = D::Effect;
    type Snapshot = BaryxSnapshot<Dim, E::Snapshot>;
    type Input = D::Input;
    type Error = BaryxError;

    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(BeforeFrame(self.world.step_index()))
    }

    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        if slot
            .as_ref()
            .is_some_and(|s| s.host_id != self.adapter.host_id)
        {
            self.recycle_slot(slot);
        }
        let entry = slot.get_or_insert_with(|| {
            let (world_snap, cached_stages) = self.adapter.recycled_pool.pop().unwrap_or_default();
            BaryxSnapshot {
                world_snap,
                reserved_parity: None,
                host_id: self.adapter.host_id,
                meta: Metadata {
                    bindings: self.adapter.meta.bindings.clone(),
                    visibility: self.adapter.meta.visibility.clone(),
                    origin: self.adapter.meta.origin,
                    cached_stages,
                },
                extra: None,
            }
        });
        // A failed capture can leave a partially overwritten warm buffer.
        if let Err(error) = capture_extra(self.extra, &mut entry.extra) {
            self.recycle_slot(slot);
            return Err(error);
        }
        self.world.capture_snapshot(&mut entry.world_snap);
        entry.reserved_parity = self.adapter.reserved_parity;
        entry.meta.copy_from(&self.adapter.meta);
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        if E::IS_STATEFUL && snapshot.extra.is_none() {
            return Err(BaryxError::InvalidExtraSnapshot);
        }
        self.world.restore_snapshot(&snapshot.world_snap)?;
        if let Some(extra) = snapshot.extra.as_ref() {
            self.extra.restore(extra)?;
        }
        self.world.sync_queries()?;
        self.adapter.reserved_parity = snapshot.reserved_parity;
        if !Arc::ptr_eq(&self.adapter.meta.bindings, &snapshot.meta.bindings) {
            self.adapter.invalidate_bindings();
        }
        self.adapter.meta.copy_from(&snapshot.meta);
        Ok(())
    }

    fn recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>) {
        if let Some(mut snap) = slot.take() {
            if snap.extra.is_some() {
                self.extra.recycle_slot(&mut snap.extra);
            }
            self.world.recycle_snapshot(&mut snap.world_snap);
            // Retain only reusable buffers. A pooled slot must not pin old registries.
            if self.adapter.recycled_pool.len() < MAX_RECYCLED_SNAPSHOT_POOL {
                snap.meta.cached_stages.clear();
                self.adapter
                    .recycled_pool
                    .push((snap.world_snap, snap.meta.cached_stages));
            }
        }
    }

    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[Self::Input],
        ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let before = self.world.step_index();
        verify_step_index(frame.get(), before)?;
        verify_step_index(frame.get(), ctx.frame().get())?;
        let dt = self.adapter.dt;
        let mut step = BaryxStep {
            adapter: self.adapter,
            world: self.world,
            extra: self.extra,
        };
        self.driver.step_world(&mut step, frame, dt, inputs, ctx)?;
        verify_step_index(before.wrapping_add(1), self.world.step_index())?;
        self.world.stages(&mut self.adapter.meta.cached_stages);
        Ok(())
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        self.adapter.state_digest(self.world, self.extra)
    }

    fn on_transaction_begin(&mut self, txn: RollbackTransaction) {
        self.driver
            .on_transaction_begin(self.world, self.extra, txn);
    }

    fn on_transaction_committed(&mut self, commit: RollbackCommit) {
        self.driver
            .on_transaction_committed(self.world, self.extra, commit);
    }

    fn on_transaction_aborted(&mut self, txn: RollbackTransaction, disposition: AbortDisposition) {
        self.driver
            .on_transaction_aborted(self.world, self.extra, txn, disposition);
    }

    fn on_frontier_committed(&mut self, committed: CompletedTick) {
        self.driver
            .on_frontier_committed(self.world, self.extra, committed);
    }
}
impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: RollbackState> NonDestructiveReconcile
    for BaryxBackendRef<'_, Dim, D, E>
{
    type Error = BaryxError;

    fn reconcile_entity(
        &mut self,
        entity: EntityKey,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, Self::Error> {
        let id = self.adapter.meta.body(entity)?;
        self.adapter
            .reconcile_body(self.world, id, target, true, |world, correction, policy| {
                world.reconcile(id, correction, policy)
            })
    }
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: PortableState<Dim>> PortableCheckpoint
    for BaryxBackendRef<'_, Dim, D, E>
{
    type Error = BaryxError;
    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        self.adapter
            .encode_checkpoint(self.world, self.driver, self.extra, out)
    }
    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let decoded = decode_adapter_envelope(Dim::MAGIC, bytes, self.adapter.max_envelope_bytes)?;
        let registry = constraint_registry::<Dim, _, _>(self.driver, self.extra)?;
        let limits = self.adapter.binary_limits;
        let parity = self.adapter.reserved_parity;
        run_composite_tx::<Dim, _>(self.world, parity, self.extra, |world, extra| {
            world.decode(decoded.world_bytes, &registry, limits)?;
            validate_bindings(&decoded.entities, &decoded.quarantine, |id| {
                (world.is_body_enabled(id), world.body_user_data(id))
            })
            .map_err(|_| BaryxError::MalformedCheckpointFrame)?;
            world.sync_queries()?;
            Dim::validate_checkpoint_capacity(world, parity)?;
            world.reserve_rollback_capacity(parity)?;
            extra.decode_portable(world, decoded.extra_bytes)
        })?;
        self.adapter.meta.commit_decoded_envelope(decoded);
        self.adapter.invalidate_bindings();
        self.world.stages(&mut self.adapter.meta.cached_stages);
        Ok(BeforeFrame(self.world.step_index()))
    }
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: RollbackState> DeterminismDiagnostics
    for BaryxBackendRef<'_, Dim, D, E>
{
    fn stage_digests(&self) -> &[StageDigestEntry] {
        &self.adapter.meta.cached_stages
    }

    fn parity_digest(&self) -> [u8; 32] {
        verim_parity_digest()
    }
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: RollbackState> DeterminismDiagnostics
    for BaryxHost<Dim, D, E>
{
    fn stage_digests(&self) -> &[StageDigestEntry] {
        &self.adapter.meta.cached_stages
    }

    fn parity_digest(&self) -> [u8; 32] {
        verim_parity_digest()
    }
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: RollbackState> RollbackBackend
    for BaryxHost<Dim, D, E>
{
    type Effect = D::Effect;
    type Input = D::Input;
    type Snapshot = BaryxSnapshot<Dim, E::Snapshot>;
    type Error = BaryxError;
    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(BeforeFrame(self.world.step_index()))
    }
    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        self.as_backend_ref().capture(slot)
    }
    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        self.as_backend_ref().restore(snapshot)
    }
    fn recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>) {
        self.as_backend_ref().recycle_slot(slot)
    }
    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[Self::Input],
        ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), Self::Error> {
        self.as_backend_ref().step(frame, inputs, ctx)
    }
    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        self.adapter.state_digest(&self.world, &self.extra)
    }

    fn on_transaction_begin(&mut self, txn: RollbackTransaction) {
        self.driver
            .on_transaction_begin(&self.world, &mut self.extra, txn);
    }

    fn on_transaction_committed(&mut self, commit: RollbackCommit) {
        self.driver
            .on_transaction_committed(&self.world, &mut self.extra, commit);
    }

    fn on_transaction_aborted(&mut self, txn: RollbackTransaction, disposition: AbortDisposition) {
        self.driver
            .on_transaction_aborted(&self.world, &mut self.extra, txn, disposition);
    }

    fn on_frontier_committed(&mut self, committed: CompletedTick) {
        self.driver
            .on_frontier_committed(&self.world, &mut self.extra, committed);
    }
}
impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: RollbackState> NonDestructiveReconcile
    for BaryxHost<Dim, D, E>
{
    type Error = BaryxError;
    fn reconcile_entity(
        &mut self,
        entity: EntityKey,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, Self::Error> {
        self.as_backend_ref().reconcile_entity(entity, target)
    }
}
impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: PortableState<Dim>> PortableCheckpoint
    for BaryxHost<Dim, D, E>
{
    type Error = BaryxError;
    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        self.adapter
            .encode_checkpoint(&self.world, &self.driver, &self.extra, out)
    }
    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
        self.as_backend_ref().decode_checkpoint(bytes)
    }
}
#[cfg(feature = "character")]
pub(crate) fn map_reconcile_outcome(
    outcome: ReconcileOutcome,
    woke_body: bool,
) -> NonDestructiveOutcome {
    match outcome {
        ReconcileOutcome::Skipped => NonDestructiveOutcome::SkippedNoOp,
        ReconcileOutcome::SoftReconciled => {
            NonDestructiveOutcome::ReconciledPreservingWarmStart { woke_body }
        }
        ReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
    }
}
