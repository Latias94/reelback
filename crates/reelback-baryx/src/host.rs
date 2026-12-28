//! Rollback, portable checkpoints and reconciliation shared by both local worlds.
use crate::engine::{BaryxDim, BodyType, Engine, ReconcileOutcome, ReconcilePolicy};
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use baryx_foundation::binary::BinaryLimits;
use baryx_foundation::{error::PhysicsError, id::BodyId};
use reelback_core::{
    BeforeFrame, CompletedTick, DeterminismDiagnostics, EntityKey, NonDestructiveOutcome,
    NonDestructiveReconcile, PortableCheckpoint, QuarantineTable, ReconcileKinematics,
    ReconcileThresholds, RollbackBackend, StageDigestEntry,
};
use verim::fp_guard::DeterministicFpGuard;

use crate::metadata::{
    Deadbands, Metadata, TxError, compose_state_digest, finish_reconcile, validate_bindings,
    verify_step_index, verim_parity_digest,
};
use crate::origin::{
    BaryxError, DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES, EnvelopeEncodeInputs,
    MAX_RECYCLED_SNAPSHOT_POOL, OriginRegistry, decode_adapter_envelope, encode_adapter_envelope,
    next_host_id,
};

/// Persistent gameplay state outside the physics world. `Delta` is `Vec2` or `Vec3`.
pub trait BaryxRollbackExtra<Delta = baryx_foundation::math::Vec3> {
    /// Host-local reusable snapshot.
    type Snapshot;
    /// Only stateless participants may leave the capture slot empty.
    const IS_STATEFUL: bool = true;
    /// Write a complete snapshot, reusing storage from this host if present.
    fn capture(&self, slot: &mut Option<Self::Snapshot>) -> Result<(), BaryxError>;
    /// Restore all state captured by the corresponding snapshot.
    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), PhysicsError>;
    /// Deterministic extension digest, or None for stateless behavior.
    fn digest(&self) -> Option<[u8; 32]>;
    /// Serialize the portable trailer.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), BaryxError>;
    /// Validate and restore the full portable trailer.
    fn decode(&mut self, bytes: &[u8]) -> Result<(), BaryxError>;
    /// Rebase any local coordinates alongside the world.
    fn on_shift_origin(&mut self, delta: Delta) -> Result<(), PhysicsError>;
}
impl<Delta> BaryxRollbackExtra<Delta> for () {
    type Snapshot = ();
    const IS_STATEFUL: bool = false;
    fn capture(&self, slot: &mut Option<()>) -> Result<(), BaryxError> {
        *slot = None;
        Ok(())
    }
    fn restore(&mut self, _: &()) -> Result<(), PhysicsError> {
        Ok(())
    }
    fn digest(&self) -> Option<[u8; 32]> {
        None
    }
    fn encode(&self, _: &mut Vec<u8>) -> Result<(), BaryxError> {
        Ok(())
    }
    fn decode(&mut self, bytes: &[u8]) -> Result<(), BaryxError> {
        if bytes.is_empty() {
            Ok(())
        } else {
            Err(BaryxError::MalformedCheckpointFrame)
        }
    }
    fn on_shift_origin(&mut self, _: Delta) -> Result<(), PhysicsError> {
        Ok(())
    }
}

pub(crate) fn run_world_tx<Dim: BaryxDim, T, E: From<PhysicsError>>(
    world: &mut Dim::World,
    parity: Dim::Parity,
    run: impl FnOnce(&mut Dim::World) -> Result<T, E>,
) -> Result<T, TxError<E>> {
    let result = world.transaction(|world| {
        let value = run(world).map_err(TxError::Op)?;
        // Reapply the local budget before publishing a replacement world. A failed
        // reservation must still be able to roll back the entire operation.
        Dim::reserve(world, parity).map_err(|e| TxError::Op(e.into()))?;
        Ok(value)
    });
    // Baryx 0.5 drops its before-image without recycling CoW pages, even on abort.
    if result.is_err() {
        Dim::reserve(world, parity).map_err(TxError::Rescue)?;
    }
    result
}

/// Stateless tick logic. Keep mutable simulation state in the world or in E.
pub trait BaryxSimDriver<Dim: BaryxDim, E = ()> {
    /// Deterministic input for one player.
    type Input: Clone + PartialEq;
    /// Applies ordered player `inputs` and steps `world` forward by one fixed `dt` tick.
    ///
    /// Executed strictly inside [`DeterministicFpGuard::enter`]. Implementations MUST advance
    /// `world.step_index()` by strictly `+1` (`BaryxHost::step` returns
    /// [`BaryxError::StepIndexMismatch`] otherwise).
    fn step_world(
        &self,
        world: &mut Dim::World,
        entities: &BTreeMap<EntityKey, BodyId>,
        extra: &mut E,
        frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
    ) -> Result<(), PhysicsError>;

    /// Register the solver extension codecs needed by portable checkpoints.
    fn register_custom_constraints(
        &self,
        _extra: &E,
        _registry: &mut Dim::ConstraintRegistry,
    ) -> Result<(), PhysicsError> {
        Ok(())
    }
}

/// Composite rollback snapshot pairing a pooled world snapshot with full adapter
/// entity/quarantine/origin/diagnostic state and optional external controller state.
pub struct BaryxSnapshot<Dim: BaryxDim, X = ()> {
    world_snap: Dim::WorldSnapshot,
    reserved_parity: Dim::Parity,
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

/// First-party Tier-3 Baryx physics host adapter for `reelback-core` (ADR-0001, ADR-0005).
///
/// [`RollbackBackend::state_digest`] folds the `ExactInternal` physics digest
/// ([`Self::world_state_digest`]), [`Self::adapter_metadata_digest`] (entity bindings,
/// quarantine exit ticks, and origin offset/epoch), and any optional [`BaryxRollbackExtra::digest`]
/// so metadata drift never goes undetected.
pub struct BaryxHost<
    Dim: BaryxDim,
    D: BaryxSimDriver<Dim, E>,
    E: BaryxRollbackExtra<Dim::ShiftDelta> = (),
> {
    pub(crate) world: Dim::World,
    pub(crate) reserved_parity: Dim::Parity,
    driver: D,
    extra: E,
    dt: f32,
    host_id: u64,
    meta: Metadata,
    pub(crate) deadbands: Deadbands,
    binary_limits: BinaryLimits,
    max_envelope_bytes: usize,
    reconcile_policy: ReconcilePolicy,
    recycled_pool: Vec<(Dim::WorldSnapshot, Vec<StageDigestEntry>)>,
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim>> BaryxHost<Dim, D> {
    /// Creates a new Baryx host wrapping `world` and `driver` at fixed timestep `dt`.
    pub fn new(world: Dim::World, driver: D, dt: f32) -> Self {
        Self::with_extra(world, driver, (), dt)
    }
}
impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: BaryxRollbackExtra<Dim::ShiftDelta>>
    BaryxHost<Dim, D, E>
{
    /// Attaches a rollback participant to a new host.
    #[must_use]
    pub fn with_extra(world: Dim::World, driver: D, extra: E, dt: f32) -> Self {
        Self {
            world,
            reserved_parity: Dim::Parity::default(),
            driver,
            extra,
            dt,
            host_id: next_host_id(),
            meta: Metadata::default(),
            deadbands: Deadbands::default(),
            binary_limits: BinaryLimits::default(),
            max_envelope_bytes: DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES,
            reconcile_policy: ReconcilePolicy::default(),
            recycled_pool: Vec::new(),
        }
    }

    /// Access extension state.
    pub fn extra(&self) -> &E {
        &self.extra
    }
    /// Update extension state.
    pub fn extra_mut(&mut self) -> &mut E {
        &mut self.extra
    }

    /// Hashes ordered entity/body bindings, quarantine exit ticks, and the origin offset and epoch.
    pub fn adapter_metadata_digest(&self) -> [u8; 32] {
        self.meta.digest(Dim::MAGIC)
    }

    /// Computes the raw Baryx `ExactInternal` physics-only digest without adapter metadata
    /// or rollback extension state.
    pub fn world_state_digest(&self) -> Result<[u8; 32], BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        Ok(Dim::digest(&self.world)?)
    }

    /// Enables or disables `baryx` 6-stage `DeterminismLog` capture.
    pub fn set_determinism_log_enabled(&mut self, enabled: bool) -> Result<(), BaryxError> {
        Ok(self.world.set_log(enabled)?)
    }

    /// Returns the currently active `baryx` non-destructive [`ReconcilePolicy`].
    pub const fn reconcile_policy(&self) -> ReconcilePolicy {
        self.reconcile_policy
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
                ..self.deadbands.thresholds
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
        entity: EntityKey,
        desc: Dim::BodyDesc,
    ) -> Result<BodyId, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        self.meta.ensure_unbound(entity)?;
        let id = self.world.create(desc, entity.network_id.get())?;
        self.meta.bind(entity, id);
        Ok(id)
    }

    /// Bind a live body after checking uniqueness and its canonical network ID.
    pub fn bind_existing_body(&mut self, entity: EntityKey, id: BodyId) -> Result<(), BaryxError> {
        self.check_live(id)?;
        self.meta.ensure_unbound(entity)?;
        self.bind_checked(entity, id)
    }

    fn check_live(&self, id: BodyId) -> Result<(), BaryxError> {
        if id.is_null() || !self.world.exists(id) {
            return Err(BaryxError::UnknownBody(id));
        }
        Ok(())
    }

    fn bind_checked(&mut self, entity: EntityKey, id: BodyId) -> Result<(), BaryxError> {
        if let Some(&owner) = self.meta.bindings.reverse.get(&id)
            && owner != entity
        {
            return Err(BaryxError::DuplicateBody(id));
        }
        if self.world.body_user_data(id) != Some(entity.network_id.get()) {
            return Err(BaryxError::UserDataMismatch);
        }
        if self.body_id(entity) != Some(id) {
            self.meta.bind(entity, id);
        }
        Ok(())
    }

    /// Unbind a non-quarantined entity without destroying its physics body.
    pub fn unbind_replicated_body(&mut self, entity: EntityKey) -> Result<BodyId, BaryxError> {
        let id = self.meta.active_body(entity)?;
        self.meta.unbind(entity, id);
        Ok(id)
    }

    /// Replace a non-quarantined binding after validating the new body's identity.
    pub fn rebind_replicated_body(
        &mut self,
        entity: EntityKey,
        new_body: BodyId,
    ) -> Result<BodyId, BaryxError> {
        let old = self.meta.active_body(entity)?;
        self.check_live(new_body)?;
        self.bind_checked(entity, new_body)?;
        Ok(old)
    }

    /// Resolves the `BodyId` for `entity`.
    pub fn body_id(&self, entity: EntityKey) -> Option<BodyId> {
        self.entities().get(&entity).copied()
    }

    #[cfg(feature = "vehicle")]
    pub(crate) fn is_body_quarantined(&self, id: BodyId) -> bool {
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
        entity: EntityKey,
        exit_tick: CompletedTick,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let id = self.meta.body(entity)?;
        let enabled = self
            .world
            .is_body_enabled(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        self.set_enabled_checked(id, false)?;
        let visibility = Arc::make_mut(&mut self.meta.visibility);
        if !enabled && !visibility.quarantine.is_quarantined(entity) {
            visibility.previously_disabled.insert(entity);
        }
        visibility.quarantine.quarantine_on_exit(entity, exit_tick);
        Ok(())
    }

    /// Restore the original enabled flag. Return false for an already active binding.
    pub fn reenter_entity(&mut self, entity: EntityKey) -> Result<bool, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let id = self.meta.body(entity)?;
        if !self.quarantine().is_quarantined(entity) {
            return Ok(false);
        }
        self.set_enabled_checked(
            id,
            !self.meta.visibility.previously_disabled.contains(&entity),
        )?;
        let visibility = Arc::make_mut(&mut self.meta.visibility);
        visibility.quarantine.cancel_on_reentry(entity);
        visibility.previously_disabled.remove(&entity);
        Ok(true)
    }
    fn set_enabled_checked(&mut self, id: BodyId, enabled: bool) -> Result<(), BaryxError> {
        Dim::set_body_enabled_synced(&mut self.world, self.reserved_parity, id, enabled)
    }

    /// Destroy eligible bindings atomically after validating all handles.
    pub fn reclaim_quarantined(
        &mut self,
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
            self.check_live(id)?;
            bodies.push(id);
        }
        run_world_tx::<Dim, _, BaryxError>(&mut self.world, self.reserved_parity, |world| {
            for &id in &bodies {
                world.destroy_body(id)?;
            }
            Ok(Dim::sync(world)?)
        })?;
        let mut destroyed = Vec::with_capacity(eligible.len());
        for ((entity, exit_tick), id) in eligible.into_iter().zip(bodies) {
            let visibility = Arc::make_mut(&mut self.meta.visibility);
            visibility.quarantine.confirm_reclaimed(entity, exit_tick);
            visibility.previously_disabled.remove(&entity);
            self.meta.unbind(entity, id);
            destroyed.push(entity);
        }
        Ok(destroyed)
    }

    /// Applies a single-owner floating-origin shift `delta` to `Dim::World` and rollback extensions
    /// atomically (capturing a joint backup snapshot so any failure restores pre-shift state).
    pub fn shift_origin(&mut self, delta: Dim::ShiftDelta) -> Result<u32, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let delta_f64 = Dim::displacement(delta);
        if !delta_f64.iter().all(|x| x.is_finite()) {
            return Err(BaryxError::InvalidKinematics);
        }
        let next_origin = self.meta.origin.prepare_shift(delta_f64)?;

        self.with_extra_transaction(|world, extra| {
            world.shift_origin(delta)?;
            extra.on_shift_origin(delta)?;
            Dim::sync(world)?;
            Ok(())
        })?;
        self.meta.origin = next_origin;
        Ok(next_origin.epoch())
    }

    fn with_extra_transaction(
        &mut self,
        run: impl FnOnce(&mut Dim::World, &mut E) -> Result<(), BaryxError>,
    ) -> Result<(), BaryxError> {
        let mut before = None;
        self.capture_extra(&mut before)?;
        let result = run_world_tx::<Dim, _, _>(&mut self.world, self.reserved_parity, |world| {
            run(world, &mut self.extra)
        });
        if result.is_err()
            && let Some(snapshot) = before
        {
            self.extra
                .restore(&snapshot)
                .map_err(|_| BaryxError::RollbackRescueFailed)?;
        }
        result.map_err(Into::into)
    }

    fn constraint_registry(&self) -> Result<Dim::ConstraintRegistry, PhysicsError> {
        let mut registry = Dim::ConstraintRegistry::default();
        self.driver
            .register_custom_constraints(&self.extra, &mut registry)?;
        Ok(registry)
    }

    fn capture_extra(&self, slot: &mut Option<E::Snapshot>) -> Result<(), BaryxError> {
        self.extra.capture(slot)?;
        if E::IS_STATEFUL && slot.is_none() {
            return Err(BaryxError::InvalidExtraSnapshot);
        }
        Ok(())
    }
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: BaryxRollbackExtra<Dim::ShiftDelta>>
    RollbackBackend for BaryxHost<Dim, D, E>
{
    type Effect = ();
    type Snapshot = BaryxSnapshot<Dim, E::Snapshot>;
    type Input = D::Input;
    type Error = BaryxError;

    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(BeforeFrame(self.world.step_index()))
    }

    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let entry = slot.get_or_insert_with(|| {
            let (world_snap, cached_stages) = self.recycled_pool.pop().unwrap_or_default();
            BaryxSnapshot {
                world_snap,
                reserved_parity: Dim::Parity::default(),
                host_id: 0,
                meta: Metadata {
                    bindings: self.meta.bindings.clone(),
                    visibility: self.meta.visibility.clone(),
                    origin: self.meta.origin,
                    cached_stages,
                },
                extra: None,
            }
        });
        if entry.host_id != self.host_id {
            entry.extra = None;
        }
        // Never publish a mixture of the old world and a partially updated extension.
        if let Err(error) = self.capture_extra(&mut entry.extra) {
            self.recycle_slot(slot);
            return Err(error);
        }
        self.world.capture_snapshot(&mut entry.world_snap);
        entry.reserved_parity = self.reserved_parity;
        entry.host_id = self.host_id;
        entry.meta.copy_from(&self.meta);
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        if E::IS_STATEFUL && snapshot.extra.is_none() {
            return Err(BaryxError::InvalidExtraSnapshot);
        }
        self.world.restore_snapshot(&snapshot.world_snap)?;
        self.reserved_parity = snapshot.reserved_parity;
        if let Some(extra) = snapshot.extra.as_ref() {
            self.extra.restore(extra)?;
        }
        Dim::sync(&mut self.world)?;
        self.meta.copy_from(&snapshot.meta);
        Ok(())
    }

    fn recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>) {
        if let Some(mut snap) = slot.take() {
            self.world.recycle_snapshot(&mut snap.world_snap);
            // Retain only reusable buffers. A pooled slot must not pin old registries.
            if self.recycled_pool.len() < MAX_RECYCLED_SNAPSHOT_POOL {
                snap.meta.cached_stages.clear();
                self.recycled_pool
                    .push((snap.world_snap, snap.meta.cached_stages));
            }
        }
    }

    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[Self::Input],
        _: &mut reelback_core::StepContext<'_, ()>,
    ) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let before = self.world.step_index();
        verify_step_index(frame.get(), before)?;
        self.driver.step_world(
            &mut self.world,
            &self.meta.bindings.entities,
            &mut self.extra,
            frame,
            self.dt,
            inputs,
        )?;
        verify_step_index(before.wrapping_add(1), self.world.step_index())?;
        self.world.stages(&mut self.meta.cached_stages);
        Ok(())
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let world_digest = Dim::digest(&self.world)?;
        let meta_digest = self.adapter_metadata_digest();
        Ok(compose_state_digest(
            Dim::DOMAIN,
            world_digest,
            meta_digest,
            self.extra.digest(),
        ))
    }
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: BaryxRollbackExtra<Dim::ShiftDelta>>
    NonDestructiveReconcile for BaryxHost<Dim, D, E>
{
    type Error = BaryxError;

    fn reconcile_entity(
        &mut self,
        entity: EntityKey,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let id = self.meta.body(entity)?;
        let body_type = self.world.body_type(id);
        // Quarantine & static safety: baryx::reconcile_body_state rejects Static and SET_DISABLED.
        if !self
            .world
            .is_body_enabled(id)
            .ok_or(BaryxError::UnknownBody(id))?
            || self.quarantine().is_quarantined(entity)
            || body_type == Some(BodyType::Static)
        {
            return Ok(NonDestructiveOutcome::SkippedDisabledOrStatic);
        }

        let local_pos = self.meta.origin.global_to_local(target.position);
        let correction = Dim::correction(&self.world, id, local_pos, target)?;
        let was_awake = self.world.is_body_awake(id) == Some(true);
        let is_dynamic = body_type == Some(BodyType::Dynamic);
        let sleep_matches = !is_dynamic || was_awake != target.authoritative_sleeping;

        // Skip all writes inside the deadband to preserve resting stacks.
        let db = &self.deadbands;
        if correction.pos_sq <= db.pos_sq
            && correction.angle <= db.thresholds.deadband_rot_rad
            && correction.vel_sq <= db.vel_sq
            && correction.ang_vel_sq <= db.ang_vel_sq
            && sleep_matches
        {
            return Ok(NonDestructiveOutcome::SkippedNoOp);
        }

        // Reject hard corrections before taking a transaction snapshot.
        if db.escalate
            && !self
                .reconcile_policy
                .allows_soft(correction.pos_sq, correction.angle)
        {
            return Ok(NonDestructiveOutcome::RequiresHardRollback);
        }

        // Apply small velocities even when an authoritative wake breaks sleep.
        let mut step_policy = self.reconcile_policy;
        if is_dynamic && !was_awake && !target.authoritative_sleeping {
            step_policy.preserve_sleep = false;
        }

        let result = run_world_tx::<Dim, _, _>(&mut self.world, self.reserved_parity, |world| {
            let outcome = world.reconcile(id, correction, step_policy)?;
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
            Dim::sync(world)?;
            Ok(match outcome {
                ReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
                _ => NonDestructiveOutcome::ReconciledPreservingWarmStart {
                    woke_body: !was_awake && world.is_body_awake(id) == Some(true),
                },
            })
        });
        finish_reconcile(result)
    }
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: BaryxRollbackExtra<Dim::ShiftDelta>>
    PortableCheckpoint for BaryxHost<Dim, D, E>
{
    type Error = BaryxError;

    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        validate_bindings(self.entities(), self.quarantine(), |id| {
            (
                self.world.is_body_enabled(id),
                self.world.body_user_data(id),
            )
        })?;
        let registry = self.constraint_registry()?;
        let mut world_bytes = Vec::new();
        self.world.encode(&mut world_bytes, &registry)?;
        let mut extra_bytes = Vec::new();
        self.extra.encode(&mut extra_bytes)?;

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
        Ok(BeforeFrame(self.world.step_index()))
    }

    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let decoded = decode_adapter_envelope(Dim::MAGIC, bytes, self.max_envelope_bytes)?;
        let registry = self.constraint_registry()?;
        let limits = self.binary_limits;
        let parity = self.reserved_parity;
        self.with_extra_transaction(|world, extra| {
            world.decode(decoded.world_bytes, &registry, limits)?;
            validate_bindings(&decoded.entities, &decoded.quarantine, |id| {
                (world.is_body_enabled(id), world.body_user_data(id))
            })
            .map_err(|_| BaryxError::MalformedCheckpointFrame)?;
            Dim::sync(world)?;
            Dim::validate_checkpoint_capacity(world, parity)?;
            extra.decode(decoded.extra_bytes)?;
            Ok(())
        })?;
        self.meta.commit_decoded_envelope(decoded);
        self.world.stages(&mut self.meta.cached_stages);
        Ok(BeforeFrame(self.world.step_index()))
    }
}

impl<Dim: BaryxDim, D: BaryxSimDriver<Dim, E>, E: BaryxRollbackExtra<Dim::ShiftDelta>>
    DeterminismDiagnostics for BaryxHost<Dim, D, E>
{
    fn stage_digests(&self) -> &[StageDigestEntry] {
        &self.meta.cached_stages
    }

    fn parity_digest(&self) -> [u8; 32] {
        verim_parity_digest()
    }
}

// Stable Rust lacks implementable trait aliases. Preserve the short impl syntax
// while generic hosts depend only on BaryxSimDriver<Dim, E>.
macro_rules! driver_alias {
    ($name:ident,$dim:ty,$world:ty,$registry:ty) => {
        /// Dimension-specific shorthand for implementing `BaryxSimDriver`.
        pub trait $name<E = ()> {
            /// Deterministic input for one player.
            type Input: Clone + PartialEq;
            /// Advance exactly one tick with the ordered player inputs.
            fn step_world(
                &self,
                world: &mut $world,
                entities: &BTreeMap<EntityKey, BodyId>,
                extra: &mut E,
                frame: BeforeFrame,
                dt: f32,
                inputs: &[Self::Input],
            ) -> Result<(), PhysicsError>;
            /// Register codecs used for portable checkpoints.
            fn register_custom_constraints(
                &self,
                _extra: &E,
                _registry: &mut $registry,
            ) -> Result<(), PhysicsError> {
                Ok(())
            }
        }
        impl<T: $name<E>, E> BaryxSimDriver<$dim, E> for T {
            type Input = T::Input;
            fn step_world(
                &self,
                world: &mut $world,
                entities: &BTreeMap<EntityKey, BodyId>,
                extra: &mut E,
                frame: BeforeFrame,
                dt: f32,
                inputs: &[Self::Input],
            ) -> Result<(), PhysicsError> {
                $name::step_world(self, world, entities, extra, frame, dt, inputs)
            }
            fn register_custom_constraints(
                &self,
                extra: &E,
                registry: &mut $registry,
            ) -> Result<(), PhysicsError> {
                $name::register_custom_constraints(self, extra, registry)
            }
        }
    };
}
#[cfg(feature = "2d")]
driver_alias!(
    BaryxSimDriver2d,
    crate::Dim2d,
    baryx_2d::World2d,
    baryx_2d::CustomConstraintRegistry2d
);
#[cfg(feature = "3d")]
driver_alias!(
    BaryxSimDriver3d,
    crate::Dim3d,
    baryx_3d::World3d,
    baryx_3d::CustomConstraintRegistry3d
);

#[cfg(any(feature = "character", feature = "vehicle"))]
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
