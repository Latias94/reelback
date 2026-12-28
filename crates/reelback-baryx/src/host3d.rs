//! Tier-3 3D `baryx-3d` adapter implementing `RollbackBackend`, `NonDestructiveReconcile`,
//! `PortableCheckpoint` (`RBBX3D02` wrapping `BARYXWLD v1` + adapter registries + extra state),
//! `DeterminismDiagnostics` (6-stage `DeterminismLog`), canonical `user_data` mapping, and
//! zero-phantom-wall AOI quarantine.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use baryx_3d::{
    BodyDesc3d, BodyId, BodyPose3d, BodyType, CustomConstraintRegistry3d, DigestMode, PhysicsError,
    Quat, ReconcileOutcome as BaryxReconcileOutcome, ReconcilePolicy, Vec3, World3d,
    World3dSnapshot,
};
use baryx_foundation::binary::BinaryLimits;
use reelback_core::{
    BeforeFrame, CompletedTick, DeterminismDiagnostics, EntityKey, NonDestructiveOutcome,
    NonDestructiveReconcile, PortableCheckpoint, QuarantineTable, ReconcileKinematics,
    ReconcileThresholds, RollbackBackend, StageDigestEntry,
};
use verim::fp_guard::DeterministicFpGuard;

use crate::host_common::{
    HostCore, ReconcileAbort, SnapshotMeta, TxError, compose_state_digest, finish_reconcile,
    validate_bindings, verify_pre_step_index, verify_step_index, verim_parity_digest,
};
use crate::origin::{
    BaryxCapacityParity, BaryxError, EnvelopeEncodeInputs, MAX_RECYCLED_SNAPSHOT_POOL,
    OriginRegistry, decode_adapter_envelope, encode_adapter_envelope,
};

/// Framing magic wrapping `OriginRegistry` + `entities` + `QuarantineTable` + `BARYXWLD v1` + extra state.
const CHECKPOINT_ENVELOPE_MAGIC: &[u8; 8] = b"RBBX3D02";
/// Domain tag separating 3D composite `RollbackBackend::state_digest` hashes.
const STATE_DIGEST_DOMAIN_3D: &[u8] = b"reelback.baryx3d.state_digest.v2";

#[derive(Clone, Copy)]
enum WorldTx {
    Mutate,
    DecodeCheckpoint,
}

fn run_world_tx<T, E>(
    world: &mut World3d,
    parity: Option<BaryxCapacityParity>,
    kind: WorldTx,
    run: impl FnOnce(&mut World3d) -> Result<T, E>,
) -> Result<T, TxError<E>> {
    let result = world.try_sync_transaction(|world| run(world).map_err(TxError::Op));
    // Until baryx 0.6, replenish CoW pages and roots dropped with the unrecycled
    // before snapshot in baryx-3d 0.5.0's try_sync_transaction.
    if let Some(p) = parity
        && (result.is_err() || matches!(kind, WorldTx::Mutate))
    {
        // A failed refill leaves the host unable to honor its rollback budget.
        world
            .reserve_rollback_capacity(p.bodies, p.shapes, p.pairs, p.pages)
            .map_err(TxError::Rescue)?;
    }
    result
}

crate::host_common::rollback_extra!(BaryxRollbackExtra3d, Vec3);

/// Stateless tick logic. Keep mutable simulation state in the world or in E.
pub trait BaryxSimDriver3d<E: BaryxRollbackExtra3d = ()> {
    /// Deterministic input for one player.
    type Input: Clone + PartialEq;
    /// Applies ordered player `inputs` and steps `world` forward by one fixed `dt` tick.
    ///
    /// Executed strictly inside [`DeterministicFpGuard::enter`]. Implementations MUST advance
    /// `world.step_index()` by strictly `+1` (`BaryxHost3d::step` returns
    /// [`BaryxError::StepIndexMismatch`] otherwise).
    fn step_world(
        &self,
        world: &mut World3d,
        entities: &BTreeMap<EntityKey, BodyId>,
        extra: &mut E,
        frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
    ) -> Result<(), PhysicsError>;

    /// Registers codecs for any `baryx-3d` custom solver constraints (such as
    /// `baryx_vehicle::VehicleController3d::register_codec`) so `BARYXWLD v1` portable
    /// checkpoints can encode and decode worlds containing solver-coupled extensions.
    fn register_custom_constraints(
        &self,
        _extra: &E,
        _registry: &mut CustomConstraintRegistry3d,
    ) -> Result<(), PhysicsError> {
        Ok(())
    }
}

/// Composite 3D rollback snapshot pairing a pooled [`World3dSnapshot`] with full adapter
/// entity/quarantine/origin/diagnostic state and optional external controller state.
pub struct BaryxSnapshot3d<X = ()> {
    world_snap: World3dSnapshot,
    reserved_parity: Option<BaryxCapacityParity>,
    meta: SnapshotMeta,
    extra: Option<X>,
}

impl<X> BaryxSnapshot3d<X> {
    /// Pooled `baryx-3d` CoW world snapshot recycled via `World3d::recycle_snapshot`.
    #[must_use]
    pub fn world_snap(&self) -> &World3dSnapshot {
        &self.world_snap
    }
    /// Snapshotted `EntityKey -> BodyId` registry.
    #[must_use]
    pub fn entities(&self) -> &BTreeMap<EntityKey, BodyId> {
        &self.meta.entities
    }
    /// Snapshotted zero-phantom-wall quarantine table.
    #[must_use]
    pub fn quarantine(&self) -> &QuarantineTable {
        &self.meta.quarantine
    }
    /// Snapshotted single-owner floating-origin registry.
    #[must_use]
    pub fn origin(&self) -> &OriginRegistry {
        &self.meta.origin
    }
    /// Snapshotted per-stage determinism digests (preserved across `export_confirmed_portable_checkpoint`).
    #[must_use]
    pub fn cached_stages(&self) -> &[StageDigestEntry] {
        &self.meta.cached_stages
    }
    /// Optional external controller snapshot (e.g. `CharacterVirtual3d`).
    #[must_use]
    pub fn extra(&self) -> Option<&X> {
        self.extra.as_ref()
    }
}

/// First-party Tier-3 `baryx-3d` physics host adapter for `reelback-core` (ADR-0001, ADR-0005).
///
/// [`RollbackBackend::state_digest`] folds the `ExactInternal` physics digest
/// ([`Self::world_state_digest`]), [`Self::adapter_metadata_digest`] (entity bindings,
/// quarantine exit ticks, and origin offset/epoch), and any optional [`BaryxRollbackExtra3d::digest`]
/// so metadata drift never goes undetected.
pub struct BaryxHost3d<D: BaryxSimDriver3d<E>, E: BaryxRollbackExtra3d = ()> {
    world: World3d,
    reserved_parity: Option<BaryxCapacityParity>,
    driver: D,
    extra: E,
    dt: f32,
    core: HostCore,
    reconcile_policy: ReconcilePolicy,
    recycled_pool: Vec<BaryxSnapshot3d<E::Snapshot>>,
}

impl<D: BaryxSimDriver3d> BaryxHost3d<D> {
    /// Creates a new 3D Baryx host wrapping `world` and `driver` at fixed timestep `dt`.
    #[must_use]
    pub fn new(world: World3d, driver: D, dt: f32) -> Self {
        Self::with_extra(world, driver, (), dt)
    }
}
impl<D: BaryxSimDriver3d<E>, E: BaryxRollbackExtra3d> BaryxHost3d<D, E> {
    /// Attaches a rollback participant to a new host.
    pub fn with_extra(world: World3d, driver: D, extra: E, dt: f32) -> Self {
        Self {
            world,
            reserved_parity: None,
            driver,
            extra,
            dt,
            core: HostCore::new(),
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
    #[must_use]
    pub fn adapter_metadata_digest(&self) -> [u8; 32] {
        self.core.adapter_metadata_digest(CHECKPOINT_ENVELOPE_MAGIC)
    }

    /// Computes the raw `baryx-3d` `ExactInternal` physics-only digest without adapter metadata
    /// or rollback extension state.
    pub fn world_state_digest(&self) -> Result<[u8; 32], BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        self.world
            .state_digest(DigestMode::ExactInternal)
            .map_err(Into::into)
    }

    /// Reserves identical rollback capacities across peers for Mode A `ExactInternal` parity.
    pub fn reserve_capacity_parity(
        &mut self,
        parity: BaryxCapacityParity,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        self.world.reserve_rollback_capacity(
            parity.bodies,
            parity.shapes,
            parity.pairs,
            parity.pages,
        )?;
        self.reserved_parity = Some(parity);
        Ok(())
    }

    /// Enables or disables `baryx` 6-stage `DeterminismLog` capture.
    pub fn set_determinism_log_enabled(&mut self, enabled: bool) -> Result<(), BaryxError> {
        let mut cfg = *self.world.config();
        cfg.enable_determinism_log = enabled;
        self.world.set_config(cfg)?;
        Ok(())
    }

    /// Returns the currently active `baryx` non-destructive [`ReconcilePolicy`].
    #[inline]
    #[must_use]
    pub const fn reconcile_policy(&self) -> ReconcilePolicy {
        self.reconcile_policy
    }

    /// Exports Mode B [`ReconcileThresholds`] derived directly from this host's active
    /// `ReconcilePolicy` and deadband settings so `classify_reconcile_zone` and
    /// `NonDestructiveReconcile::reconcile_entity` share a single source of truth with zero dead zone.
    #[must_use]
    pub fn reconcile_thresholds(&self) -> ReconcileThresholds {
        self.core.deadbands.to_thresholds(
            self.reconcile_policy.position_snap_threshold,
            self.reconcile_policy.rotation_snap_threshold,
            self.reconcile_policy.preserve_warm_start,
        )
    }

    /// Configures `baryx` non-destructive [`ReconcilePolicy`] and Mode B deadband thresholds.
    ///
    /// Sets both linear and angular velocity deadbands to `deadband_vel_mps` (use
    /// [`Self::set_deadband_ang_vel_rad_s`] afterwards if angular deadband should differ).
    pub fn set_reconcile_policy(
        &mut self,
        policy: ReconcilePolicy,
        deadband_pos_m: f64,
        deadband_rot_rad: f32,
        deadband_vel_mps: f32,
        escalate_teleport_to_hard_rollback: bool,
    ) -> Result<(), BaryxError> {
        policy.validate()?;
        self.core.deadbands.update(
            deadband_pos_m,
            deadband_rot_rad,
            deadband_vel_mps,
            deadband_vel_mps,
            escalate_teleport_to_hard_rollback,
        )?;
        self.reconcile_policy = policy;
        Ok(())
    }

    /// Overrides the angular velocity deadband (rad/s) independently of linear velocity deadband.
    pub fn set_deadband_ang_vel_rad_s(&mut self, rad_s: f32) -> Result<(), BaryxError> {
        self.core.deadbands.set_ang_vel_deadband(rad_s)
    }

    /// Configures defensive `BinaryLimits` enforced when decoding `BARYXWLD v1` checkpoints.
    pub fn set_binary_limits(&mut self, limits: BinaryLimits) {
        self.core.binary_limits = limits;
    }

    /// Configures maximum permitted total byte size for **reassembled** portable checkpoint
    /// envelopes (default `4 MiB`; chunk large payloads via `reelback_core::BulkChunkSender`
    /// when transport `PayloadLimits::max_reliable_message` is smaller).
    pub fn set_max_checkpoint_envelope_bytes(&mut self, max_bytes: usize) {
        self.core.max_envelope_bytes = max_bytes;
    }

    /// Read-only access to the underlying [`World3d`].
    #[inline]
    #[must_use]
    pub const fn world(&self) -> &World3d {
        &self.world
    }

    /// Mutable access to the underlying [`World3d`].
    #[inline]
    pub fn world_mut(&mut self) -> &mut World3d {
        &mut self.world
    }

    /// Read-only access to the gameplay simulation driver.
    #[inline]
    #[must_use]
    pub const fn driver(&self) -> &D {
        &self.driver
    }

    /// Mutable access to the gameplay simulation driver.
    #[inline]
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Read-only access to the `EntityKey -> BodyId` mapping.
    #[inline]
    #[must_use]
    pub const fn entities(&self) -> &BTreeMap<EntityKey, BodyId> {
        &self.core.entities
    }

    /// Read-only access to the zero-phantom-wall [`QuarantineTable`].
    #[inline]
    #[must_use]
    pub const fn quarantine(&self) -> &QuarantineTable {
        &self.core.quarantine
    }

    /// Read-only access to the single-owner [`OriginRegistry`].
    #[inline]
    #[must_use]
    pub const fn origin(&self) -> &OriginRegistry {
        &self.core.origin
    }

    /// Number of warmed snapshot shells currently cached in the host recycle pool.
    #[inline]
    #[must_use]
    pub fn recycled_pool_len(&self) -> usize {
        self.recycled_pool.len()
    }

    /// Creates a body in `World3d` while enforcing unique `EntityKey` binding and canonical
    /// `user_data = entity.network_id.get()` so `ExactInternal` digests match across peers (ADR-0001).
    pub fn create_replicated_body(
        &mut self,
        entity: EntityKey,
        mut desc: BodyDesc3d,
    ) -> Result<BodyId, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        self.core.ensure_unbound_entity(entity)?;
        desc.user_data = entity.network_id.get();
        let id = self.world.create_body(desc)?;
        self.core.insert_new_binding(entity, id);
        Ok(id)
    }

    /// Binds an existing live `BodyId` to `entity` (e.g. for vehicle chassis created before host setup).
    ///
    /// Enforces handle validity, unique `EntityKey`, unique `BodyId` (zero handle aliasing), and
    /// canonical `user_data == entity.network_id.get()`.
    pub fn bind_existing_body(&mut self, entity: EntityKey, id: BodyId) -> Result<(), BaryxError> {
        let exists = !id.is_null() && self.world.body_transform(id).is_some();
        let user_data = if exists {
            self.world.body_user_data(id)
        } else {
            None
        };
        self.core
            .bind_existing_checked(entity, id, exists, user_data)
    }

    /// Atomically unbinds `entity` from this adapter without destroying the underlying physics
    /// body, returning the previously bound `BodyId`.
    ///
    /// Rejects unknown or quarantined entities cleanly without mutating the registry.
    pub fn unbind_replicated_body(&mut self, entity: EntityKey) -> Result<BodyId, BaryxError> {
        self.core.unbind_replicated_body(entity)
    }

    /// Atomically rebinds an existing non-quarantined `entity` to a live `new_body` (for example
    /// when rebuilding a dynamic/static or compound body), returning the previously bound `BodyId`.
    ///
    /// Enforces `entity` bound and not quarantined, `new_body` live in `world`, unaliased by any
    /// other entity, and `user_data == entity.network_id.get()`. On failure the original mapping
    /// and revision counter remain untouched.
    pub fn rebind_replicated_body(
        &mut self,
        entity: EntityKey,
        new_body: BodyId,
    ) -> Result<BodyId, BaryxError> {
        let exists = !new_body.is_null() && self.world.body_transform(new_body).is_some();
        let user_data = if exists {
            self.world.body_user_data(new_body)
        } else {
            None
        };
        self.core
            .rebind_replicated_body(entity, new_body, exists, user_data)
    }

    /// Resolves the `BodyId` for `entity`.
    #[inline]
    #[must_use]
    pub fn body_id(&self, entity: EntityKey) -> Option<BodyId> {
        self.core.entities.get(&entity).copied()
    }

    /// Immediately disables live collision (`set_body_enabled(false)`) and places `entity` into
    /// rollback-safe quarantine at `exit_tick`, eliminating phantom solid walls on AOI exit (ADR-0005).
    pub fn quarantine_entity(
        &mut self,
        entity: EntityKey,
        exit_tick: CompletedTick,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let id = self
            .body_id(entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;
        let enabled = self
            .world
            .is_body_enabled(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        self.set_enabled_checked(id, false)?;
        self.core.record_quarantine(entity, exit_tick, enabled);
        Ok(())
    }

    /// Restore the original enabled flag. Return false for an already active binding.
    pub fn reenter_entity(&mut self, entity: EntityKey) -> Result<bool, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let id = self
            .body_id(entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;
        if !self.core.quarantine.is_quarantined(entity) {
            return Ok(false);
        }
        self.set_enabled_checked(id, !self.core.previously_disabled.contains(&entity))?;
        self.core.cancel_quarantine(entity);
        Ok(true)
    }
    fn set_enabled_checked(&mut self, id: BodyId, enabled: bool) -> Result<(), BaryxError> {
        run_world_tx(
            &mut self.world,
            self.reserved_parity,
            WorldTx::Mutate,
            |world| -> Result<(), BaryxError> {
                world.set_body_enabled(id, enabled)?;
                world.sync_queries()?;
                Ok(())
            },
        )
        .map_err(Into::into)
    }

    /// Destroy eligible bindings atomically after validating all handles.
    pub fn reclaim_quarantined(
        &mut self,
        committed: CompletedTick,
    ) -> Result<Vec<EntityKey>, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let plan = self
            .core
            .plan_reclaim(committed, |id| self.world.body_transform(id).is_some())?;
        if plan.entries.is_empty() {
            return Ok(Vec::new());
        }
        if plan.has_live {
            run_world_tx(
                &mut self.world,
                self.reserved_parity,
                WorldTx::Mutate,
                |world| -> Result<(), BaryxError> {
                    for item in &plan.entries {
                        if let Some(id) = item.body {
                            world.destroy_body(id)?;
                        }
                    }
                    world.sync_queries()?;
                    Ok(())
                },
            )?;
        }
        Ok(self.core.commit_reclaimed(&plan))
    }

    /// Applies a single-owner floating-origin shift `delta` to `World3d` and rollback extensions
    /// atomically (capturing a joint backup snapshot so any failure restores pre-shift state).
    pub fn shift_origin(&mut self, delta: Vec3) -> Result<u32, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        if !delta.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        let delta_f64 = [f64::from(delta.x), f64::from(delta.y), f64::from(delta.z)];
        let next_origin = self.core.origin.prepare_shift(delta_f64)?;

        self.with_extra_transaction(WorldTx::Mutate, |world, extra| {
            world.shift_origin(delta)?;
            extra.on_shift_origin(delta)?;
            world.sync_queries()?;
            Ok(())
        })?;
        self.core.origin = next_origin;
        Ok(next_origin.epoch())
    }

    fn with_extra_transaction(
        &mut self,
        kind: WorldTx,
        run: impl FnOnce(&mut World3d, &mut E) -> Result<(), BaryxError>,
    ) -> Result<(), BaryxError> {
        let mut before = None;
        self.extra.capture(&mut before);
        let result = run_world_tx(&mut self.world, self.reserved_parity, kind, |world| {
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

    fn refresh_stage_digests(&mut self) {
        self.core.cached_stages.clear();
        for entry in self.world.last_determinism_log().entries() {
            self.core.cached_stages.push(StageDigestEntry {
                step_index: entry.step_index,
                stage_id: entry.stage as u8,
                digest: entry.digest,
            });
        }
    }
}

impl<D: BaryxSimDriver3d<E>, E: BaryxRollbackExtra3d> RollbackBackend for BaryxHost3d<D, E> {
    type Snapshot = BaryxSnapshot3d<E::Snapshot>;
    type Input = D::Input;
    type Error = BaryxError;

    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(BeforeFrame(self.world.step_index()))
    }

    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let entry = slot.get_or_insert_with(|| {
            self.recycled_pool.pop().unwrap_or_else(|| BaryxSnapshot3d {
                world_snap: World3dSnapshot::default(),
                reserved_parity: None,
                meta: SnapshotMeta::new(),
                extra: None,
            })
        });
        self.world.capture_snapshot(&mut entry.world_snap);
        entry.reserved_parity = self.reserved_parity;
        if entry.meta.host_id != self.core.host_id {
            entry.extra = None;
        }
        entry.meta.capture_from(&self.core);
        self.extra.capture(&mut entry.extra);
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        self.world.restore_snapshot(&snapshot.world_snap)?;
        self.reserved_parity = snapshot.reserved_parity;
        if let Some(extra) = snapshot.extra.as_ref() {
            self.extra.restore(extra)?;
        }
        self.world.sync_queries()?;
        snapshot.meta.restore_into(&mut self.core);
        Ok(())
    }

    fn recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>) {
        if let Some(mut snap) = slot.take() {
            self.world.recycle_snapshot(&mut snap.world_snap);
            snap.meta.reset_for_pool();
            snap.extra = None;
            if self.recycled_pool.len() < MAX_RECYCLED_SNAPSHOT_POOL {
                self.recycled_pool.push(snap);
            }
        }
    }

    fn step(&mut self, frame: BeforeFrame, inputs: &[Self::Input]) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let before = self.world.step_index();
        verify_pre_step_index(frame.get(), before)?;
        self.driver.step_world(
            &mut self.world,
            &self.core.entities,
            &mut self.extra,
            frame,
            self.dt,
            inputs,
        )?;
        verify_step_index(before, self.world.step_index())?;
        self.refresh_stage_digests();
        Ok(())
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let world_digest = self.world.state_digest(DigestMode::ExactInternal)?;
        let meta_digest = self.adapter_metadata_digest();
        Ok(compose_state_digest(
            STATE_DIGEST_DOMAIN_3D,
            world_digest,
            meta_digest,
            self.extra.digest(),
        ))
    }
}

impl<D: BaryxSimDriver3d<E>, E: BaryxRollbackExtra3d> NonDestructiveReconcile
    for BaryxHost3d<D, E>
{
    type Error = BaryxError;

    fn reconcile_entity(
        &mut self,
        entity: EntityKey,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let &id = self
            .core
            .entities
            .get(&entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;

        // Quarantine & static safety: baryx::reconcile_body_state rejects Static and SET_DISABLED.
        if !self
            .world
            .is_body_enabled(id)
            .ok_or(BaryxError::UnknownBody(id))?
            || self.core.quarantine.is_quarantined(entity)
            || self.world.body_type(id) == Some(BodyType::Static)
        {
            return Ok(NonDestructiveOutcome::SkippedDisabledOrStatic);
        }

        let local_pos = self.core.origin.global_to_local(target.position);
        if !local_pos.iter().all(|v| v.is_finite())
            || !target.rotation.iter().all(|v| v.is_finite())
            || !target.linear_velocity.iter().all(|v| v.is_finite())
            || !target.angular_velocity.iter().all(|v| v.is_finite())
        {
            return Err(BaryxError::InvalidKinematics);
        }

        let pos_f32 = Vec3::new(
            local_pos[0] as f32,
            local_pos[1] as f32,
            local_pos[2] as f32,
        );
        if !pos_f32.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }

        let [x, y, z, w] = target.rotation;
        let q_raw = Quat::from_xyzw(x, y, z, w);
        let q_len_sq =
            q_raw.x * q_raw.x + q_raw.y * q_raw.y + q_raw.z * q_raw.z + q_raw.w * q_raw.w;
        if !q_len_sq.is_finite() || q_len_sq < 1e-8 {
            return Err(BaryxError::InvalidKinematics);
        }
        let q = q_raw.normalize();
        let lin_vel = Vec3::new(
            target.linear_velocity[0],
            target.linear_velocity[1],
            target.linear_velocity[2],
        );
        let ang_vel = Vec3::new(
            target.angular_velocity[0],
            target.angular_velocity[1],
            target.angular_velocity[2],
        );

        let cur_pose = self
            .world
            .body_transform(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        let (cur_lv, cur_av) = self
            .world
            .body_velocity(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        let was_awake = self.world.is_body_awake(id).unwrap_or(false);

        let dx = f64::from(pos_f32.x) - f64::from(cur_pose.p.x);
        let dy = f64::from(pos_f32.y) - f64::from(cur_pose.p.y);
        let dz = f64::from(pos_f32.z) - f64::from(cur_pose.p.z);
        let pos_err_sq = dx * dx + dy * dy + dz * dz;
        let dv = lin_vel - cur_lv;
        let dw = ang_vel - cur_av;

        let rot_angle = if q == cur_pose.q {
            0.0f32
        } else {
            let r = cur_pose.q.inv_mul(q);
            let w_abs = if r.w < 0.0 { -r.w } else { r.w };
            2.0 * verim::math::atan2(Vec3::new(r.x, r.y, r.z).length(), w_abs)
        };
        let body_type = self.world.body_type(id);
        let is_dynamic = body_type == Some(BodyType::Dynamic);
        let sleep_matches = if is_dynamic {
            was_awake != target.authoritative_sleeping
        } else {
            true
        };

        // Zone 1 Deadband / Skip: ZERO physics writes -> resting stacks NEVER wake!
        let db = &self.core.deadbands;
        if pos_err_sq <= db.deadband_pos_sq
            && rot_angle <= db.deadband_rot_rad
            && dv.length_squared() <= db.deadband_vel_sq
            && dw.length_squared() <= db.deadband_ang_vel_sq
            && sleep_matches
        {
            return Ok(NonDestructiveOutcome::SkippedNoOp);
        }

        // Pre-check BOTH position and rotation soft envelopes BEFORE mutating the world!
        if db.escalate_teleport_to_hard_rollback
            && !self.reconcile_policy.allows_soft(pos_err_sq, rot_angle)
        {
            return Ok(NonDestructiveOutcome::RequiresHardRollback);
        }

        // When server authoritatively wakes a sleeping dynamic body, disable `preserve_sleep` on
        // this call so `reconcile_body_state` atomically wakes the body AND writes small velocities!
        let mut step_policy = self.reconcile_policy;
        if is_dynamic && !was_awake && !target.authoritative_sleeping {
            step_policy.preserve_sleep = false;
        }

        let result = run_world_tx(
            &mut self.world,
            self.reserved_parity,
            WorldTx::Mutate,
            |world| {
                let outcome = world.reconcile_body_state(
                    id,
                    BodyPose3d::new(pos_f32, q),
                    lin_vel,
                    ang_vel,
                    step_policy,
                )?;
                // Baryx normalizes again, which can move a rotation across the threshold.
                if db.escalate_teleport_to_hard_rollback
                    && matches!(outcome, BaryxReconcileOutcome::Teleported)
                {
                    return Err(ReconcileAbort::Teleport);
                }
                let sleep_changed =
                    is_dynamic && world.is_body_awake(id) == Some(target.authoritative_sleeping);
                if sleep_changed {
                    world.set_body_sleeping(id, target.authoritative_sleeping)?;
                }
                if matches!(outcome, BaryxReconcileOutcome::Skipped) && !sleep_changed {
                    return Ok(NonDestructiveOutcome::SkippedNoOp);
                }
                world.sync_queries()?;
                Ok(match outcome {
                    BaryxReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
                    _ => NonDestructiveOutcome::ReconciledPreservingWarmStart {
                        woke_body: !was_awake && world.is_body_awake(id) == Some(true),
                    },
                })
            },
        );
        finish_reconcile(result)
    }
}

impl<D: BaryxSimDriver3d<E>, E: BaryxRollbackExtra3d> PortableCheckpoint for BaryxHost3d<D, E> {
    type Error = BaryxError;

    fn checkpoint_format_tag(&self) -> &'static [u8] {
        CHECKPOINT_ENVELOPE_MAGIC
    }

    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        validate_bindings(&self.core.entities, &self.core.quarantine, |id| {
            (
                self.world.is_body_enabled(id),
                self.world.body_user_data(id),
            )
        })?;
        let mut registry = CustomConstraintRegistry3d::new();
        self.driver
            .register_custom_constraints(&self.extra, &mut registry)?;
        let mut world_bytes = Vec::new();
        self.world
            .encode_binary_state_with_registry(&mut world_bytes, &registry)?;
        let mut extra_bytes = Vec::new();
        self.extra.encode(&mut extra_bytes)?;

        encode_adapter_envelope(
            EnvelopeEncodeInputs {
                magic: CHECKPOINT_ENVELOPE_MAGIC,
                origin: &self.core.origin,
                entities: &self.core.entities,
                quarantine: &self.core.quarantine,
                previously_disabled: &self.core.previously_disabled,
                world_bytes: &world_bytes,
                extra_bytes: &extra_bytes,
                max_envelope_bytes: self.core.max_envelope_bytes,
            },
            out,
        )?;
        Ok(BeforeFrame(self.world.step_index()))
    }

    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let decoded = decode_adapter_envelope(
            CHECKPOINT_ENVELOPE_MAGIC,
            bytes,
            self.core.max_envelope_bytes,
        )?;
        let mut registry = CustomConstraintRegistry3d::new();
        self.driver
            .register_custom_constraints(&self.extra, &mut registry)?;
        let limits = self.core.binary_limits;
        self.with_extra_transaction(WorldTx::DecodeCheckpoint, |world, extra| {
            world.decode_binary_state_with_registry_and_limits(
                decoded.world_bytes,
                &registry,
                limits,
            )?;
            validate_bindings(&decoded.entities, &decoded.quarantine, |id| {
                (world.is_body_enabled(id), world.body_user_data(id))
            })
            .map_err(|_| BaryxError::MalformedCheckpointFrame)?;
            extra.decode(decoded.extra_bytes)?;
            world.sync_queries()?;
            Ok(())
        })?;
        self.reserved_parity = None;
        self.core.commit_decoded_envelope(decoded);
        self.refresh_stage_digests();
        Ok(BeforeFrame(self.world.step_index()))
    }
}

impl<D: BaryxSimDriver3d<E>, E: BaryxRollbackExtra3d> DeterminismDiagnostics for BaryxHost3d<D, E> {
    fn stage_digests(&self) -> &[StageDigestEntry] {
        &self.core.cached_stages
    }

    fn parity_digest(&self) -> [u8; 32] {
        verim_parity_digest()
    }
}

/// Helper wrapping `baryx_character::CharacterVirtual3d::reconcile_state` into `NonDestructiveOutcome`.
#[cfg(feature = "character")]
pub fn reconcile_character_3d(
    character: &mut baryx_character::CharacterVirtual3d,
    position: Vec3,
    velocity: Vec3,
    policy: ReconcilePolicy,
) -> Result<NonDestructiveOutcome, BaryxError> {
    let _guard = DeterministicFpGuard::enter();
    let outcome = character.reconcile_state(position, velocity, policy)?;
    Ok(match outcome {
        BaryxReconcileOutcome::Skipped => NonDestructiveOutcome::SkippedNoOp,
        BaryxReconcileOutcome::SoftReconciled => {
            NonDestructiveOutcome::ReconciledPreservingWarmStart { woke_body: false }
        }
        BaryxReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
    })
}

/// Helper wrapping `baryx_character::CharacterVirtual3d::reconcile_state_with_rotation` into `NonDestructiveOutcome`.
#[cfg(feature = "character")]
pub fn reconcile_character_3d_with_rotation(
    character: &mut baryx_character::CharacterVirtual3d,
    position: Vec3,
    rotation: Quat,
    velocity: Vec3,
    policy: ReconcilePolicy,
) -> Result<NonDestructiveOutcome, BaryxError> {
    let _guard = DeterministicFpGuard::enter();
    let outcome = character.reconcile_state_with_rotation(position, rotation, velocity, policy)?;
    Ok(match outcome {
        BaryxReconcileOutcome::Skipped => NonDestructiveOutcome::SkippedNoOp,
        BaryxReconcileOutcome::SoftReconciled => {
            NonDestructiveOutcome::ReconciledPreservingWarmStart { woke_body: false }
        }
        BaryxReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
    })
}

/// Helper wrapping `baryx_vehicle::VehicleController3d::reconcile_state` into `NonDestructiveOutcome`.
#[cfg(feature = "vehicle")]
pub fn reconcile_vehicle_3d(
    vehicle: &mut baryx_vehicle::VehicleController3d,
    world: &mut World3d,
    pose: BodyPose3d<Vec3>,
    lin_vel: Vec3,
    ang_vel: Vec3,
    wheels: &[baryx_vehicle::WheelCorrection3d],
    policy: ReconcilePolicy,
) -> Result<NonDestructiveOutcome, BaryxError> {
    let _guard = DeterministicFpGuard::enter();
    run_world_tx(
        world,
        None,
        WorldTx::Mutate,
        |world| -> Result<_, BaryxError> {
            let chassis = vehicle.chassis();
            let was_awake = world.is_body_awake(chassis).unwrap_or(false);
            let outcome = vehicle.reconcile_state(world, pose, lin_vel, ang_vel, wheels, policy)?;
            if !matches!(outcome, BaryxReconcileOutcome::Skipped) {
                world.sync_queries()?;
            }
            let now_awake = world.is_body_awake(chassis).unwrap_or(false);
            Ok(match outcome {
                BaryxReconcileOutcome::Skipped => NonDestructiveOutcome::SkippedNoOp,
                BaryxReconcileOutcome::SoftReconciled => {
                    NonDestructiveOutcome::ReconciledPreservingWarmStart {
                        woke_body: !was_awake && now_awake,
                    }
                }
                BaryxReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
            })
        },
    )
    .map_err(Into::into)
}
