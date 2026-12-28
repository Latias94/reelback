//! Tier-3 2D `baryx-2d` adapter implementing `RollbackBackend`, `NonDestructiveReconcile`,
//! `PortableCheckpoint` (`RBBX2D02` wrapping `BARYXWLD v1` + adapter registries + extra state),
//! `recycle_snapshot`, and zero-phantom-wall AOI quarantine.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use baryx_2d::{
    BodyDesc2d, BodyId, BodyType, CustomConstraintRegistry2d, DigestMode, PhysicsError,
    ReconcileOutcome as BaryxReconcileOutcome, ReconcilePolicy, Rot2, Transform2, Vec2, World2d,
    World2dSnapshot,
};
use baryx_foundation::binary::BinaryLimits;
use reelback_core::{
    BeforeFrame, CompletedTick, DeterminismDiagnostics, EntityKey, NonDestructiveOutcome,
    NonDestructiveReconcile, PortableCheckpoint, QuarantineTable, ReconcileKinematics,
    ReconcileThresholds, RollbackBackend, StageDigestEntry,
};
use verim::fp_guard::DeterministicFpGuard;

use crate::host_common::{
    HostCore, SnapshotMeta, compose_state_digest, verify_pre_step_index, verify_step_index,
    verim_parity_digest,
};
use crate::origin::{
    BaryxError, EnvelopeEncodeInputs, MAX_RECYCLED_SNAPSHOT_POOL, OriginRegistry,
    decode_adapter_envelope, encode_adapter_envelope,
};

/// Framing magic wrapping 2D `OriginRegistry` + `entities` + `QuarantineTable` + `BARYXWLD v1` + extra state.
const CHECKPOINT_ENVELOPE_MAGIC_2D: &[u8; 8] = b"RBBX2D02";
/// Domain tag separating 2D composite `RollbackBackend::state_digest` hashes.
const STATE_DIGEST_DOMAIN_2D: &[u8] = b"reelback.baryx2d.state_digest.v2";

use crate::host_common::{ReconcileAbort, validate_bindings};
crate::host_common::rollback_extra!(BaryxRollbackExtra2d, Vec2);

/// Stateless tick logic. Keep mutable simulation state in the world or in E.
pub trait BaryxSimDriver2d<E: BaryxRollbackExtra2d = ()> {
    /// Deterministic input for one player.
    type Input: Clone + PartialEq;
    /// Applies ordered `inputs` and steps `world` forward by one fixed `dt` tick.
    ///
    /// Executed strictly inside [`DeterministicFpGuard::enter`]. Implementations MUST advance
    /// `world.step_index()` by strictly `+1` (`BaryxHost2d::step` returns
    /// [`BaryxError::StepIndexMismatch`] otherwise).
    fn step_world(
        &self,
        world: &mut World2d,
        entities: &BTreeMap<EntityKey, BodyId>,
        extra: &mut E,
        frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
    ) -> Result<(), PhysicsError>;

    /// Registers codecs for any `baryx-2d` custom solver constraints so `BARYXWLD v1` portable
    /// checkpoints can encode and decode worlds containing solver-coupled 2D extensions.
    fn register_custom_constraints(
        &self,
        _extra: &E,
        _registry: &mut CustomConstraintRegistry2d,
    ) -> Result<(), PhysicsError> {
        Ok(())
    }
}

/// Composite 2D rollback snapshot pairing a pooled [`World2dSnapshot`] with full adapter
/// entity/quarantine/origin/diagnostic state and optional external controller state.
pub struct BaryxSnapshot2d<X = ()> {
    world_snap: World2dSnapshot,
    meta: SnapshotMeta,
    extra: Option<X>,
}

impl<X> BaryxSnapshot2d<X> {
    /// Pooled `baryx-2d` world snapshot recycled via `World2d::recycle_snapshot`.
    #[must_use]
    pub fn world_snap(&self) -> &World2dSnapshot {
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
    /// Snapshotted per-stage determinism digests.
    #[must_use]
    pub fn cached_stages(&self) -> &[StageDigestEntry] {
        &self.meta.cached_stages
    }
    /// Optional external controller snapshot.
    #[must_use]
    pub fn extra(&self) -> Option<&X> {
        self.extra.as_ref()
    }
}

/// First-party Tier-3 `baryx-2d` physics host adapter for `reelback-core`.
///
/// [`RollbackBackend::state_digest`] folds the `ExactInternal` physics digest
/// ([`Self::world_state_digest`]), [`Self::adapter_metadata_digest`] (entity bindings,
/// quarantine exit ticks, and origin offset/epoch), and any optional [`BaryxRollbackExtra2d::digest`]
/// so metadata drift never goes undetected.
///
/// Baryx 0.5 exposes rollback capacity pre-reservation only in 3D.
pub struct BaryxHost2d<D: BaryxSimDriver2d<E>, E: BaryxRollbackExtra2d = ()> {
    world: World2d,
    driver: D,
    extra: E,
    dt: f32,
    core: HostCore,
    reconcile_policy: ReconcilePolicy,
    recycled_pool: Vec<BaryxSnapshot2d<E::Snapshot>>,
}

impl<D: BaryxSimDriver2d> BaryxHost2d<D> {
    /// Creates a new 2D Baryx host wrapping `world` and `driver` at fixed timestep `dt`.
    #[must_use]
    pub fn new(world: World2d, driver: D, dt: f32) -> Self {
        Self::with_extra(world, driver, (), dt)
    }
}
impl<D: BaryxSimDriver2d<E>, E: BaryxRollbackExtra2d> BaryxHost2d<D, E> {
    /// Attaches a rollback participant to a new host.
    pub fn with_extra(world: World2d, driver: D, extra: E, dt: f32) -> Self {
        Self {
            world,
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
        self.core
            .adapter_metadata_digest(CHECKPOINT_ENVELOPE_MAGIC_2D)
    }

    /// Computes the raw `baryx-2d` `ExactInternal` physics-only digest without adapter metadata
    /// or rollback extension state.
    pub fn world_state_digest(&self) -> Result<[u8; 32], BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        self.world
            .canonical_digest(DigestMode::ExactInternal)
            .map_err(Into::into)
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

    /// Enables or disables `baryx-2d` 6-stage `DeterminismLog` capture.
    pub fn set_determinism_log_enabled(&mut self, enabled: bool) -> Result<(), BaryxError> {
        let mut cfg = *self.world.config();
        cfg.enable_determinism_log = enabled;
        self.world.set_config(cfg)?;
        Ok(())
    }

    /// Configures maximum permitted total byte size for **reassembled** portable checkpoint
    /// envelopes (default `4 MiB`; chunk large payloads via `reelback_core::BulkChunkSender`
    /// when transport `PayloadLimits::max_reliable_message` is smaller).
    pub fn set_max_checkpoint_envelope_bytes(&mut self, max_bytes: usize) {
        self.core.max_envelope_bytes = max_bytes;
    }

    /// Read-only access to the underlying [`World2d`].
    #[inline]
    #[must_use]
    pub const fn world(&self) -> &World2d {
        &self.world
    }

    /// Mutable access to the underlying [`World2d`].
    #[inline]
    pub fn world_mut(&mut self) -> &mut World2d {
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

    /// Creates a replicated 2D body enforcing unique `EntityKey` binding and canonical `user_data`.
    pub fn create_replicated_body(
        &mut self,
        entity: EntityKey,
        mut desc: BodyDesc2d,
    ) -> Result<BodyId, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        self.core.ensure_unbound_entity(entity)?;
        desc.user_data = entity.network_id.get();
        let id = self.world.create_body(desc)?;
        self.core.insert_new_binding(entity, id);
        Ok(id)
    }

    /// Binds an existing live 2D `BodyId` to `entity`, enforcing handle validity, unique keys,
    /// zero `BodyId` aliasing, and canonical `user_data == entity.network_id.get()`.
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

    /// Immediately disables live collision and quarantines `entity` at `exit_tick`.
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
        self.world
            .try_sync_transaction(|world| -> Result<(), BaryxError> {
                world.set_body_enabled(id, enabled)?;
                world.sync_queries();
                Ok(())
            })?;
        self.refresh_stage_digests();
        Ok(())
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
            self.world
                .try_sync_transaction(|world| -> Result<(), BaryxError> {
                    for item in &plan.entries {
                        if let Some(id) = item.body {
                            world.destroy_body(id)?;
                        }
                    }
                    world.sync_queries();
                    Ok(())
                })?;
            self.refresh_stage_digests();
        }
        Ok(self.core.commit_reclaimed(&plan))
    }

    /// Applies a single-owner floating-origin shift `delta` to `World2d` and rollback extensions
    /// atomically (capturing a joint backup snapshot so any failure restores pre-shift state).
    pub fn shift_origin(&mut self, delta: Vec2) -> Result<u32, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        if !delta.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        let delta_f64 = [f64::from(delta.x), f64::from(delta.y), 0.0];
        let next_origin = self.core.origin.prepare_shift(delta_f64)?;

        self.with_extra_transaction(|world, extra| {
            world.shift_origin(delta)?;
            extra.on_shift_origin(delta)?;
            world.sync_queries();
            Ok(())
        })?;
        self.core.origin = next_origin;
        Ok(next_origin.epoch())
    }

    fn with_extra_transaction(
        &mut self,
        run: impl FnOnce(&mut World2d, &mut E) -> Result<(), BaryxError>,
    ) -> Result<(), BaryxError> {
        let mut before = None;
        self.extra.capture(&mut before);
        let result = self
            .world
            .try_sync_transaction(|world| run(world, &mut self.extra));
        if result.is_ok() {
            self.refresh_stage_digests();
        } else if let Some(snapshot) = before {
            self.extra
                .restore(&snapshot)
                .map_err(|_| BaryxError::RollbackRescueFailed)?;
        }
        result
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

impl<D: BaryxSimDriver2d<E>, E: BaryxRollbackExtra2d> RollbackBackend for BaryxHost2d<D, E> {
    type Snapshot = BaryxSnapshot2d<E::Snapshot>;
    type Input = D::Input;
    type Error = BaryxError;

    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(BeforeFrame(self.world.step_index()))
    }

    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let entry = slot.get_or_insert_with(|| {
            self.recycled_pool.pop().unwrap_or_else(|| BaryxSnapshot2d {
                world_snap: World2dSnapshot::default(),
                meta: SnapshotMeta::new(),
                extra: None,
            })
        });
        self.world.capture_snapshot(&mut entry.world_snap);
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
        if let Some(extra) = snapshot.extra.as_ref() {
            self.extra.restore(extra)?;
        }
        self.world.sync_queries();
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
        let world_digest = self.world.canonical_digest(DigestMode::ExactInternal)?;
        let meta_digest = self.adapter_metadata_digest();
        Ok(compose_state_digest(
            STATE_DIGEST_DOMAIN_2D,
            world_digest,
            meta_digest,
            self.extra.digest(),
        ))
    }
}

impl<D: BaryxSimDriver2d<E>, E: BaryxRollbackExtra2d> NonDestructiveReconcile
    for BaryxHost2d<D, E>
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
        if !local_pos[0].is_finite()
            || !local_pos[1].is_finite()
            || !target.rotation.iter().all(|v| v.is_finite())
            || !target.linear_velocity[0].is_finite()
            || !target.linear_velocity[1].is_finite()
            || !target.angular_velocity[2].is_finite()
        {
            return Err(BaryxError::InvalidKinematics);
        }

        // Reject out-of-plane 3D rotations when targeting planar 2D bodies.
        let [qx, qy, qz, qw] = target.rotation;
        if qx.abs() > 1e-4 || qy.abs() > 1e-4 {
            return Err(BaryxError::InvalidKinematics);
        }

        let pos = Vec2::new(local_pos[0] as f32, local_pos[1] as f32);
        if !pos.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }

        // Overflow-safe planar quaternion normalization `(0, 0, sin(theta/2), cos(theta/2))`.
        let qz64 = f64::from(qz);
        let qw64 = f64::from(qw);
        let norm = verim::math::sqrt_f64(qz64 * qz64 + qw64 * qw64);
        if !norm.is_finite() || norm < 1e-4 {
            return Err(BaryxError::InvalidKinematics);
        }
        let qz = (qz64 / norm) as f32;
        let qw = (qw64 / norm) as f32;
        let rot_q = Rot2 {
            cos: qw * qw - qz * qz,
            sin: 2.0 * qw * qz,
        }
        .normalize();

        let lv = Vec2::new(target.linear_velocity[0], target.linear_velocity[1]);
        let av = target.angular_velocity[2];

        let cur_tf = self
            .world
            .body_transform(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        let (cur_lv, cur_av) = self
            .world
            .body_velocity(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        let was_awake = self.world.is_body_awake(id).unwrap_or(false);

        let dx = f64::from(pos.x) - f64::from(cur_tf.p.x);
        let dy = f64::from(pos.y) - f64::from(cur_tf.p.y);
        let pos_err_sq = dx * dx + dy * dy;
        let rel = cur_tf.q.inv_mul(rot_q);
        let rot_angle = {
            let a = verim::math::atan2(rel.sin, rel.cos);
            if a < 0.0 { -a } else { a }
        };
        let dv = lv - cur_lv;
        let dw = av - cur_av;
        let is_dynamic = self.world.body_type(id) == Some(BodyType::Dynamic);
        let sleep_matches = if is_dynamic {
            was_awake != target.authoritative_sleeping
        } else {
            true
        };

        let db = &self.core.deadbands;
        if pos_err_sq <= db.deadband_pos_sq
            && rot_angle <= db.deadband_rot_rad
            && dv.length_squared() <= db.deadband_vel_sq
            && dw * dw <= db.deadband_ang_vel_sq
            && sleep_matches
        {
            return Ok(NonDestructiveOutcome::SkippedNoOp);
        }

        if db.escalate_teleport_to_hard_rollback
            && !self.reconcile_policy.allows_soft(pos_err_sq, rot_angle)
        {
            return Ok(NonDestructiveOutcome::RequiresHardRollback);
        }

        let mut step_policy = self.reconcile_policy;
        if is_dynamic && !was_awake && !target.authoritative_sleeping {
            step_policy.preserve_sleep = false;
        }

        let result = self.world.try_sync_transaction(|world| {
            let outcome = world.reconcile_body_state(
                id,
                Transform2 { p: pos, q: rot_q },
                lv,
                av,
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
            world.sync_queries();
            Ok(match outcome {
                BaryxReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
                _ => NonDestructiveOutcome::ReconciledPreservingWarmStart {
                    woke_body: !was_awake && world.is_body_awake(id) == Some(true),
                },
            })
        });
        match result {
            Err(ReconcileAbort::Teleport) => Ok(NonDestructiveOutcome::RequiresHardRollback),
            Err(ReconcileAbort::Physics(err)) => Err(err.into()),
            Ok(outcome) => {
                self.refresh_stage_digests();
                Ok(outcome)
            }
        }
    }
}

impl<D: BaryxSimDriver2d<E>, E: BaryxRollbackExtra2d> PortableCheckpoint for BaryxHost2d<D, E> {
    type Error = BaryxError;

    fn checkpoint_format_tag(&self) -> &'static [u8] {
        CHECKPOINT_ENVELOPE_MAGIC_2D
    }

    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        validate_bindings(&self.core.entities, &self.core.quarantine, |id| {
            (
                self.world.is_body_enabled(id),
                self.world.body_user_data(id),
            )
        })?;
        let mut registry = CustomConstraintRegistry2d::new();
        self.driver
            .register_custom_constraints(&self.extra, &mut registry)?;
        let mut world_bytes = Vec::new();
        self.world
            .encode_binary_state_with_registry(&mut world_bytes, &registry)?;
        let mut extra_bytes = Vec::new();
        self.extra.encode(&mut extra_bytes)?;

        encode_adapter_envelope(
            EnvelopeEncodeInputs {
                magic: CHECKPOINT_ENVELOPE_MAGIC_2D,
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
            CHECKPOINT_ENVELOPE_MAGIC_2D,
            bytes,
            self.core.max_envelope_bytes,
        )?;
        let mut registry = CustomConstraintRegistry2d::new();
        self.driver
            .register_custom_constraints(&self.extra, &mut registry)?;
        let limits = self.core.binary_limits;
        self.with_extra_transaction(|world, extra| {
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
            world.sync_queries();
            Ok(())
        })?;
        self.core.commit_decoded_envelope(decoded);
        Ok(BeforeFrame(self.world.step_index()))
    }
}

impl<D: BaryxSimDriver2d<E>, E: BaryxRollbackExtra2d> DeterminismDiagnostics for BaryxHost2d<D, E> {
    fn stage_digests(&self) -> &[StageDigestEntry] {
        &self.core.cached_stages
    }

    fn parity_digest(&self) -> [u8; 32] {
        verim_parity_digest()
    }
}

/// Helper wrapping `baryx_character::CharacterVirtual2d::reconcile_state` into `NonDestructiveOutcome`.
#[cfg(feature = "character")]
pub fn reconcile_character_2d(
    character: &mut baryx_character::CharacterVirtual2d,
    position: Vec2,
    velocity: Vec2,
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

/// Helper wrapping `baryx_character::CharacterVirtual2d::reconcile_state_with_rotation` into `NonDestructiveOutcome`.
#[cfg(feature = "character")]
pub fn reconcile_character_2d_with_rotation(
    character: &mut baryx_character::CharacterVirtual2d,
    position: Vec2,
    rotation: Rot2,
    velocity: Vec2,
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
