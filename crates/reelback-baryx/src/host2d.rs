//! Tier-3 2D `baryx-2d` adapter implementing `RollbackBackend`, `NonDestructiveReconcile`,
//! `PortableCheckpoint` (`RBBX2D01` wrapping `BARYXWLD v1` + adapter registries + extra state),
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
    RollbackBackend, StageDigestEntry,
};
use verim::fp_guard::DeterministicFpGuard;
use verim::simd::SimdMode;

use crate::origin::{
    BaryxError, DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES, EnvelopeEncodeInputs,
    MAX_RECYCLED_SNAPSHOT_POOL, OriginRegistry, decode_adapter_envelope, encode_adapter_envelope,
};

/// Framing magic wrapping 2D `OriginRegistry` + `entities` + `QuarantineTable` + `BARYXWLD v1` + extra state.
const CHECKPOINT_ENVELOPE_MAGIC_2D: &[u8; 8] = b"RBBX2D01";

/// Host gameplay simulation driver plugged into [`BaryxHost2d`].
pub trait BaryxSimDriver2d {
    /// Per-player deterministic input for one fixed tick.
    type Input: Clone + PartialEq;
    /// Optional extra state snapshotted alongside [`World2dSnapshot`].
    type ExtraSnapshot;

    /// Applies ordered `inputs` and steps `world` forward by one fixed `dt` tick.
    fn step_world(
        &mut self,
        world: &mut World2d,
        entities: &BTreeMap<EntityKey, BodyId>,
        frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
    ) -> Result<(), PhysicsError>;

    /// Captures any external 2D controller state into `slot`.
    fn capture_extra(&self, _slot: &mut Option<Self::ExtraSnapshot>) {}

    /// Restores external 2D controller state from `snapshot`.
    fn restore_extra(&mut self, _snapshot: &Self::ExtraSnapshot) -> Result<(), PhysicsError> {
        Ok(())
    }

    /// Optional callback invoked inside [`BaryxHost2d::shift_origin`] so external controllers
    /// (such as `CharacterVirtual2d`) shift their local coordinates in lockstep with `World2d`.
    fn on_shift_origin(&mut self, _delta: Vec2) -> Result<(), PhysicsError> {
        Ok(())
    }

    /// Optional extra state digest mixed into [`RollbackBackend::state_digest`].
    fn extra_digest(&self) -> Option<[u8; 32]> {
        None
    }

    /// Encodes optional external 2D controller state into a portable checkpoint trailer.
    fn encode_extra(&self, _out: &mut Vec<u8>) -> Result<(), BaryxError> {
        Ok(())
    }

    /// Decodes optional external 2D controller state from a portable checkpoint trailer.
    fn decode_extra(&mut self, bytes: &[u8]) -> Result<(), BaryxError> {
        if bytes.is_empty() {
            Ok(())
        } else {
            Err(BaryxError::MalformedCheckpointFrame)
        }
    }

    /// Registers codecs for any `baryx-2d` custom solver constraints so `BARYXWLD v1` portable
    /// checkpoints can encode and decode worlds containing solver-coupled 2D extensions.
    fn register_custom_constraints(
        &self,
        _registry: &mut CustomConstraintRegistry2d,
    ) -> Result<(), PhysicsError> {
        Ok(())
    }
}

/// Composite 2D rollback snapshot pairing a pooled [`World2dSnapshot`] with full adapter
/// entity/quarantine/origin/diagnostic state and optional external controller state.
pub struct BaryxSnapshot2d<X = ()> {
    /// Pooled `baryx-2d` world snapshot recycled via `World2d::recycle_snapshot`.
    world_snap: World2dSnapshot,
    /// Snapshotted `EntityKey -> BodyId` registry.
    entities: BTreeMap<EntityKey, BodyId>,
    /// Snapshotted zero-phantom-wall quarantine table.
    quarantine: QuarantineTable,
    /// Snapshotted single-owner floating-origin registry.
    origin: OriginRegistry,
    /// Snapshotted per-stage determinism digests.
    cached_stages: Vec<StageDigestEntry>,
    /// Optional external controller snapshot.
    extra: Option<X>,
    reverse: BTreeMap<BodyId, EntityKey>,
    host_id: u64,
    entities_rev: u64,
    quarantine_rev: u64,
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
        &self.entities
    }
    /// Snapshotted zero-phantom-wall quarantine table.
    #[must_use]
    pub fn quarantine(&self) -> &QuarantineTable {
        &self.quarantine
    }
    /// Snapshotted single-owner floating-origin registry.
    #[must_use]
    pub fn origin(&self) -> &OriginRegistry {
        &self.origin
    }
    /// Snapshotted per-stage determinism digests.
    #[must_use]
    pub fn cached_stages(&self) -> &[StageDigestEntry] {
        &self.cached_stages
    }
    /// Optional external controller snapshot.
    #[must_use]
    pub fn extra(&self) -> Option<&X> {
        self.extra.as_ref()
    }
}

/// First-party Tier-3 `baryx-2d` physics host adapter for `reelback-core`.
///
/// RollbackBackend::state_digest covers the ExactInternal physics world and optional
/// driver extra digest. Compare [Self::adapter_metadata_digest] separately for bindings,
/// quarantine and origin. Neither digest includes revision counters or cached diagnostics.
pub struct BaryxHost2d<D: BaryxSimDriver2d> {
    world: World2d,
    driver: D,
    dt: f32,
    entities: BTreeMap<EntityKey, BodyId>,
    reverse: BTreeMap<BodyId, EntityKey>,
    host_id: u64,
    entities_rev: u64,
    next_entities_rev: u64,
    quarantine: QuarantineTable,
    quarantine_rev: u64,
    next_quarantine_rev: u64,
    origin: OriginRegistry,
    reconcile_policy: ReconcilePolicy,
    deadband_pos_sq: f64,
    deadband_rot_rad: f32,
    deadband_vel_sq: f32,
    escalate_teleport_to_hard_rollback: bool,
    binary_limits: BinaryLimits,
    max_envelope_bytes: usize,
    cached_stages: Vec<StageDigestEntry>,
    recycled_pool: Vec<BaryxSnapshot2d<D::ExtraSnapshot>>,
}

impl<D: BaryxSimDriver2d> BaryxHost2d<D> {
    /// Creates a new 2D Baryx host wrapping `world` and `driver` at fixed timestep `dt`.
    #[must_use]
    pub fn new(world: World2d, driver: D, dt: f32) -> Self {
        Self {
            world,
            driver,
            dt,
            entities: BTreeMap::new(),
            reverse: BTreeMap::new(),
            host_id: crate::origin::next_host_id(),
            entities_rev: 1,
            next_entities_rev: 1,
            quarantine: QuarantineTable::new(),
            quarantine_rev: 1,
            next_quarantine_rev: 1,
            origin: OriginRegistry::new(),
            reconcile_policy: ReconcilePolicy::default(),
            deadband_pos_sq: 0.005 * 0.005,
            deadband_rot_rad: 0.01,
            deadband_vel_sq: 0.02 * 0.02,
            escalate_teleport_to_hard_rollback: true,
            binary_limits: BinaryLimits::default(),
            max_envelope_bytes: DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES,
            cached_stages: Vec::new(),
            recycled_pool: Vec::new(),
        }
    }

    /// Hashes ordered entity/body bindings, quarantine exit ticks and the origin offset and epoch.
    #[must_use]
    pub fn adapter_metadata_digest(&self) -> [u8; 32] {
        crate::origin::metadata_digest(
            CHECKPOINT_ENVELOPE_MAGIC_2D,
            &self.entities,
            &self.quarantine,
            &self.origin,
        )
    }

    fn bump_entities_rev(&mut self) {
        self.next_entities_rev = self.next_entities_rev.saturating_add(1);
        self.entities_rev = self.next_entities_rev;
    }

    fn bump_quarantine_rev(&mut self) {
        self.next_quarantine_rev = self.next_quarantine_rev.saturating_add(1);
        self.quarantine_rev = self.next_quarantine_rev;
    }

    /// Configures `baryx` non-destructive [`ReconcilePolicy`] and Mode B deadband thresholds.
    pub fn set_reconcile_policy(
        &mut self,
        policy: ReconcilePolicy,
        deadband_pos_m: f64,
        deadband_rot_rad: f32,
        deadband_vel_mps: f32,
        escalate_teleport_to_hard_rollback: bool,
    ) -> Result<(), BaryxError> {
        policy.validate()?;
        let pos_sq = deadband_pos_m * deadband_pos_m;
        let vel_sq = deadband_vel_mps * deadband_vel_mps;
        if !deadband_pos_m.is_finite()
            || deadband_pos_m < 0.0
            || !pos_sq.is_finite()
            || !deadband_rot_rad.is_finite()
            || deadband_rot_rad < 0.0
            || !deadband_vel_mps.is_finite()
            || deadband_vel_mps < 0.0
            || !vel_sq.is_finite()
        {
            return Err(BaryxError::InvalidKinematics);
        }
        self.reconcile_policy = policy;
        self.deadband_pos_sq = pos_sq;
        self.deadband_rot_rad = deadband_rot_rad;
        self.deadband_vel_sq = vel_sq;
        self.escalate_teleport_to_hard_rollback = escalate_teleport_to_hard_rollback;
        Ok(())
    }

    /// Configures defensive `BinaryLimits` enforced when decoding `BARYXWLD v1` checkpoints.
    pub fn set_binary_limits(&mut self, limits: BinaryLimits) {
        self.binary_limits = limits;
    }

    /// Enables or disables `baryx-2d` 6-stage `DeterminismLog` capture.
    pub fn set_determinism_log_enabled(&mut self, enabled: bool) -> Result<(), BaryxError> {
        let mut cfg = *self.world.config();
        cfg.enable_determinism_log = enabled;
        self.world.set_config(cfg)?;
        Ok(())
    }

    /// Configures maximum permitted total byte size for portable checkpoint envelopes.
    pub fn set_max_checkpoint_envelope_bytes(&mut self, max_bytes: usize) {
        self.max_envelope_bytes = max_bytes;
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
        &self.entities
    }

    /// Read-only access to the zero-phantom-wall [`QuarantineTable`].
    #[inline]
    #[must_use]
    pub const fn quarantine(&self) -> &QuarantineTable {
        &self.quarantine
    }

    /// Read-only access to the single-owner [`OriginRegistry`].
    #[inline]
    #[must_use]
    pub const fn origin(&self) -> &OriginRegistry {
        &self.origin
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
        if self.entities.contains_key(&entity) {
            return Err(BaryxError::DuplicateEntity(entity));
        }
        desc.user_data = entity.network_id.get();
        let id = self.world.create_body(desc)?;
        self.entities.insert(entity, id);
        self.reverse.insert(id, entity);
        self.bump_entities_rev();
        Ok(id)
    }

    /// Binds an existing live 2D `BodyId` to `entity`, enforcing handle validity, unique keys,
    /// zero `BodyId` aliasing, and canonical `user_data == entity.network_id.get()`.
    pub fn bind_existing_body(&mut self, entity: EntityKey, id: BodyId) -> Result<(), BaryxError> {
        if id.is_null() || self.world.body_transform(id).is_none() {
            return Err(BaryxError::UnknownEntity(entity));
        }
        if self.entities.contains_key(&entity) {
            return Err(BaryxError::DuplicateEntity(entity));
        }
        if self.reverse.contains_key(&id) {
            return Err(BaryxError::DuplicateBody(id));
        }
        if self.world.body_user_data(id) != Some(entity.network_id.get()) {
            return Err(BaryxError::UserDataMismatch);
        }
        self.entities.insert(entity, id);
        self.reverse.insert(id, entity);
        self.bump_entities_rev();
        Ok(())
    }

    /// Resolves the `BodyId` for `entity`.
    #[inline]
    #[must_use]
    pub fn body_id(&self, entity: EntityKey) -> Option<BodyId> {
        self.entities.get(&entity).copied()
    }

    /// Immediately disables live collision and quarantines `entity` at `exit_tick`.
    pub fn quarantine_entity(
        &mut self,
        entity: EntityKey,
        exit_tick: CompletedTick,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let &id = self
            .entities
            .get(&entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;
        self.world.set_body_enabled(id, false)?;
        self.world.sync_queries();
        self.quarantine.quarantine_on_exit(entity, exit_tick);
        self.bump_quarantine_rev();
        Ok(())
    }

    /// Re-enables a quarantined 2D entity when the same `EntityKey` re-enters AOI before commit.
    pub fn reenter_entity(&mut self, entity: EntityKey) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let &id = self
            .entities
            .get(&entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;
        self.world.set_body_enabled(id, true)?;
        self.world.sync_queries();
        if self.quarantine.cancel_on_reentry(entity) {
            self.bump_quarantine_rev();
        }
        Ok(())
    }

    /// Physically destroys quarantined 2D entities strictly behind `committed` transactionally per
    /// body using exact `(EntityKey, exit_tick)` tokens.
    pub fn reclaim_quarantined(
        &mut self,
        committed: CompletedTick,
    ) -> Result<Vec<EntityKey>, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let candidates = self.quarantine.eligible_for_reclaim(committed);
        let mut destroyed = Vec::with_capacity(candidates.len());
        for (entity, exit_tick) in candidates {
            let Some(&id) = self.entities.get(&entity) else {
                if self.quarantine.confirm_reclaimed(entity, exit_tick) {
                    self.bump_quarantine_rev();
                }
                continue;
            };
            if let Err(err) = self.world.destroy_body(id) {
                if !destroyed.is_empty() {
                    self.world.sync_queries();
                }
                return Err(err.into());
            }
            if self.quarantine.confirm_reclaimed(entity, exit_tick) {
                self.bump_quarantine_rev();
            }
            if self.entities.remove(&entity).is_some() {
                self.reverse.remove(&id);
                self.bump_entities_rev();
            }
            destroyed.push(entity);
        }
        if !destroyed.is_empty() {
            self.world.sync_queries();
        }
        Ok(destroyed)
    }

    /// Applies a single-owner floating-origin shift `delta` to `World2d` and driver extensions
    /// atomically (capturing a joint backup snapshot so any failure restores pre-shift state).
    pub fn shift_origin(&mut self, delta: Vec2) -> Result<u32, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        if !delta.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        let delta_f64 = [f64::from(delta.x), f64::from(delta.y), 0.0];
        let next_origin = self.origin.prepare_shift(delta_f64)?;

        let mut backup_world = World2dSnapshot::default();
        self.world.capture_snapshot(&mut backup_world);
        let mut backup_extra = None;
        self.driver.capture_extra(&mut backup_extra);

        let result: Result<(), BaryxError> = (|| {
            self.world.shift_origin(delta)?;
            self.driver.on_shift_origin(delta)?;
            self.world.sync_queries();
            Ok(())
        })();

        if let Err(err) = result {
            let rescued = Self::restore_backup_checked(
                &mut self.world,
                &mut self.driver,
                &mut backup_world,
                &backup_extra,
            );
            return Err(match rescued {
                Ok(()) => err,
                Err(rescue_err) => rescue_err,
            });
        }

        self.world.recycle_snapshot(&mut backup_world);
        self.origin = next_origin;
        Ok(self.origin.epoch())
    }

    fn restore_backup_checked(
        world: &mut World2d,
        driver: &mut D,
        backup_world: &mut World2dSnapshot,
        backup_extra: &Option<D::ExtraSnapshot>,
    ) -> Result<(), BaryxError> {
        let res = (|| -> Result<(), PhysicsError> {
            world.restore_snapshot(backup_world)?;
            if let Some(ex) = backup_extra.as_ref() {
                driver.restore_extra(ex)?;
            }
            world.sync_queries();
            Ok(())
        })();
        world.recycle_snapshot(backup_world);
        res.map_err(|_| BaryxError::RollbackRescueFailed)
    }

    fn refresh_stage_digests(&mut self) {
        self.cached_stages.clear();
        for entry in self.world.last_determinism_log().entries() {
            self.cached_stages.push(StageDigestEntry {
                step_index: entry.step_index,
                stage_id: entry.stage as u8,
                digest: entry.digest,
            });
        }
    }
}

impl<D: BaryxSimDriver2d> RollbackBackend for BaryxHost2d<D> {
    type Snapshot = BaryxSnapshot2d<D::ExtraSnapshot>;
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
                entities: BTreeMap::new(),
                quarantine: QuarantineTable::new(),
                origin: OriginRegistry::new(),
                cached_stages: Vec::new(),
                extra: None,
                reverse: BTreeMap::new(),
                host_id: 0,
                entities_rev: 0,
                quarantine_rev: 0,
            })
        });
        self.world.capture_snapshot(&mut entry.world_snap);
        if entry.host_id != self.host_id || entry.entities_rev != self.entities_rev {
            entry.entities.clone_from(&self.entities);
            entry.reverse.clone_from(&self.reverse);
            entry.entities_rev = self.entities_rev;
        }
        if entry.host_id != self.host_id || entry.quarantine_rev != self.quarantine_rev {
            entry.quarantine = self.quarantine.clone();
            entry.quarantine_rev = self.quarantine_rev;
        }
        entry.host_id = self.host_id;
        entry.origin = self.origin;
        entry.cached_stages.clone_from(&self.cached_stages);
        self.driver.capture_extra(&mut entry.extra);
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        self.world.restore_snapshot(&snapshot.world_snap)?;
        if let Some(extra) = snapshot.extra.as_ref() {
            self.driver.restore_extra(extra)?;
        }
        self.world.sync_queries();
        if self.host_id != snapshot.host_id
            || self.entities_rev != snapshot.entities_rev
            || snapshot.entities_rev == 0
        {
            self.entities.clone_from(&snapshot.entities);
            self.reverse.clone_from(&snapshot.reverse);
            if self.host_id == snapshot.host_id {
                self.entities_rev = snapshot.entities_rev;
            } else {
                self.bump_entities_rev();
            }
        }
        if self.host_id != snapshot.host_id
            || self.quarantine_rev != snapshot.quarantine_rev
            || snapshot.quarantine_rev == 0
        {
            self.quarantine = snapshot.quarantine.clone();
            if self.host_id == snapshot.host_id {
                self.quarantine_rev = snapshot.quarantine_rev;
            } else {
                self.bump_quarantine_rev();
            }
        }
        self.origin = snapshot.origin;
        self.cached_stages.clone_from(&snapshot.cached_stages);
        Ok(())
    }

    fn recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>) {
        if let Some(mut snap) = slot.take() {
            self.world.recycle_snapshot(&mut snap.world_snap);
            snap.origin = OriginRegistry::new();
            snap.cached_stages.clear();
            snap.extra = None;
            if self.recycled_pool.len() < MAX_RECYCLED_SNAPSHOT_POOL {
                self.recycled_pool.push(snap);
            }
        }
    }

    fn step(&mut self, frame: BeforeFrame, inputs: &[Self::Input]) -> Result<(), Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        self.driver
            .step_world(&mut self.world, &self.entities, frame, self.dt, inputs)?;
        self.refresh_stage_digests();
        Ok(())
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let world_digest = self.world.canonical_digest(DigestMode::ExactInternal)?;
        match self.driver.extra_digest() {
            None => Ok(world_digest),
            Some(extra) => {
                let mut h = blake3::Hasher::new();
                h.update(b"reelback.baryx2d.composite_digest.v1");
                h.update(&world_digest);
                h.update(&extra);
                Ok(*h.finalize().as_bytes())
            }
        }
    }
}

impl<D: BaryxSimDriver2d> NonDestructiveReconcile for BaryxHost2d<D> {
    type Error = BaryxError;

    fn reconcile_entity(
        &mut self,
        entity: EntityKey,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let &id = self
            .entities
            .get(&entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;
        if self.quarantine.is_quarantined(entity)
            || !self.world.is_body_enabled(id).unwrap_or(false)
            || self.world.body_type(id) == Some(BodyType::Static)
        {
            return Ok(NonDestructiveOutcome::SkippedDisabledOrStatic);
        }

        let local_pos = self.origin.global_to_local(target.position);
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
        let qx_abs = if target.rotation[0] < 0.0 {
            -target.rotation[0]
        } else {
            target.rotation[0]
        };
        let qy_abs = if target.rotation[1] < 0.0 {
            -target.rotation[1]
        } else {
            target.rotation[1]
        };
        if qx_abs > 1e-4 || qy_abs > 1e-4 {
            return Err(BaryxError::InvalidKinematics);
        }

        let pos = Vec2::new(local_pos[0] as f32, local_pos[1] as f32);
        if !pos.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }

        // Overflow-safe planar quaternion normalization `(0, 0, sin(theta/2), cos(theta/2))`.
        let qz64 = f64::from(target.rotation[2]);
        let qw64 = f64::from(target.rotation[3]);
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
            .ok_or(BaryxError::UnknownEntity(entity))?;
        let (cur_lv, cur_av) = self
            .world
            .body_velocity(id)
            .ok_or(BaryxError::UnknownEntity(entity))?;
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

        if pos_err_sq <= self.deadband_pos_sq
            && rot_angle <= self.deadband_rot_rad
            && dv.length_squared() <= self.deadband_vel_sq
            && dw * dw <= self.deadband_vel_sq
            && sleep_matches
        {
            return Ok(NonDestructiveOutcome::SkippedNoOp);
        }

        if self.escalate_teleport_to_hard_rollback
            && !self.reconcile_policy.allows_soft(pos_err_sq, rot_angle)
        {
            return Ok(NonDestructiveOutcome::RequiresHardRollback);
        }

        let mut step_policy = self.reconcile_policy;
        if is_dynamic && !was_awake && !target.authoritative_sleeping {
            step_policy.preserve_sleep = false;
        }

        let needs_sleep_backup = is_dynamic;
        let mut backup_world: Option<World2dSnapshot> = if needs_sleep_backup {
            let mut snap = World2dSnapshot::default();
            self.world.capture_snapshot(&mut snap);
            Some(snap)
        } else {
            None
        };

        let tf = Transform2 { p: pos, q: rot_q };
        let apply_res: Result<(BaryxReconcileOutcome, bool), BaryxError> = (|| {
            let out = self
                .world
                .reconcile_body_state(id, tf, lv, av, step_policy)?;
            let mut sleep_changed = false;
            if is_dynamic {
                let post_awake = self.world.is_body_awake(id).unwrap_or(false);
                if post_awake == target.authoritative_sleeping {
                    self.world
                        .set_body_sleeping(id, target.authoritative_sleeping)?;
                    sleep_changed = true;
                }
            }
            if !matches!(out, BaryxReconcileOutcome::Skipped) || sleep_changed {
                self.world.sync_queries();
            }
            Ok((out, sleep_changed))
        })();

        let (out, sleep_changed) = match apply_res {
            Ok(v) => {
                if let Some(mut bw) = backup_world.take() {
                    self.world.recycle_snapshot(&mut bw);
                }
                v
            }
            Err(err) => {
                if let Some(mut bw) = backup_world.take() {
                    let rescued = self.world.restore_snapshot(&bw);
                    self.world.sync_queries();
                    self.world.recycle_snapshot(&mut bw);
                    if rescued.is_err() {
                        return Err(BaryxError::RollbackRescueFailed);
                    }
                }
                return Err(err);
            }
        };

        let now_awake = self.world.is_body_awake(id).unwrap_or(false);
        Ok(match out {
            BaryxReconcileOutcome::Skipped => {
                if sleep_changed {
                    NonDestructiveOutcome::ReconciledPreservingWarmStart {
                        woke_body: !was_awake && now_awake,
                    }
                } else {
                    NonDestructiveOutcome::SkippedNoOp
                }
            }
            BaryxReconcileOutcome::SoftReconciled => {
                NonDestructiveOutcome::ReconciledPreservingWarmStart {
                    woke_body: !was_awake && now_awake,
                }
            }
            BaryxReconcileOutcome::Teleported => NonDestructiveOutcome::Teleported,
        })
    }
}

impl<D: BaryxSimDriver2d> PortableCheckpoint for BaryxHost2d<D> {
    type Error = BaryxError;

    fn checkpoint_format_tag(&self) -> &'static [u8] {
        CHECKPOINT_ENVELOPE_MAGIC_2D
    }

    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let mut registry = CustomConstraintRegistry2d::new();
        self.driver.register_custom_constraints(&mut registry)?;
        let mut world_bytes = Vec::new();
        self.world
            .encode_binary_state_with_registry(&mut world_bytes, &registry)?;
        let mut extra_bytes = Vec::new();
        self.driver.encode_extra(&mut extra_bytes)?;

        encode_adapter_envelope(
            EnvelopeEncodeInputs {
                magic: CHECKPOINT_ENVELOPE_MAGIC_2D,
                origin: &self.origin,
                entities: &self.entities,
                quarantine: &self.quarantine,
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
        let decoded =
            decode_adapter_envelope(CHECKPOINT_ENVELOPE_MAGIC_2D, bytes, self.max_envelope_bytes)?;

        let mut registry = CustomConstraintRegistry2d::new();
        self.driver.register_custom_constraints(&mut registry)?;

        let mut backup_world = World2dSnapshot::default();
        self.world.capture_snapshot(&mut backup_world);
        let mut backup_extra = None;
        self.driver.capture_extra(&mut backup_extra);

        let decode_res: Result<(), BaryxError> = (|| {
            self.world.decode_binary_state_with_registry_and_limits(
                decoded.world_bytes,
                &registry,
                self.binary_limits,
            )?;

            for (&entity, &body_id) in &decoded.entities {
                if self.world.body_transform(body_id).is_none()
                    || self.world.body_user_data(body_id) != Some(entity.network_id.get())
                {
                    return Err(BaryxError::MalformedCheckpointFrame);
                }
            }

            for (q_entity, _) in decoded.quarantine.iter() {
                let Some(&body_id) = decoded.entities.get(&q_entity) else {
                    return Err(BaryxError::MalformedCheckpointFrame);
                };
                if self.world.is_body_enabled(body_id) != Some(false) {
                    return Err(BaryxError::MalformedCheckpointFrame);
                }
            }

            self.driver.decode_extra(decoded.extra_bytes)?;
            self.world.sync_queries();
            Ok(())
        })();

        if let Err(err) = decode_res {
            let rescued = Self::restore_backup_checked(
                &mut self.world,
                &mut self.driver,
                &mut backup_world,
                &backup_extra,
            );
            return Err(match rescued {
                Ok(()) => err,
                Err(rescue_err) => rescue_err,
            });
        }

        self.world.recycle_snapshot(&mut backup_world);
        self.origin = decoded.origin;
        self.entities = decoded.entities;
        self.reverse = decoded.reverse;
        self.bump_entities_rev();
        self.quarantine = decoded.quarantine;
        self.bump_quarantine_rev();
        self.refresh_stage_digests();
        Ok(BeforeFrame(self.world.step_index()))
    }
}

impl<D: BaryxSimDriver2d> DeterminismDiagnostics for BaryxHost2d<D> {
    fn stage_digests(&self) -> &[StageDigestEntry] {
        &self.cached_stages
    }

    fn parity_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"reelback.verim.parity.v1");
        h.update(&verim::parity_digest(SimdMode::Auto).to_le_bytes());
        h.update(&verim::parity_digest_f64(SimdMode::Auto).to_le_bytes());
        *h.finalize().as_bytes()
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
