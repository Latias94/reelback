//! Tier-3 3D `baryx-3d` adapter implementing `RollbackBackend`, `NonDestructiveReconcile`,
//! `PortableCheckpoint` (`RBBX3D01` wrapping `BARYXWLD v1` + adapter registries + extra state),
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
    RollbackBackend, StageDigestEntry,
};
use verim::fp_guard::DeterministicFpGuard;
use verim::simd::SimdMode;

use crate::origin::{
    BaryxCapacityParity, BaryxError, DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES, EnvelopeEncodeInputs,
    MAX_RECYCLED_SNAPSHOT_POOL, OriginRegistry, decode_adapter_envelope, encode_adapter_envelope,
};

/// Framing magic wrapping `OriginRegistry` + `entities` + `QuarantineTable` + `BARYXWLD v1` + extra state.
const CHECKPOINT_ENVELOPE_MAGIC: &[u8; 8] = b"RBBX3D01";

/// Host gameplay simulation driver plugged into [`BaryxHost3d`].
///
/// Allows game code to drive forces, impulses, `CharacterVirtual3d`, and `VehicleController3d`
/// deterministically inside the `DeterministicFpGuard` boundary while keeping `World3d` snapshots,
/// CoW recycling, adapter entity/quarantine/origin registries, and `RBBX3D01` checkpoints handled
/// automatically by [`BaryxHost3d`].
pub trait BaryxSimDriver3d {
    /// Per-player deterministic input for one fixed tick.
    type Input: Clone + PartialEq;
    /// Optional extra state snapshotted alongside [`World3dSnapshot`] (e.g. `CharacterVirtual3d` state).
    type ExtraSnapshot;

    /// Applies ordered player `inputs` and steps `world` forward by one fixed `dt` tick.
    ///
    /// Executed strictly inside [`DeterministicFpGuard::enter`]. Implementations MUST call
    /// `world.step(dt)` exactly once so `world.step_index()` advances from `frame` to `frame + 1`.
    fn step_world(
        &mut self,
        world: &mut World3d,
        entities: &BTreeMap<EntityKey, BodyId>,
        frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
    ) -> Result<(), PhysicsError>;

    /// Captures any external controller state (e.g. `CharacterVirtual3d`) into `slot`.
    fn capture_extra(&self, slot: &mut Option<Self::ExtraSnapshot>);

    /// Restores external controller state from `snapshot`.
    fn restore_extra(&mut self, snapshot: &Self::ExtraSnapshot) -> Result<(), PhysicsError>;

    /// Optional callback invoked inside [`BaryxHost3d::shift_origin`] so external controllers
    /// (such as `CharacterVirtual3d`) shift their local coordinates in lockstep with `World3d`.
    fn on_shift_origin(&mut self, _delta: Vec3) -> Result<(), PhysicsError> {
        Ok(())
    }

    /// Optional extra state digest mixed into [`RollbackBackend::state_digest`].
    fn extra_digest(&self) -> Option<[u8; 32]> {
        None
    }

    /// Encodes optional external controller state into a portable checkpoint trailer.
    fn encode_extra(&self, _out: &mut Vec<u8>) -> Result<(), BaryxError> {
        Ok(())
    }

    /// Decodes optional external controller state from a portable checkpoint trailer.
    fn decode_extra(&mut self, bytes: &[u8]) -> Result<(), BaryxError> {
        if bytes.is_empty() {
            Ok(())
        } else {
            Err(BaryxError::MalformedCheckpointFrame)
        }
    }

    /// Registers codecs for any `baryx-3d` custom solver constraints (such as
    /// `baryx_vehicle::VehicleController3d::register_codec`) so `BARYXWLD v1` portable
    /// checkpoints can encode and decode worlds containing solver-coupled extensions.
    fn register_custom_constraints(
        &self,
        _registry: &mut CustomConstraintRegistry3d,
    ) -> Result<(), PhysicsError> {
        Ok(())
    }
}

/// Composite 3D rollback snapshot pairing a pooled [`World3dSnapshot`] with full adapter
/// entity/quarantine/origin/diagnostic state and optional external controller state.
pub struct BaryxSnapshot3d<X = ()> {
    /// Pooled `baryx-3d` CoW world snapshot recycled via `World3d::recycle_snapshot`.
    world_snap: World3dSnapshot,
    /// Snapshotted `EntityKey -> BodyId` registry.
    entities: BTreeMap<EntityKey, BodyId>,
    /// Snapshotted zero-phantom-wall quarantine table.
    quarantine: QuarantineTable,
    /// Snapshotted single-owner floating-origin registry.
    origin: OriginRegistry,
    /// Snapshotted per-stage determinism digests (preserved across `export_confirmed_portable_checkpoint`).
    cached_stages: Vec<StageDigestEntry>,
    /// Optional external controller snapshot (e.g. `CharacterVirtual3d`).
    extra: Option<X>,
    reverse: BTreeMap<BodyId, EntityKey>,
    host_id: u64,
    entities_rev: u64,
    quarantine_rev: u64,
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
    /// Snapshotted per-stage determinism digests (preserved across `export_confirmed_portable_checkpoint`).
    #[must_use]
    pub fn cached_stages(&self) -> &[StageDigestEntry] {
        &self.cached_stages
    }
    /// Optional external controller snapshot (e.g. `CharacterVirtual3d`).
    #[must_use]
    pub fn extra(&self) -> Option<&X> {
        self.extra.as_ref()
    }
}

/// First-party Tier-3 `baryx-3d` physics host adapter for `reelback-core` (ADR-0001, ADR-0005).
///
/// RollbackBackend::state_digest covers the ExactInternal physics world and optional
/// driver extra digest. Compare [Self::adapter_metadata_digest] separately for bindings,
/// quarantine and origin. Neither digest includes revision counters or cached diagnostics.
pub struct BaryxHost3d<D: BaryxSimDriver3d> {
    world: World3d,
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
    recycled_pool: Vec<BaryxSnapshot3d<D::ExtraSnapshot>>,
}

impl<D: BaryxSimDriver3d> BaryxHost3d<D> {
    /// Creates a new 3D Baryx host wrapping `world` and `driver` at fixed timestep `dt`.
    #[must_use]
    pub fn new(world: World3d, driver: D, dt: f32) -> Self {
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
            CHECKPOINT_ENVELOPE_MAGIC,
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
        Ok(())
    }

    /// Enables or disables `baryx` 6-stage `DeterminismLog` capture.
    pub fn set_determinism_log_enabled(&mut self, enabled: bool) -> Result<(), BaryxError> {
        let mut cfg = *self.world.config();
        cfg.enable_determinism_log = enabled;
        self.world.set_config(cfg)?;
        Ok(())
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

    /// Configures maximum permitted total byte size for portable checkpoint envelopes.
    pub fn set_max_checkpoint_envelope_bytes(&mut self, max_bytes: usize) {
        self.max_envelope_bytes = max_bytes;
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

    /// Creates a body in `World3d` while enforcing unique `EntityKey` binding and canonical
    /// `user_data = entity.network_id.get()` so `ExactInternal` digests match across peers (ADR-0001).
    pub fn create_replicated_body(
        &mut self,
        entity: EntityKey,
        mut desc: BodyDesc3d,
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

    /// Binds an existing live `BodyId` to `entity` (e.g. for vehicle chassis created before host setup).
    ///
    /// Enforces handle validity, unique `EntityKey`, unique `BodyId` (zero handle aliasing), and
    /// canonical `user_data == entity.network_id.get()`.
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

    /// Immediately disables live collision (`set_body_enabled(false)`) and places `entity` into
    /// rollback-safe quarantine at `exit_tick`, eliminating phantom solid walls on AOI exit (ADR-0005).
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
        self.set_enabled_checked(id, false, |world| {
            world.sync_queries()?;
            Ok(())
        })?;
        self.quarantine.quarantine_on_exit(entity, exit_tick);
        self.bump_quarantine_rev();
        Ok(())
    }

    /// Re-enables a quarantined entity when the same `EntityKey` re-enters AOI before commit.
    pub fn reenter_entity(&mut self, entity: EntityKey) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let &id = self
            .entities
            .get(&entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;
        self.set_enabled_checked(id, true, |world| {
            world.sync_queries()?;
            Ok(())
        })?;
        if self.quarantine.cancel_on_reentry(entity) {
            self.bump_quarantine_rev();
        }
        Ok(())
    }

    /// Physically destroys quarantined entities strictly behind `committed` (`exit_tick < committed`)
    /// transactionally per body using exact `(EntityKey, exit_tick)` tokens.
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
                    let _ = self.world.sync_queries();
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
            self.world.sync_queries()?;
        }
        Ok(destroyed)
    }

    /// Applies a single-owner floating-origin shift `delta` to `World3d` and driver extensions
    /// atomically (capturing a joint backup snapshot so any failure restores pre-shift state).
    pub fn shift_origin(&mut self, delta: Vec3) -> Result<u32, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        if !delta.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        let delta_f64 = [f64::from(delta.x), f64::from(delta.y), f64::from(delta.z)];
        let next_origin = self.origin.prepare_shift(delta_f64)?;

        let mut backup_world = World3dSnapshot::default();
        self.world.capture_snapshot(&mut backup_world);
        let mut backup_extra = None;
        self.driver.capture_extra(&mut backup_extra);

        let result: Result<(), BaryxError> = (|| {
            self.world.shift_origin(delta)?;
            self.driver.on_shift_origin(delta)?;
            self.world.sync_queries()?;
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

    fn set_enabled_checked(
        &mut self,
        id: BodyId,
        enabled: bool,
        sync: impl FnOnce(&mut World3d) -> Result<(), BaryxError>,
    ) -> Result<(), BaryxError> {
        let mut backup = World3dSnapshot::default();
        self.world.capture_snapshot(&mut backup);
        let result = self
            .world
            .set_body_enabled(id, enabled)
            .map_err(BaryxError::from)
            .and_then(|_| sync(&mut self.world));
        if let Err(error) = result {
            // No driver callbacks ran during this mutation.
            Self::restore_backup_checked(&mut self.world, &mut self.driver, &mut backup, &None)?;
            return Err(error);
        }
        self.world.recycle_snapshot(&mut backup);
        Ok(())
    }

    fn restore_backup_checked(
        world: &mut World3d,
        driver: &mut D,
        backup_world: &mut World3dSnapshot,
        backup_extra: &Option<D::ExtraSnapshot>,
    ) -> Result<(), BaryxError> {
        let res = (|| -> Result<(), PhysicsError> {
            world.restore_snapshot(backup_world)?;
            if let Some(ex) = backup_extra.as_ref() {
                driver.restore_extra(ex)?;
            }
            world.sync_queries()?;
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

impl<D: BaryxSimDriver3d> RollbackBackend for BaryxHost3d<D> {
    type Snapshot = BaryxSnapshot3d<D::ExtraSnapshot>;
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
        self.world.sync_queries()?;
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
            // Retain warmed `entities` / `quarantine` maps with their monotonic revision tags inside
            // this host's private pool so staged rollback captures skip redundant BTreeMap clones
            // whenever topology is unchanged; stale revisions are overwritten on next capture().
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
        let world_digest = self.world.state_digest(DigestMode::ExactInternal)?;
        match self.driver.extra_digest() {
            None => Ok(world_digest),
            Some(extra) => {
                let mut h = blake3::Hasher::new();
                h.update(b"reelback.baryx3d.composite_digest.v1");
                h.update(&world_digest);
                h.update(&extra);
                Ok(*h.finalize().as_bytes())
            }
        }
    }
}

impl<D: BaryxSimDriver3d> NonDestructiveReconcile for BaryxHost3d<D> {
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

        // Quarantine & static safety: baryx::reconcile_body_state rejects Static and SET_DISABLED.
        if self.quarantine.is_quarantined(entity)
            || !self.world.is_body_enabled(id).unwrap_or(false)
            || self.world.body_type(id) == Some(BodyType::Static)
        {
            return Ok(NonDestructiveOutcome::SkippedDisabledOrStatic);
        }

        let local_pos = self.origin.global_to_local(target.position);
        if !local_pos[0].is_finite()
            || !local_pos[1].is_finite()
            || !local_pos[2].is_finite()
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

        let q_raw = Quat::from_xyzw(
            target.rotation[0],
            target.rotation[1],
            target.rotation[2],
            target.rotation[3],
        );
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
            .ok_or(BaryxError::UnknownEntity(entity))?;
        let (cur_lv, cur_av) = self
            .world
            .body_velocity(id)
            .ok_or(BaryxError::UnknownEntity(entity))?;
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
        if pos_err_sq <= self.deadband_pos_sq
            && rot_angle <= self.deadband_rot_rad
            && dv.length_squared() <= self.deadband_vel_sq
            && dw.length_squared() <= self.deadband_vel_sq
            && sleep_matches
        {
            return Ok(NonDestructiveOutcome::SkippedNoOp);
        }

        // Pre-check BOTH position and rotation soft envelopes BEFORE mutating the world!
        if self.escalate_teleport_to_hard_rollback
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

        // Guard multi-step pose + sleep + query-sync mutation with a snapshot backup so a failure
        // in `set_body_sleeping` or `sync_queries` never leaves a half-mutated pose behind!
        let mut backup_world = World3dSnapshot::default();
        self.world.capture_snapshot(&mut backup_world);

        let apply_res: Result<(BaryxReconcileOutcome, bool), BaryxError> = (|| {
            let outcome = self.world.reconcile_body_state(
                id,
                BodyPose3d::new(pos_f32, q),
                lin_vel,
                ang_vel,
                step_policy,
            )?;

            let mut sleep_changed = false;
            if is_dynamic {
                let post_awake = self.world.is_body_awake(id).unwrap_or(false);
                if post_awake == target.authoritative_sleeping {
                    self.world
                        .set_body_sleeping(id, target.authoritative_sleeping)?;
                    sleep_changed = true;
                }
            }

            if !matches!(outcome, BaryxReconcileOutcome::Skipped) || sleep_changed {
                self.world.sync_queries()?;
            }
            Ok((outcome, sleep_changed))
        })();

        let (outcome, sleep_changed) = match apply_res {
            Ok(v) => {
                self.world.recycle_snapshot(&mut backup_world);
                v
            }
            Err(err) => {
                let rescued = self
                    .world
                    .restore_snapshot(&backup_world)
                    .and_then(|()| self.world.sync_queries().map(|_| ()));
                self.world.recycle_snapshot(&mut backup_world);
                if rescued.is_err() {
                    return Err(BaryxError::RollbackRescueFailed);
                }
                return Err(err);
            }
        };

        let now_awake = self.world.is_body_awake(id).unwrap_or(false);
        match outcome {
            BaryxReconcileOutcome::Skipped => {
                if sleep_changed {
                    Ok(NonDestructiveOutcome::ReconciledPreservingWarmStart {
                        woke_body: !was_awake && now_awake,
                    })
                } else {
                    Ok(NonDestructiveOutcome::SkippedNoOp)
                }
            }
            BaryxReconcileOutcome::SoftReconciled => {
                Ok(NonDestructiveOutcome::ReconciledPreservingWarmStart {
                    woke_body: !was_awake && now_awake,
                })
            }
            BaryxReconcileOutcome::Teleported => Ok(NonDestructiveOutcome::Teleported),
        }
    }
}

impl<D: BaryxSimDriver3d> PortableCheckpoint for BaryxHost3d<D> {
    type Error = BaryxError;

    fn checkpoint_format_tag(&self) -> &'static [u8] {
        CHECKPOINT_ENVELOPE_MAGIC
    }

    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        let _guard = DeterministicFpGuard::enter();
        let mut registry = CustomConstraintRegistry3d::new();
        self.driver.register_custom_constraints(&mut registry)?;
        let mut world_bytes = Vec::new();
        self.world
            .encode_binary_state_with_registry(&mut world_bytes, &registry)?;
        let mut extra_bytes = Vec::new();
        self.driver.encode_extra(&mut extra_bytes)?;

        encode_adapter_envelope(
            EnvelopeEncodeInputs {
                magic: CHECKPOINT_ENVELOPE_MAGIC,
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
            decode_adapter_envelope(CHECKPOINT_ENVELOPE_MAGIC, bytes, self.max_envelope_bytes)?;

        // Build and register custom constraint codecs BEFORE capturing `backup_world` so a
        // registration failure never drops an unrecycled CoW snapshot.
        let mut registry = CustomConstraintRegistry3d::new();
        self.driver.register_custom_constraints(&mut registry)?;

        // Capture atomic backup before mutating `world` or `driver` so partial decode failures
        // restore live state cleanly or explicitly surface `RollbackRescueFailed`!
        let mut backup_world = World3dSnapshot::default();
        self.world.capture_snapshot(&mut backup_world);
        let mut backup_extra = None;
        self.driver.capture_extra(&mut backup_extra);

        let decode_res: Result<(), BaryxError> = (|| {
            self.world.decode_binary_state_with_registry_and_limits(
                decoded.world_bytes,
                &registry,
                self.binary_limits,
            )?;

            // Verify every persisted entity handle exists AND carries canonical `user_data`.
            for (&entity, &body_id) in &decoded.entities {
                if self.world.body_transform(body_id).is_none()
                    || self.world.body_user_data(body_id) != Some(entity.network_id.get())
                {
                    return Err(BaryxError::MalformedCheckpointFrame);
                }
            }

            // Enforce zero-phantom-wall invariant: every quarantined entity MUST be disabled!
            for (q_entity, _) in decoded.quarantine.iter() {
                let Some(&body_id) = decoded.entities.get(&q_entity) else {
                    return Err(BaryxError::MalformedCheckpointFrame);
                };
                if self.world.is_body_enabled(body_id) != Some(false) {
                    return Err(BaryxError::MalformedCheckpointFrame);
                }
            }

            self.driver.decode_extra(decoded.extra_bytes)?;
            self.world.sync_queries()?;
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

impl<D: BaryxSimDriver3d> DeterminismDiagnostics for BaryxHost3d<D> {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    struct NoopDriver3d;

    impl BaryxSimDriver3d for NoopDriver3d {
        type Input = u8;
        type ExtraSnapshot = ();

        fn step_world(
            &mut self,
            world: &mut World3d,
            _entities: &BTreeMap<EntityKey, BodyId>,
            _frame: BeforeFrame,
            dt: f32,
            _inputs: &[Self::Input],
        ) -> Result<(), PhysicsError> {
            world.step(dt)
        }

        fn capture_extra(&self, _slot: &mut Option<Self::ExtraSnapshot>) {}

        fn restore_extra(&mut self, _snapshot: &Self::ExtraSnapshot) -> Result<(), PhysicsError> {
            Ok(())
        }
    }

    #[test]
    fn sync_failure_restores_enabled_state_in_both_directions() {
        let mut host = BaryxHost3d::new(World3d::new(), NoopDriver3d, 1.0 / 60.0);
        let key = EntityKey::new(reelback_core::NetworkEntityId::new(1).unwrap(), 0);
        let id = host
            .create_replicated_body(key, BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();
        for enabled in [false, true] {
            if enabled {
                host.quarantine_entity(key, CompletedTick(1)).unwrap();
            }
            let result = host.set_enabled_checked(id, enabled, |world| {
                assert_eq!(world.is_body_enabled(id), Some(enabled));
                Err(BaryxError::InvalidKinematics)
            });
            assert_eq!(result, Err(BaryxError::InvalidKinematics));
            assert_eq!(host.world().is_body_enabled(id), Some(!enabled));
            assert_eq!(host.quarantine().is_quarantined(key), enabled);
        }
    }
}
