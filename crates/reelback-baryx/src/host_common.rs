//! Shared 2D/3D host metadata, revision tracking, deadband settings, transactional
//! binding/rebind/reclaim helpers, and composite digest logic for `reelback-baryx`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use baryx_foundation::binary::BinaryLimits;
use baryx_foundation::error::PhysicsError;
use baryx_foundation::id::BodyId;
use reelback_core::{
    CompletedTick, EntityKey, NonDestructiveOutcome, QuarantineTable, ReconcileThresholds,
    StageDigestEntry,
};
use verim::simd::SimdMode;

use crate::origin::{
    BaryxError, DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES, DecodedEnvelope, OriginRegistry,
    metadata_digest, next_host_id,
};

/// Shared Mode B deadband & hard-rollback escalation settings paired with `baryx::ReconcilePolicy`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct DeadbandSettings {
    pub deadband_pos_m: f64,
    pub deadband_pos_sq: f64,
    pub deadband_rot_rad: f32,
    pub deadband_vel_mps: f32,
    pub deadband_vel_sq: f32,
    pub deadband_ang_vel_rad_s: f32,
    pub deadband_ang_vel_sq: f32,
    pub escalate_teleport_to_hard_rollback: bool,
}

impl Default for DeadbandSettings {
    fn default() -> Self {
        let def = ReconcileThresholds::default();
        let pos = f64::from(def.deadband_pos_m);
        Self {
            deadband_pos_m: pos,
            deadband_pos_sq: pos * pos,
            deadband_rot_rad: def.deadband_rot_rad,
            deadband_vel_mps: def.deadband_vel_mps,
            deadband_vel_sq: def.deadband_vel_mps * def.deadband_vel_mps,
            deadband_ang_vel_rad_s: def.deadband_ang_vel_rad_s,
            deadband_ang_vel_sq: def.deadband_ang_vel_rad_s * def.deadband_ang_vel_rad_s,
            escalate_teleport_to_hard_rollback: true,
        }
    }
}

impl DeadbandSettings {
    pub(crate) fn update(
        &mut self,
        deadband_pos_m: f64,
        deadband_rot_rad: f32,
        deadband_vel_mps: f32,
        deadband_ang_vel_rad_s: f32,
        escalate_teleport_to_hard_rollback: bool,
    ) -> Result<(), BaryxError> {
        let pos_f32 = deadband_pos_m as f32;
        let canonical_pos = f64::from(pos_f32);
        let pos_sq = canonical_pos * canonical_pos;
        let vel_sq = deadband_vel_mps * deadband_vel_mps;
        let ang_sq = deadband_ang_vel_rad_s * deadband_ang_vel_rad_s;
        if !deadband_pos_m.is_finite()
            || deadband_pos_m < 0.0
            || !pos_f32.is_finite()
            || !pos_sq.is_finite()
            || !deadband_rot_rad.is_finite()
            || deadband_rot_rad < 0.0
            || !deadband_vel_mps.is_finite()
            || deadband_vel_mps < 0.0
            || !vel_sq.is_finite()
            || !deadband_ang_vel_rad_s.is_finite()
            || deadband_ang_vel_rad_s < 0.0
            || !ang_sq.is_finite()
        {
            return Err(BaryxError::InvalidKinematics);
        }
        self.deadband_pos_m = canonical_pos;
        self.deadband_pos_sq = pos_sq;
        self.deadband_rot_rad = deadband_rot_rad;
        self.deadband_vel_mps = deadband_vel_mps;
        self.deadband_vel_sq = vel_sq;
        self.deadband_ang_vel_rad_s = deadband_ang_vel_rad_s;
        self.deadband_ang_vel_sq = ang_sq;
        self.escalate_teleport_to_hard_rollback = escalate_teleport_to_hard_rollback;
        Ok(())
    }

    pub(crate) fn set_ang_vel_deadband(&mut self, rad_s: f32) -> Result<(), BaryxError> {
        let sq = rad_s * rad_s;
        if !rad_s.is_finite() || rad_s < 0.0 || !sq.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        self.deadband_ang_vel_rad_s = rad_s;
        self.deadband_ang_vel_sq = sq;
        Ok(())
    }

    #[must_use]
    pub(crate) fn to_thresholds(
        self,
        hard_rollback_pos_m: f32,
        hard_rollback_rot_rad: f32,
        preserve_warm_start: bool,
    ) -> ReconcileThresholds {
        ReconcileThresholds {
            deadband_pos_m: self.deadband_pos_m as f32,
            deadband_rot_rad: self.deadband_rot_rad,
            deadband_vel_mps: self.deadband_vel_mps,
            deadband_ang_vel_rad_s: self.deadband_ang_vel_rad_s,
            hard_rollback_pos_m,
            hard_rollback_rot_rad,
            supports_non_destructive: preserve_warm_start,
        }
    }
}

/// Shared adapter state owned by both `BaryxHost2d` and `BaryxHost3d`.
pub(crate) struct HostCore {
    pub entities: BTreeMap<EntityKey, BodyId>,
    pub reverse: BTreeMap<BodyId, EntityKey>,
    pub host_id: u64,
    pub entities_rev: u64,
    pub next_entities_rev: u64,
    pub quarantine: QuarantineTable,
    pub previously_disabled: alloc::collections::BTreeSet<EntityKey>,
    pub quarantine_rev: u64,
    pub next_quarantine_rev: u64,
    pub origin: OriginRegistry,
    pub deadbands: DeadbandSettings,
    pub binary_limits: BinaryLimits,
    pub max_envelope_bytes: usize,
    pub cached_stages: Vec<StageDigestEntry>,
}

impl HostCore {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            entities: BTreeMap::new(),
            reverse: BTreeMap::new(),
            host_id: next_host_id(),
            entities_rev: 1,
            next_entities_rev: 1,
            quarantine: QuarantineTable::new(),
            previously_disabled: Default::default(),
            quarantine_rev: 1,
            next_quarantine_rev: 1,
            origin: OriginRegistry::new(),
            deadbands: DeadbandSettings::default(),
            binary_limits: BinaryLimits::default(),
            max_envelope_bytes: DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES,
            cached_stages: Vec::new(),
        }
    }

    pub(crate) fn bump_entities_rev(&mut self) {
        self.next_entities_rev = self.next_entities_rev.saturating_add(1);
        self.entities_rev = self.next_entities_rev;
    }

    pub(crate) fn bump_quarantine_rev(&mut self) {
        self.next_quarantine_rev = self.next_quarantine_rev.saturating_add(1);
        self.quarantine_rev = self.next_quarantine_rev;
    }

    pub(crate) fn ensure_unbound_entity(&self, entity: EntityKey) -> Result<(), BaryxError> {
        if self.entities.contains_key(&entity) {
            return Err(BaryxError::DuplicateEntity(entity));
        }
        Ok(())
    }

    pub(crate) fn insert_new_binding(&mut self, entity: EntityKey, id: BodyId) {
        self.entities.insert(entity, id);
        self.reverse.insert(id, entity);
        self.bump_entities_rev();
    }

    pub(crate) fn bind_existing_checked(
        &mut self,
        entity: EntityKey,
        id: BodyId,
        body_exists: bool,
        user_data: Option<u64>,
    ) -> Result<(), BaryxError> {
        if id.is_null() || !body_exists {
            return Err(BaryxError::UnknownBody(id));
        }
        if self.entities.contains_key(&entity) {
            return Err(BaryxError::DuplicateEntity(entity));
        }
        if self.reverse.contains_key(&id) {
            return Err(BaryxError::DuplicateBody(id));
        }
        if user_data != Some(entity.network_id.get()) {
            return Err(BaryxError::UserDataMismatch);
        }
        self.insert_new_binding(entity, id);
        Ok(())
    }

    pub(crate) fn unbind_replicated_body(
        &mut self,
        entity: EntityKey,
    ) -> Result<BodyId, BaryxError> {
        let &old_body = self
            .entities
            .get(&entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;
        if self.quarantine.is_quarantined(entity) {
            return Err(BaryxError::EntityQuarantined(entity));
        }
        self.entities.remove(&entity);
        self.reverse.remove(&old_body);
        self.bump_entities_rev();
        Ok(old_body)
    }

    pub(crate) fn rebind_replicated_body(
        &mut self,
        entity: EntityKey,
        new_body: BodyId,
        new_body_exists: bool,
        new_body_user_data: Option<u64>,
    ) -> Result<BodyId, BaryxError> {
        let &old_body = self
            .entities
            .get(&entity)
            .ok_or(BaryxError::UnknownEntity(entity))?;
        if self.quarantine.is_quarantined(entity) {
            return Err(BaryxError::EntityQuarantined(entity));
        }
        if new_body.is_null() || !new_body_exists {
            return Err(BaryxError::UnknownBody(new_body));
        }
        if let Some(&owner) = self.reverse.get(&new_body)
            && owner != entity
        {
            return Err(BaryxError::DuplicateBody(new_body));
        }
        if new_body_user_data != Some(entity.network_id.get()) {
            return Err(BaryxError::UserDataMismatch);
        }
        if new_body == old_body {
            return Ok(old_body);
        }
        self.reverse.remove(&old_body);
        self.entities.insert(entity, new_body);
        self.reverse.insert(new_body, entity);
        self.bump_entities_rev();
        Ok(old_body)
    }

    pub(crate) fn record_quarantine(
        &mut self,
        entity: EntityKey,
        exit_tick: CompletedTick,
        enabled: bool,
    ) {
        if !self.quarantine.is_quarantined(entity) && !enabled {
            self.previously_disabled.insert(entity);
        }
        self.quarantine.quarantine_on_exit(entity, exit_tick);
        self.bump_quarantine_rev();
    }

    pub(crate) fn cancel_quarantine(&mut self, entity: EntityKey) {
        if self.quarantine.cancel_on_reentry(entity) {
            self.previously_disabled.remove(&entity);
            self.bump_quarantine_rev();
        }
    }

    /// Plans a transactional reclaim batch without mutating host state.
    pub(crate) fn plan_reclaim(
        &self,
        committed: CompletedTick,
        mut body_exists: impl FnMut(BodyId) -> bool,
    ) -> Result<ReclaimPlan, BaryxError> {
        let eligible = self.quarantine.eligible_for_reclaim(committed);
        let mut entries = Vec::with_capacity(eligible.len());
        let mut has_live = false;
        for (entity, exit_tick) in eligible {
            let body = self.entities.get(&entity).copied();
            if let Some(id) = body {
                if id.is_null() || !body_exists(id) {
                    return Err(BaryxError::UnknownBody(id));
                }
                has_live = true;
            }
            entries.push(ReclaimCandidate {
                entity,
                exit_tick,
                body,
            });
        }
        Ok(ReclaimPlan { entries, has_live })
    }

    /// Infallibly commits quarantine & binding removals after all physics destroys succeeded.
    pub(crate) fn commit_reclaimed(&mut self, plan: &ReclaimPlan) -> Vec<EntityKey> {
        let mut destroyed = Vec::with_capacity(plan.entries.len());
        let mut quarantine_changed = false;
        let mut entities_changed = false;
        for item in &plan.entries {
            if self
                .quarantine
                .confirm_reclaimed(item.entity, item.exit_tick)
            {
                self.previously_disabled.remove(&item.entity);
                quarantine_changed = true;
            }
            if let Some(id) = item.body {
                if self.entities.remove(&item.entity).is_some() {
                    self.reverse.remove(&id);
                    entities_changed = true;
                }
                destroyed.push(item.entity);
            }
        }
        if quarantine_changed {
            self.bump_quarantine_rev();
        }
        if entities_changed {
            self.bump_entities_rev();
        }
        destroyed
    }

    pub(crate) fn commit_decoded_envelope(&mut self, decoded: DecodedEnvelope<'_>) {
        self.origin = decoded.origin;
        self.entities = decoded.entities;
        self.reverse = decoded.reverse;
        self.bump_entities_rev();
        self.quarantine = decoded.quarantine;
        self.previously_disabled = decoded.previously_disabled;
        self.bump_quarantine_rev();
    }

    #[must_use]
    pub(crate) fn adapter_metadata_digest(&self, magic: &[u8]) -> [u8; 32] {
        metadata_digest(
            magic,
            &self.entities,
            &self.quarantine,
            &self.previously_disabled,
            &self.origin,
        )
    }
}

/// One validated candidate in a transactional `reclaim_quarantined` batch.
#[derive(Clone, Copy)]
pub(crate) struct ReclaimCandidate {
    pub entity: EntityKey,
    pub exit_tick: CompletedTick,
    pub body: Option<BodyId>,
}

/// Pre-validated reclaim batch ensuring all-or-nothing quarantine destruction.
pub(crate) struct ReclaimPlan {
    pub entries: Vec<ReclaimCandidate>,
    pub has_live: bool,
}

/// Shared non-world metadata stored inside `BaryxSnapshot2d` and `BaryxSnapshot3d`.
pub(crate) struct SnapshotMeta {
    pub entities: BTreeMap<EntityKey, BodyId>,
    pub reverse: BTreeMap<BodyId, EntityKey>,
    pub quarantine: QuarantineTable,
    pub previously_disabled: alloc::collections::BTreeSet<EntityKey>,
    pub origin: OriginRegistry,
    pub cached_stages: Vec<StageDigestEntry>,
    pub host_id: u64,
    pub entities_rev: u64,
    pub quarantine_rev: u64,
}

impl SnapshotMeta {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            entities: BTreeMap::new(),
            reverse: BTreeMap::new(),
            quarantine: QuarantineTable::new(),
            previously_disabled: Default::default(),
            origin: OriginRegistry::new(),
            cached_stages: Vec::new(),
            host_id: 0,
            entities_rev: 0,
            quarantine_rev: 0,
        }
    }

    pub(crate) fn capture_from(&mut self, core: &HostCore) {
        if self.host_id != core.host_id || self.entities_rev != core.entities_rev {
            self.entities.clone_from(&core.entities);
            self.reverse.clone_from(&core.reverse);
            self.entities_rev = core.entities_rev;
        }
        if self.host_id != core.host_id || self.quarantine_rev != core.quarantine_rev {
            self.quarantine = core.quarantine.clone();
            self.previously_disabled
                .clone_from(&core.previously_disabled);
            self.quarantine_rev = core.quarantine_rev;
        }
        self.host_id = core.host_id;
        self.origin = core.origin;
        self.cached_stages.clone_from(&core.cached_stages);
    }

    pub(crate) fn restore_into(&self, core: &mut HostCore) {
        if core.host_id != self.host_id
            || core.entities_rev != self.entities_rev
            || self.entities_rev == 0
        {
            core.entities.clone_from(&self.entities);
            core.reverse.clone_from(&self.reverse);
            if core.host_id == self.host_id {
                core.entities_rev = self.entities_rev;
            } else {
                core.bump_entities_rev();
            }
        }
        if core.host_id != self.host_id
            || core.quarantine_rev != self.quarantine_rev
            || self.quarantine_rev == 0
        {
            core.quarantine = self.quarantine.clone();
            core.previously_disabled
                .clone_from(&self.previously_disabled);
            if core.host_id == self.host_id {
                core.quarantine_rev = self.quarantine_rev;
            } else {
                core.bump_quarantine_rev();
            }
        }
        core.origin = self.origin;
        core.cached_stages.clone_from(&self.cached_stages);
    }

    /// Resets transient per-capture fields while keeping warmed maps & host revision tags for
    /// zero-clone reuse inside the owning host's private `recycled_pool`.
    pub(crate) fn reset_for_pool(&mut self) {
        self.origin = OriginRegistry::new();
        self.cached_stages.clear();
    }
}

/// Folds raw physics world digest, adapter metadata digest (bindings, quarantine, origin + epoch),
/// and optional external driver digest into one domain-separated 256-bit BLAKE3 state digest.
#[must_use]
pub(crate) fn compose_state_digest(
    domain_tag: &[u8],
    world_digest: [u8; 32],
    adapter_metadata_digest: [u8; 32],
    extra_digest: Option<[u8; 32]>,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain_tag);
    h.update(&world_digest);
    h.update(&adapter_metadata_digest);
    match extra_digest {
        None => {
            h.update(&[0u8]);
        }
        Some(extra) => {
            h.update(&[1u8]);
            h.update(&extra);
        }
    }
    *h.finalize().as_bytes()
}

/// Verifies pre-step frame identity before mutating the physics world.
#[inline]
pub(crate) fn verify_pre_step_index(frame: u64, current: u64) -> Result<(), BaryxError> {
    if current != frame {
        return Err(BaryxError::StepIndexMismatch {
            expected: frame,
            actual: current,
        });
    }
    Ok(())
}

/// Verifies `BaryxSimDriver::step_world` advanced `world.step_index()` strictly by `+1`.
#[inline]
pub(crate) fn verify_step_index(before: u64, actual: u64) -> Result<(), BaryxError> {
    let expected = before.wrapping_add(1);
    if actual != expected {
        return Err(BaryxError::StepIndexMismatch { expected, actual });
    }
    Ok(())
}

/// Shared `verim` ISA parity digest for `DeterminismDiagnostics::parity_digest`.
#[must_use]
pub(crate) fn verim_parity_digest() -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"reelback.verim.parity.v1");
    h.update(&verim::parity_digest(SimdMode::Auto).to_le_bytes());
    h.update(&verim::parity_digest_f64(SimdMode::Auto).to_le_bytes());
    *h.finalize().as_bytes()
}

/// Only the engine's snapshot rescue may use the implicit PhysicsError conversion.
/// Wrap the entire operation result explicitly, including its own physics errors.
pub(crate) enum TxError<E> {
    Op(E),
    Rescue(PhysicsError),
}

impl<E> From<PhysicsError> for TxError<E> {
    fn from(err: PhysicsError) -> Self {
        Self::Rescue(err)
    }
}

impl From<TxError<BaryxError>> for BaryxError {
    fn from(err: TxError<BaryxError>) -> Self {
        match err {
            TxError::Op(err) => err,
            TxError::Rescue(_cause) => Self::RollbackRescueFailed,
        }
    }
}

pub(crate) fn finish_reconcile(
    result: Result<NonDestructiveOutcome, TxError<ReconcileAbort>>,
) -> Result<NonDestructiveOutcome, BaryxError> {
    match result {
        Ok(outcome) => Ok(outcome),
        Err(TxError::Op(ReconcileAbort::Teleport)) => {
            Ok(NonDestructiveOutcome::RequiresHardRollback)
        }
        Err(TxError::Op(ReconcileAbort::Physics(err))) => Err(err.into()),
        Err(TxError::Rescue(_)) => Err(BaryxError::RollbackRescueFailed),
    }
}

/// A teleport is a transaction abort even when the engine reports success.
pub(crate) enum ReconcileAbort {
    Teleport,
    Physics(PhysicsError),
}
impl From<PhysicsError> for ReconcileAbort {
    fn from(error: PhysicsError) -> Self {
        Self::Physics(error)
    }
}

pub(crate) fn validate_bindings(
    entities: &BTreeMap<EntityKey, BodyId>,
    quarantine: &QuarantineTable,
    inspect: impl Fn(BodyId) -> (Option<bool>, Option<u64>),
) -> Result<(), BaryxError> {
    for (&key, &id) in entities {
        let (enabled, data) = inspect(id);
        let enabled = enabled.ok_or(BaryxError::UnknownBody(id))?;
        if data != Some(key.network_id.get()) {
            return Err(BaryxError::UserDataMismatch);
        }
        if enabled && quarantine.is_quarantined(key) {
            return Err(BaryxError::MalformedCheckpointFrame);
        }
    }
    if quarantine
        .iter()
        .any(|(key, _)| !entities.contains_key(&key))
    {
        return Err(BaryxError::MalformedCheckpointFrame);
    }
    Ok(())
}

macro_rules! rollback_extra {
    ($name:ident, $delta:ty) => {
        /// All persistent gameplay state outside the physics world participates in rollback.
        pub trait $name {
            /// Host-local reusable snapshot.
            type Snapshot;
            /// Write a complete snapshot, reusing storage from this host if present.
            fn capture(&self, slot: &mut Option<Self::Snapshot>);
            /// Restore all state captured by the corresponding snapshot.
            fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), PhysicsError>;
            /// Return the deterministic state digest, or None for stateless behavior.
            fn digest(&self) -> Option<[u8; 32]>;
            /// Serialize the portable trailer.
            fn encode(&self, out: &mut Vec<u8>) -> Result<(), BaryxError>;
            /// Validate and restore the full portable trailer.
            fn decode(&mut self, bytes: &[u8]) -> Result<(), BaryxError>;
            /// Rebase any local coordinates alongside the world.
            fn on_shift_origin(&mut self, delta: $delta) -> Result<(), PhysicsError>;
        }
        impl $name for () {
            type Snapshot = ();
            fn capture(&self, slot: &mut Option<()>) {
                *slot = None;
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
            fn on_shift_origin(&mut self, _: $delta) -> Result<(), PhysicsError> {
                Ok(())
            }
        }
    };
}
pub(crate) use rollback_extra;
