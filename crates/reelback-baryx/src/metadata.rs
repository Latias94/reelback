//! Copy-on-write registries shared by the live host and its rollback snapshots.
use crate::origin::{BaryxError, DecodedEnvelope, OriginRegistry, metadata_digest};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};
use baryx_foundation::id::BodyId;
use reelback_core::{EntityKey, QuarantineTable, ReconcileThresholds, StageDigestEntry};
use verim::simd::SimdMode;

// Keep the large binding maps independent of more frequent AOI transitions.
#[derive(Clone, Default)]
pub(crate) struct Bindings {
    pub entities: BTreeMap<EntityKey, BodyId>,
    pub reverse: BTreeMap<BodyId, EntityKey>,
}
#[derive(Clone, Default)]
pub(crate) struct Visibility {
    pub quarantine: QuarantineTable,
    pub previously_disabled: BTreeSet<EntityKey>,
}
#[derive(Default)]
pub(crate) struct Metadata {
    pub bindings: Arc<Bindings>,
    pub visibility: Arc<Visibility>,
    pub origin: OriginRegistry,
    pub cached_stages: Vec<StageDigestEntry>,
}
impl Metadata {
    pub fn copy_from(&mut self, source: &Self) {
        if !Arc::ptr_eq(&self.bindings, &source.bindings) {
            self.bindings = source.bindings.clone();
        }
        if !Arc::ptr_eq(&self.visibility, &source.visibility) {
            self.visibility = source.visibility.clone();
        }
        self.origin = source.origin;
        self.cached_stages.clone_from(&source.cached_stages);
    }
    pub fn commit_decoded_envelope(&mut self, decoded: DecodedEnvelope<'_>) {
        self.origin = decoded.origin;
        self.bindings = Arc::new(Bindings {
            entities: decoded.entities,
            reverse: decoded.reverse,
        });
        self.visibility = Arc::new(Visibility {
            quarantine: decoded.quarantine,
            previously_disabled: decoded.previously_disabled,
        });
    }
    pub fn digest(&self, magic: &[u8]) -> [u8; 32] {
        metadata_digest(
            magic,
            &self.bindings.entities,
            &self.visibility.quarantine,
            &self.visibility.previously_disabled,
            &self.origin,
        )
    }
    pub fn body(&self, entity: EntityKey) -> Result<BodyId, BaryxError> {
        self.bindings
            .entities
            .get(&entity)
            .copied()
            .ok_or(BaryxError::UnknownEntity(entity))
    }
    pub fn active_body(&self, entity: EntityKey) -> Result<BodyId, BaryxError> {
        let id = self.body(entity)?;
        if self.visibility.quarantine.is_quarantined(entity) {
            return Err(BaryxError::EntityQuarantined(entity));
        }
        Ok(id)
    }
    pub fn ensure_unbound(&self, entity: EntityKey) -> Result<(), BaryxError> {
        if self.bindings.entities.contains_key(&entity) {
            return Err(BaryxError::DuplicateEntity(entity));
        }
        Ok(())
    }
    pub fn bind(&mut self, entity: EntityKey, id: BodyId) {
        let bindings = Arc::make_mut(&mut self.bindings);
        if let Some(old) = bindings.entities.insert(entity, id) {
            bindings.reverse.remove(&old);
        }
        bindings.reverse.insert(id, entity);
    }
    pub fn unbind(&mut self, entity: EntityKey, id: BodyId) {
        let bindings = Arc::make_mut(&mut self.bindings);
        bindings.entities.remove(&entity);
        bindings.reverse.remove(&id);
    }
}

/// Cache squared distances for the hot path. The public thresholds stay in f32.
pub(crate) struct Deadbands {
    pub thresholds: ReconcileThresholds,
    pub pos_sq: f64,
    pub vel_sq: f32,
    pub ang_vel_sq: f32,
}
impl Default for Deadbands {
    fn default() -> Self {
        Self::new(ReconcileThresholds::default())
    }
}
impl Deadbands {
    pub fn new(thresholds: ReconcileThresholds) -> Self {
        let pos = f64::from(thresholds.deadband_pos_m);
        let vel = thresholds.deadband_vel_mps;
        let angular = thresholds.deadband_ang_vel_rad_s;
        Self {
            thresholds,
            pos_sq: pos * pos,
            vel_sq: vel * vel,
            ang_vel_sq: angular * angular,
        }
    }
    pub fn update(&mut self, t: ReconcileThresholds) -> Result<(), BaryxError> {
        t.validate().map_err(|_| BaryxError::InvalidKinematics)?;
        let next = Self::new(t);
        if !next.vel_sq.is_finite() || !next.ang_vel_sq.is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        *self = next;
        Ok(())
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
    h.update(&[u8::from(extra_digest.is_some())]);
    if let Some(extra) = extra_digest {
        h.update(&extra);
    }
    *h.finalize().as_bytes()
}

pub(crate) fn verify_step_index(expected: u64, actual: u64) -> Result<(), BaryxError> {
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
