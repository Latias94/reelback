//! Static dispatch over Baryx 0.7's symmetric 2D and 3D world APIs.
use crate::{BaryxCapacityParity, BaryxError, ReconcileKinematics, StageDigestEntry};
use alloc::vec::Vec;
#[cfg(feature = "2d")]
pub(crate) use baryx_2d::{
    BodyType, DigestMode, OverThresholdAction, ReconcileOutcome, ReconcilePolicy, TransactionError,
};
#[cfg(not(feature = "2d"))]
pub(crate) use baryx_3d::{
    BodyType, DigestMode, OverThresholdAction, ReconcileOutcome, ReconcilePolicy, TransactionError,
};
use baryx_foundation::{binary::BinaryLimits, error::PhysicsError, id::BodyId};

/// Sealed dimension of a local f32 Baryx host. Both engines share foundation `BodyId`.
pub trait BaryxDim: Sized + Hooks<Self> {
    /// Live physics world.
    type World: Engine<Self>;
    /// Reusable engine snapshot.
    type WorldSnapshot: Default;
    /// Reusable zero-allocation transaction scratch buffer.
    type TxScratch: Default;
    /// Replicated body descriptor.
    type BodyDesc;
    /// Registry for solver extension codecs.
    type ConstraintRegistry: Default;
    /// Local displacement and linear velocity.
    type ShiftDelta: Copy;
    /// Planar or spatial rigid pose.
    type Pose;
    /// Scalar in 2D, vector in 3D.
    type AngularVelocity;
    /// Portable envelope identifier, also used for metadata hashing.
    const MAGIC: &'static [u8; 8];
    /// Composite state digest domain.
    const DOMAIN: &'static [u8];
}

pub struct Correction<D: BaryxDim> {
    pub pose: D::Pose,
    pub linear: D::ShiftDelta,
    pub angular: D::AngularVelocity,
    pub pos_sq: f64,
    pub angle: f32,
    pub vel_sq: f32,
    pub ang_vel_sq: f32,
}

// Private supertrait seals the dimension and keeps internal operations off the public API.
pub trait Hooks<D: BaryxDim> {
    fn displacement(delta: D::ShiftDelta) -> [f64; 3];
    fn correction(
        world: &D::World,
        id: BodyId,
        local: [f64; 3],
        target: &ReconcileKinematics,
    ) -> Result<Correction<D>, BaryxError>;
    /// Supplemental broadphase budget check for pairs not yet counted by upstream
    /// `validate_rollback_capacity` (e.g. baryx-3d 0.7.0 non-sensor kinematic vs solid static/kinematic).
    fn validate_extra_candidate_pairs(
        _world: &D::World,
        _remaining_pairs: usize,
    ) -> Result<(), PhysicsError> {
        Ok(())
    }
}

// Only forward identical inherent operations here. All transaction and rollback policy lives in host.
pub trait Engine<D: BaryxDim>: Sized {
    fn transaction<T, E>(
        &mut self,
        scratch: &mut D::TxScratch,
        run: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, TransactionError<E>>;
    fn digest(&self) -> Result<[u8; 32], PhysicsError>;
    fn sync_queries(&mut self) -> Result<(), PhysicsError>;
    fn reserve_rollback_capacity(
        &mut self,
        parity: Option<BaryxCapacityParity>,
    ) -> Result<(), PhysicsError>;
    fn validate_rollback_capacity(
        &self,
        parity: Option<BaryxCapacityParity>,
    ) -> Result<(), PhysicsError>;
    fn capture_snapshot(&mut self, out: &mut D::WorldSnapshot);
    fn restore_snapshot(&mut self, snap: &D::WorldSnapshot) -> Result<(), PhysicsError>;
    fn recycle_snapshot(&mut self, snap: &mut D::WorldSnapshot);
    fn step_index(&self) -> u64;
    fn set_log(&mut self, enabled: bool);
    fn stages(&self, out: &mut Vec<StageDigestEntry>);
    fn body_count(&self) -> usize;
    fn create(&mut self, desc: D::BodyDesc, user_data: u64) -> Result<BodyId, PhysicsError>;
    fn destroy_body(&mut self, id: BodyId) -> Result<(), PhysicsError>;
    fn destroy_bodies_batch(&mut self, ids: &[BodyId]) -> Result<(), PhysicsError>;
    fn exists(&self, id: BodyId) -> bool;
    fn body_user_data(&self, id: BodyId) -> Option<u64>;
    fn is_body_enabled(&self, id: BodyId) -> Option<bool>;
    fn set_body_enabled(&mut self, id: BodyId, enabled: bool) -> Result<(), PhysicsError>;
    fn body_type(&self, id: BodyId) -> Option<BodyType>;
    fn is_body_awake(&self, id: BodyId) -> Option<bool>;
    fn shift_origin(&mut self, delta: D::ShiftDelta) -> Result<(), PhysicsError>;
    fn reconcile(
        &mut self,
        id: BodyId,
        c: Correction<D>,
        policy: ReconcilePolicy,
        authoritative_sleeping: Option<bool>,
    ) -> Result<ReconcileOutcome, PhysicsError>;
    fn encode(
        &self,
        out: &mut Vec<u8>,
        registry: &D::ConstraintRegistry,
    ) -> Result<(), PhysicsError>;
    fn decode(
        &mut self,
        bytes: &[u8],
        registry: &D::ConstraintRegistry,
        limits: BinaryLimits,
    ) -> Result<(), PhysicsError>;
}

macro_rules! impl_engine {
    ($dim:ty, $world:ty) => {
        impl Engine<$dim> for $world {
            fn transaction<T, E>(
                &mut self,
                scratch: &mut <$dim as BaryxDim>::TxScratch,
                run: impl FnOnce(&mut Self) -> Result<T, E>,
            ) -> Result<T, TransactionError<E>> {
                self.try_sync_transaction_with_scratch(scratch, run)
            }
            fn digest(&self) -> Result<[u8; 32], PhysicsError> {
                self.state_digest(DigestMode::ExactInternal)
            }
            fn sync_queries(&mut self) -> Result<(), PhysicsError> {
                <$world>::sync_queries(self).map(|_| ())
            }
            fn reserve_rollback_capacity(
                &mut self,
                parity: Option<BaryxCapacityParity>,
            ) -> Result<(), PhysicsError> {
                if let Some(p) = parity {
                    <$world>::reserve_rollback_capacity(
                        self, p.bodies, p.shapes, p.pairs, p.pages,
                    )?;
                }
                Ok(())
            }
            fn validate_rollback_capacity(
                &self,
                parity: Option<BaryxCapacityParity>,
            ) -> Result<(), PhysicsError> {
                if let Some(p) = parity {
                    if self.stats().contact_pair_count > p.pairs {
                        return Err(PhysicsError::CapacityExceeded);
                    }
                    <$world>::validate_rollback_capacity(
                        self, p.bodies, p.shapes, p.pairs, p.pages,
                    )?;
                    let native_pairs = self.count_awake_candidate_pairs_up_to(p.pairs)?;
                    <$dim as Hooks<$dim>>::validate_extra_candidate_pairs(
                        self,
                        p.pairs.saturating_sub(native_pairs),
                    )?;
                }
                Ok(())
            }
            fn capture_snapshot(&mut self, out: &mut <$dim as BaryxDim>::WorldSnapshot) {
                <$world>::capture_snapshot(self, out)
            }
            fn restore_snapshot(
                &mut self,
                snap: &<$dim as BaryxDim>::WorldSnapshot,
            ) -> Result<(), PhysicsError> {
                self.restore_snapshot(snap)
            }
            fn recycle_snapshot(&mut self, snap: &mut <$dim as BaryxDim>::WorldSnapshot) {
                self.recycle_snapshot(snap)
            }
            fn step_index(&self) -> u64 {
                self.step_index()
            }
            fn set_log(&mut self, enabled: bool) {
                self.set_determinism_log_enabled(enabled);
            }
            fn stages(&self, out: &mut Vec<StageDigestEntry>) {
                out.clear();
                let completed = self.step_index().checked_sub(1);
                out.extend(
                    self.last_determinism_log()
                        .entries()
                        .iter()
                        .filter_map(|entry| {
                            // Baryx stamps `entry.step_index` with post-step `world.step_index()` (`F + 1`).
                            // Normalize to Reelback's canonical `CompletedTick(F)` (`F`) and reject stale entries.
                            let tick = entry.step_index.checked_sub(1)?;
                            (Some(tick) == completed).then_some(StageDigestEntry {
                                step_index: tick,
                                stage_id: entry.stage as u8,
                                digest: entry.digest,
                            })
                        }),
                );
            }
            fn body_count(&self) -> usize {
                self.body_count()
            }
            fn create(
                &mut self,
                mut desc: <$dim as BaryxDim>::BodyDesc,
                user_data: u64,
            ) -> Result<BodyId, PhysicsError> {
                desc.user_data = user_data;
                self.create_body(desc)
            }
            fn destroy_body(&mut self, id: BodyId) -> Result<(), PhysicsError> {
                self.destroy_body(id)
            }
            fn destroy_bodies_batch(&mut self, ids: &[BodyId]) -> Result<(), PhysicsError> {
                <$world>::destroy_bodies_batch(self, ids)
            }
            fn exists(&self, id: BodyId) -> bool {
                self.body_transform(id).is_some()
            }
            fn body_user_data(&self, id: BodyId) -> Option<u64> {
                self.body_user_data(id)
            }
            fn is_body_enabled(&self, id: BodyId) -> Option<bool> {
                self.is_body_enabled(id)
            }
            fn set_body_enabled(&mut self, id: BodyId, enabled: bool) -> Result<(), PhysicsError> {
                <$world>::set_body_enabled(self, id, enabled)
            }
            fn body_type(&self, id: BodyId) -> Option<BodyType> {
                self.body_type(id)
            }
            fn is_body_awake(&self, id: BodyId) -> Option<bool> {
                self.is_body_awake(id)
            }
            fn shift_origin(
                &mut self,
                delta: <$dim as BaryxDim>::ShiftDelta,
            ) -> Result<(), PhysicsError> {
                self.shift_origin(delta)
            }
            fn reconcile(
                &mut self,
                id: BodyId,
                c: Correction<$dim>,
                policy: ReconcilePolicy,
                authoritative_sleeping: Option<bool>,
            ) -> Result<ReconcileOutcome, PhysicsError> {
                self.reconcile_body_state_with_sleep(
                    id,
                    c.pose,
                    c.linear,
                    c.angular,
                    policy,
                    authoritative_sleeping,
                )
            }
            fn encode(
                &self,
                out: &mut Vec<u8>,
                registry: &<$dim as BaryxDim>::ConstraintRegistry,
            ) -> Result<(), PhysicsError> {
                self.encode_binary_state_with_registry(out, registry)
            }
            fn decode(
                &mut self,
                bytes: &[u8],
                registry: &<$dim as BaryxDim>::ConstraintRegistry,
                limits: BinaryLimits,
            ) -> Result<(), PhysicsError> {
                self.decode_binary_state_with_registry_and_limits(bytes, registry, limits)
            }
        }
    };
}
#[cfg(feature = "2d")]
impl_engine!(crate::Dim2d, baryx_2d::World2d);
#[cfg(feature = "3d")]
impl_engine!(crate::Dim3d, baryx_3d::World3d);
