//! Static dispatch over Baryx 0.5's two unrelated concrete world APIs.
use crate::{BaryxError, ReconcileKinematics, StageDigestEntry};
use alloc::vec::Vec;
#[cfg(feature = "2d")]
pub(crate) use baryx_2d::{BodyType, ReconcileOutcome, ReconcilePolicy};
#[cfg(not(feature = "2d"))]
pub(crate) use baryx_3d::{BodyType, ReconcileOutcome, ReconcilePolicy};
use baryx_foundation::{binary::BinaryLimits, error::PhysicsError, id::BodyId};

/// Sealed dimension of a local f32 Baryx host. Both engines share foundation `BodyId`.
pub trait BaryxDim: Sized + Hooks<Self> {
    /// Live physics world.
    type World: Engine<Self>;
    /// Reusable engine snapshot.
    type WorldSnapshot: Default;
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
    /// Host-local rollback budget, empty in 2D.
    type Parity: Copy + Default;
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
    fn digest(world: &D::World) -> Result<[u8; 32], PhysicsError>;
    fn sync(world: &mut D::World) -> Result<(), PhysicsError>;
    fn reserve(world: &mut D::World, parity: D::Parity) -> Result<(), PhysicsError>;
    fn validate_checkpoint_capacity(
        _world: &D::World,
        _parity: D::Parity,
    ) -> Result<(), PhysicsError> {
        Ok(())
    }
    fn set_body_enabled_synced(
        world: &mut D::World,
        parity: D::Parity,
        id: BodyId,
        enabled: bool,
    ) -> Result<(), BaryxError>;
    fn displacement(delta: D::ShiftDelta) -> [f64; 3];
    fn correction(
        world: &D::World,
        id: BodyId,
        local: [f64; 3],
        target: &ReconcileKinematics,
    ) -> Result<Correction<D>, BaryxError>;
}

// Only forward identical inherent operations here. All transaction and rollback policy lives in host.
pub trait Engine<D: BaryxDim>: Sized {
    fn transaction<T, E: From<PhysicsError>>(
        &mut self,
        run: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E>;
    fn capture_snapshot(&mut self, out: &mut D::WorldSnapshot);
    fn restore_snapshot(&mut self, snap: &D::WorldSnapshot) -> Result<(), PhysicsError>;
    fn recycle_snapshot(&mut self, snap: &mut D::WorldSnapshot);
    fn step_index(&self) -> u64;
    fn set_log(&mut self, enabled: bool) -> Result<(), PhysicsError>;
    fn stages(&self, out: &mut Vec<StageDigestEntry>);
    fn create(&mut self, desc: D::BodyDesc, user_data: u64) -> Result<BodyId, PhysicsError>;
    fn destroy_body(&mut self, id: BodyId) -> Result<(), PhysicsError>;
    fn exists(&self, id: BodyId) -> bool;
    fn body_user_data(&self, id: BodyId) -> Option<u64>;
    fn is_body_enabled(&self, id: BodyId) -> Option<bool>;
    fn body_type(&self, id: BodyId) -> Option<BodyType>;
    fn is_body_awake(&self, id: BodyId) -> Option<bool>;
    fn set_body_sleeping(&mut self, id: BodyId, sleep: bool) -> Result<(), PhysicsError>;
    fn shift_origin(&mut self, delta: D::ShiftDelta) -> Result<(), PhysicsError>;
    fn reconcile(
        &mut self,
        id: BodyId,
        c: Correction<D>,
        policy: ReconcilePolicy,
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
            fn transaction<T, E: From<PhysicsError>>(
                &mut self,
                run: impl FnOnce(&mut Self) -> Result<T, E>,
            ) -> Result<T, E> {
                self.try_sync_transaction(run)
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
            fn set_log(&mut self, enabled: bool) -> Result<(), PhysicsError> {
                let mut cfg = *self.config();
                cfg.enable_determinism_log = enabled;
                self.set_config(cfg)
            }
            fn stages(&self, out: &mut Vec<StageDigestEntry>) {
                out.clear();
                out.extend(self.last_determinism_log().entries().iter().map(|entry| {
                    StageDigestEntry {
                        step_index: entry.step_index,
                        stage_id: entry.stage as u8,
                        digest: entry.digest,
                    }
                }));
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
            fn exists(&self, id: BodyId) -> bool {
                self.body_transform(id).is_some()
            }
            fn body_user_data(&self, id: BodyId) -> Option<u64> {
                self.body_user_data(id)
            }
            fn is_body_enabled(&self, id: BodyId) -> Option<bool> {
                self.is_body_enabled(id)
            }
            fn body_type(&self, id: BodyId) -> Option<BodyType> {
                self.body_type(id)
            }
            fn is_body_awake(&self, id: BodyId) -> Option<bool> {
                self.is_body_awake(id)
            }
            fn set_body_sleeping(&mut self, id: BodyId, sleep: bool) -> Result<(), PhysicsError> {
                self.set_body_sleeping(id, sleep)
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
            ) -> Result<ReconcileOutcome, PhysicsError> {
                self.reconcile_body_state(id, c.pose, c.linear, c.angular, policy)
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
