#[cfg(feature = "character")]
use crate::engine::ReconcilePolicy;
use crate::engine::{Correction, Hooks};
use crate::{BaryxCapacityParity, BaryxRollbackExtra, BaryxSimDriver, host::run_world_tx};
use crate::{BaryxDim, BaryxError, BaryxHost, BaryxSnapshot, ReconcileKinematics};
#[cfg(any(feature = "character", feature = "vehicle"))]
use crate::{NonDestructiveOutcome, host::map_reconcile_outcome};
use baryx_3d::{
    BodyDesc3d, BodyId, BodyPose3d, BodyType, CustomConstraintRegistry3d, DigestMode, PhysicsError,
    Quat, Vec3, World3d, World3dSnapshot,
};
use verim::fp_guard::DeterministicFpGuard;

/// Local 3D Baryx world.
pub struct Dim3d;
/// 3D rollback host.
pub type BaryxHost3d<D, E = ()> = BaryxHost<Dim3d, D, E>;
/// 3D rollback snapshot.
pub type BaryxSnapshot3d<X = ()> = BaryxSnapshot<Dim3d, X>;
pub use crate::host::BaryxSimDriver3d;
impl BaryxDim for Dim3d {
    type World = World3d;
    type WorldSnapshot = World3dSnapshot;
    type BodyDesc = BodyDesc3d;
    type ConstraintRegistry = CustomConstraintRegistry3d;
    type ShiftDelta = Vec3;
    type Pose = BodyPose3d<Vec3>;
    type AngularVelocity = Vec3;
    type Parity = Option<BaryxCapacityParity>;
    const MAGIC: &'static [u8; 8] = b"RBBX3D02";
    const DOMAIN: &'static [u8] = b"reelback.baryx3d.state_digest.v2";
}
impl Hooks<Dim3d> for Dim3d {
    fn digest(world: &World3d) -> Result<[u8; 32], PhysicsError> {
        world.state_digest(DigestMode::ExactInternal)
    }
    fn sync(world: &mut World3d) -> Result<(), PhysicsError> {
        world.sync_queries().map(|_| ())
    }
    fn reserve(
        world: &mut World3d,
        parity: Option<BaryxCapacityParity>,
    ) -> Result<(), PhysicsError> {
        if let Some(p) = parity {
            world.reserve_rollback_capacity(p.bodies, p.shapes, p.pairs, p.pages)?;
        }
        Ok(())
    }
    fn validate_checkpoint_capacity(
        world: &World3d,
        parity: Option<BaryxCapacityParity>,
    ) -> Result<(), PhysicsError> {
        let Some(p) = parity else { return Ok(()) };
        // Decoding restores cached contacts, but not the transient candidate list
        // checked by reserve_rollback_capacity. Check both budgets independently.
        let stats = world.stats();
        if stats.contact_pair_count > p.pairs {
            return Err(PhysicsError::InvalidParameter);
        }
        let n = stats.shape_count as u64;
        if n.saturating_mul(n.saturating_sub(1)) / 2 <= p.pairs as u64 {
            return Ok(());
        }
        validate_awake_pairs(world, p.pairs)
    }
    fn set_body_enabled_synced(
        world: &mut World3d,
        parity: Option<BaryxCapacityParity>,
        id: BodyId,
        enabled: bool,
    ) -> Result<(), BaryxError> {
        Ok(run_world_tx::<Self, _, BaryxError>(
            world,
            parity,
            |world| {
                world.set_body_enabled(id, enabled)?;
                world.sync_queries()?;
                Ok(())
            },
        )?)
    }
    fn displacement(delta: Vec3) -> [f64; 3] {
        [delta.x.into(), delta.y.into(), delta.z.into()]
    }
    fn correction(
        world: &World3d,
        id: BodyId,
        [x, y, z]: [f64; 3],
        target: &ReconcileKinematics,
    ) -> Result<Correction<Self>, BaryxError> {
        let pos = Vec3::new(x as f32, y as f32, z as f32);
        let [vx, vy, vz] = target.linear_velocity;
        let linear = Vec3::new(vx, vy, vz);
        let [ax, ay, az] = target.angular_velocity;
        let angular = Vec3::new(ax, ay, az);
        let [x, y, z, w] = target.rotation.map(f64::from);
        let q_len_sq = x * x + y * y + z * z + w * w;
        if !pos.is_finite()
            || !linear.is_finite()
            || !angular.is_finite()
            || !q_len_sq.is_finite()
            || q_len_sq < 1e-8
        {
            return Err(BaryxError::InvalidKinematics);
        }
        // Keep Baryx's exact rounding at soft/teleport boundaries. Scale only
        // inputs whose f32 dot product might overflow (including rounding margin).
        let [x, y, z, w] = if q_len_sq > f64::from(f32::MAX) * 0.5 {
            let len = verim::math::sqrt_f64(q_len_sq);
            [x, y, z, w].map(|v| (v / len) as f32)
        } else {
            target.rotation
        };
        let q = Quat::from_xyzw(x, y, z, w).normalize();
        let cur = world
            .body_transform(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        let (lv, av) = world.body_velocity(id).ok_or(BaryxError::UnknownBody(id))?;
        let dx = f64::from(pos.x) - f64::from(cur.p.x);
        let dy = f64::from(pos.y) - f64::from(cur.p.y);
        let dz = f64::from(pos.z) - f64::from(cur.p.z);
        let angle = if q == cur.q {
            0.
        } else {
            let r = cur.q.inv_mul(q);
            2. * verim::math::atan2(Vec3::new(r.x, r.y, r.z).length(), r.w.abs())
        };
        Ok(Correction {
            pose: BodyPose3d::new(pos, q),
            linear,
            angular,
            pos_sq: dx * dx + dy * dy + dz * dz,
            angle,
            vel_sq: (linear - lv).length_squared(),
            ang_vel_sq: (angular - av).length_squared(),
        })
    }
}

// A checkpoint may precede its first collision pass. Query the published BVH
// for tight overlaps without advancing the solver or mutating the contact cache.
fn validate_awake_pairs(world: &World3d, mut remaining: usize) -> Result<(), PhysicsError> {
    use alloc::{collections::BTreeSet, vec::Vec};
    use baryx_3d::{QueryFilter3d, Shape3d, Transform3, WorldPos3};

    // Baryx plane_pairs requires a dynamic body or a sensor on either side.
    // Collect planes first because a query can hit a shape later in visit order.
    let mut solid_planes = BTreeSet::new();
    world.visit_shapes(|id, _, desc| {
        if !desc.is_sensor && matches!(desc.shape.baked(), Shape3d::HalfSpace(_)) {
            solid_planes.insert(id);
        }
    });
    let mut visited = BTreeSet::new();
    let mut hits = Vec::new();
    let mut result = Ok(());
    world.visit_shapes(|id, body, desc| {
        if result.is_err() || world.is_body_awake(body) != Some(true) || desc.shape.is_empty() {
            return;
        }
        let Some(pose) = world.body_transform(body) else {
            result = Err(PhysicsError::InvalidHandle);
            return;
        };
        let local = desc.shape.compute_aabb(Transform3 {
            p: pose.q.rotate(desc.local_transform.p),
            q: pose.q * desc.local_transform.q,
        });
        let filter = QueryFilter3d {
            collision: desc.filter,
            exclude_body: Some(body),
            ..QueryFilter3d::ALL
        };
        result = world.query_aabb(pose.p.conservative_world_aabb(local), filter, &mut hits);
        if result.is_ok() {
            // An awake-awake pair is returned twice, an awake-static pair once.
            visited.insert(id);
            let skip_solid_planes =
                !desc.is_sensor && world.body_type(body) != Some(BodyType::Dynamic);
            let new_pairs = hits
                .iter()
                .filter(|other| !visited.contains(*other))
                .filter(|other| !skip_solid_planes || !solid_planes.contains(*other))
                .count();
            if new_pairs > remaining {
                result = Err(PhysicsError::InvalidParameter);
            } else {
                remaining -= new_pairs;
            }
        }
    });
    result
}

impl<D: BaryxSimDriver<Dim3d, E>, E: BaryxRollbackExtra<Vec3>> BaryxHost3d<D, E> {
    /// Set a local hard budget retained across portable checkpoint imports.
    pub fn reserve_capacity_parity(
        &mut self,
        parity: BaryxCapacityParity,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        Dim3d::reserve(&mut self.world, Some(parity))?;
        self.reserved_parity = Some(parity);
        Ok(())
    }
    /// Correct a registered chassis and wheels using [`Self::reconcile_policy`].
    /// Supply `pose` in local-origin `Vec3` coordinates. After an origin shift,
    /// convert global positions to the current local origin before calling.
    /// Vehicle corrections bypass entity deadband thresholds. The host's
    /// teleport escalation policy still applies.
    #[cfg(feature = "vehicle")]
    pub fn reconcile_vehicle(
        &mut self,
        vehicle: &mut baryx_vehicle::VehicleController3d,
        pose: BodyPose3d<Vec3>,
        lin_vel: Vec3,
        ang_vel: Vec3,
        wheels: &[baryx_vehicle::WheelCorrection3d],
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        let chassis = vehicle.chassis();
        if !self
            .world
            .is_body_enabled(chassis)
            .ok_or(BaryxError::UnknownBody(chassis))?
            || self.world.body_type(chassis) == Some(BodyType::Static)
            || self.is_body_quarantined(chassis)
        {
            return Ok(NonDestructiveOutcome::SkippedDisabledOrStatic);
        }
        let policy = self.reconcile_policy();
        let result = run_world_tx::<Dim3d, _, _>(&mut self.world, self.reserved_parity, |world| {
            let was_awake = world.is_body_awake(chassis) == Some(true);
            let outcome = vehicle.reconcile_state(world, pose, lin_vel, ang_vel, wheels, policy)?;
            // Registered wheels are a world extension, so abort restores both
            // the controller's shared frame and its chassis.
            self.deadbands.check_outcome(outcome)?;
            if !matches!(outcome, baryx_3d::ReconcileOutcome::Skipped) {
                world.sync_queries()?;
            }
            Ok(map_reconcile_outcome(
                outcome,
                !was_awake && world.is_body_awake(chassis) == Some(true),
            ))
        });
        crate::metadata::finish_reconcile(result)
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
    Ok(map_reconcile_outcome(outcome, false))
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
    Ok(map_reconcile_outcome(outcome, false))
}
