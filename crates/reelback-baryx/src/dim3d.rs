#[cfg(any(feature = "character", feature = "vehicle"))]
use crate::NonDestructiveOutcome;
#[cfg(feature = "character")]
use crate::engine::ReconcilePolicy;
use crate::engine::{Correction, Hooks};
#[cfg(feature = "character")]
use crate::host::map_reconcile_outcome;
use crate::{BaryxCapacityParity, host::run_world_tx};
use crate::{BaryxDim, BaryxError, BaryxHost, BaryxSnapshot, ReconcileKinematics};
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
/// Adapter for independently owned resources.
pub type BaryxAdapter3d = crate::BaryxAdapter<Dim3d>;
/// Temporary session backend for independently owned resources.
pub type BaryxBackendRef3d<'a, D, E = ()> = crate::BaryxBackendRef<'a, Dim3d, D, E>;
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
        local: [f64; 3],
        target: &ReconcileKinematics,
    ) -> Result<Correction<Self>, BaryxError> {
        let cur = world
            .body_transform(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        let (lv, av) = world.body_velocity(id).ok_or(BaryxError::UnknownBody(id))?;
        correction(cur, lv, av, local, target)
    }
}
fn correction(
    cur: BodyPose3d<Vec3>,
    lv: Vec3,
    av: Vec3,
    [x, y, z]: [f64; 3],
    target: &ReconcileKinematics,
) -> Result<Correction<Dim3d>, BaryxError> {
    let dx = x - f64::from(cur.p.x);
    let dy = y - f64::from(cur.p.y);
    let dz = z - f64::from(cur.p.z);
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

impl<D, E> BaryxHost3d<D, E> {
    /// Set a local hard budget retained across portable checkpoint imports.
    pub fn reserve_capacity_parity(
        &mut self,
        parity: BaryxCapacityParity,
    ) -> Result<(), BaryxError> {
        self.adapter
            .reserve_capacity_parity(&mut self.world, parity)
    }
    /// Correct a registered chassis and wheels using global position in meters.
    #[cfg(feature = "vehicle")]
    pub fn reconcile_vehicle(
        &mut self,
        vehicle: &mut baryx_vehicle::VehicleController3d,
        target: &ReconcileKinematics,
        wheels: &[baryx_vehicle::WheelCorrection3d],
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        self.adapter
            .reconcile_vehicle(&mut self.world, vehicle, target, wheels)
    }
}
impl BaryxAdapter3d {
    /// Reserve a local rollback budget for the bound world.
    pub fn reserve_capacity_parity(
        &mut self,
        world: &mut World3d,
        parity: BaryxCapacityParity,
    ) -> Result<(), BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        Dim3d::reserve(world, Some(parity))?;
        self.reserved_parity = Some(parity);
        Ok(())
    }
    /// Apply global chassis kinematics and wheel samples as one transaction.
    /// Wheel samples must match exactly for a chassis deadband skip.
    #[cfg(feature = "vehicle")]
    pub fn reconcile_vehicle(
        &self,
        world: &mut World3d,
        vehicle: &mut baryx_vehicle::VehicleController3d,
        target: &ReconcileKinematics,
        wheels: &[baryx_vehicle::WheelCorrection3d],
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        if wheels.len() != vehicle.descriptor().wheels.len() {
            return Err(PhysicsError::InvalidParameter.into());
        }
        let mut unchanged = true;
        for (index, sample) in wheels.iter().enumerate() {
            if !sample.spin_angle.is_finite()
                || !sample.angular_velocity.is_finite()
                || !sample.compression.is_finite()
            {
                return Err(PhysicsError::NonFinite.into());
            }
            let current = vehicle.wheel_state(index)?;
            unchanged &= sample.spin_angle == current.spin_angle
                && sample.angular_velocity == current.angular_velocity
                && sample.compression == current.compression;
        }
        self.reconcile_body(
            world,
            vehicle.chassis(),
            target,
            unchanged,
            |world, c, policy| {
                vehicle.reconcile_state(world, c.pose, c.linear, c.angular, wheels, policy)
            },
        )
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

#[cfg(feature = "character")]
impl<D, E> BaryxHost3d<D, E> {
    /// Reconcile a virtual character using a global target and the host policy.
    pub fn reconcile_character(
        &self,
        character: &mut baryx_character::CharacterVirtual3d,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        self.adapter.reconcile_character(character, target)
    }
}
#[cfg(feature = "character")]
impl BaryxAdapter3d {
    /// Correct global position, orientation and linear velocity. Virtual characters
    /// have no angular velocity or sleep state.
    pub fn reconcile_character(
        &self,
        character: &mut baryx_character::CharacterVirtual3d,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        crate::host::validate_kinematics(target)?;
        let position = character.position();
        let rotation = character.rotation();
        let mut c = correction(
            BodyPose3d::new(position, rotation),
            character.linear_velocity(),
            Vec3::ZERO,
            self.origin().global_to_local(target.position),
            target,
        )?;
        // Match CharacterVirtual3d's validate_rotation and rotation_distance
        // exactly, including operand order at the inclusive angular boundary.
        let q = c.pose.q.normalize().canonical_hemisphere();
        let r = q.inv_mul(rotation).canonical_hemisphere();
        c.angle = 2. * verim::math::atan2(Vec3::new(r.x, r.y, r.z).length(), r.w.abs());
        c.ang_vel_sq = 0.;
        if let Some(outcome) = self.preflight(&c, true) {
            return Ok(outcome);
        }
        let dx = f64::from(c.pose.p.x) - f64::from(position.x);
        let dy = f64::from(c.pose.p.y) - f64::from(position.y);
        let dz = f64::from(c.pose.p.z) - f64::from(position.z);
        self.apply_character(
            character,
            dx * dx + dy * dy + dz * dz,
            c.angle,
            |character, out| character.capture_state(out),
            |character| {
                character.reconcile_state_with_rotation(
                    c.pose.p,
                    c.pose.q,
                    c.linear,
                    self.reconcile_policy(),
                )
            },
            |character, bytes| character.restore_state(bytes),
        )
    }
}
