#[cfg(any(feature = "character", feature = "vehicle"))]
use crate::NonDestructiveOutcome;
#[cfg(any(feature = "character", feature = "vehicle"))]
use crate::engine::ReconcilePolicy;
use crate::engine::{Correction, Hooks};
#[cfg(any(feature = "character", feature = "vehicle"))]
use crate::host::map_reconcile_outcome;
use crate::{BaryxDim, BaryxError, BaryxHost, BaryxSnapshot, ReconcileKinematics};
use baryx_3d::{
    BodyDesc3d, BodyId, BodyPose3d, BodyType, CustomConstraintRegistry3d, PhysicsError, Quat,
    SyncTransactionScratch3d, Vec3, World3d, World3dSnapshot,
};
#[cfg(any(feature = "character", feature = "vehicle"))]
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
    type TxScratch = SyncTransactionScratch3d;
    type BodyDesc = BodyDesc3d;
    type ConstraintRegistry = CustomConstraintRegistry3d;
    type ShiftDelta = Vec3;
    type Pose = BodyPose3d<Vec3>;
    type AngularVelocity = Vec3;
    const MAGIC: &'static [u8; 8] = b"RBBX3D01";
    const DOMAIN: &'static [u8] = b"reelback.baryx3d.state_digest.v1";
}
impl Hooks<Dim3d> for Dim3d {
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
    fn validate_extra_candidate_pairs(
        world: &World3d,
        remaining_pairs: usize,
    ) -> Result<(), PhysicsError> {
        validate_kinematic_solid_pairs(world, remaining_pairs)
    }
}

// Baryx 0.7.0's `count_awake_candidate_pairs_up_to` skips non-sensor Kinematic vs non-Dynamic
// non-HalfSpace overlaps, whereas broadphase ingestion + `detect` still budget them before
// narrowphase filtering. Count only this disjoint pair subset so checkpoint imports never pass
// capacity validation and immediately fail on their first step.
fn validate_kinematic_solid_pairs(
    world: &World3d,
    mut remaining: usize,
) -> Result<(), PhysicsError> {
    use alloc::{collections::BTreeSet, vec::Vec};
    use baryx_3d::{QueryFilter3d, Shape3d, Transform3, WorldPos3};

    let spec = world.config().speculative_distance;
    let mut non_dyn_solids = BTreeSet::new();
    world.visit_shapes(|id, body, desc| {
        if !desc.is_sensor
            && !desc.shape.is_empty()
            && !matches!(desc.shape.baked(), Shape3d::HalfSpace(_))
            && world.is_body_enabled(body) == Some(true)
            && world.body_type(body) != Some(BodyType::Dynamic)
        {
            non_dyn_solids.insert(id);
        }
    });
    if non_dyn_solids.is_empty() {
        return Ok(());
    }
    let mut visited = BTreeSet::new();
    let mut hits = Vec::new();
    let mut result = Ok(());
    world.visit_shapes(|id, body, desc| {
        if result.is_err()
            || desc.is_sensor
            || desc.shape.is_empty()
            || world.body_type(body) != Some(BodyType::Kinematic)
            || world.is_body_awake(body) != Some(true)
        {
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
        let mut aabb = pose.p.conservative_world_aabb(local);
        let pad = Vec3::splat(spec);
        aabb.min -= pad;
        aabb.max += pad;
        let filter = QueryFilter3d {
            collision: desc.filter,
            exclude_body: Some(body),
            ..QueryFilter3d::ALL
        };
        result = world.query_aabb(aabb, filter, &mut hits);
        if result.is_ok() {
            visited.insert(id);
            let extra = hits
                .iter()
                .filter(|other| non_dyn_solids.contains(*other) && !visited.contains(*other))
                .count();
            if extra > remaining {
                result = Err(PhysicsError::CapacityExceeded);
            } else {
                remaining -= extra;
            }
        }
    });
    result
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
    // Scale only inputs whose f32 dot product might overflow before narrowing.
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

#[cfg(feature = "vehicle")]
impl<D, E> BaryxHost3d<D, E> {
    /// Correct a registered chassis and wheels using global position in meters and
    /// [`baryx_vehicle::WheelReconcileTolerance::ZERO`].
    pub fn reconcile_vehicle(
        &mut self,
        vehicle: &mut baryx_vehicle::VehicleController3d,
        target: &ReconcileKinematics,
        wheels: &[baryx_vehicle::WheelCorrection3d],
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        self.adapter
            .reconcile_vehicle(&mut self.world, vehicle, target, wheels)
    }

    /// Correct a registered chassis, authoritative sleep decision, and wheels using global
    /// position in meters and an explicit per-wheel deadband tolerance.
    pub fn reconcile_vehicle_with_tolerance(
        &mut self,
        vehicle: &mut baryx_vehicle::VehicleController3d,
        target: &ReconcileKinematics,
        wheels: &[baryx_vehicle::WheelCorrection3d],
        wheel_tolerance: baryx_vehicle::WheelReconcileTolerance,
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        self.adapter.reconcile_vehicle_with_tolerance(
            &mut self.world,
            vehicle,
            target,
            wheels,
            wheel_tolerance,
        )
    }
}
#[cfg(feature = "vehicle")]
impl BaryxAdapter3d {
    /// Apply global chassis kinematics and wheel samples atomically with exact wheel matching
    /// ([`baryx_vehicle::WheelReconcileTolerance::ZERO`]).
    pub fn reconcile_vehicle(
        &self,
        world: &mut World3d,
        vehicle: &mut baryx_vehicle::VehicleController3d,
        target: &ReconcileKinematics,
        wheels: &[baryx_vehicle::WheelCorrection3d],
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        self.reconcile_vehicle_with_tolerance(
            world,
            vehicle,
            target,
            wheels,
            baryx_vehicle::WheelReconcileTolerance::ZERO,
        )
    }

    /// Apply global chassis kinematics, authoritative sleep state, and wheel samples atomically
    /// with configurable [`baryx_vehicle::WheelReconcileTolerance`].
    pub fn reconcile_vehicle_with_tolerance(
        &self,
        world: &mut World3d,
        vehicle: &mut baryx_vehicle::VehicleController3d,
        target: &ReconcileKinematics,
        wheels: &[baryx_vehicle::WheelCorrection3d],
        wheel_tolerance: baryx_vehicle::WheelReconcileTolerance,
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        use crate::engine::{OverThresholdAction, ReconcileOutcome};

        let _guard = DeterministicFpGuard::enter();
        wheel_tolerance.validate()?;
        crate::host::validate_kinematics(target)?;
        let id = vehicle.chassis();
        let body_type = world.body_type(id);
        if !world
            .is_body_enabled(id)
            .ok_or(BaryxError::UnknownBody(id))?
            || self.is_body_quarantined(id)
            || body_type == Some(BodyType::Static)
        {
            return Ok(NonDestructiveOutcome::SkippedDisabledOrStatic);
        }

        let cur_pose = world
            .body_transform(id)
            .ok_or(BaryxError::UnknownBody(id))?;
        let (cur_lv, cur_av) = world.body_velocity(id).ok_or(BaryxError::UnknownBody(id))?;
        let local_pos = self.origin().global_to_local(target.position);
        let c = correction(cur_pose, cur_lv, cur_av, local_pos, target)?;
        let was_awake = world.is_body_awake(id) == Some(true);
        let is_dynamic = body_type == Some(BodyType::Dynamic);
        let sleep_matches = !is_dynamic || was_awake != target.authoritative_sleeping;

        // Guard already-sleeping vehicles against spinning wheel samples: baryx-3d 0.7.0's
        // `set_body_sleeping(true)` returns early when already asleep without re-running
        // `VehicleConstraint::prevents_sleep()` (0.17 rad/s wheel spin threshold).
        if is_dynamic
            && !was_awake
            && target.authoritative_sleeping
            && wheels.len() == vehicle.descriptor().wheels.len()
            && wheels.iter().all(|w| {
                w.spin_angle.is_finite()
                    && w.angular_velocity.is_finite()
                    && w.compression.is_finite()
            })
            && wheels
                .iter()
                .any(|w| baryx_foundation::math::abs_f32(w.angular_velocity) > 0.17)
        {
            return Err(PhysicsError::InvalidParameter.into());
        }

        let policy = self.reconcile_policy();
        let chassis_in_deadband = sleep_matches && self.in_deadband(&c);
        if !chassis_in_deadband
            && policy.on_exceed_threshold == OverThresholdAction::RejectWithoutMutation
            && !policy.allows_soft(c.pos_sq, 0.0)
        {
            return Ok(NonDestructiveOutcome::RequiresHardRollback);
        }

        // Delegate 100% of wheel validation (compression bounds, locked differentials, tracked
        // banks) and `wheel_tolerance` classification directly to `baryx-vehicle`. When the
        // chassis is inside Reelback's deadband, supply its current pose/velocities so `baryx`
        // skips chassis mutation while still validating and applying wheel-only updates.
        let outcome = if chassis_in_deadband {
            let wheel_only_policy = ReconcilePolicy {
                preserve_warm_start: true,
                preserve_sleep: true,
                ..policy
            };
            vehicle.reconcile_state_with_sleep(
                world,
                cur_pose,
                cur_lv,
                cur_av,
                wheels,
                wheel_only_policy,
                None,
                wheel_tolerance,
            )?
        } else {
            vehicle.reconcile_state_with_sleep(
                world,
                c.pose,
                c.linear,
                c.angular,
                wheels,
                policy,
                is_dynamic.then_some(target.authoritative_sleeping),
                wheel_tolerance,
            )?
        };
        if matches!(
            outcome,
            ReconcileOutcome::SoftReconciled | ReconcileOutcome::Teleported
        ) {
            world
                .sync_queries()
                .map_err(|_| BaryxError::RollbackRescueFailed)?;
        }
        let woke_body = !was_awake && world.is_body_awake(id) == Some(true);
        Ok(map_reconcile_outcome(outcome, woke_body))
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
        let rotation = character.rotation();
        let mut c = correction(
            BodyPose3d::new(character.position(), rotation),
            character.linear_velocity(),
            Vec3::ZERO,
            self.origin().global_to_local(target.position),
            target,
        )?;
        // Match CharacterVirtual3d's post-validation rotation distance so deadband_rot_rad
        // never returns SkippedNoOp when Baryx's rotation_snap_threshold would reject.
        let q = c.pose.q.normalize().canonical_hemisphere();
        let r = q.inv_mul(rotation).canonical_hemisphere();
        c.angle = 2. * verim::math::atan2(Vec3::new(r.x, r.y, r.z).length(), r.w.abs());
        c.ang_vel_sq = 0.;
        if let Some(outcome) = self.preflight(&c, true) {
            return Ok(outcome);
        }
        let outcome = character.reconcile_state_with_rotation(
            c.pose.p,
            c.pose.q,
            c.linear,
            self.reconcile_policy(),
        )?;
        Ok(map_reconcile_outcome(outcome, false))
    }
}
