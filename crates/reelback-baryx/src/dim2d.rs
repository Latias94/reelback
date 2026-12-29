use crate::engine::{Correction, Hooks};
use crate::{BaryxDim, BaryxError, BaryxHost, BaryxSnapshot, ReconcileKinematics};
#[cfg(feature = "character")]
use crate::{NonDestructiveOutcome, engine::ReconcilePolicy, host::map_reconcile_outcome};
use baryx_2d::{
    BodyDesc2d, BodyId, CustomConstraintRegistry2d, DigestMode, PhysicsError, Rot2, Transform2,
    Vec2, World2d, World2dSnapshot,
};
#[cfg(feature = "character")]
use verim::fp_guard::DeterministicFpGuard;

/// Local 2D Baryx world.
pub struct Dim2d;
/// 2D rollback host.
pub type BaryxHost2d<D, E = ()> = BaryxHost<Dim2d, D, E>;
/// 2D rollback snapshot.
pub type BaryxSnapshot2d<X = ()> = BaryxSnapshot<Dim2d, X>;
/// Adapter for independently owned resources.
pub type BaryxAdapter2d = crate::BaryxAdapter<Dim2d>;
/// Temporary session backend for independently owned resources.
pub type BaryxBackendRef2d<'a, D, E = ()> = crate::BaryxBackendRef<'a, Dim2d, D, E>;
impl BaryxDim for Dim2d {
    type World = World2d;
    type WorldSnapshot = World2dSnapshot;
    type BodyDesc = BodyDesc2d;
    type ConstraintRegistry = CustomConstraintRegistry2d;
    type ShiftDelta = Vec2;
    type Pose = Transform2;
    type AngularVelocity = f32;
    type Parity = ();
    const MAGIC: &'static [u8; 8] = b"RBBX2D02";
    const DOMAIN: &'static [u8] = b"reelback.baryx2d.state_digest.v2";
}
impl Hooks<Dim2d> for Dim2d {
    fn digest(world: &World2d) -> Result<[u8; 32], PhysicsError> {
        world.canonical_digest(DigestMode::ExactInternal)
    }
    fn sync(world: &mut World2d) -> Result<(), PhysicsError> {
        world.sync_queries();
        Ok(())
    }
    fn reserve(_: &mut World2d, _: ()) -> Result<(), PhysicsError> {
        Ok(())
    }
    fn set_body_enabled_synced(
        world: &mut World2d,
        _: (),
        id: BodyId,
        enabled: bool,
    ) -> Result<(), BaryxError> {
        // No fallible work follows this write in 2D.
        world.set_body_enabled(id, enabled)?;
        world.sync_queries();
        Ok(())
    }
    fn displacement(delta: Vec2) -> [f64; 3] {
        [delta.x.into(), delta.y.into(), 0.]
    }
    fn correction(
        world: &World2d,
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
    cur: Transform2,
    lv: Vec2,
    av: f32,
    [x, y, _]: [f64; 3],
    target: &ReconcileKinematics,
) -> Result<Correction<Dim2d>, BaryxError> {
    let dx = x - f64::from(cur.p.x);
    let dy = y - f64::from(cur.p.y);
    let pos = Vec2::new(x as f32, y as f32);
    let [vx, vy, _] = target.linear_velocity;
    let linear = Vec2::new(vx, vy);
    let [_, _, angular] = target.angular_velocity;
    let [qx, qy, qz, qw] = target.rotation;
    if !pos.is_finite()
        || !linear.is_finite()
        || !angular.is_finite()
        || !target.rotation.iter().all(|v| v.is_finite())
        || qx.abs() > 1e-4
        || qy.abs() > 1e-4
    {
        return Err(BaryxError::InvalidKinematics);
    }
    let (z, w) = (f64::from(qz), f64::from(qw));
    let norm = verim::math::sqrt_f64(z * z + w * w);
    if norm < 1e-4 {
        return Err(BaryxError::InvalidKinematics);
    }
    let (z, w) = ((z / norm) as f32, (w / norm) as f32);
    let q = Rot2 {
        cos: w * w - z * z,
        sin: 2. * w * z,
    }
    .normalize();
    let rel = cur.q.inv_mul(q);
    let dw = angular - av;
    Ok(Correction {
        pose: Transform2 { p: pos, q },
        linear,
        angular,
        pos_sq: dx * dx + dy * dy,
        angle: verim::math::atan2(rel.sin, rel.cos).abs(),
        vel_sq: (linear - lv).length_squared(),
        ang_vel_sq: dw * dw,
    })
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
    Ok(map_reconcile_outcome(outcome, false))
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
    Ok(map_reconcile_outcome(outcome, false))
}

#[cfg(feature = "character")]
impl<D, E> BaryxHost2d<D, E> {
    /// Reconcile a virtual character using a global target and the host policy.
    pub fn reconcile_character(
        &self,
        character: &mut baryx_character::CharacterVirtual2d,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        self.adapter.reconcile_character(character, target)
    }
}
#[cfg(feature = "character")]
impl BaryxAdapter2d {
    /// Correct global position, orientation and linear velocity. Virtual characters
    /// have no angular velocity or sleep state.
    pub fn reconcile_character(
        &self,
        character: &mut baryx_character::CharacterVirtual2d,
        target: &ReconcileKinematics,
    ) -> Result<NonDestructiveOutcome, BaryxError> {
        let _guard = DeterministicFpGuard::enter();
        crate::host::validate_kinematics(target)?;
        let position = character.position();
        let rotation = character.rotation();
        let mut c = correction(
            Transform2 {
                p: position,
                q: rotation,
            },
            character.linear_velocity(),
            0.,
            self.origin().global_to_local(target.position),
            target,
        )?;
        let rel = c.pose.q.normalize().inv_mul(rotation);
        c.angle = verim::math::atan2(rel.sin, rel.cos).abs();
        c.ang_vel_sq = 0.;
        if let Some(outcome) = self.preflight(&c, true) {
            return Ok(outcome);
        }
        let dx = f64::from(c.pose.p.x) - f64::from(position.x);
        let dy = f64::from(c.pose.p.y) - f64::from(position.y);
        self.apply_character(
            character,
            dx * dx + dy * dy,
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
