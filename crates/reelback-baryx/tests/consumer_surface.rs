//! External-consumer compile & re-export surface gate (`BARYX-01`).
//!
//! Deliberately imports ONLY `reelback_baryx` (never `reelback_core` directly!) to guarantee
//! downstream physics host crates can implement `BaryxSimDriver` and drive `BaryxHost2d/3d`
//! without adding a separate `reelback-core` dependency.

#[cfg(feature = "3d")]
#[test]
fn consumer_3d_uses_only_reelback_baryx_reexports() {
    use baryx_3d::{BodyDesc3d, Vec3, World3d};
    use reelback_baryx::reelback_core::{PeerId, classify_reconcile_zone};
    use reelback_baryx::{
        BaryxHost3d, BaryxSimDriver, BeforeFrame, CompletedTick, DeterminismDiagnostics, Dim3d,
        EntityKey, LagCompBackend, LagCompQuery, LagCompRay, LagCompRing3d, NetworkEntityId,
        NonDestructiveOutcome, NonDestructiveReconcile, PortableCheckpoint, ReconcileKinematics,
        ReconcileSample, ReconcileZone, RollbackBackend,
    };

    // Stateless drivers need no rollback extension implementation.
    struct MinimalDriver3d;
    impl BaryxSimDriver<Dim3d> for MinimalDriver3d {
        type Input = u8;

        type Effect = ();
        fn step_world(
            &self,
            step: &mut reelback_baryx::BaryxStep<'_, Dim3d>,
            _frame: BeforeFrame,
            dt: f32,
            _inputs: &[Self::Input],
            _: &mut reelback_baryx::StepContext<'_, ()>,
        ) -> Result<(), reelback_baryx::BaryxError> {
            let world = step.world_mut();
            world.step(dt).map_err(Into::into)
        }
    }

    let mut host = BaryxHost3d::new(World3d::new(), MinimalDriver3d, 1.0 / 60.0);
    let key = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    host.create_replicated_body(key, BodyDesc3d::dynamic_at(Vec3::new(0.0, 2.0, 0.0)))
        .unwrap();

    let mut snap = None;
    host.capture(&mut snap).unwrap();
    host.step(
        BeforeFrame(0),
        &[0],
        &mut reelback_core::StepContext::new(
            BeforeFrame(0),
            reelback_core::SimulationPass::Live,
            &mut Default::default(),
        ),
    )
    .unwrap();
    let _ = host.state_digest().unwrap();
    let _ = host.parity_digest();
    let _ = host.stage_digests();

    let mut ckpt = Vec::new();
    let frame = host.encode_checkpoint(&mut ckpt).unwrap();
    assert_eq!(frame, BeforeFrame(1));

    let th = host.reconcile_thresholds();
    let sample = ReconcileSample {
        is_locally_owned: true,
        local_sleeping: false,
        authoritative_sleeping: false,
        pos_err_m: 0.05,
        rot_err_rad: 0.02,
        lin_vel_err_mps: 0.1,
        ang_vel_err_rad_s: 0.0,
    };
    assert_eq!(
        classify_reconcile_zone(&sample, &th),
        ReconcileZone::SoftReconcile
    );

    let out = host
        .reconcile_entity(
            key,
            &ReconcileKinematics {
                position: [0.0, 2.0, 0.0],
                rotation: [0.0, 0.0, 0.0, 1.0],
                linear_velocity: [0.0; 3],
                angular_velocity: [0.0; 3],
                authoritative_sleeping: false,
            },
        )
        .unwrap();
    assert!(matches!(
        out,
        NonDestructiveOutcome::SkippedNoOp
            | NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
    ));

    let mut lag_ring = LagCompRing3d::new(4);
    let _ = lag_ring.query_swept_ray(&LagCompQuery {
        shooter: PeerId(1),
        target_tick: CompletedTick(0),
        alpha_permille: 0,
        claimed_rewind_ms: 0,
        verified_rtt_ms: 50,
        max_rewind_ms: 100,
        ray: LagCompRay {
            origin_f64: [0.0; 3],
            dir_f64: [1.0, 0.0, 0.0],
            max_distance: 10.0,
        },
    });
}

#[cfg(feature = "2d")]
#[test]
fn consumer_2d_uses_only_reelback_baryx_reexports() {
    use baryx_2d::{BodyDesc2d, Vec2, World2d};
    use reelback_baryx::reelback_core::classify_reconcile_zone;
    use reelback_baryx::{
        BaryxHost2d, BaryxSimDriver, BeforeFrame, DeterminismDiagnostics, Dim2d, EntityKey,
        NetworkEntityId, NonDestructiveOutcome, NonDestructiveReconcile, PortableCheckpoint,
        ReconcileKinematics, ReconcileSample, ReconcileZone, RollbackBackend,
    };

    struct MinimalDriver2d;
    impl BaryxSimDriver<Dim2d> for MinimalDriver2d {
        type Input = u8;

        type Effect = ();
        fn step_world(
            &self,
            step: &mut reelback_baryx::BaryxStep<'_, Dim2d>,
            _frame: BeforeFrame,
            dt: f32,
            _inputs: &[Self::Input],
            _: &mut reelback_baryx::StepContext<'_, ()>,
        ) -> Result<(), reelback_baryx::BaryxError> {
            let world = step.world_mut();
            world.step_default(dt).map_err(Into::into)
        }
    }

    let mut host = BaryxHost2d::new(World2d::new(), MinimalDriver2d, 1.0 / 60.0);
    let key = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    host.create_replicated_body(key, BodyDesc2d::dynamic_at(Vec2::new(0.0, 2.0)))
        .unwrap();

    let mut snap = None;
    host.capture(&mut snap).unwrap();
    host.step(
        BeforeFrame(0),
        &[0],
        &mut reelback_core::StepContext::new(
            BeforeFrame(0),
            reelback_core::SimulationPass::Live,
            &mut Default::default(),
        ),
    )
    .unwrap();
    let _ = host.state_digest().unwrap();
    let _ = host.parity_digest();
    let _ = host.stage_digests();

    let mut ckpt = Vec::new();
    let frame = host.encode_checkpoint(&mut ckpt).unwrap();
    assert_eq!(frame, BeforeFrame(1));

    let th = host.reconcile_thresholds();
    let sample = ReconcileSample {
        is_locally_owned: true,
        local_sleeping: false,
        authoritative_sleeping: false,
        pos_err_m: 0.05,
        rot_err_rad: 0.02,
        lin_vel_err_mps: 0.1,
        ang_vel_err_rad_s: 0.0,
    };
    assert_eq!(
        classify_reconcile_zone(&sample, &th),
        ReconcileZone::SoftReconcile
    );

    let out = host
        .reconcile_entity(
            key,
            &ReconcileKinematics {
                position: [0.0, 2.0, 0.0],
                rotation: [0.0, 0.0, 0.0, 1.0],
                linear_velocity: [0.0; 3],
                angular_velocity: [0.0; 3],
                authoritative_sleeping: false,
            },
        )
        .unwrap();
    assert!(matches!(
        out,
        NonDestructiveOutcome::SkippedNoOp
            | NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
    ));
}

#[cfg(any(feature = "2d", feature = "3d"))]
#[test]
fn generic_driver_can_be_implemented_without_a_dimension_shorthand() {
    use baryx_foundation::error::PhysicsError;
    use reelback_baryx::{BaryxDim, BaryxSimDriver, BeforeFrame};
    struct Driver;
    impl<D: BaryxDim> BaryxSimDriver<D> for Driver {
        type Input = ();
        type Effect = ();
        fn step_world(
            &self,
            _: &mut reelback_baryx::BaryxStep<'_, D>,
            _: BeforeFrame,
            _: f32,
            _: &[()],
            _: &mut reelback_baryx::StepContext<'_, ()>,
        ) -> Result<(), reelback_baryx::BaryxError> {
            Err(PhysicsError::BinaryCapabilityMissing.into())
        }
    }
    #[cfg(feature = "2d")]
    let _ = reelback_baryx::BaryxHost2d::new(baryx_2d::World2d::new(), Driver, 1. / 60.);
    #[cfg(feature = "3d")]
    let _ = reelback_baryx::BaryxHost3d::new(baryx_3d::World3d::new(), Driver, 1. / 60.);
}

#[cfg(feature = "3d")]
#[path = "support/borrowed.rs"]
mod borrowed;

#[cfg(any(feature = "2d", feature = "3d"))]
#[test]
fn adapters_remain_shareable_ecs_resources() {
    fn shared<T: Send + Sync>() {}
    #[cfg(feature = "2d")]
    shared::<reelback_baryx::BaryxAdapter2d>();
    #[cfg(feature = "3d")]
    shared::<reelback_baryx::BaryxAdapter3d>();
}
