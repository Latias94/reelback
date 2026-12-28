//! 2D/3D symmetric contract & regression suite covering `BARYX-02` through `BARYX-06`:
//! - Transactional `unbind_replicated_body` & `rebind_replicated_body` (atomicity & fault paths)
//! - Composite `RollbackBackend::state_digest` vs raw `world_state_digest`
//! - Cross-layer `ReconcileThresholds` == `BaryxHost::reconcile_thresholds` == `ReconcilePolicy`
//!   with zero `0.10..=0.25 m` dead zone & independent angular-velocity deadband
//! - Strict `step_index + 1` validation (`BaryxError::StepIndexMismatch`) & rescue inside `RollbackSession`
//! - All-or-nothing transactional `reclaim_quarantined`

#[cfg(feature = "2d")]
mod symmetry_2d {
    use std::collections::BTreeMap;

    use baryx_2d::{BodyDesc2d, BodyId, PhysicsError, ReconcilePolicy, Vec2, World2d};
    use reelback_baryx::reelback_core::{
        AbortDisposition, DesyncPolicy, NoopTelemetrySink, RepeatLastInputPredictor,
        RollbackAbortReason, RollbackConfig, RollbackSession, SessionMode, classify_reconcile_zone,
    };
    use reelback_baryx::{
        BaryxError, BaryxHost2d, BaryxSimDriver2d, BeforeFrame, CompletedTick, EntityKey,
        NetworkEntityId, NonDestructiveOutcome, NonDestructiveReconcile, ReconcileKinematics,
        ReconcileSample, ReconcileThresholds, ReconcileZone, RollbackBackend,
    };

    #[derive(Clone, Copy)]
    enum StepBehavior {
        Normal,
        SkipStep,
        DoubleStep,
    }

    struct ConfigurableDriver2d {
        behavior: StepBehavior,
    }

    impl BaryxSimDriver2d for ConfigurableDriver2d {
        type Input = u8;
        type ExtraSnapshot = ();

        fn step_world(
            &mut self,
            world: &mut World2d,
            _entities: &BTreeMap<EntityKey, BodyId>,
            _frame: BeforeFrame,
            dt: f32,
            _inputs: &[Self::Input],
        ) -> Result<(), PhysicsError> {
            match self.behavior {
                StepBehavior::Normal => world.step_default(dt),
                StepBehavior::SkipStep => Ok(()),
                StepBehavior::DoubleStep => {
                    world.step_default(dt)?;
                    world.step_default(dt)
                }
            }
        }
    }

    fn key(id: u64, inc: u32) -> EntityKey {
        EntityKey::new(NetworkEntityId::new(id).unwrap(), inc)
    }

    fn new_host(behavior: StepBehavior) -> BaryxHost2d<ConfigurableDriver2d> {
        BaryxHost2d::new(
            World2d::new(),
            ConfigurableDriver2d { behavior },
            1.0 / 60.0,
        )
    }

    #[test]
    fn unbind_and_rebind_are_transactional_and_preserve_invariants_2d() {
        let mut host = new_host(StepBehavior::Normal);
        let k1 = key(10, 0);
        let k2 = key(20, 0);
        let b1 = host
            .create_replicated_body(k1, BodyDesc2d::dynamic_at(Vec2::new(1.0, 2.0)))
            .unwrap();
        let b2 = host
            .create_replicated_body(k2, BodyDesc2d::dynamic_at(Vec2::new(5.0, 2.0)))
            .unwrap();

        let mut snap_before = None;
        host.capture(&mut snap_before).unwrap();
        let d_before = host.state_digest().unwrap();

        // Unknown entity rejected.
        let k_missing = key(99, 0);
        assert_eq!(
            host.unbind_replicated_body(k_missing),
            Err(BaryxError::UnknownEntity(k_missing))
        );
        assert_eq!(
            host.rebind_replicated_body(k_missing, b1),
            Err(BaryxError::UnknownEntity(k_missing))
        );

        // Create replacement body with wrong user_data -> rejected without mutating k1.
        let bad_body = host
            .world_mut()
            .create_body(BodyDesc2d::dynamic_at(Vec2::new(3.0, 4.0)))
            .unwrap();
        assert_eq!(
            host.rebind_replicated_body(k1, bad_body),
            Err(BaryxError::UserDataMismatch)
        );
        assert_eq!(host.body_id(k1), Some(b1));

        // Aliasing another entity's body -> DuplicateBody.
        assert_eq!(
            host.rebind_replicated_body(k1, b2),
            Err(BaryxError::DuplicateBody(b2))
        );
        assert_eq!(host.body_id(k1), Some(b1));

        // Null / destroyed body -> UnknownBody.
        assert_eq!(
            host.rebind_replicated_body(k1, BodyId::NULL),
            Err(BaryxError::UnknownBody(BodyId::NULL))
        );
        assert_eq!(host.body_id(k1), Some(b1));

        // Quarantined entity cannot be unbound or rebound.
        let mut valid_replacement_desc = BodyDesc2d::static_at(Vec2::new(1.0, 2.0));
        valid_replacement_desc.user_data = k1.network_id.get();
        let b1_new = host
            .world_mut()
            .create_body(valid_replacement_desc)
            .unwrap();
        host.quarantine_entity(k1, CompletedTick(1)).unwrap();
        assert_eq!(
            host.unbind_replicated_body(k1),
            Err(BaryxError::EntityQuarantined(k1))
        );
        assert_eq!(
            host.rebind_replicated_body(k1, b1_new),
            Err(BaryxError::EntityQuarantined(k1))
        );
        host.reenter_entity(k1).unwrap();

        // Successful rebind swaps forward & reverse maps atomically and changes state_digest!
        let digest_pre_rebind = host.state_digest().unwrap();
        assert_eq!(host.rebind_replicated_body(k1, b1_new), Ok(b1));
        assert_eq!(host.body_id(k1), Some(b1_new));
        assert_ne!(host.state_digest().unwrap(), digest_pre_rebind);
        // Old body is no longer owned, so another entity with matching user_data could bind it,
        // while b1_new is now protected against aliasing.
        assert_eq!(
            host.bind_existing_body(key(30, 0), b1_new),
            Err(BaryxError::DuplicateBody(b1_new))
        );

        // Idempotent rebind to same body succeeds cleanly.
        assert_eq!(host.rebind_replicated_body(k1, b1_new), Ok(b1_new));

        // Unbind detaches mapping without destroying body in World2d.
        assert_eq!(host.unbind_replicated_body(k1), Ok(b1_new));
        assert_eq!(host.body_id(k1), None);
        assert!(host.world().body_transform(b1_new).is_some());

        // Rollback snapshot restores pre-rebind/unbind binding & exact digest!
        host.restore(snap_before.as_ref().unwrap()).unwrap();
        assert_eq!(host.body_id(k1), Some(b1));
        assert_eq!(host.state_digest().unwrap(), d_before);
    }

    #[test]
    fn state_digest_folds_bindings_quarantine_and_origin_while_world_state_digest_isolates_physics_2d()
     {
        // 1. Identical physics world, different EntityKey incarnation -> state_digest differs.
        let mut a = new_host(StepBehavior::Normal);
        let mut b = new_host(StepBehavior::Normal);
        a.create_replicated_body(key(1, 0), BodyDesc2d::dynamic_at(Vec2::ZERO))
            .unwrap();
        b.create_replicated_body(key(1, 1), BodyDesc2d::dynamic_at(Vec2::ZERO))
            .unwrap();
        assert_eq!(
            a.world_state_digest().unwrap(),
            b.world_state_digest().unwrap()
        );
        assert_ne!(a.state_digest().unwrap(), b.state_digest().unwrap());

        // 2. Identical physics world & entity, different quarantine exit tick -> state_digest differs.
        let mut q1 = new_host(StepBehavior::Normal);
        let mut q2 = new_host(StepBehavior::Normal);
        let k = key(7, 0);
        q1.create_replicated_body(k, BodyDesc2d::dynamic_at(Vec2::ZERO))
            .unwrap();
        q2.create_replicated_body(k, BodyDesc2d::dynamic_at(Vec2::ZERO))
            .unwrap();
        q1.quarantine_entity(k, CompletedTick(3)).unwrap();
        q2.quarantine_entity(k, CompletedTick(9)).unwrap();
        assert_eq!(
            q1.world_state_digest().unwrap(),
            q2.world_state_digest().unwrap()
        );
        assert_ne!(q1.state_digest().unwrap(), q2.state_digest().unwrap());

        // 3. Identical physics world (empty), different origin epoch -> state_digest differs.
        let o1 = new_host(StepBehavior::Normal);
        let mut o2 = new_host(StepBehavior::Normal);
        o2.shift_origin(Vec2::new(0.0, 0.0)).unwrap();
        assert_eq!(
            o1.world_state_digest().unwrap(),
            o2.world_state_digest().unwrap()
        );
        assert_ne!(o1.state_digest().unwrap(), o2.state_digest().unwrap());
    }

    #[test]
    fn reconcile_thresholds_match_baryx_policy_with_zero_dead_zone_and_ang_vel_deadband_2d() {
        let mut host = new_host(StepBehavior::Normal);
        let k = key(1, 0);
        let id = host
            .create_replicated_body(k, BodyDesc2d::dynamic_at(Vec2::ZERO))
            .unwrap();

        let th = host.reconcile_thresholds();
        assert_eq!(th, ReconcileThresholds::default());
        assert_eq!(
            th.hard_rollback_pos_m,
            ReconcilePolicy::default().position_snap_threshold
        );
        assert_eq!(
            th.hard_rollback_rot_rad,
            ReconcilePolicy::default().rotation_snap_threshold
        );

        // Sweep across the old 0.10..=0.25 m dead zone: core classifier and baryx host MUST agree!
        for err in [0.002f32, 0.05, 0.095, 0.105, 0.18, 0.25] {
            let tf = host.world().body_transform(id).unwrap();
            let sample = ReconcileSample {
                is_locally_owned: true,
                local_sleeping: false,
                authoritative_sleeping: false,
                pos_err_m: err,
                rot_err_rad: 0.0,
                lin_vel_err_mps: 0.0,
                ang_vel_err_rad_s: 0.0,
            };
            let zone = classify_reconcile_zone(&sample, &th);
            let outcome = host
                .reconcile_entity(
                    k,
                    &ReconcileKinematics {
                        position: [f64::from(tf.p.x) + f64::from(err), f64::from(tf.p.y), 0.0],
                        rotation: [0.0, 0.0, 0.0, 1.0],
                        linear_velocity: [0.0; 3],
                        angular_velocity: [0.0; 3],
                        authoritative_sleeping: false,
                    },
                )
                .unwrap();
            match zone {
                ReconcileZone::SkipNoOp => assert_eq!(outcome, NonDestructiveOutcome::SkippedNoOp),
                ReconcileZone::SoftReconcile => assert!(matches!(
                    outcome,
                    NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
                )),
                ReconcileZone::HardRollback => {
                    assert_eq!(outcome, NonDestructiveOutcome::RequiresHardRollback)
                }
                ReconcileZone::PredictiveInterpolate => unreachable!(),
            }
        }

        // Independent angular velocity deadband.
        host.set_deadband_ang_vel_rad_s(0.5).unwrap();
        assert_eq!(host.reconcile_thresholds().deadband_ang_vel_rad_s, 0.5);
        let tf = host.world().body_transform(id).unwrap();
        assert_eq!(
            host.reconcile_entity(
                k,
                &ReconcileKinematics {
                    position: [f64::from(tf.p.x), f64::from(tf.p.y), 0.0],
                    rotation: [0.0, 0.0, 0.0, 1.0],
                    linear_velocity: [0.0; 3],
                    angular_velocity: [0.0, 0.0, 0.3],
                    authoritative_sleeping: false,
                },
            )
            .unwrap(),
            NonDestructiveOutcome::SkippedNoOp
        );
        assert!(matches!(
            host.reconcile_entity(
                k,
                &ReconcileKinematics {
                    position: [f64::from(tf.p.x), f64::from(tf.p.y), 0.0],
                    rotation: [0.0, 0.0, 0.0, 1.0],
                    linear_velocity: [0.0; 3],
                    angular_velocity: [0.0, 0.0, 0.8],
                    authoritative_sleeping: false,
                },
            )
            .unwrap(),
            NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
        ));
    }

    #[test]
    fn step_enforces_strict_monotonic_step_index_and_rescues_in_rollback_session_2d() {
        // Under-stepping driver returns StepIndexMismatch { expected: 1, actual: 0 }.
        let mut under = new_host(StepBehavior::SkipStep);
        assert_eq!(
            under.step(BeforeFrame(0), &[0]),
            Err(BaryxError::StepIndexMismatch {
                expected: 1,
                actual: 0,
            })
        );

        // Over-stepping driver returns StepIndexMismatch { expected: 1, actual: 2 } and rescues!
        let mut over = new_host(StepBehavior::DoubleStep);
        let cfg = RollbackConfig {
            mode: SessionMode::DeterministicRollback,
            player_count: 1,
            local_player: 0,
            max_prediction: 4,
            max_input_delay: 0,
            initial_input_delay: 0,
            snapshot_capacity: 6,
            input_capacity: 8,
            settled_log_capacity: 16,
            digest_interval: 1,
            match_seed: 7,
            desync_policy: DesyncPolicy::Halt,
        };
        let mut session: RollbackSession<_, _, ()> = RollbackSession::new(cfg, 0u8).unwrap();
        session.initialize_from_host(&mut over).unwrap();
        session.submit_local_input(1).unwrap();
        let abort = session
            .execute_advance(&mut over, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap_err();
        assert_eq!(abort.disposition, AbortDisposition::RescuedToPrePlan);
        assert_eq!(
            abort.reason,
            RollbackAbortReason::Backend(BaryxError::StepIndexMismatch {
                expected: 1,
                actual: 2,
            })
        );
        assert_eq!(over.tick().unwrap(), BeforeFrame(0));
    }

    #[test]
    fn reclaim_quarantined_is_all_or_nothing_on_stale_handle_2d() {
        let mut host = new_host(StepBehavior::Normal);
        let k1 = key(1, 0);
        let k2 = key(2, 0);
        let b1 = host
            .create_replicated_body(k1, BodyDesc2d::dynamic_at(Vec2::new(0.0, 1.0)))
            .unwrap();
        let b2 = host
            .create_replicated_body(k2, BodyDesc2d::dynamic_at(Vec2::new(2.0, 1.0)))
            .unwrap();
        host.quarantine_entity(k1, CompletedTick(1)).unwrap();
        host.quarantine_entity(k2, CompletedTick(1)).unwrap();

        // Simulate external world corruption where b2 was already destroyed before reclaim.
        host.world_mut().destroy_body(b2).unwrap();

        let err = host.reclaim_quarantined(CompletedTick(2)).unwrap_err();
        assert_eq!(err, BaryxError::UnknownBody(b2));
        // k1 MUST remain intact in world, entities, and quarantine (zero partial destruction!).
        assert!(host.world().body_transform(b1).is_some());
        assert_eq!(host.body_id(k1), Some(b1));
        assert!(host.quarantine().is_quarantined(k1));
        assert!(host.quarantine().is_quarantined(k2));
    }

    #[test]
    fn policy_supports_non_destructive_and_f32_deadband_parity_and_pre_step_check_2d() {
        let mut host = new_host(StepBehavior::Normal);
        let k = key(1, 0);
        host.create_replicated_body(k, BodyDesc2d::dynamic_at(Vec2::ZERO))
            .unwrap();

        // P2-5: policy with `preserve_warm_start = false` & `escalate_teleport_to_hard_rollback = true`
        // must advertise `supports_non_destructive = false`.
        host.set_reconcile_policy(
            ReconcilePolicy {
                preserve_warm_start: false,
                ..ReconcilePolicy::default()
            },
            0.005,
            0.01,
            0.02,
            true,
        )
        .unwrap();
        assert!(!host.reconcile_thresholds().supports_non_destructive);

        // P2-6: 0.05_f64 boundary must agree between core f32 deadband and host f64 sq check.
        host.set_reconcile_policy(ReconcilePolicy::default(), 0.05, 0.01, 0.02, true)
            .unwrap();
        assert!(host.reconcile_thresholds().supports_non_destructive);
        let th = host.reconcile_thresholds();
        let sample = ReconcileSample {
            is_locally_owned: true,
            local_sleeping: false,
            authoritative_sleeping: false,
            pos_err_m: 0.05,
            rot_err_rad: 0.0,
            lin_vel_err_mps: 0.0,
            ang_vel_err_rad_s: 0.0,
        };
        assert_eq!(
            classify_reconcile_zone(&sample, &th),
            ReconcileZone::SkipNoOp
        );
        assert_eq!(
            host.reconcile_entity(
                k,
                &ReconcileKinematics {
                    position: [f64::from(0.05_f32), 0.0, 0.0],
                    rotation: [0.0, 0.0, 0.0, 1.0],
                    linear_velocity: [0.0; 3],
                    angular_velocity: [0.0; 3],
                    authoritative_sleeping: false,
                },
            )
            .unwrap(),
            NonDestructiveOutcome::SkippedNoOp
        );

        // P2-8: pre-step frame mismatch fails closed BEFORE mutating world!
        assert_eq!(
            host.step(BeforeFrame(5), &[0]),
            Err(BaryxError::StepIndexMismatch {
                expected: 5,
                actual: 0,
            })
        );
        assert_eq!(host.world().step_index(), 0);
    }

    #[test]
    fn stateful_driver_forgetting_restore_extra_fails_closed_2d() {
        struct CaptureOnlyDriver2d;
        impl BaryxSimDriver2d for CaptureOnlyDriver2d {
            type Input = u8;
            type ExtraSnapshot = u32;

            fn step_world(
                &mut self,
                world: &mut World2d,
                _entities: &BTreeMap<EntityKey, BodyId>,
                _frame: BeforeFrame,
                dt: f32,
                _inputs: &[Self::Input],
            ) -> Result<(), PhysicsError> {
                world.step_default(dt)
            }

            fn capture_extra(&self, slot: &mut Option<Self::ExtraSnapshot>) {
                *slot = Some(42);
            }
        }

        let mut host = BaryxHost2d::new(World2d::new(), CaptureOnlyDriver2d, 1.0 / 60.0);
        let mut snap = None;
        host.capture(&mut snap).unwrap();
        assert_eq!(
            host.restore(snap.as_ref().unwrap()),
            Err(BaryxError::Physics(PhysicsError::BinaryCapabilityMissing))
        );
    }
}

#[cfg(feature = "3d")]
mod symmetry_3d {
    use std::collections::BTreeMap;

    use baryx_3d::{BodyDesc3d, BodyId, PhysicsError, ReconcilePolicy, Vec3, World3d};
    use reelback_baryx::reelback_core::{
        AbortDisposition, DesyncPolicy, NoopTelemetrySink, RepeatLastInputPredictor,
        RollbackAbortReason, RollbackConfig, RollbackSession, SessionMode, classify_reconcile_zone,
    };
    use reelback_baryx::{
        BaryxError, BaryxHost3d, BaryxSimDriver3d, BeforeFrame, CompletedTick, EntityKey,
        NetworkEntityId, NonDestructiveOutcome, NonDestructiveReconcile, ReconcileKinematics,
        ReconcileSample, ReconcileThresholds, ReconcileZone, RollbackBackend,
    };

    #[derive(Clone, Copy)]
    enum StepBehavior {
        Normal,
        SkipStep,
        DoubleStep,
    }

    struct ConfigurableDriver3d {
        behavior: StepBehavior,
    }

    impl BaryxSimDriver3d for ConfigurableDriver3d {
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
            match self.behavior {
                StepBehavior::Normal => world.step(dt),
                StepBehavior::SkipStep => Ok(()),
                StepBehavior::DoubleStep => {
                    world.step(dt)?;
                    world.step(dt)
                }
            }
        }
    }

    fn key(id: u64, inc: u32) -> EntityKey {
        EntityKey::new(NetworkEntityId::new(id).unwrap(), inc)
    }

    fn new_host(behavior: StepBehavior) -> BaryxHost3d<ConfigurableDriver3d> {
        BaryxHost3d::new(
            World3d::new(),
            ConfigurableDriver3d { behavior },
            1.0 / 60.0,
        )
    }

    #[test]
    fn unbind_and_rebind_are_transactional_and_preserve_invariants_3d() {
        let mut host = new_host(StepBehavior::Normal);
        let k1 = key(10, 0);
        let k2 = key(20, 0);
        let b1 = host
            .create_replicated_body(k1, BodyDesc3d::dynamic_at(Vec3::new(1.0, 2.0, 0.0)))
            .unwrap();
        let b2 = host
            .create_replicated_body(k2, BodyDesc3d::dynamic_at(Vec3::new(5.0, 2.0, 0.0)))
            .unwrap();

        let mut snap_before = None;
        host.capture(&mut snap_before).unwrap();
        let d_before = host.state_digest().unwrap();

        let k_missing = key(99, 0);
        assert_eq!(
            host.unbind_replicated_body(k_missing),
            Err(BaryxError::UnknownEntity(k_missing))
        );
        assert_eq!(
            host.rebind_replicated_body(k_missing, b1),
            Err(BaryxError::UnknownEntity(k_missing))
        );

        let bad_body = host
            .world_mut()
            .create_body(BodyDesc3d::dynamic_at(Vec3::new(3.0, 4.0, 0.0)))
            .unwrap();
        assert_eq!(
            host.rebind_replicated_body(k1, bad_body),
            Err(BaryxError::UserDataMismatch)
        );
        assert_eq!(host.body_id(k1), Some(b1));

        assert_eq!(
            host.rebind_replicated_body(k1, b2),
            Err(BaryxError::DuplicateBody(b2))
        );
        assert_eq!(host.body_id(k1), Some(b1));

        assert_eq!(
            host.rebind_replicated_body(k1, BodyId::NULL),
            Err(BaryxError::UnknownBody(BodyId::NULL))
        );
        assert_eq!(host.body_id(k1), Some(b1));

        let mut valid_replacement_desc = BodyDesc3d::static_at(Vec3::new(1.0, 2.0, 0.0));
        valid_replacement_desc.user_data = k1.network_id.get();
        let b1_new = host
            .world_mut()
            .create_body(valid_replacement_desc)
            .unwrap();
        host.quarantine_entity(k1, CompletedTick(1)).unwrap();
        assert_eq!(
            host.unbind_replicated_body(k1),
            Err(BaryxError::EntityQuarantined(k1))
        );
        assert_eq!(
            host.rebind_replicated_body(k1, b1_new),
            Err(BaryxError::EntityQuarantined(k1))
        );
        host.reenter_entity(k1).unwrap();

        let digest_pre_rebind = host.state_digest().unwrap();
        assert_eq!(host.rebind_replicated_body(k1, b1_new), Ok(b1));
        assert_eq!(host.body_id(k1), Some(b1_new));
        assert_ne!(host.state_digest().unwrap(), digest_pre_rebind);
        assert_eq!(
            host.bind_existing_body(key(30, 0), b1_new),
            Err(BaryxError::DuplicateBody(b1_new))
        );

        assert_eq!(host.rebind_replicated_body(k1, b1_new), Ok(b1_new));

        assert_eq!(host.unbind_replicated_body(k1), Ok(b1_new));
        assert_eq!(host.body_id(k1), None);
        assert!(host.world().body_transform(b1_new).is_some());

        host.restore(snap_before.as_ref().unwrap()).unwrap();
        assert_eq!(host.body_id(k1), Some(b1));
        assert_eq!(host.state_digest().unwrap(), d_before);
    }

    #[test]
    fn state_digest_folds_bindings_quarantine_and_origin_while_world_state_digest_isolates_physics_3d()
     {
        let mut a = new_host(StepBehavior::Normal);
        let mut b = new_host(StepBehavior::Normal);
        a.create_replicated_body(key(1, 0), BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();
        b.create_replicated_body(key(1, 1), BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();
        assert_eq!(
            a.world_state_digest().unwrap(),
            b.world_state_digest().unwrap()
        );
        assert_ne!(a.state_digest().unwrap(), b.state_digest().unwrap());

        let mut q1 = new_host(StepBehavior::Normal);
        let mut q2 = new_host(StepBehavior::Normal);
        let k = key(7, 0);
        q1.create_replicated_body(k, BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();
        q2.create_replicated_body(k, BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();
        q1.quarantine_entity(k, CompletedTick(3)).unwrap();
        q2.quarantine_entity(k, CompletedTick(9)).unwrap();
        assert_eq!(
            q1.world_state_digest().unwrap(),
            q2.world_state_digest().unwrap()
        );
        assert_ne!(q1.state_digest().unwrap(), q2.state_digest().unwrap());

        let o1 = new_host(StepBehavior::Normal);
        let mut o2 = new_host(StepBehavior::Normal);
        o2.shift_origin(Vec3::ZERO).unwrap();
        assert_eq!(
            o1.world_state_digest().unwrap(),
            o2.world_state_digest().unwrap()
        );
        assert_ne!(o1.state_digest().unwrap(), o2.state_digest().unwrap());
    }

    #[test]
    fn reconcile_thresholds_match_baryx_policy_with_zero_dead_zone_and_ang_vel_deadband_3d() {
        let mut host = new_host(StepBehavior::Normal);
        let k = key(1, 0);
        let id = host
            .create_replicated_body(k, BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();

        let th = host.reconcile_thresholds();
        assert_eq!(th, ReconcileThresholds::default());
        assert_eq!(
            th.hard_rollback_pos_m,
            ReconcilePolicy::default().position_snap_threshold
        );
        assert_eq!(
            th.hard_rollback_rot_rad,
            ReconcilePolicy::default().rotation_snap_threshold
        );

        for err in [0.002f32, 0.05, 0.095, 0.105, 0.18, 0.25] {
            let tf = host.world().body_transform(id).unwrap();
            let sample = ReconcileSample {
                is_locally_owned: true,
                local_sleeping: false,
                authoritative_sleeping: false,
                pos_err_m: err,
                rot_err_rad: 0.0,
                lin_vel_err_mps: 0.0,
                ang_vel_err_rad_s: 0.0,
            };
            let zone = classify_reconcile_zone(&sample, &th);
            let outcome = host
                .reconcile_entity(
                    k,
                    &ReconcileKinematics {
                        position: [
                            f64::from(tf.p.x) + f64::from(err),
                            f64::from(tf.p.y),
                            f64::from(tf.p.z),
                        ],
                        rotation: [0.0, 0.0, 0.0, 1.0],
                        linear_velocity: [0.0; 3],
                        angular_velocity: [0.0; 3],
                        authoritative_sleeping: false,
                    },
                )
                .unwrap();
            match zone {
                ReconcileZone::SkipNoOp => assert_eq!(outcome, NonDestructiveOutcome::SkippedNoOp),
                ReconcileZone::SoftReconcile => assert!(matches!(
                    outcome,
                    NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
                )),
                ReconcileZone::HardRollback => {
                    assert_eq!(outcome, NonDestructiveOutcome::RequiresHardRollback)
                }
                ReconcileZone::PredictiveInterpolate => unreachable!(),
            }
        }

        host.set_deadband_ang_vel_rad_s(0.5).unwrap();
        assert_eq!(host.reconcile_thresholds().deadband_ang_vel_rad_s, 0.5);
        let tf = host.world().body_transform(id).unwrap();
        assert_eq!(
            host.reconcile_entity(
                k,
                &ReconcileKinematics {
                    position: [f64::from(tf.p.x), f64::from(tf.p.y), f64::from(tf.p.z)],
                    rotation: [0.0, 0.0, 0.0, 1.0],
                    linear_velocity: [0.0; 3],
                    angular_velocity: [0.0, 0.3, 0.0],
                    authoritative_sleeping: false,
                },
            )
            .unwrap(),
            NonDestructiveOutcome::SkippedNoOp
        );
        assert!(matches!(
            host.reconcile_entity(
                k,
                &ReconcileKinematics {
                    position: [f64::from(tf.p.x), f64::from(tf.p.y), f64::from(tf.p.z)],
                    rotation: [0.0, 0.0, 0.0, 1.0],
                    linear_velocity: [0.0; 3],
                    angular_velocity: [0.0, 0.8, 0.0],
                    authoritative_sleeping: false,
                },
            )
            .unwrap(),
            NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
        ));
    }

    #[test]
    fn step_enforces_strict_monotonic_step_index_and_rescues_in_rollback_session_3d() {
        let mut under = new_host(StepBehavior::SkipStep);
        assert_eq!(
            under.step(BeforeFrame(0), &[0]),
            Err(BaryxError::StepIndexMismatch {
                expected: 1,
                actual: 0,
            })
        );

        let mut over = new_host(StepBehavior::DoubleStep);
        let cfg = RollbackConfig {
            mode: SessionMode::DeterministicRollback,
            player_count: 1,
            local_player: 0,
            max_prediction: 4,
            max_input_delay: 0,
            initial_input_delay: 0,
            snapshot_capacity: 6,
            input_capacity: 8,
            settled_log_capacity: 16,
            digest_interval: 1,
            match_seed: 7,
            desync_policy: DesyncPolicy::Halt,
        };
        let mut session: RollbackSession<_, _, ()> = RollbackSession::new(cfg, 0u8).unwrap();
        session.initialize_from_host(&mut over).unwrap();
        session.submit_local_input(1).unwrap();
        let abort = session
            .execute_advance(&mut over, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap_err();
        assert_eq!(abort.disposition, AbortDisposition::RescuedToPrePlan);
        assert_eq!(
            abort.reason,
            RollbackAbortReason::Backend(BaryxError::StepIndexMismatch {
                expected: 1,
                actual: 2,
            })
        );
        assert_eq!(over.tick().unwrap(), BeforeFrame(0));
    }

    #[test]
    fn reclaim_quarantined_is_all_or_nothing_on_stale_handle_3d() {
        let mut host = new_host(StepBehavior::Normal);
        let k1 = key(1, 0);
        let k2 = key(2, 0);
        let b1 = host
            .create_replicated_body(k1, BodyDesc3d::dynamic_at(Vec3::new(0.0, 1.0, 0.0)))
            .unwrap();
        let b2 = host
            .create_replicated_body(k2, BodyDesc3d::dynamic_at(Vec3::new(2.0, 1.0, 0.0)))
            .unwrap();
        host.quarantine_entity(k1, CompletedTick(1)).unwrap();
        host.quarantine_entity(k2, CompletedTick(1)).unwrap();

        host.world_mut().destroy_body(b2).unwrap();

        let err = host.reclaim_quarantined(CompletedTick(2)).unwrap_err();
        assert_eq!(err, BaryxError::UnknownBody(b2));
        assert!(host.world().body_transform(b1).is_some());
        assert_eq!(host.body_id(k1), Some(b1));
        assert!(host.quarantine().is_quarantined(k1));
        assert!(host.quarantine().is_quarantined(k2));
    }

    #[test]
    fn policy_supports_non_destructive_and_f32_deadband_parity_and_pre_step_check_3d() {
        let mut host = new_host(StepBehavior::Normal);
        let k = key(1, 0);
        host.create_replicated_body(k, BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();

        host.set_reconcile_policy(
            ReconcilePolicy {
                preserve_warm_start: false,
                ..ReconcilePolicy::default()
            },
            0.005,
            0.01,
            0.02,
            true,
        )
        .unwrap();
        assert!(!host.reconcile_thresholds().supports_non_destructive);

        host.set_reconcile_policy(ReconcilePolicy::default(), 0.05, 0.01, 0.02, true)
            .unwrap();
        assert!(host.reconcile_thresholds().supports_non_destructive);
        let th = host.reconcile_thresholds();
        let sample = ReconcileSample {
            is_locally_owned: true,
            local_sleeping: false,
            authoritative_sleeping: false,
            pos_err_m: 0.05,
            rot_err_rad: 0.0,
            lin_vel_err_mps: 0.0,
            ang_vel_err_rad_s: 0.0,
        };
        assert_eq!(
            classify_reconcile_zone(&sample, &th),
            ReconcileZone::SkipNoOp
        );
        assert_eq!(
            host.reconcile_entity(
                k,
                &ReconcileKinematics {
                    position: [f64::from(0.05_f32), 0.0, 0.0],
                    rotation: [0.0, 0.0, 0.0, 1.0],
                    linear_velocity: [0.0; 3],
                    angular_velocity: [0.0; 3],
                    authoritative_sleeping: false,
                },
            )
            .unwrap(),
            NonDestructiveOutcome::SkippedNoOp
        );

        assert_eq!(
            host.step(BeforeFrame(5), &[0]),
            Err(BaryxError::StepIndexMismatch {
                expected: 5,
                actual: 0,
            })
        );
        assert_eq!(host.world().step_index(), 0);
    }

    #[test]
    fn stateful_driver_forgetting_restore_extra_fails_closed_3d() {
        struct CaptureOnlyDriver3d;
        impl BaryxSimDriver3d for CaptureOnlyDriver3d {
            type Input = u8;
            type ExtraSnapshot = u32;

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

            fn capture_extra(&self, slot: &mut Option<Self::ExtraSnapshot>) {
                *slot = Some(42);
            }
        }

        let mut host = BaryxHost3d::new(World3d::new(), CaptureOnlyDriver3d, 1.0 / 60.0);
        let mut snap = None;
        host.capture(&mut snap).unwrap();
        assert_eq!(
            host.restore(snap.as_ref().unwrap()),
            Err(BaryxError::Physics(PhysicsError::BinaryCapabilityMissing))
        );
    }
}
