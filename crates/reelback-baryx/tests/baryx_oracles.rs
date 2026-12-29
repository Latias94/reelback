//! Tier-3 `reelback-baryx` mechanical oracle tests (ADR-0001, ADR-0004, ADR-0005).
//!
//! Feature-gated cleanly so `--no-default-features --features 3d`, `--no-default-features --features 2d`,
//! and `--all-features` all compile and run independent oracle tests.

#[cfg(feature = "3d")]
mod tests_3d {

    use baryx_3d::{
        BodyDesc3d, Box3d, HalfSpace3d, Quat, QueryFilter3d, Ray3d, ReconcilePolicy, Shape3d,
        ShapeDesc3d, Sphere3d, Vec3, World3d,
    };
    use reelback_baryx::{
        BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, Dim3d, LagCompRing3d,
        LagCompVolume3d,
    };
    use reelback_core::{
        BeforeFrame, CompletedTick, DesyncPolicy, DeterministicSession, EntityKey, LagCompBackend,
        LagCompQuery, LagCompRay, NetworkEntityId, NonDestructiveOutcome, NonDestructiveReconcile,
        NoopTelemetrySink, PeerId, PortableCheckpoint, ReconcileKinematics,
        RepeatLastInputPredictor, RollbackBackend, RollbackConfig,
    };

    struct NoopDriver3d;

    impl BaryxSimDriver<Dim3d> for NoopDriver3d {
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

    #[test]
    fn cross_host_slot_and_restore_use_host_local_revisions() {
        let make = |n, tick| {
            let mut host = BaryxHost3d::new(World3d::new(), NoopDriver3d, 1.0 / 60.0);
            let key = EntityKey::new(NetworkEntityId::new(n).unwrap(), 0);
            host.create_replicated_body(key, BodyDesc3d::dynamic_at(Vec3::ZERO))
                .unwrap();
            host.quarantine_entity(key, CompletedTick(tick)).unwrap();
            (host, key)
        };
        let (mut a, ka) = make(1, 3);
        let (mut b, kb) = make(2, 4);
        let (c, _) = make(1, 5);
        // Physics world is identical, while composite `state_digest()` folds adapter metadata
        // (including quarantine exit ticks) so metadata drift is caught automatically (BARYX-03).
        assert_eq!(
            a.world_state_digest().unwrap(),
            c.world_state_digest().unwrap()
        );
        assert_ne!(a.state_digest().unwrap(), c.state_digest().unwrap());
        assert_ne!(a.adapter_metadata_digest(), c.adapter_metadata_digest());
        let mut slot = None;
        a.capture(&mut slot).unwrap();
        b.capture(&mut slot).unwrap();
        let snap = slot.as_ref().unwrap();
        assert_eq!(snap.entities(), b.entities());
        assert!(snap.quarantine().is_quarantined(kb));
        a.restore(snap).unwrap();
        assert_eq!(a.adapter_metadata_digest(), b.adapter_metadata_digest());
        let body = a.body_id(kb).unwrap();
        assert_eq!(
            a.bind_existing_body(ka, body),
            Err(BaryxError::DuplicateBody(body))
        );
        assert_eq!(
            reelback_baryx::PortableState::<Dim3d>::decode_portable(&mut (), &World3d::new(), &[1]),
            Err(BaryxError::MalformedCheckpointFrame)
        );
    }

    #[test]
    fn mode_b_noop_reconciliation_causes_zero_wakes_on_sleeping_stack() {
        let mut world = World3d::new();
        let floor = world
            .create_body(BodyDesc3d::static_at(Vec3::ZERO))
            .unwrap();
        world
            .attach_shape(
                floor,
                ShapeDesc3d::new(Shape3d::HalfSpace(
                    HalfSpace3d::try_new(Vec3::Y, 0.0).unwrap(),
                )),
            )
            .unwrap();

        let mut host = BaryxHost3d::new(world, NoopDriver3d, 1.0 / 60.0);
        let mut stack = Vec::new();
        for i in 0..4u64 {
            let key = EntityKey::new(NetworkEntityId::new(100 + i).unwrap(), 0);
            let id = host
                .create_replicated_body(
                    key,
                    BodyDesc3d::dynamic_at(Vec3::new(0.0, 0.5 + (i as f32) * 1.01, 0.0)),
                )
                .unwrap();
            host.world_mut()
                .attach_shape(
                    id,
                    ShapeDesc3d::new(Shape3d::Box(Box3d::try_new(Vec3::splat(0.5)).unwrap())),
                )
                .unwrap();
            stack.push((key, id));
        }

        // Duplicate EntityKey creation is rejected cleanly without leaking a body!
        assert_eq!(
            host.create_replicated_body(stack[0].0, BodyDesc3d::dynamic_at(Vec3::ZERO)),
            Err(BaryxError::DuplicateEntity(stack[0].0))
        );

        // Step until all 4 stacked boxes settle and fall asleep.
        for t in 0..300u64 {
            host.step(
                BeforeFrame(t),
                &[0],
                &mut reelback_core::StepContext::new(
                    BeforeFrame(t),
                    reelback_core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
            if stack
                .iter()
                .all(|&(_, id)| !host.world().is_body_awake(id).unwrap())
            {
                break;
            }
        }
        assert!(
            stack
                .iter()
                .all(|&(_, id)| !host.world().is_body_awake(id).unwrap()),
            "all 4 resting boxes must be asleep before reconciliation gate"
        );

        // Apply 100 rounds of Mode B reconciliation with sub-deadband (1mm) quantization jitter.
        let mut total_wakes = 0u64;
        for round in 0..100u64 {
            for &(key, id) in &stack {
                let tf = host.world().body_transform(id).unwrap();
                let jitter = if round % 2 == 0 { 0.001 } else { -0.001 };
                let target = ReconcileKinematics {
                    position: [
                        f64::from(tf.p.x) + jitter,
                        f64::from(tf.p.y),
                        f64::from(tf.p.z),
                    ],
                    rotation: [tf.q.x, tf.q.y, tf.q.z, tf.q.w],
                    linear_velocity: [0.0; 3],
                    angular_velocity: [0.0; 3],
                    authoritative_sleeping: true,
                };
                let out = host.reconcile_entity(key, &target).unwrap();
                assert_eq!(out, NonDestructiveOutcome::SkippedNoOp);
                if host.world().is_body_awake(id).unwrap() {
                    total_wakes += 1;
                }
            }
        }
        assert_eq!(total_wakes, 0);

        // Rotation-threshold escalation returns RequiresHardRollback WITHOUT mutating live world!
        let (top_key, top_id) = stack[3];
        let before_pose = host.world().body_transform(top_id).unwrap();
        let big_rot = Quat::from_axis_angle(Vec3::Y, 1.5);
        let rot_target = ReconcileKinematics {
            position: [
                f64::from(before_pose.p.x),
                f64::from(before_pose.p.y),
                f64::from(before_pose.p.z),
            ],
            rotation: [big_rot.x, big_rot.y, big_rot.z, big_rot.w],
            linear_velocity: [0.0; 3],
            angular_velocity: [0.0; 3],
            authoritative_sleeping: true,
        };
        assert_eq!(
            host.reconcile_entity(top_key, &rot_target).unwrap(),
            NonDestructiveOutcome::RequiresHardRollback
        );
        assert_eq!(host.world().body_transform(top_id).unwrap(), before_pose);
        assert!(!host.world().is_body_awake(top_id).unwrap());

        // Sleep-state mismatch (server reports awake while client sleeps) wakes body AND applies
        // small non-zero velocity (< wake_velocity_threshold) atomically!
        let wake_target = ReconcileKinematics {
            position: [
                f64::from(before_pose.p.x),
                f64::from(before_pose.p.y),
                f64::from(before_pose.p.z),
            ],
            rotation: [
                before_pose.q.x,
                before_pose.q.y,
                before_pose.q.z,
                before_pose.q.w,
            ],
            linear_velocity: [0.005, 0.0, 0.0],
            angular_velocity: [0.0; 3],
            authoritative_sleeping: false,
        };
        let wake_out = host.reconcile_entity(top_key, &wake_target).unwrap();
        assert_eq!(
            wake_out,
            NonDestructiveOutcome::ReconciledPreservingWarmStart { woke_body: true }
        );
        assert!(host.world().is_body_awake(top_id).unwrap());
        let (lv_after, _) = host.world().body_velocity(top_id).unwrap();
        assert!((lv_after.x - 0.005).abs() < 1e-5);

        // Kinematic body with authoritative_sleeping=true soft-reconciles cleanly!
        let kin_key = EntityKey::new(NetworkEntityId::new(150).unwrap(), 0);
        let kin_id = host
            .create_replicated_body(kin_key, BodyDesc3d::kinematic_at(Vec3::new(10.0, 1.0, 0.0)))
            .unwrap();
        host.world_mut()
            .attach_shape(
                kin_id,
                ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(0.5).unwrap())),
            )
            .unwrap();
        let kin_target = ReconcileKinematics {
            position: [10.05, 1.0, 0.0],
            rotation: [0.0, 0.0, 0.0, 1.0],
            linear_velocity: [0.0; 3],
            angular_velocity: [0.0; 3],
            authoritative_sleeping: true,
        };
        assert_eq!(
            host.reconcile_entity(kin_key, &kin_target).unwrap(),
            NonDestructiveOutcome::ReconciledPreservingWarmStart { woke_body: false }
        );

        // Duplicate BodyId aliasing & mismatched user_data rejected cleanly by bind_existing_body!
        let alias_key = EntityKey::new(NetworkEntityId::new(999).unwrap(), 0);
        assert_eq!(
            host.bind_existing_body(alias_key, top_id),
            Err(BaryxError::DuplicateBody(top_id))
        );
        let raw_body = host
            .world_mut()
            .create_body(BodyDesc3d::dynamic_at(Vec3::new(20.0, 2.0, 0.0)))
            .unwrap();
        assert_eq!(
            host.bind_existing_body(alias_key, raw_body),
            Err(BaryxError::UserDataMismatch)
        );
    }

    #[test]
    fn exhausted_origin_rejects_before_world_mutation() {
        let mut large = reelback_baryx::OriginRegistry::from_parts([f64::MAX; 3], 7).unwrap();
        let unchanged = large;
        assert_eq!(
            large.record_shift([f64::MAX; 3]),
            Err(BaryxError::InvalidKinematics)
        );
        assert_eq!(large, unchanged);
        let mut registry =
            reelback_baryx::OriginRegistry::from_parts([1.0; 3], u32::MAX - 1).unwrap();
        assert!(registry.prepare_shift([f64::INFINITY; 3]).is_err());
        let prepared = registry.prepare_shift([1.0; 3]).unwrap();
        assert_eq!(registry.epoch(), u32::MAX - 1);
        assert_eq!(registry.record_shift([1.0; 3]), Ok(u32::MAX));
        assert_eq!(registry, prepared);
        assert_eq!(
            registry.record_shift([1.0; 3]),
            Err(BaryxError::OriginEpochExhausted)
        );
        assert_eq!(registry.origin_f64(), [2.0; 3]);
        assert_eq!(registry.epoch(), u32::MAX);
        let mut host = BaryxHost3d::new(World3d::new(), NoopDriver3d, 1.0 / 60.0);
        host.create_replicated_body(
            EntityKey::new(NetworkEntityId::new(1).unwrap(), 0),
            BodyDesc3d::dynamic_at(Vec3::new(1.0, 2.0, 3.0)),
        )
        .unwrap();
        let mut bytes = vec![1, 2, 3];
        host.encode_checkpoint(&mut bytes).unwrap();
        bytes[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        host.decode_checkpoint(&bytes).unwrap();
        host.encode_checkpoint(&mut bytes).unwrap();
        let before = bytes.clone();
        assert_eq!(
            host.shift_origin(Vec3::new(3.0, 0.0, 0.0)),
            Err(BaryxError::OriginEpochExhausted)
        );
        host.encode_checkpoint(&mut bytes).unwrap();
        assert_eq!(bytes, before);
        host.set_max_checkpoint_envelope_bytes(1);
        assert_eq!(
            host.encode_checkpoint(&mut bytes),
            Err(BaryxError::CheckpointTooLarge {
                actual: before.len(),
                max_envelope: 1
            })
        );
        assert_eq!(bytes, before);
    }

    #[test]
    fn aoi_quarantine_rollback_origin_shift_and_empty_host_checkpoint_restore() {
        let mut host = BaryxHost3d::new(World3d::new(), NoopDriver3d, 1.0 / 60.0);
        let blocker_key = EntityKey::new(NetworkEntityId::new(77).unwrap(), 0);
        let blocker_id = host
            .create_replicated_body(
                blocker_key,
                BodyDesc3d::dynamic_at(Vec3::new(0.0, 1.0, 5.0)),
            )
            .unwrap();
        host.world_mut()
            .attach_shape(
                blocker_id,
                ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(1.0).unwrap())),
            )
            .unwrap();
        host.world_mut().sync_queries().unwrap();

        // Capture frame 0 snapshot BEFORE quarantine and origin shift.
        let mut snap0 = None;
        host.capture(&mut snap0).unwrap();

        let ray = Ray3d {
            origin: Vec3::new(0.0, 1.0, 0.0),
            dir: Vec3::new(0.0, 0.0, 1.0),
            max_t: 20.0,
        };
        assert!(
            host.world()
                .cast_ray(ray, QueryFilter3d::ALL)
                .unwrap()
                .is_some()
        );

        // On AOI exit at tick 10: immediately disables live collision (ZERO phantom wall!).
        host.quarantine_entity(blocker_key, CompletedTick(10))
            .unwrap();
        assert!(
            host.world()
                .cast_ray(ray, QueryFilter3d::ALL)
                .unwrap()
                .is_none()
        );
        assert!(host.world().body_transform(blocker_id).is_some());
        host.shift_origin(Vec3::new(100.0, 0.0, 0.0)).unwrap();
        assert_eq!(host.origin().origin_f64(), [100.0, 0.0, 0.0]);
        assert_eq!(host.origin().epoch(), 1);

        // NonDestructiveReconcile safely skips disabled quarantined body instead of erroring!
        let target = ReconcileKinematics {
            position: [100.0, 1.0, 5.0],
            rotation: [0.0, 0.0, 0.0, 1.0],
            linear_velocity: [0.0; 3],
            angular_velocity: [0.0; 3],
            authoritative_sleeping: false,
        };
        assert_eq!(
            host.reconcile_entity(blocker_key, &target).unwrap(),
            NonDestructiveOutcome::SkippedDisabledOrStatic
        );

        // Export portable checkpoint WITH quarantine & origin shift, decode into EMPTY host!
        let mut ckpt = Vec::new();
        let ckpt_f = host.encode_checkpoint(&mut ckpt).unwrap();
        let mut empty_host = BaryxHost3d::new(World3d::new(), NoopDriver3d, 1.0 / 60.0);
        assert!(empty_host.entities().is_empty());
        assert_eq!(empty_host.decode_checkpoint(&ckpt).unwrap(), ckpt_f);
        assert_eq!(empty_host.body_id(blocker_key), Some(blocker_id));
        assert!(empty_host.quarantine().is_quarantined(blocker_key));
        assert_eq!(empty_host.origin().origin_f64(), [100.0, 0.0, 0.0]);
        assert_eq!(empty_host.origin().epoch(), 1);

        // Restore pre-quarantine/pre-shift snapshot: restores quarantine AND origin atomically!
        host.restore(snap0.as_ref().unwrap()).unwrap();
        assert!(!host.quarantine().is_quarantined(blocker_key));
        assert_eq!(host.origin().origin_f64(), [0.0, 0.0, 0.0]);
        assert_eq!(host.origin().epoch(), 0);
        assert!(
            host.world()
                .cast_ray(ray, QueryFilter3d::ALL)
                .unwrap()
                .is_some()
        );

        // Recycled snapshot shell returns to host pool for steady-state reuse!
        host.recycle_slot(&mut snap0);
        assert_eq!(host.recycled_pool_len(), 1);
        host.capture(&mut snap0).unwrap();
        assert_eq!(host.recycled_pool_len(), 0);
        host.recycle_slot(&mut snap0);

        // Re-quarantine & verify commit-gated destruction.
        host.quarantine_entity(blocker_key, CompletedTick(10))
            .unwrap();
        assert!(
            host.reclaim_quarantined(CompletedTick(10))
                .unwrap()
                .is_empty()
        );
        let destroyed = host.reclaim_quarantined(CompletedTick(11)).unwrap();
        assert_eq!(destroyed, vec![blocker_key]);
        assert!(host.world().body_transform(blocker_id).is_none());
    }

    #[test]
    fn lag_comp_ring_100km_cache_invalidation_multipart_rtt_clamp_and_occluder_tiebreak() {
        let mut ring = LagCompRing3d::new(16).with_tick_duration_ms(16);
        let origin_prop = EntityKey::new(NetworkEntityId::new(99).unwrap(), 0);
        let target_key = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
        let door_key = EntityKey::new(NetworkEntityId::new(2).unwrap(), 0);

        // Push tick 10 FIRST (with Volume 0 at world origin AND target/door at 100 km -> tests
        // Codex P0 wide-span f64 fallback AND cache invalidation when tick 11 arrives later!).
        ring.try_push_frame(
            CompletedTick(10),
            vec![
                LagCompVolume3d {
                    entity: origin_prop,
                    volume_id: 0,
                    center_f64: [0.0, 0.0, 0.0],
                    half_extents: [1.0, 1.0, 1.0],
                    owner: None,
                    is_occluder: false,
                },
                // Multi-part hitboxes (torso volume_id=0 + head volume_id=1) on SAME entity!
                LagCompVolume3d {
                    entity: target_key,
                    volume_id: 0,
                    center_f64: [100_000.0, 1.0, 0.0],
                    half_extents: [0.5, 0.5, 0.5],
                    owner: None,
                    is_occluder: false,
                },
                LagCompVolume3d {
                    entity: target_key,
                    volume_id: 1,
                    center_f64: [100_000.0, 1.8, 0.0],
                    half_extents: [0.25, 0.25, 0.25],
                    owner: None,
                    is_occluder: false,
                },
                LagCompVolume3d {
                    entity: door_key,
                    volume_id: 0,
                    center_f64: [99_995.0, 1.5, 4.0],
                    half_extents: [0.5, 2.0, 1.0],
                    owner: None,
                    is_occluder: true,
                },
            ],
        )
        .unwrap();

        let head_ray = LagCompRay {
            origin_f64: [99_990.0, 1.8, 0.0],
            dir_f64: [2.0, 0.0, 0.0], // Unnormalized direction -> must normalize to exact meters!
            max_distance: 50.0,
        };

        // Query tick 10 at alpha=0 BEFORE tick 11 arrives -> hits head at 9.75 m without poisoning cache!
        let pre_hit = ring
            .query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(10),
                alpha_permille: 0,
                claimed_rewind_ms: 80,
                verified_rtt_ms: 100,
                max_rewind_ms: 200,
                ray: head_ray,
            })
            .unwrap();
        assert_eq!(pre_hit.entity, target_key);
        assert!((pre_hit.distance - 9.75).abs() < 1e-6);

        // Query alpha > 0 before tick 11 arrives -> returns None (no fake [T, T] interpolation!).
        assert!(
            ring.query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(10),
                alpha_permille: 500,
                claimed_rewind_ms: 80,
                verified_rtt_ms: 100,
                max_rewind_ms: 200,
                ray: head_ray,
            })
            .is_none()
        );

        // Now push tick 11: blast door slides closed across (99_995.0, 1.5, 0.0)!
        ring.try_push_frame(
            CompletedTick(11),
            vec![
                LagCompVolume3d {
                    entity: origin_prop,
                    volume_id: 0,
                    center_f64: [0.0, 0.0, 0.0],
                    half_extents: [1.0, 1.0, 1.0],
                    owner: None,
                    is_occluder: false,
                },
                LagCompVolume3d {
                    entity: target_key,
                    volume_id: 0,
                    center_f64: [100_000.0, 1.0, 0.0],
                    half_extents: [0.5, 0.5, 0.5],
                    owner: None,
                    is_occluder: false,
                },
                LagCompVolume3d {
                    entity: target_key,
                    volume_id: 1,
                    center_f64: [100_000.0, 1.8, 0.0],
                    half_extents: [0.25, 0.25, 0.25],
                    owner: None,
                    is_occluder: false,
                },
                LagCompVolume3d {
                    entity: door_key,
                    volume_id: 0,
                    center_f64: [99_995.0, 1.5, 0.0],
                    half_extents: [0.5, 2.0, 1.0],
                    owner: None,
                    is_occluder: true,
                },
            ],
        )
        .unwrap();

        // At alpha = 0.25: door open -> ray hits head hitbox at 9.75 m despite origin_prop at [0,0,0]!
        let hit_open = ring
            .query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(10),
                alpha_permille: 250,
                claimed_rewind_ms: 80,
                verified_rtt_ms: 100,
                max_rewind_ms: 200,
                ray: head_ray,
            })
            .unwrap();
        assert_eq!(hit_open.entity, target_key);
        assert!(!hit_open.is_occluder);
        assert!((hit_open.distance - 9.75).abs() < 1e-6);

        // At alpha = 0.90: door closed -> ray strikes occluder at exact 4.5 m!
        let hit_blocked = ring
            .query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(10),
                alpha_permille: 900,
                claimed_rewind_ms: 80,
                verified_rtt_ms: 100,
                max_rewind_ms: 200,
                ray: head_ray,
            })
            .unwrap();
        assert_eq!(hit_blocked.entity, door_key);
        assert!(hit_blocked.is_occluder);
        assert!((hit_blocked.distance - 4.5).abs() < 1e-6);

        // RTT rewind cap enforcement: requesting rewind exceeding `verified_rtt_ms` returns None!
        assert!(
            ring.query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(10),
                alpha_permille: 0,
                claimed_rewind_ms: 100,
                verified_rtt_ms: 5, // < 16 ms needed for tick 10 when latest is tick 11!
                max_rewind_ms: 200,
                ray: head_ray,
            })
            .is_none()
        );

        // Exact integer endpoint equivalence `(T, 1000) == (T+1, 0)` across new door spawn at T+1!
        let mut ep_ring = LagCompRing3d::new(8).with_tick_duration_ms(16);
        ep_ring
            .try_push_frame(
                CompletedTick(10),
                vec![LagCompVolume3d {
                    entity: target_key,
                    volume_id: 0,
                    center_f64: [10.0, 0.0, 0.0],
                    half_extents: [1.0, 1.0, 1.0],
                    owner: None,
                    is_occluder: false,
                }],
            )
            .unwrap();
        ep_ring
            .try_push_frame(
                CompletedTick(11),
                vec![
                    LagCompVolume3d {
                        entity: target_key,
                        volume_id: 0,
                        center_f64: [10.0, 0.0, 0.0],
                        half_extents: [1.0, 1.0, 1.0],
                        owner: None,
                        is_occluder: false,
                    },
                    LagCompVolume3d {
                        entity: door_key,
                        volume_id: 0,
                        center_f64: [5.0, 0.0, 0.0],
                        half_extents: [1.0, 1.0, 1.0],
                        owner: None,
                        is_occluder: true,
                    },
                ],
            )
            .unwrap();
        let ep_ray = LagCompRay {
            origin_f64: [0.0, 0.0, 0.0],
            dir_f64: [1.0, 0.0, 0.0],
            max_distance: 20.0,
        };
        let h_end = ep_ring
            .query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(10),
                alpha_permille: 1000,
                claimed_rewind_ms: 100,
                verified_rtt_ms: 100,
                max_rewind_ms: 200,
                ray: ep_ray,
            })
            .unwrap();
        let h_next0 = ep_ring
            .query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(11),
                alpha_permille: 0,
                claimed_rewind_ms: 100,
                verified_rtt_ms: 100,
                max_rewind_ms: 200,
                ray: ep_ray,
            })
            .unwrap();
        assert_eq!(h_end, h_next0);
        assert_eq!(h_end.entity, door_key);

        // Exact zero-truncation RTT bound: 140.8 ms requested > 140 ms cap MUST be rejected!
        let mut rtt_ring = LagCompRing3d::new(20).with_tick_duration_ms(16);
        for t in 10..=19u64 {
            rtt_ring
                .try_push_frame(
                    CompletedTick(t),
                    vec![LagCompVolume3d {
                        entity: target_key,
                        volume_id: 0,
                        center_f64: [10.0, 0.0, 0.0],
                        half_extents: [1.0, 1.0, 1.0],
                        owner: None,
                        is_occluder: false,
                    }],
                )
                .unwrap();
        }
        assert!(
            rtt_ring
                .query_swept_ray(&LagCompQuery {
                    shooter: PeerId(1),
                    target_tick: CompletedTick(10),
                    alpha_permille: 200, // 8.8 ticks * 16 ms = 140.8 ms > 140 ms!
                    claimed_rewind_ms: 140,
                    verified_rtt_ms: 140,
                    max_rewind_ms: 200,
                    ray: ep_ray,
                })
                .is_none()
        );
        let _hz60 = LagCompRing3d::new(16).with_tick_rate_hz(60);

        // Exact distance tie-break: occluder (net_id=2) MUST beat target (net_id=1) at identical distance!
        let mut tie_ring = LagCompRing3d::new(4);
        let vols = vec![
            LagCompVolume3d {
                entity: target_key,
                volume_id: 0,
                center_f64: [10.0, 0.0, 0.0],
                half_extents: [1.0, 1.0, 1.0],
                owner: None,
                is_occluder: false,
            },
            LagCompVolume3d {
                entity: door_key,
                volume_id: 0,
                center_f64: [10.0, 0.0, 0.0],
                half_extents: [1.0, 1.0, 1.0],
                owner: None,
                is_occluder: true,
            },
        ];
        tie_ring
            .try_push_frame(CompletedTick(1), vols.clone())
            .unwrap();
        tie_ring.try_push_frame(CompletedTick(2), vols).unwrap();
        let tie_hit = tie_ring
            .query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(1),
                alpha_permille: 500,
                claimed_rewind_ms: 50,
                verified_rtt_ms: 50,
                max_rewind_ms: 200,
                ray: LagCompRay {
                    origin_f64: [0.0, 0.0, 0.0],
                    dir_f64: [1.0, 0.0, 0.0],
                    max_distance: 20.0,
                },
            })
            .unwrap();
        assert_eq!(tie_hit.entity, door_key);
        assert!(tie_hit.is_occluder);

        // Silence unused imports when running without extra features.
        let _ = (
            ReconcilePolicy::default(),
            DesyncPolicy::Halt,
            RollbackConfig {
                player_count: 1,
                local_player: 0,
                max_prediction: 2,
                max_input_delay: 0,
                initial_input_delay: 0,
                snapshot_capacity: 4,
                input_capacity: 8,
                settled_log_capacity: 16,
                digest_interval: ::core::num::NonZeroU32::new(1),
                desync_policy: DesyncPolicy::Halt,
            },
            RepeatLastInputPredictor,
            NoopTelemetrySink,
            std::marker::PhantomData::<DeterministicSession<(), u8>>,
        );
    }

    #[test]
    fn deep_cow_rollback_32_live_snapshots_with_capacity_parity() {
        // Exercises `baryx 0.4.0` dynamic CoW directory scaling (> old 0.3.0 17-directory cap)
        // while keeping all 32 snapshots simultaneously alive across sleeping/waking writes.
        let mut world = World3d::new();
        let floor = world
            .create_body(BodyDesc3d::static_at(Vec3::ZERO))
            .unwrap();
        world
            .attach_shape(
                floor,
                ShapeDesc3d::new(Shape3d::HalfSpace(
                    HalfSpace3d::try_new(Vec3::Y, 0.0).unwrap(),
                )),
            )
            .unwrap();

        let mut host = BaryxHost3d::new(world, NoopDriver3d, 1.0 / 60.0);
        host.reserve_capacity_parity(BaryxCapacityParity {
            bodies: 256,
            shapes: 512,
            pairs: 1024,
            pages: 64,
        })
        .unwrap();

        for i in 1..=16u64 {
            let key = EntityKey::new(NetworkEntityId::new(i).unwrap(), 0);
            let id = host
                .create_replicated_body(
                    key,
                    BodyDesc3d::dynamic_at(Vec3::new((i as f32) * 1.5, 2.0, 0.0)),
                )
                .unwrap();
            host.world_mut()
                .attach_shape(
                    id,
                    ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(0.4).unwrap())),
                )
                .unwrap();
        }
        host.world_mut().sync_queries().unwrap();

        let mut snapshots = Vec::with_capacity(32);
        let mut digests = Vec::with_capacity(32);
        for frame in 0..32u64 {
            let mut slot = None;
            host.capture(&mut slot).unwrap();
            digests.push(host.state_digest().unwrap());
            snapshots.push(slot);
            host.step(
                BeforeFrame(frame),
                &[if frame % 2 == 0 { 4 } else { 3 }],
                &mut reelback_core::StepContext::new(
                    BeforeFrame(frame),
                    reelback_core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        }

        // Restore deeply into the past (frame 0 & frame 16) and verify bit-exact parity.
        host.restore(snapshots[0].as_ref().unwrap()).unwrap();
        assert_eq!(host.state_digest().unwrap(), digests[0]);

        host.restore(snapshots[16].as_ref().unwrap()).unwrap();
        assert_eq!(host.state_digest().unwrap(), digests[16]);

        for mut slot in snapshots {
            host.recycle_slot(&mut slot);
        }
        assert!(host.recycled_pool_len() > 0);
    }
}

#[cfg(all(feature = "3d", feature = "character", feature = "vehicle"))]
mod tests_3d_extensions {

    use baryx_3d::{
        BodyDesc3d, BodyId, Box3d, CommandBuffer3d, HalfSpace3d, PhysicsError, ReconcilePolicy,
        Shape3d, ShapeDesc3d, Sphere3d, Vec3, World3d,
    };
    use baryx_character::{CharacterSettings3d, CharacterVirtual3d, UpdateSettings};
    use baryx_vehicle::{VehicleController3d, VehicleDesc3d, VehicleInput, WheelDesc3d};
    use reelback_baryx::{BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, Dim3d};
    use reelback_core::{
        BeforeFrame, CheckpointDelayPolicy, CompletedTick, DesyncPolicy, DeterminismDiagnostics,
        DeterministicSession, EntityKey, NetworkEntityId, NonDestructiveOutcome, NoopTelemetrySink,
        RepeatLastInputPredictor, RollbackBackend, RollbackConfig,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    struct ArenaInput {
        throttle_i8: i8,
        steer_i8: i8,
        char_dir_x: i8,
    }

    struct ArenaState {
        character: CharacterVirtual3d,
        vehicle: VehicleController3d,
        commands: CommandBuffer3d,
    }

    impl ArenaState {
        fn setup(world: &mut World3d, steer_entity: EntityKey) -> (Self, BodyId) {
            let floor = world
                .create_body(BodyDesc3d::static_at(Vec3::ZERO))
                .unwrap();
            world
                .attach_shape(
                    floor,
                    ShapeDesc3d::new(Shape3d::HalfSpace(
                        HalfSpace3d::try_new(Vec3::Y, 0.0).unwrap(),
                    )),
                )
                .unwrap();

            let mut chassis_desc = BodyDesc3d::dynamic_at(Vec3::new(0.0, 1.0, 0.0));
            chassis_desc.user_data = steer_entity.network_id.get();
            let chassis = world.create_body(chassis_desc).unwrap();
            let mut hull = ShapeDesc3d::new(Shape3d::Box(
                Box3d::try_new(Vec3::new(0.8, 0.25, 1.5)).unwrap(),
            ));
            hull.density = 500.0;
            world.attach_shape(chassis, hull).unwrap();

            let wheels = [(-0.8, 1.1), (0.8, 1.1), (-0.8, -1.1), (0.8, -1.1)]
                .map(|(x, z)| WheelDesc3d::new(Vec3::new(x, 0.0, z)));
            let vehicle =
                VehicleController3d::register(world, 1, chassis, VehicleDesc3d::new(wheels.into()))
                    .unwrap();

            world.sync_queries().unwrap();
            let character =
                CharacterVirtual3d::new(CharacterSettings3d::default(), Vec3::new(5.0, 1.2, 0.0))
                    .unwrap();

            (
                Self {
                    character,
                    vehicle,
                    commands: CommandBuffer3d::default(),
                },
                chassis,
            )
        }
    }

    struct ArenaStep;
    impl BaryxSimDriver<Dim3d, ArenaState> for ArenaStep {
        type Input = ArenaInput;

        type Effect = ();
        fn step_world(
            &self,
            step: &mut reelback_baryx::BaryxStep<'_, Dim3d, ArenaState>,
            frame: BeforeFrame,
            dt: f32,
            inputs: &[Self::Input],
            _: &mut reelback_baryx::StepContext<'_, ()>,
        ) -> Result<(), reelback_baryx::BaryxError> {
            let (world, extra) = step.parts_mut();
            let p0 = inputs.first().copied().unwrap_or_default();
            let p1 = inputs.get(1).copied().unwrap_or_default();

            world.sync_queries()?;
            let char_vx = f32::from(p1.char_dir_x) * 3.0;
            extra
                .character
                .set_relative_velocity(Vec3::new(char_vx, 0.0, 0.0))?;
            extra.commands.clear(frame.get());
            extra.character.extended_update(
                dt,
                Vec3::new(0.0, -9.81, 0.0),
                UpdateSettings::default(),
                &world.query_view()?,
                &mut extra.commands,
            )?;
            world.apply_batch_ordered(core::slice::from_mut(&mut extra.commands))?;

            let v_in = VehicleInput {
                throttle: f32::from(p0.throttle_i8) * 0.01,
                steer: f32::from(p0.steer_i8) * 0.01,
                ..VehicleInput::default()
            };
            extra.vehicle.prepare_step(world, dt, v_in)?;
            world.step(dt)?;
            Ok(())
        }

        fn register_custom_constraints(
            &self,
            extra: &ArenaState,
            registry: &mut baryx_3d::CustomConstraintRegistry3d,
        ) -> Result<(), PhysicsError> {
            extra.vehicle.register_codec(registry)
        }
    }
    impl reelback_baryx::OriginShiftable<Vec3> for ArenaState {
        fn shift_origin(&mut self, delta: Vec3) -> Result<(), BaryxError> {
            self.character.shift_origin(delta)?;
            Ok(())
        }
    }
    impl reelback_baryx::RollbackState for ArenaState {
        type Snapshot = Vec<u8>;
        fn capture_into(&self, slot: &mut Option<Self::Snapshot>) -> Result<(), BaryxError> {
            self.character
                .capture_state(slot.get_or_insert_with(Vec::new));
            Ok(())
        }
        fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), BaryxError> {
            self.character.restore_state(snapshot)?;
            Ok(())
        }
        fn digest(&self) -> [u8; 32] {
            let mut raw = Vec::new();
            self.character.capture_state(&mut raw);
            let mut h = blake3::Hasher::new();
            h.update(b"arena.char_full.v1");
            h.update(&raw);
            *h.finalize().as_bytes()
        }
    }
    impl reelback_baryx::PortableState<Dim3d> for ArenaState {
        fn encode_portable(&self, _world: &World3d, out: &mut Vec<u8>) -> Result<(), BaryxError> {
            self.character.capture_state(out);
            out.extend_from_slice(&self.vehicle.constraint_id().raw().to_le_bytes());
            Ok(())
        }

        fn decode_portable(&mut self, world: &World3d, bytes: &[u8]) -> Result<(), BaryxError> {
            let split = bytes
                .len()
                .checked_sub(8)
                .ok_or(BaryxError::MalformedCheckpointFrame)?;
            let (char_bytes, ordinal_bytes) = bytes.split_at(split);
            let ordinal = u64::from_le_bytes(
                ordinal_bytes
                    .try_into()
                    .map_err(|_| BaryxError::MalformedCheckpointFrame)?,
            );
            let id = world
                .constraint_handle(ordinal)
                .ok_or(BaryxError::MalformedCheckpointFrame)?;
            let rebound = VehicleController3d::rebind(
                world,
                id,
                baryx_vehicle::VehicleCallbacks3d::default(),
            )?;
            self.character.restore_state(char_bytes)?;
            self.vehicle = rebound;
            Ok(())
        }
    }

    #[test]
    fn warm_character_capture_keeps_the_existing_allocation() {
        let mut world = World3d::new();
        let key = EntityKey::new(NetworkEntityId::new(17).unwrap(), 0);
        let (state, _) = ArenaState::setup(&mut world, key);
        let mut host = BaryxHost3d::with_extra(world, ArenaStep, state, 1. / 60.);
        let mut slot = None;
        host.capture(&mut slot).unwrap();
        let original = slot.as_ref().unwrap().extra().unwrap();
        let allocation = (original.as_ptr(), original.capacity());
        for velocity in [Vec3::X, Vec3::Y, Vec3::ZERO] {
            host.extra_mut()
                .character
                .set_relative_velocity(velocity)
                .unwrap();
            host.as_backend_ref().capture(&mut slot).unwrap();
            let bytes = slot.as_ref().unwrap().extra().unwrap();
            assert_eq!((bytes.as_ptr(), bytes.capacity()), allocation);
            let mut expected = Vec::new();
            host.extra().character.capture_state(&mut expected);
            assert_eq!(bytes, &expected);
        }
    }

    #[test]
    fn controllers_in_extra_share_the_world_origin_and_policy() {
        use reelback_baryx::ReconcileKinematics;
        let mut world = World3d::new();
        let key = EntityKey::new(NetworkEntityId::new(17).unwrap(), 0);
        let (state, chassis) = ArenaState::setup(&mut world, key);
        let mut host = BaryxHost3d::with_extra(world, ArenaStep, state, 1. / 60.);
        host.bind_existing_body(key, chassis).unwrap();
        host.shift_origin(Vec3::X * 100_000.).unwrap();
        let policy = ReconcilePolicy {
            position_snap_threshold: 0.5,
            ..Default::default()
        };
        let wheels = [baryx_vehicle::WheelCorrection3d {
            spin_angle: 0.,
            angular_velocity: 0.,
            compression: 0.,
        }; 4];
        for (x, escalate, expected) in [
            (0., false, NonDestructiveOutcome::Teleported),
            (0.001, true, NonDestructiveOutcome::SkippedNoOp),
            (
                0.123,
                true,
                NonDestructiveOutcome::ReconciledPreservingWarmStart { woke_body: false },
            ),
            (2., true, NonDestructiveOutcome::RequiresHardRollback),
        ] {
            host.set_reconcile_policy(policy, 0.01, 0., 0., escalate)
                .unwrap();
            let target = ReconcileKinematics {
                position: [100_000. + x, 1., 0.],
                rotation: [0., 0., 0., 1.],
                linear_velocity: [0.; 3],
                angular_velocity: [0.; 3],
                authoritative_sleeping: false,
            };
            host.with_reconcile_context(|ctx| {
                assert_eq!(ctx.origin.epoch(), 1);
                assert_eq!(ctx.policy.position_snap_threshold, 0.5);
                assert_eq!(
                    ctx.adapter
                        .reconcile_vehicle(ctx.world, &mut ctx.extra.vehicle, &target, &wheels)
                        .unwrap(),
                    expected
                );
                assert_eq!(
                    ctx.adapter
                        .reconcile_character(&mut ctx.extra.character, &target)
                        .unwrap(),
                    expected
                );
            });
        }
        assert_eq!(host.world().body_transform(chassis).unwrap().p.x, 0.123);
        assert_eq!(host.extra().character.position().x, 0.123);
    }

    #[test]
    fn baryxwld_v1_mid_match_hot_join_into_empty_adapter_achieves_bit_exact_and_prefix_parity() {
        let parity = BaryxCapacityParity {
            bodies: 64,
            shapes: 128,
            pairs: 256,
            pages: 32,
        };
        let steer_key = EntityKey::new(NetworkEntityId::new(10).unwrap(), 0);

        let build_host = |populate_props: bool| {
            let mut world = World3d::new();
            let (state, chassis) = ArenaState::setup(&mut world, steer_key);
            let mut host = BaryxHost3d::with_extra(world, ArenaStep, state, 1.0 / 60.0);
            if populate_props {
                host.bind_existing_body(steer_key, chassis).unwrap();
                for i in 0..8u64 {
                    let k = EntityKey::new(NetworkEntityId::new(200 + i).unwrap(), 0);
                    let id = host
                        .create_replicated_body(
                            k,
                            BodyDesc3d::dynamic_at(Vec3::new(-4.0 + (i as f32) * 1.1, 2.0, 4.0)),
                        )
                        .unwrap();
                    host.world_mut()
                        .attach_shape(
                            id,
                            ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(0.4).unwrap())),
                        )
                        .unwrap();
                }
            }
            host.reserve_capacity_parity(parity).unwrap();
            host.set_determinism_log_enabled(true).unwrap();
            host
        };

        let cfg = RollbackConfig {
            player_count: 2,
            local_player: 0,
            max_prediction: 8,
            max_input_delay: 2,
            initial_input_delay: 0,
            snapshot_capacity: 12,
            input_capacity: 24,
            settled_log_capacity: 128,
            digest_interval: ::core::num::NonZeroU32::new(1),
            desync_policy: DesyncPolicy::Halt,
        };

        let mut host_a = build_host(true);
        let mut sess_a: DeterministicSession<_, _, ()> =
            DeterministicSession::new(cfg, ArenaInput::default()).unwrap();
        sess_a.initialize(&mut host_a, 0xB412_7701).unwrap();

        let pred = RepeatLastInputPredictor;
        let mut sink = NoopTelemetrySink;

        let input_for = |tick: u64| -> (ArenaInput, ArenaInput) {
            let p0 = ArenaInput {
                throttle_i8: if tick < 90 { 65 } else { 20 },
                steer_i8: if (tick / 20).is_multiple_of(2) {
                    25
                } else {
                    -25
                },
                char_dir_x: 0,
            };
            let p1 = ArenaInput {
                throttle_i8: 0,
                steer_i8: 0,
                char_dir_x: if tick % 30 < 15 { 1 } else { -1 },
            };
            (p0, p1)
        };

        for t in 0..60u64 {
            let (p0, p1) = input_for(t);
            sess_a.submit_local_input(p0).unwrap();
            let _ = sess_a.receive_remote_input(1, BeforeFrame(t), p1);
            sess_a
                .execute_advance(&mut host_a, &pred, &mut sink)
                .unwrap();
        }

        let mut ckpt_bytes = Vec::new();
        let (ckpt_frame, anchor) = sess_a
            .export_portable_checkpoint(&mut host_a, &mut ckpt_bytes, &mut sink)
            .unwrap();
        assert_eq!(ckpt_frame, BeforeFrame(60));
        assert!(!ckpt_bytes.is_empty());

        // Hot-join Peer C with ZERO pre-populated props or entity bindings!
        let mut host_c = build_host(false);
        assert!(host_c.entities().is_empty());
        let mut sess_c: DeterministicSession<_, _, ()> =
            DeterministicSession::new(cfg, ArenaInput::default()).unwrap();
        let installed = sess_c
            .apply_portable_checkpoint(
                &mut host_c,
                &ckpt_bytes,
                Some(anchor),
                CheckpointDelayPolicy::SeedWithDefault,
                &mut sink,
            )
            .unwrap();
        assert_eq!(installed, BeforeFrame(60));
        assert_eq!(host_c.entities(), host_a.entities());
        assert_eq!(
            host_a.state_digest().unwrap(),
            host_c.state_digest().unwrap()
        );

        for t in 60..120u64 {
            let (p0, p1) = input_for(t);
            sess_a.submit_local_input(p0).unwrap();
            let _ = sess_a.receive_remote_input(1, BeforeFrame(t), p1);
            sess_a
                .execute_advance(&mut host_a, &pred, &mut sink)
                .unwrap();

            sess_c.submit_local_input(p0).unwrap();
            if t >= 63 {
                let late_t = t - 3;
                let (_, late_p1) = input_for(late_t);
                let _ = sess_c.receive_remote_input(1, BeforeFrame(late_t), late_p1);
            }
            sess_c
                .execute_advance(&mut host_c, &pred, &mut sink)
                .unwrap();
        }
        for t in 117..120u64 {
            let (_, late_p1) = input_for(t);
            let _ = sess_c.receive_remote_input(1, BeforeFrame(t), late_p1);
        }
        sess_c
            .execute_reconcile(&mut host_c, &pred, &mut sink)
            .unwrap();

        assert_eq!(
            host_a.state_digest().unwrap(),
            host_c.state_digest().unwrap()
        );
        assert_eq!(host_a.stage_digests().len(), 6);
        assert_eq!(host_a.stage_digests(), host_c.stage_digests());
        assert_eq!(host_a.parity_digest(), host_c.parity_digest());

        // Verify exact SettledPrefixLog cumulative prefix parity across hot-join!
        let a_latest = sess_a.settled_log().get(CompletedTick(119)).unwrap();
        let c_latest = sess_c.settled_log().get(CompletedTick(119)).unwrap();
        assert_eq!(a_latest.cumulative_prefix, c_latest.cumulative_prefix);
        let remote_prefixes: Vec<_> = (60..120u64)
            .map(|t| {
                let e = sess_c.settled_log().get(CompletedTick(t)).unwrap();
                (e.tick, e.cumulative_prefix)
            })
            .collect();
        assert_eq!(
            sess_a
                .settled_log()
                .locate_first_divergence(sess_a.basis().token, &remote_prefixes),
            None
        );

        let char_pos = host_c.extra().character.position();
        let char_vel = host_c.extra().character.linear_velocity();
        let out = reelback_baryx::reconcile_character_3d(
            &mut host_c.extra_mut().character,
            char_pos,
            char_vel,
            ReconcilePolicy::default(),
        )
        .unwrap();
        assert_eq!(out, NonDestructiveOutcome::SkippedNoOp);

        sess_a.close(&mut host_a);
        sess_c.close(&mut host_c);
    }
}

#[cfg(feature = "2d")]
mod tests_2d {

    use baryx_2d::{BodyDesc2d, Box2d, Shape2d, ShapeDesc2d, Vec2, World2d};
    use reelback_baryx::{BaryxError, BaryxHost2d, BaryxSimDriver, Dim2d};
    use reelback_core::{
        BeforeFrame, CompletedTick, EntityKey, NetworkEntityId, NonDestructiveOutcome,
        NonDestructiveReconcile, PortableCheckpoint, ReconcileKinematics, RollbackBackend,
    };

    #[test]
    fn reject_unhandled_extra() {
        assert_eq!(
            reelback_baryx::PortableState::<Dim2d>::decode_portable(&mut (), &World2d::new(), &[1]),
            Err(reelback_baryx::BaryxError::MalformedCheckpointFrame)
        );
    }

    struct SimpleDriver2d;

    impl BaryxSimDriver<Dim2d> for SimpleDriver2d {
        type Input = i8;

        type Effect = ();
        fn step_world(
            &self,
            step: &mut reelback_baryx::BaryxStep<'_, Dim2d>,
            _frame: BeforeFrame,
            dt: f32,
            inputs: &[Self::Input],
            _: &mut reelback_baryx::StepContext<'_, ()>,
        ) -> Result<(), reelback_baryx::BaryxError> {
            let (world, entities) = step.world_and_entities();
            let fx = f32::from(inputs.first().copied().unwrap_or(0)) * 2.0;
            for &id in entities.values() {
                if world.is_body_enabled(id).unwrap_or(false) {
                    let _ = world.apply_force(id, Vec2::new(fx, 0.0));
                }
            }
            world.step(dt).map_err(Into::into)
        }
    }

    #[test]
    fn baryx_2d_rollback_non_destructive_reconcile_quarantine_and_portable_checkpoint() {
        let mut host = BaryxHost2d::new(World2d::new(), SimpleDriver2d, 1.0 / 60.0);
        let k1 = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
        let id1 = host
            .create_replicated_body(k1, BodyDesc2d::dynamic_at(Vec2::new(0.0, 2.0)))
            .unwrap();
        host.world_mut()
            .attach_shape(
                id1,
                ShapeDesc2d::new(Shape2d::Box(Box2d::try_new(Vec2::splat(0.5)).unwrap())),
            )
            .unwrap();
        host.world_mut().sync_queries().unwrap();

        // Duplicate EntityKey rejected cleanly.
        assert_eq!(
            host.create_replicated_body(k1, BodyDesc2d::dynamic_at(Vec2::ZERO)),
            Err(BaryxError::DuplicateEntity(k1))
        );

        let mut snap = None;
        host.capture(&mut snap).unwrap();
        let d0 = host.state_digest().unwrap();

        for f in 0..10u64 {
            host.step(
                BeforeFrame(f),
                &[5],
                &mut reelback_core::StepContext::new(
                    BeforeFrame(f),
                    reelback_core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        }
        assert_ne!(host.state_digest().unwrap(), d0);

        // Non-planar 3D rotation (non-zero qx) rejected as InvalidKinematics!
        let bad_rot = ReconcileKinematics {
            position: [0.0, 2.0, 0.0],
            rotation: [0.5, 0.0, 0.0, 0.866],
            linear_velocity: [0.0; 3],
            angular_velocity: [0.0; 3],
            authoritative_sleeping: false,
        };
        assert_eq!(
            host.reconcile_entity(k1, &bad_rot),
            Err(BaryxError::InvalidKinematics)
        );

        // Large rotation (> snap threshold) escalates to RequiresHardRollback without mutation!
        let pre_tf = host.world().body_transform(id1).unwrap();
        let big_rot = ReconcileKinematics {
            position: [f64::from(pre_tf.p.x), f64::from(pre_tf.p.y), 0.0],
            rotation: [0.0, 0.0, 0.70710677, 0.70710677], // 90 degrees
            linear_velocity: [0.0; 3],
            angular_velocity: [0.0; 3],
            authoritative_sleeping: false,
        };
        assert_eq!(
            host.reconcile_entity(k1, &big_rot).unwrap(),
            NonDestructiveOutcome::RequiresHardRollback
        );
        assert_eq!(host.world().body_transform(id1).unwrap(), pre_tf);

        // Quarantine, export RBBX2D02 checkpoint, decode into empty 2D host!
        host.quarantine_entity(k1, CompletedTick(9)).unwrap();
        let mut ckpt = Vec::new();
        let f_ckpt = host.encode_checkpoint(&mut ckpt).unwrap();
        let mut unchanged = vec![42];
        host.set_max_checkpoint_envelope_bytes(1);
        assert_eq!(
            host.encode_checkpoint(&mut unchanged),
            Err(BaryxError::CheckpointTooLarge {
                actual: ckpt.len(),
                max_envelope: 1
            })
        );
        assert_eq!(unchanged, [42]);
        assert_eq!(f_ckpt, BeforeFrame(10));

        let mut empty = BaryxHost2d::new(World2d::new(), SimpleDriver2d, 1.0 / 60.0);
        assert_eq!(empty.decode_checkpoint(&ckpt).unwrap(), BeforeFrame(10));
        assert_eq!(empty.body_id(k1), Some(id1));
        assert!(empty.quarantine().is_quarantined(k1));
        assert_eq!(empty.state_digest().unwrap(), host.state_digest().unwrap());

        // Re-entry cancels quarantine; rollback restores exact pre-step digest!
        empty.reenter_entity(k1).unwrap();
        assert!(!empty.quarantine().is_quarantined(k1));

        host.restore(snap.as_ref().unwrap()).unwrap();
        assert!(!host.quarantine().is_quarantined(k1));
        assert_eq!(host.state_digest().unwrap(), d0);
        host.recycle_slot(&mut snap);
        assert_eq!(host.recycled_pool_len(), 1);
    }

    #[test]
    fn baryx_2d_tier3_parity_shift_origin_and_determinism_diagnostics() {
        use reelback_core::DeterminismDiagnostics;

        let mut host = BaryxHost2d::new(World2d::new(), SimpleDriver2d, 1.0 / 60.0);
        host.set_determinism_log_enabled(true).unwrap();

        let k1 = EntityKey::new(NetworkEntityId::new(7).unwrap(), 0);
        let id1 = host
            .create_replicated_body(k1, BodyDesc2d::dynamic_at(Vec2::new(10.0, 4.0)))
            .unwrap();
        host.world_mut()
            .attach_shape(
                id1,
                ShapeDesc2d::new(Shape2d::Box(Box2d::try_new(Vec2::splat(0.5)).unwrap())),
            )
            .unwrap();
        host.world_mut().sync_queries().unwrap();

        host.step(
            BeforeFrame(0),
            &[3],
            &mut reelback_core::StepContext::new(
                BeforeFrame(0),
                reelback_core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
        assert!(
            !host.stage_digests().is_empty(),
            "2D determinism log should capture stage digests when enabled"
        );
        let parity_2d = host.parity_digest();
        assert_ne!(parity_2d, [0u8; 32]);

        let pre_local = host.world().body_transform(id1).unwrap().p;
        let epoch = host.shift_origin(Vec2::new(64.0, -32.0)).unwrap();
        assert_eq!(epoch, 1);
        assert_eq!(host.origin().origin_f64(), [64.0, -32.0, 0.0]);
        let post_local = host.world().body_transform(id1).unwrap().p;
        assert!((post_local.x - (pre_local.x - 64.0)).abs() < 1e-4);
        assert!((post_local.y - (pre_local.y + 32.0)).abs() < 1e-4);

        let mut ckpt = Vec::new();
        host.encode_checkpoint(&mut ckpt).unwrap();
        let mut restored = BaryxHost2d::new(World2d::new(), SimpleDriver2d, 1.0 / 60.0);
        restored.decode_checkpoint(&ckpt).unwrap();
        assert_eq!(restored.origin().epoch(), 1);
        assert_eq!(restored.origin().origin_f64(), [64.0, -32.0, 0.0]);
        assert_eq!(
            restored.state_digest().unwrap(),
            host.state_digest().unwrap()
        );
    }
}

#[cfg(all(feature = "2d", feature = "character"))]
mod tests_2d_character {
    use baryx_2d::{ReconcilePolicy, Rot2, Vec2};
    use baryx_character::{CharacterSettings2d, CharacterVirtual2d};
    use reelback_baryx::{reconcile_character_2d, reconcile_character_2d_with_rotation};
    use reelback_core::NonDestructiveOutcome;

    #[test]
    fn reconcile_character_2d_soft_noop_and_rotation_teleport() {
        let mut ch =
            CharacterVirtual2d::new(CharacterSettings2d::default(), Vec2::new(1.0, 2.0)).unwrap();
        let policy = ReconcilePolicy::default();

        assert_eq!(
            reconcile_character_2d(&mut ch, Vec2::new(1.0, 2.0), Vec2::ZERO, policy).unwrap(),
            NonDestructiveOutcome::SkippedNoOp
        );
        assert_eq!(
            reconcile_character_2d(&mut ch, Vec2::new(1.02, 2.0), Vec2::new(0.5, 0.0), policy)
                .unwrap(),
            NonDestructiveOutcome::ReconciledPreservingWarmStart { woke_body: false }
        );
        assert_eq!(
            reconcile_character_2d_with_rotation(
                &mut ch,
                Vec2::new(50.0, 2.0),
                Rot2::from_radians(0.5),
                Vec2::ZERO,
                policy,
            )
            .unwrap(),
            NonDestructiveOutcome::Teleported
        );
    }
}

#[cfg(all(feature = "2d", feature = "character"))]
#[test]
fn planar_character_and_body_share_global_kinematics() {
    use baryx_2d::{BodyDesc2d, Vec2, World2d};
    use baryx_character::{CharacterSettings2d, CharacterVirtual2d};
    use reelback_baryx::*;
    struct Driver;
    impl BaryxSimDriver<Dim2d> for Driver {
        type Input = ();
        type Effect = ();
        fn step_world(
            &self,
            step: &mut BaryxStep<'_, Dim2d>,
            _: BeforeFrame,
            dt: f32,
            _: &[()],
            _: &mut StepContext<'_, ()>,
        ) -> Result<(), reelback_baryx::BaryxError> {
            step.world_mut().step(dt).map_err(Into::into)
        }
    }
    let mut host = BaryxHost2d::new(World2d::new(), Driver, 1. / 60.);
    host.shift_origin(Vec2::X * 100_000.).unwrap();
    host.set_reconcile_policy(
        baryx_2d::ReconcilePolicy {
            position_snap_threshold: 1.,
            rotation_snap_threshold: 1.,
            ..Default::default()
        },
        0.001,
        0.001,
        0.001,
        true,
    )
    .unwrap();
    let key = EntityKey::new(NetworkEntityId::new(2).unwrap(), 0);
    let id = host
        .create_replicated_body(key, BodyDesc2d::dynamic_at(Vec2::ZERO))
        .unwrap();
    let mut character =
        CharacterVirtual2d::new(CharacterSettings2d::default(), Vec2::ZERO).unwrap();
    let mut target = ReconcileKinematics::from_2d([100_000.123, 0.], 0.2, [1., 0.], 0., false);
    let soft = host.reconcile_entity(key, &target).unwrap();
    assert!(matches!(
        soft,
        NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
    ));
    assert_eq!(
        host.reconcile_character(&mut character, &target).unwrap(),
        soft
    );
    let pose = host.world().body_transform(id).unwrap();
    assert_eq!(pose.p.x, 0.123);
    assert_eq!(character.position(), pose.p);
    assert_eq!(character.rotation(), pose.q);
    assert_eq!(character.linear_velocity(), Vec2::X);
    assert_eq!(
        host.reconcile_character(&mut character, &target).unwrap(),
        NonDestructiveOutcome::SkippedNoOp
    );
    target.position[0] += 2.;
    assert_eq!(
        host.reconcile_character(&mut character, &target).unwrap(),
        NonDestructiveOutcome::RequiresHardRollback
    );
    assert_eq!(character.position(), pose.p);
}
