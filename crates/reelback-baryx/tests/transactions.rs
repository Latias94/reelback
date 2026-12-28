//! Transaction and extension contracts shared by both local-world adapters.
#[cfg(feature = "3d")]
#[test]
fn duplicate_volume_is_rejected_before_history_changes() {
    use reelback_baryx::*;
    let entity = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    let v = LagCompVolume3d {
        entity,
        volume_id: 4,
        center_f64: [0.; 3],
        half_extents: [1.; 3],
        is_occluder: false,
    };
    let other = LagCompVolume3d {
        center_f64: [5.; 3],
        ..v
    };
    let mut ring = LagCompRing3d::new(2);
    for volumes in [vec![v, other], vec![other, v]] {
        assert_eq!(
            ring.try_push_frame(CompletedTick(1), volumes),
            Err(DuplicateVolume(entity, 4))
        );
        assert!(ring.is_empty());
    }
}

#[cfg(any(feature = "2d", feature = "3d"))]
macro_rules! contracts {
    ($host:ident,$driver:ident,$extra:ident,$world:ident,$vec:ident,$desc:ident,$step:ident,$shape:ident,$shape_desc:ident,$box:ident,$z:literal,$w:literal,$threshold:literal) => {
        use reelback_baryx::*;
        struct Step;
        struct State(u8);
        impl $extra for State {
            type Snapshot = u8;
            fn capture(&self, slot: &mut Option<u8>) {
                // Detect storage leaking from another host on this first capture.
                assert!(slot.is_none());
                *slot = Some(self.0);
            }
            fn restore(&mut self, x: &u8) -> Result<(), PhysicsError> {
                self.0 = *x;
                Ok(())
            }
            fn digest(&self) -> Option<[u8; 32]> {
                Some([self.0; 32])
            }
            fn encode(&self, out: &mut Vec<u8>) -> Result<(), BaryxError> {
                out.push(self.0);
                Ok(())
            }
            fn decode(&mut self, bytes: &[u8]) -> Result<(), BaryxError> {
                self.0 = 99;
                match bytes {
                    [x] if *x != 255 => {
                        self.0 = *x;
                        Ok(())
                    }
                    _ => Err(BaryxError::MalformedCheckpointFrame),
                }
            }
            fn on_shift_origin(&mut self, delta: $vec) -> Result<(), PhysicsError> {
                if delta == $vec::Y {
                    return Ok(());
                }
                self.0 = 99;
                Err(PhysicsError::BinaryCapabilityMissing)
            }
        }
        impl $driver<State> for Step {
            type Input = u8;
            fn step_world(
                &self,
                world: &mut $world,
                _: &std::collections::BTreeMap<EntityKey, BodyId>,
                state: &mut State,
                _: BeforeFrame,
                dt: f32,
                _: &[u8],
            ) -> Result<(), PhysicsError> {
                state.0 += 1;
                world.$step(dt)
            }
        }
        fn host() -> $host<Step, State> {
            $host::with_extra($world::new(), Step, State(0), 1. / 60.)
        }
        fn key() -> EntityKey {
            EntityKey::new(NetworkEntityId::new(1).unwrap(), 0)
        }
        fn target() -> ReconcileKinematics {
            ReconcileKinematics {
                position: [0.; 3],
                rotation: [0., 0., f32::from_bits($z), f32::from_bits($w)],
                linear_velocity: [0.; 3],
                angular_velocity: [0.; 3],
                authoritative_sleeping: false,
            }
        }
        #[derive(Clone)]
        struct BrokenRestore;
        impl WorldExtension for BrokenRestore {
            fn extension_id(&self) -> u32 {
                7
            }
            fn capture_tier1(&self, _: &mut Vec<u8>) {}
            fn restore_tier1(&mut self, _: &[u8]) -> Result<(), PhysicsError> {
                Err(PhysicsError::InvalidHandle)
            }
            fn encode_deterministic(&self, _: &mut baryx_foundation::hash::CanonicalHasher) {}
        }
        #[test]
        fn failed_world_rescue_still_restores_extra() {
            let mut h = host();
            break_restore(h.world_mut());
            assert_eq!(
                h.shift_origin($vec::X),
                Err(BaryxError::RollbackRescueFailed)
            );
            assert_eq!(h.extra().0, 0);
        }
        #[test]
        fn failed_world_rescue_overrides_reentry_error() {
            let mut h = host();
            let id = h
                .create_replicated_body(key(), $desc::dynamic_at($vec::ZERO))
                .unwrap();
            h.quarantine_entity(key(), CompletedTick(0)).unwrap();
            h.world_mut().destroy_body(id).unwrap();
            break_restore(h.world_mut());
            assert_eq!(
                h.reenter_entity(key()),
                Err(BaryxError::RollbackRescueFailed)
            );
            assert!(h.quarantine().is_quarantined(key()));
        }
        #[test]
        fn successful_rescue_preserves_the_original_physics_error() {
            let mut h = host();
            assert_eq!(
                h.shift_origin($vec::X),
                Err(BaryxError::Physics(PhysicsError::BinaryCapabilityMissing))
            );
            assert_eq!(h.extra().0, 0);
        }
        #[test]
        fn failed_world_rescue_overrides_teleport_abort() {
            let mut h = host();
            h.create_replicated_body(key(), $desc::dynamic_at($vec::ZERO))
                .unwrap();
            break_restore(h.world_mut());
            let policy = ReconcilePolicy {
                rotation_snap_threshold: f32::from_bits($threshold),
                ..Default::default()
            };
            h.set_reconcile_policy(policy, 0., 0., 0., true).unwrap();
            assert_eq!(
                h.reconcile_entity(key(), &target()),
                Err(BaryxError::RollbackRescueFailed)
            );
        }
        #[test]
        fn non_steps_preserve_restored_stage_digests() {
            let mut h = host();
            h.set_determinism_log_enabled(true).unwrap();
            h.create_replicated_body(key(), $desc::dynamic_at($vec::ZERO))
                .unwrap();
            h.step(BeforeFrame(0), &[]).unwrap();
            let expected = h.stage_digests().to_vec();
            assert!(!expected.is_empty());
            let mut slot = None;
            h.capture(&mut slot).unwrap();
            h.restore(slot.as_ref().unwrap()).unwrap();
            assert_eq!(h.stage_digests(), expected);
            h.quarantine_entity(key(), CompletedTick(0)).unwrap();
            assert_eq!(h.stage_digests(), expected);
            assert!(h.reenter_entity(key()).unwrap());
            assert_eq!(h.stage_digests(), expected);
            h.shift_origin($vec::Y).unwrap();
            assert_eq!(h.stage_digests(), expected);
            let mut correction = target();
            correction.position[0] = 0.05;
            assert!(matches!(
                h.reconcile_entity(key(), &correction).unwrap(),
                NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
            ));
            assert_eq!(h.stage_digests(), expected);
            h.quarantine_entity(key(), CompletedTick(0)).unwrap();
            assert_eq!(h.reclaim_quarantined(CompletedTick(1)).unwrap(), [key()]);
            assert_eq!(h.stage_digests(), expected);
            let mut bytes = Vec::new();
            host().encode_checkpoint(&mut bytes).unwrap();
            h.decode_checkpoint(&bytes).unwrap();
            assert!(h.stage_digests().is_empty());
        }
        #[test]
        fn one_ulp_teleport_is_transactional() {
            for desc in [
                $desc::dynamic_at($vec::ZERO),
                $desc::kinematic_at($vec::ZERO),
            ] {
                let mut h = host();
                h.create_replicated_body(key(), desc).unwrap();
                let policy = ReconcilePolicy {
                    rotation_snap_threshold: f32::from_bits($threshold),
                    ..Default::default()
                };
                h.set_reconcile_policy(policy, 0., 0., 0., true).unwrap();
                let before = h.state_digest().unwrap();
                assert_eq!(
                    h.reconcile_entity(key(), &target()).unwrap(),
                    NonDestructiveOutcome::RequiresHardRollback
                );
                assert_eq!(before, h.state_digest().unwrap());
                h.set_reconcile_policy(policy, 0., 0., 0., false).unwrap();
                assert_eq!(
                    h.reconcile_entity(key(), &target()).unwrap(),
                    NonDestructiveOutcome::Teleported
                );
                h.set_reconcile_policy(
                    ReconcilePolicy {
                        preserve_warm_start: false,
                        ..policy
                    },
                    0.,
                    0.,
                    0.,
                    false,
                )
                .unwrap();
                assert!(!h.reconcile_thresholds().supports_non_destructive);
            }
        }
        #[test]
        fn quarantine_and_extension_state_round_trip() {
            let mut a = host();
            let mut h = host();
            let mut slot = None;
            a.capture(&mut slot).unwrap();
            h.extra_mut().0 = 7;
            let id = h
                .create_replicated_body(key(), $desc::dynamic_at($vec::ZERO))
                .unwrap();
            h.world_mut().set_body_enabled(id, false).unwrap();
            assert!(!h.reenter_entity(key()).unwrap());
            assert_eq!(h.world().is_body_enabled(id), Some(false));
            h.quarantine_entity(key(), CompletedTick(0)).unwrap();
            h.capture(&mut slot).unwrap();
            assert_eq!(slot.as_ref().unwrap().extra(), Some(&7));
            let mut bytes = Vec::new();
            h.encode_checkpoint(&mut bytes).unwrap();
            a.set_max_checkpoint_envelope_bytes(bytes.len() - 1);
            let err = a.decode_checkpoint(&bytes).unwrap_err();
            assert_eq!(
                err,
                BaryxError::CheckpointTooLarge {
                    actual: bytes.len(),
                    max_envelope: bytes.len() - 1
                }
            );
            assert!(err.to_string().contains("raise the envelope cap"));
            assert!(!err.to_string().contains("BulkChunkSender"));
            a.set_max_checkpoint_envelope_bytes(bytes.len());
            a.decode_checkpoint(&bytes).unwrap();
            assert_eq!(a.extra().0, 7);
            for x in [&mut a, &mut h] {
                assert!(x.reenter_entity(key()).unwrap());
                assert_eq!(x.world().is_body_enabled(id), Some(false));
                x.world_mut().destroy_body(id).unwrap();
                assert_eq!(
                    x.reconcile_entity(key(), &target()),
                    Err(BaryxError::UnknownBody(id))
                );
                assert_eq!(
                    x.encode_checkpoint(&mut bytes),
                    Err(BaryxError::UnknownBody(id))
                );
            }
            h.restore(slot.as_ref().unwrap()).unwrap();
            h.reenter_entity(key()).unwrap();
            assert_eq!(h.world().is_body_enabled(id), Some(false));
        }
        #[test]
        fn failed_mutations_preserve_publication() {
            let mut h = host();
            let mut bytes = Vec::new();
            h.extra_mut().0 = 255;
            h.encode_checkpoint(&mut bytes).unwrap();
            h.extra_mut().0 = 0;
            h.set_determinism_log_enabled(true).unwrap();
            for desc in [
                $desc::static_at($vec::ZERO),
                $desc::dynamic_at($vec::Y * 0.9),
            ] {
                let id = h.world_mut().create_body(desc).unwrap();
                h.world_mut()
                    .attach_shape(
                        id,
                        $shape_desc::new($shape::Box($box::try_new($vec::splat(0.5)).unwrap())),
                    )
                    .unwrap();
            }
            h.step(BeforeFrame(0), &[]).unwrap();
            let observe = |h: &$host<Step, State>| {
                let w = h.world();
                let view = w.query_view().unwrap();
                let mut hits = Vec::new();
                query(w, &mut hits);
                assert_eq!(hits.len(), 2);
                assert!(!w.events().contacts.is_empty());
                assert!(!w.moved_bodies().is_empty());
                assert!(!h.stage_digests().is_empty());
                (
                    h.state_digest().unwrap(),
                    (view.epoch, view.kind, hits),
                    format!("{:?}", w.events()),
                    w.moved_bodies().to_vec(),
                    format!("{:?}", w.last_determinism_log().entries()),
                    h.stage_digests().to_vec(),
                )
            };
            let before = observe(&h);
            assert!(h.shift_origin($vec::X).is_err());
            assert_eq!(before, observe(&h));
            assert_eq!(
                h.decode_checkpoint(&bytes),
                Err(BaryxError::MalformedCheckpointFrame)
            );
            assert_eq!(before, observe(&h));
        }
    };
}
#[cfg(feature = "2d")]
mod dim2 {
    use baryx_2d::core::extension::WorldExtension;
    fn break_restore(world: &mut World2d) {
        world.register_extension(BrokenRestore).unwrap();
    }
    use baryx_2d::{
        BodyDesc2d, BodyId, Box2d, PhysicsError, ReconcilePolicy, Shape2d, ShapeDesc2d, Vec2,
        World2d,
    };
    #[test]
    fn failed_world_rescue_overrides_quarantine_error() {
        let mut h = host();
        let id = h
            .create_replicated_body(key(), BodyDesc2d::dynamic_at(Vec2::X))
            .unwrap();
        // Engine quarantine makes set_body_enabled fail for a still-live handle.
        h.world_mut().apply_force(id, Vec2::X * f32::MAX).unwrap();
        h.world_mut().step_default(16.).unwrap();
        assert_eq!(h.world().events().quarantined.first().unwrap().body_id, id);
        break_restore(h.world_mut());
        assert_eq!(
            h.quarantine_entity(key(), CompletedTick(1)),
            Err(BaryxError::RollbackRescueFailed)
        );
        assert!(!h.quarantine().is_quarantined(key()));
    }
    fn query(w: &World2d, hits: &mut Vec<baryx_2d::ShapeId>) {
        use baryx_2d::{Aabb2, QueryFilter2d};
        w.query_aabb(
            Aabb2 {
                min: Vec2::splat(-2.),
                max: Vec2::splat(2.),
            },
            QueryFilter2d::ALL,
            hits,
        );
    }
    contracts!(
        BaryxHost2d,
        BaryxSimDriver2d,
        BaryxRollbackExtra2d,
        World2d,
        Vec2,
        BodyDesc2d,
        step_default,
        Shape2d,
        ShapeDesc2d,
        Box2d,
        0x3c017452,
        0x3f7ffdf4,
        0x3c8174aa
    );
}
#[cfg(feature = "3d")]
mod dim3 {
    use baryx_3d::WorldExtension;
    fn break_restore(world: &mut World3d) {
        world.register_extension(Box::new(BrokenRestore)).unwrap();
    }
    #[test]
    fn failed_world_rescue_overrides_quarantine_error() {
        let mut h = one_page_host();
        // No free CoW page for the first write inside set_body_enabled.
        h.reserve_capacity_parity(BaryxCapacityParity {
            bodies: 4,
            shapes: 4,
            pairs: 8,
            pages: 0,
        })
        .unwrap();
        break_restore(h.world_mut());
        assert_eq!(
            h.quarantine_entity(key(), CompletedTick(0)),
            Err(BaryxError::RollbackRescueFailed)
        );
        assert!(!h.quarantine().is_quarantined(key()));
    }
    fn one_page_host() -> BaryxHost3d<Step, State> {
        let mut h = host();
        h.reserve_capacity_parity(BaryxCapacityParity {
            bodies: 4,
            shapes: 4,
            pairs: 8,
            pages: 1,
        })
        .unwrap();
        h.create_replicated_body(key(), BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();
        h
    }
    #[test]
    fn checkpoint_replaces_capacity_and_snapshot_restores_the_original_budget() {
        let mut h = one_page_host();
        let mut slot = None;
        h.capture(&mut slot).unwrap();
        let mut source = host();
        for i in 1..=5 {
            let entity = EntityKey::new(NetworkEntityId::new(i).unwrap(), 0);
            source
                .create_replicated_body(entity, BodyDesc3d::dynamic_at(Vec3::ZERO))
                .unwrap();
        }
        let mut bytes = Vec::new();
        source.encode_checkpoint(&mut bytes).unwrap();
        h.decode_checkpoint(&bytes).unwrap();
        // The decoded world already exceeds the old four-body limit.
        h.quarantine_entity(key(), CompletedTick(0)).unwrap();
        h.restore(slot.as_ref().unwrap()).unwrap();
        h.quarantine_entity(key(), CompletedTick(0)).unwrap();
        assert!(h.reenter_entity(key()).unwrap());
    }
    #[test]
    fn failed_checkpoint_keeps_the_single_page_reservation() {
        let mut h = one_page_host();
        let mut source = host();
        source.extra_mut().0 = 255;
        let mut bytes = Vec::new();
        source.encode_checkpoint(&mut bytes).unwrap();
        assert_eq!(
            h.decode_checkpoint(&bytes),
            Err(BaryxError::MalformedCheckpointFrame)
        );
        h.quarantine_entity(key(), CompletedTick(0)).unwrap();
        assert!(h.reenter_entity(key()).unwrap());
    }
    #[test]
    fn single_page_survives_repeated_quarantine_and_reentry() {
        let mut h = one_page_host();
        for i in 0..20 {
            h.quarantine_entity(key(), CompletedTick(i)).unwrap();
            assert!(h.reenter_entity(key()).unwrap());
        }
    }
    #[test]
    fn single_page_survives_repeated_mutating_reconciliation() {
        let mut h = one_page_host();
        let mut correction = target();
        for i in 0..20 {
            correction.position[0] = if i % 2 == 0 { 0.1 } else { 0. };
            correction.authoritative_sleeping = i % 2 == 0;
            assert!(matches!(
                h.reconcile_entity(key(), &correction).unwrap(),
                NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
            ));
        }
    }
    use baryx_3d::{
        BodyDesc3d, BodyId, Box3d, PhysicsError, ReconcilePolicy, Shape3d, ShapeDesc3d, Vec3,
        World3d,
    };
    fn query(w: &World3d, hits: &mut Vec<baryx_3d::ShapeId>) {
        use baryx_3d::{Aabb3, QueryFilter3d};
        w.query_aabb(
            Aabb3 {
                min: Vec3::splat(-2.),
                max: Vec3::splat(2.),
            },
            QueryFilter3d::ALL,
            hits,
        )
        .unwrap();
    }
    contracts!(
        BaryxHost3d,
        BaryxSimDriver3d,
        BaryxRollbackExtra3d,
        World3d,
        Vec3,
        BodyDesc3d,
        step,
        Shape3d,
        ShapeDesc3d,
        Box3d,
        0x3c01b33b,
        0x3f7ffdf2,
        0x3c81b393
    );
}
