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
        owner: None,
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
    ($host:ident,$dim:ident,$world:ident,$vec:ident,$desc:ident,$step:ident,$shape:ident,$shape_desc:ident,$box:ident,$z:literal,$w:literal,$threshold:literal) => {
        use reelback_baryx::*;
        struct Step;
        struct State<const STATEFUL: bool = true>(u8);
        impl<const STATEFUL: bool> RollbackState for State<STATEFUL> {
            const IS_STATEFUL: bool = STATEFUL;
            type Snapshot = u8;
            fn capture_into(&self, slot: &mut Option<u8>) -> Result<(), BaryxError> {
                *slot = Some(self.0);
                Ok(())
            }
            fn restore(&mut self, x: &u8) -> Result<(), BaryxError> {
                self.0 = *x;
                Ok(())
            }
            fn digest(&self) -> [u8; 32] {
                [self.0; 32]
            }
        }
        impl<const STATEFUL: bool> PortableState<$dim> for State<STATEFUL> {
            fn encode_portable(
                &self,
                _world: &$world,
                out: &mut Vec<u8>,
            ) -> Result<(), BaryxError> {
                out.push(self.0);
                Ok(())
            }
            fn decode_portable(&mut self, _world: &$world, bytes: &[u8]) -> Result<(), BaryxError> {
                self.0 = 99;
                match bytes {
                    [x] if *x != 255 => {
                        self.0 = *x;
                        Ok(())
                    }
                    _ => Err(BaryxError::MalformedCheckpointFrame),
                }
            }
        }
        impl<const STATEFUL: bool> OriginShiftable<$vec> for State<STATEFUL> {
            fn shift_origin(&mut self, delta: $vec) -> Result<(), BaryxError> {
                if delta == $vec::X * 2. {
                    self.0 = 99;
                    return Err(BaryxError::OriginShiftFailed);
                }
                if delta == $vec::X {
                    self.0 = 99;
                }
                Ok(())
            }
        }
        impl<const STATEFUL: bool> BaryxSimDriver<$dim, State<STATEFUL>> for Step {
            type Input = u8;
            type Effect = ();
            fn step_world(
                &self,
                step: &mut BaryxStep<'_, $dim, State<STATEFUL>>,
                _: BeforeFrame,
                dt: f32,
                _: &[u8],
                _: &mut StepContext<'_, ()>,
            ) -> Result<(), reelback_baryx::BaryxError> {
                let (world, state) = step.parts_mut();
                state.0 += 1;
                world.$step(dt).map_err(Into::into)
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

        #[derive(Default)]
        struct Faults {
            value: u8,
            fail_capture: bool,
            fail_restore: bool,
            restores: usize,
        }
        impl RollbackState for Faults {
            type Snapshot = Vec<u8>;
            fn capture_into(&self, slot: &mut Option<Vec<u8>>) -> Result<(), BaryxError> {
                let out = slot.get_or_insert_with(Vec::new);
                out.clear();
                out.push(self.value);
                if self.fail_capture {
                    return Err(BaryxError::SectionTooLarge);
                }
                Ok(())
            }
            fn restore(&mut self, snapshot: &Vec<u8>) -> Result<(), BaryxError> {
                self.restores += 1;
                if self.fail_restore {
                    return Err(BaryxError::InvalidExtraSnapshot);
                }
                self.value = *snapshot.first().ok_or(BaryxError::InvalidExtraSnapshot)?;
                Ok(())
            }
            fn digest(&self) -> [u8; 32] {
                [self.value; 32]
            }
        }
        impl OriginShiftable<$vec> for Faults {
            fn shift_origin(&mut self, _: $vec) -> Result<(), BaryxError> {
                self.value = 42;
                Err(BaryxError::InvalidKinematics)
            }
        }
        impl BaryxSimDriver<$dim, Faults> for Step {
            type Input = ();
            type Effect = ();
            fn step_world(
                &self,
                step: &mut BaryxStep<'_, $dim, Faults>,
                _: BeforeFrame,
                _: f32,
                _: &[()],
                _: &mut StepContext<'_, ()>,
            ) -> Result<(), BaryxError> {
                step.extra_mut().value = 23;
                Err(BaryxError::InvalidKinematics)
            }
        }
        fn faulty_host() -> $host<Step, Faults> {
            $host::with_extra($world::new(), Step, Faults::default(), 1. / 60.)
        }
        #[test]
        fn warm_capture_reuses_storage_and_errors_evict_partial_snapshots() {
            let mut h = faulty_host();
            let mut slot = None;
            h.capture(&mut slot).unwrap();
            let old = slot.as_ref().unwrap().extra().unwrap().as_ptr();
            h.extra_mut().value = 7;
            h.as_backend_ref().capture(&mut slot).unwrap();
            let snapshot = slot.as_ref().unwrap();
            let bytes = snapshot.extra().unwrap();
            assert_eq!(bytes.as_ptr(), old);
            assert_eq!(bytes, &[7]);
            h.extra_mut().fail_restore = true;
            assert_eq!(h.restore(snapshot), Err(BaryxError::InvalidExtraSnapshot));
            h.extra_mut().value = 9;
            h.extra_mut().fail_capture = true;
            for _ in 0..2 {
                assert_eq!(h.capture(&mut slot), Err(BaryxError::SectionTooLarge));
                assert!(slot.is_none());
            }
        }
        #[test]
        fn failed_extra_shift_restores_world_gameplay_and_origin() {
            let mut h = faulty_host();
            let body = h
                .create_replicated_body(key(), $desc::dynamic_at($vec::Y))
                .unwrap();
            let initial = (
                h.world().body_transform(body),
                *h.origin(),
                h.origin().epoch(),
                h.extra().value,
                h.state_digest().unwrap(),
            );
            h.extra_mut().fail_capture = true;
            assert_eq!(h.shift_origin($vec::X), Err(BaryxError::SectionTooLarge));
            assert_eq!(h.extra().restores, 0);
            h.extra_mut().fail_capture = false;
            assert_eq!(h.shift_origin($vec::X), Err(BaryxError::OriginShiftFailed));
            assert_eq!(h.extra().restores, 1);
            assert_eq!(
                initial,
                (
                    h.world().body_transform(body),
                    *h.origin(),
                    h.origin().epoch(),
                    h.extra().value,
                    h.state_digest().unwrap()
                )
            );
            h.extra_mut().fail_restore = true;
            assert_eq!(
                h.shift_origin($vec::X),
                Err(BaryxError::RollbackRescueFailed)
            );
            assert_eq!(h.world().body_transform(body), initial.0);
            assert_eq!(*h.origin(), initial.1);
        }
        #[test]
        fn extra_rescue_failure_reaches_session() {
            use reelback_core::{
                AbortDisposition, DeterministicSession, NoopTelemetrySink,
                RepeatLastInputPredictor, RollbackConfig,
            };
            let mut h = faulty_host();
            let mut session =
                DeterministicSession::new(RollbackConfig::new(1, 0, 4, 0), ()).unwrap();
            session.initialize(&mut h, 7).unwrap();
            session.submit_local_input(()).unwrap();
            h.extra_mut().fail_restore = true;
            let abort = session
                .execute_advance(&mut h, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
                .unwrap_err();
            assert!(matches!(
                abort.disposition,
                AbortDisposition::WorldMutated { .. }
            ));
            assert!(abort.rescue_failure.is_some());
            assert_eq!(h.extra().restores, 1);
        }
        #[test]
        fn baryx_host_external_observer_hooks_and_automatic_stage_composition() {
            use reelback_core::{
                CheckpointDelayPolicy, DeterministicSession, RepeatLastInputPredictor,
                RollbackConfig, TelemetryEvent, TelemetrySink,
            };

            #[derive(Debug, Clone, PartialEq, Eq)]
            enum HookLog {
                Begin(RollbackTransaction),
                Committed(RollbackCommit),
                Aborted(RollbackTransaction, AbortDisposition),
                Frontier(CompletedTick),
            }

            #[derive(Default)]
            struct ObserverSink(Vec<HookLog>);
            impl TelemetrySink for ObserverSink {
                fn on_event(&mut self, _: TelemetryEvent) {}
                fn on_transaction_begin(&mut self, txn: RollbackTransaction) {
                    self.0.push(HookLog::Begin(txn));
                }
                fn on_transaction_committed(&mut self, commit: RollbackCommit) {
                    self.0.push(HookLog::Committed(commit));
                }
                fn on_transaction_aborted(
                    &mut self,
                    txn: RollbackTransaction,
                    disposition: AbortDisposition,
                ) {
                    self.0.push(HookLog::Aborted(txn, disposition));
                }
                fn on_frontier_committed(&mut self, committed: CompletedTick) {
                    self.0.push(HookLog::Frontier(committed));
                }
            }

            #[derive(Default)]
            struct PureExtra {
                counter: u8,
                fail_step_at: Option<u64>,
            }
            impl RollbackState for PureExtra {
                type Snapshot = u8;
                fn capture_into(&self, slot: &mut Option<u8>) -> Result<(), BaryxError> {
                    *slot = Some(self.counter);
                    Ok(())
                }
                fn restore(&mut self, snapshot: &u8) -> Result<(), BaryxError> {
                    self.counter = *snapshot;
                    Ok(())
                }
                fn digest(&self) -> [u8; 32] {
                    [self.counter; 32]
                }
            }
            impl PortableState<$dim> for PureExtra {
                fn encode_portable(&self, _: &$world, out: &mut Vec<u8>) -> Result<(), BaryxError> {
                    out.push(self.counter);
                    Ok(())
                }
                fn decode_portable(&mut self, _: &$world, bytes: &[u8]) -> Result<(), BaryxError> {
                    let &[v] = bytes else {
                        return Err(BaryxError::MalformedCheckpointFrame);
                    };
                    self.counter = v;
                    Ok(())
                }
            }

            struct PureDriver;
            impl BaryxSimDriver<$dim, PureExtra> for PureDriver {
                type Input = u8;
                type Effect = ();
                fn step_world(
                    &self,
                    step: &mut BaryxStep<'_, $dim, PureExtra>,
                    frame: BeforeFrame,
                    dt: f32,
                    inputs: &[u8],
                    ctx: &mut StepContext<'_, ()>,
                ) -> Result<(), BaryxError> {
                    let (world, extra) = step.parts_mut();
                    if extra.fail_step_at == Some(frame.get()) {
                        return Err(BaryxError::InvalidKinematics);
                    }
                    extra.counter = extra
                        .counter
                        .wrapping_add(inputs.iter().copied().sum::<u8>() + 1);
                    // Compose a host gameplay stage (id 10) alongside Baryx's 6 physics stages!
                    ctx.record_stage_digest(10, [extra.counter; 32]);
                    world.$step(dt).map_err(Into::into)
                }
            }

            let mut h =
                $host::with_extra($world::new(), PureDriver, PureExtra::default(), 1. / 60.);
            h.set_determinism_log_enabled(true);
            let mut session =
                DeterministicSession::new(RollbackConfig::new(2, 0, 8, 0), 0u8).unwrap();
            let pred = RepeatLastInputPredictor;
            let mut sink = ObserverSink::default();
            session.initialize(&mut h, 11).unwrap();

            // 1. Live advance (speculative) via owning BaryxHost: external observer receives
            //    hooks AND StepContext automatically captures Baryx + custom gameplay stages!
            session.submit_local_input(1).unwrap();
            session.execute_advance(&mut h, &pred, &mut sink).unwrap();
            assert_eq!(
                sink.0,
                vec![
                    HookLog::Begin(RollbackTransaction::LiveAdvance {
                        frame: BeforeFrame(0),
                        pass: reelback_core::SimulationPass::Live,
                    }),
                    HookLog::Committed(RollbackCommit::LiveAdvance {
                        stepped_frame: BeforeFrame(0),
                        pass: reelback_core::SimulationPass::Live,
                        committed: None,
                    }),
                ]
            );
            let stages = session
                .stage_digests_at(CompletedTick(0))
                .expect("BaryxHost must auto-record stages via StepContext");
            assert!(
                stages.len() >= 2,
                "expected Baryx stages + custom gameplay stage 10"
            );
            assert!(
                stages.iter().all(|s| s.step_index == 0),
                "every composed Baryx + gameplay stage must share canonical CompletedTick(0) step_index: {stages:?}"
            );
            assert!(
                stages
                    .iter()
                    .any(|s| s.stage_id == 10 && s.digest == [2; 32]),
                "custom gameplay stage 10 must compose alongside Baryx physics stages"
            );
            // Verify first_divergent_stage works on composed Baryx + gameplay stages for BOTH
            // physics stage divergence and gameplay stage divergence!
            let mut altered_physics = stages.to_vec();
            altered_physics[0].digest[0] ^= 0xFF;
            assert_eq!(
                reelback_core::first_divergent_stage(stages, &altered_physics),
                Some(altered_physics[0].stage_id)
            );
            let mut altered_gameplay = stages.to_vec();
            altered_gameplay.last_mut().unwrap().digest[0] ^= 0xFF;
            assert_eq!(
                reelback_core::first_divergent_stage(stages, &altered_gameplay),
                Some(10)
            );
            sink.0.clear();

            // 2. TemporaryCheckpointExport while live (1) is ahead of confirmed (0) via BaryxBackendRef.
            let mut ckpt = Vec::new();
            let (frame, anchor) = {
                let mut bref = h.as_backend_ref();
                session
                    .export_portable_checkpoint(&mut bref, &mut ckpt, &mut sink)
                    .unwrap()
            };
            assert_eq!(frame, BeforeFrame(0));
            assert_eq!(
                sink.0,
                vec![
                    HookLog::Begin(RollbackTransaction::TemporaryCheckpointExport {
                        target_frame: BeforeFrame(0),
                        return_frame: BeforeFrame(1),
                    }),
                    HookLog::Committed(RollbackCommit::TemporaryCheckpointExport {
                        target_frame: BeforeFrame(0),
                        return_frame: BeforeFrame(1),
                    }),
                ]
            );
            sink.0.clear();

            // 3. Remote misprediction triggers Reconcile + FrontierCommitted via BaryxBackendRef.
            session.receive_remote_input(1, BeforeFrame(0), 5).unwrap();
            {
                let mut bref = h.as_backend_ref();
                session
                    .execute_reconcile(&mut bref, &pred, &mut sink)
                    .unwrap();
            }
            assert_eq!(
                sink.0,
                vec![
                    HookLog::Begin(RollbackTransaction::Reconcile {
                        restore_frame: BeforeFrame(0),
                        end_frame: BeforeFrame(1),
                        has_authoritative_patch: false,
                    }),
                    HookLog::Committed(RollbackCommit::Reconcile {
                        restore_frame: BeforeFrame(0),
                        end_frame: BeforeFrame(1),
                        replayed_steps: 1,
                        has_authoritative_patch: false,
                        committed: Some(CompletedTick(0)),
                    }),
                    HookLog::Frontier(CompletedTick(0)),
                ]
            );
            // Settled stage 10 updated after replay (1 + 5 + 1 = 7)!
            let settled_stages = session
                .settled_log()
                .stage_digests(CompletedTick(0))
                .expect("settled stages must be recorded without *_diagnosed");
            assert!(
                settled_stages.iter().all(|s| s.step_index == 0),
                "settled composed stages must keep canonical step_index == 0"
            );
            assert!(
                settled_stages
                    .iter()
                    .any(|s| s.stage_id == 10 && s.digest == [7; 32])
            );
            sink.0.clear();

            // 4. Aborted live advance fires Begin -> Aborted(RescuedToPrePlan).
            session.submit_local_input(2).unwrap();
            h.extra_mut().fail_step_at = Some(1);
            let abort = session
                .execute_advance(&mut h, &pred, &mut sink)
                .unwrap_err();
            assert_eq!(abort.disposition, AbortDisposition::RescuedToPrePlan);
            assert_eq!(
                sink.0,
                vec![
                    HookLog::Begin(RollbackTransaction::LiveAdvance {
                        frame: BeforeFrame(1),
                        pass: reelback_core::SimulationPass::Live,
                    }),
                    HookLog::Aborted(
                        RollbackTransaction::LiveAdvance {
                            frame: BeforeFrame(1),
                            pass: reelback_core::SimulationPass::Live,
                        },
                        AbortDisposition::RescuedToPrePlan,
                    ),
                ]
            );
            h.extra_mut().fail_step_at = None;
            sink.0.clear();

            // 5. Fresh CheckpointInstall fires Begin -> Committed(CheckpointInstalled).
            session
                .apply_portable_checkpoint(
                    &mut h,
                    &ckpt,
                    None,
                    CheckpointDelayPolicy::SeedWithDefault,
                    &mut sink,
                )
                .unwrap();
            assert!(matches!(
                sink.0.as_slice(),
                [
                    HookLog::Begin(RollbackTransaction::CheckpointInstall),
                    HookLog::Committed(RollbackCommit::CheckpointInstalled {
                        frame: BeforeFrame(0),
                        basis: Some(_),
                        same_timeline: false,
                    }),
                ]
            ));
            let _ = anchor;
        }
        #[test]
        fn context_frame_mismatch_precedes_driver_mutation() {
            let mut h = host();
            for borrowed in [false, true] {
                let mut effects = Default::default();
                let mut ctx = StepContext::new(
                    BeforeFrame(5),
                    reelback_core::SimulationPass::Live,
                    &mut effects,
                );
                let result = if borrowed {
                    h.as_backend_ref().step(BeforeFrame(0), &[], &mut ctx)
                } else {
                    h.step(BeforeFrame(0), &[], &mut ctx)
                };
                assert_eq!(
                    result,
                    Err(BaryxError::StepIndexMismatch {
                        expected: 0,
                        actual: 5
                    })
                );
                assert_eq!(h.extra().0, 0);
                assert_eq!(h.world().step_index(), 0);
            }
        }
        #[test]
        fn inverted_deadbands_reject_the_whole_policy() {
            let mut h = host();
            let original = h.reconcile_thresholds();
            let policy = ReconcilePolicy {
                position_snap_threshold: 0.5,
                rotation_snap_threshold: 0.25,
                ..Default::default()
            };
            for (pos, angle) in [(0.6, 0.), (0., 0.3)] {
                assert_eq!(
                    h.set_reconcile_policy(policy, pos, angle, 2., false),
                    Err(BaryxError::InvalidKinematics)
                );
                assert_eq!(h.reconcile_thresholds(), original);
            }
        }
        #[test]
        fn validate_before_projection_and_classify_before_narrowing() {
            let mut h = host();
            h.create_replicated_body(key(), $desc::dynamic_at($vec::X * 100_000.))
                .unwrap();
            let mut sample = target();
            sample.rotation = [0., 0., 0., 1.];
            sample.position[0] = 100_000.003;
            h.set_reconcile_policy(
                ReconcilePolicy {
                    position_snap_threshold: 0.002,
                    ..Default::default()
                },
                0.,
                0.,
                0.,
                true,
            )
            .unwrap();
            assert_eq!(
                h.reconcile_entity(key(), &sample),
                Ok(NonDestructiveOutcome::RequiresHardRollback)
            );
            for i in 0..4 {
                let mut bad = sample;
                match i {
                    0 => bad.position[2] = f64::NAN,
                    1 => bad.rotation[0] = f32::INFINITY,
                    2 => bad.linear_velocity[2] = f32::NEG_INFINITY,
                    _ => bad.angular_velocity[0] = f32::NAN,
                }
                assert_eq!(
                    h.reconcile_entity(key(), &bad),
                    Err(BaryxError::InvalidKinematics)
                );
            }
        }
        #[test]
        fn stateful_restore_rejects_an_empty_snapshot_before_world_mutation() {
            let mut source = $host::with_extra($world::new(), Step, State::<false>(254), 1. / 60.);
            let mut slot = None;
            source.capture(&mut slot).unwrap();
            let snapshot = slot.as_ref().unwrap();
            assert!(snapshot.extra().is_none());
            let mut h = host();
            h.create_replicated_body(key(), $desc::dynamic_at($vec::ZERO))
                .unwrap();
            let before = h.state_digest().unwrap();
            assert_eq!(h.restore(snapshot), Err(BaryxError::InvalidExtraSnapshot));
            assert_eq!(h.state_digest().unwrap(), before);
        }
        #[test]
        fn stateful_capture_always_refreshes_the_snapshot_and_digest() {
            let mut h = host();
            let mut slot = None;
            let before = h.state_digest().unwrap();
            h.capture(&mut slot).unwrap();
            h.extra_mut().0 = 254;
            assert_ne!(h.state_digest().unwrap(), before);
            h.capture(&mut slot).unwrap();
            assert_eq!(slot.as_ref().unwrap().extra(), Some(&254));
            h.shift_origin($vec::X).unwrap();
            assert_eq!(h.extra().0, 99);
            h.restore(slot.as_ref().unwrap()).unwrap();
            assert_eq!(h.extra().0, 254);
        }
        #[test]
        fn reentry_error_preserves_quarantine_across_both_dimensions() {
            let mut h = host();
            let id = h
                .create_replicated_body(key(), $desc::dynamic_at($vec::ZERO))
                .unwrap();
            h.quarantine_entity(key(), CompletedTick(0)).unwrap();
            h.world_mut().destroy_body(id).unwrap();
            assert_eq!(
                h.reenter_entity(key()),
                Err(BaryxError::Physics(PhysicsError::InvalidHandle))
            );
            assert!(h.quarantine().is_quarantined(key()));
        }
        #[test]
        fn successful_rescue_reports_origin_shift_failure() {
            let mut h = host();
            assert_eq!(
                h.shift_origin($vec::X * 2.),
                Err(BaryxError::OriginShiftFailed)
            );
            assert_eq!(h.extra().0, 0);
        }
        #[test]
        fn reserved_body_capacity_is_enforced_symmetrically_and_aborts_stay_recoverable() {
            let mut h = host();
            h.reserve_capacity_parity(BaryxCapacityParity {
                bodies: 1,
                shapes: 4,
                pairs: 8,
                pages: 2,
            })
            .unwrap();
            let k1 = EntityKey::new(NetworkEntityId::new(10).unwrap(), 0);
            let k2 = EntityKey::new(NetworkEntityId::new(11).unwrap(), 0);
            h.create_replicated_body(k1, $desc::dynamic_at($vec::ZERO))
                .unwrap();
            assert_eq!(
                h.create_replicated_body(k2, $desc::dynamic_at($vec::X)),
                Err(BaryxError::Physics(PhysicsError::CapacityExceeded))
            );
            // Normal transaction abort after failed creation remains recoverable (never RollbackRescueFailed).
            assert_eq!(
                h.shift_origin($vec::X * 2.),
                Err(BaryxError::OriginShiftFailed)
            );
        }
        #[test]
        fn capacity_parity_and_atomic_batch_reclaim_work_symmetrically() {
            let mut h = host();
            let parity = BaryxCapacityParity {
                bodies: 4,
                shapes: 4,
                pairs: 8,
                pages: 2,
            };
            h.reserve_capacity_parity(parity).unwrap();
            let k1 = EntityKey::new(NetworkEntityId::new(10).unwrap(), 0);
            let k2 = EntityKey::new(NetworkEntityId::new(11).unwrap(), 0);
            let b1 = h
                .create_replicated_body(k1, $desc::dynamic_at($vec::ZERO))
                .unwrap();
            let b2 = h
                .create_replicated_body(k2, $desc::dynamic_at($vec::X))
                .unwrap();
            h.quarantine_entity(k1, CompletedTick(1)).unwrap();
            h.quarantine_entity(k2, CompletedTick(1)).unwrap();
            assert!(h.reclaim_quarantined(CompletedTick(1)).unwrap().is_empty());
            let reclaimed = h.reclaim_quarantined(CompletedTick(2)).unwrap();
            assert_eq!(reclaimed.len(), 2);
            assert!(h.world().body_transform(b1).is_none());
            assert!(h.world().body_transform(b2).is_none());
            assert!(h.entities().is_empty());
        }
        #[test]
        fn non_steps_preserve_restored_stage_digests() {
            let mut h = host();
            h.set_determinism_log_enabled(true);
            h.create_replicated_body(key(), $desc::dynamic_at($vec::ZERO))
                .unwrap();
            h.step(
                BeforeFrame(0),
                &[],
                &mut reelback_core::StepContext::new(
                    BeforeFrame(0),
                    reelback_core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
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
            h.set_determinism_log_enabled(true);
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
            h.step(
                BeforeFrame(0),
                &[],
                &mut reelback_core::StepContext::new(
                    BeforeFrame(0),
                    reelback_core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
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
            assert!(h.shift_origin($vec::splat(f32::NAN)).is_err());
            assert_eq!(before, observe(&h));
            assert_eq!(
                h.decode_checkpoint(&bytes),
                Err(BaryxError::MalformedCheckpointFrame)
            );
            assert_eq!(before, observe(&h));
            // Fail after the world has already shifted and exercise its before-image rescue.
            let before = observe(&h);
            assert_eq!(
                h.shift_origin($vec::X * 2.),
                Err(BaryxError::OriginShiftFailed)
            );
            assert_eq!(before, observe(&h));
        }
    };
}
#[cfg(feature = "2d")]
mod dim2 {
    use baryx_2d::{
        BodyDesc2d, Box2d, PhysicsError, ReconcilePolicy, Shape2d, ShapeDesc2d, Vec2, World2d,
    };
    #[test]
    fn quarantine_error_on_engine_quarantined_body_preserves_table() {
        let mut h = host();
        let id = h
            .create_replicated_body(key(), BodyDesc2d::dynamic_at(Vec2::X))
            .unwrap();
        // Engine quarantine makes set_body_enabled fail for a still-live handle.
        h.world_mut().apply_force(id, Vec2::X * f32::MAX).unwrap();
        h.world_mut().step(16.).unwrap();
        assert_eq!(h.world().events().quarantined.first().unwrap().body_id, id);
        assert_eq!(
            h.quarantine_entity(key(), CompletedTick(1)),
            Err(BaryxError::Physics(PhysicsError::InvalidParameter))
        );
        assert!(!h.quarantine().is_quarantined(key()));
    }
    #[cfg(feature = "character")]
    #[test]
    fn character_2d_rotation_deadband_matches_native_snap_threshold_at_1_ulp() {
        use baryx_character::{CharacterSettings2d, CharacterVirtual2d};
        let mut character =
            CharacterVirtual2d::new(CharacterSettings2d::default(), Vec2::ZERO).unwrap();
        let mut h = host();
        let limit = f32::from_bits(0x3dcda3c1);
        h.set_reconcile_policy(
            ReconcilePolicy {
                rotation_snap_threshold: limit,
                ..Default::default()
            },
            0.,
            limit,
            0.,
            true,
        )
        .unwrap();
        let mut sample = target();
        sample.rotation = [
            0.,
            0.,
            f32::from_bits(0x3d4d8da5),
            f32::from_bits(0x3f7fad6d),
        ];
        assert_eq!(
            h.reconcile_character(&mut character, &sample),
            Ok(NonDestructiveOutcome::RequiresHardRollback)
        );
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
        )
        .unwrap();
    }
    contracts!(
        BaryxHost2d,
        Dim2d,
        World2d,
        Vec2,
        BodyDesc2d,
        step,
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
    fn oversized_checkpoint_rolls_back_and_snapshot_restores_original_budget() {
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
        let before = h.state_digest().unwrap();
        assert_eq!(
            h.decode_checkpoint(&bytes),
            Err(BaryxError::Physics(PhysicsError::InvalidParameter))
        );
        assert_eq!(h.state_digest().unwrap(), before);
        h.reserve_capacity_parity(BaryxCapacityParity {
            bodies: 5,
            shapes: 4,
            pairs: 8,
            pages: 2,
        })
        .unwrap();
        h.decode_checkpoint(&bytes).unwrap();
        h.quarantine_entity(key(), CompletedTick(0)).unwrap();
        h.restore(slot.as_ref().unwrap()).unwrap();
        assert_eq!(
            h.decode_checkpoint(&bytes),
            Err(BaryxError::Physics(PhysicsError::InvalidParameter))
        );
        h.quarantine_entity(key(), CompletedTick(0)).unwrap();
        assert!(h.reenter_entity(key()).unwrap());
    }
    #[test]
    fn checkpoint_contact_pairs_respect_receiver_budget_atomically() {
        let mut source = host();
        for (desc, half) in [
            (BodyDesc3d::static_at(Vec3::ZERO), Vec3::new(4., 0.5, 4.)),
            (
                BodyDesc3d::dynamic_at(Vec3::new(-1., 0.9, 0.)),
                Vec3::splat(0.5),
            ),
            (
                BodyDesc3d::dynamic_at(Vec3::new(1., 0.9, 0.)),
                Vec3::splat(0.5),
            ),
        ] {
            let id = source.world_mut().create_body(desc).unwrap();
            source
                .world_mut()
                .attach_shape(
                    id,
                    ShapeDesc3d::new(Shape3d::Box(Box3d::try_new(half).unwrap())),
                )
                .unwrap();
        }
        for cached in [0, 2] {
            if cached != 0 {
                source.world_mut().step(1. / 60.).unwrap();
            }
            let stats = source.world().stats();
            assert_eq!(
                (stats.awake_dynamic_body_count, stats.contact_pair_count),
                (2, cached)
            );
            let mut bytes = Vec::new();
            let tick = source.encode_checkpoint(&mut bytes).unwrap();
            let mut h = one_page_host();
            let parity = BaryxCapacityParity {
                bodies: 4,
                shapes: 4,
                pairs: 1,
                pages: 2,
            };
            h.reserve_capacity_parity(parity).unwrap();
            let before = h.state_digest().unwrap();
            assert_eq!(
                h.decode_checkpoint(&bytes),
                Err(BaryxError::Physics(PhysicsError::CapacityExceeded))
            );
            assert_eq!(h.state_digest().unwrap(), before);
            h.reserve_capacity_parity(BaryxCapacityParity { pairs: 2, ..parity })
                .unwrap();
            assert_eq!(h.decode_checkpoint(&bytes), Ok(tick));
            assert_eq!(h.world().stats().contact_pair_count, cached);
        }
    }

    #[test]
    fn checkpoint_kinematic_boxes_overlapping_static_box_consume_pair_budget() {
        let mut source = host();
        let world = source.world_mut();
        let floor = world
            .create_body(BodyDesc3d::static_at(Vec3::ZERO))
            .unwrap();
        world
            .attach_shape(
                floor,
                ShapeDesc3d::new(Shape3d::Box(
                    Box3d::try_new(Vec3::new(4., 0.5, 4.)).unwrap(),
                )),
            )
            .unwrap();
        for x in [-1.5, 1.5] {
            let id = world
                .create_body(BodyDesc3d::kinematic_at(Vec3::new(x, 0.2, 0.)))
                .unwrap();
            world
                .attach_shape(
                    id,
                    ShapeDesc3d::new(Shape3d::Box(Box3d::try_new(Vec3::splat(0.5)).unwrap())),
                )
                .unwrap();
        }
        let mut bytes = Vec::new();
        let tick = source.encode_checkpoint(&mut bytes).unwrap();

        let mut h = host();
        let tight = BaryxCapacityParity {
            bodies: 4,
            shapes: 4,
            pairs: 1,
            pages: 2,
        };
        h.reserve_capacity_parity(tight).unwrap();
        let before = h.state_digest().unwrap();
        assert_eq!(
            h.decode_checkpoint(&bytes),
            Err(BaryxError::Physics(PhysicsError::CapacityExceeded))
        );
        assert_eq!(h.state_digest().unwrap(), before);

        h.reserve_capacity_parity(BaryxCapacityParity { pairs: 2, ..tight })
            .unwrap();
        assert_eq!(h.decode_checkpoint(&bytes), Ok(tick));
        h.world_mut().step(1. / 60.).unwrap();
    }

    #[test]
    fn checkpoint_kinematic_boxes_do_not_spend_pairs_on_a_solid_plane() {
        let mut source = host();
        let world = source.world_mut();
        let ground = world
            .create_body(BodyDesc3d::static_at(Vec3::ZERO))
            .unwrap();
        let plane = baryx_3d::HalfSpace3d::try_new(Vec3::Y, 0.).unwrap();
        world
            .attach_shape(ground, ShapeDesc3d::new(Shape3d::HalfSpace(plane)))
            .unwrap();
        for x in [-1., 1.] {
            let id = world
                .create_body(BodyDesc3d::kinematic_at(Vec3::X * x))
                .unwrap();
            let shape = Shape3d::Box(Box3d::try_new(Vec3::splat(0.5)).unwrap());
            world.attach_shape(id, ShapeDesc3d::new(shape)).unwrap();
        }
        let mut bytes = Vec::new();
        let tick = source.encode_checkpoint(&mut bytes).unwrap();
        let mut h = host();
        h.reserve_capacity_parity(BaryxCapacityParity {
            bodies: 4,
            shapes: 4,
            pairs: 1,
            pages: 2,
        })
        .unwrap();
        assert_eq!(h.decode_checkpoint(&bytes), Ok(tick));
        h.world_mut().step(1. / 60.).unwrap();
        assert_eq!(h.world().stats().contact_pair_count, 0);
    }

    #[test]
    fn checkpoint_counts_each_awake_pair_once() {
        let mut source = host();
        for x in [0., 0.9, 4.] {
            let id = source
                .world_mut()
                .create_body(BodyDesc3d::dynamic_at(Vec3::X * x))
                .unwrap();
            let shape = Shape3d::Box(Box3d::try_new(Vec3::splat(0.5)).unwrap());
            source
                .world_mut()
                .attach_shape(id, ShapeDesc3d::new(shape))
                .unwrap();
        }
        let mut bytes = Vec::new();
        let tick = source.encode_checkpoint(&mut bytes).unwrap();
        let mut h = one_page_host();
        h.reserve_capacity_parity(BaryxCapacityParity {
            bodies: 4,
            shapes: 4,
            pairs: 1,
            pages: 2,
        })
        .unwrap();
        assert_eq!(h.decode_checkpoint(&bytes), Ok(tick));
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
    fn large_finite_quaternion_is_normalized_before_narrowing() {
        let mut h = one_page_host();
        let mut correction = target();
        correction.rotation = [0., 0., 1e19, 1e20];
        h.set_reconcile_policy(
            ReconcilePolicy {
                rotation_snap_threshold: 0.3,
                ..Default::default()
            },
            0.,
            0.,
            0.,
            true,
        )
        .unwrap();
        assert!(matches!(
            h.reconcile_entity(key(), &correction).unwrap(),
            NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
        ));
        let q = h
            .world()
            .body_transform(h.body_id(key()).unwrap())
            .unwrap()
            .q;
        assert!((q.z - 0.09950372).abs() < 1e-6 && (q.w - 0.9950372).abs() < 1e-6);
    }

    #[cfg(feature = "character")]
    #[test]
    fn character_restores_when_position_narrowing_crosses_the_snap_boundary() {
        use baryx_character::{CharacterSettings3d, CharacterVirtual3d};
        let mut character =
            CharacterVirtual3d::new(CharacterSettings3d::default(), Vec3::X * 100_000.).unwrap();
        let mut h = host();
        h.set_reconcile_policy(
            ReconcilePolicy {
                position_snap_threshold: 0.006,
                ..Default::default()
            },
            0.,
            0.,
            0.,
            true,
        )
        .unwrap();
        let mut sample = target();
        sample.rotation = [0., 0., 0., 1.];
        sample.position[0] = 100_000.005;
        let mut before = Vec::new();
        character.encode_binary_state(&mut before);
        assert_eq!(
            h.reconcile_character(&mut character, &sample),
            Ok(NonDestructiveOutcome::RequiresHardRollback)
        );
        let mut after = Vec::new();
        character.encode_binary_state(&mut after);
        assert_eq!(after, before);
        // Standalone helper respects OverThresholdAction::RejectWithoutMutation natively too.
        let reject_policy = ReconcilePolicy {
            position_snap_threshold: 0.006,
            on_exceed_threshold: baryx_3d::OverThresholdAction::RejectWithoutMutation,
            ..Default::default()
        };
        assert_eq!(
            reconcile_character_3d(
                &mut character,
                Vec3::new(sample.position[0] as f32, 0., 0.),
                Vec3::ZERO,
                reject_policy,
            ),
            Ok(NonDestructiveOutcome::RequiresHardRollback)
        );
        character.encode_binary_state(&mut after);
        assert_eq!(after, before);
    }

    #[cfg(feature = "character")]
    #[test]
    fn character_uses_target_inverse_at_inclusive_rotation_threshold() {
        use baryx_3d::Quat;
        use baryx_character::{CharacterSettings3d, CharacterVirtual3d};
        let mut character =
            CharacterVirtual3d::new(CharacterSettings3d::default(), Vec3::ZERO).unwrap();
        let current = Quat::from_xyzw(0.5, 0.5, 0.5, 0.5);
        character.set_rotation(current).unwrap();
        let mut sample = target();
        sample.rotation = [0x3f033dbb, 0x3f08393e, 0x3ef8e0bc, 0x3eeee9b5].map(f32::from_bits);
        let [x, y, z, w] = sample.rotation;
        let q = Quat::from_xyzw(x, y, z, w).normalize();
        let r = q.normalize().canonical_hemisphere().inv_mul(current);
        let angle = 2. * verim::math::atan2(Vec3::new(r.x, r.y, r.z).length(), r.w.abs());
        let mut h = host();
        h.set_reconcile_policy(
            ReconcilePolicy {
                rotation_snap_threshold: angle,
                ..Default::default()
            },
            0.,
            0.,
            0.,
            true,
        )
        .unwrap();
        assert!(matches!(
            h.reconcile_character(&mut character, &sample),
            Ok(NonDestructiveOutcome::ReconciledPreservingWarmStart { .. })
        ));
        assert_eq!(character.rotation(), q.normalize().canonical_hemisphere());
    }

    #[cfg(feature = "character")]
    #[test]
    fn character_3d_rotation_deadband_matches_native_snap_threshold_at_1_ulp() {
        use baryx_3d::Quat;
        use baryx_character::{CharacterSettings3d, CharacterVirtual3d};
        let mut character =
            CharacterVirtual3d::new(CharacterSettings3d::default(), Vec3::ZERO).unwrap();
        character
            .set_rotation(Quat::from_xyzw(0.5, 0.5, 0.5, 0.5))
            .unwrap();
        let mut h = host();
        let limit = f32::from_bits(0x3dccce5d);
        h.set_reconcile_policy(
            ReconcilePolicy {
                rotation_snap_threshold: limit,
                ..Default::default()
            },
            0.,
            limit,
            0.,
            true,
        )
        .unwrap();
        let mut sample = target();
        sample.rotation = [0x3f033e26, 0x3f08393e, 0x3ef8e0bc, 0x3eeee9b5].map(f32::from_bits);
        assert_eq!(
            h.reconcile_character(&mut character, &sample),
            Ok(NonDestructiveOutcome::RequiresHardRollback)
        );
    }

    #[cfg(feature = "vehicle")]
    #[test]
    fn wheel_only_corrections_bypass_chassis_deadband_and_reject_bad_samples() {
        use baryx_vehicle::WheelCorrection3d;
        let (mut h, mut vehicle) = registered_vehicle();
        let pose = h.world().body_transform(vehicle.chassis()).unwrap();
        let target = chassis_target(pose, Vec3::ZERO);
        let mut wheels = [0, 1].map(|i| {
            let w = vehicle.wheel_state(h.world(), i).unwrap();
            WheelCorrection3d {
                spin_angle: w.spin_angle,
                angular_velocity: w.angular_velocity,
                compression: w.compression,
            }
        });
        for i in 0..3 {
            match i {
                0 => wheels[1].spin_angle += 0.25,
                1 => wheels[1].angular_velocity += 2.,
                _ => wheels[1].compression = 0.1,
            }
            assert!(matches!(
                h.reconcile_vehicle(&mut vehicle, &target, &wheels),
                Ok(NonDestructiveOutcome::ReconciledPreservingWarmStart { .. })
            ));
            let w = vehicle.wheel_state(h.world(), 1).unwrap();
            assert_eq!(
                (w.spin_angle, w.angular_velocity, w.compression),
                (
                    wheels[1].spin_angle,
                    wheels[1].angular_velocity,
                    wheels[1].compression
                )
            );
            assert_eq!(
                h.reconcile_vehicle(&mut vehicle, &target, &wheels),
                Ok(NonDestructiveOutcome::SkippedNoOp)
            );
        }
        let before = h.state_digest().unwrap();
        let states = [0, 1].map(|i| vehicle.wheel_state(h.world(), i).unwrap());
        assert!(
            h.reconcile_vehicle(&mut vehicle, &target, &wheels[..1])
                .is_err()
        );
        for i in 0..4 {
            let mut bad = wheels;
            bad[0].spin_angle += 1.;
            match i {
                0 => bad[1].spin_angle = f32::NAN,
                1 => bad[1].angular_velocity = f32::INFINITY,
                2 => bad[1].compression = f32::NAN,
                _ => bad[1].compression = -1.,
            }
            assert!(h.reconcile_vehicle(&mut vehicle, &target, &bad).is_err());
            assert_eq!(h.state_digest().unwrap(), before);
            assert_eq!(
                [0, 1].map(|i| vehicle.wheel_state(h.world(), i).unwrap()),
                states
            );
        }
    }
    #[cfg(feature = "vehicle")]
    fn chassis_target(pose: baryx_3d::BodyPose3d<Vec3>, linear: Vec3) -> ReconcileKinematics {
        ReconcileKinematics {
            position: [pose.p.x.into(), pose.p.y.into(), pose.p.z.into()],
            rotation: [pose.q.x, pose.q.y, pose.q.z, pose.q.w],
            linear_velocity: [linear.x, linear.y, linear.z],
            ..target()
        }
    }
    #[cfg(feature = "vehicle")]
    fn registered_vehicle() -> (BaryxHost3d<Step, State>, baryx_vehicle::VehicleController3d) {
        use baryx_vehicle::{VehicleController3d, VehicleDesc3d, WheelDesc3d};
        let mut h = one_page_host();
        let id = h.body_id(key()).unwrap();
        let shape = Shape3d::Box(Box3d::try_new(Vec3::new(0.8, 0.2, 1.5)).unwrap());
        h.world_mut()
            .attach_shape(id, ShapeDesc3d::new(shape))
            .unwrap();
        let axle = [-0.8, 0.8].map(|x| WheelDesc3d::new(Vec3::X * x));
        let vehicle =
            VehicleController3d::register(h.world_mut(), 1, id, VehicleDesc3d::new(axle.into()))
                .unwrap();
        (h, vehicle)
    }
    #[cfg(feature = "vehicle")]
    #[test]
    fn vehicle_reconcile_with_tolerance_and_atomic_sleep() {
        use baryx_vehicle::{WheelCorrection3d, WheelReconcileTolerance};
        let (mut h, mut vehicle) = registered_vehicle();
        let pose = h.world().body_transform(vehicle.chassis()).unwrap();
        let target = chassis_target(pose, Vec3::ZERO);
        let base_wheels = [0, 1].map(|i| {
            let w = vehicle.wheel_state(h.world(), i).unwrap();
            WheelCorrection3d {
                spin_angle: w.spin_angle,
                angular_velocity: w.angular_velocity,
                compression: w.compression,
            }
        });
        let tol = WheelReconcileTolerance {
            spin_angle: 0.05,
            angular_velocity: 0.25,
            compression: 0.02,
        };
        // Small wrapped spin/omega/compression jitter within tolerance skips with zero mutation.
        let mut within = base_wheels;
        within[0].spin_angle = core::f32::consts::TAU - 0.02;
        within[0].angular_velocity = 0.2;
        within[0].compression = 0.015;
        let before = h.state_digest().unwrap();
        assert_eq!(
            h.reconcile_vehicle_with_tolerance(&mut vehicle, &target, &within, tol),
            Ok(NonDestructiveOutcome::SkippedNoOp)
        );
        assert_eq!(h.state_digest().unwrap(), before);

        // Delta beyond wheel tolerance applies cleanly.
        let mut beyond = base_wheels;
        beyond[1].compression = 0.08;
        assert!(matches!(
            h.reconcile_vehicle_with_tolerance(&mut vehicle, &target, &beyond, tol),
            Ok(NonDestructiveOutcome::ReconciledPreservingWarmStart { .. })
        ));
        assert!((vehicle.wheel_state(h.world(), 1).unwrap().compression - 0.08).abs() < 1e-6);

        // Invalid negative or over-max compression is NEVER skipped even when tolerance is generous.
        let mut bad = base_wheels;
        bad[0].compression = -0.01;
        assert!(
            h.reconcile_vehicle_with_tolerance(&mut vehicle, &target, &bad, tol)
                .is_err()
        );
        let huge_tol = WheelReconcileTolerance {
            spin_angle: 10.0,
            angular_velocity: 100.0,
            compression: 2_000_000.0,
        };
        let mut over_max = base_wheels;
        over_max[0].compression = 1_000_001.0;
        assert!(
            h.reconcile_vehicle_with_tolerance(&mut vehicle, &target, &over_max, huge_tol)
                .is_err()
        );

        // Authoritative sleep stops wheels & sleeps chassis atomically when wheels are stationary,
        // and rolls back atomically if spinning wheels veto sleep (both awake and already-sleeping).
        let mut sleep_target = target;
        sleep_target.authoritative_sleeping = true;
        let mut spinning = base_wheels;
        spinning[0].angular_velocity = 12.0;
        let pre_veto = h.state_digest().unwrap();
        assert!(
            h.reconcile_vehicle_with_tolerance(
                &mut vehicle,
                &sleep_target,
                &spinning,
                WheelReconcileTolerance::ZERO,
            )
            .is_err()
        );
        assert_eq!(h.state_digest().unwrap(), pre_veto);
        assert_eq!(h.world().is_body_awake(vehicle.chassis()), Some(true));

        assert_eq!(
            h.reconcile_vehicle_with_tolerance(
                &mut vehicle,
                &sleep_target,
                &base_wheels,
                WheelReconcileTolerance::ZERO,
            ),
            Ok(NonDestructiveOutcome::ReconciledPreservingWarmStart { woke_body: false })
        );
        assert_eq!(h.world().is_body_awake(vehicle.chassis()), Some(false));

        // Even when the chassis is ALREADY sleeping, spinning wheels cannot bypass sleep veto!
        let asleep_digest = h.state_digest().unwrap();
        assert!(
            h.reconcile_vehicle_with_tolerance(
                &mut vehicle,
                &sleep_target,
                &spinning,
                WheelReconcileTolerance::ZERO,
            )
            .is_err()
        );
        assert_eq!(h.state_digest().unwrap(), asleep_digest);
        assert_eq!(h.world().is_body_awake(vehicle.chassis()), Some(false));
        assert_eq!(
            vehicle.wheel_state(h.world(), 0).unwrap().angular_velocity,
            0.0
        );
    }

    #[cfg(feature = "vehicle")]
    #[test]
    fn vehicle_skips_disabled_quarantined_and_static_chassis_without_mutation() {
        let (mut h, mut vehicle) = registered_vehicle();
        let id = vehicle.chassis();
        let mut pose = h.world().body_transform(id).unwrap();
        pose.p.x += 0.2;
        let wheels = [baryx_vehicle::WheelCorrection3d {
            spin_angle: 1.,
            angular_velocity: 3.,
            compression: 0.1,
        }; 2];
        let mut assert_skipped = |h: &mut BaryxHost3d<Step, State>| {
            let before = h.state_digest().unwrap();
            assert_eq!(
                h.reconcile_vehicle(&mut vehicle, &chassis_target(pose, Vec3::X), &wheels),
                Ok(NonDestructiveOutcome::SkippedDisabledOrStatic)
            );
            assert_eq!(h.state_digest().unwrap(), before);
        };
        h.world_mut().set_body_enabled(id, false).unwrap();
        assert_skipped(&mut h);
        h.world_mut().set_body_enabled(id, true).unwrap();
        h.quarantine_entity(key(), CompletedTick(0)).unwrap();
        assert_skipped(&mut h);
        // Even a direct world edit cannot bypass the host's quarantine.
        h.world_mut().set_body_enabled(id, true).unwrap();
        assert_skipped(&mut h);
        h.world_mut().set_body_enabled(id, false).unwrap();
        h.reenter_entity(key()).unwrap();
        h.world_mut()
            .set_body_type(id, baryx_3d::BodyType::Static)
            .unwrap();
        assert_skipped(&mut h);
    }
    #[cfg(feature = "vehicle")]
    #[test]
    fn vehicle_teleport_escalation_restores_chassis_and_wheels() {
        let (mut h, mut vehicle) = registered_vehicle();
        h.set_reconcile_policy(
            ReconcilePolicy {
                position_snap_threshold: 0.1,
                ..Default::default()
            },
            0.,
            0.,
            0.,
            true,
        )
        .unwrap();
        let mut pose = h.world().body_transform(vehicle.chassis()).unwrap();
        pose.p.x += 0.2;
        let wheels = [baryx_vehicle::WheelCorrection3d {
            spin_angle: 1.,
            angular_velocity: 3.,
            compression: 0.1,
        }; 2];
        let before = h
            .world()
            .state_digest(baryx_3d::DigestMode::ExactInternal)
            .unwrap();
        let samples = [0, 1].map(|i| vehicle.wheel_state(h.world(), i).unwrap());
        assert_eq!(
            h.reconcile_vehicle(&mut vehicle, &chassis_target(pose, Vec3::X), &wheels),
            Ok(NonDestructiveOutcome::RequiresHardRollback)
        );
        assert_eq!(
            h.world()
                .state_digest(baryx_3d::DigestMode::ExactInternal)
                .unwrap(),
            before
        );
        assert_eq!(
            [0, 1].map(|i| vehicle.wheel_state(h.world(), i).unwrap()),
            samples
        );
    }
    #[cfg(feature = "vehicle")]
    #[test]
    fn single_page_survives_vehicle_corrections() {
        let (mut h, mut vehicle) = registered_vehicle();
        let id = vehicle.chassis();
        let wheels = [baryx_vehicle::WheelCorrection3d {
            spin_angle: 0.,
            angular_velocity: 0.,
            compression: 0.,
        }; 2];
        for i in 0..20 {
            let mut pose = h.world().body_transform(id).unwrap();
            pose.p.x = if i % 2 == 0 { 0.1 } else { 0. };
            assert!(matches!(
                h.reconcile_vehicle(&mut vehicle, &chassis_target(pose, Vec3::ZERO), &wheels)
                    .unwrap(),
                NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
            ));
        }
    }
    #[cfg(feature = "vehicle")]
    #[test]
    fn vehicle_checkpoint_rebind_failure_rolls_back_atomically() {
        use baryx_vehicle::{
            VehicleCallbacks3d, VehicleCodec3d, VehicleController3d, VehicleDesc3d, VehicleInput,
            WheelDesc3d,
        };
        struct VehicleExtra {
            vehicle: VehicleController3d,
            fail_ordinal_override: Option<u64>,
        }
        impl RollbackState for VehicleExtra {
            type Snapshot = ();
            fn capture_into(&self, slot: &mut Option<()>) -> Result<(), BaryxError> {
                *slot = Some(());
                Ok(())
            }
            fn restore(&mut self, _: &()) -> Result<(), BaryxError> {
                Ok(())
            }
            fn digest(&self) -> [u8; 32] {
                [0; 32]
            }
        }
        impl PortableState<Dim3d> for VehicleExtra {
            fn encode_portable(
                &self,
                _world: &World3d,
                out: &mut Vec<u8>,
            ) -> Result<(), BaryxError> {
                let ord = self
                    .fail_ordinal_override
                    .unwrap_or_else(|| self.vehicle.constraint_id().raw());
                out.extend_from_slice(&ord.to_le_bytes());
                Ok(())
            }
            fn decode_portable(&mut self, world: &World3d, bytes: &[u8]) -> Result<(), BaryxError> {
                let ord = u64::from_le_bytes(
                    bytes
                        .try_into()
                        .map_err(|_| BaryxError::MalformedCheckpointFrame)?,
                );
                let id = world
                    .constraint_handle(ord)
                    .ok_or(BaryxError::MalformedCheckpointFrame)?;
                self.vehicle =
                    VehicleController3d::rebind(world, id, VehicleCallbacks3d::default())?;
                Ok(())
            }
        }
        struct VehicleDriver;
        impl BaryxSimDriver<Dim3d, VehicleExtra> for VehicleDriver {
            type Input = ();
            type Effect = ();
            fn step_world(
                &self,
                step: &mut BaryxStep<'_, Dim3d, VehicleExtra>,
                _: BeforeFrame,
                dt: f32,
                _: &[()],
                _: &mut StepContext<'_, ()>,
            ) -> Result<(), BaryxError> {
                let (world, extra) = step.parts_mut();
                extra
                    .vehicle
                    .prepare_step(world, dt, VehicleInput::default())?;
                world.step(dt)?;
                Ok(())
            }
            fn register_custom_constraints(
                &self,
                _: &VehicleExtra,
                registry: &mut baryx_3d::CustomConstraintRegistry3d,
            ) -> Result<(), PhysicsError> {
                registry.register(VehicleCodec3d::<Vec3>::default())
            }
        }
        let make_host = |fail_ordinal_override: Option<u64>| {
            let mut world = World3d::new();
            let mut desc = BodyDesc3d::dynamic_at(Vec3::new(0., 1., 0.));
            desc.user_data = key().network_id.get();
            let chassis = world.create_body(desc).unwrap();
            let shape = Shape3d::Box(Box3d::try_new(Vec3::new(0.8, 0.2, 1.5)).unwrap());
            world
                .attach_shape(chassis, ShapeDesc3d::new(shape))
                .unwrap();
            let axle = [-0.8, 0.8].map(|x| WheelDesc3d::new(Vec3::X * x));
            let vehicle = VehicleController3d::register(
                &mut world,
                1,
                chassis,
                VehicleDesc3d::new(axle.into()),
            )
            .unwrap();
            let mut h = BaryxHost3d::with_extra(
                world,
                VehicleDriver,
                VehicleExtra {
                    vehicle,
                    fail_ordinal_override,
                },
                1. / 60.,
            );
            h.bind_existing_body(key(), chassis).unwrap();
            h
        };
        let bad_src = make_host(Some(999_999));
        let mut bad_bytes = Vec::new();
        bad_src.encode_checkpoint(&mut bad_bytes).unwrap();
        let mut dst = make_host(None);
        let before_digest = dst.state_digest().unwrap();
        assert_eq!(
            dst.decode_checkpoint(&bad_bytes),
            Err(BaryxError::MalformedCheckpointFrame)
        );
        assert_eq!(dst.state_digest().unwrap(), before_digest);
        // Existing vehicle handle must remain live and steppable after atomic rollback.
        dst.step(
            BeforeFrame(0),
            &[],
            &mut reelback_core::StepContext::new(
                BeforeFrame(0),
                reelback_core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
    }
    #[test]
    fn checkpoint_keeps_the_receivers_single_page_budget() {
        let mut h = one_page_host();
        let mut source = host();
        source
            .create_replicated_body(key(), BodyDesc3d::dynamic_at(Vec3::ZERO))
            .unwrap();
        let mut bytes = Vec::new();
        source.encode_checkpoint(&mut bytes).unwrap();
        h.decode_checkpoint(&bytes).unwrap();
        exercise_corrections(&mut h);
        for _ in 1..4 {
            h.world_mut()
                .create_body(BodyDesc3d::dynamic_at(Vec3::ZERO))
                .unwrap();
        }
        assert!(
            h.world_mut()
                .create_body(BodyDesc3d::dynamic_at(Vec3::ZERO))
                .is_err()
        );
    }
    #[test]
    fn single_page_survives_repeated_mutating_reconciliation() {
        exercise_corrections(&mut one_page_host());
    }
    fn exercise_corrections(h: &mut BaryxHost3d<Step, State>) {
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
        BodyDesc3d, Box3d, PhysicsError, ReconcilePolicy, Shape3d, ShapeDesc3d, Vec3, World3d,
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
        Dim3d,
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
