use super::*;
use core::num::NonZeroU32;
use reelback_core::ScopeId;
use std::collections::VecDeque;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HookEvent {
    Begin(RollbackTransaction),
    Committed(RollbackCommit),
    Aborted(RollbackTransaction, AbortDisposition),
    Frontier(CompletedTick),
}

#[derive(Default)]
struct HookSink {
    hooks: Vec<HookEvent>,
    telemetry: Vec<TelemetryEvent>,
}

impl TelemetrySink for HookSink {
    fn on_event(&mut self, event: TelemetryEvent) {
        self.telemetry.push(event);
    }

    fn on_transaction_begin(&mut self, txn: RollbackTransaction) {
        self.hooks.push(HookEvent::Begin(txn));
    }

    fn on_transaction_committed(&mut self, commit: RollbackCommit) {
        self.hooks.push(HookEvent::Committed(commit));
    }

    fn on_transaction_aborted(&mut self, txn: RollbackTransaction, disposition: AbortDisposition) {
        self.hooks.push(HookEvent::Aborted(txn, disposition));
    }

    fn on_frontier_committed(&mut self, committed: CompletedTick) {
        self.hooks.push(HookEvent::Frontier(committed));
    }
}

#[derive(Clone, Default)]
struct HookedBackend {
    frame: u64,
    sum: u64,
    fail_on_step: Option<u64>,
    fail_capture: bool,
    fail_restore: bool,
    fail_decode: bool,
    stages: Vec<StageDigestEntry>,
    stage_fault: Option<(u64, u8)>,
    wants_stages_observations: Vec<(BeforeFrame, bool)>,
}

impl HookedBackend {
    fn make_stages(
        &self,
        completed_tick: u64,
        pre_fault_sum: u64,
        post_fault_sum: u64,
    ) -> Vec<StageDigestEntry> {
        let fault_stage = self
            .stage_fault
            .and_then(|(t, s)| (t == completed_tick).then_some(s));
        (0..4u8)
            .map(|stage_id| {
                let mut h = blake3::Hasher::new();
                h.update(&completed_tick.to_le_bytes());
                let active_sum = match fault_stage {
                    Some(fs) if stage_id < fs => pre_fault_sum,
                    _ => post_fault_sum,
                };
                h.update(&active_sum.to_le_bytes());
                h.update(&[stage_id]);
                if fault_stage == Some(stage_id) {
                    h.update(b"FAULT");
                }
                StageDigestEntry {
                    step_index: completed_tick,
                    stage_id,
                    digest: *h.finalize().as_bytes(),
                }
            })
            .collect()
    }
}

impl RollbackBackend for HookedBackend {
    type Snapshot = (u64, u64, Vec<StageDigestEntry>);
    type Effect = SimulationPass;
    type Input = u32;
    type Error = &'static str;

    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(BeforeFrame(self.frame))
    }

    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        if self.fail_capture {
            return Err("capture");
        }
        *slot = Some((self.frame, self.sum, self.stages.clone()));
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        if self.fail_restore {
            return Err("restore");
        }
        self.frame = snapshot.0;
        self.sum = snapshot.1;
        self.stages = snapshot.2.clone();
        Ok(())
    }

    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[u32],
        ctx: &mut StepContext<'_, SimulationPass>,
    ) -> Result<(), Self::Error> {
        assert_eq!(frame.0, self.frame);
        ctx.emit(
            EntityKey::new(NetworkEntityId::new(1).unwrap(), 0),
            0,
            ctx.pass(),
        );
        self.frame += 1;
        let pre_fault_sum = self
            .sum
            .wrapping_add(inputs.iter().copied().map(u64::from).sum::<u64>() + 1);
        let post_fault_sum = if self.stage_fault.is_some_and(|(t, _)| t == frame.0) {
            pre_fault_sum ^ 0x55AA_1234
        } else {
            pre_fault_sum
        };
        self.sum = post_fault_sum;
        self.stages = self.make_stages(frame.0, pre_fault_sum, post_fault_sum);
        self.wants_stages_observations
            .push((frame, ctx.wants_stage_digests()));
        ctx.record_stage_entries(&self.stages);
        if self.fail_on_step == Some(frame.0) {
            Err("step")
        } else {
            Ok(())
        }
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        let mut h = blake3::Hasher::new();
        h.update(&self.frame.to_le_bytes());
        h.update(&self.sum.to_le_bytes());
        Ok(*h.finalize().as_bytes())
    }
}

impl PortableCheckpoint for HookedBackend {
    type Error = &'static str;

    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        out.extend_from_slice(&self.frame.to_le_bytes());
        out.extend_from_slice(&self.sum.to_le_bytes());
        Ok(BeforeFrame(self.frame))
    }

    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
        if self.fail_decode || bytes.len() != 16 {
            return Err("decode");
        }
        self.frame = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        self.sum = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        Ok(BeforeFrame(self.frame))
    }
}

impl DeterminismDiagnostics for HookedBackend {
    fn stage_digests(&self) -> &[StageDigestEntry] {
        &self.stages
    }

    fn parity_digest(&self) -> [u8; 32] {
        [0x42; 32]
    }
}

fn assert_strictly_balanced_brackets(events: &[HookEvent]) {
    let mut open: Option<RollbackTransaction> = None;
    let mut last_frontier: Option<CompletedTick> = None;
    for ev in events {
        match ev {
            HookEvent::Begin(txn) => {
                assert!(
                    open.is_none(),
                    "nested transaction begin {txn:?} while {open:?} is open"
                );
                open = Some(*txn);
            }
            HookEvent::Committed(commit) => {
                let active = open
                    .take()
                    .unwrap_or_else(|| panic!("commit {commit:?} without begin"));
                match (active, commit) {
                    (
                        RollbackTransaction::Reconcile {
                            restore_frame,
                            end_frame,
                            has_authoritative_patch,
                        },
                        RollbackCommit::Reconcile {
                            restore_frame: c_restore,
                            end_frame: c_end,
                            has_authoritative_patch: c_patch,
                            ..
                        },
                    ) => {
                        assert_eq!(restore_frame, *c_restore);
                        assert_eq!(end_frame, *c_end);
                        assert_eq!(has_authoritative_patch, *c_patch);
                    }
                    (
                        RollbackTransaction::LiveAdvance { frame, pass },
                        RollbackCommit::LiveAdvance {
                            stepped_frame,
                            pass: c_pass,
                            ..
                        },
                    ) => {
                        assert_eq!(frame, *stepped_frame);
                        assert_eq!(pass, *c_pass);
                    }
                    (
                        RollbackTransaction::CheckpointInstall,
                        RollbackCommit::CheckpointInstalled { .. },
                    ) => {}
                    (
                        RollbackTransaction::TemporaryCheckpointExport {
                            target_frame,
                            return_frame,
                        },
                        RollbackCommit::TemporaryCheckpointExport {
                            target_frame: c_target,
                            return_frame: c_return,
                        },
                    ) => {
                        assert_eq!(target_frame, *c_target);
                        assert_eq!(return_frame, *c_return);
                    }
                    (a, c) => panic!("mismatched transaction begin {a:?} vs commit {c:?}"),
                }
            }
            HookEvent::Aborted(txn, _) => {
                let active = open
                    .take()
                    .unwrap_or_else(|| panic!("abort {txn:?} without begin"));
                assert_eq!(active, *txn);
            }
            HookEvent::Frontier(tick) => {
                assert!(
                    open.is_none(),
                    "frontier committed {tick:?} must fire strictly outside/after transaction bracket"
                );
                if let Some(prev) = last_frontier {
                    assert!(
                        *tick > prev,
                        "frontier must be strictly monotonic: {tick:?} <= {prev:?}"
                    );
                }
                last_frontier = Some(*tick);
            }
        }
    }
    assert!(open.is_none(), "unclosed transaction bracket: {open:?}");
}

#[test]
fn rollback_transaction_hooks_strict_bracket_and_half_success() {
    let mut cfg = RollbackConfig::new(2, 0, 8, 0);
    cfg.desync_policy = DesyncPolicy::DetectAndReport;
    let mut session: DeterministicSession<_, u32, SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    let mut b = HookedBackend::default();
    let pred = RepeatLastInputPredictor;
    let mut sink = HookSink::default();

    // 1. Clean pre-mutation rejection before initialize fires zero hooks.
    assert!(session.execute_advance(&mut b, &pred, &mut sink).is_err());
    assert!(sink.hooks.is_empty());

    session.initialize(&mut b, 7).unwrap();
    assert!(sink.hooks.is_empty());

    // 2. Clean pre-mutation capture failure fires zero begin/abort hooks.
    session.submit_local_input(10).unwrap();
    b.fail_capture = true;
    let cap_abort = session
        .execute_advance(&mut b, &pred, &mut sink)
        .unwrap_err();
    assert_eq!(cap_abort.disposition, AbortDisposition::CleanPreMutation);
    assert!(sink.hooks.is_empty());
    b.fail_capture = false;

    // 3. Normal speculative advance (remote 1 not confirmed yet -> no frontier advance).
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    assert_eq!(
        sink.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::LiveAdvance {
                frame: BeforeFrame(0),
                pass: SimulationPass::Live,
            }),
            HookEvent::Committed(RollbackCommit::LiveAdvance {
                stepped_frame: BeforeFrame(0),
                pass: SimulationPass::Live,
                committed: None,
            }),
        ]
    );
    sink.hooks.clear();

    // 4. Advance frame 1 speculatively too, then inject remote confirmation for frame 0 matching
    //    prediction -> UpToDate reconcile advances frontier WITHOUT starting a replay transaction!
    session.submit_local_input(20).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    sink.hooks.clear();

    session.receive_remote_input(1, BeforeFrame(0), 0).unwrap();
    let rec = session.execute_reconcile(&mut b, &pred, &mut sink).unwrap();
    assert_eq!(
        rec,
        ReconcileOutcome::UpToDate {
            committed: Some(CompletedTick(0))
        }
    );
    assert_eq!(sink.hooks, vec![HookEvent::Frontier(CompletedTick(0))]);
    sink.hooks.clear();

    // 5. TemporaryCheckpointExport while live (frame 2) is ahead of confirmed (frame 1):
    //    fires explicit TemporaryCheckpointExport bracket!
    let mut ckpt_bytes = Vec::new();
    let (ckpt_frame, ckpt_anchor) = session
        .export_portable_checkpoint(&mut b, &mut ckpt_bytes, &mut sink)
        .unwrap();
    assert_eq!(ckpt_frame, BeforeFrame(1));
    assert_eq!(
        sink.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::TemporaryCheckpointExport {
                target_frame: BeforeFrame(1),
                return_frame: BeforeFrame(2),
            }),
            HookEvent::Committed(RollbackCommit::TemporaryCheckpointExport {
                target_frame: BeforeFrame(1),
                return_frame: BeforeFrame(2),
            }),
        ]
    );
    sink.hooks.clear();

    // 6. Half-success execute_advance: remote misprediction at frame 1 commits Reconcile
    //    (and advances frontier to tick 1), then live advance at frame 2 FAILS and rescues!
    session.receive_remote_input(1, BeforeFrame(1), 99).unwrap();
    session.submit_local_input(30).unwrap();
    b.fail_on_step = Some(2);
    let half_abort = session
        .execute_advance(&mut b, &pred, &mut sink)
        .unwrap_err();
    assert_eq!(
        half_abort.reconciled_before_abort,
        Some(ReconcileOutcome::Replayed {
            restore_frame: BeforeFrame(1),
            replayed_steps: 1,
            committed: Some(CompletedTick(1)),
        })
    );
    assert_eq!(half_abort.disposition, AbortDisposition::RescuedToPrePlan);
    assert_strictly_balanced_brackets(&sink.hooks);
    assert_eq!(
        sink.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::Reconcile {
                restore_frame: BeforeFrame(1),
                end_frame: BeforeFrame(2),
                has_authoritative_patch: false,
            }),
            HookEvent::Committed(RollbackCommit::Reconcile {
                restore_frame: BeforeFrame(1),
                end_frame: BeforeFrame(2),
                replayed_steps: 1,
                has_authoritative_patch: false,
                committed: Some(CompletedTick(1)),
            }),
            HookEvent::Frontier(CompletedTick(1)),
            HookEvent::Begin(RollbackTransaction::LiveAdvance {
                frame: BeforeFrame(2),
                pass: SimulationPass::Live,
            }),
            HookEvent::Aborted(
                RollbackTransaction::LiveAdvance {
                    frame: BeforeFrame(2),
                    pass: SimulationPass::Live,
                },
                AbortDisposition::RescuedToPrePlan,
            ),
        ]
    );
    b.fail_on_step = None;
    sink.hooks.clear();

    // 7. CheckpointInstall abort rescues cleanly and notifies Aborted.
    b.fail_decode = true;
    let install_abort = session
        .apply_portable_checkpoint(
            &mut b,
            &ckpt_bytes,
            None,
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(
        install_abort.disposition,
        AbortDisposition::RescuedToPrePlan
    );
    assert_eq!(
        sink.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::CheckpointInstall),
            HookEvent::Aborted(
                RollbackTransaction::CheckpointInstall,
                AbortDisposition::RescuedToPrePlan,
            ),
        ]
    );
    b.fail_decode = false;
    sink.hooks.clear();

    // 8. Rescue failure during TemporaryCheckpointExport transitions to Poisoned and reports WorldMutated,
    //    followed by successful recovery via CheckpointInstall.
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    sink.hooks.clear();
    b.fail_restore = true;
    let mut tmp = Vec::new();
    let export_poison = session
        .export_portable_checkpoint(&mut b, &mut tmp, &mut sink)
        .unwrap_err();
    // Pre-export restore to target frame fails immediately -> rescue restore also fails -> Poisoned.
    assert!(matches!(
        export_poison.disposition,
        AbortDisposition::WorldMutated { .. }
    ));
    assert_eq!(session.status(), SessionStatus::Poisoned);
    assert_strictly_balanced_brackets(&sink.hooks);
    assert!(matches!(
        sink.hooks.as_slice(),
        [
            HookEvent::Begin(RollbackTransaction::TemporaryCheckpointExport { .. }),
            HookEvent::Aborted(
                RollbackTransaction::TemporaryCheckpointExport { .. },
                AbortDisposition::WorldMutated { .. },
            )
        ]
    ));
    b.fail_restore = false;
    sink.hooks.clear();

    // Recover from Poisoned with a fresh checkpoint (new basis -> same_timeline: false).
    let recovered = session
        .apply_portable_checkpoint(
            &mut b,
            &ckpt_bytes,
            None,
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap();
    assert_eq!(recovered, BeforeFrame(1));
    assert_eq!(session.status(), SessionStatus::Running);
    assert!(matches!(
        sink.hooks.as_slice(),
        [
            HookEvent::Begin(RollbackTransaction::CheckpointInstall),
            HookEvent::Committed(RollbackCommit::CheckpointInstalled {
                frame: BeforeFrame(1),
                basis: Some(_),
                same_timeline: false,
            }),
        ]
    ));

    // Also test same-timeline forward checkpoint jump advances frontier hook cleanly.
    let mut s2: DeterministicSession<_, u32, SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    let mut b2 = HookedBackend::default();
    let mut sink2 = HookSink::default();
    s2.initialize(&mut b2, 7).unwrap();
    s2.apply_portable_checkpoint(
        &mut b2,
        &ckpt_bytes,
        Some(ckpt_anchor),
        CheckpointDelayPolicy::SeedWithDefault,
        &mut sink2,
    )
    .unwrap();
    assert_strictly_balanced_brackets(&sink2.hooks);
    assert_eq!(
        sink2.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::CheckpointInstall),
            HookEvent::Committed(RollbackCommit::CheckpointInstalled {
                frame: BeforeFrame(1),
                basis: Some(ckpt_anchor.basis),
                same_timeline: true,
            }),
            HookEvent::Frontier(CompletedTick(0)),
        ]
    );
}

#[test]
fn mode_b_authoritative_session_hooks_and_notified_frontier_watermark() {
    let mut cfg = RollbackConfig::new(1, 0, 8, 0);
    cfg.desync_policy = DesyncPolicy::DetectAndReport;
    let mut session: AuthoritativeSession<_, u32, SimulationPass> =
        AuthoritativeSession::new(cfg, 0).unwrap();
    let mut b = HookedBackend::default();
    let pred = RepeatLastInputPredictor;
    let mut sink = HookSink::default();
    session.initialize(&mut b, 99).unwrap();

    // Advance 3 speculative ticks.
    for i in 0..3u32 {
        session.submit_local_input(i).unwrap();
        session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    }
    sink.hooks.clear();

    // Confirm tick 0 directly -> synchronously notifies Frontier(0) right inside
    // confirm_authoritative_reconciled, and subsequent UpToDate reconcile does NOT double-fire.
    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(0)));
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(0),
        AuthoritativeDigest::Unchanged,
        &mut sink,
    ));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(0)));
    assert_eq!(sink.hooks, vec![HookEvent::Frontier(CompletedTick(0))]);
    sink.hooks.clear();

    session.execute_reconcile(&mut b, &pred, &mut sink).unwrap();
    assert!(sink.hooks.is_empty());

    // Authoritative patch on tick 1 replays frame 2 and commits tick 1 atomically.
    // Tick 1 was server-patched (not locally stepped), so pre-patch stages at tick 1 are cleared
    // while replayed tick 2 captures fresh stages automatically via StepContext.
    session
        .execute_authoritative_reconcile(
            &mut b,
            ScopeId::DEFAULT,
            CompletedTick(1),
            |_tick, backend| {
                backend.sum = backend.sum.wrapping_add(1000);
                Ok(())
            },
            EffectReconcile::Keep,
            &pred,
            &mut sink,
        )
        .unwrap();
    assert_strictly_balanced_brackets(&sink.hooks);
    assert_eq!(
        sink.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::Reconcile {
                restore_frame: BeforeFrame(2),
                end_frame: BeforeFrame(3),
                has_authoritative_patch: true,
            }),
            HookEvent::Committed(RollbackCommit::Reconcile {
                restore_frame: BeforeFrame(2),
                end_frame: BeforeFrame(3),
                replayed_steps: 1,
                has_authoritative_patch: true,
                committed: Some(CompletedTick(1)),
            }),
            HookEvent::Frontier(CompletedTick(1)),
        ]
    );
    assert_eq!(session.settled_log().stage_digests(CompletedTick(1)), None);
    assert!(session.stage_digests_at(CompletedTick(2)).is_some());
}

#[test]
fn spectator_session_hooks_bracket_checkpoint_and_replay_steps() {
    let mut truth = HookedBackend::default();
    let mut anchor_payload = Vec::new();
    let start = truth.encode_checkpoint(&mut anchor_payload).unwrap();
    assert_eq!(start, BeforeFrame(0));
    let mut frames = Vec::new();
    let mut effects = ConfirmedEffectQueue::new();
    for f in 0..3u64 {
        truth
            .step(
                BeforeFrame(f),
                &[f as u32 + 1],
                &mut StepContext::new(BeforeFrame(f), SimulationPass::Live, &mut effects),
            )
            .unwrap();
        frames.push(SettledFrame {
            tick: CompletedTick(f),
            inputs: vec![f as u32 + 1],
            state_digest: Some(truth.state_digest().unwrap()),
            authoritative_correction: false,
        });
    }

    let mut spectator: SpectatorSession<_, u32, SimulationPass> =
        SpectatorSession::try_new(SpectatorConfig::default(), BeforeFrame(0)).unwrap();
    let mut obs = HookedBackend::default();
    let mut sink = HookSink::default();

    // Push 2 valid frames + 1 corrupted digest frame.
    spectator.push_settled_frame(frames[0].clone()).unwrap();
    spectator.push_settled_frame(frames[1].clone()).unwrap();
    let mut bad_frame = frames[2].clone();
    bad_frame.state_digest = Some([0xFF; 32]);
    spectator.push_settled_frame(bad_frame).unwrap();

    let out = spectator.advance_draining(&mut obs, &mut sink).unwrap();
    assert_eq!(out.steps, 2);
    assert_eq!(
        out.fault,
        Some(SpectatorError::DigestMismatch(CompletedTick(2)))
    );
    assert_strictly_balanced_brackets(&sink.hooks);
    assert_eq!(
        sink.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::LiveAdvance {
                frame: BeforeFrame(0),
                pass: SimulationPass::Replay,
            }),
            HookEvent::Committed(RollbackCommit::LiveAdvance {
                stepped_frame: BeforeFrame(0),
                pass: SimulationPass::Replay,
                committed: Some(CompletedTick(0)),
            }),
            HookEvent::Frontier(CompletedTick(0)),
            HookEvent::Begin(RollbackTransaction::LiveAdvance {
                frame: BeforeFrame(1),
                pass: SimulationPass::Replay,
            }),
            HookEvent::Committed(RollbackCommit::LiveAdvance {
                stepped_frame: BeforeFrame(1),
                pass: SimulationPass::Replay,
                committed: Some(CompletedTick(1)),
            }),
            HookEvent::Frontier(CompletedTick(1)),
            HookEvent::Begin(RollbackTransaction::LiveAdvance {
                frame: BeforeFrame(2),
                pass: SimulationPass::Replay,
            }),
            HookEvent::Aborted(
                RollbackTransaction::LiveAdvance {
                    frame: BeforeFrame(2),
                    pass: SimulationPass::Replay,
                },
                AbortDisposition::RescuedToPrePlan,
            ),
        ]
    );
    sink.hooks.clear();

    // Checkpoint attach with wrong digest aborts cleanly; valid checkpoint commits cleanly.
    let mut ckpt_at_3 = Vec::new();
    truth.encode_checkpoint(&mut ckpt_at_3).unwrap();
    let bad_anchor = reelback_core::ReplayCheckpointAnchor {
        tick: CompletedTick(2),
        state_digest: [0xAA; 32],
        payload: ckpt_at_3.clone(),
    };
    assert_eq!(
        spectator.attach_checkpoint(&mut obs, &bad_anchor, &mut sink),
        Err(SpectatorError::DigestMismatch(CompletedTick(2)))
    );
    assert_eq!(
        sink.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::CheckpointInstall),
            HookEvent::Aborted(
                RollbackTransaction::CheckpointInstall,
                AbortDisposition::RescuedToPrePlan,
            ),
        ]
    );
    sink.hooks.clear();

    let good_anchor = reelback_core::ReplayCheckpointAnchor {
        tick: CompletedTick(2),
        state_digest: truth.state_digest().unwrap(),
        payload: ckpt_at_3,
    };
    spectator
        .attach_checkpoint(&mut obs, &good_anchor, &mut sink)
        .unwrap();
    assert_eq!(
        sink.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::CheckpointInstall),
            HookEvent::Committed(RollbackCommit::CheckpointInstalled {
                frame: BeforeFrame(3),
                basis: None,
                same_timeline: false,
            }),
        ]
    );
}

#[test]
fn settled_prefix_log_36000_tick_rollup_drilldown_and_order_sensitive_xor() {
    let basis = ChecksumBasis::new(0xC0FF_EE00, BeforeFrame::ZERO).token;
    let mut log_a = SettledPrefixLog::new(256);
    let mut log_b = SettledPrefixLog::new(256);
    let fault_tick = 12_345u64;
    let fault_stage = 5u8;

    for t in 0..36_000u64 {
        let mut stages_a = [StageDigestEntry {
            step_index: t,
            stage_id: 0,
            digest: [0; 32],
        }; 8];
        for (i, entry) in stages_a.iter_mut().enumerate() {
            let mut d = [0u8; 32];
            d[0..8].copy_from_slice(&t.to_le_bytes());
            d[8] = i as u8;
            d[9] = (t.wrapping_mul(31) ^ i as u64) as u8;
            *entry = StageDigestEntry {
                step_index: t,
                stage_id: i as u8,
                digest: d,
            };
        }
        let mut stages_b = stages_a;
        let mut state_a = [0u8; 32];
        state_a[0..8].copy_from_slice(&t.to_le_bytes());
        let mut state_b = state_a;
        if t == fault_tick {
            stages_b[usize::from(fault_stage)].digest[15] ^= 0x80;
            state_b[15] ^= 0x80;
        }
        log_a.record_settled_with_stages(CompletedTick(t), state_a, basis, Some(&stages_a));
        log_b.record_settled_with_stages(CompletedTick(t), state_b, basis, Some(&stages_b));
    }

    // Fine ring only keeps the last 256 ticks; fault_tick 12_345 was evicted long ago.
    assert!(log_a.get(CompletedTick(fault_tick)).is_none());
    assert_eq!(log_a.rollups_len(), 563); // 0, 64, 128, ..., 35968

    let remote_rollups: Vec<SettledRollupCheckpoint> = log_b.iter_rollups().copied().collect();
    let div = log_a
        .locate_rollup_divergence(basis, &remote_rollups)
        .expect("must pinpoint 64-tick rollup window");
    assert_eq!(div.last_matched_tick, Some(CompletedTick(12_288)));
    assert_eq!(div.first_divergent_window_end, CompletedTick(12_352));
    assert_eq!(div.divergent_stage_mask, 1u16 << fault_stage);
    assert_eq!(div.first_divergent_stage, Some(fault_stage));

    // locate_divergence also resolves across long-window rollups via prefix_at.
    let remote_prefixes: Vec<(CompletedTick, [u8; 32])> = remote_rollups
        .iter()
        .map(|r| (r.tick, r.cumulative_prefix))
        .collect();
    assert_eq!(
        log_a.locate_divergence(basis, &remote_prefixes),
        Some(DivergenceInterval {
            last_matched_tick: Some(CompletedTick(12_288)),
            first_divergent_tick: CompletedTick(12_352),
        })
    );

    // Tail-window divergence when peers stop on DIFFERENT ticks (A at 81, B at 79, fault at 75)
    // is caught seamlessly via `rollup_at_or_synthesize`!
    let mut tail_a = SettledPrefixLog::new(256);
    let mut tail_b = SettledPrefixLog::new(256);
    for t in 0..82u64 {
        let s_a = [StageDigestEntry {
            step_index: t,
            stage_id: 3,
            digest: [t as u8; 32],
        }];
        let mut s_b = s_a;
        let state_a = [t as u8; 32];
        let mut state_b = state_a;
        if t == 75 {
            s_b[0].digest[0] ^= 1;
            state_b[0] ^= 1;
        }
        tail_a.record_settled_with_stages(CompletedTick(t), state_a, basis, Some(&s_a));
        if t < 80 {
            tail_b.record_settled_with_stages(CompletedTick(t), state_b, basis, Some(&s_b));
        }
    }
    let mut b_series: Vec<_> = tail_b.iter_rollups().copied().collect();
    b_series.push(tail_b.current_rollup().unwrap());
    let tail_div = tail_a
        .locate_rollup_divergence(basis, &b_series)
        .expect("asynchronous tail window divergence must be caught via synthesis");
    assert_eq!(tail_div.last_matched_tick, Some(CompletedTick(64)));
    assert_eq!(tail_div.first_divergent_window_end, CompletedTick(79));
    assert_eq!(tail_div.first_divergent_stage, Some(3));

    // Order-sensitivity & non-cancellation: swapped digests AND identical repeated errors across
    // consecutive ticks within one rollup window MUST NOT cancel out in stage_xor_prefixes!
    for case in ["swapped", "repeated_error"] {
        let mut x = SettledPrefixLog::new(128);
        let mut y = SettledPrefixLog::new(128);
        for t in 0..70u64 {
            let mut da = [0u8; 32];
            da[0] = (t % 2) as u8 + 1;
            let mut db = da;
            let mut state_b = [t as u8; 32];
            if case == "swapped" && (t == 10 || t == 11) {
                db[0] = if t == 10 { 2 } else { 1 };
                state_b[1] ^= 0x55;
            } else if case == "repeated_error" && (t == 10 || t == 11) {
                db[0] = 0x77;
                state_b[1] ^= 0x55;
            }
            let sa = [StageDigestEntry {
                step_index: t,
                stage_id: 2,
                digest: da,
            }];
            let sb = [StageDigestEntry {
                step_index: t,
                stage_id: 2,
                digest: db,
            }];
            x.record_settled_with_stages(CompletedTick(t), [t as u8; 32], basis, Some(&sa));
            y.record_settled_with_stages(CompletedTick(t), state_b, basis, Some(&sb));
        }
        let y_rollups: Vec<_> = y.iter_rollups().copied().collect();
        let res = x
            .locate_rollup_divergence(basis, &y_rollups)
            .unwrap_or_else(|| panic!("XOR cancelled on {case}"));
        assert_eq!(res.first_divergent_stage, Some(2));
        assert_eq!(res.divergent_stage_mask, 1u16 << 2);
    }

    // Hot-join & mixed diagnosed/non-diagnosed parity (zero false positives + exact post-join attribution):
    let mut host_log = SettledPrefixLog::new(256);
    for t in 0..101u64 {
        let s = [StageDigestEntry {
            step_index: t,
            stage_id: 4,
            digest: [t as u8; 32],
        }];
        host_log.record_settled_with_stages(CompletedTick(t), [t as u8; 32], basis, Some(&s));
    }
    let mut joiner_log = SettledPrefixLog::new(256);
    joiner_log.reset_with_prefix(host_log.running_prefix());
    let mut non_diag_log = SettledPrefixLog::new(256);
    non_diag_log.reset_with_prefix(host_log.running_prefix());
    for t in 101..270u64 {
        let s = [StageDigestEntry {
            step_index: t,
            stage_id: 4,
            digest: [t as u8; 32],
        }];
        host_log.record_settled_with_stages(CompletedTick(t), [t as u8; 32], basis, Some(&s));
        joiner_log.record_settled_with_stages(CompletedTick(t), [t as u8; 32], basis, Some(&s));
        non_diag_log.record_settled(CompletedTick(t), [t as u8; 32], basis);
    }
    // Synced hot-joiner and synced non-diagnosed peer MUST produce zero false-positive divergences!
    let joiner_rollups: Vec<_> = joiner_log.iter_rollups().copied().collect();
    let non_diag_rollups: Vec<_> = non_diag_log.iter_rollups().copied().collect();
    assert_eq!(
        host_log.locate_rollup_divergence(basis, &joiner_rollups),
        None
    );
    assert_eq!(
        host_log.locate_rollup_divergence(basis, &non_diag_rollups),
        None
    );

    // After tick 270, inject a real stage-4 divergence at tick 280 on both joiner & non-diag peer:
    for t in 270..330u64 {
        let s_ok = [StageDigestEntry {
            step_index: t,
            stage_id: 4,
            digest: [t as u8; 32],
        }];
        let mut s_bad = s_ok;
        let mut state_bad = [t as u8; 32];
        if t == 280 {
            s_bad[0].digest[0] ^= 0xFF;
            state_bad[0] ^= 0xFF;
        }
        host_log.record_settled_with_stages(CompletedTick(t), [t as u8; 32], basis, Some(&s_ok));
        joiner_log.record_settled_with_stages(CompletedTick(t), state_bad, basis, Some(&s_bad));
        non_diag_log.record_settled(CompletedTick(t), state_bad, basis);
    }
    let joiner_div = host_log
        .locate_rollup_divergence(
            basis,
            &joiner_log.iter_rollups().copied().collect::<Vec<_>>(),
        )
        .expect("hot-joined peer real divergence must be localized");
    assert_eq!(joiner_div.last_matched_tick, Some(CompletedTick(256)));
    assert_eq!(joiner_div.first_divergent_window_end, CompletedTick(320));
    // Hot-join pre-101 offset C cancels cleanly across (256, 320] -> exact stage 4 isolated!
    assert_eq!(joiner_div.first_divergent_stage, Some(4));
    let non_diag_div = host_log
        .locate_rollup_divergence(
            basis,
            &non_diag_log.iter_rollups().copied().collect::<Vec<_>>(),
        )
        .expect("mixed diagnosed/non-diagnosed real divergence must locate window");
    assert_eq!(non_diag_div.last_matched_tick, Some(CompletedTick(256)));
    assert_eq!(non_diag_div.first_divergent_window_end, CompletedTick(320));
    // Honest None when remote did not diagnose stages in that window!
    assert_eq!(non_diag_div.first_divergent_stage, None);

    // Out-of-range stage_id (>= 16) filtered consistently + order-independent first_divergent_stage:
    let mut bad_stage_log = SettledPrefixLog::new(32);
    let mixed = [
        StageDigestEntry {
            step_index: 0,
            stage_id: 20,
            digest: [9; 32],
        },
        StageDigestEntry {
            step_index: 0,
            stage_id: 1,
            digest: [1; 32],
        },
        StageDigestEntry {
            step_index: 0,
            stage_id: 0,
            digest: [0; 32],
        },
    ];
    bad_stage_log.record_settled_with_stages(CompletedTick(0), [0; 32], basis, Some(&mixed));
    let stored = bad_stage_log.stage_digests(CompletedTick(0)).unwrap();
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].stage_id, 0);
    assert_eq!(stored[1].stage_id, 1);

    let reordered = [stored[1], stored[0]];
    assert_eq!(first_divergent_stage(stored, &reordered), None);
    let missing_stage_1 = [stored[0]];
    assert_eq!(first_divergent_stage(stored, &missing_stage_1), Some(1));
    let disjoint = [
        stored[0],
        StageDigestEntry {
            step_index: 0,
            stage_id: 2,
            digest: [2; 32],
        },
    ];
    assert_eq!(first_divergent_stage(stored, &disjoint), Some(1));
}

/// Filter driver allowing selective drops of specific wire tags or ticks and custom MTU caps.
struct FilterDriver<D> {
    inner: D,
    mtu_cap: Option<usize>,
    drop_digest_ticks: Option<(u64, u64)>,
    drop_next_probes: usize,
    would_block_next_probes: usize,
    would_block_next_replies: usize,
    reliable_fallback: bool,
    sent_probes: usize,
    sent_replies: usize,
}

impl<D> FilterDriver<D> {
    fn new(inner: D) -> Self {
        Self {
            inner,
            mtu_cap: None,
            drop_digest_ticks: None,
            drop_next_probes: 0,
            would_block_next_probes: 0,
            would_block_next_replies: 0,
            reliable_fallback: false,
            sent_probes: 0,
            sent_replies: 0,
        }
    }
}

impl<D: TransportDriver> TransportDriver for FilterDriver<D> {
    fn poll(
        &mut self,
        now: Timestamp,
        out: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let start = out.len();
        let outcome = self.inner.poll(now, out, budget);
        if let Some(cap) = self.mtu_cap {
            for ev in &mut out[start..] {
                match ev {
                    TransportEvent::Connected { limits, .. }
                    | TransportEvent::PayloadLimitsChanged { limits, .. } => {
                        limits.max_unreliable_payload = limits.max_unreliable_payload.min(cap);
                    }
                    _ => {}
                }
            }
        }
        outcome
    }

    fn try_send(
        &mut self,
        session: SessionId,
        msg: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if let Some(cap) = self.mtu_cap
            && msg.lane == Lane::UnreliableFast
            && msg.payload.len() > cap
        {
            return Err(RejectedMessage {
                message: msg,
                error: SendError::TooLarge {
                    actual: 0,
                    maximum: cap,
                },
            });
        }
        if msg.payload.first() == Some(&WIRE_TAG_ARENA_DIGEST)
            && msg.payload.len() >= 10
            && let Some((lo, hi)) = self.drop_digest_ticks
        {
            let tick = u64::from_le_bytes(msg.payload[2..10].try_into().unwrap());
            if tick >= lo && tick <= hi {
                return Ok(());
            }
        }
        if msg.payload.first() == Some(&WIRE_TAG_ARENA_DESYNC_PROBE) {
            if self.would_block_next_probes > 0 {
                self.would_block_next_probes -= 1;
                return Err(RejectedMessage {
                    message: msg,
                    error: SendError::WouldBlock,
                });
            }
            self.sent_probes += 1;
            if self.drop_next_probes > 0 {
                self.drop_next_probes -= 1;
                return Ok(());
            }
        }
        if msg.payload.first() == Some(&WIRE_TAG_ARENA_DESYNC_REPLY) {
            if self.would_block_next_replies > 0 {
                self.would_block_next_replies -= 1;
                return Err(RejectedMessage {
                    message: msg,
                    error: SendError::WouldBlock,
                });
            }
            self.sent_replies += 1;
        }
        self.inner.try_send(session, msg, now)
    }

    fn flush(&mut self, now: Timestamp) {
        self.inner.flush(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.inner.disconnect(session, reason);
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        let mut caps = self.inner.capabilities(session)?;
        if self.reliable_fallback {
            caps.unreliable = UnreliableCapability::ReliableFallback;
        }
        Some(caps)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        let mut l = self.inner.payload_limits(session)?;
        if let Some(cap) = self.mtu_cap {
            l.max_unreliable_payload = l.max_unreliable_payload.min(cap);
        }
        Some(l)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.inner.telemetry(session, now)
    }
}

type HookedSnap = (u64, u64, Vec<StageDigestEntry>);
type DiagnosedPair = (
    ArenaRoom<FilterDriver<InMemoryServerDriver>, HookedSnap, u32, SimulationPass>,
    ArenaRoom<FilterDriver<ClientAsDriver<InMemoryClientDriver>>, HookedSnap, u32, SimulationPass>,
    HookedBackend,
    HookedBackend,
    SessionId,
);

fn make_diagnosed_pair(
    desync_policy: DesyncPolicy,
    digest_interval: u32,
    mtu_cap: Option<usize>,
    enable_bisect: bool,
) -> DiagnosedPair {
    let server =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let mut a = HookedBackend::default();
    let mut b = HookedBackend::default();

    let mut cfg_a = RollbackConfig::new(2, 0, 12, 0);
    cfg_a.desync_policy = desync_policy;
    cfg_a.digest_interval = NonZeroU32::new(digest_interval);
    let mut sa = DeterministicSession::new(cfg_a, 0).unwrap();
    sa.initialize(&mut a, 777).unwrap();

    let mut cfg_b = RollbackConfig::new(2, 1, 12, 0);
    cfg_b.desync_policy = desync_policy;
    cfg_b.digest_interval = NonZeroU32::new(digest_interval);
    let mut sb = DeterministicSession::new(cfg_b, 0).unwrap();
    sb.initialize(&mut b, 777).unwrap();

    let mut fd_a = FilterDriver::new(server);
    fd_a.mtu_cap = mtu_cap;
    let mut fd_b = FilterDriver::new(ClientAsDriver::new(client));
    fd_b.mtu_cap = mtu_cap;

    let room_cfg = ArenaRoomConfig {
        enable_online_desync_bisection: enable_bisect,
        ..Default::default()
    };
    let mut left = ArenaRoom::new(fd_a, sa, RepeatLastInputPredictor, room_cfg);
    let mut right = ArenaRoom::new(fd_b, sb, RepeatLastInputPredictor, room_cfg);

    let mut ev_a = Vec::new();
    let mut ev_b = Vec::new();
    let _ = left.poll(Timestamp::ZERO, PollBudget::default(), &mut ev_a);
    let _ = right.poll(Timestamp::ZERO, PollBudget::default(), &mut ev_b);
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    (left, right, a, b, id)
}

#[test]
fn arena_zero_rtt_exact_localization_at_unit_digest_interval() {
    let (mut left, mut right, mut a, mut b, _id) =
        make_diagnosed_pair(DesyncPolicy::Halt, 1, None, true);
    b.stage_fault = Some((5, 3));

    let mut detected = None;
    for step in 0..8u64 {
        let now = Timestamp::from_millis(step * 16 + 16);
        let _ = left.advance_local_frame(&mut a, step as u32, now);
        let _ = right.advance_local_frame(&mut b, step as u32 + 10, now);
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        let _ = left.flush_outbound(now);
        let _ = right.flush_outbound(now);
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        for ev in ev_a {
            if let ArenaRoomEvent::DesyncDetected(r) = ev {
                detected = Some(r);
            }
        }
        if detected.is_some() {
            break;
        }
    }

    let report = detected.expect("desync should be detected on tick 5");
    assert_eq!(report.detected_tick, CompletedTick(5));
    assert_eq!(report.last_matched_tick, Some(CompletedTick(4)));
    assert_eq!(report.first_divergent_tick, Some(CompletedTick(5)));
    assert_eq!(report.first_divergent_stage, Some(3));
    assert_eq!(left.session().status(), SessionStatus::Halted);
    // Zero extra bisection probes needed because tick 4 matched and stages were in the digest!
    assert_eq!(left.driver_mut().sent_probes, 0);
}

#[test]
fn arena_online_16way_bisection_under_packet_loss_and_halt_policy() {
    let (mut left, mut right, mut a, mut b, _id) =
        make_diagnosed_pair(DesyncPolicy::Halt, 1, None, true);
    // Inject real root-cause divergence on tick 11, stage 2!
    b.stage_fault = Some((11, 2));
    // Drop digest packets in both directions for ticks 5..=19 so both peers only discover
    // divergence at tick 20 (with cascade across all stages on tick 20).
    left.driver_mut().drop_digest_ticks = Some((5, 19));
    right.driver_mut().drop_digest_ticks = Some((5, 19));

    let mut detected = None;
    let mut localized = None;
    let mut now = Timestamp::ZERO;

    for step in 0..24u64 {
        now = Timestamp::from_millis(step * 16 + 16);
        if left.session().status() == SessionStatus::Running {
            let _ = left.advance_local_frame(&mut a, step as u32, now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.advance_local_frame(&mut b, step as u32 + 100, now);
        }
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        if left.session().status() == SessionStatus::Running {
            let _ = left.flush_outbound(now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.flush_outbound(now);
        }
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        for ev in ev_a {
            match ev {
                ArenaRoomEvent::DesyncDetected(r) => detected = Some(r),
                ArenaRoomEvent::DesyncLocalized(r) => localized = Some(r),
                _ => {}
            }
        }
        if detected.is_some() {
            break;
        }
    }

    let det = detected.expect("desync should be detected at tick 20");
    assert_eq!(det.detected_tick, CompletedTick(20));
    assert_eq!(det.last_matched_tick, Some(CompletedTick(4)));
    assert_eq!(det.first_divergent_tick, None);
    assert_eq!(left.session().status(), SessionStatus::Halted);

    // Pump poll() even while BOTH peers are Halted — 16-way online bisection must still converge!
    for round in 1..=6u64 {
        now = now.saturating_add_micros(16_000);
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        for ev in ev_a {
            if let ArenaRoomEvent::DesyncLocalized(r) = ev {
                localized = Some(r);
            }
        }
        if localized.is_some() {
            assert!(
                round <= 4,
                "16-way bisection should converge quickly, took {round}"
            );
            break;
        }
    }

    let loc = localized.expect("online bisection must emit DesyncLocalized while Halted");
    assert_eq!(loc.detected_tick, CompletedTick(20));
    assert_eq!(loc.last_matched_tick, Some(CompletedTick(10)));
    assert_eq!(loc.first_divergent_tick, Some(CompletedTick(11)));
    assert_eq!(loc.first_divergent_stage, Some(2));
    assert_eq!(
        loc.local_digest,
        left.session()
            .settled_log()
            .get(CompletedTick(11))
            .unwrap()
            .cumulative_prefix
    );
    assert_eq!(
        loc.remote_digest,
        right
            .session()
            .settled_log()
            .get(CompletedTick(11))
            .unwrap()
            .cumulative_prefix
    );
}

#[test]
fn arena_online_bisection_converges_on_tight_mtu_and_survives_probe_loss() {
    // 96-byte MTU fits exactly 1 probe/reply entry per packet -> degrades gracefully to binary search!
    let (mut left, mut right, mut a, mut b, _id) =
        make_diagnosed_pair(DesyncPolicy::DetectAndReport, 1, Some(96), true);
    b.stage_fault = Some((9, 1));
    left.driver_mut().drop_digest_ticks = Some((3, 14));
    right.driver_mut().drop_digest_ticks = Some((3, 14));
    // Also drop the very first probe packet to verify 100ms retry recovery!
    left.driver_mut().drop_next_probes = 1;

    let mut now = Timestamp::ZERO;
    let mut detected = None;
    let mut localized = None;

    for step in 0..18u64 {
        now = Timestamp::from_millis(step * 16 + 16);
        let _ = left.advance_local_frame(&mut a, step as u32, now);
        let _ = right.advance_local_frame(&mut b, step as u32 + 5, now);
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        let _ = left.flush_outbound(now);
        let _ = right.flush_outbound(now);
        for ev in ev_a {
            match ev {
                ArenaRoomEvent::DesyncDetected(r) if detected.is_none() => detected = Some(r),
                ArenaRoomEvent::DesyncLocalized(r) => localized = Some(r),
                _ => {}
            }
        }
        if detected.is_some() {
            break;
        }
    }
    assert_eq!(detected.unwrap().detected_tick, CompletedTick(15));

    // Advance time by 120ms steps so the dropped Round 1 probe retries and binary search converges.
    for _ in 0..12 {
        now = now.saturating_add_micros(120_000);
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        for ev in ev_a {
            if let ArenaRoomEvent::DesyncLocalized(r) = ev {
                localized = Some(r);
            }
        }
        if localized.is_some() {
            break;
        }
    }

    let loc = localized.expect("tight MTU + probe drop must still converge");
    assert_eq!(loc.last_matched_tick, Some(CompletedTick(8)));
    assert_eq!(loc.first_divergent_tick, Some(CompletedTick(9)));
    // 96-byte MTU cannot fit 4 stages (4 * 41 = 164 B), so stages are cleanly omitted without error.
    assert_eq!(loc.first_divergent_stage, None);
}

#[test]
fn arena_desync_probe_anti_amplification_and_malformed_rejection() {
    let (mut left, mut right, mut a, mut b, id) =
        make_diagnosed_pair(DesyncPolicy::DetectAndReport, 1, None, false);

    // Step 4 settled ticks on both peers.
    for step in 0..5u64 {
        let now = Timestamp::from_millis(step * 16 + 16);
        let _ = left.advance_local_frame(&mut a, step as u32, now);
        let _ = right.advance_local_frame(&mut b, step as u32, now);
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        let _ = left.flush_outbound(now);
        let _ = right.flush_outbound(now);
    }

    let basis = right.session().basis().token;
    let now = Timestamp::from_millis(200);
    let mut ev_b = Vec::new();

    // Inject malformed probes directly from left's transport toward right:
    let malformed_packets = [
        // Reserved flag bits set (0x02)
        {
            let mut p = vec![WIRE_TAG_ARENA_DESYNC_PROBE, 0];
            p.extend_from_slice(&basis.to_le_bytes());
            p.extend_from_slice(&1u32.to_le_bytes());
            p.push(0x02);
            p.push(1);
            p.extend_from_slice(&1u64.to_le_bytes());
            p
        },
        // count == 0
        {
            let mut p = vec![WIRE_TAG_ARENA_DESYNC_PROBE, 0];
            p.extend_from_slice(&basis.to_le_bytes());
            p.extend_from_slice(&2u32.to_le_bytes());
            p.push(0);
            p.push(0);
            p
        },
        // want_stages with count == 2 (must be strictly 1)
        {
            let mut p = vec![WIRE_TAG_ARENA_DESYNC_PROBE, 0];
            p.extend_from_slice(&basis.to_le_bytes());
            p.extend_from_slice(&3u32.to_le_bytes());
            p.push(0x01);
            p.push(2);
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&2u64.to_le_bytes());
            p
        },
        // Non-ascending ticks
        {
            let mut p = vec![WIRE_TAG_ARENA_DESYNC_PROBE, 0];
            p.extend_from_slice(&basis.to_le_bytes());
            p.extend_from_slice(&4u32.to_le_bytes());
            p.push(0);
            p.push(2);
            p.extend_from_slice(&2u64.to_le_bytes());
            p.extend_from_slice(&2u64.to_le_bytes());
            p
        },
        // Wrong basis token
        {
            let mut p = vec![WIRE_TAG_ARENA_DESYNC_PROBE, 0];
            p.extend_from_slice(&(basis ^ 1).to_le_bytes());
            p.extend_from_slice(&5u32.to_le_bytes());
            p.push(0);
            p.push(1);
            p.extend_from_slice(&1u64.to_le_bytes());
            p
        },
    ];
    for pkt in malformed_packets {
        left.driver_mut()
            .try_send(id, OutboundMessage::fast_input(pkt, None), now)
            .unwrap();
    }
    left.driver_mut().flush(now);
    let _ = right.poll(now, PollBudget::default(), &mut ev_b);
    assert_eq!(
        right.driver_mut().sent_replies,
        0,
        "malformed or wrong-basis probes must never trigger replies"
    );

    // Flood 100 valid probes at one timestamp: token bucket hard-caps instant burst at 32.
    let mut dummy = VecDeque::new();
    for probe_id in 1..=100u32 {
        let mut p = vec![WIRE_TAG_ARENA_DESYNC_PROBE, 0];
        p.extend_from_slice(&basis.to_le_bytes());
        p.extend_from_slice(&probe_id.to_le_bytes());
        p.push(0);
        p.push(1);
        p.extend_from_slice(&1u64.to_le_bytes());
        dummy.push_back(p);
    }
    while let Some(pkt) = dummy.pop_front() {
        left.driver_mut()
            .try_send(id, OutboundMessage::fast_input(pkt, None), now)
            .unwrap();
        left.driver_mut().flush(now);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
    }
    assert_eq!(
        right.driver_mut().sent_replies,
        32,
        "responder token bucket must hard-cap burst replies against amplification"
    );

    // After 1 second of idle time, tokens refill so legitimate future bisections still work!
    let later = now.saturating_add_micros(1_000_000);
    let mut fresh = vec![WIRE_TAG_ARENA_DESYNC_PROBE, 0];
    fresh.extend_from_slice(&basis.to_le_bytes());
    fresh.extend_from_slice(&200u32.to_le_bytes());
    fresh.push(0);
    fresh.push(1);
    fresh.extend_from_slice(&1u64.to_le_bytes());
    left.driver_mut()
        .try_send(id, OutboundMessage::fast_input(fresh, None), later)
        .unwrap();
    left.driver_mut().flush(later);
    let _ = right.poll(later, PollBudget::default(), &mut ev_b);
    assert_eq!(
        right.driver_mut().sent_replies,
        33,
        "responder token bucket must refill over time so long matches stay debuggable"
    );
}

#[test]
fn arena_evicted_rollup_gap_does_not_fabricate_first_divergent_tick_or_stage() {
    // Regression for G-P0-1 & G-P1-4:
    // Fine ring retains only 32 ticks, rollups stride 64. Fault occurs at tick 3; digests for
    // ticks 1..=129 are dropped so divergence is detected at tick 130 (last_matched = Some(0)).
    // Bisection narrows to rollup tick 64 where ticks 1..=63 were already evicted -> MUST NOT
    // falsely claim `first_divergent_tick = Some(64)` or blame cascade tick 64's stage!
    let server =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let mut a = HookedBackend::default();
    let mut b = HookedBackend {
        stage_fault: Some((3, 2)),
        ..Default::default()
    };

    let mut cfg_a = RollbackConfig::new(2, 0, 12, 0);
    cfg_a.settled_log_capacity = 32;
    cfg_a.desync_policy = DesyncPolicy::Halt;
    let mut sa = DeterministicSession::new(cfg_a, 0).unwrap();
    sa.initialize(&mut a, 555).unwrap();

    let mut cfg_b = RollbackConfig::new(2, 1, 12, 0);
    cfg_b.settled_log_capacity = 32;
    cfg_b.desync_policy = DesyncPolicy::Halt;
    let mut sb = DeterministicSession::new(cfg_b, 0).unwrap();
    sb.initialize(&mut b, 555).unwrap();

    let mut fd_a = FilterDriver::new(server);
    fd_a.drop_digest_ticks = Some((1, 129));
    let mut fd_b = FilterDriver::new(ClientAsDriver::new(client));
    fd_b.drop_digest_ticks = Some((1, 129));

    let mut left = ArenaRoom::new(
        fd_a,
        sa,
        RepeatLastInputPredictor,
        ArenaRoomConfig::default(),
    );
    let mut right = ArenaRoom::new(
        fd_b,
        sb,
        RepeatLastInputPredictor,
        ArenaRoomConfig::default(),
    );

    let mut ev_a = Vec::new();
    let mut ev_b = Vec::new();
    let _ = left.poll(Timestamp::ZERO, PollBudget::default(), &mut ev_a);
    let _ = right.poll(Timestamp::ZERO, PollBudget::default(), &mut ev_b);
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();

    let mut detected = None;
    let mut localized = None;
    let mut now = Timestamp::ZERO;

    for step in 0..135u64 {
        now = Timestamp::from_millis(step * 16 + 16);
        if left.session().status() == SessionStatus::Running {
            let _ = left.advance_local_frame(&mut a, step as u32, now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.advance_local_frame(&mut b, step as u32 + 1, now);
        }
        ev_a.clear();
        ev_b.clear();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        if left.session().status() == SessionStatus::Running {
            let _ = left.flush_outbound(now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.flush_outbound(now);
        }
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        for ev in ev_a.drain(..) {
            match ev {
                ArenaRoomEvent::DesyncDetected(r) => detected = Some(r),
                ArenaRoomEvent::DesyncLocalized(r) => localized = Some(r),
                _ => {}
            }
        }
        if detected.is_some() {
            break;
        }
    }

    let det = detected.expect("desync detected at tick 130");
    assert_eq!(det.detected_tick, CompletedTick(130));
    assert_eq!(det.last_matched_tick, Some(CompletedTick(0)));
    assert_eq!(det.first_divergent_tick, None);

    for _ in 0..8 {
        now = now.saturating_add_micros(16_000);
        ev_a.clear();
        ev_b.clear();
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        for ev in ev_a.drain(..) {
            if let ArenaRoomEvent::DesyncLocalized(r) = ev {
                localized = Some(r);
            }
        }
        if localized.is_some() {
            break;
        }
    }

    let loc = localized.expect("bisection should terminate cleanly on evicted rollup gap");
    assert_eq!(loc.detected_tick, CompletedTick(130));
    assert_eq!(loc.last_matched_tick, Some(CompletedTick(0)));
    assert_eq!(
        loc.first_divergent_tick, None,
        "must NOT fabricate first_divergent_tick = Some(64) when ticks 1..=63 were evicted"
    );
    assert_eq!(
        loc.first_divergent_stage, None,
        "must NOT attribute cascade stage when first_divergent_tick is unproven"
    );
    assert_eq!(loc.local_digest, det.local_digest);
    assert_eq!(loc.remote_digest, det.remote_digest);
}

#[test]
fn mode_b_corrected_digest_clears_stale_speculative_stages() {
    let mut cfg = RollbackConfig::new(1, 0, 8, 0);
    cfg.desync_policy = DesyncPolicy::DetectAndReport;
    let mut session: AuthoritativeSession<_, u32, SimulationPass> =
        AuthoritativeSession::new(cfg, 0).unwrap();
    let mut b = HookedBackend::default();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;
    session.initialize(&mut b, 123).unwrap();

    session.submit_local_input(7).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    assert!(session.stage_digests_at(CompletedTick(0)).is_some());

    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(0)));
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(0),
        AuthoritativeDigest::Corrected([0xAB; 32]),
        &mut sink,
    ));
    // Pre-correction speculative stages MUST NOT leak into settled_log alongside the corrected digest!
    assert_eq!(session.settled_log().stage_digests(CompletedTick(0)), None);
    assert_eq!(
        session
            .settled_log()
            .get(CompletedTick(0))
            .unwrap()
            .state_digest,
        [0xAB; 32]
    );
}

#[test]
fn step_context_stage_digests_gating_canonical_order_and_abort_isolation() {
    #[derive(Clone, Default)]
    struct StageContextBackend {
        frame: u64,
        fail_at: Option<u64>,
        saw_wants: Vec<(u64, bool)>,
    }

    impl RollbackBackend for StageContextBackend {
        type Snapshot = u64;
        type Effect = ();
        type Input = u32;
        type Error = &'static str;

        fn tick(&self) -> Result<BeforeFrame, Self::Error> {
            Ok(BeforeFrame(self.frame))
        }
        fn capture(&mut self, slot: &mut Option<u64>) -> Result<(), Self::Error> {
            *slot = Some(self.frame);
            Ok(())
        }
        fn restore(&mut self, s: &u64) -> Result<(), Self::Error> {
            self.frame = *s;
            Ok(())
        }
        fn step(
            &mut self,
            frame: BeforeFrame,
            _inputs: &[u32],
            ctx: &mut StepContext<'_, ()>,
        ) -> Result<(), Self::Error> {
            self.saw_wants
                .push((frame.get(), ctx.wants_stage_digests()));
            // Out-of-order + duplicate + out-of-range (>= 16) writes:
            let accepted_hi = ctx.record_stage_digest(16, [0xEE; 32]);
            assert!(!accepted_hi);
            let accepted_5 = ctx.record_stage_digest(5, [0x51; 32]);
            let accepted_2 = ctx.record_stage_digest(2, [0x22; 32]);
            let _ = ctx.record_stage_digest(5, [0x52; 32]); // last write wins
            // Stale-frame batch entry (step_index != frame.get()) MUST be ignored and NEVER
            // overwrite current-step stage 2!
            let stale = [StageDigestEntry {
                step_index: frame.get().wrapping_add(1),
                stage_id: 2,
                digest: [0x99; 32],
            }];
            ctx.record_stage_entries(&stale);
            assert_eq!(accepted_5, ctx.wants_stage_digests());
            assert_eq!(accepted_2, ctx.wants_stage_digests());
            self.frame += 1;
            if self.fail_at == Some(frame.get()) {
                return Err("boom");
            }
            Ok(())
        }
        fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
            Ok([self.frame as u8; 32])
        }
    }

    let mut cfg = RollbackConfig::new(1, 0, 8, 0);
    cfg.digest_interval = NonZeroU32::new(2); // samples ticks 0, 2, 4...
    let mut session: DeterministicSession<_, u32, ()> = DeterministicSession::new(cfg, 0).unwrap();
    let mut b = StageContextBackend::default();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;
    session.initialize(&mut b, 42).unwrap();

    // Tick 0 (sampled): wants_stage_digests() == true, canonical ascending [2, 5] with last-write-wins.
    session.submit_local_input(1).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    let stages_0 = session.stage_digests_at(CompletedTick(0)).unwrap();
    assert_eq!(stages_0.len(), 2);
    assert_eq!(stages_0[0].stage_id, 2);
    assert_eq!(stages_0[0].step_index, 0);
    assert_eq!(stages_0[0].digest, [0x22; 32]);
    assert_eq!(stages_0[1].stage_id, 5);
    assert_eq!(stages_0[1].digest, [0x52; 32]);

    // Tick 1 (not sampled because digest_interval = 2): wants_stage_digests() == false, no stages stored.
    session.submit_local_input(2).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    assert_eq!(session.stage_digests_at(CompletedTick(1)), None);

    // Tick 2 (sampled) fails mid-step -> stages must NOT leak into session!
    b.fail_at = Some(2);
    session.submit_local_input(3).unwrap();
    assert!(session.execute_advance(&mut b, &pred, &mut sink).is_err());
    assert_eq!(session.stage_digests_at(CompletedTick(2)), None);
    assert_eq!(b.saw_wants, vec![(0, true), (1, false), (2, true)]);
}

#[test]
fn speculative_effect_reconciler_full_snapnet_lifecycle_and_multi_presenter() {
    use reelback_core::{
        EffectId, EffectSyncError, SpeculativeEffectEvent, SpeculativeEffectReconciler,
    };

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum AudioCue {
        Gunshot(u8),
        HitSpark(u8),
        EnemyShot(u8),
    }

    #[derive(Clone, Default)]
    struct CueBackend {
        frame: u64,
        sum: u64,
    }

    impl RollbackBackend for CueBackend {
        type Snapshot = (u64, u64);
        type Effect = AudioCue;
        type Input = u32;
        type Error = &'static str;

        fn tick(&self) -> Result<BeforeFrame, Self::Error> {
            Ok(BeforeFrame(self.frame))
        }
        fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
            *slot = Some((self.frame, self.sum));
            Ok(())
        }
        fn restore(&mut self, s: &Self::Snapshot) -> Result<(), Self::Error> {
            self.frame = s.0;
            self.sum = s.1;
            Ok(())
        }
        fn step(
            &mut self,
            _frame: BeforeFrame,
            inputs: &[u32],
            ctx: &mut StepContext<'_, AudioCue>,
        ) -> Result<(), Self::Error> {
            let p0 = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
            let p1 = EntityKey::new(NetworkEntityId::new(2).unwrap(), 0);
            let local = inputs[0];
            let remote = inputs[1];
            // Local gunfire: suppressed if remote == 99 (stunned), volume changes if remote == 50.
            if local > 0 && remote != 99 {
                let vol = if remote == 50 { 4 } else { 10 };
                ctx.emit(p0, 0, AudioCue::Gunshot(vol));
            }
            if local >= 2 {
                ctx.emit(p0, 1, AudioCue::HitSpark(local as u8));
            }
            // Remote shot discovered on replay/confirmation when remote == 77 or 99.
            if remote == 77 || remote == 99 {
                ctx.emit(p1, 0, AudioCue::EnemyShot(remote as u8));
            }
            self.frame += 1;
            self.sum = self.sum.wrapping_add(u64::from(local + remote));
            Ok(())
        }
        fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
            Ok(*blake3::hash(&self.sum.to_le_bytes()).as_bytes())
        }
    }

    impl PortableCheckpoint for CueBackend {
        type Error = &'static str;
        fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
            out.extend_from_slice(&self.frame.to_le_bytes());
            out.extend_from_slice(&self.sum.to_le_bytes());
            Ok(BeforeFrame(self.frame))
        }
        fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
            self.frame = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
            self.sum = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
            Ok(BeforeFrame(self.frame))
        }
    }

    let p0 = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    let p1 = EntityKey::new(NetworkEntityId::new(2).unwrap(), 0);
    let id_of = |f, src, ord| EffectId {
        frame: BeforeFrame(f),
        source: src,
        ordinal: ord,
    };

    let cfg = RollbackConfig::new(2, 0, 8, 0);
    let mut session: DeterministicSession<_, u32, AudioCue> =
        DeterministicSession::new(cfg, 0).unwrap();
    let mut b = CueBackend::default();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;
    session.initialize(&mut b, 101).unwrap();

    // Two independent presenters (audio + VFX) syncing read-only against the same session!
    let mut audio = SpeculativeEffectReconciler::new();
    let mut vfx = SpeculativeEffectReconciler::new();

    // 1. Tick 0 live speculative step -> Predicted immediately with 0-frame latency.
    session.submit_local_input(2).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    let mut audio_evs = Vec::new();
    let mut vfx_evs = Vec::new();
    session
        .sync_speculative_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    session
        .sync_speculative_effects(&mut vfx, |ev| vfx_evs.push(ev))
        .unwrap();
    assert_eq!(audio_evs, vfx_evs);
    assert_eq!(
        audio_evs,
        vec![
            SpeculativeEffectEvent::Predicted {
                id: id_of(0, p0, 0),
                effect: AudioCue::Gunshot(10),
            },
            SpeculativeEffectEvent::Predicted {
                id: id_of(0, p0, 1),
                effect: AudioCue::HitSpark(2),
            },
        ]
    );
    assert_eq!(audio.active_speculative_len(), 2);

    // Repeating sync with no changes emits ZERO events (O(1) revision fast path).
    audio_evs.clear();
    session
        .sync_speculative_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert!(audio_evs.is_empty());

    // 2. Tick 1 live step (predicts Gunshot(10)), then Tick 1 gets mispredicted remote input 50
    //    AND Tick 0 stays unconfirmed -> Tick 0 unchanged (silent reuse!), Tick 1 Replaced(10 -> 4).
    session.submit_local_input(1).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    audio_evs.clear();
    session
        .sync_speculative_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert_eq!(
        audio_evs,
        vec![SpeculativeEffectEvent::Predicted {
            id: id_of(1, p0, 0),
            effect: AudioCue::Gunshot(10),
        }]
    );

    // Remote input 50 at frame 1 alters Gunshot(10 -> 4) without confirming frame 0 yet.
    session.receive_remote_input(1, BeforeFrame(1), 50).unwrap();
    session.execute_reconcile(&mut b, &pred, &mut sink).unwrap();
    audio_evs.clear();
    session
        .sync_speculative_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert_eq!(
        audio_evs,
        vec![SpeculativeEffectEvent::Replaced {
            id: id_of(1, p0, 0),
            previous: AudioCue::Gunshot(10),
            current: AudioCue::Gunshot(4),
        }]
    );

    // 3. Remote input 99 at frame 0 (enemy stunned player & fired!) triggers rollback AND settles
    //    BOTH tick 0 and tick 1:
    //    - Tick 0 Gunshot(10) vanished -> Canceled BEFORE new EnemyShot(99) Confirmed(was_predicted: false)!
    //    - Tick 0 HitSpark(2) unchanged -> Confirmed(was_predicted: true)!
    //    - Tick 1 Gunshot(4) unchanged -> Confirmed(was_predicted: true)!
    session.receive_remote_input(1, BeforeFrame(0), 99).unwrap();
    session.execute_reconcile(&mut b, &pred, &mut sink).unwrap();
    audio_evs.clear();
    vfx_evs.clear();
    session
        .sync_speculative_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert_eq!(
        audio_evs,
        vec![
            SpeculativeEffectEvent::Canceled {
                id: id_of(0, p0, 0),
                previous: AudioCue::Gunshot(10),
            },
            SpeculativeEffectEvent::Confirmed {
                id: id_of(0, p0, 1),
                effect: AudioCue::HitSpark(2),
                was_predicted: true,
            },
            SpeculativeEffectEvent::Confirmed {
                id: id_of(0, p1, 0),
                effect: AudioCue::EnemyShot(99),
                was_predicted: false,
            },
            SpeculativeEffectEvent::Confirmed {
                id: id_of(1, p0, 0),
                effect: AudioCue::Gunshot(4),
                was_predicted: true,
            },
        ]
    );
    assert_eq!(audio.active_speculative_len(), 0);
    assert_eq!(audio.last_confirmed(), Some(CompletedTick(1)));

    // Calling audio.sync again BEFORE prune_confirmed_effects MUST NOT double-emit Confirmed!
    audio_evs.clear();
    session
        .sync_speculative_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert!(audio_evs.is_empty());

    // Now test AlreadyDrained guard: prune before `vfx` synced -> vfx gets typed AlreadyDrained!
    session.prune_confirmed_effects();
    assert_eq!(
        session.sync_speculative_effects(&mut vfx, |ev| vfx_evs.push(ev)),
        Err(EffectSyncError::AlreadyDrained {
            drained_through: CompletedTick(1),
            reconciler_confirmed: None,
        })
    );

    // 4. Multi-step catchup coalescing + single-presenter sync_and_prune_effects:
    //    Predict tick 2 Gunshot(10), then immediately roll back & cancel it via remote=99 BEFORE syncing.
    //    Presenter never sees Gunshot(10) predicted or canceled — only the final confirmed EnemyShot(99)!
    session.submit_local_input(1).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    session.receive_remote_input(1, BeforeFrame(2), 99).unwrap();
    session.execute_reconcile(&mut b, &pred, &mut sink).unwrap();
    audio_evs.clear();
    session
        .sync_and_prune_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert_eq!(
        audio_evs,
        vec![SpeculativeEffectEvent::Confirmed {
            id: id_of(2, p1, 0),
            effect: AudioCue::EnemyShot(99),
            was_predicted: false,
        }]
    );
    assert_eq!(session.effects().pending_len(), 0);

    // 5. Same-tick Replaced + Confirmed on the exact tick it settles, then checkpoint epoch reset
    //    cancels all active unconfirmed effects!
    //    Confirm remote=0 on tick 3 so RepeatLastInputPredictor predicts remote=0 (Gunshot(10)) on
    //    tick 4, then revise tick 4 to remote=50 (Gunshot(4)).
    session.submit_local_input(0).unwrap();
    session.receive_remote_input(1, BeforeFrame(3), 0).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    audio_evs.clear();
    session
        .sync_and_prune_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert!(audio_evs.is_empty());

    session.submit_local_input(1).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    audio_evs.clear();
    session
        .sync_and_prune_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert_eq!(
        audio_evs,
        vec![SpeculativeEffectEvent::Predicted {
            id: id_of(4, p0, 0),
            effect: AudioCue::Gunshot(10),
        }]
    );
    session.receive_remote_input(1, BeforeFrame(4), 50).unwrap();
    session.execute_reconcile(&mut b, &pred, &mut sink).unwrap();
    audio_evs.clear();
    session
        .sync_and_prune_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert_eq!(
        audio_evs,
        vec![
            SpeculativeEffectEvent::Replaced {
                id: id_of(4, p0, 0),
                previous: AudioCue::Gunshot(10),
                current: AudioCue::Gunshot(4),
            },
            SpeculativeEffectEvent::Confirmed {
                id: id_of(4, p0, 0),
                effect: AudioCue::Gunshot(4),
                was_predicted: true,
            },
        ]
    );

    // Predict tick 5, then install a fresh checkpoint on a new timeline -> tick 5 must be Canceled!
    let mut ckpt = Vec::new();
    session
        .export_portable_checkpoint(&mut b, &mut ckpt, &mut sink)
        .unwrap();
    session.submit_local_input(1).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    audio_evs.clear();
    session
        .sync_and_prune_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert_eq!(audio.active_speculative_len(), 1);

    session
        .apply_portable_checkpoint(
            &mut b,
            &ckpt,
            None,
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap();
    audio_evs.clear();
    session
        .sync_and_prune_effects(&mut audio, |ev| audio_evs.push(ev))
        .unwrap();
    assert_eq!(
        audio_evs,
        vec![SpeculativeEffectEvent::Canceled {
            id: id_of(5, p0, 0),
            previous: AudioCue::Gunshot(4),
        }]
    );
    assert_eq!(audio.active_speculative_len(), 0);

    // 6. Mode B AuthoritativeEffects (ClearTick / Custom remove+emit) reflected accurately into
    //    SpeculativeEffectReconciler, plus manual reset()!
    let mut mode_b: AuthoritativeSession<_, u32, AudioCue> =
        AuthoritativeSession::new(RollbackConfig::new(2, 0, 8, 0), 0).unwrap();
    let mut mb_world = CueBackend::default();
    mode_b.initialize(&mut mb_world, 202).unwrap();
    let mut mb_rec = SpeculativeEffectReconciler::new();
    let mut mb_evs = Vec::new();

    for i in [2u32, 1] {
        mode_b.submit_local_input(i).unwrap();
        mode_b
            .execute_advance(&mut mb_world, &pred, &mut sink)
            .unwrap();
    }
    mode_b
        .sync_and_prune_effects(&mut mb_rec, |ev| mb_evs.push(ev))
        .unwrap();
    assert_eq!(mb_rec.active_speculative_len(), 3);

    // Mode B authoritative patch on tick 0 removes ordinal 0 (Gunshot) and replaces ordinal 1 (HitSpark(2 -> 9)).
    mb_evs.clear();
    mode_b
        .execute_authoritative_reconcile(
            &mut mb_world,
            ScopeId::DEFAULT,
            CompletedTick(0),
            |_tick, _b| Ok(()),
            EffectReconcile::Custom(&mut |eff| {
                eff.remove(p0, 0);
                eff.emit(p0, 1, AudioCue::HitSpark(9));
            }),
            &pred,
            &mut sink,
        )
        .unwrap();
    mode_b
        .sync_and_prune_effects(&mut mb_rec, |ev| mb_evs.push(ev))
        .unwrap();
    assert_eq!(
        mb_evs,
        vec![
            SpeculativeEffectEvent::Canceled {
                id: id_of(0, p0, 0),
                previous: AudioCue::Gunshot(10),
            },
            SpeculativeEffectEvent::Replaced {
                id: id_of(0, p0, 1),
                previous: AudioCue::HitSpark(2),
                current: AudioCue::HitSpark(9),
            },
            SpeculativeEffectEvent::Confirmed {
                id: id_of(0, p0, 1),
                effect: AudioCue::HitSpark(9),
                was_predicted: true,
            },
        ]
    );
    // Tick 1 Gunshot(10) stays active speculative; calling reset() cancels and detaches cleanly.
    assert_eq!(mb_rec.active_speculative_len(), 1);
    let mut reset_canceled = Vec::new();
    mb_rec.reset(|id, eff| reset_canceled.push((id, eff)));
    assert_eq!(
        reset_canceled,
        vec![(id_of(1, p0, 0), AudioCue::Gunshot(10))]
    );
    assert_eq!(mb_rec.active_speculative_len(), 0);
    assert_eq!(mb_rec.last_confirmed(), None);

    // 7. Partial drain_confirmed & cross-epoch AlreadyDrained regressions (Codex P2-2 & P2-3):
    let mut q = ConfirmedEffectQueue::new();
    q.emit_live(id_of(0, p0, 0), AudioCue::Gunshot(10));
    q.emit_live(id_of(0, p0, 1), AudioCue::HitSpark(2));
    // Dropping drain_confirmed iterator without consuming anything must NOT trigger AlreadyDrained!
    let mut attached_zero = SpeculativeEffectReconciler::new();
    let mut evs0 = Vec::new();
    attached_zero.sync(&q, None, |e| evs0.push(e)).unwrap();
    let _ = q.drain_confirmed(CompletedTick(0));
    evs0.clear();
    attached_zero
        .sync(&q, Some(CompletedTick(0)), |e| evs0.push(e))
        .unwrap();
    assert_eq!(evs0.len(), 2);

    // Partially draining 1 of 2 items leaves item B in pending: a freshly attached reconciler
    // MUST deliver item B instead of skipping and deleting it!
    let first = q.drain_confirmed(CompletedTick(0)).next();
    assert_eq!(first, Some((id_of(0, p0, 0), AudioCue::Gunshot(10))));
    let mut fresh = SpeculativeEffectReconciler::new();
    let mut fresh_evs = Vec::new();
    fresh
        .sync_and_prune(&mut q, Some(CompletedTick(0)), |e| fresh_evs.push(e))
        .unwrap();
    assert_eq!(
        fresh_evs,
        vec![SpeculativeEffectEvent::Confirmed {
            id: id_of(0, p0, 1),
            effect: AudioCue::HitSpark(2),
            was_predicted: false,
        }]
    );

    // Cross-epoch AlreadyDrained: both `rec_a` and `rec_b` are attached to epoch 0; epoch jumps to
    // 1, `rec_a` prunes tick 5, then `rec_b` tries to sync epoch 1 -> MUST return AlreadyDrained!
    let mut q2 = ConfirmedEffectQueue::new();
    let mut rec_a = SpeculativeEffectReconciler::new();
    let mut rec_b = SpeculativeEffectReconciler::new();
    rec_a.sync(&q2, None, |_| {}).unwrap();
    rec_b.sync(&q2, None, |_| {}).unwrap();
    q2.reset_all();
    q2.emit_live(id_of(5, p0, 0), AudioCue::Gunshot(7));
    rec_a
        .sync_and_prune(&mut q2, Some(CompletedTick(5)), |_| {})
        .unwrap();
    assert_eq!(
        rec_b.sync(&q2, Some(CompletedTick(5)), |_| {}),
        Err(EffectSyncError::AlreadyDrained {
            drained_through: CompletedTick(5),
            reconciler_confirmed: None,
        })
    );
}

#[test]
fn verify_remote_digest_prefers_settled_stage_history_over_live_diagnostics() {
    let mut cfg = RollbackConfig::new(1, 0, 8, 0);
    cfg.desync_policy = DesyncPolicy::DetectAndReport;
    let mut session: DeterministicSession<_, u32, SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    let mut b = HookedBackend::default();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;
    session.initialize(&mut b, 55).unwrap();

    // Advance 3 settled ticks so tick 0's stages are archived while `b.stage_digests()` holds tick 2.
    for i in 0..3u32 {
        session.submit_local_input(i).unwrap();
        session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    }
    let mut remote_stages_t0 = session
        .settled_log()
        .stage_digests(CompletedTick(0))
        .unwrap()
        .to_vec();
    remote_stages_t0[2].digest[0] ^= 0xFF;

    // Even when caller passes live `&b` (now at tick 2), verify_remote_digest MUST use tick 0's
    // archived settled stages and accurately report stage 2!
    let sample = RemoteDigestSample {
        peer: PeerId(2),
        tick: CompletedTick(0),
        basis_token: session.basis().token,
        digest: DigestKind::PerTick([0xFF; 32]),
        stage_digests: Some(&remote_stages_t0),
    };
    let outcome = session.verify_remote_digest(sample, Some(&b), &mut sink);
    assert!(matches!(
        outcome,
        DigestVerifyOutcome::Diverged(report) if report.first_divergent_stage == Some(2)
    ));
}

#[test]
fn mode_b_set_required_scopes_flushes_frontier_synchronously() {
    let mut cfg = RollbackConfig::new(1, 0, 8, 0);
    cfg.desync_policy = DesyncPolicy::DetectAndReport;
    let mut session: AuthoritativeSession<_, u32, SimulationPass> =
        AuthoritativeSession::new(cfg, 0).unwrap();
    let mut b = HookedBackend::default();
    let pred = RepeatLastInputPredictor;
    let mut sink = HookSink::default();
    session.initialize(&mut b, 88).unwrap();

    let (a, scope_b) = (ScopeId(1), ScopeId(2));
    session.set_required_scopes(&[a, scope_b], &mut sink);
    session.submit_local_input(1).unwrap();
    session.execute_advance(&mut b, &pred, &mut sink).unwrap();
    sink.hooks.clear();

    assert!(session.record_authoritative_cut(a, CompletedTick(0)));
    assert!(session.confirm_authoritative_reconciled(
        a,
        CompletedTick(0),
        AuthoritativeDigest::Unchanged,
        &mut sink,
    ));
    // Scope B still pending -> no frontier notification yet.
    assert!(sink.hooks.is_empty());

    // Narrowing required scopes to `[a]` commits tick 0 immediately and notifies Frontier(0) right away!
    session.set_required_scopes(&[a], &mut sink);
    assert_eq!(sink.hooks, vec![HookEvent::Frontier(CompletedTick(0))]);
}

#[test]
fn arena_desync_bisection_recovers_from_would_block_on_reliable_fallback() {
    let (mut left, mut right, mut a, mut b, _id) =
        make_diagnosed_pair(DesyncPolicy::Halt, 1, None, true);
    left.driver_mut().reliable_fallback = true;
    right.driver_mut().reliable_fallback = true;
    b.stage_fault = Some((8, 1));
    left.driver_mut().drop_digest_ticks = Some((3, 12));
    right.driver_mut().drop_digest_ticks = Some((3, 12));
    // First 2 probe sends AND responder's first 2 reply sends hit WouldBlock on ReliableFallback!
    left.driver_mut().would_block_next_probes = 2;
    right.driver_mut().would_block_next_replies = 2;

    let mut now = Timestamp::ZERO;
    let mut detected = None;
    let mut localized = None;

    for step in 0..16u64 {
        now = Timestamp::from_millis(step * 16 + 16);
        if left.session().status() == SessionStatus::Running {
            let _ = left.advance_local_frame(&mut a, step as u32, now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.advance_local_frame(&mut b, step as u32 + 10, now);
        }
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        if left.session().status() == SessionStatus::Running {
            let _ = left.flush_outbound(now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.flush_outbound(now);
        }
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        for ev in ev_a {
            match ev {
                ArenaRoomEvent::DesyncDetected(r) => detected = Some(r),
                ArenaRoomEvent::DesyncLocalized(r) => localized = Some(r),
                _ => {}
            }
        }
        if detected.is_some() {
            break;
        }
    }
    assert_eq!(detected.unwrap().detected_tick, CompletedTick(13));

    // Only advance 16ms per poll (nowhere near the 5s ReliableFallback timeout!) — both sender
    // and responder WouldBlock must retry cleanly on the next poll and still localize tick 8 / stage 1!
    for _ in 0..16 {
        now = now.saturating_add_micros(16_000);
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        for ev in ev_a {
            if let ArenaRoomEvent::DesyncLocalized(r) = ev {
                localized = Some(r);
            }
        }
        if localized.is_some() {
            break;
        }
    }
    let loc = localized.expect("WouldBlock on ReliableFallback must retry without 5s stall");
    assert_eq!(loc.last_matched_tick, Some(CompletedTick(7)));
    assert_eq!(loc.first_divergent_tick, Some(CompletedTick(8)));
    assert_eq!(loc.first_divergent_stage, Some(1));
}

#[test]
fn arena_desync_bisection_persistent_would_block_terminates_within_deadline() {
    let (mut left, mut right, mut a, mut b, _id) =
        make_diagnosed_pair(DesyncPolicy::Halt, 1, None, true);
    b.stage_fault = Some((8, 1));
    left.driver_mut().drop_digest_ticks = Some((3, 12));
    right.driver_mut().drop_digest_ticks = Some((3, 12));
    // Permanent WouldBlock on sender probes: bisection MUST terminate cleanly at the 5s deadline.
    left.driver_mut().would_block_next_probes = usize::MAX;

    let mut now = Timestamp::ZERO;
    let mut detected = None;
    let mut localized = None;

    for step in 0..16u64 {
        now = Timestamp::from_millis(step * 16 + 16);
        if left.session().status() == SessionStatus::Running {
            let _ = left.advance_local_frame(&mut a, step as u32, now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.advance_local_frame(&mut b, step as u32 + 10, now);
        }
        let mut ev_a = Vec::new();
        let mut ev_b = Vec::new();
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        let _ = right.poll(now, PollBudget::default(), &mut ev_b);
        if left.session().status() == SessionStatus::Running {
            let _ = left.flush_outbound(now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.flush_outbound(now);
        }
        let _ = left.poll(now, PollBudget::default(), &mut ev_a);
        for ev in ev_a {
            match ev {
                ArenaRoomEvent::DesyncDetected(r) => detected = Some(r),
                ArenaRoomEvent::DesyncLocalized(r) => localized = Some(r),
                _ => {}
            }
        }
        if detected.is_some() {
            break;
        }
    }
    assert!(detected.is_some());
    assert!(localized.is_none());

    // Advance past 5s backpressure deadline -> must finalize cleanly instead of looping forever.
    let mut ev_a = Vec::new();
    let _ = left.poll(now, PollBudget::default(), &mut ev_a);
    now = now.saturating_add_micros(5_100_000);
    let _ = left.poll(now, PollBudget::default(), &mut ev_a);
    for ev in ev_a {
        if let ArenaRoomEvent::DesyncLocalized(r) = ev {
            localized = Some(r);
        }
    }
    let loc = localized.expect("persistent WouldBlock must terminate at backpressure deadline");
    assert_eq!(loc.first_divergent_tick, None);
    assert_eq!(loc.first_divergent_stage, None);
}
