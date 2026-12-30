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
    hooks: Vec<HookEvent>,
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
    let mut sink = NoopTelemetrySink;

    // 1. Clean pre-mutation rejection before initialize fires zero hooks.
    assert!(session.execute_advance(&mut b, &pred, &mut sink).is_err());
    assert!(b.hooks.is_empty());

    session.initialize(&mut b, 7).unwrap();
    assert!(b.hooks.is_empty());

    // 2. Clean pre-mutation capture failure fires zero begin/abort hooks.
    session.submit_local_input(10).unwrap();
    b.fail_capture = true;
    let cap_abort = session
        .execute_advance(&mut b, &pred, &mut sink)
        .unwrap_err();
    assert_eq!(cap_abort.disposition, AbortDisposition::CleanPreMutation);
    assert!(b.hooks.is_empty());
    b.fail_capture = false;

    // 3. Normal speculative advance (remote 1 not confirmed yet -> no frontier advance).
    session
        .execute_advance_diagnosed(&mut b, &pred, &mut sink)
        .unwrap();
    assert_eq!(
        b.hooks,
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
    b.hooks.clear();

    // 4. Advance frame 1 speculatively too, then inject remote confirmation for frame 0 matching
    //    prediction -> UpToDate reconcile advances frontier WITHOUT starting a replay transaction!
    session.submit_local_input(20).unwrap();
    session
        .execute_advance_diagnosed(&mut b, &pred, &mut sink)
        .unwrap();
    b.hooks.clear();

    session.receive_remote_input(1, BeforeFrame(0), 0).unwrap();
    let rec = session
        .execute_reconcile_diagnosed(&mut b, &pred, &mut sink)
        .unwrap();
    assert_eq!(
        rec,
        ReconcileOutcome::UpToDate {
            committed: Some(CompletedTick(0))
        }
    );
    assert_eq!(b.hooks, vec![HookEvent::Frontier(CompletedTick(0))]);
    b.hooks.clear();

    // 5. TemporaryCheckpointExport while live (frame 2) is ahead of confirmed (frame 1):
    //    fires explicit TemporaryCheckpointExport bracket!
    let mut ckpt_bytes = Vec::new();
    let (ckpt_frame, ckpt_anchor) = session
        .export_portable_checkpoint(&mut b, &mut ckpt_bytes, &mut sink)
        .unwrap();
    assert_eq!(ckpt_frame, BeforeFrame(1));
    assert_eq!(
        b.hooks,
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
    b.hooks.clear();

    // 6. Half-success execute_advance: remote misprediction at frame 1 commits Reconcile
    //    (and advances frontier to tick 1), then live advance at frame 2 FAILS and rescues!
    session.receive_remote_input(1, BeforeFrame(1), 99).unwrap();
    session.submit_local_input(30).unwrap();
    b.fail_on_step = Some(2);
    let half_abort = session
        .execute_advance_diagnosed(&mut b, &pred, &mut sink)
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
    assert_strictly_balanced_brackets(&b.hooks);
    assert_eq!(
        b.hooks,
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
    b.hooks.clear();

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
        b.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::CheckpointInstall),
            HookEvent::Aborted(
                RollbackTransaction::CheckpointInstall,
                AbortDisposition::RescuedToPrePlan,
            ),
        ]
    );
    b.fail_decode = false;
    b.hooks.clear();

    // 8. Rescue failure during TemporaryCheckpointExport transitions to Poisoned and reports WorldMutated,
    //    followed by successful recovery via CheckpointInstall.
    session
        .execute_advance_diagnosed(&mut b, &pred, &mut sink)
        .unwrap();
    b.hooks.clear();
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
    assert_strictly_balanced_brackets(&b.hooks);
    assert!(matches!(
        b.hooks.as_slice(),
        [
            HookEvent::Begin(RollbackTransaction::TemporaryCheckpointExport { .. }),
            HookEvent::Aborted(
                RollbackTransaction::TemporaryCheckpointExport { .. },
                AbortDisposition::WorldMutated { .. },
            )
        ]
    ));
    b.fail_restore = false;
    b.hooks.clear();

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
        b.hooks.as_slice(),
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
    s2.initialize(&mut b2, 7).unwrap();
    s2.apply_portable_checkpoint(
        &mut b2,
        &ckpt_bytes,
        Some(ckpt_anchor),
        CheckpointDelayPolicy::SeedWithDefault,
        &mut sink,
    )
    .unwrap();
    assert_strictly_balanced_brackets(&b2.hooks);
    assert_eq!(
        b2.hooks,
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
    let mut sink = NoopTelemetrySink;
    session.initialize(&mut b, 99).unwrap();

    // Advance 3 speculative ticks.
    for i in 0..3u32 {
        session.submit_local_input(i).unwrap();
        session
            .execute_advance_diagnosed(&mut b, &pred, &mut sink)
            .unwrap();
    }
    b.hooks.clear();

    // Confirm tick 0 WITHOUT passing &mut b; then next UpToDate reconcile must flush Frontier(0)
    // once and never double-fire on a subsequent reconcile.
    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(0)));
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(0),
        AuthoritativeDigest::Unchanged,
    ));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(0)));
    session
        .execute_reconcile_diagnosed(&mut b, &pred, &mut sink)
        .unwrap();
    assert_eq!(b.hooks, vec![HookEvent::Frontier(CompletedTick(0))]);
    b.hooks.clear();

    session
        .execute_reconcile_diagnosed(&mut b, &pred, &mut sink)
        .unwrap();
    assert!(b.hooks.is_empty());

    // Authoritative patch on tick 1 replays frame 2 and commits tick 1 atomically with stage capture.
    session
        .execute_authoritative_reconcile_diagnosed(
            &mut b,
            ScopeId::DEFAULT,
            CompletedTick(1),
            |_tick, backend| {
                backend.sum = backend.sum.wrapping_add(1000);
                backend.stages = backend.make_stages(1, backend.sum, backend.sum);
                Ok(())
            },
            EffectReconcile::Keep,
            &pred,
            &mut sink,
        )
        .unwrap();
    assert_strictly_balanced_brackets(&b.hooks);
    assert_eq!(
        b.hooks,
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
    assert!(
        session
            .settled_log()
            .stage_digests(CompletedTick(1))
            .is_some()
    );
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
    let mut sink = NoopTelemetrySink;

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
    assert_strictly_balanced_brackets(&obs.hooks);
    assert_eq!(
        obs.hooks,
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
    obs.hooks.clear();

    // Checkpoint attach with wrong digest aborts cleanly; valid checkpoint commits cleanly.
    let mut ckpt_at_3 = Vec::new();
    truth.encode_checkpoint(&mut ckpt_at_3).unwrap();
    let bad_anchor = reelback_core::ReplayCheckpointAnchor {
        tick: CompletedTick(2),
        state_digest: [0xAA; 32],
        payload: ckpt_at_3.clone(),
    };
    assert_eq!(
        spectator.attach_checkpoint(&mut obs, &bad_anchor),
        Err(SpectatorError::DigestMismatch(CompletedTick(2)))
    );
    assert_eq!(
        obs.hooks,
        vec![
            HookEvent::Begin(RollbackTransaction::CheckpointInstall),
            HookEvent::Aborted(
                RollbackTransaction::CheckpointInstall,
                AbortDisposition::RescuedToPrePlan,
            ),
        ]
    );
    obs.hooks.clear();

    let good_anchor = reelback_core::ReplayCheckpointAnchor {
        tick: CompletedTick(2),
        state_digest: truth.state_digest().unwrap(),
        payload: ckpt_at_3,
    };
    spectator.attach_checkpoint(&mut obs, &good_anchor).unwrap();
    assert_eq!(
        obs.hooks,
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
            self.sent_probes += 1;
            if self.drop_next_probes > 0 {
                self.drop_next_probes -= 1;
                return Ok(());
            }
        }
        if msg.payload.first() == Some(&WIRE_TAG_ARENA_DESYNC_REPLY) {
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
        self.inner.capabilities(session)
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
        let _ = left.advance_local_frame_diagnosed(&mut a, step as u32, now);
        let _ = right.advance_local_frame_diagnosed(&mut b, step as u32 + 10, now);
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
            let _ = left.advance_local_frame_diagnosed(&mut a, step as u32, now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.advance_local_frame_diagnosed(&mut b, step as u32 + 100, now);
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
        let _ = left.advance_local_frame_diagnosed(&mut a, step as u32, now);
        let _ = right.advance_local_frame_diagnosed(&mut b, step as u32 + 5, now);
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
        let _ = left.advance_local_frame_diagnosed(&mut a, step as u32, now);
        let _ = right.advance_local_frame_diagnosed(&mut b, step as u32, now);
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
            let _ = left.advance_local_frame_diagnosed(&mut a, step as u32, now);
        }
        if right.session().status() == SessionStatus::Running {
            let _ = right.advance_local_frame_diagnosed(&mut b, step as u32 + 1, now);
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
    session
        .execute_advance_diagnosed(&mut b, &pred, &mut sink)
        .unwrap();
    assert!(session.stage_digests_at(CompletedTick(0)).is_some());

    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(0)));
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(0),
        AuthoritativeDigest::Corrected([0xAB; 32]),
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
