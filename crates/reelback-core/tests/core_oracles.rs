//! Core invariant & anti-Goodhart oracle tests for `reelback-core`.

use std::collections::{BTreeMap, BTreeSet};

use reelback_core::{
    AbortDisposition, AdvanceOutcome, AuthoritativeSession, BeforeFrame, CheckpointAnchor,
    CheckpointDelayPolicy, ClockDilationController, CompletedTick, ConfirmationCutPart,
    CutAssembler, DesyncPolicy, DeterministicSession, DigestVerifyOutcome, DualRadiusInterest,
    EffectId, EffectReconcile, EntityKey, FastAckMessage, InputBundleLimits, InputDelayController,
    InputQueue, InsertInputOutcome, InterestDecision, LagCompQuery, LagCompRay, Lane,
    NetworkEntityId, NoopTelemetrySink, OutboundMessage, PeerId, PeerInputAckState,
    PeerReplicationState, PollBudget, PortableCheckpoint, PresentationSmoother, QuarantineTable,
    ReconcileOutcome, ReconcileThresholds, ReconcileZone, ReliabilityOwner, RemoteDigestSample,
    RepeatLastInputPredictor, RollbackAbortReason, RollbackBackend, RollbackConfig,
    ScopeEpochTracker, ScopeId, SessionConfigError, SessionId, SessionStatus, ShadowTable,
    SubmitInputError, TelemetryEvent, TelemetrySink, Timestamp, TransportCapabilities,
    TransportDriver, TransportEvent, TransportMux, UnreliableCapability, classify_reconcile_zone,
    decay_analog_input_mode_b, pack_adaptive_input_bundle_into,
};
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, DecodeError, FieldDesc,
    FieldKind, SchemaTable, StateEncoding, ViewMask,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ToySnap {
    frame: BeforeFrame,
    state: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultKind {
    None,
    FailCapture,
    FailCaptureNth(usize),
    FailRestore,
    WrongRestore,
    WrongStep,
    FailStepAt(u64),
    FailDigestAt(u64),
    FailDecode,
}

struct ToyBackend {
    extra_effect: bool,
    frame: BeforeFrame,
    state: i64,
    fault: FaultKind,
    capture_calls: usize,
    digest_calls: std::cell::Cell<usize>,
    fail_rescue_restore: bool,
    allocated_snaps: usize,
    recycled_snaps: usize,
}

impl ToyBackend {
    fn new() -> Self {
        Self {
            extra_effect: false,
            frame: BeforeFrame::ZERO,
            state: 100,
            fault: FaultKind::None,
            capture_calls: 0,
            digest_calls: std::cell::Cell::new(0),
            fail_rescue_restore: false,
            allocated_snaps: 0,
            recycled_snaps: 0,
        }
    }
}

impl RollbackBackend for ToyBackend {
    type Effect = reelback_core::SimulationPass;
    type Snapshot = ToySnap;
    type Input = i32;
    type Error = &'static str;

    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(self.frame)
    }

    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        self.capture_calls += 1;
        if self.fault == FaultKind::FailCapture {
            self.fault = FaultKind::None;
            return Err("injected capture fault");
        }
        if self.fault == FaultKind::FailCaptureNth(self.capture_calls) {
            self.fault = FaultKind::None;
            return Err("injected nth capture fault");
        }
        if slot.is_none() {
            self.allocated_snaps += 1;
        }
        *slot = Some(ToySnap {
            frame: self.frame,
            state: self.state,
        });
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        if self.fault == FaultKind::FailRestore {
            self.fault = FaultKind::None;
            return Err("injected restore fault");
        }
        if self.fail_rescue_restore {
            return Err("injected rescue restore fault");
        }
        self.frame = snapshot.frame;
        if self.fault == FaultKind::WrongRestore {
            self.fault = FaultKind::None;
            self.frame = BeforeFrame(77);
        }
        self.state = snapshot.state;
        Ok(())
    }

    fn recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>) {
        if slot.take().is_some() {
            self.recycled_snaps += 1;
        }
    }

    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[Self::Input],
        ctx: &mut reelback_core::StepContext<'_, Self::Effect>,
    ) -> Result<(), Self::Error> {
        assert_eq!(ctx.frame, frame);
        ctx.emit(
            EntityKey::new(NetworkEntityId::new(1).unwrap(), 0),
            0,
            ctx.pass,
        );
        if self.extra_effect && frame.get() == 0 {
            ctx.emit(
                EntityKey::new(NetworkEntityId::new(2).unwrap(), 0),
                0,
                ctx.pass,
            );
        }
        if self.fault == FaultKind::FailStepAt(frame.get()) {
            self.fault = FaultKind::None;
            self.state = -999_999;
            self.frame = BeforeFrame(frame.get() + 1);
            return Err("injected step fault");
        }
        assert_eq!(self.frame, frame);
        let sum: i64 = inputs.iter().map(|&v| i64::from(v)).sum();
        self.state = self
            .state
            .wrapping_mul(3)
            .wrapping_add(sum)
            .wrapping_add(frame.get() as i64);
        self.frame = BeforeFrame(frame.get() + 1);
        if self.fault == FaultKind::WrongStep {
            self.fault = FaultKind::None;
            self.frame = BeforeFrame(77);
        }
        Ok(())
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        self.digest_calls.set(self.digest_calls.get() + 1);
        if self.fault == FaultKind::FailDigestAt(self.frame.get()) {
            return Err("injected digest fault");
        }
        let mut h = blake3::Hasher::new();
        h.update(&self.frame.get().to_le_bytes());
        h.update(&self.state.to_le_bytes());
        Ok(*h.finalize().as_bytes())
    }
}

impl PortableCheckpoint for ToyBackend {
    type Error = &'static str;

    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        out.extend_from_slice(&self.frame.get().to_le_bytes());
        out.extend_from_slice(&self.state.to_le_bytes());
        Ok(self.frame)
    }

    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
        if self.fault == FaultKind::FailDecode {
            self.fault = FaultKind::None;
            return Err("injected decode fault");
        }
        if bytes.len() != 16 {
            return Err("invalid checkpoint len");
        }
        let f = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let s = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
        self.frame = BeforeFrame(f);
        self.state = s;
        Ok(self.frame)
    }
}

fn default_cfg() -> RollbackConfig {
    RollbackConfig {
        player_count: 2,
        local_player: 0,
        max_prediction: 6,
        max_input_delay: 4,
        initial_input_delay: 0,
        snapshot_capacity: 8,
        input_capacity: 16,
        settled_log_capacity: 64,
        digest_interval: ::core::num::NonZeroU32::new(1),
        desync_policy: DesyncPolicy::Halt,
    }
}

struct RecordingSink {
    events: Vec<TelemetryEvent>,
}

impl TelemetrySink for RecordingSink {
    fn on_event(&mut self, event: TelemetryEvent) {
        self.events.push(event);
    }
}

#[test]
fn transactional_rollback_fault_injection_rescues_cleanly_and_poisons_when_rescue_fails() {
    let mut backend = ToyBackend::new();
    let mut session: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(default_cfg(), 0).unwrap();
    session.initialize(&mut backend, 0xDEAD_BEEF).unwrap();
    let predictor = RepeatLastInputPredictor;
    let mut sink = RecordingSink { events: Vec::new() };

    for f in 0..5 {
        session.submit_local_input(f + 1).unwrap();

        let out = session
            .execute_advance(&mut backend, &predictor, &mut sink)
            .unwrap();
        assert!(matches!(out, AdvanceOutcome::Advanced { .. }));
    }
    let pre_plan_state = backend.state;
    let pre_plan_frame = backend.frame;
    assert_eq!(pre_plan_frame, BeforeFrame(5));
    assert_eq!(session.effects().pending_len(), 5);

    assert!(!matches!(
        session.receive_remote_input(1, BeforeFrame(0), 0),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    assert!(matches!(
        session.receive_remote_input(1, BeforeFrame(1), 7),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    assert_eq!(session.pending_rollback_frame(), Some(BeforeFrame(1)));

    // A failed capture leaves the live effects and prediction ledger untouched.

    backend.fault = FaultKind::FailCapture;
    let cap_abort = session
        .execute_reconcile(&mut backend, &predictor, &mut sink)
        .unwrap_err();
    assert_eq!(cap_abort.disposition, AbortDisposition::CleanPreMutation);
    assert_eq!(backend.state, pre_plan_state);

    // Mid-replay step failure at frame 3 rescues host & preserves pre-plan effects and the prediction ledger.

    backend.fault = FaultKind::FailStepAt(3);
    let abort = session
        .execute_reconcile(&mut backend, &predictor, &mut sink)
        .unwrap_err();
    assert_eq!(abort.disposition, AbortDisposition::RescuedToPrePlan);
    assert!(matches!(
        abort.reason,
        RollbackAbortReason::Backend("injected step fault")
    ));
    assert_eq!(backend.frame, pre_plan_frame);
    assert_eq!(backend.state, pre_plan_state);
    assert_eq!(session.status(), SessionStatus::Running);
    assert_eq!(session.effects().pending_len(), 5);

    // The next replay publishes exactly one effect per step.
    let rec = session
        .execute_reconcile(&mut backend, &predictor, &mut sink)
        .unwrap();
    assert!(matches!(
        rec,
        ReconcileOutcome::Replayed {
            restore_frame: BeforeFrame(1),
            replayed_steps: 4,
            ..
        }
    ));
    // Partial confirmation (only remote frames 0 & 1 arrived) MUST NOT advance frontier past tick 1!
    assert_eq!(session.frontier().received(), Some(CompletedTick(1)));
    assert_eq!(session.frontier().materialized(), Some(CompletedTick(1)));
    assert_eq!(session.frontier().reconciled(), Some(CompletedTick(1)));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(1)));
    // Frame 0 effect survives commit_staged(BeforeFrame(1)); frames 1..5 were replaced on the new branch.
    let drained = session.drain_confirmed_effects().collect::<Vec<_>>();
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0].0.frame, BeforeFrame(0));
    assert_eq!(session.effects().pending_len(), 3);

    let mut truth = ToyBackend::new();
    for f in 0..5 {
        let p1 = if f >= 1 { 7 } else { 0 };
        truth
            .step(
                BeforeFrame(f),
                &[f as i32 + 1, p1],
                &mut reelback_core::StepContext::new(
                    BeforeFrame(f),
                    reelback_core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
    }
    assert_eq!(backend.state, truth.state);
    assert_eq!(
        backend.state_digest().unwrap(),
        truth.state_digest().unwrap()
    );

    // Test unrescued failure -> fail-closed Poisoned!
    assert!(matches!(
        session.receive_remote_input(1, BeforeFrame(2), 99),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    backend.fault = FaultKind::FailStepAt(3);
    backend.fail_rescue_restore = true;
    let poison_abort = session
        .execute_reconcile(&mut backend, &predictor, &mut sink)
        .unwrap_err();
    assert!(matches!(
        poison_abort.disposition,
        AbortDisposition::WorldMutated { .. }
    ));
    assert_eq!(session.status(), SessionStatus::Poisoned);

    let err = session
        .execute_advance(&mut backend, &predictor, &mut sink)
        .unwrap_err();
    assert_eq!(
        err.reason,
        RollbackAbortReason::InvalidStatus(SessionStatus::Poisoned)
    );

    assert!(matches!(
        session.initialize(&mut backend, 0xDEAD_BEEF),
        Err(reelback_core::SessionError::InvalidStatus(
            SessionStatus::Poisoned
        ))
    ));
    // PortableCheckpoint recovers cleanly from Poisoned with shared anchor!
    let mut ckpt_bytes = Vec::new();
    truth.encode_checkpoint(&mut ckpt_bytes).unwrap();
    backend.fail_rescue_restore = false;
    let recovered = session
        .apply_portable_checkpoint(
            &mut backend,
            &ckpt_bytes,
            Some(CheckpointAnchor {
                basis: session.basis(),
                running_prefix: session.settled_log().running_prefix(),
            }),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap();
    assert_eq!(recovered, BeforeFrame(5));
    assert_eq!(session.status(), SessionStatus::Running);
    assert_eq!(backend.state, truth.state);

    session.close(&mut backend);
    assert_eq!(backend.allocated_snaps, backend.recycled_snaps);
}

#[test]
fn codex_p0_min_capacity_input_retention_never_evicts_unreplayed_frames() {
    // Exact Codex P0-1 counterexample: max_prediction=2, max_input_delay=0, input_capacity=3.
    let cfg = RollbackConfig {
        player_count: 2,
        local_player: 0,
        max_prediction: 2,
        max_input_delay: 0,
        initial_input_delay: 0,
        snapshot_capacity: 3,
        input_capacity: 3,
        settled_log_capacity: 16,
        digest_interval: ::core::num::NonZeroU32::new(1),
        desync_policy: DesyncPolicy::Halt,
    };
    let mut backend = ToyBackend::new();
    let mut session: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    session.initialize(&mut backend, 0xDEAD_BEEF).unwrap();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    // Predict frames 0 and 1 with local=0, remote predicted=0.
    session.submit_local_input(0).unwrap();
    session
        .execute_advance(&mut backend, &pred, &mut sink)
        .unwrap();
    session.submit_local_input(0).unwrap();
    session
        .execute_advance(&mut backend, &pred, &mut sink)
        .unwrap();

    // Receive remote frames 0..=3 = [7, 8, 9, 10] in one burst before replay!
    assert!(matches!(
        session.receive_remote_input(1, BeforeFrame(0), 7),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    assert!(matches!(
        session.receive_remote_input(1, BeforeFrame(1), 8),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    let _ = session.receive_remote_input(1, BeforeFrame(2), 9);
    let _ = session.receive_remote_input(1, BeforeFrame(3), 10);

    session
        .execute_reconcile(&mut backend, &pred, &mut sink)
        .unwrap();
    // Exact ToyBackend ground truth: frame 0 => 100*3 + 7 + 0 = 307; frame 1 => 307*3 + 8 + 1 = 930!
    assert_eq!(backend.state, 930);
    session.close(&mut backend);
}

#[test]
fn codex_p0_portable_checkpoint_is_transactional_seeds_delay_and_syncs_basis() {
    let mut cfg = default_cfg();
    cfg.initial_input_delay = 2;
    let mut host_a = ToyBackend::new();
    let mut sess_a: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    sess_a.initialize(&mut host_a, 0xDEAD_BEEF).unwrap();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    // Advance host_a to frame 5.
    for f in 0..5u64 {
        let _ = sess_a.submit_local_input(f as i32 + 1).unwrap();
        let _ = sess_a.receive_remote_input(1, BeforeFrame(f), 2);
        sess_a
            .execute_advance(&mut host_a, &pred, &mut sink)
            .unwrap();
    }
    let mut ckpt = Vec::new();
    let (ckpt_frame, shared_anchor) = sess_a
        .export_portable_checkpoint(&mut host_a, &mut ckpt, &mut NoopTelemetrySink)
        .unwrap();
    assert_eq!(ckpt_frame, BeforeFrame(5));

    // Host B running at frame 5 with different state attempts checkpoint install, but `state_digest` fails!
    let mut host_b = ToyBackend::new();
    let mut sess_b: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    sess_b.initialize(&mut host_b, 0xDEAD_BEEF).unwrap();
    for f in 0..5u64 {
        let _ = sess_b.submit_local_input(10).unwrap();
        let _ = sess_b.receive_remote_input(1, BeforeFrame(f), 10);
        sess_b
            .execute_advance(&mut host_b, &pred, &mut sink)
            .unwrap();
    }
    let pre_state_b = host_b.state;
    host_b.fault = FaultKind::FailDigestAt(5);
    let err = sess_b
        .apply_portable_checkpoint(
            &mut host_b,
            &ckpt,
            Some(shared_anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(err.disposition, AbortDisposition::RescuedToPrePlan);
    assert_eq!(host_b.state, pre_state_b);
    assert_eq!(sess_b.status(), SessionStatus::Running);

    // Retry cleanly: succeeds, seeds [5, 6] local delay frames (no permanent gap!), and matches basis!
    host_b.fault = FaultKind::None;
    let installed = sess_b
        .apply_portable_checkpoint(
            &mut host_b,
            &ckpt,
            Some(shared_anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap();
    assert_eq!(installed, BeforeFrame(5));
    assert_eq!(sess_b.basis(), shared_anchor.basis);
    // Next local submission targets frame 7 (5 + delay 2); frames 5 & 6 were seeded automatically!
    let (f7, _) = sess_b.submit_local_input(3).unwrap();
    assert_eq!(f7, BeforeFrame(7));
    let _ = sess_b.receive_remote_input(1, BeforeFrame(5), 2);
    assert_eq!(sess_b.all_players_confirmed_through(), Some(BeforeFrame(5)));

    sess_a.close(&mut host_a);
    sess_b.close(&mut host_b);
}

#[test]
fn codex_p0_mode_b_requires_authoritative_cut() {
    // Mode B single-player session MUST NOT advance `committed` from local input alone!
    let mut mode_b = default_cfg();
    mode_b.player_count = 1;
    let mut backend = ToyBackend::new();
    let mut session: AuthoritativeSession<ToySnap, i32, reelback_core::SimulationPass> =
        AuthoritativeSession::new(mode_b, 0).unwrap();
    session.initialize(&mut backend, 0xDEAD_BEEF).unwrap();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(0)));
    assert!(!session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Corrected([4; 32])
    ));
    session.submit_local_input(42).unwrap();
    let out = session
        .execute_advance(&mut backend, &pred, &mut sink)
        .unwrap();
    assert!(matches!(
        out,
        AdvanceOutcome::Advanced {
            committed: None,
            ..
        }
    ));
    assert_eq!(session.frontier().committed(), None);

    // Only once authoritative cut materializes AND reconciles does `committed` advance!
    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(0)));
    assert_eq!(session.frontier().committed(), None);
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Unchanged,
    ));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(0)));
    session.close(&mut backend);
}

#[test]
fn p1_lockstep_zero_prediction_conflicting_duplicate_and_causal_input_queue() {
    // 1. Lockstep `max_prediction == 0` advances cleanly when all inputs confirmed.
    let mut lock_cfg = default_cfg();
    lock_cfg.max_prediction = 0;
    lock_cfg.snapshot_capacity = 1;
    lock_cfg.input_capacity = 8;
    let mut backend = ToyBackend::new();
    let mut session: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(lock_cfg, 0).unwrap();
    session.initialize(&mut backend, 0xDEAD_BEEF).unwrap();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    session.submit_local_input(5).unwrap();
    // Conflicting duplicate for same frame MUST return error and NOT overwrite the local confirmation!
    assert_eq!(
        session.submit_local_input(99),
        Err(SubmitInputError::ConflictingDuplicate)
    );
    assert_eq!(session.local_input(BeforeFrame(0)), Some(&5));
    // Identical duplicate is idempotent.
    assert_eq!(session.submit_local_input(5), Ok((BeforeFrame(0), 5)));

    // Without remote input, lockstep waits.
    assert_eq!(
        session
            .execute_advance(&mut backend, &pred, &mut sink)
            .unwrap(),
        AdvanceOutcome::WaitingForInputs
    );
    // Once remote input arrives, even with zero misprediction, execute_reconcile unblocks Running!
    assert!(!matches!(
        session.receive_remote_input(1, BeforeFrame(0), 3),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    session
        .execute_reconcile(&mut backend, &pred, &mut sink)
        .unwrap();
    assert_eq!(session.status(), SessionStatus::Running);
    assert!(matches!(
        session
            .execute_advance(&mut backend, &pred, &mut sink)
            .unwrap(),
        AdvanceOutcome::Advanced {
            stepped_frame: BeforeFrame(0),
            committed: Some(CompletedTick(0)),
            ..
        }
    ));
    session.close(&mut backend);

    // 2. InputQueue rejects OOM future spam and NEVER predicts from future frames!
    let mut q = InputQueue::new(8, BeforeFrame::ZERO);
    assert_eq!(
        q.insert_confirmed(BeforeFrame(5), 42),
        InsertInputOutcome::Inserted {
            mispredicted: false
        }
    );
    // Out-of-window spam rejected!
    assert_eq!(
        q.insert_confirmed(BeforeFrame(1000), 1),
        InsertInputOutcome::OutOfWindow
    );
    // Predicting frame 0 MUST use default_input (0), NOT future frame 5's value (42)!
    let (val, used_pred) = q.peek_for_sim(1, BeforeFrame(0), &pred, &0).unwrap();
    assert_eq!(val, 0);
    assert_eq!(used_pred, Some(0));
}

#[test]
fn reconcile_operates_while_paused_at_max_prediction_window() {
    let mut backend = ToyBackend::new();
    let mut cfg = default_cfg();
    cfg.max_prediction = 3;
    cfg.snapshot_capacity = 4;
    let mut session: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    session.initialize(&mut backend, 0xDEAD_BEEF).unwrap();
    let predictor = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    for f in 0..3 {
        session.submit_local_input(f).unwrap();
        assert!(matches!(
            session
                .execute_advance(&mut backend, &predictor, &mut sink)
                .unwrap(),
            AdvanceOutcome::Advanced { .. }
        ));
    }
    session.submit_local_input(3).unwrap();
    assert_eq!(
        session
            .execute_advance(&mut backend, &predictor, &mut sink)
            .unwrap(),
        AdvanceOutcome::WaitingForInputs
    );
    assert_eq!(session.status(), SessionStatus::WaitingForInputs);

    assert!(matches!(
        session.receive_remote_input(1, BeforeFrame(0), 5),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    let out = session
        .execute_reconcile(&mut backend, &predictor, &mut sink)
        .unwrap();
    assert!(matches!(
        out,
        ReconcileOutcome::Replayed {
            restore_frame: BeforeFrame(0),
            replayed_steps: 3,
            committed: Some(CompletedTick(0)),
        }
    ));
    assert_eq!(session.status(), SessionStatus::Running);
    session.close(&mut backend);
}

#[test]
fn mode_a_input_ack_mtu_shrink_reliable_cursor_and_delay_filler() {
    let mut backend = ToyBackend::new();
    let mut session: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(default_cfg(), 0).unwrap();
    session.initialize(&mut backend, 0xDEAD_BEEF).unwrap();

    let mut local_hist = BTreeMap::new();
    for f in 0..=8u64 {
        local_hist.insert(BeforeFrame(f), f as i32 * 10);
    }
    let mut remote_q = InputQueue::new(32, BeforeFrame::ZERO);
    for f in [0u64, 1, 5, 6, 7, 8] {
        let _ = remote_q.insert_confirmed(BeforeFrame(f), f as i32 * 10);
    }

    let ack_msg = remote_q.build_input_ack(1);
    let wire_msg = ack_msg.into_fast_message().unwrap();
    assert_eq!(wire_msg.lane, Lane::UnreliableFast);
    let decoded = FastAckMessage::decode(&wire_msg.payload).unwrap();
    assert_eq!(decoded, ack_msg);

    let mut peer_ack = PeerInputAckState::default();
    peer_ack.apply_ack(BeforeFrame::ZERO, decoded);

    let datagram_caps = TransportCapabilities {
        unreliable: UnreliableCapability::Datagram,
        bulk: reelback_core::BulkCapability::MultiplexedLongStreams,
        reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
        encrypted: true,
        native_telemetry: true,
    };

    // Extreme MTU shrink: only 2 frames fit -> prioritizes oldest gap (2) + newest unacked (4).
    let mut bundle = Vec::new();
    pack_adaptive_input_bundle_into(
        &local_hist,
        BeforeFrame::ZERO,
        &peer_ack,
        &datagram_caps,
        InputBundleLimits {
            desired_redundancy: 8,
            max_payload_bytes: 32,
            header_bytes: 16,
        },
        |_| 8,
        &mut bundle,
    );
    assert_eq!(bundle.len(), 2);
    assert_eq!(bundle[0], BeforeFrame(2));
    assert_eq!(bundle[1], BeforeFrame(4));

    // ReliableFallback (wss://) advances `last_sent_reliable` cursor without stop-and-wait stall!
    let ws_caps = TransportCapabilities {
        unreliable: UnreliableCapability::ReliableFallback,
        ..datagram_caps
    };
    assert_eq!(ws_caps.effective_input_redundancy(8), 1);
    let mut ws_ack = PeerInputAckState::default();
    let limits = InputBundleLimits {
        desired_redundancy: 8,
        max_payload_bytes: 1200,
        header_bytes: 16,
    };
    // Even with zero incoming InputAck, ReliableFallback streams frames 0, 1, 2 in order once each!
    for expected_f in 0..3u64 {
        let b = {
            let mut selected = Vec::new();
            pack_adaptive_input_bundle_into(
                &local_hist,
                BeforeFrame::ZERO,
                &ws_ack,
                &ws_caps,
                limits,
                |_| 8,
                &mut selected,
            );
            selected
        };
        assert_eq!(b.len(), 1);
        assert_eq!(b[0], BeforeFrame(expected_f));
        ws_ack.mark_reliable_sent(b[0]);
    }

    local_hist.remove(&BeforeFrame(3));
    assert!(
        {
            let mut selected = Vec::new();
            pack_adaptive_input_bundle_into(
                &local_hist,
                BeforeFrame::ZERO,
                &ws_ack,
                &ws_caps,
                limits,
                |_| 8,
                &mut selected,
            );
            selected
        }
        .is_empty()
    );
    local_hist.insert(BeforeFrame(3), 30);
    assert_eq!(
        {
            let mut selected = Vec::new();
            pack_adaptive_input_bundle_into(
                &local_hist,
                BeforeFrame::ZERO,
                &ws_ack,
                &ws_caps,
                limits,
                |_| 8,
                &mut selected,
            );
            selected
        },
        [BeforeFrame(3)]
    );
    let fillers = session.increase_input_delay(3, &0);
    assert_eq!(fillers.len(), 3);
    assert_eq!(fillers[0].0, BeforeFrame(0));
    assert_eq!(fillers[2].0, BeforeFrame(2));
    session.close(&mut backend);
}

#[test]
fn settled_prefix_log_pinpoints_first_divergent_tick_and_reports_explicit_outcome() {
    let mut b1 = ToyBackend::new();
    let mut b2 = ToyBackend::new();
    let mut s1: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(default_cfg(), 0).unwrap();
    let mut s2: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(default_cfg(), 0).unwrap();
    s1.initialize(&mut b1, 0xDEAD_BEEF).unwrap();
    s2.initialize(&mut b2, 0xDEAD_BEEF).unwrap();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    for f in 0..12u64 {
        s1.submit_local_input(f as i32).unwrap();
        let _ = s1.receive_remote_input(1, BeforeFrame(f), 1);
        s2.submit_local_input(f as i32).unwrap();
        let _ = s2.receive_remote_input(1, BeforeFrame(f), 1);

        if f == 7 {
            b2.state ^= 0x1;
        }
        s1.execute_advance(&mut b1, &pred, &mut sink).unwrap();
        s2.execute_advance(&mut b2, &pred, &mut sink).unwrap();
    }

    // Reverse input order to verify `locate_first_divergence` handles unsorted wire prefixes cleanly.
    let remote_prefixes: Vec<(CompletedTick, [u8; 32])> = (0..12u64)
        .rev()
        .map(|t| {
            let e = s2.settled_log().get(CompletedTick(t)).unwrap();
            (e.tick, e.cumulative_prefix)
        })
        .collect();
    let first_div = s1
        .settled_log()
        .locate_first_divergence(s1.basis().token, &remote_prefixes)
        .unwrap();
    assert_eq!(first_div, CompletedTick(7));

    let bad = s2.settled_log().get(CompletedTick(9)).unwrap();
    // Basis mismatch returns explicit BasisMismatch instead of silent None!
    assert!(matches!(
        s1.verify_remote_digest(
            RemoteDigestSample {
                peer: PeerId(2),
                tick: CompletedTick(9),
                digest: reelback_core::DigestKind::PerTick(bad.state_digest),
                basis_token: bad.basis_token ^ 1,
                stage_digests: None,
            },
            None,
            &mut sink,
        ),
        DigestVerifyOutcome::BasisMismatch { .. }
    ));

    // Matching basis detects divergence without fabricating `first_divergent_tick` or stage!
    let outcome = s1.verify_remote_digest(
        RemoteDigestSample {
            peer: PeerId(2),
            tick: CompletedTick(9),
            digest: reelback_core::DigestKind::PerTick(bad.state_digest),
            basis_token: bad.basis_token,
            stage_digests: None,
        },
        None,
        &mut sink,
    );
    match outcome {
        DigestVerifyOutcome::Diverged(report) => {
            assert_eq!(report.detected_tick, CompletedTick(9));
            assert_eq!(report.first_divergent_tick, None);
            assert_eq!(report.first_divergent_stage, None);
        }
        other => panic!("expected Diverged, got {other:?}"),
    }
    assert_eq!(s1.status(), SessionStatus::Halted);

    s1.close(&mut b1);
    s2.close(&mut b2);
}

#[test]
fn mode_b_view_demotion_repromotion_stale_ack_sleeping_debt_race_and_arena_reuse() {
    static FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("hp_public", FieldKind::BoundedU32 { min: 0, max: 1023 })
            .with_view(ViewMask::PUBLIC)
            .with_residual_bits(5),
        FieldDesc::new(
            "secret_ammo_owner",
            FieldKind::BoundedU32 { min: 0, max: 4095 },
        )
        .with_view(ViewMask::OWNER)
        .with_residual_bits(5),
    ];
    let schema = ComponentSchema::new("ActorState", 1, &FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let entity = EntityKey::new(NetworkEntityId::new(42).unwrap(), 0);
    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(7));
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    let both_views = ViewMask::PUBLIC.union(ViewMask::OWNER);

    // 1. Tick 1: Peer owns entity (PUBLIC|OWNER) -> decodes (10, 10) and ACKs.
    shadow
        .upsert(
            &schemas,
            entity,
            comp_id,
            CompletedTick(1),
            &[10, 10],
            false,
        )
        .unwrap();
    let mut buf = [0u8; 64];
    let mut w = BitWriter::new(&mut buf);
    let (enc1, meta1) = peer
        .encode_component_for_peer(&shadow, &schemas, entity, comp_id, both_views, &mut w)
        .unwrap();
    assert_eq!(enc1, StateEncoding::Full);
    let len1 = w.finish().unwrap();
    let b1 = peer.record_sent_batch(vec![meta1]).unwrap();
    let mut client_words = [0u32; 2];
    let mut r1 = BitReader::new(&buf[..len1]);
    reelback_core::decode_component_record(
        &schemas,
        comp_id,
        both_views,
        None,
        &mut r1,
        &mut budget,
        &mut client_words,
    )
    .unwrap();
    assert_eq!(client_words, [10, 10]);
    assert_eq!(peer.on_state_ack(b1, 1), 1);

    // 2. Tick 2: Peer DEMOTED to PUBLIC; server updates to (20, 50). Client receives PUBLIC only!
    shadow
        .upsert(
            &schemas,
            entity,
            comp_id,
            CompletedTick(2),
            &[20, 50],
            false,
        )
        .unwrap();
    let mut buf2 = [0u8; 64];
    let mut w2 = BitWriter::new(&mut buf2);
    let (_, meta2) = peer
        .encode_component_for_peer(
            &shadow,
            &schemas,
            entity,
            comp_id,
            ViewMask::PUBLIC,
            &mut w2,
        )
        .unwrap();
    let len2 = w2.finish().unwrap();
    let b2 = peer.record_sent_batch(vec![meta2]).unwrap();
    let prev = client_words;
    let mut r2 = BitReader::new(&buf2[..len2]);
    reelback_core::decode_component_record(
        &schemas,
        comp_id,
        ViewMask::PUBLIC,
        Some((&prev, both_views)),
        &mut r2,
        &mut budget,
        &mut client_words,
    )
    .unwrap();
    assert_eq!(client_words, [20, 0]); // Demotion discards hidden OWNER words.
    assert_eq!(peer.on_state_ack(b2, 1), 1);
    // acked_view_mask MUST now be replaced with PUBLIC (NOT unioned with stale OWNER!).
    assert_eq!(
        peer.baseline(entity, comp_id).unwrap().acked_view_mask,
        ViewMask::PUBLIC
    );

    // 3. Tick 3: Peer RE-PROMOTED to PUBLIC|OWNER; ammo changes 50 -> 51.
    // Server MUST force absolute encoding of ammo=51 because the previous view was PUBLIC.
    shadow
        .upsert(
            &schemas,
            entity,
            comp_id,
            CompletedTick(3),
            &[20, 51],
            false,
        )
        .unwrap();
    assert!(peer.needs_send(&shadow, entity, comp_id, both_views));
    let mut buf3 = [0u8; 64];
    let mut w3 = BitWriter::new(&mut buf3);
    let (enc3, meta3) = peer
        .encode_component_for_peer(&shadow, &schemas, entity, comp_id, both_views, &mut w3)
        .unwrap();
    assert_eq!(enc3, StateEncoding::Delta);
    let len3 = w3.finish().unwrap();
    let b3 = peer.record_sent_batch(vec![meta3]).unwrap();
    let prev3 = client_words;
    // A receiver missing the inherited public field cannot decode this promotion.
    assert!(
        reelback_core::decode_component_record(
            &schemas,
            comp_id,
            both_views,
            Some((&prev3, ViewMask::OWNER)),
            &mut BitReader::new(&buf3[..len3]),
            &mut BudgetTracker::new(DecodeBudget::default()),
            &mut [0; 2],
        )
        .is_err()
    );
    let mut r3 = BitReader::new(&buf3[..len3]);
    reelback_core::decode_component_record(
        &schemas,
        comp_id,
        both_views,
        Some((&prev3, ViewMask::PUBLIC)),
        &mut r3,
        &mut budget,
        &mut client_words,
    )
    .unwrap();
    assert_eq!(client_words, [20, 51]); // Exact 51 (NOT corrupted 11)!
    assert_eq!(peer.on_state_ack(b3, 1), 1);

    // 4. Sleeping debt race: sleep rev A -> wake -> re-sleep rev B; delayed ACK of A MUST NOT clear B!
    shadow
        .upsert(&schemas, entity, comp_id, CompletedTick(4), &[20, 51], true)
        .unwrap();
    peer.refresh_sleeping_debt(&shadow, entity, comp_id);
    let mut tmp = [0u8; 64];
    let mut wt = BitWriter::new(&mut tmp);
    let (_, meta_sleep_a) = peer
        .encode_component_for_peer(&shadow, &schemas, entity, comp_id, both_views, &mut wt)
        .unwrap();
    let b_sleep_a = peer.record_sent_batch(vec![meta_sleep_a]).unwrap();
    // Wake with IDENTICAL words -> must mark views dirty!
    let wake_rev = shadow
        .upsert(
            &schemas,
            entity,
            comp_id,
            CompletedTick(5),
            &[20, 51],
            false,
        )
        .unwrap();
    assert!(shadow.has_changes_for_view(entity, comp_id, ViewMask::PUBLIC, wake_rev - 1));
    // Re-sleep at rev B.
    let sleep_b_rev = shadow
        .upsert(&schemas, entity, comp_id, CompletedTick(6), &[25, 51], true)
        .unwrap();
    peer.refresh_sleeping_debt(&shadow, entity, comp_id);
    assert_eq!(peer.sleeping_debt_rev(entity, comp_id), Some(sleep_b_rev));
    // Delayed ACK of sleep A arrives -> MUST NOT clear rev B's debt!
    let _ = peer.on_state_ack(b_sleep_a, 1);
    assert_eq!(peer.sleeping_debt_rev(entity, comp_id), Some(sleep_b_rev));

    // 5. Delayed ACK after `on_baseline_missing` or `clear_entity` MUST NOT resurrect old baseline!
    let mut wt2 = BitWriter::new(&mut tmp);
    let (_, meta_inflight) = peer
        .encode_component_for_peer(&shadow, &schemas, entity, comp_id, both_views, &mut wt2)
        .unwrap();
    let b_inflight = peer.record_sent_batch(vec![meta_inflight]).unwrap();
    peer.clear_entity(entity);
    assert_eq!(peer.on_state_ack(b_inflight, 1), 0);
    assert_eq!(peer.baseline(entity, comp_id), None);

    // 6. ShadowTable recycles flat words arena on churn AND never aliases history handles after remove!
    let (_, _, old_handle, _, _) = shadow.metadata(entity, comp_id).unwrap();
    let old_handle = old_handle.unwrap();
    let arena_before = shadow.arena_word_len();
    shadow.remove_entity(entity);
    shadow
        .upsert(&schemas, entity, comp_id, CompletedTick(7), &[1, 2], false)
        .unwrap();
    assert_eq!(shadow.arena_word_len(), arena_before); // Free-list reused!
    assert!(old_handle.generation_id() > 0);
    assert_eq!(shadow.lookup_history(entity, comp_id, old_handle), None); // No handle alias!
}

#[test]
fn mode_b_scoped_confirmation_cut_isolates_lane2_hol_prunes_old_and_dedups() {
    let mut epochs = ScopeEpochTracker::new();
    let mut cuts = CutAssembler::new();
    let scope_a = ScopeId(1);
    let scope_b = ScopeId(2);

    // Incomplete tick 9 on scope B gets pruned cleanly once tick 10 materializes!
    assert_eq!(
        cuts.ingest_entries(
            ConfirmationCutPart {
                tick: CompletedTick(9),
                scope: scope_b,
                required_structural_epoch: 0,
                part_index: 0,
                expected_parts: 2,
            },
            1,
            Timestamp::ZERO,
            Vec::new()
        )
        .unwrap()
        .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs))
        .map(|cut| cut.tick),
        None
    );
    assert_eq!(
        cuts.ingest_entries(
            ConfirmationCutPart {
                tick: CompletedTick(10),
                scope: scope_a,
                required_structural_epoch: 2,
                part_index: 0,
                expected_parts: 1,
            },
            1,
            Timestamp::ZERO,
            Vec::new()
        )
        .unwrap()
        .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs))
        .map(|cut| cut.tick),
        None
    );
    assert_eq!(
        cuts.ingest_entries(
            ConfirmationCutPart {
                tick: CompletedTick(10),
                scope: scope_b,
                required_structural_epoch: 0,
                part_index: 1,
                expected_parts: 2,
            },
            1,
            Timestamp::ZERO,
            Vec::new()
        )
        .unwrap()
        .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs))
        .map(|cut| cut.tick),
        None
    );
    assert_eq!(
        cuts.ingest_entries(
            ConfirmationCutPart {
                tick: CompletedTick(10),
                scope: scope_b,
                required_structural_epoch: 0,
                part_index: 0,
                expected_parts: 2,
            },
            1,
            Timestamp::ZERO,
            Vec::new()
        )
        .unwrap()
        .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs))
        .map(|cut| cut.tick),
        Some(CompletedTick(10))
    );
    assert_eq!(cuts.confirmed_frontier(scope_b), None);
    assert!(cuts.confirm_applied(reelback_core::CutToken {
        instance_id: 0,
        scope: scope_b,
        tick: CompletedTick(10),
        generation: 1
    }));
    assert_eq!(cuts.confirmed_frontier(scope_b), Some(CompletedTick(10)));
    // Superseded tick 9 was pruned! Only scope_a tick 10 remains pending.
    assert_eq!(cuts.pending_len(), 1);
    // Late stale part for tick 9 is ignored and does NOT re-enter pending.
    assert_eq!(
        cuts.ingest_entries(
            ConfirmationCutPart {
                tick: CompletedTick(9),
                scope: scope_b,
                required_structural_epoch: 0,
                part_index: 1,
                expected_parts: 2,
            },
            1,
            Timestamp::ZERO,
            Vec::new()
        )
        .unwrap()
        .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs))
        .map(|cut| cut.tick),
        None
    );
    assert_eq!(cuts.pending_len(), 1);

    epochs.advance_to(scope_a, 2);
    assert_eq!(
        cuts.peek_ready_cut(scope_a, &epochs).map(|cut| cut.tick),
        Some(CompletedTick(10))
    );
    assert!(cuts.confirm_applied(reelback_core::CutToken {
        instance_id: 0,
        scope: scope_a,
        tick: CompletedTick(10),
        generation: 1
    }));
    assert_eq!(cuts.pending_len(), 0);
}

struct BusyStubDriver {
    session: SessionId,
    tag: u8,
}

impl TransportDriver for BusyStubDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> reelback_core::PollOutcome {
        if budget.max_events > 0 && self.tag == 0 {
            events.push(TransportEvent::Disconnected {
                session: self.session,
                reason: reelback_core::DisconnectReason::TimedOut,
            });
        } else if budget.max_events > 0 {
            events.push(TransportEvent::Connected {
                session: self.session,
                peer_id: None,
                capabilities: TransportCapabilities {
                    unreliable: UnreliableCapability::Datagram,
                    bulk: reelback_core::BulkCapability::MultiplexedLongStreams,
                    reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
                    encrypted: true,
                    native_telemetry: false,
                },
                limits: reelback_core::PayloadLimits::default(),
            });
            let _ = (now, self.tag);
        }
        reelback_core::PollOutcome {
            next_wakeup: None,
            has_pending_work: true,
            blocked_event_min_bytes: None,
        }
    }

    fn try_send(
        &mut self,
        _session: SessionId,
        _message: OutboundMessage,
        _now: Timestamp,
    ) -> Result<(), reelback_core::RejectedMessage> {
        Ok(())
    }

    fn capabilities(&self, _session: SessionId) -> Option<TransportCapabilities> {
        None
    }

    fn payload_limits(&self, _session: SessionId) -> Option<reelback_core::PayloadLimits> {
        None
    }

    fn telemetry(
        &self,
        _session: SessionId,
        _now: Timestamp,
    ) -> Option<reelback_core::TransportTelemetry> {
        None
    }

    fn flush(&mut self, _now: Timestamp) {}

    fn disconnect(&mut self, _session: SessionId, _reason: reelback_core::DisconnectReason) {}
}

#[test]
fn transport_mux_round_robin_clock_quarantine_reentry_and_smoother_nan_guard() {
    // 1. TransportMux round-robin fairness under max_events=1 serves both drivers!
    let mut mux = TransportMux::new();
    mux.mount(BusyStubDriver {
        session: SessionId::new(1, 1),
        tag: 1,
    });
    mux.mount(BusyStubDriver {
        session: SessionId::new(2, 1),
        tag: 2,
    });
    let mut ev1 = Vec::new();
    let mut ev2 = Vec::new();
    let _ = mux.poll(
        Timestamp::ZERO,
        &mut ev1,
        PollBudget {
            max_events: 1,
            max_bytes: 1024,
        },
    );
    let _ = mux.poll(
        Timestamp::ZERO,
        &mut ev2,
        PollBudget {
            max_events: 1,
            max_bytes: 1024,
        },
    );
    let s1 = match ev1[0] {
        TransportEvent::Connected { session, .. } => session,
        _ => panic!("expected Connected"),
    };
    let s2 = match ev2[0] {
        TransportEvent::Connected { session, .. } => session,
        _ => panic!("expected Connected"),
    };
    assert_ne!(s1, s2);

    // 2. Clock anti-oscillation + edge i32::MIN / inverted speed bounds never panic.
    let mut clock = ClockDilationController::default();
    for i in 0..20 {
        let err = if i % 2 == 0 { 600 } else { -600 };
        assert_eq!(clock.update(err), 1000);
    }
    let edge_clock = reelback_core::ClockDilationConfig {
        min_speed_permille: 1020,
        max_speed_permille: 980,
        deadband_milli_ticks: i32::MIN,
        ..Default::default()
    };
    assert!(edge_clock.validate().is_err());

    // 3. DualRadiusInterest ceiling & transitive island closure + Quarantine re-entry & staging!
    assert_eq!(DualRadiusInterest::new(1, 1).exit_radius_sq, 2);
    assert!(DualRadiusInterest::new(u64::MAX / 2, 0).exit_radius_sq > u64::MAX / 2);
    assert_eq!(
        DualRadiusInterest::new(u64::MAX - 10, 0).exit_radius_sq,
        u64::MAX
    );
    let e1 = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    let e2 = EntityKey::new(NetworkEntityId::new(2).unwrap(), 0);
    let e3 = EntityKey::new(NetworkEntityId::new(3).unwrap(), 0);
    let mut visible = BTreeSet::new();
    visible.insert(e3);
    let mut islands = BTreeMap::new();
    // Reverse order: island 1=[e1, e2] comes BEFORE island 2=[e2, e3]!
    islands.insert(1u32, vec![e1, e2]);
    islands.insert(2u32, vec![e2, e3]);
    reelback_core::expand_atomic_islands(&mut visible, &islands);
    assert!(visible.contains(&e1) && visible.contains(&e2) && visible.contains(&e3));

    let mut q = QuarantineTable::new();
    q.quarantine_on_exit(e1, CompletedTick(10));
    assert!(q.cancel_on_reentry(e1)); // Re-entering AOI cancels destruction!
    assert!(q.reclaim_committed(CompletedTick(12)).is_empty());

    // Staged rollback discard leaves quarantine intact on aborted rollback!
    q.quarantine_on_exit(e2, CompletedTick(15));
    assert_eq!(
        q.stage_rollback_cancellations(BeforeFrame(15)),
        &[(e2, CompletedTick(15))]
    );
    q.discard_staged_cancellations();
    assert!(q.is_quarantined(e2));

    // Staged cancellation bound to tick 15 MUST NOT erase a newer exit at tick 20!
    assert_eq!(
        q.stage_rollback_cancellations(BeforeFrame(15)),
        &[(e2, CompletedTick(15))]
    );
    q.quarantine_on_exit(e2, CompletedTick(20));
    assert!(q.commit_staged_cancellations().is_empty());
    assert!(q.is_quarantined(e2));

    // 4. PresentationSmoother NaN guard + deadband + LagComp clamp.
    let mut smoother = PresentationSmoother::default();
    smoother.on_simulation_correction([f32::NAN, 0.0, 0.0]);
    assert_eq!(smoother.visual_offset, [0.0; 3]);
    smoother.on_simulation_correction([0.2, 0.2, 0.0]);
    smoother.step_visual(1.0 / 60.0, [10.0, 0.0, 0.0]);
    assert!(smoother.visual_offset[0] < smoother.visual_offset[1]);
    assert!(decay_analog_input_mode_b(1.0, 5, 800) < 0.4);

    let th = ReconcileThresholds::default();
    assert_eq!(
        classify_reconcile_zone(
            &reelback_core::ReconcileSample {
                is_locally_owned: true,
                local_sleeping: true,
                authoritative_sleeping: true,
                pos_err_m: 0.001,
                rot_err_rad: 0.002,
                lin_vel_err_mps: 0.005,
                ang_vel_err_rad_s: 0.0
            },
            &th
        ),
        ReconcileZone::SkipNoOp
    );
    let aoi = DualRadiusInterest::new(100, 110);
    assert_eq!(aoi.evaluate_distance(90, false), InterestDecision::Enter);
    let mut delay_ctrl =
        InputDelayController::new(reelback_core::InputDelayConfig::new(0, 4, 1)).unwrap();
    assert_eq!(delay_ctrl.evaluate(60, 3, false), None);
    assert_eq!(delay_ctrl.evaluate(60, 3, false), None);
    assert_eq!(delay_ctrl.evaluate(60, 3, false), Some(2));
    let query = LagCompQuery {
        shooter: PeerId(1),
        target_tick: CompletedTick(50),
        alpha_permille: 500,
        claimed_rewind_ms: 900,
        verified_rtt_ms: 120,
        max_rewind_ms: 200,
        ray: LagCompRay {
            origin_f64: [100_000.0, 1.5, -50_000.0],
            dir_f64: [1.0, 0.0, 0.0],
            max_distance: 500.0,
        },
    };
    assert_eq!(query.clamped_rewind_ms(), 120);
}

#[test]
fn final_audit_checkpoint_anchor_bridge_validation_closed_guard_and_confirmed_export() {
    let mut cfg = default_cfg();
    cfg.initial_input_delay = 2;
    let mut host_a = ToyBackend::new();
    let mut sess_a: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    sess_a.initialize(&mut host_a, 0xDEAD_BEEF).unwrap();
    let pred = RepeatLastInputPredictor;
    let mut sink = RecordingSink { events: Vec::new() };

    // Confirm ticks 0..3, then step ticks 3..5 speculatively ahead (remote stops at 2).
    for f in 0..5u64 {
        let _ = sess_a.submit_local_input(f as i32 + 1).unwrap();
        if f < 3 {
            let _ = sess_a.receive_remote_input(1, BeforeFrame(f), 4);
        }
        sess_a
            .execute_advance(&mut host_a, &pred, &mut sink)
            .unwrap();
    }
    assert_eq!(sess_a.frontier().committed(), Some(CompletedTick(2)));
    assert!(!sess_a.is_live_world_settled());

    // Drifted live host tick is rejected pre-mutation by `export_portable_checkpoint`.
    host_a.frame = BeforeFrame(99);
    let mut out = vec![0xAA, 0xBB];
    let drift_err = sess_a
        .export_portable_checkpoint(&mut host_a, &mut out, &mut sink)
        .unwrap_err();
    assert_eq!(drift_err.disposition, AbortDisposition::CleanPreMutation);
    assert!(matches!(
        drift_err.reason,
        RollbackAbortReason::TickMismatch {
            expected: BeforeFrame(5),
            actual: BeforeFrame(99),
        }
    ));
    assert_eq!(out, vec![0xAA, 0xBB]);
    host_a.frame = BeforeFrame(5);

    // Clean confirmed export returns settled frame 3 + CheckpointAnchor without disturbing live frame 5!
    let (settled_f, anchor) = sess_a
        .export_portable_checkpoint(&mut host_a, &mut out, &mut sink)
        .unwrap();
    assert_eq!(settled_f, BeforeFrame(3));
    assert_eq!(host_a.frame, BeforeFrame(5));
    assert_eq!(
        anchor.running_prefix,
        sess_a
            .settled_log()
            .get(CompletedTick(2))
            .unwrap()
            .cumulative_prefix
    );

    // Synchronizing peer receiving corrupt wire packet stays Synchronizing (NOT Poisoned!)
    // and verified pre-plan rescue restores exact host state.
    let mut host_b = ToyBackend::new();
    let mut sess_b: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    let pre_b_state = host_b.state;
    let corrupt_err = sess_b
        .apply_portable_checkpoint(
            &mut host_b,
            b"bad",
            Some(anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(corrupt_err.disposition, AbortDisposition::RescuedToPrePlan);
    assert_eq!(corrupt_err.rescue_failure, None);
    assert_eq!(sess_b.status(), SessionStatus::Synchronizing);
    assert_eq!(host_b.state, pre_b_state);

    // Non-empty incomplete BridgeInputs while Synchronizing rescues host cleanly & stays Synchronizing!
    let missing_bridge_err = sess_b
        .apply_portable_checkpoint(
            &mut host_b,
            &out,
            Some(anchor),
            CheckpointDelayPolicy::BridgeInputs(&[(BeforeFrame(3), 1)]),
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(
        missing_bridge_err.reason,
        RollbackAbortReason::InvalidBridgeInputs
    );
    assert_eq!(
        missing_bridge_err.disposition,
        AbortDisposition::RescuedToPrePlan
    );
    assert_eq!(sess_b.status(), SessionStatus::Synchronizing);
    assert_eq!(host_b.frame, BeforeFrame::ZERO);
    assert_eq!(host_b.state, pre_b_state);

    // BridgeInputs with conflicting duplicates rejected pre-mutation.
    let conflict_err = sess_b
        .apply_portable_checkpoint(
            &mut host_b,
            &out,
            Some(anchor),
            CheckpointDelayPolicy::BridgeInputs(&[(BeforeFrame(3), 1), (BeforeFrame(3), 2)]),
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(
        conflict_err.reason,
        RollbackAbortReason::InvalidBridgeInputs
    );
    assert_eq!(conflict_err.disposition, AbortDisposition::CleanPreMutation);

    // Valid BridgeInputs covering [3, 4] installs cleanly AND preserves cumulative SettledPrefixLog parity!
    let b3 = *sess_a.local_input(BeforeFrame(3)).unwrap();
    let b4 = *sess_a.local_input(BeforeFrame(4)).unwrap();
    let installed = sess_b
        .apply_portable_checkpoint(
            &mut host_b,
            &out,
            Some(anchor),
            CheckpointDelayPolicy::BridgeInputs(&[(BeforeFrame(3), b3), (BeforeFrame(4), b4)]),
            &mut sink,
        )
        .unwrap();
    assert_eq!(installed, BeforeFrame(3));
    assert!(sess_b.is_live_world_settled());

    // Finish ticks 3..5 on both peers and verify exact cumulative prefix parity!
    for f in 3..5u64 {
        let _ = sess_a.receive_remote_input(1, BeforeFrame(f), 4);
    }
    sess_a
        .execute_reconcile(&mut host_a, &pred, &mut sink)
        .unwrap();
    for f in 3..5u64 {
        let _ = sess_b.submit_local_input(f as i32 + 1).unwrap();
        let _ = sess_b.receive_remote_input(1, BeforeFrame(f), 4);
        sess_b
            .execute_advance(&mut host_b, &pred, &mut sink)
            .unwrap();
    }
    assert_eq!(
        sess_a.settled_log().latest().unwrap().cumulative_prefix,
        sess_b.settled_log().latest().unwrap().cumulative_prefix
    );
    let remote_prefixes: Vec<_> = (3..5u64)
        .map(|t| {
            let e = sess_b.settled_log().get(CompletedTick(t)).unwrap();
            (e.tick, e.cumulative_prefix)
        })
        .collect();
    assert_eq!(
        sess_a
            .settled_log()
            .locate_first_divergence(sess_a.basis().token, &remote_prefixes),
        None
    );

    // Same-epoch older checkpoint rewind behind `committed` is rejected cleanly!
    let stale_err = sess_a
        .apply_portable_checkpoint(
            &mut host_a,
            &out,
            Some(anchor),
            CheckpointDelayPolicy::BridgeInputs(&[(BeforeFrame(3), b3), (BeforeFrame(4), b4)]),
            &mut sink,
        )
        .unwrap_err();
    assert!(matches!(
        stale_err.reason,
        RollbackAbortReason::StaleCheckpointRewind {
            committed: CompletedTick(4),
            checkpoint_frame: BeforeFrame(3),
        }
    ));
    assert_eq!(stale_err.disposition, AbortDisposition::RescuedToPrePlan);
    assert_eq!(sess_a.status(), SessionStatus::Running);

    // Closed session rejects apply_portable_checkpoint AND ignores late digest status transitions!
    sess_b.close(&mut host_b);
    let _ = sess_b.verify_remote_digest(
        RemoteDigestSample {
            peer: PeerId(9),
            tick: CompletedTick(4),
            digest: reelback_core::DigestKind::PerTick([0xFFu8; 32]),
            basis_token: sess_b.basis().token,
            stage_digests: None,
        },
        None,
        &mut sink,
    );
    assert_eq!(sess_b.status(), SessionStatus::Closed);
    let closed_err = sess_b
        .apply_portable_checkpoint(
            &mut host_b,
            &out,
            Some(anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(
        closed_err.reason,
        RollbackAbortReason::InvalidStatus(SessionStatus::Closed)
    );
    assert_eq!(closed_err.disposition, AbortDisposition::CleanPreMutation);
    sess_a.close(&mut host_a);
}

#[test]
fn final_audit_mode_b_multi_scope_irreversible_commit_and_baseline_missing_same_rev_recovery() {
    // 1. Mode B multi-scope commit requires ALL declared scopes before advancing committed!
    let mut cfg = default_cfg();
    cfg.player_count = 1;
    let mut backend = ToyBackend::new();
    let mut session: AuthoritativeSession<ToySnap, i32, reelback_core::SimulationPass> =
        AuthoritativeSession::new(cfg, 0).unwrap();
    session.initialize(&mut backend, 0xDEAD_BEEF).unwrap();
    let s_a = ScopeId(1);
    let s_b = ScopeId(2);
    session.set_required_scopes(&[s_a, s_b]);
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    for f in 0..3 {
        session.submit_local_input(f).unwrap();
        session
            .execute_advance(&mut backend, &pred, &mut sink)
            .unwrap();
    }

    assert!(session.record_authoritative_cut(s_a, CompletedTick(2)));
    assert!(session.confirm_authoritative_reconciled(
        s_a,
        CompletedTick(2),
        reelback_core::AuthoritativeDigest::Unchanged,
    ));
    assert_eq!(session.frontier().committed(), None); // Scope B hasn't reconciled yet!

    let custom_digest = [0x5Au8; 32];
    assert!(session.record_authoritative_cut(s_b, CompletedTick(1)));
    assert!(session.confirm_authoritative_reconciled(
        s_b,
        CompletedTick(1),
        reelback_core::AuthoritativeDigest::Corrected(custom_digest),
    ));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(1)));
    assert_eq!(
        session
            .settled_log()
            .get(CompletedTick(1))
            .unwrap()
            .state_digest,
        custom_digest
    );

    // 2. Irreversible commit guard: late conflicting input at `<= committed` is ignored!
    assert!(!matches!(
        session.receive_remote_input(0, BeforeFrame(0), 9999),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    assert_eq!(session.pending_rollback_frame(), None);
    session.close(&mut backend);

    // 3. PeerReplicationState::on_baseline_missing on unchanged entity recovers back to Residual!
    static FIELDS: [FieldDesc; 1] =
        [
            FieldDesc::new("score", FieldKind::BoundedU32 { min: 0, max: 1023 })
                .with_view(ViewMask::PUBLIC)
                .with_residual_bits(5),
        ];
    let schema = ComponentSchema::new("ScoreComp", 1, &FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();
    let entity = EntityKey::new(NetworkEntityId::new(9).unwrap(), 0);
    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(1));

    shadow
        .upsert(&schemas, entity, comp_id, CompletedTick(1), &[100], false)
        .unwrap();
    let mut buf = [0u8; 32];
    let mut w = BitWriter::new(&mut buf);
    let (enc1, m1) = peer
        .encode_component_for_peer(&shadow, &schemas, entity, comp_id, ViewMask::PUBLIC, &mut w)
        .unwrap();
    assert_eq!(enc1, StateEncoding::Full);
    let b1 = peer.record_sent_batch(vec![m1]).unwrap();
    assert_eq!(peer.on_state_ack(b1, 1), 1);

    // Client loses baseline while entity has NOT mutated since rev 1!
    peer.on_baseline_missing(entity, comp_id);
    assert!(peer.needs_send(&shadow, entity, comp_id, ViewMask::PUBLIC));
    let mut w2 = BitWriter::new(&mut buf);
    let (enc2, m2) = peer
        .encode_component_for_peer(
            &shadow,
            &schemas,
            entity,
            comp_id,
            ViewMask::PUBLIC,
            &mut w2,
        )
        .unwrap();
    assert_eq!(enc2, StateEncoding::Full);
    let b2 = peer.record_sent_batch(vec![m2]).unwrap();
    assert_eq!(peer.on_state_ack(b2, 1), 1); // Same rev restores `acked_history`!

    // Now entity mutates 100 -> 101: server MUST encode as Residual (not stuck in Full-forever)!
    shadow
        .upsert(&schemas, entity, comp_id, CompletedTick(2), &[101], false)
        .unwrap();
    let mut w3 = BitWriter::new(&mut buf);
    let (enc3, m3) = peer
        .encode_component_for_peer(
            &shadow,
            &schemas,
            entity,
            comp_id,
            ViewMask::PUBLIC,
            &mut w3,
        )
        .unwrap();
    assert_eq!(enc3, StateEncoding::Delta);

    // 4. Encode BEFORE clear_entity/on_baseline_missing, register AFTER -> auto-invalidated!
    peer.clear_entity(entity);
    let b3 = peer.record_sent_batch(vec![m3]).unwrap();
    assert_eq!(peer.on_state_ack(b3, 1), 0);
    assert_eq!(peer.baseline(entity, comp_id), None);

    // 5. Same-rev two Full records where second has NARROWER view replaces `acked_view_mask`!
    static TWO_FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("pub_v", FieldKind::BoundedU32 { min: 0, max: 255 })
            .with_view(ViewMask::PUBLIC),
        FieldDesc::new("own_v", FieldKind::BoundedU32 { min: 0, max: 255 })
            .with_view(ViewMask::OWNER),
    ];
    let schema2 = ComponentSchema::new("TwoView", 1, &TWO_FIELDS).unwrap();
    let c2 = schema2.id();
    let mut schemas2 = SchemaTable::new();
    schemas2.register(schema2).unwrap();
    let mut shadow2 = ShadowTable::new();
    shadow2
        .upsert(&schemas2, entity, c2, CompletedTick(1), &[10, 20], false)
        .unwrap();
    let mut peer2 = PeerReplicationState::new(PeerId(2));
    let mut wb = [0u8; 32];
    let mut w_wide = BitWriter::new(&mut wb);
    let (_, m_wide) = peer2
        .encode_component_for_peer(
            &shadow2,
            &schemas2,
            entity,
            c2,
            ViewMask::PUBLIC.union(ViewMask::OWNER),
            &mut w_wide,
        )
        .unwrap();
    let mut w_narrow = BitWriter::new(&mut wb);
    let (_, m_narrow) = peer2
        .encode_component_for_peer(
            &shadow2,
            &schemas2,
            entity,
            c2,
            ViewMask::PUBLIC,
            &mut w_narrow,
        )
        .unwrap();
    let bw = peer2.record_sent_batch(vec![m_wide]).unwrap();
    let bn = peer2.record_sent_batch(vec![m_narrow]).unwrap();
    assert_eq!(peer2.on_state_ack(bw, 1), 1);
    assert_eq!(
        peer2.baseline(entity, c2).unwrap().acked_view_mask,
        ViewMask::NONE
    );
    assert!(peer2.needs_send(
        &shadow2,
        entity,
        c2,
        ViewMask::PUBLIC.union(ViewMask::OWNER)
    ));
    assert_eq!(peer2.on_state_ack(bn, 1), 1);
    assert_eq!(
        peer2.baseline(entity, c2).unwrap().acked_view_mask,
        ViewMask::PUBLIC
    );

    // 6. Mode B replay invalidates stale scope_reconciled + Mode B prunes across remote input gap!
    let mut mb_cfg = default_cfg();
    mb_cfg.player_count = 2;
    mb_cfg.max_prediction = 4;
    mb_cfg.max_input_delay = 2;
    mb_cfg.input_capacity = 8;
    let mut mb_host = ToyBackend::new();
    let mut mb_sess: AuthoritativeSession<ToySnap, i32, reelback_core::SimulationPass> =
        AuthoritativeSession::new(mb_cfg, 0).unwrap();
    mb_sess.initialize(&mut mb_host, 0xDEAD_BEEF).unwrap();
    mb_sess.set_required_scopes(&[s_a, s_b]);
    mb_sess.submit_local_input(1).unwrap();
    mb_sess
        .execute_advance(&mut mb_host, &pred, &mut sink)
        .unwrap();
    assert!(mb_sess.record_authoritative_cut(s_a, CompletedTick(0)));
    assert!(mb_sess.confirm_authoritative_reconciled(
        s_a,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Unchanged,
    ));
    assert!(matches!(
        mb_sess.receive_remote_input(1, BeforeFrame(0), 77),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    assert!(!mb_sess.confirm_authoritative_reconciled(
        s_a,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Corrected([55; 32])
    ));
    mb_sess
        .execute_reconcile(&mut mb_host, &pred, &mut sink)
        .unwrap();
    assert!(mb_sess.record_authoritative_cut(s_b, CompletedTick(0)));
    assert!(mb_sess.confirm_authoritative_reconciled(
        s_b,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Unchanged,
    ));
    assert_eq!(mb_sess.frontier().committed(), None);
    assert!(!mb_sess.confirm_authoritative_reconciled(
        s_a,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Unchanged,
    ));
    assert!(mb_sess.record_authoritative_cut(s_a, CompletedTick(0)));
    assert!(mb_sess.confirm_authoritative_reconciled(
        s_a,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Unchanged,
    ));
    assert_eq!(mb_sess.frontier().committed(), Some(CompletedTick(0)));

    for f in 1..25u64 {
        mb_sess.submit_local_input(f as i32).unwrap();
        if f != 1 {
            let _ = mb_sess.receive_remote_input(1, BeforeFrame(f), 3);
        }
        mb_sess
            .execute_advance(&mut mb_host, &pred, &mut sink)
            .unwrap();
        let t = CompletedTick(f);
        assert!(mb_sess.record_authoritative_cut(s_a, t));
        assert!(mb_sess.record_authoritative_cut(s_b, t));
        assert!(mb_sess.confirm_authoritative_reconciled(
            s_a,
            t,
            reelback_core::AuthoritativeDigest::Unchanged,
        ));
        assert!(mb_sess.confirm_authoritative_reconciled(
            s_b,
            t,
            reelback_core::AuthoritativeDigest::Unchanged,
        ));
    }
    assert_eq!(mb_sess.frontier().committed(), Some(CompletedTick(24)));
    mb_sess.close(&mut mb_host);

    // 7. QuarantineTable two-phase token prevents stale confirm_reclaimed from erasing newer exit!
    let mut qt = QuarantineTable::new();
    qt.quarantine_on_exit(entity, CompletedTick(10));
    let tokens = qt.eligible_for_reclaim(CompletedTick(11));
    assert_eq!(tokens, vec![(entity, CompletedTick(10))]);
    assert!(qt.cancel_on_reentry(entity));
    qt.quarantine_on_exit(entity, CompletedTick(20));
    assert!(!qt.confirm_reclaimed(entity, CompletedTick(10)));
    assert!(qt.is_quarantined(entity));
}

#[test]
fn digest_interval_periodic_and_zero_preserve_determinism_and_hot_join_prefix() {
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    let run_scenario = |interval: u32| -> (
        i64,
        usize,
        DeterministicSession<ToySnap, i32, reelback_core::SimulationPass>,
        ToyBackend,
    ) {
        let mut local_sink = NoopTelemetrySink;
        let mut cfg = default_cfg();
        cfg.digest_interval = std::num::NonZeroU32::new(interval);
        let mut host = ToyBackend::new();
        let mut sess: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
            DeterministicSession::new(cfg, 0).unwrap();
        sess.initialize(&mut host, 0xDEAD_BEEF).unwrap();

        // Run 32 ticks with 3-frame delayed remote inputs (causing repeated rollbacks!).
        for f in 0..32u64 {
            let local_in = (f as i32 * 5) - 11;
            sess.submit_local_input(local_in).unwrap();
            if f >= 3 {
                let late_f = f - 3;
                let remote_in = if late_f % 4 == 0 { 19 } else { -7 };
                let _ = sess.receive_remote_input(1, BeforeFrame(late_f), remote_in);
            }
            let out = sess
                .execute_advance(&mut host, &pred, &mut local_sink)
                .unwrap();
            if let AdvanceOutcome::Advanced { digest, .. } = out {
                let expected_some = interval > 0 && f.is_multiple_of(u64::from(interval));
                assert_eq!(digest.is_some(), expected_some);
            }
        }
        // Deliver final 3 frames so every tick through 31 commits cleanly.
        for late_f in 29..32u64 {
            let remote_in = if late_f % 4 == 0 { 19 } else { -7 };
            let _ = sess.receive_remote_input(1, BeforeFrame(late_f), remote_in);
        }
        sess.execute_reconcile(&mut host, &pred, &mut local_sink)
            .unwrap();
        assert_eq!(sess.frontier().committed(), Some(CompletedTick(31)));
        let calls = host.digest_calls.get();
        (host.state, calls, sess, host)
    };

    let (state_1, calls_1, mut sess_1, mut host_1) = run_scenario(1);
    let (state_8, calls_8, mut sess_8, mut host_8) = run_scenario(8);
    let (state_0, calls_0, mut sess_0, mut host_0) = run_scenario(0);

    // 1. All three cadences produce bit-exact final world state!
    assert_eq!(state_1, state_8);
    assert_eq!(state_1, state_0);

    // 2. Digest call count drops dramatically (~8x fewer for interval=8, strictly 0 for interval=0)!
    assert_eq!(calls_0, 0);
    assert!(
        calls_8 * 4 < calls_1,
        "expected interval=8 ({calls_8}) to be >4x fewer digest calls than interval=1 ({calls_1})"
    );
    assert!(sess_0.settled_log().latest().is_none());
    assert!(sess_8.settled_log().get(CompletedTick(0)).is_some());
    assert!(sess_8.settled_log().get(CompletedTick(7)).is_none());
    assert!(sess_8.settled_log().get(CompletedTick(8)).is_some());
    assert!(sess_8.settled_log().get(CompletedTick(24)).is_some());
    assert_eq!(
        sess_8
            .settled_log()
            .get(CompletedTick(24))
            .unwrap()
            .state_digest,
        sess_1
            .settled_log()
            .get(CompletedTick(24))
            .unwrap()
            .state_digest
    );

    // 3. Hot-join at a NON-multiple frame (frame 20 with digest_interval=8) MUST inherit tick 16's
    // cumulative prefix and produce bit-exact cumulative prefix parity at tick 24 & 32!
    let mut cfg8 = default_cfg();
    cfg8.digest_interval = std::num::NonZeroU32::new(8);
    let mut host_a = ToyBackend::new();
    let mut sess_a: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg8, 0).unwrap();
    sess_a.initialize(&mut host_a, 0xDEAD_BEEF).unwrap();
    for f in 0..20u64 {
        sess_a.submit_local_input(f as i32 + 1).unwrap();
        let _ = sess_a.receive_remote_input(1, BeforeFrame(f), 3);
        sess_a
            .execute_advance(&mut host_a, &pred, &mut sink)
            .unwrap();
    }
    assert_eq!(sess_a.frontier().committed(), Some(CompletedTick(19)));
    let mut ckpt_bytes = Vec::new();
    let (ckpt_frame, anchor) = sess_a
        .export_portable_checkpoint(&mut host_a, &mut ckpt_bytes, &mut sink)
        .unwrap();
    assert_eq!(ckpt_frame, BeforeFrame(20));
    assert_eq!(
        anchor.running_prefix,
        sess_a
            .settled_log()
            .get(CompletedTick(16))
            .unwrap()
            .cumulative_prefix
    );

    let mut host_b = ToyBackend::new();
    let mut sess_b: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg8, 0).unwrap();
    sess_b
        .apply_portable_checkpoint(
            &mut host_b,
            &ckpt_bytes,
            Some(anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap();

    for f in 20..33u64 {
        let l = (f as i32) * 2 - 5;
        let r = if f % 3 == 0 { 9 } else { -4 };
        sess_a.submit_local_input(l).unwrap();
        let _ = sess_a.receive_remote_input(1, BeforeFrame(f), r);
        sess_a
            .execute_advance(&mut host_a, &pred, &mut sink)
            .unwrap();

        sess_b.submit_local_input(l).unwrap();
        let _ = sess_b.receive_remote_input(1, BeforeFrame(f), r);
        sess_b
            .execute_advance(&mut host_b, &pred, &mut sink)
            .unwrap();
    }
    assert_eq!(host_a.state, host_b.state);
    assert_eq!(
        sess_a
            .settled_log()
            .get(CompletedTick(24))
            .unwrap()
            .cumulative_prefix,
        sess_b
            .settled_log()
            .get(CompletedTick(24))
            .unwrap()
            .cumulative_prefix
    );
    assert_eq!(
        sess_a
            .settled_log()
            .get(CompletedTick(32))
            .unwrap()
            .cumulative_prefix,
        sess_b
            .settled_log()
            .get(CompletedTick(32))
            .unwrap()
            .cumulative_prefix
    );

    sess_1.close(&mut host_1);
    sess_8.close(&mut host_8);
    sess_0.close(&mut host_0);
    sess_a.close(&mut host_a);
    sess_b.close(&mut host_b);
}

#[test]
fn td01_same_basis_checkpoint_rewind_is_rejected() {
    let cfg = default_cfg();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    let mut host_a = ToyBackend::new();
    let mut sess_a: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    sess_a.initialize(&mut host_a, 0xDEAD_BEEF).unwrap();

    // Advance to frame 6 and capture an earlier confirmed checkpoint at frame 6.
    for f in 0..6u64 {
        sess_a.submit_local_input(1).unwrap();
        let _ = sess_a.receive_remote_input(1, BeforeFrame(f), 2);
        sess_a
            .execute_advance(&mut host_a, &pred, &mut sink)
            .unwrap();
    }
    let mut old_ckpt = Vec::new();
    let (old_frame, old_anchor) = sess_a
        .export_portable_checkpoint(&mut host_a, &mut old_ckpt, &mut sink)
        .unwrap();
    assert_eq!(old_frame, BeforeFrame(6));

    // Advance further to frame 12 (committed = 11).
    for f in 6..12u64 {
        sess_a.submit_local_input(1).unwrap();
        let _ = sess_a.receive_remote_input(1, BeforeFrame(f), 2);
        sess_a
            .execute_advance(&mut host_a, &pred, &mut sink)
            .unwrap();
    }
    assert_eq!(sess_a.frontier().committed(), Some(CompletedTick(11)));

    // 1. Applying an older checkpoint from the SAME basis while committed=11 MUST fail closed!
    let err = sess_a
        .apply_portable_checkpoint(
            &mut host_a,
            &old_ckpt,
            Some(old_anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(err.disposition, AbortDisposition::RescuedToPrePlan);
    assert_eq!(
        err.reason,
        RollbackAbortReason::StaleCheckpointRewind {
            committed: CompletedTick(11),
            checkpoint_frame: BeforeFrame(6),
        }
    );
    assert_eq!(sess_a.current_frame(), BeforeFrame(12));
    assert_eq!(host_a.frame, BeforeFrame(12));

    // 2. Consecutive same-basis jump forward to frame 20 (clears `committed` to `None`, sets
    //    `floor_frame = 20`), then immediate attempt to install frame 6 BEFORE advancing again
    //    MUST ALSO fail closed using monotonic `floor_frame` (TD-01)!
    let mut host_fwd = ToyBackend::new();
    let mut sess_fwd: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(cfg, 0).unwrap();
    sess_fwd.initialize(&mut host_fwd, 0xDEAD_BEEF).unwrap();
    for f in 0..20u64 {
        sess_fwd.submit_local_input(1).unwrap();
        let _ = sess_fwd.receive_remote_input(1, BeforeFrame(f), 2);
        sess_fwd
            .execute_advance(&mut host_fwd, &pred, &mut sink)
            .unwrap();
    }
    let mut fwd_ckpt = Vec::new();
    let (fwd_frame, fwd_anchor) = sess_fwd
        .export_portable_checkpoint(&mut host_fwd, &mut fwd_ckpt, &mut sink)
        .unwrap();
    assert_eq!(fwd_frame, BeforeFrame(20));

    let installed = sess_a
        .apply_portable_checkpoint(
            &mut host_a,
            &fwd_ckpt,
            Some(fwd_anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap();
    assert_eq!(installed, BeforeFrame(20));
    assert_eq!(sess_a.frontier().committed(), Some(CompletedTick(19)));

    let err_consec = sess_a
        .apply_portable_checkpoint(
            &mut host_a,
            &old_ckpt,
            Some(old_anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(err_consec.disposition, AbortDisposition::RescuedToPrePlan);
    assert_eq!(
        err_consec.reason,
        RollbackAbortReason::StaleCheckpointRewind {
            committed: CompletedTick(19),
            checkpoint_frame: BeforeFrame(6),
        }
    );
    assert_eq!(sess_a.current_frame(), BeforeFrame(20));
    assert_eq!(host_a.frame, BeforeFrame(20));
    sess_fwd.close(&mut host_fwd);
    sess_a.close(&mut host_a);
}

#[test]
fn authoritative_transaction_restores_correct_boundary_and_rescues_failures() {
    use reelback_core::{AuthoritativeDigest, SnapshotRing};
    let mut host = ToyBackend::new();
    let mut ring = SnapshotRing::new(1);
    ring.capture_from_backend(&mut host, BeforeFrame(0))
        .unwrap();
    let generation = ring.generation(BeforeFrame(0)).unwrap();
    assert_ne!(generation, 0);
    let snapshot = ring.get(BeforeFrame(0)).unwrap().clone();
    host.fault = FaultKind::FailCapture;
    assert!(
        ring.capture_from_backend(&mut host, BeforeFrame(1))
            .is_err()
    );
    assert_eq!(ring.generation(BeforeFrame(0)), Some(generation));
    assert_eq!(ring.get(BeforeFrame(0)), Some(&snapshot));
    assert_eq!(ring.generation(BeforeFrame(1)), None);
    let mut session = AuthoritativeSession::<ToySnap, i32, reelback_core::SimulationPass>::new(
        RollbackConfig {
            player_count: 1,
            ..default_cfg()
        },
        0,
    )
    .unwrap();
    session.initialize(&mut host, 0xDEAD_BEEF).unwrap();
    let mut sink = NoopTelemetrySink;
    let predictor = RepeatLastInputPredictor;
    for _ in 0..3 {
        session.submit_local_input(2).unwrap();
        session
            .execute_advance(&mut host, &predictor, &mut sink)
            .unwrap();
    }
    let before = host.state;
    let frontier = session.frontier();
    for fail_patch in [true, false] {
        if !fail_patch {
            host.fault = FaultKind::FailStepAt(2);
        }
        let err = session
            .execute_authoritative_reconcile(
                &mut host,
                ScopeId::DEFAULT,
                CompletedTick(0),
                |_, b: &mut ToyBackend| {
                    b.state = 10;
                    if fail_patch { Err("patch") } else { Ok(()) }
                },
                EffectReconcile::Keep,
                &predictor,
                &mut sink,
            )
            .unwrap_err();
        assert_eq!(err.disposition, AbortDisposition::RescuedToPrePlan);
        assert_eq!(host.state, before);
        assert_eq!(host.frame, BeforeFrame(3));
        assert_eq!(session.frontier(), frontier);
        assert!(session.settled_log().latest().is_none());
    }
    let mut digest = [0; 32];
    let result = session
        .execute_authoritative_reconcile(
            &mut host,
            ScopeId::DEFAULT,
            CompletedTick(0),
            |tick: CompletedTick, b: &mut ToyBackend| {
                assert_eq!(tick.next_before(), Some(b.frame));
                b.state = 10;
                digest = b.state_digest()?;
                Ok(())
            },
            EffectReconcile::Keep,
            &predictor,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(
        result,
        ReconcileOutcome::Replayed {
            replayed_steps: 2,
            committed: Some(CompletedTick(0)),
            ..
        }
    ));
    assert_eq!(host.state, 103);
    assert_eq!(session.settled_log().latest().unwrap().state_digest, digest);
    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(1)));
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(1),
        AuthoritativeDigest::Corrected([17; 32])
    ));
    assert_eq!(
        session.settled_log().latest().unwrap().state_digest,
        [17; 32]
    );
    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(2)));
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(2),
        AuthoritativeDigest::Unchanged
    ));
    assert_eq!(
        session.settled_log().latest().unwrap().state_digest,
        host.state_digest().unwrap()
    );
    session.close(&mut host);
    assert!(matches!(
        session.initialize(&mut host, 0xDEAD_BEEF),
        Err(reelback_core::SessionError::InvalidStatus(
            SessionStatus::Closed
        ))
    ));
}

#[test]
fn effectful_replay_commits_even_when_forward_step_aborts_and_survives_same_basis_install() {
    use reelback_core::{RemoteInputError, SimulationPass};
    let mut host = ToyBackend::new();
    let mut session =
        DeterministicSession::<ToySnap, i32, SimulationPass>::new(default_cfg(), 0).unwrap();
    session.initialize(&mut host, 0xDEAD_BEEF).unwrap();
    let mut sink = NoopTelemetrySink;
    assert_eq!(
        session.receive_remote_input(2, BeforeFrame(0), 2),
        Err(RemoteInputError::InvalidPlayer)
    );
    assert_eq!(
        session.receive_remote_input(1, BeforeFrame(200), 2),
        Err(RemoteInputError::OutOfWindow)
    );
    session.submit_local_input(1).unwrap();
    session
        .execute_advance(&mut host, &RepeatLastInputPredictor, &mut sink)
        .unwrap();
    assert_eq!(session.effects().pending_len(), 1);
    assert_eq!(
        session.receive_remote_input(1, BeforeFrame(0), 2),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    );
    assert_eq!(
        session.receive_remote_input(1, BeforeFrame(0), 2),
        Ok(InsertInputOutcome::IdenticalDuplicate)
    );
    assert_eq!(
        session.receive_remote_input(1, BeforeFrame(0), 3),
        Err(RemoteInputError::ConflictingDuplicate)
    );
    session.submit_local_input(3).unwrap();
    host.fault = FaultKind::FailStepAt(1);
    let err = session
        .execute_advance(&mut host, &RepeatLastInputPredictor, &mut sink)
        .unwrap_err();
    assert!(matches!(
        err.reconciled_before_abort,
        Some(ReconcileOutcome::Replayed {
            replayed_steps: 1,
            ..
        })
    ));
    assert_eq!(host.state, 303);
    assert_eq!(session.effects().pending_len(), 1);
    assert_eq!(
        session.receive_remote_input(1, BeforeFrame(0), 2),
        Err(RemoteInputError::Committed)
    );
    let mut bytes = vec![1];
    let (_, anchor) = session
        .export_portable_checkpoint(&mut host, &mut bytes, &mut sink)
        .unwrap();
    session
        .apply_portable_checkpoint(
            &mut host,
            &bytes,
            Some(anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap();
    let delivered = session.drain_confirmed_effects().collect::<Vec<_>>();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].1, SimulationPass::Replay);
    assert!(session.drain_confirmed_effects().next().is_none());
    session.record_desync_detected();
    assert_eq!(session.status(), SessionStatus::Halted);
    assert!(session.initialize(&mut host, 0xDEAD_BEEF).is_err());
}

#[test]
fn failed_forward_capture_reports_prior_reconciliation() {
    let mut host = ToyBackend::new();
    let mut session =
        DeterministicSession::<ToySnap, i32, reelback_core::SimulationPass>::new(default_cfg(), 0)
            .unwrap();
    session.initialize(&mut host, 0xDEAD_BEEF).unwrap();
    session.submit_local_input(1).unwrap();
    session
        .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap();
    assert!(matches!(
        session.receive_remote_input(1, BeforeFrame(0), 9),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    session.submit_local_input(2).unwrap();
    host.fault = FaultKind::FailCaptureNth(host.capture_calls + 2);
    let abort = session
        .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap_err();
    assert_eq!(abort.disposition, AbortDisposition::CleanPreMutation);
    assert!(matches!(
        abort.reconciled_before_abort,
        Some(ReconcileOutcome::Replayed {
            replayed_steps: 1,
            ..
        })
    ));
    assert_eq!(host.state, 310);
    assert_eq!(host.frame, BeforeFrame(1));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(0)));
}

#[test]
fn failed_authoritative_rescue_poison_is_sticky() {
    let mut host = ToyBackend::new();
    let mut session = AuthoritativeSession::<ToySnap, i32, reelback_core::SimulationPass>::new(
        RollbackConfig {
            player_count: 1,
            ..default_cfg()
        },
        0,
    )
    .unwrap();
    session.initialize(&mut host, 0xDEAD_BEEF).unwrap();
    session.submit_local_input(1).unwrap();
    session
        .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap();
    let abort = session
        .execute_authoritative_reconcile(
            &mut host,
            ScopeId::DEFAULT,
            CompletedTick(0),
            |_, b: &mut ToyBackend| {
                b.state = 500;
                b.fail_rescue_restore = true;
                Err("patch")
            },
            EffectReconcile::Keep,
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        )
        .unwrap_err();
    assert!(matches!(
        abort.disposition,
        AbortDisposition::WorldMutated { .. }
    ));
    assert_eq!(session.status(), SessionStatus::Poisoned);
    assert!(session.initialize(&mut host, 0xDEAD_BEEF).is_err());
    assert!(session.frontier().committed().is_none());
}

#[test]
fn typed_mux_routes_pre_connect_disconnect_only_for_its_own_key() {
    let local = SessionId::new(42, 3);
    let driver = || BusyStubDriver {
        session: local,
        tag: 0,
    };
    let mut mux = TransportMux::new();
    let key = mux.mount(driver());
    let foreign = TransportMux::new().mount(driver());
    assert_eq!(mux.register_outbound_session_for(foreign, local), None);
    let route = mux.register_outbound_session_for(key, local).unwrap();
    assert_eq!(mux.register_outbound_session_for(key, local), Some(route));
    let mut events = Vec::new();
    let _ = mux.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    assert!(matches!(events.as_slice(), [TransportEvent::Disconnected {
        session, reason: reelback_core::DisconnectReason::TimedOut,
    }] if *session == route));
    events.clear();
    let _ = mux.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    assert!(events.is_empty());
}

fn authoritative_session(
    host: &mut ToyBackend,
    players: usize,
) -> AuthoritativeSession<ToySnap, i32, reelback_core::SimulationPass> {
    let mut session = AuthoritativeSession::new(
        RollbackConfig {
            player_count: players,
            ..default_cfg()
        },
        0,
    )
    .unwrap();
    session.initialize(host, 0xDEAD_BEEF).unwrap();
    session
}

#[test]
fn multi_scope_patches_are_unique_and_transactional_per_branch() {
    let (a, b) = (ScopeId(1), ScopeId(2));
    let mut host = ToyBackend::new();
    let mut session = authoritative_session(&mut host, 1);
    session.set_required_scopes(&[a, b]);
    for _ in 0..4 {
        session.submit_local_input(0).unwrap();
        session
            .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
    }
    let apply = |s: &mut AuthoritativeSession<ToySnap, i32, reelback_core::SimulationPass>,
                 h: &mut ToyBackend,
                 scope,
                 tick| {
        s.execute_authoritative_reconcile(
            h,
            scope,
            CompletedTick(tick),
            |_, w: &mut ToyBackend| {
                w.state += 5;
                Ok(())
            },
            EffectReconcile::Keep,
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        )
    };
    apply(&mut session, &mut host, a, 2).unwrap();
    let before = (
        host.state,
        host.frame,
        host.capture_calls,
        session.frontier(),
    );
    let duplicate = apply(&mut session, &mut host, a, 2).unwrap_err();
    assert_eq!(duplicate.disposition, AbortDisposition::CleanPreMutation);
    assert_eq!(
        duplicate.reason,
        RollbackAbortReason::DuplicateAuthoritativePatch {
            scope: a,
            tick: CompletedTick(2),
        }
    );
    assert_eq!(
        (
            host.state,
            host.frame,
            host.capture_calls,
            session.frontier()
        ),
        before
    );
    host.fault = FaultKind::FailStepAt(3);
    assert!(apply(&mut session, &mut host, b, 1).is_err());
    assert_eq!(host.state, before.0);
    assert!(session.invalidated_authoritative_patches().is_empty());
    assert!(apply(&mut session, &mut host, a, 2).is_err());
    apply(&mut session, &mut host, b, 1).unwrap();
    assert_eq!(
        session.invalidated_authoritative_patches(),
        &[(a, CompletedTick(2))]
    );
    assert_eq!(
        session
            .drain_invalidated_authoritative_patches()
            .collect::<Vec<_>>(),
        [(a, CompletedTick(2))]
    );
    assert!(session.invalidated_authoritative_patches().is_empty());
    apply(&mut session, &mut host, b, 2).unwrap();
    assert_eq!(session.frontier().materialized(), Some(CompletedTick(1)));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(1)));
    assert!(!session.confirm_authoritative_reconciled(
        a,
        CompletedTick(2),
        reelback_core::AuthoritativeDigest::Unchanged,
    ));
    let with_b = host.state;
    apply(&mut session, &mut host, a, 2).unwrap();
    assert_eq!(host.state, with_b + 15);
    assert_eq!(session.frontier().committed(), Some(CompletedTick(2)));
    assert!(session.invalidated_authoritative_patches().is_empty());
    assert!(matches!(
        apply(&mut session, &mut host, a, 2).unwrap_err().reason,
        RollbackAbortReason::InvalidAuthoritativeCut
    ));
}

#[test]
fn same_tick_patches_compose_and_input_replay_invalidates_later_patches() {
    let (a, b) = (ScopeId(1), ScopeId(2));
    let mut host = ToyBackend::new();
    let mut session = authoritative_session(&mut host, 2);
    session.set_required_scopes(&[a, b]);
    for _ in 0..3 {
        session.submit_local_input(0).unwrap();
        session
            .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
    }
    let before = host.state;
    for scope in [a, b] {
        session
            .execute_authoritative_reconcile(
                &mut host,
                scope,
                CompletedTick(1),
                |_, w: &mut ToyBackend| {
                    w.state += 10;
                    Ok(())
                },
                EffectReconcile::Keep,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
    }
    assert_eq!(host.state, before + 60);
    assert_eq!(session.frontier().committed(), Some(CompletedTick(1)));
    assert!(session.invalidated_authoritative_patches().is_empty());
    session
        .execute_authoritative_reconcile(
            &mut host,
            a,
            CompletedTick(2),
            |_, _: &mut ToyBackend| Ok(()),
            EffectReconcile::Keep,
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        )
        .unwrap();
    assert!(matches!(
        session.receive_remote_input(1, BeforeFrame(2), 9),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    session
        .execute_reconcile(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap();
    assert_eq!(
        session.invalidated_authoritative_patches(),
        &[(a, CompletedTick(2))]
    );
    let mut bytes = Vec::new();
    host.encode_checkpoint(&mut bytes).unwrap();
    session
        .apply_portable_checkpoint(
            &mut host,
            &bytes,
            None,
            CheckpointDelayPolicy::NoLocalSeed,
            &mut NoopTelemetrySink,
        )
        .unwrap();
    assert!(session.invalidated_authoritative_patches().is_empty());
}

#[test]
fn cut_rewind_discards_incomplete_suffix_and_permits_reapplication() {
    let mut cuts = CutAssembler::new();
    let epochs = ScopeEpochTracker::default();
    let part = ConfirmationCutPart {
        scope: ScopeId(1),
        tick: CompletedTick(2),
        required_structural_epoch: 0,
        part_index: 0,
        expected_parts: 1,
    };
    assert_eq!(
        cuts.ingest_entries(part, 1, Timestamp::ZERO, Vec::new())
            .unwrap()
            .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs))
            .map(|cut| cut.tick),
        Some(part.tick)
    );
    assert_eq!(
        cuts.ingest_entries(
            ConfirmationCutPart {
                tick: CompletedTick(3),
                expected_parts: 2,
                ..part
            },
            1,
            Timestamp::ZERO,
            Vec::new()
        )
        .unwrap()
        .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs))
        .map(|cut| cut.tick),
        None
    );
    assert!(cuts.confirm_applied(reelback_core::CutToken {
        instance_id: 0,
        scope: part.scope,
        tick: part.tick,
        generation: 1
    }));
    cuts.rewind_to(BeforeFrame(2));
    assert_eq!(cuts.pending_len(), 0);
    assert_eq!(cuts.confirmed_frontier(part.scope), Some(CompletedTick(1)));
    assert_eq!(
        cuts.ingest_entries(part, 1, Timestamp::ZERO, Vec::new())
            .unwrap()
            .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs))
            .map(|cut| cut.tick),
        Some(part.tick)
    );
    cuts.rewind_to(BeforeFrame::ZERO);
    assert_eq!(cuts.confirmed_frontier(part.scope), None);
}

#[test]
fn authoritative_effect_edits_publish_only_on_success() {
    use reelback_core::{AuthoritativeEffects, SimulationPass};
    let edit = |replace: bool| {
        move |effects: &mut AuthoritativeEffects<'_, SimulationPass>| {
            let source = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
            effects.remove(source, 0);
            if replace {
                effects.emit(source, 0, SimulationPass::Replay);
            }
        }
    };
    let mut host = ToyBackend::new();
    let mut plain = authoritative_session(&mut host, 1);
    plain.submit_local_input(1).unwrap();
    plain
        .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap();
    plain
        .execute_authoritative_reconcile(
            &mut host,
            ScopeId::DEFAULT,
            CompletedTick(0),
            |_, host| {
                host.state = 0;
                Ok(())
            },
            EffectReconcile::Custom(&mut edit(true)),
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        )
        .unwrap();
    plain.submit_local_input(2).unwrap();
    plain
        .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap();
    for (fail_patch, fail_replay, replace) in [
        (true, false, false),
        (false, true, true),
        (false, false, false),
        (false, false, true),
    ] {
        let mut host = ToyBackend::new();
        host.extra_effect = true;
        let mut session = authoritative_session(&mut host, 1);
        for _ in 0..2 {
            session.submit_local_input(1).unwrap();
            session
                .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
                .unwrap();
        }
        let unrelated = EffectId {
            frame: BeforeFrame(0),
            source: EntityKey::new(NetworkEntityId::new(2).unwrap(), 0),
            ordinal: 0,
        };

        if fail_replay {
            host.fault = FaultKind::FailStepAt(1);
        }
        let result = session.execute_authoritative_reconcile(
            &mut host,
            ScopeId::DEFAULT,
            CompletedTick(0),
            |_, host| {
                host.state = 0;
                if fail_patch { Err("patch") } else { Ok(()) }
            },
            EffectReconcile::Custom(&mut edit(replace)),
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        );
        let aborted = fail_patch || fail_replay;
        assert_eq!(result.is_err(), aborted);
        if aborted {
            assert_eq!(session.frontier().committed(), None);
            assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(0)));
            assert!(session.confirm_authoritative_reconciled(
                ScopeId::DEFAULT,
                CompletedTick(0),
                reelback_core::AuthoritativeDigest::Unchanged,
            ));
        }
        assert_eq!(session.frontier().committed(), Some(CompletedTick(0)));
        let mut delivered = session.drain_confirmed_effects().collect::<Vec<_>>();
        assert_eq!(delivered.pop(), Some((unrelated, SimulationPass::Live)));
        let hit = EffectId {
            source: EntityKey::new(NetworkEntityId::new(1).unwrap(), 0),
            ..unrelated
        };
        let expected = if aborted {
            Some((hit, SimulationPass::Live))
        } else if replace {
            Some((hit, SimulationPass::Replay))
        } else {
            None
        };
        assert_eq!(delivered.pop(), expected);
        assert!(delivered.is_empty());
        assert_eq!(session.effects().pending_len(), 1);
    }
}

#[test]
fn asym_peer_replication_same_rev_full_demotion_dropped_ack_and_view_mask_none() {
    use reelback_core::ReplicationError;
    use reelback_wire::EncodeError;

    static FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("pub_val", FieldKind::BoundedU32 { min: 0, max: 1000 })
            .with_view(ViewMask::PUBLIC),
        FieldDesc::new("owner_secret", FieldKind::BoundedU32 { min: 0, max: 1000 })
            .with_view(ViewMask::OWNER),
    ];
    let schema = ComponentSchema::new("AsymViewComp", 1, &FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();
    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    let ent = EntityKey::new(NetworkEntityId::new(7).unwrap(), 0);
    let full_view = ViewMask::PUBLIC.union(ViewMask::OWNER);

    shadow
        .upsert(&schemas, ent, comp_id, CompletedTick(1), &[42, 777], false)
        .unwrap();

    // ASYM-P2-8: `ViewMask::NONE` must be handled symmetrically across needs_send / encode_*.
    assert!(!peer.needs_send(&shadow, ent, comp_id, ViewMask::NONE));
    let mut none_buf = [0u8; 64];
    let mut none_w = BitWriter::new(&mut none_buf);
    assert!(!peer.needs_send(&shadow, ent, comp_id, ViewMask::NONE));
    assert_eq!(
        peer.encode_component_for_peer(
            &shadow,
            &schemas,
            ent,
            comp_id,
            ViewMask::NONE,
            &mut none_w
        ),
        Err(ReplicationError::Encode(EncodeError::InvalidSchema))
    );

    // 1. Send + ACK initial `PUBLIC | OWNER` at rev=1.
    let mut buf = [0u8; 64];
    let mut w = BitWriter::new(&mut buf);
    let (_, m1) = peer
        .encode_component_for_peer(&shadow, &schemas, ent, comp_id, full_view, &mut w)
        .unwrap();
    let b1 = peer.record_sent_batch(vec![m1]).unwrap();
    assert_eq!(peer.on_state_ack(b1, 1), 1);

    // 2. Same-rev `Full` demotion to `PUBLIC`, WITH ITS ACK DROPPED!
    let mut w2 = BitWriter::new(&mut buf);
    let (enc2, m2) = peer
        .encode_component_for_peer(&shadow, &schemas, ent, comp_id, ViewMask::PUBLIC, &mut w2)
        .unwrap();
    assert_eq!(enc2, StateEncoding::Full);
    let b2 = peer.record_sent_batch(vec![m2]).unwrap();
    // Simulate client receiving b2 (zeroing hidden OWNER word!) while StateAck(b2) is DROPPED!
    let mut client_words = [42u32, 777];
    let mut decoded_b2 = [0u32; 2];
    let len2 = w2.finish().unwrap();
    let mut r2 = BitReader::new(&buf[..len2]);
    let mut bgt = BudgetTracker::new(DecodeBudget::default());
    reelback_core::decode_component_record(
        &schemas,
        comp_id,
        ViewMask::PUBLIC,
        Some((&client_words, full_view)),
        &mut r2,
        &mut bgt,
        &mut decoded_b2,
    )
    .unwrap();
    client_words = decoded_b2;
    assert_eq!(client_words, [42, 0], "demoted hidden OWNER word is zeroed");

    // 3. Re-promote back to `PUBLIC | OWNER` at the SAME rev=1 (without ACK for b2 ever arriving!):
    // Server MUST recognize `acked_view_mask` narrowed on send, so `needs_send == true` AND the
    // re-promoted record carries the exact `OWNER` word (`777`) as Absolute!
    assert!(
        peer.needs_send(&shadow, ent, comp_id, full_view),
        "re-promotion after unacked demotion must force re-send"
    );
    let mut w3 = BitWriter::new(&mut buf);
    let (_, m3) = peer
        .encode_component_for_peer(&shadow, &schemas, ent, comp_id, full_view, &mut w3)
        .unwrap();
    let len3 = w3.finish().unwrap();
    let mut decoded_b3 = [0u32; 2];
    let mut r3 = BitReader::new(&buf[..len3]);
    let mut bgt3 = BudgetTracker::new(DecodeBudget::default());
    reelback_core::decode_component_record(
        &schemas,
        comp_id,
        full_view,
        Some((&client_words, ViewMask::PUBLIC)),
        &mut r3,
        &mut bgt3,
        &mut decoded_b3,
    )
    .unwrap();
    assert_eq!(
        decoded_b3,
        [42, 777],
        "re-promoted OWNER word must recover cleanly instead of staying stuck at 0"
    );
    let b3 = peer.record_sent_batch(vec![m3]).unwrap();
    // Stale delayed ACK for b2 arriving AFTER b3 is ACKed must NOT overwrite b3's wider view!
    assert_eq!(peer.on_state_ack(b3, 1), 1);
    assert_eq!(peer.on_state_ack(b2, 1), 0);
    assert!(!peer.needs_send(&shadow, ent, comp_id, full_view));
}

#[test]
fn asym_p2_fragment_pool_short_final_fragment_preserves_partial_and_0x54_guards() {
    use reelback_core::{
        StateBatchDecodeScratch, StateBatchSink, decode_compact_state_batch_datagram,
        wire_tags::MAX_SINGLE_RECORD_BYTES,
    };

    // ASYM-P2-7: 0x54 decoder rejects `base_rev > record_rev` and `payload_len > MAX_SINGLE_RECORD_BYTES`.
    static F: [FieldDesc; 1] = [FieldDesc::new(
        "x",
        FieldKind::BoundedU32 { min: 0, max: 10 },
    )];
    let schema = ComponentSchema::new("Guard0x54", 1, &F).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    struct NoopSink;
    impl StateBatchSink for NoopSink {
        fn load_baseline(
            &mut self,
            _: EntityKey,
            _: reelback_wire::ComponentId,
            _: u64,
            _: &mut Vec<u32>,
        ) -> bool {
            false
        }
        fn on_record(
            &mut self,
            _: reelback_core::DecodedRecord<'_>,
        ) -> reelback_core::RecordApplyOutcome {
            reelback_core::RecordApplyOutcome::Applied
        }
    }

    let build_0x54 = |base_rev: u64, record_rev: u64, payload_len: u16| -> Vec<u8> {
        let mut d = Vec::new();
        d.push(0x54); // WIRE_TAG_STATE_BATCH_COMPACT
        d.push(1u8); // record_count
        d.extend_from_slice(&1u32.to_le_bytes()); // batch_id
        d.extend_from_slice(&1u64.to_le_bytes()); // tick
        d.extend_from_slice(&[0, 0, if base_rev == 0 { 0x84 } else { 0xc4 }]);
        d.extend_from_slice(&1u64.to_le_bytes()); // net_id
        d.extend_from_slice(&0u32.to_le_bytes()); // spawn_incarnation
        d.extend_from_slice(&1u64.to_le_bytes()); // spawn_gen
        d.push(schemas.compact_index(comp_id).unwrap() as u8);
        d.push(record_rev as u8);
        if base_rev != 0 {
            d.push(base_rev as u8);
        }
        if payload_len >= 128 {
            d.extend_from_slice(&[(payload_len as u8) | 128, (payload_len >> 7) as u8]);
        } else {
            d.push(payload_len as u8);
        }
        d.resize(d.len() + usize::from(payload_len), 0);
        d
    };

    let mut scratch = StateBatchDecodeScratch::with_capacity(64);
    let large_budget = DecodeBudget {
        max_packet_bytes: 4096,
        ..DecodeBudget::default()
    };
    let mut bgt = BudgetTracker::new(large_budget);
    let mut sink = NoopSink;
    assert_eq!(
        decode_compact_state_batch_datagram(
            &schemas,
            &build_0x54(5, 3, 2),
            &mut bgt,
            &mut scratch,
            |_| None,
            &mut sink
        ),
        Err(DecodeError::ValueOutOfRange)
    );
    let mut bgt2 = BudgetTracker::new(large_budget);
    assert_eq!(
        decode_compact_state_batch_datagram(
            &schemas,
            &build_0x54(0, 1, (MAX_SINGLE_RECORD_BYTES + 1) as u16),
            &mut bgt2,
            &mut scratch,
            |_| None,
            &mut sink
        ),
        Err(DecodeError::BudgetExceeded)
    );
}

#[test]
fn asym_p2_memory_transport_zero_unreliable_and_reconcile_discards_staged_effects() {
    use reelback_core::{
        AuthHook, InMemoryConfig, InMemoryServerDriver, PayloadLimits, SendError, SimulationPass,
    };

    struct OpenAuth;
    impl AuthHook for OpenAuth {
        fn authenticate(&mut self, _: &[u8]) -> Result<PeerId, u16> {
            Ok(PeerId(1))
        }
    }

    // Part A (ASYM-P2-11): `max_unreliable_payload == 0` -> Unsupported + UnsupportedLane.
    let cfg = InMemoryConfig {
        limits: PayloadLimits {
            max_unreliable_payload: 0,
            ..PayloadLimits::default()
        },
        ..InMemoryConfig::default()
    };
    let mut srv = InMemoryServerDriver::new(cfg, OpenAuth);
    let mut cli = srv.connector().connect_local_client(vec![]);
    let sid = cli.session_id();
    let mut evs = Vec::new();
    let mut cli_evs = Vec::new();
    let _ = srv.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    let _ = reelback_core::ClientTransport::poll_client(
        &mut cli,
        Timestamp::ZERO,
        &mut cli_evs,
        PollBudget::default(),
    );
    assert_eq!(
        srv.capabilities(sid).unwrap().unreliable,
        UnreliableCapability::Unsupported
    );
    assert_eq!(
        reelback_core::ClientTransport::capabilities(&cli)
            .unwrap()
            .unreliable,
        UnreliableCapability::Unsupported
    );
    assert_eq!(
        srv.try_send(
            sid,
            OutboundMessage::fast_input(vec![1], None),
            Timestamp::ZERO
        )
        .unwrap_err()
        .error,
        SendError::UnsupportedLane
    );
    assert_eq!(
        reelback_core::ClientTransport::try_send(
            &mut cli,
            OutboundMessage::fast_input(vec![1], None),
            Timestamp::ZERO,
        )
        .unwrap_err()
        .error,
        SendError::UnsupportedLane
    );

    // Part B (ASYM-P2-10): Pre-reconcile authoritative cut rejection discards staged effects.
    let mut host = ToyBackend::new();
    let mut session = authoritative_session(&mut host, 1);
    session.submit_local_input(1).unwrap();
    session
        .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap();
    let stale_staged = EffectId {
        frame: BeforeFrame(0),
        source: EntityKey::new(NetworkEntityId::new(9).unwrap(), 0),
        ordinal: 0,
    };

    // Out-of-bounds future tick triggers `InvalidAuthoritativeCut` BEFORE rollback starts.
    let err = session
        .execute_authoritative_reconcile(
            &mut host,
            ScopeId::DEFAULT,
            CompletedTick(99),
            |_, _| Ok(()),
            EffectReconcile::Custom(&mut |e| {
                e.emit(stale_staged.source, 0, SimulationPass::Replay)
            }),
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        )
        .unwrap_err();
    assert!(matches!(
        err.reason,
        RollbackAbortReason::InvalidAuthoritativeCut
    ));
    // Re-running a clean reconcile must NOT inherit the discarded staged effect.
    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, CompletedTick(0)));
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Unchanged,
    ));
    let delivered = session.drain_confirmed_effects().collect::<Vec<_>>();
    assert!(
        delivered.iter().all(|(id, _)| *id != stale_staged),
        "staged effects must be discarded on pre-reconcile cut validation failure"
    );
}

#[test]
fn same_basis_broadcast_is_immutable_and_delay_coverage_is_transactional() {
    let mut host = ToyBackend::new();
    let mut session: DeterministicSession<ToySnap, i32, reelback_core::SimulationPass> =
        DeterministicSession::new(
            RollbackConfig {
                initial_input_delay: 2,
                ..default_cfg()
            },
            7,
        )
        .unwrap();
    session.initialize(&mut host, 0xDEAD_BEEF).unwrap();
    let anchor = Some(CheckpointAnchor {
        basis: session.basis(),
        running_prefix: [0; 32],
    });
    session.submit_local_input(42).unwrap();
    let _ = session.receive_remote_input(1, BeforeFrame(2), 9);
    let mut bytes = vec![];
    host.encode_checkpoint(&mut bytes).unwrap();
    host.state = 999;
    let history = (0..16)
        .map(|i| session.local_input(BeforeFrame(i)).copied())
        .collect::<Vec<_>>();
    let mismatch = [
        (BeforeFrame(0), 7),
        (BeforeFrame(1), 7),
        (BeforeFrame(2), 0),
    ];
    let gap = [
        (BeforeFrame(0), 7),
        (BeforeFrame(1), 7),
        (BeforeFrame(3), 11),
    ];
    for (basis, policy) in [
        (anchor, CheckpointDelayPolicy::BridgeInputs(&mismatch)),
        (anchor, CheckpointDelayPolicy::BridgeInputs(&gap)),
        (None, CheckpointDelayPolicy::NoLocalSeed),
    ] {
        let err = session
            .apply_portable_checkpoint(&mut host, &bytes, basis, policy, &mut NoopTelemetrySink)
            .unwrap_err();
        assert!(matches!(
            err.reason,
            RollbackAbortReason::InvalidBridgeInputs
        ));
        assert_eq!(host.state, 999);
        assert_eq!(
            (0..16)
                .map(|i| session.local_input(BeforeFrame(i)).copied())
                .collect::<Vec<_>>(),
            history
        );
    }
    let good = [
        (BeforeFrame(0), 7),
        (BeforeFrame(1), 7),
        (BeforeFrame(2), 42),
    ];
    for policy in [
        CheckpointDelayPolicy::NoLocalSeed,
        CheckpointDelayPolicy::BridgeInputs(&good),
        CheckpointDelayPolicy::SeedWithDefault,
    ] {
        session
            .apply_portable_checkpoint(&mut host, &bytes, anchor, policy, &mut NoopTelemetrySink)
            .unwrap();
        assert_eq!(
            (0..16)
                .map(|i| session.local_input(BeforeFrame(i)).copied())
                .collect::<Vec<_>>(),
            history
        );
        assert_eq!(
            session.submit_local_input(43),
            Err(SubmitInputError::ConflictingDuplicate)
        );
        assert!(session.receive_remote_input(1, BeforeFrame(2), 10).is_err());
    }
}

#[test]
fn three_player_partial_replays_preserve_predictions_and_effect_delivery() {
    use reelback_core::SimulationPass;
    let mut host = ToyBackend::new();
    let mut s: DeterministicSession<ToySnap, i32, SimulationPass> = DeterministicSession::new(
        RollbackConfig {
            player_count: 3,
            max_prediction: 3,
            ..default_cfg()
        },
        0,
    )
    .unwrap();
    s.initialize(&mut host, 0xDEAD_BEEF).unwrap();
    let mut sink = NoopTelemetrySink;
    let pred = RepeatLastInputPredictor;
    for i in 0..4 {
        s.submit_local_input(i).unwrap();
        let advance = s.execute_advance(&mut host, &pred, &mut sink).unwrap();
        assert_eq!(advance == AdvanceOutcome::WaitingForInputs, i == 3);
    }
    assert!(matches!(
        s.receive_remote_input(1, BeforeFrame(1), 4),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    assert_eq!(s.effects().pending_len(), 3);
    assert!(matches!(
        s.execute_reconcile(&mut host, &pred, &mut sink).unwrap(),
        ReconcileOutcome::Replayed {
            replayed_steps: 2,
            ..
        }
    ));
    assert!(matches!(
        s.receive_remote_input(2, BeforeFrame(0), 9),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    assert!(matches!(
        s.execute_reconcile(&mut host, &pred, &mut sink).unwrap(),
        ReconcileOutcome::Replayed {
            replayed_steps: 3,
            ..
        }
    ));
    assert!(matches!(
        s.receive_remote_input(2, BeforeFrame(2), 6),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    for (p, frame, val) in [(1, 0, 0), (1, 2, 4), (2, 1, 9)] {
        let _ = s.receive_remote_input(p, BeforeFrame(frame), val);
    }
    s.execute_reconcile(&mut host, &pred, &mut sink).unwrap();
    let mut truth = ToyBackend::new();
    for (i, inputs) in [[0, 0, 9], [1, 4, 9], [2, 4, 6]].iter().enumerate() {
        truth
            .step(
                BeforeFrame(i as u64),
                inputs,
                &mut reelback_core::StepContext::new(
                    BeforeFrame(i as u64),
                    reelback_core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
    }
    assert_eq!(host.state, truth.state);
    let committed = s.frontier().committed().unwrap();
    assert_eq!(committed, CompletedTick(2));
    let effects = s.drain_confirmed_effects().collect::<Vec<_>>();
    assert_eq!(effects.len(), 3);
    assert!(
        effects
            .iter()
            .all(|(_, pass)| *pass == SimulationPass::Replay)
    );
    assert!(s.drain_confirmed_effects().next().is_none());
}

#[test]
fn rollback_before_dynamic_spawn_cancels_effects_until_both_scopes_confirm() {
    #[derive(Clone, Default)]
    struct Scene {
        frame: u64,
        actors: BTreeSet<EntityKey>,
    }
    impl RollbackBackend for Scene {
        type Effect = u64;
        type Input = i32;
        type Snapshot = Self;
        type Error = ();
        fn tick(&self) -> Result<BeforeFrame, ()> {
            Ok(BeforeFrame(self.frame))
        }
        fn capture(&mut self, slot: &mut Option<Self>) -> Result<(), ()> {
            *slot = Some(self.clone());
            Ok(())
        }
        fn restore(&mut self, s: &Self) -> Result<(), ()> {
            self.clone_from(s);
            Ok(())
        }
        fn step(
            &mut self,
            frame: BeforeFrame,
            inputs: &[i32],
            ctx: &mut reelback_core::StepContext<'_, u64>,
        ) -> Result<(), ()> {
            assert_eq!(self.frame, frame.get());
            if self.frame == 2 && inputs[1] == 0 {
                self.actors
                    .insert(EntityKey::new(NetworkEntityId::new(5).unwrap(), 0));
            }
            self.frame += 1;
            for &actor in &self.actors {
                ctx.emit(actor, 0, frame.get());
            }
            Ok(())
        }
        fn state_digest(&self) -> Result<[u8; 32], ()> {
            Ok([self.actors.len() as u8; 32])
        }
    }
    let mut host = Scene::default();
    let mut s = AuthoritativeSession::<Scene, i32, u64>::new(RollbackConfig { ..default_cfg() }, 0)
        .unwrap();
    s.initialize(&mut host, 0xDEAD_BEEF).unwrap();
    let (a, b) = (ScopeId(8), ScopeId(9));
    s.set_required_scopes(&[a, b]);
    let mut sink = NoopTelemetrySink;
    for _ in 0..5 {
        s.submit_local_input(0).unwrap();
        s.execute_advance(&mut host, &RepeatLastInputPredictor, &mut sink)
            .unwrap();
    }
    assert_eq!(host.actors.len(), 1);
    assert_eq!(s.effects().pending_len(), 3);
    for (frame, value, expected) in [(3, 2, 3), (1, 3, 0), (2, 0, 3)] {
        assert!(matches!(
            s.receive_remote_input(1, BeforeFrame(frame), value),
            Ok(InsertInputOutcome::Inserted { mispredicted: true })
        ));
        s.execute_reconcile(&mut host, &RepeatLastInputPredictor, &mut sink)
            .unwrap();
        assert_eq!(s.effects().pending_len(), expected);
        assert_eq!(host.actors.len(), usize::from(expected != 0));
    }
    for (scope, tick, committed) in [
        (a, 4, None),
        (b, 2, Some(CompletedTick(2))),
        (b, 4, Some(CompletedTick(4))),
    ] {
        assert!(s.record_authoritative_cut(scope, CompletedTick(tick)));
        assert!(s.confirm_authoritative_reconciled(
            scope,
            CompletedTick(tick),
            reelback_core::AuthoritativeDigest::Unchanged,
        ));
        assert_eq!(s.frontier().committed(), committed);
    }
    let events = s.drain_confirmed_effects().collect::<Vec<_>>();
    assert_eq!(
        events.iter().map(|(_, v)| *v).collect::<Vec<_>>(),
        [2, 3, 4]
    );
}

#[test]
fn closure_policy_decides_patched_tick_effects_only() {
    for keep in [true, false] {
        let mut host = ToyBackend::new();
        let mut session = authoritative_session(&mut host, 1);
        for _ in 0..2 {
            session.submit_local_input(1).unwrap();
            session
                .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
                .unwrap();
        }
        let patch = |_: CompletedTick, host: &mut ToyBackend| {
            host.state = 7;
            Ok(())
        };
        let policy = if keep {
            EffectReconcile::Keep
        } else {
            EffectReconcile::ClearTick
        };
        session
            .execute_authoritative_reconcile(
                &mut host,
                ScopeId::DEFAULT,
                CompletedTick(0),
                patch,
                policy,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
        let emitted = session.drain_confirmed_effects().collect::<Vec<_>>();
        assert_eq!(emitted.len(), usize::from(keep));
        assert_eq!(session.effects().pending_len(), 1);
    }
}

#[test]
fn reconcile_pose_velocity_and_sleep_boundaries() {
    use reelback_core::{PredictedEntityController, PredictedPose, ReconcileSample};
    let t = ReconcileThresholds::default();
    assert_eq!((t.hard_rollback_pos_m, t.hard_rollback_rot_rad), (0.1, 0.1));
    assert_eq!(
        (
            t.deadband_pos_m,
            t.deadband_rot_rad,
            t.deadband_vel_mps,
            t.deadband_ang_vel_rad_s
        ),
        (0.005, 0.01, 0.02, 0.02)
    );
    let base = ReconcileSample {
        is_locally_owned: true,
        local_sleeping: false,
        authoritative_sleeping: false,
        pos_err_m: 0.005,
        rot_err_rad: 0.01,
        lin_vel_err_mps: 0.02,
        ang_vel_err_rad_s: 0.02,
    };
    for (sample, zone) in [
        (base, ReconcileZone::SkipNoOp),
        (
            ReconcileSample {
                ang_vel_err_rad_s: 0.021,
                ..base
            },
            ReconcileZone::SoftReconcile,
        ),
        (
            ReconcileSample {
                authoritative_sleeping: true,
                ..base
            },
            ReconcileZone::SoftReconcile,
        ),
        (
            ReconcileSample {
                pos_err_m: 0.1,
                rot_err_rad: 0.1,
                ..base
            },
            ReconcileZone::SoftReconcile,
        ),
        (
            ReconcileSample {
                pos_err_m: 0.101,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
        (
            ReconcileSample {
                pos_err_m: f32::NAN,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
        (
            ReconcileSample {
                rot_err_rad: f32::NEG_INFINITY,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
        (
            ReconcileSample {
                ang_vel_err_rad_s: f32::NAN,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
        (
            ReconcileSample {
                lin_vel_err_mps: f32::NEG_INFINITY,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
        (
            ReconcileSample {
                is_locally_owned: false,
                authoritative_sleeping: true,
                ..base
            },
            ReconcileZone::PredictiveInterpolate,
        ),
        (
            ReconcileSample {
                is_locally_owned: false,
                local_sleeping: true,
                ..base
            },
            ReconcileZone::SoftReconcile,
        ),
    ] {
        assert_eq!(classify_reconcile_zone(&sample, &t), zone);
    }
    let c = PredictedEntityController::new(t, 0.1, 2.0);
    let pose = PredictedPose {
        position_m: [0.0; 3],
        rotation_xyzw: [0., 0., 0., 1.],
        linear_velocity_mps: [0.; 3],
        angular_velocity_rps: [0.; 3],
        sleeping: false,
    };
    let sleeping_pose = PredictedPose {
        sleeping: true,
        ..pose
    };
    assert_eq!(
        c.classify(&sleeping_pose, &sleeping_pose).zone,
        ReconcileZone::SkipNoOp
    );
    assert_eq!(
        c.classify(&sleeping_pose, &pose).zone,
        ReconcileZone::SoftReconcile
    );
    let spin = PredictedPose {
        angular_velocity_rps: [0.015, 0.015, 0.],
        ..pose
    };
    assert_eq!(c.classify(&spin, &pose).zone, ReconcileZone::SoftReconcile);
    // Negative error magnitudes are invalid and MUST fail closed out of SkipNoOp / SoftReconcile.
    for (sample, expected) in [
        (
            ReconcileSample {
                pos_err_m: -0.001,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
        (
            ReconcileSample {
                rot_err_rad: -0.001,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
        (
            ReconcileSample {
                lin_vel_err_mps: -0.01,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
        (
            ReconcileSample {
                ang_vel_err_rad_s: -0.01,
                ..base
            },
            ReconcileZone::HardRollback,
        ),
    ] {
        assert_eq!(classify_reconcile_zone(&sample, &t), expected);
    }
}

#[test]
fn unit_effectful_backend_requires_explicit_effect_policy() {
    use reelback_core::StepContext;

    struct UnitEffectBackend(ToyBackend);
    impl RollbackBackend for UnitEffectBackend {
        type Effect = ();
        type Snapshot = ToySnap;
        type Input = i32;
        type Error = &'static str;
        fn tick(&self) -> Result<BeforeFrame, Self::Error> {
            self.0.tick()
        }
        fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
            self.0.capture(slot)
        }
        fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
            self.0.restore(snapshot)
        }
        fn step(
            &mut self,
            frame: BeforeFrame,
            inputs: &[Self::Input],
            context: &mut StepContext<'_, ()>,
        ) -> Result<(), Self::Error> {
            self.0.step(
                frame,
                inputs,
                &mut StepContext::new(frame, context.pass, &mut Default::default()),
            )?;
            context.emit(EntityKey::new(NetworkEntityId::new(1).unwrap(), 0), 0, ());
            Ok(())
        }
        fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
            self.0.state_digest()
        }
    }
    for keep in [true, false] {
        let mut host = UnitEffectBackend(ToyBackend::new());
        let mut session = AuthoritativeSession::<ToySnap, i32, ()>::new(
            RollbackConfig {
                player_count: 1,
                local_player: 0,
                max_prediction: 4,
                max_input_delay: 0,
                initial_input_delay: 0,
                snapshot_capacity: 6,
                input_capacity: 8,
                settled_log_capacity: 16,
                digest_interval: ::core::num::NonZeroU32::new(1),
                desync_policy: DesyncPolicy::DetectAndReport,
            },
            0,
        )
        .unwrap();
        session.initialize(&mut host, 0xDEAD_BEEF).unwrap();
        session.submit_local_input(1).unwrap();
        session
            .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
        let patch = |_: CompletedTick, b: &mut UnitEffectBackend| {
            b.0.state = 99;
            Ok(())
        };
        let policy = if keep {
            EffectReconcile::Keep
        } else {
            EffectReconcile::ClearTick
        };
        session
            .execute_authoritative_reconcile(
                &mut host,
                ScopeId::DEFAULT,
                CompletedTick(0),
                patch,
                policy,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
        let drained = session.drain_confirmed_effects().collect::<Vec<_>>();
        assert_eq!(drained.len(), usize::from(keep));
    }
}

#[test]
fn replay_verifies_each_boundary_before_the_next_step() {
    for fault in [FaultKind::WrongRestore, FaultKind::WrongStep] {
        let mut session = DeterministicSession::<ToySnap, i32, reelback_core::SimulationPass>::new(
            default_cfg(),
            0,
        )
        .unwrap();
        let mut backend = ToyBackend::new();
        session.initialize(&mut backend, 0xDEAD_BEEF).unwrap();
        for i in 0..3 {
            session.submit_local_input(i).unwrap();
            session
                .execute_advance(
                    &mut backend,
                    &RepeatLastInputPredictor,
                    &mut NoopTelemetrySink,
                )
                .unwrap();
        }
        let before = (backend.frame, backend.state);
        assert!(matches!(
            session.receive_remote_input(1, BeforeFrame(0), 7),
            Ok(InsertInputOutcome::Inserted { mispredicted: true })
        ));
        backend.fault = fault;
        let abort = session
            .execute_reconcile(
                &mut backend,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap_err();
        assert!(matches!(
            abort.reason,
            RollbackAbortReason::TickMismatch {
                actual: BeforeFrame(77),
                ..
            }
        ));
        assert_eq!((backend.frame, backend.state), before);
    }
}

#[test]
fn first_sample_slews_at_streak_one() {
    let mut clock = ClockDilationController::new(reelback_core::ClockDilationConfig {
        required_streak: 1,
        ..Default::default()
    })
    .unwrap();
    assert!(clock.update(1000) > 1000);
    assert_eq!(clock.update(-1000), 1000);
}

#[test]
fn event_limit_stops_before_even_inspecting_the_next_session() {
    let mut queue = (0..100).collect();
    let mut seen = 0;
    let _ = reelback_core::drain_session_fenced_events(
        &mut queue,
        PollBudget {
            max_events: 1,
            ..Default::default()
        },
        |_| {
            seen += 1;
            SessionId::new(1, 1)
        },
        |_| 1,
        |v| assert_eq!(v, 0),
    );
    assert_eq!(seen, 1);
    assert_eq!(queue.pop_front(), Some(1));
}

#[test]
fn transport_framing_matches_frozen_network_bytes() {
    use reelback_core::transport_framing::{dual_limit as dual, wt};
    let raw = wt::encode_handshake_request(3, 0x01020304, b"a").unwrap();
    assert_eq!(raw, [0, 0, 0, 9, 1, 0, 2, 3, 1, 2, 3, 4, 97]);
    let (tag, body, n) = wt::decode_stream_frame(&raw, 64).unwrap();
    assert_eq!((tag, n), (wt::FRAME_TAG_HANDSHAKE_REQ, raw.len()));
    assert_eq!(
        wt::decode_handshake_request(body).unwrap().auth_payload,
        b"a"
    );
    assert_eq!(
        wt::encode_handshake_ok(3, 1).unwrap(),
        [0, 0, 0, 8, 2, 0, 2, 3, 0, 0, 0, 1]
    );
    let ping = wt::encode_keepalive_datagram(wt::DATAGRAM_TAG_PING, 42);
    assert_eq!(ping, [0x21, 42, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        wt::decode_datagram(&ping),
        Ok(wt::DecodedWtDatagram::Ping(42))
    );
    let raw = dual::encode_handshake_request(256, 100, b"a").unwrap();
    assert_eq!(raw, [1, 0, 2, 0, 0, 1, 0, 0, 0, 0, 100, 97]);
    let mut legacy = raw.clone();
    legacy[2] = 1;
    assert_eq!(
        dual::decode_handshake_request(&legacy),
        Err(dual::ProtocolError::UnsupportedVersion(1))
    );
    assert_eq!(
        dual::decode_handshake_request(&raw)
            .unwrap()
            .max_unreliable_payload,
        100
    );
    let reason = "x".repeat(255) + "🦀";
    assert_eq!(dual::truncate_reason(&reason).len(), 255);
    let reject = dual::encode_handshake_reject(44, &reason);
    let stream = wt::encode_handshake_reject(44, &reason).unwrap();
    assert_eq!(stream[4..], reject);
    assert!(dual::decode_handshake_response(&reject).is_ok());
    assert!(wt::decode_handshake_response(3, &reject[1..]).is_ok());
    assert!(wt::decode_stream_frame(&stream[..6], 512).is_err());
}

#[test]
fn mode_b_requires_prediction_and_ignores_pre_checkpoint_cuts() {
    let mut config = default_cfg();
    config.max_prediction = 0;
    assert_eq!(
        AuthoritativeSession::<(), i32>::new(config, 0).map(|_| ()),
        Err(SessionConfigError::InvalidPredictionHorizon)
    );
    config.max_prediction = 1;
    let mut host = ToyBackend::new();
    host.frame = BeforeFrame(100);
    let mut session =
        AuthoritativeSession::<ToySnap, i32, reelback_core::SimulationPass>::new(config, 0)
            .unwrap();
    session.initialize(&mut host, 0xDEAD_BEEF).unwrap();
    let scope = ScopeId::DEFAULT;
    assert!(!session.record_authoritative_cut(scope, CompletedTick(99)));
    assert!(session.record_authoritative_cut(scope, CompletedTick(100)));
    assert!(!session.confirm_authoritative_reconciled(
        scope,
        CompletedTick(99),
        reelback_core::AuthoritativeDigest::Unchanged
    ));
    session.submit_local_input(1).unwrap();
    assert!(matches!(
        session
            .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap(),
        AdvanceOutcome::Advanced { .. }
    ));
    assert!(session.confirm_authoritative_reconciled(
        scope,
        CompletedTick(100),
        reelback_core::AuthoritativeDigest::Unchanged
    ));
}

#[test]
fn scope_changes_preserve_watermarks_and_gate_new_commits() {
    let mut host = ToyBackend::new();
    let mut session = authoritative_session(&mut host, 1);
    let (a, b) = (ScopeId(1), ScopeId(2));
    session.set_required_scopes(&[a]);
    for _ in 0..2 {
        session.submit_local_input(1).unwrap();
        session
            .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
    }
    assert!(session.record_authoritative_cut(a, CompletedTick(1)));
    assert!(session.confirm_authoritative_reconciled(
        a,
        CompletedTick(0),
        reelback_core::AuthoritativeDigest::Unchanged
    ));
    let frontier = session.frontier();
    session.set_required_scopes(&[a, b]);
    assert_eq!(session.frontier(), frontier);
    assert_eq!(
        session.effective_mode_b_materialized(),
        frontier.materialized()
    );
    assert_eq!(session.branch_materialized(), None);
    assert!(session.confirm_authoritative_reconciled(
        a,
        CompletedTick(1),
        reelback_core::AuthoritativeDigest::Unchanged
    ));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(0)));
    assert!(session.record_authoritative_cut(b, CompletedTick(1)));
    assert!(session.confirm_authoritative_reconciled(
        b,
        CompletedTick(1),
        reelback_core::AuthoritativeDigest::Unchanged
    ));
    assert_eq!(session.frontier().committed(), Some(CompletedTick(1)));
}
#[test]
fn extrapolation_clamps_along_velocity_and_clock_slews_without_a_phase_jump() {
    use reelback_core::{
        EntityInterpTrack, InterpConfig, InterpTransformSample, InterpolationClock, RenderTime,
    };
    let mut track = EntityInterpTrack::new(2);
    let cfg = InterpConfig {
        max_smoothing_distance_m: 5.,
        interpolation_delay_ticks: 0,
        ..Default::default()
    };
    track.push(InterpTransformSample {
        position_f64: [10., 20., 0.],
        linear_velocity: [30., 40., 0.],
        ..Default::default()
    });
    let sample = track
        .sample(
            RenderTime {
                whole: CompletedTick(1),
                fraction: 0.,
            },
            1.,
            &cfg,
        )
        .unwrap();
    assert_eq!(sample.position_f64, [13., 24., 0.]);
    assert!(sample.extrapolating && !sample.snapped);
    let mut clock = InterpolationClock::new();
    let dt = std::num::NonZeroU64::new(1000).unwrap();
    clock.observe(CompletedTick(200), Timestamp(0));
    clock.observe(CompletedTick(220), Timestamp(1000));
    let time = clock.advance_render_time(Timestamp(1000), dt).unwrap();
    assert_eq!(time.whole, CompletedTick(201));
    assert!((time.fraction - 0.05).abs() < 1e-6);
    clock.observe(CompletedTick(210), Timestamp(1000));
    assert_eq!(clock.advance_render_time(Timestamp(1000), dt), Some(time));
}

#[test]
fn queue_refuses_unrecordable_predictions_until_pruned() {
    let mut queue = InputQueue::new(8, BeforeFrame(0));
    for f in 0..16 {
        queue.insert_confirmed(BeforeFrame(f), 3);
    }
    let f = BeforeFrame(16);
    assert!(
        queue
            .peek_for_sim(1, f, &RepeatLastInputPredictor, &0)
            .is_err()
    );
    assert_eq!(
        queue
            .resolve_for_sim(1, f, &RepeatLastInputPredictor, &0)
            .unwrap_err()
            .frame,
        f
    );
    queue.prune_to(BeforeFrame(1));
    assert_eq!(
        queue.resolve_for_sim(1, f, &RepeatLastInputPredictor, &0),
        Ok(3)
    );
    assert_eq!(
        queue.insert_confirmed(f, 4),
        InsertInputOutcome::Inserted { mispredicted: true }
    );
}

#[test]
fn authoritative_prefix_wakes_before_suffix_replay_but_cannot_commit() {
    let mut host = ToyBackend::new();
    let mut s = AuthoritativeSession::new(
        RollbackConfig {
            max_prediction: 2,
            ..default_cfg()
        },
        0,
    )
    .unwrap();
    s.initialize(&mut host, 42).unwrap();
    for _ in 0..2 {
        s.submit_local_input(1).unwrap();
        s.execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
    }
    assert_eq!(
        s.execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap(),
        AdvanceOutcome::WaitingForInputs
    );
    s.receive_remote_input(1, BeforeFrame(1), 9).unwrap();
    assert_eq!(s.pending_rollback_frame(), Some(BeforeFrame(1)));
    let scope = ScopeId::DEFAULT;
    let tick = CompletedTick(0);
    assert!(s.record_authoritative_cut(scope, tick));
    assert!(s.confirm_authoritative_reconciled(
        scope,
        tick,
        reelback_core::AuthoritativeDigest::Unchanged
    ));
    assert_eq!(s.frontier().reconciled(), Some(tick));
    assert_eq!(s.status(), SessionStatus::Running);
    assert_eq!(s.frontier().committed(), None);
    s.execute_reconcile(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap();
    assert_eq!(s.frontier().committed(), Some(tick));
}

#[test]
fn first_checkpoint_is_a_fresh_timeline_even_for_seed_zero() {
    for seed in [0, 42] {
        let mut host = ToyBackend::new();
        let mut source = DeterministicSession::new(default_cfg(), 0).unwrap();
        source.initialize(&mut host, seed).unwrap();
        let anchor = CheckpointAnchor {
            basis: source.basis(),
            running_prefix: [3; 32],
        };
        host.frame = BeforeFrame(10);
        let mut bytes = Vec::new();
        host.encode_checkpoint(&mut bytes).unwrap();
        let mut s = DeterministicSession::new(default_cfg(), 0).unwrap();
        s.apply_portable_checkpoint(
            &mut host,
            &bytes,
            Some(anchor),
            CheckpointDelayPolicy::NoLocalSeed,
            &mut NoopTelemetrySink,
        )
        .unwrap();
        assert_eq!(s.current_frame(), BeforeFrame(10));
        assert_eq!(s.frontier().committed(), None);
        assert_eq!(s.frontier().reconciled(), None);
        assert_eq!(s.settled_log().running_prefix(), [3; 32]);
    }
}

#[test]
fn replay_replacement_and_recapture_renew_snapshot_generations() {
    let mut host = ToyBackend::new();
    let mut ring = reelback_core::SnapshotRing::new(2);
    let frame = BeforeFrame(0);
    ring.capture_from_backend(&mut host, frame).unwrap();
    let first = ring.generation(frame).unwrap();
    ring.install_committed(&mut host, frame, Some(ToySnap { frame, state: 123 }));
    let replay = ring.generation(frame).unwrap();
    assert!(replay > first);
    assert_eq!(ring.get(frame).unwrap().state, 123);
    ring.capture_from_backend(&mut host, frame).unwrap();
    let next = ring.generation(frame).unwrap();
    assert!(next > replay);
    ring.clear(&mut host);
    assert_eq!(ring.generation(frame), None);
    ring.capture_from_backend(&mut host, frame).unwrap();
    assert!(ring.generation(frame).unwrap() > next);
}

#[test]
fn late_structural_epoch_returns_complete_cut_once() {
    let mut cuts = CutAssembler::new();
    let mut epochs = ScopeEpochTracker::new();
    let scope = ScopeId::DEFAULT;
    let tick = CompletedTick(17);
    let entry = |n| reelback_core::ConfirmationCutEntry {
        record_rev: 1,
        entity: EntityKey::new(NetworkEntityId::new(n).unwrap(), 0),
        component: reelback_wire::ComponentId(9),
        view: ViewMask::PUBLIC,
        words: vec![n as u32],
    };
    for part_index in [1, 0] {
        let part = ConfirmationCutPart {
            tick,
            scope,
            required_structural_epoch: 2,
            part_index,
            expected_parts: 2,
        };
        assert_eq!(
            cuts.ingest_entries(
                part,
                1,
                Timestamp::ZERO,
                vec![entry(u64::from(part_index) + 1)]
            )
            .unwrap()
            .and_then(|(scope, _)| cuts.peek_ready_cut(scope, &epochs)),
            None
        );
    }
    epochs.advance_to(scope, 2);
    assert_eq!(
        cuts.peek_ready_cut(scope, &epochs),
        Some(reelback_core::ConfirmationCut {
            instance_id: 0,
            generation: 1,
            scope,
            tick,
            required_structural_epoch: 2,
            entries: vec![entry(1), entry(2)]
        })
    );
    assert!(cuts.confirm_applied(reelback_core::CutToken {
        instance_id: 0,
        scope,
        tick,
        generation: 1
    }));
    assert_eq!(cuts.peek_ready_cut(scope, &epochs), None);
}

#[test]
fn changing_tick_duration_only_affects_new_elapsed_time() {
    use std::num::NonZeroU64;
    for (old, new) in [(16667, 16666), (16666, 16667)] {
        let mut clock = reelback_core::InterpolationClock::new();
        clock.observe(CompletedTick(0), Timestamp::ZERO);
        let now = 216_000 * old;
        let initial = clock
            .advance_render_time(Timestamp(now), NonZeroU64::new(old).unwrap())
            .unwrap();
        assert_eq!(initial.whole, CompletedTick(216_000));
        let dt = NonZeroU64::new(new).unwrap();
        assert_eq!(clock.advance_render_time(Timestamp(now), dt), Some(initial));
        let next = clock.advance_render_time(Timestamp(now + new), dt).unwrap();
        assert_eq!(next.whole, CompletedTick(216_001));
        assert_eq!(next.fraction, 0.0);
    }
}

#[path = "mode_b/storm.rs"]
mod storm;
