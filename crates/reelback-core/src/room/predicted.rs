//! Transactional bridge between transport assembly and speculative host simulation.
use super::{AuthorityCoverage, ClientRoom, ClientRoomEvent, ConfirmationCut, CoverageError};
use crate::{
    AuthoritativeSession, BeforeFrame, ClientTransport, CompletedTick, EffectReconcile,
    EntityBindings, EntityKey, InputPredictor, PollBudget, PollOutcome, PredictedSpawnRegistry,
    PredictionKey, RollbackAbort, RollbackBackend, ScopeId, TelemetrySink, Timestamp,
};
use alloc::vec::Vec;

/// Failure before publication. A rejected assembly remains available for retry or discard.
#[derive(Debug)]
pub enum PredictionError<E> {
    /// Host projection contract failed.
    Coverage(CoverageError),
    /// Transactional host application or replay failed.
    Rollback(RollbackAbort<E>),
}
/// Network progress and host cleanup produced by a prediction poll.
#[derive(Debug)]
pub struct PredictedPollReport<H> {
    /// Network scheduling hints.
    pub outcome: PollOutcome,
    /// Released host objects, including suspended predictions that expired.
    pub unbound_handles: Vec<(EntityKey, H)>,
    /// Unmatched speculative handles released on disconnect.
    pub unbound_predicted: Vec<(PredictionKey, H)>,
    /// Previously applied authority invalidated by replay.
    pub invalidated_patches: Vec<(ScopeId, CompletedTick)>,
    /// Number of committed scope cuts.
    pub reconciled_cuts: usize,
    /// Number of assemblies behind the irreversible frontier or rollback window.
    pub discarded_obsolete_cuts: usize,
}
impl<H> Default for PredictedPollReport<H> {
    fn default() -> Self {
        Self {
            outcome: PollOutcome::default(),
            unbound_handles: Vec::new(),
            unbound_predicted: Vec::new(),
            invalidated_patches: Vec::new(),
            reconciled_cuts: 0,
            discarded_obsolete_cuts: 0,
        }
    }
}
/// Mode B client owning network, branch history and host object identity together.
pub struct PredictedClientRoom<D: ClientTransport, S, I, E, H = u64> {
    client: ClientRoom<D>,
    session: AuthoritativeSession<S, I, E>,
    coverage: AuthorityCoverage,
    predicted: PredictedSpawnRegistry<H>,
    bindings: EntityBindings<H>,
    report: PredictedPollReport<H>,
}
impl<D: ClientTransport, S, I: Clone + PartialEq, E, H: Copy + Ord>
    PredictedClientRoom<D, S, I, E, H>
{
    /// Join an initialized client and session with an explicit projection contract.
    pub fn new(
        mut client: ClientRoom<D>,
        session: AuthoritativeSession<S, I, E>,
        coverage: AuthorityCoverage,
    ) -> Self {
        client.defer_cut_readiness();
        Self {
            client,
            session,
            coverage,
            predicted: Default::default(),
            bindings: Default::default(),
            report: Default::default(),
        }
    }
    /// Transport and replication state.
    pub fn client(&self) -> &ClientRoom<D> {
        &self.client
    }
    /// Configure readiness, inputs and transport.
    pub fn client_mut(&mut self) -> &mut ClientRoom<D> {
        &mut self.client
    }
    /// Current simulation branch.
    pub fn session(&self) -> &AuthoritativeSession<S, I, E> {
        &self.session
    }
    /// Advance simulation or supply new inputs.
    pub fn session_mut(&mut self) -> &mut AuthoritativeSession<S, I, E> {
        &mut self.session
    }
    /// Edit projection rules before application.
    pub fn coverage_mut(&mut self) -> &mut AuthorityCoverage {
        &mut self.coverage
    }
    /// Current predicted actions.
    pub fn predicted_spawns(&self) -> &PredictedSpawnRegistry<H> {
        &self.predicted
    }
    /// Register or expire speculative actions.
    pub fn predicted_spawns_mut(&mut self) -> &mut PredictedSpawnRegistry<H> {
        &mut self.predicted
    }
    /// Current host identities.
    pub fn bindings(&self) -> &EntityBindings<H> {
        &self.bindings
    }
    /// Install non-predicted host identities.
    pub fn bindings_mut(&mut self) -> &mut EntityBindings<H> {
        &mut self.bindings
    }
    /// Mark speculative actions before replaying host spawn decisions.
    pub fn begin_prediction_replay(&mut self, restore: BeforeFrame) {
        self.predicted.begin_replay(restore);
    }
    /// Return unclaimed handles to destroy after replaying spawn decisions.
    pub fn finish_prediction_replay(&mut self) -> Vec<(PredictionKey, H)> {
        self.predicted.finish_replay()
    }
    /// Release retired keys through a committed tick.
    pub fn prune_committed(&mut self, tick: CompletedTick) {
        self.report
            .unbound_handles
            .extend(self.predicted.drain_suspended(tick));
        self.predicted.prune_committed(tick);
    }
    /// Recover cleanup after an error. Uncollected work carries over to the next successful poll.
    pub fn take_pending_report(&mut self) -> PredictedPollReport<H> {
        core::mem::take(&mut self.report)
    }
    fn sync_invalidations(&mut self) {
        if let Some(restore) = self.session.pending_cut_rewind() {
            let invalidated: Vec<_> = self
                .session
                .drain_invalidated_authoritative_patches()
                .collect();
            self.client.invalidate_cut_readiness(&invalidated);
            self.report.invalidated_patches.extend(invalidated);
            self.client.cut_assembler_mut().rewind_replay(restore);
        }
    }
    /// Poll and forward events even if a later application fails. Eligible cuts for
    /// each simulated tick share one rescue snapshot, one effects edit and one replay.
    /// Future ticks remain pending. Callers own speculative spawn replay decisions.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_and_reconcile<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        events: &mut Vec<ClientRoomEvent>,
        backend: &mut B,
        predictor: &impl InputPredictor<I>,
        telemetry: &mut impl TelemetrySink,
        effects: EffectReconcile<'_, E>,
        apply: impl FnMut(&[ConfirmationCut], &mut B) -> Result<(), B::Error>,
    ) -> Result<PredictedPollReport<H>, PredictionError<B::Error>> {
        self.poll_and_reconcile_inner(
            now,
            budget,
            events,
            backend,
            predictor,
            telemetry,
            effects,
            apply,
            |session, backend, predictor, telemetry| {
                session.execute_reconcile(backend, predictor, telemetry)
            },
            |session, backend, scopes, tick, apply_patch, policy, predictor, telemetry| {
                session.execute_authoritative_reconcile_scopes(
                    backend,
                    scopes,
                    tick,
                    apply_patch,
                    policy,
                    predictor,
                    telemetry,
                )
            },
        )
    }

    /// Same as [`Self::poll_and_reconcile`], capturing per-stage [`crate::DeterminismDiagnostics`]
    /// into the underlying [`AuthoritativeSession`] during reconciliation replays.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_and_reconcile_diagnosed<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E> + crate::DeterminismDiagnostics,
    >(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        events: &mut Vec<ClientRoomEvent>,
        backend: &mut B,
        predictor: &impl InputPredictor<I>,
        telemetry: &mut impl TelemetrySink,
        effects: EffectReconcile<'_, E>,
        apply: impl FnMut(&[ConfirmationCut], &mut B) -> Result<(), B::Error>,
    ) -> Result<PredictedPollReport<H>, PredictionError<B::Error>> {
        self.poll_and_reconcile_inner(
            now,
            budget,
            events,
            backend,
            predictor,
            telemetry,
            effects,
            apply,
            |session, backend, predictor, telemetry| {
                session.execute_reconcile_diagnosed(backend, predictor, telemetry)
            },
            |session, backend, scopes, tick, apply_patch, policy, predictor, telemetry| {
                session.execute_authoritative_reconcile_scopes_diagnosed(
                    backend,
                    scopes,
                    tick,
                    apply_patch,
                    policy,
                    predictor,
                    telemetry,
                )
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn poll_and_reconcile_inner<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E>,
        P: InputPredictor<I>,
        T: TelemetrySink,
    >(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        events: &mut Vec<ClientRoomEvent>,
        backend: &mut B,
        predictor: &P,
        telemetry: &mut T,
        mut effects: EffectReconcile<'_, E>,
        mut apply: impl FnMut(&[ConfirmationCut], &mut B) -> Result<(), B::Error>,
        mut run_reconcile: impl FnMut(
            &mut AuthoritativeSession<S, I, E>,
            &mut B,
            &P,
            &mut T,
        )
            -> Result<crate::ReconcileOutcome, RollbackAbort<B::Error>>,
        mut run_auth_reconcile: impl FnMut(
            &mut AuthoritativeSession<S, I, E>,
            &mut B,
            &[ScopeId],
            CompletedTick,
            &mut dyn FnMut(CompletedTick, &mut B) -> Result<(), B::Error>,
            EffectReconcile<'_, E>,
            &P,
            &mut T,
        )
            -> Result<crate::ReconcileOutcome, RollbackAbort<B::Error>>,
    ) -> Result<PredictedPollReport<H>, PredictionError<B::Error>> {
        self.sync_invalidations();
        let start = events.len();
        self.report.outcome = self.client.poll(now, budget, events);
        for event in events.iter().skip(start) {
            match event {
                ClientRoomEvent::EntitySpawned {
                    entity,
                    prediction_key: Some(k),
                    ..
                } => {
                    if let Some(h) = self.predicted.match_authoritative(*k, *entity) {
                        self.bindings.bind(*entity, h);
                    }
                }
                ClientRoomEvent::EntityDespawned { entity, reason, .. } => {
                    let released = self.predicted.on_authoritative_exit(*entity, *reason);
                    let bound = self.bindings.unbind(*entity);
                    if !self.predicted.suspended(*entity)
                        && let Some(h) = bound.or(released)
                    {
                        self.report.unbound_handles.push((*entity, h));
                    }
                }
                ClientRoomEvent::Disconnected { .. } => {
                    self.report.unbound_handles.extend(self.bindings.drain());
                    self.report
                        .unbound_handles
                        .extend(self.predicted.drain_suspended(CompletedTick(u64::MAX)));
                    self.report
                        .unbound_predicted
                        .extend(self.predicted.drain_unmatched());
                    self.predicted = Default::default();
                }
                _ => {}
            }
        }
        if self.session.pending_rollback_frame().is_some() {
            run_reconcile(&mut self.session, backend, predictor, telemetry)
                .map_err(PredictionError::Rollback)?;
            self.sync_invalidations();
        }
        let ready = self.client.cut_assembler().ready_before(
            self.client.scope_epochs(),
            Some(self.session.current_frame()),
        );
        for group in ready.chunk_by(|a, b| a.tick == b.tick) {
            let Some(first) = group.first() else { continue };
            let tick = first.tick;
            if self
                .session
                .frontier()
                .committed()
                .is_some_and(|c| tick <= c)
                || tick.get() < self.session.floor_frame().get()
            {
                for cut in group {
                    self.report.discarded_obsolete_cuts +=
                        usize::from(self.client.discard_cut(cut.token()));
                }
                continue;
            }
            for cut in group {
                self.coverage
                    .validate_cut(cut)
                    .map_err(PredictionError::Coverage)?;
            }
            let scopes: Vec<_> = group.iter().map(|c| c.scope).collect();
            let policy = match &mut effects {
                EffectReconcile::Keep => EffectReconcile::Keep,
                EffectReconcile::ClearTick => EffectReconcile::ClearTick,
                EffectReconcile::Custom(f) => EffectReconcile::Custom(&mut **f),
            };
            let mut apply_group = |_t: CompletedTick, world: &mut B| apply(group, world);
            run_auth_reconcile(
                &mut self.session,
                backend,
                &scopes,
                tick,
                &mut apply_group,
                policy,
                predictor,
                telemetry,
            )
            .map_err(PredictionError::Rollback)?;
            for cut in group {
                if self.client.confirm_cut_applied(cut.token()) {
                    self.report.reconciled_cuts += 1;
                }
            }
            self.client
                .drain_confirmed_ready(&mut |event| events.push(event.into_owned()));
            self.sync_invalidations();
        }
        if let Some(t) = self.session.frontier().committed() {
            self.prune_committed(t);
        }
        Ok(self.take_pending_report())
    }
}
