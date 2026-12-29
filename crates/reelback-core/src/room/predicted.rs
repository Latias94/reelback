//! Transactional bridge between transport assembly and speculative host simulation.
use super::{AuthorityCoverage, ClientRoom, ClientRoomEvent, ConfirmationCut, CoverageError};
use crate::{
    AuthoritativeSession, BeforeFrame, ClientTransport, CompletedTick, EffectReconcile,
    EntityBindings, InputPredictor, PollBudget, PollOutcome, PredictedSpawnRegistry, PredictionKey,
    ReconcileOutcome, RollbackAbort, RollbackBackend, TelemetrySink, Timestamp,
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
/// Mode B client owning network, branch history and host object identity together.
pub struct PredictedClientRoom<D: ClientTransport, S, I, E, H = u64> {
    client: ClientRoom<D>,
    session: AuthoritativeSession<S, I, E>,
    coverage: AuthorityCoverage,
    predicted: PredictedSpawnRegistry<H>,
    bindings: EntityBindings<H>,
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
        self.predicted.prune_committed(tick);
    }
    fn sync_invalidations(&mut self, local_replay: bool) {
        let Some(restore) = self.session.pending_cut_rewind() else {
            return;
        };
        let invalidated = self
            .session
            .drain_invalidated_authoritative_patches()
            .count();
        if local_replay && invalidated == 0 {
            self.client.cut_assembler_mut().rewind_replay(restore);
        } else {
            self.client.rewind_confirmation_cuts(restore);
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
        mut effects: EffectReconcile<'_, E>,
        mut apply: impl FnMut(&[ConfirmationCut], &mut B) -> Result<(), B::Error>,
    ) -> Result<PollOutcome, PredictionError<B::Error>> {
        self.sync_invalidations(false);
        let start = events.len();
        let outcome = self.client.poll(now, budget, events);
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
                ClientRoomEvent::EntityDespawned { entity, .. } => {
                    self.predicted.on_authoritative_despawn(*entity);
                    self.bindings.unbind(*entity);
                }
                ClientRoomEvent::Disconnected { .. } => {
                    self.bindings = Default::default();
                    self.predicted = Default::default();
                }
                _ => {}
            }
        }
        let ready = self
            .client
            .cut_assembler()
            .ready_cuts(self.client.scope_epochs());
        for group in ready.chunk_by(|a, b| a.tick == b.tick) {
            let Some(first) = group.first() else { continue };
            let tick = first.tick;
            if tick.get() >= self.session.current_frame().get() {
                break;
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
            let result = self
                .session
                .execute_authoritative_reconcile_scopes(
                    backend,
                    &scopes,
                    tick,
                    |_, world| apply(group, world),
                    policy,
                    predictor,
                    telemetry,
                )
                .map_err(PredictionError::Rollback)?;
            for cut in group {
                if self
                    .client
                    .cut_assembler_mut()
                    .confirm_applied(cut.scope, tick)
                {
                    self.client
                        .materialize_cut(cut, &mut |event| events.push(event.into_owned()));
                }
            }
            if matches!(result, ReconcileOutcome::Replayed { .. }) {
                let invalidated = !self.session.invalidated_authoritative_patches().is_empty();
                self.sync_invalidations(true);
                if invalidated {
                    break;
                }
            }
        }
        if let Some(t) = self.session.frontier().committed() {
            self.prune_committed(t);
        }
        Ok(outcome)
    }
}
