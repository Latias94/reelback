use baryx_3d::{BodyDesc3d, PhysicsError, Vec3, World3d};
use reelback_baryx::reelback_core::{
    DeterministicSession, NoopTelemetrySink, RepeatLastInputPredictor, RollbackConfig,
};
use reelback_baryx::*;

#[derive(Default)]
struct Scores {
    total: u8,
    recycled: usize,
}
// This resource deliberately supports neither serialization nor origin shifts.
impl RollbackState for Scores {
    type Snapshot = u8;
    fn capture(&self) -> u8 {
        self.total
    }
    fn restore(&mut self, value: &u8) {
        self.total = *value;
    }
    fn digest(&self) -> [u8; 32] {
        [self.total; 32]
    }
    fn recycle_slot(&mut self, slot: &mut Option<u8>) {
        assert!(slot.take().is_some());
        self.recycled += 1;
    }
}
fn key() -> EntityKey {
    EntityKey::new(NetworkEntityId::new(42).unwrap(), 1)
}
struct Play;
impl BaryxSimDriver<Dim3d, Scores> for Play {
    type Input = u8;
    type Effect = u8;
    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d, Scores>,
        frame: BeforeFrame,
        dt: f32,
        inputs: &[u8],
        ctx: &mut StepContext<'_, u8>,
    ) -> Result<(), PhysicsError> {
        let player = key();
        assert_eq!(frame, ctx.frame());
        assert_eq!(step.origin().epoch(), 0);
        assert!(!step.is_quarantined(player));
        if frame == BeforeFrame(0) {
            assert!(step.entities().is_empty());
            let id = step
                .create_replicated_body(player, BodyDesc3d::dynamic_at(Vec3::ZERO))
                .unwrap();
            assert_eq!(step.unbind_replicated_body(player).unwrap(), id);
            step.bind_replicated_body(player, id).unwrap();
        } else {
            let old = step.body_id(player).unwrap();
            let mut desc = BodyDesc3d::dynamic_at(Vec3::X * f32::from(step.extra().total));
            desc.user_data = player.network_id.get();
            let new = step.world_mut().create_body(desc)?;
            assert_eq!(step.rebind_replicated_body(player, new).unwrap(), old);
            step.world_mut().destroy_body(old)?;
            assert!(step.world().body_transform(new).is_some());
        }
        step.extra_mut().total += inputs.iter().sum::<u8>();
        ctx.emit(player, 0, step.extra().total);
        step.world_mut().step(dt)
    }
}
const DT: f32 = 1. / 60.;
#[test]
fn borrowed_session_replays_spawns_and_replaces_unconfirmed_effects() {
    let mut world = World3d::new();
    let mut scores = Scores::default();
    let mut adapter = BaryxAdapter3d::new(DT);
    let mut session = DeterministicSession::new(RollbackConfig::new(2, 0, 4, 0), 0).unwrap();
    let mut sink = NoopTelemetrySink;
    let pred = RepeatLastInputPredictor;
    session
        .initialize(
            &mut adapter.bind_backend(&mut world, &Play, &mut scores),
            123,
        )
        .unwrap();
    for i in 1..=2 {
        session.submit_local_input(i).unwrap();
        let mut backend: BaryxBackendRef3d<'_, Play, Scores> =
            adapter.bind_backend(&mut world, &Play, &mut scores);
        session
            .execute_advance(&mut backend, &pred, &mut sink)
            .unwrap();
        assert_eq!(world.step_index(), u64::from(i));
    }
    let predicted_rev = adapter.entities_rev();
    assert_eq!(scores.total, 3);
    assert_eq!(session.effects().pending_len(), 2);
    assert_eq!(session.drain_confirmed_effects().count(), 0);
    session.receive_remote_input(1, BeforeFrame(0), 4).unwrap();
    session.receive_remote_input(1, BeforeFrame(1), 5).unwrap();
    assert_eq!(session.pending_rollback_frame(), Some(BeforeFrame(0)));
    session
        .execute_reconcile(
            &mut adapter.bind_backend(&mut world, &Play, &mut scores),
            &pred,
            &mut sink,
        )
        .unwrap();
    assert_eq!(session.total_replay_steps(), 2);
    assert_ne!(adapter.entities_rev(), predicted_rev);
    assert_eq!(scores.total, 12);
    assert_eq!(
        session
            .drain_confirmed_effects()
            .map(|(_, v)| v)
            .collect::<Vec<_>>(),
        [5, 12]
    );
    assert_eq!(session.drain_confirmed_effects().count(), 0);
    assert_eq!(adapter.reverse_entities().len(), 1);
    assert_eq!(
        adapter
            .reverse_entities()
            .get(&adapter.body_id(key()).unwrap()),
        Some(&key())
    );
    // A fully informed owning host must produce the same physics, registry, state and effects.
    let mut truth = BaryxHost3d::with_extra(World3d::new(), Play, Scores::default(), DT);
    let mut live = DeterministicSession::new(RollbackConfig::new(2, 0, 4, 0), 0).unwrap();
    live.initialize(&mut truth, 123).unwrap();
    for (frame, local, remote) in [(0, 1, 4), (1, 2, 5)] {
        live.submit_local_input(local).unwrap();
        live.receive_remote_input(1, BeforeFrame(frame), remote)
            .unwrap();
        live.execute_advance(&mut truth, &pred, &mut sink).unwrap();
    }
    assert_eq!(
        live.drain_confirmed_effects()
            .map(|(_, v)| v)
            .collect::<Vec<_>>(),
        [5, 12]
    );
    assert_eq!(truth.entities(), adapter.entities());
    let mut backend = adapter.bind_backend(&mut world, &Play, &mut scores);
    assert_eq!(
        truth.state_digest().unwrap(),
        backend.state_digest().unwrap()
    );
    session.close(&mut backend);
    assert!(scores.recycled > 0);
    assert!(adapter.recycled_pool_len() > 0);
}

#[test]
fn rollback_only_state_recycles_replaced_and_released_snapshots_once() {
    let mut host = BaryxHost3d::with_extra(World3d::new(), Play, Scores::default(), DT);
    let before = host.state_digest().unwrap();
    let mut slot = None;
    host.capture(&mut slot).unwrap();
    host.extra_mut().total = 7;
    assert_ne!(host.state_digest().unwrap(), before);
    host.capture(&mut slot).unwrap();
    assert_eq!(host.extra().recycled, 1);
    host.extra_mut().total = 0;
    host.restore(slot.as_ref().unwrap()).unwrap();
    assert_eq!(host.extra().total, 7);
    host.recycle_slot(&mut slot);
    host.recycle_slot(&mut slot);
    assert_eq!(host.extra().recycled, 2);
    assert_eq!(host.recycled_pool_len(), 1);
}

#[test]
fn authoritative_patch_rescues_failed_edits_then_replays_the_suffix() {
    use reelback_baryx::reelback_core::{
        AbortDisposition, AuthoritativeSession, EffectReconcile, ScopeId,
    };
    let mut adapter = BaryxAdapter3d::new(DT);
    let mut world = World3d::new();
    let mut scores = Scores::default();
    let mut session = AuthoritativeSession::new(RollbackConfig::new(1, 0, 4, 0), 0).unwrap();
    let mut backend = adapter.bind_backend(&mut world, &Play, &mut scores);
    let mut sink = NoopTelemetrySink;
    let pred = RepeatLastInputPredictor;
    session.initialize(&mut backend, 19).unwrap();
    for _ in 0..2 {
        session.submit_local_input(2).unwrap();
        session
            .execute_advance(&mut backend, &pred, &mut sink)
            .unwrap();
    }
    let before = backend.state_digest().unwrap();
    for abort in [true, false] {
        let result = session.execute_authoritative_reconcile(
            &mut backend,
            ScopeId::DEFAULT,
            CompletedTick(0),
            |_, b| {
                b.with_reconcile_context(|ctx| {
                    assert_eq!(ctx.world.step_index(), 1);
                    assert_eq!(ctx.extra.total, 2);
                    ctx.extra.total = 10;
                    if abort {
                        Err(BaryxError::InvalidKinematics)
                    } else {
                        Ok(())
                    }
                })
            },
            EffectReconcile::ClearTick,
            &pred,
            &mut sink,
        );
        if abort {
            assert_eq!(
                result.unwrap_err().disposition,
                AbortDisposition::RescuedToPrePlan
            );
            assert_eq!(backend.state_digest().unwrap(), before);
        } else {
            result.unwrap();
        }
    }
    assert_eq!(session.total_replay_steps(), 1);
    assert_eq!(world.step_index(), 2);
    assert_eq!(scores.total, 12);
    assert_eq!(
        world
            .body_transform(adapter.body_id(key()).unwrap())
            .unwrap()
            .p
            .x,
        10.
    );
}
