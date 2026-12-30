use super::*;
use reelback_core::{
    AuthorityCoverage, ClientRoom, ClientRoomEvent, ConfirmationCut, ConfirmationCutEntry,
    CoverageError, CoverageRule, DeliveryDependency, EntityBindings, EntityTarget, EventAudience,
    InMemoryServerDriver, PredictedClientRoom, PredictedRegisterOutcome as Registration,
    PredictedSpawnRegistry, PredictionError, PredictionKey, ProjectionId, ProjectionSpec,
    ProjectionTable, ReferenceResolver, ReferenceResolverError, ResolveOutcome, SequentialAuthHook,
    ServerRoom, TrafficClass,
};
use reelback_wire::ComponentId;
fn entity(n: u64) -> EntityKey {
    EntityKey::new(NetworkEntityId::new(n).unwrap(), 0)
}
fn key(owner: PeerId, local_seq: u16) -> PredictionKey {
    PredictionKey {
        owner,
        input_tick: CompletedTick(1),
        local_seq,
    }
}

#[test]
fn projectile_storm_merges_two_corrections_and_retries_failed_host_application() {
    static FIELDS: [FieldDesc; 1] =
        [FieldDesc::new("fired", FieldKind::Bool).with_view(ViewMask::PUBLIC)];
    let mut schemas = SchemaTable::new();
    let schema = ComponentSchema::new("Shot", 1, &FIELDS).unwrap();
    let id = schema.id();
    schemas.register(schema).unwrap();
    let driver = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let connector = driver.connector();
    let mut server = ServerRoom::new(schemas.clone(), Default::default());
    server.mount_driver(driver);
    let mut client = ClientRoom::new(
        connector.connect_local_client(vec![]),
        schemas.clone(),
        Default::default(),
    );
    let mut observer = ClientRoom::new(
        connector.connect_local_client(vec![]),
        schemas,
        Default::default(),
    );
    let layout = reelback_core::SpawnLayout {
        id: reelback_core::SpawnLayoutId(1),
        required_components: vec![id],
    };
    assert!(server.register_spawn_layout(layout.clone()));
    assert!(client.register_spawn_layout(layout.clone()));
    assert!(observer.register_spawn_layout(layout.clone()));
    let now = Timestamp::ZERO;
    let budget = PollBudget::default();
    let _ = server.poll(now, budget, &mut vec![]);
    for c in [&mut client, &mut observer] {
        let _ = c.poll(now, budget, &mut vec![]);
        c.signal_in_game().unwrap();
    }
    let _ = server.poll(now, budget, &mut vec![]);
    let (sid, owner) = server.in_game_peers().next().unwrap();
    let scopes = [ScopeId(1), ScopeId(2)];
    let mut host = ToyBackend::new();
    let mut session = authoritative_session(&mut host, 1);
    session.set_required_scopes(&scopes, &mut NoopTelemetrySink);
    let mut predicted = PredictedClientRoom::new(client, session, AuthorityCoverage::default());
    let mut telemetry = RecordingSink { events: vec![] };
    let mut events = vec![];
    for tick in 0..=5 {
        if tick == 1 {
            for seq in 0..8 {
                assert_eq!(
                    predicted
                        .predicted_spawns_mut()
                        .register_predicted(key(owner, seq), 100 + u64::from(seq)),
                    Registration::Registered
                );
            }
        }
        predicted.session_mut().submit_local_input(0).unwrap();
        predicted
            .session_mut()
            .execute_advance(&mut host, &RepeatLastInputPredictor, &mut telemetry)
            .unwrap();
    }
    assert_eq!(host.frame, BeforeFrame(6));
    let tick = CompletedTick(1);
    {
        let mut world = server.begin_replication(tick);
        for i in 0..7 {
            let e = entity(i + 1);
            assert!(world.set_spawn_layout(e, layout.id));
            world.set_owner(e, owner);
            world.set_scope(e, scopes[(i % 2) as usize]);
            world.set_prediction_key(e, key(owner, i as u16));
            world.upsert_component(e, id, &[1], false).unwrap();
        }
    }
    server
        .broadcast_tick(
            tick,
            now,
            |_, _, vis, _| vis.extend((1..=7).map(|i| (entity(i), ViewMask::PUBLIC))),
            &mut NoopTelemetrySink,
        )
        .unwrap();
    assert_eq!(
        server.emit_gameplay_event(
            EventAudience::Owner(entity(1)),
            DeliveryDependency::AfterSpawn(entity(1)),
            tick,
            1,
            b"mine"
        ),
        1
    );
    assert_eq!(
        server.emit_gameplay_event(
            EventAudience::Observers(entity(1)),
            DeliveryDependency::Immediate,
            tick,
            2,
            b"seen"
        ),
        2
    );
    assert!(
        server
            .egress_ledger(sid)
            .unwrap()
            .accepted_bytes(TrafficClass::GameplayEvent)
            > 0
    );
    let _ = predicted
        .poll_and_reconcile(
            now,
            budget,
            &mut events,
            &mut host,
            &RepeatLastInputPredictor,
            &mut telemetry,
            EffectReconcile::Keep,
            |_, _| panic!("no cuts yet"),
        )
        .unwrap();
    let mut other = vec![];
    let _ = observer.poll(now, budget, &mut other);
    assert_eq!(
        other
            .iter()
            .filter(|e| matches!(
                e,
                ClientRoomEvent::EntitySpawned {
                    prediction_key: None,
                    ..
                }
            ))
            .count(),
        7
    );
    let ids = |events: &[ClientRoomEvent]| {
        events
            .iter()
            .filter_map(|e| {
                if let ClientRoomEvent::GameplayEventReceived(e) = e {
                    Some(e.event_id)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&other), [2]);
    assert_eq!(ids(&events), [1, 2]);
    let _ = server.poll(now, budget, &mut vec![]);
    for (i, scope) in scopes.into_iter().enumerate() {
        let records: Vec<_> = (0..7)
            .filter(|n| n % 2 == i)
            .map(|n| (entity(n as u64 + 1), id, ViewMask::PUBLIC))
            .collect();
        let mut plan = server
            .prepare_confirmation_cut(sid, scope, tick, &records)
            .unwrap();
        server.drive_confirmation_cut(&mut plan).unwrap();
    }
    let original = host.state;
    predicted.coverage_mut().set_rule(
        scopes[1],
        CoverageRule {
            required_entries: vec![(entity(99), id, ViewMask::PUBLIC)],
            ..Default::default()
        },
    );
    let error = predicted
        .poll_and_reconcile(
            now,
            budget,
            &mut events,
            &mut host,
            &RepeatLastInputPredictor,
            &mut telemetry,
            EffectReconcile::ClearTick,
            |_, _| panic!("coverage must precede host mutation"),
        )
        .unwrap_err();
    assert!(matches!(
        error,
        PredictionError::Coverage(CoverageError::Missing(..))
    ));
    predicted
        .coverage_mut()
        .set_rule(scopes[1], CoverageRule::default());
    let err = predicted
        .poll_and_reconcile(
            now,
            budget,
            &mut events,
            &mut host,
            &RepeatLastInputPredictor,
            &mut telemetry,
            EffectReconcile::ClearTick,
            |cuts, h| {
                assert_eq!(cuts.len(), 2);
                h.state = -1;
                Err("unresolved weapon")
            },
        )
        .unwrap_err();
    assert!(matches!(err, PredictionError::Rollback(_)));
    assert_eq!(host.state, original);
    for scope in scopes {
        assert_eq!(
            predicted.client().cut_assembler().confirmed_frontier(scope),
            None
        );
    }
    assert_eq!(predicted.client().cut_assembler().pending_len(), 2);
    let ready_count = |events: &[ClientRoomEvent]| {
        events
            .iter()
            .filter(|e| matches!(e, ClientRoomEvent::EntityReady { .. }))
            .count()
    };
    assert_eq!(ready_count(&events), 0);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::ConfirmationCutReady(_)))
    );
    let mut passes = 0;
    let report = predicted
        .poll_and_reconcile(
            now,
            budget,
            &mut events,
            &mut host,
            &RepeatLastInputPredictor,
            &mut telemetry,
            EffectReconcile::ClearTick,
            |cuts, h| {
                passes += 1;
                assert_eq!(cuts.len(), 2);
                assert_eq!(h.frame, BeforeFrame(2));
                let ids: BTreeSet<_> = cuts
                    .iter()
                    .flat_map(|c| c.entries.iter().map(|e| e.entity))
                    .collect();
                assert_eq!(ids.len(), 7);
                h.state = 7;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(report.reconciled_cuts, 2);
    assert_eq!(passes, 1);
    assert_eq!(ready_count(&events), 7);
    assert_eq!(
        telemetry
            .events
            .iter()
            .filter(|e| matches!(
                e,
                TelemetryEvent::RollbackExecuted {
                    steps: 4,
                    restore_frame: BeforeFrame(2)
                }
            ))
            .count(),
        1
    );
    for scope in scopes {
        assert_eq!(
            predicted.client().cut_assembler().confirmed_frontier(scope),
            Some(tick)
        );
    }
    assert_eq!(predicted.bindings().len(), 7);
    predicted.begin_prediction_replay(BeforeFrame(1));
    for seq in 0..7 {
        let e = entity(u64::from(seq) + 1);
        let handle = 100 + u64::from(seq);
        assert_eq!(predicted.bindings().local(e), Some(handle));
        assert_eq!(predicted.bindings().entity(handle), Some(e));
        assert_eq!(
            predicted
                .predicted_spawns_mut()
                .register_predicted(key(owner, seq), 900),
            Registration::AlreadyPresent {
                local: Some(handle),
                matched: Some(e)
            }
        );
    }
    assert_eq!(predicted.finish_prediction_replay(), [(key(owner, 7), 107)]);
    assert_eq!(predicted.bindings().entity(107), None);
    assert!(predicted.finish_prediction_replay().is_empty());
}
#[test]
fn speculative_sweep_expiry_and_retired_tombstones() {
    let mut r = PredictedSpawnRegistry::new();
    let k = key(PeerId(3), 1);
    let other = key(PeerId(3), 2);
    r.register_predicted(k, 7);
    r.register_predicted(other, 8);
    r.begin_replay(BeforeFrame(1));
    assert_eq!(r.register_predicted(k, 9), Registration::Reclaimed(7));
    assert_eq!(r.finish_replay(), [(other, 8)]);
    assert_eq!(r.match_authoritative(k, entity(1)), Some(7));
    assert_eq!(r.on_authoritative_despawn(entity(1)), Some((k, 7)));
    assert_eq!(r.register_predicted(k, 9), Registration::AlreadyRetired);
    r.prune_committed(CompletedTick(1));
    assert_eq!(r.register_predicted(k, 9), Registration::Registered);
    assert!(r.drain_expired_unmatched(CompletedTick(4), 3).is_empty());
    assert_eq!(r.drain_expired_unmatched(CompletedTick(5), 3), [(k, 9)]);
}
#[test]
fn attachment_lifetimes_do_not_alias() {
    let child = entity(2);
    let old = entity(1);
    let new = EntityKey::new(old.network_id, 1);
    let mut b = EntityBindings::new();
    b.bind(child, 22);
    let mut r = ReferenceResolver::new(2);
    for target in [
        EntityTarget::Exact(old),
        EntityTarget::LiveNetworkId(old.network_id),
    ] {
        assert_eq!(
            r.resolve_or_defer(&b, child, target, 3),
            Ok(ResolveOutcome::Deferred)
        );
    }
    assert_eq!(
        r.resolve_or_defer(&b, child, EntityTarget::Exact(old), 4),
        Err(ReferenceResolverError::Capacity)
    );
    b.bind(old, 11);
    let links = r.on_entity_bound(&b, old, 11);
    assert_eq!(links.len(), 2);
    assert!(
        links
            .iter()
            .all(|l| (l.source_handle, l.target_handle, l.target) == (22, 11, old))
    );
    b.unbind(old);
    r.resolve_or_defer(&b, child, EntityTarget::Exact(old), 5)
        .unwrap();
    b.bind(new, 33);
    assert!(r.on_entity_bound(&b, new, 33).is_empty());
    assert_eq!(b.local(old), None);
    assert_eq!(b.live(old.network_id), Some((new, 33)));
    r.on_entity_despawned(child);
    b.unbind(child);
    assert_eq!(r.pending_len(), 0);
    assert_eq!(b.entity(22), None);
    r.resolve_or_defer(&b, new, EntityTarget::Exact(child), 1)
        .unwrap();
    r.clear();
    assert_eq!(r.pending_len(), 0);
    assert_eq!(b.iter().collect::<Vec<_>>(), [(new, 33)]);
    assert_eq!(b.drain().collect::<Vec<_>>(), [(new, 33)]);
    assert!(b.is_empty());
    assert_eq!(b.entity(33), None);
}
#[test]
fn coverage_checks_each_entity_and_projection_intersects_permissions() {
    let mut coverage = AuthorityCoverage::new();
    let mut cut = ConfirmationCut {
        instance_id: 0,
        generation: 1,
        scope: ScopeId(2),
        tick: CompletedTick(1),
        required_structural_epoch: 0,
        entries: vec![],
    };
    assert_eq!(
        coverage.validate_cut(&cut),
        Err(CoverageError::Empty(cut.scope))
    );
    let id = ComponentId(9);
    let e = entity(7);
    coverage.set_rule(
        cut.scope,
        CoverageRule {
            allow_empty: true,
            ..Default::default()
        },
    );
    coverage.validate_cut(&cut).unwrap();
    coverage.set_rule(
        cut.scope,
        CoverageRule {
            required_entries: vec![(e, id, ViewMask::OWNER)],
            required_components_per_entity: vec![(id, ViewMask::PUBLIC)],
            ..Default::default()
        },
    );
    cut.entries.push(ConfirmationCutEntry {
        record_rev: 1,
        entity: e,
        component: id,
        view: ViewMask::PUBLIC,
        words: vec![],
    });
    assert!(coverage.validate_cut(&cut).is_err());
    cut.entries[0].view = ViewMask::ALL;
    coverage.validate_cut(&cut).unwrap();
    cut.entries.push(ConfirmationCutEntry {
        record_rev: 1,
        entity: entity(8),
        component: id,
        view: ViewMask::OWNER,
        words: vec![],
    });
    assert!(coverage.validate_cut(&cut).is_err());
    let mut table = ProjectionTable::new();
    let profile = ProjectionId(17);
    table.register(
        profile,
        ProjectionSpec {
            view: ViewMask::PUBLIC,
            allowed_components: Some(vec![id]),
        },
    );
    assert_eq!(
        table.project(profile, id, ViewMask::ALL),
        Some(ViewMask::PUBLIC)
    );
    assert_eq!(table.project(profile, id, ViewMask::OWNER), None);
    assert_eq!(table.project(profile, ComponentId(8), ViewMask::ALL), None);
    assert_eq!(table.project(ProjectionId(42), id, ViewMask::ALL), None);
}

#[test]
fn duplicate_second_scope_aborts_before_rescue_or_effect_changes() {
    let mut host = ToyBackend::new();
    let mut session = authoritative_session(&mut host, 1);
    session.set_required_scopes(&[ScopeId(1), ScopeId(2)], &mut NoopTelemetrySink);
    for _ in 0..3 {
        session.submit_local_input(0).unwrap();
        session
            .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
    }
    let before = (host.state, host.capture_calls, session.frontier());
    for scopes in [&[ScopeId(1), ScopeId(1)][..], &[]] {
        let error = session
            .execute_authoritative_reconcile_scopes(
                &mut host,
                scopes,
                CompletedTick(1),
                |_, _| panic!("invalid set must not reach host"),
                EffectReconcile::ClearTick,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap_err();
        assert_eq!(error.disposition, AbortDisposition::CleanPreMutation);
        assert_eq!(before, (host.state, host.capture_calls, session.frontier()));
    }
}
#[test]
fn cut_generation_replacement_requires_a_fresh_epoch_check_and_explicit_confirmation() {
    let scope = ScopeId(6);
    let tick = CompletedTick(3);
    let mut cuts = CutAssembler::new();
    let mut epochs = ScopeEpochTracker::new();
    let mut part = ConfirmationCutPart {
        scope,
        tick,
        required_structural_epoch: 1,
        expected_parts: 1,
        part_index: 0,
    };
    cuts.ingest_entries(part, 1, Timestamp::ZERO, vec![])
        .unwrap();
    let stale = reelback_core::CutToken {
        instance_id: 0,
        scope,
        tick,
        generation: 1,
    };
    assert!(!cuts.confirm_applied(stale));
    assert!(cuts.ready_cuts(&epochs).is_empty());
    epochs.bump(scope);
    assert_eq!(cuts.ready_cuts(&epochs).len(), 1);
    assert_eq!(cuts.confirmed_frontier(scope), None);
    part.required_structural_epoch = 2;
    cuts.ingest_entries(part, 2, Timestamp::ZERO, vec![])
        .unwrap();
    assert!(!cuts.confirm_applied(stale));
    epochs.bump(scope);
    assert!(cuts.peek_ready_cut(scope, &epochs).is_some());
    assert!(!cuts.confirm_applied(stale));
    assert!(!cuts.discard_cut(stale));
    let current = cuts.peek_ready_cut(scope, &epochs).unwrap().token();
    assert_eq!(current.generation, 2);
    assert!(cuts.discard_cut(current));
    assert_eq!(cuts.confirmed_frontier(scope), None);
    assert!(!cuts.confirm_applied(stale));
    cuts.ingest_entries(part, 3, Timestamp::ZERO, vec![])
        .unwrap();
    assert_eq!(cuts.ready_cuts(&epochs).len(), 1);
    cuts.expire(Timestamp::from_millis(30_000));
    assert!(cuts.ready_cuts(&epochs).is_empty());
}
#[test]
fn entity_and_component_epochs_invalidate_selected_slots_then_fail_closed_on_eviction() {
    static FIELD: [FieldDesc; 1] =
        [FieldDesc::new("flag", FieldKind::Bool).with_view(ViewMask::PUBLIC)];
    let mut schemas = SchemaTable::new();
    let schema = ComponentSchema::new("Flag", 1, &FIELD).unwrap();
    let id = schema.id();
    schemas.register(schema).unwrap();
    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(3));
    let mut records = vec![];
    for n in 1..=4 {
        let e = entity(n);
        shadow
            .upsert(&schemas, e, id, CompletedTick(1), &[1], false)
            .unwrap();
        let mut bytes = [0; 32];
        let (_, meta) = peer
            .encode_component_for_peer(
                &shadow,
                &schemas,
                e,
                id,
                ViewMask::PUBLIC,
                &mut BitWriter::new(&mut bytes),
            )
            .unwrap();
        records.push(meta);
    }
    let batch = peer.record_sent_batch_slice(&records).unwrap();
    peer.clear_entity(entity(1));
    peer.on_baseline_missing(entity(2), id);
    peer.clear_component(entity(3), id);
    assert_eq!(peer.on_state_ack(batch, 15), 1);
    assert!(peer.baseline(entity(4), id).is_some());
    for i in 1..=3 {
        assert!(peer.baseline(entity(i), id).is_none());
    }
    for n in 10..=4110 {
        peer.clear_entity(entity(n));
    }
    let old = peer.record_sent_batch(records).unwrap();
    assert_eq!(peer.on_state_ack(old, 15), 0);
}

#[test]
fn spatial_rooms_and_team_restrictions_compose_with_owner_and_force_overrides() {
    use reelback_core::{ComposedInterest, InterestFilter, InterestRoomId, TeamVisibility};
    let mut server = ServerRoom::new(SchemaTable::new(), Default::default());
    let peer = PeerId(4);
    let room = InterestRoomId(2);
    let mut teams = TeamVisibility::default();
    teams.peers.insert(peer, 9);
    teams.entities.insert(entity(1), 9);
    teams.entities.insert(entity(2), 8);
    teams.owners.insert(entity(3), peer);
    teams.owners.insert(entity(4), peer);
    teams.owners.insert(entity(5), peer);
    {
        let mut world = server.begin_replication(CompletedTick(6));
        world.interest_rooms_mut().join(peer, room);
        for i in 1..=5 {
            world.assign_interest_room(entity(i), room);
        }
        world.remove_interest_room(entity(5), room);
    }
    let spatial = |_: PeerId, e: EntityKey| e != entity(4);
    let force = BTreeSet::from([entity(6)]);
    let composed = ComposedInterest {
        filters: &[&spatial, server.interest_rooms(), &teams],
        force_visible: &force,
    };
    let visible: Vec<_> = (1..=6)
        .filter(|&i| composed.visible(peer, entity(i)))
        .collect();
    assert_eq!(visible, [1, 3, 6]);
    assert_eq!(server.timeline().simulation_tick, CompletedTick(6));
    assert_eq!(server.timeline().broadcast_tick, CompletedTick(0));
}

type PredictionRoom = PredictedClientRoom<
    reelback_core::InMemoryClientDriver,
    ToySnap,
    i32,
    reelback_core::SimulationPass,
>;
fn prediction_room(players: usize) -> (ServerRoom, PredictionRoom, ToyBackend) {
    let driver = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let mut client = ClientRoom::new(
        driver.connector().connect_local_client(vec![]),
        SchemaTable::new(),
        Default::default(),
    );
    let mut server = ServerRoom::new(SchemaTable::new(), Default::default());
    server.mount_driver(driver);
    let now = Timestamp::ZERO;
    let _ = server.poll(now, PollBudget::default(), &mut vec![]);
    let _ = client.poll(now, PollBudget::default(), &mut vec![]);
    client.signal_in_game().unwrap();
    let _ = server.poll(now, PollBudget::default(), &mut vec![]);
    let _ = client.poll(now, PollBudget::default(), &mut vec![]);
    let mut host = ToyBackend::new();
    let mut session = authoritative_session(&mut host, players);
    for _ in 0..5 {
        session.submit_local_input(0).unwrap();
        session
            .execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
    }
    (
        server,
        PredictedClientRoom::new(client, session, AuthorityCoverage::new()),
        host,
    )
}
fn queue_cut(room: &mut PredictionRoom, scope: ScopeId, t: u64) {
    room.client_mut()
        .cut_assembler_mut()
        .ingest_entries(
            ConfirmationCutPart {
                tick: CompletedTick(t),
                scope,
                part_index: 0,
                expected_parts: 1,
                required_structural_epoch: 0,
            },
            1,
            Timestamp::ZERO,
            vec![ConfirmationCutEntry {
                entity: entity(1),
                component: ComponentId(1),
                record_rev: t + 1,
                view: ViewMask::PUBLIC,
                words: vec![1],
            }],
        )
        .unwrap();
}
fn reconcile(
    room: &mut PredictionRoom,
    host: &mut ToyBackend,
) -> reelback_core::PredictedPollReport<u64> {
    let mut events = vec![];
    let report = room
        .poll_and_reconcile(
            Timestamp::ZERO,
            PollBudget::default(),
            &mut events,
            host,
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
            EffectReconcile::Keep,
            |cuts, h| {
                assert_eq!(h.frame.get(), cuts[0].tick.get() + 1);
                Ok(())
            },
        )
        .unwrap();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::ConfirmationCutReady(_)))
    );
    report
}
#[test]
fn earlier_scope_replay_preserves_complete_newer_cut_and_reports_lost_patch() {
    let (_server, mut p, mut h) = prediction_room(1);
    let (a, b) = (ScopeId(1), ScopeId(2));
    p.session_mut()
        .set_required_scopes(&[a, b], &mut NoopTelemetrySink);
    queue_cut(&mut p, a, 3);
    assert_eq!(reconcile(&mut p, &mut h).reconciled_cuts, 1);
    queue_cut(&mut p, b, 3);
    queue_cut(&mut p, b, 1);
    let report = reconcile(&mut p, &mut h);
    assert_eq!(report.invalidated_patches, [(a, CompletedTick(3))]);
    assert_eq!(report.reconciled_cuts, 2);
    assert_eq!(
        p.client().cut_assembler().confirmed_frontier(b),
        Some(CompletedTick(3))
    );
    assert_eq!(p.client().cut_assembler().pending_len(), 0);
    assert!(reconcile(&mut p, &mut h).invalidated_patches.is_empty());
}
#[test]
fn obsolete_auxiliary_authority_does_not_wedge_the_next_tick() {
    let (_server, mut p, mut h) = prediction_room(1);
    queue_cut(&mut p, ScopeId::DEFAULT, 2);
    reconcile(&mut p, &mut h);
    assert_eq!(p.session().frontier().committed(), Some(CompletedTick(2)));
    queue_cut(&mut p, ScopeId(99), 1);
    queue_cut(&mut p, ScopeId(99), 2);
    queue_cut(&mut p, ScopeId::DEFAULT, 3);
    let report = reconcile(&mut p, &mut h);
    assert_eq!(report.discarded_obsolete_cuts, 2);
    assert_eq!(report.reconciled_cuts, 1);
    assert_eq!(p.session().frontier().committed(), Some(CompletedTick(3)));
}
#[test]
fn input_misprediction_reconciles_before_authoritative_correction() {
    let (_server, mut p, mut h) = prediction_room(2);
    p.session_mut()
        .receive_remote_input(1, BeforeFrame(0), 9)
        .unwrap();
    assert_eq!(p.session().pending_rollback_frame(), Some(BeforeFrame(0)));
    queue_cut(&mut p, ScopeId::DEFAULT, 2);
    assert_eq!(reconcile(&mut p, &mut h).reconciled_cuts, 1);
    assert_eq!(p.session().pending_rollback_frame(), None);
}
#[test]
fn matched_aoi_exit_suspends_handle_until_reentry_and_terminal_cleanup() {
    use reelback_core::{DisconnectReason, ExitReason};
    let (mut s, mut p, mut h) = prediction_room(1);
    let (sid, owner) = s.in_game_peers().next().unwrap();
    let k = key(owner, 1);
    let e = entity(11);
    p.predicted_spawns_mut().register_predicted(k, 42);
    p.begin_prediction_replay(BeforeFrame(0));
    p.predicted_spawns_mut().abort_replay();
    assert!(p.finish_prediction_replay().is_empty());
    s.set_prediction_key(e, k);
    let step = |s: &mut ServerRoom, p: &mut PredictionRoom, h: &mut ToyBackend, t, visible| {
        s.broadcast_tick(
            CompletedTick(t),
            Timestamp::ZERO,
            |_, _, vis, _| {
                if visible {
                    vis.push((e, ViewMask::PUBLIC));
                }
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
        let report = reconcile(p, h);
        let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        report
    };
    step(&mut s, &mut p, &mut h, 1, true);
    assert_eq!(p.bindings().local(e), Some(42));
    assert!(
        step(&mut s, &mut p, &mut h, 2, false)
            .unbound_handles
            .is_empty()
    );
    assert!(p.bindings().is_empty());
    step(&mut s, &mut p, &mut h, 3, true);
    assert_eq!(p.bindings().local(e), Some(42));
    s.begin_replication(CompletedTick(4))
        .despawn(e, ExitReason::Destroyed);
    assert_eq!(
        step(&mut s, &mut p, &mut h, 4, false).unbound_handles,
        [(e, 42)]
    );
    assert_eq!(
        p.predicted_spawns_mut().register_predicted(k, 8),
        Registration::AlreadyRetired
    );
    p.bindings_mut().bind(entity(9), 91);
    p.bindings_mut().bind(entity(7), 71);
    assert!(s.disconnect_peer(sid, DisconnectReason::LocalClose(0)));
    assert_eq!(
        reconcile(&mut p, &mut h).unbound_handles,
        [(entity(7), 71), (entity(9), 91)]
    );
    assert!(p.bindings().is_empty());
}

#[test]
fn wave_c_final_polish_cut_instance_abort_replay_and_disconnect_unmatched() {
    use reelback_core::DisconnectReason;
    // 1. CutToken instance_id prevents cross-reconnect confirmation/discard.
    let scope = ScopeId(1);
    let tick = CompletedTick(2);
    let mut cuts = CutAssembler::new();
    let epochs = ScopeEpochTracker::new();
    let part = ConfirmationCutPart {
        scope,
        tick,
        required_structural_epoch: 0,
        expected_parts: 1,
        part_index: 0,
    };
    cuts.ingest_entries(part, 1, Timestamp::ZERO, vec![])
        .unwrap();
    let old_token = cuts.peek_ready_cut(scope, &epochs).unwrap().token();
    cuts.reset_for_reconnect();
    cuts.ingest_entries(part, 1, Timestamp::ZERO, vec![])
        .unwrap();
    let new_token = cuts.peek_ready_cut(scope, &epochs).unwrap().token();
    assert_ne!(old_token.instance_id, new_token.instance_id);
    assert!(!cuts.confirm_applied(old_token));
    assert!(!cuts.discard_cut(old_token));
    assert!(cuts.confirm_applied(new_token));

    // 2. abort_replay removes predictions newly created inside the aborted replay.
    let mut reg = PredictedSpawnRegistry::new();
    let k1 = key(PeerId(1), 1);
    let k2 = key(PeerId(1), 2);
    assert_eq!(reg.register_predicted(k1, 100), Registration::Registered);
    reg.begin_replay(BeforeFrame(0));
    assert_eq!(reg.register_predicted(k2, 200), Registration::Registered);
    assert_eq!(reg.abort_replay(), vec![(k2, 200)]);
    assert!(reg.finish_replay().is_empty());
    assert_eq!(reg.register_predicted(k2, 201), Registration::Registered);

    // 3. Disconnecting PredictedClientRoom surfaces unmatched predictions in unbound_predicted.
    let (mut s, mut p, mut h) = prediction_room(1);
    let (sid, owner) = s.in_game_peers().next().unwrap();
    let unmatched = key(owner, 99);
    assert_eq!(
        p.predicted_spawns_mut().register_predicted(unmatched, 777),
        Registration::Registered
    );
    assert!(s.disconnect_peer(sid, DisconnectReason::LocalClose(0)));
    let report = reconcile(&mut p, &mut h);
    assert_eq!(report.unbound_predicted, vec![(unmatched, 777)]);
}
