use super::*;
use reelback_core::{
    InMemoryClientDriver, PredictedEntityController, PredictedPose, ReconcileThresholds,
    ReconcileZone, wire_tags::STATE_BATCH_HEADER_BYTES, wire_tags::WIRE_TAG_STATE_BATCH_COMPACT,
};

type Client = ClientRoom<InMemoryClientDriver>;

pub(super) fn rooms(schemas: SchemaTable, mtu: usize) -> (ServerRoom, Client) {
    let driver =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let mut client = ClientRoom::new(
        driver.connector().connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut server = ServerRoom::new(
        schemas,
        ServerRoomConfig {
            max_datagram_bytes: mtu,
            ..Default::default()
        },
    );
    server.mount_driver(driver);
    let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut Vec::new());
    let _ = client.poll(Timestamp::ZERO, PollBudget::default(), &mut Vec::new());
    client.signal_in_game().unwrap();
    let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut Vec::new());
    (server, client)
}

fn broadcast(
    server: &mut ServerRoom,
    client: &mut Client,
    tick: u64,
    visible: &[(EntityKey, ViewMask)],
    candidates: &[PriorityCandidate],
) -> Vec<ClientRoomEvent> {
    let now = Timestamp::from_millis(tick * 16);
    server
        .broadcast_tick(
            CompletedTick(tick),
            now,
            |_, _, scope, state| {
                scope.extend_from_slice(visible);
                state.extend_from_slice(candidates);
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
    let mut events = Vec::new();
    let _ = client.poll(now, PollBudget::default(), &mut events);
    let _ = server.poll(now, PollBudget::default(), &mut Vec::new());
    events
}

#[test]
fn mixed_parent_and_reference_closure_preserves_views_and_live_incarnations() {
    static FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("target", FieldKind::EntityRef),
        FieldDesc::new("other", FieldKind::EntityRef),
    ];
    let schema = ComponentSchema::new("Links", 1, &FIELDS).unwrap();
    let links = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();
    let (mut server, mut client) = rooms(schemas, 1200);
    let child = entity(1, 0);
    let holder = entity(2, 0);
    let id = (1u64 << 36) + 3;
    let target = entity(id, 1);
    let owner = entity(4, 0);
    let ancestor = entity(5, 0);
    for (key, words) in [
        (holder, [3, 16, 4, 0]),
        (entity(id, 0), [0; 4]),
        (target, [2, 0, 0, 0]),
        (owner, [0; 4]),
    ] {
        server
            .upsert_component(key, links, CompletedTick(1), &words, false)
            .unwrap();
    }
    server.despawn_entity(entity(id, 0));
    server.entity_meta().set_entity_parent(child, Some(holder));
    server
        .entity_meta()
        .set_entity_parent(target, Some(ancestor));
    assert_eq!(server.entity_meta().entity_parent(child), Some(holder));
    let visible = [(child, ViewMask::PUBLIC), (owner, ViewMask::OWNER)];
    let events = broadcast(&mut server, &mut client, 1, &visible, &[]);
    let views: BTreeMap<_, _> = events
        .iter()
        .filter_map(|ev| match ev {
            ClientRoomEvent::EntitySpawned { entity, view, .. } => Some((*entity, *view)),
            _ => None,
        })
        .collect();
    assert_eq!(views.len(), 5);
    assert_eq!(views[&owner], ViewMask::OWNER);
    for key in [holder, target, ancestor] {
        assert_eq!(views[&key], ViewMask::PUBLIC);
    }
    server.entity_meta().set_auto_entity_ref_closure(false);
    broadcast(&mut server, &mut client, 2, &visible, &[]);
    assert!(client.is_entity_spawned(holder));
    assert!(!client.is_entity_spawned(target));
    assert!(!client.is_entity_spawned(ancestor));
    server.entity_meta().set_auto_entity_ref_closure(true);
    server.despawn_entity(target);
    assert_eq!(server.entity_meta().entity_parent(target), None);
    server.entity_meta().set_entity_parent(holder, Some(target));
    broadcast(&mut server, &mut client, 3, &visible, &[]);
    assert!(!client.is_entity_spawned(target));
    server.entity_meta().set_entity_parent(holder, None);
    assert_eq!(server.entity_meta().entity_parent(holder), None);
    server.despawn_entity(holder);
    assert_eq!(server.entity_meta().entity_parent(child), None);
}

#[test]
fn closure_stops_after_eight_edges_and_uses_all_explicit_roots() {
    let (mut server, mut client) = rooms(SchemaTable::new(), 1200);
    for i in 1..=10 {
        server
            .entity_meta()
            .set_entity_parent(entity(i, 0), Some(entity(i + 1, 0)));
    }
    broadcast(
        &mut server,
        &mut client,
        1,
        &[(entity(1, 0), ViewMask::PUBLIC)],
        &[],
    );
    assert_eq!(client.spawned_entity_count(), 9);
    assert!(client.is_entity_spawned(entity(9, 0)));
    assert!(!client.is_entity_spawned(entity(10, 0)));
    broadcast(
        &mut server,
        &mut client,
        2,
        &[
            (entity(1, 0), ViewMask::PUBLIC),
            (entity(3, 0), ViewMask::OWNER),
        ],
        &[],
    );
    assert!(client.is_entity_spawned(entity(11, 0)));
}

fn components() -> (SchemaTable, [ComponentId; 3]) {
    let mut schemas = SchemaTable::new();
    let mut ids = ["Left", "Right", "Independent"].map(|name| {
        let schema = ComponentSchema::new(name, 1, &ALT_FIELDS).unwrap();
        let id = schema.id();
        schemas.register(schema).unwrap();
        id
    });
    ids.sort_unstable();
    (schemas, ids)
}

fn candidate(entity: EntityKey, component: ComponentId, base_relevance: u32) -> PriorityCandidate {
    PriorityCandidate {
        entity,
        component,
        base_relevance,
        view: ViewMask::PUBLIC,
        spawn_gen: 0,
    }
}

#[test]
fn atomic_group_uses_best_priority_and_rolls_back_metadata_in_both_formats() {
    let (schemas, [a, b, c]) = components();
    let mut shadow = ShadowTable::new();
    let key = entity(1, 0);
    let tick = CompletedTick(1);
    for component in [a, b, c] {
        shadow
            .upsert(&schemas, key, component, tick, &[42, 1], false)
            .unwrap();
    }
    let group = |_, component| if component == c { 0 } else { 7 };
    let candidates = [
        candidate(key, b, 100),
        candidate(key, c, 50),
        candidate(key, a, 1),
    ];
    for compact in [false, true] {
        let mut scoped = ScopedEntities::new();
        if !compact {
            // Exhaust compact slots while keeping the full-key candidate authorized.
            for id in 2..=16385 {
                scoped.on_enter_or_update(entity(id, 0), ViewMask::PUBLIC);
            }
        }
        scoped.on_enter_or_update(key, ViewMask::PUBLIC);
        let mut peer = PeerReplicationState::new(PeerId(1));
        let mut priority = PriorityAccumulator::new();
        let mut packer = MtuStateDatagramPacker::new();
        let mut buf = [0; 1200];
        let one = packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &candidates[..1],
                    scoped: Some(&scoped),
                    tick,
                    mtu: 1200,
                    pack_budget_bytes: 1200,
                    policy: &|_, _| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(0),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut buf,
            )
            .unwrap()
            .bytes_written;
        let two = 2 * one - STATE_BATCH_HEADER_BYTES;
        let tight = packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &candidates,
                    scoped: Some(&scoped),
                    tick,
                    mtu: one,
                    pack_budget_bytes: one,
                    policy: &|e, c| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(group(e, c)),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            (
                tight.record_count,
                tight.deferred_count,
                tight.oversized_count,
                tight.bytes_written
            ),
            (1, 2, 2, one)
        );
        assert_eq!(buf[0], WIRE_TAG_STATE_BATCH_COMPACT);
        assert_eq!(packer.prepared_telemetry().len(), 1);
        assert_eq!(packer.prepared_telemetry()[0].component, c);
        packer.commit(&mut peer, &mut priority).unwrap();
        assert_eq!(priority.inspect(key, a), Some((1, 1)));
        assert_eq!(priority.inspect(key, b), Some((100, 1)));
        let both = packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &candidates,
                    scoped: Some(&scoped),
                    tick,
                    mtu: two,
                    pack_budget_bytes: two,
                    policy: &|e, c| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(group(e, c)),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            (
                both.record_count,
                both.deferred_count,
                both.oversized_count,
                both.bytes_written
            ),
            (2, 1, 0, two)
        );
        assert_eq!(buf[1], 2);
        assert_eq!(
            packer
                .prepared_telemetry()
                .iter()
                .map(|t| t.component)
                .collect::<Vec<_>>(),
            [a, b]
        );
        let mut high = candidates;
        high[1].base_relevance = 1000;
        buf.fill(0xcd);
        let partial = packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &high,
                    scoped: Some(&scoped),
                    tick,
                    mtu: two,
                    pack_budget_bytes: two,
                    policy: &|e, c| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(group(e, c)),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            (
                partial.record_count,
                partial.deferred_count,
                partial.oversized_count,
                partial.bytes_written
            ),
            (1, 2, 0, one)
        );
        assert_eq!(packer.prepared_telemetry().len(), 1);
        assert_eq!(packer.prepared_telemetry()[0].component, c);
        assert!(buf[one..].iter().all(|&byte| byte == 0xcd));
    }
}

#[test]
fn group_record_cap_and_remaining_slots_never_split_entities() {
    let (schemas, [id, _, _]) = components();
    let mut shadow = ShadowTable::new();
    let mut scoped = ScopedEntities::new();
    let tick = CompletedTick(1);
    let mut candidates = Vec::new();
    for i in 1..=66 {
        let key = entity(i, 0);
        shadow
            .upsert(&schemas, key, id, tick, &[42, 1], false)
            .unwrap();
        scoped.on_enter_or_update(key, ViewMask::PUBLIC);
        candidates.push(candidate(key, id, (67 - i) as u32));
    }
    let peer = PeerReplicationState::new(PeerId(1));
    let mut packer = MtuStateDatagramPacker::new();
    for (first, last, sent, oversized) in [(1, 65, 1, 65), (64, 65, 64, 0), (1, 64, 64, 0)] {
        let summary = packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &PriorityAccumulator::new(),
                    candidates: &candidates,
                    scoped: Some(&scoped),
                    tick,
                    mtu: 4096,
                    pack_budget_bytes: 4096,
                    policy: &|key, _| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(u32::from(
                            (first..=last).contains(&key.network_id.get()),
                        )),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut [0; 4096],
            )
            .unwrap();
        assert_eq!(
            (
                summary.record_count,
                summary.deferred_count,
                summary.oversized_count
            ),
            (sent, 66 - sent, oversized)
        );
        assert_eq!(packer.prepared_telemetry().len(), sent);
    }
}

#[test]
fn room_honors_component_override_and_entity_default_under_tight_mtu() {
    let (schemas, [a, b, c]) = components();
    let (mut server, mut client) = rooms(schemas, STATE_BATCH_HEADER_BYTES + 14);
    let key = entity(1, 0);
    server
        .entity_meta()
        .set_entity_packing_group(key, reelback_core::PackingGroupId(7));
    server
        .entity_meta()
        .set_packing_group(key, c, reelback_core::PackingGroupId(9));
    server
        .entity_meta()
        .set_packing_group(key, b, reelback_core::PackingGroupId(9));
    server
        .entity_meta()
        .set_packing_group(key, b, reelback_core::PackingGroupId(0));
    for component in [a, b, c] {
        server
            .upsert_component(key, component, CompletedTick(1), &[42, 1], false)
            .unwrap();
    }
    let visible = [(key, ViewMask::PUBLIC)];
    let candidates = [
        candidate(key, a, 100),
        candidate(key, b, 50),
        candidate(key, c, 1),
    ];
    for tick in 1..=2 {
        broadcast(&mut server, &mut client, tick, &visible, &candidates);
    }
    assert!(client.latest_component_words(key, a).is_none());
    assert!(client.latest_component_words(key, b).is_none());
    assert_eq!(
        client.latest_component_words(key, c),
        Some([42, 1].as_slice())
    );
    server
        .entity_meta()
        .set_entity_packing_group(key, reelback_core::PackingGroupId(0));
    broadcast(&mut server, &mut client, 3, &visible, &candidates);
    assert!(client.latest_component_words(key, a).is_some());
}

#[test]
fn prediction_deadband_decay_rollback_and_teleport_are_render_only() {
    use reelback_core::CorrectionOutcome;
    let applied = |out: CorrectionOutcome| match out {
        CorrectionOutcome::Applied(r) => r,
        other => panic!("expected Applied, got {other:?}"),
    };
    let mut controller = PredictedEntityController::new(ReconcileThresholds::default(), 0.1, 2.0);
    let auth = PredictedPose {
        position_m: [1.0e8, 0.0, 0.0],
        rotation_xyzw: [0.0, 0.0, 0.0, 1.0],
        linear_velocity_mps: [0.0; 3],
        angular_velocity_rps: [0.0; 3],
        sleeping: false,
    };
    let mut predicted = PredictedPose {
        rotation_xyzw: [0.0, 0.0, 0.0, -1.0],
        ..auth
    };
    predicted.position_m[0] += 0.001;
    let mut sleeping = PredictedEntityController::new(ReconcileThresholds::default(), 0.1, 2.0);
    let sleeping_pose = PredictedPose {
        sleeping: true,
        ..auth
    };
    let wake = applied(sleeping.evaluate(CompletedTick(1), &sleeping_pose, &auth));
    assert_eq!(wake.zone, ReconcileZone::SoftReconcile);
    let skip = applied(controller.evaluate(CompletedTick(1), &predicted, &auth));
    assert_eq!(skip.zone, ReconcileZone::SkipNoOp);
    assert_eq!(skip.visual_offset_m, [0.0; 3]);
    predicted.position_m[0] = auth.position_m[0] - 0.0625;
    let soft = applied(controller.evaluate(CompletedTick(2), &predicted, &auth));
    assert_eq!(soft.zone, ReconcileZone::SoftReconcile);
    assert!(!soft.should_hard_rollback);
    assert_eq!(soft.visual_offset_m, [-0.0625, 0.0, 0.0]);
    let offset = controller.step_visual_offset(0.016, [1.0, 0.0, 0.0]);
    assert!(offset[0] > -0.0625 && offset[0] < 0.0);
    assert_eq!(
        applied(controller.evaluate(CompletedTick(3), &auth, &auth)).visual_offset_m,
        offset
    );
    predicted.position_m[0] = auth.position_m[0] + 0.5;
    let hard = applied(controller.evaluate(CompletedTick(4), &predicted, &auth));
    assert_eq!(hard.zone, ReconcileZone::HardRollback);
    assert!(hard.should_hard_rollback);
    assert_eq!(hard.visual_offset_m[0], offset[0] + 0.5);
    predicted.position_m[0] += 4.0;
    assert_eq!(
        applied(controller.evaluate(CompletedTick(5), &predicted, &auth)).visual_offset_m,
        [0.0; 3]
    );
    predicted = auth;
    predicted.linear_velocity_mps[1] = 0.1;
    assert_eq!(
        applied(controller.evaluate(CompletedTick(6), &predicted, &auth)).zone,
        ReconcileZone::SoftReconcile
    );
    predicted = auth;
    predicted.rotation_xyzw = [0.0, 0.0, 0.2, 0.9797959];
    assert!(applied(controller.evaluate(CompletedTick(7), &predicted, &auth)).should_hard_rollback);
    let plan = controller.classify(&predicted, &auth);
    assert_eq!(controller.last_authoritative_tick(), Some(CompletedTick(7)));
    let previous = controller.visual_offset_m();
    assert_eq!(
        controller.commit_correction(CompletedTick(7), plan),
        CorrectionOutcome::Duplicate
    );
    assert_eq!(
        controller.evaluate(CompletedTick(7), &predicted, &auth),
        CorrectionOutcome::Duplicate
    );
    assert_eq!(
        controller.commit_correction(CompletedTick(3), plan),
        CorrectionOutcome::Stale
    );
    assert_eq!(
        controller.evaluate(CompletedTick(3), &predicted, &auth),
        CorrectionOutcome::Stale
    );
    assert_eq!(previous, controller.visual_offset_m());
    assert!(matches!(
        controller.commit_correction(CompletedTick(8), plan),
        CorrectionOutcome::Applied(_)
    ));
}

#[test]
fn batch_interpolation_skips_missing_tracks_and_reuses_output() {
    let mut client = reelback_core::ClientPresentation::new(Default::default());
    let keys = [entity(2, 0), entity(3, 0), entity(1, 0)];
    for key in [keys[0], keys[2]] {
        for tick in 1..=2 {
            assert!(client.interpolation_mut().push_sample(
                key,
                InterpTransformSample {
                    tick: CompletedTick(tick),
                    position_f64: [tick as f64, key.network_id.get() as f64, 0.0],
                    ..Default::default()
                }
            ));
        }
    }
    let mut out = Vec::with_capacity(2);
    let ptr = out.as_ptr();
    let time = reelback_core::RenderTime {
        whole: CompletedTick(3),
        fraction: 0.5,
    };
    for _ in 0..2 {
        client.sample_interpolated_batch(&keys, time, 0.016, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, keys[0]);
        assert_eq!(out[0].1.position_f64, [1.5, 2.0, 0.0]);
        assert_eq!(
            client.interpolation().sample(keys[0], time, 0.016),
            Some(out[0].1)
        );
        assert_eq!(out[1].0, keys[2]);
        assert_eq!(out.as_ptr(), ptr);
    }
    client.sample_interpolated_batch(&[], time, 0.016, &mut out);
    assert!(out.is_empty());
}

#[test]
fn audit_p1_owner_entity_ref_does_not_leak_to_public_and_slots_exhaust_fresh_indices_first() {
    use reelback_core::ScopedEntities;
    use reelback_wire::{ComponentSchema, FieldDesc, FieldKind};

    // 1. A7: `OWNER`-only EntityRef MUST NOT pull target into a `PUBLIC`-only observer's AOI.
    static OWNER_REF_FIELDS: [FieldDesc; 1] =
        [FieldDesc::new("secret_target", FieldKind::EntityRef).with_view(ViewMask::OWNER)];
    let ref_schema = ComponentSchema::new("OwnerSecretRef", 1, &OWNER_REF_FIELDS).unwrap();
    let ref_id = ref_schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(ref_schema).unwrap();

    let (mut server, mut client) = rooms(schemas, 1200);
    let actor = entity(10, 0);
    let secret = entity(20, 0);
    let raw = secret.network_id.get();
    server
        .upsert_component(
            actor,
            ref_id,
            CompletedTick(1),
            &[raw as u32, (raw >> 32) as u32],
            false,
        )
        .unwrap();
    server
        .upsert_component(secret, ref_id, CompletedTick(1), &[0, 0], false)
        .unwrap();

    let mut prof = NetDbgBitProfiler::new();
    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    for tick in 1..=3u64 {
        let now = Timestamp::from_millis(tick * 16 + 100);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, _| {
                    vis.push((actor, ViewMask::PUBLIC));
                    vis.push((actor, ViewMask::ALL));
                },
                &mut prof,
            )
            .unwrap();
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
    }
    assert!(client.is_entity_spawned(actor));
    assert!(
        !client.is_entity_spawned(secret),
        "OWNER-only EntityRef must NOT leak target entity into PUBLIC observer scope"
    );

    // 2. A6: `ScopedEntities::alloc_slot` MUST allocate fresh indices 0, 1, 2... before recycling
    //    freed slot 0, avoiding 16-spawn 4-bit generation wraparound.
    let mut scoped = ScopedEntities::new();
    let e1 = entity(100, 0);
    let e2 = entity(101, 0);
    scoped.sync_visible(&[(e1, ViewMask::PUBLIC)]);
    let s1 = scoped.slot_for(e1).unwrap();
    assert_eq!((s1.slot(), s1.generation()), (0, 0));
    let g1 = match scoped.iter_pending_commands().next().unwrap() {
        reelback_core::ScopeLifecycleCmd::Spawn { stamp, .. } => stamp.spawn_gen,
        _ => panic!("expected spawn"),
    };
    assert!(scoped.confirm_spawn_acked(e1, g1));
    scoped.sync_visible(&[]);
    let d1 = match scoped.iter_pending_commands().next().unwrap() {
        reelback_core::ScopeLifecycleCmd::Despawn { stamp, .. } => stamp.spawn_gen,
        _ => panic!("expected despawn"),
    };
    assert!(scoped.confirm_despawn_acked(e1, d1));
    scoped.sync_visible(&[(e2, ViewMask::PUBLIC)]);
    let s2 = scoped.slot_for(e2).unwrap();
    assert_eq!(
        (s2.slot(), s2.generation()),
        (1, 0),
        "alloc_slot must exhaust fresh slot indices before recycling slot 0"
    );
}

#[test]
fn compact_exhaustion_retires_all_generations_and_uses_full_key() {
    use reelback_core::ScopedEntities;
    let mut scoped = ScopedEntities::new();
    let e = entity(1, 0);
    for i in 0..262144u32 {
        let generation = scoped.on_enter_or_update(e, ViewMask::PUBLIC);
        let slot = scoped.slot_for(e).unwrap();
        assert_eq!(slot.slot(), (i % 16384) as u16);
        assert_eq!(slot.generation(), (i / 16384) as u8);
        assert!(scoped.confirm_spawn_acked(e, generation));
        let exit = scoped.on_exit(e).unwrap();
        assert!(scoped.confirm_despawn_acked(e, exit));
    }
    let generation = scoped.on_enter_or_update(e, ViewMask::PUBLIC);
    assert!(scoped.confirm_spawn_acked(e, generation));
    assert!(scoped.slot_for(e).is_none());
    let (schemas, [component, ..]) = components();
    let mut shadow = ShadowTable::new();
    shadow
        .upsert(&schemas, e, component, CompletedTick(1), &[42, 1], false)
        .unwrap();
    let mut buf = [0u8; 512];
    let mut cand = candidate(e, component, 10);
    cand.spawn_gen = generation;
    let summary = MtuStateDatagramPacker::new()
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &PeerReplicationState::new(PeerId(1)),
                priority: &PriorityAccumulator::new(),
                candidates: &[cand],
                scoped: Some(&scoped),
                tick: CompletedTick(1),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut buf,
        )
        .unwrap();
    assert!(summary.bytes_written > 0);
    assert_eq!(buf[0], WIRE_TAG_STATE_BATCH_COMPACT);
    assert_ne!(buf[STATE_BATCH_HEADER_BYTES + 2] & 0x80, 0);
}

#[test]
fn standalone_view_tracks_poll_with_lifecycle() {
    let (mut server, mut client) = rooms(SchemaTable::new(), 1200);
    let mut view = reelback_core::ClientPresentation::new(Default::default());
    let a = entity(1, 0);
    let b = entity(2, 0);
    for key in [a, b] {
        view.interpolation_mut()
            .push_sample(key, Default::default());
        view.smoother_mut(key).visual_offset = [1.; 3];
    }
    let _ = view.advance_render_time(0, CompletedTick(10), 1000);
    let _ = broadcast(
        &mut server,
        &mut client,
        1,
        &[(a, ViewMask::PUBLIC), (b, ViewMask::PUBLIC)],
        &[],
    );
    server.despawn_entity(a);
    let now = Timestamp::from_millis(32);
    server
        .broadcast_tick(
            CompletedTick(2),
            now,
            |_, _, visible, _| visible.push((b, ViewMask::PUBLIC)),
            &mut NoopTelemetrySink,
        )
        .unwrap();
    let _ = client.poll_with(now, PollBudget::default(), |event| {
        view.on_client_event(&event)
    });
    assert!(view.smoother(a).is_none());
    assert!(view.smoother(b).is_some());
    assert_eq!(view.interpolation().entity_count(), 1);
    let sid = server.in_game_peers().next().unwrap().0;
    assert!(server.disconnect_peer(sid, DisconnectReason::LocalClose(12)));
    let _ = client.poll_with(now, PollBudget::default(), |event| {
        view.on_client_event(&event)
    });
    assert!(view.smoother(b).is_none());
    assert_eq!(view.interpolation().entity_count(), 0);
    assert!(
        view.render_clock_mut()
            .advance_render_time(now, core::num::NonZeroU64::MIN)
            .is_none()
    );
}

#[test]
fn track_h2_presentation_wan_window_extreme_lerp_and_rotation_smoothing() {
    use reelback_core::{
        AuthRejectReason, CandidateSpec, ClientPresentation, ClientTransport, CorrectionOutcome,
        DisconnectReason, DiscontinuityPolicy, FallbackStopReason, FallbackTransportDriver,
        Interpolatable, PredictedEntityController, PredictedPose, ReconcileThresholds,
        ReconnectPolicy, RenderTime, SampleHistory, SmoothingAction, TransportFaultKind,
    };

    // 1. WAN render clock stays strictly behind latest server tick without +RTT/2 overshoot.
    let mut view = ClientPresentation::new(Default::default());
    let delay = ClientPresentation::recommended_interpolation_delay_ticks(10_000, 16_667);
    assert!((2..=8).contains(&delay));
    for tick in 10..=30u64 {
        let rt = view.advance_render_time(16_667, CompletedTick(tick), 16_667);
        assert!(
            rt.whole.get() <= tick,
            "render clock {rt:?} must never overshoot latest received server tick {tick}"
        );
    }

    // 2. Extreme-magnitude lerp must not overflow to Inf/NaN, and [T; N]::extrapolate works.
    let mut history: SampleHistory<[f32; 2]> = SampleHistory::new(4);
    history.push(CompletedTick(1), 0, [-f32::MAX, 10.0]);
    history.push(CompletedTick(2), 0, [f32::MAX, 20.0]);
    let mid = history
        .sample(
            RenderTime {
                whole: CompletedTick(1),
                fraction: 0.5,
            },
            SmoothingAction::InterpolateAndExtrapolate {
                max_extrapolation_ticks: 2,
            },
            DiscontinuityPolicy::Snap,
        )
        .unwrap();
    assert!(mid[0].is_finite() && mid[0].abs() < 1.0);
    assert!((mid[1] - 15.0).abs() < 1e-4);
    let extrap = <[f32; 2] as Interpolatable>::extrapolate(&[10.0, 2.0], &[20.0, 6.0], 0.5);
    assert!((extrap[0] - 25.0).abs() < 1e-4 && (extrap[1] - 8.0).abs() < 1e-4);

    // 3. Non-replay commit_correction smooths rotation deltas and decays exponentially.
    let mut controller = PredictedEntityController::new(ReconcileThresholds::default(), 0.05, 2.0);
    let predicted = PredictedPose {
        position_m: [0.0; 3],
        rotation_xyzw: [0.0, 0.0, 0.0, 1.0],
        linear_velocity_mps: [0.0; 3],
        angular_velocity_rps: [0.0; 3],
        sleeping: false,
    };
    let auth = PredictedPose {
        rotation_xyzw: [0.0, 0.0, 0.04, 0.999_199_7],
        ..predicted
    };
    let plan = controller.classify(&predicted, &auth);
    assert!(matches!(
        controller.commit_correction(CompletedTick(1), plan),
        CorrectionOutcome::Applied(_)
    ));
    let before = controller.smoother().visual_rot_offset;
    assert!(before[2].abs() > 0.01);
    let _ = controller.step_visual_offset(0.05, [0.0; 3]);
    let after = controller.smoother().visual_rot_offset;
    assert!(after[2].abs() < before[2].abs());

    // 4. Exhaustive 0..=u16::MAX round-trip parity for AuthRejectReason and TransportFaultKind.
    for raw in 0..=u16::MAX {
        let auth_r = AuthRejectReason::from_code(raw);
        assert_eq!(auth_r.code(), raw);
        let fault = TransportFaultKind::from_wire_code(raw);
        if raw != reelback_core::transport_framing::fault::HANDSHAKE_RESPONSE {
            assert_eq!(fault.wire_code(), raw);
        } else {
            assert_eq!(fault, TransportFaultKind::HandshakeFailed);
        }
    }

    // 5. FallbackTransportDriver::disconnect preserves ProtocolMismatch & AuthRejected stop reasons.
    let driver =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = driver.connector();
    let mut fb = FallbackTransportDriver::boxed(
        vec![CandidateSpec::new("primary", 1_000_000)],
        ReconnectPolicy::default(),
        move |_| {
            Ok(alloc::boxed::Box::new(
                conn.connect_local_client(Vec::new()),
            ))
        },
    )
    .unwrap();
    let _ = fb.poll_client(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());
    fb.disconnect(DisconnectReason::TransportFault(
        TransportFaultKind::ProtocolMismatch,
    ));
    assert_eq!(fb.stop_reason(), Some(FallbackStopReason::ProtocolMismatch));
}

#[test]
fn server_pool_preserves_global_despawns_across_parallel_broadcast() {
    let driver =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = driver.connector();
    let mut c1 = ClientRoom::new(
        conn.connect_local_client(Vec::new()),
        SchemaTable::new(),
        ClientRoomConfig::default(),
    );
    let mut c2 = ClientRoom::new(
        conn.connect_local_client(Vec::new()),
        SchemaTable::new(),
        ClientRoomConfig::default(),
    );
    let mut server = ServerRoom::new(
        SchemaTable::new(),
        ServerRoomConfig {
            parallel_peer_threshold: 2,
            parallel_max_threads: 2,
            ..Default::default()
        },
    );
    server.mount_driver(driver);
    let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut Vec::new());
    let _ = c1.poll(Timestamp::ZERO, PollBudget::default(), &mut Vec::new());
    let _ = c2.poll(Timestamp::ZERO, PollBudget::default(), &mut Vec::new());
    c1.signal_in_game().unwrap();
    c2.signal_in_game().unwrap();
    let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut Vec::new());

    let doomed = entity(99, 0);
    let alive = entity(100, 0);
    server.despawn_entity(doomed);
    let now = Timestamp::from_millis(16);
    server
        .broadcast_tick(
            CompletedTick(1),
            now,
            |_, _, vis, _| {
                vis.push((doomed, ViewMask::PUBLIC));
                vis.push((alive, ViewMask::PUBLIC));
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
    let _ = c1.poll(now, PollBudget::default(), &mut Vec::new());
    let _ = c2.poll(now, PollBudget::default(), &mut Vec::new());
    assert!(!c1.is_entity_spawned(doomed) && c1.is_entity_spawned(alive));
    assert!(!c2.is_entity_spawned(doomed) && c2.is_entity_spawned(alive));
    // Verify globally_despawned survived the Arc::try_unwrap round-trip on tick 2 as well!
    let now2 = Timestamp::from_millis(32);
    server
        .broadcast_tick(
            CompletedTick(2),
            now2,
            |_, _, vis, _| {
                vis.push((doomed, ViewMask::PUBLIC));
                vis.push((alive, ViewMask::PUBLIC));
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
    let _ = c1.poll(now2, PollBudget::default(), &mut Vec::new());
    assert!(
        !c1.is_entity_spawned(doomed),
        "global despawn tombstone must survive pooled broadcast_tick"
    );
}
