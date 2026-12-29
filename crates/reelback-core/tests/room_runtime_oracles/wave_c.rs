use super::*;
use crate::{
    ApplyGroupId, DeliveryDependency as Dep, EventAudience as Audience, ExitReason, InterestFilter,
    InterestRoomId, LifecycleStamp, PackingGroupId, SendPolicy, SpawnLayout, SpawnLayoutId,
    SpawnLayoutRegistry, TrafficClass,
};
type ServerKey = DriverKey<ScriptedRoomDriver>;
type Client = ClientRoom<ScriptedRoomDriver>;
fn frames(s: &mut ServerRoom, k: ServerKey) -> Vec<OutboundMessage> {
    let d = s.mux_mut().driver_mut(k).unwrap();
    d.flushed_outbound
        .drain(..)
        .chain(d.staged_outbound.drain(..))
        .map(|(_, m)| m)
        .collect()
}
fn push(c: &mut Client, m: &OutboundMessage) -> Vec<ClientRoomEvent> {
    c.driver_mut()
        .inbound
        .push_back(message(m.lane, m.payload.clone()));
    let mut ev = vec![];
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut ev);
    ev
}
fn ack(c: &mut Client, s: &mut ServerRoom, k: ServerKey) {
    let d = c.driver_mut();
    for (_, m) in d
        .flushed_outbound
        .drain(..)
        .chain(d.staged_outbound.drain(..))
    {
        s.mux_mut()
            .driver_mut(k)
            .unwrap()
            .inbound
            .push_back(message(m.lane, m.payload));
    }
    let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
}
fn broadcast(
    s: &mut ServerRoom,
    t: u64,
    visible: &[EntityKey],
    records: &[(EntityKey, ComponentId)],
) {
    s.broadcast_tick(
        CompletedTick(t),
        Timestamp::ZERO,
        |_, _, vis, c| {
            vis.extend(visible.iter().map(|&e| (e, ViewMask::PUBLIC)));
            c.extend(
                records
                    .iter()
                    .map(|&(e, id)| PriorityCandidate::new(e, id, ViewMask::PUBLIC, 1)),
            );
        },
        &mut NoopTelemetrySink,
    )
    .unwrap();
}
fn boot(s: &mut ServerRoom, k: ServerKey, c: &mut Client, entities: &[EntityKey]) {
    frames(s, k);
    broadcast(s, 1, entities, &[]);
    for m in frames(s, k) {
        push(c, &m);
    }
    ack(c, s, k);
}
#[test]
fn removal_fences_late_full_delta_and_old_ack_through_backpressure() {
    let (mut s, k, id) = server(1200);
    let mut c = client(DecodeBudget::default());
    let e = entity(1, 3);
    boot(&mut s, k, &mut c, &[e]);
    broadcast(&mut s, 2, &[e], &[(e, id)]);
    let full = frames(&mut s, k).remove(0);
    assert!(matches!(
        push(&mut c, &full).as_slice(),
        [ClientRoomEvent::ComponentUpdated {
            encoding: StateEncoding::Full,
            ..
        }]
    ));
    ack(&mut c, &mut s, k);
    s.begin_replication(CompletedTick(3))
        .upsert_component(e, id, &pack_words([0.01; 3], 2, 0), false)
        .unwrap();
    broadcast(&mut s, 3, &[e], &[(e, id)]);
    let delta = frames(&mut s, k).remove(0);
    assert!(matches!(
        push(&mut c, &delta).as_slice(),
        [ClientRoomEvent::ComponentUpdated {
            encoding: StateEncoding::Delta,
            ..
        }]
    ));
    let before = s.shadow().arena_word_len();
    assert!(
        s.begin_replication(CompletedTick(4))
            .remove_component(e, id)
    );
    assert!(!s.remove_component(e, id));
    assert!(s.shadow().latest_words(e, id).is_none());
    ack(&mut c, &mut s, k);
    assert!(s.peer_replication(SID).unwrap().baseline(e, id).is_none());
    s.mux_mut().driver_mut(k).unwrap().fail_reliable_with = Some(SendError::WouldBlock);
    broadcast(&mut s, 4, &[e], &[]);
    assert!(frames(&mut s, k).is_empty());
    assert_eq!(
        s.bump_scope_epoch(SID, ScopeId::DEFAULT),
        Err(SendError::WouldBlock)
    );
    s.mux_mut().driver_mut(k).unwrap().fail_reliable_with = None;
    broadcast(&mut s, 5, &[e], &[]);
    let remove = frames(&mut s, k).remove(0);
    assert_eq!(remove.lane, Lane::ReliableOrdered);
    assert!(matches!(
        push(&mut c, &remove).as_slice(),
        [ClientRoomEvent::ComponentRemoved {
            stamp: LifecycleStamp {
                effective_tick: CompletedTick(4),
                structural_epoch: 1,
                ..
            },
            ..
        }]
    ));
    assert!(!c.request_baseline_resync(e, id));
    for m in [&full, &delta] {
        assert!(push(&mut c, m).is_empty());
        assert_eq!(c.latest_component_words(e, id), None);
    }
    ack(&mut c, &mut s, k);
    s.begin_replication(CompletedTick(6))
        .upsert_component(e, id, &pack_words([1.; 3], 42, 0), false)
        .unwrap();
    assert_eq!(s.shadow().arena_word_len(), before);
    broadcast(&mut s, 6, &[e], &[(e, id)]);
    let mut messages = frames(&mut s, k);
    assert_eq!(messages.len(), 1);
    let insert = messages.remove(0);
    c.driver_mut().fail_reliable_with = Some(SendError::WouldBlock);
    assert!(matches!(
        push(&mut c, &insert).as_slice(),
        [ClientRoomEvent::ComponentInserted {
            stamp: LifecycleStamp {
                structural_epoch: 2,
                ..
            },
            ..
        }]
    ));
    assert!(push(&mut c, &remove).is_empty());
    assert!(push(&mut c, &full).is_empty());
    assert!(push(&mut c, &delta).is_empty());
    assert!(c.latest_component_words(e, id).is_none());
    ack(&mut c, &mut s, k);
    broadcast(&mut s, 6, &[e], &[(e, id)]);
    assert!(
        frames(&mut s, k).is_empty(),
        "state must wait for the insert ACK"
    );
    c.driver_mut().fail_reliable_with = None;
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    ack(&mut c, &mut s, k);
    broadcast(&mut s, 7, &[e], &[(e, id)]);
    assert!(matches!(
        push(&mut c, &frames(&mut s, k).remove(0)).as_slice(),
        [ClientRoomEvent::ComponentUpdated { .. }]
    ));
    assert_eq!(c.latest_component_words(e, id).unwrap()[6], 42);
}
#[test]
fn exit_reasons_preserve_authoritative_boundary_and_live_incarnation() {
    for reason in [
        ExitReason::OutOfInterest,
        ExitReason::Destroyed,
        ExitReason::Replaced,
    ] {
        let (mut s, k, id) = server(1200);
        let mut c = client(DecodeBudget::default());
        let e = entity(1, 3);
        boot(&mut s, k, &mut c, &[e]);
        assert_eq!(s.live_entity(e.network_id), Some(e));
        let next = entity(1, 4);
        let mut world = s.begin_replication(CompletedTick(2));
        match reason {
            ExitReason::Destroyed => world.despawn(e, reason),
            ExitReason::Replaced => {
                world
                    .upsert_component(next, id, &pack_words([0.; 3], 7, 1), false)
                    .unwrap();
            }
            ExitReason::OutOfInterest => {
                world.assign_interest_room(e, InterestRoomId(42));
                world
                    .interest_rooms_mut()
                    .join(PeerId(12), InterestRoomId(42));
                assert!(s.interest_rooms().visible(PeerId(12), e));
            }
        }
        broadcast(&mut s, 5, &[], &[]);
        assert_eq!(s.timeline().broadcast_tick, CompletedTick(5));
        let m = frames(&mut s, k).remove(0);
        let mut invalid = m.clone();
        let mut b = invalid.payload.into_vec();
        *b.last_mut().unwrap() = 3;
        invalid.payload = b.into();
        assert!(push(&mut c, &invalid).is_empty());
        assert!(c.is_entity_spawned(e));
        let expected = if reason == ExitReason::OutOfInterest {
            5
        } else {
            2
        };
        assert!(
            matches!(push(&mut c,&m).as_slice(),[ClientRoomEvent::EntityDespawned{stamp,reason:r,..}]if *r==reason&&stamp.effective_tick==CompletedTick(expected))
        );
        assert_eq!(
            s.live_entity(e.network_id),
            match reason {
                ExitReason::OutOfInterest => Some(e),
                ExitReason::Destroyed => None,
                ExitReason::Replaced => Some(next),
            }
        );
    }
}
#[test]
fn layout_waits_for_both_components_and_cancels_on_exit() {
    let (mut schemas, a) = make_schema_table();
    let b = ComponentSchema::new("Score", 1, &ALT_FIELDS).unwrap();
    let bid = b.id();
    schemas.register(b).unwrap();
    let layout = SpawnLayout {
        id: SpawnLayoutId(7),
        required_components: vec![a, bid],
    };
    let mut registry = SpawnLayoutRegistry::new();
    assert!(registry.register(layout.clone()));
    let mut reverse = SpawnLayoutRegistry::new();
    let mut l = layout.clone();
    l.required_components.reverse();
    reverse.register(l);
    assert_eq!(
        registry.readiness_fingerprint(&schemas),
        reverse.readiness_fingerprint(&schemas)
    );
    assert_ne!(
        registry.readiness_fingerprint(&schemas),
        crate::readiness_fingerprint(&schemas)
    );
    let mem = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let conn = mem.connector();
    let mut s = ServerRoom::new(schemas.clone(), Default::default());
    s.mount_driver(mem);
    let mut c = ClientRoom::new(
        conn.connect_local_client(vec![]),
        schemas.clone(),
        Default::default(),
    );
    let mut bad = ClientRoom::new(
        conn.connect_local_client(vec![]),
        schemas,
        Default::default(),
    );
    assert!(c.register_spawn_layout(layout.clone()));
    assert!(s.register_spawn_layout(layout.clone()));
    let now = Timestamp::ZERO;
    let budget = PollBudget::default();
    let _ = s.poll(now, budget, &mut vec![]);
    for client in [&mut c, &mut bad] {
        let _ = client.poll(now, budget, &mut vec![]);
        client.signal_in_game().unwrap();
    }
    let _ = s.poll(now, budget, &mut vec![]);
    assert_eq!(s.in_game_peer_count(), 1);
    let (sid, _) = s.in_game_peers().next().unwrap();
    let first = entity(1, 1);
    let second = entity(2, 1);
    let third = entity(3, 1);
    for e in [first, second, third] {
        let mut world = s.begin_replication(CompletedTick(1));
        assert!(world.set_spawn_layout(e, layout.id));
        world
            .upsert_component(e, a, &pack_words([0.; 3], 1, 1), false)
            .unwrap();
        world.upsert_component(e, bid, &[7, 1], false).unwrap();
    }
    let mut all = vec![];
    for tick in 1..=5 {
        let mut events = vec![];
        let visible = if tick < 3 {
            vec![first, second, third]
        } else {
            vec![first, third]
        };
        let records = if tick == 2 {
            vec![(first, a), (second, a), (third, a)]
        } else if tick >= 3 {
            vec![(first, bid)]
        } else {
            vec![]
        };
        broadcast(&mut s, tick, &visible, &records);
        if tick == 4 {
            send_cut(
                &mut s,
                sid,
                SCOPE,
                CompletedTick(4),
                &[(third, bid, ViewMask::PUBLIC)],
            )
            .unwrap();
        }
        let _ = c.poll(now, budget, &mut events);
        let _ = s.poll(now, budget, &mut vec![]);
        let ready: Vec<_> = events
            .iter()
            .filter_map(|e| {
                if let ClientRoomEvent::EntityReady { entity, .. } = e {
                    Some(*entity)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            ready,
            match tick {
                3 => vec![first],
                4 => vec![third],
                _ => vec![],
            }
        );
        all.extend(events);
    }
    assert_eq!(
        all.iter()
            .filter(|e| matches!(
                e,
                ClientRoomEvent::EntitySpawned {
                    layout: Some(SpawnLayoutId(7)),
                    ..
                }
            ))
            .count(),
        3
    );
    assert!(!c.is_entity_spawned(second));
}

#[test]
fn causal_delivery_waits_for_ordered_lane_and_bounds_its_fifo() {
    let (mut s, k, _) = server(1200);
    let mut c = client(DecodeBudget::default());
    let e = entity(1, 3);
    frames(&mut s, k);
    broadcast(&mut s, 1, &[e], &[]);
    let spawn = frames(&mut s, k).remove(0);
    let emit = |s: &mut ServerRoom, d, id| {
        s.emit_gameplay_event(Audience::Observers(e), d, CompletedTick(1), id, b"evt")
    };
    assert_eq!(emit(&mut s, Dep::AfterSpawn(e), 1), 1);
    assert_eq!(
        emit(
            &mut s,
            Dep::AtStructuralEpoch {
                scope: SCOPE,
                epoch: 1
            },
            2
        ),
        1
    );
    assert_eq!(emit(&mut s, Dep::AfterSpawn(e), 3), 1);
    assert_eq!(s.bump_scope_epoch(SID, SCOPE), Ok(1));
    let mut traffic = frames(&mut s, k);
    let epoch = traffic.pop().unwrap();
    for m in &traffic {
        assert_eq!(m.lane, Lane::ReliableOrderedGameplay);
        assert!(push(&mut c, m).is_empty());
    }
    assert_eq!(c.pending_gameplay_events(), 3);
    let events = push(&mut c, &spawn);
    assert!(
        matches!(events.as_slice(),[ClientRoomEvent::EntitySpawned{..},ClientRoomEvent::EntityReady{..},ClientRoomEvent::GameplayEventReceived(a),ClientRoomEvent::GameplayEventReceived(b)]if a.event_id==1&&b.event_id==3)
    );
    assert!(
        matches!(push(&mut c,&epoch).as_slice(),[ClientRoomEvent::GameplayEventReceived(ev)] if ev.event_id==2)
    );
    let dep = Dep::AtStructuralEpoch {
        scope: SCOPE,
        epoch: 2,
    };
    for n in 0..257 {
        emit(&mut s, dep, n);
    }
    for m in frames(&mut s, k) {
        assert!(push(&mut c, &m).is_empty());
    }
    assert_eq!(c.pending_gameplay_events(), 256);
    s.bump_scope_epoch(SID, SCOPE).unwrap();
    let ev = push(&mut c, &frames(&mut s, k).remove(0));
    assert_eq!(ev.len(), 256);
    assert!(matches!(ev.first(),Some(ClientRoomEvent::GameplayEventReceived(m)) if m.event_id==1));
    let dead = entity(9, 1);
    for n in 0..3 {
        assert_eq!(
            s.emit_gameplay_event(
                Audience::Peer(SID),
                Dep::AfterSpawn(dead),
                CompletedTick(2),
                n,
                vec![0; 100_000]
            ),
            1
        );
    }
    for m in frames(&mut s, k) {
        push(&mut c, &m);
    }
    assert_eq!(c.pending_gameplay_events(), 2);
    let _ = c.poll(
        Timestamp::from_millis(10000),
        PollBudget::default(),
        &mut vec![],
    );
    assert_eq!(c.pending_gameplay_events(), 0);
    let before = s
        .egress_ledger(SID)
        .unwrap()
        .accepted_bytes(TrafficClass::Structural);
    s.mux_mut().driver_mut(k).unwrap().fail_reliable_with = Some(SendError::WouldBlock);
    assert_eq!(s.bump_scope_epoch(SID, SCOPE), Err(SendError::WouldBlock));
    assert_eq!(
        before,
        s.egress_ledger(SID)
            .unwrap()
            .accepted_bytes(TrafficClass::Structural)
    );
}
#[test]
fn missing_baseline_aborts_apply_group_but_not_packing_group() {
    for atomic in [false, true] {
        let (mut s, k, id) = server(1200);
        let mut c = client(DecodeBudget::default());
        let a = entity(1, 3);
        let b = entity(2, 3);
        let records = [(a, id), (b, id)];
        boot(&mut s, k, &mut c, &[a, b]);
        broadcast(&mut s, 2, &[a, b], &records);
        let initial = frames(&mut s, k).remove(0);
        push(&mut c, &initial);
        ack(&mut c, &mut s, k);
        assert!(c.evict_local_baseline(b, id));
        for (e, _) in records {
            let mut w = s.begin_replication(CompletedTick(3));
            if atomic {
                w.set_apply_group(e, id, ApplyGroupId(9));
            } else {
                w.set_packing_group(e, id, PackingGroupId(9));
            }
            w.upsert_component(e, id, &pack_words([0.01; 3], 3, 77), false)
                .unwrap();
        }
        broadcast(&mut s, 3, &[a, b], &records);
        let packet = frames(&mut s, k).remove(0);
        let events = push(&mut c, &packet);
        assert!(
            events.iter().any(
                |ev| matches!(ev,ClientRoomEvent::BaselineMissingSent{entity,..} if *entity==b)
            )
        );
        assert_eq!(
            events
                .iter()
                .filter(|ev| matches!(ev, ClientRoomEvent::ComponentUpdated { .. }))
                .count(),
            usize::from(!atomic)
        );
        assert_eq!(
            c.latest_component_words(a, id).unwrap()[6],
            if atomic { 1 } else { 3 }
        );
        assert!(c.latest_component_words(b, id).is_none());
        let acks: Vec<_> = c
            .driver()
            .flushed_outbound
            .iter()
            .filter_map(|(_, m)| {
                if m.payload.first() == Some(&WIRE_TAG_FAST_ACK) {
                    FastAckMessage::decode(&m.payload[1..]).ok()
                } else {
                    None
                }
            })
            .collect();
        let mask = acks
            .iter()
            .find_map(|ack| {
                if let FastAckMessage::StateAck { applied_mask, .. } = ack {
                    Some(*applied_mask)
                } else {
                    None
                }
            })
            .unwrap_or(0);
        assert_eq!(mask, if atomic { 0 } else { 1 });
        ack(&mut c, &mut s, k);
        broadcast(&mut s, 4, &[a, b], &records);
        push(&mut c, &frames(&mut s, k).remove(0));
        for (e, _) in records {
            assert_eq!(c.latest_component_words(e, id).unwrap()[6], 3);
        }
    }
}
#[test]
fn stale_slot_aborts_whole_group_and_oversize_reports_both_constraints() {
    let (schemas, id) = make_schema_table();
    let mut shadow = ShadowTable::new();
    let mut scoped = ScopedEntities::new();
    let mut candidates = vec![];
    for n in 1..=2 {
        let e = entity(n, 1);
        scoped.on_enter_or_update(e, ViewMask::PUBLIC);
        shadow
            .upsert(
                &schemas,
                e,
                id,
                CompletedTick(1),
                &pack_words([0.; 3], 3, 7),
                false,
            )
            .unwrap();
        candidates.push(PriorityCandidate::new(e, id, ViewMask::PUBLIC, 1));
    }
    let mut buf = [0; 512];
    let mut packer = MtuStateDatagramPacker::new();
    for mtu in [20, 512] {
        let result = packer
            .prepare(
                crate::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &PeerReplicationState::new(PeerId(1)),
                    priority: &PriorityAccumulator::new(),
                    candidates: &candidates,
                    scoped: Some(&scoped),
                    tick: CompletedTick(1),
                    mtu,
                    pack_budget_bytes: mtu,
                    policy: &|_, _| SendPolicy {
                        packing_group: PackingGroupId(7),
                        apply_group: ApplyGroupId(u16::MAX),
                        min_interval_ticks: 0,
                    },
                },
                &mut buf,
            )
            .unwrap();
        if mtu == 20 {
            let unit = result.oversized_unit.unwrap();
            assert_eq!(
                (unit.packing_group, unit.apply_group, unit.record_count),
                (PackingGroupId(7), ApplyGroupId(u16::MAX), 2)
            );
            continue;
        }
        let mut sink = TestDecodeSink::default();
        let (_, mask) = decode_compact_state_batch_datagram(
            &schemas,
            &buf[..result.bytes_written],
            &mut BudgetTracker::new(Default::default()),
            &mut StateBatchDecodeScratch::default(),
            |slot| (slot.slot() == 0).then_some((entity(1, 1), 1)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(mask, 0);
        assert!(sink.applied.is_empty());
    }
}

#[test]
fn despawn_before_spawn_prunes_causal_wait_and_rejects_the_old_spawn() {
    let (mut s, k, _) = server(1200);
    let mut c = client(Default::default());
    let e = entity(1, 3);
    frames(&mut s, k);
    broadcast(&mut s, 1, &[e], &[]);
    let spawn = frames(&mut s, k).remove(0);
    s.emit_gameplay_event(
        Audience::Observers(e),
        Dep::AfterSpawn(e),
        CompletedTick(1),
        3,
        b"impact",
    );
    let event = frames(&mut s, k).remove(0);
    assert!(push(&mut c, &event).is_empty());
    assert_eq!(c.pending_gameplay_events(), 1);
    broadcast(&mut s, 2, &[], &[]);
    assert!(push(&mut c, &frames(&mut s, k).remove(0)).is_empty());
    assert_eq!(c.pending_gameplay_events(), 0);
    assert!(push(&mut c, &spawn).is_empty());
}
#[test]
fn gameplay_and_bulk_debit_only_after_success_and_respect_the_same_credit() {
    let (mut s, k, _) = configured_server(ServerRoomConfig {
        max_datagram_bytes: 120,
        egress_budget: Some(crate::EgressBudgetConfig::cloud_wan(480).with_packet_overhead(8)),
        ..Default::default()
    });
    frames(&mut s, k);
    let start = s.egress_ledger(SID).unwrap().available_bytes().unwrap();
    s.send_app_message(SID, Lane::ReliableBulk, &[0; 40])
        .unwrap();
    assert_eq!(
        s.egress_ledger(SID)
            .unwrap()
            .accepted_bytes(TrafficClass::Bulk),
        49
    );
    assert_eq!(
        s.emit_gameplay_event(
            Audience::Broadcast,
            Dep::Immediate,
            CompletedTick(1),
            3,
            vec![0; 64]
        ),
        0
    );
    assert_eq!(
        s.egress_ledger(SID)
            .unwrap()
            .accepted_bytes(TrafficClass::GameplayEvent),
        0
    );
    assert_eq!(
        s.emit_gameplay_event(
            Audience::Broadcast,
            Dep::Immediate,
            CompletedTick(1),
            4,
            vec![0; 16]
        ),
        1
    );
    assert_eq!(
        s.egress_ledger(SID).unwrap().available_bytes(),
        Some(start - 49 - 36)
    );
    assert_eq!(frames(&mut s, k).len(), 2);
}
