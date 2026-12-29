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
        for event in &events {
            if let ClientRoomEvent::ConfirmationCutReady(cut) = event {
                assert!(c.confirm_cut_applied(cut.token()));
            }
        }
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
                5 => vec![third],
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

#[test]
fn unknown_and_unobserved_baselines_never_grow_peer_state() {
    let (mut s, k, id) = server(1200);
    let mut peer = PeerReplicationState::new(PeerId(9));
    for n in 1..=128 {
        let e = entity(n, 3);
        peer.on_baseline_missing(e, id);
        peer.clear_component(e, id);
        let mut bytes = [0; 32];
        let len = FastAckMessage::BaselineMissing {
            entity: e,
            component: id,
        }
        .encode_into(&mut bytes)
        .unwrap();
        let mut payload = vec![WIRE_TAG_FAST_ACK];
        payload.extend_from_slice(&bytes[..len]);
        s.mux_mut()
            .driver_mut(k)
            .unwrap()
            .inbound
            .push_back(message(Lane::UnreliableFast, payload));
    }
    let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(peer.tracked_component_count(), 0);
    assert_eq!(
        s.peer_replication(SID).unwrap().tracked_component_count(),
        0
    );
    assert!(s.remove_component(entity(1, 3), id));
    assert_eq!(
        s.peer_replication(SID).unwrap().tracked_component_count(),
        0
    );
}

#[test]
fn oversized_reliable_sends_wait_for_positive_credit_after_borrowing() {
    let (mut s, k, _) = configured_server(ServerRoomConfig {
        egress_budget: Some(crate::EgressBudgetConfig::cloud_wan(480_000)),
        ..Default::default()
    });
    frames(&mut s, k);
    let body = vec![7; 8192];
    let mut now = 0;
    for lane in [
        Lane::ReliableBulk,
        Lane::ReliableOrdered,
        Lane::ReliableOrderedGameplay,
    ] {
        let send = |s: &mut ServerRoom| {
            if lane == Lane::ReliableOrderedGameplay {
                let mut results = vec![];
                let accepted = s.emit_gameplay_event_with_report(
                    Audience::Broadcast,
                    Dep::Immediate,
                    CompletedTick(1),
                    4,
                    body.clone(),
                    |sid, r| results.push((sid, r)),
                );
                assert_eq!(results.len(), 1);
                assert_eq!(results[0].0, SID);
                assert_eq!(accepted, usize::from(results[0].1.is_ok()));
                results[0].1
            } else {
                s.send_app_message(SID, lane, &body)
            }
        };
        let balance = |s: &ServerRoom| s.egress_ledger(SID).unwrap().available_bytes().unwrap();
        let start = balance(&s);
        assert_eq!(send(&mut s), Ok(()));
        let frame = frames(&mut s, k).remove(0);
        assert_eq!(frame.lane, lane);
        assert_eq!(balance(&s), start - frame.payload.len() as i64);
        assert!(balance(&s) < 0);
        while balance(&s) <= 0 {
            let before = balance(&s);
            assert_eq!(send(&mut s), Err(SendError::WouldBlock));
            assert_eq!(
                s.send_app_message(SID, Lane::ReliableBulk, b"x"),
                Err(SendError::WouldBlock)
            );
            now += 1;
            broadcast(&mut s, now, &[], &[]);
            assert_eq!(balance(&s), before + 1000);
        }
    }
}

#[test]
fn blocked_lifecycle_or_empty_view_suppresses_transitive_group() {
    let (mut s, k, id) = server(1200);
    let mut c = client(Default::default());
    let [a, b, d] = [entity(1, 3), entity(2, 3), entity(3, 3)];
    boot(&mut s, k, &mut c, &[a, b]);
    for e in [a, b] {
        s.entity_meta().set_packing_group(e, id, PackingGroupId(1));
    }
    for e in [b, d] {
        s.entity_meta().set_apply_group(e, id, ApplyGroupId(2));
    }
    let records = [(a, id), (b, id), (d, id)];
    broadcast(&mut s, 2, &[a, b, d], &records);
    let spawn = frames(&mut s, k);
    assert_eq!(spawn.len(), 1);
    assert_eq!(spawn[0].lane, Lane::ReliableOrdered);
    broadcast(&mut s, 3, &[a, b, d], &records);
    assert!(frames(&mut s, k).is_empty());
    push(&mut c, &spawn[0]);
    ack(&mut c, &mut s, k);
    s.broadcast_tick(
        CompletedTick(4),
        Timestamp::ZERO,
        |_, _, vis, candidates| {
            for (e, id) in records {
                vis.push((e, ViewMask::PUBLIC));
                candidates.push(PriorityCandidate::new(e, id, ViewMask::PUBLIC, 1));
            }
            candidates.push(PriorityCandidate::new(a, id, ViewMask::OWNER, 1));
        },
        &mut NoopTelemetrySink,
    )
    .unwrap();
    assert!(frames(&mut s, k).is_empty());
    broadcast(&mut s, 5, &[a, b, d], &records);
    assert_eq!(frames(&mut s, k).remove(0).payload[1], 3);
    assert!(s.remove_component(d, id));
    s.upsert_component(d, id, CompletedTick(6), &pack_words([0.; 3], 9, 0), false)
        .unwrap();
    broadcast(&mut s, 6, &[a, b, d], &records);
    let edits = frames(&mut s, k);
    assert_eq!(edits.len(), 2);
    assert!(edits.iter().all(|m| m.lane == Lane::ReliableOrdered));
    for edit in edits {
        push(&mut c, &edit);
    }
    ack(&mut c, &mut s, k);
    broadcast(&mut s, 7, &[a, b], &records);
    let exit = frames(&mut s, k);
    assert_eq!(exit.len(), 1);
    assert_eq!(exit[0].lane, Lane::ReliableOrdered);
}

#[test]
fn narrow_full_after_eviction_rejects_atomic_sibling_and_requests_recovery() {
    let (mut s, k, id) = server(1200);
    let mut c = client(Default::default());
    let [a, b] = [entity(1, 3), entity(2, 3)];
    frames(&mut s, k);
    let send = |s: &mut ServerRoom, tick, view| {
        s.broadcast_tick(
            CompletedTick(tick),
            Timestamp::ZERO,
            |_, _, vis, out| {
                for e in [a, b] {
                    vis.push((e, ViewMask::ALL));
                    if tick > 1 {
                        out.push(PriorityCandidate::new(e, id, view, 1));
                    }
                }
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
        frames(s, k).remove(0)
    };
    push(&mut c, &send(&mut s, 1, ViewMask::ALL));
    ack(&mut c, &mut s, k);
    for e in [a, b] {
        s.entity_meta().set_apply_group(e, id, ApplyGroupId(9));
    }
    let wide = send(&mut s, 2, ViewMask::ALL);
    push(&mut c, &wide);
    assert!(c.evict_local_baseline(b, id));
    s.upsert_component(a, id, CompletedTick(3), &pack_words([0.; 3], 42, 7), false)
        .unwrap();
    let narrow = send(&mut s, 3, ViewMask::PUBLIC);
    let events = push(&mut c, &narrow);
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev,ClientRoomEvent::BaselineMissingSent{entity,..} if *entity==b))
    );
    assert_eq!(c.latest_component_words(a, id).unwrap()[6], 1);
    assert_eq!(c.latest_component_words(b, id), None);
    // The rejected batch cannot itself count as a newer recovery response.
    assert!(push(&mut c, &narrow).is_empty());
    assert_eq!(c.latest_component_words(b, id), None);
    assert_eq!(c.latest_component_words(a, id).unwrap()[6], 1);
    ack(&mut c, &mut s, k);
    push(&mut c, &send(&mut s, 4, ViewMask::ALL));
    assert_eq!(c.latest_component_words(a, id).unwrap()[6], 42);
    assert!(c.latest_component_words(b, id).is_some());
}

#[test]
fn permanent_reliable_failure_only_disconnects_the_bad_peer() {
    for failure in [
        None,
        Some(SendError::Closed),
        Some(SendError::UnsupportedLane),
    ] {
        let (mut s, k, id) = server(1200);
        let mut other = driver();
        if let Some(TransportEvent::Connected { peer_id, .. }) = other.inbound.front_mut() {
            *peer_id = Some(PeerId(13));
        }
        let mut hello = vec![WIRE_TAG_CLIENT_IN_GAME];
        hello.extend(crate::readiness_fingerprint(&make_schema_table().0));
        other
            .inbound
            .push_back(message(Lane::ReliableOrdered, hello));
        let healthy = s.mount_driver(other);
        let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        assert_eq!(s.in_game_peer_count(), 2);
        let e = entity(1, 3);
        broadcast(&mut s, 1, &[e], &[]);
        frames(&mut s, k);
        frames(&mut s, healthy);
        let bad = s.mux_mut().driver_mut(k).unwrap();
        if let Some(error) = failure {
            bad.fail_reliable_with = Some(error);
        } else {
            bad.inbound.push_back(TransportEvent::PayloadLimitsChanged {
                session: SID,
                limits: PayloadLimits {
                    revision: 2,
                    max_reliable_message: 48,
                    ..Default::default()
                },
            });
            let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        }
        assert!(s.remove_component(e, id));
        broadcast(&mut s, 2, &[e], &[]);
        assert_eq!(s.in_game_peer_count(), 1);
        assert_eq!(s.mux_mut().driver_mut(k).unwrap().disconnected.len(), 1);
        assert!(frames(&mut s, k).is_empty());
        assert_eq!(
            frames(&mut s, healthy).remove(0).payload[0],
            crate::wire_tags::WIRE_TAG_COMPONENT_EDIT
        );
    }
}

#[test]
fn disconnect_and_unmount_clear_room_subscriptions() {
    for unmount in [true, false] {
        let (mut s, k, _) = server(1200);
        let peer = s.peer_id(SID).unwrap();
        let e = entity(1, 3);
        let room = InterestRoomId(99);
        s.interest_rooms_mut().join(peer, room);
        s.interest_rooms_mut().assign(e, room);
        assert!(s.interest_rooms().visible(peer, e));
        let reason = DisconnectReason::LocalClose(0);
        if unmount {
            s.unmount_driver(k, reason, &mut vec![]).unwrap();
        } else {
            s.mux_mut()
                .driver_mut(k)
                .unwrap()
                .inbound
                .push_back(TransportEvent::Disconnected {
                    session: SID,
                    reason,
                });
            let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        }
        assert!(!s.interest_rooms().visible(peer, e));
    }
}

#[test]
fn delayed_gameplay_does_not_cross_aoi_generations() {
    let (mut s, k, _) = server(1200);
    let mut c = client(Default::default());
    let e = entity(1, 3);
    boot(&mut s, k, &mut c, &[e]);
    let event = |s: &mut ServerRoom| {
        assert_eq!(
            s.emit_gameplay_event(
                Audience::Peer(SID),
                Dep::AfterSpawn(e),
                CompletedTick(1),
                3,
                b"x"
            ),
            1
        );
        frames(s, k).remove(0)
    };
    let old = event(&mut s);
    broadcast(&mut s, 2, &[], &[]);
    let exit = frames(&mut s, k).remove(0);
    broadcast(&mut s, 3, &[e], &[]);
    let spawn = frames(&mut s, k).remove(0);
    let new = event(&mut s);
    assert!(push(&mut c, &new).is_empty());
    push(&mut c, &exit);
    assert!(push(&mut c, &old).is_empty());
    assert_eq!(c.pending_gameplay_events(), 1);
    let events = push(&mut c, &spawn);
    assert!(
        matches!(events.last(),Some(ClientRoomEvent::GameplayEventReceived(ev)) if ev.spawn_gen==2)
    );
    assert!(push(&mut c, &old).is_empty());
    assert_eq!(c.pending_gameplay_events(), 0);
}

#[test]
fn unsent_aoi_exit_upgrades_to_terminal_reason() {
    let (mut s, k, _) = server(1200);
    let mut c = client(Default::default());
    let e = entity(1, 3);
    boot(&mut s, k, &mut c, &[e]);
    s.mux_mut().driver_mut(k).unwrap().fail_reliable_with = Some(SendError::WouldBlock);
    broadcast(&mut s, 2, &[], &[]);
    assert!(frames(&mut s, k).is_empty());
    s.begin_replication(CompletedTick(3))
        .despawn(e, ExitReason::Destroyed);
    s.mux_mut().driver_mut(k).unwrap().fail_reliable_with = None;
    broadcast(&mut s, 4, &[], &[]);
    assert!(
        matches!(push(&mut c,&frames(&mut s,k).remove(0)).as_slice(),[ClientRoomEvent::EntityDespawned{stamp,reason:ExitReason::Destroyed,..}] if stamp.effective_tick==CompletedTick(3))
    );
}

fn layout_pair() -> (ServerRoom, ServerKey, Client, EntityKey, ComponentId) {
    let (schemas, id) = make_schema_table();
    let layout = SpawnLayout {
        id: SpawnLayoutId(3),
        required_components: vec![id],
    };
    let mut s = ServerRoom::new(
        schemas.clone(),
        ServerRoomConfig {
            require_spawn_ack_before_state: false,
            ..Default::default()
        },
    );
    let mut c = ClientRoom::new(driver(), schemas, Default::default());
    assert!(s.register_spawn_layout(layout.clone()));
    assert!(c.register_spawn_layout(layout.clone()));
    let k = s.mount_driver(driver());
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    c.signal_in_game().unwrap();
    ack(&mut c, &mut s, k);
    for m in frames(&mut s, k) {
        push(&mut c, &m);
    }
    assert_eq!(c.stage(), PeerStage::InGame);
    let e = entity(1, 3);
    assert!(s.set_spawn_layout(e, layout.id));
    s.upsert_component(e, id, CompletedTick(1), &pack_words([0.; 3], 1, 7), false)
        .unwrap();
    (s, k, c, e, id)
}
#[test]
fn only_confirmed_early_cuts_satisfy_late_spawn_layouts() {
    for confirm in [false, true] {
        let (mut s, k, mut c, e, id) = layout_pair();
        broadcast(&mut s, 1, &[e], &[]);
        let spawn = frames(&mut s, k).remove(0);
        send_cut(
            &mut s,
            SID,
            SCOPE,
            CompletedTick(1),
            &[(e, id, ViewMask::PUBLIC)],
        )
        .unwrap();
        let packet = frames(&mut s, k).remove(0);
        let events = push(&mut c, &packet);
        let [ClientRoomEvent::ConfirmationCutReady(cut)] = events.as_slice() else {
            panic!("expected one candidate")
        };
        assert_eq!(
            cut.entries[0].record_rev,
            s.shadow().metadata(e, id).unwrap().0
        );
        if confirm {
            assert!(c.confirm_cut_applied(cut.token()));
        } else {
            assert!(c.discard_cut(cut.token()));
        }
        let events = push(&mut c, &spawn);
        assert!(matches!(events[0], ClientRoomEvent::EntitySpawned { .. }));
        assert_eq!(
            events
                .iter()
                .any(|ev| matches!(ev, ClientRoomEvent::EntityReady { .. })),
            confirm
        );
    }
}
#[test]
fn same_tick_reinsert_rejects_stale_cut_readiness_and_bare_component_commands() {
    let (mut s, k, mut c, e, id) = layout_pair();
    boot(&mut s, k, &mut c, &[e]);
    let entries = [(e, id, ViewMask::PUBLIC)];
    send_cut(&mut s, SID, ScopeId::DEFAULT, CompletedTick(2), &entries).unwrap();
    let old = frames(&mut s, k).remove(0);
    let mut world = s.begin_replication(CompletedTick(2));
    assert!(world.remove_component(e, id));
    world
        .upsert_component(e, id, &pack_words([0.; 3], 8, 7), false)
        .unwrap();
    broadcast(&mut s, 2, &[e], &[]);
    let edits = frames(&mut s, k);
    assert_eq!(edits.len(), 2);
    for m in edits {
        let bare = OutboundMessage::reliable_ordered(m.payload[13..].to_vec());
        assert!(push(&mut c, &bare).is_empty());
        assert_eq!(push(&mut c, &m).len(), 1);
    }
    ack(&mut c, &mut s, k);
    let stale = deliver(&mut c, &old).remove(0);
    assert!(c.confirm_cut_applied(stale.token()));
    send_cut(&mut s, SID, ScopeId::DEFAULT, CompletedTick(3), &entries).unwrap();
    let events = push(&mut c, &frames(&mut s, k).remove(0));
    let [ClientRoomEvent::ConfirmationCutReady(new)] = events.as_slice() else {
        panic!("stale cut satisfied layout")
    };
    assert!(new.entries[0].record_rev > stale.entries[0].record_rev);
    assert!(c.confirm_cut_applied(new.token()));
    let mut ready = vec![];
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut ready);
    assert!(matches!(
        ready.as_slice(),
        [ClientRoomEvent::EntityReady { .. }]
    ));
}
#[test]
fn reverse_completion_notifies_each_tick_once_in_order() {
    let (mut s, k, id) = server(1200);
    let mut c = client(Default::default());
    frames(&mut s, k);
    for tick in [2, 1] {
        send_cut(
            &mut s,
            SID,
            SCOPE,
            CompletedTick(tick),
            &[(entity(1, 3), id, ViewMask::PUBLIC)],
        )
        .unwrap();
    }
    for m in frames(&mut s, k) {
        c.driver_mut().inbound.push_back(message(m.lane, m.payload));
    }
    let mut events = vec![];
    for _ in 0..2 {
        let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    }
    assert!(
        matches!(events.as_slice(),[ClientRoomEvent::ConfirmationCutReady(a),ClientRoomEvent::ConfirmationCutReady(b)] if a.tick==CompletedTick(1)&&b.tick==CompletedTick(2))
    );
}
