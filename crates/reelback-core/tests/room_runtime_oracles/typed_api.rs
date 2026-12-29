use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ToyActor {
    hp: u32,
    ammo: u32,
}
static TOY_FIELDS: [FieldDesc; 2] = [
    FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1000 })
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(6),
    FieldDesc::new("ammo", FieldKind::BoundedU32 { min: 0, max: 255 }).with_view(ViewMask::OWNER),
];
impl reelback_wire::ReplicateShadow for ToyActor {
    fn component_schema() -> Result<ComponentSchema, EncodeError> {
        ComponentSchema::new("ToyActor", 1, &TOY_FIELDS)
    }
    fn word_count() -> Result<usize, EncodeError> {
        Ok(2)
    }
    fn encode_shadow(&self, words: &mut [u32]) -> Result<(), EncodeError> {
        words[0] = self.hp;
        words[1] = self.ammo;
        Ok(())
    }
    fn decode_shadow(words: &[u32]) -> Result<Self, DecodeError> {
        Ok(Self {
            hp: words[0],
            ammo: words[1],
        })
    }
    fn apply_shadow_for_view(&mut self, words: &[u32], view: ViewMask) -> Result<(), DecodeError> {
        if (view.bits() & ViewMask::PUBLIC.bits()) != 0 {
            self.hp = words[0];
        }
        if (view.bits() & ViewMask::OWNER.bits()) != 0 {
            self.ammo = words[1];
        }
        Ok(())
    }
}

#[test]
fn host_ergonomics_typed_replicate_app_messages_peer_control_and_clock_dilation() {
    let mut schemas = SchemaTable::new();
    let actor_comp = schemas.register_replicated::<ToyActor>().unwrap();

    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.mount_driver(mem);
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );

    let (mut s_evs, mut c_evs, mut noop) = (Vec::new(), Vec::new(), NoopTelemetrySink);
    let t0 = Timestamp::from_millis(16);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);

    // Loading peer MUST NOT send or receive app messages before server confirms InGame (`TD-09`).
    let sid = SessionId::new(1, 1);
    assert_eq!(
        server.send_app_message(sid, Lane::ReliableOrdered, b"early"),
        Err(SendError::NotConnected)
    );
    assert_eq!(
        client.send_app_message(Lane::ReliableOrdered, b"early-client"),
        Err(SendError::NotConnected)
    );

    client.signal_in_game().unwrap();
    assert_eq!(client.stage(), PeerStage::Entering);
    assert_eq!(
        client.send_app_message(Lane::ReliableOrdered, b"entering-race"),
        Err(SendError::NotConnected)
    );
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    c_evs.clear();
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);
    assert_eq!(client.stage(), PeerStage::InGame);
    assert!(c_evs.contains(&ClientRoomEvent::InGameConfirmed));
    let peers: Vec<(SessionId, PeerId)> = server.in_game_peers().collect();
    assert_eq!(peers.len(), 1);
    let (active_sid, active_peer) = peers[0];
    assert_eq!(server.session_for_peer(active_peer), Some(active_sid));
    assert!(server.peer_telemetry(active_sid, t0).is_some());
    assert!(server.peer_limits(active_sid).is_some());

    for lane in Lane::ALL {
        server
            .send_app_message(active_sid, lane, &[lane as u8])
            .unwrap();
        client.send_app_message(lane, &[lane as u8]).unwrap();
    }
    server
        .send_app_message(active_sid, Lane::ReliableOrdered, b"rpc:start")
        .unwrap();
    server
        .send_app_message(active_sid, Lane::ReliableBulk, b"BARYXWLDv1-blob")
        .unwrap();
    client
        .send_app_message(Lane::ReliableOrdered, b"rpc:ready")
        .unwrap();

    c_evs.clear();
    let _ = client.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::AppMessageReceived { lane: Lane::ReliableOrdered, payload } if payload == b"rpc:start"
    )));
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::AppMessageReceived { lane: Lane::ReliableBulk, payload } if payload == b"BARYXWLDv1-blob"
    )));

    s_evs.clear();
    let _ = server.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut s_evs,
    );
    assert!(s_evs.iter().any(|e| matches!(
        e,
        ServerRoomEvent::AppMessageReceived { lane: Lane::ReliableOrdered, payload, .. } if payload == b"rpc:ready"
    )));

    for expected in Lane::ALL {
        assert!(c_evs.iter().any(|ev| matches!(ev,
            ClientRoomEvent::AppMessageReceived { lane, payload }
            if *lane == expected && payload == &[expected as u8])));
        assert!(s_evs.iter().any(|ev| matches!(ev,
            ServerRoomEvent::AppMessageReceived { lane, payload, .. }
            if *lane == expected && payload == &[expected as u8])));
    }

    // Typed `upsert_replicated` + partial-view `apply_replicated_at_rev` preserves hidden OWNER ammo!
    let e = entity(42, 0);
    assert!(server.warm_peer_priority(active_sid, e, actor_comp.id()));
    server
        .upsert_replicated(
            e,
            actor_comp,
            CompletedTick(10),
            &ToyActor { hp: 750, ammo: 30 },
            false,
        )
        .unwrap();
    let mut buffered = ToyActor { hp: 0, ammo: 99 };
    let mut last_rev = None;
    for tick in 10..=13u64 {
        let now = Timestamp::from_millis(tick * 16);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, cands| {
                    vis.push((e, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e,
                        component: actor_comp.id(),
                        view: ViewMask::PUBLIC,
                        base_relevance: 2000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap();
        c_evs.clear();
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
        for ev in &c_evs {
            if let ClientRoomEvent::ComponentUpdated {
                rev,
                component,
                words,
                view,
                ..
            } = ev
                && *component == actor_comp.id()
            {
                reelback_wire::ReplicateShadow::apply_shadow_for_view(&mut buffered, words, *view)
                    .unwrap();
                last_rev = Some(*rev);
            }
        }
    }
    assert_eq!(buffered, ToyActor { hp: 750, ammo: 99 });
    // Separately exercise the retained-revision query API.
    let rev = last_rev.expect("component update must materialize");
    assert_eq!(
        client.decode_latest_replicated(e, actor_comp),
        Err(DecodeError::SchemaMismatch)
    );
    assert_eq!(
        client.decode_replicated_at_rev(e, actor_comp, rev),
        Err(DecodeError::SchemaMismatch)
    );
    let mut spectator_view = ToyActor { hp: 0, ammo: 99 };
    assert!(
        client
            .apply_replicated_at_rev(e, actor_comp, rev, ViewMask::OWNER, &mut spectator_view)
            .is_err()
    );
    assert!(
        client
            .apply_replicated_at_rev(e, actor_comp, rev, ViewMask::PUBLIC, &mut spectator_view)
            .unwrap()
    );
    assert_eq!(spectator_view, ToyActor { hp: 750, ammo: 99 });

    // Queue both updates and a despawn before the host gets its next poll.
    for (tick, view) in [
        (14, ViewMask::ALL),
        (15, ViewMask::PUBLIC),
        (16, ViewMask::NONE),
    ] {
        server
            .upsert_replicated(
                e,
                actor_comp,
                CompletedTick(tick),
                &ToyActor {
                    hp: tick as u32,
                    ammo: 88,
                },
                false,
            )
            .unwrap();
        server
            .broadcast_tick(
                CompletedTick(tick),
                Timestamp::from_millis(16 * tick),
                |_, _, vis, cands| {
                    if view != ViewMask::NONE {
                        vis.push((e, view));
                        cands.push(PriorityCandidate {
                            entity: e,
                            component: actor_comp.id(),
                            view,
                            base_relevance: 2000,
                            spawn_gen: 0,
                        });
                    }
                },
                &mut noop,
            )
            .unwrap();
    }
    let mut seen = Vec::new();
    let _ = client.poll_with(
        Timestamp::from_millis(280),
        PollBudget::default(),
        |event| {
            if let reelback_core::ClientEventRef::ComponentUpdated {
                tick, view, words, ..
            } = event
            {
                seen.push(tick.0);
                let mut actor = ToyActor { hp: 0, ammo: 99 };
                event
                    .apply_component(actor_comp, &mut actor)
                    .unwrap()
                    .unwrap();
                assert_eq!(actor.hp, tick.0 as u32);
                if view == ViewMask::PUBLIC {
                    assert_eq!(actor.ammo, 99);
                    assert!(
                        event
                            .decode_component(actor_comp, server.schemas())
                            .unwrap()
                            .is_err()
                    );
                    assert_eq!(words[1], 0);
                } else {
                    assert_eq!(
                        event
                            .decode_component(actor_comp, server.schemas())
                            .unwrap()
                            .unwrap()
                            .3
                            .ammo,
                        88
                    );
                }
            }
        },
    );
    assert_eq!(seen, [14, 15]);
    assert!(!client.is_entity_spawned(e));
    // Clock ping -> recommended_render_tick / recommended_input_lead_ticks / update_clock_dilation.
    client.send_clock_ping(Timestamp::from_millis(300)).unwrap();
    let _ = server.poll(
        Timestamp::from_millis(350),
        PollBudget::default(),
        &mut s_evs,
    );
    let _ = client.poll(
        Timestamp::from_millis(400),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(client.recommended_render_tick().is_some());
    let mut presentation = reelback_core::ClientPresentation::new(Default::default());
    assert!(
        presentation
            .advance_from_room(&client, 1000, 16_667)
            .is_some()
    );
    assert!(client.recommended_input_lead_ticks(16_667) >= 2);
    // Repeatedly behind target -> dilation speeds up (> 1000 permille) after streak!
    let mut speed = 1000;
    for tick in 401..405 {
        server.set_simulation_tick(CompletedTick(tick));
        let now = Timestamp::from_millis(tick);
        client.send_clock_ping(now).unwrap();
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
        speed = client.update_clock_dilation(0, 16_667);
    }
    assert!(
        speed > 1000,
        "clock dilation must speed up when behind target (got {speed})"
    );

    // `disconnect_peer` freezes immediately fail-closed before next transport poll!
    assert!(server.disconnect_peer(active_sid, DisconnectReason::LocalClose(42)));
    assert_eq!(server.in_game_peer_count(), 0);
    assert_eq!(
        server.send_app_message(active_sid, Lane::ReliableOrdered, b"after"),
        Err(SendError::NotConnected)
    );
}

#[test]
fn td02_auth_peer_id_preserved_and_duplicate_rejected() {
    struct TokenPeerAuth;
    impl AuthHook for TokenPeerAuth {
        fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
            let id = auth_payload.first().copied().ok_or(401u16)?;
            Ok(PeerId(u32::from(id)))
        }
    }

    let (schemas, _) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), TokenPeerAuth);
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.mount_driver(mem);

    let mut c1 = ClientRoom::new(
        connector.connect_local_client(vec![42]),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut c_dup = ClientRoom::new(
        connector.connect_local_client(vec![42]),
        schemas,
        ClientRoomConfig::default(),
    );
    let (mut se, mut ce, mut dup_e) = (Vec::new(), Vec::new(), Vec::new());
    let t0 = Timestamp::from_millis(10);
    let _ = server.poll(t0, PollBudget::default(), &mut se);
    let _ = c1.poll(t0, PollBudget::default(), &mut ce);
    let _ = c_dup.poll(t0, PollBudget::default(), &mut dup_e);

    assert_eq!(server.peer_count(), 1);
    assert!(se.iter().any(|e| matches!(
        e,
        ServerRoomEvent::PeerConnected {
            peer: PeerId(42),
            ..
        }
    )));
    assert!(dup_e.iter().any(|e| matches!(
        e,
        ClientRoomEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(crate::AuthRejectReason::DuplicatePeer)
        }
    )));
}

#[test]
fn td03_duplicate_clean_public_and_dirty_owner_intersects_to_none() {
    static DUAL_VIEW_FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("pub_hp", FieldKind::BoundedU32 { min: 0, max: 100 })
            .with_view(ViewMask::PUBLIC),
        FieldDesc::new("owner_secret", FieldKind::BoundedU32 { min: 0, max: 100 })
            .with_view(ViewMask::OWNER),
    ];
    let dual_schema = ComponentSchema::new("DualView", 1, &DUAL_VIEW_FIELDS).unwrap();
    let dual_id = dual_schema.id();
    let mut dual_schemas = SchemaTable::new();
    dual_schemas.register(dual_schema).unwrap();
    let mut shadow = ShadowTable::new();
    let mut repl = PeerReplicationState::new(PeerId(1));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let e = entity(7, 0);

    shadow
        .upsert(
            &dual_schemas,
            e,
            dual_id,
            CompletedTick(1),
            &[50, 99],
            false,
        )
        .unwrap();
    let mut dgram = [0u8; 512];
    let s1 = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &dual_schemas,
                peer: &repl,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e,
                    component: dual_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 0,
                }],
                scoped: None,
                tick: CompletedTick(1),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut dgram,
        )
        .unwrap();
    assert_eq!(s1.record_count, 1);
    let b1 = packer.commit(&mut repl, &mut prio).unwrap();
    assert_eq!(repl.on_state_ack(b1, 1), 1);

    let s2 = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &dual_schemas,
                peer: &repl,
                priority: &prio,
                candidates: &[
                    PriorityCandidate {
                        entity: e,
                        component: dual_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    },
                    PriorityCandidate {
                        entity: e,
                        component: dual_id,
                        view: ViewMask::OWNER,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    },
                ],
                scoped: None,
                tick: CompletedTick(2),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut dgram,
        )
        .unwrap();
    assert_eq!(
        s2.record_count, 0,
        "clean PUBLIC + dirty OWNER must intersect to NONE and leak zero OWNER fields"
    );
}

#[test]
fn td07_in_memory_server_skips_oversized_front_without_starving_sibling() {
    let t0 = Timestamp::from_millis(10);
    let mut mem_fair =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn_fair = mem_fair.connector();
    let mut big_cli = conn_fair.connect_local_client(Vec::new());
    let mut small_cli = conn_fair.connect_local_client(Vec::new());
    let mut evs = Vec::new();
    let _ = mem_fair.poll(t0, &mut evs, PollBudget::default());
    let mut c_ev = Vec::new();
    let _ = reelback_core::ClientTransport::poll_client(
        &mut big_cli,
        t0,
        &mut c_ev,
        PollBudget::default(),
    );
    assert!(matches!(
        c_ev.first(),
        Some(reelback_core::ClientTransportEvent::Connected { .. })
    ));
    c_ev.clear();
    let _ = reelback_core::ClientTransport::poll_client(
        &mut small_cli,
        t0,
        &mut c_ev,
        PollBudget::default(),
    );
    assert!(matches!(
        c_ev.first(),
        Some(reelback_core::ClientTransportEvent::Connected { .. })
    ));
    reelback_core::ClientTransport::try_send(
        &mut big_cli,
        OutboundMessage::reliable_ordered(vec![0xAA; 200]),
        Timestamp::ZERO,
    )
    .unwrap();
    reelback_core::ClientTransport::try_send(
        &mut small_cli,
        OutboundMessage::reliable_ordered(vec![0xBB; 16]),
        Timestamp::ZERO,
    )
    .unwrap();
    evs.clear();
    let out = mem_fair.poll(
        Timestamp::from_millis(12),
        &mut evs,
        PollBudget {
            max_events: 8,
            max_bytes: 64,
        },
    );
    assert_eq!(
        evs.len(),
        1,
        "smaller sibling must NOT be starved by 200B head"
    );
    assert!(matches!(
        evs.first(),
        Some(TransportEvent::Message(m)) if m.payload.len() == 16
    ));
    assert_eq!(out.blocked_event_min_bytes, Some(200));
    assert!(out.has_pending_work);
}

#[test]
fn td06_and_td09_tombstone_retention_and_baseline_resync_wakeup() {
    let (schemas, comp_id) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.mount_driver(mem);
    let mut c1 = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );
    let (mut se, mut ce) = (Vec::new(), Vec::new());
    let t0 = Timestamp::from_millis(10);
    let _ = server.poll(t0, PollBudget::default(), &mut se);
    let _ = c1.poll(t0, PollBudget::default(), &mut ce);
    c1.signal_in_game().unwrap();
    se.clear();
    let _ = server.poll(Timestamp::from_millis(20), PollBudget::default(), &mut se);
    ce.clear();
    let _ = c1.poll(Timestamp::from_millis(20), PollBudget::default(), &mut ce);
    assert_eq!(c1.stage(), PeerStage::InGame);

    assert!(c1.request_baseline_resync(entity(99, 0), comp_id));
    ce.clear();
    let out_resync = c1.poll(Timestamp::from_millis(30), PollBudget::default(), &mut ce);
    assert!(
        out_resync
            .next_wakeup
            .is_some_and(|w| w > Timestamp::from_millis(30)),
        "ClientRoom::poll must surface BaselineMissing backoff deadline in PollOutcome::next_wakeup"
    );

    let hot = entity(500, 0);
    for cycle in 0..50u64 {
        server
            .upsert_component(
                hot,
                comp_id,
                CompletedTick(cycle + 1),
                &pack_words([1.0, 2.0, 3.0], 100, 10),
                false,
            )
            .unwrap();
        server.despawn_entity(hot);
    }
    let mut prof = NetDbgBitProfiler::new();
    server
        .broadcast_tick(
            CompletedTick(60),
            Timestamp::from_millis(60),
            |_, _, vis, _| {
                vis.push((hot, ViewMask::PUBLIC));
            },
            &mut prof,
        )
        .unwrap();
    ce.clear();
    let _ = c1.poll(Timestamp::from_millis(60), PollBudget::default(), &mut ce);
    assert!(
        !c1.is_entity_spawned(hot),
        "active tombstone must still block stale host AOI after repeated despawn/upsert cycles"
    );
}

#[test]
fn td09_client_scope_ack_overflow_fails_closed() {
    let (schemas, _) = make_schema_table();
    let mem_tight = InMemoryServerDriver::new(
        InMemoryConfig {
            max_pending_messages: 1,
            ..InMemoryConfig::default()
        },
        SequentialAuthHook::default(),
    );
    let conn_tight = mem_tight.connector();
    let mut srv_tight = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    srv_tight.mount_driver(mem_tight);
    let mut cli_tight = ClientRoom::new(
        conn_tight.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );
    let (mut se, mut ce) = (Vec::new(), Vec::new());
    let t0 = Timestamp::from_millis(10);
    let _ = srv_tight.poll(t0, PollBudget::default(), &mut se);
    let _ = cli_tight.poll(t0, PollBudget::default(), &mut ce);
    let srv_sid = match se.first() {
        Some(ServerRoomEvent::PeerConnected { session, .. }) => *session,
        _ => panic!("tight peer must connect"),
    };
    cli_tight.signal_in_game().unwrap();
    // Complete InGame handshake so WIRE_TAG_SCOPE_LIFECYCLE passes the InGame stage gate.
    se.clear();
    let _ = srv_tight.poll(Timestamp::from_millis(10), PollBudget::default(), &mut se);
    ce.clear();
    let _ = cli_tight.poll(Timestamp::from_millis(10), PollBudget::default(), &mut ce);
    assert_eq!(cli_tight.stage(), PeerStage::InGame);

    let mut disconnected_fault = false;
    for batch in 0..19u64 {
        if batch < 18 {
            let mut payload = Vec::with_capacity(3 + 256 * 25);
            payload.push(WIRE_TAG_SCOPE_LIFECYCLE);
            payload.extend_from_slice(&256u16.to_le_bytes());
            for j in 0..256u64 {
                let eid = batch * 256 + j + 1;
                payload.push(0);
                payload.extend_from_slice(&eid.to_le_bytes());
                payload.extend_from_slice(&0u32.to_le_bytes());
                payload.extend_from_slice(&1u64.to_le_bytes());
                payload.extend([0; 12]);
                payload.push(ViewMask::PUBLIC.bits());
                payload.extend_from_slice(&[0, 0, 0, 0]);
            }
            srv_tight
                .mux_mut()
                .try_send(
                    srv_sid,
                    OutboundMessage::reliable_ordered(payload),
                    Timestamp::ZERO,
                )
                .unwrap();
        }
        ce.clear();
        let _ = cli_tight.poll(
            Timestamp::from_millis(100 + batch),
            PollBudget::default(),
            &mut ce,
        );
        if ce.iter().any(|e| {
            matches!(
                e,
                ClientRoomEvent::Disconnected {
                    reason: DisconnectReason::TransportFault(
                        crate::TransportFaultKind::ControlEgressOverflow
                    )
                }
            )
        }) {
            disconnected_fault = true;
            break;
        }
    }
    assert!(
        disconnected_fault,
        "ClientRoom must fail closed with TransportFault(0x5341) when pending_scope_acks overflows"
    );
}

#[test]
fn wave_b4_scope_lifecycle_is_gated_on_in_game_and_server_unmount_releases_peer_id() {
    use reelback_core::wire_tags::WIRE_TAG_SCOPE_LIFECYCLE;
    let (schemas, _) = make_schema_table();

    // 1. Misbehaving server sending WIRE_TAG_SCOPE_LIFECYCLE before InGameConfirmed must be ignored.
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = mem.connector();
    let mut srv = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    let srv_key = srv.mount_driver(mem);
    let mut cli = ClientRoom::new(
        conn.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let (mut se, mut ce) = (Vec::new(), Vec::new());
    let t0 = Timestamp::from_millis(10);
    let _ = srv.poll(t0, PollBudget::default(), &mut se);
    let _ = cli.poll(t0, PollBudget::default(), &mut ce);
    let sid = match se.first() {
        Some(ServerRoomEvent::PeerConnected { session, .. }) => *session,
        _ => panic!("peer must connect"),
    };
    assert_eq!(cli.stage(), PeerStage::Loading);

    let mut spawn_payload = Vec::with_capacity(28);
    spawn_payload.push(WIRE_TAG_SCOPE_LIFECYCLE);
    spawn_payload.extend_from_slice(&1u16.to_le_bytes());
    spawn_payload.push(0); // Spawn
    spawn_payload.extend_from_slice(&77u64.to_le_bytes());
    spawn_payload.extend_from_slice(&0u32.to_le_bytes());
    spawn_payload.extend_from_slice(&1u64.to_le_bytes());
    spawn_payload.extend([0; 12]);
    spawn_payload.push(ViewMask::PUBLIC.bits());
    spawn_payload.extend_from_slice(&[0, 0, 0, 0]);
    srv.mux_mut()
        .try_send(sid, OutboundMessage::reliable_ordered(spawn_payload), t0)
        .unwrap();
    ce.clear();
    let _ = cli.poll(Timestamp::from_millis(20), PollBudget::default(), &mut ce);
    assert!(
        !ce.iter()
            .any(|e| matches!(e, ClientRoomEvent::EntitySpawned { .. })),
        "WIRE_TAG_SCOPE_LIFECYCLE must be ignored before PeerStage::InGame"
    );

    // 2. ServerRoom::unmount_driver must tear down live peers and release PeerId for reconnect.
    let fixed_auth = |token: &[u8]| {
        if token == b"p7" {
            Ok(PeerId(7))
        } else {
            Err(401)
        }
    };
    let mem_a = InMemoryServerDriver::new(InMemoryConfig::default(), fixed_auth);
    let conn_a = mem_a.connector();
    let mem_b = InMemoryServerDriver::new(InMemoryConfig::default(), fixed_auth);
    let conn_b = mem_b.connector();
    let key_a = srv.mount_driver(mem_a);
    let _key_b = srv.mount_driver(mem_b);
    let mut c_a = ClientRoom::new(
        conn_a.connect_local_client(b"p7".to_vec()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    se.clear();
    let _ = srv.poll(Timestamp::from_millis(30), PollBudget::default(), &mut se);
    let _ = c_a.poll(Timestamp::from_millis(30), PollBudget::default(), &mut ce);
    assert_eq!(srv.peer_count(), 2);

    // Unmount driver A cleanly via ServerRoom::unmount_driver.
    se.clear();
    let removed = srv.unmount_driver(key_a, DisconnectReason::LocalClose(9), &mut se);
    assert!(removed.is_some());
    assert!(se.iter().any(|e| matches!(
        e,
        ServerRoomEvent::PeerDisconnected {
            peer: PeerId(7),
            reason: DisconnectReason::LocalClose(9),
            ..
        }
    )));
    assert_eq!(srv.peer_count(), 1);

    // Same PeerId(7) can immediately reconnect on driver B without DUPLICATE_PEER (409)!
    let mut c_b = ClientRoom::new(
        conn_b.connect_local_client(b"p7".to_vec()),
        schemas,
        ClientRoomConfig::default(),
    );
    se.clear();
    ce.clear();
    let _ = srv.poll(Timestamp::from_millis(40), PollBudget::default(), &mut se);
    let _ = c_b.poll(Timestamp::from_millis(40), PollBudget::default(), &mut ce);
    assert!(se.iter().any(|e| matches!(
        e,
        ServerRoomEvent::PeerConnected {
            peer: PeerId(7),
            ..
        }
    )));
    assert!(c_b.is_connected());
    assert!(
        srv.unmount_driver(srv_key, DisconnectReason::LocalClose(0), &mut se)
            .is_some()
    );
}

#[test]
fn pruned_holes_remain_late_and_reordered_submissions_reserve_a_bundle_slot() {
    use reelback_core::{
        InputIngestOutcome, PeerInputBuffer, wire_tags::WIRE_TAG_CLIENT_INPUT_BUNDLE,
    };
    let mut inputs = PeerInputBuffer::new(Default::default());
    for tick in [1, 3, 6] {
        assert_eq!(
            inputs.ingest(CompletedTick(tick), &[], CompletedTick(0), false),
            InputIngestOutcome::Accepted
        );
    }
    inputs.prune_before(CompletedTick(5));
    assert_eq!(inputs.received_contiguous(), Some(CompletedTick(1)));
    assert_eq!(inputs.contiguous_through(), Some(CompletedTick(4)));
    assert_eq!(inputs.last_consumed_tick(), None);
    assert_eq!(
        inputs.ingest(CompletedTick(2), &[], CompletedTick(5), true),
        InputIngestOutcome::Late
    );
    assert_eq!(
        inputs.ingest(CompletedTick(3), &[], CompletedTick(5), false),
        InputIngestOutcome::Duplicate
    );
    assert_eq!(inputs.build_ack_summary().1, 2);
    inputs.prune_before(CompletedTick(100));
    assert_eq!(
        inputs.ingest(CompletedTick(3), &[], CompletedTick(101), false),
        InputIngestOutcome::Late
    );
    let (mut server, mut client) = super::host_ergonomics_m5::rooms(SchemaTable::new(), 1200);
    let _ = client.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    for t in [8, 6, 9, 7, 5, 6] {
        client.send_input(CompletedTick(t), &[t as u8]).unwrap();
    }
    assert_eq!(
        client.send_input(CompletedTick(5), &[42]),
        Err(reelback_core::InputSubmitError::ConflictingInput(
            CompletedTick(5)
        ))
    );
    client.send_input(CompletedTick(5), &[5]).unwrap();
    let mut events = Vec::new();
    let _ = server
        .mux_mut()
        .poll(Timestamp::ZERO, &mut events, PollBudget::default());
    let Some(TransportEvent::Message(m)) = events.last() else {
        panic!()
    };
    assert_eq!(&m.payload[..2], &[WIRE_TAG_CLIENT_INPUT_BUNDLE, 4]);
    let ticks = m.payload[2..]
        .as_chunks::<11>()
        .0
        .iter()
        .map(|f| (u64::from_le_bytes(f[..8].try_into().unwrap()), f[10]))
        .collect::<Vec<_>>();
    assert_eq!(ticks, [(9, 9), (8, 8), (7, 7), (5, 5)]);
}

#[test]
fn stationary_reupgrade_after_only_the_first_wide_ack_reaches_server() {
    let mut schemas = SchemaTable::new();
    let actor = schemas.register_replicated::<ToyActor>().unwrap();
    let (mut server, mut client) = super::host_ergonomics_m5::rooms(schemas, 1200);
    let e = entity(42, 0);
    let now = Timestamp::ZERO;
    let broadcast = |server: &mut ServerRoom, tick, view| {
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, candidates| {
                    vis.push((e, view));
                    if tick > 1 {
                        candidates.push(PriorityCandidate {
                            entity: e,
                            component: actor.id(),
                            view,
                            base_relevance: 1000,
                            spawn_gen: 0,
                        });
                    }
                },
                &mut NoopTelemetrySink,
            )
            .unwrap();
    };
    broadcast(&mut server, 1, ViewMask::ALL);
    let _ = client.poll(now, PollBudget::default(), &mut vec![]);
    let _ = server.poll(now, PollBudget::default(), &mut vec![]);
    let original = ToyActor { hp: 750, ammo: 77 };
    server
        .upsert_replicated(e, actor, CompletedTick(2), &original, false)
        .unwrap();
    // Open the component lifetime before fast-lane state becomes eligible.
    broadcast(&mut server, 2, ViewMask::ALL);
    let mut structural = vec![];
    let _ = client.poll(now, PollBudget::default(), &mut structural);
    assert!(matches!(
        structural.as_slice(),
        [ClientRoomEvent::ComponentInserted { .. }]
    ));
    let _ = server.poll(now, PollBudget::default(), &mut vec![]);
    broadcast(&mut server, 2, ViewMask::ALL);
    broadcast(&mut server, 3, ViewMask::PUBLIC);
    let mut views = Vec::new();
    let _ = client.poll_with(now, PollBudget::default(), |event| {
        if let reelback_core::ClientEventRef::ComponentUpdated {
            encoding,
            rev,
            view,
            ..
        } = event
        {
            assert_eq!(encoding, StateEncoding::Full);
            views.push((rev, view));
        }
    });
    assert_eq!(views, [(1, ViewMask::ALL), (1, ViewMask::PUBLIC)]);
    assert!(client.decode_latest_replicated(e, actor).is_err());
    let _ = server.poll(
        now,
        PollBudget {
            max_events: 1,
            ..Default::default()
        },
        &mut vec![],
    );
    let mut dropped = vec![];
    let _ = server
        .mux_mut()
        .poll(now, &mut dropped, PollBudget::default());
    let [TransportEvent::Message(msg)] = dropped.as_slice() else {
        panic!("expected exactly one unprocessed ACK");
    };
    assert_eq!(msg.payload[0], WIRE_TAG_FAST_ACK);
    assert!(matches!(
        FastAckMessage::decode(&msg.payload[1..]),
        Ok(FastAckMessage::StateAck { batch_id: 2, .. })
    ));
    broadcast(&mut server, 4, ViewMask::ALL);
    let mut upgrades = Vec::new();
    let _ = client.poll_with(now, PollBudget::default(), |event| {
        if let reelback_core::ClientEventRef::ComponentUpdated { rev, view, .. } = event {
            assert_eq!(rev, 1);
            assert_eq!(view, ViewMask::ALL);
            upgrades.push(
                event
                    .decode_component(actor, server.schemas())
                    .unwrap()
                    .unwrap()
                    .3,
            );
        }
    });
    assert_eq!(upgrades, [original]);
    let _ = server.poll(now, PollBudget::default(), &mut vec![]);
    broadcast(&mut server, 5, ViewMask::ALL);
    let mut events = vec![];
    let _ = reelback_core::ClientTransport::poll_client(
        client.driver_mut(),
        now,
        &mut events,
        PollBudget::default(),
    );
    assert!(events.is_empty(), "a confirmed view should not be resent");
}

#[test]
fn cut_entries_preserve_hidden_fields_and_require_full_coverage_for_decode() {
    let mut schemas = SchemaTable::new();
    let actor = schemas.register_replicated::<ToyActor>().unwrap();
    let mut entry = reelback_core::ConfirmationCutEntry {
        record_rev: 1,
        entity: entity(3, 1),
        component: actor.id(),
        view: ViewMask::PUBLIC,
        words: vec![90, 0],
    };
    let mut target = ToyActor { hp: 10, ammo: 22 };
    entry.apply(actor, &mut target).unwrap();
    assert_eq!(target, ToyActor { hp: 90, ammo: 22 });
    assert_eq!(
        entry.decode(actor, &schemas),
        Err(DecodeError::SchemaMismatch)
    );
    entry.view = ViewMask::ALL;
    assert_eq!(
        entry.decode(actor, &schemas),
        Ok(ToyActor { hp: 90, ammo: 0 })
    );
    assert_eq!(
        entry.decode(actor, &SchemaTable::new()),
        Err(DecodeError::SchemaMismatch)
    );
    entry.component = ComponentId(actor.id().0 ^ 1);
    assert_eq!(
        entry.apply(actor, &mut target),
        Err(DecodeError::SchemaMismatch)
    );
    assert_eq!(
        entry.decode(actor, &schemas),
        Err(DecodeError::SchemaMismatch)
    );
    assert_eq!(target.ammo, 22);
}

#[test]
fn unacked_inputs_remain_immutable_after_eviction() {
    let (_server, mut client) = super::host_ergonomics_m5::rooms(SchemaTable::new(), 1200);
    let _ = client.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    for t in 0..66 {
        client.send_input(CompletedTick(t), &[t as u8]).unwrap();
    }
    for t in 0..2 {
        assert_eq!(
            client.send_input(CompletedTick(t), &[99]),
            Err(reelback_core::InputSubmitError::ConflictingInput(
                CompletedTick(t)
            ))
        );
    }
    client.send_input(CompletedTick(2), &[2]).unwrap();
}

#[test]
fn wave_d_projection_manifest_entity_id_and_typed_disconnect_contracts() {
    use crate::{
        AuthRejectReason, CandidateSpec, ClientTransport, FallbackStopReason,
        FallbackTransportDriver, ReconnectPolicy, SpawnLayout, SpawnLayoutId, TransportFaultKind,
    };
    use reelback_wire::{ManifestMismatch, ReplicatedEntityId};

    // 1. NetworkEntityId implements ReplicatedEntityId cleanly (rejecting 0).
    let net_id = NetworkEntityId::new(42).unwrap();
    assert_eq!(net_id.to_wire_u64(), 42);
    assert_eq!(NetworkEntityId::from_wire_u64(42), Ok(net_id));
    assert_eq!(
        NetworkEntityId::from_wire_u64(0),
        Err(DecodeError::ValueOutOfRange)
    );

    // 2. ServerRoom & ClientRoom export canonical ProtocolManifests with layout diffing.
    let mut schemas = SchemaTable::new();
    let actor = schemas.register_replicated::<ToyActor>().unwrap();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = mem.connector();
    server.mount_driver(mem);
    let mut client = ClientRoom::new(
        conn.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    assert!(server.register_spawn_layout(SpawnLayout {
        id: SpawnLayoutId(1),
        required_components: vec![actor.id()],
    }));
    let server_manifest = server.protocol_manifest();
    let client_manifest = client.protocol_manifest();
    assert_ne!(server_manifest.fingerprint(), client_manifest.fingerprint());
    let diffs = server_manifest.diff(&client_manifest);
    assert!(
        diffs
            .iter()
            .any(|d| matches!(d, ManifestMismatch::MissingLayout { id: 1, .. }))
    );
    assert!(client.register_spawn_layout(SpawnLayout {
        id: SpawnLayoutId(1),
        required_components: vec![actor.id()],
    }));
    assert_eq!(
        server.protocol_manifest().fingerprint(),
        client.protocol_manifest().fingerprint()
    );
    assert!(
        server
            .protocol_manifest()
            .diff(&client.protocol_manifest())
            .is_empty()
    );

    // 3. Unified ComponentProjection works identically on ClientRoomEvent and ClientRoom::latest_projection.
    let (mut se, mut ce, mut prof) = (Vec::new(), Vec::new(), NetDbgBitProfiler::new());
    let t0 = Timestamp::from_millis(16);
    let _ = server.poll(t0, PollBudget::default(), &mut se);
    let _ = client.poll(t0, PollBudget::default(), &mut ce);
    client.signal_in_game().unwrap();
    let _ = server.poll(t0, PollBudget::default(), &mut se);
    let _ = client.poll(t0, PollBudget::default(), &mut ce);
    let hero = EntityKey::new(net_id, 0);
    let expected = ToyActor { hp: 88, ammo: 19 };
    server
        .upsert_replicated(hero, actor, CompletedTick(1), &expected, false)
        .unwrap();
    for tick in 1..=3u64 {
        let now = Timestamp::from_millis(tick * 16 + 16);
        let _ = server.poll(now, PollBudget::default(), &mut se);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, cands| {
                    vis.push((hero, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate::typed(
                        hero,
                        actor,
                        ViewMask::PUBLIC,
                        2000,
                    ));
                },
                &mut prof,
            )
            .unwrap();
        ce.clear();
        let _ = client.poll(now, PollBudget::default(), &mut ce);
        for ev in &ce {
            if let Some(proj) = ev.projection() {
                let mut partial = ToyActor { hp: 0, ammo: 77 };
                proj.apply(actor, &mut partial).unwrap();
                assert_eq!(partial, ToyActor { hp: 88, ammo: 77 });
            }
        }
    }
    let latest = client.latest_projection(hero, actor.id()).unwrap();
    let mut partial = ToyActor { hp: 0, ammo: 99 };
    latest.apply(actor, &mut partial).unwrap();
    assert_eq!(partial, ToyActor { hp: 88, ammo: 99 });

    // 4. Typed DisconnectReason Display, wire_code bijectivity, and non-retryable ProtocolMismatch.
    assert!(!DisconnectReason::TransportFault(TransportFaultKind::ProtocolMismatch).is_retryable());
    assert!(DisconnectReason::TransportFault(TransportFaultKind::IoError).is_retryable());
    assert_eq!(
        AuthRejectReason::from_code(AuthRejectReason::SchemaMismatch.code()),
        AuthRejectReason::SchemaMismatch
    );
    assert_eq!(
        AuthRejectReason::from_code(AuthRejectReason::DuplicatePeer.code()),
        AuthRejectReason::DuplicatePeer
    );
    assert_eq!(
        TransportFaultKind::from_wire_code(TransportFaultKind::PayloadTooLarge.wire_code()),
        TransportFaultKind::PayloadTooLarge
    );
    assert!(
        alloc::format!(
            "{}",
            DisconnectReason::AuthRejected(AuthRejectReason::SchemaMismatch)
        )
        .contains("schema")
    );
    let mut fb = FallbackTransportDriver::boxed(
        vec![CandidateSpec::new("wt", 500)],
        ReconnectPolicy::default(),
        |_| {
            Err(DisconnectReason::TransportFault(
                TransportFaultKind::ProtocolMismatch,
            ))
        },
    )
    .unwrap();
    let mut fb_evs = Vec::new();
    let _ = fb.poll_client(Timestamp::ZERO, &mut fb_evs, PollBudget::default());
    assert_eq!(fb.stop_reason(), Some(FallbackStopReason::ProtocolMismatch));
}
