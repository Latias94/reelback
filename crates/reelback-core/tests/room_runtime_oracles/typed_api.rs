use super::*;

#[test]
fn host_ergonomics_typed_replicate_app_messages_peer_control_and_clock_dilation() {
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ToyActor {
        hp: u32,
        ammo: u32,
    }
    static TOY_FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1000 })
            .with_view(ViewMask::PUBLIC)
            .with_residual_bits(6),
        FieldDesc::new("ammo", FieldKind::BoundedU32 { min: 0, max: 255 })
            .with_view(ViewMask::OWNER),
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
        fn apply_shadow_for_view(
            &mut self,
            words: &[u32],
            view: ViewMask,
        ) -> Result<(), DecodeError> {
            if (view.0 & ViewMask::PUBLIC.0) != 0 {
                self.hp = words[0];
            }
            if (view.0 & ViewMask::OWNER.0) != 0 {
                self.ammo = words[1];
            }
            Ok(())
        }
    }

    let mut schemas = SchemaTable::new();
    let actor_comp = schemas.register_replicated::<ToyActor>().unwrap();

    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem));
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );

    let (mut s_evs, mut c_evs, mut noop) = (Vec::new(), Vec::new(), NoopTelemetrySink);
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    client.poll(t0, PollBudget::default(), &mut c_evs);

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
    server.poll(t0, PollBudget::default(), &mut s_evs);
    c_evs.clear();
    client.poll(t0, PollBudget::default(), &mut c_evs);
    assert_eq!(client.stage(), PeerStage::InGame);
    assert!(c_evs.contains(&ClientRoomEvent::InGameConfirmed));
    let peers: Vec<(SessionId, PeerId)> = server.in_game_peers().collect();
    assert_eq!(peers.len(), 1);
    let (active_sid, active_peer) = peers[0];
    assert_eq!(server.session_for_peer(active_peer), Some(active_sid));
    assert!(server.peer_telemetry(active_sid).is_some());
    assert!(server.peer_limits(active_sid).is_some());

    // Bidirectional AppMessageReceived across Lane::ReliableOrdered and Lane::ReliableBulk!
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
    client.poll(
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
    server.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut s_evs,
    );
    assert!(s_evs.iter().any(|e| matches!(
        e,
        ServerRoomEvent::AppMessageReceived { lane: Lane::ReliableOrdered, payload, .. } if payload == b"rpc:ready"
    )));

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
    let mut last_rev = None;
    for tick in 10..=13u64 {
        let now = Timestamp::from_millis(tick * 16);
        server.poll(now, PollBudget::default(), &mut s_evs);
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
        client.poll(now, PollBudget::default(), &mut c_evs);
        for ev in &c_evs {
            if let ClientRoomEvent::ComponentUpdated { rev, .. } = ev {
                last_rev = Some(*rev);
            }
        }
    }
    let rev = last_rev.expect("component update must materialize");
    let mut spectator_view = ToyActor { hp: 0, ammo: 99 };
    assert!(
        client
            .apply_replicated_at_rev(e, actor_comp, rev, ViewMask::PUBLIC, &mut spectator_view)
            .unwrap()
    );
    assert_eq!(spectator_view, ToyActor { hp: 750, ammo: 99 });

    // Clock ping -> recommended_render_tick / recommended_input_lead_ticks / update_clock_dilation.
    client.send_clock_ping(Timestamp::from_millis(300)).unwrap();
    server.poll(
        Timestamp::from_millis(350),
        PollBudget::default(),
        &mut s_evs,
    );
    client.poll(
        Timestamp::from_millis(400),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(client.recommended_render_tick().is_some());
    assert!(client.recommended_input_lead_ticks(16_667) >= 2);
    // Repeatedly behind target -> dilation speeds up (> 1000 permille) after streak!
    let mut speed = 1000;
    for _ in 0..4 {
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
    server.add_driver(Box::new(mem));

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
    server.poll(t0, PollBudget::default(), &mut se);
    c1.poll(t0, PollBudget::default(), &mut ce);
    c_dup.poll(t0, PollBudget::default(), &mut dup_e);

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
            reason: DisconnectReason::AuthRejected(code)
        } if *code == DUPLICATE_PEER_DISCONNECT_CODE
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
        .prepare_for_peer(
            &shadow,
            &dual_schemas,
            &repl,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: dual_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 0,
            }],
            CompletedTick(1),
            512,
            &mut dgram,
        )
        .unwrap();
    assert_eq!(s1.record_count, 1);
    let b1 = packer.commit_prepared(&mut repl, &mut prio).unwrap();
    assert_eq!(repl.on_state_ack(b1, 1), 1);

    let s2 = packer
        .prepare_for_peer(
            &shadow,
            &dual_schemas,
            &repl,
            &mut prio,
            &[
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
            CompletedTick(2),
            512,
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
    mem_fair.poll(t0, &mut evs, PollBudget::default());
    let mut c_ev = Vec::new();
    big_cli.poll(t0, &mut c_ev, PollBudget::default());
    let big_sid = match c_ev.first() {
        Some(TransportEvent::Connected { session, .. }) => *session,
        _ => panic!("big client must connect"),
    };
    c_ev.clear();
    small_cli.poll(t0, &mut c_ev, PollBudget::default());
    let small_sid = match c_ev.first() {
        Some(TransportEvent::Connected { session, .. }) => *session,
        _ => panic!("small client must connect"),
    };
    big_cli
        .try_send(big_sid, OutboundMessage::reliable_ordered(vec![0xAA; 200]))
        .unwrap();
    small_cli
        .try_send(small_sid, OutboundMessage::reliable_ordered(vec![0xBB; 16]))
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
    server.add_driver(Box::new(mem));
    let mut c1 = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );
    let (mut se, mut ce) = (Vec::new(), Vec::new());
    let t0 = Timestamp::from_millis(10);
    server.poll(t0, PollBudget::default(), &mut se);
    c1.poll(t0, PollBudget::default(), &mut ce);
    c1.signal_in_game().unwrap();
    se.clear();
    server.poll(Timestamp::from_millis(20), PollBudget::default(), &mut se);
    ce.clear();
    c1.poll(Timestamp::from_millis(20), PollBudget::default(), &mut ce);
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
    c1.poll(Timestamp::from_millis(60), PollBudget::default(), &mut ce);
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
    srv_tight.add_driver(Box::new(mem_tight));
    let mut cli_tight = ClientRoom::new(
        conn_tight.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );
    let (mut se, mut ce) = (Vec::new(), Vec::new());
    let t0 = Timestamp::from_millis(10);
    srv_tight.poll(t0, PollBudget::default(), &mut se);
    cli_tight.poll(t0, PollBudget::default(), &mut ce);
    let srv_sid = match se.first() {
        Some(ServerRoomEvent::PeerConnected { session, .. }) => *session,
        _ => panic!("tight peer must connect"),
    };
    cli_tight.signal_in_game().unwrap();

    let mut disconnected_fault = false;
    for batch in 0..18u64 {
        if batch < 17 {
            let mut payload = Vec::with_capacity(3 + 256 * 25);
            payload.push(WIRE_TAG_SCOPE_LIFECYCLE);
            payload.extend_from_slice(&256u16.to_le_bytes());
            for j in 0..256u64 {
                let eid = batch * 256 + j + 1;
                payload.push(0);
                payload.extend_from_slice(&eid.to_le_bytes());
                payload.extend_from_slice(&0u32.to_le_bytes());
                payload.extend_from_slice(&1u64.to_le_bytes());
                payload.push(ViewMask::PUBLIC.0);
                payload.extend_from_slice(&[0, 0, 0]);
            }
            srv_tight
                .mux_mut()
                .try_send(srv_sid, OutboundMessage::reliable_ordered(payload))
                .unwrap();
        }
        ce.clear();
        cli_tight.poll(
            Timestamp::from_millis(100 + batch),
            PollBudget::default(),
            &mut ce,
        );
        if ce.iter().any(|e| {
            matches!(
                e,
                ClientRoomEvent::Disconnected {
                    reason: DisconnectReason::TransportFault(0x5341)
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
