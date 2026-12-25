use super::*;

struct ReentrantCheckingAuth {
    expected: &'static [u8],
    connector_slot: Rc<RefCell<Option<InMemoryConnector>>>,
    dropped: Rc<RefCell<bool>>,
    next_peer: u32,
}

impl Drop for ReentrantCheckingAuth {
    fn drop(&mut self) {
        *self.dropped.borrow_mut() = true;
    }
}

impl AuthHook for ReentrantCheckingAuth {
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        // Legitimately query the hub via saved connector inside `authenticate` (must NEVER panic!).
        if let Some(conn) = self.connector_slot.borrow().as_ref() {
            let _ = conn.peer_id(SessionId::new(1, 1));
        }
        if auth_payload == self.expected {
            let p = PeerId(self.next_peer);
            self.next_peer += 1;
            Ok(p)
        } else {
            Err(403)
        }
    }
}

#[test]
fn in_memory_transport_handles_reentrant_auth_disconnect_barrier_and_fair_polling() {
    let cfg = InMemoryConfig {
        limits: PayloadLimits {
            max_unreliable_payload: 64,
            max_reliable_message: 1024,
            preferred_bulk_chunk: 256,
            revision: 0,
        },
        max_pending_messages: 4,
        max_sessions: 4,
    };
    let conn_slot: Rc<RefCell<Option<InMemoryConnector>>> = Rc::new(RefCell::new(None));
    let auth_dropped = Rc::new(RefCell::new(false));
    let server = InMemoryServerDriver::new(
        cfg,
        ReentrantCheckingAuth {
            expected: b"secret-host",
            connector_slot: Rc::clone(&conn_slot),
            dropped: Rc::clone(&auth_dropped),
            next_peer: 1,
        },
    );
    let connector = server.connector();
    *conn_slot.borrow_mut() = Some(connector.clone());

    let mut mux = TransportMux::new();
    mux.add_driver(Box::new(server));

    // 1. Bad token rejected cleanly with AuthRejected(403).
    let mut bad_client = connector.connect_local_client(b"wrong".to_vec());
    let mut bad_evs = Vec::new();
    bad_client.poll(Timestamp::ZERO, &mut bad_evs, PollBudget::default());
    assert!(matches!(
        bad_evs.as_slice(),
        [TransportEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(403),
            ..
        }]
    ));

    // 2. Two valid local clients connect via re-entrant AuthHook cleanly.
    let mut c1 = connector.connect_local_client(b"secret-host".to_vec());
    let mut c2 = connector.connect_local_client(b"secret-host".to_vec());
    let mut srv_evs = Vec::new();
    mux.poll(
        Timestamp::from_millis(1),
        &mut srv_evs,
        PollBudget::default(),
    );
    let connected_sids: Vec<SessionId> = srv_evs
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .collect();
    assert_eq!(connected_sids.len(), 2);

    let mut c1_evs = Vec::new();
    let mut c2_evs = Vec::new();
    c1.poll(
        Timestamp::from_millis(1),
        &mut c1_evs,
        PollBudget::default(),
    );
    c2.poll(
        Timestamp::from_millis(1),
        &mut c2_evs,
        PollBudget::default(),
    );

    // 3. Round-robin fairness under max_events=1: busy c1 MUST NOT starve c2!
    c1.try_send(c1.session_id(), OutboundMessage::fast_input(vec![1], None))
        .unwrap();
    c1.try_send(c1.session_id(), OutboundMessage::fast_input(vec![2], None))
        .unwrap();
    c2.try_send(c2.session_id(), OutboundMessage::fast_input(vec![9], None))
        .unwrap();
    let mut seen_payloads = Vec::new();
    for step in 0..3 {
        srv_evs.clear();
        mux.poll(
            Timestamp::from_millis(2 + step),
            &mut srv_evs,
            PollBudget {
                max_events: 1,
                max_bytes: 1024,
            },
        );
        for ev in &srv_evs {
            if let TransportEvent::Message(m) = ev {
                seen_payloads.push(m.payload[0]);
            }
        }
    }
    assert_eq!(seen_payloads.len(), 3);
    assert!(seen_payloads.contains(&9), "c2 must not be starved by c1");

    // 4. TooLarge preserves message ownership.
    let rej = mux
        .try_send(
            connected_sids[0],
            OutboundMessage::fast_snapshot(vec![0xAB; 65], None),
        )
        .unwrap_err();
    assert_eq!(
        rej.error,
        SendError::TooLarge {
            actual: 65,
            maximum: 64
        }
    );
    assert_eq!(rej.message.payload.len(), 65);

    // 5. Disconnect barrier: enqueue Message THEN disconnect -> Message arrives BEFORE Disconnected,
    //    and ZERO messages arrive after Disconnected, and dropping server emits NO duplicate Disconnected!
    mux.try_send(
        connected_sids[0],
        OutboundMessage::reliable_ordered(vec![0x77; 8]),
    )
    .unwrap();
    mux.disconnect(connected_sids[0], DisconnectReason::LocalClose(7));
    c1_evs.clear();
    c1.poll(
        Timestamp::from_millis(10),
        &mut c1_evs,
        PollBudget::default(),
    );
    assert_eq!(c1_evs.len(), 2);
    assert!(matches!(c1_evs[0], TransportEvent::Message(_)));
    assert!(matches!(
        c1_evs[1],
        TransportEvent::Disconnected {
            reason: DisconnectReason::RemoteClose(7),
            ..
        }
    ));

    // Dropping mux/server must NOT produce a second Disconnected on already-closed c1,
    // AND must actually drop `ReentrantCheckingAuth` (Weak auth in connector prevents Rc cycle!).
    drop(mux);
    assert!(
        *auth_dropped.borrow(),
        "AuthHook holding InMemoryConnector must drop cleanly without Rc cycle"
    );
    c1_evs.clear();
    c1.poll(
        Timestamp::from_millis(11),
        &mut c1_evs,
        PollBudget::default(),
    );
    assert!(c1_evs.is_empty());
}

#[test]
fn server_and_client_room_enforce_fence_schema_wrong_lane_ack_and_single_queue_recovery() {
    let (schemas, comp_id) = make_schema_table();

    let mut alt_schemas = SchemaTable::new();
    alt_schemas
        .register(ComponentSchema::new("WrongSchema", 1, &ALT_FIELDS).unwrap())
        .unwrap();

    // Tight max_pending_messages = 1 proves empty StateAck NEVER crowds out BaselineMissing (P1-5)!
    let mem_srv = InMemoryServerDriver::new(
        InMemoryConfig {
            max_pending_messages: 1,
            ..InMemoryConfig::default()
        },
        SequentialAuthHook::default(),
    );
    let connector = mem_srv.connector();

    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem_srv));

    let mut host_client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut bad_schema_client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        alt_schemas,
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut bad_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    let e1 = entity(10, 0);
    server
        .upsert_component(
            e1,
            comp_id,
            CompletedTick(1),
            &pack_words([1.0, 2.0, 3.0], 100, 20),
            false,
        )
        .unwrap();

    server.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut s_evs,
    );
    host_client.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut c_evs,
    );
    bad_schema_client.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut bad_evs,
    );
    assert_eq!(server.peer_count(), 2);
    assert_eq!(server.in_game_peer_count(), 0);
    assert_eq!(host_client.stage(), PeerStage::Loading);
    let host_srv_sid = s_evs
        .iter()
        .find_map(|e| match e {
            ServerRoomEvent::PeerConnected { session, .. } => Some(*session),
            _ => None,
        })
        .unwrap();
    assert_eq!(server.peer_stage(host_srv_sid), Some(PeerStage::Loading));

    // Broadcast while Loading -> ZERO packets sent!
    assert_eq!(
        server
            .broadcast_tick(
                CompletedTick(1),
                Timestamp::from_millis(10),
                |_, _, vis, cands| {
                    vis.push((e1, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e1,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut profiler,
            )
            .unwrap(),
        0
    );

    // Signal InGame -> host enters `Entering` (still blocked from sending gameplay input/RPC
    // until server sends `WIRE_TAG_SERVER_IN_GAME_ACK`), bad_schema_client rejected fail-closed!
    host_client.signal_in_game().unwrap();
    assert_eq!(host_client.stage(), PeerStage::Entering);
    assert_eq!(
        host_client.send_input(CompletedTick(1), b"too_early"),
        Err(SendError::NotConnected)
    );
    assert_eq!(
        host_client.send_app_message(Lane::ReliableOrdered, b"too_early"),
        Err(SendError::NotConnected)
    );
    bad_schema_client.signal_in_game().unwrap();

    s_evs.clear();
    server.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut s_evs,
    );
    assert_eq!(server.in_game_peer_count(), 1);
    assert_eq!(server.peer_stage(host_srv_sid), Some(PeerStage::InGame));

    // Poll host_client to receive `WIRE_TAG_SERVER_IN_GAME_ACK` (freeing the 1-slot queue)
    // and transition `Entering -> InGame`.
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut c_evs,
    );
    assert_eq!(host_client.stage(), PeerStage::InGame);
    assert!(
        c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::InGameConfirmed))
    );

    bad_evs.clear();
    bad_schema_client.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut bad_evs,
    );
    assert!(bad_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(code)
        } if *code == SCHEMA_MISMATCH_DISCONNECT_CODE
    )));

    // Tick 2: Spawn sent on Lane 2 -> client receives EntitySpawned & sends ScopeAck.
    server
        .broadcast_tick(
            CompletedTick(2),
            Timestamp::from_millis(20),
            |_, _, vis, cands| {
                vis.push((e1, ViewMask::PUBLIC));
                cands.push(PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 0,
                });
            },
            &mut profiler,
        )
        .unwrap();
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(30),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(host_client.is_entity_spawned(e1));

    // Tick 3: Server promotes e1 to Active and broadcasts batch_id=1 (Full) -> DO NOT let client
    // poll yet; first inject a WRONG-LANE StateAck(batch_id=1) on Lane::ReliableOrdered!
    server.poll(
        Timestamp::from_millis(30),
        PollBudget::default(),
        &mut s_evs,
    );
    let b3 = server
        .broadcast_tick(
            CompletedTick(3),
            Timestamp::from_millis(30),
            |_, _, vis, cands| {
                vis.push((e1, ViewMask::PUBLIC));
                cands.push(PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 0,
                });
            },
            &mut profiler,
        )
        .unwrap();
    assert_eq!(b3, 1);
    assert_eq!(profiler.component_stats(comp_id).unwrap().full_count, 1);

    // Send real batch_id=1 StateAck on WRONG lane (`ReliableOrdered`) -> server MUST ignore it!
    let sid = host_client.session_id().unwrap();
    let mut wrong_lane = vec![WIRE_TAG_FAST_ACK];
    let mut raw = [0u8; 32];
    let n = FastAckMessage::StateAck {
        batch_id: 1,
        applied_mask: 1,
    }
    .encode_into(&mut raw)
    .unwrap();
    wrong_lane.extend_from_slice(&raw[..n]);
    host_client
        .driver_mut()
        .try_send(sid, OutboundMessage::reliable_ordered(wrong_lane))
        .unwrap();
    server.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut s_evs,
    );

    // Client consumes batch 1 (and emits legitimate Lane 0 StateAck), first prove server saw
    // wrong-lane ACK as a no-op: before polling client's real Lane 0 ACK, a new upsert would STILL
    // encode Full! Let's check by draining client FIRST? No, bump upsert BEFORE polling client!
    server
        .upsert_component(
            e1,
            comp_id,
            CompletedTick(4),
            &pack_words([1.1, 2.0, 3.0], 99, 20),
            false,
        )
        .unwrap();
    // Drain batch 1 from client's inbound queue (queue capacity is 1!).
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(35),
        PollBudget::default(),
        &mut c_evs,
    );
    // Do NOT poll server yet -> server only ever saw the wrong-lane ACK -> Tick 4 MUST still be Full!
    let b4 = server
        .broadcast_tick(
            CompletedTick(4),
            Timestamp::from_millis(36),
            |_, _, vis, cands| {
                vis.push((e1, ViewMask::PUBLIC));
                cands.push(PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 0,
                });
            },
            &mut profiler,
        )
        .unwrap();
    assert_eq!(b4, 1);
    assert_eq!(
        profiler.component_stats(comp_id).unwrap().full_count,
        2,
        "wrong-lane ReliableOrdered StateAck MUST NOT advance server baseline"
    );

    // Now server polls client's legitimate Lane 0 StateAck -> Tick 5 switches to Residual!
    // Evict local baseline on client BEFORE Tick 5 arrives with max_pending_messages = 1!
    server.poll(
        Timestamp::from_millis(40),
        PollBudget::default(),
        &mut s_evs,
    );
    host_client.poll(
        Timestamp::from_millis(40),
        PollBudget::default(),
        &mut c_evs,
    );
    server.poll(
        Timestamp::from_millis(41),
        PollBudget::default(),
        &mut s_evs,
    );
    assert!(host_client.evict_local_baseline(e1, comp_id));

    server
        .upsert_component(
            e1,
            comp_id,
            CompletedTick(5),
            &pack_words([1.25, 2.0, 3.0], 95, 20),
            false,
        )
        .unwrap();
    server
        .broadcast_tick(
            CompletedTick(5),
            Timestamp::from_millis(45),
            |_, _, vis, cands| {
                vis.push((e1, ViewMask::PUBLIC));
                cands.push(PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 0,
                });
            },
            &mut profiler,
        )
        .unwrap();
    assert_eq!(profiler.component_stats(comp_id).unwrap().delta_count, 1);

    // Client receives Residual without baseline; with max_pending_messages=1, empty StateAck is
    // skipped so BaselineMissing fits cleanly in the single queue slot and heals on Tick 6!
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(50),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::BaselineMissingSent { entity, component }
        if *entity == e1 && *component == comp_id
    )));

    server.poll(
        Timestamp::from_millis(55),
        PollBudget::default(),
        &mut s_evs,
    );
    server
        .broadcast_tick(
            CompletedTick(6),
            Timestamp::from_millis(55),
            |_, _, vis, cands| {
                vis.push((e1, ViewMask::PUBLIC));
                cands.push(PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 0,
                });
            },
            &mut profiler,
        )
        .unwrap();
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(60),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::ComponentUpdated {
            entity,
            encoding: StateEncoding::Full,
            ..
        } if *entity == e1
    )));
    assert_eq!(
        host_client.latest_component_words(e1, comp_id).unwrap()[6],
        95
    );
}

#[test]
fn server_and_client_room_guard_same_rev_full_view_merge_despawn_ghost_and_reliable_chunking() {
    let (schemas, comp_id) = make_schema_table();

    // 1. Reliable message chunking test: 60 simultaneous Spawns with max_reliable_message = 1024
    //    (46 spawns fit per message: 3 + 46*22 = 1015 <= 1024; 47 would be 1037 > 1024!).
    //    All 60 entities MUST spawn cleanly across 2 ticks without HOL blocking or TooLarge!
    let mem_srv = InMemoryServerDriver::new(
        InMemoryConfig {
            limits: PayloadLimits {
                max_unreliable_payload: 1200,
                max_reliable_message: 1024,
                preferred_bulk_chunk: 512,
                revision: 0,
            },
            max_pending_messages: 64,
            max_sessions: 8,
        },
        SequentialAuthHook::default(),
    );
    let connector = mem_srv.connector();
    let mut server = ServerRoom::new(
        schemas.clone(),
        ServerRoomConfig {
            max_lifecycle_cmds_per_tick: 300, // deliberately > 256 to prove internal clamping
            ..ServerRoomConfig::default()
        },
    );
    server.add_driver(Box::new(mem_srv));
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    server.poll(Timestamp::from_millis(1), PollBudget::default(), &mut s_evs);
    client.poll(Timestamp::from_millis(1), PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    server.poll(Timestamp::from_millis(2), PollBudget::default(), &mut s_evs);

    let sixty: Vec<EntityKey> = (1..=60u64).map(|i| entity(i, 0)).collect();
    for tick in 1..=4u64 {
        server
            .broadcast_tick(
                CompletedTick(tick),
                Timestamp::from_millis(tick * 10),
                |_, _, vis, _| {
                    for &e in &sixty {
                        vis.push((e, ViewMask::PUBLIC));
                    }
                },
                &mut profiler,
            )
            .unwrap();
        client.poll(
            Timestamp::from_millis(tick * 10 + 1),
            PollBudget::default(),
            &mut c_evs,
        );
        server.poll(
            Timestamp::from_millis(tick * 10 + 2),
            PollBudget::default(),
            &mut s_evs,
        );
    }
    assert_eq!(
        client.spawned_entity_count(),
        60,
        "all 60 entities must spawn across chunked reliable messages under max_reliable_message=1024"
    );

    // 2. Global despawn cannot be undone by a stale host AOI `visible` list (P2-3)!
    let target = sixty[0];
    server.despawn_entity(target);
    for tick in 5..=7u64 {
        server
            .broadcast_tick(
                CompletedTick(tick),
                Timestamp::from_millis(tick * 10),
                |_, _, vis, _| {
                    // Keep sixty[1..60] live while stale host mistakenly keeps passing `target` too!
                    for &e in &sixty {
                        vis.push((e, ViewMask::PUBLIC));
                    }
                },
                &mut profiler,
            )
            .unwrap();
        client.poll(
            Timestamp::from_millis(tick * 10 + 1),
            PollBudget::default(),
            &mut c_evs,
        );
        server.poll(
            Timestamp::from_millis(tick * 10 + 2),
            PollBudget::default(),
            &mut s_evs,
        );
    }
    assert!(
        !client.is_entity_spawned(target),
        "stale visible list must not resurrect globally despawned entity"
    );

    // 3. Delayed Lane 0 Full for a despawned entity AND out-of-order same-rev Full + orthogonal
    //    dual-view merge + post-eviction stale Full rollback protection (P1-1, P1-2, P1-3, P1-4)!
    let live = sixty[1];
    let mut shadow = ShadowTable::new();
    let rev1 = shadow
        .upsert(
            &schemas,
            live,
            comp_id,
            CompletedTick(10),
            &pack_words_full([1.0, 2.0, 3.0], 80, 12, 44),
            false,
        )
        .unwrap();
    let rev2 = shadow
        .upsert(
            &schemas,
            live,
            comp_id,
            CompletedTick(11),
            &pack_words_full([2.0, 2.0, 3.0], 90, 77, 99),
            false,
        )
        .unwrap();
    assert!(rev2 > rev1);

    // Build real wire datagrams using MtuStateDatagramPacker:
    // - Batch 1: PUBLIC Full at rev2 (narrow)
    // - Batch 2: PUBLIC|OWNER Full at rev2 (wide)
    let mut peer_sim = PeerReplicationState::new(PeerId(1));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut dgram_narrow = [0u8; 512];
    let mut dgram_wide = [0u8; 512];
    let s_narrow = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: live,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 2, // `sixty[1]` was 2nd entity spawned -> spawn_gen = 2
            }],
            CompletedTick(11),
            512,
            &mut dgram_narrow,
            |_, _, _| {},
        )
        .unwrap();
    let s_wide = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: live,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                base_relevance: 1000,
                spawn_gen: 2,
            }],
            CompletedTick(11),
            512,
            &mut dgram_wide,
            |_, _, _| {},
        )
        .unwrap();
    assert!(s_wide.batch_id > s_narrow.batch_id);

    // Inject wide Batch 2 FIRST, then delayed narrow Batch 1 SECOND directly onto client's transport!
    let client_srv_sid = server
        .mux()
        .capabilities(SessionId::new(1, 1))
        .map(|_| SessionId::new(1, 1))
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(dgram_wide[..s_wide.bytes_written].to_vec(), None),
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(dgram_narrow[..s_narrow.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(100),
        PollBudget::default(),
        &mut c_evs,
    );
    // OWNER field (`ammo = 77` at word 7) MUST NOT be zeroed by delayed narrow Batch 1!
    let w_after = client.latest_component_words(live, comp_id).unwrap();
    assert_eq!(w_after[6], 90);
    assert_eq!(
        w_after[7], 77,
        "delayed narrow Full must not clobber newer wide Full"
    );

    // Now test orthogonal same-rev delta merge (P1-2):
    // Client has PUBLIC|OWNER at rev2 (ammo=77). Send a PUBLIC|PREDICTED delta at rev2
    // (encoded from rev1 PUBLIC base where ammo=12, stamina=99) -> MUST preserve ammo=77 AND gain stamina=99!
    let mut dgram_pred = [0u8; 512];
    let mut peer_pred = PeerReplicationState::new(PeerId(2));
    // Establish rev1 PUBLIC baseline on peer_pred:
    let mut shadow_rev1 = ShadowTable::new();
    shadow_rev1
        .upsert(
            &schemas,
            live,
            comp_id,
            CompletedTick(10),
            &pack_words_full([1.0, 2.0, 3.0], 80, 12, 44),
            false,
        )
        .unwrap();
    let b_init = packer
        .pack_for_peer(
            &shadow_rev1,
            &schemas,
            &mut peer_pred,
            &mut prio,
            &[PriorityCandidate {
                entity: live,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 2,
            }],
            CompletedTick(10),
            512,
            &mut dgram_pred,
            |_, _, _| {},
        )
        .unwrap();
    // Deliver rev1 PUBLIC to client first? Wait: client already at rev2; instead seed rev1 on a
    // fresh live entity `sixty[2]` (spawn_gen=3) so both orthogonal deltas decode cleanly from rev1!
    let live2 = sixty[2];
    let mut shadow2 = ShadowTable::new();
    shadow2
        .upsert(
            &schemas,
            live2,
            comp_id,
            CompletedTick(10),
            &pack_words_full([1.0, 0.0, 0.0], 50, 10, 20),
            false,
        )
        .unwrap();
    let mut peer2 = PeerReplicationState::new(PeerId(3));
    let mut d1 = [0u8; 512];
    let s1 = packer
        .pack_for_peer(
            &shadow2,
            &schemas,
            &mut peer2,
            &mut prio,
            &[PriorityCandidate {
                entity: live2,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 3,
            }],
            CompletedTick(10),
            512,
            &mut d1,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(peer2.on_state_ack(s1.batch_id, 1), 1);
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d1[..s1.bytes_written].to_vec(), None),
        )
        .unwrap();
    client.poll(
        Timestamp::from_millis(105),
        PollBudget::default(),
        &mut c_evs,
    );

    // Advance shadow2 to rev2 (hp=60, ammo=88, stamina=99), encode TWO same-rev deltas from rev1 PUBLIC:
    // delta_owner (PUBLIC|OWNER) and delta_pred (PUBLIC|PREDICTED) BEFORE ACK!
    shadow2
        .upsert(
            &schemas,
            live2,
            comp_id,
            CompletedTick(11),
            &pack_words_full([2.0, 0.0, 0.0], 60, 88, 99),
            false,
        )
        .unwrap();
    let mut d_owner = [0u8; 512];
    let mut d_pred = [0u8; 512];
    let s_owner = packer
        .pack_for_peer(
            &shadow2,
            &schemas,
            &mut peer2,
            &mut prio,
            &[PriorityCandidate {
                entity: live2,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                base_relevance: 1000,
                spawn_gen: 3,
            }],
            CompletedTick(11),
            512,
            &mut d_owner,
            |_, _, _| {},
        )
        .unwrap();
    let s_pred = packer
        .pack_for_peer(
            &shadow2,
            &schemas,
            &mut peer2,
            &mut prio,
            &[PriorityCandidate {
                entity: live2,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::PREDICTED),
                base_relevance: 1000,
                spawn_gen: 3,
            }],
            CompletedTick(11),
            512,
            &mut d_pred,
            |_, _, _| {},
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_owner[..s_owner.bytes_written].to_vec(), None),
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_pred[..s_pred.bytes_written].to_vec(), None),
        )
        .unwrap();
    client.poll(
        Timestamp::from_millis(110),
        PollBudget::default(),
        &mut c_evs,
    );
    let merged = client.latest_component_words(live2, comp_id).unwrap();
    assert_eq!(merged[6], 60);
    assert_eq!(
        merged[7], 88,
        "OWNER ammo must survive orthogonal PREDICTED delta merge"
    );
    assert_eq!(
        merged[8], 99,
        "PREDICTED stamina must be materialized on merge"
    );

    // Test P1-4: evict baseline on live2 (high_water_rev == 2), then inject delayed rev1 Full (`d1`)!
    // Must be REJECTED so state never rolls back to hp=50!
    assert!(client.evict_local_baseline(live2, comp_id));
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d1[..s1.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(115),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(
        client.latest_component_words(live2, comp_id).is_none(),
        "delayed older Full (rev 1 < high_water_rev 2) must be rejected after eviction"
    );

    // Test P1-3: delayed Full for despawned `target` OR wrong `spawn_gen` for `live` must be REJECTED!
    let _ = b_init;
    let mut d_wrong_gen = [0u8; 512];
    let mut peer_bad = PeerReplicationState::new(PeerId(9));
    let s_wrong = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_bad,
            &mut prio,
            &[PriorityCandidate {
                entity: live,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 999, // mismatched generation!
            }],
            CompletedTick(12),
            512,
            &mut d_wrong_gen,
            |_, _, _| {},
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_wrong_gen[..s_wrong.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(120),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(
        !c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::ComponentUpdated { .. })),
        "mismatched spawn_gen state record must be rejected"
    );
    assert_ne!(WIRE_TAG_STATE_BATCH, WIRE_TAG_FAST_ACK);
}

#[test]
fn audit_p1_same_rev_narrow_full_lost_ack_post_evict_batch_watermark_and_zero_gen_reject() {
    let (schemas, comp_id) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem));
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut noop = NoopTelemetrySink;
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    client.poll(t0, PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    server.poll(t0, PollBudget::default(), &mut s_evs);

    let e = entity(1, 0);
    // Spawn entity e (spawn_gen = 1) and ACK it.
    server
        .broadcast_tick(
            CompletedTick(1),
            t0,
            |_, _, vis, _| vis.push((e, ViewMask::PUBLIC.union(ViewMask::OWNER))),
            &mut noop,
        )
        .unwrap();
    client.poll(t0, PollBudget::default(), &mut c_evs);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    assert!(client.is_entity_spawned(e));
    let client_srv_sid = SessionId::new(1, 1);

    // --- P1-1 Exact Trigger ---
    // Server sends Full A (rev=1, PUBLIC|OWNER, batch=1) AND Full B (rev=1, PUBLIC, batch=2)
    // before receiving any ACK. Client receives A then B in order; ONLY A's ACK reaches Server!
    let mut shadow = ShadowTable::new();
    shadow
        .upsert(
            &schemas,
            e,
            comp_id,
            CompletedTick(2),
            &pack_words_full([10.0, 2.0, 0.0], 100, 77, 50),
            false,
        )
        .unwrap();
    let mut peer_sim = PeerReplicationState::new(PeerId(1));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut buf_a = [0u8; 512];
    let mut buf_b = [0u8; 512];
    let sum_a = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(2),
            512,
            &mut buf_a,
            |_, _, _| {},
        )
        .unwrap();
    let sum_b = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(2),
            512,
            &mut buf_b,
            |_, _, _| {},
        )
        .unwrap();

    // Deliver A then B to Client; ACK ONLY A on peer_sim (simulating lost ACK for B).
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_a[..sum_a.bytes_written].to_vec(), None),
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_b[..sum_b.bytes_written].to_vec(), None),
        )
        .unwrap();
    client.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut c_evs,
    );
    assert_eq!(peer_sim.on_state_ack(sum_a.batch_id, 1), 1);

    // Server updates ONLY PUBLIC `px` (rev=2, ammo STILL 77) and encodes Residual under PUBLIC|OWNER.
    shadow
        .upsert(
            &schemas,
            e,
            comp_id,
            CompletedTick(3),
            &pack_words_full([10.5, 2.0, 0.0], 100, 77, 50),
            false,
        )
        .unwrap();
    let mut buf_res = [0u8; 512];
    let mut saw_residual = false;
    let sum_res = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(3),
            512,
            &mut buf_res,
            |_, enc, _| saw_residual = enc == StateEncoding::Residual,
        )
        .unwrap();
    assert!(saw_residual);
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_res[..sum_res.bytes_written].to_vec(), None),
        )
        .unwrap();
    client.poll(
        Timestamp::from_millis(48),
        PollBudget::default(),
        &mut c_evs,
    );
    let words = client.latest_component_words(e, comp_id).unwrap();
    assert_eq!(
        words[7], 77,
        "narrow same-rev Full with lost ACK must NEVER zero OWNER field on subsequent Residual"
    );

    // --- P1-2 Exact Trigger ---
    // Client has rev=2, batch=sum_res.batch_id (PUBLIC|OWNER). Evict baseline, then inject
    // delayed SAME-REV narrow Full with LOWER batch_id -> MUST be rejected!
    let mut peer_old = PeerReplicationState::new(PeerId(2));
    let mut buf_old = [0u8; 512];
    // sum_res.batch_id == 3; peer_old starts at batch_id == 1 (< 3), same rev=2, PUBLIC narrow!
    let sum_old = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_old,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(3),
            512,
            &mut buf_old,
            |_, _, _| {},
        )
        .unwrap();
    assert!(sum_old.batch_id < sum_res.batch_id);
    assert!(client.evict_local_baseline(e, comp_id));
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_old[..sum_old.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(64),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(
        client.latest_component_words(e, comp_id).is_none(),
        "post-eviction same-rev Full with older batch_id must be rejected"
    );

    // --- P2-7 Exact Trigger ---
    // Standalone unscoped `spawn_gen == 0` datagram MUST be rejected by ClientRoom!
    let mut buf_zero_gen = [0u8; 512];
    let mut peer_zero = PeerReplicationState::new(PeerId(3));
    shadow
        .upsert(
            &schemas,
            e,
            comp_id,
            CompletedTick(4),
            &pack_words_full([11.0, 2.0, 0.0], 99, 77, 50),
            false,
        )
        .unwrap();
    let sum_zero = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_zero,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 0,
            }],
            CompletedTick(4),
            512,
            &mut buf_zero_gen,
            |_, _, _| {},
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_zero_gen[..sum_zero.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(80),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(
        client.latest_component_words(e, comp_id).is_none(),
        "ClientRoom must reject unscoped spawn_gen == 0 state records"
    );
}

#[test]
fn audit_p1_missing_baseline_malformed_delta_atomicity_and_header_gates() {
    let (schemas, comp_id) = make_schema_table();
    let mut shadow = ShadowTable::new();
    let e1 = entity(1, 0);
    let e2 = entity(2, 0);
    shadow
        .upsert(
            &schemas,
            e1,
            comp_id,
            CompletedTick(1),
            &pack_words([1.0, 2.0, 3.0], 100, 10),
            false,
        )
        .unwrap();
    shadow
        .upsert(
            &schemas,
            e2,
            comp_id,
            CompletedTick(1),
            &pack_words([4.0, 5.0, 6.0], 90, 20),
            false,
        )
        .unwrap();

    // Pack valid Record 0 (Full e1) and valid Record 1 (Residual e2 with base_rev=1 -> missing on sink!).
    let mut peer = PeerReplicationState::new(PeerId(1));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut tmp = [0u8; 512];
    let s_e2_init = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer,
            &mut prio,
            &[PriorityCandidate {
                entity: e2,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(1),
            512,
            &mut tmp,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(peer.on_state_ack(s_e2_init.batch_id, 1), 1);

    // Update ONLY `px` (not `hp`) so the Residual payload is 2 + 4 + 1 + 12 = 19 bits (5 zero
    // trailing padding bits in the 3rd byte), allowing us to test BOTH InvalidPadding AND EOF!
    shadow
        .upsert(
            &schemas,
            e2,
            comp_id,
            CompletedTick(2),
            &pack_words([4.25, 5.0, 6.0], 90, 20),
            false,
        )
        .unwrap();
    let mut batch_buf = [0u8; 512];
    let sum = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer,
            &mut prio,
            &[
                PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 2000,
                    spawn_gen: 1,
                },
                PriorityCandidate {
                    entity: e2,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                },
            ],
            CompletedTick(2),
            512,
            &mut batch_buf,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(sum.record_count, 2);

    // 1. Corrupt Record 1 (missing-baseline Residual) by setting a non-zero trailing padding bit!
    let mut malformed = batch_buf[..sum.bytes_written].to_vec();
    let last_idx = malformed.len() - 1;
    malformed[last_idx] |= 0x80;

    let mut scratch = StateBatchDecodeScratch::with_capacity(9);
    let mut sink = TestDecodeSink::default();
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    let err =
        decode_state_batch_datagram(&schemas, &malformed, &mut budget, &mut scratch, &mut sink)
            .unwrap_err();
    assert_eq!(err, DecodeError::InvalidPadding);
    assert!(
        sink.applied.is_empty() && sink.missing.is_empty(),
        "malformed missing-baseline record must fail whole batch atomically with 0 sink mutations"
    );

    // 2. Truncate Record 1's payload length by 1 byte -> UnexpectedEof with 0 sink mutations!
    let mut truncated = batch_buf[..sum.bytes_written - 1].to_vec();
    // Record 1's payload_len is the last 2 bytes of its 47-byte prefix (3 bytes before original end -> 5 bytes before end).
    let rec1_len_off = sum.bytes_written - 3 - 2;
    let orig_len = u16::from_le_bytes([truncated[rec1_len_off], truncated[rec1_len_off + 1]]);
    truncated[rec1_len_off..rec1_len_off + 2].copy_from_slice(&(orig_len - 1).to_le_bytes());
    let mut budget2 = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_state_batch_datagram(&schemas, &truncated, &mut budget2, &mut scratch, &mut sink),
        Err(DecodeError::UnexpectedEof)
    );
    assert!(sink.applied.is_empty() && sink.missing.is_empty());

    // P2-6 Header & Budget gates:
    // 1. max_messages_per_packet = 0 must reject with BudgetExceeded.
    let mut zero_msg_budget = BudgetTracker::new(DecodeBudget {
        max_messages_per_packet: 0,
        ..DecodeBudget::default()
    });
    assert_eq!(
        decode_state_batch_datagram(
            &schemas,
            &batch_buf[..sum.bytes_written],
            &mut zero_msg_budget,
            &mut scratch,
            &mut sink,
        ),
        Err(DecodeError::BudgetExceeded)
    );

    // 2. batch_id == 0 rejected.
    let mut bad_bid = batch_buf[..sum.bytes_written].to_vec();
    bad_bid[2..6].copy_from_slice(&0u32.to_le_bytes());
    let mut b = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_state_batch_datagram(&schemas, &bad_bid, &mut b, &mut scratch, &mut sink),
        Err(DecodeError::ValueOutOfRange)
    );

    // 3. Full record carrying non-zero base_rev rejected.
    let mut bad_full_base = batch_buf[..sum.bytes_written].to_vec();
    // Record 0 starts at offset 14; base_rev is at prefix offset 28..36 -> byte 42..50.
    bad_full_base[42..50].copy_from_slice(&99u64.to_le_bytes());
    let mut b = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_state_batch_datagram(&schemas, &bad_full_base, &mut b, &mut scratch, &mut sink),
        Err(DecodeError::ValueOutOfRange)
    );

    // 4. Undefined view bits (0x80) and ViewMask::NONE (0x00) rejected.
    for bad_view in [0u8, 0x80u8] {
        let mut bv = batch_buf[..sum.bytes_written].to_vec();
        bv[14 + 44] = bad_view;
        let mut b = BudgetTracker::new(DecodeBudget::default());
        assert_eq!(
            decode_state_batch_datagram(&schemas, &bv, &mut b, &mut scratch, &mut sink),
            Err(DecodeError::ValueOutOfRange)
        );
    }
}

#[test]
fn audit_p1_schema_mismatch_same_poll_freeze_and_stationary_resync_retry() {
    let (schemas, comp_id) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem));

    // --- P1-4 Exact Trigger ---
    // Queue WRONG fingerprint, GOOD fingerprint, AND ClientInput in the SAME poll batch!
    let mut raw_cli = connector.connect_local_client(Vec::new());
    let mut s_evs = Vec::new();
    let mut raw_evs = Vec::new();
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    raw_cli.poll(t0, &mut raw_evs, PollBudget::default());

    let mut bad_ig = vec![WIRE_TAG_CLIENT_IN_GAME];
    bad_ig.extend_from_slice(&[0xEE; 32]);
    let mut good_ig = vec![WIRE_TAG_CLIENT_IN_GAME];
    good_ig.extend_from_slice(&schemas.fingerprint().0);
    let mut inp = vec![WIRE_TAG_CLIENT_INPUT];
    inp.extend_from_slice(&1u64.to_le_bytes());
    inp.extend_from_slice(&2u16.to_le_bytes());
    inp.extend_from_slice(&[0xAA, 0xBB]);

    raw_cli
        .try_send(
            raw_cli.session_id(),
            OutboundMessage::reliable_ordered(bad_ig),
        )
        .unwrap();
    raw_cli
        .try_send(
            raw_cli.session_id(),
            OutboundMessage::reliable_ordered(good_ig),
        )
        .unwrap();
    raw_cli
        .try_send(raw_cli.session_id(), OutboundMessage::fast_input(inp, None))
        .unwrap();

    s_evs.clear();
    server.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut s_evs,
    );
    assert!(
        s_evs
            .iter()
            .any(|e| matches!(e, ServerRoomEvent::SchemaMismatchRejected { .. }))
    );
    assert!(
        !s_evs
            .iter()
            .any(|e| matches!(e, ServerRoomEvent::PeerInGame { .. })),
        "rejected peer must NEVER promote to InGame in the same poll batch"
    );
    assert!(
        !s_evs
            .iter()
            .any(|e| matches!(e, ServerRoomEvent::ClientInputReceived { .. })),
        "rejected peer must NEVER deliver ClientInput in the same poll batch"
    );
    assert_eq!(server.in_game_peer_count(), 0);

    // --- P1-5 Exact Trigger ---
    // Stationary entity evicted on client; first Lane 0 BaselineMissing is DROPPED -> automatic
    // backoff retry must heal the stationary entity without any further shadow mutation!
    struct DropOnceBaselineDriver {
        inner: reelback_core::InMemoryClientDriver,
        dropped_first_bm: bool,
    }
    impl TransportDriver for DropOnceBaselineDriver {
        fn poll(
            &mut self,
            now: Timestamp,
            events: &mut Vec<TransportEvent>,
            budget: PollBudget,
        ) -> reelback_core::PollOutcome {
            self.inner.poll(now, events, budget)
        }
        fn try_send(
            &mut self,
            session: SessionId,
            message: OutboundMessage,
        ) -> Result<(), reelback_core::RejectedMessage> {
            // Silently drop ONLY the first Lane 0 BaselineMissing!
            if !self.dropped_first_bm
                && message.lane == Lane::UnreliableFast
                && message.payload.first() == Some(&WIRE_TAG_FAST_ACK)
                && matches!(
                    FastAckMessage::decode(&message.payload[1..]),
                    Ok(FastAckMessage::BaselineMissing { .. })
                )
            {
                self.dropped_first_bm = true;
                return Ok(());
            }
            self.inner.try_send(session, message)
        }
        fn capabilities(&self, session: SessionId) -> Option<reelback_core::TransportCapabilities> {
            self.inner.capabilities(session)
        }
        fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
            self.inner.payload_limits(session)
        }
        fn telemetry(&self, session: SessionId) -> Option<reelback_core::TransportTelemetry> {
            self.inner.telemetry(session)
        }
        fn flush(&mut self, now: Timestamp) {
            self.inner.flush(now);
        }
        fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
            self.inner.disconnect(session, reason);
        }
    }

    let mut client = ClientRoom::new(
        DropOnceBaselineDriver {
            inner: connector.connect_local_client(Vec::new()),
            dropped_first_bm: false,
        },
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut c_evs = Vec::new();
    let mut noop = NoopTelemetrySink;
    let e = entity(7, 0);
    server
        .upsert_component(
            e,
            comp_id,
            CompletedTick(1),
            &pack_words([5.0, 1.0, 0.0], 88, 12),
            true,
        )
        .unwrap();

    // Handshake + initial sync of stationary entity `e`.
    for step in 1..=5u64 {
        let now = Timestamp::from_millis(step * 16 + 100);
        server.poll(now, PollBudget::default(), &mut s_evs);
        client.poll(now, PollBudget::default(), &mut c_evs);
        if client.session_id().is_some() && client.stage() == PeerStage::Loading {
            client.signal_in_game().unwrap();
        }
        server
            .broadcast_tick(
                CompletedTick(step),
                now,
                |_, _, vis, cands| {
                    vis.push((e, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap();
    }
    // Drain final StateAck so Server has confirmed stationary `e` and has ZERO in-flight packets!
    let t_quiesce = Timestamp::from_millis(200);
    server.poll(t_quiesce, PollBudget::default(), &mut s_evs);
    client.poll(t_quiesce, PollBudget::default(), &mut c_evs);
    server.poll(t_quiesce, PollBudget::default(), &mut s_evs);
    assert_eq!(
        server
            .broadcast_tick(
                CompletedTick(5),
                t_quiesce,
                |_, _, vis, cands| {
                    vis.push((e, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap(),
        0,
        "stationary entity must be completely clean/quiescent before eviction"
    );
    assert_eq!(client.latest_component_words(e, comp_id).unwrap()[6], 88);

    // Evict local baseline on stationary `e` and request resync. First packet drops silently!
    assert!(client.evict_local_baseline(e, comp_id));
    assert!(client.request_baseline_resync(e, comp_id));

    let mut total_bm_sent = 0usize;
    for step in 6..=25u64 {
        let now = Timestamp::from_millis(step * 20 + 200);
        c_evs.clear();
        client.poll(now, PollBudget::default(), &mut c_evs);
        total_bm_sent += c_evs
            .iter()
            .filter(|ev| matches!(ev, ClientRoomEvent::BaselineMissingSent { .. }))
            .count();
        server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(step),
                now,
                |_, _, vis, cands| {
                    vis.push((e, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap();
    }
    assert!(
        total_bm_sent >= 2,
        "dropped BaselineMissing must automatically retry with backoff (saw {total_bm_sent})"
    );
    assert_eq!(
        client.latest_component_words(e, comp_id).unwrap()[6],
        88,
        "stationary entity must recover after first Lane 0 BaselineMissing drops"
    );

    // Bounded capacity check: 256 queued entries succeed, 257th returns `false` explicitly!
    for i in 1..=256u64 {
        assert!(client.request_baseline_resync(entity(1000 + i, 0), comp_id));
    }
    assert!(!client.request_baseline_resync(entity(2000, 0), comp_id));
}
