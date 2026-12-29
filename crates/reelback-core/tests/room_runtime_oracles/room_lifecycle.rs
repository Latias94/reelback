use super::*;
use std::collections::VecDeque;

use reelback_core::{
    BulkCapability, ClientTransport, ClientTransportEvent, InboundMessage, InputIngestOutcome,
    PeerInputBuffer, PeerInputBufferConfig, PollOutcome, RejectedMessage, ReliabilityOwner,
    SessionEntitySlot, TransportCapabilities, TransportTelemetry, UnreliableCapability,
    decode_compact_state_batch_datagram, drain_session_fenced_events,
    wire_tags::WIRE_TAG_APP_MESSAGE, wire_tags::WIRE_TAG_CLIENT_INPUT_BUNDLE,
    wire_tags::WIRE_TAG_CLOCK_PING, wire_tags::WIRE_TAG_CLOCK_PONG,
    wire_tags::WIRE_TAG_SERVER_IN_GAME_ACK, wire_tags::WIRE_TAG_STATE_BATCH_COMPACT,
};

fn test_caps(unreliable: UnreliableCapability) -> TransportCapabilities {
    TransportCapabilities {
        unreliable,
        bulk: BulkCapability::ReliableUnordered,
        reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
        encrypted: true,
        native_telemetry: false,
    }
}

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
    mux.mount(server);

    // 1. Bad token rejected cleanly with AuthRejected(403).
    let mut bad_client = connector.connect_local_client(b"wrong".to_vec());
    let mut bad_evs = Vec::new();
    assert!(connector.peer_id(bad_client.session_id()).is_none());
    let _ = mux.poll(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());
    let _ = bad_client.poll_client(Timestamp::ZERO, &mut bad_evs, PollBudget::default());
    assert!(matches!(
        bad_evs.as_slice(),
        [reelback_core::ClientTransportEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(crate::AuthRejectReason::Custom(403)),
        }]
    ));

    // 2. Two valid local clients connect via re-entrant AuthHook cleanly.
    let mut c1 = connector.connect_local_client(b"secret-host".to_vec());
    let mut c2 = connector.connect_local_client(b"secret-host".to_vec());
    let mut srv_evs = Vec::new();
    let _ = mux.poll(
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
    let _ = c1.poll_client(
        Timestamp::from_millis(1),
        &mut c1_evs,
        PollBudget::default(),
    );
    let _ = c2.poll_client(
        Timestamp::from_millis(1),
        &mut c2_evs,
        PollBudget::default(),
    );

    // 3. Round-robin fairness under max_events=1: busy c1 MUST NOT starve c2!
    c1.try_send(OutboundMessage::fast_input(vec![1], None), Timestamp::ZERO)
        .unwrap();
    c1.try_send(OutboundMessage::fast_input(vec![2], None), Timestamp::ZERO)
        .unwrap();
    c2.try_send(OutboundMessage::fast_input(vec![9], None), Timestamp::ZERO)
        .unwrap();
    let mut seen_payloads = Vec::new();
    for step in 0..3 {
        srv_evs.clear();
        let _ = mux.poll(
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
            Timestamp::ZERO,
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
        Timestamp::ZERO,
    )
    .unwrap();
    mux.disconnect(connected_sids[0], DisconnectReason::LocalClose(7));
    c1_evs.clear();
    let _ = c1.poll_client(
        Timestamp::from_millis(10),
        &mut c1_evs,
        PollBudget::default(),
    );
    assert_eq!(c1_evs.len(), 2);
    assert!(matches!(c1_evs[0], ClientTransportEvent::Message { .. }));
    assert!(matches!(
        c1_evs[1],
        ClientTransportEvent::Disconnected {
            reason: DisconnectReason::RemoteClose(7),
        }
    ));

    // Dropping mux/server must NOT produce a second Disconnected on already-closed c1,
    // AND must actually drop `ReentrantCheckingAuth` (only the server owns the hook).
    drop(mux);
    assert!(
        *auth_dropped.borrow(),
        "AuthHook holding InMemoryConnector must drop cleanly without Rc cycle"
    );
    c1_evs.clear();
    let _ = c1.poll_client(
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
    server.mount_driver(mem_srv);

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

    let _ = server.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut s_evs,
    );
    let _ = host_client.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut c_evs,
    );
    let _ = bad_schema_client.poll(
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
        Err(SendError::NotConnected.into())
    );
    assert_eq!(
        host_client.send_app_message(Lane::ReliableOrdered, b"too_early"),
        Err(SendError::NotConnected)
    );
    bad_schema_client.signal_in_game().unwrap();

    s_evs.clear();
    let _ = server.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut s_evs,
    );
    assert_eq!(server.in_game_peer_count(), 1);
    assert_eq!(server.peer_stage(host_srv_sid), Some(PeerStage::InGame));

    // Poll host_client to receive `WIRE_TAG_SERVER_IN_GAME_ACK` (freeing the 1-slot queue)
    // and transition `Entering -> InGame`.
    c_evs.clear();
    let _ = host_client.poll(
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
    let _ = bad_schema_client.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut bad_evs,
    );
    assert!(bad_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(crate::AuthRejectReason::SchemaMismatch)
        }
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
    let _ = host_client.poll(
        Timestamp::from_millis(30),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(host_client.is_entity_spawned(e1));

    // Tick 3: Server promotes e1 to Active and broadcasts batch_id=1 (Full) -> DO NOT let client
    // poll yet; first inject a WRONG-LANE StateAck(batch_id=1) on Lane::ReliableOrdered!
    let _ = server.poll(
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
        .try_send(
            OutboundMessage::reliable_ordered(wrong_lane),
            Timestamp::ZERO,
        )
        .unwrap();
    let _ = server.poll(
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
    let _ = host_client.poll(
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
    let _ = server.poll(
        Timestamp::from_millis(40),
        PollBudget::default(),
        &mut s_evs,
    );
    let _ = host_client.poll(
        Timestamp::from_millis(40),
        PollBudget::default(),
        &mut c_evs,
    );
    let _ = server.poll(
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
    let _ = host_client.poll(
        Timestamp::from_millis(50),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::BaselineMissingSent { entity, component }
        if *entity == e1 && *component == comp_id
    )));

    let _ = server.poll(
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
    let _ = host_client.poll(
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
    server.mount_driver(mem_srv);
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    let _ = server.poll(Timestamp::from_millis(1), PollBudget::default(), &mut s_evs);
    let _ = client.poll(Timestamp::from_millis(1), PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    let _ = server.poll(Timestamp::from_millis(2), PollBudget::default(), &mut s_evs);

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
        let _ = client.poll(
            Timestamp::from_millis(tick * 10 + 1),
            PollBudget::default(),
            &mut c_evs,
        );
        let _ = server.poll(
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
        let _ = client.poll(
            Timestamp::from_millis(tick * 10 + 1),
            PollBudget::default(),
            &mut c_evs,
        );
        let _ = server.poll(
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_sim,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: live,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 2, // `sixty[1]` was 2nd entity spawned -> spawn_gen = 2
                }],
                scoped: None,
                tick: CompletedTick(11),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut dgram_narrow,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_sim, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    let s_wide = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_sim,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: live,
                    component: comp_id,
                    view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                    base_relevance: 1000,
                    spawn_gen: 2,
                }],
                scoped: None,
                tick: CompletedTick(11),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut dgram_wide,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_sim, &mut prio)?;
            Ok(summary)
        })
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
            Timestamp::ZERO,
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(dgram_narrow[..s_narrow.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    c_evs.clear();
    let _ = client.poll(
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow_rev1,
                schemas: &schemas,
                peer: &peer_pred,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: live,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 2,
                }],
                scoped: None,
                tick: CompletedTick(10),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut dgram_pred,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_pred, &mut prio)?;
            Ok(summary)
        })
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow2,
                schemas: &schemas,
                peer: &peer2,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: live2,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 3,
                }],
                scoped: None,
                tick: CompletedTick(10),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut d1,
        )
        .and_then(|summary| {
            packer.commit(&mut peer2, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    assert_eq!(peer2.on_state_ack(s1.batch_id, 1), 1);
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d1[..s1.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    let _ = client.poll(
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow2,
                schemas: &schemas,
                peer: &peer2,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: live2,
                    component: comp_id,
                    view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                    base_relevance: 1000,
                    spawn_gen: 3,
                }],
                scoped: None,
                tick: CompletedTick(11),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut d_owner,
        )
        .and_then(|summary| {
            packer.commit(&mut peer2, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    let s_pred = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow2,
                schemas: &schemas,
                peer: &peer2,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: live2,
                    component: comp_id,
                    view: ViewMask::PUBLIC.union(ViewMask::PREDICTED),
                    base_relevance: 1000,
                    spawn_gen: 3,
                }],
                scoped: None,
                tick: CompletedTick(11),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut d_pred,
        )
        .and_then(|summary| {
            packer.commit(&mut peer2, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_owner[..s_owner.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_pred[..s_pred.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    let _ = client.poll(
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
            Timestamp::ZERO,
        )
        .unwrap();
    c_evs.clear();
    let _ = client.poll(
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_bad,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: live,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 999, // mismatched generation!
                }],
                scoped: None,
                tick: CompletedTick(12),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut d_wrong_gen,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_bad, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_wrong_gen[..s_wrong.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    c_evs.clear();
    let _ = client.poll(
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
    assert_ne!(WIRE_TAG_STATE_BATCH_COMPACT, WIRE_TAG_FAST_ACK);
}

#[test]
fn audit_p1_same_rev_narrow_full_lost_ack_post_evict_batch_watermark_and_zero_gen_reject() {
    let (schemas, comp_id) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.mount_driver(mem);
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut noop = NoopTelemetrySink;
    let t0 = Timestamp::from_millis(16);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);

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
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_sim,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e,
                    component: comp_id,
                    view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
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
            &mut buf_a,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_sim, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    let sum_b = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_sim,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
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
            &mut buf_b,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_sim, &mut prio)?;
            Ok(summary)
        })
        .unwrap();

    // Deliver A then B to Client; ACK ONLY A on peer_sim (simulating lost ACK for B).
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_a[..sum_a.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_b[..sum_b.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    let _ = client.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut c_evs,
    );
    assert_eq!(peer_sim.on_state_ack(sum_a.batch_id, 1), 1);

    let snapshots: Vec<_> = c_evs
        .iter()
        .filter_map(|ev| match ev {
            ClientRoomEvent::ComponentUpdated { rev, words, .. } => Some((*rev, words[7])),
            _ => None,
        })
        .collect();
    assert_eq!(snapshots, [(1, 77), (1, 0)]);
    // Server updates ONLY PUBLIC `px` (rev=2, ammo STILL 77) and encodes Full under PUBLIC|OWNER.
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
    let mut saw_full = false;
    let sum_res = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_sim,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e,
                    component: comp_id,
                    view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(3),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut buf_res,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_sim, &mut prio)?;
            saw_full = packer
                .prepared_telemetry()
                .iter()
                .any(|t| t.encoding == StateEncoding::Full);
            Ok(summary)
        })
        .unwrap();
    assert!(saw_full);
    // A second receiver has the same revision but only the narrow Full. It cannot
    // inherit ammo from a field it never received, even when the words are zero.
    let (mut second, mut narrow) = super::host_ergonomics_m5::rooms(schemas.clone(), 1200);
    second
        .broadcast_tick(
            CompletedTick(1),
            t0,
            |_, _, vis, _| vis.push((e, ViewMask::PUBLIC)),
            &mut noop,
        )
        .unwrap();
    let _ = narrow.poll(t0, PollBudget::default(), &mut vec![]);
    let sid = second.in_game_peers().next().unwrap().0;
    for packet in [
        &buf_b[..sum_b.bytes_written],
        &buf_res[..sum_res.bytes_written],
    ] {
        second
            .mux_mut()
            .try_send(
                sid,
                OutboundMessage::fast_snapshot(packet.to_vec(), None),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    let mut recovery = vec![];
    let _ = narrow.poll(
        Timestamp::from_millis(48),
        PollBudget::default(),
        &mut recovery,
    );
    assert!(
        !recovery
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::BaselineMissingSent { .. }))
    );
    assert_eq!(narrow.component_words_at_rev(e, comp_id, 2).unwrap()[7], 77);
    assert_eq!(narrow.component_words_at_rev(e, comp_id, 1).unwrap()[7], 0);
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_res[..sum_res.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    let _ = client.poll(
        Timestamp::from_millis(48),
        PollBudget::default(),
        &mut c_evs,
    );
    let words = client.latest_component_words(e, comp_id).unwrap();
    assert_eq!(
        words[7], 77,
        "narrow same-rev Full with lost ACK must NEVER zero OWNER field on subsequent Full"
    );

    // --- P1-2 Exact Trigger ---
    // Client has rev=2, batch=sum_res.batch_id (PUBLIC|OWNER). Evict baseline, then inject
    // delayed SAME-REV narrow Full with LOWER batch_id -> MUST be rejected!
    let mut peer_old = PeerReplicationState::new(PeerId(2));
    let mut buf_old = [0u8; 512];
    // sum_res.batch_id == 3; peer_old starts at batch_id == 1 (< 3), same rev=2, PUBLIC narrow!
    let sum_old = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_old,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(3),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut buf_old,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_old, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    assert!(sum_old.batch_id < sum_res.batch_id);
    assert!(client.evict_local_baseline(e, comp_id));
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_old[..sum_old.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    c_evs.clear();
    let _ = client.poll(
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_zero,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 0,
                }],
                scoped: None,
                tick: CompletedTick(4),
                mtu: 512,
                pack_budget_bytes: 512,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut buf_zero_gen,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_zero, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_zero_gen[..sum_zero.bytes_written].to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    c_evs.clear();
    let _ = client.poll(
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e2,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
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
            &mut tmp,
        )
        .and_then(|summary| {
            packer.commit(&mut peer, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    assert_eq!(peer.on_state_ack(s_e2_init.batch_id, 1), 1);

    // Update ONLY `px` (not `hp`) so the Residual payload is 1 + 4 + 1 + 12 = 18 bits (6 zero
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &prio,
                candidates: &[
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
            &mut batch_buf,
        )
        .and_then(|summary| {
            packer.commit(&mut peer, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    assert_eq!(sum.record_count, 2);

    // 1. Corrupt Record 1 (missing-baseline Residual) by setting a non-zero trailing padding bit!
    let mut malformed = batch_buf[..sum.bytes_written].to_vec();
    let last_idx = malformed.len() - 1;
    malformed[last_idx] |= 0x80;

    let mut scratch = StateBatchDecodeScratch::with_capacity(9);
    let mut sink = TestDecodeSink::default();
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    let err = decode_compact_state_batch_datagram(
        &schemas,
        &malformed,
        &mut budget,
        &mut scratch,
        |_| None,
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err, DecodeError::InvalidPadding);
    assert!(
        sink.applied.is_empty() && sink.missing.is_empty(),
        "malformed missing-baseline record must fail whole batch atomically with 0 sink mutations"
    );

    // 2. Truncate Record 1's payload length by 1 byte -> UnexpectedEof with 0 sink mutations!
    let mut truncated = batch_buf[..sum.bytes_written - 1].to_vec();
    // Canonical one-byte length precedes this three-byte payload.
    truncated[sum.bytes_written - 4] -= 1;
    let mut budget2 = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_compact_state_batch_datagram(
            &schemas,
            &truncated,
            &mut budget2,
            &mut scratch,
            |_| None,
            &mut sink
        ),
        Err(DecodeError::UnexpectedEof)
    );
    assert!(sink.applied.is_empty() && sink.missing.is_empty());

    // P2-6 Header & Budget gates:
    // 1. max_entities_per_packet = 0 must reject with BudgetExceeded.
    let mut zero_msg_budget = BudgetTracker::new(DecodeBudget {
        max_entities_per_packet: 0,
        ..DecodeBudget::default()
    });
    assert_eq!(
        decode_compact_state_batch_datagram(
            &schemas,
            &batch_buf[..sum.bytes_written],
            &mut zero_msg_budget,
            &mut scratch,
            |_| None,
            &mut sink
        ),
        Err(DecodeError::BudgetExceeded)
    );

    // 2. batch_id == 0 rejected.
    let mut bad_bid = batch_buf[..sum.bytes_written].to_vec();
    bad_bid[2..6].copy_from_slice(&0u32.to_le_bytes());
    let mut b = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_compact_state_batch_datagram(
            &schemas,
            &bad_bid,
            &mut b,
            &mut scratch,
            |_| None,
            &mut sink
        ),
        Err(DecodeError::ValueOutOfRange)
    );

    // 3. Full record carrying non-zero base_rev rejected.
    let mut bad_full_base = batch_buf[..sum.bytes_written].to_vec();
    // Flag a base revision and insert a zero base (diff == record_rev).
    bad_full_base[16] |= 0x40;
    bad_full_base.insert(39, bad_full_base[38]);
    let mut b = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_compact_state_batch_datagram(
            &schemas,
            &bad_full_base,
            &mut b,
            &mut scratch,
            |_| None,
            &mut sink
        ),
        Err(DecodeError::ValueOutOfRange)
    );

    // Empty view and noncanonical slot bits on an inline key are invalid.
    for offset in [14, 16] {
        let mut bv = batch_buf[..sum.bytes_written].to_vec();
        if offset == 14 {
            bv[14] = 1;
        } else {
            bv[16] &= 0xc3;
        }
        let mut b = BudgetTracker::new(DecodeBudget::default());
        assert_eq!(
            decode_compact_state_batch_datagram(
                &schemas,
                &bv,
                &mut b,
                &mut scratch,
                |_| None,
                &mut sink
            ),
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
    server.mount_driver(mem);

    // --- P1-4 Exact Trigger ---
    // Queue WRONG fingerprint, GOOD fingerprint, AND ClientInput in the SAME poll batch!
    let mut raw_cli = connector.connect_local_client(Vec::new());
    let mut s_evs = Vec::new();
    let mut raw_evs = Vec::new();
    let t0 = Timestamp::from_millis(16);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = raw_cli.poll_client(t0, &mut raw_evs, PollBudget::default());

    let mut bad_ig = vec![WIRE_TAG_CLIENT_IN_GAME];
    bad_ig.extend_from_slice(&[0xEE; 32]);
    let mut good_ig = vec![WIRE_TAG_CLIENT_IN_GAME];
    good_ig.extend_from_slice(&reelback_core::room::readiness_fingerprint(&schemas));
    let mut inp = vec![WIRE_TAG_CLIENT_INPUT_BUNDLE, 1];
    inp.extend_from_slice(&1u64.to_le_bytes());
    inp.extend_from_slice(&2u16.to_le_bytes());
    inp.extend_from_slice(&[0xAA, 0xBB]);

    raw_cli
        .try_send(OutboundMessage::reliable_ordered(bad_ig), Timestamp::ZERO)
        .unwrap();
    raw_cli
        .try_send(OutboundMessage::reliable_ordered(good_ig), Timestamp::ZERO)
        .unwrap();
    raw_cli
        .try_send(OutboundMessage::fast_input(inp, None), Timestamp::ZERO)
        .unwrap();

    s_evs.clear();
    let _ = server.poll(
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
    impl reelback_core::ClientTransport for DropOnceBaselineDriver {
        fn poll_client(
            &mut self,
            now: Timestamp,
            events: &mut Vec<reelback_core::ClientTransportEvent>,
            budget: PollBudget,
        ) -> reelback_core::PollOutcome {
            self.inner.poll_client(now, events, budget)
        }
        fn try_send(
            &mut self,
            message: OutboundMessage,
            now: Timestamp,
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
            self.inner.try_send(message, now)
        }
        fn capabilities(&self) -> Option<reelback_core::TransportCapabilities> {
            self.inner.capabilities()
        }
        fn payload_limits(&self) -> Option<PayloadLimits> {
            self.inner.payload_limits()
        }
        fn telemetry(&self, now: Timestamp) -> Option<reelback_core::TransportTelemetry> {
            self.inner.telemetry(now)
        }
        fn flush(&mut self, now: Timestamp) {
            self.inner.flush(now);
        }
        fn disconnect(&mut self, reason: DisconnectReason) {
            self.inner.disconnect(reason);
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
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
        if client.is_connected() && client.stage() == PeerStage::Loading {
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
    let _ = server.poll(t_quiesce, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t_quiesce, PollBudget::default(), &mut c_evs);
    let _ = server.poll(t_quiesce, PollBudget::default(), &mut s_evs);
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
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
        total_bm_sent += c_evs
            .iter()
            .filter(|ev| matches!(ev, ClientRoomEvent::BaselineMissingSent { .. }))
            .count();
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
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

#[test]
fn in_memory_server_driver_preserves_large_session_fairness_under_bytes_exhausted() {
    let mut srv =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = srv.connector();
    let mut ca = conn.connect_local_client(Vec::new());
    let mut cb = conn.connect_local_client(Vec::new());
    let mut cc = conn.connect_local_client(Vec::new());

    let mut evs = Vec::new();
    let now = Timestamp::from_millis(1);
    let _ = srv.poll(now, &mut evs, PollBudget::default());
    let mut tmp = Vec::new();
    let _ = ca.poll_client(now, &mut tmp, PollBudget::default());
    let _ = cb.poll_client(now, &mut tmp, PollBudget::default());
    let _ = cc.poll_client(now, &mut tmp, PollBudget::default());

    let server_sessions: Vec<SessionId> = evs
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .collect();
    assert_eq!(server_sessions.len(), 3);
    let srv_b = server_sessions[1];

    // Queue 10B on A, 60B on B, 10B on C; continuously refill A and C on every poll under
    // `max_bytes = 64`. B MUST NOT starve!
    ca.try_send(OutboundMessage::reliable_ordered(vec![1; 10]), now)
        .unwrap();
    cb.try_send(OutboundMessage::reliable_ordered(vec![2; 60]), now)
        .unwrap();
    cc.try_send(OutboundMessage::reliable_ordered(vec![3; 10]), now)
        .unwrap();

    evs.clear();
    let out1 = srv.poll(
        now,
        &mut evs,
        PollBudget {
            max_events: 16,
            max_bytes: 64,
        },
    );
    assert!(out1.has_pending_work);
    assert_eq!(out1.blocked_event_min_bytes, None);
    // Poll 1 drains A (10B) and C (10B), deferring B (60B) while saving B as the next cursor!
    assert_eq!(evs.len(), 2);

    // Refill A and C immediately before Poll 2!
    ca.try_send(OutboundMessage::reliable_ordered(vec![1; 10]), now)
        .unwrap();
    cc.try_send(OutboundMessage::reliable_ordered(vec![3; 10]), now)
        .unwrap();

    evs.clear();
    let _out2 = srv.poll(
        now,
        &mut evs,
        PollBudget {
            max_events: 16,
            max_bytes: 64,
        },
    );
    assert!(
        evs.iter()
            .any(|e| matches!(e, TransportEvent::Message(m) if m.session == srv_b && m.payload.len() == 60)),
        "session B (60B) must drain on poll 2 instead of starving behind A/C"
    );
}

#[test]
fn transport_mux_filters_blocked_event_min_bytes_against_fresh_budget() {
    let srv0 = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let srv1 = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let c0_conn = srv0.connector();
    let c1_conn = srv1.connector();
    let mut c0 = c0_conn.connect_local_client(Vec::new());
    let mut c1 = c1_conn.connect_local_client(Vec::new());

    let mut mux = TransportMux::new();
    mux.mount(srv0);
    mux.mount(srv1);
    let mut evs = Vec::new();
    let now = Timestamp::from_millis(1);
    let _ = mux.poll(now, &mut evs, PollBudget::default());
    let _ = c0.poll_client(now, &mut Vec::new(), PollBudget::default());
    let _ = c1.poll_client(now, &mut Vec::new(), PollBudget::default());

    // Driver 0 sends 40B, Driver 1 sends 50B. Under `max_bytes = 64`, 50B fits a fresh poll so
    // `blocked_event_min_bytes` MUST be `None` (not `Some(50)`).
    c0.try_send(OutboundMessage::reliable_ordered(vec![0xA; 40]), now)
        .unwrap();
    c1.try_send(OutboundMessage::reliable_ordered(vec![0xB; 50]), now)
        .unwrap();

    evs.clear();
    let out1 = mux.poll(
        now,
        &mut evs,
        PollBudget {
            max_events: 16,
            max_bytes: 64,
        },
    );
    assert_eq!(evs.len(), 1);
    assert!(out1.has_pending_work);
    assert_eq!(out1.blocked_event_min_bytes, None);

    // Drain the 50B message, then queue a truly oversized 100B message (> 64B) -> MUST report Some(100)!
    evs.clear();
    let _ = mux.poll(now, &mut evs, PollBudget::default());
    assert_eq!(evs.len(), 1);
    c1.try_send(OutboundMessage::reliable_ordered(vec![0xC; 100]), now)
        .unwrap();
    evs.clear();
    let out2 = mux.poll(
        now,
        &mut evs,
        PollBudget {
            max_events: 16,
            max_bytes: 64,
        },
    );
    assert!(evs.is_empty());
    assert_eq!(out2.blocked_event_min_bytes, Some(100));
}

struct ScriptedRoomDriver {
    inbound: VecDeque<TransportEvent>,
    staged_outbound: Vec<(SessionId, OutboundMessage)>,
    flushed_outbound: Vec<(SessionId, OutboundMessage)>,
    disconnected: Vec<(SessionId, DisconnectReason)>,
    caps: TransportCapabilities,
    limits: PayloadLimits,
    fail_reliable_with: Option<SendError>,
    fail_fast_with: Option<SendError>,
    fast_limit: Option<usize>,
}

impl Default for ScriptedRoomDriver {
    fn default() -> Self {
        Self {
            inbound: VecDeque::new(),
            staged_outbound: Vec::new(),
            flushed_outbound: Vec::new(),
            disconnected: Vec::new(),
            caps: test_caps(UnreliableCapability::Datagram),
            limits: PayloadLimits::default(),
            fail_reliable_with: None,
            fail_fast_with: None,
            fast_limit: None,
        }
    }
}

impl TransportDriver for ScriptedRoomDriver {
    fn poll(
        &mut self,
        _now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        drain_session_fenced_events(
            &mut self.inbound,
            budget,
            TransportEvent::session_id,
            TransportEvent::budget_bytes,
            |ev| events.push(ev),
        )
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        _now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if message.lane == Lane::ReliableOrdered
            && let Some(err) = self.fail_reliable_with
        {
            return Err(RejectedMessage {
                message,
                error: err,
            });
        }
        if message.lane.is_unreliable()
            && self
                .fast_limit
                .is_some_and(|limit| self.staged_outbound.len() >= limit)
        {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        if message.lane.is_unreliable()
            && let Some(err) = self.fail_fast_with
        {
            return Err(RejectedMessage {
                message,
                error: err,
            });
        }
        self.staged_outbound.push((session, message));
        Ok(())
    }

    fn capabilities(&self, _session: SessionId) -> Option<TransportCapabilities> {
        Some(self.caps)
    }

    fn payload_limits(&self, _session: SessionId) -> Option<PayloadLimits> {
        Some(self.limits)
    }

    fn telemetry(&self, _session: SessionId, _now: Timestamp) -> Option<TransportTelemetry> {
        None
    }

    fn flush(&mut self, _now: Timestamp) {
        self.flushed_outbound.append(&mut self.staged_outbound);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.disconnected.push((session, reason));
    }
}

impl reelback_core::ClientTransport for ScriptedRoomDriver {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<reelback_core::ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let mut batch = Vec::new();
        let outcome = TransportDriver::poll(self, now, &mut batch, budget);
        events.extend(
            batch
                .into_iter()
                .map(reelback_core::ClientTransportEvent::from),
        );
        outcome
    }
    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        TransportDriver::try_send(self, SessionId::new(1, 1), message, now)
    }
    fn capabilities(&self) -> Option<TransportCapabilities> {
        TransportDriver::capabilities(self, SessionId::new(1, 1))
    }
    fn payload_limits(&self) -> Option<PayloadLimits> {
        TransportDriver::payload_limits(self, SessionId::new(1, 1))
    }
    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        TransportDriver::telemetry(self, SessionId::new(1, 1), now)
    }
    fn flush(&mut self, now: Timestamp) {
        TransportDriver::flush(self, now);
    }
    fn disconnect(&mut self, reason: DisconnectReason) {
        TransportDriver::disconnect(self, SessionId::new(1, 1), reason);
    }
}

#[test]
fn server_room_poll_flushes_ack_rejects_server_peer_id_and_fails_closed_on_fatal_ack() {
    let (schemas, _) = make_schema_table();
    let fp = reelback_core::room::readiness_fingerprint(&schemas);

    // 1. Flush-gated driver: `ServerRoom::poll` alone MUST flush `WIRE_TAG_SERVER_IN_GAME_ACK`
    //    and `WIRE_TAG_CLOCK_PONG` without needing `broadcast_tick`, AND reject `PeerId::SERVER`.
    let s1 = SessionId::new(1, 1);
    let s_bad = SessionId::new(2, 1);
    let mut in_game_msg = vec![WIRE_TAG_CLIENT_IN_GAME];
    in_game_msg.extend_from_slice(&fp);
    let mut ping_msg = vec![WIRE_TAG_CLOCK_PING];
    ping_msg.extend_from_slice(&1234u64.to_le_bytes());

    let shared_flushed = Rc::new(RefCell::new(Vec::<(SessionId, OutboundMessage)>::new()));
    let shared_disc = Rc::new(RefCell::new(Vec::<(SessionId, DisconnectReason)>::new()));

    struct SharedFlushDriver {
        inner: ScriptedRoomDriver,
        flushed: Rc<RefCell<Vec<(SessionId, OutboundMessage)>>>,
        disc: Rc<RefCell<Vec<(SessionId, DisconnectReason)>>>,
    }
    impl TransportDriver for SharedFlushDriver {
        fn poll(
            &mut self,
            now: Timestamp,
            events: &mut Vec<TransportEvent>,
            budget: PollBudget,
        ) -> PollOutcome {
            self.inner.poll(now, events, budget)
        }
        fn try_send(
            &mut self,
            session: SessionId,
            message: OutboundMessage,
            now: Timestamp,
        ) -> Result<(), RejectedMessage> {
            TransportDriver::try_send(&mut self.inner, session, message, now)
        }
        fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
            TransportDriver::capabilities(&self.inner, session)
        }
        fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
            TransportDriver::payload_limits(&self.inner, session)
        }
        fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
            TransportDriver::telemetry(&self.inner, session, now)
        }
        fn flush(&mut self, now: Timestamp) {
            TransportDriver::flush(&mut self.inner, now);
            self.flushed
                .borrow_mut()
                .append(&mut self.inner.flushed_outbound);
        }
        fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
            TransportDriver::disconnect(&mut self.inner, session, reason);
            self.disc.borrow_mut().push((session, reason));
        }
    }

    let mut drv = ScriptedRoomDriver::default();
    drv.inbound.push_back(TransportEvent::Connected {
        session: s_bad,
        peer_id: Some(PeerId::SERVER),
        capabilities: test_caps(UnreliableCapability::Datagram),
        limits: PayloadLimits::default(),
    });
    drv.inbound.push_back(TransportEvent::Connected {
        session: s1,
        peer_id: Some(PeerId(7)),
        capabilities: test_caps(UnreliableCapability::Datagram),
        limits: PayloadLimits::default(),
    });
    drv.inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: s1,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp::from_millis(10),
            payload: in_game_msg.clone().into(),
        }));
    drv.inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: s1,
            lane: Lane::UnreliableFast,
            received_at: Timestamp::from_millis(10),
            payload: ping_msg.into(),
        }));

    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.mount_driver(SharedFlushDriver {
        inner: drv,
        flushed: Rc::clone(&shared_flushed),
        disc: Rc::clone(&shared_disc),
    });
    let mut s_evs = Vec::new();
    let _ = server.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut s_evs,
    );

    // Reserved PeerId::SERVER rejected with AuthRejected(403).
    assert_eq!(
        shared_disc.borrow().as_slice(),
        &[(
            s_bad,
            DisconnectReason::AuthRejected(crate::AuthRejectReason::Custom(403))
        )]
    );
    // Peer 7 promoted to InGame AND both ACK + PONG were flushed directly by `ServerRoom::poll()`!
    assert_eq!(server.in_game_peer_count(), 1);
    assert!(
        shared_flushed
            .borrow()
            .iter()
            .any(|(_, m)| m.lane == Lane::ReliableOrdered
                && m.payload
                    == [
                        WIRE_TAG_SERVER_IN_GAME_ACK,
                        crate::ROOM_PROTOCOL_VERSION,
                        2,
                        32
                    ])
    );
    assert!(
        shared_flushed
            .borrow()
            .iter()
            .any(|(_, m)| m.lane == Lane::UnreliableFast
                && m.payload.first() == Some(&WIRE_TAG_CLOCK_PONG))
    );

    // 2. Fatal non-WouldBlock ACK failure: server MUST fail closed and NEVER promote to InGame!
    let fatal_disc = Rc::new(RefCell::new(Vec::<(SessionId, DisconnectReason)>::new()));
    let mut fatal_drv = ScriptedRoomDriver {
        fail_reliable_with: Some(SendError::TooLarge {
            actual: 1,
            maximum: 0,
        }),
        ..ScriptedRoomDriver::default()
    };
    fatal_drv.inbound.push_back(TransportEvent::Connected {
        session: s1,
        peer_id: Some(PeerId(9)),
        capabilities: test_caps(UnreliableCapability::Datagram),
        limits: PayloadLimits::default(),
    });
    fatal_drv
        .inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: s1,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp::from_millis(20),
            payload: in_game_msg.into(),
        }));
    let mut fatal_server = ServerRoom::new(schemas, ServerRoomConfig::default());
    fatal_server.mount_driver(SharedFlushDriver {
        inner: fatal_drv,
        flushed: Rc::new(RefCell::new(Vec::new())),
        disc: Rc::clone(&fatal_disc),
    });
    s_evs.clear();
    let _ = fatal_server.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut s_evs,
    );
    assert_eq!(fatal_server.in_game_peer_count(), 0);
    assert!(
        !s_evs
            .iter()
            .any(|e| matches!(e, ServerRoomEvent::PeerInGame { .. })),
        "fatal ACK error must never emit PeerInGame"
    );
    assert_eq!(
        fatal_disc.borrow().as_slice(),
        &[(
            s1,
            DisconnectReason::TransportFault(crate::TransportFaultKind::ControlEgressOverflow)
        )]
    );
}

#[test]
fn client_room_hardens_early_bulk_app_msg_unsolicited_ack_mtu_pause_and_scope_ack_overflow() {
    let (schemas, comp_id) = make_schema_table();
    let sid = SessionId::new(1, 1);
    let mut drv = ScriptedRoomDriver {
        caps: test_caps(UnreliableCapability::Datagram),
        limits: PayloadLimits::default(),
        ..ScriptedRoomDriver::default()
    };
    drv.inbound.push_back(TransportEvent::Connected {
        session: sid,
        peer_id: None,
        capabilities: drv.caps,
        limits: drv.limits,
    });
    // Unsolicited `WIRE_TAG_SERVER_IN_GAME_ACK` while still in `Loading` MUST be ignored!
    drv.inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: sid,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp::from_millis(1),
            payload: vec![
                WIRE_TAG_SERVER_IN_GAME_ACK,
                crate::ROOM_PROTOCOL_VERSION,
                2,
                32,
            ]
            .into(),
        }));

    let mut client = ClientRoom::new(drv, schemas, ClientRoomConfig::default());
    let mut c_evs = Vec::new();
    let _ = client.poll(Timestamp::from_millis(1), PollBudget::default(), &mut c_evs);
    assert_eq!(client.stage(), PeerStage::Loading);
    assert!(
        !c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::InGameConfirmed))
    );

    // Enter `Entering`, receive a `Lane::ReliableBulk` hot-join `AppMessage` BEFORE `InGameAck`.
    client.signal_in_game().unwrap();
    assert_eq!(client.stage(), PeerStage::Entering);
    let mut bulk_app = vec![WIRE_TAG_APP_MESSAGE];
    bulk_app.extend_from_slice(b"hot-join-checkpoint");
    client
        .driver_mut()
        .inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: sid,
            lane: Lane::ReliableBulk,
            received_at: Timestamp::from_millis(2),
            payload: bulk_app.into(),
        }));
    c_evs.clear();
    let _ = client.poll(Timestamp::from_millis(2), PollBudget::default(), &mut c_evs);
    assert_eq!(client.stage(), PeerStage::Entering);
    assert!(
        c_evs.is_empty(),
        "early ReliableBulk AppMessage must buffer during Entering instead of emitting early"
    );

    // Now `WIRE_TAG_SERVER_IN_GAME_ACK` arrives -> emits `InGameConfirmed` FIRST, then buffered checkpoint!
    client
        .driver_mut()
        .inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: sid,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp::from_millis(3),
            payload: vec![
                WIRE_TAG_SERVER_IN_GAME_ACK,
                crate::ROOM_PROTOCOL_VERSION,
                2,
                32,
            ]
            .into(),
        }));
    c_evs.clear();
    let _ = client.poll(Timestamp::from_millis(3), PollBudget::default(), &mut c_evs);
    assert_eq!(client.stage(), PeerStage::InGame);
    assert_eq!(c_evs.len(), 2);
    assert!(matches!(c_evs[0], ClientRoomEvent::InGameConfirmed));
    assert!(matches!(
        &c_evs[1],
        ClientRoomEvent::AppMessageReceived {
            lane: Lane::ReliableBulk,
            payload,
        } if payload == b"hot-join-checkpoint"
    ));

    // Capabilities refresh on `PayloadLimitsChanged` + `BaselineMissing` pauses on `UnsupportedLane`!
    client.driver_mut().caps.unreliable = UnreliableCapability::Unsupported;
    client.driver_mut().fail_fast_with = Some(SendError::UnsupportedLane);
    let zero_mtu = PayloadLimits {
        max_unreliable_payload: 0,
        revision: 2,
        ..PayloadLimits::default()
    };
    client.driver_mut().limits = zero_mtu;
    client
        .driver_mut()
        .inbound
        .push_back(TransportEvent::PayloadLimitsChanged {
            session: sid,
            limits: zero_mtu,
        });
    assert!(client.request_baseline_resync(entity(55, 0), comp_id));
    c_evs.clear();
    let paused_out = client.poll(Timestamp::from_millis(4), PollBudget::default(), &mut c_evs);
    assert_eq!(
        client.capabilities().unwrap().unreliable,
        UnreliableCapability::Unsupported
    );
    assert!(!paused_out.has_pending_work);
    assert_eq!(paused_out.next_wakeup, None);

    // Recover MTU > 0 -> capabilities refresh back to Datagram AND BaselineMissing resumes!
    client.driver_mut().caps.unreliable = UnreliableCapability::Datagram;
    client.driver_mut().fail_fast_with = None;
    let recovered_mtu = PayloadLimits {
        max_unreliable_payload: 1150,
        revision: 3,
        ..PayloadLimits::default()
    };
    client.driver_mut().limits = recovered_mtu;
    client
        .driver_mut()
        .inbound
        .push_back(TransportEvent::PayloadLimitsChanged {
            session: sid,
            limits: recovered_mtu,
        });
    c_evs.clear();
    let resumed_out = client.poll(Timestamp::from_millis(5), PollBudget::default(), &mut c_evs);
    assert_eq!(
        client.capabilities().unwrap().unreliable,
        UnreliableCapability::Datagram
    );
    assert!(
        c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::BaselineMissingSent { .. })),
        "paused BaselineMissing must resume once MTU recovers"
    );
    assert!(resumed_out.next_wakeup.is_some());

    // ScopeAck overflow check BEFORE mutating `spawned` + immediate disconnect freeze within same poll!
    let mut batch = Vec::new();
    let mut make_spawn_batch = |start: u64, count: u64| {
        batch.clear();
        batch.push(WIRE_TAG_SCOPE_LIFECYCLE);
        batch.extend_from_slice(&(count as u16).to_le_bytes());
        for i in start..(start + count) {
            batch.push(0); // Spawn kind
            batch.extend_from_slice(&i.to_le_bytes()); // network_id
            batch.extend_from_slice(&0u32.to_le_bytes()); // incarnation
            batch.extend_from_slice(&1u64.to_le_bytes()); // spawn_gen
            batch.extend([0; 12]);
            batch.push(ViewMask::PUBLIC.bits());
            batch.extend_from_slice(&[0, 0, 0, 0]); // no compact slot
        }
        batch.clone()
    };
    // A previously acknowledged entity has no slot in the saturated scope queue.
    client
        .driver_mut()
        .inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: sid,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp::from_millis(9),
            payload: make_spawn_batch(5000, 1).into(),
        }));
    let _ = client.poll(
        Timestamp::from_millis(9),
        PollBudget::default(),
        &mut vec![],
    );
    client.driver_mut().fail_reliable_with = Some(SendError::WouldBlock);
    // Queue 4096 distinct spawns (16 * 256) to hit `MAX_PENDING_SCOPE_ACKS` exactly.
    for chunk_idx in 0..16u64 {
        let p = make_spawn_batch(1 + chunk_idx * 256, 256);
        client
            .driver_mut()
            .inbound
            .push_back(TransportEvent::Message(InboundMessage {
                session: sid,
                lane: Lane::ReliableOrdered,
                received_at: Timestamp::from_millis(10),
                payload: p.into(),
            }));
    }
    for (epoch, kind, rev) in [(1u32, 3, 0u64), (2, 2, 2)] {
        let mut edit = vec![crate::wire_tags::WIRE_TAG_COMPONENT_EDIT];
        edit.extend(0u32.to_le_bytes());
        edit.extend(rev.to_le_bytes());
        edit.extend([WIRE_TAG_SCOPE_LIFECYCLE, 1, 0, kind]);
        edit.extend(5000u64.to_le_bytes());
        edit.extend(0u32.to_le_bytes());
        edit.extend(1u64.to_le_bytes());
        edit.extend(10u64.to_le_bytes());
        edit.extend(epoch.to_le_bytes());
        edit.extend(comp_id.0.to_le_bytes());
        if kind == 2 {
            edit.push(ViewMask::PUBLIC.bits());
        }
        client
            .driver_mut()
            .inbound
            .push_back(TransportEvent::Message(InboundMessage {
                session: sid,
                lane: Lane::ReliableOrdered,
                received_at: Timestamp::from_millis(10),
                payload: edit.into(),
            }));
    }
    // 4097th spawn followed immediately by an AppMessage in the SAME poll batch!
    let overflow_spawn = make_spawn_batch(4097, 1);
    client
        .driver_mut()
        .inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: sid,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp::from_millis(10),
            payload: overflow_spawn.into(),
        }));
    let mut trailing_app = vec![WIRE_TAG_APP_MESSAGE];
    trailing_app.extend_from_slice(b"must-be-frozen");
    client
        .driver_mut()
        .inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: sid,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp::from_millis(10),
            payload: trailing_app.into(),
        }));

    c_evs.clear();
    let _ = client.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut c_evs,
    );
    assert_eq!(client.spawned_entity_count(), 4097);
    assert!(
        c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::ComponentRemoved { .. }))
    );
    assert!(
        c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::ComponentInserted { .. }))
    );
    assert!(
        !client.is_entity_spawned(entity(4097, 0)),
        "4097th entity must NOT be mutated into `spawned` on ScopeAck overflow"
    );
    assert!(
        !c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::AppMessageReceived { .. })),
        "remaining messages in the same poll batch must be frozen after fail-closed disconnect"
    );
    assert_eq!(
        client.driver().disconnected.as_slice(),
        &[(
            sid,
            DisconnectReason::TransportFault(crate::TransportFaultKind::ControlEgressOverflow)
        )]
    );
}

#[test]
fn compact_session_entity_slot_achieves_high_density_and_rejects_stale_gen_and_bad_varints() {
    let (schemas, comp_id) = make_schema_table();
    let mut shadow = ShadowTable::new();
    let mut scoped = ScopedEntities::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();

    // Register 64 active entities -> inline keys take 20 additional bytes per record, while compact
    // `SessionEntitySlot` (`0x54`) MUST pack ALL 64 entities in ONE single 1200B MTU datagram!
    let mut cands = Vec::new();
    for i in 1..=64u64 {
        let e = entity(i, 0);
        let gen_id = scoped.on_enter_or_update(e, ViewMask::PUBLIC);
        assert!(scoped.confirm_spawn_acked(e, gen_id));
        shadow
            .upsert(
                &schemas,
                e,
                comp_id,
                CompletedTick(1),
                &pack_words([i as f64 * 0.25, 1.0, 0.0], 100, 10),
                false,
            )
            .unwrap();
        cands.push(PriorityCandidate {
            entity: e,
            component: comp_id,
            view: ViewMask::PUBLIC,
            base_relevance: 1000,
            spawn_gen: gen_id,
        });
    }

    let mut full_buf = [0u8; 1200];
    let full_sum = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &cands,
                scoped: None,
                tick: CompletedTick(1),
                mtu: 1200,
                pack_budget_bytes: 1200,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut full_buf,
        )
        .unwrap();
    packer.discard();

    let mut compact_buf = [0u8; 1200];
    let stale = PriorityCandidate {
        spawn_gen: cands[0].spawn_gen + 1,
        ..cands[0]
    };
    let rejected = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &[stale],
                scoped: Some(&scoped),
                tick: CompletedTick(1),
                mtu: 1200,
                pack_budget_bytes: 1200,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut compact_buf,
        )
        .unwrap();
    assert_eq!(rejected.record_count, 0);
    let compact_sum = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &cands,
                scoped: Some(&scoped),
                tick: CompletedTick(1),
                mtu: 1200,
                pack_budget_bytes: 1200,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut compact_buf,
        )
        .unwrap();
    assert_eq!(compact_buf[0], WIRE_TAG_STATE_BATCH_COMPACT);
    assert_eq!(
        compact_sum.record_count, 64,
        "all 64 full entities must pack in ONE compact 1200B datagram"
    );
    assert!(
        compact_sum.record_count >= full_sum.record_count * 2,
        "compact ({}) must pack at least twice the records of inline entity keys ({})",
        compact_sum.record_count,
        full_sum.record_count
    );
    let b1 = packer.commit(&mut peer, &mut priority).unwrap();
    assert_eq!(peer.on_state_ack(b1, u64::MAX), 64);

    // Steady-state residual delta: move all 64 entities slightly -> fits ALL 64 in < 900 bytes!
    for i in 1..=64u64 {
        let e = entity(i, 0);
        shadow
            .upsert(
                &schemas,
                e,
                comp_id,
                CompletedTick(2),
                &pack_words([i as f64 * 0.25 + 0.05, 1.0, 0.0], 100, 10),
                false,
            )
            .unwrap();
    }
    let delta_sum = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &cands,
                scoped: Some(&scoped),
                tick: CompletedTick(2),
                mtu: 1200,
                pack_budget_bytes: 1200,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut compact_buf,
        )
        .unwrap();
    assert_eq!(delta_sum.record_count, 64);
    assert!(
        delta_sum.bytes_written < 900,
        "64 residual deltas should pack well below 900B (got {}B)",
        delta_sum.bytes_written
    );
    let compact_packet = compact_buf[..delta_sum.bytes_written].to_vec();

    // Despawn + ACK entity 1 -> slot 0 returns with bumped 4-bit generation!
    let e1 = entity(1, 0);
    let old_slot = scoped.slot_for(e1).unwrap();
    let dgen = scoped.on_exit(e1).unwrap();
    assert!(scoped.confirm_despawn_acked(e1, dgen));
    assert!(scoped.slot_for(e1).is_none());
    let g2 = scoped.on_enter_or_update(e1, ViewMask::PUBLIC);
    assert!(scoped.confirm_spawn_acked(e1, g2));
    let new_slot = scoped.slot_for(e1).unwrap();
    assert_ne!(
        old_slot, new_slot,
        "re-entered entity must receive bumped generation or fresh slot"
    );

    // Wire-gate check: reserved bit 23 set in compact hdr24 MUST fail whole-batch atomically!
    struct CountingSink {
        seen: usize,
    }
    impl StateBatchSink for CountingSink {
        fn load_baseline(
            &mut self,
            e: EntityKey,
            _: ComponentId,
            _: u64,
            words: &mut Vec<u32>,
        ) -> bool {
            words.extend(pack_words(
                [e.network_id.get() as f64 * 0.25, 1., 0.],
                100,
                10,
            ));
            true
        }
        fn on_record(&mut self, _: reelback_core::DecodedRecord<'_>) -> RecordApplyOutcome {
            self.seen += 1;
            RecordApplyOutcome::Applied
        }
    }
    let mut bad_reserved = compact_packet.clone();
    bad_reserved[14] = 1;
    bad_reserved[14 + 2] |= 0x80; // bit 23 in first record's hdr24
    let mut scratch = StateBatchDecodeScratch::with_capacity(16);
    let mut sink = CountingSink { seen: 0 };
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_compact_state_batch_datagram(
            &schemas,
            &bad_reserved,
            &mut budget,
            &mut scratch,
            |_| Some((e1, g2)),
            &mut sink,
        ),
        Err(DecodeError::ValueOutOfRange)
    );
    assert_eq!(sink.seen, 0);

    // Stale slot (`resolve_slot` returns None for `old_slot`, Some for siblings) skips ONLY the
    // stale slot while applying all 63 live siblings cleanly!
    let mut live_sink = CountingSink { seen: 0 };
    let mut budget2 = BudgetTracker::new(DecodeBudget::default());
    let (_hdr, mask) = decode_compact_state_batch_datagram(
        &schemas,
        &compact_packet,
        &mut budget2,
        &mut scratch,
        |slot| {
            if slot == old_slot {
                None
            } else {
                Some((entity(u64::from(slot.slot()) + 1, 0), 1))
            }
        },
        &mut live_sink,
    )
    .unwrap();
    assert_eq!(live_sink.seen, 63);
    assert_eq!(mask.count_ones(), 63);

    // Non-canonical overlong varint in `schema_idx` MUST return `NonCanonicalVarint`!
    let mut bad_varint = vec![WIRE_TAG_STATE_BATCH_COMPACT, 1];
    bad_varint.extend_from_slice(&1u32.to_le_bytes()); // batch_id = 1
    bad_varint.extend_from_slice(&1u64.to_le_bytes()); // tick = 1
    let hdr24 = SessionEntitySlot::new(0, 0).unwrap().to_u32_18()
        | (u32::from(ViewMask::PUBLIC.bits()) << 18);
    bad_varint.extend_from_slice(&hdr24.to_le_bytes()[..3]);
    bad_varint.extend_from_slice(&[0x80, 0x00]); // non-canonical overlong 0!
    let mut budget3 = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_compact_state_batch_datagram(
            &schemas,
            &bad_varint,
            &mut budget3,
            &mut scratch,
            |_| Some((e1, g2)),
            &mut sink,
        ),
        Err(DecodeError::NonCanonicalVarint)
    );
}

#[test]
fn mode_b_redundant_input_bundle_recovers_dropped_frames_dedups_and_drives_clock_dilation() {
    // 1. Unit verification of `PeerInputBuffer` arrival-lead sign & deduplication.
    let mut buf = PeerInputBuffer::new(PeerInputBufferConfig {
        target_buffer_ticks: 2,
        ..PeerInputBufferConfig::default()
    });
    // Input tick 10 arrives while server is at sim_tick 10 (lead = 0 < target 2 -> error = +2000 -> speed up!)
    assert_eq!(
        buf.ingest(CompletedTick(10), b"a", CompletedTick(10), true),
        InputIngestOutcome::Accepted
    );
    assert_eq!(buf.clock_error_milli(), 2000);
    // Duplicate resend MUST be suppressed cleanly.
    assert_eq!(
        buf.ingest(CompletedTick(10), b"a", CompletedTick(10), false),
        InputIngestOutcome::Duplicate
    );
    assert_eq!(buf.total_duplicates(), 1);
    assert_eq!(
        buf.take_for_tick(CompletedTick(10)).as_deref(),
        Some(b"a".as_slice())
    );
    assert_eq!(
        buf.ingest(CompletedTick(9), b"old", CompletedTick(10), true),
        InputIngestOutcome::Duplicate
    );

    // 2. End-to-end `ClientRoom` <-> `ServerRoom` redundant bundle recovery under dropped packets!
    let (schemas, _) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.mount_driver(mem);
    let mut client = ClientRoom::new(
        conn.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig {
            desired_input_redundancy: 4,
            ..ClientRoomConfig::default()
        },
    );
    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let t0 = Timestamp::from_millis(10);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);
    assert_eq!(client.stage(), PeerStage::InGame);
    let (srv_sid, _) = server.in_game_peers().next().unwrap();

    // Send ticks 1..=4 without polling server in between -> packets for 2,3,4 are bundles!
    // Server polls once, receives all 4 ticks deduplicated ONCE each in chronological order, and
    // replies with `WIRE_TAG_SERVER_INPUT_ACK` trimming `client.pending_input_count()` to 0!
    server.set_simulation_tick(CompletedTick(4));
    client.send_input(CompletedTick(1), b"i1").unwrap();
    client.send_input(CompletedTick(2), b"i2").unwrap();
    client.send_input(CompletedTick(3), b"i3").unwrap();
    client.send_input(CompletedTick(4), b"i4").unwrap();
    assert_eq!(client.pending_input_count(), 4);

    s_evs.clear();
    let _ = server.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut s_evs,
    );
    let rx_ticks: Vec<u64> = s_evs
        .iter()
        .filter_map(|e| match e {
            ServerRoomEvent::ClientInputReceived { tick, .. } => Some(tick.get()),
            _ => None,
        })
        .collect();
    assert_eq!(
        rx_ticks,
        vec![1, 2, 3, 4],
        "redundant input bundles must emit each tick ONCE in chronological order"
    );
    assert_eq!(
        server.take_peer_input(srv_sid, CompletedTick(3)).as_deref(),
        Some(b"i3".as_slice())
    );

    // Client receives Lane 0 `WIRE_TAG_SERVER_INPUT_ACK`: trims redundancy ring & receives clock error!
    c_evs.clear();
    let _ = client.poll(
        Timestamp::from_millis(25),
        PollBudget::default(),
        &mut c_evs,
    );
    assert_eq!(
        client.pending_input_count(),
        0,
        "Server InputAck must trim acknowledged ticks from client redundancy ring"
    );
    assert!(
        client.last_clock_error_milli().is_some_and(|err| err > 0),
        "arriving at lead 0 vs target 2 must report positive clock_error_milli to speed up client"
    );
    // A single ACK cannot count as a streak during a 300-tick stall.
    let last = client.last_clock_error_milli();
    for _ in 0..300 {
        assert_eq!(client.update_clock_dilation(4, 16_667), 1000);
    }
    assert_eq!(client.last_clock_error_milli(), last);
    for tick in 5..=9 {
        server.set_simulation_tick(CompletedTick(tick));
        client.send_input(CompletedTick(tick), b"live").unwrap();
        let now = Timestamp::from_millis(tick * 16);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
        client.update_clock_dilation(tick, 16_667);
    }
    assert!(client.clock_dilation().speed_permille() > 1000);

    // 3. ReliableFallback (`ws://`/`wss://`) MUST clamp input redundancy strictly to 1 (no bundles)!
    let sid = SessionId::new(1, 1);
    let mut ws_drv = ScriptedRoomDriver {
        caps: test_caps(UnreliableCapability::ReliableFallback),
        limits: PayloadLimits::default(),
        ..ScriptedRoomDriver::default()
    };
    ws_drv.inbound.push_back(TransportEvent::Connected {
        session: sid,
        peer_id: None,
        capabilities: ws_drv.caps,
        limits: ws_drv.limits,
    });
    let mut ws_client = ClientRoom::new(
        ws_drv,
        schemas,
        ClientRoomConfig {
            desired_input_redundancy: 6,
            ..ClientRoomConfig::default()
        },
    );
    let _ = ws_client.poll(t0, PollBudget::default(), &mut c_evs);
    ws_client.signal_in_game().unwrap();
    ws_client
        .driver_mut()
        .inbound
        .push_back(TransportEvent::Message(InboundMessage {
            session: sid,
            lane: Lane::ReliableOrdered,
            received_at: t0,
            payload: vec![
                WIRE_TAG_SERVER_IN_GAME_ACK,
                crate::ROOM_PROTOCOL_VERSION,
                2,
                32,
            ]
            .into(),
        }));
    let _ = ws_client.poll(t0, PollBudget::default(), &mut c_evs);
    ws_client.driver_mut().staged_outbound.clear();
    ws_client.driver_mut().flushed_outbound.clear();
    for err in [
        SendError::WouldBlock,
        SendError::NotConnected,
        SendError::TooLarge {
            actual: 12,
            maximum: 11,
        },
    ] {
        ws_client.driver_mut().fail_fast_with = Some(err);
        assert_eq!(
            ws_client.send_input(CompletedTick(7), b"x"),
            Err(err.into())
        );
        assert_eq!(ws_client.pending_input_count(), 0);
    }
    ws_client.driver_mut().fail_fast_with = None;
    ws_client.send_input(CompletedTick(1), b"a").unwrap();
    ws_client.send_input(CompletedTick(2), b"b").unwrap();
    assert!(
        ws_client
            .driver()
            .staged_outbound
            .iter()
            .all(|(_, m)| m.payload.starts_with(&[WIRE_TAG_CLIENT_INPUT_BUNDLE, 1])),
        "ReliableFallback transport must strictly clamp input redundancy to 1 (never send bundles)"
    );
}

#[test]
fn audit_p0_input_buffer_late_clock_feedback_u64_max_and_event_driven_no_wedge() {
    // 1. A5: Unseen late tick behind `last_consumed_tick` MUST return `Late` and update
    //    `clock_error_milli` positively (speed up lagging client), while truly-received consumed
    //    ticks still return `Duplicate`.
    let mut buf = PeerInputBuffer::new(PeerInputBufferConfig {
        target_buffer_ticks: 2,
        ..PeerInputBufferConfig::default()
    });
    assert_eq!(
        buf.ingest(CompletedTick(8), b"t8", CompletedTick(8), true),
        InputIngestOutcome::Accepted
    );
    assert_eq!(buf.take_for_tick(CompletedTick(8)), Some(b"t8".to_vec()));
    // Tick 9 was lost; server consumes tick 9 (None) and tick 10 (present).
    assert_eq!(buf.take_for_tick(CompletedTick(9)), None);
    assert_eq!(
        buf.ingest(CompletedTick(10), b"t10", CompletedTick(10), true),
        InputIngestOutcome::Accepted
    );
    assert_eq!(buf.take_for_tick(CompletedTick(10)), Some(b"t10".to_vec()));
    // Duplicate of truly-received tick 10 -> Duplicate!
    assert_eq!(
        buf.ingest(CompletedTick(10), b"t10", CompletedTick(10), false),
        InputIngestOutcome::Duplicate
    );
    // Unseen late tick 9 arrives behind consumed tick 10 -> Late + positive clock_error_milli!
    assert_eq!(
        buf.ingest(CompletedTick(9), b"t9-late", CompletedTick(10), true),
        InputIngestOutcome::Late
    );
    assert_eq!(buf.total_late_dropped(), 1);
    assert!(buf.clock_error_milli() > 2000);

    // 2. P1-3: Startup out-of-order tick 11 before tick 10 at sim_tick 8 MUST NOT drop tick 10!
    let mut ooo = PeerInputBuffer::new(PeerInputBufferConfig::default());
    assert_eq!(
        ooo.ingest(CompletedTick(11), b"t11", CompletedTick(8), true),
        InputIngestOutcome::Accepted
    );
    assert_eq!(
        ooo.ingest(CompletedTick(10), b"t10", CompletedTick(8), false),
        InputIngestOutcome::Accepted
    );
    assert_eq!(ooo.take_for_tick(CompletedTick(10)), Some(b"t10".to_vec()));
    assert_eq!(ooo.take_for_tick(CompletedTick(11)), Some(b"t11".to_vec()));

    // 3. A3: `CompletedTick(u64::MAX)` MUST NOT infinite-loop!
    let mut edge = PeerInputBuffer::new(PeerInputBufferConfig {
        max_future_ticks: u64::MAX,
        ..PeerInputBufferConfig::default()
    });
    assert_eq!(
        edge.ingest(
            CompletedTick(u64::MAX),
            b"max",
            CompletedTick(u64::MAX),
            true
        ),
        InputIngestOutcome::Accepted
    );
    assert_eq!(edge.contiguous_through(), Some(CompletedTick(u64::MAX)));

    // 4. A4: Event-driven `ServerRoom` consuming `ClientInputReceived` WITHOUT calling
    //    `take_peer_input` MUST NOT wedge after 32 inputs!
    let (schemas, _) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.mount_driver(mem);
    let mut client = ClientRoom::new(
        conn.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );
    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut prof = NetDbgBitProfiler::new();
    let t0 = Timestamp::from_millis(16);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);

    let mut received_events = 0usize;
    for tick in 1..=50u64 {
        let now = Timestamp::from_millis(tick * 16 + 16);
        client
            .send_input(CompletedTick(tick), &tick.to_le_bytes())
            .unwrap();
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
        s_evs.clear();
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        for ev in &s_evs {
            if matches!(ev, ServerRoomEvent::ClientInputReceived { .. }) {
                received_events += 1;
            }
        }
        let _ = server
            .broadcast_tick(CompletedTick(tick), now, |_, _, _, _| {}, &mut prof)
            .unwrap();
    }
    assert_eq!(
        received_events, 50,
        "event-driven ServerRoom must accept all 50 inputs without wedging at 32"
    );
}

#[test]
fn lifecycle_burst_coalesces_blocked_acks_and_fences_old_lane_zero() {
    let (schemas, component) = make_schema_table();
    let sid = SessionId::new(1, 1);
    let mut driver = ScriptedRoomDriver::default();
    driver.inbound.push_back(TransportEvent::Connected {
        session: sid,
        peer_id: None,
        capabilities: driver.caps,
        limits: driver.limits,
    });
    let mut client = ClientRoom::new(driver, schemas.clone(), ClientRoomConfig::default());
    let now = Timestamp::ZERO;
    let poll = |client: &mut ClientRoom<ScriptedRoomDriver>| {
        let mut events = vec![];
        let _ = client.poll(now, PollBudget::default(), &mut events);
        events
    };
    let inbound = |lane, payload: Vec<u8>| {
        TransportEvent::Message(InboundMessage {
            session: sid,
            lane,
            received_at: now,
            payload: payload.into(),
        })
    };
    poll(&mut client);
    client.signal_in_game().unwrap();
    client.driver_mut().inbound.push_back(inbound(
        Lane::ReliableOrdered,
        vec![
            WIRE_TAG_SERVER_IN_GAME_ACK,
            crate::ROOM_PROTOCOL_VERSION,
            2,
            32,
        ],
    ));
    poll(&mut client);
    client.driver_mut().flushed_outbound.clear();
    client.driver_mut().fail_reliable_with = Some(SendError::WouldBlock);
    let mut batch = vec![WIRE_TAG_SCOPE_LIFECYCLE, 3, 0];
    for (kind, generation) in [(0, 1u64), (1, 1), (0, 2)] {
        batch.push(kind);
        batch.extend(7u64.to_le_bytes());
        batch.extend(0u32.to_le_bytes());
        batch.extend(generation.to_le_bytes());
        batch.extend([0; 12]);
        if kind == 0 {
            batch.extend([ViewMask::PUBLIC.bits(), 0, 0, 0, 0]);
        } else {
            batch.push(0);
        }
    }
    client
        .driver_mut()
        .inbound
        .push_back(inbound(Lane::ReliableOrdered, batch));
    let key = entity(7, 0);
    let mut shadow = ShadowTable::new();
    shadow
        .upsert(
            &schemas,
            key,
            component,
            CompletedTick(1),
            &pack_words([0.; 3], 7, 5),
            false,
        )
        .unwrap();
    let mut bytes = [0; 512];
    let summary = MtuStateDatagramPacker::new()
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &PeerReplicationState::new(PeerId(1)),
                priority: &PriorityAccumulator::new(),
                candidates: &[PriorityCandidate {
                    entity: key,
                    component,
                    spawn_gen: 1,
                    view: ViewMask::PUBLIC,
                    base_relevance: 10,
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
            &mut bytes,
        )
        .unwrap();
    client.driver_mut().inbound.push_back(inbound(
        Lane::UnreliableFast,
        bytes[..summary.bytes_written].to_vec(),
    ));
    let events = poll(&mut client);
    assert!(matches!(
        events.as_slice(),
        [
            ClientRoomEvent::EntitySpawned {
                stamp: crate::LifecycleStamp { spawn_gen: 1, .. },
                ..
            },
            ClientRoomEvent::EntityReady { .. },
            ClientRoomEvent::EntityDespawned {
                stamp: crate::LifecycleStamp { spawn_gen: 1, .. },
                ..
            },
            ClientRoomEvent::EntitySpawned {
                stamp: crate::LifecycleStamp { spawn_gen: 2, .. },
                ..
            },
            ClientRoomEvent::EntityReady { .. }
        ]
    ));
    assert!(client.is_entity_spawned(key));
    assert!(client.latest_component_words(key, component).is_none());
    client.driver_mut().fail_reliable_with = None;
    poll(&mut client);
    let acks: Vec<_> = client
        .driver()
        .flushed_outbound
        .iter()
        .filter(|(_, m)| m.lane == Lane::ReliableOrdered)
        .collect();
    assert_eq!(acks.len(), 1);
    let payload = &acks[0].1.payload;
    assert_eq!(&payload[1..4], &[1, 0, 1]);
    assert_eq!(&payload[16..], &2u64.to_le_bytes());
}

#[test]
fn in_memory_deadline_is_inclusive_in_both_directions() {
    let mut server =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let mut client = reelback_core::ClientAsDriver::new(client);
    let cid = client.session_id();
    let deadline = Timestamp::from_micros(10);
    let now = Timestamp::from_micros(11);
    for (driver, _) in [
        (&mut server as &mut dyn TransportDriver, id),
        (&mut client, cid),
    ] {
        let _ = driver.poll(
            Timestamp::from_micros(9),
            &mut vec![],
            PollBudget::default(),
        );
    }
    for (driver, sid) in [
        (&mut server as &mut dyn TransportDriver, id),
        (&mut client, cid),
    ] {
        let message = OutboundMessage::fast_input(vec![1], Some(deadline));
        driver
            .try_send(
                sid,
                OutboundMessage::fast_input(vec![0], Some(deadline)),
                Timestamp(9),
            )
            .unwrap();
        driver.flush(deadline);
        assert!(!message.is_expired(deadline));
        assert!(message.is_expired(now));
        driver.try_send(sid, message.clone(), deadline).unwrap();
        driver.flush(now);
        driver.flush(Timestamp::ZERO);
        driver.try_send(sid, message, now).unwrap();
        let max = driver.payload_limits(sid).unwrap().max_unreliable_payload;
        assert!(matches!(
            driver
                .try_send(
                    sid,
                    OutboundMessage::fast_input(vec![0; max + 1], Some(deadline)),
                    now
                )
                .unwrap_err()
                .error,
            reelback_core::SendError::TooLarge { .. }
        ));
        driver
            .try_send(sid, OutboundMessage::fast_snapshot(vec![2], None), now)
            .unwrap();
        assert_eq!(driver.telemetry(sid, now).unwrap().application_drops, 1);
    }
    for driver in [&mut server as &mut dyn TransportDriver, &mut client] {
        let mut events = vec![];
        let _ = driver.poll(now, &mut events, PollBudget::default());
        assert_eq!(
            events
                .iter()
                .filter_map(|event| match event {
                    TransportEvent::Message(m) => Some(m.payload[0]),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            [0, 1, 2]
        );
    }
}

#[path = "confirmation.rs"]
mod confirmation;
