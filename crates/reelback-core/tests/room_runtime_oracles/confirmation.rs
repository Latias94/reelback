use super::*;
use reelback_core::{
    BeforeFrame, ConfirmationCut, DriverKey, ScopeId, wire_tags::WIRE_TAG_CONFIRMATION_CUT,
    wire_tags::WIRE_TAG_SCOPE_EPOCH,
};

const SID: SessionId = SessionId::new(1, 1);
const SCOPE: ScopeId = ScopeId(7);
fn driver() -> ScriptedRoomDriver {
    let mut d = ScriptedRoomDriver {
        caps: test_caps(UnreliableCapability::ReliableFallback),
        ..Default::default()
    };
    d.inbound.push_back(TransportEvent::Connected {
        session: SID,
        peer_id: Some(PeerId(12)),
        capabilities: d.caps,
        limits: d.limits,
    });
    d
}
fn message(lane: Lane, payload: impl Into<reelback_core::Payload>) -> TransportEvent {
    TransportEvent::Message(InboundMessage {
        session: SID,
        lane,
        received_at: Timestamp::ZERO,
        payload: payload.into(),
    })
}
fn server(mtu: usize) -> (ServerRoom, DriverKey<ScriptedRoomDriver>, ComponentId) {
    server_with_spawn_fence(mtu, true)
}
fn send_cut(
    s: &mut ServerRoom,
    session: SessionId,
    scope: ScopeId,
    tick: CompletedTick,
    entries: &[(EntityKey, ComponentId, ViewMask)],
) -> Result<u8, ReplicationError> {
    let mut plan = s.prepare_confirmation_cut(session, scope, tick, entries)?;
    s.drive_confirmation_cut(&mut plan)?;
    Ok(plan.part_count() as u8)
}

fn server_with_spawn_fence(
    mtu: usize,
    require_spawn_ack_before_state: bool,
) -> (ServerRoom, DriverKey<ScriptedRoomDriver>, ComponentId) {
    configured_server(ServerRoomConfig {
        max_datagram_bytes: mtu,
        require_spawn_ack_before_state,
        ..Default::default()
    })
}
fn configured_server(
    config: ServerRoomConfig,
) -> (ServerRoom, DriverKey<ScriptedRoomDriver>, ComponentId) {
    let (schemas, id) = make_schema_table();
    let mut hello = vec![WIRE_TAG_CLIENT_IN_GAME];
    hello.extend(reelback_core::room::readiness_fingerprint(&schemas));
    let mut s = ServerRoom::new(schemas, config);
    let key = s.mount_driver(driver());
    let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert!(s.peer_replication(SID).is_none());
    assert!(s.peer_scope(SID).is_none());
    assert_eq!(s.bump_scope_epoch(SID, SCOPE), Err(SendError::NotConnected));
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, CompletedTick(1), &[]),
        Err(ReplicationError::Send(SendError::NotConnected))
    );
    s.mux_mut()
        .driver_mut(key)
        .unwrap()
        .inbound
        .push_back(message(Lane::ReliableOrdered, hello));
    let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(s.in_game_peer_count(), 1);
    for n in 1..=3 {
        s.upsert_component(
            entity(n, 3),
            id,
            CompletedTick(1),
            &pack_words([0.; 3], n as u32, 77),
            false,
        )
        .unwrap();
    }
    (s, key, id)
}
fn client(budget: DecodeBudget) -> ClientRoom<ScriptedRoomDriver> {
    let mut c = ClientRoom::new(
        driver(),
        make_schema_table().0,
        ClientRoomConfig {
            decode_budget: budget,
            ..Default::default()
        },
    );
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    c.signal_in_game().unwrap();
    c.driver_mut().inbound.push_back(message(
        Lane::ReliableOrdered,
        vec![
            WIRE_TAG_SERVER_IN_GAME_ACK,
            crate::ROOM_PROTOCOL_VERSION,
            2,
            32,
        ],
    ));
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(c.stage(), PeerStage::InGame);
    c
}
fn deliver(c: &mut ClientRoom<ScriptedRoomDriver>, m: &OutboundMessage) -> Vec<ConfirmationCut> {
    c.driver_mut()
        .inbound
        .push_back(message(m.lane, m.payload.clone()));
    let mut events = vec![];
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    events
        .into_iter()
        .filter_map(|e| {
            if let ClientRoomEvent::ConfirmationCutReady(cut) = e {
                Some(cut)
            } else {
                None
            }
        })
        .collect()
}
#[derive(Default)]
struct Bridge(Vec<(EntityKey, ComponentId, CompletedTick, ViewMask, Vec<u32>)>);
impl Bridge {
    fn apply_component_words(
        &mut self,
        e: EntityKey,
        c: ComponentId,
        t: CompletedTick,
        v: ViewMask,
        w: &[u32],
    ) -> Result<(), ()> {
        self.0.push((e, c, t, v, w.to_vec()));
        Ok(())
    }
}

#[test]
fn ordered_epoch_releases_newest_complete_cut_in_part_order_and_rewind_drops_suffix() {
    let (mut s, key, id) = server(72);
    let mut c = client(DecodeBudget::default());
    s.mux_mut().driver_mut(key).unwrap().fail_reliable_with = Some(SendError::WouldBlock);
    assert_eq!(s.bump_scope_epoch(SID, SCOPE), Err(SendError::WouldBlock));
    assert_eq!(s.peer_scope_epoch(SID, SCOPE), Some(0));
    s.mux_mut().driver_mut(key).unwrap().fail_reliable_with = None;
    assert_eq!(s.bump_scope_epoch(SID, SCOPE), Ok(1));
    let entries = [
        (entity(3, 3), id, ViewMask::OWNER),
        (entity(2, 3), id, ViewMask::PUBLIC),
        (entity(1, 3), id, ViewMask::ALL),
    ];
    for tick in 1..=2 {
        assert_eq!(
            send_cut(&mut s, SID, SCOPE, CompletedTick(tick), &entries),
            Ok(3)
        );
    }
    let frames: Vec<_> = s
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .staged_outbound
        .drain(..)
        .map(|(_, m)| m)
        .collect();
    assert_eq!(frames.len(), 7);
    let epoch = &frames[0];
    assert_eq!(epoch.lane, Lane::ReliableOrdered);
    assert_eq!(
        epoch.payload,
        [WIRE_TAG_SCOPE_EPOCH, 7, 0, 0, 0, 1, 0, 0, 0]
    );
    for i in [1, 6, 5, 5, 4] {
        let m = &frames[i];
        assert!(m.payload.len() <= 72 && !m.is_replaceable());
        assert_eq!(m.payload[0], WIRE_TAG_CONFIRMATION_CUT);
        assert_eq!(m.lane, Lane::UnreliableFast);
        assert!(deliver(&mut c, m).is_empty());
    }
    assert_eq!(c.cut_assembler().pending_len(), 2);
    let mut bad_epoch = epoch.clone();
    let mut bytes = bad_epoch.payload.into_vec();
    bytes.push(0);
    bad_epoch.payload = bytes.into();
    assert!(deliver(&mut c, &bad_epoch).is_empty());
    assert_eq!(c.scope_epochs().epoch(SCOPE), 0);
    let cuts = deliver(&mut c, epoch);
    assert_eq!(cuts.len(), 1);
    let cut = &cuts[0];
    assert_eq!(
        (cut.tick, cut.scope, cut.required_structural_epoch),
        (CompletedTick(2), SCOPE, 1)
    );
    assert!(c.confirm_cut_applied(cut.token()));
    assert_eq!(c.cut_assembler().pending_len(), 0);
    assert_eq!(cut.entries.len(), 3);
    let mut bridge = Bridge::default();
    for e in &cut.entries {
        bridge
            .apply_component_words(e.entity, e.component, cut.tick, e.view, &e.words)
            .unwrap();
    }
    for (i, &(e, component, view)) in entries.iter().enumerate() {
        let mut words = pack_words_full([0.; 3], 0, 0, 0);
        if view.intersects(ViewMask::PUBLIC) {
            words[6] = 3 - i as u32;
        }
        if view.intersects(ViewMask::OWNER) {
            words[7] = 77;
        }
        if view.intersects(ViewMask::PREDICTED) {
            words[8] = 50;
        }
        assert_eq!(bridge.0[i], (e, component, cut.tick, view, words.to_vec()));
    }
    for f in &frames {
        assert!(deliver(&mut c, f).is_empty());
    }
    c.rewind_confirmation_cuts(BeforeFrame(2));
    assert_eq!(
        c.cut_assembler().confirmed_frontier(SCOPE),
        Some(CompletedTick(1))
    );
    assert!(deliver(&mut c, &frames[4]).is_empty());
    c.rewind_confirmation_cuts(BeforeFrame(2));
    for i in [6, 5] {
        assert!(deliver(&mut c, &frames[i]).is_empty());
    }
    assert_eq!(deliver(&mut c, &frames[4]), cuts);
}

#[test]
fn cut_preflight_has_no_partial_writes_and_empty_cut_round_trips() {
    let (mut s, key, id) = server(58);
    let small = (entity(1, 3), id, ViewMask::OWNER);
    let tick = CompletedTick(9);
    for (bad, err) in [
        (
            (small.0, id, ViewMask::NONE),
            ReplicationError::Encode(EncodeError::ValueOutOfRange),
        ),
        (
            (small.0, id, ViewMask::ALL),
            ReplicationError::Encode(EncodeError::BufferFull),
        ),
        (
            (small.0, ComponentId(123), small.2),
            ReplicationError::UnknownSchema(ComponentId(123)),
        ),
        (
            (entity(4, 3), id, small.2),
            ReplicationError::MissingShadowEntry,
        ),
    ] {
        assert_eq!(send_cut(&mut s, SID, SCOPE, tick, &[small, bad]), Err(err));
    }
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, tick, &[small; 66]),
        Err(ReplicationError::BatchTooLarge { actual: 66 })
    );
    let d = s.mux_mut().driver_mut(key).unwrap();
    assert!(d.staged_outbound.is_empty());
    d.fail_fast_with = Some(SendError::WouldBlock);
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, tick, &[]),
        Err(ReplicationError::Send(SendError::WouldBlock))
    );
    s.mux_mut().driver_mut(key).unwrap().fail_fast_with = None;
    assert_eq!(send_cut(&mut s, SID, SCOPE, tick, &[]), Ok(1));
    let (_, frame) = s
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .staged_outbound
        .pop()
        .unwrap();
    assert_eq!(frame.payload.len(), 25);
    assert_eq!(
        deliver(&mut client(DecodeBudget::default()), &frame),
        [ConfirmationCut {
            instance_id: 1,
            generation: 2,
            scope: SCOPE,
            tick,
            required_structural_epoch: 0,
            entries: vec![]
        }]
    );
}

#[test]
fn bad_header_padding_trailing_and_decode_budgets_never_credit_a_part() {
    let (mut s, key, id) = server(100);
    let entry = (entity(2, 3), id, ViewMask::OWNER);
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, CompletedTick(5), &[entry; 2]),
        Ok(1)
    );
    let (_, frame) = s
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .staged_outbound
        .pop()
        .unwrap();
    for budget in [
        DecodeBudget {
            max_packet_bytes: frame.payload.len() - 1,
            ..Default::default()
        },
        DecodeBudget {
            max_components_per_entity: 1,
            ..Default::default()
        },
        DecodeBudget {
            max_total_work_units: 1,
            ..Default::default()
        },
        DecodeBudget {
            max_entities_per_packet: 0,
            ..Default::default()
        },
    ] {
        let mut c = client(budget);
        assert!(deliver(&mut c, &frame).is_empty());
        assert_eq!(c.cut_assembler().pending_len(), 0);
    }
    let mut c = client(DecodeBudget::default());
    for (index, value) in [
        (17, 0),
        (21, 1),
        (22, 0),
        (22, 65),
        (23, 1),
        (53, 0),
        (53, 128),
        (54, 1),
        (57, 128),
    ] {
        let mut bad = frame.clone();
        let mut bytes = bad.payload.into_vec();
        bytes[index] = value;
        bad.payload = bytes.into();
        assert!(deliver(&mut c, &bad).is_empty());
    }
    let mut bad = frame.clone();
    let mut bytes = bad.payload.into_vec();
    bytes.push(0);
    bad.payload = bytes.into();
    assert!(deliver(&mut c, &bad).is_empty());
    assert_eq!(c.cut_assembler().pending_len(), 0);
    assert_eq!(deliver(&mut c, &frame)[0].entries.len(), 2);
}

#[test]
fn evicted_parts_release_payload_budget_and_disconnect_resets_tracking() {
    let (mut s, key, id) = server(1200);
    let part = (entity(1, 3), id, ViewMask::OWNER);
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, CompletedTick(1), &[part; 48]),
        Ok(2)
    );
    let mut frame = s
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .staged_outbound
        .remove(0)
        .1;
    let mut c = client(DecodeBudget::default());
    // More than 2 MiB of cumulative traffic, with at most 32 incomplete ticks per scope.
    for n in 0..2000u64 {
        let mut bytes = frame.payload.into_vec();
        bytes[5..13].copy_from_slice(&n.to_le_bytes());
        frame.payload = bytes.into();
        assert!(deliver(&mut c, &frame).is_empty());
    }
    assert_eq!(c.cut_assembler().pending_len(), 32);
    let mut bytes = frame.payload.into_vec();
    bytes[21] = 1;
    frame.payload = bytes.into();
    let cut = deliver(&mut c, &frame).remove(0);
    assert_eq!(cut.tick, CompletedTick(1999));
    assert!(c.confirm_cut_applied(cut.token()));
    assert_eq!(c.cut_assembler().pending_len(), 0);
    let mut bytes = frame.payload.into_vec();
    bytes[21] = 0;
    frame.payload = bytes.into();
    for scope in 100..700u32 {
        let mut bytes = frame.payload.into_vec();
        bytes[1..5].copy_from_slice(&scope.to_le_bytes());
        frame.payload = bytes.into();
        assert!(deliver(&mut c, &frame).is_empty());
    }
    let pending = c.cut_assembler().pending_len();
    assert!(pending > 0 && pending < 600);
    // The newest scope must still be admitted after exhausting the global budget.
    let mut bytes = frame.payload.into_vec();
    bytes[21] = 1;
    frame.payload = bytes.into();
    assert_eq!(deliver(&mut c, &frame)[0].scope, ScopeId(699));
    let mut bytes = frame.payload.into_vec();
    bytes[21] = 0;
    frame.payload = bytes.into();
    c.rewind_confirmation_cuts(BeforeFrame(1999));
    assert!(deliver(&mut c, &frame).is_empty());
    assert_eq!(c.cut_assembler().pending_len(), 1);
    let epoch =
        OutboundMessage::reliable_ordered(vec![WIRE_TAG_SCOPE_EPOCH, 7, 0, 0, 0, 1, 0, 0, 0]);
    assert!(deliver(&mut c, &epoch).is_empty());
    assert_eq!(c.scope_epochs().epoch(SCOPE), 1);
    c.driver_mut()
        .inbound
        .push_back(TransportEvent::Disconnected {
            session: SID,
            reason: DisconnectReason::LocalClose(0),
        });
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(c.scope_epochs().epoch(SCOPE), 0);
    assert_eq!(c.cut_assembler().pending_len(), 0);
    assert_eq!(c.cut_assembler().confirmed_frontier(SCOPE), None);
}

#[test]
fn sixty_four_parts_wait_for_every_bit_including_the_highest() {
    let (mut s, key, id) = server(58);
    let entries = [(entity(1, 3), id, ViewMask::OWNER); 64];
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, CompletedTick(7), &entries),
        Ok(64)
    );
    let mut c = client(DecodeBudget::default());
    let packets = &s.mux_mut().driver_mut(key).unwrap().staged_outbound;
    let ((_, last), others) = packets.split_last().unwrap();
    for (_, m) in others {
        assert!(deliver(&mut c, m).is_empty());
    }
    assert_eq!(deliver(&mut c, last)[0].entries.len(), 64);
}

#[test]
fn cut_gen_prevents_mixing_parts_across_mtu_changed_retry() {
    let (mut s, key, id) = server(1200);
    // Upsert a 4th OWNER entity (33 B/record):
    // - Attempt 1 at MTU=124 -> 2 parts: [e1, e2, e3] and [e4] (cut_gen = 1).
    // - Attempt 2 at MTU=91  -> ALSO 2 parts: [e1, e2] and [e3, e4] (cut_gen = 2).
    s.upsert_component(
        entity(4, 3),
        id,
        CompletedTick(1),
        &pack_words([0.; 3], 4, 77),
        false,
    )
    .unwrap();
    let entries = [
        (entity(1, 3), id, ViewMask::OWNER),
        (entity(2, 3), id, ViewMask::OWNER),
        (entity(3, 3), id, ViewMask::OWNER),
        (entity(4, 3), id, ViewMask::OWNER),
    ];
    // Attempt 1: MTU = 124 -> 2 parts: [e1, e2, e3] and [e4] (cut_gen = 1).
    s.mux_mut()
        .driver_mut(key)
        .unwrap()
        .inbound
        .push_back(TransportEvent::PayloadLimitsChanged {
            session: SID,
            limits: PayloadLimits {
                max_unreliable_payload: 124,
                ..Default::default()
            },
        });
    let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, CompletedTick(3), &entries),
        Ok(2)
    );
    let gen1: Vec<_> = s
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .staged_outbound
        .drain(..)
        .map(|(_, m)| m)
        .collect();
    assert_eq!(gen1.len(), 2);

    // Attempt 2: MTU = 91 -> ALSO 2 parts: [e1, e2] and [e3, e4] (cut_gen = 2).
    s.mux_mut()
        .driver_mut(key)
        .unwrap()
        .inbound
        .push_back(TransportEvent::PayloadLimitsChanged {
            session: SID,
            limits: PayloadLimits {
                max_unreliable_payload: 91,
                ..Default::default()
            },
        });
    let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, CompletedTick(3), &entries),
        Ok(2)
    );
    let gen2: Vec<_> = s
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .staged_outbound
        .drain(..)
        .map(|(_, m)| m)
        .collect();
    assert_eq!(gen2.len(), 2);

    let mut c = client(DecodeBudget::default());
    // Receive part 1 of gen1 ([e4]), then part 0 of gen2 ([e1, e2]): MUST NOT mix into [e1, e2, e4]!
    assert!(deliver(&mut c, &gen1[1]).is_empty());
    assert!(deliver(&mut c, &gen2[0]).is_empty());
    // Delayed stale part 0 of gen1 arrives after gen2 started: MUST be ignored!
    assert!(deliver(&mut c, &gen1[0]).is_empty());
    // Part 1 of gen2 completes the full 4-entry cut cleanly!
    let cuts = deliver(&mut c, &gen2[1]);
    assert_eq!(cuts.len(), 1);
    assert_eq!(cuts[0].entries.len(), 4);
    assert_eq!(
        cuts[0]
            .entries
            .iter()
            .map(|e| e.entity.network_id.get())
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
}

#[test]
fn entering_client_buffers_early_cuts_and_loading_drops_them() {
    let (mut s, key, id) = server(1200);
    let entries = [(entity(1, 3), id, ViewMask::OWNER)];
    assert_eq!(
        send_cut(&mut s, SID, SCOPE, CompletedTick(1), &entries),
        Ok(1)
    );
    let (_, cut_msg) = s
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .staged_outbound
        .pop()
        .unwrap();

    let mut c = ClientRoom::new(driver(), make_schema_table().0, ClientRoomConfig::default());
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(c.stage(), PeerStage::Loading);

    // During Loading, cut must be ignored completely (not buffered or materialized).
    assert!(deliver(&mut c, &cut_msg).is_empty());
    assert_eq!(c.cut_assembler().confirmed_frontier(SCOPE), None);

    // Move to Entering: cut arriving ahead of InGameAck must be buffered and emitted strictly AFTER InGameConfirmed.
    c.signal_in_game().unwrap();
    assert_eq!(c.stage(), PeerStage::Entering);
    assert!(deliver(&mut c, &cut_msg).is_empty());
    assert_eq!(c.cut_assembler().confirmed_frontier(SCOPE), None);

    c.driver_mut().inbound.push_back(message(
        Lane::ReliableOrdered,
        vec![
            WIRE_TAG_SERVER_IN_GAME_ACK,
            crate::ROOM_PROTOCOL_VERSION,
            2,
            32,
        ],
    ));
    let mut events = vec![];
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    assert_eq!(c.stage(), PeerStage::InGame);
    assert!(matches!(
        events.first(),
        Some(ClientRoomEvent::InGameConfirmed)
    ));
    let cuts: Vec<_> = events
        .into_iter()
        .filter_map(|e| match e {
            ClientRoomEvent::ConfirmationCutReady(cut) => Some(cut),
            _ => None,
        })
        .collect();
    assert_eq!(cuts.len(), 1);
    assert_eq!(cuts[0].tick, CompletedTick(1));
    assert_eq!(c.cut_assembler().confirmed_frontier(SCOPE), None);
    assert!(c.confirm_cut_applied(cuts[0].token()));
    assert_eq!(
        c.cut_assembler().confirmed_frontier(SCOPE),
        Some(CompletedTick(1))
    );
}

#[test]
fn server_fences_scope_epoch_and_cuts_against_unsent_or_unacked_lifecycle() {
    let (mut s, key, id) = server(1200);
    let e1 = entity(1, 3);
    // Block Lane 2 during broadcast_tick so Spawn for e1 enters PendingSpawn but remains UNSENT.
    s.mux_mut().driver_mut(key).unwrap().fail_reliable_with = Some(SendError::WouldBlock);
    let _ = s
        .broadcast_tick(
            CompletedTick(1),
            Timestamp::ZERO,
            |_sid, _peer, visible, _cands| {
                visible.push((e1, ViewMask::OWNER));
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
    // Unsent lifecycle command MUST block bump_scope_epoch (prevents epoch overtaking spawn)
    // and MUST block send_confirmation_cut referencing e1.
    assert_eq!(s.bump_scope_epoch(SID, SCOPE), Err(SendError::WouldBlock));
    assert_eq!(
        send_cut(
            &mut s,
            SID,
            SCOPE,
            CompletedTick(1),
            &[(e1, id, ViewMask::OWNER)]
        ),
        Err(ReplicationError::Send(SendError::WouldBlock))
    );

    // Unblock Lane 2 and flush Spawn on Lane 2 (still PendingSpawn awaiting ScopeAck).
    s.mux_mut().driver_mut(key).unwrap().fail_reliable_with = None;
    let _ = s
        .broadcast_tick(
            CompletedTick(2),
            Timestamp::from_millis(16),
            |_sid, _peer, visible, _cands| {
                visible.push((e1, ViewMask::OWNER));
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
    // Now Spawn IS queued on Lane 2 ahead of us -> bump_scope_epoch succeeds!
    assert_eq!(s.bump_scope_epoch(SID, SCOPE), Ok(1));
    // Under default `require_spawn_ack_before_state = true`, cut still waits for ScopeAck!
    assert_eq!(
        send_cut(
            &mut s,
            SID,
            SCOPE,
            CompletedTick(2),
            &[(e1, id, ViewMask::OWNER)]
        ),
        Err(ReplicationError::Send(SendError::WouldBlock))
    );

    // Deliver Spawn to client and return ScopeAck -> e1 becomes Active -> cut succeeds!
    let mut c = client(DecodeBudget::default());
    let server_driver = s.mux_mut().driver_mut(key).unwrap();
    let server_msgs: Vec<_> = server_driver
        .flushed_outbound
        .drain(..)
        .chain(server_driver.staged_outbound.drain(..))
        .map(|(_, m)| m)
        .collect();
    for m in &server_msgs {
        c.driver_mut()
            .inbound
            .push_back(message(m.lane, m.payload.clone()));
    }
    let _ = c.poll(
        Timestamp::from_millis(16),
        PollBudget::default(),
        &mut vec![],
    );
    let client_driver = c.driver_mut();
    let client_acks: Vec<_> = client_driver
        .flushed_outbound
        .drain(..)
        .chain(client_driver.staged_outbound.drain(..))
        .map(|(_, m)| m)
        .collect();
    for ack in client_acks {
        s.mux_mut()
            .driver_mut(key)
            .unwrap()
            .inbound
            .push_back(message(ack.lane, ack.payload));
    }
    let _ = s.poll(
        Timestamp::from_millis(16),
        PollBudget::default(),
        &mut vec![],
    );
    assert_eq!(
        send_cut(
            &mut s,
            SID,
            SCOPE,
            CompletedTick(2),
            &[(e1, id, ViewMask::OWNER)]
        ),
        Ok(1)
    );
}

#[test]
fn confirmation_cut_rejects_future_shadow_state_for_older_tick() {
    let (mut s, key, id) = server(1200);
    let e1 = entity(1, 3);
    s.upsert_component(
        e1,
        id,
        CompletedTick(5),
        &pack_words([1.0, 2.0, 3.0], 99, 77),
        false,
    )
    .unwrap();
    // Shadow is now at tick 5 -> requesting a cut stamped as tick 4 MUST fail closed!
    assert_eq!(
        send_cut(
            &mut s,
            SID,
            SCOPE,
            CompletedTick(4),
            &[(e1, id, ViewMask::OWNER)]
        ),
        Err(ReplicationError::MissingShadowEntry)
    );
    assert!(
        s.mux_mut()
            .driver_mut(key)
            .unwrap()
            .staged_outbound
            .is_empty()
    );
    // Tick 5 (and tick 6 where e1 did not change) succeed.
    assert_eq!(
        send_cut(
            &mut s,
            SID,
            SCOPE,
            CompletedTick(5),
            &[(e1, id, ViewMask::OWNER)]
        ),
        Ok(1)
    );
    assert_eq!(
        send_cut(
            &mut s,
            SID,
            SCOPE,
            CompletedTick(6),
            &[(e1, id, ViewMask::OWNER)]
        ),
        Ok(1)
    );
}

#[test]
fn resumable_cut_preserves_generation_through_backpressure_and_early_arrival() {
    let (mut server, key, id) = server(58);
    let mut plan = server
        .prepare_confirmation_cut(
            SID,
            SCOPE,
            CompletedTick(1),
            &[(entity(1, 3), id, ViewMask::OWNER); 64],
        )
        .unwrap();
    assert_eq!(plan.session(), SID);
    assert_eq!(plan.part_count(), 64);
    server.mux_mut().driver_mut(key).unwrap().fast_limit = Some(1);
    assert_eq!(
        server.drive_confirmation_cut(&mut plan),
        Err(SendError::WouldBlock)
    );
    assert_eq!(plan.next_part_index(), 1);
    server.mux_mut().driver_mut(key).unwrap().fast_limit = None;
    assert_eq!(server.drive_confirmation_cut(&mut plan), Ok(()));
    assert_eq!(server.drive_confirmation_cut(&mut plan), Ok(()));
    let packets = &server.mux_mut().driver_mut(key).unwrap().staged_outbound;
    assert_eq!(packets.len(), 64);
    let mut c = ClientRoom::new(driver(), make_schema_table().0, ClientRoomConfig::default());
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    c.signal_in_game().unwrap();
    for (i, (_, m)) in packets.iter().enumerate() {
        assert_eq!(m.payload[17..21], plan.cut_gen().to_le_bytes());
        assert_eq!(m.payload[21] as usize, i);
        assert!(deliver(&mut c, m).is_empty());
    }
    let ready = deliver(
        &mut c,
        &OutboundMessage::reliable_ordered(vec![
            WIRE_TAG_SERVER_IN_GAME_ACK,
            crate::ROOM_PROTOCOL_VERSION,
            2,
            32,
        ]),
    );
    assert_eq!(ready[0].entries.len(), 64);
    let mut c = client(DecodeBudget::default());
    assert!(deliver(&mut c, &packets[0].1).is_empty());
    assert_eq!(c.cut_assembler().pending_len(), 1);
    let _ = c.poll(
        Timestamp::from_millis(31000),
        PollBudget::default(),
        &mut vec![],
    );
    assert_eq!(c.cut_assembler().pending_len(), 0);
}

#[test]
fn relaxed_spawn_fence_still_waits_for_accepted_spawn() {
    let (mut server, key, component) = server_with_spawn_fence(1200, false);
    let entity = entity(1, 3);
    for tick in 1..=3 {
        let driver = server.mux_mut().driver_mut(key).unwrap();
        driver.flushed_outbound.clear();
        driver.fail_reliable_with = (tick == 1).then_some(SendError::WouldBlock);
        server
            .broadcast_tick(
                CompletedTick(tick),
                Timestamp::from_millis(16 * tick),
                |_, _, visible, candidates| {
                    visible.push((entity, ViewMask::OWNER));
                    candidates.push(PriorityCandidate {
                        entity,
                        component,
                        spawn_gen: 1,
                        view: ViewMask::OWNER,
                        base_relevance: 100,
                    });
                },
                &mut NoopTelemetrySink,
            )
            .unwrap();
        let sent = &server.mux_mut().driver_mut(key).unwrap().flushed_outbound;
        let state = sent.iter().any(|(_, m)| m.lane == Lane::UnreliableLatest);
        if tick == 1 {
            assert!(!state)
        } else if tick == 3 {
            assert!(state)
        }
    }
}

#[test]
fn closing_an_input_gap_refreshes_the_ack_on_consume_and_prune() {
    for consume in [false, true] {
        let (mut server, key, _) = server(1200);
        let mut input = vec![WIRE_TAG_CLIENT_INPUT_BUNDLE, 1];
        input.extend(3u64.to_le_bytes());
        input.extend(1u16.to_le_bytes());
        input.push(1);
        server
            .mux_mut()
            .driver_mut(key)
            .unwrap()
            .inbound
            .push_back(message(Lane::UnreliableFast, input));
        let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        server
            .mux_mut()
            .driver_mut(key)
            .unwrap()
            .flushed_outbound
            .clear();
        if consume {
            let _ = server.take_peer_input(SID, CompletedTick(2));
        } else {
            server
                .broadcast_tick(
                    CompletedTick(4),
                    Timestamp::from_millis(1),
                    |_, _, _, _| {},
                    &mut NoopTelemetrySink,
                )
                .unwrap();
            assert_eq!(
                server
                    .peer_input_buffer(SID)
                    .unwrap()
                    .peek_for_tick(CompletedTick(3)),
                Some([1].as_slice())
            );
            server
                .prune_peer_inputs_before(SID, CompletedTick(3))
                .unwrap();
        }
        let _ = server.poll(
            Timestamp::from_millis(2),
            PollBudget::default(),
            &mut vec![],
        );
        assert!(
            server
                .mux_mut()
                .driver_mut(key)
                .unwrap()
                .flushed_outbound
                .iter()
                .any(|(_, m)| m.payload[0] == reelback_core::wire_tags::WIRE_TAG_SERVER_INPUT_ACK)
        );
    }
}

#[test]
fn cut_plan_cannot_move_between_rooms_with_the_same_session_id() {
    let (mut first, key, _) = server(100);
    let (mut second, other_key, _) = server(100);
    let mut plan = first
        .prepare_confirmation_cut(SID, SCOPE, CompletedTick(9), &[])
        .unwrap();
    assert_eq!(
        second.drive_confirmation_cut(&mut plan),
        Err(SendError::NotConnected)
    );
    assert_eq!(plan.next_part_index(), 0);
    assert!(
        second
            .mux_mut()
            .driver_mut(other_key)
            .unwrap()
            .staged_outbound
            .is_empty()
    );
    first.drive_confirmation_cut(&mut plan).unwrap();
    assert_eq!(
        first
            .mux_mut()
            .driver_mut(key)
            .unwrap()
            .staged_outbound
            .len(),
        1
    );
}

#[test]
fn pending_lifecycle_blocks_only_its_structural_domain() {
    let (mut server, driver, _) = server(1200);
    let entity = entity(1, 3);
    server.entity_meta().set_entity_scope(entity, SCOPE);
    server
        .mux_mut()
        .driver_mut(driver)
        .unwrap()
        .fail_reliable_with = Some(SendError::WouldBlock);
    server
        .broadcast_tick(
            CompletedTick(2),
            Timestamp::ZERO,
            |_, _, visible, _| visible.push((entity, ViewMask::PUBLIC)),
            &mut NoopTelemetrySink,
        )
        .unwrap();
    server
        .mux_mut()
        .driver_mut(driver)
        .unwrap()
        .fail_reliable_with = None;
    assert_eq!(server.bump_scope_epoch(SID, ScopeId(SCOPE.0 + 1)), Ok(1));
    assert_eq!(
        server.bump_scope_epoch(SID, SCOPE),
        Err(SendError::WouldBlock)
    );
}

#[test]
fn arrival_feedback_converges_over_100ms_without_pings() {
    use reelback_core::PacingSource;
    use std::collections::VecDeque;
    let (mut server, key, _) = server(1200);
    let mut c = client(DecodeBudget::default());
    server
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .flushed_outbound
        .clear();
    c.driver_mut().flushed_outbound.clear();
    let dt = std::num::NonZeroU64::new(10_000).unwrap();
    let mut upstream = VecDeque::new();
    let mut downstream = VecDeque::new();
    let mut local = 0;
    let mut accumulator = 0;
    let mut accelerated = false;
    for step in 0u64..1200 {
        let now = Timestamp(step * dt.get());
        let tick = CompletedTick(step);
        server.set_simulation_tick(tick);
        let d = server.mux_mut().driver_mut(key).unwrap();
        while upstream.front().is_some_and(|(at, _)| *at <= step) {
            d.inbound.push_back(upstream.pop_front().unwrap().1);
        }
        let _ = server.poll(now, PollBudget::default(), &mut vec![]);
        for (_, m) in server
            .mux_mut()
            .driver_mut(key)
            .unwrap()
            .flushed_outbound
            .drain(..)
        {
            downstream.push_back((step + 5, m));
        }
        let consumed = server.take_peer_input(SID, tick);
        if step >= 1000 {
            assert_eq!(consumed, Some(vec![1]));
            assert_eq!(server.peer_input_buffer(SID).unwrap().buffered_len(), 2);
        }
        while downstream.front().is_some_and(|(at, _)| *at <= step) {
            let (_, m) = downstream.pop_front().unwrap();
            c.driver_mut()
                .inbound
                .push_back(TransportEvent::Message(InboundMessage {
                    session: SID,
                    received_at: now,
                    lane: m.lane,
                    payload: m.payload,
                }));
        }
        let _ = c.poll(now, PollBudget::default(), &mut vec![]);
        let advice = c.update_input_pacing(now, CompletedTick(local), dt);
        if step >= 1000 {
            assert_eq!(advice.predicted_server_tick, tick);
            assert_eq!(advice.target_input_tick, CompletedTick(local));
        }
        if advice.speed_permille > 1000 && advice.source == PacingSource::ServerInputAck {
            accelerated = true;
        }
        assert_eq!(c.rtt().srtt_us(), None);
        accumulator += u64::from(advice.speed_permille);
        while accumulator >= 1000 {
            accumulator -= 1000;
            c.send_input(CompletedTick(local), &[1]).unwrap();
            local += 1;
        }
        for (_, m) in c.driver_mut().staged_outbound.drain(..) {
            upstream.push_back((step + 5, message(m.lane, m.payload)));
        }
    }
    assert!(accelerated);
    assert_eq!(c.recommended_input_lead_ticks(dt.get()), 12);
    assert_eq!(c.clock_dilation().speed_permille(), 1000);
}

#[test]
fn rtt_spike_obeys_both_ceilings_and_uses_receipt_time() {
    use reelback_core::{PredictionConfig, RollbackConfig};
    let dt = std::num::NonZeroU64::new(16_667).unwrap();
    for limit in [8u8, 32] {
        let mut c = ClientRoom::new(
            driver(),
            make_schema_table().0,
            ClientRoomConfig {
                prediction: Some(PredictionConfig {
                    match_seed: 1,
                    rollback: RollbackConfig::new(1, 0, 12, 0),
                    reconcile: Default::default(),
                }),
                ..Default::default()
            },
        );
        let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        c.signal_in_game().unwrap();
        deliver(
            &mut c,
            &OutboundMessage::reliable_ordered(vec![
                WIRE_TAG_SERVER_IN_GAME_ACK,
                crate::ROOM_PROTOCOL_VERSION,
                2,
                limit,
            ]),
        );
        c.send_clock_ping(Timestamp::ZERO).unwrap();
        let mut pong = vec![WIRE_TAG_CLOCK_PONG];
        pong.extend(0u64.to_le_bytes());
        pong.extend(100u64.to_le_bytes());
        c.driver_mut()
            .inbound
            .push_back(TransportEvent::Message(InboundMessage {
                session: SID,
                lane: Lane::UnreliableFast,
                received_at: Timestamp(1_000_000),
                payload: pong.into(),
            }));
        let now = Timestamp(1_005_000);
        let _ = c.poll(now, PollBudget::default(), &mut vec![]);
        assert_eq!(c.rtt().srtt_us(), Some(1_000_000));
        let advice = c.update_input_pacing(now, CompletedTick(100), dt);
        assert!(advice.saturated);
        assert_eq!(advice.feedback_age_us, 5000);
        let lead = c.recommended_input_lead_ticks(dt.get());
        assert_eq!(lead, u16::from(limit.min(12)));
        assert_eq!(
            advice.target_input_tick,
            CompletedTick(100 + u64::from(lead))
        );
        assert_eq!(advice.error_milli_ticks, i32::from(lead) * 1000 + 299);
    }
}

#[test]
fn feedback_sequence_advances_without_a_receipt_frontier() {
    let (mut s, key, _) = server(1200);
    let mut c = client(DecodeBudget::default());
    s.set_simulation_tick(CompletedTick(100));
    s.mux_mut()
        .driver_mut(key)
        .unwrap()
        .flushed_outbound
        .clear();
    let dt = std::num::NonZeroU64::new(10_000).unwrap();
    for tick in [102, 103, 103] {
        c.send_input(CompletedTick(tick), b"x").unwrap();
        let (_, m) = c.driver_mut().staged_outbound.pop().unwrap();
        s.mux_mut()
            .driver_mut(key)
            .unwrap()
            .inbound
            .push_back(message(m.lane, m.payload));
        let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        let (_, ack) = s
            .mux_mut()
            .driver_mut(key)
            .unwrap()
            .flushed_outbound
            .pop()
            .unwrap();
        let previous = c.last_clock_error_milli();
        deliver(&mut c, &ack);
        assert_eq!(c.last_input_ack(), Some((None, 0)));
        assert_eq!(c.server_timeline().unwrap().sample_seq, 1);
        let advice = c.update_input_pacing(Timestamp::ZERO, CompletedTick(0), dt);
        if previous == Some(-250) {
            assert_eq!(advice.source, reelback_core::PacingSource::Held);
        } else {
            assert_eq!(advice.source, reelback_core::PacingSource::ServerInputAck);
        }
    }
    assert_eq!(c.last_clock_error_milli(), Some(-250));
}

#[test]
fn readiness_v3_matches_independent_hello_and_ack_vectors() {
    assert_eq!(crate::ROOM_PROTOCOL_VERSION, 3);
    let (schemas, _) = make_schema_table();
    let mut expected = blake3::Hasher::new_derive_key("reelback.protocol-manifest.v1");
    expected.update(&[3]);
    expected.update(&(schemas.schemas().len() as u64).to_le_bytes());
    for s in schemas.schemas() {
        expected.update(&s.id().0.to_le_bytes());
        expected.update(&(s.name().len() as u64).to_le_bytes());
        expected.update(s.name().as_bytes());
        expected.update(&s.fingerprint().0);
        expected.update(&(s.word_count() as u64).to_le_bytes());
        expected.update(&(s.fields().len() as u64).to_le_bytes());
    }
    expected.update(&0u64.to_le_bytes()); // events
    expected.update(&0u64.to_le_bytes()); // layouts
    let digest = *expected.finalize().as_bytes();
    assert_eq!(digest, crate::readiness_fingerprint(&schemas));
    let mut hello = vec![0x47];
    hello.extend(digest);
    let mut c = ClientRoom::new(driver(), schemas.clone(), ClientRoomConfig::default());
    assert_eq!(c.protocol_manifest().fingerprint(), digest);
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    c.signal_in_game().unwrap();
    assert_eq!(c.driver().staged_outbound[0].1.payload, hello);
    let mut s = ServerRoom::new(schemas, Default::default());
    assert_eq!(s.protocol_manifest().fingerprint(), digest);
    let mut d = driver();
    d.inbound.push_back(message(Lane::ReliableOrdered, hello));
    let k = s.mount_driver(d);
    let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    let ack = &s.mux_mut().driver_mut(k).unwrap().flushed_outbound[0].1;
    assert_eq!(ack.payload, [0x48, 3, 2, 32]);
    deliver(&mut c, ack);
    assert_eq!(c.stage(), PeerStage::InGame);
}
#[test]
fn readiness_rejects_old_protocol_and_links_below_control_mtu() {
    use reelback_core::room::SERVER_INPUT_ACK_BYTES;
    let mut c = ClientRoom::new(driver(), make_schema_table().0, ClientRoomConfig::default());
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    c.signal_in_game().unwrap();
    deliver(
        &mut c,
        &OutboundMessage::reliable_ordered(vec![0x48, 2, 2, 32]),
    );
    assert_eq!(
        c.driver().disconnected,
        [(
            SID,
            DisconnectReason::TransportFault(crate::TransportFaultKind::ProtocolMismatch)
        )]
    );
    for shrink in [false, true] {
        let mut d = driver();
        let tiny = PayloadLimits {
            max_unreliable_payload: SERVER_INPUT_ACK_BYTES - 1,
            revision: 2,
            ..Default::default()
        };
        if shrink {
            d.inbound.push_back(TransportEvent::PayloadLimitsChanged {
                session: SID,
                limits: tiny,
            });
        } else if let Some(TransportEvent::Connected { limits, .. }) = d.inbound.front_mut() {
            *limits = tiny;
        }
        d.limits = tiny;
        let mut s = ServerRoom::new(make_schema_table().0, Default::default());
        let key = s.mount_driver(d);
        let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        assert_eq!(
            s.mux_mut().driver_mut(key).unwrap().disconnected,
            [(
                SID,
                DisconnectReason::TransportFault(crate::TransportFaultKind::PayloadTooLarge)
            )]
        );
    }
}

#[test]
fn no_rtt_saturation_and_sudden_latency_drop_recover_without_receipt_progress() {
    use reelback_core::PacingSource;
    use std::collections::VecDeque;
    let mut cfg = ServerRoomConfig::default();
    cfg.input_buffer.max_future_ticks = 4;
    cfg.input_buffer.target_buffer_ticks = 9;
    let (mut server, key, _) = configured_server(cfg);
    assert_eq!(
        server
            .peer_input_buffer(SID)
            .unwrap()
            .config()
            .target_buffer_ticks,
        4
    );
    let mut c = ClientRoom::new(driver(), make_schema_table().0, ClientRoomConfig::default());
    let _ = c.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    c.signal_in_game().unwrap();
    let (_, hello) = server
        .mux_mut()
        .driver_mut(key)
        .unwrap()
        .flushed_outbound
        .pop()
        .unwrap();
    assert_eq!(
        hello.payload,
        [
            WIRE_TAG_SERVER_IN_GAME_ACK,
            crate::ROOM_PROTOCOL_VERSION,
            4,
            4
        ]
    );
    deliver(&mut c, &hello);
    c.driver_mut().flushed_outbound.clear();
    let dt = std::num::NonZeroU64::new(10_000).unwrap();
    let mut upstream = VecDeque::new();
    let mut local = 6;
    let mut credit = 1000;
    let mut slowed = false;
    for step in 0..500 {
        let now = Timestamp(step * dt.get());
        let tick = CompletedTick(step);
        server.set_simulation_tick(tick);
        // Drain the last four delayed packets together with the first zero-latency one.
        while credit >= 1000 {
            credit -= 1000;
            c.send_input(CompletedTick(local), b"x").unwrap();
            let (_, m) = c.driver_mut().staged_outbound.pop().unwrap();
            upstream.push_back(message(m.lane, m.payload));
            local += 1;
        }
        let d = server.mux_mut().driver_mut(key).unwrap();
        while upstream.len() > if step < 40 { 4 } else { 0 } {
            d.inbound.push_back(upstream.pop_front().unwrap());
        }
        let _ = server.poll(now, PollBudget::default(), &mut vec![]);
        for (_, m) in server
            .mux_mut()
            .driver_mut(key)
            .unwrap()
            .flushed_outbound
            .drain(..)
        {
            c.driver_mut()
                .inbound
                .push_back(TransportEvent::Message(InboundMessage {
                    session: SID,
                    lane: m.lane,
                    payload: m.payload,
                    received_at: now,
                }));
        }
        let _ = c.poll(now, PollBudget::default(), &mut vec![]);
        let advice = c.update_input_pacing(now, CompletedTick(local - 1), dt);
        assert_eq!(c.rtt().srtt_us(), None);
        if (4..40).contains(&step) {
            assert!(advice.saturated && advice.error_milli_ticks > 0);
            assert_eq!(advice.speed_permille, 1000);
        }
        if step == 40 {
            assert_eq!(advice.source, PacingSource::ServerInputAck);
            assert!(advice.error_milli_ticks < 0);
            assert!(
                server
                    .peer_input_buffer(SID)
                    .unwrap()
                    .peek_for_tick(CompletedTick(local - 1))
                    .is_none()
            );
        }
        slowed |= advice.speed_permille < 1000;
        credit += u64::from(advice.speed_permille);
        let consumed = server.take_peer_input(SID, tick);
        if step >= 400 {
            assert_eq!(consumed, Some(vec![b'x']));
            assert_eq!(local - 1, step + 4);
            assert_eq!(advice.speed_permille, 1000);
        }
    }
    assert!(slowed);
}

#[test]
fn rejected_feedback_is_deduplicated_independently_of_receipts() {
    use reelback_core::PacingSource;
    let (mut s, key, _) = server(1200);
    let mut c = client(DecodeBudget::default());
    let dt = std::num::NonZeroU64::new(10_000).unwrap();
    for (now, tick, fresh) in [
        (100, 94, true),
        (100, 94, false),
        (100, 95, true),
        (101, 94, false),
        (101, 96, true),
        (101, 95, false),
        (101, 140, true),
        (101, 141, true),
        (102, 140, false),
        (102, 141, false),
        (170, 164, true),
        (170, 94, false),
    ] {
        s.set_simulation_tick(CompletedTick(now));
        s.take_peer_input(SID, CompletedTick(now));
        c.send_input(CompletedTick(tick), b"x").unwrap();
        let (_, m) = c.driver_mut().staged_outbound.pop().unwrap();
        s.mux_mut()
            .driver_mut(key)
            .unwrap()
            .inbound
            .push_back(message(m.lane, m.payload));
        let _ = s.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
        let (_, ack) = s
            .mux_mut()
            .driver_mut(key)
            .unwrap()
            .flushed_outbound
            .pop()
            .unwrap();
        let previous = c.last_clock_error_milli();
        deliver(&mut c, &ack);
        let advice = c.update_input_pacing(Timestamp::ZERO, CompletedTick(tick), dt);
        assert_eq!(
            advice.source,
            if fresh {
                PacingSource::ServerInputAck
            } else {
                PacingSource::Held
            },
            "{now} / {tick}"
        );
        if !fresh {
            assert_eq!(c.last_clock_error_milli(), previous);
        }
        let buf = s.peer_input_buffer(SID).unwrap();
        assert_eq!(buf.highest_received_tick(), None);
        assert_eq!(buf.received_contiguous(), None);
        assert_eq!(buf.buffered_len(), 0);
    }
}

#[path = "wave_c.rs"]
mod wave_c;
