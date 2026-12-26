//! Mode A and replay format interoperability oracles.
use reelback_core::wire::{DecodeError, EncodeError};
use reelback_core::*;

#[derive(Default, Clone)]
struct World {
    frame: u64,
    sum: u64,
    fail: bool,
}

impl RollbackBackend for World {
    type Input = u32;
    type Snapshot = Self;
    type Error = &'static str;
    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(BeforeFrame(self.frame))
    }

    fn capture(&mut self, slot: &mut Option<Self>) -> Result<(), Self::Error> {
        *slot = Some(self.clone());
        Ok(())
    }

    fn restore(&mut self, s: &Self) -> Result<(), Self::Error> {
        *self = s.clone();
        Ok(())
    }

    fn step(&mut self, frame: BeforeFrame, inputs: &[u32]) -> Result<(), Self::Error> {
        assert_eq!(frame.0, self.frame);
        self.frame += 1;
        self.sum += inputs.iter().copied().map(u64::from).sum::<u64>();
        if self.fail { Err("step") } else { Ok(()) }
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        Ok(*blake3::hash(&self.sum.to_le_bytes()).as_bytes())
    }
}

fn room<D: TransportDriver>(
    driver: D,
    local_player: usize,
    world: &mut World,
) -> ArenaRoom<D, World, RepeatLastInputPredictor> {
    let cfg = arena_config(local_player);
    let mut session = RollbackSession::new(cfg, 0).unwrap();
    session.initialize_from_host(world).unwrap();
    ArenaRoom::new(driver, session, RepeatLastInputPredictor, 0, 4)
}

fn bundle_header(sender: u8, epoch: u32, count: u8) -> Vec<u8> {
    let mut bytes = vec![WIRE_TAG_ARENA_INPUT_BUNDLE, sender];
    bytes.extend(epoch.to_le_bytes());
    bytes.push(count);
    bytes
}

fn link() -> (InMemoryServerDriver, InMemoryClientDriver, SessionId) {
    let server =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let client = server.connect_local_client(vec![]);
    let id = client.session_id();
    (server, client, id)
}

#[test]
fn late_inputs_reconcile_ack_and_compare_prefixes() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut left = room(server, 0, &mut a);
    let mut right = room(client, 1, &mut b);
    assert_eq!(
        left.bind_peer_player(id, 0),
        Err(ArenaRoomError::InvalidBinding)
    );
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    let mut events = Vec::new();
    for frame in 0..8 {
        let now = Timestamp::from_millis(16 * frame);
        let _ = left.poll(now, PollBudget::default(), &mut events);
        let _ = right.poll(now, PollBudget::default(), &mut events);
        left.advance_local_frame(&mut a, 1, now).unwrap();
        right.advance_local_frame(&mut b, 2, now).unwrap();
    }
    assert_eq!(a.sum, 24);
    assert_eq!(a.sum, b.sum);
    assert!(left.session().total_replay_steps() > 0);
    assert_eq!(
        left.session().settled_log().running_prefix(),
        right.session().settled_log().running_prefix()
    );
    assert!(left.peer_ack(id).unwrap().contiguous_through >= Some(BeforeFrame(5)));
    assert!(events.iter().any(|e| matches!(
        e,
        ArenaRoomEvent::RemoteInputReceived {
            mispredicted: true,
            ..
        }
    )));
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ArenaRoomEvent::DesyncDetected(_)))
    );
    let now = Timestamp::from_millis(200);
    let basis_token = left
        .session()
        .settled_log()
        .get(CompletedTick(5))
        .unwrap()
        .basis_token;
    // A digest from a different checkpoint basis must be ignored without a false desync.
    let mut foreign_basis = vec![WIRE_TAG_ARENA_DIGEST, 1];
    foreign_basis.extend(5u64.to_le_bytes());
    foreign_basis.extend((basis_token ^ 1).to_le_bytes());
    foreign_basis.extend([0; 32]);
    right
        .driver_mut()
        .try_send(id, OutboundMessage::fast_input(foreign_basis, None))
        .unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut events);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ArenaRoomEvent::DesyncDetected(_)))
    );

    let mut digest = vec![WIRE_TAG_ARENA_DIGEST, 1];
    digest.extend(5u64.to_le_bytes());
    digest.extend(basis_token.to_le_bytes());
    digest.extend([0; 32]);
    right
        .driver_mut()
        .try_send(id, OutboundMessage::fast_input(digest, None))
        .unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut events);
    assert!(events.iter().any(|e| matches!(
        e, ArenaRoomEvent::DesyncDetected(report) if report.detected_tick == CompletedTick(5)
    )));
    assert_eq!(
        left.advance_local_frame(&mut a, 1, now),
        Err(ArenaRoomError::Desync(DesyncPolicy::Halt))
    );
}

#[test]
fn malformed_or_spoofed_bundles_are_atomic_and_abort_is_rescued() {
    let (server, mut client, id) = link();
    let mut world = World {
        fail: true,
        ..Default::default()
    };
    let mut arena = room(server, 0, &mut world);
    arena.bind_peer_player(id, 1).unwrap();
    let now = Timestamp::from_millis(5);
    let mut events = vec![];
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    let _ = client.poll(now, &mut vec![], PollBudget::default());
    let mut bytes = bundle_header(1, arena.timeline_epoch(), 1);
    bytes.extend(0u64.to_le_bytes());
    bytes.extend(4u16.to_le_bytes());
    bytes.extend(7u32.to_le_bytes());
    let mut spoof = bytes.clone();
    spoof[1] = 0;
    let mut truncated = bytes.clone();
    truncated[6] = 2;
    for packet in [
        OutboundMessage::fast_input(spoof, None),
        OutboundMessage::fast_input(truncated, None),
        OutboundMessage::reliable_ordered(bytes.clone()),
        OutboundMessage::fast_input([bytes.as_slice(), &[1]].concat(), None),
    ] {
        client.try_send(id, packet).unwrap();
    }
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ArenaRoomEvent::RemoteInputReceived { .. }))
    );
    assert_eq!(
        arena.advance_local_frame(&mut world, 3, now),
        Err(ArenaRoomError::RollbackAborted)
    );
    assert_eq!(world.frame, 0);
    assert_eq!(world.sum, 0);
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert!(events.iter().any(|e| matches!(
        e, ArenaRoomEvent::RollbackAborted(abort) if abort.disposition == AbortDisposition::RescuedToPrePlan
    )));
}

#[test]
fn replay_snapshot_seek_range_and_budget() {
    let mut rec = ReplayRecorder::new(42, 60, [9; 32], 1024);
    rec.record_keyframe(20, b"b").unwrap();
    rec.record_input(11, 1, [2, 3]).unwrap();
    rec.record_state_delta(12, [7]).unwrap();
    rec.record_marker(12, 0x1234, []).unwrap();
    rec.record_keyframe(10, b"a").unwrap();
    rec.record_keyframe(20, b"c").unwrap();
    let bytes = rec.finalize().unwrap();
    assert_eq!(bytes, rec.finalize().unwrap());
    assert_eq!(&bytes[..10], b"RBRPLY01\x01\x00");
    let p = ReplayPlayer::from_bytes(&bytes, bytes.len()).unwrap();
    assert_eq!(p.total_records(), 6);
    assert_eq!(p.header().schema_fingerprint, [9; 32]);
    assert_eq!(p.header().tick_rate_hz, 60);
    assert_eq!(p.header().match_seed, 42);
    assert_eq!(p.seek_keyframe_at_or_before(9), None);
    assert_eq!(p.seek_keyframe_at_or_before(19), Some((4, 10, &b"a"[..])));
    assert_eq!(p.seek_keyframe_at_or_before(20), Some((5, 20, &b"c"[..])));
    assert!(matches!(
        p.records_in_tick_range(11, 12)
            .collect::<Vec<_>>()
            .as_slice(),
        [
            ReplayRecordKind::InputFrame { player: 1, .. },
            ReplayRecordKind::StateDelta { .. },
            ReplayRecordKind::EventMarker { tag: 0x1234, .. }
        ]
    ));
    let mut small = ReplayRecorder::new(0, 1, [0; 32], 101);
    small.record_keyframe(0, []).unwrap();
    assert_eq!(
        small.record_marker(0, 1, []),
        Err(EncodeError::BudgetExceeded)
    );
    assert_eq!(small.finalize().unwrap().len(), 101);
}

#[test]
fn replay_rejects_corruption_counts_truncation_trailing_and_invalid_lengths() {
    let mut rec = ReplayRecorder::new(42, 60, [0; 32], 256);
    rec.record_keyframe(3, [1, 2]).unwrap();
    let bytes = rec.finalize().unwrap();
    assert_eq!(
        ReplayPlayer::from_bytes(&bytes, bytes.len() - 1).unwrap_err(),
        DecodeError::BudgetExceeded
    );
    for n in 0..bytes.len() {
        assert!(ReplayPlayer::from_bytes(&bytes[..n], 256).is_err());
    }
    for offset in [0, 8, 10, 18, 20, 52, 56, 88, 102] {
        let mut tampered = bytes.clone();
        tampered[offset] ^= 1;
        assert!(ReplayPlayer::from_bytes(&tampered, 256).is_err());
    }
    for offset in [88, 97, 103] {
        let mut bad = bytes.clone();
        if offset == bad.len() {
            bad.push(0);
        } else {
            bad[offset] = 255;
        }
        let mut h = blake3::Hasher::new();
        h.update(b"reelback.replay.v1");
        h.update(&bad[..56]);
        h.update(&bad[88..]);
        bad[56..88].copy_from_slice(h.finalize().as_bytes());
        assert!(ReplayPlayer::from_bytes(&bad, 256).is_err());
    }
}

#[test]
fn mtu_preserves_oldest_gap_and_live_frame_and_reacts_to_ack() {
    let (server, mut client, id) = link();
    let mut world = World::default();
    let mut arena = room(server, 0, &mut world);
    arena.bind_peer_player(id, 1).unwrap();
    let now = Timestamp::from_millis(10);
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    let _ = client.poll(now, &mut vec![], PollBudget::default());
    let limits = PayloadLimits {
        max_unreliable_payload: 50,
        ..PayloadLimits::default()
    };
    assert!(arena.driver_mut().set_payload_limits(id, limits));
    for input in 1..=4 {
        arena.advance_local_frame(&mut world, input, now).unwrap();
    }
    let mut events = vec![];
    let _ = client.poll(now, &mut events, PollBudget::default());
    let epoch = arena.timeline_epoch();
    let packet = |frames: [u64; 3]| {
        let mut bytes = bundle_header(0, epoch, 3);
        for f in frames {
            bytes.extend(f.to_le_bytes());
            bytes.extend(4u16.to_le_bytes());
            bytes.extend((f as u32 + 1).to_le_bytes());
        }
        bytes
    };
    assert!(matches!(
        events.last(), Some(TransportEvent::Message(m))
            if m.lane == Lane::UnreliableFast && m.payload == packet([0, 1, 3])
    ));
    let ack = FastAckMessage::InputAck {
        membership_epoch: arena.timeline_epoch(),
        contiguous_through: Some(BeforeFrame(0)),
        selective_bitmap: 2,
    };
    let mut bytes = vec![WIRE_TAG_ARENA_INPUT_ACK, 1];
    bytes.extend(0u64.to_le_bytes());
    bytes.extend(ack.into_fast_message().unwrap().payload);
    client
        .try_send(id, OutboundMessage::fast_input(bytes, None))
        .unwrap();
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    arena.advance_local_frame(&mut world, 5, now).unwrap();
    let _ = client.poll(now, &mut events, PollBudget::default());
    assert!(
        matches!(events.last(), Some(TransportEvent::Message(m)) if m.payload == packet([1, 3, 4]))
    );
}

impl PortableCheckpoint for World {
    type Error = &'static str;
    fn checkpoint_format_tag(&self) -> &'static [u8] {
        b"world"
    }
    fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
        out.extend(self.frame.to_le_bytes());
        out.extend(self.sum.to_le_bytes());
        self.tick()
    }
    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
        self.sum = u64::MAX;
        if bytes.len() != 16 {
            return Err("truncated");
        }
        self.frame = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        self.sum = u64::from_le_bytes(bytes[8..].try_into().unwrap());
        self.tick()
    }
}
#[test]
fn early_binding_replays_in_order_and_resync_commits_only_after_success() {
    for policy in [DesyncPolicy::TriggerResync, DesyncPolicy::Halt] {
        let (server, mut client, id) = link();
        let mut world = World::default();
        let mut cfg = arena_config(0);
        cfg.desync_policy = policy;
        let mut session = RollbackSession::<World, u32>::new(cfg, 0).unwrap();
        session.initialize_from_host(&mut world).unwrap();
        let basis = session.basis();
        let mut arena =
            ArenaRoom::<_, World, _>::new(server, session, RepeatLastInputPredictor, 0, 4);
        let now = Timestamp::ZERO;
        let _ = client.poll(now, &mut vec![], PollBudget::default());
        for frame in 0..2u64 {
            let mut data = bundle_header(1, arena.timeline_epoch(), 1);
            data.extend(frame.to_le_bytes());
            data.extend(4u16.to_le_bytes());
            data.extend(7u32.to_le_bytes());
            client
                .try_send(id, OutboundMessage::fast_input(data, None))
                .unwrap();
        }
        let mut digest = vec![WIRE_TAG_ARENA_DIGEST, 1];
        digest.extend(0u64.to_le_bytes());
        digest.extend(basis.token.to_le_bytes());
        digest.extend([4u8; 32]);
        client
            .try_send(id, OutboundMessage::fast_input(digest, None))
            .unwrap();
        let mut events = vec![];
        let _ = arena.poll(now, PollBudget::default(), &mut events);
        assert!(matches!(
            events.as_slice(),
            [ArenaRoomEvent::PeerConnected { .. }]
        ));
        arena.bind_peer_player(id, 1).unwrap();
        arena.advance_local_frame(&mut world, 2, now).unwrap();
        assert_eq!(world.sum, 9);
        let ack = FastAckMessage::InputAck {
            membership_epoch: arena.timeline_epoch(),
            contiguous_through: Some(BeforeFrame(0)),
            selective_bitmap: 0,
        };
        let mut bytes = vec![WIRE_TAG_ARENA_INPUT_ACK, 1];
        bytes.extend(0u64.to_le_bytes());
        bytes.extend(ack.into_fast_message().unwrap().payload);
        client
            .try_send(id, OutboundMessage::fast_input(bytes, None))
            .unwrap();
        events.clear();
        let _ = arena.poll(now, PollBudget::default(), &mut events);
        assert!(matches!(
            events.as_slice(),
            [
                ArenaRoomEvent::RemoteInputReceived {
                    frame: BeforeFrame(0),
                    ..
                },
                ArenaRoomEvent::RemoteInputReceived {
                    frame: BeforeFrame(1),
                    ..
                },
                ArenaRoomEvent::DesyncDetected(_)
            ]
        ));
        assert_eq!(
            arena.advance_local_frame(&mut world, 1, now),
            Err(ArenaRoomError::Desync(policy))
        );
        let mut checkpoint = vec![];
        world.encode_checkpoint(&mut checkpoint).unwrap();
        let resume =
            |arena: &mut ArenaRoom<InMemoryServerDriver, World, RepeatLastInputPredictor>,
             bytes: &[u8],
             world: &mut World| {
                arena.resume_from_checkpoint(
                    world,
                    bytes,
                    None,
                    CheckpointDelayPolicy::SeedWithDefault,
                    &mut NoopTelemetrySink,
                )
            };
        if policy == DesyncPolicy::Halt {
            assert!(resume(&mut arena, &checkpoint, &mut world).is_err());
            assert_eq!(arena.session().status(), SessionStatus::Halted);
            continue;
        }
        assert!(resume(&mut arena, &[], &mut world).is_err());
        assert_eq!(world.sum, 9);
        assert_eq!(arena.session().status(), SessionStatus::Resynchronizing);
        assert_eq!(arena.session().basis(), basis);
        resume(&mut arena, &checkpoint, &mut world).unwrap();
        assert_eq!(arena.session().status(), SessionStatus::Running);
        assert_ne!(arena.session().basis(), basis);
        assert_eq!(arena.peer_ack(id).unwrap().contiguous_through, None);
        arena.advance_local_frame(&mut world, 1, now).unwrap();
    }
}
#[test]
fn arena_requires_full_ack_mtu_and_reports_failed_ack() {
    let (server, mut client, id) = link();
    let mut world = World::default();
    let mut arena = room(server, 0, &mut world);
    arena.bind_peer_player(id, 1).unwrap();
    let now = Timestamp::ZERO;
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    let _ = client.poll(now, &mut vec![], PollBudget::default());
    assert!(arena.driver_mut().set_payload_limits(
        id,
        PayloadLimits {
            max_unreliable_payload: 30,
            ..Default::default()
        }
    ));
    assert_eq!(
        arena.advance_local_frame(&mut world, 5, now),
        Err(ArenaRoomError::Send(SendError::TooLarge {
            actual: 50,
            maximum: 30
        }))
    );
    let mut bytes = bundle_header(1, arena.timeline_epoch(), 1);
    bytes.extend(0u64.to_le_bytes());
    bytes.extend(4u16.to_le_bytes());
    bytes.extend(5u32.to_le_bytes());
    client
        .try_send(id, OutboundMessage::fast_input(bytes, None))
        .unwrap();
    let mut events = Vec::new();
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert!(events.iter().any(|e| matches!(
        e,
        ArenaRoomEvent::AckRejected(_, SendError::TooLarge { actual: 31, .. })
    )));
}
#[test]
fn replay_consuming_finalization_and_borrowed_index_share_payloads() {
    let mut recorder = ReplayRecorder::new(1, 60, [0; 32], 4096);
    recorder.record_input(5, 1, [1, 2]).unwrap();
    recorder.record_marker(6, 42, [3]).unwrap();
    recorder.record_keyframe(4, [4, 5]).unwrap();
    recorder.record_state_delta(5, [6]).unwrap();
    let copy = recorder.finalize().unwrap();
    let file = recorder.into_bytes().unwrap();
    assert_eq!(file, copy);
    let player = ReplayPlayer::from_bytes(&file, 4096).unwrap();
    let (_, _, key) = player.seek_keyframe_at_or_before(4).unwrap();
    let Some(ReplayRecordRef::Keyframe {
        checkpoint_bytes, ..
    }) = player.record_ref(2)
    else {
        panic!()
    };
    assert!(std::ptr::eq(key, checkpoint_bytes));
    assert!(player.record_ref(4).is_none());
    assert_eq!(
        player
            .records_ref_in_tick_range(5, 5)
            .map(|r| r.tick())
            .collect::<Vec<_>>(),
        [5, 5]
    );
    assert_eq!(player.records_in_tick_range(4, 6).count(), 4);
}
fn arena_config(local_player: usize) -> RollbackConfig {
    RollbackConfig {
        mode: SessionMode::DeterministicRollback,
        player_count: 2,
        local_player,
        max_prediction: 4,
        max_input_delay: 2,
        initial_input_delay: 0,
        snapshot_capacity: 8,
        input_capacity: 16,
        settled_log_capacity: 32,
        digest_interval: 1,
        match_seed: 42,
        desync_policy: DesyncPolicy::Halt,
    }
}

impl EffectfulBackend<SimulationPass> for World {
    fn step_with_context(
        &mut self,
        frame: BeforeFrame,
        inputs: &[u32],
        ctx: &mut StepContext<'_, SimulationPass>,
    ) -> Result<(), Self::Error> {
        ctx.emit(
            EntityKey::new(NetworkEntityId::new(1).unwrap(), 0),
            0,
            ctx.pass,
        );
        self.step(frame, inputs)
    }
}
#[test]
fn effectful_arena_preserves_bound_ack_on_bad_checkpoint_and_resets_on_success() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut session =
        RollbackSession::<World, u32, SimulationPass>::new(arena_config(0), 0).unwrap();
    session.initialize_from_host(&mut a).unwrap();
    let mut left = ArenaRoom::<_, World, _, SimulationPass>::new(
        server,
        session,
        RepeatLastInputPredictor,
        0,
        2,
    );
    let mut right = room(client, 1, &mut b);
    let now = Timestamp::ZERO;
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    right.advance_local_frame(&mut b, 7, now).unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    left.advance_local_frame_effectful(&mut a, 5, now).unwrap();
    assert_eq!(
        left.advance_local_frame(&mut a, 99, now),
        Err(ArenaRoomError::RollbackAborted)
    );
    assert!(
        !left
            .session()
            .local_sent_history()
            .contains_key(&BeforeFrame(1))
    );
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        left.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(0))
    );
    let mut bytes = vec![];
    let (_, anchor) = left
        .session()
        .export_portable_checkpoint(&a, &mut bytes)
        .unwrap();
    assert!(
        left.resume_from_checkpoint(
            &mut a,
            &[],
            Some(anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut NoopTelemetrySink
        )
        .is_err()
    );
    assert_eq!(
        left.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(0))
    );
    left.resume_from_checkpoint(
        &mut a,
        &bytes,
        Some(anchor),
        CheckpointDelayPolicy::SeedWithDefault,
        &mut NoopTelemetrySink,
    )
    .unwrap();
    assert_eq!(*left.peer_ack(id).unwrap(), PeerInputAckState::default());
    let ready = left.drain_confirmed_effects();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].1, SimulationPass::Live);
    assert!(left.drain_confirmed_effects().is_empty());
}

// Simulate a stream driver that sends each input exactly once, even before its ACK arrives.
struct Reliable<D>(D);
impl<D: TransportDriver> TransportDriver for Reliable<D> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.0.poll(now, events, budget)
    }
    fn try_send(&mut self, id: SessionId, msg: OutboundMessage) -> Result<(), RejectedMessage> {
        self.0.try_send(id, msg)
    }
    fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> {
        let mut caps = self.0.capabilities(id)?;
        caps.unreliable = UnreliableCapability::ReliableFallback;
        Some(caps)
    }
    fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> {
        self.0.payload_limits(id)
    }
    fn telemetry(&self, id: SessionId) -> Option<TransportTelemetry> {
        self.0.telemetry(id)
    }
    fn flush(&mut self, now: Timestamp) {
        self.0.flush(now);
    }
    fn disconnect(&mut self, id: SessionId, reason: DisconnectReason) {
        self.0.disconnect(id, reason);
    }
}
#[test]
fn reliable_fallback_drains_seeded_delay_before_receiver_binding() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut receiver = room(server, 0, &mut a);
    let mut sender = room(Reliable(client), 1, &mut b);
    let now = Timestamp::ZERO;
    sender.bind_peer_player(id, 0).unwrap();
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    sender.increase_input_delay(2);
    sender.advance_local_frame(&mut b, 9, now).unwrap();
    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(2))
    );
    let mut events = vec![];
    let _ = receiver.poll(now, PollBudget::default(), &mut events);
    assert_eq!(events.len(), 1);
    receiver.bind_peer_player(id, 1).unwrap();
    for _ in 0..3 {
        receiver.advance_local_frame(&mut a, 1, now).unwrap();
    }
    assert_eq!(a.sum, 12);
    assert_eq!(
        receiver.session().frontier().committed,
        Some(CompletedTick(2))
    );
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        sender.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(2))
    );
}

fn resume_at<D: TransportDriver>(
    arena: &mut ArenaRoom<D, World, RepeatLastInputPredictor>,
    world: &mut World,
    frame: u64,
    same_basis: bool,
) {
    let mut bytes = vec![];
    World {
        frame,
        ..World::default()
    }
    .encode_checkpoint(&mut bytes)
    .unwrap();
    let anchor = same_basis.then_some(CheckpointAnchor {
        basis: arena.session().basis(),
        running_prefix: [0; 32],
    });
    arena
        .resume_from_checkpoint(
            world,
            &bytes,
            anchor,
            CheckpointDelayPolicy::SeedWithDefault,
            &mut NoopTelemetrySink,
        )
        .unwrap();
}

#[test]
fn queued_bundles_and_acks_cannot_cross_an_arena_epoch() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut left = room(server, 0, &mut a);
    let mut right = room(client, 1, &mut b);
    let now = Timestamp::ZERO;
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    let old = left.timeline_epoch();
    assert_ne!(old, 0);
    left.advance_local_frame(&mut a, 1, now).unwrap();
    // Queue an ACK for frame zero and a conflicting bundle on the same driver.
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    right.advance_local_frame(&mut b, 99, now).unwrap();
    assert!(
        left.resume_from_checkpoint(
            &mut a,
            &[],
            None,
            CheckpointDelayPolicy::NoLocalSeed,
            &mut NoopTelemetrySink
        )
        .is_err()
    );
    assert_eq!(left.timeline_epoch(), old);
    resume_at(&mut left, &mut a, 0, false);
    resume_at(&mut right, &mut b, 0, false);
    assert_ne!(left.timeline_epoch(), old);
    assert_eq!(left.timeline_epoch(), right.timeline_epoch());
    // Make the old ACK numerically plausible before polling it.
    left.advance_local_frame(&mut a, 2, now).unwrap();
    let mut events = vec![];
    let _ = left.poll(now, PollBudget::default(), &mut events);
    assert!(events.is_empty());
    assert_eq!(left.peer_ack(id), Some(&PeerInputAckState::default()));
    assert_eq!(left.session().all_players_confirmed_through(), None);
    right.advance_local_frame(&mut b, 7, now).unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut events);
    left.advance_local_frame(&mut a, 3, now).unwrap();
    assert_eq!(a.sum, 19);
    let _ = right.poll(now, PollBudget::default(), &mut events);
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(
                e,
                ArenaRoomEvent::RemoteInputReceived {
                    player_idx: 0,
                    frame: BeforeFrame(0),
                    ..
                }
            ))
            .count(),
        1 // Redundant bundles cannot publish a second insertion.
    );
}

#[test]
fn selective_ack_uses_receivers_checkpoint_origin_even_on_asymmetric_resume() {
    for both in [true, false] {
        let (server, client, id) = link();
        let (mut a, mut b) = (World::default(), World::default());
        let mut sender = room(server, 0, &mut a);
        let mut receiver = room(client, 1, &mut b);
        let now = Timestamp::ZERO;
        sender.bind_peer_player(id, 1).unwrap();
        receiver.bind_peer_player(id, 0).unwrap();
        let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
        let _ = receiver.poll(now, PollBudget::default(), &mut vec![]);
        if both {
            resume_at(&mut sender, &mut a, 2, true);
        }
        resume_at(&mut receiver, &mut b, 2, true);
        assert_eq!(receiver.session().basis().origin_frame, BeforeFrame(0));
        assert_eq!(receiver.session().input_window_origin(), BeforeFrame(2));
        assert_eq!(receiver.timeline_epoch(), sender.timeline_epoch());
        sender.increase_input_delay(2);
        for _ in 0..if both { 1 } else { 3 } {
            sender.advance_local_frame(&mut a, 4, now).unwrap();
        }
        // Drop all redundancy, forwarding only the live sample for frame four.
        let mut packets = Vec::new();
        let _ = receiver
            .driver_mut()
            .poll(now, &mut packets, PollBudget::default());
        let Some(TransportEvent::Message(packet)) = packets.last() else {
            panic!()
        };
        let live = &packet.payload[packet.payload.len() - 14..];
        assert_eq!(live[..8], 4u64.to_le_bytes());
        let mut data = bundle_header(0, sender.timeline_epoch(), 1);
        data.extend(live);
        sender
            .driver_mut()
            .try_send(id, OutboundMessage::fast_input(data, None))
            .unwrap();
        let _ = receiver.poll(now, PollBudget::default(), &mut vec![]);
        let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
        let ack = sender.peer_ack(id).unwrap();
        assert_eq!(ack.contiguous_through, None);
        assert_eq!(ack.window_origin, Some(BeforeFrame(2)));
        assert_eq!(ack.selective_bitmap, 1 << 2);
        assert!(!ack.is_acked(sender.session().input_window_origin(), BeforeFrame(2)));
        assert!(ack.is_acked(sender.session().input_window_origin(), BeforeFrame(4)));
        sender.advance_local_frame(&mut a, 5, now).unwrap();
        let mut events = vec![];
        let _ = receiver.poll(now, PollBudget::default(), &mut events);
        let frames: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                ArenaRoomEvent::RemoteInputReceived { frame, .. } => Some(frame.get()),
                _ => None,
            })
            .collect();
        assert_eq!(frames, [2, 3, 5]);
    }
}

#[test]
fn one_sided_reliable_resume_preserves_delivered_future_inputs_in_lockstep() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut session = RollbackSession::<World, u32>::new(
        RollbackConfig {
            max_prediction: 0,
            ..arena_config(0)
        },
        0,
    )
    .unwrap();
    session.initialize_from_host(&mut a).unwrap();
    let mut receiver =
        ArenaRoom::<_, World, _>::new(server, session, RepeatLastInputPredictor, 0, 4);
    let mut sender = room(Reliable(client), 1, &mut b);
    receiver.bind_peer_player(id, 1).unwrap();
    sender.bind_peer_player(id, 0).unwrap();
    let now = Timestamp::ZERO;
    let _ = receiver.poll(now, PollBudget::default(), &mut vec![]);
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    resume_at(&mut sender, &mut b, 9, true);
    for value in 9..=12 {
        sender.advance_local_frame(&mut b, value, now).unwrap();
    }
    let _ = receiver.poll(now, PollBudget::default(), &mut vec![]);
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(12))
    );
    resume_at(&mut receiver, &mut a, 10, true);
    assert!(matches!(
        receiver
            .session()
            .build_input_ack_for(1, receiver.timeline_epoch()),
        Some(FastAckMessage::InputAck {
            contiguous_through: Some(BeforeFrame(12)),
            ..
        })
    ));
    for frame in 10..=12 {
        let outcome = receiver.advance_local_frame(&mut a, 1, now).unwrap();
        assert!(
            matches!(outcome, AdvanceOutcome::Advanced { stepped_frame, .. }
            if stepped_frame == BeforeFrame(frame))
        );
    }
    assert_eq!(a.sum, 36);
    assert_eq!(
        receiver.session().frontier().committed,
        Some(CompletedTick(12))
    );
}

#[test]
fn reliable_handoff_restarts_once_for_a_new_window_with_a_gap() {
    let (mut driver, client, id) = link();
    let mut world = World::default();
    let mut sender = room(Reliable(client), 1, &mut world);
    let now = Timestamp::ZERO;
    sender.bind_peer_player(id, 0).unwrap();
    let _ = driver.poll(now, &mut vec![], PollBudget::default());
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    sender.increase_input_delay(2);
    sender.advance_local_frame(&mut world, 2, now).unwrap();
    let _ = driver.poll(now, &mut vec![], PollBudget::default());
    let epoch = sender.timeline_epoch();
    let ack = |driver: &mut InMemoryServerDriver, origin: u64, through, bitmap| {
        let mut bytes = vec![WIRE_TAG_ARENA_INPUT_ACK, 0];
        bytes.extend(origin.to_le_bytes());
        bytes.extend(
            FastAckMessage::InputAck {
                membership_epoch: epoch,
                contiguous_through: through,
                selective_bitmap: bitmap,
            }
            .into_fast_message()
            .unwrap()
            .payload,
        );
        driver
            .try_send(id, OutboundMessage::fast_input(bytes, None))
            .unwrap();
    };
    // A normal ACK can lag queued TCP data. The cursor must stay at frame two.
    ack(&mut driver, 0, Some(BeforeFrame(0)), 0);
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(2))
    );
    // The new checkpoint window reports frame two but lacks one. A stale
    // pre-resume ACK must not cover the gap, even if it arrives last.
    ack(&mut driver, 1, None, 2);
    ack(&mut driver, 0, Some(BeforeFrame(2)), 0);
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    let sent_frames = |driver: &mut InMemoryServerDriver| {
        let mut events = vec![];
        let _ = driver.poll(now, &mut events, PollBudget::default());
        events
            .iter()
            .filter_map(|event| match event {
                TransportEvent::Message(msg) if msg.payload[0] == WIRE_TAG_ARENA_INPUT_BUNDLE => {
                    assert_eq!(msg.payload[6], 1);
                    Some(u64::from_le_bytes(msg.payload[7..15].try_into().unwrap()))
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    sender.advance_local_frame(&mut world, 3, now).unwrap();
    assert_eq!(sent_frames(&mut driver), [1, 3]);
    ack(&mut driver, 1, None, 2);
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    sender.advance_local_frame(&mut world, 4, now).unwrap();
    assert_eq!(sent_frames(&mut driver), [4]);
}

#[test]
fn asym_p1_checkpoint_resume_first_input_ack_preserves_reliable_cursor_zero_double_arq() {
    let (mut driver, client, id) = link();
    let mut world = World::default();
    let mut sender = room(Reliable(client), 1, &mut world);
    let now = Timestamp::ZERO;
    sender.bind_peer_player(id, 0).unwrap();
    let _ = driver.poll(now, &mut vec![], PollBudget::default());
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);

    // Resume from a non-zero checkpoint (`origin = 10`) on `ReliableFallback` (TCP/WS).
    resume_at(&mut sender, &mut world, 10, true);
    for frame in 10..=12 {
        sender.advance_local_frame(&mut world, frame, now).unwrap();
    }
    let _ = driver.poll(now, &mut vec![], PollBudget::default());
    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(12))
    );

    // First `InputAck` arrives with matching `origin = 10` (contiguous_through = 10):
    // MUST NOT treat `10 > 0` as a window reset and wipe `last_sent_reliable`!
    let epoch = sender.timeline_epoch();
    let mut bytes = vec![WIRE_TAG_ARENA_INPUT_ACK, 0];
    bytes.extend(10u64.to_le_bytes());
    bytes.extend(
        FastAckMessage::InputAck {
            membership_epoch: epoch,
            contiguous_through: Some(BeforeFrame(10)),
            selective_bitmap: 0,
        }
        .into_fast_message()
        .unwrap()
        .payload,
    );
    driver
        .try_send(id, OutboundMessage::fast_input(bytes, None))
        .unwrap();
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);

    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(12)),
        "first ACK at matching non-zero checkpoint origin must preserve reliable cursor"
    );

    // Advancing frame 13 MUST send ONLY frame [13] (zero double-ARQ re-send of 11, 12!).
    sender.advance_local_frame(&mut world, 13, now).unwrap();
    let mut events = vec![];
    let _ = driver.poll(now, &mut events, PollBudget::default());
    let sent_frames: Vec<u64> = events
        .iter()
        .filter_map(|event| match event {
            TransportEvent::Message(msg) if msg.payload[0] == WIRE_TAG_ARENA_INPUT_BUNDLE => {
                assert_eq!(msg.payload[6], 1);
                Some(u64::from_le_bytes(msg.payload[7..15].try_into().unwrap()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(sent_frames, [13]);
}

fn deliver_input(
    driver: &mut impl TransportDriver,
    id: SessionId,
    player: u8,
    epoch: u32,
    frame: u64,
    value: u32,
) {
    let mut bytes = bundle_header(player, epoch, 1);
    bytes.extend(frame.to_le_bytes());
    bytes.extend(4u16.to_le_bytes());
    bytes.extend(value.to_le_bytes());
    driver
        .try_send(id, OutboundMessage::fast_input(bytes, None))
        .unwrap();
}

#[test]
fn reliable_lockstep_keeps_one_shot_inputs_across_resync_and_failed_restore() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut session = RollbackSession::<World, u32>::new(
        RollbackConfig {
            desync_policy: DesyncPolicy::TriggerResync,
            max_prediction: 0,
            ..arena_config(0)
        },
        0,
    )
    .unwrap();
    session.initialize_from_host(&mut a).unwrap();
    session.record_desync_detected();
    assert_eq!(session.status(), SessionStatus::Resynchronizing);
    let mut receiver =
        ArenaRoom::<_, World, _>::new(Reliable(server), session, RepeatLastInputPredictor, 0, 4);
    let mut sender = room(Reliable(client), 1, &mut b);
    receiver.bind_peer_player(id, 1).unwrap();
    sender.bind_peer_player(id, 0).unwrap();
    let now = Timestamp::ZERO;
    let _ = receiver.poll(now, PollBudget::default(), &mut vec![]);
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    for value in 1..=3 {
        sender.advance_local_frame(&mut b, value, now).unwrap();
    }
    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(2))
    );
    let _ = receiver.poll(now, PollBudget::default(), &mut vec![]);
    assert!(
        receiver
            .resume_from_checkpoint(
                &mut a,
                &[],
                None,
                CheckpointDelayPolicy::SeedWithDefault,
                &mut NoopTelemetrySink
            )
            .is_err()
    );
    resume_at(&mut receiver, &mut a, 0, true);
    for f in 0..3 {
        assert!(
            matches!(receiver.advance_local_frame(&mut a,1,now).unwrap(),AdvanceOutcome::Advanced{stepped_frame,..} if stepped_frame==BeforeFrame(f))
        );
    }
    assert_eq!(a.sum, 9);
}

#[test]
fn lockstep_three_player_equivocation_survives_digest_loss_and_pinpoints_tick() {
    let (server, mut p1, id1) = link();
    let mut p2 = server.connect_local_client(vec![]);
    let id2 = p2.session_id();
    let cfg = RollbackConfig {
        player_count: 3,
        max_prediction: 0,
        desync_policy: DesyncPolicy::DetectAndReport,
        ..arena_config(0)
    };
    let mut a = World::default();
    let mut b = World::default();
    let mut s = RollbackSession::<World, u32>::new(cfg, 0).unwrap();
    s.initialize_from_host(&mut a).unwrap();
    let mut other = RollbackSession::<World, u32>::new(cfg, 0).unwrap();
    other.initialize_from_host(&mut b).unwrap();
    let mut room = ArenaRoom::<_, World, _>::new(server, s, RepeatLastInputPredictor, 0, 4);
    room.bind_peer_player(id1, 1).unwrap();
    room.bind_peer_player(id2, 2).unwrap();
    let now = Timestamp::ZERO;
    let mut events = vec![];
    let _ = room.poll(now, PollBudget::default(), &mut events);
    let _ = p1.poll(now, &mut vec![], PollBudget::default());
    let _ = p2.poll(now, &mut vec![], PollBudget::default());
    let mut prefixes = vec![];
    for f in 0..6u64 {
        deliver_input(&mut p1, id1, 1, room.timeline_epoch(), f, 3);
        deliver_input(&mut p2, id2, 2, room.timeline_epoch(), f, 4);
        let _ = room.poll(now, PollBudget::default(), &mut events);
        room.advance_local_frame(&mut a, 1, now).unwrap();
        other.submit_local_input(1).unwrap();
        other.receive_remote_input(1, BeforeFrame(f), 3);
        other.receive_remote_input(2, BeforeFrame(f), if f == 2 { 40 } else { 4 });
        other
            .execute_advance(&mut b, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
        let entry = other.settled_log().latest().unwrap();
        prefixes.push((entry.tick, entry.cumulative_prefix));
        // Drop every even digest, including the first divergent sample.
        if f % 2 == 1 {
            let mut packet = vec![WIRE_TAG_ARENA_DIGEST, 1];
            packet.extend(f.to_le_bytes());
            packet.extend(entry.basis_token.to_le_bytes());
            packet.extend(entry.cumulative_prefix);
            p1.try_send(id1, OutboundMessage::fast_input(packet, None))
                .unwrap();
        }
    }
    let _ = room.poll(now, PollBudget::default(), &mut events);
    assert_eq!(
        events.iter().find_map(|e| match e {
            ArenaRoomEvent::DesyncDetected(r) => Some(r.detected_tick),
            _ => None,
        }),
        Some(CompletedTick(3))
    );
    assert_eq!(
        room.session()
            .settled_log()
            .locate_first_divergence(other.basis().token, &prefixes),
        Some(CompletedTick(2))
    );
}

#[test]
fn unbound_flood_disconnects_then_rebinds_a_fresh_generation() {
    let (server, mut old, id) = link();
    let mut world = World::default();
    let mut arena = room(server, 0, &mut world);
    let now = Timestamp::ZERO;
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    let _ = old.poll(now, &mut vec![], PollBudget::default());
    for f in 0..33 {
        deliver_input(&mut old, id, 1, arena.timeline_epoch(), f, 99);
    }
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    let mut disconnected = vec![];
    let _ = old.poll(now, &mut disconnected, PollBudget::default());
    assert!(disconnected.iter().any(|e| matches!(
        e,
        TransportEvent::Disconnected {
            reason: DisconnectReason::TransportFault(413),
            ..
        }
    )));
    for _ in 0..2 {
        let mut client = arena.driver_mut().connect_local_client(vec![]);
        let fresh = client.session_id();
        assert_ne!(id, fresh);
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        let _ = client.poll(now, &mut vec![], PollBudget::default());
        arena.bind_peer_player(fresh, 1).unwrap();
        assert_eq!(arena.peer_ack(fresh).unwrap().last_sent_reliable, None);
        client.disconnect(fresh, DisconnectReason::TransportFault(7));
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        assert!(arena.peer_ack(fresh).is_none());
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Run(u8);
impl InputCodec<Run> for Run {
    fn encode_input(input: &Run, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.resize(usize::from(input.0), 1);
        Ok(())
    }
    fn decode_input(bytes: &[u8]) -> Result<Run, DecodeError> {
        if bytes.iter().any(|v| *v != 1) {
            return Err(DecodeError::ValueOutOfRange);
        }
        Ok(Self(
            u8::try_from(bytes.len()).map_err(|_| DecodeError::ValueOutOfRange)?,
        ))
    }
}
#[derive(Clone, Default)]
struct Runs(Vec<Vec<Run>>);
impl RollbackBackend for Runs {
    type Input = Run;
    type Snapshot = Self;
    type Error = ();
    fn tick(&self) -> Result<BeforeFrame, ()> {
        Ok(BeforeFrame(self.0.len() as u64))
    }
    fn capture(&mut self, slot: &mut Option<Self>) -> Result<(), ()> {
        *slot = Some(self.clone());
        Ok(())
    }
    fn restore(&mut self, s: &Self) -> Result<(), ()> {
        self.clone_from(s);
        Ok(())
    }
    fn step(&mut self, frame: BeforeFrame, inputs: &[Run]) -> Result<(), ()> {
        assert_eq!(frame, self.tick()?);
        self.0.push(inputs.to_vec());
        Ok(())
    }
    fn state_digest(&self) -> Result<[u8; 32], ()> {
        let bytes = self.0.iter().flatten().map(|i| i.0).collect::<Vec<_>>();
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}
#[test]
fn staggered_start_variable_and_empty_inputs_under_loss_and_asymmetric_delay() {
    let (mut server, client, id) = link();
    let mut a = Runs::default();
    let mut b = Runs::default();
    let make = |p, host: &mut Runs| {
        let mut session = RollbackSession::<Runs, Run>::new(
            RollbackConfig {
                initial_input_delay: p as u8,
                ..arena_config(p)
            },
            Run(3),
        )
        .unwrap();
        session.initialize_from_host(host).unwrap();
        session
    };
    let now = Timestamp::ZERO;
    let _ = server.poll(now, &mut vec![], PollBudget::default());
    let mut left =
        ArenaRoom::<_, Runs, _>::new(server, make(0, &mut a), RepeatLastInputPredictor, Run(3), 4);
    let mut right =
        ArenaRoom::<_, Runs, _>::new(client, make(1, &mut b), RepeatLastInputPredictor, Run(3), 4);
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    for mtu in [31, 49, 50] {
        assert!(left.driver_mut().set_payload_limits(
            id,
            PayloadLimits {
                max_unreliable_payload: mtu,
                ..Default::default()
            }
        ));
        if mtu < 50 {
            assert_eq!(
                left.advance_local_frame(&mut a, Run(0), now),
                Err(ArenaRoomError::Send(SendError::TooLarge {
                    actual: 50,
                    maximum: mtu
                }))
            );
        }
    }
    for n in 0..4 {
        left.advance_local_frame(&mut a, Run(n), now).unwrap();
    }
    assert_eq!(
        left.advance_local_frame(&mut a, Run(4), now).unwrap(),
        AdvanceOutcome::WaitingForInputs
    );
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    for n in 0..4 {
        right.advance_local_frame(&mut b, Run(5 + n), now).unwrap();
    }
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    for tick in 4..16 {
        if tick == 7 {
            left.increase_input_delay(2);
        }
        let now = Timestamp::from_millis(5000 + tick * 17);
        let _ = right.poll(now, PollBudget::default(), &mut vec![]);
        let _ = left.poll(now, PollBudget::default(), &mut vec![]);
        left.advance_local_frame(&mut a, Run((tick % 6) as u8), now)
            .unwrap();
        if tick == 8 {
            let _ = right
                .driver_mut()
                .poll(now, &mut vec![], PollBudget::default());
        }
        right.advance_local_frame(&mut b, Run(1), now).unwrap();
    }
    assert_eq!(a.0[0], [Run(0), Run(3)]);
    assert_eq!(a.0[7][0], Run(3));
    assert_eq!(a.0[8][0], Run(3));
    assert_eq!(a.0, b.0);
    assert_eq!(a.0.len(), 16);
    assert!(left.session().total_replay_steps() > 0);
}

#[test]
fn invalid_effectful_call_does_not_select_api_mode() {
    let mut world = World::default();
    let mut session =
        RollbackSession::<World, u32, SimulationPass>::new(arena_config(0), 0).unwrap();
    assert_eq!(
        session
            .execute_advance_effectful(
                &mut world,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink
            )
            .unwrap_err()
            .disposition,
        AbortDisposition::CleanPreMutation
    );
    session.initialize_from_host(&mut world).unwrap();
    session.submit_local_input(1).unwrap();
    session
        .execute_advance(
            &mut world,
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        )
        .unwrap();
}
#[test]
fn reliable_future_inputs_survive_tight_recovery_window() {
    let (server, mut client, id) = link();
    let mut world = World::default();
    let mut session = RollbackSession::<World, u32>::new(
        RollbackConfig {
            input_capacity: 8,
            max_prediction: 0,
            desync_policy: DesyncPolicy::TriggerResync,
            ..arena_config(0)
        },
        0,
    )
    .unwrap();
    session.initialize_from_host(&mut world).unwrap();
    session.record_desync_detected();
    let mut arena =
        ArenaRoom::<_, World, _>::new(Reliable(server), session, RepeatLastInputPredictor, 0, 1);
    arena.bind_peer_player(id, 1).unwrap();
    for f in 0..24 {
        deliver_input(&mut client, id, 1, arena.timeline_epoch(), f, 2);
    }
    let now = Timestamp::ZERO;
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    resume_at(&mut arena, &mut world, 0, true);
    let mut evs = vec![];
    for _ in 0..24 {
        assert!(matches!(
            arena.advance_local_frame(&mut world, 1, now).unwrap(),
            AdvanceOutcome::Advanced { .. }
        ));
        let _ = arena.poll(now, PollBudget::default(), &mut evs);
    }
    assert_eq!(world.sum, 72);
    assert_eq!(
        evs.iter()
            .filter(|e| matches!(e, ArenaRoomEvent::RemoteInputReceived { .. }))
            .count(),
        24
    );
}
#[test]
fn reliable_rebind_after_trim_requires_checkpoint() {
    let (server, mut client, id) = link();
    let mut world = World::default();
    let mut arena = room(Reliable(server), 0, &mut world);
    arena.bind_peer_player(id, 1).unwrap();
    let now = Timestamp::ZERO;
    for f in 0..68 {
        deliver_input(&mut client, id, 1, arena.timeline_epoch(), f, 2);
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        arena.advance_local_frame(&mut world, 1, now).unwrap();
        let _ = client.poll(now, &mut vec![], PollBudget::default());
    }
    client.disconnect(id, DisconnectReason::LocalClose(0));
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    let fresh = arena.driver_mut().0.connect_local_client(vec![]);
    assert_eq!(
        arena.bind_peer_player(fresh.session_id(), 1),
        Err(ArenaRoomError::NeedsResync)
    );
}
#[test]
fn reliable_same_basis_restore_does_not_resend_future_frames() {
    let (mut server, client, id) = link();
    let mut world = World::default();
    let mut arena = room(Reliable(client), 1, &mut world);
    arena.bind_peer_player(id, 0).unwrap();
    let now = Timestamp::ZERO;
    arena.increase_input_delay(2);
    arena.advance_local_frame(&mut world, 7, now).unwrap();
    let _ = server.poll(now, &mut vec![], PollBudget::default());
    resume_at(&mut arena, &mut world, 0, true);
    assert_eq!(
        arena.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(2))
    );
    arena.advance_local_frame(&mut world, 7, now).unwrap();
    let mut evs = vec![];
    let _ = server.poll(now, &mut evs, PollBudget::default());
    assert!(!evs.iter().any(
        |e| matches!(e,TransportEvent::Message(m) if m.payload[0]==WIRE_TAG_ARENA_INPUT_BUNDLE)
    ));
}

#[test]
fn reliable_conflicts_and_future_overflow_disconnect_without_extra_insertions() {
    for (frame, count, code) in [(0, 2, 409), (100, 2, 409), (100, 33, 413)] {
        let (server, mut client, id) = link();
        let mut world = World::default();
        let mut arena = room(Reliable(server), 0, &mut world);
        arena.bind_peer_player(id, 1).unwrap();
        let now = Timestamp::ZERO;
        for n in 0..count {
            deliver_input(
                &mut client,
                id,
                1,
                arena.timeline_epoch(),
                if code == 413 { frame + n } else { frame },
                n as u32,
            );
        }
        let mut events = vec![];
        let _ = arena.poll(now, PollBudget::default(), &mut events);
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, ArenaRoomEvent::RemoteInputReceived { .. }))
                .count(),
            usize::from(frame == 0)
        );
        assert!(arena.peer_ack(id).is_none());
        let mut received = vec![];
        let _ = client.poll(now, &mut received, PollBudget::default());
        assert!(received.iter().any(|ev|matches!(ev,TransportEvent::Disconnected{reason:DisconnectReason::TransportFault(c),..} if *c==code)));
    }
}
