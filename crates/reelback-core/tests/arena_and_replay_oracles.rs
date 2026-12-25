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
    let cfg = RollbackConfig {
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
    };
    let mut session = RollbackSession::new(cfg, 0).unwrap();
    session.initialize_from_host(world).unwrap();
    ArenaRoom::new(driver, session, RepeatLastInputPredictor, 0, 4)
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
        left.poll(now, PollBudget::default(), &mut events);
        right.poll(now, PollBudget::default(), &mut events);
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
    left.poll(now, PollBudget::default(), &mut events);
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
    left.poll(now, PollBudget::default(), &mut events);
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
    arena.poll(now, PollBudget::default(), &mut events);
    client.poll(now, &mut vec![], PollBudget::default());
    let mut bytes = vec![0x61, 1, 1];
    bytes.extend(0u64.to_le_bytes());
    bytes.extend(4u16.to_le_bytes());
    bytes.extend(7u32.to_le_bytes());
    let mut spoof = bytes.clone();
    spoof[1] = 0;
    let mut truncated = bytes.clone();
    truncated[2] = 2;
    for packet in [
        OutboundMessage::fast_input(spoof, None),
        OutboundMessage::fast_input(truncated, None),
        OutboundMessage::reliable_ordered(bytes.clone()),
        OutboundMessage::fast_input([bytes.as_slice(), &[1]].concat(), None),
    ] {
        client.try_send(id, packet).unwrap();
    }
    arena.poll(now, PollBudget::default(), &mut events);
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
    arena.poll(now, PollBudget::default(), &mut events);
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
    arena.poll(now, PollBudget::default(), &mut vec![]);
    client.poll(now, &mut vec![], PollBudget::default());
    let limits = PayloadLimits {
        max_unreliable_payload: 31,
        ..PayloadLimits::default()
    };
    assert!(arena.driver_mut().set_payload_limits(id, limits));
    for input in 1..=3 {
        arena.advance_local_frame(&mut world, input, now).unwrap();
    }
    let mut events = vec![];
    client.poll(now, &mut events, PollBudget::default());
    let packet = |frames: [u64; 2]| {
        let mut bytes = vec![0x61, 0, 2];
        for f in frames {
            bytes.extend(f.to_le_bytes());
            bytes.extend(4u16.to_le_bytes());
            bytes.extend((f as u32 + 1).to_le_bytes());
        }
        bytes
    };
    assert!(matches!(
        events.last(), Some(TransportEvent::Message(m))
            if m.lane == Lane::UnreliableFast && m.payload == packet([0, 2])
    ));
    let ack = FastAckMessage::InputAck {
        membership_epoch: 1,
        contiguous_through: Some(BeforeFrame(0)),
        selective_bitmap: 2,
    };
    let mut bytes = vec![0x62, 1];
    bytes.extend(ack.into_fast_message().unwrap().payload);
    client
        .try_send(id, OutboundMessage::fast_input(bytes, None))
        .unwrap();
    arena.poll(now, PollBudget::default(), &mut vec![]);
    arena.advance_local_frame(&mut world, 4, now).unwrap();
    client.poll(now, &mut events, PollBudget::default());
    assert!(
        matches!(events.last(), Some(TransportEvent::Message(m)) if m.payload == packet([1, 3]))
    );
}
