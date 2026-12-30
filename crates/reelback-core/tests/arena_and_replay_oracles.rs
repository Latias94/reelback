//! Mode A and replay format interoperability oracles.
use reelback_core::wire::{DecodeError, EncodeError};
use reelback_core::wire_tags::*;
use reelback_core::{
    AppMessage, ArenaPacing, ArenaRoom, ArenaRoomConfig, ArenaRoomError, ArenaRoomEvent,
    BeforeFrame, ClientAsDriver, ClientTransport, ClientTransportEvent, CompletedTick,
    DisconnectReason, EntityKey, FastAckMessage, InMemoryClientDriver, InMemoryConfig,
    InMemoryServerDriver, InboundMessage, InputCodec, Lane, NetDbgBitProfiler, NetworkEntityId,
    NoopTelemetrySink, OutboundMessage, Payload, PayloadLimits, PeerId, PeerInputAckState,
    PlayerSlot, PollBudget, PollOutcome, RejectedMessage, ReplayPlayer, ReplayRecordKind,
    ReplayRecordRef, ReplayRecorder, SendError, SequentialAuthHook, SessionId, StageDigestEntry,
    TelemetryEvent, TelemetrySink, Timestamp, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry, UnreliableCapability, rollback::*,
};

#[derive(Default, Clone)]
struct World {
    frame: u64,
    sum: u64,
    fail: bool,
    fail_restore: bool,
}

impl RollbackBackend for World {
    type Effect = SimulationPass;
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
        if self.fail_restore {
            return Err("restore");
        }
        *self = s.clone();
        Ok(())
    }

    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[u32],
        ctx: &mut StepContext<'_, SimulationPass>,
    ) -> Result<(), Self::Error> {
        ctx.emit(
            EntityKey::new(NetworkEntityId::new(1).unwrap(), 0),
            0,
            ctx.pass(),
        );
        assert_eq!(frame.0, self.frame);
        self.frame += 1;
        self.sum += inputs.iter().copied().map(u64::from).sum::<u64>();
        ctx.record_stage_digest(4, if self.sum == 3 { [1; 32] } else { [2; 32] });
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
) -> ArenaRoom<D, World, u32, SimulationPass> {
    let cfg = arena_config(local_player);
    let mut session = DeterministicSession::new(cfg, 0).unwrap();
    session.initialize(world, 42).unwrap();
    ArenaRoom::new(driver, session, RepeatLastInputPredictor, 4)
}

fn bundle_header(sender: u8, epoch: u32, count: u8) -> Vec<u8> {
    let mut bytes = vec![WIRE_TAG_ARENA_INPUT_BUNDLE, sender];
    bytes.extend(epoch.to_le_bytes());
    bytes.push(count);
    bytes
}

fn link() -> (
    InMemoryServerDriver,
    ClientAsDriver<InMemoryClientDriver>,
    SessionId,
) {
    let mut server =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let _ = server.poll(
        Timestamp::ZERO,
        &mut vec![],
        PollBudget {
            max_events: 0,
            max_bytes: 0,
        },
    );
    (server, ClientAsDriver::new(client), id)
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
        .try_send(id, OutboundMessage::fast_input(foreign_basis, None), now)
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
        .try_send(id, OutboundMessage::fast_input(digest, None), now)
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
        client.try_send(id, packet, now).unwrap();
    }
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ArenaRoomEvent::RemoteInputReceived { .. }))
    );
    assert!(
        matches!(arena.advance_local_frame(&mut world, 3, now),Err(ArenaRoomError::RollbackAborted(abort)) if abort.disposition==AbortDisposition::RescuedToPrePlan)
    );
    assert_eq!(world.frame, 0);
    assert_eq!(world.sum, 0);
    let _ = arena.poll(now, PollBudget::default(), &mut events);
}

#[test]
fn replay_snapshot_seek_range_and_budget() {
    let mut rec = ReplayRecorder::new(42, 60, [9; 32], 1024).unwrap();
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
    let mut small = ReplayRecorder::new(0, 1, [0; 32], 101).unwrap();
    small.record_keyframe(0, []).unwrap();
    assert_eq!(
        small.record_marker(0, 1, []),
        Err(EncodeError::BudgetExceeded)
    );
    assert_eq!(small.finalize().unwrap().len(), 101);
}

#[test]
fn replay_rejects_corruption_counts_truncation_trailing_and_invalid_lengths() {
    let mut rec = ReplayRecorder::new(42, 60, [0; 32], 256).unwrap();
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
        .try_send(id, OutboundMessage::fast_input(bytes, None), now)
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
        let mut session = DeterministicSession::<World, u32, SimulationPass>::new(cfg, 0).unwrap();
        session.initialize(&mut world, 42).unwrap();
        let basis = session.basis();
        let mut arena = ArenaRoom::new(server, session, RepeatLastInputPredictor, 4);
        let now = Timestamp::ZERO;
        let _ = client.poll(now, &mut vec![], PollBudget::default());
        for frame in 0..2u64 {
            let mut data = bundle_header(1, arena.timeline_epoch(), 1);
            data.extend(frame.to_le_bytes());
            data.extend(4u16.to_le_bytes());
            data.extend(7u32.to_le_bytes());
            client
                .try_send(id, OutboundMessage::fast_input(data, None), now)
                .unwrap();
        }
        let mut digest = vec![WIRE_TAG_ARENA_DIGEST, 1];
        digest.extend(0u64.to_le_bytes());
        digest.extend(basis.token.to_le_bytes());
        digest.extend([4u8; 32]);
        client
            .try_send(id, OutboundMessage::fast_input(digest, None), now)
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
            .try_send(id, OutboundMessage::fast_input(bytes, None), now)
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
            Err(if policy == DesyncPolicy::TriggerResync {
                ArenaRoomError::NeedsResync(ResyncReason::Desync)
            } else {
                ArenaRoomError::Desync(policy)
            })
        );
        let mut checkpoint = vec![];
        world.encode_checkpoint(&mut checkpoint).unwrap();
        let resume = |arena: &mut ArenaRoom<InMemoryServerDriver, World, u32, SimulationPass>,
                      bytes: &[u8],
                      world: &mut World| {
            arena.resume_from_checkpoint(world, bytes, None, CheckpointDelayPolicy::SeedWithDefault)
        };
        if policy == DesyncPolicy::Halt {
            assert!(resume(&mut arena, &checkpoint, &mut world).is_err());
            assert_eq!(arena.session().status(), SessionStatus::Halted);
            continue;
        }
        assert!(resume(&mut arena, &[], &mut world).is_err());
        assert_eq!(world.sum, 9);
        assert_eq!(
            arena.session().status(),
            SessionStatus::Resynchronizing(ResyncReason::Desync)
        );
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
        .try_send(id, OutboundMessage::fast_input(bytes, None), now)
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
    let mut recorder = ReplayRecorder::new(1, 60, [0; 32], 4096).unwrap();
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
            .records_in_tick_range(5, 5)
            .map(|r| r.tick())
            .collect::<Vec<_>>(),
        [5, 5]
    );
    assert_eq!(player.records_in_tick_range(4, 6).count(), 4);
}
fn arena_config(local_player: usize) -> RollbackConfig {
    RollbackConfig {
        player_count: 2,
        local_player,
        max_prediction: 4,
        max_input_delay: 2,
        initial_input_delay: 0,
        snapshot_capacity: 8,
        input_capacity: 16,
        settled_log_capacity: 32,
        digest_interval: ::core::num::NonZeroU32::new(1),
        desync_policy: DesyncPolicy::Halt,
    }
}

#[test]
fn effectful_arena_preserves_bound_ack_on_bad_checkpoint_and_resets_on_success() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut session =
        DeterministicSession::<World, u32, SimulationPass>::new(arena_config(0), 0).unwrap();
    session.initialize(&mut a, 42).unwrap();
    let mut left = ArenaRoom::new(server, session, RepeatLastInputPredictor, 2);
    let mut right = room(client, 1, &mut b);
    let now = Timestamp::ZERO;
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    right.advance_local_frame(&mut b, 7, now).unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    left.advance_local_frame(&mut a, 5, now).unwrap();
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        left.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(0))
    );
    let mut bytes = vec![];
    let (_, anchor) = left.export_portable_checkpoint(&mut a, &mut bytes).unwrap();
    assert!(
        left.resume_from_checkpoint(
            &mut a,
            &[],
            Some(anchor),
            CheckpointDelayPolicy::SeedWithDefault,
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
    )
    .unwrap();
    assert_eq!(*left.peer_ack(id).unwrap(), PeerInputAckState::default());
    let ready = left.drain_confirmed_effects().collect::<Vec<_>>();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].1, SimulationPass::Live);
    assert!(left.drain_confirmed_effects().next().is_none());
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
    fn try_send(
        &mut self,
        id: SessionId,
        msg: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.0.try_send(id, msg, now)
    }
    fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> {
        let mut caps = self.0.capabilities(id)?;
        caps.unreliable = UnreliableCapability::ReliableFallback;
        Some(caps)
    }
    fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> {
        self.0.payload_limits(id)
    }
    fn telemetry(&self, id: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.0.telemetry(id, now)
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
        receiver.session().frontier().committed(),
        Some(CompletedTick(2))
    );
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        sender.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(2))
    );
}

fn resume_at<D: TransportDriver>(
    arena: &mut ArenaRoom<D, World, u32, SimulationPass>,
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
        left.resume_from_checkpoint(&mut a, &[], None, CheckpointDelayPolicy::NoLocalSeed)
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
                    player_slot: PlayerSlot(0),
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
            .try_send(id, OutboundMessage::fast_input(data, None), now)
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
    let mut session = DeterministicSession::<World, u32, SimulationPass>::new(
        RollbackConfig {
            max_prediction: 0,
            ..arena_config(0)
        },
        0,
    )
    .unwrap();
    session.initialize(&mut a, 42).unwrap();
    let mut receiver = ArenaRoom::new(server, session, RepeatLastInputPredictor, 4);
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
        receiver.session().frontier().committed(),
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
            .try_send(id, OutboundMessage::fast_input(bytes, None), now)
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
        .try_send(id, OutboundMessage::fast_input(bytes, None), now)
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
        .try_send(
            id,
            OutboundMessage::fast_input(bytes, None),
            Timestamp::ZERO,
        )
        .unwrap();
}

fn deliver_client_input(
    driver: &mut impl ClientTransport,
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
        .try_send(OutboundMessage::fast_input(bytes, None), Timestamp::ZERO)
        .unwrap();
}

#[test]
fn reliable_lockstep_keeps_one_shot_inputs_across_resync_and_failed_restore() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut session = DeterministicSession::<World, u32, SimulationPass>::new(
        RollbackConfig {
            desync_policy: DesyncPolicy::TriggerResync,
            max_prediction: 0,
            ..arena_config(0)
        },
        0,
    )
    .unwrap();
    session.initialize(&mut a, 42).unwrap();
    session.record_desync_detected();
    assert_eq!(
        session.status(),
        SessionStatus::Resynchronizing(ResyncReason::Desync)
    );
    let mut receiver = ArenaRoom::new(Reliable(server), session, RepeatLastInputPredictor, 4);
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
            .resume_from_checkpoint(&mut a, &[], None, CheckpointDelayPolicy::SeedWithDefault)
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
    let mut s = DeterministicSession::<World, u32, SimulationPass>::new(cfg, 0).unwrap();
    s.initialize(&mut a, 42).unwrap();
    let mut other = DeterministicSession::<World, u32, SimulationPass>::new(cfg, 0).unwrap();
    other.initialize(&mut b, 42).unwrap();
    let mut room = ArenaRoom::new(server, s, RepeatLastInputPredictor, 4);
    room.bind_peer_player(id1, 1).unwrap();
    room.bind_peer_player(id2, 2).unwrap();
    let now = Timestamp::ZERO;
    let mut events = vec![];
    let _ = room.poll(now, PollBudget::default(), &mut events);
    let _ = p1.poll(now, &mut vec![], PollBudget::default());
    let _ = p2.poll_client(now, &mut vec![], PollBudget::default());
    let mut prefixes = vec![];
    for f in 0..6u64 {
        deliver_input(&mut p1, id1, 1, room.timeline_epoch(), f, 3);
        deliver_client_input(&mut p2, 2, room.timeline_epoch(), f, 4);
        let _ = room.poll(now, PollBudget::default(), &mut events);
        room.advance_local_frame(&mut a, 1, now).unwrap();
        other.submit_local_input(1).unwrap();
        let _ = other.receive_remote_input(1, BeforeFrame(f), 3);
        let _ = other.receive_remote_input(2, BeforeFrame(f), if f == 2 { 40 } else { 4 });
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
            p1.try_send(id1, OutboundMessage::fast_input(packet, None), now)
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
            reason: DisconnectReason::TransportFault(
                reelback_core::TransportFaultKind::IngressOverflow
            ),
            ..
        }
    )));
    for _ in 0..2 {
        let mut client = arena.driver_mut().connect_local_client(vec![]);
        let fresh = client.session_id();
        assert_ne!(id, fresh);
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        let _ = client.poll_client(now, &mut vec![], PollBudget::default());
        arena.bind_peer_player(fresh, 1).unwrap();
        assert_eq!(arena.peer_ack(fresh).unwrap().last_sent_reliable, None);
        client.disconnect(DisconnectReason::TransportFault(
            reelback_core::TransportFaultKind::IngressOverflow,
        ));
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        assert!(arena.peer_ack(fresh).is_none());
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Run(u8);
thread_local! {static ENCODE_CALLS:std::cell::Cell<usize>=const { std::cell::Cell::new(0) };}
impl InputCodec for Run {
    fn encode_input(input: &Run, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        ENCODE_CALLS.set(ENCODE_CALLS.get() + 1);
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
    type Effect = ();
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
    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[Run],
        _: &mut StepContext<'_, ()>,
    ) -> Result<(), ()> {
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
        let mut session = DeterministicSession::<Runs, Run>::new(
            RollbackConfig {
                initial_input_delay: p as u8,
                ..arena_config(p)
            },
            Run(3),
        )
        .unwrap();
        session.initialize(host, 42).unwrap();
        session
    };
    let now = Timestamp::ZERO;
    let _ = server.poll(now, &mut vec![], PollBudget::default());
    let mut left = ArenaRoom::new(server, make(0, &mut a), RepeatLastInputPredictor, 4);
    let mut right = ArenaRoom::new(client, make(1, &mut b), RepeatLastInputPredictor, 4);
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
fn invalid_advance_preserves_initialization() {
    let mut world = World::default();
    let mut session =
        DeterministicSession::<World, u32, SimulationPass>::new(arena_config(0), 0).unwrap();
    assert_eq!(
        session
            .execute_advance(
                &mut world,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink
            )
            .unwrap_err()
            .disposition,
        AbortDisposition::CleanPreMutation
    );
    session.initialize(&mut world, 42).unwrap();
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
    let mut session = DeterministicSession::<World, u32, SimulationPass>::new(
        RollbackConfig {
            input_capacity: 8,
            max_prediction: 0,
            desync_policy: DesyncPolicy::TriggerResync,
            ..arena_config(0)
        },
        0,
    )
    .unwrap();
    session.initialize(&mut world, 42).unwrap();
    session.record_desync_detected();
    let mut arena = ArenaRoom::new(Reliable(server), session, RepeatLastInputPredictor, 1);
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
        // Give the peer an explicit receipt horizon so the room may retire old inputs.
        if f > 0 {
            let mut bytes = vec![WIRE_TAG_ARENA_INPUT_ACK, 1];
            bytes.extend(0u64.to_le_bytes());
            bytes.extend(
                FastAckMessage::InputAck {
                    membership_epoch: arena.timeline_epoch(),
                    contiguous_through: Some(BeforeFrame(f - 1)),
                    selective_bitmap: 0,
                }
                .into_fast_message()
                .unwrap()
                .payload,
            );
            client
                .try_send(id, OutboundMessage::fast_input(bytes, None), now)
                .unwrap();
        }
        deliver_input(&mut client, id, 1, arena.timeline_epoch(), f, 2);
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        arena.advance_local_frame(&mut world, 1, now).unwrap();
        let _ = client.poll(now, &mut vec![], PollBudget::default());
    }
    client.disconnect(id, DisconnectReason::LocalClose(0));
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    let fresh = arena.driver_mut().0.connect_local_client(vec![]);
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        arena.bind_peer_player(fresh.session_id(), 1),
        Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap))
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
    use reelback_core::TransportFaultKind;
    for (frame, count, expected_fault) in [
        (0, 2, TransportFaultKind::ProtocolViolation),
        (100, 2, TransportFaultKind::ProtocolViolation),
        (100, 33, TransportFaultKind::IngressOverflow),
    ] {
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
                if expected_fault == TransportFaultKind::IngressOverflow {
                    frame + n
                } else {
                    frame
                },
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
        assert!(received.iter().any(|ev| matches!(
            ev,
            TransportEvent::Disconnected {
                reason: DisconnectReason::TransportFault(c),
                ..
            } if *c == expected_fault
        )));
    }
}

#[test]
fn mtu_rejection_leaves_live_editable_and_lost_ack_does_not_block_short_inputs() {
    let (server, client, id) = link();
    let mut world = Runs::default();
    let mut remote = Runs::default();
    let mut session = DeterministicSession::<Runs, Run>::new(arena_config(0), Run(0)).unwrap();
    session.initialize(&mut world, 42).unwrap();
    let mut second = DeterministicSession::<Runs, Run>::new(arena_config(1), Run(0)).unwrap();
    second.initialize(&mut remote, 42).unwrap();
    let mut arena = ArenaRoom::new(server, session, RepeatLastInputPredictor, 4);
    let mut other = ArenaRoom::new(client, second, RepeatLastInputPredictor, 4);
    let now = Timestamp::ZERO;
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    arena.bind_peer_player(id, 1).unwrap();
    other.bind_peer_player(id, 0).unwrap();
    assert!(arena.driver_mut().set_payload_limits(
        id,
        PayloadLimits {
            max_unreliable_payload: 60,
            ..Default::default()
        }
    ));
    assert_eq!(
        arena.advance_local_frame(&mut world, Run(44), now),
        Err(ArenaRoomError::Send(SendError::TooLarge {
            actual: 61,
            maximum: 60
        }))
    );
    assert!(arena.session().local_input(BeforeFrame(0)).is_none());
    ENCODE_CALLS.set(0);
    arena.advance_local_frame(&mut world, Run(43), now).unwrap();
    let _ = other.poll(now, PollBudget::default(), &mut vec![]);
    let mut lost = vec![];
    let _ = arena
        .driver_mut()
        .poll(now, &mut lost, PollBudget::default());
    assert!(
        lost.iter().any(
            |e| matches!(e,TransportEvent::Message(m) if m.payload[0]==WIRE_TAG_ARENA_INPUT_ACK)
        )
    );
    assert!(arena.driver_mut().set_payload_limits(
        id,
        PayloadLimits {
            max_unreliable_payload: 50,
            ..Default::default()
        }
    ));
    arena.advance_local_frame(&mut world, Run(1), now).unwrap();
    assert_eq!(
        ENCODE_CALLS.get(),
        2,
        "each frozen sample should be encoded only once"
    );
    assert_eq!(arena.session().local_input(BeforeFrame(1)), Some(&Run(1)));
    let mut events = vec![];
    let _ = other.poll(now, PollBudget::default(), &mut events);
    assert!(events.iter().any(|e| matches!(
        e,
        ArenaRoomEvent::RemoteInputReceived {
            frame: BeforeFrame(1),
            ..
        }
    )));
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        arena.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(1))
    );
}

#[test]
fn fresh_initialization_with_identical_basis_forgets_reliable_cursor() {
    let (mut server, client, id) = link();
    let mut world = World::default();
    let mut arena = room(Reliable(client), 1, &mut world);
    arena.bind_peer_player(id, 0).unwrap();
    let now = Timestamp::ZERO;
    arena.advance_local_frame(&mut world, 7, now).unwrap();
    let _ = server.poll(now, &mut vec![], PollBudget::default());
    world = World::default();
    arena.reinitialize_with_seed(&mut world, 42).unwrap();
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    assert!(arena.peer_ack(id).is_none());
    assert!(arena.driver_mut().capabilities(id).is_none());
    let mut events = vec![];
    let _ = server.poll(now, &mut events, PollBudget::default());
    assert!(events.iter().any(|ev| matches!(ev,
        TransportEvent::Disconnected {session,reason:DisconnectReason::RemoteClose(409)} if *session == id
    )));
}

#[test]
fn arena_app_lanes_work_before_and_after_binding() {
    #[derive(Debug, PartialEq)]
    struct Ping<const N: u8>;
    impl<const N: u8> AppMessage for Ping<N> {
        const ID: u16 = 0x1234;
        const LANE: Lane = match N {
            0 => Lane::UnreliableFast,
            1 => Lane::ReliableOrdered,
            _ => Lane::ReliableBulk,
        };
        fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
            out.push(N);
            Ok(())
        }
        fn decode(body: &[u8]) -> Result<Self, DecodeError> {
            if body == [N] {
                Ok(Self)
            } else {
                Err(DecodeError::ValueOutOfRange)
            }
        }
    }
    let (server, client, id) = link();
    let mut left = room(server, 0, &mut World::default());
    let mut right = room(client, 1, &mut World::default());
    let now = Timestamp::ZERO;
    assert_eq!(
        left.send_app_message(id, Lane::ReliableBulk, &[]),
        Err(SendError::NotConnected)
    );
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    for bind in [false, true] {
        if bind {
            left.bind_peer_player(id, 1).unwrap();
            right.bind_peer_player(id, 0).unwrap();
        }
        for lane in Lane::ALL {
            left.send_app_message(id, lane, b"raw").unwrap();
        }
        left.send_typed_app_message(id, &Ping::<0>).unwrap();
        left.send_typed_app_message(id, &Ping::<1>).unwrap();
        left.send_typed_app_message(id, &Ping::<2>).unwrap();
        left.driver_mut()
            .try_send(id, OutboundMessage::reliable_ordered(vec![0]), now)
            .unwrap();
        let mut reports = vec![];
        for exclude in [Some(id), None] {
            left.broadcast_app_message(Lane::ReliableBulk, &[], exclude, |s, r| {
                reports.push((s, r))
            });
        }
        assert_eq!(reports, [(id, Ok(()))]);
        let mut events = vec![];
        let _ = right.poll(now, PollBudget::default(), &mut events);
        let messages: Vec<_> = events
            .into_iter()
            .filter_map(|e| match e {
                ArenaRoomEvent::AppMessageReceived {
                    session_id,
                    lane,
                    payload,
                } => {
                    assert_eq!(session_id, id);
                    Some((lane, payload))
                }
                _ => None,
            })
            .collect();
        assert_eq!(messages.len(), 10);
        for lane in Lane::ALL {
            assert!(messages.contains(&(lane, Payload::from_static(b"raw"))));
        }
        assert!(messages.contains(&(Lane::ReliableBulk, Payload::new())));
        for (n, lane) in [
            Lane::UnreliableFast,
            Lane::ReliableOrdered,
            Lane::ReliableBulk,
        ]
        .into_iter()
        .enumerate()
        {
            assert!(messages.contains(&(lane, vec![0x34, 0x12, n as u8].into())));
        }
    }
}

#[test]
fn confirmed_export_preserves_speculation_and_reports_replay() {
    let (server, _client, _) = link();
    let mut world = World::default();
    let mut session =
        DeterministicSession::<World, u32, SimulationPass>::new(arena_config(0), 0).unwrap();
    session.initialize(&mut world, 42).unwrap();
    let mut arena = ArenaRoom::with_telemetry(
        server,
        session,
        RepeatLastInputPredictor,
        2,
        NetDbgBitProfiler::new(),
    );
    arena
        .advance_local_frame(&mut world, 2, Timestamp::ZERO)
        .unwrap();
    assert!(matches!(
        arena.receive_remote_input(1, BeforeFrame(0), 7),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    arena
        .advance_local_frame(&mut world, 3, Timestamp::ZERO)
        .unwrap();
    assert_eq!(
        (
            arena.telemetry().rollbacks(),
            arena.telemetry().replay_steps()
        ),
        (1, 1)
    );
    let live = (world.frame, world.sum);
    let mut bytes = vec![];
    let (frame, anchor) = arena
        .export_portable_checkpoint(&mut world, &mut bytes)
        .unwrap();
    assert_eq!(frame, BeforeFrame(1));
    assert_eq!(anchor.basis, arena.session().basis());
    assert_eq!(live.0, 2);
    assert_eq!((world.frame, world.sum), live);
    let mut restored = World::default();
    assert_eq!(restored.decode_checkpoint(&bytes), Ok(frame));
    assert_eq!(restored.sum, 9);
}

#[test]
fn effectful_arena_reports_replays_to_the_host_sink() {
    let (server, _client, _) = link();
    let mut world = World::default();
    let mut session =
        DeterministicSession::<World, u32, SimulationPass>::new(arena_config(0), 0).unwrap();
    session.initialize(&mut world, 42).unwrap();
    let mut arena = ArenaRoom::with_telemetry(
        server,
        session,
        RepeatLastInputPredictor,
        2,
        NetDbgBitProfiler::new(),
    );
    arena
        .advance_local_frame(&mut world, 2, Timestamp::ZERO)
        .unwrap();
    assert!(matches!(
        arena.receive_remote_input(1, BeforeFrame(0), 7),
        Ok(InsertInputOutcome::Inserted { mispredicted: true })
    ));
    arena
        .advance_local_frame(&mut world, 3, Timestamp::ZERO)
        .unwrap();
    assert_eq!(
        (
            arena.telemetry().rollbacks(),
            arena.telemetry().replay_steps()
        ),
        (1, 1)
    );
    assert_eq!(
        arena.drain_confirmed_effects().next().unwrap().1,
        SimulationPass::Replay
    );
}

#[test]
fn reliable_fallback_waiting_frame_advances_after_mtu_shrinks() {
    let (server, client, id) = link();
    let mut cfg = arena_config(0);
    cfg.max_prediction = 0;
    let mut left_world = Runs::default();
    let mut right_world = Runs::default();
    let mut ls = DeterministicSession::<Runs, Run>::new(cfg, Run(0)).unwrap();
    ls.initialize(&mut left_world, 42).unwrap();
    let mut rs = DeterministicSession::<Runs, Run>::new(
        RollbackConfig {
            local_player: 1,
            ..cfg
        },
        Run(0),
    )
    .unwrap();
    rs.initialize(&mut right_world, 42).unwrap();

    let mut left = ArenaRoom::new(Reliable(server), ls, RepeatLastInputPredictor, 2);
    let mut right = ArenaRoom::new(Reliable(client), rs, RepeatLastInputPredictor, 2);
    let now = Timestamp::ZERO;
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();

    // Frame 0 submits a large 80-byte input over ReliableFallback and waits for remote input.
    assert_eq!(
        left.advance_local_frame(&mut left_world, Run(80), now)
            .unwrap(),
        AdvanceOutcome::WaitingForInputs
    );
    // Path MTU shrinks below the 80-byte waiting sample (still >= ARENA_MIN_MTU = 50).
    assert!(left.driver_mut().0.set_payload_limits(
        id,
        PayloadLimits {
            max_unreliable_payload: 60,
            ..Default::default()
        },
    ));
    // Remote peer receives our frame 0 and sends its own small frame 0 back.
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    assert!(matches!(
        right
            .advance_local_frame(&mut right_world, Run(1), now)
            .unwrap(),
        AdvanceOutcome::Advanced {
            stepped_frame: BeforeFrame(0),
            ..
        }
    ));
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);

    // Frame 0 was already handed to ReliableFallback, so shrinking MTU MUST NOT deadlock advance!
    assert!(matches!(
        left.advance_local_frame(&mut left_world, Run(1), now)
            .unwrap(),
        AdvanceOutcome::Advanced {
            stepped_frame: BeforeFrame(0),
            ..
        }
    ));
}

#[test]
fn checkpoint_resets_arena_peer_cursors_atomically() {
    let (server, client, id) = link();
    let mut a = World::default();
    let mut b = World::default();
    let mut left = room(server, 0, &mut a);
    let mut right = room(client, 1, &mut b);
    let now = Timestamp::ZERO;
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();

    for frame in 1..=3u32 {
        left.advance_local_frame(&mut a, frame, now).unwrap();
        right.advance_local_frame(&mut b, frame + 10, now).unwrap();
        let _ = left.poll(now, PollBudget::default(), &mut vec![]);
        let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    }
    assert!(left.peer_ack(id).unwrap().contiguous_through.is_some());

    // Install a new basis through the room.
    let mut ckpt = Vec::new();
    let frame = a.encode_checkpoint(&mut ckpt).unwrap();
    assert_eq!(frame, BeforeFrame(3));
    left.resume_from_checkpoint(&mut a, &ckpt, None, CheckpointDelayPolicy::SeedWithDefault)
        .unwrap();

    // Old receipt state must be gone before the next poll.
    assert_eq!(left.peer_ack(id).unwrap().contiguous_through, None);
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(left.peer_ack(id).unwrap().contiguous_through, None);
    assert_eq!(left.peer_ack(id).unwrap().membership_epoch, 0);
}

#[test]
fn poisoned_arena_can_install_a_fresh_checkpoint() {
    let (server, _client, _) = link();
    let mut world = World::default();
    let mut arena = room(server, 0, &mut world);
    world.fail = true;
    world.fail_restore = true;
    assert!(matches!(
        arena.advance_local_frame(&mut world, 1, Timestamp::ZERO),
        Err(ArenaRoomError::RollbackAborted(_))
    ));
    assert_eq!(arena.session().status(), SessionStatus::Poisoned);
    world.fail = false;
    world.fail_restore = false;
    resume_at(&mut arena, &mut world, 10, false);
    assert_eq!(arena.session().status(), SessionStatus::Running);
    arena
        .advance_local_frame(&mut world, 2, Timestamp::ZERO)
        .unwrap();
}

#[test]
fn fresh_seed_reuses_connection_but_discards_queued_inputs_and_acks() {
    let (server, client, id) = link();
    let (mut a, mut b) = (World::default(), World::default());
    let mut left = room(Reliable(server), 0, &mut a);
    let mut right = room(Reliable(client), 1, &mut b);
    let now = Timestamp::ZERO;
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    let _ = left.poll(now, PollBudget::default(), &mut vec![]);
    let old = left.timeline_epoch();
    left.advance_local_frame(&mut a, 7, now).unwrap();
    let _ = right.poll(now, PollBudget::default(), &mut vec![]);
    right.advance_local_frame(&mut b, 99, now).unwrap();
    a = World::default();
    b = World::default();
    left.reinitialize_with_seed(&mut a, 9001).unwrap();
    right.reinitialize_with_seed(&mut b, 9001).unwrap();
    assert_ne!(left.timeline_epoch(), old);
    assert_eq!(left.timeline_epoch(), right.timeline_epoch());
    left.advance_local_frame(&mut a, 9, now).unwrap();
    let mut events = vec![];
    let _ = left.poll(now, PollBudget::default(), &mut events);
    assert!(events.is_empty());
    assert_eq!(left.peer_ack(id).unwrap().contiguous_through, None);
    let _ = right.poll(now, PollBudget::default(), &mut events);
    assert!(events.iter().any(|e| matches!(
        e,
        ArenaRoomEvent::RemoteInputReceived {
            frame: BeforeFrame(0),
            ..
        }
    )));
    right.advance_local_frame(&mut b, 2, now).unwrap();
    assert_eq!(b.sum, 11);
    let _ = left.poll(now, PollBudget::default(), &mut events);
    assert_eq!(
        left.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(0))
    );
}

#[test]
fn poisoned_reliable_room_stages_one_shot_input_until_same_basis_restore() {
    let (server, mut client, id) = link();
    let mut world = World::default();
    let mut arena = room(Reliable(server), 0, &mut world);
    arena.bind_peer_player(id, 1).unwrap();
    world.fail = true;
    world.fail_restore = true;
    let now = Timestamp::ZERO;
    assert!(matches!(
        arena.advance_local_frame(&mut world, 1, now),
        Err(ArenaRoomError::RollbackAborted(_))
    ));
    assert_eq!(arena.session().status(), SessionStatus::Poisoned);
    deliver_input(&mut client, id, 1, arena.timeline_epoch(), 0, 5);
    client.flush(now);
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    world.fail = false;
    world.fail_restore = false;
    resume_at(&mut arena, &mut world, 0, true);
    let mut events = vec![];
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert!(events.iter().any(|e| matches!(
        e,
        ArenaRoomEvent::RemoteInputReceived {
            frame: BeforeFrame(0),
            ..
        }
    )));
    arena.advance_local_frame(&mut world, 1, now).unwrap();
    assert_eq!(world.sum, 6);
}

#[test]
fn mtu_shrink_requires_resync_for_a_lost_body_or_unanswered_probes() {
    for (body_arrives, answer) in [(true, true), (false, true), (false, false)] {
        let (server, client, id) = link();
        let mut world = Runs::default();
        let mut session = DeterministicSession::<Runs, Run>::new(arena_config(0), Run(0)).unwrap();
        session.initialize(&mut world, 42).unwrap();
        let mut arena = ArenaRoom::new(server, session, RepeatLastInputPredictor, 4);
        let mut second = DeterministicSession::<Runs, Run>::new(arena_config(1), Run(0)).unwrap();
        second.initialize(&mut Runs::default(), 42).unwrap();
        let mut other = ArenaRoom::new(client, second, RepeatLastInputPredictor, 4);
        arena.bind_peer_player(id, 1).unwrap();
        other.bind_peer_player(id, 0).unwrap();
        let now = Timestamp::ZERO;
        arena.advance_local_frame(&mut world, Run(43), now).unwrap();
        let mut lost = vec![];
        if body_arrives {
            let _ = other.poll(now, PollBudget::default(), &mut vec![]);
            let _ = arena
                .driver_mut()
                .poll(now, &mut lost, PollBudget::default());
            assert!(lost.iter().any(
                |e| matches!(e,TransportEvent::Message(m) if m.payload[0]==WIRE_TAG_ARENA_INPUT_ACK)
            ));
        } else {
            let _ = other
                .driver_mut()
                .poll(now, &mut lost, PollBudget::default());
            assert!(lost.iter().any(|e| {
                matches!(e, TransportEvent::Message(m) if m.payload[0] == WIRE_TAG_ARENA_INPUT_BUNDLE)
            }));
        }
        assert!(arena.driver_mut().set_payload_limits(
            id,
            PayloadLimits {
                max_unreliable_payload: 50,
                ..Default::default()
            }
        ));
        // Consume the transport limit change before dropping the next input.
        let _ = other.poll(now, PollBudget::default(), &mut vec![]);
        for _ in 0..if answer { 1 } else { 4 } {
            arena.advance_local_frame(&mut world, Run(1), now).unwrap();
        }
        if answer {
            // Drop the short live bundle too. Only ACK_PING can elicit a reply.
            lost.clear();
            let _ = other.driver_mut().poll(
                now,
                &mut lost,
                PollBudget {
                    max_events: 1,
                    ..Default::default()
                },
            );
            assert!(
                matches!(lost.as_slice(),[TransportEvent::Message(m)] if m.payload[0]==WIRE_TAG_ARENA_INPUT_BUNDLE)
            );
            let _ = other.poll(now, PollBudget::default(), &mut vec![]);
            let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
            if body_arrives {
                assert_eq!(
                    arena.peer_ack(id).unwrap().contiguous_through,
                    Some(BeforeFrame(0))
                );
                arena.advance_local_frame(&mut world, Run(1), now).unwrap();
                continue;
            }
        }
        assert_eq!(
            arena.advance_local_frame(&mut world, Run(1), Timestamp::from_millis(300)),
            Err(ArenaRoomError::NeedsResync(ResyncReason::MtuExceeded))
        );
    }
}

#[test]
fn replay_checks_header_before_recording_and_searches_inclusive_bounds() {
    fn assert_sync<T: Sync>() {}
    assert_sync::<ReplayPlayer>();
    assert!(matches!(
        ReplayRecorder::new(1, 0, [0; 32], 88),
        Err(EncodeError::ValueOutOfRange)
    ));
    assert!(matches!(
        ReplayRecorder::new(1, 60, [0; 32], 87),
        Err(EncodeError::BudgetExceeded)
    ));
    let mut recorder = ReplayRecorder::new(1, 60, [0; 32], 512).unwrap();
    for tick in [1, 2, 2, 4, u64::MAX] {
        recorder.record_marker(tick, 1, []).unwrap();
    }
    let player = ReplayPlayer::from_bytes(&recorder.into_bytes().unwrap(), 512).unwrap();
    assert_eq!(
        player
            .records_in_tick_range(2, 4)
            .map(|r| r.tick())
            .collect::<Vec<_>>(),
        [2, 2, 4]
    );
    assert_eq!(player.records_in_tick_range(4, 2).count(), 0);
    assert_eq!(player.records_in_tick_range(u64::MAX, u64::MAX).count(), 1);
}
#[test]
fn consecutive_same_basis_resumes_keep_binding_without_polling() {
    let (server, _client, id) = link();
    let mut host = World::default();
    let mut arena = room(server, 0, &mut host);
    arena.bind_peer_player(id, 1).unwrap();
    let mut bytes = Vec::new();
    let (_, anchor) = arena
        .export_portable_checkpoint(&mut host, &mut bytes)
        .unwrap();
    for _ in 0..2 {
        arena
            .resume_from_checkpoint(
                &mut host,
                &bytes,
                Some(anchor),
                CheckpointDelayPolicy::SeedWithDefault,
            )
            .unwrap();
    }
    let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert!(arena.peer_ack(id).is_some());
}
impl DeterminismDiagnostics for World {
    fn stage_digests(&self) -> &[StageDigestEntry] {
        if self.sum == 3 {
            &[StageDigestEntry {
                step_index: 0,
                stage_id: 4,
                digest: [1; 32],
            }]
        } else {
            &[StageDigestEntry {
                step_index: 0,
                stage_id: 4,
                digest: [2; 32],
            }]
        }
    }
    fn parity_digest(&self) -> [u8; 32] {
        [0; 32]
    }
}
#[test]
fn arena_reports_the_first_divergent_stage_and_emits_telemetry() {
    #[derive(Default)]
    struct Log(Vec<TelemetryEvent>);
    impl TelemetrySink for Log {
        fn on_event(&mut self, e: TelemetryEvent) {
            self.0.push(e);
        }
    }
    let (server, client, id) = link();
    let now = Timestamp::ZERO;
    let mut a = World::default();
    let mut b = World {
        sum: 1,
        ..Default::default()
    };
    let mut session = DeterministicSession::new(arena_config(0), 0).unwrap();
    session.initialize(&mut a, 42).unwrap();
    let mut left =
        ArenaRoom::with_telemetry(server, session, RepeatLastInputPredictor, 2, Log::default());
    let mut right = room(client, 1, &mut b);
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    left.receive_remote_input(1, BeforeFrame(0), 2).unwrap();
    right.receive_remote_input(0, BeforeFrame(0), 1).unwrap();
    left.advance_local_frame(&mut a, 1, now).unwrap();
    right.advance_local_frame(&mut b, 2, now).unwrap();
    let mut events = vec![];
    let _ = left.poll(now, PollBudget::default(), &mut events);
    assert!(events.iter().any(|e|matches!(e,ArenaRoomEvent::DesyncDetected(report) if report.first_divergent_stage==Some(4))));
    assert!(
        left.telemetry()
            .0
            .contains(&TelemetryEvent::DesyncDetected {
                peer: PeerId(1),
                tick: CompletedTick(0)
            })
    );
}

#[test]
fn sender_only_recovery_preserves_unacknowledged_frames() {
    let (server, mut client, id) = link();
    let mut host = World::default();
    let mut sender = room(server, 0, &mut host);
    sender.bind_peer_player(id, 1).unwrap();
    let now = Timestamp::ZERO;
    sender.advance_local_frame(&mut host, 7, now).unwrap();
    let _ = client.poll(now, &mut vec![], PollBudget::default());
    resume_at(&mut sender, &mut host, 1, true);
    sender.advance_local_frame(&mut host, 9, now).unwrap();
    let mut receiver = room(client, 1, &mut World::default());
    receiver.bind_peer_player(id, 0).unwrap();
    let mut out = vec![];
    let _ = receiver.poll(now, PollBudget::default(), &mut out);
    let frames: Vec<_> = out
        .into_iter()
        .filter_map(|e| match e {
            ArenaRoomEvent::RemoteInputReceived { frame, .. } => Some(frame.get()),
            _ => None,
        })
        .collect();
    assert_eq!(frames, [0, 1]);
}

#[path = "arena_and_replay_oracles/timing.rs"]
mod timing;

#[path = "arena_and_replay_oracles/streaming.rs"]
mod streaming;

#[path = "arena_and_replay_oracles/forensics_and_hooks.rs"]
mod forensics_and_hooks;
