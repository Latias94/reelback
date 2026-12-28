//! Post-merge regression coverage for the core engine.
use reelback_core::*;
use reelback_wire::{ComponentId, ComponentSchema, FieldDesc, FieldKind, SchemaTable, ViewMask};

#[derive(Default)]
struct World(u64);
impl RollbackBackend for World {
    type Input = u32;
    type Snapshot = u64;
    type Effect = ();
    type Error = ();
    fn tick(&self) -> Result<BeforeFrame, ()> {
        Ok(BeforeFrame(self.0))
    }
    fn capture(&mut self, slot: &mut Option<u64>) -> Result<(), ()> {
        *slot = Some(self.0);
        Ok(())
    }
    fn restore(&mut self, snapshot: &u64) -> Result<(), ()> {
        self.0 = *snapshot;
        Ok(())
    }
    fn step(
        &mut self,
        frame: BeforeFrame,
        _: &[u32],
        _: &mut StepContext<'_, ()>,
    ) -> Result<(), ()> {
        assert_eq!(self.0, frame.get());
        self.0 += 1;
        Ok(())
    }
    fn state_digest(&self) -> Result<[u8; 32], ()> {
        Ok([0; 32])
    }
}
impl PortableCheckpoint for World {
    type Error = ();
    fn encode_checkpoint(&self, bytes: &mut Vec<u8>) -> Result<BeforeFrame, ()> {
        bytes.extend(self.0.to_le_bytes());
        self.tick()
    }
    fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, ()> {
        self.0 = u64::from_le_bytes(bytes.try_into().map_err(|_| ())?);
        self.tick()
    }
}

fn arena<D: TransportDriver>(
    driver: D,
    players: usize,
    local: usize,
    host: &mut World,
) -> ArenaRoom<D, World> {
    let mut s = DeterministicSession::new(RollbackConfig::new(players, local, 8, 2), 0).unwrap();
    s.initialize(host, 42).unwrap();
    ArenaRoom::new(driver, s, RepeatLastInputPredictor, 5)
}
fn received<D: TransportDriver>(room: &mut ArenaRoom<D, World>) -> Vec<u64> {
    let mut events = vec![];
    let _ = room.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    events
        .into_iter()
        .filter_map(|event| match event {
            ArenaRoomEvent::RemoteInputReceived { frame, .. } => Some(frame.get()),
            _ => None,
        })
        .collect()
}
fn server_driver() -> InMemoryServerDriver {
    InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default())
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

fn resume<D: TransportDriver>(room: &mut ArenaRoom<D, World>, host: &mut World, frame: u64) {
    let anchor = CheckpointAnchor {
        basis: room.session().basis(),
        running_prefix: [0; 32],
    };
    room.resume_from_checkpoint(
        host,
        &frame.to_le_bytes(),
        Some(anchor),
        CheckpointDelayPolicy::NoLocalSeed,
    )
    .unwrap();
}

#[test]
fn reliable_forward_checkpoint_crosses_the_gap_on_both_peers() {
    for frame in [10, 1000] {
        let server = server_driver();
        let client = server.connect_local_client(vec![]);
        let id = client.session_id();
        let (mut a, mut b) = (World::default(), World::default());
        let mut left = arena(Reliable(server), 2, 0, &mut a);
        let mut right = arena(Reliable(client), 2, 1, &mut b);
        received(&mut left);
        received(&mut right);
        left.bind_peer_player(id, 1).unwrap();
        right.bind_peer_player(id, 0).unwrap();
        left.advance_local_frame(&mut a, 1, Timestamp::ZERO)
            .unwrap();
        right
            .advance_local_frame(&mut b, 2, Timestamp::ZERO)
            .unwrap();
        assert_eq!(received(&mut left), [0]);
        assert_eq!(received(&mut right), [0]);
        resume(&mut left, &mut a, frame);
        resume(&mut right, &mut b, frame);
        for f in frame..frame + 2 {
            left.advance_local_frame(&mut a, 3, Timestamp::ZERO)
                .unwrap();
            right
                .advance_local_frame(&mut b, 4, Timestamp::ZERO)
                .unwrap();
            assert_eq!(received(&mut left), [f]);
            assert_eq!(received(&mut right), [f]);
        }
    }
}

#[test]
fn rewrapped_session_sends_retained_local_history_before_live_sample() {
    let (mut a, mut b) = (World::default(), World::default());
    let mut old = arena(server_driver(), 2, 0, &mut a);
    for n in 1..=3 {
        old.advance_local_frame(&mut a, n, Timestamp::ZERO).unwrap();
    }
    let server = server_driver();
    let client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let mut left = ArenaRoom::<_, World>::new(
        Reliable(server),
        old.into_session(),
        RepeatLastInputPredictor,
        1,
    );
    let mut right = arena(Reliable(client), 2, 1, &mut b);
    received(&mut left);
    received(&mut right);
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    left.advance_local_frame(&mut a, 4, Timestamp::ZERO)
        .unwrap();
    assert_eq!(received(&mut right), [0, 1, 2, 3]);
}

#[test]
fn late_datagram_peer_receives_the_already_acked_prefix() {
    let server = server_driver();
    let first = server.connect_local_client(vec![]);
    let late = server.connect_local_client(vec![]);
    let (ab, ac) = (first.session_id(), late.session_id());
    let (mut a, mut b, mut c) = (World::default(), World::default(), World::default());
    let mut left = arena(server, 3, 0, &mut a);
    let mut right = arena(first, 3, 1, &mut b);
    let mut third = arena(late, 3, 2, &mut c);
    received(&mut left);
    received(&mut right);
    received(&mut third);
    left.bind_peer_player(ab, 1).unwrap();
    right.bind_peer_player(ab, 0).unwrap();
    for f in 0..3 {
        left.advance_local_frame(&mut a, 1, Timestamp::ZERO)
            .unwrap();
        assert_eq!(received(&mut right), [f]);
        right
            .advance_local_frame(&mut b, 2, Timestamp::ZERO)
            .unwrap();
        assert_eq!(received(&mut left), [f]);
        assert_eq!(
            left.peer_ack(ab).unwrap().contiguous_through,
            Some(BeforeFrame(f))
        );
    }
    left.bind_peer_player(ac, 2).unwrap();
    third.bind_peer_player(ac, 0).unwrap();
    left.advance_local_frame(&mut a, 4, Timestamp::ZERO)
        .unwrap();
    assert_eq!(received(&mut third), [0, 1, 2, 3]);
}

#[test]
fn rewrapped_session_reports_a_pruned_gap_on_both_capabilities() {
    for reliable in [true, false] {
        let mut host = World::default();
        let mut s = arena(server_driver(), 2, 0, &mut host).into_session();
        s.submit_local_input(1).unwrap();
        s.receive_remote_input(1, BeforeFrame(0), 1).unwrap();
        s.execute_advance(&mut host, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
            .unwrap();
        assert_eq!(s.local_input(BeforeFrame(0)), None);
        let server = server_driver();
        let client = server.connect_local_client(vec![]);
        let id = client.session_id();
        let result = if reliable {
            ArenaRoom::<_, World>::new(Reliable(server), s, RepeatLastInputPredictor, 1)
                .bind_peer_player(id, 1)
        } else {
            ArenaRoom::<_, World>::with_telemetry(
                server,
                s,
                RepeatLastInputPredictor,
                1,
                NoopTelemetrySink,
            )
            .bind_peer_player(id, 1)
        };
        assert_eq!(
            result,
            Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap))
        );
    }
}

fn entity(n: u64) -> EntityKey {
    EntityKey::new(NetworkEntityId::new(n).unwrap(), 0)
}
fn candidate(n: u64, component: ComponentId) -> PriorityCandidate {
    PriorityCandidate {
        entity: entity(n),
        component,
        view: ViewMask::PUBLIC,
        spawn_gen: 0,
        base_relevance: if n == 1 { 100 } else { 1 },
    }
}
fn rooms(
    schemas: SchemaTable,
    cfg: ServerRoomConfig,
) -> (ServerRoom, ClientRoom<InMemoryClientDriver>) {
    let driver = server_driver();
    let mut client = ClientRoom::new(
        driver.connect_local_client(vec![]),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut server = ServerRoom::new(schemas, cfg);
    server.mount_driver(driver);
    let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    let _ = client.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    client.signal_in_game().unwrap();
    let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    let _ = client.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(client.stage(), PeerStage::InGame);
    (server, client)
}
fn packets(client: &mut ClientRoom<InMemoryClientDriver>) -> Vec<Vec<u8>> {
    let mut events = Vec::new();
    let _ = client
        .driver_mut()
        .poll(Timestamp::ZERO, &mut events, PollBudget::default());
    events
        .into_iter()
        .filter_map(|event| match event {
            TransportEvent::Message(m) => Some(m.payload),
            _ => None,
        })
        .collect()
}
fn broadcast(server: &mut ServerRoom, tick: u64, candidates: &[PriorityCandidate]) {
    server
        .broadcast_tick(
            CompletedTick(tick),
            Timestamp::ZERO,
            |_, _, visible, out| {
                visible.extend(candidates.iter().map(|c| (c.entity, c.view)));
                out.extend_from_slice(candidates);
            },
            &mut NoopTelemetrySink,
        )
        .unwrap();
}
fn full_mtu_cut(bps: u64) {
    use reelback_core::wire_tags::WIRE_TAG_CONFIRMATION_CUT;
    static FIELDS: [FieldDesc; 1] = [FieldDesc::new(
        "byte",
        FieldKind::BoundedU32 { min: 0, max: 255 },
    )];
    let mut schemas = SchemaTable::new();
    let id = schemas
        .register(ComponentSchema::new("Byte", 1, &FIELDS).unwrap())
        .unwrap();
    let cfg =
        ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(bps).with_packet_overhead(64));
    let (mut server, mut client) = rooms(schemas, cfg);
    let sid = client.session_id().unwrap();
    let tick = CompletedTick(1);
    // 25-byte header plus 45 records with 23-byte headers and 9-bit projections.
    let entries: Vec<_> = (1..=45)
        .map(|n| {
            server
                .upsert_component(entity(n), id, tick, &[1], false)
                .unwrap();
            (entity(n), id, ViewMask::PUBLIC)
        })
        .collect();
    let mut plan = server
        .prepare_confirmation_cut(sid, ScopeId::DEFAULT, tick, &entries)
        .unwrap();
    assert_eq!(plan.part_count(), 1);
    server.drive_confirmation_cut(&mut plan).unwrap();
    let packet = packets(&mut client);
    assert_eq!(packet.len(), 1);
    assert_eq!(
        (packet[0][0], packet[0].len()),
        (WIRE_TAG_CONFIRMATION_CUT, 1150)
    );
    let mut second = server
        .prepare_confirmation_cut(sid, ScopeId::DEFAULT, CompletedTick(2), &entries)
        .unwrap();
    if bps > 0 {
        assert_eq!(
            server.drive_confirmation_cut(&mut second),
            Err(SendError::WouldBlock)
        );
        assert_eq!(second.next_part_index(), 0);
        broadcast(&mut server, 1, &[]);
        assert_eq!(
            server.egress_status().estimated_room_egress_bps,
            1214 * 8_000_000 / 16_666
        );
    }
    server.drive_confirmation_cut(&mut second).unwrap();
    assert_eq!(packets(&mut client)[0].len(), 1150);
    if bps == 0 {
        broadcast(&mut server, 1, &[]);
        assert_eq!(
            server.egress_status().estimated_room_egress_bps,
            2 * 1214 * 8_000_000 / 16_666
        );
        let mut third = server
            .prepare_confirmation_cut(sid, ScopeId::DEFAULT, CompletedTick(3), &entries)
            .unwrap();
        server.drive_confirmation_cut(&mut third).unwrap();
    }
}
#[test]
fn unlimited_full_cut_charges_overhead_without_blocking() {
    full_mtu_cut(0);
}
#[test]
fn paced_full_cut_refills_the_entire_wire_charge() {
    full_mtu_cut(1214 * 8 * 60);
}

fn bool_schema() -> (SchemaTable, ComponentId) {
    static FIELDS: [FieldDesc; 1] = [FieldDesc::new("flag", FieldKind::Bool)];
    let mut schemas = SchemaTable::new();
    let id = schemas
        .register(ComponentSchema::new("Flag", 1, &FIELDS).unwrap())
        .unwrap();
    (schemas, id)
}
#[test]
fn stripping_twenty_byte_ack_keeps_seven_byte_record_and_atomic_pair() {
    use reelback_core::wire_tags::{WIRE_TAG_SERVER_INPUT_ACK, WIRE_TAG_STATE_BATCH_COMPACT};
    static LINKS: [FieldDesc; 4] = [
        FieldDesc::new("a", FieldKind::EntityRef),
        FieldDesc::new("b", FieldKind::EntityRef),
        FieldDesc::new("c", FieldKind::EntityRef),
        FieldDesc::new("d", FieldKind::EntityRef),
    ];
    let (mut schemas, flag) = bool_schema();
    let links = schemas
        .register(ComponentSchema::new("Links", 1, &LINKS).unwrap())
        .unwrap();
    let cfg = ServerRoomConfig {
        max_datagram_bytes: 100,
        ..ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(0))
    };
    let (mut server, mut client) = rooms(schemas, cfg);
    server
        .upsert_component(entity(1), flag, CompletedTick(1), &[1], false)
        .unwrap();
    for n in [2, 3] {
        server
            .upsert_component(entity(n), links, CompletedTick(1), &[0; 8], false)
            .unwrap();
        server
            .entity_meta()
            .set_entity_replication_group(entity(n), 1);
    }
    let candidates = [candidate(1, flag), candidate(2, links), candidate(3, links)];
    broadcast(&mut server, 1, &candidates);
    let _ = client.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    client.send_input(CompletedTick(2), b"i").unwrap();
    let _ = server.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    broadcast(&mut server, 2, &candidates);
    let packets = packets(&mut client);
    assert_eq!(
        packets.iter().map(|p| (p[0], p.len())).collect::<Vec<_>>(),
        [
            (WIRE_TAG_STATE_BATCH_COMPACT, 14 + 7 + 78),
            (WIRE_TAG_SERVER_INPUT_ACK, 20)
        ]
    );
    assert_eq!(packets[0][1], 3);
}

// Count only the measuring test's thread, including reallocations via GlobalAlloc's default.
mod allocations {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    thread_local! { static COUNT: Cell<Option<usize>> = const { Cell::new(None) }; }
    #[global_allocator]
    static ALLOCATOR: Counting = Counting;
    struct Counting;
    // SAFETY: All storage is managed by System. The counter uses allocation-free native TLS.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let _ = COUNT.try_with(|c| c.set(c.get().map(|n| n + 1)));
            // SAFETY: Forward the caller's layout unchanged.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: The pointer came from System with the same layout.
            unsafe { System.dealloc(ptr, layout) }
        }
    }
    pub fn measure(f: impl FnOnce()) -> usize {
        COUNT.set(Some(0));
        f();
        COUNT.take().unwrap()
    }
}

#[test]
fn warmed_first_sleep_deferred_atomic_group_and_ack_allocate_nothing() {
    let (schemas, id) = bool_schema();
    let mut peer = PeerReplicationState::new(PeerId(1));
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut shadow = ShadowTable::new();
    let candidates = [candidate(1, id), candidate(2, id)];
    peer.reserve_batch_ring_capacity(2);
    packer.reserve_candidates(2);
    for c in candidates {
        peer.warm_entity(c.entity, id);
        priority.warm_entity(c.entity, id);
        shadow
            .upsert(&schemas, c.entity, id, CompletedTick(0), &[0], false)
            .unwrap();
    }
    let mut buf = [0; 1200];
    let count = allocations::measure(|| {
        // Each unscoped Bool takes 27 bytes. Only the first fits in 50 bytes.
        for (tick, mtu) in [(1, 50), (2, 1200)] {
            if tick == 1 {
                for c in candidates {
                    shadow
                        .upsert(&schemas, c.entity, id, CompletedTick(1), &[1], true)
                        .unwrap();
                }
            }
            let summary = packer
                .prepare(
                    PackRequest {
                        shadow: &shadow,
                        schemas: &schemas,
                        peer: &peer,
                        priority: &priority,
                        candidates: &candidates,
                        tick: CompletedTick(tick),
                        scoped: None,
                        policy: &|_, _| (1, 0),
                        mtu,
                        pack_budget_bytes: mtu,
                    },
                    &mut buf,
                )
                .unwrap();
            let batch = packer.commit(&mut peer, &mut priority).unwrap();
            assert_eq!(peer.sleeping_debt().len(), 2);
            if tick == 1 {
                assert_eq!(
                    (summary.record_count, summary.deferred_count, batch),
                    (0, 2, 0)
                );
            } else {
                assert_eq!(summary.record_count, 2);
                assert_eq!(peer.on_state_ack(batch, 3), 2);
                assert!(peer.sleeping_debt().is_empty());
            }
        }
    });
    assert_eq!(count, 0);
}

#[test]
fn clearing_prepared_entity_preserves_batch_indices_without_resurrecting_debt() {
    let (schemas, id) = bool_schema();
    let candidates = [candidate(1, id), candidate(2, id)];
    let mut shadow = ShadowTable::new();
    for c in candidates {
        shadow
            .upsert(&schemas, c.entity, id, CompletedTick(1), &[1], true)
            .unwrap();
    }
    for mtu in [50, 1200] {
        let mut peer = PeerReplicationState::new(PeerId(1));
        let mut priority = PriorityAccumulator::new();
        let mut packer = MtuStateDatagramPacker::new();
        let summary = packer
            .prepare(
                PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &candidates,
                    tick: CompletedTick(1),
                    scoped: None,
                    policy: &|_, _| (0, 0),
                    mtu,
                    pack_budget_bytes: mtu,
                },
                &mut [0; 1200],
            )
            .unwrap();
        peer.clear_entity(entity(1));
        let batch = packer.commit(&mut peer, &mut priority).unwrap();
        assert_eq!(batch, summary.batch_id);
        assert_eq!(peer.peek_next_batch_id(), batch + 1);
        assert_eq!(peer.sleeping_debt().get(&(entity(1), id)), None);
        assert_eq!(priority.inspect(entity(1), id), None);
        assert_eq!(peer.on_state_ack(batch, 1), 0);
        assert_eq!(peer.baseline(entity(1), id), None);
        assert!(peer.sleeping_debt().contains_key(&(entity(2), id)));
        if mtu == 1200 {
            assert_eq!(peer.on_state_ack(batch, 2), 1);
            assert!(peer.sleeping_debt().is_empty());
        } else {
            assert_eq!(priority.inspect(entity(2), id), Some((1, 1)));
        }
    }
}

#[test]
fn reliable_checkpoint_drains_blocked_tail_before_crossing_gap() {
    let server = InMemoryServerDriver::new(
        InMemoryConfig {
            max_pending_messages: 1,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let (mut a, mut b) = (World::default(), World::default());
    let mut left = arena(Reliable(server), 2, 0, &mut a);
    let mut right = arena(Reliable(client), 2, 1, &mut b);
    received(&mut left);
    received(&mut right);
    left.bind_peer_player(id, 1).unwrap();
    right.bind_peer_player(id, 0).unwrap();
    left.advance_local_frame(&mut a, 1, Timestamp::ZERO)
        .unwrap();
    let blocked = Err(ArenaRoomError::Send(SendError::WouldBlock));
    assert_eq!(
        left.advance_local_frame(&mut a, 2, Timestamp::ZERO),
        blocked
    );
    assert_eq!(received(&mut right), [0]);
    resume(&mut left, &mut a, 10);
    assert_eq!(
        left.advance_local_frame(&mut a, 3, Timestamp::ZERO),
        blocked
    );
    assert_eq!(received(&mut right), [1]);
    left.advance_local_frame(&mut a, 3, Timestamp::ZERO)
        .unwrap();
    assert_eq!(received(&mut right), [10]);
}
