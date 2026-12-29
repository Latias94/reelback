//! Short state-machine traces. Replay a failure with REELBACK_DST_SEED=0x... .
#![forbid(unsafe_code)]

use reelback_core::*;

struct SplitMix64(u64);
impl SplitMix64 {
    fn pick(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
    fn steps(&mut self) -> usize {
        3 + self.pick(4)
    }
}

fn sweep(run: fn(&mut SplitMix64)) {
    let seeds = match std::env::var("REELBACK_DST_SEED") {
        Ok(raw) => {
            let seed = raw
                .strip_prefix("0x")
                .or_else(|| raw.strip_prefix("0X"))
                .map_or_else(|| raw.parse(), |hex| u64::from_str_radix(hex, 16))
                .expect("invalid REELBACK_DST_SEED");
            seed..=seed
        }
        Err(_) => {
            0..=std::env::var("REELBACK_DST_SEEDS")
                .map_or(32, |s| {
                    s.parse::<u64>().expect("invalid REELBACK_DST_SEEDS")
                })
                .checked_sub(1)
                .expect("empty seed sweep")
        }
    };
    for seed in seeds {
        eprintln!("REELBACK_DST_SEED={seed:#x}");
        run(&mut SplitMix64(seed));
    }
}

#[test]
fn fuzz_udp_pmtu_and_reassembly_liveness() {
    sweep(udp::trace);
}

mod udp {
    use super::*;
    use reelback_udp::{
        ReassemblyBudget, UdpClientCore, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerCore,
        UdpServerKeypair, wire,
    };
    const SERVER: UdpPeerAddr = UdpPeerAddr::V4([127, 0, 0, 1], 41000);
    const CLIENT: UdpPeerAddr = UdpPeerAddr::V4([127, 0, 0, 1], 41001);
    const OVERHEAD: usize = wire::DATA_OVERHEAD_BYTES + wire::INNER_FAST_HEADER_BYTES;

    pub fn trace(rng: &mut SplitMix64) {
        let size = 2048 + rng.pick(8) * 64;
        // Mirrors fragment::bill with all three layout changes reserved.
        let bill = size + 128 + (size.div_ceil(64) + 3) * 64;
        let cap = bill * (1 + rng.pick(3));
        let mut config = UdpConfig {
            max_reliable_message: size,
            max_messages_per_packet: 1,
            keepalive_interval_us: 0,
            reassembly_budget: ReassemblyBudget {
                max_global_reassembly_bytes: cap,
                max_per_peer_reassembly_bytes: cap,
                ..Default::default()
            },
            ..Default::default()
        };
        config.congestion.enabled = false;
        config.reliable.max_in_flight_chunks = 1 + rng.pick(6);
        config.reliable.delayed_ack_us = 0;
        config.reliable.max_rto_us = 100_000;
        let psk = UdpPsk::new([7; 32]);
        let kp = UdpServerKeypair::from_secret_bytes([8; 32]);
        let pk = kp.public_key();
        let mut now = Timestamp::ZERO;
        let mut tx = UdpServerCore::new(
            kp,
            psk.clone(),
            [4; 32],
            SequentialAuthHook::default(),
            config.clone(),
            now,
        );
        let mut rx = UdpClientCore::new(SERVER, pk, psk, [3; 32], vec![1], config, now).unwrap();
        let (mut se, mut ce) = (vec![], vec![]);
        for _ in 0..8 {
            now = now.saturating_add_micros(1000);
            let _ = rx.poll_client(now, &mut ce, PollBudget::default());
            for d in rx.drain_outbound() {
                tx.receive_datagram(CLIENT, &d.payload, now);
            }
            let _ = tx.poll(now, &mut se, PollBudget::default());
            for d in tx.drain_outbound() {
                rx.receive_datagram(SERVER, &d.payload, now);
            }
        }
        let sid = se
            .into_iter()
            .find_map(|e| match e {
                TransportEvent::Connected { session, .. } => Some(session),
                _ => None,
            })
            .unwrap();
        assert!(
            ce.into_iter()
                .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
        );
        let limits = tx.payload_limits(sid).unwrap();
        assert_eq!(limits.max_reliable_message, size);
        assert_eq!(limits.max_unreliable_payload + OVERHEAD, 1200);
        let bucket = |lane: Lane| match lane {
            Lane::ReliableOrdered => 0,
            Lane::ReliableOrderedGameplay => 1,
            Lane::ReliableBulk | Lane::ReliableUnordered => 2,
            Lane::UnreliableFast | Lane::UnreliableLatest => unreachable!(),
        };
        let (mut expected, mut received) = ([vec![], vec![], vec![]], [vec![], vec![], vec![]]);
        let arq_windows = [
            Lane::ReliableOrdered,
            Lane::ReliableOrderedGameplay,
            Lane::ReliableBulk,
            Lane::ReliableUnordered,
        ];
        let steps = rng.steps();
        let target = if rng.pick(2) == 0 { 1024 } else { 576 };
        let mut mtu = 1200;
        let mut healed = false;
        let mut quiet = 0;
        for tick in 0..120 {
            now = now.saturating_add_micros(110_000);
            if tick < steps {
                let len = match tick {
                    0 => size,
                    1 => limits.preferred_bulk_chunk + 1,
                    2 => 1 + rng.pick(32),
                    _ => 1 + rng.pick(size),
                };
                let first = rng.pick(2);
                for i in [first, 1 - first] {
                    let body = vec![(tick * 2 + i) as u8; len];
                    // Alternate semantic lanes within each physical ARQ window.
                    let msg = match (i, tick % 2) {
                        (0, 0) => OutboundMessage::reliable_ordered(body.clone()),
                        (0, _) => OutboundMessage::reliable_gameplay(body.clone()),
                        (_, 0) => OutboundMessage::reliable_bulk(body.clone()),
                        _ => OutboundMessage::reliable_unordered(body.clone()),
                    };
                    expected[bucket(msg.lane)].push((msg.lane as u8, body));
                    tx.try_send(sid, msg, now).unwrap();
                }
                tx.try_send(
                    sid,
                    OutboundMessage::fast_input(vec![7; 1 + rng.pick(64)], None),
                    now,
                )
                .unwrap();
            }
            // Prove reverse-path liveness even while large packets time out.
            if !healed {
                rx.try_send(OutboundMessage::fast_input(vec![1], None), now)
                    .unwrap();
            }
            rx.flush(now);
            for d in rx.drain_outbound() {
                tx.receive_datagram(CLIENT, &d.payload, now);
            }
            let _ = tx.poll(now, &mut vec![], PollBudget::default());
            let next = tx.payload_limits(sid).unwrap().max_unreliable_payload + OVERHEAD;
            if next != mtu {
                assert!(matches!((mtu, next), (1200, 1024) | (1024, 576)));
                mtu = next;
            }
            let ceiling = if healed {
                usize::MAX
            } else if mtu == 1200 {
                1024
            } else {
                target
            };
            let mut packets = tx.drain_outbound();
            if !healed && rng.pick(2) == 0 {
                packets.reverse();
            }
            for d in packets {
                if d.payload.len() > ceiling
                    || (!healed && d.payload.len() > 100 && rng.pick(6) == 0)
                {
                    continue;
                }
                rx.receive_datagram(SERVER, &d.payload, now);
                if !healed && rng.pick(4) == 0 {
                    rx.receive_datagram(SERVER, &d.payload, now);
                }
            }
            let budget = if healed {
                PollBudget::default()
            } else {
                PollBudget {
                    max_events: 1 + rng.pick(4),
                    max_bytes: 1 + rng.pick(2 * size),
                }
            };
            let mut events = vec![];
            let _ = rx.poll_client(now, &mut events, budget);
            for e in events {
                match e {
                    ClientTransportEvent::Message { lane, payload, .. } if lane.is_reliable() => {
                        received[bucket(lane)].push((lane as u8, payload.into_vec()));
                    }
                    ClientTransportEvent::Disconnected { .. } => panic!("{e:?}"),
                    _ => {}
                }
            }
            healed |= tick >= steps && mtu <= target;
            if healed
                && arq_windows.iter().all(|lane| {
                    tx.telemetry(sid, now).unwrap().lanes[lane.index()].queued_messages == 0
                })
            {
                quiet += 1;
                if quiet == 3 {
                    break;
                }
            }
        }
        assert!(healed && mtu <= target, "path did not adapt to {target}");
        assert_eq!(quiet, 3, "failed to drain after healing");
        let telemetry = tx.telemetry(sid, now).unwrap();
        for lane in arq_windows {
            let l = telemetry.lanes[lane.index()];
            assert_eq!(
                (l.queued_messages, l.queued_bytes, l.unacked_bytes),
                (0, 0, Some(0))
            );
        }
        // Compare multisets for unordered reliable lanes while enforcing strict
        // per-lane FIFO ordering independently on ReliableOrdered and ReliableOrderedGameplay.
        expected[2].sort();
        received[2].sort();
        assert_eq!(received, expected);
    }
}

#[test]
fn fuzz_relay_churn_tombstones_and_migration() {
    sweep(relay::trace);
}

mod relay {
    use super::*;
    use reelback_relay::{RelayClient, RelayClientState, RelayConfig, RoomRelayServer};
    struct Room {
        server: RoomRelayServer,
        driver: InMemoryServerDriver,
        clients: Vec<RelayClient<InMemoryClientDriver>>,
        tick: u64,
        slow_join: bool,
    }
    impl Room {
        fn join(&mut self) {
            let driver = self.driver.connect_local_client(vec![]);
            self.clients.push(RelayClient::new(driver));
        }
        fn pump(&mut self, n: usize, max_events: usize) {
            let budget = PollBudget {
                max_events,
                ..Default::default()
            };
            for _ in 0..n {
                self.tick += 1;
                let now = Timestamp::from_millis(self.tick * 5);
                let _ = self
                    .server
                    .tick(&mut self.driver, now, BeforeFrame(self.tick), budget);
                let last = self.clients.len() - 1;
                for (i, c) in self.clients.iter_mut().enumerate() {
                    let mut rx = budget;
                    if self.slow_join && i == last {
                        // Keep the late joiner's outbound queue backed up even
                        // while existing peers drain a burst of state updates.
                        if !self.tick.is_multiple_of(4) {
                            continue;
                        }
                        rx.max_events = 1;
                    }
                    let _ = c.poll(now, rx, &mut vec![]);
                }
            }
            let rejects = self.server.drain_rejects();
            assert!(rejects.is_empty(), "{rejects:?}");
        }
        fn verify(&self, keys: &[EntityKey]) {
            let auth = self.server.authority();
            assert!(!auth.barrier().is_active());
            assert_eq!(auth.live_peer_count(), self.clients.len());
            assert_eq!(
                auth.leases().len(),
                keys.iter().filter(|&&k| auth.lease(k).is_some()).count()
            );
            for c in &self.clients {
                assert!(
                    matches!(c.state(), RelayClientState::Ready { .. }),
                    "{:?}",
                    c.state()
                );
                assert_eq!(c.session_owner(), Some(auth.session_owner()));
                assert_eq!(c.topology_epoch(), auth.topology_epoch());
                // Exhaust the entire generated key space, including evicted tombstones.
                for &k in keys {
                    let lease = auth.lease(k);
                    assert_eq!(c.lease(k), lease.map(|l| l.binding), "{k:?}");
                    assert_eq!(c.teleport_epoch(k), lease.map_or(0, |l| l.teleport_epoch));
                    if lease.is_none() {
                        assert!(c.latest_state(k).is_none());
                    }
                }
            }
        }
    }
    pub fn trace(rng: &mut SplitMix64) {
        let max_entities = 2 + rng.pick(7);
        let mut room = Room {
            server: RoomRelayServer::new(
                RelayConfig {
                    max_entities,
                    ..Default::default()
                },
                PeerId(1),
            )
            .unwrap(),
            driver: InMemoryServerDriver::new(
                InMemoryConfig {
                    max_pending_messages: max_entities + 1,
                    ..Default::default()
                },
                SequentialAuthHook::default(),
            ),
            clients: vec![],
            tick: 0,
            slow_join: false,
        };
        for _ in 0..2 + rng.pick(2) {
            room.join();
        }
        room.pump(5, 32);
        let keys: Vec<_> = (1..=2 * max_entities + 1)
            .map(|i| EntityKey::new(NetworkEntityId::new(i as u64).unwrap(), 0))
            .collect();
        for &key in &keys[..max_entities] {
            room.clients[0].register_entity(key, [0.; 3]).unwrap();
        }
        room.pump(3, 32);
        room.verify(&keys);
        let first = keys[0];
        room.clients[1].request_lease(first, 1).unwrap();
        room.pump(3, 32);
        assert_eq!(room.clients[1].lease(first).unwrap().authority_epoch, 2);
        room.join();
        let hot = room.clients.last_mut().unwrap().driver_mut().session_id();
        room.slow_join = true;
        room.pump(1, 1);
        let mut limits = room.driver.payload_limits(hot).unwrap();
        limits.max_reliable_message = 256;
        assert!(room.driver.set_payload_limits(hot, limits));
        for _ in 0..rng.steps() {
            let key = keys[rng.pick(max_entities)];
            let burst = 1 + rng.pick(max_entities);
            match rng.pick(4) {
                0 => room.clients[0].authorize_teleport(key).unwrap(),
                1 => room.clients[1]
                    .send_collaborator_pull(keys[1], [1., 0., 0.], 1 + rng.pick(6) as u16)
                    .unwrap(),
                2 => {
                    let mut limits = room.driver.payload_limits(hot).unwrap();
                    limits.max_reliable_message = 128 + rng.pick(128);
                    assert!(room.driver.set_payload_limits(hot, limits));
                }
                _ => room.clients[1]
                    .send_state_update(first, [0.; 3], [1])
                    .unwrap(),
            }
            for &k in &keys[..burst] {
                room.clients[usize::from(k == first)]
                    .send_state_update(k, [0.; 3], [room.tick as u8])
                    .unwrap();
            }
            room.pump(1 + rng.pick(2), 1 + rng.pick(4));
            // Keep writers moving while the new mirror is still paging.
            room.pump(1, 32);
        }
        // Retire a high-epoch key first, then push it out of the global FIFO.
        for &k in &keys[..max_entities] {
            room.clients[0].despawn_entity(k).unwrap();
        }
        room.pump(3, 32);
        for &extra in &keys[max_entities..] {
            room.clients[0].register_entity(extra, [0.; 3]).unwrap();
            room.pump(2, 32);
            room.clients[0].despawn_entity(extra).unwrap();
            room.pump(1, 32);
        }
        assert!(!room.server.authority().is_despawned(first));
        room.clients[0].register_entity(first, [0.; 3]).unwrap();
        room.pump(3, 32);
        assert_eq!(room.clients[0].lease(first).unwrap().authority_epoch, 1);
        room.clients[0].authorize_teleport(first).unwrap();
        room.pump(2, 32);
        room.slow_join = false;
        room.pump(32, 32);
        room.verify(&keys);
        let mut owner = room.clients.remove(0);
        assert!(owner.is_connected());
        owner
            .driver_mut()
            .disconnect(DisconnectReason::LocalClose(0));
        room.pump(2, 1 + rng.pick(4));
        room.pump(12, 32);
        assert_ne!(room.server.authority().session_owner(), PeerId(1));
        assert!(room.server.authority().lease(first).is_some());
        room.verify(&keys);
    }
}

#[test]
fn fuzz_arena_room_ack_loss_late_bind_and_checkpoints() {
    sweep(arena::trace);
}

mod arena {
    use super::*;
    use reelback_core::wire_tags::{WIRE_TAG_ARENA_INPUT_ACK, WIRE_TAG_ARENA_INPUT_BUNDLE};
    use reelback_simnet::{LinkProfile, SimDriver, SimNetwork};

    // The digest is an injective serialization of the entire test world.
    #[derive(Clone, Default)]
    struct World([u64; 4]);
    impl World {
        fn apply(&mut self, inputs: &[u32]) {
            self.0[0] += 1;
            for (value, input) in self.0[1..].iter_mut().zip(inputs) {
                *value = value.wrapping_mul(257).wrapping_add(u64::from(*input));
            }
        }
    }
    impl RollbackBackend for World {
        type Effect = ();
        type Input = u32;
        type Snapshot = Self;
        type Error = &'static str;
        fn tick(&self) -> Result<BeforeFrame, Self::Error> {
            Ok(BeforeFrame(self.0[0]))
        }
        fn capture(&mut self, s: &mut Option<Self>) -> Result<(), Self::Error> {
            *s = Some(self.clone());
            Ok(())
        }
        fn restore(&mut self, s: &Self) -> Result<(), Self::Error> {
            *self = s.clone();
            Ok(())
        }
        fn step(
            &mut self,
            f: BeforeFrame,
            inputs: &[u32],
            _: &mut StepContext<'_, ()>,
        ) -> Result<(), Self::Error> {
            assert_eq!(self.tick()?, f);
            self.apply(inputs);
            Ok(())
        }
        fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
            let mut bytes = [0; 32];
            for (slot, x) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.0) {
                slot.copy_from_slice(&x.to_le_bytes());
            }
            Ok(bytes)
        }
    }
    impl PortableCheckpoint for World {
        type Error = &'static str;
        fn encode_checkpoint(&self, out: &mut Vec<u8>) -> Result<BeforeFrame, Self::Error> {
            out.extend(self.state_digest()?);
            self.tick()
        }
        fn decode_checkpoint(&mut self, bytes: &[u8]) -> Result<BeforeFrame, Self::Error> {
            if bytes.len() != 32 {
                return Err("invalid checkpoint length");
            }
            for (x, chunk) in self.0.iter_mut().zip(bytes.as_chunks::<8>().0) {
                *x = u64::from_le_bytes(*chunk);
            }
            self.tick()
        }
    }

    // Selective loss above SimNet lets ACKs disappear independently of inputs.
    struct Link {
        net: SimDriver,
        drop_ack: bool,
        drop_input: bool,
    }
    impl TransportDriver for Link {
        fn poll(
            &mut self,
            t: Timestamp,
            out: &mut Vec<TransportEvent>,
            budget: PollBudget,
        ) -> PollOutcome {
            self.net.poll(t, out, budget)
        }
        fn try_send(
            &mut self,
            id: SessionId,
            m: OutboundMessage,
            t: Timestamp,
        ) -> Result<(), RejectedMessage> {
            match m.payload.first().copied() {
                Some(WIRE_TAG_ARENA_INPUT_ACK) if self.drop_ack => Ok(()),
                Some(WIRE_TAG_ARENA_INPUT_BUNDLE) if self.drop_input => Ok(()),
                _ => self.net.try_send(id, m, t),
            }
        }
        fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> {
            self.net.payload_limits(id)
        }
        fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> {
            self.net.capabilities(id)
        }
        fn telemetry(&self, id: SessionId, t: Timestamp) -> Option<TransportTelemetry> {
            self.net.telemetry(id, t)
        }
        fn flush(&mut self, t: Timestamp) {
            self.net.flush(t);
        }
        fn disconnect(&mut self, id: SessionId, r: DisconnectReason) {
            self.net.disconnect(id, r);
        }
    }
    type Room = ArenaRoom<Link, World, u32>;
    struct Player {
        room: Room,
        world: World,
        checked: u64,
    }
    fn input(frame: u64, i: usize) -> u32 {
        1 + frame as u32 * 3 + i as u32
    }
    fn bind(
        players: &mut [Player],
        network: &SimNetwork,
        reliable: bool,
        i: usize,
        j: usize,
    ) -> [SessionId; 2] {
        let profile = LinkProfile {
            one_way_latency_us: 0,
            jitter_us: 0,
            reliable_fallback_mode: reliable,
            ..LinkProfile::lan()
        };
        let (left, right) = players.split_at_mut(j);
        let a = &mut left[i].room;
        let b = &mut right[0].room;
        let (x, y) = network
            .try_connect_pair(&a.driver_mut().net, &b.driver_mut().net, profile, profile)
            .unwrap();
        a.bind_peer_player(x, j).unwrap();
        b.bind_peer_player(y, i).unwrap();
        [x, y]
    }
    fn join_third(players: &mut [Player], network: &SimNetwork, reliable: bool) {
        if players.len() == 3 {
            for i in 0..2 {
                bind(players, network, reliable, i, 2);
            }
        }
    }
    fn poll(players: &mut [Player], now: Timestamp) {
        for _ in 0..2 {
            for p in &mut *players {
                let mut events = vec![];
                let _ = p.room.poll(now, PollBudget::default(), &mut events);
                for e in events {
                    assert!(
                        matches!(
                            e,
                            ArenaRoomEvent::PeerConnected { .. }
                                | ArenaRoomEvent::RemoteInputReceived { .. }
                        ),
                        "{e:?}"
                    );
                }
            }
        }
    }
    struct Game {
        players: Vec<Player>,
        frame: u64,
        reference: World,
        digests: Vec<[u8; 32]>,
        prefixes: SettledPrefixLog,
    }
    impl Game {
        fn advance(&mut self, n: usize, ack_loss: bool, packet_loss: bool) {
            for _ in 0..n {
                self.step(self.frame, ack_loss, packet_loss);
            }
        }
        fn step(&mut self, sample: u64, ack_loss: bool, packet_loss: bool) {
            let now = Timestamp::from_millis(16 * self.frame);
            let inputs: Vec<_> = (0..self.players.len()).map(|i| input(sample, i)).collect();
            for (i, p) in self.players.iter_mut().enumerate() {
                let link = p.room.driver_mut();
                link.drop_ack = ack_loss;
                link.drop_input = packet_loss && i == 0;
                p.room
                    .advance_local_frame(&mut p.world, inputs[i], now)
                    .unwrap();
                assert_eq!(p.world.0[0], self.frame + 1);
            }
            self.record(&inputs);
            poll(&mut self.players, now);
            self.verify();
        }
        fn record(&mut self, inputs: &[u32]) {
            self.reference.apply(inputs);
            let digest = self.reference.state_digest().unwrap();
            self.digests.push(digest);
            self.prefixes
                .record_settled(
                    CompletedTick(self.frame),
                    digest,
                    self.players[0].room.session().basis().token,
                )
                .unwrap();
            self.frame += 1;
        }
        fn verify(&mut self) {
            for p in &mut self.players {
                let session = p.room.session();
                while Some(CompletedTick(p.checked)) <= session.frontier().committed() {
                    let actual = session.settled_log().get(CompletedTick(p.checked)).unwrap();
                    assert_eq!(actual.state_digest, self.digests[p.checked as usize]);
                    assert_eq!(Some(actual), self.prefixes.get(actual.tick));
                    p.checked += 1;
                }
            }
        }
        fn checkpoint(&mut self, count: usize) {
            let digest = self.reference.state_digest().unwrap();
            for p in &mut self.players[..count] {
                let anchor = CheckpointAnchor {
                    basis: p.room.session().basis(),
                    running_prefix: self.prefixes.running_prefix(),
                };
                p.room
                    .resume_from_checkpoint(
                        &mut p.world,
                        &digest,
                        Some(anchor),
                        CheckpointDelayPolicy::SeedWithDefault,
                    )
                    .unwrap();
                assert_eq!(p.world.state_digest().unwrap(), digest);
                p.checked = self.frame;
            }
        }
        fn forward(&mut self, count: usize) {
            // The authority has one more complete frame than the mesh. Peers
            // taking its checkpoint skip that frame. Others consume the missing
            // senders' samples via the host-managed input path and simulate it.
            let frame = self.frame;
            let now = Timestamp::from_millis(16 * frame);
            let inputs: Vec<_> = (0..self.players.len()).map(|i| input(frame, i)).collect();
            self.record(&inputs);
            self.checkpoint(count);
            for (i, p) in self.players.iter_mut().enumerate().skip(count) {
                for (j, &sample) in inputs[..count].iter().enumerate() {
                    p.room
                        .receive_remote_input(j, BeforeFrame(frame), sample)
                        .unwrap();
                }
                p.room
                    .advance_local_frame(&mut p.world, inputs[i], now)
                    .unwrap();
            }
            poll(&mut self.players, now);
            self.verify();
        }
        fn rewrap(&mut self, network: &SimNetwork, reliable: bool) {
            self.players = std::mem::take(&mut self.players)
                .into_iter()
                .map(|p| {
                    let link = Link {
                        net: network.create_endpoint(),
                        drop_ack: false,
                        drop_input: false,
                    };
                    Player {
                        room: ArenaRoom::new(
                            link,
                            p.room.into_session(),
                            RepeatLastInputPredictor,
                            5,
                        ),
                        ..p
                    }
                })
                .collect();
            bind(&mut self.players, network, reliable, 0, 1);
            join_third(&mut self.players, network, reliable);
        }
    }
    pub fn trace(rng: &mut SplitMix64) {
        for reliable in [false, true] {
            let network = SimNetwork::new(rng.0);
            let n = 2 + rng.pick(2);
            let initialized = rng.pick(2) == 1;
            let players = (0..n)
                .map(|i| {
                    let mut config = RollbackConfig::new(n, i, 8, 0);
                    config.input_capacity = 24;
                    let mut session = DeterministicSession::new(config, 0).unwrap();
                    let mut world = World::default();
                    if initialized {
                        session.initialize(&mut world, 0).unwrap();
                    }
                    let link = Link {
                        net: network.create_endpoint(),
                        drop_ack: false,
                        drop_input: false,
                    };
                    let room = ArenaRoom::new(link, session, RepeatLastInputPredictor, 5);
                    Player {
                        room,
                        world,
                        checked: 0,
                    }
                })
                .collect();
            let mut g = Game {
                players,
                frame: 0,
                reference: World::default(),
                digests: vec![],
                prefixes: SettledPrefixLog::new(256),
            };
            // Bind the lobby before the seed is installed. Only an initialized
            // rematch with a reused epoch must retire the previous bindings.
            let ids = bind(&mut g.players, &network, reliable, 0, 1);
            for p in &mut g.players {
                p.room.reinitialize_with_seed(&mut p.world, 0).unwrap();
            }
            for (p, id) in g.players.iter().zip(ids) {
                assert_eq!(p.room.peer_ack(id).is_none(), initialized);
            }
            if initialized {
                for (p, id) in g.players.iter_mut().zip(ids) {
                    let mut closed = vec![];
                    let _ = p
                        .room
                        .poll(Timestamp::ZERO, PollBudget::default(), &mut closed);
                    assert!(
                        closed.iter().any(|e| matches!(
                            e,
                            ArenaRoomEvent::PeerDisconnected {
                                session_id,
                                reason: DisconnectReason::LocalClose(409),
                                ..
                            } if *session_id == id
                        )),
                        "rematch epoch collision must emit PeerDisconnected(LocalClose(409)): {closed:?}"
                    );
                    assert!(
                        !closed.iter().any(|e| matches!(
                            e,
                            ArenaRoomEvent::PeerConnected { session_id, .. } if *session_id == id
                        )),
                        "stale driver Connected must not resurrect closed rematch session: {closed:?}"
                    );
                    p.room.driver_mut().net = network.create_endpoint();
                }
                bind(&mut g.players, &network, reliable, 0, 1);
            }
            if n == 3 {
                g.advance(rng.pick(5), false, false);
                if rng.pick(2) == 0 {
                    g.rewrap(&network, reliable);
                } else {
                    join_third(&mut g.players, &network, reliable);
                }
            }
            g.advance(3, false, false);
            assert!(g.players.iter().all(|p| p.checked + 1 >= g.frame));
            for _ in 0..rng.steps() {
                match rng.pick(4) {
                    0 => g.advance(1 + rng.pick(2), true, !reliable),
                    1 => {
                        g.checkpoint(n);
                        g.rewrap(&network, reliable);
                    }
                    2 => g.forward(1 + rng.pick(n)),
                    _ => g.advance(1 + rng.pick(3), rng.pick(2) == 0, false),
                }
                g.advance(3, false, false);
                assert!(g.players.iter().all(|p| p.checked + 1 >= g.frame));
            }
            if rng.pick(4) == 0 {
                g.checkpoint(n);
                g.rewrap(&network, reliable);
                g.advance(64, true, false);
                for (i, p) in g.players.iter_mut().enumerate() {
                    assert_eq!(
                        p.room.advance_local_frame(
                            &mut p.world,
                            input(g.frame, i),
                            Timestamp::from_millis(g.frame * 16)
                        ),
                        Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap))
                    );
                }
                // Move the authoritative snapshot forward past the gap and replace
                // the stalled connections so obsolete ACK cursors cannot survive.
                g.record(&(0..n).map(|i| input(g.frame, i)).collect::<Vec<_>>());
                g.checkpoint(n);
                g.rewrap(&network, reliable);
            }
            g.advance(6, false, false);
            // A repeated final input makes the last speculative prediction
            // correct. Compare both the committed boundary and the live world.
            g.step(g.frame - 1, false, false);
            for p in &mut g.players {
                let mut bytes = vec![];
                let (frame, _) = p
                    .room
                    .export_portable_checkpoint(&mut p.world, &mut bytes)
                    .unwrap();
                assert_eq!(frame, BeforeFrame(g.frame - 1));
                assert_eq!(bytes, g.digests[g.frame as usize - 2]);
                assert_eq!(
                    p.world.state_digest().unwrap(),
                    g.reference.state_digest().unwrap()
                );
            }
            g.verify();
            assert!(g.players.iter().all(|p| p.checked + 1 == g.frame));
        }
    }
}
