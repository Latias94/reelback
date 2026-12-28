use super::*;
use reelback_core::{
    DriverKey, EgressBudgetConfig, EgressBudgetStatus, InMemoryClientDriver, PollOutcome,
    RejectedMessage, TelemetryEvent, TelemetrySink, TransportCapabilities, TransportTelemetry,
};

mod input_ack;

const POLL: PollBudget = PollBudget {
    max_events: 4096,
    max_bytes: 4 * 1024 * 1024,
};

// Keep real scope and state ACKs while recording only accepted payloads.
struct Capture {
    inner: InMemoryServerDriver,
    packets: Vec<(SessionId, OutboundMessage)>,
    first: Option<SessionId>,
    degraded: Option<TransportTelemetry>,
    reject_state: bool,
    reliable_fallback: bool,
}
impl TransportDriver for Capture {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let start = events.len();
        let outcome = self.inner.poll(now, events, budget);
        if self.reliable_fallback {
            for event in &mut events[start..] {
                if let TransportEvent::Connected { capabilities, .. } = event {
                    capabilities.unreliable = reelback_core::UnreliableCapability::ReliableFallback;
                }
            }
        }
        outcome
    }
    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.first.get_or_insert(session);
        if self.reject_state && message.lane == Lane::UnreliableFast {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        // Model an accepted snapshot later shed by the fallback writer.
        if !(self.reliable_fallback && message.is_replaceable_snapshot) {
            self.inner.try_send(session, message.clone(), now)?;
        }
        self.packets.push((session, message));
        Ok(())
    }
    fn capabilities(&self, s: SessionId) -> Option<TransportCapabilities> {
        let mut caps = self.inner.capabilities(s)?;
        if self.reliable_fallback {
            caps.unreliable = reelback_core::UnreliableCapability::ReliableFallback;
        }
        Some(caps)
    }
    fn payload_limits(&self, s: SessionId) -> Option<PayloadLimits> {
        self.inner.payload_limits(s)
    }
    fn telemetry(&self, s: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        if self.first == Some(s) && self.degraded.is_some() {
            return self.degraded;
        }
        self.inner.telemetry(s, now)
    }
    fn flush(&mut self, now: Timestamp) {
        self.inner.flush(now);
    }
    fn disconnect(&mut self, s: SessionId, reason: DisconnectReason) {
        self.inner.disconnect(s, reason);
    }
}
#[derive(Default)]
struct Drops(usize);
impl TelemetrySink for Drops {
    fn on_event(&mut self, event: TelemetryEvent) {
        if matches!(event, TelemetryEvent::BudgetDrop { .. }) {
            self.0 += 1;
        }
    }
}
struct Room {
    server: ServerRoom,
    clients: Vec<ClientRoom<InMemoryClientDriver>>,
    driver: DriverKey<Capture>,
    component: ComponentId,
    updates: BTreeMap<EntityKey, usize>,
    drops: Drops,
}
impl Room {
    fn new(peers: usize, cfg: EgressBudgetConfig) -> Self {
        Self::with_schema(
            peers,
            ServerRoomConfig {
                egress_budget: Some(cfg),
                parallel_peer_threshold: usize::MAX,
                ..Default::default()
            },
            make_schema_table(),
        )
    }
    fn with_schema(
        peers: usize,
        config: ServerRoomConfig,
        (schemas, component): (SchemaTable, ComponentId),
    ) -> Self {
        Self::with_transport(peers, config, (schemas, component), false)
    }
    fn with_transport(
        peers: usize,
        config: ServerRoomConfig,
        (schemas, component): (SchemaTable, ComponentId),
        reliable_fallback: bool,
    ) -> Self {
        let inner =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let mut clients: Vec<_> = (0..peers)
            .map(|_| {
                ClientRoom::new(
                    inner.connect_local_client(Vec::new()),
                    schemas.clone(),
                    ClientRoomConfig::default(),
                )
            })
            .collect();
        let mut server = ServerRoom::new(schemas, config);
        let driver = server.mount_driver(Capture {
            inner,
            packets: Vec::new(),
            first: None,
            degraded: None,
            reject_state: false,
            reliable_fallback,
        });
        let _ = server.poll(Timestamp::ZERO, POLL, &mut Vec::new());
        for client in &mut clients {
            let _ = client.poll(Timestamp::ZERO, POLL, &mut Vec::new());
            client.signal_in_game().unwrap();
        }
        let _ = server.poll(Timestamp::ZERO, POLL, &mut Vec::new());
        assert_eq!(server.in_game_peer_count(), peers);
        assert_eq!(server.egress_status(), EgressBudgetStatus::default());
        Self {
            server,
            clients,
            driver,
            component,
            updates: BTreeMap::new(),
            drops: Drops::default(),
        }
    }
    fn capture(&self) -> &Capture {
        self.server.mux().driver(self.driver).unwrap()
    }
    fn capture_mut(&mut self) -> &mut Capture {
        self.server.mux_mut().driver_mut(self.driver).unwrap()
    }
    fn step(&mut self, tick: u64, count: u64) -> usize {
        let words = pack_words([tick as f64 / 8.0, 0.0, 1.0], tick as u32, 10);
        for id in 1..=count {
            self.server
                .upsert_component(
                    entity(id, 0),
                    self.component,
                    CompletedTick(tick),
                    &words,
                    false,
                )
                .unwrap();
        }
        self.send(tick, Timestamp::from_micros(tick * 1_000_000 / 60), count)
    }
    fn send(&mut self, tick: u64, now: Timestamp, count: u64) -> usize {
        self.capture_mut().packets.clear();
        let _ = self.server.poll(now, POLL, &mut Vec::new());
        let component = self.component;
        self.server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, visible, candidates| {
                    for id in 1..=count {
                        let entity = entity(id, 0);
                        visible.push((entity, ViewMask::PUBLIC));
                        candidates.push(PriorityCandidate {
                            entity,
                            component,
                            view: ViewMask::PUBLIC,
                            base_relevance: if id <= 2 { 2000 } else { 500 },
                            spawn_gen: 0,
                        });
                    }
                },
                &mut self.drops,
            )
            .unwrap();
        for client in &mut self.clients {
            let mut events = Vec::new();
            let _ = client.poll(now, POLL, &mut events);
            for event in events {
                if let ClientRoomEvent::ComponentUpdated { entity, .. } = event {
                    *self.updates.entry(entity).or_default() += 1;
                }
            }
        }
        self.capture()
            .packets
            .iter()
            .map(|(_, m)| m.payload.len())
            .sum()
    }
}

#[test]
fn fair_share_bounds_24_peers_and_preserves_near_updates() {
    let mut room = Room::new(24, EgressBudgetConfig::cloud_wan(1_000_000));
    room.server.set_entity_min_send_interval(entity(22, 0), 2);
    let mut samples = Vec::new();
    let mut sustained = 0;
    for tick in 1..=240 {
        let bytes = room.step(tick, 22);
        samples.push(bytes as u64);
        let status = room.server.egress_status();
        assert_eq!(status.active_peer_budget_bytes, 86);
        let start = tick.saturating_sub(16);
        let sum: u64 = samples.iter().skip(start as usize).sum();
        let elapsed = tick * 1_000_000 / 60 - (start + 1) * 1_000_000 / 60 + 16_666;
        assert_eq!(status.estimated_room_egress_bps, sum * 8_000_000 / elapsed);
        if tick == 60 {
            room.updates.clear();
        } else if tick > 60 {
            sustained += bytes;
        }
    }
    let bps = sustained * 8 / 3;
    assert!((750_000..=1_250_000).contains(&bps), "{bps} bps");
    assert!(room.server.egress_status().room_interval_multiplier > 1);
    let near = room.updates[&entity(1, 0)];
    let far = room.updates[&entity(8, 0)];
    let distant = room.updates[&entity(22, 0)];
    println!("{bps} bps, near {near}, far {far}, distant {distant}");
    assert!(distant > 0 && far * 2 >= distant * 3);
    assert!(far > 0 && near * 2 >= far * 3, "near {near} far {far}");
    assert_eq!(room.drops.0, 0);
}

#[test]
fn low_rate_tokens_charge_the_whole_packet_in_steady_state() {
    const OVERHEAD: usize = 80;
    const SECONDS: usize = 20;
    // Exercise the room share and per-peer cap independently at ten bytes per tick.
    for (room_cap, peer_cap) in [(9_600, 0), (0, 4_800)] {
        let mut room = Room::with_schema(
            2,
            ServerRoomConfig {
                max_datagram_bytes: 64,
                egress_budget: Some(EgressBudgetConfig {
                    max_peer_egress_bps: peer_cap,
                    ..EgressBudgetConfig::cloud_wan(room_cap).with_packet_overhead(OVERHEAD)
                }),
                ..Default::default()
            },
            make_schema_table(),
        );
        let mut wire = BTreeMap::<SessionId, usize>::new();
        for tick in 1..=60 + 60 * SECONDS {
            room.step(tick as u64, 1);
            if tick > 60 {
                for (session, msg) in &room.capture().packets {
                    *wire.entry(*session).or_default() += msg.payload.len() + OVERHEAD;
                }
            }
        }
        assert_eq!(wire.len(), 2);
        // A whole packet can straddle the sample boundary.
        let budget = 4_800 * SECONDS / 8;
        for bytes in wire.values() {
            assert!(
                bytes.abs_diff(budget) <= 64 + OVERHEAD,
                "{bytes} vs {budget}"
            );
        }
    }
}

#[test]
fn hysteresis_requires_consecutive_samples_in_both_directions() {
    let mut room = Room::new(1, EgressBudgetConfig::cloud_wan(24_000));
    for tick in 1..=8 {
        room.step(tick, 5);
        assert_eq!(
            room.server.egress_status().room_interval_multiplier,
            1 << (tick / 4)
        );
    }
    // Stop dirtying the world while retaining the same scope and committed baselines.
    let mut low = 0;
    for tick in 9..=60 {
        room.send(tick, Timestamp::from_micros(tick * 1_000_000 / 60), 5);
        let status = room.server.egress_status();
        if status.estimated_room_egress_bps <= 14_400 {
            low += 1;
        } else {
            low = 0;
        }
        assert_eq!(
            status.room_interval_multiplier,
            match low {
                0..=14 => 4,
                15..=29 => 2,
                _ => 1,
            },
            "tick {tick}"
        );
    }
    assert!(low >= 30);
}

#[test]
fn peer_bandwidth_and_loss_are_isolated_and_optional() {
    for respect_peer_telemetry in [true, false] {
        let mut room = Room::new(
            2,
            EgressBudgetConfig {
                respect_peer_telemetry,
                ..EgressBudgetConfig::cloud_wan(8_000_000)
            },
        );
        let ids: Vec<_> = room.server.in_game_peers().map(|(sid, _)| sid).collect();
        for (tick, acked, estimated, loss, queue_delay_us, factor) in [
            // Light-traffic healthy peer: low idle acked goodput MUST NOT override high CC estimate.
            (1, Some(48_000), Some(8_000_000), None, None, 1),
            // Congested CC estimate overrides stale higher acked window.
            (2, Some(8_000_000), Some(48_000), None, None, 4),
            // Driver exposing only acked_bandwidth_bps falls back cleanly.
            (3, Some(180_000), None, None, None, 2),
            // High packet loss or bottleneck queue delay independently throttles the peer.
            (4, None, None, Some(150_000), None, 2),
            (5, None, Some(8_000_000), Some(99_999), Some(60_000), 2),
            (
                6,
                Some(48_000),
                Some(8_000_000),
                Some(99_999),
                Some(10_000),
                1,
            ),
        ] {
            room.capture_mut().degraded = Some(TransportTelemetry {
                acked_bandwidth_bps: acked,
                estimated_bandwidth_bps: estimated,
                packet_loss_ppm: loss,
                queue_delay_us,
                ..Default::default()
            });
            room.step(tick, 4);
            assert_eq!(
                room.server.peer_interval_multiplier(ids[0]),
                if respect_peer_telemetry { factor } else { 1 }
            );
            assert_eq!(room.server.peer_interval_multiplier(ids[1]), 1);
            assert_eq!(
                room.server.peer_interval_multiplier(SessionId::new(999, 1)),
                1
            );
            assert_eq!(room.server.egress_status().room_interval_multiplier, 1);
        }
    }
}

#[test]
fn mixed_priority_group_waits_together_then_flushes_on_sleep() {
    let mut room = Room::new(1, EgressBudgetConfig::default());
    room.capture_mut().degraded = Some(TransportTelemetry {
        acked_bandwidth_bps: Some(120_000),
        ..Default::default()
    });
    let near = entity(1, 0);
    let far = entity(3, 0);
    for key in [near, far] {
        room.server.set_entity_replication_group(key, 1);
    }
    room.step(1, 3);
    room.step(2, 3);
    room.step(3, 3);
    assert_eq!(room.updates[&near], 1);
    assert_eq!(room.updates[&far], 1);
    assert_eq!(room.updates[&entity(2, 0)], 2);
    let words = pack_words([1.0, 0.0, 0.0], 4, 10);
    room.server
        .upsert_component(far, room.component, CompletedTick(4), &words, true)
        .unwrap();
    room.send(4, Timestamp::from_micros(66_666), 3);
    assert_eq!(room.updates[&near], 2);
    assert_eq!(room.updates[&far], 2);
    assert_eq!(room.server.egress_status().room_interval_multiplier, 1);
}

#[test]
fn full_records_can_borrow_an_mtu_and_scope_changes_pass_through_deficits() {
    let fields = (0..38)
        .map(|i| FieldDesc::new(format!("ref_{i}").leak(), FieldKind::EntityRef))
        .collect::<Vec<_>>()
        .leak();
    let mut schemas = SchemaTable::new();
    let component = schemas
        .register(ComponentSchema::new("Links", 1, fields).unwrap())
        .unwrap();
    let mut room = Room::with_schema(
        1,
        ServerRoomConfig {
            egress_budget: Some(EgressBudgetConfig::cloud_wan(9_600)),
            max_datagram_bytes: 400,
            ..Default::default()
        },
        (schemas, component),
    );
    let key = entity(1, 0);
    let mut bytes = Vec::new();
    for tick in 1..=40 {
        let words = [tick as u32; 76];
        room.server
            .upsert_component(key, component, CompletedTick(tick), &words, false)
            .unwrap();
        let sent = room.send(tick, Timestamp::ZERO, u64::from(tick != 5));
        bytes.push(sent as u64);
        let status = room.server.egress_status();
        let total: u64 = bytes.iter().rev().take(16).sum();
        assert_eq!(
            status.estimated_room_egress_bps,
            total * 8_000_000 / (tick.min(16) * 16_666)
        );
        assert_eq!(status.active_peer_budget_bytes, 20);
        match tick {
            2 => {
                assert!((300..=400).contains(&sent));
                assert_eq!(
                    room.clients[0].latest_component_words(key, component),
                    Some(words.as_slice())
                );
            }
            4 => {
                assert_eq!(sent, 0);
                assert_eq!(status.throttled_ticks, 1);
            }
            5 | 6 => {
                assert!(sent > 0);
                assert!(
                    room.capture()
                        .packets
                        .iter()
                        .all(|(_, m)| m.lane == Lane::ReliableOrdered)
                );
                assert_eq!(room.clients[0].is_entity_spawned(key), tick == 6);
            }
            _ => {}
        }
    }
    assert!(room.updates[&key] >= 3);
    assert_eq!(room.drops.0, 0);
}

#[test]
fn rejected_state_does_not_spend_tokens_or_raise_measured_rate() {
    let mut room = Room::new(
        2,
        EgressBudgetConfig {
            max_peer_egress_bps: 480,
            ..Default::default()
        },
    );
    room.capture_mut().reject_state = true;
    room.step(1, 6);
    for tick in 2..=18 {
        assert_eq!(room.step(tick, 6), 0);
    }
    assert_eq!(room.drops.0, 34);
    assert_eq!(room.server.egress_status().estimated_room_egress_bps, 0);
    assert_eq!(room.server.egress_status().active_peer_budget_bytes, 1);
    room.capture_mut().reject_state = false;
    assert!(room.step(19, 6) > 0);
    assert_eq!(room.updates[&entity(6, 0)], 2);
}

#[cfg(feature = "parallel")]
#[test]
fn parallel_matches_serial_packets_and_budget_per_tick() {
    let build = |parallel_peer_threshold| {
        let mut room = Room::with_schema(
            20,
            ServerRoomConfig {
                egress_budget: Some(EgressBudgetConfig::cloud_wan(800_000)),
                parallel_peer_threshold,
                parallel_max_threads: 4,
                ..Default::default()
            },
            make_schema_table(),
        );
        room.capture_mut().degraded = Some(TransportTelemetry {
            acked_bandwidth_bps: Some(9_600),
            ..Default::default()
        });
        room
    };
    let (mut serial, mut parallel) = (build(usize::MAX), build(2));
    for tick in 1..=40 {
        let count = if (20..25).contains(&tick) { 4 } else { 9 };
        assert_eq!(serial.step(tick, count), parallel.step(tick, count));
        assert_eq!(serial.capture().packets, parallel.capture().packets);
        assert_eq!(
            serial.server.egress_status(),
            parallel.server.egress_status()
        );
        for (session, _) in serial.server.in_game_peers() {
            assert_eq!(
                serial.server.peer_interval_multiplier(session),
                parallel.server.peer_interval_multiplier(session)
            );
        }
    }
    assert!(serial.server.egress_status().throttled_ticks > 0);
    assert_eq!(serial.updates, parallel.updates);
}

#[test]
fn ultra_low_bandwidth_room_stays_within_budget_and_large_mtu_never_panics() {
    // P1 #4: 9_600 bps across 40 peers at 60 Hz => 240 bps/peer = 0.5 B/peer/tick (< 1 B/tick!).
    let mut room = Room::new(40, EgressBudgetConfig::cloud_wan(9_600));
    let mut sustained_bytes = 0usize;
    for tick in 1..=900 {
        let sent = room.step(tick, 4);
        if tick > 180 {
            sustained_bytes += sent;
        }
    }
    // 720 ticks = 12 seconds steady state; 9_600 bps * 12s = 14_400 bytes.
    let steady_bps = sustained_bytes * 8 / 12;
    assert!(
        steady_bps <= 10_500,
        "ultra-low budget overshot: {steady_bps} bps (expected ~9_600 bps, NOT 19_200+ bps)"
    );

    // P2 #6: `estimated_bandwidth_bps = Some(0)` MUST fall back to positive `acked_bandwidth_bps`.
    let mut iso = Room::new(1, EgressBudgetConfig::cloud_wan(8_000_000));
    let (sid, _) = iso.server.in_game_peers().next().unwrap();
    iso.capture_mut().degraded = Some(TransportTelemetry {
        estimated_bandwidth_bps: Some(0),
        acked_bandwidth_bps: Some(48_000),
        ..Default::default()
    });
    iso.step(1, 2);
    assert_eq!(iso.server.peer_interval_multiplier(sid), 4);

    // P2 #4: Dynamic `PayloadLimitsChanged` with `1usize << 63` MUST NOT panic on token clamp.
    let mut huge_mtu = Room::with_schema(
        1,
        ServerRoomConfig {
            egress_budget: Some(EgressBudgetConfig::cloud_wan(100_000)),
            max_datagram_bytes: usize::MAX,
            ..Default::default()
        },
        make_schema_table(),
    );
    let sid = huge_mtu.clients[0].session_id().unwrap();
    assert!(huge_mtu.capture_mut().inner.set_payload_limits(
        sid,
        reelback_core::PayloadLimits {
            max_unreliable_payload: (usize::MAX / 2) + 1,
            ..Default::default()
        },
    ));
    let _ = huge_mtu
        .server
        .poll(Timestamp(16_666), PollBudget::default(), &mut Vec::new());
    let _ = huge_mtu.send(1, Timestamp(33_333), 0);
}

#[test]
fn token_deficit_still_flushes_sleep_and_view_upgrade_with_atomic_group() {
    // P2 #5: Build a large deficit on tick 2, then verify tick 3 normal delta is paced while
    // tick 4 sleep transition + atomic group sibling flush immediately without stalling.
    let mut room = Room::with_schema(
        1,
        ServerRoomConfig {
            egress_budget: Some(EgressBudgetConfig::cloud_wan(9_600)),
            max_datagram_bytes: 600,
            ..Default::default()
        },
        make_schema_table(),
    );
    let a = entity(1, 0);
    let b = entity(2, 0);
    room.server.set_entity_replication_group(a, 7);
    room.server.set_entity_replication_group(b, 7);
    // Spawn & establish initial baselines, consuming tokens into deficit.
    room.step(1, 10);
    room.step(2, 10);
    let before_a = room.updates.get(&a).copied().unwrap_or(0);
    let before_b = room.updates.get(&b).copied().unwrap_or(0);
    // Transition `a` into sleeping state while `b` also updates in the same atomic group.
    let words = pack_words([3.0, 0.0, 0.0], 99, 12);
    room.server
        .upsert_component(a, room.component, CompletedTick(3), &words, true)
        .unwrap();
    room.server
        .upsert_component(b, room.component, CompletedTick(3), &words, false)
        .unwrap();
    let sent = room.send(3, Timestamp::from_micros(50_000), 10);
    assert!(sent > 0, "sleep transition must bypass token deficit");
    assert!(room.updates.get(&a).copied().unwrap_or(0) > before_a);
    assert!(room.updates.get(&b).copied().unwrap_or(0) > before_b);
}

#[test]
fn deficit_intersects_before_filtering_and_repairs_dropped_rest_pose() {
    let mut room = Room::new(1, EgressBudgetConfig::cloud_wan(960));
    room.step(1, 10);
    room.step(2, 10);
    let key = entity(1, 0);
    let component = room.component;
    let now = Timestamp::from_millis(50);
    let _ = room.server.poll(now, POLL, &mut vec![]);
    let sid = room.server.in_game_peers().next().unwrap().0;
    let base = room
        .server
        .peer_replication(sid)
        .unwrap()
        .baseline(key, component)
        .unwrap();
    assert_eq!(base.acked_view_mask, ViewMask::PUBLIC);
    for (tick, other) in [
        (3, ViewMask::PUBLIC.union(ViewMask::OWNER)),
        (4, ViewMask::OWNER),
    ] {
        room.server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, scope, candidates| {
                    for id in 1..=10 {
                        scope.push((entity(id, 0), ViewMask::ALL));
                    }
                    for view in [other, ViewMask::PUBLIC] {
                        candidates.push(PriorityCandidate {
                            entity: key,
                            component,
                            view,
                            spawn_gen: 0,
                            base_relevance: 2000,
                        });
                    }
                },
                &mut room.drops,
            )
            .unwrap();
        let mut events = vec![];
        let _ = room.clients[0].poll(now, POLL, &mut events);
        assert!(
            !events
                .iter()
                .any(|ev| matches!(ev, ClientRoomEvent::ComponentUpdated { .. }))
        );
        assert_eq!(
            room.clients[0]
                .latest_component_words(key, component)
                .unwrap()[7],
            0
        );
    }
    for tick in [5, 6, 7] {
        if tick != 6 {
            room.server
                .upsert_component(
                    key,
                    component,
                    CompletedTick(tick),
                    &pack_words([0.; 3], tick as u32, 99),
                    true,
                )
                .unwrap();
        }
        room.capture_mut().reliable_fallback = tick == 5;
        room.send(tick, Timestamp::from_millis(tick * 17), 10);
        let hp = room.clients[0]
            .latest_component_words(key, component)
            .unwrap()[6];
        assert_eq!(
            hp,
            match tick {
                5 => 2,
                6 => 5,
                _ => 7,
            }
        );
    }
}

#[test]
fn a_late_join_burst_does_not_starve_the_existing_near_entity() {
    let mut room = Room::new(1, EgressBudgetConfig::cloud_wan(500_000));
    for tick in 1..=5 {
        room.step(tick, 16);
    }
    let mut newcomers: Vec<_> = (0..8)
        .map(|_| {
            ClientRoom::new(
                room.capture().inner.connect_local_client(vec![]),
                make_schema_table().0,
                ClientRoomConfig::default(),
            )
        })
        .collect();
    let now = Timestamp::from_millis(90);
    let _ = room.server.poll(now, POLL, &mut vec![]);
    for c in &mut newcomers {
        let _ = c.poll(now, POLL, &mut vec![]);
        c.signal_in_game().unwrap();
    }
    let _ = room.server.poll(now, POLL, &mut vec![]);
    assert_eq!(room.server.in_game_peer_count(), 9);
    room.clients.extend(newcomers);
    let mut fresh = 0;
    for tick in 6..=45 {
        room.step(tick, 16);
        if room.clients[0]
            .latest_component_words(entity(1, 0), room.component)
            .unwrap()[6]
            == tick as u32
        {
            fresh += 1;
        }
    }
    assert!(fresh >= 10);
    assert!(
        room.clients
            .iter()
            .all(|c| c.is_entity_spawned(entity(16, 0)))
    );
}

#[test]
fn blackout_evicts_client_history_and_recovers_after_a_300_tick_stall() {
    let mut r = Room::with_schema(1, ServerRoomConfig::default(), make_schema_table());
    let key = entity(1, 0);
    r.step(1, 1);
    r.step(2, 1);
    let sid = r.server.in_game_peers().next().unwrap().0;
    let _ = r.server.poll(Timestamp::from_millis(34), POLL, &mut vec![]);
    let first = r
        .server
        .peer_replication(sid)
        .unwrap()
        .baseline(key, r.component)
        .unwrap()
        .acked_rev;
    for tick in 3..=37 {
        r.step(tick, 1);
        let mut discarded = vec![];
        let _ = r
            .server
            .mux_mut()
            .poll(Timestamp::from_millis(tick * 17), &mut discarded, POLL);
        assert!(discarded.iter().any(|e|matches!(e,TransportEvent::Message(m) if m.payload.first()==Some(&WIRE_TAG_FAST_ACK))));
    }
    assert_eq!(
        r.server
            .peer_replication(sid)
            .unwrap()
            .baseline(key, r.component)
            .unwrap()
            .acked_rev,
        first
    );
    assert!(
        r.clients[0]
            .component_words_at_rev(key, r.component, first)
            .is_none()
    );
    assert_eq!(
        r.clients[0]
            .latest_component_words(key, r.component)
            .unwrap()[6],
        37
    );
    let mut stalled = r.clients.pop().unwrap();
    for tick in 38..=337 {
        r.step(tick, 1);
    }
    let _ = stalled.poll(Timestamp::from_millis(5640), POLL, &mut vec![]);
    r.clients.push(stalled);
    for tick in 338..=345 {
        r.step(tick, 1);
    }
    assert_eq!(
        r.clients[0]
            .latest_component_words(key, r.component)
            .unwrap()[6],
        345
    );
}

#[test]
fn lifecycle_budget_closes_optional_parent_refs_and_recycles_incarnations() {
    static FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("parent_present", FieldKind::Bool),
        FieldDesc::new("parent_value", FieldKind::EntityRef).with_optional_presence_index(0),
    ];
    let mut schemas = SchemaTable::new();
    let component = schemas
        .register(ComponentSchema::new("Links", 1, &FIELDS).unwrap())
        .unwrap();
    let mut r = Room::with_schema(
        1,
        ServerRoomConfig {
            max_lifecycle_cmds_per_tick: 1,
            ..Default::default()
        },
        (schemas, component),
    );
    let root = entity(1, 0);
    let parent = entity(2, 0);
    let old = entity(42, 0);
    let new = entity(42, 1);
    r.server.set_entity_parent(root, Some(parent));
    for key in [root, parent, old] {
        r.server
            .upsert_component(key, component, CompletedTick(1), &[0; 3], true)
            .unwrap();
    }
    let dormant = entity(7, 0);
    r.server
        .upsert_component(dormant, component, CompletedTick(1), &[0; 3], true)
        .unwrap();
    r.server.despawn_entity(dormant);
    let send = |r: &mut Room, tick| {
        r.send(tick, Timestamp::from_millis(tick * 16), 1);
        assert!(!r.clients[0].is_entity_spawned(dormant));
        for (_, m) in &r.capture().packets {
            if m.payload.first() == Some(&WIRE_TAG_SCOPE_LIFECYCLE) {
                assert_eq!(m.payload[1..3], [1, 0]);
            }
        }
    };
    for t in 1..=4 {
        send(&mut r, t);
    }
    assert!(r.clients[0].is_entity_spawned(parent));
    assert!(!r.clients[0].is_entity_spawned(old));
    r.server
        .upsert_component(parent, component, CompletedTick(5), &[1, 42, 0], true)
        .unwrap();
    for t in 5..=7 {
        send(&mut r, t);
    }
    assert!(r.clients[0].is_entity_spawned(old));
    r.server.despawn_entity(old);
    r.server
        .upsert_component(new, component, CompletedTick(8), &[0; 3], true)
        .unwrap();
    for t in 8..=12 {
        send(&mut r, t);
    }
    assert!(!r.clients[0].is_entity_spawned(old));
    assert!(r.clients[0].is_entity_spawned(new));
    r.server.despawn_entity(parent);
    for t in 13..=17 {
        send(&mut r, t);
    }
    assert_eq!(r.clients[0].spawned_entity_count(), 1);
    assert!(r.clients[0].is_entity_spawned(root));
}

#[test]
fn owner_only_component_has_no_public_words_to_inherit() {
    static FIELDS: [FieldDesc; 1] =
        [FieldDesc::new("secret", FieldKind::Bool).with_view(ViewMask::OWNER)];
    let mut schemas = SchemaTable::new();
    let component = schemas
        .register(ComponentSchema::new("Private", 1, &FIELDS).unwrap())
        .unwrap();
    let mut r = Room::with_schema(1, ServerRoomConfig::default(), (schemas, component));
    let key = entity(1, 0);
    r.server
        .upsert_component(key, component, CompletedTick(1), &[1], false)
        .unwrap();
    for t in 1..=4 {
        r.send(t, Timestamp::from_millis(t * 16), 1);
    }
    assert!(
        r.clients[0]
            .latest_component_words(key, component)
            .is_none_or(|w| w == [0])
    );
}

#[test]
fn room_rebinds_dummy_generations_after_scope_reentry() {
    for hint in [0, 1] {
        let mut r = Room::with_schema(1, ServerRoomConfig::default(), make_schema_table());
        let key = entity(1, 0);
        let mut received = Vec::new();
        let component = r.component;
        for tick in 1..=9 {
            let now = Timestamp::from_millis(tick * 16);
            let _ = r.server.poll(now, POLL, &mut vec![]);
            r.server
                .upsert_component(
                    key,
                    component,
                    CompletedTick(tick),
                    &pack_words([0.; 3], tick as u32, 1),
                    false,
                )
                .unwrap();
            r.server
                .broadcast_tick(
                    CompletedTick(tick),
                    now,
                    |_, _, visible, candidates| {
                        if !(4..=6).contains(&tick) {
                            visible.push((key, ViewMask::PUBLIC));
                            candidates.push(PriorityCandidate {
                                entity: key,
                                component,
                                view: ViewMask::ALL,
                                base_relevance: 1,
                                spawn_gen: hint,
                            });
                        }
                    },
                    &mut r.drops,
                )
                .unwrap();
            let mut events = vec![];
            let _ = r.clients[0].poll(now, POLL, &mut events);
            for ev in events {
                if let ClientRoomEvent::ComponentUpdated { tick, view, .. } = ev {
                    assert_eq!(view, ViewMask::PUBLIC);
                    received.push(tick.0);
                }
            }
        }
        assert!(received.iter().any(|&t| t < 4));
        assert!(received.iter().any(|&t| t >= 7));
    }
}
