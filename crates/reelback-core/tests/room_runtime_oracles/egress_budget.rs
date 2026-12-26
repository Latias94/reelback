use super::*;
use reelback_core::{
    DriverKey, EgressBudgetConfig, EgressBudgetStatus, InMemoryClientDriver, PollOutcome,
    RejectedMessage, TelemetryEvent, TelemetrySink, TransportCapabilities, TransportTelemetry,
};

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
}
impl TransportDriver for Capture {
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
    ) -> Result<(), RejectedMessage> {
        self.first.get_or_insert(session);
        if self.reject_state && message.lane == Lane::UnreliableFast {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        self.inner.try_send(session, message.clone())?;
        self.packets.push((session, message));
        Ok(())
    }
    fn capabilities(&self, s: SessionId) -> Option<TransportCapabilities> {
        self.inner.capabilities(s)
    }
    fn payload_limits(&self, s: SessionId) -> Option<PayloadLimits> {
        self.inner.payload_limits(s)
    }
    fn telemetry(&self, s: SessionId) -> Option<TransportTelemetry> {
        if self.first == Some(s) && self.degraded.is_some() {
            return self.degraded;
        }
        self.inner.telemetry(s)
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
        self.server.mux().driver_ref(self.driver).unwrap()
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
        let _ = self.server.poll(now, POLL, &mut Vec::new());
        self.capture_mut().packets.clear();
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
        for (tick, acked, estimated, loss, factor) in [
            (1, Some(48_000), Some(8_000_000), None, 4),
            (2, None, Some(180_000), None, 2),
            (3, None, None, Some(150_000), 2),
            (4, Some(8_000_000), Some(48_000), Some(99_999), 1),
        ] {
            room.capture_mut().degraded = Some(TransportTelemetry {
                acked_bandwidth_bps: acked,
                estimated_bandwidth_bps: estimated,
                packet_loss_ppm: loss,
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
    static FIELDS: [FieldDesc; 38] = [FieldDesc::new("ref", FieldKind::EntityRef); 38];
    let mut schemas = SchemaTable::new();
    let component = schemas
        .register(ComponentSchema::new("Links", 1, &FIELDS).unwrap())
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
