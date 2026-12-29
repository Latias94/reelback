use super::*;
use reelback_core::{
    DriverKey, DualRadiusInterest, InMemoryClientDriver, PollOutcome, RejectedMessage,
    SpatialGridConfig, SpatialGridInterest, SpatialPos, TelemetryEvent, TelemetrySink,
    TransportCapabilities, TransportTelemetry,
};

const BUDGET: PollBudget = PollBudget {
    max_events: 4096,
    max_bytes: 4 * 1024 * 1024,
};
const MTU: usize = 130;

// Deliberately non-Send. All interactions with the driver must stay on the calling thread.
struct Capture {
    inner: InMemoryServerDriver,
    tick: u64,
    packets: Vec<(SessionId, OutboundMessage, bool)>,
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
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        let block = session.index.is_multiple_of(5) && self.tick % 4 == 1;
        self.packets.push((session, message.clone(), block));
        if block {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        self.inner.try_send(session, message, now)
    }
    fn capabilities(&self, s: SessionId) -> Option<TransportCapabilities> {
        self.inner.capabilities(s)
    }
    fn payload_limits(&self, s: SessionId) -> Option<PayloadLimits> {
        self.inner.payload_limits(s)
    }
    fn telemetry(&self, s: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.inner.telemetry(s, now)
    }
    fn flush(&mut self, now: Timestamp) {
        self.inner.flush(now);
    }
    fn disconnect(&mut self, s: SessionId, r: DisconnectReason) {
        self.inner.disconnect(s, r);
    }
}
#[derive(Default)]
struct Events {
    log: Vec<TelemetryEvent>,
    profiler: NetDbgBitProfiler,
}
impl TelemetrySink for Events {
    fn on_event(&mut self, e: TelemetryEvent) {
        self.log.push(e);
        self.profiler.on_event(e);
    }
}
struct World {
    server: ServerRoom,
    clients: Vec<ClientRoom<InMemoryClientDriver>>,
    driver: DriverKey<Capture>,
    events: Events,
    component: ComponentId,
    grid: SpatialGridInterest,
}
impl World {
    fn new(threshold: usize, threads: usize) -> Self {
        static FIELDS: [FieldDesc; 2] = [
            FieldDesc::new("target", FieldKind::EntityRef),
            FieldDesc::new("health", FieldKind::BoundedU32 { min: 0, max: 1023 }),
        ];
        let schema = ComponentSchema::new("Linked", 1, &FIELDS).unwrap();
        let component = schema.id();
        let mut schemas = SchemaTable::new();
        schemas.register(schema).unwrap();
        let mut config = ServerRoomConfig {
            max_datagram_bytes: MTU,
            max_lifecycle_cmds_per_tick: 24,
            ..Default::default()
        };
        assert_eq!(
            (config.parallel_peer_threshold, config.parallel_max_threads),
            (16, 0)
        );
        config.parallel_peer_threshold = threshold;
        config.parallel_max_threads = threads;
        let inner =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let mut clients: Vec<_> = (0..64)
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
            tick: 0,
        });
        let _ = server.poll(Timestamp::ZERO, BUDGET, &mut Vec::new());
        for client in &mut clients {
            let _ = client.poll(Timestamp::ZERO, BUDGET, &mut Vec::new());
            client.signal_in_game().unwrap();
        }
        let _ = server.poll(Timestamp::ZERO, BUDGET, &mut Vec::new());
        assert_eq!(server.in_game_peer_count(), 64);
        let mut grid = SpatialGridInterest::new(SpatialGridConfig {
            cell_size: 4,
            max_entities: 256,
            max_query_cells: 64,
        })
        .unwrap();
        for i in 1..=256 {
            let key = entity(i, 0);
            grid.upsert_entity(
                key,
                SpatialPos::xz((i as i64 - 1) % 16, (i as i64 - 1) / 16),
            )
            .unwrap();
            if i < 255 {
                server
                    .entity_meta()
                    .set_entity_parent(key, Some(entity(255, 0)));
            }
            server
                .entity_meta()
                .set_entity_packing_group(key, reelback_core::PackingGroupId(i.div_ceil(2) as u32));
            if i % 3 == 0 {
                server.entity_meta().set_entity_min_send_interval(key, 4);
            }
            if i % 7 == 0 {
                server.entity_meta().set_entity_min_send_interval(key, 2);
            }
        }
        Self {
            server,
            clients,
            driver,
            component,
            grid,
            events: Events::default(),
        }
    }
    fn capture(&self) -> &Capture {
        self.server.mux().driver(self.driver).unwrap()
    }
    fn step(&mut self, tick: u64) -> usize {
        let now = Timestamp::from_millis(tick * 16);
        let drv = self.server.mux_mut().driver_mut(self.driver).unwrap();
        drv.packets.clear();
        drv.tick = tick;
        let _ = self.server.poll(now, BUDGET, &mut Vec::new());
        let component = self.component;
        for i in 1..=256 {
            let key = entity(i, 0);
            let target = if i == 255 { 256 } else { 0 };
            self.server
                .upsert_component(
                    key,
                    component,
                    CompletedTick(tick),
                    &[target, 0, (tick + i) as u32],
                    tick == 13 && i % 5 == 0,
                )
                .unwrap();
        }
        let mut matches = Vec::new();
        let mut previous = None;
        let grid = &self.grid;
        self.events.log.clear();
        let sent = self
            .server
            .broadcast_tick_with_interest(
                CompletedTick(tick),
                now,
                |sid, peer, scope, _, visible, cands| {
                    assert!(previous.is_none_or(|prev| prev < sid));
                    previous = Some(sid);
                    let x = i64::from(peer.0 % 12) + ((tick - 1) / 5) as i64;
                    let center = SpatialPos::xz(x, i64::from(peer.0 % 8));
                    grid.query_hysteresis_into(
                        center,
                        &DualRadiusInterest::new(9, 16),
                        scope,
                        &mut matches,
                    )
                    .unwrap();
                    for &(e, d) in &matches {
                        visible.push((e, ViewMask::PUBLIC));
                        cands.push(PriorityCandidate {
                            entity: e,
                            component,
                            view: ViewMask::PUBLIC,
                            base_relevance: 100 - d as u32,
                            spawn_gen: 0,
                        });
                    }
                    for id in [255, 256] {
                        cands.push(PriorityCandidate {
                            entity: entity(id, 0),
                            component,
                            view: ViewMask::PUBLIC,
                            base_relevance: 50,
                            spawn_gen: 0,
                        });
                    }
                },
                &mut self.events,
            )
            .unwrap();
        for client in &mut self.clients {
            let _ = client.poll(now, BUDGET, &mut Vec::new());
            if tick >= 4 {
                for i in [255, 256] {
                    assert!(client.is_entity_spawned(entity(i, 0)));
                }
            }
        }
        sent
    }
}

#[test]
fn preparation_error_prevents_all_dispatch_and_allows_clean_retry() {
    let mut world = World::new(2, 4);
    let key = entity(256, 0);
    let component = world.component;
    let now = Timestamp::from_millis(16);
    let server = &mut world.server;
    server
        .upsert_component(key, component, CompletedTick(1), &[0, 0, 1], false)
        .unwrap();
    server
        .broadcast_tick(
            CompletedTick(1),
            now,
            |_, _, visible, _| visible.push((key, ViewMask::PUBLIC)),
            &mut world.events,
        )
        .unwrap();
    for client in &mut world.clients {
        let _ = client.poll(now, BUDGET, &mut Vec::new());
    }
    let _ = server.poll(now, BUDGET, &mut Vec::new());
    server
        .mux_mut()
        .driver_mut(world.driver)
        .unwrap()
        .packets
        .clear();

    // Only the middle peer requests a component missing from the room's schema table.
    let (_, unknown) = make_schema_table();
    let (middle, _) = server.in_game_peers().nth(32).unwrap();
    let broadcast = |server: &mut ServerRoom, events: &mut Events, fail: bool| {
        server.broadcast_tick(
            CompletedTick(2),
            Timestamp::from_millis(32),
            |session, _, visible, candidates| {
                // Neither the new lifecycle command nor the state batch may leak on failure.
                visible.extend([(key, ViewMask::PUBLIC), (entity(255, 0), ViewMask::PUBLIC)]);
                candidates.push(PriorityCandidate {
                    entity: key,
                    component: if fail && session == middle {
                        unknown
                    } else {
                        component
                    },
                    view: ViewMask::PUBLIC,
                    base_relevance: 1,
                    spawn_gen: 0,
                });
            },
            events,
        )
    };
    assert_eq!(
        broadcast(server, &mut world.events, true),
        Err(ReplicationError::UnknownSchema(unknown))
    );
    assert!(
        server
            .mux()
            .driver(world.driver)
            .unwrap()
            .packets
            .is_empty()
    );
    assert!(world.events.log.is_empty());
    for (session, _) in server.in_game_peers() {
        assert_eq!(
            server
                .peer_replication(session)
                .unwrap()
                .peek_next_batch_id(),
            1
        );
    }
    assert_eq!(broadcast(server, &mut world.events, false), Ok(64));
    assert_eq!(world.capture().packets.len(), 128);
}

#[test]
fn sixty_four_peers_match_serial_packets_ring_scope_and_telemetry_under_backpressure() {
    let mut serial = World::new(usize::MAX, 4);
    let mut parallel = World::new(2, 4);
    let mut blocked_fast = 0;
    let mut blocked_reliable = 0;
    for tick in 1..=20 {
        assert_eq!(serial.step(tick), parallel.step(tick));
        assert_eq!(
            serial.capture().packets,
            parallel.capture().packets,
            "tick {tick}"
        );
        for (_, msg, blocked) in &serial.capture().packets {
            if msg.lane.is_unreliable() {
                assert!(msg.payload.len() <= MTU);
                blocked_fast += usize::from(*blocked);
            } else {
                blocked_reliable += usize::from(*blocked);
            }
        }
        assert_eq!(serial.events.log, parallel.events.log);
        let (a, b) = (&serial.events.profiler, &parallel.events.profiler);
        assert_eq!(a.total_component_records(), b.total_component_records());
        assert_eq!(a.total_component_bits(), b.total_component_bits());
        assert_eq!(a.budget_drops(), b.budget_drops());
        assert_eq!(
            a.component_stats(serial.component),
            b.component_stats(parallel.component)
        );
        for (sid, _) in serial.server.in_game_peers() {
            assert_eq!(
                serial.server.peer_replication(sid).unwrap(),
                parallel.server.peer_replication(sid).unwrap()
            );
            let pending = |room: &ServerRoom| {
                room.peer_scope(sid)
                    .unwrap()
                    .iter_pending_commands()
                    .collect::<Vec<_>>()
            };
            assert_eq!(pending(&serial.server), pending(&parallel.server));
        }
    }
    assert!(blocked_fast > 0 && blocked_reliable > 0);
    let stats = serial
        .events
        .profiler
        .component_stats(serial.component)
        .unwrap();
    assert!(stats.full_count > 0 && stats.delta_count > 0);
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn host_executor_and_reused_workers_match_serial_for_64_peers() {
    let mut worlds = [
        World::new(usize::MAX, 1),
        World::new(2, 4),
        World::new(2, 4),
    ];
    let mut ids = None;
    for tick in 1..=8 {
        let now = Timestamp(tick * 16_000);
        let mut packets = None;
        for (mode, world) in worlds.iter_mut().enumerate() {
            let _ = world.server.poll(now, BUDGET, &mut Vec::new());
            let key = entity(256, 0);
            let component = world.component;
            world
                .server
                .upsert_component(
                    key,
                    component,
                    CompletedTick(tick),
                    &[0, 0, tick as u32],
                    false,
                )
                .unwrap();
            let interest = |_: SessionId, _: PeerId, v: &mut Vec<_>, c: &mut Vec<_>| {
                v.push((key, ViewMask::PUBLIC));
                c.push(PriorityCandidate {
                    entity: key,
                    component,
                    view: ViewMask::PUBLIC,
                    base_relevance: 100,
                    spawn_gen: 0,
                });
            };
            if mode == 2 {
                let mut ran = false;
                world
                    .server
                    .broadcast_tick_with_executor(
                        CompletedTick(tick),
                        now,
                        interest,
                        |tasks| {
                            assert_eq!(tasks.len(), 64);
                            ran = true;
                            std::thread::scope(|s| {
                                for chunk in tasks[1..].chunks_mut(16).rev() {
                                    s.spawn(move || {
                                        for unit in chunk {
                                            unit.prepare();
                                            unit.prepare();
                                        }
                                    });
                                }
                            });
                        },
                        &mut world.events,
                    )
                    .unwrap();
                assert!(ran);
            } else {
                world
                    .server
                    .broadcast_tick(CompletedTick(tick), now, interest, &mut world.events)
                    .unwrap();
                if mode == 1 {
                    let current = world.server.worker_ids();
                    assert_eq!(current.len(), 3);
                    assert_eq!(&current, ids.get_or_insert_with(|| current.clone()));
                }
            }
            for client in &mut world.clients {
                let _ = client.poll(now, BUDGET, &mut Vec::new());
            }
            let actual = &world.capture().packets;
            assert!(!actual.is_empty());
            assert_eq!(actual, packets.get_or_insert_with(|| actual.clone()));
        }
    }
}
