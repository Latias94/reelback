use super::*;
use reelback_core::{
    DistanceSendRatePolicy, DualRadiusInterest, SpatialGridConfig, SpatialGridError,
    SpatialGridInterest, SpatialPos,
};

fn grid(cell_size: i64, max_entities: usize, max_query_cells: usize) -> SpatialGridInterest {
    SpatialGridInterest::new(SpatialGridConfig {
        cell_size,
        max_entities,
        max_query_cells,
    })
    .unwrap()
}

#[test]
fn iris_dyadic_world_negative_cells_and_integer_extremes() {
    let q = q_abs_from_f64(100_000.0, POS_AXIS.frac_bits).unwrap();
    let center = SpatialPos::xz(-q, q);
    let mut g = grid(1 << 30, 4, 256);
    let mut result = Vec::new();
    // The squared distance is greater than i64::MAX but representable in u64.
    g.upsert_entity(entity(2, 0), SpatialPos::xz(3_500_000_000 - q, q))
        .unwrap();
    g.upsert_entity(entity(1, 0), SpatialPos::xz(q, -q))
        .unwrap();
    g.query_radius_into(center, 3_500_000_000, &mut result)
        .unwrap();
    assert_eq!(
        result,
        [
            (entity(1, 0), 8 * (q as u64).pow(2)),
            (entity(2, 0), 3_500_000_000u64.pow(2))
        ]
    );
    let mut g = grid(i64::MAX, 4, 64);
    for x in [i64::MIN, i64::MAX] {
        g.upsert_entity(entity(3, 0), SpatialPos::xyz(x, x, x))
            .unwrap();
        g.upsert_entity(entity(4, 0), SpatialPos::xyz(!x, !x, !x))
            .unwrap();
        g.query_radius_into(SpatialPos::xyz(x, x, x), 1, &mut result)
            .unwrap();
        assert_eq!(result, [(entity(3, 0), 0)]);
    }
    g.upsert_entity(entity(5, 0), SpatialPos::xz(0, 0)).unwrap();
    g.query_hysteresis_into(
        SpatialPos::default(),
        &DualRadiusInterest::new(u64::MAX, u64::MAX),
        &ScopedEntities::new(),
        &mut result,
    )
    .unwrap();
    assert_eq!(result, [(entity(5, 0), 0)]);
}

#[test]
fn iris_capacity_reuse_hysteresis_and_query_budget() {
    use SpatialGridError::*;
    for size in [0, -1] {
        assert_eq!(
            SpatialGridInterest::new(SpatialGridConfig {
                cell_size: size,
                max_entities: 1,
                max_query_cells: 1
            })
            .unwrap_err(),
            InvalidCellSize
        );
    }
    let mut g = grid(10, 2, 16);
    let mut scope = ScopedEntities::new();
    let policy = DualRadiusInterest::new(100, 169);
    let mut result = Vec::new();
    let key = entity(3, 1);
    let center = SpatialPos::default();
    g.upsert_entity(entity(1, 0), center).unwrap();
    for (x, visible) in [
        (-11, false),
        (-10, true),
        (-9, true),
        (-11, true),
        (-13, true),
        (-14, false),
        (-12, false),
        (10, true),
    ] {
        g.upsert_entity(key, SpatialPos::xz(x, 0)).unwrap();
        g.query_hysteresis_into(center, &policy, &scope, &mut result)
            .unwrap();
        assert_eq!(result.first(), Some(&(entity(1, 0), 0)));
        assert_eq!(
            result.get(1).copied(),
            visible.then_some((key, x.pow(2) as u64))
        );
        if visible {
            scope.on_enter_or_update(key, ViewMask::PUBLIC);
        } else {
            scope.on_exit(key);
        }
    }
    assert_eq!(g.upsert_entity(entity(2, 0), center), Err(CapacityExceeded));
    assert!(g.remove_entity(key));
    assert!(!g.remove_entity(key));
    g.upsert_entity(entity(3, 2), center).unwrap();
    g.query_radius_into(center, 0, &mut result).unwrap();
    assert_eq!(result, [(entity(1, 0), 0), (entity(3, 2), 0)]);
    assert_eq!(
        g.query_radius_into(center, 20, &mut result),
        Err(QueryBudgetExceeded)
    );
    assert!(result.is_empty());
    assert_eq!(
        g.query_radius_into(center, -1, &mut result),
        Err(InvalidRadius)
    );
    assert_eq!(
        g.query_radius_into(center, i64::MAX, &mut result),
        Err(InvalidRadius)
    );
    assert_eq!(
        g.query_hysteresis_into(
            center,
            &DualRadiusInterest::new(1, u64::MAX),
            &scope,
            &mut result
        ),
        Err(QueryBudgetExceeded)
    );
}

#[test]
fn iris_cloud_matches_brute_force_after_moves_and_recycling() {
    let mut seed = 0xDEAD_BEEF_u64;
    let mut rand = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((seed >> 32) % 511) as i64 - 255
    };
    for planar in [true, false] {
        let mut point = || SpatialPos::xyz(rand(), if planar { 0 } else { rand() }, rand());
        let mut g = grid(32, 512, 4096);
        let mut all = BTreeMap::new();
        let mut scope = ScopedEntities::new();
        let mut result = Vec::new();
        for i in (1..=512).rev() {
            let key = entity(i, 0);
            let pos = point();
            g.upsert_entity(key, pos).unwrap();
            all.insert(key, pos);
            if i % 3 == 0 {
                scope.on_enter_or_update(key, ViewMask::PUBLIC);
            }
        }
        for step in 1..=128 {
            for offset in 0..16 {
                let key = entity((step * 17 + offset) % 512 + 1, 0);
                if offset % 3 == 0 {
                    assert!(g.remove_entity(key));
                }
                let pos = point();
                g.upsert_entity(key, pos).unwrap();
                all.insert(key, pos);
            }
            let center = point();
            let r = step as i64;
            let policy = DualRadiusInterest::new((r * r) as u64, 0);
            for hysteresis in [false, true] {
                let expected: Vec<_> = all
                    .iter()
                    .filter_map(|(&k, p)| {
                        let d = ((p.x - center.x).pow(2)
                            + (p.y - center.y).pow(2)
                            + (p.z - center.z).pow(2)) as u64;
                        let limit = if hysteresis && k.network_id.get() % 3 == 0 {
                            policy.exit_radius_sq
                        } else {
                            policy.enter_radius_sq
                        };
                        (d <= limit).then_some((k, d))
                    })
                    .collect();
                if hysteresis {
                    g.query_hysteresis_into(center, &policy, &scope, &mut result)
                        .unwrap();
                } else {
                    g.query_radius_into(center, r, &mut result).unwrap();
                }
                assert_eq!(result, expected, "step={step} planar={planar}");
            }
        }
    }
}

#[test]
fn dots_distance_tiers_are_inclusive() {
    let rates = DistanceSendRatePolicy {
        near_dist_sq: 100,
        mid_dist_sq: 400,
        mid_interval_ticks: 2,
        far_interval_ticks: 4,
    };
    assert_eq!(
        [0, 100, 101, 400, 401, u64::MAX].map(|d| rates.interval_for_dist_sq(d)),
        [1, 1, 2, 2, 4, 4]
    );
}

struct Sender {
    schemas: SchemaTable,
    shadow: ShadowTable,
    peer: PeerReplicationState,
    priority: PriorityAccumulator,
    packer: MtuStateDatagramPacker,
    candidate: PriorityCandidate,
}
impl Sender {
    fn new() -> Self {
        let (schemas, component) = make_schema_table();
        let key = entity(1, 0);
        let mut priority = PriorityAccumulator::new();
        priority.set_min_send_interval(key, component, 4);
        Self {
            schemas,
            shadow: ShadowTable::new(),
            peer: PeerReplicationState::new(PeerId(1)),
            priority,
            packer: MtuStateDatagramPacker::new(),
            candidate: PriorityCandidate {
                entity: key,
                component,
                view: ViewMask::PUBLIC,
                base_relevance: 1,
                spawn_gen: 1,
            },
        }
    }
    fn send(&mut self, tick: u64, sleep: bool, block: bool) -> Option<StateEncoding> {
        let c = self.candidate;
        let mut buf = [0; 256];
        self.shadow
            .upsert(
                &self.schemas,
                c.entity,
                c.component,
                CompletedTick(tick),
                &pack_words([0.; 3], tick as u32, 2),
                sleep,
            )
            .unwrap();
        let summary = self
            .packer
            .prepare_for_peer(
                &self.shadow,
                &self.schemas,
                &self.peer,
                &mut self.priority,
                &[c],
                CompletedTick(tick),
                256,
                &mut buf,
            )
            .unwrap();
        assert_eq!(summary.deferred_count, 0);
        if summary.record_count == 0 {
            return None;
        }
        let encoding = self.packer.prepared_telemetry()[0].encoding;
        if block {
            self.packer.discard_prepared();
        } else {
            let batch = self
                .packer
                .commit_prepared(&mut self.peer, &mut self.priority)
                .unwrap();
            assert_eq!(self.peer.on_state_ack(batch, 1), 1);
        }
        Some(encoding)
    }
}
#[test]
fn dots_four_tick_interval_cuts_records_by_three_quarters() {
    let mut s = Sender::new();
    let ticks: Vec<_> = (1..=60)
        .filter(|&tick| s.send(tick, false, false).is_some())
        .collect();
    assert_eq!(ticks, (1..=60).step_by(4).collect::<Vec<_>>());
}
#[test]
fn dots_discard_preserves_send_clock_and_component_override() {
    let mut s = Sender::new();
    let c = s.candidate;
    s.priority.set_entity_min_send_interval(c.entity, 8);
    assert_eq!(s.send(1, false, false), Some(StateEncoding::Full));
    assert!(s.send(5, false, true).is_some());
    assert_eq!(s.peer.peek_next_batch_id(), 2);
    assert!(s.send(6, false, false).is_some());
    s.priority.clear_min_send_interval(c.entity, c.component);
    assert!(s.send(10, false, false).is_none());
    s.priority.clear_entity_min_send_interval(c.entity);
    assert!(s.send(11, false, false).is_some());
}
#[test]
fn dots_view_sleep_and_baseline_repair_bypass_cooldown() {
    let mut s = Sender::new();
    assert_eq!(s.send(1, false, false), Some(StateEncoding::Full));
    s.candidate.view = ViewMask::PUBLIC.union(ViewMask::OWNER);
    assert!(s.send(2, false, false).is_some());
    assert!(s.send(3, true, true).is_some());
    assert!(s.send(4, true, false).is_some());
    s.peer
        .on_baseline_missing(s.candidate.entity, s.candidate.component);
    assert_eq!(s.send(5, false, false), Some(StateEncoding::Full));
    assert_eq!(s.send(6, false, false), None);
}

#[test]
fn dots_mixed_rate_group_waits_as_one_and_flushes_for_sleep() {
    let mut s = Sender::new();
    let c = s.candidate;
    let other = PriorityCandidate {
        entity: entity(2, 0),
        ..c
    };
    let mut scoped = ScopedEntities::new();
    scoped.sync_visible(&[(c.entity, c.view), (other.entity, other.view)]);
    let mut out = [0; 512];
    for (tick, expected) in [(1, 2), (2, 0), (3, 2), (4, 0), (7, 2)] {
        let tick = CompletedTick(tick);
        for item in [c, other] {
            s.shadow
                .upsert(
                    &s.schemas,
                    item.entity,
                    item.component,
                    tick,
                    &pack_words([0.; 3], tick.get() as u32, 0),
                    tick.get() == 3 && item.entity == other.entity,
                )
                .unwrap();
        }
        let summary = s
            .packer
            .prepare_compact_grouped_for_peer(
                &s.shadow,
                &s.schemas,
                &s.peer,
                &mut s.priority,
                &scoped,
                &[c, other],
                tick,
                512,
                &mut out,
                |_, _| 1,
            )
            .unwrap();
        assert_eq!(summary.record_count, expected);
        assert_eq!(summary.deferred_count, 0);
        if expected > 0 {
            let id = s
                .packer
                .commit_prepared(&mut s.peer, &mut s.priority)
                .unwrap();
            assert_eq!(s.peer.on_state_ack(id, 3), 2);
        }
    }
}

#[test]
fn dots_room_defaults_override_clear_and_reentry() {
    let (schemas, component) = make_schema_table();
    let (mut server, mut client) = super::host_ergonomics_m5::rooms(schemas, 512);
    let e = entity(3, 0);
    server.set_entity_min_send_interval(e, 8);
    server.set_min_send_interval(e, component, 2);
    let mut sent = Vec::new();
    for tick in 1..=14 {
        let now = Timestamp::from_millis(16 * tick);
        if tick == 5 {
            server.clear_min_send_interval(e, component);
        }
        if tick == 7 {
            server.clear_entity_min_send_interval(e);
        }
        if tick == 9 {
            server.set_entity_min_send_interval(e, 8);
        }
        server
            .upsert_component(
                e,
                component,
                CompletedTick(tick),
                &pack_words([0.; 3], tick as u32, 1),
                false,
            )
            .unwrap();
        let n = server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, cands| {
                    if tick != 10 {
                        vis.push((e, ViewMask::PUBLIC));
                        cands.push(PriorityCandidate {
                            entity: e,
                            component,
                            view: ViewMask::PUBLIC,
                            base_relevance: 1,
                            spawn_gen: 0,
                        });
                    }
                },
                &mut NoopTelemetrySink,
            )
            .unwrap();
        if n > 0 {
            sent.push(tick);
        }
        let _ = client.poll(now, PollBudget::default(), &mut Vec::new());
        let _ = server.poll(now, PollBudget::default(), &mut Vec::new());
    }
    assert_eq!(sent, [2, 4, 7, 8, 12]);
}
