//! Full end-to-end `ServerRoom::broadcast_tick` Tick-Budget Benchmark at 64 CCU and 128 CCU.
//!
//! Enable both spatial lines with: cargo bench -p reelback-stress --features reelback-core/parallel --bench server_room_tick_budget
//!
//! Measures wall-clock P50 / P95 / P99 tick latency (including shadow upsert, AOI visibility
//! reconciliation, compact `SessionEntitySlot` `0x54` MTU packing, Mode B redundant input
//! ingestion, and transport dispatch) against the 16.67 ms (60 Hz) server tick budget.

#![forbid(unsafe_code)]

use std::time::Instant;

use reelback::AuthoritativePreset;
use reelback_core::{
    ClientRoom, CompletedTick, DistanceSendRatePolicy, DualRadiusInterest, EntityKey,
    InMemoryConfig, InMemoryServerDriver, NetDbgBitProfiler, NetworkEntityId, PollBudget,
    PriorityCandidate, SequentialAuthHook, ServerRoom, ServerRoomConfig, SpatialGridConfig,
    SpatialGridInterest, SpatialPos, Timestamp,
};
use reelback_wire::{
    ComponentSchema, DyadicAxisConfig, FieldDesc, FieldKind, SchemaTable, ViewMask, q_abs_from_f64,
};

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static ACTOR_FIELDS: [FieldDesc; 6] = [
    FieldDesc::new("px", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("py", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("pz", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("vx", FieldKind::UnitI16)
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(7),
    FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(4),
    FieldDesc::new("stamina", FieldKind::BoundedU32 { min: 0, max: 255 })
        .with_view(ViewMask::OWNER),
];

fn pack_actor(x: f64, y: f64, z: f64, vx: i16, hp: u32, stamina: u32) -> [u32; 9] {
    let qx = q_abs_from_f64(x, POS_AXIS.frac_bits).unwrap() as u64;
    let qy = q_abs_from_f64(y, POS_AXIS.frac_bits).unwrap() as u64;
    let qz = q_abs_from_f64(z, POS_AXIS.frac_bits).unwrap() as u64;
    [
        qx as u32,
        (qx >> 32) as u32,
        qy as u32,
        (qy >> 32) as u32,
        qz as u32,
        (qz >> 32) as u32,
        u32::from(vx as u16),
        hp & 0x3FF,
        stamina & 0xFF,
    ]
}

fn percentile_us(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[derive(Clone, Copy)]
enum Mode {
    Fixed,
    SpatialSerial,
    SpatialParallel,
}

fn bench_ccu(
    mode: Mode,
    ccu: usize,
    total_entities: usize,
    visible_per_peer: usize,
    active_entities: usize,
) {
    let schema = ComponentSchema::new("RoomActor", 1, &ACTOR_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let preset = AuthoritativePreset::authoritative_action(0xC0DE);
    let mut srv_cfg = preset.server_room_config();
    srv_cfg.max_lifecycle_cmds_per_tick = 128;
    srv_cfg.parallel_peer_threshold = usize::MAX;
    let label = match mode {
        Mode::Fixed => "fixed serial",
        Mode::SpatialSerial => "grid + rates serial",
        Mode::SpatialParallel => {
            srv_cfg.parallel_peer_threshold = 2;
            srv_cfg.parallel_max_threads = 4;
            "grid + rates 4 threads"
        }
    };
    const UNIT: i64 = 1 << POS_AXIS.frac_bits;
    let mut grid = (!matches!(mode, Mode::Fixed)).then(|| {
        SpatialGridInterest::new(SpatialGridConfig {
            cell_size: 16 * UNIT,
            max_entities: total_entities,
            max_query_cells: 64,
        })
        .unwrap()
    });
    let position = |i: usize, step: u64| {
        SpatialPos::xz(
            (i % 40) as i64 * 4 * UNIT + step as i64 * UNIT / 8,
            (i / 40) as i64 * 4 * UNIT,
        )
    };
    let sq = |m: i64| (m * UNIT).pow(2) as u64;
    let interest = DualRadiusInterest::new(sq(18), sq(23));
    let rates = DistanceSendRatePolicy {
        near_dist_sq: sq(6),
        mid_dist_sq: sq(12),
        mid_interval_ticks: 2,
        far_interval_ticks: 4,
    };

    let mem_cfg = InMemoryConfig {
        max_sessions: ccu.max(128),
        ..InMemoryConfig::default()
    };
    let mem = InMemoryServerDriver::new(mem_cfg, SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), srv_cfg);
    server.mount_driver(mem);

    let mut clients = Vec::with_capacity(ccu);
    for _ in 0..ccu {
        clients.push(ClientRoom::new(
            connector.connect_local_client(Vec::new()),
            schemas.clone(),
            preset.client_room_config(),
        ));
    }

    let entities: Vec<EntityKey> = (1..=(total_entities as u64))
        .map(|i| EntityKey::new(NetworkEntityId::new(i).unwrap(), 0))
        .collect();
    for (i, &ent) in entities.iter().enumerate() {
        if let Some(grid) = &mut grid {
            grid.upsert_entity(ent, position(i, 0)).unwrap();
        }
        let words = pack_actor(
            (i % 40) as f64 * 4.0,
            1.0,
            (i / 40) as f64 * 4.0,
            600,
            900,
            180,
        );
        server
            .upsert_component(ent, comp_id, CompletedTick(0), &words, false)
            .unwrap();
    }

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut prof = NetDbgBitProfiler::new();
    let poll_budget = PollBudget {
        max_events: 4096,
        max_bytes: 4 * 1024 * 1024,
    };

    let mut hits = Vec::with_capacity(total_entities);
    let mut visible_count = 0usize;
    let mut broadcast = |server: &mut ServerRoom,
                         grid: &Option<SpatialGridInterest>,
                         tick: CompletedTick,
                         now: Timestamp,
                         prof: &mut NetDbgBitProfiler| {
        server
            .broadcast_tick_with_interest(
                tick,
                now,
                |_, peer, scoped, priority, vis, cands| {
                    if let Some(grid) = grid {
                        let center = position(peer.0 as usize * 3 % active_entities, 0);
                        grid.query_hysteresis_into(center, &interest, scoped, &mut hits)
                            .unwrap();
                        for &(entity, d) in &hits {
                            let view = ViewMask::PUBLIC;
                            vis.push((entity, view));
                            priority.set_min_send_interval(
                                entity,
                                comp_id,
                                rates.interval_for_dist_sq(d),
                            );
                            cands.push(PriorityCandidate {
                                entity,
                                component: comp_id,
                                view,
                                base_relevance: 2000,
                                spawn_gen: 0,
                            });
                        }
                    } else {
                        let active_vis = (visible_per_peer / 2).min(active_entities);
                        let sleep_vis = visible_per_peer.saturating_sub(active_vis);
                        let a_start = ((peer.0 as usize) * 3) % active_entities.max(1);
                        for k in 0..active_vis {
                            let ent = entities[(a_start + k) % active_entities];
                            let view = if k == 0 {
                                ViewMask::PUBLIC.union(ViewMask::OWNER)
                            } else {
                                ViewMask::PUBLIC
                            };
                            vis.push((ent, view));
                            cands.push(PriorityCandidate {
                                entity: ent,
                                component: comp_id,
                                view,
                                base_relevance: 2000,
                                spawn_gen: 0,
                            });
                        }
                        let sleep_pool = total_entities.saturating_sub(active_entities).max(1);
                        let s_start = ((peer.0 as usize) * 7) % sleep_pool;
                        for k in 0..sleep_vis {
                            let ent = entities[active_entities + ((s_start + k) % sleep_pool)];
                            vis.push((ent, ViewMask::PUBLIC));
                            cands.push(PriorityCandidate {
                                entity: ent,
                                component: comp_id,
                                view: ViewMask::PUBLIC,
                                base_relevance: 1500,
                                spawn_gen: 0,
                            });
                        }
                    }
                    if tick.get() > 10 {
                        visible_count += vis.len();
                    }
                },
                prof,
            )
            .unwrap()
    };

    // Bring all CCU peers into `InGame` and warm up their initial Spawn + Full baselines.
    let mut now_us = 16_667u64;
    for warm_tick in 1..=10u64 {
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        s_evs.clear();
        let _ = server.poll(now, poll_budget, &mut s_evs);
        for c in &mut clients {
            c_evs.clear();
            let _ = c.poll(now, poll_budget, &mut c_evs);
            if c.session_id().is_some() && c.stage() == reelback_core::PeerStage::Loading {
                let _ = c.signal_in_game();
            }
        }
        broadcast(&mut server, &grid, CompletedTick(warm_tick), now, &mut prof);
        for c in &mut clients {
            c_evs.clear();
            let _ = c.poll(now, poll_budget, &mut c_evs);
        }
    }
    assert_eq!(server.in_game_peer_count(), ccu);

    // Measure 60 steady-state ticks (1 full second of 60 Hz gameplay with active movement + inputs).
    let sample_ticks = 60u64;
    let mut tick_us_samples = Vec::with_capacity(sample_ticks as usize);
    let mut total_dgrams_sent = 0usize;
    let bits_before = prof.total_component_bits();

    for step in 0..sample_ticks {
        let tick = CompletedTick(11 + step);
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);

        // Every client submits a Mode B redundant input bundle.
        let inp = (step as u32).to_le_bytes();
        for c in &mut clients {
            let _ = c.send_input(tick, &inp);
            c_evs.clear();
            let _ = c.poll(now, poll_budget, &mut c_evs);
        }

        // Time the full server-side tick: poll inputs + shadow upserts + broadcast_tick!
        let t0 = Instant::now();
        s_evs.clear();
        let _ = server.poll(now, poll_budget, &mut s_evs);

        for (i, &ent) in entities.iter().take(active_entities).enumerate() {
            if let Some(grid) = &mut grid {
                grid.upsert_entity(ent, position(i, step)).unwrap();
            }
            let words = pack_actor(
                (i % 40) as f64 * 4.0 + (step as f64) * 0.125,
                1.0,
                (i / 40) as f64 * 4.0,
                600 + (step as i16),
                900,
                180,
            );
            server
                .upsert_component(ent, comp_id, tick, &words, false)
                .unwrap();
        }

        let dgrams_sent = broadcast(&mut server, &grid, tick, now, &mut prof);
        let elapsed_us = t0.elapsed().as_secs_f64() * 1e6;
        tick_us_samples.push(elapsed_us);
        total_dgrams_sent += dgrams_sent;

        // Clients drain and emit StateAck so baselines keep advancing cleanly.
        for c in &mut clients {
            c_evs.clear();
            let _ = c.poll(now, poll_budget, &mut c_evs);
        }
    }

    tick_us_samples.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile_us(&tick_us_samples, 0.50);
    let p95 = percentile_us(&tick_us_samples, 0.95);
    let p99 = percentile_us(&tick_us_samples, 0.99);
    let total_payload_bytes = (prof.total_component_bits().saturating_sub(bits_before)) / 8;
    let avg_bytes_peer_tick = (total_payload_bytes as f64) / ((sample_ticks as f64) * (ccu as f64));
    let avg_dgrams_peer_tick = (total_dgrams_sent as f64) / ((sample_ticks as f64) * (ccu as f64));
    let pct_of_60hz = (p99 / 16_667.0) * 100.0;

    println!(
        "{label:<23} {:>3} CCU ({} ent, {:.1} vis/p, {} act) | P50 {:>7.1} us | P95 {:>7.1} us | P99 {:>7.1} us ({:>5.2}% of 16.67ms) | {:>6.1} B/p/tk ({:.2} dgram/p)",
        ccu,
        total_entities,
        visible_count as f64 / (sample_ticks as usize * ccu) as f64,
        active_entities,
        p50,
        p95,
        p99,
        pct_of_60hz,
        avg_bytes_peer_tick,
        avg_dgrams_peer_tick
    );
}

fn main() {
    println!(
        "\n=== End-to-End ServerRoom Tick Budget (Compact 0x54 + Mode B Input Buffer + AOI) ==="
    );
    bench_ccu(Mode::Fixed, 64, 500, 48, 50);
    bench_ccu(Mode::Fixed, 128, 500, 48, 50);
    bench_ccu(Mode::Fixed, 128, 500, 64, 100);
    bench_ccu(Mode::SpatialSerial, 128, 500, 64, 100);
    if ServerRoomConfig::PARALLEL_SUPPORTED {
        bench_ccu(Mode::SpatialParallel, 128, 500, 64, 100);
    }
}
