//! Realistic 64-player × 500-entity (10% active / 90% sleeping) 60 Hz bandwidth density benchmark.
//!
//! Compares steady-state per-client wire footprint, entities packed per 1150 B MTU datagram, and
//! kbps/client at 60 Hz across:
//! 1. `bincode 2.0` (full 500-entity scene snapshot)
//! 2. `bitcode 0.6` (bit-packed full 500-entity scene snapshot)
//! 3. `reelback 0x54 inline` (dirty-only skipping 90% sleeping + 20 B inline entity key + Residual + ViewMask)
//! 4. `reelback 0x54` (dirty-only skipping 90% sleeping + 6–8 B compact SessionEntitySlot + Residual + ViewMask)

use std::hint::black_box;
use std::time::Instant;

use reelback_core::{
    CompletedTick, EntityKey, MtuStateDatagramPacker, NetworkEntityId, PeerId,
    PeerReplicationState, PriorityAccumulator, PriorityCandidate, ScopedEntities, ShadowTable,
};
use reelback_wire::{
    ComponentSchema, DyadicAxisConfig, FieldDesc, FieldKind, SchemaTable, ViewMask, q_abs_from_f64,
};
use serde::{Deserialize, Serialize};

const TOTAL_ENTITIES: usize = 500;
const ACTIVE_ENTITIES: usize = 50; // 10% moving, 90% sleeping
const MAX_MTU_PAYLOAD: usize = 1150;
const TICK_HZ: f64 = 60.0;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Serialize,
    Deserialize,
    bincode::Encode,
    bincode::Decode,
    bitcode::Encode,
    bitcode::Decode,
)]
struct SceneEntity {
    entity_id: u64,
    px: f64,
    py: f64,
    pz: f64,
    vx: i16,
    hp: u16,
    stamina: u8,
    flags: u8,
}

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static SCENE_FIELDS: [FieldDesc; 7] = [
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
    // Owner-only private field: automatically stripped for 63 non-owner observers via ViewMask::PUBLIC!
    FieldDesc::new("stamina", FieldKind::BoundedU32 { min: 0, max: 255 })
        .with_view(ViewMask::OWNER),
    FieldDesc::new("flags", FieldKind::BoundedU32 { min: 0, max: 255 }).with_view(ViewMask::PUBLIC),
];

fn pack_words(e: &SceneEntity) -> [u32; 10] {
    let qx = q_abs_from_f64(e.px, POS_AXIS.frac_bits).unwrap() as u64;
    let qy = q_abs_from_f64(e.py, POS_AXIS.frac_bits).unwrap() as u64;
    let qz = q_abs_from_f64(e.pz, POS_AXIS.frac_bits).unwrap() as u64;
    [
        qx as u32,
        (qx >> 32) as u32,
        qy as u32,
        (qy >> 32) as u32,
        qz as u32,
        (qz >> 32) as u32,
        u32::from(e.vx as u16),
        u32::from(e.hp & 0x3FF),
        u32::from(e.stamina),
        u32::from(e.flags),
    ]
}

fn measure_reelback(compact: bool) -> (usize, usize, usize, f64) {
    let schema = ComponentSchema::new("SceneActor", 1, &SCENE_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let mut shadow = ShadowTable::new();
    let mut scoped = ScopedEntities::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    peer.reserve_batch_ring_capacity(64);
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();

    let mut entities = Vec::with_capacity(TOTAL_ENTITIES);
    let mut visible = Vec::with_capacity(TOTAL_ENTITIES);
    let mut cands = Vec::with_capacity(TOTAL_ENTITIES);
    let mut scene = Vec::with_capacity(TOTAL_ENTITIES);

    for i in 0..TOTAL_ENTITIES {
        let key = EntityKey::new(NetworkEntityId::new((i + 1) as u64).unwrap(), 0);
        let ent = SceneEntity {
            entity_id: (i + 1) as u64,
            px: 12_000.0 + (i % 25) as f64 * 4.5,
            py: 1.0,
            pz: -8_500.0 + (i / 25) as f64 * 4.5,
            vx: if i < ACTIVE_ENTITIES { 1200 } else { 0 },
            hp: 900,
            stamina: 200,
            flags: 3,
        };
        let words = pack_words(&ent);
        shadow
            .upsert(&schemas, key, comp_id, CompletedTick(1), &words, false)
            .unwrap();
        entities.push(key);
        // Observer sees entity 0 as OWNER and the remaining 499 as PUBLIC.
        let view = if i == 0 {
            ViewMask::PUBLIC.union(ViewMask::OWNER)
        } else {
            ViewMask::PUBLIC
        };
        visible.push((key, view));
        cands.push(PriorityCandidate {
            entity: key,
            component: comp_id,
            view,
            base_relevance: 2000,
            spawn_gen: 1,
        });
        scene.push(ent);
    }

    scoped.sync_visible(&visible);
    let pending: Vec<_> = scoped.iter_pending_commands().collect();
    for cmd in pending {
        if let reelback_core::ScopeLifecycleCmd::Spawn {
            entity, stamp, ..
        } = cmd
        {
            assert!(scoped.confirm_spawn_acked(entity, stamp.spawn_gen));
            let idx = (entity.network_id.get() - 1) as usize;
            cands[idx].spawn_gen = stamp.spawn_gen;
        }
    }

    // Drain initial full baseline across multiple MTU datagrams and ACK all 500 entities.
    let mut buf = [0u8; 1200];
    loop {
        let summary = if compact {
            packer
                .prepare(
                    reelback_core::PackRequest {
                        shadow: &shadow,
                        schemas: &schemas,
                        peer: &peer,
                        priority: &priority,
                        candidates: &cands,
                        scoped: Some(&scoped),
                        tick: CompletedTick(1),
                        mtu: MAX_MTU_PAYLOAD,
                        pack_budget_bytes: MAX_MTU_PAYLOAD,
                        policy: &|_, _| reelback_core::SendPolicy::default(),
                    },
                    &mut buf,
                )
                .unwrap()
        } else {
            packer
                .prepare(
                    reelback_core::PackRequest {
                        shadow: &shadow,
                        schemas: &schemas,
                        peer: &peer,
                        priority: &priority,
                        candidates: &cands,
                        scoped: None,
                        tick: CompletedTick(1),
                        mtu: MAX_MTU_PAYLOAD,
                        pack_budget_bytes: MAX_MTU_PAYLOAD,
                        policy: &|_, _| reelback_core::SendPolicy::default(),
                    },
                    &mut buf,
                )
                .unwrap()
        };
        if summary.record_count == 0 {
            break;
        }
        let bid = packer.commit(&mut peer, &mut priority).unwrap();
        let _ = peer.on_state_ack(bid, u64::MAX);
    }

    // Steady-state tick 2: ONLY the 50 active entities (10%) move; 450 sleeping entities are untouched!
    for i in 0..ACTIVE_ENTITIES {
        scene[i].px += 0.14;
        scene[i].pz -= 0.08;
        scene[i].vx = scene[i].vx.wrapping_add(12);
        let words = pack_words(&scene[i]);
        shadow
            .upsert(
                &schemas,
                entities[i],
                comp_id,
                CompletedTick(2),
                &words,
                false,
            )
            .unwrap();
    }

    // Measure how many datagrams, bytes, and entities/MTU it takes to ship all 50 active updates!
    let t0 = Instant::now();
    let mut total_bytes = 0usize;
    let mut datagrams = 0usize;
    let mut first_dgram_entities = 0usize;
    let mut total_sent = 0usize;
    loop {
        let summary = if compact {
            packer
                .prepare(
                    reelback_core::PackRequest {
                        shadow: &shadow,
                        schemas: &schemas,
                        peer: &peer,
                        priority: &priority,
                        candidates: &cands,
                        scoped: Some(&scoped),
                        tick: CompletedTick(2),
                        mtu: MAX_MTU_PAYLOAD,
                        pack_budget_bytes: MAX_MTU_PAYLOAD,
                        policy: &|_, _| reelback_core::SendPolicy::default(),
                    },
                    &mut buf,
                )
                .unwrap()
        } else {
            packer
                .prepare(
                    reelback_core::PackRequest {
                        shadow: &shadow,
                        schemas: &schemas,
                        peer: &peer,
                        priority: &priority,
                        candidates: &cands,
                        scoped: None,
                        tick: CompletedTick(2),
                        mtu: MAX_MTU_PAYLOAD,
                        pack_budget_bytes: MAX_MTU_PAYLOAD,
                        policy: &|_, _| reelback_core::SendPolicy::default(),
                    },
                    &mut buf,
                )
                .unwrap()
        };
        if summary.record_count == 0 {
            break;
        }
        if datagrams == 0 {
            first_dgram_entities = summary.record_count;
        }
        total_bytes += summary.bytes_written;
        total_sent += summary.record_count;
        datagrams += 1;
        let bid = packer.commit(&mut peer, &mut priority).unwrap();
        let _ = peer.on_state_ack(bid, u64::MAX);
    }
    let elapsed_us = t0.elapsed().as_secs_f64() * 1e6;
    assert_eq!(total_sent, ACTIVE_ENTITIES);
    (total_bytes, first_dgram_entities, datagrams, elapsed_us)
}

fn main() {
    let scene: Vec<SceneEntity> = (0..TOTAL_ENTITIES)
        .map(|i| SceneEntity {
            entity_id: (i + 1) as u64,
            px: 12_000.0 + (i % 25) as f64 * 4.5,
            py: 1.0,
            pz: -8_500.0 + (i / 25) as f64 * 4.5,
            vx: if i < ACTIVE_ENTITIES { 1200 } else { 0 },
            hp: 900,
            stamina: 200,
            flags: 3,
        })
        .collect();

    let bincode_cfg = bincode::config::standard();
    let t0 = Instant::now();
    let bincode_full = black_box(bincode::encode_to_vec(&scene, bincode_cfg).unwrap());
    let bincode_us = t0.elapsed().as_secs_f64() * 1e6;
    let bincode_active_only =
        black_box(bincode::encode_to_vec(&scene[..ACTIVE_ENTITIES], bincode_cfg).unwrap());

    let t1 = Instant::now();
    let bitcode_full = black_box(bitcode::encode(&scene));
    let bitcode_us = t1.elapsed().as_secs_f64() * 1e6;
    let bitcode_active_only = black_box(bitcode::encode(&scene[..ACTIVE_ENTITIES]));

    let (rb_v1_bytes, rb_v1_first, rb_v1_dgrams, rb_v1_us) = measure_reelback(false);
    let (rb_m5_bytes, rb_m5_first, rb_m5_dgrams, rb_m5_us) = measure_reelback(true);

    let to_kbps = |bytes: usize| (bytes as f64) * 8.0 * TICK_HZ / 1000.0;
    let avg_per_entity = |bytes: usize, count: usize| (bytes as f64) / (count as f64);

    println!(
        "\n=== Bandwidth Density Benchmark (64p x {TOTAL_ENTITIES} entities, {ACTIVE_ENTITIES} active / {} sleeping, 60 Hz, {MAX_MTU_PAYLOAD} B MTU) ===",
        TOTAL_ENTITIES - ACTIVE_ENTITIES
    );
    println!(
        "{:<34} | {:>10} | {:>11} | {:>10} | {:>11} | {:>10}",
        "Encoder / Wire Mode", "Bytes/Tick", "kbps/Client", "B/Active", "Ent/1150B", "Dgrams/Tk"
    );
    println!("{}", "-".repeat(102));
    println!(
        "{:<34} | {:>10} | {:>11.1} | {:>10.1} | {:>11.1} | {:>10}  ({:.1} us)",
        "bincode 2.0 (full 500)",
        bincode_full.len(),
        to_kbps(bincode_full.len()),
        avg_per_entity(bincode_full.len(), TOTAL_ENTITIES),
        (MAX_MTU_PAYLOAD as f64) / avg_per_entity(bincode_full.len(), TOTAL_ENTITIES),
        bincode_full.len().div_ceil(MAX_MTU_PAYLOAD),
        bincode_us
    );
    println!(
        "{:<34} | {:>10} | {:>11.1} | {:>10.1} | {:>11.1} | {:>10}",
        "bincode 2.0 (active 50 only)",
        bincode_active_only.len(),
        to_kbps(bincode_active_only.len()),
        avg_per_entity(bincode_active_only.len(), ACTIVE_ENTITIES),
        (MAX_MTU_PAYLOAD as f64) / avg_per_entity(bincode_active_only.len(), ACTIVE_ENTITIES),
        bincode_active_only.len().div_ceil(MAX_MTU_PAYLOAD),
    );
    println!(
        "{:<34} | {:>10} | {:>11.1} | {:>10.1} | {:>11.1} | {:>10}  ({:.1} us)",
        "bitcode 0.6 (full 500)",
        bitcode_full.len(),
        to_kbps(bitcode_full.len()),
        avg_per_entity(bitcode_full.len(), TOTAL_ENTITIES),
        (MAX_MTU_PAYLOAD as f64) / avg_per_entity(bitcode_full.len(), TOTAL_ENTITIES),
        bitcode_full.len().div_ceil(MAX_MTU_PAYLOAD),
        bitcode_us
    );
    println!(
        "{:<34} | {:>10} | {:>11.1} | {:>10.1} | {:>11.1} | {:>10}",
        "bitcode 0.6 (active 50 only)",
        bitcode_active_only.len(),
        to_kbps(bitcode_active_only.len()),
        avg_per_entity(bitcode_active_only.len(), ACTIVE_ENTITIES),
        (MAX_MTU_PAYLOAD as f64) / avg_per_entity(bitcode_active_only.len(), ACTIVE_ENTITIES),
        bitcode_active_only.len().div_ceil(MAX_MTU_PAYLOAD),
    );
    println!(
        "{:<34} | {:>10} | {:>11.1} | {:>10.1} | {:>11} | {:>10}  ({:.1} us)",
        "reelback 0x54 inline (full-key + Delta)",
        rb_v1_bytes,
        to_kbps(rb_v1_bytes),
        avg_per_entity(rb_v1_bytes, ACTIVE_ENTITIES),
        rb_v1_first,
        rb_v1_dgrams,
        rb_v1_us
    );
    println!(
        "{:<34} | {:>10} | {:>11.1} | {:>10.1} | {:>11} | {:>10}  ({:.1} us)",
        "reelback 0x54 (compact + Delta)",
        rb_m5_bytes,
        to_kbps(rb_m5_bytes),
        avg_per_entity(rb_m5_bytes, ACTIVE_ENTITIES),
        rb_m5_first,
        rb_m5_dgrams,
        rb_m5_us
    );
    println!("{}", "-".repeat(102));
    println!(
        "Compact 0x54 savings: {:.2}x smaller than bincode(full), {:.2}x smaller than bitcode(active-50), {:.2}x smaller than reelback 0x54 inline (all 50 active fit in {} MTU datagram!).",
        bincode_full.len() as f64 / rb_m5_bytes as f64,
        bitcode_active_only.len() as f64 / rb_m5_bytes as f64,
        rb_v1_bytes as f64 / rb_m5_bytes as f64,
        rb_m5_dgrams
    );
}
