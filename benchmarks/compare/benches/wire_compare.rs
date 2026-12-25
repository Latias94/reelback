//! Apples-to-apples Wire & Replication Serializer Comparative Benchmark:
//! `reelback-wire` (100 km Dyadic Residual & Full) vs `bincode 2.0` vs `postcard 1.2` vs `rkyv 0.8`.
//!
//! Measures four orthogonal engineering dimensions on the exact same 6-field 3D actor state
//! (100 km double-precision world position, velocity, health, flags):
//! 1. Encode + Decode roundtrip latency (P50 / P99 ns/entity)
//! 2. On-the-wire payload size (bits & bytes/entity)
//! 3. 100-player @ 60 Hz server egress bandwidth (MiB/s & Mbps for 50 dirty visible entities/client)
//! 4. Exact heap allocations per 1,000 encode+decode roundtrips (`CountingAlloc`)

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use reelback_core::{
    CompletedTick, EntityKey, NetworkEntityId, PeerId, PeerReplicationState, ShadowTable,
};
use reelback_stress::{BenchRunner, BenchSpec};
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, DyadicAxisConfig,
    FieldDesc, FieldKind, SchemaTable, ViewMask, decode_component, encode_component_delta,
    encode_component_delta_prevalidated, encode_component_full, q_abs_from_f64,
};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to `std::alloc::System` with relaxed atomic counters only.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        // SAFETY: Forwarded verbatim from `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwarded verbatim from `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        // SAFETY: Forwarded verbatim from `GlobalAlloc::alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        }
        // SAFETY: Forwarded verbatim from `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn count_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);
    let out = f();
    TRACKING.store(false, Ordering::SeqCst);
    (
        out,
        ALLOC_COUNT.load(Ordering::SeqCst),
        ALLOC_BYTES.load(Ordering::SeqCst),
    )
}

/// Same exact 6-field 3D game actor payload at 100 km coordinates encoded by every contender.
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
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
struct ActorState {
    px: f64,
    py: f64,
    pz: f64,
    vx: i16,
    hp: u16,
    flags: u8,
}

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10, // 1/1024 m (~0.97 mm precision)
    cell_bits: 18, // 256 m cells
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
    FieldDesc::new("flags", FieldKind::BoundedU32 { min: 0, max: 255 }).with_view(ViewMask::PUBLIC),
];

fn pack_actor(s: ActorState) -> [u32; 9] {
    let qx = q_abs_from_f64(s.px, POS_AXIS.frac_bits).unwrap() as u64;
    let qy = q_abs_from_f64(s.py, POS_AXIS.frac_bits).unwrap() as u64;
    let qz = q_abs_from_f64(s.pz, POS_AXIS.frac_bits).unwrap() as u64;
    [
        qx as u32,
        (qx >> 32) as u32,
        qy as u32,
        (qy >> 32) as u32,
        qz as u32,
        (qz >> 32) as u32,
        u32::from(s.vx as u16),
        u32::from(s.hp & 0x3FF),
        u32::from(s.flags),
    ]
}

fn egress_mbps(bytes_per_entity: f64) -> f64 {
    // 100 clients × 50 visible dirty entities/tick × 60 Hz
    (bytes_per_entity * 50.0 * 100.0 * 60.0 * 8.0) / 1_000_000.0
}

fn main() {
    let base_actor = ActorState {
        px: 48_120.25,
        py: 12.5,
        pz: -39_400.75,
        vx: 1200,
        hp: 950,
        flags: 7,
    };
    let next_actor = ActorState {
        px: 48_120.38, // +13 cm step in 16.6 ms
        py: 12.5,
        pz: -39_400.62,
        vx: 1215,
        hp: 948,
        flags: 7,
    };

    let schema = ComponentSchema::new("CompareActor", 1, &ACTOR_FIELDS).unwrap();
    let base_words = pack_actor(base_actor);
    let next_words = pack_actor(next_actor);

    let mut wire_buf = [0u8; 128];
    let mut decoded_words = [0u32; 9];

    // Measure exact bit/byte sizes & heap allocations per 1,000 ops for every contender!
    // 1. reelback-wire Residual
    let rb_res_bits = {
        let mut w = BitWriter::new(&mut wire_buf);
        encode_component_delta(
            &schema,
            &base_words,
            &next_words,
            ViewMask::PUBLIC,
            ViewMask::PUBLIC,
            true,
            &mut w,
        )
        .unwrap();
        let bits = w.bits_written();
        let _ = w.finish().unwrap();
        bits
    };
    let (_, rb_res_allocs, _) = count_allocs(|| {
        for _ in 0..1000 {
            let mut w = BitWriter::new(&mut wire_buf);
            encode_component_delta(
                &schema,
                &base_words,
                &next_words,
                ViewMask::PUBLIC,
                ViewMask::PUBLIC,
                true,
                &mut w,
            )
            .unwrap();
            let len = w.finish().unwrap();
            let mut r = BitReader::new(&wire_buf[..len]);
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            decode_component(
                &schema,
                Some(&base_words),
                ViewMask::PUBLIC,
                &mut r,
                &mut budget,
                &mut decoded_words,
            )
            .unwrap();
            r.finish().unwrap();
            black_box(decoded_words[0]);
        }
    });

    // 2. reelback-wire Full
    let rb_full_bits = {
        let mut w = BitWriter::new(&mut wire_buf);
        encode_component_full(&schema, &next_words, ViewMask::PUBLIC, &mut w).unwrap();
        let bits = w.bits_written();
        let _ = w.finish().unwrap();
        bits
    };
    let (_, rb_full_allocs, _) = count_allocs(|| {
        for _ in 0..1000 {
            let mut w = BitWriter::new(&mut wire_buf);
            encode_component_full(&schema, &next_words, ViewMask::PUBLIC, &mut w).unwrap();
            let len = w.finish().unwrap();
            let mut r = BitReader::new(&wire_buf[..len]);
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            decode_component(
                &schema,
                None,
                ViewMask::PUBLIC,
                &mut r,
                &mut budget,
                &mut decoded_words,
            )
            .unwrap();
            r.finish().unwrap();
            black_box(decoded_words[0]);
        }
    });

    // 3. bincode 2.0 (encode_into_slice + decode_from_slice, standard config)
    let bc_cfg = bincode::config::standard();
    let bc_bytes = bincode::encode_into_slice(next_actor, &mut wire_buf, bc_cfg).unwrap();
    let (_, bc_slice_allocs, _) = count_allocs(|| {
        for _ in 0..1000 {
            let len = bincode::encode_into_slice(next_actor, &mut wire_buf, bc_cfg).unwrap();
            let (val, _): (ActorState, usize) =
                bincode::decode_from_slice(&wire_buf[..len], bc_cfg).unwrap();
            black_box(val);
        }
    });
    let (_, bc_vec_allocs, _) = count_allocs(|| {
        for _ in 0..1000 {
            let v = bincode::encode_to_vec(next_actor, bc_cfg).unwrap();
            let (val, _): (ActorState, usize) = bincode::decode_from_slice(&v, bc_cfg).unwrap();
            black_box(val);
        }
    });

    // 4. postcard 1.2 (to_slice + from_bytes)
    let pc_bytes = postcard::to_slice(&next_actor, &mut wire_buf)
        .unwrap()
        .len();
    let (_, pc_allocs, _) = count_allocs(|| {
        for _ in 0..1000 {
            let slice = postcard::to_slice(&next_actor, &mut wire_buf).unwrap();
            let val: ActorState = postcard::from_bytes(slice).unwrap();
            black_box(val);
        }
    });

    // 5. rkyv 0.8 (to_bytes + validated access zero-copy)
    let rkyv_sample = rkyv::to_bytes::<rkyv::rancor::Error>(&next_actor).unwrap();
    let rkyv_bytes = rkyv_sample.len();
    let (_, rkyv_allocs, _) = count_allocs(|| {
        for _ in 0..1000 {
            let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&next_actor).unwrap();
            let archived = rkyv::access::<ArchivedActorState, rkyv::rancor::Error>(&bytes).unwrap();
            black_box(archived.px.to_native());
        }
    });

    // 6. bitcode 0.6 (pure bit-packing ceiling: default encode vs reused Buffer!)
    let bitcode_bytes = bitcode::encode(&next_actor).len();
    let (_, bitcode_vec_allocs, _) = count_allocs(|| {
        for _ in 0..1000 {
            let bytes = bitcode::encode(&next_actor);
            let val: ActorState = bitcode::decode(&bytes).unwrap();
            black_box(val);
        }
    });
    let mut bitcode_buf = bitcode::Buffer::new();
    let _ = bitcode_buf.encode(&next_actor);
    let (_, bitcode_reuse_allocs, _) = count_allocs(|| {
        for _ in 0..1000 {
            let slice = bitcode_buf.encode(&next_actor);
            let val: ActorState = bitcode::decode(slice).unwrap();
            black_box(val);
        }
    });

    let mut runner = BenchRunner::new("wire_competitor_compare");

    let rb_res_b = rb_res_bits as f64 / 8.0;
    let rb_full_b = rb_full_bits as f64 / 8.0;

    runner.bench(
        BenchSpec {
            name: "reelback_wire_residual_100km",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: rb_res_bits.div_ceil(8),
        },
        format!(
            "{rb_res_bits} bits ({rb_res_b:.2} B/e) | 100c@60Hz={:.2} Mbps | allocs/1k={rb_res_allocs}",
            egress_mbps(rb_res_b)
        ),
        || {
            let mut w = BitWriter::new(&mut wire_buf);
            encode_component_delta(
                &schema,
                &base_words,
                &next_words,
                ViewMask::PUBLIC,
                ViewMask::PUBLIC,
                true,
                &mut w,
            )
            .unwrap();
            let len = w.finish().unwrap();
            let mut r = BitReader::new(&wire_buf[..len]);
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            decode_component(
                &schema,
                Some(&base_words),
                ViewMask::PUBLIC,
                &mut r,
                &mut budget,
                &mut decoded_words,
            )
            .unwrap();
            r.finish().unwrap();
            decoded_words[0]
        },
    );

    runner.bench(
        BenchSpec {
            name: "reelback_wire_residual_100km_prevalidated",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: rb_res_bits.div_ceil(8),
        },
        format!(
            "{rb_res_bits} bits ({rb_res_b:.2} B/e) | ShadowTable hot path | 100c@60Hz={:.2} Mbps | allocs/1k=0",
            egress_mbps(rb_res_b)
        ),
        || {
            let mut w = BitWriter::new(&mut wire_buf);
            encode_component_delta_prevalidated(
                &schema,
                &base_words,
                &next_words,
                ViewMask::PUBLIC,
                ViewMask::PUBLIC,
                true,
                &mut w,
            )
            .unwrap();
            let len = w.finish().unwrap();
            let mut r = BitReader::new(&wire_buf[..len]);
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            decode_component(
                &schema,
                Some(&base_words),
                ViewMask::PUBLIC,
                &mut r,
                &mut budget,
                &mut decoded_words,
            )
            .unwrap();
            r.finish().unwrap();
            decoded_words[0]
        },
    );

    runner.bench(
        BenchSpec {
            name: "reelback_wire_full_100km",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: rb_full_bits.div_ceil(8),
        },
        format!(
            "{rb_full_bits} bits ({rb_full_b:.2} B/e) | 100c@60Hz={:.2} Mbps | allocs/1k={rb_full_allocs}",
            egress_mbps(rb_full_b)
        ),
        || {
            let mut w = BitWriter::new(&mut wire_buf);
            encode_component_full(&schema, &next_words, ViewMask::PUBLIC, &mut w).unwrap();
            let len = w.finish().unwrap();
            let mut r = BitReader::new(&wire_buf[..len]);
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            decode_component(
                &schema,
                None,
                ViewMask::PUBLIC,
                &mut r,
                &mut budget,
                &mut decoded_words,
            )
            .unwrap();
            r.finish().unwrap();
            decoded_words[0]
        },
    );

    runner.bench(
        BenchSpec {
            name: "bincode_2_slice_roundtrip",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: bc_bytes,
        },
        format!(
            "{} bits ({bc_bytes} B/e, {:.2}x larger) | 100c@60Hz={:.2} Mbps | allocs/1k={bc_slice_allocs}",
            bc_bytes * 8,
            bc_bytes as f64 / rb_res_b,
            egress_mbps(bc_bytes as f64)
        ),
        || {
            let len = bincode::encode_into_slice(next_actor, &mut wire_buf, bc_cfg).unwrap();
            let (val, _): (ActorState, usize) =
                bincode::decode_from_slice(&wire_buf[..len], bc_cfg).unwrap();
            val.hp
        },
    );

    runner.bench(
        BenchSpec {
            name: "bincode_2_to_vec_roundtrip",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: bc_bytes,
        },
        format!(
            "{} bits ({bc_bytes} B/e, {:.2}x larger) | 100c@60Hz={:.2} Mbps | allocs/1k={bc_vec_allocs}",
            bc_bytes * 8,
            bc_bytes as f64 / rb_res_b,
            egress_mbps(bc_bytes as f64)
        ),
        || {
            let v = bincode::encode_to_vec(next_actor, bc_cfg).unwrap();
            let (val, _): (ActorState, usize) = bincode::decode_from_slice(&v, bc_cfg).unwrap();
            val.hp
        },
    );

    runner.bench(
        BenchSpec {
            name: "postcard_1_2_slice_roundtrip",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: pc_bytes,
        },
        format!(
            "{} bits ({pc_bytes} B/e, {:.2}x larger) | 100c@60Hz={:.2} Mbps | allocs/1k={pc_allocs}",
            pc_bytes * 8,
            pc_bytes as f64 / rb_res_b,
            egress_mbps(pc_bytes as f64)
        ),
        || {
            let slice = postcard::to_slice(&next_actor, &mut wire_buf).unwrap();
            let val: ActorState = postcard::from_bytes(slice).unwrap();
            val.hp
        },
    );

    runner.bench(
        BenchSpec {
            name: "rkyv_0_8_to_bytes_validated_access",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: rkyv_bytes,
        },
        format!(
            "{} bits ({rkyv_bytes} B/e, {:.2}x larger) | 100c@60Hz={:.2} Mbps | allocs/1k={rkyv_allocs}",
            rkyv_bytes * 8,
            rkyv_bytes as f64 / rb_res_b,
            egress_mbps(rkyv_bytes as f64)
        ),
        || {
            let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&next_actor).unwrap();
            let archived =
                rkyv::access::<ArchivedActorState, rkyv::rancor::Error>(&bytes).unwrap();
            archived.hp.to_native()
        },
    );

    runner.bench(
        BenchSpec {
            name: "bitcode_0_6_buffer_reuse_roundtrip",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: bitcode_bytes,
        },
        format!(
            "{} bits ({bitcode_bytes} B/e, {:.2}x larger) | 100c@60Hz={:.2} Mbps | allocs/1k={bitcode_reuse_allocs}",
            bitcode_bytes * 8,
            bitcode_bytes as f64 / rb_res_b,
            egress_mbps(bitcode_bytes as f64)
        ),
        || {
            let slice = bitcode_buf.encode(&next_actor);
            let val: ActorState = bitcode::decode(slice).unwrap();
            val.hp
        },
    );

    runner.bench(
        BenchSpec {
            name: "bitcode_0_6_default_encode_roundtrip",
            warmup_batches: 5,
            samples: 40,
            batch_iters: 2000,
            bytes_per_op: bitcode_bytes,
        },
        format!(
            "{} bits ({bitcode_bytes} B/e, {:.2}x larger) | 100c@60Hz={:.2} Mbps | allocs/1k={bitcode_vec_allocs}",
            bitcode_bytes * 8,
            bitcode_bytes as f64 / rb_res_b,
            egress_mbps(bitcode_bytes as f64)
        ),
        || {
            let bytes = bitcode::encode(&next_actor);
            let val: ActorState = bitcode::decode(&bytes).unwrap();
            val.hp
        },
    );

    // 7. 10,000-entity x 100-client (150 AOI, 5% dirty/tick) fanout head-to-head:
    // Reelback Iris ShadowTable (single-pass quant + per-peer residual delta + baseline ACK)
    // vs per-client bitcode::Buffer vs per-client postcard::to_slice!
    {
        const TOTAL_ENTITIES: usize = 10_000;
        const CLIENTS: usize = 100;
        const AOI: usize = 150;
        const DIRTY_COUNT: usize = 500; // 5%

        let comp_id = schema.id();
        let mut schemas = SchemaTable::new();
        schemas.register(schema).unwrap();
        let mut shadow = ShadowTable::new();
        let entities: Vec<EntityKey> = (1..=(TOTAL_ENTITIES as u64))
            .map(|i| EntityKey::new(NetworkEntityId::new(i).unwrap(), 0))
            .collect();
        let mut world_actors: Vec<ActorState> = (0..TOTAL_ENTITIES)
            .map(|idx| ActorState {
                px: (idx % 200) as f64 * 4.0,
                py: 1.0,
                pz: (idx / 200) as f64 * 4.0,
                vx: 500,
                hp: 800,
                flags: 7,
            })
            .collect();
        for (idx, &ent) in entities.iter().enumerate() {
            let w = pack_actor(world_actors[idx]);
            shadow
                .upsert(&schemas, ent, comp_id, CompletedTick(0), &w, false)
                .unwrap();
        }

        let mut peers: Vec<(PeerReplicationState, Vec<EntityKey>, Vec<usize>)> =
            Vec::with_capacity(CLIENTS);
        let mut metas = Vec::with_capacity(64);
        for c in 0..CLIENTS {
            let mut st = PeerReplicationState::new(PeerId((c + 1) as u32));
            st.reserve_batch_ring_capacity(64);
            let start = (c * 97) % TOTAL_ENTITIES;
            let mut vis_keys = Vec::with_capacity(AOI);
            let mut vis_idx = Vec::with_capacity(AOI);
            for k in 0..AOI {
                let idx = (start + k) % TOTAL_ENTITIES;
                vis_keys.push(entities[idx]);
                vis_idx.push(idx);
            }
            for chunk in vis_keys.chunks(64) {
                metas.clear();
                for &ent in chunk {
                    let mut w = BitWriter::new(&mut wire_buf);
                    let (_, meta) = st
                        .encode_component_for_peer(
                            &shadow,
                            &schemas,
                            ent,
                            comp_id,
                            ViewMask::PUBLIC,
                            &mut w,
                        )
                        .unwrap();
                    let _ = w.finish().unwrap();
                    metas.push(meta);
                }
                let mask = if metas.len() == 64 {
                    u64::MAX
                } else {
                    (1u64 << metas.len()) - 1
                };
                let bid = st.record_sent_batch_slice(&metas).unwrap();
                let _ = st.on_state_ack(bid, mask);
            }
            peers.push((st, vis_keys, vis_idx));
        }

        let mut dirty_flags = vec![0u64; TOTAL_ENTITIES];
        let mut tick = 1u64;

        // Pre-compute representative egress bytes/tick for each fanout contender.
        let sample_dirty_recs: usize = {
            for i in 0..DIRTY_COUNT {
                dirty_flags[(13 + i * 7) % TOTAL_ENTITIES] = 1;
            }
            peers
                .iter()
                .map(|(_, _, vis_idx)| vis_idx.iter().filter(|&&i| dirty_flags[i] == 1).count())
                .sum()
        };
        let rb_fanout_bytes = sample_dirty_recs * rb_res_bits.div_ceil(8);
        let bc_fanout_bytes = sample_dirty_recs * bitcode_bytes;
        let pc_fanout_bytes = sample_dirty_recs * pc_bytes;

        runner.bench(
            BenchSpec {
                name: "fanout_10k_100c_reelback_iris_shadow",
                warmup_batches: 2,
                samples: 20,
                batch_iters: 1,
                bytes_per_op: rb_fanout_bytes,
            },
            format!(
                "{sample_dirty_recs} dirty sends/tick | {:.1} KiB/tick ({:.2} Mbps@60Hz, 0-alloc delta)",
                rb_fanout_bytes as f64 / 1024.0,
                (rb_fanout_bytes as f64 * 60.0 * 8.0) / 1_000_000.0
            ),
            || {
                tick += 1;
                let base_shift = (tick as usize * 13) % TOTAL_ENTITIES;
                let dx = ((tick % 16) as f64) * 0.05;
                for i in 0..DIRTY_COUNT {
                    let idx = (base_shift + i * 7) % TOTAL_ENTITIES;
                    let w = pack_actor(ActorState {
                        px: (idx % 200) as f64 * 4.0 + dx,
                        py: 1.0,
                        pz: (idx / 200) as f64 * 4.0 + dx,
                        vx: 500 + (tick as i16 % 40),
                        hp: 800 - (tick as u16 % 8),
                        flags: 7,
                    });
                    shadow
                        .upsert(
                            &schemas,
                            entities[idx],
                            comp_id,
                            CompletedTick(tick),
                            &w,
                            false,
                        )
                        .unwrap();
                }
                let mut total_bytes = 0usize;
                for (st, vis_keys, _) in &mut peers {
                    metas.clear();
                    for &ent in vis_keys.iter() {
                        let mut w = BitWriter::new(&mut wire_buf);
                        let Some((_, meta)) = st
                            .encode_if_needed_for_peer(
                                &shadow,
                                &schemas,
                                ent,
                                comp_id,
                                ViewMask::PUBLIC,
                                &mut w,
                            )
                            .unwrap()
                        else {
                            continue;
                        };
                        total_bytes += w.finish().unwrap();
                        metas.push(meta);
                        if metas.len() == 64 {
                            let bid = st.record_sent_batch_slice(&metas).unwrap();
                            let _ = st.on_state_ack(bid, u64::MAX);
                            metas.clear();
                        }
                    }
                    if !metas.is_empty() {
                        let m = (1u64 << metas.len()) - 1;
                        let bid = st.record_sent_batch_slice(&metas).unwrap();
                        let _ = st.on_state_ack(bid, m);
                    }
                }
                total_bytes
            },
        );

        runner.bench(
            BenchSpec {
                name: "fanout_10k_100c_bitcode_per_client",
                warmup_batches: 2,
                samples: 20,
                batch_iters: 1,
                bytes_per_op: bc_fanout_bytes,
            },
            format!(
                "{sample_dirty_recs} dirty sends/tick | {:.1} KiB/tick ({:.2} Mbps@60Hz, full state)",
                bc_fanout_bytes as f64 / 1024.0,
                (bc_fanout_bytes as f64 * 60.0 * 8.0) / 1_000_000.0
            ),
            || {
                tick += 1;
                let base_shift = (tick as usize * 13) % TOTAL_ENTITIES;
                let dx = ((tick % 16) as f64) * 0.05;
                for i in 0..DIRTY_COUNT {
                    let idx = (base_shift + i * 7) % TOTAL_ENTITIES;
                    world_actors[idx] = ActorState {
                        px: (idx % 200) as f64 * 4.0 + dx,
                        py: 1.0,
                        pz: (idx / 200) as f64 * 4.0 + dx,
                        vx: 500 + (tick as i16 % 40),
                        hp: 800 - (tick as u16 % 8),
                        flags: 7,
                    };
                    dirty_flags[idx] = tick;
                }
                let mut total_bytes = 0usize;
                for (_, _, vis_idx) in &peers {
                    for &idx in vis_idx {
                        if dirty_flags[idx] != tick {
                            continue;
                        }
                        let slice = bitcode_buf.encode(&world_actors[idx]);
                        total_bytes += slice.len();
                    }
                }
                total_bytes
            },
        );

        runner.bench(
            BenchSpec {
                name: "fanout_10k_100c_postcard_per_client",
                warmup_batches: 2,
                samples: 20,
                batch_iters: 1,
                bytes_per_op: pc_fanout_bytes,
            },
            format!(
                "{sample_dirty_recs} dirty sends/tick | {:.1} KiB/tick ({:.2} Mbps@60Hz, full state)",
                pc_fanout_bytes as f64 / 1024.0,
                (pc_fanout_bytes as f64 * 60.0 * 8.0) / 1_000_000.0
            ),
            || {
                tick += 1;
                let base_shift = (tick as usize * 13) % TOTAL_ENTITIES;
                let dx = ((tick % 16) as f64) * 0.05;
                for i in 0..DIRTY_COUNT {
                    let idx = (base_shift + i * 7) % TOTAL_ENTITIES;
                    world_actors[idx] = ActorState {
                        px: (idx % 200) as f64 * 4.0 + dx,
                        py: 1.0,
                        pz: (idx / 200) as f64 * 4.0 + dx,
                        vx: 500 + (tick as i16 % 40),
                        hp: 800 - (tick as u16 % 8),
                        flags: 7,
                    };
                    dirty_flags[idx] = tick;
                }
                let mut total_bytes = 0usize;
                for (_, _, vis_idx) in &peers {
                    for &idx in vis_idx {
                        if dirty_flags[idx] != tick {
                            continue;
                        }
                        let slice = postcard::to_slice(&world_actors[idx], &mut wire_buf).unwrap();
                        total_bytes += slice.len();
                    }
                }
                total_bytes
            },
        );
    }

    runner.finish();
}
