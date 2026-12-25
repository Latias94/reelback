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

use reelback_stress::{BenchRunner, BenchSpec};
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, DyadicAxisConfig,
    FieldDesc, FieldKind, ViewMask, decode_component, encode_component_delta,
    encode_component_full, q_abs_from_f64,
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

    runner.finish();
}
