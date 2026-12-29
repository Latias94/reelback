//! Apples-to-apples Mode A Rollback Comparative Benchmark:
//! `reelback` (`DeterministicSession` + `BaryxHost3d` CoW zero-alloc slot reuse) vs
//! `ggrs 0.13` (`SyncTestSession` driving the exact same 64-body `baryx-3d` physics world):
//!   1. `ggrs_0_13_binary_snapshot` — canonical serialized `Vec<u8>` snapshot pattern (when physics
//!      worlds don't implement cheap `Clone`)
//!   2. `ggrs_0_13_cow_by_value` — best-case `ggrs` storing `World3dSnapshot` by value in
//!      `GameStateCell::save` (still allocates a fresh snapshot shell on every save because GGRS's
//!      API takes `Option<T>` by value without `recycle_slot`)
//!   3. `reelback_cow_zero_alloc` — `&mut Option<Self::Snapshot>` + `recycle_slot` CoW reuse

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use baryx_3d::{
    BodyDesc3d, BodyId, Box3d, DigestMode, HalfSpace3d, Shape3d, ShapeDesc3d,
    Sphere3d, Vec3, World3d, World3dSnapshot,
};
use ggrs::{Config, GgrsRequest, SessionBuilder};
use reelback::ArenaRollbackPreset;
use reelback_baryx::{
    BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d, StepContext,
};
use reelback_core::{
    BeforeFrame, DeterministicSession, EntityKey, NetworkEntityId, NoopTelemetrySink,
    RepeatLastInputPredictor, RollbackBackend,
};
use reelback_stress::{BenchRunner, BenchSpec};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
struct RollbackInput {
    fx: i8,
    fz: i8,
}

fn build_64_body_world() -> (World3d, [BodyId; 2]) {
    let mut world = World3d::new();
    let floor = world
        .create_body(BodyDesc3d::static_at(Vec3::ZERO))
        .unwrap();
    world
        .attach_shape(
            floor,
            ShapeDesc3d::new(Shape3d::HalfSpace(
                HalfSpace3d::try_new(Vec3::Y, 0.0).unwrap(),
            )),
        )
        .unwrap();

    let p0 = world
        .create_body(BodyDesc3d::dynamic_at(Vec3::new(-2.0, 0.6, 0.0)))
        .unwrap();
    world
        .attach_shape(
            p0,
            ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(0.5).unwrap())),
        )
        .unwrap();
    let p1 = world
        .create_body(BodyDesc3d::dynamic_at(Vec3::new(2.0, 0.6, 0.0)))
        .unwrap();
    world
        .attach_shape(
            p1,
            ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(0.5).unwrap())),
        )
        .unwrap();

    for i in 0..62usize {
        let x = ((i % 8) as f32 - 3.5) * 1.6;
        let z = 2.0 + (i / 8) as f32 * 1.6;
        let id = world
            .create_body(BodyDesc3d::dynamic_at(Vec3::new(x, 0.55, z)))
            .unwrap();
        let shape = if i % 2 == 0 {
            Shape3d::Box(Box3d::try_new(Vec3::splat(0.45)).unwrap())
        } else {
            Shape3d::Sphere(Sphere3d::try_new(0.45).unwrap())
        };
        world.attach_shape(id, ShapeDesc3d::new(shape)).unwrap();
    }

    world.reserve_rollback_capacity(96, 128, 512, 64).unwrap();
    // Warm up 10 steps so bodies are in steady contact.
    for _ in 0..10 {
        world.step(1.0 / 60.0).unwrap();
    }
    (world, [p0, p1])
}

fn step_raw_world(world: &mut World3d, players: [BodyId; 2], inputs: [RollbackInput; 2]) {
    for (idx, inp) in inputs.into_iter().enumerate() {
        let _ = world.apply_force(
            players[idx],
            Vec3::new(f32::from(inp.fx) * 0.6, 0.0, f32::from(inp.fz) * 0.6),
        );
    }
    world.step(1.0 / 60.0).unwrap();
}

struct ReelbackCompareDriver;

impl BaryxSimDriver<Dim3d> for ReelbackCompareDriver {
    type Input = RollbackInput;
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d>,
        _frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
        _ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), BaryxError> {
        for (idx, inp) in inputs.iter().enumerate() {
            if let Some(net_id) = NetworkEntityId::new((idx + 1) as u64)
                && let Some(id) = step.body_id(EntityKey::new(net_id, 0))
            {
                let _ = step.world_mut().apply_force(
                    id,
                    Vec3::new(f32::from(inp.fx) * 0.6, 0.0, f32::from(inp.fz) * 0.6),
                );
            }
        }
        step.world_mut().step(dt)?;
        Ok(())
    }
}

fn build_reelback_64_host() -> BaryxHost3d<ReelbackCompareDriver> {
    let mut world = World3d::new();
    let floor = world
        .create_body(BodyDesc3d::static_at(Vec3::ZERO))
        .unwrap();
    world
        .attach_shape(
            floor,
            ShapeDesc3d::new(Shape3d::HalfSpace(
                HalfSpace3d::try_new(Vec3::Y, 0.0).unwrap(),
            )),
        )
        .unwrap();

    let mut host = BaryxHost3d::new(world, ReelbackCompareDriver, 1.0 / 60.0);
    for (idx, x) in [(-2.0f32), 2.0f32].into_iter().enumerate() {
        let key = EntityKey::new(NetworkEntityId::new((idx + 1) as u64).unwrap(), 0);
        let id = host
            .create_replicated_body(key, BodyDesc3d::dynamic_at(Vec3::new(x, 0.6, 0.0)))
            .unwrap();
        host.world_mut()
            .attach_shape(
                id,
                ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(0.5).unwrap())),
            )
            .unwrap();
    }
    for i in 0..62u64 {
        let key = EntityKey::new(NetworkEntityId::new(10 + i).unwrap(), 0);
        let x = ((i % 8) as f32 - 3.5) * 1.6;
        let z = 2.0 + (i / 8) as f32 * 1.6;
        let id = host
            .create_replicated_body(key, BodyDesc3d::dynamic_at(Vec3::new(x, 0.55, z)))
            .unwrap();
        let shape = if i % 2 == 0 {
            Shape3d::Box(Box3d::try_new(Vec3::splat(0.45)).unwrap())
        } else {
            Shape3d::Sphere(Sphere3d::try_new(0.45).unwrap())
        };
        host.world_mut()
            .attach_shape(id, ShapeDesc3d::new(shape))
            .unwrap();
    }
    host.reserve_capacity_parity(BaryxCapacityParity {
        bodies: 96,
        shapes: 128,
        pairs: 512,
        pages: 64,
    })
    .unwrap();
    for t in 0..10u64 {
        host.step(
            BeforeFrame(t),
            &[RollbackInput::default(); 2],
            &mut reelback_core::StepContext::new(
                BeforeFrame(t),
                reelback_core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
    }
    host
}

#[derive(Debug)]
struct GgrsBinConfig;
impl Config for GgrsBinConfig {
    type Input = RollbackInput;
    type InputPredictor = ggrs::PredictRepeatLast;
    type State = Vec<u8>;
    type Address = usize;
}

#[derive(Debug)]
struct GgrsCowConfig;
impl Config for GgrsCowConfig {
    type Input = RollbackInput;
    type InputPredictor = ggrs::PredictRepeatLast;
    // GGRS `GameStateCell::load` requires `State: Clone`, so non-Clone CoW snapshots like
    // `World3dSnapshot` must be boxed in `Arc` and freshly allocated on every `SaveGameState`.
    type State = Arc<World3dSnapshot>;
    type Address = usize;
}

fn run_ggrs_bin_step(
    sess: &mut ggrs::SyncTestSession<GgrsBinConfig>,
    world: &mut World3d,
    players: [BodyId; 2],
    inp: RollbackInput,
) -> usize {
    sess.add_local_input(0, inp).unwrap();
    sess.add_local_input(1, inp).unwrap();
    let reqs = sess.advance_frame().unwrap();
    let mut steps = 0usize;
    for req in reqs {
        match req {
            GgrsRequest::SaveGameState { cell, frame } => {
                let mut buf = Vec::new();
                world.encode_binary_state(&mut buf).unwrap();
                cell.save(frame, Some(buf), None);
            }
            GgrsRequest::LoadGameState { cell, .. } => {
                let bytes = cell.load().expect("ggrs saved state");
                world.decode_binary_state(&bytes).unwrap();
            }
            GgrsRequest::AdvanceFrame { inputs } => {
                step_raw_world(world, players, [inputs[0].0, inputs[1].0]);
                steps += 1;
            }
        }
    }
    steps
}

fn run_ggrs_cow_step(
    sess: &mut ggrs::SyncTestSession<GgrsCowConfig>,
    world: &mut World3d,
    players: [BodyId; 2],
    inp: RollbackInput,
    with_digest: bool,
) -> usize {
    sess.add_local_input(0, inp).unwrap();
    sess.add_local_input(1, inp).unwrap();
    let reqs = sess.advance_frame().unwrap();
    let mut steps = 0usize;
    for req in reqs {
        match req {
            GgrsRequest::SaveGameState { cell, frame } => {
                // GGRS `cell.save` takes `Option<T>` by value and `load()` requires `Clone`,
                // so non-Clone CoW snapshots require allocating a fresh `Arc<World3dSnapshot>`.
                let mut snap = World3dSnapshot::default();
                world.capture_snapshot(&mut snap);
                let checksum = if with_digest {
                    let d = world.state_digest(DigestMode::ExactInternal).unwrap();
                    Some(u128::from_le_bytes(d[..16].try_into().unwrap()))
                } else {
                    None
                };
                cell.save(frame, Some(Arc::new(snap)), checksum);
            }
            GgrsRequest::LoadGameState { cell, .. } => {
                let snap = cell.load().expect("ggrs saved state");
                world.restore_snapshot(&snap).unwrap();
            }
            GgrsRequest::AdvanceFrame { inputs } => {
                step_raw_world(world, players, [inputs[0].0, inputs[1].0]);
                steps += 1;
            }
        }
    }
    steps
}

fn main() {
    let mut runner = BenchRunner::new("rollback_8frame_competitor_compare");

    // 1. Measure single capture+restore allocation count across 32 iterations!
    let (_, rb_cap_allocs, rb_cap_bytes) = {
        let mut host = build_reelback_64_host();
        let mut slot = None;
        host.capture(&mut slot).unwrap();
        count_allocs(|| {
            for _ in 0..32 {
                host.capture(&mut slot).unwrap();
                host.restore(slot.as_ref().unwrap()).unwrap();
            }
        })
    };

    let (_, ggrs_cow_cap_allocs, ggrs_cow_cap_bytes) = {
        let (mut world, _) = build_64_body_world();
        count_allocs(|| {
            for _ in 0..32 {
                let mut fresh = World3dSnapshot::default();
                world.capture_snapshot(&mut fresh);
                world.restore_snapshot(&fresh).unwrap();
            }
        })
    };

    let (_, ggrs_bin_cap_allocs, ggrs_bin_cap_bytes) = {
        let (mut world, _) = build_64_body_world();
        count_allocs(|| {
            for _ in 0..32 {
                let mut buf = Vec::new();
                world.encode_binary_state(&mut buf).unwrap();
                world.decode_binary_state(&buf).unwrap();
            }
        })
    };

    // Breakdown: single World3d::step vs World3d::state_digest(ExactInternal) on 64 bodies
    {
        let (mut world, players) = build_64_body_world();
        let mut init_snap = World3dSnapshot::default();
        world.capture_snapshot(&mut init_snap);
        runner.bench(
            BenchSpec {
                name: "cost_baryx3d_step_64b",
                warmup_batches: 3,
                samples: 128,
                batch_iters: 1,
                bytes_per_op: 0,
            },
            "1x World3d::step(1/60s) on 64 active bodies",
            || {
                world.restore_snapshot(&init_snap).unwrap();
                step_raw_world(
                    &mut world,
                    players,
                    [
                        RollbackInput { fx: 15, fz: 5 },
                        RollbackInput { fx: -15, fz: 5 },
                    ],
                );
            },
        );
        runner.bench(
            BenchSpec {
                name: "cost_baryx3d_state_digest_64b",
                warmup_batches: 3,
                samples: 128,
                batch_iters: 10,
                bytes_per_op: 0,
            },
            "1x World3d::state_digest(ExactInternal) BLAKE3 on 64 bodies",
            || world.state_digest(DigestMode::ExactInternal).unwrap()[0],
        );
    }

    // Bench A: Single snapshot capture + restore (64 bodies)
    {
        let mut host = build_reelback_64_host();
        let mut slot = None;
        host.capture(&mut slot).unwrap();
        runner.bench(
            BenchSpec {
                name: "snapshot_pair_reelback_cow_in_place",
                warmup_batches: 5,
                samples: 128,
                batch_iters: 40,
                bytes_per_op: 0,
            },
            format!("64b | 32-iter allocs={rb_cap_allocs} ({rb_cap_bytes} B)"),
            || {
                host.capture(&mut slot).unwrap();
                host.restore(slot.as_ref().unwrap()).unwrap();
            },
        );
    }
    {
        let (mut world, _) = build_64_body_world();
        runner.bench(
            BenchSpec {
                name: "snapshot_pair_ggrs_cow_by_value",
                warmup_batches: 5,
                samples: 128,
                batch_iters: 40,
                bytes_per_op: 0,
            },
            format!(
                "64b | 32-iter allocs={ggrs_cow_cap_allocs} ({:.1} KiB)",
                ggrs_cow_cap_bytes as f64 / 1024.0
            ),
            || {
                let mut snap = World3dSnapshot::default();
                world.capture_snapshot(&mut snap);
                world.restore_snapshot(&snap).unwrap();
            },
        );
    }
    {
        let (mut world, _) = build_64_body_world();
        runner.bench(
            BenchSpec {
                name: "snapshot_pair_ggrs_binary_vec",
                warmup_batches: 3,
                samples: 128,
                batch_iters: 4,
                bytes_per_op: 0,
            },
            format!(
                "64b | 32-iter allocs={ggrs_bin_cap_allocs} ({:.1} KiB)",
                ggrs_bin_cap_bytes as f64 / 1024.0
            ),
            || {
                let mut buf = Vec::new();
                world.encode_binary_state(&mut buf).unwrap();
                world.decode_binary_state(&buf).unwrap();
            },
        );
    }

    // Bench B: Full 7-Frame Rollback + 1 New Frame (= 8 physics steps total, 1:1 identical work
    // to GGRS `SyncTestSession` with `check_distance = 7`!) on the exact same 64-body world.
    {
        let mut preset = ArenaRollbackPreset::try_arena_rollback(2, 0, 0xCAFE_1234).unwrap();
        preset.rollback.initial_input_delay = 0;
        let mut host = build_reelback_64_host();
        let mut sess: DeterministicSession<_, _, ()> =
            DeterministicSession::new(preset.rollback, RollbackInput::default()).unwrap();
        sess.initialize(&mut host, preset.match_seed).unwrap();
        let pred = RepeatLastInputPredictor;
        let mut sink = NoopTelemetrySink;
        let init_frames: Vec<BeforeFrame> = (0..u64::from(sess.input_delay()))
            .map(BeforeFrame)
            .collect();
        for f in init_frames {
            sess.receive_remote_input(1, f, RollbackInput::default())
                .unwrap();
        }
        // Build a steady 7-frame speculative prediction lead ahead of confirmed remote input.
        for _ in 0..7u64 {
            let _ = sess
                .submit_local_input(RollbackInput { fx: 10, fz: 5 })
                .unwrap();
            sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
        }
        let mut toggle = 1i8;
        runner.bench(
            BenchSpec {
                name: "rollback_8step_reelback_session",
                warmup_batches: 2,
                samples: 128,
                batch_iters: 1,
                bytes_per_op: 0,
            },
            "64b | 1 restore + 7 resim + 1 advance (0-alloc CoW)",
            || {
                let oldest_unconfirmed = BeforeFrame(sess.current_frame().get() - 7);
                toggle = -toggle;
                // Late mispredicted remote input arrives 7 frames behind live frame -> forces exact
                // 7-frame rollback + 7 resim + 1 new advance (= 8 physics steps, matching GGRS!).
                sess.receive_remote_input(
                    1,
                    oldest_unconfirmed,
                    RollbackInput {
                        fx: -25 * toggle,
                        fz: 20 * toggle,
                    },
                )
                .unwrap();
                let _ = sess
                    .submit_local_input(RollbackInput {
                        fx: 30 * toggle,
                        fz: 10 * toggle,
                    })
                    .unwrap();
                let before = sess.total_replay_steps();
                let outcome = sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
                assert_eq!(sess.total_replay_steps() - before, 7);
                outcome
            },
        );
    }

    for (bench_name, interval, note) in [
        (
            "rollback_8step_reelback_digest_interval_8",
            8u32,
            "64b | 1 restore + 7 resim + 1 advance (digest_interval=8, 7.5Hz audit)",
        ),
        (
            "rollback_8step_reelback_no_hash",
            0u32,
            "64b | 1 restore + 7 resim + 1 advance (digest_interval=0, max-FPS)",
        ),
    ] {
        let mut preset = ArenaRollbackPreset::try_arena_rollback(2, 0, 0xCAFE_1234).unwrap();
        preset.rollback.initial_input_delay = 0;
        preset.rollback.digest_interval = std::num::NonZeroU32::new(interval);
        let mut host = build_reelback_64_host();
        let mut sess: DeterministicSession<_, _, ()> =
            DeterministicSession::new(preset.rollback, RollbackInput::default()).unwrap();
        sess.initialize(&mut host, preset.match_seed).unwrap();
        let pred = RepeatLastInputPredictor;
        let mut sink = NoopTelemetrySink;
        let init_frames: Vec<BeforeFrame> = (0..u64::from(sess.input_delay()))
            .map(BeforeFrame)
            .collect();
        for f in init_frames {
            sess.receive_remote_input(1, f, RollbackInput::default())
                .unwrap();
        }
        for _ in 0..7u64 {
            let _ = sess
                .submit_local_input(RollbackInput { fx: 10, fz: 5 })
                .unwrap();
            sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
        }
        let mut toggle = 1i8;
        runner.bench(
            BenchSpec {
                name: bench_name,
                warmup_batches: 2,
                samples: 128,
                batch_iters: 1,
                bytes_per_op: 0,
            },
            note,
            || {
                let oldest_unconfirmed = BeforeFrame(sess.current_frame().get() - 7);
                toggle = -toggle;
                sess.receive_remote_input(
                    1,
                    oldest_unconfirmed,
                    RollbackInput {
                        fx: -25 * toggle,
                        fz: 20 * toggle,
                    },
                )
                .unwrap();
                let _ = sess
                    .submit_local_input(RollbackInput {
                        fx: 30 * toggle,
                        fz: 10 * toggle,
                    })
                    .unwrap();
                let before = sess.total_replay_steps();
                let outcome = sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
                assert_eq!(sess.total_replay_steps() - before, 7);
                outcome
            },
        );
    }

    {
        let (mut world, players) = build_64_body_world();
        let mut sess = SessionBuilder::<GgrsCowConfig>::new()
            .with_num_players(2)
            .unwrap()
            .with_check_distance(7)
            .start_synctest_session()
            .unwrap();
        // Warm up 10 frames so GGRS reaches full 7-frame check_distance rollback every step.
        for _ in 0..10 {
            let _ = run_ggrs_cow_step(
                &mut sess,
                &mut world,
                players,
                RollbackInput { fx: 10, fz: 5 },
                false,
            );
        }
        let mut toggle = 1i8;
        runner.bench(
            BenchSpec {
                name: "rollback_8step_ggrs_0_13_cow_no_hash",
                warmup_batches: 2,
                samples: 128,
                batch_iters: 1,
                bytes_per_op: 0,
            },
            "64b | GGRS SyncTest 7-frame load+resim + 1 advance (Arc snap, NO checksum)",
            || {
                toggle = -toggle;
                run_ggrs_cow_step(
                    &mut sess,
                    &mut world,
                    players,
                    RollbackInput {
                        fx: 25 * toggle,
                        fz: 10 * toggle,
                    },
                    false,
                )
            },
        );
    }

    {
        let (mut world, players) = build_64_body_world();
        let mut sess = SessionBuilder::<GgrsCowConfig>::new()
            .with_num_players(2)
            .unwrap()
            .with_check_distance(7)
            .start_synctest_session()
            .unwrap();
        for _ in 0..10 {
            let _ = run_ggrs_cow_step(
                &mut sess,
                &mut world,
                players,
                RollbackInput { fx: 10, fz: 5 },
                true,
            );
        }
        let mut toggle = 1i8;
        runner.bench(
            BenchSpec {
                name: "rollback_8step_ggrs_0_13_cow_with_hash",
                warmup_batches: 2,
                samples: 128,
                batch_iters: 1,
                bytes_per_op: 0,
            },
            "64b | GGRS SyncTest 7-frame load+resim + 1 advance (Arc snap + ExactInternal BLAKE3)",
            || {
                toggle = -toggle;
                run_ggrs_cow_step(
                    &mut sess,
                    &mut world,
                    players,
                    RollbackInput {
                        fx: 25 * toggle,
                        fz: 10 * toggle,
                    },
                    true,
                )
            },
        );
    }

    {
        let (mut world, players) = build_64_body_world();
        let mut sess = SessionBuilder::<GgrsBinConfig>::new()
            .with_num_players(2)
            .unwrap()
            .with_check_distance(7)
            .start_synctest_session()
            .unwrap();
        for _ in 0..10 {
            let _ = run_ggrs_bin_step(
                &mut sess,
                &mut world,
                players,
                RollbackInput { fx: 10, fz: 5 },
            );
        }
        let mut toggle = 1i8;
        runner.bench(
            BenchSpec {
                name: "rollback_8frame_ggrs_0_13_binary_vec",
                warmup_batches: 2,
                samples: 128,
                batch_iters: 1,
                bytes_per_op: 0,
            },
            "64b | GGRS SyncTest 7-frame load+resim + 1 advance (Vec<u8> snap)",
            || {
                toggle = -toggle;
                run_ggrs_bin_step(
                    &mut sess,
                    &mut world,
                    players,
                    RollbackInput {
                        fx: 25 * toggle,
                        fz: 10 * toggle,
                    },
                )
            },
        );
    }

    runner.finish();
}
