//! Process-isolated zero-allocation hot-path verification gate (`CountingAlloc`).
//!
//! Runs safely under both `cargo nextest run` (one OS process per test) and single-process
//! `cargo test --test alloc_budget` via `ALLOC_LOCK` serialization. Every assertion verifies
//! that warmed-up hot paths perform strictly zero heap allocations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use baryx_3d::{BodyDesc3d, Box3d, HalfSpace3d, Shape3d, ShapeDesc3d, Sphere3d, Vec3, World3d};
use reelback::core::{
    BeforeFrame, ClientRoom, ClientRoomConfig, CompletedTick, DecodedRecordAction, DesyncPolicy,
    DeterministicSession, EntityKey, FastAckMessage, InMemoryConfig, InMemoryServerDriver,
    InterpConfig, InterpTransformSample, MtuStateDatagramPacker, NetworkEntityId,
    NonDestructiveOutcome, NonDestructiveReconcile, NoopTelemetrySink, PeerId,
    PeerReplicationState, PollBudget, PriorityAccumulator, PriorityCandidate, ReconcileKinematics,
    RecordApplyOutcome, RepeatLastInputPredictor, RollbackBackend, RollbackConfig, ScopedEntities,
    SequentialAuthHook, ServerRoom, ServerRoomConfig, ShadowTable, SnapshotInterpolationBuffer,
    StateBatchDecodeScratch, StateBatchSink, Timestamp, decode_compact_state_batch_datagram,
};
use reelback::wire::{
    BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, DyadicAxisConfig,
    FieldDesc, FieldKind, SchemaTable, ViewMask, q_abs_from_f64,
};
use reelback_baryx::{
    BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d, StepContext,
};

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static ALLOC_LOCK: Mutex<()> = Mutex::new(());

// SAFETY: Delegates directly to `std::alloc::System` while incrementing relaxed atomic counters.
// Never invokes allocating std facilities inside `alloc`/`dealloc`/`realloc`.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        // SAFETY: Preconditions forwarded verbatim from `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Preconditions forwarded verbatim from `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        // SAFETY: Preconditions forwarded verbatim from `GlobalAlloc::alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        }
        // SAFETY: Preconditions forwarded verbatim from `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[track_caller]
fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    let _guard = ALLOC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);
    let out = f();
    TRACKING.store(false, Ordering::SeqCst);
    let count = ALLOC_COUNT.load(Ordering::SeqCst);
    let bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    (out, count, bytes)
}

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static HOT_SCHEMA_FIELDS: [FieldDesc; 5] = [
    FieldDesc::new("px", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("py", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("pz", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(4),
    FieldDesc::new("ammo", FieldKind::BoundedU32 { min: 0, max: 255 }).with_view(ViewMask::OWNER),
];

fn pack_hot_words(pos: [i64; 3], hp: u32, ammo: u32) -> [u32; 8] {
    let p0 = pos[0] as u64;
    let p1 = pos[1] as u64;
    let p2 = pos[2] as u64;
    [
        p0 as u32,
        (p0 >> 32) as u32,
        p1 as u32,
        (p1 >> 32) as u32,
        p2 as u32,
        (p2 >> 32) as u32,
        hp,
        ammo,
    ]
}

fn check_wire_bitcodec_schema_and_fast_ack_zero_alloc() {
    let schema = ComponentSchema::new("HotTransform", 1, &HOT_SCHEMA_FIELDS).unwrap();
    let base_words = pack_hot_words(
        [
            q_abs_from_f64(10_250.5, POS_AXIS.frac_bits).unwrap(),
            q_abs_from_f64(42.25, POS_AXIS.frac_bits).unwrap(),
            q_abs_from_f64(-8_192.125, POS_AXIS.frac_bits).unwrap(),
        ],
        100,
        30,
    );
    let next_words = pack_hot_words(
        [
            q_abs_from_f64(10_250.6, POS_AXIS.frac_bits).unwrap(),
            q_abs_from_f64(42.25, POS_AXIS.frac_bits).unwrap(),
            q_abs_from_f64(-8_192.0, POS_AXIS.frac_bits).unwrap(),
        ],
        98,
        29,
    );

    let mut wire_buf = [0u8; 128];
    let mut ack_buf = [0u8; 64];
    let mut decoded_words = [0u32; 8];

    let (_, allocs, bytes) = measure_allocs(|| {
        for i in 0..256u32 {
            // 1. Raw BitWriter / BitReader
            let mut w = BitWriter::new(&mut wire_buf);
            w.write_bits(i, 12).unwrap();
            w.write_var_u32(i * 17, 10_000).unwrap();
            w.write_bits_u64(0x1234_5678_9ABC_DEF0, 64).unwrap();
            let raw_len = w.finish().unwrap();

            let mut r = BitReader::new(&wire_buf[..raw_len]);
            assert_eq!(r.read_bits(12).unwrap(), i);
            assert_eq!(r.read_var_u32(10_000).unwrap(), i * 17);
            assert_eq!(r.read_bits_u64(64).unwrap(), 0x1234_5678_9ABC_DEF0);
            r.finish().unwrap();

            // 2. Schema full + residual delta encode/decode
            let mut w_full = BitWriter::new(&mut wire_buf);
            schema
                .encode_full(
                    schema.validate_words(&base_words).unwrap(),
                    ViewMask::PUBLIC,
                    &mut w_full,
                    None,
                )
                .unwrap();
            let full_len = w_full.finish().unwrap();

            let mut r_full = BitReader::new(&wire_buf[..full_len]);
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            schema
                .decode_into(
                    None,
                    ViewMask::PUBLIC,
                    &mut r_full,
                    &mut budget,
                    &mut decoded_words,
                )
                .unwrap();
            r_full.finish().unwrap();

            let mut w_delta = BitWriter::new(&mut wire_buf);
            schema
                .encode_delta(
                    schema.validate_words(&base_words).unwrap(),
                    schema.validate_words(&next_words).unwrap(),
                    ViewMask::PUBLIC.union(ViewMask::OWNER),
                    ViewMask::PUBLIC,
                    &mut w_delta,
                    None,
                )
                .unwrap();
            let delta_len = w_delta.finish().unwrap();

            let mut r_delta = BitReader::new(&wire_buf[..delta_len]);
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            schema
                .decode_into(
                    Some((&base_words, u64::MAX)),
                    ViewMask::PUBLIC.union(ViewMask::OWNER),
                    &mut r_delta,
                    &mut budget,
                    &mut decoded_words,
                )
                .unwrap();
            r_delta.finish().unwrap();

            // 3. FastAckMessage encode/decode into caller buffer
            let ack = FastAckMessage::InputAck {
                membership_epoch: 1,
                contiguous_through: Some(BeforeFrame(u64::from(i) + 10)),
                selective_bitmap: 0x00FF_00AA_5500_0001,
            };
            let ack_len = ack.encode_into(&mut ack_buf).unwrap();
            let decoded_ack = FastAckMessage::decode(&ack_buf[..ack_len]).unwrap();
            assert_eq!(decoded_ack, ack);
        }
    });

    assert_eq!(
        allocs, 0,
        "wire hot path must perform 0 heap allocations (saw {allocs} allocs, {bytes} bytes)"
    );
}

fn check_shadow_table_warm_upsert_zero_alloc() {
    let schema = ComponentSchema::new("HotTransform", 1, &HOT_SCHEMA_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut table = SchemaTable::new();
    table.register(schema).unwrap();

    let mut shadow = ShadowTable::new();
    let entities: Vec<EntityKey> = (1..=64u64)
        .map(|id| EntityKey::new(NetworkEntityId::new(id).unwrap(), 0))
        .collect();

    // Warm up entries first (initial insert allocates arena & history rings).
    for (idx, &e) in entities.iter().enumerate() {
        let w = pack_hot_words([idx as i64 * 1024, 512, -(idx as i64) * 512], 100, 12);
        shadow
            .upsert(&table, e, comp_id, CompletedTick(0), &w, false)
            .unwrap();
    }

    let (_, allocs, bytes) = measure_allocs(|| {
        for tick in 1..=32u64 {
            for (idx, &e) in entities.iter().enumerate() {
                let w = pack_hot_words(
                    [
                        idx as i64 * 1024 + tick as i64 * 8,
                        512,
                        -(idx as i64) * 512 + tick as i64 * 4,
                    ],
                    100 - (tick as u32 % 5),
                    12,
                );
                shadow
                    .upsert(&table, e, comp_id, CompletedTick(tick), &w, false)
                    .unwrap();
            }
        }
    });

    assert_eq!(
        allocs, 0,
        "warm ShadowTable::upsert must perform 0 heap allocations (saw {allocs} allocs, {bytes} bytes)"
    );
}

struct ZeroAllocDriver;

impl BaryxSimDriver<Dim3d> for ZeroAllocDriver {
    type Input = i8;
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d>,
        _frame: BeforeFrame,
        dt: f32,
        _inputs: &[Self::Input],
        _ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), BaryxError> {
        step.world_mut().step(dt)?;
        Ok(())
    }
}

fn check_baryx3d_warm_cow_and_sleeping_reconcile_zero_alloc() {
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

    let mut host = BaryxHost3d::new(world, ZeroAllocDriver, 1.0 / 60.0);
    let mut keys = Vec::new();
    for i in 0..32u64 {
        let key = EntityKey::new(NetworkEntityId::new(10 + i).unwrap(), 0);
        let x = (i % 8) as f32 * 2.0 - 7.0;
        let z = (i / 8) as f32 * 2.0 - 3.0;
        let mut desc = BodyDesc3d::dynamic_at(Vec3::new(x, 0.5, z));
        desc.angular_damping = 0.2;
        let id = host.create_replicated_body(key, desc).unwrap();
        let shape = if i % 2 == 0 {
            Shape3d::Box(Box3d::try_new(Vec3::splat(0.45)).unwrap())
        } else {
            Shape3d::Sphere(Sphere3d::try_new(0.45).unwrap())
        };
        host.world_mut()
            .attach_shape(id, ShapeDesc3d::new(shape))
            .unwrap();
        keys.push(key);
    }
    host.reserve_capacity_parity(BaryxCapacityParity {
        bodies: 64,
        shapes: 128,
        pairs: 256,
        pages: 64,
    })
    .unwrap();

    // Settle all bodies into sleep first so sleeping reconcile can also be verified.
    for t in 0..600u64 {
        host.step(
            BeforeFrame(t),
            &[0],
            &mut reelback::core::StepContext::new(
                BeforeFrame(t),
                reelback::core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
        if keys.iter().all(|&k| {
            !host
                .world()
                .is_body_awake(host.body_id(k).unwrap())
                .unwrap()
        }) {
            break;
        }
    }
    let sleep_key = keys[0];
    let sleep_id = host.body_id(sleep_key).unwrap();
    assert!(
        !host.world().is_body_awake(sleep_id).unwrap(),
        "body 0 must be asleep after settling"
    );
    let tf = host.world().body_transform(sleep_id).unwrap();
    let target = ReconcileKinematics {
        position: [f64::from(tf.p.x), f64::from(tf.p.y), f64::from(tf.p.z)],
        rotation: [tf.q.x, tf.q.y, tf.q.z, tf.q.w],
        linear_velocity: [0.0; 3],
        angular_velocity: [0.0; 3],
        authoritative_sleeping: true,
    };

    // Warm up two snapshot ring slots once.
    let mut slot_a = None;
    let mut slot_b = None;
    host.capture(&mut slot_a).unwrap();
    host.capture(&mut slot_b).unwrap();
    host.restore(slot_a.as_ref().unwrap()).unwrap();

    let (_, allocs, bytes) = measure_allocs(|| {
        for _ in 0..64 {
            host.capture(&mut slot_a).unwrap();
            host.capture(&mut slot_b).unwrap();
            host.restore(slot_a.as_ref().unwrap()).unwrap();
            let outcome = host.reconcile_entity(sleep_key, &target).unwrap();
            assert_eq!(outcome, NonDestructiveOutcome::SkippedNoOp);
        }
    });

    assert_eq!(
        allocs, 0,
        "warm BaryxHost3d capture/restore/sleeping-reconcile must perform 0 heap allocations (saw {allocs} allocs, {bytes} bytes)"
    );

    // Also prove Baryx 0.7 zero-allocation Mode B soft reconcile and over-threshold rejection
    // (previously every soft reconcile captured a full world snapshot inside try_sync_transaction).
    let mut soft_target = target;
    soft_target.position[0] += 0.04;
    soft_target.authoritative_sleeping = false;
    // Wake body once outside the measured loop so the awake slab is warm.
    assert!(matches!(
        host.reconcile_entity(sleep_key, &soft_target).unwrap(),
        NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
    ));

    let mut reject_pos_target = soft_target;
    reject_pos_target.position[0] += 5.0;
    let big_q = baryx_3d::Quat::from_axis_angle(Vec3::Y, 1.0);
    let mut reject_rot_target = soft_target;
    reject_rot_target.rotation = [big_q.x, big_q.y, big_q.z, big_q.w];

    // Also warm a typed CharacterVirtual3d + CharacterSnapshot3d slot for zero-alloc rollback and
    // reconciliation verification.
    let mut character = baryx_character::CharacterVirtual3d::new(
        baryx_character::CharacterSettings3d::default(),
        Vec3::new(0.0, 2.0, 0.0),
    )
    .unwrap();
    let mut char_snap = baryx_character::CharacterSnapshot3d::default();
    character.capture_snapshot(&mut char_snap);
    character.restore_snapshot(&char_snap).unwrap();
    let char_soft_target = ReconcileKinematics {
        position: [0.03, 2.0, 0.0],
        rotation: [0.0, 0.0, 0.0, 1.0],
        linear_velocity: [0.1, 0.0, 0.0],
        angular_velocity: [0.0; 3],
        authoritative_sleeping: false,
    };
    let char_rot_reject_target = ReconcileKinematics {
        position: [0.03, 2.0, 0.0],
        rotation: [big_q.x, big_q.y, big_q.z, big_q.w],
        linear_velocity: [0.1, 0.0, 0.0],
        angular_velocity: [0.0; 3],
        authoritative_sleeping: false,
    };

    let (_, allocs_reconcile, bytes_reconcile) = measure_allocs(|| {
        for i in 0..64u64 {
            // 1a. Position pre-narrowing over-threshold rejection: 0 allocs!
            assert_eq!(
                host.reconcile_entity(sleep_key, &reject_pos_target)
                    .unwrap(),
                NonDestructiveOutcome::RequiresHardRollback
            );
            // 1b. Pure-rotation over-threshold rejection (exercises baryx-3d native ExceededThreshold): 0 allocs!
            assert_eq!(
                host.reconcile_entity(sleep_key, &reject_rot_target)
                    .unwrap(),
                NonDestructiveOutcome::RequiresHardRollback
            );
            // 2. Mutating soft reconcile preserving warm-start: 0 allocs (no whole-world tx)!
            let mut cur_target = soft_target;
            cur_target.position[0] += if i % 2 == 0 { 0.02 } else { 0.0 };
            assert!(matches!(
                host.reconcile_entity(sleep_key, &cur_target).unwrap(),
                NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
            ));
            // 3. Typed CharacterSnapshot3d capture/restore/digest + character soft & pure-rotation reject: 0 allocs!
            character.capture_snapshot(&mut char_snap);
            let _ = character.state_digest();
            assert!(matches!(
                host.reconcile_character(&mut character, &char_soft_target)
                    .unwrap(),
                NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
                    | NonDestructiveOutcome::SkippedNoOp
            ));
            assert_eq!(
                host.reconcile_character(&mut character, &char_rot_reject_target)
                    .unwrap(),
                NonDestructiveOutcome::RequiresHardRollback
            );
            character.restore_snapshot(&char_snap).unwrap();
        }
    });
    assert_eq!(
        allocs_reconcile, 0,
        "Baryx 0.7 rigid/character soft reconcile, native ExceededThreshold reject, and typed CharacterSnapshot3d capture/restore must perform 0 heap allocations (saw {allocs_reconcile} allocs, {bytes_reconcile} bytes)"
    );
}

fn check_spatial_grid_zero_alloc() {
    use reelback::core::DualRadiusInterest;
    use reelback::core::{SpatialGridConfig, SpatialGridInterest, SpatialPos};
    let mut grid = SpatialGridInterest::new(SpatialGridConfig {
        cell_size: 10,
        max_entities: 64,
        max_query_cells: 512,
    })
    .unwrap();
    let mut scope = ScopedEntities::new();
    let keys: Vec<_> = (1..=64)
        .map(|i| EntityKey::new(NetworkEntityId::new(i).unwrap(), 0))
        .collect();
    for &key in &keys {
        scope.on_enter_or_update(key, ViewMask::PUBLIC);
        grid.upsert_entity(key, SpatialPos::default()).unwrap();
    }
    let mut out = Vec::with_capacity(keys.len());
    let policy = DualRadiusInterest::new(400, 900);
    let (_, count, bytes) = measure_allocs(|| {
        for step in 0..128 {
            let center = SpatialPos::xz(-step * 31, step * 7);
            for (i, &key) in keys.iter().enumerate() {
                grid.upsert_entity(
                    key,
                    SpatialPos::xyz(center.x + i as i64 % 16, i as i64 % 8, center.z),
                )
                .unwrap();
            }
            assert!(grid.remove_entity(keys[0]));
            grid.upsert_entity(keys[0], center).unwrap();
            grid.upsert_entity(keys[0], center).unwrap();
            grid.query_hysteresis_into(center, &policy, &scope, &mut out)
                .unwrap();
            assert_eq!(out.len(), 64);
            grid.query_radius_into(center, 20, &mut out).unwrap();
            assert_eq!(out.len(), 64);
        }
    });
    assert_eq!((count, bytes), (0, 0));
}

fn check_iris_fanout_warm_zero_alloc() {
    let schema = ComponentSchema::new("HotTransform", 1, &HOT_SCHEMA_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut table = SchemaTable::new();
    table.register(schema).unwrap();

    let mut shadow = ShadowTable::new();
    let entities: Vec<EntityKey> = (1..=64u64)
        .map(|id| EntityKey::new(NetworkEntityId::new(id).unwrap(), 0))
        .collect();
    for (idx, &e) in entities.iter().enumerate() {
        let w = pack_hot_words([idx as i64 * 1024, 512, -(idx as i64) * 512], 100, 12);
        shadow
            .upsert(&table, e, comp_id, CompletedTick(0), &w, false)
            .unwrap();
    }

    let mut peer = PeerReplicationState::new(PeerId(1));
    peer.reserve_batch_ring_capacity(64);
    let mut scratch_buf = [0u8; 128];
    let mut batch_metas = Vec::with_capacity(64);

    // Initial Full sync + StateAck to warm all 64 peer baselines.
    for &e in &entities {
        let mut w = BitWriter::new(&mut scratch_buf);
        let (_, meta) = peer
            .encode_component_for_peer(&shadow, &table, e, comp_id, ViewMask::PUBLIC, &mut w)
            .unwrap();
        let _ = w.finish().unwrap();
        batch_metas.push(meta);
    }
    let bid = peer.record_sent_batch_slice(&batch_metas).unwrap();
    assert_eq!(peer.on_state_ack(bid, u64::MAX), 64);

    // Steady-state Iris fanout loop (upsert + needs_send + encode_component_for_peer + record_sent_batch_slice + on_state_ack)
    // MUST perform strictly 0 heap allocations!
    let (_, allocs, bytes) = measure_allocs(|| {
        for tick in 1..=32u64 {
            for idx in 0..8usize {
                let target = (idx * 7 + tick as usize) % entities.len();
                let w = pack_hot_words(
                    [
                        target as i64 * 1024 + tick as i64 * 8,
                        512,
                        -(target as i64) * 512 + tick as i64 * 4,
                    ],
                    100 - (tick as u32 % 5),
                    12,
                );
                shadow
                    .upsert(
                        &table,
                        entities[target],
                        comp_id,
                        CompletedTick(tick),
                        &w,
                        false,
                    )
                    .unwrap();
            }
            batch_metas.clear();
            for &e in &entities {
                let mut w = BitWriter::new(&mut scratch_buf);
                if peer.needs_send(&shadow, e, comp_id, ViewMask::PUBLIC) {
                    let (_, meta) = peer
                        .encode_component_for_peer(
                            &shadow,
                            &table,
                            e,
                            comp_id,
                            ViewMask::PUBLIC,
                            &mut w,
                        )
                        .unwrap();
                    let _ = w.finish().unwrap();
                    batch_metas.push(meta);
                }
            }
            assert_eq!(batch_metas.len(), 8);
            let mask = (1u64 << batch_metas.len()) - 1;
            let bid = peer.record_sent_batch_slice(&batch_metas).unwrap();
            assert_eq!(peer.on_state_ack(bid, mask), 8);
        }
    });

    assert_eq!(
        allocs, 0,
        "warm Iris fanout pipeline must perform 0 heap allocations (saw {allocs} allocs, {bytes} bytes)"
    );
}

struct WarmZeroAllocDecodeSink {
    /// Stores `(rev, words)` in a pre-allocated ring per entity so `base_rev` lookup is authentic
    /// AND strictly zero-allocation.
    baselines: BTreeMap<(EntityKey, reelback::wire::ComponentId), (u64, Vec<u32>)>,
    applied_count: usize,
}

impl StateBatchSink for WarmZeroAllocDecodeSink {
    fn load_baseline(
        &mut self,
        entity: EntityKey,
        component: reelback::wire::ComponentId,
        base_rev: u64,
        out_words: &mut Vec<u32>,
    ) -> bool {
        if let Some((rev, words)) = self.baselines.get(&(entity, component))
            && *rev == base_rev
        {
            out_words.clear();
            out_words.extend_from_slice(words);
            true
        } else {
            false
        }
    }

    fn on_record(&mut self, record: reelback::core::DecodedRecord<'_>) -> RecordApplyOutcome {
        let reelback::core::DecodedRecord {
            entity,
            component,
            record_rev,
            action,
            decoded_words,
            ..
        } = record;
        if let DecodedRecordAction::Applied(_) = action
            && let Some((rev, slot)) = self.baselines.get_mut(&(entity, component))
        {
            *rev = record_rev;
            slot.clear();
            slot.extend_from_slice(decoded_words);
            self.applied_count += 1;
            RecordApplyOutcome::Applied
        } else {
            RecordApplyOutcome::Rejected
        }
    }
}

fn check_m4_priority_packer_decode_and_interp_zero_alloc() {
    let schema = ComponentSchema::new("HotTransform", 1, &HOT_SCHEMA_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut table = SchemaTable::new();
    table.register(schema).unwrap();

    let mut shadow = ShadowTable::new();
    let entities: Vec<EntityKey> = (1..=32u64)
        .map(|id| EntityKey::new(NetworkEntityId::new(id).unwrap(), 0))
        .collect();
    let visible: Vec<(EntityKey, ViewMask)> =
        entities.iter().map(|&e| (e, ViewMask::PUBLIC)).collect();
    let candidates: Vec<PriorityCandidate> = entities
        .iter()
        .enumerate()
        .map(|(i, &e)| PriorityCandidate {
            entity: e,
            component: comp_id,
            view: ViewMask::PUBLIC,
            base_relevance: 500 + (i as u32) * 10,
            spawn_gen: (i as u64) + 1,
        })
        .collect();

    let mut scoped = ScopedEntities::new();
    scoped.reserve_scratch(32);
    scoped.sync_visible(&visible);

    let mut peer = PeerReplicationState::new(PeerId(1));
    peer.reserve_batch_ring_capacity(64);
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    packer.reserve_candidates(32);
    let mut decode_scratch = StateBatchDecodeScratch::with_capacity(8);
    let mut sink = WarmZeroAllocDecodeSink {
        baselines: BTreeMap::new(),
        applied_count: 0,
    };
    let mut interp = SnapshotInterpolationBuffer::new(InterpConfig::default());
    let mut datagram = [0u8; 2560];

    // Warm all shadow entries, baselines, priority entries, and interpolation tracks once.
    for (idx, &e) in entities.iter().enumerate() {
        let w = pack_hot_words([idx as i64 * 1024, 512, 0], 100, 10);
        let rev = shadow
            .upsert(&table, e, comp_id, CompletedTick(0), &w, false)
            .unwrap();
        sink.baselines.insert((e, comp_id), (rev, w.to_vec()));
        priority.warm_entity(e, comp_id);
        interp.push_sample(
            e,
            InterpTransformSample {
                tick: CompletedTick(0),
                position_f64: [idx as f64, 0.5, 0.0],
                ..Default::default()
            },
        );
    }
    let warm_summary = packer
        .prepare(
            reelback::core::PackRequest {
                shadow: &shadow,
                schemas: &table,
                peer: &peer,
                priority: &priority,
                candidates: &candidates,
                scoped: None,
                tick: CompletedTick(0),
                mtu: 2560,
                pack_budget_bytes: 2560,
                policy: &|_, _| reelback::core::SendPolicy::default(),
            },
            &mut datagram,
        )
        .and_then(|summary| {
            packer.commit(&mut peer, &mut priority)?;
            Ok(summary)
        })
        .unwrap();
    assert_eq!(warm_summary.record_count, 32);
    assert_eq!(peer.on_state_ack(warm_summary.batch_id, u64::MAX), 32);

    // Steady-state M4 loop: sync_visible + upsert + PriorityAccumulator + MtuStateDatagramPacker
    // + decode_compact_state_batch_datagram + on_state_ack + SnapshotInterpolationBuffer MUST perform 0 allocs!
    let (_, allocs, bytes) = measure_allocs(|| {
        for tick in 1..=24u64 {
            scoped.sync_visible(&visible);
            for idx in 0..8usize {
                let target = (idx * 3 + tick as usize) % entities.len();
                let w = pack_hot_words(
                    [target as i64 * 1024 + tick as i64 * 8, 512, 0],
                    100 - (tick as u32 % 4),
                    10,
                );
                shadow
                    .upsert(
                        &table,
                        entities[target],
                        comp_id,
                        CompletedTick(tick),
                        &w,
                        false,
                    )
                    .unwrap();
            }
            let summary = packer
                .prepare(
                    reelback::core::PackRequest {
                        shadow: &shadow,
                        schemas: &table,
                        peer: &peer,
                        priority: &priority,
                        candidates: &candidates,
                        scoped: None,
                        tick: CompletedTick(tick),
                        mtu: 180,
                        pack_budget_bytes: 180,
                        policy: &|_, _| reelback::core::SendPolicy::default(),
                    }, // tight MTU: forces continuous deferred_count > 0 every tick!
                    &mut datagram,
                )
                .and_then(|summary| {
                    packer.commit(&mut peer, &mut priority)?;
                    Ok(summary)
                })
                .unwrap();
            assert!(summary.record_count > 0 && summary.deferred_count > 0);
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            sink.applied_count = 0;
            let (hdr, mask) = decode_compact_state_batch_datagram(
                &table,
                &datagram[..summary.bytes_written],
                &mut budget,
                &mut decode_scratch,
                |_| None,
                &mut sink,
            )
            .unwrap();
            assert_eq!(sink.applied_count, summary.record_count);
            assert_eq!(peer.on_state_ack(hdr.batch_id, mask), summary.record_count);

            for (idx, &e) in entities.iter().enumerate() {
                assert!(interp.push_sample(
                    e,
                    InterpTransformSample {
                        tick: CompletedTick(tick),
                        position_f64: [idx as f64 + tick as f64 * 0.1, 0.5, 0.0],
                        ..Default::default()
                    }
                ));
                let _ = interp
                    .sample(
                        e,
                        reelback::core::RenderTime {
                            whole: reelback::core::CompletedTick(tick + 1),
                            fraction: 0.5,
                        },
                        1.0 / 60.0,
                    )
                    .unwrap();
            }
        }
    });

    assert_eq!(
        allocs, 0,
        "warm M4 priority/MTU/decode/interp hot paths must perform 0 heap allocations (saw {allocs} allocs, {bytes} bytes)"
    );
}

fn check_rollback_session_warm_advance_and_reconcile_alloc_budget() {
    #[derive(Clone, Copy)]
    struct ScalarBackend {
        frame: BeforeFrame,
        acc: i64,
    }
    impl RollbackBackend for ScalarBackend {
        type Effect = ();
        type Snapshot = (BeforeFrame, i64);
        type Input = i32;
        type Error = ();

        fn tick(&self) -> Result<BeforeFrame, Self::Error> {
            Ok(self.frame)
        }
        fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
            *slot = Some((self.frame, self.acc));
            Ok(())
        }
        fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
            self.frame = snapshot.0;
            self.acc = snapshot.1;
            Ok(())
        }
        fn step(
            &mut self,
            frame: BeforeFrame,
            inputs: &[Self::Input],
            _: &mut reelback::core::StepContext<'_, ()>,
        ) -> Result<(), Self::Error> {
            self.frame = BeforeFrame(frame.get() + 1);
            for &x in inputs {
                self.acc = self.acc.wrapping_add(i64::from(x));
            }
            Ok(())
        }
        fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
            let mut out = [0u8; 32];
            out[..8].copy_from_slice(&self.acc.to_le_bytes());
            Ok(out)
        }
    }

    let cfg = RollbackConfig {
        player_count: 2,
        local_player: 0,
        max_prediction: 8,
        max_input_delay: 2,
        initial_input_delay: 0,
        snapshot_capacity: 12,
        input_capacity: 24,
        settled_log_capacity: 128,
        digest_interval: ::core::num::NonZeroU32::new(1),
        desync_policy: DesyncPolicy::DetectAndReport,
    };
    let mut host = ScalarBackend {
        frame: BeforeFrame(0),
        acc: 0,
    };
    let mut sess: DeterministicSession<(BeforeFrame, i64), i32> =
        DeterministicSession::new(cfg, 0).unwrap();
    sess.initialize(&mut host, 0xA110_C001).unwrap();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    // Warm up session scratch buffers (reconcile + advance + settled log).
    for t in 0..16u64 {
        sess.submit_local_input(1).unwrap();
        if t >= 3 {
            let _ =
                sess.receive_remote_input(1, BeforeFrame(t - 3), if t % 2 == 0 { 5 } else { -3 });
        }
        sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
    }

    let (_, allocs, bytes) = measure_allocs(|| {
        for t in 16..40u64 {
            sess.submit_local_input((t & 7) as i32).unwrap();
            let _ =
                sess.receive_remote_input(1, BeforeFrame(t - 3), if t % 2 == 0 { 7 } else { -2 });
            sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
        }
    });
    assert_eq!(
        (allocs, bytes),
        (0, 0),
        "warm rollback and advance must reuse all buffers"
    );
}

fn check_room_warm_empty_poll_and_tick_alloc_budget(
    egress_budget: Option<reelback::core::EgressBudgetConfig>,
) {
    let schema = ComponentSchema::new("HotTransform", 1, &HOT_SCHEMA_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(
        schemas.clone(),
        ServerRoomConfig {
            egress_budget,
            ..Default::default()
        },
    );
    server.mount_driver(mem);
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );
    let (mut s_evs, mut c_evs) = (Vec::with_capacity(16), Vec::with_capacity(16));
    let mut noop = NoopTelemetrySink;

    let t0 = Timestamp::from_millis(10);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    let _ = server.poll(
        Timestamp::from_millis(16),
        PollBudget::default(),
        &mut s_evs,
    );
    let _ = client.poll(
        Timestamp::from_millis(16),
        PollBudget::default(),
        &mut c_evs,
    );

    let e1 = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    let w = pack_hot_words([1024, 512, 0], 100, 10);
    server
        .upsert_component(e1, comp_id, CompletedTick(1), &w, false)
        .unwrap();
    server.entity_meta().set_entity_min_send_interval(e1, 64);
    // Warm spawn + ACK + clean baseline.
    for tick in 1..=4u64 {
        let now = Timestamp::from_millis(16 + tick * 16);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, cands| {
                    vis.push((e1, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e1,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap();
        c_evs.clear();
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
    }
    let _ = server.poll(
        Timestamp::from_millis(100),
        PollBudget::default(),
        &mut s_evs,
    );

    if egress_budget.is_some() {
        assert_eq!(server.egress_status().active_peer_budget_bytes, 4166);
        assert!(server.egress_status().estimated_room_egress_bps > 0);
    }
    // Warm clean Room poll + unchanged broadcast_tick MUST perform strictly 0 heap allocations!
    let (_, allocs, bytes) = measure_allocs(|| {
        for tick in 5..=20u64 {
            let now = Timestamp::from_millis(100 + tick * 16);
            s_evs.clear();
            c_evs.clear();
            let _ = server.poll(now, PollBudget::default(), &mut s_evs);
            let sent = server
                .broadcast_tick(
                    CompletedTick(tick),
                    now,
                    |_, _, vis, cands| {
                        vis.push((e1, ViewMask::PUBLIC));
                        cands.push(PriorityCandidate {
                            entity: e1,
                            component: comp_id,
                            view: ViewMask::PUBLIC,
                            base_relevance: 1000,
                            spawn_gen: 0,
                        });
                    },
                    &mut noop,
                )
                .unwrap();
            assert_eq!(sent, 0);
            let _ = client.poll(now, PollBudget::default(), &mut c_evs);
        }
        // Keep moving while the last accepted baseline is inside the send interval.
        for tick in 21..=28u64 {
            let w = pack_hot_words([1024 + tick as i64, 512, 0], 100, 10);
            server
                .upsert_component(e1, comp_id, CompletedTick(tick), &w, false)
                .unwrap();
            let sent = server
                .broadcast_tick(
                    CompletedTick(tick),
                    Timestamp::from_millis(100 + tick * 16),
                    |_, _, vis, cands| {
                        vis.push((e1, ViewMask::PUBLIC));
                        cands.push(PriorityCandidate {
                            entity: e1,
                            component: comp_id,
                            view: ViewMask::PUBLIC,
                            base_relevance: 1000,
                            spawn_gen: 0,
                        });
                    },
                    &mut noop,
                )
                .unwrap();
            assert_eq!(sent, 0);
        }
    });
    assert_eq!(
        allocs, 0,
        "warm idle ServerRoom/ClientRoom poll + clean broadcast_tick must perform 0 allocs (saw {allocs} allocs, {bytes} bytes)"
    );
}

/// Single test entry so `#[global_allocator]` counting has zero concurrent `libtest` thread noise
/// under both `cargo nextest` and single-process `cargo test --test alloc_budget`.
#[test]
fn all_hot_paths_are_zero_allocation() {
    check_borrowed_history_and_replay();
    check_wire_bitcodec_schema_and_fast_ack_zero_alloc();
    check_shadow_table_warm_upsert_zero_alloc();
    check_spatial_grid_zero_alloc();
    check_iris_fanout_warm_zero_alloc();
    check_m4_priority_packer_decode_and_interp_zero_alloc();
    check_baryx3d_warm_cow_and_sleeping_reconcile_zero_alloc();
    check_rollback_session_warm_advance_and_reconcile_alloc_budget();
    check_confirmed_effect_drain();
    check_room_warm_empty_poll_and_tick_alloc_budget(None);
    check_room_warm_empty_poll_and_tick_alloc_budget(Some(
        reelback::core::EgressBudgetConfig::cloud_wan(2_000_000),
    ));
}

fn check_borrowed_history_and_replay() {
    use reelback::core::{
        InputBundleLimits, PeerInputAckState, ReplayPlayer, ReplayRecorder, TransportDriver,
        pack_adaptive_input_bundle_into,
    };
    let mut recorder = ReplayRecorder::new(42, 60, [1; 32], 8192).unwrap();
    recorder.record_keyframe(0, [2; 4096]).unwrap();
    recorder.record_input(1, 0, [3; 128]).unwrap();
    let (bytes, count, _) = measure_allocs(|| recorder.into_bytes().unwrap());
    assert_eq!(count, 0);
    let boxed = bytes.into_boxed_slice();
    let data = boxed.as_ptr_range();
    let player = ReplayPlayer::from_boxed_bytes(boxed, 8192).unwrap();
    let (_, count, _) = measure_allocs(|| {
        let (_, _, key) = player.seek_keyframe_at_or_before(1).unwrap();
        assert!(data.contains(&key.as_ptr()));
        assert_eq!(player.records_in_tick_range(0, 1).count(), 2);
        assert_eq!(player.record_ref(1).unwrap().tick(), 1);
    });
    assert_eq!(count, 0);
    let mut driver = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let client = driver.connect_local_client(vec![]);
    let _ = driver.poll(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());
    let caps = driver.capabilities(client.session_id()).unwrap();
    // A non-Clone input makes accidental per-peer cloning a compile-time error.
    struct Input(u32);
    let history: BTreeMap<_, _> = (0..16).map(|i| (BeforeFrame(i), Input(i as u32))).collect();
    let mut scratch = Vec::with_capacity(4);
    let (_, count, _) = measure_allocs(|| {
        pack_adaptive_input_bundle_into(
            &history,
            BeforeFrame::ZERO,
            &PeerInputAckState::default(),
            &caps,
            InputBundleLimits {
                desired_redundancy: 4,
                max_payload_bytes: 1200,
                header_bytes: 3,
            },
            |_| 14,
            &mut scratch,
        );
        assert_eq!(scratch.len(), 4);
        assert_eq!(history[scratch.last().unwrap()].0, 15);
    });
    assert_eq!(count, 0);
}

fn check_confirmed_effect_drain() {
    let mut effects = reelback::core::ConfirmedEffectQueue::new();
    let source = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    for ordinal in 0..128 {
        effects.emit_live(
            reelback::core::EffectId {
                frame: BeforeFrame(2),
                source,
                ordinal,
            },
            ordinal,
        );
    }
    let (_, count, bytes) = measure_allocs(|| {
        assert_eq!(effects.drain_confirmed(CompletedTick(1)).count(), 0);
        assert_eq!(effects.drain_confirmed(CompletedTick(2)).take(4).count(), 4);
        assert_eq!(effects.drain_confirmed(CompletedTick(2)).count(), 124);
    });
    assert_eq!((count, bytes), (0, 0));
}
