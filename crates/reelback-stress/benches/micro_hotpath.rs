//! Micro-benchmark suite for Reelback hot paths (`cargo bench -p reelback-stress --bench micro_hotpath`).

#![forbid(unsafe_code)]

use baryx_3d::{BodyDesc3d, Box3d, HalfSpace3d, Shape3d, ShapeDesc3d, Sphere3d, Vec3, World3d};
use reelback_baryx::{
    BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d, LagCompRing3d,
    LagCompVolume3d, StepContext,
};
use reelback_core::{
    BeforeFrame, CompletedTick, DualRadiusInterest, EntityKey, FastAckMessage, LagCompBackend,
    LagCompQuery, LagCompRay, NetworkEntityId, PeerId, PortableCheckpoint, RollbackBackend,
    ShadowTable, Timestamp,
};
use reelback_relay::{KinematicSample, RelayAuthorityTable, RelayConfig};
use reelback_stress::{BenchRunner, BenchSpec};
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, DyadicAxisConfig,
    FieldDesc, FieldKind, SchemaTable, ViewMask, q_abs_from_f64,
};

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static TRANSFORM_FIELDS: [FieldDesc; 6] = [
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
    FieldDesc::new("flags", FieldKind::BoundedU32 { min: 0, max: 255 }).with_view(ViewMask::OWNER),
];

fn pack_transform_words(pos_m: [f64; 3], vx_i16: i16, hp: u32, flags: u32) -> [u32; 9] {
    let qx = q_abs_from_f64(pos_m[0], POS_AXIS.frac_bits).unwrap() as u64;
    let qy = q_abs_from_f64(pos_m[1], POS_AXIS.frac_bits).unwrap() as u64;
    let qz = q_abs_from_f64(pos_m[2], POS_AXIS.frac_bits).unwrap() as u64;
    [
        qx as u32,
        (qx >> 32) as u32,
        qy as u32,
        (qy >> 32) as u32,
        qz as u32,
        (qz >> 32) as u32,
        u32::from(vx_i16 as u16),
        hp & 0x3FF,
        flags & 0xFF,
    ]
}

struct BenchPhysicsDriver;

impl BaryxSimDriver<Dim3d> for BenchPhysicsDriver {
    type Input = ();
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

fn build_physics_host(body_count: usize) -> BaryxHost3d<BenchPhysicsDriver> {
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

    let mut host = BaryxHost3d::new(world, BenchPhysicsDriver, 1.0 / 60.0);
    for i in 0..body_count {
        let key = EntityKey::new(NetworkEntityId::new((i + 1) as u64).unwrap(), 0);
        let x = ((i % 16) as f32 - 8.0) * 1.5;
        let z = ((i / 16) as f32) * 1.5;
        let id = host
            .create_replicated_body(key, BodyDesc3d::dynamic_at(Vec3::new(x, 0.6, z)))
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
        bodies: body_count + 32,
        shapes: body_count + 64,
        pairs: body_count * 4 + 64,
        pages: 64,
    })
    .unwrap();
    for t in 0..10u64 {
        host.step(
            BeforeFrame(t),
            &[],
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

fn main() {
    let mut runner = BenchRunner::new("micro_hotpath");

    // 1. Raw BitWriter / BitReader 1 KiB roundtrip throughput.
    {
        let mut buf = [0u8; 1024];
        runner.bench(
            BenchSpec {
                name: "wire_bitcodec_roundtrip_1kb",
                warmup_batches: 5,
                samples: 40,
                batch_iters: 256,
                bytes_per_op: 1024,
            },
            "1 KiB mixed bits+varu32 encode+decode",
            || {
                let mut w = BitWriter::new(&mut buf);
                for i in 0..64u32 {
                    w.write_bits(i * 13, 12).unwrap();
                    w.write_var_u32(i * 97, 65_535).unwrap();
                    w.write_bits_u64(0xDEAD_BEEF_CAFE_0000 ^ u64::from(i), 64)
                        .unwrap();
                }
                let len = w.finish().unwrap();
                let mut r = BitReader::new(&buf[..len]);
                let mut acc = 0u64;
                for _ in 0..64 {
                    acc ^= u64::from(r.read_bits(12).unwrap());
                    acc ^= u64::from(r.read_var_u32(65_535).unwrap());
                    acc ^= r.read_bits_u64(64).unwrap();
                }
                r.finish().unwrap();
                acc
            },
        );
    }

    // 2. Schema full vs residual encode+decode (100 km dyadic transform + unit vel + hp).
    {
        let schema = ComponentSchema::new("TransformFull6", 1, &TRANSFORM_FIELDS).unwrap();
        let base = pack_transform_words([48_120.25, 12.5, -39_400.75], 1200, 950, 7);
        let next = pack_transform_words([48_120.38, 12.5, -39_400.62], 1215, 948, 7);
        let mut buf = [0u8; 128];
        let mut out = [0u32; 9];

        let mut wf = BitWriter::new(&mut buf);
        schema
            .encode_full(
                schema.validate_words(&base).unwrap(),
                ViewMask::PUBLIC,
                &mut wf,
                None,
            )
            .unwrap();
        let full_bits = wf.bits_written();
        let _ = wf.finish().unwrap();

        let mut wr = BitWriter::new(&mut buf);
        schema
            .encode_delta(
                schema.validate_words(&base).unwrap(),
                schema.validate_words(&next).unwrap(),
                ViewMask::PUBLIC,
                ViewMask::PUBLIC,
                &mut wr,
                None,
            )
            .unwrap();
        let res_bits = wr.bits_written();
        let _ = wr.finish().unwrap();
        let ratio = full_bits as f64 / res_bits.max(1) as f64;

        runner.bench(
            BenchSpec {
                name: "wire_schema_full_roundtrip",
                warmup_batches: 5,
                samples: 40,
                batch_iters: 2000,
                bytes_per_op: full_bits.div_ceil(8),
            },
            format!("{full_bits} bits/entity (full)"),
            || {
                let mut w = BitWriter::new(&mut buf);
                schema
                    .encode_full(
                        schema.validate_words(&base).unwrap(),
                        ViewMask::PUBLIC,
                        &mut w,
                        None,
                    )
                    .unwrap();
                let len = w.finish().unwrap();
                let mut r = BitReader::new(&buf[..len]);
                let mut budget = BudgetTracker::new(DecodeBudget::default());
                schema
                    .decode_into(None, ViewMask::PUBLIC, &mut r, &mut budget, &mut out)
                    .unwrap();
                r.finish().unwrap();
                out[0]
            },
        );

        runner.bench(
            BenchSpec {
                name: "wire_schema_residual_100km_roundtrip",
                warmup_batches: 5,
                samples: 40,
                batch_iters: 2000,
                bytes_per_op: res_bits.div_ceil(8),
            },
            format!("{res_bits} bits/entity ({ratio:.2}x compression vs full)"),
            || {
                let mut w = BitWriter::new(&mut buf);
                schema
                    .encode_delta(
                        schema.validate_words(&base).unwrap(),
                        schema.validate_words(&next).unwrap(),
                        ViewMask::PUBLIC,
                        ViewMask::PUBLIC,
                        &mut w,
                        None,
                    )
                    .unwrap();
                let len = w.finish().unwrap();
                let mut r = BitReader::new(&buf[..len]);
                let mut budget = BudgetTracker::new(DecodeBudget::default());
                schema
                    .decode_into(
                        Some((&base, u64::MAX)),
                        ViewMask::PUBLIC,
                        &mut r,
                        &mut budget,
                        &mut out,
                    )
                    .unwrap();
                r.finish().unwrap();
                out[0]
            },
        );
    }

    // 3. FastAckMessage allocation-free encode_into + decode.
    {
        let ack = FastAckMessage::InputAck {
            membership_epoch: 3,
            contiguous_through: Some(BeforeFrame(12_345)),
            selective_bitmap: 0x00FF_00AA_1234_5678,
        };
        let mut buf = [0u8; 32];
        runner.bench(
            BenchSpec {
                name: "wire_fast_ack_encode_decode",
                warmup_batches: 5,
                samples: 40,
                batch_iters: 5000,
                bytes_per_op: 24,
            },
            "zero-alloc encode_into + decode",
            || {
                let len = ack.encode_into(&mut buf).unwrap();
                FastAckMessage::decode(&buf[..len]).unwrap()
            },
        );
    }

    // 4. Warm ShadowTable::upsert (64 entities batch, zero-alloc).
    {
        let schema = ComponentSchema::new("TransformFull6", 1, &TRANSFORM_FIELDS).unwrap();
        let comp_id = schema.id();
        let mut schemas = SchemaTable::new();
        schemas.register(schema).unwrap();
        let mut shadow = ShadowTable::new();
        let entities: Vec<EntityKey> = (1..=64u64)
            .map(|i| EntityKey::new(NetworkEntityId::new(i).unwrap(), 0))
            .collect();
        for (i, &e) in entities.iter().enumerate() {
            let w = pack_transform_words([i as f64 * 2.0, 1.0, 0.0], 100, 500, 1);
            shadow
                .upsert(&schemas, e, comp_id, CompletedTick(0), &w, false)
                .unwrap();
        }
        let mut tick = 1u64;
        runner.bench(
            BenchSpec {
                name: "core_shadow_table_upsert_64e_warm",
                warmup_batches: 5,
                samples: 40,
                batch_iters: 200,
                bytes_per_op: 64 * 36,
            },
            "64 warm entities/batch (zero-alloc)",
            || {
                tick += 1;
                let mut last = 0u64;
                for (i, &e) in entities.iter().enumerate() {
                    let w = pack_transform_words(
                        [i as f64 * 2.0 + (tick as f64) * 0.05, 1.0, 0.0],
                        100,
                        500,
                        1,
                    );
                    last = shadow
                        .upsert(&schemas, e, comp_id, CompletedTick(tick), &w, false)
                        .unwrap();
                }
                last
            },
        );
    }

    // 5. DualRadiusInterest AOI evaluation (1,000 entities).
    {
        let aoi = DualRadiusInterest::new(100 * 100, 130 * 100);
        let entities: Vec<EntityKey> = (1..=1000u64)
            .map(|i| EntityKey::new(NetworkEntityId::new(i).unwrap(), 0))
            .collect();
        let dists: Vec<u64> = (0..1000u64).map(|i| (i % 200) * (i % 200)).collect();
        runner.bench(
            BenchSpec {
                name: "core_dual_radius_aoi_eval_1000e",
                warmup_batches: 5,
                samples: 40,
                batch_iters: 500,
                bytes_per_op: 0,
            },
            "1,000 entity hysteresis checks/op",
            || {
                let mut vis = 0usize;
                for (i, &_e) in entities.iter().enumerate() {
                    if !matches!(
                        aoi.evaluate_distance(dists[i], i % 2 == 0),
                        reelback_core::InterestDecision::Exit
                    ) {
                        vis += 1;
                    }
                }
                vis
            },
        );
    }

    // 6. 100 km Swept LagComp Bvh4Tree3d raycast (256 hitboxes + occluders).
    {
        let mut ring = LagCompRing3d::new(16).with_tick_rate_hz(60);
        let base_x = 95_000.0;
        for t in 1..=16u64 {
            let mut vols = Vec::with_capacity(256);
            for i in 0..256u64 {
                let gx = base_x + (i % 16) as f64 * 3.0 + (t as f64) * 0.1;
                let gz = 5.0 + (i / 16) as f64 * 3.0;
                vols.push(LagCompVolume3d {
                    entity: EntityKey::new(NetworkEntityId::new(1 + i).unwrap(), 0),
                    owner: None,
                    volume_id: 0,
                    center_f64: [gx, 1.5, gz],
                    half_extents: [0.45, 0.9, 0.45],
                    is_occluder: i % 16 == 0,
                });
            }
            ring.try_push_frame(CompletedTick(t), vols).unwrap();
        }
        let query = LagCompQuery {
            shooter: PeerId(1),
            target_tick: CompletedTick(12),
            alpha_permille: 500,
            claimed_rewind_ms: 60,
            verified_rtt_ms: 80,
            max_rewind_ms: 200,
            ray: LagCompRay {
                origin_f64: [base_x + 15.0 + 1.25, 1.5, 0.0],
                dir_f64: [0.0, 0.0, 1.0],
                max_distance: 80.0,
            },
        };
        // Warm cached interval BVH.
        let _ = ring.query_swept_ray(&query);
        runner.bench(
            BenchSpec {
                name: "baryx3d_lag_comp_100km_raycast_256vols",
                warmup_batches: 5,
                samples: 40,
                batch_iters: 1000,
                bytes_per_op: 0,
            },
            "256 swept volumes @ 95 km (cached BVH)",
            || ring.query_swept_ray(&query).is_some(),
        );
    }

    // 7. Baryx 3D CoW snapshot capture + restore (64 and 256 bodies, warm zero-alloc).
    for body_count in [64usize, 256usize] {
        let mut host = build_physics_host(body_count);
        let mut slot = None;
        host.capture(&mut slot).unwrap();
        let case_name = format!("baryx3d_cow_capture_restore_{body_count}b");
        runner.bench(
            BenchSpec {
                name: &case_name,
                warmup_batches: 5,
                samples: 30,
                batch_iters: 50,
                bytes_per_op: 0,
            },
            format!("{body_count} bodies warm CoW capture+restore"),
            || {
                host.capture(&mut slot).unwrap();
                host.restore(slot.as_ref().unwrap()).unwrap();
            },
        );
    }

    // 8. BARYXWLD v1 PortableCheckpoint encode + decode (64 bodies).
    {
        let mut host = build_physics_host(64);
        let mut blob = Vec::new();
        let _ = host.encode_checkpoint(&mut blob).unwrap();
        let sz = blob.len();
        runner.bench(
            BenchSpec {
                name: "baryx3d_checkpoint_baryxwld_v1_64b",
                warmup_batches: 3,
                samples: 20,
                batch_iters: 5,
                bytes_per_op: sz,
            },
            format!("64 bodies encode+decode ({sz} B)"),
            || {
                blob.clear();
                let _ = host.encode_checkpoint(&mut blob).unwrap();
                host.decode_checkpoint(&blob).unwrap()
            },
        );
    }

    // 9. Mode C RelayAuthorityTable validation (64 entities × 1 tick).
    {
        let mut table = RelayAuthorityTable::new(RelayConfig::default(), PeerId(1)).unwrap();
        let mut entities = Vec::with_capacity(64);
        let t0 = Timestamp::from_micros(1_000_000);
        for i in 1..=64u64 {
            let e = EntityKey::new(NetworkEntityId::new(i).unwrap(), 0);
            table
                .register_entity(
                    e,
                    PeerId(1),
                    BeforeFrame::ZERO,
                    Some([i as f32, 0.0, 0.0]),
                    t0,
                )
                .unwrap();
            entities.push(e);
        }
        let mut step = 1u64;
        runner.bench(
            BenchSpec {
                name: "relay_mode_c_validate_64_entities",
                warmup_batches: 5,
                samples: 40,
                batch_iters: 500,
                bytes_per_op: 0,
            },
            "64 kinematic envelope checks/tick",
            || {
                step += 1;
                let now = Timestamp::from_micros(1_000_000 + step * 16_667);
                let mut accepted = 0usize;
                for (i, &e) in entities.iter().enumerate() {
                    let sample = KinematicSample {
                        position_m: [i as f32 + (step as f32) * 0.05, 0.0, 0.0],
                        observed_at: now,
                        teleport_epoch: 0,
                    };
                    if table
                        .validate_and_accept_state(PeerId(1), e, 1, sample)
                        .is_ok()
                    {
                        accepted += 1;
                    }
                }
                accepted
            },
        );
    }

    runner.finish();
}
