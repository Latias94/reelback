//! UE5 Iris-Scale Replication Fanout, Mode A 7-Frame Prediction and Replay, Mode B Sleeping Zero-Wake,
//! and Mode C Relay Macro-Benchmarks (`cargo bench -p reelback-stress --bench iris_fanout`).

#![forbid(unsafe_code)]

use baryx_3d::{
    BodyDesc3d, Box3d, CommandBuffer3d, HalfSpace3d, PhysicsError, Shape3d, ShapeDesc3d, Sphere3d,
    Vec3, World3d,
};
use baryx_character::{CharacterSettings3d, CharacterVirtual3d, UpdateSettings};
use baryx_vehicle::{VehicleController3d, VehicleDesc3d, VehicleInput, WheelDesc3d};
use reelback::ArenaRollbackPreset;
use reelback_baryx::{
    BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d,
    OriginShiftable, PortableState, RollbackState, StepContext,
};
use reelback_core::{
    BeforeFrame, CompletedTick, DeterministicSession, EntityKey, NetworkEntityId,
    NonDestructiveOutcome, NonDestructiveReconcile, NoopTelemetrySink, PeerId,
    PeerReplicationState, ReconcileKinematics, RepeatLastInputPredictor, RollbackBackend,
    ShadowTable,
};
use reelback_stress::{BenchRunner, BenchSpec};
use reelback_wire::{
    BitWriter, ComponentSchema, DyadicAxisConfig, FieldDesc, FieldKind, SchemaTable, ViewMask,
    q_abs_from_f64,
};

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static IRIS_FIELDS: [FieldDesc; 6] = [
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

fn pack_iris_words(pos_m: [f64; 3], vx_i16: i16, hp: u32, stamina: u32) -> [u32; 9] {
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
        stamina & 0xFF,
    ]
}

fn run_iris_case(
    runner: &mut BenchRunner,
    name: &str,
    total_entities: usize,
    client_count: usize,
    dirty_pct: usize,
    aoi_visible_per_client: usize,
) {
    let schema = ComponentSchema::new("IrisActor", 1, &IRIS_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let mut shadow = ShadowTable::new();
    let entities: Vec<EntityKey> = (1..=(total_entities as u64))
        .map(|i| EntityKey::new(NetworkEntityId::new(i).unwrap(), 0))
        .collect();

    // Populate initial ShadowTable once (single-pass quantization shared across all peers).
    for (idx, &ent) in entities.iter().enumerate() {
        let w = pack_iris_words(
            [(idx % 200) as f64 * 4.0, 1.0, (idx / 200) as f64 * 4.0],
            500,
            800,
            120,
        );
        shadow
            .upsert(&schemas, ent, comp_id, CompletedTick(0), &w, false)
            .unwrap();
    }

    // Build per-client AOI windows (wrapping slices across `entities`) and warm baselines via ACK!
    let mut peers: Vec<(PeerReplicationState, Vec<EntityKey>)> = Vec::with_capacity(client_count);
    let mut scratch_buf = [0u8; 128];
    let mut full_bytes_sample = 0usize;

    for c in 0..client_count {
        let mut st = PeerReplicationState::new(PeerId((c + 1) as u32));
        st.reserve_batch_ring_capacity(64);
        let start = (c * 97) % total_entities;
        let mut vis = Vec::with_capacity(aoi_visible_per_client);
        for k in 0..aoi_visible_per_client {
            vis.push(entities[(start + k) % total_entities]);
        }

        // Initial Full sync + StateAck so steady-state fanout uses Residual delta encoding!
        let mut metas = Vec::with_capacity(64);
        for chunk in vis.chunks(64) {
            metas.clear();
            for &ent in chunk {
                let mut w = BitWriter::new(&mut scratch_buf);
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
                let len = w.finish().unwrap();
                if full_bytes_sample == 0 {
                    full_bytes_sample = len;
                }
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
        peers.push((st, vis));
    }

    let dirty_count = (total_entities * dirty_pct / 100).max(1);
    let mut tick = 1u64;
    let mut batch_metas = Vec::with_capacity(64);

    // Run 1 pre-measurement tick to capture representative wire footprint & compression ratio.
    let (last_bytes_per_client, last_records_per_client) = {
        for i in 0..dirty_count {
            let idx = (i * 7) % total_entities;
            let w = pack_iris_words(
                [
                    (idx % 200) as f64 * 4.0 + 0.12,
                    1.0,
                    (idx / 200) as f64 * 4.0 + 0.08,
                ],
                520,
                799,
                120,
            );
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
        let mut total_recs = 0usize;
        for (st, vis) in &mut peers {
            batch_metas.clear();
            for &ent in vis.iter() {
                let mut w = BitWriter::new(&mut scratch_buf);
                if !st.needs_send(&shadow, ent, comp_id, ViewMask::PUBLIC) {
                    continue;
                }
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
                total_bytes += w.finish().unwrap();
                total_recs += 1;
                batch_metas.push(meta);
                if batch_metas.len() == 64 {
                    let bid = st.record_sent_batch_slice(&batch_metas).unwrap();
                    let _ = st.on_state_ack(bid, u64::MAX);
                    batch_metas.clear();
                }
            }
            if !batch_metas.is_empty() {
                let m = (1u64 << batch_metas.len()) - 1;
                let bid = st.record_sent_batch_slice(&batch_metas).unwrap();
                let _ = st.on_state_ack(bid, m);
            }
        }
        (
            total_bytes / client_count.max(1),
            total_recs / client_count.max(1),
        )
    };

    let kbps_60hz = (last_bytes_per_client as f64 * 60.0) / 1024.0;
    let avg_res_bytes = if last_records_per_client > 0 {
        last_bytes_per_client as f64 / last_records_per_client as f64
    } else {
        0.0
    };
    let ratio = if avg_res_bytes > 0.0 {
        full_bytes_sample as f64 / avg_res_bytes
    } else {
        1.0
    };
    let note = format!(
        "{last_records_per_client} dirty/cli, {last_bytes_per_client} B/cli/tick ({kbps_60hz:.1} KiB/s@60Hz, {ratio:.2}x vs full)"
    );

    runner.bench(
        BenchSpec {
            name,
            warmup_batches: 2,
            samples: 128,
            batch_iters: 1,
            bytes_per_op: last_bytes_per_client * client_count,
        },
        note,
        || {
            tick += 1;
            // 1. Single-pass ShadowTable upsert for all dirty entities.
            let base_shift = (tick as usize * 13) % total_entities;
            for i in 0..dirty_count {
                let idx = (base_shift + i * 7) % total_entities;
                let dx = ((tick % 16) as f64) * 0.05;
                let w = pack_iris_words(
                    [
                        (idx % 200) as f64 * 4.0 + dx,
                        1.0,
                        (idx / 200) as f64 * 4.0 + dx,
                    ],
                    500 + (tick as i16 % 40),
                    800 - (tick as u32 % 8),
                    120,
                );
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
            // 2. Per-peer immutable `&ShadowTable` zero-alloc residual fanout + StateAck advance.
            let mut total_wire_bytes = 0usize;
            for (st, vis) in &mut peers {
                batch_metas.clear();
                for &ent in vis.iter() {
                    let mut w = BitWriter::new(&mut scratch_buf);
                    if !st.needs_send(&shadow, ent, comp_id, ViewMask::PUBLIC) {
                        continue;
                    }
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
                    total_wire_bytes += w.finish().unwrap();
                    batch_metas.push(meta);
                    if batch_metas.len() == 64 {
                        let bid = st.record_sent_batch_slice(&batch_metas).unwrap();
                        let _ = st.on_state_ack(bid, u64::MAX);
                        batch_metas.clear();
                    }
                }
                if !batch_metas.is_empty() {
                    let m = (1u64 << batch_metas.len()) - 1;
                    let bid = st.record_sent_batch_slice(&batch_metas).unwrap();
                    let _ = st.on_state_ack(bid, m);
                }
            }
            total_wire_bytes
        },
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ArenaInput {
    throttle: i8,
    steer: i8,
    move_x: i8,
    move_z: i8,
}

struct ArenaExtra {
    character: CharacterVirtual3d,
    vehicle: VehicleController3d,
    commands: CommandBuffer3d,
}

struct ArenaDriver;

impl ArenaDriver {
    fn build(body_count: usize) -> BaryxHost3d<Self, ArenaExtra> {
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

        let vehicle_key = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
        let mut chassis_desc = BodyDesc3d::dynamic_at(Vec3::new(0.0, 1.0, 0.0));
        chassis_desc.user_data = vehicle_key.network_id.get();
        let chassis = world.create_body(chassis_desc).unwrap();
        let mut hull = ShapeDesc3d::new(Shape3d::Box(
            Box3d::try_new(Vec3::new(0.8, 0.25, 1.5)).unwrap(),
        ));
        hull.density = 500.0;
        world.attach_shape(chassis, hull).unwrap();
        let wheels = [(-0.8, 1.1), (0.8, 1.1), (-0.8, -1.1), (0.8, -1.1)]
            .map(|(x, z)| WheelDesc3d::new(Vec3::new(x, 0.0, z)));
        let vehicle = VehicleController3d::register(
            &mut world,
            1,
            chassis,
            VehicleDesc3d::new(wheels.into()),
        )
        .unwrap();
        world.sync_queries().unwrap();
        let character =
            CharacterVirtual3d::new(CharacterSettings3d::default(), Vec3::new(6.0, 1.2, 0.0))
                .unwrap();

        let mut host = BaryxHost3d::with_extra(
            world,
            Self,
            ArenaExtra {
                character,
                vehicle,
                commands: CommandBuffer3d::default(),
            },
            1.0 / 60.0,
        );
        host.bind_existing_body(vehicle_key, chassis).unwrap();

        for i in 0..body_count {
            let key = EntityKey::new(NetworkEntityId::new(100 + i as u64).unwrap(), 0);
            let row = (i / 8) as f32;
            let col = (i % 8) as f32;
            let pos = Vec3::new(-7.0 + col * 2.0, 0.6 + row * 0.05, 6.0 + row * 1.8);
            let id = host
                .create_replicated_body(key, BodyDesc3d::dynamic_at(pos))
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
            pairs: body_count * 4 + 128,
            pages: 64,
        })
        .unwrap();
        host
    }
}

impl BaryxSimDriver<Dim3d, ArenaExtra> for ArenaDriver {
    type Input = ArenaInput;
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d, ArenaExtra>,
        frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
        _ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), BaryxError> {
        let (world, extra) = step.parts_mut();
        let p0 = inputs.first().copied().unwrap_or_default();
        let p1 = inputs.get(1).copied().unwrap_or_default();
        world.sync_queries()?;
        extra.character.set_relative_velocity(Vec3::new(
            f32::from(p1.move_x) * 0.08,
            0.0,
            f32::from(p1.move_z) * 0.08,
        ))?;
        extra.commands.clear(frame.get());
        extra.character.extended_update(
            dt,
            Vec3::new(0.0, -9.81, 0.0),
            UpdateSettings::default(),
            &world.query_view()?,
            &mut extra.commands,
        )?;
        world.apply_batch_ordered(core::slice::from_mut(&mut extra.commands))?;
        let vin = VehicleInput {
            throttle: f32::from(p0.throttle) * 0.01,
            steer: f32::from(p0.steer) * 0.01,
            ..VehicleInput::default()
        };
        extra.vehicle.prepare_step(world, dt, vin)?;
        world.step(dt)?;
        Ok(())
    }

    fn register_custom_constraints(
        &self,
        extra: &ArenaExtra,
        registry: &mut baryx_3d::CustomConstraintRegistry3d,
    ) -> Result<(), PhysicsError> {
        extra.vehicle.register_codec(registry)
    }
}

impl RollbackState for ArenaExtra {
    type Snapshot = baryx_character::CharacterSnapshot3d;

    fn capture_into(&self, slot: &mut Option<Self::Snapshot>) -> Result<(), BaryxError> {
        self.character
            .capture_snapshot(slot.get_or_insert_with(Default::default));
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), BaryxError> {
        self.character.restore_snapshot(snapshot)?;
        Ok(())
    }

    fn digest(&self) -> [u8; 32] {
        self.character.state_digest()
    }
}

impl PortableState<Dim3d> for ArenaExtra {
    fn encode_portable(&self, _world: &World3d, out: &mut Vec<u8>) -> Result<(), BaryxError> {
        self.character.encode_binary_state(out);
        out.extend_from_slice(&self.vehicle.constraint_id().raw().to_le_bytes());
        Ok(())
    }

    fn decode_portable(&mut self, world: &World3d, bytes: &[u8]) -> Result<(), BaryxError> {
        let split = bytes
            .len()
            .checked_sub(8)
            .ok_or(BaryxError::MalformedCheckpointFrame)?;
        let (char_bytes, ordinal_bytes) = bytes.split_at(split);
        let ordinal = u64::from_le_bytes(
            ordinal_bytes
                .try_into()
                .map_err(|_| BaryxError::MalformedCheckpointFrame)?,
        );
        let id = world
            .constraint_handle(ordinal)
            .ok_or(BaryxError::MalformedCheckpointFrame)?;
        let rebound =
            VehicleController3d::rebind(world, id, baryx_vehicle::VehicleCallbacks3d::default())?;
        self.character.decode_binary_state(char_bytes)?;
        self.vehicle = rebound;
        Ok(())
    }
}

impl OriginShiftable<Vec3> for ArenaExtra {
    fn shift_origin(&mut self, delta: Vec3) -> Result<(), BaryxError> {
        self.character.shift_origin(delta)?;
        Ok(())
    }
}

struct SleepingNoopDriver;

impl BaryxSimDriver<Dim3d> for SleepingNoopDriver {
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

fn main() {
    let mut runner = BenchRunner::new("iris_fanout_and_physics_macro");

    // 1. UE5 Iris-Scale Replication Fanout Matrix.
    run_iris_case(&mut runner, "iris_2000e_16c_5pct_aoi200", 2_000, 16, 5, 200);
    run_iris_case(
        &mut runner,
        "iris_2000e_64c_20pct_aoi200",
        2_000,
        64,
        20,
        200,
    );
    run_iris_case(
        &mut runner,
        "iris_10000e_64c_5pct_aoi150",
        10_000,
        64,
        5,
        150,
    );
    run_iris_case(
        &mut runner,
        "iris_10000e_100c_5pct_aoi150",
        10_000,
        100,
        5,
        150,
    );

    // 2. Mode A 7-Frame Prediction and Replay (64 dynamic bodies + CharacterVirtual3d + VehicleController3d).
    {
        let mut preset = ArenaRollbackPreset::try_arena_rollback(2, 0, 0xCAFE_BEEF).unwrap();
        preset.rollback.initial_input_delay = 0;
        let mut host = ArenaDriver::build(64);
        let mut sess: DeterministicSession<_, _, ()> =
            DeterministicSession::new(preset.rollback, ArenaInput::default()).unwrap();
        sess.initialize(&mut host, preset.match_seed).unwrap();
        let pred = RepeatLastInputPredictor;
        let mut sink = NoopTelemetrySink;

        // Warm up 16 confirmed frames so physics bodies settle into active contact islands.
        let init_frames: Vec<BeforeFrame> = (0..u64::from(sess.input_delay()))
            .map(BeforeFrame)
            .collect();
        for f in init_frames {
            let _ = sess.receive_remote_input(1, f, ArenaInput::default());
        }
        for _ in 0..16u64 {
            let (tf, _) = sess
                .submit_local_input(ArenaInput {
                    throttle: 65,
                    steer: 15,
                    move_x: 0,
                    move_z: 0,
                })
                .unwrap();
            let _ = sess.receive_remote_input(
                1,
                tf,
                ArenaInput {
                    throttle: 0,
                    steer: 0,
                    move_x: 35,
                    move_z: 10,
                },
            );
            sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
        }
        let mut toggle = 1i8;
        runner.bench(
            BenchSpec {
                name: "mode_a_7_predict_7_replay_64b_char_veh",
                warmup_batches: 2,
                samples: 128,
                batch_iters: 1,
                bytes_per_op: 0,
            },
            "7 predicted advances + late inputs + restore + 7 resimulations",
            || {
                let start_f = sess.current_frame();
                // Predict 7 frames ahead without Player 1's inputs.
                for _ in 0..7u64 {
                    let _ = sess
                        .submit_local_input(ArenaInput {
                            throttle: 70,
                            steer: 20 * toggle,
                            move_x: 0,
                            move_z: 0,
                        })
                        .unwrap();
                    sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
                }
                // Late mispredicted remote input arrives for `start_f` -> triggers exactly seven replay steps.
                toggle = -toggle;
                for k in 0..7u64 {
                    let _ = sess.receive_remote_input(
                        1,
                        BeforeFrame(start_f.get() + k),
                        ArenaInput {
                            throttle: 0,
                            steer: 0,
                            move_x: 45 * toggle,
                            move_z: -20 * toggle,
                        },
                    );
                }
                let before = sess.total_replay_steps();
                let outcome = sess.execute_reconcile(&mut host, &pred, &mut sink).unwrap();
                assert_eq!(sess.total_replay_steps() - before, 7);
                outcome
            },
        );
    }

    // 3. Mode B 200 Sleeping Bodies Zero-Wake Reconcile No-Op.
    {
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
        let mut host = BaryxHost3d::new(world, SleepingNoopDriver, 1.0 / 60.0);
        let mut keys = Vec::with_capacity(200);
        for i in 0..200u64 {
            let key = EntityKey::new(NetworkEntityId::new(1 + i).unwrap(), 0);
            let x = (i % 20) as f32 * 2.0 - 20.0;
            let z = (i / 20) as f32 * 2.0 - 10.0;
            let mut desc = BodyDesc3d::dynamic_at(Vec3::new(x, 0.5, z));
            desc.angular_damping = 0.2;
            let id = host.create_replicated_body(key, desc).unwrap();
            host.world_mut()
                .attach_shape(
                    id,
                    ShapeDesc3d::new(Shape3d::Box(Box3d::try_new(Vec3::splat(0.45)).unwrap())),
                )
                .unwrap();
            keys.push(key);
        }
        for t in 0..600u64 {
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
            if keys.iter().all(|&k| {
                !host
                    .world()
                    .is_body_awake(host.body_id(k).unwrap())
                    .unwrap()
            }) {
                break;
            }
        }
        let targets: Vec<(EntityKey, ReconcileKinematics)> = keys
            .iter()
            .map(|&k| {
                let id = host.body_id(k).unwrap();
                assert!(
                    !host.world().is_body_awake(id).unwrap(),
                    "body {k:?} ({id:?}) still awake after settling: pos={:?}, vel={:?}, sleep_time={:?}",
                    host.world().body_transform(id),
                    host.world().body_velocity(id),
                    host.world().body_sleep_time(id),
                );
                let tf = host.world().body_transform(id).unwrap();
                (
                    k,
                    ReconcileKinematics {
                        position: [f64::from(tf.p.x), f64::from(tf.p.y), f64::from(tf.p.z)],
                        rotation: [tf.q.x, tf.q.y, tf.q.z, tf.q.w],
                        linear_velocity: [0.0; 3],
                        angular_velocity: [0.0; 3],
                        authoritative_sleeping: true,
                    },
                )
            })
            .collect();

        runner.bench(
            BenchSpec {
                name: "mode_b_200_sleeping_reconcile_zero_wake",
                warmup_batches: 3,
                samples: 128,
                batch_iters: 20,
                bytes_per_op: 0,
            },
            "200 sleeping bodies/tick (asserts 0 wakeups)",
            || {
                let mut skipped = 0usize;
                for (k, target) in &targets {
                    let out = host.reconcile_entity(*k, target).unwrap();
                    assert_eq!(out, NonDestructiveOutcome::SkippedNoOp);
                    skipped += 1;
                }
                skipped
            },
        );
        for &k in &keys {
            let id = host.body_id(k).unwrap();
            assert!(!host.world().is_body_awake(id).unwrap());
        }
    }

    runner.finish();
}
