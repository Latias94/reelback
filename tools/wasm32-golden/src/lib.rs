//! Isolated Wasm32 runner executing the exact 180-tick cross-architecture golden
//! determinism parity vector (`baryx-3d` + `baryx-character` + `baryx-vehicle` + `verim` +
//! `reelback-core` rollback + `BARYXWLD v1` hot-join) plus a 64-entity compact batch decode bench.
//!
//! Note: All `reelback` and `baryx` dependencies are compiled with `default-features = false`
//! (`#![no_std]`); only this cdylib harness links `std` for the Wasm32 allocator and panic handler.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};

use baryx_3d::{
    BodyDesc3d, Box3d, CommandBuffer3d, HalfSpace3d, PhysicsError, Shape3d, ShapeDesc3d,
    Sphere3d, Vec3, World3d,
};
use baryx_character::{CharacterSettings3d, CharacterVirtual3d, UpdateSettings};
use baryx_vehicle::{VehicleController3d, VehicleDesc3d, VehicleInput, WheelDesc3d};
use reelback::ArenaRollbackPreset;
use reelback::core::{
    BeforeFrame, CheckpointDelayPolicy, CompletedTick, DeterministicSession, EntityKey,
    MtuStateDatagramPacker, NetworkEntityId, NoopTelemetrySink, PeerId, PeerReplicationState,
    PortableCheckpoint, PriorityAccumulator, PriorityCandidate, RecordApplyOutcome,
    RepeatLastInputPredictor, RollbackBackend, ScopedEntities, SessionEntitySlot, ShadowTable,
    StateBatchDecodeScratch, StateBatchSink, decode_compact_state_batch_datagram,
};
use reelback::wire::{
    BitReader, BitWriter, BudgetTracker, ComponentId, ComponentSchema, DecodeBudget,
    DyadicAxisConfig, FieldDesc, FieldKind, SchemaTable, ViewMask, dyadic_residual, q_abs_from_f64,
};
use reelback_baryx::{
    BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d,
    OriginShiftable, PortableState, RollbackState, StepContext,
};

const GOLDEN_TICKS: u64 = 180;
const GOLDEN_MATCH_SEED: u64 = 0x5245_454C_474F_4C44;

static DIGEST_BUF: [AtomicU8; 64] = [const { AtomicU8::new(0) }; 64];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct GoldenInput {
    throttle: i8,
    steer: i8,
    move_x: i8,
    move_z: i8,
}

struct GoldenExtra {
    character: CharacterVirtual3d,
    vehicle: VehicleController3d,
    commands: CommandBuffer3d,
}

struct GoldenDriver;

impl GoldenDriver {
    fn build() -> BaryxHost3d<Self, GoldenExtra> {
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
            CharacterVirtual3d::new(CharacterSettings3d::default(), Vec3::new(5.0, 1.2, 0.0))
                .unwrap();

        let mut host = BaryxHost3d::with_extra(
            world,
            Self,
            GoldenExtra {
                character,
                vehicle,
                commands: CommandBuffer3d::default(),
            },
            1.0 / 60.0,
        );
        host.bind_existing_body(vehicle_key, chassis).unwrap();

        for i in 0..16u64 {
            let key = EntityKey::new(NetworkEntityId::new(100 + i).unwrap(), 0);
            let row = (i / 4) as f32;
            let col = (i % 4) as f32;
            let pos = Vec3::new(-3.0 + col * 2.0, 0.6 + row * 1.05, 5.0 + row * 1.6);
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
            bodies: 64,
            shapes: 128,
            pairs: 256,
            pages: 64,
        })
        .unwrap();
        host
    }
}

impl BaryxSimDriver<Dim3d, GoldenExtra> for GoldenDriver {
    type Input = GoldenInput;
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d, GoldenExtra>,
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
        extra: &GoldenExtra,
        registry: &mut baryx_3d::CustomConstraintRegistry3d,
    ) -> Result<(), PhysicsError> {
        extra.vehicle.register_codec(registry)
    }
}

impl RollbackState for GoldenExtra {
    type Snapshot = Vec<u8>;

    fn capture_into(&self, slot: &mut Option<Self::Snapshot>) -> Result<(), BaryxError> {
        let buf = slot.get_or_insert_with(Vec::new);
        buf.clear();
        self.character.capture_state(buf);
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), BaryxError> {
        self.character.restore_state(snapshot)?;
        Ok(())
    }

    fn digest(&self) -> [u8; 32] {
        let mut raw = Vec::new();
        self.character.capture_state(&mut raw);
        let mut h = blake3::Hasher::new();
        h.update(b"reelback.golden.char.v1");
        h.update(&raw);
        *h.finalize().as_bytes()
    }
}

impl PortableState<Dim3d> for GoldenExtra {
    fn encode_portable(&self, _world: &World3d, out: &mut Vec<u8>) -> Result<(), BaryxError> {
        self.character.capture_state(out);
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
        let rebound = VehicleController3d::rebind(
            world,
            id,
            baryx_vehicle::VehicleCallbacks3d::default(),
        )?;
        self.character.restore_state(char_bytes)?;
        self.vehicle = rebound;
        Ok(())
    }
}

impl OriginShiftable<Vec3> for GoldenExtra {
    fn shift_origin(&mut self, delta: Vec3) -> Result<(), BaryxError> {
        self.character.shift_origin(delta)?;
        Ok(())
    }
}

fn golden_input(player: usize, step: u64) -> GoldenInput {
    if player == 0 {
        GoldenInput {
            throttle: if (step / 30) % 3 == 2 { 20 } else { 75 },
            steer: if (step / 20).is_multiple_of(2) {
                28
            } else {
                -28
            },
            move_x: 0,
            move_z: 0,
        }
    } else {
        GoldenInput {
            throttle: 0,
            steer: 0,
            move_x: if (step / 18).is_multiple_of(2) {
                40
            } else {
                -40
            },
            move_z: if (step / 27).is_multiple_of(2) {
                32
            } else {
                -24
            },
        }
    }
}

fn wire_roundtrip_input(inp: GoldenInput) -> GoldenInput {
    let mut buf = [0u8; 8];
    let mut w = BitWriter::new(&mut buf);
    w.write_bits(u32::from(inp.throttle as u8), 8).unwrap();
    w.write_bits(u32::from(inp.steer as u8), 8).unwrap();
    w.write_bits(u32::from(inp.move_x as u8), 8).unwrap();
    w.write_bits(u32::from(inp.move_z as u8), 8).unwrap();
    let len = w.finish().unwrap();
    let mut r = BitReader::new(&buf[..len]);
    let out = GoldenInput {
        throttle: r.read_bits(8).unwrap() as u8 as i8,
        steer: r.read_bits(8).unwrap() as u8 as i8,
        move_x: r.read_bits(8).unwrap() as u8 as i8,
        move_z: r.read_bits(8).unwrap() as u8 as i8,
    };
    r.finish().unwrap();
    out
}

/// Executes the full 180-tick + forced 6-frame rollback + `BARYXWLD v1` hot-join determinism vector
/// inside Wasm32 and returns a pointer to the 64-byte lowercase ASCII hex digest.
#[unsafe(no_mangle)]
pub extern "C" fn run_golden_vector() -> *const u8 {
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    let preset = ArenaRollbackPreset::try_arena_rollback(2, 0, GOLDEN_MATCH_SEED).unwrap();
    let mut ref_host = GoldenDriver::build();
    let mut ref_sess: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset.rollback, GoldenInput::default()).unwrap();
    ref_sess
        .initialize(&mut ref_host, preset.match_seed)
        .unwrap();
    let initial_frames: Vec<BeforeFrame> = (0..u64::from(ref_sess.input_delay()))
        .map(BeforeFrame)
        .collect();
    for f in initial_frames {
        let _ = ref_sess.receive_remote_input(1, f, GoldenInput::default());
    }

    let axis = DyadicAxisConfig {
        frac_bits: 10,
        cell_bits: 18,
        cell_min: -512,
        cell_max: 511,
    };
    let mut wire_hasher = blake3::Hasher::new();
    wire_hasher.update(b"reelback.golden.wire_dyadic.v1");
    let mut prev_q = 0i64;

    let mut p0_log = BTreeMap::new();
    let mut p1_log = BTreeMap::new();
    for f in (0..u64::from(ref_sess.input_delay())).map(BeforeFrame) {
        let v = *ref_sess.local_input(f).unwrap();
        p0_log.insert(f, v);
        p1_log.insert(f, GoldenInput::default());
    }

    for t in 0..GOLDEN_TICKS {
        let i0 = wire_roundtrip_input(golden_input(0, t));
        let i1 = wire_roundtrip_input(golden_input(1, t));
        let (tf, _) = ref_sess.submit_local_input(i0).unwrap();
        p0_log.insert(tf, i0);
        p1_log.insert(tf, i1);
        let _ = ref_sess.receive_remote_input(1, tf, i1);
        ref_sess
            .execute_advance(&mut ref_host, &pred, &mut sink)
            .unwrap();

        let vid = ref_host
            .body_id(EntityKey::new(NetworkEntityId::new(1).unwrap(), 0))
            .unwrap();
        let tf_v = ref_host.world().body_transform(vid).unwrap();
        let qx = q_abs_from_f64(f64::from(tf_v.p.x) + 50_000.0, axis.frac_bits).unwrap();
        let dq = dyadic_residual(prev_q, qx).unwrap();
        prev_q = qx;
        wire_hasher.update(&qx.to_le_bytes());
        wire_hasher.update(&dq.to_le_bytes());
    }
    let _ = ref_sess
        .execute_reconcile(&mut ref_host, &pred, &mut sink)
        .unwrap();
    let ref_state_digest = ref_host.state_digest().unwrap();
    let ref_prefix = ref_sess.settled_log().running_prefix();

    let mut rb_host = GoldenDriver::build();
    let mut rb_sess: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset.rollback, GoldenInput::default()).unwrap();
    rb_sess.initialize(&mut rb_host, preset.match_seed).unwrap();

    let mut hj_host = GoldenDriver::build();
    let mut hj_sess: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset.rollback, GoldenInput::default()).unwrap();
    let mut hj_joined = false;
    let mut ckpt_digest = [0u8; 32];

    for t in 0..GOLDEN_TICKS {
        let i0 = wire_roundtrip_input(golden_input(0, t));
        let _ = rb_sess.submit_local_input(i0).unwrap();
        if t >= 6 {
            let deliver_f = BeforeFrame(t - 6);
            if let Some(&inp1) = p1_log.get(&deliver_f) {
                let _ = rb_sess.receive_remote_input(1, deliver_f, inp1);
            }
        }
        rb_sess
            .execute_advance(&mut rb_host, &pred, &mut sink)
            .unwrap();

        if !hj_joined
            && rb_sess
                .frontier()
                .committed()
                .is_some_and(|c| c.get() >= 90)
        {
            let mut ckpt_bytes = Vec::new();
            let (ckpt_f, anchor) = rb_sess
                .export_portable_checkpoint(&mut rb_host, &mut ckpt_bytes, &mut sink)
                .unwrap();
            ckpt_digest = *blake3::hash(&ckpt_bytes).as_bytes();
            let installed = hj_sess
                .apply_portable_checkpoint(
                    &mut hj_host,
                    &ckpt_bytes,
                    Some(anchor),
                    CheckpointDelayPolicy::JoinAsObserver,
                    &mut sink,
                )
                .unwrap();
            assert_eq!(installed, ckpt_f);
            hj_joined = true;
            let mut direct_bytes = Vec::new();
            hj_host.encode_checkpoint(&mut direct_bytes).unwrap();
            assert!(!direct_bytes.is_empty());
        }
    }
    for (&f, &inp1) in &p1_log {
        let _ = rb_sess.receive_remote_input(1, f, inp1);
    }
    let _ = rb_sess
        .execute_reconcile(&mut rb_host, &pred, &mut sink)
        .unwrap();

    assert!(hj_joined);
    while hj_sess.current_frame().get() < GOLDEN_TICKS {
        let f = hj_sess.current_frame();
        if let Some(&i0) = p0_log.get(&f) {
            let _ = hj_sess.receive_remote_input(0, f, i0);
        }
        if let Some(&i1) = p1_log.get(&f) {
            let _ = hj_sess.receive_remote_input(1, f, i1);
        }
        hj_sess
            .execute_advance(&mut hj_host, &pred, &mut sink)
            .unwrap();
    }
    let _ = hj_sess
        .execute_reconcile(&mut hj_host, &pred, &mut sink)
        .unwrap();

    assert_eq!(rb_host.state_digest().unwrap(), ref_state_digest);
    assert_eq!(hj_host.state_digest().unwrap(), ref_state_digest);
    assert_eq!(rb_sess.settled_log().running_prefix(), ref_prefix);
    assert_eq!(hj_sess.settled_log().running_prefix(), ref_prefix);

    let mut composite = blake3::Hasher::new();
    composite.update(b"reelback.cross_arch_golden.v1");
    composite.update(&ref_state_digest);
    composite.update(&ref_prefix);
    composite.update(wire_hasher.finalize().as_bytes());
    composite.update(&ckpt_digest);
    let final_bytes = *composite.finalize().as_bytes();

    let mut hex = String::with_capacity(64);
    for &b in &final_bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    for (dst, &src) in DIGEST_BUF.iter().zip(hex.as_bytes().iter()) {
        dst.store(src, Ordering::Relaxed);
    }
    DIGEST_BUF.as_ptr().cast::<u8>()
}

/// Length of the hex digest returned by [`run_golden_vector`] (`64` bytes).
#[unsafe(no_mangle)]
pub extern "C" fn golden_digest_len() -> usize {
    DIGEST_BUF.len()
}

/// Decodes a 64-entity compact state batch (`WIRE_TAG_STATE_BATCH_COMPACT`) `iterations` times
/// inside Wasm32 to measure client 60 Hz decode headroom.
#[unsafe(no_mangle)]
pub extern "C" fn bench_compact_decode(iterations: u32) -> u32 {
    static FIELDS: [FieldDesc; 4] = [
        FieldDesc::new(
            "px",
            FieldKind::DyadicI64(DyadicAxisConfig {
                frac_bits: 10,
                cell_bits: 18,
                cell_min: -512,
                cell_max: 511,
            }),
        )
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
        FieldDesc::new("vx", FieldKind::UnitI16)
            .with_view(ViewMask::PUBLIC)
            .with_residual_bits(7),
        FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
            .with_view(ViewMask::PUBLIC)
            .with_residual_bits(4),
        FieldDesc::new("flags", FieldKind::BoundedU32 { min: 0, max: 255 })
            .with_view(ViewMask::PUBLIC),
    ];
    let schema = ComponentSchema::new("CompactBench", 1, &FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let mut shadow = ShadowTable::new();
    let mut scoped = ScopedEntities::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();

    let mut entities = Vec::with_capacity(64);
    let mut visible = Vec::with_capacity(64);
    let mut slot_map: BTreeMap<SessionEntitySlot, (EntityKey, u64)> = BTreeMap::new();
    let mut baselines: BTreeMap<(EntityKey, ComponentId, u64), Vec<u32>> = BTreeMap::new();
    for i in 1..=64u64 {
        let key = EntityKey::new(NetworkEntityId::new(i).unwrap(), 0);
        entities.push(key);
        visible.push((key, ViewMask::PUBLIC));
        let q = q_abs_from_f64((i as f64) * 3.5, 10).unwrap() as u64;
        let words = [q as u32, (q >> 32) as u32, 100, 800, 1];
        shadow
            .upsert(&schemas, key, comp_id, CompletedTick(1), &words, false)
            .unwrap();
        baselines.insert((key, comp_id, 1), words.to_vec());
    }
    scoped.sync_visible(&visible);
    let mut cands = Vec::with_capacity(64);
    let pending: Vec<_> = scoped.iter_pending_commands().collect();
    for cmd in pending {
        if let reelback::core::ScopeLifecycleCmd::Spawn {
            entity, stamp, ..
        } = cmd
        {
            assert!(scoped.confirm_spawn_acked(entity, stamp.spawn_gen));
            if let Some(slot) = scoped.slot_for(entity) {
                slot_map.insert(slot, (entity, stamp.spawn_gen));
            }
            cands.push(PriorityCandidate {
                entity,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 2000,
                spawn_gen: stamp.spawn_gen,
            });
        }
    }
    assert_eq!(cands.len(), 64);
    // Tick 1 full + ack all 64 entities across MTU datagrams -> Tick 2 compact residual in ONE datagram!
    let mut dgram = [0u8; 1200];
    loop {
        let prep1 = packer
            .prepare(
                reelback::core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &cands,
                    scoped: Some(&scoped),
                    tick: CompletedTick(1),
                    mtu: 1200,
                    pack_budget_bytes: 1200,
                    policy: &|_, _| reelback::core::SendPolicy::default(),
                },
                &mut dgram,
            )
            .unwrap();
        if prep1.record_count == 0 {
            break;
        }
        let b1 = packer.commit(&mut peer, &mut priority).unwrap();
        let _ = peer.on_state_ack(b1, u64::MAX);
    }

    for (idx, &key) in entities.iter().enumerate() {
        let q = q_abs_from_f64((idx as f64 + 1.0) * 3.5 + 0.125, 10).unwrap() as u64;
        shadow
            .upsert(
                &schemas,
                key,
                comp_id,
                CompletedTick(2),
                &[q as u32, (q >> 32) as u32, 108, 798, 1],
                false,
            )
            .unwrap();
    }
    let prep2 = packer
        .prepare(
            reelback::core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &cands,
                scoped: Some(&scoped),
                tick: CompletedTick(2),
                mtu: 1200,
                pack_budget_bytes: 1200,
                policy: &|_, _| reelback::core::SendPolicy::default(),
            },
            &mut dgram,
        )
        .unwrap();
    let _ = packer.commit(&mut peer, &mut priority).unwrap();
    let wire_slice = &dgram[..prep2.bytes_written];

    struct BenchSink<'a> {
        baselines: &'a BTreeMap<(EntityKey, ComponentId, u64), Vec<u32>>,
        count: u32,
    }
    impl StateBatchSink for BenchSink<'_> {
        fn load_baseline(
            &mut self,
            entity: EntityKey,
            component: ComponentId,
            base_rev: u64,
            out_words: &mut Vec<u32>,
        ) -> bool {
            if let Some(words) = self.baselines.get(&(entity, component, base_rev)) {
                out_words.clear();
                out_words.extend_from_slice(words);
                true
            } else {
                false
            }
        }
        fn on_record(&mut self, _: reelback::core::DecodedRecord<'_>) -> RecordApplyOutcome {
            self.count = self.count.wrapping_add(1);
            RecordApplyOutcome::Applied
        }
    }

    let budget_cfg = DecodeBudget::default();
    let mut scratch = StateBatchDecodeScratch::with_capacity(8);
    let mut sink = BenchSink {
        baselines: &baselines,
        count: 0,
    };
    for _ in 0..iterations {
        let mut tracker = BudgetTracker::new(budget_cfg);
        let (hdr, _) = decode_compact_state_batch_datagram(
            &schemas,
            wire_slice,
            &mut tracker,
            &mut scratch,
            |slot| slot_map.get(&slot).copied(),
            &mut sink,
        )
        .unwrap();
        sink.count = sink.count.wrapping_add(u32::from(hdr.record_count));
    }
    sink.count
}
