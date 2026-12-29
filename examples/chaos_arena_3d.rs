//! M1 End-to-End Bad-Network 3D Chaos Arena Demo (ADR-0001..0006).
//!
//! Runs a live 3D arena with 32 `baryx-3d` dynamic/sleeping bodies + `CharacterVirtual3d` +
//! `VehicleController3d` across real wire-encoded packets over `SimNet` (`LinkProfile::bad_wifi_chaos`:
//! 150 ms RTT, ±15 ms jitter, 5% Gilbert-Elliott burst loss, reorder, duplication, and mid-match
//! path-MTU shrinkage down to 48 bytes), including Mode A semantic `InputAck` gap-repair and
//! `Lane::ReliableBulk` `BARYXWLD v1` mid-match hot-join of Peer 2!
//!
//! Run default quick check (360 ticks):
//!   cargo run --example chaos_arena_3d --features std,simnet,baryx-3d,baryx-character,baryx-vehicle
//! Run full 10-minute virtual chaos stress (36,000 ticks @ 60 Hz):
//!   cargo run --release --example chaos_arena_3d --features std,simnet,baryx-3d,baryx-character,baryx-vehicle -- --ticks 36000

use std::collections::BTreeMap;

use baryx_3d::{
    BodyDesc3d, Box3d, CommandBuffer3d, HalfSpace3d, PhysicsError, Shape3d, ShapeDesc3d, Sphere3d,
    Vec3, World3d,
};
use baryx_character::{CharacterSettings3d, CharacterVirtual3d, UpdateSettings};
use baryx_vehicle::{VehicleController3d, VehicleDesc3d, VehicleInput, WheelDesc3d};
use reelback::ArenaRollbackPreset;
use reelback::baryx::{
    BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d,
    OriginShiftable, PortableState, RollbackState, StepContext,
};
use reelback::core::{
    BeforeFrame, CheckpointAnchor, CheckpointDelayPolicy, ChecksumBasis, CompletedTick,
    DeterminismDiagnostics, DeterministicSession, EntityKey, FastAckMessage, InputBundleLimits,
    Lane, NetworkEntityId, NoopTelemetrySink, OutboundMessage, PeerInputAckState, PollBudget,
    RepeatLastInputPredictor, RollbackBackend, SessionId, Timestamp, TransportDriver,
    TransportEvent, pack_adaptive_input_bundle_into,
};
use reelback::simnet::{LinkProfile, SimDriver, SimNetwork};
use reelback::wire::{BitReader, BitWriter};

const WIRE_TAG_INPUT_BUNDLE: u8 = 1;
const WIRE_TAG_FAST_ACK: u8 = 2;
const WIRE_TAG_CHECKPOINT: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ChaosInput {
    throttle: i8,
    steer: i8,
    move_x: i8,
    move_z: i8,
}

struct ChaosArenaExtra {
    character: CharacterVirtual3d,
    vehicle: VehicleController3d,
    commands: CommandBuffer3d,
}

struct ChaosArenaDriver;

impl ChaosArenaDriver {
    fn build_world() -> BaryxHost3d<Self, ChaosArenaExtra> {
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
            ChaosArenaExtra {
                character,
                vehicle,
                commands: CommandBuffer3d::default(),
            },
            1.0 / 60.0,
        );
        host.bind_existing_body(vehicle_key, chassis).unwrap();

        // 32 dynamic/resting rigid bodies (mix of boxes and spheres).
        for i in 0..32u64 {
            let key = EntityKey::new(NetworkEntityId::new(100 + i).unwrap(), 0);
            let row = (i / 8) as f32;
            let col = (i % 8) as f32;
            let pos = Vec3::new(-7.0 + col * 2.0, 0.6 + row * 1.1, 6.0 + row * 1.5);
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
            bodies: 128,
            shapes: 256,
            pairs: 512,
            pages: 64,
        })
        .unwrap();
        host.set_determinism_log_enabled(true).unwrap();
        host
    }
}

impl BaryxSimDriver<Dim3d, ChaosArenaExtra> for ChaosArenaDriver {
    type Input = ChaosInput;
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d, ChaosArenaExtra>,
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
        extra: &ChaosArenaExtra,
        registry: &mut baryx_3d::CustomConstraintRegistry3d,
    ) -> Result<(), PhysicsError> {
        extra.vehicle.register_codec(registry)
    }
}

impl RollbackState for ChaosArenaExtra {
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
        h.update(b"chaos_arena.char_full.v1");
        h.update(&raw);
        *h.finalize().as_bytes()
    }
}

impl PortableState<Dim3d> for ChaosArenaExtra {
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
        let rebound =
            VehicleController3d::rebind(world, id, baryx_vehicle::VehicleCallbacks3d::default())?;
        self.character.restore_state(char_bytes)?;
        self.vehicle = rebound;
        Ok(())
    }
}

impl OriginShiftable<Vec3> for ChaosArenaExtra {
    fn shift_origin(&mut self, delta: Vec3) -> Result<(), BaryxError> {
        self.character.shift_origin(delta)?;
        Ok(())
    }
}

fn encode_input_bundle(player: u8, bundle: &[(BeforeFrame, ChaosInput)]) -> Vec<u8> {
    let mut buf = vec![0u8; 16 + bundle.len() * 12];
    let mut w = BitWriter::new(&mut buf);
    w.write_bits(u32::from(WIRE_TAG_INPUT_BUNDLE), 8).unwrap();
    w.write_bits(u32::from(player), 8).unwrap();
    w.write_bits(bundle.len() as u32, 8).unwrap();
    for &(frame, inp) in bundle {
        w.write_bits_u64(frame.get(), 64).unwrap();
        w.write_bits(u32::from(inp.throttle as u8), 8).unwrap();
        w.write_bits(u32::from(inp.steer as u8), 8).unwrap();
        w.write_bits(u32::from(inp.move_x as u8), 8).unwrap();
        w.write_bits(u32::from(inp.move_z as u8), 8).unwrap();
    }
    let len = w.finish().unwrap();
    buf.truncate(len);
    buf
}

fn decode_input_bundle(bytes: &[u8]) -> (usize, Vec<(BeforeFrame, ChaosInput)>) {
    let mut r = BitReader::new(bytes);
    let tag = r.read_bits(8).unwrap() as u8;
    assert_eq!(tag, WIRE_TAG_INPUT_BUNDLE);
    let player = r.read_bits(8).unwrap() as usize;
    let count = r.read_bits(8).unwrap() as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let frame = BeforeFrame(r.read_bits_u64(64).unwrap());
        let inp = ChaosInput {
            throttle: r.read_bits(8).unwrap() as u8 as i8,
            steer: r.read_bits(8).unwrap() as u8 as i8,
            move_x: r.read_bits(8).unwrap() as u8 as i8,
            move_z: r.read_bits(8).unwrap() as u8 as i8,
        };
        out.push((frame, inp));
    }
    r.finish().unwrap();
    (player, out)
}

fn encode_fast_ack_envelope(player: u8, ack: FastAckMessage) -> OutboundMessage {
    let inner = ack.into_fast_message().unwrap();
    assert_eq!(inner.lane, Lane::UnreliableFast);
    let mut payload = Vec::with_capacity(2 + inner.payload.len());
    payload.push(WIRE_TAG_FAST_ACK);
    payload.push(player);
    payload.extend_from_slice(&inner.payload);
    OutboundMessage::fast_input(payload, None)
}

fn encode_checkpoint_envelope(anchor: CheckpointAnchor, ckpt: &[u8]) -> OutboundMessage {
    let mut payload = Vec::with_capacity(1 + 16 + 32 + ckpt.len());
    payload.push(WIRE_TAG_CHECKPOINT);
    payload.extend_from_slice(&anchor.basis.token.to_le_bytes());
    payload.extend_from_slice(&anchor.basis.origin_frame.get().to_le_bytes());
    payload.extend_from_slice(&anchor.running_prefix);
    payload.extend_from_slice(ckpt);
    OutboundMessage::reliable_bulk(payload)
}

fn sample_player_input(player: usize, step: u64) -> ChaosInput {
    if player == 0 {
        ChaosInput {
            throttle: if (step / 40) % 3 == 2 { 15 } else { 70 },
            steer: if (step / 25).is_multiple_of(2) {
                30
            } else {
                -30
            },
            move_x: 0,
            move_z: 0,
        }
    } else {
        ChaosInput {
            throttle: 0,
            steer: 0,
            move_x: if (step / 20).is_multiple_of(2) {
                45
            } else {
                -45
            },
            move_z: if (step / 35).is_multiple_of(2) {
                30
            } else {
                -20
            },
        }
    }
}

fn main() {
    let total_ticks: u64 = std::env::args()
        .skip_while(|a| a != "--ticks")
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(360)
        .max(4);
    let hot_join_tick = total_ticks / 2;

    let net = SimNetwork::new(0x5245_454C_4241_434B);
    let mut drv0 = net.create_endpoint();
    let mut drv1 = net.create_endpoint();
    let mut drv2 = net.create_endpoint();

    let (s0_to_1, s1_to_0) = net
        .try_connect_pair(
            &drv0,
            &drv1,
            LinkProfile::bad_wifi_chaos(),
            LinkProfile::bad_wifi_chaos(),
        )
        .unwrap();
    let (s0_to_2, s2_to_0) = net
        .try_connect_pair(
            &drv0,
            &drv2,
            LinkProfile::bad_wifi_chaos(),
            LinkProfile::bad_wifi_chaos(),
        )
        .unwrap();
    let (s1_to_2, s2_to_1) = net
        .try_connect_pair(
            &drv1,
            &drv2,
            LinkProfile::bad_wifi_chaos(),
            LinkProfile::bad_wifi_chaos(),
        )
        .unwrap();

    let preset0 = ArenaRollbackPreset::try_arena_rollback(2, 0, 0xCAFE_2026).unwrap();
    let preset1 = ArenaRollbackPreset::try_arena_rollback(2, 1, 0xCAFE_2026).unwrap();
    let mut host0 = ChaosArenaDriver::build_world();
    let mut host1 = ChaosArenaDriver::build_world();
    let mut host2 = ChaosArenaDriver::build_world();

    let mut sess0: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset0.rollback, ChaosInput::default()).unwrap();
    let mut sess1: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset1.rollback, ChaosInput::default()).unwrap();
    let mut sess2: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset0.rollback, ChaosInput::default()).unwrap();
    sess0.initialize(&mut host0, preset0.match_seed).unwrap();
    sess1.initialize(&mut host1, preset0.match_seed).unwrap();

    let mut ack_from_1 = PeerInputAckState::default();
    let mut ack_from_0 = PeerInputAckState::default();
    let mut ack0_from_2 = PeerInputAckState::default();
    let mut ack1_from_2 = PeerInputAckState::default();
    // Retain complete transcripts for wire bridge delivery to hot-joining Peer 2 once checkpoint frame is chosen.
    let mut p0_bridge_hist: BTreeMap<BeforeFrame, ChaosInput> = BTreeMap::new();
    let mut p1_bridge_hist: BTreeMap<BeforeFrame, ChaosInput> = BTreeMap::new();
    for f in (0..u64::from(sess0.input_delay())).map(BeforeFrame) {
        let inp = *sess0.local_input(f).unwrap();
        p0_bridge_hist.insert(f, inp);
    }
    for f in (0..u64::from(sess1.input_delay())).map(BeforeFrame) {
        let inp = *sess1.local_input(f).unwrap();
        p1_bridge_hist.insert(f, inp);
    }
    let mut peer2_joined = false;
    let mut peer2_ckpt_frame: Option<BeforeFrame> = None;
    let mut mtu_shrunk = false;
    let mut peer2_early_wire_inputs: Vec<(usize, BeforeFrame, ChaosInput)> = Vec::new();
    let mut events = Vec::new();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    let mut sim_ms: u64 = 0;
    let dt_ms: u64 = 16;
    let mut loop_iters: u64 = 0;

    // Drain initial Connected events.
    for d in [&mut drv0, &mut drv1, &mut drv2] {
        events.clear();
        let _ = d.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    }

    while sess0.current_frame().get() < total_ticks
        || sess1.current_frame().get() < total_ticks
        || !peer2_joined
        || sess2.current_frame().get() < total_ticks
    {
        loop_iters += 1;
        assert!(
            loop_iters < total_ticks.saturating_mul(20).max(5_000),
            "chaos arena failed to converge: p0=({:?},{:?},{:?}), p1=({:?},{:?},{:?}), p2=(joined={peer2_joined},ckpt_frame={peer2_ckpt_frame:?},{:?},{:?},{:?})",
            sess0.current_frame(),
            sess0.status(),
            sess0.frontier().committed(),
            sess1.current_frame(),
            sess1.status(),
            sess1.frontier().committed(),
            sess2.current_frame(),
            sess2.status(),
            sess2.frontier().committed(),
        );
        sim_ms += dt_ms;
        let now = Timestamp::from_millis(sim_ms);

        // Inject dynamic mid-match path-MTU shrink down to 48 bytes!
        if !mtu_shrunk && sess0.current_frame().get() >= total_ticks / 3 {
            let _ = net.set_max_unreliable_payload(&drv0, s0_to_1, 48);
            let _ = net.set_max_unreliable_payload(&drv1, s1_to_0, 48);
            mtu_shrunk = true;
        }

        // Poll inbound packets on Peer 0 and Peer 1 (from each other AND from Peer 2's InputAcks!).
        let poll_peer = |drv: &mut SimDriver,
                         sess: &mut DeterministicSession<_, ChaosInput>,
                         main_session: SessionId,
                         main_ack: &mut PeerInputAckState,
                         p2_ack: &mut PeerInputAckState| {
            let mut evs = Vec::new();
            let _ = drv.poll(now, &mut evs, PollBudget::default());
            for ev in evs {
                if let TransportEvent::Message(msg) = ev {
                    match msg.payload.first().copied() {
                        Some(WIRE_TAG_INPUT_BUNDLE) => {
                            let (p, items) = decode_input_bundle(&msg.payload);
                            for (f, inp) in items {
                                let _ = sess.receive_remote_input(p, f, inp);
                            }
                        }
                        Some(WIRE_TAG_FAST_ACK) => {
                            if let Some(rest) = msg.payload.get(2..)
                                && let Ok(ack) = FastAckMessage::decode(rest)
                            {
                                if msg.session == main_session {
                                    main_ack.apply_ack(BeforeFrame::ZERO, ack);
                                } else {
                                    p2_ack.apply_ack(BeforeFrame::ZERO, ack);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        };
        poll_peer(
            &mut drv0,
            &mut sess0,
            s0_to_1,
            &mut ack_from_1,
            &mut ack0_from_2,
        );
        poll_peer(
            &mut drv1,
            &mut sess1,
            s1_to_0,
            &mut ack_from_0,
            &mut ack1_from_2,
        );

        // Poll Peer 2 (receives BARYXWLD v1 checkpoint over Lane::ReliableBulk + wire input bundles).
        events.clear();
        let _ = drv2.poll(now, &mut events, PollBudget::default());
        for ev in events.drain(..) {
            if let TransportEvent::Message(msg) = ev {
                match msg.payload.first().copied() {
                    Some(WIRE_TAG_CHECKPOINT) if msg.lane == Lane::ReliableBulk => {
                        let token = u64::from_le_bytes(msg.payload[1..9].try_into().unwrap());
                        let origin =
                            BeforeFrame(u64::from_le_bytes(msg.payload[9..17].try_into().unwrap()));
                        let running_prefix: [u8; 32] = msg.payload[17..49].try_into().unwrap();
                        let shared_anchor = CheckpointAnchor {
                            basis: ChecksumBasis {
                                token,
                                origin_frame: origin,
                            },
                            running_prefix,
                        };
                        let installed = sess2
                            .apply_portable_checkpoint(
                                &mut host2,
                                &msg.payload[49..],
                                Some(shared_anchor),
                                CheckpointDelayPolicy::JoinAsObserver,
                                &mut sink,
                            )
                            .unwrap();
                        assert_eq!(Some(installed), peer2_ckpt_frame);
                        peer2_joined = true;
                        for (p, f, inp) in peer2_early_wire_inputs.drain(..) {
                            if f >= installed {
                                let _ = sess2.receive_remote_input(p, f, inp);
                            }
                        }
                    }
                    Some(WIRE_TAG_INPUT_BUNDLE) => {
                        let (p, items) = decode_input_bundle(&msg.payload);
                        for (f, inp) in items {
                            if peer2_joined {
                                let _ = sess2.receive_remote_input(p, f, inp);
                            } else {
                                peer2_early_wire_inputs.push((p, f, inp));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        // Submit local inputs & advance Peer 0 and Peer 1.
        if sess0.current_frame().get() < total_ticks {
            let f0 = sess0.current_frame().get();
            if let Ok((target_f, inp)) = sess0.submit_local_input(sample_player_input(0, f0)) {
                p0_bridge_hist.insert(target_f, inp);
            }
            let _ = sess0.execute_advance(&mut host0, &pred, &mut sink).unwrap();
        } else {
            let _ = sess0
                .execute_reconcile(&mut host0, &pred, &mut sink)
                .unwrap();
        }
        if sess1.current_frame().get() < total_ticks {
            let f1 = sess1.current_frame().get();
            if let Ok((target_f, inp)) = sess1.submit_local_input(sample_player_input(1, f1)) {
                p1_bridge_hist.insert(target_f, inp);
            }
            let _ = sess1.execute_advance(&mut host1, &pred, &mut sink).unwrap();
        } else {
            let _ = sess1
                .execute_reconcile(&mut host1, &pred, &mut sink)
                .unwrap();
        }

        // Mid-match hot-join trigger: export a GUARANTEED-SETTLED (non-speculative) `BARYXWLD v1`
        // checkpoint from `SnapshotRing[committed + 1]` WITHOUT pausing live prediction!
        if peer2_ckpt_frame.is_none()
            && sess0
                .frontier()
                .committed()
                .is_some_and(|c| c.get() >= hot_join_tick)
        {
            let mut ckpt_bytes = Vec::new();
            let (ckpt_f, anchor) = sess0
                .export_portable_checkpoint(&mut host0, &mut ckpt_bytes, &mut sink)
                .unwrap();
            drv0.try_send(
                s0_to_2,
                encode_checkpoint_envelope(anchor, &ckpt_bytes),
                now,
            )
            .unwrap();
            peer2_ckpt_frame = Some(ckpt_f);
        }

        // Advance Peer 2 purely from wire-received inputs + rollbacks, sending back InputAcks!
        if peer2_joined {
            if sess2.current_frame().get() < total_ticks {
                let _ = sess2.execute_advance(&mut host2, &pred, &mut sink).unwrap();
            } else {
                let _ = sess2
                    .execute_reconcile(&mut host2, &pred, &mut sink)
                    .unwrap();
            }
            if let Some(ack0) = sess2.build_input_ack_for(0, 1) {
                let _ = drv2.try_send(s2_to_0, encode_fast_ack_envelope(2, ack0), now);
            }
            if let Some(ack1) = sess2.build_input_ack_for(1, 1) {
                let _ = drv2.try_send(s2_to_1, encode_fast_ack_envelope(2, ack1), now);
            }
        }

        // Transmit MTU-adaptive Mode A input bundles + semantic `InputAck` on `Lane::UnreliableFast`.
        let send_peer_traffic = |drv: &mut SimDriver,
                                 session_id: SessionId,
                                 local_player: usize,
                                 remote_player: usize,
                                 sess: &DeterministicSession<_, ChaosInput>,
                                 peer_ack: &PeerInputAckState| {
            let caps = drv.capabilities(session_id).unwrap();
            let limits = drv.payload_limits(session_id).unwrap();
            let source = if local_player == 0 {
                &p0_bridge_hist
            } else {
                &p1_bridge_hist
            };
            let mut selected = Vec::new();
            pack_adaptive_input_bundle_into(
                source.iter(),
                BeforeFrame::ZERO,
                peer_ack,
                &caps,
                InputBundleLimits {
                    desired_redundancy: preset0.desired_input_redundancy,
                    max_payload_bytes: limits.max_unreliable_payload,
                    header_bytes: 4,
                },
                |_| 12,
                &mut selected,
            );
            let bundle: Vec<_> = selected
                .into_iter()
                .filter_map(|f| source.get(&f).map(|v| (f, *v)))
                .collect();
            if !bundle.is_empty() {
                let bytes = encode_input_bundle(local_player as u8, &bundle);
                let _ = drv.try_send(session_id, OutboundMessage::fast_input(bytes, None), now);
            }
            if let Some(ack) = sess.build_input_ack_for(remote_player, 1) {
                let _ = drv.try_send(
                    session_id,
                    encode_fast_ack_envelope(local_player as u8, ack),
                    now,
                );
            }
        };

        send_peer_traffic(&mut drv0, s0_to_1, 0, 1, &sess0, &ack_from_1);
        send_peer_traffic(&mut drv1, s1_to_0, 1, 0, &sess1, &ack_from_0);

        // Stream wire bridge inputs to hot-joining Peer 2 using real `InputAck` gap-repair!
        if let Some(ckpt_f) = peer2_ckpt_frame {
            for (drv, sid, lp, hist, p2_ack) in [
                (&mut drv0, s0_to_2, 0u8, &p0_bridge_hist, &ack0_from_2),
                (&mut drv1, s1_to_2, 1u8, &p1_bridge_hist, &ack1_from_2),
            ] {
                let caps = drv.capabilities(sid).unwrap();
                let limits = drv.payload_limits(sid).unwrap();
                let source = hist;
                let mut selected = Vec::new();
                pack_adaptive_input_bundle_into(
                    source.iter(),
                    ckpt_f,
                    p2_ack,
                    &caps,
                    InputBundleLimits {
                        desired_redundancy: 8,
                        max_payload_bytes: limits.max_unreliable_payload,
                        header_bytes: 4,
                    },
                    |_| 12,
                    &mut selected,
                );
                let bundle: Vec<_> = selected
                    .into_iter()
                    .filter_map(|f| source.get(&f).map(|v| (f, *v)))
                    .collect();
                if !bundle.is_empty() {
                    let _ = drv.try_send(
                        sid,
                        OutboundMessage::fast_input(encode_input_bundle(lp, &bundle), None),
                        now,
                    );
                }
            }
        }

        drv0.flush(now);
        drv1.flush(now);
        drv2.flush(now);
    }

    // Final catch-up reconcile on all 3 peers until all frames `< total_ticks` are confirmed.
    for _ in 0..300 {
        sim_ms += dt_ms;
        let now = Timestamp::from_millis(sim_ms);
        for (drv, sess, main_sid, main_ack, p2_ack) in [
            (
                &mut drv0,
                &mut sess0,
                s0_to_1,
                &mut ack_from_1,
                &mut ack0_from_2,
            ),
            (
                &mut drv1,
                &mut sess1,
                s1_to_0,
                &mut ack_from_0,
                &mut ack1_from_2,
            ),
        ] {
            events.clear();
            let _ = drv.poll(now, &mut events, PollBudget::default());
            for ev in events.drain(..) {
                if let TransportEvent::Message(msg) = ev {
                    match msg.payload.first().copied() {
                        Some(WIRE_TAG_INPUT_BUNDLE) => {
                            let (p, items) = decode_input_bundle(&msg.payload);
                            for (f, inp) in items {
                                let _ = sess.receive_remote_input(p, f, inp);
                            }
                        }
                        Some(WIRE_TAG_FAST_ACK) => {
                            if let Some(rest) = msg.payload.get(2..)
                                && let Ok(a) = FastAckMessage::decode(rest)
                            {
                                if msg.session == main_sid {
                                    main_ack.apply_ack(BeforeFrame::ZERO, a);
                                } else {
                                    p2_ack.apply_ack(BeforeFrame::ZERO, a);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        events.clear();
        let _ = drv2.poll(now, &mut events, PollBudget::default());
        for ev in events.drain(..) {
            if let TransportEvent::Message(msg) = ev
                && msg.payload.first().copied() == Some(WIRE_TAG_INPUT_BUNDLE)
            {
                let (p, items) = decode_input_bundle(&msg.payload);
                for (f, inp) in items {
                    let _ = sess2.receive_remote_input(p, f, inp);
                }
            }
        }
        let _ = sess0
            .execute_reconcile(&mut host0, &pred, &mut sink)
            .unwrap();
        let _ = sess1
            .execute_reconcile(&mut host1, &pred, &mut sink)
            .unwrap();
        let _ = sess2
            .execute_reconcile(&mut host2, &pred, &mut sink)
            .unwrap();
        if sess0.frontier().committed() == Some(CompletedTick(total_ticks - 1))
            && sess1.frontier().committed() == Some(CompletedTick(total_ticks - 1))
            && sess2.frontier().committed() == Some(CompletedTick(total_ticks - 1))
        {
            break;
        }
        for (drv, sid, lp, rp, sess, pack) in [
            (&mut drv0, s0_to_1, 0usize, 1usize, &sess0, &ack_from_1),
            (&mut drv1, s1_to_0, 1usize, 0usize, &sess1, &ack_from_0),
        ] {
            let caps = drv.capabilities(sid).unwrap();
            let limits = drv.payload_limits(sid).unwrap();
            let source = if lp == 0 {
                &p0_bridge_hist
            } else {
                &p1_bridge_hist
            };
            let mut selected = Vec::new();
            pack_adaptive_input_bundle_into(
                source.iter(),
                BeforeFrame::ZERO,
                pack,
                &caps,
                InputBundleLimits {
                    desired_redundancy: 6,
                    max_payload_bytes: limits.max_unreliable_payload,
                    header_bytes: 4,
                },
                |_| 12,
                &mut selected,
            );
            let bundle: Vec<_> = selected
                .into_iter()
                .filter_map(|f| source.get(&f).map(|v| (f, *v)))
                .collect();
            if !bundle.is_empty() {
                let _ = drv.try_send(
                    sid,
                    OutboundMessage::fast_input(encode_input_bundle(lp as u8, &bundle), None),
                    now,
                );
            }
            if let Some(ack) = sess.build_input_ack_for(rp, 1) {
                let _ = drv.try_send(sid, encode_fast_ack_envelope(lp as u8, ack), now);
            }
        }
        if let Some(ckpt_f) = peer2_ckpt_frame {
            for (drv, sid, lp, hist, p2_ack) in [
                (&mut drv0, s0_to_2, 0u8, &p0_bridge_hist, &ack0_from_2),
                (&mut drv1, s1_to_2, 1u8, &p1_bridge_hist, &ack1_from_2),
            ] {
                let caps = drv.capabilities(sid).unwrap();
                let limits = drv.payload_limits(sid).unwrap();
                let source = hist;
                let mut selected = Vec::new();
                pack_adaptive_input_bundle_into(
                    source.iter(),
                    ckpt_f,
                    p2_ack,
                    &caps,
                    InputBundleLimits {
                        desired_redundancy: 8,
                        max_payload_bytes: limits.max_unreliable_payload,
                        header_bytes: 4,
                    },
                    |_| 12,
                    &mut selected,
                );
                let bundle: Vec<_> = selected
                    .into_iter()
                    .filter_map(|f| source.get(&f).map(|v| (f, *v)))
                    .collect();
                if !bundle.is_empty() {
                    let _ = drv.try_send(
                        sid,
                        OutboundMessage::fast_input(encode_input_bundle(lp, &bundle), None),
                        now,
                    );
                }
            }
        }
        if let Some(ack0) = sess2.build_input_ack_for(0, 1) {
            let _ = drv2.try_send(s2_to_0, encode_fast_ack_envelope(2, ack0), now);
        }
        if let Some(ack1) = sess2.build_input_ack_for(1, 1) {
            let _ = drv2.try_send(s2_to_1, encode_fast_ack_envelope(2, ack1), now);
        }
        drv0.flush(now);
        drv1.flush(now);
        drv2.flush(now);
    }

    let final_tick = CompletedTick(total_ticks - 1);
    assert_eq!(
        sess0.frontier().committed(),
        Some(final_tick),
        "Peer 0 did not commit final tick"
    );
    assert_eq!(
        sess1.frontier().committed(),
        Some(final_tick),
        "Peer 1 did not commit final tick"
    );
    let ckpt_f = peer2_ckpt_frame.expect("Peer 2 must have joined via portable checkpoint");
    if ckpt_f.get() < total_ticks {
        assert_eq!(
            sess2.frontier().committed(),
            Some(final_tick),
            "Hot-joined Peer 2 did not commit final tick"
        );
    } else {
        assert!(
            sess2.is_live_world_settled(),
            "End-of-match hot-joined Peer 2 must be settled"
        );
    }

    let d0 = host0.state_digest().unwrap();
    let d1 = host1.state_digest().unwrap();
    let d2 = host2.state_digest().unwrap();
    assert_eq!(
        d0, d1,
        "Peer 0 and Peer 1 diverged under bad-network chaos!"
    );
    assert_eq!(
        d0, d2,
        "Hot-joined Peer 2 (BARYXWLD v1) diverged from Peer 0!"
    );
    assert_eq!(host0.stage_digests(), host1.stage_digests());
    if ckpt_f.get() < total_ticks {
        assert_eq!(host0.stage_digests(), host2.stage_digests());
    }

    // Verify full SettledPrefixLog cumulative prefix parity across all 3 peers including hot-join!
    let p0_prefix = sess0.settled_log().running_prefix();
    let p1_prefix = sess1.settled_log().running_prefix();
    let p2_prefix = sess2.settled_log().running_prefix();
    assert_eq!(p0_prefix, p1_prefix);
    assert_eq!(p0_prefix, p2_prefix);
    if ckpt_f.get() < total_ticks {
        assert_eq!(
            sess2
                .settled_log()
                .get(final_tick)
                .unwrap()
                .cumulative_prefix,
            p0_prefix
        );
    }

    let tel0 = drv0
        .telemetry(s0_to_1, Timestamp::from_millis(sim_ms))
        .unwrap();
    let tel1 = drv1
        .telemetry(s1_to_0, Timestamp::from_millis(sim_ms))
        .unwrap();
    for lane_t in tel0.lanes.iter().chain(tel1.lanes.iter()) {
        assert_eq!(lane_t.software_retransmits, 0, "Zero Double-ARQ violated!");
    }

    println!(
        "PASS chaos_arena_3d: ticks={total_ticks}, hot_join_tick={hot_join_tick}, mtu_shrunk={mtu_shrunk}, \
         replays(p0={}, p1={}, p2={}), max_lost_run(p0={}, p1={}), software_retransmits=0, \
         blake3={:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}..",
        sess0.total_replay_steps(),
        sess1.total_replay_steps(),
        sess2.total_replay_steps(),
        tel0.max_consecutive_lost_run,
        tel1.max_consecutive_lost_run,
        d0[0],
        d0[1],
        d0[2],
        d0[3],
        d0[4],
        d0[5],
        d0[6],
        d0[7],
    );

    sess0.close(&mut host0);
    sess1.close(&mut host1);
    sess2.close(&mut host2);
}
