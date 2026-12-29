//! VOPR-style Mode A Deterministic Simulation Testing (DST) chaos fuzzer.
//!
//! Drives multi-peer `DeterministicSession` + `BaryxHost3d` over impaired `SimNet` links with
//! randomized Gilbert-Elliott bursts, dynamic MTU shrink, `BARYXWLD v1` hot-join, and
//! transactional backend fault injection, asserting bit-exact `SettledPrefixLog` and
//! `state_digest()` parity against a zero-latency ground-truth reference simulation.

use std::collections::BTreeMap;

use baryx_3d::{
    BodyDesc3d, Box3d, HalfSpace3d, PhysicsError, Shape3d, ShapeDesc3d, Sphere3d, Vec3, World3d,
};
use reelback::ArenaRollbackPreset;
use reelback::core::{
    AbortDisposition, BeforeFrame, CheckpointAnchor, CheckpointDelayPolicy, ChecksumBasis,
    CompletedTick, DeterministicSession, EntityKey, FastAckMessage, InputBundleLimits, Lane,
    NetworkEntityId, NoopTelemetrySink, OutboundMessage, PeerInputAckState, PollBudget,
    RepeatLastInputPredictor, RollbackBackend, SessionId, SessionStatus, Timestamp,
    TransportDriver, TransportEvent, pack_adaptive_input_bundle_into,
};
use reelback::wire::{BitReader, BitWriter};
use reelback_baryx::{
    BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d, StepContext,
};
use reelback_simnet::{LinkProfile, SimDriver, SimNetwork, SplitMix64};

const TAG_INPUT: u8 = 1;
const TAG_ACK: u8 = 2;
const TAG_CKPT: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DstInput {
    pub fx: i8,
    pub fz: i8,
}

pub struct DstPhysicsDriver;

impl BaryxSimDriver<Dim3d> for DstPhysicsDriver {
    type Input = DstInput;
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d>,
        _frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
        _ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), PhysicsError> {
        for (p_idx, inp) in inputs.iter().enumerate() {
            if let Some(net_id) = NetworkEntityId::new((p_idx + 1) as u64) {
                let key = EntityKey::new(net_id, 0);
                if let Some(id) = step.body_id(key) {
                    let _ = step.world_mut().apply_force(
                        id,
                        Vec3::new(f32::from(inp.fx) * 0.6, 0.0, f32::from(inp.fz) * 0.6),
                    );
                }
            }
        }
        step.world_mut().step(dt)
    }
}

pub fn build_dst_host() -> BaryxHost3d<DstPhysicsDriver> {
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

    let mut host = BaryxHost3d::new(world, DstPhysicsDriver, 1.0 / 60.0);
    // 2 player spheres + 6 dynamic crates for collisions & cascades.
    for p in 0..2u64 {
        let key = EntityKey::new(NetworkEntityId::new(p + 1).unwrap(), 0);
        let id = host
            .create_replicated_body(
                key,
                BodyDesc3d::dynamic_at(Vec3::new(-2.0 + p as f32 * 4.0, 0.6, 0.0)),
            )
            .unwrap();
        host.world_mut()
            .attach_shape(
                id,
                ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(0.5).unwrap())),
            )
            .unwrap();
    }
    for c in 0..6u64 {
        let key = EntityKey::new(NetworkEntityId::new(10 + c).unwrap(), 0);
        let x = -2.5 + (c % 3) as f32 * 2.5;
        let z = 2.0 + (c / 3) as f32 * 2.0;
        let id = host
            .create_replicated_body(key, BodyDesc3d::dynamic_at(Vec3::new(x, 0.55, z)))
            .unwrap();
        host.world_mut()
            .attach_shape(
                id,
                ShapeDesc3d::new(Shape3d::Box(Box3d::try_new(Vec3::splat(0.45)).unwrap())),
            )
            .unwrap();
    }
    host.reserve_capacity_parity(BaryxCapacityParity {
        bodies: 32,
        shapes: 64,
        pairs: 128,
        pages: 32,
    })
    .unwrap();
    host
}

fn gen_input_schedule(seed: u64, ticks: u64) -> Vec<[DstInput; 2]> {
    let mut rng = SplitMix64::new(seed ^ 0x4D4F_4445_4100_0001);
    let mut out = Vec::with_capacity(ticks as usize);
    let mut p0 = DstInput::default();
    let mut p1 = DstInput::default();
    for t in 0..ticks {
        if t % 5 == 0 {
            p0 = DstInput {
                fx: (rng.range_inclusive(120) as i32 - 60) as i8,
                fz: (rng.range_inclusive(120) as i32 - 60) as i8,
            };
        }
        if t % 7 == 0 {
            p1 = DstInput {
                fx: (rng.range_inclusive(120) as i32 - 60) as i8,
                fz: (rng.range_inclusive(120) as i32 - 60) as i8,
            };
        }
        out.push([p0, p1]);
    }
    out
}

fn encode_bundle(player: u8, bundle: &[(BeforeFrame, DstInput)]) -> Vec<u8> {
    let mut buf = vec![0u8; 12 + bundle.len() * 10];
    let mut w = BitWriter::new(&mut buf);
    w.write_bits(u32::from(TAG_INPUT), 8).unwrap();
    w.write_bits(u32::from(player), 8).unwrap();
    w.write_bits(bundle.len() as u32, 8).unwrap();
    for &(f, inp) in bundle {
        w.write_bits_u64(f.get(), 64).unwrap();
        w.write_bits(u32::from(inp.fx as u8), 8).unwrap();
        w.write_bits(u32::from(inp.fz as u8), 8).unwrap();
    }
    let len = w.finish().unwrap();
    buf.truncate(len);
    buf
}

fn decode_bundle(bytes: &[u8]) -> (usize, Vec<(BeforeFrame, DstInput)>) {
    let mut r = BitReader::new(bytes);
    assert_eq!(r.read_bits(8).unwrap() as u8, TAG_INPUT);
    let player = r.read_bits(8).unwrap() as usize;
    let count = r.read_bits(8).unwrap() as usize;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let frame = BeforeFrame(r.read_bits_u64(64).unwrap());
        let fx = r.read_bits(8).unwrap() as u8 as i8;
        let fz = r.read_bits(8).unwrap() as u8 as i8;
        items.push((frame, DstInput { fx, fz }));
    }
    r.finish().unwrap();
    (player, items)
}

fn encode_ack(player: u8, ack: FastAckMessage) -> OutboundMessage {
    let inner = ack.into_fast_message().unwrap();
    assert_eq!(inner.lane, Lane::UnreliableFast);
    let mut payload = Vec::with_capacity(2 + inner.payload.len());
    payload.push(TAG_ACK);
    payload.push(player);
    payload.extend_from_slice(&inner.payload);
    OutboundMessage::fast_input(payload, None)
}

fn encode_ckpt(anchor: CheckpointAnchor, ckpt: &[u8]) -> OutboundMessage {
    let mut payload = Vec::with_capacity(1 + 48 + ckpt.len());
    payload.push(TAG_CKPT);
    payload.extend_from_slice(&anchor.basis.token.to_le_bytes());
    payload.extend_from_slice(&anchor.basis.origin_frame.get().to_le_bytes());
    payload.extend_from_slice(&anchor.running_prefix);
    payload.extend_from_slice(ckpt);
    OutboundMessage::reliable_bulk(payload)
}

/// Runs a full Mode A match over a given `LinkProfile` (with optional mid-match MTU shrink and
/// Peer 2 `BARYXWLD v1` hot-join) and asserts bit-exact parity against zero-latency ground truth.
#[track_caller]
pub fn run_mode_a_seed(
    seed: u64,
    ticks: u64,
    profile: LinkProfile,
    inject_mtu_shrink: bool,
    inject_hot_join: bool,
) {
    let schedule = gen_input_schedule(seed, ticks);
    let match_seed = seed ^ 0xCAFE_0001;

    // 1. Ground-truth zero-latency reference simulation (no network, no rollback).
    let preset_ref = ArenaRollbackPreset::try_arena_rollback(2, 0, match_seed).unwrap();
    let mut ref_host = build_dst_host();
    let mut ref_sess: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset_ref.rollback, DstInput::default()).unwrap();
    ref_sess.initialize(&mut ref_host, match_seed).unwrap();
    let mut ref_p0_inputs = BTreeMap::new();
    let mut ref_p1_inputs = BTreeMap::new();
    let init_sent: Vec<(BeforeFrame, DstInput)> = (0..u64::from(ref_sess.input_delay()))
        .map(|i| (BeforeFrame(i), DstInput::default()))
        .collect();
    for (f, i) in init_sent {
        ref_p0_inputs.insert(f, i);
        ref_p1_inputs.insert(f, DstInput::default());
        let _ = ref_sess.receive_remote_input(1, f, DstInput::default());
    }
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;
    for t in 0..ticks {
        let pair = schedule[t as usize];
        let (f, _) = ref_sess.submit_local_input(pair[0]).unwrap();
        ref_p0_inputs.insert(f, pair[0]);
        ref_p1_inputs.insert(f, pair[1]);
        let _ = ref_sess.receive_remote_input(1, f, pair[1]);
        ref_sess
            .execute_advance(&mut ref_host, &pred, &mut sink)
            .unwrap();
    }
    let _ = ref_sess
        .execute_reconcile(&mut ref_host, &pred, &mut sink)
        .unwrap();
    let expected_digest = ref_host.state_digest().unwrap();
    let expected_prefix = ref_sess.settled_log().running_prefix();
    assert_eq!(
        ref_sess.frontier().committed(),
        Some(CompletedTick(ticks - 1))
    );

    // 2. Networked 3-peer Mode A chaos run over SimNet.
    let net = SimNetwork::new(seed ^ 0x51AA_A001);
    let mut drv0 = net.create_endpoint();
    let mut drv1 = net.create_endpoint();
    let mut drv2 = net.create_endpoint();
    let (s01, s10) = net
        .try_connect_pair(&drv0, &drv1, profile, profile)
        .unwrap();
    let (s02, s20) = net
        .try_connect_pair(&drv0, &drv2, profile, profile)
        .unwrap();
    let (s12, s21) = net
        .try_connect_pair(&drv1, &drv2, profile, profile)
        .unwrap();

    let preset0 = ArenaRollbackPreset::try_arena_rollback(2, 0, match_seed).unwrap();
    let preset1 = ArenaRollbackPreset::try_arena_rollback(2, 1, match_seed).unwrap();
    let mut host0 = build_dst_host();
    let mut host1 = build_dst_host();
    let mut host2 = build_dst_host();

    let mut sess0: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset0.rollback, DstInput::default()).unwrap();
    let mut sess1: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset1.rollback, DstInput::default()).unwrap();
    let mut sess2: DeterministicSession<_, _, ()> =
        DeterministicSession::new(preset0.rollback, DstInput::default()).unwrap();
    sess0.initialize(&mut host0, match_seed).unwrap();
    sess1.initialize(&mut host1, match_seed).unwrap();

    let mut ack_from_1 = PeerInputAckState::default();
    let mut ack_from_0 = PeerInputAckState::default();
    let mut ack0_from_2 = PeerInputAckState::default();
    let mut ack1_from_2 = PeerInputAckState::default();
    let mut p0_bridge: BTreeMap<BeforeFrame, DstInput> = (0..u64::from(sess0.input_delay()))
        .map(|i| (BeforeFrame(i), DstInput::default()))
        .collect();
    let mut p1_bridge: BTreeMap<BeforeFrame, DstInput> = (0..u64::from(sess1.input_delay()))
        .map(|i| (BeforeFrame(i), DstInput::default()))
        .collect();

    let mut peer2_joined = !inject_hot_join;
    let mut peer2_ckpt_frame: Option<BeforeFrame> = None;
    let mut peer2_early: Vec<(usize, BeforeFrame, DstInput)> = Vec::new();
    let mut mtu_shrunk = false;
    let mut evs = Vec::new();
    for d in [&mut drv0, &mut drv1, &mut drv2] {
        evs.clear();
        let _ = d.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    }

    let hot_join_tick = ticks / 2;
    let mut sim_ms = 0u64;
    let mut iters = 0u64;
    let max_iters = ticks.saturating_mul(25).max(1_500);

    let poll_main = |drv: &mut SimDriver,
                     now: Timestamp,
                     sess: &mut DeterministicSession<_, DstInput>,
                     main_sid: SessionId,
                     main_ack: &mut PeerInputAckState,
                     p2_ack: &mut PeerInputAckState| {
        let mut buf = Vec::new();
        let _ = drv.poll(now, &mut buf, PollBudget::default());
        for ev in buf {
            if let TransportEvent::Message(msg) = ev {
                match msg.payload.first().copied() {
                    Some(TAG_INPUT) => {
                        let (p, items) = decode_bundle(&msg.payload);
                        for (f, inp) in items {
                            let _ = sess.receive_remote_input(p, f, inp);
                        }
                    }
                    Some(TAG_ACK) => {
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
    };

    while sess0.frontier().committed() != Some(CompletedTick(ticks - 1))
        || sess1.frontier().committed() != Some(CompletedTick(ticks - 1))
        || (inject_hot_join
            && (!peer2_joined
                || (peer2_ckpt_frame.is_some_and(|f| f.get() < ticks)
                    && sess2.frontier().committed() != Some(CompletedTick(ticks - 1)))
                || (peer2_ckpt_frame.is_some_and(|f| f.get() >= ticks)
                    && !sess2.is_live_world_settled())))
    {
        iters += 1;
        assert!(
            iters < max_iters,
            "Mode A DST failed to converge (REELBACK_DST_SEED=0x{seed:016x}): p0={:?}/{:?}, p1={:?}/{:?}, p2_joined={peer2_joined}, p2={:?}/{:?}",
            sess0.current_frame(),
            sess0.frontier().committed(),
            sess1.current_frame(),
            sess1.frontier().committed(),
            sess2.current_frame(),
            sess2.frontier().committed(),
        );
        sim_ms += 16;
        let now = Timestamp::from_millis(sim_ms);

        if inject_mtu_shrink && !mtu_shrunk && sess0.current_frame().get() >= ticks / 3 {
            let _ = net.set_max_unreliable_payload(&drv0, s01, 48);
            let _ = net.set_max_unreliable_payload(&drv1, s10, 48);
            mtu_shrunk = true;
        }

        poll_main(
            &mut drv0,
            now,
            &mut sess0,
            s01,
            &mut ack_from_1,
            &mut ack0_from_2,
        );
        poll_main(
            &mut drv1,
            now,
            &mut sess1,
            s10,
            &mut ack_from_0,
            &mut ack1_from_2,
        );

        if inject_hot_join {
            evs.clear();
            let _ = drv2.poll(now, &mut evs, PollBudget::default());
            for ev in evs.drain(..) {
                if let TransportEvent::Message(msg) = ev {
                    match msg.payload.first().copied() {
                        Some(TAG_CKPT) if msg.lane == Lane::ReliableBulk => {
                            let token = u64::from_le_bytes(msg.payload[1..9].try_into().unwrap());
                            let origin = BeforeFrame(u64::from_le_bytes(
                                msg.payload[9..17].try_into().unwrap(),
                            ));
                            let running_prefix: [u8; 32] = msg.payload[17..49].try_into().unwrap();
                            let anchor = CheckpointAnchor {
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
                                    Some(anchor),
                                    CheckpointDelayPolicy::JoinAsObserver,
                                    &mut sink,
                                )
                                .unwrap();
                            assert_eq!(Some(installed), peer2_ckpt_frame);
                            peer2_joined = true;
                            for (p, f, inp) in peer2_early.drain(..) {
                                if f >= installed {
                                    let _ = sess2.receive_remote_input(p, f, inp);
                                }
                            }
                        }
                        Some(TAG_INPUT) => {
                            let (p, items) = decode_bundle(&msg.payload);
                            for (f, inp) in items {
                                if peer2_joined {
                                    let _ = sess2.receive_remote_input(p, f, inp);
                                } else {
                                    peer2_early.push((p, f, inp));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if sess0.current_frame().get() < ticks {
            let f0 = sess0.current_frame().get() as usize;
            if let Ok((tf, inp)) = sess0.submit_local_input(schedule[f0][0]) {
                p0_bridge.insert(tf, inp);
            }
            let _ = sess0.execute_advance(&mut host0, &pred, &mut sink).unwrap();
        } else {
            let _ = sess0
                .execute_reconcile(&mut host0, &pred, &mut sink)
                .unwrap();
        }
        if sess1.current_frame().get() < ticks {
            let f1 = sess1.current_frame().get() as usize;
            if let Ok((tf, inp)) = sess1.submit_local_input(schedule[f1][1]) {
                p1_bridge.insert(tf, inp);
            }
            let _ = sess1.execute_advance(&mut host1, &pred, &mut sink).unwrap();
        } else {
            let _ = sess1
                .execute_reconcile(&mut host1, &pred, &mut sink)
                .unwrap();
        }

        if inject_hot_join
            && peer2_ckpt_frame.is_none()
            && sess0
                .frontier()
                .committed()
                .is_some_and(|c| c.get() >= hot_join_tick)
        {
            let mut ckpt_bytes = Vec::new();
            let (ckpt_f, anchor) = sess0
                .export_portable_checkpoint(&mut host0, &mut ckpt_bytes, &mut sink)
                .unwrap();
            drv0.try_send(s02, encode_ckpt(anchor, &ckpt_bytes), now)
                .unwrap();
            peer2_ckpt_frame = Some(ckpt_f);
        }

        if inject_hot_join && peer2_joined {
            if sess2.current_frame().get() < ticks {
                let _ = sess2.execute_advance(&mut host2, &pred, &mut sink).unwrap();
            } else {
                let _ = sess2
                    .execute_reconcile(&mut host2, &pred, &mut sink)
                    .unwrap();
            }
            if let Some(a0) = sess2.build_input_ack_for(0, 1) {
                let _ = drv2.try_send(s20, encode_ack(2, a0), now);
            }
            if let Some(a1) = sess2.build_input_ack_for(1, 1) {
                let _ = drv2.try_send(s21, encode_ack(2, a1), now);
            }
        }

        for (drv, sid, lp, rp, sess, pack) in [
            (&mut drv0, s01, 0u8, 1usize, &sess0, &ack_from_1),
            (&mut drv1, s10, 1u8, 0usize, &sess1, &ack_from_0),
        ] {
            let caps = drv.capabilities(sid).unwrap();
            let limits = drv.payload_limits(sid).unwrap();
            let source = if lp == 0 { &p0_bridge } else { &p1_bridge };
            let mut selected = Vec::new();
            pack_adaptive_input_bundle_into(
                source.iter(),
                BeforeFrame::ZERO,
                pack,
                &caps,
                InputBundleLimits {
                    desired_redundancy: preset0.desired_input_redundancy,
                    max_payload_bytes: limits.max_unreliable_payload,
                    header_bytes: 4,
                },
                |_| 10,
                &mut selected,
            );
            let bundle: Vec<_> = selected
                .into_iter()
                .filter_map(|f| source.get(&f).map(|v| (f, *v)))
                .collect();
            if profile.reliable_fallback_mode {
                assert_eq!(caps.effective_input_redundancy(4), 1);
            }
            if !bundle.is_empty() {
                let _ = drv.try_send(
                    sid,
                    OutboundMessage::fast_input(encode_bundle(lp, &bundle), None),
                    now,
                );
            }
            if let Some(ack) = sess.build_input_ack_for(rp, 1) {
                let _ = drv.try_send(sid, encode_ack(lp, ack), now);
            }
        }

        if inject_hot_join && let Some(ckpt_f) = peer2_ckpt_frame {
            for (drv, sid, lp, hist, p2_ack) in [
                (&mut drv0, s02, 0u8, &p0_bridge, &ack0_from_2),
                (&mut drv1, s12, 1u8, &p1_bridge, &ack1_from_2),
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
                    |_| 10,
                    &mut selected,
                );
                let bundle: Vec<_> = selected
                    .into_iter()
                    .filter_map(|f| source.get(&f).map(|v| (f, *v)))
                    .collect();
                if !bundle.is_empty() {
                    let _ = drv.try_send(
                        sid,
                        OutboundMessage::fast_input(encode_bundle(lp, &bundle), None),
                        now,
                    );
                }
            }
        }

        drv0.flush(now);
        drv1.flush(now);
        drv2.flush(now);
    }

    // Zero Double-ARQ invariant check across every simulated link!
    for (drv, sid) in [(&drv0, s01), (&drv1, s10)] {
        let tel = drv.telemetry(sid, Timestamp::ZERO).unwrap();
        for lane in &tel.lanes {
            assert_eq!(lane.software_retransmits, 0, "zero double-ARQ violated");
        }
    }

    // Bit-exact state digest and settled prefix chain parity vs ground truth!
    assert_eq!(
        host0.state_digest().unwrap(),
        expected_digest,
        "Peer 0 diverged from ground truth (REELBACK_DST_SEED=0x{seed:016x})"
    );
    assert_eq!(
        host1.state_digest().unwrap(),
        expected_digest,
        "Peer 1 diverged from ground truth (REELBACK_DST_SEED=0x{seed:016x})"
    );
    assert_eq!(
        sess0.settled_log().running_prefix(),
        expected_prefix,
        "Peer 0 SettledPrefixLog diverged (REELBACK_DST_SEED=0x{seed:016x})"
    );
    assert_eq!(
        sess1.settled_log().running_prefix(),
        expected_prefix,
        "Peer 1 SettledPrefixLog diverged (REELBACK_DST_SEED=0x{seed:016x})"
    );
    if inject_hot_join {
        assert_eq!(
            host2.state_digest().unwrap(),
            expected_digest,
            "Hot-joined Peer 2 diverged from ground truth (REELBACK_DST_SEED=0x{seed:016x})"
        );
        assert_eq!(
            sess2.settled_log().running_prefix(),
            expected_prefix,
            "Hot-joined Peer 2 SettledPrefixLog diverged (REELBACK_DST_SEED=0x{seed:016x})"
        );
    }
}

/// Fault-injecting wrapper proving transactional rollback rescue preserves exact live state.
struct FaultInjectingHost {
    inner: BaryxHost3d<DstPhysicsDriver>,
    fail_on_step_countdown: Option<u32>,
    fail_rescue: bool,
}

impl RollbackBackend for FaultInjectingHost {
    type Effect = ();
    type Snapshot = <BaryxHost3d<DstPhysicsDriver> as RollbackBackend>::Snapshot;
    type Input = DstInput;
    type Error = BaryxError;

    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        self.inner.tick()
    }

    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        self.inner.capture(slot)
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        if self.fail_rescue {
            return Err(BaryxError::RollbackRescueFailed);
        }
        self.inner.restore(snapshot)
    }

    fn recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>) {
        self.inner.recycle_slot(slot);
    }

    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[Self::Input],
        ctx: &mut reelback::core::StepContext<'_, ()>,
    ) -> Result<(), Self::Error> {
        if let Some(rem) = self.fail_on_step_countdown.as_mut() {
            if *rem == 0 {
                self.fail_on_step_countdown = None;
                return Err(BaryxError::RollbackRescueFailed);
            }
            *rem -= 1;
        }
        self.inner.step(frame, inputs, ctx)
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        self.inner.state_digest()
    }
}

#[test]
fn dst_mode_a_vopr_chaos_parity() {
    for seed in crate::dst_seeds(0xA001_5EED_2026_0001, 10) {
        let mut rng = SplitMix64::new(seed);
        let profile = LinkProfile {
            one_way_latency_us: 20_000 + rng.range_inclusive(60_000),
            jitter_us: 2_000 + rng.range_inclusive(18_000),
            random_loss_ppm: 5_000 + rng.range_inclusive(25_000) as u32,
            burst_enter_ppm: 15_000 + rng.range_inclusive(25_000) as u32,
            burst_exit_ppm: 300_000 + rng.range_inclusive(200_000) as u32,
            burst_loss_ppm: 650_000,
            reorder_ppm: 40_000,
            reorder_extra_delay_us: 20_000,
            duplicate_ppm: 25_000,
            bandwidth_bytes_per_sec: Some(256 * 1024),
            max_unreliable_payload: 1100,
            max_reliable_message: 512 * 1024,
            max_send_queue_bytes: 1024 * 1024,
            reliable_fallback_mode: false,
            ws_backpressure_bytes: 32 * 1024,
        };
        let ticks = 48 + rng.range_inclusive(32);
        let mtu_shrink = rng.next_u64().is_multiple_of(2);
        run_mode_a_seed(seed, ticks, profile, mtu_shrink, true);
    }
}

#[test]
fn dst_mode_a_transactional_fault_rescue_and_fail_closed_poisoning() {
    for seed in crate::dst_seeds(0xA002_FA01_7000_0001, 12) {
        let mut rng = SplitMix64::new(seed);
        let preset = ArenaRollbackPreset::try_arena_rollback(2, 0, seed).unwrap();
        let mut host = FaultInjectingHost {
            inner: build_dst_host(),
            fail_on_step_countdown: None,
            fail_rescue: false,
        };
        let mut sess: DeterministicSession<_, _, ()> =
            DeterministicSession::new(preset.rollback, DstInput::default()).unwrap();
        sess.initialize(&mut host, preset.match_seed).unwrap();
        let pred = RepeatLastInputPredictor;
        let mut sink = NoopTelemetrySink;

        // Advance 6 frames speculatively (strictly below max_prediction=8 while player 1 is delayed).
        for _ in 0..6u64 {
            let inp = DstInput {
                fx: (rng.range_inclusive(80) as i32 - 40) as i8,
                fz: (rng.range_inclusive(80) as i32 - 40) as i8,
            };
            let _ = sess.submit_local_input(inp).unwrap();
            let _ = sess.execute_advance(&mut host, &pred, &mut sink).unwrap();
        }
        let pre_abort_digest = host.state_digest().unwrap();
        let pre_abort_frame = host.tick().unwrap();

        // Feed mispredicted remote input for frame 2 -> forces rollback; inject step fault mid-replay!
        let _ = sess.receive_remote_input(1, BeforeFrame(2), DstInput { fx: 55, fz: -35 });
        host.fail_on_step_countdown = Some((rng.range_inclusive(2)) as u32);
        let abort = sess
            .execute_reconcile(&mut host, &pred, &mut sink)
            .expect_err("injected fault must abort rollback transaction");
        assert!(matches!(
            abort.disposition,
            AbortDisposition::RescuedToPrePlan
        ));
        assert_eq!(sess.status(), SessionStatus::Running);
        assert_eq!(
            host.state_digest().unwrap(),
            pre_abort_digest,
            "rescued host state must match pre-plan state bit-for-bit (seed=0x{seed:016x})"
        );
        assert_eq!(host.tick().unwrap(), pre_abort_frame);

        // Retry cleanly without fault -> succeeds and stays healthy!
        let _ = sess
            .execute_reconcile(&mut host, &pred, &mut sink)
            .expect("retry after clean rescue must succeed");

        // Now inject double-fault (step + rescue restore failure) -> MUST fail closed (Poisoned/Halted)!
        let _ = sess.receive_remote_input(1, BeforeFrame(3), DstInput { fx: -50, fz: 45 });
        host.fail_on_step_countdown = Some(0);
        host.fail_rescue = true;
        let fatal = sess
            .execute_reconcile(&mut host, &pred, &mut sink)
            .expect_err("double-fault must abort");
        assert!(matches!(
            fatal.disposition,
            AbortDisposition::WorldMutated { .. }
        ));
        assert!(matches!(
            sess.status(),
            SessionStatus::Poisoned | SessionStatus::Halted
        ));
    }
}
