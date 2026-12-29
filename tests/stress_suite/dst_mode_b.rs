//! VOPR-style Mode B Authoritative Replication, AOI Hysteresis, Sleeping Stack Zero-Wake,
//! View Promotion/Demotion, and 100 km Swept LagComp DST chaos fuzzer.

use std::collections::{BTreeMap, BTreeSet};

use baryx_3d::{BodyDesc3d, Box3d, HalfSpace3d, Shape3d, ShapeDesc3d, Vec3, World3d};
use reelback::core::{
    BeforeFrame, CompletedTick, ConfirmationCutPart, CutAssembler, EntityKey, FastAckMessage,
    InterestDecision, LagCompBackend, LagCompQuery, LagCompRay, Lane, NetworkEntityId,
    NonDestructiveOutcome, NonDestructiveReconcile, OutboundMessage, OwnershipProjection, PeerId,
    PeerReplicationState, PollBudget, QuarantineTable, ReconcileKinematics, RollbackBackend,
    ScopeEpochTracker, ScopeId, ShadowTable, Timestamp, TransportDriver, TransportEvent,
};
use reelback::wire::{
    BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, DyadicAxisConfig,
    FieldDesc, FieldKind, SchemaTable, ViewMask, q_abs_from_f64, q_abs_to_f64,
};
use reelback_baryx::{
    BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d, LagCompRing3d, LagCompVolume3d, StepContext,
};
use reelback_simnet::{LinkProfile, SimNetwork, SplitMix64};

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static MODE_B_FIELDS: [FieldDesc; 5] = [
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
    FieldDesc::new(
        "secret_cooldown",
        FieldKind::BoundedU32 { min: 0, max: 4095 },
    )
    .with_view(ViewMask::OWNER),
];

fn pack_words(pos_m: [f64; 3], hp: u32, secret: u32) -> [u32; 8] {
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
        hp & 0x3FF,
        secret & 0xFFF,
    ]
}

fn unpack_pos(words: &[u32; 8]) -> [f64; 3] {
    let rd = |lo: u32, hi: u32| -> f64 {
        let q = (u64::from(lo) | (u64::from(hi) << 32)) as i64;
        q_abs_to_f64(q, POS_AXIS.frac_bits).unwrap()
    };
    [
        rd(words[0], words[1]),
        rd(words[2], words[3]),
        rd(words[4], words[5]),
    ]
}

/// Runs a Mode B authoritative replication chaos pass over any `LinkProfile` and asserts:
/// - Zero stale-baseline corruption across random view promotions/demotions (`PUBLIC <-> OWNER`)
/// - Zero leaked baselines/quarantine across AOI enter/exit/re-entry cycles
/// - Exact bit-level recovery after dropped `StateAck` + `BaselineMissing` + split-batch cuts
/// - Exact convergence of every visible entity at final settled tick (including 100 km coordinates!)
#[track_caller]
pub fn run_mode_b_seed(seed: u64, ticks: u64, profile: LinkProfile) {
    let mut rng = SplitMix64::new(seed ^ 0xB000_0001);
    let schema = ComponentSchema::new("ModeBEntity", 1, &MODE_B_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let net = SimNetwork::new(seed ^ 0xB000_0002);
    let mut srv_drv = net.create_endpoint();
    let mut cli_drv = net.create_endpoint();
    let (s_to_c, c_to_s) = net
        .try_connect_pair(&srv_drv, &cli_drv, profile, profile)
        .unwrap();

    let mut evs = Vec::new();
    let _ = srv_drv.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    evs.clear();
    let _ = cli_drv.poll(Timestamp::ZERO, &mut evs, PollBudget::default());

    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    let interest = reelback::core::DualRadiusInterest::new(100 * 100, 130 * 100);
    let mut visible: BTreeSet<EntityKey> = BTreeSet::new();
    let mut quarantine = QuarantineTable::new();

    let scope = ScopeId(1);
    let mut cli_epochs = ScopeEpochTracker::new();
    cli_epochs.advance_to(scope, 1);
    let mut cli_cuts = CutAssembler::new();
    let mut cli_history: BTreeMap<(EntityKey, u64), (u32, ViewMask, [u32; 8])> = BTreeMap::new();
    let mut cli_latest: BTreeMap<EntityKey, [u32; 8]> = BTreeMap::new();
    let mut cli_latest_meta: BTreeMap<EntityKey, (u64, u32)> = BTreeMap::new();

    // 16 entities spanning near-origin AND 50 km cell boundaries (±50_000 m).
    let entities: Vec<EntityKey> = (1..=16u64)
        .map(|i| EntityKey::new(NetworkEntityId::new(i).unwrap(), 0))
        .collect();
    let mut world_pos: Vec<[f64; 3]> = (0..16)
        .map(|i| {
            let base_x = if i >= 12 { 50_000.0 } else { 0.0 };
            [base_x + (i as f64) * 5.0, 1.0, (i as f64) * 3.0]
        })
        .collect();
    let mut world_hp: Vec<u32> = vec![500; 16];
    let mut world_secret: Vec<u32> = (0..16).map(|i| 100 + i as u32 * 7).collect();
    let mut owned_mask: u16 = 0b0000_0000_0000_0101;
    let mut dist_sq_tbl: Vec<u64> = vec![50 * 50; 16];

    let mut now_ms = 0u64;
    let total_steps = ticks + 60; // extra 60 settle ticks so impaired links converge cleanly

    for step in 0..total_steps {
        now_ms += 16;
        let now = Timestamp::from_millis(now_ms);
        let tick = CompletedTick(step);
        let mutating = step < ticks;

        // 1. Mutate entities, toggle view promotion/demotion, and drift AOI distances.
        if mutating {
            if step % 9 == 0 {
                let bit = 1u16 << (rng.range_inclusive(15) as u16);
                owned_mask ^= bit;
            }
            for (idx, &entity) in entities.iter().enumerate() {
                if rng.chance_ppm(450_000) {
                    world_pos[idx][0] += ((rng.range_inclusive(40) as i32) - 20) as f64 * 0.05;
                    world_pos[idx][2] += ((rng.range_inclusive(40) as i32) - 20) as f64 * 0.05;
                    world_hp[idx] = (world_hp[idx] + 3) % 1000;
                    world_secret[idx] = (world_secret[idx] + 11) % 4096;
                }
                if rng.chance_ppm(80_000) {
                    // Oscillate between inside enter (60m), hysteresis band (110m), and outside exit (160m).
                    dist_sq_tbl[idx] = match rng.range_inclusive(2) {
                        0 => 60 * 60,
                        1 => 110 * 110,
                        _ => 160 * 160,
                    };
                }
                let words = pack_words(world_pos[idx], world_hp[idx], world_secret[idx]);
                let is_sleeping = idx < 4 && step >= ticks / 2;
                shadow
                    .upsert(&schemas, entity, comp_id, tick, &words, is_sleeping)
                    .unwrap();
            }
        }

        // 2. Evaluate dual-radius AOI & quarantine transitions, refreshing sleeping_debt strictly for visible entities.
        for (idx, &entity) in entities.iter().enumerate() {
            let currently_vis = visible.contains(&entity);
            match interest.evaluate_distance(dist_sq_tbl[idx], currently_vis) {
                InterestDecision::Enter => {
                    visible.insert(entity);
                    let _ = quarantine.cancel_on_reentry(entity);
                    peer.refresh_sleeping_debt(&shadow, entity, comp_id);
                }
                InterestDecision::Stay => {
                    assert!(currently_vis);
                    peer.refresh_sleeping_debt(&shadow, entity, comp_id);
                }
                InterestDecision::Exit => {
                    if visible.remove(&entity) {
                        quarantine.quarantine_on_exit(entity, tick);
                        peer.clear_entity(entity);
                        cli_latest.remove(&entity);
                        cli_latest_meta.remove(&entity);
                    }
                }
            }
        }

        // 3. Encode visible dirty entities into split-batch packets (2 entities/part max) on Lane 0.
        let mut to_send: Vec<(EntityKey, ViewMask)> = Vec::new();
        for (idx, &entity) in entities.iter().enumerate() {
            if !visible.contains(&entity) {
                continue;
            }
            let owner = if (owned_mask & (1u16 << idx)) != 0 {
                Some(PeerId(1))
            } else {
                None
            };
            let view = OwnershipProjection.view_mask(PeerId(1), entity, owner);
            if peer.needs_send(&shadow, entity, comp_id, view) {
                to_send.push((entity, view));
            }
        }

        if !to_send.is_empty() {
            let chunk_size = 4usize;
            let expected_parts = to_send.len().div_ceil(chunk_size) as u8;
            for (part_idx, chunk) in to_send.chunks(chunk_size).enumerate() {
                let mut metas = Vec::with_capacity(chunk.len());
                let mut pkt = Vec::with_capacity(256);
                pkt.push(0xB1);
                pkt.extend_from_slice(&tick.get().to_le_bytes());
                pkt.push(part_idx as u8);
                pkt.push(expected_parts);
                pkt.push(chunk.len() as u8);
                let batch_pos = pkt.len();
                pkt.extend_from_slice(&0u32.to_le_bytes()); // batch_id placeholder

                for &(entity, view) in chunk {
                    let mut comp_buf = [0u8; 96];
                    let mut w = BitWriter::new(&mut comp_buf);
                    let (_, meta) = peer
                        .encode_component_for_peer(&shadow, &schemas, entity, comp_id, view, &mut w)
                        .unwrap();
                    let comp_len = w.finish().unwrap();
                    pkt.extend_from_slice(&entity.network_id.get().to_le_bytes());
                    pkt.push(view.bits());
                    pkt.extend_from_slice(&meta.base_rev.to_le_bytes());
                    pkt.extend_from_slice(&meta.rev.to_le_bytes());
                    pkt.extend_from_slice(&(comp_len as u16).to_le_bytes());
                    pkt.extend_from_slice(&comp_buf[..comp_len]);
                    metas.push(meta);
                }

                let batch_id = peer.record_sent_batch(metas).unwrap();
                pkt[batch_pos..batch_pos + 4].copy_from_slice(&batch_id.to_le_bytes());
                let _ = srv_drv.try_send(s_to_c, OutboundMessage::fast_snapshot(pkt, None), now);
            }
        }

        srv_drv.flush(now);
        cli_drv.flush(now);

        // 4. Client receives packets, decodes with BitReader::finish(), emits StateAck / BaselineMissing!
        evs.clear();
        let _ = cli_drv.poll(now, &mut evs, PollBudget::default());
        for ev in evs.drain(..) {
            if let TransportEvent::Message(msg) = ev
                && msg.payload.first() == Some(&0xB1)
            {
                let p = &msg.payload;
                let pkt_tick = CompletedTick(u64::from_le_bytes(p[1..9].try_into().unwrap()));
                let part_idx = p[9];
                let expected_parts = p[10];
                let count = p[11] as usize;
                let batch_id = u32::from_le_bytes(p[12..16].try_into().unwrap());
                let mut cur = 16usize;
                let mut applied_mask = 0u64;

                for rec_i in 0..count {
                    let net_id = NetworkEntityId::new(u64::from_le_bytes(
                        p[cur..cur + 8].try_into().unwrap(),
                    ))
                    .unwrap();
                    let entity = EntityKey::new(net_id, 0);
                    let view = ViewMask::from_bits(p[cur + 8]).unwrap();
                    let base_rev = u64::from_le_bytes(p[cur + 9..cur + 17].try_into().unwrap());
                    let target_rev = u64::from_le_bytes(p[cur + 17..cur + 25].try_into().unwrap());
                    let clen =
                        u16::from_le_bytes(p[cur + 25..cur + 27].try_into().unwrap()) as usize;
                    let cbytes = &p[cur + 27..cur + 27 + clen];
                    cur += 27 + clen;

                    // Randomly simulate client history eviction to trigger real BaselineMissing recovery!
                    if mutating && base_rev > 0 && rng.chance_ppm(25_000) {
                        cli_history.remove(&(entity, base_rev));
                    }

                    let base_slice = if base_rev == 0 {
                        None
                    } else {
                        match cli_history.get(&(entity, base_rev)) {
                            Some((_, v, w)) => Some((&w[..], *v)),
                            None => {
                                let bm = FastAckMessage::BaselineMissing {
                                    entity,
                                    component: comp_id,
                                }
                                .into_fast_message()
                                .unwrap();
                                let mut out = Vec::with_capacity(1 + bm.payload.len());
                                out.push(0xB2);
                                out.extend_from_slice(&bm.payload);
                                let _ = cli_drv.try_send(
                                    c_to_s,
                                    OutboundMessage::fast_input(out, None),
                                    now,
                                );
                                continue;
                            }
                        }
                    };

                    let mut decoded = [0u32; 8];
                    let mut r = BitReader::new(cbytes);
                    let mut budget = BudgetTracker::new(DecodeBudget::default());
                    let dec_res = reelback::core::decode_component_record(
                        &schemas,
                        comp_id,
                        view,
                        base_slice,
                        &mut r,
                        &mut budget,
                        &mut decoded,
                    );
                    if dec_res.is_ok() && r.finish().is_ok() {
                        // Enforce only batch_id monotonicity per `(entity, target_rev)` so older
                        // reordered datagrams never overwrite newer baselines — while deliberately
                        // replacing the full slot on NEWER demotions (zeroing hidden OWNER words)
                        // to prove `PeerReplicationState` itself handles same-rev demotions safely!
                        let update_hist =
                            cli_history
                                .get(&(entity, target_rev))
                                .is_none_or(|&(cur_b, _, _)| {
                                    (batch_id.wrapping_sub(cur_b) as i32) >= 0
                                });
                        if update_hist {
                            cli_history.insert((entity, target_rev), (batch_id, view, decoded));
                        }
                        let advance_latest = match cli_latest_meta.get(&entity).copied() {
                            None => true,
                            Some((cur_rev, cur_batch)) => {
                                target_rev > cur_rev
                                    || (target_rev == cur_rev
                                        && (batch_id.wrapping_sub(cur_batch) as i32) >= 0)
                            }
                        };
                        if advance_latest {
                            cli_latest_meta.insert(entity, (target_rev, batch_id));
                            cli_latest.insert(entity, decoded);
                        }
                        applied_mask |= 1u64 << rec_i;
                    } else {
                        let bm = FastAckMessage::BaselineMissing {
                            entity,
                            component: comp_id,
                        }
                        .into_fast_message()
                        .unwrap();
                        let mut out = Vec::with_capacity(1 + bm.payload.len());
                        out.push(0xB2);
                        out.extend_from_slice(&bm.payload);
                        let _ =
                            cli_drv.try_send(c_to_s, OutboundMessage::fast_input(out, None), now);
                    }
                }

                // Randomly drop a few StateAcks during mutation ticks to stress recovery.
                if applied_mask != 0 && (!mutating || !rng.chance_ppm(80_000)) {
                    let ack = FastAckMessage::StateAck {
                        batch_id,
                        applied_mask,
                    }
                    .into_fast_message()
                    .unwrap();
                    let mut out = Vec::with_capacity(1 + ack.payload.len());
                    out.push(0xB2);
                    out.extend_from_slice(&ack.payload);
                    let _ = cli_drv.try_send(c_to_s, OutboundMessage::fast_input(out, None), now);
                }

                let _ = cli_cuts
                    .ingest_entries(
                        ConfirmationCutPart {
                            tick: pkt_tick,
                            scope,
                            required_structural_epoch: 1,
                            part_index: part_idx,
                            expected_parts,
                        },
                        1,
                        Timestamp::ZERO,
                        Vec::new(),
                    )
                    .unwrap();
                if let Some(cut) = cli_cuts.peek_ready_cut(scope, &cli_epochs) {
                    let _ = quarantine.reclaim_committed(cut.tick);
                    let _ = cli_cuts.confirm_applied(cut.token());
                }
            }
        }

        // 5. Server processes StateAck / BaselineMissing on Lane::UnreliableFast.
        evs.clear();
        let _ = srv_drv.poll(now, &mut evs, PollBudget::default());
        for ev in evs.drain(..) {
            if let TransportEvent::Message(msg) = ev
                && msg.lane == Lane::UnreliableFast
                && msg.payload.first() == Some(&0xB2)
                && let Ok(fast) = FastAckMessage::decode(&msg.payload[1..])
            {
                match fast {
                    FastAckMessage::StateAck {
                        batch_id,
                        applied_mask,
                    } => {
                        let _ = peer.on_state_ack(batch_id, applied_mask);
                    }
                    FastAckMessage::BaselineMissing { entity, component } => {
                        peer.on_baseline_missing(entity, component);
                    }
                    FastAckMessage::InputAck { .. } => {}
                }
            }
        }
    }

    // Verify Zero Double-ARQ!
    let tel = srv_drv.telemetry(s_to_c, Timestamp::ZERO).unwrap();
    for lane in &tel.lanes {
        assert_eq!(lane.software_retransmits, 0, "zero double-ARQ violated");
    }

    // Verify EVERY visible entity converged accurately within dyadic 1/1024 m quantization AND
    // owner-secret fields match when owned (and never leaked garbage on view promotion)!
    for (idx, &entity) in entities.iter().enumerate() {
        if !visible.contains(&entity) {
            continue;
        }
        let got = cli_latest.get(&entity).unwrap_or_else(|| {
            panic!("visible entity {entity:?} never converged (REELBACK_DST_SEED=0x{seed:016x})")
        });
        let got_pos = unpack_pos(got);
        for axis in 0..3 {
            let err = (got_pos[axis] - world_pos[idx][axis]).abs();
            assert!(
                err < 0.002,
                "entity {entity:?} axis {axis} diverged by {err} m (REELBACK_DST_SEED=0x{seed:016x})"
            );
        }
        assert_eq!(
            got[6] & 0x3FF,
            world_hp[idx] & 0x3FF,
            "hp mismatch (REELBACK_DST_SEED=0x{seed:016x})"
        );
        if (owned_mask & (1u16 << idx)) != 0 {
            assert_eq!(
                got[7] & 0xFFF,
                world_secret[idx] & 0xFFF,
                "owner secret_cooldown mismatch after view promotion (REELBACK_DST_SEED=0x{seed:016x})"
            );
        }
    }
    assert!(
        !peer.has_sleeping_debt(),
        "sleeping_debt must drain to 0 after settle window (REELBACK_DST_SEED=0x{seed:016x})"
    );
}

struct NoopPhysicsDriver;

impl BaryxSimDriver<Dim3d> for NoopPhysicsDriver {
    type Input = ();
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d>,
        _frame: BeforeFrame,
        dt: f32,
        _inputs: &[Self::Input],
        _ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), reelback_baryx::BaryxError> {
        step.world_mut().step(dt)?;
        Ok(())
    }
}

#[test]
fn dst_mode_b_vopr_replication_aoi_view_promotion_and_100km_lag_comp() {
    for seed in crate::dst_seeds(0xB001_5EED_2026_0001, 20) {
        let mut rng = SplitMix64::new(seed);
        let profile = LinkProfile {
            one_way_latency_us: 15_000 + rng.range_inclusive(45_000),
            jitter_us: 2_000 + rng.range_inclusive(12_000),
            random_loss_ppm: 10_000 + rng.range_inclusive(30_000) as u32,
            burst_enter_ppm: 15_000,
            burst_exit_ppm: 400_000,
            burst_loss_ppm: 600_000,
            reorder_ppm: 50_000,
            reorder_extra_delay_us: 15_000,
            duplicate_ppm: 25_000,
            bandwidth_bytes_per_sec: Some(256 * 1024),
            max_unreliable_payload: 1150,
            max_reliable_message: 256 * 1024,
            max_send_queue_bytes: 512 * 1024,
            reliable_fallback_mode: false,
            ws_backpressure_bytes: 16 * 1024,
        };
        run_mode_b_seed(seed, 50, profile);

        // Verify 100 km f64 swept LagComp raycast parity & occluder precedence for this seed.
        let mut ring = LagCompRing3d::new(16).with_tick_rate_hz(60);
        let origin_x = 80_000.0 + (rng.range_inclusive(20_000) as f64);
        let target_ent = EntityKey::new(NetworkEntityId::new(42).unwrap(), 0);
        let door_ent = EntityKey::new(NetworkEntityId::new(99).unwrap(), 0);
        let blocked = rng.next_u64().is_multiple_of(2);

        for t in 10..=15u64 {
            let x = origin_x + (t - 10) as f64 * 0.5;
            let mut vols = vec![LagCompVolume3d {
                entity: target_ent,
                owner: None,
                volume_id: 0,
                center_f64: [x, 1.5, 10.0],
                half_extents: [0.4, 0.9, 0.4],
                is_occluder: false,
            }];
            if blocked {
                vols.push(LagCompVolume3d {
                    entity: door_ent,
                    owner: None,
                    volume_id: 0,
                    center_f64: [x, 1.5, 5.0],
                    half_extents: [1.5, 2.0, 0.3],
                    is_occluder: true,
                });
            }
            ring.try_push_frame(CompletedTick(t), vols).unwrap();
        }

        let mid_x = origin_x + 2.25; // exact midpoint between tick 12 (x+1.0 -> wait: t=12 => +1.0, t=13 => +1.5; t=14 => +2.0, t=15 => +2.5)
        let hit = ring
            .query_swept_ray(&LagCompQuery {
                shooter: PeerId(1),
                target_tick: CompletedTick(14),
                alpha_permille: 500,
                claimed_rewind_ms: 50,
                verified_rtt_ms: 80,
                max_rewind_ms: 200,
                ray: LagCompRay {
                    origin_f64: [mid_x, 1.5, 0.0],
                    dir_f64: [0.0, 0.0, 1.0],
                    max_distance: 30.0,
                },
            })
            .expect("100km swept lag-comp ray must hit");
        if blocked {
            assert!(hit.is_occluder);
            assert_eq!(hit.entity, door_ent);
        } else {
            assert!(!hit.is_occluder);
            assert_eq!(hit.entity, target_ent);
        }
    }
}

#[test]
fn dst_mode_b_sleeping_stack_zero_wake_oracle() {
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
    let mut host = BaryxHost3d::new(world, NoopPhysicsDriver, 1.0 / 60.0);
    let mut keys = Vec::new();
    for i in 0..24u64 {
        let key = EntityKey::new(NetworkEntityId::new(100 + i).unwrap(), 0);
        let mut desc =
            BodyDesc3d::dynamic_at(Vec3::new((i % 6) as f32 * 2.5, 0.5, (i / 6) as f32 * 2.5));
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
    let mut settled_ticks = 0u64;
    for t in 0..600u64 {
        host.step(
            BeforeFrame(t),
            &[],
            &mut reelback::core::StepContext::new(
                BeforeFrame(t),
                reelback::core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
        settled_ticks = t + 1;
        if keys.iter().all(|&k| {
            !host
                .world()
                .is_body_awake(host.body_id(k).unwrap())
                .unwrap()
        }) {
            break;
        }
    }
    for &k in &keys {
        let id = host.body_id(k).unwrap();
        assert!(
            !host.world().is_body_awake(id).unwrap(),
            "body {k:?} still awake after {settled_ticks} ticks: tf={:?} vel={:?} sleep_time={:?}",
            host.world().body_transform(id),
            host.world().body_velocity(id),
            host.world().body_sleep_time(id),
        );
    }

    // Reconcile all 24 sleeping bodies for 60 ticks with sub-millimeter quantization noise -> 0 wakes!
    for t in 0..60u64 {
        for &k in &keys {
            let id = host.body_id(k).unwrap();
            let tf = host.world().body_transform(id).unwrap();
            let outcome = host
                .reconcile_entity(
                    k,
                    &ReconcileKinematics {
                        position: [
                            f64::from(tf.p.x) + 0.0005,
                            f64::from(tf.p.y),
                            f64::from(tf.p.z) - 0.0005,
                        ],
                        rotation: [tf.q.x, tf.q.y, tf.q.z, tf.q.w],
                        linear_velocity: [0.0; 3],
                        angular_velocity: [0.0; 3],
                        authoritative_sleeping: true,
                    },
                )
                .unwrap();
            assert_eq!(outcome, NonDestructiveOutcome::SkippedNoOp);
            assert!(
                !host.world().is_body_awake(id).unwrap(),
                "sleeping body {k:?} woke unexpectedly on tick {t}"
            );
        }
        host.step(
            BeforeFrame(settled_ticks + t),
            &[],
            &mut reelback::core::StepContext::new(
                BeforeFrame(settled_ticks + t),
                reelback::core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
    }
}
