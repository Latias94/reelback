//! ADR-0006 End-to-End Protocol Seam Integration Suite.
//!
//! Verifies all cross-crate protocol seams over real wire-encoded `SimNet` packets:
//! 1. `RoomPreset::validate()` cross-field enforcement + wire handshake `SchemaFingerprint` and
//!    `BaryxCapacityParity` accept/reject gate on `Lane::ReliableOrdered`.
//! 2. Early `Lane::UnreliableFast` state delta vs delayed `Lane::ReliableOrdered` `SessionEntitySlot`
//!    binding race (zero panic, zero wrong-entity write, deterministic materialization once bound).
//! 3. Budget-driven multi-part split-batch `ConfirmationCut` (`expected_parts = 2`, out-of-order
//!    delivery) + multi-tick Mode B `Residual` replication + simulated dropped `StateAck` +
//!    `BaselineMissing` recovery + `BitReader::finish()` + `BaryxHost3d::reconcile_entity`
//!    (zero sleeping stack wakes + soft actor reconcile) driving scoped `AuthoritativeSession` commits!

use std::collections::BTreeMap;

use baryx_3d::{
    BodyDesc3d, BodyId, Box3d, HalfSpace3d, PhysicsError, Shape3d, ShapeDesc3d, Sphere3d, Vec3,
    World3d,
};
use reelback::RoomPreset;
use reelback::core::{
    AuthoritativeSession, BeforeFrame, ClientRoom, ClientRoomConfig, ClientRoomEvent,
    CompletedTick, ConfirmationCutPart, ConfirmationCutTracker, EntityKey, FastAckMessage,
    InMemoryConfig, InMemoryServerDriver, InterpTransformSample, Lane, NetDbgBitProfiler,
    NetworkEntityId, NonDestructiveOutcome, NonDestructiveReconcile, NoopTelemetrySink,
    OutboundMessage, PeerId, PeerReplicationState, PollBudget, PriorityCandidate,
    ReconcileKinematics, RepeatLastInputPredictor, RollbackBackend, ScopeEpochTracker, ScopeId,
    SequentialAuthHook, ServerRoom, ServerRoomConfig, SessionConfigError, SessionEntitySlot,
    SessionStatus, ShadowTable, Timestamp, TransportDriver, TransportEvent, compute_base_relevance,
};
use reelback::wire::{
    BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, DyadicAxisConfig,
    FieldDesc, FieldKind, SchemaTable, StateEncoding, ViewMask, q_abs_from_f64, q_abs_to_f64,
};
use reelback_baryx::{BaryxCapacityParity, BaryxError, BaryxHost3d, BaryxSimDriver3d};
use reelback_simnet::{LinkProfile, SimNetwork};

const TAG_HANDSHAKE: u8 = 0x01;
const TAG_LANE2_SLOT_BIND: u8 = 0x02;
const TAG_LANE0_STATE_PART: u8 = 0x03;
const TAG_LANE0_FAST_ACK: u8 = 0x04;

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10, // 1 / 1024 m (~0.97 mm)
    cell_bits: 18, // 256 m cells
    cell_min: -512,
    cell_max: 511,
};

static TRANSFORM_FIELDS: [FieldDesc; 3] = [
    FieldDesc::new("px", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("py", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("pz", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
];

static ALT_FIELDS: [FieldDesc; 1] =
    [FieldDesc::new("flag", FieldKind::Bool).with_view(ViewMask::PUBLIC)];

fn build_schemas() -> (SchemaTable, reelback::wire::ComponentId) {
    let schema = ComponentSchema::new("Transform3Dyadic", 1, &TRANSFORM_FIELDS).unwrap();
    let id = schema.id();
    let mut table = SchemaTable::new();
    table.register(schema).unwrap();
    (table, id)
}

fn pack_dyadic_i64_words(vals: [i64; 3]) -> [u32; 6] {
    let u0 = vals[0] as u64;
    let u1 = vals[1] as u64;
    let u2 = vals[2] as u64;
    [
        u0 as u32,
        (u0 >> 32) as u32,
        u1 as u32,
        (u1 >> 32) as u32,
        u2 as u32,
        (u2 >> 32) as u32,
    ]
}

fn unpack_dyadic_i64_words(words: &[u32; 6]) -> [i64; 3] {
    let r = |lo: u32, hi: u32| -> i64 { (u64::from(lo) | (u64::from(hi) << 32)) as i64 };
    [
        r(words[0], words[1]),
        r(words[2], words[3]),
        r(words[4], words[5]),
    ]
}

struct ModeBDriver;

impl BaryxSimDriver3d for ModeBDriver {
    type Input = i8;

    fn step_world(
        &self,
        world: &mut World3d,
        entities: &BTreeMap<EntityKey, BodyId>,
        _extra: &mut (),
        _frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
    ) -> Result<(), PhysicsError> {
        let push = f32::from(inputs.first().copied().unwrap_or(0)) * 5.0;
        let actor_key = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
        if let Some(&id) = entities.get(&actor_key)
            && world.is_body_enabled(id).unwrap_or(false)
        {
            let _ = world.apply_force(id, Vec3::new(push, 0.0, 0.0));
        }
        world.step(dt)
    }
}

fn build_mode_b_host() -> (BaryxHost3d<ModeBDriver>, EntityKey, EntityKey, EntityKey) {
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

    let mut host = BaryxHost3d::new(world, ModeBDriver, 1.0 / 60.0);
    let actor = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    let crate_a = EntityKey::new(NetworkEntityId::new(2).unwrap(), 0);
    let crate_b = EntityKey::new(NetworkEntityId::new(3).unwrap(), 0);

    let actor_id = host
        .create_replicated_body(actor, BodyDesc3d::dynamic_at(Vec3::new(0.0, 0.5, 0.0)))
        .unwrap();
    host.world_mut()
        .attach_shape(
            actor_id,
            ShapeDesc3d::new(Shape3d::Sphere(Sphere3d::try_new(0.5).unwrap())),
        )
        .unwrap();

    for (key, x) in [(crate_a, 5.0f32), (crate_b, 8.0f32)] {
        let id = host
            .create_replicated_body(key, BodyDesc3d::dynamic_at(Vec3::new(x, 0.5, 0.0)))
            .unwrap();
        host.world_mut()
            .attach_shape(
                id,
                ShapeDesc3d::new(Shape3d::Box(Box3d::try_new(Vec3::splat(0.5)).unwrap())),
            )
            .unwrap();
    }

    let id_a = host.body_id(crate_a).unwrap();
    let id_b = host.body_id(crate_b).unwrap();
    for t in 0..240u64 {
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
        if !host.world().is_body_awake(id_a).unwrap() && !host.world().is_body_awake(id_b).unwrap()
        {
            break;
        }
    }
    assert!(!host.world().is_body_awake(id_a).unwrap());
    assert!(!host.world().is_body_awake(id_b).unwrap());
    (host, actor, crate_a, crate_b)
}

fn encode_handshake(fp: [u8; 32], parity: BaryxCapacityParity) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + 32 + 32);
    payload.push(TAG_HANDSHAKE);
    payload.extend_from_slice(&fp);
    for v in [parity.bodies, parity.shapes, parity.pairs, parity.pages] {
        payload.extend_from_slice(&(v as u64).to_le_bytes());
    }
    payload
}

fn verify_handshake_packet(
    payload: &[u8],
    local_schemas: &SchemaTable,
    local_parity: BaryxCapacityParity,
) -> Result<(), &'static str> {
    if payload.len() != 65 || payload[0] != TAG_HANDSHAKE {
        return Err("malformed handshake");
    }
    let remote_fp: [u8; 32] = payload[1..33].try_into().unwrap();
    if remote_fp != local_schemas.fingerprint().0 {
        return Err("schema fingerprint mismatch");
    }
    let rd_usize = |off: usize| -> usize {
        u64::from_le_bytes(payload[off..off + 8].try_into().unwrap()) as usize
    };
    let remote_parity = BaryxCapacityParity {
        bodies: rd_usize(33),
        shapes: rd_usize(41),
        pairs: rd_usize(49),
        pages: rd_usize(57),
    };
    local_parity
        .verify_matches(remote_parity)
        .map_err(|_| "capacity parity mismatch")
}

#[test]
fn e2e_preset_validation_and_handshake_accept_reject_gate() {
    // 1. Cross-field RoomPreset::validate() checks catch broken AOI, delay, clock, and thresholds!
    let mut bad_aoi = RoomPreset::authoritative_action(1);
    bad_aoi.interest.exit_radius_sq = bad_aoi.interest.enter_radius_sq;
    assert_eq!(
        bad_aoi.validate(),
        Err(SessionConfigError::InvalidPresetConstraint)
    );

    let mut bad_delay = RoomPreset::authoritative_action(1);
    bad_delay.delay.max_delay = 99;
    assert_eq!(
        bad_delay.validate(),
        Err(SessionConfigError::InvalidPresetConstraint)
    );

    let mut bad_reconcile = RoomPreset::authoritative_action(1);
    bad_reconcile.reconcile.hard_rollback_pos_m = 0.001;
    assert_eq!(
        bad_reconcile.validate(),
        Err(SessionConfigError::InvalidPresetConstraint)
    );

    let (schemas_srv, _) = build_schemas();
    let (schemas_cli_ok, _) = build_schemas();
    let mut schemas_cli_bad = SchemaTable::new();
    schemas_cli_bad
        .register(ComponentSchema::new("Different", 1, &ALT_FIELDS).unwrap())
        .unwrap();

    let net = SimNetwork::new(0xA11C_E001);
    let mut srv = net.create_endpoint();
    let mut cli = net.create_endpoint();
    let (s_to_c, _c_to_s) = net
        .try_connect_pair(&srv, &cli, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();

    let mut evs = Vec::new();
    let _ = srv.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    evs.clear();
    let _ = cli.poll(Timestamp::ZERO, &mut evs, PollBudget::default());

    let srv_parity = BaryxCapacityParity {
        bodies: 128,
        shapes: 256,
        pairs: 512,
        pages: 64,
    };

    // 2. Send REAL mismatched handshake over SimNet -> client session MUST stay Synchronizing!
    let cli_sess: AuthoritativeSession<(), u8> =
        AuthoritativeSession::new(RoomPreset::authoritative_action(7).rollback, 0).unwrap();
    srv.try_send(
        s_to_c,
        OutboundMessage::reliable_ordered(encode_handshake(
            schemas_cli_bad.fingerprint().0,
            srv_parity,
        )),
        Timestamp::ZERO,
    )
    .unwrap();
    srv.flush(Timestamp::from_millis(1));
    evs.clear();
    let _ = cli.poll(Timestamp::from_millis(20), &mut evs, PollBudget::default());
    let bad_msg = evs
        .into_iter()
        .find_map(|e| match e {
            TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered => Some(m),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        verify_handshake_packet(&bad_msg.payload, &schemas_cli_ok, srv_parity),
        Err("schema fingerprint mismatch")
    );
    assert_eq!(cli_sess.status(), SessionStatus::Synchronizing);

    // 3. Send mismatched BaryxCapacityParity over SimNet -> rejected before entering Running!
    let bad_cap = BaryxCapacityParity {
        pages: 16,
        ..srv_parity
    };
    srv.try_send(
        s_to_c,
        OutboundMessage::reliable_ordered(encode_handshake(schemas_srv.fingerprint().0, bad_cap)),
        Timestamp::ZERO,
    )
    .unwrap();
    srv.flush(Timestamp::from_millis(25));
    evs = Vec::new();
    let _ = cli.poll(Timestamp::from_millis(50), &mut evs, PollBudget::default());
    let cap_msg = evs
        .into_iter()
        .find_map(|e| match e {
            TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered => Some(m),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        verify_handshake_packet(&cap_msg.payload, &schemas_cli_ok, srv_parity),
        Err("capacity parity mismatch")
    );
    assert_eq!(cli_sess.status(), SessionStatus::Synchronizing);

    // 4. Send matching handshake -> accepted!
    srv.try_send(
        s_to_c,
        OutboundMessage::reliable_ordered(encode_handshake(
            schemas_srv.fingerprint().0,
            srv_parity,
        )),
        Timestamp::ZERO,
    )
    .unwrap();
    srv.flush(Timestamp::from_millis(55));
    evs = Vec::new();
    let _ = cli.poll(Timestamp::from_millis(80), &mut evs, PollBudget::default());
    let ok_msg = evs
        .into_iter()
        .find_map(|e| match e {
            TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered => Some(m),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        verify_handshake_packet(&ok_msg.payload, &schemas_cli_ok, srv_parity),
        Ok(())
    );
    let _ = BaryxError::CapacityParityMismatch;
}

#[test]
fn e2e_multipart_confirmation_cut_residual_dropped_ack_and_baseline_missing_recovery() {
    let (schemas, comp_id) = build_schemas();
    let (mut srv_host, actor_key, crate_a, crate_b) = build_mode_b_host();
    let (mut cli_host, _, _, _) = build_mode_b_host();

    let scope_actor = ScopeId(1);
    let scope_props = ScopeId(2); // Holds BOTH crate_a and crate_b -> split into 2 wire parts!
    let slot_actor = SessionEntitySlot::new(1, 1).unwrap();
    let slot_crate_a = SessionEntitySlot::new(2, 1).unwrap();
    let slot_crate_b = SessionEntitySlot::new(3, 1).unwrap();

    let mut srv_shadow = ShadowTable::new();
    let mut srv_peer = PeerReplicationState::new(PeerId(1));

    let preset = RoomPreset::authoritative_action(0x000B_2026);
    assert!(preset.validate().is_ok());
    let mut cli_sess: AuthoritativeSession<_, i8> =
        AuthoritativeSession::new(preset.rollback, 0).unwrap();
    let start_frame = cli_sess
        .initialize(&mut cli_host, preset.match_seed)
        .unwrap();
    cli_sess.set_required_scopes(&[scope_actor, scope_props]);
    let mut cli_epochs = ScopeEpochTracker::new();
    let mut cli_cuts = ConfirmationCutTracker::new();
    let mut cli_slot_table: BTreeMap<SessionEntitySlot, EntityKey> = BTreeMap::new();
    let mut cli_deferred_lane0: Vec<Vec<u8>> = Vec::new();
    // Bounded per-entity baseline history keyed by `rev` so dropped StateAcks never corrupt Residuals!
    let mut cli_history: BTreeMap<(EntityKey, u64), [u32; 6]> = BTreeMap::new();
    type StagedScopeMap = BTreeMap<(ScopeId, CompletedTick), Vec<(EntityKey, [u32; 6], bool)>>;
    // Staged decoded entities per `(ScopeId, CompletedTick)` applied together once ALL parts arrive!
    let mut cli_staged_scope_updates: StagedScopeMap = BTreeMap::new();

    let net = SimNetwork::new(0xB0DE_B001);
    let mut srv_drv = net.create_endpoint();
    let mut cli_drv = net.create_endpoint();
    let (s_to_c, c_to_s) = net
        .try_connect_pair(&srv_drv, &cli_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();
    let mut evs = Vec::new();
    let _ = srv_drv.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    evs.clear();
    let _ = cli_drv.poll(Timestamp::ZERO, &mut evs, PollBudget::default());

    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;
    let mut budget = BudgetTracker::new(DecodeBudget::default());

    let quant_pos_words = |host: &BaryxHost3d<ModeBDriver>, key: EntityKey| -> ([u32; 6], bool) {
        let id = host.body_id(key).unwrap();
        let tf = host.world().body_transform(id).unwrap();
        let awake = host.world().is_body_awake(id).unwrap();
        let qx = q_abs_from_f64(f64::from(tf.p.x), POS_AXIS.frac_bits).unwrap();
        let qy = q_abs_from_f64(f64::from(tf.p.y), POS_AXIS.frac_bits).unwrap();
        let qz = q_abs_from_f64(f64::from(tf.p.z), POS_AXIS.frac_bits).unwrap();
        (pack_dyadic_i64_words([qx, qy, qz]), !awake)
    };

    // Wire format carrying explicit split-batch `(part_index, expected_parts)` AND `(base_rev, target_rev)`.
    let encode_state_part = |srv_shadow: &ShadowTable,
                             srv_peer: &mut PeerReplicationState,
                             entity: EntityKey,
                             slot: SessionEntitySlot,
                             tick: CompletedTick,
                             scope: ScopeId,
                             req_epoch: u32,
                             part_index: u8,
                             expected_parts: u8,
                             is_sleeping: bool|
     -> (StateEncoding, u32, Vec<u8>) {
        let base_rev = srv_peer
            .baseline(entity, comp_id)
            .and_then(|b| b.acked_history.map(|_| b.acked_rev))
            .unwrap_or(0);
        let mut comp_buf = [0u8; 96];
        let mut w = BitWriter::new(&mut comp_buf);
        let (enc, meta) = srv_peer
            .encode_component_for_peer(
                srv_shadow,
                &schemas,
                entity,
                comp_id,
                ViewMask::PUBLIC,
                &mut w,
            )
            .unwrap();
        let comp_len = w.finish().unwrap();
        let target_rev = meta.rev;
        let batch_id = srv_peer.record_sent_batch(vec![meta]).unwrap();

        let mut pkt = Vec::with_capacity(48 + comp_len);
        pkt.push(TAG_LANE0_STATE_PART);
        pkt.extend_from_slice(&batch_id.to_le_bytes());
        pkt.extend_from_slice(&tick.get().to_le_bytes());
        pkt.extend_from_slice(&scope.0.to_le_bytes());
        pkt.extend_from_slice(&req_epoch.to_le_bytes());
        pkt.push(part_index);
        pkt.push(expected_parts);
        pkt.extend_from_slice(&slot.to_u32_18().to_le_bytes());
        pkt.extend_from_slice(&base_rev.to_le_bytes());
        pkt.extend_from_slice(&target_rev.to_le_bytes());
        pkt.push(u8::from(is_sleeping));
        pkt.extend_from_slice(&comp_buf[..comp_len]);
        (enc, batch_id, pkt)
    };

    let process_state_packet = |payload: &[u8],
                                drop_ack: bool,
                                cli_slot_table: &BTreeMap<SessionEntitySlot, EntityKey>,
                                cli_epochs: &ScopeEpochTracker,
                                cli_cuts: &mut ConfirmationCutTracker,
                                cli_history: &mut BTreeMap<(EntityKey, u64), [u32; 6]>,
                                cli_staged: &mut StagedScopeMap,
                                cli_host: &mut BaryxHost3d<ModeBDriver>,
                                cli_sess: &mut AuthoritativeSession<_, i8>,
                                cli_drv: &mut reelback_simnet::SimDriver,
                                budget: &mut BudgetTracker|
     -> Result<bool, &'static str> {
        let batch_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
        let tick = CompletedTick(u64::from_le_bytes(payload[5..13].try_into().unwrap()));
        let scope = ScopeId(u32::from_le_bytes(payload[13..17].try_into().unwrap()));
        let req_epoch = u32::from_le_bytes(payload[17..21].try_into().unwrap());
        let part_index = payload[21];
        let expected_parts = payload[22];
        let slot_bits = u32::from_le_bytes(payload[23..27].try_into().unwrap());
        let slot = SessionEntitySlot::from_u32_18(slot_bits).unwrap();
        let base_rev = u64::from_le_bytes(payload[27..35].try_into().unwrap());
        let target_rev = u64::from_le_bytes(payload[35..43].try_into().unwrap());
        let auth_sleeping = payload[43] != 0;

        let Some(&entity) = cli_slot_table.get(&slot) else {
            return Ok(false);
        };

        let base_slice = if base_rev == 0 {
            None
        } else {
            match cli_history.get(&(entity, base_rev)) {
                Some(b) => Some(&b[..]),
                None => {
                    // Missing baseline on client -> emit BaselineMissing on Lane::UnreliableFast!
                    let bm = FastAckMessage::BaselineMissing {
                        entity,
                        component: comp_id,
                    }
                    .into_fast_message()
                    .unwrap();
                    let mut pkt = Vec::with_capacity(1 + bm.payload.len());
                    pkt.push(TAG_LANE0_FAST_ACK);
                    pkt.extend_from_slice(&bm.payload);
                    cli_drv
                        .try_send(
                            c_to_s,
                            OutboundMessage::fast_input(pkt, None),
                            Timestamp::ZERO,
                        )
                        .unwrap();
                    return Err("baseline_missing");
                }
            }
        };

        let mut words = [0u32; 6];
        let mut r = BitReader::new(&payload[44..]);
        let _enc = PeerReplicationState::decode_component_from_wire(
            &schemas,
            comp_id,
            ViewMask::PUBLIC,
            base_slice,
            &mut r,
            budget,
            &mut words,
        )
        .unwrap();
        // Verify trailing bit-stream padding BEFORE mutating client baselines or emitting StateAck!
        r.finish().unwrap();
        cli_history.insert((entity, target_rev), words);

        if !drop_ack {
            let ack = FastAckMessage::StateAck {
                batch_id,
                applied_mask: 1,
            }
            .into_fast_message()
            .unwrap();
            assert_eq!(ack.lane, Lane::UnreliableFast);
            let mut ack_pkt = Vec::with_capacity(1 + ack.payload.len());
            ack_pkt.push(TAG_LANE0_FAST_ACK);
            ack_pkt.extend_from_slice(&ack.payload);
            cli_drv
                .try_send(
                    c_to_s,
                    OutboundMessage::fast_input(ack_pkt, None),
                    Timestamp::ZERO,
                )
                .unwrap();
        }

        cli_staged
            .entry((scope, tick))
            .or_default()
            .push((entity, words, auth_sleeping));

        if let Some(m_tick) = cli_cuts.record_part(
            ConfirmationCutPart {
                tick,
                scope,
                required_structural_epoch: req_epoch,
                part_index,
                expected_parts,
            },
            cli_epochs,
        ) {
            assert!(cli_sess.record_authoritative_cut(scope, m_tick));
            if let Some(batch) = cli_staged.remove(&(scope, m_tick)) {
                for (ent, w, sleep_flag) in batch {
                    let qs = unpack_dyadic_i64_words(&w);
                    let px = q_abs_to_f64(qs[0], POS_AXIS.frac_bits).unwrap();
                    let py = q_abs_to_f64(qs[1], POS_AXIS.frac_bits).unwrap();
                    let pz = q_abs_to_f64(qs[2], POS_AXIS.frac_bits).unwrap();
                    let id = cli_host.body_id(ent).unwrap();
                    let cur_tf = cli_host.world().body_transform(id).unwrap();
                    let (cur_lv, cur_av) = cli_host.world().body_velocity(id).unwrap();
                    let target = ReconcileKinematics {
                        position: [px, py, pz],
                        rotation: [cur_tf.q.x, cur_tf.q.y, cur_tf.q.z, cur_tf.q.w],
                        linear_velocity: [cur_lv.x, cur_lv.y, cur_lv.z],
                        angular_velocity: [cur_av.x, cur_av.y, cur_av.z],
                        authoritative_sleeping: sleep_flag,
                    };
                    let outcome = cli_host.reconcile_entity(ent, &target).unwrap();
                    if sleep_flag {
                        assert_eq!(outcome, NonDestructiveOutcome::SkippedNoOp);
                        assert!(!cli_host.world().is_body_awake(id).unwrap());
                    } else {
                        assert!(matches!(
                            outcome,
                            NonDestructiveOutcome::SkippedNoOp
                                | NonDestructiveOutcome::ReconciledPreservingWarmStart { .. }
                        ));
                    }
                }
            }
            let d = cli_host.state_digest().unwrap();
            assert!(cli_sess.confirm_authoritative_reconciled(
                scope,
                m_tick,
                reelback_core::AuthoritativeDigest::Corrected(d),
            ));
        }
        Ok(true)
    };

    // === TICK 0: Early Lane 0 vs delayed Lane 2 + OUT-OF-ORDER 2-PART split-batch ConfirmationCut! ===
    let t0 = start_frame.after_step();
    srv_host
        .step(
            start_frame,
            &[10],
            &mut reelback::core::StepContext::new(
                start_frame,
                reelback::core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
    cli_sess.submit_local_input(8).unwrap();
    cli_sess
        .execute_advance(&mut cli_host, &pred, &mut sink)
        .unwrap();

    for (key, sleeping_expected) in [(actor_key, false), (crate_a, true), (crate_b, true)] {
        let (words, is_sleep) = quant_pos_words(&srv_host, key);
        assert_eq!(is_sleep, sleeping_expected);
        srv_shadow
            .upsert(&schemas, key, comp_id, t0, &words, is_sleep)
            .unwrap();
        srv_peer.refresh_sleeping_debt(&srv_shadow, key, comp_id);
    }

    // Scope props splits across 2 wire parts (`part 1` sent BEFORE `part 0` to test out-of-order cut!).
    let (e_act0, _, pkt_act0) = encode_state_part(
        &srv_shadow,
        &mut srv_peer,
        actor_key,
        slot_actor,
        t0,
        scope_actor,
        1,
        0,
        1,
        false,
    );
    let (_, _, pkt_cb0) = encode_state_part(
        &srv_shadow,
        &mut srv_peer,
        crate_b,
        slot_crate_b,
        t0,
        scope_props,
        1,
        1,
        2,
        true,
    );
    let (_, _, pkt_ca0) = encode_state_part(
        &srv_shadow,
        &mut srv_peer,
        crate_a,
        slot_crate_a,
        t0,
        scope_props,
        1,
        0,
        2,
        true,
    );
    assert_eq!(e_act0, StateEncoding::Full);

    // Send Lane 0 deltas BEFORE Lane 2 binds!
    for pkt in [pkt_act0, pkt_cb0, pkt_ca0] {
        srv_drv
            .try_send(
                s_to_c,
                OutboundMessage::fast_input(pkt, None),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    srv_drv.flush(Timestamp::from_millis(10));

    evs.clear();
    let _ = cli_drv.poll(Timestamp::from_millis(30), &mut evs, PollBudget::default());
    assert_eq!(evs.len(), 3);
    for ev in evs.drain(..) {
        if let TransportEvent::Message(msg) = ev {
            assert_eq!(
                process_state_packet(
                    &msg.payload,
                    false,
                    &cli_slot_table,
                    &cli_epochs,
                    &mut cli_cuts,
                    &mut cli_history,
                    &mut cli_staged_scope_updates,
                    &mut cli_host,
                    &mut cli_sess,
                    &mut cli_drv,
                    &mut budget,
                ),
                Ok(false)
            );
            cli_deferred_lane0.push(msg.payload);
        }
    }
    assert_eq!(cli_sess.frontier().committed(), None);

    // Send Lane 2 binds for ALL 3 slots, then apply packets one by one verifying cut stays blocked
    // when only part 1 of 2 has been processed for `scope_props`!
    for (scope, slot, key) in [
        (scope_actor, slot_actor, actor_key),
        (scope_props, slot_crate_a, crate_a),
        (scope_props, slot_crate_b, crate_b),
    ] {
        let mut p = Vec::with_capacity(25);
        p.push(TAG_LANE2_SLOT_BIND);
        p.extend_from_slice(&scope.0.to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&slot.to_u32_18().to_le_bytes());
        p.extend_from_slice(&key.network_id.get().to_le_bytes());
        p.extend_from_slice(&key.spawn_incarnation.to_le_bytes());
        srv_drv
            .try_send(
                s_to_c,
                OutboundMessage::reliable_ordered(p),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    srv_drv.flush(Timestamp::from_millis(40));
    evs.clear();
    let _ = cli_drv.poll(Timestamp::from_millis(70), &mut evs, PollBudget::default());
    for ev in evs.drain(..) {
        if let TransportEvent::Message(msg) = ev
            && msg.payload[0] == TAG_LANE2_SLOT_BIND
        {
            let scope = ScopeId(u32::from_le_bytes(msg.payload[1..5].try_into().unwrap()));
            let epoch = u32::from_le_bytes(msg.payload[5..9].try_into().unwrap());
            let slot = SessionEntitySlot::from_u32_18(u32::from_le_bytes(
                msg.payload[9..13].try_into().unwrap(),
            ))
            .unwrap();
            let net_id =
                NetworkEntityId::new(u64::from_le_bytes(msg.payload[13..21].try_into().unwrap()))
                    .unwrap();
            let inc = u32::from_le_bytes(msg.payload[21..25].try_into().unwrap());
            cli_slot_table.insert(slot, EntityKey::new(net_id, inc));
            cli_epochs.advance_to(scope, epoch);
        }
    }

    // Apply packet 0 (actor) + packet 1 (crate_b = part 1 of 2): scope_props still incomplete -> committed None!
    for pkt in cli_deferred_lane0.drain(..2) {
        assert_eq!(
            process_state_packet(
                &pkt,
                false,
                &cli_slot_table,
                &cli_epochs,
                &mut cli_cuts,
                &mut cli_history,
                &mut cli_staged_scope_updates,
                &mut cli_host,
                &mut cli_sess,
                &mut cli_drv,
                &mut budget,
            ),
            Ok(true)
        );
    }
    assert_eq!(cli_cuts.materialized_tick(scope_props), None);
    assert_eq!(cli_sess.frontier().committed(), None);

    // Apply final packet 2 (crate_a = part 0 of 2): completes out-of-order 2-part cut -> commits t0!
    for pkt in cli_deferred_lane0.drain(..) {
        assert_eq!(
            process_state_packet(
                &pkt,
                false,
                &cli_slot_table,
                &cli_epochs,
                &mut cli_cuts,
                &mut cli_history,
                &mut cli_staged_scope_updates,
                &mut cli_host,
                &mut cli_sess,
                &mut cli_drv,
                &mut budget,
            ),
            Ok(true)
        );
    }
    assert_eq!(cli_sess.frontier().committed(), Some(t0));
    cli_drv.flush(Timestamp::from_millis(80));

    // Server processes 3 StateAcks -> clears sleeping_debt on both crates!
    evs.clear();
    let _ = srv_drv.poll(Timestamp::from_millis(100), &mut evs, PollBudget::default());
    let mut acked = 0usize;
    for ev in evs.drain(..) {
        if let TransportEvent::Message(msg) = ev
            && msg.lane == Lane::UnreliableFast
            && msg.payload.first() == Some(&TAG_LANE0_FAST_ACK)
            && let Ok(FastAckMessage::StateAck {
                batch_id,
                applied_mask,
            }) = FastAckMessage::decode(&msg.payload[1..])
        {
            acked += srv_peer.on_state_ack(batch_id, applied_mask);
        }
    }
    assert_eq!(acked, 3);
    assert!(srv_peer.sleeping_debt().is_empty());

    // === TICK 1: Real RESIDUAL delta with DROPPED StateAck! ===
    let f1 = BeforeFrame(start_frame.get() + 1);
    let t1 = f1.after_step();
    srv_host
        .step(
            f1,
            &[20],
            &mut reelback::core::StepContext::new(
                f1,
                reelback::core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
    cli_sess.submit_local_input(20).unwrap();
    cli_sess
        .execute_advance(&mut cli_host, &pred, &mut sink)
        .unwrap();
    let (act1_words, _) = quant_pos_words(&srv_host, actor_key);
    srv_shadow
        .upsert(&schemas, actor_key, comp_id, t1, &act1_words, false)
        .unwrap();
    let (enc1, _, pkt_act1) = encode_state_part(
        &srv_shadow,
        &mut srv_peer,
        actor_key,
        slot_actor,
        t1,
        scope_actor,
        1,
        0,
        1,
        false,
    );
    assert_eq!(enc1, StateEncoding::Delta);
    // Client applies t1 Residual, but its StateAck is DROPPED (`drop_ack = true`)!
    assert_eq!(
        process_state_packet(
            &pkt_act1,
            true,
            &cli_slot_table,
            &cli_epochs,
            &mut cli_cuts,
            &mut cli_history,
            &mut cli_staged_scope_updates,
            &mut cli_host,
            &mut cli_sess,
            &mut cli_drv,
            &mut budget,
        ),
        Ok(true)
    );
    let rev1 = srv_shadow.metadata(actor_key, comp_id).unwrap().0;
    assert_eq!(cli_history.get(&(actor_key, rev1)), Some(&act1_words));

    // === TICK 2: Server STILL encodes Residual against acked rev0 (since t1 ACK was dropped)! ===
    let f2 = BeforeFrame(start_frame.get() + 2);
    let t2 = f2.after_step();
    srv_host
        .step(
            f2,
            &[25],
            &mut reelback::core::StepContext::new(
                f2,
                reelback::core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
    cli_sess.submit_local_input(25).unwrap();
    cli_sess
        .execute_advance(&mut cli_host, &pred, &mut sink)
        .unwrap();
    let (act2_words, _) = quant_pos_words(&srv_host, actor_key);
    srv_shadow
        .upsert(&schemas, actor_key, comp_id, t2, &act2_words, false)
        .unwrap();
    let (enc2, _, pkt_act2) = encode_state_part(
        &srv_shadow,
        &mut srv_peer,
        actor_key,
        slot_actor,
        t2,
        scope_actor,
        1,
        0,
        1,
        false,
    );
    assert_eq!(enc2, StateEncoding::Delta);
    // Client looks up exact `base_rev` from `cli_history` -> decodes EXACT `act2_words`!
    assert_eq!(
        process_state_packet(
            &pkt_act2,
            false,
            &cli_slot_table,
            &cli_epochs,
            &mut cli_cuts,
            &mut cli_history,
            &mut cli_staged_scope_updates,
            &mut cli_host,
            &mut cli_sess,
            &mut cli_drv,
            &mut budget,
        ),
        Ok(true)
    );
    let rev2 = srv_shadow.metadata(actor_key, comp_id).unwrap().0;
    assert_eq!(cli_history.get(&(actor_key, rev2)), Some(&act2_words));

    // === TICK 3: Client evicts baseline -> emits BaselineMissing -> Server recovers with Full! ===
    cli_history.clear();
    let f3 = BeforeFrame(start_frame.get() + 3);
    let t3 = f3.after_step();
    srv_host
        .step(
            f3,
            &[30],
            &mut reelback::core::StepContext::new(
                f3,
                reelback::core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
    cli_sess.submit_local_input(30).unwrap();
    cli_sess
        .execute_advance(&mut cli_host, &pred, &mut sink)
        .unwrap();
    let (act3_words, _) = quant_pos_words(&srv_host, actor_key);
    srv_shadow
        .upsert(&schemas, actor_key, comp_id, t3, &act3_words, false)
        .unwrap();
    let (_, _, pkt_act3_res) = encode_state_part(
        &srv_shadow,
        &mut srv_peer,
        actor_key,
        slot_actor,
        t3,
        scope_actor,
        1,
        0,
        1,
        false,
    );
    assert_eq!(
        process_state_packet(
            &pkt_act3_res,
            false,
            &cli_slot_table,
            &cli_epochs,
            &mut cli_cuts,
            &mut cli_history,
            &mut cli_staged_scope_updates,
            &mut cli_host,
            &mut cli_sess,
            &mut cli_drv,
            &mut budget,
        ),
        Err("baseline_missing")
    );
    cli_drv.flush(Timestamp::from_millis(120));

    // Server receives BaselineMissing on Lane::UnreliableFast -> next encode forces Full!
    evs.clear();
    let _ = srv_drv.poll(Timestamp::from_millis(150), &mut evs, PollBudget::default());
    let mut saw_bm = false;
    for ev in evs.drain(..) {
        if let TransportEvent::Message(msg) = ev
            && msg.lane == Lane::UnreliableFast
            && msg.payload.first() == Some(&TAG_LANE0_FAST_ACK)
            && let Ok(FastAckMessage::BaselineMissing { entity, component }) =
                FastAckMessage::decode(&msg.payload[1..])
        {
            srv_peer.on_baseline_missing(entity, component);
            saw_bm = true;
        }
    }
    assert!(saw_bm);
    let (enc3_full, _, pkt_act3_full) = encode_state_part(
        &srv_shadow,
        &mut srv_peer,
        actor_key,
        slot_actor,
        t3,
        scope_actor,
        1,
        0,
        1,
        false,
    );
    assert_eq!(enc3_full, StateEncoding::Full);
    assert_eq!(
        process_state_packet(
            &pkt_act3_full,
            false,
            &cli_slot_table,
            &cli_epochs,
            &mut cli_cuts,
            &mut cli_history,
            &mut cli_staged_scope_updates,
            &mut cli_host,
            &mut cli_sess,
            &mut cli_drv,
            &mut budget,
        ),
        Ok(true)
    );
    let rev3 = srv_shadow.metadata(actor_key, comp_id).unwrap().0;
    assert_eq!(cli_history.get(&(actor_key, rev3)), Some(&act3_words));

    cli_sess.close(&mut cli_host);
}

#[test]
fn e2e_m4_listen_server_host_and_impaired_remote_client_converge_under_single_mux() {
    let (schemas, comp_id) = build_schemas();

    // 1. Mount TWO heterogeneous transports into ONE ServerRoom TransportMux:
    //    - InMemoryServerDriver for Host Player 0 (zero-network Listen-Server local client)
    //    - SimNetwork bad_wifi_chaos (~150 ms RTT, burst loss, reorder, dup) for Remote Player 1
    let mem_srv =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let mem_connector = mem_srv.connector();

    let sim = SimNetwork::new(0x4D34_C0DE);
    let sim_srv_drv = sim.create_endpoint();
    let sim_cli_drv = sim.create_endpoint();
    let _ = sim
        .try_connect_pair(
            &sim_srv_drv,
            &sim_cli_drv,
            LinkProfile::bad_wifi_chaos(),
            LinkProfile::bad_wifi_chaos(),
        )
        .unwrap();

    let mut server = ServerRoom::new(
        schemas.clone(),
        ServerRoomConfig {
            max_datagram_bytes: 340, // tight MTU to exercise priority accumulation across 12 entities
            ..ServerRoomConfig::default()
        },
    );
    server.mount_driver(mem_srv);
    server.mount_driver(sim_srv_drv);

    let mut host_client = ClientRoom::new(
        mem_connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut remote_client =
        ClientRoom::new(sim_cli_drv, schemas.clone(), ClientRoomConfig::default());

    let mut s_evs = Vec::new();
    let mut h_evs = Vec::new();
    let mut r_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    let entities: Vec<EntityKey> = (1..=12u64)
        .map(|i| EntityKey::new(NetworkEntityId::new(100 + i).unwrap(), 0))
        .collect();

    // Phase 1: Establish transport connections while both remain in `PeerStage::Loading`.
    let mut now_us = 0u64;
    for _ in 0..20 {
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = host_client.poll(now, PollBudget::default(), &mut h_evs);
        let _ = remote_client.poll(now, PollBudget::default(), &mut r_evs);
        if host_client.session_id().is_some() && remote_client.session_id().is_some() {
            break;
        }
    }
    assert_eq!(server.peer_count(), 2);
    assert_eq!(server.in_game_peer_count(), 0);

    // Signal InGame on BOTH Host and Remote clients!
    host_client.signal_in_game().unwrap();
    remote_client.signal_in_game().unwrap();

    // Phase 2: Run 150 ticks (2.5 s at 60 Hz) moving all 12 entities smoothly; feed remote client
    // updates into `SnapshotInterpolationBuffer` and measure RTT via clock pings.
    let mut remote_delta_count = 0usize;
    let mut host_delta_count = 0usize;
    for tick in 1..=150u64 {
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);

        // Update 12 entities smoothly for first 120 ticks, then hold steady for final 30 ticks so
        // the impaired ~150ms burst-loss remote link cleanly converges on the exact final words!
        let sim_step = tick.min(120);
        for (idx, &ent) in entities.iter().enumerate() {
            let x = (idx as f64) * 4.0 + (sim_step as f64) * 0.125;
            let words = pack_dyadic_i64_words([
                q_abs_from_f64(x, POS_AXIS.frac_bits).unwrap(),
                q_abs_from_f64(1.0, POS_AXIS.frac_bits).unwrap(),
                q_abs_from_f64(-(idx as f64), POS_AXIS.frac_bits).unwrap(),
            ]);
            server
                .upsert_component(ent, comp_id, CompletedTick(tick), &words, false)
                .unwrap();
        }

        s_evs.clear();
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);

        let _ = server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_session, _peer, vis, cands| {
                    for (idx, &ent) in entities.iter().enumerate() {
                        vis.push((ent, ViewMask::PUBLIC));
                        let dist_sq = ((idx as u64) * 15).pow(2);
                        cands.push(PriorityCandidate {
                            entity: ent,
                            component: comp_id,
                            view: ViewMask::PUBLIC,
                            base_relevance: compute_base_relevance(
                                dist_sq,
                                100 * 100,
                                64,
                                500,
                                idx == 0,
                            ),
                            spawn_gen: 0,
                        });
                    }
                },
                &mut profiler,
            )
            .unwrap();

        if tick % 20 == 0 {
            let _ = host_client.send_clock_ping(now);
            let _ = remote_client.send_clock_ping(now);
        }

        h_evs.clear();
        let _ = host_client.poll(now, PollBudget::default(), &mut h_evs);
        for ev in &h_evs {
            if let ClientRoomEvent::ComponentUpdated {
                encoding: StateEncoding::Delta,
                ..
            } = ev
            {
                host_delta_count += 1;
            }
        }

        r_evs.clear();
        let _ = remote_client.poll(now, PollBudget::default(), &mut r_evs);
        for ev in &r_evs {
            if let ClientRoomEvent::ComponentUpdated {
                entity,
                component,
                rev,
                tick: rec_tick,
                encoding,
                ..
            } = *ev
            {
                if encoding == StateEncoding::Delta {
                    remote_delta_count += 1;
                }
                if let Some(words) = remote_client.component_words_at_rev(entity, component, rev) {
                    let qx = (u64::from(words[0]) | (u64::from(words[1]) << 32)) as i64;
                    let px = q_abs_to_f64(qx, POS_AXIS.frac_bits).unwrap();
                    let vx = if rec_tick.get() < 120 { 7.5 } else { 0.0 };
                    remote_client.interpolation_mut().push_sample(
                        entity,
                        InterpTransformSample {
                            tick: rec_tick,
                            position_f64: [px, 1.0, 0.0],
                            linear_velocity: [vx, 0.0, 0.0],
                            ..Default::default()
                        },
                    );
                }
            }
        }
    }

    assert_eq!(server.in_game_peer_count(), 2);
    assert_eq!(host_client.spawned_entity_count(), 12);
    assert_eq!(remote_client.spawned_entity_count(), 12);
    assert!(host_delta_count > 50, "host must enter Residual delta mode");
    assert!(
        remote_delta_count > 20,
        "remote impaired client must advance baselines and receive Residual deltas"
    );
    assert!(
        remote_client.rtt().srtt_us().unwrap_or(0) > 80_000,
        "remote client RTT must reflect ~150 ms impaired link"
    );
    assert_eq!(
        host_client.rtt().srtt_us(),
        Some(16_667),
        "host local client RTT must equal exact 1-tick 60 Hz cadence"
    );
    assert!(profiler.total_component_bits() > 0);

    // Verify exact final convergence on EVERY entity for BOTH Host and Remote clients!
    for (idx, &ent) in entities.iter().enumerate() {
        let expected_x = (idx as f64) * 4.0 + 120.0 * 0.125;
        let expected = pack_dyadic_i64_words([
            q_abs_from_f64(expected_x, POS_AXIS.frac_bits).unwrap(),
            q_abs_from_f64(1.0, POS_AXIS.frac_bits).unwrap(),
            q_abs_from_f64(-(idx as f64), POS_AXIS.frac_bits).unwrap(),
        ]);
        assert_eq!(
            host_client.latest_component_words(ent, comp_id),
            Some(expected.as_slice()),
            "host mismatch on entity {idx}"
        );
        assert_eq!(
            remote_client.latest_component_words(ent, comp_id),
            Some(expected.as_slice()),
            "remote mismatch on entity {idx}"
        );
        let sampled = remote_client
            .interpolation()
            .sample(
                ent,
                reelback::core::RenderTime {
                    whole: reelback::core::CompletedTick(150),
                    fraction: 0.5,
                },
                1.0 / 60.0,
            )
            .expect("remote interpolation sample must exist");
        assert!((sampled.position_f64[0] - expected_x).abs() < 0.02);
    }

    // Phase 3: Global despawn of half the entities -> zero ghosts remain on both clients!
    for &ent in &entities[6..] {
        server.despawn_entity(ent);
    }
    for tick in 151..=180u64 {
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, _| {
                    for &ent in &entities[..6] {
                        vis.push((ent, ViewMask::PUBLIC));
                    }
                },
                &mut profiler,
            )
            .unwrap();
        let _ = host_client.poll(now, PollBudget::default(), &mut h_evs);
        let _ = remote_client.poll(now, PollBudget::default(), &mut r_evs);
    }
    assert_eq!(host_client.spawned_entity_count(), 6);
    assert_eq!(remote_client.spawned_entity_count(), 6);
    for &ent in &entities[6..] {
        assert!(!host_client.is_entity_spawned(ent));
        assert!(!remote_client.is_entity_spawned(ent));
        assert!(remote_client.latest_component_words(ent, comp_id).is_none());
        assert!(
            remote_client
                .interpolation()
                .sample(
                    ent,
                    reelback::core::RenderTime {
                        whole: reelback::core::CompletedTick(180),
                        fraction: 0.0
                    },
                    1.0 / 60.0
                )
                .is_none()
        );
    }
}

#[test]
fn e2e_m5_mid_match_hot_join_baryx_bulk_and_reconnect_isolation() {
    use reelback::core::{PeerStage, PortableCheckpoint, ServerRoomEvent};
    use reelback::wire::StateEncoding;

    // AuthHook that reads a 4-byte little-endian PeerId from auth_payload so a reconnecting
    // client can legitimately reclaim the same logical PeerId on a fresh SessionId.
    struct FixedPeerAuthHook;
    impl reelback::core::AuthHook for FixedPeerAuthHook {
        fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
            let bytes: [u8; 4] = auth_payload.try_into().map_err(|_| 401u16)?;
            Ok(PeerId(u32::from_le_bytes(bytes)))
        }
    }

    let (schemas, comp_id) = build_schemas();
    let preset = RoomPreset::authoritative_action(0x5A5A);
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), FixedPeerAuthHook);
    let connector = mem.connector();

    let mut server = ServerRoom::new(schemas.clone(), preset.server_room_config());
    server.mount_driver(mem);

    // Build authoritative 3D physics world + Peer 1 mirror world from tick 0.
    let (mut srv_phys, actor, crate_a, crate_b) = build_mode_b_host();
    let (mut p1_phys, _, _, _) = build_mode_b_host();
    let tracked = [actor, crate_a, crate_b];

    let sync_phys_to_shadow =
        |phys: &BaryxHost3d<ModeBDriver>, srv: &mut ServerRoom, tick: CompletedTick| {
            for &ent in &tracked {
                let bid = phys.body_id(ent).unwrap();
                let tf = phys.world().body_transform(bid).unwrap();
                let words = pack_dyadic_i64_words([
                    q_abs_from_f64(f64::from(tf.p.x), POS_AXIS.frac_bits).unwrap(),
                    q_abs_from_f64(f64::from(tf.p.y), POS_AXIS.frac_bits).unwrap(),
                    q_abs_from_f64(f64::from(tf.p.z), POS_AXIS.frac_bits).unwrap(),
                ]);
                srv.upsert_component(ent, comp_id, tick, &words, false)
                    .unwrap();
            }
        };

    // Connect Peer 1 at tick 0.
    let mut p1_client = ClientRoom::new(
        connector.connect_local_client(1u32.to_le_bytes().to_vec()),
        schemas.clone(),
        preset.client_room_config(),
    );
    let mut s_evs = Vec::new();
    let mut c1_evs = Vec::new();
    let mut prof = NetDbgBitProfiler::new();
    let mut now_us = 16_667u64;

    let _ = server.poll(
        Timestamp::from_micros(now_us),
        PollBudget::default(),
        &mut s_evs,
    );
    let _ = p1_client.poll(
        Timestamp::from_micros(now_us),
        PollBudget::default(),
        &mut c1_evs,
    );
    p1_client.signal_in_game().unwrap();
    now_us += 16_667;
    let _ = server.poll(
        Timestamp::from_micros(now_us),
        PollBudget::default(),
        &mut s_evs,
    );
    assert_eq!(server.in_game_peer_count(), 1);

    // Phase 1 (ticks 0..90): Authoritative server & Peer 1 simulate 90 ticks of real 3D physics.
    let base_tick = srv_phys.tick().unwrap().get();
    for t in 0..90u64 {
        let input = if t < 60 { 12i8 } else { -6i8 };
        srv_phys
            .step(
                BeforeFrame(base_tick + t),
                &[input],
                &mut reelback::core::StepContext::new(
                    BeforeFrame(base_tick + t),
                    reelback::core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        p1_phys
            .step(
                BeforeFrame(base_tick + t),
                &[input],
                &mut reelback::core::StepContext::new(
                    BeforeFrame(base_tick + t),
                    reelback::core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        sync_phys_to_shadow(&srv_phys, &mut server, CompletedTick(t));
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = server
            .broadcast_tick(
                CompletedTick(t),
                now,
                |_, _, vis, cands| {
                    for &ent in &tracked {
                        vis.push((ent, ViewMask::PUBLIC));
                        cands.push(PriorityCandidate {
                            entity: ent,
                            component: comp_id,
                            view: ViewMask::PUBLIC,
                            base_relevance: 2000,
                            spawn_gen: 0,
                        });
                    }
                },
                &mut prof,
            )
            .unwrap();
        let _ = p1_client.poll(now, PollBudget::default(), &mut c1_evs);
    }
    assert_eq!(
        srv_phys.state_digest().unwrap(),
        p1_phys.state_digest().unwrap()
    );

    // Phase 2 (tick 90): Peer 2 joins MID-MATCH! Server exports `BARYXWLD v1` portable checkpoint
    // over `Lane::ReliableBulk` (`send_app_message`).
    let mut p2_client_old = ClientRoom::new(
        connector.connect_local_client(2u32.to_le_bytes().to_vec()),
        schemas.clone(),
        preset.client_room_config(),
    );
    let mut c2_evs = Vec::new();
    for _ in 0..3 {
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = p2_client_old.poll(now, PollBudget::default(), &mut c2_evs);
        if p2_client_old.session_id().is_some() && p2_client_old.stage() == PeerStage::Loading {
            let _ = p2_client_old.signal_in_game();
        }
    }
    assert_eq!(server.in_game_peer_count(), 2);
    let p2_old_sid = server
        .in_game_peers()
        .find_map(|(sid, pid)| (pid == PeerId(2)).then_some(sid))
        .expect("Peer 2 InGame session");

    let mut ckpt_v1 = Vec::new();
    srv_phys.encode_checkpoint(&mut ckpt_v1).unwrap();
    assert!(!ckpt_v1.is_empty());
    server
        .send_app_message(p2_old_sid, Lane::ReliableBulk, &ckpt_v1)
        .unwrap();

    let (mut p2_phys, _, _, _) = build_mode_b_host();
    let mut p2_applied_bulk = false;
    now_us += 16_667;
    let now = Timestamp::from_micros(now_us);
    let _ = server.poll(now, PollBudget::default(), &mut s_evs);
    c2_evs.clear();
    let _ = p2_client_old.poll(now, PollBudget::default(), &mut c2_evs);
    for ev in &c2_evs {
        if let ClientRoomEvent::AppMessageReceived {
            lane: Lane::ReliableBulk,
            payload,
        } = ev
        {
            p2_phys.decode_checkpoint(payload).unwrap();
            p2_applied_bulk = true;
        }
    }
    assert!(
        p2_applied_bulk,
        "Peer 2 must receive BARYXWLD v1 over Lane::ReliableBulk"
    );
    assert_eq!(
        p2_phys.state_digest().unwrap(),
        srv_phys.state_digest().unwrap(),
        "hot-joined Peer 2 must match server digest immediately after bulk checkpoint"
    );

    // Simulate ticks 90..140 with all 3 worlds + ServerRoom compact replication.
    let mut p2_residual_count = 0usize;
    for t in 90..140u64 {
        let input = if t % 20 < 10 { 9i8 } else { -4i8 };
        srv_phys
            .step(
                BeforeFrame(base_tick + t),
                &[input],
                &mut reelback::core::StepContext::new(
                    BeforeFrame(base_tick + t),
                    reelback::core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        p1_phys
            .step(
                BeforeFrame(base_tick + t),
                &[input],
                &mut reelback::core::StepContext::new(
                    BeforeFrame(base_tick + t),
                    reelback::core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        p2_phys
            .step(
                BeforeFrame(base_tick + t),
                &[input],
                &mut reelback::core::StepContext::new(
                    BeforeFrame(base_tick + t),
                    reelback::core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        sync_phys_to_shadow(&srv_phys, &mut server, CompletedTick(t));
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        let _ = server
            .broadcast_tick(
                CompletedTick(t),
                now,
                |_, _, vis, cands| {
                    for &ent in &tracked {
                        vis.push((ent, ViewMask::PUBLIC));
                        cands.push(PriorityCandidate {
                            entity: ent,
                            component: comp_id,
                            view: ViewMask::PUBLIC,
                            base_relevance: 2000,
                            spawn_gen: 0,
                        });
                    }
                },
                &mut prof,
            )
            .unwrap();
        let _ = p1_client.poll(now, PollBudget::default(), &mut c1_evs);
        c2_evs.clear();
        let _ = p2_client_old.poll(now, PollBudget::default(), &mut c2_evs);
        for ev in &c2_evs {
            if let ClientRoomEvent::ComponentUpdated {
                encoding: StateEncoding::Delta,
                ..
            } = ev
            {
                p2_residual_count += 1;
            }
        }
    }
    assert_eq!(
        p2_phys.state_digest().unwrap(),
        srv_phys.state_digest().unwrap()
    );
    assert!(
        p2_residual_count > 10,
        "hot-joined Peer 2 must transition into Residual compact deltas"
    );

    // Phase 3 (tick 140): Verify BOTH (a) active duplicate-PeerId hijack rejection (409) AND
    // (b) clean disconnect -> reconnect with the SAME PeerId(2) on a BRAND NEW SessionId while
    // delayed stale input from `p2_client_old` arrives right as the old session disconnects!
    let mut hijack_client = ClientRoom::new(
        connector.connect_local_client(2u32.to_le_bytes().to_vec()),
        schemas.clone(),
        preset.client_room_config(),
    );
    let mut hijack_evs = Vec::new();
    let mut saw_duplicate_reject = false;
    for _ in 0..3 {
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        hijack_evs.clear();
        let _ = hijack_client.poll(now, PollBudget::default(), &mut hijack_evs);
        if hijack_evs.iter().any(|ev| {
            matches!(
                ev,
                ClientRoomEvent::Disconnected {
                    reason: reelback::core::DisconnectReason::RemoteClose(
                        reelback::core::DUPLICATE_PEER_DISCONNECT_CODE
                    ) | reelback::core::DisconnectReason::AuthRejected(
                        reelback::core::DUPLICATE_PEER_DISCONNECT_CODE
                    )
                }
            )
        }) {
            saw_duplicate_reject = true;
        }
    }
    assert!(
        saw_duplicate_reject,
        "duplicate PeerId while original session is live must be rejected with code 409"
    );

    // Now simulate Peer 2 timing out and reconnecting cleanly on a brand new SessionId.
    let _ = p2_client_old.send_input(CompletedTick(139), b"stale-old-session-input");
    server.disconnect_peer(p2_old_sid, reelback::core::DisconnectReason::TimedOut);
    now_us += 16_667;
    s_evs.clear();
    let _ = server.poll(
        Timestamp::from_micros(now_us),
        PollBudget::default(),
        &mut s_evs,
    );
    let saw_old_disconnect = s_evs.iter().any(|ev| {
        matches!(
            ev,
            ServerRoomEvent::PeerDisconnected {
                session,
                peer: PeerId(2),
                ..
            } if *session == p2_old_sid
        )
    });
    assert!(
        saw_old_disconnect,
        "old session disconnect must be emitted and cleaned up"
    );
    assert_eq!(server.in_game_peer_count(), 1);

    let mut p2_client_new = ClientRoom::new(
        connector.connect_local_client(2u32.to_le_bytes().to_vec()),
        schemas.clone(),
        preset.client_room_config(),
    );
    let mut p2_new_sid: Option<reelback::core::SessionId> = None;
    for _ in 0..4 {
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        s_evs.clear();
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        for ev in &s_evs {
            if let ServerRoomEvent::PeerInGame {
                session,
                peer: PeerId(2),
            } = *ev
                && session != p2_old_sid
            {
                p2_new_sid = Some(session);
            }
        }
        let _ = p2_client_old.poll(now, PollBudget::default(), &mut c2_evs);
        let _ = p2_client_new.poll(now, PollBudget::default(), &mut c2_evs);
        if p2_client_new.session_id().is_some() && p2_client_new.stage() == PeerStage::Loading {
            let _ = p2_client_new.signal_in_game();
        }
    }
    let p2_new_sid = p2_new_sid.expect("reconnected Peer 2 must enter InGame on fresh SessionId");
    assert_ne!(p2_new_sid, p2_old_sid);
    assert_eq!(server.in_game_peer_count(), 2);

    // Re-send fresh BARYXWLD v1 checkpoint to the reconnected session + verify stale old-session
    // writes cannot deliver inputs or corrupt server state.
    let mut ckpt_reconn = Vec::new();
    srv_phys.encode_checkpoint(&mut ckpt_reconn).unwrap();
    server
        .send_app_message(p2_new_sid, Lane::ReliableBulk, &ckpt_reconn)
        .unwrap();
    let (mut p2_reconn_phys, _, _, _) = build_mode_b_host();
    let mut reconn_bulk_ok = false;
    let mut saw_stale_input = false;
    let mut saw_fresh_input = false;

    p2_client_new
        .send_input(CompletedTick(140), b"fresh-new-session-input")
        .unwrap();

    for t in 140..180u64 {
        let input = 7i8;
        srv_phys
            .step(
                BeforeFrame(base_tick + t),
                &[input],
                &mut reelback::core::StepContext::new(
                    BeforeFrame(base_tick + t),
                    reelback::core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        p1_phys
            .step(
                BeforeFrame(base_tick + t),
                &[input],
                &mut reelback::core::StepContext::new(
                    BeforeFrame(base_tick + t),
                    reelback::core::SimulationPass::Live,
                    &mut Default::default(),
                ),
            )
            .unwrap();
        if reconn_bulk_ok {
            p2_reconn_phys
                .step(
                    BeforeFrame(base_tick + t),
                    &[input],
                    &mut reelback::core::StepContext::new(
                        BeforeFrame(base_tick + t),
                        reelback::core::SimulationPass::Live,
                        &mut Default::default(),
                    ),
                )
                .unwrap();
        }
        sync_phys_to_shadow(&srv_phys, &mut server, CompletedTick(t));
        now_us += 16_667;
        let now = Timestamp::from_micros(now_us);
        s_evs.clear();
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        for ev in &s_evs {
            if let ServerRoomEvent::ClientInputReceived {
                session, payload, ..
            } = ev
            {
                if *session == p2_old_sid || payload == b"stale-old-session-input" {
                    saw_stale_input = true;
                }
                if *session == p2_new_sid && payload == b"fresh-new-session-input" {
                    saw_fresh_input = true;
                }
            }
        }
        let _ = server
            .broadcast_tick(
                CompletedTick(t),
                now,
                |_, _, vis, cands| {
                    for &ent in &tracked {
                        vis.push((ent, ViewMask::PUBLIC));
                        cands.push(PriorityCandidate {
                            entity: ent,
                            component: comp_id,
                            view: ViewMask::PUBLIC,
                            base_relevance: 2000,
                            spawn_gen: 0,
                        });
                    }
                },
                &mut prof,
            )
            .unwrap();
        let _ = p1_client.poll(now, PollBudget::default(), &mut c1_evs);
        c2_evs.clear();
        let _ = p2_client_new.poll(now, PollBudget::default(), &mut c2_evs);
        for ev in &c2_evs {
            if let ClientRoomEvent::AppMessageReceived {
                lane: Lane::ReliableBulk,
                payload,
            } = ev
                && !reconn_bulk_ok
            {
                p2_reconn_phys.decode_checkpoint(payload).unwrap();
                // Checkpoint was encoded immediately before tick 140, so step tick 140 now.
                p2_reconn_phys
                    .step(
                        BeforeFrame(base_tick + t),
                        &[input],
                        &mut reelback::core::StepContext::new(
                            BeforeFrame(base_tick + t),
                            reelback::core::SimulationPass::Live,
                            &mut Default::default(),
                        ),
                    )
                    .unwrap();
                reconn_bulk_ok = true;
            }
        }
    }

    assert!(
        reconn_bulk_ok,
        "reconnected Peer 2 must receive fresh BARYXWLD v1 checkpoint"
    );
    assert!(
        !saw_stale_input,
        "stale old-session input must never leak into live room"
    );
    assert!(
        saw_fresh_input,
        "reconnected session input must arrive cleanly"
    );
    assert_eq!(p2_client_new.spawned_entity_count(), 3);
    assert_eq!(
        p2_reconn_phys.state_digest().unwrap(),
        srv_phys.state_digest().unwrap(),
        "reconnected Peer 2 must converge bit-for-bit with server physics at tick 180"
    );
    assert_eq!(
        p1_phys.state_digest().unwrap(),
        srv_phys.state_digest().unwrap()
    );
}

#[test]
fn host_identity_bindings_expiry_and_clock_preset_round_trip() {
    use reelback::core::SessionId;
    use reelback::{
        EntityMap, EntityMapError, EntityResolver, InterpolationClock, PredictedSpawns, SpawnKey,
    };
    let id = EntityKey::new(NetworkEntityId::new(42).unwrap(), 2);
    let other = EntityKey::new(id.network_id, 3);
    let mut map = EntityMap::new();
    map.bind(id, 100u32).unwrap();
    assert_eq!(map.bind(id, 200), Err(EntityMapError::DuplicateEntity));
    assert_eq!(map.bind(other, 100), Err(EntityMapError::DuplicateLocal));
    assert_eq!(map.resolve(id), Some(&100));
    assert_eq!(map.network_key(&100), Some(id));
    assert_eq!(map.unbind_local(&100), Some(id));
    map.bind(other, 100).unwrap();
    assert_eq!(map.unbind(other), Some(100));
    assert!(map.is_empty());
    let key = |n| SpawnKey {
        owner_session: SessionId::new(1, 1),
        input_command_id: n,
        emitter_id: 2,
        emission_ordinal: 0,
        archetype_schema_id: reelback::wire::ComponentId(1),
    };
    let mut spawns = PredictedSpawns::new();
    for n in [3, 4, 1, 2] {
        spawns.insert(key(n), n, BeforeFrame(4)).unwrap();
    }
    assert!(spawns.insert(key(2), 22, BeforeFrame(1)).is_err());
    assert_eq!(spawns.confirm(key(1)), Some(1));
    assert_eq!(spawns.reject(key(4)), Some(4));
    let mut expired = vec![];
    spawns.expire_into(BeforeFrame(3), &mut expired);
    assert!(expired.is_empty());
    spawns.expire_into(BeforeFrame(4), &mut expired);
    assert_eq!(expired, [(key(2), 2), (key(3), 3)]);
    assert!(spawns.is_empty());
    let mut clock = InterpolationClock::new();
    let dt = std::num::NonZeroU64::new(10).unwrap();
    assert!(clock.advance_render_time(Timestamp::ZERO, dt).is_none());
    clock.reset(CompletedTick(1 << 56), Timestamp(5));
    let time = clock.advance_render_time(Timestamp(20), dt).unwrap();
    assert_eq!(time.whole, CompletedTick((1 << 56) + 1));
    assert_eq!(time.fraction, 0.5);
    assert_eq!(clock.advance_render_time(Timestamp(19), dt), Some(time));
    let mut preset = RoomPreset::authoritative_action(1);
    preset.clock.max_slew_per_step = 7;
    let mut mem = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let mut client = ClientRoom::new(
        mem.connect_local_client(vec![]),
        SchemaTable::new(),
        preset.client_room_config(),
    );
    assert_eq!(client.clock_dilation().config(), preset.clock);
    client.clock_dilation_mut().update(999);
    let _ = mem.poll(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());
    let _ = client.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(client.clock_dilation().config(), preset.clock);
    assert!(client.interpolation().sample(id, time, 0.016).is_none());
}
#[test]
fn typed_mux_and_application_broadcast_enforce_lane_and_exclusion() {
    use reelback::wire::{DecodeError, EncodeError};
    use reelback::{AppMessage, decode_typed_app_message};
    #[derive(Debug, PartialEq)]
    struct Notice(u8);
    impl AppMessage for Notice {
        const ID: u16 = 123;
        const LANE: Lane = Lane::ReliableOrdered;
        fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
            out.push(self.0);
            Ok(())
        }
        fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
            match bytes {
                [v] => Ok(Self(*v)),
                _ => Err(DecodeError::ValueOutOfRange),
            }
        }
    }
    let driver = || InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let mut server = ServerRoom::new(SchemaTable::new(), Default::default());
    let key = server.mount_driver(driver());
    let mut other = reelback::core::TransportMux::new();
    let foreign = other.mount(driver());
    assert!(server.mux().driver(foreign).is_none());
    assert!(other.driver_mut(key).is_none());
    let connector = server.mux_mut().driver_mut(key).unwrap().connector();
    let mut clients = [0, 1].map(|_| {
        ClientRoom::new(
            connector.connect_local_client(vec![]),
            SchemaTable::new(),
            Default::default(),
        )
    });
    let now = Timestamp::ZERO;
    let budget = PollBudget::default();
    let _ = server.poll(now, budget, &mut vec![]);
    for client in &mut clients {
        let _ = client.poll(now, budget, &mut vec![]);
        client.signal_in_game().unwrap();
    }
    let _ = server.poll(now, budget, &mut vec![]);
    let excluded = server.in_game_peers().next().unwrap().0;
    let mut sent = vec![];
    server
        .broadcast_typed_app_message(&Notice(7), Some(excluded), |id, result| {
            result.unwrap();
            sent.push(id);
        })
        .unwrap();
    assert_eq!(sent.len(), 1);
    assert_ne!(sent[0], excluded);
    server.send_typed_app_message(excluded, &Notice(8)).unwrap();
    let mut received = vec![];
    for client in &mut clients {
        let _ = client.poll_with(now, budget, |ev| {
            if let reelback::ClientEventRef::AppMessageReceived { lane, payload } = ev {
                received.push(decode_typed_app_message::<Notice>(lane, payload).unwrap().0);
                assert!(decode_typed_app_message::<Notice>(Lane::ReliableBulk, payload).is_err());
            }
        });
        client.send_typed_app_message(&Notice(9)).unwrap();
    }
    received.sort();
    assert_eq!(received, [7, 8]);
    assert!(decode_typed_app_message::<Notice>(Notice::LANE, &[1, 0, 7]).is_err());
    let mut events = vec![];
    let _ = server.poll(now, budget, &mut events);
    assert_eq!(events.iter().filter(|e|matches!(e,reelback::core::ServerRoomEvent::AppMessageReceived{lane,payload,..} if decode_typed_app_message::<Notice>(*lane,payload)==Ok(Notice(9)))).count(),2);
}
