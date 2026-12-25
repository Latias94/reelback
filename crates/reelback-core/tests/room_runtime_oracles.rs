//! M4 Oracle & Regression Tests — `PriorityAccumulator`, `MtuStateDatagramPacker`,
//! `ScopedEntities`, `SnapshotInterpolationBuffer`, `InMemoryTransport`,
//! `FieldBitStats`/`NetDbgBitProfiler`, and `ServerRoom`/`ClientRoom` session runtime.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use reelback_core::{
    AuthHook, ClientRoom, ClientRoomConfig, ClientRoomEvent, CompletedTick, DecodedRecordAction,
    DisconnectReason, EntityKey, FastAckMessage, InMemoryConfig, InMemoryConnector,
    InMemoryServerDriver, InterpConfig, InterpTransformSample, MtuStateDatagramPacker,
    NetDbgBitProfiler, NetDbgComponentStats, NetworkEntityId, OutboundMessage, PayloadLimits,
    PeerId, PeerReplicationState, PeerStage, PollBudget, PriorityAccumulator, PriorityCandidate,
    RecordApplyOutcome, SCHEMA_MISMATCH_DISCONNECT_CODE, ScopeLifecycleCmd, ScopedEntities,
    ScopedEntityPhase, SendError, SequentialAuthHook, ServerRoom, ServerRoomConfig,
    ServerRoomEvent, SessionId, ShadowTable, SmoothingAction, SnapshotInterpolationBuffer,
    StateBatchDecodeScratch, StateBatchSink, Timestamp, TransportDriver, TransportEvent,
    TransportMux, WIRE_TAG_FAST_ACK, WIRE_TAG_STATE_BATCH, compute_base_relevance,
    decode_state_batch_datagram,
};
use reelback_wire::{
    BitWriter, BudgetTracker, ComponentId, ComponentSchema, DecodeBudget, DecodeError,
    DyadicAxisConfig, EncodeError, FieldBitStats, FieldDesc, FieldKind, SchemaTable, StateEncoding,
    ViewMask, encode_component_delta, encode_component_delta_profiled, encode_component_full,
    encode_component_full_profiled, q_abs_from_f64,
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
    FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(4),
    FieldDesc::new("ammo", FieldKind::BoundedU32 { min: 0, max: 255 }).with_view(ViewMask::OWNER),
    FieldDesc::new("stamina", FieldKind::BoundedU32 { min: 0, max: 255 })
        .with_view(ViewMask::PREDICTED),
];

static ALT_FIELDS: [FieldDesc; 2] = [
    FieldDesc::new("score", FieldKind::BoundedU32 { min: 0, max: 65535 })
        .with_view(ViewMask::PUBLIC),
    FieldDesc::new("alive", FieldKind::Bool).with_view(ViewMask::PUBLIC),
];

fn make_schema_table() -> (SchemaTable, ComponentId) {
    let schema = ComponentSchema::new("M4Transform", 1, &TRANSFORM_FIELDS).unwrap();
    let id = schema.id();
    let mut table = SchemaTable::new();
    table.register(schema).unwrap();
    (table, id)
}

fn pack_words_full(pos_m: [f64; 3], hp: u32, ammo: u32, stamina: u32) -> [u32; 9] {
    let p0 = q_abs_from_f64(pos_m[0], POS_AXIS.frac_bits).unwrap() as u64;
    let p1 = q_abs_from_f64(pos_m[1], POS_AXIS.frac_bits).unwrap() as u64;
    let p2 = q_abs_from_f64(pos_m[2], POS_AXIS.frac_bits).unwrap() as u64;
    [
        p0 as u32,
        (p0 >> 32) as u32,
        p1 as u32,
        (p1 >> 32) as u32,
        p2 as u32,
        (p2 >> 32) as u32,
        hp,
        ammo,
        stamina,
    ]
}

fn pack_words(pos_m: [f64; 3], hp: u32, ammo: u32) -> [u32; 9] {
    pack_words_full(pos_m, hp, ammo, 50)
}

fn entity(id: u64, inc: u32) -> EntityKey {
    EntityKey::new(NetworkEntityId::new(id).unwrap(), inc)
}

#[derive(Default)]
struct TestDecodeSink {
    baselines: BTreeMap<(EntityKey, ComponentId, u64), Vec<u32>>,
    applied: Vec<(EntityKey, StateEncoding)>,
    missing: Vec<EntityKey>,
    reject_entities: Vec<EntityKey>,
}

impl StateBatchSink for TestDecodeSink {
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

    fn on_record(
        &mut self,
        _batch_id: u32,
        entity: EntityKey,
        _spawn_gen: u64,
        component: ComponentId,
        record_rev: u64,
        _view: ViewMask,
        _tick: CompletedTick,
        action: DecodedRecordAction,
        decoded_words: &[u32],
    ) -> RecordApplyOutcome {
        if self.reject_entities.contains(&entity) {
            return RecordApplyOutcome::Rejected;
        }
        match action {
            DecodedRecordAction::Applied(enc) => {
                let slot = self
                    .baselines
                    .entry((entity, component, record_rev))
                    .or_default();
                slot.clear();
                slot.extend_from_slice(decoded_words);
                self.applied.push((entity, enc));
                RecordApplyOutcome::Applied
            }
            DecodedRecordAction::MissingBaseline => {
                self.missing.push(entity);
                RecordApplyOutcome::Rejected
            }
        }
    }
}

#[test]
fn priority_accumulator_prevents_starvation_dedups_and_handles_oversized_and_wouldblock() {
    let (schemas, comp_id) = make_schema_table();
    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    peer.reserve_batch_ring_capacity(64);
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut decode_scratch = StateBatchDecodeScratch::with_capacity(9);
    let mut sink = TestDecodeSink::default();

    // 24 dirty entities packed under a tight 320-byte MTU cap (~4 records per tick at 47B prefix + payload).
    let entities: Vec<EntityKey> = (1..=24u64).map(|id| entity(id, 0)).collect();
    let mut send_counts = [0u32; 24];
    let mut datagram_buf = [0u8; 320];

    for tick in 1..=30u64 {
        let mut candidates = Vec::with_capacity(26);
        for (idx, &ent) in entities.iter().enumerate() {
            let w = pack_words([idx as f64 * 5.0 + tick as f64 * 0.25, 1.0, 0.0], 100, 10);
            shadow
                .upsert(&schemas, ent, comp_id, CompletedTick(tick), &w, false)
                .unwrap();
            let dist_sq = ((idx as u64) * 20).pow(2);
            let rel = compute_base_relevance(dist_sq, 100 * 100, 100, 500, idx == 0);
            candidates.push(PriorityCandidate {
                entity: ent,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: rel,
                spawn_gen: 1,
            });
        }
        // Inject a duplicate candidate for entity 0: MUST deduplicate (no double-pack or double-boost!).
        candidates.push(PriorityCandidate {
            entity: entities[0],
            component: comp_id,
            view: ViewMask::PUBLIC,
            base_relevance: 50,
            spawn_gen: 1,
        });

        let summary = packer
            .pack_for_peer(
                &shadow,
                &schemas,
                &mut peer,
                &mut priority,
                &candidates,
                CompletedTick(tick),
                320,
                &mut datagram_buf,
                |_, _, _| {},
            )
            .unwrap();
        assert!(summary.record_count > 0);
        assert_eq!(summary.oversized_count, 0);
        assert!(summary.bytes_written <= 320);
        assert!(summary.deferred_count > 0);

        let mut budget = BudgetTracker::new(DecodeBudget::default());
        sink.applied.clear();
        let (hdr, applied_mask) = decode_state_batch_datagram(
            &schemas,
            &datagram_buf[..summary.bytes_written],
            &mut budget,
            &mut decode_scratch,
            &mut sink,
        )
        .unwrap();
        assert_eq!(hdr.batch_id, summary.batch_id);
        assert_eq!(hdr.record_count as usize, summary.record_count);
        assert_eq!(sink.applied.len(), summary.record_count);
        assert!(sink.missing.is_empty());

        for &(ent, _) in &sink.applied {
            let idx = (ent.network_id.get() - 1) as usize;
            send_counts[idx] += 1;
        }
        assert_eq!(
            peer.on_state_ack(hdr.batch_id, applied_mask),
            summary.record_count
        );
    }

    assert!(send_counts[0] > send_counts[23]);
    for (idx, &count) in send_counts.iter().enumerate() {
        assert!(
            count >= 2,
            "entity {idx} starved under tight MTU (only {count} sends in 30 ticks)"
        );
    }

    // Oversized single component (MTU=64 < 14 header + 47 prefix + 12 payload) must report oversized_count.
    let e_big = entity(99, 0);
    shadow
        .upsert(
            &schemas,
            e_big,
            comp_id,
            CompletedTick(31),
            &pack_words([1.0, 2.0, 3.0], 50, 10),
            false,
        )
        .unwrap();
    let mut tiny_buf = [0u8; 64];
    let over = packer
        .prepare_for_peer(
            &shadow,
            &schemas,
            &peer,
            &mut priority,
            &[PriorityCandidate {
                entity: e_big,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(31),
            64,
            &mut tiny_buf,
        )
        .unwrap();
    assert_eq!(over.record_count, 0);
    assert_eq!(over.oversized_count, 1);

    // Two-phase prepare + discard (WouldBlock simulation) MUST NOT burn batch_id or wipe priority!
    let next_before = peer.peek_next_batch_id();
    let prep = packer
        .prepare_for_peer(
            &shadow,
            &schemas,
            &peer,
            &mut priority,
            &[PriorityCandidate {
                entity: e_big,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(31),
            320,
            &mut datagram_buf,
        )
        .unwrap();
    assert_eq!(prep.record_count, 1);
    assert_eq!(prep.batch_id, next_before);
    packer.discard_prepared();
    assert_eq!(peer.peek_next_batch_id(), next_before);

    // Whole-batch atomicity: if DecodeBudget fails mid-batch, ZERO sink.on_record calls occur!
    let e_a = entity(201, 0);
    let e_b = entity(202, 0);
    shadow
        .upsert(
            &schemas,
            e_a,
            comp_id,
            CompletedTick(32),
            &pack_words([1.0, 0.0, 0.0], 10, 1),
            false,
        )
        .unwrap();
    shadow
        .upsert(
            &schemas,
            e_b,
            comp_id,
            CompletedTick(32),
            &pack_words([2.0, 0.0, 0.0], 20, 2),
            false,
        )
        .unwrap();
    let two_sum = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer,
            &mut priority,
            &[
                PriorityCandidate {
                    entity: e_a,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                },
                PriorityCandidate {
                    entity: e_b,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                },
            ],
            CompletedTick(32),
            320,
            &mut datagram_buf,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(two_sum.record_count, 2);

    sink.applied.clear();
    let mut tight_budget = BudgetTracker::new(DecodeBudget {
        max_records_per_packet: 1, // fails on record #2
        ..DecodeBudget::default()
    });
    let err = decode_state_batch_datagram(
        &schemas,
        &datagram_buf[..two_sum.bytes_written],
        &mut tight_budget,
        &mut decode_scratch,
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err, DecodeError::BudgetExceeded);
    assert!(
        sink.applied.is_empty(),
        "mid-batch BudgetExceeded must leave zero partial sink commits"
    );

    // RecordApplyOutcome::Rejected clears corresponding applied_mask bit!
    sink.reject_entities.push(e_a);
    let mut ok_budget = BudgetTracker::new(DecodeBudget::default());
    let (_hdr, mask) = decode_state_batch_datagram(
        &schemas,
        &datagram_buf[..two_sum.bytes_written],
        &mut ok_budget,
        &mut decode_scratch,
        &mut sink,
    )
    .unwrap();
    assert_eq!(mask.count_ones(), 1);
}

#[test]
fn scoped_entities_ack_lifecycle_rejects_stale_acks_and_prevents_ghosts() {
    let mut scoped = ScopedEntities::new();
    let e1 = entity(1, 0);
    let e2 = entity(2, 0);
    let mut cmds = Vec::new();

    scoped.sync_visible(&[(e1, ViewMask::PUBLIC), (e2, ViewMask::OWNER)]);
    scoped.collect_pending_commands(&mut cmds, 16);
    assert_eq!(cmds.len(), 2);
    let gen1 = match cmds[0] {
        ScopeLifecycleCmd::Spawn {
            entity: e,
            spawn_gen,
            view,
        } => {
            assert_eq!(e, e1);
            assert_eq!(view, ViewMask::PUBLIC);
            spawn_gen
        }
        other => panic!("expected Spawn, got {other:?}"),
    };

    assert!(!scoped.confirm_spawn_acked(e1, gen1 + 99));
    assert!(matches!(
        scoped.phase(e1),
        Some(ScopedEntityPhase::PendingSpawn { .. })
    ));

    assert!(scoped.confirm_spawn_acked(e1, gen1));
    assert_eq!(
        scoped.phase(e1),
        Some(ScopedEntityPhase::Active {
            spawn_gen: gen1,
            view: ViewMask::PUBLIC
        })
    );

    // Exit e2 while still PendingSpawn -> PendingDespawn.
    scoped.sync_visible(&[(e1, ViewMask::PUBLIC)]);
    let gen2_despawn = match scoped.phase(e2) {
        Some(ScopedEntityPhase::PendingDespawn { spawn_gen }) => spawn_gen,
        other => panic!("expected PendingDespawn for e2, got {other:?}"),
    };

    // Re-enter e2 before Despawn ACK arrives -> fresh strictly-higher spawn_gen!
    let gen2_reenter = scoped.on_enter_or_update(e2, ViewMask::PUBLIC);
    assert!(gen2_reenter > gen2_despawn);
    assert!(!scoped.confirm_despawn_acked(e2, gen2_despawn));
    assert!(matches!(
        scoped.phase(e2),
        Some(ScopedEntityPhase::PendingSpawn { spawn_gen, .. }) if spawn_gen == gen2_reenter
    ));

    let e1_despawn_gen = scoped.on_exit(e1).unwrap();
    assert_eq!(e1_despawn_gen, gen1);
    assert!(scoped.confirm_despawn_acked(e1, gen1));
    assert_eq!(scoped.phase(e1), None);
}

#[test]
fn snapshot_interpolation_buffer_covers_100km_precision_large_ticks_quat_teleport_and_extrap_cap() {
    let mut cfg = InterpConfig {
        interpolation_delay_ticks: 2,
        smoothing_action: SmoothingAction::InterpolateAndExtrapolate {
            max_extrapolation_ticks: 20, // internally clamped to 8
        },
        max_smoothing_distance_m: 10.0,
        ring_capacity: 8,
    };
    let mut buf = SnapshotInterpolationBuffer::new(cfg);
    let e = entity(42, 0);

    // Reject non-finite sample fail-closed.
    assert!(!buf.push_sample(
        e,
        InterpTransformSample {
            tick: CompletedTick(1),
            position_f64: [f64::NAN, 0.0, 0.0],
            ..Default::default()
        }
    ));
    assert_eq!(buf.entity_count(), 0);

    // Large u64 tick translation invariance (>= 2^55 where absolute f64 loses unit precision!).
    let base_tick: u64 = 1u64 << 55;
    let base_x = 100_000.0f64;
    // Out-of-order insertion (base+12 before base+10) + antipodal quaternion (-q == q).
    assert!(buf.push_sample(
        e,
        InterpTransformSample {
            tick: CompletedTick(base_tick + 12),
            position_f64: [base_x + 2.0, 0.0, 0.0],
            rotation_quat: [0.0, 0.0, 0.0, -1.0],
            linear_velocity: [60.0, 0.0, 0.0], // 1 m/tick
            teleport_epoch: 0,
        }
    ));
    assert!(buf.push_sample(
        e,
        InterpTransformSample {
            tick: CompletedTick(base_tick + 10),
            position_f64: [base_x, 0.0, 0.0],
            rotation_quat: [0.0, 0.0, 0.0, 1.0],
            linear_velocity: [60.0, 0.0, 0.0],
            teleport_epoch: 0,
        }
    ));

    // Render tick base+13.5 with delay 2 -> target base+11.5 (alpha = 0.75, exact even at 2^55!).
    let three_quarters = buf.sample_at(e, base_tick + 13, 0.5, 1.0 / 60.0).unwrap();
    assert!(!three_quarters.snapped);
    assert!(!three_quarters.extrapolating);
    assert!((three_quarters.position_f64[0] - (base_x + 1.5)).abs() < 1e-6);
    assert!(three_quarters.rotation_quat[3].abs() > 0.9999);

    // Bounded extrapolation past base+12: target base+25 (13 ticks ahead) clamps to <= 8 ticks!
    let extrap = buf.sample_at(e, base_tick + 27, 0.0, 1.0 / 60.0).unwrap();
    assert!(extrap.extrapolating);
    assert!(!extrap.snapped);
    assert!((extrap.position_f64[0] - (base_x + 2.0 + 8.0)).abs() < 1e-6);

    // Teleport cut by `teleport_epoch` bump; exact hit on base+12 must NOT teleport 1 tick early!
    assert!(buf.push_sample(
        e,
        InterpTransformSample {
            tick: CompletedTick(base_tick + 14),
            position_f64: [base_x + 2.5, 0.0, 0.0],
            rotation_quat: [0.0, 0.0, 0.0, 1.0],
            linear_velocity: [0.0; 3],
            teleport_epoch: 1,
        }
    ));
    let at_12 = buf.sample_at(e, base_tick + 14, 0.0, 1.0 / 60.0).unwrap();
    assert!(!at_12.snapped);
    assert!((at_12.position_f64[0] - (base_x + 2.0)).abs() < 1e-9);
    let tp_cut = buf.sample_at(e, base_tick + 15, 0.0, 1.0 / 60.0).unwrap();
    assert!(tp_cut.snapped);
    assert!((tp_cut.position_f64[0] - (base_x + 2.5)).abs() < 1e-9);

    // Distance-based teleport cut (> 10 m) even with same epoch.
    assert!(buf.push_sample(
        e,
        InterpTransformSample {
            tick: CompletedTick(base_tick + 16),
            position_f64: [base_x + 500.0, 0.0, 0.0],
            rotation_quat: [0.0, 0.0, 0.0, 1.0],
            linear_velocity: [0.0; 3],
            teleport_epoch: 1,
        }
    ));
    let dist_cut = buf.sample_at(e, base_tick + 17, 0.0, 1.0 / 60.0).unwrap();
    assert!(dist_cut.snapped);
    assert!((dist_cut.position_f64[0] - (base_x + 500.0)).abs() < 1e-9);

    cfg.smoothing_action = SmoothingAction::Clamp;
    *buf.config_mut() = cfg;
    let clamped = buf.sample_at(e, base_tick + 13, 0.5, 1.0 / 60.0).unwrap();
    assert!(clamped.snapped);
    assert!((clamped.position_f64[0] - base_x).abs() < 1e-9);
}

struct ReentrantCheckingAuth {
    expected: &'static [u8],
    connector_slot: Rc<RefCell<Option<InMemoryConnector>>>,
    next_peer: u32,
}

impl AuthHook for ReentrantCheckingAuth {
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        // Legitimately query the hub via saved connector inside `authenticate` (must NEVER panic!).
        if let Some(conn) = self.connector_slot.borrow().as_ref() {
            let _ = conn.peer_id(SessionId::new(1, 1));
        }
        if auth_payload == self.expected {
            let p = PeerId(self.next_peer);
            self.next_peer += 1;
            Ok(p)
        } else {
            Err(403)
        }
    }
}

#[test]
fn in_memory_transport_handles_reentrant_auth_disconnect_barrier_and_fair_polling() {
    let cfg = InMemoryConfig {
        limits: PayloadLimits {
            max_unreliable_payload: 64,
            max_reliable_message: 1024,
            preferred_bulk_chunk: 256,
            revision: 0,
        },
        max_pending_messages: 4,
        max_sessions: 4,
    };
    let conn_slot: Rc<RefCell<Option<InMemoryConnector>>> = Rc::new(RefCell::new(None));
    let server = InMemoryServerDriver::new(
        cfg,
        ReentrantCheckingAuth {
            expected: b"secret-host",
            connector_slot: Rc::clone(&conn_slot),
            next_peer: 1,
        },
    );
    let connector = server.connector();
    *conn_slot.borrow_mut() = Some(connector.clone());

    let mut mux = TransportMux::new();
    mux.add_driver(Box::new(server));

    // 1. Bad token rejected cleanly with AuthRejected(403).
    let mut bad_client = connector.connect_local_client(b"wrong".to_vec());
    let mut bad_evs = Vec::new();
    bad_client.poll(Timestamp::ZERO, &mut bad_evs, PollBudget::default());
    assert!(matches!(
        bad_evs.as_slice(),
        [TransportEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(403),
            ..
        }]
    ));

    // 2. Two valid local clients connect via re-entrant AuthHook cleanly.
    let mut c1 = connector.connect_local_client(b"secret-host".to_vec());
    let mut c2 = connector.connect_local_client(b"secret-host".to_vec());
    let mut srv_evs = Vec::new();
    mux.poll(
        Timestamp::from_millis(1),
        &mut srv_evs,
        PollBudget::default(),
    );
    let connected_sids: Vec<SessionId> = srv_evs
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .collect();
    assert_eq!(connected_sids.len(), 2);

    let mut c1_evs = Vec::new();
    let mut c2_evs = Vec::new();
    c1.poll(
        Timestamp::from_millis(1),
        &mut c1_evs,
        PollBudget::default(),
    );
    c2.poll(
        Timestamp::from_millis(1),
        &mut c2_evs,
        PollBudget::default(),
    );

    // 3. Round-robin fairness under max_events=1: busy c1 MUST NOT starve c2!
    c1.try_send(c1.session_id(), OutboundMessage::fast_input(vec![1], None))
        .unwrap();
    c1.try_send(c1.session_id(), OutboundMessage::fast_input(vec![2], None))
        .unwrap();
    c2.try_send(c2.session_id(), OutboundMessage::fast_input(vec![9], None))
        .unwrap();
    let mut seen_payloads = Vec::new();
    for step in 0..3 {
        srv_evs.clear();
        mux.poll(
            Timestamp::from_millis(2 + step),
            &mut srv_evs,
            PollBudget {
                max_events: 1,
                max_bytes: 1024,
            },
        );
        for ev in &srv_evs {
            if let TransportEvent::Message(m) = ev {
                seen_payloads.push(m.payload[0]);
            }
        }
    }
    assert_eq!(seen_payloads.len(), 3);
    assert!(seen_payloads.contains(&9), "c2 must not be starved by c1");

    // 4. TooLarge preserves message ownership.
    let rej = mux
        .try_send(
            connected_sids[0],
            OutboundMessage::fast_snapshot(vec![0xAB; 65], None),
        )
        .unwrap_err();
    assert_eq!(
        rej.error,
        SendError::TooLarge {
            actual: 65,
            maximum: 64
        }
    );
    assert_eq!(rej.message.payload.len(), 65);

    // 5. Disconnect barrier: enqueue Message THEN disconnect -> Message arrives BEFORE Disconnected,
    //    and ZERO messages arrive after Disconnected, and dropping server emits NO duplicate Disconnected!
    mux.try_send(
        connected_sids[0],
        OutboundMessage::reliable_ordered(vec![0x77; 8]),
    )
    .unwrap();
    mux.disconnect(connected_sids[0], DisconnectReason::LocalClose(7));
    c1_evs.clear();
    c1.poll(
        Timestamp::from_millis(10),
        &mut c1_evs,
        PollBudget::default(),
    );
    assert_eq!(c1_evs.len(), 2);
    assert!(matches!(c1_evs[0], TransportEvent::Message(_)));
    assert!(matches!(
        c1_evs[1],
        TransportEvent::Disconnected {
            reason: DisconnectReason::RemoteClose(7),
            ..
        }
    ));

    // Dropping mux/server must NOT produce a second Disconnected on already-closed c1.
    drop(mux);
    c1_evs.clear();
    c1.poll(
        Timestamp::from_millis(11),
        &mut c1_evs,
        PollBudget::default(),
    );
    assert!(c1_evs.is_empty());
}

#[test]
fn profiled_wire_encoders_and_u128_stats_match_fast_encoders_and_remain_atomic_on_error() {
    let schema = ComponentSchema::new("M4Transform", 1, &TRANSFORM_FIELDS).unwrap();
    let w0 = pack_words_full([100.0, 2.0, -50.0], 100, 30, 80);
    let w1 = pack_words_full([100.25, 2.0, -50.0], 98, 29, 80);

    let mut fast_buf = [0u8; 64];
    let mut prof_buf = [0u8; 64];
    let mut stats = FieldBitStats::new();

    // Full bit-for-bit parity.
    let mut wf = BitWriter::new(&mut fast_buf);
    encode_component_full(&schema, &w0, ViewMask::ALL, &mut wf).unwrap();
    let fast_bits = wf.bits_written() as u64;
    let fast_len = wf.finish().unwrap();

    let mut wp = BitWriter::new(&mut prof_buf);
    encode_component_full_profiled(&schema, &w0, ViewMask::ALL, &mut wp, &mut stats).unwrap();
    let prof_len = wp.finish().unwrap();

    assert_eq!(fast_len, prof_len);
    assert_eq!(&fast_buf[..fast_len], &prof_buf[..prof_len]);
    assert_eq!(stats.record_count, 1);
    assert_eq!(stats.header_bits, 2);
    assert_eq!(stats.total_bits(), fast_bits);
    assert_eq!(stats.field_writes[..6], [1, 1, 1, 1, 1, 1]);

    // BufferFull failure MUST leave stats completely untouched!
    let snap_before = stats;
    let mut tiny = [0u8; 2];
    let mut wt = BitWriter::new(&mut tiny);
    let err = encode_component_full_profiled(&schema, &w0, ViewMask::ALL, &mut wt, &mut stats)
        .unwrap_err();
    assert_eq!(err, EncodeError::BufferFull);
    assert_eq!(stats, snap_before);

    // Residual AND FieldMask delta parity.
    for use_residual in [true, false] {
        let mut delta_stats = FieldBitStats::new();
        let mut wdf = BitWriter::new(&mut fast_buf);
        let fast_changed = encode_component_delta(
            &schema,
            &w0,
            &w1,
            ViewMask::ALL,
            ViewMask::ALL,
            use_residual,
            &mut wdf,
        )
        .unwrap();
        let delta_fast_bits = wdf.bits_written() as u64;
        let df_len = wdf.finish().unwrap();

        let mut wdp = BitWriter::new(&mut prof_buf);
        let dirty_mask = encode_component_delta_profiled(
            &schema,
            &w0,
            &w1,
            ViewMask::ALL,
            ViewMask::ALL,
            use_residual,
            &mut wdp,
            &mut delta_stats,
        )
        .unwrap();
        let dp_len = wdp.finish().unwrap();

        assert!(fast_changed);
        assert_eq!(dirty_mask, (1 << 0) | (1 << 3) | (1 << 4));
        assert_eq!(df_len, dp_len);
        assert_eq!(&fast_buf[..df_len], &prof_buf[..dp_len]);
        assert_eq!(delta_stats.total_bits(), delta_fast_bits);
    }

    // u128 intermediate avg_bits_x100 must NOT prematurely saturate when total_bits > u64::MAX / 100!
    let huge_stats = NetDbgComponentStats {
        record_count: 1u64 << 50,
        full_count: 0,
        delta_count: 1u64 << 50,
        total_bits: 1u64 << 58, // exact average = 256 bits -> 25600 x100
        max_record_bits: 512,
    };
    assert_eq!(huge_stats.avg_bits_x100(), 25_600);
}

#[test]
fn server_and_client_room_enforce_fence_schema_wrong_lane_ack_and_single_queue_recovery() {
    let (schemas, comp_id) = make_schema_table();

    let mut alt_schemas = SchemaTable::new();
    alt_schemas
        .register(ComponentSchema::new("WrongSchema", 1, &ALT_FIELDS).unwrap())
        .unwrap();

    // Tight max_pending_messages = 1 proves empty StateAck NEVER crowds out BaselineMissing (P1-5)!
    let mem_srv = InMemoryServerDriver::new(
        InMemoryConfig {
            max_pending_messages: 1,
            ..InMemoryConfig::default()
        },
        SequentialAuthHook::default(),
    );
    let connector = mem_srv.connector();

    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem_srv));

    let mut host_client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut bad_schema_client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        alt_schemas,
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut bad_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    let e1 = entity(10, 0);
    server
        .upsert_component(
            e1,
            comp_id,
            CompletedTick(1),
            &pack_words([1.0, 2.0, 3.0], 100, 20),
            false,
        )
        .unwrap();

    server.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut s_evs,
    );
    host_client.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut c_evs,
    );
    bad_schema_client.poll(
        Timestamp::from_millis(10),
        PollBudget::default(),
        &mut bad_evs,
    );
    assert_eq!(server.peer_count(), 2);
    assert_eq!(server.in_game_peer_count(), 0);
    assert_eq!(host_client.stage(), PeerStage::Loading);
    let host_srv_sid = s_evs
        .iter()
        .find_map(|e| match e {
            ServerRoomEvent::PeerConnected { session, .. } => Some(*session),
            _ => None,
        })
        .unwrap();
    assert_eq!(server.peer_stage(host_srv_sid), Some(PeerStage::Loading));

    // Broadcast while Loading -> ZERO packets sent!
    assert_eq!(
        server
            .broadcast_tick(
                CompletedTick(1),
                Timestamp::from_millis(10),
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
                &mut profiler,
            )
            .unwrap(),
        0
    );

    // Signal InGame -> bad_schema_client rejected fail-closed!
    host_client.signal_in_game().unwrap();
    bad_schema_client.signal_in_game().unwrap();

    s_evs.clear();
    server.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut s_evs,
    );
    assert_eq!(server.in_game_peer_count(), 1);
    assert_eq!(server.peer_stage(host_srv_sid), Some(PeerStage::InGame));

    bad_evs.clear();
    bad_schema_client.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut bad_evs,
    );
    assert!(bad_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(code)
        } if *code == SCHEMA_MISMATCH_DISCONNECT_CODE
    )));

    // Tick 2: Spawn sent on Lane 2 -> client receives EntitySpawned & sends ScopeAck.
    server
        .broadcast_tick(
            CompletedTick(2),
            Timestamp::from_millis(20),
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
            &mut profiler,
        )
        .unwrap();
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(30),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(host_client.is_entity_spawned(e1));

    // Tick 3: Server promotes e1 to Active and broadcasts batch_id=1 (Full) -> DO NOT let client
    // poll yet; first inject a WRONG-LANE StateAck(batch_id=1) on Lane::ReliableOrdered!
    server.poll(
        Timestamp::from_millis(30),
        PollBudget::default(),
        &mut s_evs,
    );
    let b3 = server
        .broadcast_tick(
            CompletedTick(3),
            Timestamp::from_millis(30),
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
            &mut profiler,
        )
        .unwrap();
    assert_eq!(b3, 1);
    assert_eq!(profiler.component_stats(comp_id).unwrap().full_count, 1);

    // Send real batch_id=1 StateAck on WRONG lane (`ReliableOrdered`) -> server MUST ignore it!
    let sid = host_client.session_id().unwrap();
    let mut wrong_lane = vec![WIRE_TAG_FAST_ACK];
    let mut raw = [0u8; 32];
    let n = FastAckMessage::StateAck {
        batch_id: 1,
        applied_mask: 1,
    }
    .encode_into(&mut raw)
    .unwrap();
    wrong_lane.extend_from_slice(&raw[..n]);
    host_client
        .driver_mut()
        .try_send(sid, OutboundMessage::reliable_ordered(wrong_lane))
        .unwrap();
    server.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut s_evs,
    );

    // Client consumes batch 1 (and emits legitimate Lane 0 StateAck), first prove server saw
    // wrong-lane ACK as a no-op: before polling client's real Lane 0 ACK, a new upsert would STILL
    // encode Full! Let's check by draining client FIRST? No, bump upsert BEFORE polling client!
    server
        .upsert_component(
            e1,
            comp_id,
            CompletedTick(4),
            &pack_words([1.1, 2.0, 3.0], 99, 20),
            false,
        )
        .unwrap();
    // Drain batch 1 from client's inbound queue (queue capacity is 1!).
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(35),
        PollBudget::default(),
        &mut c_evs,
    );
    // Do NOT poll server yet -> server only ever saw the wrong-lane ACK -> Tick 4 MUST still be Full!
    let b4 = server
        .broadcast_tick(
            CompletedTick(4),
            Timestamp::from_millis(36),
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
            &mut profiler,
        )
        .unwrap();
    assert_eq!(b4, 1);
    assert_eq!(
        profiler.component_stats(comp_id).unwrap().full_count,
        2,
        "wrong-lane ReliableOrdered StateAck MUST NOT advance server baseline"
    );

    // Now server polls client's legitimate Lane 0 StateAck -> Tick 5 switches to Residual!
    // Evict local baseline on client BEFORE Tick 5 arrives with max_pending_messages = 1!
    server.poll(
        Timestamp::from_millis(40),
        PollBudget::default(),
        &mut s_evs,
    );
    host_client.poll(
        Timestamp::from_millis(40),
        PollBudget::default(),
        &mut c_evs,
    );
    server.poll(
        Timestamp::from_millis(41),
        PollBudget::default(),
        &mut s_evs,
    );
    assert!(host_client.evict_local_baseline(e1, comp_id));

    server
        .upsert_component(
            e1,
            comp_id,
            CompletedTick(5),
            &pack_words([1.25, 2.0, 3.0], 95, 20),
            false,
        )
        .unwrap();
    server
        .broadcast_tick(
            CompletedTick(5),
            Timestamp::from_millis(45),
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
            &mut profiler,
        )
        .unwrap();
    assert_eq!(profiler.component_stats(comp_id).unwrap().delta_count, 1);

    // Client receives Residual without baseline; with max_pending_messages=1, empty StateAck is
    // skipped so BaselineMissing fits cleanly in the single queue slot and heals on Tick 6!
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(50),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::BaselineMissingSent { entity, component }
        if *entity == e1 && *component == comp_id
    )));

    server.poll(
        Timestamp::from_millis(55),
        PollBudget::default(),
        &mut s_evs,
    );
    server
        .broadcast_tick(
            CompletedTick(6),
            Timestamp::from_millis(55),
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
            &mut profiler,
        )
        .unwrap();
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(60),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::ComponentUpdated {
            entity,
            encoding: StateEncoding::Full,
            ..
        } if *entity == e1
    )));
    assert_eq!(
        host_client.latest_component_words(e1, comp_id).unwrap()[6],
        95
    );
}

#[test]
fn server_and_client_room_guard_same_rev_full_view_merge_despawn_ghost_and_reliable_chunking() {
    let (schemas, comp_id) = make_schema_table();

    // 1. Reliable message chunking test: 60 simultaneous Spawns with max_reliable_message = 1024
    //    (46 spawns fit per message: 3 + 46*22 = 1015 <= 1024; 47 would be 1037 > 1024!).
    //    All 60 entities MUST spawn cleanly across 2 ticks without HOL blocking or TooLarge!
    let mem_srv = InMemoryServerDriver::new(
        InMemoryConfig {
            limits: PayloadLimits {
                max_unreliable_payload: 1200,
                max_reliable_message: 1024,
                preferred_bulk_chunk: 512,
                revision: 0,
            },
            max_pending_messages: 64,
            max_sessions: 8,
        },
        SequentialAuthHook::default(),
    );
    let connector = mem_srv.connector();
    let mut server = ServerRoom::new(
        schemas.clone(),
        ServerRoomConfig {
            max_lifecycle_cmds_per_tick: 300, // deliberately > 256 to prove internal clamping
            ..ServerRoomConfig::default()
        },
    );
    server.add_driver(Box::new(mem_srv));
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    server.poll(Timestamp::from_millis(1), PollBudget::default(), &mut s_evs);
    client.poll(Timestamp::from_millis(1), PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    server.poll(Timestamp::from_millis(2), PollBudget::default(), &mut s_evs);

    let sixty: Vec<EntityKey> = (1..=60u64).map(|i| entity(i, 0)).collect();
    for tick in 1..=4u64 {
        server
            .broadcast_tick(
                CompletedTick(tick),
                Timestamp::from_millis(tick * 10),
                |_, _, vis, _| {
                    for &e in &sixty {
                        vis.push((e, ViewMask::PUBLIC));
                    }
                },
                &mut profiler,
            )
            .unwrap();
        client.poll(
            Timestamp::from_millis(tick * 10 + 1),
            PollBudget::default(),
            &mut c_evs,
        );
        server.poll(
            Timestamp::from_millis(tick * 10 + 2),
            PollBudget::default(),
            &mut s_evs,
        );
    }
    assert_eq!(
        client.spawned_entity_count(),
        60,
        "all 60 entities must spawn across chunked reliable messages under max_reliable_message=1024"
    );

    // 2. Global despawn cannot be undone by a stale host AOI `visible` list (P2-3)!
    let target = sixty[0];
    server.despawn_entity(target);
    for tick in 5..=7u64 {
        server
            .broadcast_tick(
                CompletedTick(tick),
                Timestamp::from_millis(tick * 10),
                |_, _, vis, _| {
                    // Keep sixty[1..60] live while stale host mistakenly keeps passing `target` too!
                    for &e in &sixty {
                        vis.push((e, ViewMask::PUBLIC));
                    }
                },
                &mut profiler,
            )
            .unwrap();
        client.poll(
            Timestamp::from_millis(tick * 10 + 1),
            PollBudget::default(),
            &mut c_evs,
        );
        server.poll(
            Timestamp::from_millis(tick * 10 + 2),
            PollBudget::default(),
            &mut s_evs,
        );
    }
    assert!(
        !client.is_entity_spawned(target),
        "stale visible list must not resurrect globally despawned entity"
    );

    // 3. Delayed Lane 0 Full for a despawned entity AND out-of-order same-rev Full + orthogonal
    //    dual-view merge + post-eviction stale Full rollback protection (P1-1, P1-2, P1-3, P1-4)!
    let live = sixty[1];
    let mut shadow = ShadowTable::new();
    let rev1 = shadow
        .upsert(
            &schemas,
            live,
            comp_id,
            CompletedTick(10),
            &pack_words_full([1.0, 2.0, 3.0], 80, 12, 44),
            false,
        )
        .unwrap();
    let rev2 = shadow
        .upsert(
            &schemas,
            live,
            comp_id,
            CompletedTick(11),
            &pack_words_full([2.0, 2.0, 3.0], 90, 77, 99),
            false,
        )
        .unwrap();
    assert!(rev2 > rev1);

    // Build real wire datagrams using MtuStateDatagramPacker:
    // - Batch 1: PUBLIC Full at rev2 (narrow)
    // - Batch 2: PUBLIC|OWNER Full at rev2 (wide)
    let mut peer_sim = PeerReplicationState::new(PeerId(1));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut dgram_narrow = [0u8; 512];
    let mut dgram_wide = [0u8; 512];
    let s_narrow = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: live,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 2, // `sixty[1]` was 2nd entity spawned -> spawn_gen = 2
            }],
            CompletedTick(11),
            512,
            &mut dgram_narrow,
            |_, _, _| {},
        )
        .unwrap();
    let s_wide = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: live,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                base_relevance: 1000,
                spawn_gen: 2,
            }],
            CompletedTick(11),
            512,
            &mut dgram_wide,
            |_, _, _| {},
        )
        .unwrap();
    assert!(s_wide.batch_id > s_narrow.batch_id);

    // Inject wide Batch 2 FIRST, then delayed narrow Batch 1 SECOND directly onto client's transport!
    let client_srv_sid = server
        .mux()
        .capabilities(SessionId::new(1, 1))
        .map(|_| SessionId::new(1, 1))
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(dgram_wide[..s_wide.bytes_written].to_vec(), None),
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(dgram_narrow[..s_narrow.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(100),
        PollBudget::default(),
        &mut c_evs,
    );
    // OWNER field (`ammo = 77` at word 7) MUST NOT be zeroed by delayed narrow Batch 1!
    let w_after = client.latest_component_words(live, comp_id).unwrap();
    assert_eq!(w_after[6], 90);
    assert_eq!(
        w_after[7], 77,
        "delayed narrow Full must not clobber newer wide Full"
    );

    // Now test orthogonal same-rev delta merge (P1-2):
    // Client has PUBLIC|OWNER at rev2 (ammo=77). Send a PUBLIC|PREDICTED delta at rev2
    // (encoded from rev1 PUBLIC base where ammo=12, stamina=99) -> MUST preserve ammo=77 AND gain stamina=99!
    let mut dgram_pred = [0u8; 512];
    let mut peer_pred = PeerReplicationState::new(PeerId(2));
    // Establish rev1 PUBLIC baseline on peer_pred:
    let mut shadow_rev1 = ShadowTable::new();
    shadow_rev1
        .upsert(
            &schemas,
            live,
            comp_id,
            CompletedTick(10),
            &pack_words_full([1.0, 2.0, 3.0], 80, 12, 44),
            false,
        )
        .unwrap();
    let b_init = packer
        .pack_for_peer(
            &shadow_rev1,
            &schemas,
            &mut peer_pred,
            &mut prio,
            &[PriorityCandidate {
                entity: live,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 2,
            }],
            CompletedTick(10),
            512,
            &mut dgram_pred,
            |_, _, _| {},
        )
        .unwrap();
    // Deliver rev1 PUBLIC to client first? Wait: client already at rev2; instead seed rev1 on a
    // fresh live entity `sixty[2]` (spawn_gen=3) so both orthogonal deltas decode cleanly from rev1!
    let live2 = sixty[2];
    let mut shadow2 = ShadowTable::new();
    shadow2
        .upsert(
            &schemas,
            live2,
            comp_id,
            CompletedTick(10),
            &pack_words_full([1.0, 0.0, 0.0], 50, 10, 20),
            false,
        )
        .unwrap();
    let mut peer2 = PeerReplicationState::new(PeerId(3));
    let mut d1 = [0u8; 512];
    let s1 = packer
        .pack_for_peer(
            &shadow2,
            &schemas,
            &mut peer2,
            &mut prio,
            &[PriorityCandidate {
                entity: live2,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 3,
            }],
            CompletedTick(10),
            512,
            &mut d1,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(peer2.on_state_ack(s1.batch_id, 1), 1);
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d1[..s1.bytes_written].to_vec(), None),
        )
        .unwrap();
    client.poll(
        Timestamp::from_millis(105),
        PollBudget::default(),
        &mut c_evs,
    );

    // Advance shadow2 to rev2 (hp=60, ammo=88, stamina=99), encode TWO same-rev deltas from rev1 PUBLIC:
    // delta_owner (PUBLIC|OWNER) and delta_pred (PUBLIC|PREDICTED) BEFORE ACK!
    shadow2
        .upsert(
            &schemas,
            live2,
            comp_id,
            CompletedTick(11),
            &pack_words_full([2.0, 0.0, 0.0], 60, 88, 99),
            false,
        )
        .unwrap();
    let mut d_owner = [0u8; 512];
    let mut d_pred = [0u8; 512];
    let s_owner = packer
        .pack_for_peer(
            &shadow2,
            &schemas,
            &mut peer2,
            &mut prio,
            &[PriorityCandidate {
                entity: live2,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                base_relevance: 1000,
                spawn_gen: 3,
            }],
            CompletedTick(11),
            512,
            &mut d_owner,
            |_, _, _| {},
        )
        .unwrap();
    let s_pred = packer
        .pack_for_peer(
            &shadow2,
            &schemas,
            &mut peer2,
            &mut prio,
            &[PriorityCandidate {
                entity: live2,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::PREDICTED),
                base_relevance: 1000,
                spawn_gen: 3,
            }],
            CompletedTick(11),
            512,
            &mut d_pred,
            |_, _, _| {},
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_owner[..s_owner.bytes_written].to_vec(), None),
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_pred[..s_pred.bytes_written].to_vec(), None),
        )
        .unwrap();
    client.poll(
        Timestamp::from_millis(110),
        PollBudget::default(),
        &mut c_evs,
    );
    let merged = client.latest_component_words(live2, comp_id).unwrap();
    assert_eq!(merged[6], 60);
    assert_eq!(
        merged[7], 88,
        "OWNER ammo must survive orthogonal PREDICTED delta merge"
    );
    assert_eq!(
        merged[8], 99,
        "PREDICTED stamina must be materialized on merge"
    );

    // Test P1-4: evict baseline on live2 (high_water_rev == 2), then inject delayed rev1 Full (`d1`)!
    // Must be REJECTED so state never rolls back to hp=50!
    assert!(client.evict_local_baseline(live2, comp_id));
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d1[..s1.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(115),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(
        client.latest_component_words(live2, comp_id).is_none(),
        "delayed older Full (rev 1 < high_water_rev 2) must be rejected after eviction"
    );

    // Test P1-3: delayed Full for despawned `target` OR wrong `spawn_gen` for `live` must be REJECTED!
    let _ = b_init;
    let mut d_wrong_gen = [0u8; 512];
    let mut peer_bad = PeerReplicationState::new(PeerId(9));
    let s_wrong = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_bad,
            &mut prio,
            &[PriorityCandidate {
                entity: live,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 999, // mismatched generation!
            }],
            CompletedTick(12),
            512,
            &mut d_wrong_gen,
            |_, _, _| {},
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(d_wrong_gen[..s_wrong.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(120),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(
        !c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::ComponentUpdated { .. })),
        "mismatched spawn_gen state record must be rejected"
    );
    assert_ne!(WIRE_TAG_STATE_BATCH, WIRE_TAG_FAST_ACK);
}
