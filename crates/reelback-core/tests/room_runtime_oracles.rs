//! M4 Oracle & Regression Tests — `PriorityAccumulator`, `MtuStateDatagramPacker`,
//! `ScopedEntities`, `SnapshotInterpolationBuffer`, `InMemoryTransport`,
//! `FieldBitStats`/`NetDbgBitProfiler`, and `ServerRoom`/`ClientRoom` session runtime.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use reelback_core::{
    AuthHook, ClientRoom, ClientRoomConfig, ClientRoomEvent, CompletedTick,
    DUPLICATE_PEER_DISCONNECT_CODE, DecodedRecordAction, DisconnectReason, EntityKey,
    FastAckMessage, InMemoryConfig, InMemoryConnector, InMemoryServerDriver, InterpConfig,
    InterpTransformSample, Lane, MtuStateDatagramPacker, NetDbgBitProfiler, NetDbgComponentStats,
    NetworkEntityId, NoopTelemetrySink, OutboundMessage, PayloadLimits, PeerId,
    PeerReplicationState, PeerStage, PollBudget, PriorityAccumulator, PriorityCandidate,
    RecordApplyOutcome, ReplicationError, SCHEMA_MISMATCH_DISCONNECT_CODE, ScopeLifecycleCmd,
    ScopedEntities, ScopedEntityPhase, SendError, SequentialAuthHook, ServerRoom, ServerRoomConfig,
    ServerRoomEvent, SessionId, ShadowTable, SmoothingAction, SnapshotInterpolationBuffer,
    StateBatchDecodeScratch, StateBatchSink, Timestamp, TransportDriver, TransportEvent,
    TransportMux, WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT, WIRE_TAG_FAST_ACK,
    WIRE_TAG_SCOPE_LIFECYCLE, WIRE_TAG_STATE_BATCH, compute_base_relevance,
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
    dropped: Rc<RefCell<bool>>,
    next_peer: u32,
}

impl Drop for ReentrantCheckingAuth {
    fn drop(&mut self) {
        *self.dropped.borrow_mut() = true;
    }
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
    let auth_dropped = Rc::new(RefCell::new(false));
    let server = InMemoryServerDriver::new(
        cfg,
        ReentrantCheckingAuth {
            expected: b"secret-host",
            connector_slot: Rc::clone(&conn_slot),
            dropped: Rc::clone(&auth_dropped),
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

    // Dropping mux/server must NOT produce a second Disconnected on already-closed c1,
    // AND must actually drop `ReentrantCheckingAuth` (Weak auth in connector prevents Rc cycle!).
    drop(mux);
    assert!(
        *auth_dropped.borrow(),
        "AuthHook holding InMemoryConnector must drop cleanly without Rc cycle"
    );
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

    // Signal InGame -> host enters `Entering` (still blocked from sending gameplay input/RPC
    // until server sends `WIRE_TAG_SERVER_IN_GAME_ACK`), bad_schema_client rejected fail-closed!
    host_client.signal_in_game().unwrap();
    assert_eq!(host_client.stage(), PeerStage::Entering);
    assert_eq!(
        host_client.send_input(CompletedTick(1), b"too_early"),
        Err(SendError::NotConnected)
    );
    assert_eq!(
        host_client.send_app_message(Lane::ReliableOrdered, b"too_early"),
        Err(SendError::NotConnected)
    );
    bad_schema_client.signal_in_game().unwrap();

    s_evs.clear();
    server.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut s_evs,
    );
    assert_eq!(server.in_game_peer_count(), 1);
    assert_eq!(server.peer_stage(host_srv_sid), Some(PeerStage::InGame));

    // Poll host_client to receive `WIRE_TAG_SERVER_IN_GAME_ACK` (freeing the 1-slot queue)
    // and transition `Entering -> InGame`.
    c_evs.clear();
    host_client.poll(
        Timestamp::from_millis(20),
        PollBudget::default(),
        &mut c_evs,
    );
    assert_eq!(host_client.stage(), PeerStage::InGame);
    assert!(
        c_evs
            .iter()
            .any(|e| matches!(e, ClientRoomEvent::InGameConfirmed))
    );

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

#[test]
fn audit_p1_same_rev_narrow_full_lost_ack_post_evict_batch_watermark_and_zero_gen_reject() {
    let (schemas, comp_id) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem));
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut noop = NoopTelemetrySink;
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    client.poll(t0, PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    server.poll(t0, PollBudget::default(), &mut s_evs);

    let e = entity(1, 0);
    // Spawn entity e (spawn_gen = 1) and ACK it.
    server
        .broadcast_tick(
            CompletedTick(1),
            t0,
            |_, _, vis, _| vis.push((e, ViewMask::PUBLIC.union(ViewMask::OWNER))),
            &mut noop,
        )
        .unwrap();
    client.poll(t0, PollBudget::default(), &mut c_evs);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    assert!(client.is_entity_spawned(e));
    let client_srv_sid = SessionId::new(1, 1);

    // --- P1-1 Exact Trigger ---
    // Server sends Full A (rev=1, PUBLIC|OWNER, batch=1) AND Full B (rev=1, PUBLIC, batch=2)
    // before receiving any ACK. Client receives A then B in order; ONLY A's ACK reaches Server!
    let mut shadow = ShadowTable::new();
    shadow
        .upsert(
            &schemas,
            e,
            comp_id,
            CompletedTick(2),
            &pack_words_full([10.0, 2.0, 0.0], 100, 77, 50),
            false,
        )
        .unwrap();
    let mut peer_sim = PeerReplicationState::new(PeerId(1));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut buf_a = [0u8; 512];
    let mut buf_b = [0u8; 512];
    let sum_a = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(2),
            512,
            &mut buf_a,
            |_, _, _| {},
        )
        .unwrap();
    let sum_b = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(2),
            512,
            &mut buf_b,
            |_, _, _| {},
        )
        .unwrap();

    // Deliver A then B to Client; ACK ONLY A on peer_sim (simulating lost ACK for B).
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_a[..sum_a.bytes_written].to_vec(), None),
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_b[..sum_b.bytes_written].to_vec(), None),
        )
        .unwrap();
    client.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut c_evs,
    );
    assert_eq!(peer_sim.on_state_ack(sum_a.batch_id, 1), 1);

    // Server updates ONLY PUBLIC `px` (rev=2, ammo STILL 77) and encodes Residual under PUBLIC|OWNER.
    shadow
        .upsert(
            &schemas,
            e,
            comp_id,
            CompletedTick(3),
            &pack_words_full([10.5, 2.0, 0.0], 100, 77, 50),
            false,
        )
        .unwrap();
    let mut buf_res = [0u8; 512];
    let mut saw_residual = false;
    let sum_res = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_sim,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC.union(ViewMask::OWNER),
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(3),
            512,
            &mut buf_res,
            |_, enc, _| saw_residual = enc == StateEncoding::Residual,
        )
        .unwrap();
    assert!(saw_residual);
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_res[..sum_res.bytes_written].to_vec(), None),
        )
        .unwrap();
    client.poll(
        Timestamp::from_millis(48),
        PollBudget::default(),
        &mut c_evs,
    );
    let words = client.latest_component_words(e, comp_id).unwrap();
    assert_eq!(
        words[7], 77,
        "narrow same-rev Full with lost ACK must NEVER zero OWNER field on subsequent Residual"
    );

    // --- P1-2 Exact Trigger ---
    // Client has rev=2, batch=sum_res.batch_id (PUBLIC|OWNER). Evict baseline, then inject
    // delayed SAME-REV narrow Full with LOWER batch_id -> MUST be rejected!
    let mut peer_old = PeerReplicationState::new(PeerId(2));
    let mut buf_old = [0u8; 512];
    // sum_res.batch_id == 3; peer_old starts at batch_id == 1 (< 3), same rev=2, PUBLIC narrow!
    let sum_old = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_old,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(3),
            512,
            &mut buf_old,
            |_, _, _| {},
        )
        .unwrap();
    assert!(sum_old.batch_id < sum_res.batch_id);
    assert!(client.evict_local_baseline(e, comp_id));
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_old[..sum_old.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(64),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(
        client.latest_component_words(e, comp_id).is_none(),
        "post-eviction same-rev Full with older batch_id must be rejected"
    );

    // --- P2-7 Exact Trigger ---
    // Standalone unscoped `spawn_gen == 0` datagram MUST be rejected by ClientRoom!
    let mut buf_zero_gen = [0u8; 512];
    let mut peer_zero = PeerReplicationState::new(PeerId(3));
    shadow
        .upsert(
            &schemas,
            e,
            comp_id,
            CompletedTick(4),
            &pack_words_full([11.0, 2.0, 0.0], 99, 77, 50),
            false,
        )
        .unwrap();
    let sum_zero = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_zero,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 0,
            }],
            CompletedTick(4),
            512,
            &mut buf_zero_gen,
            |_, _, _| {},
        )
        .unwrap();
    server
        .mux_mut()
        .try_send(
            client_srv_sid,
            OutboundMessage::fast_snapshot(buf_zero_gen[..sum_zero.bytes_written].to_vec(), None),
        )
        .unwrap();
    c_evs.clear();
    client.poll(
        Timestamp::from_millis(80),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(
        client.latest_component_words(e, comp_id).is_none(),
        "ClientRoom must reject unscoped spawn_gen == 0 state records"
    );
}

#[test]
fn audit_p1_missing_baseline_malformed_delta_atomicity_and_header_gates() {
    let (schemas, comp_id) = make_schema_table();
    let mut shadow = ShadowTable::new();
    let e1 = entity(1, 0);
    let e2 = entity(2, 0);
    shadow
        .upsert(
            &schemas,
            e1,
            comp_id,
            CompletedTick(1),
            &pack_words([1.0, 2.0, 3.0], 100, 10),
            false,
        )
        .unwrap();
    shadow
        .upsert(
            &schemas,
            e2,
            comp_id,
            CompletedTick(1),
            &pack_words([4.0, 5.0, 6.0], 90, 20),
            false,
        )
        .unwrap();

    // Pack valid Record 0 (Full e1) and valid Record 1 (Residual e2 with base_rev=1 -> missing on sink!).
    let mut peer = PeerReplicationState::new(PeerId(1));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut tmp = [0u8; 512];
    let s_e2_init = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer,
            &mut prio,
            &[PriorityCandidate {
                entity: e2,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(1),
            512,
            &mut tmp,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(peer.on_state_ack(s_e2_init.batch_id, 1), 1);

    // Update ONLY `px` (not `hp`) so the Residual payload is 2 + 4 + 1 + 12 = 19 bits (5 zero
    // trailing padding bits in the 3rd byte), allowing us to test BOTH InvalidPadding AND EOF!
    shadow
        .upsert(
            &schemas,
            e2,
            comp_id,
            CompletedTick(2),
            &pack_words([4.25, 5.0, 6.0], 90, 20),
            false,
        )
        .unwrap();
    let mut batch_buf = [0u8; 512];
    let sum = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer,
            &mut prio,
            &[
                PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 2000,
                    spawn_gen: 1,
                },
                PriorityCandidate {
                    entity: e2,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                },
            ],
            CompletedTick(2),
            512,
            &mut batch_buf,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(sum.record_count, 2);

    // 1. Corrupt Record 1 (missing-baseline Residual) by setting a non-zero trailing padding bit!
    let mut malformed = batch_buf[..sum.bytes_written].to_vec();
    let last_idx = malformed.len() - 1;
    malformed[last_idx] |= 0x80;

    let mut scratch = StateBatchDecodeScratch::with_capacity(9);
    let mut sink = TestDecodeSink::default();
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    let err =
        decode_state_batch_datagram(&schemas, &malformed, &mut budget, &mut scratch, &mut sink)
            .unwrap_err();
    assert_eq!(err, DecodeError::InvalidPadding);
    assert!(
        sink.applied.is_empty() && sink.missing.is_empty(),
        "malformed missing-baseline record must fail whole batch atomically with 0 sink mutations"
    );

    // 2. Truncate Record 1's payload length by 1 byte -> UnexpectedEof with 0 sink mutations!
    let mut truncated = batch_buf[..sum.bytes_written - 1].to_vec();
    // Record 1's payload_len is the last 2 bytes of its 47-byte prefix (3 bytes before original end -> 5 bytes before end).
    let rec1_len_off = sum.bytes_written - 3 - 2;
    let orig_len = u16::from_le_bytes([truncated[rec1_len_off], truncated[rec1_len_off + 1]]);
    truncated[rec1_len_off..rec1_len_off + 2].copy_from_slice(&(orig_len - 1).to_le_bytes());
    let mut budget2 = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_state_batch_datagram(&schemas, &truncated, &mut budget2, &mut scratch, &mut sink),
        Err(DecodeError::UnexpectedEof)
    );
    assert!(sink.applied.is_empty() && sink.missing.is_empty());

    // P2-6 Header & Budget gates:
    // 1. max_messages_per_packet = 0 must reject with BudgetExceeded.
    let mut zero_msg_budget = BudgetTracker::new(DecodeBudget {
        max_messages_per_packet: 0,
        ..DecodeBudget::default()
    });
    assert_eq!(
        decode_state_batch_datagram(
            &schemas,
            &batch_buf[..sum.bytes_written],
            &mut zero_msg_budget,
            &mut scratch,
            &mut sink,
        ),
        Err(DecodeError::BudgetExceeded)
    );

    // 2. batch_id == 0 rejected.
    let mut bad_bid = batch_buf[..sum.bytes_written].to_vec();
    bad_bid[2..6].copy_from_slice(&0u32.to_le_bytes());
    let mut b = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_state_batch_datagram(&schemas, &bad_bid, &mut b, &mut scratch, &mut sink),
        Err(DecodeError::ValueOutOfRange)
    );

    // 3. Full record carrying non-zero base_rev rejected.
    let mut bad_full_base = batch_buf[..sum.bytes_written].to_vec();
    // Record 0 starts at offset 14; base_rev is at prefix offset 28..36 -> byte 42..50.
    bad_full_base[42..50].copy_from_slice(&99u64.to_le_bytes());
    let mut b = BudgetTracker::new(DecodeBudget::default());
    assert_eq!(
        decode_state_batch_datagram(&schemas, &bad_full_base, &mut b, &mut scratch, &mut sink),
        Err(DecodeError::ValueOutOfRange)
    );

    // 4. Undefined view bits (0x80) and ViewMask::NONE (0x00) rejected.
    for bad_view in [0u8, 0x80u8] {
        let mut bv = batch_buf[..sum.bytes_written].to_vec();
        bv[14 + 44] = bad_view;
        let mut b = BudgetTracker::new(DecodeBudget::default());
        assert_eq!(
            decode_state_batch_datagram(&schemas, &bv, &mut b, &mut scratch, &mut sink),
            Err(DecodeError::ValueOutOfRange)
        );
    }
}

#[test]
fn audit_p1_schema_mismatch_same_poll_freeze_and_stationary_resync_retry() {
    let (schemas, comp_id) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem));

    // --- P1-4 Exact Trigger ---
    // Queue WRONG fingerprint, GOOD fingerprint, AND ClientInput in the SAME poll batch!
    let mut raw_cli = connector.connect_local_client(Vec::new());
    let mut s_evs = Vec::new();
    let mut raw_evs = Vec::new();
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    raw_cli.poll(t0, &mut raw_evs, PollBudget::default());

    let mut bad_ig = vec![WIRE_TAG_CLIENT_IN_GAME];
    bad_ig.extend_from_slice(&[0xEE; 32]);
    let mut good_ig = vec![WIRE_TAG_CLIENT_IN_GAME];
    good_ig.extend_from_slice(&schemas.fingerprint().0);
    let mut inp = vec![WIRE_TAG_CLIENT_INPUT];
    inp.extend_from_slice(&1u64.to_le_bytes());
    inp.extend_from_slice(&2u16.to_le_bytes());
    inp.extend_from_slice(&[0xAA, 0xBB]);

    raw_cli
        .try_send(
            raw_cli.session_id(),
            OutboundMessage::reliable_ordered(bad_ig),
        )
        .unwrap();
    raw_cli
        .try_send(
            raw_cli.session_id(),
            OutboundMessage::reliable_ordered(good_ig),
        )
        .unwrap();
    raw_cli
        .try_send(raw_cli.session_id(), OutboundMessage::fast_input(inp, None))
        .unwrap();

    s_evs.clear();
    server.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut s_evs,
    );
    assert!(
        s_evs
            .iter()
            .any(|e| matches!(e, ServerRoomEvent::SchemaMismatchRejected { .. }))
    );
    assert!(
        !s_evs
            .iter()
            .any(|e| matches!(e, ServerRoomEvent::PeerInGame { .. })),
        "rejected peer must NEVER promote to InGame in the same poll batch"
    );
    assert!(
        !s_evs
            .iter()
            .any(|e| matches!(e, ServerRoomEvent::ClientInputReceived { .. })),
        "rejected peer must NEVER deliver ClientInput in the same poll batch"
    );
    assert_eq!(server.in_game_peer_count(), 0);

    // --- P1-5 Exact Trigger ---
    // Stationary entity evicted on client; first Lane 0 BaselineMissing is DROPPED -> automatic
    // backoff retry must heal the stationary entity without any further shadow mutation!
    struct DropOnceBaselineDriver {
        inner: reelback_core::InMemoryClientDriver,
        dropped_first_bm: bool,
    }
    impl TransportDriver for DropOnceBaselineDriver {
        fn poll(
            &mut self,
            now: Timestamp,
            events: &mut Vec<TransportEvent>,
            budget: PollBudget,
        ) -> reelback_core::PollOutcome {
            self.inner.poll(now, events, budget)
        }
        fn try_send(
            &mut self,
            session: SessionId,
            message: OutboundMessage,
        ) -> Result<(), reelback_core::RejectedMessage> {
            // Silently drop ONLY the first Lane 0 BaselineMissing!
            if !self.dropped_first_bm
                && message.lane == Lane::UnreliableFast
                && message.payload.first() == Some(&WIRE_TAG_FAST_ACK)
                && matches!(
                    FastAckMessage::decode(&message.payload[1..]),
                    Ok(FastAckMessage::BaselineMissing { .. })
                )
            {
                self.dropped_first_bm = true;
                return Ok(());
            }
            self.inner.try_send(session, message)
        }
        fn capabilities(&self, session: SessionId) -> Option<reelback_core::TransportCapabilities> {
            self.inner.capabilities(session)
        }
        fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
            self.inner.payload_limits(session)
        }
        fn telemetry(&self, session: SessionId) -> Option<reelback_core::TransportTelemetry> {
            self.inner.telemetry(session)
        }
        fn flush(&mut self, now: Timestamp) {
            self.inner.flush(now);
        }
        fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
            self.inner.disconnect(session, reason);
        }
    }

    let mut client = ClientRoom::new(
        DropOnceBaselineDriver {
            inner: connector.connect_local_client(Vec::new()),
            dropped_first_bm: false,
        },
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut c_evs = Vec::new();
    let mut noop = NoopTelemetrySink;
    let e = entity(7, 0);
    server
        .upsert_component(
            e,
            comp_id,
            CompletedTick(1),
            &pack_words([5.0, 1.0, 0.0], 88, 12),
            true,
        )
        .unwrap();

    // Handshake + initial sync of stationary entity `e`.
    for step in 1..=5u64 {
        let now = Timestamp::from_millis(step * 16 + 100);
        server.poll(now, PollBudget::default(), &mut s_evs);
        client.poll(now, PollBudget::default(), &mut c_evs);
        if client.session_id().is_some() && client.stage() == PeerStage::Loading {
            client.signal_in_game().unwrap();
        }
        server
            .broadcast_tick(
                CompletedTick(step),
                now,
                |_, _, vis, cands| {
                    vis.push((e, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap();
    }
    // Drain final StateAck so Server has confirmed stationary `e` and has ZERO in-flight packets!
    let t_quiesce = Timestamp::from_millis(200);
    server.poll(t_quiesce, PollBudget::default(), &mut s_evs);
    client.poll(t_quiesce, PollBudget::default(), &mut c_evs);
    server.poll(t_quiesce, PollBudget::default(), &mut s_evs);
    assert_eq!(
        server
            .broadcast_tick(
                CompletedTick(5),
                t_quiesce,
                |_, _, vis, cands| {
                    vis.push((e, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap(),
        0,
        "stationary entity must be completely clean/quiescent before eviction"
    );
    assert_eq!(client.latest_component_words(e, comp_id).unwrap()[6], 88);

    // Evict local baseline on stationary `e` and request resync. First packet drops silently!
    assert!(client.evict_local_baseline(e, comp_id));
    assert!(client.request_baseline_resync(e, comp_id));

    let mut total_bm_sent = 0usize;
    for step in 6..=25u64 {
        let now = Timestamp::from_millis(step * 20 + 200);
        c_evs.clear();
        client.poll(now, PollBudget::default(), &mut c_evs);
        total_bm_sent += c_evs
            .iter()
            .filter(|ev| matches!(ev, ClientRoomEvent::BaselineMissingSent { .. }))
            .count();
        server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(step),
                now,
                |_, _, vis, cands| {
                    vis.push((e, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap();
    }
    assert!(
        total_bm_sent >= 2,
        "dropped BaselineMissing must automatically retry with backoff (saw {total_bm_sent})"
    );
    assert_eq!(
        client.latest_component_words(e, comp_id).unwrap()[6],
        88,
        "stationary entity must recover after first Lane 0 BaselineMissing drops"
    );

    // Bounded capacity check: 256 queued entries succeed, 257th returns `false` explicitly!
    for i in 1..=256u64 {
        assert!(client.request_baseline_resync(entity(1000 + i, 0), comp_id));
    }
    assert!(!client.request_baseline_resync(entity(2000, 0), comp_id));
}

#[test]
fn audit_p2_packer_binding_tiebreak_view_dedup_lifecycle_fairness_and_poll_budget() {
    let (schemas, comp_id) = make_schema_table();
    let mut shadow = ShadowTable::new();
    let e1 = entity(1, 0);
    let e2 = entity(2, 0);
    shadow
        .upsert(
            &schemas,
            e1,
            comp_id,
            CompletedTick(1),
            &pack_words([1.0, 0.0, 0.0], 100, 10),
            false,
        )
        .unwrap();
    shadow
        .upsert(
            &schemas,
            e2,
            comp_id,
            CompletedTick(1),
            &pack_words([2.0, 0.0, 0.0], 90, 20),
            false,
        )
        .unwrap();

    // P2-1: commit_prepared rejects mismatched peer or intervening batch_id without corrupting priority.
    let mut peer_a = PeerReplicationState::new(PeerId(1));
    let mut peer_b = PeerReplicationState::new(PeerId(2));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut buf = [0u8; 256];
    let prep = packer
        .prepare_for_peer(
            &shadow,
            &schemas,
            &peer_a,
            &mut prio,
            &[PriorityCandidate {
                entity: e1,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(1),
            256,
            &mut buf,
        )
        .unwrap();
    assert_eq!(prep.record_count, 1);
    assert_eq!(
        packer.commit_prepared(&mut peer_b, &mut prio),
        Err(ReplicationError::PreparedBatchMismatch)
    );
    // P2-2: mid-prepare error leaves 0 committable records.
    let err = packer.prepare_for_peer(
        &shadow,
        &SchemaTable::new(), // missing comp_id!
        &peer_a,
        &mut prio,
        &[PriorityCandidate {
            entity: e1,
            component: comp_id,
            view: ViewMask::PUBLIC,
            base_relevance: 1000,
            spawn_gen: 1,
        }],
        CompletedTick(1),
        256,
        &mut buf,
    );
    assert!(err.is_err());
    assert_eq!(packer.commit_prepared(&mut peer_a, &mut prio).unwrap(), 0);

    // P2-3: mtu < 14 with clean entities reports 0 oversized; oversized dirty entity builds debt.
    let mut clean_peer = PeerReplicationState::new(PeerId(5));
    let s_clean = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut clean_peer,
            &mut prio,
            &[PriorityCandidate {
                entity: e1,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(1),
            256,
            &mut buf,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(clean_peer.on_state_ack(s_clean.batch_id, 1), 1);
    let mut tiny = [0u8; 8];
    let clean_tiny = packer
        .prepare_for_peer(
            &shadow,
            &schemas,
            &clean_peer,
            &mut prio,
            &[PriorityCandidate {
                entity: e1,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            }],
            CompletedTick(2),
            8,
            &mut tiny,
        )
        .unwrap();
    assert_eq!(clean_tiny.oversized_count, 0);

    let mut prio_over = PriorityAccumulator::new();
    let over_sum = packer
        .pack_for_peer(
            &shadow,
            &schemas,
            &mut peer_a,
            &mut prio_over,
            &[PriorityCandidate {
                entity: e2,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 500,
                spawn_gen: 1,
            }],
            CompletedTick(2),
            8,
            &mut tiny,
            |_, _, _| {},
        )
        .unwrap();
    assert_eq!(over_sum.oversized_count, 1);
    assert_eq!(prio_over.inspect(e2, comp_id), Some((500, 1)));

    // P2-4: Saturated `u32::MAX` candidates alternate fairly via `ticks_unsent` tie-breaker!
    let mut sat_prio = PriorityAccumulator::new();
    let cands_sat = [
        PriorityCandidate {
            entity: e1,
            component: comp_id,
            view: ViewMask::PUBLIC,
            base_relevance: u32::MAX,
            spawn_gen: 1,
        },
        PriorityCandidate {
            entity: e2,
            component: comp_id,
            view: ViewMask::PUBLIC,
            base_relevance: u32::MAX,
            spawn_gen: 1,
        },
    ];
    let mut wins = [0u32; 2];
    for _ in 0..6 {
        let ranked = sat_prio.accumulate_and_rank(&cands_sat);
        let winner = ranked[0].entity;
        sat_prio.mark_sent(winner, comp_id);
        if winner == e1 {
            wins[0] += 1;
        } else {
            wins[1] += 1;
        }
    }
    assert_eq!(wins, [3, 3], "saturated candidates must alternate fairly");

    // P2-5: Disjoint duplicate views (OWNER vs PUBLIC) intersect to NONE in BOTH orders!
    let mut disjoint_prio = PriorityAccumulator::new();
    for pair in [
        [
            PriorityCandidate {
                entity: e1,
                component: comp_id,
                view: ViewMask::OWNER,
                base_relevance: 1000,
                spawn_gen: 1,
            },
            PriorityCandidate {
                entity: e1,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            },
        ],
        [
            PriorityCandidate {
                entity: e1,
                component: comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 1,
            },
            PriorityCandidate {
                entity: e1,
                component: comp_id,
                view: ViewMask::OWNER,
                base_relevance: 1000,
                spawn_gen: 1,
            },
        ],
    ] {
        assert!(
            disjoint_prio.accumulate_and_rank(&pair).is_empty(),
            "disjoint duplicate views must collapse to empty regardless of input order"
        );
    }

    // P2-8, P2-9, P2-10: Failed upsert preserves global despawn tombstone; flapping low-key entity
    // under max_lifecycle_cmds_per_tick=1 never starves high-key entity; unsent spawn exits cleanly.
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(
        schemas.clone(),
        ServerRoomConfig {
            max_lifecycle_cmds_per_tick: 1,
            ..ServerRoomConfig::default()
        },
    );
    server.add_driver(Box::new(mem));
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut noop = NoopTelemetrySink;
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    client.poll(t0, PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    server.poll(t0, PollBudget::default(), &mut s_evs);

    // Global despawn + failed upsert (wrong word len) must NOT allow ghost re-spawn!
    let ghost = entity(50, 0);
    server.despawn_entity(ghost);
    assert!(
        server
            .upsert_component(ghost, comp_id, CompletedTick(1), &[1, 2], false)
            .is_err()
    );

    // Flapping low-key e1 + persistent high-key e2 under max_lifecycle_cmds_per_tick=1!
    for tick in 1..=8u64 {
        let now = Timestamp::from_millis(tick * 16 + 16);
        server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, _| {
                    vis.push((ghost, ViewMask::PUBLIC)); // stale host AOI list!
                    if tick % 2 == 1 {
                        vis.push((e1, ViewMask::PUBLIC));
                    }
                    vis.push((e2, ViewMask::PUBLIC));
                },
                &mut noop,
            )
            .unwrap();
        client.poll(now, PollBudget::default(), &mut c_evs);
    }
    assert!(
        !client.is_entity_spawned(ghost),
        "failed upsert must not clear global despawn tombstone"
    );
    assert!(
        client.is_entity_spawned(e2),
        "low-key AOI flapping must NOT starve higher-key entity lifecycle scheduling"
    );

    // P2-13: InMemoryServerDriver & InMemoryClientDriver enforce PollBudget::max_bytes on first event!
    let mut drv_s =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let mut drv_c = drv_s.connect_local_client(Vec::new());
    let mut evs = Vec::new();
    // 0-byte Connected still passes even with max_bytes=0!
    drv_c.poll(
        Timestamp::ZERO,
        &mut evs,
        PollBudget {
            max_events: 8,
            max_bytes: 0,
        },
    );
    assert_eq!(evs.len(), 1);
    drv_c
        .try_send(
            drv_c.session_id(),
            OutboundMessage::fast_input(vec![1, 2, 3, 4], None),
        )
        .unwrap();
    evs.clear();
    // Drain Connecting + Connected (0 bytes) first, then verify 4-byte Message is blocked at max_bytes=2!
    let outcome = drv_s.poll(
        Timestamp::ZERO,
        &mut evs,
        PollBudget {
            max_events: 8,
            max_bytes: 2,
        },
    );
    assert!(outcome.has_pending_work);
    assert!(
        !evs.iter().any(|e| matches!(e, TransportEvent::Message(_))),
        "first positive-byte message exceeding max_bytes must not bypass PollBudget::max_bytes"
    );
}

#[test]
fn server_client_room_stateful_baseline_parity_fuzz() {
    // Universal stateful model oracle across 4 deterministic seeds covering simultaneous:
    // - moving AND stationary entities
    // - random view promotions & demotions (PUBLIC / OWNER / PREDICTED / ALL)
    // - random bidirectional packet loss, reordering, duplication, AND selective ACK dropping
    // - random local baseline evictions + proactive request_baseline_resync
    // - random AOI enter/exit flapping
    // Asserts exact bit-for-bit convergence of EVERY visible field after quiescence!
    let (schemas, comp_id) = make_schema_table();

    struct SplitMix(u64);
    impl SplitMix {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn pct(&mut self, p: u64) -> bool {
            (self.next() % 100) < p
        }
    }

    struct ChaosBridge {
        rng: SplitMix,
        chaos_enabled: bool,
        to_client_lane0: Vec<(u64, Vec<u8>)>,
        to_server_lane0: Vec<(u64, Vec<u8>)>,
        to_client_lane2: Vec<Vec<u8>>,
        to_server_lane2: Vec<Vec<u8>>,
    }

    struct ChaosEndpoint {
        is_server: bool,
        connected_sent: bool,
        sid: SessionId,
        bridge: Rc<RefCell<ChaosBridge>>,
    }

    impl TransportDriver for ChaosEndpoint {
        fn poll(
            &mut self,
            now: Timestamp,
            events: &mut Vec<TransportEvent>,
            _budget: PollBudget,
        ) -> reelback_core::PollOutcome {
            if !self.connected_sent {
                self.connected_sent = true;
                events.push(TransportEvent::Connected {
                    session: self.sid,
                    peer_id: None,
                    capabilities: reelback_core::TransportCapabilities {
                        unreliable: reelback_core::UnreliableCapability::Datagram,
                        bulk: reelback_core::BulkCapability::IndependentStreams,
                        reliability_owner: [
                            reelback_core::ReliabilityOwner::None,
                            reelback_core::ReliabilityOwner::Native,
                            reelback_core::ReliabilityOwner::Native,
                        ],
                        max_reliable_message: PayloadLimits::default().max_reliable_message,
                        encrypted: true,
                        native_telemetry: true,
                    },
                    limits: PayloadLimits::default(),
                });
            }
            let mut b = self.bridge.borrow_mut();
            let lane2 = if self.is_server {
                &mut b.to_server_lane2
            } else {
                &mut b.to_client_lane2
            };
            for payload in lane2.drain(..) {
                events.push(TransportEvent::Message(reelback_core::InboundMessage {
                    session: self.sid,
                    lane: Lane::ReliableOrdered,
                    received_at: now,
                    payload,
                }));
            }
            let lane0 = if self.is_server {
                &mut b.to_server_lane0
            } else {
                &mut b.to_client_lane0
            };
            let mut remaining = Vec::new();
            let mut due = Vec::new();
            for (deliver_us, payload) in lane0.drain(..) {
                if deliver_us <= now.as_micros() {
                    due.push(payload);
                } else {
                    remaining.push((deliver_us, payload));
                }
            }
            *lane0 = remaining;
            for payload in due {
                events.push(TransportEvent::Message(reelback_core::InboundMessage {
                    session: self.sid,
                    lane: Lane::UnreliableFast,
                    received_at: now,
                    payload,
                }));
            }
            reelback_core::PollOutcome::default()
        }

        fn try_send(
            &mut self,
            _session: SessionId,
            message: OutboundMessage,
        ) -> Result<(), reelback_core::RejectedMessage> {
            let mut b = self.bridge.borrow_mut();
            if message.lane == Lane::ReliableOrdered {
                if self.is_server {
                    b.to_client_lane2.push(message.payload);
                } else {
                    b.to_server_lane2.push(message.payload);
                }
                return Ok(());
            }
            // Lane 0 chaos: drop 20% (including ACKs & BaselineMissing!), reorder up to 80 ms, dup 10%!
            if b.chaos_enabled && b.rng.pct(20) {
                return Ok(());
            }
            let delay_us = if b.chaos_enabled {
                (b.rng.next() % 5) * 16_000
            } else {
                0
            };
            let dup = b.chaos_enabled && b.rng.pct(10);
            let dup_delay = delay_us + 32_000;
            let q = if self.is_server {
                &mut b.to_client_lane0
            } else {
                &mut b.to_server_lane0
            };
            q.push((delay_us, message.payload.clone()));
            if dup {
                q.push((dup_delay, message.payload));
            }
            Ok(())
        }

        fn capabilities(
            &self,
            _session: SessionId,
        ) -> Option<reelback_core::TransportCapabilities> {
            Some(reelback_core::TransportCapabilities {
                unreliable: reelback_core::UnreliableCapability::Datagram,
                bulk: reelback_core::BulkCapability::IndependentStreams,
                reliability_owner: [
                    reelback_core::ReliabilityOwner::None,
                    reelback_core::ReliabilityOwner::Native,
                    reelback_core::ReliabilityOwner::Native,
                ],
                max_reliable_message: PayloadLimits::default().max_reliable_message,
                encrypted: true,
                native_telemetry: true,
            })
        }
        fn payload_limits(&self, _session: SessionId) -> Option<PayloadLimits> {
            Some(PayloadLimits::default())
        }
        fn telemetry(&self, _session: SessionId) -> Option<reelback_core::TransportTelemetry> {
            Some(reelback_core::TransportTelemetry::default())
        }
        fn flush(&mut self, _now: Timestamp) {}
        fn disconnect(&mut self, _session: SessionId, _reason: DisconnectReason) {}
    }

    let view_palette = [
        ViewMask::PUBLIC,
        ViewMask::PUBLIC.union(ViewMask::OWNER),
        ViewMask::PUBLIC.union(ViewMask::PREDICTED),
        ViewMask::ALL,
    ];

    for seed in [0xA11C_0001u64, 0xB22D_0002, 0xC33E_0003, 0xD44F_0004] {
        let bridge = Rc::new(RefCell::new(ChaosBridge {
            rng: SplitMix(seed),
            chaos_enabled: true,
            to_client_lane0: Vec::new(),
            to_server_lane0: Vec::new(),
            to_client_lane2: Vec::new(),
            to_server_lane2: Vec::new(),
        }));
        let mut server = ServerRoom::new(
            schemas.clone(),
            ServerRoomConfig {
                max_datagram_bytes: 260, // tight MTU forcing multi-tick deferral!
                ..ServerRoomConfig::default()
            },
        );
        server.add_driver(Box::new(ChaosEndpoint {
            is_server: true,
            connected_sent: false,
            sid: SessionId::new(1, 1),
            bridge: Rc::clone(&bridge),
        }));
        let mut client = ClientRoom::new(
            ChaosEndpoint {
                is_server: false,
                connected_sent: false,
                sid: SessionId::new(1, 1),
                bridge: Rc::clone(&bridge),
            },
            schemas.clone(),
            ClientRoomConfig::default(),
        );

        let ents: Vec<EntityKey> = (1..=8u64).map(|id| entity(id, 0)).collect();
        let mut views = [ViewMask::PUBLIC; 8];
        let mut in_scope = [true; 8];
        let mut rng = SplitMix(seed ^ 0x55AA_55AA);
        let mut s_evs = Vec::new();
        let mut c_evs = Vec::new();
        let mut noop = NoopTelemetrySink;

        // Seed initial state (entities 6, 7 stay STATIONARY after tick 1!).
        for (idx, &e) in ents.iter().enumerate() {
            server
                .upsert_component(
                    e,
                    comp_id,
                    CompletedTick(1),
                    &pack_words_full(
                        [idx as f64 * 2.0, 1.0, 0.0],
                        100 + idx as u32,
                        20 + idx as u32,
                        40 + idx as u32,
                    ),
                    idx >= 6,
                )
                .unwrap();
        }

        // Chaos phase: 160 ticks of concurrent mutations, view toggles, evictions, and AOI flaps.
        let mut now_ms = 0u64;
        for tick in 1..=160u64 {
            now_ms += 16;
            let now = Timestamp::from_millis(now_ms);
            // Offset queued packet delivery timestamps to absolute clock inside bridge.
            {
                let mut b = bridge.borrow_mut();
                for (t, _) in &mut b.to_client_lane0 {
                    if *t < 100_000 {
                        *t += now.as_micros();
                    }
                }
                for (t, _) in &mut b.to_server_lane0 {
                    if *t < 100_000 {
                        *t += now.as_micros();
                    }
                }
            }

            // Mutate moving entities (0..6); keep entities 6..8 stationary!
            for (idx, &ent) in ents.iter().enumerate().take(6) {
                if rng.pct(50) {
                    let w = pack_words_full(
                        [
                            idx as f64 * 2.0 + tick as f64 * 0.125,
                            1.0,
                            (tick % 7) as f64 * 0.25,
                        ],
                        (100 + (tick as u32 + idx as u32)) % 1000,
                        ((tick as u32 * 3 + idx as u32) % 250) + 1,
                        ((tick as u32 * 5 + idx as u32) % 250) + 1,
                    );
                    server
                        .upsert_component(ent, comp_id, CompletedTick(tick), &w, false)
                        .unwrap();
                }
            }
            if tick % 7 == 0 {
                let idx = (rng.next() as usize) % 8;
                views[idx] = view_palette[(rng.next() as usize) % view_palette.len()];
            }
            if tick % 13 == 0 {
                let idx = (rng.next() as usize) % 5; // flap entities 0..5
                in_scope[idx] = !in_scope[idx];
            }
            if tick % 19 == 0 {
                let idx = (rng.next() as usize) % 8;
                if client.evict_local_baseline(ents[idx], comp_id) {
                    let _ = client.request_baseline_resync(ents[idx], comp_id);
                }
            }

            server.poll(now, PollBudget::default(), &mut s_evs);
            client.poll(now, PollBudget::default(), &mut c_evs);
            if client.session_id().is_some() && client.stage() == PeerStage::Loading {
                client.signal_in_game().unwrap();
            }
            server
                .broadcast_tick(
                    CompletedTick(tick),
                    now,
                    |_, _, vis, cands| {
                        for idx in 0..8usize {
                            if in_scope[idx] {
                                vis.push((ents[idx], views[idx]));
                                cands.push(PriorityCandidate {
                                    entity: ents[idx],
                                    component: comp_id,
                                    view: views[idx],
                                    base_relevance: 500 + (idx as u32) * 100,
                                    spawn_gen: 0,
                                });
                            }
                        }
                    },
                    &mut noop,
                )
                .unwrap();
        }

        // Quiescence phase: disable loss/reordering, keep all 8 entities in scope at stable views
        // (including promoting stationary entities to wide views!), and verify 100% exact convergence!
        bridge.borrow_mut().chaos_enabled = false;
        for tick in 161..=220u64 {
            now_ms += 25; // advance past backoff retry intervals so dropped resyncs fire cleanly!
            let now = Timestamp::from_millis(now_ms);
            server.poll(now, PollBudget::default(), &mut s_evs);
            client.poll(now, PollBudget::default(), &mut c_evs);
            server
                .broadcast_tick(
                    CompletedTick(tick),
                    now,
                    |_, _, vis, cands| {
                        for idx in 0..8usize {
                            vis.push((ents[idx], views[idx]));
                            cands.push(PriorityCandidate {
                                entity: ents[idx],
                                component: comp_id,
                                view: views[idx],
                                base_relevance: 1000,
                                spawn_gen: 0,
                            });
                        }
                    },
                    &mut noop,
                )
                .unwrap();
        }

        let schema = schemas.get(comp_id).unwrap();
        for (idx, &e) in ents.iter().enumerate() {
            assert!(
                client.is_entity_spawned(e),
                "seed={seed:#x} entity {idx} must be spawned after quiescence"
            );
            let srv_w = server.shadow().latest_words(e, comp_id).unwrap();
            let cli_w = client
                .latest_component_words(e, comp_id)
                .unwrap_or_else(|| {
                    panic!(
                        "seed={seed:#x} entity {idx} missing materialized baseline after quiescence"
                    )
                });
            let mut rem = schema.fields_for_view(views[idx]);
            while rem != 0 {
                let f_idx = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                let off = schema.field_word_offset(f_idx).unwrap();
                let wc = usize::from(schema.fields()[f_idx].kind.word_count());
                assert_eq!(
                    &cli_w[off..off + wc],
                    &srv_w[off..off + wc],
                    "seed={seed:#x} entity {idx} field {f_idx} diverged under view {:?}",
                    views[idx]
                );
            }
        }
    }
}

#[test]
fn host_ergonomics_typed_replicate_app_messages_peer_control_and_clock_dilation() {
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ToyActor {
        hp: u32,
        ammo: u32,
    }
    static TOY_FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1000 })
            .with_view(ViewMask::PUBLIC)
            .with_residual_bits(6),
        FieldDesc::new("ammo", FieldKind::BoundedU32 { min: 0, max: 255 })
            .with_view(ViewMask::OWNER),
    ];
    impl reelback_wire::ReplicateShadow for ToyActor {
        fn component_schema() -> Result<ComponentSchema, EncodeError> {
            ComponentSchema::new("ToyActor", 1, &TOY_FIELDS)
        }
        fn word_count() -> Result<usize, EncodeError> {
            Ok(2)
        }
        fn encode_shadow(&self, words: &mut [u32]) -> Result<(), EncodeError> {
            words[0] = self.hp;
            words[1] = self.ammo;
            Ok(())
        }
        fn decode_shadow(words: &[u32]) -> Result<Self, DecodeError> {
            Ok(Self {
                hp: words[0],
                ammo: words[1],
            })
        }
        fn apply_shadow_for_view(
            &mut self,
            words: &[u32],
            view: ViewMask,
        ) -> Result<(), DecodeError> {
            if (view.0 & ViewMask::PUBLIC.0) != 0 {
                self.hp = words[0];
            }
            if (view.0 & ViewMask::OWNER.0) != 0 {
                self.ammo = words[1];
            }
            Ok(())
        }
    }

    let mut schemas = SchemaTable::new();
    let actor_comp = schemas.register_replicated::<ToyActor>().unwrap();

    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem));
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );

    let (mut s_evs, mut c_evs, mut noop) = (Vec::new(), Vec::new(), NoopTelemetrySink);
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    client.poll(t0, PollBudget::default(), &mut c_evs);

    // Loading peer MUST NOT send or receive app messages before server confirms InGame (`TD-09`).
    let sid = SessionId::new(1, 1);
    assert_eq!(
        server.send_app_message(sid, Lane::ReliableOrdered, b"early"),
        Err(SendError::NotConnected)
    );
    assert_eq!(
        client.send_app_message(Lane::ReliableOrdered, b"early-client"),
        Err(SendError::NotConnected)
    );

    client.signal_in_game().unwrap();
    assert_eq!(client.stage(), PeerStage::Entering);
    assert_eq!(
        client.send_app_message(Lane::ReliableOrdered, b"entering-race"),
        Err(SendError::NotConnected)
    );
    server.poll(t0, PollBudget::default(), &mut s_evs);
    c_evs.clear();
    client.poll(t0, PollBudget::default(), &mut c_evs);
    assert_eq!(client.stage(), PeerStage::InGame);
    assert!(c_evs.contains(&ClientRoomEvent::InGameConfirmed));
    let peers: Vec<(SessionId, PeerId)> = server.in_game_peers().collect();
    assert_eq!(peers.len(), 1);
    let (active_sid, active_peer) = peers[0];
    assert_eq!(server.session_for_peer(active_peer), Some(active_sid));
    assert!(server.peer_telemetry(active_sid).is_some());
    assert!(server.peer_limits(active_sid).is_some());

    // Bidirectional AppMessageReceived across Lane::ReliableOrdered and Lane::ReliableBulk!
    server
        .send_app_message(active_sid, Lane::ReliableOrdered, b"rpc:start")
        .unwrap();
    server
        .send_app_message(active_sid, Lane::ReliableBulk, b"BARYXWLDv1-blob")
        .unwrap();
    client
        .send_app_message(Lane::ReliableOrdered, b"rpc:ready")
        .unwrap();

    c_evs.clear();
    client.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::AppMessageReceived { lane: Lane::ReliableOrdered, payload } if payload == b"rpc:start"
    )));
    assert!(c_evs.iter().any(|e| matches!(
        e,
        ClientRoomEvent::AppMessageReceived { lane: Lane::ReliableBulk, payload } if payload == b"BARYXWLDv1-blob"
    )));

    s_evs.clear();
    server.poll(
        Timestamp::from_millis(32),
        PollBudget::default(),
        &mut s_evs,
    );
    assert!(s_evs.iter().any(|e| matches!(
        e,
        ServerRoomEvent::AppMessageReceived { lane: Lane::ReliableOrdered, payload, .. } if payload == b"rpc:ready"
    )));

    // Typed `upsert_replicated` + partial-view `apply_replicated_at_rev` preserves hidden OWNER ammo!
    let e = entity(42, 0);
    assert!(server.warm_peer_priority(active_sid, e, actor_comp.id()));
    server
        .upsert_replicated(
            e,
            actor_comp,
            CompletedTick(10),
            &ToyActor { hp: 750, ammo: 30 },
            false,
        )
        .unwrap();
    let mut last_rev = None;
    for tick in 10..=13u64 {
        let now = Timestamp::from_millis(tick * 16);
        server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_, _, vis, cands| {
                    vis.push((e, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: e,
                        component: actor_comp.id(),
                        view: ViewMask::PUBLIC,
                        base_relevance: 2000,
                        spawn_gen: 0,
                    });
                },
                &mut noop,
            )
            .unwrap();
        c_evs.clear();
        client.poll(now, PollBudget::default(), &mut c_evs);
        for ev in &c_evs {
            if let ClientRoomEvent::ComponentUpdated { rev, .. } = ev {
                last_rev = Some(*rev);
            }
        }
    }
    let rev = last_rev.expect("component update must materialize");
    let mut spectator_view = ToyActor { hp: 0, ammo: 99 };
    assert!(
        client
            .apply_replicated_at_rev(e, actor_comp, rev, ViewMask::PUBLIC, &mut spectator_view)
            .unwrap()
    );
    assert_eq!(spectator_view, ToyActor { hp: 750, ammo: 99 });

    // Clock ping -> recommended_render_tick / recommended_input_lead_ticks / update_clock_dilation.
    client.send_clock_ping(Timestamp::from_millis(300)).unwrap();
    server.poll(
        Timestamp::from_millis(350),
        PollBudget::default(),
        &mut s_evs,
    );
    client.poll(
        Timestamp::from_millis(400),
        PollBudget::default(),
        &mut c_evs,
    );
    assert!(client.recommended_render_tick().is_some());
    assert!(client.recommended_input_lead_ticks(16_667) >= 2);
    // Repeatedly behind target -> dilation speeds up (> 1000 permille) after streak!
    let mut speed = 1000;
    for _ in 0..4 {
        speed = client.update_clock_dilation(0, 16_667);
    }
    assert!(
        speed > 1000,
        "clock dilation must speed up when behind target (got {speed})"
    );

    // `disconnect_peer` freezes immediately fail-closed before next transport poll!
    assert!(server.disconnect_peer(active_sid, DisconnectReason::LocalClose(42)));
    assert_eq!(server.in_game_peer_count(), 0);
    assert_eq!(
        server.send_app_message(active_sid, Lane::ReliableOrdered, b"after"),
        Err(SendError::NotConnected)
    );
}

#[test]
fn td_phase1_auth_peer_id_view_intersection_tombstone_budget_and_client_wakeup_oracles() {
    // TD-02: AuthHook-supplied PeerId is preserved through TransportMux -> ServerRoom,
    // and duplicate live authenticated PeerId is rejected fail-closed with 409!
    struct TokenPeerAuth;
    impl AuthHook for TokenPeerAuth {
        fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
            let id = auth_payload.first().copied().ok_or(401u16)?;
            Ok(PeerId(u32::from(id)))
        }
    }

    let (schemas, comp_id) = make_schema_table();
    let mem = InMemoryServerDriver::new(InMemoryConfig::default(), TokenPeerAuth);
    let connector = mem.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem));

    let mut c1 = ClientRoom::new(
        connector.connect_local_client(vec![42]),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut c_dup = ClientRoom::new(
        connector.connect_local_client(vec![42]),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut se = Vec::new();
    let mut ce = Vec::new();
    let mut dup_e = Vec::new();
    let t0 = Timestamp::from_millis(10);
    server.poll(t0, PollBudget::default(), &mut se);
    c1.poll(t0, PollBudget::default(), &mut ce);
    c_dup.poll(t0, PollBudget::default(), &mut dup_e);

    assert_eq!(server.peer_count(), 1);
    assert!(se.iter().any(|e| matches!(
        e,
        ServerRoomEvent::PeerConnected {
            peer: PeerId(42),
            ..
        }
    )));
    assert!(dup_e.iter().any(|e| matches!(
        e,
        ClientRoomEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(code)
        } if *code == DUPLICATE_PEER_DISCONNECT_CODE
    )));

    // TD-03: Clean PUBLIC + dirty OWNER duplicate candidates MUST intersect to ViewMask::NONE
    // BEFORE `needs_send` filtering so OWNER fields are NEVER leaked!
    static DUAL_VIEW_FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("pub_hp", FieldKind::BoundedU32 { min: 0, max: 100 })
            .with_view(ViewMask::PUBLIC),
        FieldDesc::new("owner_secret", FieldKind::BoundedU32 { min: 0, max: 100 })
            .with_view(ViewMask::OWNER),
    ];
    let dual_schema = ComponentSchema::new("DualView", 1, &DUAL_VIEW_FIELDS).unwrap();
    let dual_id = dual_schema.id();
    let mut dual_schemas = SchemaTable::new();
    dual_schemas.register(dual_schema).unwrap();
    let mut shadow = ShadowTable::new();
    let mut repl = PeerReplicationState::new(PeerId(1));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let e = entity(7, 0);

    // Ack rev 1 under PUBLIC view so PUBLIC is clean while OWNER is never sent (dirty).
    shadow
        .upsert(
            &dual_schemas,
            e,
            dual_id,
            CompletedTick(1),
            &[50, 99],
            false,
        )
        .unwrap();
    let mut dgram = [0u8; 512];
    let s1 = packer
        .prepare_for_peer(
            &shadow,
            &dual_schemas,
            &repl,
            &mut prio,
            &[PriorityCandidate {
                entity: e,
                component: dual_id,
                view: ViewMask::PUBLIC,
                base_relevance: 1000,
                spawn_gen: 0,
            }],
            CompletedTick(1),
            512,
            &mut dgram,
        )
        .unwrap();
    assert_eq!(s1.record_count, 1);
    let b1 = packer.commit_prepared(&mut repl, &mut prio).unwrap();
    assert_eq!(repl.on_state_ack(b1, 1), 1);

    // Now supply duplicate candidates (clean PUBLIC + dirty OWNER) -> intersection = NONE -> 0 records!
    let s2 = packer
        .prepare_for_peer(
            &shadow,
            &dual_schemas,
            &repl,
            &mut prio,
            &[
                PriorityCandidate {
                    entity: e,
                    component: dual_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 0,
                },
                PriorityCandidate {
                    entity: e,
                    component: dual_id,
                    view: ViewMask::OWNER,
                    base_relevance: 1000,
                    spawn_gen: 0,
                },
            ],
            CompletedTick(2),
            512,
            &mut dgram,
        )
        .unwrap();
    assert_eq!(
        s2.record_count, 0,
        "clean PUBLIC + dirty OWNER must intersect to NONE and leak zero OWNER fields"
    );

    // TD-07: InMemoryServerDriver skips oversized front session without starving smaller sibling,
    // and reports `blocked_event_min_bytes`!
    let mut mem_fair =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn_fair = mem_fair.connector();
    let mut big_cli = conn_fair.connect_local_client(Vec::new());
    let mut small_cli = conn_fair.connect_local_client(Vec::new());
    let mut evs = Vec::new();
    mem_fair.poll(t0, &mut evs, PollBudget::default());
    let mut c_ev = Vec::new();
    big_cli.poll(t0, &mut c_ev, PollBudget::default());
    let big_sid = match c_ev.first() {
        Some(TransportEvent::Connected { session, .. }) => *session,
        _ => panic!("big client must connect"),
    };
    c_ev.clear();
    small_cli.poll(t0, &mut c_ev, PollBudget::default());
    let small_sid = match c_ev.first() {
        Some(TransportEvent::Connected { session, .. }) => *session,
        _ => panic!("small client must connect"),
    };
    big_cli
        .try_send(big_sid, OutboundMessage::reliable_ordered(vec![0xAA; 200]))
        .unwrap();
    small_cli
        .try_send(small_sid, OutboundMessage::reliable_ordered(vec![0xBB; 16]))
        .unwrap();
    evs.clear();
    let out = mem_fair.poll(
        Timestamp::from_millis(12),
        &mut evs,
        PollBudget {
            max_events: 8,
            max_bytes: 64,
        },
    );
    assert_eq!(
        evs.len(),
        1,
        "smaller sibling must NOT be starved by 200B head"
    );
    assert!(matches!(
        evs.first(),
        Some(TransportEvent::Message(m)) if m.payload.len() == 16
    ));
    assert_eq!(out.blocked_event_min_bytes, Some(200));
    assert!(out.has_pending_work);

    // TD-09: ClientRoom merges earliest `BaselineMissing` retry deadline into `PollOutcome::next_wakeup`!
    c1.signal_in_game().unwrap();
    se.clear();
    server.poll(Timestamp::from_millis(20), PollBudget::default(), &mut se);
    ce.clear();
    c1.poll(Timestamp::from_millis(20), PollBudget::default(), &mut ce);
    assert_eq!(c1.stage(), PeerStage::InGame);
    assert!(c1.request_baseline_resync(entity(99, 0), comp_id));
    ce.clear();
    let out_resync = c1.poll(Timestamp::from_millis(30), PollBudget::default(), &mut ce);
    assert!(
        out_resync
            .next_wakeup
            .is_some_and(|w| w > Timestamp::from_millis(30)),
        "ClientRoom::poll must surface BaselineMissing backoff deadline in PollOutcome::next_wakeup"
    );

    // TD-06: Repeated `despawn -> upsert -> despawn` stays bounded without dropping active tombstone!
    let hot = entity(500, 0);
    for cycle in 0..50u64 {
        server
            .upsert_component(
                hot,
                comp_id,
                CompletedTick(cycle + 1),
                &pack_words([1.0, 2.0, 3.0], 100, 10),
                false,
            )
            .unwrap();
        server.despawn_entity(hot);
    }
    let mut prof = NetDbgBitProfiler::new();
    server
        .broadcast_tick(
            CompletedTick(60),
            Timestamp::from_millis(60),
            |_, _, vis, _| {
                vis.push((hot, ViewMask::PUBLIC));
            },
            &mut prof,
        )
        .unwrap();
    ce.clear();
    c1.poll(Timestamp::from_millis(60), PollBudget::default(), &mut ce);
    assert!(
        !c1.is_entity_spawned(hot),
        "active tombstone must still block stale host AOI after repeated despawn/upsert cycles"
    );

    // TD-09: Overflowing `pending_scope_acks` (> 4096 under WouldBlock) fails closed!
    let mem_tight = InMemoryServerDriver::new(
        InMemoryConfig {
            max_pending_messages: 1,
            ..InMemoryConfig::default()
        },
        SequentialAuthHook::default(),
    );
    let conn_tight = mem_tight.connector();
    let mut srv_tight = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    srv_tight.add_driver(Box::new(mem_tight));
    let mut cli_tight = ClientRoom::new(
        conn_tight.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );
    se.clear();
    ce.clear();
    srv_tight.poll(t0, PollBudget::default(), &mut se);
    cli_tight.poll(t0, PollBudget::default(), &mut ce);
    let srv_sid = match se.first() {
        Some(ServerRoomEvent::PeerConnected { session, .. }) => *session,
        _ => panic!("tight peer must connect"),
    };
    // Fill client->server ReliableOrdered queue (cap=1) so every ScopeAck hits WouldBlock!
    cli_tight.signal_in_game().unwrap();
    // Inject 17 batches * 256 = 4352 spawns (> MAX_PENDING_SCOPE_ACKS = 4096) from server side.
    let mut disconnected_fault = false;
    for batch in 0..18u64 {
        if batch < 17 {
            let mut payload = Vec::with_capacity(3 + 256 * 22);
            payload.push(WIRE_TAG_SCOPE_LIFECYCLE);
            payload.extend_from_slice(&256u16.to_le_bytes());
            for j in 0..256u64 {
                let eid = batch * 256 + j + 1;
                payload.push(0); // Spawn
                payload.extend_from_slice(&eid.to_le_bytes());
                payload.extend_from_slice(&0u32.to_le_bytes());
                payload.extend_from_slice(&1u64.to_le_bytes());
                payload.push(ViewMask::PUBLIC.0);
            }
            srv_tight
                .mux_mut()
                .try_send(srv_sid, OutboundMessage::reliable_ordered(payload))
                .unwrap();
        }
        ce.clear();
        cli_tight.poll(
            Timestamp::from_millis(100 + batch),
            PollBudget::default(),
            &mut ce,
        );
        if ce.iter().any(|e| {
            matches!(
                e,
                ClientRoomEvent::Disconnected {
                    reason: DisconnectReason::TransportFault(0x5341)
                }
            )
        }) {
            disconnected_fault = true;
            break;
        }
    }
    assert!(
        disconnected_fault,
        "ClientRoom must fail closed with TransportFault(0x5341) when pending_scope_acks overflows"
    );
}
