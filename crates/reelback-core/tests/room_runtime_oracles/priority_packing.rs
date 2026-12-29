use super::*;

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

    // 24 dirty entities packed under a tight 320-byte MTU cap (inline entity keys and payloads).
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
            let rel =
                compute_base_relevance(dist_sq, 100 * 100, if idx == 0 { 2000 } else { 1000 });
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
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &candidates,
                    scoped: None,
                    tick: CompletedTick(tick),
                    mtu: 320,
                    pack_budget_bytes: 320,
                    policy: &|_, _| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(0),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut datagram_buf,
            )
            .and_then(|summary| {
                packer.commit(&mut peer, &mut priority)?;
                Ok(summary)
            })
            .unwrap();
        assert!(summary.record_count > 0);
        assert_eq!(summary.oversized_count, 0);
        assert!(summary.bytes_written <= 320);
        assert!(summary.deferred_count > 0);

        let mut budget = BudgetTracker::new(DecodeBudget::default());
        sink.applied.clear();
        let (hdr, applied_mask) = decode_compact_state_batch_datagram(
            &schemas,
            &datagram_buf[..summary.bytes_written],
            &mut budget,
            &mut decode_scratch,
            |_| None,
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
    let mut tiny_buf = [0u8; 32];
    let over = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &[PriorityCandidate {
                    entity: e_big,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(31),
                mtu: 64,
                pack_budget_bytes: 64,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut tiny_buf,
        )
        .unwrap();
    assert_eq!(over.record_count, 0);
    assert_eq!(over.oversized_count, 1);

    // Two-phase prepare + discard (WouldBlock simulation) MUST NOT burn batch_id or wipe priority!
    let next_before = peer.peek_next_batch_id();
    let prep = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &[PriorityCandidate {
                    entity: e_big,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(31),
                mtu: 320,
                pack_budget_bytes: 320,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut datagram_buf,
        )
        .unwrap();
    assert_eq!(prep.record_count, 1);
    assert_eq!(prep.batch_id, next_before);
    packer.discard();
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
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &[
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
                scoped: None,
                tick: CompletedTick(32),
                mtu: 320,
                pack_budget_bytes: 320,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut datagram_buf,
        )
        .and_then(|summary| {
            packer.commit(&mut peer, &mut priority)?;
            Ok(summary)
        })
        .unwrap();
    assert_eq!(two_sum.record_count, 2);

    sink.applied.clear();
    let mut tight_budget = BudgetTracker::new(DecodeBudget {
        max_entities_per_packet: 1, // fails on record #2
        ..DecodeBudget::default()
    });
    let err = decode_compact_state_batch_datagram(
        &schemas,
        &datagram_buf[..two_sum.bytes_written],
        &mut tight_budget,
        &mut decode_scratch,
        |_| None,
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
    let (_hdr, mask) = decode_compact_state_batch_datagram(
        &schemas,
        &datagram_buf[..two_sum.bytes_written],
        &mut ok_budget,
        &mut decode_scratch,
        |_| None,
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
            stamp: crate::LifecycleStamp { spawn_gen, .. },
            view,
            ..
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
    let three_quarters = buf
        .sample(
            e,
            reelback_core::RenderTime {
                whole: reelback_core::CompletedTick(base_tick + 13),
                fraction: 0.5,
            },
            1.0 / 60.0,
        )
        .unwrap();
    assert!(!three_quarters.snapped);
    assert!(!three_quarters.extrapolating);
    assert!((three_quarters.position_f64[0] - (base_x + 1.5)).abs() < 1e-6);
    assert!(three_quarters.rotation_quat[3].abs() > 0.9999);

    // Bounded extrapolation past base+12: target base+25 (13 ticks ahead) clamps to <= 8 ticks!
    let extrap = buf
        .sample(
            e,
            reelback_core::RenderTime {
                whole: reelback_core::CompletedTick(base_tick + 27),
                fraction: 0.0,
            },
            1.0 / 60.0,
        )
        .unwrap();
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
    let at_12 = buf
        .sample(
            e,
            reelback_core::RenderTime {
                whole: reelback_core::CompletedTick(base_tick + 14),
                fraction: 0.0,
            },
            1.0 / 60.0,
        )
        .unwrap();
    assert!(!at_12.snapped);
    assert!((at_12.position_f64[0] - (base_x + 2.0)).abs() < 1e-9);
    let tp_cut = buf
        .sample(
            e,
            reelback_core::RenderTime {
                whole: reelback_core::CompletedTick(base_tick + 15),
                fraction: 0.0,
            },
            1.0 / 60.0,
        )
        .unwrap();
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
    let dist_cut = buf
        .sample(
            e,
            reelback_core::RenderTime {
                whole: reelback_core::CompletedTick(base_tick + 17),
                fraction: 0.0,
            },
            1.0 / 60.0,
        )
        .unwrap();
    assert!(dist_cut.snapped);
    assert!((dist_cut.position_f64[0] - (base_x + 500.0)).abs() < 1e-9);

    cfg.smoothing_action = SmoothingAction::Clamp;
    *buf.config_mut() = cfg;
    let clamped = buf
        .sample(
            e,
            reelback_core::RenderTime {
                whole: reelback_core::CompletedTick(base_tick + 13),
                fraction: 0.5,
            },
            1.0 / 60.0,
        )
        .unwrap();
    assert!(clamped.snapped);
    assert!((clamped.position_f64[0] - base_x).abs() < 1e-9);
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
    schema
        .encode_full(
            schema.validate_words(&w0).unwrap(),
            ViewMask::ALL,
            &mut wf,
            None,
        )
        .unwrap();
    let fast_bits = wf.bits_written() as u64;
    let fast_len = wf.finish().unwrap();

    let mut wp = BitWriter::new(&mut prof_buf);
    schema
        .encode_full(
            schema.validate_words(&w0).unwrap(),
            ViewMask::ALL,
            &mut wp,
            Some(&mut stats),
        )
        .unwrap();
    let prof_len = wp.finish().unwrap();

    assert_eq!(fast_len, prof_len);
    assert_eq!(&fast_buf[..fast_len], &prof_buf[..prof_len]);
    assert_eq!(stats.record_count, 1);
    assert_eq!(stats.header_bits, 1);
    assert_eq!(stats.total_bits(), fast_bits);
    assert_eq!(stats.field_writes[..6], [1, 1, 1, 1, 1, 1]);

    // BufferFull failure MUST leave stats completely untouched!
    let snap_before = stats;
    let mut tiny = [0u8; 2];
    let mut wt = BitWriter::new(&mut tiny);
    let err = schema
        .encode_full(
            schema.validate_words(&w0).unwrap(),
            ViewMask::ALL,
            &mut wt,
            Some(&mut stats),
        )
        .unwrap_err();
    assert_eq!(err, EncodeError::BufferFull);
    assert_eq!(stats, snap_before);

    // Delta parity.
    {
        let mut delta_stats = FieldBitStats::new();
        let mut wdf = BitWriter::new(&mut fast_buf);
        let fast_changed = schema
            .encode_delta(
                schema.validate_words(&w0).unwrap(),
                schema.validate_words(&w1).unwrap(),
                ViewMask::ALL,
                ViewMask::ALL,
                &mut wdf,
                None,
            )
            .unwrap();
        let delta_fast_bits = wdf.bits_written() as u64;
        let df_len = wdf.finish().unwrap();

        let mut wdp = BitWriter::new(&mut prof_buf);
        let dirty_mask = schema
            .encode_delta(
                schema.validate_words(&w0).unwrap(),
                schema.validate_words(&w1).unwrap(),
                ViewMask::ALL,
                ViewMask::ALL,
                &mut wdp,
                Some(&mut delta_stats),
            )
            .unwrap();
        let dp_len = wdp.finish().unwrap();

        assert_eq!(fast_changed, dirty_mask);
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

    // P2-1: commit rejects mismatched peer or intervening batch_id without corrupting priority.
    let mut peer_a = PeerReplicationState::new(PeerId(1));
    let mut peer_b = PeerReplicationState::new(PeerId(2));
    let mut prio = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut buf = [0u8; 256];
    let prep = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_a,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(1),
                mtu: 256,
                pack_budget_bytes: 256,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut buf,
        )
        .unwrap();
    assert_eq!(prep.record_count, 1);
    assert_eq!(
        packer.commit(&mut peer_b, &mut prio),
        Err(ReplicationError::PreparedBatchMismatch)
    );
    // P2-2: mid-prepare error leaves 0 committable records.
    let err = packer.prepare(
        reelback_core::PackRequest{shadow:&shadow,schemas:&SchemaTable::new(),peer:// missing comp_id!
        &peer_a,priority:&prio,candidates:&[PriorityCandidate {
            entity: e1,
            component: comp_id,
            view: ViewMask::PUBLIC,
            base_relevance: 1000,
            spawn_gen: 1,
        }],scoped:None,tick:CompletedTick(1),mtu:256,pack_budget_bytes:256,policy:&|_,_|reelback_core::SendPolicy{packing_group:reelback_core::PackingGroupId(0),min_interval_ticks:1,..Default::default()}},
        &mut buf,
    );
    assert!(err.is_err());
    assert_eq!(packer.commit(&mut peer_a, &mut prio).unwrap(), 0);

    // P2-3: mtu < 14 with clean entities reports 0 oversized; oversized dirty entity builds debt.
    let mut clean_peer = PeerReplicationState::new(PeerId(5));
    let s_clean = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &clean_peer,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(1),
                mtu: 256,
                pack_budget_bytes: 256,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut buf,
        )
        .and_then(|summary| {
            packer.commit(&mut clean_peer, &mut prio)?;
            Ok(summary)
        })
        .unwrap();
    assert_eq!(clean_peer.on_state_ack(s_clean.batch_id, 1), 1);
    let mut tiny = [0u8; 8];
    let clean_tiny = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &clean_peer,
                priority: &prio,
                candidates: &[PriorityCandidate {
                    entity: e1,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1000,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(2),
                mtu: 8,
                pack_budget_bytes: 8,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut tiny,
        )
        .unwrap();
    assert_eq!(clean_tiny.oversized_count, 0);

    let mut prio_over = PriorityAccumulator::new();
    let over_sum = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer_a,
                priority: &prio_over,
                candidates: &[PriorityCandidate {
                    entity: e2,
                    component: comp_id,
                    view: ViewMask::PUBLIC,
                    base_relevance: 500,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(2),
                mtu: 8,
                pack_budget_bytes: 8,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut tiny,
        )
        .and_then(|summary| {
            packer.commit(&mut peer_a, &mut prio_over)?;
            Ok(summary)
        })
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
        let mut fresh = PeerReplicationState::new(PeerId(1));
        let summary = packer
            .prepare(
                crate::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &fresh,
                    priority: &sat_prio,
                    candidates: &cands_sat,
                    scoped: None,
                    tick: CompletedTick(1),
                    mtu: 64,
                    pack_budget_bytes: 64,
                    policy: &|_, _| Default::default(),
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(summary.record_count, 1);
        packer.commit(&mut fresh, &mut sat_prio).unwrap();
        let winner = if sat_prio.inspect(e1, comp_id) == Some((0, 0)) {
            e1
        } else {
            e2
        };
        if winner == e1 {
            wins[0] += 1;
        } else {
            wins[1] += 1;
        }
    }
    assert_eq!(wins, [3, 3], "saturated candidates must alternate fairly");

    // P2-5: Disjoint duplicate views (OWNER vs PUBLIC) intersect to NONE in BOTH orders!
    let disjoint_prio = PriorityAccumulator::new();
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
            packer
                .prepare(
                    crate::PackRequest {
                        shadow: &shadow,
                        schemas: &schemas,
                        peer: &peer_a,
                        priority: &disjoint_prio,
                        candidates: &pair,
                        scoped: None,
                        tick: CompletedTick(1),
                        mtu: 256,
                        pack_budget_bytes: 256,
                        policy: &|_, _| Default::default()
                    },
                    &mut buf
                )
                .unwrap()
                .record_count
                == 0,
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
    server.mount_driver(mem);
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut noop = NoopTelemetrySink;
    let t0 = Timestamp::from_millis(16);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = client.poll(t0, PollBudget::default(), &mut c_evs);
    client.signal_in_game().unwrap();
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);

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
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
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
        let _ = client.poll(now, PollBudget::default(), &mut c_evs);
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
    let _ = drv_s.poll(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());
    // 0-byte Connected still passes even with max_bytes=0!
    let _ = reelback_core::ClientTransport::poll_client(
        &mut drv_c,
        Timestamp::ZERO,
        &mut evs,
        PollBudget {
            max_events: 8,
            max_bytes: 0,
        },
    );
    assert_eq!(evs.len(), 1);
    reelback_core::ClientTransport::try_send(
        &mut drv_c,
        OutboundMessage::fast_input(vec![1, 2, 3, 4], None),
        Timestamp::ZERO,
    )
    .unwrap();
    let mut s_evs = Vec::new();
    // Verify 4-byte Message is blocked at max_bytes=2!
    let outcome = drv_s.poll(
        Timestamp::ZERO,
        &mut s_evs,
        PollBudget {
            max_events: 8,
            max_bytes: 2,
        },
    );
    assert!(outcome.has_pending_work);
    assert!(
        !s_evs
            .iter()
            .any(|e| matches!(e, TransportEvent::Message(_))),
        "first positive-byte message exceeding max_bytes must not bypass PollBudget::max_bytes"
    );
}

#[test]
fn compact_authorization_precedes_intersection_and_slot_selection() {
    let (schemas, component) = make_schema_table();
    let key = entity(1, 0);
    let mut shadow = ShadowTable::new();
    shadow
        .upsert(
            &schemas,
            key,
            component,
            CompletedTick(1),
            &pack_words([0.; 3], 1, 42),
            false,
        )
        .unwrap();
    let mut scope = ScopedEntities::new();
    let candidate = PriorityCandidate {
        entity: key,
        component,
        view: ViewMask::ALL,
        base_relevance: 1,
        spawn_gen: 0,
    };
    let check = |scope: &ScopedEntities, candidates: &[PriorityCandidate], expected| {
        let mut packer = MtuStateDatagramPacker::new();
        let mut peer = PeerReplicationState::new(PeerId(1));
        let mut priority = PriorityAccumulator::new();
        let result = packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates,
                    scoped: Some(scope),
                    tick: CompletedTick(1),
                    mtu: 512,
                    pack_budget_bytes: 512,
                    policy: &|_, _| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(0),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut [0; 512],
            )
            .unwrap();
        assert_eq!(result.record_count, expected);
        if expected > 0 {
            let id = packer.commit(&mut peer, &mut priority).unwrap();
            peer.on_state_ack(id, 1);
            assert_eq!(
                peer.baseline(key, component).unwrap().acked_view_mask,
                ViewMask::PUBLIC
            );
        }
    };
    check(&scope, &[candidate], 0);
    let generation = scope.on_enter_or_update(key, ViewMask::PUBLIC);
    check(&scope, &[candidate], 1);
    check(
        &scope,
        &[
            candidate,
            PriorityCandidate {
                view: ViewMask::OWNER,
                ..candidate
            },
        ],
        0,
    );
    assert!(scope.confirm_spawn_acked(key, generation));
    check(
        &scope,
        &[PriorityCandidate {
            spawn_gen: generation + 1,
            ..candidate
        }],
        0,
    );
    check(
        &scope,
        &[PriorityCandidate {
            spawn_gen: generation,
            ..candidate
        }],
        1,
    );
    scope.on_exit(key);
    assert!(scope.slot_for(key).is_some());
    check(&scope, &[candidate], 0);
}

#[test]
fn mixed_64_field_view_epoch_and_sent_ring_wrap() {
    let fields = (0..64)
        .map(|i| {
            FieldDesc::new(format!("v{i}").leak(), FieldKind::Bool).with_view(if i % 2 == 0 {
                ViewMask::PUBLIC
            } else {
                ViewMask::OWNER
            })
        })
        .collect::<Vec<_>>()
        .leak();
    let mut schemas = SchemaTable::new();
    let schema = ComponentSchema::new("Wide", 1, fields).unwrap();
    assert_eq!(
        schema.fields_for_view(ViewMask::OWNER),
        0xaaaa_aaaa_aaaa_aaaa
    );
    let component = schemas.register(schema).unwrap();
    let mut shadow = ShadowTable::new();
    let key = entity(9, 1);
    shadow
        .upsert(&schemas, key, component, CompletedTick(1), &[1; 64], false)
        .unwrap();
    let mut peer = PeerReplicationState::new(PeerId(9));
    let send = |peer: &mut PeerReplicationState, shadow: &ShadowTable, view| {
        let (_, meta) = peer
            .encode_component_for_peer(
                shadow,
                &schemas,
                key,
                component,
                view,
                &mut BitWriter::new(&mut [0; 512]),
            )
            .unwrap();
        peer.record_sent_batch(vec![meta]).unwrap()
    };
    let wide = ViewMask::PUBLIC.union(ViewMask::OWNER);
    let first = send(&mut peer, &shadow, wide);
    peer.on_state_ack(first, 1);
    for rev in 1..=2 {
        if rev == 2 {
            shadow
                .upsert(&schemas, key, component, CompletedTick(2), &[0; 64], false)
                .unwrap();
        }
        let late = send(&mut peer, &shadow, wide);
        let _lost = send(&mut peer, &shadow, ViewMask::PUBLIC);
        peer.on_state_ack(late, 1);
        let base = peer.baseline(key, component).unwrap();
        assert_eq!(base.acked_rev, rev);
        assert_eq!(base.acked_view_mask.bits() & ViewMask::OWNER.bits(), 0);
        assert!(peer.needs_send(&shadow, key, component, wide));
        let restored = send(&mut peer, &shadow, wide);
        peer.on_state_ack(restored, 1);
        assert_eq!(peer.baseline(key, component).unwrap().acked_view_mask, wide);
    }
    let old = send(&mut peer, &shadow, ViewMask::PUBLIC);
    for _ in 0..64 {
        send(&mut peer, &shadow, wide);
    }
    let before = peer.baseline(key, component);
    assert_eq!(peer.on_state_ack(old, 1), 0);
    assert_eq!(peer.baseline(key, component), before);
}

#[test]
fn reentry_discards_old_motion_and_late_teleport_cuts_extrapolation() {
    let mut track = SnapshotInterpolationBuffer::new(InterpConfig::default());
    let a = entity(11, 0);
    let b = entity(11, 1);
    let sample = |tick, x, epoch| InterpTransformSample {
        tick: CompletedTick(tick),
        position_f64: [x, 0., 0.],
        linear_velocity: [60., 0., 0.],
        teleport_epoch: epoch,
        ..Default::default()
    };
    track.push_sample(a, sample(1, 0., 0));
    track.push_sample(a, sample(2, 1., 0));
    let delay = u64::from(track.config().interpolation_delay_ticks);
    assert!(
        track
            .sample(
                a,
                reelback_core::RenderTime {
                    whole: reelback_core::CompletedTick(delay + 4),
                    fraction: 0.
                },
                1. / 60.
            )
            .unwrap()
            .extrapolating
    );
    track.push_sample(a, sample(6, 101., 1));
    track.push_sample(a, sample(5, 100., 1));
    let cut = track
        .sample(
            a,
            reelback_core::RenderTime {
                whole: reelback_core::CompletedTick(delay + 4),
                fraction: 0.,
            },
            1. / 60.,
        )
        .unwrap();
    assert!(cut.snapped && !cut.extrapolating);
    let mut quarantine = reelback_core::QuarantineTable::new();
    quarantine.quarantine_on_exit(a, CompletedTick(7));
    track.remove_entity(a);
    track.push_sample(b, sample(8, -100., 0));
    assert_eq!(
        quarantine.cancel_on_rollback(reelback_core::BeforeFrame(6)),
        [a]
    );
    assert!(!quarantine.is_quarantined(b));
    assert!(
        track
            .sample(
                a,
                reelback_core::RenderTime {
                    whole: reelback_core::CompletedTick(delay + 8),
                    fraction: 0.
                },
                1. / 60.
            )
            .is_none()
    );
    assert_eq!(
        track
            .sample(
                b,
                reelback_core::RenderTime {
                    whole: reelback_core::CompletedTick(delay + 8),
                    fraction: 0.
                },
                1. / 60.
            )
            .unwrap()
            .position_f64[0],
        -100.
    );
    let mut smooth = reelback_core::PresentationSmoother::default();
    smooth.on_simulation_correction([1., 0., 0.]);
    for _ in 0..300 {
        smooth.step_visual(1. / 60., [1., 0., 0.]);
    }
    assert_eq!(smooth.visual_offset, [0.; 3]);
}

#[test]
fn older_batches_reject_future_words_and_full_fits_when_residual_does_not() {
    use reelback_wire::{ComponentSchema, FieldDesc, FieldKind};
    const FIELDS: &[FieldDesc] =
        &[
            FieldDesc::new("counter", FieldKind::BoundedU32 { min: 0, max: 63 })
                .with_residual_bits(3),
        ];
    let mut schemas = SchemaTable::new();
    let component = schemas
        .register(ComponentSchema::new("Counter", 1, FIELDS).unwrap())
        .unwrap();
    let entity = entity(1, 0);
    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let candidates = [PriorityCandidate {
        entity,
        component,
        view: ViewMask::PUBLIC,
        base_relevance: 100,
        spawn_gen: 1,
    }];
    let mut buf = [0u8; 41]; // 14 header + 26 prefix + 8 bits Full. Residual needs an escape.
    shadow
        .upsert(&schemas, entity, component, CompletedTick(2), &[0], false)
        .unwrap();
    for words in [[0], [1]] {
        assert_eq!(
            shadow.upsert(&schemas, entity, component, CompletedTick(1), &words, false),
            Err(ReplicationError::StaleTick {
                latest: CompletedTick(2),
                provided: CompletedTick(1)
            })
        );
    }
    assert!(matches!(
        packer.prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &candidates,
                scoped: None,
                tick: CompletedTick(1),
                mtu: 41,
                pack_budget_bytes: 41,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                }
            },
            &mut buf
        ),
        Err(ReplicationError::MissingShadowEntry)
    ));
    for (tick, value) in [(2, 0), (3, 63)] {
        shadow
            .upsert(
                &schemas,
                entity,
                component,
                CompletedTick(tick),
                &[value],
                false,
            )
            .unwrap();
        let summary = packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &candidates,
                    scoped: None,
                    tick: CompletedTick(tick),
                    mtu: 41,
                    pack_budget_bytes: 41,
                    policy: &|_, _| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(0),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut buf,
            )
            .and_then(|summary| {
                packer.commit(&mut peer, &mut priority)?;
                Ok(summary)
            })
            .unwrap();
        assert_eq!(summary.bytes_written, 41);
        assert_eq!(buf[40] & 1, reelback_wire::StateEncoding::Full as u8);
        assert_eq!(peer.on_state_ack(summary.batch_id, 1), 1);
    }
}

#[test]
fn compact_atomic_residuals_retry_as_two_full_records_in_28_bytes() {
    use reelback_wire::{ComponentSchema, FieldDesc, FieldKind, StateEncoding};
    const FIELDS: &[FieldDesc] =
        &[
            FieldDesc::new("counter", FieldKind::BoundedU32 { min: 0, max: 63 })
                .with_residual_bits(3),
        ];
    let mut schemas = SchemaTable::new();
    let component = schemas
        .register(ComponentSchema::new("Counter", 1, FIELDS).unwrap())
        .unwrap();
    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    let mut scoped = reelback_core::ScopedEntities::new();
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let candidates = [1, 2].map(|n| {
        let entity = entity(n, 0);
        scoped.on_enter_or_update(entity, ViewMask::PUBLIC);
        PriorityCandidate {
            entity,
            component,
            view: ViewMask::PUBLIC,
            base_relevance: 100,
            spawn_gen: 0,
        }
    });
    let mut buf = [0u8; 28];
    for (tick, value) in [(CompletedTick(1), 0), (CompletedTick(2), 63)] {
        for c in candidates {
            shadow
                .upsert(&schemas, c.entity, component, tick, &[value], false)
                .unwrap();
        }
        let result = packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &shadow,
                    schemas: &schemas,
                    peer: &peer,
                    priority: &priority,
                    candidates: &candidates,
                    scoped: Some(&scoped),
                    tick,
                    mtu: 28,
                    pack_budget_bytes: 28,
                    policy: &|_, _| reelback_core::SendPolicy {
                        packing_group: reelback_core::PackingGroupId(1),
                        min_interval_ticks: 1,
                        ..Default::default()
                    },
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            (
                result.record_count,
                result.bytes_written,
                result.oversized_count
            ),
            (2, 28, 0)
        );
        assert!(
            packer
                .prepared_telemetry()
                .iter()
                .all(|r| r.encoding == StateEncoding::Full)
        );
        packer.commit(&mut peer, &mut priority).unwrap();
        assert_eq!(peer.on_state_ack(result.batch_id, 0b11), 2);
    }
}

#[test]
fn mixed_inline_keys_keep_slot_siblings_compact_and_decode_atomically() {
    let (schemas, component) = make_schema_table();
    let mut scope = ScopedEntities::new();
    let mut shadow = ShadowTable::new();
    for n in 1..=16385 {
        scope.on_enter_or_update(entity(n, 0), ViewMask::PUBLIC);
    }
    let a = entity(1, 0);
    let b = entity(16385, 0);
    let slot = scope.slot_for(a).unwrap();
    assert!(scope.slot_for(b).is_none());
    let candidates = [a, b].map(|key| {
        shadow
            .upsert(
                &schemas,
                key,
                component,
                CompletedTick(1),
                &pack_words([0.; 3], 7, 0),
                false,
            )
            .unwrap();
        PriorityCandidate::new(key, component, ViewMask::PUBLIC, 1)
    });
    let mut buf = [0; 256];
    let mut packer = MtuStateDatagramPacker::new();
    let batch = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &PeerReplicationState::new(PeerId(1)),
                priority: &PriorityAccumulator::new(),
                candidates: &candidates,
                scoped: Some(&scope),
                tick: CompletedTick(1),
                mtu: 256,
                pack_budget_bytes: 256,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut buf,
        )
        .unwrap();
    assert_eq!(batch.record_count, 2);
    assert_eq!(buf[16] & 0x80, 0);
    let mut scratch = StateBatchDecodeScratch::with_capacity(9);
    let mut sink = TestDecodeSink::default();
    for n in [batch.bytes_written - 1, batch.bytes_written] {
        let result = decode_compact_state_batch_datagram(
            &schemas,
            &buf[..n],
            &mut BudgetTracker::new(DecodeBudget::default()),
            &mut scratch,
            |s| (s == slot).then_some((a, 1)),
            &mut sink,
        );
        if n == batch.bytes_written {
            assert_eq!(result.unwrap().1, 3);
            assert_eq!(sink.applied[1].0, b);
        } else {
            assert!(result.is_err());
            assert!(sink.applied.is_empty());
        }
    }
}

#[test]
fn fence_credit_is_local_even_with_more_than_64_atomic_groups() {
    let (schemas, component) = make_schema_table();
    let mut shadow = ShadowTable::new();
    let mut peer = PeerReplicationState::new(PeerId(1));
    let mut priority = PriorityAccumulator::new();
    let mut packer = MtuStateDatagramPacker::new();
    let mut bytes = [0; 256];
    let ordinary = entity(1, 0);
    let mut candidates = vec![PriorityCandidate::new(
        ordinary,
        component,
        ViewMask::PUBLIC,
        500,
    )];
    shadow
        .upsert(
            &schemas,
            ordinary,
            component,
            CompletedTick(1),
            &pack_words([0.0; 3], 100, 10),
            false,
        )
        .unwrap();
    let first = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &candidates,
                scoped: None,
                tick: CompletedTick(1),
                mtu: 256,
                pack_budget_bytes: 0,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut bytes,
        )
        .unwrap();
    assert_eq!(first.record_count, 1);
    packer.commit(&mut peer, &mut priority).unwrap();
    assert_eq!(peer.on_state_ack(first.batch_id, 1), 1);
    for id in 1..=131 {
        let key = entity(id, 0);
        shadow
            .upsert(
                &schemas,
                key,
                component,
                CompletedTick(2),
                &pack_words([1.0; 3], 99, 10),
                false,
            )
            .unwrap();
        if id > 1 {
            candidates.push(PriorityCandidate::new(key, component, ViewMask::PUBLIC, 1));
        }
    }
    // Every pair needs more than 64 bytes. The unrelated, high-priority delta fits on its own.
    let policy = |key: EntityKey, _| crate::SendPolicy {
        packing_group: crate::PackingGroupId((key.network_id.get() / 2) as u32),
        ..Default::default()
    };
    let second = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &candidates,
                scoped: None,
                tick: CompletedTick(2),
                mtu: 64,
                pack_budget_bytes: 0,
                policy: &policy,
            },
            &mut bytes,
        )
        .unwrap();
    assert_eq!(second.record_count, 0);
    assert_eq!(second.deferred_count, 131);
    packer.commit(&mut peer, &mut priority).unwrap();
    assert_eq!(priority.inspect(ordinary, component), Some((500, 1)));
    // A normal sibling of a fence may borrow together with it. Rejection preserves the debt.
    let group = packer
        .prepare(
            reelback_core::PackRequest {
                shadow: &shadow,
                schemas: &schemas,
                peer: &peer,
                priority: &priority,
                candidates: &candidates[..2],
                scoped: None,
                tick: CompletedTick(3),
                mtu: 256,
                pack_budget_bytes: 0,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(1),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut bytes,
        )
        .unwrap();
    assert_eq!(group.record_count, 2);
    packer.discard();
    assert_eq!(priority.inspect(ordinary, component), Some((500, 1)));
}
