use super::*;
use reelback_core::{
    ReplayCheckpointAnchor, ReplaySegment, ReplaySegmentBuilder, ReplaySegmentHeader, ScopeId,
};

#[test]
fn replay_steps_replace_stage_history_after_success_only() {
    let (server, _client, id) = link();
    let mut world = World::default();
    let mut arena = room(server, 0, &mut world);
    arena.bind_peer_player(id, 1).unwrap();
    assert_eq!(arena.verify_environment_parity(&world, [0; 32]), Ok(()));
    assert_eq!(
        arena
            .verify_environment_parity(&world, [1; 32])
            .unwrap_err()
            .actual,
        [0; 32]
    );
    for _ in 0..2 {
        arena
            .advance_local_frame(&mut world, 1, Timestamp::ZERO)
            .unwrap();
    }
    assert_eq!(
        arena.stage_digests_at(CompletedTick(0)).unwrap()[0].digest,
        [2; 32]
    );
    arena.receive_remote_input(1, BeforeFrame(0), 2).unwrap();
    arena
        .advance_local_frame(&mut world, 1, Timestamp::ZERO)
        .unwrap();
    assert_eq!(arena.session().total_replay_steps(), 2);
    for (tick, d) in [(0, 1), (1, 2), (2, 2)] {
        assert_eq!(
            arena.stage_digests_at(CompletedTick(tick)).unwrap()[0].digest,
            [d; 32]
        );
    }
}

fn segment(
    index: u32,
    prev: [u8; 32],
    rows: &[SettledFrame<u32>],
    anchor: Option<ReplayCheckpointAnchor>,
) -> ReplaySegment {
    let mut builder = ReplaySegmentBuilder::new(
        ReplaySegmentHeader {
            segment_index: index,
            start_tick: rows[0].tick,
            frame_count: rows.len() as u32,
            prev_segment_digest: prev,
            anchor_digest: anchor.as_ref().map(|a| a.state_digest),
        },
        anchor,
    );
    for row in rows {
        builder
            .push_frame(
                row.tick,
                row.inputs
                    .iter()
                    .flat_map(|i| i.to_le_bytes())
                    .collect::<Vec<_>>(),
                row.state_digest,
            )
            .unwrap();
    }
    let s = builder.finish().unwrap();
    let bytes = s.encode().unwrap();
    assert_eq!(&bytes[..8], b"RBRSEG01");
    assert_eq!(ReplaySegment::decode(&bytes).unwrap(), s);
    s
}
fn decode(bytes: &[u8]) -> Result<Vec<u32>, DecodeError> {
    bytes
        .chunks(4)
        .map(|c| {
            Ok(u32::from_le_bytes(
                c.try_into().map_err(|_| DecodeError::UnexpectedEof)?,
            ))
        })
        .collect()
}
fn playback(delay: u32) -> SpectatorSession<World, u32, SimulationPass> {
    SpectatorSession::new(
        SpectatorConfig {
            playback_delay_ticks: delay,
            max_buffered_frames: 5,
            max_catchup_steps_per_tick: 2,
        },
        BeforeFrame(0),
    )
}
#[test]
fn settled_frames_stream_chain_and_hot_join_without_gating_players() {
    let mut world = World::default();
    let mut session = DeterministicSession::new(arena_config(0), 0).unwrap();
    session.initialize(&mut world, 42).unwrap();
    session.set_settled_frame_capacity(5).unwrap();
    let mut payload = Vec::new();
    let mut anchor = None;
    for i in 0..6 {
        session.submit_local_input(1).unwrap();
        session
            .receive_remote_input(1, BeforeFrame(i), i as u32)
            .unwrap();
        session
            .execute_advance(
                &mut world,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
        if i == 0 {
            world.encode_checkpoint(&mut payload).unwrap();
            anchor = Some(ReplayCheckpointAnchor {
                tick: CompletedTick(0),
                state_digest: world.state_digest().unwrap(),
                payload: payload.clone(),
            });
        }
    }
    assert_eq!(session.frontier().committed(), Some(CompletedTick(5)));
    let rows = session.drain_settled_frames().collect::<Vec<_>>();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0].inputs, [1, 1]);
    assert_eq!(rows[4].state_digest, Some(world.state_digest().unwrap()));
    let first = segment(0, [0; 32], &rows[..2], anchor);
    let second = segment(1, first.segment_digest(), &rows[2..], None);
    let wrong = segment(1, [0; 32], &rows[2..], None);
    assert!(second.verify_follows(&first));
    assert!(!wrong.verify_follows(&first));
    assert!(!first.verify_follows(&second));
    let bytes = first.encode().unwrap();
    for i in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[i] ^= 1;
        assert!(ReplaySegment::decode(&damaged).is_err());
        assert!(ReplaySegment::decode(&bytes[..i]).is_err());
    }
    let mut spectator = playback(1);
    let mut mirror = World::default();
    let mut sink = NoopTelemetrySink;
    assert_eq!(
        spectator.push_replay_segment(&first, decode),
        Err(SpectatorError::Gap)
    );
    let checkpoint = first.anchor().unwrap();
    let mut bad = checkpoint.clone();
    bad.state_digest = [0; 32];
    assert!(
        spectator
            .attach_checkpoint(&mut mirror, &bad, &mut sink)
            .is_err()
    );
    assert_eq!((mirror.frame, mirror.sum), (0, 0));
    spectator
        .attach_checkpoint(&mut mirror, checkpoint, &mut sink)
        .unwrap();
    let mut n = 0;
    assert!(
        spectator
            .push_replay_segment(&first, |bytes| {
                n += 1;
                if n == 2 {
                    Err(DecodeError::ReservedCode)
                } else {
                    decode(bytes)
                }
            })
            .is_err()
    );
    assert_eq!(spectator.buffered_frames(), 0);
    spectator.push_replay_segment(&first, decode).unwrap();
    assert_eq!(
        spectator.push_replay_segment(&wrong, decode),
        Err(SpectatorError::BrokenChain)
    );
    spectator.push_replay_segment(&second, decode).unwrap();
    assert_eq!(
        spectator.push_settled_frame(rows[4].clone()),
        Err(SpectatorError::Duplicate)
    );
    let extra = SettledFrame {
        tick: CompletedTick(6),
        inputs: vec![0, 0],
        state_digest: None,
        authoritative_correction: false,
    };
    assert_eq!(
        spectator.push_settled_frame(extra.clone()),
        Err(SpectatorError::BufferFull)
    );
    for steps in [2, 2, 0] {
        let out = spectator.advance(&mut mirror, &mut sink).unwrap();
        assert_eq!(out.steps, steps);
        assert_eq!(out.fault, None);
    }
    assert_eq!(mirror.frame, 5);
    spectator.push_settled_frame(extra).unwrap();
    assert_eq!(spectator.advance(&mut mirror, &mut sink).unwrap().steps, 1);
    assert_eq!(mirror.sum, world.sum);
    let mut broken = rows[0].clone();
    broken.state_digest = Some([0; 32]);
    spectator
        .attach_checkpoint(&mut mirror, checkpoint, &mut sink)
        .unwrap();
    spectator.push_settled_frame(broken).unwrap();
    spectator.push_settled_frame(rows[1].clone()).unwrap();
    let out = spectator.advance(&mut mirror, &mut sink).unwrap();
    assert_eq!(
        out.fault,
        Some(SpectatorError::DigestMismatch(CompletedTick(1)))
    );
    assert_eq!(mirror.frame, 1);
    assert_eq!(spectator.buffered_frames(), 2);
}
#[test]
fn authoritative_cut_captures_ratified_predictions_and_corrected_digests() {
    let mut world = World::default();
    let mut session = AuthoritativeSession::new(arena_config(0), 0).unwrap();
    session.initialize(&mut world, 42).unwrap();
    session.set_settled_frame_capacity(2).unwrap();
    session.receive_remote_input(1, BeforeFrame(0), 7).unwrap();
    for i in 0..3 {
        session.submit_local_input(i).unwrap();
        session
            .execute_advance(
                &mut world,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
    }
    assert_eq!(session.drain_settled_frames().count(), 0);
    let tick = CompletedTick(2);
    assert!(session.record_authoritative_cut(ScopeId::DEFAULT, tick));
    assert!(session.confirm_authoritative_reconciled(
        ScopeId::DEFAULT,
        tick,
        AuthoritativeDigest::Corrected([9; 32]),
        &mut NoopTelemetrySink,
    ));
    let rows = session.drain_settled_frames().collect::<Vec<_>>();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].inputs, [1, 7]);
    assert!(!rows[0].authoritative_correction);
    assert_eq!(rows[1].inputs, [2, 7]);
    assert_eq!(rows[1].state_digest, Some([9; 32]));
    assert!(rows[1].authoritative_correction);
}
#[test]
fn settled_stream_replays_before_emitting_and_supports_disabled_capture() {
    let mut world = World::default();
    let mut cfg = arena_config(0);
    cfg.digest_interval = None;
    let mut session = DeterministicSession::new(cfg, 0).unwrap();
    session.initialize(&mut world, 42).unwrap();
    for i in 0..2 {
        session.submit_local_input(i).unwrap();
        session
            .execute_advance(
                &mut world,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
    }
    for i in 0..2 {
        session.receive_remote_input(1, BeforeFrame(i), 9).unwrap();
    }
    assert_eq!(session.drain_settled_frames().count(), 0);
    session
        .execute_reconcile(
            &mut world,
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        )
        .unwrap();
    session.set_settled_frame_capacity(1).unwrap();
    assert_eq!(
        session.drain_settled_frames().collect::<Vec<_>>(),
        [SettledFrame {
            tick: CompletedTick(1),
            inputs: vec![1, 9],
            state_digest: None,
            authoritative_correction: false,
        }]
    );
    session.set_settled_frame_capacity(0).unwrap();
    session.submit_local_input(5).unwrap();
    session.receive_remote_input(1, BeforeFrame(2), 1).unwrap();
    session
        .execute_advance(
            &mut world,
            &RepeatLastInputPredictor,
            &mut NoopTelemetrySink,
        )
        .unwrap();
    assert_eq!(session.drain_settled_frames().count(), 0);
}

#[test]
fn arena_consumers_can_pause_and_resume_the_settled_stream() {
    let (server, _client, id) = link();
    let mut world = World::default();
    let mut arena = room(server, 0, &mut world);
    arena.bind_peer_player(id, 1).unwrap();
    arena.set_settled_frame_capacity(2).unwrap();
    for i in 0..3 {
        arena.receive_remote_input(1, BeforeFrame(i), 4).unwrap();
        arena
            .advance_local_frame(&mut world, i as u32, Timestamp(i))
            .unwrap();
    }
    assert_eq!(arena.drain_settled_frames().next().unwrap().inputs, [1, 4]);
    assert_eq!(arena.drain_settled_frames().next().unwrap().inputs, [2, 4]);
    assert_eq!(arena.drain_settled_frames().count(), 0);
}

#[test]
fn spectator_rescues_failed_steps_and_pauses_if_restore_fails() {
    let mut spectator = playback(0);
    let mut world = World {
        fail: true,
        ..Default::default()
    };
    let row = |tick| SettledFrame {
        tick: CompletedTick(tick),
        inputs: vec![3, 4],
        state_digest: None,
        authoritative_correction: false,
    };
    spectator.push_settled_frame(row(0)).unwrap();
    assert_eq!(
        spectator.advance(&mut world, &mut NoopTelemetrySink),
        Err("step")
    );
    assert_eq!(
        (world.frame, world.sum, spectator.buffered_frames()),
        (0, 0, 1)
    );
    world.fail = false;
    assert_eq!(
        spectator
            .advance(&mut world, &mut NoopTelemetrySink)
            .unwrap()
            .steps,
        1
    );
    assert_eq!((world.frame, world.sum), (1, 7));
    spectator.push_settled_frame(row(1)).unwrap();
    world.fail = true;
    world.fail_restore = true;
    assert_eq!(
        spectator.advance(&mut world, &mut NoopTelemetrySink),
        Err("step")
    );
    assert_eq!(
        spectator
            .advance(&mut world, &mut NoopTelemetrySink)
            .unwrap()
            .fault,
        Some(SpectatorError::Poisoned)
    );
    let mut end = SpectatorSession::<World, u32, SimulationPass>::new(
        Default::default(),
        BeforeFrame(u64::MAX),
    );
    assert_eq!(
        end.push_settled_frame(row(u64::MAX)),
        Err(SpectatorError::FrameOverflow)
    );
}

#[test]
fn segment_checks_structure_even_when_checksum_matches() {
    let header = ReplaySegmentHeader {
        segment_index: 0,
        start_tick: CompletedTick(5),
        frame_count: 0,
        prev_segment_digest: [0; 32],
        anchor_digest: None,
    };
    let mut builder = ReplaySegmentBuilder::new(header, None);
    assert!(builder.push_frame(CompletedTick(6), [], None).is_err());
    builder.push_frame(CompletedTick(5), [1], None).unwrap();
    let segment = builder.finish().unwrap();
    assert_eq!(segment.header().frame_count, 1);
    let bytes = segment.encode().unwrap();
    let body = &bytes[..bytes.len() - 32];
    let check = |mut malformed: Vec<u8>| {
        let digest = blake3::Hasher::new()
            .update(b"reelback.replay.segment.v1")
            .update(&malformed)
            .finalize();
        malformed.extend_from_slice(digest.as_bytes());
        assert!(ReplaySegment::decode(&malformed).is_err());
    };
    for (start, field) in [
        (12, &u64::MAX.to_le_bytes()[..]),
        (20, &u32::MAX.to_le_bytes()),
        (56, &[2]),
        (57, &[2]),
        (58, &u32::MAX.to_le_bytes()),
    ] {
        let mut malformed = body.to_vec();
        malformed[start..start + field.len()].copy_from_slice(field);
        check(malformed);
    }
    let mut trailing = body.to_vec();
    trailing.push(0);
    check(trailing);
}

#[test]
fn track_h2_settled_capacity_guard_and_spectator_hardening() {
    use reelback_core::SessionConfigError;

    // 1. Excessive settled capacity fails cleanly instead of panicking or OOM-aborting.
    let mut world = World::default();
    let mut session = DeterministicSession::new(arena_config(0), 0).unwrap();
    session.initialize(&mut world, 7).unwrap();
    assert_eq!(
        session.set_settled_frame_capacity(usize::MAX),
        Err(SessionConfigError::CapacityLimitExceeded)
    );

    // 2. SpectatorConfig validation rejects zero buffer or zero catchup steps.
    assert_eq!(
        SpectatorSession::<World, u32, SimulationPass>::try_new(
            SpectatorConfig {
                playback_delay_ticks: 0,
                max_buffered_frames: 0,
                max_catchup_steps_per_tick: 1,
            },
            BeforeFrame::ZERO,
        )
        .err(),
        Some(SpectatorError::InvalidConfig)
    );
    assert_eq!(
        SpectatorSession::<World, u32, SimulationPass>::try_new(
            SpectatorConfig {
                playback_delay_ticks: 0,
                max_buffered_frames: 4,
                max_catchup_steps_per_tick: 0,
            },
            BeforeFrame::ZERO,
        )
        .err(),
        Some(SpectatorError::InvalidConfig)
    );

    // 3. Mode B authoritative_correction frame requires checkpoint instead of input-only replay.
    let mut spectator = playback(2);
    assert_eq!(spectator.next_frame(), BeforeFrame::ZERO);
    assert_eq!(
        spectator.push_settled_frame(SettledFrame {
            tick: CompletedTick(0),
            inputs: vec![1, 2],
            state_digest: Some([3; 32]),
            authoritative_correction: true,
        }),
        Err(SpectatorError::RequiresCheckpoint(CompletedTick(0)))
    );

    // 4. End-of-match advance_draining flushes frames held back by playback_delay_ticks.
    let mut mirror = World::default();
    let mut sink = NoopTelemetrySink;
    spectator
        .push_settled_frame(SettledFrame {
            tick: CompletedTick(0),
            inputs: vec![5, 6],
            state_digest: None,
            authoritative_correction: false,
        })
        .unwrap();
    assert_eq!(spectator.advance(&mut mirror, &mut sink).unwrap().steps, 0);
    assert_eq!(
        spectator
            .advance_draining(&mut mirror, &mut sink)
            .unwrap()
            .steps,
        1
    );
    assert_eq!((mirror.frame, mirror.sum), (1, 11));
    assert_eq!(spectator.next_frame(), BeforeFrame(1));

    // 5. Poisoned spectator recovers cleanly via attach_checkpoint without needing pre-rescue.
    let mut poisoned = playback(0);
    let mut bad_world = World {
        fail: true,
        fail_restore: true,
        ..Default::default()
    };
    poisoned
        .push_settled_frame(SettledFrame {
            tick: CompletedTick(0),
            inputs: vec![1, 1],
            state_digest: None,
            authoritative_correction: false,
        })
        .unwrap();
    assert_eq!(poisoned.advance(&mut bad_world, &mut sink), Err("step"));
    assert_eq!(poisoned.fault(), Some(&SpectatorError::Poisoned));
    bad_world.fail = false;
    bad_world.fail_restore = false;
    let mut cp_bytes = Vec::new();
    mirror.encode_checkpoint(&mut cp_bytes).unwrap();
    let anchor = ReplayCheckpointAnchor {
        tick: CompletedTick(0),
        state_digest: mirror.state_digest().unwrap(),
        payload: cp_bytes,
    };
    poisoned
        .attach_checkpoint(&mut bad_world, &anchor, &mut sink)
        .unwrap();
    assert_eq!(poisoned.fault(), None);
    assert_eq!(poisoned.next_frame(), BeforeFrame(1));
    assert_eq!(bad_world.sum, mirror.sum);

    // 6. Segment anchor digest mismatch against prior settled frame digest is rejected.
    let mut chain_spec = playback(0);
    let mut w = World::default();
    let mut payload = Vec::new();
    let mut d0 = [0u8; 32];
    let mut effects = reelback_core::ConfirmedEffectQueue::new();
    for i in 0..2u64 {
        w.step(
            BeforeFrame(i),
            &[1, 1],
            &mut reelback_core::StepContext::new(
                BeforeFrame(i),
                SimulationPass::Live,
                &mut effects,
            ),
        )
        .ok();
        if i == 0 {
            d0 = w.state_digest().unwrap();
            w.encode_checkpoint(&mut payload).unwrap();
        }
    }
    let _ = payload;
    let frame0 = SettledFrame {
        tick: CompletedTick(0),
        inputs: vec![1, 1],
        state_digest: Some(d0),
        authoritative_correction: false,
    };
    let frame1 = SettledFrame {
        tick: CompletedTick(1),
        inputs: vec![1, 1],
        state_digest: Some(w.state_digest().unwrap()),
        authoritative_correction: false,
    };
    let seg0 = segment(0, [0; 32], &[frame0], None);
    let bad_anchor = ReplayCheckpointAnchor {
        tick: CompletedTick(0),
        state_digest: [0xEE; 32],
        payload: vec![1, 2, 3],
    };
    let seg1 = segment(1, seg0.segment_digest(), &[frame1], Some(bad_anchor));
    chain_spec.push_replay_segment(&seg0, decode).unwrap();
    assert_eq!(
        chain_spec.push_replay_segment(&seg1, decode),
        Err(SpectatorError::AnchorDigestMismatch)
    );
}
