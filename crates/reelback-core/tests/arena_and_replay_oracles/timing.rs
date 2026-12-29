use super::*;
use std::collections::VecDeque;

fn session(
    world: &mut World,
    players: usize,
    local: usize,
    delay: u8,
) -> DeterministicSession<World, u32, SimulationPass> {
    let mut cfg = RollbackConfig::new(players, local, 10, 6);
    cfg.initial_input_delay = delay;
    let mut session = DeterministicSession::new(cfg, 0).unwrap();
    session.initialize(world, 42).unwrap();
    session
}

#[test]
fn disconnect_reconnect_then_retire_replays_and_commits_beyond_prediction() {
    let mut survivors = [0, 1].map(|local| {
        let mut world = World::default();
        let server =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let mut departing = server.connect_local_client(vec![]);
        let id = departing.session_id();
        let mut arena = ArenaRoom::new(
            server,
            session(&mut world, 3, local, 0),
            RepeatLastInputPredictor,
            4,
        );
        let mut events = vec![];
        let mut pump = |arena: &mut ArenaRoom<InMemoryServerDriver, World, u32, SimulationPass>| {
            events.clear();
            let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
            events.iter().any(|e| {
                matches!(
                    e,
                    ArenaRoomEvent::PeerDisconnected {
                        player_slot: Some(PlayerSlot(2)),
                        peer_id: Some(PeerId(1)),
                        ..
                    }
                )
            })
        };
        pump(&mut arena);
        arena.bind_peer_player(id, 2).unwrap();
        for f in 0..4 {
            arena
                .receive_remote_input(1 - local, BeforeFrame(f), 2 - local as u32)
                .unwrap();
            deliver_client_input(&mut departing, 2, arena.timeline_epoch(), f, 7);
            pump(&mut arena);
            arena
                .advance_local_frame(&mut world, 1 + local as u32, Timestamp::ZERO)
                .unwrap();
        }
        departing.disconnect(DisconnectReason::LocalClose(1));
        assert!(pump(&mut arena));
        assert_eq!(
            arena.session().player_disposition(2),
            Some(&PlayerDisposition::Reconnecting)
        );
        let mut reconnect = arena.driver_mut().connect_local_client(vec![]);
        pump(&mut arena);
        arena.bind_peer_player(reconnect.session_id(), 2).unwrap();
        assert_eq!(
            arena.session().player_disposition(2),
            Some(&PlayerDisposition::Active)
        );
        deliver_client_input(&mut reconnect, 2, arena.timeline_epoch(), 4, 9);
        pump(&mut arena);
        for f in 4..8 {
            arena
                .receive_remote_input(1 - local, BeforeFrame(f), 2 - local as u32)
                .unwrap();
            arena
                .advance_local_frame(&mut world, 1 + local as u32, Timestamp::ZERO)
                .unwrap();
        }
        assert_eq!(
            arena.session().frontier().committed(),
            Some(CompletedTick(4))
        );
        reconnect.disconnect(DisconnectReason::LocalClose(1));
        pump(&mut arena);
        assert_eq!(
            arena.retire_player(
                PlayerSlot(2),
                BeforeFrame(4),
                ReplacementInput::DefaultInput
            ),
            Err(PlayerDispositionError::Committed)
        );
        assert_eq!(
            arena.retire_player(
                PlayerSlot(2),
                BeforeFrame(5),
                ReplacementInput::DefaultInput
            ),
            Ok(RetireOutcome::Retired)
        );
        assert_eq!(
            arena.retire_player(
                PlayerSlot(2),
                BeforeFrame(5),
                ReplacementInput::DefaultInput
            ),
            Ok(RetireOutcome::AlreadyRetired)
        );
        assert_eq!(
            arena.retire_player(PlayerSlot(2), BeforeFrame(6), ReplacementInput::Fixed(7)),
            Err(PlayerDispositionError::AlreadyRetired)
        );
        assert_eq!(
            arena.receive_remote_input(2, BeforeFrame(5), 99),
            Ok(InsertInputOutcome::IgnoredRetired)
        );
        assert!(matches!(
            arena.reconcile_pending(&mut world).unwrap(),
            ReconcileOutcome::Replayed {
                restore_frame: BeforeFrame(5),
                replayed_steps: 3,
                ..
            }
        ));
        assert_eq!(world.sum, 4 * 10 + 12 + 3 * 3);
        (arena, world)
    });
    for f in 8..88 {
        for (local, (arena, world)) in survivors.iter_mut().enumerate() {
            arena
                .receive_remote_input(1 - local, BeforeFrame(f), 2 - local as u32)
                .unwrap();
            let outcome = arena
                .advance_local_frame(world, local as u32 + 1, Timestamp::ZERO)
                .unwrap();
            assert!(
                matches!(outcome,AdvanceOutcome::Advanced{committed:Some(t),..} if t==CompletedTick(f))
            );
        }
        let [(a, left), (b, right)] = &survivors;
        assert_eq!(
            a.session().settled_log().latest(),
            b.session().settled_log().latest()
        );
        assert_eq!(left.state_digest(), right.state_digest());
    }
}

#[test]
fn retirement_cannot_cover_a_gap_and_replaces_even_preconfirmed_inputs() {
    for replacement in [ReplacementInput::RepeatLast, ReplacementInput::Fixed(13)] {
        let mut world = World::default();
        let mut s = session(&mut world, 2, 0, 0);
        for player in [0, 2] {
            assert!(
                s.retire_player(player, BeforeFrame(0), replacement.clone())
                    .is_err()
            );
        }
        s.receive_remote_input(1, BeforeFrame(1), 77).unwrap();
        s.retire_player(1, BeforeFrame(1), replacement.clone())
            .unwrap();
        for _ in 0..4 {
            s.submit_local_input(1).unwrap();
            s.execute_advance(
                &mut world,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
            assert_eq!(s.frontier().committed(), None);
        }
        s.receive_remote_input(1, BeforeFrame(0), 5).unwrap();
        for _ in 0..20 {
            s.submit_local_input(1).unwrap();
            s.execute_advance(
                &mut world,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
        }
        assert_eq!(s.frontier().committed(), Some(CompletedTick(23)));
        assert_eq!(
            world.sum,
            24 + 5
                + 23 * if replacement == ReplacementInput::RepeatLast {
                    5
                } else {
                    13
                }
        );
    }
}

#[test]
fn backpressure_cannot_block_reconciliation_or_the_split_step() {
    for split in [false, true] {
        let server = InMemoryServerDriver::new(
            InMemoryConfig {
                max_pending_messages: 1,
                ..Default::default()
            },
            SequentialAuthHook::default(),
        );
        let mut p1 = server.connect_local_client(vec![]);
        let p2 = server.connect_local_client(vec![]);
        let id = p1.session_id();
        let mut world = World::default();
        let mut arena = ArenaRoom::new(
            server,
            session(&mut world, 3, 0, 0),
            RepeatLastInputPredictor,
            4,
        );
        let now = Timestamp::ZERO;
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        arena.bind_peer_player(id, 1).unwrap();
        arena.bind_peer_player(p2.session_id(), 2).unwrap();
        arena.advance_local_frame(&mut world, 1, now).unwrap();
        let _ = p1.poll_client(now, &mut vec![], PollBudget::default());
        deliver_client_input(&mut p1, 1, arena.timeline_epoch(), 0, 8);
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        let _ = p1.poll_client(now, &mut vec![], PollBudget::default());
        assert_eq!(
            arena.session().pending_rollback_frame(),
            Some(BeforeFrame(0))
        );
        if split {
            assert!(matches!(
                arena.reconcile_pending(&mut world).unwrap(),
                ReconcileOutcome::Replayed { .. }
            ));
            assert_eq!(arena.submit_local_input(2), Ok(BeforeFrame(1)));
            assert_eq!(
                arena.flush_outbound(now),
                Err(ArenaRoomError::Send(SendError::WouldBlock))
            );
        } else {
            assert_eq!(
                arena.advance_local_frame(&mut world, 2, now),
                Err(ArenaRoomError::Send(SendError::WouldBlock))
            );
        }
        assert_eq!((world.frame, world.sum), (1, 9));
        assert_eq!(arena.session().pending_rollback_frame(), None);
        assert!(matches!(
            arena.try_advance(&mut world),
            Ok(AdvanceOutcome::Advanced { .. })
        ));
        assert_eq!(world.sum, 19);
    }
}

#[test]
fn player_zero_reports_authenticated_identity_and_mtu_events_update_preflight() {
    let server = InMemoryServerDriver::new(InMemoryConfig::default(), |_: &[u8]| Ok(PeerId(91)));
    let mut client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let mut world = World::default();
    let mut arena = room(server, 1, &mut world);
    let now = Timestamp::ZERO;
    let mut events = vec![];
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert!(matches!(
        events.first(),
        Some(ArenaRoomEvent::PeerConnected {
            peer_id: Some(PeerId(91)),
            ..
        })
    ));
    arena.bind_peer_player(id, 0).unwrap();
    for mtu in [45, 128] {
        assert!(arena.driver_mut().set_payload_limits(
            id,
            PayloadLimits {
                max_unreliable_payload: mtu,
                ..Default::default()
            }
        ));
        let _ = arena.poll(now, PollBudget::default(), &mut events);
        assert_eq!(arena.peer_limits(id).unwrap().max_unreliable_payload, mtu);
        if mtu == 45 {
            assert!(matches!(
                arena.advance_local_frame(&mut world, 1, now),
                Err(ArenaRoomError::Send(SendError::TooLarge {
                    maximum: 45,
                    ..
                }))
            ));
        }
    }
    arena.receive_remote_input(0, BeforeFrame(0), 1).unwrap();
    arena.advance_local_frame(&mut world, 2, now).unwrap();
    let mut digest = vec![WIRE_TAG_ARENA_DIGEST, 0];
    digest.extend(0u64.to_le_bytes());
    digest.extend(arena.session().basis().token.to_le_bytes());
    digest.extend([0; 32]);
    client
        .try_send(OutboundMessage::fast_input(digest, None), now)
        .unwrap();
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert!(
        events
            .iter()
            .any(|e| matches!(e,ArenaRoomEvent::DesyncDetected(r) if r.peer==PeerId(91)))
    );
}

// Keep actual bundle, digest, ACK and clock codecs in the loop. Only delay delivery.
struct Delayed<D> {
    driver: D,
    latency: u64,
    queue: VecDeque<InboundMessage>,
}
impl<D: TransportDriver> TransportDriver for Delayed<D> {
    fn poll(
        &mut self,
        now: Timestamp,
        out: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let mut incoming = vec![];
        let outcome = self.driver.poll(now, &mut incoming, budget);
        for event in incoming {
            if let TransportEvent::Message(mut m) = event {
                m.received_at = m.received_at.saturating_add_micros(self.latency);
                self.queue.push_back(m);
            } else {
                out.push(event);
            }
        }
        while self.queue.front().is_some_and(|m| m.received_at <= now) {
            out.push(TransportEvent::Message(self.queue.pop_front().unwrap()));
        }
        outcome
    }
    fn try_send(
        &mut self,
        id: SessionId,
        msg: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.driver.try_send(id, msg, now)
    }
    fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> {
        self.driver.capabilities(id)
    }
    fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> {
        self.driver.payload_limits(id)
    }
    fn telemetry(&self, id: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.driver.telemetry(id, now)
    }
    fn flush(&mut self, now: Timestamp) {
        self.driver.flush(now);
    }
    fn disconnect(&mut self, id: SessionId, r: DisconnectReason) {
        self.driver.disconnect(id, r);
    }
}
fn timed<D: TransportDriver>(
    driver: D,
    id: SessionId,
    local: usize,
    delay: u8,
    latency: u64,
) -> (ArenaRoom<Delayed<D>, World, u32, SimulationPass>, World) {
    let mut world = World::default();
    let cfg = ArenaRoomConfig {
        clock_sync_interval_us: 50_000,
        ..Default::default()
    };
    let mut arena = ArenaRoom::new(
        Delayed {
            driver,
            latency,
            queue: VecDeque::new(),
        },
        session(&mut world, 2, local, delay),
        RepeatLastInputPredictor,
        cfg,
    );
    arena.bind_peer_player(id, 1 - local).unwrap();
    (arena, world)
}
#[test]
fn drift_and_asymmetric_latency_converge_independently_of_input_labels() {
    fn run(
        delays: [u8; 2],
        latencies: [u64; 2],
        rates: [u64; 2],
        paced: bool,
    ) -> (Vec<(i32, u16)>, u64) {
        let (server, client, id) = link();
        let (mut a, mut left) = timed(server, id, 0, delays[0], latencies[0]);
        let (mut b, mut right) = timed(client, id, 1, delays[1], latencies[1]);
        let mut accum = [0u64; 2];
        let mut trace = vec![];
        let mut peak = 0;
        let mut peak_prediction = 0;
        let mut last = [1000u16; 2];
        for ms in (0..60_000).step_by(5) {
            let now = Timestamp::from_millis(ms);
            let _ = a.poll(now, PollBudget::default(), &mut vec![]);
            let _ = b.poll(now, PollBudget::default(), &mut vec![]);
            let advice = [a.pacing(), b.pacing()];
            assert_eq!(a.update_pacing(now), advice[0]);
            for i in 0..2 {
                assert!(last[i].abs_diff(advice[i].speed_permille) <= 2);
                last[i] = advice[i].speed_permille;
                if paced {
                    assert!(!advice[i].diverged && advice[i].wait_ticks == 0);
                }
                // Rates are in tenths of a Hz. Integrate the recommended speed in fixed point.
                accum[i] += rates[i] * if paced { u64::from(last[i]) } else { 1000 } * 5;
                if accum[i] >= 10_000_000 {
                    accum[i] -= 10_000_000;
                    let outcome = if i == 0 {
                        let v = left.frame as u32 + 1;
                        a.advance_local_frame(&mut left, v, now)
                    } else {
                        let v = right.frame as u32 + 1;
                        b.advance_local_frame(&mut right, v, now)
                    };
                    assert!(
                        matches!(outcome, Ok(AdvanceOutcome::Advanced { .. })),
                        "{outcome:?}"
                    );
                }
            }
            // Stage this instant's packets on both links before advancing virtual time.
            let _ = a.poll(now, PollBudget::default(), &mut vec![]);
            let _ = b.poll(now, PollBudget::default(), &mut vec![]);
            if ms >= 20_000 {
                peak = peak.max(left.frame.abs_diff(right.frame));
            }
            for s in [a.session(), b.session()] {
                peak_prediction = peak_prediction.max(
                    s.current_frame().get() - s.frontier().committed().map_or(0, |c| c.get() + 1),
                );
            }
            if ms % 50 == 0 {
                trace.push((advice[0].lead_milli_ticks, last[0]));
            }
        }
        assert!(peak_prediction < 10);
        let imbalance = a
            .session()
            .total_replay_steps()
            .abs_diff(b.session().total_replay_steps());
        let srtt = a.peer_time_sync(id).unwrap().rtt().srtt_us().unwrap();
        assert_eq!(srtt, latencies.iter().sum::<u64>());
        eprintln!(
            "delay={delays:?} latency={latencies:?} peak={peak} prediction={peak_prediction} replay={:?} imbalance={imbalance}",
            [
                a.session().total_replay_steps(),
                b.session().total_replay_steps()
            ]
        );
        if paced {
            assert!(peak <= 3);
        } else {
            assert!(peak >= 5);
        }
        assert_eq!(
            a.update_pacing(Timestamp::from_millis(62_000)),
            ArenaPacing::default()
        );
        (trace, imbalance)
    }
    let (symmetric, _) = run([1, 1], [40_000, 40_000], [600, 600], true);
    let (delayed, _) = run([1, 3], [40_000, 40_000], [600, 600], true);
    assert_eq!(symmetric, delayed);
    let (trace, imbalance) = run([1, 3], [70_000, 10_000], [600, 599], true);
    assert!(
        trace
            .iter()
            .any(|&(lead, speed)| lead > 250 && speed < 1000)
    );
    let (_, unpaced) = run([1, 3], [70_000, 10_000], [600, 599], false);
    assert!(imbalance < unpaced);
}

#[test]
fn repeat_last_survives_one_sided_checkpoint_and_membership_transfer() {
    let mut peers = [0, 1].map(|local| {
        let mut w = World::default();
        let mut s = session(&mut w, 3, local, 0);
        for f in 0..10 {
            s.submit_local_input(1).unwrap();
            s.receive_remote_input(1 - local, BeforeFrame(f), 1)
                .unwrap();
            s.receive_remote_input(2, BeforeFrame(f), 7).unwrap();
            s.execute_advance(&mut w, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
                .unwrap();
        }
        assert_eq!(s.drain_confirmed_effects().count(), 10);
        (s, w)
    });
    let [(a, wa), (b, wb)] = &mut peers;
    let mut bytes = vec![];
    let (f, anchor) = b
        .export_portable_checkpoint(wb, &mut bytes, &mut NoopTelemetrySink)
        .unwrap();
    assert_eq!(f, BeforeFrame(10));
    a.apply_portable_checkpoint(
        wa,
        &bytes,
        Some(anchor),
        CheckpointDelayPolicy::NoLocalSeed,
        &mut NoopTelemetrySink,
    )
    .unwrap();
    for s in [&mut *a, &mut *b] {
        s.retire_player(2, f, ReplacementInput::RepeatLast).unwrap();
    }
    let membership = b.export_membership();
    assert_eq!(a.export_membership(), membership);
    assert_eq!(membership.slots[2].repeat_value, Some(7));
    let mut wc = World::default();
    let mut c = session(&mut wc, 3, 0, 0);
    c.retire_player(2, f, ReplacementInput::RepeatLast).unwrap();
    let abort = c
        .apply_portable_checkpoint(
            &mut wc,
            &bytes,
            Some(anchor),
            CheckpointDelayPolicy::NoLocalSeed,
            &mut NoopTelemetrySink,
        )
        .unwrap_err();
    assert_eq!(abort.reason, RollbackAbortReason::MissingPredecessor);
    assert_eq!(
        (wc.frame, wc.sum, c.current_frame()),
        (0, 0, BeforeFrame::ZERO)
    );
    c.install_portable_checkpoint_with_membership(
        &mut wc,
        &bytes,
        &membership,
        CheckpointDelayPolicy::NoLocalSeed,
        &mut NoopTelemetrySink,
    )
    .unwrap();
    assert_eq!(c.export_membership(), membership);
    for (s, w) in [(&mut *a, &mut *wa), (&mut *b, &mut *wb), (&mut c, &mut wc)] {
        for raw in 10..25 {
            s.submit_local_input(1).unwrap();
            s.receive_remote_input(1 - s.config().local_player, BeforeFrame(raw), 1)
                .unwrap();
            s.execute_advance(w, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
                .unwrap();
        }
        assert_eq!(w.sum, 225);
    }
    assert_eq!(wa.state_digest(), wb.state_digest());
    assert_eq!(a.settled_log().latest(), b.settled_log().latest());
    assert_eq!(a.settled_log().latest(), c.settled_log().latest());
    let effects = a.drain_confirmed_effects().collect::<Vec<_>>();
    assert_eq!(effects.len(), 15);
    assert_eq!(effects, b.drain_confirmed_effects().collect::<Vec<_>>());
    assert_eq!(effects, c.drain_confirmed_effects().collect::<Vec<_>>());
    let mut w = World::default();
    let mut empty = session(&mut w, 3, 0, 0);
    empty
        .apply_portable_checkpoint(
            &mut w,
            &bytes,
            Some(anchor),
            CheckpointDelayPolicy::NoLocalSeed,
            &mut NoopTelemetrySink,
        )
        .unwrap();
    assert_eq!(
        empty.retire_player(2, f, ReplacementInput::RepeatLast),
        Err(PlayerDispositionError::MissingPredecessor)
    );
    empty
        .retire_player(2, f, ReplacementInput::Fixed(7))
        .unwrap();
}

#[test]
fn checkpoint_preserves_clock_sequences_on_both_links() {
    let (server, client, id) = link();
    let mut w = World::default();
    let mut left = room(server, 0, &mut w);
    let mut right = room(client, 1, &mut World::default());
    left.bind_peer_player(id, PlayerSlot(1)).unwrap();
    right.bind_peer_player(id, PlayerSlot(0)).unwrap();
    let pump = |n: u64,
                left: &mut ArenaRoom<InMemoryServerDriver, World, u32, SimulationPass>,
                right: &mut ArenaRoom<
        ClientAsDriver<InMemoryClientDriver>,
        World,
        u32,
        SimulationPass,
    >| {
        let at = Timestamp(n * 100_000);
        let _ = left.poll(at, PollBudget::default(), &mut vec![]);
        let _ = right.poll(at, PollBudget::default(), &mut vec![]);
    };
    for n in 1..=112 {
        pump(n, &mut left, &mut right);
    }
    let seq = right.peer_time_sync(id).unwrap().observation_sequence();
    assert!(seq > 100);
    let mut bytes = vec![];
    let (_, anchor) = left.export_portable_checkpoint(&mut w, &mut bytes).unwrap();
    left.resume_from_checkpoint(
        &mut w,
        &bytes,
        Some(anchor),
        CheckpointDelayPolicy::NoLocalSeed,
    )
    .unwrap();
    assert_eq!(left.pacing(), ArenaPacing::default());
    // The right peer's reply to the final pre-checkpoint clock is still queued.
    let before = left.peer_time_sync(id).unwrap().observation_sequence();
    pump(113, &mut left, &mut right);
    let sync = left.peer_time_sync(id).unwrap();
    assert_eq!(sync.observation_sequence(), before);
    assert!(sync.rtt().srtt_us().is_some());
    assert_eq!(left.pacing(), ArenaPacing::default());
    for n in 114..=115 {
        pump(n, &mut left, &mut right);
    }
    assert!(right.peer_time_sync(id).unwrap().observation_sequence() > seq);
    assert!(left.pacing().limiting_peer.is_some() && right.pacing().limiting_peer.is_some());
}

#[test]
fn retirement_ignores_queued_and_new_suffix_digests() {
    let (server, mut remote, id) = link();
    let mut w = World::default();
    let mut arena = room(server, 0, &mut w);
    arena.bind_peer_player(id, PlayerSlot(1)).unwrap();
    let mut events = vec![];
    for tick in 0u64..=1 {
        let mut digest = vec![WIRE_TAG_ARENA_DIGEST, 1];
        digest.extend(tick.to_le_bytes());
        digest.extend(arena.session().basis().token.to_le_bytes());
        digest.extend([0; 32]);
        remote
            .try_send(
                id,
                OutboundMessage::fast_input(digest, None),
                Timestamp::ZERO,
            )
            .unwrap();
        let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
        if tick == 0 {
            arena
                .retire_player(PlayerSlot(1), BeforeFrame(0), ReplacementInput::RepeatLast)
                .unwrap();
        }
        arena
            .advance_local_frame(&mut w, 3, Timestamp::ZERO)
            .unwrap();
        let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
        assert_eq!(arena.session().status(), SessionStatus::Running);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ArenaRoomEvent::DesyncDetected(_)))
        );
    }
}

#[test]
fn delayed_split_step_transmits_seeds_and_requires_the_live_target() {
    let (server, mut client, id) = link();
    let mut w = World::default();
    let mut arena = ArenaRoom::new(
        Reliable(server),
        session(&mut w, 2, 0, 2),
        RepeatLastInputPredictor,
        2,
    );
    arena.bind_peer_player(id, PlayerSlot(1)).unwrap();
    assert_eq!(
        arena.try_advance(&mut w),
        Err(ArenaRoomError::InvalidSession)
    );
    assert_eq!(w.frame, 0);
    arena.flush_outbound(Timestamp::ZERO).unwrap();
    assert_eq!(
        arena.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(1))
    );
    let mut events = vec![];
    let _ = client.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    assert_eq!(events.iter().filter(|e|matches!(e,TransportEvent::Message(m) if m.payload[0]==WIRE_TAG_ARENA_INPUT_BUNDLE)).count(),2);
    assert_eq!(arena.submit_local_input(7), Ok(BeforeFrame(2)));
    arena.try_advance(&mut w).unwrap();
    assert_eq!(
        arena.try_advance(&mut w),
        Err(ArenaRoomError::InvalidSession)
    );
    arena.increase_input_delay(3);
    for _ in 0..3 {
        arena.evaluate_input_delay(100, 0);
    }
    assert_eq!(arena.session().input_delay(), 4);
}

#[test]
fn reconcile_backfills_before_matching_confirmation_prunes_frame_zero() {
    let (server, _client, id) = link();
    let mut w = World::default();
    let mut s = session(&mut w, 2, 0, 0);
    s.submit_local_input(77).unwrap();
    s.execute_advance(&mut w, &RepeatLastInputPredictor, &mut NoopTelemetrySink)
        .unwrap();
    s.receive_remote_input(1, BeforeFrame(0), 0).unwrap();
    assert_eq!(s.frontier().committed(), None);
    let mut arena = ArenaRoom::new(Reliable(server), s, RepeatLastInputPredictor, 1);
    arena.reconcile_pending(&mut w).unwrap();
    assert_eq!(
        arena.session().frontier().committed(),
        Some(CompletedTick(0))
    );
    arena.bind_peer_player(id, PlayerSlot(1)).unwrap();
    arena.flush_outbound(Timestamp::ZERO).unwrap();
    assert_eq!(
        arena.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(0))
    );
}

#[test]
fn anonymous_reconnect_starts_at_the_full_history_origin() {
    let (mut server, client, id) = link();
    let mut w = World::default();
    let mut arena = room(Reliable(client), 1, &mut w);
    let now = Timestamp::ZERO;
    let mut events = vec![];
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    arena.bind_peer_player(id, PlayerSlot(0)).unwrap();
    arena.advance_local_frame(&mut w, 5, now).unwrap();
    let mut ack = vec![WIRE_TAG_ARENA_INPUT_ACK, 0];
    ack.extend(0u64.to_le_bytes());
    ack.extend(
        FastAckMessage::InputAck {
            membership_epoch: arena.timeline_epoch(),
            contiguous_through: Some(BeforeFrame(0)),
            selective_bitmap: 0,
        }
        .into_fast_message()
        .unwrap()
        .payload,
    );
    server
        .try_send(id, OutboundMessage::fast_input(ack, None), now)
        .unwrap();
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert_eq!(
        arena.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(0))
    );
    server.disconnect(id, DisconnectReason::LocalClose(1));
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert!(events.iter().any(|e| matches!(
        e,
        ArenaRoomEvent::PeerDisconnected {
            player_slot: Some(PlayerSlot(0)),
            peer_id: None,
            ..
        }
    )));
    let new = ClientAsDriver::new(server.connect_local_client(vec![]));
    let next = new.session_id();
    let _ = server.poll(now, &mut vec![], PollBudget::default());
    arena.driver_mut().0 = new;
    let _ = arena.poll(now, PollBudget::default(), &mut events);
    assert_eq!(
        arena.rebind_reconnecting_peer(next, PlayerSlot(0), Some(BeforeFrame(1))),
        Err(ArenaRoomError::InvalidBinding)
    );
    arena.bind_peer_player(next, PlayerSlot(0)).unwrap();
    arena.flush_outbound(now).unwrap();
    assert_eq!(
        arena.peer_ack(next).unwrap().last_sent_reliable,
        Some(BeforeFrame(0))
    );
}

#[test]
fn blocked_first_stream_does_not_starve_other_destinations() {
    let server = InMemoryServerDriver::new(
        InMemoryConfig {
            max_pending_messages: 1,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let slow = server.connect_local_client(vec![]);
    let mut fast = server.connect_local_client(vec![]);
    let mut w = World::default();
    let mut arena = ArenaRoom::new(
        Reliable(server),
        session(&mut w, 3, 0, 0),
        RepeatLastInputPredictor,
        1,
    );
    let now = Timestamp::ZERO;
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    arena
        .bind_peer_player(slow.session_id(), PlayerSlot(1))
        .unwrap();
    arena
        .bind_peer_player(fast.session_id(), PlayerSlot(2))
        .unwrap();
    for raw in 0u64..8 {
        arena.submit_local_input(8).unwrap();
        let result = arena.flush_outbound(now);
        if raw == 0 {
            result.unwrap();
        } else {
            assert_eq!(result, Err(ArenaRoomError::Send(SendError::WouldBlock)));
        }
        arena.try_advance(&mut w).unwrap();
        let mut events = vec![];
        let _ = fast.poll_client(now, &mut events, PollBudget::default());
        assert!(events.iter().any(|e| matches!(e, ClientTransportEvent::Message { payload, .. } if payload[0] == WIRE_TAG_ARENA_INPUT_BUNDLE && payload[7..15] == raw.to_le_bytes())));
        assert_eq!(
            arena
                .peer_ack(fast.session_id())
                .unwrap()
                .last_sent_reliable,
            Some(BeforeFrame(raw))
        );
    }
    assert_eq!(
        arena
            .peer_ack(slow.session_id())
            .unwrap()
            .last_sent_reliable,
        Some(BeforeFrame(0))
    );
}

#[test]
fn frozen_live_sample_uses_bounded_mtu_probes() {
    let (server, _client, id) = link();
    let mut w = Runs::default();
    let mut s = DeterministicSession::<Runs, Run>::new(arena_config(0), Run(0)).unwrap();
    s.initialize(&mut w, 42).unwrap();
    let mut arena = ArenaRoom::new(server, s, RepeatLastInputPredictor, 2);
    arena.bind_peer_player(id, PlayerSlot(1)).unwrap();
    let change = |mtu, arena: &mut ArenaRoom<InMemoryServerDriver, Runs, Run>| {
        assert!(arena.driver_mut().set_payload_limits(
            id,
            PayloadLimits {
                max_unreliable_payload: mtu,
                ..Default::default()
            }
        ));
        let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    };
    change(50, &mut arena);
    assert!(matches!(
        arena.submit_local_input(Run(43)),
        Err(ArenaRoomError::Send(SendError::TooLarge { .. }))
    ));
    assert!(arena.session().local_input(BeforeFrame(0)).is_none());
    change(128, &mut arena);
    arena.submit_local_input(Run(43)).unwrap();
    change(50, &mut arena);
    arena
        .advance_local_frame(&mut w, Run(1), Timestamp::ZERO)
        .unwrap();
    assert_eq!(w.0[0][0], Run(43));
    assert_eq!(
        arena.flush_outbound(Timestamp(250_001)),
        Err(ArenaRoomError::NeedsResync(ResyncReason::MtuExceeded))
    );
}

#[test]
fn prebinding_clocks_do_not_fill_the_early_input_queue() {
    let (server, mut client, id) = link();
    let mut arena = room(server, 0, &mut World::default());
    let mut events = vec![];
    let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    for seq in 1u32..=100 {
        let mut packet = vec![WIRE_TAG_ARENA_CLOCK_SYNC, 1];
        packet.extend(arena.timeline_epoch().to_le_bytes());
        packet.extend(0u64.to_le_bytes());
        packet.extend(seq.to_le_bytes());
        packet.resize(42, 0);
        client
            .try_send(
                id,
                OutboundMessage::fast_input(packet, None),
                Timestamp::ZERO,
            )
            .unwrap();
        let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    }
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ArenaRoomEvent::PeerDisconnected { .. }))
    );
    arena.bind_peer_player(id, PlayerSlot(1)).unwrap();
    deliver_input(&mut client, id, 1, arena.timeline_epoch(), 0, 7);
    deliver_input(&mut client, id, 1, arena.timeline_epoch(), 0, 8);
    for _ in 0..2 {
        let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    }
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(
                e,
                ArenaRoomEvent::PeerDisconnected {
                    peer_id: Some(PeerId(1)),
                    player_slot: Some(PlayerSlot(1)),
                    reason: DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::ProtocolViolation
                    ),
                    ..
                }
            ))
            .count(),
        1
    );
    assert_eq!(
        arena.session().player_disposition(1),
        Some(&PlayerDisposition::Reconnecting)
    );
}

#[test]
fn verified_rebind_needs_both_an_identity_and_a_valid_origin() {
    let server = InMemoryServerDriver::new(Default::default(), |_: &[u8]| Ok(PeerId(42)));
    let mut original = server.connect_local_client(vec![]);
    let mut w = World::default();
    let mut arena = room(Reliable(server), 0, &mut w);
    let now = Timestamp::ZERO;
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    arena
        .bind_peer_player(original.session_id(), PlayerSlot(1))
        .unwrap();
    arena.advance_local_frame(&mut w, 7, now).unwrap();
    original.disconnect(DisconnectReason::LocalClose(1));
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    let new = arena.driver_mut().0.connect_local_client(vec![]);
    let id = new.session_id();
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        arena.rebind_reconnecting_peer(id, PlayerSlot(1), Some(BeforeFrame(2))),
        Err(ArenaRoomError::InvalidBinding)
    );
    arena
        .rebind_reconnecting_peer(id, PlayerSlot(1), Some(BeforeFrame(1)))
        .unwrap();
    arena.flush_outbound(now).unwrap();
    assert_eq!(arena.peer_ack(id).unwrap().last_sent_reliable, None);
    arena.advance_local_frame(&mut w, 8, now).unwrap();
    assert_eq!(
        arena.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(1))
    );
}

#[test]
fn one_way_clocks_cannot_stall_and_new_limiting_peer_keeps_its_sample() {
    let server = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let mut a = server.connect_local_client(vec![]);
    let mut b = server.connect_local_client(vec![]);
    let mut w = World::default();
    let mut config = ArenaRoomConfig::default();
    config.clock.required_streak = 0;
    assert_eq!(
        config.validate(),
        Err(SessionConfigError::InvalidPresetConstraint)
    );
    config.clock.required_streak = 1;
    let mut arena = ArenaRoom::try_new(
        server,
        session(&mut w, 3, 0, 0),
        RepeatLastInputPredictor,
        config,
    )
    .unwrap();
    let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    arena
        .bind_peer_player(a.session_id(), PlayerSlot(1))
        .unwrap();
    arena
        .bind_peer_player(b.session_id(), PlayerSlot(2))
        .unwrap();
    let epoch = arena.timeline_epoch();
    let announce =
        |driver: &mut InMemoryClientDriver, player, seq: u32, echo: u32, advantage: i32| {
            let mut packet = vec![WIRE_TAG_ARENA_CLOCK_SYNC, player];
            packet.extend(epoch.to_le_bytes());
            packet.extend(0u64.to_le_bytes());
            packet.extend(seq.to_le_bytes());
            packet.extend(100_000u64.to_le_bytes());
            packet.extend(echo.to_le_bytes());
            packet.extend(100_000u64.to_le_bytes());
            packet.extend(advantage.to_le_bytes());
            driver
                .try_send(
                    OutboundMessage::fast_input(packet, None),
                    Timestamp(100_000),
                )
                .unwrap();
        };
    announce(&mut a, 1, 1, 0, -100_000);
    let _ = arena.poll(Timestamp(100_000), PollBudget::default(), &mut vec![]);
    assert_eq!(arena.pacing(), ArenaPacing::default());
    announce(&mut a, 1, 2, 1, -6000);
    announce(&mut b, 2, 2, 1, -4000);
    let _ = arena.poll(Timestamp(100_000), PollBudget::default(), &mut vec![]);
    assert_eq!(arena.pacing().limiting_peer, Some(PeerId(1)));
    assert_eq!(arena.pacing().speed_permille, 998);
    arena
        .retire_player(
            PlayerSlot(1),
            BeforeFrame::ZERO,
            ReplacementInput::DefaultInput,
        )
        .unwrap();
    assert_eq!(arena.pacing().limiting_peer, Some(PeerId(2)));
    assert_eq!(arena.pacing().speed_permille, 996);
    assert_eq!(arena.update_pacing(Timestamp(100_000)).speed_permille, 996);
}

#[test]
fn rematch_before_poll_does_not_resurrect_closed_peer() {
    // link completes admission with max_events = 0, leaving Connected queued.
    let (server, _client, id) = link();
    let mut w = World::default();
    let mut arena = room(server, 0, &mut w);
    arena.bind_peer_player(id, PlayerSlot(1)).unwrap();
    // Same seed (`42`) triggers rematch epoch collision and closes `id` with `LocalClose(409)`.
    arena.reinitialize_with_seed(&mut w, 42).unwrap();
    assert_eq!(
        arena.bind_peer_player(id, PlayerSlot(1)),
        Err(ArenaRoomError::InvalidBinding)
    );
    let mut events = vec![];
    let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    assert!(
        events.iter().any(|e| matches!(
            e,
            ArenaRoomEvent::PeerDisconnected {
                session_id,
                player_slot: Some(PlayerSlot(1)),
                reason: DisconnectReason::LocalClose(409),
                ..
            } if *session_id == id
        )),
        "expected LocalClose(409) disconnect event: {events:?}"
    );
    assert!(
        !events.iter().any(
            |e| matches!(e, ArenaRoomEvent::PeerConnected { session_id, .. } if *session_id == id)
        ),
        "stale driver Connected must not resurrect already-closed session: {events:?}"
    );
}

#[test]
fn rematch_keeps_all_closing_handles_in_a_large_room() {
    let mut server = InMemoryServerDriver::new(
        InMemoryConfig {
            max_sessions: 96,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let clients: Vec<_> = (0..65)
        .map(|_| server.connect_local_client(vec![]))
        .collect();
    for _ in &clients {
        let _ = server.poll(
            Timestamp::ZERO,
            &mut vec![],
            PollBudget {
                max_events: 0,
                max_bytes: 0,
            },
        );
    }
    let mut w = World::default();
    let mut arena = ArenaRoom::new(
        server,
        session(&mut w, 66, 0, 0),
        RepeatLastInputPredictor,
        1,
    );
    for (i, client) in clients.iter().enumerate() {
        arena.bind_peer_player(client.session_id(), i + 1).unwrap();
    }
    arena.reinitialize_with_seed(&mut w, 42).unwrap();
    let mut events = vec![];
    for _ in 0..3 {
        let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    }
    assert_eq!(events.len(), clients.len());
    assert!(events.iter().all(|e| matches!(
        e,
        ArenaRoomEvent::PeerDisconnected {
            player_slot: Some(_),
            ..
        }
    )));
}

#[test]
fn failed_first_connection_reports_the_unbound_handle() {
    let server = InMemoryServerDriver::new(
        InMemoryConfig {
            max_sessions: 0,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let client = ClientAsDriver::new(server.connect_local_client(vec![]));
    let id = client.session_id();
    let mut arena = room(client, 1, &mut World::default());
    let mut events = vec![];
    let _ = arena.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    assert!(
        matches!(events.as_slice(), [ArenaRoomEvent::PeerDisconnected {
        session_id, peer_id: None, player_slot: None, reason: DisconnectReason::ServerFull
    }] if *session_id == id)
    );
}

#[test]
fn retired_remote_does_not_pin_delay_history() {
    let (server, _client, id) = link();
    let mut w = World::default();
    let mut arena = room(server, 0, &mut w);
    arena.bind_peer_player(id, 1).unwrap();
    arena
        .retire_player(
            PlayerSlot(1),
            BeforeFrame::ZERO,
            ReplacementInput::DefaultInput,
        )
        .unwrap();
    for _ in 0..65 {
        arena
            .advance_local_frame(&mut w, 1, Timestamp::ZERO)
            .unwrap();
    }
    arena.increase_input_delay(1);
    arena.reconcile_pending(&mut w).unwrap();
    for _ in 0..3 {
        arena
            .advance_local_frame(&mut w, 1, Timestamp::ZERO)
            .unwrap();
    }
    assert_eq!((w.frame, w.sum), (68, 67));
}

#[test]
fn reliable_bridge_survives_two_steps_before_first_flush() {
    let (server, client, id) = link();
    let mut w = World::default();
    let mut arena = room(Reliable(server), 0, &mut w);
    let mut other = room(client, 1, &mut World::default());
    arena.bind_peer_player(id, 1).unwrap();
    other.bind_peer_player(id, 0).unwrap();
    let mut bytes = vec![];
    let (_, anchor) = arena
        .export_portable_checkpoint(&mut w, &mut bytes)
        .unwrap();
    let bridge = [(BeforeFrame(0), 7), (BeforeFrame(1), 8)];
    arena
        .resume_from_checkpoint(
            &mut w,
            &bytes,
            Some(anchor),
            CheckpointDelayPolicy::BridgeInputs(&bridge),
        )
        .unwrap();
    for (frame, _) in bridge {
        arena.receive_remote_input(1, frame, 0).unwrap();
        arena.try_advance(&mut w).unwrap();
    }
    assert_eq!((w.frame, w.sum), (2, 15));
    arena.flush_outbound(Timestamp::ZERO).unwrap();
    assert_eq!(
        arena.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(1))
    );
    let mut events = vec![];
    let _ = other.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    let received: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ArenaRoomEvent::RemoteInputReceived { frame, .. } => Some(*frame),
            _ => None,
        })
        .collect();
    assert_eq!(received, [BeforeFrame(0), BeforeFrame(1)]);
}

#[test]
fn reliable_delay_burst_waits_for_binding() {
    let (server, client, id) = link();
    let make = |local| {
        let mut cfg = RollbackConfig::new(2, local, 4, 33);
        cfg.initial_input_delay = 33;
        let mut s = DeterministicSession::new(cfg, 0u32).unwrap();
        s.initialize(&mut World::default(), 42).unwrap();
        s
    };
    let mut sender = ArenaRoom::new(Reliable(client), make(1), RepeatLastInputPredictor, 1);
    let mut receiver = ArenaRoom::new(Reliable(server), make(0), RepeatLastInputPredictor, 1);
    sender.bind_peer_player(id, 0).unwrap();
    sender.submit_local_input(7).unwrap();
    sender.flush_outbound(Timestamp::ZERO).unwrap();
    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(33))
    );
    let mut events = vec![];
    let _ = receiver.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
    assert!(matches!(
        events.as_slice(),
        [ArenaRoomEvent::PeerConnected { .. }]
    ));
    receiver.bind_peer_player(id, 1).unwrap();
    let _ = sender.poll(Timestamp::ZERO, PollBudget::default(), &mut vec![]);
    assert_eq!(
        sender.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(33))
    );
}

#[test]
fn membership_merges_repeat_last_before_pruning_the_predecessor() {
    let mut world = World::default();
    let mut coordinator = session(&mut world, 3, 0, 0);
    for n in 0..8 {
        coordinator.submit_local_input(1).unwrap();
        coordinator
            .receive_remote_input(1, BeforeFrame(n), 1)
            .unwrap();
        coordinator
            .receive_remote_input(2, BeforeFrame(n), 7)
            .unwrap();
        coordinator
            .execute_advance(
                &mut world,
                &RepeatLastInputPredictor,
                &mut NoopTelemetrySink,
            )
            .unwrap();
    }
    let boundary = BeforeFrame(10);
    coordinator
        .retire_player(2, boundary, ReplacementInput::RepeatLast)
        .unwrap();
    let mut bytes = vec![];
    coordinator
        .export_portable_checkpoint(&mut world, &mut bytes, &mut NoopTelemetrySink)
        .unwrap();
    let unresolved = coordinator.export_membership();
    assert_eq!(unresolved.frame, BeforeFrame(8));
    assert_eq!(unresolved.slots[2].repeat_value, None);
    for already_retired in [true, false] {
        let mut w = World::default();
        let mut receiver = session(&mut w, 3, 1, 0);
        if already_retired {
            receiver
                .retire_player(2, boundary, ReplacementInput::RepeatLast)
                .unwrap();
        }
        receiver.receive_remote_input(2, BeforeFrame(9), 7).unwrap();
        let mut conflict = unresolved.clone();
        conflict.slots[2].repeat_value = Some(8);
        let abort = receiver
            .install_portable_checkpoint_with_membership(
                &mut w,
                &bytes,
                &conflict,
                CheckpointDelayPolicy::NoLocalSeed,
                &mut NoopTelemetrySink,
            )
            .unwrap_err();
        assert_eq!(abort.reason, RollbackAbortReason::InvalidMembership);
        assert_eq!(w.frame, 0);
        receiver
            .install_portable_checkpoint_with_membership(
                &mut w,
                &bytes,
                &unresolved,
                CheckpointDelayPolicy::NoLocalSeed,
                &mut NoopTelemetrySink,
            )
            .unwrap();
        let merged = receiver.export_membership();
        assert_eq!(merged.slots[2].repeat_value, Some(7));
        // The unresolved coordinator can learn the same value from a peer.
        let mut fresh = World::default();
        let mut other = session(&mut fresh, 3, 0, 0);
        other
            .retire_player(2, boundary, ReplacementInput::RepeatLast)
            .unwrap();
        other
            .install_portable_checkpoint_with_membership(
                &mut fresh,
                &bytes,
                &merged,
                CheckpointDelayPolicy::NoLocalSeed,
                &mut NoopTelemetrySink,
            )
            .unwrap();
        assert_eq!(other.export_membership(), merged);
    }
}

#[test]
fn frozen_inputs_reach_healthy_peer_despite_small_mtu_and_expired_probe() {
    let server = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let a = server.connect_local_client(vec![]);
    let mut b = server.connect_local_client(vec![]);
    let mut w = World::default();
    let mut arena = ArenaRoom::new(
        server,
        session(&mut w, 3, 0, 0),
        RepeatLastInputPredictor,
        2,
    );
    let now = Timestamp::ZERO;
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    arena.bind_peer_player(a.session_id(), 1).unwrap();
    arena.bind_peer_player(b.session_id(), 2).unwrap();
    arena.submit_local_input(7).unwrap();
    assert!(arena.driver_mut().set_payload_limits(
        a.session_id(),
        PayloadLimits {
            max_unreliable_payload: 49,
            ..Default::default()
        }
    ));
    let mut check_delivery = |now| {
        let mut events = vec![];
        let _ = b.poll_client(now, &mut events, PollBudget::default());
        assert!(events.iter().any(|e| matches!(e, ClientTransportEvent::Message { payload, .. }
            if payload.first() == Some(&WIRE_TAG_ARENA_INPUT_BUNDLE) && payload.ends_with(&7u32.to_le_bytes()))));
    };
    assert!(matches!(
        arena.flush_outbound(now),
        Err(ArenaRoomError::Send(SendError::TooLarge {
            maximum: 49,
            ..
        }))
    ));
    check_delivery(now);
    assert!(arena.driver_mut().set_payload_limits(
        a.session_id(),
        PayloadLimits {
            max_unreliable_payload: 20,
            ..Default::default()
        }
    ));
    assert!(matches!(
        arena.advance_local_frame(&mut w, 99, now),
        Err(ArenaRoomError::Send(SendError::TooLarge { .. }))
    ));
    check_delivery(now);
    let later = Timestamp(250_001);
    assert_eq!(
        arena.flush_outbound(later),
        Err(ArenaRoomError::NeedsResync(ResyncReason::MtuExceeded))
    );
    check_delivery(later);
    assert_eq!(arena.session().local_input(BeforeFrame(0)), Some(&7));
}

#[test]
fn delayed_acks_release_capacity_for_a_pending_delay_seed() {
    let (server, client, id) = link();
    let mut w = World::default();
    let mut sender = room(Reliable(server), 0, &mut w);
    let mut receiver = room(client, 1, &mut World::default());
    let now = Timestamp::ZERO;
    sender.bind_peer_player(id, 1).unwrap();
    receiver.bind_peer_player(id, 0).unwrap();
    for n in 0..64 {
        sender.receive_remote_input(1, BeforeFrame(n), 1).unwrap();
        sender.advance_local_frame(&mut w, 2, now).unwrap();
        if n == 3 {
            let _ = receiver.poll(now, PollBudget::default(), &mut vec![]);
        }
    }
    // The first ACKs are still in flight. A full send ring cannot fit the seed yet.
    sender.increase_input_delay(1);
    sender.reconcile_pending(&mut w).unwrap();
    let _ = sender.poll(now, PollBudget::default(), &mut vec![]);
    assert_eq!(
        sender.peer_ack(id).unwrap().contiguous_through,
        Some(BeforeFrame(3))
    );
    sender.flush_outbound(now).unwrap();
    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(64))
    );
    sender.advance_local_frame(&mut w, 3, now).unwrap();
    assert_eq!(
        sender.peer_ack(id).unwrap().last_sent_reliable,
        Some(BeforeFrame(65))
    );
}

#[test]
fn frozen_send_returns_the_most_severe_failure_across_rotating_destinations() {
    let server = InMemoryServerDriver::new(
        InMemoryConfig {
            max_pending_messages: 1,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let blocked = server.connect_local_client(vec![]);
    let mut closed = server.connect_local_client(vec![]);
    let small = server.connect_local_client(vec![]);
    let expired = server.connect_local_client(vec![]);
    let mut arena = ArenaRoom::new(
        server,
        session(&mut World::default(), 5, 0, 0),
        RepeatLastInputPredictor,
        1,
    );
    let now = Timestamp::ZERO;
    let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
    for (i, peer) in [&blocked, &closed, &small, &expired].iter().enumerate() {
        arena.bind_peer_player(peer.session_id(), i + 1).unwrap();
    }
    arena.submit_local_input(7).unwrap();
    arena.flush_outbound(now).unwrap();
    assert_eq!(
        arena.flush_outbound(now),
        Err(ArenaRoomError::Send(SendError::WouldBlock))
    );
    closed.disconnect(DisconnectReason::LocalClose(1));
    assert_eq!(
        arena.flush_outbound(now),
        Err(ArenaRoomError::Send(SendError::NotConnected))
    );
    for (peer, mtu) in [(&small, 49), (&expired, 20)] {
        assert!(arena.driver_mut().set_payload_limits(
            peer.session_id(),
            PayloadLimits {
                max_unreliable_payload: mtu,
                ..Default::default()
            }
        ));
    }
    for _ in 0..4 {
        assert!(matches!(
            arena.flush_outbound(now),
            Err(ArenaRoomError::Send(SendError::TooLarge { .. }))
        ));
    }
    for _ in 0..4 {
        assert_eq!(
            arena.flush_outbound(Timestamp(250_001)),
            Err(ArenaRoomError::NeedsResync(ResyncReason::MtuExceeded))
        );
    }
}
