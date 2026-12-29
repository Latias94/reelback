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
            deliver_input(&mut departing, id, 2, arena.timeline_epoch(), f, 7);
            pump(&mut arena);
            arena
                .advance_local_frame(&mut world, 1 + local as u32, Timestamp::ZERO)
                .unwrap();
        }
        departing.disconnect(id, DisconnectReason::LocalClose(1));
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
        let id = reconnect.session_id();
        deliver_input(&mut reconnect, id, 2, arena.timeline_epoch(), 4, 9);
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
        reconnect.disconnect(id, DisconnectReason::LocalClose(1));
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
        let _ = p1.poll(now, &mut vec![], PollBudget::default());
        deliver_input(&mut p1, id, 1, arena.timeline_epoch(), 0, 8);
        let _ = arena.poll(now, PollBudget::default(), &mut vec![]);
        let _ = p1.poll(now, &mut vec![], PollBudget::default());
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
        .try_send(id, OutboundMessage::fast_input(digest, None), now)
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
