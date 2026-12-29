use super::*;
use reelback_core::{
    InputAckPolicy, wire_tags::STATE_BATCH_HEADER_BYTES, wire_tags::WIRE_TAG_SERVER_INPUT_ACK,
    wire_tags::WIRE_TAG_STATE_BATCH_COMPACT, wire_tags::WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK,
};

const ACK_BYTES: usize = 36;

fn single(config: ServerRoomConfig) -> Room {
    let mut room = Room::with_schema(1, config, make_schema_table());
    let _ = room.clients[0].poll(Timestamp::ZERO, POLL, &mut Vec::new());
    room.capture_mut().packets.clear();
    room
}

fn tags(room: &Room) -> Vec<u8> {
    room.capture()
        .packets
        .iter()
        .filter(|(_, m)| m.lane.is_unreliable())
        .map(|(_, m)| {
            // Enforce strict ACK-lane purity: every standalone InputAck (`0x54`) and piggybacked
            // state+InputAck (`0x55`) MUST travel on `Lane::UnreliableFast`, while pure state
            // batches (`0x51`) travel on replaceable `Lane::UnreliableLatest`.
            match m.payload[0] {
                WIRE_TAG_SERVER_INPUT_ACK | WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK => {
                    assert_eq!(
                        m.lane,
                        Lane::UnreliableFast,
                        "ACK-carrying packet tag {:#x} must use Lane::UnreliableFast",
                        m.payload[0]
                    );
                    assert!(!m.is_replaceable());
                }
                WIRE_TAG_STATE_BATCH_COMPACT => {
                    assert_eq!(m.lane, Lane::UnreliableLatest);
                    assert!(m.is_replaceable());
                }
                _ => {}
            }
            m.payload[0]
        })
        .collect()
}

#[test]
fn one_lane_zero_packet_replaces_two_and_keeps_the_same_ack_and_state() {
    let budget = EgressBudgetConfig::cloud_wan(0).with_packet_overhead(48);
    let mut immediate = single(ServerRoomConfig {
        egress_budget: Some(budget),
        ..Default::default()
    });
    let mut combined = single(ServerRoomConfig::wan_tuned(budget));
    let mut costs = [0u64; 2];
    for tick in 1..=6 {
        for (room, cost) in [&mut immediate, &mut combined].into_iter().zip(&mut costs) {
            // Seed contiguous receipt before the first broadcast prunes unsubmitted ticks.
            room.clients[0]
                .send_input(CompletedTick(tick), b"input")
                .unwrap();
            room.step(tick, 1);
            for (_, msg) in &room.capture().packets {
                *cost += msg.payload.len() as u64 + 48;
            }
            let window = tick * 1_000_000 / 60;
            assert_eq!(
                room.server.egress_status().estimated_room_egress_bps,
                *cost * 8_000_000 / window
            );
        }
        if tick == 1 {
            continue;
        }
        assert_eq!(
            tags(&immediate),
            [WIRE_TAG_SERVER_INPUT_ACK, WIRE_TAG_STATE_BATCH_COMPACT]
        );
        assert_eq!(tags(&combined), [WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK]);
        let packets = &immediate.capture().packets;
        let datagram = &combined.capture().packets[0].1.payload;
        assert_eq!(datagram[0], 0x55);
        assert_eq!(&datagram[1..20], &packets[0].1.payload[1..20]);
        assert_eq!(&datagram[ACK_BYTES..], packets[1].1.payload.as_slice());
        let client = &combined.clients[0];
        assert_eq!(client.pending_input_count(), 0);
        assert_eq!(client.last_clock_error_milli(), Some(1000));
        assert_eq!(
            client
                .latest_component_words(entity(1, 0), combined.component)
                .unwrap()[6],
            tick as u32
        );
        assert_eq!(costs[0] - costs[1], (tick - 1) * 48);
    }
}

#[test]
fn continuous_inputs_leave_the_full_mtu_available_for_atomic_groups() {
    let mut room = single(ServerRoomConfig::wan_tuned(EgressBudgetConfig::default()));
    for id in 1..=3 {
        room.server
            .entity_meta()
            .set_entity_packing_group(entity(id, 0), reelback_core::PackingGroupId(1));
    }
    room.step(1, 3);
    let sid = room.clients[0].driver().session_id();
    // Measure the first full batch without an ACK on an identical link.
    let mut reference = single(ServerRoomConfig::default());
    reference.step(1, 3);
    let mtu = reference.step(2, 3);
    assert!(mtu > ACK_BYTES + STATE_BATCH_HEADER_BYTES);
    assert!(room.capture_mut().inner.set_payload_limits(
        sid,
        PayloadLimits {
            max_unreliable_payload: mtu,
            ..Default::default()
        }
    ));
    for tick in 2..=8 {
        room.clients[0]
            .send_input(CompletedTick(tick), b"input")
            .unwrap();
        room.step(tick, 3);
        if tick == 2 {
            assert_eq!(
                tags(&room),
                [WIRE_TAG_STATE_BATCH_COMPACT, WIRE_TAG_SERVER_INPUT_ACK]
            );
            assert_eq!(room.capture().packets[0].1.payload.len(), mtu);
        }
        for id in 1..=3 {
            assert_eq!(room.updates[&entity(id, 0)], tick as usize - 1);
        }
        assert_eq!(room.drops.0, 0);
    }
    assert_eq!(room.clients[0].pending_input_count(), 0);
}

#[test]
fn reliable_fallback_sheds_only_snapshots_and_acks_the_last_input() {
    for initially_fallback in [true, false] {
        let mut room = Room::with_transport(
            1,
            ServerRoomConfig::wan_tuned(EgressBudgetConfig::default()),
            make_schema_table(),
            initially_fallback,
        );
        room.step(1, 1);
        if !initially_fallback {
            let sid = room.clients[0].driver().session_id();
            room.capture_mut().reliable_fallback = true;
            assert!(room.capture_mut().inner.set_payload_limits(
                sid,
                PayloadLimits {
                    max_unreliable_payload: 512,
                    ..Default::default()
                }
            ));
        }
        for tick in 2..=6 {
            if tick <= 3 {
                room.clients[0]
                    .send_input(CompletedTick(tick), b"input")
                    .unwrap();
            }
            room.step(tick, 1);
            let ack_due = tick == 2 || tick == 5;
            let packets = &room.capture().packets;
            assert_eq!(packets.len(), 1 + usize::from(ack_due));
            let snapshot = &packets[0].1;
            assert_eq!(snapshot.lane, Lane::UnreliableLatest);
            assert!(snapshot.is_replaceable());
            assert!(matches!(snapshot.payload[0], WIRE_TAG_STATE_BATCH_COMPACT));
            if ack_due {
                let ack = &packets[1].1;
                assert_eq!(ack.lane, Lane::UnreliableFast);
                assert!(!ack.is_replaceable());
                assert_eq!(ack.payload[0], WIRE_TAG_SERVER_INPUT_ACK);
            }
            assert_eq!(
                room.clients[0].pending_input_count(),
                usize::from(matches!(tick, 3 | 4))
            );
        }
        assert!(room.updates.is_empty());
    }
}

#[test]
fn token_paced_state_still_allows_rate_limited_ack_feedback() {
    let mut room = single(ServerRoomConfig {
        max_datagram_bytes: 120,
        ..ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(1).with_packet_overhead(40))
    });
    room.step(1, 1);
    for tick in 2..=5 {
        room.clients[0]
            .send_input(CompletedTick(tick), b"x")
            .unwrap();
        room.step(tick, 1);
        match tick {
            2 => assert_eq!(tags(&room), [WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK]),
            3 | 4 => assert!(tags(&room).is_empty()),
            _ => assert_eq!(tags(&room), [WIRE_TAG_SERVER_INPUT_ACK]),
        }
    }
    assert_eq!(room.clients[0].pending_input_count(), 0);
    // Tick one is waiting for spawn acknowledgement and has no eligible state records.
    assert_eq!(room.server.egress_status().throttled_ticks, 4);
    assert_eq!(room.updates[&entity(1, 0)], 1);
}

#[test]
fn dynamic_mtu_includes_the_prefix_and_tiny_packets_fall_back() {
    for mtu in [ACK_BYTES + STATE_BATCH_HEADER_BYTES, 80] {
        let mut room = single(ServerRoomConfig::wan_tuned(EgressBudgetConfig::default()));
        room.step(1, 10);
        let sid = room.clients[0].driver().session_id();
        assert!(room.capture_mut().inner.set_payload_limits(
            sid,
            PayloadLimits {
                max_unreliable_payload: mtu,
                ..Default::default()
            }
        ));
        room.clients[0].send_input(CompletedTick(2), b"x").unwrap();
        room.step(2, 10);
        assert!(
            room.capture()
                .packets
                .iter()
                .all(|(_, msg)| msg.payload.len() <= mtu)
        );
        if mtu == 80 {
            assert_eq!(tags(&room), [WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK]);
            assert!((1..10).contains(&room.updates.len()));
        } else {
            assert!(tags(&room).contains(&WIRE_TAG_SERVER_INPUT_ACK));
        }
        assert_eq!(room.clients[0].pending_input_count(), 0);
    }
}

#[test]
fn malformed_envelopes_cannot_apply_either_half_of_a_full_key_batch() {
    let mut room = single(ServerRoomConfig::default());
    room.step(1, 1);
    let (session, _) = room.server.in_game_peers().next().unwrap();
    let key = entity(1, 0);
    let mut frame = vec![0x55, 1];
    frame.extend_from_slice(&2u64.to_le_bytes());
    frame.extend_from_slice(&0u64.to_le_bytes());
    frame.extend_from_slice(&(-1234i16).to_le_bytes());
    frame.extend(2u64.to_le_bytes());
    frame.extend(1u64.to_le_bytes());
    frame.resize(512, 0);
    let summary = MtuStateDatagramPacker::new()
        .prepare(
            reelback_core::PackRequest {
                shadow: room.server.shadow(),
                schemas: room.server.schemas(),
                peer: room.server.peer_replication(session).unwrap(),
                priority: &PriorityAccumulator::new(),
                candidates: &[PriorityCandidate {
                    entity: key,
                    component: room.component,
                    view: ViewMask::PUBLIC,
                    base_relevance: 1,
                    spawn_gen: 1,
                }],
                scoped: None,
                tick: CompletedTick(2),
                mtu: 512 - ACK_BYTES,
                pack_budget_bytes: 512 - ACK_BYTES,
                policy: &|_, _| reelback_core::SendPolicy {
                    packing_group: reelback_core::PackingGroupId(0),
                    min_interval_ticks: 1,
                    ..Default::default()
                },
            },
            &mut frame[ACK_BYTES..],
        )
        .unwrap();
    assert_eq!(summary.record_count, 1);
    frame.truncate(ACK_BYTES + summary.bytes_written);
    assert_eq!(frame[ACK_BYTES], WIRE_TAG_STATE_BATCH_COMPACT);
    room.clients[0].send_input(CompletedTick(2), b"x").unwrap();
    let deliver = |room: &mut Room, payload| {
        room.server
            .mux_mut()
            .try_send(
                session,
                OutboundMessage::fast_input(payload, None),
                Timestamp::ZERO,
            )
            .unwrap();
        let _ = room.clients[0].poll(Timestamp::from_millis(40), POLL, &mut Vec::new());
    };
    // Verify 0x55 arriving on replaceable `UnreliableLatest` is rejected (ACK lane purity).
    room.server
        .mux_mut()
        .try_send(
            session,
            OutboundMessage::fast_snapshot(frame.clone(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    let _ = room.clients[0].poll(Timestamp::from_millis(35), POLL, &mut Vec::new());
    assert_eq!(room.clients[0].last_input_ack(), None);
    assert_eq!(room.clients[0].pending_input_count(), 1);
    let mut invalid = vec![
        frame[..ACK_BYTES - 1].to_vec(),
        frame[..ACK_BYTES].to_vec(),
        frame[..frame.len() - 1].to_vec(),
    ];
    for (offset, value) in [(1, 2), (ACK_BYTES, 0x55), (ACK_BYTES + 1, 0)] {
        let mut bad = frame.clone();
        bad[offset] = value;
        invalid.push(bad);
    }
    for payload in invalid {
        deliver(&mut room, payload);
        let client = &room.clients[0];
        assert_eq!(client.last_input_ack(), None);
        assert_eq!(client.last_clock_error_milli(), None);
        assert_eq!(client.pending_input_count(), 1);
        assert_eq!(client.latest_component_words(key, room.component), None);
    }
    deliver(&mut room, frame);
    let client = &room.clients[0];
    assert_eq!(client.last_input_ack(), Some((Some(CompletedTick(2)), 0)));
    assert_eq!(client.last_clock_error_milli(), Some(-1234));
    assert_eq!(client.pending_input_count(), 0);
    assert!(client.latest_component_words(key, room.component).is_some());
}

#[test]
fn idle_ack_retries_after_would_block_and_observes_the_last_accepted_send() {
    let mut room = single(ServerRoomConfig::wan_tuned(EgressBudgetConfig::default()));
    room.clients[0].send_input(CompletedTick(1), b"x").unwrap();
    room.capture_mut().reject_state = true;
    assert_eq!(room.send(1, Timestamp(1000), 0), 0);
    assert_eq!(room.server.egress_status().estimated_room_egress_bps, 0);
    room.capture_mut().reject_state = false;
    assert_eq!(room.send(2, Timestamp(2000), 0), ACK_BYTES);
    assert_eq!(tags(&room), [WIRE_TAG_SERVER_INPUT_ACK]);
    room.clients[0].send_input(CompletedTick(2), b"y").unwrap();
    assert_eq!(room.send(3, Timestamp(51_999), 0), 0);
    assert_eq!(room.clients[0].pending_input_count(), 1);
    assert_eq!(room.send(4, Timestamp(52_000), 0), ACK_BYTES);
    assert_eq!(room.clients[0].pending_input_count(), 0);
    assert_eq!(room.send(5, Timestamp(102_000), 0), 0);
}

#[test]
fn blocked_piggyback_retries_without_another_input_and_resets_fallback_timer() {
    let mut room = single(ServerRoomConfig::wan_tuned(EgressBudgetConfig::default()));
    room.step(1, 1);
    room.clients[0].send_input(CompletedTick(2), b"x").unwrap();
    room.capture_mut().reject_state = true;
    assert_eq!(room.step(2, 1), 0);
    assert_eq!(room.clients[0].pending_input_count(), 1);
    room.capture_mut().reject_state = false;
    room.step(3, 1);
    assert_eq!(tags(&room), [WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK]);
    room.clients[0].send_input(CompletedTick(4), b"y").unwrap();
    room.send(4, Timestamp(99_999), 0);
    assert!(tags(&room).is_empty());
    room.send(5, Timestamp(100_000), 0);
    assert_eq!(tags(&room), [WIRE_TAG_SERVER_INPUT_ACK]);
}

#[test]
fn standalone_costs_include_overhead_once_per_accepted_packet_and_drain_tokens() {
    for immediate in [true, false] {
        for overhead in [0, 60] {
            let budget = EgressBudgetConfig::cloud_wan(480).with_packet_overhead(overhead);
            let mut config = ServerRoomConfig::wan_tuned(budget);
            config.max_datagram_bytes = 64;
            if immediate {
                config.input_ack_policy = InputAckPolicy::Immediate;
            }
            let mut room = single(config);
            room.clients[0].send_input(CompletedTick(1), b"x").unwrap();
            if immediate {
                room.capture_mut().reject_state = true;
                let _ = room.server.poll(Timestamp::ZERO, POLL, &mut Vec::new());
                assert!(tags(&room).is_empty());
                room.capture_mut().reject_state = false;
                let _ = room.server.poll(Timestamp::ZERO, POLL, &mut Vec::new());
                assert_eq!(tags(&room), [WIRE_TAG_SERVER_INPUT_ACK]);
                room.clients[0].send_input(CompletedTick(2), b"y").unwrap();
            }
            room.send(1, Timestamp::ZERO, 0);
            assert_eq!(tags(&room), [WIRE_TAG_SERVER_INPUT_ACK]);
            let bytes = (ACK_BYTES + overhead) as u64 * if immediate { 2 } else { 1 };
            assert_eq!(
                room.server.egress_status().estimated_room_egress_bps,
                bytes * 8_000_000 / 16_666
            );
            assert_eq!(room.send(2, Timestamp::ZERO, 0), 0);
            let status = room.server.egress_status();
            assert_eq!(status.estimated_room_egress_bps, bytes * 8_000_000 / 33_332);
            assert_eq!(status.throttled_ticks, 0); // No state candidates on either tick.
        }
    }
}

#[cfg(feature = "parallel")]
#[test]
fn piggybacks_are_bit_identical_across_twenty_peers() {
    let build = |parallel_peer_threshold| {
        Room::with_schema(
            20,
            ServerRoomConfig {
                parallel_peer_threshold,
                parallel_max_threads: 4,
                ..ServerRoomConfig::wan_tuned(
                    EgressBudgetConfig::cloud_wan(800_000).with_packet_overhead(48),
                )
            },
            make_schema_table(),
        )
    };
    let (mut serial, mut parallel) = (build(usize::MAX), build(16));
    for tick in 1..=20 {
        for room in [&mut serial, &mut parallel] {
            if tick > 1 {
                for (i, client) in room.clients.iter_mut().enumerate() {
                    client
                        .send_input(CompletedTick(tick + i as u64 % 3), b"x")
                        .unwrap();
                }
            }
            room.step(tick, 6);
        }
        if tick == 2 {
            assert_eq!(tags(&serial), [WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK; 20]);
        }
        assert_eq!(serial.capture().packets, parallel.capture().packets);
        assert_eq!(
            serial.server.egress_status(),
            parallel.server.egress_status()
        );
    }
    assert_eq!(serial.updates, parallel.updates);
}

#[test]
fn piggyback_clock_samples_are_consumed_once_even_if_render_lead_changes() {
    let mut room = single(ServerRoomConfig::wan_tuned(EgressBudgetConfig::default()));
    room.step(1, 1);
    room.clients[0]
        .send_input(CompletedTick(2), b"input")
        .unwrap();
    room.step(2, 1);
    assert_eq!(tags(&room), [WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK]);
    let c = &mut room.clients[0];
    let latest = c.last_clock_error_milli().unwrap();
    let target =
        c.last_server_tick().unwrap().get() + u64::from(c.recommended_input_lead_ticks(16667));
    for _ in 0..8 {
        assert_eq!(c.update_clock_dilation(target, 16667), 1000);
    }
    assert_eq!(c.last_clock_error_milli(), Some(latest));
    for _ in 0..8 {
        c.update_clock_dilation(target + 8, 16667);
    }
    assert_eq!(c.clock_dilation().speed_permille(), 1000);
}

#[test]
fn six_tick_rtt_uses_the_same_eight_tick_target_at_both_render_rates() {
    use reelback_core::PacingSource;
    use std::num::NonZeroU64;
    fn trace(substeps: u64, buffer: u8) -> Vec<u16> {
        let mut cfg = ServerRoomConfig::default();
        cfg.input_buffer.target_buffer_ticks = buffer;
        let mut room = single(cfg);
        let client = &mut room.clients[0];
        let dt = NonZeroU64::new(16_667).unwrap();
        let time = |tick| Timestamp(tick * dt.get());
        // Let RFC 6298's initial variance decay on a stable six-tick round trip.
        for n in 1..=48 {
            client.send_clock_ping(time(n * 8)).unwrap();
            let _ = room.server.poll(time(n * 8 + 3), POLL, &mut vec![]);
            let _ = client.poll(time(n * 8 + 6), POLL, &mut vec![]);
        }
        assert_eq!(client.rtt().srtt_us(), Some(6 * dt.get()));
        assert_eq!(client.rtt().jitter_us(), Some(0));
        let mut speeds = vec![];
        for tick in 1..=24 {
            let now = time(400 + tick);
            // No broadcasts. The host advances simulation on every step.
            room.server.set_simulation_tick(CompletedTick(tick));
            if tick % 2 == 1 {
                client
                    .send_input(
                        CompletedTick(tick + u64::from(buffer) + if tick > 16 { 3 } else { 0 }),
                        b"x",
                    )
                    .unwrap();
            } else {
                client.send_clock_ping(time(400 + tick - 6)).unwrap();
            }
            let _ = room.server.poll(time(400 + tick - 3), POLL, &mut vec![]);
            let _ = client.poll(now, POLL, &mut vec![]);
            let target = tick + 6 + u64::from(buffer);
            let local = target + if tick > 16 { 3 } else { 0 };
            let advice = client.update_input_pacing(now, CompletedTick(local), dt);
            assert_eq!(advice.predicted_server_tick, CompletedTick(tick + 3));
            assert_eq!(advice.target_input_tick, CompletedTick(target));
            if tick % 2 == 1 {
                if tick > 16 {
                    assert!(client.last_clock_error_milli().unwrap() < 0);
                } else {
                    assert_eq!(client.last_clock_error_milli(), Some(0));
                }
                assert_eq!(advice.source, PacingSource::ServerInputAck);
            } else {
                assert_eq!(advice.source, PacingSource::TimelineEstimate);
            }
            if tick <= 16 {
                assert_eq!((advice.error_milli_ticks, advice.speed_permille), (0, 1000));
            }
            for n in 1..substeps {
                let held = client.update_input_pacing(
                    now.saturating_add_micros(n * dt.get() / substeps),
                    CompletedTick(local),
                    dt,
                );
                assert_eq!(held.source, PacingSource::Held);
                assert_eq!(held.speed_permille, advice.speed_permille);
                assert_eq!(held.target_input_tick, advice.target_input_tick);
            }
            speeds.push(advice.speed_permille);
        }
        let held = client.update_input_pacing(time(429), CompletedTick(0), dt);
        assert_eq!(held.feedback_age_us, 5 * dt.get());
        assert_eq!(
            held.target_input_tick,
            CompletedTick(29 + 6 + u64::from(buffer))
        );
        assert_eq!(held.speed_permille, speeds[23]);
        assert_eq!(&speeds[16..20], &[1000, 1000, 998, 996]);
        speeds
    }
    for buffer in [2, 5] {
        assert_eq!(trace(1, buffer), trace(4, buffer));
    }
}

#[test]
fn wave_b4_piggybacked_input_ack_is_never_overwritten_by_subsequent_pure_snapshot() {
    let mut room = single(ServerRoomConfig::wan_tuned(EgressBudgetConfig::default()));
    room.step(1, 1);

    // Tick 2 carries an input -> ServerRoom emits 0x55 on Lane::UnreliableFast (non-replaceable).
    room.clients[0]
        .send_input(CompletedTick(2), b"last")
        .unwrap();
    room.step(2, 1);
    let tick2_packets = room.capture().packets.clone();
    assert_eq!(tick2_packets.len(), 1);
    assert_eq!(tick2_packets[0].1.lane, Lane::UnreliableFast);
    assert!(!tick2_packets[0].1.is_replaceable());
    assert_eq!(
        tick2_packets[0].1.payload[0],
        WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK
    );

    // Tick 3 has no new input -> ServerRoom emits 0x51 on Lane::UnreliableLatest (replaceable).
    room.step(3, 1);
    let tick3_packets = room.capture().packets.clone();
    assert_eq!(tick3_packets.len(), 1);
    assert_eq!(tick3_packets[0].1.lane, Lane::UnreliableLatest);
    assert!(tick3_packets[0].1.is_replaceable());
    assert_eq!(tick3_packets[0].1.payload[0], WIRE_TAG_STATE_BATCH_COMPACT);

    assert_eq!(room.clients[0].pending_input_count(), 0);
}
