//! Deterministic network conditioner oracle tests for `reelback-simnet`.

use reelback_core::{
    Lane, OutboundMessage, PollBudget, SendError, Timestamp, TransportDriver, TransportEvent,
    TransportMux, UnreliableCapability,
};
use reelback_simnet::{LinkProfile, SimNetwork};

#[test]
fn bad_wifi_chaos_is_bit_deterministic_and_zero_software_retransmit() {
    fn run_trace(seed: u64) -> (Vec<(u64, Vec<u8>)>, u16) {
        let net = SimNetwork::new(seed);
        let mut a = net.create_endpoint();
        let mut b = net.create_endpoint();
        let (sa, _sb) = net
            .try_connect_pair(
                &a,
                &b,
                LinkProfile::bad_wifi_chaos(),
                LinkProfile::bad_wifi_chaos(),
            )
            .unwrap();

        let mut evs = Vec::new();
        let _ = a.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
        evs.clear();
        let _ = b.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
        evs.clear();

        let mut received = Vec::new();
        for tick in 0..120u64 {
            let now = Timestamp::from_millis(tick * 16);
            a.try_send(
                sa,
                OutboundMessage::fast_input(tick.to_le_bytes().to_vec(), None),
                now,
            )
            .unwrap();
            a.flush(now);
            evs.clear();
            let _ = b.poll(now, &mut evs, PollBudget::default());
            for ev in &evs {
                if let TransportEvent::Message(m) = ev {
                    received.push((m.received_at.as_micros(), m.payload.to_vec()));
                }
            }
        }
        // Drain tail.
        let end = Timestamp::from_millis(3000);
        evs.clear();
        let _ = b.poll(end, &mut evs, PollBudget::default());
        for ev in &evs {
            if let TransportEvent::Message(m) = ev {
                received.push((m.received_at.as_micros(), m.payload.to_vec()));
            }
        }
        let tel = a.telemetry(sa, Timestamp::ZERO).unwrap();
        // Zero Double-ARQ Gate: smart transports must NEVER report software retransmits.
        for lane_t in &tel.lanes {
            assert_eq!(lane_t.software_retransmits, 0);
        }
        (received, tel.max_consecutive_lost_run)
    }

    let (r1, run1) = run_trace(0xCAFE_BABE);
    let (r2, run2) = run_trace(0xCAFE_BABE);
    assert_eq!(r1, r2);
    assert_eq!(run1, run2);
    assert!(!r1.is_empty());
    assert!(r1.len() < 120); // Loss actually occurred.
}

#[test]
fn dynamic_mtu_shrink_rejects_oversized_and_emits_limits_changed() {
    let net = SimNetwork::new(7);
    let mut a = net.create_endpoint();
    let b = net.create_endpoint();
    let (sa, _sb) = net
        .try_connect_pair(&a, &b, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();

    let mut evs = Vec::new();
    let _ = a.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    evs.clear();

    let updated = net.set_max_unreliable_payload(&a, sa, 48).unwrap();
    assert_eq!(updated.max_unreliable_payload, 48);
    assert_eq!(updated.revision, 1);

    let _ = a.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(
        e,
        TransportEvent::PayloadLimitsChanged { limits, .. }
            if limits.max_unreliable_payload == 48 && limits.revision == 1
    )));

    let err = a
        .try_send(
            sa,
            OutboundMessage::fast_input(vec![0u8; 64], None),
            Timestamp::ZERO,
        )
        .unwrap_err();
    assert_eq!(
        err.error,
        SendError::TooLarge {
            actual: 64,
            maximum: 48
        }
    );
    assert_eq!(err.message.payload.len(), 64); // Ownership preserved!
}

#[test]
fn websocket_reliable_fallback_drops_only_replaceable_snapshots_under_backpressure() {
    let net = SimNetwork::new(99);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let (sa, _sb) = net
        .try_connect_pair(
            &a,
            &b,
            LinkProfile::websocket_fallback(),
            LinkProfile::websocket_fallback(),
        )
        .unwrap();
    assert_eq!(
        a.capabilities(sa).unwrap().unreliable,
        UnreliableCapability::ReliableFallback
    );
    assert_eq!(a.capabilities(sa).unwrap().effective_input_redundancy(8), 1);

    let deadline = Timestamp::from_micros(10);
    a.flush(deadline);
    a.try_send(
        sa,
        OutboundMessage::fast_input(vec![7], Some(deadline)),
        deadline,
    )
    .unwrap();
    a.flush(Timestamp::from_micros(11));
    a.try_send(
        sa,
        OutboundMessage::fast_input(vec![8], Some(deadline)),
        Timestamp(11),
    )
    .unwrap();
    assert_eq!(
        a.telemetry(sa, Timestamp::ZERO).unwrap().application_drops,
        2
    );
    // Fill queue past ws_backpressure_bytes (2048 B) with a reliable control payload.
    a.try_send(
        sa,
        OutboundMessage::reliable_ordered(vec![1u8; 2500]),
        Timestamp::ZERO,
    )
    .unwrap();
    // Replaceable snapshot MUST be dropped proactively without blocking inputs.
    a.try_send(
        sa,
        OutboundMessage::fast_snapshot(vec![2u8; 512], None),
        Timestamp::ZERO,
    )
    .unwrap();
    // Critical player input MUST NOT be dropped!
    a.try_send(
        sa,
        OutboundMessage::fast_input(b"INPUT_42".to_vec(), None),
        Timestamp::ZERO,
    )
    .unwrap();

    let tel = a.telemetry(sa, Timestamp::ZERO).unwrap();
    assert_eq!(tel.application_drops, 3);

    a.flush(Timestamp::from_millis(10));
    let mut evs = Vec::new();
    let _ = b.poll(
        Timestamp::from_millis(5000),
        &mut evs,
        PollBudget::default(),
    );
    let payloads: Vec<Vec<u8>> = evs
        .into_iter()
        .filter_map(|e| match e {
            TransportEvent::Message(m) => Some(m.payload.into_vec()),
            _ => None,
        })
        .collect();
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0].len(), 2500);
    assert_eq!(payloads[1], b"INPUT_42");
}

#[test]
fn transport_mux_unifies_sim_drivers_and_preserves_lane_isolation() {
    let net = SimNetwork::new(42);
    let a = net.create_endpoint();
    let b = net.create_endpoint();
    // High loss on Lane 2 causes HOL delay, while Lane 0 fast datagrams bypass Lane 2 HOL!
    let mut profile = LinkProfile::lan();
    profile.one_way_latency_us = 20_000;
    profile.random_loss_ppm = 0;
    let (_sa, _sb) = net.try_connect_pair(&a, &b, profile, profile).unwrap();

    let mut mux_a = TransportMux::new();
    let mut mux_b = TransportMux::new();
    mux_a.mount(a);
    mux_b.mount(b);

    let mut ev_a = Vec::new();
    let mut ev_b = Vec::new();
    let _ = mux_a.poll(Timestamp::ZERO, &mut ev_a, PollBudget::default());
    let _ = mux_b.poll(Timestamp::ZERO, &mut ev_b, PollBudget::default());

    let mux_sess_a = ev_a
        .iter()
        .find_map(|e| match e {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .unwrap();
    mux_a
        .try_send(
            mux_sess_a,
            OutboundMessage::fast_input(b"FAST".to_vec(), None),
            Timestamp::ZERO,
        )
        .unwrap();
    mux_a
        .try_send(
            mux_sess_a,
            OutboundMessage::reliable_ordered(b"CTRL".to_vec()),
            Timestamp::ZERO,
        )
        .unwrap();
    mux_a.flush(Timestamp::from_millis(1));

    ev_b.clear();
    let _ = mux_b.poll(
        Timestamp::from_millis(100),
        &mut ev_b,
        PollBudget::default(),
    );
    let mut saw_fast = false;
    let mut saw_ctrl = false;
    for ev in ev_b {
        if let TransportEvent::Message(m) = ev {
            if m.lane == Lane::UnreliableFast && m.payload == b"FAST" {
                saw_fast = true;
            }
            if m.lane == Lane::ReliableOrdered && m.payload == b"CTRL" {
                saw_ctrl = true;
            }
        }
    }
    assert!(saw_fast && saw_ctrl);
}

#[test]
fn poll_budget_preserves_reliable_ordered_fifo_and_disconnect_causality() {
    let net = SimNetwork::new(123);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let mut p = LinkProfile::lan();
    p.one_way_latency_us = 20_000;
    p.jitter_us = 0;
    let (sa, sb) = net.try_connect_pair(&a, &b, p, p).unwrap();

    let mut evs = Vec::new();
    let _ = a.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    evs.clear();
    let _ = b.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    evs.clear();

    // Send 3 ReliableOrdered messages of sizes 4, 8, 2 bytes.
    a.try_send(
        sa,
        OutboundMessage::reliable_ordered(vec![1; 4]),
        Timestamp::ZERO,
    )
    .unwrap();
    a.try_send(
        sa,
        OutboundMessage::reliable_ordered(vec![2; 8]),
        Timestamp::ZERO,
    )
    .unwrap();
    a.try_send(
        sa,
        OutboundMessage::reliable_ordered(vec![3; 2]),
        Timestamp::ZERO,
    )
    .unwrap();
    a.flush(Timestamp::from_millis(1));

    // Poll with max_bytes=6: MUST deliver ONLY message #1 (4B) and NOT skip ahead to #3 (2B)!
    let out1 = b.poll(
        Timestamp::from_millis(50),
        &mut evs,
        PollBudget {
            max_events: 10,
            max_bytes: 6,
        },
    );
    assert!(out1.has_pending_work);
    assert_eq!(evs.len(), 1);
    match &evs[0] {
        TransportEvent::Message(m) => assert_eq!(m.payload, vec![1; 4]),
        other => panic!("unexpected {other:?}"),
    }
    evs.clear();

    // Next poll with generous budget delivers #2 then #3 strictly in FIFO order!
    let _ = b.poll(Timestamp::from_millis(50), &mut evs, PollBudget::default());
    assert_eq!(evs.len(), 2);
    match (&evs[0], &evs[1]) {
        (TransportEvent::Message(m2), TransportEvent::Message(m3)) => {
            assert_eq!(m2.payload, vec![2; 8]);
            assert_eq!(m3.payload, vec![3; 2]);
        }
        other => panic!("unexpected {other:?}"),
    }

    // Disconnect causality: A disconnects at t=60ms; B stays connected until t=80ms!
    a.flush(Timestamp::from_millis(60));
    a.disconnect(sa, reelback_core::DisconnectReason::LocalClose(0));
    assert!(b.capabilities(sb).is_some()); // Still connected before Disconnected arrives!

    // Reliable fallback never sheds ordered control messages.
    let mut c = net.create_endpoint();
    let d = net.create_endpoint();
    let (sc, _sd) = net
        .try_connect_pair(
            &c,
            &d,
            LinkProfile::websocket_fallback(),
            LinkProfile::websocket_fallback(),
        )
        .unwrap();
    c.try_send(
        sc,
        OutboundMessage::reliable_ordered(vec![9; 2500]),
        Timestamp::ZERO,
    )
    .unwrap();
    c.try_send(
        sc,
        OutboundMessage {
            lane: Lane::ReliableOrdered,
            payload: b"LANE2_MUST_LIVE".to_vec().into(),
            deadline: None,
        },
        Timestamp::ZERO,
    )
    .unwrap();
    assert_eq!(
        c.telemetry(sc, Timestamp::ZERO).unwrap().application_drops,
        0
    );

    // set_link_profile shrinking MTU emits PayloadLimitsChanged consistently.
    let mut shrunk = LinkProfile::websocket_fallback();
    shrunk.max_unreliable_payload = 600;
    assert!(net.set_link_profile(&c, sc, shrunk));
    evs.clear();
    let _ = c.poll(Timestamp::from_millis(100), &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(
        e,
        TransportEvent::PayloadLimitsChanged { limits, .. }
            if limits.max_unreliable_payload == 600
    )));
}

#[test]
fn fallback_limits_message_cap_and_foreign_network_rejection() {
    let net = SimNetwork::new(1);
    let mut a = net.create_endpoint();
    let b = net.create_endpoint();
    let foreign = SimNetwork::new(2).create_endpoint();
    let mut p = LinkProfile::websocket_fallback();
    assert!(net.try_connect_pair(&foreign, &b, p, p).is_err());
    assert!(net.try_connect_pair(&a, &foreign, p, p).is_err());
    let (sid, _) = net.try_connect_pair(&a, &b, p, p).unwrap();
    assert_eq!(sid.index, 1);
    assert!(!net.set_link_profile(&foreign, sid, LinkProfile::lan()));
    assert!(net.set_max_unreliable_payload(&foreign, sid, 1).is_none());
    a.try_send(
        sid,
        OutboundMessage::reliable_ordered(vec![1; p.max_reliable_message]),
        Timestamp::ZERO,
    )
    .unwrap();
    assert!(matches!(
        a.try_send(
            sid,
            OutboundMessage::fast_input(vec![0; 1201], None),
            Timestamp::ZERO
        )
        .unwrap_err()
        .error,
        SendError::TooLarge { maximum: 1200, .. }
    ));
    p.max_send_queue_bytes = 32;
    let (other, _) = net.try_connect_pair(&a, &b, p, p).unwrap();
    assert_eq!(a.payload_limits(other).unwrap().max_reliable_message, 32);
    assert_eq!(a.payload_limits(other).unwrap().max_reliable_message, 32);
    for _ in 0..reelback_simnet::MAX_QUEUED_MESSAGES {
        a.try_send(
            other,
            OutboundMessage::reliable_bulk(vec![]),
            Timestamp::ZERO,
        )
        .unwrap();
    }
    assert_eq!(
        a.try_send(
            other,
            OutboundMessage::reliable_bulk(vec![]),
            Timestamp::ZERO
        )
        .unwrap_err()
        .error,
        SendError::WouldBlock
    );
    assert_eq!(
        a.telemetry(other, Timestamp::ZERO).unwrap().lanes[Lane::ReliableBulk.index()]
            .queued_messages,
        reelback_simnet::MAX_QUEUED_MESSAGES
    );
}

#[test]
fn strict_budget_skips_blocked_sessions_only() {
    let net = SimNetwork::new(1);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let mut c = net.create_endpoint();
    let p = LinkProfile {
        jitter_us: 0,
        ..LinkProfile::lan()
    };
    let (sa, _) = net.try_connect_pair(&a, &b, p, p).unwrap();
    let (sc, bc) = net.try_connect_pair(&c, &b, p, p).unwrap();
    let mut events = vec![];
    let zero = PollBudget {
        max_bytes: 0,
        max_events: 10,
    };
    let _ = b.poll(Timestamp::ZERO, &mut events, zero);
    assert_eq!(events.len(), 2);
    events.clear();
    for (d, sid, len) in [(&mut a, sa, 9), (&mut c, sc, 2)] {
        d.try_send(
            sid,
            OutboundMessage::reliable_ordered(vec![0; len]),
            Timestamp::ZERO,
        )
        .unwrap();
        d.flush(Timestamp::ZERO);
    }
    let t = Timestamp::from_millis(10);
    let out = b.poll(
        t,
        &mut events,
        PollBudget {
            max_bytes: 2,
            ..zero
        },
    );
    assert!(out.has_pending_work);
    assert_eq!(out.blocked_event_min_bytes, Some(9));
    assert_eq!(out.next_wakeup, None);
    assert!(matches!(events.as_slice(),[TransportEvent::Message(m)] if m.session==bc));
    events.clear();
    b.disconnect(bc, reelback_core::DisconnectReason::LocalClose(0));
    assert!(b.telemetry(bc, t).is_none());
    let _ = b.poll(t, &mut events, zero);
    assert!(matches!(events.as_slice(),[TransportEvent::Disconnected{session,..}] if *session==bc));
}

#[test]
fn fallback_toggle_refreshes_capabilities_at_unchanged_mtu() {
    let net = SimNetwork::new(42);
    let mut a = net.create_endpoint();
    let b = net.create_endpoint();
    let mut profile = LinkProfile::lan();
    let (sid, _) = net.try_connect_pair(&a, &b, profile, profile).unwrap();
    let mut events = vec![];
    let _ = a.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    let mut limits = a.payload_limits(sid).unwrap();
    for fallback in [true, false] {
        events.clear();
        profile.reliable_fallback_mode = fallback;
        assert!(net.set_link_profile(&a, sid, profile));
        assert!(net.set_link_profile(&a, sid, profile));
        let _ = a.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        limits.revision += 1;
        assert_eq!(
            events,
            [TransportEvent::PayloadLimitsChanged {
                session: sid,
                limits
            }]
        );
        assert_eq!(a.capabilities(sid), Some(profile.capabilities()));
    }
}

fn drain(driver: &mut reelback_simnet::SimDriver, us: u64) -> Vec<TransportEvent> {
    let mut events = Vec::new();
    let _ = driver.poll(Timestamp(us), &mut events, PollBudget::default());
    events
}
#[test]
fn ordered_tail_and_remote_termination_are_causal() {
    use reelback_core::DisconnectReason;
    for abort in [false, true] {
        let net = SimNetwork::new(5);
        let mut a = net.create_endpoint();
        let mut b = net.create_endpoint();
        let p = LinkProfile {
            one_way_latency_us: 10,
            jitter_us: 0,
            bandwidth_bytes_per_sec: Some(1_000),
            ..LinkProfile::lan()
        };
        let (sa, sb) = net.try_connect_pair(&a, &b, p, p).unwrap();
        drain(&mut a, 0);
        drain(&mut b, 0);
        for byte in [1, 2] {
            a.try_send(
                sa,
                OutboundMessage::reliable_ordered(vec![byte]),
                Timestamp::ZERO,
            )
            .unwrap();
        }
        a.flush(Timestamp::ZERO);
        if abort {
            a.abort_disconnect(sa, DisconnectReason::LocalClose(4));
        } else {
            a.disconnect(sa, DisconnectReason::LocalClose(4));
        }
        assert!(a.capabilities(sa).is_none());
        assert!(a.payload_limits(sa).is_none());
        assert!(a.telemetry(sa, Timestamp(1)).is_none());
        if !abort {
            assert!(drain(&mut b, 1009).is_empty());
            // The sender can be destroyed while the remote close is in transit.
            drop(a);
            let mut clock = net.create_endpoint();
            clock.flush(Timestamp(2010));
            net.set_max_unreliable_payload(&b, sb, 9).unwrap();
            let mut out = Vec::new();
            let _ = b.poll(
                Timestamp(2010),
                &mut out,
                PollBudget {
                    max_events: 1,
                    max_bytes: 10,
                },
            );
            assert!(matches!(&out[..],[TransportEvent::Message(m)] if m.payload==[1]));
            assert!(
                matches!(&drain(&mut b,2010)[..],[TransportEvent::Message(m),TransportEvent::Disconnected{..}] if m.payload==[2])
            );
        } else {
            assert!(matches!(
                &drain(&mut b, 0)[..],
                [TransportEvent::Disconnected { .. }]
            ));
        }
        assert!(drain(&mut b, 10000).is_empty());
    }
}
#[test]
fn fractional_pacing_accumulates_and_zero_pauses() {
    let net = SimNetwork::new(4);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let p = LinkProfile {
        bandwidth_bytes_per_sec: Some(2_500_000),
        one_way_latency_us: 0,
        jitter_us: 0,
        ..LinkProfile::lan()
    };
    let (sa, _) = net.try_connect_pair(&a, &b, p, p).unwrap();
    drain(&mut b, 0);
    for _ in 0..10 {
        a.try_send(
            sa,
            OutboundMessage::reliable_ordered(vec![1]),
            Timestamp::ZERO,
        )
        .unwrap();
    }
    net.set_link_profile(
        &a,
        sa,
        LinkProfile {
            bandwidth_bytes_per_sec: Some(0),
            ..p
        },
    );
    assert_eq!(
        a.try_send(
            sa,
            OutboundMessage::reliable_ordered(vec![1]),
            Timestamp::ZERO
        )
        .unwrap_err()
        .error,
        SendError::WouldBlock
    );
    a.flush(Timestamp(0));
    assert!(drain(&mut b, 10).is_empty());
    net.set_link_profile(&a, sa, p);
    a.flush(Timestamp(10));
    let times: Vec<_> = drain(&mut b, 20)
        .into_iter()
        .filter_map(|e| match e {
            TransportEvent::Message(m) => Some(m.received_at.0),
            _ => None,
        })
        .collect();
    assert_eq!(times, [10, 10, 11, 11, 12, 12, 12, 13, 13, 14]);
}
#[test]
fn burst_window_and_duplicate_budgets_follow_actual_attempts() {
    let net = SimNetwork::new(1);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let mut p = LinkProfile {
        burst_enter_ppm: 1_000_000,
        burst_loss_ppm: 1_000_000,
        burst_exit_ppm: 0,
        jitter_us: 0,
        max_send_queue_bytes: 1,
        ..LinkProfile::lan()
    };
    let (sa, _) = net.try_connect_pair(&a, &b, p, p).unwrap();
    drain(&mut b, 0);
    assert_eq!(
        a.telemetry(sa, Timestamp::ZERO).unwrap().packet_loss_ppm,
        None
    );
    let send = |a: &mut reelback_simnet::SimDriver| {
        a.try_send(
            sa,
            OutboundMessage::fast_input(vec![1], None),
            Timestamp::ZERO,
        )
        .unwrap();
        a.flush(Timestamp::ZERO);
    };
    send(&mut a);
    assert_eq!(
        a.telemetry(sa, Timestamp::ZERO).unwrap().packet_loss_ppm,
        Some(1_000_000)
    );
    p.burst_enter_ppm = 0;
    p.duplicate_ppm = 1_000_000;
    net.set_link_profile(&a, sa, p);
    send(&mut a);
    let tel = a.telemetry(sa, Timestamp::ZERO).unwrap();
    assert_eq!(tel.packet_loss_ppm, Some(500_000));
    let lane = &tel.lanes[Lane::UnreliableFast.index()];
    assert_eq!(
        (lane.queued_bytes, lane.queued_messages, lane.unacked_bytes),
        (1, 1, Some(1))
    );
    assert_eq!(drain(&mut b, 5000).len(), 1);
    send(&mut a);
    // The first copy still occupies the independent one-byte duplicate budget.
    assert_eq!(drain(&mut b, 12000).len(), 2);
    for i in 1..=128 {
        send(&mut a);
        assert_eq!(drain(&mut b, 12000 + 6000 * i).len(), 2);
    }
    assert_eq!(
        a.telemetry(sa, Timestamp::ZERO).unwrap().packet_loss_ppm,
        Some(0)
    );
}
#[test]
fn last_owner_recycles_endpoint_without_stale_delivery() {
    let net = SimNetwork::new(1);
    let mut server = net.create_endpoint();
    let p = LinkProfile::lan();
    for generation in 1..=128 {
        let client = net.create_endpoint();
        assert_eq!(client.endpoint_id(), 1);
        assert_eq!(client.endpoint_generation(), generation);
        let (sid, cid) = net.try_connect_pair(&server, &client, p, p).unwrap();
        assert_eq!(cid.generation, generation);
        let clone = client.clone();
        drop(client);
        assert!(matches!(
            &drain(&mut server, 0)[..],
            [TransportEvent::Connected { .. }]
        ));
        server
            .try_send(
                sid,
                OutboundMessage::reliable_ordered(vec![1]),
                Timestamp::ZERO,
            )
            .unwrap();
        server.flush(Timestamp::ZERO);
        drop(clone);
        assert!(server.capabilities(sid).is_none());
        assert!(matches!(
            &drain(&mut server, 0)[..],
            [TransportEvent::Disconnected { .. }]
        ));
        assert!(server.telemetry(sid, Timestamp::ZERO).is_none());
    }
    let mut unseen = Vec::new();
    for _ in 0..128 {
        let client = net.create_endpoint();
        let (sid, _) = net.try_connect_pair(&server, &client, p, p).unwrap();
        unseen.push(sid);
    }
    let events = drain(&mut server, 0);
    assert_eq!(events.len(), unseen.len());
    for (event, sid) in events.iter().zip(unseen) {
        assert!(matches!(event, TransportEvent::Disconnected {
            session, reason: reelback_core::DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
        } if *session == sid));
        assert!(server.telemetry(sid, Timestamp::ZERO).is_none());
    }
    assert!(drain(&mut server, 100000).is_empty());
}

#[test]
fn pre_poll_drop_terminates_the_registered_mux_route_without_early_messages() {
    let net = SimNetwork::new(7);
    let local = net.create_endpoint();
    let mut peer = net.create_endpoint();
    let p = LinkProfile::lan();
    let (sid, remote) = net.try_connect_pair(&local, &peer, p, p).unwrap();
    let mut mux = TransportMux::new();
    let key = mux.mount(local);
    let route = mux.register_outbound_session_for(key, sid).unwrap();
    peer.try_send(
        remote,
        OutboundMessage::reliable_ordered(vec![1]),
        Timestamp::ZERO,
    )
    .unwrap();
    peer.flush(Timestamp::ZERO);
    drop(peer);

    let mut events = Vec::new();
    let _ = mux.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    assert!(matches!(events.as_slice(), [TransportEvent::Disconnected {
        session, reason: reelback_core::DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
    }] if *session == route));
    events.clear();
    let _ = mux.poll(Timestamp(100_000), &mut events, PollBudget::default());
    assert!(events.is_empty());
    assert_ne!(mux.register_outbound_session_for(key, sid).unwrap(), route);
}

#[test]
fn mtu_and_bandwidth_updates_preserve_the_burst_loss_sequence() {
    fn received(
        change: impl FnOnce(
            &SimNetwork,
            &reelback_simnet::SimDriver,
            reelback_core::SessionId,
            LinkProfile,
        ),
    ) -> Vec<u8> {
        let net = SimNetwork::new(42);
        let mut a = net.create_endpoint();
        let mut b = net.create_endpoint();
        // Alternate lost and delivered packets so a reset inside a burst flips the sequence.
        let p = LinkProfile {
            burst_enter_ppm: 1_000_000,
            burst_exit_ppm: 1_000_000,
            burst_loss_ppm: 1_000_000,
            jitter_us: 0,
            ..LinkProfile::lan()
        };
        let (sa, _) = net.try_connect_pair(&a, &b, p, p).unwrap();
        let send = |a: &mut reelback_simnet::SimDriver, i| {
            a.try_send(
                sa,
                OutboundMessage::fast_input(vec![i], None),
                Timestamp::ZERO,
            )
            .unwrap();
            a.flush(Timestamp::ZERO);
        };
        send(&mut a, 0);
        change(&net, &a, sa, p);
        for i in 1..10 {
            send(&mut a, i);
        }
        drain(&mut b, 100_000)
            .into_iter()
            .filter_map(|ev| match ev {
                TransportEvent::Message(m) => Some(m.payload[0]),
                _ => None,
            })
            .collect()
    }
    let baseline = received(|_, _, _, _| {});
    assert_eq!(baseline, [1, 3, 5, 7, 9]);
    assert_eq!(
        received(|net, a, sa, _| {
            net.set_max_unreliable_payload(a, sa, 50).unwrap();
        }),
        baseline
    );
    assert_eq!(
        received(|net, a, sa, mut p| {
            p.bandwidth_bytes_per_sec = Some(10_000);
            assert!(net.set_link_profile(a, sa, p));
        }),
        baseline
    );
}

#[test]
fn duplicate_empty_messages_are_independently_bounded() {
    let net = SimNetwork::new(3);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let p = LinkProfile {
        duplicate_ppm: 1_000_000,
        jitter_us: 0,
        ..LinkProfile::lan()
    };
    let (sa, _) = net.try_connect_pair(&a, &b, p, p).unwrap();
    drain(&mut b, 0);
    let cap = reelback_simnet::MAX_QUEUED_MESSAGES;
    let send = |a: &mut reelback_simnet::SimDriver| {
        a.try_send(
            sa,
            OutboundMessage::fast_input(Vec::new(), None),
            Timestamp::ZERO,
        )
    };
    for _ in 0..cap {
        send(&mut a).unwrap();
    }
    a.flush(Timestamp::ZERO);
    assert_eq!(
        a.telemetry(sa, Timestamp::ZERO).unwrap().lanes[Lane::UnreliableFast.index()]
            .queued_messages,
        cap
    );
    assert_eq!(send(&mut a).unwrap_err().error, SendError::WouldBlock);
    let budget = PollBudget {
        max_events: cap * 3,
        max_bytes: 1,
    };
    let mut events = Vec::new();
    let _ = b.poll(Timestamp(5000), &mut events, budget);
    assert_eq!(events.len(), cap);
    send(&mut a).unwrap();
    a.flush(Timestamp(5000));
    events.clear();
    let _ = b.poll(Timestamp(12000), &mut events, budget);
    assert_eq!(events.len(), cap + 1);
}

#[test]
fn sliding_loss_runs() {
    use reelback_simnet::LostRunTracker;
    let mut lost = LostRunTracker::new();
    for ok in [true, false, false, false] {
        lost.observe(ok);
    }
    assert_eq!(lost.max_consecutive_lost_run(), 3);
    for _ in 0..65 {
        lost.observe(false);
    }
    assert_eq!(lost.max_consecutive_lost_run(), 64);
    for _ in 0..64 {
        lost.observe(true);
    }
    assert_eq!(lost.max_consecutive_lost_run(), 0);
}
