use super::*;
#[test]
fn wrapping_ids_skip_live_slots_and_churn_reclaims_both_sides() -> Result<(), ConnectError> {
    let net = SimNetwork::new(9);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let p = LinkProfile::lan();
    let first = net.try_connect_pair(&a, &b, p, p)?;
    net.world
        .borrow_mut()
        .endpoints
        .first_mut()
        .ok_or(ConnectError::InvalidEndpoint)?
        .ids = SessionIdAllocator::with_start(u32::MAX, 7);
    let last = net.try_connect_pair(&a, &b, p, p)?;
    let wrapped = net.try_connect_pair(&a, &b, p, p)?;
    assert_eq!(last.0, SessionId::new(u32::MAX, 7));
    assert_eq!(wrapped.0, SessionId::new(2, 8));
    let mut events = Vec::new();
    for (sa, sb) in [first, last, wrapped] {
        assert!(
            a.try_send(
                sa,
                OutboundMessage::reliable_ordered(alloc::vec![1]),
                Timestamp::ZERO,
            )
            .is_ok()
        );
        a.flush(Timestamp::ZERO);
        a.disconnect(sa, DisconnectReason::LocalClose(1));
        b.disconnect(sb, DisconnectReason::LocalClose(2));
    }
    for driver in [&mut a, &mut b] {
        let _ = driver.poll(
            Timestamp::from_millis(100),
            &mut events,
            PollBudget {
                max_events: 20,
                max_bytes: 0,
            },
        );
    }
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, TransportEvent::Disconnected { .. }))
            .count(),
        6
    );
    assert!(
        net.world
            .borrow()
            .endpoints
            .iter()
            .all(|ep| ep.links.is_empty() && ep.inbox.is_empty())
    );
    Ok(())
}

#[test]
fn zero_mtu_rejects_empty_fast_message_with_unsupported_lane() -> Result<(), ConnectError> {
    let net = SimNetwork::new(42);
    let mut a = net.create_endpoint();
    let b = net.create_endpoint();
    let mut p = LinkProfile::lan();
    p.max_unreliable_payload = 0;
    let (sa, _sb) = net.try_connect_pair(&a, &b, p, p)?;
    let err = a
        .try_send(
            sa,
            OutboundMessage::fast_input(alloc::vec![], None),
            Timestamp::ZERO,
        )
        .err();
    assert_eq!(err.map(|e| e.error), Some(SendError::UnsupportedLane));
    Ok(())
}

#[test]
fn ordered_and_gameplay_lanes_are_independent_and_telemetry_populates_bandwidth_and_queue_delay()
-> Result<(), ConnectError> {
    let net = SimNetwork::new(7);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let mut p = LinkProfile::lan();
    p.one_way_latency_us = 20_000;
    p.jitter_us = 0;
    p.bandwidth_bytes_per_sec = Some(100_000);
    // Drop first packet on ReliableOrdered (simulated retransmit adds 2*RTT = 40ms), keep gameplay clean.
    p.random_loss_ppm = 1_000_000;
    let (sa, _sb) = net.try_connect_pair(&a, &b, p, LinkProfile::lan())?;
    let mut evs = Vec::new();
    let _ = a.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
    let _ = b.poll(Timestamp::ZERO, &mut evs, PollBudget::default());

    // Send 10 KiB on ReliableOrdered (100ms serialization + loss retransmit = delayed far out).
    a.try_send(
        sa,
        OutboundMessage::reliable_ordered(alloc::vec![1; 10_000]),
        Timestamp::ZERO,
    )
    .unwrap();
    a.flush(Timestamp::ZERO);

    // Switch link to lossless and send a tiny gameplay RPC at t=5ms:
    // gameplay_tail_at is independent of ordered_tail_at!
    p.random_loss_ppm = 0;
    assert!(net.set_link_profile(&a, sa, p));
    a.try_send(
        sa,
        OutboundMessage::reliable_gameplay(b"rpc".to_vec()),
        Timestamp::from_millis(5),
    )
    .unwrap();
    a.flush(Timestamp::from_millis(5));

    // Telemetry must expose estimated_bandwidth_bps and non-zero queue_delay_us under backlog!
    let tel = a.telemetry(sa, Timestamp::from_millis(5)).unwrap();
    assert_eq!(tel.estimated_bandwidth_bps, Some(800_000));
    assert!(tel.queue_delay_us.unwrap_or(0) > 50_000);

    // At t=125ms, gameplay RPC (depart ~100ms + 20ms = 120ms) delivers BEFORE ReliableOrdered
    // (depart 100ms + 20ms + 40ms loss retransmit = 160ms) -> ZERO HoL between ordered lanes!
    evs.clear();
    let _ = b.poll(Timestamp::from_millis(125), &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(
        e,
        TransportEvent::Message(m)
            if m.lane == Lane::ReliableOrderedGameplay && m.payload == b"rpc"
    )));
    assert!(!evs.iter().any(|e| matches!(
        e,
        TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered
    )));

    // At t=200ms, ReliableOrdered arrives and acked_bandwidth_bps is populated!
    evs.clear();
    let _ = b.poll(Timestamp::from_millis(200), &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(
        e,
        TransportEvent::Message(m) if m.lane == Lane::ReliableOrdered
    )));
    let tel2 = a.telemetry(sa, Timestamp::from_millis(200)).unwrap();
    assert!(tel2.acked_bandwidth_bps.unwrap_or(0) > 0);
    assert_eq!(tel2.queue_delay_us, Some(0));
    Ok(())
}

#[test]
fn sim_packet_link_is_deterministic_and_enforces_mtu_loss_reorder_and_duplication() {
    let mut profile = LinkProfile::bad_wifi_chaos();
    profile.max_unreliable_payload = 64;
    let run = || {
        let mut link = SimPacketLink::new(0xDEAD_BEEF, profile);
        let mut received = Vec::new();
        // Oversized packet rejected by MTU.
        assert!(!link.send(alloc::vec![0xFF; 65], Timestamp::ZERO));
        for i in 0..40u8 {
            let now = Timestamp::from_millis(u64::from(i) * 10);
            let _ = link.send(alloc::vec![i; 16], now);
            link.poll_delivered(now, &mut received);
        }
        link.poll_delivered(Timestamp::from_millis(5_000), &mut received);
        (received, link.dropped_count(), link.loss_ppm())
    };
    let (r1, d1, l1) = run();
    let (r2, d2, l2) = run();
    assert_eq!(r1, r2);
    assert_eq!(d1, d2);
    assert_eq!(l1, l2);
    assert!(d1 >= 1);
    assert!(!r1.is_empty());
    assert!(l1.is_some());
}
