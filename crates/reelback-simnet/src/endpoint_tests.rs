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

    // Zero MTU rejects even empty datagrams.
    let mut zero_mtu = LinkProfile::lan();
    zero_mtu.max_unreliable_payload = 0;
    let mut link0 = SimPacketLink::new(1, zero_mtu);
    assert!(!link0.send(Vec::new(), Timestamp::ZERO));

    // In-flight byte ceiling enforced by `max_send_queue_bytes`.
    let mut tiny_q = LinkProfile::lan();
    tiny_q.jitter_us = 0;
    tiny_q.max_send_queue_bytes = 24;
    let mut q_link = SimPacketLink::new(2, tiny_q);
    assert!(q_link.send(alloc::vec![1; 16], Timestamp::ZERO));
    assert!(!q_link.send(alloc::vec![2; 16], Timestamp::ZERO));
    let mut drained = Vec::new();
    q_link.poll_delivered(Timestamp::from_millis(50), &mut drained);
    assert_eq!(drained.len(), 1);
    assert!(q_link.send(alloc::vec![3; 16], Timestamp::from_millis(50)));

    // Deterministic reorder: packet 0 delayed by reorder_extra_delay_us arrives AFTER packet 1.
    let mut reorder_p = LinkProfile::lan();
    reorder_p.jitter_us = 0;
    reorder_p.one_way_latency_us = 10_000;
    reorder_p.reorder_ppm = 1_000_000;
    reorder_p.reorder_extra_delay_us = 30_000;
    let mut r_link = SimPacketLink::new(3, reorder_p);
    assert!(r_link.send(alloc::vec![0], Timestamp::ZERO));
    reorder_p.reorder_ppm = 0;
    r_link.set_profile(reorder_p);
    assert!(r_link.send(alloc::vec![1], Timestamp::from_millis(5)));
    let mut reordered = Vec::new();
    r_link.poll_delivered(Timestamp::from_millis(100), &mut reordered);
    assert_eq!(reordered, alloc::vec![alloc::vec![1], alloc::vec![0]]);

    // Deterministic duplication + set_profile loss change resets stuck burst-loss state.
    let mut burst_p = LinkProfile::lan();
    burst_p.jitter_us = 0;
    burst_p.burst_enter_ppm = 1_000_000;
    burst_p.burst_exit_ppm = 0;
    burst_p.burst_loss_ppm = 1_000_000;
    let mut b_link = SimPacketLink::new(4, burst_p);
    assert!(!b_link.send(alloc::vec![0xAA], Timestamp::ZERO));
    let mut dup_p = LinkProfile::lan();
    dup_p.jitter_us = 0;
    dup_p.duplicate_ppm = 1_000_000;
    b_link.set_profile(dup_p);
    assert!(b_link.send(alloc::vec![0xBB], Timestamp::from_millis(10)));
    let mut dups = Vec::new();
    b_link.poll_delivered(Timestamp::from_millis(100), &mut dups);
    assert_eq!(dups, alloc::vec![alloc::vec![0xBB], alloc::vec![0xBB]]);
}

#[test]
fn aborted_packets_do_not_credit_acked_bandwidth_and_late_connect_scales_accurately()
-> Result<(), ConnectError> {
    let net = SimNetwork::new(11);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let mut clock = net.create_endpoint();
    // Advance network clock to t = 10s BEFORE connecting the pair.
    clock.flush(Timestamp::from_millis(10_000));
    let mut p = LinkProfile::lan();
    p.one_way_latency_us = 10_000;
    p.jitter_us = 0;
    let (sa, _sb) = net.try_connect_pair(&a, &b, p, p)?;
    let t0 = Timestamp::from_millis(10_000);
    let _ = a.poll(t0, &mut Vec::new(), PollBudget::default());
    let _ = b.poll(t0, &mut Vec::new(), PollBudget::default());

    // Deliver 10 KiB within 200ms after connecting at t=10s -> goodput must be >= 80_000 bps!
    a.try_send(
        sa,
        OutboundMessage::reliable_ordered(alloc::vec![1; 10_000]),
        t0,
    )
    .unwrap();
    a.flush(t0);
    let t1 = Timestamp::from_millis(10_200);
    let mut evs = Vec::new();
    let _ = b.poll(t1, &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(e, TransportEvent::Message(_))));
    let bps = a
        .telemetry(sa, t1)
        .and_then(|t| t.acked_bandwidth_bps)
        .unwrap_or(0);
    assert!(
        bps >= 300_000,
        "late-connect goodput unexpectedly low: {bps}"
    );

    // Now send 50 KiB on a fresh pair and immediately abort_disconnect -> 0 acked goodput!
    let (sa2, _sb2) = net.try_connect_pair(&a, &b, p, p)?;
    a.try_send(
        sa2,
        OutboundMessage::reliable_ordered(alloc::vec![2; 50_000]),
        t1,
    )
    .unwrap();
    a.flush(t1);
    let before_abort_bps = a.telemetry(sa2, t1).and_then(|t| t.acked_bandwidth_bps);
    assert_eq!(before_abort_bps, None);
    a.abort_disconnect(sa2, DisconnectReason::LocalClose(1));
    let _ = b.poll(
        Timestamp::from_millis(11_000),
        &mut Vec::new(),
        PollBudget::default(),
    );
    assert!(a.telemetry(sa2, Timestamp::from_millis(11_000)).is_none());
    Ok(())
}

#[test]
fn would_block_fast_send_preserves_latest_snapshots_atomically_in_simnet()
-> Result<(), ConnectError> {
    let net = SimNetwork::new(13);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let mut p = LinkProfile::lan();
    p.jitter_us = 0;
    p.max_send_queue_bytes = 32;
    let (sa, _sb) = net.try_connect_pair(&a, &b, p, p)?;
    let _ = b.poll(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());
    a.try_send(
        sa,
        OutboundMessage::fast_input(alloc::vec![1; 24], None),
        Timestamp::ZERO,
    )
    .unwrap();
    a.try_send(
        sa,
        OutboundMessage::fast_snapshot(alloc::vec![2; 8], None),
        Timestamp::ZERO,
    )
    .unwrap();
    // 16B input cannot fit even if the 8B snapshot were dropped (24 + 16 > 32) -> must NOT drop it!
    let err = a
        .try_send(
            sa,
            OutboundMessage::fast_input(alloc::vec![3; 16], None),
            Timestamp::ZERO,
        )
        .unwrap_err();
    assert_eq!(err.error, SendError::WouldBlock);
    let tel = a.telemetry(sa, Timestamp::ZERO).unwrap();
    assert_eq!(tel.lanes[Lane::UnreliableLatest.index()].queued_messages, 1);
    assert_eq!(tel.application_drops, 0);
    a.flush(Timestamp::ZERO);
    let mut evs = Vec::new();
    let _ = b.poll(Timestamp::from_millis(100), &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(
        e,
        TransportEvent::Message(m) if m.lane == Lane::UnreliableLatest && m.payload == [2; 8]
    )));
    Ok(())
}

#[test]
fn dynamic_reliable_fallback_toggle_preserves_gameplay_and_ordered_fifo() -> Result<(), ConnectError>
{
    let net = SimNetwork::new(17);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let mut p = LinkProfile::lan();
    p.one_way_latency_us = 20_000;
    p.jitter_us = 0;
    p.random_loss_ppm = 1_000_000; // Forces delayed retransmit (+40ms) on first gameplay message.
    let (sa, _sb) = net.try_connect_pair(&a, &b, p, LinkProfile::lan())?;
    let _ = b.poll(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());

    a.try_send(
        sa,
        OutboundMessage::reliable_gameplay(b"gp-1".to_vec()),
        Timestamp::ZERO,
    )
    .unwrap();
    a.flush(Timestamp::ZERO);

    // Switch dynamically into reliable_fallback_mode with 0% loss -> gp-2 must NOT overtake gp-1!
    p.random_loss_ppm = 0;
    p.reliable_fallback_mode = true;
    assert!(net.set_link_profile(&a, sa, p));
    a.try_send(
        sa,
        OutboundMessage::reliable_gameplay(b"gp-2".to_vec()),
        Timestamp::from_millis(5),
    )
    .unwrap();
    a.flush(Timestamp::from_millis(5));

    // Switch back out of reliable_fallback_mode -> gp-3 must NOT overtake gp-2!
    p.reliable_fallback_mode = false;
    assert!(net.set_link_profile(&a, sa, p));
    a.try_send(
        sa,
        OutboundMessage::reliable_gameplay(b"gp-3".to_vec()),
        Timestamp::from_millis(10),
    )
    .unwrap();
    a.flush(Timestamp::from_millis(10));

    let mut evs = Vec::new();
    let _ = b.poll(Timestamp::from_millis(200), &mut evs, PollBudget::default());
    let received: Vec<&[u8]> = evs
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Message(m) if m.lane == Lane::ReliableOrderedGameplay => {
                Some(m.payload.as_slice())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        received,
        alloc::vec![&b"gp-1"[..], &b"gp-2"[..], &b"gp-3"[..]]
    );
    Ok(())
}

#[test]
fn wave_b5_simnet_goodput_zero_queue_and_remote_closing_oracles() -> Result<(), ConnectError> {
    let net = SimNetwork::new(29);
    let mut a = net.create_endpoint();
    let mut b = net.create_endpoint();
    let mut p = LinkProfile::lan();
    p.one_way_latency_us = 200_000;
    p.jitter_us = 0;
    let (sa, sb) = net.try_connect_pair(&a, &b, p, p)?;

    // 1. Cold-start idle link reports acked_bandwidth_bps == None (not Some(0)).
    assert_eq!(
        a.telemetry(sa, Timestamp::from_millis(500))
            .and_then(|t| t.acked_bandwidth_bps),
        None
    );

    // 2. Observable RemoteClosing stale-drop does NOT credit acked_bandwidth_bps on sender!
    a.try_send(
        sa,
        OutboundMessage::reliable_ordered(alloc::vec![7; 40_000]),
        Timestamp::ZERO,
    )
    .unwrap();
    a.flush(Timestamp::ZERO);
    // B closes at 50ms -> RemoteClosing won't reach A until 250ms, while A's packet arrives at B at 200ms!
    let _ = b.poll(
        Timestamp::from_millis(50),
        &mut Vec::new(),
        PollBudget::default(),
    );
    b.disconnect(sb, DisconnectReason::LocalClose(4));
    // B polls at 210ms -> A's 40 KiB payload is stale-dropped on closed session sb!
    let mut b_evs = Vec::new();
    let _ = b.poll(
        Timestamp::from_millis(210),
        &mut b_evs,
        PollBudget::default(),
    );
    assert!(
        !b_evs
            .iter()
            .any(|e| matches!(e, TransportEvent::Message(_)))
    );
    // A's session is STILL live at 210ms and MUST report None (no phantom goodput from dropped msg)!
    let a_tel = a.telemetry(sa, Timestamp::from_millis(210)).unwrap();
    assert_eq!(a_tel.acked_bandwidth_bps, None);

    // 2b. Cold-start after 5s idle does NOT inject a fake 0 bps previous window!
    let (sa3, _sb3) = net.try_connect_pair(&a, &b, p, p)?;
    assert_eq!(
        a.telemetry(sa3, Timestamp::from_millis(5_000))
            .and_then(|t| t.acked_bandwidth_bps),
        None
    );
    a.try_send(
        sa3,
        OutboundMessage::reliable_ordered(alloc::vec![9; 10_000]),
        Timestamp::from_millis(5_000),
    )
    .unwrap();
    a.flush(Timestamp::from_millis(5_000));
    let _ = b.poll(
        Timestamp::from_millis(5_210),
        &mut Vec::new(),
        PollBudget::default(),
    );
    a.try_send(
        sa3,
        OutboundMessage::reliable_ordered(alloc::vec![9; 10_000]),
        Timestamp::from_millis(5_210),
    )
    .unwrap();
    a.flush(Timestamp::from_millis(5_210));
    let _ = b.poll(
        Timestamp::from_millis(5_420),
        &mut Vec::new(),
        PollBudget::default(),
    );
    let cold_bps = a
        .telemetry(sa3, Timestamp::from_millis(5_420))
        .and_then(|t| t.acked_bandwidth_bps)
        .unwrap_or(0);
    assert!(
        cold_bps >= 700_000,
        "5s-idle cold-start burst must not be halved by synthetic 0 bps window: {cold_bps}"
    );

    // 3. SimPacketLink::send with max_send_queue_bytes == 0 matches SimDriver: rejects non-empty
    // datagrams and suppresses duplicates when shrunk dynamically to 0!
    let mut zero_q = LinkProfile::lan();
    zero_q.max_send_queue_bytes = 0;
    let mut link = SimPacketLink::new(31, zero_q);
    assert!(!link.send(b"a".to_vec(), Timestamp::ZERO));
    assert!(!link.send(b"hi".to_vec(), Timestamp::ZERO));
    let mut non_zero = LinkProfile::lan();
    non_zero.max_send_queue_bytes = 64;
    non_zero.duplicate_ppm = 1_000_000;
    link.set_profile(non_zero);
    assert!(link.send(b"ok".to_vec(), Timestamp::ZERO));
    link.set_profile(zero_q);
    assert!(!link.send(b"blocked".to_vec(), Timestamp::from_millis(1)));
    Ok(())
}
