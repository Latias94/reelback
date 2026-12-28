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
