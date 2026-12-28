//! Black-box transport contract and lifecycle tests.
use reelback_core::{
    transport_framing::{auth_close::*, dual_limit, wt},
    *,
};
const A: SessionId = SessionId::new(1, 1);
const B: SessionId = SessionId::new(2, 1);
fn msg(session: SessionId, lane: Lane, len: usize) -> TransportEvent {
    TransportEvent::Message(InboundMessage {
        session,
        lane,
        payload: vec![0; len],
        received_at: Timestamp::ZERO,
    })
}
fn terminal(session: SessionId) -> TransportEvent {
    TransportEvent::Disconnected {
        session,
        reason: DisconnectReason::TimedOut,
    }
}
#[test]
fn pressure_reserves_control_and_sibling_quota_and_preserves_fifo() {
    let mut queue = BoundedEventQueue::new(2, 1, 2);
    queue.push(msg(A, Lane::UnreliableFast, 1)).unwrap();
    let evicted = queue.push(msg(A, Lane::ReliableBulk, 7)).unwrap().unwrap();
    assert_eq!(evicted.lane, Lane::UnreliableFast);
    assert!(matches!(
        queue.push(msg(A, Lane::ReliableOrdered, 1)),
        Err((IngressError::CloseSession(A), _))
    ));
    assert!(matches!(
        queue.push(msg(A, Lane::UnreliableFast, 1)),
        Err((IngressError::FastDropped, _))
    ));
    queue.push(msg(B, Lane::ReliableOrdered, 2)).unwrap();
    queue.push(terminal(A)).unwrap();
    queue.push(terminal(B)).unwrap();
    assert_eq!(
        queue.push(terminal(B)),
        Err((IngressError::ControlFull, terminal(B)))
    );
    let mut out = vec![];
    let result = queue.drain_with_budget(
        PollBudget {
            max_bytes: 2,
            max_events: 2,
        },
        &mut out,
    );
    assert_eq!(result.blocked_event_min_bytes, Some(7));
    assert_eq!(result.next_wakeup, None);
    assert_eq!(out, [msg(B, Lane::ReliableOrdered, 2), terminal(B)]);
    out.clear();
    let _ = queue.drain_with_budget(PollBudget::default(), &mut out);
    assert_eq!(out, [msg(A, Lane::ReliableBulk, 7), terminal(A)]);
    assert!(queue.is_empty());
}
fn limits(session: SessionId, revision: u32, mtu: usize) -> TransportEvent {
    TransportEvent::PayloadLimitsChanged {
        session,
        limits: PayloadLimits {
            revision,
            max_unreliable_payload: mtu,
            ..Default::default()
        },
    }
}
#[test]
fn limits_coalesce_in_place_even_when_all_three_budgets_are_full() {
    let mut q = BoundedEventQueue::new(1, 1, 2);
    let connected = TransportEvent::Connected {
        session: A,
        peer_id: None,
        capabilities: TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
            bulk: BulkCapability::ReliableOrdered,
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
            native_telemetry: false,
            encrypted: true,
        },
        limits: PayloadLimits::default(),
    };
    q.push(connected.clone()).unwrap();
    q.push(limits(A, 2, 1100)).unwrap();
    assert!(q.can_accept_data(A));
    let fast = msg(A, Lane::UnreliableFast, 7);
    q.push(fast.clone()).unwrap();
    assert_eq!(q.push(limits(B, 3, 900)), Ok(None));
    q.push(terminal(B)).unwrap();
    let extra = limits(SessionId::new(3, 1), 1, 600);
    assert_eq!(
        q.push(extra.clone()),
        Err((IngressError::ControlFull, extra))
    );
    for revision in [10, 2, 0] {
        assert_eq!(q.push(limits(A, revision, 800)), Ok(None));
    }
    assert_eq!((q.len(), q.data_len(), q.control_len()), (5, 1, 2));
    let mut out = vec![];
    let _ = q.drain_with_budget(PollBudget::default(), &mut out);
    assert_eq!(
        out,
        [
            connected,
            limits(A, 12, 800),
            fast,
            limits(B, 3, 900),
            terminal(B)
        ]
    );
    assert_eq!((q.len(), q.data_len(), q.control_len()), (0, 0, 0));
}
#[test]
fn push_message_rejects_without_eviction_when_shrunk_window_is_already_exceeded() {
    let mut q = BoundedEventQueue::new(4, 4, 2);
    for _ in 0..3 {
        q.push_message(
            InboundMessage {
                session: A,
                lane: Lane::UnreliableFast,
                payload: vec![1],
                received_at: Timestamp::ZERO,
            },
            4,
        )
        .unwrap();
    }
    let res = q.push_message(
        InboundMessage {
            session: A,
            lane: Lane::ReliableOrdered,
            payload: vec![2],
            received_at: Timestamp::ZERO,
        },
        1,
    );
    assert!(matches!(res, Err((IngressError::CloseSession(A), _))));
    assert_eq!(q.data_len(), 3);
}
#[test]
fn reliable_replay_credits_ignore_limits_at_local_and_global_capacity() {
    let mut q = BoundedEventQueue::new(2, 1, 2);
    let a = msg(A, Lane::ReliableBulk, 7);
    let b = msg(B, Lane::ReliableOrdered, 2);
    q.push(a.clone()).unwrap();
    assert!(!q.can_accept_data(A) && q.can_accept_data(B));
    q.push(b.clone()).unwrap();
    assert!(!q.can_accept_data(SessionId::new(3, 1)));
    for revision in [u32::MAX - 1, 0, 0] {
        assert_eq!(q.push(limits(A, revision, 700)), Ok(None));
    }
    let mut out = vec![];
    let result = q.drain_with_budget(
        PollBudget {
            max_bytes: 2,
            ..Default::default()
        },
        &mut out,
    );
    assert_eq!(out, [b]);
    assert_eq!(result.blocked_event_min_bytes, Some(7));
    assert!(!q.can_accept_data(A) && q.can_accept_data(B));
    out.clear();
    let _ = q.drain_with_budget(PollBudget::default(), &mut out);
    assert_eq!(out, [a, limits(A, u32::MAX, 700)]);
}
#[test]
fn early_handshake_frames_share_both_budgets() {
    for (max, cap) in [(1, 256 * 1024), (200_000, 400_000)] {
        let mut buffer = EarlyFrameBuffer::new(max);
        buffer.push(1, vec![0; cap]).unwrap();
        assert!(buffer.push(0, vec![0]).is_err());
        for lane in 1..MAX_EARLY_FRAMES {
            buffer.push(lane, vec![]).unwrap();
        }
        assert!(buffer.push(2, vec![]).is_err());
        assert_eq!(buffer.pop_front().unwrap().1.len(), cap);
        buffer.push(0, vec![0; cap]).unwrap();
        for lane in 1..MAX_EARLY_FRAMES {
            assert_eq!(buffer.pop_front(), Some((lane, vec![])));
        }
        assert_eq!(buffer.pop_front().unwrap().0, 0);
        assert!(buffer.is_empty());
    }
}
#[test]
fn ewma_handles_extremes() {
    let mut r = RttSmoother::default();
    assert_eq!(r.smoothed_us(), None);
    assert_eq!(r.observe(8), 8);
    assert_eq!(r.observe(17), 9);
    for sample in [u64::MAX, u64::MAX, 0, 1] {
        let old = r.smoothed_us().unwrap();
        assert_eq!(
            r.observe(sample),
            ((u128::from(old) * 7 + u128::from(sample)) / 8) as u64
        );
    }
}
#[test]
fn zero_double_arq_checks_each_owner() {
    use ReliabilityOwner::*;
    for a in [None, Native, Software] {
        for b in [None, Native, Software] {
            for c in [None, Native, Software] {
                let mut caps = TransportCapabilities {
                    unreliable: UnreliableCapability::ReliableFallback,
                    bulk: BulkCapability::ReliableOrdered,
                    reliability_owner: [a, b, c],
                    native_telemetry: false,
                    encrypted: false,
                };
                assert_eq!(
                    caps.obeys_zero_double_arq(),
                    a != Software && b == Native && c == Native
                );
                caps.unreliable = UnreliableCapability::Datagram;
                assert_eq!(caps.obeys_zero_double_arq(), a != Software);
            }
        }
    }
}
#[test]
fn outbound_errors_retain_payload_before_expiration() {
    let mut limits = PayloadLimits {
        max_unreliable_payload: 0,
        max_reliable_message: 1,
        ..Default::default()
    };
    let msg = OutboundMessage::fast_input(vec![1], Some(Timestamp(1)));
    let send = |l, t| validate_outbound_send(l, msg.clone(), Timestamp(t));
    assert_eq!(
        send(limits, 2).unwrap_err().error,
        SendError::UnsupportedLane
    );
    limits.max_unreliable_payload = 1;
    assert_eq!(send(limits, 2), Ok(OutboundSendDisposition::ExpiredDrop));
    assert_eq!(
        send(limits, 1),
        Ok(OutboundSendDisposition::Send(msg.clone()))
    );
    for msg in [
        OutboundMessage::reliable_bulk(vec![2; 2]),
        OutboundMessage::reliable_ordered(vec![2; 2]),
    ] {
        assert_eq!(
            validate_outbound_send(limits, msg.clone(), Timestamp(4)),
            Err(RejectedMessage {
                message: msg,
                error: SendError::TooLarge {
                    actual: 2,
                    maximum: 1
                }
            })
        );
    }
}
#[test]
fn auth_close_is_directional_and_decimal() {
    for code in [0, 401, 0x5343, u16::MAX] {
        let raw = encode_auth_close_reason(code);
        assert_eq!(decode_auth_close_reason(&raw, true), Some(code));
        assert_eq!(decode_auth_close_reason(&raw, false), None);
    }
    for invalid in [
        "AUTH:",
        "AUTH:+4",
        "AUTH:-1",
        "AUTH: 4",
        "AUTH:١",
        "AUTH:1\n",
        "AUTH:65536",
        "auth:42",
    ] {
        assert_eq!(decode_auth_close_reason(invalid, true), None);
    }
}
#[test]
fn wire_handshake_golden_vectors() {
    let request = wt::encode_handshake_request(2, 0x01020304, &[9]).unwrap();
    assert_eq!(request, [0, 0, 0, 9, 1, 0, 1, 2, 1, 2, 3, 4, 9]);
    assert_eq!(
        wt::encode_handshake_ok(2, 0x01020304).unwrap(),
        [0, 0, 0, 8, 2, 0, 1, 2, 1, 2, 3, 4]
    );
    assert_eq!(
        wt::encode_handshake_reject(401, "a").unwrap(),
        [0, 0, 0, 4, 3, 1, 145, 97]
    );
    assert_eq!(
        dual_limit::encode_handshake_request(0x01020304, 1200, &[9]).unwrap(),
        [1, 0, 1, 1, 2, 3, 4, 0, 0, 4, 176, 9]
    );
    assert_eq!(
        dual_limit::encode_handshake_ok(0x01020304, 1200),
        [2, 0, 1, 1, 2, 3, 4, 0, 0, 4, 176]
    );
    assert_eq!(
        dual_limit::encode_handshake_reject(401, "a"),
        [3, 1, 145, 97]
    );
}
use std::cell::Cell;
const ROUTE: CandidateSpec = CandidateSpec::new("memory", 1);
const FAULT: DisconnectReason = DisconnectReason::TransportFault(17);
const ZERO: PollBudget = PollBudget {
    max_events: 0,
    max_bytes: 0,
};
#[test]
fn cancellation_before_admission_does_not_invoke_the_hook_or_consume_a_slot() {
    let mut server = InMemoryServerDriver::new(
        InMemoryConfig {
            max_sessions: 1,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let mut cancelled = server.connect_local_client(vec![]);
    let id = cancelled.session_id();
    let reason = DisconnectReason::LocalClose(12);
    cancelled.disconnect(id, reason);
    let next = server.connect_local_client(vec![]);
    let mut out = Vec::new();
    let budget = PollBudget {
        max_events: 1,
        max_bytes: 0,
    };
    let result = server.poll(Timestamp(1), &mut out, budget);
    assert!(!result.has_pending_work);
    assert!(
        matches!(out.as_slice(), [TransportEvent::Connected { session, peer_id: Some(PeerId(1)), .. }] if *session == next.session_id())
    );
    out.clear();
    let _ = cancelled.poll(Timestamp(2), &mut out, budget);
    assert_eq!(
        out,
        [TransportEvent::Disconnected {
            session: id,
            reason
        }]
    );
}

#[test]
fn sync_failures_are_bounded_and_never_invent_sessions() {
    for fault in [FAULT, DisconnectReason::AuthRejected(401)] {
        let calls = Cell::new(0);
        let mut driver =
            FallbackTransportDriver::new(vec![ROUTE; 300], ReconnectPolicy::no_reconnect(), |i| {
                assert_eq!(i, calls.get());
                calls.set(i + 1);
                Err(fault)
            })
            .unwrap();
        let mut out = vec![];
        for budget in [ZERO, PollBudget::default()] {
            let _ = driver.poll(Timestamp(0), &mut out, budget);
        }
        assert!(out.is_empty());
        assert_eq!(driver.last_failure(), Some(fault));
        assert_eq!(calls.get(), if fault == FAULT { 300 } else { 1 });
        assert_eq!(
            driver.stop_reason(),
            Some(if fault == FAULT {
                FallbackStopReason::Exhausted
            } else {
                FallbackStopReason::AuthRejected(401)
            })
        );
    }
}
#[test]
fn dial_abort_and_deadline_are_fenced_even_under_zero_budget() {
    for cancel_at in [0, 1, 2] {
        let mut server =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let conn = server.connector();
        let calls = Cell::new(0);
        let mut driver =
            FallbackTransportDriver::new(vec![ROUTE; 2], ReconnectPolicy::default(), |index| {
                calls.set(calls.get() + 1);
                if index == 1 {
                    return Err(FAULT);
                }
                Ok(Box::new(conn.connect_local_client(vec![])))
            })
            .unwrap();
        let mut out = vec![];
        if cancel_at > 0 {
            let result = driver.poll(Timestamp(0), &mut out, ZERO);
            assert_eq!(result.next_wakeup, Some(Timestamp(1000)));
            let _ = server.poll(Timestamp(1), &mut vec![], PollBudget::default());
        }
        if cancel_at > 1 {
            let result = driver.poll(Timestamp(1000), &mut out, ZERO);
            assert!(result.next_wakeup.is_some());
            assert_eq!(calls.get(), 2);
        }
        driver.cancel();
        driver.cancel();
        let _ = driver.poll(Timestamp(u64::MAX), &mut out, PollBudget::default());
        assert!(out.is_empty());
        assert_eq!(calls.get(), cancel_at.min(2));
        assert_eq!(
            driver.stop_reason(),
            Some(FallbackStopReason::LocalCancelled)
        );
    }
}
#[test]
fn rapid_drops_escalate_stable_sessions_restore_cycles_and_terminal_is_ordered() {
    let mut server =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = server.connector();
    let calls = Cell::new(0);
    let mut driver = FallbackTransportDriver::new(
        vec![ROUTE],
        ReconnectPolicy {
            initial_backoff_us: 10,
            max_backoff_us: 100,
            max_cycles: Some(2),
            jitter_permille: 0,
            reset_cycle_after_connected_us: 50,
            ..Default::default()
        },
        |_| {
            calls.set(calls.get() + 1);
            Ok(Box::new(conn.connect_local_client(vec![])))
        },
    )
    .unwrap();
    let mut output = vec![];
    let mut now = Timestamp::ZERO;
    for (i, (lifetime, delay)) in [(1, 10), (1, 20), (50, 10), (1, 20), (1, 0)]
        .into_iter()
        .enumerate()
    {
        let _ = driver.poll(now, &mut output, ZERO);
        let mut incoming = vec![];
        let _ = server.poll(now, &mut incoming, PollBudget::default());
        let id = incoming.last().unwrap().session_id();
        let _ = driver.poll(now, &mut output, PollBudget::default());
        let external = output.last().unwrap().session_id();
        assert!(matches!(
            output.as_slice(),
            [TransportEvent::Connected { .. }]
        ));
        output.clear();
        server
            .try_send(id, OutboundMessage::reliable_ordered(vec![1; 4]), now)
            .unwrap();
        server.disconnect(id, FAULT);
        now = now.saturating_add_micros(lifetime);
        let result = driver.poll(
            now,
            &mut output,
            PollBudget {
                max_events: 1,
                max_bytes: 4,
            },
        );
        assert!(result.has_pending_work);
        assert!(matches!(output.as_slice(), [TransportEvent::Message(_)]));
        output.clear();
        let _ = driver.poll(now, &mut output, ZERO);
        assert_eq!(calls.get(), i + 1);
        let result = driver.poll(
            now,
            &mut output,
            PollBudget {
                max_events: 1,
                max_bytes: 0,
            },
        );
        assert_eq!(
            output,
            [TransportEvent::Disconnected {
                session: external,
                reason: FAULT
            }]
        );
        output.clear();
        now = now.saturating_add_micros(delay);
        assert_eq!(result.next_wakeup, (delay != 0).then_some(now));
    }
    assert_eq!(driver.stop_reason(), Some(FallbackStopReason::Exhausted));
}
#[test]
fn seeded_jitter_is_deterministic_capped_and_stops_at_clock_saturation() {
    let sample = |jitter_seed| {
        let mut d = FallbackTransportDriver::new(
            vec![ROUTE],
            ReconnectPolicy {
                jitter_seed,
                max_cycles: None,
                ..Default::default()
            },
            |_| Err(FAULT),
        )
        .unwrap();
        let mut now = Timestamp::ZERO;
        let mut delays = vec![];
        for i in 0..20 {
            let base = (500_000u64 << i).min(15_000_000);
            let next = d
                .poll(now, &mut vec![], PollBudget::default())
                .next_wakeup
                .unwrap();
            let delay = next.saturating_sub(now);
            assert!((base * 8 / 10..=(base * 12 / 10).min(15_000_000)).contains(&delay));
            delays.push(delay);
            now = next;
        }
        let _ = d.poll(Timestamp(u64::MAX), &mut vec![], PollBudget::default());
        assert_eq!(d.stop_reason(), Some(FallbackStopReason::Exhausted));
        delays
    };
    assert_eq!(sample(7), sample(7));
    assert_ne!(sample(7), sample(8));
}
#[test]
fn clean_remote_close_and_post_connect_auth_are_terminal() {
    for (reason, stop) in [
        (
            DisconnectReason::LocalClose(4),
            FallbackStopReason::RemoteClosed(4),
        ),
        (
            DisconnectReason::AuthRejected(401),
            FallbackStopReason::AuthRejected(401),
        ),
    ] {
        let mut server =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let conn = server.connector();
        let mut d =
            FallbackTransportDriver::new(vec![ROUTE; 2], ReconnectPolicy::default(), |_| {
                Ok(Box::new(conn.connect_local_client(vec![])))
            })
            .unwrap();
        let _ = d.poll(Timestamp::ZERO, &mut vec![], ZERO);
        let mut out = vec![];
        let _ = server.poll(Timestamp::ZERO, &mut out, PollBudget::default());
        server.disconnect(out.first().unwrap().session_id(), reason);
        out.clear();
        let _ = d.poll(Timestamp(1), &mut out, PollBudget::default());
        assert!(matches!(
            out.as_slice(),
            [
                TransportEvent::Connected { .. },
                TransportEvent::Disconnected { .. }
            ]
        ));
        assert_eq!(d.stop_reason(), Some(stop));
    }
}
