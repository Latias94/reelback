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
        payload: vec![0; len].into(),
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
#[test]
fn stale_snapshots_are_evicted_before_inputs() {
    let mut q = BoundedEventQueue::new(2, 2, 1);
    let input = msg(A, Lane::UnreliableFast, 1);
    let latest = msg(A, Lane::UnreliableLatest, 2);
    q.push(input.clone()).unwrap();
    q.push(latest.clone()).unwrap();
    for next in [latest.clone(), input] {
        assert_eq!(q.push(next).unwrap().unwrap().lane, Lane::UnreliableLatest);
    }
    assert_eq!(
        q.push(latest.clone()),
        Err((IngressError::FastDropped, latest))
    );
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
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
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
                payload: vec![1].into(),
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
            payload: vec![2].into(),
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
    for mut code in 0..3usize.pow(Lane::COUNT as u32) {
        let owners = std::array::from_fn(|_| {
            let owner = [None, Native, Software][code % 3];
            code /= 3;
            owner
        });
        let mut caps = TransportCapabilities {
            unreliable: UnreliableCapability::ReliableFallback,
            bulk: BulkCapability::ReliableOrdered,
            reliability_owner: owners,
            native_telemetry: false,
            encrypted: false,
        };
        let unreliable_ok = !owners[..2].contains(&Software);
        assert_eq!(
            caps.obeys_zero_double_arq(),
            unreliable_ok && owners[2..].iter().all(|o| *o == Native)
        );
        caps.unreliable = UnreliableCapability::Datagram;
        assert_eq!(caps.obeys_zero_double_arq(), unreliable_ok);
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
const FAULT: DisconnectReason =
    DisconnectReason::TransportFault(reelback_core::TransportFaultKind::Custom(17));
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
    let reason = DisconnectReason::LocalClose(12);
    cancelled.disconnect(reason);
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
    let mut cli_out = Vec::new();
    let _ = cancelled.poll_client(Timestamp(2), &mut cli_out, budget);
    assert_eq!(cli_out, [ClientTransportEvent::Disconnected { reason }]);
}

#[test]
fn sync_failures_are_bounded_and_never_invent_sessions() {
    for fault in [
        FAULT,
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(401)),
    ] {
        let calls = Cell::new(0);
        let mut driver = FallbackTransportDriver::boxed(
            vec![ROUTE; 300],
            ReconnectPolicy::no_reconnect(),
            |i| {
                assert_eq!(i, calls.get());
                calls.set(i + 1);
                Err(fault)
            },
        )
        .unwrap();
        let mut out = vec![];
        for budget in [ZERO, PollBudget::default()] {
            let _ = driver.poll_client(Timestamp(0), &mut out, budget);
        }
        assert!(matches!(
            out.as_slice(),
            [ClientTransportEvent::Disconnected { reason }] if *reason == fault
        ));
        assert_eq!(driver.last_failure(), Some(fault));
        assert_eq!(calls.get(), if fault == FAULT { 300 } else { 1 });
        assert_eq!(
            driver.stop_reason(),
            Some(if fault == FAULT {
                FallbackStopReason::Exhausted
            } else {
                FallbackStopReason::AuthRejected(reelback_core::AuthRejectReason::Custom(401))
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
            let result = driver.poll_client(Timestamp(0), &mut out, ZERO);
            assert_eq!(result.next_wakeup, Some(Timestamp(1000)));
            let _ = server.poll(Timestamp(1), &mut vec![], PollBudget::default());
        }
        if cancel_at > 1 {
            let result = driver.poll_client(Timestamp(1000), &mut out, ZERO);
            assert!(result.next_wakeup.is_some());
            assert_eq!(calls.get(), 2);
        }
        driver.cancel();
        driver.cancel();
        let _ = driver.poll_client(Timestamp(u64::MAX), &mut out, PollBudget::default());
        assert!(matches!(
            out.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::LocalClose(0)
            }]
        ));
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
    let mut driver = ClientAsDriver::new(
        FallbackTransportDriver::new(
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
        .unwrap(),
    );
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
    assert_eq!(
        driver.inner().stop_reason(),
        Some(FallbackStopReason::Exhausted)
    );
}
#[test]
fn seeded_jitter_is_deterministic_capped_and_stops_at_clock_saturation() {
    let sample = |jitter_seed| {
        let mut d = FallbackTransportDriver::boxed(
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
                .poll_client(now, &mut vec![], PollBudget::default())
                .next_wakeup
                .unwrap();
            let delay = next.saturating_sub(now);
            assert!((base * 8 / 10..=(base * 12 / 10).min(15_000_000)).contains(&delay));
            delays.push(delay);
            now = next;
        }
        let _ = d.poll_client(Timestamp(u64::MAX), &mut vec![], PollBudget::default());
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
            DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(401)),
            FallbackStopReason::AuthRejected(reelback_core::AuthRejectReason::Custom(401)),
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
        let _ = d.poll_client(Timestamp::ZERO, &mut vec![], ZERO);
        let mut out = vec![];
        let _ = server.poll(Timestamp::ZERO, &mut out, PollBudget::default());
        server.disconnect(out.first().unwrap().session_id(), reason);
        let mut cli_out = vec![];
        let _ = d.poll_client(Timestamp(1), &mut cli_out, PollBudget::default());
        assert!(matches!(
            cli_out.as_slice(),
            [
                ClientTransportEvent::Connected { .. },
                ClientTransportEvent::Disconnected { .. }
            ]
        ));
        assert_eq!(d.stop_reason(), Some(stop));
    }
}

#[test]
fn payload_clones_and_checked_subranges_share_storage() {
    let bytes = vec![7, 1, 2, 3];
    let start = bytes.as_ptr();
    let payload = Payload::from(bytes);
    let clone = payload.clone();
    let (tag, body) = clone.strip_prefix_byte().unwrap();
    assert_eq!(tag, 7);
    assert_eq!(clone.as_ptr(), start);
    assert_eq!(body.as_ptr(), start.wrapping_add(1));
    assert_eq!(
        body.try_slice(1..3).unwrap().as_ptr(),
        start.wrapping_add(2)
    );
    assert!(body.try_slice(3..3).unwrap().is_empty());
    assert_eq!(body.try_slice(0..usize::MAX), None);
    assert_eq!(body.try_slice(body.len()..0), None);
    assert_eq!(Payload::new().strip_prefix_byte(), None);
    assert_eq!(
        Payload::from_static(b"x").strip_prefix_byte(),
        Some((b'x', Payload::new()))
    );
    drop(payload);
    drop(clone);
    assert_eq!(body, [1, 2, 3]);
    assert_eq!(body.into_vec(), [1, 2, 3]);
}

#[test]
fn constructors_limits_and_deadlines_cover_every_discriminant() {
    let limits = PayloadLimits {
        max_unreliable_payload: 1,
        max_reliable_message: 2,
        ..Default::default()
    };
    let messages = [
        OutboundMessage::fast_input(b"x", None),
        OutboundMessage::fast_snapshot(b"x", None),
        OutboundMessage::reliable_unordered(b"x"),
        OutboundMessage::reliable_bulk(b"x"),
        OutboundMessage::reliable_ordered(b"x"),
        OutboundMessage::reliable_gameplay(b"x"),
    ];
    for (i, mut message) in messages.into_iter().enumerate() {
        let lane = message.lane;
        assert_eq!(lane, Lane::ALL[i]);
        assert_eq!(lane.index(), i);
        assert_eq!(Lane::from_u8(i as u8), Some(lane));
        assert_eq!(lane.is_ordered(), i >= 4);
        assert_eq!(lane.is_reliable(), i >= 2);
        assert_eq!(message.is_replaceable(), i == 1);
        message.deadline = Some(Timestamp::ZERO);
        assert_eq!(
            validate_outbound_send(limits, message.clone(), Timestamp(1)).unwrap()
                == OutboundSendDisposition::ExpiredDrop,
            i < 2
        );
        message.payload = Payload::from_static(b"xx");
        assert_eq!(limits.check_outbound(&message).is_ok(), i >= 2);
        message.payload = Payload::from_static(b"xxx");
        assert!(limits.check_outbound(&message).is_err());
    }
    for byte in Lane::COUNT as u8..=u8::MAX {
        assert_eq!(Lane::from_u8(byte), None);
    }
}

#[test]
fn client_and_server_share_payloads_and_report_only_active_sessions() {
    let mut server = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let mut client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let now = Timestamp(2);
    let budget = PollBudget::default();
    let mut events = vec![];
    let mut received = vec![];
    assert_eq!(server.active_session_count(), 0);
    let _ = server.poll(now, &mut events, budget);
    assert_eq!(ServerTransport::peer_id(&server, id), Some(PeerId(1)));
    assert_eq!(server.active_session_count(), 1);
    let _ = client.poll_client(now, &mut received, budget);
    assert!(matches!(
        received.as_slice(),
        [ClientTransportEvent::Connected { .. }]
    ));
    let body = Payload::from(vec![1, 2, 3]);
    for lane in Lane::ALL {
        ClientTransport::try_send(
            &mut client,
            OutboundMessage {
                lane,
                payload: body.clone(),
                deadline: None,
            },
            now,
        )
        .unwrap();
        events.clear();
        let _ = server.poll(now, &mut events, budget);
        let [TransportEvent::Message(m)] = events.as_slice() else {
            panic!("missing server message")
        };
        assert_eq!(m.lane, lane);
        assert_eq!(m.payload.as_ptr(), body.as_ptr());
        server
            .try_send(
                id,
                OutboundMessage {
                    lane,
                    payload: m.payload.clone(),
                    deadline: None,
                },
                now,
            )
            .unwrap();
        received.clear();
        let _ = client.poll_client(now, &mut received, budget);
        assert!(
            matches!(received.as_slice(),[ClientTransportEvent::Message{lane:actual,payload,..}] if *actual==lane && payload.as_ptr()==body.as_ptr())
        );
    }
    client.notify_visibility(false, now);
    assert!(!client.take_resync_needed());
    ClientTransport::disconnect(&mut client, DisconnectReason::LocalClose(7));
    assert_eq!(server.active_session_count(), 0);
    assert_eq!(ServerTransport::peer_id(&server, id), None);
}

#[test]
fn adapters_preserve_budget_handles_and_mux_events() {
    let mut server = InMemoryServerDriver::new(Default::default(), SequentialAuthHook::default());
    let _other = server.connect_local_client(vec![]);
    let client = server.connect_local_client(vec![]);
    let id = client.session_id();
    let now = Timestamp(1);
    let budget = PollBudget::default();
    let mut events = vec![];
    let _ = server.poll(now, &mut events, budget);
    let mut wrapped = ClientAsDriver::new(SingleSessionClient::new(
        ClientAsDriver::new(client),
        SessionId::new(1, 1),
    ));
    let local = wrapped.session_id();
    assert_eq!(local, SessionId::new(1, 1));
    assert_ne!(id, local);
    assert!(wrapped.capabilities(id).is_none());
    let message = OutboundMessage::reliable_gameplay(b"rpc");
    assert_eq!(
        wrapped
            .try_send(id, message.clone(), now)
            .unwrap_err()
            .message,
        message
    );
    wrapped.disconnect(id, DisconnectReason::LocalClose(0));
    let mut mux = TransportMux::new();
    let key = mux.mount(wrapped);
    let route = mux.register_outbound_session_for(key, local).unwrap();
    events.clear();
    assert!(mux.poll(now, &mut events, ZERO).has_pending_work);
    assert!(events.is_empty());
    let _ = mux.poll(now, &mut events, budget);
    assert!(
        matches!(events.as_slice(),[TransportEvent::Connected{session,peer_id:None,..}] if *session==route)
    );
    assert!(server.set_payload_limits(id, PayloadLimits::default()));
    server.try_send(id, message.clone(), now).unwrap();
    events.clear();
    let _ = mux.poll(now, &mut events, budget);
    assert!(
        matches!(events.as_slice(),[TransportEvent::PayloadLimitsChanged{session,..},TransportEvent::Message(m)] if *session==route && m.session==route && m.payload==b"rpc" && m.lane==message.lane)
    );
    mux.try_send(route, message, now).unwrap();
    mux.disconnect(route, DisconnectReason::LocalClose(7));
    events.clear();
    let _ = mux.poll(now, &mut events, budget);
    assert!(
        matches!(events.as_slice(),[TransportEvent::Disconnected{session,..}] if *session==route)
    );
    assert!(mux.payload_limits(route).is_none());
}

#[test]
fn transport_mux_unmount_disconnects_sessions_and_rejects_stale_keys_after_slot_reuse() {
    let mut mux = TransportMux::new();
    let srv_a = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn_a = srv_a.connector();
    let srv_b = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn_b = srv_b.connector();

    let key_a = mux.mount(srv_a);
    let key_b = mux.mount(srv_b);
    assert_eq!(mux.driver_count(), 2);

    let mut cli_a = conn_a.connect_local_client(vec![]);
    let mut cli_b = conn_b.connect_local_client(vec![]);
    let now = Timestamp(10);
    let mut events = Vec::new();
    let _ = mux.poll(now, &mut events, PollBudget::default());
    assert_eq!(events.len(), 2);
    let mut cli_evs = Vec::new();
    let _ = cli_a.poll_client(now, &mut cli_evs, PollBudget::default());
    let _ = cli_b.poll_client(now, &mut cli_evs, PollBudget::default());

    // Unmount driver A: must return concrete driver, emit synthetic Disconnected for A's session,
    // and leave driver B completely unaffected.
    let mut disconnects = Vec::new();
    let unmounted = mux
        .unmount(key_a, DisconnectReason::LocalClose(55), &mut disconnects)
        .expect("unmount must return concrete driver");
    assert_eq!(mux.driver_count(), 1);
    assert_eq!(disconnects.len(), 1);
    let dead_mux_session = match disconnects.as_slice() {
        [TransportEvent::Disconnected { session, reason }] => {
            assert_eq!(*reason, DisconnectReason::LocalClose(55));
            *session
        }
        other => panic!("expected one disconnect, got {other:?}"),
    };
    assert!(mux.capabilities(dead_mux_session).is_none());
    assert!(mux.driver(key_a).is_none());
    assert!(mux.driver_mut(key_a).is_none());

    // Re-mounting a fresh driver reuses slot 0 with bumped generation; stale `key_a` MUST fail!
    let key_c = mux.mount(unmounted);
    assert_eq!(mux.driver_count(), 2);
    assert!(mux.driver(key_a).is_none());
    assert!(
        mux.unmount(key_a, DisconnectReason::LocalClose(1), &mut disconnects)
            .is_none()
    );
    assert!(mux.driver(key_c).is_some());
    assert!(mux.driver(key_b).is_some());

    // Client A observed RemoteClose(55) from unmount.
    cli_evs.clear();
    let _ = cli_a.poll_client(now, &mut cli_evs, PollBudget::default());
    assert_eq!(
        cli_evs,
        vec![ClientTransportEvent::Disconnected {
            reason: DisconnectReason::RemoteClose(55)
        }]
    );
}

#[test]
fn bounded_event_queue_tracks_per_session_counts_across_evictions_and_drains() {
    let mut q = BoundedEventQueue::new(3, 2, 4);
    let a = SessionId::new(1, 1);
    let b = SessionId::new(2, 1);
    let msg = |session, lane, byte| {
        TransportEvent::Message(InboundMessage {
            session,
            lane,
            received_at: Timestamp(1),
            payload: Payload::from(vec![byte]),
        })
    };

    assert_eq!(q.session_data_len(a), 0);
    q.push(msg(a, Lane::UnreliableLatest, 1)).unwrap();
    q.push(msg(a, Lane::UnreliableFast, 2)).unwrap();
    assert_eq!(q.session_data_len(a), 2);
    assert!(!q.can_accept_data(a));
    assert!(q.can_accept_data(b));

    // Same-session eviction of stale UnreliableLatest keeps count at 2.
    let evicted = q.push(msg(a, Lane::ReliableOrdered, 3)).unwrap();
    assert_eq!(evicted.unwrap().lane, Lane::UnreliableLatest);
    assert_eq!(q.session_data_len(a), 2);

    // Fill global capacity with B's UnreliableLatest -> global=3 (A=2, B=1).
    q.push(msg(b, Lane::UnreliableLatest, 4)).unwrap();
    assert_eq!(q.session_data_len(b), 1);
    assert_eq!(q.data_len(), 3);

    // Cross-session eviction: B sends ReliableOrdered -> global full, B evicts B's UnreliableLatest;
    // then C sends ReliableOrdered -> global full, evicts A's UnreliableFast!
    let c = SessionId::new(3, 1);
    let ev2 = q.push(msg(b, Lane::ReliableOrdered, 5)).unwrap();
    assert_eq!(ev2.unwrap().session, b);
    assert_eq!((q.session_data_len(a), q.session_data_len(b)), (2, 1));

    let ev3 = q.push(msg(c, Lane::ReliableOrdered, 6)).unwrap();
    assert_eq!(ev3.unwrap().session, a);
    assert_eq!(
        (
            q.session_data_len(a),
            q.session_data_len(b),
            q.session_data_len(c)
        ),
        (1, 1, 1)
    );

    // Partial drain decrements exact session counts down to 0 cleanly.
    let mut out = Vec::new();
    let _ = q.drain_with_budget(
        PollBudget {
            max_events: 1,
            max_bytes: 1024,
        },
        &mut out,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(
        q.session_data_len(a) + q.session_data_len(b) + q.session_data_len(c),
        2
    );
    let _ = q.drain_with_budget(PollBudget::default(), &mut out);
    assert_eq!(
        (
            q.session_data_len(a),
            q.session_data_len(b),
            q.session_data_len(c)
        ),
        (0, 0, 0)
    );
    assert_eq!(q.data_len(), 0);
}

#[test]
fn wave_b4_goodput_estimator_is_idle_safe_and_spoof_resistant() {
    use reelback_core::GoodputEstimator;
    let mut est = GoodputEstimator::default();
    assert_eq!(est.bps(), None);
    // Initial watermark establishes baseline without emitting bogus 0 bps.
    assert_eq!(est.observe_confirmed(0, 0, Timestamp(1_000_000)), None);
    assert_eq!(est.bps(), None);
    // Sub-100ms micro-window spoof is ignored.
    assert_eq!(
        est.observe_confirmed(10_000, 10_000, Timestamp(1_000_001)),
        None
    );
    // Peer claiming confirmed > tx is rejected.
    assert_eq!(
        est.observe_confirmed(20_000, 10_000, Timestamp(1_200_000)),
        None
    );
    // Valid 100ms window with 10_000 bytes confirmed -> 800_000 bps.
    assert_eq!(
        est.observe_confirmed(10_000, 10_000, Timestamp(1_100_000)),
        Some(800_000)
    );
    // Idle 1-second tick (no new tx, no new confirmed) MUST preserve 800_000 bps, NOT decay to 0!
    assert_eq!(
        est.observe_confirmed(10_000, 10_000, Timestamp(2_100_000)),
        None
    );
    assert_eq!(est.bps(), Some(800_000));
    // Regressing watermark is rejected.
    assert_eq!(
        est.observe_confirmed(5_000, 10_000, Timestamp(2_500_000)),
        None
    );
    assert_eq!(est.bps(), Some(800_000));
}

#[test]
fn wave_b4_transport_mux_zero_budget_idle_and_mount_client_lifecycle() {
    // 1. Idle mux with max_events == 0 must return has_pending_work == false (no CPU spin)
    // while still polling every mounted driver and propagating next_wakeup!
    let mut mux = TransportMux::new();
    let srv_a = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let srv_b = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let _ka = mux.mount(srv_a);
    let _kb = mux.mount(srv_b);
    let mut out = Vec::new();
    let idle = mux.poll(Timestamp(10), &mut out, ZERO);
    assert!(!idle.has_pending_work);
    assert!(out.is_empty());

    // 2. mount_client automatically registers outbound route so pre-connect AuthRejected reaches
    // the caller instead of being silently dropped, and unmount closes unpublished sessions!
    let mut auth_srv = InMemoryServerDriver::new(InMemoryConfig::default(), |t: &[u8]| {
        if t == b"good" {
            Ok(PeerId(1))
        } else {
            Err(401)
        }
    });
    let conn = auth_srv.connector();
    let mut cli_mux = TransportMux::new();
    let _bad_key = cli_mux.mount_client(conn.connect_local_client(b"bad".to_vec()));
    let _ = auth_srv.poll(Timestamp(20), &mut Vec::new(), PollBudget::default());
    out.clear();
    let _ = cli_mux.poll(Timestamp(20), &mut out, PollBudget::default());
    assert!(matches!(
        out.as_slice(),
        [TransportEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(401)),
            ..
        }]
    ));

    // Unmount BEFORE first poll must still close the unpublished connected client session!
    let good_key = cli_mux.mount_client(conn.connect_local_client(b"good".to_vec()));
    let _ = auth_srv.poll(Timestamp(30), &mut Vec::new(), PollBudget::default());
    assert_eq!(auth_srv.active_session_count(), 1);
    let mut disconnects = Vec::new();
    let removed = cli_mux.unmount(good_key, DisconnectReason::LocalClose(5), &mut disconnects);
    assert!(removed.is_some());
    assert_eq!(disconnects.len(), 1);
    assert_eq!(auth_srv.active_session_count(), 0);
}

#[test]
fn wave_b4_fallback_rfc8305_stagger_server_full_zero_budget_and_duplicate_peer_rival() {
    use core::cell::{Cell, RefCell};
    use std::rc::Rc;

    // 1. reset_cycle_after_connected_us == 0 is rejected when retries are enabled.
    assert_eq!(
        FallbackTransportDriver::boxed(
            vec![ROUTE],
            ReconnectPolicy {
                reset_cycle_after_connected_us: 0,
                ..ReconnectPolicy::default()
            },
            |_| Err(FAULT)
        )
        .err(),
        Some(FallbackConfigError::ZeroResetAfterConnected)
    );

    // 2. DisconnectReason::ServerFull is retryable and falls back to the next candidate!
    let mut srv =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn = srv.connector();
    let mut dialed = Vec::new();
    let mut fb_full = FallbackTransportDriver::boxed(
        vec![ROUTE, ROUTE],
        ReconnectPolicy::no_reconnect(),
        |idx| {
            dialed.push(idx);
            if idx == 0 {
                Err(DisconnectReason::ServerFull)
            } else {
                Ok(Box::new(conn.connect_local_client(Vec::new())))
            }
        },
    )
    .unwrap();
    let mut evs = Vec::new();
    let _ = fb_full.poll_client(Timestamp(0), &mut evs, PollBudget::default());
    let _ = srv.poll(Timestamp(0), &mut Vec::new(), PollBudget::default());
    let _ = fb_full.poll_client(Timestamp(10), &mut evs, PollBudget::default());
    assert!(matches!(
        evs.as_slice(),
        [ClientTransportEvent::Connected { .. }]
    ));
    assert_eq!(fb_full.active_candidate(), Some((1, "memory")));

    // 3. RFC 8305 §5: synchronous middle-candidate failure at stagger time IMMEDIATELY dials
    // candidate 2 without wasting another 250ms stagger delay!
    struct NeverConnects;
    impl ClientTransport for NeverConnects {
        fn poll_client(
            &mut self,
            _: Timestamp,
            _: &mut Vec<ClientTransportEvent>,
            _: PollBudget,
        ) -> PollOutcome {
            PollOutcome::default()
        }
        fn try_send(
            &mut self,
            message: OutboundMessage,
            _: Timestamp,
        ) -> Result<(), RejectedMessage> {
            Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            })
        }
        fn capabilities(&self) -> Option<TransportCapabilities> {
            None
        }
        fn payload_limits(&self) -> Option<PayloadLimits> {
            None
        }
        fn telemetry(&self, _: Timestamp) -> Option<TransportTelemetry> {
            None
        }
        fn flush(&mut self, _: Timestamp) {}
        fn disconnect(&mut self, _: DisconnectReason) {}
    }

    let dials = Rc::new(RefCell::new(Vec::new()));
    let dials_ref = dials.clone();
    let mut fb_stagger = FallbackTransportDriver::boxed(
        vec![
            CandidateSpec::new("a", 2000),
            CandidateSpec::new("b", 2000),
            CandidateSpec::new("c", 2000),
        ],
        ReconnectPolicy::no_reconnect(),
        move |idx| {
            dials_ref.borrow_mut().push(idx);
            if idx == 1 {
                Err(FAULT)
            } else {
                Ok(Box::new(NeverConnects))
            }
        },
    )
    .unwrap();
    evs.clear();
    let _ = fb_stagger.poll_client(Timestamp(0), &mut evs, PollBudget::default());
    assert_eq!(*dials.borrow(), vec![0]);
    // At t = 250ms, candidate 1 fails synchronously -> candidate 2 MUST launch immediately at 250ms!
    let _ = fb_stagger.poll_client(Timestamp::from_millis(250), &mut evs, PollBudget::default());
    assert_eq!(*dials.borrow(), vec![0, 1, 2]);
    assert_eq!(fb_stagger.racing_count(), 2);

    // 4. Zero PollBudget at stagger time probes queued Connected on candidate 0 and NEVER dials
    // candidate 1 spuriously!
    let mut srv_z =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn_z = srv_z.connector();
    let z_dials = Rc::new(Cell::new(0usize));
    let z_dials_ref = z_dials.clone();
    let mut fb_zero = FallbackTransportDriver::boxed(
        vec![CandidateSpec::new("a", 2000), CandidateSpec::new("b", 2000)],
        ReconnectPolicy::no_reconnect(),
        move |idx| {
            z_dials_ref.set(z_dials_ref.get() + 1);
            assert_eq!(
                idx, 0,
                "candidate 1 must never be dialed when candidate 0 already connected"
            );
            Ok(Box::new(conn_z.connect_local_client(Vec::new())))
        },
    )
    .unwrap();
    evs.clear();
    let _ = fb_zero.poll_client(Timestamp(0), &mut evs, ZERO);
    let _ = srv_z.poll(Timestamp(10), &mut Vec::new(), PollBudget::default());
    // At stagger time (250ms) with ZERO budget: candidate 0 is probed internally & wins without
    // spawning candidate 1; Connected is staged in pending_events for the next non-zero poll!
    let out_z = fb_zero.poll_client(Timestamp::from_millis(250), &mut evs, ZERO);
    assert!(out_z.has_pending_work);
    assert!(evs.is_empty());
    assert_eq!(z_dials.get(), 1);
    assert_eq!(fb_zero.active_candidate(), Some((0, "a")));
    let _ = fb_zero.poll_client(Timestamp::from_millis(251), &mut evs, PollBudget::default());
    assert!(matches!(
        evs.as_slice(),
        [ClientTransportEvent::Connected { .. }]
    ));

    // 5. Stopped FallbackTransportDriver returns SendError::Closed (not NotConnected).
    fb_stagger.cancel();
    assert_eq!(
        fb_stagger
            .try_send(OutboundMessage::fast_input(vec![1], None), Timestamp(300))
            .unwrap_err()
            .error,
        SendError::Closed
    );

    // 6. Happy Eyeballs rival DUPLICATE_PEER (409) on candidate A while candidate B is still
    // racing drops ONLY A and lets B win!
    struct ScriptedCandidate {
        event_at: Timestamp,
        event: Option<ClientTransportEvent>,
    }
    impl ClientTransport for ScriptedCandidate {
        fn poll_client(
            &mut self,
            now: Timestamp,
            events: &mut Vec<ClientTransportEvent>,
            budget: PollBudget,
        ) -> PollOutcome {
            if now >= self.event_at
                && budget.max_events > 0
                && let Some(ev) = self.event.take()
            {
                events.push(ev);
            }
            PollOutcome::default()
        }
        fn try_send(
            &mut self,
            message: OutboundMessage,
            _: Timestamp,
        ) -> Result<(), RejectedMessage> {
            Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            })
        }
        fn capabilities(&self) -> Option<TransportCapabilities> {
            None
        }
        fn payload_limits(&self) -> Option<PayloadLimits> {
            None
        }
        fn telemetry(&self, _: Timestamp) -> Option<TransportTelemetry> {
            None
        }
        fn flush(&mut self, _: Timestamp) {}
        fn disconnect(&mut self, _: DisconnectReason) {}
    }

    let mut fb_dup = FallbackTransportDriver::boxed(
        vec![
            CandidateSpec::new("wt", 2000),
            CandidateSpec::new("ws", 2000),
        ],
        ReconnectPolicy::no_reconnect(),
        |idx| {
            if idx == 0 {
                Ok(Box::new(ScriptedCandidate {
                    event_at: Timestamp::from_millis(300),
                    event: Some(ClientTransportEvent::Disconnected {
                        reason: DisconnectReason::AuthRejected(
                            reelback_core::AuthRejectReason::DuplicatePeer,
                        ),
                    }),
                }))
            } else {
                Ok(Box::new(ScriptedCandidate {
                    event_at: Timestamp::from_millis(310),
                    event: Some(ClientTransportEvent::Connected {
                        capabilities: TransportCapabilities {
                            unreliable: UnreliableCapability::ReliableFallback,
                            bulk: BulkCapability::ReliableOrdered,
                            reliability_owner: TransportCapabilities::native_owners(
                                ReliabilityOwner::Native,
                            ),
                            encrypted: true,
                            native_telemetry: false,
                        },
                        limits: PayloadLimits::default(),
                    }),
                }))
            }
        },
    )
    .unwrap();
    evs.clear();
    let _ = fb_dup.poll_client(Timestamp(0), &mut evs, PollBudget::default());
    let _ = fb_dup.poll_client(Timestamp::from_millis(250), &mut evs, PollBudget::default());
    assert_eq!(fb_dup.racing_count(), 2);
    // At 300ms, candidate 0 receives DUPLICATE_PEER (409) while candidate 1 is alive -> must NOT
    // cancel candidate 1!
    let _ = fb_dup.poll_client(Timestamp::from_millis(300), &mut evs, PollBudget::default());
    assert_eq!(fb_dup.stop_reason(), None);
    assert_eq!(fb_dup.racing_count(), 1);
    let _ = fb_dup.poll_client(Timestamp::from_millis(310), &mut evs, PollBudget::default());
    assert!(matches!(
        evs.as_slice(),
        [ClientTransportEvent::Connected { .. }]
    ));
    assert_eq!(fb_dup.active_candidate(), Some((1, "ws")));
}

#[test]
fn wave_b5_transport_primitives_fallback_and_mux_oracles() {
    use reelback_core::{
        EarlyFrameBuffer, EarlyPushOutcome, GoodputEstimator, SERVER_FULL_CODE, SERVER_FULL_MARKER,
        SingleSessionClient, is_server_full_close_reason, is_server_full_handshake_reject,
    };
    use std::collections::VecDeque;
    use std::rc::Rc;

    // 1. Canonical ServerFull wire helpers.
    assert!(is_server_full_handshake_reject(
        SERVER_FULL_CODE,
        SERVER_FULL_MARKER
    ));
    assert!(!is_server_full_handshake_reject(
        SERVER_FULL_CODE,
        "AUTH:503"
    ));
    assert!(is_server_full_close_reason(SERVER_FULL_MARKER));
    assert!(!is_server_full_close_reason("AUTH:401"));

    // 2. EarlyFrameBuffer::push_semantic priority (Gemini #2 P1-6 / Codex P1-21):
    // Fill all 32 slots with 1 Latest + 15 Fast + 16 Reliable:
    // Latest coalesces, Fast evicts only Latest (then drops cleanly), Reliable evicts Fast until
    // all 32 slots are Reliable, then fails closed with Err!
    let mut early = EarlyFrameBuffer::<u8>::new(128 * 1024);
    assert_eq!(
        early.push_semantic(1, Lane::UnreliableLatest, vec![1; 10]),
        Ok(EarlyPushOutcome::Buffered)
    );
    for i in 0..15u8 {
        assert_eq!(
            early.push_semantic(2, Lane::UnreliableFast, vec![i; 10]),
            Ok(EarlyPushOutcome::Buffered)
        );
    }
    for i in 0..16u8 {
        assert_eq!(
            early.push_semantic(3, Lane::ReliableOrdered, vec![100 + i; 10]),
            Ok(EarlyPushOutcome::Buffered)
        );
    }
    assert_eq!(early.len(), 32);
    // Latest coalesces with existing Latest when full, NEVER touching Fast or Reliable.
    assert_eq!(
        early.push_semantic(1, Lane::UnreliableLatest, vec![4; 10]),
        Ok(EarlyPushOutcome::ReplacedUnreliable)
    );
    assert_eq!(early.len(), 32);
    // Fast evicts Latest (never Fast or Reliable).
    assert_eq!(
        early.push_semantic(2, Lane::UnreliableFast, vec![5; 10]),
        Ok(EarlyPushOutcome::ReplacedUnreliable)
    );
    assert_eq!(early.len(), 32);
    // Another Fast when only Fast+Reliable remain drops itself cleanly without error.
    assert_eq!(
        early.push_semantic(2, Lane::UnreliableFast, vec![6; 10]),
        Ok(EarlyPushOutcome::DroppedUnreliable)
    );
    // 16 Reliable frames evict the 16 Fast frames one by one without aborting the handshake!
    for i in 0..16u8 {
        assert_eq!(
            early.push_semantic(3, Lane::ReliableOrdered, vec![200 + i; 10]),
            Ok(EarlyPushOutcome::ReplacedUnreliable)
        );
    }
    // Now all 32 slots hold Reliable -> a 33rd Reliable returns Err (fail-closed)!
    assert!(
        early
            .push_semantic(3, Lane::ReliableOrdered, vec![9; 10])
            .is_err()
    );

    // 3. GoodputEstimator sub-100ms monotonic watermark + anchor_baseline (Codex P2-8, P2-19).
    let mut gp = GoodputEstimator::default();
    gp.anchor_baseline(0, 0, Timestamp::from_millis(10_000));
    // Sub-100ms higher confirmation followed by stale lower confirmation must not regress watermark!
    assert_eq!(
        gp.observe_confirmed(1000, 1000, Timestamp::from_millis(10_020)),
        None
    );
    assert_eq!(
        gp.observe_confirmed(400, 1000, Timestamp::from_millis(10_050)),
        None
    );
    let bps = gp
        .observe_confirmed(1000, 1000, Timestamp::from_millis(10_200))
        .unwrap();
    assert_eq!(gp.bps(), Some(bps));
    assert!(bps >= 35_000, "unexpected goodput regression: {bps}");

    // 4. SingleSessionClient::poll_client never starves behind foreign events & reports oversized!
    struct ForeignFloodDriver {
        events: VecDeque<TransportEvent>,
    }
    impl TransportDriver for ForeignFloodDriver {
        fn poll(
            &mut self,
            _: Timestamp,
            events: &mut Vec<TransportEvent>,
            budget: PollBudget,
        ) -> PollOutcome {
            let mut count = 0usize;
            let mut bytes = 0usize;
            let mut blocked = None;
            while let Some(front) = self.events.front() {
                let sz = match front {
                    TransportEvent::Message(m) => m.payload.len(),
                    _ => 0,
                };
                if count >= budget.max_events {
                    break;
                }
                if sz > 0 && bytes + sz > budget.max_bytes {
                    if count == 0 {
                        blocked = Some(sz);
                    }
                    break;
                }
                if let Some(ev) = self.events.pop_front() {
                    bytes += sz;
                    count += 1;
                    events.push(ev);
                }
            }
            PollOutcome {
                next_wakeup: None,
                has_pending_work: !self.events.is_empty(),
                blocked_event_min_bytes: blocked,
            }
        }
        fn try_send(
            &mut self,
            _: SessionId,
            message: OutboundMessage,
            _: Timestamp,
        ) -> Result<(), RejectedMessage> {
            Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            })
        }
        fn capabilities(&self, _: SessionId) -> Option<TransportCapabilities> {
            None
        }
        fn payload_limits(&self, _: SessionId) -> Option<PayloadLimits> {
            None
        }
        fn telemetry(&self, _: SessionId, _: Timestamp) -> Option<TransportTelemetry> {
            None
        }
        fn flush(&mut self, _: Timestamp) {}
        fn disconnect(&mut self, _: SessionId, _: DisconnectReason) {}
    }

    let mine = SessionId::new(9, 1);
    let foreign = SessionId::new(1, 1);
    let mut q = VecDeque::new();
    for i in 0..20u8 {
        q.push_back(TransportEvent::Message(InboundMessage {
            session: foreign,
            lane: Lane::ReliableOrdered,
            received_at: Timestamp(0),
            payload: Payload::from(vec![i; 8]),
        }));
    }
    q.push_back(TransportEvent::Message(InboundMessage {
        session: mine,
        lane: Lane::ReliableOrdered,
        received_at: Timestamp(0),
        payload: Payload::from(vec![0xAA; 12]),
    }));
    q.push_back(TransportEvent::Message(InboundMessage {
        session: mine,
        lane: Lane::ReliableOrdered,
        received_at: Timestamp(0),
        payload: Payload::from(vec![0xBB; 100]),
    }));
    let mut ssc = SingleSessionClient::new(ForeignFloodDriver { events: q }, mine);
    let mut cevs = Vec::new();
    let o1 = ssc.poll_client(
        Timestamp(0),
        &mut cevs,
        PollBudget {
            max_events: 1,
            max_bytes: 32,
        },
    );
    assert_eq!(cevs.len(), 1);
    assert!(
        matches!(&cevs[0], ClientTransportEvent::Message { payload, .. } if payload.len() == 12)
    );
    assert!(o1.has_pending_work);
    cevs.clear();
    let o2 = ssc.poll_client(
        Timestamp(0),
        &mut cevs,
        PollBudget {
            max_events: 1,
            max_bytes: 32,
        },
    );
    assert!(cevs.is_empty());
    assert!(o2.has_pending_work);
    assert_eq!(o2.blocked_event_min_bytes, Some(100));

    // 5. FallbackTransportDriver: PollBudget-invariant [Connected, Message, Disconnected(409)],
    // pre-promotion HardResync preservation, rival-already-exited 409 backoff recovery, and
    // close-before-Connected-published clearing!
    struct BatchCandidate {
        events: VecDeque<(Timestamp, ClientTransportEvent)>,
        resync_needed: bool,
        disconnects: Rc<Cell<usize>>,
        polls: Rc<Cell<usize>>,
    }
    impl ClientTransport for BatchCandidate {
        fn poll_client(
            &mut self,
            now: Timestamp,
            events: &mut Vec<ClientTransportEvent>,
            budget: PollBudget,
        ) -> PollOutcome {
            self.polls.set(self.polls.get() + 1);
            let mut emitted = 0usize;
            while emitted < budget.max_events {
                if self.events.front().is_some_and(|(at, _)| *at <= now) {
                    if let Some((_, ev)) = self.events.pop_front() {
                        events.push(ev);
                        emitted += 1;
                    }
                } else {
                    break;
                }
            }
            PollOutcome {
                next_wakeup: self.events.front().map(|(at, _)| *at),
                has_pending_work: self.events.front().is_some_and(|(at, _)| *at <= now),
                blocked_event_min_bytes: None,
            }
        }
        fn try_send(
            &mut self,
            message: OutboundMessage,
            _: Timestamp,
        ) -> Result<(), RejectedMessage> {
            Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            })
        }
        fn capabilities(&self) -> Option<TransportCapabilities> {
            None
        }
        fn payload_limits(&self) -> Option<PayloadLimits> {
            None
        }
        fn telemetry(&self, _: Timestamp) -> Option<TransportTelemetry> {
            None
        }
        fn take_resync_needed(&mut self) -> bool {
            core::mem::take(&mut self.resync_needed)
        }
        fn flush(&mut self, _: Timestamp) {}
        fn disconnect(&mut self, _: DisconnectReason) {
            self.disconnects.set(self.disconnects.get() + 1);
        }
    }

    let dummy_caps = TransportCapabilities {
        unreliable: UnreliableCapability::ReliableFallback,
        bulk: BulkCapability::ReliableOrdered,
        reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::Native),
        encrypted: true,
        native_telemetry: false,
    };

    // 5a. PollBudget-invariant [Connected, Message, Disconnected(409)] with rival alive + HardResync!
    for budget in [
        PollBudget::default(),
        PollBudget {
            max_events: 1,
            max_bytes: 64 * 1024,
        },
    ] {
        let caps = dummy_caps;
        let mut fb = FallbackTransportDriver::boxed(
            vec![
                CandidateSpec::new("wt", 2000),
                CandidateSpec::new("ws", 2000),
            ],
            ReconnectPolicy::no_reconnect(),
            move |idx| {
                let mut evs = VecDeque::new();
                if idx == 0 {
                    evs.push_back((
                        Timestamp::from_millis(300),
                        ClientTransportEvent::Connected {
                            capabilities: caps,
                            limits: PayloadLimits::default(),
                        },
                    ));
                    evs.push_back((
                        Timestamp::from_millis(300),
                        ClientTransportEvent::Message {
                            lane: Lane::ReliableOrdered,
                            received_at: Timestamp::from_millis(300),
                            payload: Payload::from(b"welcome".to_vec()),
                        },
                    ));
                    evs.push_back((
                        Timestamp::from_millis(300),
                        ClientTransportEvent::Disconnected {
                            reason: DisconnectReason::AuthRejected(
                                reelback_core::AuthRejectReason::DuplicatePeer,
                            ),
                        },
                    ));
                }
                Ok(Box::new(BatchCandidate {
                    events: evs,
                    resync_needed: idx == 0,
                    disconnects: Rc::new(Cell::new(0)),
                    polls: Rc::new(Cell::new(0)),
                }))
            },
        )
        .unwrap();
        let mut out_evs = Vec::new();
        let _ = fb.poll_client(Timestamp(0), &mut out_evs, budget);
        let _ = fb.poll_client(Timestamp::from_millis(250), &mut out_evs, budget);
        // Drain at 300ms (may take 3 polls under max_events=1).
        for _ in 0..4 {
            let _ = fb.poll_client(Timestamp::from_millis(300), &mut out_evs, budget);
        }
        assert!(matches!(
            out_evs.as_slice(),
            [
                ClientTransportEvent::Connected { .. },
                ClientTransportEvent::Message { payload, .. },
                ClientTransportEvent::Disconnected {
                    reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::DuplicatePeer)
                }
            ] if payload.as_slice() == b"welcome"
        ));
    }

    // 5a-ii. Pre-promotion HardResync is preserved across promotion on a live winning connection!
    {
        let caps = dummy_caps;
        let mut fb_resync = FallbackTransportDriver::boxed(
            vec![CandidateSpec::new("wt", 5000)],
            ReconnectPolicy::no_reconnect(),
            move |_| {
                Ok(Box::new(BatchCandidate {
                    events: VecDeque::from([(
                        Timestamp::from_millis(50),
                        ClientTransportEvent::Connected {
                            capabilities: caps,
                            limits: PayloadLimits::default(),
                        },
                    )]),
                    resync_needed: true,
                    disconnects: Rc::new(Cell::new(0)),
                    polls: Rc::new(Cell::new(0)),
                }))
            },
        )
        .unwrap();
        let mut out_evs = Vec::new();
        let _ = fb_resync.poll_client(Timestamp(0), &mut out_evs, PollBudget::default());
        let _ = fb_resync.poll_client(
            Timestamp::from_millis(1700),
            &mut out_evs,
            PollBudget::default(),
        );
        assert!(matches!(
            out_evs.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));
        assert!(fb_resync.take_resync_needed());
        assert!(!fb_resync.take_resync_needed());
    }

    // 5b. Rival-already-exited 409 backoff recovery without burning a cycle!
    let dials = Rc::new(Cell::new(0usize));
    let dials_c = dials.clone();
    let caps = dummy_caps;
    let mut fb_rec = FallbackTransportDriver::boxed(
        vec![
            CandidateSpec::new("wt", 2000),
            CandidateSpec::new("ws", 2000),
        ],
        ReconnectPolicy::no_reconnect(),
        move |idx| {
            let attempt = dials_c.get();
            dials_c.set(attempt + 1);
            let mut evs = VecDeque::new();
            if attempt == 0 {
                // First wt attempt receives 409 AFTER ws rival already failed at 280ms.
                evs.push_back((
                    Timestamp::from_millis(300),
                    ClientTransportEvent::Disconnected {
                        reason: DisconnectReason::AuthRejected(
                            reelback_core::AuthRejectReason::DuplicatePeer,
                        ),
                    },
                ));
            } else if attempt == 1 {
                // First ws rival fails at 280ms.
                evs.push_back((
                    Timestamp::from_millis(280),
                    ClientTransportEvent::Disconnected {
                        reason: DisconnectReason::TransportFault(
                            reelback_core::TransportFaultKind::IngressOverflow,
                        ),
                    },
                ));
            } else if idx == 0 {
                // Sequential recovery retry connects cleanly!
                evs.push_back((
                    Timestamp::from_millis(600),
                    ClientTransportEvent::Connected {
                        capabilities: caps,
                        limits: PayloadLimits::default(),
                    },
                ));
            }
            Ok(Box::new(BatchCandidate {
                events: evs,
                resync_needed: false,
                disconnects: Rc::new(Cell::new(0)),
                polls: Rc::new(Cell::new(0)),
            }))
        },
    )
    .unwrap();
    let mut evs = Vec::new();
    let _ = fb_rec.poll_client(Timestamp(0), &mut evs, PollBudget::default());
    let _ = fb_rec.poll_client(Timestamp::from_millis(250), &mut evs, PollBudget::default());
    let _ = fb_rec.poll_client(Timestamp::from_millis(280), &mut evs, PollBudget::default());
    let o_409 = fb_rec.poll_client(Timestamp::from_millis(300), &mut evs, PollBudget::default());
    assert_eq!(
        fb_rec.stop_reason(),
        None,
        "must schedule 409 backoff recovery, not abort"
    );
    assert!(o_409.next_wakeup.is_some());
    let wake = o_409.next_wakeup.unwrap();
    assert!(wake >= Timestamp::from_millis(350) && wake <= Timestamp::from_millis(550));
    let _ = fb_rec.poll_client(wake, &mut evs, PollBudget::default());
    let _ = fb_rec.poll_client(Timestamp::from_millis(600), &mut evs, PollBudget::default());
    assert!(matches!(
        evs.as_slice(),
        [ClientTransportEvent::Connected { .. }]
    ));

    // 5b-ii. Rival 409 recovery backoff MUST respect max_backoff_us!
    {
        let dials2 = Rc::new(Cell::new(0usize));
        let dials2_c = dials2.clone();
        let caps2 = dummy_caps;
        let mut fb_cap = FallbackTransportDriver::boxed(
            vec![
                CandidateSpec::new("wt", 2000),
                CandidateSpec::new("ws", 2000),
            ],
            ReconnectPolicy {
                initial_backoff_us: 10_000,
                max_backoff_us: 20_000,
                ..ReconnectPolicy::no_reconnect()
            },
            move |idx| {
                let attempt = dials2_c.get();
                dials2_c.set(attempt + 1);
                let mut evs = VecDeque::new();
                if attempt == 0 {
                    evs.push_back((
                        Timestamp::from_millis(300),
                        ClientTransportEvent::Disconnected {
                            reason: DisconnectReason::AuthRejected(
                                reelback_core::AuthRejectReason::DuplicatePeer,
                            ),
                        },
                    ));
                } else if attempt == 1 {
                    evs.push_back((
                        Timestamp::from_millis(280),
                        ClientTransportEvent::Disconnected {
                            reason: DisconnectReason::TransportFault(
                                reelback_core::TransportFaultKind::IngressOverflow,
                            ),
                        },
                    ));
                } else if idx == 0 {
                    evs.push_back((
                        Timestamp::from_millis(400),
                        ClientTransportEvent::Connected {
                            capabilities: caps2,
                            limits: PayloadLimits::default(),
                        },
                    ));
                }
                Ok(Box::new(BatchCandidate {
                    events: evs,
                    resync_needed: false,
                    disconnects: Rc::new(Cell::new(0)),
                    polls: Rc::new(Cell::new(0)),
                }))
            },
        )
        .unwrap();
        let mut evs2 = Vec::new();
        let _ = fb_cap.poll_client(Timestamp(0), &mut evs2, PollBudget::default());
        let _ = fb_cap.poll_client(
            Timestamp::from_millis(250),
            &mut evs2,
            PollBudget::default(),
        );
        let _ = fb_cap.poll_client(
            Timestamp::from_millis(280),
            &mut evs2,
            PollBudget::default(),
        );
        let o = fb_cap.poll_client(
            Timestamp::from_millis(300),
            &mut evs2,
            PollBudget::default(),
        );
        let wake = o.next_wakeup.unwrap();
        assert!(
            wake <= Timestamp::from_millis(320),
            "409 recovery delay must honor max_backoff_us=20ms, got wake={wake:?}"
        );
    }

    // 5b-iii. Same-batch [Connected, Disconnected(retryable)] with ZERO business messages while a
    // sibling Happy Eyeballs rival is alive MUST fail candidate 0 and let candidate 1 win!
    for (reason, retry_remote) in [
        (
            DisconnectReason::TransportFault(reelback_core::TransportFaultKind::ConnectFailed),
            false,
        ),
        (DisconnectReason::TimedOut, false),
        (DisconnectReason::ServerFull, false),
        (DisconnectReason::RemoteClose(7), true),
    ] {
        let caps = dummy_caps;
        let mut fb_same = FallbackTransportDriver::boxed(
            vec![
                CandidateSpec::new("wt", 2000),
                CandidateSpec::new("ws", 2000),
            ],
            ReconnectPolicy {
                retry_on_remote_close: retry_remote,
                ..ReconnectPolicy::no_reconnect()
            },
            move |idx| {
                let mut q = VecDeque::new();
                if idx == 0 {
                    q.push_back((
                        Timestamp::from_millis(300),
                        ClientTransportEvent::Connected {
                            capabilities: caps,
                            limits: PayloadLimits::default(),
                        },
                    ));
                    q.push_back((
                        Timestamp::from_millis(300),
                        ClientTransportEvent::Disconnected { reason },
                    ));
                } else {
                    q.push_back((
                        Timestamp::from_millis(320),
                        ClientTransportEvent::Connected {
                            capabilities: caps,
                            limits: PayloadLimits::default(),
                        },
                    ));
                }
                Ok(Box::new(BatchCandidate {
                    events: q,
                    resync_needed: false,
                    disconnects: Rc::new(Cell::new(0)),
                    polls: Rc::new(Cell::new(0)),
                }))
            },
        )
        .unwrap();
        let mut out = Vec::new();
        let _ = fb_same.poll_client(Timestamp(0), &mut out, PollBudget::default());
        let _ = fb_same.poll_client(Timestamp::from_millis(250), &mut out, PollBudget::default());
        let _ = fb_same.poll_client(Timestamp::from_millis(300), &mut out, PollBudget::default());
        assert_eq!(fb_same.stop_reason(), None, "rival must survive {reason:?}");
        assert_eq!(fb_same.racing_count(), 1);
        let _ = fb_same.poll_client(Timestamp::from_millis(320), &mut out, PollBudget::default());
        assert!(matches!(
            out.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));
        assert_eq!(fb_same.active_candidate(), Some((1, "ws")));
    }

    // 5c. Closing FallbackTransportDriver AFTER internal stagger probe promotes winner (with
    // Connected still unpublished in pending_events!) clears pending Connected!
    let mut srv_unpub =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let conn_unpub = srv_unpub.connector();
    let mut fb_unpub = FallbackTransportDriver::boxed(
        vec![
            CandidateSpec::new("mem", 2000),
            CandidateSpec::new("backup", 2000),
        ],
        ReconnectPolicy::no_reconnect(),
        move |idx| {
            assert_eq!(idx, 0, "backup must not launch once mem connects");
            Ok(Box::new(conn_unpub.connect_local_client(Vec::new())))
        },
    )
    .unwrap();
    evs.clear();
    let _ = fb_unpub.poll_client(Timestamp(0), &mut evs, ZERO);
    let _ = srv_unpub.poll(Timestamp(10), &mut Vec::new(), PollBudget::default());
    // At stagger time (250ms) with ZERO outer budget: internal probe promotes candidate 0 into
    // `Connected { connected_published: false }` with `Connected` staged in `pending_events`!
    let _ = fb_unpub.poll_client(Timestamp::from_millis(250), &mut evs, ZERO);
    assert_eq!(fb_unpub.active_candidate(), Some((0, "mem")));
    assert_eq!(fb_unpub.racing_count(), 0);
    assert!(evs.is_empty());
    fb_unpub.disconnect(DisconnectReason::LocalClose(5));
    let _ = fb_unpub.poll_client(Timestamp::from_millis(260), &mut evs, PollBudget::default());
    assert_eq!(
        evs,
        vec![ClientTransportEvent::Disconnected {
            reason: DisconnectReason::LocalClose(5),
        }]
    );

    // 6. TransportMux::unmount closes UNPUBLISHED server sessions across direct, Box<dyn>, nested
    // TransportMux, and ClientAsDriver wrappers (retaining returned driver so Drop never masks)!
    let srv_mux =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let mut cli_unpub = srv_mux.connect_local_client(Vec::new());
    let mut mux = TransportMux::default();
    let h_srv = mux.mount(srv_mux);
    let mut unmount_evs = Vec::new();
    let _retained_srv = mux
        .unmount(h_srv, DisconnectReason::LocalClose(77), &mut unmount_evs)
        .unwrap();
    evs.clear();
    let _ = cli_unpub.poll_client(Timestamp(0), &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(
        e,
        ClientTransportEvent::Disconnected {
            reason: DisconnectReason::RemoteClose(77)
        }
    )));

    // 6b. Box<dyn TransportDriver> forwarding close_all_sessions!
    let srv_boxed =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let mut cli_boxed = srv_boxed.connect_local_client(Vec::new());
    let boxed: Box<dyn TransportDriver> = Box::new(srv_boxed);
    let h_boxed = mux.mount(boxed);
    let _retained_boxed = mux
        .unmount(h_boxed, DisconnectReason::LocalClose(78), &mut unmount_evs)
        .unwrap();
    evs.clear();
    let _ = cli_boxed.poll_client(Timestamp(0), &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(
        e,
        ClientTransportEvent::Disconnected {
            reason: DisconnectReason::RemoteClose(78)
        }
    )));

    // 6c. Nested TransportMux forwarding close_all_sessions!
    let srv_nested =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let mut cli_nested = srv_nested.connect_local_client(Vec::new());
    let mut inner_mux = TransportMux::default();
    let _ = inner_mux.mount(srv_nested);
    let h_nested = mux.mount(inner_mux);
    let _retained_nested = mux
        .unmount(h_nested, DisconnectReason::LocalClose(79), &mut unmount_evs)
        .unwrap();
    evs.clear();
    let _ = cli_nested.poll_client(Timestamp(0), &mut evs, PollBudget::default());
    assert!(evs.iter().any(|e| matches!(
        e,
        ClientTransportEvent::Disconnected {
            reason: DisconnectReason::RemoteClose(79)
        }
    )));

    // 6d. ClientAsDriver mounted via mount() (not mount_client) forwards close_all_sessions!
    let direct_cli_disc = Rc::new(Cell::new(0usize));
    let h_direct_cli = mux.mount(reelback_core::ClientAsDriver::new(BatchCandidate {
        events: VecDeque::new(),
        resync_needed: false,
        disconnects: direct_cli_disc.clone(),
        polls: Rc::new(Cell::new(0)),
    }));
    let _retained_cli = mux
        .unmount(
            h_direct_cli,
            DisconnectReason::LocalClose(80),
            &mut unmount_evs,
        )
        .unwrap();
    assert_eq!(direct_cli_disc.get(), 1);

    let cli_disconnects = Rc::new(Cell::new(0usize));
    let h_cli = mux.mount_client(BatchCandidate {
        events: VecDeque::from([(
            Timestamp(0),
            ClientTransportEvent::Connected {
                capabilities: dummy_caps,
                limits: PayloadLimits::default(),
            },
        )]),
        resync_needed: false,
        disconnects: cli_disconnects.clone(),
        polls: Rc::new(Cell::new(0)),
    });
    let mut mux_evs = Vec::new();
    let _ = mux.poll(Timestamp(0), &mut mux_evs, PollBudget::default());
    unmount_evs.clear();
    let _ = mux.unmount(h_cli, DisconnectReason::LocalClose(9), &mut unmount_evs);
    assert_eq!(
        cli_disconnects.get(),
        1,
        "mount_client unmount must invoke disconnect exactly once"
    );

    // 7. InMemoryServerDriver full capacity emits DisconnectReason::ServerFull!
    let srv_full = InMemoryServerDriver::new(
        InMemoryConfig {
            max_sessions: 0,
            ..Default::default()
        },
        SequentialAuthHook::default(),
    );
    let mut cli_full = srv_full.connect_local_client(Vec::new());
    evs.clear();
    let _ = cli_full.poll_client(Timestamp(0), &mut evs, PollBudget::default());
    assert_eq!(
        evs,
        vec![ClientTransportEvent::Disconnected {
            reason: DisconnectReason::ServerFull,
        }]
    );
}
