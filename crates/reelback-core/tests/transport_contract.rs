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
    assert_eq!(request, [0, 0, 0, 9, 1, 0, 2, 2, 1, 2, 3, 4, 9]);
    assert_eq!(
        wt::encode_handshake_ok(2, 0x01020304).unwrap(),
        [0, 0, 0, 8, 2, 0, 2, 2, 1, 2, 3, 4]
    );
    assert_eq!(
        wt::encode_handshake_reject(401, "a").unwrap(),
        [0, 0, 0, 4, 3, 1, 145, 97]
    );
    assert_eq!(
        dual_limit::encode_handshake_request(0x01020304, 1200, &[9]).unwrap(),
        [1, 0, 2, 1, 2, 3, 4, 0, 0, 4, 176, 9]
    );
    assert_eq!(
        dual_limit::encode_handshake_ok(0x01020304, 1200),
        [2, 0, 2, 1, 2, 3, 4, 0, 0, 4, 176]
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
    for fault in [FAULT, DisconnectReason::AuthRejected(401)] {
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
    client.notify_visibility(false);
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
