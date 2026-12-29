//! Transport regressions exercised through the public driver contract.
use reelback_core::{
    BoundedEventQueue, CandidateSpec, ClientTransport, ClientTransportEvent, DisconnectReason,
    FallbackStopReason, FallbackTransportDriver, InMemoryConfig, InMemoryServerDriver,
    InboundMessage, Lane, OutboundMessage, PayloadLimits, PollBudget, ReconnectPolicy, SendError,
    SequentialAuthHook, SessionId, Timestamp, TransportDriver, TransportEvent,
    UnreliableCapability,
};

const NOW: Timestamp = Timestamp::ZERO;
const END: Timestamp = Timestamp(1000);
const NONE: PollBudget = PollBudget {
    max_events: 0,
    max_bytes: 0,
};
const ROUTE: CandidateSpec = CandidateSpec::new("local", 1);
const REJECT: DisconnectReason =
    DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403));

fn server(config: InMemoryConfig) -> InMemoryServerDriver {
    InMemoryServerDriver::new(config, SequentialAuthHook::default())
}

#[test]
fn replay_credit_requires_both_local_and_global_room() {
    let mut queue = BoundedEventQueue::new(2, 1, 2);
    let a = SessionId::new(1, 1);
    let b = SessionId::new(2, 1);
    let c = SessionId::new(3, 1);
    let data = |session| {
        TransportEvent::Message(InboundMessage {
            session,
            lane: Lane::ReliableOrdered,
            payload: vec![1].into(),
            received_at: NOW,
        })
    };
    let limits = |session| TransportEvent::PayloadLimitsChanged {
        session,
        limits: PayloadLimits::default(),
    };
    // Coalesced per-session metadata must never consume data quota.
    queue.push(limits(a)).unwrap();
    assert!(queue.can_accept_data(a));
    assert!(queue.can_accept_data(b));

    queue.push(data(a)).unwrap();
    assert!(!queue.can_accept_data(a));
    assert!(queue.can_accept_data(b));
    queue.push(data(b)).unwrap();
    assert!(!queue.can_accept_data(c));
    let _ = queue.drain_with_budget(
        PollBudget {
            max_events: 2,
            ..Default::default()
        },
        &mut vec![],
    );
    assert!(queue.can_accept_data(a));
    assert!(!queue.can_accept_data(b));
    assert!(queue.can_accept_data(c));
}

#[test]
fn reliable_retry_past_deadline_delivers_on_both_lanes() {
    let mut srv = server(InMemoryConfig {
        max_pending_messages: 1,
        ..Default::default()
    });
    let mut client = srv.connect_local_client(vec![]);
    let _ = srv.poll(NOW, &mut vec![], PollBudget::default());
    for mut msg in [
        OutboundMessage::reliable_ordered(vec![1]),
        OutboundMessage::reliable_bulk(vec![2]),
    ] {
        msg.deadline = Some(END);
        client
            .try_send(OutboundMessage::fast_input(vec![0], Some(END)), END)
            .unwrap();
        let rejected = client.try_send(msg.clone(), END).unwrap_err();
        assert_eq!(rejected.error, SendError::WouldBlock);
        let _ = srv.poll(END, &mut vec![], PollBudget::default());
        let late = Timestamp(1001);
        client.try_send(rejected.message, late).unwrap();
        let mut out = vec![];
        let _ = srv.poll(late, &mut out, PollBudget::default());
        assert!(
            matches!(out.as_slice(), [TransportEvent::Message(m)] if m.lane == msg.lane && m.payload == msg.payload)
        );
    }
}

#[test]
fn oversized_head_reports_size_without_anchoring_round_robin() {
    let mut srv = server(Default::default());
    let mut clients = [200, 8, 60].map(|n| (srv.connect_local_client(vec![]), n));
    let _ = srv.poll(NOW, &mut vec![], PollBudget::default());
    for (client, n) in &mut clients {
        for _ in 0..6 {
            client
                .try_send(OutboundMessage::reliable_ordered(vec![0; *n]), NOW)
                .unwrap();
        }
    }
    for len in [8, 60].into_iter().cycle().take(12) {
        let mut out = vec![];
        let result = srv.poll(
            NOW,
            &mut out,
            PollBudget {
                max_events: 1,
                max_bytes: 64,
            },
        );
        assert_eq!(result.blocked_event_min_bytes, Some(200));
        assert!(matches!(out.as_slice(), [TransportEvent::Message(m)] if m.payload.len() == len));
    }
}

#[test]
fn datagram_capability_tracks_limit_changes_before_and_after_admission() {
    let capability = |n: usize| {
        if n == 0 {
            UnreliableCapability::Unsupported
        } else {
            UnreliableCapability::Datagram
        }
    };
    for (initial, changed) in [(0, 100), (100, 0)] {
        for before in [false, true] {
            let limits = PayloadLimits {
                max_unreliable_payload: initial,
                ..Default::default()
            };
            let mut srv = server(InMemoryConfig {
                limits,
                ..Default::default()
            });
            let mut client = srv.connect_local_client(vec![]);
            let id = client.session_id();
            let updated = PayloadLimits {
                max_unreliable_payload: changed,
                ..limits
            };
            if before {
                assert!(srv.set_payload_limits(id, updated));
            }
            let expected = if before { changed } else { initial };
            let mut srv_out = vec![];
            let _ = srv.poll(NOW, &mut srv_out, PollBudget::default());
            assert!(
                matches!(srv_out.as_slice(), [TransportEvent::Connected { capabilities, limits, .. }]
                    if limits.max_unreliable_payload == expected && capabilities.unreliable == capability(expected))
            );
            let mut cli_out = vec![];
            let _ = client.poll_client(NOW, &mut cli_out, PollBudget::default());
            assert!(
                matches!(cli_out.as_slice(), [ClientTransportEvent::Connected { capabilities, limits }]
                    if limits.max_unreliable_payload == expected && capabilities.unreliable == capability(expected))
            );
            if !before {
                assert!(srv.set_payload_limits(id, updated));
            }
            assert_eq!(
                srv.capabilities(id).unwrap().unreliable,
                capability(changed)
            );
            assert_eq!(
                srv.payload_limits(id).unwrap().max_unreliable_payload,
                changed
            );
            assert_eq!(
                client.capabilities().unwrap().unreliable,
                capability(changed)
            );
            assert_eq!(
                client.payload_limits().unwrap().max_unreliable_payload,
                changed
            );
        }
    }
}

fn queued(srv: &mut InMemoryServerDriver, count: usize, bytes: usize) -> Box<dyn ClientTransport> {
    let client = srv.connect_local_client(vec![]);
    let id = client.session_id();
    assert_eq!(id, SessionId::new(1, 1));
    let _ = srv.poll(NOW, &mut vec![], PollBudget::default());
    for _ in 0..count {
        srv.try_send(id, OutboundMessage::reliable_bulk(vec![3; bytes]), NOW)
            .unwrap();
    }
    Box::new(client)
}

#[test]
fn deadline_probe_finds_rejection_behind_late_connection_and_data() {
    for (max_events, count) in [(0, 0), (1, 0), (0, 1), (1, 1), (1, 62)] {
        let mut srv = server(Default::default());
        let mut child = Some(queued(&mut srv, count, 48));
        srv.disconnect(SessionId::new(1, 1), REJECT);
        let mut driver = FallbackTransportDriver::new(
            vec![ROUTE, ROUTE],
            ReconnectPolicy::no_reconnect(),
            |_| Ok(child.take().unwrap()),
        )
        .unwrap();
        let mut out = vec![];
        let _ = driver.poll_client(NOW, &mut out, NONE);
        let budget = PollBudget {
            max_events,
            max_bytes: 0,
        };
        let result = driver.poll_client(END, &mut out, budget);
        assert_eq!(
            driver.stop_reason(),
            Some(FallbackStopReason::AuthRejected(
                reelback_core::AuthRejectReason::Custom(403)
            ))
        );
        if max_events == 0 {
            assert!(out.is_empty() && result.has_pending_work);
        }
        let _ = driver.poll_client(END, &mut out, PollBudget::default());
        assert!(matches!(
            out.as_slice(),
            [ClientTransportEvent::Disconnected { reason: REJECT }]
        ));
    }
}

#[test]
fn expired_payload_leaves_fresh_candidate_its_full_byte_budget() {
    let (mut a, mut b) = (server(Default::default()), server(Default::default()));
    let mut attempts = [queued(&mut a, 1, 48), queued(&mut b, 1, 32)].into_iter();
    let mut driver =
        FallbackTransportDriver::new(vec![ROUTE, ROUTE], ReconnectPolicy::no_reconnect(), |_| {
            Ok(attempts.next().unwrap())
        })
        .unwrap();
    let mut out = vec![];
    let _ = driver.poll_client(NOW, &mut out, NONE);
    let result = driver.poll_client(
        END,
        &mut out,
        PollBudget {
            max_bytes: 64,
            max_events: 2,
        },
    );
    assert_eq!(result.blocked_event_min_bytes, None);
    assert!(
        matches!(out.as_slice(), [ClientTransportEvent::Connected { .. }, ClientTransportEvent::Message { payload, .. }] if payload.len() == 32)
    );
}

#[test]
fn preconnect_terminal_never_reuses_a_retired_external_id() {
    let (mut a, mut b) = (server(Default::default()), server(Default::default()));
    let first = queued(&mut a, 0, 0);
    a.disconnect(SessionId::new(1, 1), DisconnectReason::TimedOut);
    let second = b.connect_local_client(vec![]);
    assert_eq!(second.session_id(), SessionId::new(1, 1));
    b.disconnect(second.session_id(), REJECT);
    let mut attempts = [first, Box::new(second)].into_iter();
    let mut driver = reelback_core::ClientAsDriver::new(
        FallbackTransportDriver::new(vec![ROUTE], ReconnectPolicy::default(), |_| {
            Ok(attempts.next().unwrap())
        })
        .unwrap(),
    );
    let mut out = vec![];
    let wake = driver
        .poll(NOW, &mut out, PollBudget::default())
        .next_wakeup
        .unwrap();
    let _ = driver.poll(wake, &mut out, PollBudget::default());
    assert!(matches!(out.as_slice(), [
            TransportEvent::Connected { session: live, .. },
            TransportEvent::Disconnected { session: retired, .. },
            TransportEvent::Disconnected { session: fresh, reason: REJECT },
        ] if live == retired && retired != fresh));
    let mut sync =
        FallbackTransportDriver::boxed(vec![ROUTE], ReconnectPolicy::default(), |_| Err(REJECT))
            .unwrap();
    let mut cli_out = vec![];
    let _ = sync.poll_client(NOW, &mut cli_out, PollBudget::default());
    assert!(matches!(
        cli_out.as_slice(),
        [ClientTransportEvent::Disconnected { reason }] if *reason == REJECT
    ));
}

struct BusyChild {
    streaming: bool,
}
impl ClientTransport for BusyChild {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> reelback_core::PollOutcome {
        if now >= END {
            assert!(budget.max_events >= 1);
            assert_eq!(budget.max_bytes, usize::MAX);
            if self.streaming {
                for _ in 0..budget.max_events.min(9) {
                    events.push(ClientTransportEvent::Message {
                        lane: reelback_core::Lane::ReliableBulk,
                        received_at: now,
                        payload: vec![1].into(),
                    });
                }
            }
        }
        reelback_core::PollOutcome {
            has_pending_work: true,
            ..Default::default()
        }
    }
    fn try_send(
        &mut self,
        message: OutboundMessage,
        _: Timestamp,
    ) -> Result<(), reelback_core::RejectedMessage> {
        Err(reelback_core::RejectedMessage {
            error: SendError::NotConnected,
            message,
        })
    }
    fn capabilities(&self) -> Option<reelback_core::TransportCapabilities> {
        None
    }
    fn payload_limits(&self) -> Option<PayloadLimits> {
        None
    }
    fn telemetry(&self, _: Timestamp) -> Option<reelback_core::TransportTelemetry> {
        None
    }
    fn flush(&mut self, _: Timestamp) {}
    fn disconnect(&mut self, _: DisconnectReason) {}
}

fn check_busy_timeout(streaming: bool, polls: usize) {
    let mut srv = server(Default::default());
    let mut driver = FallbackTransportDriver::boxed(
        vec![ROUTE, ROUTE],
        ReconnectPolicy::no_reconnect(),
        |index| {
            if index == 0 {
                Ok(Box::new(BusyChild { streaming }))
            } else {
                Ok(queued(&mut srv, 0, 0))
            }
        },
    )
    .unwrap();
    let mut out = vec![];
    let _ = driver.poll_client(NOW, &mut out, NONE);
    for _ in 1..polls {
        assert!(driver.poll_client(END, &mut out, NONE).has_pending_work);
        assert_eq!(driver.active_candidate(), Some((0, "local")));
    }
    let _ = driver.poll_client(END, &mut out, PollBudget::default());
    assert_eq!(driver.last_failure(), Some(DisconnectReason::TimedOut));
    assert_eq!(driver.active_candidate(), Some((1, "local")));
    assert!(matches!(
        out.as_slice(),
        [ClientTransportEvent::Connected { .. }]
    ));
}
#[test]
fn expired_empty_child_with_pending_io_times_out_immediately() {
    check_busy_timeout(false, 1);
}
#[test]
fn expired_unending_stream_exhausts_one_cumulative_probe_budget() {
    check_busy_timeout(true, 8);
}
