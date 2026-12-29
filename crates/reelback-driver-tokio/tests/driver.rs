//! Black-box transport contract and lifecycle tests.
use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, OutboundMessage,
    PayloadLimits, PeerId, PollBudget, ReliabilityOwner, SendError, SessionId, Timestamp,
    TransportCapabilities, TransportDriver, TransportEvent, UnreliableCapability,
};
use reelback_driver_tokio::{handshake::*, *};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};
fn config() -> AsyncTransportLimits {
    AsyncTransportLimits {
        max_sessions: 2,
        inbound_event_capacity: 1,
        per_lane_queue_capacity: 1,
        max_inbound_bytes: 64,
        max_outbound_bytes_per_session: 32,
        max_payload: 32,
        handshake_timeout: Duration::from_secs(2),
        reliable_write_timeout: Duration::from_secs(1),
    }
}
const A: SessionId = SessionId::new(1, 1);
const B: SessionId = SessionId::new(2, 1);
struct Hook;
impl AuthHook for Hook {
    fn authenticate(&mut self, bytes: &[u8]) -> Result<PeerId, u16> {
        assert!(!bytes.is_empty(), "adversarial host callback");
        Ok(PeerId(7))
    }
}
#[tokio::test]
async fn worker_isolates_panics_and_fails_closed() {
    assert!(AuthExecutor::start(Hook, 0).is_err());
    let auth = AuthExecutor::start(Hook, 2).unwrap();
    let future = std::time::Instant::now() + Duration::from_secs(3);
    assert_eq!(auth.authenticate(vec![1], future).await, Ok(PeerId(7)));
    assert_eq!(auth.authenticate(vec![], future).await, Err(500));
    assert_eq!(auth.authenticate(vec![1], future).await, Err(500));
}
#[tokio::test]
async fn shutdown_precedes_deadline_and_io() {
    let (tx, mut rx) = watch::channel(false);
    let later = Instant::now() + Duration::from_secs(10);
    assert_eq!(
        handshake_io(later, &mut rx, async { Err::<(), _>(7) }).await,
        Err(HandshakeStepError::Io)
    );
    assert_eq!(
        handshake_io(Instant::now(), &mut rx, async { Ok::<_, ()>(1) }).await,
        Err(HandshakeStepError::Deadline)
    );
    tx.send(true).unwrap();
    assert_eq!(
        handshake_io(Instant::now(), &mut rx, async { Ok::<_, ()>(1) }).await,
        Err(HandshakeStepError::Shutdown)
    );
    let (close, mut reasons) = mpsc::channel(1);
    close.try_send(DisconnectReason::LocalClose(37)).unwrap();
    assert_eq!(
        local_close(&mut reasons, &mut rx).await,
        DisconnectReason::LocalClose(37)
    );
    let (sender, mut queue) = EventSender::<()>::channel(config()).unwrap();
    report_handshake_error(HandshakeStepError::Shutdown, &sender, A, 9).await;
    assert!(queue.is_empty());
    report_handshake_error(HandshakeStepError::Io, &sender, A, 9).await;
    assert!(matches!(
        queue.try_recv(),
        Ok((
            DriverEvent::Disconnected {
                reason: DisconnectReason::TransportFault(9),
                ..
            },
            _
        ))
    ));
}
fn data<H>(session: SessionId, n: usize) -> DriverEvent<H> {
    DriverEvent::Inbound(InboundMessage {
        session,
        lane: Lane::ReliableOrdered,
        received_at: Timestamp::ZERO,
        payload: vec![0; n].into(),
    })
}
#[tokio::test]
async fn admission_survives_staging_and_keeps_sibling_and_control_capacity() {
    for invalid in [
        AsyncTransportLimits {
            max_sessions: usize::MAX,
            ..config()
        },
        AsyncTransportLimits {
            max_payload: 33,
            ..config()
        },
        AsyncTransportLimits {
            handshake_timeout: Duration::ZERO,
            ..config()
        },
    ] {
        assert!(EventSender::<()>::channel(invalid).is_err());
    }
    let (tx, mut rx) = EventSender::<()>::channel(config()).unwrap();
    let a = tx.for_session();
    let b = tx.for_session();
    a.send(data(A, 12)).await.unwrap();
    a.send(data(A, 12)).await.unwrap();
    let held = rx.try_recv().unwrap();
    let pending = a.send(data(A, 1));
    tokio::pin!(pending);
    tokio::select! {biased;_= &mut pending=>panic!("quota bypass"),_=tokio::task::yield_now()=>{}}
    b.send(data(B, 1)).await.unwrap();
    let c = tx.reserve_control().await.unwrap();
    let d = tx.reserve_control().await.unwrap();
    let next = tx.reserve_control();
    tokio::pin!(next);
    tokio::select! {biased;_= &mut next=>panic!("control overflow"),_=tokio::task::yield_now()=>{}}
    drop(c);
    drop(next.await.unwrap());
    assert!(d.send(data(B, 65)).is_err());
    drop(held);
    pending.await.unwrap();
    assert!(b.send(data(B, 65)).await.is_err());
}
#[test]
fn credits_survive_failure_and_release_on_drop_or_dequeue() {
    let clock = Arc::new(ClockAnchor::default());
    let stats = Arc::new(SharedSessionStats::new(4, clock.clone()));
    let reserve = || {
        QueuedMessage::reserve(
            &stats,
            OutboundMessage::fast_input(vec![1; 4], Some(Timestamp(4))),
        )
    };
    let queued = reserve().unwrap();
    assert!(matches!(reserve(),Err(e) if e.error==SendError::WouldBlock));
    assert_eq!(
        stats.snapshot_telemetry(Timestamp(2)).lanes[0].queued_bytes,
        4
    );
    drop(queued);
    clock.advance(Timestamp(4));
    assert!(reserve().unwrap().dequeue().is_some());
    let queued = reserve().unwrap();
    clock.advance(Timestamp(5));
    assert!(queued.dequeue().is_none());
    stats.record_sent(3);
    stats.record_received(7);
    stats.store_rtt(Duration::from_micros(13));
    let t = stats.snapshot_telemetry(Timestamp(9));
    assert_eq!(
        (
            t.tx_bytes,
            t.rx_bytes,
            t.application_drops,
            t.smoothed_rtt_us,
            t.lanes[0].queued_messages
        ),
        (3, 7, 1, Some(13), 0)
    );
}
struct Handle {
    tx: mpsc::Sender<QueuedMessage>,
    stats: Arc<SharedSessionStats>,
    closed: Arc<AtomicU64>,
}
impl AsyncSessionHandle for Handle {
    fn capabilities(&self, _: PayloadLimits) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::ReliableFallback,
            bulk: BulkCapability::ReliableOrdered,
            reliability_owner: [ReliabilityOwner::Native; Lane::COUNT],
            encrypted: true,
            native_telemetry: false,
        }
    }
    fn writer(&self, _: &OutboundMessage) -> Option<&mpsc::Sender<QueuedMessage>> {
        Some(&self.tx)
    }
    fn stats(&self) -> &Arc<SharedSessionStats> {
        &self.stats
    }
    fn close(&mut self, _: DisconnectReason) {
        self.closed.fetch_add(1, Ordering::Relaxed);
    }
}
fn ready(
    session: SessionId,
    events: &EventSender<Handle>,
    closed: Arc<AtomicU64>,
) -> (DriverEvent<Handle>, mpsc::Receiver<QueuedMessage>) {
    let (tx, rx) = mpsc::channel(1);
    (
        DriverEvent::SessionReady {
            session,
            handle: Handle {
                tx,
                closed,
                stats: Arc::new(SharedSessionStats::new(32, events.clock.clone())),
            },
            limits: PayloadLimits::default(),
        },
        rx,
    )
}
#[tokio::test]
async fn host_fences_data_coalesces_limits_and_closes_once() {
    let (tx, rx) = EventSender::channel(AsyncTransportLimits {
        inbound_event_capacity: 8,
        ..config()
    })
    .unwrap();
    let (shutdown, watch) = watch::channel(false);
    let mut core = AsyncDriverCore::new(rx, tx.clock.clone(), shutdown);
    let closed = Arc::<AtomicU64>::default();
    let (first, mut writer) = ready(A, &tx, closed.clone());
    tx.send(first).await.unwrap();
    tx.send(ready(B, &tx, closed.clone()).0).await.unwrap();
    let mut out = vec![];
    let now = Timestamp(2);
    let _ = core.poll(now, &mut out, PollBudget::default());
    assert_eq!(out.len(), 2);
    out.clear();
    core.try_send(
        A,
        OutboundMessage::fast_input(vec![0], Some(now)),
        Timestamp(3),
    )
    .unwrap();
    assert!(writer.is_empty());
    core.try_send(A, OutboundMessage::reliable_bulk(vec![0]), now)
        .unwrap();
    assert_eq!(
        core.try_send(A, OutboundMessage::reliable_bulk(vec![1]), now)
            .unwrap_err()
            .error,
        SendError::WouldBlock
    );
    drop(writer.try_recv().unwrap());
    assert_eq!(
        core.telemetry(A, Timestamp(12)).unwrap().sampled_at,
        Timestamp(12)
    );
    tx.send(data(A, 7)).await.unwrap();
    for revision in [1, 3, 2] {
        tx.send(DriverEvent::LimitsChanged {
            session: A,
            limits: PayloadLimits {
                revision,
                ..Default::default()
            },
        })
        .await
        .unwrap();
    }
    tx.send(data(B, 1)).await.unwrap();
    tx.finish_session(None, A, DisconnectReason::RemoteClose(3))
        .await;
    tx.send(data(A, 1)).await.unwrap();
    let result = core.poll(
        now,
        &mut out,
        PollBudget {
            max_events: 2,
            max_bytes: 2,
        },
    );
    assert_eq!(result.blocked_event_min_bytes, Some(7));
    assert!(matches!(out.as_slice(),[TransportEvent::Message(m)] if m.session==B));
    out.clear();
    let _ = core.poll(now, &mut out, PollBudget::default());
    assert!(
        matches!(out.as_slice(),[TransportEvent::Message(_),TransportEvent::PayloadLimitsChanged{limits,..},TransportEvent::Disconnected{..}] if limits.revision==3)
    );
    drop(core);
    assert!(*watch.borrow());
    assert_eq!(closed.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn cancelled_opening_never_resurrects() {
    for staged in [false, true] {
        let (tx, rx) = EventSender::channel(config()).unwrap();
        let mut core = AsyncDriverCore::new(rx, tx.clock.clone(), watch::channel(false).0)
            .opening(A, tokio::spawn(std::future::pending()));
        let closed = Arc::<AtomicU64>::default();
        tx.send(ready(A, &tx, closed.clone()).0).await.unwrap();
        let mut out = vec![];
        if staged {
            let _ = core.poll(
                Timestamp(1),
                &mut out,
                PollBudget {
                    max_events: 0,
                    max_bytes: 0,
                },
            );
        }
        core.disconnect(A, DisconnectReason::LocalClose(8));
        let _ = core.poll(Timestamp(2), &mut out, PollBudget::default());
        assert!(matches!(
            out.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::LocalClose(8),
                ..
            }]
        ));
        assert!(core.payload_limits(A).is_none());
        assert_eq!(closed.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn cancellation_fences_a_complete_undelivered_session() {
    let (tx, rx) = EventSender::channel(config()).unwrap();
    let mut core = AsyncDriverCore::new(rx, tx.clock.clone(), watch::channel(false).0)
        .opening(A, tokio::spawn(std::future::pending()));
    tx.send(ready(A, &tx, Arc::default()).0).await.unwrap();
    tx.finish_session(None, A, DisconnectReason::RemoteClose(4))
        .await;
    let mut out = Vec::new();
    let result = core.poll(
        Timestamp(1),
        &mut out,
        PollBudget {
            max_events: 0,
            max_bytes: 0,
        },
    );
    assert!(result.has_pending_work);
    assert!(out.is_empty());
    let reason = DisconnectReason::LocalClose(8);
    core.disconnect(A, reason);
    let result = core.poll(Timestamp(2), &mut out, PollBudget::default());
    assert!(!result.has_pending_work);
    assert_eq!(out, [TransportEvent::Disconnected { session: A, reason }]);
}

#[tokio::test]
async fn handshake_write_waits_for_control_and_releases_failed_reservations() {
    let (tx, rx) = EventSender::<()>::channel(config()).unwrap();
    let (shutdown, mut stop) = watch::channel(false);
    let held = tx.reserve_control().await.unwrap();
    let other = tx.reserve_control().await.unwrap();
    let wrote = std::cell::Cell::new(false);
    let future = Instant::now() + Duration::from_secs(2);
    let send = send_handshake_ok(&tx, future, &mut stop, async {
        wrote.set(true);
        Err(())
    });
    tokio::pin!(send);
    tokio::select! {biased;_= &mut send=>panic!("published without a permit"),_=tokio::task::yield_now()=>{}}
    assert!(!wrote.get());
    drop(held);
    assert!(matches!(send.await, Err(HandshakeStepError::Io)));
    assert!(wrote.get());
    let returned = tx.reserve_control().await.unwrap();
    drop(returned);
    drop(other);
    drop(shutdown);
    drop(rx);
    assert!(matches!(tx.reserve_control().await, Err(SendError::Closed)));
}
#[tokio::test]
async fn unpolled_handle_is_closed_on_driver_drop() {
    let (tx, rx) = EventSender::channel(config()).unwrap();
    let core = AsyncDriverCore::new(rx, tx.clock.clone(), watch::channel(false).0);
    let closed = Arc::<AtomicU64>::default();
    tx.send(ready(A, &tx, closed.clone()).0).await.unwrap();
    drop(core);
    assert_eq!(closed.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn listener_limits_handshakes_and_authenticated_sessions_independently() {
    let mut server = ServerAdmission::start(
        |payload: &[u8]| {
            if payload.is_empty() {
                Err(409)
            } else {
                Ok(PeerId(7))
            }
        },
        1,
    )
    .unwrap();
    let capacity = server.available_handshakes();
    let mut pending: Vec<_> = (0..capacity).map(|_| server.try_begin().unwrap()).collect();
    assert!(server.try_begin().is_none());
    assert_eq!(server.available_sessions(), 1);
    let (_tx, mut stop) = watch::channel(false);
    let deadline = Instant::now() + Duration::from_secs(3);
    let first = pending.pop().unwrap();
    let Ok(Ok((PeerId(7), active))) = first.authenticate(vec![1], deadline, &mut stop).await else {
        panic!("first connection was not admitted")
    };
    drop(first);
    assert_eq!(server.available_sessions(), 0);
    assert_eq!(server.available_handshakes(), 1);
    let refused = server.try_begin().unwrap();
    assert!(matches!(
        refused.authenticate(vec![], deadline, &mut stop).await,
        Ok(Err(AdmissionRejection::Auth(409)))
    ));
    let full = pending.pop().unwrap();
    assert!(matches!(
        full.authenticate(vec![1], deadline, &mut stop).await,
        Ok(Err(AdmissionRejection::Full))
    ));
    drop((active, refused, full, pending));
    assert_eq!(server.available_handshakes(), capacity);
    assert_eq!(server.available_sessions(), 1);
}

#[tokio::test]
async fn flood_cannot_take_reliable_slots_or_bytes_and_flush_never_receives() {
    for unreliable in [Lane::UnreliableFast, Lane::UnreliableLatest] {
        for bytes in [1, 64] {
            let (mut core, tx) = AsyncDriverCore::<Handle>::channel(config()).unwrap();
            let tx = tx.for_session();
            let (event, _writer) = ready(A, &tx, Arc::default());
            tx.send(event).await.unwrap();
            let initial = tx.clock.now();
            core.flush(Timestamp(100_000_000));
            assert_eq!(core.active_session_count(), 0);
            let mut events = Vec::new();
            let _ = core.poll(Timestamp::ZERO, &mut events, PollBudget::default());
            events.clear();
            let stats = core.handle(A).unwrap().stats().clone();
            let arrival = tx.clock.now();
            assert!(arrival >= initial && arrival >= Timestamp(100_000_000));
            let frame = |lane, n| InboundMessage {
                session: A,
                lane,
                received_at: arrival,
                payload: vec![9; n].into(),
            };
            let flood = async {
                for _ in 0..32 {
                    tx.receive(
                        frame(unreliable, bytes),
                        &stats,
                        UnreliableCapability::Datagram,
                    )
                    .await
                    .unwrap();
                }
                for lane in [Lane::ReliableOrdered, Lane::ReliableOrderedGameplay] {
                    tx.receive(frame(lane, 32), &stats, UnreliableCapability::Datagram)
                        .await
                        .unwrap();
                }
            };
            tokio::time::timeout(Duration::from_secs(1), flood)
                .await
                .unwrap();
            let later = Timestamp(arrival.as_micros() + 1_000_000);
            tx.send(DriverEvent::Disconnected {
                session: A,
                reason: DisconnectReason::RemoteClose(4),
            })
            .await
            .unwrap();
            core.flush(later);
            assert_eq!(core.active_session_count(), 1);
            let telemetry = core.telemetry(A, later).unwrap();
            assert_eq!(telemetry.application_drops, 31);
            assert_eq!(telemetry.rx_bytes, (64 + bytes) as u64);
            let _ = core.poll(later, &mut events, PollBudget::default());
            let lanes = events
                .iter()
                .filter_map(|e| {
                    if let TransportEvent::Message(m) = e {
                        assert_eq!(m.received_at, arrival);
                        Some(m.lane)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(
                lanes,
                [
                    unreliable,
                    Lane::ReliableOrdered,
                    Lane::ReliableOrderedGameplay
                ]
            );
            assert_eq!(core.active_session_count(), 0);
        }
    }
}

#[tokio::test]
async fn reliable_fallback_sheds_snapshots_but_backpressures_fast_inputs() {
    let (mut core, tx) = AsyncDriverCore::<Handle>::channel(config()).unwrap();
    let tx = tx.for_session();
    let (event, _writer) = ready(A, &tx, Arc::default());
    tx.send(event).await.unwrap();
    let mut events = Vec::new();
    let _ = core.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    events.clear();
    let stats = core.handle(A).unwrap().stats().clone();
    let frame = |lane, tag| InboundMessage {
        session: A,
        lane,
        received_at: Timestamp(10),
        payload: vec![tag].into(),
    };
    // Replaceable snapshots still shed without stalling on ReliableFallback.
    for i in 0..8u8 {
        tx.receive(
            frame(Lane::UnreliableLatest, i),
            &stats,
            UnreliableCapability::ReliableFallback,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        core.telemetry(A, Timestamp(10)).unwrap().application_drops,
        7
    );

    // Non-redundant UnreliableFast inputs must never silently drop on ReliableFallback:
    // the first two fill session_slot + shared_reliable (capacity 1 + 1 = 2), and the third
    // backpressures until host polling frees a credit.
    tx.receive(
        frame(Lane::UnreliableFast, 10),
        &stats,
        UnreliableCapability::ReliableFallback,
    )
    .await
    .unwrap();
    tx.receive(
        frame(Lane::UnreliableFast, 11),
        &stats,
        UnreliableCapability::ReliableFallback,
    )
    .await
    .unwrap();
    let blocked = tokio::spawn({
        let tx = tx.clone();
        let stats = stats.clone();
        async move {
            tx.receive(
                frame(Lane::UnreliableFast, 12),
                &stats,
                UnreliableCapability::ReliableFallback,
            )
            .await
            .unwrap();
        }
    });
    tokio::task::yield_now().await;
    assert!(
        !blocked.is_finished(),
        "ReliableFallback must backpressure UnreliableFast instead of dropping it"
    );

    // Host poll frees credits -> blocked fast input completes with zero additional drops.
    let _ = core.poll(Timestamp(20), &mut events, PollBudget::default());
    tokio::time::timeout(Duration::from_secs(1), blocked)
        .await
        .unwrap()
        .unwrap();
    let _ = core.poll(Timestamp(25), &mut events, PollBudget::default());
    assert_eq!(
        core.telemetry(A, Timestamp(25)).unwrap().application_drops,
        7
    );
    let fast_tags: Vec<u8> = events
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Message(m) if m.lane == Lane::UnreliableFast => Some(m.payload[0]),
            _ => None,
        })
        .collect();
    assert_eq!(fast_tags, [10, 11, 12]);
}

#[tokio::test]
async fn fast_login_finishes_while_slow_hook_is_parked() {
    let (release, gate) = std::sync::mpsc::channel();
    let gate = std::sync::Mutex::new(gate);
    let started = Arc::new(tokio::sync::Notify::new());
    let signal = started.clone();
    let auth = AuthExecutor::start_concurrent(
        move |payload| {
            if payload == b"slow" {
                signal.notify_one();
                gate.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| 503u16)?;
                Ok(PeerId(10))
            } else {
                Ok(PeerId(11))
            }
        },
        2,
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let worker = auth.clone();
    let slow = tokio::spawn(async move { worker.authenticate(b"slow".to_vec(), deadline).await });
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    assert_eq!(
        auth.authenticate(b"fast".to_vec(), deadline).await,
        Ok(PeerId(11))
    );
    assert!(!slow.is_finished());
    release.send(()).unwrap();
    assert_eq!(slow.await.unwrap(), Ok(PeerId(10)));
}

#[tokio::test]
async fn deferred_auth_cancellation_reclaims_capacity_and_fences_stale_decisions() {
    let (mut admission, channel) = ServerAdmission::deferred(1).unwrap();
    let (mut core, _tx) = AsyncDriverCore::<Handle>::channel(config()).unwrap();
    core.set_deferred_auth(channel);
    let mut requests = Vec::new();
    let mut stale = None;
    for i in 0..20 {
        let pending = admission.try_begin().unwrap();
        let mut shutdown = core.shutdown_receiver();
        let auth = pending.authenticate(
            vec![i],
            Instant::now() + Duration::from_secs(5),
            &mut shutdown,
        );
        tokio::pin!(auth);
        tokio::select! {biased; _=&mut auth=>panic!("decision missing"), _=std::future::ready(())=>{}}
        core.poll_auth_requests(&mut requests);
        let request = requests.pop().unwrap();
        assert_eq!(request.payload.as_ref(), &[i]);
        if let Some(id) = stale {
            core.complete_auth(id, Ok(PeerId(99)));
        }
        stale = Some(request.id);
        if i == 19 {
            core.complete_auth(request.id, Err(403));
            assert!(matches!(auth.await, Ok(Err(AdmissionRejection::Auth(403)))));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn clock_anchors_at_first_host_sample_or_tracks_earlier_io() {
    let anchored = ClockAnchor::default();
    let early = ClockAnchor::default();
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(early.now(), Timestamp(3_000_000));
    anchored.advance(Timestamp(12));
    early.advance(Timestamp(12));
    tokio::time::advance(Duration::from_micros(500)).await;
    assert_eq!(early.now(), Timestamp(3_000_500));
    assert_eq!(anchored.now(), Timestamp(512));
    anchored.advance(Timestamp(900));
    anchored.advance(Timestamp(1));
    assert_eq!(anchored.now(), Timestamp(900));
}

#[test]
fn native_path_reports_loss_jitter_delay_and_receiver_confirmed_bytes() {
    let stats = SharedSessionStats::new(4096, Arc::default());
    stats.store_path(Duration::from_millis(8), Duration::from_millis(6), 12000);
    stats.store_loss(3, 200, 2);
    stats.record_sent(80);
    stats.confirm_delivery(100, false);
    assert!(
        stats
            .snapshot_telemetry(Timestamp::ZERO)
            .acked_bandwidth_bps
            .is_none()
    );
    stats.confirm_delivery(80, false);
    let tel = stats.snapshot_telemetry(Timestamp::ZERO);
    assert_eq!(tel.estimated_bandwidth_bps, Some(12_000_000));
    assert!(tel.acked_bandwidth_bps.is_some_and(|bps| bps > 0));
    assert_eq!(tel.max_consecutive_lost_run, 2);
    assert_eq!(tel.packet_loss_ppm, Some(15_000));
    assert_eq!(tel.queue_delay_us, Some(2000));
    assert_eq!(tel.jitter_us, Some(4000));
    assert!(tel.lanes.iter().all(|l| l.software_retransmits == 0));
}
