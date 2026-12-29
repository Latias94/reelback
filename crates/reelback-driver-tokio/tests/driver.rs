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
    let clock = Arc::new(AtomicU64::default());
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
    clock.store(4, Ordering::Release);
    assert!(reserve().unwrap().dequeue().is_some());
    let queued = reserve().unwrap();
    clock.store(5, Ordering::Release);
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
