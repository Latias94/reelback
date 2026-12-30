//! Active QUIC session lifecycle and lane tasks.
use super::*;
use crate::{
    DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedDatagram, FRAME_TAG_HANDSHAKE_REJECT,
    HandshakeResponse, WtStreamRole, decode_datagram, decode_handshake_response,
    encode_handshake_reject, encode_keepalive_datagram, encode_lane_datagram,
    encode_received_bytes, stream_data_lane, stream_data_tag,
};
use reelback_driver_tokio::handshake::AdmissionRejection;
use tokio::sync::oneshot;
use wtransport::error::{ConnectionError, StreamReadError, StreamReadExactError};

const REJECT_FLUSH_TIMEOUT: Duration = Duration::from_millis(150);
const REJECT_PEER_WAIT: Duration = Duration::from_millis(100);
// A sibling FIN must allow the complete rejection sequence plus scheduling slack.
const CLOSE_GRACE: Duration = REJECT_FLUSH_TIMEOUT
    .saturating_add(REJECT_PEER_WAIT)
    .saturating_add(Duration::from_millis(50));

/// Ensures the underlying QUIC `Connection` is always closed even when the session task is aborted
/// or cancelled by `Drop`.
pub(super) struct CloseConnOnDrop {
    conn: Arc<Connection>,
    closed_explicitly: bool,
}

impl CloseConnOnDrop {
    pub(super) fn new(conn: Arc<Connection>) -> Self {
        Self {
            conn,
            closed_explicitly: false,
        }
    }

    pub(super) fn close_now(&mut self, code: u32, reason: &[u8]) {
        if !self.closed_explicitly {
            self.closed_explicitly = true;
            self.conn.close(VarInt::from_u32(code), reason);
        }
    }
}

impl Drop for CloseConnOnDrop {
    fn drop(&mut self) {
        if !self.closed_explicitly {
            self.conn.close(VarInt::from_u32(0), b"session dropped");
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_active_session(
    ready: ControlPermit<SessionHandle>,
    conn: Arc<Connection>,
    mut conn_guard: CloseConnOnDrop,
    session_id: SessionId,
    peer_id: Option<PeerId>,
    config: WebTransportConfig,
    max_reliable_message: usize,
    ordered_stream: (SendStream, RecvStream),
    gameplay_stream: (SendStream, RecvStream),
    bulk_streams: Vec<(SendStream, RecvStream)>,
    session_permit: Option<OwnedSemaphorePermit>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) -> (DisconnectReason, bool) {
    let mut limits =
        current_payload_limits(&conn, max_reliable_message, config.preferred_bulk_chunk, 1);
    limits.max_unreliable_payload = limits
        .max_unreliable_payload
        .min(config.max_inbound_bytes)
        .min(config.max_outbound_bytes_per_session);
    let caps = config.capabilities();
    let mut mtu = PathMtu {
        limits_state: limits,
        max_fast_bytes: config
            .max_inbound_bytes
            .min(config.max_outbound_bytes_per_session),
    };
    let stats = Arc::new(
        SharedSessionStats::new(
            config.max_outbound_bytes_per_session,
            event_tx.clock.clone(),
        )
        .with_lane_capacity(config.per_lane_queue_capacity),
    );
    let mut samples = PathSamples::default();
    samples.sample_path(&conn, &stats);

    let (lane0_tx, lane0_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let snapshots = Arc::new(LatestSnapshotSlot::default());
    let (gameplay_tx, gameplay_rx) = mpsc::channel(config.per_lane_queue_capacity);
    let (lane2_tx, lane2_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (close_tx, mut close_rx) = mpsc::channel::<DisconnectReason>(4);

    // Direct per-stream queues keep unordered traffic independent of bulk writes.
    let pool_len = bulk_streams.len().max(1);
    let (bulk_slot_txs, bulk_slot_rxs) = pool_queues(pool_len, config.per_lane_queue_capacity);

    // Dropping a QUIC sender emits FIN. Keep both roles' reliable writers alive
    // until the supervisor sends the application close or ordered rejection.
    let _stream_guards = (
        lane0_tx.clone(),
        lane2_tx.clone(),
        gameplay_tx.clone(),
        bulk_slot_txs.clone(),
    );
    let handle = SessionHandle {
        peer_id,
        lane0_tx,
        bulk_slot_txs,
        bulk_cursor: AtomicUsize::new(0),
        lane2_tx,
        gameplay_tx,
        snapshots: snapshots.clone(),
        close_tx,
        capabilities: caps,
        connection: Arc::downgrade(&conn),
        stats: Arc::clone(&stats),
    };
    let _ = ready.send(InternalEvent::SessionReady {
        session: session_id,
        handle,
        limits,
    });

    let accept_auth_reject = peer_id.is_none();
    // Only the ordered stream carries post-connect rejection frames.
    let (auth_reject, ordered_control) = if peer_id.is_some() {
        let (auth_reject_tx, auth_reject_rx) = oneshot::channel::<AdmissionRejection>();
        let (auth_reject_flushed_tx, auth_reject_flushed_rx) = oneshot::channel();
        (
            Some((auth_reject_tx, auth_reject_flushed_rx)),
            Some((auth_reject_rx, auth_reject_flushed_tx)),
        )
    } else {
        (None, None)
    };
    let ordered = read_reliable(
        ordered_stream.1,
        event_tx.clone(),
        session_id,
        WtStreamRole::Ordered,
        max_reliable_message,
        accept_auth_reject,
        stats.clone(),
    );
    let gameplay = (gameplay_stream, gameplay_rx, WtStreamRole::Gameplay);
    let bulk = bulk_streams
        .into_iter()
        .zip(bulk_slot_rxs)
        .zip(0u8..)
        .map(|((pair, rx), slot)| (pair, rx, WtStreamRole::Bulk(slot)));
    let mut readers = Vec::with_capacity(pool_len + 2);
    let mut sends = Vec::with_capacity(pool_len + 2);
    let mut queues = Vec::with_capacity(pool_len + 2);
    sends.push(ordered_stream.0);
    queues.push((lane2_rx, ordered_control));
    for ((send, recv), rx, role) in std::iter::once(gameplay).chain(bulk) {
        sends.push(send);
        queues.push((rx, None));
        readers.push(read_reliable(
            recv,
            event_tx.clone(),
            session_id,
            role,
            max_reliable_message,
            accept_auth_reject,
            stats.clone(),
        ));
    }

    // The handshake task becomes RX and supervises exactly one abort-on-drop TX task.
    // Each stream future lives for the entire select, including partial frame progress.
    let mut tx_task = JoinSet::new();
    let c = conn.clone();
    let st = stats.clone();
    let events = event_tx.clone();
    let snapshots_guard = snapshots.clone();
    tx_task.spawn_on(
        async move {
            // Keep the actual QUIC streams outside the multiplexed futures.
            // Even an early sibling failure returns ownership to the supervisor.
            let writers = sends
                .iter_mut()
                .zip(queues)
                .map(|(send, (rx, control))| {
                    write_reliable(
                        send,
                        rx,
                        st.clone(),
                        max_reliable_message,
                        config.reliable_write_timeout,
                        control,
                    )
                })
                .collect();
            let (updates, revisions) = watch::channel(limits);
            let mut seq = 0_u64;
            let datagrams = drive_datagrams(
                lane0_rx,
                &snapshots,
                Duration::from_millis(config.keepalive_interval_ms),
                |work| {
                    match work {
                        DatagramWork::Probe => {
                            samples.sample_path(&c, &st);
                            seq = seq.wrapping_add(1);
                            let _ = c.send_datagram(
                                encode_keepalive_datagram(DATAGRAM_TAG_PING, seq).as_slice(),
                            );
                            let _ = c.send_datagram(
                                encode_received_bytes(st.received_bytes()).as_slice(),
                            );
                            mtu.observe(current_max_unreliable_payload(&c), &updates);
                        }
                        DatagramWork::Data(msg) => {
                            let Some(wire) = encode_lane_datagram(msg.lane, &msg.payload) else {
                                return Err(DisconnectReason::TransportFault(
                                    reelback_core::TransportFaultKind::ProtocolViolation,
                                ));
                            };
                            // Quinn may evict an older input to make room. Shed replaceable
                            // snapshots before submitting them when the native buffer is full.
                            if msg.is_replaceable()
                                && c.quic_connection().datagram_send_buffer_space()
                                    < wire.len().saturating_add(8)
                            {
                                st.record_drop();
                                return Ok(());
                            }
                            let handoff = st.begin_send(msg.payload.len());
                            if c.send_datagram(wire).is_ok() {
                                handoff.commit();
                            } else {
                                drop(handoff);
                                st.record_drop();
                                mtu.observe(current_max_unreliable_payload(&c), &updates);
                            }
                        }
                    }
                    Ok(())
                },
            );
            let reason = tokio::select! {
                reason = multiplex(writers) => reason,
                reason = datagrams => reason,
                reason = publish_mtu(revisions, &events, session_id) => reason,
            };
            (reason, sends)
        },
        &rt,
    );

    let datagrams = async {
        loop {
            let dgram = match conn.receive_datagram().await {
                Ok(dgram) => dgram,
                Err(err) => return map_connection_error(err, accept_auth_reject),
            };
            let received_at = event_tx.clock.now();
            match decode_datagram(dgram.payload().as_ref()) {
                Ok(DecodedDatagram::Data(lane, bytes)) => {
                    let msg = InboundMessage {
                        session: session_id,
                        lane,
                        received_at,
                        payload: dgram.payload().slice_ref(bytes).into(),
                    };
                    if event_tx
                        .receive(msg, &stats, UnreliableCapability::Datagram)
                        .await
                        .is_err()
                    {
                        return DisconnectReason::LocalClose(0);
                    }
                }
                Ok(DecodedDatagram::Ping(seq)) => {
                    let pong = encode_keepalive_datagram(DATAGRAM_TAG_PONG, seq);
                    let _ = conn.send_datagram(pong.as_slice());
                }
                Ok(DecodedDatagram::ReceivedBytes(bytes)) => stats.confirm_delivery(bytes),
                Ok(DecodedDatagram::Pong(_)) | Err(_) => {}
            }
            tokio::task::consume_budget().await;
        }
    };
    let receive = async {
        tokio::select! {
            reason = multiplex(readers) => reason,
            reason = datagrams => reason,
            result = conn.accept_bi() => result.map_or_else(|err| map_connection_error(err, accept_auth_reject), |_| DisconnectReason::TransportFault(reelback_core::TransportFaultKind::ProtocolViolation)),
            result = conn.accept_uni() => result.map_or_else(|err| map_connection_error(err, accept_auth_reject), |_| DisconnectReason::TransportFault(reelback_core::TransportFaultKind::ProtocolViolation)),
        }
    };
    tokio::pin!(receive, ordered);
    let mut retired_streams = None;

    // Wait for local disconnect, driver shutdown (`watch`), channel drop (`None`), or remote close.
    let connection_close =
        || async { map_connection_error(conn.closed().await, accept_auth_reject) };
    let (disconnect_reason, local_initiated) = tokio::select! {
        biased;
        reason = local_close(&mut close_rx, &mut shutdown_rx) => (reason, true),
        reason = &mut ordered => (resolve_lane_exit(reason, connection_close()).await, false),
        reason = &mut receive => (
            resolve_sibling_exit(reason, &mut ordered, connection_close()).await,
            false,
        ),
        done = tx_task.join_next() => {
            let reason = match done {
                Some(Ok((reason, streams))) => {
                    retired_streams = Some(streams);
                    reason
                }
                _ => DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
            };
            if let Ok(explicit) = close_rx.try_recv() {
                (explicit, true)
            } else {
                (
                    resolve_sibling_exit(reason, &mut ordered, connection_close()).await,
                    false,
                )
            }
        },
        reason = connection_close() => (reason, false),
    };

    match disconnect_reason {
        DisconnectReason::AuthRejected(_) | DisconnectReason::ServerFull => {
            let rejection = match disconnect_reason {
                DisconnectReason::AuthRejected(reason) => AdmissionRejection::Auth(reason.code()),
                _ => AdmissionRejection::Full,
            };
            // Browser clients also need a rejection on the ordered stream.
            if let Some((reject_tx, flushed)) = auth_reject {
                let _ = reject_tx.send(rejection);
                let _ = tokio::time::timeout(REJECT_FLUSH_TIMEOUT, flushed).await;
                let _ = tokio::time::timeout(REJECT_PEER_WAIT, conn.closed()).await;
            }
            conn_guard.close_now(
                u32::from(rejection.reason().0),
                rejection.close_marker().as_bytes(),
            );
        }
        DisconnectReason::LocalClose(_)
        | DisconnectReason::RemoteClose(_)
        | DisconnectReason::TransportFault(_) => {
            conn_guard.close_now(u32::from(disconnect_reason.wire_code()), b"session ended");
        }
        DisconnectReason::TimedOut => conn_guard.close_now(17, b"session ended"),
    }
    // Both completed and still-running writers release their streams only
    // after APPLICATION_CLOSE has been issued above.
    drop(retired_streams);
    tx_task.shutdown().await;
    snapshots_guard.close();
    event_tx
        .finish_session(session_permit, session_id, disconnect_reason)
        .await;
    (disconnect_reason, local_initiated)
}

// Slot zero gets the whole Unordered budget. Each Bulk slot can absorb a
// full lane while the shared enqueue counters enforce the aggregate limit.
pub(super) fn pool_queues(
    count: usize,
    capacity: usize,
) -> (
    Vec<mpsc::Sender<QueuedMessage>>,
    Vec<mpsc::Receiver<QueuedMessage>>,
) {
    (0..count).map(|_| mpsc::channel(capacity)).unzip()
}

enum DatagramWork {
    Probe,
    Data(OutboundMessage),
}

// Handling one datagram is synchronous. No path change can suspend a writer
// on host control credit, even when the same probe observes a second change.
async fn drive_datagrams(
    mut fast: mpsc::Receiver<QueuedMessage>,
    snapshots: &LatestSnapshotSlot,
    period: Duration,
    mut handle: impl FnMut(DatagramWork) -> Result<(), DisconnectReason>,
) -> DisconnectReason {
    let mut ticker = probe_interval(period);
    loop {
        let queued = tokio::select! {
            _ = ticker.tick() => {
                if let Err(reason) = handle(DatagramWork::Probe) {return reason;}
                continue;
            }
            msg = fast.recv() => msg,
            msg = tokio::task::coop::cooperative(snapshots.recv_latest()) => msg,
        };
        let Some(queued) = queued else {
            return DisconnectReason::LocalClose(0);
        };
        if let Some(msg) = queued.dequeue()
            && let Err(reason) = handle(DatagramWork::Data(msg))
        {
            return reason;
        }
    }
}

fn probe_interval(period: Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker
}

#[derive(Default)]
struct PathSamples {
    previous: Option<(u64, u64, Duration)>,
    loss_ppm: Option<u32>,
    jitter_us: Option<u64>,
    window: std::collections::VecDeque<LossBucket>,
}

struct LossBucket {
    at: tokio::time::Instant,
    sent: u64,
    lost: u64,
}

impl PathSamples {
    fn sample_path(&mut self, conn: &Connection, stats: &SharedSessionStats) {
        let path = conn.quic_connection().stats().path;
        self.observe(
            path.lost_packets,
            path.sent_packets.saturating_sub(path.sent_plpmtud_probes),
            path.rtt,
        );
        stats.store_path_samples(self.loss_ppm, self.jitter_us);
    }

    fn observe(&mut self, lost: u64, sent: u64, srtt: Duration) {
        let Some((old_lost, old_sent, old_rtt)) = self.previous.replace((lost, sent, srtt)) else {
            return;
        };
        if sent < old_sent || lost < old_lost {
            self.loss_ppm = None;
            self.window.clear();
            self.jitter_us = None;
            return;
        }
        // Quinn exposes SRTT but not RTTVAR. Track variation between periodic
        // samples separately so host polling never smooths the live SRTT again.
        let change = srtt.abs_diff(old_rtt).as_micros();
        self.jitter_us = Some(
            u64::try_from((3 * u128::from(self.jitter_us.unwrap_or_default()) + change) / 4)
                .unwrap_or(u64::MAX),
        );

        // Coalesce fast probes into at most 50 buckets. Retire losses with
        // the sends they describe so an idle tail cannot poison a new burst.
        let now = tokio::time::Instant::now();
        while self
            .window
            .front()
            .is_some_and(|b| now.duration_since(b.at) >= Duration::from_secs(5))
        {
            self.window.pop_front();
        }
        let delta = sent - old_sent;
        let mut remaining = lost - old_lost;
        // A report larger than this interval's entire send count necessarily
        // includes earlier traffic. Charge the most recent outstanding burst
        // first. Otherwise keep the loss in its observation interval so a
        // sustained loss rate survives expiration of older buckets.
        if remaining > delta {
            for bucket in self.window.iter_mut().rev() {
                let attributed = remaining.min(bucket.sent - bucket.lost);
                bucket.lost += attributed;
                remaining -= attributed;
                if remaining == 0 {
                    break;
                }
            }
        }
        if delta > 0 {
            // Reports for sends older than the window have no denominator.
            let current_loss = remaining.min(delta);
            if let Some(bucket) = self.window.back_mut()
                && now.duration_since(bucket.at) < Duration::from_millis(100)
            {
                bucket.sent += delta;
                bucket.lost += current_loss;
            } else {
                self.window.push_back(LossBucket {
                    at: now,
                    sent: delta,
                    lost: current_loss,
                });
            }
        }
        let total_sent = self.window.iter().map(|b| b.sent).sum::<u64>();
        let total_lost = self.window.iter().map(|b| b.lost).sum::<u64>();
        self.loss_ppm = (total_sent != 0)
            .then(|| (u128::from(total_lost) * 1_000_000 / u128::from(total_sent)) as u32);
    }
}

// At most six pinned futures. Rotate the first poll so one busy stream cannot
// consume every cooperative budget. Never cancel an incomplete read or write.
async fn multiplex<F: Future<Output = DisconnectReason>>(streams: Vec<F>) -> DisconnectReason {
    let mut streams = streams.into_iter().map(Box::pin).collect::<Vec<_>>();
    std::future::poll_fn(|cx| {
        for stream in &mut streams {
            let result = stream.as_mut().poll(cx);
            if result.is_ready() {
                return result;
            }
        }
        if !streams.is_empty() {
            streams.rotate_left(1);
        }
        std::task::Poll::Pending
    })
    .await
}

fn specificity(reason: DisconnectReason) -> u8 {
    match reason {
        DisconnectReason::AuthRejected(_) | DisconnectReason::ServerFull => 4,
        DisconnectReason::RemoteClose(0) => 1,
        DisconnectReason::RemoteClose(_) => 3,
        DisconnectReason::TransportFault(_) | DisconnectReason::TimedOut => 2,
        DisconnectReason::LocalClose(_) => 0,
    }
}

// FIN/reset can arrive just ahead of APPLICATION_CLOSE.
pub(super) async fn resolve_lane_exit(
    lane_reason: DisconnectReason,
    closed: impl Future<Output = DisconnectReason>,
) -> DisconnectReason {
    resolve_sibling_exit(lane_reason, std::future::pending(), closed).await
}

async fn resolve_sibling_exit(
    reason: DisconnectReason,
    ordered: impl Future<Output = DisconnectReason>,
    closed: impl Future<Output = DisconnectReason>,
) -> DisconnectReason {
    let mut best = reason;
    let mut ordered_done = false;
    let grace = tokio::time::sleep(CLOSE_GRACE);
    tokio::pin!(ordered, closed, grace);
    loop {
        if matches!(
            best,
            DisconnectReason::AuthRejected(_) | DisconnectReason::ServerFull
        ) {
            return best;
        }
        tokio::select! {
            biased;
            next = &mut ordered, if !ordered_done => {
                if specificity(next) > specificity(best) { best = next; }
                ordered_done = true;
            }
            close = &mut closed => return if specificity(close) >= specificity(best) {close} else {best},
            _ = &mut grace => return best,
        }
    }
}

struct PathMtu {
    limits_state: PayloadLimits,
    max_fast_bytes: usize,
}
impl PathMtu {
    fn observe(&mut self, mtu: usize, updates: &watch::Sender<PayloadLimits>) {
        let limits = &mut self.limits_state;
        let new_max = mtu.min(self.max_fast_bytes);
        if new_max != limits.max_unreliable_payload {
            limits.max_unreliable_payload = new_max;
            limits.revision = limits.revision.saturating_add(1);
            updates.send_replace(*limits);
        }
    }
}

async fn publish_mtu(
    mut revisions: watch::Receiver<PayloadLimits>,
    tx: &EventSender,
    session: SessionId,
) -> DisconnectReason {
    while revisions.changed().await.is_ok() {
        let Ok(credit) = tx.reserve_control().await else {
            break;
        };
        // Read *after* admission so all revisions during backpressure coalesce.
        let limits = *revisions.borrow_and_update();
        if credit
            .send(InternalEvent::LimitsChanged { session, limits })
            .is_err()
        {
            break;
        }
    }
    DisconnectReason::LocalClose(0)
}

async fn write_reliable(
    stream: &mut SendStream,
    rx: mpsc::Receiver<QueuedMessage>,
    stats: Arc<SharedSessionStats>,
    max_payload: usize,
    timeout: Duration,
    control: Option<(oneshot::Receiver<AdmissionRejection>, oneshot::Sender<()>)>,
) -> DisconnectReason {
    let (reject, flushed) = control.unzip();
    let reason = write_data_frames(&mut *stream, rx, stats, max_payload, timeout, reject).await;
    let rejection = match reason {
        DisconnectReason::AuthRejected(auth) => AdmissionRejection::Auth(auth.code()),
        DisconnectReason::ServerFull => AdmissionRejection::Full,
        _ => return reason,
    };
    if let Some(flushed) = flushed {
        let (code, body) = rejection.reason();
        let _ = tokio::time::timeout(REJECT_FLUSH_TIMEOUT, async {
            if let Ok(frame) = encode_handshake_reject(code, body)
                && stream.write_all(&frame).await.is_ok()
            {
                let _ = stream.finish().await;
            }
        })
        .await;
        let _ = flushed.send(());
    }
    reason
}

pub(super) async fn write_data_frames(
    mut stream: impl tokio::io::AsyncWrite + Unpin,
    mut rx: mpsc::Receiver<QueuedMessage>,
    stats: Arc<SharedSessionStats>,
    max_payload: usize,
    timeout: Duration,
    mut reject: Option<oneshot::Receiver<AdmissionRejection>>,
) -> DisconnectReason {
    loop {
        // Switch only at frame boundaries. Dropping the driver closes the data queue
        // before the supervisor necessarily has a chance to forward the rejection.
        let queued = if let Some(reject) = &mut reject {
            tokio::select! {
                biased;
                rejection = reject => return rejection.map_or(DisconnectReason::LocalClose(0), AdmissionRejection::disconnect_reason),
                Some(queued) = rx.recv() => queued,
            }
        } else if let Some(queued) = rx.recv().await {
            queued
        } else {
            return DisconnectReason::LocalClose(0);
        };
        let Some(msg) = queued.dequeue() else {
            continue;
        };
        let Some(tag) = stream_data_tag(msg.lane) else {
            return DisconnectReason::TransportFault(
                reelback_core::TransportFaultKind::ProtocolViolation,
            );
        };
        let Some(header) = crate::protocol::stream_header(tag, msg.payload.len(), max_payload)
        else {
            return DisconnectReason::TransportFault(
                reelback_core::TransportFaultKind::PayloadTooLarge,
            );
        };
        // Keep the per-progress deadline even on partial writes. No payload copy.
        if let Err(reason) = write_segment(&mut stream, &header, timeout).await {
            return reason;
        }
        let handoff = stats.begin_send(msg.payload.len());
        if let Err(reason) = write_segment(&mut stream, &msg.payload, timeout).await {
            return reason;
        }
        handoff.commit();
        tokio::task::yield_now().await;
    }
}

async fn write_segment(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    mut bytes: &[u8],
    timeout: Duration,
) -> Result<(), DisconnectReason> {
    use tokio::io::AsyncWriteExt;
    let fault = DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError);
    while !bytes.is_empty() {
        let n = tokio::time::timeout(timeout, stream.write(bytes))
            .await
            .map_err(|_| DisconnectReason::TimedOut)?
            .map_err(|_| fault)?;
        if n == 0 {
            return Err(fault);
        }
        bytes = bytes.get(n..).ok_or(fault)?;
    }
    Ok(())
}

fn map_application_close(code: u64, reason: &[u8], accept_auth_reject: bool) -> DisconnectReason {
    if let Ok(reason) = std::str::from_utf8(reason)
        && let Some(rejection) = application_rejection(code, reason, accept_auth_reject)
    {
        return rejection;
    }
    DisconnectReason::RemoteClose(u16::try_from(code).unwrap_or(u16::MAX))
}

pub(super) fn map_connection_error(
    err: ConnectionError,
    accept_auth_reject: bool,
) -> DisconnectReason {
    match err {
        ConnectionError::ApplicationClosed(close) => map_application_close(
            close.code().into_inner(),
            close.reason(),
            accept_auth_reject,
        ),
        ConnectionError::ConnectionClosed(_) => DisconnectReason::RemoteClose(0),
        ConnectionError::LocallyClosed => DisconnectReason::LocalClose(0),
        ConnectionError::TimedOut => DisconnectReason::TimedOut,
        ConnectionError::LocalH3Error(_)
        | ConnectionError::QuicProto(_)
        | ConnectionError::CidsExhausted => {
            DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError)
        }
    }
}

async fn read_reliable(
    mut stream: RecvStream,
    tx: EventSender,
    session: SessionId,
    role: WtStreamRole,
    max_payload: usize,
    accept_auth_reject: bool,
    stats: Arc<SharedSessionStats>,
) -> DisconnectReason {
    loop {
        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf).await {
            Ok(()) => {}
            // NotConnected also covers a closed stream on a live connection. The supervisor
            // checks for an actual connection close on every reader and writer exit.
            Err(
                StreamReadExactError::FinishedEarly(0)
                | StreamReadExactError::Read(StreamReadError::NotConnected),
            ) => {
                return DisconnectReason::RemoteClose(0);
            }
            Err(_) => {
                return DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::ProtocolViolation,
                );
            }
        }
        let total_body = u32::from_be_bytes(len_buf) as usize;
        let (lane, payload) = match read_frame_body(
            &mut stream,
            total_body,
            role,
            max_payload,
            accept_auth_reject,
        )
        .await
        {
            Ok(payload) => payload,
            Err(reason) => return reason,
        };
        let received_at = tx.clock.now();
        let msg = InboundMessage {
            session,
            lane,
            payload: payload.into(),
            received_at,
        };
        if tx
            .receive(msg, &stats, UnreliableCapability::Datagram)
            .await
            .is_err()
        {
            return DisconnectReason::LocalClose(0);
        }
        tokio::task::yield_now().await;
    }
}

async fn read_frame_body(
    mut stream: impl tokio::io::AsyncRead + Unpin,
    total_body: usize,
    role: WtStreamRole,
    max_payload: usize,
    accept_auth_reject: bool,
) -> Result<(Lane, Vec<u8>), DisconnectReason> {
    use tokio::io::AsyncReadExt;
    let fault =
        DisconnectReason::TransportFault(reelback_core::TransportFaultKind::ProtocolViolation);
    let payload_len = total_body.checked_sub(1).ok_or(fault)?;
    let can_reject = role == WtStreamRole::Ordered
        && accept_auth_reject
        && (2..=2 + crate::protocol::MAX_REASON_BYTES).contains(&payload_len);
    if payload_len > max_payload && !can_reject {
        return Err(fault);
    }
    let tag = stream.read_u8().await.map_err(|_| fault)?;
    let semantic = stream_data_lane(role, tag);
    if !(tag == FRAME_TAG_HANDSHAKE_REJECT && can_reject)
        && (semantic.is_none() || payload_len > max_payload)
    {
        return Err(fault);
    }
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await.map_err(|_| fault)?;
    if tag == FRAME_TAG_HANDSHAKE_REJECT {
        return Err(match decode_handshake_response(tag, &payload) {
            Ok(HandshakeResponse::Rejected {
                reason_code,
                reason,
            }) => rejection_reason(reason_code, &reason),
            _ => fault,
        });
    }
    Ok((semantic.ok_or(fault)?, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reelback_core::DisconnectReason::{LocalClose, RemoteClose, TimedOut, TransportFault};
    use std::future::{pending, ready};

    #[tokio::test(start_paused = true)]
    async fn saturated_control_coalesces_mtu_without_blocking_datagrams()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = WebTransportConfig {
            max_sessions: 1,
            inbound_event_capacity: 1,
            ..Default::default()
        };
        let (events, mut rx) = EventSender::channel(config.async_limits())?;
        let session = SessionId::new(1, 1);
        let limits = PayloadLimits {
            max_unreliable_payload: 1200,
            revision: 1,
            ..Default::default()
        };
        events
            .send_control(InternalEvent::LimitsChanged { session, limits })
            .await?;
        assert_eq!(events.available_control(), 0);
        let (updates, revisions) = watch::channel(limits);
        let mut path = PathMtu {
            limits_state: limits,
            max_fast_bytes: 1500,
        };
        let publisher = publish_mtu(revisions, &events, session);
        tokio::pin!(publisher);
        let stats = Arc::new(SharedSessionStats::new(64, events.clock.clone()));
        let (tx, fast) = mpsc::channel(1);
        let snapshots = LatestSnapshotSlot::default();
        let (seen, mut observed) = mpsc::unbounded_channel();
        let mut mtu = 1200;
        let period = Duration::from_millis(10);
        let writer = drive_datagrams(fast, &snapshots, period, |work| {
            match work {
                DatagramWork::Probe => {
                    mtu -= 10;
                    path.observe(mtu, &updates);
                    let _ = seen.send(None);
                }
                DatagramWork::Data(msg) => {
                    let _ = seen.send(Some(msg.lane));
                }
            }
            Ok(())
        });
        tokio::pin!(writer);
        for _ in 0..3 {
            tokio::select! {
                biased;
                _ = &mut writer => return Err("writer stopped".into()),
                _ = &mut publisher => return Err("publisher stopped".into()),
                probe = observed.recv() => assert_eq!(probe, Some(None)),
            }
            let fast = QueuedMessage::reserve(&stats, OutboundMessage::fast_input(vec![1], None))
                .map_err(|e| e.error)?;
            tx.try_send(fast).map_err(|_| "fast queue full")?;
            snapshots
                .replace_latest(&stats, 64, OutboundMessage::fast_snapshot(vec![2], None))
                .map_err(|e| e.error)?;
            let mut lanes = Vec::new();
            for _ in 0..2 {
                tokio::select! {
                    biased;
                    _ = &mut writer => return Err("writer stopped".into()),
                    _ = &mut publisher => return Err("publisher stopped".into()),
                    lane = observed.recv() => lanes.push(lane.flatten()),
                }
            }
            assert!(
                lanes.contains(&Some(Lane::UnreliableFast))
                    && lanes.contains(&Some(Lane::UnreliableLatest))
            );
            assert_eq!(rx.len(), 1);
        }
        drop(rx.try_recv()?);
        let event = tokio::select! {
            biased;
            _ = &mut publisher => return Err("publisher stopped".into()),
            event = rx.recv() => event,
        };
        assert!(
            matches!(event, Some((InternalEvent::LimitsChanged{limits,..},_)) if limits.revision==4 && limits.max_unreliable_payload==1170)
        );
        assert!(rx.is_empty());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn sibling_fin_keeps_ordered_and_application_close_live_through_flush() {
        for expected in [
            DisconnectReason::auth_rejected(403),
            DisconnectReason::auth_rejected(409),
            DisconnectReason::ServerFull,
        ] {
            let late = || async {
                tokio::time::sleep(REJECT_FLUSH_TIMEOUT + REJECT_PEER_WAIT).await;
                expected
            };
            assert_eq!(
                resolve_sibling_exit(RemoteClose(0), pending(), late()).await,
                expected
            );
            assert_eq!(
                resolve_sibling_exit(RemoteClose(0), late(), pending()).await,
                expected
            );
        }
        assert_eq!(
            map_application_close(403, b"FULL:503", true),
            RemoteClose(403)
        );
    }

    #[tokio::test]
    async fn blocked_control_writer_cannot_stall_gameplay() -> Result<(), Box<dyn std::error::Error>>
    {
        use tokio::io::AsyncReadExt;
        let stats = Arc::new(SharedSessionStats::new(1024, Arc::default()));
        let (control, mut blocked) = tokio::io::duplex(1);
        let (game, mut peer) = tokio::io::duplex(64);
        let mut writers = Vec::new();
        let mut guards = Vec::new();
        for (socket, message) in [
            (control, OutboundMessage::reliable_ordered(vec![1; 32])),
            (game, OutboundMessage::reliable_gameplay(vec![42])),
        ] {
            let (tx, rx) = mpsc::channel(1);
            let queued = QueuedMessage::reserve(&stats, message).map_err(|e| e.error)?;
            tx.try_send(queued).map_err(|_| "queue closed")?;
            guards.push(tx);
            writers.push(write_data_frames(
                socket,
                rx,
                stats.clone(),
                64,
                Duration::from_secs(2),
                None,
            ));
        }
        let read = async {
            let _prefix = blocked.read_u8().await?;
            let mut wire = [0; 6];
            peer.read_exact(&mut wire).await?;
            Ok::<_, std::io::Error>(wire)
        };
        tokio::select! {
            _ = multiplex(writers) => return Err("writer exited before gameplay arrived".into()),
            wire = read => assert_eq!(wire?,[0,0,0,2,crate::FRAME_TAG_DATA,42]),
        }
        assert_eq!(stats.sent_bytes(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn six_lanes_share_existing_stream_roles_and_datagrams()
    -> Result<(), crate::ProtocolError> {
        let malformed = crate::ProtocolError::MalformedFrame;
        for lane in Lane::ALL {
            for bytes in [b"".as_slice(), b"payload"] {
                if lane.is_unreliable() {
                    let wire = encode_lane_datagram(lane, bytes).ok_or(malformed)?;
                    assert_eq!(decode_datagram(&wire)?, DecodedDatagram::Data(lane, bytes));
                    assert_eq!(stream_data_tag(lane), None);
                } else {
                    let role = match lane {
                        Lane::ReliableOrdered => WtStreamRole::Ordered,
                        Lane::ReliableOrderedGameplay => WtStreamRole::Gameplay,
                        _ => WtStreamRole::Bulk(0),
                    };
                    let tag = stream_data_tag(lane).ok_or(malformed)?;
                    let frame = crate::encode_stream_frame(tag, bytes, 64)?;
                    let body = frame.get(4..).ok_or(malformed)?;
                    assert_eq!(
                        read_frame_body(body, body.len(), role, 64, false).await,
                        Ok((lane, bytes.to_vec()))
                    );
                    assert!(encode_lane_datagram(lane, bytes).is_none());
                }
            }
        }
        for (role, tag) in [
            (WtStreamRole::Bulk(0), 0x12),
            (WtStreamRole::Ordered, crate::FRAME_TAG_UNORDERED),
        ] {
            assert_eq!(
                read_frame_body([tag].as_slice(), 1, role, 64, true).await,
                Err(TransportFault(
                    reelback_core::TransportFaultKind::ProtocolViolation
                ))
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejection_is_a_bounded_server_to_client_ordered_control_frame()
    -> Result<(), crate::ProtocolError> {
        let frame = encode_handshake_reject(409, "auth rejected")?;
        let body = frame.get(4..).ok_or(crate::ProtocolError::MalformedFrame)?;
        for (lane, client, expected) in [
            (
                WtStreamRole::Ordered,
                true,
                DisconnectReason::auth_rejected(409),
            ),
            (
                WtStreamRole::Ordered,
                false,
                TransportFault(reelback_core::TransportFaultKind::ProtocolViolation),
            ),
            (
                WtStreamRole::Bulk(0),
                true,
                TransportFault(reelback_core::TransportFaultKind::ProtocolViolation),
            ),
        ] {
            assert_eq!(
                read_frame_body(body, body.len(), lane, 512, client).await,
                Err(expected)
            );
        }
        for len in [1, 2, 258, 259] {
            let mut body = vec![FRAME_TAG_HANDSHAKE_REJECT];
            body.resize(len + 1, 0);
            let expected = if matches!(len, 2 | 258) {
                DisconnectReason::auth_rejected(0)
            } else {
                TransportFault(reelback_core::TransportFaultKind::ProtocolViolation)
            };
            assert_eq!(
                read_frame_body(
                    body.as_slice(),
                    body.len(),
                    WtStreamRole::Ordered,
                    512,
                    true
                )
                .await,
                Err(expected)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn lane_exit_keeps_the_more_specific_reason() {
        let proto_fault = TransportFault(reelback_core::TransportFaultKind::ProtocolViolation);
        for (lane, closed) in [
            (DisconnectReason::auth_rejected(409), LocalClose(0)),
            (RemoteClose(7), LocalClose(0)),
            (DisconnectReason::auth_rejected(409), RemoteClose(7)),
            (RemoteClose(7), TimedOut),
            (proto_fault, RemoteClose(0)),
            (RemoteClose(0), LocalClose(7)),
        ] {
            assert_eq!(resolve_lane_exit(lane, ready(closed)).await, lane);
            assert_eq!(resolve_lane_exit(closed, ready(lane)).await, lane);
        }
        assert_eq!(
            resolve_lane_exit(TimedOut, ready(proto_fault)).await,
            proto_fault
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lane_exit_allows_a_bounded_grace_period_for_application_close() {
        for lane in [
            RemoteClose(0),
            TransportFault(reelback_core::TransportFaultKind::ProtocolViolation),
            TransportFault(reelback_core::TransportFaultKind::IoError),
        ] {
            let rejected = map_application_close(409, b"AUTH:409", true);
            assert_eq!(
                resolve_lane_exit(lane, ready(rejected)).await,
                DisconnectReason::auth_rejected(409)
            );
            let late = async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                DisconnectReason::ServerFull
            };
            assert_eq!(
                resolve_lane_exit(lane, late).await,
                DisconnectReason::ServerFull
            );
            let start = tokio::time::Instant::now();
            assert_eq!(resolve_lane_exit(lane, pending()).await, lane);
            assert!(start.elapsed() >= Duration::from_millis(25));
        }
    }

    #[test]
    fn application_close_requires_a_valid_server_auth_reason() {
        for code in [0, 409, 0x5343, u16::MAX] {
            let reason = format!("AUTH:{code}");
            assert_eq!(
                map_application_close(42, reason.as_bytes(), true),
                DisconnectReason::auth_rejected(code)
            );
            assert_eq!(
                map_application_close(42, reason.as_bytes(), false),
                RemoteClose(42)
            );
        }
        for reason in [
            b"session ended".as_slice(),
            b"AUTH:",
            b"AUTH:+409",
            b"AUTH:65536",
            b"AUTH:409 ",
            b"AUTH:\xff",
        ] {
            assert_eq!(map_application_close(409, reason, true), RemoteClose(409));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_probe_waits_for_the_configured_interval() {
        let start = tokio::time::Instant::now();
        let period = Duration::from_millis(20);
        let mut ticker = probe_interval(period);
        assert_eq!(ticker.tick().await, start + period);
        assert_eq!(ticker.tick().await, start + period * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn recent_loss_is_visible_after_a_long_clean_window() {
        let mut samples = PathSamples::default();
        samples.observe(0, 10, Duration::from_millis(10));
        assert_eq!(samples.jitter_us, None);
        samples.observe(0, 1_000_000, Duration::from_millis(10));
        assert_eq!(samples.jitter_us, Some(0));
        assert_eq!(samples.loss_ppm, Some(0));
        tokio::time::advance(Duration::from_secs(5)).await;
        samples.observe(5, 1_000_010, Duration::from_millis(30));
        assert_eq!(samples.loss_ppm, Some(500_000));
        assert_eq!(samples.jitter_us, Some(5000));
        samples.observe(5, 1_000_010, Duration::from_millis(30));
        assert_eq!(samples.loss_ppm, Some(500_000));
        samples.observe(5, 1_000_020, Duration::from_millis(30));
        assert_eq!(samples.loss_ppm, Some(250_000));
        samples.observe(0, 0, Duration::ZERO);
        assert_eq!((samples.loss_ppm, samples.jitter_us), (None, None));
    }

    #[tokio::test(start_paused = true)]
    async fn steady_loss_survives_sliding_window_rollover() {
        let mut samples = PathSamples::default();
        samples.observe(0, 0, Duration::ZERO);
        for tick in 1..=1200 {
            tokio::time::advance(Duration::from_millis(10)).await;
            samples.observe(tick * 5, tick * 100, Duration::ZERO);
            assert_eq!(samples.loss_ppm, Some(50_000));
            assert!(samples.window.len() <= 50);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_burst_losses_survive_idle_and_sparse_intervals_then_expire() {
        for extra in [0, 1] {
            let mut samples = PathSamples::default();
            samples.observe(0, 0, Duration::ZERO);
            samples.observe(0, 100, Duration::ZERO);
            tokio::time::advance(Duration::from_secs(2)).await;
            samples.observe(5, 100 + extra, Duration::ZERO);
            assert_eq!(samples.loss_ppm, Some((5_000_000 / (100 + extra)) as u32));
            tokio::time::advance(Duration::from_secs(2)).await;
            samples.observe(6, 120, Duration::ZERO);
            assert_eq!(samples.loss_ppm, Some(50_000));
            tokio::time::advance(Duration::from_secs(1)).await;
            samples.observe(6, 120, Duration::ZERO);
            // Cumulative sends went from 100 to 120 in both cases. Only the
            // single later loss remains after the first 100 sends expire.
            assert_eq!(samples.loss_ppm, Some(50_000));
            tokio::time::advance(Duration::from_secs(5)).await;
            samples.observe(6, 120, Duration::ZERO);
            assert_eq!(samples.loss_ppm, None);
        }
    }

    #[tokio::test]
    async fn full_and_hook_503_are_distinct_on_ordered_stream_and_close()
    -> Result<(), crate::ProtocolError> {
        for (rejection, marker, expected) in [
            (
                AdmissionRejection::Full,
                reelback_driver_tokio::handshake::FULL_REASON,
                DisconnectReason::ServerFull,
            ),
            (
                AdmissionRejection::Auth(503),
                "AUTH:503",
                DisconnectReason::auth_rejected(503),
            ),
        ] {
            assert_eq!(rejection.close_marker(), marker);
            let (code, body) = rejection.reason();
            let wire = encode_handshake_reject(code, body)?;
            let frame = wire.get(4..).ok_or(crate::ProtocolError::MalformedFrame)?;
            assert_eq!(
                read_frame_body(frame, frame.len(), WtStreamRole::Ordered, 32, true).await,
                Err(expected)
            );
            assert_eq!(
                map_application_close(503, marker.as_bytes(), true),
                expected
            );
            assert_eq!(
                map_application_close(503, marker.as_bytes(), false),
                RemoteClose(503)
            );
        }
        Ok(())
    }

    #[test]
    fn split_header_matches_wire_codec_for_empty_and_max_frames() -> Result<(), crate::ProtocolError>
    {
        for len in [0, 1, 16 * 1024, 256 * 1024] {
            let payload = vec![1; len];
            let wire = crate::encode_stream_frame(crate::FRAME_TAG_DATA, &payload, len)?;
            let header = crate::protocol::stream_header(crate::FRAME_TAG_DATA, len, len)
                .ok_or(crate::ProtocolError::MalformedFrame)?;
            assert_eq!(wire.get(..5), Some(header.as_slice()));
        }
        assert_eq!(
            crate::protocol::stream_header(1, usize::MAX, usize::MAX),
            None
        );
        Ok(())
    }
}
