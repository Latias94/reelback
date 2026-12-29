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
) {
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
    let stats = Arc::new(SharedSessionStats::new(
        config.max_outbound_bytes_per_session,
        event_tx.clock.clone(),
    ));
    let mut samples = PathSamples::default();
    samples.sample_path(&conn, &stats);

    let (lane0_tx, mut lane0_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let snapshots = Arc::new(LatestSnapshotSlot::default());
    let (gameplay_tx, gameplay_rx) = mpsc::channel(config.per_lane_queue_capacity);
    let (lane2_tx, lane2_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (close_tx, mut close_rx) = mpsc::channel::<DisconnectReason>(4);

    // Direct per-stream queues keep unordered traffic independent of bulk writes.
    let pool_len = bulk_streams.len().max(1);
    let per_slot_cap = (config.per_lane_queue_capacity / pool_len).max(1);
    let mut bulk_slot_txs = Vec::with_capacity(pool_len);
    let mut bulk_slot_rxs = Vec::with_capacity(pool_len);
    for _ in 0..bulk_streams.len() {
        let (tx, rx) = mpsc::channel::<QueuedMessage>(per_slot_cap);
        bulk_slot_txs.push(tx);
        bulk_slot_rxs.push(rx);
    }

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
    let dedicated = [
        (
            ordered_stream,
            lane2_rx,
            WtStreamRole::Ordered,
            ordered_control,
        ),
        (gameplay_stream, gameplay_rx, WtStreamRole::Gameplay, None),
    ];
    let bulk = bulk_streams
        .into_iter()
        .zip(bulk_slot_rxs)
        .zip(0u8..)
        .map(|((pair, rx), slot)| (pair, rx, WtStreamRole::Bulk(slot), None));
    let mut readers = Vec::with_capacity(pool_len + 2);
    let mut writers = Vec::with_capacity(pool_len + 2);
    for ((send, recv), rx, role, control) in dedicated.into_iter().chain(bulk) {
        writers.push(write_reliable(
            send,
            rx,
            stats.clone(),
            max_reliable_message,
            config.reliable_write_timeout,
            control,
        ));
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
            let datagrams = async {
                let mut ticker = probe_interval(Duration::from_millis(config.keepalive_interval_ms));
                let mut seq = 0_u64;
                loop {
                    let queued = tokio::select! {
                        _ = ticker.tick() => {
                            samples.sample_path(&c, &st);
                            seq = seq.wrapping_add(1);
                            let _ = c.send_datagram(encode_keepalive_datagram(DATAGRAM_TAG_PING, seq).as_slice());
                            let _ = c.send_datagram(encode_received_bytes(st.received_bytes()).as_slice());
                            if publish_mtu(&mut mtu, &c, &events, session_id).await.is_err() {
                                return DisconnectReason::LocalClose(0);
                            }
                            continue;
                        }
                        msg = lane0_rx.recv() => msg,
                        msg = tokio::task::coop::cooperative(snapshots.recv_latest()) => msg,
                    };
                    let Some(queued) = queued else {
                        return DisconnectReason::LocalClose(0);
                    };
                    let Some(msg) = queued.dequeue() else {
                        continue;
                    };
                    let Some(wire) = encode_lane_datagram(msg.lane, &msg.payload) else {
                        return DisconnectReason::TransportFault(11);
                    };
                    // Quinn may evict an older input to make room. Shed replaceable
                    // snapshots before submitting them when the native buffer is full.
                    if msg.is_replaceable()
                        && c.quic_connection().datagram_send_buffer_space()
                            < wire.len().saturating_add(8)
                    {
                        st.record_drop();
                        continue;
                    }
                    let handoff = st.begin_send(msg.payload.len());
                    if c.send_datagram(wire).is_ok() {
                        handoff.commit();
                    } else {
                        drop(handoff);
                        st.record_drop();
                        if publish_mtu(&mut mtu, &c, &events, session_id).await.is_err() {
                            return DisconnectReason::LocalClose(0);
                        }
                    }
                }
            };
            tokio::select! {
                reason = multiplex(writers) => reason,
                reason = datagrams => reason,
            }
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
            result = conn.accept_bi() => result.map_or_else(|err|map_connection_error(err,accept_auth_reject), |_| DisconnectReason::TransportFault(14)),
            result = conn.accept_uni() => result.map_or_else(|err|map_connection_error(err,accept_auth_reject), |_| DisconnectReason::TransportFault(15)),
        }
    };
    tokio::pin!(receive);

    // Wait for local disconnect, driver shutdown (`watch`), channel drop (`None`), or remote close.
    let connection_close =
        || async { map_connection_error(conn.closed().await, accept_auth_reject) };
    let disconnect_reason = tokio::select! {
        biased;
        reason = local_close(&mut close_rx, &mut shutdown_rx) => reason,
        reason = &mut receive => resolve_lane_exit(reason,connection_close()).await,
        done = tx_task.join_next() => {
            // A driver drop can wake a lane between polling local_close and join_next.
            if let Ok(explicit) = close_rx.try_recv() {
                explicit
            } else if let Some(Ok(reason)) = done {
                resolve_lane_exit(reason, connection_close()).await
            } else {
                DisconnectReason::TransportFault(16)
            }
        },
        reason = connection_close() => reason,
    };

    match disconnect_reason {
        DisconnectReason::AuthRejected(_) | DisconnectReason::ServerFull => {
            let rejection = match disconnect_reason {
                DisconnectReason::AuthRejected(code) => AdmissionRejection::Auth(code),
                _ => AdmissionRejection::Full,
            };
            // Browser clients also need a rejection on the ordered stream.
            if let Some((reject_tx, flushed)) = auth_reject {
                let _ = reject_tx.send(rejection);
                let _ = tokio::time::timeout(REJECT_FLUSH_TIMEOUT, flushed).await;
                let _ = tokio::time::timeout(Duration::from_millis(100), conn.closed()).await;
            }
            conn_guard.close_now(
                u32::from(rejection.reason().0),
                rejection.close_marker().as_bytes(),
            );
        }
        DisconnectReason::LocalClose(code)
        | DisconnectReason::RemoteClose(code)
        | DisconnectReason::TransportFault(code) => {
            conn_guard.close_now(u32::from(code), b"session ended");
        }
        DisconnectReason::TimedOut => conn_guard.close_now(17, b"session ended"),
    }
    tx_task.shutdown().await;
    snapshots_guard.close();
    event_tx
        .finish_session(session_permit, session_id, disconnect_reason)
        .await;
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
    jitter_us: u64,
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
            self.jitter_us = 0;
            return;
        }
        // Quinn exposes SRTT but not RTTVAR. Track variation between periodic
        // samples separately so host polling never smooths the live SRTT again.
        let change = srtt.abs_diff(old_rtt).as_micros();
        self.jitter_us =
            u64::try_from((3 * u128::from(self.jitter_us) + change) / 4).unwrap_or(u64::MAX);
        let sent_delta = sent - old_sent;
        if sent_delta > 0 {
            let sample = (u128::from((lost - old_lost).min(sent_delta)) * 1_000_000
                / u128::from(sent_delta)) as u32;
            self.loss_ppm = Some(self.loss_ppm.map_or(sample, |old| (3 * old + sample) / 4));
        }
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
    match tokio::time::timeout(Duration::from_millis(25), closed).await {
        Ok(reason) if specificity(reason) >= specificity(lane_reason) => reason,
        _ => lane_reason,
    }
}

struct PathMtu {
    limits_state: PayloadLimits,
    max_fast_bytes: usize,
}
impl PathMtu {
    fn check_mtu_update(&mut self, conn: &Connection) -> Option<PayloadLimits> {
        let limits = &mut self.limits_state;
        let new_max = current_max_unreliable_payload(conn).min(self.max_fast_bytes);
        if new_max == limits.max_unreliable_payload {
            return None;
        }
        limits.max_unreliable_payload = new_max;
        limits.revision = limits.revision.saturating_add(1);
        Some(*limits)
    }
}
async fn publish_mtu(
    mtu: &mut PathMtu,
    conn: &Connection,
    tx: &EventSender,
    session: SessionId,
) -> Result<(), reelback_core::SendError> {
    if let Some(limits) = mtu.check_mtu_update(conn) {
        tx.send_control(InternalEvent::LimitsChanged { session, limits })
            .await?;
    }
    Ok(())
}

async fn write_reliable(
    mut stream: SendStream,
    rx: mpsc::Receiver<QueuedMessage>,
    stats: Arc<SharedSessionStats>,
    max_payload: usize,
    timeout: Duration,
    control: Option<(oneshot::Receiver<AdmissionRejection>, oneshot::Sender<()>)>,
) -> DisconnectReason {
    let (reject, flushed) = control.unzip();
    let reason = write_data_frames(&mut stream, rx, stats, max_payload, timeout, reject).await;
    let rejection = match reason {
        DisconnectReason::AuthRejected(code) => AdmissionRejection::Auth(code),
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
            return DisconnectReason::TransportFault(11);
        };
        let Some(header) = crate::protocol::stream_header(tag, msg.payload.len(), max_payload)
        else {
            return DisconnectReason::TransportFault(10);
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
    let fault = DisconnectReason::TransportFault(12);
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
        && let Some(rejection) = server_close_reason(reason, accept_auth_reject)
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
        | ConnectionError::CidsExhausted => DisconnectReason::TransportFault(18),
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
            Err(_) => return DisconnectReason::TransportFault(11),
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
    let fault = DisconnectReason::TransportFault(11);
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
    use reelback_core::DisconnectReason::{
        AuthRejected, LocalClose, RemoteClose, TimedOut, TransportFault,
    };
    use std::future::{pending, ready};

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
                Err(TransportFault(11))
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
            (WtStreamRole::Ordered, true, AuthRejected(409)),
            (WtStreamRole::Ordered, false, TransportFault(11)),
            (WtStreamRole::Bulk(0), true, TransportFault(11)),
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
                AuthRejected(0)
            } else {
                TransportFault(11)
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
        for (lane, closed) in [
            (AuthRejected(409), LocalClose(0)),
            (RemoteClose(7), LocalClose(0)),
            (AuthRejected(409), RemoteClose(7)),
            (RemoteClose(7), TimedOut),
            (TransportFault(11), RemoteClose(0)),
            (RemoteClose(0), LocalClose(7)),
        ] {
            assert_eq!(resolve_lane_exit(lane, ready(closed)).await, lane);
            assert_eq!(resolve_lane_exit(closed, ready(lane)).await, lane);
        }
        assert_eq!(
            resolve_lane_exit(TimedOut, ready(TransportFault(11))).await,
            TransportFault(11)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lane_exit_allows_a_bounded_grace_period_for_application_close() {
        for lane in [RemoteClose(0), TransportFault(11), TransportFault(12)] {
            let rejected = map_application_close(409, b"AUTH:409", true);
            assert_eq!(
                resolve_lane_exit(lane, ready(rejected)).await,
                AuthRejected(409)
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
                AuthRejected(code)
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

    #[test]
    fn recent_loss_is_visible_after_a_long_clean_window() {
        let mut samples = PathSamples::default();
        samples.observe(0, 10, Duration::from_millis(10));
        samples.observe(0, 1_000_000, Duration::from_millis(10));
        assert_eq!(samples.loss_ppm, Some(0));
        samples.observe(5, 1_000_010, Duration::from_millis(30));
        assert_eq!(samples.loss_ppm, Some(125_000));
        assert_eq!(samples.jitter_us, 5000);
        samples.observe(5, 1_000_010, Duration::from_millis(30));
        assert_eq!(samples.loss_ppm, Some(125_000));
        samples.observe(5, 1_000_020, Duration::from_millis(30));
        assert_eq!(samples.loss_ppm, Some(93_750));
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
            (AdmissionRejection::Auth(503), "AUTH:503", AuthRejected(503)),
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
