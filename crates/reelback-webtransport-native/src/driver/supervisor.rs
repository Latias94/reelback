//! Active QUIC session lifecycle and lane tasks.
use super::*;
use crate::{
    DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedDatagram, FRAME_TAG_HANDSHAKE_REJECT,
    HandshakeResponse, decode_datagram, decode_handshake_response, encode_handshake_reject,
    encode_keepalive_datagram, encode_lane_datagram, encode_stream_frame, stream_data_lane,
    stream_data_tag,
};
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
    bulk_streams: Vec<(SendStream, RecvStream)>,
    session_permit: Option<OwnedSemaphorePermit>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
    reject_extra_peer_streams: bool,
) {
    let mut limits =
        current_payload_limits(&conn, max_reliable_message, config.preferred_bulk_chunk, 1);
    limits.max_unreliable_payload = limits
        .max_unreliable_payload
        .min(config.max_inbound_bytes)
        .min(config.max_outbound_bytes_per_session);
    let caps = config.capabilities();
    let mtu = Arc::new(PathMtu {
        limits_state: Mutex::new(limits),
        max_fast_bytes: config
            .max_inbound_bytes
            .min(config.max_outbound_bytes_per_session),
    });
    let stats = Arc::new(SharedSessionStats::new(
        config.max_outbound_bytes_per_session,
        event_tx.clock.clone(),
    ));
    stats.store_rtt(conn.rtt());

    let (lane0_tx, mut lane0_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (lane2_tx, lane2_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (close_tx, mut close_rx) = mpsc::channel::<DisconnectReason>(4);

    // Direct per-slot channels for the fixed 2..=4 bulk pool (zero double-buffering and zero
    // BulkHigh HoL blocking behind BulkLow).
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
    let _stream_guards = (lane2_tx.clone(), bulk_slot_txs.clone());
    let handle = SessionHandle {
        peer_id,
        lane0_tx,
        bulk_slot_txs,
        bulk_rr_low: AtomicUsize::new(0),
        lane2_tx,
        close_tx,
        capabilities: caps,
        preferred_bulk_chunk: config.preferred_bulk_chunk,
        stats: Arc::clone(&stats),
    };
    let _ = ready.send(InternalEvent::SessionReady {
        session: session_id,
        handle,
        limits,
    });

    // `JoinSet` automatically aborts EVERY spawned child task on Drop (zero leaks on cancel!).
    let mut sub_tasks: JoinSet<DisconnectReason> = JoinSet::new();

    let accept_auth_reject = !reject_extra_peer_streams;

    // 1. Unreliable datagram sender task.
    {
        let c = Arc::clone(&conn);
        let st = Arc::clone(&stats);
        let mtu = mtu.clone();
        let ev_tx = event_tx.clone();
        sub_tasks.spawn_on(
            async move {
                while let Some(queued) = lane0_rx.recv().await {
                    let Some(msg) = queued.dequeue() else {
                        continue;
                    };
                    let len = msg.payload.len();
                    let Some(wire) = encode_lane_datagram(msg.lane, &msg.payload) else {
                        return DisconnectReason::TransportFault(11);
                    };
                    let send_res = c.send_datagram(wire);
                    if send_res.is_ok() {
                        st.record_sent(len);
                    } else {
                        st.record_drop();
                        if publish_mtu(&mtu, &c, &ev_tx, session_id).await.is_err() {
                            return DisconnectReason::LocalClose(0);
                        }
                    }
                }
                DisconnectReason::LocalClose(0)
            },
            &rt,
        );
    }

    // 2. Unreliable datagram receiver + dynamic MTU / RTT telemetry observer.
    {
        let c = Arc::clone(&conn);
        let ev_tx = event_tx.clone();
        let st = Arc::clone(&stats);
        let mtu = mtu.clone();
        sub_tasks.spawn_on(
            async move {
                loop {
                    let dgram = match c.receive_datagram().await {
                        Ok(dgram) => dgram,
                        Err(err) => return map_connection_error(err, accept_auth_reject),
                    };
                    st.store_rtt(c.rtt());
                    if publish_mtu(&mtu, &c, &ev_tx, session_id).await.is_err() {
                        return DisconnectReason::LocalClose(0);
                    }
                    match decode_datagram(dgram.payload().as_ref()) {
                        Ok(DecodedDatagram::Data(lane, bytes)) => {
                            if bytes.len() > config.max_inbound_bytes {
                                st.record_drop();
                                continue;
                            }
                            if ev_tx
                                .send(InternalEvent::Inbound(InboundMessage {
                                    session: session_id,
                                    lane,
                                    payload: dgram.payload().slice_ref(bytes).into(),
                                    received_at: Timestamp::ZERO,
                                }))
                                .await
                                .is_err()
                            {
                                return DisconnectReason::LocalClose(0);
                            }
                        }
                        Ok(DecodedDatagram::Ping(seq)) => {
                            let pong = encode_keepalive_datagram(DATAGRAM_TAG_PONG, seq);
                            let _ = c.send_datagram(pong.as_slice());
                        }
                        Ok(DecodedDatagram::Pong(_)) | Err(_) => {}
                    }
                }
            },
            &rt,
        );
    }

    // One reader and one writer per negotiated stream. Every exit is terminal.
    // Only the server's ordered stream may carry a terminal rejection. Keep the
    // control path independent of the bounded application queue, even on driver drop.
    let (auth_reject, ordered_control) = if reject_extra_peer_streams {
        let (auth_reject_tx, auth_reject_rx) = oneshot::channel::<u16>();
        let (auth_reject_flushed_tx, auth_reject_flushed_rx) = oneshot::channel();
        (
            Some((auth_reject_tx, auth_reject_flushed_rx)),
            Some((auth_reject_rx, auth_reject_flushed_tx)),
        )
    } else {
        (None, None)
    };
    let ordered = std::iter::once((
        ordered_stream,
        lane2_rx,
        Lane::ReliableOrdered,
        ordered_control,
    ));
    let bulk = bulk_streams
        .into_iter()
        .zip(bulk_slot_rxs)
        .map(|(pair, rx)| (pair, rx, Lane::ReliableBulk, None));
    for ((send, recv), rx, lane, control) in ordered.chain(bulk) {
        sub_tasks.spawn_on(
            write_reliable(
                send,
                rx,
                stats.clone(),
                max_reliable_message,
                config.reliable_write_timeout,
                control,
            ),
            &rt,
        );
        sub_tasks.spawn_on(
            read_reliable(
                recv,
                event_tx.clone(),
                session_id,
                lane,
                max_reliable_message,
                accept_auth_reject,
            ),
            &rt,
        );
    }

    // Keepalive ping & periodic RTT/MTU sampler (keeps MTU fresh even for outbound-only peers).
    {
        let c = Arc::clone(&conn);
        let st = Arc::clone(&stats);
        let mtu = mtu.clone();
        let ev_tx = event_tx.clone();
        let interval_ms = config.keepalive_interval_ms.max(250);
        sub_tasks.spawn_on(
            async move {
                let mut seq: u64 = 1;
                let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
                loop {
                    ticker.tick().await;
                    st.store_rtt(c.rtt());
                    if publish_mtu(&mtu, &c, &ev_tx, session_id).await.is_err() {
                        return DisconnectReason::LocalClose(0);
                    }
                    let ping = encode_keepalive_datagram(DATAGRAM_TAG_PING, seq);
                    seq = seq.wrapping_add(1);
                    let _ = c.send_datagram(ping.as_slice());
                }
            },
            &rt,
        );
    }

    // Server-side anti-stream-spam guard (closes peer trying to open streams beyond fixed pool;
    // binds full `Result` so closing connection exits cleanly without `select!` panic).
    if reject_extra_peer_streams {
        let c = Arc::clone(&conn);
        sub_tasks.spawn_on(
            async move {
                tokio::select! {
                    res = c.accept_bi() => match res {
                        Ok(_) => DisconnectReason::TransportFault(14),
                        Err(err) => map_connection_error(err, false),
                    },
                    res = c.accept_uni() => match res {
                        Ok(_) => DisconnectReason::TransportFault(15),
                        Err(err) => map_connection_error(err, false),
                    },
                }
            },
            &rt,
        );
    }

    // Wait for local disconnect, driver shutdown (`watch`), channel drop (`None`), or remote close.
    let connection_close =
        || async { map_connection_error(conn.closed().await, accept_auth_reject) };
    let disconnect_reason = tokio::select! {
        biased;
        reason = local_close(&mut close_rx, &mut shutdown_rx) => reason,
        done = sub_tasks.join_next() => {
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
        DisconnectReason::AuthRejected(code) => {
            // QUIC CONNECTION_CLOSE alone does not expose the reason to browser clients.
            if let Some((auth_reject_tx, auth_reject_flushed_rx)) = auth_reject {
                let _ = auth_reject_tx.send(code);
                let _ = tokio::time::timeout(REJECT_FLUSH_TIMEOUT, auth_reject_flushed_rx).await;
                let _ = tokio::time::timeout(Duration::from_millis(100), conn.closed()).await;
            }
            conn_guard.close_now(u32::from(code), encode_auth_close_reason(code).as_bytes());
        }
        DisconnectReason::LocalClose(code)
        | DisconnectReason::RemoteClose(code)
        | DisconnectReason::TransportFault(code) => {
            conn_guard.close_now(u32::from(code), b"session ended");
        }
        DisconnectReason::TimedOut => conn_guard.close_now(17, b"session ended"),
    }
    sub_tasks.shutdown().await;
    event_tx
        .finish_session(session_permit, session_id, disconnect_reason)
        .await;
}

fn specificity(reason: DisconnectReason) -> u8 {
    match reason {
        DisconnectReason::AuthRejected(_) => 4,
        DisconnectReason::RemoteClose(0) => 1,
        DisconnectReason::RemoteClose(_) => 3,
        DisconnectReason::TransportFault(_) | DisconnectReason::TimedOut => 2,
        DisconnectReason::LocalClose(_) => 0,
    }
}

// FIN and write errors can race APPLICATION_CLOSE. Poll the connection once more after
// joining the lane, without waiting for a live half-closed connection to terminate.
async fn resolve_lane_exit(
    lane_reason: DisconnectReason,
    closed: impl Future<Output = DisconnectReason>,
) -> DisconnectReason {
    tokio::select! {
        biased;
        reason = closed => if specificity(reason) >= specificity(lane_reason) { reason } else { lane_reason },
        _ = std::future::ready(()) => lane_reason,
    }
}

struct PathMtu {
    limits_state: Mutex<PayloadLimits>,
    max_fast_bytes: usize,
}
impl PathMtu {
    /// Atomically checks QUIC `max_datagram_size()` under a single lock so concurrent observers
    /// can never regress `PayloadLimits.revision`.
    fn check_mtu_update(&self, conn: &Connection) -> Option<PayloadLimits> {
        let mut guard = self
            .limits_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let new_max = current_max_unreliable_payload(conn).min(self.max_fast_bytes);
        if new_max == guard.max_unreliable_payload {
            return None;
        }
        guard.max_unreliable_payload = new_max;
        guard.revision = guard.revision.saturating_add(1);
        Some(*guard)
    }
}
async fn publish_mtu(
    mtu: &PathMtu,
    conn: &Connection,
    tx: &EventSender,
    session: SessionId,
) -> Result<(), reelback_core::SendError> {
    if let Some(limits) = mtu.check_mtu_update(conn) {
        tx.send(InternalEvent::LimitsChanged { session, limits })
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
    control: Option<(oneshot::Receiver<u16>, oneshot::Sender<()>)>,
) -> DisconnectReason {
    let (reject, flushed) = control.unzip();
    let reason = write_data_frames(&mut stream, rx, stats, max_payload, timeout, reject).await;
    if let (DisconnectReason::AuthRejected(code), Some(flushed)) = (reason, flushed) {
        let _ = tokio::time::timeout(REJECT_FLUSH_TIMEOUT, async {
            if let Ok(frame) = encode_handshake_reject(code, "auth rejected")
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
    mut reject: Option<oneshot::Receiver<u16>>,
) -> DisconnectReason {
    loop {
        // Switch only at frame boundaries. Dropping the driver closes the data queue
        // before the supervisor necessarily has a chance to forward the rejection.
        let queued = if let Some(reject) = &mut reject {
            tokio::select! {
                biased;
                code = reject => return code.map_or(DisconnectReason::LocalClose(0), DisconnectReason::AuthRejected),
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
        let Ok(frame) = encode_stream_frame(tag, &msg.payload, max_payload) else {
            return DisconnectReason::TransportFault(10);
        };
        // Reset the progress timer only after the stream accepts bytes. A partial
        // frame is never retried on a different stream.
        let mut remaining = frame.as_slice();
        while !remaining.is_empty() {
            let write = tokio::io::AsyncWriteExt::write(&mut stream, remaining);
            match tokio::time::timeout(timeout, write).await {
                Ok(Ok(0) | Err(_)) => return DisconnectReason::TransportFault(12),
                Ok(Ok(n)) => {
                    let Some(rest) = remaining.get(n..) else {
                        return DisconnectReason::TransportFault(12);
                    };
                    remaining = rest;
                }
                Err(_) => return DisconnectReason::TimedOut,
            }
        }
        stats.record_sent(msg.payload.len());
    }
}

fn map_application_close(code: u64, reason: &[u8], accept_auth_reject: bool) -> DisconnectReason {
    if let Ok(reason) = std::str::from_utf8(reason)
        && let Some(auth_code) = decode_auth_close_reason(reason, accept_auth_reject)
    {
        return DisconnectReason::AuthRejected(auth_code);
    }
    DisconnectReason::RemoteClose(u16::try_from(code).unwrap_or(u16::MAX))
}

fn map_connection_error(err: ConnectionError, accept_auth_reject: bool) -> DisconnectReason {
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
    lane: Lane,
    max_payload: usize,
    accept_auth_reject: bool,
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
            lane,
            max_payload,
            accept_auth_reject,
        )
        .await
        {
            Ok(payload) => payload,
            Err(reason) => return reason,
        };
        let msg = InboundMessage {
            session,
            lane,
            payload: payload.into(),
            received_at: Timestamp::ZERO,
        };
        if tx.send(InternalEvent::Inbound(msg)).await.is_err() {
            return DisconnectReason::LocalClose(0);
        }
    }
}

async fn read_frame_body(
    mut stream: impl tokio::io::AsyncRead + Unpin,
    total_body: usize,
    lane: Lane,
    max_payload: usize,
    accept_auth_reject: bool,
) -> Result<(Lane, Vec<u8>), DisconnectReason> {
    use tokio::io::AsyncReadExt;
    let fault = DisconnectReason::TransportFault(11);
    let payload_len = total_body.checked_sub(1).ok_or(fault)?;
    let can_reject = lane == Lane::ReliableOrdered
        && accept_auth_reject
        && (2..=2 + crate::protocol::MAX_REASON_BYTES).contains(&payload_len);
    if payload_len > max_payload && !can_reject {
        return Err(fault);
    }
    let tag = stream.read_u8().await.map_err(|_| fault)?;
    let semantic = stream_data_lane(lane, tag);
    if !(tag == FRAME_TAG_HANDSHAKE_REJECT && can_reject)
        && (semantic.is_none() || payload_len > max_payload)
    {
        return Err(fault);
    }
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await.map_err(|_| fault)?;
    if tag == FRAME_TAG_HANDSHAKE_REJECT {
        return Err(match decode_handshake_response(tag, &payload) {
            Ok(HandshakeResponse::Rejected { reason_code, .. }) => {
                DisconnectReason::AuthRejected(reason_code)
            }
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
                    let role = if lane.is_ordered() {
                        Lane::ReliableOrdered
                    } else {
                        Lane::ReliableBulk
                    };
                    let tag = stream_data_tag(lane).ok_or(malformed)?;
                    let frame = encode_stream_frame(tag, bytes, 64)?;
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
            (Lane::ReliableBulk, crate::FRAME_TAG_GAMEPLAY),
            (Lane::ReliableOrdered, crate::FRAME_TAG_UNORDERED),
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
            (Lane::ReliableOrdered, true, AuthRejected(409)),
            (Lane::ReliableOrdered, false, TransportFault(11)),
            (Lane::ReliableBulk, true, TransportFault(11)),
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
                    Lane::ReliableOrdered,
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

    #[tokio::test]
    async fn lane_exit_prefers_a_ready_close_but_never_waits_for_one() {
        for lane in [RemoteClose(0), TransportFault(11), TransportFault(12)] {
            let rejected = map_application_close(409, b"AUTH:409", true);
            assert_eq!(
                resolve_lane_exit(lane, ready(rejected)).await,
                AuthRejected(409)
            );
            let immediate = tokio::select! {
                biased;
                reason = resolve_lane_exit(lane, pending()) => Some(reason),
                _ = ready(()) => None,
            };
            assert_eq!(immediate, Some(lane));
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
}
