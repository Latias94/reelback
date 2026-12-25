//! Active QUIC session lifecycle and lane tasks.
use super::*;
use crate::protocol::{
    DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedDatagram, FRAME_TAG_DATA, decode_datagram,
    encode_datagram_data, encode_keepalive_datagram, encode_stream_frame,
};
use wtransport::error::{ConnectionError, StreamReadError, StreamReadExactError};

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
    conn: Arc<Connection>,
    mut conn_guard: CloseConnOnDrop,
    session_id: SessionId,
    peer_id: Option<PeerId>,
    config: WebTransportConfig,
    max_reliable_message: usize,
    ordered_stream: (SendStream, RecvStream),
    bulk_streams: Vec<(SendStream, RecvStream)>,
    _session_permit: Option<OwnedSemaphorePermit>,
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
    let mut caps = config.capabilities();
    caps.unreliable = unreliable_capability(limits);
    caps.max_reliable_message = max_reliable_message;

    let stats = Arc::new(SharedSessionStats::new(
        limits,
        config,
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

    let handle = SessionHandle {
        peer_id,
        lane0_tx,
        bulk_slot_txs,
        bulk_rr_low: AtomicUsize::new(0),
        lane2_tx,
        close_tx,
        capabilities: caps,
        limits,
        stats: Arc::clone(&stats),
        connected: true,
        terminal_pending: false,
    };
    if event_tx
        .send(InternalEvent::SessionReady {
            session: session_id,
            handle,
            limits,
        })
        .await
        .is_err()
    {
        conn_guard.close_now(0, b"driver dropped");
        return;
    }

    // `JoinSet` automatically aborts EVERY spawned child task on Drop (zero leaks on cancel!).
    let mut sub_tasks: JoinSet<DisconnectReason> = JoinSet::new();

    // 1. Lane 0 Datagram sender task.
    {
        let c = Arc::clone(&conn);
        let st = Arc::clone(&stats);
        let ev_tx = event_tx.clone();
        sub_tasks.spawn_on(
            async move {
                while let Some(queued) = lane0_rx.recv().await {
                    let Some(msg) = queued.dequeue() else {
                        continue;
                    };
                    let len = msg.payload.len();
                    let wire = encode_datagram_data(&msg.payload);
                    let send_res = c.send_datagram(wire);
                    if send_res.is_ok() {
                        st.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
                    } else {
                        st.application_drops.fetch_add(1, Ordering::Relaxed);
                        if publish_mtu(&st, &c, &ev_tx, session_id).await.is_err() {
                            return DisconnectReason::LocalClose(0);
                        }
                    }
                }
                DisconnectReason::LocalClose(0)
            },
            &rt,
        );
    }

    // 2. Lane 0 Datagram receiver + dynamic MTU / RTT telemetry observer.
    {
        let c = Arc::clone(&conn);
        let ev_tx = event_tx.clone();
        let st = Arc::clone(&stats);
        sub_tasks.spawn_on(
            async move {
                while let Ok(dgram) = c.receive_datagram().await {
                    st.store_rtt(c.rtt());
                    if publish_mtu(&st, &c, &ev_tx, session_id).await.is_err() {
                        return DisconnectReason::LocalClose(0);
                    }
                    match decode_datagram(dgram.payload().as_ref()) {
                        Ok(DecodedDatagram::Data(bytes)) => {
                            if bytes.len() > config.max_inbound_bytes {
                                st.application_drops.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            if ev_tx
                                .send(InternalEvent::Inbound(InboundMessage {
                                    session: session_id,
                                    lane: Lane::UnreliableFast,
                                    payload: bytes.to_vec(),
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
                DisconnectReason::RemoteClose(0)
            },
            &rt,
        );
    }

    // One reader and one writer per negotiated stream. Every exit is terminal.
    let ordered = std::iter::once((ordered_stream, lane2_rx, Lane::ReliableOrdered));
    let bulk = bulk_streams
        .into_iter()
        .zip(bulk_slot_rxs)
        .map(|(pair, rx)| (pair, rx, Lane::ReliableBulk));
    for ((send, recv), rx, lane) in ordered.chain(bulk) {
        sub_tasks.spawn_on(
            write_reliable(
                send,
                rx,
                stats.clone(),
                max_reliable_message,
                config.reliable_write_timeout,
            ),
            &rt,
        );
        sub_tasks.spawn_on(
            read_reliable(
                Arc::clone(&conn),
                recv,
                event_tx.clone(),
                session_id,
                lane,
                max_reliable_message,
            ),
            &rt,
        );
    }

    // Keepalive ping & periodic RTT/MTU sampler (keeps MTU fresh even for outbound-only peers).
    {
        let c = Arc::clone(&conn);
        let st = Arc::clone(&stats);
        let ev_tx = event_tx.clone();
        let interval_ms = config.keepalive_interval_ms.max(250);
        sub_tasks.spawn_on(
            async move {
                let mut seq: u64 = 1;
                let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
                loop {
                    ticker.tick().await;
                    st.store_rtt(c.rtt());
                    if publish_mtu(&st, &c, &ev_tx, session_id).await.is_err() {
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
                    res = c.accept_bi() => if res.is_ok() { DisconnectReason::TransportFault(14) } else { DisconnectReason::RemoteClose(0) },
                    res = c.accept_uni() => if res.is_ok() { DisconnectReason::TransportFault(15) } else { DisconnectReason::RemoteClose(0) },
                }
            },
            &rt,
        );
    }

    // Wait for local disconnect, driver shutdown (`watch`), channel drop (`None`), or remote close.
    let disconnect_reason = if *shutdown_rx.borrow() {
        conn_guard.close_now(0, b"driver shutdown");
        DisconnectReason::LocalClose(0)
    } else {
        tokio::select! {
            res = close_rx.recv() => {
                conn_guard.close_now(0, b"local disconnect");
                res.unwrap_or(DisconnectReason::LocalClose(0))
            }
            _ = shutdown_rx.changed() => {
                conn_guard.close_now(0, b"driver shutdown");
                DisconnectReason::LocalClose(0)
            }
            err = conn.closed() => map_connection_error(err),
            done = sub_tasks.join_next() => match done {
                Some(Ok(reason)) => reason,
                _ => DisconnectReason::TransportFault(16),
            },
        }
    };

    let code = match disconnect_reason {
        DisconnectReason::TransportFault(code) => u32::from(code),
        DisconnectReason::TimedOut => 17,
        _ => 0,
    };
    conn_guard.close_now(code, b"session ended");
    sub_tasks.shutdown().await;
    let _ = event_tx
        .send(InternalEvent::Disconnected {
            session: session_id,
            reason: disconnect_reason,
        })
        .await;
}

async fn publish_mtu(
    stats: &SharedSessionStats,
    conn: &Connection,
    tx: &EventSender,
    session: SessionId,
) -> Result<(), ()> {
    if let Some(limits) = stats.check_mtu_update(conn) {
        tx.send(InternalEvent::LimitsChanged { session, limits })
            .await?;
    }
    Ok(())
}

pub(super) async fn write_reliable(
    mut stream: impl tokio::io::AsyncWrite + Unpin,
    mut rx: mpsc::Receiver<QueuedMessage>,
    stats: Arc<SharedSessionStats>,
    max_payload: usize,
    timeout: Duration,
) -> DisconnectReason {
    while let Some(queued) = rx.recv().await {
        let Some(msg) = queued.dequeue() else {
            continue;
        };
        let Ok(frame) = encode_stream_frame(FRAME_TAG_DATA, &msg.payload, max_payload) else {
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
        stats
            .tx_bytes
            .fetch_add(msg.payload.len() as u64, Ordering::Relaxed);
    }
    DisconnectReason::LocalClose(0)
}

fn map_connection_error(err: ConnectionError) -> DisconnectReason {
    match err {
        ConnectionError::ApplicationClosed(close) => {
            let code = u16::try_from(close.code().into_inner()).unwrap_or(u16::MAX);
            DisconnectReason::RemoteClose(code)
        }
        ConnectionError::ConnectionClosed(_) => DisconnectReason::RemoteClose(0),
        ConnectionError::LocallyClosed => DisconnectReason::LocalClose(0),
        ConnectionError::TimedOut => DisconnectReason::TimedOut,
        ConnectionError::LocalH3Error(_)
        | ConnectionError::QuicProto(_)
        | ConnectionError::CidsExhausted => DisconnectReason::TransportFault(18),
    }
}

async fn read_reliable(
    conn: Arc<Connection>,
    mut stream: RecvStream,
    tx: EventSender,
    session: SessionId,
    lane: Lane,
    max_payload: usize,
) -> DisconnectReason {
    loop {
        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf).await {
            Ok(()) => {}
            Err(StreamReadExactError::FinishedEarly(0)) => {
                return DisconnectReason::RemoteClose(0);
            }
            Err(StreamReadExactError::Read(StreamReadError::NotConnected)) => {
                return map_connection_error(conn.closed().await);
            }
            Err(_) => return DisconnectReason::TransportFault(11),
        }
        let total_body = u32::from_be_bytes(len_buf) as usize;
        if total_body == 0 || total_body > max_payload.saturating_add(1) {
            return DisconnectReason::TransportFault(11);
        }
        let mut tag_buf = [0u8; 1];
        match stream.read_exact(&mut tag_buf).await {
            Ok(()) => {}
            Err(StreamReadExactError::Read(StreamReadError::NotConnected)) => {
                return map_connection_error(conn.closed().await);
            }
            Err(_) => return DisconnectReason::TransportFault(11),
        }
        if tag_buf[0] != FRAME_TAG_DATA {
            return DisconnectReason::TransportFault(11);
        }
        let payload_len = total_body - 1;
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            match stream.read_exact(&mut payload).await {
                Ok(()) => {}
                Err(StreamReadExactError::Read(StreamReadError::NotConnected)) => {
                    return map_connection_error(conn.closed().await);
                }
                Err(_) => return DisconnectReason::TransportFault(11),
            }
        }
        let msg = InboundMessage {
            session,
            lane,
            payload,
            received_at: Timestamp::ZERO,
        };
        if tx.send(InternalEvent::Inbound(msg)).await.is_err() {
            return DisconnectReason::LocalClose(0);
        }
    }
}
