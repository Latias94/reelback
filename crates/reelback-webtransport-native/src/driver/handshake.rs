//! Cumulative-deadline handshake and fixed stream pool negotiation.
use super::supervisor::{CloseConnOnDrop, run_active_session};
use super::*;
use crate::protocol::{
    FRAME_TAG_HANDSHAKE_REQ, HandshakeResponse, STREAM_ROLE_ORDERED, bulk_role_for_slot,
    clamp_bulk_streams, decode_handshake_request, decode_handshake_response, encode_handshake_ok,
    encode_handshake_reject, encode_handshake_request, parse_stream_role, read_stream_frame,
};

/// Runs `fut` bounded by a shared `deadline` and immediate cancellation on `shutdown_rx`.
pub(super) async fn run_until_deadline_or_shutdown<F>(
    deadline: tokio::time::Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
    fut: F,
) -> Result<F::Output, bool>
where
    F: std::future::IntoFuture,
{
    if *shutdown_rx.borrow() {
        return Err(true);
    }
    if tokio::time::Instant::now() >= deadline {
        return Err(false);
    }
    tokio::select! {
        biased;
        _ = shutdown_rx.changed() => Err(true),
        res = tokio::time::timeout_at(deadline, fut.into_future()) => {
            match res {
                Ok(val) if tokio::time::Instant::now() < deadline => Ok(val),
                _ => Err(false),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_server_session(
    incoming: wtransport::endpoint::IncomingSession,
    session_id: SessionId,
    config: WebTransportConfig,
    auth: AuthExecutor,
    handshake_permit: OwnedSemaphorePermit,
    session_sem: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let Ok(Ok(session_req)) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, incoming).await
    else {
        return;
    };
    let Ok(Ok(conn)) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, session_req.accept()).await
    else {
        return;
    };
    let conn = Arc::new(conn);
    let mut conn_guard = CloseConnOnDrop::new(Arc::clone(&conn));

    // Accept Lane 2 Ordered control stream first.
    let Ok(Ok((mut ord_send, mut ord_recv))) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, conn.accept_bi()).await
    else {
        conn_guard.close_now(1, b"handshake timeout");
        return;
    };
    let mut role_buf = [0u8; 1];
    if !matches!(
        run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown_rx,
            ord_recv.read_exact(&mut role_buf)
        )
        .await,
        Ok(Ok(()))
    ) || role_buf[0] != STREAM_ROLE_ORDERED
    {
        conn_guard.close_now(2, b"expected ordered stream");
        return;
    }

    let Ok(Ok((tag, body))) = run_until_deadline_or_shutdown(
        deadline,
        &mut shutdown_rx,
        read_stream_frame(&mut ord_recv, 7 + MAX_AUTH_PAYLOAD_BYTES),
    )
    .await
    else {
        conn_guard.close_now(3, b"invalid handshake frame");
        return;
    };
    if tag != FRAME_TAG_HANDSHAKE_REQ {
        conn_guard.close_now(3, b"unexpected handshake tag");
        return;
    }
    let Ok(req) = decode_handshake_request(&body) else {
        conn_guard.close_now(3, b"malformed handshake");
        return;
    };

    let Ok(auth_result) = run_until_deadline_or_shutdown(
        deadline,
        &mut shutdown_rx,
        auth.authenticate(req.auth_payload, deadline.into_std()),
    )
    .await
    else {
        return;
    };
    // Release the auth-channel sender immediately so active sessions cannot keep the blocking
    // auth worker thread alive after driver shutdown/drop.
    drop(auth);
    let peer_id = match auth_result {
        Ok(id) => id,
        Err(code) => {
            if let Ok(rej) = encode_handshake_reject(code, "auth rejected") {
                let _ = run_until_deadline_or_shutdown(
                    deadline,
                    &mut shutdown_rx,
                    ord_send.write_all(&rej),
                )
                .await;
                let _ =
                    run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, ord_send.finish())
                        .await;
                let close_wait =
                    deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
                let _ = run_until_deadline_or_shutdown(close_wait, &mut shutdown_rx, conn.closed())
                    .await;
            }
            conn_guard.close_now(4, b"auth rejected");
            return;
        }
    };

    // Acquire authenticated session capacity AFTER auth succeeds.
    let Ok(session_permit) = session_sem.try_acquire_owned() else {
        if let Ok(rej) = encode_handshake_reject(503, "server full") {
            let _ = run_until_deadline_or_shutdown(
                deadline,
                &mut shutdown_rx,
                ord_send.write_all(&rej),
            )
            .await;
            let _ =
                run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, ord_send.finish()).await;
            let close_wait = deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
            let _ =
                run_until_deadline_or_shutdown(close_wait, &mut shutdown_rx, conn.closed()).await;
        }
        conn_guard.close_now(5, b"server full");
        return;
    };

    // Symmetric limit negotiation: both sides adopt the shared minimum `max_reliable_message`.
    let negotiated_pool = clamp_bulk_streams(config.bulk_stream_pool_size).min(req.bulk_streams);
    let negotiated_max_rel_usize = config
        .max_reliable_message
        .min(req.max_reliable_message as usize);
    let negotiated_max_rel = u32::try_from(negotiated_max_rel_usize).unwrap_or(u32::MAX);
    let Ok(ok_frame) = encode_handshake_ok(negotiated_pool, negotiated_max_rel) else {
        conn_guard.close_now(5, b"encode handshake ok failed");
        return;
    };
    if !matches!(
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, ord_send.write_all(&ok_frame))
            .await,
        Ok(Ok(()))
    ) {
        return;
    }

    // Accept the fixed pool of `negotiated_pool` (2..=4) long-lived bulk streams ONCE.
    let mut bulk_slots: Vec<Option<(SendStream, RecvStream)>> =
        (0..usize::from(negotiated_pool)).map(|_| None).collect();
    for _ in 0..negotiated_pool {
        let Ok(Ok((s, mut r))) =
            run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, conn.accept_bi()).await
        else {
            conn_guard.close_now(6, b"bulk pool setup timeout");
            return;
        };
        let mut b_role = [0u8; 1];
        if !matches!(
            run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, r.read_exact(&mut b_role))
                .await,
            Ok(Ok(()))
        ) {
            conn_guard.close_now(6, b"bulk role read failed");
            return;
        }
        let Ok(Some(slot)) = parse_stream_role(b_role[0], negotiated_pool) else {
            conn_guard.close_now(7, b"invalid bulk role");
            return;
        };
        let Some(slot_entry) = bulk_slots.get_mut(usize::from(slot)) else {
            conn_guard.close_now(7, b"bulk slot out of range");
            return;
        };
        if slot_entry.is_some() {
            conn_guard.close_now(7, b"duplicate bulk role");
            return;
        }
        *slot_entry = Some((s, r));
    }

    let mut bulk_streams = Vec::with_capacity(usize::from(negotiated_pool));
    for opt in bulk_slots {
        let Some(pair) = opt else {
            conn_guard.close_now(7, b"incomplete bulk pool");
            return;
        };
        bulk_streams.push(pair);
    }

    // Release handshake permit now that the authenticated session permit is held.
    drop(handshake_permit);

    run_active_session(
        conn,
        conn_guard,
        session_id,
        Some(peer_id),
        config,
        negotiated_max_rel_usize,
        (ord_send, ord_recv),
        bulk_streams,
        Some(session_permit),
        shutdown_rx,
        event_tx,
        rt,
        true,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_client_session(
    endpoint: Endpoint<wtransport::endpoint::endpoint_side::Client>,
    url: String,
    auth_payload: Vec<u8>,
    session_id: SessionId,
    config: WebTransportConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let conn =
        match run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, endpoint.connect(&url))
            .await
        {
            Ok(Ok(c)) => Arc::new(c),
            Ok(Err(_)) => {
                let _ = event_tx
                    .send(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::TransportFault(1),
                    })
                    .await;
                return;
            }
            Err(true) => return,
            Err(false) => {
                let _ = event_tx
                    .send(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::TimedOut,
                    })
                    .await;
                return;
            }
        };
    let mut conn_guard = CloseConnOnDrop::new(Arc::clone(&conn));

    let Ok(Ok(opening)) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, conn.open_bi()).await
    else {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TimedOut,
            })
            .await;
        return;
    };
    let Ok(Ok((mut ord_send, mut ord_recv))) =
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, opening).await
    else {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(2),
            })
            .await;
        return;
    };

    if !matches!(
        run_until_deadline_or_shutdown(
            deadline,
            &mut shutdown_rx,
            ord_send.write_all(&[STREAM_ROLE_ORDERED])
        )
        .await,
        Ok(Ok(()))
    ) {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(3),
            })
            .await;
        return;
    }
    let req_pool = clamp_bulk_streams(config.bulk_stream_pool_size);
    let client_max_rel = u32::try_from(config.max_reliable_message).unwrap_or(u32::MAX);
    let Ok(req_frame) = encode_handshake_request(req_pool, client_max_rel, &auth_payload) else {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(4),
            })
            .await;
        return;
    };
    if !matches!(
        run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, ord_send.write_all(&req_frame))
            .await,
        Ok(Ok(()))
    ) {
        let _ = event_tx
            .send(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(5),
            })
            .await;
        return;
    }

    let (resp_tag, resp_body) = match run_until_deadline_or_shutdown(
        deadline,
        &mut shutdown_rx,
        read_stream_frame(&mut ord_recv, 4096),
    )
    .await
    {
        Ok(Ok(frame)) => frame,
        Ok(Err(_)) => {
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(10),
                })
                .await;
            return;
        }
        Err(true) => return,
        Err(false) => {
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TimedOut,
                })
                .await;
            return;
        }
    };

    let (negotiated_pool, negotiated_max_rel) =
        match decode_handshake_response(resp_tag, &resp_body) {
            Ok(HandshakeResponse::Accepted {
                bulk_streams,
                max_reliable_message,
                ..
            }) => (
                bulk_streams,
                (max_reliable_message as usize).min(config.max_reliable_message),
            ),
            Ok(HandshakeResponse::Rejected { reason_code, .. }) => {
                conn_guard.close_now(4, b"auth rejected");
                let _ = event_tx
                    .send(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::AuthRejected(reason_code),
                    })
                    .await;
                return;
            }
            Err(_) => {
                conn_guard.close_now(3, b"invalid handshake response");
                let _ = event_tx
                    .send(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::TransportFault(6),
                    })
                    .await;
                return;
            }
        };

    // Open the fixed `2..=4` bulk stream pool ONCE for the lifetime of the connection!
    let mut bulk_streams = Vec::with_capacity(usize::from(negotiated_pool));
    for slot in 0..negotiated_pool {
        let Ok(Ok(opening_b)) =
            run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, conn.open_bi()).await
        else {
            conn_guard.close_now(6, b"bulk open failed");
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(7),
                })
                .await;
            return;
        };
        let Ok(Ok((mut s, r))) =
            run_until_deadline_or_shutdown(deadline, &mut shutdown_rx, opening_b).await
        else {
            conn_guard.close_now(6, b"bulk open failed");
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(8),
                })
                .await;
            return;
        };
        if !matches!(
            run_until_deadline_or_shutdown(
                deadline,
                &mut shutdown_rx,
                s.write_all(&[bulk_role_for_slot(slot)])
            )
            .await,
            Ok(Ok(()))
        ) {
            conn_guard.close_now(6, b"bulk role write failed");
            let _ = event_tx
                .send(InternalEvent::Disconnected {
                    session: session_id,
                    reason: DisconnectReason::TransportFault(9),
                })
                .await;
            return;
        }
        bulk_streams.push((s, r));
    }

    run_active_session(
        conn,
        conn_guard,
        session_id,
        None,
        config,
        negotiated_max_rel,
        (ord_send, ord_recv),
        bulk_streams,
        None,
        shutdown_rx,
        event_tx,
        rt,
        false,
    )
    .await;
    // Keep the client endpoint alive while QUIC transmits the application close.
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
}
