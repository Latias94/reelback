//! Cumulative-deadline handshake and fixed stream pool negotiation.
use super::supervisor::{CloseConnOnDrop, run_active_session};
use super::*;
use crate::{
    FRAME_TAG_HANDSHAKE_REQ, HandshakeResponse, STREAM_ROLE_GAMEPLAY, STREAM_ROLE_ORDERED,
    WtStreamRole, bulk_role_for_slot, clamp_bulk_streams, decode_handshake_request,
    decode_handshake_response, encode_handshake_ok, encode_handshake_reject,
    encode_handshake_request, parse_stream_role, read_stream_frame,
};

pub(super) async fn run_server_session(
    incoming: wtransport::endpoint::IncomingSession,
    config: WebTransportConfig,
    handshake: ServerHandshake,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let Ok(session_req) = handshake_io(deadline, &mut shutdown_rx, incoming).await else {
        return;
    };
    let Ok(conn) = handshake_io(deadline, &mut shutdown_rx, session_req.accept()).await else {
        return;
    };
    let conn = Arc::new(conn);
    let mut conn_guard = CloseConnOnDrop::new(Arc::clone(&conn));

    // Accept Lane 4 Ordered control stream first.
    let Ok((mut ord_send, mut ord_recv)) =
        handshake_io(deadline, &mut shutdown_rx, conn.accept_bi()).await
    else {
        conn_guard.close_now(1, b"ordered stream unavailable");
        return;
    };
    let mut role_buf = [0u8; 1];
    if handshake_io(
        deadline,
        &mut shutdown_rx,
        ord_recv.read_exact(&mut role_buf),
    )
    .await
    .is_err()
        || role_buf != [STREAM_ROLE_ORDERED]
    {
        conn_guard.close_now(2, b"expected ordered stream");
        return;
    }
    let Ok((tag, body)) = handshake_io(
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

    let session_id = handshake.session_id;
    let (peer_id, session_permit) = match handshake
        .authenticate(req.auth_payload, deadline, &mut shutdown_rx)
        .await
    {
        Err(_) => return,
        Ok(Ok(accepted)) => accepted,
        Ok(Err(rejection)) => {
            let (code, reason) = rejection.reason();
            if let Ok(rej) = encode_handshake_reject(code, reason) {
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
            conn_guard.close_now(u32::from(code), rejection.close_marker().as_bytes());
            return;
        }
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
    let Ok(ready) = send_handshake_ok(
        &event_tx,
        deadline,
        &mut shutdown_rx,
        ord_send.write_all(&ok_frame),
    )
    .await
    else {
        return;
    };

    // QUIC can make role prefixes readable in any order.
    let mut gameplay = None;
    let mut bulk_slots: Vec<Option<(SendStream, RecvStream)>> =
        (0..usize::from(negotiated_pool)).map(|_| None).collect();
    for _ in 0..=negotiated_pool {
        let Ok((s, mut r)) = handshake_io(deadline, &mut shutdown_rx, conn.accept_bi()).await
        else {
            conn_guard.close_now(6, b"stream unavailable");
            return;
        };
        let mut b_role = [0u8; 1];
        if handshake_io(deadline, &mut shutdown_rx, r.read_exact(&mut b_role))
            .await
            .is_err()
        {
            conn_guard.close_now(6, b"role read failed");
            return;
        }
        let [role] = b_role;
        let entry = match parse_stream_role(role, negotiated_pool) {
            Ok(WtStreamRole::Gameplay) => Some(&mut gameplay),
            Ok(WtStreamRole::Bulk(slot)) => bulk_slots.get_mut(usize::from(slot)),
            _ => None,
        };
        let Some(entry) = entry else {
            conn_guard.close_now(7, b"invalid stream role");
            return;
        };
        if entry.replace((s, r)).is_some() {
            conn_guard.close_now(7, b"duplicate stream role");
            return;
        }
    }
    let Some(gameplay) = gameplay else {
        conn_guard.close_now(7, b"missing gameplay stream");
        return;
    };

    let mut bulk_streams = Vec::with_capacity(usize::from(negotiated_pool));
    for opt in bulk_slots {
        let Some(pair) = opt else {
            conn_guard.close_now(7, b"incomplete bulk pool");
            return;
        };
        bulk_streams.push(pair);
    }

    // Release handshake permit now that the authenticated session permit is held.
    drop(handshake);

    let _ = run_active_session(
        ready,
        conn,
        conn_guard,
        session_id,
        Some(peer_id),
        config,
        negotiated_max_rel_usize,
        (ord_send, ord_recv),
        gameplay,
        bulk_streams,
        Some(session_permit),
        shutdown_rx,
        event_tx,
        rt,
    )
    .await;
}

struct ClientHandshake<'a> {
    deadline: tokio::time::Instant,
    shutdown: &'a mut watch::Receiver<bool>,
    events: &'a EventSender,
    session: SessionId,
}

impl ClientHandshake<'_> {
    async fn io<T, E>(
        &mut self,
        fault: reelback_core::TransportFaultKind,
        operation: impl std::future::IntoFuture<Output = Result<T, E>>,
    ) -> Option<T> {
        match handshake_io(self.deadline, self.shutdown, operation).await {
            Ok(value) => Some(value),
            Err(error) => {
                report_handshake_error(error, self.events, self.session, fault).await;
                None
            }
        }
    }
}

fn client_response(
    tag: u8,
    body: &[u8],
    pool: u8,
    reliable: u32,
) -> Result<HandshakeResponse, crate::ProtocolError> {
    let response = decode_handshake_response(tag, body)?;
    if let HandshakeResponse::Accepted {
        bulk_streams,
        max_reliable_message,
        ..
    } = response
        && (bulk_streams > pool || !valid_server_limit(max_reliable_message, reliable))
    {
        return Err(crate::ProtocolError::MalformedFrame);
    }
    Ok(response)
}

/// Upstream `wtransport 0.7.2` (`BiagioFesta/wtransport#331`) reads HTTP/3 control-stream
/// `SETTINGS` frames with a non-cancel-safe `Frame::read_async` inside `Worker::run_impl`'s
/// `tokio::select!`. Under CPU contention, a split `SETTINGS` frame can be cancelled mid-read
/// and abort initial `endpoint.connect()` with an HTTP/3 framing/settings error before any
/// Reelback stream or `AuthHook` payload is ever sent.
///
/// Retrying strictly on those pre-session H3 control-stream errors—inside the same cumulative
/// `handshake_timeout_ms` deadline and respecting `shutdown_rx`—never replays `auth_payload`
/// and never masks TLS, certificate-pinning, unreachable-host, or `SessionRejected` failures.
const MAX_H3_SETUP_RETRIES: usize = 2;

fn is_transient_h3_close(code: u64, reason: &[u8]) -> bool {
    const H3_FRAME_UNEXPECTED: u64 = 0x0105;
    const H3_FRAME_ERROR: u64 = 0x0106;
    const H3_EXCESSIVE_LOAD: u64 = 0x0107;
    const H3_SETTINGS_ERROR: u64 = 0x0109;
    const H3_MISSING_SETTINGS: u64 = 0x010a;

    reason.is_empty()
        && matches!(
            code,
            H3_FRAME_UNEXPECTED
                | H3_FRAME_ERROR
                | H3_EXCESSIVE_LOAD
                | H3_SETTINGS_ERROR
                | H3_MISSING_SETTINGS
        )
}

fn is_transient_h3_setup_error(err: &wtransport::error::ConnectingError) -> bool {
    use wtransport::error::{ConnectingError, ConnectionError};
    match err {
        ConnectingError::ConnectionError(ConnectionError::LocalH3Error(_)) => true,
        ConnectingError::ConnectionError(ConnectionError::ApplicationClosed(close)) => {
            is_transient_h3_close(close.code().into_inner(), close.reason())
        }
        _ => false,
    }
}

async fn connect_with_h3_setup_retry(
    endpoint: &Endpoint<wtransport::endpoint::endpoint_side::Client>,
    url: &str,
    deadline: tokio::time::Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Connection, reelback_driver_tokio::HandshakeStepError> {
    for attempt in 0..=MAX_H3_SETUP_RETRIES {
        match run_until_deadline_or_shutdown(deadline, shutdown_rx, endpoint.connect(url)).await? {
            Ok(conn) => return Ok(conn),
            Err(err) if attempt < MAX_H3_SETUP_RETRIES && is_transient_h3_setup_error(&err) => {
                continue;
            }
            Err(_) => return Err(reelback_driver_tokio::HandshakeStepError::Io),
        }
    }
    Err(reelback_driver_tokio::HandshakeStepError::Io)
}

fn close_drain_budget(reason: DisconnectReason, local_initiated: bool) -> Duration {
    if local_initiated {
        Duration::from_secs(1)
    } else if matches!(
        reason,
        DisconnectReason::AuthRejected(_) | DisconnectReason::ServerFull
    ) {
        // Flush the client's close ack so the server exits `REJECT_PEER_WAIT` promptly
        // without holding a closed client endpoint alive for a full 1s draining window.
        Duration::from_millis(100)
    } else {
        Duration::ZERO
    }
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
    let conn = match connect_with_h3_setup_retry(&endpoint, &url, deadline, &mut shutdown_rx).await
    {
        Ok(c) => Arc::new(c),
        Err(error) => {
            report_handshake_error(
                error,
                &event_tx,
                session_id,
                reelback_core::TransportFaultKind::ConnectFailed,
            )
            .await;
            return;
        }
    };
    let mut conn_guard = CloseConnOnDrop::new(Arc::clone(&conn));
    let mut steps = ClientHandshake {
        deadline,
        shutdown: &mut shutdown_rx,
        events: &event_tx,
        session: session_id,
    };
    let Some(opening) = steps
        .io(
            reelback_core::TransportFaultKind::HandshakeFailed,
            conn.open_bi(),
        )
        .await
    else {
        return;
    };
    let Some((mut ord_send, mut ord_recv)) = steps
        .io(reelback_core::TransportFaultKind::HandshakeFailed, opening)
        .await
    else {
        return;
    };
    let Some(()) = steps
        .io(
            reelback_core::TransportFaultKind::HandshakeFailed,
            ord_send.write_all(&[STREAM_ROLE_ORDERED]),
        )
        .await
    else {
        return;
    };
    let req_pool = clamp_bulk_streams(config.bulk_stream_pool_size);
    let client_max_rel = u32::try_from(config.max_reliable_message).unwrap_or(u32::MAX);
    let Ok(req_frame) = encode_handshake_request(req_pool, client_max_rel, &auth_payload) else {
        let _ = event_tx
            .send_control(InternalEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::HandshakeFailed,
                ),
            })
            .await;
        return;
    };
    let Some(()) = steps
        .io(
            reelback_core::TransportFaultKind::HandshakeFailed,
            ord_send.write_all(&req_frame),
        )
        .await
    else {
        return;
    };
    let (resp_tag, resp_body) = match handshake_io(
        deadline,
        steps.shutdown,
        read_stream_frame(&mut ord_recv, 4096),
    )
    .await
    {
        Ok(reply) => reply,
        Err(reelback_driver_tokio::HandshakeStepError::Io) => {
            let reason = supervisor::resolve_lane_exit(
                DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::HandshakeFailed,
                ),
                async { supervisor::map_connection_error(conn.closed().await, true) },
            )
            .await;
            event_tx.finish_session(None, session_id, reason).await;
            return;
        }
        Err(error) => {
            report_handshake_error(
                error,
                &event_tx,
                session_id,
                reelback_core::TransportFaultKind::HandshakeFailed,
            )
            .await;
            return;
        }
    };

    let (negotiated_pool, negotiated_max_rel) =
        match client_response(resp_tag, &resp_body, req_pool, client_max_rel) {
            Ok(HandshakeResponse::Accepted {
                bulk_streams,
                max_reliable_message,
                ..
            }) => (bulk_streams, max_reliable_message as usize),
            Ok(HandshakeResponse::Rejected {
                reason_code,
                reason,
            }) => {
                conn_guard.close_now(4, b"auth rejected");
                let _ = event_tx
                    .send_control(InternalEvent::Disconnected {
                        session: session_id,
                        reason: rejection_reason(reason_code, &reason),
                    })
                    .await;
                return;
            }
            Err(err) => {
                conn_guard.close_now(3, b"invalid handshake response");
                let fault = match err {
                    crate::ProtocolError::UnsupportedVersion(_) => {
                        reelback_core::TransportFaultKind::ProtocolMismatch
                    }
                    _ => reelback_core::TransportFaultKind::HandshakeFailed,
                };
                let _ = event_tx
                    .send_control(InternalEvent::Disconnected {
                        session: session_id,
                        reason: DisconnectReason::TransportFault(fault),
                    })
                    .await;
                return;
            }
        };

    let Some(opening) = steps
        .io(
            reelback_core::TransportFaultKind::HandshakeFailed,
            conn.open_bi(),
        )
        .await
    else {
        return;
    };
    let Some((mut send, recv)) = steps
        .io(reelback_core::TransportFaultKind::HandshakeFailed, opening)
        .await
    else {
        return;
    };
    let Some(()) = steps
        .io(
            reelback_core::TransportFaultKind::HandshakeFailed,
            send.write_all(&[STREAM_ROLE_GAMEPLAY]),
        )
        .await
    else {
        return;
    };
    let gameplay = (send, recv);

    // Open the fixed `2..=4` bulk stream pool ONCE for the lifetime of the connection!
    let mut bulk_streams = Vec::with_capacity(usize::from(negotiated_pool));
    for slot in 0..negotiated_pool {
        let Some(opening_b) = steps
            .io(
                reelback_core::TransportFaultKind::HandshakeFailed,
                conn.open_bi(),
            )
            .await
        else {
            return;
        };
        let Some((mut s, r)) = steps
            .io(
                reelback_core::TransportFaultKind::HandshakeFailed,
                opening_b,
            )
            .await
        else {
            return;
        };
        let Some(()) = steps
            .io(
                reelback_core::TransportFaultKind::HandshakeFailed,
                s.write_all(&[bulk_role_for_slot(slot)]),
            )
            .await
        else {
            return;
        };
        bulk_streams.push((s, r));
    }

    let Some(ready) = steps
        .io(
            reelback_core::TransportFaultKind::ControlEgressOverflow,
            event_tx.reserve_control(),
        )
        .await
    else {
        return;
    };
    let (reason, local_initiated) = run_active_session(
        ready,
        conn,
        conn_guard,
        session_id,
        None,
        config,
        negotiated_max_rel,
        (ord_send, ord_recv),
        gameplay,
        bulk_streams,
        None,
        shutdown_rx,
        event_tx,
        rt,
    )
    .await;
    // Keep the client endpoint alive only while QUIC still needs to flush our close.
    let drain_budget = close_drain_budget(reason, local_initiated);
    if !drain_budget.is_zero() {
        let _ = tokio::time::timeout(drain_budget, endpoint.wait_idle()).await;
    }
}

#[test]
fn h3_setup_retry_filter_is_narrow_and_drain_budget_skips_remote_closes() {
    use wtransport::error::{ConnectingError, ConnectionError};

    for code in [0x0105, 0x0106, 0x0107, 0x0109, 0x010a] {
        assert!(is_transient_h3_close(code, b""));
        assert!(!is_transient_h3_close(code, b"AUTH:403"));
    }
    for code in [0, 403, 409, 0x0100, 0x0104, 0x010b, 0x010e] {
        assert!(!is_transient_h3_close(code, b""));
    }
    assert!(!is_transient_h3_setup_error(
        &ConnectingError::SessionRejected
    ));
    assert!(!is_transient_h3_setup_error(
        &ConnectingError::ConnectionError(ConnectionError::TimedOut)
    ));
    assert!(!is_transient_h3_setup_error(
        &ConnectingError::ConnectionError(ConnectionError::LocallyClosed)
    ));
    assert_eq!(
        close_drain_budget(DisconnectReason::LocalClose(42), true),
        Duration::from_secs(1)
    );
    assert_eq!(
        close_drain_budget(DisconnectReason::auth_rejected(409), true),
        Duration::from_secs(1)
    );
    assert_eq!(
        close_drain_budget(DisconnectReason::auth_rejected(409), false),
        Duration::from_millis(100)
    );
    assert_eq!(
        close_drain_budget(DisconnectReason::ServerFull, false),
        Duration::from_millis(100)
    );
    assert_eq!(
        close_drain_budget(DisconnectReason::RemoteClose(0), false),
        Duration::ZERO
    );
    assert_eq!(
        close_drain_budget(DisconnectReason::TimedOut, false),
        Duration::ZERO
    );
}

#[test]
fn client_refuses_expanded_pool_and_reliable_ceiling() -> Result<(), crate::ProtocolError> {
    for (pool, rel, valid) in [
        (2, 32, true),
        (3, 32, false),
        (2, 33, false),
        (2, u32::MAX, false),
    ] {
        let wire = encode_handshake_ok(pool, rel)?;
        let (&tag, body) = wire
            .get(4..)
            .and_then(<[u8]>::split_first)
            .ok_or(crate::ProtocolError::MalformedFrame)?;
        assert_eq!(client_response(tag, body, 2, 32).is_ok(), valid);
    }
    Ok(())
}
