//! Native `ws://` / `wss://` `ReliableFallback` server and client drivers implementing
//! `reelback_core::TransportDriver` (ADR-0003).
//!
//! Hardened against standalone `wss://` Rustls provider panics, slow-reader stalls, transient
//! `accept()` errors, unauthenticated slot exhaustion, queue-counter races, and leaked tasks
//! on `Drop`.

#[cfg(test)]
mod tests;

use reelback_core::transport_framing::auth_close::encode_auth_close_reason;
use reelback_driver_tokio::HandshakeStepError;
use reelback_driver_tokio::handshake::{
    FULL_REASON, ServerAdmission, ServerHandshake, application_rejection, handshake_io,
    local_close, rejection_reason, report_handshake_error, run_until_deadline_or_shutdown,
    send_handshake_ok, valid_server_limit, validate_timeouts,
};
use reelback_driver_tokio::{
    AsyncDriverCore, AsyncSessionHandle, AsyncTransportLimits, ControlPermit, DriverEvent,
    LatestSnapshotSlot, QueuedMessage, SharedSessionStats, delegate_transport_driver,
    validate_async_limits,
};
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

use futures_util::{SinkExt, StreamExt};
use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, OutboundMessage,
    PayloadLimits, PeerId, RejectedMessage, ReliabilityOwner, SessionId, TransportCapabilities,
    UnreliableCapability,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpSocket;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig as TungsteniteConfig};
use tokio_tungstenite::{WebSocketStream, accept_async_with_config, client_async_with_config};

use crate::protocol::{
    HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES, decode_data_frame, decode_handshake_request,
    decode_handshake_response, encode_data_frame, encode_handshake_ok, encode_handshake_reject,
    encode_handshake_request,
};

type EventSender = reelback_driver_tokio::EventSender<SessionHandle>;
type InternalEvent = DriverEvent<SessionHandle>;

/// Errors returned when binding or connecting a [`WebSocketServerDriver`] or [`WebSocketClientDriver`].
#[derive(Debug)]
pub enum WebSocketError {
    /// Underlying TCP listener or I/O error.
    Io(std::io::Error),
    /// Invalid driver configuration.
    InvalidConfig(&'static str),
}

impl fmt::Display for WebSocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "websocket I/O error: {e}"),
            Self::InvalidConfig(msg) => write!(f, "invalid websocket config: {msg}"),
        }
    }
}

impl std::error::Error for WebSocketError {}

/// Configuration shared by [`WebSocketServerDriver`] and [`WebSocketClientDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketConfig {
    /// Maximum single reliable message payload in bytes (default `256 KiB`).
    pub max_reliable_message: usize,
    /// Advertised `Lane::UnreliableFast` payload ceiling (default `1200` bytes).
    pub max_unreliable_payload: usize,
    /// Preferred bulk chunk size advertised in [`PayloadLimits`] (default `16 KiB`).
    pub preferred_bulk_chunk: usize,
    /// If queued bytes including the replacement would exceed this limit (default 64 KiB),
    /// shed both pending and incoming replaceable snapshots. Other messages retain FIFO order.
    pub ws_backpressure_bytes: usize,
    /// Per-lane FIFO capacity per session. Fast snapshots have a separate single slot.
    pub per_lane_queue_capacity: usize,
    /// Inbound slots per class shared across sessions. Fast datagrams, snapshots
    /// and control events each have a minimum of one slot per session.
    pub inbound_event_capacity: usize,
    /// Maximum concurrent authenticated sessions on a server listener.
    pub max_sessions: usize,
    /// Payload bytes per reliability class across queued and staged events (default 16 MiB each).
    /// Control events have separate slot credits and consume no payload bytes.
    pub max_inbound_bytes: usize,
    /// Total payload bytes queued across all lanes of one session (default 4 MiB).
    pub max_outbound_bytes_per_session: usize,
    /// Maximum time to send and flush one WebSocket frame.
    pub reliable_write_timeout: Duration,
    /// Overall handshake completion deadline in milliseconds.
    pub handshake_timeout_ms: u64,
    /// WebSocket ping interval in milliseconds, at least 10 and below the idle timeout.
    pub keepalive_interval_ms: u64,
    /// Idle / slow-write timeout in milliseconds if no traffic/pong/progress occurs.
    pub idle_timeout_ms: u64,
    /// Whether the server listener sits behind a TLS reverse proxy (advertises `encrypted: true`).
    pub behind_tls_proxy: bool,
    /// Optional OS TCP send buffer (`SO_SNDBUF`) ceiling in bytes applied to client and server sockets.
    ///
    /// Leaving this `None` uses the OS default (often 256 KiB–4 MiB with Linux `tcp_wmem`
    /// autotuning), which lets the kernel swallow hundreds of stale 60 Hz snapshots before
    /// user-space `LatestSnapshotSlot` backpressure can engage. Setting a tight bound (e.g.
    /// `Some(16 * 1024)` in [`Self::wan_fallback`]) forces congestion backpressure up into
    /// Latest-Wins snapshot coalescing promptly.
    pub tcp_send_buffer_bytes: Option<u32>,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            max_reliable_message: 256 * 1024,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 16 * 1024,
            ws_backpressure_bytes: 64 * 1024,
            per_lane_queue_capacity: 256,
            inbound_event_capacity: 4096,
            max_sessions: 128,
            max_inbound_bytes: 16 * 1024 * 1024,
            max_outbound_bytes_per_session: 4 * 1024 * 1024,
            reliable_write_timeout: Duration::from_secs(5),
            handshake_timeout_ms: 5_000,
            keepalive_interval_ms: 2_000,
            idle_timeout_ms: 30_000,
            behind_tls_proxy: false,
            tcp_send_buffer_bytes: None,
        }
    }
}

impl WebSocketConfig {
    /// Tighter FIFO, snapshot backlog, and OS `SO_SNDBUF` limits for public WAN fallback links.
    #[must_use]
    pub fn wan_fallback() -> Self {
        Self {
            ws_backpressure_bytes: 16 * 1024,
            per_lane_queue_capacity: 64,
            tcp_send_buffer_bytes: Some(16 * 1024),
            ..Self::default()
        }
    }

    fn async_limits(&self) -> AsyncTransportLimits {
        AsyncTransportLimits {
            max_sessions: self.max_sessions,
            inbound_event_capacity: self.inbound_event_capacity,
            per_lane_queue_capacity: self.per_lane_queue_capacity,
            max_inbound_bytes: self.max_inbound_bytes,
            max_outbound_bytes_per_session: self.max_outbound_bytes_per_session,
            max_payload: self.max_reliable_message.max(self.max_unreliable_payload),
            handshake_timeout: Duration::from_millis(self.handshake_timeout_ms),
            reliable_write_timeout: self.reliable_write_timeout,
        }
    }

    /// Validates configuration invariants before starting a server or client driver.
    pub fn validate(&self) -> Result<(), WebSocketError> {
        if self.max_reliable_message == 0 || self.max_unreliable_payload == 0 {
            return Err(WebSocketError::InvalidConfig(
                "payload size limits must be > 0",
            ));
        }
        validate_async_limits(&self.async_limits()).map_err(WebSocketError::InvalidConfig)?;
        if self.keepalive_interval_ms < 10 || self.keepalive_interval_ms >= self.idle_timeout_ms {
            return Err(WebSocketError::InvalidConfig(
                "keepalive must be >= 10 ms and below idle timeout",
            ));
        }
        validate_timeouts([
            Duration::from_millis(self.keepalive_interval_ms),
            Duration::from_millis(self.idle_timeout_ms),
        ])
        .map_err(WebSocketError::InvalidConfig)?;
        if self.tcp_send_buffer_bytes == Some(0) {
            return Err(WebSocketError::InvalidConfig(
                "tcp_send_buffer_bytes must be > 0",
            ));
        }
        Ok(())
    }

    /// Capabilities advertised by WebSocket `ReliableFallback` sessions.
    #[must_use]
    pub const fn capabilities(&self, encrypted: bool) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::ReliableFallback,
            bulk: BulkCapability::ReliableOrdered,
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::Native),
            encrypted,
            native_telemetry: true,
        }
    }

    fn tungstenite_config(&self) -> TungsteniteConfig {
        // Cover the largest legal auth, fast, or reliable frame + header overhead.
        let max_payload = self
            .max_reliable_message
            .max(self.max_unreliable_payload)
            .max(MAX_AUTH_PAYLOAD_BYTES);
        let max_msg = max_payload.saturating_add(16);
        let mut cfg = TungsteniteConfig::default();
        cfg.max_message_size = Some(max_msg);
        cfg.max_frame_size = Some(max_msg);
        cfg
    }
}

struct SessionHandle {
    peer_id: Option<PeerId>,
    fast_tx: mpsc::Sender<QueuedMessage>,
    snapshot_slot: Arc<LatestSnapshotSlot>,
    bulk_tx: mpsc::Sender<QueuedMessage>,
    ordered_tx: mpsc::Sender<QueuedMessage>,
    gameplay_tx: mpsc::Sender<QueuedMessage>,
    unordered_tx: mpsc::Sender<QueuedMessage>,
    close_tx: mpsc::Sender<DisconnectReason>,
    capabilities: TransportCapabilities,
    backpressure_bytes: usize,
    stats: Arc<SharedSessionStats>,
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        self.snapshot_slot.close();
    }
}

impl AsyncSessionHandle for SessionHandle {
    fn stats(&self) -> &Arc<SharedSessionStats> {
        &self.stats
    }

    fn peer_id(&self) -> Option<PeerId> {
        self.peer_id
    }

    fn close(&mut self, reason: DisconnectReason) {
        let _ = self.close_tx.try_send(reason);
        self.snapshot_slot.close();
    }

    fn capabilities(&self, _: PayloadLimits) -> TransportCapabilities {
        self.capabilities
    }

    fn writer(&self, message: &OutboundMessage) -> Option<&mpsc::Sender<QueuedMessage>> {
        match message.lane {
            Lane::UnreliableFast => Some(&self.fast_tx),
            Lane::ReliableBulk => Some(&self.bulk_tx),
            Lane::ReliableUnordered => Some(&self.unordered_tx),
            Lane::ReliableOrdered => Some(&self.ordered_tx),
            Lane::ReliableOrderedGameplay => Some(&self.gameplay_tx),
            _ => None,
        }
    }

    fn enqueue(&mut self, message: OutboundMessage) -> Result<(), RejectedMessage> {
        if message.is_replaceable() {
            self.snapshot_slot
                .replace_latest(&self.stats, self.backpressure_bytes, message)
        } else {
            self.enqueue_fifo(message)
        }
    }
}

/// Native WebSocket server implementing [`reelback_core::TransportDriver`] (`ReliableFallback`).
pub struct WebSocketServerDriver {
    local_addr: SocketAddr,
    core: AsyncDriverCore<SessionHandle>,
}

impl WebSocketServerDriver {
    /// Binds a TCP WebSocket server listener on `bind_addr` (plain `ws://` for dev/LAN or behind a
    /// TLS reverse proxy when `config.behind_tls_proxy = true`).
    ///
    /// One dedicated OS thread per server invokes the synchronous AuthHook serially,
    /// outside the Tokio runtime and the polling thread. Queueing and execution share
    /// the handshake deadline. Cancellation skips queued work but cannot interrupt a
    /// running hook, so callbacks should bound their own I/O. Dropping the last sender
    /// lets the worker exit after its current callback without joining on the caller.
    /// A panic retires the worker and subsequent requests fail closed with code 500.
    pub fn bind(
        bind_addr: SocketAddr,
        config: WebSocketConfig,
        auth: impl AuthHook + Send + 'static,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        config.validate()?;
        let admission =
            ServerAdmission::start(auth, config.max_sessions).map_err(WebSocketError::Io)?;
        Self::bind_inner(bind_addr, config, rt, admission)
    }

    /// Bind with a shared synchronous callback, permitting up to 16 parallel logins.
    pub fn bind_concurrent(
        bind_addr: SocketAddr,
        config: WebSocketConfig,
        auth: impl Fn(&[u8]) -> Result<PeerId, u16> + Send + Sync + 'static,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        config.validate()?;
        let admission =
            ServerAdmission::concurrent(auth, config.max_sessions).map_err(WebSocketError::Io)?;
        Self::bind_inner(bind_addr, config, rt, admission)
    }

    /// Bind with two-phase authentication driven by the host through ServerTransport.
    pub fn bind_deferred_auth(
        bind_addr: SocketAddr,
        config: WebSocketConfig,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        config.validate()?;
        let (admission, channel) =
            ServerAdmission::deferred(config.max_sessions).map_err(WebSocketError::Io)?;
        let mut driver = Self::bind_inner(bind_addr, config, rt, admission)?;
        driver.core.set_deferred_auth(channel);
        Ok(driver)
    }

    fn bind_inner(
        bind_addr: SocketAddr,
        config: WebSocketConfig,
        rt: &Handle,
        mut admission: ServerAdmission,
    ) -> Result<Self, WebSocketError> {
        let _enter = rt.enter();
        let socket = configured_socket(bind_addr, config.tcp_send_buffer_bytes)
            .map_err(WebSocketError::Io)?;
        #[cfg(not(windows))]
        let _ = socket.set_reuseaddr(true);
        socket.bind(bind_addr).map_err(WebSocketError::Io)?;
        let listener = socket.listen(1024).map_err(WebSocketError::Io)?;
        let local_addr = listener.local_addr().map_err(WebSocketError::Io)?;
        let (mut core, event_tx) = AsyncDriverCore::channel(config.async_limits())
            .map_err(WebSocketError::InvalidConfig)?;
        let mut shutdown_rx = core.shutdown_receiver();
        let accept_task = rt.spawn(async move {
            loop {
                let accept_res = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let (stream, _addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                };
                let Some(handshake) = admission.try_begin() else {
                    continue;
                };
                if stream.set_nodelay(true).is_err() || !matches!(stream.nodelay(), Ok(true)) {
                    continue;
                }
                tokio::spawn(run_server_ws_session(
                    stream,
                    config,
                    handshake,
                    shutdown_rx.clone(),
                    event_tx.for_session(),
                    Handle::current(),
                ));
            }
        });
        core.track_task(accept_task);

        Ok(Self { local_addr, core })
    }

    /// Actual bound local TCP address.
    #[inline]
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Authenticated [`PeerId`] assigned by [`AuthHook`] for an active server session.
    #[inline]
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.core.peer_id(session)
    }
}

reelback_driver_tokio::delegate_endpoints!(WebSocketClientDriver, WebSocketServerDriver);
delegate_transport_driver!(WebSocketServerDriver, core);
/// Explicit transport security and TLS trust policy for [`WebSocketClientDriver`].
///
/// Mirrors [`reelback_webtransport_native::ClientTlsConfig`](https://docs.rs/reelback-webtransport-native)
/// so missing TLS features in a workspace (`default-features = false`) fail at **compile time**
/// at the call site rather than returning a runtime `InvalidConfig` error on `wss://`, and Cargo
/// feature unification never merges trust stores implicitly.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum WebSocketTlsConfig {
    /// Plaintext `ws://` for dev/LAN/loopback use (fails closed on `wss://` URLs).
    Plaintext,
    /// System/OS trust store via `rustls-native-certs` (MIT/Apache-2.0; requires `native-roots`).
    /// Fails closed on `ws://` URLs.
    #[cfg(feature = "native-roots")]
    NativeRoots,
    /// Bundled Mozilla roots via `webpki-roots` 1.x (hermetic/minimal containers; requires
    /// `webpki-roots`). Fails closed on `ws://` URLs.
    #[cfg(feature = "webpki-roots")]
    WebPkiRoots,
    /// Caller-supplied [`rustls::ClientConfig`] (custom CA, certificate pinning, or mTLS;
    /// requires `tls`). Fails closed on `ws://` URLs.
    #[cfg(feature = "tls")]
    Custom(Arc<rustls::ClientConfig>),
}

/// Native `ws://` / `wss://` client implementing [`reelback_core::TransportDriver`] (`ReliableFallback`).
pub struct WebSocketClientDriver {
    session_id: SessionId,
    core: AsyncDriverCore<SessionHandle>,
}

impl WebSocketClientDriver {
    /// Connects asynchronously to `url` (`ws://` or `wss://`) using the explicit transport
    /// security policy `tls`, sends `auth_payload` during handshake, and emits
    /// `TransportEvent::Connected` upon acceptance.
    ///
    /// Scheme and policy must agree (`WebSocketTlsConfig::Plaintext` requires `ws://`; any TLS
    /// variant requires `wss://`) or this fails closed with [`WebSocketError::InvalidConfig`].
    pub fn connect(
        url: String,
        tls: WebSocketTlsConfig,
        auth_payload: Vec<u8>,
        config: WebSocketConfig,
        rt: &Handle,
    ) -> Result<Self, WebSocketError> {
        config.validate()?;
        if !(url.starts_with("ws://") || url.starts_with("wss://")) {
            return Err(WebSocketError::InvalidConfig(
                "url must begin with ws:// or wss://",
            ));
        }
        let is_wss = url.starts_with("wss://");
        #[cfg(feature = "tls")]
        let tls_config: Option<Arc<rustls::ClientConfig>> = match tls {
            WebSocketTlsConfig::Plaintext => {
                if is_wss {
                    return Err(WebSocketError::InvalidConfig(
                        "WebSocketTlsConfig::Plaintext requires a ws:// url",
                    ));
                }
                None
            }
            #[cfg(feature = "native-roots")]
            WebSocketTlsConfig::NativeRoots => {
                if !is_wss {
                    return Err(WebSocketError::InvalidConfig(
                        "WebSocketTlsConfig::NativeRoots requires a wss:// url",
                    ));
                }
                Some(native_roots_tls_config()?)
            }
            #[cfg(feature = "webpki-roots")]
            WebSocketTlsConfig::WebPkiRoots => {
                if !is_wss {
                    return Err(WebSocketError::InvalidConfig(
                        "WebSocketTlsConfig::WebPkiRoots requires a wss:// url",
                    ));
                }
                Some(webpki_roots_tls_config()?)
            }
            WebSocketTlsConfig::Custom(cfg) => {
                if !is_wss {
                    return Err(WebSocketError::InvalidConfig(
                        "WebSocketTlsConfig::Custom requires a wss:// url",
                    ));
                }
                Some(cfg)
            }
        };
        #[cfg(not(feature = "tls"))]
        let tls_config: Option<()> = match tls {
            WebSocketTlsConfig::Plaintext => {
                if is_wss {
                    return Err(WebSocketError::InvalidConfig(
                        "WebSocketTlsConfig::Plaintext requires a ws:// url",
                    ));
                }
                None
            }
        };
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WebSocketError::InvalidConfig(
                "auth_payload exceeds MAX_AUTH_PAYLOAD_BYTES",
            ));
        }
        let (core, event_tx) = AsyncDriverCore::channel(AsyncTransportLimits {
            max_sessions: 1,
            ..config.async_limits()
        })
        .map_err(WebSocketError::InvalidConfig)?;
        let shutdown_rx = core.shutdown_receiver();
        let session_id = SessionId::new(1, 1);

        let rt_inner = rt.clone();
        let conn_task = rt.spawn(async move {
            run_client_ws_session(
                url,
                #[cfg(feature = "tls")]
                tls_config,
                #[cfg(not(feature = "tls"))]
                tls_config,
                auth_payload,
                session_id,
                config,
                shutdown_rx,
                event_tx.for_session(),
                rt_inner,
            )
            .await;
        });
        let core = core.opening(session_id, conn_task);

        Ok(Self { session_id, core })
    }
}

#[cfg(any(feature = "native-roots", feature = "webpki-roots"))]
fn build_rustls_client_config(
    roots: rustls::RootCertStore,
) -> Result<Arc<rustls::ClientConfig>, WebSocketError> {
    if roots.is_empty() {
        return Err(WebSocketError::InvalidConfig(
            "no trusted TLS root certificates loaded",
        ));
    }
    // Ring is the explicitly selected provider for this crate.
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| WebSocketError::InvalidConfig("invalid TLS protocol versions"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(feature = "native-roots")]
fn build_native_root_store(
    native_certs: Vec<rustls::pki_types::CertificateDer<'static>>,
) -> Result<rustls::RootCertStore, WebSocketError> {
    let mut roots = rustls::RootCertStore::empty();
    let _ = roots.add_parsable_certificates(native_certs);
    if roots.is_empty() {
        return Err(WebSocketError::InvalidConfig(
            "no trusted native TLS root certificates loaded",
        ));
    }
    Ok(roots)
}

#[cfg(feature = "native-roots")]
fn native_roots_tls_config() -> Result<Arc<rustls::ClientConfig>, WebSocketError> {
    let native_certs = rustls_native_certs::load_native_certs().certs;
    build_rustls_client_config(build_native_root_store(native_certs)?)
}

#[cfg(feature = "webpki-roots")]
fn webpki_roots_tls_config() -> Result<Arc<rustls::ClientConfig>, WebSocketError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_rustls_client_config(roots)
}

async fn close_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    deadline: tokio::time::Instant,
    shutdown: &mut watch::Receiver<bool>,
) {
    let end = deadline.min(tokio::time::Instant::now() + Duration::from_millis(250));
    let _ = run_until_deadline_or_shutdown(end, shutdown, ws.close(None)).await;
}

enum HandshakeReply {
    Binary(Vec<u8>),
    Closed(Option<CloseFrame>),
}

async fn read_handshake_binary<S>(
    ws: &mut WebSocketStream<S>,
    deadline: tokio::time::Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
    max_bytes: usize,
) -> Result<HandshakeReply, HandshakeStepError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let next = run_until_deadline_or_shutdown(deadline, shutdown_rx, ws.next()).await?;
        match next {
            Some(Ok(Message::Binary(raw))) => {
                if raw.len() > max_bytes {
                    return Err(HandshakeStepError::Io);
                }
                return Ok(HandshakeReply::Binary(raw.to_vec()));
            }
            Some(Ok(Message::Ping(_))) => {
                handshake_io(deadline, shutdown_rx, ws.flush()).await?;
            }
            Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Close(frame))) => return Ok(HandshakeReply::Closed(frame)),
            Some(Ok(Message::Text(_))) | Some(Err(_)) | None => {
                return Err(HandshakeStepError::Io);
            }
        }
    }
}

async fn run_server_ws_session(
    tcp: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    config: WebSocketConfig,
    handshake: ServerHandshake,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let ws_cfg = config.tungstenite_config();
    let Ok(mut ws) = handshake_io(
        deadline,
        &mut shutdown_rx,
        accept_async_with_config(tcp, Some(ws_cfg)),
    )
    .await
    else {
        return;
    };

    let Ok(HandshakeReply::Binary(raw)) = read_handshake_binary(
        &mut ws,
        deadline,
        &mut shutdown_rx,
        MAX_AUTH_PAYLOAD_BYTES + 16,
    )
    .await
    else {
        close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
        return;
    };
    let Ok(req) = decode_handshake_request(&raw) else {
        close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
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
            let rej = encode_handshake_reject(code, reason);
            let _ = run_until_deadline_or_shutdown(
                deadline,
                &mut shutdown_rx,
                ws.send(Message::Binary(rej.into())),
            )
            .await;
            let close = ws_close_frame(rejection.disconnect_reason());
            let end = deadline.min(Instant::now() + Duration::from_millis(250));
            let _ =
                run_until_deadline_or_shutdown(end, &mut shutdown_rx, ws.close(Some(close))).await;
            return;
        }
    };

    // Symmetric limit negotiation: adopt the shared minimum for BOTH reliable and fast lanes.
    let negotiated_max_rel_usize = config
        .max_reliable_message
        .min(req.max_reliable_message as usize);
    let negotiated_max_unrel_usize = config
        .max_unreliable_payload
        .min(req.max_unreliable_payload as usize);
    let max_rel_u32 = u32::try_from(negotiated_max_rel_usize).unwrap_or(u32::MAX);
    let max_unrel_u32 = u32::try_from(negotiated_max_unrel_usize).unwrap_or(u32::MAX);
    let ok_msg = encode_handshake_ok(max_rel_u32, max_unrel_u32);
    let Ok(ready) = send_handshake_ok(
        &event_tx,
        deadline,
        &mut shutdown_rx,
        ws.send(Message::Binary(ok_msg.into())),
    )
    .await
    else {
        return;
    };

    drop(handshake);

    run_active_ws_session(
        ready,
        ws,
        session_id,
        Some(peer_id),
        config,
        config.behind_tls_proxy,
        negotiated_max_rel_usize,
        negotiated_max_unrel_usize,
        Some(session_permit),
        shutdown_rx,
        event_tx,
        rt,
    )
    .await;
}

fn configured_socket(addr: SocketAddr, send_buffer: Option<u32>) -> std::io::Result<TcpSocket> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(size) = send_buffer {
        socket.set_send_buffer_size(size)?;
    }
    Ok(socket)
}

// Configure the socket before TLS and the HTTP upgrade, trying all DNS results
// within the same handshake deadline as the WebSocket negotiation.
async fn connect_tcp(
    url: &str,
    send_buffer: Option<u32>,
) -> std::io::Result<(tokio::net::TcpStream, String)> {
    use std::io::{Error, ErrorKind};
    use tokio_tungstenite::tungstenite::http::Uri;
    let uri = url
        .parse::<Uri>()
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    let host = uri
        .host()
        .ok_or(ErrorKind::InvalidInput)?
        .trim_matches(['[', ']'])
        .to_owned();
    let port = uri
        .port_u16()
        .unwrap_or(if uri.scheme_str() == Some("wss") {
            443
        } else {
            80
        });
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await?
        .collect();
    let mut last_error = Error::from(ErrorKind::AddrNotAvailable);
    for addr in addrs {
        let result = async {
            let socket = configured_socket(addr, send_buffer)?;
            let stream = socket.connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        }
        .await;
        match result {
            Ok(stream) => return Ok((stream, host)),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn client_response(
    raw: &[u8],
    reliable: u32,
    unreliable: u32,
) -> Result<HandshakeResponse, crate::protocol::ProtocolError> {
    let response = decode_handshake_response(raw)?;
    if let HandshakeResponse::Accepted {
        max_reliable_message,
        max_unreliable_payload,
        ..
    } = response
        && (!valid_server_limit(max_reliable_message, reliable)
            || !valid_server_limit(max_unreliable_payload, unreliable))
    {
        return Err(crate::protocol::ProtocolError::PayloadTooLarge);
    }
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn run_client_ws_session(
    url: String,
    #[cfg(feature = "tls")] tls_config: Option<Arc<rustls::ClientConfig>>,
    #[cfg(not(feature = "tls"))] _tls_config: Option<()>,
    auth_payload: Vec<u8>,
    session_id: SessionId,
    config: WebSocketConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.handshake_timeout_ms);
    let ws_cfg = config.tungstenite_config();
    #[cfg(feature = "tls")]
    if let Some(tls_cfg) = tls_config {
        let connect_fut = async {
            let (tcp, host) = connect_tcp(&url, config.tcp_send_buffer_bytes)
                .await
                .map_err(|_| ())?;
            let server_name = rustls::pki_types::ServerName::try_from(host).map_err(|_| ())?;
            let tls_stream = tokio_rustls::TlsConnector::from(tls_cfg)
                .connect(server_name, tcp)
                .await
                .map_err(|_| ())?;
            client_async_with_config(&url, tls_stream, Some(ws_cfg))
                .await
                .map_err(|_| ())
        };
        let ws = match handshake_io(deadline, &mut shutdown_rx, connect_fut).await {
            Ok((s, _)) => s,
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
        run_client_ws_handshake(
            ws,
            true,
            deadline,
            auth_payload,
            session_id,
            config,
            shutdown_rx,
            event_tx,
            rt,
        )
        .await;
        return;
    }

    let connect_fut = async {
        let (tcp, _host) = connect_tcp(&url, config.tcp_send_buffer_bytes)
            .await
            .map_err(|_| ())?;
        client_async_with_config(&url, tcp, Some(ws_cfg))
            .await
            .map_err(|_| ())
    };
    let ws = match handshake_io(deadline, &mut shutdown_rx, connect_fut).await {
        Ok((s, _)) => s,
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
    run_client_ws_handshake(
        ws,
        false,
        deadline,
        auth_payload,
        session_id,
        config,
        shutdown_rx,
        event_tx,
        rt,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_client_ws_handshake<S>(
    mut ws: WebSocketStream<S>,
    encrypted: bool,
    deadline: Instant,
    auth_payload: Vec<u8>,
    session_id: SessionId,
    config: WebSocketConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cli_max_rel = u32::try_from(config.max_reliable_message).unwrap_or(u32::MAX);
    let cli_max_unrel = u32::try_from(config.max_unreliable_payload).unwrap_or(u32::MAX);
    let Ok(req_bytes) = encode_handshake_request(cli_max_rel, cli_max_unrel, &auth_payload) else {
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
    if let Err(error) = handshake_io(
        deadline,
        &mut shutdown_rx,
        ws.send(Message::Binary(req_bytes.into())),
    )
    .await
    {
        report_handshake_error(
            error,
            &event_tx,
            session_id,
            reelback_core::TransportFaultKind::HandshakeFailed,
        )
        .await;
        return;
    }
    let resp_raw = match read_handshake_binary(&mut ws, deadline, &mut shutdown_rx, 4096).await {
        Ok(HandshakeReply::Binary(bytes)) => bytes,
        Ok(HandshakeReply::Closed(frame)) => {
            event_tx
                .finish_session(None, session_id, decode_ws_close_code(frame, true))
                .await;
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

    let (negotiated_max_rel, negotiated_max_unrel) =
        match client_response(&resp_raw, cli_max_rel, cli_max_unrel) {
            Ok(HandshakeResponse::Accepted {
                max_reliable_message,
                max_unreliable_payload,
                ..
            }) => (
                max_reliable_message as usize,
                max_unreliable_payload as usize,
            ),
            Ok(HandshakeResponse::Rejected {
                reason_code,
                reason,
            }) => {
                close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
                let _ = event_tx
                    .send_control(InternalEvent::Disconnected {
                        session: session_id,
                        reason: rejection_reason(reason_code, &reason),
                    })
                    .await;
                return;
            }
            Err(err) => {
                close_handshake(&mut ws, deadline, &mut shutdown_rx).await;
                let fault = match err {
                    crate::protocol::ProtocolError::UnsupportedVersion(_) => {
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

    let ready = match handshake_io(deadline, &mut shutdown_rx, event_tx.reserve_control()).await {
        Ok(ready) => ready,
        Err(error) => {
            report_handshake_error(
                error,
                &event_tx,
                session_id,
                reelback_core::TransportFaultKind::ControlEgressOverflow,
            )
            .await;
            return;
        }
    };
    run_active_ws_session(
        ready,
        ws,
        session_id,
        None,
        config,
        encrypted,
        negotiated_max_rel,
        negotiated_max_unrel,
        None,
        shutdown_rx,
        event_tx,
        rt,
    )
    .await;
}

fn ws_close_frame(reason: DisconnectReason) -> CloseFrame {
    match reason {
        DisconnectReason::ServerFull => CloseFrame {
            code: CloseCode::Library(4000 + reelback_core::SERVER_FULL_CODE),
            reason: FULL_REASON.into(),
        },
        DisconnectReason::AuthRejected(auth) => {
            // Preserve the full `u16` rejection code unambiguously across RFC 6455 close frames
            // (including `0x5343` schema mismatch & `409` duplicate identity) so clients never
            // confuse post-connect auth rejection with a retryable `RemoteClose`.
            let c = auth.code();
            let code = if (1..=899).contains(&c) {
                CloseCode::Library(4000 + c)
            } else {
                CloseCode::Library(4900)
            };
            CloseFrame {
                code,
                reason: encode_auth_close_reason(c).into(),
            }
        }
        DisconnectReason::LocalClose(_)
        | DisconnectReason::RemoteClose(_)
        | DisconnectReason::TransportFault(_)
            if (1..=999).contains(&reason.wire_code()) =>
        {
            CloseFrame {
                code: CloseCode::Library(4000 + reason.wire_code()),
                reason: Default::default(),
            }
        }
        _ => CloseFrame {
            code: CloseCode::Normal,
            reason: Default::default(),
        },
    }
}

fn decode_ws_close_code(frame: Option<CloseFrame>, accept_auth_reject: bool) -> DisconnectReason {
    match frame {
        // Tungstenite normalizes forbidden wire codes to a protocol error.
        Some(CloseFrame {
            code: CloseCode::Protocol,
            ..
        }) => DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IoError),
        Some(CloseFrame {
            code: CloseCode::Library(code),
            reason,
        }) if (4000..=4999).contains(&code) => {
            if let Some(rejection) =
                application_rejection(u64::from(code - 4000), reason.as_str(), accept_auth_reject)
            {
                return rejection;
            }
            DisconnectReason::RemoteClose(code - 4000)
        }
        _ => DisconnectReason::RemoteClose(0),
    }
}

#[derive(Default)]
struct PingState {
    pending: VecDeque<(u64, Instant, u64)>,
}

impl PingState {
    fn try_probe(&mut self, seq: u64, now: Instant, bytes: u64, timeout: Duration) -> bool {
        while self
            .pending
            .front()
            .is_some_and(|(_, sent, _)| now.saturating_duration_since(*sent) >= timeout)
        {
            self.pending.pop_front();
        }
        if self.pending.len() >= 16 {
            return false;
        }
        self.pending.push_back((seq, now, bytes));
        true
    }

    fn pong(&mut self, seq: u64, now: Instant) -> Option<(Duration, u64)> {
        let index = self.pending.iter().position(|(id, _, _)| *id == seq)?;
        let (_, sent, bytes) = self.pending.drain(..=index).next_back()?;
        Some((now.saturating_duration_since(sent), bytes))
    }
}

enum WriterCloseCmd {
    SendAndClose(CloseFrame),
    FlushPeerClose,
}

// Poll in rotating order and advance only on delivery. A closed source must
// neither starve another source nor end the session while data can still arrive.
async fn next_data(
    lanes: &mut [mpsc::Receiver<QueuedMessage>; 5],
    snapshots: &LatestSnapshotSlot,
    cursor: &mut usize,
) -> Option<QueuedMessage> {
    use std::task::Poll;

    let [ordered, gameplay, fast, unordered, bulk] = lanes;
    // Give the slot the same cooperative task budget as Tokio's channel receivers.
    let mut latest = std::pin::pin!(tokio::task::coop::cooperative(snapshots.recv_latest()));
    std::future::poll_fn(|cx| {
        let mut result = Poll::Ready(None);
        for offset in 0..6 {
            let source = (*cursor + offset) % 6;
            let polled = match source {
                0 => ordered.poll_recv(cx),
                1 => gameplay.poll_recv(cx),
                2 => fast.poll_recv(cx),
                3 if snapshots.is_closed() => continue,
                3 => latest.as_mut().poll(cx),
                4 => unordered.poll_recv(cx),
                _ => bulk.poll_recv(cx),
            };
            match polled {
                Poll::Ready(Some(message)) => {
                    *cursor = (source + 1) % 6;
                    return Poll::Ready(Some(message));
                }
                Poll::Ready(None) => (),
                Poll::Pending => result = Poll::Pending,
            }
        }
        result
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_active_ws_session<S>(
    ready: ControlPermit<SessionHandle>,
    ws: WebSocketStream<S>,
    session_id: SessionId,
    peer_id: Option<PeerId>,
    config: WebSocketConfig,
    encrypted: bool,
    max_reliable_message: usize,
    max_unreliable_payload: usize,
    session_permit: Option<OwnedSemaphorePermit>,
    mut shutdown_rx: watch::Receiver<bool>,
    event_tx: EventSender,
    rt: Handle,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Server sessions always carry the peer assigned by the authentication hook.
    let accept_auth_reject = peer_id.is_none();
    let caps = config.capabilities(encrypted);

    let limits = PayloadLimits {
        max_unreliable_payload,
        max_reliable_message,
        preferred_bulk_chunk: config.preferred_bulk_chunk,
        revision: 1,
    };

    let stats = Arc::new(SharedSessionStats::new(
        config.max_outbound_bytes_per_session,
        event_tx.clock.clone(),
    ));
    // TCP delivers an ordered byte stream. Link-level loss is hidden.
    stats.store_loss(0, 0, 0);
    let snapshot_slot = Arc::new(LatestSnapshotSlot::default());
    let (fast_tx, fast_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (bulk_tx, bulk_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (gameplay_tx, gameplay_rx) = mpsc::channel(config.per_lane_queue_capacity);
    let (unordered_tx, unordered_rx) = mpsc::channel(config.per_lane_queue_capacity);
    let (ordered_tx, ordered_rx) = mpsc::channel::<QueuedMessage>(config.per_lane_queue_capacity);
    let (close_tx, mut close_rx) = mpsc::channel::<DisconnectReason>(4);

    let handle = SessionHandle {
        peer_id,
        fast_tx,
        snapshot_slot: snapshot_slot.clone(),
        bulk_tx,
        ordered_tx,
        gameplay_tx,
        unordered_tx,
        close_tx,
        capabilities: caps,
        backpressure_bytes: config.ws_backpressure_bytes,
        stats: Arc::clone(&stats),
    };
    let _ = ready.send(InternalEvent::SessionReady {
        session: session_id,
        handle,
        limits,
    });

    let ping_interval = Duration::from_millis(config.keepalive_interval_ms);
    let idle_limit = Duration::from_millis(config.idle_timeout_ms);
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (flush_tx, mut flush_rx) = mpsc::channel::<()>(1);
    let (graceful_close_tx, mut graceful_close_rx) = oneshot::channel::<WriterCloseCmd>();
    let (close_flushed_tx, close_flushed_rx) = oneshot::channel::<()>();
    let pending_ping = Arc::new(Mutex::new(PingState::default()));

    let mut sub_tasks: JoinSet<(DisconnectReason, bool)> = JoinSet::new();

    // Control traffic has priority over the round-robin data scheduler.
    {
        let snapshots = snapshot_slot.clone();
        let st = Arc::clone(&stats);
        let ping_state = Arc::clone(&pending_ping);
        sub_tasks.spawn_on(async move {
            let mut lanes = [ordered_rx, gameplay_rx, fast_rx, unordered_rx, bulk_rx];
            let mut cursor = 0;
            let mut ping_ticker = tokio::time::interval_at(Instant::now() + ping_interval, ping_interval);
            ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut ping_seq = 1u64;
            loop {
                let (wire_msg, payload_len) = tokio::select! {
                    biased;
                    Ok(cmd) = &mut graceful_close_rx => {
                        let _ = tokio::time::timeout(Duration::from_millis(100), async {
                            match cmd {
                                WriterCloseCmd::SendAndClose(frame) => {
                                    let _ = ws_tx.send(Message::Close(Some(frame))).await;
                                    let _ = ws_tx.close().await;
                                }
                                WriterCloseCmd::FlushPeerClose => {
                                    let _ = ws_tx.close().await;
                                }
                            }
                        })
                        .await;
                        let _ = close_flushed_tx.send(());
                        return (DisconnectReason::LocalClose(0), false);
                    }
                    Some(()) = flush_rx.recv() => (None, 0),
                    _ = ping_ticker.tick() => {
                        let seq = ping_seq;
                        let mut probe = ping_state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if !probe.try_probe(seq, Instant::now(), st.sent_bytes(), idle_limit) {
                            continue;
                        }
                        ping_seq = ping_seq.wrapping_add(1);
                        (Some(Message::Ping(seq.to_le_bytes().to_vec().into())), 0)
                    }
                    // After all senders drop, keep the sink alive for the coordinator's Close.
                    Some(queued) = next_data(&mut lanes, &snapshots, &mut cursor) => {
                        let Some(msg) = queued.dequeue() else { continue };
                        let max = if msg.lane.is_unreliable() { max_unreliable_payload } else { max_reliable_message };
                        let Ok(bytes) = encode_data_frame(msg.lane, &msg.payload, max) else {
                            return (
                                DisconnectReason::TransportFault(
                                    reelback_core::TransportFaultKind::ProtocolViolation,
                                ),
                                false,
                            );
                        };
                        (Some(Message::Binary(bytes.into())), msg.payload.len())
                    }
                };
                let write = async {
                    match wire_msg {
                        Some(msg) => ws_tx.send(msg).await,
                        None => ws_tx.flush().await,
                    }
                };
                match tokio::time::timeout(config.reliable_write_timeout, write).await {
                    Ok(Ok(())) => { st.record_sent(payload_len); }
                    Ok(Err(_)) => {
                        return (
                            DisconnectReason::TransportFault(
                                reelback_core::TransportFaultKind::IoError,
                            ),
                            false,
                        );
                    }
                    Err(_) => return (DisconnectReason::TimedOut, false),
                }
            }
        }, &rt);
    }

    // Reader task: bounded by `idle_limit`, enforces negotiated per-lane payload ceilings.
    {
        let st = Arc::clone(&stats);
        let ping_state = Arc::clone(&pending_ping);
        let ev_tx = event_tx.clone();
        sub_tasks.spawn_on(
            async move {
                loop {
                    let inbound = match tokio::time::timeout(idle_limit, ws_rx.next()).await {
                        Ok(item) => item,
                        Err(_) => return (DisconnectReason::TimedOut, false),
                    };
                    let received_at = ev_tx.clock.now();
                    match inbound {
                        Some(Ok(Message::Binary(raw))) => {
                            match decode_data_frame(
                                raw.as_ref(),
                                max_unreliable_payload,
                                max_reliable_message,
                            ) {
                                Ok(frame) => {
                                    let inbound_msg = InboundMessage {
                                        session: session_id,
                                        lane: frame.lane,
                                        received_at,
                                        payload: raw.slice_ref(frame.payload).into(),
                                    };
                                    if ev_tx
                                        .receive(inbound_msg, &st, caps.unreliable)
                                        .await
                                        .is_err()
                                    {
                                        return (DisconnectReason::LocalClose(0), false);
                                    }
                                }
                                Err(err) => {
                                    let fault = match err {
                                        crate::protocol::ProtocolError::PayloadTooLarge => {
                                            reelback_core::TransportFaultKind::PayloadTooLarge
                                        }
                                        _ => reelback_core::TransportFaultKind::ProtocolViolation,
                                    };
                                    return (DisconnectReason::TransportFault(fault), false);
                                }
                            }
                        }
                        Some(Ok(Message::Ping(_))) => {
                            // Tungstenite already queued the Pong. Coalesce flush requests.
                            let _ = flush_tx.try_send(());
                        }
                        Some(Ok(Message::Pong(data))) => {
                            if data.len() == 8
                                && let Ok(arr) = <[u8; 8]>::try_from(data.as_ref())
                            {
                                let rx_seq = u64::from_le_bytes(arr);
                                let mut guard = ping_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some((rtt, bytes)) = guard.pong(rx_seq, Instant::now()) {
                                    st.store_rtt(rtt);
                                    st.confirm_delivery(bytes);
                                }
                            }
                        }
                        Some(Ok(Message::Close(frame))) => {
                            return (decode_ws_close_code(frame, accept_auth_reject), true);
                        }
                        None => {
                            return (DisconnectReason::RemoteClose(0), false);
                        }
                        Some(Ok(Message::Text(_))) => {
                            return (
                                DisconnectReason::TransportFault(
                                    reelback_core::TransportFaultKind::ProtocolViolation,
                                ),
                                false,
                            );
                        }
                        Some(Ok(Message::Frame(_))) => {}
                        Some(Err(_)) => {
                            return (
                                DisconnectReason::TransportFault(
                                    reelback_core::TransportFaultKind::IoError,
                                ),
                                false,
                            );
                        }
                    }
                }
            },
            &rt,
        );
    }

    // Coordinator: sends bounded RFC 6455 Close frame on local close/shutdown, or flushes
    // tungstenite's auto-queued Close reply on peer-initiated close, then cleans up tasks.
    let (disconnect_reason, close_cmd) = tokio::select! {
        biased;
        reason = local_close(&mut close_rx, &mut shutdown_rx) => explicit_close(reason),
        done = sub_tasks.join_next() => {
            // Drop can wake a lane between polling local_close and joining the task.
            if let Ok(reason) = close_rx.try_recv() {
                explicit_close(reason)
            } else {
                match done {
                    Some(Ok((reason, true))) => (reason, Some(WriterCloseCmd::FlushPeerClose)),
                    Some(Ok((reason, false))) => (reason, None),
                    _ => (
                        DisconnectReason::TransportFault(
                            reelback_core::TransportFaultKind::IoError,
                        ),
                        None,
                    ),
                }
            }
        },
    };

    snapshot_slot.close();
    if let Some(cmd) = close_cmd {
        let wait_for_peer_echo = matches!(cmd, WriterCloseCmd::SendAndClose(_));
        if graceful_close_tx.send(cmd).is_ok() {
            let _ = tokio::time::timeout(Duration::from_millis(120), close_flushed_rx).await;
            if wait_for_peer_echo {
                // Complete the RFC 6455 closing handshake briefly so in-flight peer frames/Close
                // echoes drain cleanly instead of triggering an OS TCP RST on unread socket bytes.
                let _ = tokio::time::timeout(Duration::from_millis(80), async {
                    while sub_tasks.join_next().await.is_some() {}
                })
                .await;
            }
        }
    }

    sub_tasks.shutdown().await;
    event_tx
        .finish_session(session_permit, session_id, disconnect_reason)
        .await;
}

fn explicit_close(reason: DisconnectReason) -> (DisconnectReason, Option<WriterCloseCmd>) {
    (
        reason,
        Some(WriterCloseCmd::SendAndClose(ws_close_frame(reason))),
    )
}
