//! Native QUIC/WebTransport server and client implementations of `reelback_core::TransportDriver`.
//!
//! Enforces ADR-0003:
//! - Six semantic lanes share QUIC datagrams, a fixed pool of 2..=4 long-lived streams
//!   for bulk and unordered messages, and independent control and gameplay streams.
//! - Zero Double-ARQ (`software_retransmits == 0`).
//! - Ownership-preserving non-blocking `try_send -> Result<(), RejectedMessage>`.
//! - Dynamic `PayloadLimits` updates synchronized with QUIC `max_datagram_size()`.
//! - `AuthHook` handshake gating on Lane 4 with single-deadline timeout and separate handshake vs
//!   authenticated session semaphores.
//! - Leak-free cancellation on `Drop` via `watch` shutdown signal, `JoinSet`, and RAII conn close.

mod handshake;
mod supervisor;
#[cfg(test)]
mod tests;

use handshake::{run_client_session, run_server_session};
use reelback_driver_tokio::handshake::{
    ServerAdmission, ServerHandshake, application_rejection, handshake_io, local_close,
    rejection_reason, report_handshake_error, run_until_deadline_or_shutdown, send_handshake_ok,
    valid_server_limit, validate_timeouts,
};
use reelback_driver_tokio::{
    AsyncDriverCore, AsyncSessionHandle, AsyncTransportLimits, ControlPermit, DriverEvent,
    LatestSnapshotSlot, QueuedMessage, SharedSessionStats, delegate_transport_driver,
    validate_async_limits,
};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, InboundMessage, Lane, OutboundMessage,
    PayloadLimits, PeerId, ReliabilityOwner, SessionId, TransportCapabilities,
    UnreliableCapability,
};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tokio::task::JoinSet;
use wtransport::tls::Sha256Digest;
use wtransport::{
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, VarInt,
};

use crate::identity::SelfSignedIdentity;
use crate::protocol::MAX_AUTH_PAYLOAD_BYTES;

type EventSender = reelback_driver_tokio::EventSender<SessionHandle>;
type InternalEvent = DriverEvent<SessionHandle>;

/// Errors returned when starting a native WebTransport server or client driver.
#[derive(Debug)]
pub enum WebTransportError {
    /// Underlying socket bind or endpoint startup I/O error.
    Io(std::io::Error),
    /// Invalid configuration parameter.
    InvalidConfig(&'static str),
}

impl fmt::Display for WebTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "webtransport I/O error: {e}"),
            Self::InvalidConfig(msg) => write!(f, "invalid webtransport config: {msg}"),
        }
    }
}

impl std::error::Error for WebTransportError {}

/// Configuration shared by [`WebTransportServerDriver`] and [`WebTransportClientDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebTransportConfig {
    /// Fixed number of long-lived multiplexed `Lane::ReliableBulk` streams (`2..=4`, default `2`).
    pub bulk_stream_pool_size: u8,
    /// Maximum single reliable message payload size in bytes (default `256 KiB`).
    pub max_reliable_message: usize,
    /// Preferred bulk chunk size advertised to the host. All bulk chunks use slots 1 and up.
    pub preferred_bulk_chunk: usize,
    /// Bounded outbound message queue capacity per lane per session (backpressure triggers `WouldBlock`).
    pub per_lane_queue_capacity: usize,
    /// Inbound slots per class shared across sessions. Fast datagrams, snapshots
    /// and control events each have a minimum of one slot per session.
    pub inbound_event_capacity: usize,
    /// Maximum concurrent authenticated sessions on a server endpoint.
    pub max_sessions: usize,
    /// Payload bytes per reliability class across queued and staged events (default 16 MiB each).
    /// Control events have separate slot credits and consume no payload bytes.
    pub max_inbound_bytes: usize,
    /// Total payload bytes queued across all lanes of one session (default 4 MiB).
    pub max_outbound_bytes_per_session: usize,
    /// Maximum time between successful writes on a reliable stream.
    pub reliable_write_timeout: Duration,
    /// Overall handshake completion deadline in milliseconds.
    pub handshake_timeout_ms: u64,
    /// QUIC keepalive interval in milliseconds.
    pub keepalive_interval_ms: u64,
    /// QUIC idle timeout in milliseconds.
    pub max_idle_timeout_ms: u64,
}

impl Default for WebTransportConfig {
    fn default() -> Self {
        Self {
            bulk_stream_pool_size: 2,
            max_reliable_message: 256 * 1024,
            preferred_bulk_chunk: 16 * 1024,
            per_lane_queue_capacity: 256,
            inbound_event_capacity: 4096,
            max_sessions: 64,
            max_inbound_bytes: 16 * 1024 * 1024,
            max_outbound_bytes_per_session: 4 * 1024 * 1024,
            reliable_write_timeout: Duration::from_secs(5),
            handshake_timeout_ms: 5_000,
            keepalive_interval_ms: 2_000,
            max_idle_timeout_ms: 30_000,
        }
    }
}

impl WebTransportConfig {
    fn async_limits(&self) -> AsyncTransportLimits {
        AsyncTransportLimits {
            max_sessions: self.max_sessions,
            inbound_event_capacity: self.inbound_event_capacity,
            per_lane_queue_capacity: self.per_lane_queue_capacity,
            max_inbound_bytes: self.max_inbound_bytes,
            max_outbound_bytes_per_session: self.max_outbound_bytes_per_session,
            max_payload: self.max_reliable_message,
            handshake_timeout: Duration::from_millis(self.handshake_timeout_ms),
            reliable_write_timeout: self.reliable_write_timeout,
        }
    }

    /// Validates config parameters before starting an endpoint.
    pub fn validate(&self) -> Result<(), WebTransportError> {
        validate_async_limits(&self.async_limits()).map_err(WebTransportError::InvalidConfig)?;
        if self.keepalive_interval_ms >= self.max_idle_timeout_ms {
            return Err(WebTransportError::InvalidConfig(
                "keepalive must precede idle timeout",
            ));
        }
        validate_timeouts([
            Duration::from_millis(self.keepalive_interval_ms),
            Duration::from_millis(self.max_idle_timeout_ms),
        ])
        .map_err(WebTransportError::InvalidConfig)?;
        Ok(())
    }

    /// Capabilities advertised by native QUIC/WebTransport sessions.
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
            bulk: BulkCapability::MultiplexedLongStreams,
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
            encrypted: true,
            native_telemetry: true,
        }
    }
}

/// Client TLS trust configuration for [`WebTransportClientDriver`].
#[derive(Debug, Clone)]
pub enum ClientTlsConfig {
    /// System/native root certificates (for production ACME/CA HTTPS domains).
    NativeRoots,
    /// Explicit SHA-256 certificate hash pinning (for dev/LAN [`SelfSignedIdentity`]).
    ServerCertificateHashes(Vec<[u8; 32]>),
}

struct SessionHandle {
    peer_id: Option<PeerId>,
    lane0_tx: mpsc::Sender<QueuedMessage>,
    /// Slot zero belongs to unordered messages. Bulk rotates over the rest.
    bulk_slot_txs: Vec<mpsc::Sender<QueuedMessage>>,
    bulk_cursor: AtomicUsize,
    lane2_tx: mpsc::Sender<QueuedMessage>,
    gameplay_tx: mpsc::Sender<QueuedMessage>,
    snapshots: Arc<LatestSnapshotSlot>,
    close_tx: mpsc::Sender<DisconnectReason>,
    capabilities: TransportCapabilities,
    connection: Weak<Connection>,
    stats: Arc<SharedSessionStats>,
}

impl AsyncSessionHandle for SessionHandle {
    fn stats(&self) -> &Arc<SharedSessionStats> {
        &self.stats
    }

    fn refresh_telemetry(&self) {
        if let Some(conn) = self.connection.upgrade() {
            let path = conn.quic_connection().stats().path;
            self.stats
                .store_live_rtt_and_path(path.rtt, path.min_rtt, path.cwnd);
        }
    }

    fn peer_id(&self) -> Option<PeerId> {
        self.peer_id
    }

    fn close(&mut self, reason: DisconnectReason) {
        let _ = self.close_tx.try_send(reason);
    }

    fn capabilities(&self, limits: PayloadLimits) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: unreliable_capability(limits),
            ..self.capabilities
        }
    }

    fn enqueue(&mut self, message: OutboundMessage) -> Result<(), reelback_core::RejectedMessage> {
        if message.is_replaceable() {
            self.snapshots
                .replace_latest(&self.stats, usize::MAX, message)
        } else {
            self.enqueue_fifo(message)
        }
    }

    fn writer(&self, message: &OutboundMessage) -> Option<&mpsc::Sender<QueuedMessage>> {
        match message.lane {
            Lane::UnreliableFast => Some(&self.lane0_tx),
            Lane::ReliableOrdered => Some(&self.lane2_tx),
            Lane::ReliableOrderedGameplay => Some(&self.gameplay_tx),
            Lane::ReliableUnordered => self.bulk_slot_txs.first(),
            Lane::ReliableBulk => {
                let count = self.bulk_slot_txs.len();
                let slot = if count <= 1 {
                    0
                } else {
                    1 + self.bulk_cursor.fetch_add(1, Ordering::Relaxed) % (count - 1)
                };
                self.bulk_slot_txs.get(slot)
            }
            _ => None,
        }
    }
}

/// Native QUIC/WebTransport server implementing [`reelback_core::TransportDriver`].
pub struct WebTransportServerDriver {
    local_addr: SocketAddr,
    cert_sha256: [u8; 32],
    core: AsyncDriverCore<SessionHandle>,
}

impl WebTransportServerDriver {
    /// Binds a native WebTransport server endpoint on `bind_addr` using `identity`, `config`,
    /// `auth`, and Tokio runtime handle `rt`.
    ///
    /// One dedicated OS thread per server invokes the synchronous AuthHook serially,
    /// outside the Tokio runtime and the polling thread. Queueing and execution share
    /// the handshake deadline. Cancellation skips queued work but cannot interrupt a
    /// running hook, so callbacks should bound their own I/O. Dropping the last sender
    /// lets the worker exit after its current callback without joining on the caller.
    /// A panic retires the worker and subsequent requests fail closed with code 500.
    pub fn bind(
        bind_addr: SocketAddr,
        identity: &SelfSignedIdentity,
        config: WebTransportConfig,
        auth: impl AuthHook + Send + 'static,
        rt: &Handle,
    ) -> Result<Self, WebTransportError> {
        config.validate()?;
        let admission =
            ServerAdmission::start(auth, config.max_sessions).map_err(WebTransportError::Io)?;
        Self::bind_inner(bind_addr, identity, config, rt, admission)
    }

    /// Bind with a shared synchronous callback, permitting up to 16 parallel logins.
    pub fn bind_concurrent(
        bind_addr: SocketAddr,
        identity: &SelfSignedIdentity,
        config: WebTransportConfig,
        auth: impl Fn(&[u8]) -> Result<PeerId, u16> + Send + Sync + 'static,
        rt: &Handle,
    ) -> Result<Self, WebTransportError> {
        config.validate()?;
        let admission = ServerAdmission::concurrent(auth, config.max_sessions)
            .map_err(WebTransportError::Io)?;
        Self::bind_inner(bind_addr, identity, config, rt, admission)
    }

    /// Bind with two-phase authentication driven by the host through ServerTransport.
    pub fn bind_deferred_auth(
        bind_addr: SocketAddr,
        identity: &SelfSignedIdentity,
        config: WebTransportConfig,
        rt: &Handle,
    ) -> Result<Self, WebTransportError> {
        config.validate()?;
        let (admission, channel) =
            ServerAdmission::deferred(config.max_sessions).map_err(WebTransportError::Io)?;
        let mut driver = Self::bind_inner(bind_addr, identity, config, rt, admission)?;
        driver.core.set_deferred_auth(channel);
        Ok(driver)
    }

    fn bind_inner(
        bind_addr: SocketAddr,
        identity: &SelfSignedIdentity,
        config: WebTransportConfig,
        rt: &Handle,
        mut admission: ServerAdmission,
    ) -> Result<Self, WebTransportError> {
        let server_cfg = ServerConfig::builder()
            .with_bind_address(bind_addr)
            .with_identity(identity.clone_identity())
            .keep_alive_interval(Some(Duration::from_millis(config.keepalive_interval_ms)))
            .max_idle_timeout(Some(Duration::from_millis(config.max_idle_timeout_ms)))
            .map_err(|_| WebTransportError::InvalidConfig("invalid max_idle_timeout_ms"))?
            .build();

        let _enter = rt.enter();
        let endpoint = Endpoint::server(server_cfg).map_err(WebTransportError::Io)?;
        let local_addr = endpoint.local_addr().map_err(WebTransportError::Io)?;
        let (mut core, event_tx) = AsyncDriverCore::channel(config.async_limits())
            .map_err(WebTransportError::InvalidConfig)?;
        let mut shutdown_rx = core.shutdown_receiver();
        let accept_task = rt.spawn(async move {
            loop {
                let incoming = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    inc = endpoint.accept() => inc,
                };
                let Some(handshake) = admission.try_begin() else {
                    continue;
                };
                tokio::spawn(run_server_session(
                    incoming,
                    config,
                    handshake,
                    shutdown_rx.clone(),
                    event_tx.for_session(),
                    Handle::current(),
                ));
            }
        });
        core.track_task(accept_task);

        Ok(Self {
            local_addr,
            cert_sha256: identity.cert_sha256(),
            core,
        })
    }

    /// Actual bound UDP socket address (useful when binding port `0` in tests).
    #[inline]
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Leaf certificate SHA-256 hash (`serverCertificateHashes` for browser & native clients).
    #[inline]
    #[must_use]
    pub const fn cert_sha256(&self) -> [u8; 32] {
        self.cert_sha256
    }

    /// Authenticated [`PeerId`] assigned by [`AuthHook`] for an active server session.
    #[inline]
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.core.peer_id(session)
    }
}

reelback_driver_tokio::delegate_endpoints!(WebTransportClientDriver, WebTransportServerDriver);
delegate_transport_driver!(WebTransportServerDriver, core);
/// Native QUIC/WebTransport client implementing [`reelback_core::TransportDriver`].
pub struct WebTransportClientDriver {
    session_id: SessionId,
    core: AsyncDriverCore<SessionHandle>,
}

impl WebTransportClientDriver {
    /// Initiates an asynchronous WebTransport connection to `url` (e.g. `"https://127.0.0.1:4433"`),
    /// presenting `auth_payload` on Lane 4 during handshake and emitting `TransportEvent::Connected`
    /// once the server accepts and the fixed `2..=4` bulk stream pool is established.
    pub fn connect(
        url: String,
        tls: ClientTlsConfig,
        auth_payload: Vec<u8>,
        config: WebTransportConfig,
        rt: &Handle,
    ) -> Result<Self, WebTransportError> {
        config.validate()?;
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WebTransportError::InvalidConfig(
                "auth_payload exceeds MAX_AUTH_PAYLOAD_BYTES",
            ));
        }
        let builder = ClientConfig::builder().with_bind_default();
        let client_cfg = match tls {
            ClientTlsConfig::NativeRoots => builder
                .with_native_certs()
                .keep_alive_interval(Some(Duration::from_millis(config.keepalive_interval_ms)))
                .max_idle_timeout(Some(Duration::from_millis(config.max_idle_timeout_ms)))
                .map_err(|_| WebTransportError::InvalidConfig("invalid max_idle_timeout_ms"))?
                .build(),
            ClientTlsConfig::ServerCertificateHashes(hashes) => {
                if hashes.is_empty() {
                    return Err(WebTransportError::InvalidConfig(
                        "server certificate hashes must not be empty",
                    ));
                }
                let wt_hashes: Vec<Sha256Digest> =
                    hashes.into_iter().map(Sha256Digest::new).collect();
                builder
                    .with_server_certificate_hashes(wt_hashes)
                    .keep_alive_interval(Some(Duration::from_millis(config.keepalive_interval_ms)))
                    .max_idle_timeout(Some(Duration::from_millis(config.max_idle_timeout_ms)))
                    .map_err(|_| WebTransportError::InvalidConfig("invalid max_idle_timeout_ms"))?
                    .build()
            }
        };

        let _enter = rt.enter();
        let endpoint = Endpoint::client(client_cfg).map_err(WebTransportError::Io)?;
        let (core, event_tx) = AsyncDriverCore::channel(AsyncTransportLimits {
            max_sessions: 1,
            ..config.async_limits()
        })
        .map_err(WebTransportError::InvalidConfig)?;
        let shutdown_rx = core.shutdown_receiver();
        let session_id = SessionId::new(1, 1);

        let rt_inner = rt.clone();
        let conn_task = rt.spawn(async move {
            run_client_session(
                endpoint,
                url,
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

fn unreliable_capability(limits: PayloadLimits) -> UnreliableCapability {
    if limits.max_unreliable_payload == 0 {
        UnreliableCapability::Unsupported
    } else {
        UnreliableCapability::Datagram
    }
}

fn current_max_unreliable_payload(conn: &Connection) -> usize {
    // Subtract 1 byte for `DATAGRAM_TAG_DATA`; report `0` if peer disabled QUIC datagrams.
    conn.max_datagram_size()
        .map_or(0, |raw| raw.saturating_sub(1))
}

fn current_payload_limits(
    conn: &Connection,
    max_reliable_message: usize,
    preferred_bulk_chunk: usize,
    revision: u32,
) -> PayloadLimits {
    PayloadLimits {
        max_unreliable_payload: current_max_unreliable_payload(conn),
        max_reliable_message,
        preferred_bulk_chunk,
        revision,
    }
}
