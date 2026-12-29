/// Failure of an asynchronous handshake step, independent of the transport runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeStepError {
    /// Transport shutdown interrupted the handshake.
    Shutdown,
    /// The handshake deadline elapsed.
    Deadline,
    /// The transport failed while reading or writing.
    Io,
}

impl HandshakeStepError {
    /// Maps a client-side handshake failure to its disconnect reason (`None` on clean shutdown).
    #[must_use]
    pub const fn disconnect_reason(
        self,
        fault: reelback_core::TransportFaultKind,
    ) -> Option<reelback_core::DisconnectReason> {
        match self {
            Self::Shutdown => None,
            Self::Deadline => Some(reelback_core::DisconnectReason::TimedOut),
            Self::Io => Some(reelback_core::DisconnectReason::TransportFault(fault)),
        }
    }
}

use crate::{AuthExecutor, ControlPermit, DriverEvent, EventSender, auth::DeferredAuthChannel};
use reelback_core::{AuthHook, DisconnectReason, PeerId, SessionId, SessionIdAllocator};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

/// Per-listener admission state. Unauthenticated peers use an independent, bounded pool.
pub struct ServerAdmission {
    ids: SessionIdAllocator,
    auth: AuthExecutor,
    handshakes: Arc<Semaphore>,
    sessions: Arc<Semaphore>,
}

impl ServerAdmission {
    /// Start one serial authentication worker for this listener.
    pub fn start(
        hook: impl AuthHook + Send + 'static,
        max_sessions: usize,
    ) -> std::io::Result<Self> {
        let capacity = Self::capacity(max_sessions)?;
        Ok(Self::new(
            max_sessions,
            capacity,
            AuthExecutor::start(hook, capacity)?,
        ))
    }

    /// Admit independent logins concurrently on a bounded blocking pool.
    pub fn concurrent(
        callback: impl Fn(&[u8]) -> Result<PeerId, u16> + Send + Sync + 'static,
        max_sessions: usize,
    ) -> std::io::Result<Self> {
        let capacity = Self::capacity(max_sessions)?;
        Ok(Self::new(
            max_sessions,
            capacity,
            AuthExecutor::start_concurrent(callback, capacity.min(16))?,
        ))
    }

    /// Return the listener and its host-side decision queue.
    pub fn deferred(max_sessions: usize) -> std::io::Result<(Self, DeferredAuthChannel)> {
        let capacity = Self::capacity(max_sessions)?;
        let (auth, decisions) = AuthExecutor::deferred(capacity)?;
        Ok((Self::new(max_sessions, capacity, auth), decisions))
    }

    fn capacity(max_sessions: usize) -> std::io::Result<usize> {
        let capacity = max_sessions.max(16);
        if max_sessions == 0 || capacity > Semaphore::MAX_PERMITS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid session capacity",
            ));
        }
        Ok(capacity)
    }

    fn new(max_sessions: usize, capacity: usize, auth: AuthExecutor) -> Self {
        Self {
            ids: SessionIdAllocator::new(),
            auth,
            handshakes: Arc::new(Semaphore::new(capacity)),
            sessions: Arc::new(Semaphore::new(max_sessions)),
        }
    }

    /// Reject excess handshakes before spawning a task or allocating a session ID.
    pub fn try_begin(&mut self) -> Option<ServerHandshake> {
        let permit = self.handshakes.clone().try_acquire_owned().ok()?;
        Some(ServerHandshake {
            session_id: self.ids.alloc(),
            auth: self.auth.clone(),
            sessions: self.sessions.clone(),
            _permit: permit,
        })
    }

    /// Available handshake slots, including any returned by cancelled tasks.
    pub fn available_handshakes(&self) -> usize {
        self.handshakes.available_permits()
    }

    /// Available authenticated session slots.
    pub fn available_sessions(&self) -> usize {
        self.sessions.available_permits()
    }
}

/// Retain the handshake slot through the final transport-specific negotiation step.
pub struct ServerHandshake {
    /// Fresh ID for the connection being negotiated.
    pub session_id: SessionId,
    auth: AuthExecutor,
    sessions: Arc<Semaphore>,
    _permit: OwnedSemaphorePermit,
}

/// Reserved handshake body and application close marker for capacity exhaustion.
pub use reelback_core::SERVER_FULL_MARKER as FULL_REASON;

/// A hook may reject with 503 too. Only the reserved body denotes capacity.
pub fn rejection_reason(code: u16, body: &str) -> DisconnectReason {
    if reelback_core::is_server_full_handshake_reject(code, body) {
        DisconnectReason::ServerFull
    } else {
        DisconnectReason::auth_rejected(code)
    }
}

/// An acceptance may narrow a validated client offer, never expand it.
pub fn valid_server_limit(advertised: u32, offered: u32) -> bool {
    (1..=offered).contains(&advertised)
}

/// Classify a transport close using its decoded application code and marker.
pub fn application_rejection(
    code: u64,
    reason: &str,
    from_server: bool,
) -> Option<DisconnectReason> {
    match server_close_reason(reason, from_server) {
        Some(DisconnectReason::ServerFull)
            if code != u64::from(reelback_core::SERVER_FULL_CODE) =>
        {
            None
        }
        other => other,
    }
}

/// Interpret server-only rejection markers on an application close.
pub fn server_close_reason(reason: &str, from_server: bool) -> Option<DisconnectReason> {
    if from_server && reelback_core::is_server_full_close_reason(reason) {
        return Some(DisconnectReason::ServerFull);
    }
    reelback_core::transport_framing::auth_close::decode_auth_close_reason(reason, from_server)
        .map(DisconnectReason::auth_rejected)
}

/// Wire rejection independent of the protocol's framing and close sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionRejection {
    /// Application hook rejection, including hook failures.
    Auth(u16),
    /// Authenticated session capacity is exhausted.
    Full,
}

impl AdmissionRejection {
    /// Disconnect reason for an authenticated server rejection.
    pub fn disconnect_reason(self) -> DisconnectReason {
        match self {
            Self::Auth(code) => DisconnectReason::auth_rejected(code),
            Self::Full => DisconnectReason::ServerFull,
        }
    }

    /// Application close marker with an unambiguous rejection domain.
    pub fn close_marker(self) -> String {
        match self {
            Self::Auth(code) => {
                reelback_core::transport_framing::auth_close::encode_auth_close_reason(code)
            }
            Self::Full => FULL_REASON.to_owned(),
        }
    }

    /// Handshake rejection frame fields.
    pub fn reason(&self) -> (u16, &'static str) {
        match self {
            Self::Auth(code) => (*code, "auth rejected"),
            Self::Full => (reelback_core::SERVER_FULL_CODE, FULL_REASON),
        }
    }
}

impl ServerHandshake {
    /// Charge an active slot only after authentication succeeds within the cumulative deadline.
    pub async fn authenticate(
        &self,
        payload: Vec<u8>,
        deadline: tokio::time::Instant,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<Result<(PeerId, OwnedSemaphorePermit), AdmissionRejection>, HandshakeStepError>
    {
        let result = run_until_deadline_or_shutdown(
            deadline,
            shutdown,
            self.auth.authenticate(payload, deadline.into_std()),
        )
        .await?;
        Ok(result.map_err(AdmissionRejection::Auth).and_then(|peer| {
            self.sessions
                .clone()
                .try_acquire_owned()
                .map(|permit| (peer, permit))
                .map_err(|_| AdmissionRejection::Full)
        }))
    }
}

/// Report a failed client handshake unless shutdown won.
pub async fn report_handshake_error<H>(
    error: HandshakeStepError,
    tx: &EventSender<H>,
    session: SessionId,
    fault: reelback_core::TransportFaultKind,
) {
    let Some(reason) = error.disconnect_reason(fault) else {
        return;
    };
    let _ = tx
        .send_control(DriverEvent::Disconnected { session, reason })
        .await;
}

/// Reserve admission before writing acceptance.
pub async fn send_handshake_ok<H, E>(
    tx: &EventSender<H>,
    deadline: tokio::time::Instant,
    shutdown: &mut watch::Receiver<bool>,
    write: impl std::future::Future<Output = Result<(), E>>,
) -> Result<ControlPermit<H>, HandshakeStepError> {
    let ready = handshake_io(deadline, shutdown, tx.reserve_control()).await?;
    handshake_io(deadline, shutdown, write).await?;
    Ok(ready)
}

/// Map transport-specific failures while preserving shutdown and timeout.
pub async fn handshake_io<T, E>(
    deadline: tokio::time::Instant,
    shutdown: &mut watch::Receiver<bool>,
    operation: impl std::future::IntoFuture<Output = Result<T, E>>,
) -> Result<T, HandshakeStepError> {
    run_until_deadline_or_shutdown(deadline, shutdown, operation)
        .await?
        .map_err(|_| HandshakeStepError::Io)
}

/// Race a step against shutdown and an absolute deadline.
pub async fn run_until_deadline_or_shutdown<F>(
    deadline: tokio::time::Instant,
    shutdown_rx: &mut watch::Receiver<bool>,
    fut: F,
) -> Result<F::Output, HandshakeStepError>
where
    F: std::future::IntoFuture,
{
    if *shutdown_rx.borrow() {
        return Err(HandshakeStepError::Shutdown);
    }
    if tokio::time::Instant::now() >= deadline {
        return Err(HandshakeStepError::Deadline);
    }
    tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|shutdown| *shutdown) => Err(HandshakeStepError::Shutdown),
        res = tokio::time::timeout_at(deadline, fut.into_future()) => {
            match res {
                Ok(val) if tokio::time::Instant::now() < deadline => Ok(val),
                _ => Err(HandshakeStepError::Deadline),
            }
        }
    }
}

/// Prefer an explicit local reason over a simultaneous driver shutdown.
pub async fn local_close(
    close_rx: &mut mpsc::Receiver<DisconnectReason>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> DisconnectReason {
    if let Ok(reason) = close_rx.try_recv() {
        return reason;
    }
    if *shutdown_rx.borrow() {
        return close_rx
            .try_recv()
            .unwrap_or(DisconnectReason::LocalClose(0));
    }
    tokio::select! {
        biased;
        reason = close_rx.recv() => reason.unwrap_or(DisconnectReason::LocalClose(0)),
        _ = shutdown_rx.changed() => close_rx.try_recv().unwrap_or(DisconnectReason::LocalClose(0)),
    }
}

/// Common configuration checked before constructing any Tokio channel or semaphore.
#[derive(Clone, Copy, Debug)]
pub struct AsyncTransportLimits {
    /// Maximum concurrent connection supervisors.
    pub max_sessions: usize,
    /// Shared slots per class. Reliable adds one reserved slot per session.
    /// Datagram and control pools have a floor of one slot per session.
    pub inbound_event_capacity: usize,
    /// Slots in each outbound lane.
    pub per_lane_queue_capacity: usize,
    /// Payload bytes per class (reliable, fast datagrams, latest snapshots).
    /// Multiple sessions require room for one maximum frame plus up to 16 bytes
    /// for a sibling control message.
    pub max_inbound_bytes: usize,
    /// Shared outbound budget across all lanes of a session.
    pub max_outbound_bytes_per_session: usize,
    /// Largest payload accepted by any lane.
    pub max_payload: usize,
    /// Upper bound on the handshake duration.
    pub handshake_timeout: std::time::Duration,
    /// Deadline for a complete reliable frame write.
    pub reliable_write_timeout: std::time::Duration,
}
impl AsyncTransportLimits {
    // Keep room for a sibling control frame even when one peer is fenced.
    pub(crate) fn session_byte_limit(&self) -> usize {
        if self.max_sessions <= 1 {
            return self.max_inbound_bytes;
        }
        (self.max_inbound_bytes / self.max_sessions)
            .max(self.max_payload.saturating_mul(2))
            .min(
                self.max_inbound_bytes
                    .saturating_sub(self.max_payload.min(16)),
            )
    }

    pub(crate) fn datagram_slots(&self) -> usize {
        self.inbound_event_capacity.max(self.max_sessions)
    }

    pub(crate) fn channel_capacity(&self) -> usize {
        // Fast, Latest and control each have a session floor.
        self.datagram_slots()
            .saturating_mul(3)
            .saturating_add(self.inbound_event_capacity)
            .saturating_add(self.max_sessions)
    }
}
/// Check timer arithmetic, frame lengths, byte budgets and aggregate channel size.
pub fn validate_async_limits(l: &AsyncTransportLimits) -> Result<(), &'static str> {
    if [
        l.max_sessions,
        l.inbound_event_capacity,
        l.per_lane_queue_capacity,
        l.max_inbound_bytes,
        l.max_outbound_bytes_per_session,
        l.channel_capacity(),
    ]
    .into_iter()
    .any(|n| n == 0 || n > Semaphore::MAX_PERMITS)
    {
        return Err("invalid queue capacity");
    }
    if l.max_payload == 0
        || l.max_payload > u32::MAX as usize - 5
        || l.max_payload > l.session_byte_limit().min(l.max_outbound_bytes_per_session)
    {
        return Err("invalid payload budget");
    }
    validate_timeouts([l.handshake_timeout, l.reliable_write_timeout])
}

/// Reject zero durations or intervals that cannot form an absolute deadline.
pub fn validate_timeouts(
    timeouts: impl IntoIterator<Item = std::time::Duration>,
) -> Result<(), &'static str> {
    let now = std::time::Instant::now();
    if timeouts
        .into_iter()
        .any(|t| t.is_zero() || now.checked_add(t).is_none())
    {
        return Err("invalid timeout");
    }
    Ok(())
}
