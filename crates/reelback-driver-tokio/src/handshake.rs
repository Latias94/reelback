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
    pub const fn disconnect_reason(self, stage: u16) -> Option<reelback_core::DisconnectReason> {
        match self {
            Self::Shutdown => None,
            Self::Deadline => Some(reelback_core::DisconnectReason::TimedOut),
            Self::Io => Some(reelback_core::DisconnectReason::TransportFault(stage)),
        }
    }
}

use crate::{ControlPermit, DriverEvent, EventSender};
use reelback_core::{DisconnectReason, SessionId};
use tokio::sync::{Semaphore, mpsc, watch};
/// Report a failed client handshake unless shutdown won.
pub async fn report_handshake_error<H>(
    error: HandshakeStepError,
    tx: &EventSender<H>,
    session: SessionId,
    stage: u16,
) {
    let Some(reason) = error.disconnect_reason(stage) else {
        return;
    };
    let _ = tx.send(DriverEvent::Disconnected { session, reason }).await;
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
    /// Shared inbound data slots, in addition to one per session.
    pub inbound_event_capacity: usize,
    /// Slots in each outbound lane.
    pub per_lane_queue_capacity: usize,
    /// Total payload bytes awaiting delivery.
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
    pub(crate) fn channel_capacity(&self) -> usize {
        self.inbound_event_capacity
            .saturating_add(self.max_sessions)
            .saturating_add(self.max_sessions.max(self.inbound_event_capacity))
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
        || l.max_payload > l.max_inbound_bytes.min(l.max_outbound_bytes_per_session)
    {
        return Err("invalid payload budget");
    }
    let now = std::time::Instant::now();
    if [l.handshake_timeout, l.reliable_write_timeout]
        .into_iter()
        .any(|t| t.is_zero() || now.checked_add(t).is_none())
    {
        return Err("invalid timeout");
    }
    Ok(())
}
