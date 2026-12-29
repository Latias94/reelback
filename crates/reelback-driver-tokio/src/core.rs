use crate::{
    AsyncTransportLimits, EventReceiver, EventSender, InboundCredit, QueuedMessage,
    SharedSessionStats,
};
use crate::{ClockAnchor, auth::DeferredAuthChannel};
use reelback_core::{ClientTransportEvent, PendingAuthId, PendingAuthRequest};
use reelback_core::{
    DisconnectReason, InboundMessage, OutboundMessage, OutboundSendDisposition, PayloadLimits,
    PeerId, PollBudget, PollOutcome, RejectedMessage, SendError, SessionId, Timestamp,
    TransportCapabilities, TransportDriver, TransportEvent, TransportTelemetry,
    validate_outbound_send,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

/// Protocol-specific routing of validated messages and shutdown requests.
pub trait AsyncSessionHandle {
    /// Lane semantics for the latest negotiated limits.
    fn capabilities(&self, limits: PayloadLimits) -> TransportCapabilities;
    /// The peer authenticated by a server, if applicable.
    fn peer_id(&self) -> Option<PeerId> {
        None
    }
    /// Counters shared with the writer tasks.
    fn stats(&self) -> &Arc<SharedSessionStats>;
    /// Refresh native path measurements just before taking a telemetry snapshot.
    fn refresh_telemetry(&self) {}
    /// Select a writer, e.g. by bulk stream availability.
    fn writer(&self, message: &OutboundMessage) -> Option<&mpsc::Sender<QueuedMessage>>;
    /// Reserve the physical slot before charging byte credits. Override for snapshot replacement.
    fn enqueue(&mut self, message: OutboundMessage) -> Result<(), RejectedMessage> {
        self.enqueue_fifo(message)
    }
    /// Publish a byte-accounted message to the selected FIFO.
    fn enqueue_fifo(&self, message: OutboundMessage) -> Result<(), RejectedMessage> {
        let Some(writer) = self.writer(&message) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        match writer.try_reserve() {
            Ok(slot) => {
                slot.send(QueuedMessage::reserve(self.stats(), message)?);
                Ok(())
            }
            Err(e) => Err(RejectedMessage {
                message,
                error: match e {
                    mpsc::error::TrySendError::Full(_) => SendError::WouldBlock,
                    mpsc::error::TrySendError::Closed(_) => SendError::NotConnected,
                },
            }),
        }
    }
    /// Signal the supervisor, preserving the requested close code.
    fn close(&mut self, reason: DisconnectReason);
}
/// Ordered worker notifications. One supervisor owns each session generation.
pub enum DriverEvent<H> {
    /// The supervisor has completed the handshake.
    SessionReady {
        /// Generational session ID.
        session: SessionId,
        /// Protocol-specific writer and close handles.
        handle: H,
        /// Negotiated ceilings.
        limits: PayloadLimits,
    },
    /// Payload awaiting delivery to the host.
    Inbound(InboundMessage),
    /// Path update with a strictly newer revision.
    LimitsChanged {
        /// Session affected by the change.
        session: SessionId,
        /// Latest payload ceilings.
        limits: PayloadLimits,
    },
    /// No more data can be produced for this session.
    Disconnected {
        /// Retired session.
        session: SessionId,
        /// Handshake failure or established close reason.
        reason: DisconnectReason,
    },
}
struct Session<H> {
    handle: H,
    limits: PayloadLimits,
    closing: bool,
}
type Pending = (TransportEvent, Option<InboundCredit>);
use reelback_core::transport::DrainScratch;
/// Host-side state for a server or a single outgoing connection. All operations are nonblocking.
pub struct AsyncDriverCore<H: AsyncSessionHandle> {
    sessions: BTreeMap<SessionId, Session<H>>,
    auth: Option<DeferredAuthChannel>,
    opening: Option<SessionId>,
    client: bool,
    rx: EventReceiver<H>,
    pending: VecDeque<Pending>,
    scratch: DrainScratch<Pending>,
    clock: Arc<ClockAnchor>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    client_task: Option<JoinHandle<()>>,
}
impl<H: AsyncSessionHandle> AsyncDriverCore<H> {
    /// Construct a driver and its worker endpoint with one clock and shutdown signal.
    pub fn channel(limits: AsyncTransportLimits) -> Result<(Self, EventSender<H>), &'static str> {
        let (tx, rx) = EventSender::channel(limits)?;
        let core = Self::new(rx, tx.clock.clone(), watch::channel(false).0);
        Ok((core, tx))
    }
    /// Use the event sender's clock and the supervisors' shutdown sender.
    pub fn new(
        rx: EventReceiver<H>,
        clock: Arc<ClockAnchor>,
        shutdown: watch::Sender<bool>,
    ) -> Self {
        Self {
            sessions: BTreeMap::new(),
            auth: None,
            opening: None,
            client: false,
            rx,
            pending: VecDeque::new(),
            scratch: DrainScratch::default(),
            clock,
            shutdown,
            tasks: Vec::new(),
            client_task: None,
        }
    }
    /// Mark a client handshake as cancellable until Connected reaches the host.
    pub fn opening(mut self, session: SessionId, task: JoinHandle<()>) -> Self {
        self.client = true;
        self.opening = Some(session);
        self.client_task = Some(task);
        self
    }
    /// Register a background accept loop for teardown.
    pub fn track_task(&mut self, task: JoinHandle<()>) {
        self.tasks.push(task);
    }
    /// Access an active protocol handle for native telemetry or diagnostics.
    pub fn handle(&self, id: SessionId) -> Option<&H> {
        self.sessions
            .get(&id)
            .filter(|s| !s.closing)
            .map(|s| &s.handle)
    }
    /// Attach the host half of deferred listener admission.
    pub fn set_deferred_auth(&mut self, channel: DeferredAuthChannel) {
        self.auth = Some(channel);
    }
    /// Append live authentication requests without waiting on I/O.
    pub fn poll_auth_requests(&mut self, out: &mut Vec<PendingAuthRequest>) {
        if let Some(auth) = &mut self.auth {
            auth.poll(out);
        }
    }
    /// Resolve one request. Stale and duplicate decisions have no effect.
    pub fn complete_auth(&mut self, id: PendingAuthId, result: Result<PeerId, u16>) {
        if let Some(auth) = &mut self.auth {
            auth.complete(id, result);
        }
    }
    /// Authenticated sessions that have not started closing.
    pub fn active_session_count(&self) -> usize {
        self.sessions.values().filter(|s| !s.closing).count()
    }
    /// Look up an authenticated peer.
    pub fn peer_id(&self, id: SessionId) -> Option<PeerId> {
        self.handle(id)?.peer_id()
    }
    fn pending_close(&self, session: SessionId) -> bool {
        self.pending.iter().any(|(ev, _)| {
            matches!(ev, TransportEvent::Disconnected { session: id, .. } if *id == session)
        })
    }
    /// Subscribe a supervisor to driver teardown.
    pub fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }
    fn drain_channel_bounded(&mut self, now: Timestamp) {
        self.clock.advance(now);
        // Snapshot once so even a continuous stream of stale notifications yields to the host.
        for _ in 0..self.rx.len() {
            let Ok((event, credit)) = self.rx.try_recv() else {
                break;
            };
            let ev = match event {
                DriverEvent::SessionReady {
                    session,
                    mut handle,
                    limits,
                } => {
                    if (self.client && self.opening != Some(session))
                        || self.sessions.contains_key(&session)
                        || self.pending_close(session)
                    {
                        handle.close(DisconnectReason::LocalClose(0));
                        continue;
                    }
                    let capabilities = handle.capabilities(limits);
                    let peer_id = handle.peer_id();
                    self.sessions.insert(
                        session,
                        Session {
                            handle,
                            limits,
                            closing: false,
                        },
                    );
                    TransportEvent::Connected {
                        session,
                        peer_id,
                        capabilities,
                        limits,
                    }
                }
                DriverEvent::Inbound(msg) => {
                    if self.handle(msg.session).is_none() {
                        continue;
                    }
                    TransportEvent::Message(msg)
                }
                DriverEvent::LimitsChanged { session, limits } => {
                    let Some(s) = self.sessions.get_mut(&session).filter(|s| !s.closing) else {
                        continue;
                    };
                    if limits.revision <= s.limits.revision {
                        continue;
                    }
                    s.limits = limits;
                    let staged = self.pending.iter_mut().find(|(ev, _)| {
                        matches!(ev, TransportEvent::PayloadLimitsChanged { session: id, .. } if *id == session)
                    });
                    if let Some((
                        TransportEvent::PayloadLimitsChanged {
                            limits: pending, ..
                        },
                        _,
                    )) = staged
                    {
                        *pending = limits;
                        continue;
                    }
                    TransportEvent::PayloadLimitsChanged { session, limits }
                }
                DriverEvent::Disconnected { session, reason } => {
                    // A staged Connected is still cancellable until delivered, even if
                    // the supervisor already closed the connection in the same batch.
                    if self.sessions.remove(&session).is_none() {
                        if self.opening != Some(session) || self.pending_close(session) {
                            continue;
                        }
                        self.opening = None;
                    }
                    TransportEvent::Disconnected { session, reason }
                }
            };
            self.pending.push_back((ev, Some(credit)));
        }
    }
    /// Poll a dedicated client directly into the sessionless event buffer.
    pub fn poll_client(
        &mut self,
        now: Timestamp,
        out: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.poll_into(now, out, budget)
    }
    fn poll_into<E: From<TransportEvent>>(
        &mut self,
        now: Timestamp,
        out: &mut Vec<E>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.drain_channel_bounded(now);
        let opening = &mut self.opening;
        let mut outcome = self.scratch.drain(
            &mut self.pending,
            budget,
            |(event, _)| event.session_id(),
            |(event, _)| event.budget_bytes(),
            |(event, _credit)| {
                if matches!(event, TransportEvent::Connected { .. })
                    && *opening == Some(event.session_id())
                {
                    *opening = None;
                }
                out.push(event.into());
            },
        );
        outcome.has_pending_work |= !self.rx.is_empty();
        outcome
    }
}
impl<H: AsyncSessionHandle> TransportDriver for AsyncDriverCore<H> {
    fn poll(
        &mut self,
        now: Timestamp,
        out: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.poll_into(now, out, budget)
    }
    fn try_send(
        &mut self,
        id: SessionId,
        msg: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.clock.advance(now);
        let Some(s) = self.sessions.get_mut(&id).filter(|s| !s.closing) else {
            return Err(RejectedMessage {
                error: SendError::NotConnected,
                message: msg,
            });
        };
        match validate_outbound_send(s.limits, msg, now)? {
            OutboundSendDisposition::Send(message) => s.handle.enqueue(message),
            OutboundSendDisposition::ExpiredDrop => {
                s.handle.stats().record_drop();
                Ok(())
            }
        }
    }
    fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> {
        let s = self.sessions.get(&id).filter(|s| !s.closing)?;
        Some(s.handle.capabilities(s.limits))
    }
    fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> {
        Some(self.sessions.get(&id).filter(|s| !s.closing)?.limits)
    }
    fn telemetry(&self, id: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        let handle = &self.sessions.get(&id)?.handle;
        handle.refresh_telemetry();
        Some(handle.stats().snapshot_telemetry(now))
    }
    fn flush(&mut self, now: Timestamp) {
        self.clock.advance(now);
    }
    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        self.stop(reason);
    }
    fn disconnect(&mut self, id: SessionId, reason: DisconnectReason) {
        if self.opening == Some(id) {
            self.opening = None;
            self.rx.close();
            self.pending.retain(|(e, _)| e.session_id() != id);
            if let Some(mut s) = self.sessions.remove(&id) {
                s.handle.close(reason);
            }
            if let Some(task) = self.client_task.take() {
                task.abort();
            }
            self.pending.push_back((
                TransportEvent::Disconnected {
                    session: id,
                    reason,
                },
                None,
            ));
        } else if let Some(s) = self.sessions.get_mut(&id).filter(|s| !s.closing) {
            s.closing = true;
            s.handle.close(reason);
        }
    }
}
impl<H: AsyncSessionHandle> AsyncDriverCore<H> {
    fn stop(&mut self, reason: DisconnectReason) {
        for session in self.sessions.values_mut().filter(|s| !s.closing) {
            session.handle.close(reason);
        }
        self.rx.close();
        while let Ok((event, _)) = self.rx.try_recv() {
            if let DriverEvent::SessionReady { mut handle, .. } = event {
                handle.close(reason);
            }
        }
        self.pending.clear();
        self.sessions.clear();
        self.auth = None;
        self.shutdown.send_replace(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if self.opening.take().is_some()
            && let Some(task) = self.client_task.take()
        {
            task.abort();
        }
    }
}

impl<H: AsyncSessionHandle> Drop for AsyncDriverCore<H> {
    fn drop(&mut self) {
        self.stop(DisconnectReason::LocalClose(0));
    }
}
