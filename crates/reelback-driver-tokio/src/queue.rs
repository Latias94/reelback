//! Admission permits follow events through both the async channel and the poll backlog.
use crate::{
    AsyncTransportLimits, ClockAnchor, DriverEvent, SharedSessionStats, validate_async_limits,
};
use reelback_core::{
    DisconnectReason, InboundMessage, Lane, OutboundMessage, RejectedMessage, SendError, SessionId,
    UnreliableCapability,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};

/// RAII admission credit held until a staged event is emitted or discarded.
pub struct InboundCredit {
    _slot: OwnedSemaphorePermit,
    _data_slot: Option<OwnedSemaphorePermit>,
    _bytes: Option<OwnedSemaphorePermit>,
}

/// Bounded event channel consumer.
pub type EventReceiver<H> = mpsc::Receiver<(DriverEvent<H>, InboundCredit)>;

/// Producer shared by the connection tasks of one driver.
pub struct EventSender<H> {
    byte_limit: usize,
    tx: mpsc::Sender<(DriverEvent<H>, InboundCredit)>,
    unreliable_slots: Arc<Semaphore>,
    unreliable_bytes: Arc<Semaphore>,
    reliable_bytes: Arc<Semaphore>,
    shared_reliable: Arc<Semaphore>,
    reliable_slots: Arc<Semaphore>,
    control: Arc<Semaphore>,
    session_slot: Arc<Semaphore>,
    /// Shared monotonic I/O clock.
    pub clock: Arc<ClockAnchor>,
}

/// Reserve both the poll backlog credit and the physical channel slot before HandshakeOk.
pub struct ControlPermit<H> {
    channel: mpsc::OwnedPermit<(DriverEvent<H>, InboundCredit)>,
    credit: InboundCredit,
}

impl<H> ControlPermit<H> {
    /// Publish the reserved control event. Data must use the byte-accounted path.
    pub fn send(self, event: DriverEvent<H>) -> Result<(), DriverEvent<H>> {
        if matches!(event, DriverEvent::Inbound(_)) {
            return Err(event);
        }
        self.channel.send((event, self.credit));
        Ok(())
    }
}

impl<H> Clone for EventSender<H> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            clock: self.clock.clone(),
            unreliable_slots: self.unreliable_slots.clone(),
            unreliable_bytes: self.unreliable_bytes.clone(),
            reliable_bytes: self.reliable_bytes.clone(),
            byte_limit: self.byte_limit,
            shared_reliable: self.shared_reliable.clone(),
            reliable_slots: self.reliable_slots.clone(),
            control: self.control.clone(),
            session_slot: self.session_slot.clone(),
        }
    }
}
impl<H> EventSender<H> {
    /// SessionReady already consumed a bounded control credit. Release the active
    /// connection before waiting for the host to drain terminal events.
    pub async fn finish_session(
        &self,
        active: Option<OwnedSemaphorePermit>,
        session: SessionId,
        reason: DisconnectReason,
    ) {
        drop(active);
        let _ = self
            .send(DriverEvent::Disconnected { session, reason })
            .await;
    }
    /// Allocate data slots plus per-session and independent lifecycle capacity.
    pub fn channel(config: AsyncTransportLimits) -> Result<(Self, EventReceiver<H>), &'static str> {
        validate_async_limits(&config)?;
        let capacity = config.inbound_event_capacity;
        let (tx, rx) = mpsc::channel(config.channel_capacity());
        Ok((
            Self {
                tx,
                byte_limit: config.max_inbound_bytes,
                unreliable_slots: Arc::new(Semaphore::new(capacity)),
                unreliable_bytes: Arc::new(Semaphore::new(config.max_inbound_bytes)),
                reliable_bytes: Arc::new(Semaphore::new(config.max_inbound_bytes)),
                shared_reliable: Arc::new(Semaphore::new(capacity)),
                reliable_slots: Arc::new(Semaphore::new(capacity + config.max_sessions)),
                control: Arc::new(Semaphore::new(config.max_sessions.max(capacity))),
                session_slot: Arc::new(Semaphore::new(0)),
                clock: Arc::default(),
            },
            rx,
        ))
    }
    /// Remaining lifecycle credits, excluding those already staged for polling.
    pub fn available_control(&self) -> usize {
        self.control.available_permits()
    }
    /// Reserve one additional message slot per active session so a single blocked
    /// session cannot occupy every slot, even with a channel capacity of one.
    pub fn for_session(&self) -> Self {
        Self {
            session_slot: Arc::new(Semaphore::new(1)),
            ..self.clone()
        }
    }

    /// Secure a physical channel slot and a control credit before committing a handshake.
    pub async fn reserve_control(&self) -> Result<ControlPermit<H>, SendError> {
        let slot = tokio::select! {
            permit = self.control.clone().acquire_owned() => permit.map_err(|_| SendError::Closed)?,
            _ = self.tx.closed() => return Err(SendError::Closed),
        };
        let channel = self
            .tx
            .clone()
            .reserve_owned()
            .await
            .map_err(|_| SendError::Closed)?;
        Ok(ControlPermit {
            channel,
            credit: InboundCredit {
                _slot: slot,
                _bytes: None,
                _data_slot: None,
            },
        })
    }

    /// Admit a timestamped frame under the transport's [`UnreliableCapability`] policy.
    ///
    /// On [`UnreliableCapability::Datagram`] transports, all unreliable lanes (`UnreliableFast`
    /// and `UnreliableLatest`) shed on saturation instead of stalling the reader or starving
    /// reliable traffic. On [`UnreliableCapability::ReliableFallback`] (`ws://`/`wss://`), only
    /// replaceable snapshots (`UnreliableLatest`) shed on saturation so non-redundant
    /// (`redundancy == 1`) `UnreliableFast` inputs and standalone ACKs are never silently dropped.
    pub async fn receive(
        &self,
        msg: InboundMessage,
        stats: &SharedSessionStats,
        unreliable: UnreliableCapability,
    ) -> Result<(), SendError> {
        let sheddable = match unreliable {
            UnreliableCapability::ReliableFallback => msg.lane.is_replaceable(),
            UnreliableCapability::Datagram
            | UnreliableCapability::PartialReliability
            | UnreliableCapability::Unsupported => msg.lane.is_unreliable(),
        };
        let bytes = msg.payload.len();
        match self.send_inbound(msg, sheddable).await {
            Err(SendError::WouldBlock | SendError::TooLarge { .. }) if sheddable => {
                stats.record_drop();
                Ok(())
            }
            Ok(()) => {
                stats.record_received(bytes);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    async fn send_inbound(&self, msg: InboundMessage, sheddable: bool) -> Result<(), SendError> {
        let maximum = self.byte_limit.min(u32::MAX as usize);
        let actual = msg.payload.len();
        if actual > maximum {
            return Err(SendError::TooLarge { actual, maximum });
        }
        let size = actual as u32;
        let event = DriverEvent::Inbound(msg);
        if sheddable {
            let slot = self
                .unreliable_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| SendError::WouldBlock)?;
            let bytes = self
                .unreliable_bytes
                .clone()
                .try_acquire_many_owned(size)
                .map_err(|_| SendError::WouldBlock)?;
            let credit = InboundCredit {
                _slot: slot,
                _bytes: Some(bytes),
                _data_slot: None,
            };
            return self.tx.try_send((event, credit)).map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => SendError::WouldBlock,
                mpsc::error::TrySendError::Closed(_) => SendError::Closed,
            });
        }
        let slot = tokio::select! {
            biased;
            permit = self.session_slot.clone().acquire_owned() => permit,
            permit = self.shared_reliable.clone().acquire_owned() => permit,
            _ = self.tx.closed() => return Err(SendError::Closed),
        }
        .map_err(|_| SendError::Closed)?;
        // Even if session handles churn before the host polls, their staged credits
        // cannot consume any of the reserved physical control capacity.
        let data_slot = tokio::select! {
            permit = self.reliable_slots.clone().acquire_owned() => permit.map_err(|_| SendError::Closed)?,
            _ = self.tx.closed() => return Err(SendError::Closed),
        };
        let bytes = tokio::select! {
            permit = self.reliable_bytes.clone().acquire_many_owned(size) => permit.map_err(|_| SendError::Closed)?,
            _ = self.tx.closed() => return Err(SendError::Closed),
        };
        self.tx
            .send((
                event,
                InboundCredit {
                    _slot: slot,
                    _bytes: Some(bytes),
                    _data_slot: Some(data_slot),
                },
            ))
            .await
            .map_err(|_| SendError::Closed)
    }

    /// Backpressure data independently of handshake and terminal traffic.
    pub async fn send(&self, event: DriverEvent<H>) -> Result<(), SendError> {
        match event {
            DriverEvent::Inbound(msg) => {
                let sheddable = msg.lane.is_unreliable();
                self.send_inbound(msg, sheddable).await
            }
            other => {
                self.reserve_control()
                    .await?
                    .send(other)
                    .map_err(|_| SendError::Closed)?;
                Ok(())
            }
        }
    }
}

/// Message owning its byte reservation until dequeue or cancellation.
pub struct QueuedMessage {
    message: OutboundMessage,
    credit: OutboundCredit,
}

/// Releases lane and session accounting on every drop path.
pub struct OutboundCredit {
    stats: Arc<SharedSessionStats>,
    lane: Lane,
    bytes: usize,
}

impl Drop for OutboundCredit {
    fn drop(&mut self) {
        self.stats.record_dequeue(self.lane, self.bytes);
    }
}

impl QueuedMessage {
    /// Atomically claim the payload byte budget.
    pub fn reserve(
        stats: &Arc<SharedSessionStats>,
        message: OutboundMessage,
    ) -> Result<Self, RejectedMessage> {
        let bytes = message.payload.len();
        let lane = message.lane;
        if !stats.record_enqueue(lane, bytes) {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        Ok(Self {
            message,
            credit: OutboundCredit {
                stats: stats.clone(),
                lane,
                bytes,
            },
        })
    }

    /// Return credit and check the latest host clock.
    pub fn dequeue(self) -> Option<OutboundMessage> {
        if self.credit.stats.drop_expired(&self.message) {
            None
        } else {
            Some(self.message)
        }
    }
}

/// Single producer, single writer. Only pending snapshots can be superseded.
#[derive(Default)]
pub struct LatestSnapshotSlot {
    slot: Mutex<Option<QueuedMessage>>,
    closed: AtomicBool,
    notify: Notify,
}

impl LatestSnapshotSlot {
    /// Replace the pending snapshot or shed it under byte pressure.
    pub fn replace_latest(
        &self,
        stats: &Arc<SharedSessionStats>,
        backpressure_bytes: usize,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        if self.is_closed() {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        if stats.drop_expired(&message) {
            return Ok(());
        }

        let mut guard = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.is_closed() {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        // Release the previous reservation before charging the replacement.
        if guard.take().is_some() {
            stats.record_drop();
        }
        if stats.queued_bytes() >= backpressure_bytes {
            stats.record_drop();
            return Ok(());
        }
        let Ok(next) = QueuedMessage::reserve(stats, message) else {
            stats.record_drop();
            return Ok(());
        };
        *guard = Some(next);
        drop(guard);
        self.notify.notify_one();
        Ok(())
    }

    /// Take an available snapshot without waiting.
    pub fn try_take(&self) -> Option<QueuedMessage> {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Release the outstanding credit and wake the consumer.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        drop(self.try_take());
        self.notify.notify_waiters();
    }

    /// Whether the slot has been closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Wait for a snapshot or closure.
    pub async fn recv_latest(&self) -> Option<QueuedMessage> {
        loop {
            // Register before checking either condition, including concurrent close.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(message) = self.try_take() {
                return Some(message);
            }
            if self.is_closed() {
                return None;
            }
            notified.await;
        }
    }
}
