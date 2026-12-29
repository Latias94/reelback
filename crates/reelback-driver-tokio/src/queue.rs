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
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};

/// RAII admission credit held until a staged event is emitted or discarded.
pub struct InboundCredit {
    _slot: OwnedSemaphorePermit,
    _data_slot: Option<OwnedSemaphorePermit>,
    _bytes: Option<OwnedSemaphorePermit>,
    _global: Option<GlobalCredit>,
}

// Never queue a partial acquisition on the global budget. A large waiter
// must leave every free byte available to smaller frames on other sessions.
struct BytePool {
    available: AtomicUsize,
    released: Notify,
}

impl BytePool {
    async fn acquire(self: &Arc<Self>, size: usize) -> GlobalCredit {
        loop {
            // notify_waiters also wakes a future created but not yet polled.
            let released = self.released.notified();
            if self
                .available
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                    free.checked_sub(size)
                })
                .is_ok()
            {
                return GlobalCredit {
                    pool: self.clone(),
                    size,
                };
            }
            released.await;
        }
    }
}

struct GlobalCredit {
    pool: Arc<BytePool>,
    size: usize,
}

impl Drop for GlobalCredit {
    fn drop(&mut self) {
        self.pool.available.fetch_add(self.size, Ordering::Relaxed);
        self.pool.released.notify_waiters();
    }
}

/// Bounded event channel consumer.
pub type EventReceiver<H> = mpsc::Receiver<(DriverEvent<H>, InboundCredit)>;

/// Producer shared by the connection tasks of one driver.
pub struct EventSender<H> {
    byte_limit: usize,
    tx: mpsc::Sender<(DriverEvent<H>, InboundCredit)>,
    fast_slots: Arc<Semaphore>,
    fast_bytes: Arc<Semaphore>,
    latest_slots: Arc<Semaphore>,
    latest_bytes: Arc<Semaphore>,
    session_limit: usize,
    session_reliable_bytes: Arc<Semaphore>,
    reliable_bytes: Arc<BytePool>,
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
            fast_slots: self.fast_slots.clone(),
            fast_bytes: self.fast_bytes.clone(),
            latest_slots: self.latest_slots.clone(),
            latest_bytes: self.latest_bytes.clone(),
            session_limit: self.session_limit,
            session_reliable_bytes: self.session_reliable_bytes.clone(),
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
            .send_control(DriverEvent::Disconnected { session, reason })
            .await;
    }
    /// Allocate data slots plus per-session and independent lifecycle capacity.
    pub fn channel(config: AsyncTransportLimits) -> Result<(Self, EventReceiver<H>), &'static str> {
        validate_async_limits(&config)?;
        let capacity = config.inbound_event_capacity;
        let session_limit = config.session_byte_limit();
        let (tx, rx) = mpsc::channel(config.channel_capacity());
        Ok((
            Self {
                tx,
                byte_limit: config.max_inbound_bytes,
                fast_slots: Arc::new(Semaphore::new(capacity)),
                fast_bytes: Arc::new(Semaphore::new(config.max_inbound_bytes)),
                latest_slots: Arc::new(Semaphore::new(capacity)),
                latest_bytes: Arc::new(Semaphore::new(config.max_inbound_bytes)),
                session_limit,
                session_reliable_bytes: Arc::new(Semaphore::new(session_limit)),
                reliable_bytes: Arc::new(BytePool {
                    available: AtomicUsize::new(config.max_inbound_bytes),
                    released: Notify::new(),
                }),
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
            session_reliable_bytes: Arc::new(Semaphore::new(self.session_limit)),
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
                _global: None,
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
        let maximum = if sheddable {
            self.byte_limit
        } else {
            self.session_limit
        }
        .min(u32::MAX as usize);
        let actual = msg.payload.len();
        if actual > maximum {
            return Err(SendError::TooLarge { actual, maximum });
        }
        let size = actual as u32;
        let latest = msg.lane.is_replaceable();
        let event = DriverEvent::Inbound(msg);
        if sheddable {
            let (slots, bytes) = if latest {
                (&self.latest_slots, &self.latest_bytes)
            } else {
                (&self.fast_slots, &self.fast_bytes)
            };
            let slot = slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| SendError::WouldBlock)?;
            let bytes = bytes
                .clone()
                .try_acquire_many_owned(size)
                .map_err(|_| SendError::WouldBlock)?;
            let credit = InboundCredit {
                _slot: slot,
                _bytes: Some(bytes),
                _data_slot: None,
                _global: None,
            };
            return self.tx.try_send((event, credit)).map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => SendError::WouldBlock,
                mpsc::error::TrySendError::Closed(_) => SendError::Closed,
            });
        }
        let bytes = tokio::select! {
            permit = self.session_reliable_bytes.clone().acquire_many_owned(size) => permit.map_err(|_| SendError::Closed)?,
            _ = self.tx.closed() => return Err(SendError::Closed),
        };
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
        let global = tokio::select! {
            permit = self.reliable_bytes.acquire(actual) => permit,
            _ = self.tx.closed() => return Err(SendError::Closed),
        };
        self.tx
            .send((
                event,
                InboundCredit {
                    _slot: slot,
                    _bytes: Some(bytes),
                    _data_slot: Some(data_slot),
                    _global: Some(global),
                },
            ))
            .await
            .map_err(|_| SendError::Closed)
    }

    /// Publish lifecycle and limit changes. Payloads must go through [Self::receive].
    pub async fn send_control(&self, event: DriverEvent<H>) -> Result<(), SendError> {
        if matches!(event, DriverEvent::Inbound(_)) {
            return Err(SendError::UnsupportedLane);
        }
        self.reserve_control()
            .await?
            .send(event)
            .map_err(|_| SendError::UnsupportedLane)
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
        if backpressure_bytes == 0
            || stats.queued_bytes().saturating_add(message.payload.len()) > backpressure_bytes
        {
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
