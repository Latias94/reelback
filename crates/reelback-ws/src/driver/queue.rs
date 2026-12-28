//! Admission permits follow events through both the async channel and the poll backlog.
use super::*;
use std::sync::atomic::AtomicBool;
use tokio::sync::Notify;

pub(super) struct InboundCredit {
    _slot: OwnedSemaphorePermit,
    _bytes: Option<OwnedSemaphorePermit>,
}

pub(super) type EventReceiver = mpsc::Receiver<(InternalEvent, InboundCredit)>;

#[derive(Clone)]
pub(super) struct EventSender {
    tx: mpsc::Sender<(InternalEvent, InboundCredit)>,
    bytes: Arc<Semaphore>,
    data: Arc<Semaphore>,
    control: Arc<Semaphore>,
    session_slot: Arc<Semaphore>,
    pub(super) clock: Arc<AtomicU64>,
}

// Reserve both the poll backlog credit and the physical channel slot before HandshakeOk.
pub(super) struct ControlPermit {
    channel: mpsc::OwnedPermit<(InternalEvent, InboundCredit)>,
    credit: InboundCredit,
}

impl ControlPermit {
    pub(super) fn send(self, event: InternalEvent) {
        self.channel.send((event, self.credit));
    }
}

impl EventSender {
    // SessionReady already consumed a bounded control credit. Release the active
    // connection before waiting for the host to drain terminal events.
    pub(super) async fn finish_session(
        &self,
        active: Option<OwnedSemaphorePermit>,
        session: SessionId,
        reason: DisconnectReason,
    ) {
        drop(active);
        let _ = self
            .send(InternalEvent::Disconnected { session, reason })
            .await;
    }

    pub(super) fn channel(config: WebSocketConfig) -> (Self, EventReceiver) {
        let capacity = config.inbound_event_capacity;
        let (tx, rx) = mpsc::channel(capacity);
        (
            Self {
                tx,
                bytes: Arc::new(Semaphore::new(config.max_inbound_bytes)),
                data: Arc::new(Semaphore::new(capacity)),
                control: Arc::new(Semaphore::new(capacity.max(config.max_sessions))),
                session_slot: Arc::new(Semaphore::new(1)),
                clock: Arc::default(),
            },
            rx,
        )
    }

    // Reserve one additional message slot per active session so a single blocked
    // session cannot occupy every slot, even with a channel capacity of one.
    pub(super) fn for_session(&self) -> Self {
        Self {
            session_slot: Arc::new(Semaphore::new(1)),
            ..self.clone()
        }
    }

    pub(super) async fn reserve_control(&self) -> Result<ControlPermit, ()> {
        let slot = tokio::select! {
            permit = self.control.clone().acquire_owned() => permit.map_err(|_| ())?,
            _ = self.tx.closed() => return Err(()),
        };
        let channel = self.tx.clone().reserve_owned().await.map_err(|_| ())?;
        Ok(ControlPermit {
            channel,
            credit: InboundCredit {
                _slot: slot,
                _bytes: None,
            },
        })
    }

    pub(super) async fn send(&self, event: InternalEvent) -> Result<(), ()> {
        let (slot, bytes) = if let InternalEvent::Inbound(msg) = &event {
            let size = u32::try_from(msg.payload.len()).map_err(|_| ())?;
            let slot = tokio::select! {
                biased;
                permit = self.session_slot.clone().acquire_owned() => permit,
                permit = self.data.clone().acquire_owned() => permit,
                _ = self.tx.closed() => return Err(()),
            }
            .map_err(|_| ())?;
            let bytes = tokio::select! {
                permit = self.bytes.clone().acquire_many_owned(size) => permit.map_err(|_| ())?,
                _ = self.tx.closed() => return Err(()),
            };
            (slot, Some(bytes))
        } else {
            self.reserve_control().await?.send(event);
            return Ok(());
        };
        self.tx
            .send((
                event,
                InboundCredit {
                    _slot: slot,
                    _bytes: bytes,
                },
            ))
            .await
            .map_err(|_| ())
    }
}

pub(super) struct QueuedMessage {
    message: OutboundMessage,
    credit: OutboundCredit,
}

/// Single producer, single writer. Only pending snapshots can be superseded.
#[derive(Default)]
pub(super) struct LatestSnapshotSlot {
    slot: Mutex<Option<QueuedMessage>>,
    closed: AtomicBool,
    notify: Notify,
}

impl LatestSnapshotSlot {
    pub(super) fn replace_latest(
        &self,
        stats: &Arc<SharedWsStats>,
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
        let old = guard.take();
        let superseded = u64::from(old.is_some());
        let other_queued = stats
            .total_queued_bytes
            .load(Ordering::Relaxed)
            .saturating_sub(old.as_ref().map_or(0, |q| q.credit.bytes));
        if other_queued >= backpressure_bytes
            || message.payload.len() > stats.max_outbound_bytes.saturating_sub(other_queued)
        {
            drop(guard);
            drop(old);
            stats
                .application_drops
                .fetch_add(1 + superseded, Ordering::Relaxed);
            return Ok(());
        }

        // Return the credit before charging its replacement, even at the byte limit.
        // Defer freeing the old payload until after unlocking.
        let old_message = old.map(|q| {
            drop(q.credit);
            q.message
        });
        *guard = Some(QueuedMessage::after_budget_check(stats, message));
        drop(guard);
        if old_message.is_some() {
            stats.application_drops.fetch_add(1, Ordering::Relaxed);
        }
        drop(old_message);
        self.notify.notify_one();
        Ok(())
    }

    pub(super) fn try_take(&self) -> Option<QueuedMessage> {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        drop(self.try_take());
        self.notify.notify_waiters();
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(super) async fn recv_latest(&self) -> Option<QueuedMessage> {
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

struct OutboundCredit {
    stats: Arc<SharedWsStats>,
    lane: Lane,
    bytes: usize,
}

impl Drop for OutboundCredit {
    fn drop(&mut self) {
        self.stats.record_dequeue(self.lane, self.bytes);
    }
}

impl QueuedMessage {
    pub(super) fn reserve(
        stats: &Arc<SharedWsStats>,
        message: OutboundMessage,
    ) -> Result<Self, RejectedMessage> {
        let bytes = message.payload.len();
        // Only the driver (&mut self) produces messages. Consumers can only release credits.
        if bytes
            > stats
                .max_outbound_bytes
                .saturating_sub(stats.total_queued_bytes.load(Ordering::Relaxed))
        {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        Ok(Self::after_budget_check(stats, message))
    }

    fn after_budget_check(stats: &Arc<SharedWsStats>, message: OutboundMessage) -> Self {
        let bytes = message.payload.len();
        let lane = message.lane;
        stats.record_enqueue(lane, bytes);
        Self {
            message,
            credit: OutboundCredit {
                stats: stats.clone(),
                lane,
                bytes,
            },
        }
    }

    pub(super) fn dequeue(self) -> Option<OutboundMessage> {
        if self.credit.stats.drop_expired(&self.message) {
            None
        } else {
            Some(self.message)
        }
    }
}
