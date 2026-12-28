//! Admission permits follow events through both the async channel and the poll backlog.
use crate::{AsyncTransportLimits, DriverEvent, SharedSessionStats, validate_async_limits};
use reelback_core::{
    DisconnectReason, Lane, OutboundMessage, RejectedMessage, SendError, SessionId,
};
use std::sync::{Arc, atomic::AtomicU64};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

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
    bytes: Arc<Semaphore>,
    data: Arc<Semaphore>,
    data_slots: Arc<Semaphore>,
    control: Arc<Semaphore>,
    session_slot: Arc<Semaphore>,
    /// Shared monotonic writer clock.
    pub clock: Arc<AtomicU64>,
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
            bytes: self.bytes.clone(),
            byte_limit: self.byte_limit,
            data: self.data.clone(),
            data_slots: self.data_slots.clone(),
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
                bytes: Arc::new(Semaphore::new(config.max_inbound_bytes)),
                data: Arc::new(Semaphore::new(capacity)),
                data_slots: Arc::new(Semaphore::new(capacity + config.max_sessions)),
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

    /// Backpressure data independently of handshake and terminal traffic.
    pub async fn send(&self, event: DriverEvent<H>) -> Result<(), SendError> {
        let (slot, bytes, data_slot) = if let DriverEvent::Inbound(msg) = &event {
            let maximum = self.byte_limit.min(u32::MAX as usize);
            let actual = msg.payload.len();
            if actual > maximum {
                return Err(SendError::TooLarge { actual, maximum });
            }
            let size = actual as u32;
            let slot = tokio::select! {
                biased;
                permit = self.session_slot.clone().acquire_owned() => permit,
                permit = self.data.clone().acquire_owned() => permit,
                _ = self.tx.closed() => return Err(SendError::Closed),
            }
            .map_err(|_| SendError::Closed)?;
            // Even if session handles churn before the host polls, their staged credits
            // cannot consume any of the reserved physical control capacity.
            let data_slot = tokio::select! {
                permit=self.data_slots.clone().acquire_owned()=>permit.map_err(|_|SendError::Closed)?,
                _=self.tx.closed()=>return Err(SendError::Closed),
            };
            let bytes = tokio::select! {
                permit = self.bytes.clone().acquire_many_owned(size) => permit.map_err(|_| SendError::Closed)?,
                _ = self.tx.closed() => return Err(SendError::Closed),
            };
            (slot, Some(bytes), data_slot)
        } else {
            self.reserve_control()
                .await?
                .send(event)
                .map_err(|_| SendError::Closed)?;
            return Ok(());
        };
        self.tx
            .send((
                event,
                InboundCredit {
                    _slot: slot,
                    _bytes: bytes,
                    _data_slot: Some(data_slot),
                },
            ))
            .await
            .map_err(|_| SendError::Closed)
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
