//! Admission permits follow events through both the async channel and the poll backlog.
use super::*;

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
    #[cfg(test)]
    pub(super) fn available_control(&self) -> usize {
        self.control.available_permits()
    }

    pub(super) fn channel(config: WebTransportConfig) -> (Self, EventReceiver) {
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

struct OutboundCredit {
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
    pub(super) fn reserve(
        stats: &Arc<SharedSessionStats>,
        message: OutboundMessage,
    ) -> Result<Self, RejectedMessage> {
        let bytes = message.payload.len();
        let lane = message.lane;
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
        stats.record_enqueue(lane, bytes);
        Ok(Self {
            message,
            credit: OutboundCredit {
                stats: stats.clone(),
                lane,
                bytes,
            },
        })
    }

    pub(super) fn dequeue(self) -> Option<OutboundMessage> {
        if self.credit.stats.drop_expired(&self.message) {
            None
        } else {
            Some(self.message)
        }
    }
}
