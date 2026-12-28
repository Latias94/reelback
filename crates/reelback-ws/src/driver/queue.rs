//! Latest-wins WS snapshot coalescing.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;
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
