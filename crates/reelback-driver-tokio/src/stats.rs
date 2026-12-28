//! Session telemetry and atomic byte reservations.
use reelback_core::{Lane, LaneTelemetry, OutboundMessage, Timestamp, TransportTelemetry};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
/// Outstanding queue credits for a single lane.
#[derive(Debug, Default)]
pub struct AtomicLaneCounters {
    queued_messages: AtomicUsize,
    queued_bytes: AtomicUsize,
}

impl AtomicLaneCounters {
    fn record_enqueue(&self, bytes: usize) {
        self.queued_messages.fetch_add(1, Ordering::Relaxed);
        self.queued_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_dequeue(&self, bytes: usize) {
        self.queued_messages.fetch_sub(1, Ordering::Relaxed);
        self.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// Cross-task counters for one native session.
#[derive(Debug)]
pub struct SharedSessionStats {
    rtt_us: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    application_drops: AtomicU64,
    total_queued_bytes: AtomicUsize,
    lanes: [AtomicLaneCounters; 3],
    clock: Arc<AtomicU64>,
    max_outbound_bytes: usize,
}

impl SharedSessionStats {
    const RTT_UNSET: u64 = u64::MAX;

    /// Create counters sharing the host clock with the writer.
    pub fn new(max_outbound_bytes: usize, clock: Arc<AtomicU64>) -> Self {
        Self {
            rtt_us: AtomicU64::new(Self::RTT_UNSET),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            application_drops: AtomicU64::new(0),
            total_queued_bytes: AtomicUsize::new(0),
            clock,
            max_outbound_bytes,
            lanes: [
                AtomicLaneCounters::default(),
                AtomicLaneCounters::default(),
                AtomicLaneCounters::default(),
            ],
        }
    }

    /// Publish a native RTT measurement.
    pub fn store_rtt(&self, rtt: Duration) {
        let micros = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX - 1);
        self.rtt_us.store(micros, Ordering::Relaxed);
    }

    pub(crate) fn record_enqueue(&self, lane: Lane, bytes: usize) -> bool {
        if self
            .total_queued_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(bytes)
                    .filter(|&next| next <= self.max_outbound_bytes)
            })
            .is_err()
        {
            return false;
        }
        if let Some(c) = self.lanes.get(lane.index()) {
            c.record_enqueue(bytes);
        }
        true
    }
    /// Payload bytes reserved by all lanes, including pending snapshots.
    pub fn queued_bytes(&self) -> usize {
        self.total_queued_bytes.load(Ordering::Relaxed)
    }
    /// Record a completed write.
    pub fn record_sent(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    /// Record an accepted inbound payload.
    pub fn record_received(&self, bytes: usize) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    /// Account for one message shed by the application.
    pub fn record_drop(&self) {
        self.application_drops.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn record_dequeue(&self, lane: Lane, bytes: usize) {
        if let Some(c) = self.lanes.get(lane.index()) {
            c.record_dequeue(bytes);
        }
        self.total_queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }

    /// Discard stale fast data on dequeue.
    pub fn drop_expired(&self, message: &OutboundMessage) -> bool {
        if message.lane == Lane::UnreliableFast
            && message.is_expired(Timestamp::from_micros(self.clock.load(Ordering::Acquire)))
        {
            self.application_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Snapshot relaxed counters at the caller-supplied instant.
    pub fn snapshot_telemetry(&self, sampled_at: Timestamp) -> TransportTelemetry {
        let mut lanes = [LaneTelemetry::default(); 3];
        for i in 0..3 {
            if let (Some(dst), Some(src)) = (lanes.get_mut(i), self.lanes.get(i)) {
                dst.queued_messages = src.queued_messages.load(Ordering::Relaxed);
                dst.queued_bytes = src.queued_bytes.load(Ordering::Relaxed);
                dst.unacked_bytes = None;
                // Native transports own reliability on lanes 1 and 2.
                dst.software_retransmits = 0;
            }
        }
        let raw_rtt = self.rtt_us.load(Ordering::Relaxed);
        TransportTelemetry {
            sampled_at,
            smoothed_rtt_us: (raw_rtt != Self::RTT_UNSET).then_some(raw_rtt),
            jitter_us: None,
            packet_loss_ppm: None,
            max_consecutive_lost_run: 0,
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            application_drops: self.application_drops.load(Ordering::Relaxed),
            lanes,
            ..TransportTelemetry::default()
        }
    }
}
