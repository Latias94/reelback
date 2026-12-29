//! Session telemetry and atomic byte reservations.
use reelback_core::{
    Lane, LaneTelemetry, OutboundMessage, RttEstimator, Timestamp, TransportTelemetry,
};
use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
/// Maps monotonic I/O instants to the host timeline. Deadlines use host time only.
#[derive(Debug)]
pub struct ClockAnchor {
    host_us: AtomicU64,
    created: tokio::time::Instant,
    origin: OnceLock<tokio::time::Instant>,
    offset_us: AtomicU64,
}
impl Default for ClockAnchor {
    fn default() -> Self {
        Self {
            host_us: AtomicU64::new(0),
            created: tokio::time::Instant::now(),
            origin: OnceLock::new(),
            offset_us: AtomicU64::new(0),
        }
    }
}
impl ClockAnchor {
    fn elapsed(&self) -> u64 {
        u64::try_from(
            self.origin
                .get_or_init(|| self.created)
                .elapsed()
                .as_micros(),
        )
        .unwrap_or(u64::MAX)
    }
    /// Move the anchor forward without rewinding timestamps on stale host samples.
    pub fn advance(&self, now: Timestamp) {
        // An idle driver can exist long before its first host sample. Only use
        // construction time as the origin if I/O actually preceded that sample.
        self.origin.get_or_init(tokio::time::Instant::now);
        self.host_us.fetch_max(now.as_micros(), Ordering::Release);
        self.offset_us.fetch_max(
            now.as_micros().saturating_sub(self.elapsed()),
            Ordering::Release,
        );
    }
    /// Sample at receive completion. Before host synchronization time starts at construction.
    pub fn now(&self) -> Timestamp {
        Timestamp::from_micros(
            self.offset_us
                .load(Ordering::Acquire)
                .saturating_add(self.elapsed()),
        )
    }
}

#[derive(Debug)]
struct Measurements {
    rtt: RttEstimator,
    min_rtt: u64,
    loss_ppm: Option<u32>,
    max_lost_run: u16,
    estimate: Option<u64>,
    acknowledged: Option<u64>,
    last_report: Instant,
    confirmed: u64,
    written: u64,
}

fn rate(bytes: u64, micros: u64) -> u64 {
    let bits = u128::from(bytes) * 8_000_000 / u128::from(micros.max(1));
    u64::try_from(bits).unwrap_or(u64::MAX)
}

fn smooth(previous: Option<u64>, sample: u64) -> u64 {
    previous.map_or(sample, |old| {
        ((u128::from(old) * 3 + u128::from(sample)) / 4) as u64
    })
}

/// Cross-task counters for one native session.
#[derive(Debug)]
pub struct SharedSessionStats {
    measurements: Mutex<Measurements>,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    application_drops: AtomicU64,
    total_queued_bytes: AtomicUsize,
    lanes: [Mutex<LaneTelemetry>; Lane::COUNT],
    clock: Arc<ClockAnchor>,
    max_outbound_bytes: usize,
}

impl SharedSessionStats {
    /// Create counters sharing the host clock with the writer.
    pub fn new(max_outbound_bytes: usize, clock: Arc<ClockAnchor>) -> Self {
        Self {
            measurements: Mutex::new(Measurements {
                rtt: RttEstimator::default(),
                min_rtt: u64::MAX,
                loss_ppm: None,
                max_lost_run: 0,
                estimate: None,
                acknowledged: None,
                last_report: Instant::now(),
                confirmed: 0,
                written: 0,
            }),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            application_drops: AtomicU64::new(0),
            total_queued_bytes: AtomicUsize::new(0),
            clock,
            max_outbound_bytes,
            lanes: Default::default(),
        }
    }

    fn measurements(&self) -> std::sync::MutexGuard<'_, Measurements> {
        self.measurements
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Feed one RTT sample into the shared estimator.
    pub fn store_rtt(&self, rtt: Duration) {
        let micros = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX);
        let mut m = self.measurements();
        m.rtt.observe(micros);
        m.min_rtt = m.min_rtt.min(micros);
    }

    /// Sample a native congestion window and its measured path latency.
    pub fn store_path(&self, rtt: Duration, minimum: Duration, window: u64) {
        self.store_rtt(rtt);
        let mut m = self.measurements();
        m.min_rtt = m
            .min_rtt
            .min(u64::try_from(minimum.as_micros()).unwrap_or(u64::MAX));
        m.estimate = Some(rate(window, m.rtt.srtt_us().unwrap_or(1)));
    }

    /// Publish transport loss counters. Unknown run lengths use zero.
    pub fn store_loss(&self, lost: u64, sent: u64, longest_run: u16) {
        let mut m = self.measurements();
        m.loss_ppm =
            Some(((u128::from(lost) * 1_000_000 / u128::from(sent.max(1))).min(1_000_000)) as u32);
        m.max_lost_run = longest_run;
    }

    /// Cumulative payload bytes accepted by the local writer.
    pub fn sent_bytes(&self) -> u64 {
        self.tx_bytes.load(Ordering::Relaxed)
    }
    /// Cumulative payload bytes admitted by the local receiver.
    pub fn received_bytes(&self) -> u64 {
        self.rx_bytes.load(Ordering::Relaxed)
    }

    /// Advance receiver-confirmed goodput. Stream transports without a native congestion
    /// window also use the interval's completed writes to estimate send throughput.
    pub fn confirm_delivery(&self, received: u64, estimate_from_writes: bool) {
        let mut m = self.measurements();
        let written = self.sent_bytes();
        if received < m.confirmed || received > written {
            return;
        }
        let now = Instant::now();
        let micros =
            u64::try_from(now.duration_since(m.last_report).as_micros()).unwrap_or(u64::MAX);
        m.acknowledged = Some(smooth(m.acknowledged, rate(received - m.confirmed, micros)));
        if estimate_from_writes {
            m.estimate = Some(smooth(
                m.estimate,
                rate(written.saturating_sub(m.written), micros),
            ));
        }
        m.last_report = now;
        m.confirmed = received;
        m.written = written;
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
            let mut lane = c.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            lane.queued_messages += 1;
            lane.queued_bytes += bytes;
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
            let mut lane = c.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            lane.queued_messages -= 1;
            lane.queued_bytes -= bytes;
        }
        self.total_queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }

    /// Discard stale fast data on dequeue.
    pub fn drop_expired(&self, message: &OutboundMessage) -> bool {
        if message.lane.is_unreliable()
            && message.is_expired(Timestamp::from_micros(
                self.clock.host_us.load(Ordering::Acquire),
            ))
        {
            self.application_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Snapshot session measurements and queue depths at the caller-supplied instant.
    pub fn snapshot_telemetry(&self, sampled_at: Timestamp) -> TransportTelemetry {
        // Copy the count and byte depth together. The transport owns retransmission.
        let lanes = self.lanes.each_ref().map(|lane| {
            *lane
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        let m = self.measurements();
        TransportTelemetry {
            sampled_at,
            smoothed_rtt_us: m.rtt.srtt_us(),
            jitter_us: m.rtt.jitter_us(),
            queue_delay_us: m.rtt.srtt_us().map(|srtt| srtt.saturating_sub(m.min_rtt)),
            packet_loss_ppm: m.loss_ppm,
            max_consecutive_lost_run: m.max_lost_run,
            estimated_bandwidth_bps: m.estimate,
            acked_bandwidth_bps: m.acknowledged,
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            application_drops: self.application_drops.load(Ordering::Relaxed),
            lanes,
        }
    }
}
