//! Pure `#![no_std]`, zero-allocation UDP congestion control, token-bucket pacing, acked-goodput
//! estimation, and RFC 8899 blackhole path-MTU detection.
//!
//! Synthesizes proven production game-networking mechanisms:
//! - **Valve GameNetworkingSockets (SNP) Token-Bucket Pacer**: paces reliable bursts smoothly at
//!   `current_rate_bytes_per_sec`, caps idle token accumulation to one MTU, and computes exact microsecond `next_pacing_wakeup` timestamps.
//! - **`str0m` / WebRTC GoogCC Delay + Loss + ALR Rate Control**: tracks a sliding 2-bucket
//!   baseline `min_rtt_us` to detect router queue buildup (`queue_delay_us = srtt - min_rtt`),
//!   applies gentle `0.75x` rate backoff at most once per RTT on queue bloat or packet loss, and
//!   uses Application-Limited Region (ALR) gating so quiet 60 Hz gameplay neither collapses nor
//!   inflates bandwidth estimates.
//! - **Glenn Fiedler `yojimbo` Acked-Bandwidth Feedback**: maintains a fixed 8-bucket (1.0 s)
//!   sliding window of receiver-confirmed payload bytes (`acked_bandwidth_bps`) surfaced directly
//!   on [`reelback_core::TransportTelemetry`] so upper layers (`ServerRoom`) can adapt tick budgets.
//! - **RFC 8899 Blackhole MTU Detector**: detects persistent RTOs on large chunks while small
//!   packets (`<= BLACKHOLE_FLOOR_DATAGRAM_BYTES`) keep arriving, stepping down the wire MTU
//!   cleanly (`> 1024 -> 1024 -> 576`) without wedging in-flight transfers.

use reelback_core::Timestamp;

/// Number of fixed sliding-window buckets for 1-second `acked_bandwidth_bps` measurement.
const ACK_WINDOW_BUCKETS: usize = 8;
/// Duration of each goodput measurement bucket (`125 ms * 8 = 1.0 s`).
const ACK_BUCKET_US: u64 = 125_000;
/// Intermediate path-MTU fallback ceiling before stepping down to the IPv4 floor.
pub const BLACKHOLE_STEP_DATAGRAM_BYTES: usize = 1024;
/// Minimum guaranteed safe IPv4 UDP datagram floor (RFC 791).
pub const BLACKHOLE_FLOOR_DATAGRAM_BYTES: usize = 576;

const MIN_RTT_WINDOW_US: u64 = 10_000_000;
const MIN_BACKOFF_US: u64 = 100_000;
const TARGET_QUEUE_DELAY_US: u64 = 25_000;
const LARGE_RTO_THRESHOLD: u8 = 4;
/// Configuration governing `UdpCongestionControl` (GNS pacing + delay/loss/ALR CC + blackhole MTU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionConfig {
    /// Master switch for pacing and dynamic congestion windowing (default `true`).
    pub enabled: bool,
    /// Initial link rate in bits per second.
    pub initial_rate_bps: u64,
    /// Lower link rate bound in bits per second.
    pub min_rate_bps: u64,
    /// Upper link rate bound in bits per second.
    pub max_rate_bps: u64,
    /// Enable blackhole detection independently of pacing.
    pub enable_pmtu_discovery: bool,
}
impl Default for CongestionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_rate_bps: 512 * 1024 * 8,
            min_rate_bps: 16 * 1024 * 8,
            max_rate_bps: 8 * 1024 * 1024 * 8,
            enable_pmtu_discovery: true,
        }
    }
}
impl CongestionConfig {
    fn clamped_rates(&self) -> (u64, u64, u64) {
        let min = (self.min_rate_bps / 8).max(1024);
        let max = (self.max_rate_bps / 8).max(min);
        (min, max, (self.initial_rate_bps / 8).clamp(min, max))
    }
}
#[derive(Debug, Clone, Copy, Default)]
struct AckBucket {
    slot_id: u64,
    bytes: u64,
}

/// Number of 1-second buckets retained for sender reliable-chunk retransmit loss so stale
/// reliable loss decays cleanly after traffic shifts to unreliable gameplay lanes.
const TX_LOSS_BUCKETS: usize = 4;
const TX_LOSS_BUCKET_US: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, Default)]
struct TxLossBucket {
    slot_id: u64,
    acked_chunks: u32,
    retransmitted_chunks: u32,
}

/// Time-windowed sender chunk-loss estimator charging per-chunk ACKs symmetrically with
/// per-chunk retransmissions and expiring stale buckets automatically after 4 seconds.
#[derive(Debug, Clone, Copy, Default)]
struct TxLossWindow {
    buckets: [TxLossBucket; TX_LOSS_BUCKETS],
    any_recorded: bool,
}

impl TxLossWindow {
    fn bucket_mut(&mut self, now: Timestamp) -> &mut TxLossBucket {
        let slot_id = now.as_micros() / TX_LOSS_BUCKET_US;
        let idx = (slot_id as usize) % TX_LOSS_BUCKETS;
        // `idx < TX_LOSS_BUCKETS` by `%`.
        let bucket = match idx {
            0 => &mut self.buckets[0],
            1 => &mut self.buckets[1],
            2 => &mut self.buckets[2],
            _ => &mut self.buckets[3],
        };
        if !self.any_recorded || bucket.slot_id != slot_id {
            bucket.slot_id = slot_id;
            bucket.acked_chunks = 0;
            bucket.retransmitted_chunks = 0;
        }
        self.any_recorded = true;
        bucket
    }

    fn record_acked(&mut self, now: Timestamp, chunks: u32) {
        if chunks == 0 {
            return;
        }
        let b = self.bucket_mut(now);
        b.acked_chunks = b.acked_chunks.saturating_add(chunks);
    }

    fn record_retransmit(&mut self, now: Timestamp) {
        let b = self.bucket_mut(now);
        b.retransmitted_chunks = b.retransmitted_chunks.saturating_add(1);
    }

    fn ppm(&self, now: Timestamp) -> Option<u32> {
        if !self.any_recorded {
            return None;
        }
        let cur_slot = now.as_micros() / TX_LOSS_BUCKET_US;
        let mut acked = 0u64;
        let mut retx = 0u64;
        for b in &self.buckets {
            if cur_slot.saturating_sub(b.slot_id) < TX_LOSS_BUCKETS as u64 {
                acked = acked.saturating_add(u64::from(b.acked_chunks));
                retx = retx.saturating_add(u64::from(b.retransmitted_chunks));
            }
        }
        let total = acked.saturating_add(retx);
        if total == 0 {
            return None;
        }
        Some(((retx * 1_000_000) / total).min(1_000_000) as u32)
    }
}

/// Fixed 128-sample sliding outcome window for zero-alloc retired sequence loss tracking.
#[derive(Debug, Clone, Copy, Default)]
struct LossWindow {
    lost_bits: u128,
    samples: u32,
}

impl LossWindow {
    fn record(&mut self, lost: bool) {
        self.lost_bits = (self.lost_bits << 1) | u128::from(lost);
        self.samples = (self.samples + 1).min(128);
    }
}

/// Receiver-side sequence gap loss tracker tolerating up to 4-packet reordering before
/// classifying missing sequence numbers as lost.
#[derive(Debug, Clone, Copy, Default)]
struct RxSeqLossTracker {
    first_seq: u64,
    highest_seq: u64,
    /// Bit `k` (`0..64`) is set iff `highest_seq - k` was observed.
    seen_mask: u64,
    retired: LossWindow,
}

impl RxSeqLossTracker {
    const REORDER_SLACK: u32 = 4;

    fn observe(&mut self, seq: u64) {
        if seq == 0 {
            return;
        }
        if self.highest_seq == 0 {
            self.first_seq = seq;
            self.highest_seq = seq;
            self.seen_mask = 1;
            return;
        }
        if seq > self.highest_seq {
            let advance = seq - self.highest_seq;
            let prev_span = (self.highest_seq - self.first_seq + 1).min(64) as u32;
            if advance >= 64 {
                for bit in (0..prev_span).rev() {
                    self.retired.record(((self.seen_mask >> bit) & 1) == 0);
                }
                let gap = (advance - 64).min(128);
                for _ in 0..gap {
                    self.retired.record(true);
                }
                self.highest_seq = seq;
                self.seen_mask = 1;
            } else {
                let shift = advance as u32;
                if prev_span + shift > 64 {
                    let retire_n = (prev_span + shift) - 64;
                    let start_bit = prev_span.saturating_sub(1);
                    for i in 0..retire_n {
                        let bit = start_bit.saturating_sub(i);
                        self.retired.record(((self.seen_mask >> bit) & 1) == 0);
                    }
                }
                self.seen_mask = (self.seen_mask << shift) | 1;
                self.highest_seq = seq;
            }
        } else if seq >= self.first_seq {
            let delta = self.highest_seq - seq;
            if delta < 64 {
                self.seen_mask |= 1u64 << (delta as u32);
            }
        }
    }

    fn ppm(&self) -> Option<u32> {
        if self.highest_seq == 0 {
            return None;
        }
        // Combine retired outcomes with settled in-window packets older than REORDER_SLACK.
        let mut lost = u64::from(self.retired.lost_bits.count_ones());
        let mut total = u64::from(self.retired.samples);
        let in_window = (self.highest_seq - self.first_seq + 1).min(64) as u32;
        if in_window > Self::REORDER_SLACK {
            let settled = in_window - Self::REORDER_SLACK;
            for bit in Self::REORDER_SLACK..in_window {
                if ((self.seen_mask >> bit) & 1) == 0 {
                    lost += 1;
                }
            }
            total += u64::from(settled);
        } else {
            // Very early in session (< 5 packets): still report 0 ppm once traffic flows.
            return Some(0);
        }
        if total == 0 {
            return Some(0);
        }
        Some(((lost * 1_000_000) / total) as u32)
    }
}

/// Pure `#![no_std]` zero-allocation congestion controller, pacer, goodput tracker, and blackhole
/// MTU detector for a single UDP session.
#[derive(Debug, Clone)]
pub(crate) struct UdpCongestionControl {
    config: CongestionConfig,
    max_datagram_bytes: usize,
    pacer: TokenBucketPacer,
    delay: DelayRateController,
    goodput: GoodputWindow,
    path: BlackholeMtuDetector,
    tx_loss: TxLossWindow,
    rx_loss: RxSeqLossTracker,
}
#[derive(Debug, Clone)]
struct TokenBucketPacer {
    /// GNS-style signed token bucket (bytes). Negative means waiting until tokens refill to `>= 0`.
    token_bucket_bytes: i64,
    /// Sub-byte token numerator remainder modulo `1_000_000` (prevents rounding starvation on fast polls).
    token_rem_num: u64,
    /// Last timestamp when tokens were accumulated.
    last_refill_at: Timestamp,
}
#[derive(Debug, Clone, Default)]
struct GoodputWindow {
    /// Fixed 8-bucket sliding window of confirmed acked bytes (`1.0 s` total).
    ack_buckets: [AckBucket; ACK_WINDOW_BUCKETS],
    any_ack_observed: bool,
}
#[derive(Debug, Clone)]
struct BlackholeMtuDetector {
    /// Blackhole MTU detector state (tracks any valid authenticated inbound peer traffic).
    last_peer_rx_at: Timestamp,
    consecutive_large_rtos: u8,
    blackhole_failing_wire_bytes: Option<usize>,
    last_blackhole_rto_at: Option<Timestamp>,
}

#[derive(Debug, Clone)]
struct DelayRateController {
    /// Current target send rate in bytes/second.
    rate_bytes_per_sec: u64,
    /// Two-bucket sliding `min_rtt_us` tracker (`(min_rtt_us, observed_at)` for clean window expiry).
    min_rtt_curr: Option<(u64, Timestamp)>,
    min_rtt_prev: Option<(u64, Timestamp)>,
    min_rtt_epoch_start: Timestamp,
    /// Most recently observed queuing delay above baseline `min_rtt_us`.
    last_queue_delay_us: Option<u64>,
    /// Timestamp of the last congestion backoff to prevent multi-packet burst over-reaction.
    last_backoff_at: Option<Timestamp>,
    /// Timestamp of the last upward rate probe step.
    last_increase_at: Timestamp,
    /// Bytes sent during the current ALR utilization measurement window.
    alr_window_start: Timestamp,
    alr_window_sent_bytes: u64,
    /// Whether the sender has been utilizing >= 50% of its paced rate (i.e. NOT app-limited).
    saturated: bool,
}
impl UdpCongestionControl {
    /// Initializes congestion control and pacing for a newly established session.
    pub(crate) fn new(config: CongestionConfig, max_datagram_bytes: usize, now: Timestamp) -> Self {
        let (_, _, init_rate) = config.clamped_rates();
        let mtu = max_datagram_bytes.max(128);
        Self {
            config,
            max_datagram_bytes: mtu,
            pacer: TokenBucketPacer {
                token_bucket_bytes: burst_cap(mtu),
                token_rem_num: 0,
                last_refill_at: now,
            },
            delay: DelayRateController {
                rate_bytes_per_sec: init_rate,
                min_rtt_curr: None,
                min_rtt_prev: None,
                min_rtt_epoch_start: now,
                last_queue_delay_us: None,
                last_backoff_at: None,
                last_increase_at: now,
                alr_window_start: now,
                alr_window_sent_bytes: 0,
                saturated: false,
            },
            goodput: GoodputWindow::default(),
            path: BlackholeMtuDetector {
                last_peer_rx_at: now,
                consecutive_large_rtos: 0,
                blackhole_failing_wire_bytes: None,
                last_blackhole_rto_at: None,
            },
            tx_loss: TxLossWindow::default(),
            rx_loss: RxSeqLossTracker::default(),
        }
    }
    pub(crate) fn set_max_datagram_bytes(&mut self, mtu: usize) {
        self.max_datagram_bytes = mtu.max(128);
        self.path.reset_blackhole_strikes();
        self.pacer.clamp(burst_cap(self.max_datagram_bytes));
    }
    pub(crate) fn accumulate_tokens(&mut self, now: Timestamp, work: bool) {
        self.pacer.refill(
            now,
            work,
            self.config.enabled,
            self.delay.rate_bytes_per_sec,
            burst_cap(self.max_datagram_bytes),
        );
        self.delay.refresh_alr_window(now, self.max_datagram_bytes);
    }
    pub(crate) fn can_send_paced(&self) -> bool {
        !self.config.enabled || self.pacer.token_bucket_bytes >= 0
    }
    pub(crate) fn next_pacing_wakeup(&self, now: Timestamp) -> Option<Timestamp> {
        if self.can_send_paced() {
            return None;
        }
        self.pacer.wakeup(now, self.delay.rate_bytes_per_sec)
    }
    pub(crate) fn on_paced_packet_sent(&mut self, now: Timestamp, wire_bytes: usize) {
        if self.config.enabled {
            self.pacer
                .spend(wire_bytes, burst_cap(self.max_datagram_bytes));
        }
        self.record_wire_bytes(now, wire_bytes);
    }
    pub(crate) fn record_wire_bytes(&mut self, now: Timestamp, bytes: usize) {
        self.delay.alr_window_sent_bytes = self
            .delay
            .alr_window_sent_bytes
            .saturating_add(bytes as u64);
        self.delay.refresh_alr_window(now, self.max_datagram_bytes);
    }
    pub(crate) fn on_packet_received(&mut self, now: Timestamp, seq: u64, _wire_bytes: usize) {
        self.path.last_peer_rx_at = now;
        self.rx_loss.observe(seq);
    }
    /// Records confirmed acked reliable bytes for `yojimbo`-style goodput estimation and blackhole reset.
    pub(crate) fn on_reliable_acked(
        &mut self,
        now: Timestamp,
        acked_bytes: usize,
        acked_chunks: u32,
        max_acked_wire_bytes: usize,
    ) {
        if acked_bytes == 0 && acked_chunks == 0 {
            return;
        }
        self.path.on_ack(max_acked_wire_bytes);
        self.goodput.record(now, acked_bytes);
        self.tx_loss.record_acked(now, acked_chunks);
    }
    pub(crate) fn on_rtt_sample(&mut self, now: Timestamp, sample: u64, srtt: u64, backlog: bool) {
        self.delay.on_rtt_sample(
            now,
            sample,
            srtt,
            backlog,
            self.config,
            self.max_datagram_bytes,
        );
    }
    /// Charges an actually emitted reliable data-chunk retransmission into `tx_loss` symmetrically
    /// with data-chunk ACKs (excluding `ReliableSkip` tombstones and unemitted timeouts).
    pub(crate) fn on_reliable_chunk_retransmitted(&mut self, now: Timestamp) {
        self.tx_loss.record_retransmit(now);
    }

    /// Records a reliable retransmission timer/fast-resend event (`is_rto == true` for timeout,
    /// `false` for fast-resend) for congestion backoff and blackhole MTU detection.
    ///
    /// Returns `Some(new_max_datagram_bytes)` if persistent large-chunk RTOs (rate-limited to at
    /// most one blackhole strike per RTT so a single simultaneous burst timeout cannot false-trigger)
    /// occur while authenticated peer packets continue arriving. The caller MUST validate lane
    /// re-fragmentation feasibility and then call [`Self::set_max_datagram_bytes`] to commit the
    /// smaller wire MTU atomically.
    pub(crate) fn on_reliable_retransmit(
        &mut self,
        now: Timestamp,
        srtt_us: Option<u64>,
        is_rto: bool,
        last_tx_wire_bytes: usize,
        chunk_first_sent_at: Timestamp,
    ) -> Option<usize> {
        if self.config.enabled {
            self.delay
                .apply_backoff(now, srtt_us.unwrap_or(MIN_BACKOFF_US), self.config);
        }
        if !is_rto || !self.config.enable_pmtu_discovery {
            return None;
        }
        self.path.timeout(
            now,
            srtt_us,
            last_tx_wire_bytes,
            chunk_first_sent_at,
            self.max_datagram_bytes,
        )
    }
    /// Dynamic congestion window (in bytes) bounding total reliable in-flight bytes.
    #[must_use]
    pub(crate) fn cwnd_bytes(&self, srtt_us: Option<u64>) -> usize {
        let min_cwnd = self.max_datagram_bytes.saturating_mul(4);
        let max_cwnd = self.max_datagram_bytes.saturating_mul(64);
        if !self.config.enabled {
            return max_cwnd;
        }
        let rtt = srtt_us.unwrap_or(50_000).clamp(20_000, 1_000_000);
        // 1.5x BDP allows smooth pipelining without building deep router queues.
        let bdp = (u128::from(self.delay.rate_bytes_per_sec) * u128::from(rtt) * 3) / 2_000_000;
        usize::try_from(bdp)
            .unwrap_or(max_cwnd)
            .clamp(min_cwnd, max_cwnd)
    }

    /// Current estimated send bandwidth in bits per second (`TransportTelemetry::estimated_bandwidth_bps`).
    #[inline]
    #[must_use]
    pub(crate) fn estimated_bandwidth_bps(&self) -> Option<u64> {
        self.config
            .enabled
            .then_some(self.delay.rate_bytes_per_sec.saturating_mul(8))
    }

    pub(crate) fn acked_bandwidth_bps(&self, now: Timestamp) -> Option<u64> {
        self.goodput.acked_bandwidth_bps(now)
    }
    /// Rolling packet loss estimate in parts-per-million combining time-windowed sender reliable
    /// chunk retransmits and receiver sequence gaps.
    #[inline]
    #[must_use]
    pub(crate) fn packet_loss_ppm(&self, now: Timestamp) -> Option<u32> {
        match (self.tx_loss.ppm(now), self.rx_loss.ppm()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Estimated bottleneck queueing delay above baseline `min_rtt` in microseconds.
    #[inline]
    #[must_use]
    pub(crate) const fn queue_delay_us(&self) -> Option<u64> {
        self.delay.last_queue_delay_us
    }

    /// Current target send rate in bytes/second (for diagnostics and testing).
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) const fn rate_bytes_per_sec(&self) -> u64 {
        self.delay.rate_bytes_per_sec
    }

    /// Whether the link is currently estimated as saturated (not application-limited).
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) const fn is_saturated(&self) -> bool {
        self.delay.saturated
    }
}
fn burst_cap(mtu: usize) -> i64 {
    i64::try_from(mtu).unwrap_or(i64::MAX / 2)
}
impl TokenBucketPacer {
    fn clamp(&mut self, cap: i64) {
        if self.token_bucket_bytes > cap {
            self.token_bucket_bytes = cap;
            self.token_rem_num = 0;
        }
    }
    fn refill(&mut self, now: Timestamp, has_paced_work: bool, enabled: bool, rate: u64, cap: i64) {
        if !enabled {
            self.token_bucket_bytes = cap;
            self.token_rem_num = 0;
            self.last_refill_at = now;
            return;
        }
        let elapsed_us = now.saturating_sub(self.last_refill_at);
        if elapsed_us > 0 {
            let total_num = u128::from(self.token_rem_num)
                .saturating_add(u128::from(rate) * u128::from(elapsed_us));
            let added_u128 = total_num / 1_000_000;
            self.token_rem_num = (total_num % 1_000_000) as u64;
            let added = i64::try_from(added_u128).unwrap_or(i64::MAX / 2);
            self.token_bucket_bytes = self.token_bucket_bytes.saturating_add(added);
            self.last_refill_at = now;
        }
        // Even with pending work, bound positive reserve so scheduler pauses never dump > 2x burst.
        let hard_cap = if has_paced_work {
            cap.saturating_mul(2)
        } else {
            cap
        };
        self.clamp(hard_cap);
    }
    fn wakeup(&self, now: Timestamp, rate: u64) -> Option<Timestamp> {
        let deficit = self.token_bucket_bytes.unsigned_abs();
        let deficit_num = u128::from(deficit)
            .saturating_mul(1_000_000)
            .saturating_sub(u128::from(self.token_rem_num));
        let wait_u128 = deficit_num.div_ceil(u128::from(rate));
        let wait_us = u64::try_from(wait_u128).unwrap_or(u64::MAX).max(1);
        Some(now.saturating_add_micros(wait_us))
    }

    fn spend(&mut self, wire_bytes: usize, cap: i64) {
        let bytes = i64::try_from(wire_bytes).unwrap_or(i64::MAX / 4);
        self.token_bucket_bytes = self
            .token_bucket_bytes
            .saturating_sub(bytes)
            .max(-cap.saturating_mul(2));
    }
}
impl GoodputWindow {
    fn record(&mut self, now: Timestamp, acked_bytes: usize) {
        self.any_ack_observed = true;
        let slot_id = now.as_micros() / ACK_BUCKET_US;
        let idx = (slot_id as usize) % ACK_WINDOW_BUCKETS;
        if let Some(bucket) = self.ack_buckets.get_mut(idx) {
            if bucket.slot_id != slot_id {
                bucket.slot_id = slot_id;
                bucket.bytes = 0;
            }
            bucket.bytes = bucket.bytes.saturating_add(acked_bytes as u64);
        }
    }

    /// Recently confirmed receiver-acked goodput in bits per second (`yojimbo`-style feedback).
    #[must_use]
    pub(crate) fn acked_bandwidth_bps(&self, now: Timestamp) -> Option<u64> {
        if !self.any_ack_observed {
            return None;
        }
        let current_slot = now.as_micros() / ACK_BUCKET_US;
        let min_slot = current_slot.saturating_sub((ACK_WINDOW_BUCKETS - 1) as u64);
        let mut total_bytes = 0u64;
        for b in &self.ack_buckets {
            if b.slot_id >= min_slot && b.slot_id <= current_slot {
                total_bytes = total_bytes.saturating_add(b.bytes);
            }
        }
        Some(total_bytes.saturating_mul(8))
    }
}
impl BlackholeMtuDetector {
    fn reset_blackhole_strikes(&mut self) {
        self.consecutive_large_rtos = 0;
        self.blackhole_failing_wire_bytes = None;
        self.last_blackhole_rto_at = None;
    }

    fn on_ack(&mut self, max_acked_wire_bytes: usize) {
        // Smaller successful packets prove liveness, not reachability at the failing size.
        if self
            .blackhole_failing_wire_bytes
            .is_some_and(|size| max_acked_wire_bytes >= size)
        {
            self.reset_blackhole_strikes();
        }
    }
    fn timeout(
        &mut self,
        now: Timestamp,
        srtt_us: Option<u64>,
        last_tx_wire_bytes: usize,
        chunk_first_sent_at: Timestamp,
        mtu: usize,
    ) -> Option<usize> {
        let floor = BLACKHOLE_FLOOR_DATAGRAM_BYTES;
        if mtu <= floor {
            return None;
        }
        // Only count RTOs on packets whose actual transmitted wire size exceeded the safe floor
        // (catching BOTH large single chunks AND coalesced multi-chunk packets!) when peer traffic
        // proved reverse-path liveness, rate-limited to at most 1 strike per RTT/cooldown.
        let rto_spacing = srtt_us.unwrap_or(MIN_BACKOFF_US).clamp(20_000, 200_000);
        let spacing_ok = self
            .last_blackhole_rto_at
            .is_none_or(|last| now.saturating_sub(last) >= rto_spacing);
        if last_tx_wire_bytes > floor && self.last_peer_rx_at >= chunk_first_sent_at && spacing_ok {
            self.last_blackhole_rto_at = Some(now);
            self.blackhole_failing_wire_bytes = Some(
                self.blackhole_failing_wire_bytes
                    .map_or(last_tx_wire_bytes, |size| size.min(last_tx_wire_bytes)),
            );
            self.consecutive_large_rtos = self.consecutive_large_rtos.saturating_add(1);
            if self.consecutive_large_rtos >= LARGE_RTO_THRESHOLD {
                self.reset_blackhole_strikes();
                let next_mtu = if mtu > BLACKHOLE_STEP_DATAGRAM_BYTES {
                    BLACKHOLE_STEP_DATAGRAM_BYTES
                } else {
                    floor
                };
                if next_mtu < mtu {
                    return Some(next_mtu);
                }
            }
        }
        None
    }
}
impl DelayRateController {
    /// Feeds a fresh RTT measurement (`sample_rtt_us`, `srtt_us`) into the delay-based controller.
    pub(crate) fn on_rtt_sample(
        &mut self,
        now: Timestamp,
        sample_rtt_us: u64,
        srtt_us: u64,
        has_reliable_backlog: bool,
        config: CongestionConfig,
        mtu: usize,
    ) {
        let window_us = MIN_RTT_WINDOW_US;
        let half_window = window_us / 2;
        let elapsed = now.saturating_sub(self.min_rtt_epoch_start);
        if elapsed >= half_window {
            if elapsed >= window_us {
                self.min_rtt_prev = None;
            } else {
                self.min_rtt_prev = self
                    .min_rtt_curr
                    .filter(|&(_, ts)| now.saturating_sub(ts) <= window_us);
            }
            self.min_rtt_curr = Some((sample_rtt_us, now));
            self.min_rtt_epoch_start = now;
        } else {
            self.min_rtt_curr = match self.min_rtt_curr {
                Some((cur, ts)) if now.saturating_sub(ts) <= window_us && cur < sample_rtt_us => {
                    Some((cur, ts))
                }
                _ => Some((sample_rtt_us, now)),
            };
        }

        // Expire any bucket whose observation timestamp exceeded `min_rtt_window_us`.
        let curr_valid = self
            .min_rtt_curr
            .filter(|&(_, ts)| now.saturating_sub(ts) <= window_us)
            .map(|(v, _)| v);
        let prev_valid = self
            .min_rtt_prev
            .filter(|&(_, ts)| now.saturating_sub(ts) <= window_us)
            .map(|(v, _)| v);
        if prev_valid.is_none() {
            self.min_rtt_prev = None;
        }
        let min_rtt = match (curr_valid, prev_valid) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => sample_rtt_us,
        };
        let queue_delay = srtt_us.saturating_sub(min_rtt);
        self.last_queue_delay_us = Some(queue_delay);

        if !config.enabled {
            return;
        }

        let (min_rate, max_rate, _) = config.clamped_rates();
        if queue_delay > TARGET_QUEUE_DELAY_US {
            self.apply_backoff(now, srtt_us, config);
        } else if (self.saturated || has_reliable_backlog) && self.rate_bytes_per_sec < max_rate {
            // ALR-gated additive + gentle multiplicative probe (at most once per RTT / 50ms).
            let probe_interval = srtt_us.clamp(50_000, 500_000);
            if now.saturating_sub(self.last_increase_at) >= probe_interval {
                let step = (self.rate_bytes_per_sec / 20).max(mtu as u64);
                self.rate_bytes_per_sec = self
                    .rate_bytes_per_sec
                    .saturating_add(step)
                    .clamp(min_rate, max_rate);
                self.last_increase_at = now;
            }
        }
    }

    fn apply_backoff(&mut self, now: Timestamp, srtt_us: u64, config: CongestionConfig) {
        let cooldown = srtt_us.max(MIN_BACKOFF_US);
        if let Some(last) = self.last_backoff_at
            && now.saturating_sub(last) < cooldown
        {
            return;
        }
        let (min_rate, max_rate, _) = config.clamped_rates();
        // Gentle 0.75x backoff (avoids TCP 0.5x sawtooth cliff on real-time game links).
        self.rate_bytes_per_sec =
            (self.rate_bytes_per_sec.saturating_mul(3) / 4).clamp(min_rate, max_rate);
        self.last_backoff_at = Some(now);
        self.last_increase_at = now;
    }

    fn refresh_alr_window(&mut self, now: Timestamp, mtu: usize) {
        const ALR_WINDOW_US: u64 = 250_000;
        let elapsed = now.saturating_sub(self.alr_window_start);
        if elapsed >= ALR_WINDOW_US {
            let capacity_bytes =
                (u128::from(self.rate_bytes_per_sec) * u128::from(elapsed)) / 1_000_000;
            // Saturated if we used >= 50% of paced capacity during the 250ms window.
            self.saturated = u128::from(self.alr_window_sent_bytes).saturating_mul(2)
                >= capacity_bytes.max(mtu as u128);
            self.alr_window_start = now;
            self.alr_window_sent_bytes = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ack_at_or_above_smallest_failure_resets_strikes() {
        let mut cc = UdpCongestionControl::new(Default::default(), 1200, Timestamp::ZERO);
        for (ms, size) in [(100, 1100), (200, 1000)] {
            assert!(
                cc.on_reliable_retransmit(
                    Timestamp::from_millis(ms),
                    None,
                    true,
                    size,
                    Timestamp::ZERO
                )
                .is_none()
            );
        }
        cc.on_reliable_acked(Timestamp::from_millis(201), 500, 1, 999);
        assert_eq!(cc.path.consecutive_large_rtos, 2);
        cc.on_reliable_acked(Timestamp::from_millis(202), 500, 1, 1000);
        assert_eq!(cc.path.consecutive_large_rtos, 0);
        assert_eq!(cc.path.blackhole_failing_wire_bytes, None);
    }

    #[test]
    fn gns_token_bucket_caps_idle_burst_and_computes_exact_wakeup() {
        let cfg = CongestionConfig {
            initial_rate_bps: 8 * 100_000, // 100 KB/s => 10ms per 1000B packet
            ..Default::default()
        };
        let mut cc = UdpCongestionControl::new(cfg, 1000, Timestamp::ZERO);
        // After a long 5-second idle pause, reserve MUST stay capped at 1 MTU (1000 B).
        cc.accumulate_tokens(Timestamp::from_millis(5_000), false);
        assert!(cc.can_send_paced());
        // Send two 1000B packets: 1st brings bucket 1000 -> 0 (still ready), 2nd -> -1000 (paced!).
        cc.on_paced_packet_sent(Timestamp::from_millis(5_000), 1000);
        assert!(cc.can_send_paced());
        cc.on_paced_packet_sent(Timestamp::from_millis(5_000), 1000);
        assert!(!cc.can_send_paced());
        let wake = Timestamp::from_millis(5_010);
        assert_eq!(
            cc.next_pacing_wakeup(Timestamp::from_millis(5_000)),
            Some(wake)
        );
        // Advancing 10ms refills bucket to 0 -> ready again!
        cc.accumulate_tokens(wake, true);
        assert!(cc.can_send_paced());
        assert!(cc.next_pacing_wakeup(wake).is_none());
    }

    #[test]
    fn str0m_alr_stability_and_delay_backoff_with_recovery() {
        let cfg = CongestionConfig {
            initial_rate_bps: 8 * 200_000,
            min_rate_bps: 8 * 20_000,
            max_rate_bps: 8 * 2_000_000,
            ..Default::default()
        };
        let mut cc = UdpCongestionControl::new(cfg, 1200, Timestamp::ZERO);

        // Phase 1: Quiet 60 Hz gameplay (ALR): 64B every 16ms (~4 KB/s << 200 KB/s).
        // Rate MUST NOT collapse or wildly inflate while application-limited!
        for step in 1u64..=60 {
            let now = Timestamp::from_millis(step * 16);
            cc.accumulate_tokens(now, false);
            cc.on_paced_packet_sent(now, 64);
            cc.on_rtt_sample(now, 40_000, 40_000, false);
        }
        assert!(!cc.is_saturated());
        assert_eq!(cc.rate_bytes_per_sec(), 200_000);
        assert_eq!(cc.queue_delay_us(), Some(0));

        // Phase 2: Router queue builds +40ms above baseline 40ms -> smooth 0.75x backoff!
        let t_bloat = Timestamp::from_millis(1_200);
        cc.on_rtt_sample(t_bloat, 80_000, 80_000, true);
        assert_eq!(cc.queue_delay_us(), Some(40_000));
        assert_eq!(cc.rate_bytes_per_sec(), 150_000);
        // Immediate second bloated sample inside 100ms cooldown must NOT double-penalize!
        cc.on_rtt_sample(Timestamp::from_millis(1_220), 85_000, 85_000, true);
        assert_eq!(cc.rate_bytes_per_sec(), 150_000);

        // Phase 3: Queue drains back to 42ms while saturated -> rate gently probes upward!
        for step in 0u64..10 {
            let now = Timestamp::from_millis(1_400 + step * 100);
            cc.on_rtt_sample(now, 42_000, 42_000, true);
        }
        assert!(cc.rate_bytes_per_sec() > 150_000);
    }

    #[test]
    fn yojimbo_acked_bandwidth_window_tracks_and_decays() {
        let mut cc = UdpCongestionControl::new(CongestionConfig::default(), 1200, Timestamp::ZERO);
        assert_eq!(cc.acked_bandwidth_bps(Timestamp::ZERO), None);
        // 10 KiB confirmed in each 125ms bucket for 1 second => 80 KiB/s = 655_360 bps.
        for i in 0u64..8 {
            let t = Timestamp::from_micros(i * ACK_BUCKET_US + 10_000);
            cc.on_reliable_acked(t, 10 * 1024, 10, 1024);
        }
        let bps = cc.acked_bandwidth_bps(Timestamp::from_micros(7 * ACK_BUCKET_US + 50_000));
        assert_eq!(bps, Some(80 * 1024 * 8));
        // 2 seconds later with zero new ACKs, goodput decays cleanly to 0 bps.
        assert_eq!(
            cc.acked_bandwidth_bps(Timestamp::from_millis(3_000)),
            Some(0)
        );
    }

    #[test]
    fn blackhole_mtu_steps_down_only_when_small_packets_prove_liveness() {
        let mut cc = UdpCongestionControl::new(CongestionConfig::default(), 1200, Timestamp::ZERO);
        let sent_at = Timestamp::from_millis(100);
        // Without any small RX proving path liveness after `sent_at`, RTOs indicate total outage,
        // NOT an MTU blackhole — MUST NOT shrink MTU!
        for i in 1u64..=6 {
            let res = cc.on_reliable_retransmit(
                Timestamp::from_millis(100 + i * 200),
                Some(50_000),
                true,
                1080,
                sent_at,
            );
            assert_eq!(res, None);
        }

        // Now a small Ping/ACK arrives at 1500ms proving path is alive for small packets!
        cc.on_packet_received(Timestamp::from_millis(1_500), 1, 64);
        let mut shrunk = None;
        for i in 1u64..=4 {
            shrunk = cc.on_reliable_retransmit(
                Timestamp::from_millis(1_500 + i * 200),
                Some(50_000),
                true,
                1080,
                sent_at,
            );
        }
        assert_eq!(shrunk, Some(BLACKHOLE_STEP_DATAGRAM_BYTES));
        cc.set_max_datagram_bytes(BLACKHOLE_STEP_DATAGRAM_BYTES);

        // Four more large RTOs while coalesced 700B snapshots still arrive -> step down to 576B floor!
        cc.on_packet_received(Timestamp::from_millis(3_000), 2, 700);
        for i in 1u64..=4 {
            shrunk = cc.on_reliable_retransmit(
                Timestamp::from_millis(3_000 + i * 200),
                Some(50_000),
                true,
                900,
                sent_at,
            );
        }
        assert_eq!(shrunk, Some(BLACKHOLE_FLOOR_DATAGRAM_BYTES));
    }

    #[test]
    fn sub_byte_poll_accumulation_bounded_negative_debt_and_min_rtt_expiry() {
        // 1. Sub-byte poll cadence (50us @ 16 KiB/s => 0.8192 bytes/poll) must still refill smoothly!
        let cfg = CongestionConfig {
            initial_rate_bps: 8 * 16 * 1024,
            ..Default::default()
        };
        let mut cc = UdpCongestionControl::new(cfg, 576, Timestamp::ZERO);
        // Drain bucket to -576 B.
        cc.on_paced_packet_sent(Timestamp::ZERO, 1152);
        assert!(!cc.can_send_paced());
        // Poll every 50 us for 40 ms (800 ticks -> ~655 bytes refilled > 576 B deficit).
        for step in 1u64..=800 {
            cc.accumulate_tokens(Timestamp::from_micros(step * 50), true);
        }
        assert!(
            cc.can_send_paced(),
            "sub-byte 50us polls must accumulate fractional tokens without rounding starvation"
        );

        // 2. Fast traffic cannot spend reliable credit. Paced bursts have bounded debt.
        let t_burst = Timestamp::from_millis(100);
        for _ in 0..500 {
            cc.record_wire_bytes(t_burst, 500);
        }
        assert!(cc.can_send_paced());
        for _ in 0..500 {
            cc.on_paced_packet_sent(t_burst, 500);
        }
        let wake = cc
            .next_pacing_wakeup(t_burst)
            .unwrap_or(Timestamp::from_micros(u64::MAX));
        // Max debt = 2 * 576 = 1152 B at 16384 B/s => ~70.3 ms (< 100 ms, never minutes!).
        assert!(
            wake.saturating_sub(t_burst) <= 100_000,
            "negative token floor must prevent multi-second starvation (wait={}us)",
            wake.saturating_sub(t_burst)
        );

        // 3. Stale min_rtt sample must expire strictly after `min_rtt_window_us` (10s).
        cc.on_rtt_sample(Timestamp::from_millis(200), 10_000, 10_000, false);
        assert_eq!(cc.queue_delay_us(), Some(0));
        // At 5_300ms (5.1s later, >= half_window=5s), curr shifts to prev (ts=200ms).
        cc.on_rtt_sample(Timestamp::from_millis(5_300), 40_000, 40_000, false);
        assert_eq!(cc.queue_delay_us(), Some(30_000));
        // At 10_250ms (10.05s after 200ms > 10.0s window), 10ms sample MUST have expired!
        cc.on_rtt_sample(Timestamp::from_millis(10_250), 40_000, 40_000, false);
        assert_eq!(cc.queue_delay_us(), Some(0));

        // 4. Simultaneous burst of 4 large RTOs in the same millisecond must NOT false-trigger MTU shrink.
        let mut cc2 = UdpCongestionControl::new(CongestionConfig::default(), 1200, Timestamp::ZERO);
        let sent_at = Timestamp::from_millis(10);
        cc2.on_packet_received(Timestamp::from_millis(200), 1, 64);
        let mut shrunk = None;
        for _ in 0..8 {
            shrunk = cc2.on_reliable_retransmit(
                Timestamp::from_millis(250),
                Some(50_000),
                true,
                1080,
                sent_at,
            );
        }
        assert_eq!(shrunk, None);
    }
}
