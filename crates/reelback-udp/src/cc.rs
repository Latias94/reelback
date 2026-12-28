//! Pure `#![no_std]`, zero-allocation UDP congestion control, token-bucket pacing, acked-goodput
//! estimation, and RFC 8899 blackhole path-MTU detection.
//!
//! Synthesizes proven production game-networking mechanisms:
//! - **Valve GameNetworkingSockets (SNP) Token-Bucket Pacer**: paces reliable bursts smoothly at
//!   `current_rate_bytes_per_sec`, caps idle/late-wakeup token accumulation to `burst_overage_packets`
//!   (default `1` MTU), and computes exact microsecond `next_pacing_wakeup` timestamps.
//! - **`str0m` / WebRTC GoogCC Delay + Loss + ALR Rate Control**: tracks a sliding 2-bucket
//!   baseline `min_rtt_us` to detect router queue buildup (`queue_delay_us = srtt - min_rtt`),
//!   applies gentle `0.75x` rate backoff at most once per RTT on queue bloat or packet loss, and
//!   uses Application-Limited Region (ALR) gating so quiet 60 Hz gameplay neither collapses nor
//!   inflates bandwidth estimates.
//! - **Glenn Fiedler `yojimbo` Acked-Bandwidth Feedback**: maintains a fixed 8-bucket (1.0 s)
//!   sliding window of receiver-confirmed payload bytes (`acked_bandwidth_bps`) surfaced directly
//!   on [`reelback_core::TransportTelemetry`] so upper layers (`ServerRoom`) can adapt tick budgets.
//! - **RFC 8899 Blackhole MTU Detector**: detects persistent RTOs on large chunks while small
//!   packets (`<= blackhole_floor_datagram_bytes`) keep arriving, stepping down the wire MTU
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

/// Configuration governing `UdpCongestionControl` (GNS pacing + delay/loss/ALR CC + blackhole MTU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionConfig {
    /// Master switch for pacing and dynamic congestion windowing (default `true`).
    pub enabled: bool,
    /// Initial paced send rate in bytes/second (default `512 KiB/s` = `4 Mbps`).
    pub initial_rate_bytes_per_sec: u64,
    /// Minimum paced send rate floor in bytes/second (default `16 KiB/s` = `128 Kbps`).
    pub min_rate_bytes_per_sec: u64,
    /// Maximum paced send rate ceiling in bytes/second (default `8 MiB/s` = `64 Mbps`).
    pub max_rate_bytes_per_sec: u64,
    /// Maximum tolerated queuing delay above baseline `min_rtt_us` before gentle backoff
    /// (default `25_000` us = `25 ms`, preventing home-router bufferbloat).
    pub target_queue_delay_us: u64,
    /// Sliding window duration for baseline `min_rtt_us` tracking (default `10 s`).
    pub min_rtt_window_us: u64,
    /// Minimum spacing between consecutive congestion rate reductions (default `100 ms`).
    pub min_backoff_interval_us: u64,
    /// Idle token-bucket burst allowance in multiples of current `max_datagram_bytes`
    /// (Valve GNS default: `1` packet overage).
    pub burst_overage_packets: usize,
    /// Consecutive RTO timeouts on large chunks (while small packets keep arriving) before
    /// stepping down path MTU (`0` disables blackhole detection; default `4`).
    pub blackhole_loss_threshold: u8,
    /// Floor wire datagram size in bytes for blackhole MTU fallback (default `576` B).
    pub blackhole_floor_datagram_bytes: usize,
}

impl Default for CongestionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_rate_bytes_per_sec: 512 * 1024,
            min_rate_bytes_per_sec: 16 * 1024,
            max_rate_bytes_per_sec: 8 * 1024 * 1024,
            target_queue_delay_us: 25_000,
            min_rtt_window_us: 10_000_000,
            min_backoff_interval_us: 100_000,
            burst_overage_packets: 1,
            blackhole_loss_threshold: 4,
            blackhole_floor_datagram_bytes: BLACKHOLE_FLOOR_DATAGRAM_BYTES,
        }
    }
}

impl CongestionConfig {
    /// Returns sanitized `(min_rate, max_rate, init_rate)` guaranteed `>= 1024 B/s`.
    #[inline]
    #[must_use]
    pub fn clamped_rates(&self) -> (u64, u64, u64) {
        let min_r = self.min_rate_bytes_per_sec.max(1024);
        let max_r = self.max_rate_bytes_per_sec.max(min_r);
        let init_r = self.initial_rate_bytes_per_sec.clamp(min_r, max_r);
        (min_r, max_r, init_r)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AckBucket {
    slot_id: u64,
    bytes: u64,
}

/// Pure `#![no_std]` zero-allocation congestion controller, pacer, goodput tracker, and blackhole
/// MTU detector for a single UDP session.
#[derive(Debug, Clone)]
pub(crate) struct UdpCongestionControl {
    config: CongestionConfig,
    /// Current target send rate in bytes/second.
    rate_bytes_per_sec: u64,
    /// Current max encrypted wire datagram size in bytes.
    max_datagram_bytes: usize,
    /// GNS-style signed token bucket (bytes). Negative means waiting until tokens refill to `>= 0`.
    token_bucket_bytes: i64,
    /// Sub-byte token numerator remainder modulo `1_000_000` (prevents rounding starvation on fast polls).
    token_rem_num: u64,
    /// Last timestamp when tokens were accumulated.
    last_refill_at: Timestamp,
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
    /// Fixed 8-bucket sliding window of confirmed acked bytes (`1.0 s` total).
    ack_buckets: [AckBucket; ACK_WINDOW_BUCKETS],
    any_ack_observed: bool,
    /// Blackhole MTU detector state (tracks any valid authenticated inbound peer traffic).
    last_peer_rx_at: Timestamp,
    consecutive_large_rtos: u8,
    blackhole_failing_wire_bytes: Option<usize>,
    last_blackhole_rto_at: Option<Timestamp>,
}

impl UdpCongestionControl {
    /// Initializes congestion control and pacing for a newly established session.
    pub(crate) fn new(config: CongestionConfig, max_datagram_bytes: usize, now: Timestamp) -> Self {
        let (_, _, init_rate) = config.clamped_rates();
        let mtu = max_datagram_bytes.max(128);
        let initial_burst = Self::burst_cap_bytes(config.burst_overage_packets, mtu);
        Self {
            config,
            rate_bytes_per_sec: init_rate,
            max_datagram_bytes: mtu,
            token_bucket_bytes: initial_burst,
            token_rem_num: 0,
            last_refill_at: now,
            min_rtt_curr: None,
            min_rtt_prev: None,
            min_rtt_epoch_start: now,
            last_queue_delay_us: None,
            last_backoff_at: None,
            last_increase_at: now,
            alr_window_start: now,
            alr_window_sent_bytes: 0,
            saturated: false,
            ack_buckets: [AckBucket::default(); ACK_WINDOW_BUCKETS],
            any_ack_observed: false,
            last_peer_rx_at: now,
            consecutive_large_rtos: 0,
            blackhole_failing_wire_bytes: None,
            last_blackhole_rto_at: None,
        }
    }

    #[inline]
    fn burst_cap_bytes(burst_packets: usize, mtu: usize) -> i64 {
        let cap_usize = burst_packets.max(1).saturating_mul(mtu.max(128));
        i64::try_from(cap_usize).unwrap_or(i64::MAX / 2)
    }

    /// Returns `true` if the next qualifying large-packet RTO strike would cross
    /// `blackhole_loss_threshold` and trigger a path-MTU shrink.
    #[inline]
    #[must_use]
    pub(crate) fn next_rto_would_shrink_mtu(&self) -> bool {
        let threshold = self.config.blackhole_loss_threshold;
        let floor = self.config.blackhole_floor_datagram_bytes.max(128);
        threshold > 0
            && self.max_datagram_bytes > floor
            && self.consecutive_large_rtos.saturating_add(1) >= threshold
    }

    fn reset_blackhole_strikes(&mut self) {
        self.consecutive_large_rtos = 0;
        self.blackhole_failing_wire_bytes = None;
        self.last_blackhole_rto_at = None;
    }

    /// Updates tracked wire MTU when limits narrow (handshake or blackhole fallback).
    pub(crate) fn set_max_datagram_bytes(&mut self, max_datagram_bytes: usize) {
        self.max_datagram_bytes = max_datagram_bytes.max(128);
        self.reset_blackhole_strikes();
        let cap = Self::burst_cap_bytes(self.config.burst_overage_packets, self.max_datagram_bytes);
        if self.token_bucket_bytes > cap {
            self.token_bucket_bytes = cap;
            self.token_rem_num = 0;
        }
    }

    /// Refills the token bucket according to elapsed time since `last_refill_at`.
    ///
    /// When `has_paced_work == false`, clamps the accumulated reserve to `burst_overage_packets`
    /// (Valve GNS invariant: idle/late wakeups never unleash multi-packet bursts).
    pub(crate) fn accumulate_tokens(&mut self, now: Timestamp, has_paced_work: bool) {
        let cap = Self::burst_cap_bytes(self.config.burst_overage_packets, self.max_datagram_bytes);
        if !self.config.enabled {
            self.token_bucket_bytes = cap;
            self.token_rem_num = 0;
            self.last_refill_at = now;
            return;
        }
        let elapsed_us = now.saturating_sub(self.last_refill_at);
        if elapsed_us > 0 {
            let total_num = u128::from(self.token_rem_num)
                .saturating_add(u128::from(self.rate_bytes_per_sec) * u128::from(elapsed_us));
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
        if self.token_bucket_bytes > hard_cap {
            self.token_bucket_bytes = hard_cap;
            self.token_rem_num = 0;
        }
        self.refresh_alr_window(now);
    }

    /// Returns whether paced reliable lanes (Lanes 1 & 2) have token budget to send a packet now.
    ///
    /// Lane 0 (`UnreliableFast`) and control frames bypass this check so high-frequency state and
    /// ACKs never stall behind bulk transfers.
    #[inline]
    #[must_use]
    pub(crate) fn can_send_paced(&self) -> bool {
        !self.config.enabled || self.token_bucket_bytes >= 0
    }

    /// Exact microsecond timestamp when the token bucket will next reach `>= 0` (`None` if ready).
    #[must_use]
    pub(crate) fn next_pacing_wakeup(&self, now: Timestamp) -> Option<Timestamp> {
        if !self.config.enabled || self.token_bucket_bytes >= 0 {
            return None;
        }
        let deficit = self.token_bucket_bytes.unsigned_abs();
        let rate = self.rate_bytes_per_sec.max(1024);
        let deficit_num = u128::from(deficit)
            .saturating_mul(1_000_000)
            .saturating_sub(u128::from(self.token_rem_num));
        let wait_u128 = deficit_num.div_ceil(u128::from(rate));
        let wait_us = u64::try_from(wait_u128).unwrap_or(u64::MAX).max(1);
        Some(now.saturating_add_micros(wait_us))
    }

    /// Only paced packets spend reliable credit. ALR still measures the entire link.
    pub(crate) fn on_paced_packet_sent(&mut self, now: Timestamp, wire_bytes: usize) {
        self.account_paced_bytes(wire_bytes);
        self.record_wire_bytes(now, wire_bytes);
    }

    fn account_paced_bytes(&mut self, wire_bytes: usize) {
        let bytes_i64 = i64::try_from(wire_bytes).unwrap_or(i64::MAX / 4);
        if self.config.enabled {
            let cap =
                Self::burst_cap_bytes(self.config.burst_overage_packets, self.max_datagram_bytes);
            let min_floor = -cap.saturating_mul(2);
            self.token_bucket_bytes = self
                .token_bucket_bytes
                .saturating_sub(bytes_i64)
                .max(min_floor);
        }
    }

    pub(crate) fn record_wire_bytes(&mut self, now: Timestamp, wire_bytes: usize) {
        self.alr_window_sent_bytes = self.alr_window_sent_bytes.saturating_add(wire_bytes as u64);
        self.refresh_alr_window(now);
    }

    /// Records any valid authenticated inbound datagram for blackhole path-liveness tracking.
    ///
    /// Any authenticated packet from the peer (whether a small Ping/ACK or a coalesced server
    /// snapshot) proves the reverse path is alive so persistent large-TX RTOs identify an MTU
    /// blackhole rather than a dead link.
    pub(crate) fn on_packet_received(&mut self, now: Timestamp, _wire_bytes: usize) {
        self.last_peer_rx_at = now;
    }

    /// Records confirmed acked reliable bytes for `yojimbo`-style goodput estimation and blackhole reset.
    pub(crate) fn on_reliable_acked(
        &mut self,
        now: Timestamp,
        acked_bytes: usize,
        max_acked_wire_bytes: usize,
    ) {
        if acked_bytes == 0 {
            return;
        }
        // Smaller successful packets prove liveness, not reachability at the failing size.
        if self
            .blackhole_failing_wire_bytes
            .is_some_and(|size| max_acked_wire_bytes >= size)
        {
            self.reset_blackhole_strikes();
        }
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

    /// Feeds a fresh RTT measurement (`sample_rtt_us`, `srtt_us`) into the delay-based controller.
    pub(crate) fn on_rtt_sample(
        &mut self,
        now: Timestamp,
        sample_rtt_us: u64,
        srtt_us: u64,
        has_reliable_backlog: bool,
    ) {
        let window_us = self.config.min_rtt_window_us.max(2_000_000);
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

        if !self.config.enabled {
            return;
        }

        let (min_rate, max_rate, _) = self.config.clamped_rates();
        if self.config.target_queue_delay_us > 0 && queue_delay > self.config.target_queue_delay_us
        {
            self.apply_backoff(now, srtt_us);
        } else if (self.saturated || has_reliable_backlog) && self.rate_bytes_per_sec < max_rate {
            // ALR-gated additive + gentle multiplicative probe (at most once per RTT / 50ms).
            let probe_interval = srtt_us.clamp(50_000, 500_000);
            if now.saturating_sub(self.last_increase_at) >= probe_interval {
                let step = (self.rate_bytes_per_sec / 20).max(self.max_datagram_bytes as u64);
                self.rate_bytes_per_sec = self
                    .rate_bytes_per_sec
                    .saturating_add(step)
                    .clamp(min_rate, max_rate);
                self.last_increase_at = now;
            }
        }
    }

    /// Records a reliable retransmission event (`is_rto == true` for timeout, `false` for fast-resend).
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
            self.apply_backoff(now, srtt_us.unwrap_or(self.config.min_backoff_interval_us));
        }

        let threshold = self.config.blackhole_loss_threshold;
        let floor = self.config.blackhole_floor_datagram_bytes.max(128);
        if !is_rto || threshold == 0 || self.max_datagram_bytes <= floor {
            return None;
        }
        // Only count RTOs on packets whose actual transmitted wire size exceeded the safe floor
        // (catching BOTH large single chunks AND coalesced multi-chunk packets!) when peer traffic
        // proved reverse-path liveness, rate-limited to at most 1 strike per RTT/cooldown.
        let rto_spacing = srtt_us
            .unwrap_or(self.config.min_backoff_interval_us)
            .clamp(20_000, 200_000);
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
            if self.consecutive_large_rtos >= threshold {
                self.reset_blackhole_strikes();
                let next_mtu = if self.max_datagram_bytes > BLACKHOLE_STEP_DATAGRAM_BYTES
                    && BLACKHOLE_STEP_DATAGRAM_BYTES > floor
                {
                    BLACKHOLE_STEP_DATAGRAM_BYTES
                } else {
                    floor
                };
                if next_mtu < self.max_datagram_bytes {
                    return Some(next_mtu);
                }
            }
        }
        None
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
        let bdp = (u128::from(self.rate_bytes_per_sec) * u128::from(rtt) * 3) / 2_000_000;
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
            .then_some(self.rate_bytes_per_sec.saturating_mul(8))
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

    /// Estimated bottleneck queueing delay above baseline `min_rtt` in microseconds.
    #[inline]
    #[must_use]
    pub(crate) const fn queue_delay_us(&self) -> Option<u64> {
        self.last_queue_delay_us
    }

    /// Current target send rate in bytes/second (for diagnostics and testing).
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) const fn rate_bytes_per_sec(&self) -> u64 {
        self.rate_bytes_per_sec
    }

    /// Whether the link is currently estimated as saturated (not application-limited).
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) const fn is_saturated(&self) -> bool {
        self.saturated
    }

    fn apply_backoff(&mut self, now: Timestamp, srtt_us: u64) {
        let cooldown = srtt_us.max(self.config.min_backoff_interval_us);
        if let Some(last) = self.last_backoff_at
            && now.saturating_sub(last) < cooldown
        {
            return;
        }
        let (min_rate, max_rate, _) = self.config.clamped_rates();
        // Gentle 0.75x backoff (avoids TCP 0.5x sawtooth cliff on real-time game links).
        self.rate_bytes_per_sec =
            (self.rate_bytes_per_sec.saturating_mul(3) / 4).clamp(min_rate, max_rate);
        self.last_backoff_at = Some(now);
        self.last_increase_at = now;
    }

    fn refresh_alr_window(&mut self, now: Timestamp) {
        const ALR_WINDOW_US: u64 = 250_000;
        let elapsed = now.saturating_sub(self.alr_window_start);
        if elapsed >= ALR_WINDOW_US {
            let capacity_bytes =
                (u128::from(self.rate_bytes_per_sec) * u128::from(elapsed)) / 1_000_000;
            // Saturated if we used >= 50% of paced capacity during the 250ms window.
            self.saturated = u128::from(self.alr_window_sent_bytes).saturating_mul(2)
                >= capacity_bytes.max(self.max_datagram_bytes as u128);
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
        cc.on_reliable_acked(Timestamp::from_millis(201), 500, 999);
        assert_eq!(cc.consecutive_large_rtos, 2);
        cc.on_reliable_acked(Timestamp::from_millis(202), 500, 1000);
        assert_eq!(cc.consecutive_large_rtos, 0);
        assert_eq!(cc.blackhole_failing_wire_bytes, None);
    }

    #[test]
    fn gns_token_bucket_caps_idle_burst_and_computes_exact_wakeup() {
        let cfg = CongestionConfig {
            initial_rate_bytes_per_sec: 100_000, // 100 KB/s => 10ms per 1000B packet
            burst_overage_packets: 1,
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
        let wake = cc
            .next_pacing_wakeup(Timestamp::from_millis(5_000))
            .expect("negative bucket must yield exact pacing wakeup");
        assert_eq!(wake, Timestamp::from_millis(5_010));
        // Advancing 10ms refills bucket to 0 -> ready again!
        cc.accumulate_tokens(wake, true);
        assert!(cc.can_send_paced());
        assert!(cc.next_pacing_wakeup(wake).is_none());
    }

    #[test]
    fn str0m_alr_stability_and_delay_backoff_with_recovery() {
        let cfg = CongestionConfig {
            initial_rate_bytes_per_sec: 200_000,
            min_rate_bytes_per_sec: 20_000,
            max_rate_bytes_per_sec: 2_000_000,
            target_queue_delay_us: 25_000,
            min_backoff_interval_us: 100_000,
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
            cc.on_reliable_acked(t, 10 * 1024, 1024);
        }
        let bps = cc
            .acked_bandwidth_bps(Timestamp::from_micros(7 * ACK_BUCKET_US + 50_000))
            .unwrap();
        assert_eq!(bps, 80 * 1024 * 8);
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
        cc.on_packet_received(Timestamp::from_millis(1_500), 64);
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
        cc.on_packet_received(Timestamp::from_millis(3_000), 700);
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
            initial_rate_bytes_per_sec: 16 * 1024,
            burst_overage_packets: 1,
            min_rtt_window_us: 2_000_000,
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
        let wake = cc.next_pacing_wakeup(t_burst).unwrap();
        // Max debt = 2 * 576 = 1152 B at 16384 B/s => ~70.3 ms (< 100 ms, never minutes!).
        assert!(
            wake.saturating_sub(t_burst) <= 100_000,
            "negative token floor must prevent multi-second starvation (wait={}us)",
            wake.saturating_sub(t_burst)
        );

        // 3. Stale min_rtt sample must expire strictly after `min_rtt_window_us` (2s).
        cc.on_rtt_sample(Timestamp::from_millis(200), 10_000, 10_000, false);
        assert_eq!(cc.queue_delay_us(), Some(0));
        // At 1_300ms (1.1s later, >= half_window=1s), curr shifts to prev (ts=200ms).
        cc.on_rtt_sample(Timestamp::from_millis(1_300), 40_000, 40_000, false);
        assert_eq!(cc.queue_delay_us(), Some(30_000));
        // At 2_250ms (2.05s after 200ms > 2.0s window), 10ms sample MUST have expired!
        cc.on_rtt_sample(Timestamp::from_millis(2_250), 40_000, 40_000, false);
        assert_eq!(cc.queue_delay_us(), Some(0));

        // 4. Simultaneous burst of 4 large RTOs in the same millisecond must NOT false-trigger MTU shrink.
        let mut cc2 = UdpCongestionControl::new(CongestionConfig::default(), 1200, Timestamp::ZERO);
        let sent_at = Timestamp::from_millis(10);
        cc2.on_packet_received(Timestamp::from_millis(200), 64);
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
