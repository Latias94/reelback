//! Data-only telemetry. RTP loss and TWCC are optional in str0m.
use super::{Lane, Timestamp, WebRtcSession};
use reelback_core::{LaneTelemetry, RttEstimator};
use std::{collections::VecDeque, net::SocketAddr};

// str0m exposes per-stream byte counts, including in-flight data, but no message count.
// Retire message boundaries as SCTP releases bytes, including partial fragments.
#[derive(Default)]
pub(super) struct Queue {
    pub(super) bytes: usize,
    lengths: VecDeque<usize>,
}
impl Queue {
    pub(super) fn observe(&mut self, bytes: usize) {
        if bytes > self.bytes {
            self.lengths.push_back(bytes - self.bytes);
        }
        let mut released = self.bytes.saturating_sub(bytes);
        while released > 0
            && let Some(first) = self.lengths.front_mut()
        {
            if *first > released {
                *first -= released;
                break;
            }
            released -= *first;
            self.lengths.pop_front();
        }
        self.bytes = bytes;
    }
    pub(super) fn telemetry(&self) -> LaneTelemetry {
        LaneTelemetry {
            queued_messages: self.lengths.len(),
            queued_bytes: self.bytes,
            ..Default::default()
        }
    }
}

#[derive(Default)]
pub(super) struct Metrics {
    pub(super) rtt: RttEstimator,
    min_rtt: Option<u64>,
    pub(super) last_ice: Option<(SocketAddr, SocketAddr, u64)>,
    pub(super) native_bps: Option<u64>,
    pub(super) native_loss: Option<u32>,
    pub(super) acked_bps: Option<u64>,
    pub(super) next_probe: Option<Timestamp>,
    pending: Option<Timestamp>,
    feedback: Option<(Timestamp, u64)>,
    recent_losses: u64,
    samples: u32,
}
impl Metrics {
    pub(super) fn observe_rtt(&mut self, us: u64) {
        self.rtt.observe(us);
        self.min_rtt = Some(self.min_rtt.map_or(us, |min| min.min(us)));
    }
    pub(super) fn delay(&self) -> Option<u64> {
        Some(self.rtt.srtt_us()?.saturating_sub(self.min_rtt?))
    }
    fn outcome(&mut self, lost: bool) {
        self.recent_losses = (self.recent_losses << 1) | u64::from(lost);
        self.samples = (self.samples + 1).min(64);
    }
    pub(super) fn loss(&self) -> Option<u32> {
        self.native_loss
            .or_else(|| (self.recent_losses.count_ones() * 1_000_000).checked_div(self.samples))
    }
    fn acknowledge(&mut self, stamp: u64, bytes: u64, now: Timestamp, tx: u64) {
        let Some(sent) = self.pending else { return };
        if stamp != sent.as_micros() || bytes > tx || sent > now {
            return;
        }
        self.pending = None;
        self.observe_rtt(now.saturating_sub(sent));
        self.outcome(false);
        if let Some((base, previous)) = self.feedback {
            let elapsed = now.saturating_sub(base);
            if elapsed == 0 || bytes < previous {
                return;
            }
            let bps = u128::from(bytes - previous) * 8_000_000 / u128::from(elapsed);
            self.acked_bps = Some(u64::try_from(bps).unwrap_or(u64::MAX));
        }
        self.feedback = Some((now, bytes));
    }
}

impl WebRtcSession {
    // Nonempty application messages are binary. The text PPID on rb-fast carries
    // P<timestamp> and A<timestamp>:<cumulative received payload bytes> in hex.
    // One probe may be outstanding. Missed probes are never retransmitted.
    fn write_control(&mut self, text: &str) -> bool {
        if text.len() > self.remote_sdp_max_message_size {
            return false;
        }
        let Some(id) = self.channel_id(Lane::UnreliableFast) else {
            return false;
        };
        let Some(mut channel) = self.rtc.channel(id) else {
            return false;
        };
        let before = channel.buffered_amount();
        if !matches!(channel.write(false, text.as_bytes()), Ok(true)) {
            return false;
        }
        if let Some(q) = self.queues.get_mut(Lane::UnreliableFast.index()) {
            q.observe(before);
            q.observe(channel.buffered_amount());
        }
        self.needs_drain = true;
        true
    }
    pub(super) fn probe(&mut self, now: Timestamp, interval_ms: u64, room: bool) -> bool {
        if interval_ms == 0 || !matches!(self.lifecycle, super::PeerLifecycle::Connected) {
            return false;
        }
        let interval = interval_ms.max(20).saturating_mul(1000);
        self.metrics.feedback.get_or_insert((now, 0));
        let next = self
            .metrics
            .next_probe
            .get_or_insert_with(|| now.saturating_add_micros(interval));
        if now < *next {
            return false;
        }
        *next = now.saturating_add_micros(interval);
        if let Some(sent) = self.metrics.pending {
            let timeout = self
                .metrics
                .rtt
                .srtt_us()
                .unwrap_or(250_000)
                .saturating_mul(4)
                .max(250_000);
            if now.saturating_sub(sent) < timeout {
                return false;
            }
            self.metrics.pending = None;
            self.metrics.outcome(true);
        }
        if !room || !self.write_control(&format!("P{:x}", now.as_micros())) {
            return false;
        }
        self.metrics.pending = Some(now);
        true
    }
    pub(super) fn control(&mut self, raw: &[u8], now: Timestamp) -> bool {
        if raw.len() > 34 {
            return false;
        }
        let Ok(value) = std::str::from_utf8(raw) else {
            return false;
        };
        if let Some(stamp) = value
            .strip_prefix('P')
            .and_then(|v| u64::from_str_radix(v, 16).ok())
        {
            if matches!(self.lifecycle, super::PeerLifecycle::Connected) {
                self.write_control(&format!("A{stamp:x}:{:x}", self.rx_bytes));
            }
            return true;
        }
        if let Some((stamp, bytes)) = value.strip_prefix('A').and_then(|v| v.split_once(':'))
            && let (Ok(stamp), Ok(bytes)) = (
                u64::from_str_radix(stamp, 16),
                u64::from_str_radix(bytes, 16),
            )
        {
            self.metrics.acknowledge(stamp, bytes, now, self.tx_bytes);
            return true;
        }
        false
    }
}
