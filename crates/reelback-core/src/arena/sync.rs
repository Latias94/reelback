//! Per-link integer frame-advantage estimator. Input labels never enter the clock.
use super::wire::ClockPacket;
use crate::{BeforeFrame, ClockDilationConfig, InputDelayConfig, PeerId, RttEstimator, Timestamp};
use alloc::collections::VecDeque;
use core::num::NonZeroU64;

/// Mode A transport and host timing policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaRoomConfig {
    /// Maximum redundant input count, including the newest input.
    pub desired_redundancy: u8,
    /// Nominal simulation step duration in microseconds.
    pub tick_duration_us: NonZeroU64,
    /// Frame advantage controller limits.
    pub clock: ClockDilationConfig,
    /// Slow input-delay policy for host-supplied pressure windows. The live
    /// session determines the starting delay and enforces its own hard ceiling.
    pub delay: InputDelayConfig,
    /// Minimum time between outgoing samples per peer.
    pub clock_sync_interval_us: u64,
    /// Ignore samples older than this many microseconds.
    pub stale_sample_timeout_us: u64,
    /// Positive lead beyond which the host may pause.
    pub stall_threshold_ticks: u8,
    /// Absolute frame separation considered divergent.
    pub divergence_threshold_ticks: u8,
    /// Upper bound on a single pause recommendation.
    pub max_wait_ticks: u8,
    /// Automatically run bounded 16-way online prefix & stage bisection on `Lane::UnreliableFast`
    /// when a desync is detected with unlocalized intermediate ticks, emitting
    /// [`crate::ArenaRoomEvent::DesyncLocalized`] upon convergence (default `true`).
    pub enable_online_desync_bisection: bool,
}
impl Default for ArenaRoomConfig {
    fn default() -> Self {
        Self {
            desired_redundancy: 4,
            tick_duration_us: NonZeroU64::new(16_667).unwrap_or(NonZeroU64::MIN),
            clock: Default::default(),
            delay: Default::default(),
            clock_sync_interval_us: 100_000,
            stale_sample_timeout_us: 1_000_000,
            stall_threshold_ticks: 4,
            divergence_threshold_ticks: 10,
            max_wait_ticks: 2,
            enable_online_desync_bisection: true,
        }
    }
}
impl ArenaRoomConfig {
    /// Validate the controller settings and link sampling bounds.
    pub fn validate(&self) -> Result<(), crate::SessionConfigError> {
        self.clock.validate()?;
        self.delay.validate()?;
        if self.clock_sync_interval_us == 0
            || self.stale_sample_timeout_us < self.clock_sync_interval_us
            || self.divergence_threshold_ticks < self.stall_threshold_ticks
        {
            return Err(crate::SessionConfigError::InvalidPresetConstraint);
        }
        Ok(())
    }
}
impl From<u8> for ArenaRoomConfig {
    fn from(desired_redundancy: u8) -> Self {
        Self {
            desired_redundancy,
            ..Self::default()
        }
    }
}
/// Host advice only. Never changes simulation time or skips deterministic steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaPacing {
    /// Simulation speed multiplier in thousandths.
    pub speed_permille: u16,
    /// Maximum local advantage across active peers, positive when ahead.
    pub lead_milli_ticks: i32,
    /// Peer determining the maximum lead.
    pub limiting_peer: Option<PeerId>,
    /// Bounded suggested pause in nominal steps.
    pub wait_ticks: u8,
    /// Age of the limiting peer's newest sample.
    pub sample_age_us: u64,
    /// At least one peer is beyond the divergence threshold.
    pub diverged: bool,
}
impl Default for ArenaPacing {
    fn default() -> Self {
        Self {
            speed_permille: 1000,
            lead_milli_ticks: 0,
            limiting_peer: None,
            wait_ticks: 0,
            sample_age_us: 0,
            diverged: false,
        }
    }
}
const WINDOW: usize = 30;
const MAX_IN_FLIGHT: usize = 64;
/// Bounded sliding sum of paired local and remote observations for one connection.
#[derive(Default)]
pub struct PeerTimeSync {
    rtt: RttEstimator,
    seq: u32,
    min_valid_echo_seq: u32,
    sent: VecDeque<(u32, Timestamp)>,
    received: Option<(u32, Timestamp, Timestamp)>,
    last_adv: i32,
    samples: VecDeque<(Timestamp, i64)>,
    sum: i64,
    pub(super) obs_seq: u64,
    pub(super) fed_seq: u64,
    paired_at: Option<Timestamp>,
    last_send: Timestamp,
}
impl PeerTimeSync {
    pub(super) fn new(now: Timestamp) -> Self {
        Self {
            last_send: now,
            ..Self::default()
        }
    }
    /// Smoothed round trip after subtracting time spent waiting for a peer's next send.
    pub fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }
    /// Clear simulation-dependent estimates while retaining the connection's echo history.
    pub fn reset_timeline_samples(&mut self) {
        self.min_valid_echo_seq = self.seq;
        self.samples.clear();
        self.sum = 0;
        self.last_adv = 0;
        self.paired_at = None;
        self.fed_seq = self.obs_seq;
    }
    /// Generation of the most recent paired frame observation.
    pub const fn observation_sequence(&self) -> u64 {
        self.obs_seq
    }
    fn pop(&mut self) {
        if let Some((_, delta)) = self.samples.pop_front() {
            self.sum -= delta;
        }
    }
    pub(super) fn expire(&mut self, now: Timestamp, timeout: u64) {
        while self
            .samples
            .front()
            .is_some_and(|(at, _)| now.saturating_sub(*at) > timeout)
        {
            self.pop();
        }
        if self
            .paired_at
            .is_some_and(|at| now.saturating_sub(at) > timeout)
        {
            self.reset_timeline_samples();
        }
    }
    pub(super) fn estimate(&self, now: Timestamp) -> Option<(i32, u64)> {
        let (at, _) = self.samples.back()?;
        Some((
            (self.sum / (2 * self.samples.len() as i64)) as i32,
            now.saturating_sub(*at),
        ))
    }
    pub(super) fn packet(
        &mut self,
        now: Timestamp,
        config: &ArenaRoomConfig,
        current_frame: BeforeFrame,
    ) -> Option<ClockPacket> {
        if now.saturating_sub(self.last_send) < config.clock_sync_interval_us.max(1) {
            return None;
        }
        self.last_send = now;
        self.seq = self.seq.wrapping_add(1).max(1);
        let (echo_seq, echo_ts_us) = self
            .received
            .filter(|(_, _, at)| now.saturating_sub(*at) <= config.stale_sample_timeout_us)
            .map_or((0, 0), |(seq, sent, at)| {
                (
                    seq,
                    sent.saturating_add_micros(now.saturating_sub(at))
                        .as_micros(),
                )
            });
        Some(ClockPacket {
            current_frame,
            seq: self.seq,
            sent_at_us: now.as_micros(),
            echo_seq,
            echo_ts_us,
            observed_remote_adv_milli: if echo_seq == 0 { 0 } else { self.last_adv },
        })
    }
    pub(super) fn sent(&mut self) {
        if self.sent.len() >= MAX_IN_FLIGHT {
            self.sent.pop_front();
        }
        self.sent.push_back((self.seq, self.last_send));
    }
    pub(super) fn observe(
        &mut self,
        packet: ClockPacket,
        local: BeforeFrame,
        now: Timestamp,
        config: &ArenaRoomConfig,
    ) {
        if packet.seq == 0
            || self
                .received
                .is_some_and(|(prev, _, _)| packet.seq.wrapping_sub(prev) as i32 <= 0)
        {
            return;
        }
        let now = self.received.map_or(now, |(_, _, at)| at.max(now));
        self.expire(now, config.stale_sample_timeout_us);
        self.received = Some((packet.seq, Timestamp(packet.sent_at_us), now));
        // Old echoes still measure link RTT, but their frame comparison predates the restore.
        let fresh_echo = packet.echo_seq != 0
            && packet.echo_seq.wrapping_sub(self.min_valid_echo_seq) as i32 > 0;
        if let Some(index) = self.sent.iter().position(|&(seq, sent)| {
            seq == packet.echo_seq
                && sent.as_micros() <= packet.echo_ts_us
                && packet.echo_ts_us <= now.as_micros()
                && now.saturating_sub(sent) <= config.stale_sample_timeout_us
        }) {
            self.sent.drain(..=index);
            self.rtt.observe(now.as_micros() - packet.echo_ts_us);
            if fresh_echo {
                self.paired_at = Some(now);
            }
        }
        let transit = i128::from(self.rtt.srtt_us().unwrap_or_default() / 2) * 1000
            / i128::from(config.tick_duration_us.get());
        let delta =
            (i128::from(local.get()) - i128::from(packet.current_frame.get())) * 1000 - transit;
        self.last_adv = delta.clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32;
        // A one-way announcement cannot establish relative advantage.
        if self.paired_at.is_none() || !fresh_echo {
            return;
        }
        if self.samples.len() >= WINDOW {
            self.pop();
        }
        let difference = i64::from(self.last_adv) - i64::from(packet.observed_remote_adv_milli);
        self.samples.push_back((now, difference));
        self.sum += difference;
        self.obs_seq = self.obs_seq.saturating_add(1);
    }
}
