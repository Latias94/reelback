//! Server-side per-peer Mode B input jitter buffer, redundant-bundle deduplication,
//! Lane 0 `InputAck` builder, and real arrival-lead clock-error feedback.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::timeline::CompletedTick;

/// Configuration governing [`PeerInputBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInputBufferConfig {
    /// Server-side peer packing controls. Ignored by standalone input buffers.
    pub packing: super::ServerPackingConfig,
    /// Target arrival lead (in simulation ticks ahead of `server_sim_tick`) absorbing network
    /// jitter without forcing late drops (default `2`).
    pub target_buffer_ticks: u16,
    /// Hard OOM bound on retained future input entries per peer (default `32`).
    pub max_buffered_ticks: usize,
    /// Maximum ticks ahead of `server_sim_tick` accepted from an untrusted client (default `32`).
    pub max_future_ticks: u64,
    /// Maximum single input payload length in bytes (default `1024`).
    pub max_input_bytes: usize,
}

impl PeerInputBufferConfig {
    /// Const-friendly default configuration matching [`Default::default`].
    #[must_use]
    pub const fn default_config() -> Self {
        Self {
            packing: super::ServerPackingConfig::DEFAULT,
            target_buffer_ticks: 2,
            max_buffered_ticks: 32,
            max_future_ticks: 32,
            max_input_bytes: 1024,
        }
    }
}

impl Default for PeerInputBufferConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Outcome of ingesting one client input entry into [`PeerInputBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputIngestOutcome {
    /// Newly stored input (first arrival for `tick`); caller should emit `ClientInputReceived`.
    Accepted,
    /// Identical or redundant copy of an already-received `tick`; suppressed cleanly.
    Duplicate,
    /// Input arrived at or behind the already-consumed simulation frontier (`<= last_consumed_tick`).
    Late,
    /// Input exceeded `max_future_ticks`, `max_buffered_ticks`, or `max_input_bytes`.
    Rejected,
}

/// Server-side per-peer Mode B input jitter buffer and arrival-lead estimator.
///
/// Deduplicates overlapping sliding-window redundant input bundles, bounds memory strictly per
/// peer, builds selective `InputAck` bitmaps for trimming the client's redundancy ring, and
/// computes smoothed signed `clock_error_milli` (`> 0` = client behind target → speed up,
/// `< 0` = client too far ahead → slow down) aligned directly with
/// [`crate::ClockDilationController::update`].
#[derive(Debug, Clone)]
pub struct PeerInputBuffer {
    config: PeerInputBufferConfig,
    entries: BTreeMap<CompletedTick, Vec<u8>>,
    last_consumed_tick: Option<CompletedTick>,
    /// Genuine contiguous received frontier (never jumped past missing gaps on consumption).
    received_contiguous: Option<CompletedTick>,
    pruned_through: Option<CompletedTick>,
    pruned_seen_mask: u64,
    /// 64-bit mask of actually-received ticks at or behind `last_consumed_tick`
    /// (bit `k` corresponds to `last_consumed_tick - k` for `0 <= k < 64`).
    consumed_seen_mask: u64,
    highest_received_tick: Option<CompletedTick>,
    smoothed_clock_error_milli: i16,
    has_clock_sample: bool,
    total_accepted: u64,
    total_duplicates: u64,
    total_late_dropped: u64,
}

impl PeerInputBuffer {
    /// Creates an empty per-peer input buffer governed by `config`.
    #[must_use]
    pub const fn new(config: PeerInputBufferConfig) -> Self {
        Self {
            config,
            entries: BTreeMap::new(),
            last_consumed_tick: None,
            received_contiguous: None,
            pruned_through: None,
            pruned_seen_mask: 0,
            consumed_seen_mask: 0,
            highest_received_tick: None,
            smoothed_clock_error_milli: 0,
            has_clock_sample: false,
            total_accepted: 0,
            total_duplicates: 0,
            total_late_dropped: 0,
        }
    }

    /// Active buffer configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> PeerInputBufferConfig {
        self.config
    }

    /// Number of unconsumed future input frames currently buffered.
    #[inline]
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.entries.len()
    }

    /// Highest contiguous ACK frontier known to the server (`max(received_contiguous, consumed, pruned)`),
    /// telling the client which ticks no longer need to be retransmitted.
    #[inline]
    #[must_use]
    pub const fn contiguous_through(&self) -> Option<CompletedTick> {
        match (self.received_contiguous, self.discarded_through()) {
            (Some(r), Some(c)) => {
                if r.get() >= c.get() {
                    Some(r)
                } else {
                    Some(c)
                }
            }
            (Some(r), None) => Some(r),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        }
    }

    /// Genuine contiguous receipt history. Discarding a gap never confirms it.
    #[must_use]
    pub const fn received_contiguous(&self) -> Option<CompletedTick> {
        self.received_contiguous
    }

    /// Highest tick ever accepted from this peer.
    #[inline]
    #[must_use]
    pub const fn highest_received_tick(&self) -> Option<CompletedTick> {
        self.highest_received_tick
    }

    /// Last simulation tick consumed by [`Self::take_for_tick`].
    #[inline]
    #[must_use]
    pub const fn last_consumed_tick(&self) -> Option<CompletedTick> {
        self.last_consumed_tick
    }

    /// Smoothed signed clock error in milli-ticks (`> 0` = client behind target, `< 0` = ahead),
    /// matching [`crate::ClockDilationController::update`] sign semantics directly.
    #[inline]
    #[must_use]
    pub const fn clock_error_milli(&self) -> i16 {
        self.smoothed_clock_error_milli
    }

    /// Total unique inputs accepted since connection.
    #[inline]
    #[must_use]
    pub const fn total_accepted(&self) -> u64 {
        self.total_accepted
    }

    /// Total redundant duplicates suppressed cleanly.
    #[inline]
    #[must_use]
    pub const fn total_duplicates(&self) -> u64 {
        self.total_duplicates
    }

    /// Total late inputs dropped behind the consumed simulation frontier.
    #[inline]
    #[must_use]
    pub const fn total_late_dropped(&self) -> u64 {
        self.total_late_dropped
    }

    /// Maximum irreversible frontier across simulation and explicit pruning.
    const fn discarded_through(&self) -> Option<CompletedTick> {
        match (self.last_consumed_tick, self.pruned_through) {
            (Some(a), Some(b)) if a.get() > b.get() => Some(a),
            (_, Some(b)) => Some(b),
            (a, None) => a,
        }
    }
    fn was_received(&self, tick: CompletedTick) -> bool {
        if self.entries.contains_key(&tick) {
            return true;
        }
        if self.received_contiguous.is_some_and(|r| tick <= r) {
            return true;
        }
        if let Some(p) = self.pruned_through
            && let Some(d) = p.get().checked_sub(tick.get())
            && d < 64
            && self.pruned_seen_mask >> d & 1 != 0
        {
            return true;
        }
        if let Some(consumed) = self.last_consumed_tick
            && let Some(delta) = consumed.get().checked_sub(tick.get())
            && delta < 64
            && ((self.consumed_seen_mask >> delta) & 1) != 0
        {
            return true;
        }
        false
    }

    /// Ingests one client input frame stamped with `tick`, measuring arrival lead against
    /// `server_sim_tick`.
    ///
    /// Pass `observe_clock = true` ONLY for the newest frame in a redundant bundle so retransmitted
    /// historical redundancy copies do not bias the arrival-lead estimator backward.
    pub fn ingest(
        &mut self,
        tick: CompletedTick,
        payload: &[u8],
        server_sim_tick: CompletedTick,
        observe_clock: bool,
    ) -> InputIngestOutcome {
        if payload.len() > self.config.max_input_bytes {
            return InputIngestOutcome::Rejected;
        }
        // 1. Suppress genuinely redelivered ticks (buffered, contiguous, or previously consumed).
        if self.was_received(tick) {
            self.total_duplicates = self.total_duplicates.saturating_add(1);
            return InputIngestOutcome::Duplicate;
        }
        // 2. Drop previously-unseen late inputs behind the consumed simulation frontier while
        //    recording negative arrival lead so Loop 2 clock dilation accelerates the lagging client.
        if self.discarded_through().is_some_and(|c| tick <= c) {
            self.total_late_dropped = self.total_late_dropped.saturating_add(1);
            if observe_clock {
                self.observe_arrival_lead(tick, server_sim_tick);
            }
            return InputIngestOutcome::Late;
        }
        let max_allowed = server_sim_tick
            .get()
            .saturating_add(self.config.max_future_ticks.max(1));
        if tick.get() > max_allowed {
            return InputIngestOutcome::Rejected;
        }

        // If an event-driven host reads `ClientInputReceived` without calling `take_for_tick`,
        // evict entries strictly behind `server_sim_tick` before enforcing the buffer cap.
        let max_buf = self.config.max_buffered_ticks.max(1);
        if self.entries.len() >= max_buf {
            self.prune_before(server_sim_tick);
            if tick < server_sim_tick {
                self.total_late_dropped = self.total_late_dropped.saturating_add(1);
                if observe_clock {
                    self.observe_arrival_lead(tick, server_sim_tick);
                }
                return InputIngestOutcome::Late;
            }
        }
        if self.entries.len() >= max_buf {
            return InputIngestOutcome::Rejected;
        }

        self.entries.insert(tick, payload.to_vec());
        self.total_accepted = self.total_accepted.saturating_add(1);
        if self.highest_received_tick.is_none_or(|h| tick > h) {
            self.highest_received_tick = Some(tick);
            if observe_clock {
                self.observe_arrival_lead(tick, server_sim_tick);
            }
        } else if observe_clock && !self.has_clock_sample {
            self.observe_arrival_lead(tick, server_sim_tick);
        }
        self.advance_received_contiguous(tick, server_sim_tick);
        InputIngestOutcome::Accepted
    }

    /// Reads the buffered payload for `sim_tick` without removing it.
    #[must_use]
    pub fn peek_for_tick(&self, sim_tick: CompletedTick) -> Option<&[u8]> {
        self.entries.get(&sim_tick).map(Vec::as_slice)
    }

    /// Prunes buffered entries strictly older than `min_tick` without advancing `last_consumed_tick`
    /// or skipping unreceived gaps, preventing event-driven `ServerRoom` hosts from wedging after
    /// `max_buffered_ticks` inputs.
    pub fn prune_before(&mut self, min_tick: CompletedTick) {
        let Some(end) = min_tick.get().checked_sub(1) else {
            return;
        };
        if self.pruned_through.is_some_and(|p| p.get() >= end) {
            return;
        }
        if let Some(p) = self.pruned_through {
            self.pruned_seen_mask = self
                .pruned_seen_mask
                .checked_shl((end - p.get()).min(64) as u32)
                .unwrap_or(0);
        }
        self.pruned_through = Some(CompletedTick(end));
        while let Some((&oldest, _)) = self.entries.first_key_value()
            && oldest < min_tick
        {
            self.entries.pop_first();
            let delta = end - oldest.get();
            if delta < 64 {
                self.pruned_seen_mask |= 1 << delta;
            }
        }
        self.advance_received_contiguous_from_existing();
    }

    /// Consumes the buffered payload for `sim_tick` (if present), advances the consumed frontier,
    /// and prunes any obsolete entries strictly older than `sim_tick`.
    pub fn take_for_tick(&mut self, sim_tick: CompletedTick) -> Option<Vec<u8>> {
        let prev_consumed = self.last_consumed_tick;
        if prev_consumed.is_none_or(|c| sim_tick > c) {
            if let Some(prev) = prev_consumed {
                let shift = sim_tick.get().saturating_sub(prev.get());
                self.consumed_seen_mask = if shift >= 64 {
                    0
                } else {
                    self.consumed_seen_mask << shift
                };
            }
            self.last_consumed_tick = Some(sim_tick);
        }
        let consumed = self.last_consumed_tick.unwrap_or(sim_tick);

        // Move any buffered ticks `<= sim_tick` out of `entries` while preserving their genuine
        // received status in `consumed_seen_mask` (never falsely marking unreceived gaps as seen).
        while let Some((&oldest, _)) = self.entries.first_key_value() {
            if oldest < sim_tick {
                let _ = self.entries.pop_first();
                if let Some(delta) = consumed.get().checked_sub(oldest.get())
                    && delta < 64
                {
                    self.consumed_seen_mask |= 1u64 << delta;
                }
            } else {
                break;
            }
        }
        let taken = self.entries.remove(&sim_tick);
        if taken.is_some()
            && let Some(delta) = consumed.get().checked_sub(sim_tick.get())
            && delta < 64
        {
            self.consumed_seen_mask |= 1u64 << delta;
        }
        // Advance `received_contiguous` across any contiguous received ticks in `consumed_seen_mask`
        // + `entries` without ever jumping over an unreceived gap.
        self.advance_received_contiguous_from_existing();
        taken
    }

    /// Builds `(contiguous_through, selective_bitmap, clock_error_milli)` for Lane 0
    /// `WIRE_TAG_SERVER_INPUT_ACK`.
    ///
    /// Bit `k` (`0..64`) of `selective_bitmap` is set iff tick `(base + k)` is already buffered,
    /// where `base = contiguous_through.map_or(0, |c| c + 1)`.
    #[must_use]
    pub fn build_ack_summary(&self) -> (Option<CompletedTick>, u64, i16) {
        let ack_contig = self.contiguous_through();
        let base = match ack_contig {
            Some(c) => match c.get().checked_add(1) {
                Some(b) => b,
                None => return (ack_contig, 0, self.smoothed_clock_error_milli),
            },
            None => 0,
        };
        let mut bitmap = 0u64;
        for &tick in self.entries.keys() {
            if let Some(delta) = tick.get().checked_sub(base)
                && delta < 64
            {
                bitmap |= 1u64 << delta;
            }
        }
        (ack_contig, bitmap, self.smoothed_clock_error_milli)
    }

    fn advance_received_contiguous(
        &mut self,
        newly_inserted: CompletedTick,
        server_sim_tick: CompletedTick,
    ) {
        if self.received_contiguous.is_none() && self.discarded_through().is_none() {
            // Seed only at startup. A discarded gap cannot be proof of receipt.
            let expected_first = server_sim_tick.get().saturating_add(1);
            if newly_inserted.get() <= expected_first {
                self.received_contiguous = Some(newly_inserted);
            }
        }
        self.advance_received_contiguous_from_existing();
    }

    fn advance_received_contiguous_from_existing(&mut self) {
        while let Some(cur) = self.received_contiguous {
            let Some(next_raw) = cur.get().checked_add(1) else {
                break;
            };
            let next = CompletedTick(next_raw);
            if self.was_received(next) {
                self.received_contiguous = Some(next);
            } else {
                break;
            }
        }
    }

    fn observe_arrival_lead(&mut self, input_tick: CompletedTick, server_sim_tick: CompletedTick) {
        let actual_lead = i128::from(input_tick.get()) - i128::from(server_sim_tick.get());
        let target = i128::from(self.config.target_buffer_ticks);
        // `> 0` when client input arrived behind target lead (speed up),
        // `< 0` when client input arrived too far ahead of target lead (slow down).
        let sample_milli = (target - actual_lead)
            .saturating_mul(1000)
            .clamp(i128::from(i16::MIN), i128::from(i16::MAX)) as i16;
        if !self.has_clock_sample {
            self.has_clock_sample = true;
            self.smoothed_clock_error_milli = sample_milli;
        } else {
            let prev = i32::from(self.smoothed_clock_error_milli);
            let cur = i32::from(sample_milli);
            let next = (prev.saturating_mul(3) + cur) / 4;
            self.smoothed_clock_error_milli =
                next.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        }
    }
}
