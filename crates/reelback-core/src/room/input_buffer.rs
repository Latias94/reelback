//! Server-side per-peer Mode B input jitter buffer, redundant-bundle deduplication,
//! Lane 0 `InputAck` builder, and real arrival-lead clock-error feedback.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::timeline::CompletedTick;

/// Configuration governing [`PeerInputBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInputBufferConfig {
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
    contiguous_through: Option<CompletedTick>,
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
            contiguous_through: None,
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

    /// Highest contiguous received tick known to the server.
    #[inline]
    #[must_use]
    pub const fn contiguous_through(&self) -> Option<CompletedTick> {
        self.contiguous_through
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
        // Reject already-received ticks (redundant resend of contiguous or buffered frame).
        if self.entries.contains_key(&tick) {
            self.total_duplicates = self.total_duplicates.saturating_add(1);
            return InputIngestOutcome::Duplicate;
        }
        if self.contiguous_through.is_some_and(|c| tick <= c) {
            self.total_duplicates = self.total_duplicates.saturating_add(1);
            return InputIngestOutcome::Duplicate;
        }
        // Drop late inputs behind the consumed frontier (updating clock error so client speeds up).
        if self.last_consumed_tick.is_some_and(|c| tick <= c) {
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
        if self.entries.len() >= self.config.max_buffered_ticks.max(1) {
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
        self.advance_contiguous(tick);
        InputIngestOutcome::Accepted
    }

    /// Reads the buffered payload for `sim_tick` without removing it.
    #[must_use]
    pub fn peek_for_tick(&self, sim_tick: CompletedTick) -> Option<&[u8]> {
        self.entries.get(&sim_tick).map(Vec::as_slice)
    }

    /// Consumes the buffered payload for `sim_tick` (if present), advances the consumed frontier,
    /// and prunes any obsolete entries strictly older than `sim_tick`.
    pub fn take_for_tick(&mut self, sim_tick: CompletedTick) -> Option<Vec<u8>> {
        if self.last_consumed_tick.is_none_or(|c| sim_tick > c) {
            self.last_consumed_tick = Some(sim_tick);
        }
        while let Some((&oldest, _)) = self.entries.first_key_value() {
            if oldest < sim_tick {
                let _ = self.entries.pop_first();
            } else {
                break;
            }
        }
        let taken = self.entries.remove(&sim_tick);
        // Advance `contiguous_through` past any skipped gaps <= `sim_tick` so the client stops
        // retransmitting ticks that the server has already moved past.
        if self.contiguous_through.is_none_or(|c| c < sim_tick) {
            self.contiguous_through = Some(sim_tick);
            self.advance_contiguous_from_existing();
        }
        taken
    }

    /// Builds `(contiguous_through, selective_bitmap, clock_error_milli)` for Lane 0
    /// `WIRE_TAG_SERVER_INPUT_ACK`.
    ///
    /// Bit `k` (`0..64`) of `selective_bitmap` is set iff tick `(base + k)` is already buffered,
    /// where `base = contiguous_through.map_or(0, |c| c + 1)`.
    #[must_use]
    pub fn build_ack_summary(&self) -> (Option<CompletedTick>, u64, i16) {
        let base = match self.contiguous_through {
            Some(c) => c.get().saturating_add(1),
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
        (
            self.contiguous_through,
            bitmap,
            self.smoothed_clock_error_milli,
        )
    }

    fn advance_contiguous(&mut self, newly_inserted: CompletedTick) {
        if self.contiguous_through.is_none() {
            // Seed contiguous frontier at the first tick when it's the oldest available frame
            // (and strictly >= last_consumed_tick + 1 if any tick was consumed).
            let expected_first = self
                .last_consumed_tick
                .map_or(newly_inserted.get(), |c| c.get().saturating_add(1));
            if newly_inserted.get() <= expected_first {
                self.contiguous_through = Some(newly_inserted);
            }
        }
        self.advance_contiguous_from_existing();
    }

    fn advance_contiguous_from_existing(&mut self) {
        while let Some(cur) = self.contiguous_through {
            let next = CompletedTick(cur.get().saturating_add(1));
            if self.entries.contains_key(&next) {
                self.contiguous_through = Some(next);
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
