//! Transactional `ConfirmedEffectQueue`, `ChecksumBasis`, and settled BLAKE3 `SettledPrefixLog`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::diagnostics::StageDigestEntry;
use crate::identity::EffectId;
use crate::timeline::{BeforeFrame, CompletedTick};

/// Maximum number of deterministic pipeline stages retained per tick and tracked in
/// [`SettledRollupCheckpoint`] XOR accumulators and wire digest packets.
pub const MAX_FORENSICS_STAGES: usize = 16;

/// Default settled-tick stride between compact [`SettledRollupCheckpoint`] snapshots.
///
/// Paired with [`DEFAULT_ROLLUP_CAPACITY`] = `1024`, this covers `65,536` settled ticks
/// (~18.2 minutes at 60 Hz) in ~188 KiB of bounded `Copy` ring memory.
pub const DEFAULT_ROLLUP_STRIDE: u32 = 64;

/// Default maximum number of [`SettledRollupCheckpoint`] snapshots retained by
/// [`SettledPrefixLog`].
pub const DEFAULT_ROLLUP_CAPACITY: usize = 1024;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Domain-separated, tick-ordered 64-bit bijection for one stage digest so cumulative XOR
/// remains O(1) window-invertible while resisting swapped-tick and repeated-error cancellation.
#[inline]
const fn mix_stage_term(
    basis_token: u64,
    tick: CompletedTick,
    stage_id: u8,
    digest: &[u8; 32],
) -> u64 {
    let &[
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        c0,
        c1,
        c2,
        c3,
        c4,
        c5,
        c6,
        c7,
        d0,
        d1,
        d2,
        d3,
        d4,
        d5,
        d6,
        d7,
    ] = digest;
    let w0 = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
    let w1 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w2 = u64::from_le_bytes([c0, c1, c2, c3, c4, c5, c6, c7]);
    let w3 = u64::from_le_bytes([d0, d1, d2, d3, d4, d5, d6, d7]);
    let mut h = splitmix64(basis_token ^ tick.get().wrapping_mul(0xD6E8_FEB8_6659_FD93));
    h = splitmix64(h ^ (stage_id as u64).wrapping_mul(0xA5A3_564E_27F8_862D) ^ w0);
    h = splitmix64(h ^ w1);
    h = splitmix64(h ^ w2);
    splitmix64(h ^ w3)
}

/// Commit-time access to pending effects at a single authoritative tick.
/// Use source and ordinal to leave other scopes' effects intact.
pub struct AuthoritativeEffects<'a, E> {
    pub(super) tick: CompletedTick,
    pub(super) queue: &'a mut ConfirmedEffectQueue<E>,
}

impl<E> AuthoritativeEffects<'_, E> {
    fn id(&self, source: crate::EntityKey, ordinal: u16) -> EffectId {
        EffectId {
            frame: BeforeFrame(self.tick.get()),
            source,
            ordinal,
        }
    }

    /// Removes all pending effects at this tick, across all sources.
    pub fn clear(&mut self) {
        self.queue
            .pending
            .retain(|id, _| id.frame.get() != self.tick.get());
    }

    /// Cancels one predicted effect.
    pub fn remove(&mut self, source: crate::EntityKey, ordinal: u16) {
        self.queue.pending.remove(&self.id(source, ordinal));
    }

    /// Inserts or replaces one effect.
    pub fn emit(&mut self, source: crate::EntityKey, ordinal: u16, effect: E) {
        let id = self.id(source, ordinal);
        // A patch is reapplied explicitly and does not require effectful simulation steps.
        if !self.queue.is_already_delivered(id) {
            self.queue.pending.insert(id, effect);
        }
    }
}

/// Transactional effects keyed by frame, source and ordinal. A confirmed frame
/// is immutable, so a single inclusive watermark suffices to reject duplicates.
#[derive(Debug, Clone)]
pub struct ConfirmedEffectQueue<E> {
    delivered_through: Option<CompletedTick>,
    pending: BTreeMap<EffectId, E>,
    staged: Vec<(EffectId, E)>,
}

impl<E> Default for ConfirmedEffectQueue<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> ConfirmedEffectQueue<E> {
    /// Creates an empty effect queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            delivered_through: None,
            pending: BTreeMap::new(),
            staged: Vec::new(),
        }
    }

    fn is_already_delivered(&self, id: EffectId) -> bool {
        self.delivered_through
            .is_some_and(|t| id.frame.get() <= t.get())
    }

    /// Records a speculative effect during live advance (deduplicated against delivered watermark).
    pub fn emit_live(&mut self, id: EffectId, effect: E) {
        if !self.is_already_delivered(id) {
            self.pending.insert(id, effect);
        }
    }

    /// Stages an effect emitted during a transactional rollback replay without mutating `pending`.
    pub fn stage_replay(&mut self, id: EffectId, effect: E) {
        self.staged.push((id, effect));
    }

    /// Atomically replaces the pending suffix `[restore_frame..]` with staged replay effects.
    pub fn commit_staged(&mut self, restore_frame: BeforeFrame) {
        self.pending.retain(|id, _| id.frame < restore_frame);
        self.publish_staged();
    }
    pub(super) fn publish_staged(&mut self) {
        for (id, eff) in self.staged.drain(..) {
            if self
                .delivered_through
                .is_none_or(|t| id.frame.get() > t.get())
            {
                self.pending.insert(id, eff);
            }
        }
    }
    /// Discards staged replay effects on abort, preserving pre-plan `pending` and delivered watermark.
    pub fn discard_staged(&mut self) {
        self.staged.clear();
    }

    /// Seal all frames through the committed tick and pop their effects in ID order.
    /// Stopping early leaves the unconsumed effects available for the next drain.
    pub fn drain_confirmed(
        &mut self,
        committed: CompletedTick,
    ) -> impl Iterator<Item = (EffectId, E)> {
        self.delivered_through = self.delivered_through.max(Some(committed));
        core::iter::from_fn(move || {
            let (&id, _) = self.pending.first_key_value()?;
            if id.frame.get() > committed.get() {
                return None;
            }
            self.pending.pop_first()
        })
    }

    /// Number of pending effects, including unconsumed confirmed effects.
    #[inline]
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Resets pending, staged, and delivered queues (e.g. on a brand-new checkpoint epoch hard reset).
    pub fn reset_all(&mut self) {
        self.delivered_through = None;
        self.pending.clear();
        self.staged.clear();
    }

    pub(super) fn retain_confirmed(&mut self, confirmed: Option<CompletedTick>) {
        self.staged.clear();
        self.pending
            .retain(|id, _| confirmed.is_some_and(|t| id.frame.get() <= t.get()));
    }
}

/// Fortress-style deterministic freeze-boundary token isolating checksum epochs across checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChecksumBasis {
    /// Deterministic wrapping 64-bit basis token.
    pub token: u64,
    /// Boundary frame where this basis became active.
    pub origin_frame: BeforeFrame,
}

impl Default for ChecksumBasis {
    fn default() -> Self {
        Self::new(0, BeforeFrame::ZERO)
    }
}

impl ChecksumBasis {
    /// Creates an initial basis from a match seed and starting frame.
    #[must_use]
    pub fn new(match_seed: u64, origin_frame: BeforeFrame) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"reelback.checksum_basis.v1");
        hasher.update(&match_seed.to_le_bytes());
        hasher.update(&origin_frame.get().to_le_bytes());
        let hash = hasher.finalize();
        let bytes = hash.as_bytes();
        let token = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        Self {
            token,
            origin_frame,
        }
    }

    /// Rotates the basis deterministically when installing a portable checkpoint digest.
    #[must_use]
    pub fn rotate(&self, new_origin: BeforeFrame, checkpoint_digest: &[u8; 32]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"reelback.checksum_basis.rotate.v1");
        hasher.update(&self.token.to_le_bytes());
        hasher.update(&new_origin.get().to_le_bytes());
        hasher.update(checkpoint_digest);
        let hash = hasher.finalize();
        let bytes = hash.as_bytes();
        let token = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        Self {
            token,
            origin_frame: new_origin,
        }
    }
}

/// One settled confirmed tick digest entry in [`SettledPrefixLog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledPrefixEntry {
    /// Confirmed completed tick.
    pub tick: CompletedTick,
    /// Per-tick 256-bit state digest.
    pub state_digest: [u8; 32],
    /// Cumulative BLAKE3 prefix hash across all settled ticks in this basis epoch.
    pub cumulative_prefix: [u8; 32],
    /// Active [`ChecksumBasis`] token at `tick`.
    pub basis_token: u64,
}

/// Compact long-window forensics checkpoint captured periodically by [`SettledPrefixLog`]
/// for sub-millisecond 36,000+ tick coarse-to-fine divergence and subsystem drilldown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledRollupCheckpoint {
    /// Settled completed tick at which this rollup was captured.
    pub tick: CompletedTick,
    /// Active [`ChecksumBasis`] token at `tick`.
    pub basis_token: u64,
    /// Cumulative BLAKE3 prefix hash through `tick`.
    pub cumulative_prefix: [u8; 32],
    /// Number of settled ticks recorded with valid stage digests in this log since epoch start/reset.
    ///
    /// Comparing deltas (`cur - prev`) proves both peers captured stage digests over the same
    /// window without false positives across hot-join or mixed diagnosed/non-diagnosed peers.
    pub diagnosed_entry_count: u64,
    /// Bitmask of stage ordinals (`0..16`) observed in this epoch through `tick`.
    pub stage_mask: u16,
    /// Cumulative domain-mixed, tick-order-sensitive XOR prefix per stage ordinal (`0..16`).
    pub stage_xor_prefixes: [u64; MAX_FORENSICS_STAGES],
}

/// Exact divergence bracket proven by comparing local and remote cumulative prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DivergenceInterval {
    /// Latest overlapping tick proven matching before divergence (`None` if the earliest
    /// overlapping tick already diverged).
    pub last_matched_tick: Option<CompletedTick>,
    /// Earliest overlapping tick where cumulative prefixes disagreed.
    pub first_divergent_tick: CompletedTick,
}

/// Coarse-window divergence and per-stage subsystem attribution produced by comparing
/// [`SettledRollupCheckpoint`] series across long sessions (36,000+ ticks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollupDivergence {
    /// Latest overlapping rollup tick proven matching before the divergent window (`None` if
    /// the earliest overlapping rollup already diverged).
    pub last_matched_tick: Option<CompletedTick>,
    /// Earliest overlapping rollup tick where cumulative prefixes or stage rollups disagreed.
    pub first_divergent_window_end: CompletedTick,
    /// Bitmask of stage ordinals (`0..16`) whose window-isolated XOR accumulator or presence
    /// mask differed inside `(last_matched_tick, first_divergent_window_end]`.
    pub divergent_stage_mask: u16,
    /// Lowest divergent stage ordinal set in `divergent_stage_mask`, if any stages were recorded.
    pub first_divergent_stage: Option<u8>,
}

/// Bounded log of cumulative BLAKE3 prefixes, per-tick stage digests, and compact long-window
/// [`SettledRollupCheckpoint`] snapshots computed strictly on settled confirmed ticks (ADR-0004).
#[derive(Debug, Clone)]
pub struct SettledPrefixLog {
    capacity: usize,
    entries: VecDeque<SettledPrefixEntry>,
    stages: VecDeque<(CompletedTick, Vec<StageDigestEntry>)>,
    rollup_stride: u32,
    rollup_capacity: usize,
    rollups: VecDeque<SettledRollupCheckpoint>,
    diagnosed_entry_count: u64,
    stage_mask: u16,
    stage_xor_prefixes: [u64; MAX_FORENSICS_STAGES],
    origin_prefix: [u8; 32],
    running_prefix: [u8; 32],
}

impl SettledPrefixLog {
    /// Creates an empty settled prefix log retaining up to `capacity` recent settled ticks
    /// plus default long-window rollups (`stride = 64`, `capacity = 1024`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap.min(1024)),
            stages: VecDeque::new(),
            rollup_stride: DEFAULT_ROLLUP_STRIDE,
            rollup_capacity: DEFAULT_ROLLUP_CAPACITY,
            rollups: VecDeque::new(),
            diagnosed_entry_count: 0,
            stage_mask: 0,
            stage_xor_prefixes: [0u64; MAX_FORENSICS_STAGES],
            origin_prefix: [0u8; 32],
            running_prefix: [0u8; 32],
        }
    }

    /// Configures long-window rollup cadence (`stride` in ticks, `0` disables rollups) and
    /// bounded retention `capacity` (`0` disables rollups).
    pub fn set_rollup_config(&mut self, stride: u32, capacity: usize) {
        self.rollup_stride = stride;
        self.rollup_capacity = capacity;
        if stride == 0 || capacity == 0 {
            self.rollups.clear();
            return;
        }
        while self.rollups.len() > capacity {
            let _ = self.rollups.pop_front();
        }
    }

    /// Configured tick stride between [`SettledRollupCheckpoint`] snapshots (`0` = disabled).
    #[inline]
    #[must_use]
    pub const fn rollup_stride(&self) -> u32 {
        self.rollup_stride
    }

    /// Maximum number of retained [`SettledRollupCheckpoint`] snapshots (`0` = disabled).
    #[inline]
    #[must_use]
    pub const fn rollup_capacity(&self) -> usize {
        self.rollup_capacity
    }

    /// Appends one newly settled confirmed tick without per-stage digests.
    /// Non-monotonic ticks are ignored.
    pub fn record_settled(
        &mut self,
        tick: CompletedTick,
        state_digest: [u8; 32],
        basis_token: u64,
    ) -> Option<SettledPrefixEntry> {
        self.record_settled_with_stages(tick, state_digest, basis_token, None)
    }

    /// Appends one newly settled confirmed tick together with optional per-stage digests
    /// (`<= MAX_FORENSICS_STAGES`). Non-monotonic ticks are ignored.
    pub fn record_settled_with_stages(
        &mut self,
        tick: CompletedTick,
        state_digest: [u8; 32],
        basis_token: u64,
        stages: Option<&[StageDigestEntry]>,
    ) -> Option<SettledPrefixEntry> {
        if let Some(last) = self.entries.back()
            && tick <= last.tick
        {
            return None;
        }
        if let Some(last_rollup) = self.rollups.back()
            && tick <= last_rollup.tick
        {
            return None;
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"reelback.settled_prefix.v1");
        hasher.update(&self.running_prefix);
        hasher.update(&basis_token.to_le_bytes());
        hasher.update(&tick.get().to_le_bytes());
        hasher.update(&state_digest);
        let cumulative_prefix = *hasher.finalize().as_bytes();
        self.running_prefix = cumulative_prefix;

        let entry = SettledPrefixEntry {
            tick,
            state_digest,
            cumulative_prefix,
            basis_token,
        };
        if self.entries.len() >= self.capacity {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(entry);

        if let Some(oldest) = self.entries.front().map(|e| e.tick) {
            while self.stages.front().is_some_and(|(t, _)| *t < oldest) {
                let _ = self.stages.pop_front();
            }
        }
        if let Some(slice) = stages
            && !slice.is_empty()
        {
            // Canonicalize to `stage_id < MAX_FORENSICS_STAGES` and deduplicate deterministically
            // (last write per `stage_id` wins, stored in ascending `stage_id` order) so fine
            // stage storage and rollup XOR accumulators always agree identically.
            let mut dedup: [Option<StageDigestEntry>; MAX_FORENSICS_STAGES] =
                [None; MAX_FORENSICS_STAGES];
            let mut valid_count = 0usize;
            for stage in slice {
                if let Some(slot) = dedup.get_mut(usize::from(stage.stage_id)) {
                    if slot.is_none() {
                        valid_count += 1;
                    }
                    *slot = Some(*stage);
                }
            }
            if valid_count > 0 {
                let mut stored = Vec::with_capacity(valid_count);
                for stage in dedup.into_iter().flatten() {
                    if let Some(slot) = self.stage_xor_prefixes.get_mut(usize::from(stage.stage_id))
                    {
                        *slot ^= mix_stage_term(basis_token, tick, stage.stage_id, &stage.digest);
                        self.stage_mask |= 1u16 << u32::from(stage.stage_id);
                    }
                    stored.push(stage);
                }
                self.diagnosed_entry_count = self.diagnosed_entry_count.saturating_add(1);
                if self.stages.len() >= self.capacity {
                    let _ = self.stages.pop_front();
                }
                self.stages.push_back((tick, stored));
            }
        }

        if self.rollup_stride > 0 && self.rollup_capacity > 0 {
            let stride = u64::from(self.rollup_stride);
            let cross_bucket = self
                .rollups
                .back()
                .is_none_or(|last| tick.get() / stride > last.tick.get() / stride);
            if cross_bucket {
                if self.rollups.len() >= self.rollup_capacity {
                    let _ = self.rollups.pop_front();
                }
                self.rollups.push_back(SettledRollupCheckpoint {
                    tick,
                    basis_token,
                    cumulative_prefix,
                    diagnosed_entry_count: self.diagnosed_entry_count,
                    stage_mask: self.stage_mask,
                    stage_xor_prefixes: self.stage_xor_prefixes,
                });
            }
        }

        Some(entry)
    }

    /// Looks up a settled entry by `tick` via `O(log N)` binary search over the detailed ring.
    #[must_use]
    pub fn get(&self, tick: CompletedTick) -> Option<&SettledPrefixEntry> {
        let idx = self.entries.binary_search_by_key(&tick, |e| e.tick).ok()?;
        self.entries.get(idx)
    }

    /// Looks up a retained `(basis_token, cumulative_prefix)` at `tick`, checking the detailed
    /// fine ring first and falling back to long-window [`SettledRollupCheckpoint`] snapshots.
    #[must_use]
    pub fn prefix_at(&self, tick: CompletedTick) -> Option<(u64, [u8; 32])> {
        if let Some(entry) = self.get(tick) {
            return Some((entry.basis_token, entry.cumulative_prefix));
        }
        self.rollup_at(tick)
            .map(|r| (r.basis_token, r.cumulative_prefix))
    }

    /// Looks up retained per-stage digests for a settled `tick` via `O(log N)` binary search.
    #[must_use]
    pub fn stage_digests(&self, tick: CompletedTick) -> Option<&[StageDigestEntry]> {
        let idx = self.stages.binary_search_by_key(&tick, |(t, _)| *t).ok()?;
        self.stages.get(idx).map(|(_, v)| v.as_slice())
    }

    /// Looks up a compact long-window [`SettledRollupCheckpoint`] at `tick` via `O(log N)` binary
    /// search.
    #[must_use]
    pub fn rollup_at(&self, tick: CompletedTick) -> Option<&SettledRollupCheckpoint> {
        let idx = self.rollups.binary_search_by_key(&tick, |r| r.tick).ok()?;
        self.rollups.get(idx)
    }

    /// Latest retained periodic [`SettledRollupCheckpoint`].
    #[must_use]
    pub fn latest_rollup(&self) -> Option<&SettledRollupCheckpoint> {
        self.rollups.back()
    }

    /// Synthesizes a live [`SettledRollupCheckpoint`] at the latest settled entry (`latest()`),
    /// closing the unaligned tail window `(latest_rollup, latest]` for zero-blind-spot forensics.
    #[must_use]
    pub fn current_rollup(&self) -> Option<SettledRollupCheckpoint> {
        let latest = self.entries.back()?;
        Some(SettledRollupCheckpoint {
            tick: latest.tick,
            basis_token: latest.basis_token,
            cumulative_prefix: latest.cumulative_prefix,
            diagnosed_entry_count: self.diagnosed_entry_count,
            stage_mask: self.stage_mask,
            stage_xor_prefixes: self.stage_xor_prefixes,
        })
    }

    /// Returns a retained periodic [`SettledRollupCheckpoint`] at `tick`, or synthesizes an exact
    /// checkpoint for any tick currently retained in the detailed ring by inverting XOR terms
    /// across `(tick, latest()]`.
    ///
    /// This eliminates tail-window blind spots even when two peers stop on different ticks.
    #[must_use]
    pub fn rollup_at_or_synthesize(&self, tick: CompletedTick) -> Option<SettledRollupCheckpoint> {
        if let Some(&rollup) = self.rollup_at(tick) {
            return Some(rollup);
        }
        let entry = self.get(tick)?;
        let mut xor_prefixes = self.stage_xor_prefixes;
        let mut diag_count = self.diagnosed_entry_count;
        for (stage_tick, stage_vec) in self.stages.iter().rev() {
            if *stage_tick <= tick {
                break;
            }
            diag_count = diag_count.saturating_sub(1);
            for stage in stage_vec {
                if let Some(slot) = xor_prefixes.get_mut(usize::from(stage.stage_id)) {
                    *slot ^= mix_stage_term(
                        entry.basis_token,
                        *stage_tick,
                        stage.stage_id,
                        &stage.digest,
                    );
                }
            }
        }
        let prev_rollup_idx = self.rollups.partition_point(|r| r.tick <= tick);
        let base_rollup = prev_rollup_idx
            .checked_sub(1)
            .and_then(|i| self.rollups.get(i));
        let mut mask = base_rollup.map_or(0u16, |r| r.stage_mask);
        let base_tick = base_rollup.map(|r| r.tick);
        let start_stage_idx = match base_tick {
            Some(bt) => self.stages.partition_point(|(t, _)| *t <= bt),
            None => 0,
        };
        for (stage_tick, stage_vec) in self.stages.iter().skip(start_stage_idx) {
            if *stage_tick > tick {
                break;
            }
            for stage in stage_vec {
                if usize::from(stage.stage_id) < MAX_FORENSICS_STAGES {
                    mask |= 1u16 << u32::from(stage.stage_id);
                }
            }
        }
        Some(SettledRollupCheckpoint {
            tick: entry.tick,
            basis_token: entry.basis_token,
            cumulative_prefix: entry.cumulative_prefix,
            diagnosed_entry_count: diag_count,
            stage_mask: mask,
            stage_xor_prefixes: xor_prefixes,
        })
    }

    /// Iterates over all retained [`SettledRollupCheckpoint`] snapshots in ascending tick order.
    pub fn iter_rollups(
        &self,
    ) -> impl DoubleEndedIterator<Item = &SettledRollupCheckpoint> + ExactSizeIterator {
        self.rollups.iter()
    }

    /// Number of retained [`SettledRollupCheckpoint`] snapshots.
    #[inline]
    #[must_use]
    pub fn rollups_len(&self) -> usize {
        self.rollups.len()
    }

    /// Bitmask of stage ordinals (`0..16`) recorded in the current basis epoch.
    #[inline]
    #[must_use]
    pub const fn stage_mask(&self) -> u16 {
        self.stage_mask
    }

    /// Running domain-mixed, tick-order-sensitive cumulative XOR prefix per stage ordinal (`0..16`).
    #[inline]
    #[must_use]
    pub const fn running_stage_xor_prefixes(&self) -> &[u64; MAX_FORENSICS_STAGES] {
        &self.stage_xor_prefixes
    }

    /// Latest recorded settled entry.
    #[must_use]
    pub fn latest(&self) -> Option<&SettledPrefixEntry> {
        self.entries.back()
    }

    /// Binary-searches remote `(tick, cumulative_prefix)` pairs matching `expected_basis` across
    /// both the detailed ring and long-window rollups, returning the tightest proven
    /// [`DivergenceInterval`] (`last_matched_tick` + `first_divergent_tick`).
    ///
    /// Sorts overlapping ticks defensively so unsorted wire inputs never break bisection.
    #[must_use]
    pub fn locate_divergence(
        &self,
        expected_basis: u64,
        remote_prefixes: &[(CompletedTick, [u8; 32])],
    ) -> Option<DivergenceInterval> {
        let mut common: Vec<(CompletedTick, bool)> = Vec::new();
        for &(tick, remote_prefix) in remote_prefixes {
            if let Some((local_basis, local_prefix)) = self.prefix_at(tick)
                && local_basis == expected_basis
            {
                common.push((tick, local_prefix == remote_prefix));
            }
        }
        if common.is_empty() {
            return None;
        }
        common.sort_unstable_by_key(|(tick, _)| *tick);
        common.dedup_by_key(|(tick, _)| *tick);

        let mut lo = 0usize;
        let mut hi = common.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if common.get(mid).is_some_and(|(_, eq)| *eq) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let &(first_divergent_tick, _) = common.get(lo)?;
        let last_matched_tick = lo
            .checked_sub(1)
            .and_then(|idx| common.get(idx))
            .map(|(tick, _)| *tick);
        Some(DivergenceInterval {
            last_matched_tick,
            first_divergent_tick,
        })
    }

    /// Binary-searches remote `(tick, cumulative_prefix)` pairs matching `expected_basis` to locate
    /// the earliest tick where local and remote cumulative prefixes disagree.
    ///
    /// Sorts overlapping ticks defensively so unsorted wire inputs never break bisection.
    #[must_use]
    pub fn locate_first_divergence(
        &self,
        expected_basis: u64,
        remote_prefixes: &[(CompletedTick, [u8; 32])],
    ) -> Option<CompletedTick> {
        self.locate_divergence(expected_basis, remote_prefixes)
            .map(|interval| interval.first_divergent_tick)
    }

    /// Binary-searches overlapping [`SettledRollupCheckpoint`] series matching `expected_basis`
    /// to locate the first divergent rollup window (using [`Self::rollup_at_or_synthesize`] so
    /// asynchronous tail ticks match cleanly) and isolates every divergent stage ordinal via O(1)
    /// window-inverted XOR deltas in sub-millisecond time across 36,000+ ticks.
    ///
    /// Divergence detection bisects strictly on `cumulative_prefix` (canonical epoch-anchored
    /// truth), and stage XOR attribution runs only when both peers captured identical
    /// `diagnosed_entry_count` deltas across the divergent window — guaranteeing zero false
    /// positives across mid-match hot-join or mixed diagnosed/non-diagnosed peers.
    #[must_use]
    pub fn locate_rollup_divergence(
        &self,
        expected_basis: u64,
        remote_rollups: &[SettledRollupCheckpoint],
    ) -> Option<RollupDivergence> {
        let mut common: Vec<(
            CompletedTick,
            SettledRollupCheckpoint,
            SettledRollupCheckpoint,
        )> = Vec::new();
        for &remote in remote_rollups {
            if remote.basis_token != expected_basis {
                continue;
            }
            if let Some(local) = self.rollup_at_or_synthesize(remote.tick)
                && local.basis_token == expected_basis
            {
                common.push((remote.tick, local, remote));
            }
        }
        if common.is_empty() {
            return None;
        }
        common.sort_unstable_by_key(|(tick, _, _)| *tick);
        common.dedup_by_key(|(tick, _, _)| *tick);

        let mut lo = 0usize;
        let mut hi = common.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let matches = common
                .get(mid)
                .is_some_and(|(_, l, r)| l.cumulative_prefix == r.cumulative_prefix);
            if matches {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let &(first_divergent_window_end, local, remote) = common.get(lo)?;
        let prev = lo.checked_sub(1).and_then(|idx| common.get(idx));
        let last_matched_tick = prev.map(|(tick, _, _)| *tick);

        let local_diag_delta = local
            .diagnosed_entry_count
            .saturating_sub(prev.map_or(0, |(_, pl, _)| pl.diagnosed_entry_count));
        let remote_diag_delta = remote
            .diagnosed_entry_count
            .saturating_sub(prev.map_or(0, |(_, _, pr)| pr.diagnosed_entry_count));

        let mut divergent_stage_mask = 0u16;
        if local_diag_delta > 0 && local_diag_delta == remote_diag_delta {
            for (stage_idx, (&local_xor, &remote_xor)) in local
                .stage_xor_prefixes
                .iter()
                .zip(remote.stage_xor_prefixes.iter())
                .enumerate()
            {
                let prev_local_xor = prev
                    .and_then(|(_, pl, _)| pl.stage_xor_prefixes.get(stage_idx))
                    .copied()
                    .unwrap_or(0);
                let prev_remote_xor = prev
                    .and_then(|(_, _, pr)| pr.stage_xor_prefixes.get(stage_idx))
                    .copied()
                    .unwrap_or(0);
                let local_window = local_xor ^ prev_local_xor;
                let remote_window = remote_xor ^ prev_remote_xor;
                if local_window != remote_window {
                    divergent_stage_mask |= 1u16 << (stage_idx as u32);
                }
            }
        }
        let first_divergent_stage =
            (divergent_stage_mask != 0).then(|| divergent_stage_mask.trailing_zeros() as u8);

        Some(RollupDivergence {
            last_matched_tick,
            first_divergent_window_end,
            divergent_stage_mask,
            first_divergent_stage,
        })
    }

    pub(crate) fn probe_candidate_bounds(
        &self,
        lo_exclusive: Option<CompletedTick>,
        hi_exclusive: CompletedTick,
    ) -> (usize, usize, usize, usize) {
        let fine_start = self.entries.front().map(|e| e.tick);
        let coarse_lo = match lo_exclusive {
            Some(lo) => self.rollups.partition_point(|r| r.tick <= lo),
            None => 0,
        };
        let coarse_hi = self
            .rollups
            .partition_point(|r| r.tick < hi_exclusive && fine_start.is_none_or(|fs| r.tick < fs));
        let fine_lo = match lo_exclusive {
            Some(lo) => self.entries.partition_point(|e| e.tick <= lo),
            None => 0,
        };
        let fine_hi = self.entries.partition_point(|e| e.tick < hi_exclusive);
        (coarse_lo, coarse_hi, fine_lo, fine_hi)
    }

    /// Returns whether any locally retained cumulative prefix (coarse rollup or fine entry)
    /// exists strictly inside `(lo_exclusive, hi_exclusive)` for `basis`.
    #[must_use]
    pub(crate) fn has_probe_candidates_between(
        &self,
        basis: u64,
        lo_exclusive: Option<CompletedTick>,
        hi_exclusive: CompletedTick,
    ) -> bool {
        let (coarse_lo, coarse_hi, fine_lo, fine_hi) =
            self.probe_candidate_bounds(lo_exclusive, hi_exclusive);
        for idx in coarse_lo..coarse_hi {
            if self
                .rollups
                .get(idx)
                .is_some_and(|r| r.basis_token == basis)
            {
                return true;
            }
        }
        for idx in fine_lo..fine_hi {
            if self
                .entries
                .get(idx)
                .is_some_and(|e| e.basis_token == basis)
            {
                return true;
            }
        }
        false
    }

    /// Populates `out` with up to `max_probes` strictly ascending probe ticks evenly distributed
    /// across retained coarse rollups and fine entries strictly inside `(lo_exclusive, hi_exclusive)`.
    pub(crate) fn select_probe_ticks(
        &self,
        basis: u64,
        lo_exclusive: Option<CompletedTick>,
        hi_exclusive: CompletedTick,
        max_probes: usize,
        out: &mut Vec<CompletedTick>,
    ) {
        out.clear();
        if max_probes == 0 {
            return;
        }
        let (coarse_lo, coarse_hi, fine_lo, fine_hi) =
            self.probe_candidate_bounds(lo_exclusive, hi_exclusive);
        let coarse_count = coarse_hi.saturating_sub(coarse_lo);
        let fine_count = fine_hi.saturating_sub(fine_lo);
        let total = coarse_count.saturating_add(fine_count);
        if total == 0 {
            return;
        }
        let nth_tick = |idx: usize| -> Option<CompletedTick> {
            if idx < coarse_count {
                self.rollups
                    .get(coarse_lo + idx)
                    .filter(|r| r.basis_token == basis)
                    .map(|r| r.tick)
            } else {
                self.entries
                    .get(fine_lo + (idx - coarse_count))
                    .filter(|e| e.basis_token == basis)
                    .map(|e| e.tick)
            }
        };
        if total <= max_probes {
            for idx in 0..total {
                if let Some(tick) = nth_tick(idx)
                    && out.last().is_none_or(|&prev| tick > prev)
                {
                    out.push(tick);
                }
            }
            return;
        }
        for k in 0..max_probes {
            let idx = ((k + 1).saturating_mul(total) / (max_probes + 1)).min(total - 1);
            if let Some(tick) = nth_tick(idx)
                && out.last().is_none_or(|&prev| tick > prev)
            {
                out.push(tick);
            }
        }
    }

    /// Returns the latest cumulative running prefix.
    #[inline]
    #[must_use]
    pub const fn running_prefix(&self) -> [u8; 32] {
        self.running_prefix
    }

    /// Returns the cumulative running prefix immediately prior to `frame` (`frame - 1`),
    /// preserving the epoch's anchored `origin_prefix` when `frame == floor_frame` or no digested
    /// settled tick exists at or before `frame - 1` (supports periodic `digest_interval > 1`).
    ///
    /// Intended for active/retained frontier boundaries (e.g. `committed + 1`); for historical
    /// ticks already evicted from the detailed ring, query [`Self::prefix_at`] directly.
    #[must_use]
    pub fn running_prefix_before(&self, frame: BeforeFrame, floor_frame: BeforeFrame) -> [u8; 32] {
        if frame == floor_frame {
            return self.origin_prefix;
        }
        let Some(prev) = frame.checked_sub(1) else {
            return self.origin_prefix;
        };
        let prev_tick = prev.after_step();
        let idx = self.entries.partition_point(|e| e.tick <= prev_tick);
        if let Some(entry) = idx.checked_sub(1).and_then(|i| self.entries.get(i)) {
            return entry.cumulative_prefix;
        }
        let r_idx = self.rollups.partition_point(|r| r.tick <= prev_tick);
        match r_idx.checked_sub(1).and_then(|i| self.rollups.get(i)) {
            Some(rollup) => rollup.cumulative_prefix,
            None => self.origin_prefix,
        }
    }

    /// Resets the log to a fresh prefix anchor (e.g. `[0u8; 32]` or an exported [`super::CheckpointAnchor`]).
    pub fn reset_with_prefix(&mut self, prefix: [u8; 32]) {
        self.entries.clear();
        self.stages.clear();
        self.rollups.clear();
        self.diagnosed_entry_count = 0;
        self.stage_mask = 0;
        self.stage_xor_prefixes = [0u64; MAX_FORENSICS_STAGES];
        self.origin_prefix = prefix;
        self.running_prefix = prefix;
    }

    /// Resets the log when switching to a fresh checkpoint basis.
    pub fn reset(&mut self) {
        self.reset_with_prefix([0u8; 32]);
    }
}
