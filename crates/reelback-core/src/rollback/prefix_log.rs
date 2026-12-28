//! Transactional `ConfirmedEffectQueue`, `ChecksumBasis`, and settled BLAKE3 `SettledPrefixLog`.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use crate::identity::EffectId;
use crate::timeline::{BeforeFrame, CompletedTick};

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

    /// Clears all effects at the patched tick, across all sources.
    pub fn clear_tick(&mut self) {
        self.clear();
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

/// Transactional side-effect deduplication queue safe against mid-rollback aborts and bounded
/// against unbounded `delivered` memory growth (ADR-0004).
#[derive(Debug, Clone)]
pub struct ConfirmedEffectQueue<E> {
    pub(super) recorded: bool,
    delivered_through: Option<CompletedTick>,
    delivered_boundary: BTreeSet<EffectId>,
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
            recorded: false,
            delivered_through: None,
            delivered_boundary: BTreeSet::new(),
            pending: BTreeMap::new(),
            staged: Vec::new(),
        }
    }

    fn is_already_delivered(&self, id: EffectId) -> bool {
        if let Some(through) = self.delivered_through {
            if id.frame.get() < through.get() {
                return true;
            }
            if id.frame.get() == through.get() {
                return self.delivered_boundary.contains(&id);
            }
        }
        false
    }

    /// Records a speculative effect during live advance (deduplicated against delivered watermark).
    pub fn emit_live(&mut self, id: EffectId, effect: E) {
        if !self.is_already_delivered(id) {
            self.recorded = true;
            self.pending.insert(id, effect);
        }
    }

    /// Stages an effect emitted during a transactional rollback replay without mutating `pending`.
    pub fn stage_replay(&mut self, id: EffectId, effect: E) {
        self.recorded = true;
        self.staged.push((id, effect));
    }

    /// Atomically replaces the pending suffix `[restore_frame..]` with staged replay effects.
    pub fn commit_staged(&mut self, restore_frame: BeforeFrame) {
        self.pending.retain(|id, _| id.frame < restore_frame);
        self.publish_staged();
    }
    pub(super) fn publish_staged(&mut self) {
        let mut staged = core::mem::take(&mut self.staged);
        for (id, eff) in staged.drain(..) {
            if !self.is_already_delivered(id) {
                self.pending.insert(id, eff);
            }
        }
        self.staged = staged;
    }

    /// Discards staged replay effects on abort, preserving pre-plan `pending` and delivered watermark.
    pub fn discard_staged(&mut self) {
        self.staged.clear();
    }

    /// Drains all confirmed effects whose `frame <= committed`, advancing the watermark and keeping
    /// delivered tracking bounded strictly to the current `committed` tick boundary.
    pub fn drain_confirmed(&mut self, committed: CompletedTick) -> Vec<(EffectId, E)> {
        if self.delivered_through.is_none_or(|cur| committed > cur) {
            self.delivered_through = Some(committed);
            self.delivered_boundary
                .retain(|id| id.frame.get() == committed.get());
        }
        let mut ready = Vec::new();
        let next_pending = match committed.next_before() {
            Some(next_frame) => {
                let split_key = EffectId {
                    frame: next_frame,
                    source: crate::identity::EntityKey::new(
                        crate::identity::NetworkEntityId(core::num::NonZeroU64::MIN),
                        0,
                    ),
                    ordinal: 0,
                };
                self.pending.split_off(&split_key)
            }
            None => BTreeMap::new(),
        };
        let due = core::mem::replace(&mut self.pending, next_pending);
        for (id, eff) in due {
            if id.frame.get() <= committed.get() {
                if id.frame.get() == committed.get() {
                    if self.delivered_boundary.insert(id) {
                        ready.push((id, eff));
                    }
                } else {
                    ready.push((id, eff));
                }
            } else {
                self.pending.insert(id, eff);
            }
        }
        ready
    }

    /// Number of unconfirmed pending effects.
    #[inline]
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Number of delivered IDs retained at the current committed watermark boundary (always bounded).
    #[inline]
    #[must_use]
    pub fn delivered_boundary_len(&self) -> usize {
        self.delivered_boundary.len()
    }

    /// Resets pending, staged, and delivered queues (e.g. on a brand-new checkpoint epoch hard reset).
    pub fn reset_all(&mut self) {
        self.recorded = false;
        self.delivered_through = None;
        self.delivered_boundary.clear();
        self.pending.clear();
        self.staged.clear();
    }

    pub(super) fn retain_confirmed(&mut self, confirmed: Option<CompletedTick>) {
        self.staged.clear();
        self.pending
            .retain(|id, _| confirmed.is_some_and(|t| id.frame.get() <= t.get()));
    }
    /// Discards unconfirmed pending/staged effects while advancing or preserving the delivered
    /// watermark across a forward same-epoch checkpoint catch-up so already-delivered irreversible
    /// side effects are never re-emitted.
    pub fn advance_watermark_reset_pending(&mut self, through: Option<CompletedTick>) {
        self.pending.clear();
        self.staged.clear();
        if let Some(t) = through
            && self.delivered_through.is_none_or(|cur| t > cur)
        {
            self.delivered_through = Some(t);
            self.delivered_boundary
                .retain(|id| id.frame.get() == t.get());
        }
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

/// Bounded log of cumulative BLAKE3 prefixes computed strictly on settled confirmed ticks (ADR-0004).
#[derive(Debug, Clone)]
pub struct SettledPrefixLog {
    capacity: usize,
    entries: VecDeque<SettledPrefixEntry>,
    origin_prefix: [u8; 32],
    running_prefix: [u8; 32],
}

impl SettledPrefixLog {
    /// Creates an empty settled prefix log retaining up to `capacity` recent settled ticks.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap.min(1024)),
            origin_prefix: [0u8; 32],
            running_prefix: [0u8; 32],
        }
    }

    /// Appends one newly settled confirmed tick. Non-monotonic ticks are ignored.
    pub fn record_settled(
        &mut self,
        tick: CompletedTick,
        state_digest: [u8; 32],
        basis_token: u64,
    ) -> Option<SettledPrefixEntry> {
        if let Some(last) = self.entries.back()
            && tick <= last.tick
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
        Some(entry)
    }

    /// Looks up a settled entry by `tick` via `O(log N)` binary search over the ring.
    #[must_use]
    pub fn get(&self, tick: CompletedTick) -> Option<&SettledPrefixEntry> {
        let idx = self.entries.binary_search_by_key(&tick, |e| e.tick).ok()?;
        self.entries.get(idx)
    }

    /// Latest recorded settled entry.
    #[must_use]
    pub fn latest(&self) -> Option<&SettledPrefixEntry> {
        self.entries.back()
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
        let mut common: Vec<(CompletedTick, bool)> = Vec::new();
        for &(tick, remote_prefix) in remote_prefixes {
            if let Some(local) = self.get(tick)
                && local.basis_token == expected_basis
            {
                common.push((tick, local.cumulative_prefix == remote_prefix));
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
        common.get(lo).map(|(tick, _)| *tick)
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
        match idx.checked_sub(1).and_then(|i| self.entries.get(i)) {
            Some(entry) => entry.cumulative_prefix,
            None => self.origin_prefix,
        }
    }

    /// Resets the log to a fresh prefix anchor (e.g. `[0u8; 32]` or an exported [`super::CheckpointAnchor`]).
    pub fn reset_with_prefix(&mut self, prefix: [u8; 32]) {
        self.entries.clear();
        self.origin_prefix = prefix;
        self.running_prefix = prefix;
    }

    /// Resets the log when switching to a fresh checkpoint basis.
    pub fn reset(&mut self) {
        self.reset_with_prefix([0u8; 32]);
    }
}
