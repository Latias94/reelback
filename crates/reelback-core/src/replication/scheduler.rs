//! Candidate normalization and starvation accounting.
use super::{
    PackRequest, ScopedEntities, ScopedEntityPhase, SentRecordMeta,
    peer::{RecordUrgency, ResolvedRecord},
};
use crate::{CompletedTick, EntityKey};
use alloc::{collections::BTreeMap, vec::Vec};
use reelback_wire::{ComponentId, ViewMask};
/// Half the supplied weight at the reference radius, with a floor of one for starvation debt.
pub fn compute_base_relevance(distance_sq: u64, radius_sq: u64, weight: u32) -> u32 {
    let radius = u128::from(radius_sq.max(1));
    ((u128::from(weight) * radius / (radius + u128::from(distance_sq))) as u32).max(1)
}
/// Distance tiers in the same squared units as the spatial grid. Both upper bounds are inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DistanceSendRatePolicy {
    /// Full-rate range.
    pub near_dist_sq: u64,
    /// Outer edge of the middle range.
    pub mid_dist_sq: u64,
    /// Minimum ticks between middle-range sends.
    pub mid_interval_ticks: u16,
    /// Minimum ticks between far-range sends.
    pub far_interval_ticks: u16,
}
impl DistanceSendRatePolicy {
    /// Returns one for full rate. Zero intervals also mean full rate.
    #[must_use]
    pub fn interval_for_dist_sq(&self, dist_sq: u64) -> u16 {
        if dist_sq <= self.near_dist_sq {
            1
        } else if dist_sq <= self.mid_dist_sq {
            self.mid_interval_ticks.max(1)
        } else {
            self.far_interval_ticks.max(1)
        }
    }
}

/// One candidate entity-component submitted to [`PriorityAccumulator`] for this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityCandidate {
    /// Target entity.
    pub entity: EntityKey,
    /// Target component ID.
    pub component: ComponentId,
    /// Active observer [`ViewMask`].
    pub view: ViewMask,
    /// Single-tick base relevance (`>= 1`; e.g., from [`compute_base_relevance`]).
    pub base_relevance: u32,
    /// Scoped packers reject stale nonzero generations. Pass zero to bind the current one.
    /// ServerRoom always supplies the authoritative generation, ignoring this hint.
    pub spawn_gen: u64,
}

impl PriorityCandidate {
    /// Creates a candidate with `spawn_gen = 0` (automatically binds the active scoped generation).
    #[inline]
    #[must_use]
    pub const fn new(
        entity: EntityKey,
        component: ComponentId,
        view: ViewMask,
        base_relevance: u32,
    ) -> Self {
        Self {
            entity,
            component,
            view,
            base_relevance,
            spawn_gen: 0,
        }
    }

    /// Creates a candidate for a [`reelback_wire::TypedComponent`] handle (`spawn_gen = 0`).
    #[inline]
    #[must_use]
    pub fn typed<T: reelback_wire::ReplicateShadow>(
        entity: EntityKey,
        component: reelback_wire::TypedComponent<T>,
        view: ViewMask,
        base_relevance: u32,
    ) -> Self {
        Self::new(entity, component.id(), view, base_relevance)
    }

    /// Attaches an explicit per-peer AOI `spawn_gen` for direct [`crate::MtuStateDatagramPacker`] calls.
    #[inline]
    #[must_use]
    pub const fn with_spawn_gen(mut self, spawn_gen: u64) -> Self {
        self.spawn_gen = spawn_gen;
        self
    }
}

/// Scheduled candidate ordered by descending accumulated priority with deterministic tie-break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledRecord {
    /// Target entity.
    pub entity: EntityKey,
    /// Target component ID.
    pub component: ComponentId,
    /// Active observer [`ViewMask`].
    pub view: ViewMask,
    /// Per-peer AOI lifecycle generation copied from [`PriorityCandidate`].
    pub spawn_gen: u64,
    /// Current accumulated priority score (`base_relevance * ticks_unsent` saturating).
    pub accumulated_priority: u32,
    /// Consecutive ticks this record has waited to be sent (`>= 1`).
    pub ticks_unsent: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct AccumulatorEntry {
    min_interval: Option<u16>,
    last_sent_tick: Option<CompletedTick>,
    accumulated: u32,
    ticks_unsent: u32,
}

/// Anti-starvation per-peer priority accumulator (`Priority += BaseRelevance` each unsent tick).
///
/// Deduplicates repeated `(EntityKey, ComponentId)` candidates within one tick (taking maximum
/// `base_relevance` and conservative view intersection if conflicting) so one entity can never
/// double-accumulate or double-pack within a single tick. The packer applies send intervals
/// after deduplication, when both the broadcast tick and ACK state are available. The standalone
/// [Self::accumulate_and_rank] scorer has no clock and ignores intervals.
#[derive(Debug, Default, Clone)]
pub struct PriorityAccumulator {
    entries: BTreeMap<(EntityKey, ComponentId), AccumulatorEntry>,
    scratch: Vec<ScheduledRecord>,
    dedup_scratch: Vec<PriorityCandidate>,
}

impl PriorityAccumulator {
    /// Creates an empty priority accumulator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            scratch: Vec::new(),
            dedup_scratch: Vec::new(),
        }
    }

    /// Overrides the entity default for this component. Zero and one allow every tick.
    /// A near-to-far transition measures the longer interval from the last committed send
    /// (`last_sent_tick`), including a send at full rate. Changing the rate does not restart it.
    pub fn set_min_send_interval(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        min_interval_ticks: u16,
    ) {
        self.entries
            .entry((entity, component))
            .or_default()
            .min_interval = Some(min_interval_ticks.max(1));
    }

    /// Restores the entity default while preserving committed send history.
    pub fn clear_min_send_interval(&mut self, entity: EntityKey, component: ComponentId) {
        if let Some(entry) = self.entries.get_mut(&(entity, component)) {
            entry.min_interval = None;
        }
    }

    // Read the pending debt and committed clock in one map lookup. A host rewind
    // starts a new interval instead of holding the record until the old tick catches up.
    fn projection(
        &self,
        cand: PriorityCandidate,
        tick: CompletedTick,
        interval: u16,
    ) -> (u32, u32, bool) {
        let key = (cand.entity, cand.component);
        let Some(entry) = self.entries.get(&key) else {
            return (0, 0, false);
        };
        let cooling_down = entry.last_sent_tick.is_some_and(|last| {
            let interval = entry.min_interval.unwrap_or(interval);
            interval > 1
                && tick
                    .get()
                    .checked_sub(last.get())
                    .is_some_and(|elapsed| elapsed < u64::from(interval))
        });
        (entry.accumulated, entry.ticks_unsent, cooling_down)
    }

    /// Pre-reserves scratch scheduling capacity so warm ticks perform zero allocations.
    pub fn reserve_scratch(&mut self, capacity: usize) {
        if self.scratch.capacity() < capacity {
            self.scratch.reserve(capacity - self.scratch.len());
        }
        if self.dedup_scratch.capacity() < capacity {
            self.dedup_scratch
                .reserve(capacity - self.dedup_scratch.len());
        }
    }

    /// Deduplicates candidates by `(entity, component)`, accumulates `base_relevance` once per
    /// unique key, and returns a slice sorted in descending accumulated priority order
    /// (deterministic tie-break on `(EntityKey, ComponentId)`).
    pub fn accumulate_and_rank(&mut self, candidates: &[PriorityCandidate]) -> &[ScheduledRecord] {
        self.dedup_scratch.clear();
        self.dedup_scratch.extend_from_slice(candidates);
        dedup_candidates_in_place(&mut self.dedup_scratch);

        self.scratch.clear();
        for cand in &self.dedup_scratch {
            let key = (cand.entity, cand.component);
            let rel = cand.base_relevance.max(1);
            let entry = self.entries.entry(key).or_default();
            entry.accumulated = entry.accumulated.saturating_add(rel);
            entry.ticks_unsent = entry.ticks_unsent.saturating_add(1);
            self.scratch.push(ScheduledRecord {
                entity: cand.entity,
                component: cand.component,
                view: cand.view,
                spawn_gen: cand.spawn_gen,
                accumulated_priority: entry.accumulated,
                ticks_unsent: entry.ticks_unsent,
            });
        }
        self.scratch.sort_unstable_by(|a, b| {
            b.accumulated_priority
                .cmp(&a.accumulated_priority)
                .then_with(|| b.ticks_unsent.cmp(&a.ticks_unsent))
                .then_with(|| a.entity.cmp(&b.entity))
                .then_with(|| a.component.cmp(&b.component))
        });
        &self.scratch
    }

    /// Pre-warms a persistent map entry for `(entity, component)` so tight-MTU deferred ticks
    /// perform strictly zero heap allocations even on the first deferral.
    pub fn warm_entity(&mut self, entity: EntityKey, component: ComponentId) {
        self.entries.entry((entity, component)).or_default();
    }

    /// Commits one tick's starvation accumulation for deferred (unsent) candidates while resetting
    /// sent candidates to zero.
    pub(super) fn commit_deferred_and_sent(
        &mut self,
        ranked: &[RankedCandidate],
        tick: CompletedTick,
        sent_metas: &[SentRecordMeta],
    ) {
        for item in ranked {
            let cand = item.candidate;
            let key = (cand.entity, cand.component);
            let was_sent = sent_metas
                .iter()
                .any(|m| m.entity == cand.entity && m.component == cand.component);
            // A room override can apply even when this peer has no interval configured.
            let entry = self.entries.entry(key).or_default();
            if was_sent {
                entry.last_sent_tick = Some(tick);
                entry.accumulated = 0;
                entry.ticks_unsent = 0;
            } else {
                let rel = cand.base_relevance.max(1);
                entry.accumulated = entry.accumulated.saturating_add(rel);
                entry.ticks_unsent = entry.ticks_unsent.saturating_add(1);
            }
        }
    }

    /// Resets accumulated priority for `(entity, component)` once packed into an outbound datagram.
    pub fn mark_sent(&mut self, entity: EntityKey, component: ComponentId) {
        if let Some(entry) = self.entries.get_mut(&(entity, component)) {
            entry.accumulated = 0;
            entry.ticks_unsent = 0;
        }
    }

    /// Returns current `(accumulated_priority, ticks_unsent)` for diagnostics and testing.
    #[must_use]
    pub fn inspect(&self, entity: EntityKey, component: ComponentId) -> Option<(u32, u32)> {
        self.entries
            .get(&(entity, component))
            .map(|e| (e.accumulated, e.ticks_unsent))
    }

    /// Clears debt and send clocks for a new spawn generation, preserving configured intervals.
    pub fn reset_entity_scheduling(&mut self, entity: EntityKey) {
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));
        for (_, entry) in self.entries.range_mut(range) {
            entry.accumulated = 0;
            entry.ticks_unsent = 0;
            entry.last_sent_tick = None;
        }
    }

    /// Drops all accumulator entries belonging to an exited/despawned entity using
    /// a compound key range and no temporary allocation.
    pub fn clear_entity(&mut self, entity: EntityKey) {
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));
        while let Some((&key, _)) = self.entries.range(range.clone()).next() {
            self.entries.remove(&key);
        }
    }
}

/// Authorize each incarnation first, then intersect every duplicate before scheduling.
pub(super) fn normalize_candidates(
    out: &mut Vec<PriorityCandidate>,
    candidates: &[PriorityCandidate],
    scoped: Option<&ScopedEntities>,
) {
    out.clear();
    for mut cand in candidates.iter().copied() {
        if let Some(scope) = scoped {
            let (generation, view) = match scope.phase(cand.entity) {
                Some(ScopedEntityPhase::Active { spawn_gen, view }) => (spawn_gen, view),
                Some(ScopedEntityPhase::PendingSpawn { spawn_gen, view }) => (spawn_gen, view),
                _ => continue,
            };
            if cand.spawn_gen != 0 && cand.spawn_gen != generation {
                continue;
            }
            cand.spawn_gen = generation;
            cand.view = cand.view.intersection(view);
        }
        out.push(cand);
    }
    dedup_candidates_in_place(out);
}

fn dedup_candidates_in_place(cands: &mut Vec<PriorityCandidate>) {
    if cands.len() <= 1 {
        cands.retain(|c| c.view != ViewMask::NONE);
        return;
    }
    cands.sort_unstable_by(|a, b| {
        a.entity
            .cmp(&b.entity)
            .then_with(|| a.component.cmp(&b.component))
    });
    let mut write = 0usize;
    for read in 1..cands.len() {
        let Some(&next) = cands.get(read) else {
            break;
        };
        let same_key = cands
            .get(write)
            .is_some_and(|cur| cur.entity == next.entity && cur.component == next.component);
        if same_key {
            if let Some(cur) = cands.get_mut(write) {
                if next.base_relevance > cur.base_relevance {
                    cur.base_relevance = next.base_relevance;
                }
                if next.spawn_gen > cur.spawn_gen {
                    cur.spawn_gen = next.spawn_gen;
                }
                // Strict order-independent view intersection; disjoint views collapse to NONE
                // and are removed below so hidden fields are never leaked.
                cur.view = cur.view.intersection(next.view);
            }
        } else {
            write += 1;
            if write != read
                && let Some(dst) = cands.get_mut(write)
            {
                *dst = next;
            }
        }
    }
    cands.truncate(write + 1);
    cands.retain(|c| c.view != ViewMask::NONE);
}

#[derive(Debug)]
pub(super) struct RankedCandidate {
    pub record: ResolvedRecord,
    pub critical: bool,
    pub candidate: PriorityCandidate,
    group: u32,
    rank: (u32, u32),
    throttled: bool,
}

impl RankedCandidate {
    pub fn same_unit(&self, other: &Self) -> bool {
        self.group != 0 && self.group == other.group
    }
}

pub(super) fn rank_units(
    req: &PackRequest<'_>,
    candidates: &[PriorityCandidate],
    ranked: &mut Vec<RankedCandidate>,
) {
    ranked.clear();
    for &candidate in candidates {
        let Some(record) = req.peer.resolve_record(
            req.shadow,
            candidate.entity,
            candidate.component,
            candidate.view,
        ) else {
            continue;
        };
        let (group, interval) = (req.policy)(candidate.entity, candidate.component);
        let (score, ticks, throttled) = req.priority.projection(candidate, req.tick, interval);
        let critical = record.urgency == RecordUrgency::CriticalFence;
        ranked.push(RankedCandidate {
            candidate,
            group,
            record,
            critical,
            throttled,
            rank: (
                score.saturating_add(candidate.base_relevance.max(1)),
                ticks.saturating_add(1),
            ),
        });
    }
    if ranked.iter().any(|item| item.group != 0) {
        ranked.sort_unstable_by_key(|item| item.group);
        for unit in ranked.chunk_by_mut(RankedCandidate::same_unit) {
            let wait = unit.iter().any(|item| item.throttled);
            let critical = unit.iter().any(|item| item.critical);
            if let Some(best) = unit.iter().map(|item| item.rank).max() {
                for item in unit {
                    item.rank = best;
                    item.critical = critical;
                    item.throttled = wait;
                }
            }
        }
    }
    ranked.retain(|item| item.critical || !item.throttled);
    ranked.sort_unstable_by_key(|item| {
        (
            !item.critical,
            core::cmp::Reverse(item.rank),
            item.group,
            item.candidate.entity,
            item.candidate.component,
        )
    });
}
