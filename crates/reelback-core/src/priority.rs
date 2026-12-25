//! Bandwidth-budgeted `PriorityAccumulator`, MTU-bounded state datagram packing, and
//! ACK-confirmed per-peer `ScopedEntities` Spawn/Despawn lifecycle tracking (M4.1, ADR-0004/0005).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Bound;

use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentId, DecodeError, EncodeError, SchemaTable,
    StateEncoding, ViewMask, decode_component, validate_component_delta_without_baseline,
};

use crate::identity::{EntityKey, NetworkEntityId, PeerId};
use crate::replication::{
    MAX_RECORDS_PER_STATE_BATCH, PeerReplicationState, ReplicationError, SentRecordMeta,
    ShadowTable,
};
use crate::timeline::CompletedTick;

/// Wire tag byte identifying a packed M4 state batch datagram on `Lane::UnreliableFast`.
pub const WIRE_TAG_STATE_BATCH: u8 = 0x53; // 'S'
/// Fixed byte header size of a packed state batch:
/// `[tag: u8 (1), record_count: u8 (1), batch_id: u32 (4), tick: u64 (8)] = 14 bytes`.
pub const STATE_BATCH_HEADER_BYTES: usize = 14;
/// Per-record fixed prefix inside a packed state batch:
/// `[net_id: u64 (8), spawn_incarnation: u32 (4), spawn_gen: u64 (8), comp_id: u64 (8), base_rev: u64 (8), record_rev: u64 (8), view_mask: u8 (1), payload_len: u16 (2)] = 47 bytes`.
pub const STATE_RECORD_PREFIX_BYTES: usize = 47;
/// Maximum encoded payload length for a single component record inside a fast state datagram.
pub const MAX_SINGLE_RECORD_BYTES: usize = 1200;

/// Lifecycle phase of an entity within one peer's AOI scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedEntityPhase {
    /// Entity entered peer AOI; Spawn notification must be delivered until ACKed at `spawn_gen`.
    PendingSpawn {
        /// Monotonic per-peer lifecycle generation rejecting stale ACKs across re-entry.
        spawn_gen: u64,
        /// Current observer [`ViewMask`].
        view: ViewMask,
    },
    /// Spawn was acknowledged by the peer; eligible for residual delta state replication.
    Active {
        /// Confirmed lifecycle generation.
        spawn_gen: u64,
        /// Current observer [`ViewMask`].
        view: ViewMask,
    },
    /// Entity exited peer AOI (or despawned); Despawn must be delivered until ACKed at `spawn_gen`.
    PendingDespawn {
        /// Lifecycle generation being torn down.
        spawn_gen: u64,
    },
}

/// Lifecycle control command emitted by [`ScopedEntities`] until confirmed by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeLifecycleCmd {
    /// Instruct client to materialize `entity` under `view` at generation `spawn_gen`.
    Spawn {
        /// Target replicated entity.
        entity: EntityKey,
        /// Monotonic per-peer lifecycle generation.
        spawn_gen: u64,
        /// Initial observer view mask.
        view: ViewMask,
    },
    /// Instruct client to despawn/quarantine `entity` for generation `spawn_gen`.
    Despawn {
        /// Target replicated entity.
        entity: EntityKey,
        /// Lifecycle generation being removed.
        spawn_gen: u64,
    },
}

/// Per-peer ACK-tracked entity scope table preventing dropped Spawn/Despawn ghosts (ADR-0005).
#[derive(Debug, Default, Clone)]
pub struct ScopedEntities {
    entries: BTreeMap<EntityKey, ScopedEntityPhase>,
    exit_scratch: Vec<EntityKey>,
    visible_keys_scratch: Vec<EntityKey>,
    next_spawn_gen: u64,
}

impl ScopedEntities {
    /// Creates an empty per-peer scope tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            exit_scratch: Vec::new(),
            visible_keys_scratch: Vec::new(),
            next_spawn_gen: 1,
        }
    }

    /// Pre-reserves exit & visible-key reconciliation scratch capacities so warm
    /// [`Self::sync_visible`] calls perform zero heap allocations.
    pub fn reserve_scratch(&mut self, capacity: usize) {
        if self.exit_scratch.capacity() < capacity {
            self.exit_scratch
                .reserve(capacity - self.exit_scratch.len());
        }
        if self.visible_keys_scratch.capacity() < capacity {
            self.visible_keys_scratch
                .reserve(capacity - self.visible_keys_scratch.len());
        }
    }

    /// Clears all tracked entities (e.g. on peer disconnect/reset).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.exit_scratch.clear();
        self.visible_keys_scratch.clear();
    }

    fn alloc_spawn_gen(&mut self) -> u64 {
        let g = self.next_spawn_gen.max(1);
        self.next_spawn_gen = g.saturating_add(1);
        g
    }

    /// Number of tracked entities across all phases (`PendingSpawn`, `Active`, `PendingDespawn`).
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entities are currently tracked for this peer.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the current lifecycle phase of `entity`, if tracked.
    #[inline]
    #[must_use]
    pub fn phase(&self, entity: EntityKey) -> Option<ScopedEntityPhase> {
        self.entries.get(&entity).copied()
    }

    /// Returns the active observer [`ViewMask`] if `entity` is `PendingSpawn` or `Active`.
    #[inline]
    #[must_use]
    pub fn visible_view(&self, entity: EntityKey) -> Option<ViewMask> {
        match self.entries.get(&entity)? {
            ScopedEntityPhase::PendingSpawn { view, .. }
            | ScopedEntityPhase::Active { view, .. } => Some(*view),
            ScopedEntityPhase::PendingDespawn { .. } => None,
        }
    }

    /// Marks `entity` as visible under `view`, transitioning to `PendingSpawn` on new entry or
    /// updating `view` in-place when already visible. Reserved upper `ViewMask` bits (`0xF0`) are
    /// masked out defensively so only valid 4-bit views can enter scope.
    pub fn on_enter_or_update(&mut self, entity: EntityKey, view: ViewMask) -> u64 {
        let view = ViewMask(view.0 & ViewMask::ALL.0);
        match self.entries.get_mut(&entity) {
            Some(ScopedEntityPhase::PendingSpawn {
                spawn_gen,
                view: cur_view,
            })
            | Some(ScopedEntityPhase::Active {
                spawn_gen,
                view: cur_view,
            }) => {
                *cur_view = view;
                *spawn_gen
            }
            Some(ScopedEntityPhase::PendingDespawn { .. }) | None => {
                let spawn_gen = self.alloc_spawn_gen();
                self.entries
                    .insert(entity, ScopedEntityPhase::PendingSpawn { spawn_gen, view });
                spawn_gen
            }
        }
    }

    /// Marks `entity` as exited from peer AOI, transitioning to `PendingDespawn` until ACKed.
    pub fn on_exit(&mut self, entity: EntityKey) -> Option<u64> {
        match self.entries.get(&entity).copied() {
            Some(ScopedEntityPhase::PendingSpawn { spawn_gen, .. })
            | Some(ScopedEntityPhase::Active { spawn_gen, .. }) => {
                self.entries
                    .insert(entity, ScopedEntityPhase::PendingDespawn { spawn_gen });
                Some(spawn_gen)
            }
            Some(ScopedEntityPhase::PendingDespawn { spawn_gen }) => Some(spawn_gen),
            None => None,
        }
    }

    /// Reconciles the complete current visible `(entity, view)` list against tracked entries:
    /// enters/updates all entities in `visible`, and marks any previously visible entity absent
    /// from `visible` as `PendingDespawn`.
    ///
    /// Sorts visible keys into a reused scratch buffer and performs a linear two-pointer merge
    /// against the sorted `entries` map (`O(N log N)` worst-case, zero heap allocations once
    /// warmed, eliminating `O(N^2)` per-peer steady-state scans).
    pub fn sync_visible(&mut self, visible: &[(EntityKey, ViewMask)]) {
        self.exit_scratch.clear();
        self.visible_keys_scratch.clear();
        for &(e, _) in visible {
            self.visible_keys_scratch.push(e);
        }
        self.visible_keys_scratch.sort_unstable();
        self.visible_keys_scratch.dedup();

        let mut vis_idx = 0usize;
        for (&ent, &phase) in &self.entries {
            if !matches!(
                phase,
                ScopedEntityPhase::PendingSpawn { .. } | ScopedEntityPhase::Active { .. }
            ) {
                continue;
            }
            while let Some(&vk) = self.visible_keys_scratch.get(vis_idx) {
                if vk < ent {
                    vis_idx += 1;
                } else {
                    break;
                }
            }
            if self.visible_keys_scratch.get(vis_idx) != Some(&ent) {
                self.exit_scratch.push(ent);
            }
        }
        let mut idx = 0usize;
        while let Some(&ent) = self.exit_scratch.get(idx) {
            idx += 1;
            let _ = self.on_exit(ent);
        }
        for &(ent, view) in visible {
            let _ = self.on_enter_or_update(ent, view);
        }
    }

    /// Iterates over all unacknowledged `Spawn` and `Despawn` commands in deterministic `EntityKey`
    /// order so callers can filter out already-transmitted commands before applying count/byte caps.
    pub fn iter_pending_commands(&self) -> impl Iterator<Item = ScopeLifecycleCmd> + '_ {
        self.iter_pending_commands_from(None)
    }

    /// Iterates over all unacknowledged `Spawn` and `Despawn` commands starting strictly after
    /// `after` and wrapping around in deterministic `EntityKey` order, preventing starvation when
    /// low-key entities flap rapidly under tight `max_lifecycle_cmds_per_tick` caps.
    pub fn iter_pending_commands_from(
        &self,
        after: Option<EntityKey>,
    ) -> impl Iterator<Item = ScopeLifecycleCmd> + '_ {
        let map_entry = |(&entity, &phase): (&EntityKey, &ScopedEntityPhase)| match phase {
            ScopedEntityPhase::PendingSpawn { spawn_gen, view } => Some(ScopeLifecycleCmd::Spawn {
                entity,
                spawn_gen,
                view,
            }),
            ScopedEntityPhase::PendingDespawn { spawn_gen } => {
                Some(ScopeLifecycleCmd::Despawn { entity, spawn_gen })
            }
            ScopedEntityPhase::Active { .. } => None,
        };
        let (tail, head) = match after {
            Some(cursor) => (
                self.entries
                    .range((Bound::Excluded(cursor), Bound::Unbounded)),
                Some(
                    self.entries
                        .range((Bound::Unbounded, Bound::Included(cursor))),
                ),
            ),
            None => (self.entries.range(..), None),
        };
        tail.chain(head.into_iter().flatten()).filter_map(map_entry)
    }

    /// Removes a `PendingDespawn` entry that was never transmitted to the peer (e.g. an entity
    /// entered `PendingSpawn` and exited before any `Spawn` or prior generation was ever sent).
    pub fn cancel_unsent_despawn(&mut self, entity: EntityKey) -> bool {
        if matches!(
            self.entries.get(&entity),
            Some(ScopedEntityPhase::PendingDespawn { .. })
        ) {
            self.entries.remove(&entity);
            true
        } else {
            false
        }
    }

    /// Collects unacknowledged `Spawn` and `Despawn` commands into caller-reused `out`
    /// (deterministic `EntityKey` order, up to `max_cmds`).
    pub fn collect_pending_commands(&self, out: &mut Vec<ScopeLifecycleCmd>, max_cmds: usize) {
        out.clear();
        for cmd in self.iter_pending_commands().take(max_cmds) {
            out.push(cmd);
        }
    }

    /// Confirms client receipt of `Spawn(entity, spawn_gen)`, promoting it to `Active` ONLY if
    /// `spawn_gen` still matches.
    pub fn confirm_spawn_acked(&mut self, entity: EntityKey, spawn_gen: u64) -> bool {
        if let Some(ScopedEntityPhase::PendingSpawn {
            spawn_gen: cur_gen,
            view,
        }) = self.entries.get(&entity).copied()
            && cur_gen == spawn_gen
        {
            self.entries
                .insert(entity, ScopedEntityPhase::Active { spawn_gen, view });
            return true;
        }
        false
    }

    /// Confirms client receipt of `Despawn(entity, spawn_gen)`, removing the entry ONLY if
    /// `spawn_gen` still matches (stale ACKs after re-entry are rejected).
    pub fn confirm_despawn_acked(&mut self, entity: EntityKey, spawn_gen: u64) -> bool {
        if let Some(ScopedEntityPhase::PendingDespawn { spawn_gen: cur_gen }) =
            self.entries.get(&entity).copied()
            && cur_gen == spawn_gen
        {
            self.entries.remove(&entity);
            return true;
        }
        false
    }

    /// Iterates over all entities currently visible (`PendingSpawn` or `Active`) with their `ViewMask`.
    pub fn iter_visible(&self) -> impl Iterator<Item = (EntityKey, ViewMask, bool)> + '_ {
        self.entries
            .iter()
            .filter_map(|(&entity, &phase)| match phase {
                ScopedEntityPhase::PendingSpawn { view, .. } => Some((entity, view, false)),
                ScopedEntityPhase::Active { view, .. } => Some((entity, view, true)),
                ScopedEntityPhase::PendingDespawn { .. } => None,
            })
    }
}

/// Deterministic integer fixed-point relevance scorer (`1_000` = `1.0x` baseline priority).
#[inline]
#[must_use]
pub const fn compute_base_relevance(
    distance_sq: u64,
    enter_radius_sq: u64,
    speed_sq_q: u64,
    facing_dot_permille: i16,
    is_owner: bool,
) -> u32 {
    let radius_sq = if enter_radius_sq == 0 {
        1u128
    } else {
        enter_radius_sq as u128
    };
    let d_sq = distance_sq as u128;
    let dist_factor = if d_sq >= radius_sq * 4 {
        250u128
    } else {
        let num = radius_sq * 2000;
        let den = radius_sq + d_sq;
        let q = num / den;
        if q < 250 { 250 } else { q }
    };

    let vel_boost = if speed_sq_q > 800 {
        800u128
    } else {
        speed_sq_q as u128
    };

    let clamped_dot = if facing_dot_permille < -1000 {
        -1000i32
    } else if facing_dot_permille > 1000 {
        1000i32
    } else {
        facing_dot_permille as i32
    };
    let facing_permille = (1000 + (clamped_dot / 4)) as u128;

    let mut score = ((dist_factor + vel_boost) * facing_permille) / 1000;
    if is_owner {
        score *= 2;
    }
    if score == 0 {
        1
    } else if score > (u32::MAX as u128) {
        u32::MAX
    } else {
        score as u32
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
    /// Per-peer AOI lifecycle generation (`0` for standalone unscoped packing; `>= 1` in `ServerRoom`).
    pub spawn_gen: u64,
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
    accumulated: u32,
    ticks_unsent: u32,
}

/// Anti-starvation per-peer priority accumulator (`Priority += BaseRelevance` each unsent tick).
///
/// Deduplicates repeated `(EntityKey, ComponentId)` candidates within one tick (taking maximum
/// `base_relevance` and conservative view intersection if conflicting) so one entity can never
/// double-accumulate or double-pack within a single tick.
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

    /// Ranks already-deduplicated candidates by projected priority `(stored + base_relevance)`
    /// WITHOUT mutating stored starvation debt yet (used for two-phase send-then-commit).
    fn preview_rank(&mut self, unique_candidates: &[PriorityCandidate]) -> &[ScheduledRecord] {
        self.scratch.clear();
        for cand in unique_candidates {
            let key = (cand.entity, cand.component);
            let rel = cand.base_relevance.max(1);
            let existing = self.entries.get(&key).copied().unwrap_or_default();
            self.scratch.push(ScheduledRecord {
                entity: cand.entity,
                component: cand.component,
                view: cand.view,
                spawn_gen: cand.spawn_gen,
                accumulated_priority: existing.accumulated.saturating_add(rel),
                ticks_unsent: existing.ticks_unsent.saturating_add(1),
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

    /// Commits one tick's starvation accumulation for deferred (unsent) candidates while resetting
    /// sent candidates to zero.
    fn commit_deferred_and_sent(
        &mut self,
        unique_candidates: &[PriorityCandidate],
        sent_metas: &[SentRecordMeta],
    ) {
        for cand in unique_candidates {
            let key = (cand.entity, cand.component);
            let was_sent = sent_metas
                .iter()
                .any(|m| m.entity == cand.entity && m.component == cand.component);
            if was_sent {
                if let Some(entry) = self.entries.get_mut(&key) {
                    entry.accumulated = 0;
                    entry.ticks_unsent = 0;
                }
            } else {
                let rel = cand.base_relevance.max(1);
                let entry = self.entries.entry(key).or_default();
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

    /// Drops all accumulator entries belonging to an exited/despawned entity in `O(log N + K)`
    /// via compound key range scanning rather than scanning all unrelated entities.
    pub fn clear_entity(&mut self, entity: EntityKey) {
        let mut to_remove = Vec::new();
        for (&key, _) in self
            .entries
            .range((entity, ComponentId(0))..=(entity, ComponentId(u64::MAX)))
        {
            to_remove.push(key);
        }
        for key in to_remove {
            self.entries.remove(&key);
        }
    }
}

fn dedup_candidates_in_place(cands: &mut Vec<PriorityCandidate>) {
    // Strip invalid upper reserved ViewMask bits (`0xF0`) fail-closed before intersection.
    for c in cands.iter_mut() {
        if !c.view.is_valid() {
            c.view = ViewMask::NONE;
        }
    }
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
                cur.view = ViewMask(cur.view.0 & next.view.0);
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

/// Summary of one MTU-bounded state batch datagram produced by [`MtuStateDatagramPacker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedBatchSummary {
    /// Monotonic batch ID registered in `PeerReplicationState` (`0` if zero records were packed).
    pub batch_id: u32,
    /// Number of component records packed into the datagram (`0..=64`).
    pub record_count: usize,
    /// Total datagram byte length written into the caller buffer (`<= max_unreliable_payload`).
    pub bytes_written: usize,
    /// Number of dirty candidates deferred to a future tick due to MTU or 64-record cap.
    pub deferred_count: usize,
    /// Number of single records whose encoded size exceeded even an empty datagram at this MTU.
    pub oversized_count: usize,
}

/// Telemetry tuple retained for one prepared record until [`MtuStateDatagramPacker::commit_prepared`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedRecordTelemetry {
    /// Replicated component ID.
    pub component: ComponentId,
    /// Wire encoding mode selected.
    pub encoding: StateEncoding,
    /// Exact payload bits written.
    pub bits_written: u32,
}

/// Reusable zero-allocation MTU-bounded datagram packer combining [`PriorityAccumulator`],
/// [`ShadowTable`], and [`PeerReplicationState`] (M4.1).
///
/// Supports both one-step [`Self::pack_for_peer`] and two-phase [`Self::prepare_for_peer`] +
/// [`Self::commit_prepared`] so transport `WouldBlock` backpressure never resets priority debt
/// or burns `SentBatchRing` slots.
#[derive(Debug, Default)]
pub struct MtuStateDatagramPacker {
    metas_scratch: Vec<SentRecordMeta>,
    telemetry_scratch: Vec<PreparedRecordTelemetry>,
    candidates_scratch: Vec<PriorityCandidate>,
    prepared_binding: Option<(PeerId, u32)>,
    deferred_ready: bool,
}

impl MtuStateDatagramPacker {
    /// Creates a reusable packer with pre-allocated 64-record metadata scratch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            metas_scratch: Vec::with_capacity(MAX_RECORDS_PER_STATE_BATCH),
            telemetry_scratch: Vec::with_capacity(MAX_RECORDS_PER_STATE_BATCH),
            candidates_scratch: Vec::new(),
            prepared_binding: None,
            deferred_ready: false,
        }
    }

    /// Pre-reserves candidate scratch buffer so warm ticks perform zero heap allocations.
    pub fn reserve_candidates(&mut self, capacity: usize) {
        if self.candidates_scratch.capacity() < capacity {
            self.candidates_scratch
                .reserve(capacity - self.candidates_scratch.len());
        }
    }

    /// Telemetry records captured during the most recent [`Self::prepare_for_peer`] call.
    #[inline]
    #[must_use]
    pub fn prepared_telemetry(&self) -> &[PreparedRecordTelemetry] {
        &self.telemetry_scratch
    }

    /// Phase 1 (non-committing): deduplicates dirty candidates, encodes highest-priority records
    /// into `out_buf` within `max_unreliable_payload`, and stamps `peer.peek_next_batch_id()`
    /// WITHOUT mutating `peer`'s `SentBatchRing` or resetting `priority` yet.
    ///
    /// Call [`Self::commit_prepared`] once the transport accepts the datagram,
    /// [`Self::commit_deferred_only`] when `record_count == 0 && deferred_count > 0`, or
    /// [`Self::discard_prepared`] if `try_send` rejects with `WouldBlock`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_for_peer(
        &mut self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        peer: &PeerReplicationState,
        priority: &mut PriorityAccumulator,
        candidates: &[PriorityCandidate],
        tick: CompletedTick,
        max_unreliable_payload: usize,
        out_buf: &mut [u8],
    ) -> Result<PackedBatchSummary, ReplicationError> {
        self.prepared_binding = None;
        self.deferred_ready = false;
        self.metas_scratch.clear();
        self.telemetry_scratch.clear();
        self.candidates_scratch.clear();

        // 1. Deduplicate ALL candidates and intersect repeated `(entity, component)` ViewMasks
        //    BEFORE filtering by `needs_send` so a clean `PUBLIC` candidate paired with a dirty
        //    `OWNER` candidate always intersects to `NONE` regardless of ACK history!
        for &cand in candidates {
            if !cand.view.is_valid() {
                return Err(ReplicationError::Encode(EncodeError::InvalidSchema));
            }
            self.candidates_scratch.push(cand);
        }
        dedup_candidates_in_place(&mut self.candidates_scratch);
        self.candidates_scratch.retain(|cand| {
            cand.view != ViewMask::NONE
                && peer.needs_send(shadow, cand.entity, cand.component, cand.view)
        });
        if self.candidates_scratch.is_empty() {
            return Ok(PackedBatchSummary {
                batch_id: 0,
                record_count: 0,
                bytes_written: 0,
                deferred_count: 0,
                oversized_count: 0,
            });
        }

        let mtu = max_unreliable_payload.min(out_buf.len());
        if mtu < STATE_BATCH_HEADER_BYTES {
            self.deferred_ready = true;
            let count = self.candidates_scratch.len();
            return Ok(PackedBatchSummary {
                batch_id: 0,
                record_count: 0,
                bytes_written: 0,
                deferred_count: count,
                oversized_count: count,
            });
        }

        // 2. Preview priority ranking without mutating debt until transport accepts the packet.
        let ranked_len = priority.preview_rank(&self.candidates_scratch).len();

        // 3. Pack highest-priority records within MTU & 64-record limits.
        let mut cursor = STATE_BATCH_HEADER_BYTES;
        let max_single_budget = mtu.saturating_sub(STATE_BATCH_HEADER_BYTES);
        let mut rec_buf = [0u8; MAX_SINGLE_RECORD_BYTES];
        let mut deferred = 0usize;
        let mut oversized = 0usize;

        for rank_idx in 0..ranked_len {
            let Some(&sched) = priority.scratch.get(rank_idx) else {
                break;
            };
            let remaining = mtu.saturating_sub(cursor);
            if self.metas_scratch.len() >= MAX_RECORDS_PER_STATE_BATCH {
                deferred += ranked_len - rank_idx;
                break;
            }
            if remaining <= STATE_RECORD_PREFIX_BYTES {
                if max_single_budget <= STATE_RECORD_PREFIX_BYTES {
                    oversized += ranked_len - rank_idx;
                }
                deferred += ranked_len - rank_idx;
                break;
            }

            let mut writer = BitWriter::new(&mut rec_buf);
            let encoded = peer.encode_component_for_peer(
                shadow,
                schemas,
                sched.entity,
                sched.component,
                sched.view,
                &mut writer,
            );
            let (encoding, meta) = match encoded {
                Ok(pair) => pair,
                Err(ReplicationError::Encode(EncodeError::BufferFull)) => {
                    deferred += 1;
                    oversized += 1;
                    continue;
                }
                Err(e) => {
                    self.discard_prepared();
                    return Err(e);
                }
            };
            let bits_written = writer.bits_written() as u32;
            let payload_len = match writer.finish() {
                Ok(len) => len,
                Err(e) => {
                    self.discard_prepared();
                    return Err(e.into());
                }
            };
            let total_rec_bytes = STATE_RECORD_PREFIX_BYTES.saturating_add(payload_len);
            if total_rec_bytes > max_single_budget || payload_len > usize::from(u16::MAX) {
                deferred += 1;
                oversized += 1;
                continue;
            }
            if total_rec_bytes > remaining {
                deferred += 1;
                continue;
            }

            let prefix_end = cursor + STATE_RECORD_PREFIX_BYTES;
            let payload_end = prefix_end + payload_len;
            if let Some(dst) = out_buf.get_mut(cursor..prefix_end) {
                let mut p = [0u8; STATE_RECORD_PREFIX_BYTES];
                p[0..8].copy_from_slice(&sched.entity.network_id.get().to_le_bytes());
                p[8..12].copy_from_slice(&sched.entity.spawn_incarnation.to_le_bytes());
                p[12..20].copy_from_slice(&sched.spawn_gen.to_le_bytes());
                p[20..28].copy_from_slice(&sched.component.0.to_le_bytes());
                p[28..36].copy_from_slice(&meta.base_rev.to_le_bytes());
                p[36..44].copy_from_slice(&meta.rev.to_le_bytes());
                p[44] = sched.view.0;
                p[45..47].copy_from_slice(&(payload_len as u16).to_le_bytes());
                dst.copy_from_slice(&p);
            }
            if let (Some(dst), Some(src)) = (
                out_buf.get_mut(prefix_end..payload_end),
                rec_buf.get(..payload_len),
            ) {
                dst.copy_from_slice(src);
            }
            cursor = payload_end;
            self.metas_scratch.push(meta);
            self.telemetry_scratch.push(PreparedRecordTelemetry {
                component: sched.component,
                encoding,
                bits_written,
            });
        }

        if self.metas_scratch.is_empty() {
            self.deferred_ready = deferred > 0;
            return Ok(PackedBatchSummary {
                batch_id: 0,
                record_count: 0,
                bytes_written: 0,
                deferred_count: deferred,
                oversized_count: oversized,
            });
        }

        let batch_id = peer.peek_next_batch_id();
        let record_count = self.metas_scratch.len();
        if let Some(hdr) = out_buf.get_mut(0..STATE_BATCH_HEADER_BYTES) {
            let mut h = [0u8; STATE_BATCH_HEADER_BYTES];
            h[0] = WIRE_TAG_STATE_BATCH;
            h[1] = record_count as u8;
            h[2..6].copy_from_slice(&batch_id.to_le_bytes());
            h[6..14].copy_from_slice(&tick.get().to_le_bytes());
            hdr.copy_from_slice(&h);
        }
        self.prepared_binding = Some((peer.peer(), batch_id));
        self.deferred_ready = true;

        Ok(PackedBatchSummary {
            batch_id,
            record_count,
            bytes_written: cursor,
            deferred_count: deferred,
            oversized_count: oversized,
        })
    }

    /// Phase 2 (commit): verifies that `(peer.peer(), peer.peek_next_batch_id())` still matches
    /// the prepared datagram, registers the batch in `peer`'s `SentBatchRing`, resets sent record
    /// priority, and commits one tick of starvation debt for deferred records.
    pub fn commit_prepared(
        &mut self,
        peer: &mut PeerReplicationState,
        priority: &mut PriorityAccumulator,
    ) -> Result<u32, ReplicationError> {
        let Some((expected_peer, expected_batch_id)) = self.prepared_binding else {
            return Ok(0);
        };
        if peer.peer() != expected_peer || peer.peek_next_batch_id() != expected_batch_id {
            self.discard_prepared();
            return Err(ReplicationError::PreparedBatchMismatch);
        }
        let batch_id = peer.record_sent_batch_slice(&self.metas_scratch)?;
        priority.commit_deferred_and_sent(&self.candidates_scratch, &self.metas_scratch);
        self.prepared_binding = None;
        self.deferred_ready = false;
        self.metas_scratch.clear();
        Ok(batch_id)
    }

    /// Phase 2 (zero-record deferred tick): when [`Self::prepare_for_peer`] packed zero records
    /// because all dirty candidates exceeded the current MTU, commits one tick of priority debt
    /// without consuming a `SentBatchRing` slot.
    pub fn commit_deferred_only(&mut self, priority: &mut PriorityAccumulator) {
        if self.deferred_ready && self.prepared_binding.is_none() {
            priority.commit_deferred_and_sent(&self.candidates_scratch, &[]);
            self.deferred_ready = false;
            self.candidates_scratch.clear();
        }
    }

    /// Phase 2 (abort): clears prepared metadata after transport backpressure without resetting
    /// priority or consuming a `SentBatchRing` slot.
    pub fn discard_prepared(&mut self) {
        self.prepared_binding = None;
        self.deferred_ready = false;
        self.metas_scratch.clear();
        self.telemetry_scratch.clear();
        self.candidates_scratch.clear();
    }

    /// Convenience one-step pack + commit for standalone callers (immediately commits batch &
    /// invokes `on_record_encoded(component, encoding, bits_written)`).
    #[allow(clippy::too_many_arguments)]
    pub fn pack_for_peer(
        &mut self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        peer: &mut PeerReplicationState,
        priority: &mut PriorityAccumulator,
        candidates: &[PriorityCandidate],
        tick: CompletedTick,
        max_unreliable_payload: usize,
        out_buf: &mut [u8],
        mut on_record_encoded: impl FnMut(ComponentId, StateEncoding, u32),
    ) -> Result<PackedBatchSummary, ReplicationError> {
        let mut summary = self.prepare_for_peer(
            shadow,
            schemas,
            peer,
            priority,
            candidates,
            tick,
            max_unreliable_payload,
            out_buf,
        )?;
        if summary.record_count > 0 {
            summary.batch_id = self.commit_prepared(peer, priority)?;
            for t in &self.telemetry_scratch {
                on_record_encoded(t.component, t.encoding, t.bits_written);
            }
        } else if summary.deferred_count > 0 {
            self.commit_deferred_only(priority);
        }
        Ok(summary)
    }
}

/// Decoded header metadata of an incoming state batch datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedBatchHeader {
    /// Sender batch identifier (echoed back in `FastAckMessage::StateAck`).
    pub batch_id: u32,
    /// Authoritative simulation tick of this batch.
    pub tick: CompletedTick,
    /// Number of component records declared in the datagram (`1..=64`).
    pub record_count: u8,
}

/// Per-record decode outcome produced by [`decode_state_batch_datagram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedRecordAction {
    /// Component decoded cleanly into staged words.
    Applied(StateEncoding),
    /// Record used delta encoding (`FieldMask`/`Residual`) while client lacked `base_rev`.
    MissingBaseline,
}

/// Sink decision returned by [`StateBatchSink::on_record`] controlling `StateAck::applied_mask`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordApplyOutcome {
    /// Record materialized new or upgraded state; set bit in `StateAck::applied_mask`.
    Applied,
    /// Record was an idempotent duplicate of already-materialized state; set bit in `StateAck::applied_mask`.
    AlreadyMaterialized,
    /// Record was rejected (unspawned entity, stale `spawn_gen`, stale `rev`, or `MissingBaseline`);
    /// MUST NOT set bit in `StateAck::applied_mask`.
    Rejected,
}

#[derive(Debug, Clone, Copy)]
struct StagedRecord {
    rec_idx: usize,
    entity: EntityKey,
    spawn_gen: u64,
    component: ComponentId,
    record_rev: u64,
    view: ViewMask,
    action: DecodedRecordAction,
    word_start: usize,
    word_len: usize,
}

/// Reusable scratch buffers for zero-allocation, whole-batch atomic [`decode_state_batch_datagram`].
#[derive(Debug, Default, Clone)]
pub struct StateBatchDecodeScratch {
    /// Reusable per-record decoded word buffer.
    pub decoded_words: Vec<u32>,
    /// Reusable baseline word copy buffer.
    pub baseline_words: Vec<u32>,
    /// Flat word arena staging all decoded records until the entire datagram validates cleanly.
    staged_words: Vec<u32>,
    /// Metadata staging all decoded records until the entire datagram validates cleanly.
    staged_records: Vec<StagedRecord>,
}

impl StateBatchDecodeScratch {
    /// Creates reusable decode scratch pre-sized for `max_words` per component (64 records max).
    #[must_use]
    pub fn with_capacity(max_words: usize) -> Self {
        Self {
            decoded_words: Vec::with_capacity(max_words),
            baseline_words: Vec::with_capacity(max_words),
            staged_words: Vec::with_capacity(max_words.saturating_mul(MAX_RECORDS_PER_STATE_BATCH)),
            staged_records: Vec::with_capacity(MAX_RECORDS_PER_STATE_BATCH),
        }
    }
}

/// Callback sink invoked per record during [`decode_state_batch_datagram`].
///
/// Whole-batch atomic: [`Self::on_record`] is ONLY invoked after every record in the datagram
/// passes framing, wire-gate, trailing-data, and `BudgetTracker` checks.
pub trait StateBatchSink {
    /// Copies the cached client baseline words for `(entity, component)` at `base_rev` into
    /// `out_words`, returning `true` if present or `false` if missing/evicted locally.
    fn load_baseline(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        base_rev: u64,
        out_words: &mut Vec<u32>,
    ) -> bool;

    /// Receives one validated (or baseline-missing) component record from the batch and returns
    /// whether this record's bit should be set in `StateAck::applied_mask`.
    #[allow(clippy::too_many_arguments)]
    fn on_record(
        &mut self,
        batch_id: u32,
        entity: EntityKey,
        spawn_gen: u64,
        component: ComponentId,
        record_rev: u64,
        view: ViewMask,
        tick: CompletedTick,
        action: DecodedRecordAction,
        decoded_words: &[u32],
    ) -> RecordApplyOutcome;
}

/// Decodes an MTU-packed state batch datagram produced by [`MtuStateDatagramPacker`], returning
/// `(DecodedBatchHeader, applied_mask)` for immediate `FastAckMessage::StateAck` emission.
///
/// Atomic on error: if any record fails wire validation, budget checks, or trailing-data checks,
/// returns `Err(...)` with zero invocations of [`StateBatchSink::on_record`].
/// Performs zero heap allocations on warm paths once `scratch` is warmed/pre-sized.
pub fn decode_state_batch_datagram(
    schemas: &SchemaTable,
    datagram: &[u8],
    budget: &mut BudgetTracker,
    scratch: &mut StateBatchDecodeScratch,
    sink: &mut impl StateBatchSink,
) -> Result<(DecodedBatchHeader, u64), DecodeError> {
    budget.check_datagram_len(datagram.len())?;
    budget.charge_message()?;
    if datagram.len() < STATE_BATCH_HEADER_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    let tag = *datagram.first().ok_or(DecodeError::UnexpectedEof)?;
    if tag != WIRE_TAG_STATE_BATCH {
        return Err(DecodeError::SchemaMismatch);
    }
    let record_count = *datagram.get(1).ok_or(DecodeError::UnexpectedEof)?;
    if record_count == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    if usize::from(record_count) > MAX_RECORDS_PER_STATE_BATCH {
        return Err(DecodeError::BudgetExceeded);
    }
    let batch_id = read_u32_le(datagram, 2)?;
    if batch_id == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    let tick = CompletedTick(read_u64_le(datagram, 6)?);
    let header = DecodedBatchHeader {
        batch_id,
        tick,
        record_count,
    };

    scratch.staged_records.clear();
    scratch.staged_words.clear();
    let mut cursor = STATE_BATCH_HEADER_BYTES;

    // Phase 1: Decode and validate EVERY record into staging buffers (zero sink mutations on error).
    for rec_idx in 0..usize::from(record_count) {
        let prefix_end = cursor
            .checked_add(STATE_RECORD_PREFIX_BYTES)
            .ok_or(DecodeError::UnexpectedEof)?;
        if prefix_end > datagram.len() {
            return Err(DecodeError::UnexpectedEof);
        }
        let raw_net_id = read_u64_le(datagram, cursor)?;
        let net_id = NetworkEntityId::new(raw_net_id).ok_or(DecodeError::ValueOutOfRange)?;
        let spawn_incarnation = read_u32_le(datagram, cursor + 8)?;
        let spawn_gen = read_u64_le(datagram, cursor + 12)?;
        let comp_id = ComponentId(read_u64_le(datagram, cursor + 20)?);
        let base_rev = read_u64_le(datagram, cursor + 28)?;
        let record_rev = read_u64_le(datagram, cursor + 36)?;
        if record_rev == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        let raw_view = *datagram
            .get(cursor + 44)
            .ok_or(DecodeError::UnexpectedEof)?;
        if raw_view == 0 || (raw_view & !ViewMask::ALL.0) != 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        let view = ViewMask(raw_view);
        let payload_len = usize::from(read_u16_le(datagram, cursor + 45)?);
        let payload_end = prefix_end
            .checked_add(payload_len)
            .ok_or(DecodeError::UnexpectedEof)?;
        let payload = datagram
            .get(prefix_end..payload_end)
            .ok_or(DecodeError::UnexpectedEof)?;
        cursor = payload_end;

        let entity = EntityKey::new(net_id, spawn_incarnation);
        let schema = schemas.get(comp_id).ok_or(DecodeError::SchemaMismatch)?;
        let word_len = schema.word_count();
        scratch.decoded_words.clear();
        scratch.decoded_words.resize(word_len, 0);

        let mut peek_reader = BitReader::new(payload);
        let mode_bits = peek_reader.read_bits(2)?;
        let mode = StateEncoding::from_bits(mode_bits)?;

        scratch.baseline_words.clear();
        let has_base = if matches!(mode, StateEncoding::Full) {
            if base_rev != 0 {
                return Err(DecodeError::ValueOutOfRange);
            }
            false
        } else if base_rev == 0 {
            return Err(DecodeError::ValueOutOfRange);
        } else {
            sink.load_baseline(entity, comp_id, base_rev, &mut scratch.baseline_words)
        };

        if !matches!(mode, StateEncoding::Full) && !has_base {
            // Structurally validate the missing-baseline delta record end-to-end (masks, field
            // wire gates, decode work budget, and trailing bit padding) to preserve whole-batch
            // atomicity against malformed payloads.
            let mut reader = BitReader::new(payload);
            let _ = validate_component_delta_without_baseline(schema, view, &mut reader, budget)?;
            reader.finish()?;
            scratch.staged_records.push(StagedRecord {
                rec_idx,
                entity,
                spawn_gen,
                component: comp_id,
                record_rev,
                view,
                action: DecodedRecordAction::MissingBaseline,
                word_start: 0,
                word_len: 0,
            });
            continue;
        }

        let base_slice = if has_base {
            Some(scratch.baseline_words.as_slice())
        } else {
            None
        };
        let mut reader = BitReader::new(payload);
        let enc = decode_component(
            schema,
            base_slice,
            view,
            &mut reader,
            budget,
            &mut scratch.decoded_words,
        )?;
        reader.finish()?;

        let word_start = scratch.staged_words.len();
        scratch
            .staged_words
            .extend_from_slice(&scratch.decoded_words);
        scratch.staged_records.push(StagedRecord {
            rec_idx,
            entity,
            spawn_gen,
            component: comp_id,
            record_rev,
            view,
            action: DecodedRecordAction::Applied(enc),
            word_start,
            word_len,
        });
    }

    if cursor != datagram.len() {
        return Err(DecodeError::TrailingData);
    }

    // Phase 2: Commit staged records to sink and build `applied_mask` strictly from sink outcomes.
    let mut applied_mask = 0u64;
    for idx in 0..scratch.staged_records.len() {
        let Some(&rec) = scratch.staged_records.get(idx) else {
            break;
        };
        let words = if rec.word_len == 0 {
            &[]
        } else {
            scratch
                .staged_words
                .get(rec.word_start..rec.word_start + rec.word_len)
                .unwrap_or(&[])
        };
        let outcome = sink.on_record(
            batch_id,
            rec.entity,
            rec.spawn_gen,
            rec.component,
            rec.record_rev,
            rec.view,
            tick,
            rec.action,
            words,
        );
        if matches!(
            outcome,
            RecordApplyOutcome::Applied | RecordApplyOutcome::AlreadyMaterialized
        ) {
            applied_mask |= 1u64 << rec.rec_idx;
        }
    }

    Ok((header, applied_mask))
}

#[inline]
fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, DecodeError> {
    let s = buf
        .get(offset..offset + 2)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 2] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u16::from_le_bytes(arr))
}

#[inline]
fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, DecodeError> {
    let s = buf
        .get(offset..offset + 4)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u32::from_le_bytes(arr))
}

#[inline]
fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, DecodeError> {
    let s = buf
        .get(offset..offset + 8)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 8] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u64::from_le_bytes(arr))
}
