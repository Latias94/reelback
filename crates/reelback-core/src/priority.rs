//! Bandwidth-budgeted `PriorityAccumulator`, MTU-bounded state datagram packing, and
//! ACK-confirmed per-peer `ScopedEntities` Spawn/Despawn lifecycle tracking (M4.1, ADR-0004/0005).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::ops::Bound;

use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentId, DecodeError, EncodeError, SchemaTable,
    StateEncoding, ViewMask, decode_component, validate_component_delta_without_baseline,
};

use crate::identity::{EntityKey, NetworkEntityId, PeerId, SessionEntitySlot};
use crate::replication::{
    MAX_RECORDS_PER_STATE_BATCH, PeerReplicationState, ReplicationError, SentRecordMeta,
    ShadowTable,
};
use crate::timeline::CompletedTick;

/// Wire tag byte identifying a packed M4 state batch datagram with full 47-byte `EntityKey` headers
/// on `Lane::UnreliableFast`.
pub const WIRE_TAG_STATE_BATCH: u8 = 0x53; // 'S'
/// Wire tag byte identifying a compact `SessionEntitySlot` state batch datagram (~6–8 byte record
/// headers) on `Lane::UnreliableFast` (ADR-0005, M5 Wave 1).
pub const WIRE_TAG_STATE_BATCH_COMPACT: u8 = 0x54; // 'T'
/// Fixed byte header size of a packed state batch:
/// `[tag: u8 (1), record_count: u8 (1), batch_id: u32 (4), tick: u64 (8)] = 14 bytes`.
pub const STATE_BATCH_HEADER_BYTES: usize = 14;
/// Per-record fixed prefix inside a full-key state batch (`0x53`):
/// `[net_id: u64 (8), spawn_incarnation: u32 (4), spawn_gen: u64 (8), comp_id: u64 (8), base_rev: u64 (8), record_rev: u64 (8), view_mask: u8 (1), payload_len: u16 (2)] = 47 bytes`.
pub const STATE_RECORD_PREFIX_BYTES: usize = 47;
/// Minimum per-record prefix size inside a compact `SessionEntitySlot` state batch (`0x54`):
/// `[hdr24: 3B | schema_idx: 1B+ | record_rev: 1B+ | payload_len: 1B+] = 6 bytes` (7–8 bytes typical
/// for steady-state residual deltas with `rev_diff`).
pub const COMPACT_STATE_RECORD_MIN_PREFIX_BYTES: usize = 6;
/// Worst-case per-record prefix size inside a compact state batch (`3 + 3 + 10 + 10 + 2 = 28 bytes`).
pub const COMPACT_STATE_RECORD_MAX_PREFIX_BYTES: usize = 28;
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

/// Per-peer ACK-tracked entity scope table preventing dropped Spawn/Despawn ghosts and assigning
/// compact 18-bit [`SessionEntitySlot`] handles (`14-bit slot + 4-bit gen`, ADR-0005).
#[derive(Debug, Default, Clone)]
pub struct ScopedEntities {
    entries: BTreeMap<EntityKey, ScopedEntityPhase>,
    entity_slots: BTreeMap<EntityKey, SessionEntitySlot>,
    free_slots: VecDeque<(u16, u8)>,
    next_slot_index: u16,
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
            entity_slots: BTreeMap::new(),
            free_slots: VecDeque::new(),
            next_slot_index: 0,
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

    /// Clears all tracked entities and compact slot bindings (e.g. on peer disconnect/reset).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.entity_slots.clear();
        self.free_slots.clear();
        self.next_slot_index = 0;
        self.exit_scratch.clear();
        self.visible_keys_scratch.clear();
    }

    /// Returns the compact [`SessionEntitySlot`] bound to `entity` in this peer's scope, if any.
    #[inline]
    #[must_use]
    pub fn slot_for(&self, entity: EntityKey) -> Option<SessionEntitySlot> {
        self.entity_slots.get(&entity).copied()
    }

    fn alloc_slot(&mut self) -> Option<SessionEntitySlot> {
        // Distribute churn across fresh indices first. After 16 generations an index
        // is permanently retired until the session ends and the scope is cleared.
        if self.next_slot_index <= SessionEntitySlot::MAX_SLOT {
            let slot_idx = self.next_slot_index;
            self.next_slot_index = self.next_slot_index.saturating_add(1);
            return SessionEntitySlot::new(slot_idx, 0);
        }
        if let Some((slot_idx, gen_val)) = self.free_slots.pop_front() {
            return SessionEntitySlot::new(slot_idx, gen_val);
        }
        None
    }

    fn release_slot(&mut self, entity: EntityKey) {
        if let Some(slot) = self.entity_slots.remove(&entity) {
            if slot.generation() == SessionEntitySlot::MAX_GEN {
                return;
            }
            let next_gen = slot.generation() + 1;
            self.free_slots.push_back((slot.slot(), next_gen));
        }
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
                // Release any prior slot (bumping its 4-bit generation) before allocating a fresh
                // handle so delayed Lane 0 datagrams from a previous incarnation can never alias.
                self.release_slot(entity);
                if let Some(slot) = self.alloc_slot() {
                    self.entity_slots.insert(entity, slot);
                }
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
            self.release_slot(entity);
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
    /// `spawn_gen` still matches (stale ACKs after re-entry are rejected) and returning its
    /// [`SessionEntitySlot`] to the FIFO free list with an incremented 4-bit generation.
    pub fn confirm_despawn_acked(&mut self, entity: EntityKey, spawn_gen: u64) -> bool {
        if let Some(ScopedEntityPhase::PendingDespawn { spawn_gen: cur_gen }) =
            self.entries.get(&entity).copied()
            && cur_gen == spawn_gen
        {
            self.entries.remove(&entity);
            self.release_slot(entity);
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

    /// Attaches an explicit per-peer AOI `spawn_gen` for direct [`MtuStateDatagramPacker`] calls.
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

#[derive(Clone, Copy)]
pub(crate) struct RoomIntervals<'a> {
    pub interval_multiplier: u16,
    pub priority_bypass_threshold: u32,
    pub entities: &'a BTreeMap<EntityKey, u16>,
    pub components: &'a BTreeMap<(EntityKey, ComponentId), u16>,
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
    entity_intervals: BTreeMap<EntityKey, u16>,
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
            entity_intervals: BTreeMap::new(),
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

    /// Sets a default for all components without an explicit override.
    /// Moving from near to far applies the longer interval to each component's own
    /// `last_sent_tick`. Time since its last committed send already counts toward the interval.
    pub fn set_entity_min_send_interval(&mut self, entity: EntityKey, ticks: u16) {
        self.entity_intervals.insert(entity, ticks.max(1));
    }

    /// Removes the default for an entity.
    pub fn clear_entity_min_send_interval(&mut self, entity: EntityKey) {
        self.entity_intervals.remove(&entity);
    }

    // Read the pending debt and committed clock in one map lookup. A host rewind
    // starts a new interval instead of holding the record until the old tick catches up.
    fn projection(
        &self,
        cand: PriorityCandidate,
        tick: CompletedTick,
        room: Option<RoomIntervals<'_>>,
    ) -> (u32, u32, bool) {
        let key = (cand.entity, cand.component);
        let Some(entry) = self.entries.get(&key) else {
            return (0, 0, false);
        };
        let cooling_down = entry.last_sent_tick.is_some_and(|last| {
            let interval = room
                .and_then(|r| r.components.get(&key).copied())
                .or(entry.min_interval)
                .or_else(|| room.and_then(|r| r.entities.get(&cand.entity).copied()))
                .or_else(|| self.entity_intervals.get(&cand.entity).copied())
                .unwrap_or(1);
            let interval = match room {
                Some(r)
                    if r.interval_multiplier > 1
                        && cand.base_relevance < r.priority_bypass_threshold =>
                {
                    interval.saturating_mul(r.interval_multiplier)
                }
                _ => interval,
            };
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
    fn commit_deferred_and_sent(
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
        self.entity_intervals.remove(&entity);
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));
        while let Some((&key, _)) = self.entries.range(range.clone()).next() {
            self.entries.remove(&key);
        }
    }
}

/// Authorize each incarnation first, then intersect every duplicate before scheduling.
pub(crate) fn normalize_candidates(
    out: &mut Vec<PriorityCandidate>,
    candidates: &[PriorityCandidate],
    scoped: Option<&ScopedEntities>,
    allow_pending: bool,
    enforce_candidate_spawn_gen: bool,
) -> Result<(), ReplicationError> {
    out.clear();
    for mut cand in candidates.iter().copied() {
        if !cand.view.is_valid() {
            return Err(ReplicationError::Encode(EncodeError::InvalidSchema));
        }
        if let Some(scope) = scoped {
            let (generation, view) = match scope.phase(cand.entity) {
                Some(ScopedEntityPhase::Active { spawn_gen, view }) => (spawn_gen, view),
                Some(ScopedEntityPhase::PendingSpawn { spawn_gen, view }) if allow_pending => {
                    (spawn_gen, view)
                }
                _ => continue,
            };
            if enforce_candidate_spawn_gen && cand.spawn_gen != 0 && cand.spawn_gen != generation {
                continue;
            }
            cand.spawn_gen = generation;
            cand.view = ViewMask(cand.view.0 & view.0);
        }
        out.push(cand);
    }
    dedup_candidates_in_place(out);
    Ok(())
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
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PackedBatchSummary {
    /// Monotonic batch ID registered in `PeerReplicationState` (`0` if zero records were packed).
    pub batch_id: u32,
    /// Number of component records packed into the datagram (`0..=64`).
    pub record_count: usize,
    /// Total datagram byte length written into the caller buffer (`<= max_unreliable_payload`).
    pub bytes_written: usize,
    /// Number of dirty candidates deferred to a future tick due to MTU or 64-record cap.
    pub deferred_count: usize,
    /// Number of records in units too large for an empty datagram or its record limit.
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

#[derive(Debug)]
struct RankedCandidate {
    candidate: PriorityCandidate,
    group: u32,
    rank: (u32, u32),
    throttled: bool,
}

impl RankedCandidate {
    fn same_unit(&self, other: &Self) -> bool {
        self.group != 0 && self.group == other.group
    }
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
    ranked: Vec<RankedCandidate>,
    group_bytes: Vec<u8>,
    prepared_binding: Option<(PeerId, u32, CompletedTick)>,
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
            ranked: Vec::new(),
            group_bytes: Vec::new(),
            prepared_binding: None,
            deferred_ready: false,
        }
    }

    /// Pre-reserves candidate scratch buffer so warm ticks perform zero heap allocations.
    pub fn reserve_candidates(&mut self, capacity: usize) {
        if self.ranked.capacity() < capacity {
            self.ranked.reserve(capacity - self.ranked.len());
        }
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
        self.prepare_grouped(
            shadow,
            schemas,
            peer,
            priority,
            None,
            None,
            candidates,
            tick,
            max_unreliable_payload,
            out_buf,
            |_, _| 0,
        )
    }

    /// Phase 1 compact variant (ADR-0005): encodes dirty scoped candidates using 6–8 byte
    /// [`SessionEntitySlot`] + compact `SchemaTable` index + canonical LEB128 varint record
    /// prefixes (`WIRE_TAG_STATE_BATCH_COMPACT = 0x54`), increasing entities-per-MTU by ~4–5x.
    ///
    /// Automatically falls back to full 47-byte [`Self::prepare_for_peer`] (`0x53`) if any dirty
    /// candidate lacks a compact `SessionEntitySlot` (e.g. `> 16384` simultaneously scoped entities)
    /// or `u16` schema index.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_compact_for_peer(
        &mut self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        peer: &PeerReplicationState,
        priority: &mut PriorityAccumulator,
        scoped: &ScopedEntities,
        candidates: &[PriorityCandidate],
        tick: CompletedTick,
        max_unreliable_payload: usize,
        out_buf: &mut [u8],
    ) -> Result<PackedBatchSummary, ReplicationError> {
        self.prepare_compact_grouped_for_peer(
            shadow,
            schemas,
            peer,
            priority,
            scoped,
            candidates,
            tick,
            max_unreliable_payload,
            out_buf,
            |_, _| 0,
        )
    }

    /// A group waits for every dirty member's interval unless one requires an immediate
    /// baseline, view transition or sleep fence. In that case the whole dirty group is due.
    /// Packs all dirty records with the same nonzero group ID atomically, including
    /// when the batch falls back to full keys. Group zero schedules each record independently.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_compact_grouped_for_peer<G>(
        &mut self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        peer: &PeerReplicationState,
        priority: &mut PriorityAccumulator,
        scoped: &ScopedEntities,
        candidates: &[PriorityCandidate],
        tick: CompletedTick,
        max_unreliable_payload: usize,
        out_buf: &mut [u8],
        group_of: G,
    ) -> Result<PackedBatchSummary, ReplicationError>
    where
        G: Fn(EntityKey, ComponentId) -> u32,
    {
        self.prepare_grouped(
            shadow,
            schemas,
            peer,
            priority,
            Some(scoped),
            None,
            candidates,
            tick,
            max_unreliable_payload,
            out_buf,
            group_of,
        )
    }

    /// Project starvation debt without committing it until the transport accepts the batch.
    #[allow(clippy::too_many_arguments)]
    fn rank_units(
        &mut self,
        candidates: &[PriorityCandidate],
        priority: &PriorityAccumulator,
        room: Option<RoomIntervals<'_>>,
        peer: &PeerReplicationState,
        shadow: &ShadowTable,
        tick: CompletedTick,
        group_of: impl Fn(EntityKey, ComponentId) -> u32,
    ) {
        self.ranked.clear();
        let mut grouped = false;
        for &candidate in candidates {
            if !peer.needs_send(
                shadow,
                candidate.entity,
                candidate.component,
                candidate.view,
            ) {
                continue;
            }
            let (score, ticks, throttled) = priority.projection(candidate, tick, room);
            let group = group_of(candidate.entity, candidate.component);
            if group == 0
                && throttled
                && !peer.requires_immediate_send(
                    shadow,
                    candidate.entity,
                    candidate.component,
                    candidate.view,
                )
            {
                continue;
            }
            grouped |= group != 0;
            self.ranked.push(RankedCandidate {
                candidate,
                group,
                throttled: group != 0 && throttled,
                rank: (
                    score.saturating_add(candidate.base_relevance.max(1)),
                    ticks.saturating_add(1),
                ),
            });
        }
        if grouped {
            self.ranked.sort_unstable_by_key(|item| item.group);
            for unit in self.ranked.chunk_by_mut(RankedCandidate::same_unit) {
                // Throttle the whole dirty group unless a member requires an immediate send.
                let wait = unit.iter().any(|item| item.throttled)
                    && !unit.iter().any(|item| {
                        let c = item.candidate;
                        peer.requires_immediate_send(shadow, c.entity, c.component, c.view)
                    });
                if let Some(best) = unit.iter().map(|item| item.rank).max() {
                    for item in unit {
                        item.rank = best;
                        item.throttled = wait;
                    }
                }
            }
            self.ranked.retain(|item| !item.throttled);
        }
        self.ranked.sort_unstable_by_key(|item| {
            (
                core::cmp::Reverse(item.rank),
                item.group,
                item.candidate.entity,
                item.candidate.component,
            )
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_grouped<G>(
        &mut self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        peer: &PeerReplicationState,
        priority: &PriorityAccumulator,
        scoped: Option<&ScopedEntities>,
        room: Option<RoomIntervals<'_>>,
        candidates: &[PriorityCandidate],
        tick: CompletedTick,
        max_unreliable_payload: usize,
        out_buf: &mut [u8],
        group_of: G,
    ) -> Result<PackedBatchSummary, ReplicationError>
    where
        G: Fn(EntityKey, ComponentId) -> u32,
    {
        self.prepared_binding = None;
        self.deferred_ready = false;
        self.metas_scratch.clear();
        self.telemetry_scratch.clear();
        normalize_candidates(&mut self.candidates_scratch, candidates, scoped, true, true)?;
        let normalized = core::mem::take(&mut self.candidates_scratch);
        let result = self.prepare_normalized_grouped(
            shadow,
            schemas,
            peer,
            priority,
            scoped,
            room,
            &normalized,
            tick,
            max_unreliable_payload,
            out_buf,
            group_of,
        );
        self.candidates_scratch = normalized;
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_normalized_grouped<G>(
        &mut self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        peer: &PeerReplicationState,
        priority: &PriorityAccumulator,
        scoped: Option<&ScopedEntities>,
        room: Option<RoomIntervals<'_>>,
        candidates: &[PriorityCandidate],
        tick: CompletedTick,
        max_unreliable_payload: usize,
        out_buf: &mut [u8],
        group_of: G,
    ) -> Result<PackedBatchSummary, ReplicationError>
    where
        G: Fn(EntityKey, ComponentId) -> u32,
    {
        self.prepared_binding = None;
        self.deferred_ready = false;
        self.metas_scratch.clear();
        self.telemetry_scratch.clear();
        self.rank_units(candidates, priority, room, peer, shadow, tick, group_of);
        if self.ranked.is_empty() {
            return Ok(PackedBatchSummary::default());
        }

        let mtu = max_unreliable_payload.min(out_buf.len());
        if mtu < STATE_BATCH_HEADER_BYTES {
            self.deferred_ready = true;
            let count = self.ranked.len();
            return Ok(PackedBatchSummary {
                batch_id: 0,
                record_count: 0,
                bytes_written: 0,
                deferred_count: count,
                oversized_count: count,
            });
        }

        // Choose a single wire format for the entire batch before scheduling groups.
        let compact = scoped.filter(|scope| {
            self.ranked.iter().all(|item| {
                let cand = item.candidate;
                scope.slot_for(cand.entity).is_some()
                    && schemas.compact_index(cand.component).is_some()
            })
        });
        let mut cursor = STATE_BATCH_HEADER_BYTES;
        let max_single_budget = mtu - STATE_BATCH_HEADER_BYTES;
        let min_prefix = if compact.is_some() {
            COMPACT_STATE_RECORD_MIN_PREFIX_BYTES
        } else {
            STATE_RECORD_PREFIX_BYTES
        };
        let mut rec_buf = [0u8; MAX_SINGLE_RECORD_BYTES];
        let mut prefix = [0u8; STATE_RECORD_PREFIX_BYTES];
        let mut oversized = 0;
        for unit in self.ranked.chunk_by(RankedCandidate::same_unit) {
            if unit.len() > MAX_RECORDS_PER_STATE_BATCH || max_single_budget <= min_prefix {
                oversized += unit.len();
                continue;
            }
            let before = self.metas_scratch.len();
            let slots_fit = before + unit.len() <= MAX_RECORDS_PER_STATE_BATCH;
            if unit.first().is_some_and(|item| item.group == 0)
                && (!slots_fit || mtu - cursor <= min_prefix)
            {
                continue;
            }
            // Stage multi-record units so a rejected group leaves even the unused
            // tail of the caller's buffer untouched. Singletons write directly.
            let stage = unit.len() > 1;
            if stage {
                self.group_bytes.clear();
                self.group_bytes.reserve(max_single_budget.min(
                    MAX_RECORDS_PER_STATE_BATCH
                        * (STATE_RECORD_PREFIX_BYTES + MAX_SINGLE_RECORD_BYTES),
                ));
            }
            let mut bytes = 0;
            let mut too_large = false;
            for item in unit {
                let cand = item.candidate;
                let mut writer = BitWriter::new(&mut rec_buf);
                let (encoding, meta) = match peer.encode_component_for_peer(
                    shadow,
                    schemas,
                    cand.entity,
                    cand.component,
                    cand.view,
                    &mut writer,
                ) {
                    Ok(pair) => pair,
                    Err(ReplicationError::Encode(EncodeError::BufferFull)) => {
                        too_large = true;
                        break;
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
                let Some(prefix_len) =
                    encode_record_prefix(compact, schemas, cand, &meta, payload_len, &mut prefix)
                else {
                    too_large = true;
                    break;
                };
                bytes += prefix_len + payload_len;
                if bytes > max_single_budget {
                    too_large = true;
                    break;
                }
                // Keep measuring after running out of room to distinguish deferral
                // from a group that would exceed even an empty datagram.
                if !slots_fit || bytes > mtu - cursor {
                    continue;
                }
                let (Some(header), Some(payload)) =
                    (prefix.get(..prefix_len), rec_buf.get(..payload_len))
                else {
                    too_large = true;
                    break;
                };
                if stage {
                    self.group_bytes.extend_from_slice(header);
                    self.group_bytes.extend_from_slice(payload);
                } else if let Some((head, body)) = out_buf
                    .get_mut(cursor..cursor + bytes)
                    .and_then(|record| record.split_at_mut_checked(prefix_len))
                {
                    head.copy_from_slice(header);
                    body.copy_from_slice(payload);
                }
                self.metas_scratch.push(meta);
                self.telemetry_scratch.push(PreparedRecordTelemetry {
                    component: cand.component,
                    encoding,
                    bits_written,
                });
            }
            if too_large {
                oversized += unit.len();
            }
            if self.metas_scratch.len() - before == unit.len() {
                if stage && let Some(dst) = out_buf.get_mut(cursor..cursor + bytes) {
                    dst.copy_from_slice(&self.group_bytes);
                }
                cursor += bytes;
            } else {
                self.metas_scratch.truncate(before);
                self.telemetry_scratch.truncate(before);
            }
        }
        let deferred = self.ranked.len() - self.metas_scratch.len();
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
            h[0] = if compact.is_some() {
                WIRE_TAG_STATE_BATCH_COMPACT
            } else {
                WIRE_TAG_STATE_BATCH
            };
            h[1] = record_count as u8;
            h[2..6].copy_from_slice(&batch_id.to_le_bytes());
            h[6..14].copy_from_slice(&tick.get().to_le_bytes());
            hdr.copy_from_slice(&h);
        }
        self.prepared_binding = Some((peer.peer(), batch_id, tick));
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
        let Some((expected_peer, expected_batch_id, tick)) = self.prepared_binding else {
            return Ok(0);
        };
        if peer.peer() != expected_peer || peer.peek_next_batch_id() != expected_batch_id {
            self.discard_prepared();
            return Err(ReplicationError::PreparedBatchMismatch);
        }
        let batch_id = peer.record_sent_batch_slice(&self.metas_scratch)?;
        priority.commit_deferred_and_sent(&self.ranked, tick, &self.metas_scratch);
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
            priority.commit_deferred_and_sent(&self.ranked, CompletedTick(0), &[]);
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
    /// Fields materialized in a successfully loaded baseline. Legacy sinks supply full baselines.
    fn materialized_fields(&self, _entity: EntityKey, _component: ComponentId, _rev: u64) -> u64 {
        u64::MAX
    }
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
        if record_rev == 0 || base_rev > record_rev {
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
        if payload_len > MAX_SINGLE_RECORD_BYTES {
            return Err(DecodeError::BudgetExceeded);
        }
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
        let enc = reelback_wire::decode_component_materialized(
            schema,
            base_slice,
            sink.materialized_fields(entity, comp_id, base_rev),
            view,
            &mut reader,
            budget,
            &mut scratch.decoded_words,
        )?;
        reader.finish()?;

        let word_start = scratch.staged_words.len();
        let word_len = if enc.is_some() {
            scratch
                .staged_words
                .extend_from_slice(&scratch.decoded_words);
            word_len
        } else {
            0
        };
        scratch.staged_records.push(StagedRecord {
            rec_idx,
            entity,
            spawn_gen,
            component: comp_id,
            record_rev,
            view,
            action: enc.map_or(
                DecodedRecordAction::MissingBaseline,
                DecodedRecordAction::Applied,
            ),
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

/// Decodes a compact `SessionEntitySlot` state batch datagram (`WIRE_TAG_STATE_BATCH_COMPACT`)
/// produced by [`MtuStateDatagramPacker::prepare_compact_for_peer`], resolving each 18-bit slot via
/// `resolve_slot` into `(EntityKey, spawn_gen)`.
///
/// Whole-batch atomic: validates framing, canonical LEB128 varints, reserved header bits, wire
/// gates, decode budget, and exact trailing-byte boundaries before invoking `sink.on_record`.
/// Delayed records referencing an unmapped/expired slot still pass structural wire validation so
/// malformed payloads fail atomically while legitimate stale slots are ignored without rejecting
/// live sibling records in the same datagram.
pub fn decode_compact_state_batch_datagram(
    schemas: &SchemaTable,
    datagram: &[u8],
    budget: &mut BudgetTracker,
    scratch: &mut StateBatchDecodeScratch,
    mut resolve_slot: impl FnMut(SessionEntitySlot) -> Option<(EntityKey, u64)>,
    sink: &mut impl StateBatchSink,
) -> Result<(DecodedBatchHeader, u64), DecodeError> {
    budget.check_datagram_len(datagram.len())?;
    budget.charge_message()?;
    if datagram.len() < STATE_BATCH_HEADER_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    let tag = *datagram.first().ok_or(DecodeError::UnexpectedEof)?;
    if tag != WIRE_TAG_STATE_BATCH_COMPACT {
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
        let b0 = *datagram.get(cursor).ok_or(DecodeError::UnexpectedEof)?;
        let b1 = *datagram.get(cursor + 1).ok_or(DecodeError::UnexpectedEof)?;
        let b2 = *datagram.get(cursor + 2).ok_or(DecodeError::UnexpectedEof)?;
        cursor += 3;
        let hdr24 = u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16);
        // Bit 23 is reserved and MUST be zero.
        if (hdr24 & (1 << 23)) != 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        let slot =
            SessionEntitySlot::from_u32_18(hdr24 & 0x3_ffff).ok_or(DecodeError::ValueOutOfRange)?;
        let raw_view = ((hdr24 >> 18) & 0x0f) as u8;
        if raw_view == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        let view = ViewMask(raw_view);
        let has_base_rev = ((hdr24 >> 22) & 1) != 0;

        let schema_idx_raw = read_canonical_varint_u64(datagram, &mut cursor)?;
        let schema_idx = u16::try_from(schema_idx_raw).map_err(|_| DecodeError::SchemaMismatch)?;
        let schema = schemas
            .get_by_compact_index(schema_idx)
            .ok_or(DecodeError::SchemaMismatch)?;
        let comp_id = schema.id();

        let record_rev = read_canonical_varint_u64(datagram, &mut cursor)?;
        if record_rev == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        let base_rev = if has_base_rev {
            let rev_diff = read_canonical_varint_u64(datagram, &mut cursor)?;
            let base = record_rev
                .checked_sub(rev_diff)
                .ok_or(DecodeError::ValueOutOfRange)?;
            if base == 0 {
                return Err(DecodeError::ValueOutOfRange);
            }
            base
        } else {
            0
        };

        let payload_len_raw = read_canonical_varint_u64(datagram, &mut cursor)?;
        let payload_len =
            usize::try_from(payload_len_raw).map_err(|_| DecodeError::BudgetExceeded)?;
        if payload_len > MAX_SINGLE_RECORD_BYTES {
            return Err(DecodeError::BudgetExceeded);
        }
        let payload_end = cursor
            .checked_add(payload_len)
            .ok_or(DecodeError::UnexpectedEof)?;
        let payload = datagram
            .get(cursor..payload_end)
            .ok_or(DecodeError::UnexpectedEof)?;
        cursor = payload_end;

        let word_len = schema.word_count();
        scratch.decoded_words.clear();
        scratch.decoded_words.resize(word_len, 0);

        let mut peek_reader = BitReader::new(payload);
        let mode_bits = peek_reader.read_bits(2)?;
        let mode = StateEncoding::from_bits(mode_bits)?;
        if matches!(mode, StateEncoding::Full) != (base_rev == 0) {
            return Err(DecodeError::ValueOutOfRange);
        }

        let Some((entity, spawn_gen)) = resolve_slot(slot) else {
            // Unmapped or stale slot: structurally validate the record payload so corrupt bytes
            // still fail the batch atomically, then omit from staged sink delivery & applied_mask.
            let mut reader = BitReader::new(payload);
            if matches!(mode, StateEncoding::Full) {
                let _ = decode_component(
                    schema,
                    None,
                    view,
                    &mut reader,
                    budget,
                    &mut scratch.decoded_words,
                )?;
            } else {
                let _ =
                    validate_component_delta_without_baseline(schema, view, &mut reader, budget)?;
            }
            reader.finish()?;
            continue;
        };

        scratch.baseline_words.clear();
        let has_base = if matches!(mode, StateEncoding::Full) {
            false
        } else {
            sink.load_baseline(entity, comp_id, base_rev, &mut scratch.baseline_words)
        };

        if !matches!(mode, StateEncoding::Full) && !has_base {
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
        let enc = reelback_wire::decode_component_materialized(
            schema,
            base_slice,
            sink.materialized_fields(entity, comp_id, base_rev),
            view,
            &mut reader,
            budget,
            &mut scratch.decoded_words,
        )?;
        reader.finish()?;

        let word_start = scratch.staged_words.len();
        let word_len = if enc.is_some() {
            scratch
                .staged_words
                .extend_from_slice(&scratch.decoded_words);
            word_len
        } else {
            0
        };
        scratch.staged_records.push(StagedRecord {
            rec_idx,
            entity,
            spawn_gen,
            component: comp_id,
            record_rev,
            view,
            action: enc.map_or(
                DecodedRecordAction::MissingBaseline,
                DecodedRecordAction::Applied,
            ),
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

fn encode_record_prefix(
    compact: Option<&ScopedEntities>,
    schemas: &SchemaTable,
    cand: PriorityCandidate,
    meta: &SentRecordMeta,
    payload_len: usize,
    dst: &mut [u8; STATE_RECORD_PREFIX_BYTES],
) -> Option<usize> {
    if let Some(scope) = compact {
        return encode_compact_record_prefix(
            scope.slot_for(cand.entity)?,
            cand.view,
            schemas.compact_index(cand.component)?,
            meta.base_rev,
            meta.rev,
            payload_len,
            dst,
        );
    }
    dst[0..8].copy_from_slice(&cand.entity.network_id.get().to_le_bytes());
    dst[8..12].copy_from_slice(&cand.entity.spawn_incarnation.to_le_bytes());
    dst[12..20].copy_from_slice(&cand.spawn_gen.to_le_bytes());
    dst[20..28].copy_from_slice(&cand.component.0.to_le_bytes());
    dst[28..36].copy_from_slice(&meta.base_rev.to_le_bytes());
    dst[36..44].copy_from_slice(&meta.rev.to_le_bytes());
    dst[44] = cand.view.0;
    dst[45..47].copy_from_slice(&u16::try_from(payload_len).ok()?.to_le_bytes());
    Some(STATE_RECORD_PREFIX_BYTES)
}

fn encode_compact_record_prefix(
    slot: SessionEntitySlot,
    view: ViewMask,
    schema_idx: u16,
    base_rev: u64,
    record_rev: u64,
    payload_len: usize,
    dst: &mut [u8; STATE_RECORD_PREFIX_BYTES],
) -> Option<usize> {
    if !view.is_valid() || view == ViewMask::NONE || record_rev == 0 {
        return None;
    }
    let has_base_rev = base_rev != 0;
    let rev_diff = if has_base_rev {
        record_rev.checked_sub(base_rev)?
    } else {
        0
    };
    let hdr24 =
        slot.to_u32_18() | ((u32::from(view.0) & 0x0f) << 18) | (u32::from(has_base_rev) << 22);
    let hdr_bytes = hdr24.to_le_bytes();
    dst[0] = hdr_bytes[0];
    dst[1] = hdr_bytes[1];
    dst[2] = hdr_bytes[2];
    let mut pos = 3usize;
    pos = write_varint_u64(u64::from(schema_idx), dst, pos)?;
    pos = write_varint_u64(record_rev, dst, pos)?;
    if has_base_rev {
        pos = write_varint_u64(rev_diff, dst, pos)?;
    }
    pos = write_varint_u64(payload_len as u64, dst, pos)?;
    Some(pos)
}

#[inline]
fn write_varint_u64(mut val: u64, dst: &mut [u8], mut pos: usize) -> Option<usize> {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        *dst.get_mut(pos)? = byte;
        pos += 1;
        if val == 0 {
            return Some(pos);
        }
    }
}

#[inline]
fn read_canonical_varint_u64(src: &[u8], cursor: &mut usize) -> Result<u64, DecodeError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut byte_count = 0u8;
    loop {
        let byte = *src.get(*cursor).ok_or(DecodeError::UnexpectedEof)?;
        *cursor += 1;
        byte_count += 1;
        let low = u64::from(byte & 0x7f);
        // Reject overflow on the 10th LEB128 byte (only bit 0 is valid for u64).
        if byte_count == 10 && low > 1 {
            return Err(DecodeError::ValueOutOfRange);
        }
        // Reject non-canonical overlong varints (final byte after byte 1 cannot be 0).
        if (byte & 0x80) == 0 && byte_count > 1 && low == 0 {
            return Err(DecodeError::NonCanonicalVarint);
        }
        value |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        if byte_count >= 10 {
            return Err(DecodeError::ValueOutOfRange);
        }
        shift += 7;
    }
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
