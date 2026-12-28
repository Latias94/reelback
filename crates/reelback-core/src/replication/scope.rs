//! Per-peer scope membership and generational slot allocation.
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::ops::Bound;

use crate::{EntityKey, ScopeId, SessionEntitySlot};
use reelback_wire::ViewMask;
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
    scopes: BTreeMap<EntityKey, ScopeId>,
    entries: BTreeMap<EntityKey, ScopedEntityPhase>,
    entity_slots: BTreeMap<EntityKey, SessionEntitySlot>,
    free_slots: VecDeque<(u16, u8)>,
    next_slot_index: u16,
    exit_scratch: Vec<EntityKey>,
    visible_keys_scratch: Vec<EntityKey>,
    next_spawn_gen: u64,
}

impl ScopedEntities {
    /// Structural fence domain of this entity. Unassigned entities use the default scope.
    pub fn scope_id(&self, entity: EntityKey) -> ScopeId {
        self.scopes
            .get(&entity)
            .copied()
            .unwrap_or(ScopeId::DEFAULT)
    }
    pub(crate) fn tag_scope(&mut self, entity: EntityKey, scope: ScopeId) {
        if scope == ScopeId::DEFAULT {
            self.scopes.remove(&entity);
        } else {
            self.scopes.insert(entity, scope);
        }
    }
    /// Creates an empty per-peer scope tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scopes: BTreeMap::new(),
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
        self.scopes.clear();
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
    /// updating the view in place when already visible.
    pub fn on_enter_or_update(&mut self, entity: EntityKey, view: ViewMask) -> u64 {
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
            self.scopes.remove(&entity);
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
            self.scopes.remove(&entity);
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
