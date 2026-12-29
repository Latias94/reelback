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

use crate::{CompletedTick, PredictionKey};
use reelback_wire::ComponentId;
/// Simulation boundary and structural lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LifecycleStamp {
    /// Change tick.
    pub effective_tick: CompletedTick,
    /// Monotonic connection lifetime.
    pub spawn_gen: u64,
    /// Scope epoch.
    pub structural_epoch: u32,
}
/// Cause of exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitReason {
    /// Visibility lost.
    OutOfInterest = 0,
    /// Deleted globally.
    Destroyed = 1,
    /// Superseded.
    Replaced = 2,
}
/// Initial component contract ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpawnLayoutId(pub u16);
/// Required initial materialization set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnLayout {
    /// Stable identifier.
    pub id: SpawnLayoutId,
    /// Required initial components.
    pub required_components: Vec<ComponentId>,
}
/// Canonical readiness manifest combining spawn layouts and optional event contracts.
#[derive(Debug, Default, Clone)]
pub struct SpawnLayoutRegistry {
    layouts: BTreeMap<SpawnLayoutId, SpawnLayout>,
    events: BTreeMap<u16, reelback_wire::ManifestEvent>,
}
impl SpawnLayoutRegistry {
    /// Empty manifest.
    pub fn new() -> Self {
        Self::default()
    }
    /// Reject duplicate IDs and normalize component sets.
    pub fn register(&mut self, mut layout: SpawnLayout) -> bool {
        if self.layouts.contains_key(&layout.id) {
            return false;
        }
        layout.required_components.sort_unstable();
        layout.required_components.dedup();
        self.layouts.insert(layout.id, layout);
        true
    }
    /// Registers a versioned event contract into the canonical readiness manifest.
    pub fn register_event(
        &mut self,
        event: reelback_wire::ManifestEvent,
    ) -> Result<(), reelback_wire::SchemaError> {
        if self.events.contains_key(&event.id) {
            return Err(reelback_wire::SchemaError::DuplicateEvent(event.id));
        }
        self.events.insert(event.id, event);
        Ok(())
    }
    /// Resolve a registered entry.
    pub fn get(&self, id: SpawnLayoutId) -> Option<&SpawnLayout> {
        self.layouts.get(&id)
    }
    /// Bind all normalized schemas, events, and layout contracts to the handshake using the exact
    /// same canonical digest as [`Self::protocol_manifest`].
    pub fn readiness_fingerprint(&self, schemas: &reelback_wire::SchemaTable) -> [u8; 32] {
        self.protocol_manifest(schemas).fingerprint()
    }

    /// Exports a canonical [`reelback_wire::ProtocolManifest`] combining the registered component
    /// schemas, events, and spawn layouts under [`crate::ROOM_PROTOCOL_VERSION`] for peer
    /// compatibility diagnostics (`ProtocolManifest::diff`).
    #[must_use]
    pub fn protocol_manifest(
        &self,
        schemas: &reelback_wire::SchemaTable,
    ) -> reelback_wire::ProtocolManifest {
        let mut manifest =
            reelback_wire::ProtocolManifest::from_schemas(crate::ROOM_PROTOCOL_VERSION, schemas);
        for event in self.events.values() {
            let _ = manifest.add_event(event.clone());
        }
        for (id, layout) in &self.layouts {
            let _ = manifest.add_layout(reelback_wire::ManifestLayout {
                id: id.0,
                name: alloc::format!("layout_{}", id.0),
                required_components: layout.required_components.clone(),
            });
        }
        manifest
    }
}
/// Reliable structural edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeLifecycleCmd {
    /// Begin a lifetime.
    Spawn {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Observer visibility.
        view: ViewMask,
        /// Initial component contract.
        layout: Option<SpawnLayoutId>,
        /// Owner prediction echo.
        prediction_key: Option<PredictionKey>,
    },
    /// End a lifetime.
    Despawn {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Cause of exit.
        reason: ExitReason,
    },
    /// Begin a component lifetime.
    InsertComponent {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Affected schema.
        component: ComponentId,
        /// Observer visibility.
        view: ViewMask,
    },
    /// End a component lifetime.
    RemoveComponent {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Affected schema.
        component: ComponentId,
    },
}
impl ScopeLifecycleCmd {
    pub(crate) fn identity(self) -> (EntityKey, LifecycleStamp) {
        match self {
            Self::Spawn { entity, stamp, .. }
            | Self::Despawn { entity, stamp, .. }
            | Self::InsertComponent { entity, stamp, .. }
            | Self::RemoveComponent { entity, stamp, .. } => (entity, stamp),
        }
    }
}

#[derive(Debug, Clone)]
struct ScopedEntry {
    scope: ScopeId,
    phase: ScopedEntityPhase,
    // Freeze lifetime and projection metadata at the transition, before any
    // send limit or transport backpressure can postpone publication.
    pending: Option<ScopeLifecycleCmd>,
    slot: Option<SessionEntitySlot>,
    /// Last reliable lifecycle mark `(spawn_gen, is_despawn)` accepted by the transport.
    sent: Option<(u64, bool)>,
}

/// Per-peer ACK-tracked entity scope table preventing dropped Spawn/Despawn ghosts and assigning
/// compact 18-bit [`SessionEntitySlot`] handles (`14-bit slot + 4-bit gen`, ADR-0005).
#[derive(Debug, Default, Clone)]
pub struct ScopedEntities {
    entries: BTreeMap<EntityKey, ScopedEntry>,
    free_slots: VecDeque<(u16, u8)>,
    next_slot_index: u16,
    exit_scratch: Vec<EntityKey>,
    visible_keys_scratch: Vec<EntityKey>,
    next_spawn_gen: u64,
}

impl ScopedEntities {
    /// Structural fence domain of this entity. Unassigned entities use the default scope.
    pub fn scope_id(&self, entity: EntityKey) -> ScopeId {
        self.entries
            .get(&entity)
            .map_or(ScopeId::DEFAULT, |e| e.scope)
    }
    /// Creates an empty per-peer scope tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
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
        self.free_slots.clear();
        self.next_slot_index = 0;
        self.exit_scratch.clear();
        self.visible_keys_scratch.clear();
    }

    /// Returns the compact [`SessionEntitySlot`] bound to `entity` in this peer's scope, if any.
    #[inline]
    #[must_use]
    pub fn slot_for(&self, entity: EntityKey) -> Option<SessionEntitySlot> {
        self.entries.get(&entity).and_then(|e| e.slot)
    }

    pub(crate) fn sent_lifecycle(&self, entity: EntityKey) -> Option<(u64, bool)> {
        self.entries.get(&entity).and_then(|e| e.sent)
    }

    pub(crate) fn is_spawn_sent(&self, entity: EntityKey, spawn_gen: u64) -> bool {
        self.sent_lifecycle(entity) == Some((spawn_gen, false))
    }

    pub(crate) fn mark_lifecycle_sent(
        &mut self,
        entity: EntityKey,
        spawn_gen: u64,
        is_despawn: bool,
    ) {
        if let Some(entry) = self.entries.get_mut(&entity) {
            entry.sent = Some((spawn_gen, is_despawn));
        }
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

    fn recycle_slot(&mut self, slot: Option<SessionEntitySlot>) {
        if let Some(slot) = slot {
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
        self.entries.get(&entity).map(|e| e.phase)
    }

    /// Returns the active observer [`ViewMask`] if `entity` is `PendingSpawn` or `Active`.
    #[inline]
    #[must_use]
    pub fn visible_view(&self, entity: EntityKey) -> Option<ViewMask> {
        match self.entries.get(&entity)?.phase {
            ScopedEntityPhase::PendingSpawn { view, .. }
            | ScopedEntityPhase::Active { view, .. } => Some(view),
            ScopedEntityPhase::PendingDespawn { .. } => None,
        }
    }

    /// Marks `entity` as visible under `view`, transitioning to `PendingSpawn` on new entry or
    /// updating the view in place when already visible.
    pub fn on_enter_or_update(&mut self, entity: EntityKey, view: ViewMask) -> u64 {
        self.enter(entity, view, ScopeId::DEFAULT, |spawn_gen| {
            ScopeLifecycleCmd::Spawn {
                entity,
                view,
                stamp: LifecycleStamp {
                    spawn_gen,
                    ..Default::default()
                },
                layout: None,
                prediction_key: None,
            }
        })
    }
    fn enter(
        &mut self,
        entity: EntityKey,
        view: ViewMask,
        scope: ScopeId,
        spawn: impl FnOnce(u64) -> ScopeLifecycleCmd,
    ) -> u64 {
        let mut prev_sent = None;
        if let Some(entry) = self.entries.get_mut(&entity) {
            entry.scope = scope;
            match &mut entry.phase {
                ScopedEntityPhase::PendingSpawn {
                    spawn_gen,
                    view: cur_view,
                }
                | ScopedEntityPhase::Active {
                    spawn_gen,
                    view: cur_view,
                } => {
                    if *cur_view != view
                        && let Some(ScopeLifecycleCmd::Spawn { view: initial, .. }) =
                            entry.pending.as_mut()
                    {
                        *initial = view;
                    }
                    *cur_view = view;
                    return *spawn_gen;
                }
                ScopedEntityPhase::PendingDespawn { .. } => {
                    prev_sent = entry.sent;
                    let old_slot = entry.slot.take();
                    self.recycle_slot(old_slot);
                }
            }
        }
        // Release any prior slot (bumping its 4-bit generation) before allocating a fresh
        // handle so delayed Lane 0 datagrams from a previous incarnation can never alias.
        let slot = self.alloc_slot();
        let spawn_gen = self.alloc_spawn_gen();
        let cmd = spawn(spawn_gen);
        self.entries.insert(
            entity,
            ScopedEntry {
                scope,
                phase: ScopedEntityPhase::PendingSpawn { spawn_gen, view },
                pending: Some(cmd),
                slot,
                sent: prev_sent,
            },
        );
        spawn_gen
    }

    /// Marks `entity` as exited from peer AOI, transitioning to `PendingDespawn` until ACKed.
    pub fn on_exit(&mut self, entity: EntityKey) -> Option<u64> {
        self.exit_at(entity, CompletedTick(0), 0, ExitReason::OutOfInterest)
    }
    pub(crate) fn exit_at(
        &mut self,
        entity: EntityKey,
        effective_tick: CompletedTick,
        structural_epoch: u32,
        reason: ExitReason,
    ) -> Option<u64> {
        let entry = self.entries.get_mut(&entity)?;
        match entry.phase {
            ScopedEntityPhase::PendingSpawn { spawn_gen, .. }
            | ScopedEntityPhase::Active { spawn_gen, .. } => {
                entry.pending = Some(ScopeLifecycleCmd::Despawn {
                    entity,
                    stamp: LifecycleStamp {
                        spawn_gen,
                        effective_tick,
                        structural_epoch,
                    },
                    reason,
                });
                entry.phase = ScopedEntityPhase::PendingDespawn { spawn_gen };
                Some(spawn_gen)
            }
            ScopedEntityPhase::PendingDespawn { spawn_gen } => {
                if entry.sent != Some((spawn_gen, true))
                    && reason != ExitReason::OutOfInterest
                    && let Some(ScopeLifecycleCmd::Despawn {
                        stamp, reason: old, ..
                    }) = &mut entry.pending
                    && *old == ExitReason::OutOfInterest
                {
                    *old = reason;
                    stamp.effective_tick = effective_tick;
                    stamp.structural_epoch = structural_epoch;
                }
                Some(spawn_gen)
            }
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
        self.sync_visible_at(
            visible,
            CompletedTick(0),
            |_| ScopeId::DEFAULT,
            |_| 0,
            |_| (None, None),
        );
    }
    pub(crate) fn sync_visible_at(
        &mut self,
        visible: &[(EntityKey, ViewMask)],
        effective_tick: CompletedTick,
        scope_of: impl Fn(EntityKey) -> ScopeId,
        epoch: impl Fn(ScopeId) -> u32,
        metadata: impl Fn(EntityKey) -> (Option<SpawnLayoutId>, Option<PredictionKey>),
    ) {
        self.exit_scratch.clear();
        self.visible_keys_scratch.clear();
        for &(e, _) in visible {
            self.visible_keys_scratch.push(e);
        }
        self.visible_keys_scratch.sort_unstable();
        self.visible_keys_scratch.dedup();

        let mut vis_idx = 0usize;
        for (&ent, entry) in &self.entries {
            if !matches!(
                entry.phase,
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
            self.exit_at(
                ent,
                effective_tick,
                epoch(self.scope_id(ent)),
                ExitReason::OutOfInterest,
            );
        }
        for &(ent, view) in visible {
            let scope = scope_of(ent);
            self.enter(ent, view, scope, |spawn_gen| {
                let (layout, prediction_key) = metadata(ent);
                ScopeLifecycleCmd::Spawn {
                    entity: ent,
                    view,
                    stamp: LifecycleStamp {
                        effective_tick,
                        spawn_gen,
                        structural_epoch: epoch(scope),
                    },
                    layout,
                    prediction_key,
                }
            });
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
        tail.chain(head.into_iter().flatten())
            .filter_map(|(_, entry)| entry.pending)
    }

    /// Removes a `PendingDespawn` entry that was never transmitted to the peer (e.g. an entity
    /// entered `PendingSpawn` and exited before any `Spawn` or prior generation was ever sent).
    pub fn cancel_unsent_despawn(&mut self, entity: EntityKey) -> bool {
        if matches!(
            self.entries.get(&entity).map(|e| e.phase),
            Some(ScopedEntityPhase::PendingDespawn { .. })
        ) && let Some(removed) = self.entries.remove(&entity)
        {
            self.recycle_slot(removed.slot);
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
        if let Some(entry) = self.entries.get_mut(&entity)
            && let ScopedEntityPhase::PendingSpawn {
                spawn_gen: cur_gen,
                view,
            } = entry.phase
            && cur_gen == spawn_gen
        {
            entry.pending = None;
            entry.phase = ScopedEntityPhase::Active { spawn_gen, view };
            return true;
        }
        false
    }

    /// Confirms client receipt of `Despawn(entity, spawn_gen)`, removing the entry ONLY if
    /// `spawn_gen` still matches (stale ACKs after re-entry are rejected) and returning its
    /// [`SessionEntitySlot`] to the FIFO free list with an incremented 4-bit generation.
    pub fn confirm_despawn_acked(&mut self, entity: EntityKey, spawn_gen: u64) -> bool {
        if let Some(ScopedEntityPhase::PendingDespawn { spawn_gen: cur_gen }) =
            self.entries.get(&entity).map(|e| e.phase)
            && cur_gen == spawn_gen
            && let Some(removed) = self.entries.remove(&entity)
        {
            self.recycle_slot(removed.slot);
            return true;
        }
        false
    }

    /// Iterates over all entities currently visible (`PendingSpawn` or `Active`) with their `ViewMask`.
    pub fn iter_visible(&self) -> impl Iterator<Item = (EntityKey, ViewMask, bool)> + '_ {
        self.entries
            .iter()
            .filter_map(|(&entity, entry)| match entry.phase {
                ScopedEntityPhase::PendingSpawn { view, .. } => Some((entity, view, false)),
                ScopedEntityPhase::Active { view, .. } => Some((entity, view, true)),
                ScopedEntityPhase::PendingDespawn { .. } => None,
            })
    }
}
