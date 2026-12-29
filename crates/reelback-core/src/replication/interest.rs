use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use reelback_wire::ViewMask;

use crate::identity::{EntityKey, PeerId};
use crate::timeline::{BeforeFrame, CompletedTick};
/// AOI visibility transition for an entity relative to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterestDecision {
    /// Entity entered peer AOI.
    Enter,
    /// Entity remains inside peer AOI.
    Stay,
    /// Entity exited (or remains outside) peer AOI.
    Exit,
}

/// Dual-radius hysteresis AOI policy enforcing `exit >= 1.25 * enter` (`exit_sq >= ceil(25/16 * enter_sq)`)
/// using overflow-safe `u128` arithmetic (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualRadiusInterest {
    /// Squared enter radius in integer units.
    pub enter_radius_sq: u64,
    /// Squared exit radius in integer units (`>= ceil(enter_radius_sq * 25 / 16)`).
    pub exit_radius_sq: u64,
}

impl DualRadiusInterest {
    /// Check the squared 5:4 hysteresis ratio without rounding down.
    pub fn validate(&self) -> Result<(), crate::SessionConfigError> {
        if u128::from(self.exit_radius_sq) * 16 < u128::from(self.enter_radius_sq) * 25 {
            return Err(crate::SessionConfigError::InvalidPresetConstraint);
        }
        Ok(())
    }
    /// Creates a dual-radius policy clamping `exit_radius_sq` up to at least `ceil(1.25^2 * enter_radius_sq)`.
    #[must_use]
    pub const fn new(enter_radius_sq: u64, exit_radius_sq: u64) -> Self {
        let min_exit_u128 = ((enter_radius_sq as u128) * 25).div_ceil(16);
        let min_exit = if min_exit_u128 > (u64::MAX as u128) {
            u64::MAX
        } else {
            min_exit_u128 as u64
        };
        let clamped_exit = if exit_radius_sq < min_exit {
            min_exit
        } else {
            exit_radius_sq
        };
        Self {
            enter_radius_sq,
            exit_radius_sq: clamped_exit,
        }
    }
}
/// Computes the transitive visibility closure over coupled physics islands, parent hierarchies,
/// or support platforms in `O(V + E)` via reverse-adjacency BFS regardless of map iteration
/// order (eliminating quadratic fixed-point rescans on reversed island chains).
pub fn expand_atomic_islands(
    visible: &mut BTreeSet<EntityKey>,
    island_members: &BTreeMap<u32, Vec<EntityKey>>,
) {
    if visible.is_empty() || island_members.is_empty() {
        return;
    }
    let islands: Vec<&[EntityKey]> = island_members.values().map(Vec::as_slice).collect();
    let mut entity_to_islands: BTreeMap<EntityKey, Vec<usize>> = BTreeMap::new();
    for (idx, members) in islands.iter().enumerate() {
        for &entity in *members {
            entity_to_islands.entry(entity).or_default().push(idx);
        }
    }
    let mut visited_island = vec![false; islands.len()];
    let mut queue: VecDeque<EntityKey> = visible.iter().copied().collect();
    while let Some(entity) = queue.pop_front() {
        let Some(adj) = entity_to_islands.get(&entity) else {
            continue;
        };
        for &island_idx in adj {
            if let Some(vis_flag) = visited_island.get_mut(island_idx) {
                if *vis_flag {
                    continue;
                }
                *vis_flag = true;
            }
            if let Some(members) = islands.get(island_idx) {
                for &member in *members {
                    if visible.insert(member) {
                        queue.push_back(member);
                    }
                }
            }
        }
    }
}

impl DualRadiusInterest {
    /// Evaluate distance hysteresis for the current membership.
    pub fn evaluate_distance(&self, distance_sq: u64, currently_visible: bool) -> InterestDecision {
        if currently_visible {
            if distance_sq > self.exit_radius_sq {
                InterestDecision::Exit
            } else {
                InterestDecision::Stay
            }
        } else if distance_sq <= self.enter_radius_sq {
            InterestDecision::Enter
        } else {
            InterestDecision::Exit
        }
    }
}
/// Default owner and observer field selection.
#[derive(Debug, Default, Clone, Copy)]
pub struct OwnershipProjection;
impl OwnershipProjection {
    /// Select public and owner visibility.
    pub fn view_mask(&self, peer: PeerId, _entity: EntityKey, owner: Option<PeerId>) -> ViewMask {
        if owner == Some(peer) {
            ViewMask::PUBLIC.union(ViewMask::OWNER)
        } else {
            ViewMask::PUBLIC
        }
    }
}

/// Entry describing a quarantined entity whose live collision has been disabled immediately
/// on AOI exit / despawn while retaining its handle until `exit_tick < committed` (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineEntry {
    /// Tick on which the entity exited AOI or was despawned.
    pub exit_tick: CompletedTick,
    /// Always `true` once quarantined: live physics collision MUST be disabled immediately.
    pub live_disabled: bool,
}

/// Zero-phantom-wall quarantine table bridging rollback entity retention, AOI re-entry,
/// transactional rollback cancellation, and commit-gated destruction (ADR-0005).
#[derive(Debug, Default, Clone)]
pub struct QuarantineTable {
    entries: BTreeMap<EntityKey, QuarantineEntry>,
    staged_cancellations: Vec<(EntityKey, CompletedTick)>,
}

impl QuarantineTable {
    /// Creates an empty quarantine table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            staged_cancellations: Vec::new(),
        }
    }

    /// Iterates over all currently quarantined `(EntityKey, QuarantineEntry)` pairs in deterministic order.
    pub fn iter(&self) -> impl Iterator<Item = (EntityKey, QuarantineEntry)> + '_ {
        self.entries.iter().map(|(&k, &v)| (k, v))
    }

    /// Places `entity` into immediate live-disabled quarantine at `exit_tick` (monotonic on `exit_tick`).
    ///
    /// Caller MUST immediately disable live collision on the physics host (e.g.
    /// `baryx::set_body_enabled(id, false)`) so exited moving bodies never form phantom walls.
    pub fn quarantine_on_exit(&mut self, entity: EntityKey, exit_tick: CompletedTick) {
        let should_update = self
            .entries
            .get(&entity)
            .is_none_or(|cur| exit_tick >= cur.exit_tick);
        if should_update {
            self.entries.insert(
                entity,
                QuarantineEntry {
                    exit_tick,
                    live_disabled: true,
                },
            );
        }
    }

    /// Removes `entity` from quarantine when the same `EntityKey` re-enters AOI so subsequent
    /// `reclaim_committed` calls never destroy a live re-activated entity.
    pub fn cancel_on_reentry(&mut self, entity: EntityKey) -> bool {
        self.staged_cancellations.retain(|&(e, _)| e != entity);
        self.entries.remove(&entity).is_some()
    }

    /// Returns whether `entity` is currently quarantined (and live-disabled).
    #[inline]
    #[must_use]
    pub fn is_quarantined(&self, entity: EntityKey) -> bool {
        self.entries.contains_key(&entity)
    }

    /// Number of currently quarantined entities awaiting commit reclamation.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entities are currently quarantined.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Stages cancellations for exits at `>= restore_frame`, binding each cancellation to its
    /// exact `exit_tick` so a subsequent newer exit cannot be erased by an older staged plan.
    pub fn stage_rollback_cancellations(
        &mut self,
        restore_frame: BeforeFrame,
    ) -> &[(EntityKey, CompletedTick)] {
        self.staged_cancellations.clear();
        for (&entity, entry) in &self.entries {
            if entry.exit_tick.get() >= restore_frame.get() {
                self.staged_cancellations.push((entity, entry.exit_tick));
            }
        }
        &self.staged_cancellations
    }

    /// Commits staged rollback cancellations after a rollback plan succeeds, removing only entries
    /// whose `exit_tick` still matches the staged tick.
    pub fn commit_staged_cancellations(&mut self) -> Vec<EntityKey> {
        let staged = core::mem::take(&mut self.staged_cancellations);
        let mut committed = Vec::new();
        for (entity, staged_tick) in staged {
            if self
                .entries
                .get(&entity)
                .is_some_and(|e| e.exit_tick == staged_tick)
            {
                self.entries.remove(&entity);
                committed.push(entity);
            }
        }
        committed
    }

    /// Discards staged cancellations when a rollback transaction aborts and rescues pre-plan state.
    pub fn discard_staged_cancellations(&mut self) {
        self.staged_cancellations.clear();
    }

    /// Immediately cancels quarantine records for exits at `>= restore_frame` (call after rollback commits).
    pub fn cancel_on_rollback(&mut self, restore_frame: BeforeFrame) -> Vec<EntityKey> {
        let _ = self.stage_rollback_cancellations(restore_frame);
        self.commit_staged_cancellations()
    }

    /// Returns all quarantined `(EntityKey, exit_tick)` tokens strictly behind `committed`
    /// (`exit_tick < committed`) WITHOUT removing them, enabling two-phase transactional physics
    /// destruction via [`Self::confirm_reclaimed`].
    #[must_use]
    pub fn eligible_for_reclaim(
        &self,
        committed: CompletedTick,
    ) -> Vec<(EntityKey, CompletedTick)> {
        self.entries
            .iter()
            .filter_map(|(&entity, entry)| {
                if entry.exit_tick < committed {
                    Some((entity, entry.exit_tick))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Confirms that a previously quarantined entity was physically destroyed and removes it ONLY
    /// if its live quarantine entry still matches `expected_exit_tick`.
    pub fn confirm_reclaimed(
        &mut self,
        entity: EntityKey,
        expected_exit_tick: CompletedTick,
    ) -> bool {
        if self
            .entries
            .get(&entity)
            .is_some_and(|e| e.exit_tick == expected_exit_tick)
        {
            self.staged_cancellations
                .retain(|&(e, t)| !(e == entity && t == expected_exit_tick));
            self.entries.remove(&entity).is_some()
        } else {
            false
        }
    }

    /// Reclaims entities strictly behind `committed` (`exit_tick < committed`) for physical despawn.
    pub fn reclaim_committed(&mut self, committed: CompletedTick) -> Vec<EntityKey> {
        let ready = self.eligible_for_reclaim(committed);
        let mut out = Vec::with_capacity(ready.len());
        for (entity, exit_tick) in ready {
            if self.confirm_reclaimed(entity, exit_tick) {
                out.push(entity);
            }
        }
        out
    }
}

use reelback_wire::ComponentId;
/// Semantic observer profile independent of the field bit width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectionId(pub u8);
/// Permission ceiling for a projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionSpec {
    /// Maximum visible field set.
    pub view: ViewMask,
    /// Explicit component allowlist, or all components when absent.
    pub allowed_components: Option<Vec<ComponentId>>,
}
/// Fail-closed semantic permission table.
#[derive(Debug, Default, Clone)]
pub struct ProjectionTable(BTreeMap<ProjectionId, ProjectionSpec>);
impl ProjectionTable {
    /// No profiles initially.
    pub fn new() -> Self {
        Self::default()
    }
    /// Define or replace a profile.
    pub fn register(&mut self, id: ProjectionId, mut spec: ProjectionSpec) {
        if let Some(list) = &mut spec.allowed_components {
            list.sort_unstable();
            list.dedup();
        }
        self.0.insert(id, spec);
    }
    /// Intersect a requested view with a component's permissions.
    pub fn project(
        &self,
        id: ProjectionId,
        component: ComponentId,
        requested: ViewMask,
    ) -> Option<ViewMask> {
        let spec = self.0.get(&id)?;
        let view = spec.view.intersection(requested);
        (view != ViewMask::NONE
            && spec
                .allowed_components
                .as_ref()
                .is_none_or(|list| list.binary_search(&component).is_ok()))
        .then_some(view)
    }
}
/// Static visibility room.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InterestRoomId(pub u32);
/// Predicate composable with host-provided spatial and ownership tests.
pub trait InterestFilter {
    /// Membership for this observer.
    fn visible(&self, peer: PeerId, entity: EntityKey) -> bool;
}
impl<F: Fn(PeerId, EntityKey) -> bool> InterestFilter for F {
    fn visible(&self, p: PeerId, e: EntityKey) -> bool {
        self(p, e)
    }
}
/// Observer subscriptions and entity membership.
#[derive(Debug, Default, Clone)]
pub struct StaticRoomInterest {
    peers: Vec<(PeerId, Vec<InterestRoomId>)>,
    entities: BTreeMap<EntityKey, Vec<InterestRoomId>>,
}
fn sorted_insert_room(rooms: &mut Vec<InterestRoomId>, r: InterestRoomId) {
    if let Err(i) = rooms.binary_search(&r) {
        rooms.insert(i, r);
    }
}
fn sorted_remove_room(rooms: &mut Vec<InterestRoomId>, r: InterestRoomId) {
    if let Ok(i) = rooms.binary_search(&r) {
        rooms.remove(i);
    }
}
fn sorted_rooms_overlap(a: &[InterestRoomId], b: &[InterestRoomId]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    while let (Some(&x), Some(&y)) = (a.get(i), b.get(j)) {
        match x.cmp(&y) {
            core::cmp::Ordering::Equal => return true,
            core::cmp::Ordering::Less => i += 1,
            core::cmp::Ordering::Greater => j += 1,
        }
    }
    false
}
impl StaticRoomInterest {
    /// Subscribe a peer.
    pub fn join(&mut self, p: PeerId, r: InterestRoomId) {
        match self.peers.binary_search_by_key(&p, |&(id, _)| id) {
            Ok(i) => {
                if let Some((_, set)) = self.peers.get_mut(i) {
                    sorted_insert_room(set, r);
                }
            }
            Err(i) => self.peers.insert(i, (p, alloc::vec![r])),
        }
    }
    /// Remove every subscription for a disconnected peer.
    pub fn clear_peer(&mut self, peer: PeerId) {
        if let Ok(i) = self.peers.binary_search_by_key(&peer, |&(id, _)| id) {
            self.peers.remove(i);
        }
    }
    /// Unsubscribe a peer.
    pub fn leave(&mut self, p: PeerId, r: InterestRoomId) {
        if let Ok(i) = self.peers.binary_search_by_key(&p, |&(id, _)| id) {
            let empty = if let Some((_, set)) = self.peers.get_mut(i) {
                sorted_remove_room(set, r);
                set.is_empty()
            } else {
                false
            };
            if empty {
                self.peers.remove(i);
            }
        }
    }
    /// Add one membership.
    pub fn assign(&mut self, e: EntityKey, r: InterestRoomId) {
        sorted_insert_room(self.entities.entry(e).or_default(), r);
    }
    /// Remove one membership.
    pub fn remove(&mut self, e: EntityKey, r: InterestRoomId) {
        if let Some(set) = self.entities.get_mut(&e) {
            sorted_remove_room(set, r);
            if set.is_empty() {
                self.entities.remove(&e);
            }
        }
    }
    /// Forget a destroyed entity.
    pub fn clear_entity(&mut self, e: EntityKey) {
        self.entities.remove(&e);
    }
}
impl InterestFilter for StaticRoomInterest {
    fn visible(&self, p: PeerId, e: EntityKey) -> bool {
        let peer_rooms = self
            .peers
            .binary_search_by_key(&p, |&(id, _)| id)
            .ok()
            .and_then(|i| self.peers.get(i))
            .map(|(_, r)| r.as_slice());
        peer_rooms
            .zip(self.entities.get(&e).map(Vec::as_slice))
            .is_some_and(|(a, b)| sorted_rooms_overlap(a, b))
    }
}
/// Team membership and owner overrides.
#[derive(Debug, Default)]
pub struct TeamVisibility {
    /// Current peer teams.
    pub peers: BTreeMap<PeerId, u32>,
    /// Teams allowed to see each entity.
    pub entities: BTreeMap<EntityKey, u32>,
    /// Explicit owners.
    pub owners: BTreeMap<EntityKey, PeerId>,
}
impl InterestFilter for TeamVisibility {
    fn visible(&self, p: PeerId, e: EntityKey) -> bool {
        self.owners.get(&e) == Some(&p)
            || self
                .peers
                .get(&p)
                .zip(self.entities.get(&e))
                .is_some_and(|(a, b)| a == b)
    }
}
/// Combine spatial, room and team predicates. Force visibility bypasses all predicates.
pub struct ComposedInterest<'a> {
    /// All predicates must pass for normal visibility.
    pub filters: &'a [&'a dyn InterestFilter],
    /// Explicit visibility overrides.
    pub force_visible: &'a BTreeSet<EntityKey>,
}
impl InterestFilter for ComposedInterest<'_> {
    fn visible(&self, p: PeerId, e: EntityKey) -> bool {
        self.force_visible.contains(&e) || self.filters.iter().all(|f| f.visible(p, e))
    }
}
