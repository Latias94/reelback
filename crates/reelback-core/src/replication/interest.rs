//! Per-scope structural epochs, multi-part confirmation cuts, dual-radius AOI interest,
//! and zero-phantom-wall quarantine tables.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use crate::{ConfirmationCut, ConfirmationCutEntry, Timestamp};
use reelback_wire::{DecodeError, ViewMask};

use crate::identity::{EntityKey, PeerId, ScopeId};
use crate::timeline::{BeforeFrame, CompletedTick};

/// Per-scope structural epoch tracker replacing world-global `required_struct_seq` (ADR-0004).
#[derive(Debug, Default, Clone)]
pub struct ScopeEpochTracker {
    epochs: BTreeMap<ScopeId, u32>,
}

impl ScopeEpochTracker {
    /// Creates an empty per-scope tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            epochs: BTreeMap::new(),
        }
    }

    /// Current structural epoch for `scope` (`0` if untouched).
    #[must_use]
    pub fn epoch(&self, scope: ScopeId) -> u32 {
        self.epochs.get(&scope).copied().unwrap_or(0)
    }

    /// Bumps ONLY `scope`'s structural epoch, never stalling unrelated scopes.
    pub fn bump(&mut self, scope: ScopeId) -> u32 {
        let next = self.epoch(scope).saturating_add(1);
        self.epochs.insert(scope, next);
        next
    }

    /// Advances `scope` monotonically when a Lane 2 structural update is applied on the client.
    pub fn advance_to(&mut self, scope: ScopeId, epoch: u32) {
        let cur = self.epoch(scope);
        if epoch > cur {
            self.epochs.insert(scope, epoch);
        }
    }
}

/// Explicit per-scope split-batch completion descriptor for Mode B (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmationCutPart {
    /// Authoritative simulation tick this batch represents.
    pub tick: CompletedTick,
    /// Prediction or AOI scope owning this cut.
    pub scope: ScopeId,
    /// Minimum Lane 2 structural epoch required for `scope` before materialization.
    pub required_structural_epoch: u32,
    /// Zero-based part index (`0..expected_parts`).
    pub part_index: u8,
    /// Total parts belonging to `(scope, tick)` (`1..=64`).
    pub expected_parts: u8,
}

type CutKey = (ScopeId, CompletedTick);
type Arrival = (Timestamp, u64, CutKey);
const MAX_PENDING_CUT_BYTES: usize = 2 * 1024 * 1024;
const CUT_TTL_US: u64 = 30_000_000;
#[derive(Debug, Clone)]
struct PendingCut {
    arrival: Arrival,
    generation: u32,
    parts: BTreeMap<u8, Vec<ConfirmationCutEntry>>,
    bytes: usize,
    required_structural_epoch: u32,
    expected_parts: u8,
    received_mask: u64,
}

impl PendingCut {
    fn full_mask(expected_parts: u8) -> u64 {
        if expected_parts >= 64 {
            u64::MAX
        } else if expected_parts == 0 {
            0
        } else {
            (1u64 << expected_parts) - 1
        }
    }

    fn is_parts_complete(&self) -> bool {
        self.expected_parts > 0 && self.received_mask == Self::full_mask(self.expected_parts)
    }
}

const MAX_PENDING_CUTS_PER_SCOPE: usize = 32;

/// Tracks multi-part Mode B state batches per `(ScopeId, CompletedTick)` without blocking `StateAck`
/// or unrelated scopes on Lane 2 HOL delays, automatically pruning superseded older ticks (ADR-0004).
#[derive(Debug, Default, Clone)]
pub struct ConfirmationCutTracker {
    pending: BTreeMap<CutKey, PendingCut>,
    incomplete: BTreeSet<Arrival>,
    waiting: BTreeSet<Arrival>,
    bytes: usize,
    serial: u64,
    materialized: BTreeMap<ScopeId, CompletedTick>,
}

impl ConfirmationCutTracker {
    /// Creates an empty tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            incomplete: BTreeSet::new(),
            waiting: BTreeSet::new(),
            bytes: 0,
            serial: 0,
            materialized: BTreeMap::new(),
        }
    }

    /// Number of currently tracked pending incomplete cuts across all scopes.
    #[inline]
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    fn remove(&mut self, key: CutKey) -> Option<PendingCut> {
        let cut = self.pending.remove(&key)?;
        self.incomplete.remove(&cut.arrival);
        self.waiting.remove(&cut.arrival);
        self.bytes -= cut.bytes;
        Some(cut)
    }

    pub(crate) fn expire(&mut self, now: Timestamp) {
        while let Some(&(at, _, key)) = self.incomplete.first()
            && now.saturating_sub(at) >= CUT_TTL_US
        {
            self.remove(key);
        }
    }

    /// Records a descriptor without a payload for a standalone tracker.
    pub fn record_part(
        &mut self,
        part: ConfirmationCutPart,
        scope_epochs: &ScopeEpochTracker,
    ) -> Option<CompletedTick> {
        self.receive(
            part,
            0,
            Timestamp::ZERO,
            scope_epochs,
            || Ok(0),
            || Ok(Vec::new()),
        )
        .ok()
        .flatten()
        .map(|c| c.tick)
    }

    // A single admission path owns generation, mask, payloads, and all budget debits.
    pub(crate) fn receive(
        &mut self,
        part: ConfirmationCutPart,
        generation: u32,
        now: Timestamp,
        epochs: &ScopeEpochTracker,
        measure: impl FnOnce() -> Result<usize, DecodeError>,
        decode: impl FnOnce() -> Result<Vec<ConfirmationCutEntry>, DecodeError>,
    ) -> Result<Option<ConfirmationCut>, DecodeError> {
        if !(1..=64).contains(&part.expected_parts) || part.part_index >= part.expected_parts {
            return Err(DecodeError::ValueOutOfRange);
        }
        let key = (part.scope, part.tick);
        if self
            .materialized_tick(part.scope)
            .is_some_and(|t| part.tick <= t)
        {
            return Ok(None);
        }
        let bit = 1u64 << part.part_index;
        let mut scope_victim = None;
        let mut replaced = 0;
        let mut retained = 0;
        if let Some(cut) = self.pending.get(&key) {
            match generation.wrapping_sub(cut.generation) {
                0 => {
                    if cut.expected_parts != part.expected_parts
                        || (generation != 0
                            && cut.required_structural_epoch != part.required_structural_epoch)
                    {
                        return Err(DecodeError::ValueOutOfRange);
                    }
                    if cut.received_mask & bit != 0 {
                        return Ok(None);
                    }
                    retained = cut.bytes;
                }
                1..=0x7fff_ffff => replaced = cut.bytes,
                _ => return Ok(None),
            }
        } else {
            let mut scope = self
                .pending
                .range((part.scope, CompletedTick(0))..=(part.scope, CompletedTick(u64::MAX)));
            if let Some((&oldest, _)) = scope.next()
                && scope.nth(MAX_PENDING_CUTS_PER_SCOPE - 2).is_some()
            {
                if key <= oldest {
                    return Ok(None);
                }
                scope_victim = Some(oldest);
            }
        }
        let charge = measure()?.saturating_add(size_of::<(u8, Vec<ConfirmationCutEntry>)>());
        if charge > MAX_PENDING_CUT_BYTES - retained {
            return Err(DecodeError::BudgetExceeded);
        }
        // The incoming part fits alongside its own retained parts. Validate its
        // entire payload before freeing any unrelated, still usable cut.
        let entries = decode()?;
        if let Some(oldest) = scope_victim {
            self.remove(oldest);
        }
        while self.bytes - replaced > MAX_PENDING_CUT_BYTES - charge {
            let &(_, _, victim) = self
                .incomplete
                .iter()
                .chain(&self.waiting)
                .find(|a| a.2 != key)
                .ok_or(DecodeError::BudgetExceeded)?;
            self.remove(victim);
        }
        if replaced != 0 {
            self.remove(key);
        }
        let cut = self.pending.entry(key).or_insert_with(|| {
            self.serial = self.serial.wrapping_add(1);
            let arrival = (now, self.serial, key);
            self.incomplete.insert(arrival);
            PendingCut {
                generation,
                arrival,
                parts: BTreeMap::new(),
                bytes: 0,
                required_structural_epoch: part.required_structural_epoch,
                expected_parts: part.expected_parts,
                received_mask: 0,
            }
        });
        cut.required_structural_epoch = cut
            .required_structural_epoch
            .max(part.required_structural_epoch);
        cut.received_mask |= bit;
        cut.parts.insert(part.part_index, entries);
        cut.bytes += charge;
        self.bytes += charge;
        if !cut.is_parts_complete() {
            return Ok(None);
        }
        self.incomplete.remove(&cut.arrival);
        self.waiting.insert(cut.arrival);
        Ok(self.take_ready(part.scope, epochs))
    }

    /// Re-evaluates complete cuts after a structural epoch update.
    pub fn try_materialize_scope(
        &mut self,
        scope: ScopeId,
        epochs: &ScopeEpochTracker,
    ) -> Option<CompletedTick> {
        self.take_ready(scope, epochs).map(|c| c.tick)
    }
    pub(crate) fn take_ready(
        &mut self,
        scope: ScopeId,
        epochs: &ScopeEpochTracker,
    ) -> Option<ConfirmationCut> {
        let first = (scope, CompletedTick(0));
        let (&key, _) = self
            .pending
            .range(first..=(scope, CompletedTick(u64::MAX)))
            .rev()
            .find(|(_, c)| {
                c.is_parts_complete() && epochs.epoch(scope) >= c.required_structural_epoch
            })?;
        let cut = self.remove(key)?;
        while let Some((&old, _)) = self.pending.range(first..key).next() {
            self.remove(old);
        }
        self.materialized.insert(scope, key.1);
        Some(ConfirmationCut {
            scope,
            tick: key.1,
            required_structural_epoch: cut.required_structural_epoch,
            entries: cut.parts.into_values().flatten().collect(),
        })
    }

    /// Rewinds an external split-batch tracker alongside a restored rollback branch.
    /// Incomplete parts from the discarded suffix must not combine with new arrivals.
    pub fn rewind_to(&mut self, restore_frame: BeforeFrame) {
        self.pending
            .retain(|&(_, tick), _| tick.get() < restore_frame.get());
        self.incomplete.retain(|a| self.pending.contains_key(&a.2));
        self.waiting.retain(|a| self.pending.contains_key(&a.2));
        self.bytes = self.pending.values().map(|c| c.bytes).sum();
        self.materialized.retain(|_, tick| {
            if let Some(previous) = restore_frame.checked_sub(1) {
                *tick = (*tick).min(previous.after_step());
                true
            } else {
                false
            }
        });
    }

    /// Highest materialized tick for `scope`.
    #[must_use]
    pub fn materialized_tick(&self, scope: ScopeId) -> Option<CompletedTick> {
        self.materialized.get(&scope).copied()
    }
}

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

/// Pluggable AOI / relevance policy seam (ADR-0001, ADR-0005).
pub trait InterestEvaluator {
    /// Evaluates whether `entity` at integer `distance_sq` should be visible to `peer`.
    fn evaluate(
        &self,
        peer: PeerId,
        entity: EntityKey,
        distance_sq: u64,
        currently_visible: bool,
    ) -> InterestDecision;

    /// Determines the [`ViewMask`] granted to `peer` for `entity`.
    fn view_mask(&self, peer: PeerId, entity: EntityKey, owner: Option<PeerId>) -> ViewMask;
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
}

impl InterestEvaluator for DualRadiusInterest {
    fn evaluate(
        &self,
        _peer: PeerId,
        _entity: EntityKey,
        distance_sq: u64,
        currently_visible: bool,
    ) -> InterestDecision {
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

    fn view_mask(&self, peer: PeerId, _entity: EntityKey, owner: Option<PeerId>) -> ViewMask {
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

#[cfg(test)]
mod cut_admission_tests {
    use super::*;

    #[test]
    fn invalid_parts_cannot_evict_scope_or_global_budget_victims() {
        let epochs = ScopeEpochTracker::new();
        let mut tracker = ConfirmationCutTracker::new();
        let part = ConfirmationCutPart {
            scope: ScopeId(1),
            tick: CompletedTick(0),
            part_index: 0,
            expected_parts: 2,
            required_structural_epoch: 0,
        };
        let charge = MAX_PENDING_CUT_BYTES / MAX_PENDING_CUTS_PER_SCOPE
            - size_of::<(u8, Vec<ConfirmationCutEntry>)>();
        for t in 0..32 {
            assert!(
                tracker
                    .receive(
                        ConfirmationCutPart {
                            tick: CompletedTick(t),
                            ..part
                        },
                        1,
                        Timestamp::ZERO,
                        &epochs,
                        || Ok(charge),
                        || Ok(Vec::new())
                    )
                    .is_ok()
            );
        }
        let arrivals = tracker.incomplete.clone();
        for scope in [ScopeId(1), ScopeId(2)] {
            for size in [
                Err(DecodeError::ValueOutOfRange),
                Ok(MAX_PENDING_CUT_BYTES),
                Ok(charge),
            ] {
                let result = tracker.receive(
                    ConfirmationCutPart {
                        scope,
                        tick: CompletedTick(32),
                        ..part
                    },
                    1,
                    Timestamp::ZERO,
                    &epochs,
                    || size,
                    || Err(DecodeError::UnexpectedEof),
                );
                assert!(result.is_err());
                assert_eq!(tracker.incomplete, arrivals);
                assert_eq!(tracker.pending_len(), 32);
                assert_eq!(tracker.bytes, MAX_PENDING_CUT_BYTES);
            }
        }
        assert!(
            tracker
                .receive(
                    ConfirmationCutPart {
                        part_index: 1,
                        ..part
                    },
                    1,
                    Timestamp::ZERO,
                    &epochs,
                    || Ok(0),
                    || Ok(Vec::new())
                )
                .is_ok_and(|cut| cut.is_some_and(|c| c.tick == CompletedTick(0)))
        );
    }
}
