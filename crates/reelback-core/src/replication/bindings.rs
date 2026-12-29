//! Host handles, speculative lifetimes and deferred links.
use crate::{BeforeFrame, CompletedTick, EntityKey, NetworkEntityId, PeerId};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
/// Stable action identity across resimulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PredictionKey {
    /// Originating peer.
    pub owner: PeerId,
    /// Triggering input.
    pub input_tick: CompletedTick,
    /// Ordinal within this input.
    pub local_seq: u16,
}
/// Result of registering a speculative object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredictedRegisterOutcome<H> {
    /// First occurrence.
    Registered,
    /// Replay reused this handle.
    Reclaimed(H),
    /// Action still live.
    AlreadyPresent {
        /// Original handle.
        local: Option<H>,
        /// Confirmed identity.
        matched: Option<EntityKey>,
    },
    /// Authoritative object already died.
    AlreadyRetired,
}
#[derive(Debug)]
struct Prediction<H> {
    local: H,
    matched: Option<EntityKey>,
    tentative: bool,
    created_in_replay: bool,
    suspended: bool,
}
/// Retains actions through the rollback horizon, even after death.
#[derive(Debug)]
pub struct PredictedSpawnRegistry<H> {
    active: BTreeMap<PredictionKey, Prediction<H>>,
    matched: BTreeMap<EntityKey, PredictionKey>,
    retired: BTreeSet<(CompletedTick, PredictionKey)>,
    committed: Option<CompletedTick>,
    in_replay: bool,
}
impl<H> Default for PredictedSpawnRegistry<H> {
    fn default() -> Self {
        Self {
            active: BTreeMap::new(),
            matched: BTreeMap::new(),
            retired: BTreeSet::new(),
            committed: None,
            in_replay: false,
        }
    }
}
impl<H: Copy + Ord> PredictedSpawnRegistry<H> {
    /// Empty action history.
    pub fn new() -> Self {
        Self::default()
    }
    /// Publish the proposed handle only if this returns Registered.
    pub fn register_predicted(
        &mut self,
        key: PredictionKey,
        local: H,
    ) -> PredictedRegisterOutcome<H> {
        use PredictedRegisterOutcome::*;
        if let Some(p) = self.active.get_mut(&key) {
            if core::mem::take(&mut p.tentative) {
                return Reclaimed(p.local);
            }
            return AlreadyPresent {
                local: Some(p.local),
                matched: p.matched,
            };
        }
        if self.retired.contains(&(key.input_tick, key)) {
            return AlreadyRetired;
        }
        self.active.insert(
            key,
            Prediction {
                local,
                matched: None,
                tentative: false,
                created_in_replay: self.in_replay,
                suspended: false,
            },
        );
        Registered
    }
    /// Confirm a prediction, rejecting conflicting mappings.
    pub fn match_authoritative(&mut self, key: PredictionKey, entity: EntityKey) -> Option<H> {
        let p = self.active.get_mut(&key)?;
        if p.matched.is_some_and(|e| e != entity)
            || self.matched.get(&entity).is_some_and(|k| *k != key)
        {
            return None;
        }
        p.suspended = false;
        p.matched = Some(entity);
        p.tentative = false;
        self.matched.insert(entity, key);
        Some(p.local)
    }
    /// Suspend a matched object across AOI exits, or release it on permanent death.
    pub fn on_authoritative_exit(
        &mut self,
        entity: EntityKey,
        reason: crate::ExitReason,
    ) -> Option<H> {
        if reason == crate::ExitReason::OutOfInterest {
            let key = self.matched.get(&entity)?;
            self.active.get_mut(key)?.suspended = true;
            None
        } else {
            self.on_authoritative_despawn(entity).map(|(_, h)| h)
        }
    }
    pub(crate) fn suspended(&self, entity: EntityKey) -> bool {
        self.matched
            .get(&entity)
            .and_then(|key| self.active.get(key))
            .is_some_and(|p| p.suspended)
    }
    pub(crate) fn drain_suspended(
        &mut self,
        through: CompletedTick,
    ) -> impl Iterator<Item = (EntityKey, H)> + '_ {
        self.active
            .extract_if(.., move |k, p| p.suspended && k.input_tick <= through)
            .filter_map(|(_, p)| {
                let entity = p.matched?;
                self.matched.remove(&entity);
                Some((entity, p.local))
            })
    }
    /// Retire an action until replay cannot reach its input.
    pub fn on_authoritative_despawn(&mut self, entity: EntityKey) -> Option<(PredictionKey, H)> {
        let k = self.matched.remove(&entity)?;
        let p = self.active.remove(&k)?;
        if self.committed.is_none_or(|t| k.input_tick > t) {
            self.retired.insert((k.input_tick, k));
        }
        Some((k, p.local))
    }
    /// Mark speculative actions in the replay interval.
    pub fn begin_replay(&mut self, restore_frame: BeforeFrame) {
        self.in_replay = true;
        for (k, p) in &mut self.active {
            p.created_in_replay = false;
            p.tentative = p.matched.is_none() && k.input_tick.get() >= restore_frame.get();
        }
    }
    /// Cancel tentative removals and undo predictions registered during an aborted replay,
    /// returning the aborted replay handles to release.
    pub fn abort_replay(&mut self) -> Vec<(PredictionKey, H)> {
        self.in_replay = false;
        let aborted: Vec<_> = self
            .active
            .extract_if(.., |_, p| p.created_in_replay)
            .map(|(k, p)| {
                if let Some(entity) = p.matched {
                    self.matched.remove(&entity);
                }
                (k, p.local)
            })
            .collect();
        for p in self.active.values_mut() {
            p.tentative = false;
        }
        aborted
    }
    /// Return cancelled objects in key order.
    pub fn finish_replay(&mut self) -> Vec<(PredictionKey, H)> {
        self.in_replay = false;
        for p in self.active.values_mut() {
            p.created_in_replay = false;
        }
        self.active
            .extract_if(.., |_, p| p.tentative)
            .map(|(k, p)| (k, p.local))
            .collect()
    }
    /// Drain all unmatched speculative predictions (e.g. on disconnect teardown).
    pub fn drain_unmatched(&mut self) -> Vec<(PredictionKey, H)> {
        self.active
            .extract_if(.., |_, p| p.matched.is_none())
            .map(|(k, p)| (k, p.local))
            .collect()
    }
    /// Remove unmatched predictions strictly older than the allowed lag.
    pub fn drain_expired_unmatched(
        &mut self,
        confirmed_tick: CompletedTick,
        max_age_ticks: u64,
    ) -> Vec<(PredictionKey, H)> {
        self.active
            .extract_if(.., |k, p| {
                p.matched.is_none()
                    && confirmed_tick.get().saturating_sub(k.input_tick.get()) > max_age_ticks
            })
            .map(|(k, p)| (k, p.local))
            .collect()
    }
    /// Forget tombstones through the irreversible frontier.
    pub fn prune_committed(&mut self, committed_tick: CompletedTick) {
        self.committed = self.committed.max(Some(committed_tick));
        while self
            .retired
            .first()
            .is_some_and(|(t, _)| *t <= committed_tick)
        {
            self.retired.pop_first();
        }
    }
}
/// One-to-one live identity mappings.
#[derive(Debug)]
pub struct EntityBindings<H> {
    live: BTreeMap<NetworkEntityId, (EntityKey, H)>,
    reverse: BTreeMap<H, EntityKey>,
}
impl<H> Default for EntityBindings<H> {
    fn default() -> Self {
        Self {
            live: BTreeMap::new(),
            reverse: BTreeMap::new(),
        }
    }
}
impl<H: Copy + Ord> EntityBindings<H> {
    /// Empty bindings.
    pub fn new() -> Self {
        Self::default()
    }
    /// Install the authoritative pair and invalidate aliases in both directions.
    pub fn bind(&mut self, entity: EntityKey, local: H) {
        if let Some(old) = self.entity(local) {
            self.unbind(old);
        }
        if let Some((_, old)) = self.live.insert(entity.network_id, (entity, local)) {
            self.reverse.remove(&old);
        }
        self.reverse.insert(local, entity);
    }
    /// Remove only this exact incarnation.
    pub fn unbind(&mut self, entity: EntityKey) -> Option<H> {
        let h = self.local(entity)?;
        self.live.remove(&entity.network_id);
        self.reverse.remove(&h);
        Some(h)
    }
    /// Resolve an exact incarnation.
    pub fn local(&self, entity: EntityKey) -> Option<H> {
        self.live(entity.network_id)
            .filter(|(e, _)| *e == entity)
            .map(|(_, h)| h)
    }
    /// Reverse lookup.
    pub fn entity(&self, local: H) -> Option<EntityKey> {
        self.reverse.get(&local).copied()
    }
    /// Resolve the current incarnation.
    pub fn live(&self, id: NetworkEntityId) -> Option<(EntityKey, H)> {
        self.live.get(&id).copied()
    }
    /// Enumerate live pairs in network ID order.
    pub fn iter(&self) -> impl Iterator<Item = (EntityKey, H)> + '_ {
        self.live.values().copied()
    }
    /// Release both indexes and return the former live pairs in network ID order.
    pub fn drain(&mut self) -> impl Iterator<Item = (EntityKey, H)> + use<H> {
        self.reverse.clear();
        core::mem::take(&mut self.live).into_values()
    }
    /// Live pair count.
    pub fn len(&self) -> usize {
        self.live.len()
    }
    /// Whether all bindings have been released.
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }
}
/// Explicit reference lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityTarget {
    /// Never retarget across incarnations.
    Exact(EntityKey),
    /// Accept any live incarnation.
    LiveNetworkId(NetworkEntityId),
}
/// Resolution status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveOutcome<H> {
    /// Available now.
    Resolved(H),
    /// Resolver owns the pending link.
    Deferred,
}
/// Link could not be retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceResolverError {
    /// No live source.
    UnboundSource,
    /// Queue full.
    Capacity,
}
/// Link with two live endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedReference<H, R> {
    /// Source identity.
    pub source: EntityKey,
    /// Source handle.
    pub source_handle: H,
    /// Actual target incarnation.
    pub target: EntityKey,
    /// Target handle.
    pub target_handle: H,
    /// Attachment data.
    pub link: R,
}
/// Bounded FIFO pending links.
#[derive(Debug)]
pub struct ReferenceResolver<H, R> {
    max_pending: usize,
    pending: Vec<(EntityKey, H, EntityTarget, R)>,
}
impl<H: Copy + Ord, R> ReferenceResolver<H, R> {
    /// Bound unresolved links.
    pub fn new(max_pending: usize) -> Self {
        Self {
            max_pending,
            pending: Vec::new(),
        }
    }
    /// Cancel all pending links while retaining queue capacity.
    pub fn clear(&mut self) {
        self.pending.clear();
    }
    /// Outstanding links.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
    /// Resolve an endpoint or queue its link.
    pub fn resolve_or_defer(
        &mut self,
        bindings: &EntityBindings<H>,
        source: EntityKey,
        target: EntityTarget,
        link: R,
    ) -> Result<ResolveOutcome<H>, ReferenceResolverError> {
        let h = bindings
            .local(source)
            .ok_or(ReferenceResolverError::UnboundSource)?;
        if let Some(t) = match target {
            EntityTarget::Exact(e) => bindings.local(e),
            EntityTarget::LiveNetworkId(id) => bindings.live(id).map(|(_, l)| l),
        } {
            return Ok(ResolveOutcome::Resolved(t));
        }
        if self.pending.len() >= self.max_pending {
            return Err(ReferenceResolverError::Capacity);
        }
        self.pending.push((source, h, target, link));
        Ok(ResolveOutcome::Deferred)
    }
    /// Drain matching links after validating both handles.
    pub fn on_entity_bound(
        &mut self,
        bindings: &EntityBindings<H>,
        entity: EntityKey,
        target_handle: H,
    ) -> Vec<ResolvedReference<H, R>> {
        if bindings.local(entity) != Some(target_handle) {
            return Vec::new();
        }
        self.pending
            .extract_if(.., |(_, _, target, _)| {
                *target == EntityTarget::Exact(entity)
                    || *target == EntityTarget::LiveNetworkId(entity.network_id)
            })
            .filter_map(|(source, source_handle, _, link)| {
                (bindings.local(source) == Some(source_handle)).then_some(ResolvedReference {
                    source,
                    source_handle,
                    target: entity,
                    target_handle,
                    link,
                })
            })
            .collect()
    }
    /// Cancel dead sources and waits for this exact dead incarnation.
    pub fn on_entity_despawned(&mut self, entity: EntityKey) {
        self.pending
            .retain(|(s, _, t, _)| *s != entity && *t != EntityTarget::Exact(entity))
    }
}
