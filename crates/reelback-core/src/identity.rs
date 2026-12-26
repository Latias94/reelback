//! Three-domain entity identity, branch-stable spawn keys, and compact per-peer wire slots (ADR-0005).

use core::num::NonZeroU64;

use reelback_wire::ComponentId;

use crate::timeline::BeforeFrame;

/// Authenticated peer identifier within a match (`PeerId(0)` is reserved for the server/authority).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u32);

impl PeerId {
    /// Reserved identifier representing the authoritative server or relay.
    pub const SERVER: Self = Self(0);
}

/// Generational connection handle preventing stale transport events from contaminating new peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId {
    /// Driver-local or mux-assigned slot index.
    pub index: u32,
    /// Monotonic slot generation bumped on every reconnect/reuse.
    pub generation: u32,
}

impl SessionId {
    /// Constructs a new generational session handle.
    #[inline]
    #[must_use]
    pub const fn new(index: u32, generation: u32) -> Self {
        Self { index, generation }
    }
}

/// Non-zero session-wide authoritative network entity identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkEntityId(pub NonZeroU64);

impl NetworkEntityId {
    /// Constructs a `NetworkEntityId` if `raw != 0`.
    #[inline]
    #[must_use]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Returns the raw non-zero `u64` identifier.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Domain 1 — Global entity identity shared across all peers and shadow tables (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityKey {
    /// Stable authoritative entity ID.
    pub network_id: NetworkEntityId,
    /// Bumped whenever an entity slot is respawned or reincarnated.
    pub spawn_incarnation: u32,
}

impl EntityKey {
    /// Creates a global entity key.
    #[inline]
    #[must_use]
    pub const fn new(network_id: NetworkEntityId, spawn_incarnation: u32) -> Self {
        Self {
            network_id,
            spawn_incarnation,
        }
    }

    /// Creates a first-incarnation (`spawn_incarnation = 0`) entity key.
    #[inline]
    #[must_use]
    pub const fn initial(network_id: NetworkEntityId) -> Self {
        Self::new(network_id, 0)
    }

    /// Constructs an entity key from a raw non-zero `u64` identifier and incarnation,
    /// returning `None` if `raw_id == 0`.
    #[inline]
    #[must_use]
    pub const fn try_from_raw(raw_id: u64, spawn_incarnation: u32) -> Option<Self> {
        match NetworkEntityId::new(raw_id) {
            Some(network_id) => Some(Self::new(network_id, spawn_incarnation)),
            None => None,
        }
    }
}

/// Domain 2 — Temporal authority binding gating historical inputs and Mode C writes (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorityBinding {
    /// Target entity.
    pub entity: EntityKey,
    /// Authoritative owner peer.
    pub owner: PeerId,
    /// Monotonically increasing ownership transfer epoch.
    pub authority_epoch: u32,
    /// First simulation frame where this binding takes effect.
    pub effective_tick: BeforeFrame,
}

/// Compact per-peer wire handle assigned on `Lane::ReliableOrdered` (14-bit slot + 4-bit gen).
///
/// Reduces per-entity Lane 0 header overhead from ~180 bits down to ~20–28 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionEntitySlot {
    slot: u16,
    generation: u8,
}

impl SessionEntitySlot {
    /// Maximum representable 14-bit slot index (`16383`).
    pub const MAX_SLOT: u16 = (1 << 14) - 1;
    /// Maximum representable 4-bit truncated generation (`15`).
    pub const MAX_GEN: u8 = (1 << 4) - 1;

    /// Constructs a validated compact slot if `slot <= MAX_SLOT` and `generation <= MAX_GEN`.
    #[inline]
    #[must_use]
    pub const fn new(slot: u16, generation: u8) -> Option<Self> {
        if slot > Self::MAX_SLOT || generation > Self::MAX_GEN {
            return None;
        }
        Some(Self { slot, generation })
    }

    /// 14-bit per-peer slot index.
    #[inline]
    #[must_use]
    pub const fn slot(self) -> u16 {
        self.slot
    }

    /// 4-bit wrapped generation.
    #[inline]
    #[must_use]
    pub const fn generation(self) -> u8 {
        self.generation
    }

    /// Packs `(slot, generation)` into the low 18 bits of a `u32`.
    #[inline]
    #[must_use]
    pub const fn to_u32_18(self) -> u32 {
        (self.slot as u32) | ((self.generation as u32) << 14)
    }

    /// Unpacks the low 18 bits of `bits` into a `SessionEntitySlot`.
    #[inline]
    #[must_use]
    pub const fn from_u32_18(bits: u32) -> Option<Self> {
        if (bits >> 18) != 0 {
            return None;
        }
        Self::new((bits & 0x3fff) as u16, ((bits >> 14) & 0x0f) as u8)
    }
}

/// Domain 3 — Per-peer visibility and projection identity decoupled from global shadows (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerProjection {
    /// Target client session.
    pub session: SessionId,
    /// Global entity key being projected.
    pub entity: EntityKey,
    /// Monotonic AOI enter/exit visibility epoch for this peer.
    pub visibility_epoch: u32,
    /// Monotonic view/quantization profile epoch for this peer.
    pub projection_epoch: u32,
    /// Compact wire slot bound via `Lane::ReliableOrdered`.
    pub slot: SessionEntitySlot,
}

/// Branch-stable predictive spawn key resilient to rollback branch divergence (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpawnKey {
    /// Session that initiated the predictive spawn.
    pub owner_session: SessionId,
    /// Monotonic client input command identifier.
    pub input_command_id: u32,
    /// Stable emitter identifier (e.g., weapon slot or ability ID).
    pub emitter_id: u16,
    /// Emission ordinal within `(input_command_id, emitter_id)`.
    pub emission_ordinal: u16,
    /// Archetype or schema fingerprint validating type compatibility.
    pub archetype_schema_id: ComponentId,
}

/// Prediction or AOI structural dependency scope identifier (replaces world-global revisions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeId(pub u32);

impl ScopeId {
    /// Default scope for small single-island rooms.
    pub const DEFAULT: Self = Self(0);
}

/// Stable deduplication key for side effects emitted during speculative/confirmed simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectId {
    /// Frame on which the effect was generated.
    pub frame: BeforeFrame,
    /// Source entity identity (with incarnation).
    pub source: EntityKey,
    /// Stable ordinal within `(frame, source)`.
    pub ordinal: u16,
}

use alloc::{collections::BTreeMap, vec::Vec};
/// Conflicting side of an entity binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityMapError {
    /// Network key already has a local entity.
    DuplicateEntity,
    /// Local entity already has a network key.
    DuplicateLocal,
}
/// Read-only network-to-host entity lookup.
pub trait EntityResolver<K> {
    /// Resolves a network incarnation to a host key.
    fn resolve(&self, entity: EntityKey) -> Option<&K>;
}
/// Bijective host identity table. Both directions are checked before mutation.
#[derive(Debug, Clone)]
pub struct EntityMap<K> {
    local: BTreeMap<EntityKey, K>,
    network: BTreeMap<K, EntityKey>,
}
impl<K> Default for EntityMap<K> {
    fn default() -> Self {
        Self {
            local: BTreeMap::new(),
            network: BTreeMap::new(),
        }
    }
}
impl<K> EntityResolver<K> for EntityMap<K> {
    fn resolve(&self, entity: EntityKey) -> Option<&K> {
        self.local.get(&entity)
    }
}
impl<K: Ord + Clone> EntityMap<K> {
    /// Creates an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Binds two unused identities.
    pub fn bind(&mut self, entity: EntityKey, key: K) -> Result<(), EntityMapError> {
        if self.local.contains_key(&entity) {
            return Err(EntityMapError::DuplicateEntity);
        }
        if self.network.contains_key(&key) {
            return Err(EntityMapError::DuplicateLocal);
        }
        self.network.insert(key.clone(), entity);
        self.local.insert(entity, key);
        Ok(())
    }
    /// Looks up the network identity of a local key.
    #[must_use]
    pub fn network_key(&self, key: &K) -> Option<EntityKey> {
        self.network.get(key).copied()
    }
    /// Removes both directions and returns the host key.
    pub fn unbind(&mut self, entity: EntityKey) -> Option<K> {
        let key = self.local.remove(&entity)?;
        self.network.remove(&key);
        Some(key)
    }
    /// Removes both directions by host key.
    pub fn unbind_local(&mut self, key: &K) -> Option<EntityKey> {
        let entity = self.network.remove(key)?;
        self.local.remove(&entity);
        Some(entity)
    }
    /// Number of live bindings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.local.len()
    }
    /// Whether no bindings remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.local.is_empty()
    }
}
/// Rejected predictive spawn registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnError {
    /// Spawn key already pending.
    Duplicate,
}
/// Pending spawns ordered by deadline and then stable spawn key.
#[derive(Debug, Clone)]
pub struct PredictedSpawns<K> {
    pending: BTreeMap<SpawnKey, (BeforeFrame, K)>,
    deadlines: alloc::collections::BTreeSet<(BeforeFrame, SpawnKey)>,
}
impl<K> Default for PredictedSpawns<K> {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            deadlines: alloc::collections::BTreeSet::new(),
        }
    }
}
impl<K> PredictedSpawns<K> {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Registers a predicted host entity until the supplied exclusive deadline.
    pub fn insert(
        &mut self,
        key: SpawnKey,
        local: K,
        expires: BeforeFrame,
    ) -> Result<(), SpawnError> {
        if self.pending.contains_key(&key) {
            return Err(SpawnError::Duplicate);
        }
        self.pending.insert(key, (expires, local));
        self.deadlines.insert((expires, key));
        Ok(())
    }
    /// Takes a matching prediction for adoption by the authoritative entity.
    pub fn confirm(&mut self, key: SpawnKey) -> Option<K> {
        let (expires, local) = self.pending.remove(&key)?;
        self.deadlines.remove(&(expires, key));
        Some(local)
    }
    /// Takes a rejected prediction for host cleanup.
    pub fn reject(&mut self, key: SpawnKey) -> Option<K> {
        self.confirm(key)
    }
    /// Appends expired predictions in deterministic order, reusing caller storage.
    pub fn expire_into(&mut self, now: BeforeFrame, out: &mut Vec<(SpawnKey, K)>) {
        while let Some(&(deadline, key)) = self.deadlines.first()
            && deadline <= now
        {
            self.deadlines.pop_first();
            if let Some((_, v)) = self.pending.remove(&key) {
                out.push((key, v));
            }
        }
    }
    /// Number of outstanding predictions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }
    /// Whether no predictions remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}
