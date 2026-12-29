//! Entity identity, authority bindings and compact per-peer wire slots (ADR-0005).

use core::num::NonZeroU64;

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

impl reelback_wire::ReplicatedEntityId for NetworkEntityId {
    #[inline]
    fn to_wire_u64(self) -> u64 {
        self.get()
    }

    #[inline]
    fn from_wire_u64(raw: u64) -> Result<Self, reelback_wire::DecodeError> {
        Self::new(raw).ok_or(reelback_wire::DecodeError::ValueOutOfRange)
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
