//! Mode C `SharedRelayAuthority` microkernel primitives (ADR-0004).
//!
//! Enforces single-owner per-entity and bounded-island authority without requiring server-side
//! physics simulation:
//! - Monotonic `authority_epoch` per entity (`AcceptedState(entity, tick)` belongs to one valid
//!   [`AuthorityBinding`]).
//! - One-way ownership release back to `session_owner` (on explicit release, lease expiration, or
//!   owner disconnect).
//! - Bounded guest island contagion (`max_island_hops`, `max_guest_entities_per_peer`).
//! - Magnitude-clamped, TTL-decayed collaborator pull vectors delivered exclusively to the
//!   entity's active authoritative owner.
//! - Leaky-bucket kinematic envelope sentinel (`DeltaT` speed ceiling + bounded spatial budget +
//!   single-use `session_owner`-authorized `teleport_epoch`).
//! - Atomic reconnect/failover [`TopologyBarrier`] with timeout enforcement freezing mutations
//!   during `session_owner` migration until all live peers acknowledge `topology_epoch`.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use crate::RelayStateSample;
use reelback_core::{AuthorityBinding, BeforeFrame, EntityKey, PeerId, SendError, Timestamp};

/// Transfer rule for a registered entity.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthorityPolicy {
    /// Only the elected session owner can hold this grant.
    SessionOwnerOnly = 0,
    /// Guests may borrow from the session owner until expiry or release.
    #[default]
    ExclusiveLease = 1,
    /// Transfers require the current owner's consent.
    OwnerApproval = 2,
    /// A validated requester may replace another guest directly.
    AllowOverride = 3,
}

/// Configuration invariants for Mode C [`RelayAuthorityTable`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RelayConfig {
    /// Policy used when registration omits an explicit override.
    pub default_authority_policy: AuthorityPolicy,
    /// Maximum unanswered approvals in the room.
    pub max_pending_lease_approvals: usize,
    /// Time allowed for consent in microseconds.
    pub lease_approval_timeout_us: u64,
    /// Maximum number of tracked entities in the room.
    pub max_entities: usize,
    /// Maximum concurrent guest-owned entities per non-`session_owner` peer (prevents island
    /// hijack across the whole room).
    pub max_guest_entities_per_peer: usize,
    /// Maximum allowed contact-island transfer hop depth (`0` disables guest contagion).
    pub max_island_hops: u8,
    /// Maximum permitted magnitude of any single or aggregated collaborator pull vector.
    pub max_pull_magnitude: f32,
    /// Maximum TTL in ticks for a collaborator pull vector (`1..=max_pull_ttl_ticks`).
    pub max_pull_ttl_ticks: u16,
    /// Maximum active collaborator pull entries retained per entity.
    pub max_pulls_per_entity: usize,
    /// Maximum permitted linear speed in meters/second before triggering a kinematic envelope fault.
    pub max_speed_mps: f32,
    /// Bounded spatial slack bucket in meters tolerating quantization and discrete step jitter.
    pub kinematic_margin_m: f32,
    /// Default guest authority lease duration in microseconds before auto-release to `session_owner`.
    pub guest_lease_duration_us: u64,
    /// Maximum time a [`TopologyBarrier`] waits for peer acknowledgments before evicting stalled peers.
    pub topology_barrier_timeout_us: u64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            default_authority_policy: AuthorityPolicy::ExclusiveLease,
            max_pending_lease_approvals: 128,
            lease_approval_timeout_us: 5_000_000,
            max_entities: 4096,
            max_guest_entities_per_peer: 16,
            max_island_hops: 2,
            max_pull_magnitude: 50.0,
            max_pull_ttl_ticks: 15,
            max_pulls_per_entity: 8,
            max_speed_mps: 40.0,
            kinematic_margin_m: 0.5,
            guest_lease_duration_us: 5_000_000,
            topology_barrier_timeout_us: 5_000_000,
        }
    }
}

impl RelayConfig {
    /// Validates all Mode C configuration parameters.
    pub fn validate(&self) -> Result<(), RelayError> {
        if self.max_entities == 0
            || self.lease_approval_timeout_us == 0
            || self.max_pull_ttl_ticks == 0
            || self.max_pulls_per_entity == 0
            || self.guest_lease_duration_us == 0
            || self.topology_barrier_timeout_us == 0
        {
            return Err(RelayError::InvalidConfig);
        }
        if !self.max_pull_magnitude.is_finite()
            || self.max_pull_magnitude <= 0.0
            || !self.max_speed_mps.is_finite()
            || self.max_speed_mps <= 0.0
            || !self.kinematic_margin_m.is_finite()
            || self.kinematic_margin_m < 0.0
        {
            return Err(RelayError::InvalidConfig);
        }
        Ok(())
    }

    /// Cooperative rooms with shorter leases and tighter movement limits.
    #[must_use]
    pub fn cooperative() -> Self {
        Self {
            max_entities: 2048,
            max_guest_entities_per_peer: 12,
            max_pull_magnitude: 40.0,
            max_pull_ttl_ticks: 12,
            max_speed_mps: 35.0,
            guest_lease_duration_us: 4_000_000,
            ..Self::default()
        }
    }

    /// Builds a validated [`RelayAuthorityTable`] rooted at `session_owner`.
    pub fn build_authority_table(
        &self,
        session_owner: PeerId,
    ) -> Result<RelayAuthorityTable, RelayError> {
        RelayAuthorityTable::new(*self, session_owner)
    }
}

/// Typed zero-panic errors returned by Mode C authority & relay checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayError {
    /// Bulk framing or transfer budget error.
    Bulk(reelback_core::BulkError),
    /// A property count, cache or routing limit was exceeded.
    CapacityExceeded,
    /// Truncated or structurally invalid wire message.
    Malformed,
    /// Payload outside the relay wire domain.
    PayloadInvalid,
    /// No writable local grant for this entity.
    MissingAuthority,
    /// Connection has not completed synchronization.
    NotReady,
    /// The sequence space of this grant is exhausted.
    SequenceExhausted,
    /// Driver rejected an outbound command.
    Send(SendError),
    /// Configuration parameters failed validation.
    InvalidConfig,
    /// Room is paused behind an active `TopologyBarrier` during `session_owner` migration.
    TopologyBarrierActive {
        /// Current barrier epoch awaiting peer acknowledgments.
        topology_epoch: u32,
    },
    /// Incoming state or control referenced a stale or mismatched `authority_epoch`.
    StaleAuthorityEpoch {
        /// Expected authoritative epoch.
        expected: u32,
        /// Received epoch.
        received: u32,
    },
    /// Sender is not authorized to perform the requested write or control action.
    UnauthorizedPeer,
    /// Referenced entity is not registered in the relay authority table.
    UnknownEntity,
    /// Entity was already registered.
    DuplicateEntity,
    /// A retained tombstone prevents reuse of this exact incarnation.
    EntityDespawned,
    /// Duplicate or older sample in the same authority generation.
    StaleStateSequence,
    /// Per-entity or aggregate payload limit would be exceeded.
    StateCapacityExceeded,
    /// Room entity table reached `max_entities`.
    EntityCapacityExceeded,
    /// Peer exceeded `max_guest_entities_per_peer`.
    GuestQuotaExceeded,
    /// Requested guest island hop depth exceeded `max_island_hops`.
    IslandHopLimitExceeded,
    /// Displacement exceeded leaky-bucket `max_speed_mps * dt + budget_m` without a fresh,
    /// monotonically increasing `session_owner`-authorized `teleport_epoch`.
    KinematicEnvelopeViolation,
    /// Position or pull vector outside the simulation float domain, or invalid TTL.
    InvalidVector,
    /// Topology acknowledgment epoch did not match active barrier epoch.
    StaleTopologyEpoch,
    /// Monotonic `u32` authority, teleport, or topology epoch reached `u32::MAX`.
    EpochExhausted,
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bulk(error) => error.fmt(f),
            Self::CapacityExceeded => f.write_str("relay capacity exceeded"),
            Self::Malformed => f.write_str("malformed relay message"),
            Self::PayloadInvalid => f.write_str("invalid relay payload"),
            Self::MissingAuthority => f.write_str("no local authority for this entity"),
            Self::NotReady => f.write_str("relay synchronization in progress"),
            Self::SequenceExhausted => f.write_str("relay state sequence exhausted"),
            Self::Send(error) => write!(f, "relay send failed ({error})"),
            Self::InvalidConfig => f.write_str("invalid Mode C relay configuration"),
            Self::TopologyBarrierActive { topology_epoch } => {
                write!(f, "topology barrier active at epoch {topology_epoch}")
            }
            Self::StaleAuthorityEpoch { expected, received } => {
                write!(
                    f,
                    "stale authority epoch (expected {expected}, got {received})"
                )
            }
            Self::UnauthorizedPeer => f.write_str("peer not authorized for entity action"),
            Self::UnknownEntity => f.write_str("unknown relay entity"),
            Self::EntityDespawned => f.write_str("entity incarnation was despawned"),
            Self::StaleStateSequence => f.write_str("stale relay state sequence"),
            Self::StateCapacityExceeded => f.write_str("relay state payload capacity exceeded"),
            Self::DuplicateEntity => f.write_str("duplicate relay entity registration"),
            Self::EntityCapacityExceeded => f.write_str("relay entity capacity exceeded"),
            Self::GuestQuotaExceeded => f.write_str("guest island entity quota exceeded"),
            Self::IslandHopLimitExceeded => f.write_str("guest island hop limit exceeded"),
            Self::KinematicEnvelopeViolation => f.write_str("kinematic speed envelope violation"),
            Self::InvalidVector => f.write_str("non-finite vector or invalid TTL"),
            Self::StaleTopologyEpoch => f.write_str("stale topology epoch"),
            Self::EpochExhausted => f.write_str("monotonic u32 relay epoch exhausted"),
        }
    }
}

impl core::error::Error for RelayError {}

/// The lease retired by a successful permanent unregistration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnregisterOutcome {
    /// Exact authority generation that was removed.
    pub binding: AuthorityBinding,
}

/// Authoritative kinematic sample checked by the Mode C envelope sentinel.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KinematicSample {
    /// World-space position in meters `[x, y, z]`.
    pub position_m: [f32; 3],
    /// Monotonic observation timestamp.
    pub observed_at: Timestamp,
    /// Teleport authorization counter matching [`AuthorityLease::teleport_epoch`].
    pub teleport_epoch: u32,
}

/// Active single-owner lease and kinematic tracking state for one Mode C entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AuthorityLease {
    /// Canonical domain-2 authority binding (`entity`, `owner`, `authority_epoch`, `effective_tick`).
    pub binding: AuthorityBinding,
    /// Whether this entity is currently held under a bounded guest island lease.
    pub is_guest: bool,
    /// Contact-island hop distance from the guest peer's root entity (`0` for primary owned).
    pub island_hop: u8,
    /// Expiration timestamp for guest leases (`None` for permanent `session_owner` ownership).
    pub leased_until: Option<Timestamp>,
    /// Monotonic teleport epoch authorized exclusively by `session_owner`.
    pub teleport_epoch: u32,
    /// Highest `teleport_epoch` already consumed by an accepted state update (prevents replay).
    pub consumed_teleport_epoch: u32,
    /// Remaining leaky-bucket spatial slack in meters (`0.0..=config.kinematic_margin_m`).
    pub kinematic_budget_m: f64,
    /// Last accepted kinematic sample for envelope verification.
    pub last_sample: Option<KinematicSample>,
}

impl AuthorityLease {
    fn accept_sample(
        &mut self,
        config: &RelayConfig,
        sample: KinematicSample,
    ) -> Result<(), RelayError> {
        // Reject future un-authorized epochs AND rollback replay of already-consumed epochs.
        if sample.teleport_epoch > self.teleport_epoch
            || sample.teleport_epoch < self.consumed_teleport_epoch
        {
            return Err(RelayError::KinematicEnvelopeViolation);
        }

        let max_margin = f64::from(config.kinematic_margin_m);
        let teleport_authorized = sample.teleport_epoch > self.consumed_teleport_epoch;

        if let Some(prev) = self.last_sample {
            if sample.observed_at < prev.observed_at {
                return Err(RelayError::KinematicEnvelopeViolation);
            }
            if teleport_authorized {
                self.kinematic_budget_m = max_margin;
            } else {
                let dt_us = sample
                    .observed_at
                    .as_micros()
                    .saturating_sub(prev.observed_at.as_micros());
                let dt_sec = (dt_us as f64) * 1.0e-6;
                let allowed = self.kinematic_budget_m + f64::from(config.max_speed_mps) * dt_sec;
                let dist_sq: f64 = sample
                    .position_m
                    .into_iter()
                    .zip(prev.position_m)
                    .map(|(x, y)| {
                        let delta = f64::from(x) - f64::from(y);
                        delta * delta
                    })
                    .sum();
                if !dist_sq.is_finite() || !allowed.is_finite() {
                    return Err(RelayError::KinematicEnvelopeViolation);
                }
                let dist = libm_sqrt_f64(dist_sq);
                if !dist.is_finite() || dist > allowed {
                    return Err(RelayError::KinematicEnvelopeViolation);
                }
                // Consume spatial slack on bursts (`dt == 0` cannot repeatedly harvest margin),
                // replenishing up to `kinematic_margin_m` as time advances below `max_speed_mps`.
                let raw_remaining = allowed - dist;
                self.kinematic_budget_m = if raw_remaining > max_margin {
                    max_margin
                } else if raw_remaining > 0.0 {
                    raw_remaining
                } else {
                    0.0
                };
            }
        } else {
            self.kinematic_budget_m = max_margin;
        }

        self.consumed_teleport_epoch = sample.teleport_epoch;
        self.last_sample = Some(sample);
        Ok(())
    }
}

/// Clamped, TTL-decayed collaborator pull vector submitted by a non-owner peer (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CollaboratorPull {
    /// Submitting non-owner peer.
    pub from_peer: PeerId,
    /// Target entity owned by another peer.
    pub entity: EntityKey,
    /// Magnitude-clamped pull force/velocity vector `[x, y, z]`.
    pub clamped_xyz: [f32; 3],
    /// Initial TTL in ticks (strictly `>= 1`).
    pub initial_ttl: u16,
    /// Remaining ticks before expiration.
    pub remaining_ttl: u16,
}

impl CollaboratorPull {
    /// Returns the linearly TTL-decayed pull vector for the current tick.
    #[must_use]
    pub fn decayed_xyz(&self) -> [f32; 3] {
        if self.initial_ttl == 0 || self.remaining_ttl == 0 {
            return [0.0, 0.0, 0.0];
        }
        let scale = f64::from(self.remaining_ttl) / f64::from(self.initial_ttl);
        self.clamped_xyz
            .map(|x| normalize_wire_f32((f64::from(x) * scale) as f32))
    }
}

/// Aggregated collaborator pull output ready to forward to an entity's authoritative owner.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OwnerPullBatch {
    /// Current authoritative owner of `entity`.
    pub owner: PeerId,
    /// Target entity.
    pub entity: EntityKey,
    /// Aggregated, magnitude-clamped, TTL-decayed pull vector `[x, y, z]`.
    pub pull_xyz: [f32; 3],
    /// Maximum remaining TTL (before this tick's decrement) among contributing pulls.
    pub ttl_ticks: u16,
}

/// Atomic reconnect & `session_owner` failover barrier (ADR-0004).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyBarrier {
    /// Monotonic room topology epoch bumped on every `session_owner` migration.
    pub topology_epoch: u32,
    /// Currently elected `session_owner`.
    pub session_owner: PeerId,
    /// Peers required to acknowledge `topology_epoch` before mutations resume.
    pending_acks: BTreeSet<PeerId>,
    /// Timestamp when the active migration started (for timeout eviction).
    started_at: Option<Timestamp>,
}

impl TopologyBarrier {
    /// Creates an open barrier initialized with `session_owner` at `topology_epoch = 1`.
    #[must_use]
    pub fn new(session_owner: PeerId) -> Self {
        Self {
            topology_epoch: 1,
            session_owner,
            pending_acks: BTreeSet::new(),
            started_at: None,
        }
    }

    /// Returns `true` when mutations are frozen awaiting topology acknowledgments.
    #[inline]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.started_at.is_some()
    }

    /// Timestamp when the current active barrier started, if active.
    #[inline]
    #[must_use]
    pub const fn started_at(&self) -> Option<Timestamp> {
        self.started_at
    }

    /// Number of peers still pending acknowledgment for `topology_epoch`.
    #[inline]
    #[must_use]
    pub fn pending_ack_count(&self) -> usize {
        self.pending_acks.len()
    }

    /// Begins an atomic topology migration to `new_owner`, freezing writes until every peer in
    /// `required_peers` acknowledges the bumped `topology_epoch`.
    pub fn begin_migration(
        &mut self,
        new_owner: PeerId,
        required_peers: impl IntoIterator<Item = PeerId>,
        now: Timestamp,
    ) -> u32 {
        self.topology_epoch = self.topology_epoch.saturating_add(1);
        self.session_owner = new_owner;
        self.pending_acks.clear();
        for p in required_peers {
            self.pending_acks.insert(p);
        }
        self.started_at = (!self.pending_acks.is_empty()).then_some(now);
        self.topology_epoch
    }

    /// Records a peer's acknowledgment of `epoch`, lifting the barrier once all peers confirm.
    pub fn ack_peer(&mut self, peer: PeerId, epoch: u32) -> Result<bool, RelayError> {
        if epoch != self.topology_epoch {
            return Err(RelayError::StaleTopologyEpoch);
        }
        self.drop_peer(peer);
        Ok(!self.is_active())
    }

    /// Removes a disconnected peer from the pending ack set so dead peers cannot deadlock migration.
    pub fn drop_peer(&mut self, peer: PeerId) {
        self.pending_acks.remove(&peer);
        if self.pending_acks.is_empty() {
            self.started_at = None;
        }
    }

    fn pending_peers(&self) -> Vec<PeerId> {
        self.pending_acks.iter().copied().collect()
    }
}

/// Summary returned when a peer disconnects from a Mode C relay room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDisconnectReport {
    /// Entities whose ownership reverted one-way back to `session_owner`.
    pub released_entities: Vec<AuthorityBinding>,
    /// Set if the disconnected peer was `session_owner` and failover elected a new owner behind
    /// a `TopologyBarrier` (`(new_owner, new_topology_epoch)`).
    pub owner_migration: Option<(PeerId, u32)>,
}

/// Outcome of polling [`TopologyBarrier`] timeout eviction.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BarrierTimeoutReport {
    /// Peers evicted for failing to acknowledge `topology_epoch` within `topology_barrier_timeout_us`.
    pub evicted_peers: Vec<PeerId>,
    /// Entities released back to `session_owner` due to evictions.
    pub released_entities: Vec<AuthorityBinding>,
    /// Set if evicting stalled peers also triggered a fresh `session_owner` migration.
    pub owner_migration: Option<(PeerId, u32)>,
}

pub(crate) struct StateUpdate {
    pub entity: EntityKey,
    pub authority_epoch: u32,
    pub state_seq: u32,
    pub sample: KinematicSample,
    pub payload: reelback_core::Payload,
}

struct EntityRecord {
    policy: AuthorityPolicy,
    parent: Option<EntityKey>,
    lease: AuthorityLease,
    latest_state: Option<RelayStateSample>,
}

impl EntityRecord {
    // Expiry, disconnect and empty-room recovery cannot leave a departed
    // writer in charge. Keep kinematic history even if the wire epoch is full.
    fn reassign(
        &mut self,
        owner: PeerId,
        tick: BeforeFrame,
        cached_bytes: &mut usize,
    ) -> AuthorityBinding {
        let lease = &mut self.lease;
        let binding = &mut lease.binding;
        binding.owner = owner;
        binding.effective_tick = tick;
        if let Some(next) = binding.authority_epoch.checked_add(1) {
            binding.authority_epoch = next;
        } else if let Some(stale) = self
            .latest_state
            .take_if(|sample| !sample.fits_grant(*binding, lease.teleport_epoch))
        {
            *cached_bytes -= stale.payload.len();
        }
        lease.is_guest = false;
        lease.island_hop = 0;
        lease.leased_until = None;
        *binding
    }
}

struct BoundedTombstones {
    keys: BTreeSet<EntityKey>,
    order: VecDeque<EntityKey>,
    capacity: usize,
}

impl BoundedTombstones {
    fn new(capacity: usize) -> Self {
        Self {
            keys: BTreeSet::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    fn retire(&mut self, entity: EntityKey) {
        if self.order.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.keys.remove(&oldest);
        }
        self.order.push_back(entity);
        self.keys.insert(entity);
    }
}

/// Single-source Mode C `SharedRelayAuthority` engine enforcing ADR-0004 §3.
pub struct RelayAuthorityTable {
    config: RelayConfig,
    barrier: TopologyBarrier,
    live_peers: BTreeSet<PeerId>,
    entities: BTreeMap<EntityKey, EntityRecord>,
    cached_bytes: usize,
    pulls: BTreeMap<EntityKey, VecDeque<CollaboratorPull>>,
    tombstones: BoundedTombstones,
}

impl RelayAuthorityTable {
    /// Constructs a validated Mode C authority table with `session_owner` already marked live.
    pub fn new(config: RelayConfig, session_owner: PeerId) -> Result<Self, RelayError> {
        let mut table = Self::new_empty(config, session_owner)?;
        table.live_peers.insert(session_owner);
        Ok(table)
    }

    /// Constructs a validated Mode C authority table with an initially empty room (no phantom
    /// pre-joined owner). The first live peer to join becomes `session_owner`.
    pub fn new_empty(config: RelayConfig, preferred_owner: PeerId) -> Result<Self, RelayError> {
        config.validate()?;
        Ok(Self {
            config,
            barrier: TopologyBarrier::new(preferred_owner),
            live_peers: BTreeSet::new(),
            entities: BTreeMap::new(),
            cached_bytes: 0,
            pulls: BTreeMap::new(),
            tombstones: BoundedTombstones::new(config.max_entities.saturating_mul(2)),
        })
    }

    /// Active room configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// Current `session_owner` peer.
    #[inline]
    #[must_use]
    pub const fn session_owner(&self) -> PeerId {
        self.barrier.session_owner
    }

    /// Current monotonic `topology_epoch`.
    #[inline]
    #[must_use]
    pub const fn topology_epoch(&self) -> u32 {
        self.barrier.topology_epoch
    }

    /// Read-only view of the active topology barrier.
    #[inline]
    #[must_use]
    pub const fn barrier(&self) -> &TopologyBarrier {
        &self.barrier
    }

    /// Returns `true` if `peer` is currently live in the room.
    #[inline]
    #[must_use]
    pub fn is_peer_live(&self, peer: PeerId) -> bool {
        self.live_peers.contains(&peer)
    }

    /// Number of currently live peers in the room.
    #[inline]
    #[must_use]
    pub fn live_peer_count(&self) -> usize {
        self.live_peers.len()
    }

    /// Registers an authenticated peer joining the room.
    ///
    /// Registers a peer in the live topology and stamps any empty-room orphan reassignments at
    /// `now_tick`.
    ///
    /// - If the room was empty (no live `session_owner`), `peer` is promoted to `session_owner`
    ///   and orphaned entities are reassigned to `peer`, preserving kinematic history and budget.
    ///   At epoch exhaustion only samples compatible with the new binding survive.
    /// - If a [`TopologyBarrier`] is currently active and `peer` is newly joining, `peer` is added
    ///   to `pending_acks` so the barrier cannot lift before the newly joined peer confirms the
    ///   active topology epoch.
    pub fn join_peer(&mut self, peer: PeerId, now_tick: BeforeFrame) -> Vec<AuthorityBinding> {
        let was_empty = self.live_peers.is_empty();
        let inserted = self.live_peers.insert(peer);
        if was_empty {
            let old_owner = self.barrier.session_owner;
            self.barrier.session_owner = peer;
            self.barrier.pending_acks.clear();
            self.barrier.started_at = None;
            if old_owner != peer {
                self.barrier.topology_epoch = self.barrier.topology_epoch.saturating_add(1);
            }
            let mut reassigned = Vec::new();
            for record in self.entities.values_mut() {
                reassigned.push(record.reassign(peer, now_tick, &mut self.cached_bytes));
            }
            return reassigned;
        }
        if inserted && self.barrier.is_active() {
            self.barrier.pending_acks.insert(peer);
        }
        Vec::new()
    }

    /// Deterministic read-only iterator over all registered entity leases (`BTreeMap` order).
    pub fn leases(&self) -> impl ExactSizeIterator<Item = &AuthorityLease> {
        self.entities.values().map(|e| &e.lease)
    }

    /// Earliest upcoming guest lease expiration timestamp across all active guest leases.
    ///
    /// Returns `None` while [`TopologyBarrier`] is active (because `expire_guest_leases` is
    /// suspended during failover barriers), preventing wakeup-driven loops from busy-spinning on
    /// already-elapsed timestamps.
    #[must_use]
    pub fn next_lease_expiry(&self) -> Option<Timestamp> {
        if self.barrier.is_active() {
            return None;
        }
        self.leases().filter_map(|lease| lease.leased_until).min()
    }

    /// Returns the active [`AuthorityLease`] for `entity`, if registered.
    #[must_use]
    pub fn lease(&self, entity: EntityKey) -> Option<&AuthorityLease> {
        self.entities.get(&entity).map(|e| &e.lease)
    }

    /// Counts how many guest-leased entities `peer` currently holds.
    #[must_use]
    pub fn guest_count_for_peer(&self, peer: PeerId) -> usize {
        self.leases()
            .filter(|l| l.is_guest && l.binding.owner == peer)
            .count()
    }

    /// Registers a new entity owned initially by `session_owner` (`authority_epoch = 1`).
    ///
    /// Exclusively callable by the live `session_owner` so guest peers cannot bypass
    /// `max_guest_entities_per_peer`, squat `EntityKey`s, or exhaust `max_entities`.
    pub fn register_entity(
        &mut self,
        entity: EntityKey,
        caller: PeerId,
        tick: BeforeFrame,
        initial_pos_m: Option<[f32; 3]>,
        now: Timestamp,
    ) -> Result<AuthorityBinding, RelayError> {
        self.register_entity_with_policy(
            entity,
            caller,
            tick,
            initial_pos_m,
            now,
            self.config.default_authority_policy,
        )
    }

    /// Registers an entity with an explicit ownership rule.
    pub fn register_entity_with_policy(
        &mut self,
        entity: EntityKey,
        caller: PeerId,
        tick: BeforeFrame,
        initial_pos_m: Option<[f32; 3]>,
        now: Timestamp,
        policy: AuthorityPolicy,
    ) -> Result<AuthorityBinding, RelayError> {
        self.ensure_barrier_open()?;
        if caller != self.barrier.session_owner || !self.live_peers.contains(&caller) {
            return Err(RelayError::UnauthorizedPeer);
        }
        if self.is_despawned(entity) {
            return Err(RelayError::EntityDespawned);
        }
        if self.entities.contains_key(&entity) {
            return Err(RelayError::DuplicateEntity);
        }
        if self.entities.len() >= self.config.max_entities {
            return Err(RelayError::EntityCapacityExceeded);
        }
        let last_sample = match initial_pos_m {
            Some(pos) => {
                validate_vec3(pos)?;
                Some(KinematicSample {
                    position_m: pos,
                    observed_at: now,
                    teleport_epoch: 0,
                })
            }
            None => None,
        };
        let binding = AuthorityBinding {
            entity,
            owner: caller,
            authority_epoch: 1,
            effective_tick: tick,
        };
        self.entities.insert(
            entity,
            EntityRecord {
                policy,
                parent: None,
                latest_state: None,
                lease: AuthorityLease {
                    binding,
                    is_guest: false,
                    island_hop: 0,
                    leased_until: None,
                    teleport_epoch: 0,
                    consumed_teleport_epoch: 0,
                    kinematic_budget_m: f64::from(self.config.kinematic_margin_m),
                    last_sample,
                },
            },
        );
        Ok(binding)
    }

    /// Whether this incarnation is among the last twice max_entities despawns.
    #[must_use]
    pub fn is_despawned(&self, entity: EntityKey) -> bool {
        self.tombstones.keys.contains(&entity)
    }

    pub(crate) fn cached_states_fit(&self, payload_limit: usize) -> bool {
        self.entities.values().all(|record| {
            record
                .latest_state
                .as_ref()
                .is_none_or(|s| s.payload.len() <= payload_limit)
        })
    }

    pub(crate) fn next_entity(&self, after: Option<EntityKey>) -> Option<EntityKey> {
        use core::ops::Bound::{Excluded, Unbounded};
        self.entities
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .next()
            .map(|(&key, _)| key)
    }

    /// Latest accepted application state, including its original grant across handoffs.
    pub fn latest_state(&self, entity: EntityKey) -> Option<&RelayStateSample> {
        self.entities.get(&entity)?.latest_state.as_ref()
    }

    /// Retires an incarnation and its pulls. Respawns must use a fresh incarnation.
    pub fn unregister_entity(
        &mut self,
        entity: EntityKey,
        caller: PeerId,
        authority_epoch: u32,
    ) -> Result<UnregisterOutcome, RelayError> {
        self.ensure_barrier_open()?;
        let binding = self.lease(entity).ok_or(RelayError::UnknownEntity)?.binding;
        if !self.is_peer_live(caller) || (caller != binding.owner && caller != self.session_owner())
        {
            return Err(RelayError::UnauthorizedPeer);
        }
        check_authority_epoch(binding, authority_epoch)?;
        if let Some(state) = self
            .entities
            .remove(&entity)
            .and_then(|record| record.latest_state)
        {
            self.cached_bytes -= state.payload.len();
        }
        self.pulls.remove(&entity);
        for record in self.entities.values_mut() {
            if record.parent == Some(entity) {
                record.parent = None;
            }
        }
        self.tombstones.retire(entity);
        Ok(UnregisterOutcome { binding })
    }

    /// Active rule for a registered incarnation.
    pub fn authority_policy(&self, entity: EntityKey) -> Option<AuthorityPolicy> {
        self.entities.get(&entity).map(|e| e.policy)
    }

    fn require_session_owner(&self, caller: PeerId) -> Result<(), RelayError> {
        self.ensure_barrier_open()?;
        if caller != self.session_owner() || !self.is_peer_live(caller) {
            return Err(RelayError::UnauthorizedPeer);
        }
        Ok(())
    }

    /// Changes the rule, reclaiming a guest grant atomically for owner-only entities.
    pub fn set_entity_authority_policy(
        &mut self,
        entity: EntityKey,
        policy: AuthorityPolicy,
        caller: PeerId,
        tick: BeforeFrame,
    ) -> Result<Option<AuthorityBinding>, RelayError> {
        self.require_session_owner(caller)?;
        let binding = self.lease(entity).ok_or(RelayError::UnknownEntity)?.binding;
        let reclaimed = if policy == AuthorityPolicy::SessionOwnerOnly && binding.owner != caller {
            Some(self.release_to_session_owner(entity, caller, binding.authority_epoch, tick)?)
        } else {
            None
        };
        self.entities
            .get_mut(&entity)
            .ok_or(RelayError::UnknownEntity)?
            .policy = policy;
        Ok(reclaimed)
    }

    /// Links a contact island. Missing ancestors and cycles leave the graph unchanged.
    pub fn set_entity_parent(
        &mut self,
        child: EntityKey,
        parent: Option<EntityKey>,
        caller: PeerId,
    ) -> Result<(), RelayError> {
        self.require_session_owner(caller)?;
        let mut cursor = parent;
        while let Some(key) = cursor {
            if key == child {
                return Err(RelayError::PayloadInvalid);
            }
            cursor = self
                .entities
                .get(&key)
                .ok_or(RelayError::UnknownEntity)?
                .parent;
        }
        self.entities
            .get_mut(&child)
            .ok_or(RelayError::UnknownEntity)?
            .parent = parent;
        Ok(())
    }

    // Walk the full live parent chain so reparenting an ancestor never relies on stale cached hops.
    fn effective_depth(
        &self,
        record: &EntityRecord,
        requester: PeerId,
        claimed: u8,
    ) -> Result<u8, RelayError> {
        let mut hops = 0u8;
        let mut depth = claimed;
        let mut cursor = record.parent;
        while let Some(key) = cursor {
            hops = hops
                .checked_add(1)
                .ok_or(RelayError::IslandHopLimitExceeded)?;
            let ancestor = self.entities.get(&key).ok_or(RelayError::UnknownEntity)?;
            depth = depth.max(hops);
            if ancestor.lease.binding.owner == requester {
                let via_ancestor = hops
                    .checked_add(ancestor.lease.island_hop)
                    .ok_or(RelayError::IslandHopLimitExceeded)?;
                depth = depth.max(via_ancestor);
            }
            cursor = ancestor.parent;
        }
        if depth > self.config.max_island_hops || self.config.max_island_hops == 0 {
            return Err(RelayError::IslandHopLimitExceeded);
        }
        Ok(depth)
    }

    /// Attempts a synchronous grant. Transfers requiring consent use the room approval flow.
    pub fn request_guest_island_lease(
        &mut self,
        entity: EntityKey,
        requester: PeerId,
        hop_depth: u8,
        tick: BeforeFrame,
        now: Timestamp,
    ) -> Result<AuthorityBinding, RelayError> {
        match self.decide_lease(entity, requester, hop_depth, tick, now, None)? {
            crate::LeaseDecisionOutcome::Granted { binding, .. }
            | crate::LeaseDecisionOutcome::Renewed { binding } => Ok(binding),
            _ => Err(RelayError::UnauthorizedPeer),
        }
    }

    pub(crate) fn decide_lease(
        &mut self,
        entity: EntityKey,
        requester: PeerId,
        hop_depth: u8,
        tick: BeforeFrame,
        now: Timestamp,
        consent: Option<AuthorityBinding>,
    ) -> Result<crate::LeaseDecisionOutcome, RelayError> {
        use crate::{LeaseDecisionOutcome as Decision, LeaseDenyReason as Deny};
        self.ensure_barrier_open()?;
        if !self.is_peer_live(requester) {
            return Err(RelayError::UnauthorizedPeer);
        }
        let record = self
            .entities
            .get(&entity)
            .ok_or(RelayError::UnknownEntity)?;
        let current = record.lease.binding;
        let guest = requester != self.session_owner();
        let transfer = current.owner != requester;
        if guest && record.policy == AuthorityPolicy::SessionOwnerOnly {
            return Ok(Decision::Denied(Deny::PolicyForbidsTransfer));
        }
        if transfer
            && record.policy == AuthorityPolicy::ExclusiveLease
            && current.owner != self.session_owner()
        {
            return Ok(Decision::Denied(Deny::HeldByAnotherPeer));
        }
        let depth = if guest {
            self.effective_depth(record, requester, hop_depth)?
        } else {
            0
        };
        if transfer
            && guest
            && self.guest_count_for_peer(requester) >= self.config.max_guest_entities_per_peer
        {
            return Err(RelayError::GuestQuotaExceeded);
        }
        let deadline =
            guest.then(|| now.saturating_add_micros(self.config.guest_lease_duration_us));
        if !transfer && record.lease.leased_until.is_none_or(|until| now < until) {
            let lease = &mut self
                .entities
                .get_mut(&entity)
                .ok_or(RelayError::UnknownEntity)?
                .lease;
            lease.leased_until = deadline;
            lease.island_hop = depth;
            return Ok(Decision::Renewed { binding: current });
        }
        // A direct request after expiry crosses reclamation and re-lease. Reserve both
        // generations, plus a future reclaim for every new guest, before changing state.
        let steps = if transfer { 1 } else { 2 };
        let epoch = current
            .authority_epoch
            .checked_add(steps)
            .filter(|e| !guest || *e < u32::MAX)
            .ok_or(RelayError::EpochExhausted)?;
        if record.policy == AuthorityPolicy::OwnerApproval && consent != Some(current) {
            return Ok(Decision::PendingApproval {
                owner: if record.lease.leased_until.is_some_and(|until| now >= until) {
                    self.session_owner()
                } else {
                    current.owner
                },
            });
        }
        let lease = &mut self
            .entities
            .get_mut(&entity)
            .ok_or(RelayError::UnknownEntity)?
            .lease;
        let binding = AuthorityBinding {
            entity,
            owner: requester,
            authority_epoch: epoch,
            effective_tick: tick,
        };
        lease.binding = binding;
        lease.is_guest = guest;
        lease.island_hop = depth;
        lease.leased_until = deadline;
        let teleport_epoch = lease.teleport_epoch;
        self.prune_owner_self_pulls(entity, requester);
        Ok(Decision::Granted {
            binding,
            teleport_epoch,
        })
    }

    /// One-way release of `entity` back to `session_owner` (callable by the current owner or
    /// `session_owner`). Bumps `authority_epoch` so in-flight packets from the old owner fail closed.
    pub fn release_to_session_owner(
        &mut self,
        entity: EntityKey,
        caller: PeerId,
        expected_authority_epoch: u32,
        tick: BeforeFrame,
    ) -> Result<AuthorityBinding, RelayError> {
        self.ensure_barrier_open()?;
        if !self.live_peers.contains(&caller) {
            return Err(RelayError::UnauthorizedPeer);
        }
        let session_owner = self.barrier.session_owner;
        let lease = self
            .entities
            .get_mut(&entity)
            .map(|e| &mut e.lease)
            .ok_or(RelayError::UnknownEntity)?;
        if caller != lease.binding.owner && caller != session_owner {
            return Err(RelayError::UnauthorizedPeer);
        }
        check_authority_epoch(lease.binding, expected_authority_epoch)?;
        if lease.binding.owner != session_owner || lease.is_guest {
            let next_epoch = lease
                .binding
                .authority_epoch
                .checked_add(1)
                .ok_or(RelayError::EpochExhausted)?;
            lease.binding.owner = session_owner;
            lease.binding.authority_epoch = next_epoch;
            lease.binding.effective_tick = tick;
            lease.is_guest = false;
            lease.island_hop = 0;
            lease.leased_until = None;
        }
        let binding = lease.binding;
        self.prune_owner_self_pulls(entity, session_owner);
        Ok(binding)
    }

    /// Auto-releases any expired guest leases back to `session_owner`.
    pub fn expire_guest_leases(
        &mut self,
        now: Timestamp,
        tick: BeforeFrame,
    ) -> Vec<AuthorityBinding> {
        if self.barrier.is_active() {
            return Vec::new();
        }
        let session_owner = self.barrier.session_owner;
        let mut released = Vec::new();
        for record in self.entities.values_mut() {
            if record.lease.is_guest
                && let Some(until) = record.lease.leased_until
                && now >= until
            {
                released.push(record.reassign(session_owner, tick, &mut self.cached_bytes));
            }
        }
        for binding in &released {
            self.prune_owner_self_pulls(binding.entity, session_owner);
        }
        released
    }

    /// Authorizes one teleport discontinuity on `entity` (exclusively callable by live
    /// `session_owner`), returning the new `teleport_epoch`.
    pub fn authorize_teleport(
        &mut self,
        entity: EntityKey,
        caller: PeerId,
    ) -> Result<u32, RelayError> {
        self.ensure_barrier_open()?;
        if caller != self.barrier.session_owner || !self.live_peers.contains(&caller) {
            return Err(RelayError::UnauthorizedPeer);
        }
        let lease = self
            .entities
            .get_mut(&entity)
            .map(|e| &mut e.lease)
            .ok_or(RelayError::UnknownEntity)?;
        lease.teleport_epoch = lease
            .teleport_epoch
            .checked_add(1)
            .ok_or(RelayError::EpochExhausted)?;
        Ok(lease.teleport_epoch)
    }

    // Check the sequence and memory budget before consuming teleport or distance credit.
    pub(crate) fn accept_update(
        &mut self,
        sender: PeerId,
        update: StateUpdate,
        max_payload: usize,
        max_cached: usize,
    ) -> Result<(), RelayError> {
        let StateUpdate {
            entity,
            authority_epoch,
            state_seq,
            sample,
            payload,
        } = update;
        let cached = self.cached_bytes;
        let config = self.config;
        let record = self.state_target(sender, entity, authority_epoch, sample)?;
        let previous = record.latest_state.as_ref();
        if previous.is_some_and(|s| {
            s.binding.authority_epoch == authority_epoch && s.state_seq >= state_seq
        }) {
            return Err(RelayError::StaleStateSequence);
        }
        let other_bytes = cached - previous.map_or(0, |s| s.payload.len());
        let total = other_bytes
            .checked_add(payload.len())
            .ok_or(RelayError::StateCapacityExceeded)?;
        if payload.len() > max_payload || total > max_cached {
            return Err(RelayError::StateCapacityExceeded);
        }
        record.lease.accept_sample(&config, sample)?;
        record.latest_state = Some(RelayStateSample {
            binding: record.lease.binding,
            state_seq,
            teleport_epoch: sample.teleport_epoch,
            position_m: sample.position_m,
            payload,
        });
        self.cached_bytes = total;
        Ok(())
    }

    /// Validates an authoritative state update from `sender` against `TopologyBarrier`,
    /// single-owner `AuthorityBinding`, monotonic `authority_epoch`, monotonic
    /// `consumed_teleport_epoch`, and the leaky-bucket `DeltaT` kinematic envelope sentinel.
    pub fn validate_and_accept_state(
        &mut self,
        sender: PeerId,
        entity: EntityKey,
        authority_epoch: u32,
        sample: KinematicSample,
    ) -> Result<(), RelayError> {
        let config = self.config;
        self.state_target(sender, entity, authority_epoch, sample)?
            .lease
            .accept_sample(&config, sample)
    }

    fn state_target(
        &mut self,
        sender: PeerId,
        entity: EntityKey,
        authority_epoch: u32,
        sample: KinematicSample,
    ) -> Result<&mut EntityRecord, RelayError> {
        self.ensure_barrier_open()?;
        if !self.live_peers.contains(&sender) {
            return Err(RelayError::UnauthorizedPeer);
        }
        validate_vec3(sample.position_m)?;
        let record = self
            .entities
            .get_mut(&entity)
            .ok_or(RelayError::UnknownEntity)?;
        let lease = &record.lease;
        if sender != lease.binding.owner {
            return Err(RelayError::UnauthorizedPeer);
        }
        if lease.is_guest
            && lease
                .leased_until
                .is_some_and(|until| sample.observed_at >= until)
        {
            return Err(RelayError::UnauthorizedPeer);
        }
        check_authority_epoch(lease.binding, authority_epoch)?;
        Ok(record)
    }

    /// Submits a magnitude-clamped, TTL-bounded collaborator pull vector targeting an entity owned
    /// by another peer. Collaborators NEVER directly overwrite authoritative transforms!
    pub fn submit_collaborator_pull(
        &mut self,
        from_peer: PeerId,
        entity: EntityKey,
        raw_pull_xyz: [f32; 3],
        ttl_ticks: u16,
    ) -> Result<CollaboratorPull, RelayError> {
        self.ensure_barrier_open()?;
        if !self.live_peers.contains(&from_peer) {
            return Err(RelayError::UnauthorizedPeer);
        }
        if ttl_ticks == 0 {
            return Err(RelayError::InvalidVector);
        }
        let lease = self.lease(entity).ok_or(RelayError::UnknownEntity)?;
        if lease.binding.owner == from_peer {
            return Err(RelayError::UnauthorizedPeer);
        }
        let clamped_xyz = clamp_pull_vector(raw_pull_xyz, self.config.max_pull_magnitude)?;
        let clamped_ttl = ttl_ticks.min(self.config.max_pull_ttl_ticks);
        let pull = CollaboratorPull {
            from_peer,
            entity,
            clamped_xyz,
            initial_ttl: clamped_ttl,
            remaining_ttl: clamped_ttl,
        };
        let list = self.pulls.entry(entity).or_default();
        if let Some(existing) = list.iter_mut().find(|p| p.from_peer == from_peer) {
            *existing = pull;
        } else {
            if list.len() >= self.config.max_pulls_per_entity {
                list.pop_front();
            }
            list.push_back(pull);
        }
        Ok(pull)
    }

    /// Aggregates and decays active collaborator pull vectors for `entity`, callable ONLY by its
    /// active authoritative `owner`. Decrements TTL by `1` and prunes expired pulls.
    pub fn consume_decayed_pulls_for_owner(
        &mut self,
        owner: PeerId,
        entity: EntityKey,
    ) -> Result<[f32; 3], RelayError> {
        self.ensure_barrier_open()?;
        let lease = self.lease(entity).ok_or(RelayError::UnknownEntity)?;
        if lease.binding.owner != owner {
            return Err(RelayError::UnauthorizedPeer);
        }
        let Some((clamped, _max_ttl)) = self.consume_entity_pulls_inner(entity, 1)? else {
            return Ok([0.0, 0.0, 0.0]);
        };
        Ok(clamped)
    }

    /// Advances all active collaborator pull TTLs by one simulation tick and returns one aggregated,
    /// magnitude-clamped [`OwnerPullBatch`] per entity that had live collaborator pulls.
    pub fn tick_and_collect_owner_pulls(&mut self) -> Vec<OwnerPullBatch> {
        self.tick_and_collect_owner_pulls_for_ticks(1)
    }

    /// Advances all active collaborator pull TTLs by `elapsed_ticks` simulation frames (at least 1)
    /// and returns one aggregated, magnitude-clamped [`OwnerPullBatch`] per entity for the latest
    /// active frame, preventing poll-frequency inflation from accelerating or slowing TTL decay.
    ///
    /// Specifically, when `elapsed_ticks > 1`, intermediate ticks (`elapsed_ticks - 1`) are aged
    /// out FIRST so pulls that already expired before the target frame do NOT contribute a phantom
    /// pulse on the target frame, matching single-tick polling bit-for-bit.
    pub fn tick_and_collect_owner_pulls_for_ticks(
        &mut self,
        elapsed_ticks: u64,
    ) -> Vec<OwnerPullBatch> {
        self.collect_eligible_pulls(elapsed_ticks, |_| true)
    }

    pub(crate) fn collect_eligible_pulls(
        &mut self,
        elapsed_ticks: u64,
        eligible: impl Fn(PeerId) -> bool,
    ) -> Vec<OwnerPullBatch> {
        if self.barrier.is_active() || self.pulls.is_empty() || elapsed_ticks == 0 {
            return Vec::new();
        }
        let Ok(step_u16) = u16::try_from(elapsed_ticks) else {
            self.decay_eligible_pulls(elapsed_ticks, eligible);
            return Vec::new();
        };
        let entities: Vec<EntityKey> = self.pulls.keys().copied().collect();
        let mut batches = Vec::new();
        for entity in entities {
            let Some(owner) = self.lease(entity).map(|l| l.binding.owner) else {
                self.pulls.remove(&entity);
                continue;
            };
            if !eligible(owner) {
                continue;
            }
            if let Ok(Some((pull_xyz, ttl_ticks))) =
                self.consume_entity_pulls_inner(entity, step_u16)
            {
                batches.push(OwnerPullBatch {
                    owner,
                    entity,
                    pull_xyz,
                    ttl_ticks,
                });
            }
        }
        batches
    }

    /// Advances active collaborator pull TTLs by `elapsed_ticks` WITHOUT emitting a batch (used by
    /// relay servers when skipping forward across idle ticks BEFORE ingesting new pulls submitted
    /// at the new `sim_tick`).
    pub fn decay_pulls_without_emit(&mut self, elapsed_ticks: u64) {
        self.decay_eligible_pulls(elapsed_ticks, |_| true);
    }

    pub(crate) fn decay_eligible_pulls(
        &mut self,
        elapsed_ticks: u64,
        eligible: impl Fn(PeerId) -> bool,
    ) {
        if self.barrier.is_active() || self.pulls.is_empty() || elapsed_ticks == 0 {
            return;
        }
        let step_u16 = u16::try_from(elapsed_ticks).unwrap_or(u16::MAX);
        self.pulls.retain(|entity, list| {
            if self
                .entities
                .get(entity)
                .is_some_and(|record| !eligible(record.lease.binding.owner))
            {
                return true;
            }
            for p in list.iter_mut() {
                p.remaining_ttl = p.remaining_ttl.saturating_sub(step_u16);
            }
            list.retain(|p| p.remaining_ttl > 0);
            !list.is_empty()
        });
    }

    /// Number of entities that currently hold active collaborator pulls.
    #[must_use]
    pub fn active_pull_entity_count(&self) -> usize {
        self.pulls.len()
    }

    fn consume_entity_pulls_inner(
        &mut self,
        entity: EntityKey,
        step_ticks: u16,
    ) -> Result<Option<([f32; 3], u16)>, RelayError> {
        let Some(list) = self.pulls.get_mut(&entity) else {
            return Ok(None);
        };
        // Age intermediate skipped ticks (`step_ticks - 1`) BEFORE evaluating the target frame so
        // pulls that expired on earlier skipped ticks never emit on the target frame.
        let prior_ticks = step_ticks.saturating_sub(1);
        if prior_ticks > 0 {
            for p in list.iter_mut() {
                p.remaining_ttl = p.remaining_ttl.saturating_sub(prior_ticks);
            }
            list.retain(|p| p.remaining_ttl > 0);
        }
        let mut sum = [0.0f64; 3];
        let mut max_ttl = 0u16;
        for p in list.iter_mut() {
            if p.remaining_ttl > max_ttl {
                max_ttl = p.remaining_ttl;
            }
            for (total, component) in sum.iter_mut().zip(p.decayed_xyz()) {
                *total += f64::from(component);
            }
            p.remaining_ttl = p.remaining_ttl.saturating_sub(1);
        }
        list.retain(|p| p.remaining_ttl > 0);
        if list.is_empty() {
            self.pulls.remove(&entity);
        }
        if max_ttl == 0 {
            return Ok(None);
        }
        let clamped = clamp_pull_vector_f64(sum, f64::from(self.config.max_pull_magnitude))?;
        Ok(Some((clamped, max_ttl)))
    }

    fn prune_owner_self_pulls(&mut self, entity: EntityKey, new_owner: PeerId) {
        let remove_key = if let Some(list) = self.pulls.get_mut(&entity) {
            list.retain(|p| p.from_peer != new_owner);
            list.is_empty()
        } else {
            false
        };
        if remove_key {
            self.pulls.remove(&entity);
        }
    }

    /// Acknowledges an active [`TopologyBarrier`] migration epoch on behalf of `peer`.
    pub fn ack_topology_epoch(&mut self, peer: PeerId, epoch: u32) -> Result<bool, RelayError> {
        if !self.live_peers.contains(&peer) {
            return Err(RelayError::UnauthorizedPeer);
        }
        self.barrier.ack_peer(peer, epoch)
    }

    /// Checks whether an active [`TopologyBarrier`] has exceeded `topology_barrier_timeout_us`.
    ///
    /// Evicts any stalled peer that failed to acknowledge `topology_epoch` so one unresponsive
    /// client can never permanently freeze the room.
    pub fn poll_barrier_timeout(
        &mut self,
        now: Timestamp,
        tick: BeforeFrame,
    ) -> BarrierTimeoutReport {
        let Some(started) = self.barrier.started_at() else {
            return BarrierTimeoutReport::default();
        };
        let elapsed = now.as_micros().saturating_sub(started.as_micros());
        if !self.barrier.is_active() || elapsed < self.config.topology_barrier_timeout_us {
            return BarrierTimeoutReport::default();
        }
        let stalled = self.barrier.pending_peers();
        let mut report = BarrierTimeoutReport {
            evicted_peers: stalled.clone(),
            released_entities: Vec::new(),
            owner_migration: None,
        };
        for peer in stalled {
            let disc = self.on_peer_disconnected_at(peer, tick, now);
            report.released_entities.extend(disc.released_entities);
            if let Some(mig) = disc.owner_migration {
                report.owner_migration = Some(mig);
            }
        }
        report
    }

    /// Handles peer disconnection using `Timestamp::ZERO` as migration clock.
    pub fn on_peer_disconnected(
        &mut self,
        peer: PeerId,
        tick: BeforeFrame,
    ) -> PeerDisconnectReport {
        self.on_peer_disconnected_at(peer, tick, Timestamp::ZERO)
    }

    /// Handles peer disconnection at timestamp `now`:
    /// - Removes `peer` from live peers & any pending barrier acks.
    /// - If `peer == session_owner`, deterministically elects the lowest remaining `PeerId` as
    ///   new `session_owner`, activates [`TopologyBarrier`], converts any existing guest leases
    ///   already held by the new `session_owner` into permanent ownership (clearing `is_guest` and
    ///   `leased_until`), and transfers all entities owned by the departed peer one-way to the new
    ///   `session_owner`. At epoch exhaustion the new topology replaces the grant and incompatible
    ///   cached samples are discarded.
    /// - Otherwise releases all entities owned by `peer` one-way back to `session_owner`.
    pub fn on_peer_disconnected_at(
        &mut self,
        peer: PeerId,
        tick: BeforeFrame,
        now: Timestamp,
    ) -> PeerDisconnectReport {
        self.live_peers.remove(&peer);
        self.barrier.drop_peer(peer);

        // Prune pulls submitted by the departed peer and remove empty entity entries.
        self.pulls.retain(|_, list| {
            list.retain(|p| p.from_peer != peer);
            !list.is_empty()
        });

        let mut owner_migration = None;
        if peer == self.barrier.session_owner
            && let Some(&new_owner) = self.live_peers.iter().next()
        {
            let epoch =
                self.barrier
                    .begin_migration(new_owner, self.live_peers.iter().copied(), now);
            owner_migration = Some((new_owner, epoch));
        }

        let target_owner = self.barrier.session_owner;
        let mut released_entities = Vec::new();
        for record in self.entities.values_mut() {
            let lease = &mut record.lease;
            if lease.binding.owner == peer {
                released_entities.push(record.reassign(target_owner, tick, &mut self.cached_bytes));
            } else if owner_migration.is_some()
                && lease.binding.owner == target_owner
                && lease.is_guest
            {
                // Promote guest leases already held by the newly elected `session_owner` to
                // permanent ownership so `expire_guest_leases` never spuriously revokes them!
                lease.is_guest = false;
                lease.island_hop = 0;
                lease.leased_until = None;
            }
        }
        for binding in &released_entities {
            self.prune_owner_self_pulls(binding.entity, target_owner);
        }

        PeerDisconnectReport {
            released_entities,
            owner_migration,
        }
    }

    fn ensure_barrier_open(&self) -> Result<(), RelayError> {
        if self.barrier.is_active() {
            return Err(RelayError::TopologyBarrierActive {
                topology_epoch: self.barrier.topology_epoch,
            });
        }
        Ok(())
    }
}

fn check_authority_epoch(binding: AuthorityBinding, received: u32) -> Result<(), RelayError> {
    if binding.authority_epoch != received {
        return Err(RelayError::StaleAuthorityEpoch {
            expected: binding.authority_epoch,
            received,
        });
    }
    Ok(())
}

fn validate_vec3(v: [f32; 3]) -> Result<(), RelayError> {
    if v.into_iter()
        .all(|x| reelback_wire::encode_sim_f32(x).is_ok())
    {
        Ok(())
    } else {
        Err(RelayError::InvalidVector)
    }
}

fn clamp_pull_vector(v: [f32; 3], max_mag: f32) -> Result<[f32; 3], RelayError> {
    validate_vec3(v)?;
    clamp_pull_vector_f64(v.map(f64::from), f64::from(max_mag))
}

fn clamp_pull_vector_f64(v: [f64; 3], max_mag: f64) -> Result<[f32; 3], RelayError> {
    if !(v.into_iter().all(f64::is_finite) && max_mag.is_finite()) {
        return Err(RelayError::InvalidVector);
    }
    let mag_sq = v.into_iter().map(|x| x * x).sum::<f64>();
    if !mag_sq.is_finite() {
        return Err(RelayError::InvalidVector);
    }
    let max_sq = max_mag * max_mag;
    if mag_sq == 0.0 || mag_sq <= max_sq {
        return Ok(v.map(|x| normalize_wire_f32(x as f32)));
    }
    let mag = libm_sqrt_f64(mag_sq);
    if mag <= 0.0 || !mag.is_finite() {
        return Err(RelayError::InvalidVector);
    }
    let scale = max_mag / mag;
    let out = v.map(|x| normalize_wire_f32((x * scale) as f32));
    validate_vec3(out)?;
    Ok(out)
}

/// Normalizes finite `f32` outputs to the canonical Reelback wire domain (`+0.0` for zero,
/// `-0.0`, subnormals, and values with `|x| < 1e-20`) so decayed/clamped vectors always pass
/// `reelback_wire::encode_sim_f32`.
#[inline]
fn normalize_wire_f32(x: f32) -> f32 {
    if !x.is_finite() {
        return x;
    }
    if x == 0.0 || x.is_subnormal() || x.abs() < 1.0e-20 {
        0.0
    } else {
        x
    }
}

/// Deterministic `#![no_std]` Newton-Raphson `sqrt(x)` for positive finite `f64`, immune to `f32`
/// squaring overflow and subnormal accuracy loss.
fn libm_sqrt_f64(x: f64) -> f64 {
    if x <= 0.0 || !x.is_finite() {
        return 0.0;
    }
    // Normalize very small/large values by scaling by 2^54 / 2^-54 so subnormals converge cleanly.
    let (scaled, undo_scale) = if x < 1.0e-200 {
        (
            x * (1u64 << 54) as f64 * (1u64 << 54) as f64,
            1.0 / ((1u64 << 54) as f64),
        )
    } else if x > 1.0e200 {
        (
            x / ((1u64 << 54) as f64 * (1u64 << 54) as f64),
            (1u64 << 54) as f64,
        )
    } else {
        (x, 1.0)
    };
    let bits = scaled.to_bits();
    let approx_bits = (bits >> 1).wrapping_add(0x1ff8_0000_0000_0000);
    let mut y = f64::from_bits(approx_bits);
    let mut i = 0;
    while i < 6 {
        y = 0.5 * (y + scaled / y);
        i += 1;
    }
    y * undo_scale
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::encode_snapshot;
    use reelback_core::NetworkEntityId;

    #[test]
    fn expired_guest_cannot_approve_its_own_reacquisition() -> Result<(), RelayError> {
        let entity = EntityKey::new(NetworkEntityId::new(1).ok_or(RelayError::UnknownEntity)?, 1);
        let owner = PeerId(1);
        let guest = PeerId(2);
        let tick = BeforeFrame(1);
        let mut table = RelayAuthorityTable::new(RelayConfig::default(), owner)?;
        table.join_peer(guest, tick);
        let initial = table.register_entity_with_policy(
            entity,
            owner,
            tick,
            None,
            Timestamp::ZERO,
            AuthorityPolicy::OwnerApproval,
        )?;
        table.decide_lease(entity, guest, 0, tick, Timestamp::ZERO, Some(initial))?;
        let until = table
            .lease(entity)
            .and_then(|l| l.leased_until)
            .ok_or(RelayError::UnknownEntity)?;
        assert_eq!(
            table.decide_lease(entity, guest, 0, tick, until, None)?,
            crate::LeaseDecisionOutcome::PendingApproval { owner }
        );
        Ok(())
    }

    #[test]
    fn exhausted_epochs_retain_only_encodable_history() -> Result<(), RelayError> {
        let entity = EntityKey::new(NetworkEntityId::new(1).ok_or(RelayError::UnknownEntity)?, 0);
        let owner = PeerId(1);
        let guest = PeerId(2);
        let now = Timestamp::ZERO;
        let tick = BeforeFrame(1);
        for epoch in [u32::MAX - 1, u32::MAX] {
            let mut table = RelayAuthorityTable::new(RelayConfig::default(), owner)?;
            table.join_peer(guest, tick);
            table.register_entity(entity, owner, tick, None, now)?;
            // Seed the boundary directly instead of iterating billions of leases.
            let record = table
                .entities
                .get_mut(&entity)
                .ok_or(RelayError::UnknownEntity)?;
            record.lease.binding.authority_epoch = epoch;
            assert_eq!(
                table.request_guest_island_lease(entity, guest, 1, tick, now),
                Err(RelayError::EpochExhausted)
            );
            table.accept_update(
                owner,
                StateUpdate {
                    entity,
                    authority_epoch: epoch,
                    state_seq: 1,
                    sample: KinematicSample {
                        position_m: [0.0; 3],
                        observed_at: now,
                        teleport_epoch: 0,
                    },
                    payload: reelback_core::Payload::from(alloc::vec![42]),
                },
                1,
                1,
            )?;
            table.on_peer_disconnected_at(owner, BeforeFrame(2), now);
            let binding = table
                .lease(entity)
                .ok_or(RelayError::UnknownEntity)?
                .binding;
            assert_eq!(binding.authority_epoch, u32::MAX);
            assert_eq!(binding.owner, guest);
            assert_eq!(table.cached_bytes, usize::from(epoch < u32::MAX));
            assert_eq!(table.latest_state(entity).is_some(), epoch < u32::MAX);
            encode_snapshot(binding, 0, table.latest_state(entity))?;
            table.on_peer_disconnected_at(guest, BeforeFrame(3), now);
            table.join_peer(owner, BeforeFrame(4));
            let rebound = table
                .lease(entity)
                .ok_or(RelayError::UnknownEntity)?
                .binding;
            assert_eq!(rebound.owner, owner);
            assert_eq!(table.cached_bytes, usize::from(epoch < u32::MAX));
            encode_snapshot(rebound, 0, table.latest_state(entity))?;
        }
        Ok(())
    }
}
