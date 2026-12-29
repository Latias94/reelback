//! Compact binary wire framing for Mode C `SharedRelayAuthority` messages (ADR-0004).
//!
//! Bootstrap snapshots, completion markers and despawns use reliable ordered delivery.
//! Gameplay commands and reliable events share the ordered gameplay lane.
//! State, pulls and transient datagrams use the fast lane. Chunked transfers
//! use reliable bulk. Application messages retain the caller's semantic lane.

use crate::{AuthorityPolicy, RelayError};
use alloc::vec::Vec;

use reelback_core::{
    AuthorityBinding, BeforeFrame, EntityKey, Lane, NetworkEntityId, Payload, PeerId,
};
use reelback_wire::{ByteReader, DecodeError, decode_sim_f32, encode_sim_f32};

const TAG_RELAY_COMMAND: u8 = 0x20;
const TAG_RELAY_COMMAND_DELIVERED: u8 = 0x21;
const TAG_RELAY_COMMAND_RESPONSE: u8 = 0x22;
const TAG_RELAY_EVENT: u8 = 0x23;
const TAG_RELAY_EVENT_DELIVERED: u8 = 0x24;
const TAG_SET_PROPERTY: u8 = 0x25;
const TAG_REMOVE_PROPERTY: u8 = 0x26;
const TAG_PROPERTY_UPDATED: u8 = 0x27;
const TAG_PROPERTY_REMOVED: u8 = 0x28;
const TAG_APP_MESSAGE: u8 = 0x29;
const TAG_APP_MESSAGE_DELIVERED: u8 = 0x2a;
/// Client-to-relay chunk envelope on the reliable bulk lane.
pub const TAG_BULK_CHUNK: u8 = 0x2b;
const TAG_BULK_CHUNK_DELIVERED: u8 = 0x2c;
const TAG_REGISTER_ENTITY_WITH_POLICY: u8 = 0x2d;
const TAG_SET_ENTITY_AUTHORITY_POLICY: u8 = 0x2e;
const TAG_LEASE_DECISION: u8 = 0x2f;
const TAG_LEASE_APPROVAL_REQUESTED: u8 = 0x30;
const TAG_LEASE_APPROVAL_RESPONSE: u8 = 0x31;
const TAG_SET_ENTITY_PARENT: u8 = 0x32;

/// Where a command is resolved.
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
pub enum CommandTarget {
    /// Current room owner.
    SessionOwner,
    /// Current writer of this entity.
    EntityOwner(EntityKey),
}
/// Terminal command failure.
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
#[repr(u8)]
pub enum CommandFailReason {
    /// Migration is in progress.
    BarrierActive = 0,
    /// No such incarnation.
    UnknownEntity = 1,
    /// The destination is unavailable.
    TargetDisconnected = 2,
    /// The routing generation changed.
    TopologyChanged = 3,
    /// Sender lacks permission.
    Unauthorized = 4,
    /// A routing budget was exhausted.
    CapacityExceeded = 5,
    /// The original is still pending.
    DuplicateInFlight = 6,
    /// The destination did not respond before the command deadline.
    TimedOut = 7,
}
/// Final response to a routed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutcome {
    /// Reply from an authorized peer.
    Replied {
        /// Application status.
        status_code: u16,
        /// Opaque reply bytes.
        payload: Payload,
    },
    /// Relay failure.
    Failed(CommandFailReason),
}
/// Recipients of a transient event.
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
pub enum RelayEventTarget {
    /// All live peers.
    Broadcast,
    /// Other live peers.
    BroadcastExceptSelf,
    /// One live peer.
    Peer(PeerId),
    /// Current entity writer.
    EntityOwner(EntityKey),
}
/// Delivery semantics of a transient event.
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
#[repr(u8)]
pub enum RelayEventDelivery {
    /// Reliable gameplay stream.
    Reliable = 0,
    /// Fast datagram.
    Unreliable = 1,
}
/// Address for opaque messages and bulk chunks.
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
pub enum RelayAppTarget {
    /// All live peers.
    Broadcast,
    /// Other live peers.
    BroadcastExceptSelf,
    /// One live peer.
    Peer(PeerId),
    /// Elected room owner.
    SessionOwner,
}
/// Lifetime of a persistent property.
#[derive(Debug, Clone, PartialEq, Eq, Copy, PartialOrd, Ord)]
pub enum PropertyScope {
    /// Retained for the room lifetime.
    Room,
    /// Retained until this incarnation despawns.
    Entity(EntityKey),
}
/// Cause of a denied lease request.
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
#[repr(u8)]
pub enum LeaseDenyReason {
    /// Migration is in progress.
    BarrierActive = 0,
    /// No such incarnation.
    UnknownEntity = 1,
    /// Only the session owner may hold the grant.
    PolicyForbidsTransfer = 2,
    /// A guest already holds an exclusive lease.
    HeldByAnotherPeer = 3,
    /// The owner refused.
    OwnerDenied = 4,
    /// The approval deadline elapsed.
    ApprovalTimedOut = 5,
    /// The requested grant is no longer current.
    OwnerChanged = 6,
    /// Guest quota exhausted.
    QuotaExceeded = 7,
    /// Contact island is too deep.
    HopLimitExceeded = 8,
    /// No safe generation remains.
    EpochExhausted = 9,
    /// No approval slots remain.
    CapacityExceeded = 10,
    /// Requester lacks permission.
    Unauthorized = 11,
}
/// Correlated response to a lease request.
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
pub enum LeaseDecisionOutcome {
    /// Ownership transferred.
    Granted {
        /// Installed grant.
        binding: AuthorityBinding,
        /// Authorized discontinuity counter.
        teleport_epoch: u32,
    },
    /// Existing lease extended.
    Renewed {
        /// Unchanged grant.
        binding: AuthorityBinding,
    },
    /// A final response will follow.
    PendingApproval {
        /// Peer asked for consent.
        owner: PeerId,
    },
    /// No change to ownership.
    Denied(LeaseDenyReason),
}

/// Application-defined key within a property scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PropertyKey(pub u16);

/// Last accepted value of a persistent property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyRecord {
    /// Lifetime and write authority.
    pub scope: PropertyScope,
    /// Application identifier.
    pub key: PropertyKey,
    /// Room-wide monotonic mutation sequence.
    pub revision: u64,
    /// Shared application bytes.
    pub value: Payload,
}

/// Maximum application state payload inside one Mode C `StateUpdate` packet (`1024` bytes).
pub const MAX_RELAY_STATE_PAYLOAD: usize = 1024;

const SNAPSHOT_HEADER: usize = 34;
const SAMPLE_HEADER: usize = 22;
const SOURCE_GRANT: usize = 16;
// A retained sample can become historical at any later authority handover.
pub(crate) const MAX_SNAPSHOT_OVERHEAD: usize = SNAPSHOT_HEADER + SAMPLE_HEADER + SOURCE_GRANT;

const TAG_REGISTER_ENTITY: u8 = 0x01;
const TAG_AUTHORITY_GRANT: u8 = 0x02;
const TAG_REQUEST_GUEST_LEASE: u8 = 0x03;
const TAG_RELEASE_AUTHORITY: u8 = 0x04;
const TAG_AUTHORIZE_TELEPORT: u8 = 0x05;
const TAG_TELEPORT_AUTHORIZED: u8 = 0x06;
const TAG_TOPOLOGY_SYNC: u8 = 0x07;
const TAG_TOPOLOGY_ACK: u8 = 0x08;
const TAG_DESPAWN: u8 = 0x09;
const TAG_DESPAWNED: u8 = 0x0a;
const TAG_INITIAL_READY: u8 = 0x0b;
const TAG_TOPOLOGY_READY: u8 = 0x0c;
const TAG_ENTITY_SNAPSHOT: u8 = 0x0f;
// Leave 0x10 (pre-sequence datagrams) unassigned. Variable-length payloads can
// otherwise make an old packet appear to be a valid new frame.
const TAG_STATE_UPDATE: u8 = 0x12;
const TAG_COLLABORATOR_PULL: u8 = 0x11;

impl From<DecodeError> for RelayError {
    fn from(_: DecodeError) -> Self {
        Self::Malformed
    }
}

/// Latest validated sample, retaining its original grant across handoffs.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayStateSample {
    /// Sequence within the grant's epoch.
    pub state_seq: u32,
    /// Grant used for validation.
    pub binding: AuthorityBinding,
    /// Teleport counter consumed by this update.
    pub teleport_epoch: u32,
    /// Verified world position in meters.
    pub position_m: [f32; 3],
    /// Opaque application state (zero-copy refcounted `Payload`).
    pub payload: Payload,
}

impl RelayStateSample {
    // Historical samples must strictly precede the active grant. At the
    // current epoch only the exact binding can identify the writer.
    pub(crate) fn fits_grant(&self, binding: AuthorityBinding, teleport_epoch: u32) -> bool {
        self.teleport_epoch <= teleport_epoch
            && self.binding.entity == binding.entity
            && (self.binding == binding || self.binding.authority_epoch < binding.authority_epoch)
    }
}

/// Wire messages exchanged between Mode C peers and [`crate::RoomRelayServer`].
#[derive(Debug, Clone, PartialEq)]
pub enum RelayWireMessage {
    /// Request routing to an owner.
    RelayCommand {
        /// Nonzero correlation ID.
        request_id: u32,
        /// Routing address.
        target: CommandTarget,
        /// Application command type.
        command_id: u16,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Command with relay-authenticated origin.
    RelayCommandDelivered {
        /// Nonzero correlation ID.
        request_id: u32,
        /// Authenticated sender.
        from_peer: PeerId,
        /// Routing address.
        target: CommandTarget,
        /// Application command type.
        command_id: u16,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Terminal command result.
    RelayCommandResponse {
        /// Nonzero correlation ID.
        request_id: u32,
        /// Original requester.
        requester: PeerId,
        /// Authorized responder or the relay for failures.
        responder: PeerId,
        /// Decision for this request.
        outcome: CommandOutcome,
    },
    /// Fire a transient event.
    RelayEvent {
        /// Routing address.
        target: RelayEventTarget,
        /// Delivery semantics.
        delivery: RelayEventDelivery,
        /// Application event type.
        event_id: u16,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Transient event with authenticated origin.
    RelayEventDelivered {
        /// Authenticated sender.
        from_peer: PeerId,
        /// Routing address.
        target: RelayEventTarget,
        /// Delivery semantics.
        delivery: RelayEventDelivery,
        /// Application event type.
        event_id: u16,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Write a persistent property.
    SetProperty {
        /// Property lifetime.
        scope: PropertyScope,
        /// Application property identifier.
        key: PropertyKey,
        /// Expected entity grant generation, zero for the room.
        authority_epoch: u32,
        /// Opaque property bytes.
        value: Payload,
    },
    /// Delete a persistent property.
    RemoveProperty {
        /// Property lifetime.
        scope: PropertyScope,
        /// Application property identifier.
        key: PropertyKey,
        /// Expected entity grant generation, zero for the room.
        authority_epoch: u32,
    },
    /// Authoritative property value.
    PropertyUpdated {
        /// Property lifetime.
        scope: PropertyScope,
        /// Application property identifier.
        key: PropertyKey,
        /// Relay-assigned change sequence.
        revision: u64,
        /// Opaque property bytes.
        value: Payload,
    },
    /// Authoritative deletion.
    PropertyRemoved {
        /// Property lifetime.
        scope: PropertyScope,
        /// Application property identifier.
        key: PropertyKey,
        /// Relay-assigned change sequence.
        revision: u64,
    },
    /// Opaque application data on the caller's lane.
    AppMessage {
        /// Routing address.
        target: RelayAppTarget,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Application data with authenticated origin.
    AppMessageDelivered {
        /// Authenticated sender.
        from_peer: PeerId,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Route a core bulk frame.
    BulkChunk {
        /// Routing address.
        target: RelayAppTarget,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Bulk frame with authenticated origin.
    BulkChunkDelivered {
        /// Authenticated sender.
        from_peer: PeerId,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Register an entity with a specific ownership rule.
    RegisterEntityWithPolicy {
        /// Target incarnation.
        entity: EntityKey,
        /// Initial position in meters.
        position_m: [f32; 3],
        /// Ownership rule.
        policy: AuthorityPolicy,
    },
    /// Session owner update to the trusted island graph.
    SetEntityParent {
        /// Child incarnation.
        entity: EntityKey,
        /// Parent incarnation, or None to detach the child.
        parent: Option<EntityKey>,
    },
    /// Change an existing ownership rule.
    SetEntityAuthorityPolicy {
        /// Target incarnation.
        entity: EntityKey,
        /// Ownership rule.
        policy: AuthorityPolicy,
    },
    /// Correlated relay decision.
    LeaseDecision {
        /// Nonzero correlation ID.
        request_id: u32,
        /// Target incarnation.
        entity: EntityKey,
        /// Decision for this request.
        outcome: LeaseDecisionOutcome,
    },
    /// Request consent using a room-unique approval ID.
    LeaseApprovalRequested {
        /// Nonzero correlation ID.
        request_id: u32,
        /// Target incarnation.
        entity: EntityKey,
        /// Original requester.
        requester: PeerId,
        /// Requested island distance.
        hop_depth: u8,
    },
    /// Answer a room-unique approval ID.
    LeaseApprovalResponse {
        /// Nonzero correlation ID.
        request_id: u32,
        /// Whether the owner consents.
        approve: bool,
    },

    /// Register a new replicated entity owned by the sender (or `session_owner`).
    RegisterEntity {
        /// Global entity identity.
        entity: EntityKey,
        /// Initial world position in meters.
        position_m: [f32; 3],
    },
    /// Authoritative ownership binding broadcast by the relay on `Lane::ReliableOrdered`.
    AuthorityGrant {
        /// New active binding.
        binding: AuthorityBinding,
        /// Current authorization ceiling, retained across handoffs.
        teleport_epoch: u32,
    },
    /// Request a bounded contact-island guest lease on `entity`.
    RequestGuestLease {
        /// Nonzero client correlation ID.
        request_id: u32,
        /// Target entity.
        entity: EntityKey,
        /// Contact-island hop depth (`0..=max_island_hops`).
        hop_depth: u8,
    },
    /// One-way release of `entity` back to `session_owner`.
    ReleaseAuthority {
        /// Target entity.
        entity: EntityKey,
        /// Expected grant generation.
        authority_epoch: u32,
    },
    /// `session_owner` request to bump `teleport_epoch` for `entity`.
    AuthorizeTeleport {
        /// Target entity.
        entity: EntityKey,
    },
    /// Relay broadcast confirming an authorized `teleport_epoch` for `entity`.
    TeleportAuthorized {
        /// Target entity.
        entity: EntityKey,
        /// New authorized `teleport_epoch`.
        teleport_epoch: u32,
    },
    /// Relay broadcast announcing a new `session_owner` and `TopologyBarrier` epoch.
    TopologySync {
        /// Monotonic topology epoch.
        topology_epoch: u32,
        /// Elected `session_owner`.
        session_owner: PeerId,
        /// Assigned identity of the recipient.
        local_peer_id: PeerId,
    },
    /// Lease or session owner requests permanent removal.
    EntityDespawn {
        /// Exact incarnation.
        entity: EntityKey,
        /// Expected grant generation.
        authority_epoch: u32,
    },
    /// Confirmation broadcast to every observer, including the caller.
    EntityDespawned {
        /// Retired incarnation.
        entity: EntityKey,
        /// Last grant generation.
        authority_epoch: u32,
    },
    /// Atomic bootstrap, refresh or new-owner handoff for one live entity.
    EntitySnapshot {
        /// Current lease, independent of the last sample's provenance.
        binding: AuthorityBinding,
        /// Highest authorized teleport, possibly still unconsumed.
        teleport_epoch: u32,
        /// Last accepted pose, if any.
        latest_state: Option<RelayStateSample>,
    },
    /// End of the ordered lease and state stream.
    InitialStateReady {
        /// Header generation.
        topology_epoch: u32,
        /// Number of live entities, including those without a sample.
        entity_count: u32,
        /// Number of live properties across all scopes.
        property_count: u32,
        /// Whether the relay is waiting for topology acknowledgments.
        migrating: bool,
    },
    /// All outstanding acknowledgments have arrived or timed out.
    TopologyReady {
        /// Completed barrier generation.
        topology_epoch: u32,
    },
    /// Peer acknowledgment lifting the `TopologyBarrier` once all live peers reply.
    TopologyAck {
        /// Acknowledged topology epoch.
        topology_epoch: u32,
    },
    /// Fast-lane authoritative entity transform & opaque quantized state payload.
    StateUpdate {
        /// Target entity.
        entity: EntityKey,
        /// Authoritative ownership epoch.
        authority_epoch: u32,
        /// Strictly increasing within the authority epoch.
        state_seq: u32,
        /// Active teleport epoch.
        teleport_epoch: u32,
        /// World-space position in meters verified by `KinematicEnvelopeSentinel`.
        position_m: [f32; 3],
        /// Opaque quantized component payload forwarded to remote observers.
        payload: Payload,
    },
    /// Fast-lane collaborator pull vector forwarded only to `entity`'s current owner.
    CollaboratorPull {
        /// Target entity.
        entity: EntityKey,
        /// Pull vector `[x, y, z]` (clamped & TTL-decayed by relay).
        pull_xyz: [f32; 3],
        /// Requested TTL in ticks.
        ttl_ticks: u16,
    },
}

impl RelayWireMessage {
    /// Validates incoming lanes, including caller-selected application lanes.
    pub fn accepts_lane(&self, lane: Lane) -> bool {
        matches!(
            self,
            Self::AppMessage { .. } | Self::AppMessageDelivered { .. }
        ) || self.required_lane() == lane
    }
    /// Protocol lane, or the default ordered lane for opaque application messages.
    pub const fn required_lane(&self) -> Lane {
        match self {
            Self::StateUpdate { .. } | Self::CollaboratorPull { .. } => Lane::UnreliableFast,
            Self::RelayCommand { .. }
            | Self::RelayCommandDelivered { .. }
            | Self::RelayCommandResponse { .. } => Lane::ReliableOrderedGameplay,
            Self::RelayEvent { delivery, .. } | Self::RelayEventDelivered { delivery, .. } => {
                match delivery {
                    RelayEventDelivery::Reliable => Lane::ReliableOrderedGameplay,
                    RelayEventDelivery::Unreliable => Lane::UnreliableFast,
                }
            }
            Self::BulkChunk { .. } | Self::BulkChunkDelivered { .. } => Lane::ReliableBulk,
            _ => Lane::ReliableOrdered,
        }
    }
}

impl CommandTarget {
    fn read(r: &mut ByteReader<'_>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::SessionOwner,
            1 => Self::EntityOwner(read_entity(r)?),
            _ => return Err(RelayError::Malformed),
        })
    }
    fn write(self, out: &mut Vec<u8>) {
        match self {
            Self::SessionOwner => {
                out.push(0);
            }
            Self::EntityOwner(id) => {
                out.push(1);
                push_entity(out, id);
            }
        }
    }
}
impl CommandFailReason {
    fn read(r: &mut ByteReader<'_>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::BarrierActive,
            1 => Self::UnknownEntity,
            2 => Self::TargetDisconnected,
            3 => Self::TopologyChanged,
            4 => Self::Unauthorized,
            5 => Self::CapacityExceeded,
            6 => Self::DuplicateInFlight,
            7 => Self::TimedOut,
            _ => return Err(RelayError::Malformed),
        })
    }
}
impl RelayEventTarget {
    fn read(r: &mut ByteReader<'_>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::Broadcast,
            1 => Self::BroadcastExceptSelf,
            2 => Self::Peer(PeerId(r.read_u32_le()?)),
            3 => Self::EntityOwner(read_entity(r)?),
            _ => return Err(RelayError::Malformed),
        })
    }
    fn write(self, out: &mut Vec<u8>) {
        match self {
            Self::Broadcast => {
                out.push(0);
            }
            Self::BroadcastExceptSelf => {
                out.push(1);
            }
            Self::Peer(id) => {
                out.push(2);
                out.extend_from_slice(&id.0.to_le_bytes());
            }
            Self::EntityOwner(id) => {
                out.push(3);
                push_entity(out, id);
            }
        }
    }
}
impl RelayEventDelivery {
    fn read(r: &mut ByteReader<'_>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::Reliable,
            1 => Self::Unreliable,
            _ => return Err(RelayError::Malformed),
        })
    }
}
impl RelayAppTarget {
    fn read(r: &mut ByteReader<'_>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::Broadcast,
            1 => Self::BroadcastExceptSelf,
            2 => Self::Peer(PeerId(r.read_u32_le()?)),
            3 => Self::SessionOwner,
            _ => return Err(RelayError::Malformed),
        })
    }
    fn write(self, out: &mut Vec<u8>) {
        match self {
            Self::Broadcast => {
                out.push(0);
            }
            Self::BroadcastExceptSelf => {
                out.push(1);
            }
            Self::Peer(id) => {
                out.push(2);
                out.extend_from_slice(&id.0.to_le_bytes());
            }
            Self::SessionOwner => {
                out.push(3);
            }
        }
    }
}
impl PropertyScope {
    fn read(r: &mut ByteReader<'_>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::Room,
            1 => Self::Entity(read_entity(r)?),
            _ => return Err(RelayError::Malformed),
        })
    }
    fn write(self, out: &mut Vec<u8>) {
        match self {
            Self::Room => {
                out.push(0);
            }
            Self::Entity(id) => {
                out.push(1);
                push_entity(out, id);
            }
        }
    }
}
impl LeaseDenyReason {
    fn read(r: &mut ByteReader<'_>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::BarrierActive,
            1 => Self::UnknownEntity,
            2 => Self::PolicyForbidsTransfer,
            3 => Self::HeldByAnotherPeer,
            4 => Self::OwnerDenied,
            5 => Self::ApprovalTimedOut,
            6 => Self::OwnerChanged,
            7 => Self::QuotaExceeded,
            8 => Self::HopLimitExceeded,
            9 => Self::EpochExhausted,
            10 => Self::CapacityExceeded,
            11 => Self::Unauthorized,
            _ => return Err(RelayError::Malformed),
        })
    }
}
impl AuthorityPolicy {
    fn read(r: &mut ByteReader<'_>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::SessionOwnerOnly,
            1 => Self::ExclusiveLease,
            2 => Self::OwnerApproval,
            3 => Self::AllowOverride,
            _ => return Err(RelayError::Malformed),
        })
    }
}

fn nonzero(id: u32) -> Result<u32, RelayError> {
    if id == 0 {
        Err(RelayError::Malformed)
    } else {
        Ok(id)
    }
}
fn read_bool(r: &mut ByteReader<'_>) -> Result<bool, RelayError> {
    match r.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(RelayError::Malformed),
    }
}

// All opaque bodies end at the transport frame boundary. Share the tail when
// decoding a transport Payload and copy only for the borrowed slice API.
fn read_body(r: &mut ByteReader<'_>, shared: Option<&Payload>) -> Result<Payload, RelayError> {
    let bytes = r.read_bytes(r.remaining())?;
    match shared {
        Some(raw) => raw
            .try_slice(raw.len().saturating_sub(bytes.len())..raw.len())
            .ok_or(RelayError::Malformed),
        None => Ok(Payload::copy_from_slice(bytes)),
    }
}
impl CommandOutcome {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Replied {
                status_code,
                payload,
            } => {
                out.push(0);
                out.extend_from_slice(&status_code.to_le_bytes());
                out.extend_from_slice(payload);
            }
            Self::Failed(reason) => out.extend_from_slice(&[1, *reason as u8]),
        }
    }
    fn read(r: &mut ByteReader<'_>, shared: Option<&Payload>) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::Replied {
                status_code: r.read_u16_le()?,
                payload: read_body(r, shared)?,
            },
            1 => Self::Failed(CommandFailReason::read(r)?),
            _ => return Err(RelayError::Malformed),
        })
    }
}
impl LeaseDecisionOutcome {
    fn write(self, out: &mut Vec<u8>, entity: EntityKey) -> Result<(), RelayError> {
        match self {
            Self::Granted { binding, .. } | Self::Renewed { binding }
                if binding.entity != entity =>
            {
                return Err(RelayError::Malformed);
            }
            Self::Granted {
                binding,
                teleport_epoch,
            } => {
                out.push(0);
                push_grant(out, binding);
                out.extend_from_slice(&teleport_epoch.to_le_bytes());
            }
            Self::Renewed { binding } => {
                out.push(1);
                push_grant(out, binding);
            }
            Self::PendingApproval { owner } => {
                out.push(2);
                out.extend_from_slice(&owner.0.to_le_bytes());
            }
            Self::Denied(reason) => out.extend_from_slice(&[3, reason as u8]),
        }
        Ok(())
    }
    fn read(r: &mut ByteReader<'_>, entity: EntityKey) -> Result<Self, RelayError> {
        Ok(match r.read_u8()? {
            0 => Self::Granted {
                binding: read_grant(r, entity)?,
                teleport_epoch: r.read_u32_le()?,
            },
            1 => Self::Renewed {
                binding: read_grant(r, entity)?,
            },
            2 => Self::PendingApproval {
                owner: PeerId(r.read_u32_le()?),
            },
            3 => Self::Denied(LeaseDenyReason::read(r)?),
            _ => return Err(RelayError::Malformed),
        })
    }
}

fn push_entity(out: &mut Vec<u8>, e: EntityKey) {
    out.extend_from_slice(&e.network_id.get().to_le_bytes());
    out.extend_from_slice(&e.spawn_incarnation.to_le_bytes());
}

fn push_vec3(out: &mut Vec<u8>, v: [f32; 3]) -> Result<(), RelayError> {
    for c in v {
        let bits = encode_sim_f32(c).map_err(|_| RelayError::PayloadInvalid)?;
        out.extend_from_slice(&bits.to_le_bytes());
    }
    Ok(())
}

fn push_grant(out: &mut Vec<u8>, binding: AuthorityBinding) {
    out.extend_from_slice(&binding.owner.0.to_le_bytes());
    out.extend_from_slice(&binding.authority_epoch.to_le_bytes());
    out.extend_from_slice(&binding.effective_tick.get().to_le_bytes());
}

fn read_entity(r: &mut ByteReader<'_>) -> Result<EntityKey, RelayError> {
    let id = NetworkEntityId::new(r.read_u64_le()?).ok_or(RelayError::Malformed)?;
    Ok(EntityKey::new(id, r.read_u32_le()?))
}

fn read_grant(r: &mut ByteReader<'_>, entity: EntityKey) -> Result<AuthorityBinding, RelayError> {
    Ok(AuthorityBinding {
        entity,
        owner: PeerId(r.read_u32_le()?),
        authority_epoch: r.read_u32_le()?,
        effective_tick: BeforeFrame(r.read_u64_le()?),
    })
}

fn read_vec3(r: &mut ByteReader<'_>) -> Result<[f32; 3], RelayError> {
    let mut v = [0.0; 3];
    for x in &mut v {
        *x = decode_sim_f32(r.read_u32_le()?).map_err(|_| RelayError::PayloadInvalid)?;
    }
    Ok(v)
}

fn read_payload(r: &mut ByteReader<'_>, shared: Option<&Payload>) -> Result<Payload, RelayError> {
    let len = usize::from(r.read_u16_le()?);
    if len > MAX_RELAY_STATE_PAYLOAD {
        return Err(RelayError::PayloadInvalid);
    }
    if len != r.remaining() {
        return Err(RelayError::Malformed);
    }
    read_body(r, shared)
}

fn push_sample(
    out: &mut Vec<u8>,
    state_seq: u32,
    teleport_epoch: u32,
    position_m: [f32; 3],
    payload: &[u8],
) -> Result<(), RelayError> {
    if payload.len() > MAX_RELAY_STATE_PAYLOAD {
        return Err(RelayError::PayloadInvalid);
    }
    out.extend_from_slice(&state_seq.to_le_bytes());
    out.extend_from_slice(&teleport_epoch.to_le_bytes());
    push_vec3(out, position_m)?;
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Copies borrowed application bytes directly into a single fast-lane frame.
pub fn encode_state_update(
    entity: EntityKey,
    authority_epoch: u32,
    state_seq: u32,
    teleport_epoch: u32,
    position_m: [f32; 3],
    payload: &[u8],
) -> Result<Vec<u8>, RelayError> {
    let mut out = Vec::with_capacity(39 + payload.len().min(MAX_RELAY_STATE_PAYLOAD));
    out.push(TAG_STATE_UPDATE);
    push_entity(&mut out, entity);
    out.extend_from_slice(&authority_epoch.to_le_bytes());
    push_sample(&mut out, state_seq, teleport_epoch, position_m, payload)?;
    Ok(out)
}

// The usual case shares the active binding. Only historical poses carry a second grant.
pub(crate) fn encode_snapshot(
    binding: AuthorityBinding,
    teleport_epoch: u32,
    latest: Option<&RelayStateSample>,
) -> Result<Vec<u8>, RelayError> {
    let mut out = Vec::with_capacity(
        SNAPSHOT_HEADER
            + latest.map_or(0, |s| {
                let source_bytes = if s.binding == binding {
                    0
                } else {
                    SOURCE_GRANT
                };
                SAMPLE_HEADER + source_bytes + s.payload.len().min(MAX_RELAY_STATE_PAYLOAD)
            }),
    );
    out.push(TAG_ENTITY_SNAPSHOT);
    push_entity(&mut out, binding.entity);
    push_grant(&mut out, binding);
    out.extend_from_slice(&teleport_epoch.to_le_bytes());
    if let Some(sample) = latest {
        if !sample.fits_grant(binding, teleport_epoch) {
            return Err(RelayError::Malformed);
        }
        if sample.binding == binding {
            out.push(1);
        } else {
            out.push(2);
            push_grant(&mut out, sample.binding);
        }
        push_sample(
            &mut out,
            sample.state_seq,
            sample.teleport_epoch,
            sample.position_m,
            &sample.payload,
        )?;
    } else {
        out.push(0);
    }
    Ok(out)
}

/// Encodes a [`RelayWireMessage`] into compact little-endian bytes.
pub fn encode_relay_message(msg: &RelayWireMessage) -> Result<Vec<u8>, RelayError> {
    let mut out = Vec::new();
    match msg {
        RelayWireMessage::RelayCommand {
            request_id,
            target,
            command_id,
            payload,
        } => {
            out.push(TAG_RELAY_COMMAND);
            nonzero(*request_id)?;
            out.extend_from_slice(&request_id.to_le_bytes());
            target.write(&mut out);
            out.extend_from_slice(&command_id.to_le_bytes());
            out.extend_from_slice(payload);
        }
        RelayWireMessage::RelayCommandDelivered {
            request_id,
            from_peer,
            target,
            command_id,
            payload,
        } => {
            out.push(TAG_RELAY_COMMAND_DELIVERED);
            nonzero(*request_id)?;
            out.extend_from_slice(&request_id.to_le_bytes());
            out.extend_from_slice(&from_peer.0.to_le_bytes());
            target.write(&mut out);
            out.extend_from_slice(&command_id.to_le_bytes());
            out.extend_from_slice(payload);
        }
        RelayWireMessage::RelayCommandResponse {
            request_id,
            requester,
            responder,
            outcome,
        } => {
            out.push(TAG_RELAY_COMMAND_RESPONSE);
            nonzero(*request_id)?;
            out.extend_from_slice(&request_id.to_le_bytes());
            out.extend_from_slice(&requester.0.to_le_bytes());
            out.extend_from_slice(&responder.0.to_le_bytes());
            outcome.write(&mut out);
        }
        RelayWireMessage::RelayEvent {
            target,
            delivery,
            event_id,
            payload,
        } => {
            out.push(TAG_RELAY_EVENT);
            target.write(&mut out);
            out.push(*delivery as u8);
            out.extend_from_slice(&event_id.to_le_bytes());
            out.extend_from_slice(payload);
        }
        RelayWireMessage::RelayEventDelivered {
            from_peer,
            target,
            delivery,
            event_id,
            payload,
        } => {
            out.push(TAG_RELAY_EVENT_DELIVERED);
            out.extend_from_slice(&from_peer.0.to_le_bytes());
            target.write(&mut out);
            out.push(*delivery as u8);
            out.extend_from_slice(&event_id.to_le_bytes());
            out.extend_from_slice(payload);
        }
        RelayWireMessage::SetProperty {
            scope,
            key,
            authority_epoch,
            value,
        } => {
            out.push(TAG_SET_PROPERTY);
            scope.write(&mut out);
            out.extend_from_slice(&key.0.to_le_bytes());
            out.extend_from_slice(&authority_epoch.to_le_bytes());
            out.extend_from_slice(value);
        }
        RelayWireMessage::RemoveProperty {
            scope,
            key,
            authority_epoch,
        } => {
            out.push(TAG_REMOVE_PROPERTY);
            scope.write(&mut out);
            out.extend_from_slice(&key.0.to_le_bytes());
            out.extend_from_slice(&authority_epoch.to_le_bytes());
        }
        RelayWireMessage::PropertyUpdated {
            scope,
            key,
            revision,
            value,
        } => {
            out.push(TAG_PROPERTY_UPDATED);
            scope.write(&mut out);
            out.extend_from_slice(&key.0.to_le_bytes());
            out.extend_from_slice(&revision.to_le_bytes());
            out.extend_from_slice(value);
        }
        RelayWireMessage::PropertyRemoved {
            scope,
            key,
            revision,
        } => {
            out.push(TAG_PROPERTY_REMOVED);
            scope.write(&mut out);
            out.extend_from_slice(&key.0.to_le_bytes());
            out.extend_from_slice(&revision.to_le_bytes());
        }
        RelayWireMessage::AppMessage { target, payload } => {
            out.push(TAG_APP_MESSAGE);
            target.write(&mut out);
            out.extend_from_slice(payload);
        }
        RelayWireMessage::AppMessageDelivered { from_peer, payload } => {
            out.push(TAG_APP_MESSAGE_DELIVERED);
            out.extend_from_slice(&from_peer.0.to_le_bytes());
            out.extend_from_slice(payload);
        }
        RelayWireMessage::BulkChunk { target, payload } => {
            out.push(TAG_BULK_CHUNK);
            target.write(&mut out);
            out.extend_from_slice(payload);
        }
        RelayWireMessage::BulkChunkDelivered { from_peer, payload } => {
            out.push(TAG_BULK_CHUNK_DELIVERED);
            out.extend_from_slice(&from_peer.0.to_le_bytes());
            out.extend_from_slice(payload);
        }
        RelayWireMessage::RegisterEntityWithPolicy {
            entity,
            position_m,
            policy,
        } => {
            out.push(TAG_REGISTER_ENTITY_WITH_POLICY);
            push_entity(&mut out, *entity);
            push_vec3(&mut out, *position_m)?;
            out.push(*policy as u8);
        }
        RelayWireMessage::SetEntityParent { entity, parent } => {
            out.push(TAG_SET_ENTITY_PARENT);
            push_entity(&mut out, *entity);
            out.push(u8::from(parent.is_some()));
            if let Some(key) = parent {
                push_entity(&mut out, *key);
            }
        }
        RelayWireMessage::SetEntityAuthorityPolicy { entity, policy } => {
            out.push(TAG_SET_ENTITY_AUTHORITY_POLICY);
            push_entity(&mut out, *entity);
            out.push(*policy as u8);
        }
        RelayWireMessage::LeaseDecision {
            request_id,
            entity,
            outcome,
        } => {
            out.push(TAG_LEASE_DECISION);
            nonzero(*request_id)?;
            out.extend_from_slice(&request_id.to_le_bytes());
            push_entity(&mut out, *entity);
            outcome.write(&mut out, *entity)?;
        }
        RelayWireMessage::LeaseApprovalRequested {
            request_id,
            entity,
            requester,
            hop_depth,
        } => {
            out.push(TAG_LEASE_APPROVAL_REQUESTED);
            nonzero(*request_id)?;
            out.extend_from_slice(&request_id.to_le_bytes());
            push_entity(&mut out, *entity);
            out.extend_from_slice(&requester.0.to_le_bytes());
            out.extend_from_slice(&hop_depth.to_le_bytes());
        }
        RelayWireMessage::LeaseApprovalResponse {
            request_id,
            approve,
        } => {
            out.push(TAG_LEASE_APPROVAL_RESPONSE);
            nonzero(*request_id)?;
            out.extend_from_slice(&request_id.to_le_bytes());
            out.push(u8::from(*approve));
        }

        RelayWireMessage::RegisterEntity { entity, position_m } => {
            out.push(TAG_REGISTER_ENTITY);
            push_entity(&mut out, *entity);
            push_vec3(&mut out, *position_m)?;
        }
        RelayWireMessage::AuthorityGrant {
            binding,
            teleport_epoch,
        } => {
            out.push(TAG_AUTHORITY_GRANT);
            push_entity(&mut out, binding.entity);
            push_grant(&mut out, *binding);
            out.extend_from_slice(&teleport_epoch.to_le_bytes());
        }
        RelayWireMessage::RequestGuestLease {
            request_id,
            entity,
            hop_depth,
        } => {
            out.push(TAG_REQUEST_GUEST_LEASE);
            out.extend_from_slice(&nonzero(*request_id)?.to_le_bytes());
            push_entity(&mut out, *entity);
            out.push(*hop_depth);
        }
        RelayWireMessage::ReleaseAuthority {
            entity,
            authority_epoch,
        } => {
            out.push(TAG_RELEASE_AUTHORITY);
            push_entity(&mut out, *entity);
            out.extend_from_slice(&authority_epoch.to_le_bytes());
        }
        RelayWireMessage::AuthorizeTeleport { entity } => {
            out.push(TAG_AUTHORIZE_TELEPORT);
            push_entity(&mut out, *entity);
        }
        RelayWireMessage::TeleportAuthorized {
            entity,
            teleport_epoch,
        } => {
            out.push(TAG_TELEPORT_AUTHORIZED);
            push_entity(&mut out, *entity);
            out.extend_from_slice(&teleport_epoch.to_le_bytes());
        }
        RelayWireMessage::TopologySync {
            topology_epoch,
            session_owner,
            local_peer_id,
        } => {
            out.push(TAG_TOPOLOGY_SYNC);
            out.extend_from_slice(&topology_epoch.to_le_bytes());
            out.extend_from_slice(&session_owner.0.to_le_bytes());
            out.extend_from_slice(&local_peer_id.0.to_le_bytes());
        }
        RelayWireMessage::EntityDespawn {
            entity,
            authority_epoch,
        }
        | RelayWireMessage::EntityDespawned {
            entity,
            authority_epoch,
        } => {
            out.push(if matches!(msg, RelayWireMessage::EntityDespawn { .. }) {
                TAG_DESPAWN
            } else {
                TAG_DESPAWNED
            });
            push_entity(&mut out, *entity);
            out.extend_from_slice(&authority_epoch.to_le_bytes());
        }
        RelayWireMessage::InitialStateReady {
            topology_epoch,
            entity_count,
            property_count,
            migrating,
        } => {
            out.push(TAG_INITIAL_READY);
            out.extend_from_slice(&topology_epoch.to_le_bytes());
            out.extend_from_slice(&entity_count.to_le_bytes());
            out.extend_from_slice(&property_count.to_le_bytes());
            out.push(u8::from(*migrating));
        }
        RelayWireMessage::TopologyReady { topology_epoch } => {
            out.push(TAG_TOPOLOGY_READY);
            out.extend_from_slice(&topology_epoch.to_le_bytes());
        }
        RelayWireMessage::TopologyAck { topology_epoch } => {
            out.push(TAG_TOPOLOGY_ACK);
            out.extend_from_slice(&topology_epoch.to_le_bytes());
        }
        RelayWireMessage::EntitySnapshot {
            binding,
            teleport_epoch,
            latest_state,
        } => return encode_snapshot(*binding, *teleport_epoch, latest_state.as_ref()),
        RelayWireMessage::StateUpdate {
            entity,
            authority_epoch,
            state_seq,
            teleport_epoch,
            position_m,
            payload,
        } => {
            return encode_state_update(
                *entity,
                *authority_epoch,
                *state_seq,
                *teleport_epoch,
                *position_m,
                payload,
            );
        }
        RelayWireMessage::CollaboratorPull {
            entity,
            pull_xyz,
            ttl_ticks,
        } => {
            if *ttl_ticks == 0 {
                return Err(RelayError::PayloadInvalid);
            }
            out.push(TAG_COLLABORATOR_PULL);
            push_entity(&mut out, *entity);
            push_vec3(&mut out, *pull_xyz)?;
            out.extend_from_slice(&ttl_ticks.to_le_bytes());
        }
    }
    Ok(out)
}

/// Decodes a [`RelayWireMessage`] validating exact byte length and finite floats.
pub fn decode_relay_message(raw: &[u8]) -> Result<RelayWireMessage, RelayError> {
    decode(raw, None)
}
pub(crate) fn decode_frame(raw: &Payload) -> Result<RelayWireMessage, RelayError> {
    decode(raw, Some(raw))
}
fn decode(raw: &[u8], shared: Option<&Payload>) -> Result<RelayWireMessage, RelayError> {
    let mut r = ByteReader::new(raw);
    let tag = r.read_u8()?;
    let msg = match tag {
        TAG_RELAY_COMMAND => {
            let request_id = nonzero(r.read_u32_le()?)?;
            let target = CommandTarget::read(&mut r)?;
            let command_id = r.read_u16_le()?;
            let payload = read_body(&mut r, shared)?;
            RelayWireMessage::RelayCommand {
                request_id,
                target,
                command_id,
                payload,
            }
        }
        TAG_RELAY_COMMAND_DELIVERED => {
            let request_id = nonzero(r.read_u32_le()?)?;
            let from_peer = PeerId(r.read_u32_le()?);
            let target = CommandTarget::read(&mut r)?;
            let command_id = r.read_u16_le()?;
            let payload = read_body(&mut r, shared)?;
            RelayWireMessage::RelayCommandDelivered {
                request_id,
                from_peer,
                target,
                command_id,
                payload,
            }
        }
        TAG_RELAY_COMMAND_RESPONSE => {
            let request_id = nonzero(r.read_u32_le()?)?;
            let requester = PeerId(r.read_u32_le()?);
            let responder = PeerId(r.read_u32_le()?);
            let outcome = CommandOutcome::read(&mut r, shared)?;
            RelayWireMessage::RelayCommandResponse {
                request_id,
                requester,
                responder,
                outcome,
            }
        }
        TAG_RELAY_EVENT => {
            let target = RelayEventTarget::read(&mut r)?;
            let delivery = RelayEventDelivery::read(&mut r)?;
            let event_id = r.read_u16_le()?;
            let payload = read_body(&mut r, shared)?;
            RelayWireMessage::RelayEvent {
                target,
                delivery,
                event_id,
                payload,
            }
        }
        TAG_RELAY_EVENT_DELIVERED => {
            let from_peer = PeerId(r.read_u32_le()?);
            let target = RelayEventTarget::read(&mut r)?;
            let delivery = RelayEventDelivery::read(&mut r)?;
            let event_id = r.read_u16_le()?;
            let payload = read_body(&mut r, shared)?;
            RelayWireMessage::RelayEventDelivered {
                from_peer,
                target,
                delivery,
                event_id,
                payload,
            }
        }
        TAG_SET_PROPERTY => {
            let scope = PropertyScope::read(&mut r)?;
            let key = PropertyKey(r.read_u16_le()?);
            let authority_epoch = r.read_u32_le()?;
            let value = read_body(&mut r, shared)?;
            RelayWireMessage::SetProperty {
                scope,
                key,
                authority_epoch,
                value,
            }
        }
        TAG_REMOVE_PROPERTY => {
            let scope = PropertyScope::read(&mut r)?;
            let key = PropertyKey(r.read_u16_le()?);
            let authority_epoch = r.read_u32_le()?;
            RelayWireMessage::RemoveProperty {
                scope,
                key,
                authority_epoch,
            }
        }
        TAG_PROPERTY_UPDATED => {
            let scope = PropertyScope::read(&mut r)?;
            let key = PropertyKey(r.read_u16_le()?);
            let revision = r.read_u64_le()?;
            let value = read_body(&mut r, shared)?;
            RelayWireMessage::PropertyUpdated {
                scope,
                key,
                revision,
                value,
            }
        }
        TAG_PROPERTY_REMOVED => {
            let scope = PropertyScope::read(&mut r)?;
            let key = PropertyKey(r.read_u16_le()?);
            let revision = r.read_u64_le()?;
            RelayWireMessage::PropertyRemoved {
                scope,
                key,
                revision,
            }
        }
        TAG_APP_MESSAGE => {
            let target = RelayAppTarget::read(&mut r)?;
            let payload = read_body(&mut r, shared)?;
            RelayWireMessage::AppMessage { target, payload }
        }
        TAG_APP_MESSAGE_DELIVERED => {
            let from_peer = PeerId(r.read_u32_le()?);
            let payload = read_body(&mut r, shared)?;
            RelayWireMessage::AppMessageDelivered { from_peer, payload }
        }
        TAG_BULK_CHUNK => {
            let target = RelayAppTarget::read(&mut r)?;
            let payload = read_body(&mut r, shared)?;
            RelayWireMessage::BulkChunk { target, payload }
        }
        TAG_BULK_CHUNK_DELIVERED => {
            let from_peer = PeerId(r.read_u32_le()?);
            let payload = read_body(&mut r, shared)?;
            RelayWireMessage::BulkChunkDelivered { from_peer, payload }
        }
        TAG_REGISTER_ENTITY_WITH_POLICY => {
            let entity = read_entity(&mut r)?;
            let position_m = read_vec3(&mut r)?;
            let policy = AuthorityPolicy::read(&mut r)?;
            RelayWireMessage::RegisterEntityWithPolicy {
                entity,
                position_m,
                policy,
            }
        }
        TAG_SET_ENTITY_PARENT => {
            let entity = read_entity(&mut r)?;
            let parent = read_bool(&mut r)?
                .then(|| read_entity(&mut r))
                .transpose()?;
            RelayWireMessage::SetEntityParent { entity, parent }
        }
        TAG_SET_ENTITY_AUTHORITY_POLICY => {
            let entity = read_entity(&mut r)?;
            let policy = AuthorityPolicy::read(&mut r)?;
            RelayWireMessage::SetEntityAuthorityPolicy { entity, policy }
        }
        TAG_LEASE_DECISION => {
            let request_id = nonzero(r.read_u32_le()?)?;
            let entity = read_entity(&mut r)?;
            let outcome = LeaseDecisionOutcome::read(&mut r, entity)?;
            RelayWireMessage::LeaseDecision {
                request_id,
                entity,
                outcome,
            }
        }
        TAG_LEASE_APPROVAL_REQUESTED => {
            let request_id = nonzero(r.read_u32_le()?)?;
            let entity = read_entity(&mut r)?;
            let requester = PeerId(r.read_u32_le()?);
            let hop_depth = r.read_u8()?;
            RelayWireMessage::LeaseApprovalRequested {
                request_id,
                entity,
                requester,
                hop_depth,
            }
        }
        TAG_LEASE_APPROVAL_RESPONSE => {
            let request_id = nonzero(r.read_u32_le()?)?;
            let approve = read_bool(&mut r)?;
            RelayWireMessage::LeaseApprovalResponse {
                request_id,
                approve,
            }
        }

        TAG_REGISTER_ENTITY => {
            let entity = read_entity(&mut r)?;
            let position_m = read_vec3(&mut r)?;
            RelayWireMessage::RegisterEntity { entity, position_m }
        }
        TAG_AUTHORITY_GRANT => {
            let entity = read_entity(&mut r)?;
            RelayWireMessage::AuthorityGrant {
                binding: read_grant(&mut r, entity)?,
                teleport_epoch: r.read_u32_le()?,
            }
        }
        TAG_REQUEST_GUEST_LEASE => {
            let request_id = nonzero(r.read_u32_le()?)?;
            let entity = read_entity(&mut r)?;
            let hop_depth = r.read_u8()?;
            RelayWireMessage::RequestGuestLease {
                request_id,
                entity,
                hop_depth,
            }
        }
        TAG_RELEASE_AUTHORITY => {
            let entity = read_entity(&mut r)?;
            let authority_epoch = r.read_u32_le()?;
            RelayWireMessage::ReleaseAuthority {
                entity,
                authority_epoch,
            }
        }
        TAG_AUTHORIZE_TELEPORT => {
            let entity = read_entity(&mut r)?;
            RelayWireMessage::AuthorizeTeleport { entity }
        }
        TAG_TELEPORT_AUTHORIZED => {
            let entity = read_entity(&mut r)?;
            let teleport_epoch = r.read_u32_le()?;
            RelayWireMessage::TeleportAuthorized {
                entity,
                teleport_epoch,
            }
        }
        TAG_TOPOLOGY_SYNC => {
            let topology_epoch = r.read_u32_le()?;
            let session_owner = PeerId(r.read_u32_le()?);
            RelayWireMessage::TopologySync {
                topology_epoch,
                session_owner,
                local_peer_id: PeerId(r.read_u32_le()?),
            }
        }
        TAG_DESPAWN | TAG_DESPAWNED => {
            let entity = read_entity(&mut r)?;
            let authority_epoch = r.read_u32_le()?;
            if tag == TAG_DESPAWN {
                RelayWireMessage::EntityDespawn {
                    entity,
                    authority_epoch,
                }
            } else {
                RelayWireMessage::EntityDespawned {
                    entity,
                    authority_epoch,
                }
            }
        }
        TAG_TOPOLOGY_READY => RelayWireMessage::TopologyReady {
            topology_epoch: r.read_u32_le()?,
        },
        TAG_INITIAL_READY => {
            let topology_epoch = r.read_u32_le()?;
            let entity_count = r.read_u32_le()?;
            let property_count = r.read_u32_le()?;
            let migrating = match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(RelayError::Malformed),
            };
            RelayWireMessage::InitialStateReady {
                topology_epoch,
                entity_count,
                property_count,
                migrating,
            }
        }
        TAG_TOPOLOGY_ACK => {
            let topology_epoch = r.read_u32_le()?;
            RelayWireMessage::TopologyAck { topology_epoch }
        }
        TAG_STATE_UPDATE => RelayWireMessage::StateUpdate {
            entity: read_entity(&mut r)?,
            authority_epoch: r.read_u32_le()?,
            state_seq: r.read_u32_le()?,
            teleport_epoch: r.read_u32_le()?,
            position_m: read_vec3(&mut r)?,
            payload: read_payload(&mut r, shared)?,
        },
        TAG_ENTITY_SNAPSHOT => {
            let entity = read_entity(&mut r)?;
            let binding = read_grant(&mut r, entity)?;
            let teleport_epoch = r.read_u32_le()?;
            let source = match r.read_u8()? {
                0 => None,
                1 => Some(binding),
                2 => {
                    let previous = read_grant(&mut r, entity)?;
                    if previous.authority_epoch >= binding.authority_epoch {
                        return Err(RelayError::Malformed);
                    }
                    Some(previous)
                }
                _ => return Err(RelayError::Malformed),
            };
            let latest_state = if let Some(source) = source {
                let state_seq = r.read_u32_le()?;
                let consumed = r.read_u32_le()?;
                if consumed > teleport_epoch {
                    return Err(RelayError::Malformed);
                }
                Some(RelayStateSample {
                    binding: source,
                    state_seq,
                    teleport_epoch: consumed,
                    position_m: read_vec3(&mut r)?,
                    payload: read_payload(&mut r, shared)?,
                })
            } else {
                None
            };
            RelayWireMessage::EntitySnapshot {
                binding,
                teleport_epoch,
                latest_state,
            }
        }
        TAG_COLLABORATOR_PULL => {
            let entity = read_entity(&mut r)?;
            let pull_xyz = read_vec3(&mut r)?;
            let ttl_ticks = r.read_u16_le()?;
            if ttl_ticks == 0 {
                return Err(RelayError::PayloadInvalid);
            }
            RelayWireMessage::CollaboratorPull {
                entity,
                pull_xyz,
                ttl_ticks,
            }
        }
        _ => return Err(RelayError::Malformed),
    };
    r.finish()?;
    Ok(msg)
}
