//! Compact binary wire framing for Mode C `SharedRelayAuthority` messages (ADR-0004).
//!
//! Lane discipline:
//! - `Lane::UnreliableFast`: [`RelayWireMessage::StateUpdate`], [`RelayWireMessage::CollaboratorPull`]
//! - `Lane::ReliableOrdered`: [`RelayWireMessage::TopologySync`], [`RelayWireMessage::TopologyAck`],
//!   [`RelayWireMessage::AuthorityGrant`], [`RelayWireMessage::RegisterEntity`],
//!   [`RelayWireMessage::RequestGuestLease`], [`RelayWireMessage::ReleaseAuthority`],
//!   [`RelayWireMessage::AuthorizeTeleport`], [`RelayWireMessage::TeleportAuthorized`]

use alloc::vec::Vec;
use core::fmt;

use reelback_core::{AuthorityBinding, BeforeFrame, EntityKey, Lane, NetworkEntityId, PeerId};
use reelback_wire::{decode_sim_f32, encode_sim_f32};

/// Maximum application state payload inside one Mode C `StateUpdate` packet (`1024` bytes).
pub const MAX_RELAY_STATE_PAYLOAD: usize = 1024;

const TAG_REGISTER_ENTITY: u8 = 0x01;
const TAG_AUTHORITY_GRANT: u8 = 0x02;
const TAG_REQUEST_GUEST_LEASE: u8 = 0x03;
const TAG_RELEASE_AUTHORITY: u8 = 0x04;
const TAG_AUTHORIZE_TELEPORT: u8 = 0x05;
const TAG_TELEPORT_AUTHORIZED: u8 = 0x06;
const TAG_TOPOLOGY_SYNC: u8 = 0x07;
const TAG_TOPOLOGY_ACK: u8 = 0x08;
const TAG_STATE_UPDATE: u8 = 0x10;
const TAG_COLLABORATOR_PULL: u8 = 0x11;

/// Wire framing error for Mode C relay messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayCodecError {
    /// Truncated, unknown tag, or invalid entity ID (`0`).
    Malformed,
    /// Payload exceeded [`MAX_RELAY_STATE_PAYLOAD`] or contained non-finite floats.
    PayloadInvalid,
}

impl fmt::Display for RelayCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed Mode C relay wire message"),
            Self::PayloadInvalid => f.write_str("invalid Mode C relay payload or non-finite float"),
        }
    }
}

/// Wire messages exchanged between Mode C peers and [`crate::RoomRelayServer`].
#[derive(Debug, Clone, PartialEq)]
pub enum RelayWireMessage {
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
    },
    /// Request a bounded contact-island guest lease on `entity`.
    RequestGuestLease {
        /// Target entity.
        entity: EntityKey,
        /// Contact-island hop depth (`0..=max_island_hops`).
        hop_depth: u8,
    },
    /// One-way release of `entity` back to `session_owner`.
    ReleaseAuthority {
        /// Target entity.
        entity: EntityKey,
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
        /// Active teleport epoch.
        teleport_epoch: u32,
        /// World-space position in meters verified by `KinematicEnvelopeSentinel`.
        position_m: [f32; 3],
        /// Opaque quantized component payload forwarded to remote observers.
        payload: Vec<u8>,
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
    /// Required semantic [`Lane`] for this message.
    #[inline]
    #[must_use]
    pub const fn required_lane(&self) -> Lane {
        match self {
            Self::StateUpdate { .. } | Self::CollaboratorPull { .. } => Lane::UnreliableFast,
            Self::RegisterEntity { .. }
            | Self::AuthorityGrant { .. }
            | Self::RequestGuestLease { .. }
            | Self::ReleaseAuthority { .. }
            | Self::AuthorizeTeleport { .. }
            | Self::TeleportAuthorized { .. }
            | Self::TopologySync { .. }
            | Self::TopologyAck { .. } => Lane::ReliableOrdered,
        }
    }
}

fn push_entity(out: &mut Vec<u8>, e: EntityKey) {
    out.extend_from_slice(&e.network_id.get().to_le_bytes());
    out.extend_from_slice(&e.spawn_incarnation.to_le_bytes());
}

fn push_vec3(out: &mut Vec<u8>, v: [f32; 3]) -> Result<(), RelayCodecError> {
    for c in v {
        let bits = encode_sim_f32(c).map_err(|_| RelayCodecError::PayloadInvalid)?;
        out.extend_from_slice(&bits.to_le_bytes());
    }
    Ok(())
}

fn read_u32(buf: &[u8], off: &mut usize) -> Result<u32, RelayCodecError> {
    let slice = buf.get(*off..*off + 4).ok_or(RelayCodecError::Malformed)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| RelayCodecError::Malformed)?;
    *off += 4;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64(buf: &[u8], off: &mut usize) -> Result<u64, RelayCodecError> {
    let slice = buf.get(*off..*off + 8).ok_or(RelayCodecError::Malformed)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| RelayCodecError::Malformed)?;
    *off += 8;
    Ok(u64::from_le_bytes(arr))
}

fn read_u16(buf: &[u8], off: &mut usize) -> Result<u16, RelayCodecError> {
    let slice = buf.get(*off..*off + 2).ok_or(RelayCodecError::Malformed)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| RelayCodecError::Malformed)?;
    *off += 2;
    Ok(u16::from_le_bytes(arr))
}

fn read_entity(buf: &[u8], off: &mut usize) -> Result<EntityKey, RelayCodecError> {
    let raw = read_u64(buf, off)?;
    let id = NetworkEntityId::new(raw).ok_or(RelayCodecError::Malformed)?;
    let inc = read_u32(buf, off)?;
    Ok(EntityKey::new(id, inc))
}

fn read_vec3(buf: &[u8], off: &mut usize) -> Result<[f32; 3], RelayCodecError> {
    let x = decode_sim_f32(read_u32(buf, off)?).map_err(|_| RelayCodecError::PayloadInvalid)?;
    let y = decode_sim_f32(read_u32(buf, off)?).map_err(|_| RelayCodecError::PayloadInvalid)?;
    let z = decode_sim_f32(read_u32(buf, off)?).map_err(|_| RelayCodecError::PayloadInvalid)?;
    Ok([x, y, z])
}

/// Encodes a [`RelayWireMessage`] into compact little-endian bytes.
pub fn encode_relay_message(msg: &RelayWireMessage) -> Result<Vec<u8>, RelayCodecError> {
    let mut out = Vec::new();
    match msg {
        RelayWireMessage::RegisterEntity { entity, position_m } => {
            out.push(TAG_REGISTER_ENTITY);
            push_entity(&mut out, *entity);
            push_vec3(&mut out, *position_m)?;
        }
        RelayWireMessage::AuthorityGrant { binding } => {
            out.push(TAG_AUTHORITY_GRANT);
            push_entity(&mut out, binding.entity);
            out.extend_from_slice(&binding.owner.0.to_le_bytes());
            out.extend_from_slice(&binding.authority_epoch.to_le_bytes());
            out.extend_from_slice(&binding.effective_tick.get().to_le_bytes());
        }
        RelayWireMessage::RequestGuestLease { entity, hop_depth } => {
            out.push(TAG_REQUEST_GUEST_LEASE);
            push_entity(&mut out, *entity);
            out.push(*hop_depth);
        }
        RelayWireMessage::ReleaseAuthority { entity } => {
            out.push(TAG_RELEASE_AUTHORITY);
            push_entity(&mut out, *entity);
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
        } => {
            out.push(TAG_TOPOLOGY_SYNC);
            out.extend_from_slice(&topology_epoch.to_le_bytes());
            out.extend_from_slice(&session_owner.0.to_le_bytes());
        }
        RelayWireMessage::TopologyAck { topology_epoch } => {
            out.push(TAG_TOPOLOGY_ACK);
            out.extend_from_slice(&topology_epoch.to_le_bytes());
        }
        RelayWireMessage::StateUpdate {
            entity,
            authority_epoch,
            teleport_epoch,
            position_m,
            payload,
        } => {
            if payload.len() > MAX_RELAY_STATE_PAYLOAD {
                return Err(RelayCodecError::PayloadInvalid);
            }
            out.push(TAG_STATE_UPDATE);
            push_entity(&mut out, *entity);
            out.extend_from_slice(&authority_epoch.to_le_bytes());
            out.extend_from_slice(&teleport_epoch.to_le_bytes());
            push_vec3(&mut out, *position_m)?;
            out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            out.extend_from_slice(payload);
        }
        RelayWireMessage::CollaboratorPull {
            entity,
            pull_xyz,
            ttl_ticks,
        } => {
            if *ttl_ticks == 0 {
                return Err(RelayCodecError::PayloadInvalid);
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
pub fn decode_relay_message(raw: &[u8]) -> Result<RelayWireMessage, RelayCodecError> {
    let tag = *raw.first().ok_or(RelayCodecError::Malformed)?;
    let mut off = 1usize;
    let msg = match tag {
        TAG_REGISTER_ENTITY => {
            let entity = read_entity(raw, &mut off)?;
            let position_m = read_vec3(raw, &mut off)?;
            RelayWireMessage::RegisterEntity { entity, position_m }
        }
        TAG_AUTHORITY_GRANT => {
            let entity = read_entity(raw, &mut off)?;
            let owner = PeerId(read_u32(raw, &mut off)?);
            let authority_epoch = read_u32(raw, &mut off)?;
            let effective_tick = BeforeFrame(read_u64(raw, &mut off)?);
            RelayWireMessage::AuthorityGrant {
                binding: AuthorityBinding {
                    entity,
                    owner,
                    authority_epoch,
                    effective_tick,
                },
            }
        }
        TAG_REQUEST_GUEST_LEASE => {
            let entity = read_entity(raw, &mut off)?;
            let hop_depth = *raw.get(off).ok_or(RelayCodecError::Malformed)?;
            off += 1;
            RelayWireMessage::RequestGuestLease { entity, hop_depth }
        }
        TAG_RELEASE_AUTHORITY => {
            let entity = read_entity(raw, &mut off)?;
            RelayWireMessage::ReleaseAuthority { entity }
        }
        TAG_AUTHORIZE_TELEPORT => {
            let entity = read_entity(raw, &mut off)?;
            RelayWireMessage::AuthorizeTeleport { entity }
        }
        TAG_TELEPORT_AUTHORIZED => {
            let entity = read_entity(raw, &mut off)?;
            let teleport_epoch = read_u32(raw, &mut off)?;
            RelayWireMessage::TeleportAuthorized {
                entity,
                teleport_epoch,
            }
        }
        TAG_TOPOLOGY_SYNC => {
            let topology_epoch = read_u32(raw, &mut off)?;
            let session_owner = PeerId(read_u32(raw, &mut off)?);
            RelayWireMessage::TopologySync {
                topology_epoch,
                session_owner,
            }
        }
        TAG_TOPOLOGY_ACK => {
            let topology_epoch = read_u32(raw, &mut off)?;
            RelayWireMessage::TopologyAck { topology_epoch }
        }
        TAG_STATE_UPDATE => {
            let entity = read_entity(raw, &mut off)?;
            let authority_epoch = read_u32(raw, &mut off)?;
            let teleport_epoch = read_u32(raw, &mut off)?;
            let position_m = read_vec3(raw, &mut off)?;
            let len = usize::from(read_u16(raw, &mut off)?);
            if len > MAX_RELAY_STATE_PAYLOAD {
                return Err(RelayCodecError::PayloadInvalid);
            }
            let payload = raw
                .get(off..off + len)
                .ok_or(RelayCodecError::Malformed)?
                .to_vec();
            off += len;
            RelayWireMessage::StateUpdate {
                entity,
                authority_epoch,
                teleport_epoch,
                position_m,
                payload,
            }
        }
        TAG_COLLABORATOR_PULL => {
            let entity = read_entity(raw, &mut off)?;
            let pull_xyz = read_vec3(raw, &mut off)?;
            let ttl_ticks = read_u16(raw, &mut off)?;
            if ttl_ticks == 0 {
                return Err(RelayCodecError::PayloadInvalid);
            }
            RelayWireMessage::CollaboratorPull {
                entity,
                pull_xyz,
                ttl_ticks,
            }
        }
        _ => return Err(RelayCodecError::Malformed),
    };
    if off != raw.len() {
        return Err(RelayCodecError::Malformed);
    }
    Ok(msg)
}
