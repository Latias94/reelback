//! Compact binary wire framing for Mode C `SharedRelayAuthority` messages (ADR-0004).
//!
//! Bootstrap snapshots, completion markers and despawns use reliable ordered delivery.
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
const TAG_DESPAWN: u8 = 0x09;
const TAG_DESPAWNED: u8 = 0x0a;
const TAG_INITIAL_READY: u8 = 0x0b;
const TAG_TOPOLOGY_READY: u8 = 0x0c;
const TAG_STATE_SNAPSHOT: u8 = 0x0d;
const TAG_POST_TELEPORT_STATE: u8 = 0x0e;
// Leave 0x10 (pre-sequence datagrams) unassigned. Variable-length payloads can
// otherwise make an old packet appear to be a valid new frame.
const TAG_STATE_UPDATE: u8 = 0x12;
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
    /// Opaque application state.
    pub payload: Vec<u8>,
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
        /// Expected grant generation.
        authority_epoch: u64,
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
    /// Reliable bootstrap copy of a verified state sample.
    StateSnapshot(RelayStateSample),
    /// Ordered catch-up after a teleport overtook a bootstrap page.
    PostTeleportState(RelayStateSample),
    /// End of the ordered lease and state stream.
    InitialStateReady {
        /// Header generation.
        topology_epoch: u32,
        /// Number of live entities, including those without a sample.
        entity_count: u32,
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
            | Self::EntityDespawn { .. }
            | Self::EntityDespawned { .. }
            | Self::PostTeleportState(_)
            | Self::StateSnapshot(_)
            | Self::InitialStateReady { .. }
            | Self::TopologyReady { .. }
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

/// Copies borrowed application bytes directly into a single fast-lane frame.
pub fn encode_state_update(
    entity: EntityKey,
    authority_epoch: u32,
    state_seq: u32,
    teleport_epoch: u32,
    position_m: [f32; 3],
    payload: &[u8],
) -> Result<Vec<u8>, RelayCodecError> {
    encode_sample(
        entity,
        authority_epoch,
        state_seq,
        teleport_epoch,
        position_m,
        payload,
        None,
    )
}

pub(crate) fn encode_snapshot(sample: &RelayStateSample) -> Result<Vec<u8>, RelayCodecError> {
    encode_reliable_state(sample, TAG_STATE_SNAPSHOT)
}

pub(crate) fn encode_post_teleport_state(
    sample: &RelayStateSample,
) -> Result<Vec<u8>, RelayCodecError> {
    encode_reliable_state(sample, TAG_POST_TELEPORT_STATE)
}

fn encode_reliable_state(sample: &RelayStateSample, tag: u8) -> Result<Vec<u8>, RelayCodecError> {
    let binding = sample.binding;
    encode_sample(
        binding.entity,
        binding.authority_epoch,
        sample.state_seq,
        sample.teleport_epoch,
        sample.position_m,
        &sample.payload,
        Some((binding, tag)),
    )
}

fn encode_sample(
    entity: EntityKey,
    authority_epoch: u32,
    state_seq: u32,
    teleport_epoch: u32,
    position_m: [f32; 3],
    payload: &[u8],
    source: Option<(AuthorityBinding, u8)>,
) -> Result<Vec<u8>, RelayCodecError> {
    if payload.len() > MAX_RELAY_STATE_PAYLOAD {
        return Err(RelayCodecError::PayloadInvalid);
    }
    let mut out = Vec::with_capacity(if source.is_some() { 51 } else { 39 } + payload.len());
    if let Some((binding, tag)) = source {
        out.push(tag);
        out.extend_from_slice(&binding.owner.0.to_le_bytes());
        out.extend_from_slice(&binding.effective_tick.get().to_le_bytes());
    } else {
        out.push(TAG_STATE_UPDATE);
    }
    push_entity(&mut out, entity);
    out.extend_from_slice(&authority_epoch.to_le_bytes());
    out.extend_from_slice(&state_seq.to_le_bytes());
    out.extend_from_slice(&teleport_epoch.to_le_bytes());
    push_vec3(&mut out, position_m)?;
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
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
            migrating,
        } => {
            out.push(TAG_INITIAL_READY);
            out.extend_from_slice(&topology_epoch.to_le_bytes());
            out.extend_from_slice(&entity_count.to_le_bytes());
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
        RelayWireMessage::PostTeleportState(sample) => {
            return encode_post_teleport_state(sample);
        }
        RelayWireMessage::StateSnapshot(sample) => return encode_snapshot(sample),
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
            let authority_epoch = read_u64(raw, &mut off)?;
            RelayWireMessage::ReleaseAuthority {
                entity,
                authority_epoch,
            }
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
                local_peer_id: PeerId(read_u32(raw, &mut off)?),
            }
        }
        TAG_DESPAWN | TAG_DESPAWNED => {
            let entity = read_entity(raw, &mut off)?;
            let authority_epoch = read_u32(raw, &mut off)?;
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
            topology_epoch: read_u32(raw, &mut off)?,
        },
        TAG_INITIAL_READY => {
            let topology_epoch = read_u32(raw, &mut off)?;
            let entity_count = read_u32(raw, &mut off)?;
            let migrating = match raw.get(off) {
                Some(0) => false,
                Some(1) => true,
                _ => return Err(RelayCodecError::Malformed),
            };
            off += 1;
            RelayWireMessage::InitialStateReady {
                topology_epoch,
                entity_count,
                migrating,
            }
        }
        TAG_TOPOLOGY_ACK => {
            let topology_epoch = read_u32(raw, &mut off)?;
            RelayWireMessage::TopologyAck { topology_epoch }
        }
        TAG_STATE_UPDATE | TAG_STATE_SNAPSHOT | TAG_POST_TELEPORT_STATE => {
            let source = if tag != TAG_STATE_UPDATE {
                Some((
                    PeerId(read_u32(raw, &mut off)?),
                    BeforeFrame(read_u64(raw, &mut off)?),
                ))
            } else {
                None
            };
            let entity = read_entity(raw, &mut off)?;
            let authority_epoch = read_u32(raw, &mut off)?;
            let state_seq = read_u32(raw, &mut off)?;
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
            if let Some((owner, effective_tick)) = source {
                let sample = RelayStateSample {
                    binding: AuthorityBinding {
                        entity,
                        owner,
                        authority_epoch,
                        effective_tick,
                    },
                    state_seq,
                    teleport_epoch,
                    position_m,
                    payload,
                };
                if tag == TAG_POST_TELEPORT_STATE {
                    RelayWireMessage::PostTeleportState(sample)
                } else {
                    RelayWireMessage::StateSnapshot(sample)
                }
            } else {
                RelayWireMessage::StateUpdate {
                    entity,
                    authority_epoch,
                    state_seq,
                    teleport_epoch,
                    position_m,
                    payload,
                }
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
