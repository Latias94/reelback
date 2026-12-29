//! Compact binary wire framing for Mode C `SharedRelayAuthority` messages (ADR-0004).
//!
//! Bootstrap snapshots, completion markers and despawns use reliable ordered delivery.
//! Lane discipline:
//! - `Lane::UnreliableFast`: [`RelayWireMessage::StateUpdate`], [`RelayWireMessage::CollaboratorPull`]
//! - `Lane::ReliableOrdered`: [`RelayWireMessage::TopologySync`], [`RelayWireMessage::TopologyAck`],
//!   [`RelayWireMessage::AuthorityGrant`], [`RelayWireMessage::EntitySnapshot`],
//!   [`RelayWireMessage::RegisterEntity`],
//!   [`RelayWireMessage::RequestGuestLease`], [`RelayWireMessage::ReleaseAuthority`],
//!   [`RelayWireMessage::AuthorizeTeleport`], [`RelayWireMessage::TeleportAuthorized`]

use crate::RelayError;
use alloc::vec::Vec;

use reelback_core::{
    AuthorityBinding, BeforeFrame, EntityKey, Lane, NetworkEntityId, Payload, PeerId,
};
use reelback_wire::{ByteReader, DecodeError, decode_sim_f32, encode_sim_f32};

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
            | Self::EntitySnapshot { .. }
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

fn read_payload(r: &mut ByteReader<'_>) -> Result<Payload, RelayError> {
    let len = usize::from(r.read_u16_le()?);
    if len > MAX_RELAY_STATE_PAYLOAD {
        return Err(RelayError::PayloadInvalid);
    }
    Ok(Payload::copy_from_slice(r.read_bytes(len)?))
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
    let mut r = ByteReader::new(raw);
    let tag = r.read_u8()?;
    let msg = match tag {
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
            let entity = read_entity(&mut r)?;
            let hop_depth = r.read_u8()?;
            RelayWireMessage::RequestGuestLease { entity, hop_depth }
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
            let migrating = match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(RelayError::Malformed),
            };
            RelayWireMessage::InitialStateReady {
                topology_epoch,
                entity_count,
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
            payload: read_payload(&mut r)?,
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
                    payload: read_payload(&mut r)?,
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
