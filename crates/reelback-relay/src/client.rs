//! Single-session Mode C client. The relay remains the authority for all grants.
use crate::{
    MAX_RELAY_STATE_PAYLOAD, RelayCodecError, RelayWireMessage as Wire, decode_relay_message,
    encode_relay_message,
};
use alloc::{collections::BTreeMap, vec::Vec};
use reelback_core::{
    AuthorityBinding, DisconnectReason, EntityKey, Lane, OutboundMessage, PeerId, PollBudget,
    PollOutcome, SendError, SessionId, Timestamp, TransportDriver, TransportEvent,
};

/// Failure to enqueue an application command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayClientError {
    /// Awaiting the first grant for this entity.
    MissingAuthority,
    /// Invalid payload or coordinates.
    Codec(RelayCodecError),
    /// Transport rejection.
    Send(SendError),
}

/// Events delivered after updating the local mirror.
#[derive(Debug, Clone, PartialEq)]
pub enum RelayClientEvent {
    /// A transport session is ready.
    Connected {
        /// Active connection.
        session_id: SessionId,
    },
    /// Session and authority mirror were discarded.
    Disconnected {
        /// Retired connection.
        session_id: SessionId,
        /// Driver close cause.
        reason: DisconnectReason,
    },
    /// The relay announced its current owner.
    TopologySynced {
        /// Topology generation.
        topology_epoch: u32,
        /// Elected peer.
        session_owner: PeerId,
    },
    /// Current entity authority.
    AuthorityGranted {
        /// Relay-issued binding.
        binding: AuthorityBinding,
    },
    /// A discontinuity is authorized.
    TeleportAuthorized {
        /// Target entity.
        entity: EntityKey,
        /// New teleport counter.
        teleport_epoch: u32,
    },
    /// Validated relay state on the fast lane.
    RemoteStateUpdated {
        /// Target entity.
        entity: EntityKey,
        /// Authority generation.
        authority_epoch: u32,
        /// Teleport counter.
        teleport_epoch: u32,
        /// World position in meters.
        position_m: [f32; 3],
        /// Application data.
        payload: Vec<u8>,
    },
    /// A collaborator requests a pull from the owner.
    CollaboratorPullReceived {
        /// Target entity.
        entity: EntityKey,
        /// Relay-clamped pull vector.
        pull_xyz: [f32; 3],
        /// Remaining lifetime.
        ttl_ticks: u16,
    },
}

/// Mode C client over one connection to a room relay.
pub struct RelayClient<D> {
    driver: D,
    session_id: Option<SessionId>,
    topology_epoch: u32,
    session_owner: Option<PeerId>,
    leases: BTreeMap<EntityKey, AuthorityBinding>,
    teleport_epochs: BTreeMap<EntityKey, u32>,
    consumed_teleport_epochs: BTreeMap<EntityKey, u32>,
    pending_ack: Option<u32>,
}

impl<D: TransportDriver> RelayClient<D> {
    /// Starts listening for the driver's Connected event.
    pub fn new(driver: D) -> Self {
        Self {
            driver,
            session_id: None,
            topology_epoch: 0,
            session_owner: None,
            leases: BTreeMap::new(),
            teleport_epochs: BTreeMap::new(),
            consumed_teleport_epochs: BTreeMap::new(),
            pending_ack: None,
        }
    }

    /// Current transport connection.
    pub fn session_id(&self) -> Option<SessionId> {
        self.session_id
    }

    /// Last topology generation, or zero before synchronization.
    pub fn topology_epoch(&self) -> u32 {
        self.topology_epoch
    }

    /// Current elected peer.
    pub fn session_owner(&self) -> Option<PeerId> {
        self.session_owner
    }

    /// Latest grant for an entity.
    pub fn lease(&self, entity: EntityKey) -> Option<AuthorityBinding> {
        self.leases.get(&entity).copied()
    }

    /// Latest authorized teleport counter, initially zero.
    pub fn teleport_epoch(&self, entity: EntityKey) -> u32 {
        self.teleport_epochs
            .get(&entity)
            .copied()
            .unwrap_or_default()
    }

    /// Access to the underlying transport for connection management.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    fn send(&mut self, msg: Wire) -> Result<(), RelayClientError> {
        let session = self
            .session_id
            .ok_or(RelayClientError::Send(SendError::NotConnected))?;
        let bytes = encode_relay_message(&msg).map_err(RelayClientError::Codec)?;
        let out = if msg.required_lane() == Lane::ReliableOrdered {
            OutboundMessage::reliable_ordered(bytes)
        } else {
            OutboundMessage::fast_input(bytes, None)
        };
        self.driver
            .try_send(session, out)
            .map_err(|r| RelayClientError::Send(r.error))
    }

    /// Registers an entity at its initial position in meters.
    pub fn register_entity(
        &mut self,
        entity: EntityKey,
        position_m: [f32; 3],
    ) -> Result<(), RelayClientError> {
        self.send(Wire::RegisterEntity { entity, position_m })
    }

    /// Requests a bounded guest lease.
    pub fn request_guest_lease(
        &mut self,
        entity: EntityKey,
        hop_depth: u8,
    ) -> Result<(), RelayClientError> {
        self.send(Wire::RequestGuestLease { entity, hop_depth })
    }

    /// Returns the entity to the session owner.
    pub fn release_authority(&mut self, entity: EntityKey) -> Result<(), RelayClientError> {
        self.send(Wire::ReleaseAuthority { entity })
    }

    /// Requests a new teleport counter.
    pub fn authorize_teleport(&mut self, entity: EntityKey) -> Result<(), RelayClientError> {
        self.send(Wire::AuthorizeTeleport { entity })
    }

    /// Sends a state sample using the last grant and teleport authorization.
    pub fn send_state_update(
        &mut self,
        entity: EntityKey,
        position_m: [f32; 3],
        payload: impl AsRef<[u8]>,
    ) -> Result<(), RelayClientError> {
        let binding = self
            .lease(entity)
            .ok_or(RelayClientError::MissingAuthority)?;
        let payload = payload.as_ref();
        if payload.len() > MAX_RELAY_STATE_PAYLOAD {
            return Err(RelayClientError::Codec(RelayCodecError::PayloadInvalid));
        }
        self.send(Wire::StateUpdate {
            entity,
            position_m,
            authority_epoch: binding.authority_epoch,
            teleport_epoch: self.teleport_epoch(entity),
            payload: payload.to_vec(),
        })
    }

    /// Requests a pull on the current owner's simulation.
    pub fn send_collaborator_pull(
        &mut self,
        entity: EntityKey,
        pull_xyz: [f32; 3],
        ttl_ticks: u16,
    ) -> Result<(), RelayClientError> {
        self.send(Wire::CollaboratorPull {
            entity,
            pull_xyz,
            ttl_ticks,
        })
    }

    fn retry_ack(&mut self) {
        if let Some(topology_epoch) = self.pending_ack
            && self.send(Wire::TopologyAck { topology_epoch }).is_ok()
        {
            self.pending_ack = None;
        }
    }

    /// Drives the transport and retries the latest unsent barrier ACK under backpressure.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out: &mut Vec<RelayClientEvent>,
    ) -> PollOutcome {
        let mut events = Vec::new();
        let mut outcome = self.driver.poll(now, &mut events, budget);
        self.retry_ack();
        for event in events {
            match event {
                TransportEvent::Connected { session, .. } if self.session_id.is_none() => {
                    self.session_id = Some(session);
                    out.push(RelayClientEvent::Connected {
                        session_id: session,
                    });
                }
                TransportEvent::Disconnected { session, reason }
                    if Some(session) == self.session_id =>
                {
                    self.session_id = None;
                    self.session_owner = None;
                    self.topology_epoch = 0;
                    self.leases.clear();
                    self.teleport_epochs.clear();
                    self.consumed_teleport_epochs.clear();
                    self.pending_ack = None;
                    out.push(RelayClientEvent::Disconnected {
                        session_id: session,
                        reason,
                    });
                }
                TransportEvent::Message(m) if Some(m.session) == self.session_id => {
                    if let Ok(msg) = decode_relay_message(&m.payload)
                        && msg.required_lane() == m.lane
                        && let Some(event) = self.apply(msg)
                    {
                        out.push(event);
                    }
                }
                _ => {}
            }
        }
        self.driver.flush(now);
        outcome.has_pending_work |= self.pending_ack.is_some();
        outcome
    }

    fn apply(&mut self, msg: Wire) -> Option<RelayClientEvent> {
        Some(match msg {
            Wire::TopologySync {
                topology_epoch,
                session_owner,
            } if topology_epoch >= self.topology_epoch => {
                self.topology_epoch = topology_epoch;
                self.session_owner = Some(session_owner);
                self.pending_ack = Some(topology_epoch);
                self.retry_ack();
                RelayClientEvent::TopologySynced {
                    topology_epoch,
                    session_owner,
                }
            }
            Wire::AuthorityGrant { binding } => {
                self.leases.insert(binding.entity, binding);
                RelayClientEvent::AuthorityGranted { binding }
            }
            Wire::TeleportAuthorized {
                entity,
                teleport_epoch,
            } => {
                self.teleport_epochs.insert(entity, teleport_epoch);
                RelayClientEvent::TeleportAuthorized {
                    entity,
                    teleport_epoch,
                }
            }
            Wire::StateUpdate {
                entity,
                authority_epoch,
                teleport_epoch,
                position_m,
                payload,
            } if self.lease(entity)?.authority_epoch == authority_epoch
                && teleport_epoch
                    >= self
                        .consumed_teleport_epochs
                        .get(&entity)
                        .copied()
                        .unwrap_or(0)
                && teleport_epoch <= self.teleport_epoch(entity) =>
            {
                let cur_consumed = self
                    .consumed_teleport_epochs
                    .get(&entity)
                    .copied()
                    .unwrap_or(0);
                if teleport_epoch > cur_consumed {
                    self.consumed_teleport_epochs.insert(entity, teleport_epoch);
                }
                RelayClientEvent::RemoteStateUpdated {
                    entity,
                    authority_epoch,
                    teleport_epoch,
                    position_m,
                    payload,
                }
            }
            Wire::CollaboratorPull {
                entity,
                pull_xyz,
                ttl_ticks,
            } => RelayClientEvent::CollaboratorPullReceived {
                entity,
                pull_xyz,
                ttl_ticks,
            },
            _ => return None,
        })
    }
}
