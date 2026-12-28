//! Single-session Mode C client. The relay remains the authority for all grants.
use crate::{
    RelayCodecError, RelayStateSample, RelayWireMessage as Wire, decode_relay_message,
    encode_relay_message, encode_state_update,
};
use alloc::{collections::BTreeMap, vec::Vec};
use reelback_core::{
    AuthorityBinding, DisconnectReason, EntityKey, Lane, OutboundMessage, PeerId, PollBudget,
    PollOutcome, SendError, SessionId, Timestamp, TransportDriver, TransportEvent,
};

/// Failure to enqueue an application command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayClientError {
    /// No grant or the entity belongs to a different peer.
    MissingAuthority,
    /// The sender must wait for synchronization or barrier completion.
    TopologyBarrierActive,
    /// Exhausted sequence numbers for this grant.
    SequenceExhausted,
    /// Invalid payload or coordinates.
    Codec(RelayCodecError),
    /// Transport rejection.
    Send(SendError),
}

impl core::fmt::Display for RelayClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingAuthority => f.write_str("no local authority for this entity"),
            Self::TopologyBarrierActive => {
                f.write_str("relay topology synchronization in progress")
            }
            Self::SequenceExhausted => f.write_str("relay state sequence exhausted"),
            Self::Codec(err) => write!(f, "relay codec error: {err}"),
            Self::Send(err) => write!(f, "relay send error: {err}"),
        }
    }
}
impl core::error::Error for RelayClientError {}

/// Local write eligibility under the current topology and grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityStatus {
    /// No live grant.
    Unknown,
    /// Another peer owns the lease.
    Remote(PeerId),
    /// This peer can submit state.
    Local(AuthorityBinding),
    /// Grants are being synchronized or the topology barrier is active.
    Migrating,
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
    /// All grants and retained state have been applied.
    InitialStateReady {
        /// Synchronized topology generation.
        topology_epoch: u32,
        /// Number of live grants.
        entity_count: u32,
    },
    /// A topology barrier has lifted.
    TopologyReady {
        /// Completed generation.
        topology_epoch: u32,
    },
    /// A topology ACK failed permanently and will not be retried.
    Fault {
        /// Terminal ACK failure.
        error: RelayClientError,
    },
    /// The entity was permanently removed.
    EntityDespawned {
        /// Retired incarnation.
        entity: EntityKey,
        /// Last known authority generation, including removals inferred during resync.
        authority_epoch: u32,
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
    /// Validated relay state from a live datagram or the reliable bootstrap.
    RemoteStateUpdated {
        /// Target entity.
        entity: EntityKey,
        /// Sequence in this grant.
        state_seq: u32,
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
    frame_time: Timestamp,
    driver: D,
    session_id: Option<SessionId>,
    topology_epoch: u32,
    session_owner: Option<PeerId>,
    leases: BTreeMap<EntityKey, AuthorityBinding>,
    // Keep the last known epoch for despawns inferred from a replacement snapshot.
    pre_sync_entities: BTreeMap<EntityKey, u32>,
    teleport_epochs: BTreeMap<EntityKey, u32>,
    local_peer_id: Option<PeerId>,
    states: BTreeMap<EntityKey, RelayStateSample>,
    sent: BTreeMap<EntityKey, (u32, u32)>,
    bootstrapping: bool,
    pending_topology_ready_epoch: Option<u32>,
    ack_failed: bool,
    event_scratch: Vec<TransportEvent>,
    pending_ack: Option<u32>,
}

impl<D: TransportDriver> RelayClient<D> {
    /// Starts listening for the driver's Connected event.
    pub fn new(driver: D) -> Self {
        Self {
            frame_time: Timestamp::ZERO,
            driver,
            session_id: None,
            topology_epoch: 0,
            session_owner: None,
            leases: BTreeMap::new(),
            pre_sync_entities: BTreeMap::new(),
            teleport_epochs: BTreeMap::new(),
            local_peer_id: None,
            states: BTreeMap::new(),
            sent: BTreeMap::new(),
            bootstrapping: false,
            pending_topology_ready_epoch: None,
            ack_failed: false,
            event_scratch: Vec::new(),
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

    /// Assigned identity from the current reliable topology header.
    pub fn local_peer_id(&self) -> Option<PeerId> {
        self.local_peer_id
    }

    /// Latest relay-verified sample received for this incarnation.
    pub fn latest_state(&self, entity: EntityKey) -> Option<&RelayStateSample> {
        self.lease(entity)?;
        self.states.get(&entity)
    }

    /// Whether state updates are permitted for this peer.
    pub fn has_state_authority(&self, entity: EntityKey) -> bool {
        matches!(self.authority_status(entity), AuthorityStatus::Local(_))
    }

    /// Current grant, gated by bootstrap and failover completion.
    pub fn authority_status(&self, entity: EntityKey) -> AuthorityStatus {
        let Ok(peer) = self.ensure_writable() else {
            return if self.session_id.is_some() {
                AuthorityStatus::Migrating
            } else {
                AuthorityStatus::Unknown
            };
        };
        match self.lease(entity) {
            Some(binding) if peer == binding.owner => AuthorityStatus::Local(binding),
            Some(binding) => AuthorityStatus::Remote(binding.owner),
            None => AuthorityStatus::Unknown,
        }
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

    fn ensure_writable(&self) -> Result<PeerId, RelayClientError> {
        if self.session_id.is_none() {
            return Err(RelayClientError::Send(SendError::NotConnected));
        }
        if self.bootstrapping
            || self.pending_topology_ready_epoch.is_some()
            || self.pending_ack.is_some()
            || self.ack_failed
        {
            return Err(RelayClientError::TopologyBarrierActive);
        }
        self.local_peer_id
            .ok_or(RelayClientError::TopologyBarrierActive)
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
            .try_send(session, out, self.frame_time)
            .map_err(|r| RelayClientError::Send(r.error))
    }

    /// Registers an entity at its initial position in meters.
    pub fn register_entity(
        &mut self,
        entity: EntityKey,
        position_m: [f32; 3],
    ) -> Result<(), RelayClientError> {
        self.ensure_writable()?;
        self.send(Wire::RegisterEntity { entity, position_m })
    }

    fn managed_epoch(&self, entity: EntityKey) -> Result<u32, RelayClientError> {
        let peer = self.ensure_writable()?;
        self.lease(entity)
            .filter(|b| b.owner == peer || Some(peer) == self.session_owner)
            .map(|binding| binding.authority_epoch)
            .ok_or(RelayClientError::MissingAuthority)
    }

    /// Requests permanent removal. Keep the mirror until the relay confirms it.
    pub fn despawn_entity(&mut self, entity: EntityKey) -> Result<(), RelayClientError> {
        let authority_epoch = self.managed_epoch(entity)?;
        self.send(Wire::EntityDespawn {
            entity,
            authority_epoch,
        })
    }

    /// Requests a bounded guest lease.
    pub fn request_guest_lease(
        &mut self,
        entity: EntityKey,
        hop_depth: u8,
    ) -> Result<(), RelayClientError> {
        self.ensure_writable()?;
        self.send(Wire::RequestGuestLease { entity, hop_depth })
    }

    /// Returns the entity to the session owner.
    pub fn release_authority(&mut self, entity: EntityKey) -> Result<(), RelayClientError> {
        let authority_epoch = u64::from(self.managed_epoch(entity)?);
        self.send(Wire::ReleaseAuthority {
            entity,
            authority_epoch,
        })
    }

    /// Requests a new teleport counter.
    pub fn authorize_teleport(&mut self, entity: EntityKey) -> Result<(), RelayClientError> {
        self.ensure_writable()?;
        self.send(Wire::AuthorizeTeleport { entity })
    }

    /// Sends a state sample using the last grant and teleport authorization.
    pub fn send_state_update(
        &mut self,
        entity: EntityKey,
        position_m: [f32; 3],
        payload: impl AsRef<[u8]>,
    ) -> Result<(), RelayClientError> {
        let peer = self.ensure_writable()?;
        let binding = self
            .lease(entity)
            .filter(|b| b.owner == peer)
            .ok_or(RelayClientError::MissingAuthority)?;
        let epoch = binding.authority_epoch;
        let last_sent = self
            .sent
            .get(&entity)
            .filter(|(e, _)| *e == epoch)
            .map_or(0, |(_, seq)| *seq);
        let last_seen = self
            .latest_state(entity)
            .filter(|s| s.binding.authority_epoch == epoch)
            .map_or(0, |s| s.state_seq);
        let seq = last_sent
            .max(last_seen)
            .checked_add(1)
            .ok_or(RelayClientError::SequenceExhausted)?;
        let bytes = encode_state_update(
            entity,
            epoch,
            seq,
            self.teleport_epoch(entity),
            position_m,
            payload.as_ref(),
        )
        .map_err(RelayClientError::Codec)?;
        let session = self
            .session_id
            .ok_or(RelayClientError::Send(SendError::NotConnected))?;
        self.driver
            .try_send(
                session,
                OutboundMessage::fast_input(bytes, None),
                self.frame_time,
            )
            .map_err(|r| RelayClientError::Send(r.error))?;
        self.sent.insert(entity, (epoch, seq));
        Ok(())
    }

    /// Requests a pull on the current owner's simulation.
    pub fn send_collaborator_pull(
        &mut self,
        entity: EntityKey,
        pull_xyz: [f32; 3],
        ttl_ticks: u16,
    ) -> Result<(), RelayClientError> {
        self.ensure_writable()?;
        self.send(Wire::CollaboratorPull {
            entity,
            pull_xyz,
            ttl_ticks,
        })
    }

    fn retry_ack(&mut self, out: &mut Vec<RelayClientEvent>) {
        let Some(topology_epoch) = self.pending_ack.take() else {
            return;
        };
        match self.send(Wire::TopologyAck { topology_epoch }) {
            Ok(()) => {}
            Err(RelayClientError::Send(SendError::WouldBlock)) => {
                self.pending_ack = Some(topology_epoch)
            }
            Err(error) => {
                self.ack_failed = true;
                out.push(RelayClientEvent::Fault { error });
            }
        }
    }

    fn clear_mirror(&mut self) {
        self.leases.clear();
        self.teleport_epochs.clear();
        self.bootstrapping = false;
        self.pending_topology_ready_epoch = None;
        self.ack_failed = false;
        self.pending_ack = None;
    }

    /// Drives the transport and retries the latest unsent barrier ACK under backpressure.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out: &mut Vec<RelayClientEvent>,
    ) -> PollOutcome {
        let mut events = core::mem::take(&mut self.event_scratch);
        self.frame_time = now;
        let mut outcome = self.driver.poll(now, &mut events, budget);
        for event in events.drain(..) {
            match event {
                TransportEvent::Connected { session, .. } if self.session_id.is_none() => {
                    self.session_id = Some(session);
                    out.push(RelayClientEvent::Connected {
                        session_id: session,
                    });
                }
                TransportEvent::Disconnected { session, reason }
                    if self.session_id.is_none() || Some(session) == self.session_id =>
                {
                    self.session_id = None;
                    self.session_owner = None;
                    self.topology_epoch = 0;
                    self.local_peer_id = None;
                    self.sent.clear();
                    self.states.clear();
                    self.pre_sync_entities.clear();
                    self.clear_mirror();
                    out.push(RelayClientEvent::Disconnected {
                        session_id: session,
                        reason,
                    });
                }
                TransportEvent::Message(m) if Some(m.session) == self.session_id => {
                    if let Ok(msg) = decode_relay_message(&m.payload)
                        && msg.required_lane() == m.lane
                        && let Some(event) = self.apply(msg, out)
                    {
                        out.push(event);
                    }
                }
                _ => {}
            }
        }
        self.event_scratch = events;
        self.retry_ack(out);
        self.driver.flush(now);
        outcome.has_pending_work |= self.pending_ack.is_some();
        outcome
    }

    fn apply(&mut self, msg: Wire, out: &mut Vec<RelayClientEvent>) -> Option<RelayClientEvent> {
        Some(match msg {
            Wire::TopologySync {
                topology_epoch,
                session_owner,
                local_peer_id,
            } if self.local_peer_id.is_none() || topology_epoch > self.topology_epoch => {
                // Preserve sequence high-water marks for grants which survive a migration.
                // Until their grants arrive, previous samples are hidden by latest_state.
                // Extend across interrupted snapshots so an unpaged entity is never forgotten.
                self.pre_sync_entities
                    .extend(self.leases.iter().map(|(&key, b)| (key, b.authority_epoch)));
                self.clear_mirror();
                self.pending_topology_ready_epoch = self.local_peer_id.map(|_| topology_epoch);
                self.bootstrapping = true;
                self.local_peer_id = Some(local_peer_id);
                self.topology_epoch = topology_epoch;
                self.session_owner = Some(session_owner);
                self.pending_ack = Some(topology_epoch);
                RelayClientEvent::TopologySynced {
                    topology_epoch,
                    session_owner,
                }
            }
            Wire::InitialStateReady {
                topology_epoch,
                entity_count,
                migrating,
            } if self.bootstrapping
                && topology_epoch == self.topology_epoch
                && self.leases.len() == entity_count as usize =>
            {
                self.bootstrapping = false;
                for (entity, authority_epoch) in core::mem::take(&mut self.pre_sync_entities) {
                    if !self.leases.contains_key(&entity) {
                        out.push(RelayClientEvent::EntityDespawned {
                            entity,
                            authority_epoch,
                        });
                    }
                }
                self.states.retain(|key, _| self.leases.contains_key(key));
                self.sent.retain(|key, _| self.leases.contains_key(key));
                out.push(RelayClientEvent::InitialStateReady {
                    topology_epoch,
                    entity_count,
                });
                if migrating {
                    // A new connection can also join an already active barrier.
                    self.pending_topology_ready_epoch = Some(topology_epoch);
                    return None;
                }
                // The final ACK may have arrived while the snapshot was still paging.
                self.pending_topology_ready_epoch.take()?;
                RelayClientEvent::TopologyReady { topology_epoch }
            }
            Wire::TopologyReady { topology_epoch }
                if self.pending_topology_ready_epoch == Some(topology_epoch) =>
            {
                self.pending_topology_ready_epoch = None;
                RelayClientEvent::TopologyReady { topology_epoch }
            }
            Wire::EntityDespawned {
                entity,
                authority_epoch,
            } if self
                .lease(entity)
                .is_none_or(|b| b.authority_epoch <= authority_epoch) =>
            {
                self.leases.remove(&entity);
                self.pre_sync_entities.remove(&entity);
                self.teleport_epochs.remove(&entity);
                self.states.remove(&entity);
                self.sent.remove(&entity);
                RelayClientEvent::EntityDespawned {
                    entity,
                    authority_epoch,
                }
            }
            Wire::AuthorityGrant { binding }
                if self
                    .lease(binding.entity)
                    .is_none_or(|b| b.authority_epoch <= binding.authority_epoch) =>
            {
                self.leases.insert(binding.entity, binding);
                RelayClientEvent::AuthorityGranted { binding }
            }
            Wire::TeleportAuthorized {
                entity,
                teleport_epoch,
            } => {
                if self.lease(entity).is_none() || teleport_epoch < self.teleport_epoch(entity) {
                    return None;
                }
                self.teleport_epochs.insert(entity, teleport_epoch);
                RelayClientEvent::TeleportAuthorized {
                    entity,
                    teleport_epoch,
                }
            }
            Wire::StateUpdate {
                entity,
                authority_epoch,
                state_seq,
                teleport_epoch,
                position_m,
                payload,
            } => {
                let binding = self.lease(entity)?;
                if binding.authority_epoch != authority_epoch {
                    return None;
                }
                return self.accept_state(RelayStateSample {
                    binding,
                    state_seq,
                    teleport_epoch,
                    position_m,
                    payload,
                });
            }
            Wire::PostTeleportState(sample) if !self.bootstrapping => {
                let key = sample.binding.entity;
                if self.lease(key)? != sample.binding {
                    return None;
                }
                return self.accept_state(sample);
            }
            Wire::StateSnapshot(sample) if self.bootstrapping => {
                let grant = self.lease(sample.binding.entity)?;
                if sample.binding.authority_epoch > grant.authority_epoch
                    || (sample.binding.authority_epoch == grant.authority_epoch
                        && grant != sample.binding)
                {
                    return None;
                }
                return self.accept_state(sample);
            }
            Wire::CollaboratorPull {
                entity,
                pull_xyz,
                ttl_ticks,
            } if self.lease(entity)?.owner == self.local_peer_id? => {
                RelayClientEvent::CollaboratorPullReceived {
                    entity,
                    pull_xyz,
                    ttl_ticks,
                }
            }
            _ => return None,
        })
    }

    fn accept_state(&mut self, sample: RelayStateSample) -> Option<RelayClientEvent> {
        let entity = sample.binding.entity;
        let authority_epoch = sample.binding.authority_epoch;
        if sample.teleport_epoch > self.teleport_epoch(entity)
            || self.latest_state(entity).is_some_and(|last| {
                sample.teleport_epoch < last.teleport_epoch
                    || (authority_epoch, sample.state_seq)
                        <= (last.binding.authority_epoch, last.state_seq)
            })
        {
            return None;
        }
        let event = RelayClientEvent::RemoteStateUpdated {
            entity,
            authority_epoch,
            state_seq: sample.state_seq,
            teleport_epoch: sample.teleport_epoch,
            position_m: sample.position_m,
            payload: sample.payload.clone(),
        };
        self.states.insert(entity, sample);
        Some(event)
    }
}
