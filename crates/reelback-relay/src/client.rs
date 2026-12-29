//! Single-session Mode C client. The relay remains the authority for all grants.
use crate::{
    RelayError, RelayStateSample, RelayWireMessage as Wire, decode_relay_message,
    encode_relay_message, encode_state_update,
};
use alloc::{collections::BTreeMap, vec::Vec};
use reelback_core::{
    AuthorityBinding, DisconnectReason, EntityKey, Lane, OutboundMessage, PeerId, PollBudget,
    PollOutcome, SendError, SessionId, Timestamp, TransportDriver, TransportEvent,
};

/// Progress of a topology acknowledgement during bootstrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckStatus {
    /// Retry the acknowledgement when the driver accepts it.
    Pending,
    /// The driver accepted the acknowledgement.
    Sent,
}

/// Remaining gates after the ordered snapshot completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarrierWait {
    /// Only the local acknowledgement remains.
    LocalAck,
    /// Wait for the relay to lift the barrier.
    Relay,
    /// Both local and relay confirmation remain.
    Both,
}

/// A session is writable only after both the snapshot and topology handshake complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayClientState {
    /// No active transport session.
    Disconnected,
    /// Waiting for a topology header.
    Connected {
        /// Transport connection.
        session: SessionId,
    },
    /// Applying ordered entity snapshots.
    Bootstrapping {
        /// Transport connection.
        session: SessionId,
        /// Assigned local identity.
        peer: PeerId,
        /// Active topology generation.
        topology_epoch: u32,
        /// Elected room owner.
        session_owner: PeerId,
        /// Local acknowledgement progress.
        ack: AckStatus,
        /// Whether this header replaces an earlier topology.
        resync: bool,
    },
    /// Snapshot complete, waiting for topology confirmation.
    AwaitingBarrier {
        /// Transport connection.
        session: SessionId,
        /// Assigned local identity.
        peer: PeerId,
        /// Active topology generation.
        topology_epoch: u32,
        /// Elected room owner.
        session_owner: PeerId,
        /// Outstanding confirmations.
        waiting: BarrierWait,
    },
    /// Application writes are permitted.
    Ready {
        /// Transport connection.
        session: SessionId,
        /// Assigned local identity.
        peer: PeerId,
        /// Active topology generation.
        topology_epoch: u32,
        /// Elected room owner.
        session_owner: PeerId,
    },
    /// Terminal acknowledgement failure until disconnect.
    Faulted {
        /// Transport connection.
        session: SessionId,
        /// Permanent failure returned to writers.
        error: RelayError,
    },
}

impl RelayClientState {
    fn needs_ack(self) -> bool {
        matches!(
            self,
            Self::Bootstrapping {
                ack: AckStatus::Pending,
                ..
            } | Self::AwaitingBarrier {
                waiting: BarrierWait::Both | BarrierWait::LocalAck,
                ..
            }
        )
    }

    fn topology(self) -> Option<(PeerId, u32, PeerId)> {
        match self {
            Self::Bootstrapping {
                peer,
                topology_epoch,
                session_owner,
                ..
            }
            | Self::AwaitingBarrier {
                peer,
                topology_epoch,
                session_owner,
                ..
            }
            | Self::Ready {
                peer,
                topology_epoch,
                session_owner,
                ..
            } => Some((peer, topology_epoch, session_owner)),
            _ => None,
        }
    }
}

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
        error: RelayError,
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
    /// Validated relay state from a live datagram, bootstrap or authority handoff.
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

struct ClientEntity {
    topology_epoch: u32,
    binding: AuthorityBinding,
    teleport_epoch: u32,
    latest: Option<RelayStateSample>,
    last_sent: u32,
}

/// Mode C client over one connection to a room relay.
pub struct RelayClient<D> {
    frame_time: Timestamp,
    driver: D,
    state: RelayClientState,
    entities: BTreeMap<EntityKey, ClientEntity>,
    event_scratch: Vec<TransportEvent>,
}

impl<D: TransportDriver> RelayClient<D> {
    /// Starts listening for the driver's Connected event.
    pub fn new(driver: D) -> Self {
        Self {
            frame_time: Timestamp::ZERO,
            driver,
            state: RelayClientState::Disconnected,
            entities: BTreeMap::new(),
            event_scratch: Vec::new(),
        }
    }

    /// Current connection and write gate.
    pub fn state(&self) -> RelayClientState {
        self.state
    }

    /// Current transport connection.
    pub fn session_id(&self) -> Option<SessionId> {
        match self.state {
            RelayClientState::Disconnected => None,
            RelayClientState::Connected { session }
            | RelayClientState::Bootstrapping { session, .. }
            | RelayClientState::AwaitingBarrier { session, .. }
            | RelayClientState::Ready { session, .. }
            | RelayClientState::Faulted { session, .. } => Some(session),
        }
    }

    /// Last topology generation, or zero before synchronization.
    pub fn topology_epoch(&self) -> u32 {
        self.state.topology().map_or(0, |(_, epoch, _)| epoch)
    }

    /// Current elected peer.
    pub fn session_owner(&self) -> Option<PeerId> {
        self.state.topology().map(|(_, _, owner)| owner)
    }

    /// Assigned identity from the current reliable topology header.
    pub fn local_peer_id(&self) -> Option<PeerId> {
        self.state.topology().map(|(peer, _, _)| peer)
    }

    fn current(&self, entity: EntityKey) -> Option<&ClientEntity> {
        let record = self.entities.get(&entity)?;
        (record.topology_epoch == self.topology_epoch()).then_some(record)
    }

    /// Latest relay-verified sample received for this incarnation.
    pub fn latest_state(&self, entity: EntityKey) -> Option<&RelayStateSample> {
        self.current(entity)?.latest.as_ref()
    }

    /// Whether state updates are permitted for this peer.
    pub fn has_state_authority(&self, entity: EntityKey) -> bool {
        matches!(self.authority_status(entity), AuthorityStatus::Local(_))
    }

    /// Current grant, gated by bootstrap and failover completion.
    pub fn authority_status(&self, entity: EntityKey) -> AuthorityStatus {
        let Ok(peer) = self.ensure_writable() else {
            return if self.session_id().is_some() {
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
        self.current(entity).map(|e| e.binding)
    }

    /// Latest authorized teleport counter, initially zero.
    pub fn teleport_epoch(&self, entity: EntityKey) -> u32 {
        self.current(entity).map_or(0, |e| e.teleport_epoch)
    }

    /// Access to the underlying transport for connection management.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    fn ensure_writable(&self) -> Result<PeerId, RelayError> {
        match self.state {
            RelayClientState::Ready { peer, .. } => Ok(peer),
            RelayClientState::Disconnected => Err(RelayError::Send(SendError::NotConnected)),
            RelayClientState::Faulted { error, .. } => Err(error),
            _ => Err(RelayError::NotReady),
        }
    }

    fn send(&mut self, msg: Wire) -> Result<(), RelayError> {
        let session = self
            .session_id()
            .ok_or(RelayError::Send(SendError::NotConnected))?;
        let bytes = encode_relay_message(&msg)?;
        let out = if msg.required_lane() == Lane::ReliableOrdered {
            OutboundMessage::reliable_ordered(bytes)
        } else {
            OutboundMessage::fast_input(bytes, None)
        };
        self.driver
            .try_send(session, out, self.frame_time)
            .map_err(|r| RelayError::Send(r.error))
    }

    /// Registers an entity at its initial position in meters.
    pub fn register_entity(
        &mut self,
        entity: EntityKey,
        position_m: [f32; 3],
    ) -> Result<(), RelayError> {
        self.ensure_writable()?;
        self.send(Wire::RegisterEntity { entity, position_m })
    }

    fn managed_epoch(&self, entity: EntityKey) -> Result<u32, RelayError> {
        let peer = self.ensure_writable()?;
        self.lease(entity)
            .filter(|b| b.owner == peer || Some(peer) == self.session_owner())
            .map(|binding| binding.authority_epoch)
            .ok_or(RelayError::MissingAuthority)
    }

    /// Requests permanent removal. Keep the mirror until the relay confirms it.
    pub fn despawn_entity(&mut self, entity: EntityKey) -> Result<(), RelayError> {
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
    ) -> Result<(), RelayError> {
        self.ensure_writable()?;
        self.send(Wire::RequestGuestLease { entity, hop_depth })
    }

    /// Returns the entity to the session owner.
    pub fn release_authority(&mut self, entity: EntityKey) -> Result<(), RelayError> {
        let authority_epoch = self.managed_epoch(entity)?;
        self.send(Wire::ReleaseAuthority {
            entity,
            authority_epoch,
        })
    }

    /// Requests a new teleport counter.
    pub fn authorize_teleport(&mut self, entity: EntityKey) -> Result<(), RelayError> {
        self.ensure_writable()?;
        self.send(Wire::AuthorizeTeleport { entity })
    }

    /// Sends a state sample using the last grant and teleport authorization.
    pub fn send_state_update(
        &mut self,
        entity: EntityKey,
        position_m: [f32; 3],
        payload: impl AsRef<[u8]>,
    ) -> Result<(), RelayError> {
        let peer = self.ensure_writable()?;
        let record = self
            .current(entity)
            .filter(|e| e.binding.owner == peer)
            .ok_or(RelayError::MissingAuthority)?;
        let epoch = record.binding.authority_epoch;
        let last_sent = record.last_sent;
        let last_seen = record
            .latest
            .as_ref()
            .filter(|s| s.binding.authority_epoch == epoch)
            .map_or(0, |s| s.state_seq);
        let seq = last_sent
            .max(last_seen)
            .checked_add(1)
            .ok_or(RelayError::SequenceExhausted)?;
        let bytes = encode_state_update(
            entity,
            epoch,
            seq,
            self.teleport_epoch(entity),
            position_m,
            payload.as_ref(),
        )?;
        let session = self
            .session_id()
            .ok_or(RelayError::Send(SendError::NotConnected))?;
        self.driver
            .try_send(
                session,
                OutboundMessage::fast_input(bytes, None),
                self.frame_time,
            )
            .map_err(|r| RelayError::Send(r.error))?;
        if let Some(record) = self.entities.get_mut(&entity) {
            record.last_sent = seq;
        }
        Ok(())
    }

    /// Requests a pull on the current owner's simulation.
    pub fn send_collaborator_pull(
        &mut self,
        entity: EntityKey,
        pull_xyz: [f32; 3],
        ttl_ticks: u16,
    ) -> Result<(), RelayError> {
        self.ensure_writable()?;
        self.send(Wire::CollaboratorPull {
            entity,
            pull_xyz,
            ttl_ticks,
        })
    }

    fn retry_ack(&mut self, out: &mut Vec<RelayClientEvent>) {
        if !self.state.needs_ack() {
            return;
        }
        let topology_epoch = self.topology_epoch();
        match self.send(Wire::TopologyAck { topology_epoch }) {
            Ok(()) => match &mut self.state {
                RelayClientState::Bootstrapping { ack, .. } => *ack = AckStatus::Sent,
                RelayClientState::AwaitingBarrier {
                    session,
                    peer,
                    session_owner,
                    waiting,
                    ..
                } => {
                    if *waiting == BarrierWait::LocalAck {
                        self.state = RelayClientState::Ready {
                            session: *session,
                            peer: *peer,
                            session_owner: *session_owner,
                            topology_epoch,
                        };
                    } else {
                        *waiting = BarrierWait::Relay;
                    }
                }
                _ => {}
            },
            Err(RelayError::Send(SendError::WouldBlock)) => {}
            Err(error) => {
                if let Some(session) = self.session_id() {
                    self.state = RelayClientState::Faulted { session, error };
                    self.entities.clear();
                    out.push(RelayClientEvent::Fault { error });
                }
            }
        }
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
                TransportEvent::Connected { session, .. } if self.session_id().is_none() => {
                    self.state = RelayClientState::Connected { session };
                    out.push(RelayClientEvent::Connected {
                        session_id: session,
                    });
                }
                TransportEvent::Disconnected { session, reason }
                    if self.session_id().is_none() || Some(session) == self.session_id() =>
                {
                    self.state = RelayClientState::Disconnected;
                    self.entities.clear();
                    out.push(RelayClientEvent::Disconnected {
                        session_id: session,
                        reason,
                    });
                }
                TransportEvent::Message(m) if Some(m.session) == self.session_id() => {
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
        outcome.has_pending_work |= self.state.needs_ack();
        outcome
    }

    fn apply(&mut self, msg: Wire, out: &mut Vec<RelayClientEvent>) -> Option<RelayClientEvent> {
        use RelayClientState as State;
        let session = self.session_id()?;
        if matches!(self.state, State::Faulted { .. }) {
            return None;
        }
        Some(match msg {
            Wire::TopologySync {
                topology_epoch,
                session_owner,
                local_peer_id,
            } if self.local_peer_id().is_none() || topology_epoch > self.topology_epoch() => {
                // Generation tags hide the old mirror immediately, even across interrupted scans.
                self.state = State::Bootstrapping {
                    session,
                    peer: local_peer_id,
                    topology_epoch,
                    session_owner,
                    ack: AckStatus::Pending,
                    resync: self.local_peer_id().is_some(),
                };
                RelayClientEvent::TopologySynced {
                    topology_epoch,
                    session_owner,
                }
            }
            Wire::InitialStateReady {
                topology_epoch,
                entity_count,
                migrating,
            } => {
                let State::Bootstrapping {
                    peer,
                    session_owner,
                    ack,
                    resync,
                    ..
                } = self.state
                else {
                    return None;
                };
                if topology_epoch != self.topology_epoch()
                    || self
                        .entities
                        .values()
                        .filter(|e| e.topology_epoch == topology_epoch)
                        .count()
                        != entity_count as usize
                {
                    return None;
                }
                self.entities.retain(|&entity, record| {
                    if record.topology_epoch == topology_epoch {
                        return true;
                    }
                    out.push(RelayClientEvent::EntityDespawned {
                        entity,
                        authority_epoch: record.binding.authority_epoch,
                    });
                    false
                });
                self.state = match (ack, migrating) {
                    (AckStatus::Sent, false) => State::Ready {
                        session,
                        peer,
                        topology_epoch,
                        session_owner,
                    },
                    _ => State::AwaitingBarrier {
                        session,
                        peer,
                        topology_epoch,
                        session_owner,
                        waiting: if !migrating {
                            BarrierWait::LocalAck
                        } else if ack == AckStatus::Pending {
                            BarrierWait::Both
                        } else {
                            BarrierWait::Relay
                        },
                    },
                };
                out.push(RelayClientEvent::InitialStateReady {
                    topology_epoch,
                    entity_count,
                });
                if !resync || migrating {
                    return None;
                }
                RelayClientEvent::TopologyReady { topology_epoch }
            }
            Wire::TopologyReady { topology_epoch } if topology_epoch == self.topology_epoch() => {
                let State::AwaitingBarrier {
                    peer,
                    session_owner,
                    waiting,
                    ..
                } = self.state
                else {
                    return None;
                };
                self.state = match waiting {
                    BarrierWait::Relay => State::Ready {
                        session,
                        peer,
                        topology_epoch,
                        session_owner,
                    },
                    BarrierWait::Both => State::AwaitingBarrier {
                        session,
                        peer,
                        topology_epoch,
                        session_owner,
                        waiting: BarrierWait::LocalAck,
                    },
                    BarrierWait::LocalAck => return None,
                };
                RelayClientEvent::TopologyReady { topology_epoch }
            }
            Wire::EntityDespawned {
                entity,
                authority_epoch,
            } if self
                .lease(entity)
                .is_none_or(|b| b.authority_epoch <= authority_epoch) =>
            {
                self.entities.remove(&entity);
                RelayClientEvent::EntityDespawned {
                    entity,
                    authority_epoch,
                }
            }
            Wire::EntitySnapshot {
                binding,
                teleport_epoch,
                latest_state,
            } if self.state.topology().is_some() => {
                // Publish the grant and its retained pose in the same poll. The
                // topology barrier still gates writes independently of the grant.
                // Across a topology resync, `EntitySnapshot` is authoritative for
                // `latest_state` (including `None` and re-registered incarnations).
                let cross_topology = self.apply_grant(binding, teleport_epoch, out)?;
                if cross_topology {
                    let record = self.entities.get_mut(&binding.entity)?;
                    return match latest_state {
                        None => {
                            record.latest = None;
                            None
                        }
                        Some(sample) if record.latest.as_ref() == Some(&sample) => None,
                        Some(sample) => {
                            let event = RelayClientEvent::RemoteStateUpdated {
                                entity: sample.binding.entity,
                                authority_epoch: sample.binding.authority_epoch,
                                state_seq: sample.state_seq,
                                teleport_epoch: sample.teleport_epoch,
                                position_m: sample.position_m,
                                payload: sample.payload.clone(),
                            };
                            record.latest = Some(sample);
                            Some(event)
                        }
                    };
                }
                return self.accept_state(latest_state?);
            }
            Wire::AuthorityGrant {
                binding,
                teleport_epoch,
            } if matches!(
                self.state,
                State::Ready { .. } | State::AwaitingBarrier { .. }
            ) =>
            {
                self.apply_grant(binding, teleport_epoch, out)?;
                return None;
            }
            Wire::TeleportAuthorized {
                entity,
                teleport_epoch,
            } => {
                if teleport_epoch <= self.current(entity)?.teleport_epoch {
                    return None;
                }
                self.entities.get_mut(&entity)?.teleport_epoch = teleport_epoch;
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
            Wire::CollaboratorPull {
                entity,
                pull_xyz,
                ttl_ticks,
            } if self.lease(entity)?.owner == self.local_peer_id()? => {
                RelayClientEvent::CollaboratorPullReceived {
                    entity,
                    pull_xyz,
                    ttl_ticks,
                }
            }
            _ => return None,
        })
    }

    fn apply_grant(
        &mut self,
        binding: AuthorityBinding,
        teleport_epoch: u32,
        out: &mut Vec<RelayClientEvent>,
    ) -> Option<bool> {
        let entity = binding.entity;
        let topology_epoch = self.topology_epoch();
        let old = self.current(entity);
        if old.is_some_and(|e| {
            binding.authority_epoch < e.binding.authority_epoch
                || (binding.authority_epoch == e.binding.authority_epoch && binding != e.binding)
                || teleport_epoch < e.teleport_epoch
        }) {
            return None;
        }
        if old.is_none_or(|e| e.binding != binding) {
            out.push(RelayClientEvent::AuthorityGranted { binding });
        }
        if teleport_epoch > self.teleport_epoch(entity) {
            out.push(RelayClientEvent::TeleportAuthorized {
                entity,
                teleport_epoch,
            });
        }
        let cross_topology = self
            .entities
            .get(&entity)
            .is_some_and(|existing| existing.topology_epoch != topology_epoch);
        let record = self.entities.entry(entity).or_insert(ClientEntity {
            topology_epoch,
            binding,
            teleport_epoch,
            latest: None,
            last_sent: 0,
        });
        if record.binding != binding {
            record.last_sent = 0;
        }
        record.binding = binding;
        record.teleport_epoch = teleport_epoch;
        record.topology_epoch = topology_epoch;
        Some(cross_topology)
    }

    fn accept_state(&mut self, sample: RelayStateSample) -> Option<RelayClientEvent> {
        let entity = sample.binding.entity;
        let authority_epoch = sample.binding.authority_epoch;
        // Snapshots retain the previous writer's provenance. Compare samples
        // against each other, never against the newly installed grant. Live
        // datagrams must already have matched that grant in apply().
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
        self.entities.get_mut(&entity)?.latest = Some(sample);
        Some(event)
    }
}
