//! Single-session Mode C client. The relay remains the authority for all grants.
use crate::{
    AuthorityPolicy, CommandOutcome, CommandTarget, LeaseDecisionOutcome, PropertyKey,
    PropertyRecord, PropertyScope, RelayAppTarget, RelayError, RelayEventDelivery,
    RelayEventTarget, RelayStateSample, RelayWireMessage as Wire, encode_relay_message,
    encode_state_update, protocol::decode_frame,
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use reelback_core::{
    AuthorityBinding, BulkChunkSender, BulkReassembler, BulkReassemblerConfig, BulkSenderConfig,
    ClientTransport, ClientTransportEvent, DisconnectReason, EntityKey, Lane, OutboundMessage,
    Payload, PeerId, PollBudget, PollOutcome, SendError, Timestamp, TransportTelemetry,
};

/// Progress of the current topology handshake, separate from the host write gate.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelaySyncDiagnostics {
    /// The transport accepted the acknowledgment for this header.
    pub topology_ack_sent: bool,
    /// Local backpressure is delaying the acknowledgment.
    pub awaiting_local_ack: bool,
    /// Waiting for the relay to lift its migration barrier.
    pub awaiting_relay_ready: bool,
    /// Replacing a previously synchronized topology.
    pub resyncing: bool,
}

/// A session is writable only after both the snapshot and topology handshake complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayClientState {
    /// No active transport session.
    Disconnected,
    /// Waiting for a topology header.
    Connected,
    /// Applying ordered entity snapshots.
    Bootstrapping {
        /// Assigned local identity.
        peer: PeerId,
        /// Active topology generation.
        topology_epoch: u32,
        /// Elected room owner.
        session_owner: PeerId,
    },
    /// Snapshot complete, waiting for topology confirmation.
    AwaitingBarrier {
        /// Assigned local identity.
        peer: PeerId,
        /// Active topology generation.
        topology_epoch: u32,
        /// Elected room owner.
        session_owner: PeerId,
    },
    /// Application writes are permitted.
    Ready {
        /// Assigned local identity.
        peer: PeerId,
        /// Active topology generation.
        topology_epoch: u32,
        /// Elected room owner.
        session_owner: PeerId,
    },
    /// Terminal acknowledgement failure until disconnect.
    Faulted {
        /// Permanent failure returned to writers.
        error: RelayError,
    },
}

impl RelayClientState {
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
    /// A routed request for the local application.
    CommandReceived {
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
    /// Final response for a local request.
    CommandResponseReceived {
        /// Nonzero correlation ID.
        request_id: u32,
        /// Authorized responder or the relay for failures.
        responder: PeerId,
        /// Decision for this request.
        outcome: CommandOutcome,
    },
    /// Transient event from a live peer.
    EventReceived {
        /// Authenticated sender.
        from_peer: PeerId,
        /// Application event type.
        event_id: u16,
        /// Delivery semantics.
        delivery: RelayEventDelivery,
        /// Opaque bytes.
        payload: Payload,
    },
    /// Opaque message received on its original lane.
    AppMessageReceived {
        /// Authenticated sender.
        from_peer: PeerId,
        /// Transport lane.
        lane: Lane,
        /// Opaque bytes.
        payload: Payload,
    },
    /// A topology change interrupted an outgoing transfer.
    BulkTransferAborted {
        /// Local transfer whose remaining chunks were discarded.
        transfer_id: u32,
    },
    /// Reassembled transfer from this sender.
    BulkTransferCompleted {
        /// Authenticated sender.
        from_peer: PeerId,
        /// Sender-local transfer ID.
        transfer_id: u32,
        /// Opaque bytes.
        payload: Payload,
    },
    /// A persistent property was removed.
    PropertyRemoved {
        /// Property lifetime.
        scope: PropertyScope,
        /// Application property identifier.
        key: PropertyKey,
        /// Relay-assigned change sequence.
        revision: u64,
    },
    /// Interim or terminal lease result.
    LeaseDecided {
        /// Nonzero correlation ID.
        request_id: u32,
        /// Target incarnation.
        entity: EntityKey,
        /// Decision for this request.
        outcome: LeaseDecisionOutcome,
    },
    /// Consent needed for a lease transfer.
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

    /// The current value of a persistent property.
    PropertyUpdated(PropertyRecord),
    /// A transport session is ready.
    Connected,
    /// Session and authority mirror were discarded.
    Disconnected {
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
        /// Number of live properties.
        property_count: u32,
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
        /// Application data (zero-copy refcounted `Payload`).
        payload: reelback_core::Payload,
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
    sync: RelaySyncDiagnostics,
    last_request: u32,
    last_transfer: u32,
    properties: BTreeMap<(PropertyScope, PropertyKey), PropertyRecord>,
    senders: VecDeque<(RelayAppTarget, BulkChunkSender)>,
    receivers: BTreeMap<PeerId, (Timestamp, BulkReassembler)>,
    entities: BTreeMap<EntityKey, ClientEntity>,
    event_scratch: Vec<ClientTransportEvent>,
}

impl<D: ClientTransport> RelayClient<D> {
    /// Starts listening for the driver's Connected event.
    pub fn new(driver: D) -> Self {
        Self {
            frame_time: Timestamp::ZERO,
            driver,
            state: RelayClientState::Disconnected,
            sync: RelaySyncDiagnostics::default(),
            last_request: 0,
            last_transfer: 0,
            properties: BTreeMap::new(),
            senders: VecDeque::new(),
            receivers: BTreeMap::new(),
            entities: BTreeMap::new(),
            event_scratch: Vec::new(),
        }
    }

    /// Current connection and write gate.
    pub fn state(&self) -> RelayClientState {
        self.state
    }

    /// Whether a transport session is currently active (connected, bootstrapping, ready, or faulted).
    pub const fn is_connected(&self) -> bool {
        !matches!(self.state, RelayClientState::Disconnected)
    }

    /// Samples transport telemetry for the active connection.
    #[must_use]
    pub fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        self.driver.telemetry(now)
    }

    /// Forwards page/window visibility transitions at monotonic host time `now` to the underlying
    /// [`ClientTransport`].
    pub fn notify_visibility(&mut self, visible: bool, now: Timestamp) {
        self.driver.notify_visibility(visible, now);
    }

    /// Consumes any pending transport-level hard-resync request.
    pub fn take_resync_needed(&mut self) -> bool {
        self.driver.take_resync_needed()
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
            return if self.is_connected() {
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

    /// Read-only access to the underlying transport.
    #[inline]
    #[must_use]
    pub const fn driver(&self) -> &D {
        &self.driver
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
        if !self.is_connected() {
            return Err(RelayError::Send(SendError::NotConnected));
        }
        self.send_on(msg.required_lane(), msg)
    }
    fn send_on(&mut self, lane: Lane, msg: Wire) -> Result<(), RelayError> {
        let out = OutboundMessage {
            lane,
            payload: encode_relay_message(&msg)?.into(),
            deadline: None,
        };
        self.driver
            .try_send(out, self.frame_time)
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

    /// Detailed handshake progress for diagnostics.
    pub const fn sync_diagnostics(&self) -> RelaySyncDiagnostics {
        self.sync
    }

    /// Registers an entity with its initial ownership policy.
    pub fn register_entity_with_policy(
        &mut self,
        entity: EntityKey,
        position_m: [f32; 3],
        policy: AuthorityPolicy,
    ) -> Result<(), RelayError> {
        self.ensure_writable()?;
        self.send(Wire::RegisterEntityWithPolicy {
            entity,
            position_m,
            policy,
        })
    }
    /// Sets or clears a trusted contact-island parent as session owner.
    pub fn set_entity_parent(
        &mut self,
        entity: EntityKey,
        parent: Option<EntityKey>,
    ) -> Result<(), RelayError> {
        self.require_owner()?;
        self.send(Wire::SetEntityParent { entity, parent })
    }
    /// Changes the transfer policy as session owner.
    pub fn set_entity_authority_policy(
        &mut self,
        entity: EntityKey,
        policy: AuthorityPolicy,
    ) -> Result<(), RelayError> {
        self.require_owner()?;
        self.send(Wire::SetEntityAuthorityPolicy { entity, policy })
    }
    fn require_owner(&self) -> Result<(), RelayError> {
        if Some(self.ensure_writable()?) != self.session_owner() {
            return Err(RelayError::UnauthorizedPeer);
        }
        Ok(())
    }
    fn next_request(&mut self) -> Result<u32, RelayError> {
        self.ensure_writable()?;
        self.last_request = self
            .last_request
            .checked_add(1)
            .ok_or(RelayError::SequenceExhausted)?;
        Ok(self.last_request)
    }
    /// Requests a lease and returns the correlation ID for subsequent decisions.
    pub fn request_lease(&mut self, entity: EntityKey, hop_depth: u8) -> Result<u32, RelayError> {
        let request_id = self.next_request()?;
        self.send(Wire::RequestGuestLease {
            request_id,
            entity,
            hop_depth,
        })?;
        Ok(request_id)
    }
    /// Responds to the relay-issued consent ID from an approval event.
    pub fn respond_lease_approval(
        &mut self,
        request_id: u32,
        approve: bool,
    ) -> Result<(), RelayError> {
        self.ensure_writable()?;
        self.send(Wire::LeaseApprovalResponse {
            request_id,
            approve,
        })
    }
    /// Routes a request once and returns its nonzero correlation ID.
    pub fn send_command(
        &mut self,
        target: CommandTarget,
        command_id: u16,
        payload: impl Into<Payload>,
    ) -> Result<u32, RelayError> {
        let request_id = self.next_request()?;
        self.send(Wire::RelayCommand {
            request_id,
            target,
            command_id,
            payload: payload.into(),
        })?;
        Ok(request_id)
    }
    /// Replies to a command using the original sender and ID.
    pub fn respond_command(
        &mut self,
        requester: PeerId,
        request_id: u32,
        status_code: u16,
        payload: impl Into<Payload>,
    ) -> Result<(), RelayError> {
        let responder = self.ensure_writable()?;
        self.send(Wire::RelayCommandResponse {
            request_id,
            requester,
            responder,
            outcome: CommandOutcome::Replied {
                status_code,
                payload: payload.into(),
            },
        })
    }
    /// Sends a transient gameplay event to current recipients.
    pub fn send_event(
        &mut self,
        target: RelayEventTarget,
        delivery: RelayEventDelivery,
        event_id: u16,
        payload: impl Into<Payload>,
    ) -> Result<(), RelayError> {
        self.ensure_writable()?;
        self.send(Wire::RelayEvent {
            target,
            delivery,
            event_id,
            payload: payload.into(),
        })
    }
    /// Sends an application message on any semantic lane.
    pub fn send_app_message(
        &mut self,
        lane: Lane,
        target: RelayAppTarget,
        payload: impl Into<Payload>,
    ) -> Result<(), RelayError> {
        self.ensure_writable()?;
        self.send_on(
            lane,
            Wire::AppMessage {
                target,
                payload: payload.into(),
            },
        )
    }
    /// Sets a persistent room value as session owner.
    pub fn set_room_property(
        &mut self,
        key: PropertyKey,
        value: impl Into<Payload>,
    ) -> Result<(), RelayError> {
        self.require_owner()?;
        self.send(Wire::SetProperty {
            scope: PropertyScope::Room,
            key,
            authority_epoch: 0,
            value: value.into(),
        })
    }
    /// Deletes a room value as session owner.
    pub fn remove_room_property(&mut self, key: PropertyKey) -> Result<(), RelayError> {
        self.require_owner()?;
        self.send(Wire::RemoveProperty {
            scope: PropertyScope::Room,
            key,
            authority_epoch: 0,
        })
    }
    /// Sets an entity value against the current grant.
    pub fn set_entity_property(
        &mut self,
        entity: EntityKey,
        key: PropertyKey,
        value: impl Into<Payload>,
    ) -> Result<(), RelayError> {
        let authority_epoch = self.managed_epoch(entity)?;
        self.send(Wire::SetProperty {
            scope: PropertyScope::Entity(entity),
            key,
            authority_epoch,
            value: value.into(),
        })
    }
    /// Removes an entity value against the current grant.
    pub fn remove_entity_property(
        &mut self,
        entity: EntityKey,
        key: PropertyKey,
    ) -> Result<(), RelayError> {
        let authority_epoch = self.managed_epoch(entity)?;
        self.send(Wire::RemoveProperty {
            scope: PropertyScope::Entity(entity),
            key,
            authority_epoch,
        })
    }
    /// Current value in the active topology.
    pub fn property(&self, scope: PropertyScope, key: PropertyKey) -> Option<&PropertyRecord> {
        self.properties.get(&(scope, key))
    }
    fn scoped(&self, scope: PropertyScope) -> impl Iterator<Item = &PropertyRecord> {
        self.properties
            .range((scope, PropertyKey(0))..=(scope, PropertyKey(u16::MAX)))
            .map(|(_, r)| r)
    }
    /// Room values ordered by application key.
    pub fn room_properties(&self) -> impl Iterator<Item = &PropertyRecord> {
        self.scoped(PropertyScope::Room)
    }
    /// Entity values ordered by application key.
    pub fn entity_properties(&self, entity: EntityKey) -> impl Iterator<Item = &PropertyRecord> {
        self.scoped(PropertyScope::Entity(entity))
    }

    // Reserve space for both the addressed and authenticated envelopes.
    fn chunk_limits(&self) -> BulkSenderConfig {
        let mut limits = self.driver.payload_limits().unwrap_or_default();
        limits.max_reliable_message = limits.max_reliable_message.min(256 * 1024);
        BulkSenderConfig::from_payload_limits(limits, 6)
    }
    /// Queues one of up to four simultaneous transfers of up to 4 MiB each.
    pub fn begin_bulk_send(
        &mut self,
        target: RelayAppTarget,
        payload: impl Into<Payload>,
    ) -> Result<u32, RelayError> {
        self.ensure_writable()?;
        if self.senders.len() >= 4 {
            return Err(RelayError::CapacityExceeded);
        }
        let id = self
            .last_transfer
            .checked_add(1)
            .ok_or(RelayError::SequenceExhausted)?;
        let sender =
            BulkChunkSender::new(id, payload, self.chunk_limits()).map_err(RelayError::Bulk)?;
        self.senders.push_back((target, sender));
        self.last_transfer = id;
        Ok(id)
    }
    /// Cancels any unsent chunks of a queued transfer. Returns whether it was pending.
    pub fn cancel_bulk_send(&mut self, transfer_id: u32) -> bool {
        let Some(index) = self
            .senders
            .iter()
            .position(|(_, sender)| sender.transfer_id() == transfer_id)
        else {
            return false;
        };
        self.senders.remove(index).is_some()
    }
    /// Sends up to the requested number of chunks, retaining the cursor on backpressure.
    pub fn drive_bulk(&mut self, max_frames: usize) -> Result<usize, RelayError> {
        self.ensure_writable()?;
        let mut sent = 0;
        let limits = self.chunk_limits();
        while sent < max_frames {
            let Some((target, sender)) = self.senders.front_mut() else {
                break;
            };
            if let Err(error) = sender.reconfigure_limits(limits) {
                self.senders.pop_front();
                return Err(RelayError::Bulk(error));
            }
            let frame = Wire::BulkChunk {
                target: *target,
                payload: sender
                    .peek_next_frame_payload(None)
                    .ok_or(RelayError::Malformed)?,
            };
            match self.send(frame) {
                Ok(()) => {}
                Err(RelayError::Send(SendError::WouldBlock)) => break,
                Err(error) => {
                    self.senders.pop_front();
                    return Err(error);
                }
            }
            if let Some((target, mut sender)) = self.senders.pop_front() {
                sender.advance();
                if !sender.is_finished() {
                    self.senders.push_back((target, sender));
                }
            }
            sent += 1;
        }
        Ok(sent)
    }
    fn ingest_bulk(&mut self, from_peer: PeerId, frame: &Payload) -> Option<RelayClientEvent> {
        let now = self.frame_time;
        let complete = if let Some((last, receiver)) = self.receivers.get_mut(&from_peer) {
            let result = receiver.ingest(frame, now).ok()?;
            *last = now;
            result
        } else {
            // Validate before reserving a namespace or evicting any idle sender.
            let mut receiver = BulkReassembler::new(BulkReassemblerConfig::default()).ok()?;
            let result = receiver.ingest(frame, now).ok()?;
            if self.receivers.len() >= 16 {
                for (_, receiver) in self.receivers.values_mut() {
                    receiver.evict_stalled(now);
                }
                let oldest = self
                    .receivers
                    .iter()
                    .filter(|(_, (_, r))| r.active_transfers() == 0)
                    .min_by_key(|(_, (last, _))| *last)
                    .map(|(&id, _)| id)?;
                self.receivers.remove(&oldest);
            }
            self.receivers.insert(from_peer, (now, receiver));
            result
        }?;
        Some(RelayClientEvent::BulkTransferCompleted {
            from_peer,
            transfer_id: complete.transfer_id,
            payload: complete.payload,
        })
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
        self.driver
            .try_send(OutboundMessage::fast_input(bytes, None), self.frame_time)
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

    fn clear_session(&mut self) {
        self.entities.clear();
        self.properties.clear();
        self.senders.clear();
        self.receivers.clear();
        self.sync = RelaySyncDiagnostics::default();
    }
    fn finish_barrier(&mut self) {
        if let RelayClientState::AwaitingBarrier {
            peer,
            session_owner,
            topology_epoch,
        } = self.state
            && !self.sync.awaiting_local_ack
            && !self.sync.awaiting_relay_ready
        {
            self.sync.resyncing = false;
            self.state = RelayClientState::Ready {
                peer,
                session_owner,
                topology_epoch,
            };
        }
    }
    fn retry_ack(&mut self, out: &mut Vec<RelayClientEvent>) {
        if !self.sync.awaiting_local_ack {
            return;
        }
        match self.send(Wire::TopologyAck {
            topology_epoch: self.topology_epoch(),
        }) {
            Ok(()) => {
                self.sync.topology_ack_sent = true;
                self.sync.awaiting_local_ack = false;
                self.finish_barrier();
            }
            Err(RelayError::Send(SendError::WouldBlock)) => {}
            Err(error) => {
                self.state = RelayClientState::Faulted { error };
                self.clear_session();
                out.push(RelayClientEvent::Fault { error });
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
        events.clear();
        self.frame_time = now;
        let mut outcome = self.driver.poll_client(now, &mut events, budget);
        for event in events.drain(..) {
            match event {
                ClientTransportEvent::Connected { .. } if !self.is_connected() => {
                    self.state = RelayClientState::Connected;
                    out.push(RelayClientEvent::Connected);
                }
                ClientTransportEvent::Disconnected { reason } => {
                    self.state = RelayClientState::Disconnected;
                    self.clear_session();
                    out.push(RelayClientEvent::Disconnected { reason });
                }
                ClientTransportEvent::Message { lane, payload, .. } if self.is_connected() => {
                    if let Ok(msg) = decode_frame(&payload)
                        && msg.accepts_lane(lane)
                        && let Some(event) = self.apply(msg, lane, out)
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
        self.receivers.retain(|_, (last, receiver)| {
            receiver.evict_stalled(now);
            receiver.active_transfers() > 0
                || last.saturating_add_micros(BulkReassemblerConfig::default().stall_timeout_us)
                    > now
        });
        outcome.has_pending_work |= self.sync.awaiting_local_ack || !self.senders.is_empty();
        outcome
    }

    fn apply(
        &mut self,
        msg: Wire,
        lane: Lane,
        out: &mut Vec<RelayClientEvent>,
    ) -> Option<RelayClientEvent> {
        use RelayClientState as State;
        if !self.is_connected() || matches!(self.state, State::Faulted { .. }) {
            return None;
        }
        Some(match msg {
            Wire::TopologySync {
                topology_epoch,
                session_owner,
                local_peer_id,
            } if self.local_peer_id().is_none() || topology_epoch > self.topology_epoch() => {
                // Generation tags hide the old mirror immediately, even across interrupted scans.
                self.properties.clear();
                self.sync = RelaySyncDiagnostics {
                    awaiting_local_ack: true,
                    resyncing: self.local_peer_id().is_some(),
                    ..Default::default()
                };
                if self.sync.resyncing {
                    for (_, sender) in self.senders.drain(..) {
                        out.push(RelayClientEvent::BulkTransferAborted {
                            transfer_id: sender.transfer_id(),
                        });
                    }
                }
                self.state = State::Bootstrapping {
                    peer: local_peer_id,
                    topology_epoch,
                    session_owner,
                };
                RelayClientEvent::TopologySynced {
                    topology_epoch,
                    session_owner,
                }
            }
            Wire::InitialStateReady {
                topology_epoch,
                entity_count,
                property_count,
                migrating,
            } => {
                let State::Bootstrapping {
                    peer,
                    session_owner,
                    ..
                } = self.state
                else {
                    return None;
                };
                if self.properties.len() != property_count as usize
                    || topology_epoch != self.topology_epoch()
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
                let resync = self.sync.resyncing;
                self.sync.awaiting_relay_ready = migrating;
                self.state = State::AwaitingBarrier {
                    peer,
                    topology_epoch,
                    session_owner,
                };
                self.finish_barrier();
                out.push(RelayClientEvent::InitialStateReady {
                    topology_epoch,
                    entity_count,
                    property_count,
                });
                if !resync || migrating {
                    return None;
                }
                RelayClientEvent::TopologyReady { topology_epoch }
            }
            Wire::TopologyReady { topology_epoch } if topology_epoch == self.topology_epoch() => {
                if !self.sync.awaiting_relay_ready {
                    return None;
                }
                self.sync.awaiting_relay_ready = false;
                self.finish_barrier();
                RelayClientEvent::TopologyReady { topology_epoch }
            }
            Wire::RelayCommandDelivered {
                request_id,
                from_peer,
                target,
                command_id,
                payload,
            } => RelayClientEvent::CommandReceived {
                request_id,
                from_peer,
                target,
                command_id,
                payload,
            },
            Wire::RelayCommandResponse {
                request_id,
                requester,
                responder,
                outcome,
            } if self.local_peer_id() == Some(requester) => {
                RelayClientEvent::CommandResponseReceived {
                    request_id,
                    responder,
                    outcome,
                }
            }
            Wire::RelayEventDelivered {
                from_peer,
                event_id,
                delivery,
                payload,
                ..
            } => RelayClientEvent::EventReceived {
                from_peer,
                event_id,
                delivery,
                payload,
            },
            Wire::AppMessageDelivered { from_peer, payload } => {
                RelayClientEvent::AppMessageReceived {
                    from_peer,
                    lane,
                    payload,
                }
            }
            Wire::BulkChunkDelivered { from_peer, payload } => {
                return self.ingest_bulk(from_peer, &payload);
            }
            Wire::LeaseDecision {
                request_id,
                entity,
                outcome,
            } => RelayClientEvent::LeaseDecided {
                request_id,
                entity,
                outcome,
            },
            Wire::LeaseApprovalRequested {
                request_id,
                entity,
                requester,
                hop_depth,
            } => RelayClientEvent::LeaseApprovalRequested {
                request_id,
                entity,
                requester,
                hop_depth,
            },
            Wire::PropertyUpdated {
                scope,
                key,
                revision,
                value,
            } if self.state.topology().is_some() => {
                if let PropertyScope::Entity(entity) = scope {
                    self.lease(entity)?;
                }
                if self
                    .property(scope, key)
                    .is_some_and(|r| r.revision >= revision)
                {
                    return None;
                }
                let record = PropertyRecord {
                    scope,
                    key,
                    revision,
                    value,
                };
                self.properties.insert((scope, key), record.clone());
                RelayClientEvent::PropertyUpdated(record)
            }
            Wire::PropertyRemoved {
                scope,
                key,
                revision,
            } => {
                if self.property(scope, key)?.revision >= revision {
                    return None;
                }
                self.properties.remove(&(scope, key));
                RelayClientEvent::PropertyRemoved {
                    scope,
                    key,
                    revision,
                }
            }
            Wire::EntityDespawned {
                entity,
                authority_epoch,
            } if self
                .lease(entity)
                .is_none_or(|b| b.authority_epoch <= authority_epoch) =>
            {
                self.entities.remove(&entity)?;
                self.properties
                    .retain(|(scope, _), _| *scope != PropertyScope::Entity(entity));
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
        let old = self.entities.get(&entity);
        let cross_topology = old.is_some_and(|e| e.topology_epoch != topology_epoch);
        if !cross_topology
            && old.is_some_and(|e| {
                binding.authority_epoch < e.binding.authority_epoch
                    || (binding.authority_epoch == e.binding.authority_epoch
                        && binding != e.binding)
                    || teleport_epoch < e.teleport_epoch
            })
        {
            return None;
        }
        if old.is_none_or(|e| e.binding != binding) {
            out.push(RelayClientEvent::AuthorityGranted { binding });
        }
        if teleport_epoch > 0 && old.is_none_or(|e| e.teleport_epoch != teleport_epoch) {
            out.push(RelayClientEvent::TeleportAuthorized {
                entity,
                teleport_epoch,
            });
        }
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
