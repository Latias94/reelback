use super::*;
use crate::{
    CommandFailReason as Fail, CommandOutcome, CommandTarget, RelayAppTarget as Target,
    RelayEventTarget,
};
use reelback_core::Payload;

const MAX_PENDING_DATA_BYTES_PER_PEER: usize = 8 * 1024 * 1024;
const MAX_PENDING_BULK_FRAMES: usize = 1024;
const MAX_PENDING_DATA_FRAMES: usize = 256;

// Payload is refcounted. Keep an exact fingerprint so retries cannot alias
// another command with the same requester-local ID.
#[derive(PartialEq, Eq)]
struct CommandFingerprint {
    target: CommandTarget,
    command_id: u16,
    payload: Payload,
}

struct InflightCommand {
    dispatch_id: u32,
    target_peer: PeerId,
    authority_epoch: Option<u32>,
    request: CommandFingerprint,
    created_at: Timestamp,
}

impl InflightCommand {
    fn authorized(&self, authority: &RelayAuthorityTable, peer: PeerId) -> bool {
        self.target_peer == peer
            && match self.request.target {
                CommandTarget::SessionOwner => authority.session_owner() == peer,
                CommandTarget::EntityOwner(entity) => {
                    authority.lease(entity).is_some_and(|lease| {
                        lease.binding.owner == peer
                            && Some(lease.binding.authority_epoch) == self.authority_epoch
                    })
                }
            }
    }
}

struct CachedReply {
    request_id: u32,
    request: CommandFingerprint,
    payload: Payload,
}

#[derive(Default)]
pub(super) struct CommandHistory {
    inflight: BTreeMap<u32, InflightCommand>,
    replies: VecDeque<CachedReply>,
}

impl RelayPeer {
    fn fits(&self, lane: Lane, bytes: usize) -> bool {
        let limit = if lane.is_reliable() {
            self.reliable_limit
        } else {
            self.unreliable_limit
        };
        limit.is_none_or(|limit| bytes <= limit)
    }

    fn discard_data(&mut self, lane: Lane, mut discard: impl FnMut(Wire) -> bool) {
        if let Some(queue) = self.data_outboxes.get_mut(lane.index()) {
            queue.retain(|out| {
                if decode_frame(&out.payload).is_ok_and(&mut discard) {
                    self.pending_data_bytes -= out.payload.len();
                    false
                } else {
                    true
                }
            });
        }
    }

    // Retry only frames the driver refused to accept. A blocked bulk stream
    // never consumes the control FIFO or stalls unrelated lanes.
    pub(super) fn send_data<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        out: OutboundMessage,
        now: Timestamp,
    ) -> bool {
        if matches!(self.phase, PeerSyncPhase::Failed) {
            return false;
        }
        let Some(queue) = self.data_outboxes.get_mut(out.lane.index()) else {
            return false;
        };
        let pending = if queue.is_empty() {
            match driver.try_send(self.session, out, now) {
                Ok(()) => return true,
                Err(r) if r.error == SendError::WouldBlock => r.message,
                Err(_) => {
                    self.phase = PeerSyncPhase::Failed;
                    return false;
                }
            }
        } else {
            out
        };
        let frame_cap = if pending.lane == Lane::ReliableBulk {
            MAX_PENDING_BULK_FRAMES
        } else {
            MAX_PENDING_DATA_FRAMES
        };
        if queue.len() >= frame_cap
            || pending.payload.len() > MAX_PENDING_DATA_BYTES_PER_PEER - self.pending_data_bytes
        {
            self.phase = PeerSyncPhase::Failed;
            return false;
        }
        self.pending_data_bytes += pending.payload.len();
        queue.push_back(pending);
        true
    }
}
impl RoomRelayServer {
    pub(super) fn flush_data<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        limit: PollBudget,
    ) -> Option<usize> {
        let mut blocked = None;
        let mut peers = core::mem::take(&mut self.recipients);
        for lane in [
            Lane::ReliableOrderedGameplay,
            Lane::ReliableUnordered,
            Lane::ReliableBulk,
        ] {
            let Some(after) = self.data_after.get_mut(lane.index()) else {
                continue;
            };
            let mut budget = PollBudgetTracker::new(limit);
            peers.clear();
            peers.extend(self.peers.iter().filter_map(|(&id, p)| {
                (!matches!(p.phase, PeerSyncPhase::Failed)
                    && !p.data_outboxes.get(lane.index())?.is_empty())
                .then_some(id)
            }));
            *after = drain_round_robin(&mut peers, *after, &mut budget, |id, budget| {
                let Some(peer) = self.peers.get_mut(&id) else {
                    return SendStep::Skipped;
                };
                let Some(queue) = peer.data_outboxes.get_mut(lane.index()) else {
                    return SendStep::Skipped;
                };
                let Some(out) = queue.pop_front() else {
                    return SendStep::Skipped;
                };
                let Some(charged) = provisional_budget(budget, out.payload.len()) else {
                    queue.push_front(out);
                    return SendStep::Skipped;
                };
                let bytes = out.payload.len();
                if let Err(r) = driver.try_send(peer.session, out, self.frame_time) {
                    if r.error == SendError::WouldBlock {
                        queue.push_front(r.message);
                    } else {
                        peer.pending_data_bytes -= bytes;
                        peer.phase = PeerSyncPhase::Failed;
                    }
                    return SendStep::Skipped;
                }
                peer.pending_data_bytes -= bytes;
                *budget = charged;
                if queue.is_empty() {
                    SendStep::Sent
                } else {
                    SendStep::SentWithMore
                }
            });
            blocked = blocked
                .into_iter()
                .chain(budget.blocked_event_min_bytes())
                .min();
        }
        self.recipients = peers;
        blocked
    }
    fn live(&self, peer: PeerId) -> bool {
        self.peers.get(&peer).is_some_and(RelayPeer::is_live)
    }
    fn fits(&self, peer: PeerId, lane: Lane, bytes: usize) -> bool {
        self.peers.get(&peer).is_some_and(|p| p.fits(lane, bytes))
    }

    fn command_reply<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        requester: PeerId,
        request_id: u32,
        responder: PeerId,
        outcome: CommandOutcome,
        cache: Option<CommandFingerprint>,
    ) {
        let Ok(bytes) = encode_relay_message(&Wire::RelayCommandResponse {
            request_id,
            requester,
            responder,
            outcome,
        }) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&requester) else {
            return;
        };
        let payload = Payload::from(bytes);
        if let Some(request) = cache {
            if peer.commands.replies.len() >= self.limits.max_dedup_commands_per_peer {
                peer.commands.replies.pop_front();
            }
            peer.commands.replies.push_back(CachedReply {
                request_id,
                request,
                payload: payload.clone(),
            });
        }
        peer.send_data(
            driver,
            OutboundMessage::reliable_gameplay(payload),
            self.frame_time,
        );
    }

    pub(super) fn next_command_deadline(&self) -> Option<Timestamp> {
        self.peers
            .values()
            .flat_map(|p| p.commands.inflight.values())
            .map(|entry| {
                entry
                    .created_at
                    .saturating_add_micros(self.limits.command_timeout_us)
            })
            .min()
    }

    pub(super) fn expire_commands<D: TransportDriver>(&mut self, driver: &mut D) {
        let now = self.frame_time;
        let duration = self.limits.command_timeout_us;
        self.fail_matching(driver, Fail::TimedOut, |entry| {
            entry.created_at.saturating_add_micros(duration) <= now
        });
    }

    pub(super) fn invalidate_entity_commands<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        entity: EntityKey,
        binding: Option<AuthorityBinding>,
    ) {
        let reason = if binding.is_some() {
            Fail::TopologyChanged
        } else {
            Fail::UnknownEntity
        };
        self.fail_matching(driver, reason, |entry| {
            entry.request.target == CommandTarget::EntityOwner(entity)
                && binding.is_none_or(|b| {
                    b.owner != entry.target_peer || Some(b.authority_epoch) != entry.authority_epoch
                })
        });
    }

    pub(super) fn fail_commands<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        lost: Option<PeerId>,
    ) {
        let reason = if let Some(peer) = lost {
            // The departing requester's history has already been removed.
            self.command_dispatches
                .retain(|_, &mut (_, req_peer, _)| req_peer != peer);
            for p in self.peers.values_mut() {
                p.discard_data(Lane::ReliableOrderedGameplay, |msg| matches!(msg, Wire::RelayCommandDelivered { from_peer, .. } if from_peer == peer));
                p.discard_data(Lane::ReliableBulk, |msg| matches!(msg, Wire::BulkChunkDelivered { from_peer, .. } if from_peer == peer));
            }
            Fail::TargetDisconnected
        } else {
            Fail::TopologyChanged
        };
        self.fail_matching(driver, reason, |entry| {
            lost.is_none_or(|peer| entry.target_peer == peer)
        });
    }

    fn alloc_command_dispatch(&mut self) -> Option<u32> {
        let mut id = self.last_command_dispatch.wrapping_add(1);
        for _ in 0..=1024u32 {
            if id == 0 {
                id = 1;
            }
            if !self.command_dispatches.contains_key(&id) {
                self.last_command_dispatch = id;
                return Some(id);
            }
            id = id.wrapping_add(1);
        }
        None
    }

    fn fail_matching<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        reason: Fail,
        matches: impl Fn(&InflightCommand) -> bool,
    ) {
        let mut affected = BTreeMap::new();
        let mut affected_dispatches = alloc::collections::BTreeSet::new();
        for (&requester, peer) in &mut self.peers {
            for (id, entry) in peer
                .commands
                .inflight
                .extract_if(.., |_, entry| matches(entry))
            {
                self.command_dispatches.remove(&entry.dispatch_id);
                affected_dispatches.insert(entry.dispatch_id);
                affected.insert((requester, id), entry.request);
            }
        }
        if affected.is_empty() {
            return;
        }
        for peer in self.peers.values_mut() {
            peer.discard_data(Lane::ReliableOrderedGameplay, |msg| matches!(msg,
                Wire::RelayCommandDelivered { request_id, .. } if affected_dispatches.contains(&request_id)));
        }
        for ((requester, id), request) in affected {
            self.command_reply(
                driver,
                requester,
                id,
                PeerId::SERVER,
                CommandOutcome::Failed(reason),
                Some(request),
            );
        }
    }

    fn command<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        requester: PeerId,
        request_id: u32,
        target: CommandTarget,
        command_id: u16,
        payload: Payload,
    ) -> Result<(), RelayError> {
        let Some(peer) = self.peers.get_mut(&requester) else {
            return Err(RelayError::UnauthorizedPeer);
        };
        let requester_session = peer.session;
        let lane = Lane::ReliableOrderedGameplay;
        if payload.len() > self.limits.max_app_message_bytes {
            self.command_reply(
                driver,
                requester,
                request_id,
                PeerId::SERVER,
                CommandOutcome::Failed(Fail::CapacityExceeded),
                None,
            );
            return Ok(());
        }
        let request = CommandFingerprint {
            target,
            command_id,
            payload,
        };
        // A retry failure must neither retire the original nor replace its cached reply.
        let retry_failure = if peer.commands.inflight.contains_key(&request_id) {
            Some(Fail::DuplicateInFlight)
        } else if let Some(reply) = peer
            .commands
            .replies
            .iter()
            .find(|r| r.request_id == request_id)
        {
            if reply.request != request {
                Some(Fail::Unauthorized)
            } else if !peer.fits(lane, reply.payload.len()) {
                Some(Fail::CapacityExceeded)
            } else {
                peer.send_data(
                    driver,
                    OutboundMessage::reliable_gameplay(reply.payload.clone()),
                    self.frame_time,
                );
                return Ok(());
            }
        } else {
            None
        };
        let failure = if let Some(reason) = retry_failure {
            reason
        } else if self.authority.barrier().is_active() {
            Fail::BarrierActive
        } else if !peer.is_live() {
            Fail::Unauthorized
        } else if peer.commands.inflight.len() >= self.limits.max_inflight_commands_per_peer {
            Fail::CapacityExceeded
        } else {
            let resolved = match target {
                CommandTarget::SessionOwner => Some((self.authority.session_owner(), None)),
                CommandTarget::EntityOwner(e) => self
                    .authority
                    .lease(e)
                    .map(|l| (l.binding.owner, Some(l.binding.authority_epoch))),
            };
            match resolved {
                None => Fail::UnknownEntity,
                Some((id, _)) if !self.live(id) => Fail::TargetDisconnected,
                Some((id, authority_epoch)) => {
                    let Some(dispatch_id) = self.alloc_command_dispatch() else {
                        self.command_reply(
                            driver,
                            requester,
                            request_id,
                            PeerId::SERVER,
                            CommandOutcome::Failed(Fail::CapacityExceeded),
                            Some(request),
                        );
                        return Ok(());
                    };
                    let bytes = encode_relay_message(&Wire::RelayCommandDelivered {
                        request_id: dispatch_id,
                        from_peer: requester,
                        target,
                        command_id,
                        payload: request.payload.clone(),
                    })?;
                    if !self.fits(id, lane, bytes.len()) {
                        Fail::CapacityExceeded
                    } else if !self.send_to_peer(
                        driver,
                        id,
                        OutboundMessage::reliable_gameplay(bytes),
                    ) {
                        Fail::TargetDisconnected
                    } else {
                        self.command_dispatches
                            .insert(dispatch_id, (requester_session, requester, request_id));
                        if let Some(p) = self.peers.get_mut(&requester) {
                            p.commands.inflight.insert(
                                request_id,
                                InflightCommand {
                                    dispatch_id,
                                    target_peer: id,
                                    authority_epoch,
                                    request,
                                    created_at: self.frame_time,
                                },
                            );
                        }
                        return Ok(());
                    }
                }
            }
        };
        self.command_reply(
            driver,
            requester,
            request_id,
            PeerId::SERVER,
            CommandOutcome::Failed(failure),
            retry_failure.is_none().then_some(request),
        );
        Ok(())
    }
    pub(super) fn route<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        lane: Lane,
        msg: Wire,
    ) -> Result<(), RelayError> {
        let (target, delivered) = match msg {
            Wire::RelayCommand {
                request_id,
                target,
                command_id,
                payload,
            } => return self.command(driver, peer, request_id, target, command_id, payload),
            Wire::RelayCommandResponse {
                request_id: dispatch_id,
                requester,
                responder,
                outcome:
                    CommandOutcome::Replied {
                        status_code,
                        payload,
                    },
            } => {
                let &(expected_session, expected_requester, request_id) = self
                    .command_dispatches
                    .get(&dispatch_id)
                    .ok_or(RelayError::UnauthorizedPeer)?;
                if expected_requester != requester || responder != peer {
                    return Err(RelayError::UnauthorizedPeer);
                }
                let req_peer = self
                    .peers
                    .get_mut(&requester)
                    .ok_or(RelayError::UnauthorizedPeer)?;
                if req_peer.session != expected_session
                    || !req_peer
                        .commands
                        .inflight
                        .get(&request_id)
                        .is_some_and(|e| {
                            e.dispatch_id == dispatch_id && e.authorized(&self.authority, peer)
                        })
                {
                    return Err(RelayError::UnauthorizedPeer);
                }
                self.command_dispatches.remove(&dispatch_id);
                let entry = req_peer
                    .commands
                    .inflight
                    .remove(&request_id)
                    .ok_or(RelayError::UnauthorizedPeer)?;
                let (responder, outcome) = if payload.len() > self.limits.max_app_message_bytes
                    || !self.fits(requester, lane, payload.len().saturating_add(16))
                {
                    (
                        PeerId::SERVER,
                        CommandOutcome::Failed(Fail::CapacityExceeded),
                    )
                } else {
                    (
                        peer,
                        CommandOutcome::Replied {
                            status_code,
                            payload,
                        },
                    )
                };
                self.command_reply(
                    driver,
                    requester,
                    request_id,
                    responder,
                    outcome,
                    Some(entry.request),
                );
                return Ok(());
            }
            Wire::RelayEvent {
                target,
                delivery,
                event_id,
                payload,
            } => {
                let dest = match target {
                    RelayEventTarget::Broadcast => Target::Broadcast,
                    RelayEventTarget::BroadcastExceptSelf => Target::BroadcastExceptSelf,
                    RelayEventTarget::Peer(id) => Target::Peer(id),
                    RelayEventTarget::EntityOwner(_) if self.authority.barrier().is_active() => {
                        return Err(RelayError::TopologyBarrierActive {
                            topology_epoch: self.authority.topology_epoch(),
                        });
                    }
                    RelayEventTarget::EntityOwner(e) => Target::Peer(
                        self.authority
                            .lease(e)
                            .ok_or(RelayError::UnknownEntity)?
                            .binding
                            .owner,
                    ),
                };
                if payload.len() > self.limits.max_app_message_bytes {
                    return Err(RelayError::CapacityExceeded);
                }
                (
                    dest,
                    Wire::RelayEventDelivered {
                        from_peer: peer,
                        target,
                        delivery,
                        event_id,
                        payload,
                    },
                )
            }
            Wire::AppMessage { target, payload } => {
                if payload.len() > self.limits.max_app_message_bytes {
                    return Err(RelayError::CapacityExceeded);
                }
                (
                    target,
                    Wire::AppMessageDelivered {
                        from_peer: peer,
                        payload,
                    },
                )
            }
            Wire::BulkChunk { target, payload } => {
                if payload.len() > 256 * 1024 - 5 {
                    return Err(RelayError::CapacityExceeded);
                }
                (
                    target,
                    Wire::BulkChunkDelivered {
                        from_peer: peer,
                        payload,
                    },
                )
            }
            _ => return Err(RelayError::UnauthorizedPeer),
        };
        let out = OutboundMessage {
            lane,
            payload: encode_relay_message(&delivered)?.into(),
            deadline: None,
        };
        let recipients = self
            .peers
            .iter()
            .filter_map(|(&id, p)| {
                (p.is_live()
                    && match target {
                        Target::Broadcast => true,
                        Target::BroadcastExceptSelf => peer != id,
                        Target::Peer(to) => to == id,
                        Target::SessionOwner => self.authority.session_owner() == id,
                    })
                .then_some(id)
            })
            .collect::<Vec<_>>();
        let broadcast = matches!(target, Target::Broadcast | Target::BroadcastExceptSelf);
        for id in recipients {
            if !self.fits(id, lane, out.payload.len()) {
                if !broadcast {
                    return Err(RelayError::CapacityExceeded);
                }
                self.record_reject(peer, RelayError::CapacityExceeded);
                continue;
            }
            if lane == Lane::ReliableOrdered {
                if let Some(p) = self.peers.get_mut(&id) {
                    p.send_control(
                        driver,
                        &self.authority,
                        self.frame_time,
                        PendingControl::Application(out.clone()),
                        self.folding_expiries,
                    );
                }
            } else {
                self.send_to_peer(driver, id, out.clone());
            }
        }
        Ok(())
    }
}
