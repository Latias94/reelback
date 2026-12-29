use super::*;
use crate::{
    CommandFailReason as Fail, CommandOutcome, CommandTarget, RelayAppTarget as Target,
    RelayEventTarget,
};
use reelback_core::Payload;

#[derive(Default)]
pub(super) struct CommandHistory {
    inflight: BTreeMap<u32, PeerId>,
    replies: VecDeque<(u32, Payload)>,
}

impl RelayPeer {
    // Retry only frames the driver refused to accept. A blocked bulk stream
    // never consumes the control FIFO or stalls unrelated lanes.
    pub(super) fn send_data<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        out: OutboundMessage,
        now: Timestamp,
    ) -> bool {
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
        if queue.len() >= MAX_PENDING_CONTROL_PER_PEER {
            self.phase = PeerSyncPhase::Failed;
            return false;
        }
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
                (!p.data_outboxes.get(lane.index())?.is_empty()).then_some(id)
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
                if let Err(r) = driver.try_send(peer.session, out, self.frame_time) {
                    if r.error == SendError::WouldBlock {
                        queue.push_front(r.message);
                    } else {
                        peer.phase = PeerSyncPhase::Failed;
                    }
                    return SendStep::Skipped;
                }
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
    fn fits(&self, peer: PeerId, bytes: usize) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|p| p.reliable_limit.is_none_or(|limit| bytes <= limit))
    }
    fn command_reply<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        requester: PeerId,
        request_id: u32,
        responder: PeerId,
        outcome: CommandOutcome,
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
        peer.commands.inflight.remove(&request_id);
        if peer.commands.replies.len() >= self.limits.max_dedup_commands_per_peer {
            peer.commands.replies.pop_front();
        }
        peer.commands
            .replies
            .push_back((request_id, payload.clone()));
        peer.send_data(
            driver,
            OutboundMessage::reliable_gameplay(payload),
            self.frame_time,
        );
    }
    pub(super) fn fail_commands<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        lost: Option<PeerId>,
    ) {
        let mut affected = Vec::new();
        for (&id, p) in &mut self.peers {
            for (&request, &target) in &p.commands.inflight {
                if lost.is_none_or(|peer| target == peer) {
                    affected.push((id, request));
                }
            }
            // A cancelled request must not be forwarded after backpressure clears.
            if let Some(queue) = p
                .data_outboxes
                .get_mut(Lane::ReliableOrderedGameplay.index())
            {
                queue.retain(|frame| match decode_frame(&frame.payload) {
                    Ok(Wire::RelayCommandDelivered { from_peer, .. }) => {
                        lost.is_some_and(|peer| peer != from_peer)
                    }
                    _ => true,
                });
            }
        }
        let reason = if lost.is_some() {
            Fail::TargetDisconnected
        } else {
            Fail::TopologyChanged
        };
        for (id, request) in affected {
            self.command_reply(
                driver,
                id,
                request,
                PeerId::SERVER,
                CommandOutcome::Failed(reason),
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
        if let Some((_, reply)) = peer
            .commands
            .replies
            .iter()
            .find(|(id, _)| *id == request_id)
        {
            peer.send_data(
                driver,
                OutboundMessage::reliable_gameplay(reply.clone()),
                self.frame_time,
            );
            return Ok(());
        }
        if peer.commands.inflight.contains_key(&request_id) {
            return Ok(());
        }
        let failure = if self.authority.barrier().is_active() {
            Fail::BarrierActive
        } else if !peer.is_live() {
            Fail::Unauthorized
        } else if peer.commands.inflight.len() >= self.limits.max_inflight_commands_per_peer
            || payload.len() > self.limits.max_app_message_bytes
        {
            Fail::CapacityExceeded
        } else {
            let resolved = match target {
                CommandTarget::SessionOwner => Some(self.authority.session_owner()),
                CommandTarget::EntityOwner(e) => self.authority.lease(e).map(|l| l.binding.owner),
            };
            match resolved {
                None => Fail::UnknownEntity,
                Some(id) if !self.live(id) => Fail::TargetDisconnected,
                Some(id) => {
                    let bytes = encode_relay_message(&Wire::RelayCommandDelivered {
                        request_id,
                        from_peer: requester,
                        target,
                        command_id,
                        payload,
                    })?;
                    if !self.fits(id, bytes.len()) {
                        Fail::CapacityExceeded
                    } else if !self.send_to_peer(
                        driver,
                        id,
                        OutboundMessage::reliable_gameplay(bytes),
                    ) {
                        Fail::TargetDisconnected
                    } else {
                        if let Some(p) = self.peers.get_mut(&requester) {
                            p.commands.inflight.insert(request_id, id);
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
            _ if !self.live(peer) => return Err(RelayError::UnauthorizedPeer),
            Wire::RelayCommandResponse {
                request_id,
                requester,
                responder,
                outcome:
                    CommandOutcome::Replied {
                        status_code,
                        payload,
                    },
            } => {
                let target = self
                    .peers
                    .get(&requester)
                    .and_then(|p| p.commands.inflight.get(&request_id))
                    .ok_or(RelayError::UnauthorizedPeer)?;
                if responder != peer || (peer != *target && peer != self.authority.session_owner())
                {
                    return Err(RelayError::UnauthorizedPeer);
                }
                if payload.len() > self.limits.max_app_message_bytes
                    || !self.fits(requester, payload.len().saturating_add(16))
                {
                    self.command_reply(
                        driver,
                        requester,
                        request_id,
                        PeerId::SERVER,
                        CommandOutcome::Failed(Fail::CapacityExceeded),
                    );
                } else {
                    self.command_reply(
                        driver,
                        requester,
                        request_id,
                        peer,
                        CommandOutcome::Replied {
                            status_code,
                            payload,
                        },
                    );
                }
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
        if lane.is_reliable()
            && recipients
                .iter()
                .any(|&id| !self.fits(id, out.payload.len()))
        {
            return Err(RelayError::CapacityExceeded);
        }
        for id in recipients {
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
