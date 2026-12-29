use super::*;
use crate::{LeaseDecisionOutcome as Decision, LeaseDenyReason as Deny};

// The map key is a room-unique consent token. Request IDs are only unique
// within one requester, so forwarding those directly could approve a different lease.
#[derive(Clone, Copy)]
pub(super) struct PendingLeaseApproval {
    request_id: u32,
    pub(super) requester: PeerId,
    current: AuthorityBinding,
    hop_depth: u8,
    pub(super) created_at: Timestamp,
}

impl RoomRelayServer {
    /// Sets the trusted parent link used to validate client-reported island distances.
    pub fn set_entity_parent(
        &mut self,
        child: EntityKey,
        parent: Option<EntityKey>,
        caller: PeerId,
    ) -> Result<(), RelayError> {
        self.authority.set_entity_parent(child, parent, caller)
    }
    fn decision<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        request_id: u32,
        entity: EntityKey,
        outcome: Decision,
    ) {
        if let Decision::Granted { binding, .. } = outcome {
            self.broadcast_grant(driver, binding);
        }
        if let Some(p) = self.peers.get_mut(&peer)
            && !matches!(p.phase, PeerSyncPhase::Failed)
        {
            p.send_control(
                driver,
                &self.authority,
                self.frame_time,
                PendingControl::Decision {
                    request_id,
                    entity,
                    outcome,
                },
                self.folding_expiries,
            );
        }
    }
    fn denied(&mut self, peer: PeerId, error: RelayError) -> Decision {
        self.record_reject(peer, error);
        Decision::Denied(match error {
            RelayError::TopologyBarrierActive { .. } => Deny::BarrierActive,
            RelayError::UnknownEntity => Deny::UnknownEntity,
            RelayError::GuestQuotaExceeded => Deny::QuotaExceeded,
            RelayError::IslandHopLimitExceeded => Deny::HopLimitExceeded,
            RelayError::EpochExhausted => Deny::EpochExhausted,
            RelayError::CapacityExceeded => Deny::CapacityExceeded,
            _ => Deny::Unauthorized,
        })
    }
    pub(super) fn request_lease<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        request_id: u32,
        entity: EntityKey,
        hop_depth: u8,
        tick: BeforeFrame,
    ) {
        if !self.authority.barrier().is_active()
            && !self.peers.get(&peer).is_some_and(RelayPeer::is_live)
        {
            self.record_reject(peer, RelayError::NotReady);
            return self.decision(
                driver,
                peer,
                request_id,
                entity,
                Decision::Denied(Deny::Unauthorized),
            );
        }
        let outcome =
            match self
                .authority
                .decide_lease(entity, peer, hop_depth, tick, self.frame_time, None)
            {
                Err(error) => self.denied(peer, error),
                Ok(Decision::PendingApproval { owner }) => {
                    self.start_approval(driver, peer, request_id, entity, hop_depth, owner)
                }
                Ok(decision) => {
                    if matches!(decision, Decision::Denied(_)) {
                        self.record_reject(peer, RelayError::UnauthorizedPeer);
                    }
                    decision
                }
            };
        self.decision(driver, peer, request_id, entity, outcome);
    }
    fn start_approval<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        requester: PeerId,
        request_id: u32,
        entity: EntityKey,
        hop_depth: u8,
        owner: PeerId,
    ) -> Decision {
        let Some(peer) = self.peers.get_mut(&owner).filter(|p| p.is_live()) else {
            return Decision::Denied(Deny::OwnerChanged);
        };
        let Some(current) = self.authority.lease(entity).map(|l| l.binding) else {
            return Decision::Denied(Deny::UnknownEntity);
        };
        let Some(token) = self.last_approval.checked_add(1) else {
            return self.denied(requester, RelayError::CapacityExceeded);
        };
        let config = self.authority.config();
        let per_peer = config
            .max_guest_entities_per_peer
            .max(4)
            .min(config.max_pending_lease_approvals.div_ceil(2));
        let mut pending = 0;
        for approval in self.approvals.values().filter(|p| p.requester == requester) {
            if approval.current.entity == entity || approval.request_id == request_id {
                return self.denied(requester, RelayError::CapacityExceeded);
            }
            pending += 1;
        }
        if pending >= per_peer
            || self.approvals.len() >= config.max_pending_lease_approvals
            || peer.control_outbox.len() >= MAX_PENDING_CONTROL_PER_PEER
        {
            return self.denied(requester, RelayError::CapacityExceeded);
        }
        let Ok(bytes) = encode_relay_message(&Wire::LeaseApprovalRequested {
            request_id: token,
            entity,
            requester,
            hop_depth,
        }) else {
            return Decision::Denied(Deny::Unauthorized);
        };
        self.last_approval = token;
        peer.send_control(
            driver,
            &self.authority,
            self.frame_time,
            PendingControl::Approval(token, OutboundMessage::reliable_ordered(bytes)),
            self.folding_expiries,
        );
        if !peer.is_live() {
            return Decision::Denied(Deny::OwnerChanged);
        }
        self.approvals.insert(
            token,
            PendingLeaseApproval {
                requester,
                request_id,
                current,
                hop_depth,
                created_at: self.frame_time,
            },
        );
        Decision::PendingApproval { owner }
    }
    pub(super) fn answer_approval<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        token: u32,
        approve: bool,
        tick: BeforeFrame,
    ) {
        let Some(&pending) = self
            .approvals
            .get(&token)
            .filter(|p| p.current.owner == peer)
        else {
            return self.record_reject(peer, RelayError::UnauthorizedPeer);
        };
        self.approvals.remove(&token);
        self.retire_prompt(token, peer);
        let entity = pending.current.entity;
        let outcome = if self.authority.barrier().is_active() {
            Decision::Denied(Deny::BarrierActive)
        } else if self.authority.lease(entity).map(|l| l.binding) != Some(pending.current)
            || self.authority.authority_policy(entity) != Some(AuthorityPolicy::OwnerApproval)
        {
            Decision::Denied(Deny::OwnerChanged)
        } else if !approve {
            Decision::Denied(Deny::OwnerDenied)
        } else {
            self.authority
                .decide_lease(
                    entity,
                    pending.requester,
                    pending.hop_depth,
                    tick,
                    self.frame_time,
                    Some(pending.current),
                )
                .unwrap_or_else(|error| self.denied(pending.requester, error))
        };
        self.decision(
            driver,
            pending.requester,
            pending.request_id,
            entity,
            outcome,
        );
    }
    // A queued prompt loses its meaning at the same instant its token expires.
    fn retire_prompt(&mut self, token: u32, owner: PeerId) {
        if let Some(peer) = self.peers.get_mut(&owner) {
            peer.control_outbox
                .retain(|item| !matches!(item,PendingControl::Approval(id,_) if *id==token));
        }
    }
    pub(super) fn discard_requests_from(&mut self, requester: PeerId) {
        let retired: Vec<_> = self
            .approvals
            .extract_if(.., |_, p| p.requester == requester)
            .collect();
        for (token, p) in retired {
            self.retire_prompt(token, p.current.owner);
        }
    }
    pub(super) fn cancel_approvals<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        entity: Option<EntityKey>,
        reason: Deny,
    ) {
        self.deny_matching(driver, reason, |p| {
            entity.is_none_or(|e| p.current.entity == e)
        });
    }
    pub(super) fn poll_lease_approval_timeouts<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        now: Timestamp,
    ) {
        let duration = self.authority.config().lease_approval_timeout_us;
        self.deny_matching(driver, Deny::ApprovalTimedOut, |p| {
            p.created_at.saturating_add_micros(duration) <= now
        });
    }
    fn deny_matching<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        reason: Deny,
        mut matches: impl FnMut(&PendingLeaseApproval) -> bool,
    ) {
        let denied: Vec<_> = self.approvals.extract_if(.., |_, p| matches(p)).collect();
        for (token, p) in denied {
            self.retire_prompt(token, p.current.owner);
            self.decision(
                driver,
                p.requester,
                p.request_id,
                p.current.entity,
                Decision::Denied(reason),
            );
        }
    }
}
