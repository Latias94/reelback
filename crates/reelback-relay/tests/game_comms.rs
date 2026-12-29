//! Mode C contract tests over two real relay endpoints with controllable lane pressure.
use reelback_core::{
    BeforeFrame, BulkCapability, DisconnectReason, EntityKey, InboundMessage, Lane,
    NetworkEntityId, OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome,
    RejectedMessage, ReliabilityOwner, SendError, SessionId, SingleSessionClient, Timestamp,
    TransportCapabilities, TransportDriver, TransportEvent, TransportTelemetry,
    UnreliableCapability,
};
use reelback_relay::*;
use reelback_relay::{
    AuthorityPolicy as Policy, CommandFailReason as Fail, LeaseDecisionOutcome as Decision,
    LeaseDenyReason as Deny, RelayClientEvent as Event, RelayWireMessage as Wire,
};
use std::collections::BTreeMap;

fn sid(n: u32) -> SessionId {
    SessionId::new(n, 1)
}
fn key(n: u64) -> EntityKey {
    EntityKey::new(NetworkEntityId::new(n).unwrap(), 1)
}
fn limits() -> PayloadLimits {
    PayloadLimits {
        max_reliable_message: 65536,
        preferred_bulk_chunk: 65536,
        ..Default::default()
    }
}
#[derive(Default)]
struct Link {
    input: Vec<TransportEvent>,
    output: Vec<TransportEvent>,
    blocked: Option<Lane>,
    fail_control: Option<SessionId>,
    cap: Option<usize>,
    peer_limits: BTreeMap<SessionId, PayloadLimits>,
}
impl Link {
    fn inject(&mut self, n: u32, frame: Wire) {
        self.input.push(TransportEvent::Message(InboundMessage {
            session: sid(n),
            lane: frame.required_lane(),
            received_at: Timestamp::ZERO,
            payload: encode_relay_message(&frame).unwrap().into(),
        }));
    }
}
impl TransportDriver for Link {
    fn poll(&mut self, _: Timestamp, out: &mut Vec<TransportEvent>, _: PollBudget) -> PollOutcome {
        out.append(&mut self.input);
        PollOutcome::default()
    }
    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        let lane = message.lane;
        if self.fail_control == Some(session) && lane == Lane::ReliableOrdered {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        if Some(lane) == self.blocked {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }
        let cap = self.payload_limits(session).unwrap();
        assert!(
            message.payload.len()
                <= if lane.is_reliable() {
                    cap.max_reliable_message
                } else {
                    cap.max_unreliable_payload
                }
        );
        let msg = decode_relay_message(&message.payload).unwrap();
        assert!(msg.accepts_lane(lane));
        assert_eq!(
            encode_relay_message(&msg).unwrap(),
            message.payload.as_slice()
        );
        self.output.push(TransportEvent::Message(InboundMessage {
            session,
            lane,
            payload: message.payload,
            received_at: now,
        }));
        Ok(())
    }
    fn capabilities(&self, _: SessionId) -> Option<TransportCapabilities> {
        Some(TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
            bulk: BulkCapability::ReliableUnordered,
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
            encrypted: true,
            native_telemetry: false,
        })
    }
    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        if let Some(limits) = self.peer_limits.get(&session) {
            return Some(*limits);
        }
        Some(PayloadLimits {
            max_reliable_message: self.cap.unwrap_or(65536),
            ..limits()
        })
    }
    fn telemetry(&self, _: SessionId, _: Timestamp) -> Option<TransportTelemetry> {
        None
    }
    fn flush(&mut self, _: Timestamp) {}
    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.output
            .push(TransportEvent::Disconnected { session, reason });
    }
}
type Client = RelayClient<SingleSessionClient<Link>>;
struct Room {
    relay: RoomRelayServer,
    link: Link,
    clients: BTreeMap<u32, Client>,
    events: BTreeMap<u32, Vec<Event>>,
    time: u64,
}
impl Room {
    fn new() -> Self {
        Self::configured(RelayConfig::default(), RelayServerConfig::default())
    }
    fn configured(config: RelayConfig, limits: RelayServerConfig) -> Self {
        let mut r = Self {
            relay: RoomRelayServer::with_config(config, PeerId(1), limits).unwrap(),
            link: Link::default(),
            clients: BTreeMap::new(),
            events: BTreeMap::new(),
            time: 0,
        };
        for n in 1..=3 {
            r.join(n);
        }
        r.tick();
        r.tick();
        r
    }
    fn join(&mut self, n: u32) {
        self.relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        let mut link = Link::default();
        link.input.push(TransportEvent::Connected {
            session: sid(n),
            peer_id: None,
            capabilities: link.capabilities(sid(n)).unwrap(),
            limits: limits(),
        });
        self.clients
            .insert(n, RelayClient::new(SingleSessionClient::new(link, sid(n))));
    }
    fn leave(&mut self, n: u32) {
        self.clients.remove(&n);
        self.link.input.push(TransportEvent::Disconnected {
            session: sid(n),
            reason: DisconnectReason::RemoteClose(0),
        });
    }
    fn c(&mut self, n: u32) -> &mut Client {
        self.clients.get_mut(&n).unwrap()
    }
    fn events(&self, n: u32) -> &[Event] {
        &self.events[&n]
    }
    fn tick(&mut self) {
        self.page(64);
    }
    fn page(&mut self, max_events: usize) {
        let _ = self.poll_page(max_events);
    }
    fn poll_page(&mut self, max_events: usize) -> PollOutcome {
        self.time += 1;
        let now = Timestamp::from_micros(self.time);
        for c in self.clients.values_mut() {
            self.link
                .input
                .append(&mut c.driver_mut().inner_mut().output);
        }
        let outcome = self.relay.tick(
            &mut self.link,
            now,
            BeforeFrame(self.time),
            PollBudget {
                max_events,
                max_bytes: 8 * 1024 * 1024,
            },
        );
        for event in self.link.output.drain(..) {
            self.clients
                .get_mut(&event.session_id().index)
                .unwrap()
                .driver_mut()
                .inner_mut()
                .input
                .push(event);
        }
        self.events.clear();
        for (&n, c) in &mut self.clients {
            let _ = c.poll(
                now,
                PollBudget::default(),
                self.events.entry(n).or_default(),
            );
        }
        outcome
    }
    fn register(&mut self, policy: Policy) {
        self.c(1)
            .register_entity_with_policy(key(1), [0.; 3], policy)
            .unwrap();
        self.tick();
    }
    fn decision(&self, n: u32, id: u32) -> Decision {
        self.events(n)
            .iter()
            .find_map(|e| match e {
                Event::LeaseDecided {
                    request_id,
                    outcome,
                    ..
                } if *request_id == id => Some(*outcome),
                _ => None,
            })
            .unwrap()
    }
    fn request(&mut self, n: u32) -> Decision {
        let id = self.c(n).request_lease(key(1), 0).unwrap();
        self.tick();
        self.decision(n, id)
    }
    fn token(&self, owner: u32, n: u32) -> u32 {
        self.events(owner)
            .iter()
            .find_map(|e| match e {
                Event::LeaseApprovalRequested {
                    request_id,
                    requester,
                    ..
                } if *requester == PeerId(n) => Some(*request_id),
                _ => None,
            })
            .unwrap()
    }
    fn failed(&self, n: u32, id: u32, reason: Fail) {
        assert!(
            self.events(n).contains(&Event::CommandResponseReceived {
                request_id: id,
                responder: PeerId::SERVER,
                outcome: CommandOutcome::Failed(reason)
            }),
            "{:?}",
            self.events(n)
        );
    }
}
fn command(request_id: u32, target: CommandTarget) -> Wire {
    Wire::RelayCommand {
        request_id,
        target,
        command_id: 7,
        payload: b"once".into(),
    }
}
#[test]
fn commands_replay_only_to_requester_and_reject_forged_replies() {
    let mut r = Room::new();
    r.register(Policy::ExclusiveLease);
    r.request(2);
    for (target, owner) in [
        (CommandTarget::SessionOwner, 1),
        (CommandTarget::EntityOwner(key(1)), 2),
    ] {
        let id = r.c(3).send_command(target, 7, b"once").unwrap();
        r.link.inject(3, command(id, target));
        r.tick();
        assert_eq!(
            r.events(owner),
            [Event::CommandReceived {
                request_id: id,
                from_peer: PeerId(3),
                target,
                command_id: 7,
                payload: b"once".into()
            }]
        );
        r.link.inject(
            2,
            Wire::RelayCommandResponse {
                request_id: id,
                requester: PeerId(3),
                responder: PeerId(1),
                outcome: CommandOutcome::Replied {
                    status_code: 0,
                    payload: b"fake".into(),
                },
            },
        );
        r.tick();
        assert!(r.events(3).is_empty());
        assert_eq!(
            r.relay.drain_rejects()[0].error,
            RelayError::UnauthorizedPeer
        );
        r.c(owner)
            .respond_command(PeerId(3), id, 201, b"ok")
            .unwrap();
        r.tick();
        let response = Event::CommandResponseReceived {
            request_id: id,
            responder: PeerId(owner),
            outcome: CommandOutcome::Replied {
                status_code: 201,
                payload: b"ok".into(),
            },
        };
        assert_eq!(r.events(3), std::slice::from_ref(&response));
        r.link.inject(3, command(id, target));
        r.tick();
        assert!(r.events(owner).is_empty());
        assert_eq!(r.events(3), [response]);
    }
    let id = r
        .c(1)
        .send_command(CommandTarget::SessionOwner, 1, b"self")
        .unwrap();
    r.tick();
    let delivered_id = match r.events(1) {
        [
            Event::CommandReceived {
                request_id,
                from_peer: PeerId(1),
                ..
            },
        ] => *request_id,
        other => panic!("expected CommandReceived, got {other:?}"),
    };
    r.c(1)
        .respond_command(PeerId(1), delivered_id, 0, b"")
        .unwrap();
    r.tick();
    assert!(matches!(
        r.events(1),
        [Event::CommandResponseReceived { request_id, .. }] if *request_id == id
    ));
}
#[test]
fn commands_terminate_on_disconnect_barrier_and_exhaustion() {
    let mut r = Room::configured(
        Default::default(),
        RelayServerConfig {
            max_inflight_commands_per_peer: 1,
            ..Default::default()
        },
    );
    r.register(Policy::ExclusiveLease);
    r.request(2);
    let target = CommandTarget::EntityOwner(key(1));
    r.link.inject(3, command(1, target));
    r.link.inject(3, command(2, target));
    r.tick();
    r.failed(3, 2, Fail::CapacityExceeded);
    r.leave(2);
    r.tick();
    r.failed(3, 1, Fail::TargetDisconnected);
    r.link
        .inject(3, command(3, CommandTarget::EntityOwner(key(9))));
    r.tick();
    r.failed(3, 3, Fail::UnknownEntity);
    let mut r = Room::new();
    r.register(Policy::ExclusiveLease);
    r.request(2);
    r.link.inject(3, command(4, target));
    r.tick();
    r.leave(1);
    r.link.inject(3, command(5, target));
    r.tick();
    r.failed(3, 4, Fail::TopologyChanged);
    r.failed(3, 5, Fail::BarrierActive);
}
#[test]
fn events_are_authenticated_transient_and_lane_specific() {
    let mut r = Room::new();
    r.register(Policy::ExclusiveLease);
    r.request(2);
    for delivery in [RelayEventDelivery::Reliable, RelayEventDelivery::Unreliable] {
        use RelayEventTarget::*;
        for (target, dest) in [
            (Broadcast, vec![1, 2, 3]),
            (BroadcastExceptSelf, vec![1, 2]),
            (Peer(PeerId(1)), vec![1]),
            (EntityOwner(key(1)), vec![2]),
        ] {
            r.c(3).send_event(target, delivery, 11, b"fire").unwrap();
            r.tick();
            for n in 1..=3 {
                assert_eq!(
                    r.events(n).contains(&Event::EventReceived {
                        from_peer: PeerId(3),
                        event_id: 11,
                        delivery,
                        payload: b"fire".into()
                    }),
                    dest.contains(&n)
                );
            }
        }
    }
    r.link.inject(
        2,
        Wire::RelayEventDelivered {
            from_peer: PeerId(1),
            target: RelayEventTarget::Broadcast,
            delivery: RelayEventDelivery::Reliable,
            event_id: 1,
            payload: b"forged".into(),
        },
    );
    r.join(4);
    r.tick();
    assert_eq!(
        r.relay.drain_rejects()[0].error,
        RelayError::UnauthorizedPeer
    );
    assert!(
        !r.events(4)
            .iter()
            .any(|e| matches!(e, Event::EventReceived { .. }))
    );
}
#[test]
fn every_app_lane_and_backpressured_bulk_are_independent_of_grants() {
    let mut r = Room::new();
    r.register(Policy::ExclusiveLease);
    for lane in Lane::ALL {
        r.c(1)
            .send_app_message(lane, RelayAppTarget::Peer(PeerId(2)), b"hello")
            .unwrap();
        r.tick();
        assert_eq!(
            r.events(2),
            [Event::AppMessageReceived {
                from_peer: PeerId(1),
                lane,
                payload: b"hello".into()
            }]
        );
        assert!(r.events(3).is_empty());
    }
    let data: Vec<u8> = (0..1024 * 1024)
        .map(|n| ((n * 31) ^ (n >> 16)) as u8)
        .collect();
    let id = r
        .c(1)
        .begin_bulk_send(RelayAppTarget::Peer(PeerId(2)), data.clone())
        .unwrap();
    r.c(1).driver_mut().inner_mut().blocked = Some(Lane::ReliableBulk);
    assert_eq!(r.c(1).drive_bulk(2).unwrap(), 0);
    r.c(1).driver_mut().inner_mut().blocked = None;
    r.link.blocked = Some(Lane::ReliableBulk);
    assert_eq!(r.c(1).drive_bulk(3).unwrap(), 3);
    assert!(matches!(r.request(2), Decision::Granted { .. }));
    assert!(r.c(2).has_state_authority(key(1)));
    r.link.blocked = None;
    let count = r.c(1).drive_bulk(100).unwrap();
    assert!(count >= 14);
    r.tick();
    assert_eq!(
        r.events(2),
        [Event::BulkTransferCompleted {
            from_peer: PeerId(1),
            transfer_id: id,
            payload: data.into()
        }]
    );
    assert!(r.events(3).is_empty());
}
#[test]
fn same_transfer_id_from_different_senders_never_mixes_bytes() {
    let mut r = Room::new();
    for n in 2..=3 {
        assert_eq!(
            r.c(n)
                .begin_bulk_send(RelayAppTarget::SessionOwner, vec![n as u8; 131072])
                .unwrap(),
            1
        );
        r.c(n).drive_bulk(1).unwrap();
    }
    r.tick();
    assert!(r.events(1).is_empty());
    for n in 2..=3 {
        r.c(n).drive_bulk(8).unwrap();
    }
    r.tick();
    for n in 2..=3 {
        assert!(r.events(1).contains(&Event::BulkTransferCompleted {
            from_peer: PeerId(n),
            transfer_id: 1,
            payload: vec![n as u8; 131072].into()
        }));
    }
}
const A: PropertyKey = PropertyKey(1);
const B: PropertyKey = PropertyKey(2);
fn set(scope: PropertyScope, authority_epoch: u32, value: &'static [u8]) -> Wire {
    Wire::SetProperty {
        scope,
        key: A,
        authority_epoch,
        value: value.into(),
    }
}
#[test]
fn properties_follow_grant_epochs_and_despawn() {
    let mut r = Room::new();
    r.register(Policy::AllowOverride);
    let scope = PropertyScope::Entity(key(1));
    r.link.inject(2, set(PropertyScope::Room, 0, b"no"));
    r.link.inject(3, set(scope, 1, b"no"));
    r.tick();
    assert_eq!(r.relay.drain_rejects().len(), 2);
    r.request(2);
    r.c(2).set_entity_property(key(1), A, b"guest").unwrap();
    r.tick();
    r.request(3);
    r.link.inject(2, set(scope, 2, b"stale"));
    r.link.inject(1, set(scope, 2, b"stale"));
    r.tick();
    assert_eq!(
        r.relay
            .drain_rejects()
            .iter()
            .filter(|n| matches!(n.error, RelayError::StaleAuthorityEpoch { .. }))
            .count(),
        2
    );
    assert_eq!(r.relay.property(scope, A).unwrap().value, b"guest");
    r.c(1).set_entity_property(key(1), A, b"host").unwrap();
    r.tick();
    assert_eq!(r.c(2).property(scope, A).unwrap().value, b"host");
    r.c(3).remove_entity_property(key(1), A).unwrap();
    r.tick();
    assert!(matches!(
        r.events(2),
        [Event::PropertyRemoved { revision: 3, .. }]
    ));
    r.c(3).set_entity_property(key(1), B, b"bye").unwrap();
    r.tick();
    r.c(3).despawn_entity(key(1)).unwrap();
    r.tick();
    assert!(r.relay.property(scope, B).is_none());
    for n in 1..=3 {
        assert_eq!(r.c(n).entity_properties(key(1)).count(), 0);
    }
}
#[test]
fn paged_properties_replay_dirty_updates_and_removals_before_ready_and_migrate() {
    let mut r = Room::new();
    r.register(Policy::ExclusiveLease);
    let scope = PropertyScope::Entity(key(1));
    r.c(1).set_room_property(A, b"old").unwrap();
    r.c(1).set_room_property(B, b"remove").unwrap();
    r.c(1).set_entity_property(key(1), A, b"kept").unwrap();
    r.tick();
    r.join(4);
    r.page(4);
    assert_eq!(r.c(4).room_properties().count(), 2);
    assert!(matches!(
        r.c(4).state(),
        RelayClientState::Bootstrapping { .. }
    ));
    r.c(1).set_room_property(A, b"new").unwrap();
    r.c(1).remove_room_property(B).unwrap();
    r.page(1);
    assert!(matches!(
        r.events(4).last(),
        Some(Event::InitialStateReady {
            property_count: 2,
            ..
        })
    ));
    assert_eq!(
        r.c(4).property(PropertyScope::Room, A).unwrap().value,
        b"new"
    );
    assert!(r.c(4).property(PropertyScope::Room, B).is_none());
    assert_eq!(r.c(4).property(scope, A).unwrap().value, b"kept");
    r.leave(1);
    r.link.inject(2, set(PropertyScope::Room, 0, b"blocked"));
    r.tick();
    assert!(matches!(
        r.relay.drain_rejects()[0].error,
        RelayError::TopologyBarrierActive { .. }
    ));
    for n in 2..=4 {
        assert!(matches!(
            r.c(n).state(),
            RelayClientState::AwaitingBarrier { .. }
        ));
        let diag = r.c(n).sync_diagnostics();
        assert!(
            diag.topology_ack_sent
                && diag.awaiting_relay_ready
                && diag.resyncing
                && !diag.awaiting_local_ack
        );
    }
    r.tick();
    for n in 2..=4 {
        assert!(matches!(r.c(n).state(), RelayClientState::Ready { .. }));
        assert!(!r.c(n).sync_diagnostics().resyncing);
        assert_eq!(r.c(n).property(scope, A).unwrap().value, b"kept");
        assert_eq!(
            r.c(n).property(PropertyScope::Room, A).unwrap().value,
            b"new"
        );
    }
}
#[test]
fn property_limits_reject_atomically_and_updates_refund_previous_bytes() {
    let mut r = Room::configured(
        Default::default(),
        RelayServerConfig {
            max_room_properties: 1,
            max_properties_per_entity: 1,
            max_cached_property_bytes: 6,
            max_property_value_bytes: 100,
            ..Default::default()
        },
    );
    r.register(Policy::ExclusiveLease);
    r.c(1).set_room_property(A, b"1234").unwrap();
    r.c(1).set_room_property(B, b"x").unwrap();
    r.c(1).set_entity_property(key(1), A, b"abc").unwrap();
    r.tick();
    assert_eq!(r.relay.drain_rejects().len(), 2);
    r.c(1).set_room_property(A, b"12").unwrap();
    r.c(1).set_entity_property(key(1), A, b"abcd").unwrap();
    r.c(1).set_entity_property(key(1), B, b"").unwrap();
    r.c(1).set_room_property(A, vec![0; 101]).unwrap();
    r.tick();
    assert_eq!(r.relay.drain_rejects().len(), 2);
    assert_eq!(
        r.c(2).property(PropertyScope::Room, A).unwrap().value,
        b"12"
    );
    let mut r = Room::new();
    r.link.cap = Some(100);
    r.c(1).set_room_property(A, vec![1; 89]).unwrap();
    r.tick();
    assert_eq!(
        r.relay.drain_rejects()[0].error,
        RelayError::CapacityExceeded
    );
    assert!(r.relay.property(PropertyScope::Room, A).is_none());
}
#[test]
fn resync_discards_absent_keys_and_requires_exact_property_count() {
    let mut r = Room::new();
    r.c(1).set_room_property(A, b"gone").unwrap();
    r.tick();
    let client = r.c(2);
    let link = client.driver_mut().inner_mut();
    link.blocked = Some(Lane::ReliableOrdered);
    link.inject(
        2,
        Wire::TopologySync {
            topology_epoch: 2,
            local_peer_id: PeerId(2),
            session_owner: PeerId(2),
        },
    );
    let ready = |property_count| Wire::InitialStateReady {
        topology_epoch: 2,
        entity_count: 0,
        property_count,
        migrating: false,
    };
    link.inject(2, ready(1));
    let _ = client.poll(
        Timestamp::from_micros(10),
        PollBudget::default(),
        &mut vec![],
    );
    assert!(client.property(PropertyScope::Room, A).is_none());
    assert!(matches!(
        client.state(),
        RelayClientState::Bootstrapping { .. }
    ));
    assert!(client.sync_diagnostics().awaiting_local_ack);
    client.driver_mut().inner_mut().inject(2, ready(0));
    let _ = client.poll(
        Timestamp::from_micros(11),
        PollBudget::default(),
        &mut vec![],
    );
    assert!(matches!(
        client.state(),
        RelayClientState::AwaitingBarrier { .. }
    ));
    client.driver_mut().inner_mut().blocked = None;
    let _ = client.poll(
        Timestamp::from_micros(12),
        PollBudget::default(),
        &mut vec![],
    );
    assert!(matches!(client.state(), RelayClientState::Ready { .. }));
}
#[test]
fn policies_renew_override_and_reclaim_with_the_latest_pose() {
    let mut r = Room::new();
    r.register(Policy::SessionOwnerOnly);
    assert_eq!(r.request(2), Decision::Denied(Deny::PolicyForbidsTransfer));
    r.c(1)
        .set_entity_authority_policy(key(1), Policy::ExclusiveLease)
        .unwrap();
    r.tick();
    let Decision::Granted { binding, .. } = r.request(2) else {
        panic!()
    };
    assert_eq!(r.request(2), Decision::Renewed { binding });
    assert_eq!(r.request(3), Decision::Denied(Deny::HeldByAnotherPeer));
    r.c(1)
        .set_entity_authority_policy(key(1), Policy::AllowOverride)
        .unwrap();
    r.c(2)
        .send_state_update(key(1), [0.; 3], b"guest pose")
        .unwrap();
    r.link.blocked = Some(Lane::UnreliableFast);
    r.tick();
    r.link.blocked = None;
    assert!(r.c(3).latest_state(key(1)).is_none());
    let Decision::Granted { binding: next, .. } = r.request(3) else {
        panic!()
    };
    assert_eq!(next.authority_epoch, binding.authority_epoch + 1);
    assert_eq!(r.c(3).latest_state(key(1)).unwrap().payload, b"guest pose");
    assert!(matches!(
        r.events(3),
        [
            Event::AuthorityGranted { .. },
            Event::RemoteStateUpdated { .. },
            Event::LeaseDecided { .. }
        ]
    ));
    r.c(1)
        .set_entity_authority_policy(key(1), Policy::SessionOwnerOnly)
        .unwrap();
    r.tick();
    assert!(r.c(1).has_state_authority(key(1)));
    assert!(!r.c(3).has_state_authority(key(1)));
}
#[test]
fn approval_ids_are_unique_for_equal_request_ids_and_revalidate_the_owner() {
    let mut r = Room::new();
    r.register(Policy::OwnerApproval);
    r.c(1)
        .send_state_update(key(1), [0.; 3], b"verified")
        .unwrap();
    r.link.blocked = Some(Lane::UnreliableFast);
    r.tick();
    r.link.blocked = None;
    for n in 2..=3 {
        assert_eq!(r.c(n).request_lease(key(1), 1).unwrap(), 1);
    }
    r.tick();
    for n in 2..=3 {
        assert_eq!(
            r.decision(n, 1),
            Decision::PendingApproval { owner: PeerId(1) }
        );
    }
    let first = r.token(1, 2);
    let second = r.token(1, 3);
    assert_ne!(first, second);
    r.c(3).respond_lease_approval(first, true).unwrap();
    r.tick();
    assert_eq!(
        r.relay.drain_rejects()[0].error,
        RelayError::UnauthorizedPeer
    );
    r.c(1).respond_lease_approval(first, true).unwrap();
    r.tick();
    assert!(matches!(r.decision(2, 1), Decision::Granted { .. }));
    assert_eq!(r.c(2).latest_state(key(1)).unwrap().payload, b"verified");
    assert_eq!(r.decision(3, 1), Decision::Denied(Deny::OwnerChanged));
    r.c(1).respond_lease_approval(second, true).unwrap();
    r.tick();
    assert!(r.c(2).has_state_authority(key(1)));
    assert_eq!(r.request(3), Decision::PendingApproval { owner: PeerId(2) });
    let token = r.token(2, 3);
    r.c(2).respond_lease_approval(token, false).unwrap();
    r.tick();
    assert_eq!(r.decision(3, 2), Decision::Denied(Deny::OwnerDenied));
}
#[test]
fn approval_timeout_capacity_despawn_and_migration_always_finish_requests() {
    let mut r = Room::configured(
        RelayConfig {
            max_pending_lease_approvals: 1,
            lease_approval_timeout_us: 10,
            ..Default::default()
        },
        Default::default(),
    );
    r.register(Policy::OwnerApproval);
    assert!(matches!(r.request(2), Decision::PendingApproval { .. }));
    let token = r.token(1, 2);
    assert_eq!(r.request(3), Decision::Denied(Deny::CapacityExceeded));
    r.time += 8;
    r.c(1).respond_lease_approval(token, true).unwrap();
    r.tick();
    assert_eq!(r.decision(2, 1), Decision::Denied(Deny::ApprovalTimedOut));
    assert!(r.c(1).has_state_authority(key(1)));
    r.request(2);
    r.c(1).despawn_entity(key(1)).unwrap();
    r.tick();
    assert_eq!(r.decision(2, 2), Decision::Denied(Deny::OwnerChanged));
    let mut r = Room::new();
    r.register(Policy::OwnerApproval);
    r.request(2);
    r.leave(1);
    r.tick();
    assert!(matches!(
        r.events(2).last(),
        Some(Event::InitialStateReady { .. })
    ));
    r.link.inject(
        3,
        Wire::RequestGuestLease {
            request_id: 10,
            entity: key(1),
            hop_depth: 0,
        },
    );
    r.tick();
    assert_eq!(r.decision(2, 1), Decision::Denied(Deny::BarrierActive));
    assert_eq!(r.decision(3, 10), Decision::Denied(Deny::BarrierActive));
}
#[test]
fn cooperative_configuration_and_trusted_parent_chain_bound_hops() {
    let mut config = RelayConfig::cooperative();
    config.max_island_hops = 1;
    let mut table = config.build_authority_table(PeerId(1)).unwrap();
    table.join_peer(PeerId(2), BeforeFrame(0));
    for i in 1..=3 {
        table
            .register_entity(key(i), PeerId(1), BeforeFrame(0), None, Timestamp::ZERO)
            .unwrap();
    }
    table
        .set_entity_parent(key(3), Some(key(2)), PeerId(1))
        .unwrap();
    table
        .set_entity_parent(key(2), Some(key(1)), PeerId(1))
        .unwrap();
    assert_eq!(
        table.set_entity_parent(key(1), Some(key(3)), PeerId(1)),
        Err(RelayError::PayloadInvalid)
    );
    assert_eq!(
        table.set_entity_parent(key(3), None, PeerId(2)),
        Err(RelayError::UnauthorizedPeer)
    );
    let request = |t: &mut RelayAuthorityTable, i| {
        t.request_guest_island_lease(key(i), PeerId(2), 0, BeforeFrame(1), Timestamp::ZERO)
    };
    request(&mut table, 1).unwrap();
    assert_eq!(
        request(&mut table, 3),
        Err(RelayError::IslandHopLimitExceeded)
    );
    request(&mut table, 2).unwrap();
    assert_eq!(table.lease(key(1)).unwrap().island_hop, 0);
    assert_eq!(table.lease(key(2)).unwrap().island_hop, 1);
    assert_eq!(
        request(&mut table, 3),
        Err(RelayError::IslandHopLimitExceeded)
    );
}
#[test]
fn approval_rechecks_quota_and_hop_depth_on_commit() {
    let mut r = Room::configured(
        RelayConfig {
            max_guest_entities_per_peer: 1,
            max_island_hops: 1,
            ..Default::default()
        },
        Default::default(),
    );
    r.register(Policy::OwnerApproval);
    for n in 2..=3 {
        r.c(1).register_entity(key(n), [0.; 3]).unwrap();
    }
    r.tick();
    r.request(2);
    let token = r.token(1, 2);
    r.relay
        .set_entity_parent(key(1), Some(key(2)), PeerId(1))
        .unwrap();
    r.relay
        .set_entity_parent(key(2), Some(key(3)), PeerId(1))
        .unwrap();
    r.c(1).respond_lease_approval(token, true).unwrap();
    r.tick();
    assert_eq!(r.decision(2, 1), Decision::Denied(Deny::HopLimitExceeded));
    r.relay.set_entity_parent(key(1), None, PeerId(1)).unwrap();
    r.request(2);
    let token = r.token(1, 2);
    r.c(2).request_lease(key(2), 0).unwrap();
    r.tick();
    r.c(1).respond_lease_approval(token, true).unwrap();
    r.tick();
    assert_eq!(r.decision(2, 2), Decision::Denied(Deny::QuotaExceeded));
}
#[test]
fn reserved_ids_invalid_tags_and_lane_spoofing_fail_closed() {
    assert_eq!(
        encode_relay_message(&command(0, CommandTarget::SessionOwner)),
        Err(RelayError::Malformed)
    );
    for msg in [
        command(1, CommandTarget::SessionOwner),
        Wire::RequestGuestLease {
            request_id: 1,
            entity: key(1),
            hop_depth: 0,
        },
        Wire::LeaseApprovalResponse {
            request_id: 1,
            approve: true,
        },
    ] {
        let mut raw = encode_relay_message(&msg).unwrap();
        raw[1..5].fill(0);
        assert_eq!(decode_relay_message(&raw), Err(RelayError::Malformed));
    }
    let mut raw = encode_relay_message(&Wire::LeaseApprovalResponse {
        request_id: 1,
        approve: true,
    })
    .unwrap();
    *raw.last_mut().unwrap() = 2;
    assert_eq!(decode_relay_message(&raw), Err(RelayError::Malformed));
    let mut r = Room::configured(
        Default::default(),
        RelayServerConfig {
            max_app_message_bytes: 3,
            ..Default::default()
        },
    );
    r.link.inject(2, command(1, CommandTarget::SessionOwner));
    if let Some(TransportEvent::Message(m)) = r.link.input.last_mut() {
        m.lane = Lane::ReliableOrdered;
    }
    r.c(2)
        .send_app_message(Lane::ReliableBulk, RelayAppTarget::SessionOwner, b"four")
        .unwrap();
    r.tick();
    assert!(r.events(1).is_empty());
    assert_eq!(r.relay.drain_rejects().len(), 2);
}

#[test]
fn pre_live_requests_cannot_take_authority_or_receive_transients() {
    let mut r = Room::new();
    r.register(Policy::AllowOverride);
    r.join(4);
    r.link.inject(
        4,
        Wire::RequestGuestLease {
            request_id: 1,
            entity: key(1),
            hop_depth: 0,
        },
    );
    r.c(1)
        .send_event(
            RelayEventTarget::Broadcast,
            RelayEventDelivery::Reliable,
            1,
            b"now",
        )
        .unwrap();
    r.page(1);
    assert!(matches!(
        r.events(4),
        [Event::Connected, Event::TopologySynced { .. }]
    ));
    assert!(
        !r.events(4)
            .iter()
            .any(|e| matches!(e, Event::EventReceived { .. }))
    );
    r.tick();
    assert!(matches!(
        r.events(4).last(),
        Some(Event::InitialStateReady { .. })
    ));
    r.tick();
    assert_eq!(r.decision(4, 1), Decision::Denied(Deny::Unauthorized));
    assert!(r.c(1).has_state_authority(key(1)));
}
#[test]
fn entity_inserted_behind_cursor_precedes_its_properties() {
    let mut r = Room::new();
    r.c(1).register_entity(key(2), [0.; 3]).unwrap();
    r.tick();
    r.join(4);
    r.page(2);
    r.c(1).register_entity(key(1), [0.; 3]).unwrap();
    r.link.inject(
        1,
        Wire::RegisterEntity {
            entity: key(3),
            position_m: [0.; 3],
        },
    );
    r.c(1).register_entity(key(4), [0.; 3]).unwrap();
    r.page(1);
    r.c(1).set_entity_property(key(1), A, b"value").unwrap();
    r.tick();
    let events = r.events(4);
    let grant = events
        .iter()
        .position(|e| matches!(e,Event::AuthorityGranted{binding} if binding.entity==key(1)))
        .unwrap();
    let update = events
        .iter()
        .position(|e| matches!(e, Event::PropertyUpdated(_)))
        .unwrap();
    assert!(grant < update);
    assert!(matches!(
        events.last(),
        Some(Event::InitialStateReady {
            property_count: 1,
            entity_count: 4,
            ..
        })
    ));
}
#[test]
fn reliable_retries_preserve_order_and_unreliable_frames_are_never_retried() {
    let mut r = Room::new();
    for lane in Lane::ALL {
        r.link.blocked = Some(lane);
        for i in 0..2 {
            r.c(1)
                .send_app_message(lane, RelayAppTarget::BroadcastExceptSelf, vec![i])
                .unwrap();
        }
        r.tick();
        assert!(r.events(2).is_empty());
        r.link.blocked = None;
        r.tick();
        for n in [2, 3] {
            if lane.is_reliable() {
                assert_eq!(
                    r.events(n),
                    [0, 1].map(|i| Event::AppMessageReceived {
                        from_peer: PeerId(1),
                        lane,
                        payload: vec![i].into()
                    })
                );
            } else {
                assert!(r.events(n).is_empty());
            }
        }
    }
}
#[test]
fn bulk_limit_is_inclusive_and_adapts_to_reduced_chunk_budget() {
    let mut r = Room::new();
    let target = RelayAppTarget::Peer(PeerId(3));
    let len = 4 * 1024 * 1024;
    assert!(matches!(
        r.c(2).begin_bulk_send(target, vec![0; len + 1]),
        Err(RelayError::Bulk(_))
    ));
    let id = r.c(2).begin_bulk_send(target, vec![7; len]).unwrap();
    assert_eq!(r.c(2).drive_bulk(1).unwrap(), 1);
    r.tick();
    r.c(2).driver_mut().inner_mut().cap = Some(32768);
    for _ in 0..16 {
        r.c(2).drive_bulk(8).unwrap();
        r.tick();
    }
    assert_eq!(
        r.events(3),
        [Event::BulkTransferCompleted {
            from_peer: PeerId(2),
            transfer_id: id,
            payload: vec![7; len].into()
        }]
    );
}

#[test]
fn command_retries_preserve_original_and_check_cached_identity_and_limits() {
    let mut r = Room::new();
    let target = CommandTarget::SessionOwner;
    r.link.inject(2, command(9, target));
    r.link.inject(2, command(9, target));
    r.tick();
    r.failed(2, 9, Fail::DuplicateInFlight);
    let delivered_id = match r.events(1) {
        [Event::CommandReceived { request_id, .. }] => *request_id,
        other => panic!("expected 1 CommandReceived, got {other:?}"),
    };
    r.c(1)
        .respond_command(PeerId(2), delivered_id, 200, vec![1; 200])
        .unwrap();
    r.tick();
    let original = r.events(2).to_vec();
    assert!(matches!(
        original.as_slice(),
        [Event::CommandResponseReceived {
            outcome: CommandOutcome::Replied { .. },
            ..
        }]
    ));
    for (dest, command_id, payload) in [
        (CommandTarget::EntityOwner(key(1)), 7, b"once"),
        (target, 8, b"once"),
        (target, 7, b"else"),
    ] {
        r.link.inject(
            2,
            Wire::RelayCommand {
                request_id: 9,
                target: dest,
                command_id,
                payload: payload.into(),
            },
        );
        r.tick();
        r.failed(2, 9, Fail::Unauthorized);
        assert!(r.events(1).is_empty());
    }
    r.link.cap = Some(128);
    r.link.inject(2, command(9, target));
    r.tick();
    r.failed(2, 9, Fail::CapacityExceeded);
    r.link.cap = None;
    r.link.inject(2, command(9, target));
    r.tick();
    assert_eq!(r.events(2), original);
}

#[test]
fn entity_commands_reject_session_owner_and_stale_guest_replies() {
    let mut r = Room::new();
    r.register(Policy::AllowOverride);
    r.request(2);
    r.link
        .inject(3, command(1, CommandTarget::EntityOwner(key(1))));
    r.tick();
    r.c(1)
        .respond_command(PeerId(3), 1, 0, b"wrong owner")
        .unwrap();
    r.tick();
    assert_eq!(
        r.relay.drain_rejects()[0].error,
        RelayError::UnauthorizedPeer
    );
    assert!(r.events(3).is_empty());
    r.c(2).release_authority(key(1)).unwrap();
    r.c(2)
        .respond_command(PeerId(3), 1, 0, b"too late")
        .unwrap();
    r.tick();
    r.failed(3, 1, Fail::TopologyChanged);
    assert_eq!(
        r.relay.drain_rejects()[0].error,
        RelayError::UnauthorizedPeer
    );
}

#[test]
fn invalidation_purges_only_stale_deliveries_under_backpressure() {
    for despawn in [false, true] {
        let mut r = Room::new();
        r.register(Policy::AllowOverride);
        r.link.blocked = Some(Lane::ReliableOrderedGameplay);
        r.link
            .inject(3, command(1, CommandTarget::EntityOwner(key(1))));
        r.link.inject(3, command(2, CommandTarget::SessionOwner));
        r.tick();
        let reason = if despawn {
            r.c(1).despawn_entity(key(1)).unwrap();
            Fail::UnknownEntity
        } else {
            r.c(2).request_lease(key(1), 0).unwrap();
            Fail::TopologyChanged
        };
        r.tick();
        r.link.blocked = None;
        r.tick();
        assert!(matches!(
            r.events(1),
            [Event::CommandReceived { request_id: 2, .. }]
        ));
        r.failed(3, 1, reason);
    }
}

#[test]
fn command_deadlines_wake_in_order_and_retire_blocked_deliveries() {
    let mut r = Room::configured(
        Default::default(),
        RelayServerConfig {
            command_timeout_us: 10,
            ..Default::default()
        },
    );
    r.link.blocked = Some(Lane::ReliableOrderedGameplay);
    r.link.inject(2, command(1, CommandTarget::SessionOwner));
    let first = r.time + 11;
    assert_eq!(
        r.poll_page(64).next_wakeup,
        Some(Timestamp::from_micros(first))
    );
    r.link.inject(2, command(2, CommandTarget::SessionOwner));
    assert_eq!(
        r.poll_page(64).next_wakeup,
        Some(Timestamp::from_micros(first))
    );
    r.time = first - 1;
    r.link.blocked = None;
    assert_eq!(
        r.poll_page(64).next_wakeup,
        Some(Timestamp::from_micros(first + 1))
    );
    r.failed(2, 1, Fail::TimedOut);
    assert!(matches!(
        r.events(1),
        [Event::CommandReceived { request_id: 2, .. }]
    ));
    r.c(1).respond_command(PeerId(2), 2, 0, b"late").unwrap();
    assert_eq!(r.poll_page(64).next_wakeup, None);
    r.failed(2, 2, Fail::TimedOut);
    assert_eq!(
        r.relay.drain_rejects()[0].error,
        RelayError::UnauthorizedPeer
    );
}

#[test]
fn retained_application_and_denial_wait_for_failover_snapshot() {
    let mut r = Room::new();
    r.register(Policy::OwnerApproval);
    r.request(2);
    r.link.blocked = Some(Lane::ReliableOrdered);
    r.c(3)
        .send_app_message(
            Lane::ReliableOrdered,
            RelayAppTarget::Peer(PeerId(2)),
            b"kept",
        )
        .unwrap();
    r.tick();
    r.link.blocked = None;
    r.leave(1);
    // With no retry budget the old FIFO head is still pending at migration.
    r.page(0);
    assert!(r.events(2).is_empty());
    r.tick();
    assert!(matches!(
        r.events(2),
        [
            Event::TopologySynced { .. },
            Event::AuthorityGranted { .. },
            Event::InitialStateReady { .. }
        ]
    ));
    r.tick();
    assert!(matches!(
        r.events(2),
        [
            Event::AppMessageReceived { .. },
            Event::LeaseDecided {
                outcome: Decision::Denied(Deny::BarrierActive),
                ..
            },
            Event::TopologyReady { .. }
        ]
    ));
}

#[test]
fn syncing_owner_cannot_mutate_authority_or_state() {
    let mut r = Room::new();
    r.register(Policy::AllowOverride);
    r.leave(1);
    let entity = key(1);
    let attempts = [
        Wire::RegisterEntity {
            entity: key(2),
            position_m: [0.; 3],
        },
        Wire::RegisterEntityWithPolicy {
            entity: key(3),
            position_m: [0.; 3],
            policy: Policy::AllowOverride,
        },
        Wire::SetEntityAuthorityPolicy {
            entity,
            policy: Policy::OwnerApproval,
        },
        Wire::EntityDespawn {
            entity,
            authority_epoch: 2,
        },
        Wire::AuthorizeTeleport { entity },
        Wire::ReleaseAuthority {
            entity,
            authority_epoch: 2,
        },
        Wire::StateUpdate {
            entity,
            authority_epoch: 2,
            state_seq: 1,
            teleport_epoch: 0,
            position_m: [0.; 3],
            payload: b"x".into(),
        },
        Wire::SetEntityParent {
            entity,
            parent: None,
        },
        Wire::CollaboratorPull {
            entity,
            pull_xyz: [1.; 3],
            ttl_ticks: 1,
        },
    ];
    let count = attempts.len();
    for msg in attempts {
        r.link.inject(2, msg);
    }
    r.tick();
    let rejects = r.relay.drain_rejects();
    assert_eq!(rejects.len(), count);
    assert!(rejects.iter().all(|r| r.error == RelayError::NotReady));
    assert_eq!(r.relay.authority().leases().len(), 1);
    assert!(r.relay.latest_state(entity).is_none());
    // Snapshots are done, but the client ACKs are still in transit.
    r.link.inject(
        3,
        Wire::RelayEvent {
            target: RelayEventTarget::EntityOwner(entity),
            delivery: RelayEventDelivery::Reliable,
            event_id: 1,
            payload: b"x".into(),
        },
    );
    r.tick();
    assert!(matches!(
        r.relay.drain_rejects()[0].error,
        RelayError::TopologyBarrierActive { .. }
    ));
    assert!(
        !r.events(2)
            .iter()
            .any(|e| matches!(e, Event::EventReceived { .. }))
    );
}

#[test]
fn approval_limits_reserve_space_for_other_requesters_and_reject_duplicates() {
    let mut r = Room::configured(
        RelayConfig {
            max_guest_entities_per_peer: 1,
            max_pending_lease_approvals: 10,
            ..Default::default()
        },
        Default::default(),
    );
    for n in 1..=5 {
        r.c(1)
            .register_entity_with_policy(key(n), [0.; 3], Policy::OwnerApproval)
            .unwrap();
    }
    r.tick();
    let request = |request_id, n| Wire::RequestGuestLease {
        request_id,
        entity: key(n),
        hop_depth: 0,
    };
    r.link.inject(2, request(1, 1));
    r.tick();
    let token = r.token(1, 2);
    r.link.inject(2, request(1, 2));
    r.link.inject(2, request(6, 1));
    r.tick();
    assert!(r.events(1).is_empty());
    for id in [1, 6] {
        assert_eq!(r.decision(2, id), Decision::Denied(Deny::CapacityExceeded));
    }
    for n in 2..=5 {
        r.link.inject(2, request(n, u64::from(n)));
    }
    r.link.inject(3, request(1, 5));
    r.tick();
    assert_eq!(r.events(1).len(), 4);
    assert_eq!(r.decision(2, 5), Decision::Denied(Deny::CapacityExceeded));
    assert_eq!(
        r.decision(3, 1),
        Decision::PendingApproval { owner: PeerId(1) }
    );
    r.c(1).respond_lease_approval(token, true).unwrap();
    r.tick();
    assert!(matches!(r.decision(2, 1), Decision::Granted { .. }));
}

#[test]
fn absent_removals_emit_no_wire_frames_or_revision_gaps_even_at_zero_capacity() {
    for cap in [0, 1] {
        let mut r = Room::configured(
            Default::default(),
            RelayServerConfig {
                max_room_properties: cap,
                ..Default::default()
            },
        );
        r.join(4);
        r.page(1);
        for _ in 0..3 {
            r.c(1).remove_room_property(A).unwrap();
        }
        // Inspect the raw relay output since clients also ignore unknown removals.
        let mut frames = std::mem::take(&mut r.c(1).driver_mut().inner_mut().output);
        r.link.input.append(&mut frames);
        let _ = r.relay.tick(
            &mut r.link,
            Timestamp::from_micros(r.time),
            BeforeFrame(r.time),
            PollBudget::default(),
        );
        assert!(r.link.output.iter().all(|e| matches!(e, TransportEvent::Message(m) if m.session == sid(4) && matches!(decode_relay_message(&m.payload), Ok(Wire::InitialStateReady { .. })))));
        assert_eq!(r.link.output.len(), 1);
        assert!(r.relay.drain_rejects().is_empty());
        if cap > 0 {
            r.c(1).set_room_property(A, b"value").unwrap();
            r.tick();
            assert_eq!(
                r.relay.property(PropertyScope::Room, A).unwrap().revision,
                1
            );
            r.c(1).remove_room_property(A).unwrap();
            r.c(1).remove_room_property(A).unwrap();
            r.c(1).set_room_property(A, b"new").unwrap();
            r.tick();
            assert_eq!(
                r.relay.property(PropertyScope::Room, A).unwrap().revision,
                3
            );
        }
    }
}

#[test]
fn parent_links_roundtrip_and_only_live_session_owner_can_update_them() {
    let mut r = Room::configured(
        RelayConfig {
            max_island_hops: 1,
            ..Default::default()
        },
        Default::default(),
    );
    for n in 1..=3 {
        r.c(1).register_entity(key(n), [0.; 3]).unwrap();
    }
    r.tick();
    r.c(1).set_entity_parent(key(2), Some(key(1))).unwrap();
    r.c(1).set_entity_parent(key(3), Some(key(2))).unwrap();
    r.tick();
    let detach = Wire::SetEntityParent {
        entity: key(3),
        parent: None,
    };
    let mut bytes = encode_relay_message(&detach).unwrap();
    *bytes.last_mut().unwrap() = 2;
    assert_eq!(decode_relay_message(&bytes), Err(RelayError::Malformed));
    assert_eq!(
        r.c(2).set_entity_parent(key(3), None),
        Err(RelayError::UnauthorizedPeer)
    );
    r.link.inject(2, detach);
    let id = r.c(2).request_lease(key(3), 0).unwrap();
    r.tick();
    assert_eq!(
        r.relay.drain_rejects()[0].error,
        RelayError::UnauthorizedPeer
    );
    assert_eq!(r.decision(2, id), Decision::Denied(Deny::HopLimitExceeded));
    r.c(1).set_entity_parent(key(3), None).unwrap();
    let id = r.c(2).request_lease(key(3), 0).unwrap();
    r.tick();
    assert!(matches!(r.decision(2, id), Decision::Granted { .. }));
}

#[test]
fn fanout_skips_only_oversized_recipients_and_unicast_counts_origin_bytes() {
    for (lane, delivery) in [
        (Lane::ReliableOrderedGameplay, RelayEventDelivery::Reliable),
        (Lane::UnreliableFast, RelayEventDelivery::Unreliable),
    ] {
        let mut r = Room::new();
        let event = |target| Wire::RelayEvent {
            target,
            delivery,
            event_id: 42,
            payload: vec![3; 128].into(),
        };
        let cap = encode_relay_message(&event(RelayEventTarget::BroadcastExceptSelf))
            .unwrap()
            .len();
        let small = PayloadLimits {
            max_unreliable_payload: cap,
            max_reliable_message: cap,
            ..limits()
        };
        r.link.peer_limits.insert(sid(2), small);
        r.link
            .inject(1, event(RelayEventTarget::BroadcastExceptSelf));
        r.tick();
        assert!(r.events(1).is_empty() && r.events(2).is_empty());
        assert!(matches!(
            r.events(3),
            [Event::EventReceived { event_id: 42, .. }]
        ));
        assert_eq!(
            r.relay.drain_rejects()[0].error,
            RelayError::CapacityExceeded
        );
        let unicast = event(RelayEventTarget::Peer(PeerId(2)));
        let wire = encode_relay_message(&unicast).unwrap().len();
        r.link.peer_limits.remove(&sid(2));
        for extra in [3, 4] {
            let limits = PayloadLimits {
                max_reliable_message: wire + extra,
                max_unreliable_payload: wire + extra,
                ..limits()
            };
            r.link.input.push(TransportEvent::PayloadLimitsChanged {
                session: sid(2),
                limits,
            });
            r.link.inject(1, unicast.clone());
            r.tick();
            assert_eq!(r.events(2).len(), usize::from(extra == 4), "{lane:?}");
            assert_eq!(r.relay.drain_rejects().len(), usize::from(extra == 3));
        }
    }
}

#[test]
fn resync_aborts_senders_without_repeating_unchanged_grants_or_teleports() {
    let mut r = Room::new();
    r.register(Policy::ExclusiveLease);
    r.c(1).authorize_teleport(key(1)).unwrap();
    r.tick();
    let c = r.c(3);
    let binding = c.lease(key(1)).unwrap();
    let a = c
        .begin_bulk_send(RelayAppTarget::SessionOwner, vec![0; 131072])
        .unwrap();
    let b = c
        .begin_bulk_send(RelayAppTarget::Peer(PeerId(2)), vec![1; 131072])
        .unwrap();
    assert_eq!(c.drive_bulk(2).unwrap(), 2);
    let link = c.driver_mut().inner_mut();
    link.inject(
        3,
        Wire::EntityDespawned {
            entity: key(9),
            authority_epoch: 1,
        },
    );
    link.inject(
        3,
        Wire::TopologySync {
            topology_epoch: 2,
            local_peer_id: PeerId(3),
            session_owner: PeerId(2),
        },
    );
    link.inject(
        3,
        Wire::EntitySnapshot {
            binding,
            teleport_epoch: 1,
            latest_state: None,
        },
    );
    link.inject(
        3,
        Wire::InitialStateReady {
            topology_epoch: 2,
            entity_count: 1,
            property_count: 0,
            migrating: false,
        },
    );
    let mut events = Vec::new();
    let outcome = c.poll(
        Timestamp::from_micros(10),
        PollBudget::default(),
        &mut events,
    );
    assert!(!outcome.has_pending_work);
    assert!(
        matches!(events.as_slice(), [Event::BulkTransferAborted { transfer_id: x }, Event::BulkTransferAborted { transfer_id: y }, Event::TopologySynced { .. }, Event::InitialStateReady { .. }, Event::TopologyReady { .. }] if (*x,*y)==(a,b))
    );
    assert_eq!(c.lease(key(1)), Some(binding));
    assert_eq!(c.teleport_epoch(key(1)), 1);
    assert_eq!(c.drive_bulk(10).unwrap(), 0);
}

#[test]
fn failed_bulk_replan_and_manual_cancellation_leave_next_sender_runnable() {
    let mut r = Room::new();
    let c = r.c(2);
    let target = RelayAppTarget::SessionOwner;
    let large = c.begin_bulk_send(target, vec![7; 4 * 1024 * 1024]).unwrap();
    let cancelled = c.begin_bulk_send(target, b"cancel").unwrap();
    let small = c.begin_bulk_send(target, b"ok").unwrap();
    assert!(c.cancel_bulk_send(cancelled));
    assert!(!c.cancel_bulk_send(cancelled));
    c.driver_mut().inner_mut().cap = Some(32);
    assert_eq!(
        c.drive_bulk(1),
        Err(RelayError::Bulk(reelback_core::BulkError::TooManyChunks))
    );
    assert!(!c.cancel_bulk_send(large));
    assert_eq!(c.drive_bulk(2).unwrap(), 1);
    r.tick();
    assert_eq!(
        r.events(1),
        [Event::BulkTransferCompleted {
            from_peer: PeerId(2),
            transfer_id: small,
            payload: b"ok".into()
        }]
    );
}

#[test]
fn receiver_eviction_preserves_active_and_recent_peers_and_ignores_invalid_newcomers() {
    use reelback_core::{BulkChunkSender, BulkSenderConfig};
    let mut r = Room::new();
    let c = r.c(1);
    let one = BulkChunkSender::new(1, b"ok", BulkSenderConfig::default())
        .unwrap()
        .peek_next_frame_payload(None)
        .unwrap();
    let mut two = BulkChunkSender::new(
        1,
        vec![9; 20],
        BulkSenderConfig {
            max_chunk_wire_bytes: 28,
            ..Default::default()
        },
    )
    .unwrap();
    let mut ingest = |n, payload, now| {
        c.driver_mut().inner_mut().inject(
            1,
            Wire::BulkChunkDelivered {
                from_peer: PeerId(n),
                payload,
            },
        );
        let mut events = Vec::new();
        let _ = c.poll(
            Timestamp::from_micros(now),
            PollBudget::default(),
            &mut events,
        );
        events
    };
    assert!(ingest(2, two.peek_next_frame_payload(None).unwrap(), 4).is_empty());
    two.advance();
    for n in 3..=17 {
        assert_eq!(ingest(n, one.clone(), u64::from(n) + 2).len(), 1);
    }
    assert!(ingest(18, b"invalid".into(), 20).is_empty());
    // A malformed frame must not evict peer 3 and erase its dedup history.
    assert!(ingest(3, one.clone(), 21).is_empty());
    assert_eq!(ingest(18, one.clone(), 22).len(), 1);
    assert!(ingest(3, one.clone(), 23).is_empty());
    assert_eq!(ingest(4, one, 24).len(), 1);
    assert_eq!(
        ingest(2, two.peek_next_frame_payload(None).unwrap(), 25),
        [Event::BulkTransferCompleted {
            from_peer: PeerId(2),
            transfer_id: 1,
            payload: vec![9; 20].into()
        }]
    );
}

#[test]
fn full_bulk_transfer_survives_backpressure_with_eight_kib_frames() {
    let mut r = Room::new();
    let payload = vec![42; 4 * 1024 * 1024];
    let c = r.c(2);
    c.driver_mut().inner_mut().cap = Some(8192);
    let transfer_id = c
        .begin_bulk_send(RelayAppTarget::SessionOwner, payload.clone())
        .unwrap();
    let count = c.drive_bulk(1024).unwrap();
    assert_eq!(count, 514);
    r.link.blocked = Some(Lane::ReliableBulk);
    assert!(r.poll_page(1024).has_pending_work);
    assert!(r.events(1).is_empty());
    r.link.blocked = None;
    assert!(!r.poll_page(1024).has_pending_work);
    assert_eq!(
        r.events(1),
        [Event::BulkTransferCompleted {
            from_peer: PeerId(2),
            transfer_id,
            payload: payload.into()
        }]
    );
}

#[test]
fn disconnected_senders_lose_only_their_own_pending_bulk_chunks() {
    let mut r = Room::new();
    for n in [2, 3] {
        r.c(n)
            .begin_bulk_send(RelayAppTarget::SessionOwner, b"queued")
            .unwrap();
        r.c(n).drive_bulk(1).unwrap();
    }
    r.link.blocked = Some(Lane::ReliableBulk);
    r.tick();
    r.leave(2);
    r.tick();
    r.link.blocked = None;
    r.tick();
    assert!(matches!(
        r.events(1),
        [Event::BulkTransferCompleted {
            from_peer: PeerId(3),
            ..
        }]
    ));
}

#[test]
fn data_queue_enforces_byte_cap_before_bulk_frame_cap() {
    let mut r = Room::new();
    r.link.blocked = Some(Lane::ReliableBulk);
    for _ in 0..128 {
        r.link.inject(
            1,
            Wire::BulkChunk {
                target: RelayAppTarget::Peer(PeerId(3)),
                payload: vec![0; 65536 - 5].into(),
            },
        );
    }
    r.tick();
    assert!(r.c(3).is_connected());
    r.c(1)
        .send_app_message(
            Lane::ReliableBulk,
            RelayAppTarget::Peer(PeerId(3)),
            b"overflow",
        )
        .unwrap();
    r.tick();
    assert!(!r.c(3).is_connected());
    assert!(r.c(2).is_connected());
}

#[test]
fn control_failure_stops_pending_data_writes_in_the_same_tick() {
    let mut r = Room::new();
    let target = RelayAppTarget::Peer(PeerId(3));
    for lane in [Lane::ReliableUnordered, Lane::ReliableOrdered] {
        r.link.blocked = Some(lane);
        r.c(1).send_app_message(lane, target, b"blocked").unwrap();
        r.page(0);
    }
    r.link.blocked = None;
    r.link.fail_control = Some(sid(3));
    r.tick();
    assert!(matches!(r.events(3), [Event::Disconnected { .. }]));
}

#[test]
fn reparenting_ancestor_recalculates_live_hop_depth_and_oversized_command_does_not_cache() {
    use reelback_relay::{RelayAuthorityTable, RelayConfig};
    // 1. Reparenting B under A prevents guest leasing C under B when max_island_hops == 1.
    let mut cfg = RelayConfig::cooperative();
    cfg.max_island_hops = 1;
    let mut table = RelayAuthorityTable::new(cfg, PeerId(1)).unwrap();
    table.join_peer(PeerId(2), BeforeFrame::ZERO);
    for id in [1u64, 2, 3] {
        table
            .register_entity(key(id), PeerId(1), BeforeFrame::ZERO, None, Timestamp::ZERO)
            .unwrap();
    }
    table
        .request_guest_island_lease(key(2), PeerId(2), 0, BeforeFrame(1), Timestamp::ZERO)
        .unwrap();
    table
        .set_entity_parent(key(2), Some(key(1)), PeerId(1))
        .unwrap();
    table
        .set_entity_parent(key(3), Some(key(2)), PeerId(1))
        .unwrap();
    // Renew B: updates stored island_hop from 0 to 1.
    table
        .request_guest_island_lease(
            key(2),
            PeerId(2),
            0,
            BeforeFrame(2),
            Timestamp::from_micros(10),
        )
        .unwrap();
    assert_eq!(table.lease(key(2)).unwrap().island_hop, 1);
    // Requesting C must see live chain C -> B -> A (depth 2 > 1).
    assert_eq!(
        table.request_guest_island_lease(
            key(3),
            PeerId(2),
            0,
            BeforeFrame(3),
            Timestamp::from_micros(20)
        ),
        Err(RelayError::IslandHopLimitExceeded)
    );

    // 2. Oversized command returns CapacityExceeded without caching payload for request_id 77.
    let mut r = Room::configured(
        RelayConfig::cooperative(),
        RelayServerConfig {
            max_app_message_bytes: 8,
            ..Default::default()
        },
    );
    r.link.inject(
        2,
        Wire::RelayCommand {
            request_id: 77,
            target: CommandTarget::SessionOwner,
            command_id: 1,
            payload: vec![0xAA; 16].into(),
        },
    );
    r.tick();
    assert_eq!(
        r.events(2),
        [Event::CommandResponseReceived {
            request_id: 77,
            responder: PeerId::SERVER,
            outcome: CommandOutcome::Failed(CommandFailReason::CapacityExceeded),
        }]
    );
    // Reusing request_id 77 with a valid small payload succeeds because oversized request wasn't cached!
    r.link.inject(
        2,
        Wire::RelayCommand {
            request_id: 77,
            target: CommandTarget::SessionOwner,
            command_id: 1,
            payload: b"ok".into(),
        },
    );
    r.tick();
    let delivered = r.events(1);
    assert_eq!(delivered.len(), 1);
    if let Event::CommandReceived {
        request_id: dispatch_id,
        from_peer,
        ..
    } = delivered[0]
    {
        r.c(1)
            .respond_command(from_peer, dispatch_id, 200, b"yes")
            .unwrap();
    } else {
        panic!("expected CommandReceived, got {delivered:?}");
    }
    r.tick();
    assert_eq!(
        r.events(2),
        [Event::CommandResponseReceived {
            request_id: 77,
            responder: PeerId(1),
            outcome: CommandOutcome::Replied {
                status_code: 200,
                payload: b"yes".into(),
            },
        }]
    );

    // 3. Reconnecting requester reusing PeerId & request_id=1 must reject stale pre-disconnect replies.
    let mut r = Room::new();
    let req1 = r
        .c(2)
        .send_command(CommandTarget::SessionOwner, 5, b"old")
        .unwrap();
    assert_eq!(req1, 1);
    r.tick();
    let old_dispatch = match r.events(1) {
        [Event::CommandReceived { request_id, .. }] => *request_id,
        other => panic!("expected CommandReceived, got {other:?}"),
    };
    // Peer 2 disconnects and reconnects bound to the same PeerId(2) with a fresh RelayClient.
    r.leave(2);
    r.tick();
    let _ = r.events(1);
    r.join(2);
    r.tick();
    r.tick();
    let _ = r.events(2);
    let req_new = r
        .c(2)
        .send_command(CommandTarget::SessionOwner, 6, b"new")
        .unwrap();
    assert_eq!(req_new, 1);
    r.tick();
    let new_dispatch = match r.events(1) {
        [Event::CommandReceived { request_id, .. }] => *request_id,
        other => panic!("expected CommandReceived, got {other:?}"),
    };
    assert_ne!(old_dispatch, new_dispatch);
    // Stale reply using old_dispatch must be rejected and NOT complete the new command.
    r.c(1)
        .respond_command(PeerId(2), old_dispatch, 200, b"stale")
        .unwrap();
    r.tick();
    assert!(r.events(2).is_empty());
    // Fresh reply using new_dispatch completes request_id 1 with the new response.
    r.c(1)
        .respond_command(PeerId(2), new_dispatch, 200, b"fresh")
        .unwrap();
    r.tick();
    assert_eq!(
        r.events(2),
        [Event::CommandResponseReceived {
            request_id: 1,
            responder: PeerId(1),
            outcome: CommandOutcome::Replied {
                status_code: 200,
                payload: b"fresh".into(),
            },
        }]
    );
}
