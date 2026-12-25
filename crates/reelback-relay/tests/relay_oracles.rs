//! End-to-end Mode C `SharedRelayAuthority` oracle tests over `reelback-simnet` (ADR-0004).

use reelback_core::{
    BeforeFrame, DisconnectReason, EntityKey, Lane, NetworkEntityId, OutboundMessage, PeerId,
    PollBudget, RelayConfig, RelayError, Timestamp, TransportDriver, TransportEvent, TransportMux,
};
use reelback_relay::{
    RelayWireMessage, RoomRelayServer, decode_relay_message, encode_relay_message,
};
use reelback_simnet::{LinkProfile, SimDriver, SimNetwork};

fn send_msg<D: TransportDriver>(
    driver: &mut D,
    session: reelback_core::SessionId,
    msg: &RelayWireMessage,
) {
    let bytes = encode_relay_message(msg).unwrap();
    let out = match msg.required_lane() {
        Lane::UnreliableFast => OutboundMessage::fast_input(bytes, None),
        Lane::ReliableBulk => OutboundMessage::reliable_bulk(bytes),
        Lane::ReliableOrdered => OutboundMessage::reliable_ordered(bytes),
    };
    driver.try_send(session, out).unwrap();
}

#[test]
fn mode_c_relay_single_owner_kinematic_sentinel_clamped_pulls_and_atomic_failover() {
    let world = SimNetwork::new(0xC003_BEEF);
    let mut srv_drv = world.create_endpoint();
    let mut p1_drv = world.create_endpoint();
    let mut p2_drv = world.create_endpoint();
    let mut p3_drv = world.create_endpoint();

    let (s_p1, c_p1) =
        world.connect_pair(&srv_drv, &p1_drv, LinkProfile::lan(), LinkProfile::lan());
    let (s_p2, c_p2) =
        world.connect_pair(&srv_drv, &p2_drv, LinkProfile::lan(), LinkProfile::lan());
    let (s_p3, c_p3) =
        world.connect_pair(&srv_drv, &p3_drv, LinkProfile::lan(), LinkProfile::lan());

    let cfg = RelayConfig {
        max_guest_entities_per_peer: 1,
        max_island_hops: 1,
        max_pull_magnitude: 10.0,
        max_pull_ttl_ticks: 4,
        max_speed_mps: 20.0,
        kinematic_margin_m: 0.25,
        guest_lease_duration_us: 1_000_000,
        ..RelayConfig::default()
    };
    let mut relay = RoomRelayServer::new(cfg, PeerId(1)).unwrap();
    relay.bind_session_peer(s_p1, PeerId(1)).unwrap();
    relay.bind_session_peer(s_p2, PeerId(2)).unwrap();
    relay.bind_session_peer(s_p3, PeerId(3)).unwrap();

    let mut now = Timestamp::from_micros(100_000);
    let mut evs = Vec::new();
    let step_all = |srv: &mut SimDriver,
                    p1: &mut SimDriver,
                    p2: &mut SimDriver,
                    p3: &mut SimDriver,
                    relay: &mut RoomRelayServer,
                    now: &mut Timestamp,
                    tick: u64| {
        p1.flush(*now);
        p2.flush(*now);
        p3.flush(*now);
        srv.flush(*now);
        *now = now.saturating_add_micros(50_000);
        relay.tick(srv, *now, BeforeFrame(tick), PollBudget::default());
        srv.flush(*now);
        *now = now.saturating_add_micros(50_000);
    };

    // Connect all 3 peers.
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        0,
    );
    for d in [&mut p1_drv, &mut p2_drv, &mut p3_drv] {
        evs.clear();
        let _ = d.poll(now, &mut evs, PollBudget::default());
    }

    // 1. Peer 1 (`session_owner`) registers two physics crates (entities 100 and 101).
    let crate_a = EntityKey::new(NetworkEntityId::new(100).unwrap(), 0);
    let crate_b = EntityKey::new(NetworkEntityId::new(101).unwrap(), 0);
    let rogue_crate = EntityKey::new(NetworkEntityId::new(102).unwrap(), 0);
    // Non-owner guest Peer 2 MUST NOT bypass guest quota or squat entities via RegisterEntity!
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::RegisterEntity {
            entity: rogue_crate,
            position_m: [1.0, 2.0, 3.0],
        },
    );
    send_msg(
        &mut p1_drv,
        c_p1,
        &RelayWireMessage::RegisterEntity {
            entity: crate_a,
            position_m: [0.0, 0.0, 0.0],
        },
    );
    send_msg(
        &mut p1_drv,
        c_p1,
        &RelayWireMessage::RegisterEntity {
            entity: crate_b,
            position_m: [5.0, 0.0, 0.0],
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        1,
    );
    assert!(relay.authority().lease(rogue_crate).is_none());
    assert!(
        relay
            .drain_rejects()
            .iter()
            .any(|r| r.peer == PeerId(2) && r.error == RelayError::UnauthorizedPeer),
        "guest RegisterEntity must be rejected"
    );

    // 2. Bounded guest island contagion:
    // Peer 2 requests crate_a at hop=1 (ALLOWED, bumps authority_epoch to 2).
    // Peer 2 requests crate_b at hop=1 (REJECTED: max_guest_entities_per_peer == 1!).
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::RequestGuestLease {
            entity: crate_a,
            hop_depth: 1,
        },
    );
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::RequestGuestLease {
            entity: crate_b,
            hop_depth: 1,
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        2,
    );
    // Peer 3 requests crate_a at hop=1 (REJECTED: single-owner lock — held by Peer 2!).
    // Peer 3 requests crate_b at hop=2 (REJECTED: max_island_hops == 1!).
    send_msg(
        &mut p3_drv,
        c_p3,
        &RelayWireMessage::RequestGuestLease {
            entity: crate_a,
            hop_depth: 1,
        },
    );
    send_msg(
        &mut p3_drv,
        c_p3,
        &RelayWireMessage::RequestGuestLease {
            entity: crate_b,
            hop_depth: 2,
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        3,
    );
    let rejects = relay.drain_rejects();
    assert!(
        rejects
            .iter()
            .any(|r| r.peer == PeerId(2) && r.error == RelayError::GuestQuotaExceeded)
    );
    assert!(
        rejects
            .iter()
            .any(|r| r.peer == PeerId(3) && r.error == RelayError::UnauthorizedPeer)
    );
    assert!(
        rejects
            .iter()
            .any(|r| r.peer == PeerId(3) && r.error == RelayError::IslandHopLimitExceeded)
    );
    assert_eq!(
        relay.authority().lease(crate_a).unwrap().binding.owner,
        PeerId(2)
    );
    assert_eq!(
        relay
            .authority()
            .lease(crate_a)
            .unwrap()
            .binding
            .authority_epoch,
        2
    );

    // 3. Kinematic Envelope Sentinel:
    // Peer 2 tries an unauthorized 500m teleport jump -> REJECTED!
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 0,
            position_m: [500.0, 0.0, 0.0],
            payload: vec![1, 2, 3],
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        3,
    );
    assert!(
        relay
            .drain_rejects()
            .iter()
            .any(|r| r.error == RelayError::KinematicEnvelopeViolation)
    );
    assert_eq!(relay.stats().forwarded_states, 0);

    // Peer 1 (`session_owner`) authorizes teleport_epoch=1 -> Peer 2's 500m portal jump SUCCEEDS!
    send_msg(
        &mut p1_drv,
        c_p1,
        &RelayWireMessage::AuthorizeTeleport { entity: crate_a },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        4,
    );
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.0, 0.0, 0.0],
            payload: vec![9, 8, 7],
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        5,
    );
    assert_eq!(relay.stats().forwarded_states, 1);

    // 4. Collaborator Pull Vector: Peer 3 pulls crate_a with oversized [100, 0, 0] -> clamped to [10, 0, 0]
    // and forwarded ONLY to Peer 2 (crate_a's owner)!
    for d in [&mut p2_drv, &mut p3_drv] {
        evs.clear();
        let _ = d.poll(now, &mut evs, PollBudget::default());
    }
    send_msg(
        &mut p3_drv,
        c_p3,
        &RelayWireMessage::CollaboratorPull {
            entity: crate_a,
            pull_xyz: [100.0, 0.0, 0.0],
            ttl_ticks: 10,
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        6,
    );
    evs.clear();
    let _ = p2_drv.poll(now, &mut evs, PollBudget::default());
    let pull_rx = evs.iter().find_map(|ev| match ev {
        TransportEvent::Message(m) => match decode_relay_message(&m.payload).ok()? {
            RelayWireMessage::CollaboratorPull {
                entity,
                pull_xyz,
                ttl_ticks,
            } => Some((entity, pull_xyz, ttl_ticks)),
            _ => None,
        },
        _ => None,
    });
    let (pull_ent, pull_v, pull_ttl) = pull_rx.expect("owner Peer 2 must receive clamped pull");
    assert_eq!(pull_ent, crate_a);
    assert!((pull_v[0] - 10.0).abs() < 1e-4);
    assert_eq!(pull_ttl, 4); // Clamped to max_pull_ttl_ticks

    // 5. Atomic `TopologyBarrier` failover: Peer 1 (`session_owner`) disconnects!
    // Relay elects Peer 2 as new `session_owner`, bumps topology_epoch=2, freezes mutations until
    // Peer 2 & Peer 3 both send `TopologyAck(2)`!
    p1_drv.disconnect(c_p1, DisconnectReason::LocalClose(0));
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        7,
    );
    assert_eq!(relay.authority().session_owner(), PeerId(2));
    assert_eq!(relay.authority().topology_epoch(), 2);
    assert!(relay.authority().barrier().is_active());
    assert_eq!(relay.stats().owner_migrations, 1);

    // State update sent while barrier is active MUST be rejected!
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.1, 0.0, 0.0],
            payload: vec![4],
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        8,
    );
    assert!(relay.drain_rejects().iter().any(|r| matches!(
        r.error,
        RelayError::TopologyBarrierActive { topology_epoch: 2 }
    )));

    // Both surviving peers acknowledge topology_epoch=2 -> barrier lifts & normal updates resume!
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::TopologyAck { topology_epoch: 2 },
    );
    send_msg(
        &mut p3_drv,
        c_p3,
        &RelayWireMessage::TopologyAck { topology_epoch: 2 },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        9,
    );
    assert!(!relay.authority().barrier().is_active());

    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.2, 0.0, 0.0],
            payload: vec![5],
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        10,
    );
    assert_eq!(relay.stats().forwarded_states, 2);

    // 6. Post-failover regression checks:
    // (a) Peer 2's previously guest-leased `crate_a` must now be permanent ownership (never
    //     spuriously expired even well after `guest_lease_duration_us`).
    assert!(!relay.authority().lease(crate_a).unwrap().is_guest);
    assert!(
        relay
            .authority()
            .lease(crate_a)
            .unwrap()
            .leased_until
            .is_none()
    );
    now = now.saturating_add_micros(5_000_000);
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        11,
    );
    assert_eq!(
        relay.authority().lease(crate_a).unwrap().binding.owner,
        PeerId(2)
    );
    assert_eq!(
        relay
            .authority()
            .lease(crate_a)
            .unwrap()
            .binding
            .authority_epoch,
        2
    );

    // (b) Teleport rollback replay MUST be rejected (cannot downgrade teleport_epoch 1 -> 0 -> 1!).
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 0,
            position_m: [500.2, 0.0, 0.0],
            payload: vec![6],
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        12,
    );
    assert!(
        relay
            .drain_rejects()
            .iter()
            .any(|r| r.error == RelayError::KinematicEnvelopeViolation),
        "teleport_epoch rollback must be rejected"
    );

    // (c) Same-tick dt==0 kinematic burst MUST exhaust leaky-bucket slack and reject subsequent steps!
    // First update resets timestamp cleanly at [500.2, 0, 0].
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.2, 0.0, 0.0],
            payload: vec![7],
        },
    );
    // Burst 3 same-tick steps of 0.24 m each (= 0.72 m > 0.25 m kinematic_margin_m in 0 us).
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.44, 0.0, 0.0],
            payload: vec![8],
        },
    );
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.68, 0.0, 0.0],
            payload: vec![9],
        },
    );
    step_all(
        &mut srv_drv,
        &mut p1_drv,
        &mut p2_drv,
        &mut p3_drv,
        &mut relay,
        &mut now,
        13,
    );
    assert!(
        relay
            .drain_rejects()
            .iter()
            .any(|r| r.error == RelayError::KinematicEnvelopeViolation),
        "dt == 0 burst exceeding kinematic_margin_m must be blocked by leaky-bucket sentinel"
    );

    // (d) Collaborator pulls must automatically decay to zero and clear after max_pull_ttl_ticks.
    for tick in 14..20 {
        step_all(
            &mut srv_drv,
            &mut p1_drv,
            &mut p2_drv,
            &mut p3_drv,
            &mut relay,
            &mut now,
            tick,
        );
    }
    assert_eq!(
        relay.authority().active_pull_entity_count(),
        0,
        "expired collaborator pulls must be pruned automatically"
    );
}

#[test]
fn mode_c_topology_barrier_timeout_evicts_stalled_peer_without_deadlock() {
    let world = SimNetwork::new(0xC003_DEAD);
    let mut srv_drv = world.create_endpoint();
    let mut p1_drv = world.create_endpoint();
    let mut p2_drv = world.create_endpoint();
    let p3_drv = world.create_endpoint();

    let (s_p1, c_p1) =
        world.connect_pair(&srv_drv, &p1_drv, LinkProfile::lan(), LinkProfile::lan());
    let (s_p2, c_p2) =
        world.connect_pair(&srv_drv, &p2_drv, LinkProfile::lan(), LinkProfile::lan());
    let (s_p3, _c_p3) =
        world.connect_pair(&srv_drv, &p3_drv, LinkProfile::lan(), LinkProfile::lan());

    let cfg = RelayConfig {
        topology_barrier_timeout_us: 300_000,
        ..RelayConfig::default()
    };
    let mut relay = RoomRelayServer::new(cfg, PeerId(1)).unwrap();
    relay.bind_session_peer(s_p1, PeerId(1)).unwrap();
    relay.bind_session_peer(s_p2, PeerId(2)).unwrap();
    relay.bind_session_peer(s_p3, PeerId(3)).unwrap();

    let mut now = Timestamp::from_micros(100_000);
    relay.tick(&mut srv_drv, now, BeforeFrame(0), PollBudget::default());

    // Owner Peer 1 disconnects -> barrier activates waiting on Peer 2 and Peer 3.
    p1_drv.disconnect(c_p1, DisconnectReason::LocalClose(0));
    p1_drv.flush(now);
    now = now.saturating_add_micros(50_000);
    relay.tick(&mut srv_drv, now, BeforeFrame(1), PollBudget::default());
    assert!(relay.authority().barrier().is_active());
    assert_eq!(relay.authority().session_owner(), PeerId(2));

    // Only Peer 2 acks; Peer 3 stalls forever.
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::TopologyAck { topology_epoch: 2 },
    );
    p2_drv.flush(now);
    now = now.saturating_add_micros(50_000);
    relay.tick(&mut srv_drv, now, BeforeFrame(2), PollBudget::default());
    assert!(relay.authority().barrier().is_active());

    // Advance past `topology_barrier_timeout_us` -> stalled Peer 3 is evicted and barrier lifts!
    now = now.saturating_add_micros(350_000);
    relay.tick(&mut srv_drv, now, BeforeFrame(3), PollBudget::default());
    assert!(!relay.authority().barrier().is_active());
    assert_eq!(relay.stats().barrier_evictions, 1);
    assert!(!relay.authority().is_peer_live(PeerId(3)));
}

#[test]
fn mode_c_codex_p1_transport_mux_rebind_reject_same_tick_pull_and_zero_time_budget_retention() {
    let world = SimNetwork::new(0xC0DE_5101);
    let srv_drv = world.create_endpoint();
    let mut p1_drv = world.create_endpoint();
    let mut p2_drv = world.create_endpoint();

    let (s_p1, c_p1) =
        world.connect_pair(&srv_drv, &p1_drv, LinkProfile::lan(), LinkProfile::lan());
    let (s_p2, c_p2) =
        world.connect_pair(&srv_drv, &p2_drv, LinkProfile::lan(), LinkProfile::lan());

    // Mount SimDriver directly inside `TransportMux` and drive `RoomRelayServer::tick` with `&mut mux`!
    let mut mux = TransportMux::new();
    let drv_idx = mux.add_driver(Box::new(srv_drv));
    let m_p1 = mux.register_outbound_session(drv_idx, s_p1);
    let m_p2 = mux.register_outbound_session(drv_idx, s_p2);

    let cfg = RelayConfig {
        max_pull_ttl_ticks: 3,
        kinematic_margin_m: 0.5,
        guest_lease_duration_us: 500_000,
        ..RelayConfig::default()
    };
    let mut relay = RoomRelayServer::new(cfg, PeerId(1)).unwrap();
    relay.bind_session_peer(m_p1, PeerId(1)).unwrap();
    relay.bind_session_peer(m_p2, PeerId(2)).unwrap();
    assert_eq!(
        relay.bind_session_peer(m_p2, PeerId(99)),
        Err(RelayError::UnauthorizedPeer)
    );

    let mut now = Timestamp::from_micros(10_000);
    let _ = relay.tick(&mut mux, now, BeforeFrame(0), PollBudget::default());

    let ent = EntityKey::new(NetworkEntityId::new(777).unwrap(), 0);
    send_msg(
        &mut p1_drv,
        c_p1,
        &RelayWireMessage::RegisterEntity {
            entity: ent,
            position_m: [0.0, 0.0, 0.0],
        },
    );
    p1_drv.flush(now);
    now = now.saturating_add_micros(20_000);
    let _ = relay.tick(&mut mux, now, BeforeFrame(1), PollBudget::default());

    // P1-6: Exhaust 0.5m budget at dt==0, then hand entity to Peer 2 at the exact same timestamp ->
    // ownership transfer MUST NOT refill kinematic_budget_m!
    let mut table = reelback_core::RelayAuthorityTable::new(cfg, PeerId(1)).unwrap();
    table.join_peer(PeerId(2));
    table
        .register_entity(ent, PeerId(1), BeforeFrame(1), Some([0.0, 0.0, 0.0]), now)
        .unwrap();
    table
        .validate_and_accept_state(
            PeerId(1),
            ent,
            1,
            reelback_core::KinematicSample {
                position_m: [0.5, 0.0, 0.0],
                observed_at: now,
                teleport_epoch: 0,
            },
        )
        .unwrap();
    let b2 = table
        .request_guest_island_lease(ent, PeerId(2), 1, BeforeFrame(2), now)
        .unwrap();
    assert_eq!(
        table.validate_and_accept_state(
            PeerId(2),
            ent,
            b2.authority_epoch,
            reelback_core::KinematicSample {
                position_m: [0.9, 0.0, 0.0],
                observed_at: now,
                teleport_epoch: 0,
            },
        ),
        Err(RelayError::KinematicEnvelopeViolation),
        "ownership transfer at dt==0 must preserve exhausted kinematic budget"
    );

    // P1-7 & P2-4: Multiple `tick()` polls on the SAME `BeforeFrame(3)` must decay/forward pull ONCE
    // and normalize sub-threshold components cleanly for wire encoding!
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::CollaboratorPull {
            entity: ent,
            pull_xyz: [5.0, 1e-20, 0.0],
            ttl_ticks: 3,
        },
    );
    p2_drv.flush(now);
    now = now.saturating_add_micros(20_000);
    let _ = relay.tick(&mut mux, now, BeforeFrame(3), PollBudget::default());
    let forwarded_after_first = relay.stats().forwarded_pulls;
    assert_eq!(forwarded_after_first, 1);
    for _ in 0..5 {
        let _ = relay.tick(&mut mux, now, BeforeFrame(3), PollBudget::default());
    }
    assert_eq!(
        relay.stats().forwarded_pulls,
        forwarded_after_first,
        "repeated polls in the same BeforeFrame must not double-decay or re-forward pulls"
    );
    assert_eq!(relay.authority().active_pull_entity_count(), 1);

    // P2-5: PollOutcome::next_wakeup must surface earliest guest lease expiry!
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::RequestGuestLease {
            entity: ent,
            hop_depth: 1,
        },
    );
    p2_drv.flush(now);
    now = now.saturating_add_micros(20_000);
    let outcome = relay.tick(&mut mux, now, BeforeFrame(4), PollBudget::default());
    assert!(
        outcome.next_wakeup.is_some(),
        "PollOutcome must advertise upcoming guest lease expiry wakeup"
    );
}

mod scripted {
    use super::*;
    use reelback_core::{
        InboundMessage, PayloadLimits, PollOutcome, RejectedMessage, SendError, SessionId,
        TransportCapabilities, TransportTelemetry,
    };

    #[derive(Default)]
    struct Driver {
        events: Vec<TransportEvent>,
        sent: Vec<(SessionId, Vec<u8>)>,
        fail_through: u32,
        blocked: Option<SessionId>,
        closed: Vec<SessionId>,
    }
    fn sid(n: u32) -> SessionId {
        SessionId::new(n, 1)
    }
    fn key(n: u64) -> EntityKey {
        EntityKey::new(NetworkEntityId::new(n).unwrap(), 0)
    }
    impl Driver {
        fn enqueue(&mut self, n: u32, msg: RelayWireMessage) {
            self.events.push(TransportEvent::Message(InboundMessage {
                session: sid(n),
                lane: msg.required_lane(),
                received_at: Timestamp::from_micros(1),
                payload: encode_relay_message(&msg).unwrap(),
            }));
        }
        fn register(&mut self, n: u64) {
            self.enqueue(
                1,
                RelayWireMessage::RegisterEntity {
                    entity: key(n),
                    position_m: [0.0; 3],
                },
            );
        }
        fn poll_relay(&mut self, relay: &mut RoomRelayServer, tick: u64) -> PollOutcome {
            self.sent.clear();
            relay.tick(
                self,
                Timestamp::from_micros(tick + 1),
                BeforeFrame(tick),
                PollBudget::default(),
            )
        }
    }
    impl TransportDriver for Driver {
        fn poll(
            &mut self,
            _: Timestamp,
            out: &mut Vec<TransportEvent>,
            _: PollBudget,
        ) -> PollOutcome {
            out.append(&mut self.events);
            PollOutcome::default()
        }
        fn try_send(
            &mut self,
            session: SessionId,
            message: OutboundMessage,
        ) -> Result<(), RejectedMessage> {
            if session.index <= self.fail_through {
                return Err(RejectedMessage {
                    message,
                    error: SendError::Closed,
                });
            }
            if self.blocked == Some(session) {
                return Err(RejectedMessage {
                    message,
                    error: SendError::WouldBlock,
                });
            }
            self.sent.push((session, message.payload));
            Ok(())
        }
        fn capabilities(&self, _: SessionId) -> Option<TransportCapabilities> {
            None
        }
        fn payload_limits(&self, _: SessionId) -> Option<PayloadLimits> {
            None
        }
        fn telemetry(&self, _: SessionId) -> Option<TransportTelemetry> {
            None
        }
        fn flush(&mut self, _: Timestamp) {}
        fn disconnect(&mut self, session: SessionId, _: DisconnectReason) {
            self.closed.push(session);
        }
    }
    fn room() -> (RoomRelayServer, Driver) {
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        for n in 1..=4 {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        let mut driver = Driver::default();
        driver.poll_relay(&mut relay, 0);
        (relay, driver)
    }
    #[test]
    fn simultaneous_failures_and_blocked_peer_converge_to_latest_epoch() {
        let (mut relay, mut d) = room();
        d.fail_through = 2;
        d.blocked = Some(sid(4));
        d.register(1);
        d.poll_relay(&mut relay, 1);
        assert_eq!(d.closed, [sid(1), sid(2)]);
        assert_eq!(relay.authority().session_owner(), PeerId(3));
        d.blocked = None;
        d.poll_relay(&mut relay, 2);
        let frames: Vec<_> = d
            .sent
            .iter()
            .filter(|(s, _)| *s == sid(4))
            .map(|(_, b)| decode_relay_message(b).unwrap())
            .collect();
        assert!(
            matches!(frames.as_slice(),[RelayWireMessage::TopologySync{topology_epoch,session_owner:PeerId(3)},RelayWireMessage::AuthorityGrant{binding}] if *topology_epoch==relay.authority().topology_epoch() && binding.owner==PeerId(3))
        );
    }
    #[test]
    fn blocked_snapshot_retry_decouples_outbound_budget_from_inbound_poll_budget() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.poll_relay(&mut relay, 1);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        d.blocked = Some(sid(5));
        assert!(d.poll_relay(&mut relay, 2).has_pending_work);
        d.blocked = None;
        // Even with caller inbound `max_bytes: 0`, outbound snapshot pacing still drains cleanly
        // and never pollutes `PollOutcome::blocked_event_min_bytes` with outbound frame sizes.
        d.sent.clear();
        let outcome = relay.tick(
            &mut d,
            Timestamp::from_micros(3),
            BeforeFrame(3),
            PollBudget {
                max_events: 1,
                max_bytes: 0,
            },
        );
        assert_eq!(outcome.blocked_event_min_bytes, None);
        assert!(!outcome.has_pending_work);
        let frames: Vec<_> = d
            .sent
            .iter()
            .filter(|(s, _)| *s == sid(5))
            .map(|(_, b)| decode_relay_message(b).unwrap())
            .collect();
        assert!(matches!(
            frames.as_slice(),
            [
                RelayWireMessage::TopologySync { .. },
                RelayWireMessage::AuthorityGrant { .. }
            ]
        ));
    }
    #[test]
    fn late_join_pages_past_fifo_capacity_without_duplicates() {
        let (mut relay, mut d) = room();
        for n in 1..=300 {
            d.register(n);
            if n % 100 == 0 {
                d.poll_relay(&mut relay, n);
            }
        }
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut grants = Vec::new();
        let mut pages = 0usize;
        for t in 301..365 {
            d.sent.clear();
            let result = relay.tick(
                &mut d,
                Timestamp::from_micros(t),
                BeforeFrame(t),
                PollBudget {
                    max_events: 9,
                    max_bytes: 512,
                },
            );
            pages += 1;
            assert!(
                d.sent.len() <= 64
                    && d.sent.iter().map(|(_, b)| b.len()).sum::<usize>() <= 16 * 1024
            );
            for (_, bytes) in &d.sent {
                if let RelayWireMessage::AuthorityGrant { binding } =
                    decode_relay_message(bytes).unwrap()
                {
                    grants.push(binding.entity);
                }
            }
            if !result.has_pending_work {
                break;
            }
        }
        assert!(
            pages >= 5,
            "300 entities must paginate across multiple ticks"
        );
        assert_eq!(grants, (1..=300).map(key).collect::<Vec<_>>());
    }
    #[test]
    fn connected_event_preserves_authenticated_peer_id_and_rejects_server_or_duplicate() {
        use reelback_core::{BulkCapability, ReliabilityOwner, UnreliableCapability};
        let caps = TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
            bulk: BulkCapability::ReliableUnordered,
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Native,
                ReliabilityOwner::Native,
            ],
            max_reliable_message: 64 * 1024,
            encrypted: true,
            native_telemetry: false,
        };
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        let mut d = Driver::default();
        // 1. Authenticated PeerId(42) is preserved and promoted to live session_owner.
        d.events.push(TransportEvent::Connected {
            session: sid(10),
            peer_id: Some(PeerId(42)),
            capabilities: caps,
            limits: PayloadLimits::default(),
        });
        // 2. Reserved PeerId::SERVER (0) is rejected fail-closed.
        d.events.push(TransportEvent::Connected {
            session: sid(11),
            peer_id: Some(PeerId::SERVER),
            capabilities: caps,
            limits: PayloadLimits::default(),
        });
        // 3. Duplicate live PeerId(42) is rejected fail-closed.
        d.events.push(TransportEvent::Connected {
            session: sid(12),
            peer_id: Some(PeerId(42)),
            capabilities: caps,
            limits: PayloadLimits::default(),
        });
        d.poll_relay(&mut relay, 1);
        assert_eq!(relay.peer_for_session(sid(10)), Some(PeerId(42)));
        assert_eq!(relay.authority().session_owner(), PeerId(42));
        assert_eq!(relay.peer_for_session(sid(11)), None);
        assert_eq!(relay.peer_for_session(sid(12)), None);
        assert_eq!(d.closed, [sid(11), sid(12)]);
    }
    #[test]
    fn barrier_hides_overdue_lease_until_final_ack() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.enqueue(
            3,
            RelayWireMessage::RequestGuestLease {
                entity: key(1),
                hop_depth: 1,
            },
        );
        let expiry = d.poll_relay(&mut relay, 1).next_wakeup.unwrap();
        d.events.push(TransportEvent::Disconnected {
            session: sid(1),
            reason: DisconnectReason::RemoteClose(0),
        });
        let barrier = d.poll_relay(&mut relay, 2).next_wakeup.unwrap();
        assert!(barrier > expiry);
        let epoch = relay.authority().topology_epoch();
        for peer in [2, 3] {
            d.enqueue(
                peer,
                RelayWireMessage::TopologyAck {
                    topology_epoch: epoch,
                },
            );
        }
        assert_eq!(
            relay
                .tick(&mut d, expiry, BeforeFrame(3), PollBudget::default())
                .next_wakeup,
            Some(barrier)
        );
        assert_eq!(
            relay.authority().lease(key(1)).unwrap().binding.owner,
            PeerId(3)
        );
        d.enqueue(
            4,
            RelayWireMessage::TopologyAck {
                topology_epoch: epoch,
            },
        );
        assert_eq!(
            relay
                .tick(&mut d, expiry, BeforeFrame(3), PollBudget::default())
                .next_wakeup,
            None
        );
        assert_eq!(
            relay.authority().lease(key(1)).unwrap().binding.owner,
            PeerId(2)
        );
    }

    #[test]
    fn skipped_ticks_age_only_historical_pulls() {
        let run = |skip: bool| {
            let (mut relay, mut d) = room();
            d.register(1);
            d.enqueue(
                2,
                RelayWireMessage::CollaboratorPull {
                    entity: key(1),
                    pull_xyz: [1.0, 0.0, 0.0],
                    ttl_ticks: 5,
                },
            );
            d.poll_relay(&mut relay, 1);
            if !skip {
                for t in 2..4 {
                    d.poll_relay(&mut relay, t);
                }
            }
            d.enqueue(
                3,
                RelayWireMessage::CollaboratorPull {
                    entity: key(1),
                    pull_xyz: [0.0, 1.0, 0.0],
                    ttl_ticks: 1,
                },
            );
            d.poll_relay(&mut relay, 4);
            assert!(
                matches!(decode_relay_message(&d.sent[0].1).unwrap(),RelayWireMessage::CollaboratorPull{pull_xyz,..} if pull_xyz[1]>0.0)
            );
            d.sent
        };
        assert_eq!(run(false), run(true));
    }
}

#[test]
fn relay_client_roundtrip_and_automatic_failover_ack() {
    use reelback_relay::{RelayClient, RelayClientEvent as Event};
    let network = SimNetwork::new(122);
    let mut server = network.create_endpoint();
    let one = network.create_endpoint();
    let two = network.create_endpoint();
    let (s1, c1) = network.connect_pair(&server, &one, LinkProfile::lan(), LinkProfile::lan());
    let (s2, _) = network.connect_pair(&server, &two, LinkProfile::lan(), LinkProfile::lan());
    let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
    relay.bind_session_peer(s1, PeerId(1)).unwrap();
    relay.bind_session_peer(s2, PeerId(2)).unwrap();
    let mut a = RelayClient::new(one);
    let mut b = RelayClient::new(two);
    let mut tick = 0;
    let mut pump = |a: &mut RelayClient<SimDriver>,
                    b: &mut RelayClient<SimDriver>,
                    relay: &mut RoomRelayServer| {
        let (mut ae, mut be) = (vec![], vec![]);
        for _ in 0..4 {
            tick += 1;
            let now = Timestamp::from_millis(tick * 25);
            a.poll(now, PollBudget::default(), &mut ae);
            b.poll(now, PollBudget::default(), &mut be);
            relay.tick(&mut server, now, BeforeFrame(tick), PollBudget::default());
            server.flush(now);
        }
        (ae, be)
    };
    let (ae, _) = pump(&mut a, &mut b, &mut relay);
    assert!(ae.iter().any(|e| matches!(e, Event::Connected { .. })));
    let entity = EntityKey::new(NetworkEntityId::new(7).unwrap(), 0);
    a.register_entity(entity, [0.0; 3]).unwrap();
    pump(&mut a, &mut b, &mut relay);
    assert_eq!(b.lease(entity).unwrap().owner, PeerId(1));
    b.request_guest_lease(entity, 1).unwrap();
    pump(&mut a, &mut b, &mut relay);
    let grant = b.lease(entity).unwrap();
    assert_eq!(grant.owner, PeerId(2));
    a.authorize_teleport(entity).unwrap();
    pump(&mut a, &mut b, &mut relay);
    assert_eq!(b.teleport_epoch(entity), 1);
    b.send_state_update(entity, [100.0, 0.0, 0.0], b"crate")
        .unwrap();
    a.send_collaborator_pull(entity, [1.0, 0.0, 0.0], 3)
        .unwrap();
    let (ae, be) = pump(&mut a, &mut b, &mut relay);
    assert!(ae.iter().any(|e| matches!(
        e,
        Event::RemoteStateUpdated { authority_epoch, teleport_epoch: 1, payload, .. }
            if *authority_epoch == grant.authority_epoch && payload == b"crate"
    )));
    assert!(be.iter().any(
        |e| matches!(e, Event::CollaboratorPullReceived { entity: key, .. } if *key == entity)
    ));
    b.release_authority(entity).unwrap();
    pump(&mut a, &mut b, &mut relay);
    assert_eq!(b.lease(entity).unwrap().owner, PeerId(1));
    a.driver_mut()
        .disconnect(c1, DisconnectReason::LocalClose(0));
    let (_, be) = pump(&mut a, &mut b, &mut relay);
    assert!(be.iter().any(|e| matches!(
        e,
        Event::TopologySynced {
            session_owner: PeerId(2),
            ..
        }
    )));
    assert_eq!(b.session_owner(), Some(PeerId(2)));
    assert_eq!(b.topology_epoch(), relay.authority().topology_epoch());
    assert!(!relay.authority().barrier().is_active());
    assert_eq!(relay.stats().barrier_evictions, 0);
    assert!(a.lease(entity).is_none());
    assert!(a.session_id().is_none());
}
