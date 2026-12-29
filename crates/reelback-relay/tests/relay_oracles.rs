//! End-to-end Mode C `SharedRelayAuthority` oracle tests over `reelback-simnet` (ADR-0004).

use reelback_core::{
    BeforeFrame, DisconnectReason, EntityKey, Lane, NetworkEntityId, OutboundMessage, PeerId,
    PollBudget, Timestamp, TransportDriver, TransportEvent, TransportMux,
};
use reelback_relay::{
    RelayConfig, RelayError, RelayWireMessage, RoomRelayServer, decode_relay_message,
    encode_relay_message,
};
use reelback_simnet::{LinkProfile, SimDriver, SimNetwork};

fn send_msg<D: TransportDriver>(
    driver: &mut D,
    session: reelback_core::SessionId,
    msg: &RelayWireMessage,
) {
    let bytes = encode_relay_message(msg).unwrap();
    let out = OutboundMessage {
        lane: msg.required_lane(),
        payload: bytes.into(),
        deadline: None,
    };
    driver.try_send(session, out, Timestamp::ZERO).unwrap();
}

#[test]
fn mode_c_relay_single_owner_kinematic_sentinel_clamped_pulls_and_atomic_failover() {
    let world = SimNetwork::new(0xC003_BEEF);
    let mut srv_drv = world.create_endpoint();
    let mut p1_drv = world.create_endpoint();
    let mut p2_drv = world.create_endpoint();
    let mut p3_drv = world.create_endpoint();

    let (s_p1, c_p1) = world
        .try_connect_pair(&srv_drv, &p1_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();
    let (s_p2, c_p2) = world
        .try_connect_pair(&srv_drv, &p2_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();
    let (s_p3, c_p3) = world
        .try_connect_pair(&srv_drv, &p3_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();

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
        let _ = relay.tick(srv, *now, BeforeFrame(tick), PollBudget::default());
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
            request_id: 1,
            entity: crate_a,
            hop_depth: 1,
        },
    );
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::RequestGuestLease {
            request_id: 1,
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
            request_id: 1,
            entity: crate_a,
            hop_depth: 1,
        },
    );
    send_msg(
        &mut p3_drv,
        c_p3,
        &RelayWireMessage::RequestGuestLease {
            request_id: 1,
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
            state_seq: 1,
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 0,
            position_m: [500.0, 0.0, 0.0],
            payload: vec![1, 2, 3].into(),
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
            state_seq: 2,
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.0, 0.0, 0.0],
            payload: vec![9, 8, 7].into(),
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
            state_seq: 3,
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.1, 0.0, 0.0],
            payload: vec![4].into(),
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
            state_seq: 4,
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.2, 0.0, 0.0],
            payload: vec![5].into(),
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
            state_seq: 5,
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 0,
            position_m: [500.2, 0.0, 0.0],
            payload: vec![6].into(),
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
    // Preserve send order for this burst so the sequence gate cannot discard an
    // intermediate position before the leaky bucket sees it.
    assert!(world.set_link_profile(
        &p2_drv,
        c_p2,
        LinkProfile {
            jitter_us: 0,
            ..LinkProfile::lan()
        }
    ));
    // First update resets timestamp cleanly at [500.2, 0, 0].
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            state_seq: 6,
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.2, 0.0, 0.0],
            payload: vec![7].into(),
        },
    );
    // Two same-tick steps of 0.24 m each exceed the 0.25 m slack.
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            state_seq: 7,
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.44, 0.0, 0.0],
            payload: vec![8].into(),
        },
    );
    send_msg(
        &mut p2_drv,
        c_p2,
        &RelayWireMessage::StateUpdate {
            state_seq: 8,
            entity: crate_a,
            authority_epoch: 2,
            teleport_epoch: 1,
            position_m: [500.68, 0.0, 0.0],
            payload: vec![9].into(),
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

    let (s_p1, c_p1) = world
        .try_connect_pair(&srv_drv, &p1_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();
    let (s_p2, c_p2) = world
        .try_connect_pair(&srv_drv, &p2_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();
    let (s_p3, _c_p3) = world
        .try_connect_pair(&srv_drv, &p3_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();

    let cfg = RelayConfig {
        topology_barrier_timeout_us: 300_000,
        ..RelayConfig::default()
    };
    let mut relay = RoomRelayServer::new(cfg, PeerId(1)).unwrap();
    relay.bind_session_peer(s_p1, PeerId(1)).unwrap();
    relay.bind_session_peer(s_p2, PeerId(2)).unwrap();
    relay.bind_session_peer(s_p3, PeerId(3)).unwrap();

    let mut now = Timestamp::from_micros(100_000);
    let _ = relay.tick(&mut srv_drv, now, BeforeFrame(0), PollBudget::default());

    // Owner Peer 1 disconnects -> barrier activates waiting on Peer 2 and Peer 3.
    p1_drv.disconnect(c_p1, DisconnectReason::LocalClose(0));
    p1_drv.flush(now);
    now = now.saturating_add_micros(50_000);
    let _ = relay.tick(&mut srv_drv, now, BeforeFrame(1), PollBudget::default());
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
    let _ = relay.tick(&mut srv_drv, now, BeforeFrame(2), PollBudget::default());
    assert!(relay.authority().barrier().is_active());

    // Advance past `topology_barrier_timeout_us` -> stalled Peer 3 is evicted and barrier lifts!
    now = now.saturating_add_micros(350_000);
    let _ = relay.tick(&mut srv_drv, now, BeforeFrame(3), PollBudget::default());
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

    let (s_p1, c_p1) = world
        .try_connect_pair(&srv_drv, &p1_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();
    let (s_p2, c_p2) = world
        .try_connect_pair(&srv_drv, &p2_drv, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();

    // Mount SimDriver directly inside `TransportMux` and drive `RoomRelayServer::tick` with `&mut mux`!
    let mut mux = TransportMux::new();
    let drv_idx = mux.mount(srv_drv);
    let m_p1 = mux.register_outbound_session_for(drv_idx, s_p1).unwrap();
    let m_p2 = mux.register_outbound_session_for(drv_idx, s_p2).unwrap();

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
    let mut table = reelback_relay::RelayAuthorityTable::new(cfg, PeerId(1)).unwrap();
    table.join_peer(PeerId(2), BeforeFrame::ZERO);
    table
        .register_entity(ent, PeerId(1), BeforeFrame(1), Some([0.0, 0.0, 0.0]), now)
        .unwrap();
    table
        .validate_and_accept_state(
            PeerId(1),
            ent,
            1,
            reelback_relay::KinematicSample {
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
            reelback_relay::KinematicSample {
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
            request_id: 1,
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
        sent: Vec<(SessionId, reelback_core::Payload)>,
        queued: Vec<(SessionId, reelback_core::Payload)>,
        reject: Option<SendError>,
        fail_through: u32,
        blocked: Option<SessionId>,
        limits: Option<PayloadLimits>,
        session_limits: Option<(SessionId, PayloadLimits)>,
        blocked_attempts: usize,
        blocked_datagrams: usize,
        snapshots: std::collections::BTreeMap<SessionId, reelback_core::Payload>,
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
                payload: encode_relay_message(&msg).unwrap().into(),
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
            _now: Timestamp,
        ) -> Result<(), RejectedMessage> {
            assert_eq!(
                message.lane,
                decode_relay_message(&message.payload)
                    .unwrap()
                    .required_lane()
            );
            if let Some(limits) = self.payload_limits(session) {
                let maximum = if message.lane == Lane::ReliableOrdered {
                    limits.max_reliable_message
                } else {
                    limits.max_unreliable_payload
                };
                let actual = message.payload.len();
                if actual > maximum {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::TooLarge { actual, maximum },
                    });
                }
            }
            if let Some(error) = self.reject {
                return Err(RejectedMessage { message, error });
            }
            if session.index <= self.fail_through {
                return Err(RejectedMessage {
                    message,
                    error: SendError::Closed,
                });
            }
            if self.blocked == Some(session) {
                if message.lane == Lane::UnreliableFast {
                    self.blocked_datagrams += 1;
                } else {
                    self.blocked_attempts += 1;
                }
                return Err(RejectedMessage {
                    message,
                    error: SendError::WouldBlock,
                });
            }
            if message.is_replaceable() {
                self.snapshots.insert(session, message.payload);
            } else {
                self.queued.push((session, message.payload));
            }
            Ok(())
        }
        fn capabilities(&self, _: SessionId) -> Option<TransportCapabilities> {
            None
        }
        fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
            self.session_limits
                .filter(|(id, _)| *id == session)
                .map(|(_, limits)| limits)
                .or(self.limits)
        }
        fn telemetry(&self, _: SessionId, _now: Timestamp) -> Option<TransportTelemetry> {
            None
        }
        fn flush(&mut self, _: Timestamp) {
            self.sent.append(&mut self.queued);
            self.sent.extend(std::mem::take(&mut self.snapshots));
        }
        fn disconnect(&mut self, session: SessionId, _: DisconnectReason) {
            self.closed.push(session);
        }
    }
    impl reelback_core::ClientTransport for Driver {
        fn poll_client(
            &mut self,
            now: Timestamp,
            out: &mut Vec<reelback_core::ClientTransportEvent>,
            budget: PollBudget,
        ) -> PollOutcome {
            let mut batch = Vec::new();
            let outcome = TransportDriver::poll(self, now, &mut batch, budget);
            out.extend(
                batch
                    .into_iter()
                    .map(reelback_core::ClientTransportEvent::from),
            );
            outcome
        }
        fn try_send(
            &mut self,
            message: OutboundMessage,
            now: Timestamp,
        ) -> Result<(), RejectedMessage> {
            TransportDriver::try_send(self, sid(1), message, now)
        }
        fn capabilities(&self) -> Option<TransportCapabilities> {
            TransportDriver::capabilities(self, sid(1))
        }
        fn payload_limits(&self) -> Option<PayloadLimits> {
            TransportDriver::payload_limits(self, sid(1))
        }
        fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
            TransportDriver::telemetry(self, sid(1), now)
        }
        fn flush(&mut self, now: Timestamp) {
            TransportDriver::flush(self, now);
        }
        fn disconnect(&mut self, reason: DisconnectReason) {
            TransportDriver::disconnect(self, sid(1), reason);
        }
    }
    use reelback_relay::{
        AuthorityStatus, RelayClient, RelayClientEvent as Event, RelayClientState,
        RelayServerConfig,
    };

    fn state(n: u64, authority_epoch: u32, state_seq: u32, bytes: &[u8]) -> RelayWireMessage {
        RelayWireMessage::StateUpdate {
            entity: key(n),
            authority_epoch,
            state_seq,
            teleport_epoch: 0,
            position_m: [0.0; 3],
            payload: bytes.to_vec().into(),
        }
    }

    fn poll_client(client: &mut RelayClient<Driver>) -> (PollOutcome, Vec<Event>) {
        let mut out = Vec::new();
        let outcome = client.poll(Timestamp::from_micros(1), PollBudget::default(), &mut out);
        (outcome, out)
    }

    #[test]
    fn all_recipients_share_the_validated_datagram_allocation() {
        let (mut relay, mut d) = room();
        d.register(1);
        let payload = encode_relay_message(&state(1, 1, 1, b"sample")).unwrap();
        let allocation = payload.as_ptr();
        d.events.push(TransportEvent::Message(InboundMessage {
            session: sid(1),
            lane: Lane::UnreliableFast,
            received_at: Timestamp::ZERO,
            payload: payload.into(),
        }));
        let _ = d.poll_relay(&mut relay, 1);
        let recipients: Vec<_> = d
            .sent
            .iter()
            .filter_map(|(session, bytes)| (bytes.as_ptr() == allocation).then_some(*session))
            .collect();
        assert_eq!(recipients, [sid(2), sid(3), sid(4)]);
        assert_eq!(relay.stats().forwarded_states, 1);
    }

    #[test]
    fn empty_room_reconnect_preserves_last_verified_state_under_the_previous_grant() {
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        let mut d = Driver::default();
        relay.bind_session_peer(sid(1), PeerId(1)).unwrap();
        let _ = d.poll_relay(&mut relay, 0);
        d.register(1);
        d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(1) });
        d.enqueue(
            1,
            RelayWireMessage::StateUpdate {
                entity: key(1),
                authority_epoch: 1,
                state_seq: 99,
                teleport_epoch: 1,
                position_m: [100.0, 0.0, 0.0],
                payload: b"saved".to_vec().into(),
            },
        );
        let _ = d.poll_relay(&mut relay, 1);
        let saved = relay.latest_state(key(1)).unwrap().clone();
        d.events.push(TransportEvent::Disconnected {
            session: sid(1),
            reason: DisconnectReason::RemoteClose(0),
        });
        let _ = d.poll_relay(&mut relay, 2);
        assert_eq!(relay.authority().live_peer_count(), 0);
        relay.bind_session_peer(sid(2), PeerId(2)).unwrap();
        assert!(!d.poll_relay(&mut relay, 3).has_pending_work);
        let mut c = RelayClient::new(Driver::default());
        c.driver_mut().events.push(connected(2, None));
        for (session, payload) in d.sent {
            c.driver_mut()
                .events
                .push(TransportEvent::Message(InboundMessage {
                    session,
                    lane: Lane::ReliableOrdered,
                    received_at: Timestamp::ZERO,
                    payload,
                }));
        }
        let (_, events) = poll_client(&mut c);
        assert!(matches!(
            events.last(),
            Some(Event::InitialStateReady {
                entity_count: 1,
                ..
            })
        ));
        assert_eq!(c.latest_state(key(1)), Some(&saved));
        assert_eq!(c.teleport_epoch(key(1)), 1);
        assert!(c.has_state_authority(key(1)));
        let current = c.lease(key(1)).unwrap();
        assert!(current.authority_epoch > saved.binding.authority_epoch);
        c.send_state_update(key(1), saved.position_m, b"resume")
            .unwrap();
        let _ = poll_client(&mut c);
        let bytes = &c.driver_mut().sent.last().unwrap().1;
        assert!(
            matches!(decode_relay_message(bytes).unwrap(), RelayWireMessage::StateUpdate {
            state_seq: 1, teleport_epoch: 1, authority_epoch, ..
        } if authority_epoch == current.authority_epoch)
        );
    }

    #[test]
    fn same_identity_rejoin_rejects_old_grant_and_keeps_teleport_consumed() {
        let preset = RelayConfig::cooperative();
        preset.validate().unwrap();
        let mut relay = RoomRelayServer::new(preset, PeerId(1)).unwrap();
        let mut d = Driver::default();
        d.events.push(connected(1, Some(PeerId(1))));
        let _ = d.poll_relay(&mut relay, 0);
        d.register(1);
        d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(1) });
        d.enqueue(1, teleported_state(1, 1, 9, 1));
        page(&mut relay, &mut d, 1, 64);
        d.events.push(disconnect(1));
        page(&mut relay, &mut d, 2, 64);
        d.events.push(connected(2, Some(PeerId(1))));
        page(&mut relay, &mut d, 80, 64);
        let mut client = observer(2);
        deliver_reliable(&mut d, 2, &mut client);
        assert_mirror(&relay, &client);
        let binding = client.lease(key(1)).unwrap();
        assert!(binding.authority_epoch > 1);
        assert_eq!(binding.effective_tick, BeforeFrame(80));
        assert!(client.has_state_authority(key(1)));
        d.enqueue(2, teleported_state(1, 1, 10, 1));
        d.enqueue(
            2,
            RelayWireMessage::StateUpdate {
                entity: key(1),
                authority_epoch: binding.authority_epoch,
                state_seq: 1,
                teleport_epoch: 1,
                position_m: [500.0; 3],
                payload: vec![].into(),
            },
        );
        page(&mut relay, &mut d, 81, 64);
        assert!(matches!(
            relay.drain_rejects().as_slice(),
            [
                reelback_relay::RelayRejectNotice {
                    error: RelayError::StaleAuthorityEpoch { received: 1, .. },
                    ..
                },
                reelback_relay::RelayRejectNotice {
                    error: RelayError::KinematicEnvelopeViolation,
                    ..
                }
            ]
        ));
        client
            .send_state_update(key(1), [0.0; 3], b"resume")
            .unwrap();
        let (_, bytes) = client.driver_mut().queued.pop().unwrap();
        d.enqueue(2, decode_relay_message(&bytes).unwrap());
        page(&mut relay, &mut d, 82, 64);
        assert!(relay.drain_rejects().is_empty());
        assert_eq!(relay.latest_state(key(1)).unwrap().state_seq, 1);
    }

    #[test]
    fn blocked_snapshot_rechecks_the_byte_budget_and_despawn_before_retry() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.register(2);
        d.enqueue(1, state(1, 1, 1, &[4; 128]));
        d.enqueue(1, state(2, 1, 1, b"keep"));
        let _ = d.poll_relay(&mut relay, 1);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let page = |r: &mut RoomRelayServer, d: &mut Driver, max_events, max_bytes| {
            d.sent.clear();
            r.tick(
                d,
                Timestamp::from_micros(5),
                BeforeFrame(2),
                PollBudget {
                    max_events,
                    max_bytes,
                },
            )
        };
        // Only the header fits. The first atomic record requires a larger budget.
        assert!(page(&mut relay, &mut d, 2, 64).has_pending_work);
        assert_eq!(d.sent.len(), 1);
        let needed = encode_relay_message(&RelayWireMessage::EntitySnapshot {
            binding: relay.authority().lease(key(1)).unwrap().binding,
            teleport_epoch: 0,
            latest_state: Some(relay.latest_state(key(1)).unwrap().clone()),
        })
        .unwrap()
        .len();
        let short = page(&mut relay, &mut d, 1, needed - 1);
        assert_eq!(short.blocked_event_min_bytes, Some(needed));
        assert!(short.has_pending_work && d.sent.is_empty());
        d.blocked = Some(sid(5));
        assert!(page(&mut relay, &mut d, 1, needed).has_pending_work);
        assert!(d.sent.is_empty());
        d.enqueue(
            1,
            RelayWireMessage::EntityDespawn {
                entity: key(1),
                authority_epoch: 1,
            },
        );
        d.enqueue(1, state(1, 1, 2, b"stale"));
        assert!(page(&mut relay, &mut d, 2, needed).has_pending_work);
        assert!(relay.latest_state(key(1)).is_none());
        assert_eq!(
            relay.drain_rejects().last().unwrap().error,
            RelayError::UnknownEntity
        );
        d.blocked = None;
        assert!(!page(&mut relay, &mut d, 4, 256).has_pending_work);
        let frames: Vec<_> = d
            .sent
            .iter()
            .map(|(s, bytes)| {
                assert_eq!(*s, sid(5));
                decode_relay_message(bytes).unwrap()
            })
            .collect();
        assert!(matches!(frames.as_slice(), [
            RelayWireMessage::EntitySnapshot {binding, latest_state: Some(sample), ..},
            RelayWireMessage::InitialStateReady {entity_count: 1, ..},
        ] if binding.entity == key(2) && sample.payload == b"keep"));
    }

    #[test]
    fn state_sequence_never_wraps_and_restarts_only_on_a_new_grant() {
        use reelback_core::AuthorityBinding;
        use reelback_relay::RelayStateSample;
        let entity = key(1);
        let binding = AuthorityBinding {
            entity,
            owner: PeerId(1),
            authority_epoch: 3,
            effective_tick: BeforeFrame(7),
        };
        let mut d = Driver::default();
        d.events.push(connected(1, None));
        d.enqueue(
            1,
            RelayWireMessage::TopologySync {
                topology_epoch: 2,
                session_owner: PeerId(1),
                local_peer_id: PeerId(1),
            },
        );
        d.enqueue(
            1,
            RelayWireMessage::EntitySnapshot {
                binding,
                teleport_epoch: 0,
                latest_state: Some(RelayStateSample {
                    binding,
                    state_seq: u32::MAX - 1,
                    teleport_epoch: 0,
                    position_m: [0.0; 3],
                    payload: vec![].into(),
                }),
            },
        );
        d.enqueue(
            1,
            RelayWireMessage::InitialStateReady {
                property_count: 0,
                topology_epoch: 2,
                entity_count: 1,
                migrating: true,
            },
        );
        let mut client = RelayClient::new(d);
        let _ = poll_client(&mut client);
        assert_eq!(client.authority_status(entity), AuthorityStatus::Migrating);
        assert_eq!(
            client.send_state_update(entity, [0.0; 3], []),
            Err(RelayError::NotReady)
        );
        client
            .driver_mut()
            .enqueue(1, RelayWireMessage::TopologyReady { topology_epoch: 2 });
        let _ = poll_client(&mut client);
        assert!(client.has_state_authority(entity));
        client.driver_mut().reject = Some(SendError::WouldBlock);
        assert_eq!(
            client.send_state_update(entity, [0.0; 3], []),
            Err(RelayError::Send(SendError::WouldBlock))
        );
        client.driver_mut().reject = None;
        client.send_state_update(entity, [0.0; 3], b"last").unwrap();
        client.driver_mut().enqueue(
            1,
            RelayWireMessage::AuthorityGrant {
                binding,
                teleport_epoch: 0,
            },
        );
        let _ = poll_client(&mut client);
        assert_eq!(
            decode_relay_message(&client.driver_mut().sent.last().unwrap().1).unwrap(),
            state(1, 3, u32::MAX, b"last")
        );
        assert_eq!(
            client.send_state_update(entity, [0.0; 3], []),
            Err(RelayError::SequenceExhausted)
        );
        client.driver_mut().enqueue(
            1,
            RelayWireMessage::AuthorityGrant {
                teleport_epoch: 0,
                binding: AuthorityBinding {
                    authority_epoch: 4,
                    ..binding
                },
            },
        );
        let _ = poll_client(&mut client);
        client
            .send_state_update(entity, [0.0; 3], b"first")
            .unwrap();
        let _ = poll_client(&mut client);
        assert_eq!(
            decode_relay_message(&client.driver_mut().sent.last().unwrap().1).unwrap(),
            state(1, 4, 1, b"first")
        );
    }

    #[test]
    fn entity_snapshot_rejects_truncation_unknown_tags_and_inconsistent_provenance() {
        use reelback_core::AuthorityBinding;
        use reelback_relay::RelayStateSample;
        let binding = AuthorityBinding {
            entity: key(1),
            owner: PeerId(1),
            authority_epoch: 2,
            effective_tick: BeforeFrame(4),
        };
        let sample = RelayStateSample {
            binding,
            state_seq: u32::MAX,
            teleport_epoch: 3,
            position_m: [1.0; 3],
            payload: vec![42; 1024].into(),
        };
        let snapshot = |latest_state| RelayWireMessage::EntitySnapshot {
            binding,
            teleport_epoch: 4,
            latest_state,
        };
        let historical = RelayStateSample {
            binding: AuthorityBinding {
                authority_epoch: 1,
                owner: PeerId(3),
                ..binding
            },
            ..sample.clone()
        };
        for msg in [
            snapshot(None),
            snapshot(Some(sample.clone())),
            snapshot(Some(historical)),
            RelayWireMessage::AuthorityGrant {
                binding,
                teleport_epoch: 4,
            },
        ] {
            let mut bytes = encode_relay_message(&msg).unwrap();
            assert_eq!(decode_relay_message(&bytes).unwrap(), msg);
            for end in 0..bytes.len() {
                assert!(decode_relay_message(&bytes[..end]).is_err());
            }
            for tag in [0x0d, 0x0e] {
                let mut old = bytes.clone();
                old[0] = tag;
                assert_eq!(decode_relay_message(&old), Err(RelayError::Malformed));
            }
            bytes.push(0);
            assert_eq!(decode_relay_message(&bytes), Err(RelayError::Malformed));
        }
        for invalid in [
            RelayStateSample {
                teleport_epoch: 5,
                ..sample.clone()
            },
            RelayStateSample {
                binding: AuthorityBinding {
                    owner: PeerId(8),
                    ..binding
                },
                ..sample.clone()
            },
            RelayStateSample {
                binding: AuthorityBinding {
                    entity: key(2),
                    ..binding
                },
                ..sample
            },
        ] {
            assert_eq!(
                encode_relay_message(&snapshot(Some(invalid))),
                Err(RelayError::Malformed)
            );
        }
    }

    #[test]
    fn borrowed_frames_match_owned_frames_and_reject_malformed_payloads() {
        use reelback_relay::{MAX_RELAY_STATE_PAYLOAD, encode_state_update};
        for size in [0, 1, MAX_RELAY_STATE_PAYLOAD] {
            let payload = vec![77; size];
            let expected = state(1, 2, 3, &payload);
            let mut frame = encode_state_update(key(1), 2, 3, 0, [0.0; 3], &payload).unwrap();
            assert_eq!(frame, encode_relay_message(&expected).unwrap());
            assert_eq!(decode_relay_message(&frame).unwrap(), expected);
            assert!(decode_relay_message(&frame[..frame.len() - 1]).is_err());
            frame.push(0);
            assert!(decode_relay_message(&frame).is_err());
        }
        assert_eq!(
            encode_state_update(key(1), 1, 1, 0, [0.0; 3], &[0; MAX_RELAY_STATE_PAYLOAD + 1]),
            Err(RelayError::PayloadInvalid)
        );
        assert_eq!(
            encode_state_update(key(1), 1, 1, 0, [f32::NAN; 3], &[]),
            Err(RelayError::PayloadInvalid)
        );
        fn require_error<E: core::error::Error>() {}
        require_error::<RelayError>();
    }

    #[test]
    fn ack_retries_only_backpressure_and_surfaces_a_single_permanent_fault() {
        for error in [
            SendError::NotConnected,
            SendError::TooLarge {
                actual: 5,
                maximum: 4,
            },
            SendError::UnsupportedLane,
            SendError::Closed,
        ] {
            let mut d = Driver {
                reject: Some(SendError::WouldBlock),
                ..Default::default()
            };
            d.events.push(connected(1, None));
            d.enqueue(
                1,
                RelayWireMessage::TopologySync {
                    topology_epoch: 2,
                    session_owner: PeerId(1),
                    local_peer_id: PeerId(2),
                },
            );
            let mut c = RelayClient::new(d);
            assert!(poll_client(&mut c).0.has_pending_work);
            assert!(poll_client(&mut c).0.has_pending_work);
            c.driver_mut().reject = Some(error);
            let (result, events) = poll_client(&mut c);
            assert!(!result.has_pending_work);
            assert_eq!(
                events,
                [Event::Fault {
                    error: RelayError::Send(error)
                }]
            );
            assert_eq!(
                c.state(),
                RelayClientState::Faulted {
                    error: RelayError::Send(error)
                }
            );
            assert_writes_blocked(&mut c, RelayError::Send(error));
            c.driver_mut().reject = None;
            assert!(poll_client(&mut c).1.is_empty());
            assert!(c.driver_mut().sent.is_empty());
        }
    }

    #[test]
    fn flush_sequence_and_capacity_checks_precede_world_mutation() {
        let limits = RelayServerConfig {
            max_state_payload_bytes: 3,
            max_cached_state_bytes: 4,
            ..Default::default()
        };
        let mut relay =
            RoomRelayServer::with_config(RelayConfig::default(), PeerId(1), limits).unwrap();
        let mut d = Driver::default();
        for n in 1..=3 {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        let _ = d.poll_relay(&mut relay, 0);
        assert_eq!(d.sent.len(), 6);
        d.register(1);
        d.register(2);
        d.enqueue(1, state(1, 1, 5, b"abc"));
        d.enqueue(1, state(1, 1, 4, b"old"));
        d.enqueue(1, state(1, 1, 5, b"dup"));
        d.enqueue(1, state(1, 1, 6, b"long"));
        d.enqueue(1, state(2, 1, 1, b"ab"));
        let _ = d.poll_relay(&mut relay, 1);
        assert_eq!(d.sent.len(), 8);
        for n in 2..=3 {
            assert!(d.sent.iter().any(|(id, b)| *id == sid(n)
                && decode_relay_message(b).unwrap() == state(1, 1, 5, b"abc")));
        }
        assert_eq!(
            relay
                .drain_rejects()
                .iter()
                .map(|r| r.error)
                .collect::<Vec<_>>(),
            [
                RelayError::StaleStateSequence,
                RelayError::StaleStateSequence,
                RelayError::StateCapacityExceeded,
                RelayError::StateCapacityExceeded
            ]
        );
        assert_eq!(relay.latest_state(key(1)).unwrap().payload, b"abc");
        assert!(relay.latest_state(key(2)).is_none());
        d.enqueue(1, state(1, 1, 6, b"x"));
        d.enqueue(1, state(2, 1, 1, b"abc"));
        d.enqueue(
            2,
            RelayWireMessage::RequestGuestLease {
                request_id: 1,
                entity: key(1),
                hop_depth: 1,
            },
        );
        d.enqueue(2, state(1, 2, 1, b"z"));
        d.enqueue(1, state(1, 1, 7, b"a"));
        let _ = d.poll_relay(&mut relay, 2);
        assert_eq!(relay.latest_state(key(1)).unwrap().payload, b"z");
        assert_eq!(relay.latest_state(key(2)).unwrap().payload, b"abc");
        d.enqueue(
            1,
            RelayWireMessage::EntityDespawn {
                entity: key(2),
                authority_epoch: 1,
            },
        );
        d.enqueue(2, state(1, 2, 2, b"new"));
        let _ = d.poll_relay(&mut relay, 3);
        assert_eq!(relay.latest_state(key(1)).unwrap().payload, b"new");
        assert!(relay.latest_state(key(2)).is_none());
    }

    #[test]
    fn incremental_bootstrap_reconnect_ordering_and_migration() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.register(2);
        d.enqueue(1, state(1, 1, 8, b"persist"));
        d.enqueue(1, state(2, 1, 2, b"other"));
        d.enqueue(
            2,
            RelayWireMessage::RequestGuestLease {
                request_id: 1,
                entity: key(1),
                hop_depth: 1,
            },
        );
        let _ = d.poll_relay(&mut relay, 1);
        let mut client = RelayClient::new(Driver::default());
        for id in [5, 6] {
            relay.bind_session_peer(sid(id), PeerId(42)).unwrap();
            client.driver_mut().events.push(connected(id, None));
            let mut received = Vec::new();
            for page in 0..4 {
                d.sent.clear();
                let outcome = relay.tick(
                    &mut d,
                    Timestamp::from_micros(10),
                    BeforeFrame(2),
                    PollBudget {
                        max_events: 1,
                        max_bytes: 96,
                    },
                );
                assert_eq!(outcome.has_pending_work, page < 3);
                assert_eq!(d.sent.len(), 1);
                let (session, bytes) = d.sent.pop().unwrap();
                assert_eq!(session, sid(id));
                assert!(bytes.len() <= 96);
                client
                    .driver_mut()
                    .events
                    .push(TransportEvent::Message(InboundMessage {
                        session,
                        lane: Lane::ReliableOrdered,
                        received_at: Timestamp::from_micros(10),
                        payload: bytes,
                    }));
                received.extend(poll_client(&mut client).1);
                assert_eq!(client.local_peer_id(), Some(PeerId(42)));
                if page < 3 {
                    assert_eq!(client.authority_status(key(1)), AuthorityStatus::Migrating);
                    assert_eq!(
                        client.send_state_update(key(1), [0.0; 3], []),
                        Err(RelayError::NotReady)
                    );
                }
            }
            assert!(matches!(
                received.last(),
                Some(Event::InitialStateReady {
                    entity_count: 2,
                    ..
                })
            ));
            assert_eq!(
                received
                    .iter()
                    .filter(|e| matches!(e, Event::InitialStateReady { .. }))
                    .count(),
                1
            );
            assert_eq!(client.latest_state(key(1)), relay.latest_state(key(1)));
            assert_eq!(client.latest_state(key(2)), relay.latest_state(key(2)));
            assert_eq!(
                client.authority_status(key(1)),
                AuthorityStatus::Remote(PeerId(2))
            );
            assert_eq!(
                client.send_state_update(key(1), [0.0; 3], []),
                Err(RelayError::MissingAuthority)
            );
            for msg in [
                state(1, 2, 3, b"new"),
                state(1, 2, 1, b"old"),
                state(1, 2, 3, b"dup"),
                state(1, 1, 9, b"late"),
            ] {
                client.driver_mut().enqueue(id, msg);
            }
            assert_eq!(poll_client(&mut client).1.len(), 1);
            assert_eq!(client.latest_state(key(1)).unwrap().payload, b"new");
            let disconnect = || TransportEvent::Disconnected {
                session: sid(id),
                reason: DisconnectReason::RemoteClose(0),
            };
            client.driver_mut().events.push(disconnect());
            d.events.push(disconnect());
            let _ = d.poll_relay(&mut relay, 3);
            let _ = poll_client(&mut client);
            assert!(client.latest_state(key(1)).is_none());
            assert_eq!(client.local_peer_id(), None);
        }
    }

    fn room() -> (RoomRelayServer, Driver) {
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        for n in 1..=4 {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        let mut driver = Driver::default();
        let _ = driver.poll_relay(&mut relay, 0);
        (relay, driver)
    }
    fn disconnect(n: u32) -> TransportEvent {
        TransportEvent::Disconnected {
            session: sid(n),
            reason: DisconnectReason::RemoteClose(0),
        }
    }

    fn page(relay: &mut RoomRelayServer, d: &mut Driver, tick: u64, max_events: usize) {
        d.sent.clear();
        d.blocked_attempts = 0;
        d.blocked_datagrams = 0;
        let _ = relay.tick(
            d,
            Timestamp::from_micros(tick),
            BeforeFrame(tick),
            PollBudget {
                max_events,
                max_bytes: 256,
            },
        );
        assert!(d.blocked_attempts <= 1);
    }

    // Drop all live datagrams and return the client's actual ACKs to the relay.
    fn deliver_reliable(d: &mut Driver, n: u32, client: &mut RelayClient<Driver>) -> Vec<Event> {
        deliver(d, n, client, false)
    }

    fn deliver(d: &mut Driver, n: u32, client: &mut RelayClient<Driver>, live: bool) -> Vec<Event> {
        for (session, bytes) in &d.sent {
            if *session == sid(n) {
                let msg = decode_relay_message(bytes).unwrap();
                if live || msg.required_lane() == Lane::ReliableOrdered {
                    client.driver_mut().enqueue(n, msg);
                }
            }
        }
        let (_, events) = poll_client(client);
        for (_, bytes) in client.driver_mut().sent.drain(..) {
            let ack = decode_relay_message(&bytes).unwrap();
            assert!(matches!(ack, RelayWireMessage::TopologyAck { .. }));
            d.enqueue(n, ack);
        }
        events
    }

    fn observer(n: u32) -> RelayClient<Driver> {
        let mut driver = Driver::default();
        driver.events.push(connected(n, None));
        RelayClient::new(driver)
    }

    #[test]
    fn pre_connect_disconnects_are_visible_without_retiring_another_session() {
        let mut client = RelayClient::new(Driver::default());
        for reason in [
            DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
            DisconnectReason::TimedOut,
            DisconnectReason::TransportFault(reelback_core::TransportFaultKind::Custom(9)),
        ] {
            client
                .driver_mut()
                .events
                .push(TransportEvent::Disconnected {
                    session: sid(5),
                    reason,
                });
            assert_eq!(poll_client(&mut client).1, [Event::Disconnected { reason }]);
            assert!(!client.is_connected());
            assert_eq!(client.local_peer_id(), None);
            assert_eq!(client.topology_epoch(), 0);
        }
        client.driver_mut().events.push(connected(6, None));
        assert_eq!(poll_client(&mut client).1, [Event::Connected]);
        assert!(client.is_connected());
    }

    fn assert_mirror(relay: &RoomRelayServer, client: &RelayClient<Driver>) {
        for lease in relay.authority().leases() {
            let entity = lease.binding.entity;
            assert_eq!(client.lease(entity), Some(lease.binding));
            assert_eq!(client.teleport_epoch(entity), lease.teleport_epoch);
            assert_eq!(
                client.latest_state(entity),
                relay.latest_state(entity),
                "{entity:?}"
            );
        }
    }

    #[test]
    fn single_snapshot_slot_preserves_independent_entities() {
        let (mut relay, mut d) = room();
        for n in 1..=2 {
            d.register(n);
        }
        let _ = d.poll_relay(&mut relay, 1);
        for n in 1..=2 {
            d.enqueue(1, state(n, 1, 1, b"live"));
        }
        let _ = d.poll_relay(&mut relay, 2);
        let entities: Vec<_> = d
            .sent
            .iter()
            .filter_map(
                |(session, frame)| match decode_relay_message(frame).unwrap() {
                    RelayWireMessage::StateUpdate { entity, .. } if *session == sid(2) => {
                        Some(entity)
                    }
                    _ => None,
                },
            )
            .collect();
        assert_eq!(entities, [key(1), key(2)]);
    }

    #[test]
    fn empty_room_rejoin_stamps_the_connected_frame_on_the_wire() {
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        let mut d = Driver::default();
        d.events.push(connected(1, Some(PeerId(1))));
        let _ = d.poll_relay(&mut relay, 0);
        d.register(1);
        let _ = d.poll_relay(&mut relay, 1);
        d.events.push(disconnect(1));
        let _ = d.poll_relay(&mut relay, 2);
        assert_eq!(relay.authority().live_peer_count(), 0);
        d.events.push(connected(2, Some(PeerId(2))));
        let _ = d.poll_relay(&mut relay, 80);
        let mut client = observer(2);
        deliver_reliable(&mut d, 2, &mut client);
        let grant = client.lease(key(1)).unwrap();
        assert_eq!(grant.owner, PeerId(2));
        assert_eq!(grant.effective_tick, BeforeFrame(80));
    }

    #[test]
    fn hot_join_coalesces_consecutive_teleports_past_the_control_fifo_limit() {
        let (mut relay, mut d) = room();
        for n in 1..=300 {
            d.register(n);
            d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(n) });
            d.enqueue(1, teleported_state(n, 1, 1, 1));
        }
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        // Leave ten records ahead of the scan. All others must be corrected in place.
        for tick in 2..=292 {
            page(&mut relay, &mut d, tick, 1);
            assert_eq!(d.sent.len(), 1);
            deliver_reliable(&mut d, 5, &mut client);
        }
        assert_eq!(client.teleport_epoch(key(290)), 1);
        assert!(client.lease(key(291)).is_none());
        d.blocked = Some(sid(5));
        for n in 1..=300 {
            let auth = RelayWireMessage::AuthorizeTeleport { entity: key(n) };
            d.enqueue(1, auth.clone());
            d.enqueue(1, auth.clone());
            d.enqueue(
                1,
                RelayWireMessage::StateUpdate {
                    entity: key(n),
                    authority_epoch: 1,
                    state_seq: 2,
                    teleport_epoch: 3,
                    position_m: [500.0, n as f32, 1.0],
                    payload: b"resting".to_vec().into(),
                },
            );
            d.enqueue(1, auth);
        }
        page(&mut relay, &mut d, 293, 1);
        assert_eq!((d.blocked_datagrams, d.blocked_attempts), (0, 1));
        assert!(!d.sent.iter().any(|(s, _)| *s == sid(5)));
        d.blocked = None;
        let mut seen = std::collections::BTreeSet::new();
        let mut ready = false;
        for tick in 294..=601 {
            page(&mut relay, &mut d, tick, 1);
            assert!(
                d.sent.len() <= 64
                    && d.sent.iter().map(|(_, b)| b.len()).sum::<usize>() <= 16 * 1024
            );
            for (session, bytes) in &d.sent {
                assert_eq!(*session, sid(5));
                assert!(!ready);
                match decode_relay_message(bytes).unwrap() {
                    RelayWireMessage::EntitySnapshot {
                        binding,
                        teleport_epoch: 4,
                        latest_state: Some(sample),
                    } => {
                        assert!(seen.insert(binding.entity));
                        assert_eq!(sample.teleport_epoch, 3);
                        assert_eq!(sample.payload, b"resting");
                    }
                    RelayWireMessage::InitialStateReady {
                        entity_count: 300, ..
                    } => ready = true,
                    other => panic!("unexpected bootstrap frame {other:?}"),
                }
            }
            deliver_reliable(&mut d, 5, &mut client);
            if ready {
                break;
            }
        }
        assert!(ready && seen.len() == 300);
        assert!(matches!(client.state(), RelayClientState::Ready { .. }));
        assert!(d.closed.is_empty());
        assert!(relay.drain_rejects().is_empty());
        assert_mirror(&relay, &client);
        assert!(!d.poll_relay(&mut relay, 602).has_pending_work);
    }

    #[test]
    fn dirty_snapshots_coalesce_until_ready_then_resume_live_fanout() {
        let (mut relay, mut d) = room();
        for n in 1..=2 {
            d.register(n);
            d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(n) });
        }
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        page(&mut relay, &mut d, 2, 3);
        deliver_reliable(&mut d, 5, &mut client);
        for seq in 1..=2 {
            d.blocked = (seq == 1).then_some(sid(5));
            for n in 1..=2 {
                d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(n) });
                d.enqueue(1, teleported_state(n, 1, seq, seq + 1));
            }
            page(&mut relay, &mut d, u64::from(seq) + 2, 1);
            assert_eq!(d.blocked_datagrams, 0);
            deliver_reliable(&mut d, 5, &mut client);
        }
        assert_mirror(&relay, &client);
        for n in 1..=2 {
            d.enqueue(1, teleported_state(n, 1, 3, 3));
        }
        page(&mut relay, &mut d, 5, 1);
        let events = deliver(&mut d, 5, &mut client, true);
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|e| matches!(e, Event::RemoteStateUpdated { state_seq: 3, .. }))
        );
        assert_mirror(&relay, &client);
    }

    #[test]
    fn resting_samples_below_the_authorization_ceiling_survive_ready_and_retry() {
        for (sample_epoch, ceiling) in [(2, 3), (1, 2)] {
            let (mut relay, mut d) = room();
            d.register(1);
            let auth = RelayWireMessage::AuthorizeTeleport { entity: key(1) };
            d.enqueue(1, auth.clone());
            page(&mut relay, &mut d, 1, 64);
            relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
            let mut client = observer(5);
            for tick in 2..=3 {
                page(&mut relay, &mut d, tick, 1);
                deliver_reliable(&mut d, 5, &mut client);
            }
            assert_eq!(client.teleport_epoch(key(1)), 1);
            d.enqueue(1, auth.clone());
            d.enqueue(1, teleported_state(1, 1, 2, sample_epoch));
            if ceiling == 3 {
                d.enqueue(1, auth);
            }
            for tick in 4..=8 {
                d.blocked = (tick == 4).then_some(sid(5));
                page(&mut relay, &mut d, tick, 1);
                deliver_reliable(&mut d, 5, &mut client);
            }
            assert!(relay.drain_rejects().is_empty());
            assert_eq!(client.teleport_epoch(key(1)), ceiling);
            assert_eq!(
                client.latest_state(key(1)).unwrap().teleport_epoch,
                sample_epoch
            );
            assert_mirror(&relay, &client);
        }
    }

    #[test]
    fn stationary_after_second_teleport_converges_without_live_datagrams() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.enqueue(1, state(1, 1, 1, b"seed"));
        d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(1) });
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        let mut jumped = false;
        for tick in 2..=12 {
            page(&mut relay, &mut d, tick, 1);
            let events = deliver_reliable(&mut d, 5, &mut client);
            if !jumped && client.teleport_epoch(key(1)) == 1 {
                assert!(
                    !events
                        .iter()
                        .any(|e| matches!(e, Event::InitialStateReady { .. }))
                );
                d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(1) });
                d.enqueue(
                    1,
                    RelayWireMessage::StateUpdate {
                        entity: key(1),
                        authority_epoch: 1,
                        state_seq: 2,
                        teleport_epoch: 2,
                        position_m: [500.0, 1.0, 2.0],
                        payload: b"stationary".to_vec().into(),
                    },
                );
                jumped = true;
            }
        }
        assert!(relay.drain_rejects().is_empty());
        assert_eq!(client.teleport_epoch(key(1)), 2);
        let sample = client.latest_state(key(1)).unwrap();
        assert_eq!(sample.position_m, [500.0, 1.0, 2.0]);
        assert_eq!(sample.payload, b"stationary");
    }

    #[test]
    fn teleport_every_tick_cannot_restart_one_slot_bootstrap() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.enqueue(1, state(1, 1, 1, b"seed"));
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        let mut grants = 0;
        for tick in 2..=8 {
            d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(1) });
            page(&mut relay, &mut d, tick, 1);
            let events = deliver_reliable(&mut d, 5, &mut client);
            grants += events
                .iter()
                .filter(|e| matches!(e, Event::AuthorityGranted { .. }))
                .count();
            if events
                .iter()
                .any(|e| matches!(e, Event::InitialStateReady { .. }))
            {
                assert_eq!(grants, 1);
                assert_eq!(client.latest_state(key(1)).unwrap().payload, b"seed");
                page(&mut relay, &mut d, tick + 1, 8);
                deliver_reliable(&mut d, 5, &mut client);
                assert_eq!(client.teleport_epoch(key(1)), (tick - 1) as u32);
                assert!(relay.drain_rejects().is_empty());
                return;
            }
        }
        panic!("teleport restarted bootstrap");
    }

    #[test]
    fn independent_reliable_refreshes_survive_total_datagram_loss() {
        let (mut relay, mut d) = room();
        for n in 1..=2 {
            d.register(n);
            d.enqueue(1, state(n, 1, 1, b"seed"));
        }
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        page(&mut relay, &mut d, 2, 3);
        deliver_reliable(&mut d, 5, &mut client);
        for n in 1..=2 {
            d.enqueue(1, state(n, 1, 2, b"fresh"));
            d.blocked = (n == 1).then_some(sid(5));
            page(&mut relay, &mut d, n + 2, 1);
            let events = deliver_reliable(&mut d, 5, &mut client);
            if n == 2 {
                assert!(matches!(
                    events.last(),
                    Some(Event::InitialStateReady { .. })
                ));
            }
        }
        for n in 1..=2 {
            assert_eq!(client.latest_state(key(n)).unwrap().state_seq, 2);
        }
        assert_mirror(&relay, &client);
    }

    #[test]
    fn continuous_updates_finish_one_slot_bootstrap_without_replaying_grants() {
        let (mut relay, mut d) = room();
        for n in 1..=10 {
            d.register(n);
        }
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        let mut grants = 0;
        // The scripted driver injects a whole input batch independently of the page budget.
        // Dirty replays must keep up even when changes outpace the scan.
        for seq in 1..=32 {
            for n in 1..=10 {
                d.enqueue(1, state(n, 1, seq, &[n as u8]));
            }
            page(&mut relay, &mut d, u64::from(seq) + 1, 1);
            let events = deliver(&mut d, 5, &mut client, true);
            grants += events
                .iter()
                .filter(|e| matches!(e, Event::AuthorityGranted { .. }))
                .count();
            if events.contains(&Event::InitialStateReady {
                property_count: 0,
                topology_epoch: 1,
                entity_count: 10,
            }) {
                assert_eq!(grants, 10);
                assert!(relay.drain_rejects().is_empty());
                assert_mirror(&relay, &client);
                for n in 1..=10 {
                    assert_eq!(client.latest_state(key(n)).unwrap().state_seq, seq);
                }
                return;
            }
        }
        panic!("live state traffic prevented bootstrap completion");
    }

    #[test]
    fn hot_join_finishes_at_and_across_the_default_page_boundary() {
        for count in [63, 64, 65] {
            let (mut relay, mut d) = room();
            for n in 1..=count {
                d.register(n);
            }
            let _ = d.poll_relay(&mut relay, 1);
            relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
            let mut client = observer(5);
            let mut grants = 0;
            let mut ready = 0;
            for seq in 1..=4 {
                for n in 1..=count {
                    d.enqueue(1, state(n, 1, seq, b"x"));
                }
                let _ = d.poll_relay(&mut relay, u64::from(seq) + 1);
                let events = deliver(&mut d, 5, &mut client, true);
                for event in events {
                    match event {
                        Event::AuthorityGranted { .. } => grants += 1,
                        Event::InitialStateReady { entity_count, .. } => {
                            assert_eq!(u64::from(entity_count), count);
                            ready += 1;
                        }
                        _ => {}
                    }
                }
                if seq == 3 {
                    assert!(
                        matches!(client.state(), RelayClientState::Ready { .. }),
                        "{count} entities"
                    );
                }
            }
            assert_eq!((grants, ready), (count, 1));
            assert!(relay.drain_rejects().is_empty());
            assert_mirror(&relay, &client);
        }
    }

    #[test]
    fn structural_changes_survive_the_state_refresh_cut() {
        let (mut relay, mut d) = room();
        for n in 1..=65 {
            d.register(n);
        }
        let _ = d.poll_relay(&mut relay, 1);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        for seq in 1..=2 {
            for n in 1..=65 {
                d.enqueue(1, state(n, 1, seq, b"x"));
            }
            assert!(
                d.poll_relay(&mut relay, u64::from(seq) + 1)
                    .has_pending_work
            );
            deliver_reliable(&mut d, 5, &mut client);
        }
        // The first keys have already consumed their refresh. Structural changes
        // still have to reach the ordered projection before Ready.
        d.enqueue(2, grab(1));
        d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(2) });
        d.enqueue(1, teleported_state(2, 1, 3, 1));
        d.enqueue(
            1,
            RelayWireMessage::EntityDespawn {
                entity: key(3),
                authority_epoch: 1,
            },
        );
        assert!(!d.poll_relay(&mut relay, 4).has_pending_work);
        let events = deliver_reliable(&mut d, 5, &mut client);
        assert!(matches!(
            events.last(),
            Some(Event::InitialStateReady {
                entity_count: 64,
                ..
            })
        ));
        assert_eq!(client.lease(key(1)).unwrap().owner, PeerId(2));
        assert_eq!(client.teleport_epoch(key(2)), 1);
        assert!(client.lease(key(3)).is_none());
        assert_mirror(&relay, &client);
    }

    #[test]
    fn pending_despawn_survives_global_tombstone_eviction() {
        let mut relay = RoomRelayServer::new(
            RelayConfig {
                max_entities: 1,
                ..Default::default()
            },
            PeerId(1),
        )
        .unwrap();
        let mut d = Driver::default();
        relay.bind_session_peer(sid(1), PeerId(1)).unwrap();
        let _ = d.poll_relay(&mut relay, 0);
        d.register(1);
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(2), PeerId(2)).unwrap();
        let mut client = observer(2);
        page(&mut relay, &mut d, 2, 2);
        deliver_reliable(&mut d, 2, &mut client);
        assert!(client.lease(key(1)).is_some());
        d.blocked = Some(sid(2));
        page(&mut relay, &mut d, 3, 64);
        assert_eq!(d.blocked_attempts, 1);
        for n in 1..=3 {
            if n > 1 {
                d.register(n);
            }
            d.enqueue(
                1,
                RelayWireMessage::EntityDespawn {
                    entity: key(n),
                    authority_epoch: 1,
                },
            );
        }
        page(&mut relay, &mut d, 4, 64);
        assert!(!relay.authority().is_despawned(key(1)));
        assert_eq!(d.blocked_attempts, 1);
        d.blocked = None;
        page(&mut relay, &mut d, 5, 64);
        let events = deliver_reliable(&mut d, 2, &mut client);
        assert!(
            matches!(events.as_slice(), [Event::EntityDespawned { entity, authority_epoch: 1 }, Event::InitialStateReady { entity_count: 0, .. }] if *entity == key(1))
        );
        assert!(client.lease(key(1)).is_none());
        assert!(d.closed.is_empty());
        assert!(relay.drain_rejects().is_empty());
    }

    #[test]
    fn repeated_despawn_after_key_reuse_preserves_the_scanned_epoch() {
        let mut relay = RoomRelayServer::new(
            RelayConfig {
                max_entities: 2,
                ..Default::default()
            },
            PeerId(1),
        )
        .unwrap();
        let mut d = Driver::default();
        for n in 1..=2 {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        page(&mut relay, &mut d, 0, 64);
        d.register(1);
        d.enqueue(2, grab(1));
        page(&mut relay, &mut d, 1, 64);

        relay.bind_session_peer(sid(3), PeerId(3)).unwrap();
        let mut client = observer(3);
        page(&mut relay, &mut d, 2, 2);
        deliver_reliable(&mut d, 3, &mut client);
        assert_eq!(client.lease(key(1)).unwrap().authority_epoch, 2);

        // Block replay until the global tombstone expires.
        d.blocked = Some(sid(3));
        let despawn = |n, authority_epoch| RelayWireMessage::EntityDespawn {
            entity: key(n),
            authority_epoch,
        };
        d.enqueue(1, despawn(1, 2));
        for n in 2..=5 {
            d.register(n);
            d.enqueue(1, despawn(n, 1));
        }
        page(&mut relay, &mut d, 3, 64);
        assert!(!relay.authority().is_despawned(key(1)));
        assert_eq!(d.blocked_attempts, 1);
        d.register(1);
        d.enqueue(1, despawn(1, 1));
        d.blocked = None;
        page(&mut relay, &mut d, 4, 64);
        assert!(relay.drain_rejects().is_empty());
        let events = deliver_reliable(&mut d, 3, &mut client);
        assert!(matches!(events.as_slice(), [
            Event::EntityDespawned { entity, authority_epoch },
            Event::InitialStateReady { entity_count: 0, .. }
        ] if *entity == key(1) && *authority_epoch >= 2));
        assert!(matches!(client.state(), RelayClientState::Ready { .. }));
        assert!(client.lease(key(1)).is_none());
    }

    #[test]
    fn reused_key_is_announced_after_its_pending_despawn() {
        let mut relay = RoomRelayServer::new(
            RelayConfig {
                max_entities: 1,
                ..Default::default()
            },
            PeerId(1),
        )
        .unwrap();
        let mut d = Driver::default();
        relay.bind_session_peer(sid(1), PeerId(1)).unwrap();
        let _ = d.poll_relay(&mut relay, 0);
        d.register(1);
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(2), PeerId(2)).unwrap();
        let mut client = observer(2);
        page(&mut relay, &mut d, 2, 2);
        deliver_reliable(&mut d, 2, &mut client);
        for n in 1..=3 {
            if n > 1 {
                d.register(n);
            }
            d.enqueue(
                1,
                RelayWireMessage::EntityDespawn {
                    entity: key(n),
                    authority_epoch: 1,
                },
            );
        }
        d.register(1);
        d.enqueue(1, state(1, 1, 1, b"replacement"));
        page(&mut relay, &mut d, 3, 64);
        let events = deliver_reliable(&mut d, 2, &mut client);
        assert!(matches!(
            events.as_slice(),
            [
                Event::EntityDespawned { .. },
                Event::AuthorityGranted { .. },
                Event::RemoteStateUpdated { .. },
                Event::InitialStateReady {
                    entity_count: 1,
                    ..
                }
            ]
        ));
        assert!(relay.drain_rejects().is_empty());
        assert_mirror(&relay, &client);
    }

    #[test]
    fn reliable_limit_reserves_the_historical_grant_before_handover() {
        let (mut relay, mut d) = room();
        let limits = PayloadLimits {
            max_reliable_message: 1024,
            max_unreliable_payload: 999,
            ..Default::default()
        };
        d.limits = Some(limits);
        d.register(1);
        for size in [960, 953, 952] {
            d.enqueue(1, state(1, 1, 1, &vec![7; size]));
        }
        let _ = d.poll_relay(&mut relay, 1);
        let errors: Vec<_> = relay.drain_rejects().into_iter().map(|r| r.error).collect();
        assert_eq!(errors, [RelayError::StateCapacityExceeded; 2]);
        assert_eq!(relay.latest_state(key(1)).unwrap().payload.len(), 952);
        d.enqueue(2, grab(1));
        let _ = d.poll_relay(&mut relay, 2);
        assert!(
            d.sent
                .iter()
                .any(|(session, frame)| *session == sid(2) && frame.len() == 1024)
        );
        let mut join = connected(5, Some(PeerId(5)));
        if let TransportEvent::Connected {
            limits: negotiated, ..
        } = &mut join
        {
            *negotiated = limits;
        }
        d.events.push(join);
        let _ = d.poll_relay(&mut relay, 3);
        assert!(
            d.sent
                .iter()
                .any(|(session, frame)| *session == sid(5) && frame.len() == 1024)
        );
        assert!(d.closed.is_empty());
        let mut client = observer(5);
        deliver_reliable(&mut d, 5, &mut client);
        assert!(matches!(client.state(), RelayClientState::Ready { .. }));
        assert_eq!(client.lease(key(1)).unwrap().owner, PeerId(2));
        assert_eq!(
            client.latest_state(key(1)).unwrap().binding.owner,
            PeerId(1)
        );
        assert_mirror(&relay, &client);
    }

    #[test]
    fn incompatible_joiner_is_rejected_before_publishing_a_partial_topology() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.enqueue(1, state(1, 1, 1, &[7; 960]));
        let _ = d.poll_relay(&mut relay, 1);
        let mut join = connected(5, Some(PeerId(5)));
        if let TransportEvent::Connected { limits, .. } = &mut join {
            limits.max_reliable_message = 1024;
        }
        d.events.push(join);
        let _ = d.poll_relay(&mut relay, 2);
        assert_eq!(d.closed, [sid(5)]);
        assert_eq!(relay.peer_for_session(sid(5)), None);
        assert!(d.sent.is_empty());
    }

    #[test]
    fn pull_ttl_waits_for_the_elected_owner_to_finish_paging() {
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        for n in 1..=3 {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        let mut d = Driver::default();
        let mut owner = observer(2);
        let mut collaborator = observer(3);
        let _ = d.poll_relay(&mut relay, 0);
        deliver_reliable(&mut d, 2, &mut owner);
        deliver_reliable(&mut d, 3, &mut collaborator);
        for n in 1..=4 {
            d.register(n);
        }
        let _ = d.poll_relay(&mut relay, 1);
        deliver_reliable(&mut d, 2, &mut owner);
        deliver_reliable(&mut d, 3, &mut collaborator);
        d.enqueue(
            3,
            RelayWireMessage::CollaboratorPull {
                entity: key(1),
                pull_xyz: [4., 0., 0.],
                ttl_ticks: 2,
            },
        );
        let _ = d.poll_relay(&mut relay, 2);
        assert_eq!(relay.stats().forwarded_pulls, 1);
        d.events.push(disconnect(1));
        page(&mut relay, &mut d, 3, 2);
        deliver_reliable(&mut d, 2, &mut owner);
        deliver_reliable(&mut d, 3, &mut collaborator);
        page(&mut relay, &mut d, 4, 2);
        deliver_reliable(&mut d, 2, &mut owner);
        assert!(!relay.authority().barrier().is_active());
        assert_eq!(owner.lease(key(1)).unwrap().owner, PeerId(2));
        assert!(matches!(
            owner.state(),
            RelayClientState::Bootstrapping { .. }
        ));
        assert_eq!(relay.authority().active_pull_entity_count(), 1);
        // Skipped frames while the owner is still paging also freeze TTL.
        let _ = d.poll_relay(&mut relay, 9);
        let events = deliver(&mut d, 2, &mut owner, true);
        assert!(events.contains(&Event::CollaboratorPullReceived {
            entity: key(1),
            pull_xyz: [2., 0., 0.],
            ttl_ticks: 1
        }));
        assert_eq!(relay.stats().forwarded_pulls, 2);
        assert_eq!(relay.authority().active_pull_entity_count(), 0);
        assert!(relay.drain_rejects().is_empty());
    }

    #[test]
    fn first_state_after_an_empty_grant_survives_loss_and_pending_despawn() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.register(2);
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        page(&mut relay, &mut d, 2, 3);
        deliver_reliable(&mut d, 5, &mut client);
        assert!(client.lease(key(2)).is_some());
        d.enqueue(1, state(1, 1, 1, b"first"));
        d.enqueue(
            1,
            RelayWireMessage::EntityDespawn {
                entity: key(2),
                authority_epoch: 1,
            },
        );
        page(&mut relay, &mut d, 3, 1);
        let events = deliver_reliable(&mut d, 5, &mut client);
        assert_eq!(client.latest_state(key(1)).unwrap().payload, b"first");
        assert!(client.lease(key(2)).is_none());
        assert!(matches!(
            events.as_slice(),
            [
                Event::RemoteStateUpdated { .. },
                Event::EntityDespawned { .. },
                Event::InitialStateReady {
                    property_count: 0,
                    topology_epoch: 1,
                    entity_count: 1
                }
            ]
        ));
    }

    fn granted(binding: reelback_core::AuthorityBinding, teleport_epoch: u32) -> RelayWireMessage {
        RelayWireMessage::LeaseDecision {
            request_id: 1,
            entity: binding.entity,
            outcome: reelback_relay::LeaseDecisionOutcome::Granted {
                binding,
                teleport_epoch,
            },
        }
    }
    fn superseded() -> RelayWireMessage {
        RelayWireMessage::LeaseDecision {
            request_id: 1,
            entity: key(1),
            outcome: reelback_relay::LeaseDecisionOutcome::Denied(
                reelback_relay::LeaseDenyReason::OwnerChanged,
            ),
        }
    }
    fn grab(n: u64) -> RelayWireMessage {
        RelayWireMessage::RequestGuestLease {
            request_id: 1,
            entity: key(n),
            hop_depth: 1,
        }
    }

    fn pose(epoch: u32, seq: u32, x: u8) -> RelayWireMessage {
        RelayWireMessage::StateUpdate {
            entity: key(1),
            authority_epoch: epoch,
            state_seq: seq,
            teleport_epoch: 0,
            position_m: [f32::from(x), 0.0, 0.0],
            payload: vec![x].into(),
        }
    }

    fn frames_for(d: &Driver, n: u32) -> Vec<RelayWireMessage> {
        d.sent
            .iter()
            .filter(|(s, _)| *s == sid(n))
            .map(|(_, bytes)| decode_relay_message(bytes).unwrap())
            .collect()
    }

    fn client_frames(d: &Driver) -> Vec<RelayWireMessage> {
        d.sent
            .iter()
            .map(|(_, bytes)| decode_relay_message(bytes).unwrap())
            .collect()
    }

    #[test]
    fn live_control_recovery_keeps_up_with_ten_peer_fanout() {
        let (mut relay, mut d) = room();
        for n in 5..=10 {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        assert!(!d.poll_relay(&mut relay, 1).has_pending_work);
        d.blocked = Some(sid(10));
        for n in 1..=70 {
            d.register(n);
        }
        assert!(d.poll_relay(&mut relay, 2).has_pending_work);
        assert_eq!(d.blocked_attempts, 1);
        d.blocked = None;
        for tick in 3..=22 {
            let first = (tick - 2) * 70 + 1;
            for n in first..first + 70 {
                d.register(n);
            }
            assert!(!d.poll_relay(&mut relay, tick).has_pending_work);
            assert!(d.closed.is_empty());
            for peer in 1..=10 {
                let start = if tick == 3 && peer == 10 { 1 } else { first };
                let grants = frames_for(&d, peer);
                assert!(
                    grants
                        .iter()
                        .map(|frame| match frame {
                            RelayWireMessage::AuthorityGrant { binding, .. } => binding.entity,
                            other => panic!("unexpected frame {other:?}"),
                        })
                        .eq((start..first + 70).map(key))
                );
            }
        }
    }

    #[test]
    fn concurrent_recovery_drains_more_than_one_poll_budget_under_load() {
        let (mut relay, mut d) = room();
        d.reject = Some(SendError::WouldBlock);
        let mut sent = Vec::new();
        for tick in 1..=3 {
            for n in (tick - 1) * 70 + 1..=tick * 70 {
                d.register(n);
            }
            let outcome = d.poll_relay(&mut relay, tick);
            d.reject = None;
            sent.append(&mut d.sent);
            if tick == 3 {
                // Two retry passes cover the original 280 controls, even with
                // another 280 incoming on each tick.
                assert!(!outcome.has_pending_work);
            }
        }
        assert!(d.closed.is_empty());
        d.sent = sent;
        let expected: Vec<_> = (1..=210)
            .map(|n| RelayWireMessage::AuthorityGrant {
                binding: relay.authority().lease(key(n)).unwrap().binding,
                teleport_epoch: 0,
            })
            .collect();
        for peer in 1..=4 {
            assert_eq!(frames_for(&d, peer), expected);
        }
    }

    #[test]
    fn full_control_fifo_recovers_before_expiry_and_inbound_fanout() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.enqueue(2, grab(1));
        let expiry = d.poll_relay(&mut relay, 1).next_wakeup.unwrap();
        d.blocked = Some(sid(3));
        for n in 2..=257 {
            d.register(n);
        }
        assert!(d.poll_relay(&mut relay, 2).has_pending_work);
        assert_eq!(d.blocked_attempts, 1);
        assert!(d.closed.is_empty());
        d.blocked = None;
        d.register(258);
        assert!(
            !d.poll_relay(&mut relay, expiry.as_micros())
                .has_pending_work
        );
        assert!(d.closed.is_empty());
        assert_eq!(relay.peer_for_session(sid(3)), Some(PeerId(3)));
        let expected: Vec<_> = (2..=257)
            .chain([1, 258])
            .map(|n| RelayWireMessage::AuthorityGrant {
                binding: relay.authority().lease(key(n)).unwrap().binding,
                teleport_epoch: 0,
            })
            .collect();
        assert_eq!(frames_for(&d, 3), expected);
    }

    #[test]
    fn superseded_handoff_follows_intervening_entity_grant() {
        let (mut relay, mut d) = room();
        d.register(1);
        let _ = d.poll_relay(&mut relay, 1);
        d.blocked = Some(sid(2));
        d.enqueue(2, grab(1));
        d.register(2);
        d.enqueue(
            1,
            RelayWireMessage::EntityDespawn {
                entity: key(1),
                authority_epoch: 2,
            },
        );
        assert!(d.poll_relay(&mut relay, 2).has_pending_work);
        d.blocked = None;
        assert!(!d.poll_relay(&mut relay, 3).has_pending_work);
        assert_eq!(
            frames_for(&d, 2),
            [
                RelayWireMessage::AuthorityGrant {
                    binding: relay.authority().lease(key(2)).unwrap().binding,
                    teleport_epoch: 0,
                },
                RelayWireMessage::EntityDespawned {
                    entity: key(1),
                    authority_epoch: 2
                },
                superseded(),
            ]
        );
    }

    #[test]
    fn regrant_to_blocked_owner_moves_refresh_behind_intervening_grant() {
        let (mut relay, mut d) = room();
        d.register(1);
        let _ = d.poll_relay(&mut relay, 1);
        d.blocked = Some(sid(2));
        d.enqueue(2, grab(1));
        d.enqueue(
            2,
            RelayWireMessage::ReleaseAuthority {
                entity: key(1),
                authority_epoch: 2,
            },
        );
        d.register(2);
        d.enqueue(2, grab(1));
        assert!(d.poll_relay(&mut relay, 2).has_pending_work);
        d.blocked = None;
        assert!(!d.poll_relay(&mut relay, 3).has_pending_work);
        assert!(matches!(frames_for(&d, 2).as_slice(), [
            RelayWireMessage::AuthorityGrant { binding: first, .. },
            RelayWireMessage::EntitySnapshot { binding: last, .. },RelayWireMessage::LeaseDecision{outcome:reelback_relay::LeaseDecisionOutcome::Denied(reelback_relay::LeaseDenyReason::OwnerChanged),..},RelayWireMessage::LeaseDecision{outcome:reelback_relay::LeaseDecisionOutcome::Granted{binding,..},..},
        ] if binding==last && first.entity == key(2) && last.entity == key(1) && last.authority_epoch == 4 && last.owner == PeerId(2)));
    }

    #[test]
    fn post_barrier_mutation_follows_queued_topology_ready() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.events.push(disconnect(1));
        let _ = d.poll_relay(&mut relay, 1);
        let topology_epoch = relay.authority().topology_epoch();
        for n in 2..=4 {
            d.enqueue(n, RelayWireMessage::TopologyAck { topology_epoch });
        }
        d.blocked = Some(sid(3));
        d.enqueue(3, grab(1));
        assert!(d.poll_relay(&mut relay, 2).has_pending_work);
        d.enqueue(2, RelayWireMessage::AuthorizeTeleport { entity: key(1) });
        assert!(d.poll_relay(&mut relay, 3).has_pending_work);
        d.blocked = None;
        assert!(!d.poll_relay(&mut relay, 4).has_pending_work);
        assert_eq!(
            frames_for(&d, 3),
            [
                RelayWireMessage::TopologyReady { topology_epoch },
                RelayWireMessage::EntitySnapshot {
                    binding: relay.authority().lease(key(1)).unwrap().binding,
                    teleport_epoch: 1,
                    latest_state: None,
                },
                granted(relay.authority().lease(key(1)).unwrap().binding, 1),
            ]
        );
    }

    #[test]
    fn resync_replaces_incompatible_cached_state_for_reused_key() {
        for new_epoch in [1, 5] {
            let mut client = observer(3);
            for (topology_epoch, authority_epoch) in [(1, 5), (2, new_epoch)] {
                let owner = PeerId(topology_epoch);
                let driver = client.driver_mut();
                driver.enqueue(
                    3,
                    RelayWireMessage::TopologySync {
                        topology_epoch,
                        session_owner: owner,
                        local_peer_id: PeerId(3),
                    },
                );
                driver.enqueue(
                    3,
                    RelayWireMessage::EntitySnapshot {
                        binding: reelback_core::AuthorityBinding {
                            entity: key(1),
                            owner,
                            authority_epoch,
                            effective_tick: BeforeFrame(1),
                        },
                        teleport_epoch: 0,
                        latest_state: None,
                    },
                );
                driver.enqueue(
                    3,
                    RelayWireMessage::InitialStateReady {
                        property_count: 0,
                        topology_epoch,
                        entity_count: 1,
                        migrating: false,
                    },
                );
                let _ = poll_client(&mut client);
                assert!(client.latest_state(key(1)).is_none());
                client
                    .driver_mut()
                    .enqueue(3, state(1, authority_epoch, 1, &[topology_epoch as u8]));
                let (_, events) = poll_client(&mut client);
                assert!(matches!(
                    events.as_slice(),
                    [Event::RemoteStateUpdated { state_seq: 1, .. }]
                ));
                let latest = client.latest_state(key(1)).unwrap();
                assert_eq!(latest.binding.owner, owner);
                assert_eq!(latest.binding.authority_epoch, authority_epoch);
                assert_eq!(latest.payload, [topology_epoch as u8]);
            }
        }
    }

    #[test]
    fn resync_replaces_stale_incarnation_even_when_replacement_epoch_is_higher_or_none() {
        use reelback_core::AuthorityBinding;
        use reelback_relay::RelayStateSample;

        // Variant A: despawned incarnation had (epoch=1, seq=5); replacement entity after
        // tombstone eviction is leased at epoch=2 with latest_state (epoch=1, seq=1, pos=[99,0,0]).
        // Variant B: replacement entity has latest_state: None (must clear stale state).
        // Variant C: surviving entity with exact identical sample suppresses duplicate event.
        for variant in [0u8, 1, 2] {
            let mut client = observer(3);
            let old_binding = AuthorityBinding {
                entity: key(1),
                owner: PeerId(1),
                authority_epoch: 1,
                effective_tick: BeforeFrame(1),
            };
            let old_sample = RelayStateSample {
                binding: old_binding,
                state_seq: 5,
                teleport_epoch: 0,
                position_m: [1.0, 0.0, 0.0],
                payload: b"old-incarnation".to_vec().into(),
            };
            {
                let driver = client.driver_mut();
                driver.enqueue(
                    3,
                    RelayWireMessage::TopologySync {
                        topology_epoch: 1,
                        session_owner: PeerId(1),
                        local_peer_id: PeerId(3),
                    },
                );
                driver.enqueue(
                    3,
                    RelayWireMessage::EntitySnapshot {
                        binding: old_binding,
                        teleport_epoch: 0,
                        latest_state: Some(old_sample.clone()),
                    },
                );
                driver.enqueue(
                    3,
                    RelayWireMessage::InitialStateReady {
                        property_count: 0,
                        topology_epoch: 1,
                        entity_count: 1,
                        migrating: false,
                    },
                );
            }
            let _ = poll_client(&mut client);
            assert_eq!(client.latest_state(key(1)), Some(&old_sample));

            let new_binding = AuthorityBinding {
                entity: key(1),
                owner: PeerId(3),
                authority_epoch: 2,
                effective_tick: BeforeFrame(3),
            };
            let replacement_sample = RelayStateSample {
                binding: AuthorityBinding {
                    entity: key(1),
                    owner: PeerId(2),
                    authority_epoch: 1,
                    effective_tick: BeforeFrame(3),
                },
                state_seq: 1,
                teleport_epoch: 0,
                position_m: [99.0, 0.0, 0.0],
                payload: b"new-incarnation".to_vec().into(),
            };
            let snapshot_state = match variant {
                0 => Some(replacement_sample.clone()),
                1 => None,
                _ => Some(old_sample.clone()),
            };
            {
                let driver = client.driver_mut();
                driver.enqueue(
                    3,
                    RelayWireMessage::TopologySync {
                        topology_epoch: 2,
                        session_owner: PeerId(2),
                        local_peer_id: PeerId(3),
                    },
                );
                driver.enqueue(
                    3,
                    RelayWireMessage::EntitySnapshot {
                        binding: new_binding,
                        teleport_epoch: 0,
                        latest_state: snapshot_state,
                    },
                );
                driver.enqueue(
                    3,
                    RelayWireMessage::InitialStateReady {
                        property_count: 0,
                        topology_epoch: 2,
                        entity_count: 1,
                        migrating: false,
                    },
                );
            }
            let (_, events) = poll_client(&mut client);
            match variant {
                0 => {
                    assert!(events.iter().any(|e| matches!(
                        e,
                        Event::RemoteStateUpdated {
                            state_seq: 1,
                            position_m,
                            payload,
                            ..
                        } if *position_m == [99.0, 0.0, 0.0] && payload == b"new-incarnation"
                    )));
                    assert_eq!(client.latest_state(key(1)), Some(&replacement_sample));
                }
                1 => {
                    assert!(
                        !events
                            .iter()
                            .any(|e| matches!(e, Event::RemoteStateUpdated { .. }))
                    );
                    assert!(client.latest_state(key(1)).is_none());
                }
                _ => {
                    assert!(
                        !events
                            .iter()
                            .any(|e| matches!(e, Event::RemoteStateUpdated { .. }))
                    );
                    assert_eq!(client.latest_state(key(1)), Some(&old_sample));
                }
            }
        }
    }

    #[test]
    fn mode_c_handoff_recovers_lost_final_pose_before_first_guest_write() {
        for block in [false, true] {
            let (mut relay, mut d) = room();
            let mut guest = observer(2);
            deliver_reliable(&mut d, 2, &mut guest);
            let entity = key(1);
            d.enqueue(
                1,
                RelayWireMessage::RegisterEntity {
                    entity,
                    position_m: [40.0, 0.0, 0.0],
                },
            );
            // Three full lease cycles put the original owner at epoch 7.
            for authority_epoch in [2, 4, 6] {
                d.enqueue(3, grab(1));
                d.enqueue(
                    3,
                    RelayWireMessage::ReleaseAuthority {
                        entity,
                        authority_epoch,
                    },
                );
            }
            d.enqueue(1, pose(7, 1, 40));
            let _ = d.poll_relay(&mut relay, 1);
            deliver(&mut d, 2, &mut guest, true);
            assert_eq!(guest.latest_state(entity).unwrap().payload, [40]);
            d.enqueue(1, pose(7, 2, 42));
            let _ = d.poll_relay(&mut relay, 50_001);
            assert_eq!(frames_for(&d, 2), [pose(7, 2, 42)]);
            deliver_reliable(&mut d, 2, &mut guest);
            let sample = relay.latest_state(entity).unwrap().clone();
            assert_eq!(sample.payload, [42]);
            d.blocked = block.then_some(sid(2));
            d.enqueue(2, grab(1));
            let outcome = d.poll_relay(&mut relay, 50_002);
            let binding = relay.authority().lease(entity).unwrap().binding;
            assert_eq!((binding.owner, binding.authority_epoch), (PeerId(2), 8));
            for id in [1, 3, 4] {
                assert_eq!(
                    frames_for(&d, id),
                    [RelayWireMessage::AuthorityGrant {
                        binding,
                        teleport_epoch: 0
                    }]
                );
            }
            if block {
                assert!(outcome.has_pending_work);
                assert_eq!(d.blocked_attempts, 1);
                assert!(deliver_reliable(&mut d, 2, &mut guest).is_empty());
                d.blocked = None;
                assert!(!d.poll_relay(&mut relay, 50_003).has_pending_work);
            }
            assert!(!guest.has_state_authority(entity));
            assert_eq!(guest.latest_state(entity).unwrap().payload, [40]);
            assert_eq!(
                frames_for(&d, 2),
                [
                    RelayWireMessage::EntitySnapshot {
                        binding,
                        teleport_epoch: 0,
                        latest_state: Some(sample.clone()),
                    },
                    granted(binding, 0)
                ]
            );
            assert!(
                matches!(deliver_reliable(&mut d, 2, &mut guest).as_slice(), [
                Event::AuthorityGranted { binding: grant },
                Event::RemoteStateUpdated { authority_epoch: 7, state_seq: 2, .. }, Event::LeaseDecided{request_id:1,..}
            ] if *grant == binding)
            );
            assert!(guest.has_state_authority(entity));
            assert_eq!(guest.latest_state(entity), Some(&sample));
            let position = guest.latest_state(entity).unwrap().position_m;
            guest.send_state_update(entity, position, [42]).unwrap();
            let _ = poll_client(&mut guest);
            let sent = client_frames(guest.driver_mut());
            assert_eq!(sent, [pose(8, 1, 42)]);
            for msg in sent {
                d.enqueue(2, msg);
            }
            let _ = d.poll_relay(&mut relay, 50_004);
            assert!(relay.drain_rejects().is_empty());
            assert_eq!(relay.latest_state(entity).unwrap().binding, binding);
            // At this dt the stale X40 start would exceed the sentinel's margin.
            d.enqueue(2, pose(8, 2, 40));
            let _ = d.poll_relay(&mut relay, 50_005);
            assert_eq!(
                relay.drain_rejects().pop().unwrap().error,
                RelayError::KinematicEnvelopeViolation
            );
        }
    }

    #[test]
    fn mode_c_reclaim_recovers_guest_pose_on_release_expiry_and_disconnect() {
        enum Reclaim {
            Release,
            Expire,
            Disconnect,
        }
        for (cause, x) in [
            (Reclaim::Release, 55),
            (Reclaim::Expire, 60),
            (Reclaim::Disconnect, 65),
        ] {
            let (mut relay, mut d) = room();
            let entity = key(1);
            let mut owner = observer(1);
            let mut guest = observer(2);
            deliver_reliable(&mut d, 1, &mut owner);
            deliver_reliable(&mut d, 2, &mut guest);
            d.register(1);
            let _ = d.poll_relay(&mut relay, 1);
            assert!(matches!(
                frames_for(&d, 1).as_slice(),
                [RelayWireMessage::AuthorityGrant { .. }]
            ));
            deliver_reliable(&mut d, 1, &mut owner);
            deliver_reliable(&mut d, 2, &mut guest);
            // Advance the local send counter even though the relay never sees this packet.
            owner.send_state_update(entity, [0.0; 3], []).unwrap();
            owner.driver_mut().queued.clear();
            d.enqueue(2, grab(1));
            let expiry = d.poll_relay(&mut relay, 2).next_wakeup.unwrap();
            deliver_reliable(&mut d, 1, &mut owner);
            assert!(!owner.has_state_authority(entity));
            assert!(matches!(
                frames_for(&d, 2).as_slice(),
                [
                    RelayWireMessage::EntitySnapshot {
                        latest_state: None,
                        ..
                    },
                    RelayWireMessage::LeaseDecision { request_id: 1, .. }
                ]
            ));
            assert!(matches!(
                deliver_reliable(&mut d, 2, &mut guest).as_slice(),
                [
                    Event::AuthorityGranted { .. },
                    Event::LeaseDecided { request_id: 1, .. }
                ]
            ));
            assert!(guest.has_state_authority(entity));
            guest
                .send_state_update(entity, [f32::from(x), 0.0, 0.0], [x])
                .unwrap();
            let _ = poll_client(&mut guest);
            assert_eq!(client_frames(guest.driver_mut()), [pose(2, 1, x)]);
            d.enqueue(2, pose(2, 1, x));
            let _ = d.poll_relay(&mut relay, 2_000_000);
            assert_eq!(frames_for(&d, 1), [pose(2, 1, x)]);
            deliver_reliable(&mut d, 1, &mut owner);
            assert!(owner.latest_state(entity).is_none());
            let mut tick = 2_000_001;
            match cause {
                Reclaim::Release => d.enqueue(
                    2,
                    RelayWireMessage::ReleaseAuthority {
                        entity,
                        authority_epoch: 2,
                    },
                ),
                Reclaim::Expire => tick = expiry.as_micros() - 1,
                Reclaim::Disconnect => d.events.push(disconnect(2)),
            }
            let _ = d.poll_relay(&mut relay, tick);
            let binding = relay.authority().lease(entity).unwrap().binding;
            assert_eq!((binding.owner, binding.authority_epoch), (PeerId(1), 3));
            assert!(
                matches!(deliver_reliable(&mut d, 1, &mut owner).as_slice(), [
                Event::AuthorityGranted { binding: grant },
                Event::RemoteStateUpdated { authority_epoch: 2, payload, .. }
            ] if *grant == binding && payload == &[x])
            );
            assert!(owner.has_state_authority(entity));
            assert_eq!(owner.latest_state(entity), relay.latest_state(entity));
            owner
                .send_state_update(entity, [f32::from(x), 0.0, 0.0], [x])
                .unwrap();
            let _ = poll_client(&mut owner);
            assert_eq!(client_frames(owner.driver_mut()), [pose(3, 1, x)]);
            assert!(relay.drain_rejects().is_empty());
        }
    }

    #[test]
    fn mode_c_blocked_handoff_obeys_limit_shrink_and_despawn() {
        for (shrink, still_blocked) in [(true, false), (false, true), (false, false)] {
            let (mut relay, mut d) = room();
            d.register(1);
            d.enqueue(1, state(1, 1, 1, &[7; 952]));
            let _ = d.poll_relay(&mut relay, 1);
            d.blocked = Some(sid(2));
            d.enqueue(2, grab(1));
            assert!(d.poll_relay(&mut relay, 2).has_pending_work);
            let decision = granted(relay.authority().lease(key(1)).unwrap().binding, 0);
            let handoff = RelayWireMessage::EntitySnapshot {
                binding: relay.authority().lease(key(1)).unwrap().binding,
                teleport_epoch: 0,
                latest_state: relay.latest_state(key(1)).cloned(),
            };
            if !still_blocked {
                d.blocked = None;
            }
            if shrink {
                d.session_limits = Some((
                    sid(2),
                    PayloadLimits {
                        max_reliable_message: 1023,
                        ..Default::default()
                    },
                ));
            } else {
                d.enqueue(
                    1,
                    RelayWireMessage::EntityDespawn {
                        entity: key(1),
                        authority_epoch: 2,
                    },
                );
            }
            assert_eq!(d.poll_relay(&mut relay, 3).has_pending_work, still_blocked);
            if shrink {
                assert_eq!(d.closed, [sid(2)]);
                assert!(frames_for(&d, 2).is_empty());
                assert_eq!(
                    relay.authority().lease(key(1)).unwrap().binding.owner,
                    PeerId(1)
                );
            } else {
                let despawn = RelayWireMessage::EntityDespawned {
                    entity: key(1),
                    authority_epoch: 2,
                };
                if still_blocked {
                    assert!(frames_for(&d, 2).is_empty());
                    d.blocked = None;
                    assert!(!d.poll_relay(&mut relay, 4).has_pending_work);
                    assert_eq!(frames_for(&d, 2), [despawn, superseded()]);
                } else {
                    // The retry succeeded before poll delivered the despawn.
                    assert_eq!(frames_for(&d, 2), [handoff, decision, despawn]);
                }
                assert!(d.closed.is_empty());
            }
        }
    }

    #[test]
    fn mode_c_blocked_handoff_refreshes_as_observer_if_lease_expired() {
        let (mut relay, mut d) = room();
        let mut guest = observer(2);
        deliver_reliable(&mut d, 2, &mut guest);
        d.register(1);
        let _ = d.poll_relay(&mut relay, 1);
        deliver_reliable(&mut d, 2, &mut guest);
        d.enqueue(1, pose(1, 1, 42));
        d.enqueue(2, grab(1));
        d.blocked = Some(sid(2));
        let expiry = d.poll_relay(&mut relay, 2_000_000).next_wakeup.unwrap();
        d.blocked = None;
        let _ = d.poll_relay(&mut relay, expiry.as_micros());
        let binding = relay.authority().lease(key(1)).unwrap().binding;
        assert_eq!(
            frames_for(&d, 2),
            [
                RelayWireMessage::EntitySnapshot {
                    binding,
                    teleport_epoch: 0,
                    latest_state: relay.latest_state(key(1)).cloned(),
                },
                superseded()
            ]
        );
        deliver_reliable(&mut d, 2, &mut guest);
        assert_eq!(
            guest.authority_status(key(1)),
            AuthorityStatus::Remote(PeerId(1))
        );
        assert_eq!(guest.latest_state(key(1)).unwrap().payload, [42]);
    }

    #[test]
    fn mode_c_handoff_during_barrier_rejects_replays_and_future_teleports() {
        use reelback_core::AuthorityBinding;
        use reelback_relay::RelayStateSample;
        let mut client = observer(2);
        let entity = key(1);
        let previous = AuthorityBinding {
            entity,
            owner: PeerId(1),
            authority_epoch: 7,
            effective_tick: BeforeFrame(1),
        };
        let current = AuthorityBinding {
            owner: PeerId(2),
            authority_epoch: 8,
            effective_tick: BeforeFrame(2),
            ..previous
        };
        let snapshot = |binding, state_seq| RelayWireMessage::EntitySnapshot {
            binding,
            teleport_epoch: 2,
            latest_state: Some(RelayStateSample {
                binding: previous,
                state_seq,
                teleport_epoch: 1,
                position_m: [42.0, 0.0, 0.0],
                payload: vec![42].into(),
            }),
        };
        let driver = client.driver_mut();
        driver.enqueue(
            2,
            RelayWireMessage::TopologySync {
                topology_epoch: 2,
                session_owner: PeerId(1),
                local_peer_id: PeerId(2),
            },
        );
        driver.enqueue(
            2,
            RelayWireMessage::InitialStateReady {
                property_count: 0,
                topology_epoch: 2,
                entity_count: 0,
                migrating: true,
            },
        );
        driver.enqueue(
            2,
            RelayWireMessage::AuthorityGrant {
                binding: previous,
                teleport_epoch: 0,
            },
        );
        let _ = poll_client(&mut client);
        assert!(matches!(
            client.state(),
            RelayClientState::AwaitingBarrier { .. }
        ));
        client.driver_mut().enqueue(2, snapshot(current, 2));
        assert!(matches!(
            poll_client(&mut client).1.as_slice(),
            [
                Event::AuthorityGranted { .. },
                Event::TeleportAuthorized {
                    teleport_epoch: 2,
                    ..
                },
                Event::RemoteStateUpdated {
                    authority_epoch: 7,
                    state_seq: 2,
                    teleport_epoch: 1,
                    ..
                }
            ]
        ));
        assert_eq!(
            client.send_state_update(entity, [42.0, 0.0, 0.0], []),
            Err(RelayError::NotReady)
        );
        client
            .driver_mut()
            .enqueue(2, RelayWireMessage::TopologyReady { topology_epoch: 2 });
        let _ = poll_client(&mut client);
        assert!(client.has_state_authority(entity));
        let cached = client.latest_state(entity).unwrap().clone();
        for msg in [
            snapshot(current, 2),
            snapshot(current, 1),
            snapshot(previous, 99),
            teleported_state(1, 7, 99, 2),
            teleported_state(1, 8, 1, 3),
        ] {
            client.driver_mut().enqueue(2, msg);
            assert!(poll_client(&mut client).1.is_empty());
            assert_eq!(client.lease(entity), Some(current));
            assert_eq!(client.latest_state(entity), Some(&cached));
        }
    }

    #[test]
    fn mode_c_simultaneous_grab_aba_epoch_replay_and_full_quota_expired_self_renewal() {
        let config = RelayConfig {
            max_guest_entities_per_peer: 1,
            ..RelayConfig::default()
        };
        let mut relay = RoomRelayServer::new(config, PeerId(1)).unwrap();
        let mut d = Driver::default();
        for n in 1..=3 {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        let entity = key(1);
        page(&mut relay, &mut d, 0, 64);
        let mut bootstrap = std::mem::take(&mut d.sent);
        d.register(1);
        d.enqueue(2, grab(1));
        d.enqueue(3, grab(1));
        page(&mut relay, &mut d, 1, 64);
        bootstrap.append(&mut d.sent);
        d.sent = bootstrap;
        let lease = |r: &RoomRelayServer| *r.authority().lease(entity).unwrap();
        assert_eq!(lease(&relay).binding.owner, PeerId(2));
        assert_eq!(lease(&relay).binding.authority_epoch, 2);
        assert_eq!(
            relay.drain_rejects(),
            [reelback_relay::RelayRejectNotice {
                peer: PeerId(3),
                error: RelayError::UnauthorizedPeer
            }]
        );
        let release = RelayWireMessage::ReleaseAuthority {
            entity,
            authority_epoch: 2,
        };
        let frame = encode_relay_message(&release).unwrap();
        assert_eq!(frame.len(), 1 + 12 + 4);
        assert!(decode_relay_message(&frame[..13]).is_err());
        for n in 1..=3 {
            let mut client = observer(n);
            deliver_reliable(&mut d, n, &mut client);
            if n == 3 {
                assert_eq!(
                    client.release_authority(entity),
                    Err(RelayError::MissingAuthority)
                );
            } else {
                client.release_authority(entity).unwrap();
                assert_eq!(
                    decode_relay_message(&client.driver_mut().queued[0].1).unwrap(),
                    release
                );
            }
        }
        d.enqueue(2, release.clone());
        page(&mut relay, &mut d, 2, 64);
        assert_eq!(lease(&relay).binding.owner, PeerId(1));
        assert_eq!(lease(&relay).binding.authority_epoch, 3);
        d.enqueue(2, grab(1));
        page(&mut relay, &mut d, 3, 64);
        let fresh = lease(&relay);
        assert_eq!(
            (fresh.binding.owner, fresh.binding.authority_epoch),
            (PeerId(2), 4)
        );
        // A legacy wide release whose low word aliases the live grant must not decode.
        let mut legacy = encode_relay_message(&RelayWireMessage::ReleaseAuthority {
            entity,
            authority_epoch: 4,
        })
        .unwrap();
        legacy.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(decode_relay_message(&legacy), Err(RelayError::Malformed));
        for (peer, msg, received) in [
            (2, state(1, 2, 99, b"late"), 2),
            (
                2,
                RelayWireMessage::EntityDespawn {
                    entity,
                    authority_epoch: 2,
                },
                2,
            ),
            (2, release.clone(), 2),
            (1, release, 2),
            (
                1,
                RelayWireMessage::ReleaseAuthority {
                    entity,
                    authority_epoch: u32::MAX,
                },
                u32::MAX,
            ),
        ] {
            d.enqueue(peer, msg);
            page(&mut relay, &mut d, 4, 64);
            assert_eq!(
                relay.drain_rejects(),
                [reelback_relay::RelayRejectNotice {
                    peer: PeerId(peer),
                    error: RelayError::StaleAuthorityEpoch {
                        expected: 4,
                        received
                    }
                }]
            );
            assert_eq!(lease(&relay), fresh);
            assert!(relay.latest_state(entity).is_none());
        }
        // Call directly so tick's expiry sweep cannot hide a quota error in self-renewal.
        let mut table = reelback_relay::RelayAuthorityTable::new(config, PeerId(1)).unwrap();
        table.join_peer(PeerId(2), BeforeFrame::ZERO);
        let now = Timestamp::from_micros(10);
        table
            .register_entity(entity, PeerId(1), BeforeFrame(1), None, now)
            .unwrap();
        let old = table
            .request_guest_island_lease(entity, PeerId(2), 1, BeforeFrame(2), now)
            .unwrap();
        assert_eq!(table.guest_count_for_peer(PeerId(2)), 1);
        let expiry = table.lease(entity).unwrap().leased_until.unwrap();
        let renewed = table
            .request_guest_island_lease(entity, PeerId(2), 1, BeforeFrame(3), expiry)
            .unwrap();
        assert_eq!(renewed.authority_epoch, old.authority_epoch + 2);
        assert_eq!(renewed.owner, PeerId(2));
        assert_eq!(table.guest_count_for_peer(PeerId(2)), 1);
    }

    fn teleported_state(n: u64, epoch: u32, seq: u32, teleport_epoch: u32) -> RelayWireMessage {
        RelayWireMessage::StateUpdate {
            entity: key(n),
            authority_epoch: epoch,
            state_seq: seq,
            teleport_epoch,
            position_m: [0.0; 3],
            payload: seq.to_le_bytes().to_vec().into(),
        }
    }

    #[test]
    fn mode_c_cross_lane_reordering_blocks_stale_handoff_teleport_and_ghost_resurrection() {
        let mut client = observer(4);
        let entity = key(1);
        let grant = |owner, authority_epoch| RelayWireMessage::AuthorityGrant {
            teleport_epoch: 0,
            binding: reelback_core::AuthorityBinding {
                entity,
                owner: PeerId(owner),
                authority_epoch,
                effective_tick: BeforeFrame(1),
            },
        };
        let driver = client.driver_mut();
        driver.enqueue(
            4,
            RelayWireMessage::TopologySync {
                topology_epoch: 1,
                session_owner: PeerId(1),
                local_peer_id: PeerId(4),
            },
        );
        let RelayWireMessage::AuthorityGrant {
            binding,
            teleport_epoch,
        } = grant(2, 2)
        else {
            unreachable!()
        };
        driver.enqueue(
            4,
            RelayWireMessage::EntitySnapshot {
                binding,
                teleport_epoch,
                latest_state: None,
            },
        );
        driver.enqueue(
            4,
            RelayWireMessage::InitialStateReady {
                property_count: 0,
                topology_epoch: 1,
                entity_count: 1,
                migrating: false,
            },
        );
        driver.enqueue(4, grant(1, 3));
        let _ = poll_client(&mut client);
        client.driver_mut().enqueue(4, state(1, 2, 99, b"late"));
        client
            .driver_mut()
            .enqueue(4, teleported_state(1, 3, 99, 1));
        assert!(poll_client(&mut client).1.is_empty());
        assert!(client.latest_state(entity).is_none());
        client.driver_mut().enqueue(
            4,
            RelayWireMessage::TeleportAuthorized {
                entity,
                teleport_epoch: 1,
            },
        );
        client.driver_mut().enqueue(4, teleported_state(1, 3, 1, 1));
        assert!(matches!(
            poll_client(&mut client).1.as_slice(),
            [
                Event::TeleportAuthorized { .. },
                Event::RemoteStateUpdated { state_seq: 1, .. }
            ]
        ));
        client.driver_mut().enqueue(4, state(1, 3, 100, b"stale"));
        assert!(poll_client(&mut client).1.is_empty());
        assert_eq!(client.latest_state(entity).unwrap().state_seq, 1);
        client.driver_mut().enqueue(
            4,
            RelayWireMessage::EntityDespawned {
                entity,
                authority_epoch: 3,
            },
        );
        client
            .driver_mut()
            .enqueue(4, teleported_state(1, 3, 101, 1));
        assert_eq!(
            poll_client(&mut client).1,
            [Event::EntityDespawned {
                entity,
                authority_epoch: 3
            }]
        );
        assert_eq!(client.lease(entity), None);
        assert_eq!(client.latest_state(entity), None);
        assert_eq!(client.teleport_epoch(entity), 0);
    }

    #[test]
    fn mode_c_cascading_owner_crash_stale_ack_and_mid_barrier_join_converge() {
        let (mut relay, mut d) = room();
        let mut clients: Vec<_> = (1..=4).map(|n| (n, observer(n))).collect();
        for (n, client) in &mut clients {
            deliver_reliable(&mut d, *n, client);
        }
        d.register(1);
        page(&mut relay, &mut d, 1, 64);
        for (n, client) in &mut clients {
            deliver_reliable(&mut d, *n, client);
        }
        d.events.push(disconnect(1));
        page(&mut relay, &mut d, 2, 64);
        clients.remove(0);
        assert_eq!(relay.authority().session_owner(), PeerId(2));
        assert_eq!(relay.authority().topology_epoch(), 2);
        for (n, client) in &mut clients {
            deliver_reliable(&mut d, *n, client);
        }
        // Hold the actual client ACKs in flight until the next election.
        let delayed = core::mem::take(&mut d.events);
        assert_eq!(delayed.len(), 3);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        assert_eq!(relay.authority().barrier().pending_ack_count(), 4);
        page(&mut relay, &mut d, 3, 64);
        assert!(d.sent.iter().any(|(s, bytes)| *s == sid(5)
            && matches!(
                decode_relay_message(bytes),
                Ok(RelayWireMessage::InitialStateReady {
                    topology_epoch: 2,
                    migrating: true,
                    ..
                })
            )));
        let mut joiner = observer(5);
        assert!(
            deliver_reliable(&mut d, 5, &mut joiner).contains(&Event::InitialStateReady {
                property_count: 0,
                topology_epoch: 2,
                entity_count: 1
            })
        );
        assert_eq!(joiner.request_lease(key(1), 1), Err(RelayError::NotReady));
        clients.push((5, joiner));
        clients.remove(0);
        d.events.push(disconnect(2));
        d.events.extend(delayed);
        page(&mut relay, &mut d, 4, 64);
        assert_eq!(relay.authority().session_owner(), PeerId(3));
        assert_eq!(relay.authority().topology_epoch(), 3);
        assert_eq!(relay.authority().barrier().pending_ack_count(), 3);
        let rejects = relay.drain_rejects();
        assert_eq!(rejects.len(), 2);
        assert!(
            rejects
                .iter()
                .all(|r| r.error == RelayError::StaleTopologyEpoch)
        );
        for (n, client) in &mut clients {
            let events = deliver_reliable(&mut d, *n, client);
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, Event::TopologyReady { .. }))
            );
            assert_eq!(client.session_owner(), Some(PeerId(3)));
            assert_eq!(client.authority_status(key(1)), AuthorityStatus::Migrating);
        }
        page(&mut relay, &mut d, 5, 64);
        assert!(!relay.authority().barrier().is_active());
        for (n, client) in &mut clients {
            assert_eq!(
                deliver_reliable(&mut d, *n, client),
                [Event::TopologyReady { topology_epoch: 3 }]
            );
            assert_mirror(&relay, client);
        }
        let (owner_n, owner) = &mut clients[0];
        owner
            .send_state_update(key(1), [0.0; 3], b"resumed")
            .unwrap();
        let (_, bytes) = owner.driver_mut().queued.pop().unwrap();
        d.enqueue(*owner_n, decode_relay_message(&bytes).unwrap());
        page(&mut relay, &mut d, 6, 64);
        assert_eq!(relay.latest_state(key(1)).unwrap().payload, b"resumed");
        assert!(d.sent.iter().all(|(_, bytes)| matches!(
            decode_relay_message(bytes),
            Ok(RelayWireMessage::StateUpdate { .. })
        )));
        assert!(relay.drain_rejects().is_empty());
    }

    #[test]
    fn mode_c_late_join_multipage_bootstrap_converges_under_concurrent_handoff_teleport_despawn_and_live_datagrams()
     {
        let (mut relay, mut d) = room();
        for n in 10..50 {
            d.register(n);
            d.enqueue(1, state(n, 1, 1, b"seed"));
        }
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        for seq in 2..=80 {
            if seq == 8 {
                assert!(client.lease(key(14)).is_some());
                assert!(client.lease(key(40)).is_none());
                for n in [10, 40] {
                    d.enqueue(2, grab(n));
                    d.enqueue(1, RelayWireMessage::AuthorizeTeleport { entity: key(n) });
                }
                for n in [11, 41] {
                    d.enqueue(
                        1,
                        RelayWireMessage::EntityDespawn {
                            entity: key(n),
                            authority_epoch: 1,
                        },
                    );
                }
                d.register(5);
                d.register(55);
            } else if seq > 8 {
                // Refreshing a live guest lease must not reopen its structural page.
                d.enqueue(2, grab(10));
            }
            for n in (10..50).chain([5, 55]) {
                if (seq < 8 && matches!(n, 5 | 55)) || (seq >= 8 && matches!(n, 11 | 41)) {
                    continue;
                }
                let guest = seq >= 8 && matches!(n, 10 | 40);
                let owner = if guest { 2 } else { 1 };
                d.enqueue(owner, teleported_state(n, owner, seq, u32::from(guest)));
            }
            page(&mut relay, &mut d, u64::from(seq), 2);
            let events = deliver(&mut d, 5, &mut client, true);
            assert!(relay.drain_rejects().is_empty());
            if events.contains(&Event::InitialStateReady {
                property_count: 0,
                topology_epoch: 1,
                entity_count: 40,
            }) {
                assert!(seq > 8);
                for n in [11, 41] {
                    assert!(client.lease(key(n)).is_none());
                }
                for n in [10, 40] {
                    assert_eq!(client.lease(key(n)).unwrap().owner, PeerId(2));
                    assert_eq!(client.teleport_epoch(key(n)), 1);
                }
                assert_eq!(relay.authority().leases().count(), 40);
                assert_mirror(&relay, &client);
                return;
            }
        }
        panic!("late join did not converge");
    }

    #[test]
    fn mode_c_adversarial_vectors_pull_flood_wrong_lane_and_spoofed_server_tags_rejected() {
        let (mut relay, mut d) = room();
        let config = RelayConfig::default();
        let entity = key(1);
        d.register(1);
        page(&mut relay, &mut d, 1, 64);
        let before = *relay.authority().lease(entity).unwrap();
        let pull = |pull_xyz| RelayWireMessage::CollaboratorPull {
            entity,
            pull_xyz,
            ttl_ticks: 1,
        };
        let valid = encode_relay_message(&pull([1.0, 0.0, 0.0])).unwrap();
        let mut table = reelback_relay::RelayAuthorityTable::new(config, PeerId(1)).unwrap();
        table.join_peer(PeerId(2), BeforeFrame::ZERO);
        table
            .register_entity(entity, PeerId(1), BeforeFrame(1), None, Timestamp::ZERO)
            .unwrap();
        for (x, ttl) in [
            (f32::NAN, 1u16),
            (f32::INFINITY, 1),
            (f32::NEG_INFINITY, 1),
            (f32::MIN_POSITIVE / 2.0, 1),
            (1e-21, 1),
            (1.0, 0),
        ] {
            assert_eq!(
                table.submit_collaborator_pull(PeerId(2), entity, [x, 0.0, 0.0], ttl),
                Err(RelayError::InvalidVector)
            );
            assert!(
                encode_relay_message(&RelayWireMessage::CollaboratorPull {
                    entity,
                    pull_xyz: [x, 0.0, 0.0],
                    ttl_ticks: ttl,
                })
                .is_err()
            );
            // Inject raw bytes since the public encoder rejects these values too.
            let mut payload = valid.clone();
            let end = payload.len();
            payload[end - 14..end - 10].copy_from_slice(&x.to_le_bytes());
            payload[end - 2..].copy_from_slice(&ttl.to_le_bytes());
            d.events.push(TransportEvent::Message(InboundMessage {
                session: sid(2),
                lane: Lane::UnreliableFast,
                received_at: Timestamp::from_micros(2),
                payload: payload.into(),
            }));
        }
        page(&mut relay, &mut d, 2, 64);
        let rejects = relay.drain_rejects();
        assert_eq!(rejects.len(), 6);
        assert!(
            rejects
                .iter()
                .all(|r| r.error == RelayError::PayloadInvalid)
        );
        assert!(d.sent.is_empty());
        d.enqueue(1, pull([1.0; 3]));
        for (peer, msg, lane) in [
            (2, grab(1), Lane::UnreliableFast),
            (
                1,
                RelayWireMessage::AuthorizeTeleport { entity },
                Lane::UnreliableFast,
            ),
            (
                1,
                RelayWireMessage::EntityDespawn {
                    entity,
                    authority_epoch: 1,
                },
                Lane::UnreliableFast,
            ),
            (1, state(1, 1, 1, b"bad"), Lane::ReliableOrdered),
        ] {
            d.events.push(TransportEvent::Message(InboundMessage {
                session: sid(peer),
                lane,
                received_at: Timestamp::from_micros(3),
                payload: encode_relay_message(&msg).unwrap().into(),
            }));
        }
        for msg in [
            RelayWireMessage::EntitySnapshot {
                binding: before.binding,
                teleport_epoch: 9,
                latest_state: None,
            },
            RelayWireMessage::AuthorityGrant {
                teleport_epoch: 0,
                binding: reelback_core::AuthorityBinding {
                    owner: PeerId(2),
                    authority_epoch: 99,
                    ..before.binding
                },
            },
            RelayWireMessage::TopologySync {
                topology_epoch: 99,
                session_owner: PeerId(2),
                local_peer_id: PeerId(1),
            },
            RelayWireMessage::TeleportAuthorized {
                entity,
                teleport_epoch: 9,
            },
            RelayWireMessage::EntityDespawned {
                entity,
                authority_epoch: 1,
            },
        ] {
            d.enqueue(2, msg);
        }
        page(&mut relay, &mut d, 3, 64);
        let rejects = relay.drain_rejects();
        assert_eq!(rejects.len(), 10);
        assert!(
            rejects
                .iter()
                .all(|r| r.error == RelayError::UnauthorizedPeer)
        );
        assert!(d.sent.is_empty());
        assert_eq!(relay.authority().lease(entity), Some(&before));
        assert_eq!(relay.authority().session_owner(), PeerId(1));
        assert_eq!(relay.authority().topology_epoch(), 1);
        assert_eq!(relay.latest_state(entity), None);
        assert_eq!(relay.authority().active_pull_entity_count(), 0);

        let last_peer = config.max_pulls_per_entity as u32 + 5;
        for n in 5..=last_peer {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        assert!(!d.poll_relay(&mut relay, 4).has_pending_work);
        for (tick, vector) in [(5, [1.0, 0.0, 0.0]), (6, [f32::MAX, f32::MAX, 0.0])] {
            for n in 2..=last_peer {
                d.enqueue(n, pull(vector));
            }
            page(&mut relay, &mut d, tick, 64);
            assert!(relay.drain_rejects().is_empty());
            assert_eq!(d.sent.len(), 1);
            assert_eq!(d.sent[0].0, sid(1));
            let RelayWireMessage::CollaboratorPull {
                pull_xyz: [x, y, z],
                ..
            } = decode_relay_message(&d.sent[0].1).unwrap()
            else {
                panic!()
            };
            let magnitude = x.hypot(y).hypot(z);
            let expected = if tick == 5 {
                config.max_pulls_per_entity as f32
            } else {
                config.max_pull_magnitude
            };
            assert!(magnitude.is_finite() && (magnitude - expected).abs() < 1e-5);
            assert_eq!(relay.authority().active_pull_entity_count(), 0);
        }
    }

    #[test]
    fn blocked_elected_owner_does_not_cost_healthy_peer_its_only_header_slot() {
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        for n in 1..=3 {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        let mut d = Driver::default();
        let mut client = observer(3);
        page(&mut relay, &mut d, 1, 64);
        deliver_reliable(&mut d, 3, &mut client);
        page(&mut relay, &mut d, 2, 1);
        d.blocked = Some(sid(2));
        d.events.push(disconnect(1));
        page(&mut relay, &mut d, 3, 1);
        assert_eq!(d.blocked_attempts, 1);
        assert!(matches!(
            deliver_reliable(&mut d, 3, &mut client).as_slice(),
            [Event::TopologySynced {
                topology_epoch: 2,
                session_owner: PeerId(2)
            }]
        ));
        page(&mut relay, &mut d, 4, 1);
        assert_eq!(relay.authority().barrier().pending_ack_count(), 1);
        let timeout = relay.authority().config().topology_barrier_timeout_us;
        page(&mut relay, &mut d, 3 + timeout, 1);
        assert_eq!(d.closed, [sid(2)]);
        assert_eq!(relay.stats().barrier_evictions, 1);
        assert_eq!(relay.peer_for_session(sid(3)), Some(PeerId(3)));
        assert_eq!(relay.authority().session_owner(), PeerId(3));
    }

    #[test]
    fn blocked_header_leaves_its_full_byte_allowance_for_the_next_peer() {
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        relay.bind_session_peer(sid(1), PeerId(1)).unwrap();
        relay.bind_session_peer(sid(2), PeerId(2)).unwrap();
        let mut d = Driver {
            blocked: Some(sid(1)),
            ..Default::default()
        };
        let header = RelayWireMessage::TopologySync {
            topology_epoch: 1,
            session_owner: PeerId(1),
            local_peer_id: PeerId(2),
        };
        let bytes = encode_relay_message(&header).unwrap();
        let outcome = relay.tick(
            &mut d,
            Timestamp::ZERO,
            BeforeFrame(0),
            PollBudget {
                max_events: 8,
                max_bytes: bytes.len(),
            },
        );
        assert!(outcome.has_pending_work);
        assert_eq!(d.sent, [(sid(2), bytes.into())]);
        assert_eq!(d.blocked_attempts, 1);
    }

    #[test]
    fn reduced_reliable_limit_leaves_the_only_slot_for_a_healthy_joiner() {
        let (mut relay, mut d) = room();
        d.limits = Some(PayloadLimits::default());
        d.blocked = Some(sid(2));
        d.register(1);
        page(&mut relay, &mut d, 1, 64);
        assert_eq!(d.blocked_attempts, 1);

        // The queued grant still fits, but a full snapshot no longer would.
        d.blocked = None;
        d.session_limits = Some((
            sid(2),
            PayloadLimits {
                max_reliable_message: 64,
                ..Default::default()
            },
        ));
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        page(&mut relay, &mut d, 2, 1);
        assert_eq!(d.closed, [sid(2)]);
        assert_eq!(relay.peer_for_session(sid(2)), None);
        assert!(matches!(d.sent.as_slice(), [(s, _)] if *s == sid(5)));
        deliver_reliable(&mut d, 5, &mut client);
        page(&mut relay, &mut d, 3, 2);
        deliver_reliable(&mut d, 5, &mut client);
        assert!(matches!(client.state(), RelayClientState::Ready { .. }));
        assert_mirror(&relay, &client);
    }

    #[test]
    fn one_slot_rotates_across_control_fifos_and_snapshot_pages() {
        let (mut relay, mut d) = room();
        d.reject = Some(SendError::WouldBlock);
        d.register(1);
        d.register(2);
        page(&mut relay, &mut d, 1, 1);
        d.reject = None;
        d.blocked = Some(sid(1));
        for (tick, n) in (2..).zip([2, 3, 4, 2, 3, 4]) {
            page(&mut relay, &mut d, tick, 1);
            assert!(matches!(d.sent.as_slice(), [(s, _)] if *s == sid(n)));
        }
        for n in [5, 6] {
            relay.bind_session_peer(sid(n), PeerId(n)).unwrap();
        }
        for (tick, n) in (8..).zip([5, 6, 5, 6, 5, 6, 5, 6]) {
            page(&mut relay, &mut d, tick, 1);
            assert!(matches!(d.sent.as_slice(), [(s, _)] if *s == sid(n)));
        }
    }

    #[test]
    fn replacement_snapshot_recovers_blocked_despawn_even_across_interrupted_sync() {
        for cascade in [false, true] {
            let (mut relay, mut d) = room();
            let mut client = observer(4);
            deliver_reliable(&mut d, 4, &mut client);
            d.register(1);
            d.register(2);
            page(&mut relay, &mut d, 1, 64);
            deliver_reliable(&mut d, 4, &mut client);
            assert!(client.lease(key(1)).is_some());
            d.blocked = Some(sid(4));
            d.enqueue(
                1,
                RelayWireMessage::EntityDespawn {
                    entity: key(1),
                    authority_epoch: 1,
                },
            );
            d.events.push(disconnect(1));
            page(&mut relay, &mut d, 2, 64);
            assert_eq!(d.blocked_attempts, 1);
            assert!(relay.authority().is_despawned(key(1)));
            assert!(deliver_reliable(&mut d, 4, &mut client).is_empty());
            d.blocked = None;
            if cascade {
                page(&mut relay, &mut d, 3, 1);
                assert!(matches!(
                    deliver_reliable(&mut d, 4, &mut client).as_slice(),
                    [Event::TopologySynced {
                        topology_epoch: 2,
                        ..
                    }]
                ));
                d.events.push(disconnect(2));
            }
            page(&mut relay, &mut d, 4, 64);
            let events = deliver_reliable(&mut d, 4, &mut client);
            assert!(matches!(events.as_slice(), [Event::TopologySynced { .. },
                Event::AuthorityGranted { .. }, Event::EntityDespawned { entity, authority_epoch: 1 },
                Event::InitialStateReady { entity_count: 1, .. }] if *entity == key(1)));
            assert!(client.lease(key(1)).is_none());
            assert!(client.lease(key(2)).is_some());
            page(&mut relay, &mut d, 5, 64);
            assert!(deliver_reliable(&mut d, 4, &mut client).is_empty());
        }
    }

    #[test]
    fn explicit_despawn_during_resync_is_not_reported_again_at_completion() {
        let (mut relay, mut d) = room();
        let mut client = observer(4);
        deliver_reliable(&mut d, 4, &mut client);
        d.register(1);
        page(&mut relay, &mut d, 1, 64);
        deliver_reliable(&mut d, 4, &mut client);
        assert!(client.lease(key(1)).is_some());
        let driver = client.driver_mut();
        driver.enqueue(
            4,
            RelayWireMessage::TopologySync {
                topology_epoch: 2,
                session_owner: PeerId(2),
                local_peer_id: PeerId(4),
            },
        );
        driver.enqueue(
            4,
            RelayWireMessage::EntityDespawned {
                entity: key(1),
                authority_epoch: 2,
            },
        );
        driver.enqueue(
            4,
            RelayWireMessage::InitialStateReady {
                property_count: 0,
                topology_epoch: 2,
                entity_count: 0,
                migrating: false,
            },
        );
        assert!(
            matches!(poll_client(&mut client).1.as_slice(), [Event::TopologySynced { .. },
            Event::EntityDespawned { entity, authority_epoch: 2 },
            Event::InitialStateReady { .. }, Event::TopologyReady { .. }] if *entity == key(1))
        );
    }

    #[test]
    fn behind_cursor_registration_and_state_changes_survive_datagram_loss() {
        let (mut relay, mut d) = room();
        d.register(3);
        d.register(10);
        d.enqueue(1, state(3, 1, 1, b"old"));
        page(&mut relay, &mut d, 1, 64);
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client = observer(5);
        page(&mut relay, &mut d, 2, 3);
        let events = deliver_reliable(&mut d, 5, &mut client);
        assert!(
            matches!(events.last(), Some(Event::AuthorityGranted { binding }) if binding.entity == key(10))
        );
        assert_eq!(client.latest_state(key(3)).unwrap().payload, b"old");
        d.register(5);
        d.enqueue(1, state(5, 1, 1, b"once"));
        d.enqueue(1, state(3, 1, 2, b"new"));
        d.blocked = Some(sid(5));
        page(&mut relay, &mut d, 3, 64);
        // Only the ordered page may be attempted during bootstrap.
        assert_eq!((d.blocked_datagrams, d.blocked_attempts), (0, 1));
        assert!(deliver_reliable(&mut d, 5, &mut client).is_empty());
        d.blocked = None;
        let mut events = Vec::new();
        for tick in 4..=8 {
            page(&mut relay, &mut d, tick, 1);
            events.extend(deliver_reliable(&mut d, 5, &mut client));
        }
        assert!(matches!(
            events.last(),
            Some(Event::InitialStateReady {
                entity_count: 3,
                ..
            })
        ));
        assert_eq!(client.latest_state(key(5)).unwrap().payload, b"once");
        assert_eq!(client.latest_state(key(3)).unwrap().payload, b"new");
    }

    #[test]
    fn migration_ready_is_emitted_once_on_either_side_of_snapshot_completion() {
        for slots in [1, 64] {
            let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
            relay.bind_session_peer(sid(1), PeerId(1)).unwrap();
            relay.bind_session_peer(sid(2), PeerId(2)).unwrap();
            let mut d = Driver::default();
            let mut client = observer(2);
            page(&mut relay, &mut d, 0, 64);
            let initial = deliver_reliable(&mut d, 2, &mut client);
            assert!(matches!(
                initial.last(),
                Some(Event::InitialStateReady { .. })
            ));
            d.register(1);
            page(&mut relay, &mut d, 1, 64);
            deliver_reliable(&mut d, 2, &mut client);
            page(&mut relay, &mut d, 2, slots);
            d.events.push(disconnect(1));
            page(&mut relay, &mut d, 3, slots);
            let mut events = deliver_reliable(&mut d, 2, &mut client);
            assert!(relay.authority().barrier().is_active());
            assert_eq!(events.len(), if slots == 1 { 1 } else { 3 });
            for tick in 4..=5 {
                page(&mut relay, &mut d, tick, slots);
                assert!(!relay.authority().barrier().is_active());
                events.extend(deliver_reliable(&mut d, 2, &mut client));
            }
            assert!(matches!(
                events.as_slice(),
                [
                    Event::TopologySynced { .. },
                    Event::AuthorityGranted { .. },
                    Event::InitialStateReady {
                        topology_epoch: 2,
                        ..
                    },
                    Event::TopologyReady { topology_epoch: 2 }
                ]
            ));
            assert!(client.has_state_authority(key(1)));
            client
                .driver_mut()
                .enqueue(2, RelayWireMessage::TopologyReady { topology_epoch: 2 });
            assert!(poll_client(&mut client).1.is_empty());
        }
    }

    fn assert_writes_blocked(client: &mut RelayClient<Driver>, error: RelayError) {
        let entity = key(1);
        for result in [
            client.register_entity(entity, [0.0; 3]),
            client.set_entity_parent(entity, None),
            client.despawn_entity(entity),
            client.request_lease(entity, 1).map(|_| ()),
            client.release_authority(entity),
            client.authorize_teleport(entity),
            client.send_state_update(entity, [0.0; 3], []),
            client.send_collaborator_pull(entity, [0.0; 3], 1),
        ] {
            assert_eq!(result, Err(error));
        }
        assert!(client.driver_mut().queued.is_empty());
    }

    #[test]
    fn every_write_waits_for_identity_snapshot_ack_and_barrier() {
        let mut client = observer(2);
        assert_eq!(client.state(), RelayClientState::Disconnected);
        assert_writes_blocked(&mut client, RelayError::Send(SendError::NotConnected));
        let blocked = RelayError::NotReady;
        let _ = poll_client(&mut client);
        assert_eq!(client.state(), RelayClientState::Connected);
        assert_writes_blocked(&mut client, blocked);
        client.driver_mut().enqueue(
            2,
            RelayWireMessage::TopologySync {
                topology_epoch: 2,
                session_owner: PeerId(2),
                local_peer_id: PeerId(2),
            },
        );
        client.driver_mut().reject = Some(SendError::WouldBlock);
        assert!(poll_client(&mut client).0.has_pending_work);
        assert!(matches!(
            client.state(),
            RelayClientState::Bootstrapping { .. }
        ));
        assert_writes_blocked(&mut client, blocked);
        client.driver_mut().enqueue(
            2,
            RelayWireMessage::InitialStateReady {
                property_count: 0,
                topology_epoch: 2,
                entity_count: 0,
                migrating: false,
            },
        );
        assert!(poll_client(&mut client).0.has_pending_work);
        assert_writes_blocked(&mut client, blocked);
        client.driver_mut().reject = None;
        let _ = poll_client(&mut client);
        client.driver_mut().enqueue(
            2,
            RelayWireMessage::TopologySync {
                topology_epoch: 3,
                session_owner: PeerId(3),
                local_peer_id: PeerId(2),
            },
        );
        client.driver_mut().enqueue(
            2,
            RelayWireMessage::InitialStateReady {
                property_count: 0,
                topology_epoch: 3,
                entity_count: 0,
                migrating: true,
            },
        );
        let _ = poll_client(&mut client);
        assert!(matches!(
            client.state(),
            RelayClientState::AwaitingBarrier { .. }
        ));
        assert_writes_blocked(&mut client, blocked);
        client
            .driver_mut()
            .enqueue(2, RelayWireMessage::TopologyReady { topology_epoch: 3 });
        let _ = poll_client(&mut client);
        assert!(matches!(client.state(), RelayClientState::Ready { .. }));
        client.request_lease(key(1), 1).unwrap();
    }

    #[test]
    fn server_identity_is_reserved_for_both_constructors_and_manual_binding() {
        let config = RelayConfig::default();
        assert!(matches!(
            RoomRelayServer::new(config, PeerId::SERVER),
            Err(RelayError::InvalidConfig)
        ));
        assert!(matches!(
            RoomRelayServer::with_config(config, PeerId::SERVER, RelayServerConfig::default()),
            Err(RelayError::InvalidConfig)
        ));
        let mut relay = RoomRelayServer::new(config, PeerId(1)).unwrap();
        assert_eq!(
            relay.bind_session_peer(sid(1), PeerId::SERVER),
            Err(RelayError::UnauthorizedPeer)
        );
        assert_eq!(relay.peer_for_session(sid(1)), None);
        assert_eq!(relay.authority().live_peer_count(), 0);
        relay.bind_session_peer(sid(1), PeerId(1)).unwrap();
    }

    #[test]
    fn simultaneous_failures_and_blocked_peer_converge_to_latest_epoch() {
        let (mut relay, mut d) = room();
        d.fail_through = 2;
        d.blocked = Some(sid(4));
        d.register(1);
        let _ = d.poll_relay(&mut relay, 1);
        assert_eq!(d.closed, [sid(1), sid(2)]);
        assert_eq!(relay.authority().session_owner(), PeerId(3));
        d.blocked = None;
        let _ = d.poll_relay(&mut relay, 2);
        let frames: Vec<_> = d
            .sent
            .iter()
            .filter(|(s, _)| *s == sid(4))
            .map(|(_, b)| decode_relay_message(b).unwrap())
            .collect();
        assert!(
            matches!(frames.as_slice(),[RelayWireMessage::TopologySync{topology_epoch,session_owner:PeerId(3),local_peer_id:PeerId(4)},RelayWireMessage::EntitySnapshot{binding,..},RelayWireMessage::InitialStateReady{entity_count:1,..}] if *topology_epoch==relay.authority().topology_epoch() && binding.owner==PeerId(3))
        );
    }
    #[test]
    fn blocked_snapshot_retry_decouples_outbound_budget_from_inbound_poll_budget() {
        let (mut relay, mut d) = room();
        d.register(1);
        let _ = d.poll_relay(&mut relay, 1);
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
                RelayWireMessage::EntitySnapshot { .. },
                RelayWireMessage::InitialStateReady {
                    entity_count: 1,
                    ..
                }
            ]
        ));
    }
    #[test]
    fn late_join_pages_past_fifo_capacity_without_duplicates() {
        let (mut relay, mut d) = room();
        for n in 1..=300 {
            d.register(n);
            if n % 100 == 0 {
                let _ = d.poll_relay(&mut relay, n);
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
                if let RelayWireMessage::EntitySnapshot { binding, .. } =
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
    fn connected(n: u32, peer_id: Option<PeerId>) -> TransportEvent {
        use reelback_core::{BulkCapability, ReliabilityOwner, UnreliableCapability};
        let caps = TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
            bulk: BulkCapability::ReliableUnordered,
            reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
            encrypted: true,
            native_telemetry: false,
        };
        TransportEvent::Connected {
            session: sid(n),
            peer_id,
            capabilities: caps,
            limits: PayloadLimits::default(),
        }
    }
    #[test]
    fn connected_event_preserves_authenticated_peer_id_and_rejects_server_or_duplicate() {
        let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
        let mut d = Driver::default();
        // 1. Authenticated PeerId(42) is preserved and promoted to live session_owner.
        d.events.push(connected(10, Some(PeerId(42))));
        // 2. Reserved PeerId::SERVER (0) is rejected fail-closed.
        d.events.push(connected(11, Some(PeerId::SERVER)));
        // 3. Duplicate live PeerId(42) is rejected fail-closed.
        d.events.push(connected(12, Some(PeerId(42))));
        let _ = d.poll_relay(&mut relay, 1);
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
                request_id: 1,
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
            let _ = d.poll_relay(&mut relay, 1);
            if !skip {
                for t in 2..4 {
                    let _ = d.poll_relay(&mut relay, t);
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
            let _ = d.poll_relay(&mut relay, 4);
            assert!(
                matches!(decode_relay_message(&d.sent[0].1).unwrap(),RelayWireMessage::CollaboratorPull{pull_xyz,..} if pull_xyz[1]>0.0)
            );
            d.sent
        };
        assert_eq!(run(false), run(true));
    }

    #[test]
    fn asym_p1_bootstrap_cursor_hides_pre_topology_and_ahead_entity_despawned() {
        let (mut relay, mut d) = room();
        d.register(1);
        d.register(2);
        d.register(3);
        page(&mut relay, &mut d, 1, 64);

        // Bind late-joiner peer 5: before TopologySync is even emitted, despawn entity 3!
        relay.bind_session_peer(sid(5), PeerId(5)).unwrap();
        let mut client5 = observer(5);
        d.enqueue(
            1,
            RelayWireMessage::EntityDespawn {
                entity: key(3),
                authority_epoch: 1,
            },
        );
        // Send ONLY 1 frame to peer 5 -> MUST be `TopologySync`, NEVER premature `EntityDespawned(3)`!
        page(&mut relay, &mut d, 2, 1);
        let first_frames: Vec<_> = d
            .sent
            .iter()
            .filter(|(s, _)| *s == sid(5))
            .map(|(_, b)| decode_relay_message(b).unwrap())
            .collect();
        assert!(
            matches!(
                first_frames.as_slice(),
                [RelayWireMessage::TopologySync { .. }]
            ),
            "pre-topology EntityDespawned must be covered by snapshot cursor: {first_frames:?}"
        );
        let _ = deliver_reliable(&mut d, 5, &mut client5);

        // Advance cursor by 1 entity (sends EntitySnapshot(1)),
        // then despawn entity 2 (AHEAD of cursor!): MUST NOT leak `EntityDespawned(2)`!
        page(&mut relay, &mut d, 3, 1);
        let _ = deliver_reliable(&mut d, 5, &mut client5);
        d.enqueue(
            1,
            RelayWireMessage::EntityDespawn {
                entity: key(2),
                authority_epoch: 1,
            },
        );
        page(&mut relay, &mut d, 4, 64);
        let tail_frames: Vec<_> = d
            .sent
            .iter()
            .filter(|(s, _)| *s == sid(5))
            .map(|(_, b)| decode_relay_message(b).unwrap())
            .collect();
        assert!(
            !tail_frames
                .iter()
                .any(|m| matches!(m, RelayWireMessage::EntityDespawned { .. })),
            "ahead-of-cursor EntityDespawned must not leak during bootstrap: {tail_frames:?}"
        );
        assert!(
            matches!(
                tail_frames.last(),
                Some(RelayWireMessage::InitialStateReady {
                    entity_count: 1,
                    ..
                })
            ),
            "bootstrap must finish cleanly with entity_count=1: {tail_frames:?}"
        );
    }
}

#[test]
fn relay_client_roundtrip_and_automatic_failover_ack() {
    use reelback_relay::{AuthorityStatus, RelayClient, RelayClientEvent as Event};
    let network = SimNetwork::new(122);
    let mut server = network.create_endpoint();
    let one = network.create_endpoint();
    let two = network.create_endpoint();
    let (s1, c1) = network
        .try_connect_pair(&server, &one, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();
    let (s2, c2) = network
        .try_connect_pair(&server, &two, LinkProfile::lan(), LinkProfile::lan())
        .unwrap();
    let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
    relay.bind_session_peer(s1, PeerId(1)).unwrap();
    relay.bind_session_peer(s2, PeerId(2)).unwrap();
    let mut a = RelayClient::new(reelback_core::SingleSessionClient::new(one, c1));
    let mut b = RelayClient::new(reelback_core::SingleSessionClient::new(two, c2));
    let mut tick = 0;
    let mut pump = |a: &mut RelayClient<reelback_core::SingleSessionClient<SimDriver>>,
                    b: &mut RelayClient<reelback_core::SingleSessionClient<SimDriver>>,
                    relay: &mut RoomRelayServer| {
        let (mut ae, mut be) = (vec![], vec![]);
        for _ in 0..4 {
            tick += 1;
            let now = Timestamp::from_millis(tick * 25);
            let _ = a.poll(now, PollBudget::default(), &mut ae);
            let _ = b.poll(now, PollBudget::default(), &mut be);
            let _ = relay.tick(&mut server, now, BeforeFrame(tick), PollBudget::default());
        }
        (ae, be)
    };
    let (ae, _) = pump(&mut a, &mut b, &mut relay);
    assert!(ae.iter().any(|e| matches!(e, Event::Connected)));
    let entity = EntityKey::new(NetworkEntityId::new(7).unwrap(), 0);
    a.register_entity(entity, [0.0; 3]).unwrap();
    pump(&mut a, &mut b, &mut relay);
    assert_eq!(b.lease(entity).unwrap().owner, PeerId(1));
    b.request_lease(entity, 1).unwrap();
    pump(&mut a, &mut b, &mut relay);
    let grant = b.lease(entity).unwrap();
    assert_eq!(grant.owner, PeerId(2));
    assert_eq!(b.local_peer_id(), Some(PeerId(2)));
    assert_eq!(b.authority_status(entity), AuthorityStatus::Local(grant));
    assert_eq!(
        a.authority_status(entity),
        AuthorityStatus::Remote(PeerId(2))
    );
    assert!(!a.has_state_authority(entity));
    assert_eq!(
        a.send_state_update(entity, [0.0; 3], []),
        Err(RelayError::MissingAuthority)
    );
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
    assert_eq!(a.latest_state(entity).unwrap().state_seq, 1);
    b.send_state_update(entity, [100.0, 0.0, 0.0], b"new")
        .unwrap();
    pump(&mut a, &mut b, &mut relay);
    assert_eq!(a.latest_state(entity).unwrap().state_seq, 2);
    assert_eq!(a.latest_state(entity), relay.latest_state(entity));
    // The session owner may retire a guest-held lease. Every mirror must converge.
    a.despawn_entity(entity).unwrap();
    assert!(a.lease(entity).is_some());
    let (ae, be) = pump(&mut a, &mut b, &mut relay);
    for events in [ae, be] {
        assert_eq!(events.iter().filter(|ev| matches!(ev,Event::EntityDespawned{entity:e,authority_epoch:2} if *e==entity)).count(),1);
    }
    for client in [&a, &b] {
        assert_eq!(client.authority_status(entity), AuthorityStatus::Unknown);
        assert!(client.latest_state(entity).is_none() && client.lease(entity).is_none());
        assert_eq!(client.teleport_epoch(entity), 0);
    }
    assert!(relay.authority().is_despawned(entity));
    assert!(relay.latest_state(entity).is_none());
    a.register_entity(entity, [0.0; 3]).unwrap();
    let entity = EntityKey::new(entity.network_id, 1);
    a.register_entity(entity, [0.0; 3]).unwrap();
    pump(&mut a, &mut b, &mut relay);
    assert!(
        relay
            .drain_rejects()
            .iter()
            .any(|notice| notice.error == RelayError::EntityDespawned)
    );
    b.request_lease(entity, 1).unwrap();
    pump(&mut a, &mut b, &mut relay);
    b.release_authority(entity).unwrap();
    pump(&mut a, &mut b, &mut relay);
    assert_eq!(b.lease(entity).unwrap().owner, PeerId(1));
    reelback_core::ClientTransport::disconnect(a.driver_mut(), DisconnectReason::LocalClose(0));
    let (_, be) = pump(&mut a, &mut b, &mut relay);
    assert!(be.iter().any(|e| matches!(
        e,
        Event::TopologySynced {
            session_owner: PeerId(2),
            ..
        }
    )));
    assert_eq!(b.session_owner(), Some(PeerId(2)));
    pump(&mut a, &mut b, &mut relay);
    assert!(b.has_state_authority(entity));
    b.send_state_update(entity, [0.0; 3], b"migrated").unwrap();
    pump(&mut a, &mut b, &mut relay);
    assert_eq!(relay.latest_state(entity).unwrap().state_seq, 1);
    assert_eq!(b.topology_epoch(), relay.authority().topology_epoch());
    assert!(!relay.authority().barrier().is_active());
    assert_eq!(relay.stats().barrier_evictions, 0);
    assert!(a.lease(entity).is_none());
    assert!(!a.is_connected());
}

#[test]
fn maximum_pull_ttl_and_bounded_incarnation_tombstones() {
    let config = RelayConfig {
        max_entities: 1,
        max_pull_ttl_ticks: u16::MAX,
        ..Default::default()
    };
    let mut table = reelback_relay::RelayAuthorityTable::new(config, PeerId(1)).unwrap();
    table.join_peer(PeerId(2), BeforeFrame::ZERO);
    table.join_peer(PeerId(3), BeforeFrame::ZERO);
    let key = |inc| EntityKey::new(NetworkEntityId::new(8).unwrap(), inc);
    let now = Timestamp::from_micros(1);
    let tick = BeforeFrame(0);
    let register = |table: &mut reelback_relay::RelayAuthorityTable, inc| {
        table.register_entity(key(inc), PeerId(1), tick, None, now)
    };
    register(&mut table, 0).unwrap();
    for elapsed in [65535, 65536, u64::MAX] {
        table
            .submit_collaborator_pull(PeerId(3), key(0), [1.0; 3], u16::MAX)
            .unwrap();
        let batches = table.tick_and_collect_owner_pulls_for_ticks(elapsed);
        assert_eq!(batches.len(), usize::from(elapsed == 65535));
        assert_eq!(table.active_pull_entity_count(), 0);
    }
    let binding = table
        .request_guest_island_lease(key(0), PeerId(2), 1, tick, now)
        .unwrap();
    table
        .submit_collaborator_pull(PeerId(3), key(0), [1.0; 3], 1)
        .unwrap();
    assert_eq!(
        table.unregister_entity(key(0), PeerId(3), 2),
        Err(RelayError::UnauthorizedPeer)
    );
    assert!(matches!(
        table.unregister_entity(key(0), PeerId(1), 1),
        Err(RelayError::StaleAuthorityEpoch { .. })
    ));
    assert_eq!(table.active_pull_entity_count(), 1);
    assert_eq!(
        table
            .unregister_entity(key(0), PeerId(2), 2)
            .unwrap()
            .binding,
        binding
    );
    assert!(table.is_despawned(key(0)));
    assert_eq!(table.active_pull_entity_count(), 0);
    assert_eq!(register(&mut table, 0), Err(RelayError::EntityDespawned));
    assert_eq!(
        table.request_guest_island_lease(key(0), PeerId(2), 1, tick, now),
        Err(RelayError::UnknownEntity)
    );
    for inc in 1..=2 {
        register(&mut table, inc).unwrap();
        table
            .request_guest_island_lease(key(inc), PeerId(2), 1, tick, now)
            .unwrap();
        table.unregister_entity(key(inc), PeerId(1), 2).unwrap();
    }
    assert!(!table.is_despawned(key(0)));
    assert!(table.is_despawned(key(1)) && table.is_despawned(key(2)));
}

#[test]
fn td01_relay_pull_ages_prior_ticks() {
    use reelback_relay::RelayAuthorityTable;
    // TD-17: multi-tick `tick_and_collect_owner_pulls_for_ticks` ages `step_ticks - 1` prior ticks
    // BEFORE evaluating the target tick, and `decay_pulls_without_emit` expires stale pulls cleanly!
    let mut table = RelayAuthorityTable::new(
        RelayConfig {
            max_pull_ttl_ticks: 2,
            ..RelayConfig::default()
        },
        PeerId(1),
    )
    .unwrap();
    table.join_peer(PeerId(2), BeforeFrame::ZERO);
    let ent = EntityKey::new(NetworkEntityId::new(77).unwrap(), 0);
    table
        .register_entity(
            ent,
            PeerId(1),
            BeforeFrame(0),
            None,
            Timestamp::from_millis(10),
        )
        .unwrap();
    table
        .submit_collaborator_pull(PeerId(2), ent, [10.0, 0.0, 0.0], 2)
        .unwrap();
    // Advancing 3 ticks in one step ages 2 prior ticks first -> ttl=2 expires BEFORE tick 3!
    let batches = table.tick_and_collect_owner_pulls_for_ticks(3);
    assert!(batches.is_empty());
    assert_eq!(table.active_pull_entity_count(), 0);

    // `decay_pulls_without_emit` ages pulls even when no tick output is emitted.
    table
        .submit_collaborator_pull(PeerId(2), ent, [5.0, 0.0, 0.0], 2)
        .unwrap();
    table.decay_pulls_without_emit(2);
    assert_eq!(table.active_pull_entity_count(), 0);
    let batches2 = table.tick_and_collect_owner_pulls_for_ticks(1);
    assert!(batches2.is_empty());
}

#[test]
fn orphan_reassignment_uses_join_frame() {
    use reelback_relay::RelayAuthorityTable;
    let mut table = RelayAuthorityTable::new(RelayConfig::default(), PeerId(1)).unwrap();
    let entity = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    table
        .register_entity(entity, PeerId(1), BeforeFrame(0), None, Timestamp::ZERO)
        .unwrap();
    table.on_peer_disconnected(PeerId(1), BeforeFrame(5));
    let changed = table.join_peer(PeerId(9), BeforeFrame(80));
    assert_eq!(changed[0].effective_tick, BeforeFrame(80));
    table.on_peer_disconnected(PeerId(9), BeforeFrame(81));
    let prior_epoch = table.lease(entity).unwrap().binding.authority_epoch;
    let renewed = table.join_peer(PeerId(9), BeforeFrame(100));
    assert_eq!(renewed.len(), 1);
    assert_eq!(renewed[0].owner, PeerId(9));
    assert_eq!(renewed[0].effective_tick, BeforeFrame(100));
    assert_eq!(renewed[0].authority_epoch, prior_epoch + 1);
}
