//! VOPR-style Mode C `SharedRelayAuthority` (`RoomRelayServer`) chaos fuzzer.
//!
//! Drives a 6-peer room through randomized entity registration (including rogue guest attempts),
//! bounded guest island leases, `dt == 0` speedhack / teleport attacks, `AuthorizeTeleport` epochs,
//! clamped collaborator pulls, cascading `session_owner` disconnects, and `TopologyBarrier`
//! timeout eviction across impaired `SimNet` links.

use std::collections::BTreeMap;

use reelback::core::{
    BeforeFrame, DisconnectReason, EntityKey, NetworkEntityId, OutboundMessage, PeerId, PollBudget,
    SessionId, Timestamp, TransportDriver, TransportEvent,
};
use reelback_relay::{
    RelayClient, RelayConfig, RelayError, RelayWireMessage, RoomRelayServer, decode_relay_message,
    encode_relay_message,
};
use reelback_simnet::{LinkProfile, SimDriver, SimNetwork, SplitMix64};

fn send_relay(drv: &mut SimDriver, sid: SessionId, msg: &RelayWireMessage) {
    let bytes = encode_relay_message(msg).unwrap();
    let out = OutboundMessage {
        lane: msg.required_lane(),
        payload: bytes.into(),
        deadline: None,
    };
    let _ = drv.try_send(sid, out, Timestamp::ZERO);
}

/// Runs a full Mode C room chaos simulation over any `LinkProfile` and verifies every authority,
/// kinematic sentinel, quota, failover, and zero-double-ARQ invariant.
#[track_caller]
pub fn run_mode_c_seed(seed: u64, ticks: u64, profile: LinkProfile, trigger_failover: bool) {
    let mut rng = SplitMix64::new(seed ^ 0xC000_0001);
    let net = SimNetwork::new(seed ^ 0xC000_0002);
    let mut srv_drv = net.create_endpoint();

    let peer_count = 6usize;
    let mut peers: Vec<(PeerId, SimDriver, SessionId, SessionId, bool)> =
        Vec::with_capacity(peer_count);
    for idx in 0..peer_count {
        let p_id = PeerId((idx + 1) as u32);
        let p_drv = net.create_endpoint();
        let (srv_sid, cli_sid) = net
            .try_connect_pair(&srv_drv, &p_drv, profile, profile)
            .unwrap();
        peers.push((p_id, p_drv, srv_sid, cli_sid, true));
    }

    let cfg = RelayConfig {
        max_guest_entities_per_peer: 2,
        max_island_hops: 1,
        max_pull_magnitude: 15.0,
        max_pull_ttl_ticks: 4,
        max_speed_mps: 25.0,
        kinematic_margin_m: 0.3,
        guest_lease_duration_us: 600_000,
        topology_barrier_timeout_us: 400_000,
        ..RelayConfig::default()
    };
    let mut relay = RoomRelayServer::new(cfg, PeerId(1)).unwrap();
    for &(p_id, _, srv_sid, _, _) in &peers {
        relay.bind_session_peer(srv_sid, p_id).unwrap();
    }

    let mut now = Timestamp::from_micros(100_000);
    let mut evs = Vec::new();
    // Initial handshake drain.
    let _ = relay.tick(&mut srv_drv, now, BeforeFrame(0), PollBudget::default());
    for (_, drv, _, _, _) in &mut peers {
        evs.clear();
        let _ = drv.poll(now, &mut evs, PollBudget::default());
    }

    // Track peer-side observed authority grants, teleport epochs, and entity positions.
    let entities: Vec<EntityKey> = (100..108u64)
        .map(|i| EntityKey::new(NetworkEntityId::new(i).unwrap(), 0))
        .collect();
    let mut peer_pos: BTreeMap<EntityKey, [f32; 3]> = BTreeMap::new();
    let mut peer_auth_epoch: BTreeMap<EntityKey, (PeerId, u32)> = BTreeMap::new();
    let mut peer_tp_epoch: BTreeMap<EntityKey, u32> = BTreeMap::new();

    // Register initial 8 entities from initial session_owner (PeerId(1)).
    for (i, &ent) in entities.iter().enumerate() {
        let p = [i as f32 * 3.0, 0.0, 0.0];
        peer_pos.insert(ent, p);
        let p0_sid = peers[0].3;
        send_relay(
            &mut peers[0].1,
            p0_sid,
            &RelayWireMessage::RegisterEntity {
                entity: ent,
                position_m: p,
            },
        );
    }

    let mut owner_dropped = false;
    let mut rogue_register_sent = false;
    let mut speedhack_sent = false;
    let mut saw_rogue_reject = false;
    let mut saw_speedhack_reject = false;
    let mut received_states = 0u64;

    for t in 1..=ticks {
        // Advance virtual clock by 25ms per tick (40 Hz relay tick).
        for (_, drv, _, _, alive) in &mut peers {
            if *alive {
                drv.flush(now);
            }
        }
        srv_drv.flush(now);
        now = now.saturating_add_micros(25_000);
        let _ = relay.tick(&mut srv_drv, now, BeforeFrame(t), PollBudget::default());
        srv_drv.flush(now);

        for rej in relay.drain_rejects() {
            if rej.error == RelayError::UnauthorizedPeer {
                saw_rogue_reject = true;
            }
            if rej.error == RelayError::KinematicEnvelopeViolation {
                saw_speedhack_reject = true;
            }
        }

        // Invariant 1: Guest quota NEVER exceeds `max_guest_entities_per_peer` for any non-owner peer!
        let cur_owner = relay.authority().session_owner();
        for &(p_id, _, _, _, alive) in &peers {
            if alive && p_id != cur_owner {
                assert!(
                    relay.authority().guest_count_for_peer(p_id) <= cfg.max_guest_entities_per_peer,
                    "guest quota violated for {p_id:?} (REELBACK_DST_SEED=0x{seed:016x})"
                );
            }
        }

        // Poll every live peer and respond to TopologySync (except peer 5 during barrier timeout check).
        for (idx, (p_id, drv, _, cli_sid, alive)) in peers.iter_mut().enumerate() {
            if !*alive {
                continue;
            }
            evs.clear();
            let _ = drv.poll(now, &mut evs, PollBudget::default());
            for ev in evs.drain(..) {
                match ev {
                    TransportEvent::Message(msg) => {
                        if let Ok(wire) = decode_relay_message(&msg.payload) {
                            if let RelayWireMessage::AuthorityGrant { binding, .. } = &wire {
                                assert!(
                                    binding.owner != *p_id || binding.authority_epoch == 1,
                                    "bare owner handoff {binding:?} (REELBACK_DST_SEED=0x{seed:016x})"
                                );
                            }
                            match wire {
                                RelayWireMessage::AuthorityGrant {
                                    binding,
                                    teleport_epoch,
                                }
                                | RelayWireMessage::EntitySnapshot {
                                    binding,
                                    teleport_epoch,
                                    ..
                                } => {
                                    peer_tp_epoch.insert(binding.entity, teleport_epoch);
                                    peer_auth_epoch.insert(
                                        binding.entity,
                                        (binding.owner, binding.authority_epoch),
                                    );
                                }
                                RelayWireMessage::TeleportAuthorized {
                                    entity,
                                    teleport_epoch,
                                } => {
                                    peer_tp_epoch.insert(entity, teleport_epoch);
                                }
                                RelayWireMessage::TopologySync { topology_epoch, .. } => {
                                    // Peer index 5 intentionally stalls TopologyAck to exercise
                                    // bounded TopologyBarrier timeout eviction!
                                    if !(trigger_failover && idx == 5) {
                                        send_relay(
                                            drv,
                                            *cli_sid,
                                            &RelayWireMessage::TopologyAck { topology_epoch },
                                        );
                                    }
                                }
                                RelayWireMessage::StateUpdate { .. } => {
                                    received_states += 1;
                                }
                                _ => {}
                            }
                        }
                    }
                    TransportEvent::Disconnected { .. } => {
                        *alive = false;
                        let _ = p_id;
                    }
                    _ => {}
                }
            }
        }

        // Inject rogue guest RegisterEntity once after initial setup.
        if t == 6 && !rogue_register_sent {
            let rogue_ent = EntityKey::new(NetworkEntityId::new(999).unwrap(), 0);
            let p1_sid = peers[1].3;
            send_relay(
                &mut peers[1].1,
                p1_sid,
                &RelayWireMessage::RegisterEntity {
                    entity: rogue_ent,
                    position_m: [1.0, 2.0, 3.0],
                },
            );
            rogue_register_sent = true;
        }

        // Trigger cascading session_owner disconnect mid-run.
        if trigger_failover && !owner_dropped && t == ticks / 2 {
            let owner_id = relay.authority().session_owner();
            if let Some((_, _, srv_sid, _, alive)) =
                peers.iter_mut().find(|p| p.0 == owner_id && p.4)
            {
                srv_drv.disconnect(*srv_sid, DisconnectReason::TimedOut);
                *alive = false;
                owner_dropped = true;
            }
        }

        // Drive randomized valid & adversarial actions across live peers.
        if t >= 10 && !relay.authority().barrier().is_active() {
            let cur_owner = relay.authority().session_owner();
            for &ent in &entities {
                let Some(lease) = relay.authority().lease(ent) else {
                    continue;
                };
                let ent_owner = lease.binding.owner;
                let ent_auth_epoch = lease.binding.authority_epoch;
                let ent_tp_epoch = lease.teleport_epoch;

                // Owner sends legal velocity-bounded StateUpdate (or one intentional speedhack probe).
                if let Some((_, drv, _, cli_sid, _alive)) =
                    peers.iter_mut().find(|p| p.0 == ent_owner && p.4)
                {
                    let pos = peer_pos.entry(ent).or_insert([0.0; 3]);
                    if !saw_speedhack_reject && t >= 15 && t % 3 == 0 {
                        // Illegal 500 m jump without AuthorizeTeleport -> MUST be rejected!
                        // Re-probe periodically until at least one unreliable datagram reaches the relay.
                        send_relay(
                            drv,
                            *cli_sid,
                            &RelayWireMessage::StateUpdate {
                                entity: ent,
                                authority_epoch: ent_auth_epoch,
                                state_seq: t as u32,
                                teleport_epoch: ent_tp_epoch,
                                position_m: [pos[0] + 500.0, pos[1], pos[2]],
                                payload: vec![0xDE, 0xAD].into(),
                            },
                        );
                        speedhack_sent = true;
                    } else if rng.chance_ppm(600_000) {
                        pos[0] += 0.15; // 6 m/s << 25 m/s limit
                        send_relay(
                            drv,
                            *cli_sid,
                            &RelayWireMessage::StateUpdate {
                                entity: ent,
                                authority_epoch: ent_auth_epoch,
                                state_seq: t as u32,
                                teleport_epoch: ent_tp_epoch,
                                position_m: *pos,
                                payload: vec![(t & 0xFF) as u8; 16].into(),
                            },
                        );
                    }
                }

                // Random guest lease requests (including illegal hop_depth=2) & collaborator pulls.
                let actor_idx = (rng.range_inclusive((peer_count - 1) as u64)) as usize;
                let (actor_id, actor_drv, _, actor_sid, actor_alive) = &mut peers[actor_idx];
                if *actor_alive && *actor_id != ent_owner {
                    let roll = rng.range_inclusive(19);
                    if roll == 0 {
                        let hop = if rng.chance_ppm(300_000) { 2 } else { 1 };
                        send_relay(
                            actor_drv,
                            *actor_sid,
                            &RelayWireMessage::RequestGuestLease {
                                request_id: (t as u32).max(1),
                                entity: ent,
                                hop_depth: hop,
                            },
                        );
                    } else if roll == 1 {
                        // Oversized collaborator pull -> relay must clamp cleanly without panic!
                        send_relay(
                            actor_drv,
                            *actor_sid,
                            &RelayWireMessage::CollaboratorPull {
                                entity: ent,
                                pull_xyz: [100.0, -50.0, 200.0],
                                ttl_ticks: 99,
                            },
                        );
                    } else if roll == 2 && *actor_id == cur_owner {
                        send_relay(
                            actor_drv,
                            *actor_sid,
                            &RelayWireMessage::AuthorizeTeleport { entity: ent },
                        );
                    }
                }
            }
        }
    }

    // Drain any final settle ticks so failover barrier finishes cleanly (including timeout eviction of stalled peer 5).
    for extra in 1..=25u64 {
        for (_, drv, _, _, alive) in &mut peers {
            if *alive {
                drv.flush(now);
            }
        }
        srv_drv.flush(now);
        now = now.saturating_add_micros(25_000);
        let _ = relay.tick(
            &mut srv_drv,
            now,
            BeforeFrame(ticks + extra),
            PollBudget::default(),
        );
        srv_drv.flush(now);
        for (idx, (_, drv, _, cli_sid, alive)) in peers.iter_mut().enumerate() {
            if !*alive {
                continue;
            }
            evs.clear();
            let _ = drv.poll(now, &mut evs, PollBudget::default());
            for ev in evs.drain(..) {
                if let TransportEvent::Message(msg) = ev
                    && let Ok(RelayWireMessage::TopologySync { topology_epoch, .. }) =
                        decode_relay_message(&msg.payload)
                    && !(trigger_failover && idx == 5)
                {
                    send_relay(
                        drv,
                        *cli_sid,
                        &RelayWireMessage::TopologyAck { topology_epoch },
                    );
                }
            }
        }
    }

    // Verify all core Mode C invariants:
    // 1. Rogue guest entity 999 was NEVER registered.
    assert!(
        relay
            .authority()
            .lease(EntityKey::new(NetworkEntityId::new(999).unwrap(), 0))
            .is_none(),
        "rogue guest entity must never be registered (REELBACK_DST_SEED=0x{seed:016x})"
    );
    assert!(
        saw_rogue_reject,
        "rogue guest RegisterEntity must produce UnauthorizedPeer reject"
    );
    if speedhack_sent {
        assert!(
            saw_speedhack_reject,
            "500m unauthorized teleport must produce KinematicEnvelopeViolation reject"
        );
    }
    // 2. If failover occurred, TopologyBarrier MUST have lifted (stalled peer 5 evicted by timeout),
    //    and a live session_owner != PeerId(1) owns the room!
    if trigger_failover {
        assert!(
            !relay.authority().barrier().is_active(),
            "TopologyBarrier must lift after timeout eviction (REELBACK_DST_SEED=0x{seed:016x})"
        );
        assert_ne!(relay.authority().session_owner(), PeerId(1));
        assert!(relay.authority().topology_epoch() >= 2);
    }
    // 3. Valid state updates flowed and zero double-ARQ occurred across all links.
    assert!(
        relay.stats().forwarded_states > 0 && received_states > 0,
        "expected Mode C state updates to forward (forwarded={}, rx={received_states}, seed=0x{seed:016x})",
        relay.stats().forwarded_states
    );
    for &(_, _, srv_sid, _, alive) in &peers {
        if alive && let Some(tel) = srv_drv.telemetry(srv_sid, now) {
            for lane in &tel.lanes {
                assert_eq!(lane.software_retransmits, 0, "zero double-ARQ violated");
            }
        }
    }
    let _ = (peer_auth_epoch, peer_tp_epoch);
}

#[test]
fn dst_mode_c_alternating_owners_continue_after_total_downstream_datagram_loss() {
    let net = SimNetwork::new(0xC002_0042);
    let mut server = net.create_endpoint();
    let mut relay = RoomRelayServer::new(RelayConfig::default(), PeerId(1)).unwrap();
    let connect = |relay: &mut RoomRelayServer, id| {
        let driver = net.create_endpoint();
        let (session, client_sid) = net
            .try_connect_pair(&server, &driver, LinkProfile::lan(), LinkProfile::lan())
            .unwrap();
        relay.bind_session_peer(session, PeerId(id)).unwrap();
        (
            session,
            RelayClient::new(reelback::core::SingleSessionClient::new(driver, client_sid)),
        )
    };
    let (one, mut owner) = connect(&mut relay, 1);
    let (two, mut guest) = connect(&mut relay, 2);
    let entity = EntityKey::new(NetworkEntityId::new(42).unwrap(), 0);
    let mut tick = 0;
    let mut pump =
        |server: &mut SimDriver,
         relay: &mut RoomRelayServer,
         a: &mut RelayClient<reelback::core::SingleSessionClient<SimDriver>>,
         b: &mut RelayClient<reelback::core::SingleSessionClient<SimDriver>>| {
            for _ in 0..4 {
                tick += 1;
                let now = Timestamp::from_millis(tick * 25);
                let _ = a.poll(now, PollBudget::default(), &mut Vec::new());
                let _ = b.poll(now, PollBudget::default(), &mut Vec::new());
                let _ = relay.tick(server, now, BeforeFrame(tick), PollBudget::default());
            }
            assert!(relay.drain_rejects().is_empty());
        };
    pump(&mut server, &mut relay, &mut owner, &mut guest);
    owner.register_entity(entity, [0.0; 3]).unwrap();
    pump(&mut server, &mut relay, &mut owner, &mut guest);
    let loss = LinkProfile {
        random_loss_ppm: 1_000_000,
        ..LinkProfile::lan()
    };
    for epoch in 1..=16u8 {
        let (writer, next, downstream) = if epoch % 2 == 1 {
            (&mut owner, &mut guest, two)
        } else {
            (&mut guest, &mut owner, one)
        };
        let mut position = writer
            .latest_state(entity)
            .map_or([0.0; 3], |s| s.position_m);
        position[0] += 1.0;
        assert!(net.set_link_profile(&server, downstream, loss));
        writer.send_state_update(entity, position, [epoch]).unwrap();
        pump(&mut server, &mut relay, writer, next);
        let cached = relay.latest_state(entity).unwrap().clone();
        assert_eq!(
            (cached.binding.authority_epoch, cached.state_seq),
            (u32::from(epoch), 1)
        );
        assert_eq!(cached.position_m, [f32::from(epoch), 0.0, 0.0]);
        assert_ne!(next.latest_state(entity), Some(&cached));
        assert!(net.set_link_profile(&server, downstream, LinkProfile::lan()));
        if epoch % 2 == 1 {
            next.request_lease(entity, 1).unwrap();
        } else {
            writer.release_authority(entity).unwrap();
        }
        pump(&mut server, &mut relay, writer, next);
        assert!(next.has_state_authority(entity));
        assert_eq!(next.latest_state(entity), Some(&cached));
    }
}

#[test]
fn dst_mode_c_vopr_relay_failover_sentinel_and_quota_chaos() {
    for seed in crate::dst_seeds(0xC001_5EED_2026_0001, 20) {
        let mut rng = SplitMix64::new(seed);
        let profile = LinkProfile {
            one_way_latency_us: 10_000 + rng.range_inclusive(35_000),
            jitter_us: 1_000 + rng.range_inclusive(10_000),
            random_loss_ppm: 5_000 + rng.range_inclusive(25_000) as u32,
            burst_enter_ppm: 10_000,
            burst_exit_ppm: 400_000,
            burst_loss_ppm: 500_000,
            reorder_ppm: 30_000,
            reorder_extra_delay_us: 10_000,
            duplicate_ppm: 20_000,
            bandwidth_bytes_per_sec: Some(256 * 1024),
            max_unreliable_payload: 1200,
            max_reliable_message: 256 * 1024,
            max_send_queue_bytes: 512 * 1024,
            reliable_fallback_mode: false,
            ws_backpressure_bytes: 32 * 1024,
        };
        run_mode_c_seed(seed, 70, profile, true);
    }
}
