//! Real loopback QUIC/WebTransport oracle tests for `reelback-webtransport-native` (ADR-0003).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use baryx_3d::{BodyDesc3d, Box3d, HalfSpace3d, Shape3d, ShapeDesc3d, Vec3, World3d};
use reelback_baryx::{BaryxHost3d, BaryxSimDriver, BaryxStep, Dim3d};
use reelback_core::{
    AuthHook, BeforeFrame, CheckpointAnchor, CheckpointDelayPolicy, ChecksumBasis, ClientTransport,
    ClientTransportEvent, CompletedTick, DesyncPolicy, DeterministicSession, DisconnectReason,
    EntityKey, FastAckMessage, Lane, NetworkEntityId, NoopTelemetrySink, OutboundMessage, PeerId,
    PollBudget, RepeatLastInputPredictor, RollbackBackend, RollbackConfig, SendError, SessionId,
    Timestamp, TransportDriver, TransportEvent,
};
use reelback_webtransport_native::{
    ClientTlsConfig, IdentityError, SelfSignedIdentity, WebTransportClientDriver,
    WebTransportConfig, WebTransportServerDriver,
};

struct TokenAuthHook {
    expected: Vec<u8>,
    next_peer: u32,
}

impl AuthHook for TokenAuthHook {
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        if auth_payload == self.expected.as_slice() {
            let id = self.next_peer;
            self.next_peer += 1;
            Ok(PeerId(id))
        } else {
            Err(403)
        }
    }
}

fn poll_pause(spins: &mut u32) {
    if *spins < 4 {
        *spins += 1;
        std::thread::yield_now();
    } else {
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn poll_until<D: TransportDriver>(
    driver: &mut D,
    timeout: Duration,
    mut pred: impl FnMut(&TransportEvent) -> bool,
) -> Option<TransportEvent> {
    let deadline = Instant::now() + timeout;
    let mut events = Vec::new();
    let mut spins = 0u32;
    while Instant::now() < deadline {
        events.clear();
        let _ = driver.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        for ev in events.drain(..) {
            if pred(&ev) {
                return Some(ev);
            }
        }
        poll_pause(&mut spins);
    }
    None
}

fn poll_client_until<C: ClientTransport>(
    driver: &mut C,
    timeout: Duration,
    mut pred: impl FnMut(&ClientTransportEvent) -> bool,
) -> Option<ClientTransportEvent> {
    let deadline = Instant::now() + timeout;
    let mut events = Vec::new();
    let mut spins = 0u32;
    while Instant::now() < deadline {
        events.clear();
        let _ = driver.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
        for ev in events.drain(..) {
            if pred(&ev) {
                return Some(ev);
            }
        }
        poll_pause(&mut spins);
    }
    None
}

fn expect_client_connected<C: ClientTransport>(
    driver: &mut C,
    timeout: Duration,
    context: &str,
) -> ClientTransportEvent {
    let started = Instant::now();
    let deadline = started + timeout;
    let mut events = Vec::new();
    let mut spins = 0u32;
    while Instant::now() < deadline {
        events.clear();
        let _ = driver.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
        for ev in events.drain(..) {
            match ev {
                ClientTransportEvent::Connected { .. } => return ev,
                ClientTransportEvent::Disconnected { reason } => {
                    panic!(
                        "client disconnected before Connected ({context}) after {:?}: {reason:?}",
                        started.elapsed()
                    );
                }
                _ => {}
            }
        }
        poll_pause(&mut spins);
    }
    panic!(
        "client timed out waiting for Connected ({context}) after {:?}",
        started.elapsed()
    );
}

#[test]
fn self_signed_identity_enforces_clock_skew_backdate_and_10_to_13_day_window() {
    assert!(matches!(
        SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 9),
        Err(IdentityError::InvalidValidityDays(9))
    ));
    assert!(matches!(
        SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 14),
        Err(IdentityError::InvalidValidityDays(14))
    ));

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let id = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    assert_ne!(id.cert_sha256(), [0u8; 32]);
    // Must be backdated by ~1 hour for client clock skew.
    assert!(id.not_before_unix() <= now_unix - 3500);
    // Exact 12-day span strictly below the 14-day W3C WebTransport serverCertificateHashes limit!
    assert_eq!(id.not_after_unix() - id.not_before_unix(), 12 * 86_400);
}

#[test]
fn native_quic_three_lane_loopback_auth_backpressure_and_fixed_bulk_pool() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let auth = TokenAuthHook {
        expected: b"secret-match-token".to_vec(),
        next_peer: 73,
    };
    let cfg = WebTransportConfig {
        bulk_stream_pool_size: 3,
        max_reliable_message: 256 * 1024,
        preferred_bulk_chunk: 8 * 1024,
        ..WebTransportConfig::default()
    };

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server =
        WebTransportServerDriver::bind(bind_addr, &identity, cfg, auth, rt.handle()).unwrap();
    let url = format!("https://127.0.0.1:{}", server.local_addr().port());

    // 1. Auth rejection: wrong token MUST yield AuthRejected(403) and never connect on server!
    let mut bad_client = WebTransportClientDriver::connect(
        url.clone(),
        ClientTlsConfig::ServerCertificateHashes(vec![server.cert_sha256()]),
        b"wrong-token".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    let bad_ev = poll_client_until(&mut bad_client, Duration::from_secs(5), |ev| {
        matches!(
            ev,
            ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(
                    403
                )),
            }
        )
    });
    assert!(bad_ev.is_some(), "expected AuthRejected(403) for bad token");
    drop(bad_client);

    // 2. Valid token connects over real QUIC/WebTransport with fixed 3-stream bulk pool!
    let mut client = WebTransportClientDriver::connect(
        url,
        ClientTlsConfig::ServerCertificateHashes(vec![server.cert_sha256()]),
        b"secret-match-token".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();

    assert!(
        poll_client_until(&mut client, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some(),
        "client must connect"
    );

    let srv_connected = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Connected { .. })
    })
    .expect("server must accept client");
    let srv_sid = match srv_connected {
        TransportEvent::Connected {
            session,
            peer_id: Some(PeerId(73)),
            ..
        } => session,
        _ => unreachable!(),
    };

    // 3. Ownership-preserving TooLarge rejection on Lane 0 and Lane 1.
    let huge_dgram = vec![0xABu8; 4096];
    let rej = client
        .try_send(
            OutboundMessage::fast_input(huge_dgram.clone(), None),
            Timestamp::ZERO,
        )
        .unwrap_err();
    assert!(matches!(
        rej.error,
        SendError::TooLarge { actual: 4096, .. }
    ));
    assert_eq!(rej.message.payload, huge_dgram);
    assert_eq!(server.peer_id(srv_sid), Some(PeerId(73)));

    // 4. Lane 0 UnreliableFast datagram roundtrip (`FastAckMessage::InputAck`).
    let ack = FastAckMessage::InputAck {
        membership_epoch: 1,
        contiguous_through: Some(BeforeFrame(42)),
        selective_bitmap: 0b1011,
    };
    client
        .try_send(ack.into_fast_message().unwrap(), Timestamp::ZERO)
        .unwrap();
    let srv_dgram = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(
            ev,
            TransportEvent::Message(m) if m.lane == Lane::UnreliableFast
        )
    })
    .expect("server must receive Lane 0 datagram");
    if let TransportEvent::Message(m) = srv_dgram {
        assert_eq!(FastAckMessage::decode(&m.payload).unwrap(), ack);
    }

    // 5. Lane 2 ReliableOrdered strict FIFO ordering across 24 messages!
    for i in 0..24u32 {
        server
            .try_send(
                srv_sid,
                OutboundMessage::reliable_ordered(i.to_le_bytes().to_vec()),
                Timestamp::ZERO,
            )
            .unwrap();
    }
    let mut received_ord = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut evs = Vec::new();
    let mut spins = 0u32;
    while received_ord.len() < 24 && Instant::now() < deadline {
        evs.clear();
        let _ = client.poll_client(Timestamp::ZERO, &mut evs, PollBudget::default());
        for ev in evs.drain(..) {
            if let ClientTransportEvent::Message { lane, payload, .. } = ev
                && lane == Lane::ReliableOrdered
            {
                received_ord.push(u32::from_le_bytes(payload.as_slice().try_into().unwrap()));
            }
        }
        poll_pause(&mut spins);
    }
    let expected_ord: Vec<u32> = (0..24u32).collect();
    assert_eq!(received_ord, expected_ord);

    // Both small and large bulk chunks use the bulk portion of the fixed pool.
    let small_bulk: Vec<u8> = (0..1024u32).map(|v| (v & 0xff) as u8).collect();
    let large_a: Vec<u8> = (0..180_000u32).map(|v| ((v * 7) & 0xff) as u8).collect();
    let large_b: Vec<u8> = (0..180_000u32).map(|v| ((v * 13) & 0xff) as u8).collect();
    server
        .try_send(
            srv_sid,
            OutboundMessage::reliable_bulk(small_bulk.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    server
        .try_send(
            srv_sid,
            OutboundMessage::reliable_bulk(large_a.clone()),
            Timestamp::ZERO,
        )
        .unwrap();
    server
        .try_send(
            srv_sid,
            OutboundMessage::reliable_bulk(large_b.clone()),
            Timestamp::ZERO,
        )
        .unwrap();

    let mut received_bulk: Vec<Vec<u8>> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut bulk_spins = 0u32;
    while received_bulk.len() < 3 && Instant::now() < deadline {
        evs.clear();
        let _ = client.poll_client(Timestamp::ZERO, &mut evs, PollBudget::default());
        for ev in evs.drain(..) {
            if let ClientTransportEvent::Message { lane, payload, .. } = ev
                && lane == Lane::ReliableBulk
            {
                received_bulk.push(payload.into_vec());
            }
        }
        poll_pause(&mut bulk_spins);
    }
    assert_eq!(received_bulk.len(), 3);
    assert!(received_bulk.contains(&small_bulk));
    assert!(received_bulk.contains(&large_a));
    assert!(received_bulk.contains(&large_b));

    // 7. Zero Double-ARQ telemetry check!
    let srv_tel = server.telemetry(srv_sid, Timestamp::ZERO).unwrap();
    let cli_tel = client.telemetry(Timestamp::ZERO).unwrap();
    for lane in srv_tel.lanes.iter().chain(cli_tel.lanes.iter()) {
        assert_eq!(lane.software_retransmits, 0);
    }

    // 8. Clean graceful disconnect.
    client.disconnect(DisconnectReason::LocalClose(0));
    let srv_disc = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Disconnected { .. })
    });
    assert!(srv_disc.is_some());
}

struct PushDriver3d;

impl BaryxSimDriver<Dim3d> for PushDriver3d {
    type Input = i8;
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d>,
        _frame: BeforeFrame,
        dt: f32,
        inputs: &[Self::Input],
        _ctx: &mut reelback_core::StepContext<'_, Self::Effect>,
    ) -> Result<(), reelback_baryx::BaryxError> {
        let fx = f32::from(inputs.first().copied().unwrap_or(0)) * 4.0;
        let (world, entities) = step.world_and_entities();
        for &id in entities.values() {
            if world.is_body_enabled(id).unwrap_or(false) {
                let _ = world.apply_force(id, Vec3::new(fx, 0.0, 0.0));
            }
        }
        world.step(dt)?;
        Ok(())
    }
}

fn build_physics_host(populate: bool) -> BaryxHost3d<PushDriver3d> {
    let mut world = World3d::new();
    let floor = world
        .create_body(BodyDesc3d::static_at(Vec3::ZERO))
        .unwrap();
    world
        .attach_shape(
            floor,
            ShapeDesc3d::new(Shape3d::HalfSpace(
                HalfSpace3d::try_new(Vec3::Y, 0.0).unwrap(),
            )),
        )
        .unwrap();
    let mut host = BaryxHost3d::new(world, PushDriver3d, 1.0 / 60.0);
    if populate {
        let k = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
        let id = host
            .create_replicated_body(k, BodyDesc3d::dynamic_at(Vec3::new(0.0, 1.0, 0.0)))
            .unwrap();
        host.world_mut()
            .attach_shape(
                id,
                ShapeDesc3d::new(Shape3d::Box(Box3d::try_new(Vec3::splat(0.5)).unwrap())),
            )
            .unwrap();
    }
    host
}

#[test]
fn native_quic_end_to_end_baryx_3d_hot_join_over_real_webtransport() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let auth = TokenAuthHook {
        expected: b"arena-v1".to_vec(),
        next_peer: 1,
    };
    let wt_cfg = WebTransportConfig::default();
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server =
        WebTransportServerDriver::bind(bind_addr, &identity, wt_cfg, auth, rt.handle()).unwrap();
    let url = format!("https://127.0.0.1:{}", server.local_addr().port());
    let mut client = WebTransportClientDriver::connect(
        url,
        ClientTlsConfig::ServerCertificateHashes(vec![server.cert_sha256()]),
        b"arena-v1".to_vec(),
        wt_cfg,
        rt.handle(),
    )
    .unwrap();

    assert!(
        poll_client_until(&mut client, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some()
    );
    let srv_sid: SessionId = match poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Connected { .. })
    })
    .unwrap()
    {
        TransportEvent::Connected { session, .. } => session,
        _ => unreachable!(),
    };

    let rb_cfg = RollbackConfig {
        player_count: 1,
        local_player: 0,
        max_prediction: 4,
        max_input_delay: 0,
        initial_input_delay: 0,
        snapshot_capacity: 8,
        input_capacity: 16,
        settled_log_capacity: 64,
        digest_interval: ::core::num::NonZeroU32::new(1),
        desync_policy: DesyncPolicy::Halt,
    };

    let mut srv_host = build_physics_host(true);
    let mut srv_sess: DeterministicSession<_, i8> = DeterministicSession::new(rb_cfg, 0).unwrap();
    srv_sess.initialize(&mut srv_host, 0x0002_CAFE).unwrap();
    let pred = RepeatLastInputPredictor;
    let mut sink = NoopTelemetrySink;

    // Server advances 20 ticks before client hot-joins!
    for f in 0..20u64 {
        srv_sess.submit_local_input((f % 5) as i8 + 1).unwrap();
        srv_sess
            .execute_advance(&mut srv_host, &pred, &mut sink)
            .unwrap();
    }

    // Export RBBX3D01 checkpoint + CheckpointAnchor and ship over REAL QUIC Lane::ReliableBulk!
    let mut ckpt_bytes = Vec::new();
    let (ckpt_frame, anchor) = srv_sess
        .export_portable_checkpoint(&mut srv_host, &mut ckpt_bytes, &mut sink)
        .unwrap();
    let mut wire_ckpt = Vec::with_capacity(48 + ckpt_bytes.len());
    wire_ckpt.extend_from_slice(&anchor.basis.token.to_le_bytes());
    wire_ckpt.extend_from_slice(&anchor.basis.origin_frame.get().to_le_bytes());
    wire_ckpt.extend_from_slice(&anchor.running_prefix);
    wire_ckpt.extend_from_slice(&ckpt_bytes);
    server
        .try_send(
            srv_sid,
            OutboundMessage::reliable_bulk(wire_ckpt),
            Timestamp::ZERO,
        )
        .unwrap();

    // Client receives checkpoint over QUIC Lane::ReliableBulk and hot-joins an EMPTY host!
    let bulk_ev = poll_client_until(
        &mut client,
        Duration::from_secs(5),
        |ev| matches!(ev, ClientTransportEvent::Message { lane, .. } if *lane == Lane::ReliableBulk),
    )
    .expect("client must receive RBBX3D01 checkpoint over QUIC ReliableBulk");
    let payload = match bulk_ev {
        ClientTransportEvent::Message { payload, .. } => payload,
        _ => unreachable!(),
    };
    let rx_anchor = CheckpointAnchor {
        basis: ChecksumBasis {
            token: u64::from_le_bytes(payload[0..8].try_into().unwrap()),
            origin_frame: BeforeFrame(u64::from_le_bytes(payload[8..16].try_into().unwrap())),
        },
        running_prefix: payload[16..48].try_into().unwrap(),
    };
    let mut cli_host = build_physics_host(false);
    let mut cli_sess: DeterministicSession<_, i8> = DeterministicSession::new(rb_cfg, 0).unwrap();
    let installed = cli_sess
        .apply_portable_checkpoint(
            &mut cli_host,
            &payload[48..],
            Some(rx_anchor),
            CheckpointDelayPolicy::SeedWithDefault,
            &mut sink,
        )
        .unwrap();
    assert_eq!(installed, ckpt_frame);

    // Step 10 more ticks exchanging inputs on Lane::ReliableOrdered and verify exact BLAKE3 + prefix!
    for f in 20..30u64 {
        let inp = (f % 7) as i8 - 3;
        srv_sess.submit_local_input(inp).unwrap();
        srv_sess
            .execute_advance(&mut srv_host, &pred, &mut sink)
            .unwrap();
        server
            .try_send(
                srv_sid,
                OutboundMessage::reliable_ordered(vec![inp as u8]),
                Timestamp::ZERO,
            )
            .unwrap();

        let msg_ev = poll_client_until(
            &mut client,
            Duration::from_secs(5),
            |ev| matches!(ev, ClientTransportEvent::Message { lane, .. } if *lane == Lane::ReliableOrdered),
        )
        .unwrap();
        let rx_inp = match msg_ev {
            ClientTransportEvent::Message { payload, .. } => payload[0] as i8,
            _ => unreachable!(),
        };
        cli_sess.submit_local_input(rx_inp).unwrap();
        cli_sess
            .execute_advance(&mut cli_host, &pred, &mut sink)
            .unwrap();
    }

    assert_eq!(
        srv_host.state_digest().unwrap(),
        cli_host.state_digest().unwrap()
    );
    assert_eq!(
        srv_sess
            .settled_log()
            .get(CompletedTick(29))
            .unwrap()
            .cumulative_prefix,
        cli_sess
            .settled_log()
            .get(CompletedTick(29))
            .unwrap()
            .cumulative_prefix
    );

    srv_sess.close(&mut srv_host);
    cli_sess.close(&mut cli_host);
    client.disconnect(DisconnectReason::LocalClose(0));
}

#[test]
fn drop_of_client_or_unpolled_server_terminates_quic_sessions_without_leaks() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let cfg = WebTransportConfig {
        keepalive_interval_ms: 250,
        ..WebTransportConfig::default()
    };
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server = WebTransportServerDriver::bind(
        bind_addr,
        &identity,
        cfg,
        TokenAuthHook {
            expected: b"drop-ok".to_vec(),
            next_peer: 1,
        },
        rt.handle(),
    )
    .unwrap();
    let url = format!("https://127.0.0.1:{}", server.local_addr().port());
    let hash = server.cert_sha256();

    // Case 1: Drop connected client WITHOUT calling `disconnect()` -> server MUST observe
    // `Disconnected` promptly (proves `CloseConnOnDrop` + `JoinSet` abort keepalive tasks).
    let mut client = WebTransportClientDriver::connect(
        url.clone(),
        ClientTlsConfig::ServerCertificateHashes(vec![hash]),
        b"drop-ok".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    assert!(
        poll_client_until(&mut client, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some()
    );
    assert!(
        poll_until(&mut server, Duration::from_secs(5), |ev| {
            matches!(ev, TransportEvent::Connected { .. })
        })
        .is_some()
    );
    drop(client);
    assert!(
        poll_until(&mut server, Duration::from_secs(3), |ev| {
            matches!(ev, TransportEvent::Disconnected { .. })
        })
        .is_some(),
        "dropping client must close QUIC connection promptly instead of leaking keepalive task"
    );

    // Keep an active session for an explicit rejection immediately before server drop.
    let mut rejected = WebTransportClientDriver::connect(
        url.clone(),
        ClientTlsConfig::ServerCertificateHashes(vec![hash]),
        b"drop-ok".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    let connected = |ev: &TransportEvent| matches!(ev, TransportEvent::Connected { .. });
    assert!(
        poll_client_until(&mut rejected, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some()
    );
    let Some(TransportEvent::Connected { session, .. }) =
        poll_until(&mut server, Duration::from_secs(5), connected)
    else {
        panic!("missing active server session");
    };

    // Case 2: Connect another client, do NOT poll server, drop server -> client MUST observe
    // `Disconnected` promptly (proves `watch` shutdown cleans up unpolled server sessions).
    let mut client2 = WebTransportClientDriver::connect(
        url,
        ClientTlsConfig::ServerCertificateHashes(vec![hash]),
        b"drop-ok".to_vec(),
        cfg,
        rt.handle(),
    )
    .unwrap();
    assert!(
        poll_client_until(&mut client2, Duration::from_secs(5), |ev| {
            matches!(ev, ClientTransportEvent::Connected { .. })
        })
        .is_some()
    );
    server.disconnect(
        session,
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::DuplicatePeer),
    );
    drop(server);
    assert!(matches!(
        poll_client_until(&mut rejected, Duration::from_secs(3), |ev| matches!(
            ev,
            ClientTransportEvent::Disconnected { .. }
        )),
        Some(ClientTransportEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::DuplicatePeer),
        })
    ));
    assert!(
        poll_client_until(&mut client2, Duration::from_secs(3), |ev| {
            matches!(ev, ClientTransportEvent::Disconnected { .. })
        })
        .is_some(),
        "dropping server with unpolled session must terminate session cleanly"
    );
}

#[test]
fn native_quic_symmetric_max_reliable_negotiation_and_disconnect_no_resurrection() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let srv_cfg = WebTransportConfig {
        max_reliable_message: 256 * 1024,
        ..WebTransportConfig::default()
    };
    let cli_cfg = WebTransportConfig {
        max_reliable_message: 64 * 1024,
        ..WebTransportConfig::default()
    };
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server = WebTransportServerDriver::bind(
        bind_addr,
        &identity,
        srv_cfg,
        TokenAuthHook {
            expected: b"sym-wt".to_vec(),
            next_peer: 1,
        },
        rt.handle(),
    )
    .unwrap();
    let url = format!("https://127.0.0.1:{}", server.local_addr().port());
    let hash = server.cert_sha256();

    // 1. Asymmetric max_reliable_message (server 256 KiB vs client 64 KiB) negotiates 64 KiB on BOTH!
    let mut client = WebTransportClientDriver::connect(
        url.clone(),
        ClientTlsConfig::ServerCertificateHashes(vec![hash]),
        b"sym-wt".to_vec(),
        cli_cfg,
        rt.handle(),
    )
    .unwrap();
    let srv_ev = poll_until(&mut server, Duration::from_secs(5), |ev| {
        matches!(ev, TransportEvent::Connected { .. })
    })
    .unwrap();
    let cli_ev = poll_client_until(&mut client, Duration::from_secs(5), |ev| {
        matches!(ev, ClientTransportEvent::Connected { .. })
    })
    .unwrap();
    let (srv_sid, srv_limits) = match srv_ev {
        TransportEvent::Connected {
            session, limits, ..
        } => (session, limits),
        _ => unreachable!(),
    };
    let cli_limits = match cli_ev {
        ClientTransportEvent::Connected { limits, .. } => limits,
        _ => unreachable!(),
    };
    assert_eq!(srv_limits.max_reliable_message, 64 * 1024);
    assert_eq!(cli_limits.max_reliable_message, 64 * 1024);

    // Server refuses 100 KiB cleanly instead of sending an illegal frame that breaks the client.
    let err = server
        .try_send(
            srv_sid,
            OutboundMessage::reliable_bulk(vec![0x55; 100 * 1024]),
            Timestamp::ZERO,
        )
        .unwrap_err();
    assert_eq!(
        err.error,
        SendError::TooLarge {
            actual: 100 * 1024,
            maximum: 64 * 1024,
        }
    );

    // 2. Client `disconnect()` prior to polling `Connected` MUST emit `Disconnected` and NEVER
    // resurrect `Connected` on subsequent polls!
    let mut cancelled = WebTransportClientDriver::connect(
        url,
        ClientTlsConfig::ServerCertificateHashes(vec![hash]),
        b"sym-wt".to_vec(),
        cli_cfg,
        rt.handle(),
    )
    .unwrap();
    cancelled.disconnect(DisconnectReason::LocalClose(9));

    let mut evs = Vec::new();
    let _ = cancelled.poll_client(Timestamp::ZERO, &mut evs, PollBudget::default());
    assert_eq!(evs.len(), 1);
    assert!(matches!(
        evs[0],
        ClientTransportEvent::Disconnected {
            reason: DisconnectReason::LocalClose(9),
        }
    ));
    // Polling again across yields (and after server observes teardown) must never resurrect.
    let _ = poll_until(&mut server, Duration::from_millis(250), |ev| {
        matches!(ev, TransportEvent::Disconnected { .. })
    });
    for _ in 0..32 {
        std::thread::yield_now();
        evs.clear();
        let _ = cancelled.poll_client(Timestamp::ZERO, &mut evs, PollBudget::default());
        assert!(
            evs.is_empty(),
            "cancelled client must not resurrect: {evs:?}"
        );
    }
}

fn check_active_closes(cases: &[(bool, DisconnectReason, DisconnectReason)], iterations: usize) {
    fn connected(driver: &mut impl TransportDriver) -> SessionId {
        match poll_until(driver, Duration::from_secs(5), |ev| {
            matches!(ev, TransportEvent::Connected { .. })
        }) {
            Some(TransportEvent::Connected { session, .. }) => session,
            other => panic!("expected an active session, got {other:?}"),
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let cfg = WebTransportConfig::default();
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server = WebTransportServerDriver::bind(
        bind_addr,
        &identity,
        cfg,
        TokenAuthHook {
            expected: b"close-code".to_vec(),
            next_peer: 1,
        },
        rt.handle(),
    )
    .unwrap();
    let url = format!("https://127.0.0.1:{}", server.local_addr().port());
    let hash = server.cert_sha256();

    for iteration in 0..iterations {
        for &(from_server, sent, expected) in cases {
            let mut client = WebTransportClientDriver::connect(
                url.clone(),
                ClientTlsConfig::ServerCertificateHashes(vec![hash]),
                b"close-code".to_vec(),
                cfg,
                rt.handle(),
            )
            .unwrap();
            expect_client_connected(
                &mut client,
                Duration::from_secs(5),
                &format!("iteration={iteration}, from_server={from_server}, sent={sent:?}"),
            );
            let sid = connected(&mut server);
            let timeout = Duration::from_secs(5);
            if from_server {
                if matches!(
                    sent,
                    DisconnectReason::AuthRejected(_) | DisconnectReason::ServerFull
                ) {
                    for i in 0..16 {
                        server
                            .try_send(
                                sid,
                                OutboundMessage::reliable_ordered(vec![i; 8192]),
                                Timestamp::ZERO,
                            )
                            .unwrap();
                    }
                }
                server.disconnect(sid, sent);
                let observed = poll_client_until(&mut client, timeout, |ev| {
                    matches!(ev, ClientTransportEvent::Disconnected { .. })
                });
                assert_eq!(
                    observed,
                    Some(ClientTransportEvent::Disconnected { reason: expected }),
                    "iteration {iteration}, from_server={from_server}, sent={sent:?}"
                );
                let server_observed = poll_until(
                    &mut server,
                    timeout,
                    |ev| matches!(ev, TransportEvent::Disconnected { session, .. } if *session == sid),
                );
                assert_eq!(
                    server_observed,
                    Some(TransportEvent::Disconnected {
                        session: sid,
                        reason: sent
                    }),
                    "server teardown iteration {iteration}, sent={sent:?}"
                );
            } else {
                client.disconnect(sent);
                let observed = poll_until(
                    &mut server,
                    timeout,
                    |ev| matches!(ev, TransportEvent::Disconnected { session, .. } if *session == sid),
                );
                assert_eq!(
                    observed,
                    Some(TransportEvent::Disconnected {
                        session: sid,
                        reason: expected
                    }),
                    "iteration {iteration}, from_server={from_server}, sent={sent:?}"
                );
            }
        }
    }
}

#[test]
fn asym_p1_native_wt_preserves_local_close_code_to_remote_peer() {
    use DisconnectReason::{LocalClose, RemoteClose};
    check_active_closes(
        &[
            (false, LocalClose(42), RemoteClose(42)),
            (true, LocalClose(77), RemoteClose(77)),
        ],
        1,
    );
}

#[test]
fn post_connect_auth_rejection_survives_lane_shutdown_and_is_server_only() {
    use DisconnectReason::{LocalClose, RemoteClose};
    check_active_closes(
        &[
            (
                true,
                DisconnectReason::auth_rejected(0x5343),
                DisconnectReason::auth_rejected(0x5343),
            ),
            (
                true,
                DisconnectReason::auth_rejected(403),
                DisconnectReason::auth_rejected(403),
            ),
            (
                true,
                DisconnectReason::auth_rejected(409),
                DisconnectReason::auth_rejected(409),
            ),
            (
                true,
                DisconnectReason::ServerFull,
                DisconnectReason::ServerFull,
            ),
            (true, LocalClose(409), RemoteClose(409)),
            (
                false,
                DisconnectReason::auth_rejected(0x5343),
                RemoteClose(0x5343),
            ),
            (
                false,
                DisconnectReason::auth_rejected(409),
                RemoteClose(409),
            ),
        ],
        8,
    );
}

#[tokio::test(flavor = "current_thread")]
async fn immediate_disconnect_after_queued_ordered_rpc_tears_down_without_partial_frame_fault() {
    async fn next(driver: &mut impl TransportDriver) -> TransportEvent {
        tokio::time::timeout(Duration::from_secs(4), async {
            let mut ev = vec![];
            loop {
                let _ = driver.poll(
                    Timestamp::ZERO,
                    &mut ev,
                    PollBudget {
                        max_events: 1,
                        max_bytes: usize::MAX,
                    },
                );
                if let Some(event) = ev.pop() {
                    return event;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    }
    let rt = tokio::runtime::Handle::current();
    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let cfg = WebTransportConfig::default();
    let mut server = WebTransportServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        &identity,
        cfg,
        TokenAuthHook {
            expected: vec![],
            next_peer: 1,
        },
        &rt,
    )
    .unwrap();
    let mut client = WebTransportClientDriver::connect(
        format!("https://{}", server.local_addr()),
        ClientTlsConfig::ServerCertificateHashes(vec![server.cert_sha256()]),
        vec![],
        cfg,
        &rt,
    )
    .unwrap();
    async fn next_non_limit(driver: &mut impl TransportDriver) -> TransportEvent {
        loop {
            let ev = next(driver).await;
            if !matches!(ev, TransportEvent::PayloadLimitsChanged { .. }) {
                return ev;
            }
        }
    }
    async fn next_client_non_limit(driver: &mut impl ClientTransport) -> ClientTransportEvent {
        tokio::time::timeout(Duration::from_secs(4), async {
            let mut ev = vec![];
            loop {
                let _ = driver.poll_client(
                    Timestamp::ZERO,
                    &mut ev,
                    PollBudget {
                        max_events: 1,
                        max_bytes: usize::MAX,
                    },
                );
                if let Some(event) = ev.pop()
                    && !matches!(event, ClientTransportEvent::PayloadLimitsChanged { .. })
                {
                    return event;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    }
    let ClientTransportEvent::Connected { .. } = next_client_non_limit(&mut client).await else {
        panic!("client handshake")
    };
    let TransportEvent::Connected { session: sid, .. } = next_non_limit(&mut server).await else {
        panic!("server handshake")
    };
    for msg in [
        OutboundMessage::fast_input(vec![], Some(Timestamp::ZERO)),
        OutboundMessage::reliable_bulk(vec![]),
        OutboundMessage::reliable_ordered(vec![]),
    ] {
        let lane = msg.lane;
        client.try_send(msg, Timestamp::ZERO).unwrap();
        let ev = next_non_limit(&mut server).await;
        assert!(
            matches!(&ev, TransportEvent::Message(m) if m.session==sid && m.lane==lane && m.payload.is_empty()),
            "expected empty message on {lane:?} for {sid:?}, got {ev:?}"
        );
    }
    client
        .try_send(
            OutboundMessage::reliable_ordered(vec![42; 8192]),
            Timestamp::ZERO,
        )
        .unwrap();
    client.disconnect(DisconnectReason::LocalClose(42));
    assert!(client.capabilities().is_none() && client.payload_limits().is_none());
    drop(client);
    let mut terminal = next_non_limit(&mut server).await;
    if let TransportEvent::Message(m) = &terminal {
        assert_eq!(m.payload, vec![42; 8192]);
        terminal = next_non_limit(&mut server).await;
    }
    assert_eq!(
        terminal,
        TransportEvent::Disconnected {
            session: sid,
            reason: DisconnectReason::RemoteClose(42)
        }
    );
}

#[tokio::test]
async fn deferred_auth_and_sessionless_client_report_bidirectional_goodput() {
    use reelback_core::{ClientTransport, ClientTransportEvent, ServerTransport};
    let rt = tokio::runtime::Handle::current();
    let cfg = WebTransportConfig {
        keepalive_interval_ms: 50,
        max_sessions: 1,
        ..Default::default()
    };
    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let mut server = WebTransportServerDriver::bind_deferred_auth(
        (Ipv4Addr::LOCALHOST, 0).into(),
        &identity,
        cfg,
        &rt,
    )
    .unwrap();
    let url = format!("https://{}", server.local_addr());
    let tls = ClientTlsConfig::ServerCertificateHashes(vec![server.cert_sha256()]);
    let connect = |payload| {
        WebTransportClientDriver::connect(url.clone(), tls.clone(), payload, cfg, &rt).unwrap()
    };
    let exercise = async {
        let mut rejected = connect(vec![1]);
        let mut client = connect(vec![2]);
        let mut requests = Vec::new();
        while requests.len() < 2 {
            server.poll_auth_requests(&mut requests);
            tokio::task::yield_now().await;
        }
        assert_eq!(server.active_session_count(), 0);
        let accept = requests
            .iter()
            .find(|r| r.payload.as_ref() == [2])
            .unwrap()
            .id;
        let reject = requests
            .iter()
            .find(|r| r.payload.as_ref() == [1])
            .unwrap()
            .id;
        server.complete_auth(accept, Ok(PeerId(77)));
        let now = Timestamp::ZERO;
        let mut remote = Vec::new();
        while remote.is_empty() {
            let _ = client.poll_client(now, &mut remote, PollBudget::default());
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            remote.first(),
            Some(ClientTransportEvent::Connected { .. })
        ));
        assert!(ClientTransport::capabilities(&client).is_some());
        assert!(ClientTransport::payload_limits(&client).is_some());
        let mut local = Vec::new();
        while local.is_empty() {
            let _ = server.poll(now, &mut local, PollBudget::default());
            tokio::task::yield_now().await;
        }
        let id = local.first().unwrap().session_id();
        assert_eq!(ServerTransport::peer_id(&server, id), Some(PeerId(77)));
        assert_eq!(server.active_session_count(), 1);
        server.complete_auth(reject, Err(503));
        server.complete_auth(reject, Ok(PeerId(78)));
        let mut denied = Vec::new();
        while denied.is_empty() {
            let _ = rejected.poll_client(now, &mut denied, PollBudget::default());
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            denied.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(
                    503
                ))
            }]
        ));
        let mut overflow = connect(vec![3]);
        requests.clear();
        while requests.is_empty() {
            server.poll_auth_requests(&mut requests);
            tokio::task::yield_now().await;
        }
        server.complete_auth(requests.pop().unwrap().id, Ok(PeerId(79)));
        denied.clear();
        while denied.is_empty() {
            let _ = overflow.poll_client(now, &mut denied, PollBudget::default());
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            denied.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::ServerFull
            }]
        ));
        assert_eq!(server.active_session_count(), 1);
        ClientTransport::try_send(
            &mut client,
            OutboundMessage::reliable_gameplay(vec![3; 128]),
            now,
        )
        .unwrap();
        ClientTransport::flush(&mut client, now);
        server
            .try_send(id, OutboundMessage::reliable_ordered(vec![4; 128]), now)
            .unwrap();
        let measured = |sample: reelback_core::TransportTelemetry| {
            assert!(sample.lanes.iter().all(|l| l.software_retransmits == 0));
            sample.smoothed_rtt_us.is_some()
                && sample.jitter_us.is_some()
                && sample.queue_delay_us.is_some()
                && sample.packet_loss_ppm.is_some()
                && sample.estimated_bandwidth_bps.is_some_and(|v| v > 0)
                && sample.acked_bandwidth_bps.is_some_and(|v| v > 0)
                && sample.rx_bytes == 128
        };
        loop {
            let _ = server.poll(now, &mut local, PollBudget::default());
            let _ = client.poll_client(now, &mut remote, PollBudget::default());
            if measured(server.telemetry(id, now).unwrap())
                && measured(ClientTransport::telemetry(&client, now).unwrap())
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(local.iter().any(|event| {
            matches!(event, TransportEvent::Message(m) if m.lane == Lane::ReliableOrderedGameplay)
        }));
        assert!(remote.iter().any(|event| matches!(
            event,
            ClientTransportEvent::Message {
                lane: Lane::ReliableOrdered,
                ..
            }
        )));
        server.disconnect(id, DisconnectReason::LocalClose(1));
        assert_eq!(server.active_session_count(), 0);
        ClientTransport::disconnect(&mut client, DisconnectReason::LocalClose(1));
    };
    tokio::time::timeout(Duration::from_secs(6), exercise)
        .await
        .unwrap();
}

#[tokio::test]
async fn incomplete_ordered_frame_does_not_delay_gameplay_on_separate_quic_stream() {
    use reelback_webtransport_native::protocol::*;
    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let mut server = WebTransportServerDriver::bind_concurrent(
        (Ipv4Addr::LOCALHOST, 0).into(),
        &identity,
        WebTransportConfig::default(),
        |_| Ok(PeerId(1)),
        &tokio::runtime::Handle::current(),
    )
    .unwrap();
    let cfg = wtransport::ClientConfig::builder()
        .with_bind_default()
        .with_server_certificate_hashes([wtransport::tls::Sha256Digest::new(server.cert_sha256())])
        .build();
    let endpoint = wtransport::Endpoint::client(cfg).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let conn = endpoint
            .connect(format!("https://{}", server.local_addr()))
            .await
            .unwrap();
        let (mut ordered, mut ordered_rx) = conn.open_bi().await.unwrap().await.unwrap();
        ordered.write_all(&[STREAM_ROLE_ORDERED]).await.unwrap();
        ordered
            .write_all(&encode_handshake_request(2, 1024, b"").unwrap())
            .await
            .unwrap();
        let (tag, body) = read_stream_frame(&mut ordered_rx, 1024).await.unwrap();
        assert!(matches!(
            decode_handshake_response(tag, &body),
            Ok(WtHandshakeResponse::Accepted { version: 1, .. })
        ));
        let (mut gameplay, _rx) = conn.open_bi().await.unwrap().await.unwrap();
        gameplay.write_all(&[STREAM_ROLE_GAMEPLAY]).await.unwrap();
        let mut pool = Vec::new();
        for slot in 0..2 {
            let (mut stream, recv) = conn.open_bi().await.unwrap().await.unwrap();
            stream.write_all(&[bulk_role_for_slot(slot)]).await.unwrap();
            pool.push((stream, recv));
        }
        let control = encode_stream_frame(FRAME_TAG_DATA, b"control", 1024).unwrap();
        let (prefix, rest) = control.split_at(6);
        ordered.write_all(prefix).await.unwrap();
        gameplay
            .write_all(&encode_stream_frame(FRAME_TAG_DATA, b"gameplay", 1024).unwrap())
            .await
            .unwrap();
        for expected in [Lane::ReliableOrderedGameplay, Lane::ReliableOrdered] {
            let mut events = vec![];
            loop {
                let _ = server.poll(Timestamp::ZERO, &mut events, PollBudget::default());
                if let Some(msg) = events.iter().find_map(|e| {
                    if let TransportEvent::Message(m) = e {
                        Some(m)
                    } else {
                        None
                    }
                }) {
                    assert_eq!(msg.lane, expected);
                    break;
                }
                tokio::task::yield_now().await;
            }
            if expected == Lane::ReliableOrderedGameplay {
                ordered.write_all(rest).await.unwrap();
            }
        }
    })
    .await
    .unwrap();
}
