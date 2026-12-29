//! Oracle tests for `reelback-steam` Valve GameNetworkingSockets adapter (ADR-0003).

use reelback_core::{
    AuthHook, BeforeFrame, BulkCapability, DisconnectReason, FastAckMessage, Lane, OutboundMessage,
    PeerId, PollBudget, SendError, Timestamp, TransportDriver, TransportEvent, TransportMux,
    UnreliableCapability,
};
use reelback_steam::{
    GnsClientDriver, GnsConfig, GnsQuickStatus, GnsTransportDriver, MockGnsNetwork,
};

// Existing multi-session oracles exercise the public client through the core adapter.
fn client_driver<B: reelback_steam::GnsSocketBackend>(
    backend: B,
    config: GnsConfig,
    ticket: Vec<u8>,
) -> Result<reelback_core::ClientAsDriver<GnsClientDriver<B>>, reelback_steam::GnsError> {
    GnsClientDriver::new(backend, config, ticket).map(reelback_core::ClientAsDriver::new)
}

struct SteamTicketAuth {
    expected: Vec<u8>,
    next_peer: u32,
}

impl AuthHook for SteamTicketAuth {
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

#[test]
fn gns_steam_ticket_auth_three_lane_isolation_telemetry_and_mux_interop() {
    let net = MockGnsNetwork::new();
    let srv_backend = net.create_backend();
    let bad_cli_backend = net.create_backend();
    let good_cli_backend = net.create_backend();

    let srv_cfg = GnsConfig {
        max_reliable_message: 128 * 1024,
        max_unreliable_payload: 1200,
        ..GnsConfig::default()
    };
    let cli_cfg = GnsConfig {
        max_reliable_message: 64 * 1024,
        max_unreliable_payload: 1000,
        ..GnsConfig::default()
    };

    let srv = GnsTransportDriver::new_server(
        srv_backend.clone(),
        srv_cfg,
        SteamTicketAuth {
            expected: b"steam-auth-ticket-v1".to_vec(),
            next_peer: 7,
        },
    )
    .unwrap();
    let mut bad_cli = client_driver(bad_cli_backend.clone(), cli_cfg, b"forged".to_vec()).unwrap();
    let mut good_cli = client_driver(
        good_cli_backend.clone(),
        cli_cfg,
        b"steam-auth-ticket-v1".to_vec(),
    )
    .unwrap();

    // Mount server inside `TransportMux` to verify seamless mux compatibility!
    let mut mux = TransportMux::new();
    mux.mount(srv);

    let status = GnsQuickStatus {
        ping_ms: Some(32),
        jitter_us: Some(350),
        send_rate_bytes_per_sec: Some(42_000),
        queue_time_us: Some(725),
        packet_loss_ppm: Some(500),
        pending_reliable_bytes: 128,
        pending_unreliable_bytes: 0,
        max_unreliable_payload: Some(1200),
    };
    let _ = net.connect(&srv_backend, &bad_cli_backend, status);
    let (srv_handle, _cli_handle) = net.connect(&srv_backend, &good_cli_backend, status);

    let mut srv_evs = Vec::new();
    let mut cli_evs = Vec::new();
    let mut bad_evs = Vec::new();
    let now = Timestamp::from_micros(1_000_000);
    for _ in 0..4 {
        let _ = bad_cli.poll(now, &mut bad_evs, PollBudget::default());
        let _ = good_cli.poll(now, &mut cli_evs, PollBudget::default());
        let _ = mux.poll(now, &mut srv_evs, PollBudget::default());
    }

    // 1. Bad Steam ticket MUST be rejected with AuthRejected(403).
    assert!(bad_evs.iter().any(|ev| matches!(
        ev,
        TransportEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
            ..
        }
    )));

    // 2. Good Steam ticket connects with symmetrically negotiated limits (64 KiB rel, 1000 B fast)
    // and native GNS ConfigureConnectionLanes (4 native GNS lanes).
    assert_eq!(srv_backend.configured_lanes(srv_handle).len(), 4);
    let (cli_sid, cli_caps, cli_limits) = cli_evs
        .iter()
        .find_map(|ev| match ev {
            TransportEvent::Connected {
                session,
                capabilities,
                limits,
                ..
            } => Some((*session, *capabilities, *limits)),
            _ => None,
        })
        .expect("good GNS client must connect");
    assert_eq!(cli_caps.unreliable, UnreliableCapability::Datagram);
    assert_eq!(cli_caps.bulk, BulkCapability::ReliableOrdered);
    assert!(cli_caps.obeys_zero_double_arq());
    assert_eq!(cli_limits.max_reliable_message, 64 * 1024);
    assert_eq!(cli_limits.max_unreliable_payload, 1000);

    let mux_sid = srv_evs
        .iter()
        .find_map(|ev| match ev {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .expect("server mux must emit Connected");

    // 3. Ownership-preserving TooLarge rejection on Lane 0.
    let big = vec![0xAA; 1024];
    let rej = good_cli
        .try_send(cli_sid, OutboundMessage::fast_input(big.clone(), None), now)
        .unwrap_err();
    assert_eq!(
        rej.error,
        SendError::TooLarge {
            actual: 1024,
            maximum: 1000,
        }
    );
    assert_eq!(rej.message.payload, big);

    // 4. All 3 semantic lanes deliver cleanly through `TransportMux` with native GNS telemetry!
    let ack = FastAckMessage::InputAck {
        membership_epoch: 1,
        contiguous_through: Some(BeforeFrame(11)),
        selective_bitmap: 0b101,
    };
    good_cli
        .try_send(cli_sid, ack.into_fast_message().unwrap(), now)
        .unwrap();
    good_cli
        .try_send(
            cli_sid,
            OutboundMessage::reliable_bulk(vec![0x5B; 12_000]),
            now,
        )
        .unwrap();
    good_cli
        .try_send(
            cli_sid,
            OutboundMessage::reliable_ordered(b"SPAWN:1".to_vec()),
            now,
        )
        .unwrap();

    srv_evs.clear();
    let _ = mux.poll(now, &mut srv_evs, PollBudget::default());
    let mut got_fast = false;
    let mut got_bulk = false;
    let mut got_ord = false;
    for ev in &srv_evs {
        if let TransportEvent::Message(m) = ev {
            assert_eq!(m.session, mux_sid);
            match m.lane {
                Lane::UnreliableFast => {
                    assert_eq!(FastAckMessage::decode(&m.payload).unwrap(), ack);
                    got_fast = true;
                }
                Lane::ReliableBulk => {
                    assert_eq!(m.payload.len(), 12_000);
                    got_bulk = true;
                }
                Lane::ReliableOrdered => {
                    assert_eq!(m.payload, b"SPAWN:1");
                    got_ord = true;
                }
                lane => panic!("unexpected lane {lane:?}"),
            }
        }
    }
    assert!(got_fast && got_bulk && got_ord);

    let tel = good_cli.telemetry(cli_sid, now).unwrap();
    assert_eq!(tel.smoothed_rtt_us, Some(32_000));
    assert_eq!(tel.packet_loss_ppm, Some(500));
    // Native pending totals count unsent bytes once, across the whole connection.
    assert_eq!(tel.lanes[Lane::ReliableOrdered.index()].queued_bytes, 128);
    assert_eq!(
        tel.lanes
            .iter()
            .map(|lane| lane.queued_bytes)
            .sum::<usize>(),
        128
    );
    assert!(tel.lanes.iter().all(|lane| lane.unacked_bytes.is_none()));
    for lane in &tel.lanes {
        assert_eq!(lane.software_retransmits, 0);
    }

    // 5. Dynamic MTU shrink emits `PayloadLimitsChanged` subtracting 2-byte framing overhead!
    let mut shrunk_status = status;
    shrunk_status.max_unreliable_payload = Some(900);
    good_cli_backend.set_status(_cli_handle, shrunk_status);
    cli_evs.clear();
    let _ = good_cli.poll(now, &mut cli_evs, PollBudget::default());
    assert!(cli_evs.iter().any(|ev| matches!(
        ev,
        TransportEvent::PayloadLimitsChanged { session, limits }
            if *session == cli_sid
                && limits.max_unreliable_payload == 898
                && limits.revision == 2
    )));

    // 6. PollBudget::max_bytes smaller than a single large ReliableBulk message MUST NOT livelock!
    good_cli
        .try_send(
            cli_sid,
            OutboundMessage::reliable_bulk(vec![0x7C; 16_384]),
            now,
        )
        .unwrap();
    srv_evs.clear();
    let blocked = mux.poll(
        now,
        &mut srv_evs,
        PollBudget {
            max_events: 8,
            max_bytes: 1024,
        },
    );
    assert!(blocked.has_pending_work);
    assert_eq!(blocked.blocked_event_min_bytes, Some(16_384));
    assert!(srv_evs.is_empty());
    let _ = mux.poll(
        now,
        &mut srv_evs,
        PollBudget {
            max_events: 8,
            max_bytes: 16_384,
        },
    );
    assert!(
        srv_evs.iter().any(|ev| matches!(
            ev,
            TransportEvent::Message(m)
                if m.lane == Lane::ReliableBulk && m.payload.len() == 16_384
        )),
        "the deferred message must drain once the advertised budget is available"
    );
}

#[test]
fn gns_rejected_auth_and_timeout_leave_zero_leaked_sessions() {
    let net = MockGnsNetwork::new();
    let srv_backend = net.create_backend();
    let bad_cli_backend = net.create_backend();
    let silent_cli_backend = net.create_backend();

    let cfg = GnsConfig {
        handshake_timeout_us: 200_000,
        ..GnsConfig::default()
    };
    let mut srv = GnsTransportDriver::new_server(
        srv_backend.clone(),
        cfg,
        SteamTicketAuth {
            expected: b"valid".to_vec(),
            next_peer: 1,
        },
    )
    .unwrap();
    let mut bad_cli = client_driver(bad_cli_backend.clone(), cfg, b"wrong".to_vec()).unwrap();

    let status = GnsQuickStatus::default();
    let _ = net.connect(&srv_backend, &bad_cli_backend, status);
    let _ = net.connect(&srv_backend, &silent_cli_backend, status);

    let mut evs = Vec::new();
    let t0 = Timestamp::from_micros(10_000);
    let _ = bad_cli.poll(t0, &mut evs, PollBudget::default());
    let _ = srv.poll(t0, &mut evs, PollBudget::default());
    // Bad client was rejected and evicted immediately; only silent client remains handshaking.
    assert_eq!(srv.session_count(), 1);

    // Advance past handshake_timeout_us -> silent peer timed out and removed cleanly!
    let _ = srv.poll(
        Timestamp::from_micros(10_000 + 250_000),
        &mut evs,
        PollBudget::default(),
    );
    assert_eq!(srv.session_count(), 0);
    assert_eq!(srv_backend.active_link_count(), 0);
}

#[test]
fn gns_cross_lane_early_bulk_before_handshake_ok_and_asymmetric_mtu_inbound_ok() {
    let net = MockGnsNetwork::new();
    let srv_backend = net.create_backend();
    let cli_backend = net.create_backend();

    let cfg = GnsConfig {
        max_reliable_message: 64 * 1024,
        max_unreliable_payload: 1000,
        ..GnsConfig::default()
    };
    let mut srv = GnsTransportDriver::new_server(
        srv_backend.clone(),
        cfg,
        SteamTicketAuth {
            expected: b"ticket".to_vec(),
            next_peer: 1,
        },
    )
    .unwrap();
    let mut cli = client_driver(cli_backend.clone(), cfg, b"ticket".to_vec()).unwrap();

    let status = GnsQuickStatus {
        max_unreliable_payload: Some(1200),
        ..GnsQuickStatus::default()
    };
    let (_srv_h, cli_h) = net.connect(&srv_backend, &cli_backend, status);

    let now = Timestamp::from_micros(5_000);
    let mut cli_evs = Vec::new();
    let mut srv_evs = Vec::new();

    // Client connects and sends HandshakeReq; server validates, enqueues HandshakeOk AND
    // immediately sends a ReliableBulk message on GNS Lane 3!
    let _ = cli.poll(now, &mut cli_evs, PollBudget::default());
    let _ = srv.poll(now, &mut srv_evs, PollBudget::default());
    let srv_sid = srv_evs
        .iter()
        .find_map(|ev| match ev {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .expect("server must connect");
    srv.try_send(
        srv_sid,
        OutboundMessage::reliable_bulk(b"FIRST-BULK".to_vec()),
        now,
    )
    .unwrap();

    // Deliberately reorder client's inbox so Lane 3 Bulk arrives BEFORE Lane 0 HandshakeOk (P1-10)!
    cli_backend.swap_first_two_inbox_frames();
    cli_evs.clear();
    let _ = cli.poll(now, &mut cli_evs, PollBudget::default());

    let cli_sid = cli_evs
        .iter()
        .find_map(|ev| match ev {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .expect("client must still connect when bulk races ahead of HandshakeOk");
    assert!(
        cli_evs.iter().any(|ev| matches!(
            ev,
            TransportEvent::Message(m)
                if m.session == cli_sid
                    && m.lane == Lane::ReliableBulk
                    && m.payload == b"FIRST-BULK"
        )),
        "early ReliableBulk must be replayed immediately after Connected, got: {cli_evs:?}"
    );

    // P1-11: Shrink client's local outbound MTU to 802 (-> 800 usable); server still sends 900B
    // within negotiated 1000B ceiling -> client MUST accept it instead of faulting!
    cli_backend.set_status(
        cli_h,
        GnsQuickStatus {
            max_unreliable_payload: Some(802),
            ..status
        },
    );
    cli_evs.clear();
    let _ = cli.poll(now, &mut cli_evs, PollBudget::default());
    srv.try_send(
        srv_sid,
        OutboundMessage::fast_input(vec![0x33; 900], None),
        now,
    )
    .unwrap();
    cli_evs.clear();
    let _ = cli.poll(now, &mut cli_evs, PollBudget::default());
    assert!(
        cli_evs.iter().any(|ev| matches!(
            ev,
            TransportEvent::Message(m)
                if m.lane == Lane::UnreliableFast && m.payload.len() == 900
        )),
        "asymmetric local outbound MTU shrink must not reject valid 900B inbound datagram"
    );
}

#[test]
fn reject_reason_limits_are_symmetric_and_utf8_safe() {
    for input in [
        String::new(),
        "a".into(),
        "x".repeat(256),
        "x".repeat(257),
        "x".repeat(255) + "é",
        "x".repeat(254) + "é",
    ] {
        use reelback_steam::protocol::*;
        let frame = encode_handshake_reject(403, &input);
        let decoded = decode_handshake_response(&frame).unwrap();
        let expected = &input[..input.floor_char_boundary(256)];
        assert!(
            matches!(decoded,HandshakeResponse::Rejected{reason,reason_code:403} if reason==expected)
        );
    }
    use reelback_steam::protocol::*;
    let mut oversized = encode_handshake_reject(403, &"x".repeat(256));
    oversized.push(1);
    assert!(decode_handshake_response(&oversized).is_err());
}

#[test]
fn bounded_handshake_budget_siblings_mtu_deadlines_and_drop() {
    let net = MockGnsNetwork::new();
    let backend = net.create_backend();
    let cfg = GnsConfig {
        max_pending_events: 4,
        ..Default::default()
    };
    let mut srv = GnsTransportDriver::new_server(
        backend.clone(),
        cfg,
        SteamTicketAuth {
            expected: vec![7],
            next_peer: 42,
        },
    )
    .unwrap();
    let zero = PollBudget {
        max_bytes: 0,
        max_events: 8,
    };
    let now = Timestamp::from_millis(5);
    let mut clients = Vec::new();
    let mut events = Vec::new();
    for id in [42, 43] {
        let cb = net.create_backend();
        let mut cli = client_driver(cb.clone(), cfg, vec![7]).unwrap();
        let (handle, _) = net.connect(&backend, &cb, GnsQuickStatus::default());
        let _ = cli.poll(now, &mut events, zero);
        let admitted = srv.poll(now, &mut events, zero);
        assert_eq!(admitted.blocked_event_min_bytes, None);
        assert!(
            matches!(events.as_slice(),[TransportEvent::Connected{peer_id:Some(PeerId(n)),..}] if *n==id)
        );
        let TransportEvent::Connected {
            session: server, ..
        } = events[0]
        else {
            panic!()
        };
        events.clear();
        let _ = cli.poll(now, &mut events, zero);
        let [
            TransportEvent::Connected {
                session,
                peer_id: None,
                ..
            },
        ] = events.as_slice()
        else {
            panic!()
        };
        clients.push((cli, *session, server, handle));
        events.clear();
    }
    for ((cli, sid, _, _), len) in clients.iter_mut().zip([9, 2]) {
        cli.try_send(
            *sid,
            OutboundMessage::fast_input(vec![0], Some(Timestamp::ZERO)),
            now,
        )
        .unwrap();
        assert_eq!(cli.telemetry(*sid, now).unwrap().application_drops, 1);
        cli.try_send(*sid, OutboundMessage::reliable_ordered(vec![1; len]), now)
            .unwrap();
    }
    let out = srv.poll(
        now,
        &mut events,
        PollBudget {
            max_bytes: 2,
            ..zero
        },
    );
    assert_eq!(out.blocked_event_min_bytes, Some(9));
    assert!(out.has_pending_work);
    assert!(matches!(events.as_slice(),[TransportEvent::Message(m)] if m.session==clients[1].2));
    events.clear();
    let _ = srv.poll(now, &mut events, PollBudget::default());
    assert!(matches!(events.as_slice(),[TransportEvent::Message(m)] if m.payload.len()==9));
    events.clear();
    let (_, _, sid, handle) = &clients[0];
    for size in [700, 1, 500, 2] {
        backend.set_status(
            *handle,
            GnsQuickStatus {
                max_unreliable_payload: Some(size),
                ..Default::default()
            },
        );
        let _ = srv.poll(
            now,
            &mut events,
            PollBudget {
                max_events: 0,
                ..zero
            },
        );
    }
    let _ = srv.poll(now, &mut events, zero);
    assert!(
        matches!(events.as_slice(),[TransportEvent::PayloadLimitsChanged{limits,..}] if limits.max_unreliable_payload==0)
    );
    assert_eq!(
        srv.capabilities(*sid).unwrap().unreliable,
        UnreliableCapability::Unsupported
    );
    assert_eq!(
        srv.try_send(*sid, OutboundMessage::fast_input(vec![], None), now)
            .unwrap_err()
            .error,
        SendError::UnsupportedLane
    );
    events.clear();
    backend.set_status(
        *handle,
        GnsQuickStatus {
            max_unreliable_payload: Some(502),
            ..Default::default()
        },
    );
    let _ = srv.poll(now, &mut events, zero);
    assert!(
        matches!(events.as_slice(), [TransportEvent::PayloadLimitsChanged { limits, .. }] if limits.max_unreliable_payload == 500)
    );
    assert_eq!(
        srv.capabilities(*sid).unwrap().unreliable,
        UnreliableCapability::Datagram
    );
    events.clear();
    srv.disconnect(*sid, DisconnectReason::LocalClose(7));
    let _ = srv.poll(now, &mut events, zero);
    assert!(matches!(
        events.as_slice(),
        [TransportEvent::Disconnected { .. }]
    ));
    assert_eq!(backend.active_link_count(), 1);
    drop(srv);
    assert_eq!(backend.active_link_count(), 0);
}

#[test]
fn byte_fenced_peer_cannot_block_later_backend_reads() {
    let net = MockGnsNetwork::new();
    let backend = net.create_backend();
    let cfg = GnsConfig {
        max_pending_events: 4,
        ..Default::default()
    };
    let mut server = GnsTransportDriver::new_server(
        backend.clone(),
        cfg,
        SteamTicketAuth {
            expected: vec![],
            next_peer: 1,
        },
    )
    .unwrap();
    let now = Timestamp::ZERO;
    let mut events = Vec::new();
    let mut connect = || {
        let socket = net.create_backend();
        net.connect(&backend, &socket, GnsQuickStatus::default());
        let mut client = client_driver(socket, cfg, vec![]).unwrap();
        let _ = client.poll(now, &mut events, PollBudget::default());
        let _ = server.poll(now, &mut events, PollBudget::default());
        let _ = client.poll(now, &mut events, PollBudget::default());
        let [
            TransportEvent::Connected {
                session: server_id, ..
            },
            TransportEvent::Connected {
                session: client_id, ..
            },
        ] = events.as_slice()
        else {
            panic!("{events:?}")
        };
        let pair = (client, *client_id, *server_id);
        events.clear();
        pair
    };
    let (mut a, a_id, a_server) = connect();
    let (mut b, b_id, b_server) = connect();
    for n in 1..=2 {
        a.try_send(a_id, OutboundMessage::reliable_ordered(vec![n; 9]), now)
            .unwrap();
    }
    let small = PollBudget {
        max_events: 4,
        max_bytes: 1,
    };
    let _ = server.poll(now, &mut events, small);
    assert!(events.is_empty());
    // The old global credit check stopped here before even reading B.
    for n in 3..=5 {
        b.try_send(b_id, OutboundMessage::reliable_ordered(vec![n]), now)
            .unwrap();
        let out = server.poll(now, &mut events, small);
        assert_eq!(out.blocked_event_min_bytes, Some(9));
        assert!(
            matches!(events.as_slice(), [TransportEvent::Message(m)] if m.session == b_server && m.payload == [n])
        );
        events.clear();
    }
    let _ = server.poll(now, &mut events, PollBudget::default());
    assert!(
        matches!(events.as_slice(), [TransportEvent::Message(x), TransportEvent::Message(y)] if x.session == a_server && y.session == a_server && x.payload == [1;9] && y.payload == [2;9])
    );
}

#[test]
fn fast_eviction_and_reliable_overflow_are_observable() {
    let net = MockGnsNetwork::new();
    let backend = net.create_backend();
    let socket = net.create_backend();
    net.connect(&backend, &socket, GnsQuickStatus::default());
    let cfg = GnsConfig {
        max_pending_events: 4,
        ..Default::default()
    };
    let mut server = GnsTransportDriver::new_server(
        backend,
        cfg,
        SteamTicketAuth {
            expected: vec![],
            next_peer: 1,
        },
    )
    .unwrap();
    let mut client = client_driver(socket, cfg, vec![]).unwrap();
    let now = Timestamp::ZERO;
    let mut events = Vec::new();
    let _ = client.poll(now, &mut events, PollBudget::default());
    let _ = server.poll(now, &mut events, PollBudget::default());
    let _ = client.poll(now, &mut events, PollBudget::default());
    let [
        TransportEvent::Connected { session: sid, .. },
        TransportEvent::Connected {
            session: remote, ..
        },
    ] = events.as_slice()
    else {
        panic!("{events:?}")
    };
    let (sid, remote) = (*sid, *remote);
    events.clear();
    let blocked = PollBudget {
        max_events: 0,
        max_bytes: 0,
    };
    for n in 0..3 {
        client
            .try_send(remote, OutboundMessage::fast_input(vec![n], None), now)
            .unwrap();
    }
    client
        .try_send(remote, OutboundMessage::reliable_ordered(vec![3]), now)
        .unwrap();
    let _ = server.poll(now, &mut events, blocked);
    assert_eq!(server.telemetry(sid, now).unwrap().application_drops, 2);
    let _ = server.poll(now, &mut events, PollBudget::default());
    assert!(
        matches!(events.as_slice(), [TransportEvent::Message(x),TransportEvent::Message(y)] if x.payload == [2] && y.payload == [3])
    );
    events.clear();
    for n in 4..=5 {
        client
            .try_send(remote, OutboundMessage::reliable_bulk(vec![n]), now)
            .unwrap();
    }
    client
        .try_send(remote, OutboundMessage::fast_input(vec![6], None), now)
        .unwrap();
    let _ = server.poll(now, &mut events, blocked);
    assert_eq!(server.telemetry(sid, now).unwrap().application_drops, 3);
    client
        .try_send(remote, OutboundMessage::reliable_ordered(vec![7]), now)
        .unwrap();
    let _ = server.poll(now, &mut events, PollBudget::default());
    assert!(
        matches!(events.as_slice(), [TransportEvent::Message(x),TransportEvent::Message(y),TransportEvent::Disconnected {session, reason: DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IngressOverflow)}] if x.payload == [4] && y.payload == [5] && *session == sid)
    );
    assert_eq!(server.session_count(), 0);
}

#[test]
fn overflow_consumes_pending_remote_close_without_a_second_dial_failure() {
    let net = MockGnsNetwork::new();
    let server = net.create_backend();
    let client = net.create_backend();
    net.connect(&server, &client, GnsQuickStatus::default());
    let cfg = GnsConfig {
        max_pending_events: 4,
        max_sessions: 2,
        ..Default::default()
    };
    let mut srv = GnsTransportDriver::new_server(
        server,
        cfg,
        SteamTicketAuth {
            expected: vec![],
            next_peer: 1,
        },
    )
    .unwrap();
    let mut cli = client_driver(client, cfg, vec![]).unwrap();
    let now = Timestamp::ZERO;
    let mut events = vec![];
    let _ = cli.poll(now, &mut events, PollBudget::default());
    let _ = srv.poll(now, &mut events, PollBudget::default());
    let _ = cli.poll(now, &mut events, PollBudget::default());
    let [
        TransportEvent::Connected { session: local, .. },
        TransportEvent::Connected {
            session: remote, ..
        },
    ] = events.as_slice()
    else {
        panic!("{events:?}")
    };
    let (local, remote) = (*local, *remote);
    events.clear();
    // The single-session client owns the entire four-message window.
    for i in 0..5 {
        srv.try_send(local, OutboundMessage::reliable_ordered(vec![i]), now)
            .unwrap();
    }
    // Keep the first batch queued when the fifth message and close arrive.
    let _ = cli.poll(
        now,
        &mut events,
        PollBudget {
            max_events: 0,
            max_bytes: 0,
        },
    );
    srv.disconnect(local, DisconnectReason::LocalClose(42));
    for _ in 0..2 {
        let _ = cli.poll(now, &mut events, PollBudget::default());
    }
    assert!(matches!(events.as_slice(), [
            TransportEvent::Message(a),
            TransportEvent::Message(b),
            TransportEvent::Message(c),
            TransportEvent::Message(d),
            TransportEvent::Disconnected { session, reason: DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IngressOverflow) },
        ] if a.payload == [0] && b.payload == [1] && c.payload == [2] && d.payload == [3] && *session == remote));
    assert!(cli.capabilities(cli.session_id()).is_none());
}

#[test]
fn early_replay_is_batched_without_losing_frames() {
    check_early_replay(10, PollBudget::default());
}

#[test]
fn early_replay_waits_for_undelivered_frames_to_drain() {
    check_early_replay(
        4,
        PollBudget {
            max_events: 1,
            ..Default::default()
        },
    );
}

#[test]
fn reliable_burst_delivers_mtu_change_without_closing() {
    check_mtu_at_quota(false);
}

#[test]
fn early_replay_delivers_post_connect_mtu_change_without_closing() {
    check_mtu_at_quota(true);
}

fn check_mtu_at_quota(early: bool) {
    use reelback_steam::{GnsInboundFrame, GnsSendFlags, GnsSocketBackend};
    let net = MockGnsNetwork::new();
    let server = net.create_backend();
    let mut client = net.create_backend();
    let cfg = GnsConfig {
        max_pending_events: 4,
        max_sessions: 2,
        ..Default::default()
    };
    let mut srv =
        GnsTransportDriver::new_server(server.clone(), cfg, |_: &[u8]| Ok(PeerId(1))).unwrap();
    let mut cli = client_driver(client.clone(), cfg, vec![]).unwrap();
    let (handle, peer) = net.connect(&server, &client, GnsQuickStatus::default());
    let now = Timestamp::ZERO;
    let mut events = vec![];
    let _ = cli.poll(now, &mut events, PollBudget::default());
    let _ = srv.poll(now, &mut events, PollBudget::default());
    let sid = events.remove(0).session_id();
    let mut frames = vec![];
    if early {
        client.poll_events(&mut frames, 1);
    } else {
        let _ = cli.poll(now, &mut events, PollBudget::default());
    }
    for i in 0..4 {
        srv.try_send(sid, OutboundMessage::reliable_bulk(vec![i]), now)
            .unwrap();
    }
    // Fill the client window without publishing its contents. In the early path
    // this consumes the four frames racing ahead of the handshake response.
    let _ = cli.poll(
        now,
        &mut events,
        PollBudget {
            max_events: 0,
            max_bytes: 0,
        },
    );
    if early {
        let [GnsInboundFrame::Message { payload, .. }] = frames.as_slice() else {
            panic!()
        };
        srv.backend_mut()
            .send_message(handle, 0, GnsSendFlags::RELIABLE_NO_NAGLE, payload)
            .unwrap();
        let _ = cli.poll(
            now,
            &mut events,
            PollBudget {
                max_events: 1,
                ..Default::default()
            },
        );
    }
    assert!(matches!(
        events.as_slice(),
        [TransportEvent::Connected { .. }]
    ));
    let id = events.remove(0).session_id();
    client.set_status(
        peer,
        GnsQuickStatus {
            max_unreliable_payload: Some(502),
            ..Default::default()
        },
    );
    let result = cli.poll(now, &mut events, PollBudget::default());
    assert!(!result.has_pending_work);
    assert_eq!(cli.payload_limits(id).unwrap().max_unreliable_payload, 500);
    assert!(
        matches!(events.as_slice(), [TransportEvent::Message(a), TransportEvent::Message(b), TransportEvent::Message(c), TransportEvent::Message(d),
        TransportEvent::PayloadLimitsChanged { session, limits }]
        if a.payload == [0] && b.payload == [1] && c.payload == [2] && d.payload == [3] && *session == id && limits.max_unreliable_payload == 500)
    );
    assert!(cli.capabilities(cli.session_id()).is_some());
}

fn check_early_replay(count: u8, budget: PollBudget) {
    use reelback_steam::{GnsInboundFrame, GnsSendFlags, GnsSocketBackend};
    let net = MockGnsNetwork::new();
    let server = net.create_backend();
    let mut client = net.create_backend();
    let cfg = GnsConfig {
        max_pending_events: 4,
        max_sessions: 2,
        ..Default::default()
    };
    let mut srv = GnsTransportDriver::new_server(
        server.clone(),
        cfg,
        SteamTicketAuth {
            expected: vec![],
            next_peer: 1,
        },
    )
    .unwrap();
    let mut cli = client_driver(client.clone(), cfg, vec![]).unwrap();
    let (handle, _) = net.connect(&server, &client, GnsQuickStatus::default());
    let now = Timestamp::ZERO;
    let mut events = vec![];
    let _ = cli.poll(now, &mut events, PollBudget::default());
    let _ = srv.poll(now, &mut events, PollBudget::default());
    let TransportEvent::Connected { session, .. } = events[0] else {
        panic!()
    };
    events.clear();
    let mut frames = vec![];
    client.poll_events(&mut frames, 1);
    let GnsInboundFrame::Message { payload, .. } = &frames[0] else {
        panic!()
    };
    for i in 0..count {
        srv.try_send(session, OutboundMessage::reliable_bulk(vec![i]), now)
            .unwrap();
    }
    srv.backend_mut()
        .send_message(handle, 0, GnsSendFlags::RELIABLE_NO_NAGLE, payload)
        .unwrap();
    for _ in 0..12 {
        let before = events.len();
        let out = cli.poll(now, &mut events, budget);
        assert!(events.len() - before <= cfg.max_pending_events.min(budget.max_events));
        if !out.has_pending_work {
            break;
        }
    }
    assert!(matches!(
        events.first(),
        Some(TransportEvent::Connected { .. })
    ));
    assert_eq!(
        events
            .iter()
            .filter_map(|ev| match ev {
                TransportEvent::Message(m) => Some(m.payload[0]),
                _ => None,
            })
            .collect::<Vec<_>>(),
        (0..count).collect::<Vec<_>>()
    );
    assert_eq!(events.len(), usize::from(count) + 1);
    assert!(cli.capabilities(cli.session_id()).is_some());
    srv.close_all();
    assert_eq!(server.active_link_count(), 0);
}

#[test]
fn steamworks_bridge_preserves_callbacks_flags_status_and_linger() {
    use reelback_steam::{
        GnsConnHandle, GnsInboundFrame, GnsLaneSpec, GnsSendError, GnsSendFlags, GnsSocketBackend,
        SteamworksGnsBackend,
    };
    #[derive(Default)]
    struct Api {
        flushed: bool,
        closed: bool,
        configured: bool,
    }
    impl GnsSocketBackend for Api {
        fn send_message(
            &mut self,
            h: GnsConnHandle,
            lane: u16,
            flags: GnsSendFlags,
            payload: &[u8],
        ) -> Result<(), GnsSendError> {
            assert_eq!((h.0, flags.0, lane), (7, 8, 3));
            assert_eq!(payload, b"hello");
            Err(GnsSendError::BufferFull)
        }
        fn receive_message(&mut self, h: GnsConnHandle) -> Option<(u16, Vec<u8>)> {
            assert_eq!(h.0, 7);
            Some((3, b"reply".to_vec()))
        }
        fn configure_lanes(
            &mut self,
            h: GnsConnHandle,
            lanes: &[GnsLaneSpec],
        ) -> Result<(), GnsSendError> {
            assert_eq!(h.0, 7);
            assert_eq!(lanes.len(), 4);
            assert_eq!(lanes[0].weight, 10);
            self.configured = true;
            Ok(())
        }
        fn quick_status(&self, _: GnsConnHandle) -> Option<GnsQuickStatus> {
            Some(GnsQuickStatus {
                ping_ms: Some(25),
                jitter_us: Some(350),
                send_rate_bytes_per_sec: Some(42_000),
                queue_time_us: Some(725),
                packet_loss_ppm: Some(125000),
                pending_reliable_bytes: 12,
                pending_unreliable_bytes: 0,
                max_unreliable_payload: Some(1200),
            })
        }
        fn flush_connection(&mut self, h: GnsConnHandle) {
            assert_eq!(h.0, 7);
            self.flushed = true;
        }
        fn close_connection(&mut self, h: GnsConnHandle, code: u16, linger: bool) {
            assert_eq!((h.0, code, linger), (7, 495, true));
            assert!(!self.closed);
            self.closed = true;
        }
    }
    let mut backend = SteamworksGnsBackend::new(Api::default());
    let h = GnsConnHandle(7);
    backend.connected(h, false);
    let mut events = vec![];
    backend.poll_events(&mut events, 0);
    assert!(events.is_empty());
    backend.poll_events(&mut events, 1);
    assert!(matches!(
        events.as_slice(),
        [GnsInboundFrame::Connected { inbound: false, .. }]
    ));
    backend
        .configure_lanes(
            h,
            &[0, 1, 2, 3].map(|lane_idx| GnsLaneSpec {
                lane_idx,
                priority: i32::from(lane_idx),
                weight: 10,
            }),
        )
        .unwrap();
    assert!(backend.api_mut().configured);
    assert_eq!(
        backend.send_message(h, 3, GnsSendFlags::RELIABLE, b"hello"),
        Err(GnsSendError::BufferFull)
    );
    backend.poll_events(&mut events, 1);
    assert!(
        matches!(events.last(),Some(GnsInboundFrame::Message{gns_lane:3,payload,..}) if payload==b"reply")
    );
    assert_eq!(
        backend.quick_status(h),
        Some(GnsQuickStatus {
            ping_ms: Some(25),
            jitter_us: Some(350),
            send_rate_bytes_per_sec: Some(42_000),
            queue_time_us: Some(725),
            packet_loss_ppm: Some(125000),
            pending_reliable_bytes: 12,
            pending_unreliable_bytes: 0,
            max_unreliable_payload: Some(1200)
        })
    );
    backend.flush_connection(h);
    assert!(backend.api_mut().flushed);
    backend.close_connection(h, 495, true);
    assert!(backend.api_mut().closed);
}

#[test]
fn server_suppresses_teardown_when_both_lifecycle_events_are_still_queued() {
    let net = MockGnsNetwork::new();
    let server = net.create_backend();
    let client = net.create_backend();
    let mut driver = GnsTransportDriver::new_server(
        server.clone(),
        GnsConfig::default(),
        SteamTicketAuth {
            expected: vec![42],
            next_peer: 1,
        },
    )
    .unwrap();
    let mut remote = client_driver(client.clone(), GnsConfig::default(), vec![42]).unwrap();
    net.connect(&server, &client, GnsQuickStatus::default());
    let _ = remote.poll(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());
    let mut events = Vec::new();
    let budget = PollBudget {
        max_events: 0,
        ..Default::default()
    };
    assert!(
        driver
            .poll(Timestamp::ZERO, &mut events, budget)
            .has_pending_work
    );
    let session = reelback_core::SessionId::new(1, 1);
    assert!(driver.capabilities(session).is_some());
    driver.disconnect(session, DisconnectReason::LocalClose(2));
    let _ = driver.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    assert!(events.is_empty());
    assert_eq!(driver.session_count(), 0);
}

#[test]
fn mux_retires_route_after_connected_is_delivered() {
    let net = MockGnsNetwork::new();
    let server = net.create_backend();
    let client = net.create_backend();
    let driver = GnsTransportDriver::new_server(
        server.clone(),
        GnsConfig::default(),
        SteamTicketAuth {
            expected: vec![42],
            next_peer: 1,
        },
    )
    .unwrap();
    let mut remote = client_driver(client.clone(), GnsConfig::default(), vec![42]).unwrap();
    let mut mux = TransportMux::new();
    let index = mux.mount(driver);
    net.connect(&server, &client, GnsQuickStatus::default());
    let now = Timestamp::from_micros(1);
    let _ = remote.poll(now, &mut Vec::new(), PollBudget::default());
    let budget = PollBudget {
        max_events: 1,
        ..PollBudget::default()
    };
    let mut events = Vec::new();
    let _ = mux.poll(now, &mut events, budget);
    let [TransportEvent::Connected { session, .. }] = events.as_slice() else {
        panic!("expected Connected, got {events:?}")
    };
    let route = *session;
    assert!(mux.capabilities(route).is_some());
    mux.disconnect(route, DisconnectReason::LocalClose(17));
    events.clear();
    for _ in 0..3 {
        let _ = mux.poll(now, &mut events, budget);
    }
    assert!(
        matches!(events.as_slice(), [TransportEvent::Disconnected {session, reason: DisconnectReason::LocalClose(17)}] if *session == route)
    );
    assert!(mux.capabilities(route).is_none());
    assert_eq!(
        mux.try_send(route, OutboundMessage::reliable_ordered(vec![1]), now)
            .unwrap_err()
            .error,
        SendError::NotConnected
    );
    // A leaked reverse mapping would return the original route for the first GNS handle.
    assert_ne!(
        mux.register_outbound_session_for(index, reelback_core::SessionId::new(1, 1))
            .unwrap(),
        route
    );
}

mod callbacks {
    use super::*;
    use reelback_steam::protocol::{
        decode_data_frame, encode_handshake_ok, encode_handshake_reject,
    };
    use reelback_steam::{
        GnsConnHandle, GnsLaneSpec, GnsSendError, GnsSendFlags, GnsSocketBackend,
        SteamworksGnsBackend,
    };
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Api {
        pending: VecDeque<(u16, Vec<u8>)>,
        blocked: bool,
        attempts: usize,
        sent: Vec<Vec<u8>>,
        flushed: usize,
        close: Option<(u16, bool, usize)>,
    }
    impl GnsSocketBackend for Api {
        fn send_message(
            &mut self,
            _: GnsConnHandle,
            _: u16,
            _: GnsSendFlags,
            data: &[u8],
        ) -> Result<(), GnsSendError> {
            self.attempts += 1;
            if self.blocked {
                return Err(GnsSendError::BufferFull);
            }
            self.sent.push(data.to_vec());
            Ok(())
        }
        fn receive_message(&mut self, _: GnsConnHandle) -> Option<(u16, Vec<u8>)> {
            self.pending.pop_front()
        }
        fn configure_lanes(
            &mut self,
            _: GnsConnHandle,
            _: &[GnsLaneSpec],
        ) -> Result<(), GnsSendError> {
            Ok(())
        }
        fn quick_status(&self, _: GnsConnHandle) -> Option<GnsQuickStatus> {
            None
        }
        fn flush_connection(&mut self, _: GnsConnHandle) {
            self.flushed = self.sent.len();
        }
        fn close_connection(&mut self, _: GnsConnHandle, code: u16, linger: bool) {
            self.close = Some((code, linger, self.flushed));
        }
    }
    type Client = reelback_core::ClientAsDriver<GnsClientDriver<SteamworksGnsBackend<Api>>>;
    fn dial() -> Client {
        client_driver(
            SteamworksGnsBackend::new(Api::default()),
            GnsConfig::default(),
            vec![],
        )
        .unwrap()
    }
    fn poll(driver: &mut impl TransportDriver) -> Vec<TransportEvent> {
        let mut events = vec![];
        let _ = driver.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        events
    }

    #[test]
    fn reused_dial_failure_survives_an_unpolled_close_exactly_once() {
        use reelback_steam::GnsInboundFrame;
        let mut backend = SteamworksGnsBackend::new(Api::default());
        let h = GnsConnHandle(3);
        backend.dialing(h);
        backend.connected(h, false);
        backend.poll_events(&mut vec![], 1);
        let old = DisconnectReason::RemoteClose(7);
        let failed = DisconnectReason::TimedOut;
        backend.closed(h, old);
        backend.closed(h, old);
        backend.dialing(h);
        backend.closed(h, failed);
        backend.closed(h, failed);
        let mut events = vec![];
        backend.poll_events(&mut events, 1);
        assert!(backend.close_pending(h));
        backend.poll_events(&mut events, 8);
        assert!(!backend.close_pending(h));
        assert!(matches!(events.as_slice(), [
            GnsInboundFrame::Closed { handle: a, reason: first },
            GnsInboundFrame::Closed { handle: b, reason: second },
        ] if *a == h && *b == h && *first == old && *second == failed));
    }

    #[test]
    fn bridge_reuses_handle_before_previous_terminal_is_polled() {
        use reelback_steam::GnsInboundFrame;
        let mut backend = SteamworksGnsBackend::new(Api::default());
        let h = GnsConnHandle(3);
        let mut events = vec![];
        backend.connected(h, false);
        backend.poll_events(&mut events, 1);
        events.clear();
        backend.closed(h, DisconnectReason::RemoteClose(7));
        backend.connected(h, true);
        assert!(backend.close_pending(h));
        assert_eq!(
            backend.send_message(h, 0, GnsSendFlags::RELIABLE, &[4]),
            Err(GnsSendError::NotConnected)
        );
        backend.poll_events(&mut events, 1);
        backend.poll_events(&mut events, 1);
        assert!(matches!(events.as_slice(), [
                GnsInboundFrame::Closed { handle: a, reason: DisconnectReason::RemoteClose(7) },
                GnsInboundFrame::Connected { handle: b, inbound: true },
            ] if *a == h && *b == h));
        assert!(!backend.close_pending(h));
        backend
            .send_message(h, 0, GnsSendFlags::RELIABLE, &[5])
            .unwrap();
        assert_eq!(backend.api_mut().sent, [vec![5]]);
        // Local teardown of an earlier incarnation must leave the new handle owned.
        backend.closed(h, DisconnectReason::RemoteClose(8));
        backend.connected(h, false);
        backend.close_connection(h, 9, false);
        assert!(backend.api_mut().close.is_none());
        events.clear();
        backend.poll_events(&mut events, 2);
        assert!(
            matches!(events.as_slice(), [GnsInboundFrame::Connected { handle, inbound: false }] if *handle == h)
        );
        backend.close_connection(h, 10, false);
        assert_eq!(backend.api_mut().close, Some((10, false, 0)));
    }

    #[test]
    fn bridge_rotates_handles_and_releases_closing_credit() {
        use reelback_steam::GnsInboundFrame;
        let mut backend = SteamworksGnsBackend::new(Api::default());
        let a = GnsConnHandle(2);
        let b = GnsConnHandle(5);
        for h in [a, a, b] {
            backend.connected(h, false);
        }
        let mut events = Vec::new();
        backend.poll_events(&mut events, 2);
        assert!(
            matches!(events.as_slice(), [GnsInboundFrame::Connected {handle: x, ..}, GnsInboundFrame::Connected {handle: y, ..}] if *x == a && *y == b)
        );
        for expected in [a, b, a] {
            events.clear();
            backend.api_mut().pending.push_back((0, vec![1]));
            backend.poll_events(&mut events, 1);
            assert!(
                matches!(events.as_slice(), [GnsInboundFrame::Message {handle, ..}] if *handle == expected)
            );
        }
        for _ in 0..2 {
            backend.closed(a, DisconnectReason::RemoteClose(7));
        }
        assert!(backend.close_pending(a));
        assert_eq!(
            backend.send_message(a, 1, GnsSendFlags::RELIABLE, &[1]),
            Err(GnsSendError::NotConnected)
        );
        events.clear();
        backend.poll_events(&mut events, 2);
        assert!(
            matches!(events.as_slice(), [GnsInboundFrame::Closed {handle, ..}] if *handle == a)
        );
        assert!(!backend.close_pending(a));
        backend.connected(a, true);
        events.clear();
        backend.poll_events(&mut events, 1);
        assert!(
            matches!(events.as_slice(), [GnsInboundFrame::Connected {handle, inbound: true}] if *handle == a)
        );
    }

    // Regression scenario from GNS #269.
    #[test]
    fn steamworks_bridge_same_tick_connected_message_and_closed_preserves_reject_and_terminal_event()
     {
        for (connected, reject) in [(true, true), (true, false), (false, false)] {
            let mut driver = dial();
            let backend = driver.inner_mut().backend_mut();
            let h = GnsConnHandle(1);
            if connected {
                backend.connected(h, false);
            }
            if reject {
                backend
                    .api_mut()
                    .pending
                    .push_back((0, encode_handshake_reject(403, "denied")));
            }
            let remote = DisconnectReason::RemoteClose(7);
            backend.closed(h, remote);
            let expected = if reject {
                DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403))
            } else {
                remote
            };
            assert!(
                matches!(poll(&mut driver).as_slice(),[TransportEvent::Disconnected{reason,..}] if *reason==expected)
            );
            assert!(poll(&mut driver).is_empty());
            assert!(driver.capabilities(driver.session_id()).is_none());
            assert!(driver.inner_mut().backend_mut().api_mut().sent.is_empty());
            assert!(driver.inner_mut().backend_mut().api_mut().close.is_none());
        }
    }
    fn admitted() -> (Client, reelback_core::SessionId) {
        let mut driver = dial();
        driver
            .inner_mut()
            .backend_mut()
            .connected(GnsConnHandle(2), false);
        driver.inner_mut().backend_mut().api_mut().blocked = true;
        assert!(poll(&mut driver).is_empty());
        driver.inner_mut().backend_mut().api_mut().blocked = false;
        assert!(poll(&mut driver).is_empty());
        assert_eq!(driver.inner_mut().backend_mut().api_mut().sent.len(), 1);
        driver
            .inner_mut()
            .backend_mut()
            .api_mut()
            .pending
            .push_back((0, encode_handshake_ok(65536, 1200)));
        let events = poll(&mut driver);
        let [TransportEvent::Connected { session, .. }] = events.as_slice() else {
            panic!("{events:?}")
        };
        (driver, *session)
    }

    // Regression scenario from renet #198.
    #[test]
    fn gns_transient_limit_exceeded_during_handshake_and_data_never_disconnects() {
        let (mut driver, sid) = admitted();
        for msg in [
            OutboundMessage::fast_input(vec![], None),
            OutboundMessage::reliable_ordered(vec![]),
            OutboundMessage::reliable_bulk(vec![]),
        ] {
            driver.inner_mut().backend_mut().api_mut().blocked = true;
            let rejected = driver.try_send(sid, msg, Timestamp::ZERO).unwrap_err();
            assert_eq!(rejected.error, SendError::WouldBlock);
            driver.inner_mut().backend_mut().api_mut().blocked = false;
            driver
                .try_send(sid, rejected.message, Timestamp::ZERO)
                .unwrap();
            assert!(poll(&mut driver).is_empty());
        }
        assert!(driver.capabilities(driver.session_id()).is_some());
        let sent = &driver.inner_mut().backend_mut().api_mut().sent;
        assert_eq!(sent.len(), 4);
        for raw in &sent[1..] {
            assert!(decode_data_frame(raw, 1200, 65536).unwrap().1.is_empty());
        }
    }

    // Regression scenario from GNS #464.
    #[test]
    fn gns_disconnect_linger_flushes_final_reliable_ordered_before_close_code() {
        let (mut driver, sid) = admitted();
        driver
            .try_send(
                sid,
                OutboundMessage::reliable_ordered(vec![42]),
                Timestamp::ZERO,
            )
            .unwrap();
        driver.disconnect(sid, DisconnectReason::LocalClose(57));
        let api = driver.inner_mut().backend_mut().api_mut();
        assert_eq!(api.close, Some((57, true, 2)));
        assert_eq!(
            decode_data_frame(&api.sent[1], 1200, 65536).unwrap(),
            (Lane::ReliableOrdered, &[42][..])
        );
    }

    #[test]
    fn published_messages_precede_close_in_the_same_backend_pass() {
        let (mut driver, sid) = admitted();
        let backend = driver.inner_mut().backend_mut();
        for n in 1..=2 {
            backend.api_mut().pending.push_back((
                0,
                reelback_steam::protocol::encode_data_frame(Lane::ReliableOrdered, &[n], 65536)
                    .unwrap(),
            ));
        }
        backend.closed(GnsConnHandle(2), DisconnectReason::RemoteClose(5));
        assert!(
            matches!(poll(&mut driver).as_slice(),[TransportEvent::Message(a),TransportEvent::Message(b),TransportEvent::Disconnected{session,..}] if a.payload==[1]&& b.payload==[2]&& *session==sid)
        );
    }
    #[test]
    fn termination_is_bounded_by_messages_and_bytes() {
        use reelback_steam::{GnsInboundFrame, GnsSocketBackend};
        for (n, size) in [(300, 1), (6, 1024 * 1024)] {
            let mut backend = SteamworksGnsBackend::new(Api::default());
            let h = GnsConnHandle(2);
            backend.connected(h, false);
            backend
                .api_mut()
                .pending
                .extend((0..n).map(|_| (0, vec![0; size])));
            backend.closed(h, DisconnectReason::RemoteClose(0));
            assert!(!backend.api_mut().pending.is_empty());
            let mut events = vec![];
            backend.poll_events(&mut events, 512);
            assert!(matches!(
                events.last(),
                Some(GnsInboundFrame::Closed {
                    reason: DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::IngressOverflow
                    ),
                    ..
                })
            ));
        }
    }
    #[test]
    fn blocked_ticket_rejection_waits_for_acceptance_before_linger() {
        let mut server = GnsTransportDriver::new_server(
            SteamworksGnsBackend::new(Api::default()),
            GnsConfig::default(),
            SteamTicketAuth {
                expected: vec![1],
                next_peer: 1,
            },
        )
        .unwrap();
        let backend = server.backend_mut();
        backend.connected(GnsConnHandle(1), true);
        backend.api_mut().blocked = true;
        backend.api_mut().pending.push_back((
            0,
            reelback_steam::protocol::encode_handshake_request(65536, 1200, &[]).unwrap(),
        ));
        assert!(poll(&mut server).is_empty());
        let api = server.backend_mut().api_mut();
        assert_eq!(api.attempts, 2);
        assert_eq!(api.close, None);
        assert!(poll(&mut server).is_empty());
        let api = server.backend_mut().api_mut();
        assert_eq!(api.attempts, 3);
        assert_eq!(api.close, None);
        api.blocked = false;
        assert!(poll(&mut server).is_empty());
        let api = server.backend_mut().api_mut();
        assert_eq!(api.attempts, 4);
        assert_eq!(api.close, Some((403, true, 1)));
    }

    #[test]
    fn blocked_request_allows_rejection_only_and_requires_canonical_full() {
        use reelback_steam::protocol::{encode_handshake_ok, encode_handshake_reject};
        for (frame, reason) in [
            (
                encode_handshake_reject(403, "FULL:503"),
                DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
            ),
            (
                encode_handshake_reject(503, "FULL:maintenance"),
                DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(503)),
            ),
            (
                encode_handshake_reject(503, "FULL:503"),
                DisconnectReason::ServerFull,
            ),
            (
                encode_handshake_ok(64, 64),
                DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::HandshakeFailed,
                ),
            ),
        ] {
            let mut client = GnsClientDriver::new(
                SteamworksGnsBackend::new(Api::default()),
                Default::default(),
                vec![],
            )
            .unwrap();
            let backend = client.backend_mut();
            backend.connected(GnsConnHandle(7), false);
            backend.api_mut().blocked = true;
            backend.api_mut().pending.push_back((0, frame));
            let mut events = vec![];
            let _ = reelback_core::ClientTransport::poll_client(
                &mut client,
                Timestamp::ZERO,
                &mut events,
                PollBudget::default(),
            );
            assert!(
                matches!(events.as_slice(),[reelback_core::ClientTransportEvent::Disconnected{reason:r}] if *r==reason),
                "{events:?}"
            );
        }
    }
}

#[test]
fn deferred_ticket_and_independent_native_streams() {
    use reelback_core::{ClientTransport, ClientTransportEvent, ServerTransport};
    use reelback_steam::GnsSendFlags;
    for accept in [false, true] {
        let net = MockGnsNetwork::new();
        let sb = net.create_backend();
        let cb = net.create_backend();
        let status = GnsQuickStatus {
            ping_ms: Some(12),
            jitter_us: Some(50),
            packet_loss_ppm: Some(30),
            send_rate_bytes_per_sec: Some(125_000),
            queue_time_us: Some(700),
            pending_unreliable_bytes: 32769,
            ..Default::default()
        };
        let (sh, ch) = net.connect(&sb, &cb, status);
        let mut driver =
            GnsTransportDriver::new_server_deferred_auth(sb.clone(), Default::default()).unwrap();
        let server: &mut dyn ServerTransport = &mut driver;
        let mut facade = GnsClientDriver::new(cb.clone(), Default::default(), vec![42]).unwrap();
        let client: &mut dyn ClientTransport = &mut facade;
        let now = Timestamp::ZERO;
        let budget = PollBudget::default();
        let mut ce = Vec::new();
        let mut se = Vec::new();
        let _ = client.poll_client(now, &mut ce, budget);
        let _ = server.poll(now, &mut se, budget);
        let mut requests = Vec::new();
        server.poll_auth_requests(&mut requests);
        server.poll_auth_requests(&mut requests);
        assert_eq!(requests.len(), 1);
        assert_eq!(&*requests[0].payload, &[42]);
        assert!(se.is_empty());
        assert_eq!(server.active_session_count(), 0);
        server.complete_auth(
            requests[0].id,
            if accept { Ok(PeerId(33)) } else { Err(409) },
        );
        server.complete_auth(requests[0].id, Ok(PeerId(999)));
        let _ = server.poll(now, &mut se, budget);
        let _ = client.poll_client(now, &mut ce, budget);
        if !accept {
            assert!(matches!(
                ce.as_slice(),
                [ClientTransportEvent::Disconnected {
                    reason: DisconnectReason::AuthRejected(
                        reelback_core::AuthRejectReason::DuplicatePeer
                    )
                }]
            ));
            assert_eq!(server.active_session_count(), 0);
            continue;
        }
        assert!(matches!(
            ce.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));
        assert_eq!(server.active_session_count(), 1);
        assert_eq!(server.peer_id(se[0].session_id()), Some(PeerId(33)));
        let specs = cb.configured_lanes(ch);
        assert_eq!(
            specs.iter().map(|s| s.lane_idx).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert!(specs[0].priority < specs[1].priority && specs[3].weight < specs[2].weight);
        sb.pause_lane(sh, 0, true);
        se.clear();
        for lane in [
            Lane::ReliableOrdered,
            Lane::ReliableOrderedGameplay,
            Lane::ReliableUnordered,
            Lane::ReliableBulk,
            Lane::UnreliableLatest,
            Lane::UnreliableFast,
        ] {
            client
                .try_send(
                    OutboundMessage {
                        lane,
                        payload: vec![lane as u8].into(),
                        deadline: None,
                    },
                    now,
                )
                .unwrap();
            if lane == Lane::ReliableOrdered {
                assert_eq!(cb.last_flags(ch, 0), Some(GnsSendFlags::RELIABLE_NO_NAGLE));
            }
        }
        for (idx, flags) in [
            (0, GnsSendFlags::UNRELIABLE_NO_DELAY),
            (1, GnsSendFlags::RELIABLE_NO_NAGLE),
            (2, GnsSendFlags::RELIABLE_NO_NAGLE),
            (3, GnsSendFlags::RELIABLE),
        ] {
            assert_eq!(cb.last_flags(ch, idx), Some(flags));
        }
        let _ = server.poll(now, &mut se, budget);
        let lanes = |events: &[TransportEvent]| {
            events
                .iter()
                .filter_map(|e| {
                    if let TransportEvent::Message(m) = e {
                        Some(m.lane)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            lanes(&se),
            [
                Lane::ReliableOrderedGameplay,
                Lane::ReliableUnordered,
                Lane::ReliableBulk
            ]
        );
        sb.pause_lane(sh, 0, false);
        se.clear();
        let _ = server.poll(now, &mut se, budget);
        assert_eq!(lanes(&se), [Lane::ReliableOrdered, Lane::UnreliableFast]);
        let t = client.telemetry(now).unwrap();
        assert_eq!(t.application_drops, 1);
        assert_eq!(t.estimated_bandwidth_bps, Some(1_000_000));
        assert_eq!(t.queue_delay_us, Some(700));
        assert_eq!(t.jitter_us, Some(50));
        assert_eq!(t.packet_loss_ppm, Some(30));
        assert!(t.lanes.iter().all(|l| l.software_retransmits == 0));
        cb.set_status(
            ch,
            GnsQuickStatus {
                ping_ms: Some(17),
                queue_time_us: Some(0),
                pending_unreliable_bytes: 32768,
                ..status
            },
        );
        assert_eq!(client.telemetry(now).unwrap().queue_delay_us, Some(5000));
        client
            .try_send(OutboundMessage::fast_snapshot(vec![1], None), now)
            .unwrap();
        se.clear();
        let _ = server.poll(now, &mut se, budget);
        assert!(lanes(&se).is_empty());
        assert_eq!(client.telemetry(now).unwrap().application_drops, 2);
    }
}

#[test]
fn expired_ticket_cannot_authenticate_another_connection() {
    use reelback_core::{ClientTransport, ServerTransport};
    let net = MockGnsNetwork::new();
    let sb = net.create_backend();
    let cb = net.create_backend();
    let mut server =
        GnsTransportDriver::new_server_deferred_auth(sb.clone(), Default::default()).unwrap();
    let mut client =
        reelback_steam::GnsClientDriver::new(cb.clone(), Default::default(), vec![1]).unwrap();
    let mut requests = vec![];
    let mut events = vec![];
    for i in 0..2 {
        let now = Timestamp::from_millis(i * 10_000);
        let _ = server.poll(now, &mut events, PollBudget::default());
        net.connect(&sb, &cb, Default::default());
        if i != 0 {
            let mut terminal = vec![];
            let _ = client.poll_client(now, &mut terminal, PollBudget::default());
            assert!(matches!(
                terminal.as_slice(),
                [reelback_core::ClientTransportEvent::Disconnected { .. }]
            ));
        }
        let _ = client.poll_client(now, &mut vec![], PollBudget::default());
        let _ = server.poll(now, &mut events, PollBudget::default());
        server.poll_auth_requests(&mut requests);
    }
    assert_eq!(requests.len(), 2);
    assert_ne!(requests[0].id, requests[1].id);
    server.complete_auth(requests[0].id, Ok(PeerId(6)));
    assert_eq!(server.active_session_count(), 0);
    server.complete_auth(requests[1].id, Ok(PeerId(7)));
    assert_eq!(server.active_session_count(), 1);
    let _ = server.poll(
        Timestamp::from_millis(10_001),
        &mut events,
        PollBudget::default(),
    );
    assert!(matches!(
        events.as_slice(),
        [TransportEvent::Connected {
            peer_id: Some(PeerId(7)),
            ..
        }]
    ));
}

#[test]
fn typed_rejections_survive_steam_linger_and_capacity() {
    use reelback_core::{ClientTransport, ClientTransportEvent};
    for reason in [
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(503)),
        DisconnectReason::ServerFull,
    ] {
        let net = MockGnsNetwork::new();
        let sb = net.create_backend();
        let cb = net.create_backend();
        let mut server = GnsTransportDriver::new_server(
            sb.clone(),
            GnsConfig {
                max_sessions: 1,
                ..Default::default()
            },
            |_: &[u8]| Ok(PeerId(1)),
        )
        .unwrap();
        let mut client = GnsClientDriver::new(cb.clone(), Default::default(), vec![]).unwrap();
        let now = Timestamp::ZERO;
        let budget = PollBudget::default();
        net.connect(&sb, &cb, Default::default());
        let mut se = vec![];
        let mut ce = vec![];
        let _ = client.poll_client(now, &mut ce, budget);
        let _ = server.poll(now, &mut se, budget);
        let _ = client.poll_client(now, &mut ce, budget);
        let [TransportEvent::Connected { session, .. }] = se.as_slice() else {
            panic!("{se:?}")
        };
        assert!(matches!(
            ce.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));
        let other = net.create_backend();
        net.connect(&sb, &other, Default::default());
        let mut late = GnsClientDriver::new(other, Default::default(), vec![]).unwrap();
        let _ = server.poll(now, &mut vec![], budget);
        ce.clear();
        let _ = late.poll_client(now, &mut ce, budget);
        assert!(
            matches!(
                ce.as_slice(),
                [ClientTransportEvent::Disconnected {
                    reason: DisconnectReason::ServerFull
                }]
            ),
            "{ce:?}"
        );
        server.disconnect(*session, reason);
        ce.clear();
        let _ = client.poll_client(now, &mut ce, budget);
        let _ = client.poll_client(now, &mut ce, budget);
        assert!(
            matches!(ce.as_slice(),[ClientTransportEvent::Disconnected{reason:r}] if *r==reason),
            "{ce:?}"
        );
    }
}

#[test]
fn cancelling_before_poll_closes_queued_and_late_dials_without_sending() {
    use reelback_core::ClientTransport;
    use reelback_steam::{GnsInboundFrame, GnsSocketBackend};
    let net = MockGnsNetwork::new();
    let mut sb = net.create_backend();
    let cb = net.create_backend();
    let mut client = GnsClientDriver::new(cb.clone(), Default::default(), vec![1]).unwrap();
    net.connect(&sb, &cb, Default::default());
    client.disconnect(DisconnectReason::LocalClose(0));
    for i in 0..2 {
        if i == 1 {
            net.connect(&sb, &cb, Default::default());
        }
        let mut events = vec![];
        let _ = client.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
        assert!(events.is_empty());
        assert_eq!(cb.active_link_count(), 0);
        let mut frames = vec![];
        sb.poll_events(&mut frames, 16);
        assert!(matches!(
            frames.as_slice(),
            [
                GnsInboundFrame::Connected { .. },
                GnsInboundFrame::Closed { .. }
            ]
        ));
        assert_eq!(sb.active_link_count(), 0);
    }
}

#[test]
fn blocked_old_generation_fences_next_native_connection() {
    for cancel in [false, true] {
        use reelback_core::{ClientTransport, ClientTransportEvent};
        use reelback_steam::{
            GnsSendFlags, GnsSocketBackend,
            protocol::{encode_data_frame, encode_handshake_ok},
        };
        let net = MockGnsNetwork::new();
        let mut sb = net.create_backend();
        let cb = net.create_backend();
        let mut client = GnsClientDriver::new(cb.clone(), Default::default(), vec![1]).unwrap();
        let (h, _) = net.connect(&sb, &cb, Default::default());
        let now = Timestamp::ZERO;
        let budget = PollBudget::default();
        let mut events = vec![];
        let _ = client.poll_client(now, &mut events, budget);
        sb.send_message(
            h,
            0,
            GnsSendFlags::RELIABLE,
            &encode_handshake_ok(1000, 100),
        )
        .unwrap();
        let _ = client.poll_client(now, &mut events, budget);
        events.clear();
        sb.send_message(
            h,
            0,
            GnsSendFlags::RELIABLE,
            &encode_data_frame(Lane::ReliableOrdered, &[7; 8], 100).unwrap(),
        )
        .unwrap();
        sb.close_connection(h, 7, true);
        let (h2, c2) = net.connect(&sb, &cb, Default::default());
        for _ in 0..2 {
            let _ = client.poll_client(
                now,
                &mut events,
                PollBudget {
                    max_bytes: 1,
                    ..budget
                },
            );
            assert!(events.is_empty());
            assert!(cb.configured_lanes(c2).is_empty());
        }
        if cancel {
            client.disconnect(DisconnectReason::LocalClose(0));
        }
        let _ = client.poll_client(now, &mut events, budget);
        assert!(
            matches!(events.as_slice(),[ClientTransportEvent::Message{payload,..},ClientTransportEvent::Disconnected{reason:DisconnectReason::RemoteClose(7)}] if *payload==[7;8])
        );
        events.clear();
        if cancel {
            let _ = client.poll_client(now, &mut events, budget);
            assert!(events.is_empty());
            assert!(cb.configured_lanes(c2).is_empty());
            assert_eq!(cb.active_link_count(), 0);
            continue;
        }
        sb.send_message(
            h2,
            0,
            GnsSendFlags::RELIABLE,
            &encode_handshake_ok(1000, 100),
        )
        .unwrap();
        let _ = client.poll_client(now, &mut events, budget);
        assert!(matches!(
            events.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));
    }
}

#[test]
fn early_unreliable_overflow_counts_loss_and_keeps_session() {
    use reelback_core::{ClientTransport, ClientTransportEvent};
    use reelback_steam::{
        GnsSendFlags, GnsSocketBackend,
        protocol::{encode_data_frame, encode_handshake_ok},
    };
    let net = MockGnsNetwork::new();
    let mut sb = net.create_backend();
    let cb = net.create_backend();
    let (h, _) = net.connect(&sb, &cb, Default::default());
    let mut client = GnsClientDriver::new(cb, Default::default(), vec![1]).unwrap();
    let now = Timestamp::ZERO;
    let mut events = vec![];
    let _ = client.poll_client(now, &mut events, PollBudget::default());
    for i in 0..32 {
        sb.send_message(
            h,
            0,
            GnsSendFlags::RELIABLE,
            &encode_data_frame(Lane::UnreliableLatest, &[i], 100).unwrap(),
        )
        .unwrap();
    }
    for i in 0..40 {
        let lane = if i % 2 == 0 {
            Lane::UnreliableFast
        } else {
            Lane::UnreliableLatest
        };
        sb.send_message(
            h,
            0,
            GnsSendFlags::RELIABLE,
            &encode_data_frame(lane, &[i], 100).unwrap(),
        )
        .unwrap();
    }
    for i in 0..10 {
        sb.send_message(
            h,
            0,
            GnsSendFlags::RELIABLE,
            &encode_data_frame(Lane::ReliableOrdered, &[i], 100).unwrap(),
        )
        .unwrap();
    }
    sb.send_message(
        h,
        0,
        GnsSendFlags::RELIABLE,
        &encode_handshake_ok(1000, 100),
    )
    .unwrap();
    let _ = client.poll_client(now, &mut events, PollBudget::default());
    assert!(matches!(
        events.first(),
        Some(ClientTransportEvent::Connected { .. })
    ));
    let received = |target| {
        events
            .iter()
            .filter_map(|e| match e {
                ClientTransportEvent::Message { lane, payload, .. } if *lane == target => {
                    Some(payload.as_slice().to_vec())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(events.len(), 32);
    assert_eq!(
        received(Lane::UnreliableFast),
        (0..40).step_by(2).map(|n| vec![n]).collect::<Vec<_>>()
    );
    assert_eq!(
        received(Lane::ReliableOrdered),
        (0..10).map(|n| vec![n]).collect::<Vec<_>>()
    );
    assert_eq!(received(Lane::UnreliableLatest), [vec![39]]);
    assert_eq!(client.telemetry(now).unwrap().application_drops, 51);
}

#[test]
fn rejection_retries_across_full_receiver_queue_or_expires() {
    use reelback_core::{ClientTransport, ClientTransportEvent};
    for reason in [
        DisconnectReason::ServerFull,
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(503)),
    ] {
        for expire in [true, false] {
            let net = MockGnsNetwork::new();
            let sb = net.create_backend();
            let cb = net.create_backend();
            net.connect(&sb, &cb, Default::default());
            let mut server =
                GnsTransportDriver::new_server(sb.clone(), Default::default(), |_: &[u8]| {
                    Ok(PeerId(1))
                })
                .unwrap();
            let mut client = GnsClientDriver::new(cb, Default::default(), vec![]).unwrap();
            let now = Timestamp::ZERO;
            let budget = PollBudget::default();
            let mut se = vec![];
            let _ = client.poll_client(now, &mut vec![], budget);
            let _ = server.poll(now, &mut se, budget);
            let _ = client.poll_client(now, &mut vec![], budget);
            let [TransportEvent::Connected { session, .. }] = se.as_slice() else {
                panic!("{se:?}")
            };
            for i in 0..=255 {
                server
                    .try_send(*session, OutboundMessage::reliable_ordered(vec![i]), now)
                    .unwrap();
            }
            server.disconnect(*session, reason);
            assert!(
                server
                    .try_send(*session, OutboundMessage::reliable_ordered(vec![0]), now)
                    .is_err()
            );
            let out = server.poll(now, &mut vec![], budget);
            assert!(out.next_wakeup.is_some());
            assert_eq!(sb.active_link_count(), 1);
            if expire {
                let _ = server.poll(Timestamp::from_millis(11000), &mut vec![], budget);
                assert_eq!(sb.active_link_count(), 0);
                continue;
            }
            let mut ce = vec![];
            let _ = client.poll_client(now, &mut ce, budget);
            assert_eq!(ce.len(), 256);
            for (i, event) in ce.drain(..).enumerate() {
                assert!(
                    matches!(event,ClientTransportEvent::Message{payload,..} if payload.as_slice()==[i as u8])
                );
            }
            let _ = server.poll(Timestamp::from_millis(5), &mut vec![], budget);
            let _ = client.poll_client(Timestamp::from_millis(5), &mut ce, budget);
            assert!(
                matches!(ce.as_slice(),[ClientTransportEvent::Disconnected{reason:r}] if *r==reason),
                "{ce:?}"
            );
        }
    }
}

#[test]
fn close_all_cancels_unpublished_and_pending_steam_sessions() {
    use reelback_core::ClientTransport;
    let net = MockGnsNetwork::new();
    let sb = net.create_backend();
    let cb = net.create_backend();
    net.connect(&sb, &cb, Default::default());
    net.connect(&sb, &net.create_backend(), Default::default());
    let mut server =
        GnsTransportDriver::new_server(sb.clone(), Default::default(), |_: &[u8]| Ok(PeerId(1)))
            .unwrap();
    let mut client = GnsClientDriver::new(cb, Default::default(), vec![]).unwrap();
    let _ = client.poll_client(Timestamp::ZERO, &mut vec![], PollBudget::default());
    let _ = server.poll(
        Timestamp::ZERO,
        &mut vec![],
        PollBudget {
            max_events: 0,
            max_bytes: 0,
        },
    );
    assert_eq!(server.session_count(), 2);
    server.close_all_sessions(DisconnectReason::LocalClose(9));
    assert_eq!(server.session_count(), 0);
    assert_eq!(sb.active_link_count(), 0);
    let mut events = vec![];
    let _ = server.poll(Timestamp::ZERO, &mut events, PollBudget::default());
    assert!(events.is_empty());
}

#[test]
fn steam_rejects_oversized_handshake_ok() {
    use reelback_core::{ClientTransport, ClientTransportEvent};
    use reelback_steam::{GnsSendFlags, GnsSocketBackend, protocol::encode_handshake_ok};
    for (rel, fast) in [(262145, 1200), (65536, 1201)] {
        let net = MockGnsNetwork::new();
        let mut sb = net.create_backend();
        let cb = net.create_backend();
        let (h, _) = net.connect(&sb, &cb, Default::default());
        let mut client = GnsClientDriver::new(cb, Default::default(), vec![]).unwrap();
        sb.send_message(
            h,
            0,
            GnsSendFlags::RELIABLE,
            &encode_handshake_ok(rel, fast),
        )
        .unwrap();
        let mut events = vec![];
        let _ = client.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
        assert!(matches!(
            events.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::HandshakeFailed
                )
            }]
        ));
    }
}

#[test]
fn close_all_sessions_retires_rejecting_and_connected_steam_sessions_unconditionally() {
    use reelback_core::{ClientTransport, SessionId};
    let net = MockGnsNetwork::new();
    let sb = net.create_backend();
    let cb1 = net.create_backend();
    let cb2 = net.create_backend();
    net.connect(&sb, &cb1, Default::default());
    net.connect(&sb, &cb2, Default::default());
    let mut server =
        GnsTransportDriver::new_server(sb.clone(), Default::default(), |_: &[u8]| Ok(PeerId(1)))
            .unwrap();
    let mut c1 = GnsClientDriver::new(cb1, Default::default(), vec![]).unwrap();
    let mut c2 = GnsClientDriver::new(cb2, Default::default(), vec![]).unwrap();
    let now = Timestamp::ZERO;
    let budget = PollBudget::default();
    let _ = c1.poll_client(now, &mut vec![], budget);
    let _ = c2.poll_client(now, &mut vec![], budget);
    let mut se = vec![];
    let _ = server.poll(now, &mut se, budget);
    let _ = c1.poll_client(now, &mut vec![], budget);
    let _ = c2.poll_client(now, &mut vec![], budget);
    let sids: Vec<SessionId> = se
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Connected { session, .. } => Some(*session),
            _ => None,
        })
        .collect();
    assert_eq!(sids.len(), 2);
    // Saturate c1 receiver queue so server rejection enters Rejecting (BufferFull).
    for i in 0..=255u8 {
        server
            .try_send(sids[0], OutboundMessage::reliable_ordered(vec![i]), now)
            .unwrap();
    }
    server.disconnect(
        sids[0],
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
    );
    assert_eq!(server.session_count(), 2);
    // Unconditional teardown via close_all_sessions (even with ServerFull reason!) MUST retire
    // BOTH the Rejecting session AND the Connected session with zero leaked links!
    server.close_all_sessions(DisconnectReason::ServerFull);
    assert_eq!(server.session_count(), 0);
    assert_eq!(sb.active_link_count(), 0);
}

#[test]
fn retry_control_multi_pass_poll_never_reports_blocked_min_bytes_within_caller_budget() {
    use reelback_core::ClientTransport;
    let net = MockGnsNetwork::new();
    let sb = net.create_backend();
    let cb1 = net.create_backend();
    let cb2 = net.create_backend();
    let cb3 = net.create_backend();
    net.connect(&sb, &cb1, Default::default());
    net.connect(&sb, &cb2, Default::default());
    net.connect(&sb, &cb3, Default::default());
    let mut server =
        GnsTransportDriver::new_server(sb, Default::default(), |_: &[u8]| Ok(PeerId(1))).unwrap();
    let mut c1 = GnsClientDriver::new(cb1, Default::default(), vec![]).unwrap();
    let mut c2 = GnsClientDriver::new(cb2, Default::default(), vec![]).unwrap();
    let mut c3 = GnsClientDriver::new(cb3, Default::default(), vec![]).unwrap();
    let now = Timestamp::ZERO;
    let full = PollBudget::default();
    for c in [&mut c1, &mut c2, &mut c3] {
        let _ = c.poll_client(now, &mut vec![], full);
    }
    let mut se = vec![];
    let _ = server.poll(now, &mut se, full);
    for c in [&mut c1, &mut c2, &mut c3] {
        let _ = c.poll_client(now, &mut vec![], full);
    }
    // Queue 80B + 50B messages from c2, plus disconnects from c1 and c3.
    c2.try_send(OutboundMessage::reliable_ordered(vec![1; 80]), now)
        .unwrap();
    c2.try_send(OutboundMessage::reliable_ordered(vec![2; 50]), now)
        .unwrap();
    c1.disconnect(DisconnectReason::LocalClose(1));
    c3.disconnect(DisconnectReason::LocalClose(3));
    se.clear();
    let out = server.poll(
        now,
        &mut se,
        PollBudget {
            max_events: 10,
            max_bytes: 100,
        },
    );
    assert!(
        out.blocked_event_min_bytes.is_none_or(|b| b > 100),
        "blocked_event_min_bytes must strictly exceed caller budget (100), got {:?}",
        out.blocked_event_min_bytes
    );
    assert!(out.has_pending_work);
}
