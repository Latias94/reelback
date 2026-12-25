//! Oracle tests for `reelback-steam` Valve GameNetworkingSockets adapter (ADR-0003).

use reelback_core::{
    AuthHook, BeforeFrame, BulkCapability, DisconnectReason, FastAckMessage, Lane, OutboundMessage,
    PeerId, PollBudget, SendError, Timestamp, TransportDriver, TransportEvent, TransportMux,
    UnreliableCapability,
};
use reelback_steam::{GnsConfig, GnsQuickStatus, GnsTransportDriver, MockGnsNetwork};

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
    let mut bad_cli =
        GnsTransportDriver::new_client(bad_cli_backend.clone(), cli_cfg, b"forged".to_vec())
            .unwrap();
    let mut good_cli = GnsTransportDriver::new_client(
        good_cli_backend.clone(),
        cli_cfg,
        b"steam-auth-ticket-v1".to_vec(),
    )
    .unwrap();

    // Mount server inside `TransportMux` to verify seamless mux compatibility!
    let mut mux = TransportMux::new();
    mux.add_driver(Box::new(srv));

    let status = GnsQuickStatus {
        ping_ms: Some(32),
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
            reason: DisconnectReason::AuthRejected(403),
            ..
        }
    )));

    // 2. Good Steam ticket connects with symmetrically negotiated limits (64 KiB rel, 1000 B fast)
    // and native GNS ConfigureConnectionLanes (2 native GNS lanes).
    assert_eq!(srv_backend.configured_lanes(srv_handle).len(), 2);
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
        .try_send(cli_sid, OutboundMessage::fast_input(big.clone(), None))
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
        .try_send(cli_sid, ack.into_fast_message().unwrap())
        .unwrap();
    good_cli
        .try_send(cli_sid, OutboundMessage::reliable_bulk(vec![0x5B; 12_000]))
        .unwrap();
    good_cli
        .try_send(
            cli_sid,
            OutboundMessage::reliable_ordered(b"SPAWN:1".to_vec()),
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
            }
        }
    }
    assert!(got_fast && got_bulk && got_ord);

    let tel = good_cli.telemetry(cli_sid).unwrap();
    assert_eq!(tel.smoothed_rtt_us, Some(32_000));
    assert_eq!(tel.packet_loss_ppm, Some(500));
    // Verify connection-wide `pending_reliable_bytes` is not double-counted across Bulk + Ordered.
    assert_eq!(tel.lanes[Lane::ReliableBulk.index()].unacked_bytes, None);
    assert_eq!(
        tel.lanes[Lane::ReliableOrdered.index()].unacked_bytes,
        Some(128)
    );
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
        .try_send(cli_sid, OutboundMessage::reliable_bulk(vec![0x7C; 16_384]))
        .unwrap();
    srv_evs.clear();
    let _ = mux.poll(
        now,
        &mut srv_evs,
        PollBudget {
            max_events: 8,
            max_bytes: 1024,
        },
    );
    assert!(
        srv_evs.iter().any(|ev| matches!(
            ev,
            TransportEvent::Message(m)
                if m.lane == Lane::ReliableBulk && m.payload.len() == 16_384
        )),
        "single large reliable message exceeding max_bytes must still make forward progress"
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
    let mut bad_cli =
        GnsTransportDriver::new_client(bad_cli_backend.clone(), cfg, b"wrong".to_vec()).unwrap();

    let status = GnsQuickStatus::default();
    let _ = net.connect(&srv_backend, &bad_cli_backend, status);
    let _ = net.connect(&srv_backend, &silent_cli_backend, status);

    let mut evs = Vec::new();
    let t0 = Timestamp::from_micros(10_000);
    bad_cli.poll(t0, &mut evs, PollBudget::default());
    srv.poll(t0, &mut evs, PollBudget::default());
    // Bad client was rejected and evicted immediately; only silent client remains handshaking.
    assert_eq!(srv.session_count(), 1);

    // Advance past handshake_timeout_us -> silent peer timed out and removed cleanly!
    srv.poll(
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
    let mut cli =
        GnsTransportDriver::new_client(cli_backend.clone(), cfg, b"ticket".to_vec()).unwrap();

    let status = GnsQuickStatus {
        max_unreliable_payload: Some(1200),
        ..GnsQuickStatus::default()
    };
    let (_srv_h, cli_h) = net.connect(&srv_backend, &cli_backend, status);

    let now = Timestamp::from_micros(5_000);
    let mut cli_evs = Vec::new();
    let mut srv_evs = Vec::new();

    // Client connects and sends HandshakeReq; server validates, enqueues HandshakeOk AND
    // immediately sends a ReliableBulk message on GNS Lane 1!
    cli.poll(now, &mut cli_evs, PollBudget::default());
    srv.poll(now, &mut srv_evs, PollBudget::default());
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
    )
    .unwrap();

    // Deliberately reorder client's inbox so Lane 1 Bulk arrives BEFORE Lane 0 HandshakeOk (P1-10)!
    cli_backend.swap_first_two_inbox_frames();
    cli_evs.clear();
    cli.poll(now, &mut cli_evs, PollBudget::default());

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
    cli.poll(now, &mut cli_evs, PollBudget::default());
    srv.try_send(srv_sid, OutboundMessage::fast_input(vec![0x33; 900], None))
        .unwrap();
    cli_evs.clear();
    cli.poll(now, &mut cli_evs, PollBudget::default());
    assert!(
        cli_evs.iter().any(|ev| matches!(
            ev,
            TransportEvent::Message(m)
                if m.lane == Lane::UnreliableFast && m.payload.len() == 900
        )),
        "asymmetric local outbound MTU shrink must not reject valid 900B inbound datagram"
    );
}
