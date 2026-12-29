//! End-to-end pure-Rust Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) loopback oracle tests.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use reelback_core::{
    AuthHook, BulkCapability, ClientAsDriver, ClientTransport, ClientTransportEvent,
    DisconnectReason, Lane, OutboundMessage, PeerId, PollBudget, ReliabilityOwner, SendError,
    SessionId, Timestamp, TransportDriver, TransportEvent, TransportMux, UnreliableCapability,
};
use reelback_webrtc::{WebRtcClientDriver, WebRtcConfig, WebRtcServerDriver};

struct PrefixTokenAuth {
    next_peer: u32,
}

impl AuthHook for PrefixTokenAuth {
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        if auth_payload.starts_with(b"WEBRTC-OK:") {
            let id = self.next_peer;
            self.next_peer += 1;
            Ok(PeerId(id))
        } else {
            Err(403)
        }
    }
}

fn pump_pair(
    server: &mut WebRtcServerDriver,
    client: &mut WebRtcClientDriver,
    now: Timestamp,
    server_events: &mut Vec<TransportEvent>,
    client_events: &mut Vec<ClientTransportEvent>,
) {
    let mut tx_s = Vec::new();
    let mut tx_c = Vec::new();
    for _ in 0..8 {
        let _ = server.poll(now, server_events, PollBudget::default());
        let _ = client.poll_client(now, client_events, PollBudget::default());
        tx_s.clear();
        tx_c.clear();
        server.drain_transmits(&mut tx_s);
        client.drain_transmits(&mut tx_c);
        if tx_s.is_empty() && tx_c.is_empty() {
            break;
        }
        for d in &tx_s {
            let _ = client.handle_datagram(d.source, d.destination, &d.payload, now);
        }
        for d in &tx_c {
            let _ = server.handle_datagram(d.source, d.destination, &d.payload, now);
        }
    }
}

#[test]
fn webrtc_ice_lite_dtls_sctp_three_lanes_and_limits() {
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_001);
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_002);

    let server_cfg = WebRtcConfig {
        max_reliable_message: 32 * 1024,
        max_unreliable_payload: 1100,
        ..WebRtcConfig::default()
    };
    let client_cfg = WebRtcConfig {
        max_reliable_message: 16 * 1024,
        max_unreliable_payload: 1200,
        ..WebRtcConfig::default()
    };

    let mut server =
        WebRtcServerDriver::new(server_cfg, server_addr, PrefixTokenAuth { next_peer: 10 })
            .expect("server init");
    let mut client = WebRtcClientDriver::new(client_cfg, client_addr, b"WEBRTC-OK:alice".to_vec())
        .expect("client init");

    let mut now = Timestamp::from_micros(1_000);
    let (client_sid, offer_sdp) = client.create_offer(now).expect("create offer");
    let (server_sid, answer_sdp) = server.accept_offer(&offer_sdp, now).expect("accept offer");
    client
        .accept_answer(client_sid, &answer_sdp, now)
        .expect("accept answer");

    let mut server_events = Vec::new();
    let mut client_events = Vec::new();
    let mut server_connected = false;
    let mut client_connected = false;

    for _ in 0..200 {
        pump_pair(
            &mut server,
            &mut client,
            now,
            &mut server_events,
            &mut client_events,
        );
        if server_events.iter().any(
            |e| matches!(e, TransportEvent::Connected { session, .. } if *session == server_sid),
        ) {
            server_connected = true;
        }
        if client_events
            .iter()
            .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
        {
            client_connected = true;
        }
        if server_connected && client_connected {
            break;
        }
        now = Timestamp::from_micros(now.as_micros() + 10_000);
    }

    assert!(
        server_connected,
        "server should complete ICE/DTLS/SCTP/Auth"
    );
    assert!(
        client_connected,
        "client should complete ICE/DTLS/SCTP/Auth"
    );
    assert_eq!(server.peer_id(server_sid), Some(PeerId(10)));
    assert!(server_events.iter().any(|e| matches!(
        e,
        TransportEvent::Connected {
            peer_id: Some(PeerId(10)),
            ..
        }
    )));
    assert!(
        client_events
            .iter()
            .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
    );
    let before = client.telemetry(now).unwrap().application_drops;
    for deadline in [Timestamp::ZERO, now.saturating_add_micros(10)] {
        client
            .try_send(OutboundMessage::fast_input(vec![9], Some(deadline)), now)
            .unwrap();
    }
    assert_eq!(client.telemetry(now).unwrap().application_drops, before + 1);
    // A live deadline is checked at handoff, so the following untimed frame
    // cannot overtake it even if the deadline passes before the next poll.
    client
        .try_send(OutboundMessage::fast_input(vec![10], None), now)
        .unwrap();
    now = now.saturating_add_micros(20);
    client.flush(now);
    assert_eq!(client.telemetry(now).unwrap().application_drops, before + 1);

    for _ in 0..20 {
        pump_pair(
            &mut server,
            &mut client,
            now,
            &mut server_events,
            &mut client_events,
        );
        now = now.saturating_add_micros(10_000);
    }
    let fast: Vec<_> = server_events
        .iter()
        .filter_map(|ev| match ev {
            TransportEvent::Message(m) if m.lane == Lane::UnreliableFast => {
                Some(m.payload.as_slice())
            }
            _ => None,
        })
        .collect();
    assert_eq!(fast, [[9], [10]]);

    let caps = client.capabilities().expect("client caps");
    assert_eq!(caps.unreliable, UnreliableCapability::PartialReliability);
    assert_eq!(caps.bulk, BulkCapability::ReliableUnordered);
    assert_eq!(
        caps.reliability_owner,
        reelback_core::TransportCapabilities::native_owners(ReliabilityOwner::None)
    );
    assert!(caps.obeys_zero_double_arq());
    assert!(caps.encrypted);

    // Symmetric negotiated minimum ceilings: min(32KiB, 16KiB) and min(1100, 1200).
    let limits = client.payload_limits().expect("client limits");
    assert_eq!(limits.max_reliable_message, 16 * 1024);
    assert_eq!(limits.max_unreliable_payload, 1100);
    assert_eq!(server.payload_limits(server_sid), Some(limits));

    // Ownership-preserving TooLarge rejection on Lane::UnreliableFast.
    let oversized = OutboundMessage::fast_input(vec![0xAA; 1101], None);
    let rej = client
        .try_send(oversized.clone(), now)
        .expect_err("oversized fast payload rejected");
    assert_eq!(
        rej.error,
        SendError::TooLarge {
            actual: 1101,
            maximum: 1100,
        }
    );
    assert_eq!(rej.message, oversized);

    // Exercise input, bulk and structural control bidirectionally.
    client
        .try_send(
            OutboundMessage::fast_input(
                b"fast-input-42".to_vec(),
                Some(now.saturating_add_micros(100_000)),
            ),
            now,
        )
        .expect("send fast");
    let bulk_blob: Vec<u8> = (0..12_000usize).map(|i| (i % 251) as u8).collect();
    client
        .try_send(OutboundMessage::reliable_bulk(bulk_blob.clone()), now)
        .expect("send bulk");
    client
        .try_send(
            OutboundMessage::reliable_ordered(b"ordered-ctrl".to_vec()),
            now,
        )
        .expect("send ordered");
    server
        .try_send(
            server_sid,
            OutboundMessage::reliable_ordered(b"server-welcome".to_vec()),
            now,
        )
        .expect("server send ordered");

    server_events.clear();
    client_events.clear();
    for _ in 0..40 {
        pump_pair(
            &mut server,
            &mut client,
            now,
            &mut server_events,
            &mut client_events,
        );
        now = Timestamp::from_micros(now.as_micros() + 10_000);
    }

    let mut saw_fast = false;
    let mut saw_bulk = false;
    let mut saw_ordered = false;
    for ev in &server_events {
        if let TransportEvent::Message(m) = ev {
            match m.lane {
                Lane::UnreliableFast if m.payload == b"fast-input-42" => saw_fast = true,
                Lane::ReliableBulk if m.payload == bulk_blob => saw_bulk = true,
                Lane::ReliableOrdered if m.payload == b"ordered-ctrl" => saw_ordered = true,
                _ => {}
            }
        }
    }
    assert!(saw_fast, "server must receive Lane::UnreliableFast payload");
    assert!(
        saw_bulk,
        "server must receive 12 KiB Lane::ReliableBulk payload"
    );
    assert!(
        saw_ordered,
        "server must receive Lane::ReliableOrdered payload"
    );
    assert!(client_events.iter().any(|e| matches!(
        e,
        ClientTransportEvent::Message { lane, payload, .. }
            if *lane == Lane::ReliableOrdered && payload == b"server-welcome"
    )));

    let tele = client.telemetry(now).expect("telemetry");
    assert!(tele.tx_bytes >= 12_000);
    assert!(tele.rx_bytes >= b"server-welcome".len() as u64);
    assert_eq!(tele.lanes[0].software_retransmits, 0);
    assert_eq!(tele.lanes[1].software_retransmits, 0);
    assert_eq!(tele.lanes[2].software_retransmits, 0);

    // Graceful LocalClose must emit DTLS close_notify so remote server observes closure promptly.
    server_events.clear();
    client_events.clear();
    client.disconnect(DisconnectReason::LocalClose(0));
    for _ in 0..20 {
        pump_pair(
            &mut server,
            &mut client,
            now,
            &mut server_events,
            &mut client_events,
        );
        now = Timestamp::from_micros(now.as_micros() + 10_000);
    }
    assert!(
        server_events.iter().any(
            |e| matches!(e, TransportEvent::Disconnected { session, .. } if *session == server_sid)
        ),
        "remote server must observe prompt DTLS close_notify teardown, got: {server_events:?}"
    );
    assert_eq!(server.session_count(), 0);
}

#[test]
fn webrtc_auth_rejection_surfaces_auth_rejected_on_both_ends() {
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_101);
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_102);

    let mut server = WebRtcServerDriver::new(
        WebRtcConfig::default(),
        server_addr,
        PrefixTokenAuth { next_peer: 1 },
    )
    .expect("server");
    let mut client =
        WebRtcClientDriver::new(WebRtcConfig::default(), client_addr, b"BAD-TOKEN".to_vec())
            .expect("client");

    let mut now = Timestamp::from_micros(1_000);
    let (client_sid, offer) = client.create_offer(now).expect("offer");
    let (server_sid, answer) = server.accept_offer(&offer, now).expect("answer");
    client
        .accept_answer(client_sid, &answer, now)
        .expect("accept");

    let mut server_events = Vec::new();
    let mut client_events = Vec::new();
    for _ in 0..160 {
        pump_pair(
            &mut server,
            &mut client,
            now,
            &mut server_events,
            &mut client_events,
        );
        now = Timestamp::from_micros(now.as_micros() + 10_000);
    }

    assert!(
        client_events.iter().any(|e| matches!(
            e,
            ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(
                    403
                )),
            }
        )),
        "client must observe AuthRejected(403), got: {client_events:?}"
    );
    assert!(
        server_events.iter().any(|e| matches!(
            e,
            TransportEvent::Disconnected {
                session,
                reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
            } if *session == server_sid
        )),
        "server must emit AuthRejected(403) after reject linger, got: {server_events:?}"
    );
    assert_eq!(server.session_count(), 0);
}

#[test]
fn webrtc_handshake_timeout_and_mux_integration() {
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_201);
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_202);
    let cfg = WebRtcConfig {
        handshake_timeout_us: 200_000,
        ..WebRtcConfig::default()
    };

    let mut client =
        WebRtcClientDriver::new(cfg.clone(), client_addr, b"WEBRTC-OK:timeout".to_vec())
            .expect("client");
    let mut server = WebRtcServerDriver::new(cfg, server_addr, PrefixTokenAuth { next_peer: 1 })
        .expect("server");

    let t0 = Timestamp::from_micros(5_000);
    let (client_sid, offer) = client.create_offer(t0).expect("offer");
    let (_server_sid, answer) = server.accept_offer(&offer, t0).expect("answer");
    client
        .accept_answer(client_sid, &answer, t0)
        .expect("accept");

    // Mount client into TransportMux and pre-register outbound session without delivering UDP packets.
    let wrapped = ClientAsDriver::new(client);
    let local_sid = wrapped.session_id();
    let mut mux = TransportMux::new();
    let drv_idx = mux.mount(wrapped);
    let mux_sid: SessionId = mux
        .register_outbound_session_for(drv_idx, local_sid)
        .unwrap();

    let mut events = Vec::new();
    let _ = mux.poll(
        Timestamp::from_micros(5_000 + 250_000),
        &mut events,
        PollBudget::default(),
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            TransportEvent::Disconnected {
                session,
                reason: DisconnectReason::TimedOut,
            } if *session == mux_sid
        )),
        "stalled handshake must time out cleanly via TransportMux, got: {events:?}"
    );
}

#[test]
fn webrtc_sdp_max_message_size_deducts_ordered_overhead_and_config_gates_handshake_capacity() {
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_301);
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_302);

    // P2-15: max_pending_events < 4 rejected upfront.
    let bad_ev_cfg = WebRtcConfig {
        max_pending_events: 1,
        ..WebRtcConfig::default()
    };
    assert!(
        WebRtcServerDriver::new(bad_ev_cfg, server_addr, PrefixTokenAuth { next_peer: 1 }).is_err()
    );

    // P2-16: client auth_payload larger than sctp_max_buffered_amount - 11 rejected upfront.
    let tiny_buf_cfg = WebRtcConfig {
        max_reliable_message: 1024,
        max_unreliable_payload: 1000,
        sctp_max_buffered_amount: 1040,
        ..WebRtcConfig::default()
    };
    assert!(WebRtcClientDriver::new(tiny_buf_cfg, client_addr, vec![0x42; 2048]).is_err());

    // P1-12: Both sides configure 64 KiB; strip `a=max-message-size:` from SDP to emulate a
    // browser advertising RFC 8841 default 65536 B -> negotiated limit must deduct 1-byte ordered
    // framing overhead (65535 B) so max-size ReliableOrdered transfers succeed end-to-end!
    let cfg_64k = WebRtcConfig {
        max_reliable_message: 65_536,
        max_unreliable_payload: 1150,
        sctp_max_buffered_amount: 256 * 1024,
        ..WebRtcConfig::default()
    };
    let mut server = WebRtcServerDriver::new(
        cfg_64k.clone(),
        server_addr,
        PrefixTokenAuth { next_peer: 1 },
    )
    .unwrap();
    let mut client =
        WebRtcClientDriver::new(cfg_64k, client_addr, b"WEBRTC-OK:64k".to_vec()).unwrap();

    let mut now = Timestamp::from_micros(1_000);
    let (client_sid, offer_sdp) = client.create_offer(now).unwrap();
    let stripped_offer: String = offer_sdp
        .lines()
        .filter(|l| !l.trim_start().starts_with("a=max-message-size:"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    let (server_sid, answer_sdp) = server.accept_offer(&stripped_offer, now).unwrap();
    let stripped_answer: String = answer_sdp
        .lines()
        .filter(|l| !l.trim_start().starts_with("a=max-message-size:"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    client
        .accept_answer(client_sid, &stripped_answer, now)
        .unwrap();

    let mut server_events = Vec::new();
    let mut client_events = Vec::new();
    for _ in 0..200 {
        pump_pair(
            &mut server,
            &mut client,
            now,
            &mut server_events,
            &mut client_events,
        );
        if client.payload_limits().is_some() && server.payload_limits(server_sid).is_some() {
            break;
        }
        now = Timestamp::from_micros(now.as_micros() + 10_000);
    }

    let limits = client.payload_limits().expect("connected limits");
    assert_eq!(limits.max_reliable_message, 65_535);
    assert_eq!(server.payload_limits(server_sid), Some(limits));

    // Verify P2-14: WebRTC telemetry reports buffered bytes only in `queued_bytes` (`unacked_bytes: None`).
    let tele = client.telemetry(now).expect("telemetry");
    for lane in &tele.lanes {
        assert_eq!(lane.unacked_bytes, None);
    }

    // Sending exact negotiated max (65535 bytes) over ReliableOrdered succeeds (65536 on wire)!
    let max_ord_payload = vec![0x5A; 65_535];
    client
        .try_send(
            OutboundMessage::reliable_ordered(max_ord_payload.clone()),
            now,
        )
        .expect("exact negotiated max ReliableOrdered must succeed");

    server_events.clear();
    client_events.clear();
    for _ in 0..80 {
        pump_pair(
            &mut server,
            &mut client,
            now,
            &mut server_events,
            &mut client_events,
        );
        now = Timestamp::from_micros(now.as_micros() + 10_000);
    }
    assert!(
        server_events.iter().any(|e| matches!(
            e,
            TransportEvent::Message(m)
                if m.lane == Lane::ReliableOrdered && m.payload == max_ord_payload
        )),
        "65535B ReliableOrdered payload must arrive intact over RFC 8841 64KiB SCTP default"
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
        use reelback_webrtc::protocol::*;
        let frame = encode_handshake_reject(403, &input);
        let decoded = decode_ordered_frame(&frame, 512).unwrap();
        let expected = &input[..input.floor_char_boundary(256)];
        assert!(
            matches!(decoded,OrderedFrame::HandshakeResp(HandshakeResponse::Rejected{reason,reason_code:403}) if reason==expected)
        );
    }
    use reelback_webrtc::protocol::*;
    let mut oversized = encode_handshake_reject(403, &"x".repeat(256));
    oversized.push(1);
    assert!(decode_ordered_frame(&oversized, 512).is_err());
}

#[test]
fn udp_pump_sets_nonblocking_before_reading_an_empty_socket() {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let mut server = WebRtcServerDriver::new(
        WebRtcConfig::default(),
        socket.local_addr().unwrap(),
        PrefixTokenAuth { next_peer: 1 },
    )
    .unwrap();
    server.pump_udp_socket(&socket, Timestamp::ZERO).unwrap();
    assert_eq!(
        socket.recv_from(&mut [0; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn webrtc_dtls_flight_loss_recovers_and_mid_session_nat_rebind_survives_without_spoof_hijack() {
    // str0m #1176 and #1031. Only the current NAT mapping can receive replies.
    let local = SocketAddr::from(([127, 0, 0, 1], 35001));
    let original = SocketAddr::from(([127, 0, 0, 1], 35002));
    let rebound = SocketAddr::from(([127, 0, 0, 1], 35003));
    let spoof = SocketAddr::from(([127, 0, 0, 1], 35004));
    let mut server =
        WebRtcServerDriver::new(Default::default(), local, PrefixTokenAuth { next_peer: 1 })
            .unwrap();
    let mut client =
        WebRtcClientDriver::new(Default::default(), original, b"WEBRTC-OK:rebind".to_vec())
            .unwrap();
    let (cid, offer) = client.create_offer(Timestamp::ZERO).unwrap();
    let (sid, answer) = server.accept_offer(&offer, Timestamp::ZERO).unwrap();
    client.accept_answer(cid, &answer, Timestamp::ZERO).unwrap();
    let mut dropped = false;
    let mut mapping = original;
    let mut sent = false;
    let (mut se, mut ce) = (vec![], vec![]);
    for tick in 0..1600 {
        let now = Timestamp::from_millis(tick * 10);
        let _ = server.poll(now, &mut se, PollBudget::default());
        let _ = client.poll_client(now, &mut ce, PollBudget::default());
        if mapping == original
            && server.capabilities(sid).is_some()
            && client.capabilities().is_some()
        {
            assert!(dropped);
            mapping = rebound;
            assert!(!server.handle_datagram(spoof, local, &[0; 32], now).unwrap());
        }
        while let Some(p) = client.poll_transmit() {
            if !dropped && p.payload.first() == Some(&22) {
                dropped = true;
                continue;
            }
            server
                .handle_datagram(mapping, local, &p.payload, now)
                .unwrap();
        }
        while let Some(p) = server.poll_transmit() {
            assert_ne!(p.destination, spoof);
            if p.destination != mapping {
                continue;
            }
            client
                .handle_datagram(local, original, &p.payload, now)
                .unwrap();
            if mapping == rebound && !sent {
                server
                    .try_send(sid, OutboundMessage::reliable_ordered(vec![42]), now)
                    .unwrap();
                client
                    .try_send(OutboundMessage::reliable_ordered(vec![7]), now)
                    .unwrap();
                sent = true;
            }
        }
        assert!(
            !se.iter()
                .any(|ev| matches!(ev, TransportEvent::Disconnected { .. }))
                && !ce
                    .iter()
                    .any(|ev| matches!(ev, ClientTransportEvent::Disconnected { .. })),
            "{se:?} {ce:?}"
        );
        if ce
            .iter()
            .any(|e| matches!(e, ClientTransportEvent::Message { payload, .. } if payload == &[42]))
            && se
                .iter()
                .any(|e| matches!(e, TransportEvent::Message(m) if m.payload == [7]))
        {
            return;
        }
    }
    panic!("ICE route did not recover: dropped={dropped} sent={sent} {se:?} {ce:?}");
}

#[test]
fn webrtc_empty_messages_survive_all_six_data_channels() {
    // str0m #1143. Empty data and a one-byte zero must stay distinguishable.
    let mut server = WebRtcServerDriver::new(
        Default::default(),
        SocketAddr::from(([127, 0, 0, 1], 35011)),
        PrefixTokenAuth { next_peer: 1 },
    )
    .unwrap();
    let mut client = WebRtcClientDriver::new(
        Default::default(),
        SocketAddr::from(([127, 0, 0, 1], 35012)),
        b"WEBRTC-OK:empty".to_vec(),
    )
    .unwrap();
    let (cid, offer) = client.create_offer(Timestamp::ZERO).unwrap();
    let (_, answer) = server.accept_offer(&offer, Timestamp::ZERO).unwrap();
    client.accept_answer(cid, &answer, Timestamp::ZERO).unwrap();
    let (mut se, mut ce) = (vec![], vec![]);
    let mut sent = false;
    for i in 0..300 {
        pump_pair(
            &mut server,
            &mut client,
            Timestamp::from_millis(i * 10),
            &mut se,
            &mut ce,
        );
        if !sent && client.capabilities().is_some() {
            for payload in [vec![], vec![0]] {
                for lane in Lane::ALL {
                    let msg = OutboundMessage {
                        lane,
                        payload: payload.clone().into(),
                        deadline: None,
                    };
                    client.try_send(msg, Timestamp::ZERO).unwrap();
                }
            }
            sent = true;
        }
        if se
            .iter()
            .filter(|e| matches!(e, TransportEvent::Message(_)))
            .count()
            == 12
        {
            break;
        }
    }
    for lane in Lane::ALL {
        assert!(
            se.iter().any(
                |ev| matches!(ev,TransportEvent::Message(m) if m.lane==lane && m.payload==[0])
            )
        );
        assert!(
            se.iter().any(
                |ev| matches!(ev,TransportEvent::Message(m) if m.lane==lane && m.payload.is_empty())
            ),
            "{lane:?} {se:?}"
        );
    }
}

#[test]
fn fast_deadlines_obey_the_same_sctp_buffer_limit() {
    let cfg = WebRtcConfig {
        max_reliable_message: 2048,
        max_unreliable_payload: 1024,
        sctp_max_buffered_amount: 4096,
        ..Default::default()
    };
    let mut server = WebRtcServerDriver::new(
        cfg.clone(),
        SocketAddr::from(([127, 0, 0, 1], 35021)),
        PrefixTokenAuth { next_peer: 1 },
    )
    .unwrap();
    let mut client = WebRtcClientDriver::new(
        cfg,
        SocketAddr::from(([127, 0, 0, 1], 35022)),
        b"WEBRTC-OK:pressure".to_vec(),
    )
    .unwrap();
    let mut now = Timestamp::ZERO;
    let (sid, offer) = client.create_offer(now).unwrap();
    let (_, answer) = server.accept_offer(&offer, now).unwrap();
    client.accept_answer(sid, &answer, now).unwrap();
    for _ in 0..200 {
        pump_pair(&mut server, &mut client, now, &mut vec![], &mut vec![]);
        if client.capabilities().is_some() {
            break;
        }
        now = now.saturating_add_micros(10_000);
    }
    assert!(client.capabilities().is_some());
    // Withhold peer ACKs but keep the UDP queue empty. Only SCTP can block.
    let fast = |deadline| OutboundMessage::fast_input(vec![42; 1024], deadline);
    for n in 0..64 {
        let msg = fast((n % 2 == 0).then_some(now));
        let result = client.try_send(msg, now);
        client.drain_transmits(&mut Vec::new());
        if let Err(rejected) = result {
            assert!(n > 0);
            assert_eq!(rejected.error, SendError::WouldBlock);
            for deadline in [Some(now), None] {
                let msg = fast(deadline);
                let rejected = client.try_send(msg.clone(), now).unwrap_err();
                assert_eq!(rejected.error, SendError::WouldBlock);
                assert_eq!(rejected.message, msg);
            }
            return;
        }
    }
    panic!("SCTP did not apply backpressure with ACKs withheld");
}

fn edge_pair(
    config: WebRtcConfig,
) -> (
    WebRtcServerDriver,
    WebRtcClientDriver,
    SessionId,
    SessionId,
    Timestamp,
) {
    let mut server = WebRtcServerDriver::new(
        config.clone(),
        SocketAddr::from(([127, 0, 0, 1], 35031)),
        PrefixTokenAuth { next_peer: 1 },
    )
    .unwrap();
    let mut client = WebRtcClientDriver::new(
        config,
        SocketAddr::from(([127, 0, 0, 1], 35032)),
        b"WEBRTC-OK:edge".to_vec(),
    )
    .unwrap();
    let (cid, offer) = client.create_offer(Timestamp::ZERO).unwrap();
    let (sid, answer) = server.accept_offer(&offer, Timestamp::ZERO).unwrap();
    client.accept_answer(cid, &answer, Timestamp::ZERO).unwrap();
    for tick in 0..200 {
        let now = Timestamp::from_millis(tick * 10);
        pump_pair(&mut server, &mut client, now, &mut vec![], &mut vec![]);
        if client.capabilities().is_some() {
            return (server, client, sid, cid, now);
        }
    }
    panic!("data channels did not open");
}

#[test]
fn gameplay_bypasses_a_missing_structural_sctp_packet() {
    let (mut server, mut client, _, _, now) = edge_pair(WebRtcConfig {
        stats_interval_ms: 0,
        ..Default::default()
    });
    client
        .try_send(OutboundMessage::reliable_ordered(vec![11]), now)
        .unwrap();
    let mut held = vec![];
    client.drain_transmits(&mut held);
    assert!(!held.is_empty());
    client
        .try_send(
            OutboundMessage {
                lane: Lane::ReliableOrderedGameplay,
                payload: vec![12].into(),
                deadline: None,
            },
            now,
        )
        .unwrap();
    let mut se = vec![];
    while let Some(d) = client.poll_transmit() {
        server
            .handle_datagram(d.source, d.destination, &d.payload, now)
            .unwrap();
    }
    let _ = server.poll(now, &mut se, PollBudget::default());
    assert!(
        matches!(se.as_slice(),[TransportEvent::Message(m)] if m.lane==Lane::ReliableOrderedGameplay && m.payload==[12]),
        "{se:?}"
    );
    for d in held {
        server
            .handle_datagram(d.source, d.destination, &d.payload, now)
            .unwrap();
    }
    let _ = server.poll(now, &mut se, PollBudget::default());
    assert!(
        matches!(se.last(),Some(TransportEvent::Message(m)) if m.lane==Lane::ReliableOrdered && m.payload==[11])
    );
}

#[test]
fn snapshot_pressure_preserves_input_and_control_capacity() {
    for udp in [false, true] {
        let (_, mut client, _, _, now) = edge_pair(WebRtcConfig {
            max_outbound_datagrams: if udp { 16 } else { 2048 },
            max_reliable_message: 2048,
            max_unreliable_payload: 1024,
            sctp_max_buffered_amount: if udp { 65536 } else { 4096 },
            stats_interval_ms: 0,
            ..Default::default()
        });
        for _ in 0..16 {
            client
                .try_send(OutboundMessage::fast_snapshot(vec![1; 512], None), now)
                .unwrap();
            if !udp {
                client.drain_transmits(&mut vec![]);
            }
        }
        let telemetry = client.telemetry(now).unwrap();
        let q = telemetry.lanes[Lane::UnreliableLatest.index()];
        assert!(telemetry.application_drops > 0, "{telemetry:?}");
        assert_eq!(q.queued_bytes, q.queued_messages * 512);
        assert_eq!(q.queued_messages as u64 + telemetry.application_drops, 16);
        client
            .try_send(OutboundMessage::fast_input(vec![2; 128], None), now)
            .unwrap();
        client
            .try_send(OutboundMessage::reliable_ordered(vec![3; 128]), now)
            .unwrap();
    }
}

#[test]
fn data_channel_feedback_measures_delivered_payload_and_probe_loss() {
    let (mut server, mut client, _, _, mut now) = edge_pair(WebRtcConfig {
        stats_interval_ms: 50,
        ..Default::default()
    });
    for i in 0..40 {
        now = now.saturating_add_micros(10_000);
        if i % 4 == 0 {
            client
                .try_send(OutboundMessage::fast_input(vec![3; 100], None), now)
                .unwrap();
        }
        let _ = client.poll_client(now, &mut vec![], PollBudget::default());
        while let Some(d) = client.poll_transmit() {
            server
                .handle_datagram(d.source, d.destination, &d.payload, now)
                .unwrap();
        }
        let _ = server.poll(now, &mut vec![], PollBudget::default());
        now = now.saturating_add_micros(5_000);
        while let Some(d) = server.poll_transmit() {
            client
                .handle_datagram(d.source, d.destination, &d.payload, now)
                .unwrap();
        }
    }
    let t = client.telemetry(now).unwrap();
    assert!(t.smoothed_rtt_us.is_some_and(|r| r > 0), "{t:?}");
    assert!(t.jitter_us.is_some());
    assert!(t.queue_delay_us.is_some());
    assert_eq!(t.packet_loss_ppm, Some(0));
    assert!(t.acked_bandwidth_bps.is_some_and(|b| b > 0), "{t:?}");
    assert_eq!(t.estimated_bandwidth_bps, None);
    assert_eq!(t.tx_bytes, 1000);
    assert!(t.lanes.iter().all(|l| l.software_retransmits == 0));
    for _ in 0..16 {
        now = now.saturating_add_micros(50_000);
        let _ = client.poll_client(now, &mut vec![], PollBudget::default());
        client.drain_transmits(&mut vec![]);
    }
    assert!(client.telemetry(now).unwrap().max_consecutive_lost_run >= 2);
    assert!(
        client
            .telemetry(now)
            .unwrap()
            .packet_loss_ppm
            .is_some_and(|p| p > 0)
    );
}

#[test]
fn trickle_signaling_and_deferred_auth_through_client_and_server_traits() {
    use reelback_core::{ClientTransportEvent, ServerTransport};
    use reelback_webrtc::{IceServerConfig, SignalingMessage, WebRtcError};
    for accept in [false, true] {
        let ice = IceServerConfig {
            urls: vec!["turn:example.test".into()],
            username: Some("guest".into()),
            credential: Some("private".into()),
        };
        let cfg = WebRtcConfig {
            ice_servers: vec![ice.clone()],
            ..Default::default()
        };
        let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let mut server = WebRtcServerDriver::new_deferred_auth(cfg.clone(), addr(35041)).unwrap();
        let mut client = WebRtcClientDriver::new(cfg, addr(35042), vec![4, 5]).unwrap();
        assert_eq!(client.ice_servers(), &[ice]);
        let (cid, offer) = client.create_offer(Timestamp::ZERO).unwrap();
        assert!(matches!(
            client.create_offer(Timestamp::ZERO),
            Err(WebRtcError::SessionLimitReached)
        ));
        let SignalingMessage::OfferSdp(offer) = SignalingMessage::offer(offer) else {
            panic!()
        };
        let (sid, answer) = server.accept_offer(&offer, Timestamp::ZERO).unwrap();
        let SignalingMessage::AnswerSdp(answer) = SignalingMessage::answer(answer) else {
            panic!()
        };
        client.accept_answer(cid, &answer, Timestamp::ZERO).unwrap();
        client.add_local_candidate(cid, addr(35043)).unwrap();
        server.add_local_candidate(sid, addr(35044)).unwrap();
        assert_eq!(client.local_candidates(cid).unwrap().len(), 2);
        let SignalingMessage::IceCandidate { candidate, .. } = SignalingMessage::ice_candidate(
            client
                .local_candidates(cid)
                .unwrap()
                .last()
                .unwrap()
                .clone(),
        ) else {
            panic!()
        };
        server.add_remote_candidate(sid, &candidate).unwrap();
        client
            .add_remote_candidate(cid, server.local_candidates(sid).unwrap().last().unwrap())
            .unwrap();
        assert!(matches!(
            client.add_remote_candidate(cid, "invalid"),
            Err(WebRtcError::InvalidCandidate(_))
        ));
        let mut ce = vec![];
        let mut se = vec![];
        let mut decided = false;
        for tick in 0..300 {
            let now = Timestamp::from_millis(tick * 10);
            let _ = reelback_core::ClientTransport::poll_client(
                &mut client,
                now,
                &mut ce,
                PollBudget::default(),
            );
            let _ = server.poll(now, &mut se, PollBudget::default());
            while let Some(d) = client.poll_transmit() {
                server
                    .handle_datagram(d.source, d.destination, &d.payload, now)
                    .unwrap();
            }
            while let Some(d) = server.poll_transmit() {
                client
                    .handle_datagram(d.source, d.destination, &d.payload, now)
                    .unwrap();
            }
            let mut requests = vec![];
            server.poll_auth_requests(&mut requests);
            server.poll_auth_requests(&mut requests);
            if let Some(req) = requests.first() {
                assert!(!decided);
                decided = true;
                assert_eq!(requests.len(), 1);
                assert_eq!(&*req.payload, &[4, 5]);
                assert_eq!(server.active_session_count(), 0);
                assert!(server.peer_id(sid).is_none());
                server.complete_auth(req.id, if accept { Ok(PeerId(27)) } else { Err(403) });
                server.complete_auth(req.id, Ok(PeerId(100)));
            }
            if !ce.is_empty() && !se.is_empty() {
                break;
            }
        }
        assert!(decided);
        assert_eq!(server.active_session_count(), usize::from(accept));
        if accept {
            assert_eq!(ServerTransport::peer_id(&server, sid), Some(PeerId(27)));
            assert!(matches!(
                ce.as_slice(),
                [ClientTransportEvent::Connected { .. }]
            ));
        } else {
            assert!(matches!(
                ce.as_slice(),
                [ClientTransportEvent::Disconnected {
                    reason: DisconnectReason::AuthRejected(
                        reelback_core::AuthRejectReason::Custom(403)
                    )
                }]
            ));
            assert!(matches!(
                se.as_slice(),
                [TransportEvent::Disconnected {
                    reason: DisconnectReason::AuthRejected(
                        reelback_core::AuthRejectReason::Custom(403)
                    ),
                    ..
                }]
            ));
        }
    }
}

#[test]
fn first_negotiated_snapshot_fits_a_minimal_association() {
    let (mut server, mut client, _, _, now) = edge_pair(WebRtcConfig {
        max_reliable_message: 1024,
        max_unreliable_payload: 1024,
        sctp_max_buffered_amount: 1040,
        stats_interval_ms: 0,
        ..Default::default()
    });
    let now = now.saturating_add_micros(500_000);
    pump_pair(&mut server, &mut client, now, &mut vec![], &mut vec![]);
    client
        .try_send(OutboundMessage::fast_snapshot(vec![42; 1024], None), now)
        .unwrap();
    let mut se = vec![];
    pump_pair(&mut server, &mut client, now, &mut se, &mut vec![]);
    assert!(
        matches!(se.as_slice(),[TransportEvent::Message(m)] if m.lane==Lane::UnreliableLatest && m.payload.len()==1024)
    );
}

#[test]
fn deferred_decisions_use_live_poll_time() {
    for mode in [0, 1, 2] {
        use reelback_core::ServerTransport;
        let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let mut server =
            WebRtcServerDriver::new_deferred_auth(Default::default(), addr(35051)).unwrap();
        let mut client =
            WebRtcClientDriver::new(Default::default(), addr(35052), vec![42]).unwrap();
        let (cid, offer) = client.create_offer(Timestamp::ZERO).unwrap();
        let (sid, answer) = server.accept_offer(&offer, Timestamp::ZERO).unwrap();
        client.accept_answer(cid, &answer, Timestamp::ZERO).unwrap();
        let mut requests = vec![];
        let mut events = vec![];
        for i in 0..200 {
            pump_pair(
                &mut server,
                &mut client,
                Timestamp::from_millis(i * 10),
                &mut events,
                &mut vec![],
            );
            server.poll_auth_requests(&mut requests);
            if !requests.is_empty() {
                break;
            }
        }
        assert_eq!(requests.len(), 1);
        let id = requests[0].id;
        if mode == 2 {
            server.complete_auth(id, Err(419));
            let live = Timestamp::from_millis(5000);
            let _ = server.poll(live, &mut events, PollBudget::default());
            assert_eq!(server.session_count(), 1);
            let _ = server.poll(
                live.saturating_add_micros(249_999),
                &mut events,
                PollBudget::default(),
            );
            assert_eq!(server.session_count(), 1);
            let mut ce = vec![];
            pump_pair(
                &mut server,
                &mut client,
                live.saturating_add_micros(250_000),
                &mut events,
                &mut ce,
            );
            assert!(matches!(
                ce.as_slice(),
                [ClientTransportEvent::Disconnected {
                    reason: DisconnectReason::AuthRejected(
                        reelback_core::AuthRejectReason::Custom(419)
                    )
                }]
            ));
            assert_eq!(server.session_count(), 0);
            continue;
        }
        if mode == 0 {
            server.complete_auth(id, Ok(PeerId(42)));
        }
        let _ = server.poll(
            Timestamp::from_millis(10_000),
            &mut events,
            PollBudget::default(),
        );
        server.complete_auth(requests[0].id, Ok(PeerId(42)));
        assert_eq!(server.peer_id(sid), None);
        assert_eq!(server.session_count(), 0);
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::TimedOut,
                ..
            }]
        ));
    }
}

#[test]
fn server_rejections_survive_admission_and_post_connect_close() {
    for reason in [
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(503)),
        DisconnectReason::ServerFull,
    ] {
        let (mut server, mut client, sid, _, now) = edge_pair(Default::default());
        server.disconnect(sid, reason);
        let mut ce = vec![];
        let mut se = vec![];
        for tick in 0..40 {
            pump_pair(
                &mut server,
                &mut client,
                now.saturating_add_micros(tick * 10_000),
                &mut se,
                &mut ce,
            );
        }
        assert!(
            matches!(ce.as_slice(),[ClientTransportEvent::Disconnected{reason:r}] if *r==reason),
            "{ce:?}"
        );
        assert!(matches!(se.as_slice(),[TransportEvent::Disconnected{reason:r,..}] if *r==reason));
    }
    let (mut server, _first, _, _, now) = edge_pair(WebRtcConfig {
        max_sessions: 1,
        ..Default::default()
    });
    let mut second = WebRtcClientDriver::new(
        Default::default(),
        SocketAddr::from(([127, 0, 0, 1], 35039)),
        vec![],
    )
    .unwrap();
    let (cid, offer) = second.create_offer(now).unwrap();
    let (_, answer) = server.accept_offer(&offer, now).unwrap();
    second.accept_answer(cid, &answer, now).unwrap();
    let mut ce = vec![];
    for tick in 0..200 {
        pump_pair(
            &mut server,
            &mut second,
            now.saturating_add_micros(tick * 10_000),
            &mut vec![],
            &mut ce,
        );
        if !ce.is_empty() {
            break;
        }
    }
    assert!(
        matches!(
            ce.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::ServerFull
            }]
        ),
        "{ce:?}"
    );
}

#[test]
fn candidate_sockets_preserve_source_and_use_surviving_path() {
    use std::net::UdpSocket;
    let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (server_socket, primary, backup) = (bind(), bind(), bind());
    let mut server = WebRtcServerDriver::new(
        Default::default(),
        server_socket.local_addr().unwrap(),
        PrefixTokenAuth { next_peer: 1 },
    )
    .unwrap();
    let mut client = WebRtcClientDriver::new(
        Default::default(),
        primary.local_addr().unwrap(),
        b"WEBRTC-OK:backup".to_vec(),
    )
    .unwrap();
    let (cid, offer) = client.create_offer(Timestamp::ZERO).unwrap();
    let (sid, answer) = server.accept_offer(&offer, Timestamp::ZERO).unwrap();
    client.accept_answer(cid, &answer, Timestamp::ZERO).unwrap();
    // Establish the initial path and deliver data before disabling it.
    let mut initial = vec![];
    for tick in 0..200 {
        let now = Timestamp::from_millis(tick * 10);
        pump_pair(&mut server, &mut client, now, &mut initial, &mut vec![]);
        if client.capabilities().is_some() {
            client
                .try_send(OutboundMessage::reliable_ordered(vec![41]), now)
                .unwrap();
            pump_pair(&mut server, &mut client, now, &mut initial, &mut vec![]);
            break;
        }
    }
    assert!(
        initial
            .iter()
            .any(|ev| matches!(ev,TransportEvent::Message(m) if m.payload==[41]))
    );
    client
        .add_local_candidate(cid, backup.local_addr().unwrap())
        .unwrap();
    server
        .add_remote_candidate(sid, client.local_candidates(cid).unwrap().last().unwrap())
        .unwrap();
    // Only pump the disabled path through the OS. Route the backup in memory so this
    // test also works in environments that discard loopback UDP packets.
    let mut received = vec![];
    let mut sent = false;
    let mut retained = false;
    for tick in 200..4000 {
        let now = Timestamp::from_millis(tick * 10);
        let _ = client.poll_client(now, &mut vec![], PollBudget::default());
        client.pump_udp_sockets(&[&primary], now).unwrap();
        while let Some(d) = client.poll_transmit() {
            assert_eq!(d.source, backup.local_addr().unwrap());
            retained = true;
            server
                .handle_datagram(d.source, d.destination, &d.payload, now)
                .unwrap();
        }
        let _ = server.poll(now, &mut received, PollBudget::default());
        while let Some(d) = server.poll_transmit() {
            if d.destination == backup.local_addr().unwrap() {
                client
                    .handle_datagram(d.source, d.destination, &d.payload, now)
                    .unwrap();
            }
        }
        if !sent && tick >= 1600 && client.capabilities().is_some() {
            client
                .try_send(OutboundMessage::reliable_ordered(vec![42]), now)
                .unwrap();
            sent = true;
        }
        if received
            .iter()
            .any(|ev| matches!(ev,TransportEvent::Message(m) if m.payload==[42]))
        {
            assert!(retained);
            return;
        }
    }
    panic!("backup candidate failed: {received:?}");
}

#[test]
fn capacity_rejection_does_not_consume_a_freed_normal_slot() {
    use reelback_webrtc::WebRtcError;
    let (mut server, _first, first_id, _, now) = edge_pair(WebRtcConfig {
        max_sessions: 1,
        ..Default::default()
    });
    let new_client = |port| {
        WebRtcClientDriver::new(
            Default::default(),
            SocketAddr::from(([127, 0, 0, 1], port)),
            b"WEBRTC-OK:next".to_vec(),
        )
        .unwrap()
    };
    let mut second = new_client(35132);
    let (_, offer) = second.create_offer(now).unwrap();
    let _ = server.accept_offer(&offer, now).unwrap();
    let mut third = new_client(35133);
    let (cid, offer) = third.create_offer(now).unwrap();
    assert!(matches!(
        server.accept_offer(&offer, now),
        Err(WebRtcError::SessionLimitReached)
    ));
    server.disconnect(first_id, DisconnectReason::LocalClose(0));
    let (sid, answer) = server.accept_offer(&offer, now).unwrap();
    third.accept_answer(cid, &answer, now).unwrap();
    let mut events = vec![];
    for tick in 0..200 {
        pump_pair(
            &mut server,
            &mut third,
            now.saturating_add_micros(tick * 10_000),
            &mut vec![],
            &mut events,
        );
        if !events.is_empty() {
            break;
        }
    }
    assert!(
        matches!(events.as_slice(), [ClientTransportEvent::Connected { .. }]),
        "{events:?}"
    );
    assert!(server.peer_id(sid).is_some());
    assert_eq!(server.session_count(), 2);
    server.close_all_sessions(DisconnectReason::LocalClose(7));
    assert_eq!(server.session_count(), 0);
    let mut se = vec![];
    let _ = server.poll(
        now.saturating_add_micros(3_000_000),
        &mut se,
        PollBudget::default(),
    );
    assert_eq!(se.len(), 2);
    assert!(se.iter().all(|e| matches!(
        e,
        TransportEvent::Disconnected {
            reason: DisconnectReason::LocalClose(7),
            ..
        }
    )));
}

#[test]
fn sctp_backpressure_retries_ordered_rejection_across_polls() {
    let (mut server, mut client, sid, _, now) = edge_pair(WebRtcConfig {
        max_reliable_message: 1024,
        max_unreliable_payload: 1024,
        sctp_max_buffered_amount: 1040,
        stats_interval_ms: 0,
        ..Default::default()
    });
    let now = now.saturating_add_micros(500_000);
    pump_pair(&mut server, &mut client, now, &mut vec![], &mut vec![]);
    server
        .try_send(sid, OutboundMessage::reliable_ordered(vec![5; 1024]), now)
        .unwrap();
    server.disconnect(
        sid,
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
    );
    let mut se = vec![];
    let mut ce = vec![];
    let _ = server.poll(now, &mut se, PollBudget::default());
    assert!(se.is_empty());
    let later = now.saturating_add_micros(300_000);
    let _ = server.poll(later, &mut se, PollBudget::default());
    assert!(se.is_empty(), "{se:?}");
    for tick in 0..100 {
        pump_pair(
            &mut server,
            &mut client,
            later.saturating_add_micros(tick * 10_000),
            &mut se,
            &mut ce,
        );
    }
    assert!(
        matches!(ce.as_slice(),[ClientTransportEvent::Message{lane:Lane::ReliableOrdered,payload,..},ClientTransportEvent::Disconnected{reason:DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403))}] if payload.as_slice()==[5;1024]),
        "{ce:?}"
    );
    assert!(matches!(
        se.as_slice(),
        [TransportEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
            ..
        }]
    ));
}

#[test]
fn zero_loss_probe_rates_and_first_idle_burst_goodput() {
    for stats_interval_ms in [20, 49, 50, 100] {
        let (mut server, mut client, sid, _, mut now) = edge_pair(WebRtcConfig {
            stats_interval_ms,
            ..Default::default()
        });
        client
            .try_send(OutboundMessage::fast_input(vec![7; 100], None), now)
            .unwrap();
        server
            .try_send(sid, OutboundMessage::fast_input(vec![6; 100], None), now)
            .unwrap();
        pump_pair(&mut server, &mut client, now, &mut vec![], &mut vec![]);
        for _ in 0..50 {
            now = now.saturating_add_micros(stats_interval_ms * 1000);
            pump_pair(&mut server, &mut client, now, &mut vec![], &mut vec![]);
        }
        for t in [
            client.telemetry(now).unwrap(),
            server.telemetry(sid, now).unwrap(),
        ] {
            assert_eq!(t.packet_loss_ppm, Some(0), "{stats_interval_ms} ms");
            assert_eq!(t.max_consecutive_lost_run, 0);
            assert!(
                t.acked_bandwidth_bps.is_some_and(|bps| bps > 0),
                "{stats_interval_ms} ms {t:?}"
            );
        }
    }
}

#[test]
fn close_all_sessions_retires_pending_reject_and_connected_webrtc_sessions() {
    let (mut server, _client, sid, _, now) = edge_pair(WebRtcConfig {
        max_reliable_message: 1024,
        max_unreliable_payload: 1024,
        sctp_max_buffered_amount: 1040,
        stats_interval_ms: 0,
        ..Default::default()
    });
    // Fill SCTP buffer then trigger post-connect rejection so session enters PendingReject!
    server
        .try_send(sid, OutboundMessage::reliable_ordered(vec![5; 1024]), now)
        .unwrap();
    server.disconnect(
        sid,
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
    );
    assert_eq!(server.session_count(), 1);
    // Unconditional close_all_sessions MUST tear down PendingReject cleanly!
    server.close_all_sessions(DisconnectReason::LocalClose(7));
    assert_eq!(server.session_count(), 0);

    // Also verify close_all_sessions(ServerFull) tears down a Connected session immediately!
    let (mut srv2, _cli2, _, _, _) = edge_pair(WebRtcConfig {
        stats_interval_ms: 0,
        ..Default::default()
    });
    assert_eq!(srv2.session_count(), 1);
    srv2.close_all_sessions(DisconnectReason::ServerFull);
    assert_eq!(srv2.session_count(), 0);
}
