//! Oracle tests for `reelback-webtransport-web` (ADR-0003):
//! - Byte-for-byte wire framing parity with `reelback-webtransport-native`.
//! - Embedded zero-COOP/COEP Dedicated Web Worker script static invariants (`allowPooling: false`,
//!   `Transferable` `ArrayBuffer` `postMessage`, zero `SharedArrayBuffer`, fixed `2..=4` bulk pool).
//! - Background-tab `VisibilityResilienceController` keepalive shedding & foreground `HardResync`.
//! - Full `ClientTransport` Sans-IO contract (ownership-preserving errors, Zero Double-ARQ, RTT).

use reelback_core::{
    BulkCapability, ClientTransport, ClientTransportEvent, DisconnectReason, Lane, OutboundMessage,
    PollBudget, SendError, Timestamp, UnreliableCapability,
};
use reelback_webtransport_web::{
    DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedDatagram, FRAME_TAG_DATA, HandshakeResponse,
    PageVisibility, WORKER_SCRIPT_SOURCE, WebSocketWebConfig, WebSocketWebCore,
    WebTransportWebConfig, WebTransportWebCore, WorkerCommand, WorkerEvent, bulk_role_for_slot,
    decode_datagram, decode_handshake_response, decode_stream_frame, encode_datagram_data,
    encode_handshake_ok, encode_handshake_reject, encode_handshake_request,
    encode_keepalive_datagram, encode_stream_frame,
};

#[test]
fn embedded_worker_script_obeys_zero_coop_coep_and_safari_fixed_pool_invariants() {
    let code_only: String = WORKER_SCRIPT_SOURCE
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");

    // Must NEVER reference SharedArrayBuffer or Atomics in executable code (zero COOP/COEP!).
    assert!(
        !code_only.contains("SharedArrayBuffer") && !code_only.contains("Atomics"),
        "Dedicated Web Worker must not depend on SharedArrayBuffer/Atomics"
    );
    // Must ALWAYS explicitly force `allowPooling: false` (ADR-0003 Safari/Chrome guard).
    assert!(
        code_only.contains("allowPooling: false"),
        "WebTransport worker must explicitly disable connection pooling"
    );
    // Must use Transferable ArrayBuffer postMessage for zero-copy main <-> worker handoff.
    assert!(
        code_only.contains("self.postMessage(msg, transferList)"),
        "worker must transfer ArrayBuffers without cloning"
    );
    // Must match native wire roles `0x01` Ordered + `0x06` Gameplay + `0x02..=0x05` fixed 2..=4 bulk pool.
    assert!(code_only.contains("STREAM_ROLE_ORDERED = 0x01"));
    assert!(code_only.contains("STREAM_ROLE_GAMEPLAY = 0x06"));
    assert!(code_only.contains("STREAM_ROLE_BULK_BASE = 0x02"));
    assert!(code_only.contains("MIN_BULK_STREAMS = 2"));
    assert!(code_only.contains("MAX_BULK_STREAMS = 4"));
    // Must support background-tab visibility, keepalive pings, O(N) chunk reader, MTU sync,
    // reliable RX flow-control credits & tx_ack.
    assert!(code_only.contains("DATAGRAM_TAG_PING = 0x21"));
    assert!(code_only.contains("DATAGRAM_TAG_PONG = 0x22"));
    assert!(code_only.contains("hidden_coalesced"));
    assert!(code_only.contains("hiddenLatestDatagram"));
    assert!(code_only.contains("payload_limits_changed"));
    assert!(code_only.contains("tx_ack"));
    assert!(code_only.contains("rx_credit"));
    assert!(code_only.contains("async readExact("));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn wire_framing_is_byte_for_byte_identical_to_reelback_webtransport_native() {
    use reelback_webtransport_native::protocol as native_proto;

    // 1. Symmetric handshake request parity (bulk pool clamping + client max_reliable_message).
    let web_req = encode_handshake_request(1, 64 * 1024, b"session-jwt-v1").unwrap();
    let nat_req = native_proto::encode_handshake_request(1, 64 * 1024, b"session-jwt-v1").unwrap();
    assert_eq!(web_req, nat_req);

    // Cross-decode web request with native decoder!
    let (tag, body, consumed) = decode_stream_frame(&nat_req, 4096).unwrap();
    assert_eq!(consumed, nat_req.len());
    assert_eq!(tag, native_proto::FRAME_TAG_HANDSHAKE_REQ);
    let parsed_nat = native_proto::decode_handshake_request(body).unwrap();
    assert_eq!(parsed_nat.bulk_streams, 2);
    assert_eq!(parsed_nat.max_reliable_message, 64 * 1024);
    assert_eq!(parsed_nat.auth_payload, b"session-jwt-v1");

    // 2. Handshake OK & Reject parity.
    let web_ok = encode_handshake_ok(3, 256 * 1024).unwrap();
    let nat_ok = native_proto::encode_handshake_ok(3, 256 * 1024).unwrap();
    assert_eq!(web_ok, nat_ok);
    let (ok_tag, ok_body, _) = decode_stream_frame(&nat_ok, 64).unwrap();
    assert_eq!(
        decode_handshake_response(ok_tag, ok_body).unwrap(),
        HandshakeResponse::Accepted {
            version: 1,
            bulk_streams: 3,
            max_reliable_message: 256 * 1024,
        }
    );

    let web_rej = encode_handshake_reject(403, "invalid ticket").unwrap();
    let nat_rej = native_proto::encode_handshake_reject(403, "invalid ticket").unwrap();
    assert_eq!(web_rej, nat_rej);

    // 3. Stream data frame parity.
    let payload = b"baryx-checkpoint-delta-payload";
    let web_data = encode_stream_frame(FRAME_TAG_DATA, payload, 4096).unwrap();
    let nat_data =
        native_proto::encode_stream_frame(native_proto::FRAME_TAG_DATA, payload, 4096).unwrap();
    assert_eq!(web_data, nat_data);

    // 4. Datagram data & keepalive ping/pong parity.
    assert_eq!(
        encode_datagram_data(payload),
        native_proto::encode_datagram_data(payload)
    );
    let web_ping = encode_keepalive_datagram(DATAGRAM_TAG_PING, 0x0123_4567_89AB_CDEF);
    let nat_ping = native_proto::encode_keepalive_datagram(
        native_proto::DATAGRAM_TAG_PING,
        0x0123_4567_89AB_CDEF,
    );
    assert_eq!(web_ping, nat_ping);
    assert_eq!(
        decode_datagram(&nat_ping).unwrap(),
        DecodedDatagram::Ping(0x0123_4567_89AB_CDEF)
    );
    let web_pong = encode_keepalive_datagram(DATAGRAM_TAG_PONG, 99);
    assert_eq!(
        decode_datagram(&web_pong).unwrap(),
        DecodedDatagram::Pong(99)
    );

    // 5. Bulk slot role bytes `0x02..=0x05`.
    for slot in 0..4u8 {
        assert_eq!(
            bulk_role_for_slot(slot),
            native_proto::bulk_role_for_slot(slot)
        );
    }
}

#[test]
fn core_driver_handles_handshake_zero_double_arq_and_background_tab_hard_resync() {
    let cfg = WebTransportWebConfig {
        bulk_stream_pool_size: 4,
        max_reliable_message: 128 * 1024,
        preferred_bulk_chunk: 8 * 1024,
        max_outbound_commands: 2,
        max_pending_events: 4,
        keepalive_interval_ms: 1_000,
        write_stall_timeout_ms: 123,
        handshake_timeout_ms: 731,
        hidden_resync_threshold_us: 1_500_000,
        server_certificate_hashes: vec![[0xAB; 32]],
    };
    let mut core = WebTransportWebCore::connect(
        "https://game.example.com:4433".to_owned(),
        b"web-ticket".to_vec(),
        cfg,
    )
    .unwrap();

    // Initial Connect command enqueued with clamped pool size & cert hashes.
    match core.pop_worker_command().unwrap() {
        WorkerCommand::Connect {
            url,
            bulk_streams,
            handshake_timeout_ms: 731,
            write_stall_timeout_ms: 123,
            server_certificate_hashes,
            auth_payload,
            ..
        } => {
            assert_eq!(url, "https://game.example.com:4433");
            assert_eq!(bulk_streams, 4);
            assert_eq!(auth_payload, b"web-ticket");
            assert_eq!(server_certificate_hashes, vec![[0xAB; 32]]);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // Worker completes handshake and fixed bulk pool setup.
    core.push_worker_event(
        WorkerEvent::Connected {
            bulk_streams: 3,
            max_reliable_message: 128 * 1024,
            max_unreliable_payload: 1180,
            preferred_bulk_chunk: 8 * 1024,
        },
        Timestamp::from_micros(10_000),
    );
    let mut evs = Vec::new();
    let _ = core.poll_client(
        Timestamp::from_micros(10_000),
        &mut evs,
        PollBudget::default(),
    );
    assert_eq!(evs.len(), 1);
    match evs.pop().unwrap() {
        ClientTransportEvent::Connected {
            capabilities,
            limits,
            ..
        } => {
            assert_eq!(capabilities.unreliable, UnreliableCapability::Datagram);
            assert_eq!(capabilities.bulk, BulkCapability::MultiplexedLongStreams);
            assert!(capabilities.obeys_zero_double_arq());
            assert_eq!(capabilities.effective_input_redundancy(3), 3);
            assert_eq!(limits.max_unreliable_payload, 1180);
        }
        other => panic!("unexpected event: {other:?}"),
    }
    assert_eq!(core.negotiated_bulk_streams(), 3);

    // Ownership-preserving TooLarge rejection on Lane 0.
    let big = vec![0x99; 2048];
    let rej = core
        .try_send(
            OutboundMessage::fast_input(big.clone(), None),
            Timestamp::ZERO,
        )
        .unwrap_err();
    assert_eq!(
        rej.error,
        SendError::TooLarge {
            actual: 2048,
            maximum: 1180
        }
    );
    assert_eq!(rej.message.payload, big);

    core.push_worker_event(
        WorkerEvent::RttSample { rtt_us: 24_500 },
        Timestamp::from_micros(20_000),
    );
    // Background tab transition -> sheds replaceable snapshots, preserves inputs, keeps Worker alive.
    core.set_visibility(PageVisibility::Hidden, Timestamp::from_micros(1_000_000));
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::SetVisibility { hidden: true })
    ));

    // Replaceable snapshot is shed cleanly (`application_drops == 1`), no WorkerCommand queued!
    core.try_send(
        OutboundMessage::fast_snapshot(vec![1, 2, 3], None),
        Timestamp::ZERO,
    )
    .unwrap();
    assert!(core.pop_worker_command().is_none());

    // Non-replaceable input is STILL forwarded to the Worker and tracked in-flight until `TxAck`!
    core.try_send(
        OutboundMessage::fast_input(vec![4, 5], None),
        Timestamp::ZERO,
    )
    .unwrap();
    core.try_send(
        OutboundMessage::reliable_ordered(vec![6, 7, 8]),
        Timestamp::ZERO,
    )
    .unwrap();
    // Third in-flight send hits `max_outbound_commands == 2` -> ownership-preserving `WouldBlock`!
    let wb = core
        .try_send(OutboundMessage::fast_input(vec![9], None), Timestamp::ZERO)
        .unwrap_err();
    assert_eq!(wb.error, SendError::WouldBlock);
    assert_eq!(wb.message.payload, vec![9]);

    let tel_inflight = core.telemetry(Timestamp::ZERO).unwrap();
    assert_eq!(
        tel_inflight.lanes[Lane::UnreliableFast.index()].queued_messages,
        1
    );
    assert_eq!(
        tel_inflight.lanes[Lane::UnreliableFast.index()].queued_bytes,
        2
    );
    assert_eq!(
        tel_inflight.lanes[Lane::ReliableOrdered.index()].queued_messages,
        1
    );
    assert_eq!(
        tel_inflight.lanes[Lane::ReliableOrdered.index()].queued_bytes,
        3
    );

    // Worker acknowledges sends: first delivered=true (counts tx_bytes), second delivered=false (dropped, no tx_bytes).
    core.push_worker_event(
        WorkerEvent::TxAck {
            lane: Lane::UnreliableFast,
            bytes: 2,
            delivered: true,
        },
        Timestamp::ZERO,
    );
    core.push_worker_event(
        WorkerEvent::TxAck {
            lane: Lane::ReliableOrdered,
            bytes: 3,
            delivered: false,
        },
        Timestamp::ZERO,
    );
    assert_eq!(core.telemetry(Timestamp::ZERO).unwrap().tx_bytes, 2);
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::Send {
            lane: Lane::UnreliableFast,
            ..
        })
    ));
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::Send {
            lane: Lane::ReliableOrdered,
            ..
        })
    ));

    // Dynamic MTU shrink via `PayloadLimitsChanged`: explicit `0` disables Lane 0 cleanly.
    core.push_worker_event(
        WorkerEvent::PayloadLimitsChanged {
            max_unreliable_payload: 0,
        },
        Timestamp::ZERO,
    );
    assert_eq!(core.payload_limits().unwrap().max_unreliable_payload, 0);
    assert_eq!(core.payload_limits().unwrap().revision, 2);
    assert_eq!(
        core.capabilities().unwrap().unreliable,
        UnreliableCapability::Unsupported
    );
    assert_eq!(
        core.try_send(OutboundMessage::fast_input(vec![1], None), Timestamp::ZERO)
            .unwrap_err()
            .error,
        SendError::UnsupportedLane
    );
    core.push_worker_event(
        WorkerEvent::PayloadLimitsChanged {
            max_unreliable_payload: 900,
        },
        Timestamp::ZERO,
    );
    assert_eq!(core.payload_limits().unwrap().max_unreliable_payload, 900);
    assert_eq!(core.payload_limits().unwrap().revision, 3);
    assert_eq!(
        core.capabilities().unwrap().unreliable,
        UnreliableCapability::Datagram
    );

    // A background sample must not overwrite the last visible RTT.
    core.push_worker_event(
        WorkerEvent::RttSample { rtt_us: 200_000 },
        Timestamp::from_micros(2_000_000),
    );
    core.push_worker_event(
        WorkerEvent::HiddenCoalesced,
        Timestamp::from_micros(2_200_000),
    );

    // Tab returns to foreground after 2.0s (> 1.5s threshold) -> MUST trigger foreground HardResync!
    core.set_visibility(PageVisibility::Visible, Timestamp::from_micros(3_000_000));
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::SetVisibility { hidden: false })
    ));
    assert!(
        core.take_foreground_resync_needed(),
        "returning from long background tab must signal foreground HardResync"
    );
    // Consumed once; a late-arriving `HiddenCoalesced` after Visible MUST still trigger resync!
    assert!(!core.take_foreground_resync_needed());
    core.push_worker_event(WorkerEvent::HiddenCoalesced, Timestamp::ZERO);
    assert!(core.take_foreground_resync_needed());

    // Strict PollBudget.max_bytes + fresh `poll_client(now)` stamp + `GrantRxCredit` replenishment!
    core.push_worker_event(
        WorkerEvent::Message {
            lane: Lane::ReliableOrdered,
            payload: vec![0xAA; 16],
        },
        Timestamp::ZERO,
    );
    evs.clear();
    let _ = core.poll_client(
        Timestamp::from_micros(3_500_000),
        &mut evs,
        PollBudget {
            max_events: 10,
            max_bytes: 0,
        },
    );
    assert!(
        evs.iter()
            .all(|ev| !matches!(ev, ClientTransportEvent::Message { .. })),
        "strict max_bytes=0 must not emit non-empty message"
    );

    evs.clear();
    let _ = core.poll_client(
        Timestamp::from_micros(4_000_000),
        &mut evs,
        PollBudget::default(),
    );
    let received_at = evs
        .iter()
        .find_map(|ev| match ev {
            ClientTransportEvent::Message { received_at, .. } => Some(*received_at),
            _ => None,
        })
        .expect("expected ReliableOrdered message");
    assert_eq!(received_at, Timestamp::from_micros(4_000_000));
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::GrantRxCredit { count: 1 })
    ));

    // Telemetry verifies RTT, application_drops == 1, drained queues == 0, and Zero Double-ARQ.
    let tel = core.telemetry(Timestamp::ZERO).unwrap();
    assert_eq!(tel.smoothed_rtt_us, Some(24_500));
    assert_eq!(tel.application_drops, 1);
    for lane in &tel.lanes {
        assert_eq!(lane.queued_messages, 0);
        assert_eq!(lane.queued_bytes, 0);
        assert_eq!(lane.software_retransmits, 0);
    }

    // Graceful disconnect transitions to Closed: late Connected MUST NOT resurrect session!
    core.disconnect(DisconnectReason::LocalClose(7));
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::Disconnect { code: 7 })
    ));
    core.push_worker_event(
        WorkerEvent::Connected {
            bulk_streams: 2,
            max_reliable_message: 64 * 1024,
            max_unreliable_payload: 1180,
            preferred_bulk_chunk: 8 * 1024,
        },
        Timestamp::from_micros(5_000_000),
    );
    assert!(core.capabilities().is_none());
}

#[test]
fn node_worker_matches_native_and_web_vectors() {
    use reelback_webtransport_native::protocol as native;
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string());
    let mut cmd = std::process::Command::new("node");
    cmd.arg(std::path::Path::new(&manifest_dir).join("tests/worker_runtime.mjs"));
    let mut add_frame = |frame: Vec<u8>| {
        use std::fmt::Write;
        let mut hex = String::new();
        for b in frame {
            write!(hex, "{b:02x}").unwrap();
        }
        cmd.arg(hex);
    };
    let mut vector = |web: Vec<u8>, other: Vec<u8>| {
        assert_eq!(web, other);
        add_frame(web);
    };
    let payload = &[0xab, 0xcd];
    vector(
        encode_handshake_request(2, 65536, payload).unwrap(),
        native::encode_handshake_request(2, 65536, payload).unwrap(),
    );
    vector(
        encode_handshake_ok(2, 65536).unwrap(),
        native::encode_handshake_ok(2, 65536).unwrap(),
    );
    vector(
        encode_stream_frame(FRAME_TAG_DATA, payload, 65536).unwrap(),
        native::encode_stream_frame(FRAME_TAG_DATA, payload, 65536).unwrap(),
    );
    vector(
        encode_datagram_data(payload),
        native::encode_datagram_data(payload),
    );
    for len in [0, 1, 256] {
        let reason = "a".repeat(len);
        vector(
            encode_handshake_reject(403, &reason).unwrap(),
            native::encode_handshake_reject(403, &reason).unwrap(),
        );
    }
    use reelback_ws::protocol as ws;
    for bytes in [
        ws::encode_handshake_request(65536, 1200, payload).unwrap(),
        ws::encode_handshake_ok(131072, 1024),
        ws::encode_handshake_reject(0x5343, &"a".repeat(256)),
        ws::encode_data_frame(Lane::UnreliableLatest, payload, 1200).unwrap(),
        ws::encode_data_frame(Lane::ReliableBulk, payload, 65536).unwrap(),
        ws::encode_data_frame(Lane::ReliableOrdered, payload, 65536).unwrap(),
    ] {
        add_frame(bytes);
    }
    match cmd.status() {
        Ok(status) => assert!(status.success(), "Worker runtime failed: {status}"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                std::env::var_os("CI").is_none(),
                "Node.js is required in CI to execute worker_runtime.mjs"
            );
            eprintln!("Node unavailable, skipping worker runtime");
        }
        Err(e) => panic!("Node startup failed: {e}"),
    }
}

#[test]
fn deferred_connected_does_not_synthesize_an_initial_mtu_change() {
    let mut d =
        WebTransportWebCore::connect("https://example.test".into(), vec![], Default::default())
            .unwrap();
    let now = Timestamp::ZERO;
    let mut events = vec![];
    d.push_worker_event(
        WorkerEvent::Connected {
            bulk_streams: 2,
            max_reliable_message: 512,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 128,
        },
        now,
    );
    let zero = PollBudget {
        max_events: 0,
        max_bytes: 0,
    };
    assert!(d.poll_client(now, &mut events, zero).has_pending_work);
    assert!(events.is_empty());
    assert!(
        !d.poll_client(now, &mut events, PollBudget::default())
            .has_pending_work
    );
    assert!(
        matches!(events.as_slice(), [ClientTransportEvent::Connected { limits, .. }] if limits.revision == 1)
    );
    events.clear();
    d.push_worker_event(
        WorkerEvent::PayloadLimitsChanged {
            max_unreliable_payload: 900,
        },
        now,
    );
    let _ = d.poll_client(now, &mut events, PollBudget::default());
    assert!(
        matches!(events.as_slice(), [ClientTransportEvent::PayloadLimitsChanged { limits, .. }] if limits.revision == 2)
    );
}

#[test]
fn strict_budget_coalesces_mtu_and_returns_credit_only_after_delivery() {
    let cfg = WebTransportWebConfig {
        max_pending_events: 2,
        ..Default::default()
    };
    assert_eq!(cfg.initial_rx_credits(), 1);
    let mut d = WebTransportWebCore::connect("https://example.test".into(), vec![], cfg).unwrap();
    d.pop_worker_command();
    let now = Timestamp::ZERO;
    let mut events = Vec::new();
    let zero = PollBudget {
        max_events: 8,
        max_bytes: 0,
    };
    d.push_worker_event(
        WorkerEvent::Connected {
            bulk_streams: 2,
            max_reliable_message: 512,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 128,
        },
        now,
    );
    for n in (0..100).rev() {
        d.push_worker_event(
            WorkerEvent::PayloadLimitsChanged {
                max_unreliable_payload: n,
            },
            now,
        );
    }
    let _ = d.poll_client(now, &mut events, zero);
    assert!(
        matches!(events.as_slice(),[ClientTransportEvent::Connected{..}, ClientTransportEvent::PayloadLimitsChanged{limits,..}] if limits.max_unreliable_payload==0)
    );
    assert_eq!(
        d.capabilities().unwrap().unreliable,
        UnreliableCapability::Unsupported
    );
    events.clear();
    for lane in [Lane::ReliableOrdered, Lane::UnreliableFast] {
        d.push_worker_event(
            WorkerEvent::Message {
                lane,
                payload: vec![1; 7],
            },
            now,
        );
    }
    let out = d.poll_client(now, &mut events, zero);
    assert!(events.is_empty() && out.has_pending_work && d.pop_worker_command().is_none());
    assert_eq!(out.blocked_event_min_bytes, Some(7));
    let out = d.poll_client(
        now,
        &mut events,
        PollBudget {
            max_bytes: 10,
            ..zero
        },
    );
    assert!(out.has_pending_work);
    assert_eq!(events.len(), 1);
    assert_eq!(out.blocked_event_min_bytes, None);
    assert_eq!(
        d.pop_worker_command(),
        Some(WorkerCommand::GrantRxCredit { count: 1 })
    );
    let _ = d.poll_client(now, &mut events, PollBudget::default());
    d.disconnect(DisconnectReason::LocalClose(0));
    events.clear();
    let _ = d.poll_client(now, &mut events, zero);
    assert!(matches!(
        events.as_slice(),
        [ClientTransportEvent::Disconnected { .. }]
    ));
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
        let frame = encode_handshake_reject(403, &input).unwrap();
        assert_eq!(
            frame,
            reelback_webtransport_native::protocol::encode_handshake_reject(403, &input).unwrap()
        );
        let (tag, body, _) = decode_stream_frame(&frame, 512).unwrap();
        let decoded = decode_handshake_response(tag, body).unwrap();
        let expected = &input[..input.floor_char_boundary(256)];
        assert!(
            matches!(decoded,HandshakeResponse::Rejected{reason,reason_code:403} if reason==expected)
        );
    }
    assert!(decode_handshake_response(3, &[0; 259]).is_err());
}

#[test]
fn mtu_jitter_cannot_spend_the_last_reliable_credit() {
    let mut core = WebTransportWebCore::connect(
        "https://example.test".into(),
        vec![],
        WebTransportWebConfig {
            max_pending_events: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let now = Timestamp::ZERO;
    core.push_worker_event(
        WorkerEvent::Connected {
            bulk_streams: 2,
            max_reliable_message: 1024,
            max_unreliable_payload: 900,
            preferred_bulk_chunk: 100,
        },
        now,
    );
    core.push_worker_event(
        WorkerEvent::PayloadLimitsChanged {
            max_unreliable_payload: 800,
        },
        now,
    );
    core.push_worker_event(
        WorkerEvent::Message {
            lane: Lane::ReliableOrdered,
            payload: vec![42],
        },
        now,
    );
    core.push_worker_event(
        WorkerEvent::PayloadLimitsChanged {
            max_unreliable_payload: 700,
        },
        now,
    );
    let mut events = vec![];
    let _ = core.poll_client(now, &mut events, PollBudget::default());
    assert!(
        matches!(events.as_slice(),[ClientTransportEvent::Connected{..},ClientTransportEvent::Message { payload, .. },ClientTransportEvent::PayloadLimitsChanged{limits,..}] if payload.as_slice()==[42] && limits.max_unreliable_payload==700)
    );
}

#[test]
fn phase4_config_protocol_and_closed_push_worker_event_guards() {
    // `max_pending_events == 1` must be rejected (Connected + 1 credit requires >= 2 slots).
    let bad_cfg = WebTransportWebConfig {
        max_pending_events: 1,
        ..Default::default()
    };
    assert!(bad_cfg.validate().is_err());

    // Symmetric protocol validation with `wt-native`.
    assert!(encode_handshake_ok(2, 0).is_err());
    assert!(encode_handshake_ok(2, 1).is_ok());
    // Invalid UTF-8 in rejection reason must be rejected strictly (no lossy fallback).
    assert!(decode_handshake_response(3, &[0x01, 0x93, 0xFF, 0xFE]).is_err());

    // `push_worker_event` returns `true` while open and `false` once closed so Wasm32 skips ACKs.
    let mut core = WebTransportWebCore::connect(
        "https://example.test".into(),
        vec![],
        WebTransportWebConfig::default(),
    )
    .unwrap();
    assert!(core.push_worker_event(
        WorkerEvent::Connected {
            bulk_streams: 2,
            max_reliable_message: 1024,
            max_unreliable_payload: 1000,
            preferred_bulk_chunk: 256,
        },
        Timestamp::ZERO,
    ));
    core.disconnect(DisconnectReason::LocalClose(0));
    assert!(!core.push_worker_event(
        WorkerEvent::Message {
            lane: Lane::UnreliableFast,
            payload: vec![1, 2, 3],
        },
        Timestamp::ZERO,
    ));
    assert!(!core.push_worker_event(
        WorkerEvent::PayloadLimitsChanged {
            max_unreliable_payload: 900,
        },
        Timestamp::ZERO,
    ));
}

#[test]
fn websocket_core_preserves_native_fallback_semantics_and_credits() {
    use reelback_core::ReliabilityOwner;
    let config = WebSocketWebConfig::wan_fallback();
    for url in [
        "https://example.test",
        "ws://",
        "wss:///path",
        "ws://host/#fragment",
    ] {
        assert!(WebSocketWebCore::connect(url.into(), vec![], config).is_err());
    }
    for (url, encrypted) in [
        ("ws://example.test", false),
        ("wss://example.test/path", true),
    ] {
        let mut core = WebSocketWebCore::connect(url.into(), vec![42], config).unwrap();
        assert!(core.capabilities().is_none());
        assert!(
            matches!(core.pop_worker_command(), Some(WorkerCommand::ConnectWebSocket {
            ws_backpressure_bytes: 16384, max_unreliable_payload: 1200, initial_rx_credits: 256, auth_payload, ..
        }) if auth_payload == [42])
        );
        let now = Timestamp::ZERO;
        core.push_worker_event(ws_connected(), now);
        let mut events = Vec::new();
        let _ = core.poll_client(now, &mut events, PollBudget::default());
        let caps = core.capabilities().unwrap();
        let limits = core.payload_limits().unwrap();
        assert!(
            matches!(events.as_slice(), [ClientTransportEvent::Connected { capabilities, .. }] if *capabilities == caps)
        );
        assert_eq!(caps.unreliable, UnreliableCapability::ReliableFallback);
        assert_eq!(caps.bulk, BulkCapability::ReliableOrdered);
        assert_eq!(core.negotiated_bulk_streams(), 1);
        assert_eq!(
            caps.reliability_owner,
            [ReliabilityOwner::Native; Lane::COUNT]
        );
        assert!(caps.obeys_zero_double_arq() && !caps.native_telemetry);
        assert_eq!(caps.encrypted, encrypted);
        assert_eq!(limits.max_reliable_message, 65536);
        assert_eq!(limits.max_unreliable_payload, 1200);
        core.push_worker_event(
            WorkerEvent::PayloadLimitsChanged {
                max_unreliable_payload: 0,
            },
            now,
        );
        assert_eq!(core.payload_limits(), Some(limits));
        let rejected = core
            .try_send(OutboundMessage::fast_input(vec![7; 1201], None), now)
            .unwrap_err();
        assert_eq!(rejected.message.payload, vec![7; 1201]);
        assert_eq!(
            rejected.error,
            SendError::TooLarge {
                actual: 1201,
                maximum: 1200
            }
        );
        for msg in [
            OutboundMessage::fast_snapshot(vec![1], None),
            OutboundMessage::reliable_bulk(vec![2]),
            OutboundMessage::reliable_ordered(vec![3]),
        ] {
            let lane = msg.lane;
            core.try_send(msg, now).unwrap();
            assert!(
                matches!(core.pop_worker_command(),Some(WorkerCommand::Send {lane: sent,..}) if sent == lane)
            );
            core.push_worker_event(
                WorkerEvent::TxAck {
                    lane,
                    bytes: 1,
                    delivered: true,
                },
                now,
            );
            core.push_worker_event(
                WorkerEvent::Message {
                    lane,
                    payload: vec![42],
                },
                now,
            );
        }
        events.clear();
        let _ = core.poll_client(now, &mut events, PollBudget::default());
        assert_eq!(events.len(), 3);
        assert_eq!(
            core.pop_worker_command(),
            Some(WorkerCommand::GrantRxCredit { count: 3 })
        );
        assert_eq!(core.telemetry(now).unwrap().tx_bytes, 3);
        core.disconnect(DisconnectReason::LocalClose(7));
        assert_eq!(
            core.pop_worker_command(),
            Some(WorkerCommand::Disconnect { code: 7 })
        );
        assert!(!core.push_worker_event(ws_connected(), now));
    }
}

#[test]
fn websocket_send_window_reopens_only_after_worker_ack() {
    let config = WebSocketWebConfig {
        max_outbound_commands: 1,
        ..WebSocketWebConfig::default()
    };
    let mut core = WebSocketWebCore::connect("wss://example.test".into(), vec![], config).unwrap();
    core.pop_worker_command();
    core.push_worker_event(ws_connected(), Timestamp::ZERO);
    core.try_send(OutboundMessage::reliable_ordered(vec![1]), Timestamp::ZERO)
        .unwrap();
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::Send { .. })
    ));
    let rejected = core
        .try_send(OutboundMessage::reliable_bulk(vec![2, 3]), Timestamp::ZERO)
        .unwrap_err();
    assert_eq!(rejected.error, SendError::WouldBlock);
    assert_eq!(rejected.message.payload, [2, 3]);
    assert_eq!(core.telemetry(Timestamp::ZERO).unwrap().tx_bytes, 0);
    core.push_worker_event(
        WorkerEvent::TxAck {
            lane: Lane::ReliableOrdered,
            bytes: 1,
            delivered: true,
        },
        Timestamp::ZERO,
    );
    assert_eq!(core.telemetry(Timestamp::ZERO).unwrap().tx_bytes, 1);
    core.try_send(rejected.message, Timestamp::ZERO).unwrap();
}

fn wt_connected() -> WorkerEvent {
    let mut event = ws_connected();
    if let WorkerEvent::Connected { bulk_streams, .. } = &mut event {
        *bulk_streams = 2;
    }
    event
}

fn ws_connected() -> WorkerEvent {
    WorkerEvent::Connected {
        bulk_streams: 1,
        max_reliable_message: 65536,
        max_unreliable_payload: 1200,
        preferred_bulk_chunk: 16384,
    }
}

#[test]
fn browser_candidate_failover_stops_on_auth_rejection_before_or_after_connect() {
    use reelback_core::{
        CandidateSpec, ClientTransport, FallbackStopReason, FallbackTransportDriver,
        ReconnectPolicy,
    };
    let now = Timestamp::ZERO;
    let auth = DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::SchemaMismatch);
    for first_failure in [
        auth,
        DisconnectReason::TimedOut,
        DisconnectReason::TransportFault(reelback_core::TransportFaultKind::ConnectFailed),
    ] {
        let mut attempts = Vec::new();
        let mut fallback = FallbackTransportDriver::boxed(
            vec![CandidateSpec::new("wt", 100), CandidateSpec::new("ws", 100)],
            ReconnectPolicy::default(),
            |index| -> Result<Box<dyn ClientTransport>, DisconnectReason> {
                attempts.push(index);
                if index == 0 {
                    let mut wt = WebTransportWebCore::connect(
                        "https://example.test".into(),
                        vec![],
                        Default::default(),
                    )
                    .unwrap();
                    wt.push_worker_event(
                        WorkerEvent::Disconnected {
                            reason: first_failure,
                        },
                        now,
                    );
                    return Ok(Box::new(wt));
                }
                assert_ne!(first_failure, auth);
                let mut ws = WebSocketWebCore::connect(
                    "wss://example.test".into(),
                    vec![],
                    Default::default(),
                )
                .unwrap();
                ws.push_worker_event(ws_connected(), now);
                ws.push_worker_event(WorkerEvent::Disconnected { reason: auth }, now);
                Ok(Box::new(ws))
            },
        )
        .unwrap();
        let mut events = vec![];
        for _ in 0..4 {
            let _ = fallback.poll_client(now, &mut events, PollBudget::default());
        }
        assert_eq!(
            fallback.stop_reason(),
            Some(FallbackStopReason::AuthRejected(
                reelback_core::AuthRejectReason::SchemaMismatch
            ))
        );
        assert_eq!(attempts.len(), 1 + usize::from(first_failure != auth));
        assert_eq!(events.len(), 1);
        assert!(
            matches!(events.last(),Some(ClientTransportEvent::Disconnected {reason,..}) if *reason == auth)
        );
    }
}

#[test]
fn browser_staged_connect_cancel_deadlines_and_thaw_samples() {
    let cfg = WebTransportWebConfig {
        keepalive_interval_ms: u32::MAX,
        ..Default::default()
    };
    let mut wt = WebTransportWebCore::connect("https://example.test".into(), vec![], cfg).unwrap();
    assert!(
        matches!(wt.pop_worker_command(),Some(WorkerCommand::Connect {keepalive_interval_ms,..}) if keepalive_interval_ms == i32::MAX as u32)
    );
    let now = Timestamp::from_micros(10);
    for local in [true, false] {
        let mut core =
            WebSocketWebCore::connect("wss://example.test".into(), vec![], Default::default())
                .unwrap();
        core.pop_worker_command();
        core.push_worker_event(ws_connected(), now);
        for sample in [16_000, 32_000, 5_000_000] {
            core.push_worker_event(WorkerEvent::RttSample { rtt_us: sample }, now);
        }
        assert_eq!(core.telemetry(now).unwrap().smoothed_rtt_us, Some(18_000));
        for dl in [Timestamp::ZERO, now] {
            core.try_send(OutboundMessage::fast_input(vec![], Some(dl)), now)
                .unwrap();
            assert_eq!(
                matches!(core.pop_worker_command(), Some(WorkerCommand::Send { .. })),
                dl == now
            );
        }
        assert_eq!(core.telemetry(now).unwrap().application_drops, 1);
        if local {
            core.disconnect(DisconnectReason::LocalClose(9));
        } else {
            core.push_worker_event(
                WorkerEvent::Disconnected {
                    reason: DisconnectReason::RemoteClose(9),
                },
                now,
            );
        }
        let mut events = vec![];
        let _ = core.poll_client(now, &mut events, PollBudget::default());
        assert!(matches!(
            events.as_slice(),
            [ClientTransportEvent::Disconnected { .. }]
        ));
    }
}

#[test]
fn ws_one_credit_tracks_host_consumption_and_close_fences_app_data() {
    let now = Timestamp::ZERO;
    let mut core = WebSocketWebCore::connect(
        "wss://example.test".into(),
        vec![],
        WebSocketWebConfig {
            max_pending_events: 2,
            ..Default::default()
        },
    )
    .unwrap();
    core.pop_worker_command();
    core.push_worker_event(ws_connected(), now);
    core.set_visibility(PageVisibility::Hidden, now);
    core.pop_worker_command();
    let one = PollBudget {
        max_events: 1,
        max_bytes: 1,
    };
    let mut events = vec![];
    for n in 0..5 {
        core.push_worker_event(
            WorkerEvent::Message {
                lane: Lane::UnreliableFast,
                payload: vec![n],
            },
            now,
        );
        if n == 0 {
            let _ = core.poll_client(now, &mut events, one);
        }
        let _ = core.poll_client(
            now,
            &mut events,
            PollBudget {
                max_bytes: 0,
                ..one
            },
        );
        assert_eq!(core.pop_worker_command(), None);
        let _ = core.poll_client(now, &mut events, one);
        assert!(
            matches!(events.last(),Some(ClientTransportEvent::Message { payload, .. }) if payload.as_slice()==[n])
        );
        assert_eq!(
            core.pop_worker_command(),
            Some(WorkerCommand::GrantRxCredit { count: 1 })
        );
    }
    for overflow in [false, true] {
        let mut core = WebSocketWebCore::connect(
            "wss://example.test".into(),
            vec![],
            WebSocketWebConfig {
                max_pending_events: 2,
                ..Default::default()
            },
        )
        .unwrap();
        core.push_worker_event(ws_connected(), now);
        core.push_worker_event(
            WorkerEvent::Message {
                lane: Lane::ReliableOrdered,
                payload: vec![42],
            },
            now,
        );
        core.push_worker_event(
            if overflow {
                WorkerEvent::Message {
                    lane: Lane::UnreliableFast,
                    payload: vec![8],
                }
            } else {
                WorkerEvent::Disconnected {
                    reason: DisconnectReason::RemoteClose(0),
                }
            },
            now,
        );
        events.clear();
        let _ = core.poll_client(now, &mut events, PollBudget::default());
        assert!(
            matches!(events.as_slice(),[ClientTransportEvent::Connected{..},ClientTransportEvent::Message { payload, .. },ClientTransportEvent::Disconnected{reason,..}] if payload.as_slice()==[42] && *reason==if overflow{DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IngressOverflow)}else{DisconnectReason::RemoteClose(0)})
        );
    }
}

#[test]
fn fast_budget_and_interleaved_mtu_revisions_survive_backpressure() {
    let mut core = WebTransportWebCore::connect(
        "https://example.test".into(),
        vec![],
        WebTransportWebConfig {
            max_pending_events: 4,
            ..Default::default()
        },
    )
    .unwrap();
    let now = Timestamp::from_millis(100);
    core.pop_worker_command();
    core.push_worker_event(
        WorkerEvent::Connected {
            bulk_streams: 2,
            max_reliable_message: 512,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 128,
        },
        now,
    );
    core.try_send(
        OutboundMessage::fast_input(vec![1], Some(Timestamp::from_millis(108))),
        now.saturating_add_micros(1000),
    )
    .unwrap();
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::Send {
            remaining_us: Some(7000),
            ..
        })
    ));
    for us in [1, 499, 999] {
        core.try_send(
            OutboundMessage::fast_input(vec![2], Some(now.saturating_add_micros(us))),
            now,
        )
        .unwrap();
        assert!(
            matches!(core.pop_worker_command(), Some(WorkerCommand::Send { remaining_us: Some(budget), .. }) if budget == us)
        );
    }
    for mtu in [900, 800] {
        core.push_worker_event(
            WorkerEvent::PayloadLimitsChanged {
                max_unreliable_payload: mtu,
            },
            now,
        );
        core.push_worker_event(
            WorkerEvent::Message {
                lane: Lane::ReliableBulk,
                payload: vec![1],
            },
            now,
        );
    }
    let mut events = vec![];
    for _ in 0..6 {
        let _ = core.poll_client(
            now,
            &mut events,
            PollBudget {
                max_events: 1,
                max_bytes: 8,
            },
        );
    }
    let revisions: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ClientTransportEvent::PayloadLimitsChanged { limits, .. } => Some(limits.revision),
            _ => None,
        })
        .collect();
    assert_eq!(revisions, [3]);
}

#[test]
fn wt_handshake_timeout_is_a_positive_browser_timer() {
    assert_eq!(
        WebTransportWebConfig::default().handshake_timeout_ms,
        10_000
    );
    for handshake_timeout_ms in [0, u32::MAX] {
        assert!(
            WebTransportWebConfig {
                handshake_timeout_ms,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}

#[test]
fn wt_full_window_preserves_reliable_fifo_and_latest_mtu() {
    for poll_connected in [false, true] {
        let now = Timestamp::ZERO;
        let mut core = WebTransportWebCore::connect(
            "https://example.test".into(),
            vec![],
            WebTransportWebConfig {
                max_pending_events: if poll_connected { 2 } else { 3 },
                ..Default::default()
            },
        )
        .unwrap();
        core.pop_worker_command();
        core.push_worker_event(
            WorkerEvent::Connected {
                bulk_streams: 2,
                max_reliable_message: 64,
                max_unreliable_payload: 1200,
                preferred_bulk_chunk: 16,
            },
            now,
        );
        let mut out = vec![];
        if poll_connected {
            let _ = core.poll_client(now, &mut out, PollBudget::default());
        }
        let packet = |lane, n| WorkerEvent::Message {
            lane,
            payload: vec![n],
        };
        let mtu = |size| WorkerEvent::PayloadLimitsChanged {
            max_unreliable_payload: size,
        };
        for event in [
            packet(Lane::UnreliableFast, 1),
            mtu(900),
            packet(Lane::UnreliableFast, 2),
            packet(Lane::ReliableOrdered, 3),
            packet(Lane::ReliableBulk, 4),
            mtu(800),
        ] {
            assert!(core.push_worker_event(event, now));
        }
        assert_eq!(core.telemetry(now).unwrap().application_drops, 2);
        let outcome = core.poll_client(now, &mut out, PollBudget::default());
        assert!(!outcome.has_pending_work);
        assert!(
            matches!(out.as_slice(),[ClientTransportEvent::Connected{..},ClientTransportEvent::Message { payload: a, .. },ClientTransportEvent::Message { payload: b, .. },ClientTransportEvent::PayloadLimitsChanged{limits,..}] if a.as_slice()==[3] && b.as_slice()==[4] && limits.max_unreliable_payload==800 && limits.revision==3)
        );
        assert_eq!(
            core.pop_worker_command(),
            Some(WorkerCommand::GrantRxCredit { count: 2 })
        );
    }
}

#[test]
fn wt_sheds_new_fast_then_oldest_fast_and_closes_on_reliable_overflow() {
    let now = Timestamp::ZERO;
    let mut core = WebTransportWebCore::connect(
        "https://example.test".into(),
        vec![],
        WebTransportWebConfig {
            max_pending_events: 2,
            ..Default::default()
        },
    )
    .unwrap();
    core.push_worker_event(
        WorkerEvent::Connected {
            bulk_streams: 2,
            max_reliable_message: 64,
            max_unreliable_payload: 1200,
            preferred_bulk_chunk: 16,
        },
        now,
    );
    let mut out = vec![];
    let _ = core.poll_client(now, &mut out, PollBudget::default());
    out.clear();
    for n in 1..=3 {
        core.push_worker_event(
            WorkerEvent::Message {
                lane: Lane::UnreliableFast,
                payload: vec![n],
            },
            now,
        );
    }
    core.push_worker_event(
        WorkerEvent::Message {
            lane: Lane::ReliableOrdered,
            payload: vec![4],
        },
        now,
    );
    let _ = core.poll_client(
        now,
        &mut out,
        PollBudget {
            max_events: 1,
            max_bytes: 1,
        },
    );
    assert!(
        matches!(out.as_slice(),[ClientTransportEvent::Message { payload, .. }] if payload.as_slice()==[2])
    );
    for n in 5..=6 {
        core.push_worker_event(
            WorkerEvent::Message {
                lane: Lane::ReliableBulk,
                payload: vec![n],
            },
            now,
        );
    }
    out.clear();
    let _ = core.poll_client(now, &mut out, PollBudget::default());
    assert!(
        matches!(out.as_slice(),[ClientTransportEvent::Message { payload: a, .. },ClientTransportEvent::Message { payload: b, .. },ClientTransportEvent::Disconnected{reason:DisconnectReason::TransportFault(reelback_core::TransportFaultKind::IngressOverflow),..}] if a.as_slice()==[4] && b.as_slice()==[5])
    );
}

#[test]
fn browser_clients_track_visibility_and_worker_goodput() {
    use reelback_core::{ClientTransport, ClientTransportEvent};
    fn exercise<const WS: bool>(mut core: reelback_webtransport_web::state::BrowserCore<WS>) {
        let start = Timestamp::from_micros(9_000_000);
        let client: &mut dyn ClientTransport = &mut core;
        client.notify_visibility(false, start);
        let mut events = Vec::new();
        let _ = client.poll_client(start, &mut events, PollBudget::default());
        client.notify_visibility(true, start);
        assert!(!client.take_resync_needed());
        core.push_worker_event(if WS { ws_connected() } else { wt_connected() }, start);
        for rtt_us in [16_000, 32_000] {
            core.push_worker_event(WorkerEvent::RttSample { rtt_us }, start);
        }
        let client: &mut dyn ClientTransport = &mut core;
        let _ = client.poll_client(start, &mut events, PollBudget::default());
        assert!(matches!(
            events.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));
        client
            .try_send(OutboundMessage::fast_input(vec![2; 100], None), start)
            .unwrap();
        let now = start.saturating_add_micros(100_000);
        core.push_worker_event(
            WorkerEvent::TxAck {
                lane: Lane::UnreliableFast,
                bytes: 100,
                delivered: true,
            },
            now,
        );
        let client: &mut dyn ClientTransport = &mut core;
        let t = client.telemetry(now).unwrap();
        assert_eq!(t.smoothed_rtt_us, Some(18_000));
        assert_eq!(t.jitter_us, Some(10_000));
        assert_eq!(t.queue_delay_us, Some(2000));
        assert_eq!(t.estimated_bandwidth_bps, None);
        assert_eq!(t.acked_bandwidth_bps, None);
        core.push_worker_event(
            WorkerEvent::PeerReceivedBytes {
                bytes: 100,
                ts_us: 100_000,
            },
            start.saturating_add_micros(90_000_000),
        );
        let client: &mut dyn ClientTransport = &mut core;
        assert_eq!(
            client.telemetry(now).unwrap().acked_bandwidth_bps,
            (!WS).then_some(8000)
        );
        // Real browser pause: hide, DO NOT call poll while hidden, then return 1.5s later!
        client.notify_visibility(false, now);
        client.notify_visibility(true, now.saturating_add_micros(1_500_000));
        assert!(client.take_resync_needed());
        assert!(!client.take_resync_needed());
    }
    exercise(
        WebTransportWebCore::connect("https://example.test".into(), vec![], Default::default())
            .unwrap(),
    );
    exercise(
        WebSocketWebCore::connect("wss://example.test".into(), vec![], Default::default()).unwrap(),
    );
}

#[test]
fn stalled_bulk_leaves_interactive_credits() {
    let mut core = WebTransportWebCore::connect(
        "https://example.test".into(),
        vec![],
        WebTransportWebConfig {
            max_outbound_commands: 4,
            ..Default::default()
        },
    )
    .unwrap();
    let now = Timestamp::ZERO;
    core.push_worker_event(wt_connected(), now);
    core.try_send(OutboundMessage::reliable_bulk(vec![1]), now)
        .unwrap();
    assert_eq!(
        core.try_send(OutboundMessage::reliable_bulk(vec![1]), now)
            .unwrap_err()
            .error,
        SendError::WouldBlock
    );
    for msg in [
        OutboundMessage::fast_input(vec![1], None),
        OutboundMessage::reliable_ordered(vec![1]),
        OutboundMessage::reliable_gameplay(vec![1]),
    ] {
        core.try_send(msg, now).unwrap();
    }
}

#[test]
fn hidden_host_ingress_loss_requires_resync_even_before_the_time_threshold() {
    let mut core = WebTransportWebCore::connect(
        "https://example.test".into(),
        vec![],
        WebTransportWebConfig {
            max_pending_events: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let now = Timestamp::ZERO;
    core.push_worker_event(wt_connected(), now);
    core.notify_visibility(false, now);
    for n in 0..3 {
        core.push_worker_event(
            WorkerEvent::Message {
                lane: Lane::UnreliableFast,
                payload: vec![n],
            },
            now,
        );
    }
    core.notify_visibility(true, now.saturating_add_micros(1));
    assert!(core.take_resync_needed());
    assert!(!core.take_resync_needed());
}

#[test]
fn closing_socket_refuses_sends_but_drains_before_canonical_terminal() {
    let now = Timestamp::ZERO;
    for reason in [
        DisconnectReason::RemoteClose(0),
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::DuplicatePeer),
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(503)),
        DisconnectReason::ServerFull,
    ] {
        let mut core =
            WebSocketWebCore::connect("wss://example.test".into(), vec![], Default::default())
                .unwrap();
        core.pop_worker_command();
        core.push_worker_event(ws_connected(), now);
        core.push_worker_event(WorkerEvent::WsClosing, now);
        assert_eq!(
            core.try_send(OutboundMessage::reliable_ordered(vec![1]), now)
                .unwrap_err()
                .error,
            SendError::Closed
        );
        core.push_worker_event(
            WorkerEvent::Message {
                lane: Lane::ReliableOrdered,
                payload: vec![7],
            },
            now,
        );
        let mut events = vec![];
        let _ = core.poll_client(now, &mut events, PollBudget::default());
        assert_eq!(
            core.pop_worker_command(),
            Some(WorkerCommand::GrantRxCredit { count: 1 })
        );
        core.push_worker_event(WorkerEvent::Disconnected { reason }, now);
        let _ = core.poll_client(now, &mut events, PollBudget::default());
        assert!(
            matches!(events.as_slice(),[ClientTransportEvent::Connected{..},ClientTransportEvent::Message{payload,..},ClientTransportEvent::Disconnected{reason:r}] if payload.as_slice()==[7] && *r==reason)
        );
    }
}

#[test]
fn fast_evicts_oldest_latest_and_reports_hidden_loss_once() {
    let now = Timestamp::ZERO;
    let mut core = WebTransportWebCore::connect(
        "https://example.test".into(),
        vec![],
        WebTransportWebConfig {
            max_pending_events: 2,
            ..Default::default()
        },
    )
    .unwrap();
    core.push_worker_event(wt_connected(), now);
    let mut events = vec![];
    let _ = core.poll_client(now, &mut events, PollBudget::default());
    events.clear();
    for n in 0..2 {
        core.push_worker_event(
            WorkerEvent::Message {
                lane: Lane::UnreliableLatest,
                payload: vec![n],
            },
            now,
        );
    }
    core.notify_visibility(false, now);
    core.push_worker_event(
        WorkerEvent::Message {
            lane: Lane::UnreliableFast,
            payload: vec![2],
        },
        now,
    );
    core.notify_visibility(true, now);
    assert!(core.take_resync_needed());
    assert!(!core.take_resync_needed());
    assert_eq!(core.telemetry(now).unwrap().application_drops, 1);
    let _ = core.poll_client(now, &mut events, PollBudget::default());
    assert!(
        matches!(events.as_slice(),[ClientTransportEvent::Message{lane:Lane::UnreliableLatest,payload:first,..},ClientTransportEvent::Message{lane:Lane::UnreliableFast,payload:second,..}] if first.as_slice()==[1] && second.as_slice()==[2])
    );
}

#[test]
fn browser_fails_closed_on_oversized_worker_negotiation() {
    fn check<const WS: bool>(
        mut core: reelback_webtransport_web::state::BrowserCore<WS>,
        event: WorkerEvent,
    ) {
        core.push_worker_event(event, Timestamp::ZERO);
        let mut events = vec![];
        let _ = core.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
        assert!(matches!(
            events.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::HandshakeFailed
                )
            }]
        ));
    }
    for (bulk_streams, max_reliable_message, max_unreliable_payload) in [
        (1, usize::MAX, 1),
        (1, 1, 1201),
        (2, usize::MAX, 1),
        (3, 1, 1),
    ] {
        let event = WorkerEvent::Connected {
            bulk_streams,
            max_reliable_message,
            max_unreliable_payload,
            preferred_bulk_chunk: 1,
        };
        if bulk_streams == 1 {
            check(
                WebSocketWebCore::connect("ws://example.test".into(), vec![], Default::default())
                    .unwrap(),
                event,
            );
        } else {
            check(
                WebTransportWebCore::connect(
                    "https://example.test".into(),
                    vec![],
                    Default::default(),
                )
                .unwrap(),
                event,
            );
        }
    }
}
