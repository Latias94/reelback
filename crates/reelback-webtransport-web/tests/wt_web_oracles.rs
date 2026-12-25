//! Oracle tests for `reelback-webtransport-web` (ADR-0003):
//! - Byte-for-byte wire framing parity with `reelback-webtransport-native`.
//! - Embedded zero-COOP/COEP Dedicated Web Worker script static invariants (`allowPooling: false`,
//!   `Transferable` `ArrayBuffer` `postMessage`, zero `SharedArrayBuffer`, fixed `2..=4` bulk pool).
//! - Background-tab `VisibilityResilienceController` keepalive shedding & foreground `HardResync`.
//! - Full `TransportDriver` Sans-IO contract (ownership-preserving errors, Zero Double-ARQ, RTT).

use reelback_core::{
    BulkCapability, DisconnectReason, Lane, OutboundMessage, PollBudget, SendError, Timestamp,
    TransportDriver, TransportEvent, UnreliableCapability,
};
use reelback_webtransport_web::{
    DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedDatagram, FRAME_TAG_DATA, HandshakeResponse,
    PageVisibility, WORKER_SCRIPT_SOURCE, WebTransportWebConfig, WebTransportWebCore,
    WorkerCommand, WorkerEvent, bulk_role_for_slot, decode_datagram, decode_handshake_response,
    decode_stream_frame, encode_datagram_data, encode_handshake_ok, encode_handshake_reject,
    encode_handshake_request, encode_keepalive_datagram, encode_stream_frame,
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
    // Must match native wire roles `0x01` Ordered + `0x02..=0x05` fixed 2..=4 bulk pool.
    assert!(code_only.contains("STREAM_ROLE_ORDERED = 0x01"));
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
        hidden_resync_threshold_us: 1_500_000,
        server_certificate_hashes: vec![[0xAB; 32]],
    };
    let mut core = WebTransportWebCore::connect(
        "https://game.example.com:4433".to_owned(),
        b"web-ticket".to_vec(),
        cfg,
    )
    .unwrap();
    let sid = core.session_id();

    // Initial Connect command enqueued with clamped pool size & cert hashes.
    match core.pop_worker_command().unwrap() {
        WorkerCommand::Connect {
            url,
            bulk_streams,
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
    let _ = core.poll(
        Timestamp::from_micros(10_000),
        &mut evs,
        PollBudget::default(),
    );
    assert_eq!(evs.len(), 1);
    match evs.pop().unwrap() {
        TransportEvent::Connected {
            session,
            capabilities,
            limits,
            ..
        } => {
            assert_eq!(session, sid);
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
        .try_send(sid, OutboundMessage::fast_input(big.clone(), None))
        .unwrap_err();
    assert_eq!(
        rej.error,
        SendError::TooLarge {
            actual: 2048,
            maximum: 1180
        }
    );
    assert_eq!(rej.message.payload, big);

    // Background tab transition -> sheds replaceable snapshots, preserves inputs, keeps Worker alive.
    core.set_visibility(PageVisibility::Hidden, Timestamp::from_micros(1_000_000));
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::SetVisibility { hidden: true })
    ));

    // Replaceable snapshot is shed cleanly (`application_drops == 1`), no WorkerCommand queued!
    core.try_send(sid, OutboundMessage::fast_snapshot(vec![1, 2, 3], None))
        .unwrap();
    assert!(core.pop_worker_command().is_none());

    // Non-replaceable input is STILL forwarded to the Worker and tracked in-flight until `TxAck`!
    core.try_send(sid, OutboundMessage::fast_input(vec![4, 5], None))
        .unwrap();
    core.try_send(sid, OutboundMessage::reliable_ordered(vec![6, 7, 8]))
        .unwrap();
    // Third in-flight send hits `max_outbound_commands == 2` -> ownership-preserving `WouldBlock`!
    let wb = core
        .try_send(sid, OutboundMessage::fast_input(vec![9], None))
        .unwrap_err();
    assert_eq!(wb.error, SendError::WouldBlock);
    assert_eq!(wb.message.payload, vec![9]);

    let tel_inflight = core.telemetry(sid).unwrap();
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
    assert_eq!(core.telemetry(sid).unwrap().tx_bytes, 2);
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::Send {
            lane: Lane::UnreliableFast,
            is_replaceable_snapshot: false,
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
    assert_eq!(core.payload_limits(sid).unwrap().max_unreliable_payload, 0);
    assert_eq!(core.payload_limits(sid).unwrap().revision, 2);
    assert_eq!(
        core.capabilities(sid).unwrap().unreliable,
        UnreliableCapability::Unsupported
    );
    assert_eq!(
        core.try_send(sid, OutboundMessage::fast_input(vec![1], None))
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
    assert_eq!(
        core.payload_limits(sid).unwrap().max_unreliable_payload,
        900
    );
    assert_eq!(core.payload_limits(sid).unwrap().revision, 3);
    assert_eq!(
        core.capabilities(sid).unwrap().unreliable,
        UnreliableCapability::Datagram
    );

    // Worker reports keepalive RTT while tab is hidden (keeps QUIC connection alive!).
    core.push_worker_event(
        WorkerEvent::RttSample { rtt_us: 24_500 },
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

    // Strict PollBudget.max_bytes + fresh `poll(now)` stamp + `GrantRxCredit` replenishment!
    core.push_worker_event(
        WorkerEvent::Message {
            lane: Lane::ReliableOrdered,
            payload: vec![0xAA; 16],
        },
        Timestamp::ZERO,
    );
    evs.clear();
    let _ = core.poll(
        Timestamp::from_micros(3_500_000),
        &mut evs,
        PollBudget {
            max_events: 10,
            max_bytes: 0,
        },
    );
    assert!(
        evs.iter()
            .all(|ev| !matches!(ev, TransportEvent::Message(_))),
        "strict max_bytes=0 must not emit non-empty message"
    );

    evs.clear();
    let _ = core.poll(
        Timestamp::from_micros(4_000_000),
        &mut evs,
        PollBudget::default(),
    );
    let msg = evs
        .iter()
        .find_map(|ev| match ev {
            TransportEvent::Message(m) => Some(m),
            _ => None,
        })
        .expect("expected ReliableOrdered message");
    assert_eq!(msg.received_at, Timestamp::from_micros(4_000_000));
    assert!(matches!(
        core.pop_worker_command(),
        Some(WorkerCommand::GrantRxCredit { count: 1 })
    ));

    // Telemetry verifies RTT, application_drops == 1, drained queues == 0, and Zero Double-ARQ.
    let tel = core.telemetry(sid).unwrap();
    assert_eq!(tel.smoothed_rtt_us, Some(24_500));
    assert_eq!(tel.application_drops, 1);
    for lane in &tel.lanes {
        assert_eq!(lane.queued_messages, 0);
        assert_eq!(lane.queued_bytes, 0);
        assert_eq!(lane.software_retransmits, 0);
    }

    // Graceful disconnect transitions to Closed: late Connected MUST NOT resurrect session!
    core.disconnect(sid, DisconnectReason::LocalClose(7));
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
    assert!(core.capabilities(sid).is_none());
}
