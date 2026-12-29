//! Cross-layer interoperability contract tests spanning `reelback-core`, `reelback-baryx`,
//! `reelback-udp`, and root `AuthoritativePreset` defaults (`REELBACK-03`, `REELBACK-05`, `BARYX-04`).

use baryx_3d::{BodyDesc3d, Box3d, Shape3d, ShapeDesc3d, Vec3, World3d};
use reelback::AuthoritativePreset;
use reelback_baryx::{
    BaryxHost3d, BaryxSimDriver, BaryxStep, BeforeFrame, Dim3d, EntityKey, NetworkEntityId,
    PortableCheckpoint, ReconcileThresholds, RollbackBackend, StepContext,
};
use reelback_core::{
    ArenaRoom, ArenaRoomEvent, BulkChunkSender, BulkReassembler, BulkSenderConfig, ClientAsDriver,
    ClientTransport, ClientTransportEvent, DesyncPolicy, DeterministicSession, Lane,
    NoopTelemetrySink, PollBudget, RepeatLastInputPredictor, RollbackConfig, SendError,
    SequentialAuthHook, Timestamp, TransportDriver,
};
use reelback_udp::{
    UdpClientCore, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerCore, UdpServerKeypair,
};

struct StaticDriver;
impl BaryxSimDriver<Dim3d> for StaticDriver {
    type Input = u32;
    type Effect = ();

    fn step_world(
        &self,
        step: &mut BaryxStep<'_, Dim3d>,
        _frame: BeforeFrame,
        dt: f32,
        _inputs: &[Self::Input],
        _ctx: &mut StepContext<'_, Self::Effect>,
    ) -> Result<(), reelback_baryx::BaryxError> {
        step.world_mut().step(dt)?;
        Ok(())
    }
}

fn pump_udp_pair(
    server_room: &mut ArenaRoom<
        UdpServerCore<SequentialAuthHook>,
        reelback_baryx::BaryxSnapshot3d,
        u32,
    >,
    client_room: &mut ArenaRoom<
        ClientAsDriver<UdpClientCore>,
        reelback_baryx::BaryxSnapshot3d,
        u32,
    >,
    now: Timestamp,
    s_events: &mut Vec<ArenaRoomEvent>,
    c_events: &mut Vec<ArenaRoomEvent>,
) {
    let server_addr = UdpPeerAddr::V4([127, 0, 0, 1], 40000);
    let client_addr = UdpPeerAddr::V4([127, 0, 0, 1], 40001);
    let _ = server_room.poll(now, PollBudget::default(), s_events);
    let _ = client_room.poll(now, PollBudget::default(), c_events);
    for dgram in client_room.driver_mut().inner_mut().drain_outbound() {
        server_room
            .driver_mut()
            .receive_datagram(client_addr, &dgram.payload, now);
    }
    let _ = server_room.poll(now, PollBudget::default(), s_events);
    for dgram in server_room.driver_mut().drain_outbound() {
        client_room
            .driver_mut()
            .inner_mut()
            .receive_datagram(server_addr, &dgram.payload, now);
    }
    let _ = client_room.poll(now, PollBudget::default(), c_events);
}

#[test]
fn presets_core_and_baryx_share_identical_default_reconcile_thresholds() {
    let host = BaryxHost3d::new(World3d::new(), StaticDriver, 1.0 / 60.0);
    let preset = AuthoritativePreset::authoritative_action(0x1234);
    assert_eq!(preset.reconcile, ReconcileThresholds::default());
    assert_eq!(host.reconcile_thresholds(), ReconcileThresholds::default());
    assert_eq!(preset.reconcile.hard_rollback_pos_m, 0.1);
    assert_eq!(preset.reconcile.hard_rollback_rot_rad, 0.1);
}

#[test]
fn oversized_baryx_checkpoint_streams_over_default_udp_limits_via_bulk_chunker_and_arena_room() {
    // Build a realistic > 256 KiB RBBX3D02 checkpoint (exceeding UdpConfig default 256 KiB cap)
    // and stream it end-to-end across ArenaRoom::send_app_message(Lane::ReliableBulk) + UdpServerCore/UdpClientCore!
    let mut src_host = BaryxHost3d::new(World3d::new(), StaticDriver, 1.0 / 60.0);
    for i in 1..=1600u64 {
        let key = EntityKey::new(NetworkEntityId::new(i).unwrap(), 0);
        let id = src_host
            .create_replicated_body(
                key,
                BodyDesc3d::dynamic_at(Vec3::new(
                    (i % 40) as f32 * 2.0,
                    2.0,
                    (i / 40) as f32 * 2.0,
                )),
            )
            .unwrap();
        src_host
            .world_mut()
            .attach_shape(
                id,
                ShapeDesc3d::new(Shape3d::Box(Box3d::try_new(Vec3::splat(0.4)).unwrap())),
            )
            .unwrap();
    }
    src_host
        .step(
            BeforeFrame(0),
            &[0],
            &mut reelback_core::StepContext::new(
                BeforeFrame(0),
                reelback_core::SimulationPass::Live,
                &mut Default::default(),
            ),
        )
        .unwrap();
    let mut ckpt_bytes = Vec::new();
    let ckpt_frame = src_host.encode_checkpoint(&mut ckpt_bytes).unwrap();
    assert_eq!(ckpt_frame, BeforeFrame(1));

    let udp_cfg = UdpConfig::default();
    assert!(
        ckpt_bytes.len() > udp_cfg.max_reliable_message,
        "checkpoint ({} B) must exceed default UDP max_reliable_message ({} B) to exercise chunking",
        ckpt_bytes.len(),
        udp_cfg.max_reliable_message
    );

    let psk = UdpPsk::new([0x5A; 32]);
    let kp = UdpServerKeypair::from_secret_bytes([0x12; 32]);
    let pk = kp.public_key();
    let t0 = Timestamp::from_millis(10);
    let server_addr = UdpPeerAddr::V4([127, 0, 0, 1], 40000);
    let server_driver = UdpServerCore::new(
        kp,
        psk.clone(),
        [0x11; 32],
        SequentialAuthHook::default(),
        udp_cfg.clone(),
        t0,
    );
    let client_driver = UdpClientCore::new(
        server_addr,
        pk,
        psk,
        [0x22; 32],
        b"join".to_vec(),
        udp_cfg,
        t0,
    )
    .expect("valid UDP auth payload");

    let rb_cfg = RollbackConfig {
        player_count: 2,
        local_player: 0,
        max_prediction: 4,
        max_input_delay: 0,
        initial_input_delay: 0,
        snapshot_capacity: 6,
        input_capacity: 8,
        settled_log_capacity: 16,
        digest_interval: ::core::num::NonZeroU32::new(1),
        desync_policy: DesyncPolicy::Halt,
    };
    let s_sess = DeterministicSession::new(rb_cfg, 0u32).unwrap();
    let c_sess = DeterministicSession::new(
        RollbackConfig {
            local_player: 1,
            ..rb_cfg
        },
        0u32,
    )
    .unwrap();

    let mut server_room = ArenaRoom::new(server_driver, s_sess, RepeatLastInputPredictor, 2);
    let mut client_room = ArenaRoom::new(
        ClientAsDriver::new(client_driver),
        c_sess,
        RepeatLastInputPredictor,
        2,
    );

    let (mut s_events, mut c_events) = (Vec::new(), Vec::new());
    let mut now = Timestamp::from_millis(10);
    let mut server_sid = None;
    let mut client_sid = None;
    for _ in 0..40 {
        pump_udp_pair(
            &mut server_room,
            &mut client_room,
            now,
            &mut s_events,
            &mut c_events,
        );
        for ev in s_events.drain(..) {
            if let ArenaRoomEvent::PeerConnected { session_id, .. } = ev {
                server_sid = Some(session_id);
            }
        }
        for ev in c_events.drain(..) {
            if let ArenaRoomEvent::PeerConnected { session_id, .. } = ev {
                client_sid = Some(session_id);
            }
        }
        if server_sid.is_some() && client_sid.is_some() {
            break;
        }
        now = now.saturating_add_micros(16_000);
    }
    let s_sid = server_sid.expect("UDP server handshake must complete");
    let c_sid = client_sid.expect("UDP client handshake must complete");

    // Raw single-message send MUST fail cleanly with TooLarge (confirming why chunking is needed).
    assert!(matches!(
        server_room.send_app_message(s_sid, Lane::ReliableBulk, &ckpt_bytes),
        Err(SendError::TooLarge { .. })
    ));

    // Chunked transfer works BEFORE bind_peer_player (AwaitingBinding hot-join workflow!).
    let limits = server_room.driver_mut().payload_limits(s_sid).unwrap();
    let chunk_cfg = BulkSenderConfig::from_payload_limits(limits, 1);
    let mut sender = BulkChunkSender::new(1, ckpt_bytes.clone(), chunk_cfg).unwrap();
    assert!(sender.total_chunks() >= 2);
    let mut reassembler = BulkReassembler::new(
        reelback_core::BulkReassemblerConfig::from_payload_limits(limits, 1),
    )
    .unwrap();
    let mut frame_buf = Vec::new();
    let mut received_ckpt = None;
    // The room adds its tag after chunk encoding. Check the first full frame
    // through the actual UDP encoder, including its transport overhead.
    assert_eq!(limits.preferred_bulk_chunk, 1147);
    assert!(sender.peek_next_frame(&mut frame_buf));
    assert_eq!(frame_buf.len() + 1, limits.preferred_bulk_chunk);
    server_room
        .send_app_message(s_sid, Lane::ReliableBulk, &frame_buf)
        .unwrap();
    sender.advance();
    server_room.driver_mut().flush(now);
    let packets = server_room.driver_mut().drain_outbound();
    assert_eq!(packets.len(), 1);
    assert_eq!(
        packets[0].payload.len(),
        limits.preferred_bulk_chunk
            + reelback_udp::wire::DATA_OVERHEAD_BYTES
            + reelback_udp::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES
    );
    client_room
        .driver_mut()
        .inner_mut()
        .receive_datagram(server_addr, &packets[0].payload, now);

    for _ in 0..2000 {
        while sender.peek_next_frame(&mut frame_buf) {
            assert!(frame_buf.len() < limits.preferred_bulk_chunk);
            match server_room.send_app_message(s_sid, Lane::ReliableBulk, &frame_buf) {
                Ok(()) => {
                    sender.advance();
                }
                Err(SendError::WouldBlock) => break,
                Err(other) => panic!("unexpected bulk send error: {other:?}"),
            }
        }
        pump_udp_pair(
            &mut server_room,
            &mut client_room,
            now,
            &mut s_events,
            &mut c_events,
        );
        for ev in c_events.drain(..) {
            if let ArenaRoomEvent::AppMessageReceived {
                session_id,
                lane: Lane::ReliableBulk,
                payload,
            } = ev
            {
                assert_eq!(session_id, c_sid);
                if let Some(done) = reassembler.ingest(&payload, now).unwrap() {
                    received_ckpt = Some(done.payload);
                }
            }
        }
        s_events.clear();
        if received_ckpt.is_some() {
            break;
        }
        now = now.saturating_add_micros(5_000);
    }

    let wire_ckpt =
        received_ckpt.expect("chunked >256 KiB RBBX checkpoint must reassemble over UDP");
    assert_eq!(wire_ckpt, ckpt_bytes);

    let mut dst_host = BaryxHost3d::new(World3d::new(), StaticDriver, 1.0 / 60.0);
    let restored_frame = dst_host.decode_checkpoint(&wire_ckpt).unwrap();
    assert_eq!(restored_frame, ckpt_frame);
    assert_eq!(
        dst_host.state_digest().unwrap(),
        src_host.state_digest().unwrap()
    );
    let _ = NoopTelemetrySink;
}

#[test]
fn udp_reordered_concurrent_bulk_transfers_respect_logical_reassembly_budget() {
    use reelback_core::{OutboundMessage, TransportEvent};
    use reelback_udp::ReassemblyBudget;

    // Four 2048-byte
    // reservations fill this cap exactly, including three layout changes.
    const FAST_OVERHEAD: usize =
        reelback_udp::wire::DATA_OVERHEAD_BYTES + reelback_udp::wire::INNER_FAST_HEADER_BYTES;
    const SIZE: usize = 2048;
    const CAP: usize = 4 * (SIZE + 128 + (SIZE / 64 + 3) * 64);
    let mut udp_cfg = UdpConfig {
        max_reliable_message: SIZE,
        keepalive_interval_us: 0,
        max_messages_per_packet: 1,
        reassembly_budget: ReassemblyBudget {
            max_per_peer_reassembly_bytes: CAP,
            max_global_reassembly_bytes: CAP,
            ..ReassemblyBudget::default()
        },
        ..UdpConfig::default()
    };
    udp_cfg.congestion.enabled = false;
    udp_cfg.reliable.delayed_ack_us = 0;
    udp_cfg.reliable.max_rto_us = 100_000;
    udp_cfg.reliable.fast_resend_threshold = 64;
    let psk = UdpPsk::new([0x33; 32]);
    let kp = UdpServerKeypair::from_secret_bytes([0x45; 32]);
    let pk = kp.public_key();
    let t0 = Timestamp::from_millis(10);
    let srv_addr = UdpPeerAddr::V4([127, 0, 0, 1], 41000);
    let cli_addr = UdpPeerAddr::V4([127, 0, 0, 1], 41001);
    let mut server = UdpServerCore::new(
        kp,
        psk.clone(),
        [0x44; 32],
        SequentialAuthHook::default(),
        udp_cfg.clone(),
        t0,
    );
    let mut client =
        UdpClientCore::new(srv_addr, pk, psk, [0x55; 32], b"bulk".to_vec(), udp_cfg, t0)
            .expect("valid UDP auth payload");

    let (mut s_ev, mut c_ev) = (Vec::new(), Vec::new());
    let mut now = t0;
    let mut s_sid = None;
    let mut c_connected = false;
    for _ in 0..40 {
        let _ = server.poll(now, &mut s_ev, PollBudget::default());
        let _ = client.poll_client(now, &mut c_ev, PollBudget::default());
        for d in client.drain_outbound() {
            server.receive_datagram(cli_addr, &d.payload, now);
        }
        let _ = server.poll(now, &mut s_ev, PollBudget::default());
        for d in server.drain_outbound() {
            client.receive_datagram(srv_addr, &d.payload, now);
        }
        let _ = client.poll_client(now, &mut c_ev, PollBudget::default());
        for ev in s_ev.drain(..) {
            if let TransportEvent::Connected { session, .. } = ev {
                s_sid = Some(session);
            }
        }
        for ev in c_ev.drain(..) {
            if matches!(ev, ClientTransportEvent::Connected { .. }) {
                c_connected = true;
            }
        }
        if s_sid.is_some() && c_connected {
            break;
        }
        now = now.saturating_add_micros(16_000);
    }
    let s_sid = s_sid.expect("UDP server connected");
    assert!(c_connected, "UDP client connected");
    let limits = server.payload_limits(s_sid).unwrap();
    assert_eq!(
        (limits.max_reliable_message, limits.preferred_bulk_chunk),
        (SIZE, 1147)
    );
    let send = |server: &mut UdpServerCore<SequentialAuthHook>, start: u8, count: u8, now| {
        for byte in start..start + count {
            server
                .try_send(s_sid, OutboundMessage::reliable_bulk(vec![byte; SIZE]), now)
                .unwrap();
        }
        server.flush(now);
        let packets = server.drain_outbound();
        assert_eq!(packets.len(), usize::from(count) * 2);
        packets
    };
    let ack = |client: &mut UdpClientCore, server: &mut UdpServerCore<SequentialAuthHook>, now| {
        client.flush(now);
        for d in client.drain_outbound() {
            server.receive_datagram(cli_addr, &d.payload, now);
        }
    };
    let take = |client: &mut UdpClientCore, now| {
        let mut events = vec![];
        let _ = client.poll_client(now, &mut events, PollBudget::default());
        events
            .into_iter()
            .filter_map(|ev| match ev {
                ClientTransportEvent::Message {
                    lane: Lane::ReliableBulk,
                    payload,
                    ..
                } => Some(payload),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let packets = send(&mut server, 1, 5, now);
    let admitted = packets[..8].as_chunks::<2>().0;
    for [_, tail] in admitted.iter().rev() {
        client.receive_datagram(srv_addr, &tail.payload, now);
    }
    // Both parts of transfer five must remain unacknowledged at capacity.
    for d in &packets[8..] {
        client.receive_datagram(srv_addr, &d.payload, now);
    }
    assert!(take(&mut client, now).is_empty());
    ack(&mut client, &mut server, now);
    assert_eq!(
        server.telemetry(s_sid, now).unwrap().lanes[Lane::ReliableBulk.index()].unacked_bytes,
        Some(4 * 1147 + SIZE)
    );
    for [head, _] in admitted {
        client.receive_datagram(srv_addr, &head.payload, now);
    }
    assert_eq!(
        take(&mut client, now),
        (1..=4).map(|n| vec![n; SIZE]).collect::<Vec<_>>()
    );
    ack(&mut client, &mut server, now);
    assert_eq!(
        server.telemetry(s_sid, now).unwrap().lanes[Lane::ReliableBulk.index()].unacked_bytes,
        Some(SIZE)
    );
    // Reclaimed capacity accepts both parts on the first retransmission.
    now = now.saturating_add_micros(110_000);
    server.flush(now);
    for d in server.drain_outbound() {
        client.receive_datagram(srv_addr, &d.payload, now);
    }
    assert_eq!(take(&mut client, now), [vec![5; SIZE]]);
    ack(&mut client, &mut server, now);
    assert_eq!(
        server.telemetry(s_sid, now).unwrap().lanes[Lane::ReliableBulk.index()].unacked_bytes,
        Some(0)
    );

    // Fill the pool again with tails only. Keep the reverse path live but
    // deliver only the tail of each balanced three-part layout at 1024.
    // The 576-byte path must then complete all four transfers.
    let packets = send(&mut server, 6, 4, now);
    for [_, tail] in packets.as_chunks::<2>().0.iter().rev() {
        client.receive_datagram(srv_addr, &tail.payload, now);
    }
    ack(&mut client, &mut server, now);
    assert_eq!(
        server.telemetry(s_sid, now).unwrap().lanes[Lane::ReliableBulk.index()].unacked_bytes,
        Some(4 * 1147)
    );
    let mut received = vec![];
    let mut path = vec![limits.max_unreliable_payload + FAST_OVERHEAD];
    let mut tails_at_1024 = 0;
    const TAIL_WIRE_BYTES: usize = SIZE / 3
        + reelback_udp::wire::DATA_OVERHEAD_BYTES
        + reelback_udp::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES;
    for _ in 0..40 {
        now = now.saturating_add_micros(110_000);
        client
            .try_send(OutboundMessage::fast_input(vec![1], None), now)
            .unwrap();
        ack(&mut client, &mut server, now);
        let _ = server.poll(now, &mut s_ev, PollBudget::default());
        let mtu = server.payload_limits(s_sid).unwrap().max_unreliable_payload + FAST_OVERHEAD;
        if path.last() != Some(&mtu) {
            path.push(mtu);
        }
        for d in server.drain_outbound().into_iter().rev() {
            let tail = mtu == 1024 && d.payload.len() == TAIL_WIRE_BYTES;
            if tail {
                tails_at_1024 += 1;
            }
            if tail || d.payload.len() <= 576 {
                client.receive_datagram(srv_addr, &d.payload, now);
            }
        }
        received.extend(take(&mut client, now));
        ack(&mut client, &mut server, now);
        if received.len() == 4 {
            break;
        }
    }
    assert_eq!(path, [1200, 1024, 576]);
    assert_eq!(tails_at_1024, 4);
    received.sort();
    assert_eq!(received, (6..=9).map(|n| vec![n; SIZE]).collect::<Vec<_>>());
    assert_eq!(
        server.telemetry(s_sid, now).unwrap().lanes[Lane::ReliableBulk.index()].queued_messages,
        0
    );
}
