//! Cross-layer interoperability contract tests spanning `reelback-core`, `reelback-baryx`,
//! `reelback-udp`, and root `RoomPreset` defaults (`REELBACK-03`, `REELBACK-05`, `BARYX-04`).

use std::collections::BTreeMap;

use baryx_3d::{BodyDesc3d, BodyId, Box3d, PhysicsError, Shape3d, ShapeDesc3d, Vec3, World3d};
use reelback::RoomPreset;
use reelback_baryx::{
    BaryxHost3d, BaryxSimDriver3d, BeforeFrame, EntityKey, NetworkEntityId, PortableCheckpoint,
    ReconcileThresholds, RollbackBackend,
};
use reelback_core::{
    ArenaRoom, ArenaRoomEvent, BulkChunkConfig, BulkChunkSender, BulkReassembler, DesyncPolicy,
    Lane, NoopTelemetrySink, PollBudget, RepeatLastInputPredictor, RollbackConfig, RollbackSession,
    SendError, SequentialAuthHook, SessionMode, Timestamp, TransportDriver,
};
use reelback_udp::{UdpClientCore, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerCore};

struct StaticDriver;
impl BaryxSimDriver3d for StaticDriver {
    type Input = u32;
    type ExtraSnapshot = ();

    fn step_world(
        &mut self,
        world: &mut World3d,
        _entities: &BTreeMap<EntityKey, BodyId>,
        _frame: BeforeFrame,
        dt: f32,
        _inputs: &[Self::Input],
    ) -> Result<(), PhysicsError> {
        world.step(dt)
    }
}

fn pump_udp_pair(
    server_room: &mut ArenaRoom<
        UdpServerCore<SequentialAuthHook>,
        BaryxHost3d<StaticDriver>,
        RepeatLastInputPredictor,
    >,
    client_room: &mut ArenaRoom<UdpClientCore, BaryxHost3d<StaticDriver>, RepeatLastInputPredictor>,
    now: Timestamp,
    s_events: &mut Vec<ArenaRoomEvent<reelback_baryx::BaryxError>>,
    c_events: &mut Vec<ArenaRoomEvent<reelback_baryx::BaryxError>>,
) {
    let server_addr = UdpPeerAddr::V4([127, 0, 0, 1], 40000);
    let client_addr = UdpPeerAddr::V4([127, 0, 0, 1], 40001);
    let _ = server_room.poll(now, PollBudget::default(), s_events);
    let _ = client_room.poll(now, PollBudget::default(), c_events);
    for dgram in client_room.driver_mut().drain_outbound() {
        server_room
            .driver_mut()
            .receive_datagram(client_addr, &dgram.payload, now);
    }
    let _ = server_room.poll(now, PollBudget::default(), s_events);
    for dgram in server_room.driver_mut().drain_outbound() {
        client_room
            .driver_mut()
            .receive_datagram(server_addr, &dgram.payload, now);
    }
    let _ = client_room.poll(now, PollBudget::default(), c_events);
}

#[test]
fn presets_core_and_baryx_share_identical_default_reconcile_thresholds() {
    let host = BaryxHost3d::new(World3d::new(), StaticDriver, 1.0 / 60.0);
    let preset = RoomPreset::authoritative_action(0x1234);
    assert_eq!(preset.reconcile, ReconcileThresholds::default());
    assert_eq!(host.reconcile_thresholds(), ReconcileThresholds::default());
    assert_eq!(preset.reconcile.hard_rollback_pos_m, 0.1);
    assert_eq!(preset.reconcile.hard_rollback_rot_rad, 0.1);
}

#[test]
fn oversized_baryx_checkpoint_streams_over_default_udp_limits_via_bulk_chunker_and_arena_room() {
    // Build a realistic > 256 KiB RBBX3D01 checkpoint (exceeding UdpConfig default 256 KiB cap)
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
    src_host.step(BeforeFrame(0), &[0]).unwrap();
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
    let t0 = Timestamp::from_millis(10);
    let server_addr = UdpPeerAddr::V4([127, 0, 0, 1], 40000);
    let server_driver = UdpServerCore::new(
        psk.clone(),
        [0x11; 32],
        SequentialAuthHook::default(),
        udp_cfg.clone(),
        t0,
    );
    let client_driver =
        UdpClientCore::new(server_addr, psk, [0x22; 24], b"join".to_vec(), udp_cfg, t0);

    let rb_cfg = RollbackConfig {
        mode: SessionMode::DeterministicRollback,
        player_count: 2,
        local_player: 0,
        max_prediction: 4,
        max_input_delay: 0,
        initial_input_delay: 0,
        snapshot_capacity: 6,
        input_capacity: 8,
        settled_log_capacity: 16,
        digest_interval: 1,
        match_seed: 99,
        desync_policy: DesyncPolicy::Halt,
    };
    let s_sess = RollbackSession::new(rb_cfg, 0u32).unwrap();
    let c_sess = RollbackSession::new(
        RollbackConfig {
            local_player: 1,
            ..rb_cfg
        },
        0u32,
    )
    .unwrap();

    let mut server_room = ArenaRoom::new(server_driver, s_sess, RepeatLastInputPredictor, 0u32, 2);
    let mut client_room = ArenaRoom::new(client_driver, c_sess, RepeatLastInputPredictor, 0u32, 2);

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
            if let ArenaRoomEvent::PeerConnected { session_id } = ev {
                server_sid = Some(session_id);
            }
        }
        for ev in c_events.drain(..) {
            if let ArenaRoomEvent::PeerConnected { session_id } = ev {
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
    let chunk_cfg = BulkChunkConfig::from_payload_limits(limits);
    let mut sender = BulkChunkSender::new(1, &ckpt_bytes, chunk_cfg.max_chunk_wire_bytes).unwrap();
    assert!(sender.total_chunks() >= 2);
    let mut reassembler = BulkReassembler::new(chunk_cfg).unwrap();
    let mut frame_buf = Vec::new();
    let mut received_ckpt = None;

    for _ in 0..2000 {
        while sender.peek_next_frame(&mut frame_buf) {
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
                if let Some(done) = reassembler.ingest(&payload).unwrap() {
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
