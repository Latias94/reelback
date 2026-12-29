use reelback_core::{
    BULK_INTERVAL_OVERHEAD_BYTES, BulkChunkSender, BulkError, BulkManagerConfig, BulkReassembler,
    BulkReassemblerConfig, BulkSenderConfig, BulkTransferManager, CompletedBulkTransfer,
    MAX_BULK_DISJOINT_RANGES, Payload, PayloadLimits, SendError, SessionId, Timestamp,
    decode_tagged_bulk, encode_tagged_bulk, wire_tags::BULK_CHUNK_HEADER_BYTES,
};
use std::{vec, vec::Vec};

#[test]
fn checkpoint_retries_and_reassembles_final_chunk_first() {
    let config = BulkSenderConfig::from_payload_limits(
        PayloadLimits {
            max_reliable_message: 256 * 1024,
            preferred_bulk_chunk: 256 * 1024,
            ..Default::default()
        },
        1,
    );
    assert_eq!(config, BulkSenderConfig::default());
    let data: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let mut tx = BulkChunkSender::new(42, data.clone(), config).unwrap();
    assert_eq!((tx.transfer_id(), tx.total_chunks()), (42, 17));
    let mut rx = BulkReassembler::new(BulkReassemblerConfig::default()).unwrap();
    let mut frames = Vec::new();
    let mut buf = Vec::new();
    while tx.peek_next_frame(&mut buf) {
        let remaining = tx.chunks_remaining();
        frames.push(buf.clone());
        // Simulate WouldBlock by withholding advance and rebuilding the frame.
        buf.clear();
        assert!(tx.peek_next_frame(&mut buf));
        assert_eq!(&buf, frames.last().unwrap());
        assert_eq!(tx.chunks_remaining(), remaining);
        assert!(buf.len() <= config.max_chunk_wire_bytes);
        assert!(tx.advance());
    }
    assert!(tx.is_finished() && !tx.advance());
    let mut result = None;
    let mut received_so_far = 0usize;
    for frame in frames.iter().rev() {
        assert!(result.is_none());
        received_so_far += frame.len() - BULK_CHUNK_HEADER_BYTES;
        result = rx.ingest(frame, Timestamp::ZERO).unwrap();
        if result.is_none() {
            assert_eq!(rx.ingest(frame, Timestamp::ZERO), Ok(None));
            // Strictly lazy: only actually received payload bytes are buffered!
            assert_eq!(rx.payload_buffered_bytes(), received_so_far);
            assert_eq!(
                rx.buffered_bytes(),
                received_so_far + BULK_INTERVAL_OVERHEAD_BYTES
            );
        }
    }
    assert_eq!(
        result.unwrap(),
        CompletedBulkTransfer {
            transfer_id: 42,
            payload: Payload::from(data),
        }
    );
    assert_eq!((rx.active_transfers(), rx.buffered_bytes()), (0, 0));
}

#[test]
fn empty_and_multi_bitmap_transfers_cover_wire_boundaries() {
    let mut rx = BulkReassembler::new(BulkReassemblerConfig::default()).unwrap();
    let small_cfg = BulkSenderConfig {
        max_chunk_wire_bytes: 19,
        ..BulkSenderConfig::default()
    };
    for n in [0, 1, 2, 63, 64, 65, 130] {
        rx.clear();
        let data: Vec<_> = (0..n).collect();
        let frames = frames_for(7, &data, small_cfg).unwrap();
        if n == 0 {
            assert_eq!(
                frames,
                vec![vec![2, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]
            );
        }
        let results: Vec<_> = frames
            .iter()
            .filter_map(|f| rx.ingest(f, Timestamp::ZERO).unwrap())
            .collect();
        assert_eq!(
            results,
            vec![CompletedBulkTransfer {
                transfer_id: 7,
                payload: Payload::from(data),
            }]
        );
    }
    assert_eq!(
        frames_for(0, &[], small_cfg),
        Err(BulkError::ZeroTransferId)
    );
    assert_eq!(
        frames_for(
            1,
            &[],
            BulkSenderConfig {
                max_chunk_wire_bytes: BULK_CHUNK_HEADER_BYTES,
                ..BulkSenderConfig::default()
            }
        ),
        Err(BulkError::FrameTooSmall)
    );
    assert_eq!(
        frames_for(1, &vec![0; 65536], small_cfg),
        Err(BulkError::TooManyChunks)
    );
}

#[test]
fn rejects_bad_geometry_conflicts_and_excess_reservations_without_poisoning_progress() {
    use BulkError::*;
    let config = BulkSenderConfig {
        max_chunk_wire_bytes: 22,
        preferred_chunk_wire_bytes: 0,
        max_reassembled_bytes: 10,
    };
    let receive = BulkReassemblerConfig {
        max_chunk_wire_bytes: 22,
        max_reassembled_bytes: 10,
        max_concurrent_transfers: 2,
        // Strictly lazy: chunk 0 of transfer 1 carries 4 bytes (4 + 24), plus a 2-byte chunk
        // of transfer 2 (2 + 24) fits in 6 + 2*24; a 4-byte chunk of transfer 2 exceeds it!
        max_total_buffered_bytes: 6 + 2 * BULK_INTERVAL_OVERHEAD_BYTES,
        ..Default::default()
    };
    assert!(matches!(
        BulkReassembler::new(BulkReassemblerConfig {
            max_chunk_wire_bytes: 14,
            ..receive
        }),
        Err(InvalidConfig)
    ));
    let mut rx = BulkReassembler::new(receive).unwrap();
    let chunks = frames_for(1, b"0123456789", config).unwrap();
    let cfg_20 = BulkSenderConfig {
        max_chunk_wire_bytes: 20,
        ..config
    };
    let first = &chunks[0];
    for (index, value, error) in [
        (0, 1, UnsupportedVersion(1)),
        (1, 1, MalformedFrame),
        (2, 0, ZeroTransferId),
        (
            6,
            11,
            PayloadTooLarge {
                actual: 11,
                max: 10,
            },
        ),
        (10, 9, MalformedFrame),
        (14, 0, MalformedFrame),
        (14, 2, MalformedFrame),
    ] {
        let mut bad = first.clone();
        bad[index] = value;
        assert_eq!(rx.ingest(&bad, Timestamp::ZERO), Err(error));
    }
    assert_eq!(rx.ingest(&first[..13], Timestamp::ZERO), Err(FrameTooSmall));
    assert_eq!(
        rx.ingest(&first[..21], Timestamp::ZERO),
        Err(MalformedFrame)
    );
    assert_eq!(
        rx.ingest(&chunks[2][..19], Timestamp::ZERO),
        Err(MalformedFrame)
    );
    assert_eq!(
        rx.ingest(&[0; 23], Timestamp::ZERO),
        Err(PayloadTooLarge {
            actual: 23,
            max: 22
        })
    );
    assert_eq!(rx.active_transfers(), 0);
    assert_eq!(rx.ingest(first, Timestamp::ZERO), Ok(None));
    let mut conflict = first.clone();
    conflict[18] ^= 1;
    assert_eq!(rx.ingest(&conflict, Timestamp::ZERO), Err(ConflictingChunk));
    assert_eq!(
        rx.ingest(
            &frames_for(1, b"abcde", config).unwrap()[0],
            Timestamp::ZERO
        ),
        Err(ConflictingChunk)
    );
    assert_eq!(
        rx.ingest(
            &frames_for(2, b"abcde", config).unwrap()[0],
            Timestamp::ZERO
        ),
        Err(BufferBudgetExceeded)
    );
    assert_eq!(rx.payload_buffered_bytes(), 4);
    assert_eq!(rx.buffered_bytes(), 4 + BULK_INTERVAL_OVERHEAD_BYTES);
    assert_eq!(
        rx.ingest(&frames_for(2, b"abcd", cfg_20).unwrap()[0], Timestamp::ZERO),
        Ok(None)
    );
    assert_eq!(
        rx.ingest(&frames_for(3, b"abcd", cfg_20).unwrap()[0], Timestamp::ZERO),
        Err(TooManyConcurrentTransfers)
    );
    assert!(rx.cancel_transfer(2));
    assert!(!rx.cancel_transfer(2));
    // Reusing the SAME `rx` after rejections & cancellation MUST complete transfer 1 cleanly!
    assert_eq!(rx.ingest(&chunks[2], Timestamp::ZERO), Ok(None));
    assert_eq!(
        rx.ingest(&chunks[1], Timestamp::ZERO)
            .unwrap()
            .unwrap()
            .payload,
        b"0123456789"
    );
    assert_eq!(rx.ingest(first, Timestamp::ZERO), Ok(None));
    rx.clear();
    assert_eq!((rx.active_transfers(), rx.buffered_bytes()), (0, 0));
}

#[test]
fn sender_validates_total_and_preferred_chunk_before_start() {
    let mut config = BulkSenderConfig::from_payload_limits(
        PayloadLimits {
            preferred_bulk_chunk: 512,
            ..Default::default()
        },
        1,
    );
    assert_eq!(config.preferred_chunk_wire_bytes, 511);
    config.max_reassembled_bytes = 2;
    assert!(matches!(
        BulkChunkSender::new(1, b"abc", config),
        Err(BulkError::PayloadTooLarge { actual: 3, max: 2 })
    ));
    assert_eq!(
        BulkChunkSender::new(1, b"ab", config)
            .unwrap()
            .total_chunks(),
        1
    );
}

#[test]
fn bulk_preference_is_local_and_widens_for_large_transfers() {
    let config = |preferred_bulk_chunk| {
        BulkSenderConfig::from_payload_limits(
            PayloadLimits {
                preferred_bulk_chunk,
                max_reliable_message: 256 * 1024,
                ..Default::default()
            },
            1,
        )
    };
    for (preference, size) in [(16 * 1024, 40000), (64, 4 * 1024 * 1024)] {
        let data = vec![42; size];
        let mut tx = BulkChunkSender::new(1, data.clone(), config(preference)).unwrap();
        let mut rx = BulkReassembler::new(BulkReassemblerConfig::default()).unwrap();
        let mut frame = Vec::new();
        assert!(tx.peek_next_frame(&mut frame));
        assert_eq!(
            frame.len(),
            (preference - 1).max(BULK_CHUNK_HEADER_BYTES + size.div_ceil(65535))
        );
        let mut done = None;
        while tx.peek_next_frame(&mut frame) {
            done = rx.ingest(&frame, Timestamp::ZERO).unwrap();
            tx.advance();
        }
        assert_eq!(done.unwrap().payload, data);
    }
}

fn frames_for(id: u32, data: &[u8], config: BulkSenderConfig) -> Result<Vec<Vec<u8>>, BulkError> {
    let mut tx = BulkChunkSender::new(id, Payload::copy_from_slice(data), config)?;
    let mut frames = Vec::new();
    let mut buf = Vec::new();
    while tx.peek_next_frame(&mut buf) {
        frames.push(buf.clone());
        tx.advance();
    }
    Ok(frames)
}
#[test]
fn changing_mtu_duplicates_and_stalls() {
    let bytes = b"dynamic transfer";
    let mut tx = BulkChunkSender::new(
        42,
        bytes,
        BulkSenderConfig {
            max_chunk_wire_bytes: 24,
            ..Default::default()
        },
    )
    .unwrap();
    let mut rx = BulkReassembler::new(BulkReassemblerConfig {
        stall_timeout_us: 10,
        ..Default::default()
    })
    .unwrap();
    let mut buf = Vec::new();
    assert!(tx.peek_next_frame(&mut buf));
    let first = buf.clone();
    tx.advance();
    tx.reconfigure_limits(BulkSenderConfig {
        max_chunk_wire_bytes: 24,
        preferred_chunk_wire_bytes: 24,
        ..Default::default()
    })
    .unwrap();
    assert!(tx.peek_next_frame(&mut buf));
    assert_eq!(buf.len(), 24);
    tx.reconfigure_limits(BulkSenderConfig {
        max_chunk_wire_bytes: 21,
        preferred_chunk_wire_bytes: 21,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(rx.ingest(&first, Timestamp(1)), Ok(None));
    assert_eq!(rx.ingest(&first, Timestamp(9)), Ok(None));
    assert_eq!(rx.evict_stalled(Timestamp(11)), 1);
    assert_eq!(rx.buffered_bytes(), 0);
    while tx.peek_next_frame(&mut buf) {
        assert_eq!(rx.ingest(&buf, Timestamp(12)), Ok(None));
        tx.advance();
    }
    assert_eq!(
        rx.ingest(&first, Timestamp(13)).unwrap().unwrap().payload,
        bytes
    );
    assert_eq!(rx.ingest(&first, Timestamp(14)), Ok(None));
    assert_eq!(rx.active_transfers(), 0);
}

#[test]
fn reassembler_coalesces_intervals_and_rejects_checkerboard_fragmentation_dos() {
    let total = (MAX_BULK_DISJOINT_RANGES + 4) * 2;
    let mut rx = BulkReassembler::new(BulkReassemblerConfig {
        max_chunk_wire_bytes: 64,
        max_reassembled_bytes: total,
        max_concurrent_transfers: 2,
        max_total_buffered_bytes: total
            + (MAX_BULK_DISJOINT_RANGES + 2) * BULK_INTERVAL_OVERHEAD_BYTES,
        ..Default::default()
    })
    .unwrap();

    let make_chunk = |transfer_id: u32, offset: u32, byte: u8| {
        let mut frame = Vec::with_capacity(BULK_CHUNK_HEADER_BYTES + 1);
        frame.extend_from_slice(&[2, 0]);
        frame.extend_from_slice(&transfer_id.to_le_bytes());
        frame.extend_from_slice(&(total as u32).to_le_bytes());
        frame.extend_from_slice(&offset.to_le_bytes());
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.push(byte);
        frame
    };

    // Send MAX_BULK_DISJOINT_RANGES alternating 1-byte islands (offsets 0, 2, 4, ...).
    for i in 0..MAX_BULK_DISJOINT_RANGES {
        let frame = make_chunk(9, (i * 2) as u32, (i & 0xFF) as u8);
        assert_eq!(rx.ingest(&frame, Timestamp(1)), Ok(None));
    }
    assert_eq!(
        rx.buffered_bytes(),
        MAX_BULK_DISJOINT_RANGES + MAX_BULK_DISJOINT_RANGES * BULK_INTERVAL_OVERHEAD_BYTES
    );

    // One more non-adjacent island MUST be rejected cleanly with TooManyFragments!
    let dos_frame = make_chunk(9, (MAX_BULK_DISJOINT_RANGES * 2) as u32, 0xEE);
    assert_eq!(
        rx.ingest(&dos_frame, Timestamp(1)),
        Err(BulkError::TooManyFragments)
    );

    // Bridging two adjacent islands (offset 1) MUST coalesce them (+1 byte, -1 run overhead)!
    let before = rx.buffered_bytes();
    let bridge = make_chunk(9, 1, 0xAA);
    assert_eq!(rx.ingest(&bridge, Timestamp(2)), Ok(None));
    assert_eq!(
        rx.buffered_bytes(),
        before + 1 - BULK_INTERVAL_OVERHEAD_BYTES
    );
    assert!(rx.cancel_transfer(9));
    assert_eq!(rx.buffered_bytes(), 0);
}

#[test]
fn bulk_transfer_manager_fans_out_zero_copy_handles_mtu_downshift_and_would_block() {
    let mut sender_mgr = BulkTransferManager::new(BulkManagerConfig {
        framing_overhead_bytes: 1,
        max_reassembled_bytes: 64 * 1024,
        max_outbound_transfers_per_peer: 4,
        max_outbound_bytes_per_peer: 128 * 1024,
        max_global_inbound_bytes: 256 * 1024,
        reassembler: BulkReassemblerConfig::default(),
    })
    .unwrap();
    let mut recv_mgr = BulkTransferManager::new(BulkManagerConfig::default()).unwrap();

    let p1 = SessionId::new(1, 1);
    let p2 = SessionId::new(2, 1);
    let initial_limits = PayloadLimits {
        max_reliable_message: 128,
        preferred_bulk_chunk: 64,
        ..Default::default()
    };
    sender_mgr.register_peer(p1, initial_limits).unwrap();
    sender_mgr.register_peer(p2, initial_limits).unwrap();
    recv_mgr.register_peer(p1, initial_limits).unwrap();
    recv_mgr.register_peer(p2, initial_limits).unwrap();

    // Zero-copy tagged envelope shared across peers.
    let raw: Vec<u8> = (0..200).map(|i| (i % 251) as u8).collect();
    let tagged = encode_tagged_bulk(0x55, &raw);
    let results = sender_mgr.enqueue_broadcast([p1, p2], tagged.clone());
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|(_, r)| r.is_ok()));
    assert_eq!(sender_mgr.pending_outbound_transfers(p1), 1);
    assert_eq!(sender_mgr.pending_outbound_bytes(p1), tagged.len());

    // Drive 1 frame to p1, then simulate WouldBlock, then downshift MTU to 40 bytes mid-flight!
    let mut delivered_p1 = None;
    let mut attempts = 0usize;
    let out1 = sender_mgr
        .drive_peer(p1, 4, |frame| {
            attempts += 1;
            if attempts == 2 {
                return Err(SendError::WouldBlock);
            }
            assert!(frame.len() <= 63);
            delivered_p1 = recv_mgr.ingest_frame(p1, &frame, Timestamp(10)).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(out1.frames_sent, 1);
    assert!(out1.hit_would_block);
    assert_eq!(out1.transfers_completed, 0);
    assert!(delivered_p1.is_none());

    // Dynamic MTU downshift mid-transfer!
    let smaller = PayloadLimits {
        max_reliable_message: 41,
        preferred_bulk_chunk: 41,
        revision: 1,
        ..Default::default()
    };
    sender_mgr.on_payload_limits_changed(p1, smaller).unwrap();
    recv_mgr.on_payload_limits_changed(p1, smaller).unwrap();

    let out2 = sender_mgr
        .drive_peer(p1, 64, |frame| {
            assert!(frame.len() <= 40);
            delivered_p1 = recv_mgr.ingest_frame(p1, &frame, Timestamp(20)).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(out2.transfers_completed, 1);
    assert_eq!(sender_mgr.pending_outbound_transfers(p1), 0);
    assert_eq!(sender_mgr.pending_outbound_bytes(p1), 0);
    let done = delivered_p1.expect("p1 transfer must complete");
    let (kind, inner) = decode_tagged_bulk(&done.payload).expect("tagged header");
    assert_eq!(kind, 0x55);
    assert_eq!(inner, raw);
    // Zero-copy slice check on decoded body!
    assert_eq!(inner.as_ptr(), done.payload.as_ptr().wrapping_add(1));

    // Peer disconnect cleans up all pending queues & reassemblers.
    assert!(sender_mgr.on_peer_disconnected(p2));
    assert_eq!(sender_mgr.pending_outbound_transfers(p2), 0);
    assert_eq!(sender_mgr.peer_count(), 1);
}

#[test]
fn wave_b4_bulk_lazy_memory_global_cap_cancel_slow_drip_and_atomic_replan() {
    // 1. Strictly lazy: a 1-byte chunk claiming total = 4 MiB buffers 1 B + 24 B, NOT 4 MiB!
    let mut rx = BulkReassembler::new(BulkReassemblerConfig {
        max_total_buffered_bytes: 1024,
        max_transfer_duration_us: 100,
        stall_timeout_us: 60,
        ..Default::default()
    })
    .unwrap();
    let mut tiny_claim = Vec::with_capacity(BULK_CHUNK_HEADER_BYTES + 1);
    tiny_claim.extend_from_slice(&[2, 0]);
    tiny_claim.extend_from_slice(&1u32.to_le_bytes()); // id = 1
    tiny_claim.extend_from_slice(&(4 * 1024 * 1024u32).to_le_bytes()); // declared 4 MiB!
    tiny_claim.extend_from_slice(&0u32.to_le_bytes());
    tiny_claim.extend_from_slice(&1u32.to_le_bytes());
    tiny_claim.push(0xAA);
    assert_eq!(rx.ingest(&tiny_claim, Timestamp(10)), Ok(None));
    assert_eq!(rx.payload_buffered_bytes(), 1);
    assert_eq!(rx.buffered_bytes(), 1 + BULK_INTERVAL_OVERHEAD_BYTES);

    // 2. total == 0 frame sharing active transfer_id=1 must return ConflictingChunk, NEVER hijack!
    let zero_hijack = [2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        rx.ingest(&zero_hijack, Timestamp(20)),
        Err(BulkError::ConflictingChunk)
    );
    assert_eq!(rx.active_transfers(), 1);

    // 3. Slow-drip attack: sending 1 new byte every 40 us (< stall_timeout 60 us) still expires
    // at max_transfer_duration_us = 100 us (t = 110)!
    let mut drip = tiny_claim.clone();
    drip[10..14].copy_from_slice(&1u32.to_le_bytes());
    drip[18] = 0xBB;
    assert_eq!(rx.ingest(&drip, Timestamp(50)), Ok(None));
    drip[10..14].copy_from_slice(&2u32.to_le_bytes());
    drip[18] = 0xCC;
    assert_eq!(rx.ingest(&drip, Timestamp(90)), Ok(None));
    assert_eq!(rx.active_transfers(), 1);
    assert_eq!(rx.evict_stalled(Timestamp(110)), 1);
    assert_eq!((rx.active_transfers(), rx.buffered_bytes()), (0, 0));

    // 4. BulkTransferManager global inbound cap, wire cancel frame, atomic replan preserving
    // preferred_bulk_chunk, RX high-water compatibility, and zero-copy WouldBlock retry!
    let mut sender = BulkTransferManager::new(BulkManagerConfig {
        framing_overhead_bytes: 1,
        max_reassembled_bytes: 256 * 1024,
        max_outbound_transfers_per_peer: 4,
        max_outbound_bytes_per_peer: 512 * 1024,
        max_global_inbound_bytes: 120,
        reassembler: BulkReassemblerConfig::default(),
    })
    .unwrap();
    let mut recv = BulkTransferManager::new(BulkManagerConfig {
        framing_overhead_bytes: 1,
        max_reassembled_bytes: 256 * 1024,
        max_global_inbound_bytes: 120,
        reassembler: BulkReassemblerConfig {
            max_total_buffered_bytes: 120,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let p1 = SessionId::new(1, 1);
    let p2 = SessionId::new(2, 1);
    let limits = PayloadLimits {
        max_reliable_message: 256 * 1024,
        preferred_bulk_chunk: 50,
        revision: 1,
        ..Default::default()
    };
    sender.register_peer(p1, limits).unwrap();
    sender.register_peer(p2, limits).unwrap();
    recv.register_peer(p1, limits).unwrap();
    recv.register_peer(p2, limits).unwrap();

    // Unknown peer returns Err(UnknownPeer).
    assert_eq!(
        sender.drive_peer(SessionId::new(99, 1), 1, |_| Ok(())),
        Err(BulkError::UnknownPeer)
    );

    // Enqueue 100-byte transfer on p1 and 100-byte transfer on p2.
    let id1 = sender.enqueue(p1, vec![1u8; 100]).unwrap();
    let _id2 = sender.enqueue(p2, vec![2u8; 100]).unwrap();

    // Cached Payload retry: WouldBlock retry reuses the exact same Payload pointer!
    let mut seen_ptrs = Vec::new();
    let wb = sender
        .drive_peer(p1, 1, |frame| {
            seen_ptrs.push(frame.as_ptr());
            Err(SendError::WouldBlock)
        })
        .unwrap();
    assert!(wb.hit_would_block);
    let mut first_p1_frame = None;
    let ok1 = sender
        .drive_peer(p1, 1, |frame| {
            seen_ptrs.push(frame.as_ptr());
            first_p1_frame = Some(frame);
            Ok(())
        })
        .unwrap();
    assert_eq!(ok1.frames_sent, 1);
    assert_eq!(seen_ptrs[0], seen_ptrs[1]);
    let frame1 = first_p1_frame.unwrap();
    assert!(frame1.len() <= 49);

    // MTU shrink: max_reliable_message stays 256 KiB while preferred_bulk_chunk shrinks 50 -> 35.
    // Must shrink chunk size to <= 34, NEVER blow up to 256 KiB!
    let shrunk = PayloadLimits {
        max_reliable_message: 256 * 1024,
        preferred_bulk_chunk: 35,
        revision: 2,
        ..Default::default()
    };
    sender.on_payload_limits_changed(p1, shrunk).unwrap();
    // Stale revision 1 is ignored.
    sender.on_payload_limits_changed(p1, limits).unwrap();
    // Non-atomic rollback check: invalid shrink to 20 B with a 100_000 B second transfer fails
    // atomically without mutating earlier sender!
    let big_id = sender.enqueue(p1, vec![9u8; 100_000]).unwrap();
    let impossible = PayloadLimits {
        max_reliable_message: 20, // 1 B body -> needs 100_000 > u16::MAX chunks
        preferred_bulk_chunk: 20,
        revision: 3,
        ..Default::default()
    };
    assert_eq!(
        sender.on_payload_limits_changed(p1, impossible),
        Err(BulkError::TooManyChunks)
    );
    assert!(sender.cancel_outbound(p1, big_id));

    // Next frame from p1 obeys shrunk preferred_bulk_chunk (exact 34 B at exact offset 31),
    // proving the failed shrink rolled back atomically!
    let mut second_p1_frame = None;
    let _ = sender
        .drive_peer(p1, 1, |frame| {
            assert_eq!(frame.len(), 34);
            let offset = u32::from_le_bytes(frame[10..14].try_into().unwrap());
            assert_eq!(offset, 31);
            second_p1_frame = Some(frame);
            Ok(())
        })
        .unwrap();

    // Receiver shrinks TX limits BEFORE the pre-shrink 49-byte frame arrives -> RX high-water
    // compatibility still accepts `frame1` cleanly!
    recv.on_payload_limits_changed(
        p1,
        PayloadLimits {
            max_reliable_message: 35,
            preferred_bulk_chunk: 35,
            revision: 2,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(recv.ingest_frame(p1, &frame1, Timestamp(10)), Ok(None));
    assert!(recv.global_buffered_inbound_bytes() > 0);

    // Send 2 frames from p2; global cap (120 B) rejects p2's second chunk while p1 holds ~55 B.
    let mut p2_frames = Vec::new();
    let _ = sender
        .drive_peer(p2, 2, |f| {
            p2_frames.push(f);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        recv.ingest_frame(p2, &p2_frames[0], Timestamp(11)),
        Ok(None)
    );
    assert_eq!(
        recv.ingest_frame(p2, &p2_frames[1], Timestamp(12)),
        Err(BulkError::BufferBudgetExceeded)
    );

    // Cancel partially-sent transfer `id1` -> emits wire FLAG_CANCEL frame -> receiver frees p1's
    // buffer immediately AND ignores late `second_p1_frame` instead of resurrecting!
    assert!(sender.cancel_outbound(p1, id1));
    let mut cancel_wire = None;
    let c_out = sender
        .drive_peer(p1, 1, |frame| {
            cancel_wire = Some(frame);
            Ok(())
        })
        .unwrap();
    assert_eq!(c_out.frames_sent, 1);
    assert_eq!(
        recv.ingest_frame(p1, &cancel_wire.unwrap(), Timestamp(13)),
        Ok(None)
    );
    assert_eq!(recv.active_inbound_transfers(p1), 0);
    assert_eq!(recv.buffered_inbound_bytes(p1), 0);
    // Late chunk cannot resurrect cancelled transfer!
    assert_eq!(
        recv.ingest_frame(p1, &second_p1_frame.unwrap(), Timestamp(14)),
        Ok(None)
    );
    assert_eq!(recv.active_inbound_transfers(p1), 0);
    // Now p2 fits inside global cap!
    assert_eq!(
        recv.ingest_frame(p2, &p2_frames[1], Timestamp(15)),
        Ok(None)
    );
    assert!(recv.cancel_inbound(p2, 1));
    assert_eq!(recv.global_buffered_inbound_bytes(), 0);
}

#[test]
fn wave_b5_bulk_first_principles_oracles() {
    // 1. Codex P1-1 exact repro: 2_097_121 B transfer hits WouldBlock, then an unrelated
    // PayloadLimits revision (only max_unreliable_payload changes) arrives -> MUST NOT replan or
    // corrupt chunk offsets; then an actual reliable shrink invalidates cached frame cleanly!
    let total_len = 2_097_121usize;
    let big_data: Vec<u8> = (0..total_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let mut sender = BulkTransferManager::new(BulkManagerConfig {
        framing_overhead_bytes: 1,
        max_reassembled_bytes: 4 * 1024 * 1024,
        max_outbound_transfers_per_peer: 2,
        max_outbound_bytes_per_peer: 4 * 1024 * 1024,
        max_global_inbound_bytes: 4 * 1024 * 1024 + 4096,
        reassembler: BulkReassemblerConfig {
            max_reassembled_bytes: 4 * 1024 * 1024,
            max_total_buffered_bytes: 4 * 1024 * 1024 + 4096,
            ..Default::default()
        },
    })
    .unwrap();
    let mut recv = BulkTransferManager::new(BulkManagerConfig {
        framing_overhead_bytes: 1,
        max_reassembled_bytes: 4 * 1024 * 1024,
        max_global_inbound_bytes: 4 * 1024 * 1024 + 4096,
        reassembler: BulkReassemblerConfig {
            max_reassembled_bytes: 4 * 1024 * 1024,
            max_total_buffered_bytes: 4 * 1024 * 1024 + 4096,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let peer = SessionId::new(1, 1);
    let initial = PayloadLimits {
        max_unreliable_payload: 1200,
        max_reliable_message: 262_144,
        preferred_bulk_chunk: 65_536,
        revision: 1,
    };
    sender.register_peer(peer, initial).unwrap();
    recv.register_peer(peer, initial).unwrap();
    let _tid = sender.enqueue(peer, big_data.clone()).unwrap();

    // Send 1 chunk, then hit WouldBlock on chunk 2 (staging it in cache).
    let mut received = None;
    let mut attempt = 0usize;
    let out = sender
        .drive_peer(peer, 4, |frame| {
            attempt += 1;
            if attempt == 2 {
                return Err(SendError::WouldBlock);
            }
            received = recv.ingest_frame(peer, &frame, Timestamp(10)).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(out.frames_sent, 1);
    assert!(out.hit_would_block);

    // Revision bump with ONLY max_unreliable_payload changed -> reliable chunk layout unchanged!
    let unrel_only = PayloadLimits {
        max_unreliable_payload: 900,
        revision: 2,
        ..initial
    };
    sender.on_payload_limits_changed(peer, unrel_only).unwrap();
    recv.on_payload_limits_changed(peer, unrel_only).unwrap();

    // Send 1 more chunk (cached frame) then hit WouldBlock again, then shrink reliable chunk size!
    attempt = 0;
    let out2 = sender
        .drive_peer(peer, 4, |frame| {
            attempt += 1;
            if attempt == 2 {
                return Err(SendError::WouldBlock);
            }
            received = recv.ingest_frame(peer, &frame, Timestamp(20)).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(out2.frames_sent, 1);
    assert!(out2.hit_would_block);

    // Real reliable shrink while a WouldBlock frame is cached MUST rebuild at the exact cursor!
    let shrunk_rel = PayloadLimits {
        max_unreliable_payload: 900,
        max_reliable_message: 65_536,
        preferred_bulk_chunk: 32_768,
        revision: 3,
    };
    sender.on_payload_limits_changed(peer, shrunk_rel).unwrap();
    recv.on_payload_limits_changed(peer, shrunk_rel).unwrap();

    let out3 = sender
        .drive_peer(peer, 512, |frame| {
            assert!(frame.len() <= 32_767);
            received = recv.ingest_frame(peer, &frame, Timestamp(30)).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(out3.transfers_completed, 1);
    assert_eq!(received.expect("transfer must complete").payload, big_data);

    // 2. Gemini #1 P1-1 / Codex P2-1, P2-2: reverse-order AND alternating-bridge reassembly
    // on a large transfer (256 KiB in 1 KiB chunks) stays fast, exact, and frees all memory!
    let payload_256k: Vec<u8> = (0usize..256 * 1024)
        .map(|i| (i.wrapping_mul(17) & 0xFF) as u8)
        .collect();
    let chunk_cfg = BulkSenderConfig {
        max_chunk_wire_bytes: BULK_CHUNK_HEADER_BYTES + 1024,
        preferred_chunk_wire_bytes: BULK_CHUNK_HEADER_BYTES + 1024,
        max_reassembled_bytes: 512 * 1024,
    };
    let mut rx = BulkReassembler::new(BulkReassemblerConfig {
        max_chunk_wire_bytes: BULK_CHUNK_HEADER_BYTES + 1024,
        max_reassembled_bytes: 512 * 1024,
        max_total_buffered_bytes: 512 * 1024 + 4096,
        max_transfer_duration_us: 100,
        stall_timeout_us: 50,
        ..Default::default()
    })
    .unwrap();
    // Reverse order
    let rev_frames = frames_for(10, &payload_256k, chunk_cfg).unwrap();
    let mut rev_done = None;
    for f in rev_frames.iter().rev() {
        rev_done = rx.ingest(f, Timestamp(1)).unwrap();
    }
    assert_eq!(rev_done.unwrap().payload, payload_256k);
    assert_eq!((rx.active_transfers(), rx.buffered_bytes()), (0, 0));

    // Alternating bridge order (32 even chunks, then 32 odd bridges)
    let bridge_data: Vec<u8> = (0..64 * 1024).map(|i| ((i ^ 0x5A) & 0xFF) as u8).collect();
    let bridge_frames = frames_for(11, &bridge_data, chunk_cfg).unwrap();
    let mut bridge_done = None;
    for (idx, f) in bridge_frames.iter().enumerate() {
        if idx % 2 == 0 {
            assert_eq!(rx.ingest(f, Timestamp(2)).unwrap(), None);
        }
    }
    for (idx, f) in bridge_frames.iter().enumerate() {
        if idx % 2 == 1 {
            bridge_done = rx.ingest(f, Timestamp(3)).unwrap();
        }
    }
    assert_eq!(bridge_done.unwrap().payload, bridge_data);
    assert_eq!((rx.active_transfers(), rx.buffered_bytes()), (0, 0));

    // 3. Anti-resurrection on BOTH cancel_transfer AND max_transfer_duration_us expiry!
    let small_frames = frames_for(12, &[5u8; 4096], chunk_cfg).unwrap();
    assert_eq!(rx.ingest(&small_frames[0], Timestamp(10)), Ok(None));
    assert!(rx.cancel_transfer(12));
    assert_eq!(rx.ingest(&small_frames[1], Timestamp(11)), Ok(None));
    assert_eq!(rx.active_transfers(), 0);

    let expire_frames = frames_for(13, &[6u8; 4096], chunk_cfg).unwrap();
    assert_eq!(rx.ingest(&expire_frames[0], Timestamp(20)), Ok(None));
    // Touch at t=60 (< stall 50) then expire at t=120 (>= max_transfer_duration_us 100).
    assert_eq!(rx.ingest(&expire_frames[1], Timestamp(60)), Ok(None));
    assert_eq!(rx.evict_stalled(Timestamp(120)), 1);
    // Late chunk after max-duration expiry MUST NOT resurrect transfer 13!
    assert_eq!(rx.ingest(&expire_frames[2], Timestamp(121)), Ok(None));
    assert_eq!(rx.active_transfers(), 0);

    // 4. Lazy global stall eviction + pending_cancel_count / has_pending_outbound_work!
    let mut tx_m = BulkTransferManager::new(BulkManagerConfig {
        framing_overhead_bytes: 0,
        max_reassembled_bytes: 4096,
        max_global_inbound_bytes: 60,
        reassembler: BulkReassemblerConfig {
            max_total_buffered_bytes: 60,
            stall_timeout_us: 50,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let mut rx_m = BulkTransferManager::new(BulkManagerConfig {
        framing_overhead_bytes: 0,
        max_reassembled_bytes: 4096,
        max_global_inbound_bytes: 60,
        reassembler: BulkReassemblerConfig {
            max_total_buffered_bytes: 60,
            stall_timeout_us: 50,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let lim = PayloadLimits {
        max_reliable_message: 40,
        preferred_bulk_chunk: 40,
        ..Default::default()
    };
    let pa = SessionId::new(10, 1);
    let pb = SessionId::new(11, 1);
    tx_m.register_peer(pa, lim).unwrap();
    tx_m.register_peer(pb, lim).unwrap();
    rx_m.register_peer(pa, lim).unwrap();
    rx_m.register_peer(pb, lim).unwrap();
    let ta = tx_m.enqueue(pa, vec![1u8; 44]).unwrap();
    let _tb = tx_m.enqueue(pb, vec![2u8; 44]).unwrap();
    let mut fa = Vec::new();
    let mut fb = Vec::new();
    let _ = tx_m
        .drive_peer(pa, 1, |f| {
            fa.push(f);
            Ok(())
        })
        .unwrap();
    let _ = tx_m
        .drive_peer(pb, 1, |f| {
            fb.push(f);
            Ok(())
        })
        .unwrap();
    // pa takes 22B + 24B = 46B of global 60B budget; pb cannot fit at t=10.
    assert_eq!(rx_m.ingest_frame(pa, &fa[0], Timestamp(10)), Ok(None));
    assert_eq!(
        rx_m.ingest_frame(pb, &fb[0], Timestamp(20)),
        Err(BulkError::BufferBudgetExceeded)
    );
    // At t=65 (> pa's 50us stall timeout), pb's ingest_frame lazily evicts pa and succeeds!
    assert_eq!(rx_m.ingest_frame(pb, &fb[0], Timestamp(65)), Ok(None));
    assert_eq!(rx_m.active_inbound_transfers(pa), 0);
    assert_eq!(rx_m.active_inbound_transfers(pb), 1);

    // Cancel pa's remaining outbound transfer -> has_pending_outbound_work stays true until cancel
    // wire frame is actually drained!
    assert!(tx_m.cancel_outbound(pa, ta));
    assert_eq!(tx_m.pending_outbound_transfers(pa), 0);
    assert_eq!(tx_m.pending_cancel_count(pa), 1);
    assert!(tx_m.has_pending_outbound_work(pa));
    assert!(tx_m.has_any_pending_outbound_work());
    let _ = tx_m.drive_peer(pa, 4, |_| Ok(())).unwrap();
    assert_eq!(tx_m.pending_cancel_count(pa), 0);
    assert!(!tx_m.has_pending_outbound_work(pa));
}
