use reelback_core::{
    BULK_CHUNK_HEADER_BYTES, BulkChunkConfig, BulkChunkSender, BulkError, BulkReassembler,
    CompletedBulkTransfer, PayloadLimits, encode_bulk_chunks,
};

#[test]
fn checkpoint_retries_and_reassembles_final_chunk_first() {
    let config = BulkChunkConfig::from_payload_limits(PayloadLimits {
        max_reliable_message: 256 * 1024,
        preferred_bulk_chunk: 256 * 1024,
        ..Default::default()
    });
    assert_eq!(config, BulkChunkConfig::default());
    let data: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let mut tx = BulkChunkSender::new(42, &data, config).unwrap();
    assert_eq!((tx.transfer_id(), tx.total_chunks()), (42, 17));
    let mut rx = BulkReassembler::new(config).unwrap();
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
    for frame in frames.iter().rev() {
        assert!(result.is_none());
        result = rx.ingest(frame).unwrap();
        if result.is_none() {
            assert_eq!(rx.ingest(frame), Ok(None));
            assert_eq!(rx.buffered_bytes(), data.len());
        }
    }
    assert_eq!(
        result.unwrap(),
        CompletedBulkTransfer {
            transfer_id: 42,
            payload: data
        }
    );
    assert_eq!((rx.active_transfers(), rx.buffered_bytes()), (0, 0));
}

#[test]
fn empty_and_multi_bitmap_transfers_cover_wire_boundaries() {
    let mut rx = BulkReassembler::new(BulkChunkConfig::default()).unwrap();
    let small_cfg = BulkChunkConfig {
        max_chunk_wire_bytes: 15,
        ..BulkChunkConfig::default()
    };
    for n in [0, 1, 2, 63, 64, 65, 130] {
        let data: Vec<_> = (0..n).collect();
        let frames = encode_bulk_chunks(7, &data, small_cfg).unwrap();
        if n == 0 {
            assert_eq!(frames, vec![vec![1, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]]);
        }
        let results: Vec<_> = frames
            .iter()
            .filter_map(|f| rx.ingest(f).unwrap())
            .collect();
        assert_eq!(
            results,
            vec![CompletedBulkTransfer {
                transfer_id: 7,
                payload: data
            }]
        );
    }
    assert_eq!(
        encode_bulk_chunks(0, &[], small_cfg),
        Err(BulkError::ZeroTransferId)
    );
    assert_eq!(
        encode_bulk_chunks(
            1,
            &[],
            BulkChunkConfig {
                max_chunk_wire_bytes: BULK_CHUNK_HEADER_BYTES,
                ..BulkChunkConfig::default()
            }
        ),
        Err(BulkError::FrameTooSmall)
    );
    assert_eq!(
        encode_bulk_chunks(1, &vec![0; 65536], small_cfg),
        Err(BulkError::TooManyChunks)
    );
}

#[test]
fn rejects_bad_geometry_conflicts_and_excess_reservations_without_poisoning_progress() {
    use BulkError::*;
    let config = BulkChunkConfig {
        max_chunk_wire_bytes: 18,
        preferred_chunk_wire_bytes: 0,
        max_reassembled_bytes: 10,
        max_concurrent_transfers: 2,
        max_total_buffered_bytes: 14,
    };
    assert!(matches!(
        BulkReassembler::new(BulkChunkConfig {
            max_chunk_wire_bytes: 14,
            ..config
        }),
        Err(InvalidConfig)
    ));
    let mut rx = BulkReassembler::new(config).unwrap();
    let chunks = encode_bulk_chunks(1, b"0123456789", config).unwrap();
    let cfg_16 = BulkChunkConfig {
        max_chunk_wire_bytes: 16,
        ..config
    };
    let first = &chunks[0];
    for (index, value, error) in [
        (0, 2, UnsupportedVersion(2)),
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
        (10, 3, MalformedFrame),
        (12, 0, MalformedFrame),
        (12, 2, MalformedFrame),
    ] {
        let mut bad = first.clone();
        bad[index] = value;
        assert_eq!(rx.ingest(&bad), Err(error));
    }
    assert_eq!(rx.ingest(&first[..13]), Err(FrameTooSmall));
    assert_eq!(rx.ingest(&first[..17]), Err(MalformedFrame));
    assert_eq!(rx.ingest(&chunks[2][..15]), Err(MalformedFrame));
    assert_eq!(
        rx.ingest(&[0; 19]),
        Err(PayloadTooLarge {
            actual: 19,
            max: 18
        })
    );
    assert_eq!(rx.active_transfers(), 0);
    assert_eq!(rx.ingest(first), Ok(None));
    let mut conflict = first.clone();
    conflict[14] ^= 1;
    assert_eq!(rx.ingest(&conflict), Err(ConflictingChunk));
    assert_eq!(
        rx.ingest(&encode_bulk_chunks(1, b"abcde", config).unwrap()[0]),
        Err(ConflictingChunk)
    );
    assert_eq!(
        rx.ingest(&encode_bulk_chunks(2, b"abcde", config).unwrap()[0]),
        Err(BufferBudgetExceeded)
    );
    assert_eq!(rx.buffered_bytes(), 10);
    assert_eq!(
        rx.ingest(&encode_bulk_chunks(2, b"abcd", cfg_16).unwrap()[0]),
        Ok(None)
    );
    assert_eq!(
        rx.ingest(&encode_bulk_chunks(3, b"abcd", cfg_16).unwrap()[0]),
        Err(TooManyConcurrentTransfers)
    );
    assert!(rx.cancel_transfer(2));
    assert!(!rx.cancel_transfer(2));
    assert_eq!(rx.ingest(&chunks[2]), Ok(None));
    assert_eq!(
        rx.ingest(&chunks[1]).unwrap().unwrap().payload,
        b"0123456789"
    );
    rx.ingest(first).unwrap();
    rx.clear();
    assert_eq!((rx.active_transfers(), rx.buffered_bytes()), (0, 0));
}

#[test]
fn sender_validates_total_and_preferred_chunk_before_start() {
    let mut config = BulkChunkConfig::from_payload_limits(PayloadLimits {
        preferred_bulk_chunk: 512,
        ..Default::default()
    });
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
        BulkChunkConfig::from_payload_limits(PayloadLimits {
            preferred_bulk_chunk,
            max_reliable_message: 256 * 1024,
            ..Default::default()
        })
    };
    for (preference, size) in [(16 * 1024, 40000), (64, 4 * 1024 * 1024)] {
        let data = vec![42; size];
        let mut tx = BulkChunkSender::new(1, &data, config(preference)).unwrap();
        let mut rx = BulkReassembler::new(config(8192)).unwrap();
        let mut frame = Vec::new();
        assert!(tx.peek_next_frame(&mut frame));
        assert_eq!(
            frame.len(),
            (preference - 1).max(BULK_CHUNK_HEADER_BYTES + size.div_ceil(65535))
        );
        let mut done = None;
        while tx.peek_next_frame(&mut frame) {
            done = rx.ingest(&frame).unwrap();
            tx.advance();
        }
        assert_eq!(done.unwrap().payload, data);
    }
}
