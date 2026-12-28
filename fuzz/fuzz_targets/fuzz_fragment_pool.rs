#![no_main]

use libfuzzer_sys::fuzz_target;
use reelback_core::{BulkChunkConfig, BulkReassembler};

fuzz_target!(|data: &[u8]| {
    let config = BulkChunkConfig {
        max_chunk_wire_bytes: 1024,
        preferred_chunk_wire_bytes: 1024,
        max_total_payload_bytes: 64 * 1024,
        max_concurrent_transfers: 4,
        max_total_buffered_bytes: 32 * 1024,
    };
    let Ok(mut reassembler) = BulkReassembler::new(config) else {
        return;
    };
    let mut pos = 0usize;
    while pos + 2 <= data.len() {
        let len = usize::from(u16::from_le_bytes([data[pos], data[pos + 1]])) % 1200;
        pos += 2;
        let take = len.min(data.len() - pos);
        let frame = &data[pos..pos + take];
        pos += take;
        let _ = reassembler.ingest(frame);
        assert!(reassembler.buffered_bytes() <= config.max_total_buffered_bytes);
        assert!(reassembler.active_transfer_count() <= config.max_concurrent_transfers);
    }
});
