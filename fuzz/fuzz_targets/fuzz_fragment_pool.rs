#![no_main]

use libfuzzer_sys::fuzz_target;
use reelback_core::{BulkReassembler, BulkReassemblerConfig};

fuzz_target!(|data: &[u8]| {
    let config = BulkReassemblerConfig {
        max_chunk_wire_bytes: 1024,

        max_reassembled_bytes: 64 * 1024,
        max_concurrent_transfers: 4,
        max_total_buffered_bytes: 32 * 1024,
        ..Default::default()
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
        let _ = reassembler.ingest(frame, reelback_core::Timestamp(pos as u64));
        assert!(reassembler.buffered_bytes() <= config.max_total_buffered_bytes);
        assert!(reassembler.active_transfers() <= config.max_concurrent_transfers);
    }
});
