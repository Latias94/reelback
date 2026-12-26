#![no_main]

use libfuzzer_sys::fuzz_target;
use reelback_core::{REELBACK_REPLAY_MAGIC, ReplayPlayer};
use reelback_trace::{TraceDocument, TraceReader, frame_to_json};

fuzz_target!(|data: &[u8]| {
    const MAX_BUDGET: usize = 64 * 1024;

    // 1. Raw untrusted bytes directly into both checksummed binary decoders.
    let _ = TraceReader::from_bytes(data, MAX_BUDGET);
    let _ = ReplayPlayer::from_bytes(data, MAX_BUDGET);

    // 2. Checksum-penetrating RBTRC01 fuzzing: wrap fuzzed body with valid magic + version + BLAKE3
    //    trailer so libFuzzer exercises every header, dictionary, frame, component, and event parser.
    if data.len() <= MAX_BUDGET - 42 {
        let mut framed = Vec::with_capacity(10 + data.len() + 32);
        framed.extend_from_slice(b"RBTRC01\0");
        framed.extend_from_slice(&1u16.to_le_bytes());
        framed.extend_from_slice(data);
        let digest = blake3::hash(&framed);
        framed.extend_from_slice(digest.as_bytes());
        if let Ok(doc) = TraceReader::from_bytes(&framed, MAX_BUDGET) {
            for frame in doc.frames.iter().take(16) {
                let _ = frame_to_json(frame, &doc.dict);
            }
            let _ = TraceDocument::merge_timelines(&[("fuzz", &doc)]);
        }
    }

    // 3. Checksum-penetrating RBRPLY01 fuzzing: wrap fuzzed records with a valid 88-byte header
    //    and domain-separated BLAKE3 digest so libFuzzer exercises every record parser & seeker.
    if data.len() >= 4 && data.len() <= MAX_BUDGET - 88 {
        let record_count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let body = &data[4..];
        let mut prefix = Vec::with_capacity(56);
        prefix.extend_from_slice(&REELBACK_REPLAY_MAGIC);
        prefix.extend_from_slice(&1u16.to_le_bytes()); // version
        prefix.extend_from_slice(&0x1234_5678u64.to_le_bytes()); // match_seed
        prefix.extend_from_slice(&60u16.to_le_bytes()); // tick_rate_hz
        prefix.extend_from_slice(&[0u8; 32]); // schema_fingerprint
        prefix.extend_from_slice(&record_count.to_le_bytes());

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"reelback.replay.v1");
        hasher.update(&prefix);
        hasher.update(body);
        let digest = hasher.finalize();

        let mut replay = Vec::with_capacity(88 + body.len());
        replay.extend_from_slice(&prefix);
        replay.extend_from_slice(digest.as_bytes());
        replay.extend_from_slice(body);

        if let Ok(player) = ReplayPlayer::from_bytes(&replay, MAX_BUDGET) {
            let limit = player.total_records().min(128);
            for idx in 0..limit {
                let _ = player.record_ref(idx);
            }
            let _ = player.seek_keyframe_at_or_before(u64::MAX);
        }
    }
});
