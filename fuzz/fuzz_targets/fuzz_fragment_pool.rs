#![no_main]

use libfuzzer_sys::fuzz_target;
use reelback_core::{FragmentHeader, LazyFragmentPool, SessionId, Timestamp};
use reelback_wire::DecodeBudget;

fuzz_target!(|data: &[u8]| {
    let budget = DecodeBudget {
        max_reliable_message_bytes: 64 * 1024,
        max_per_peer_reassembly_bytes: 16 * 1024,
        max_global_reassembly_bytes: 32 * 1024,
        ..DecodeBudget::default()
    };
    let mut pool = LazyFragmentPool::new(budget, 5_000_000);
    let mut pos = 0usize;
    let mut now_us = 0u64;

    while pos + 14 <= data.len() {
        let op = data[pos] % 4;
        let sess = SessionId::new(u32::from(data[pos + 1] % 4) + 1, 1);
        let transfer_id =
            u32::from_le_bytes([data[pos + 2], data[pos + 3], data[pos + 4], data[pos + 5]]);
        let part_idx = u16::from_le_bytes([data[pos + 6], data[pos + 7]]);
        let part_count = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let declared_total_bytes =
            usize::from(u16::from_le_bytes([data[pos + 10], data[pos + 11]]));
        let chunk_len = usize::from(data[pos + 12]);
        now_us = now_us.saturating_add(u64::from(data[pos + 13]) * 50_000);
        pos += 14;

        let take = chunk_len.min(data.len() - pos);
        let chunk = &data[pos..pos + take];
        pos += take;

        match op {
            0 | 1 => {
                let _ = pool.insert_fragment(
                    sess,
                    FragmentHeader {
                        transfer_id,
                        part_idx,
                        part_count,
                        declared_total_bytes,
                    },
                    chunk,
                    Timestamp::from_micros(now_us),
                );
            }
            2 => {
                let _ = pool.evict_expired(Timestamp::from_micros(now_us));
            }
            _ => {
                pool.clear_session(sess);
            }
        }

        // Security invariant: global and per-peer accounted bytes MUST NEVER exceed configured caps.
        assert!(pool.global_accounted_bytes() <= budget.max_global_reassembly_bytes);
        assert!(pool.peer_accounted_bytes(sess) <= budget.max_per_peer_reassembly_bytes);
    }
});
