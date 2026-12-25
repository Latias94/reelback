//! Consolidated Sans-IO VOPR DST, Cartesian Contract Matrix, and Cross-Architecture Golden
//! Determinism suite (matklad single-binary pattern for fast incremental linking).
//!
//! Scale seed budgets in CI/nightly via `REELBACK_DST_SEEDS=<N>` or reproduce any single failure
//! deterministically via `REELBACK_DST_SEED=<u64|0xhex>`.

mod contract_matrix;
mod determinism_golden;
mod dst_mode_a;
mod dst_mode_b;
mod dst_mode_c;

/// Resolves the deterministic seed list from `REELBACK_DST_SEED` (single reproducer) or
/// `REELBACK_DST_SEEDS` (batch count), falling back to `default_count`.
pub fn dst_seeds(base_salt: u64, default_count: usize) -> Vec<u64> {
    if let Ok(raw) = std::env::var("REELBACK_DST_SEED") {
        let trimmed = raw.trim();
        let parsed = if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16)
        } else {
            trimmed.parse::<u64>()
        };
        if let Ok(seed) = parsed {
            return vec![seed];
        }
    }

    let count = std::env::var("REELBACK_DST_SEEDS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_count);

    (0..count as u64)
        .map(|i| base_salt ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .collect()
}
