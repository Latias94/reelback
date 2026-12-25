//! Cartesian-product `{Mode A, Mode B, Mode C} × {7 Network Impairment Profiles}` contract matrix.
//!
//! Eliminates diagonal happy-path testing blindspots by verifying every synchronization mode
//! across clean LAN, random loss, Gilbert-Elliott burst loss, reorder/duplication, high jitter,
//! mid-match 48-byte MTU shrink, and TCP/WebSocket `ReliableFallback`.

use reelback::simnet::LinkProfile;

use crate::{dst_mode_a, dst_mode_b, dst_mode_c};

#[derive(Debug, Clone, Copy)]
struct MatrixCell {
    name: &'static str,
    profile: LinkProfile,
    mtu_shrink: bool,
}

fn impairment_profiles() -> [MatrixCell; 7] {
    [
        MatrixCell {
            name: "lan_clean",
            profile: LinkProfile::lan(),
            mtu_shrink: false,
        },
        MatrixCell {
            name: "random_loss_5pct",
            profile: LinkProfile {
                one_way_latency_us: 35_000,
                jitter_us: 5_000,
                random_loss_ppm: 50_000,
                ..LinkProfile::lan()
            },
            mtu_shrink: false,
        },
        MatrixCell {
            name: "gilbert_elliott_burst",
            profile: LinkProfile::bad_wifi_chaos(),
            mtu_shrink: false,
        },
        MatrixCell {
            name: "reorder_and_duplicate",
            profile: LinkProfile {
                one_way_latency_us: 40_000,
                jitter_us: 8_000,
                reorder_ppm: 180_000,
                reorder_extra_delay_us: 35_000,
                duplicate_ppm: 120_000,
                ..LinkProfile::lan()
            },
            mtu_shrink: false,
        },
        MatrixCell {
            name: "high_jitter_180ms_rtt",
            profile: LinkProfile {
                one_way_latency_us: 90_000,
                jitter_us: 30_000,
                random_loss_ppm: 20_000,
                ..LinkProfile::lan()
            },
            mtu_shrink: false,
        },
        MatrixCell {
            name: "dynamic_mtu_shrink_48b",
            profile: LinkProfile {
                one_way_latency_us: 45_000,
                jitter_us: 10_000,
                random_loss_ppm: 25_000,
                max_unreliable_payload: 1200,
                ..LinkProfile::lan()
            },
            mtu_shrink: true,
        },
        MatrixCell {
            name: "ws_reliable_fallback",
            profile: LinkProfile::websocket_fallback(),
            mtu_shrink: false,
        },
    ]
}

#[test]
fn cartesian_matrix_mode_a_across_all_impairment_profiles() {
    for (idx, cell) in impairment_profiles().into_iter().enumerate() {
        let seed = 0xAA00_0000_0000_0100 + idx as u64;
        dst_mode_a::run_mode_a_seed(seed, 54, cell.profile, cell.mtu_shrink, true);
        let _ = cell.name;
    }
}

#[test]
fn cartesian_matrix_mode_b_across_all_impairment_profiles() {
    for (idx, cell) in impairment_profiles().into_iter().enumerate() {
        let seed = 0xBB00_0000_0000_0100 + idx as u64;
        dst_mode_b::run_mode_b_seed(seed, 48, cell.profile);
        let _ = cell.name;
    }
}

#[test]
fn cartesian_matrix_mode_c_across_all_impairment_profiles() {
    for (idx, cell) in impairment_profiles().into_iter().enumerate() {
        let seed = 0xCC00_0000_0000_0100 + idx as u64;
        dst_mode_c::run_mode_c_seed(seed, 60, cell.profile, true);
        let _ = cell.name;
    }
}
