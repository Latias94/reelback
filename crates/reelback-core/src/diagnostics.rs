//! Zero-cost telemetry sink, desync forensics DTOs, and NetDbg snapshot types.

use crate::identity::PeerId;
use crate::timeline::{BeforeFrame, CompletedTick, VerificationFrontier};

/// One deterministic pipeline stage digest (maps directly to Baryx 6-stage `DeterminismLog`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageDigestEntry {
    /// Simulation step index.
    pub step_index: u64,
    /// Backend-defined stage ordinal (`0..6` for Baryx).
    pub stage_id: u8,
    /// 256-bit BLAKE3 stage digest.
    pub digest: [u8; 32],
}

/// Structured divergence report emitted when confirmed digests disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesyncReport {
    /// Tick on which divergence was detected.
    pub detected_tick: CompletedTick,
    /// Earliest tick proven divergent by cumulative settled prefix bisection (`None` until bisected).
    pub first_divergent_tick: Option<CompletedTick>,
    /// Local 256-bit state digest.
    pub local_digest: [u8; 32],
    /// Remote authoritative 256-bit state digest.
    pub remote_digest: [u8; 32],
    /// Fortress-style `ChecksumBasis` token active at `detected_tick`.
    pub basis_token: u64,
    /// First divergent physics stage ordinal proven by comparing per-stage digests (`None` until compared).
    pub first_divergent_stage: Option<u8>,
}

/// Read-only NetDbg summary DTO suitable for external editor/overlay telemetry without coupling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetDbgSnapshot {
    /// Current local simulation frame.
    pub current_frame: BeforeFrame,
    /// Four-stage verification frontier.
    pub frontier: VerificationFrontier,
    /// Active clock dilation multiplier in per-mille (`1000` = `1.0x`).
    pub clock_speed_permille: u16,
    /// Active discrete input delay in ticks.
    pub input_delay_ticks: u8,
    /// Smoothed RTT in microseconds, if known.
    pub smoothed_rtt_us: Option<u64>,
    /// Longest consecutive lost packet run observed in the active telemetry window.
    pub max_consecutive_lost_run: u16,
    /// Cumulative rollback replay steps executed.
    pub total_replay_steps: u64,
    /// Cumulative extra wakes caused by Mode B reconciliation (Measured metric).
    pub reconciliation_wakes: u64,
    /// Cumulative software retransmissions (must remain `0` on smart transports).
    pub software_retransmits: u64,
}

/// Observability event emitted by `reelback-core` to an optional [`TelemetrySink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryEvent {
    /// A rollback replayed `steps` frames starting at `restore_frame`.
    RollbackExecuted {
        /// Historical frame restored.
        restore_frame: BeforeFrame,
        /// Number of simulation steps replayed.
        steps: u32,
    },
    /// A rollback transaction aborted and recovered (or failed closed).
    RollbackAborted {
        /// Whether the host world was cleanly restored to pre-plan state.
        rescued: bool,
    },
    /// Mode B reconciliation evaluated an entity.
    ReconciliationApplied {
        /// Whether the physics body was woken or teleported.
        woke_body: bool,
    },
    /// Confirmed state digest diverged from peer `peer`.
    DesyncDetected {
        /// Peer reporting the conflicting digest.
        peer: PeerId,
        /// Earliest divergent tick.
        tick: CompletedTick,
    },
    /// Packet or fragment was dropped due to budget/backpressure.
    BudgetDrop {
        /// Lane ordinal (`0..=2`).
        lane: u8,
        /// Dropped payload size in bytes.
        bytes: usize,
    },
}

/// Zero-cost observability hook (default [`NoopTelemetrySink`] inlines away completely).
pub trait TelemetrySink {
    /// Records one structured telemetry event.
    fn on_event(&mut self, event: TelemetryEvent);
}

/// Zero-sized no-op sink compiled away in release builds.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopTelemetrySink;

impl TelemetrySink for NoopTelemetrySink {
    #[inline(always)]
    fn on_event(&mut self, _event: TelemetryEvent) {}
}
