//! Zero-cost telemetry sink, desync forensics DTOs, and NetDbg snapshot types.

use alloc::collections::BTreeMap;

use reelback_wire::{ComponentId, FieldBitStats, StateEncoding};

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
    /// One replicated component state record was packed onto the wire (NetDbg bit accounting).
    ComponentEncoded {
        /// Component protocol identifier.
        component: ComponentId,
        /// Wire encoding mode (`0` = Full, `1` = FieldMask, `2` = Residual).
        encoding: u8,
        /// Exact wire bits written for this component payload.
        bits: u32,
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

/// Aggregated per-component wire bit statistics collected by [`NetDbgBitProfiler`] (M4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetDbgComponentStats {
    /// Total encoded records observed for this component.
    pub record_count: u64,
    /// Records encoded in `StateEncoding::Full` mode.
    pub full_count: u64,
    /// Records encoded in `StateEncoding::FieldMask` or `StateEncoding::Residual` mode.
    pub delta_count: u64,
    /// Cumulative wire payload bits across all records.
    pub total_bits: u64,
    /// Largest single record observed in bits.
    pub max_record_bits: u32,
}

impl NetDbgComponentStats {
    /// Average bits per record scaled by `100` (integer fixed-point `0.01 bit` precision).
    #[must_use]
    pub const fn avg_bits_x100(&self) -> u64 {
        let Some(q) = (self.total_bits as u128)
            .saturating_mul(100)
            .checked_div(self.record_count as u128)
        else {
            return 0;
        };
        if q > (u64::MAX as u128) {
            u64::MAX
        } else {
            q as u64
        }
    }
}

/// Opt-in NetDbg bit-accounting sink (`egui` / `Dear ImGui` / CLI overlay friendly, M4.3).
///
/// Implements [`TelemetrySink`] to passively aggregate per-component wire costs emitted by
/// [`crate::ServerRoom`] / [`crate::MtuStateDatagramPacker`], and also stores optional deep
/// per-field [`FieldBitStats`] snapshots from `reelback_wire::encode_component_*_profiled`.
#[derive(Debug, Clone, Default)]
pub struct NetDbgBitProfiler {
    components: BTreeMap<ComponentId, NetDbgComponentStats>,
    field_stats: BTreeMap<ComponentId, FieldBitStats>,
    budget_drops: u64,
    rollbacks: u64,
    replay_steps: u64,
}

impl NetDbgBitProfiler {
    /// Creates an empty NetDbg bit profiler.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            components: BTreeMap::new(),
            field_stats: BTreeMap::new(),
            budget_drops: 0,
            rollbacks: 0,
            replay_steps: 0,
        }
    }

    /// Merges per-field [`FieldBitStats`] produced by profiled wire encoders into `component`.
    pub fn record_field_stats(&mut self, component: ComponentId, stats: &FieldBitStats) {
        self.field_stats.entry(component).or_default().merge(stats);
    }

    /// Returns aggregated component wire statistics for `component`.
    #[must_use]
    pub fn component_stats(&self, component: ComponentId) -> Option<&NetDbgComponentStats> {
        self.components.get(&component)
    }

    /// Returns merged per-field wire bit breakdown for `component`, if recorded.
    #[must_use]
    pub fn field_stats(&self, component: ComponentId) -> Option<&FieldBitStats> {
        self.field_stats.get(&component)
    }

    /// Iterates over all profiled components in deterministic `ComponentId` order.
    pub fn iter_components(&self) -> impl Iterator<Item = (ComponentId, &NetDbgComponentStats)> {
        self.components.iter().map(|(&id, s)| (id, s))
    }

    /// Total wire bits observed across all components.
    #[must_use]
    pub fn total_component_bits(&self) -> u64 {
        self.components
            .values()
            .fold(0u64, |acc, s| acc.saturating_add(s.total_bits))
    }

    /// Total component records observed across all components.
    #[must_use]
    pub fn total_component_records(&self) -> u64 {
        self.components
            .values()
            .fold(0u64, |acc, s| acc.saturating_add(s.record_count))
    }

    /// Cumulative budget drop count observed via telemetry.
    #[inline]
    #[must_use]
    pub const fn budget_drops(&self) -> u64 {
        self.budget_drops
    }

    /// Cumulative rollback executions observed via telemetry.
    #[inline]
    #[must_use]
    pub const fn rollbacks(&self) -> u64 {
        self.rollbacks
    }

    /// Cumulative rollback replay steps observed via telemetry.
    #[inline]
    #[must_use]
    pub const fn replay_steps(&self) -> u64 {
        self.replay_steps
    }

    /// Resets all accumulated counters.
    pub fn reset(&mut self) {
        self.components.clear();
        self.field_stats.clear();
        self.budget_drops = 0;
        self.rollbacks = 0;
        self.replay_steps = 0;
    }
}

impl TelemetrySink for NetDbgBitProfiler {
    fn on_event(&mut self, event: TelemetryEvent) {
        match event {
            TelemetryEvent::ComponentEncoded {
                component,
                encoding,
                bits,
            } => {
                let entry = self.components.entry(component).or_default();
                entry.record_count = entry.record_count.saturating_add(1);
                if encoding == StateEncoding::Full as u8 {
                    entry.full_count = entry.full_count.saturating_add(1);
                } else {
                    entry.delta_count = entry.delta_count.saturating_add(1);
                }
                entry.total_bits = entry.total_bits.saturating_add(u64::from(bits));
                if bits > entry.max_record_bits {
                    entry.max_record_bits = bits;
                }
            }
            TelemetryEvent::BudgetDrop { .. } => {
                self.budget_drops = self.budget_drops.saturating_add(1);
            }
            TelemetryEvent::RollbackExecuted { steps, .. } => {
                self.rollbacks = self.rollbacks.saturating_add(1);
                self.replay_steps = self.replay_steps.saturating_add(u64::from(steps));
            }
            TelemetryEvent::RollbackAborted { .. }
            | TelemetryEvent::ReconciliationApplied { .. }
            | TelemetryEvent::DesyncDetected { .. } => {}
        }
    }
}
