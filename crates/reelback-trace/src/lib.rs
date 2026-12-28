//! Structured `#![no_std]` NetTrace recorder/reader (`RBTRC01`) and optional live `std` SSE
//! streaming server for Reelback's browser `NetDbg` timeline viewer.
//!
//! ```
//! use reelback_core::{CompletedTick, TelemetryEvent, TelemetrySink};
//! use reelback_trace::{TraceReader, TraceRecorder};
//! use reelback_wire::SchemaTable;
//!
//! let mut recorder = TraceRecorder::new("match", 60, &SchemaTable::new(), 120);
//! recorder.begin_tick(CompletedTick(7), 116_667);
//! recorder.on_event(TelemetryEvent::BudgetDrop { lane: 0, bytes: 256 });
//! recorder.finish_tick();
//! let bytes = recorder.encode_rbtrace()?;
//! let document = TraceReader::from_bytes(&bytes, 4096)?;
//! assert_eq!(document.frames.first().map(|f| f.budget_drops), Some(1));
//! # Ok::<(), reelback_trace::TraceError>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![doc(html_logo_url = "https://frankorz.com/reelback/mark.svg")]
#![doc(html_favicon_url = "https://frankorz.com/reelback/mark.svg")]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing
    )
)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;
mod binary;
mod json;
#[cfg(feature = "std")]
mod sse;

use alloc::{collections::VecDeque, string::String, vec::Vec};
use reelback_core::{
    CompletedTick, NetDbgBitProfiler, NetDbgSnapshot, TelemetryEvent, TelemetrySink,
    TransportTelemetry,
};
use reelback_wire::{ComponentId, FieldBitStats, SchemaTable};

pub use binary::{TraceError, TraceReader};
pub use json::frame_to_json;
#[cfg(feature = "std")]
pub use sse::{SseBudgets, SseShutdownReport, TraceSseServer};

/// Stable, dense RBTRC01 event tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TraceCategory {
    /// Connection and packet diagnostics.
    Transport = 0,
    /// Bit budgets and drops.
    Bandwidth,
    /// Replay transactions and desyncs.
    Rollback,
    /// Authoritative corrections.
    Reconcile,
    /// Interest management.
    Scope,
    /// Clock controls.
    Clock,
    /// Host-defined markers.
    Custom,
}

/// Offline schema dictionary.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TraceSchemaDict {
    /// Registered components in ID order.
    pub components: Vec<ComponentDictEntry>,
}

/// Names for one registered schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentDictEntry {
    /// Wire identifier.
    pub id: ComponentId,
    /// Protocol name.
    pub name: String,
    /// Names in schema order.
    pub field_names: Vec<String>,
}

/// Per-tick component statistics. Counters saturate at their storage width.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceComponentSample {
    /// Dictionary identifier.
    pub component: ComponentId,
    /// Records packed.
    pub record_count: u32,
    /// Absolute records.
    pub full_count: u32,
    /// Masked or residual records.
    pub delta_count: u32,
    /// Payload bits including encoding headers.
    pub total_bits: u32,
    /// Largest record in bits.
    pub max_record_bits: u32,
    /// Sparse (field index, bits) pairs excluding headers.
    pub field_bits: Vec<(u16, u32)>,
}

/// Sink codes (kind, a, b) are replay (1, restore frame, steps), abort (2, rescued, 0),
/// reconcile (3, woke, 0), desync (4, peer, tick) and drop (5, lane, bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEventRecord {
    /// Filter group.
    pub category: TraceCategory,
    /// Marker code.
    pub kind: u8,
    /// First argument.
    pub a: u64,
    /// Second argument.
    pub b: u64,
}

/// One tick. Missing transport measurements are distinct from zero.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TraceTickFrame {
    /// Logical timeline coordinate.
    pub tick: CompletedTick,
    /// Host time in microseconds.
    pub timestamp_us: u64,
    /// Component payload cost.
    pub total_bits: u64,
    /// Simulation steps replayed.
    pub rollback_steps: u32,
    /// Bodies woken by corrections.
    pub reconcile_wakes: u32,
    /// Budget drop count.
    pub budget_drops: u32,
    /// Smoothed round trip time.
    pub rtt_us: Option<u64>,
    /// Delay variation.
    pub jitter_us: Option<u64>,
    /// Loss in parts per million.
    pub packet_loss_ppm: Option<u32>,
    /// Bottleneck delay over baseline.
    pub queue_delay_us: Option<u64>,
    /// Sender estimate in bits per second.
    pub estimated_bandwidth_bps: Option<u64>,
    /// Confirmed goodput in bits per second.
    pub acked_bandwidth_bps: Option<u64>,
    /// Clock multiplier, 1000 at normal speed.
    pub clock_speed_permille: u16,
    /// Discrete delay.
    pub input_delay_ticks: u8,
    /// Wire costs in component ID order.
    pub components: Vec<TraceComponentSample>,
    /// Markers in emission order.
    pub events: Vec<TraceEventRecord>,
}

/// Parsed self-describing trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceDocument {
    /// Host label.
    pub session_label: String,
    /// Nominal tick frequency.
    pub tick_hz: u16,
    /// Schema names.
    pub dict: TraceSchemaDict,
    /// Frames in capture order.
    pub frames: Vec<TraceTickFrame>,
}

impl From<&SchemaTable> for TraceSchemaDict {
    fn from(table: &SchemaTable) -> Self {
        Self {
            components: table
                .schemas()
                .iter()
                .map(|s| ComponentDictEntry {
                    id: s.id(),
                    name: s.name().into(),
                    field_names: s.fields().iter().map(|f| f.name.into()).collect(),
                })
                .collect(),
        }
    }
}

/// Source-labelled frame view without copying payloads.
#[derive(Debug, Clone, Copy)]
pub struct MergedTimelineEntry<'a> {
    /// Caller-supplied source label.
    pub source: &'a str,
    /// Shared alignment key.
    pub tick: CompletedTick,
    /// Original tick data.
    pub frame: &'a TraceTickFrame,
}

impl TraceDocument {
    /// Inclusive tick range in capture order, including repeated ticks.
    pub fn frames_in_range(
        &self,
        start: CompletedTick,
        end: CompletedTick,
    ) -> impl Iterator<Item = &TraceTickFrame> {
        self.frames
            .iter()
            .filter(move |f| (start..=end).contains(&f.tick))
    }
    /// Matching events paired with their tick.
    pub fn events_by_category(
        &self,
        cat: TraceCategory,
    ) -> impl Iterator<Item = (CompletedTick, &TraceEventRecord)> {
        self.frames.iter().flat_map(move |f| {
            f.events
                .iter()
                .filter(move |e| e.category == cat)
                .map(move |e| (f.tick, e))
        })
    }
    /// Stable by source and capture order for equal ticks.
    pub fn merge_timelines<'a>(
        sources: &[(&'a str, &'a TraceDocument)],
    ) -> Vec<MergedTimelineEntry<'a>> {
        let mut entries: Vec<_> = sources
            .iter()
            .flat_map(|&(source, doc)| {
                doc.frames.iter().map(move |frame| MergedTimelineEntry {
                    source,
                    tick: frame.tick,
                    frame,
                })
            })
            .collect();
        entries.sort_by_key(|entry| entry.tick);
        entries
    }
}

/// Byte budgets for in-memory frame payloads and complete binary exports.
#[derive(Debug, Clone, Copy)]
pub struct TraceRecorderConfig {
    /// Maximum retained ticks.
    pub max_frames: usize,
    /// Aggregate frame payload bytes, excluding allocator overhead.
    pub max_history_bytes: usize,
    /// Maximum payload of one tick, including its inline fields.
    pub max_frame_bytes: usize,
    /// Maximum encoded document length, including the checksum.
    pub max_binary_snapshot_bytes: usize,
}
impl Default for TraceRecorderConfig {
    fn default() -> Self {
        Self {
            max_frames: 256,
            max_history_bytes: 32 << 20,
            max_frame_bytes: 8 << 20,
            max_binary_snapshot_bytes: 64 << 20,
        }
    }
}
impl TraceTickFrame {
    fn payload_bytes(&self) -> usize {
        size_of::<Self>()
            + self.events.len() * size_of::<TraceEventRecord>()
            + self
                .components
                .iter()
                .map(|c| {
                    size_of::<TraceComponentSample>() + c.field_bits.len() * size_of::<(u16, u32)>()
                })
                .sum::<usize>()
    }
}

/// Bounded capture history. Only an open tick accepts telemetry.
pub struct TraceRecorder {
    session_label: String,
    tick_hz: u16,
    dict: TraceSchemaDict,
    config: TraceRecorderConfig,
    history_bytes: usize,
    dropped_frames: u64,
    fallback_rtt: Option<u64>,
    // Include components reported only by the field profiler, in deterministic ID order.
    fields: alloc::collections::BTreeMap<ComponentId, Vec<(u16, u32)>>,
    open_bytes: usize,
    frames: VecDeque<TraceTickFrame>,
    current: Option<TraceTickFrame>,
    profiler: NetDbgBitProfiler,
}

fn narrow(value: u64) -> u32 {
    value.min(u64::from(u32::MAX)) as u32
}

impl TraceRecorder {
    /// Copy schema names once. A zero capacity disables capture.
    pub fn new(
        session_label: &str,
        tick_hz: u16,
        schemas: &SchemaTable,
        max_frames: usize,
    ) -> Self {
        Self::with_config(
            session_label,
            tick_hz,
            schemas,
            TraceRecorderConfig {
                max_frames,
                ..Default::default()
            },
        )
    }
    /// Create a recorder with explicit history and export limits.
    pub fn with_config(
        session_label: &str,
        tick_hz: u16,
        schemas: &SchemaTable,
        config: TraceRecorderConfig,
    ) -> Self {
        Self {
            session_label: session_label.into(),
            tick_hz,
            dict: schemas.into(),
            config,
            history_bytes: 0,
            dropped_frames: 0,
            fallback_rtt: None,
            fields: Default::default(),
            open_bytes: 0,
            frames: VecDeque::new(),
            current: None,
            profiler: NetDbgBitProfiler::new(),
        }
    }
    /// Number of evicted or oversized frames.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }
    /// Retained payload bytes.
    pub fn history_bytes(&self) -> usize {
        self.history_bytes
    }
    fn frame_limit(&self) -> usize {
        self.config
            .max_frame_bytes
            .min(self.config.max_history_bytes)
    }
    fn drop_tick(&mut self) {
        self.current = None;
        self.dropped_frames = self.dropped_frames.saturating_add(1);
        self.profiler.reset();
        self.fields.clear();
    }
    fn charge(&mut self, bytes: usize) -> bool {
        if bytes > self.frame_limit().saturating_sub(self.open_bytes) {
            self.drop_tick();
            return false;
        }
        self.open_bytes += bytes;
        true
    }
    fn track(&mut self, id: ComponentId) -> bool {
        if self.fields.contains_key(&id) {
            return true;
        }
        if !self.charge(size_of::<TraceComponentSample>()) {
            return false;
        }
        self.fields.insert(id, Vec::new());
        true
    }
    /// The immutable schema dictionary.
    pub fn dict(&self) -> &TraceSchemaDict {
        &self.dict
    }
    /// Retained frames from oldest to newest.
    pub fn frames(&self) -> &VecDeque<TraceTickFrame> {
        &self.frames
    }
    /// Open a tick, discarding any unfinished sample.
    pub fn begin_tick(&mut self, tick: CompletedTick, timestamp_us: u64) {
        self.profiler.reset();
        self.fields.clear();
        self.fallback_rtt = None;
        self.open_bytes = size_of::<TraceTickFrame>();
        self.current = (self.config.max_frames > 0).then_some(TraceTickFrame {
            tick,
            timestamp_us,
            clock_speed_permille: 1000,
            ..Default::default()
        });
    }
    /// Merge sparse field costs independently of component-level telemetry.
    pub fn record_field_bits(&mut self, component: ComponentId, stats: &FieldBitStats) {
        if self.current.is_none() || !self.track(component) {
            return;
        }
        let limit = self.frame_limit();
        let Some(fields) = self.fields.get_mut(&component) else {
            return;
        };
        for (index, &bits) in stats
            .field_bits
            .iter()
            .enumerate()
            .filter(|(_, bits)| **bits != 0)
        {
            let index = index as u16;
            match fields.binary_search_by_key(&index, |&(i, _)| i) {
                Ok(i) => {
                    if let Some((_, sum)) = fields.get_mut(i) {
                        *sum = sum.saturating_add(narrow(bits));
                    }
                }
                Err(i) => {
                    let cost = size_of::<(u16, u32)>();
                    if cost > limit.saturating_sub(self.open_bytes) {
                        self.drop_tick();
                        return;
                    }
                    self.open_bytes += cost;
                    fields.insert(i, (index, narrow(bits)));
                }
            }
        }
    }
    /// Record the latest transport sample.
    pub fn record_transport_telemetry(&mut self, tel: &TransportTelemetry) {
        if let Some(f) = &mut self.current {
            f.rtt_us = tel.smoothed_rtt_us;
            f.jitter_us = tel.jitter_us;
            f.packet_loss_ppm = tel.packet_loss_ppm;
            f.queue_delay_us = tel.queue_delay_us;
            f.estimated_bandwidth_bps = tel.estimated_bandwidth_bps;
            f.acked_bandwidth_bps = tel.acked_bandwidth_bps;
        }
    }
    /// Sample clock controls and fallback RTT. Replay and wake counts come from events,
    /// since snapshot counters are cumulative.
    pub fn record_netdbg_snapshot(&mut self, snap: &NetDbgSnapshot) {
        if let Some(f) = &mut self.current {
            f.clock_speed_permille = snap.clock_speed_permille;
            f.input_delay_ticks = snap.input_delay_ticks;
            self.fallback_rtt = snap.smoothed_rtt_us;
        }
    }
    /// Attach a host marker without changing aggregate counters.
    pub fn record_custom_event(&mut self, category: TraceCategory, kind: u8, a: u64, b: u64) {
        if self.current.is_some()
            && self.charge(size_of::<TraceEventRecord>())
            && let Some(f) = &mut self.current
        {
            f.events.push(TraceEventRecord {
                category,
                kind,
                a,
                b,
            });
        }
    }
    /// Commit once and evict the oldest frame if necessary.
    pub fn finish_tick(&mut self) -> Option<&TraceTickFrame> {
        let mut frame = self.current.take()?;
        frame.rtt_us = frame.rtt_us.or(self.fallback_rtt);
        let p = &self.profiler;
        frame.total_bits = p.total_component_bits();
        frame.rollback_steps = narrow(p.replay_steps());
        frame.budget_drops = narrow(p.budget_drops());
        let bytes = self.open_bytes;
        for (component, field_bits) in core::mem::take(&mut self.fields) {
            let s = p.component_stats(component).copied().unwrap_or_default();
            frame.components.push(TraceComponentSample {
                component,
                record_count: narrow(s.record_count),
                full_count: narrow(s.full_count),
                delta_count: narrow(s.delta_count),
                total_bits: narrow(s.total_bits),
                max_record_bits: s.max_record_bits,
                field_bits,
            });
        }
        self.profiler.reset();
        if bytes > self.frame_limit() {
            self.drop_tick();
            return None;
        }
        while self.frames.len() >= self.config.max_frames
            || self.history_bytes > self.config.max_history_bytes - bytes
        {
            let old = self.frames.pop_front()?;
            self.history_bytes -= old.payload_bytes();
            self.dropped_frames = self.dropped_frames.saturating_add(1);
        }
        self.history_bytes += bytes;
        self.frames.push_back(frame);
        self.frames.back()
    }
}

impl TelemetrySink for TraceRecorder {
    fn on_event(&mut self, event: TelemetryEvent) {
        if self.current.is_none() {
            return;
        }
        if let TelemetryEvent::ComponentEncoded { component, .. } = event
            && !self.track(component)
        {
            return;
        }
        let Some(frame) = &mut self.current else {
            return;
        };
        self.profiler.on_event(event);
        use TelemetryEvent::*;
        use TraceCategory::*;
        let (category, kind, a, b) = match event {
            ComponentEncoded { .. } => return,
            RollbackExecuted {
                restore_frame,
                steps,
            } => (Rollback, 1, restore_frame.0, u64::from(steps)),
            RollbackAborted { rescued } => (Rollback, 2, u64::from(rescued), 0),
            ReconciliationApplied { woke_body } => {
                frame.reconcile_wakes = frame.reconcile_wakes.saturating_add(u32::from(woke_body));
                (Reconcile, 3, u64::from(woke_body), 0)
            }
            DesyncDetected { peer, tick } => (Rollback, 4, u64::from(peer.0), tick.0),
            BudgetDrop { lane, bytes } => (Bandwidth, 5, u64::from(lane), bytes as u64),
        };
        self.record_custom_event(category, kind, a, b);
    }
}
