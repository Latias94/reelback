//! Iris-style read-only shared `ShadowTable`, `PeerBaseline` view-promotion safety,
//! per-scope `ConfirmationCut`, zero-phantom-wall `QuarantineTable`, 3-zone Mode B
//! reconciliation, presentation smoothing, and swept lag-compensation traits (ADR-0004, ADR-0005).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentId, DecodeError, EncodeError, SchemaTable,
    StateEncoding, ViewMask, decode_component, diff_component_words,
    encode_component_delta_prevalidated, encode_component_full_prevalidated, mask_unused_high_bits,
    validate_component_words,
};

use crate::identity::{EntityKey, PeerId, ScopeId};
use crate::timeline::{BeforeFrame, CompletedTick};

/// Tier-1 engine-agnostic replication bridge reading/writing flat quantized `[u32]` component
/// records between a host world and Reelback's [`ShadowTable`] (ADR-0001).
pub trait ReplicationBridge {
    /// Host error type.
    type Error;

    /// Quantizes live state of `(entity, component)` into `out_words`, returning `is_sleeping`.
    fn export_component_words(
        &self,
        entity: EntityKey,
        component: ComponentId,
        out_words: &mut [u32],
    ) -> Result<bool, Self::Error>;

    /// Applies decoded authoritative quantized `words` for `(entity, component)` at `tick`.
    fn apply_component_words(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        tick: CompletedTick,
        words: &[u32],
    ) -> Result<(), Self::Error>;
}

/// Errors returned by [`ShadowTable`] and [`PeerReplicationState`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationError {
    /// Referenced `ComponentId` was not registered in [`SchemaTable`].
    UnknownSchema(ComponentId),
    /// Referenced `(EntityKey, ComponentId)` does not exist in [`ShadowTable`].
    MissingShadowEntry,
    /// Provided word slice length disagreed with schema `word_count()`.
    WordLengthMismatch {
        /// Expected schema word length.
        expected: usize,
        /// Provided slice length.
        actual: usize,
    },
    /// Outbound batch exceeded the 64-record `applied_mask` bit-width limit.
    BatchTooLarge {
        /// Attempted record count.
        actual: usize,
    },
    /// Two-phase `commit_prepared` did not match the peer or `batch_id` captured in `prepare_for_peer`.
    PreparedBatchMismatch,
    /// Wire encoding or validation failure.
    Encode(EncodeError),
    /// Wire decoding failure.
    Decode(DecodeError),
}

impl From<EncodeError> for ReplicationError {
    fn from(value: EncodeError) -> Self {
        Self::Encode(value)
    }
}

impl From<DecodeError> for ReplicationError {
    fn from(value: DecodeError) -> Self {
        Self::Decode(value)
    }
}

impl fmt::Display for ReplicationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSchema(id) => write!(f, "unknown component schema {:#018x}", id.0),
            Self::MissingShadowEntry => f.write_str("missing shadow table entry"),
            Self::WordLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "word length mismatch (expected {expected}, got {actual})"
                )
            }
            Self::BatchTooLarge { actual } => {
                write!(f, "sent batch exceeds 64-record mask limit ({actual} > 64)")
            }
            Self::PreparedBatchMismatch => {
                f.write_str("prepared batch does not match target peer or next batch_id")
            }
            Self::Encode(e) => write!(f, "replication encode error: {e}"),
            Self::Decode(e) => write!(f, "replication decode error: {e}"),
        }
    }
}

/// Opaque generational handle referencing a historical word snapshot inside [`ShadowTable`].
///
/// Uses table-global non-zero `u64` generations so deleting and re-creating an entity with the
/// same `EntityKey` can never alias an old baseline handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HistoryHandle {
    is_dense: bool,
    slot: u8,
    generation: u64,
}

impl HistoryHandle {
    /// Table-global non-zero generation identifier for diagnostics and testing.
    #[inline]
    #[must_use]
    pub const fn generation_id(self) -> u64 {
        self.generation
    }
}

/// Opaque generational handle referencing a live `(EntityKey, ComponentId)` slot in [`ShadowTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShadowSlot {
    index: u32,
    generation: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct HistorySlotMeta {
    generation: u64,
    tick: CompletedTick,
    rev: u64,
}

const DENSE_HISTORY_SLOTS: usize = 24;
const STRIDED_HISTORY_SLOTS: usize = 8;
const TOTAL_HISTORY_SLOTS: usize = DENSE_HISTORY_SLOTS + STRIDED_HISTORY_SLOTS;
const STRIDE_INTERVAL_TICKS: u64 = 4;

/// Single `(EntityKey, ComponentId)` entry stored inside [`ShadowTable`].
///
/// Packs all `DENSE_HISTORY_SLOTS + STRIDED_HISTORY_SLOTS` historical snapshots into one flat
/// contiguous `history_words` buffer (1 heap allocation per entry instead of 34).
#[derive(Debug, Clone)]
struct ShadowEntry {
    slot_generation: u64,
    word_offset: usize,
    word_len: usize,
    latest_rev: u64,
    latest_tick: CompletedTick,
    latest_handle: Option<HistoryHandle>,
    /// Per-`ViewMask` bit (`0..4`) last-changed revision (`u64`, wrap-free).
    view_changed_rev: [u64; 4],
    is_sleeping: bool,
    sleep_enter_rev: u64,
    dense_cursor: usize,
    strided_cursor: usize,
    history_meta: [HistorySlotMeta; TOTAL_HISTORY_SLOTS],
    history_words: Vec<u32>,
}

impl ShadowEntry {
    #[inline]
    fn has_changes_for_view(&self, view: ViewMask, acked_rev: u64) -> bool {
        // Fast O(1) reject: `max(view_changed_rev) <= latest_rev` always holds.
        if self.latest_rev <= acked_rev {
            return false;
        }
        let bits = view.0;
        ((bits & 0b0001) != 0 && self.view_changed_rev[0] > acked_rev)
            || ((bits & 0b0010) != 0 && self.view_changed_rev[1] > acked_rev)
            || ((bits & 0b0100) != 0 && self.view_changed_rev[2] > acked_rev)
            || ((bits & 0b1000) != 0 && self.view_changed_rev[3] > acked_rev)
    }

    #[inline]
    fn lookup_history(&self, handle: HistoryHandle) -> Option<&[u32]> {
        if handle.generation == 0 {
            return None;
        }
        let wl = self.word_len;
        if handle.is_dense {
            let idx = usize::from(handle.slot);
            if idx < DENSE_HISTORY_SLOTS
                && self
                    .history_meta
                    .get(idx)
                    .is_some_and(|m| m.generation == handle.generation)
            {
                let start = idx * wl;
                return self.history_words.get(start..start + wl);
            }
        }
        for s in DENSE_HISTORY_SLOTS..TOTAL_HISTORY_SLOTS {
            if self
                .history_meta
                .get(s)
                .is_some_and(|m| m.generation == handle.generation)
            {
                let start = s * wl;
                return self.history_words.get(start..start + wl);
            }
        }
        None
    }
}

/// Iris-style read-only shared flat `[u32]` shadow table with two-tier sparse history (ADR-0004).
///
/// Server simulation mutates [`ShadowTable`] once per tick; per-peer packet encoders borrow
/// strictly `&ShadowTable` immutably and resolve hot entries in `O(1)` via generational
/// [`ShadowSlot`] handles cached on each peer baseline. Removed entity word spans and entry slots
/// are recycled via free-lists so long-running entity churn never leaks arena memory.
#[derive(Debug, Default)]
pub struct ShadowTable {
    words: Vec<u32>,
    free_word_offsets: BTreeMap<usize, Vec<usize>>,
    entries: Vec<Option<ShadowEntry>>,
    free_slots: Vec<u32>,
    index: BTreeMap<(EntityKey, ComponentId), ShadowSlot>,
    scratch_words: Vec<u32>,
    global_rev: u64,
    next_history_gen: u64,
    next_slot_gen: u64,
}

impl ShadowTable {
    /// Creates an empty shadow table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            words: Vec::new(),
            free_word_offsets: BTreeMap::new(),
            entries: Vec::new(),
            free_slots: Vec::new(),
            index: BTreeMap::new(),
            scratch_words: Vec::new(),
            global_rev: 0,
            next_history_gen: 1,
            next_slot_gen: 1,
        }
    }

    /// Current monotonic `u64` shadow revision.
    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.global_rev
    }

    /// Total flat `u32` arena capacity currently allocated (reclaimed spans are reused on insert).
    #[inline]
    #[must_use]
    pub fn arena_word_len(&self) -> usize {
        self.words.len()
    }

    /// Returns the generational [`ShadowSlot`] handle for `(entity, component)`, if resident.
    #[inline]
    #[must_use]
    pub fn slot_of(&self, entity: EntityKey, component: ComponentId) -> Option<ShadowSlot> {
        self.index.get(&(entity, component)).copied()
    }

    #[inline]
    fn entry_by_slot(&self, slot: ShadowSlot) -> Option<&ShadowEntry> {
        self.entries
            .get(slot.index as usize)?
            .as_ref()
            .filter(|e| e.slot_generation == slot.generation)
    }

    #[inline]
    fn resolve_entry(
        &self,
        entity: EntityKey,
        component: ComponentId,
        hint: Option<ShadowSlot>,
    ) -> Option<(ShadowSlot, &ShadowEntry)> {
        if let Some(slot) = hint
            && let Some(entry) = self.entry_by_slot(slot)
        {
            return Some((slot, entry));
        }
        let slot = self.slot_of(entity, component)?;
        let entry = self.entry_by_slot(slot)?;
        Some((slot, entry))
    }

    /// Inserts or updates the pre-quantized words for `(entity, component)` at `tick`.
    ///
    /// Masks unused high bits, validates wire invariants upfront, bumps per-view dirty revisions
    /// on field changes AND sleep-enter/sleep-exit transitions, and archives into two-tier history.
    pub fn upsert(
        &mut self,
        schemas: &SchemaTable,
        entity: EntityKey,
        component: ComponentId,
        tick: CompletedTick,
        raw_words: &[u32],
        is_sleeping: bool,
    ) -> Result<u64, ReplicationError> {
        let schema = schemas
            .get(component)
            .ok_or(ReplicationError::UnknownSchema(component))?;
        let word_len = schema.word_count();
        if raw_words.len() != word_len {
            return Err(ReplicationError::WordLengthMismatch {
                expected: word_len,
                actual: raw_words.len(),
            });
        }

        self.scratch_words.clear();
        self.scratch_words.extend_from_slice(raw_words);
        mask_unused_high_bits(schema, &mut self.scratch_words)?;
        validate_component_words(schema, &self.scratch_words)?;

        let key = (entity, component);
        if let Some(&slot) = self.index.get(&key)
            && let Some(Some(entry)) = self.entries.get_mut(slot.index as usize)
        {
            let start = entry.word_offset;
            let end = start + entry.word_len;
            let changed_mask = match self.words.get(start..end) {
                Some(prev) if prev == self.scratch_words.as_slice() => 0,
                Some(prev) => {
                    diff_component_words(
                        schema,
                        prev,
                        &self.scratch_words,
                        ViewMask::ALL,
                        ViewMask::ALL,
                    )?
                    .0
                }
                None => u64::MAX,
            };
            let sleep_entered = is_sleeping && !entry.is_sleeping;
            let sleep_exited = !is_sleeping && entry.is_sleeping;

            if changed_mask == 0 && !sleep_entered && !sleep_exited {
                entry.latest_tick = tick;
                return Ok(entry.latest_rev);
            }

            self.global_rev = self.global_rev.saturating_add(1).max(1);
            let rev = self.global_rev;
            if let Some(dst) = self.words.get_mut(start..end) {
                dst.copy_from_slice(&self.scratch_words);
            }

            // O(4) per-view dirty revision update using precompiled schema view masks.
            let sleep_changed = sleep_entered || sleep_exited;
            for view_bit in 0..4u8 {
                let vmask = schema.fields_for_view(ViewMask(1u8 << view_bit));
                if ((changed_mask & vmask) != 0 || (sleep_changed && vmask != 0))
                    && let Some(rev_slot) = entry.view_changed_rev.get_mut(usize::from(view_bit))
                {
                    *rev_slot = rev;
                }
            }

            entry.latest_rev = rev;
            entry.latest_tick = tick;
            entry.is_sleeping = is_sleeping;
            if sleep_entered {
                entry.sleep_enter_rev = rev;
            }
            let gen_val = self.next_history_gen.max(1);
            self.next_history_gen = gen_val.saturating_add(1);
            entry.latest_handle = Some(Self::archive_history(
                entry,
                gen_val,
                tick,
                rev,
                &self.scratch_words,
            ));
            Ok(rev)
        } else {
            self.global_rev = self.global_rev.saturating_add(1).max(1);
            let rev = self.global_rev;
            let word_offset = Self::alloc_word_span_into(
                &mut self.words,
                &mut self.free_word_offsets,
                &self.scratch_words,
            );
            let slot_gen = self.next_slot_gen.max(1);
            self.next_slot_gen = slot_gen.saturating_add(1);

            let mut entry = ShadowEntry {
                slot_generation: slot_gen,
                word_offset,
                word_len,
                latest_rev: rev,
                latest_tick: tick,
                latest_handle: None,
                view_changed_rev: [rev; 4],
                is_sleeping,
                sleep_enter_rev: if is_sleeping { rev } else { 0 },
                dense_cursor: 0,
                strided_cursor: 0,
                history_meta: [HistorySlotMeta::default(); TOTAL_HISTORY_SLOTS],
                history_words: vec![0u32; TOTAL_HISTORY_SLOTS * word_len],
            };
            let gen_val = self.alloc_history_gen();
            entry.latest_handle = Some(Self::archive_history(
                &mut entry,
                gen_val,
                tick,
                rev,
                &self.scratch_words,
            ));

            let slot_idx = if let Some(reused) = self.free_slots.pop() {
                if let Some(cell) = self.entries.get_mut(reused as usize) {
                    *cell = Some(entry);
                }
                reused
            } else {
                let idx = self.entries.len() as u32;
                self.entries.push(Some(entry));
                idx
            };
            self.index.insert(
                key,
                ShadowSlot {
                    index: slot_idx,
                    generation: slot_gen,
                },
            );
            Ok(rev)
        }
    }

    fn alloc_history_gen(&mut self) -> u64 {
        let g = self.next_history_gen.max(1);
        self.next_history_gen = g.saturating_add(1);
        g
    }

    fn alloc_word_span_into(
        arena: &mut Vec<u32>,
        free_word_offsets: &mut BTreeMap<usize, Vec<usize>>,
        words: &[u32],
    ) -> usize {
        let len = words.len();
        if let Some(free_list) = free_word_offsets.get_mut(&len)
            && let Some(offset) = free_list.pop()
            && let Some(dst) = arena.get_mut(offset..offset + len)
        {
            dst.copy_from_slice(words);
            return offset;
        }
        let offset = arena.len();
        arena.extend_from_slice(words);
        offset
    }

    fn archive_history(
        entry: &mut ShadowEntry,
        gen_val: u64,
        tick: CompletedTick,
        rev: u64,
        words: &[u32],
    ) -> HistoryHandle {
        let wl = entry.word_len;
        let dense_idx = entry.dense_cursor % DENSE_HISTORY_SLOTS;
        entry.dense_cursor = (dense_idx + 1) % DENSE_HISTORY_SLOTS;
        if let Some(meta) = entry.history_meta.get_mut(dense_idx) {
            meta.generation = gen_val;
            meta.tick = tick;
            meta.rev = rev;
        }
        let d_start = dense_idx * wl;
        if let Some(dst) = entry.history_words.get_mut(d_start..d_start + wl) {
            dst.copy_from_slice(words);
        }

        if tick.get().is_multiple_of(STRIDE_INTERVAL_TICKS) {
            let stride_rel = entry.strided_cursor % STRIDED_HISTORY_SLOTS;
            entry.strided_cursor = (stride_rel + 1) % STRIDED_HISTORY_SLOTS;
            let stride_idx = DENSE_HISTORY_SLOTS + stride_rel;
            if let Some(meta) = entry.history_meta.get_mut(stride_idx) {
                meta.generation = gen_val;
                meta.tick = tick;
                meta.rev = rev;
            }
            let s_start = stride_idx * wl;
            if let Some(dst) = entry.history_words.get_mut(s_start..s_start + wl) {
                dst.copy_from_slice(words);
            }
        }

        HistoryHandle {
            is_dense: true,
            slot: dense_idx as u8,
            generation: gen_val,
        }
    }

    /// Reads the latest pre-quantized words for `(entity, component)` immutably.
    #[must_use]
    pub fn latest_words(&self, entity: EntityKey, component: ComponentId) -> Option<&[u32]> {
        let (_, entry) = self.resolve_entry(entity, component, None)?;
        self.words
            .get(entry.word_offset..entry.word_offset + entry.word_len)
    }

    /// Resolves a non-zero generational [`HistoryHandle`], automatically falling back to the strided
    /// keyframe tier if the dense slot was overwritten while the strided copy survived.
    #[must_use]
    pub fn lookup_history(
        &self,
        entity: EntityKey,
        component: ComponentId,
        handle: HistoryHandle,
    ) -> Option<&[u32]> {
        let (_, entry) = self.resolve_entry(entity, component, None)?;
        entry.lookup_history(handle)
    }

    /// Returns whether any field visible under `view` changed strictly after `acked_rev`.
    #[must_use]
    pub fn has_changes_for_view(
        &self,
        entity: EntityKey,
        component: ComponentId,
        view: ViewMask,
        acked_rev: u64,
    ) -> bool {
        let Some((_, entry)) = self.resolve_entry(entity, component, None) else {
            return false;
        };
        entry.has_changes_for_view(view, acked_rev)
    }

    /// Returns `(latest_rev, latest_tick, latest_handle, is_sleeping, sleep_enter_rev)`.
    #[must_use]
    pub fn metadata(
        &self,
        entity: EntityKey,
        component: ComponentId,
    ) -> Option<(u64, CompletedTick, Option<HistoryHandle>, bool, u64)> {
        let (_, e) = self.resolve_entry(entity, component, None)?;
        Some((
            e.latest_rev,
            e.latest_tick,
            e.latest_handle,
            e.is_sleeping,
            e.sleep_enter_rev,
        ))
    }

    /// Removes all components belonging to `entity`, returning their flat word spans and entry slots
    /// to their respective free-lists in `O(log N + K)`.
    pub fn remove_entity(&mut self, entity: EntityKey) {
        let keys: Vec<(EntityKey, ComponentId)> = self
            .index
            .range((entity, ComponentId(0))..=(entity, ComponentId(u64::MAX)))
            .map(|(&k, _)| k)
            .collect();
        for k in keys {
            if let Some(slot) = self.index.remove(&k)
                && let Some(cell) = self.entries.get_mut(slot.index as usize)
                && let Some(entry) = cell.take()
            {
                self.free_word_offsets
                    .entry(entry.word_len)
                    .or_default()
                    .push(entry.word_offset);
                self.free_slots.push(slot.index);
            }
        }
    }
}

/// Per-peer confirmed baseline state for one `(EntityKey, ComponentId)` pair (ADR-0002, ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerBaseline {
    /// Highest shadow revision acknowledged by the peer.
    pub acked_rev: u64,
    /// Completed tick of the acknowledged baseline.
    pub acked_tick: CompletedTick,
    /// Generational history handle pointing into `&ShadowTable`.
    pub acked_history: Option<HistoryHandle>,
    /// Exact [`ViewMask`] confirmed received at `acked_rev`.
    ///
    /// Replaced (NOT unioned) when `acked_rev` advances OR when a newer same-revision `Full`
    /// record arrives so view demotion -> re-promotion never computes residuals against stale words.
    pub acked_view_mask: ViewMask,
    /// Projection generation bumped on AOI exit or `BaselineMissing` to reject stale delayed ACKs.
    pub projection_gen: u64,
    /// Monotonic send sequence of the latest acknowledged record for this baseline.
    pub acked_send_seq: u64,
}

impl Default for PeerBaseline {
    fn default() -> Self {
        Self {
            acked_rev: 0,
            acked_tick: CompletedTick(0),
            acked_history: None,
            acked_view_mask: ViewMask::NONE,
            projection_gen: 1,
            acked_send_seq: 0,
        }
    }
}

/// Metadata stored per transmitted record inside `SentBatchRing` (64-slot bounded ring).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentRecordMeta {
    /// Target entity.
    pub entity: EntityKey,
    /// Target component.
    pub component: ComponentId,
    /// Baseline shadow revision referenced by delta encoding (`0` when `is_full == true`).
    pub base_rev: u64,
    /// Shadow revision transmitted.
    pub rev: u64,
    /// Tick transmitted.
    pub tick: CompletedTick,
    /// History handle matching transmitted words.
    pub history: Option<HistoryHandle>,
    /// View mask encoded in this record.
    pub sent_view: ViewMask,
    /// Projection generation active when this record was encoded.
    pub projection_gen: u64,
    /// True if this record carried a sleeping final-state update.
    pub is_sleeping: bool,
    /// True if this record was encoded as `StateEncoding::Full` (replaces client view mask).
    pub is_full: bool,
    /// Peer invalidation epoch stamped at encode time so pre-invalidation records registered late
    /// are automatically rejected without unbounded tombstone maps.
    pub encode_epoch: u64,
    /// Monotonic per-peer send sequence assigned by `record_sent_batch`.
    pub send_seq: u64,
    /// True if superseded in-place by `clear_entity` or `on_baseline_missing` (O(64) bounded guard).
    pub invalidated: bool,
    shadow_slot: Option<ShadowSlot>,
}

#[derive(Debug, Clone, Copy, Default)]
struct PeerBaselineEntry {
    baseline: PeerBaseline,
    shadow_slot: Option<ShadowSlot>,
}

#[derive(Debug, Clone, Default)]
struct SentBatchSlot {
    batch_id: Option<u32>,
    records: Vec<SentRecordMeta>,
}

const SENT_BATCH_RING_CAPACITY: usize = 64;
/// Maximum component records tracked per `SentBatchRing` slot (matches 64-bit `applied_mask`).
pub const MAX_RECORDS_PER_STATE_BATCH: usize = 64;

/// Per-peer replication tracker managing baselines, view promotion/demotion, O(64) in-place
/// stale-ACK invalidation, sleeping final-state debt, and 64-slot `SentBatchRing` resolution (ADR-0004).
#[derive(Debug)]
pub struct PeerReplicationState {
    peer: PeerId,
    baselines: BTreeMap<(EntityKey, ComponentId), PeerBaselineEntry>,
    /// Map of `(EntityKey, ComponentId) -> required sleep_enter_rev` awaiting confirmation.
    sleeping_debt: BTreeMap<(EntityKey, ComponentId), u64>,
    batch_ring: Vec<SentBatchSlot>,
    next_batch_id: u32,
    next_projection_gen: u64,
    invalidation_epoch: u64,
    next_send_seq: u64,
}

impl PeerReplicationState {
    /// Creates an empty per-peer replication tracker.
    #[must_use]
    pub fn new(peer: PeerId) -> Self {
        Self {
            peer,
            baselines: BTreeMap::new(),
            sleeping_debt: BTreeMap::new(),
            batch_ring: (0..SENT_BATCH_RING_CAPACITY)
                .map(|_| SentBatchSlot::default())
                .collect(),
            next_batch_id: 1,
            next_projection_gen: 1,
            invalidation_epoch: 1,
            next_send_seq: 1,
        }
    }

    /// Pre-reserves per-slot `SentBatchRing` capacity (clamped to [`MAX_RECORDS_PER_STATE_BATCH`])
    /// so [`Self::record_sent_batch_slice`] performs strictly zero heap allocations from tick 0.
    pub fn reserve_batch_ring_capacity(&mut self, records_per_batch: usize) {
        let cap = records_per_batch.min(MAX_RECORDS_PER_STATE_BATCH);
        for slot in &mut self.batch_ring {
            if slot.records.capacity() < cap {
                slot.records.reserve(cap - slot.records.len());
            }
        }
    }

    /// Associated [`PeerId`].
    #[inline]
    #[must_use]
    pub const fn peer(&self) -> PeerId {
        self.peer
    }

    /// Returns the monotonic `batch_id` that will be assigned to the next committed batch,
    /// enabling two-phase datagram packing before transport `try_send` succeeds.
    #[inline]
    #[must_use]
    pub const fn peek_next_batch_id(&self) -> u32 {
        self.next_batch_id
    }

    /// Returns the peer's current acknowledged baseline for `(entity, component)`.
    #[must_use]
    pub fn baseline(&self, entity: EntityKey, component: ComponentId) -> Option<PeerBaseline> {
        self.baselines.get(&(entity, component)).map(|e| e.baseline)
    }

    /// Pending sleeping final-state debt map (`(entity, component) -> required_sleep_rev`).
    #[inline]
    #[must_use]
    pub const fn sleeping_debt(&self) -> &BTreeMap<(EntityKey, ComponentId), u64> {
        &self.sleeping_debt
    }

    fn alloc_projection_gen(&mut self) -> u64 {
        let g = self.next_projection_gen.max(1);
        self.next_projection_gen = g.saturating_add(1);
        g
    }

    fn alloc_send_seq(&mut self) -> u64 {
        let s = self.next_send_seq.max(1);
        self.next_send_seq = s.saturating_add(1);
        s
    }

    /// Refreshes sleeping final-state debt against `&ShadowTable` for `(entity, component)`.
    pub fn refresh_sleeping_debt(
        &mut self,
        shadow: &ShadowTable,
        entity: EntityKey,
        component: ComponentId,
    ) {
        let key = (entity, component);
        let hint = self.baselines.get(&key).and_then(|e| e.shadow_slot);
        let Some((_, entry)) = shadow.resolve_entry(entity, component, hint) else {
            self.sleeping_debt.remove(&key);
            return;
        };
        let acked_rev = self.baselines.get(&key).map_or(0, |e| e.baseline.acked_rev);
        if entry.is_sleeping && entry.sleep_enter_rev > acked_rev {
            self.sleeping_debt.insert(key, entry.sleep_enter_rev);
        } else if !entry.is_sleeping || acked_rev >= entry.sleep_enter_rev {
            self.sleeping_debt.remove(&key);
        }
    }

    /// Returns whether `(entity, component)` needs transmission under `current_view` (due to
    /// dirty fields, view promotion, missing/invalidated baseline, or unacknowledged sleeping final state).
    #[inline]
    #[must_use]
    pub fn needs_send(
        &self,
        shadow: &ShadowTable,
        entity: EntityKey,
        component: ComponentId,
        current_view: ViewMask,
    ) -> bool {
        if !current_view.is_valid() || current_view == ViewMask::NONE {
            return false;
        }
        let key = (entity, component);
        if !self.sleeping_debt.is_empty() && self.sleeping_debt.contains_key(&key) {
            return true;
        }
        let Some(base_entry) = self.baselines.get(&key) else {
            return shadow.slot_of(entity, component).is_some();
        };
        let base = &base_entry.baseline;
        if base.acked_history.is_none() {
            return shadow
                .resolve_entry(entity, component, base_entry.shadow_slot)
                .is_some();
        }
        if (current_view.0 & !base.acked_view_mask.0) != 0 {
            return true;
        }
        let Some((_, shadow_entry)) =
            shadow.resolve_entry(entity, component, base_entry.shadow_slot)
        else {
            return false;
        };
        shadow_entry.has_changes_for_view(current_view, base.acked_rev)
    }

    /// Checks whether `(entity, component)` needs transmission and, if so, encodes it directly
    /// into `writer` in a single `baselines` lookup and `O(1)` cached [`ShadowSlot`] dereference.
    ///
    /// Returns `Ok(None)` without touching `writer` when the peer's baseline is already up to date.
    #[inline]
    pub fn encode_if_needed_for_peer(
        &self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        entity: EntityKey,
        component: ComponentId,
        current_view: ViewMask,
        writer: &mut BitWriter<'_>,
    ) -> Result<Option<(StateEncoding, SentRecordMeta)>, ReplicationError> {
        if !current_view.is_valid() {
            return Err(ReplicationError::Encode(EncodeError::InvalidSchema));
        }
        let key = (entity, component);
        let has_sleep_debt =
            !self.sleeping_debt.is_empty() && self.sleeping_debt.contains_key(&key);
        let base_entry = self.baselines.get(&key);
        let hint = base_entry.and_then(|e| e.shadow_slot);
        let Some((slot, shadow_entry)) = shadow.resolve_entry(entity, component, hint) else {
            return Ok(None);
        };

        if !has_sleep_debt
            && let Some(be) = base_entry
            && be.baseline.acked_history.is_some()
            && (current_view.0 & !be.baseline.acked_view_mask.0) == 0
            && !shadow_entry.has_changes_for_view(current_view, be.baseline.acked_rev)
        {
            return Ok(None);
        }

        self.encode_resolved_for_peer(
            shadow,
            schemas,
            entity,
            component,
            slot,
            shadow_entry,
            base_entry.map(|e| &e.baseline),
            current_view,
            writer,
        )
        .map(Some)
    }

    /// Encodes one component record for this peer using strictly immutable `&ShadowTable`.
    ///
    /// Automatically selects `Residual` delta when the peer's generational baseline is still
    /// resident in `shadow` (forcing `Absolute` on newly promoted view bits via `acked_view_mask`),
    /// or falls back safely to `Full` whenever the baseline is missing or evicted.
    pub fn encode_component_for_peer(
        &self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        entity: EntityKey,
        component: ComponentId,
        current_view: ViewMask,
        writer: &mut BitWriter<'_>,
    ) -> Result<(StateEncoding, SentRecordMeta), ReplicationError> {
        let key = (entity, component);
        let base_entry = self.baselines.get(&key);
        let hint = base_entry.and_then(|e| e.shadow_slot);
        let (slot, shadow_entry) = shadow
            .resolve_entry(entity, component, hint)
            .ok_or(ReplicationError::MissingShadowEntry)?;

        self.encode_resolved_for_peer(
            shadow,
            schemas,
            entity,
            component,
            slot,
            shadow_entry,
            base_entry.map(|e| &e.baseline),
            current_view,
            writer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn encode_resolved_for_peer(
        &self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        entity: EntityKey,
        component: ComponentId,
        slot: ShadowSlot,
        shadow_entry: &ShadowEntry,
        base: Option<&PeerBaseline>,
        current_view: ViewMask,
        writer: &mut BitWriter<'_>,
    ) -> Result<(StateEncoding, SentRecordMeta), ReplicationError> {
        let schema = schemas
            .get(component)
            .ok_or(ReplicationError::UnknownSchema(component))?;
        let current_words = shadow
            .words
            .get(shadow_entry.word_offset..shadow_entry.word_offset + shadow_entry.word_len)
            .ok_or(ReplicationError::MissingShadowEntry)?;

        let proj_gen = base.map_or(self.next_projection_gen, |b| b.projection_gen);
        let maybe_base = base.and_then(|b| {
            let handle = b.acked_history?;
            let words = shadow_entry.lookup_history(handle)?;
            Some((words, b.acked_view_mask, b.acked_rev))
        });

        let (encoding, base_rev) = if let Some((base_words, acked_view, acked_rev)) = maybe_base {
            if acked_view == ViewMask::NONE || acked_rev == 0 {
                encode_component_full_prevalidated(schema, current_words, current_view, writer)?;
                (StateEncoding::Full, 0)
            } else {
                let _ = encode_component_delta_prevalidated(
                    schema,
                    base_words,
                    current_words,
                    current_view,
                    acked_view,
                    true,
                    writer,
                )?;
                (StateEncoding::Residual, acked_rev)
            }
        } else {
            encode_component_full_prevalidated(schema, current_words, current_view, writer)?;
            (StateEncoding::Full, 0)
        };

        let meta = SentRecordMeta {
            entity,
            component,
            base_rev,
            rev: shadow_entry.latest_rev,
            tick: shadow_entry.latest_tick,
            history: shadow_entry.latest_handle,
            sent_view: current_view,
            projection_gen: proj_gen,
            is_sleeping: shadow_entry.is_sleeping,
            is_full: matches!(encoding, StateEncoding::Full),
            encode_epoch: self.invalidation_epoch,
            send_seq: 0,
            invalidated: false,
            shadow_slot: Some(slot),
        };
        Ok((encoding, meta))
    }

    /// Decodes a wire component record produced by [`Self::encode_component_for_peer`] into `target_words`.
    pub fn decode_component_from_wire(
        schemas: &SchemaTable,
        component: ComponentId,
        current_view: ViewMask,
        baseline_words: Option<&[u32]>,
        reader: &mut BitReader<'_>,
        budget: &mut BudgetTracker,
        target_words: &mut [u32],
    ) -> Result<StateEncoding, ReplicationError> {
        let schema = schemas
            .get(component)
            .ok_or(ReplicationError::UnknownSchema(component))?;
        let encoding = decode_component(
            schema,
            baseline_words,
            current_view,
            reader,
            budget,
            target_words,
        )?;
        Ok(encoding)
    }

    /// Records an outbound batch (at most [`MAX_RECORDS_PER_STATE_BATCH`] records) from a caller
    /// slice into the 64-slot ring, reusing each ring slot's backing `Vec` capacity (zero heap
    /// allocations once warmed or pre-reserved via [`Self::reserve_batch_ring_capacity`]).
    ///
    /// Any record encoded prior to an intervening `clear_entity` or `on_baseline_missing`
    /// (`rec.encode_epoch != self.invalidation_epoch`) is automatically marked `invalidated = true`.
    pub fn record_sent_batch_slice(
        &mut self,
        records: &[SentRecordMeta],
    ) -> Result<u32, ReplicationError> {
        if records.len() > MAX_RECORDS_PER_STATE_BATCH {
            return Err(ReplicationError::BatchTooLarge {
                actual: records.len(),
            });
        }
        let live_epoch = self.invalidation_epoch;
        let batch_id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.wrapping_add(1).max(1);
        let idx = (batch_id as usize) % SENT_BATCH_RING_CAPACITY;
        let start_seq = self.next_send_seq.max(1);
        self.next_send_seq = start_seq.saturating_add(records.len() as u64);

        if let Some(slot) = self.batch_ring.get_mut(idx) {
            slot.batch_id = Some(batch_id);
            slot.records.clear();
            slot.records.extend_from_slice(records);
            for (i, rec) in slot.records.iter_mut().enumerate() {
                if rec.encode_epoch != live_epoch {
                    rec.invalidated = true;
                }
                rec.send_seq = start_seq.saturating_add(i as u64);
            }
        }
        Ok(batch_id)
    }

    /// Records an outbound batch (at most [`MAX_RECORDS_PER_STATE_BATCH`] records) in the 64-slot
    /// ring and returns its monotonic `batch_id`.
    ///
    /// Prefer [`Self::record_sent_batch_slice`] with a caller-reused scratch buffer for zero-alloc
    /// steady-state Iris fanout.
    pub fn record_sent_batch(
        &mut self,
        mut records: Vec<SentRecordMeta>,
    ) -> Result<u32, ReplicationError> {
        if records.len() > MAX_RECORDS_PER_STATE_BATCH {
            return Err(ReplicationError::BatchTooLarge {
                actual: records.len(),
            });
        }
        let live_epoch = self.invalidation_epoch;
        for rec in &mut records {
            if rec.encode_epoch != live_epoch {
                rec.invalidated = true;
            }
            rec.send_seq = self.alloc_send_seq();
        }
        let batch_id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.wrapping_add(1).max(1);
        let idx = (batch_id as usize) % SENT_BATCH_RING_CAPACITY;
        if let Some(slot) = self.batch_ring.get_mut(idx) {
            slot.batch_id = Some(batch_id);
            slot.records = records;
        }
        Ok(batch_id)
    }

    /// Processes a `FastAckMessage::StateAck`, monotonically advancing baselines while:
    /// - Rejecting in-place invalidated records (`clear_entity` / `on_baseline_missing`)
    /// - Replacing `acked_view_mask` when `rev` advances OR on a newer same-rev `Full` record
    /// - Restoring `acked_history` on same-rev `Full` recovery after `BaselineMissing`
    /// - Clearing `sleeping_debt` strictly when `acked_rev >= required_sleep_rev`.
    pub fn on_state_ack(&mut self, batch_id: u32, applied_mask: u64) -> usize {
        let idx = (batch_id as usize) % SENT_BATCH_RING_CAPACITY;
        let Some(slot) = self.batch_ring.get(idx) else {
            return 0;
        };
        if slot.batch_id != Some(batch_id) {
            return 0;
        }

        let mut advanced = 0usize;
        for (rec_idx, rec) in slot.records.iter().enumerate() {
            if rec_idx >= MAX_RECORDS_PER_STATE_BATCH {
                break;
            }
            if ((applied_mask >> rec_idx) & 1) == 0 || rec.invalidated {
                continue;
            }
            let key = (rec.entity, rec.component);
            let slot_entry = self
                .baselines
                .entry(key)
                .or_insert_with(|| PeerBaselineEntry {
                    baseline: PeerBaseline {
                        projection_gen: rec.projection_gen,
                        ..PeerBaseline::default()
                    },
                    shadow_slot: rec.shadow_slot,
                });
            if rec.shadow_slot.is_some() {
                slot_entry.shadow_slot = rec.shadow_slot;
            }
            let entry = &mut slot_entry.baseline;
            if rec.rev > entry.acked_rev {
                entry.acked_rev = rec.rev;
                entry.acked_tick = rec.tick;
                entry.acked_history = rec.history;
                entry.acked_view_mask = rec.sent_view;
                entry.projection_gen = rec.projection_gen;
                entry.acked_send_seq = rec.send_seq;
                advanced += 1;
            } else if rec.rev == entry.acked_rev {
                if rec.is_full {
                    let needs_history_restore =
                        entry.acked_history.is_none() && rec.history.is_some();
                    if needs_history_restore || rec.send_seq > entry.acked_send_seq {
                        entry.acked_tick = rec.tick;
                        entry.acked_history = rec.history;
                        // A newer same-rev Full overwrote hidden fields on the client -> REPLACE view mask!
                        entry.acked_view_mask = rec.sent_view;
                        entry.projection_gen = rec.projection_gen;
                        entry.acked_send_seq = rec.send_seq;
                        advanced += 1;
                    }
                } else {
                    let view_expanded = (rec.sent_view.0 & !entry.acked_view_mask.0) != 0;
                    if view_expanded {
                        entry.acked_view_mask = entry.acked_view_mask.union(rec.sent_view);
                        entry.projection_gen = rec.projection_gen;
                        if rec.send_seq > entry.acked_send_seq {
                            entry.acked_send_seq = rec.send_seq;
                        }
                        advanced += 1;
                    }
                }
            }

            if !self.sleeping_debt.is_empty()
                && let Some(&required_sleep_rev) = self.sleeping_debt.get(&key)
                && entry.acked_rev >= required_sleep_rev
            {
                self.sleeping_debt.remove(&key);
            }
        }
        advanced
    }

    /// Handles a client's `BaselineMissing` hint by invalidating all in-flight batch records for
    /// `(entity, component)` in-place, bumping `invalidation_epoch`, and clearing `acked_history`.
    pub fn on_baseline_missing(&mut self, entity: EntityKey, component: ComponentId) {
        self.invalidation_epoch = self.invalidation_epoch.saturating_add(1);
        for slot in &mut self.batch_ring {
            for rec in &mut slot.records {
                if rec.entity == entity && rec.component == component {
                    rec.invalidated = true;
                }
            }
        }
        let next_gen = self.alloc_projection_gen();
        if let Some(entry) = self.baselines.get_mut(&(entity, component)) {
            entry.baseline.acked_history = None;
            entry.baseline.acked_view_mask = ViewMask::NONE;
            entry.baseline.projection_gen = next_gen;
        }
    }

    /// Drops all peer baseline state for an entity that left AOI or despawned, invalidating all
    /// in-flight batch records in the bounded 64-slot ring in-place (`O(log N + K_entity)` range
    /// deletion rather than scanning all unrelated entities).
    pub fn clear_entity(&mut self, entity: EntityKey) {
        self.invalidation_epoch = self.invalidation_epoch.saturating_add(1);
        for slot in &mut self.batch_ring {
            for rec in &mut slot.records {
                if rec.entity == entity {
                    rec.invalidated = true;
                }
            }
        }
        let _ = self.alloc_projection_gen();
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));
        let base_keys: Vec<(EntityKey, ComponentId)> = self
            .baselines
            .range(range.clone())
            .map(|(&k, _)| k)
            .collect();
        for k in base_keys {
            self.baselines.remove(&k);
        }
        let debt_keys: Vec<(EntityKey, ComponentId)> =
            self.sleeping_debt.range(range).map(|(&k, _)| k).collect();
        for k in debt_keys {
            self.sleeping_debt.remove(&k);
        }
    }
}

/// Per-scope structural epoch tracker replacing world-global `required_struct_seq` (ADR-0004).
#[derive(Debug, Default, Clone)]
pub struct ScopeEpochTracker {
    epochs: BTreeMap<ScopeId, u32>,
}

impl ScopeEpochTracker {
    /// Creates an empty per-scope tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            epochs: BTreeMap::new(),
        }
    }

    /// Current structural epoch for `scope` (`0` if untouched).
    #[must_use]
    pub fn epoch(&self, scope: ScopeId) -> u32 {
        self.epochs.get(&scope).copied().unwrap_or(0)
    }

    /// Bumps ONLY `scope`'s structural epoch, never stalling unrelated scopes.
    pub fn bump(&mut self, scope: ScopeId) -> u32 {
        let next = self.epoch(scope).saturating_add(1);
        self.epochs.insert(scope, next);
        next
    }

    /// Advances `scope` monotonically when a Lane 2 structural update is applied on the client.
    pub fn advance_to(&mut self, scope: ScopeId, epoch: u32) {
        let cur = self.epoch(scope);
        if epoch > cur {
            self.epochs.insert(scope, epoch);
        }
    }
}

/// Explicit per-scope split-batch completion descriptor for Mode B (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmationCutPart {
    /// Authoritative simulation tick this batch represents.
    pub tick: CompletedTick,
    /// Prediction or AOI scope owning this cut.
    pub scope: ScopeId,
    /// Minimum Lane 2 structural epoch required for `scope` before materialization.
    pub required_structural_epoch: u32,
    /// Zero-based part index (`0..expected_parts`).
    pub part_index: u8,
    /// Total parts belonging to `(scope, tick)` (`1..=64`).
    pub expected_parts: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingCut {
    required_structural_epoch: u32,
    expected_parts: u8,
    received_mask: u64,
}

impl PendingCut {
    fn full_mask(expected_parts: u8) -> u64 {
        if expected_parts >= 64 {
            u64::MAX
        } else if expected_parts == 0 {
            0
        } else {
            (1u64 << expected_parts) - 1
        }
    }

    fn is_parts_complete(&self) -> bool {
        self.expected_parts > 0 && self.received_mask == Self::full_mask(self.expected_parts)
    }
}

const MAX_PENDING_CUTS_PER_SCOPE: usize = 32;

/// Tracks multi-part Mode B state batches per `(ScopeId, CompletedTick)` without blocking `StateAck`
/// or unrelated scopes on Lane 2 HOL delays, automatically pruning superseded older ticks (ADR-0004).
#[derive(Debug, Default, Clone)]
pub struct ConfirmationCutTracker {
    pending: BTreeMap<(ScopeId, CompletedTick), PendingCut>,
    materialized: BTreeMap<ScopeId, CompletedTick>,
}

impl ConfirmationCutTracker {
    /// Creates an empty tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            materialized: BTreeMap::new(),
        }
    }

    /// Number of currently tracked pending incomplete cuts across all scopes.
    #[inline]
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Records one arriving split-batch part (duplicate-safe and stale-tick safe).
    ///
    /// Rejects parts at or behind `materialized_tick(scope)` and bounds pending entries per scope.
    pub fn record_part(
        &mut self,
        part: ConfirmationCutPart,
        scope_epochs: &ScopeEpochTracker,
    ) -> Option<CompletedTick> {
        if part.expected_parts == 0
            || part.expected_parts > 64
            || part.part_index >= part.expected_parts
        {
            return None;
        }
        if self
            .materialized
            .get(&part.scope)
            .is_some_and(|&mat| part.tick <= mat)
        {
            return None;
        }
        let key = (part.scope, part.tick);
        if !self.pending.contains_key(&key) {
            // Bound pending cuts per scope by evicting the oldest incomplete tick for that scope.
            let scope_ticks: Vec<CompletedTick> = self
                .pending
                .range((part.scope, CompletedTick(0))..=(part.scope, CompletedTick(u64::MAX)))
                .map(|(&(_, t), _)| t)
                .collect();
            if scope_ticks.len() >= MAX_PENDING_CUTS_PER_SCOPE
                && let Some(&oldest) = scope_ticks.first()
            {
                if part.tick <= oldest {
                    return None;
                }
                self.pending.remove(&(part.scope, oldest));
            }
        }

        let entry = self.pending.entry(key).or_insert(PendingCut {
            required_structural_epoch: part.required_structural_epoch,
            expected_parts: part.expected_parts,
            received_mask: 0,
        });
        if entry.expected_parts != part.expected_parts {
            return None;
        }
        if part.required_structural_epoch > entry.required_structural_epoch {
            entry.required_structural_epoch = part.required_structural_epoch;
        }
        entry.received_mask |= 1u64 << part.part_index;

        self.try_materialize_scope(part.scope, scope_epochs)
    }

    /// Re-evaluates pending complete cuts for `scope` after a Lane 2 structural update advances its
    /// epoch, automatically pruning any older incomplete cuts superseded by the newly materialized tick.
    pub fn try_materialize_scope(
        &mut self,
        scope: ScopeId,
        scope_epochs: &ScopeEpochTracker,
    ) -> Option<CompletedTick> {
        let local_epoch = scope_epochs.epoch(scope);
        let mut latest_ready: Option<CompletedTick> = None;
        for (&(_, tick), cut) in self
            .pending
            .range((scope, CompletedTick(0))..=(scope, CompletedTick(u64::MAX)))
        {
            if cut.is_parts_complete() && local_epoch >= cut.required_structural_epoch {
                latest_ready = Some(tick);
            }
        }
        let ready = latest_ready?;
        // Prune the materialized cut AND all older incomplete superseded cuts for `scope`.
        let to_remove: Vec<CompletedTick> = self
            .pending
            .range((scope, CompletedTick(0))..=(scope, ready))
            .map(|(&(_, t), _)| t)
            .collect();
        for t in to_remove {
            self.pending.remove(&(scope, t));
        }
        if self.materialized.get(&scope).is_none_or(|&cur| ready > cur) {
            self.materialized.insert(scope, ready);
            Some(ready)
        } else {
            None
        }
    }

    /// Highest materialized tick for `scope`.
    #[must_use]
    pub fn materialized_tick(&self, scope: ScopeId) -> Option<CompletedTick> {
        self.materialized.get(&scope).copied()
    }
}

/// AOI visibility transition for an entity relative to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterestDecision {
    /// Entity entered peer AOI.
    Enter,
    /// Entity remains inside peer AOI.
    Stay,
    /// Entity exited (or remains outside) peer AOI.
    Exit,
}

/// Pluggable AOI / relevance policy seam (ADR-0001, ADR-0005).
pub trait InterestEvaluator {
    /// Evaluates whether `entity` at integer `distance_sq` should be visible to `peer`.
    fn evaluate(
        &self,
        peer: PeerId,
        entity: EntityKey,
        distance_sq: u64,
        currently_visible: bool,
    ) -> InterestDecision;

    /// Determines the [`ViewMask`] granted to `peer` for `entity`.
    fn view_mask(&self, peer: PeerId, entity: EntityKey, owner: Option<PeerId>) -> ViewMask;
}

/// Dual-radius hysteresis AOI policy enforcing `exit >= 1.25 * enter` (`exit_sq >= ceil(25/16 * enter_sq)`)
/// using overflow-safe `u128` arithmetic (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualRadiusInterest {
    /// Squared enter radius in integer units.
    pub enter_radius_sq: u64,
    /// Squared exit radius in integer units (`>= ceil(enter_radius_sq * 25 / 16)`).
    pub exit_radius_sq: u64,
}

impl DualRadiusInterest {
    /// Creates a dual-radius policy clamping `exit_radius_sq` up to at least `ceil(1.25^2 * enter_radius_sq)`.
    #[must_use]
    pub const fn new(enter_radius_sq: u64, exit_radius_sq: u64) -> Self {
        let min_exit_u128 = ((enter_radius_sq as u128) * 25).div_ceil(16);
        let min_exit = if min_exit_u128 > (u64::MAX as u128) {
            u64::MAX
        } else {
            min_exit_u128 as u64
        };
        let clamped_exit = if exit_radius_sq < min_exit {
            min_exit
        } else {
            exit_radius_sq
        };
        Self {
            enter_radius_sq,
            exit_radius_sq: clamped_exit,
        }
    }

    /// Computes the transitive visibility closure over coupled physics islands, parent hierarchies,
    /// or support platforms in `O(V + E)` via reverse-adjacency BFS regardless of map iteration
    /// order (eliminating quadratic fixed-point rescans on reversed island chains).
    pub fn expand_atomic_islands(
        visible: &mut BTreeSet<EntityKey>,
        island_members: &BTreeMap<u32, Vec<EntityKey>>,
    ) {
        if visible.is_empty() || island_members.is_empty() {
            return;
        }
        let islands: Vec<&[EntityKey]> = island_members.values().map(Vec::as_slice).collect();
        let mut entity_to_islands: BTreeMap<EntityKey, Vec<usize>> = BTreeMap::new();
        for (idx, members) in islands.iter().enumerate() {
            for &entity in *members {
                entity_to_islands.entry(entity).or_default().push(idx);
            }
        }
        let mut visited_island = vec![false; islands.len()];
        let mut queue: VecDeque<EntityKey> = visible.iter().copied().collect();
        while let Some(entity) = queue.pop_front() {
            let Some(adj) = entity_to_islands.get(&entity) else {
                continue;
            };
            for &island_idx in adj {
                if let Some(vis_flag) = visited_island.get_mut(island_idx) {
                    if *vis_flag {
                        continue;
                    }
                    *vis_flag = true;
                }
                if let Some(members) = islands.get(island_idx) {
                    for &member in *members {
                        if visible.insert(member) {
                            queue.push_back(member);
                        }
                    }
                }
            }
        }
    }
}

impl InterestEvaluator for DualRadiusInterest {
    fn evaluate(
        &self,
        _peer: PeerId,
        _entity: EntityKey,
        distance_sq: u64,
        currently_visible: bool,
    ) -> InterestDecision {
        if currently_visible {
            if distance_sq > self.exit_radius_sq {
                InterestDecision::Exit
            } else {
                InterestDecision::Stay
            }
        } else if distance_sq <= self.enter_radius_sq {
            InterestDecision::Enter
        } else {
            InterestDecision::Exit
        }
    }

    fn view_mask(&self, peer: PeerId, _entity: EntityKey, owner: Option<PeerId>) -> ViewMask {
        if owner == Some(peer) {
            ViewMask::PUBLIC.union(ViewMask::OWNER)
        } else {
            ViewMask::PUBLIC
        }
    }
}

/// Entry describing a quarantined entity whose live collision has been disabled immediately
/// on AOI exit / despawn while retaining its handle until `exit_tick < committed` (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineEntry {
    /// Tick on which the entity exited AOI or was despawned.
    pub exit_tick: CompletedTick,
    /// Always `true` once quarantined: live physics collision MUST be disabled immediately.
    pub live_disabled: bool,
}

/// Zero-phantom-wall quarantine table bridging rollback entity retention, AOI re-entry,
/// transactional rollback cancellation, and commit-gated destruction (ADR-0005).
#[derive(Debug, Default, Clone)]
pub struct QuarantineTable {
    entries: BTreeMap<EntityKey, QuarantineEntry>,
    staged_cancellations: Vec<(EntityKey, CompletedTick)>,
}

impl QuarantineTable {
    /// Creates an empty quarantine table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            staged_cancellations: Vec::new(),
        }
    }

    /// Iterates over all currently quarantined `(EntityKey, QuarantineEntry)` pairs in deterministic order.
    pub fn iter(&self) -> impl Iterator<Item = (EntityKey, QuarantineEntry)> + '_ {
        self.entries.iter().map(|(&k, &v)| (k, v))
    }

    /// Places `entity` into immediate live-disabled quarantine at `exit_tick` (monotonic on `exit_tick`).
    ///
    /// Caller MUST immediately disable live collision on the physics host (e.g.
    /// `baryx::set_body_enabled(id, false)`) so exited moving bodies never form phantom walls.
    pub fn quarantine_on_exit(&mut self, entity: EntityKey, exit_tick: CompletedTick) {
        let should_update = self
            .entries
            .get(&entity)
            .is_none_or(|cur| exit_tick >= cur.exit_tick);
        if should_update {
            self.entries.insert(
                entity,
                QuarantineEntry {
                    exit_tick,
                    live_disabled: true,
                },
            );
        }
    }

    /// Removes `entity` from quarantine when the same `EntityKey` re-enters AOI so subsequent
    /// `reclaim_committed` calls never destroy a live re-activated entity.
    pub fn cancel_on_reentry(&mut self, entity: EntityKey) -> bool {
        self.staged_cancellations.retain(|&(e, _)| e != entity);
        self.entries.remove(&entity).is_some()
    }

    /// Returns whether `entity` is currently quarantined (and live-disabled).
    #[inline]
    #[must_use]
    pub fn is_quarantined(&self, entity: EntityKey) -> bool {
        self.entries.contains_key(&entity)
    }

    /// Number of currently quarantined entities awaiting commit reclamation.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entities are currently quarantined.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Stages cancellations for exits at `>= restore_frame`, binding each cancellation to its
    /// exact `exit_tick` so a subsequent newer exit cannot be erased by an older staged plan.
    pub fn stage_rollback_cancellations(
        &mut self,
        restore_frame: BeforeFrame,
    ) -> &[(EntityKey, CompletedTick)] {
        self.staged_cancellations.clear();
        for (&entity, entry) in &self.entries {
            if entry.exit_tick.get() >= restore_frame.get() {
                self.staged_cancellations.push((entity, entry.exit_tick));
            }
        }
        &self.staged_cancellations
    }

    /// Commits staged rollback cancellations after a rollback plan succeeds, removing only entries
    /// whose `exit_tick` still matches the staged tick.
    pub fn commit_staged_cancellations(&mut self) -> Vec<EntityKey> {
        let staged = core::mem::take(&mut self.staged_cancellations);
        let mut committed = Vec::new();
        for (entity, staged_tick) in staged {
            if self
                .entries
                .get(&entity)
                .is_some_and(|e| e.exit_tick == staged_tick)
            {
                self.entries.remove(&entity);
                committed.push(entity);
            }
        }
        committed
    }

    /// Discards staged cancellations when a rollback transaction aborts and rescues pre-plan state.
    pub fn discard_staged_cancellations(&mut self) {
        self.staged_cancellations.clear();
    }

    /// Immediately cancels quarantine records for exits at `>= restore_frame` (call after rollback commits).
    pub fn cancel_on_rollback(&mut self, restore_frame: BeforeFrame) -> Vec<EntityKey> {
        let _ = self.stage_rollback_cancellations(restore_frame);
        self.commit_staged_cancellations()
    }

    /// Returns all quarantined `(EntityKey, exit_tick)` tokens strictly behind `committed`
    /// (`exit_tick < committed`) WITHOUT removing them, enabling two-phase transactional physics
    /// destruction via [`Self::confirm_reclaimed`].
    #[must_use]
    pub fn eligible_for_reclaim(
        &self,
        committed: CompletedTick,
    ) -> Vec<(EntityKey, CompletedTick)> {
        self.entries
            .iter()
            .filter_map(|(&entity, entry)| {
                if entry.exit_tick < committed {
                    Some((entity, entry.exit_tick))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Confirms that a previously quarantined entity was physically destroyed and removes it ONLY
    /// if its live quarantine entry still matches `expected_exit_tick`.
    pub fn confirm_reclaimed(
        &mut self,
        entity: EntityKey,
        expected_exit_tick: CompletedTick,
    ) -> bool {
        if self
            .entries
            .get(&entity)
            .is_some_and(|e| e.exit_tick == expected_exit_tick)
        {
            self.staged_cancellations
                .retain(|&(e, t)| !(e == entity && t == expected_exit_tick));
            self.entries.remove(&entity).is_some()
        } else {
            false
        }
    }

    /// Reclaims entities strictly behind `committed` (`exit_tick < committed`) for physical despawn.
    pub fn reclaim_committed(&mut self, committed: CompletedTick) -> Vec<EntityKey> {
        let ready = self.eligible_for_reclaim(committed);
        let mut out = Vec::with_capacity(ready.len());
        for (entity, exit_tick) in ready {
            if self.confirm_reclaimed(entity, exit_tick) {
                out.push(entity);
            }
        }
        out
    }
}

/// Mode B three-zone reconciliation thresholds (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReconcileThresholds {
    /// Position deadband in meters (zero physics writes below this threshold).
    pub deadband_pos_m: f32,
    /// Rotation deadband in radians.
    pub deadband_rot_rad: f32,
    /// Linear velocity deadband in m/s.
    pub deadband_vel_mps: f32,
    /// Position threshold above which soft reconcile escalates to hard rollback.
    pub hard_rollback_pos_m: f32,
    /// Rotation threshold above which soft reconcile escalates to hard rollback.
    pub hard_rollback_rot_rad: f32,
    /// Whether the backend supports Tier-3 [`crate::rollback::NonDestructiveReconcile`].
    pub supports_non_destructive: bool,
}

impl Default for ReconcileThresholds {
    fn default() -> Self {
        Self {
            deadband_pos_m: 0.005,
            deadband_rot_rad: 0.01,
            deadband_vel_mps: 0.02,
            hard_rollback_pos_m: 0.25,
            hard_rollback_rot_rad: 0.35,
            supports_non_destructive: true,
        }
    }
}

/// Mode B 3-zone reconciliation action (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileZone {
    /// Within deadband (or resting stack match): zero physics writes, zero island wakes.
    SkipNoOp,
    /// Medium divergence on owned/coupled entity: apply Tier-3 non-destructive reconcile.
    SoftReconcile,
    /// Severe divergence on owned entity (or Tier-2 backend without soft reconcile): full rollback.
    HardRollback,
    /// Awake non-owned prop/actor: smoothly interpolate presentation without physics rollback.
    PredictiveInterpolate,
}

/// Classifies a Mode B entity divergence into the appropriate 3-zone reconciliation action.
#[must_use]
pub fn classify_reconcile_zone(
    is_locally_owned: bool,
    is_sleeping: bool,
    pos_err_m: f32,
    rot_err_rad: f32,
    vel_err_mps: f32,
    thresholds: &ReconcileThresholds,
) -> ReconcileZone {
    if pos_err_m <= thresholds.deadband_pos_m
        && rot_err_rad <= thresholds.deadband_rot_rad
        && vel_err_mps <= thresholds.deadband_vel_mps
    {
        return ReconcileZone::SkipNoOp;
    }

    if !is_locally_owned && !is_sleeping {
        return ReconcileZone::PredictiveInterpolate;
    }

    if thresholds.supports_non_destructive
        && pos_err_m <= thresholds.hard_rollback_pos_m
        && rot_err_rad <= thresholds.hard_rollback_rot_rad
    {
        ReconcileZone::SoftReconcile
    } else {
        ReconcileZone::HardRollback
    }
}

/// Presentation-layer visual correction smoother strictly isolated from simulation state (ADR-0004).
///
/// Implements `DirectionalDecayMultiplier` and velocity-scaled snap cut using pure deterministic
/// arithmetic with fail-safe non-finite reset (zero `NaN` latching).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PresentationSmoother {
    /// Remaining visual offset `[dx, dy, dz]` applied purely to render transforms.
    pub visual_offset: [f32; 3],
    /// Base decay rate per second (`1/s`).
    pub base_decay_rate: f32,
    /// Extra multiplier applied along the entity's velocity direction (`>= 1.0`).
    pub directional_decay_multiplier: f32,
    /// Minimum offset magnitude (m) below which visual error snaps cleanly to zero.
    pub snap_floor_m: f32,
    /// Maximum offset magnitude (m) above which visual error teleports cleanly instead of rubberbanding.
    pub teleport_snap_m: f32,
}

impl Default for PresentationSmoother {
    fn default() -> Self {
        Self {
            visual_offset: [0.0; 3],
            base_decay_rate: 12.0,
            directional_decay_multiplier: 1.75,
            snap_floor_m: 0.002,
            teleport_snap_m: 3.0,
        }
    }
}

impl PresentationSmoother {
    /// Accumulates a simulation correction delta (`old_sim_pos - new_sim_pos`) into render space.
    pub fn on_simulation_correction(&mut self, correction_delta: [f32; 3]) {
        if !correction_delta[0].is_finite()
            || !correction_delta[1].is_finite()
            || !correction_delta[2].is_finite()
        {
            self.visual_offset = [0.0; 3];
            return;
        }
        self.visual_offset[0] += correction_delta[0];
        self.visual_offset[1] += correction_delta[1];
        self.visual_offset[2] += correction_delta[2];
        let sq = dot3(self.visual_offset, self.visual_offset);
        if !sq.is_finite() || sq > self.teleport_snap_m * self.teleport_snap_m {
            self.visual_offset = [0.0; 3];
        }
    }

    /// Advances visual offset decay by `dt_secs` given current entity velocity `vel`.
    pub fn step_visual(&mut self, dt_secs: f32, vel: [f32; 3]) {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return;
        }
        let err_sq = dot3(self.visual_offset, self.visual_offset);
        if !err_sq.is_finite() || err_sq <= self.snap_floor_m * self.snap_floor_m {
            self.visual_offset = [0.0; 3];
            return;
        }

        let speed_sq = dot3(vel, vel);
        if speed_sq.is_finite() && speed_sq > 1e-6 {
            let proj = dot3(self.visual_offset, vel) / speed_sq;
            let par = [vel[0] * proj, vel[1] * proj, vel[2] * proj];
            let perp = [
                self.visual_offset[0] - par[0],
                self.visual_offset[1] - par[1],
                self.visual_offset[2] - par[2],
            ];
            let par_rate = self.base_decay_rate * self.directional_decay_multiplier;
            let par_factor = 1.0 / (1.0 + par_rate * dt_secs);
            let perp_factor = 1.0 / (1.0 + self.base_decay_rate * dt_secs);
            self.visual_offset = [
                par[0] * par_factor + perp[0] * perp_factor,
                par[1] * par_factor + perp[1] * perp_factor,
                par[2] * par_factor + perp[2] * perp_factor,
            ];
        } else {
            let factor = 1.0 / (1.0 + self.base_decay_rate * dt_secs);
            self.visual_offset = [
                self.visual_offset[0] * factor,
                self.visual_offset[1] * factor,
                self.visual_offset[2] * factor,
            ];
        }

        let clamped_speed_sq = if speed_sq.is_finite() { speed_sq } else { 0.0 };
        let snap_cut = self.snap_floor_m + clamped_speed_sq * 0.0005;
        let clamped_snap = if snap_cut < 0.05 { snap_cut } else { 0.05 };
        let post_sq = dot3(self.visual_offset, self.visual_offset);
        if !post_sq.is_finite() || post_sq <= clamped_snap * clamped_snap {
            self.visual_offset = [0.0; 3];
        }
    }
}

/// Mode B input decay helper attenuating missing remote analog axes smoothly toward zero
/// to prevent runaway coasting when packets drop (never used in Mode A).
#[must_use]
pub fn decay_analog_input_mode_b(
    axis: f32,
    missing_ticks: u8,
    decay_per_tick_permille: u16,
) -> f32 {
    if !axis.is_finite() {
        return 0.0;
    }
    if missing_ticks == 0 {
        return axis;
    }
    let factor = f32::from(decay_per_tick_permille.min(1000)) * 0.001;
    let mut out = axis;
    for _ in 0..missing_ticks.min(32) {
        out *= factor;
    }
    if out > -1e-4 && out < 1e-4 { 0.0 } else { out }
}

#[inline]
fn dot3(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

/// High-precision `f64` lag-compensation ray supporting 100 km open worlds without `f32` loss (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompRay {
    /// World-space ray origin in double precision.
    pub origin_f64: [f64; 3],
    /// Unit ray direction in double precision.
    pub dir_f64: [f64; 3],
    /// Maximum ray distance in meters.
    pub max_distance: f64,
}

/// Parameters for one side-effect-free historical swept `[T, T+1]` lag-compensation query.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompQuery {
    /// Shooting peer.
    pub shooter: PeerId,
    /// Requested historical base tick `T` (interpolated across `[T, T+1]` by `alpha_permille`).
    pub target_tick: CompletedTick,
    /// Sub-tick interpolation fraction in `[0..=1000]`.
    pub alpha_permille: u16,
    /// Client-claimed rewind window in milliseconds.
    pub claimed_rewind_ms: u16,
    /// Server-verified RTT-derived maximum permissible rewind in milliseconds.
    pub verified_rtt_ms: u16,
    /// Hard room cap on rewind window (recommended `140..=250 ms`).
    pub max_rewind_ms: u16,
    /// High-precision world-space ray.
    pub ray: LagCompRay,
}

impl LagCompQuery {
    /// Returns the effective rewind window clamped by both server-verified RTT and `max_rewind_ms`.
    #[inline]
    #[must_use]
    pub const fn clamped_rewind_ms(&self) -> u16 {
        let mut r = self.claimed_rewind_ms;
        if r > self.verified_rtt_ms {
            r = self.verified_rtt_ms;
        }
        if r > self.max_rewind_ms {
            r = self.max_rewind_ms;
        }
        r
    }
}

/// Result of a side-effect-free lag-compensation ray query.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompHit {
    /// Entity struck by the ray (hitbox or dynamic occluder).
    pub entity: EntityKey,
    /// Hit distance along the ray in meters.
    pub distance: f64,
    /// True if a dynamic occluder (door/vehicle/platform) blocked line of sight before any target.
    pub is_occluder: bool,
    /// Historical tick evaluated.
    pub rewind_tick: CompletedTick,
    /// Sub-tick fraction evaluated.
    pub alpha_permille: u16,
}

/// Decision returned by [`LagCompVetoPolicy`] (Favor-the-Shooter vs Favor-the-Defender).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LagCompVetoDecision {
    /// Accept the historical hit.
    Allow,
    /// Reject the hit (e.g. target activated dash/shield/invulnerability on live timeline).
    Veto {
        /// Game-specific veto reason code for telemetry.
        reason_code: u16,
    },
}

/// Extension slot for Favor-the-Defender or anti-cheat hit veto rules (ADR-0005).
pub trait LagCompVetoPolicy {
    /// Evaluates whether a detected historical `hit` should be accepted or vetoed.
    fn evaluate_hit(&self, query: &LagCompQuery, hit: &LagCompHit) -> LagCompVetoDecision;
}

/// Default permissive policy accepting every non-occluded historical hit.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultAllowVetoPolicy;

impl LagCompVetoPolicy for DefaultAllowVetoPolicy {
    #[inline]
    fn evaluate_hit(&self, _query: &LagCompQuery, _hit: &LagCompHit) -> LagCompVetoDecision {
        LagCompVetoDecision::Allow
    }
}

/// Side-effect-free historical swept hitbox/occluder query backend decoupled from live physics (ADR-0005).
pub trait LagCompBackend {
    /// Evaluates `query` over historical swept `[T, T+1]` hitboxes and dynamic occluders without
    /// mutating the live physics world.
    fn query_swept_ray(&mut self, query: &LagCompQuery) -> Option<LagCompHit>;
}
