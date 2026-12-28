//! Shared pre-quantized `ShadowTable` arena and bounded per-slot history ring.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use reelback_wire::{
    ComponentId, SchemaTable, ViewMask, diff_component_words, mask_unused_high_bits,
    validate_component_words,
};

use crate::identity::EntityKey;
use crate::timeline::CompletedTick;

use super::{HistoryHandle, ReplicationError};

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
pub(crate) struct ShadowEntry {
    pub(super) slot_generation: u64,
    pub(super) word_offset: usize,
    pub(super) word_len: usize,
    pub(super) latest_rev: u64,
    pub(super) latest_tick: CompletedTick,
    pub(super) latest_handle: Option<HistoryHandle>,
    /// Per-`ViewMask` bit (`0..4`) last-changed revision (`u64`, wrap-free).
    pub(super) view_changed_rev: [u64; 4],
    pub(super) is_sleeping: bool,
    pub(super) sleep_enter_rev: u64,
    dense_cursor: usize,
    strided_cursor: usize,
    history_meta: [HistorySlotMeta; TOTAL_HISTORY_SLOTS],
    history_words: Vec<u32>,
}

impl ShadowEntry {
    #[inline]
    pub(super) fn has_changes_for_view(&self, view: ViewMask, acked_rev: u64) -> bool {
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
    pub(super) fn lookup_history(&self, handle: HistoryHandle) -> Option<&[u32]> {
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
    pub(super) words: Vec<u32>,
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
    pub(super) fn resolve_entry(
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

    /// A projection can carry older values forward but cannot reconstruct a past value.
    pub(crate) fn resolve_for_tick(
        &self,
        entity: EntityKey,
        component: ComponentId,
        tick: CompletedTick,
        hint: Option<ShadowSlot>,
    ) -> Result<(ShadowSlot, &ShadowEntry, &[u32]), ReplicationError> {
        let (slot, entry) = self
            .resolve_entry(entity, component, hint)
            .filter(|(_, e)| e.latest_tick <= tick)
            .ok_or(ReplicationError::MissingShadowEntry)?;
        let words = self
            .words
            .get(entry.word_offset..entry.word_offset + entry.word_len)
            .ok_or(ReplicationError::MissingShadowEntry)?;
        Ok((slot, entry, words))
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
            if tick < entry.latest_tick {
                return Err(ReplicationError::StaleTick {
                    latest: entry.latest_tick,
                    provided: tick,
                });
            }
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
            if is_sleeping && (sleep_entered || changed_mask != 0) {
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

    /// Reads the latest pre-quantized words and last-updated tick for `(entity, component)`.
    #[must_use]
    pub fn latest_words_and_tick(
        &self,
        entity: EntityKey,
        component: ComponentId,
    ) -> Option<(&[u32], CompletedTick)> {
        let (_, entry) = self.resolve_entry(entity, component, None)?;
        let words = self
            .words
            .get(entry.word_offset..entry.word_offset + entry.word_len)?;
        Some((words, entry.latest_tick))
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
