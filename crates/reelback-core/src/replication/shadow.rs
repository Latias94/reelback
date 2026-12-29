//! Shared pre-quantized `ShadowTable` arena and bounded per-slot history ring.

use alloc::collections::BTreeMap;

use alloc::vec::Vec;

use reelback_wire::{
    ComponentId, SchemaTable, ValidatedWordArena, ValidatedWordSlab, ValidatedWords, ViewMask,
    diff_component_words, mask_unused_high_bits,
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
    pub(super) word_slot: usize,
    pub(super) word_len: usize,
    pub(crate) latest_rev: u64,
    pub(super) latest_tick: CompletedTick,
    pub(super) latest_handle: Option<HistoryHandle>,
    /// Per-`ViewMask` bit (`0..4`) last-changed revision (`u64`, wrap-free).
    pub(super) view_changed_rev: [u64; 4],
    pub(super) is_sleeping: bool,
    pub(super) sleep_enter_rev: u64,
    dense_cursor: usize,
    strided_cursor: usize,
    history_meta: [HistorySlotMeta; TOTAL_HISTORY_SLOTS],
    history_words: ValidatedWordSlab,
}

impl ShadowEntry {
    #[inline]
    pub(super) fn has_changes_for_view(&self, view: ViewMask, acked_rev: u64) -> bool {
        // Fast O(1) reject: `max(view_changed_rev) <= latest_rev` always holds.
        if self.latest_rev <= acked_rev {
            return false;
        }
        let bits = view.bits();
        ((bits & 0b0001) != 0 && self.view_changed_rev[0] > acked_rev)
            || ((bits & 0b0010) != 0 && self.view_changed_rev[1] > acked_rev)
            || ((bits & 0b0100) != 0 && self.view_changed_rev[2] > acked_rev)
            || ((bits & 0b1000) != 0 && self.view_changed_rev[3] > acked_rev)
    }

    #[inline]
    pub(super) fn lookup_history(&self, handle: HistoryHandle) -> Option<ValidatedWords<'_>> {
        if handle.generation == 0 {
            return None;
        }
        if handle.is_dense {
            let idx = usize::from(handle.slot);
            if idx < DENSE_HISTORY_SLOTS
                && self
                    .history_meta
                    .get(idx)
                    .is_some_and(|m| m.generation == handle.generation)
            {
                return self.history_words.get(idx);
            }
        }
        for s in DENSE_HISTORY_SLOTS..TOTAL_HISTORY_SLOTS {
            if self
                .history_meta
                .get(s)
                .is_some_and(|m| m.generation == handle.generation)
            {
                return self.history_words.get(s);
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
    words: ValidatedWordArena,
    free_word_slots: Vec<(usize, Vec<usize>)>,
    entries: Vec<Option<ShadowEntry>>,
    free_slots: Vec<u32>,
    index: BTreeMap<(EntityKey, ComponentId), ShadowSlot>,
    scratch_words: Vec<u32>,
    global_rev: u64,
    next_history_gen: u64,
    next_slot_gen: u64,
}

impl ShadowTable {
    pub(crate) fn keys(&self) -> impl Iterator<Item = (EntityKey, ComponentId)> + '_ {
        self.index.keys().copied()
    }
    /// Creates an empty shadow table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            words: ValidatedWordArena::new(),
            free_word_slots: Vec::new(),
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
        self.words.word_len()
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
    ) -> Result<(ShadowSlot, &ShadowEntry, ValidatedWords<'_>), ReplicationError> {
        let (slot, entry) = self
            .resolve_entry(entity, component, hint)
            .filter(|(_, e)| e.latest_tick <= tick)
            .ok_or(ReplicationError::MissingShadowEntry)?;
        let words = self
            .words
            .get(entry.word_slot)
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
        let validated = schema.validate_words(&self.scratch_words)?;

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
            let changed_mask = match self
                .words
                .get(entry.word_slot)
                .map(ValidatedWords::as_slice)
            {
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
            self.words.set(entry.word_slot, validated)?;

            // O(4) per-view dirty revision update using precompiled schema view masks.
            let sleep_changed = sleep_entered || sleep_exited;
            for (view_bit, view) in [
                ViewMask::PUBLIC,
                ViewMask::INTERPOLATED,
                ViewMask::PREDICTED,
                ViewMask::OWNER,
            ]
            .into_iter()
            .enumerate()
            {
                let vmask = schema.fields_for_view(view);
                if ((changed_mask & vmask) != 0 || (sleep_changed && vmask != 0))
                    && let Some(rev_slot) = entry.view_changed_rev.get_mut(view_bit)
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
            entry.latest_handle =
                Some(Self::archive_history(entry, gen_val, tick, rev, validated)?);
            Ok(rev)
        } else {
            let history_words = ValidatedWordSlab::new(validated, TOTAL_HISTORY_SLOTS)?;
            let word_slot = if let Some(index) = self
                .free_word_slots
                .iter_mut()
                .find(|(len, _)| *len == word_len)
                .and_then(|(_, slots)| slots.pop())
            {
                self.words.set(index, validated)?;
                index
            } else {
                self.words.push(validated)
            };
            self.global_rev = self.global_rev.saturating_add(1).max(1);
            let rev = self.global_rev;
            let slot_gen = self.next_slot_gen.max(1);
            self.next_slot_gen = slot_gen.saturating_add(1);

            let mut entry = ShadowEntry {
                slot_generation: slot_gen,
                word_slot,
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
                history_words,
            };
            let gen_val = self.next_history_gen.max(1);
            self.next_history_gen = gen_val.saturating_add(1);
            entry.latest_handle = Some(Self::archive_history(
                &mut entry, gen_val, tick, rev, validated,
            )?);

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

    fn archive_history(
        entry: &mut ShadowEntry,
        gen_val: u64,
        tick: CompletedTick,
        rev: u64,
        words: ValidatedWords<'_>,
    ) -> Result<HistoryHandle, ReplicationError> {
        let dense_idx = entry.dense_cursor % DENSE_HISTORY_SLOTS;
        entry.dense_cursor = (dense_idx + 1) % DENSE_HISTORY_SLOTS;
        if let Some(meta) = entry.history_meta.get_mut(dense_idx) {
            meta.generation = gen_val;
            meta.tick = tick;
            meta.rev = rev;
        }
        entry.history_words.set(dense_idx, words)?;
        if tick.get().is_multiple_of(STRIDE_INTERVAL_TICKS) {
            let stride_rel = entry.strided_cursor % STRIDED_HISTORY_SLOTS;
            entry.strided_cursor = (stride_rel + 1) % STRIDED_HISTORY_SLOTS;
            let stride_idx = DENSE_HISTORY_SLOTS + stride_rel;
            if let Some(meta) = entry.history_meta.get_mut(stride_idx) {
                meta.generation = gen_val;
                meta.tick = tick;
                meta.rev = rev;
            }
            entry.history_words.set(stride_idx, words)?;
        }
        Ok(HistoryHandle {
            is_dense: true,
            slot: dense_idx as u8,
            generation: gen_val,
        })
    }

    /// Reads the latest pre-quantized words for `(entity, component)` immutably.
    #[must_use]
    pub fn latest_words(&self, entity: EntityKey, component: ComponentId) -> Option<&[u32]> {
        let (_, entry) = self.resolve_entry(entity, component, None)?;
        self.words
            .get(entry.word_slot)
            .map(ValidatedWords::as_slice)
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
            .get(entry.word_slot)
            .map(ValidatedWords::as_slice)?;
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
        entry.lookup_history(handle).map(ValidatedWords::as_slice)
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

    /// Release one indexed component and recycle its storage in logarithmic time.
    pub fn remove_component(&mut self, entity: EntityKey, component: ComponentId) -> bool {
        let k = (entity, component);
        if let Some(slot) = self.index.remove(&k)
            && let Some(cell) = self.entries.get_mut(slot.index as usize)
            && let Some(entry) = cell.take()
        {
            if let Some((_, slots)) = self
                .free_word_slots
                .iter_mut()
                .find(|(len, _)| *len == entry.word_len)
            {
                slots.push(entry.word_slot);
            } else {
                self.free_word_slots
                    .push((entry.word_len, alloc::vec![entry.word_slot]));
            }
            self.free_slots.push(slot.index);
            return true;
        }
        false
    }
    /// Removes all components belonging to `entity`, returning their flat word spans and entry slots
    /// to their respective free-lists in `O(log N + K)`.
    pub fn remove_entity(&mut self, entity: EntityKey) {
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));
        while let Some((&k, _)) = self.index.range(range.clone()).next() {
            self.remove_component(k.0, k.1);
        }
    }
}
