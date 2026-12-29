//! Client-side revision-keyed baseline ring preserving monotonic view merges and post-eviction
//! high-water guards against pre-resync races.

use alloc::vec;
use alloc::vec::Vec;

use reelback_wire::{ComponentSchema, ViewMask};

/// Bounded per-`(EntityKey, ComponentId)` revision history ring capacity on [`super::ClientRoom`].
const CLIENT_BASELINE_RING_SLOTS: usize = 32;

#[derive(Debug, Clone, Copy)]
struct ClientBaselineSlotMeta {
    rev: u64,
    // Union of successfully materialized fields for same-revision wire references.
    view: ViewMask,
    // The newest observer view gates typed reads even if an older ACK is still in flight.
    observer: ViewMask,
    batch_id: u32,
}

impl Default for ClientBaselineSlotMeta {
    fn default() -> Self {
        Self {
            rev: 0,
            view: ViewMask::NONE,
            observer: ViewMask::NONE,
            batch_id: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BaselineInsertOutcome {
    Applied {
        emit_updated: bool,
    },
    AlreadyMaterialized,
    Rejected,
    /// Post-eviction same-revision `Full` arrived narrower than previously ACKed view before
    /// server processed `BaselineMissing`: reject and trigger recovery without ACKing.
    NeedsBaselineResync,
}

#[derive(Debug, Clone)]
pub(super) struct ClientBaselineRing {
    word_len: usize,
    cursor: usize,
    high_water_rev: u64,
    high_water_batch_id: u32,
    high_water_view: ViewMask,
    evicted_at_high_water: bool,
    latest_slot: Option<usize>,
    meta: [ClientBaselineSlotMeta; CLIENT_BASELINE_RING_SLOTS],
    words: Vec<u32>,
}

#[inline]
fn batch_id_is_newer(new_id: u32, old_id: u32) -> bool {
    old_id == 0 || (new_id.wrapping_sub(old_id) as i32) > 0
}

impl ClientBaselineRing {
    pub(super) fn new(word_len: usize) -> Self {
        let empty = ClientBaselineSlotMeta {
            rev: 0,
            view: ViewMask::NONE,
            observer: ViewMask::NONE,
            batch_id: 0,
        };
        Self {
            word_len,
            cursor: 0,
            high_water_rev: 0,
            high_water_batch_id: 0,
            high_water_view: ViewMask::NONE,
            evicted_at_high_water: false,
            latest_slot: None,
            meta: [empty; CLIENT_BASELINE_RING_SLOTS],
            words: vec![0u32; CLIENT_BASELINE_RING_SLOTS.saturating_mul(word_len)],
        }
    }

    /// Evicts cached word slots while preserving `(high_water_rev, high_water_batch_id,
    /// high_water_view)` against stale rollback and pre-resync narrow `Full` races.
    #[cfg(test)]
    pub(super) fn evict_words(&mut self) -> bool {
        let had_any = self.latest_slot.is_some() || self.meta.iter().any(|m| m.rev != 0);
        let empty = ClientBaselineSlotMeta {
            rev: 0,
            view: ViewMask::NONE,
            observer: ViewMask::NONE,
            batch_id: 0,
        };
        self.meta.fill(empty);
        self.latest_slot = None;
        if self.high_water_rev != 0 {
            self.evicted_at_high_water = true;
        }
        had_any
    }

    /// Marks that a `BaselineMissing` recovery hint has actually been transmitted after eviction,
    /// allowing a legitimately demoted post-recovery `Full` at `high_water_rev` once its
    /// `batch_id` strictly exceeds `high_water_batch_id`.
    pub(super) fn on_resync_sent(&mut self) {
        if self.evicted_at_high_water {
            self.high_water_view = ViewMask::NONE;
        }
    }

    pub(super) fn view_at(&self, rev: Option<u64>) -> Option<ViewMask> {
        let meta = match rev {
            Some(rev) => self.meta.iter().find(|m| m.rev == rev && rev != 0)?,
            None => self.meta.get(self.latest_slot?)?,
        };
        Some(meta.observer)
    }
    pub(super) fn materialized_view(&self, rev: u64) -> Option<ViewMask> {
        self.meta
            .iter()
            .find(|m| m.rev == rev && rev != 0)
            .map(|m| m.view)
    }
    pub(super) fn lookup_rev(&self, rev: u64) -> Option<&[u32]> {
        if rev == 0 {
            return None;
        }
        let wl = self.word_len;
        for (idx, m) in self.meta.iter().enumerate() {
            if m.rev == rev {
                let start = idx * wl;
                return self.words.get(start..start + wl);
            }
        }
        None
    }

    pub(super) fn latest_words(&self) -> Option<&[u32]> {
        let idx = self.latest_slot?;
        let start = idx * self.word_len;
        self.words.get(start..start + self.word_len)
    }

    pub(super) fn preflight(&self, r: &crate::DecodedRecord<'_>) -> crate::PreflightDecision {
        use crate::PreflightDecision::*;
        if r.record_rev != self.high_water_rev {
            return if r.record_rev > self.high_water_rev {
                Ready
            } else {
                Reject
            };
        }
        let newer = batch_id_is_newer(r.batch_id, self.high_water_batch_id);
        if self.evicted_at_high_water {
            if !newer
                || !matches!(
                    r.action,
                    crate::DecodedRecordAction::Applied(reelback_wire::StateEncoding::Full)
                )
            {
                return Reject;
            }
            if !r.view.contains(self.high_water_view) {
                return NeedsBaselineResync;
            }
        }
        if newer || r.batch_id == self.high_water_batch_id {
            Ready
        } else {
            Reject
        }
    }
    /// Inserts or merges `(batch_id, rev, view, src_words)`.
    pub(super) fn insert(
        &mut self,
        schema: &ComponentSchema,
        batch_id: u32,
        rev: u64,
        view: ViewMask,
        is_full: bool,
        src_words: &[u32],
    ) -> BaselineInsertOutcome {
        if src_words.len() != self.word_len || rev == 0 || batch_id == 0 {
            return BaselineInsertOutcome::Rejected;
        }
        if rev < self.high_water_rev {
            return BaselineInsertOutcome::Rejected;
        }
        if rev == self.high_water_rev && self.evicted_at_high_water {
            if !is_full || !batch_id_is_newer(batch_id, self.high_water_batch_id) {
                return BaselineInsertOutcome::Rejected;
            }
            if !view.contains(self.high_water_view) {
                self.high_water_batch_id = batch_id;
                return BaselineInsertOutcome::NeedsBaselineResync;
            }
        }
        let wl = self.word_len;

        for idx in 0..CLIENT_BASELINE_RING_SLOTS {
            if let Some(m) = self.meta.get_mut(idx)
                && m.rev == rev
            {
                let view_expanded = !m.view.contains(view);
                let newer_batch = batch_id_is_newer(batch_id, m.batch_id);
                if !newer_batch {
                    if batch_id != m.batch_id {
                        return BaselineInsertOutcome::Rejected;
                    }
                    if !view_expanded {
                        return BaselineInsertOutcome::AlreadyMaterialized;
                    }
                }
                let observer_changed = newer_batch && m.observer != view;
                let start = idx * wl;
                if let Some(dst) = self.words.get_mut(start..start + wl) {
                    copy_view_fields(schema, view, src_words, dst);
                }
                m.view = m.view.union(view);
                if newer_batch {
                    m.batch_id = batch_id;
                    m.observer = view;
                } else {
                    m.observer = m.observer.union(view);
                }
                if rev == self.high_water_rev {
                    self.high_water_view = self.high_water_view.union(view);
                    if batch_id_is_newer(batch_id, self.high_water_batch_id) {
                        self.high_water_batch_id = batch_id;
                    }
                    self.evicted_at_high_water = false;
                }
                self.latest_slot = Some(idx);
                return BaselineInsertOutcome::Applied {
                    emit_updated: observer_changed || (view_expanded && batch_id == m.batch_id),
                };
            }
        }

        let mut slot = self.cursor % CLIENT_BASELINE_RING_SLOTS;
        if self.latest_slot == Some(slot) {
            slot = (slot + 1) % CLIENT_BASELINE_RING_SLOTS;
        }
        self.cursor = (slot + 1) % CLIENT_BASELINE_RING_SLOTS;

        if let Some(m) = self.meta.get_mut(slot) {
            m.rev = rev;
            m.view = view;
            m.observer = view;
            m.batch_id = batch_id;
        }
        let start = slot * wl;
        if let Some(dst) = self.words.get_mut(start..start + wl) {
            dst.copy_from_slice(src_words);
        }

        if rev > self.high_water_rev {
            self.high_water_rev = rev;
            self.high_water_batch_id = batch_id;
            self.high_water_view = view;
            self.evicted_at_high_water = false;
            self.latest_slot = Some(slot);
        } else if rev == self.high_water_rev {
            self.high_water_batch_id = batch_id;
            self.high_water_view = self.high_water_view.union(view);
            self.evicted_at_high_water = false;
            self.latest_slot = Some(slot);
        }
        BaselineInsertOutcome::Applied { emit_updated: true }
    }
}

fn copy_view_fields(schema: &ComponentSchema, view: ViewMask, src: &[u32], dst: &mut [u32]) {
    let mut rem = schema.fields_for_view(view);
    while rem != 0 {
        let idx = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        let Some(field) = schema.fields().get(idx) else {
            continue;
        };
        let Some(off) = schema.field_word_offset(idx) else {
            continue;
        };
        if let (Some(d0), Some(&s0)) = (dst.get_mut(off), src.get(off)) {
            *d0 = s0;
        }
        if field.kind.word_count() == 2
            && let (Some(d1), Some(&s1)) = (dst.get_mut(off + 1), src.get(off + 1))
        {
            *d1 = s1;
        }
    }
}
