//! Single-owner generational snapshot ring (`SnapshotRing`) for transactional rollback.

use alloc::vec::Vec;

use crate::timeline::BeforeFrame;

use super::RollbackBackend;

#[derive(Debug)]
struct RingSlot<S> {
    frame: Option<BeforeFrame>,
    generation: u64,
    snapshot: Option<S>,
}

impl<S> RingSlot<S> {
    const fn empty() -> Self {
        Self {
            frame: None,
            generation: 0,
            snapshot: None,
        }
    }
}

/// Single-owner rollback snapshot ring indexed by `frame % capacity` with generational validation (ADR-0004).
#[derive(Debug)]
pub struct SnapshotRing<S> {
    slots: Vec<RingSlot<S>>,
    next_generation: u64,
    last_pruned_before: BeforeFrame,
}

impl<S> SnapshotRing<S> {
    /// Creates a snapshot ring with `capacity` pre-allocated empty slots.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(RingSlot::empty());
        }
        Self {
            slots,
            next_generation: 1,
            last_pruned_before: BeforeFrame(0),
        }
    }

    /// Ring capacity in frames.
    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Computes slot index in `u64` BEFORE converting to `usize` so Wasm32 never aliases across `2^32`.
    #[inline]
    fn slot_index(&self, frame: BeforeFrame) -> usize {
        (frame.get() % (self.slots.len() as u64)) as usize
    }

    /// Captures the backend's current state into the ring slot for `frame`.
    pub fn capture_from_backend<B>(
        &mut self,
        backend: &mut B,
        frame: BeforeFrame,
    ) -> Result<u64, B::Error>
    where
        B: RollbackBackend<Snapshot = S>,
    {
        let idx = self.slot_index(frame);
        let Some(slot) = self.slots.get_mut(idx) else {
            return Ok(0);
        };
        slot.frame = None;
        backend.capture(&mut slot.snapshot)?;
        let gen_val = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        slot.frame = Some(frame);
        slot.generation = gen_val;
        Ok(gen_val)
    }

    /// Returns a reference to the snapshot stored at `frame`, if still retained.
    #[must_use]
    pub fn get(&self, frame: BeforeFrame) -> Option<(&S, u64)> {
        let idx = self.slot_index(frame);
        let slot = self.slots.get(idx)?;
        if slot.frame == Some(frame) {
            slot.snapshot.as_ref().map(|s| (s, slot.generation))
        } else {
            None
        }
    }

    /// Returns whether `frame` is currently retained in the ring.
    #[must_use]
    pub fn contains(&self, frame: BeforeFrame) -> bool {
        self.get(frame).is_some()
    }

    /// Installs a pre-captured snapshot atomically on commit, recycling any displaced snapshot.
    pub fn install_committed<B>(
        &mut self,
        backend: &mut B,
        frame: BeforeFrame,
        mut snap: Option<S>,
    ) -> u64
    where
        B: RollbackBackend<Snapshot = S>,
    {
        let idx = self.slot_index(frame);
        let Some(slot) = self.slots.get_mut(idx) else {
            backend.recycle_slot(&mut snap);
            return 0;
        };
        let mut displaced = core::mem::replace(&mut slot.snapshot, snap);
        backend.recycle_slot(&mut displaced);
        let gen_val = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        slot.frame = Some(frame);
        slot.generation = gen_val;
        gen_val
    }

    /// Discards and recycles all snapshots strictly older than `min_keep_frame`.
    pub fn prune_before<B>(&mut self, backend: &mut B, min_keep_frame: BeforeFrame)
    where
        B: RollbackBackend<Snapshot = S>,
    {
        if min_keep_frame <= self.last_pruned_before {
            return;
        }
        for slot in &mut self.slots {
            if slot.frame.is_some_and(|f| f < min_keep_frame) {
                slot.frame = None;
                backend.recycle_slot(&mut slot.snapshot);
            }
        }
        self.last_pruned_before = min_keep_frame;
    }

    /// Discards and recycles all snapshots with `slot_frame > max_frame`.
    pub fn truncate_after<B>(&mut self, backend: &mut B, max_frame: BeforeFrame)
    where
        B: RollbackBackend<Snapshot = S>,
    {
        for slot in &mut self.slots {
            if slot.frame.is_some_and(|f| f > max_frame) {
                slot.frame = None;
                backend.recycle_slot(&mut slot.snapshot);
            }
        }
    }

    /// Clears and recycles every slot back into the backend's pool.
    pub fn clear<B>(&mut self, backend: &mut B)
    where
        B: RollbackBackend<Snapshot = S>,
    {
        for slot in &mut self.slots {
            slot.frame = None;
            backend.recycle_slot(&mut slot.snapshot);
        }
        self.last_pruned_before = BeforeFrame(0);
    }
}
