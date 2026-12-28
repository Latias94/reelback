//! Single-owner frame-tagged snapshot ring (`SnapshotRing`) for transactional rollback.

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

/// Single-owner rollback snapshot ring indexed by `frame % capacity` with frame-tagged validation (ADR-0004).
#[derive(Debug)]
pub struct SnapshotRing<S> {
    slots: Vec<RingSlot<S>>,
    last_pruned_before: BeforeFrame,
    generation: u64,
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
            last_pruned_before: BeforeFrame(0),
            generation: 0,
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
    ) -> Result<(), B::Error>
    where
        B: RollbackBackend<Snapshot = S>,
    {
        let mut staged = None;
        if let Err(e) = backend.capture(&mut staged) {
            backend.recycle_slot(&mut staged);
            return Err(e);
        }
        self.install_committed(backend, frame, staged);
        Ok(())
    }

    /// Returns a reference to the snapshot stored at `frame`, if still retained.
    #[must_use]
    pub fn get(&self, frame: BeforeFrame) -> Option<&S> {
        let idx = self.slot_index(frame);
        let slot = self.slots.get(idx)?;
        if slot.frame == Some(frame) {
            slot.snapshot.as_ref()
        } else {
            None
        }
    }

    /// Installation tag of the retained snapshot. Replaying the same frame replaces its tag.
    #[must_use]
    pub fn generation(&self, frame: BeforeFrame) -> Option<u64> {
        let slot = self.slots.get(self.slot_index(frame))?;
        (slot.frame == Some(frame) && slot.snapshot.is_some()).then_some(slot.generation)
    }

    /// Returns whether `frame` is currently retained in the ring.
    #[must_use]
    pub fn contains(&self, frame: BeforeFrame) -> bool {
        self.get(frame).is_some()
    }

    /// Installs a pre-captured snapshot atomically on commit, recycling any displaced snapshot.
    pub fn install_committed<B>(&mut self, backend: &mut B, frame: BeforeFrame, mut snap: Option<S>)
    where
        B: RollbackBackend<Snapshot = S>,
    {
        let idx = self.slot_index(frame);
        let Some(slot) = self.slots.get_mut(idx) else {
            backend.recycle_slot(&mut snap);
            return;
        };
        let mut displaced = core::mem::replace(&mut slot.snapshot, snap);
        backend.recycle_slot(&mut displaced);
        self.generation = self.generation.saturating_add(1);
        slot.generation = self.generation;
        slot.frame = Some(frame);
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

/// Tags distinguish old entries from a later lap, including on 32-bit targets.
#[derive(Debug, Clone)]
pub(super) struct FrameRing<V>(Vec<Option<(u64, V)>>);
impl<V> FrameRing<V> {
    pub fn new(n: usize) -> Self {
        let mut slots = Vec::new();
        slots.resize_with(n.max(1), || None);
        Self(slots)
    }
    fn index(&self, k: u64) -> usize {
        (k % self.0.len() as u64) as usize
    }
    pub fn get(&self, k: u64) -> Option<&V> {
        self.0
            .get(self.index(k))?
            .as_ref()
            .filter(|(tag, _)| *tag == k)
            .map(|(_, v)| v)
    }
    pub fn insert(&mut self, k: u64, v: V) {
        let i = self.index(k);
        if let Some(slot) = self.0.get_mut(i) {
            *slot = Some((k, v));
        }
    }
    pub fn remove(&mut self, k: u64) -> Option<V> {
        let i = self.index(k);
        let slot = self.0.get_mut(i)?;
        if slot.as_ref()?.0 == k {
            slot.take().map(|(_, v)| v)
        } else {
            None
        }
    }
    pub fn clear(&mut self) {
        self.0.fill_with(|| None);
    }
    pub fn retain_from(&mut self, k: u64) {
        for slot in &mut self.0 {
            if slot.as_ref().is_some_and(|(tag, _)| *tag < k) {
                *slot = None;
            }
        }
    }
}
