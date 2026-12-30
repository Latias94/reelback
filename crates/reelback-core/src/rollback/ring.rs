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
pub(crate) struct SnapshotRing<S> {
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

    /// Computes slot index in `u64` BEFORE converting to `usize` so Wasm32 never aliases across `2^32`.
    #[inline]
    fn slot_index(&self, frame: BeforeFrame) -> usize {
        (frame.get() % (self.slots.len() as u64)) as usize
    }

    /// Captures the backend's current state into the ring slot for `frame`.
    #[cfg(test)]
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
    #[cfg(test)]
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
    pub fn insert(&mut self, k: u64, v: V) -> Option<V> {
        let i = self.index(k);
        let slot = self.0.get_mut(i)?;
        slot.replace((k, v)).map(|(_, old)| old)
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
    pub fn clear_with(&mut self, mut recycle: impl FnMut(V)) {
        for slot in &mut self.0 {
            if let Some((_, v)) = slot.take() {
                recycle(v);
            }
        }
    }
    pub fn retain_from(&mut self, k: u64) {
        for slot in &mut self.0 {
            if slot.as_ref().is_some_and(|(tag, _)| *tag < k) {
                *slot = None;
            }
        }
    }
    pub fn clear_from_with(&mut self, k: u64, mut recycle: impl FnMut(V)) {
        for slot in &mut self.0 {
            if slot.as_ref().is_some_and(|(tag, _)| *tag >= k)
                && let Some((_, v)) = slot.take()
            {
                recycle(v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rollback::RollbackBackend;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TestSnap {
        frame: BeforeFrame,
        state: i32,
    }

    struct TestBackend {
        frame: BeforeFrame,
        state: i32,
        fail_capture: bool,
    }

    impl RollbackBackend for TestBackend {
        type Snapshot = TestSnap;
        type Input = i32;
        type Effect = ();
        type Error = &'static str;

        fn tick(&self) -> Result<BeforeFrame, Self::Error> {
            Ok(self.frame)
        }

        fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
            if self.fail_capture {
                return Err("capture failed");
            }
            *slot = Some(TestSnap {
                frame: self.frame,
                state: self.state,
            });
            Ok(())
        }

        fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
            self.frame = snapshot.frame;
            self.state = snapshot.state;
            Ok(())
        }

        fn step(
            &mut self,
            frame: BeforeFrame,
            inputs: &[Self::Input],
            _ctx: &mut crate::rollback::StepContext<'_, Self::Effect>,
        ) -> Result<(), Self::Error> {
            self.frame = BeforeFrame(frame.get() + 1);
            self.state += inputs.first().copied().unwrap_or(0);
            Ok(())
        }

        fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
            Ok([0u8; 32])
        }
    }

    #[test]
    fn failed_capture_preserves_prior_slot_and_generation() {
        let mut host = TestBackend {
            frame: BeforeFrame(0),
            state: 42,
            fail_capture: false,
        };
        let mut ring = SnapshotRing::new(1);
        ring.capture_from_backend(&mut host, BeforeFrame(0))
            .unwrap();
        let generation = ring.generation(BeforeFrame(0)).unwrap();
        assert_ne!(generation, 0);
        let snapshot = ring.get(BeforeFrame(0)).unwrap().clone();
        host.fail_capture = true;
        assert!(
            ring.capture_from_backend(&mut host, BeforeFrame(1))
                .is_err()
        );
        assert_eq!(ring.generation(BeforeFrame(0)), Some(generation));
        assert_eq!(ring.get(BeforeFrame(0)), Some(&snapshot));
        assert_eq!(ring.generation(BeforeFrame(1)), None);
    }

    #[test]
    fn replay_replacement_and_recapture_renew_snapshot_generations() {
        let mut host = TestBackend {
            frame: BeforeFrame(0),
            state: 7,
            fail_capture: false,
        };
        let mut ring = SnapshotRing::new(2);
        let frame = BeforeFrame(0);
        ring.capture_from_backend(&mut host, frame).unwrap();
        let first = ring.generation(frame).unwrap();
        ring.install_committed(&mut host, frame, Some(TestSnap { frame, state: 123 }));
        let replay = ring.generation(frame).unwrap();
        assert!(replay > first);
        assert_eq!(ring.get(frame).unwrap().state, 123);
        ring.capture_from_backend(&mut host, frame).unwrap();
        let next = ring.generation(frame).unwrap();
        assert!(next > replay);
        ring.clear(&mut host);
        assert_eq!(ring.generation(frame), None);
        ring.capture_from_backend(&mut host, frame).unwrap();
        assert!(ring.generation(frame).unwrap() > next);
    }
}
