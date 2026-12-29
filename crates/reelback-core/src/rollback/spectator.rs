//! Playback of irreversible inputs without a player slot or confirmation frontier.
use super::{
    ConfirmedEffectQueue, PortableCheckpoint, RollbackBackend, SettledFrame, SimulationPass,
    StepContext,
};
use crate::{
    BeforeFrame, CompletedTick, ReplaySegment, TelemetryEvent, TelemetrySink,
    replay::CheckpointAnchor,
};
use alloc::{collections::VecDeque, vec::Vec};
use reelback_wire::DecodeError;

/// Playback pacing and memory limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpectatorConfig {
    /// Frames to leave queued behind the live head.
    pub playback_delay_ticks: u32,
    /// Hard queue bound. Set above the delay to allow progress.
    pub max_buffered_frames: usize,
    /// Per-call step budget.
    pub max_catchup_steps_per_tick: u32,
}
impl Default for SpectatorConfig {
    fn default() -> Self {
        Self {
            playback_delay_ticks: 2,
            max_buffered_frames: 256,
            max_catchup_steps_per_tick: 4,
        }
    }
}
/// Rejected observer input, checkpoint or playback boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpectatorError<E = core::convert::Infallible> {
    /// Tick was already queued or consumed.
    Duplicate,
    /// One or more intervening ticks are missing.
    Gap,
    /// Playback queue is full.
    BufferFull,
    /// No representable next frame.
    FrameOverflow,
    /// Segment index or digest did not extend the last accepted segment.
    BrokenChain,
    /// Application input decoder rejected a frame.
    Decode(DecodeError),
    /// Portable checkpoint operation failed.
    Backend(E),
    /// Host world is at an unexpected boundary.
    TickMismatch,
    /// State diverged after this tick.
    DigestMismatch(CompletedTick),
    /// A rescue snapshot was missing or could not be restored.
    Poisoned,
}
impl<E: core::fmt::Debug> core::fmt::Display for SpectatorError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "spectator error ({self:?})")
    }
}
impl<E: core::fmt::Debug> core::error::Error for SpectatorError<E> {}
/// Verified progress. A fault pauses playback until a checkpoint succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpectatorAdvanceOutcome {
    /// Successfully consumed frames.
    pub steps: u32,
    /// First unplayed frame.
    pub next_frame: BeforeFrame,
    /// Sticky playback failure, if any.
    pub fault: Option<SpectatorError>,
}
/// Independent observer of a settled input stream. Replay effects are discarded.
pub struct SpectatorSession<S, I, E = ()> {
    config: SpectatorConfig,
    next: BeforeFrame,
    queue: VecDeque<SettledFrame<I>>,
    link: Option<(u32, [u8; 32])>,
    fault: Option<SpectatorError>,
    effects: ConfirmedEffectQueue<E>,
    snapshot: core::marker::PhantomData<fn() -> S>,
}
impl<S, I, E> SpectatorSession<S, I, E> {
    /// Start at the backend's next input boundary.
    pub fn new(config: SpectatorConfig, start_frame: BeforeFrame) -> Self {
        Self {
            config,
            next: start_frame,
            queue: VecDeque::new(),
            link: None,
            fault: None,
            effects: ConfirmedEffectQueue::new(),
            snapshot: core::marker::PhantomData,
        }
    }
    /// Number of unplayed rows, including the delay window.
    pub fn buffered_frames(&self) -> usize {
        self.queue.len()
    }
    fn validate(&self, tick: CompletedTick, count: usize) -> Result<(), SpectatorError> {
        let expected = self
            .next
            .checked_add(self.queue.len() as u64)
            .ok_or(SpectatorError::FrameOverflow)?
            .after_step();
        if tick < expected {
            return Err(SpectatorError::Duplicate);
        }
        if tick > expected {
            return Err(SpectatorError::Gap);
        }
        if tick.get().checked_add(count as u64).is_none() {
            return Err(SpectatorError::FrameOverflow);
        }
        if count
            > self
                .config
                .max_buffered_frames
                .saturating_sub(self.queue.len())
        {
            return Err(SpectatorError::BufferFull);
        }
        Ok(())
    }
    /// Queue one contiguous row. Direct ingestion starts a new segment chain.
    pub fn push_settled_frame(&mut self, frame: SettledFrame<I>) -> Result<(), SpectatorError> {
        self.validate(frame.tick, 1)?;
        self.queue.push_back(frame);
        self.link = None;
        Ok(())
    }
    /// Atomically enqueue a segment. Attach a hot-join checkpoint first if needed.
    pub fn push_replay_segment(
        &mut self,
        segment: &ReplaySegment,
        mut decode_inputs: impl FnMut(&[u8]) -> Result<Vec<I>, DecodeError>,
    ) -> Result<(), SpectatorError> {
        let h = segment.header();
        self.validate(h.start_tick, segment.frames().len())?;
        if let Some((index, digest)) = self.link
            && (index.checked_add(1) != Some(h.segment_index) || digest != h.prev_segment_digest)
        {
            return Err(SpectatorError::BrokenChain);
        }
        let mut rows = Vec::with_capacity(segment.frames().len());
        for f in segment.frames() {
            rows.push(SettledFrame {
                tick: f.tick,
                inputs: decode_inputs(&f.encoded_inputs).map_err(SpectatorError::Decode)?,
                state_digest: f.state_digest,
            });
        }
        self.queue.extend(rows);
        self.link = Some((h.segment_index, segment.segment_digest()));
        Ok(())
    }
    /// Transactionally replace the world and reset the buffer after checking tick and digest.
    pub fn attach_checkpoint<B, Err>(
        &mut self,
        backend: &mut B,
        anchor: &CheckpointAnchor,
    ) -> Result<(), SpectatorError<Err>>
    where
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E, Error = Err>
            + PortableCheckpoint<Error = Err>,
    {
        let next = anchor
            .tick
            .next_before()
            .ok_or(SpectatorError::FrameOverflow)?;
        let old = backend.tick().map_err(SpectatorError::Backend)?;
        let mut rescue = None;
        if let Err(err) = backend.capture(&mut rescue) {
            backend.recycle_slot(&mut rescue);
            return Err(SpectatorError::Backend(err));
        }
        let Some(snapshot) = rescue.as_ref() else {
            self.fault = Some(SpectatorError::Poisoned);
            return Err(SpectatorError::Poisoned);
        };
        let result = (|| {
            if backend
                .decode_checkpoint(&anchor.payload)
                .map_err(SpectatorError::Backend)?
                != next
                || backend.tick().map_err(SpectatorError::Backend)? != next
            {
                return Err(SpectatorError::TickMismatch);
            }
            if backend.state_digest().map_err(SpectatorError::Backend)? != anchor.state_digest {
                return Err(SpectatorError::DigestMismatch(anchor.tick));
            }
            Ok(())
        })();
        let rescued = result.is_ok()
            || (backend.restore(snapshot).is_ok() && backend.tick().ok() == Some(old));
        backend.recycle_slot(&mut rescue);
        if !rescued {
            self.fault = Some(SpectatorError::Poisoned);
            return Err(SpectatorError::Poisoned);
        }
        result?;
        self.queue.clear();
        self.link = None;
        self.next = next;
        self.fault = None;
        Ok(())
    }
    /// Play up to the catch-up limit, checking every supplied digest. A failed step
    /// retains its input and restores the previous boundary before returning.
    pub fn advance<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<SpectatorAdvanceOutcome, B::Error> {
        let mut steps = 0;
        while self.fault.is_none()
            && steps < self.config.max_catchup_steps_per_tick
            && self.queue.len() > self.config.playback_delay_ticks as usize
        {
            let Some(row) = self.queue.front() else {
                break;
            };
            let Some(next) = row.tick.next_before() else {
                self.fault = Some(SpectatorError::FrameOverflow);
                break;
            };
            if backend.tick()? != self.next {
                self.fault = Some(SpectatorError::TickMismatch);
                break;
            }
            let mut rescue = None;
            if let Err(err) = backend.capture(&mut rescue) {
                backend.recycle_slot(&mut rescue);
                return Err(err);
            }
            let Some(snapshot) = rescue.as_ref() else {
                self.fault = Some(SpectatorError::Poisoned);
                break;
            };
            let result = (|| {
                backend.step(
                    self.next,
                    &row.inputs,
                    &mut StepContext::new(self.next, SimulationPass::Replay, &mut self.effects),
                )?;
                if backend.tick()? != next {
                    return Ok(Some(SpectatorError::TickMismatch));
                }
                if let Some(expected) = row.state_digest
                    && backend.state_digest()? != expected
                {
                    return Ok(Some(SpectatorError::DigestMismatch(row.tick)));
                }
                Ok(None)
            })();
            self.effects.discard_staged();
            if !matches!(result, Ok(None)) {
                let rescued =
                    backend.restore(snapshot).is_ok() && backend.tick().ok() == Some(self.next);
                backend.recycle_slot(&mut rescue);
                telemetry.on_event(TelemetryEvent::RollbackAborted { rescued });
                if !rescued {
                    self.fault = Some(SpectatorError::Poisoned);
                }
                let fault = result?;
                if rescued {
                    self.fault = fault;
                }
                break;
            }
            backend.recycle_slot(&mut rescue);
            self.queue.pop_front();
            self.next = next;
            steps += 1;
        }
        Ok(SpectatorAdvanceOutcome {
            steps,
            next_frame: self.next,
            fault: self.fault.clone(),
        })
    }
}
