//! Playback of irreversible inputs without a player slot or confirmation frontier.
use super::{
    AbortDisposition, ConfirmedEffectQueue, PortableCheckpoint, RollbackBackend, RollbackCommit,
    RollbackTransaction, SettledFrame, SimulationPass, StepContext,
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
    /// Hard queue bound. Must be strictly greater than `playback_delay_ticks` to allow progress.
    pub max_buffered_frames: usize,
    /// Per-call step budget (must be `>= 1`).
    pub max_catchup_steps_per_tick: u32,
}
impl SpectatorConfig {
    /// Validates that playback can make forward progress under this configuration.
    pub const fn validate(&self) -> Result<(), SpectatorError> {
        if self.max_catchup_steps_per_tick == 0
            || self.max_buffered_frames <= self.playback_delay_ticks as usize
        {
            return Err(SpectatorError::InvalidConfig);
        }
        Ok(())
    }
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
    /// Configuration cannot make forward progress (`max_catchup_steps_per_tick == 0` or
    /// `max_buffered_frames <= playback_delay_ticks`).
    InvalidConfig,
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
    /// Segment checkpoint anchor digest disagreed with the known preceding frame state digest.
    AnchorDigestMismatch,
    /// Frame underwent a Mode B authoritative state correction and cannot be replayed purely from
    /// prior inputs without attaching a checkpoint anchor at that boundary.
    RequiresCheckpoint(CompletedTick),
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
    last_known_digest: Option<(CompletedTick, [u8; 32])>,
    fault: Option<SpectatorError>,
    effects: ConfirmedEffectQueue<E>,
    snapshot: core::marker::PhantomData<fn() -> S>,
}
impl<S, I, E> SpectatorSession<S, I, E> {
    /// Start at the backend's next input boundary (validates `config` so non-progressing
    /// configurations fail fast).
    pub fn try_new(
        config: SpectatorConfig,
        start_frame: BeforeFrame,
    ) -> Result<Self, SpectatorError> {
        config.validate()?;
        Ok(Self {
            config,
            next: start_frame,
            queue: VecDeque::new(),
            link: None,
            last_known_digest: None,
            fault: None,
            effects: ConfirmedEffectQueue::new(),
            snapshot: core::marker::PhantomData,
        })
    }

    /// Start at the backend's next input boundary, sanitizing invalid zero budgets to usable
    /// minimums (`max_catchup_steps_per_tick >= 1`, `max_buffered_frames > playback_delay_ticks`).
    /// Prefer [`Self::try_new`] to reject invalid configs explicitly.
    pub fn new(mut config: SpectatorConfig, start_frame: BeforeFrame) -> Self {
        if config.max_catchup_steps_per_tick == 0 {
            config.max_catchup_steps_per_tick = 1;
        }
        let min_buf = (config.playback_delay_ticks as usize).saturating_add(1);
        if config.max_buffered_frames < min_buf {
            config.max_buffered_frames = min_buf;
        }
        Self {
            config,
            next: start_frame,
            queue: VecDeque::new(),
            link: None,
            last_known_digest: None,
            fault: None,
            effects: ConfirmedEffectQueue::new(),
            snapshot: core::marker::PhantomData,
        }
    }

    /// Number of unplayed rows, including the delay window.
    #[inline]
    #[must_use]
    pub fn buffered_frames(&self) -> usize {
        self.queue.len()
    }

    /// Next unplayed simulation boundary.
    #[inline]
    #[must_use]
    pub const fn next_frame(&self) -> BeforeFrame {
        self.next
    }

    /// Sticky playback fault, if playback is currently halted.
    #[inline]
    #[must_use]
    pub const fn fault(&self) -> Option<&SpectatorError> {
        self.fault.as_ref()
    }

    /// Updates `playback_delay_ticks` dynamically (returns `Err(InvalidConfig)` if the new delay
    /// is not strictly smaller than `max_buffered_frames`).
    pub fn set_playback_delay_ticks(&mut self, delay: u32) -> Result<(), SpectatorError> {
        let mut next_cfg = self.config;
        next_cfg.playback_delay_ticks = delay;
        next_cfg.validate()?;
        self.config = next_cfg;
        Ok(())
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
    ///
    /// Rejects Mode B authoritatively-corrected frames (`frame.authoritative_correction == true`)
    /// with [`SpectatorError::RequiresCheckpoint`] so callers attach a portable checkpoint anchor
    /// instead of silently diverging during pure input replay.
    pub fn push_settled_frame(&mut self, frame: SettledFrame<I>) -> Result<(), SpectatorError> {
        if frame.authoritative_correction {
            return Err(SpectatorError::RequiresCheckpoint(frame.tick));
        }
        self.validate(frame.tick, 1)?;
        if let Some(d) = frame.state_digest {
            self.last_known_digest = Some((frame.tick, d));
        }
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
        // Verify segment checkpoint anchor digest against the known preceding frame state digest
        // so continuous playback and hot-join from this segment can never silently diverge.
        if let Some(anchor) = segment.anchor()
            && let Some((prev_tick, prev_digest)) = self.last_known_digest
            && anchor.tick == prev_tick
            && anchor.state_digest != prev_digest
        {
            return Err(SpectatorError::AnchorDigestMismatch);
        }
        let mut rows = Vec::with_capacity(segment.frames().len());
        let mut tail_digest = self.last_known_digest;
        for f in segment.frames() {
            if let Some(d) = f.state_digest {
                tail_digest = Some((f.tick, d));
            }
            rows.push(SettledFrame {
                tick: f.tick,
                inputs: decode_inputs(&f.encoded_inputs).map_err(SpectatorError::Decode)?,
                state_digest: f.state_digest,
                authoritative_correction: false,
            });
        }
        self.queue.extend(rows);
        self.link = Some((h.segment_index, segment.segment_digest()));
        self.last_known_digest = tail_digest;
        Ok(())
    }
    /// Transactionally replace the world and reset the buffer after checking tick and digest.
    ///
    /// When the session is already [`SpectatorError::Poisoned`], skips pre-rescue capture (matching
    /// `DeterministicSession`'s recovery contract) so a poisoned host can always recover via a
    /// fresh verified checkpoint.
    pub fn attach_checkpoint<B, Err>(
        &mut self,
        backend: &mut B,
        anchor: &CheckpointAnchor,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<(), SpectatorError<Err>>
    where
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E, Error = Err>
            + PortableCheckpoint<Error = Err>,
    {
        let next = anchor
            .tick
            .next_before()
            .ok_or(SpectatorError::FrameOverflow)?;
        let already_poisoned = matches!(self.fault, Some(SpectatorError::Poisoned));
        let (old, mut rescue) = if already_poisoned {
            (None, None)
        } else {
            let old = backend.tick().map_err(SpectatorError::Backend)?;
            let mut rescue = None;
            if let Err(err) = backend.capture(&mut rescue) {
                backend.recycle_slot(&mut rescue);
                return Err(SpectatorError::Backend(err));
            }
            if rescue.is_none() {
                self.fault = Some(SpectatorError::Poisoned);
                return Err(SpectatorError::Poisoned);
            }
            (Some(old), rescue)
        };
        telemetry.on_transaction_begin(RollbackTransaction::CheckpointInstall);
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
        if let Err(err) = result {
            let rescued = if let (Some(old), Some(snapshot)) = (old, rescue.as_ref()) {
                backend.restore(snapshot).is_ok() && backend.tick().ok() == Some(old)
            } else {
                false
            };
            backend.recycle_slot(&mut rescue);
            telemetry.on_event(TelemetryEvent::RollbackAborted { rescued });
            let disposition = if rescued {
                AbortDisposition::RescuedToPrePlan
            } else {
                self.fault = Some(SpectatorError::Poisoned);
                AbortDisposition::WorldMutated {
                    live_tick: backend.tick().ok(),
                }
            };
            telemetry.on_transaction_aborted(RollbackTransaction::CheckpointInstall, disposition);
            if !rescued {
                return Err(SpectatorError::Poisoned);
            }
            return Err(err);
        }
        backend.recycle_slot(&mut rescue);
        self.queue.clear();
        self.link = None;
        self.last_known_digest = Some((anchor.tick, anchor.state_digest));
        self.next = next;
        self.fault = None;
        telemetry.on_transaction_committed(RollbackCommit::CheckpointInstalled {
            frame: next,
            basis: None,
            same_timeline: false,
        });
        Ok(())
    }
    /// Play up to the catch-up limit while retaining `playback_delay_ticks` frames behind the live
    /// head. A failed step retains its input and restores the previous boundary before returning.
    pub fn advance<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<SpectatorAdvanceOutcome, B::Error> {
        self.advance_with_floor(
            backend,
            telemetry,
            self.config.playback_delay_ticks as usize,
        )
    }

    /// Play up to the catch-up limit all the way down to an empty queue (ignoring
    /// `playback_delay_ticks`), intended for finite end-of-match / end-of-replay drain.
    pub fn advance_draining<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<SpectatorAdvanceOutcome, B::Error> {
        self.advance_with_floor(backend, telemetry, 0)
    }

    fn advance_with_floor<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        telemetry: &mut impl TelemetrySink,
        min_buffered_tail: usize,
    ) -> Result<SpectatorAdvanceOutcome, B::Error> {
        let mut steps = 0;
        while self.fault.is_none()
            && steps < self.config.max_catchup_steps_per_tick
            && self.queue.len() > min_buffered_tail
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
            let stepped_frame = self.next;
            let row_tick = row.tick;
            let row_digest = row.state_digest;
            let txn = RollbackTransaction::LiveAdvance {
                frame: stepped_frame,
                pass: SimulationPass::Replay,
            };
            telemetry.on_transaction_begin(txn);
            let result = (|| {
                backend.step(
                    stepped_frame,
                    &row.inputs,
                    &mut StepContext::new(stepped_frame, SimulationPass::Replay, &mut self.effects),
                )?;
                if backend.tick()? != next {
                    return Ok(Some(SpectatorError::TickMismatch));
                }
                if let Some(expected) = row_digest
                    && backend.state_digest()? != expected
                {
                    return Ok(Some(SpectatorError::DigestMismatch(row_tick)));
                }
                Ok(None)
            })();
            self.effects.discard_staged();
            if !matches!(result, Ok(None)) {
                let rescued =
                    backend.restore(snapshot).is_ok() && backend.tick().ok() == Some(stepped_frame);
                backend.recycle_slot(&mut rescue);
                telemetry.on_event(TelemetryEvent::RollbackAborted { rescued });
                let disposition = if rescued {
                    AbortDisposition::RescuedToPrePlan
                } else {
                    self.fault = Some(SpectatorError::Poisoned);
                    AbortDisposition::WorldMutated {
                        live_tick: backend.tick().ok(),
                    }
                };
                telemetry.on_transaction_aborted(txn, disposition);
                let fault = result?;
                if rescued {
                    self.fault = fault;
                }
                break;
            }
            backend.recycle_slot(&mut rescue);
            if let Some(d) = row_digest {
                self.last_known_digest = Some((row_tick, d));
            }
            self.queue.pop_front();
            self.next = next;
            steps += 1;
            telemetry.on_transaction_committed(RollbackCommit::LiveAdvance {
                stepped_frame,
                pass: SimulationPass::Replay,
                committed: Some(row_tick),
            });
            telemetry.on_frontier_committed(row_tick);
        }
        Ok(SpectatorAdvanceOutcome {
            steps,
            next_frame: self.next,
            fault: self.fault.clone(),
        })
    }
}
