//! Bounded per-player input history and causal prediction.

use super::ring::FrameRing;

use crate::timeline::BeforeFrame;
use crate::transport::FastAckMessage;

use super::{InsertInputOutcome, MissingConfirmedInput, PlayerDisposition, ReplacementInput};

/// Causal input history available to a prediction strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredictionContext {
    /// Player slot.
    pub player: usize,
    /// Frame requiring prediction.
    pub target_frame: BeforeFrame,
    /// Source of the supplied input, including a pruned predecessor.
    pub last_confirmed_frame: Option<BeforeFrame>,
}
impl PredictionContext {
    /// Distance from the last confirmation, counting from frame zero if absent.
    #[must_use]
    pub const fn missing_ticks(&self) -> u64 {
        match self.last_confirmed_frame {
            Some(last) => self.target_frame.get().saturating_sub(last.get()),
            None => self.target_frame.get().saturating_add(1),
        }
    }
}

/// Deterministic input prediction strategy used when remote inputs have not arrived yet.
pub trait InputPredictor<I> {
    /// Produces a predicted input for `(player, frame)` given the latest confirmed input strictly
    /// before `frame` (if any).
    fn predict(&self, ctx: PredictionContext, last_confirmed: Option<&I>, default_input: &I) -> I;
}

/// Standard Mode A predictor repeating the player's last confirmed input strictly before `frame`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RepeatLastInputPredictor;

impl<I: Clone> InputPredictor<I> for RepeatLastInputPredictor {
    fn predict(&self, _ctx: PredictionContext, last_confirmed: Option<&I>, default_input: &I) -> I {
        last_confirmed
            .cloned()
            .unwrap_or_else(|| default_input.clone())
    }
}

/// Per-player bounded input queue enforcing causal prediction, hard OOM lookahead bounds,
/// and commit-gated pruning (never evicting un-committed replay frames).
#[derive(Debug, Clone)]
pub struct InputQueue<I> {
    pub(super) disposition: PlayerDisposition<I>,
    // The exact predecessor must survive pruning and same-match checkpoint recovery.
    pub(super) repeat_value: Option<I>,
    max_future_window: u64,
    floor_frame: BeforeFrame,
    confirmed_contiguous: Option<BeforeFrame>,
    confirmed: FrameRing<I>,
    predicted_used: FrameRing<I>,
    /// Most recent confirmed input strictly older than `floor_frame`, retained across pruning.
    evicted_predecessor: Option<(BeforeFrame, I)>,
}

impl<I: Clone + PartialEq> InputQueue<I> {
    /// Creates an empty queue with bounded future lookahead (up to 16,384 frames) derived from `capacity`.
    #[must_use]
    pub fn new(capacity: usize, floor_frame: BeforeFrame) -> Self {
        let cap = capacity.clamp(1, super::session::MAX_INPUT_CAPACITY);
        let max_future_window = (cap as u64).saturating_mul(2).max(16);
        Self {
            disposition: PlayerDisposition::Active,
            repeat_value: None,
            max_future_window,
            floor_frame,
            confirmed_contiguous: None,
            confirmed: FrameRing::new(max_future_window as usize),
            predicted_used: FrameRing::new(max_future_window as usize),
            evicted_predecessor: None,
        }
    }

    /// Resets the queue cleanly to `new_floor` (e.g. after applying a [`super::PortableCheckpoint`]).
    pub fn reset(&mut self, new_floor: BeforeFrame) {
        self.disposition = PlayerDisposition::Active;
        self.repeat_value = None;
        self.floor_frame = new_floor;
        self.confirmed_contiguous = None;
        self.confirmed.clear();
        self.predicted_used.clear();
        self.evicted_predecessor = None;
    }

    /// A reliable sender may already have handed off future inputs exactly once.
    pub(super) fn resume_confirmed(&mut self, start: BeforeFrame) {
        let predecessor = start.checked_sub(1).zip(self.predecessor(start).cloned());
        self.confirmed.retain_from(start.get());
        self.floor_frame = start;
        self.confirmed_contiguous = None;
        self.predicted_used.clear();
        self.evicted_predecessor = predecessor;
        self.advance_contiguous();
    }

    /// Earliest frame still eligible for retention and replay.
    #[inline]
    #[must_use]
    pub const fn floor_frame(&self) -> BeforeFrame {
        self.floor_frame
    }

    /// Highest frame `F` such that every frame in `[initial_floor ..= F]` has a confirmed input.
    #[inline]
    #[must_use]
    pub const fn confirmed_contiguous(&self) -> Option<BeforeFrame> {
        self.confirmed_contiguous
    }

    pub(super) fn replaced(&self, frame: BeforeFrame) -> bool {
        matches!(self.disposition,PlayerDisposition::Retired{effective_frame,..} if frame>=effective_frame)
    }
    pub(super) fn suffix_confirmed(&self) -> bool {
        self.replaced(
            self.confirmed_contiguous
                .and_then(|f| f.checked_add(1))
                .unwrap_or(self.floor_frame),
        ) || self.replaced(self.floor_frame)
    }
    pub(super) fn predecessor(&self, frame: BeforeFrame) -> Option<&I> {
        let prev = frame.checked_sub(1)?;
        self.get_confirmed(prev).or_else(|| {
            self.evicted_predecessor
                .as_ref()
                .filter(|(f, _)| *f == prev)
                .map(|(_, v)| v)
        })
    }
    /// Returns the confirmed input for `frame`, if still retained.
    #[must_use]
    pub fn get_confirmed(&self, frame: BeforeFrame) -> Option<&I> {
        self.confirmed.get(frame.get())
    }

    // A Mode B cut can settle predictions made by a custom predictor.
    pub(super) fn settled_input<'a>(&'a self, frame: BeforeFrame, default: &'a I) -> Option<&'a I> {
        if let PlayerDisposition::Retired {
            effective_frame,
            replacement,
        } = &self.disposition
            && frame >= *effective_frame
        {
            return match replacement {
                ReplacementInput::Fixed(v) => Some(v),
                ReplacementInput::RepeatLast => self.repeat_value.as_ref(),
                ReplacementInput::DefaultInput => Some(default),
            };
        }
        self.get_confirmed(frame)
            .or_else(|| self.predicted_used.get(frame.get()))
    }

    fn in_window(&self, frame: BeforeFrame) -> bool {
        frame >= self.floor_frame
            && frame.get()
                < self
                    .floor_frame
                    .get()
                    .saturating_add(self.max_future_window)
    }

    /// Inserts an authoritative confirmed input for `frame` without ever evicting un-committed frames.
    pub fn insert_confirmed(&mut self, frame: BeforeFrame, input: I) -> InsertInputOutcome {
        if frame < self.floor_frame {
            return InsertInputOutcome::IdenticalDuplicate;
        }
        if !self.in_window(frame) {
            return InsertInputOutcome::OutOfWindow;
        }
        if let Some(existing) = self.confirmed.get(frame.get()) {
            return if *existing == input {
                InsertInputOutcome::IdenticalDuplicate
            } else {
                InsertInputOutcome::ConflictingDuplicate
            };
        }

        self.confirmed.insert(frame.get(), input.clone());
        self.advance_contiguous();

        let mispredicted = self
            .predicted_used
            .remove(frame.get())
            .is_some_and(|pred| pred != input);
        InsertInputOutcome::Inserted { mispredicted }
    }

    /// Resolves the input to simulate for `frame` WITHOUT mutating `predicted_used` (staging-safe).
    ///
    /// Returns `Ok((input, used_prediction))` where `used_prediction == Some(input)` if predicted,
    /// or an error if the input is missing and a prediction cannot be recorded.
    pub fn peek_for_sim<P: InputPredictor<I>>(
        &self,
        player: usize,
        frame: BeforeFrame,
        predictor: &P,
        default_input: &I,
    ) -> Result<(I, Option<I>), MissingConfirmedInput> {
        if let PlayerDisposition::Retired {
            effective_frame,
            replacement,
        } = &self.disposition
            && frame >= *effective_frame
        {
            let value = match replacement {
                ReplacementInput::DefaultInput => default_input,
                ReplacementInput::Fixed(value) => value,
                ReplacementInput::RepeatLast => match &self.repeat_value {
                    Some(value) => value,
                    // The gap gates commit. Its arrival invalidates this speculative suffix.
                    None if *effective_frame > self.floor_frame => {
                        return Ok((default_input.clone(), Some(default_input.clone())));
                    }
                    None => return Err(MissingConfirmedInput { frame }),
                },
            };
            return Ok((value.clone(), None));
        }
        if let Some(conf) = self.confirmed.get(frame.get()) {
            return Ok((conf.clone(), None));
        }
        // Fail-closed: if `frame` is supposedly confirmed but missing from retention, refuse to
        // substitute a prediction as authoritative!
        if !self.in_window(frame) || self.confirmed_contiguous.is_some_and(|c| frame <= c) {
            return Err(MissingConfirmedInput { frame });
        }
        // Strictly causal predecessor: ONLY consider confirmed inputs at `< frame`.
        let pred_source = (self.floor_frame.get()..frame.get())
            .rev()
            .find_map(|k| self.confirmed.get(k).map(|v| (BeforeFrame(k), v)))
            .or_else(|| {
                self.evicted_predecessor
                    .as_ref()
                    .filter(|(f, _)| *f < frame)
                    .map(|(f, v)| (*f, v))
            });
        let (last_confirmed_frame, last) = pred_source.unzip();
        let ctx = PredictionContext {
            player,
            target_frame: frame,
            last_confirmed_frame,
        };
        let predicted = predictor.predict(ctx, last, default_input);
        Ok((predicted.clone(), Some(predicted)))
    }

    /// Commits a staged prediction ledger update atomically after simulation succeeds.
    pub fn apply_prediction_record(&mut self, frame: BeforeFrame, predicted: Option<I>) {
        match predicted {
            Some(val) => {
                if self.confirmed.get(frame.get()).is_none() && self.in_window(frame) {
                    self.predicted_used.insert(frame.get(), val);
                }
            }
            None => {
                self.predicted_used.remove(frame.get());
            }
        }
    }

    /// Convenience non-staged resolver combining [`Self::peek_for_sim`] + [`Self::apply_prediction_record`].
    pub fn resolve_for_sim<P: InputPredictor<I>>(
        &mut self,
        player: usize,
        frame: BeforeFrame,
        predictor: &P,
        default_input: &I,
    ) -> Result<I, MissingConfirmedInput> {
        let (input, pred) = self.peek_for_sim(player, frame, predictor, default_input)?;
        self.apply_prediction_record(frame, pred);
        Ok(input)
    }

    /// Builds a semantic Mode A [`FastAckMessage::InputAck`] summarizing receipt gaps.
    #[must_use]
    pub fn build_input_ack(&self, membership_epoch: u32) -> FastAckMessage {
        let base = match self.confirmed_contiguous {
            Some(c) => BeforeFrame(c.get().saturating_add(1)),
            None => self.floor_frame,
        };
        let mut bitmap = 0u64;
        for bit in 0..64u64 {
            let f = BeforeFrame(base.get().saturating_add(bit));
            if self.confirmed.get(f.get()).is_some() {
                bitmap |= 1u64 << bit;
            }
        }
        FastAckMessage::InputAck {
            membership_epoch,
            contiguous_through: self.confirmed_contiguous,
            selective_bitmap: bitmap,
        }
    }

    /// Advances to the first uncommitted frame. Authoritative cuts may cross input gaps.
    pub fn prune_to(&mut self, target: BeforeFrame) {
        if target <= self.floor_frame {
            return;
        }
        let end = target.get().min(
            self.floor_frame
                .get()
                .saturating_add(self.max_future_window),
        );
        for k in self.floor_frame.get()..end {
            if let Some(v) = self.confirmed.remove(k) {
                self.evicted_predecessor = Some((BeforeFrame(k), v));
            }
            self.predicted_used.remove(k);
        }
        self.floor_frame = target;
        if self
            .confirmed_contiguous
            .is_none_or(|c| c.get().saturating_add(1) < target.get())
        {
            self.confirmed_contiguous = None;
            self.advance_contiguous();
        }
    }
    fn advance_contiguous(&mut self) {
        let mut next = match self.confirmed_contiguous {
            Some(c) => BeforeFrame(c.get().saturating_add(1)),
            None => self.floor_frame,
        };
        while self.confirmed.get(next.get()).is_some() {
            self.confirmed_contiguous = Some(next);
            let Some(n) = next.checked_add(1) else {
                break;
            };
            next = n;
        }
    }
}
