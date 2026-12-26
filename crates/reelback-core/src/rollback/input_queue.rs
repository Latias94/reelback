//! Per-player causal `InputQueue`, input predictors, `PeerInputAckState`, and MTU-adaptive bundler.

use alloc::collections::BTreeMap;

use alloc::vec::Vec;

use crate::timeline::BeforeFrame;
use crate::transport::{FastAckMessage, TransportCapabilities, UnreliableCapability};

use super::{InsertInputOutcome, MissingConfirmedInput};

/// Deterministic input prediction strategy used when remote inputs have not arrived yet.
pub trait InputPredictor<I> {
    /// Produces a predicted input for `(player, frame)` given the latest confirmed input strictly
    /// before `frame` (if any).
    fn predict(
        &self,
        player: usize,
        frame: BeforeFrame,
        last_confirmed: Option<&I>,
        default_input: &I,
    ) -> I;
}

/// Standard Mode A predictor repeating the player's last confirmed input strictly before `frame`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RepeatLastInputPredictor;

impl<I: Clone> InputPredictor<I> for RepeatLastInputPredictor {
    fn predict(
        &self,
        _player: usize,
        _frame: BeforeFrame,
        last_confirmed: Option<&I>,
        default_input: &I,
    ) -> I {
        last_confirmed
            .cloned()
            .unwrap_or_else(|| default_input.clone())
    }
}

/// Per-player bounded input queue enforcing causal prediction, hard OOM lookahead bounds,
/// and commit-gated pruning (never evicting un-committed replay frames).
#[derive(Debug, Clone)]
pub struct InputQueue<I> {
    max_future_window: u64,
    floor_frame: BeforeFrame,
    confirmed_contiguous: Option<BeforeFrame>,
    confirmed: BTreeMap<BeforeFrame, I>,
    predicted_used: BTreeMap<BeforeFrame, I>,
    /// Most recent confirmed input strictly older than `floor_frame`, retained across pruning.
    evicted_predecessor: Option<(BeforeFrame, I)>,
}

impl<I: Clone + PartialEq> InputQueue<I> {
    /// Creates an empty queue with bounded future lookahead derived from `capacity`.
    #[must_use]
    pub fn new(capacity: usize, floor_frame: BeforeFrame) -> Self {
        let cap = capacity.max(1);
        let max_future_window = (cap as u64).saturating_mul(2).max(16);
        Self {
            max_future_window,
            floor_frame,
            confirmed_contiguous: None,
            confirmed: BTreeMap::new(),
            predicted_used: BTreeMap::new(),
            evicted_predecessor: None,
        }
    }

    /// Resets the queue cleanly to `new_floor` (e.g. after applying a [`super::PortableCheckpoint`]).
    pub fn reset(&mut self, new_floor: BeforeFrame) {
        self.floor_frame = new_floor;
        self.confirmed_contiguous = None;
        self.confirmed.clear();
        self.predicted_used.clear();
        self.evicted_predecessor = None;
    }

    /// A reliable sender may already have handed off future inputs exactly once.
    pub(super) fn resume_confirmed(&mut self, start: BeforeFrame) {
        self.confirmed.retain(|&frame, _| frame >= start);
        self.floor_frame = start;
        self.confirmed_contiguous = None;
        self.predicted_used.clear();
        self.evicted_predecessor = None;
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

    /// Returns the confirmed input for `frame`, if still retained.
    #[must_use]
    pub fn get_confirmed(&self, frame: BeforeFrame) -> Option<&I> {
        self.confirmed.get(&frame)
    }

    /// Inserts an authoritative confirmed input for `frame` without ever evicting un-committed frames.
    pub fn insert_confirmed(&mut self, frame: BeforeFrame, input: I) -> InsertInputOutcome {
        if frame < self.floor_frame {
            return InsertInputOutcome::IdenticalDuplicate;
        }
        let max_allowed = self
            .floor_frame
            .get()
            .saturating_add(self.max_future_window);
        if frame.get() >= max_allowed {
            return InsertInputOutcome::OutOfWindow;
        }
        if let Some(existing) = self.confirmed.get(&frame) {
            return if *existing == input {
                InsertInputOutcome::IdenticalDuplicate
            } else {
                InsertInputOutcome::ConflictingDuplicate
            };
        }

        self.confirmed.insert(frame, input.clone());
        self.advance_contiguous();

        let mispredicted = self
            .predicted_used
            .remove(&frame)
            .is_some_and(|pred| pred != input);
        InsertInputOutcome::Inserted { mispredicted }
    }

    /// Resolves the input to simulate for `frame` WITHOUT mutating `predicted_used` (staging-safe).
    ///
    /// Returns `Ok((input, used_prediction))` where `used_prediction == Some(input)` if predicted,
    /// or `Err(())` if `frame` was marked confirmed-contiguous yet lacks actual retained input data.
    pub fn peek_for_sim<P: InputPredictor<I>>(
        &self,
        player: usize,
        frame: BeforeFrame,
        predictor: &P,
        default_input: &I,
    ) -> Result<(I, Option<I>), MissingConfirmedInput> {
        if let Some(conf) = self.confirmed.get(&frame) {
            return Ok((conf.clone(), None));
        }
        // Fail-closed: if `frame` is supposedly confirmed but missing from retention, refuse to
        // substitute a prediction as authoritative!
        if frame < self.floor_frame || self.confirmed_contiguous.is_some_and(|c| frame <= c) {
            return Err(MissingConfirmedInput { frame });
        }
        // Strictly causal predecessor: ONLY consider confirmed inputs at `< frame`.
        let pred_source = self
            .confirmed
            .range(..frame)
            .next_back()
            .map(|(_, v)| v)
            .or_else(|| {
                self.evicted_predecessor
                    .as_ref()
                    .and_then(|(f, v)| if *f < frame { Some(v) } else { None })
            });
        let predicted = predictor.predict(player, frame, pred_source, default_input);
        Ok((predicted.clone(), Some(predicted)))
    }

    /// Commits a staged prediction ledger update atomically after simulation succeeds.
    pub fn apply_prediction_record(&mut self, frame: BeforeFrame, predicted: Option<I>) {
        match predicted {
            Some(val) => {
                if !self.confirmed.contains_key(&frame) {
                    self.predicted_used.insert(frame, val);
                }
            }
            None => {
                self.predicted_used.remove(&frame);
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
            if self.confirmed.contains_key(&f) {
                bitmap |= 1u64 << bit;
            }
        }
        FastAckMessage::InputAck {
            membership_epoch,
            contiguous_through: self.confirmed_contiguous,
            selective_bitmap: bitmap,
        }
    }

    /// Prunes entries strictly older than `keep_from` (clamped safely to `<= confirmed_contiguous + 1`),
    /// monotonically advancing `floor_frame` and preserving the causal predecessor for predictions.
    pub fn prune_before(&mut self, keep_from: BeforeFrame) {
        let safe_max = match self.confirmed_contiguous {
            Some(c) => BeforeFrame(c.get().saturating_add(1)),
            None => self.floor_frame,
        };
        let target = if keep_from < safe_max {
            keep_from
        } else {
            safe_max
        };
        if target <= self.floor_frame {
            return;
        }
        while let Some((&oldest, _)) = self.confirmed.first_key_value() {
            if oldest < target {
                if let Some((f, v)) = self.confirmed.pop_first()
                    && self
                        .evicted_predecessor
                        .as_ref()
                        .is_none_or(|(pf, _)| f >= *pf)
                {
                    self.evicted_predecessor = Some((f, v));
                }
            } else {
                break;
            }
        }
        while let Some((&oldest, _)) = self.predicted_used.first_key_value() {
            if oldest < target {
                let _ = self.predicted_used.pop_first();
            } else {
                break;
            }
        }
        self.floor_frame = target;
    }

    /// Mode B: Prunes entries strictly older than `keep_from` based on authoritative irreversible
    /// commitment, allowing the queue to advance past unconfirmed remote input gaps while preserving
    /// the latest causal predecessor strictly before `keep_from`.
    pub fn prune_before_committed(&mut self, keep_from: BeforeFrame) {
        if keep_from <= self.floor_frame {
            return;
        }
        while let Some((&oldest, _)) = self.confirmed.first_key_value() {
            if oldest < keep_from {
                if let Some((f, v)) = self.confirmed.pop_first()
                    && self
                        .evicted_predecessor
                        .as_ref()
                        .is_none_or(|(pf, _)| f >= *pf)
                {
                    self.evicted_predecessor = Some((f, v));
                }
            } else {
                break;
            }
        }
        while let Some((&oldest, _)) = self.predicted_used.first_key_value() {
            if oldest < keep_from {
                let _ = self.predicted_used.pop_first();
            } else {
                break;
            }
        }
        self.floor_frame = keep_from;
        if self.confirmed_contiguous.is_some_and(|c| c < keep_from) {
            self.confirmed_contiguous = None;
        }
        self.advance_contiguous();
    }

    fn advance_contiguous(&mut self) {
        let mut next = match self.confirmed_contiguous {
            Some(c) => BeforeFrame(c.get().saturating_add(1)),
            None => self.floor_frame,
        };
        while self.confirmed.contains_key(&next) {
            self.confirmed_contiguous = Some(next);
            let Some(n) = next.checked_add(1) else {
                break;
            };
            next = n;
        }
    }
}

/// Peer's last reported Mode A input receipt state + reliable-send cursor used by the gap-repair scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerInputAckState {
    /// Active membership epoch.
    pub membership_epoch: u32,
    /// The peer's checkpoint boundary. Bit zero starts here until a contiguous frame exists.
    pub window_origin: Option<BeforeFrame>,
    /// Highest contiguous frame acknowledged by the remote peer.
    pub contiguous_through: Option<BeforeFrame>,
    /// Selective bitmap for the 64 frames immediately following `contiguous_through`.
    pub selective_bitmap: u64,
    /// Highest frame successfully handed to a `ReliableFallback` (`wss://`) transport via `try_send`.
    ///
    /// Prevents stop-and-wait retransmission of in-flight frames already owned by TCP.
    pub last_sent_reliable: Option<BeforeFrame>,
}

impl PeerInputAckState {
    /// Updates receipt state monotonically from an incoming [`FastAckMessage::InputAck`].
    pub fn apply_ack(&mut self, ack: FastAckMessage) {
        if let FastAckMessage::InputAck {
            membership_epoch,
            contiguous_through,
            selective_bitmap,
        } = ack
        {
            if membership_epoch < self.membership_epoch {
                return;
            }
            if membership_epoch > self.membership_epoch {
                let initial_handshake = self.membership_epoch == 0;
                self.membership_epoch = membership_epoch;
                self.contiguous_through = contiguous_through;
                self.selective_bitmap = selective_bitmap;
                if initial_handshake {
                    // First non-zero ACK on a fresh connection must NOT rewind in-flight reliable cursor.
                    if let Some(c) = contiguous_through
                        && self.last_sent_reliable.is_none_or(|cur| c > cur)
                    {
                        self.last_sent_reliable = Some(c);
                    }
                } else {
                    self.last_sent_reliable = contiguous_through;
                }
                return;
            }
            match (self.contiguous_through, contiguous_through) {
                (None, Some(new_c)) => {
                    self.contiguous_through = Some(new_c);
                    self.selective_bitmap = selective_bitmap;
                }
                (Some(old_c), Some(new_c)) if new_c > old_c => {
                    self.contiguous_through = Some(new_c);
                    self.selective_bitmap = selective_bitmap;
                }
                (Some(old_c), Some(new_c)) if new_c == old_c => {
                    self.selective_bitmap |= selective_bitmap;
                }
                (None, None) => {
                    self.selective_bitmap |= selective_bitmap;
                }
                _ => {}
            }
        }
    }

    /// Arena validates the epoch before merging ACKs. Never combine bitmaps across
    /// checkpoint origins, or rewind TCP's cursor on ordinary delayed ACKs (including
    /// the first ACK after resuming from a non-zero checkpoint `local_origin`).
    pub(crate) fn apply_window_ack(
        &mut self,
        local_origin: BeforeFrame,
        origin: BeforeFrame,
        ack: FastAckMessage,
    ) {
        if Some(origin) < self.window_origin {
            return;
        }
        if origin > self.window_origin.unwrap_or(local_origin) {
            // A forward resume can expose a gap below the old reliable handoff.
            // Start again at the new window, skipping everything explicitly ACKed.
            *self = Self::default();
        }
        self.window_origin = Some(origin);
        self.apply_ack(ack);
    }

    pub(crate) fn next_reliable_frame(&self, floor: BeforeFrame) -> Option<BeforeFrame> {
        let floor = floor.max(self.window_origin.unwrap_or_default());
        let mut next = floor;
        if let Some(prior) = self.last_sent_reliable.max(self.contiguous_through) {
            next = next.max(prior.checked_add(1)?);
        }
        while self.is_acked(floor, next) {
            next = next.checked_add(1)?;
        }
        Some(next)
    }

    /// Advances the reliable-stream send cursor strictly after `try_send` succeeds on `ReliableFallback`.
    pub fn mark_reliable_sent(&mut self, frame: BeforeFrame) {
        if self.last_sent_reliable.is_none_or(|cur| frame > cur) {
            self.last_sent_reliable = Some(frame);
        }
    }

    /// Returns whether `frame` has already been acknowledged by this peer.
    #[must_use]
    pub const fn is_acked(&self, floor_frame: BeforeFrame, frame: BeforeFrame) -> bool {
        let origin = match self.window_origin {
            Some(origin) => origin,
            None => floor_frame,
        };
        if frame.get() < floor_frame.get() || frame.get() < origin.get() {
            return true;
        }
        let base = match self.contiguous_through {
            Some(c) => {
                if frame.get() <= c.get() {
                    return true;
                }
                c.get().saturating_add(1)
            }
            None => origin.get(),
        };
        let offset = frame.get().saturating_sub(base);
        if offset >= 64 {
            return false;
        }
        ((self.selective_bitmap >> offset) & 1) != 0
    }
}

/// Wire framing and redundancy parameters for [`pack_adaptive_input_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputBundleLimits {
    /// Desired redundancy frames on datagram transports (auto-clamped to `1` on `ReliableFallback`).
    pub desired_redundancy: u8,
    /// Active dynamic `PayloadLimits::max_unreliable_payload`.
    pub max_payload_bytes: usize,
    /// Encoded size of one input frame in bytes.
    pub per_frame_bytes: usize,
    /// Fixed datagram header overhead in bytes.
    pub header_bytes: usize,
}

/// MTU-adaptive Mode A input bundle packer prioritizing oldest missing gaps + newest live frame.
///
/// Automatically respects `TransportCapabilities::effective_input_redundancy`: on `ReliableFallback`
/// (`wss://`), emits strictly frames strictly greater than `peer_ack.last_sent_reliable` (`1` frame
/// per send) so reliable TCP never suffers stop-and-wait stalls or duplicate retransmissions.
#[must_use]
pub fn pack_adaptive_input_bundle<I: Clone>(
    local_history: &BTreeMap<BeforeFrame, I>,
    floor_frame: BeforeFrame,
    peer_ack: &PeerInputAckState,
    capabilities: &TransportCapabilities,
    limits: InputBundleLimits,
) -> Vec<(BeforeFrame, I)> {
    let mut out = Vec::new();
    pack_adaptive_input_bundle_into(
        local_history,
        floor_frame,
        peer_ack,
        capabilities,
        limits,
        &mut out,
    );
    out.into_iter().map(|(f, i)| (f, i.clone())).collect()
}
/// Fills reusable selection storage with references into the retained input history.
pub fn pack_adaptive_input_bundle_into<'a, I>(
    local_history: &'a BTreeMap<BeforeFrame, I>,
    floor_frame: BeforeFrame,
    peer_ack: &PeerInputAckState,
    capabilities: &TransportCapabilities,
    limits: InputBundleLimits,
    out: &mut Vec<(BeforeFrame, &'a I)>,
) {
    out.clear();
    let Some(avail_bytes) = limits.max_payload_bytes.checked_sub(limits.header_bytes) else {
        return;
    };
    if local_history.is_empty()
        || limits.per_frame_bytes == 0
        || avail_bytes < limits.per_frame_bytes
    {
        return;
    }
    let mtu_cap = avail_bytes / limits.per_frame_bytes;
    let eff_redundancy =
        usize::from(capabilities.effective_input_redundancy(limits.desired_redundancy));
    let is_reliable_fallback = matches!(
        capabilities.unreliable,
        UnreliableCapability::ReliableFallback
    );
    let budget = if is_reliable_fallback {
        1.min(mtu_cap)
    } else {
        mtu_cap.min(eff_redundancy.max(2))
    };
    if budget == 0 {
        return;
    }

    // Even the all-ACKed datagram fallback must stay inside both active windows.
    let floor_frame = floor_frame.max(peer_ack.window_origin.unwrap_or_default());
    if is_reliable_fallback {
        // Never hand off a higher frame while an earlier unsent slot is empty.
        let Some(next) = peer_ack.next_reliable_frame(floor_frame) else {
            return;
        };
        if let Some(input) = local_history.get(&next) {
            out.push((next, input));
        }
        return;
    }

    // Select only from `floor_frame..` without cloning the entire unacked history:
    // prioritize the newest unacked frame (if budget >= 2) plus the oldest unacked gaps up to `budget`.
    let newest_unacked = local_history
        .range(floor_frame..)
        .rev()
        .find(|&(&frame, _)| !peer_ack.is_acked(floor_frame, frame));

    let Some((&newest_frame, newest_val)) = newest_unacked else {
        // All frames at or above `floor_frame` are ACKed: send the newest live frame `>= floor_frame`
        // (never falling back to stale history strictly below `floor_frame`).
        if let Some((&frame, v)) = local_history.range(floor_frame..).next_back() {
            out.push((frame, v));
        }
        return;
    };
    let oldest_limit = if budget >= 2 { budget - 1 } else { 1 };
    let mut included_newest = false;

    for (&frame, input) in local_history.range(floor_frame..) {
        if out.len() >= oldest_limit {
            break;
        }
        if !peer_ack.is_acked(floor_frame, frame) {
            if frame == newest_frame {
                included_newest = true;
            }
            out.push((frame, input));
        }
    }
    if budget >= 2 && !included_newest {
        out.push((newest_frame, newest_val));
    }
    // `local_history` iterates in ascending frame order and `newest_frame` is strictly the maximum
    // unacked frame, so `out` is already strictly sorted & duplicate-free.
}
