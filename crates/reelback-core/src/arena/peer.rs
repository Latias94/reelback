use crate::{BeforeFrame, CompletedTick, FastAckMessage, Timestamp};
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
pub(super) const MAX_EARLY_PACKETS: usize = 32;
const MTU_TIMEOUT_US: u64 = 250_000;
pub(super) const MAX_DESYNC_BISECT_ROUNDS: u8 = 12;
pub(super) const MAX_DESYNC_PROBE_RETRIES: u8 = 6;
pub(super) const DESYNC_PROBE_MIN_RETRY_US: u64 = 100_000;
pub(super) const DESYNC_PROBE_MAX_RETRY_US: u64 = 2_000_000;
pub(super) const DESYNC_RELIABLE_TIMEOUT_US: u64 = 5_000_000;
pub(super) const DESYNC_REPLY_RETRY_COOLDOWN_US: u64 = 50_000;
pub(super) const DESYNC_REPLY_BURST: u16 = 32;
pub(super) const DESYNC_REPLY_REFILL_US: u64 = 250_000;

pub(super) struct DesyncBisectState {
    pub basis_token: u64,
    pub detected_tick: CompletedTick,
    pub detected_local_digest: [u8; 32],
    pub detected_remote_digest: [u8; 32],
    /// Highest tick proven matching on this `basis_token` (`None` if none known yet).
    pub last_matched: Option<CompletedTick>,
    /// Lower search floor advanced when remote evicted older ticks (distinct from `last_matched`).
    pub probe_floor: Option<CompletedTick>,
    /// Lowest tick proven diverging on this `basis_token` (starts at `detected_tick`).
    pub first_divergent: CompletedTick,
    pub first_divergent_local_digest: [u8; 32],
    pub first_divergent_remote_digest: [u8; 32],
    pub first_divergent_stage: Option<u8>,
    pub stage_probe_sent: bool,
    pub probe_id: u32,
    pub rounds_completed: u8,
    pub retries_in_round: u8,
    pub last_sent_at: Option<Timestamp>,
    pub awaiting_reply: bool,
    /// Snapshotted `(tick, local_cumulative_prefix)` pairs sent in the active round so RTT-window
    /// eviction under `DetectAndReport` never drops valid replies.
    pub active_probes: Vec<(CompletedTick, [u8; 32])>,
    pub active_probe_wants_stages: bool,
}

impl DesyncBisectState {
    #[inline]
    pub fn search_lower_bound(&self) -> Option<CompletedTick> {
        match (self.last_matched, self.probe_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

#[derive(Default)]
pub(super) struct DesyncResponderState {
    pub basis_token: Option<u64>,
    pub last_probe_id: Option<u32>,
    pub last_reply_at: Option<Timestamp>,
    pub last_refill_at: Option<Timestamp>,
    pub tokens: u16,
}

impl DesyncResponderState {
    pub fn allow_reply(&mut self, basis: u64, probe_id: u32, now: Timestamp) -> bool {
        if self.basis_token != Some(basis) {
            self.basis_token = Some(basis);
            self.last_probe_id = None;
            self.last_reply_at = None;
            self.last_refill_at = Some(now);
            self.tokens = DESYNC_REPLY_BURST;
        }
        if let Some(last_refill) = self.last_refill_at {
            let elapsed = now.saturating_sub(last_refill);
            let gained = elapsed / DESYNC_REPLY_REFILL_US;
            if gained > 0 {
                let add = gained.min(u64::from(DESYNC_REPLY_BURST)) as u16;
                self.tokens = self.tokens.saturating_add(add).min(DESYNC_REPLY_BURST);
                self.last_refill_at = Some(
                    last_refill
                        .saturating_add_micros(gained.saturating_mul(DESYNC_REPLY_REFILL_US)),
                );
            }
        } else {
            self.last_refill_at = Some(now);
            self.tokens = DESYNC_REPLY_BURST;
        }
        if self.tokens == 0 {
            return false;
        }
        let is_new_probe = self.last_probe_id.is_none_or(|prev| probe_id > prev);
        if !is_new_probe
            && self
                .last_reply_at
                .is_some_and(|at| now.saturating_sub(at) < DESYNC_REPLY_RETRY_COOLDOWN_US)
        {
            return false;
        }
        self.tokens -= 1;
        self.last_probe_id = Some(
            self.last_probe_id
                .map_or(probe_id, |prev| prev.max(probe_id)),
        );
        self.last_reply_at = Some(now);
        true
    }
}
#[derive(Default)]
pub(super) struct EncodedInputRing {
    slots: VecDeque<(BeforeFrame, Vec<u8>)>,
    pub floor: BeforeFrame,
    recycled: Vec<Vec<u8>>,
}
impl EncodedInputRing {
    pub fn new(floor: BeforeFrame) -> Self {
        Self {
            floor,
            ..Self::default()
        }
    }
    pub fn buffer(&mut self) -> Vec<u8> {
        self.recycled.pop().unwrap_or_default()
    }
    pub fn get(&self, f: BeforeFrame) -> Option<&Vec<u8>> {
        let idx = self.slots.binary_search_by_key(&f, |v| v.0).ok()?;
        Some(&self.slots.get(idx)?.1)
    }
    pub fn insert(&mut self, f: BeforeFrame, v: Vec<u8>) {
        if f >= self.floor
            && let Err(i) = self.slots.binary_search_by_key(&f, |v| v.0)
        {
            self.slots.insert(i, (f, v));
        }
    }
    pub fn prune(&mut self, f: BeforeFrame) {
        self.floor = self.floor.max(f);
        while self.slots.front().is_some_and(|v| v.0 < self.floor) {
            if let Some((_, bytes)) = self.slots.pop_front() {
                self.recycled.push(bytes);
            }
        }
    }
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    pub fn last(&self) -> Option<BeforeFrame> {
        self.slots.back().map(|v| v.0)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&BeforeFrame, &Vec<u8>)> {
        self.slots.iter().map(|(f, v)| (f, v))
    }
}
pub(super) enum Ingress<I> {
    Packet(crate::Payload, Timestamp),
    Future(BeforeFrame, I),
}
pub(super) enum PeerState<I> {
    AwaitingBinding(Vec<Ingress<I>>, Option<crate::PeerId>, crate::PayloadLimits),
    Bound(alloc::boxed::Box<ArenaPeer<I>>),
}
pub(super) struct ArenaPeer<I> {
    pub peer_id: Option<crate::PeerId>,
    pub limits: Option<crate::PayloadLimits>,
    pub sync: super::PeerTimeSync,
    pub mtu_probe: Option<(BeforeFrame, Timestamp)>,
    pub ingress: Vec<Ingress<I>>,
    pub player: usize,
    // Restoring our local checkpoint cannot acknowledge inputs on this peer's behalf.
    pub send_origin: BeforeFrame,
    pub ack: PeerInputAckState,
    pub last_digest: Option<CompletedTick>,
    pub last_matched_digest: Option<(u64, CompletedTick)>,
    pub desync_localized_basis: Option<u64>,
    pub bisect: Option<DesyncBisectState>,
    pub desync_responder: DesyncResponderState,
    pub samples: BTreeMap<CompletedTick, super::wire::DigestPacket>,
}
impl<I> ArenaPeer<I> {
    pub fn update_limits(&mut self, limits: crate::PayloadLimits) {
        if self.limits.is_none_or(|l| l.revision <= limits.revision) {
            if self
                .limits
                .is_none_or(|l| l.max_unreliable_payload != limits.max_unreliable_payload)
            {
                self.mtu_probe = None;
            }
            self.limits = Some(limits);
        }
    }
    pub fn limits_for(
        &self,
        current: Option<crate::PayloadLimits>,
    ) -> Option<crate::PayloadLimits> {
        match (self.limits, current) {
            (Some(cached), Some(live)) if cached.revision >= live.revision => Some(cached),
            _ => current.or(self.limits),
        }
    }
    pub fn identity(&self) -> crate::PeerId {
        self.peer_id
            .unwrap_or(crate::PeerId(self.player as u32 + 1))
    }
    pub fn probe_expired(&mut self, frame: BeforeFrame, now: Timestamp) -> bool {
        if self.mtu_probe.is_none_or(|(f, _)| f != frame) {
            self.mtu_probe = Some((frame, now.saturating_add_micros(MTU_TIMEOUT_US)));
        }
        self.mtu_probe.is_some_and(|(_, deadline)| now >= deadline)
    }
    pub fn acknowledge(&mut self, origin: BeforeFrame, ack: FastAckMessage) {
        if self.ack.window_origin.is_none() && origin > self.send_origin {
            self.ack.last_sent_reliable = None;
        }
        self.ack.apply_ack(origin, ack);
        if let Some((f, _)) = self.mtu_probe
            && self.ack.is_acked(self.send_origin, f)
        {
            self.mtu_probe = None;
        }
    }
    pub fn first_missing(&self) -> BeforeFrame {
        self.send_origin
            .max(self.ack.window_origin.unwrap_or_default())
            .max(
                self.ack
                    .contiguous_through
                    .and_then(|f| f.checked_add(1))
                    .unwrap_or_default(),
            )
    }
    // Drain retained pre-checkpoint inputs first. Only a checkpoint can justify
    // crossing a gap in a reliable stream, never ordinary history eviction.
    pub fn resume_reliable(&mut self, history: &EncodedInputRing, checkpoint: BeforeFrame) {
        if let Some(next) = self.ack.next_reliable_frame(self.send_origin)
            && next < checkpoint
            && history.get(next).is_none()
        {
            self.send_origin = history
                .iter()
                .map(|(&f, _)| f)
                .find(|&f| f > next)
                .unwrap_or(checkpoint)
                .min(checkpoint);
        }
    }
    pub fn reset(&mut self, same: bool, start: BeforeFrame, has_history: bool) {
        self.send_origin = if same && has_history {
            self.first_missing()
        } else {
            start
        };
        self.mtu_probe = None;
        self.samples.clear();
        self.last_digest = None;
        self.last_matched_digest = None;
        self.desync_localized_basis = None;
        self.bisect = None;
        self.desync_responder = DesyncResponderState::default();
        self.ingress.retain(|i| {
            matches!(i, Ingress::Packet(..))
                || matches!(i,Ingress::Future(f,_) if same && *f>=start)
        });
        self.ack = PeerInputAckState {
            last_sent_reliable: self.ack.last_sent_reliable.filter(|_| same),
            ..Default::default()
        };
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
    pub fn apply_ack(&mut self, window_origin: BeforeFrame, ack: FastAckMessage) {
        if let FastAckMessage::InputAck {
            membership_epoch,
            contiguous_through,
            selective_bitmap,
        } = ack
        {
            if membership_epoch < self.membership_epoch {
                return;
            }
            if membership_epoch == self.membership_epoch && Some(window_origin) < self.window_origin
            {
                return;
            }
            if self.window_origin.is_some_and(|old| window_origin > old) {
                *self = Self::default();
            }
            self.window_origin = Some(window_origin);
            if membership_epoch > self.membership_epoch {
                // Only a successful reliable send advances the stream cursor. The first
                // ACK can lag data already queued on a newly established connection.
                if self.membership_epoch != 0 {
                    self.last_sent_reliable = None;
                }
                self.membership_epoch = membership_epoch;
                self.contiguous_through = contiguous_through;
                self.selective_bitmap = selective_bitmap;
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
