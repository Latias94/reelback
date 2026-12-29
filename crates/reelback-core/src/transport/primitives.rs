//! Shared bounded transport mechanisms. No clocks or runtime dependencies.
use super::*;

impl PayloadLimits {
    /// Checks the negotiated ceiling before allocating or consuming a message.
    pub fn check_outbound(&self, msg: &OutboundMessage) -> Result<(), SendError> {
        let maximum = match msg.lane {
            Lane::UnreliableFast | Lane::UnreliableLatest => self.max_unreliable_payload,
            _ => self.max_reliable_message,
        };
        if maximum == 0 {
            return Err(SendError::UnsupportedLane);
        }
        let actual = msg.payload.len();
        if actual > maximum {
            return Err(SendError::TooLarge { actual, maximum });
        }
        Ok(())
    }
}
/// Result of validating an outbound message, before reserving queue capacity.
#[derive(Debug, PartialEq, Eq)]
pub enum OutboundSendDisposition {
    /// Valid message ready to enqueue.
    Send(OutboundMessage),
    /// Count as an application drop without consuming queue capacity.
    ExpiredDrop,
}
/// Check size before expiry so malformed messages always return to their owner.
pub fn validate_outbound_send(
    limits: PayloadLimits,
    msg: OutboundMessage,
    now: Timestamp,
) -> Result<OutboundSendDisposition, RejectedMessage> {
    if let Err(error) = limits.check_outbound(&msg) {
        return Err(RejectedMessage {
            error,
            message: msg,
        });
    }
    Ok(if msg.lane.is_unreliable() && msg.is_expired(now) {
        OutboundSendDisposition::ExpiredDrop
    } else {
        OutboundSendDisposition::Send(msg)
    })
}

/// Admission outcome for a bounded ingress queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressError {
    /// A fast datagram was discarded under pressure.
    FastDropped,
    /// Close this session because a reliable message cannot be delivered.
    CloseSession(SessionId),
    /// No slot is free in the lifecycle or metadata class. Retry with the returned event.
    ControlFull,
}
/// Ingress with independent lifecycle, per-session metadata and message budgets.
/// Reliable overflow must terminate the affected session. The rejected event remains owned by the caller.
pub struct BoundedEventQueue {
    events: VecDeque<TransportEvent>,
    scratch: DrainScratch<TransportEvent>,
    session_data_counts: BTreeMap<SessionId, usize>,
    capacity: usize,
    per_session: usize,
    controls: usize,
    data_len: usize,
    control_len: usize,
}
impl BoundedEventQueue {
    /// Configure the shared data budget, per-session quota and reserved lifecycle slots.
    /// The same number of slots is independently reserved for payload limits.
    /// Reserve at least one slot per concurrent session.
    pub const fn new(capacity: usize, per_session: usize, controls: usize) -> Self {
        Self {
            events: VecDeque::new(),
            scratch: DrainScratch::new(),
            session_data_counts: BTreeMap::new(),
            capacity,
            per_session,
            controls,
            data_len: 0,
            control_len: 0,
        }
    }
    /// Number of events waiting for the host.
    pub fn len(&self) -> usize {
        self.events.len()
    }
    /// Whether all credits are available.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
    /// Number of queued messages, excluding lifecycle and limits notifications.
    pub fn data_len(&self) -> usize {
        self.data_len
    }
    /// Number of queued messages currently held for `sid` (O(log S)).
    #[must_use]
    pub fn session_data_len(&self, sid: SessionId) -> usize {
        self.session_data_counts.get(&sid).copied().unwrap_or(0)
    }
    /// Number of queued connection and disconnection notifications.
    pub fn control_len(&self) -> usize {
        self.control_len
    }
    fn inc_session(&mut self, sid: SessionId) {
        let count = self.session_data_counts.entry(sid).or_insert(0);
        *count = count.saturating_add(1);
    }
    fn dec_session(&mut self, sid: SessionId) {
        if let alloc::collections::btree_map::Entry::Occupied(mut entry) =
            self.session_data_counts.entry(sid)
        {
            let next = entry.get().saturating_sub(1);
            if next == 0 {
                entry.remove();
            } else {
                *entry.get_mut() = next;
            }
        }
    }
    fn session_full(&self, sid: SessionId) -> bool {
        self.session_data_len(sid) >= self.per_session
    }
    /// Whether one more data event fits without evicting a queued datagram.
    pub fn can_accept_data(&self, sid: SessionId) -> bool {
        self.data_len < self.capacity && !self.session_full(sid)
    }
    /// Enqueue an event, updating existing limits in place. Returns an evicted fast datagram for drop accounting.
    pub fn push(
        &mut self,
        event: TransportEvent,
    ) -> Result<Option<InboundMessage>, (IngressError, TransportEvent)> {
        match event {
            TransportEvent::Connected { .. } | TransportEvent::Disconnected { .. } => {
                if self.control_len >= self.controls {
                    return Err((IngressError::ControlFull, event));
                }
                self.control_len += 1;
                self.events.push_back(event);
                Ok(None)
            }
            TransportEvent::PayloadLimitsChanged { session, limits } => {
                self.push_limits(session, limits, false).map(|()| None)
            }
            TransportEvent::Message(m) => self.push_message(m, self.capacity),
        }
    }
    /// Coalesce at the position of the newest update for sources that require arrival order
    /// relative to intervening messages.
    pub fn push_latest_limits(
        &mut self,
        session: SessionId,
        limits: PayloadLimits,
    ) -> Result<(), (IngressError, TransportEvent)> {
        self.push_limits(session, limits, true)
    }
    fn push_limits(
        &mut self,
        session: SessionId,
        mut limits: PayloadLimits,
        at_back: bool,
    ) -> Result<(), (IngressError, TransportEvent)> {
        for (i, ev) in self.events.iter_mut().enumerate() {
            if let TransportEvent::PayloadLimitsChanged {
                session: id,
                limits: old,
            } = ev
                && *id == session
            {
                limits.revision = limits.revision.max(old.revision.saturating_add(1));
                *old = limits;
                if at_back && let Some(updated) = self.events.remove(i) {
                    self.events.push_back(updated);
                }
                return Ok(());
            }
        }
        let event = TransportEvent::PayloadLimitsChanged { session, limits };
        if self.events.len() - self.data_len - self.control_len >= self.controls {
            return Err((IngressError::ControlFull, event));
        }
        self.events.push_back(event);
        Ok(())
    }
    /// Admit a message under an additional receive window, bounded by the configured capacity.
    pub fn push_message(
        &mut self,
        message: InboundMessage,
        window: usize,
    ) -> Result<Option<InboundMessage>, (IngressError, TransportEvent)> {
        let sid = message.session;
        let limit = self.capacity.min(window);
        let local_full = self.session_full(sid);
        let mut evicted = None;
        if local_full || self.data_len >= limit {
            let fast = message.lane.is_unreliable();
            let same_session = local_full || fast;
            let victim = (limit > 0 && self.data_len <= limit)
                .then(|| {
                    // A snapshot must never displace an input. Prefer stale snapshots
                    // before applying normal datagram overflow policy to other traffic.
                    let oldest = |lane| {
                        self.events.iter().position(|e| {
                            matches!(e, TransportEvent::Message(m) if m.lane == lane
                            && (!same_session || m.session == sid))
                        })
                    };
                    oldest(Lane::UnreliableLatest).or_else(|| {
                        if message.lane.is_replaceable() {
                            None
                        } else {
                            oldest(Lane::UnreliableFast)
                        }
                    })
                })
                .flatten();
            if let Some(i) = victim
                && let Some(TransportEvent::Message(m)) = self.events.remove(i)
            {
                self.dec_session(m.session);
                evicted = Some(m);
            } else {
                let error = if fast {
                    IngressError::FastDropped
                } else {
                    IngressError::CloseSession(sid)
                };
                return Err((error, TransportEvent::Message(message)));
            }
        } else {
            self.data_len += 1;
        }
        self.inc_session(sid);
        self.events.push_back(TransportEvent::Message(message));
        Ok(evicted)
    }
    /// Drain without allowing a control event to overtake blocked data from its own session.
    pub fn drain_with_budget(
        &mut self,
        budget: PollBudget,
        out: &mut Vec<TransportEvent>,
    ) -> PollOutcome {
        let data_len = &mut self.data_len;
        let control_len = &mut self.control_len;
        let session_data_counts = &mut self.session_data_counts;
        self.scratch.drain(
            &mut self.events,
            budget,
            TransportEvent::session_id,
            TransportEvent::budget_bytes,
            |ev| {
                match &ev {
                    TransportEvent::Message(m) => {
                        *data_len -= 1;
                        if let alloc::collections::btree_map::Entry::Occupied(mut entry) =
                            session_data_counts.entry(m.session)
                        {
                            let next = entry.get().saturating_sub(1);
                            if next == 0 {
                                entry.remove();
                            } else {
                                *entry.get_mut() = next;
                            }
                        }
                    }
                    TransportEvent::Connected { .. } | TransportEvent::Disconnected { .. } => {
                        *control_len -= 1;
                    }
                    TransportEvent::PayloadLimitsChanged { .. } => {}
                }
                out.push(ev);
            },
        )
    }
}
/// Canonical status code carried by wire-level server-full rejections across transports.
pub const SERVER_FULL_CODE: u16 = 503;

/// Canonical wire-level rejection/close reason marker identifying [`DisconnectReason::ServerFull`].
pub const SERVER_FULL_MARKER: &str = "FULL:503";

/// Returns `true` iff a handshake rejection `(code, reason)` encodes canonical
/// [`DisconnectReason::ServerFull`] rather than an application `AuthRejected` error.
#[inline]
#[must_use]
pub fn is_server_full_handshake_reject(code: u16, reason: &str) -> bool {
    code == SERVER_FULL_CODE && reason == SERVER_FULL_MARKER
}

/// Returns `true` iff a transport close reason string encodes canonical
/// [`DisconnectReason::ServerFull`].
#[inline]
#[must_use]
pub fn is_server_full_close_reason(reason: &str) -> bool {
    reason == SERVER_FULL_MARKER
}

/// Outcome of pushing a frame into [`EarlyFrameBuffer::push_semantic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlyPushOutcome {
    /// Frame was buffered without displacing existing frames.
    Buffered,
    /// Frame was buffered after coalescing or evicting lower-priority unreliable frames.
    ReplacedUnreliable,
    /// Unreliable frame could not fit behind higher-priority traffic and was dropped cleanly.
    DroppedUnreliable,
}

/// Maximum number of cross-lane frames buffered before handshake acceptance.
pub const MAX_EARLY_FRAMES: usize = 32;
/// Bounded pre-handshake FIFO, retaining the driver's lane identifier and semantic priority.
pub struct EarlyFrameBuffer<L> {
    frames: VecDeque<(L, Lane, Vec<u8>)>,
    bytes: usize,
    limit: usize,
}
impl<L> EarlyFrameBuffer<L> {
    /// Allow two reliable messages with a minimum of 256 KiB.
    pub fn new(max_reliable: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            bytes: 0,
            limit: max_reliable.saturating_mul(2).max(256 * 1024),
        }
    }
    /// Reject excess frames without mutating the FIFO (treats entries as reliable).
    pub fn push(&mut self, lane: L, payload: Vec<u8>) -> Result<(), (L, Vec<u8>)> {
        if self.frames.len() >= MAX_EARLY_FRAMES
            || payload.len() > self.limit.saturating_sub(self.bytes)
        {
            return Err((lane, payload));
        }
        self.bytes += payload.len();
        self.frames
            .push_back((lane, Lane::ReliableOrdered, payload));
        Ok(())
    }

    /// Semantic-lane admission before handshake acceptance:
    /// - `UnreliableLatest` coalesces with an existing latest snapshot or drops cleanly, never
    ///   evicting `UnreliableFast` or reliable frames.
    /// - `UnreliableFast` may atomically evict `UnreliableLatest` frames to make room, or drop
    ///   cleanly without killing the handshake.
    /// - Reliable frames atomically evict `UnreliableLatest` first, then `UnreliableFast`, so
    ///   pre-handshake unreliable traffic can never fatally abort a handshake; only reliable-only
    ///   saturation returns `Err`.
    pub fn push_semantic(
        &mut self,
        raw_lane: L,
        semantic: Lane,
        payload: Vec<u8>,
    ) -> Result<EarlyPushOutcome, (L, Vec<u8>)> {
        let len = payload.len();
        if len > self.limit {
            return if semantic.is_unreliable() {
                Ok(EarlyPushOutcome::DroppedUnreliable)
            } else {
                Err((raw_lane, payload))
            };
        }
        let fits = |count: usize, bytes: usize, add: usize, limit: usize| {
            count < MAX_EARLY_FRAMES && add <= limit.saturating_sub(bytes)
        };

        if semantic == Lane::UnreliableLatest {
            // Coalesce latest snapshot if one is already buffered; otherwise admit only if room
            // exists without touching any non-Latest frame.
            if let Some(pos) = self
                .frames
                .iter()
                .rposition(|(_, lane, _)| *lane == Lane::UnreliableLatest)
            {
                let old_len = self.frames.get(pos).map_or(0, |(_, _, p)| p.len());
                let net_bytes = self.bytes.saturating_sub(old_len);
                if len <= self.limit.saturating_sub(net_bytes) {
                    if let Some((_, _, old)) = self.frames.remove(pos) {
                        self.bytes = self.bytes.saturating_sub(old.len());
                    }
                    self.bytes += len;
                    self.frames.push_back((raw_lane, semantic, payload));
                    return Ok(EarlyPushOutcome::ReplacedUnreliable);
                }
                return Ok(EarlyPushOutcome::DroppedUnreliable);
            }
            if fits(self.frames.len(), self.bytes, len, self.limit) {
                self.bytes += len;
                self.frames.push_back((raw_lane, semantic, payload));
                return Ok(EarlyPushOutcome::Buffered);
            }
            return Ok(EarlyPushOutcome::DroppedUnreliable);
        }

        if fits(self.frames.len(), self.bytes, len, self.limit) {
            self.bytes += len;
            self.frames.push_back((raw_lane, semantic, payload));
            return Ok(EarlyPushOutcome::Buffered);
        }

        // Pre-check whether evicting lower-priority unreliable entries suffices BEFORE mutating.
        let latest_count = self
            .frames
            .iter()
            .filter(|(_, l, _)| *l == Lane::UnreliableLatest)
            .count();
        let latest_bytes: usize = self
            .frames
            .iter()
            .filter(|(_, l, _)| *l == Lane::UnreliableLatest)
            .map(|(_, _, p)| p.len())
            .sum();
        if semantic == Lane::UnreliableFast {
            let rem_count = self.frames.len().saturating_sub(latest_count);
            let rem_bytes = self.bytes.saturating_sub(latest_bytes);
            if !fits(rem_count, rem_bytes, len, self.limit) {
                return Ok(EarlyPushOutcome::DroppedUnreliable);
            }
            while !fits(self.frames.len(), self.bytes, len, self.limit) {
                let Some(pos) = self
                    .frames
                    .iter()
                    .position(|(_, l, _)| *l == Lane::UnreliableLatest)
                else {
                    break;
                };
                if let Some((_, _, evicted)) = self.frames.remove(pos) {
                    self.bytes = self.bytes.saturating_sub(evicted.len());
                }
            }
            self.bytes += len;
            self.frames.push_back((raw_lane, semantic, payload));
            return Ok(EarlyPushOutcome::ReplacedUnreliable);
        }

        // Reliable frame: may evict `UnreliableLatest` first, then `UnreliableFast`.
        let fast_count = self
            .frames
            .iter()
            .filter(|(_, l, _)| *l == Lane::UnreliableFast)
            .count();
        let fast_bytes: usize = self
            .frames
            .iter()
            .filter(|(_, l, _)| *l == Lane::UnreliableFast)
            .map(|(_, _, p)| p.len())
            .sum();
        let reliable_count = self
            .frames
            .len()
            .saturating_sub(latest_count.saturating_add(fast_count));
        let reliable_bytes = self
            .bytes
            .saturating_sub(latest_bytes.saturating_add(fast_bytes));
        if !fits(reliable_count, reliable_bytes, len, self.limit) {
            return Err((raw_lane, payload));
        }
        for victim in [Lane::UnreliableLatest, Lane::UnreliableFast] {
            while !fits(self.frames.len(), self.bytes, len, self.limit) {
                let Some(pos) = self.frames.iter().position(|(_, l, _)| *l == victim) else {
                    break;
                };
                if let Some((_, _, evicted)) = self.frames.remove(pos) {
                    self.bytes = self.bytes.saturating_sub(evicted.len());
                }
            }
        }
        self.bytes += len;
        self.frames.push_back((raw_lane, semantic, payload));
        Ok(EarlyPushOutcome::ReplacedUnreliable)
    }

    /// Replay one frame and release its byte credit.
    pub fn pop_front(&mut self) -> Option<(L, Vec<u8>)> {
        let (lane, _, payload) = self.frames.pop_front()?;
        self.bytes = self.bytes.saturating_sub(payload.len());
        Some((lane, payload))
    }
    /// Number of buffered frames.
    pub fn len(&self) -> usize {
        self.frames.len()
    }
    /// Whether replay is complete.
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
}
/// Integer RTT EWMA in microseconds, initialized by the first sample.
#[derive(Default, Clone, Copy, Debug)]
pub struct RttSmoother(Option<u64>);
impl RttSmoother {
    /// Latest smoothed value, if sampled.
    pub const fn smoothed_us(&self) -> Option<u64> {
        self.0
    }
    /// Add a sample with weight 1/8, rounding down without overflow.
    pub fn observe(&mut self, sample: u64) -> u64 {
        let value = self.0.map_or(sample, |old| {
            ((u128::from(old) * 7 + u128::from(sample)) / 8) as u64
        });
        self.0 = Some(value);
        value
    }
}

/// Default minimum sampling interval for [`GoodputEstimator`] (100 ms) to prevent micro-window
/// jitter or peer-spoofed multi-Gbps spikes.
pub const DEFAULT_GOODPUT_MIN_WINDOW_US: u64 = 100_000;

/// Idle-safe, spoof-resistant receiver-confirmed goodput estimator in bits per second.
///
/// Shared across native Tokio, WebTransport-Web, and WebRTC drivers so observed delivery rates
/// never decay toward `0 bps` on quiet links, never spike on sub-millisecond reports, and reject
/// peer-reported watermarks that exceed transmitted bytes or move backwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoodputEstimator {
    min_window_us: u64,
    last_at: Option<Timestamp>,
    last_confirmed_bytes: u64,
    highest_confirmed_bytes: u64,
    last_tx_bytes: u64,
    smoothed_bps: Option<u64>,
}

impl Default for GoodputEstimator {
    fn default() -> Self {
        Self::new(DEFAULT_GOODPUT_MIN_WINDOW_US)
    }
}

impl GoodputEstimator {
    /// Creates an estimator with a minimum elapsed window in microseconds (clamped to `>= 1`).
    #[must_use]
    pub const fn new(min_window_us: u64) -> Self {
        Self {
            min_window_us: if min_window_us == 0 { 1 } else { min_window_us },
            last_at: None,
            last_confirmed_bytes: 0,
            highest_confirmed_bytes: 0,
            last_tx_bytes: 0,
            smoothed_bps: None,
        }
    }

    /// Latest smoothed receiver-confirmed goodput in bits per second, if observed.
    #[inline]
    #[must_use]
    pub const fn bps(&self) -> Option<u64> {
        self.smoothed_bps
    }

    /// Resets all watermarks and smoothed estimates (e.g. on reconnect).
    pub fn reset(&mut self) {
        self.last_at = None;
        self.last_confirmed_bytes = 0;
        self.highest_confirmed_bytes = 0;
        self.last_tx_bytes = 0;
        self.smoothed_bps = None;
    }

    /// Anchors an explicit initial baseline (e.g. `(0, 0, connected_at)` upon connection setup)
    /// so the very first confirmed burst produces a valid goodput sample without waiting for a
    /// second report.
    pub fn anchor_baseline(&mut self, confirmed_bytes: u64, tx_bytes: u64, now: Timestamp) {
        let clamped = confirmed_bytes.min(tx_bytes);
        self.last_at = Some(now);
        self.last_confirmed_bytes = clamped;
        self.highest_confirmed_bytes = clamped;
        self.last_tx_bytes = tx_bytes;
        self.smoothed_bps = None;
    }

    /// Records a peer-confirmed cumulative received-byte watermark against local cumulative
    /// transmitted bytes at monotonic timestamp `now`.
    ///
    /// Returns `Some(smoothed_bps)` when a valid non-idle window completes; returns `None` when
    /// establishing the initial baseline, rejecting an invalid/regressing watermark, waiting for
    /// `min_window_us`, or skipping an idle interval (`confirmed` and `tx` both unchanged).
    pub fn observe_confirmed(
        &mut self,
        confirmed_bytes: u64,
        tx_bytes: u64,
        now: Timestamp,
    ) -> Option<u64> {
        if confirmed_bytes > tx_bytes || confirmed_bytes < self.highest_confirmed_bytes {
            return None;
        }
        self.highest_confirmed_bytes = confirmed_bytes;
        let Some(prev_at) = self.last_at else {
            self.last_at = Some(now);
            self.last_confirmed_bytes = confirmed_bytes;
            self.last_tx_bytes = tx_bytes;
            return None;
        };
        let dt_us = now.saturating_sub(prev_at);
        if dt_us < self.min_window_us {
            return None;
        }
        let delta_confirmed = confirmed_bytes - self.last_confirmed_bytes;
        let delta_tx = tx_bytes.saturating_sub(self.last_tx_bytes);
        self.last_at = Some(now);
        self.last_confirmed_bytes = confirmed_bytes;
        self.last_tx_bytes = tx_bytes;
        // Idle interval: no new bytes were confirmed and nothing new was sent — preserve EWMA.
        if delta_confirmed == 0 && delta_tx == 0 {
            return None;
        }
        let sample_bps = u128::from(delta_confirmed).saturating_mul(8_000_000) / u128::from(dt_us);
        let sample_bps = u64::try_from(sample_bps).unwrap_or(u64::MAX);
        let smoothed = self.smoothed_bps.map_or(sample_bps, |old| {
            ((u128::from(old) * 3 + u128::from(sample_bps)) / 4) as u64
        });
        self.smoothed_bps = Some(smoothed);
        Some(smoothed)
    }
}
