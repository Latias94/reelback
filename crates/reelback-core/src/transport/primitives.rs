//! Shared bounded transport mechanisms. No clocks or runtime dependencies.
use super::*;

impl PayloadLimits {
    /// Checks the negotiated ceiling before allocating or consuming a message.
    pub fn check_outbound(&self, msg: &OutboundMessage) -> Result<(), SendError> {
        let maximum = match msg.lane {
            Lane::UnreliableFast => self.max_unreliable_payload,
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
    Ok(if msg.lane == Lane::UnreliableFast && msg.is_expired(now) {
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
    /// Close this session because a reliable message or limits update cannot be delivered.
    CloseSession(SessionId),
    /// No reserved lifecycle slot is free. Retry with the returned event.
    ControlFull,
}
/// Ingress with independent control credits and per-session data quotas.
/// Reliable overflow must terminate the affected session. The rejected event remains owned by the caller.
pub struct BoundedEventQueue {
    events: VecDeque<TransportEvent>,
    scratch: DrainScratch<TransportEvent>,
    capacity: usize,
    per_session: usize,
    controls: usize,
}
impl BoundedEventQueue {
    /// Configure the shared data budget, per-session quota and reserved lifecycle slots.
    pub const fn new(capacity: usize, per_session: usize, controls: usize) -> Self {
        Self {
            events: VecDeque::new(),
            scratch: DrainScratch::new(),
            capacity,
            per_session,
            controls,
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
    fn control(e: &TransportEvent) -> bool {
        matches!(
            e,
            TransportEvent::Connected { .. } | TransportEvent::Disconnected { .. }
        )
    }
    fn fast(e: &TransportEvent) -> bool {
        matches!(e, TransportEvent::Message(m) if m.lane == Lane::UnreliableFast)
    }
    fn data_usage(&self, sid: SessionId) -> (usize, usize) {
        let mut total = 0;
        let mut local = 0;
        for event in self.events.iter().filter(|e| !Self::control(e)) {
            total += 1;
            local += usize::from(event.session_id() == sid);
        }
        (total, local)
    }
    /// Whether one more data event fits without evicting a queued datagram.
    pub fn can_accept_data(&self, sid: SessionId) -> bool {
        let (total, local) = self.data_usage(sid);
        total < self.capacity && local < self.per_session
    }
    /// Enqueue or coalesce a limits notification. Returns an evicted fast datagram for drop accounting.
    pub fn push(
        &mut self,
        mut event: TransportEvent,
    ) -> Result<Option<InboundMessage>, (IngressError, TransportEvent)> {
        let sid = event.session_id();
        if let TransportEvent::PayloadLimitsChanged { limits, .. } = &mut event
            && let Some(i) = self.events.iter().position(
                |e| matches!(e, TransportEvent::PayloadLimitsChanged { session, .. } if *session == sid),
            )
            && let Some(TransportEvent::PayloadLimitsChanged { limits: old, .. }) =
                self.events.remove(i)
        {
            limits.revision = limits.revision.max(old.revision.saturating_add(1));
        }
        let mut evicted = None;
        if Self::control(&event) {
            if self.events.iter().filter(|e| Self::control(e)).count() >= self.controls {
                return Err((IngressError::ControlFull, event));
            }
        } else {
            let (total, local) = self.data_usage(sid);
            let full = local >= self.per_session;
            if full || total >= self.capacity {
                let fast = Self::fast(&event);
                let victim = self
                    .events
                    .iter()
                    .position(|e| Self::fast(e) && (!(full || fast) || e.session_id() == sid));
                if let Some(i) = victim
                    && let Some(TransportEvent::Message(m)) = self.events.remove(i)
                {
                    evicted = Some(m);
                } else {
                    return Err((
                        if fast {
                            IngressError::FastDropped
                        } else {
                            IngressError::CloseSession(sid)
                        },
                        event,
                    ));
                }
            }
        }
        self.events.push_back(event);
        Ok(evicted)
    }
    /// Drain without allowing a control event to overtake blocked data from its own session.
    pub fn drain_with_budget(
        &mut self,
        budget: PollBudget,
        out: &mut Vec<TransportEvent>,
    ) -> PollOutcome {
        self.scratch.drain(
            &mut self.events,
            budget,
            TransportEvent::session_id,
            TransportEvent::budget_bytes,
            |ev| out.push(ev),
        )
    }
}
/// Maximum number of cross-lane frames buffered before handshake acceptance.
pub const MAX_EARLY_FRAMES: usize = 32;
/// Bounded pre-handshake FIFO, retaining the driver's lane identifier.
pub struct EarlyFrameBuffer<L> {
    frames: VecDeque<(L, Vec<u8>)>,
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
    /// Reject excess frames without mutating the FIFO.
    pub fn push(&mut self, lane: L, payload: Vec<u8>) -> Result<(), (L, Vec<u8>)> {
        if self.frames.len() >= MAX_EARLY_FRAMES
            || payload.len() > self.limit.saturating_sub(self.bytes)
        {
            return Err((lane, payload));
        }
        self.bytes += payload.len();
        self.frames.push_back((lane, payload));
        Ok(())
    }
    /// Replay one frame and release its byte credit.
    pub fn pop_front(&mut self) -> Option<(L, Vec<u8>)> {
        let frame = self.frames.pop_front()?;
        self.bytes -= frame.1.len();
        Some(frame)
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
