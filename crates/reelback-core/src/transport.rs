//! Semantic three-lane Sans-IO transport abstraction, ACK-lane purity, `TransportMux`,
//! and lazy bounded fragment reassembly (ADR-0003).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use reelback_wire::{BitReader, BitWriter, ComponentId, DecodeBudget, DecodeError, EncodeError};

use crate::identity::{EntityKey, PeerId, SessionId};
use crate::timeline::{BeforeFrame, Timestamp};

/// Fixed semantic transport lanes avoiding double-ARQ across QUIC, GNS, WebRTC, and UDP (ADR-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Lane {
    /// Lane 0: unordered, unreliable, no-Nagle fast path for inputs, ACKs, and delta snapshots.
    ///
    /// Out-of-order datagrams MUST NOT be dropped at transport level so rollback `InputHistory`
    /// can fill missing historical frames.
    UnreliableFast = 0,
    /// Lane 1: reliable bulk transfers (full snapshots, `PortableCheckpoint`, replays).
    ///
    /// Unordered delivery is permitted; WebTransport drivers multiplex over 2–4 persistent streams.
    ReliableBulk = 1,
    /// Lane 2: strictly ordered reliable lightweight control and structural updates.
    ReliableOrdered = 2,
}

impl Lane {
    /// Zero-based array index `0..3`.
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Declares which layer owns retransmission for a lane (Zero Double-ARQ Gate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReliabilityOwner {
    /// No retransmission (Lane 0 fast datagrams).
    None,
    /// Underlying protocol owns reliability natively (QUIC, Steam GNS, WebRTC SCTP, TCP/WS).
    Native,
    /// Driver runs software selective ARQ (Raw UDP Lanes 1 & 2 only).
    Software,
}

/// Underlying capability of `Lane::UnreliableFast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreliableCapability {
    /// True unordered datagrams (QUIC Datagram, UDP, GNS UnreliableNoDelay).
    Datagram,
    /// Partial-reliability SCTP (`maxRetransmits = 0`, shares association cwnd).
    PartialReliability,
    /// Reliable TCP stream fallback (`wss://`): core MUST drop `input_redundancy` to `1`.
    ReliableFallback,
    /// Fast lane unavailable.
    Unsupported,
}

/// Underlying capability of `Lane::ReliableBulk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkCapability {
    /// Fixed pool of 2–4 long-lived multiplexed streams (Safari `#317084`-safe WebTransport).
    MultiplexedLongStreams,
    /// Independent per-transfer streams.
    IndependentStreams,
    /// Reliable unordered messages.
    ReliableUnordered,
    /// Reliable ordered lane (e.g. GNS Lane 1 or TCP).
    ReliableOrdered,
}

/// Capabilities reported by a [`TransportDriver`] for an active session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportCapabilities {
    /// Fast-lane delivery semantics.
    pub unreliable: UnreliableCapability,
    /// Bulk-lane delivery semantics.
    pub bulk: BulkCapability,
    /// Per-lane reliability owner `[Fast, Bulk, Ordered]`.
    pub reliability_owner: [ReliabilityOwner; 3],
    /// Maximum logical reliable message size accepted by the driver.
    pub max_reliable_message: usize,
    /// Whether transport payload is authenticated & encrypted on the wire.
    pub encrypted: bool,
    /// Whether the driver supplies native RTT/loss telemetry.
    pub native_telemetry: bool,
}

impl TransportCapabilities {
    /// Clamps rollback input redundancy to `1` automatically on `ReliableFallback` (`wss://`),
    /// preventing TCP congestion meltdown under packet loss (ADR-0003).
    #[inline]
    #[must_use]
    pub const fn effective_input_redundancy(&self, desired: u8) -> u8 {
        match self.unreliable {
            UnreliableCapability::ReliableFallback => 1,
            _ => {
                if desired == 0 {
                    1
                } else {
                    desired
                }
            }
        }
    }

    /// Returns true if no lane runs redundant software ARQ over a native-reliable transport.
    #[inline]
    #[must_use]
    pub const fn obeys_zero_double_arq(&self) -> bool {
        !matches!(self.reliability_owner[0], ReliabilityOwner::Software)
    }
}

/// Dynamic payload limits negotiated or updated when path MTU changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadLimits {
    /// Maximum application payload accepted on `Lane::UnreliableFast` (after all framing overhead).
    pub max_unreliable_payload: usize,
    /// Maximum single message accepted on `Lane::ReliableBulk` / `Lane::ReliableOrdered`.
    pub max_reliable_message: usize,
    /// Preferred bulk chunk size for fair interleaving.
    pub preferred_bulk_chunk: usize,
    /// Monotonically incremented whenever limits change.
    pub revision: u32,
}

impl Default for PayloadLimits {
    fn default() -> Self {
        Self {
            max_unreliable_payload: 1150,
            max_reliable_message: 256 * 1024,
            preferred_bulk_chunk: 8 * 1024,
            revision: 0,
        }
    }
}

/// Per-lane queue and retransmission counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LaneTelemetry {
    /// Messages currently buffered inside the driver.
    pub queued_messages: usize,
    /// Bytes currently buffered inside the driver.
    pub queued_bytes: usize,
    /// Unacknowledged bytes in flight, if observable.
    pub unacked_bytes: Option<usize>,
    /// Cumulative software-layer retransmissions (must stay `0` for smart transports).
    pub software_retransmits: u64,
}

/// Aggregated per-session telemetry including `max_consecutive_lost_run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransportTelemetry {
    /// Timestamp when this sample was captured.
    pub sampled_at: Timestamp,
    /// Smoothed round-trip time in microseconds.
    pub smoothed_rtt_us: Option<u64>,
    /// Jitter estimate in microseconds.
    pub jitter_us: Option<u64>,
    /// Packet loss in parts-per-million (`1_000_000` = 100%).
    pub packet_loss_ppm: Option<u32>,
    /// Longest consecutive lost packet run in the recent telemetry window.
    pub max_consecutive_lost_run: u16,
    /// Cumulative transmitted payload bytes.
    pub tx_bytes: u64,
    /// Cumulative received payload bytes.
    pub rx_bytes: u64,
    /// Packets proactively dropped by backpressure (e.g., stale state snapshots on `wss://`).
    pub application_drops: u64,
    /// Current congestion-controller estimated send bandwidth in bits per second, if available.
    pub estimated_bandwidth_bps: Option<u64>,
    /// Recently confirmed receiver-acked goodput in bits per second (`yojimbo`-style feedback).
    pub acked_bandwidth_bps: Option<u64>,
    /// Estimated bottleneck queueing delay above baseline `min_rtt` in microseconds.
    pub queue_delay_us: Option<u64>,
    /// Per-lane counters `[Fast, Bulk, Ordered]`.
    pub lanes: [LaneTelemetry; 3],
}

/// Compact sliding-window tracker for `Longest Consecutive Lost Packet Run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LostRunTracker {
    window: u64,
    filled: u8,
    current_run: u16,
    max_run: u16,
}

impl Default for LostRunTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LostRunTracker {
    /// Creates an empty tracker covering a 64-packet sliding window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            window: 0,
            filled: 0,
            current_run: 0,
            max_run: 0,
        }
    }

    /// Records whether the latest observed packet was delivered (`true`) or lost (`false`).
    pub fn observe(&mut self, delivered: bool) {
        self.window = (self.window << 1) | u64::from(!delivered);
        if self.filled < 64 {
            self.filled += 1;
        }
        if delivered {
            self.current_run = 0;
        } else {
            self.current_run = self.current_run.saturating_add(1);
        }
        self.max_run = Self::compute_max_run(self.window, self.filled);
    }

    /// Longest consecutive lost-packet streak within the recent 64-packet window.
    #[inline]
    #[must_use]
    pub const fn max_consecutive_lost_run(&self) -> u16 {
        self.max_run
    }

    /// Current active consecutive loss streak.
    #[inline]
    #[must_use]
    pub const fn current_lost_run(&self) -> u16 {
        self.current_run
    }

    const fn compute_max_run(mut bits: u64, filled: u8) -> u16 {
        let mut best = 0u16;
        let mut cur = 0u16;
        let mut i = 0u8;
        while i < filled {
            if (bits & 1) != 0 {
                cur += 1;
                if cur > best {
                    best = cur;
                }
            } else {
                cur = 0;
            }
            bits >>= 1;
            i += 1;
        }
        best
    }
}

/// Outbound semantic message submitted to a [`TransportDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMessage {
    /// Semantic delivery lane.
    pub lane: Lane,
    /// Encoded payload bytes.
    pub payload: Vec<u8>,
    /// Optional expiration deadline for time-sensitive `UnreliableFast` payloads.
    pub deadline: Option<Timestamp>,
    /// Marks replaceable state snapshots that `ReliableFallback` (`wss://`) may safely drop under
    /// `bufferedAmount` backpressure without ever dropping player inputs or Lane 2 updates.
    pub is_replaceable_snapshot: bool,
}

impl OutboundMessage {
    /// The deadline is inclusive. A message without a deadline never expires.
    #[inline]
    #[must_use]
    pub const fn is_expired(&self, now: Timestamp) -> bool {
        match self.deadline {
            Some(dl) => now.as_micros() > dl.as_micros(),
            None => false,
        }
    }

    /// Constructs an unreliable fast input/control message (never dropped as a replaceable snapshot).
    #[must_use]
    pub fn fast_input(payload: Vec<u8>, deadline: Option<Timestamp>) -> Self {
        Self {
            lane: Lane::UnreliableFast,
            payload,
            deadline,
            is_replaceable_snapshot: false,
        }
    }

    /// Constructs a replaceable unreliable state snapshot message.
    #[must_use]
    pub fn fast_snapshot(payload: Vec<u8>, deadline: Option<Timestamp>) -> Self {
        Self {
            lane: Lane::UnreliableFast,
            payload,
            deadline,
            is_replaceable_snapshot: true,
        }
    }

    /// Constructs a `Lane::ReliableBulk` message.
    #[must_use]
    pub fn reliable_bulk(payload: Vec<u8>) -> Self {
        Self {
            lane: Lane::ReliableBulk,
            payload,
            deadline: None,
            is_replaceable_snapshot: false,
        }
    }

    /// Constructs a `Lane::ReliableOrdered` structural/control message.
    #[must_use]
    pub fn reliable_ordered(payload: Vec<u8>) -> Self {
        Self {
            lane: Lane::ReliableOrdered,
            payload,
            deadline: None,
            is_replaceable_snapshot: false,
        }
    }
}

/// Semantic ACK messages statically restricted to `Lane::UnreliableFast` (ADR-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastAckMessage {
    /// Mode A input receipt acknowledgment driving gap-repair liveness.
    InputAck {
        /// Active membership epoch.
        membership_epoch: u32,
        /// Highest contiguous received input frame (`None` if none yet).
        contiguous_through: Option<BeforeFrame>,
        /// Selective bitmap for frames `[contiguous + 1 ..= contiguous + 64]`.
        selective_bitmap: u64,
    },
    /// Mode B materialized state batch acknowledgment advancing peer baselines.
    StateAck {
        /// Monotonic batch identifier.
        batch_id: u32,
        /// Optional applied record mask (`u64::MAX` = all live records committed).
        applied_mask: u64,
    },
    /// Client notification that a referenced baseline was evicted locally and needs `Full`.
    BaselineMissing {
        /// Missing entity identity.
        entity: EntityKey,
        /// Missing component identifier.
        component: ComponentId,
    },
}

impl FastAckMessage {
    /// Encodes this ACK directly into a caller-provided slice without heap allocation.
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = BitWriter::new(dst);
        match *self {
            Self::InputAck {
                membership_epoch,
                contiguous_through,
                selective_bitmap,
            } => {
                w.write_bits(0, 2)?;
                w.write_bits(membership_epoch, 32)?;
                w.write_bool(contiguous_through.is_some())?;
                if let Some(f) = contiguous_through {
                    w.write_bits_u64(f.get(), 64)?;
                }
                w.write_bits_u64(selective_bitmap, 64)?;
            }
            Self::StateAck {
                batch_id,
                applied_mask,
            } => {
                w.write_bits(1, 2)?;
                w.write_bits(batch_id, 32)?;
                w.write_bits_u64(applied_mask, 64)?;
            }
            Self::BaselineMissing { entity, component } => {
                w.write_bits(2, 2)?;
                w.write_bits_u64(entity.network_id.get(), 64)?;
                w.write_bits(entity.spawn_incarnation, 32)?;
                w.write_bits_u64(component.0, 64)?;
            }
        }
        w.finish()
    }

    /// Encodes and wraps this ACK exclusively into a `Lane::UnreliableFast` message.
    ///
    /// Guarantees by construction that ACK traffic never pollutes `Lane::ReliableOrdered`.
    pub fn into_fast_message(self) -> Result<OutboundMessage, EncodeError> {
        let mut buf = [0u8; 32];
        let len = self.encode_into(&mut buf)?;
        let payload = buf.get(..len).ok_or(EncodeError::BufferFull)?.to_vec();
        Ok(OutboundMessage {
            lane: Lane::UnreliableFast,
            payload,
            deadline: None,
            is_replaceable_snapshot: false,
        })
    }

    /// Decodes a [`FastAckMessage`] from a `Lane::UnreliableFast` payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = BitReader::new(bytes);
        let tag = r.read_bits(2)?;
        let msg = match tag {
            0 => {
                let membership_epoch = r.read_bits(32)?;
                let has_contig = r.read_bool()?;
                let contiguous_through = if has_contig {
                    Some(BeforeFrame(r.read_bits_u64(64)?))
                } else {
                    None
                };
                let selective_bitmap = r.read_bits_u64(64)?;
                Self::InputAck {
                    membership_epoch,
                    contiguous_through,
                    selective_bitmap,
                }
            }
            1 => {
                let batch_id = r.read_bits(32)?;
                let applied_mask = r.read_bits_u64(64)?;
                Self::StateAck {
                    batch_id,
                    applied_mask,
                }
            }
            2 => {
                let raw_id = r.read_bits_u64(64)?;
                let net_id = crate::identity::NetworkEntityId::new(raw_id)
                    .ok_or(DecodeError::ValueOutOfRange)?;
                let spawn_incarnation = r.read_bits(32)?;
                let component = ComponentId(r.read_bits_u64(64)?);
                Self::BaselineMissing {
                    entity: EntityKey::new(net_id, spawn_incarnation),
                    component,
                }
            }
            _ => return Err(DecodeError::ValueOutOfRange),
        };
        r.finish()?;
        Ok(msg)
    }
}

/// Inbound message delivered by a [`TransportDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundMessage {
    /// Sender session handle.
    pub session: SessionId,
    /// Semantic lane on which the message arrived.
    pub lane: Lane,
    /// Monotonic timestamp when the driver received this payload.
    pub received_at: Timestamp,
    /// Raw payload bytes.
    pub payload: Vec<u8>,
}

/// Explicit reason a [`TransportDriver::try_send`] refused to take ownership of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// Bounded driver queue or underlying SCTP/GNS/QUIC buffer is full.
    WouldBlock,
    /// Target session is not currently connected.
    NotConnected,
    /// Driver does not support the requested semantic lane.
    UnsupportedLane,
    /// Payload exceeds the current dynamic lane limit.
    TooLarge {
        /// Attempted payload size in bytes.
        actual: usize,
        /// Current permitted maximum in bytes.
        maximum: usize,
    },
    /// Session or driver is closed.
    Closed,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WouldBlock => f.write_str("transport send queue full (would block)"),
            Self::NotConnected => f.write_str("session not connected"),
            Self::UnsupportedLane => f.write_str("unsupported semantic lane"),
            Self::TooLarge { actual, maximum } => {
                write!(f, "payload too large ({actual} > {maximum} bytes)")
            }
            Self::Closed => f.write_str("transport closed"),
        }
    }
}

/// Ownership-preserving rejection returned from [`TransportDriver::try_send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedMessage {
    /// Original outbound message returned to caller for retry or drop.
    pub message: OutboundMessage,
    /// Typed rejection cause.
    pub error: SendError,
}

/// Structured disconnect reason surfaced by transport drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// Clean local shutdown.
    LocalClose(u16),
    /// Peer initiated close.
    RemoteClose(u16),
    /// Handshake or authentication rejected.
    AuthRejected(u16),
    /// Idle or keepalive timeout.
    TimedOut,
    /// Underlying protocol or I/O error.
    TransportFault(u16),
}

/// Polling budget bounding per-frame event processing work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollBudget {
    /// Maximum transport events emitted in one `poll()` call.
    pub max_events: usize,
    /// Maximum cumulative inbound payload bytes emitted in one `poll()` call.
    pub max_bytes: usize,
}

impl Default for PollBudget {
    fn default() -> Self {
        Self {
            max_events: 256,
            max_bytes: 512 * 1024,
        }
    }
}

/// Summary returned by [`TransportDriver::poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[must_use]
pub struct PollOutcome {
    /// Earliest future timestamp when the driver needs to be polled again.
    pub next_wakeup: Option<Timestamp>,
    /// True if more queued events remain beyond `PollBudget`.
    pub has_pending_work: bool,
    /// Minimum [`PollBudget::max_bytes`] required when a queued payload event exceeded the
    /// caller's byte budget and could not fit even as the sole event of the poll.
    pub blocked_event_min_bytes: Option<usize>,
}

impl PollOutcome {
    /// Merges another driver/subsystem poll outcome into `self` (taking earliest wakeup, logical
    /// OR of pending work, and smallest blocked byte requirement).
    pub fn merge(&mut self, other: Self) {
        if other.has_pending_work {
            self.has_pending_work = true;
        }
        if let Some(w) = other.next_wakeup {
            self.next_wakeup = Some(match self.next_wakeup {
                Some(cur) if cur < w => cur,
                _ => w,
            });
        }
        if let Some(min_b) = other.blocked_event_min_bytes {
            self.blocked_event_min_bytes = Some(match self.blocked_event_min_bytes {
                Some(cur) if cur < min_b => cur,
                _ => min_b,
            });
        }
    }
}

/// Decision returned by [`PollBudgetTracker::try_consume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollBudgetDecision {
    /// Event fits within `max_events` and `max_bytes` and has been charged to the tracker.
    Accept,
    /// `max_events` reached; stop emitting further events in this poll.
    EventsExhausted,
    /// Payload fits in a fresh poll (`event_bytes <= max_bytes`) but exceeds remaining bytes in
    /// the current poll; defer to the next poll.
    BytesExhausted,
    /// Single payload strictly exceeds `budget.max_bytes`; caller must raise `max_bytes` to drain.
    OversizedForBudget {
        /// Exact byte size of the blocked event.
        min_bytes: usize,
    },
}

/// Shared strict [`PollBudget`] enforcer used across all [`TransportDriver`] implementations and
/// [`TransportMux`], ensuring 0-byte control events are never starved by `max_bytes` while
/// strictly honoring cumulative payload byte caps and surfacing oversized blockers cleanly.
#[derive(Debug, Clone, Copy)]
pub struct PollBudgetTracker {
    budget: PollBudget,
    emitted_events: usize,
    emitted_bytes: usize,
    blocked_event_min_bytes: Option<usize>,
}

impl PollBudgetTracker {
    /// Creates a fresh tracker for `budget`.
    #[must_use]
    pub const fn new(budget: PollBudget) -> Self {
        Self {
            budget,
            emitted_events: 0,
            emitted_bytes: 0,
            blocked_event_min_bytes: None,
        }
    }

    /// Evaluates whether an event carrying `event_bytes` payload bytes fits in the remaining
    /// budget, charging it immediately upon [`PollBudgetDecision::Accept`].
    pub fn try_consume(&mut self, event_bytes: usize) -> PollBudgetDecision {
        if self.emitted_events >= self.budget.max_events {
            return PollBudgetDecision::EventsExhausted;
        }
        if event_bytes > 0 {
            if event_bytes > self.budget.max_bytes {
                self.record_blocked(event_bytes);
                return PollBudgetDecision::OversizedForBudget {
                    min_bytes: event_bytes,
                };
            }
            if self.emitted_bytes.saturating_add(event_bytes) > self.budget.max_bytes {
                return PollBudgetDecision::BytesExhausted;
            }
        }
        self.emitted_events = self.emitted_events.saturating_add(1);
        self.emitted_bytes = self.emitted_bytes.saturating_add(event_bytes);
        PollBudgetDecision::Accept
    }

    /// Charges an already-emitted event (e.g., emitted by a child driver under [`TransportMux`]).
    pub fn record_emitted(&mut self, event_bytes: usize) {
        self.emitted_events = self.emitted_events.saturating_add(1);
        self.emitted_bytes = self.emitted_bytes.saturating_add(event_bytes);
    }

    /// Records the minimum byte size of an oversized blocked payload event.
    pub fn record_blocked(&mut self, min_bytes: usize) {
        self.blocked_event_min_bytes = Some(match self.blocked_event_min_bytes {
            Some(cur) if cur < min_bytes => cur,
            _ => min_bytes,
        });
    }

    /// Returns `true` when `max_events` has been reached.
    #[inline]
    #[must_use]
    pub const fn events_exhausted(&self) -> bool {
        self.emitted_events >= self.budget.max_events
    }

    /// Remaining event and byte budget for downstream child drivers.
    #[inline]
    #[must_use]
    pub const fn remaining(&self) -> PollBudget {
        PollBudget {
            max_events: self.budget.max_events.saturating_sub(self.emitted_events),
            max_bytes: self.budget.max_bytes.saturating_sub(self.emitted_bytes),
        }
    }

    /// Smallest single-event byte requirement that exceeded `budget.max_bytes`, if any.
    #[inline]
    #[must_use]
    pub const fn blocked_event_min_bytes(&self) -> Option<usize> {
        self.blocked_event_min_bytes
    }

    /// Total events emitted so far in this poll.
    #[inline]
    #[must_use]
    pub const fn emitted_events(&self) -> usize {
        self.emitted_events
    }
}

/// Wrap-safe generational [`SessionId`] allocator incrementing `generation` only when `index`
/// wraps back to `1`, preventing `index` and `generation` from co-wrapping every `2^32` sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdAllocator {
    next_index: u32,
    generation: u32,
}

impl Default for SessionIdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionIdAllocator {
    /// Creates an allocator starting at `(index = 1, generation = 1)`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_index: 1,
            generation: 1,
        }
    }

    /// Creates an allocator starting at custom non-zero `(next_index, generation)` (useful for
    /// wraparound tests).
    #[must_use]
    pub const fn with_start(next_index: u32, generation: u32) -> Self {
        Self {
            next_index: if next_index == 0 { 1 } else { next_index },
            generation: if generation == 0 { 1 } else { generation },
        }
    }

    /// Allocates the next non-zero [`SessionId`], advancing `generation` whenever `index` wraps.
    pub fn alloc(&mut self) -> SessionId {
        let idx = self.next_index.max(1);
        let gen_val = self.generation.max(1);
        let next = idx.wrapping_add(1).max(1);
        self.next_index = next;
        if next == 1 {
            self.generation = gen_val.wrapping_add(1).max(1);
        }
        SessionId::new(idx, gen_val)
    }

    /// Allocates the next non-zero [`SessionId`] whose `index` is not currently active according
    /// to `is_slot_occupied`, returning `None` only if all `u32::MAX` slots are simultaneously live.
    pub fn alloc_unused(
        &mut self,
        mut is_slot_occupied: impl FnMut(u32) -> bool,
    ) -> Option<SessionId> {
        let start_idx = self.next_index.max(1);
        loop {
            let candidate = self.alloc();
            if !is_slot_occupied(candidate.index) {
                return Some(candidate);
            }
            if self.next_index == start_idx {
                return None;
            }
        }
    }
}

impl TransportEvent {
    /// Returns the [`SessionId`] associated with this event.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        match self {
            Self::Connecting { session, .. }
            | Self::Connected { session, .. }
            | Self::PayloadLimitsChanged { session, .. }
            | Self::Disconnected { session, .. } => *session,
            Self::Message(msg) => msg.session,
        }
    }

    /// Canonical [`PollBudget::max_bytes`] cost for this event (`payload.len()` for messages,
    /// `auth_payload.len()` for `Connecting`, and `0` for fixed-size control events).
    #[inline]
    #[must_use]
    pub fn budget_bytes(&self) -> usize {
        match self {
            Self::Connecting { auth_payload, .. } => auth_payload.len(),
            Self::Message(msg) => msg.payload.len(),
            Self::Connected { .. }
            | Self::PayloadLimitsChanged { .. }
            | Self::Disconnected { .. } => 0,
        }
    }
}

/// Drains queued events under a strict [`PollBudget`] while preserving per-session FIFO order.
///
/// Once any event for a session is deferred (`BytesExhausted` or `OversizedForBudget`), all
/// subsequent queued events for that same session are fenced and left in place while smaller
/// events belonging to sibling sessions continue to drain fairly without head-of-line starvation.
pub fn drain_session_fenced_events<Q>(
    queue: &mut VecDeque<Q>,
    budget: PollBudget,
    mut session_of: impl FnMut(&Q) -> SessionId,
    mut bytes_of: impl FnMut(&Q) -> usize,
    mut on_emit: impl FnMut(Q),
) -> PollOutcome {
    let mut tracker = PollBudgetTracker::new(budget);
    let mut blocked_sessions: BTreeSet<SessionId> = BTreeSet::new();
    let count = queue.len();
    let mut stop_remaining = false;

    for _ in 0..count {
        let Some(item) = queue.pop_front() else {
            break;
        };
        if stop_remaining {
            queue.push_back(item);
            continue;
        }
        let sid = session_of(&item);
        if blocked_sessions.contains(&sid) {
            queue.push_back(item);
            continue;
        }
        match tracker.try_consume(bytes_of(&item)) {
            PollBudgetDecision::Accept => on_emit(item),
            PollBudgetDecision::EventsExhausted => {
                queue.push_back(item);
                stop_remaining = true;
            }
            PollBudgetDecision::BytesExhausted | PollBudgetDecision::OversizedForBudget { .. } => {
                blocked_sessions.insert(sid);
                queue.push_back(item);
            }
        }
    }

    PollOutcome {
        next_wakeup: None,
        has_pending_work: !queue.is_empty(),
        blocked_event_min_bytes: tracker.blocked_event_min_bytes(),
    }
}

/// Event emitted by a [`TransportDriver`] during `poll()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportEvent {
    /// Incoming connection presenting opaque authentication payload for [`AuthHook`].
    Connecting {
        /// Candidate session handle.
        session: SessionId,
        /// Opaque authentication payload (Steam ticket, EOS token, JWT, etc.).
        auth_payload: Vec<u8>,
    },
    /// Session finished handshake and is ready for traffic.
    Connected {
        /// Active session handle.
        session: SessionId,
        /// Optional authenticated [`PeerId`] assigned by the transport's [`AuthHook`] on server
        /// sessions (`None` for client-side sessions or unauthenticated simulated links).
        peer_id: Option<PeerId>,
        /// Negotiated transport capabilities.
        capabilities: TransportCapabilities,
        /// Initial dynamic payload limits.
        limits: PayloadLimits,
    },
    /// Dynamic path MTU or payload limits changed mid-session.
    PayloadLimitsChanged {
        /// Target session handle.
        session: SessionId,
        /// Updated limits with bumped `revision`.
        limits: PayloadLimits,
    },
    /// Inbound semantic message ready for consumption.
    Message(InboundMessage),
    /// Session disconnected.
    Disconnected {
        /// Closed session handle.
        session: SessionId,
        /// Disconnect cause.
        reason: DisconnectReason,
    },
}

/// Sans-IO semantic transport driver trait (ADR-0003).
///
/// Intentionally omits `Send + Sync` so browser Wasm `!Send` JS objects implement it directly.
pub trait TransportDriver {
    /// Non-blocking poll advancing internal timers/I/O and pushing events up to `budget`.
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome;

    /// Attempts to enqueue `message` on `session`, returning ownership on rejection.
    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage>;

    /// Returns capabilities for `session`, if connected.
    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities>;

    /// Returns current dynamic payload limits for `session`, if connected.
    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits>;

    /// Returns latest telemetry snapshot for `session`, if available.
    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry>;

    /// Flushes queued outbound messages at `now`.
    fn flush(&mut self, now: Timestamp);

    /// Initiates session disconnect with `reason`.
    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason);
}

/// Extension slot for opaque handshake ticket validation (Steam, EOS, JWT, custom).
pub trait AuthHook {
    /// Validates `auth_payload` and assigns an authenticated [`PeerId`], or rejects with a code.
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16>;
}

/// Permissive development [`AuthHook`] assigning sequential `PeerId`s starting at `1`.
#[derive(Debug, Clone, Copy)]
pub struct SequentialAuthHook {
    next_peer: u32,
}

impl Default for SequentialAuthHook {
    fn default() -> Self {
        Self { next_peer: 1 }
    }
}

impl AuthHook for SequentialAuthHook {
    fn authenticate(&mut self, _auth_payload: &[u8]) -> Result<PeerId, u16> {
        let id = self.next_peer;
        self.next_peer = self.next_peer.checked_add(1).ok_or(1u16)?;
        Ok(PeerId(id))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MuxRoute {
    driver_idx: usize,
    local_session: SessionId,
    mux_generation: u32,
}

#[cfg(target_has_atomic = "ptr")]
type MuxIdentity = usize;
#[cfg(not(target_has_atomic = "ptr"))]
type MuxIdentity = alloc::rc::Rc<()>;

#[cfg(target_has_atomic = "ptr")]
fn new_mux_identity() -> MuxIdentity {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[cfg(not(target_has_atomic = "ptr"))]
fn new_mux_identity() -> MuxIdentity {
    // Keys keep the token alive, so even a dropped mux cannot alias a later one.
    alloc::rc::Rc::new(())
}

/// Driver handle scoped to the originating multiplexer.
/// Clone the key for repeated use on targets without pointer-width atomics.
#[derive(Debug)]
pub struct DriverKey<D> {
    mux: MuxIdentity,
    index: usize,
    marker: core::marker::PhantomData<fn() -> D>,
}
#[cfg(target_has_atomic = "ptr")]
impl<D> Copy for DriverKey<D> {}
impl<D> Clone for DriverKey<D> {
    #[cfg(target_has_atomic = "ptr")]
    fn clone(&self) -> Self {
        *self
    }
    #[cfg(not(target_has_atomic = "ptr"))]
    fn clone(&self) -> Self {
        Self {
            mux: self.mux.clone(),
            index: self.index,
            marker: core::marker::PhantomData,
        }
    }
}
trait TypedDriver: TransportDriver + core::any::Any {}
impl<D: TransportDriver + 'static> TypedDriver for D {}
enum Mounted {
    Legacy(Box<dyn TransportDriver>),
    Typed(Box<dyn TypedDriver>),
}
impl core::ops::Deref for Mounted {
    type Target = dyn TransportDriver;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Legacy(d) => d.as_ref(),
            Self::Typed(d) => d.as_ref(),
        }
    }
}
impl core::ops::DerefMut for Mounted {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Legacy(d) => d.as_mut(),
            Self::Typed(d) => d.as_mut(),
        }
    }
}
/// Multiplexes heterogeneous [`TransportDriver`] instances (e.g., Memory + WebTransport + Steam)
/// into one unified generational [`SessionId`] namespace (ADR-0003).
#[derive(Default)]
pub struct TransportMux {
    identity: Option<MuxIdentity>,
    drivers: Vec<Mounted>,
    routes: BTreeMap<u32, MuxRoute>,
    reverse: BTreeMap<(usize, SessionId), SessionId>,
    id_alloc: SessionIdAllocator,
    poll_cursor: usize,
    poll_scratch: Vec<TransportEvent>,
}

impl TransportMux {
    /// Creates an empty multiplexer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            identity: None,
            drivers: Vec::new(),
            routes: BTreeMap::new(),
            reverse: BTreeMap::new(),
            id_alloc: SessionIdAllocator::new(),
            poll_cursor: 0,
            poll_scratch: Vec::new(),
        }
    }

    /// Mounts a driver and retains its concrete type for later host access.
    pub fn mount<D: TransportDriver + 'static>(&mut self, driver: D) -> DriverKey<D> {
        let identity = self.identity.get_or_insert_with(new_mux_identity);
        let index = self.drivers.len();
        self.drivers.push(Mounted::Typed(Box::new(driver)));
        DriverKey {
            #[cfg(target_has_atomic = "ptr")]
            mux: *identity,
            #[cfg(not(target_has_atomic = "ptr"))]
            mux: alloc::rc::Rc::clone(identity),
            index,
            marker: core::marker::PhantomData,
        }
    }
    fn owns_key<D>(&self, key: &DriverKey<D>) -> bool {
        let Some(identity) = &self.identity else {
            return false;
        };
        #[cfg(target_has_atomic = "ptr")]
        {
            *identity == key.mux
        }
        #[cfg(not(target_has_atomic = "ptr"))]
        {
            alloc::rc::Rc::ptr_eq(identity, &key.mux)
        }
    }

    /// Resolves a handle issued by this mux.
    #[must_use]
    pub fn driver_ref<D: 'static>(&self, key: DriverKey<D>) -> Option<&D> {
        if !self.owns_key(&key) {
            return None;
        }
        let Mounted::Typed(driver) = self.drivers.get(key.index)? else {
            return None;
        };
        (driver.as_ref() as &dyn core::any::Any).downcast_ref()
    }
    /// Mutably borrows a mounted driver without invalidating its routes.
    pub fn driver_mut<D: 'static>(&mut self, key: DriverKey<D>) -> Option<&mut D> {
        if !self.owns_key(&key) {
            return None;
        }
        let Mounted::Typed(driver) = self.drivers.get_mut(key.index)? else {
            return None;
        };
        (driver.as_mut() as &mut dyn core::any::Any).downcast_mut()
    }
    /// Registers a transport driver and returns its driver index.
    pub fn add_driver(&mut self, driver: Box<dyn TransportDriver>) -> usize {
        let idx = self.drivers.len();
        self.drivers.push(Mounted::Legacy(driver));
        idx
    }

    /// Binds an outbound route before connection so an early disconnect reaches the host.
    /// Returns None for a foreign key or a driver of the wrong type.
    pub fn register_outbound_session_for<D: TransportDriver + 'static>(
        &mut self,
        key: DriverKey<D>,
        local_session: SessionId,
    ) -> Option<SessionId> {
        let index = key.index;
        self.driver_ref(key)?;
        Some(self.get_or_bind_route(index, local_session))
    }

    /// Pre-registers an outbound client session handle on `driver_idx` so pre-connect failures
    /// (e.g., `Disconnected { reason: AuthRejected(..) | TimedOut }`) propagate through
    /// [`TransportMux::poll`] with a stable mux [`SessionId`].
    pub fn register_outbound_session(
        &mut self,
        driver_idx: usize,
        local_session: SessionId,
    ) -> SessionId {
        self.get_or_bind_route(driver_idx, local_session)
    }

    /// Polls all mounted drivers in round-robin order so busy drivers never starve sibling drivers,
    /// translating driver-local session handles into mux `SessionId`s while preserving 0-byte
    /// control event progress even when `remaining.max_bytes == 0`.
    pub fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let driver_count = self.drivers.len();
        if driver_count == 0 {
            return PollOutcome::default();
        }
        let mut combined = PollOutcome::default();
        let mut tracker = PollBudgetTracker::new(budget);
        let mut scratch = core::mem::take(&mut self.poll_scratch);
        let start = self.poll_cursor % driver_count;
        self.poll_cursor = (start + 1) % driver_count;

        for offset in 0..driver_count {
            let driver_idx = (start + offset) % driver_count;
            if tracker.events_exhausted() {
                combined.has_pending_work = true;
                break;
            }
            let remaining = tracker.remaining();
            scratch.clear();
            let Some(driver) = self.drivers.get_mut(driver_idx) else {
                continue;
            };
            let mut outcome = driver.poll(now, &mut scratch, remaining);
            // Only report `blocked_event_min_bytes` when the blocked event strictly exceeds the
            // caller's full `budget.max_bytes` (not merely the shrunken per-driver remainder).
            outcome.blocked_event_min_bytes = outcome
                .blocked_event_min_bytes
                .filter(|&b| b > budget.max_bytes);
            combined.merge(outcome);

            for ev in scratch.drain(..) {
                match ev {
                    TransportEvent::Connecting {
                        session,
                        auth_payload,
                    } => {
                        let len = auth_payload.len();
                        let mux_id = self.get_or_bind_route(driver_idx, session);
                        tracker.record_emitted(len);
                        events.push(TransportEvent::Connecting {
                            session: mux_id,
                            auth_payload,
                        });
                    }
                    TransportEvent::Connected {
                        session,
                        peer_id,
                        capabilities,
                        limits,
                    } => {
                        let mux_id = self.get_or_bind_route(driver_idx, session);
                        tracker.record_emitted(0);
                        events.push(TransportEvent::Connected {
                            session: mux_id,
                            peer_id,
                            capabilities,
                            limits,
                        });
                    }
                    TransportEvent::PayloadLimitsChanged { session, limits } => {
                        if let Some(&mux_id) = self.reverse.get(&(driver_idx, session)) {
                            tracker.record_emitted(0);
                            events.push(TransportEvent::PayloadLimitsChanged {
                                session: mux_id,
                                limits,
                            });
                        }
                    }
                    TransportEvent::Message(mut msg) => {
                        if let Some(&mux_id) = self.reverse.get(&(driver_idx, msg.session)) {
                            tracker.record_emitted(msg.payload.len());
                            msg.session = mux_id;
                            events.push(TransportEvent::Message(msg));
                        }
                    }
                    TransportEvent::Disconnected { session, reason } => {
                        if let Some(mux_id) = self.reverse.remove(&(driver_idx, session)) {
                            self.routes.remove(&mux_id.index);
                            tracker.record_emitted(0);
                            events.push(TransportEvent::Disconnected {
                                session: mux_id,
                                reason,
                            });
                        }
                    }
                }
            }
        }

        self.poll_scratch = scratch;
        combined
    }

    /// Routes an outbound message to the driver owning `session`.
    pub fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        let Some(&route) = self.routes.get(&session.index) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        if route.mux_generation != session.generation {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        let Some(driver) = self.drivers.get_mut(route.driver_idx) else {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        };
        driver.try_send(route.local_session, message)
    }

    /// Looks up dynamic payload limits for a muxed session.
    #[must_use]
    pub fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        let route = self.routes.get(&session.index)?;
        if route.mux_generation != session.generation {
            return None;
        }
        self.drivers
            .get(route.driver_idx)?
            .payload_limits(route.local_session)
    }

    /// Looks up transport capabilities for a muxed session.
    #[must_use]
    pub fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        let route = self.routes.get(&session.index)?;
        if route.mux_generation != session.generation {
            return None;
        }
        self.drivers
            .get(route.driver_idx)?
            .capabilities(route.local_session)
    }

    /// Looks up telemetry for a muxed session.
    #[must_use]
    pub fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        let route = self.routes.get(&session.index)?;
        if route.mux_generation != session.generation {
            return None;
        }
        self.drivers
            .get(route.driver_idx)?
            .telemetry(route.local_session)
    }

    /// Flushes all mounted drivers.
    pub fn flush(&mut self, now: Timestamp) {
        for d in &mut self.drivers {
            d.flush(now);
        }
    }

    /// Disconnects a muxed session.
    pub fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if let Some(&route) = self.routes.get(&session.index)
            && route.mux_generation == session.generation
            && let Some(driver) = self.drivers.get_mut(route.driver_idx)
        {
            driver.disconnect(route.local_session, reason);
        }
    }

    fn get_or_bind_route(&mut self, driver_idx: usize, local_session: SessionId) -> SessionId {
        if let Some(&existing) = self.reverse.get(&(driver_idx, local_session)) {
            return existing;
        }
        // Probe for an unused slot index so `u32` wraparound never overwrites an active session
        // and `generation` advances independently across index wraparound.
        let routes = &self.routes;
        let mux_id = self
            .id_alloc
            .alloc_unused(|idx| routes.contains_key(&idx))
            .unwrap_or_else(|| self.id_alloc.alloc());
        self.routes.insert(
            mux_id.index,
            MuxRoute {
                driver_idx,
                local_session,
                mux_generation: mux_id.generation,
            },
        );
        self.reverse.insert((driver_idx, local_session), mux_id);
        mux_id
    }
}

impl TransportDriver for TransportMux {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        TransportMux::poll(self, now, events, budget)
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        TransportMux::try_send(self, session, message)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        TransportMux::capabilities(self, session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        TransportMux::payload_limits(self, session)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        TransportMux::telemetry(self, session)
    }

    fn flush(&mut self, now: Timestamp) {
        TransportMux::flush(self, now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        TransportMux::disconnect(self, session, reason);
    }
}

/// Conservative per-transfer metadata overhead billed to prevent 1-byte chunk OOM amplification.
const FRAGMENT_ENTRY_OVERHEAD_BYTES: usize = 128;
/// Conservative per-chunk metadata overhead billed alongside raw chunk bytes.
const FRAGMENT_PART_OVERHEAD_BYTES: usize = 64;
/// Hard cap on simultaneous incomplete transfers per peer.
const MAX_PENDING_TRANSFERS_PER_PEER: usize = 64;
/// Hard cap on recently-completed transfer IDs retained per peer for UDP duplicate suppression.
const MAX_COMPLETED_IDS_PER_PEER: usize = 256;
/// Maximum blackhole path-MTU re-fragmentation upgrades permitted per in-flight bulk transfer.
const MAX_FRAGMENT_REFRAGMENTS: u8 = 3;

/// Lazy-chunked fragment reassembly pool defending against 1st-fragment and metadata OOM amplification (ADR-0003).
///
/// Unlike pre-allocating `num_fragments * fragment_size` on fragment 0, this pool allocates ONLY
/// for chunks that actually arrive, bills both payload and metadata overhead against strict
/// per-peer and global caps, and suppresses duplicated delivery of completed transfers.
#[derive(Debug, Default)]
pub struct LazyFragmentPool {
    budget: DecodeBudget,
    ttl_us: u64,
    global_payload_bytes: usize,
    global_accounted_bytes: usize,
    peer_payload_bytes: BTreeMap<SessionId, usize>,
    peer_accounted_bytes: BTreeMap<SessionId, usize>,
    peer_transfer_counts: BTreeMap<SessionId, usize>,
    entries: BTreeMap<(SessionId, u32), FragmentEntry>,
    completed_ids: BTreeMap<(SessionId, u32), Timestamp>,
    completed_order: BTreeMap<SessionId, VecDeque<(u32, Timestamp)>>,
}

#[derive(Debug)]
struct FragmentEntry {
    part_count: u16,
    declared_total_bytes: usize,
    received_bytes: usize,
    accounted_bytes: usize,
    refragment_count: u8,
    created_at: Timestamp,
    parts: BTreeMap<u16, Vec<u8>>,
}

/// Framing header describing one chunk submitted to [`LazyFragmentPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentHeader {
    /// Sender-assigned transfer identifier.
    pub transfer_id: u32,
    /// Zero-based fragment index (`0..part_count`).
    pub part_idx: u16,
    /// Total fragments declared for this transfer.
    pub part_count: u16,
    /// Total reassembled payload length in bytes declared by sender.
    pub declared_total_bytes: usize,
}

impl LazyFragmentPool {
    /// Creates a lazy reassembly pool governed by `budget` and fragment entry `ttl_us`.
    #[must_use]
    pub const fn new(budget: DecodeBudget, ttl_us: u64) -> Self {
        Self {
            budget,
            ttl_us,
            global_payload_bytes: 0,
            global_accounted_bytes: 0,
            peer_payload_bytes: BTreeMap::new(),
            peer_accounted_bytes: BTreeMap::new(),
            peer_transfer_counts: BTreeMap::new(),
            entries: BTreeMap::new(),
            completed_ids: BTreeMap::new(),
            completed_order: BTreeMap::new(),
        }
    }

    /// Total unfinished payload bytes currently retained across all peers.
    #[inline]
    #[must_use]
    pub const fn global_bytes(&self) -> usize {
        self.global_payload_bytes
    }

    /// Total unfinished accounted bytes (payload + metadata overhead) retained across all peers.
    #[inline]
    #[must_use]
    pub const fn global_accounted_bytes(&self) -> usize {
        self.global_accounted_bytes
    }

    /// Unfinished payload bytes currently retained for `session`.
    #[inline]
    #[must_use]
    pub fn peer_bytes(&self, session: SessionId) -> usize {
        self.peer_payload_bytes.get(&session).copied().unwrap_or(0)
    }

    /// Unfinished accounted bytes (payload + metadata overhead) retained for `session`.
    #[inline]
    #[must_use]
    pub fn peer_accounted_bytes(&self, session: SessionId) -> usize {
        self.peer_accounted_bytes
            .get(&session)
            .copied()
            .unwrap_or(0)
    }

    /// Records completion of a single-part (`part_count == 1`) transfer so subsequent duplicates
    /// or blackhole-refragmented (`part_count > 1`) retransmissions of the same `(session,
    /// transfer_id)` within the pool TTL are suppressed.
    ///
    /// Returns `true` if this transfer has not been completed within TTL (recording it now and
    /// releasing any stray partial entry), or `false` if it is a duplicate of an already-completed
    /// transfer.
    pub fn try_record_single_part(
        &mut self,
        session: SessionId,
        transfer_id: u32,
        now: Timestamp,
    ) -> bool {
        let key = (session, transfer_id);
        if let Some(&done_at) = self.completed_ids.get(&key) {
            if now.saturating_sub(done_at) < self.ttl_us {
                return false;
            }
            self.completed_ids.remove(&key);
        }
        if let Some(existing) = self.entries.remove(&key) {
            self.release_entry(session, existing.received_bytes, existing.accounted_bytes);
        }
        self.record_completed(session, transfer_id, now);
        true
    }

    /// Inserts one fragment chunk lazily, returning `Ok(Some(reassembled))` once all parts arrive.
    pub fn insert_fragment(
        &mut self,
        session: SessionId,
        header: FragmentHeader,
        chunk: &[u8],
        now: Timestamp,
    ) -> Result<Option<Vec<u8>>, DecodeError> {
        let FragmentHeader {
            transfer_id,
            part_idx,
            part_count,
            declared_total_bytes,
        } = header;
        // Reject impossible counts (`part_count` non-empty chunks require >= `part_count` bytes).
        if part_count == 0
            || part_idx >= part_count
            || declared_total_bytes == 0
            || usize::from(part_count) > declared_total_bytes
            || declared_total_bytes > self.budget.max_reliable_message_bytes
            || chunk.is_empty()
            || chunk.len() > declared_total_bytes
        {
            return Err(DecodeError::BudgetExceeded);
        }

        let key = (session, transfer_id);
        // Suppress delayed UDP duplicates of transfers already completed within TTL.
        if let Some(&done_at) = self.completed_ids.get(&key) {
            if now.saturating_sub(done_at) < self.ttl_us {
                return Ok(None);
            }
            self.completed_ids.remove(&key);
        }

        let is_new_entry = !self.entries.contains_key(&key);
        let completing_now = if let Some(existing) = self.entries.get(&key) {
            if existing.declared_total_bytes == declared_total_bytes
                && part_count > existing.part_count
                && existing.refragment_count < MAX_FRAGMENT_REFRAGMENTS
            {
                // Bounded blackhole MTU re-fragmentation upgrade: replace the incomplete
                // transfer in place when total length matches and `part_count` strictly grows.
                let remaining_after = usize::from(part_count).saturating_sub(1);
                let min_final_bytes = chunk
                    .len()
                    .checked_add(remaining_after)
                    .ok_or(DecodeError::BudgetExceeded)?;
                if min_final_bytes > declared_total_bytes {
                    return Err(DecodeError::BudgetExceeded);
                }
                let new_charge = chunk
                    .len()
                    .checked_add(FRAGMENT_PART_OVERHEAD_BYTES)
                    .and_then(|c| c.checked_add(FRAGMENT_ENTRY_OVERHEAD_BYTES))
                    .ok_or(DecodeError::BudgetExceeded)?;
                let base_peer_acct = self
                    .peer_accounted_bytes(session)
                    .saturating_sub(existing.accounted_bytes);
                let base_global_acct = self
                    .global_accounted_bytes
                    .saturating_sub(existing.accounted_bytes);
                let next_peer_acct = base_peer_acct
                    .checked_add(new_charge)
                    .ok_or(DecodeError::BudgetExceeded)?;
                let next_global_acct = base_global_acct
                    .checked_add(new_charge)
                    .ok_or(DecodeError::BudgetExceeded)?;
                if next_peer_acct > self.budget.max_per_peer_reassembly_bytes
                    || next_global_acct > self.budget.max_global_reassembly_bytes
                {
                    return Err(DecodeError::BudgetExceeded);
                }
                let base_peer_payload = self
                    .peer_bytes(session)
                    .saturating_sub(existing.received_bytes);
                let base_global_payload = self
                    .global_payload_bytes
                    .saturating_sub(existing.received_bytes);
                let next_peer_payload = base_peer_payload
                    .checked_add(chunk.len())
                    .ok_or(DecodeError::BudgetExceeded)?;
                let next_global_payload = base_global_payload
                    .checked_add(chunk.len())
                    .ok_or(DecodeError::BudgetExceeded)?;

                let mut chunk_buf = Vec::new();
                if chunk_buf.try_reserve_exact(chunk.len()).is_err() {
                    return Err(DecodeError::BudgetExceeded);
                }
                chunk_buf.extend_from_slice(chunk);

                if let Some(entry) = self.entries.get_mut(&key) {
                    entry.part_count = part_count;
                    entry.received_bytes = chunk.len();
                    entry.accounted_bytes = new_charge;
                    entry.refragment_count = entry.refragment_count.saturating_add(1);
                    entry.parts.clear();
                    entry.parts.insert(part_idx, chunk_buf);
                }
                self.global_payload_bytes = next_global_payload;
                self.global_accounted_bytes = next_global_acct;
                self.peer_payload_bytes.insert(session, next_peer_payload);
                self.peer_accounted_bytes.insert(session, next_peer_acct);
                return Ok(None);
            }
            if existing.part_count != part_count
                || existing.declared_total_bytes != declared_total_bytes
            {
                return Err(DecodeError::SchemaMismatch);
            }
            if existing.parts.contains_key(&part_idx) {
                return Ok(None); // Idempotent duplicate fragment.
            }
            let new_parts = existing.parts.len().saturating_add(1);
            let new_received = existing
                .received_bytes
                .checked_add(chunk.len())
                .ok_or(DecodeError::BudgetExceeded)?;
            let remaining_after = usize::from(existing.part_count).saturating_sub(new_parts);
            let min_final_bytes = new_received
                .checked_add(remaining_after)
                .ok_or(DecodeError::BudgetExceeded)?;
            if min_final_bytes > existing.declared_total_bytes {
                return Err(DecodeError::BudgetExceeded);
            }
            let completes = new_parts == usize::from(existing.part_count);
            if completes && new_received != existing.declared_total_bytes {
                // Validate final total byte match BEFORE removing/corrupting existing partial parts.
                return Err(DecodeError::ValueOutOfRange);
            }
            completes
        } else {
            let cur_transfers = self
                .peer_transfer_counts
                .get(&session)
                .copied()
                .unwrap_or(0);
            if cur_transfers >= MAX_PENDING_TRANSFERS_PER_PEER {
                return Err(DecodeError::BudgetExceeded);
            }
            let remaining_after = usize::from(part_count).saturating_sub(1);
            let min_final_bytes = chunk
                .len()
                .checked_add(remaining_after)
                .ok_or(DecodeError::BudgetExceeded)?;
            if min_final_bytes > declared_total_bytes {
                return Err(DecodeError::BudgetExceeded);
            }
            let completes = part_count == 1;
            if completes && chunk.len() != declared_total_bytes {
                return Err(DecodeError::ValueOutOfRange);
            }
            completes
        };

        // Enforce per-peer and global caps on payload + metadata overhead BEFORE allocating.
        let charge = chunk
            .len()
            .checked_add(FRAGMENT_PART_OVERHEAD_BYTES)
            .and_then(|c| {
                if is_new_entry {
                    c.checked_add(FRAGMENT_ENTRY_OVERHEAD_BYTES)
                } else {
                    Some(c)
                }
            })
            .ok_or(DecodeError::BudgetExceeded)?;
        let cur_peer_acct = self.peer_accounted_bytes(session);
        let next_peer_acct = cur_peer_acct
            .checked_add(charge)
            .ok_or(DecodeError::BudgetExceeded)?;
        let next_global_acct = self
            .global_accounted_bytes
            .checked_add(charge)
            .ok_or(DecodeError::BudgetExceeded)?;
        if next_peer_acct > self.budget.max_per_peer_reassembly_bytes
            || next_global_acct > self.budget.max_global_reassembly_bytes
        {
            return Err(DecodeError::BudgetExceeded);
        }

        if completing_now {
            // OOM-safe final assembly: reserve the output buffer BEFORE removing partial state.
            let mut out = Vec::new();
            if out.try_reserve_exact(declared_total_bytes).is_err() {
                return Err(DecodeError::BudgetExceeded);
            }
            if let Some(completed) = self.entries.remove(&key) {
                self.release_entry(session, completed.received_bytes, completed.accounted_bytes);
                let mut final_written = false;
                for (idx, part) in completed.parts {
                    if !final_written && part_idx < idx {
                        out.extend_from_slice(chunk);
                        final_written = true;
                    }
                    out.extend_from_slice(&part);
                }
                if !final_written {
                    out.extend_from_slice(chunk);
                }
            } else {
                out.extend_from_slice(chunk);
            }
            self.record_completed(session, transfer_id, now);
            return Ok(Some(out));
        }

        let next_peer_payload = self
            .peer_bytes(session)
            .checked_add(chunk.len())
            .ok_or(DecodeError::BudgetExceeded)?;
        let next_global_payload = self
            .global_payload_bytes
            .checked_add(chunk.len())
            .ok_or(DecodeError::BudgetExceeded)?;

        let mut chunk_buf = Vec::new();
        if chunk_buf.try_reserve_exact(chunk.len()).is_err() {
            return Err(DecodeError::BudgetExceeded);
        }
        chunk_buf.extend_from_slice(chunk);

        let entry = self.entries.entry(key).or_insert_with(|| FragmentEntry {
            part_count,
            declared_total_bytes,
            received_bytes: 0,
            accounted_bytes: 0,
            refragment_count: 0,
            created_at: now,
            parts: BTreeMap::new(),
        });
        entry.parts.insert(part_idx, chunk_buf);
        entry.received_bytes += chunk.len();
        entry.accounted_bytes += charge;
        self.global_payload_bytes = next_global_payload;
        self.global_accounted_bytes = next_global_acct;
        self.peer_payload_bytes.insert(session, next_peer_payload);
        self.peer_accounted_bytes.insert(session, next_peer_acct);
        if is_new_entry {
            let cnt = self.peer_transfer_counts.entry(session).or_insert(0);
            *cnt += 1;
        }

        Ok(None)
    }

    /// Evicts expired incomplete transfers and completed-ID tombstones, returning reclaimed payload bytes.
    pub fn evict_expired(&mut self, now: Timestamp) -> usize {
        let mut expired = Vec::new();
        for (&key, entry) in &self.entries {
            if now.saturating_sub(entry.created_at) >= self.ttl_us {
                expired.push(key);
            }
        }
        let mut freed = 0usize;
        for key in expired {
            if let Some(entry) = self.entries.remove(&key) {
                freed += entry.received_bytes;
                self.release_entry(key.0, entry.received_bytes, entry.accounted_bytes);
            }
        }
        self.completed_ids
            .retain(|_, &mut done_at| now.saturating_sub(done_at) < self.ttl_us);
        self.completed_order.retain(|&session, queue| {
            queue.retain(|&(tid, ts)| self.completed_ids.get(&(session, tid)).copied() == Some(ts));
            !queue.is_empty()
        });
        freed
    }

    /// Releases all unfinished transfers and tombstones belonging to a disconnected `session`
    /// using per-session key-range scans (`O(log P + K_session)` rather than scanning all peers).
    pub fn clear_session(&mut self, session: SessionId) {
        let keys: Vec<(SessionId, u32)> = self
            .entries
            .range((session, 0)..=(session, u32::MAX))
            .map(|(&k, _)| k)
            .collect();
        for key in keys {
            if let Some(entry) = self.entries.remove(&key) {
                self.release_entry(session, entry.received_bytes, entry.accounted_bytes);
            }
        }
        if let Some(queue) = self.completed_order.remove(&session) {
            for (tid, _) in queue {
                self.completed_ids.remove(&(session, tid));
            }
        }
        let leftover: Vec<(SessionId, u32)> = self
            .completed_ids
            .range((session, 0)..=(session, u32::MAX))
            .map(|(&k, _)| k)
            .collect();
        for key in leftover {
            self.completed_ids.remove(&key);
        }
    }

    fn record_completed(&mut self, session: SessionId, transfer_id: u32, now: Timestamp) {
        let queue = self.completed_order.entry(session).or_default();
        // Drop any stale FIFO entries whose timestamps were superseded or expired.
        while let Some(&(front_tid, front_ts)) = queue.front() {
            if self.completed_ids.get(&(session, front_tid)).copied() != Some(front_ts) {
                queue.pop_front();
            } else {
                break;
            }
        }
        let is_new = !self.completed_ids.contains_key(&(session, transfer_id));
        if is_new {
            let mut peer_live = queue.len();
            while peer_live >= MAX_COMPLETED_IDS_PER_PEER {
                let Some((old_tid, old_ts)) = queue.pop_front() else {
                    break;
                };
                if self.completed_ids.get(&(session, old_tid)).copied() == Some(old_ts) {
                    self.completed_ids.remove(&(session, old_tid));
                    peer_live = peer_live.saturating_sub(1);
                }
            }
        }
        self.completed_ids.insert((session, transfer_id), now);
        queue.push_back((transfer_id, now));
        if queue.len() > MAX_COMPLETED_IDS_PER_PEER * 2 {
            queue.retain(|&(tid, ts)| self.completed_ids.get(&(session, tid)).copied() == Some(ts));
        }
    }

    fn release_entry(&mut self, session: SessionId, payload: usize, accounted: usize) {
        self.global_payload_bytes = self.global_payload_bytes.saturating_sub(payload);
        self.global_accounted_bytes = self.global_accounted_bytes.saturating_sub(accounted);
        if let Some(cur) = self.peer_payload_bytes.get_mut(&session) {
            *cur = cur.saturating_sub(payload);
            if *cur == 0 {
                self.peer_payload_bytes.remove(&session);
            }
        }
        if let Some(cur) = self.peer_accounted_bytes.get_mut(&session) {
            *cur = cur.saturating_sub(accounted);
            if *cur == 0 {
                self.peer_accounted_bytes.remove(&session);
            }
        }
        if let Some(cnt) = self.peer_transfer_counts.get_mut(&session) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.peer_transfer_counts.remove(&session);
            }
        }
    }
}

impl core::error::Error for SendError {}
/// Transport operation error.
pub type TransportError = SendError;

/// Enforces deadlines on both ends of an in-process link. Time advances on poll
/// and flush, including empty polls. Reliable lanes never expire.
pub struct InMemoryDriver<D> {
    inner: D,
    now: Timestamp,
    drops: BTreeMap<SessionId, u64>,
}
/// Local server endpoint.
pub type InMemoryServerDriver = InMemoryDriver<crate::memory_queues::InMemoryServerDriver>;
/// Local client endpoint.
pub type InMemoryClientDriver = InMemoryDriver<crate::memory_queues::InMemoryClientDriver>;
/// Cloneable handle to the local server.
#[derive(Clone)]
pub struct InMemoryConnector(crate::memory_queues::InMemoryConnector);
impl InMemoryConnector {
    /// Connects a client through the server's authentication hook.
    #[must_use]
    pub fn connect_local_client(&self, auth_payload: Vec<u8>) -> InMemoryClientDriver {
        InMemoryDriver::wrap(self.0.connect_local_client(auth_payload))
    }
    /// Updates the negotiated limits on both endpoints.
    pub fn set_payload_limits(&self, session: SessionId, limits: PayloadLimits) -> bool {
        self.0.set_payload_limits(session, limits)
    }
    /// Resolves the admitted peer for a local session.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.0.peer_id(session)
    }
}
impl InMemoryServerDriver {
    /// Creates a local server.
    #[must_use]
    pub fn new(config: crate::InMemoryConfig, auth: impl AuthHook + 'static) -> Self {
        Self::wrap(crate::memory_queues::InMemoryServerDriver::new(
            config, auth,
        ))
    }
    /// Returns a connector usable while the server is mounted.
    #[must_use]
    pub fn connector(&self) -> InMemoryConnector {
        InMemoryConnector(self.inner.connector())
    }
    /// Connects a client to this server.
    #[must_use]
    pub fn connect_local_client(&self, auth_payload: Vec<u8>) -> InMemoryClientDriver {
        InMemoryDriver::wrap(self.inner.connect_local_client(auth_payload))
    }
    /// Updates the negotiated limits on both endpoints.
    pub fn set_payload_limits(&self, session: SessionId, limits: PayloadLimits) -> bool {
        self.inner.set_payload_limits(session, limits)
    }
    /// Resolves the admitted peer for a local session.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.inner.peer_id(session)
    }
}
impl InMemoryClientDriver {
    /// Returns the transport handle assigned at connection time.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.inner.session_id()
    }
}
impl<D> InMemoryDriver<D> {
    fn wrap(inner: D) -> Self {
        Self {
            inner,
            now: Timestamp::ZERO,
            drops: BTreeMap::new(),
        }
    }
}
impl<D: TransportDriver> TransportDriver for InMemoryDriver<D> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.now = now;
        let start = events.len();
        let result = self.inner.poll(now, events, budget);
        for event in events.iter().skip(start) {
            if let TransportEvent::Disconnected { session, .. } = event {
                self.drops.remove(session);
            }
        }
        result
    }
    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        if message.lane == Lane::UnreliableFast
            && message.is_expired(self.now)
            && self.inner.capabilities(session).is_some()
        {
            let count = self.drops.entry(session).or_default();
            *count = count.saturating_add(1);
            return Ok(());
        }
        self.inner.try_send(session, message)
    }
    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.inner.capabilities(session)
    }
    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.inner.payload_limits(session)
    }
    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        let mut t = self.inner.telemetry(session)?;
        t.application_drops = t
            .application_drops
            .saturating_add(self.drops.get(&session).copied().unwrap_or_default());
        Some(t)
    }
    fn flush(&mut self, now: Timestamp) {
        self.now = now;
        self.inner.flush(now);
    }
    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.inner.disconnect(session, reason);
    }
}
