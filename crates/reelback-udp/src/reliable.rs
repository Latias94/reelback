//! Per-lane KCP-style selective ARQ (UNA + 64-bit SACK, 1.5x RTO backoff, fast retransmit
//! after 2 out-of-order skips with per-RTT recovery ceiling) with semantically separated receivers:
//! Reassembly and ordered delivery live in the shared fragment module.
use crate::fragment::{Credits, LaneReceiver, MAX_FRAGMENT_REFRAGMENTS, MIN_PMTU_PAYLOAD};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use reelback_core::Payload;

use reelback_core::{
    InboundMessage, Lane, LaneTelemetry, OutboundMessage, RejectedMessage, RttEstimator, SendError,
    SessionId, Timestamp,
};

use crate::wire::{
    DATA_OVERHEAD_BYTES, INNER_RELIABLE_CHUNK_HEADER_BYTES, INNER_RELIABLE_SKIP_BYTES, InnerFrame,
    encode_inner_frame,
};

/// Maximum in-flight window size matching the 64-bit selective ACK bitmask.
pub const MAX_ARQ_WINDOW_CHUNKS: usize = 64;

/// Tuning parameters for each of the four independent reliable ARQ windows
/// (`ReliableUnordered`, `ReliableBulk`, `ReliableOrdered`, `ReliableOrderedGameplay`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReliableLaneConfig {
    /// Maximum logical messages queued or in-flight per lane before returning `WouldBlock`.
    pub max_queued_messages: usize,
    /// Maximum cumulative payload bytes queued or in-flight per lane.
    pub max_queued_bytes: usize,
    /// Maximum simultaneous in-flight unacknowledged chunks (`1..=64`).
    pub max_in_flight_chunks: usize,
    /// Initial retransmission timeout before first RTT sample (microseconds).
    pub initial_rto_us: u64,
    /// Lower bound on adaptive retransmission timeout (microseconds).
    pub min_rto_us: u64,
    /// Upper bound on 1.5x RTO backoff (microseconds).
    pub max_rto_us: u64,
    /// Out-of-order SACK skips before triggering KCP fast retransmit (default `2`).
    pub fast_resend_threshold: u16,
    /// Delayed ACK flush interval for in-order chunks (microseconds).
    pub delayed_ack_us: u64,
    /// Maximum out-of-order messages buffered ahead of `next_ordered_msg_id` on `ReliableOrdered`.
    pub max_ordered_window: u32,
    /// Maximum total buffered bytes (payload + metadata) waiting for out-of-order delivery on `ReliableOrdered`.
    pub max_ordered_pending_bytes: usize,
}

impl Default for ReliableLaneConfig {
    fn default() -> Self {
        Self {
            max_queued_messages: 256,
            max_queued_bytes: 2 * 1024 * 1024,
            max_in_flight_chunks: 48,
            initial_rto_us: 100_000,
            min_rto_us: 30_000,
            max_rto_us: 2_000_000,
            fast_resend_threshold: 2,
            delayed_ack_us: 10_000,
            max_ordered_window: 128,
            max_ordered_pending_bytes: 1024 * 1024,
        }
    }
}

// Shared refcounted message backing every fragment of a reliable message through
// retransmission and blackhole MTU re-fragmentation without per-chunk copies.
#[derive(Debug, Clone)]
struct SharedMessage {
    lane: Lane,
    payload: Payload,
}
#[derive(Debug, Clone)]
struct ChunkData {
    chunk_seq: u32,
    msg_id: u32,
    part_idx: u16,
    part_count: u16,
    declared_total_bytes: u32,
    /// Shared message backing buffer (1 allocation per message instead of N per-chunk copies;
    /// also enables exact blackhole MTU re-fragmentation even if a small tail chunk was ACKed).
    message_buf: SharedMessage,
    offset: usize,
    len: usize,
}

impl ChunkData {
    fn frame(&self) -> InnerFrame<'_> {
        InnerFrame::ReliableChunk {
            lane: self.message_buf.lane,
            chunk_seq: self.chunk_seq,
            msg_id: self.msg_id,
            part_idx: self.part_idx,
            part_count: self.part_count,
            declared_total_bytes: self.declared_total_bytes,
            data: self.payload(),
        }
    }

    #[inline]
    fn payload(&self) -> &[u8] {
        self.message_buf
            .payload
            .get(self.offset..self.offset.saturating_add(self.len))
            .unwrap_or(&[])
    }
}

/// Progress reported by [`ArqTxWindow::on_ack`] for congestion control & goodput telemetry.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AckProgress {
    pub(crate) acked_bytes: usize,
    pub(crate) acked_chunks: u32,
    pub(crate) max_acked_wire_bytes: usize,
    pub(crate) rtt_sample_us: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TxChunkBudget {
    pub(crate) max_bytes: usize,
    pub(crate) cwnd_remaining_bytes: usize,
    pub(crate) allow_min_progress: bool,
    /// When multiple reliable lanes concurrently carry multi-fragment messages, cap any
    /// unadmitted multi-fragment head (`acked_parts == 0`) to a single probe chunk in flight so
    /// unadmitted lanes cannot fill the shared cwnd and deadlock lanes holding reassembly slots.
    pub(crate) cap_unadmitted_probe: bool,
}

#[derive(Debug, Clone)]
enum InFlightPayload {
    Chunk(ChunkData),
    /// Retired obsolete sequence number from blackhole MTU re-fragmentation, emitted as a 6-byte
    /// idempotent `ReliableSkip` frame until ACKed so receiver `rx_una` advances with zero gap.
    Skip,
}

impl InFlightPayload {
    #[inline]
    fn wire_len(&self) -> usize {
        match self {
            Self::Chunk(c) => INNER_RELIABLE_CHUNK_HEADER_BYTES + c.len,
            Self::Skip => INNER_RELIABLE_SKIP_BYTES,
        }
    }
}

#[derive(Debug, Clone)]
struct InFlightChunk {
    payload: InFlightPayload,
    first_sent_at: Timestamp,
    last_sent_at: Timestamp,
    rto_us: u64,
    retransmit_count: u32,
    fastack_skips: u16,
    /// Minimum `highest_acked` required before another fast-retransmit can fire (prevents
    /// intra-RTT fast-retransmit storms from ACKs already in flight before recovery).
    fast_resend_after_seq: u32,
    /// Set when an in-flight chunk is retired into `InFlightPayload::Skip` so its 6-byte
    /// tombstone emits immediately on the next flush without waiting for RTO.
    needs_immediate_tx: bool,
    /// Some(true) for RTO, Some(false) for fast retransmit.
    loss_pending: Option<bool>,
    /// Actual encrypted wire size of the UDP datagram that last carried this entry (so blackhole
    /// detection catches coalesced multi-chunk packets that exceed the path MTU).
    last_tx_wire_bytes: usize,
}

struct OversizedMsgPlan {
    buf: SharedMessage,
    new_part_count: u16,
}

struct RefragmentPlan {
    cascade_from: Option<u32>,
    oversized: BTreeMap<u32, OversizedMsgPlan>,
}

/// Borrowed incoming chunk descriptor passed from wire frame decoding into [`ReliableLaneState::on_chunk`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct IncomingChunk<'a> {
    pub(crate) lane: Lane,
    pub(crate) chunk_seq: u32,
    pub(crate) msg_id: u32,
    pub(crate) part_idx: u16,
    pub(crate) part_count: u16,
    pub(crate) declared_total_bytes: u32,
    pub(crate) data: &'a [u8],
}
#[derive(Debug)]
struct TxMessage {
    remaining_parts: u16,
    acked_parts: u16,
    reserved_parts: u32,
    // Chunks are first sent in offset order, including after PMTU re-slicing.
    sent_prefix: usize,
}

/// A wire fragment count fits in sixteen bits, including after path MTU reduction.
pub(crate) fn max_refragmentable_message_bytes(payload: usize) -> usize {
    usize::from(u16::MAX - u16::from(MAX_FRAGMENT_REFRAGMENTS)).saturating_mul(payload)
}

#[derive(Debug)]
pub(crate) struct ReliableLaneState {
    pub(crate) tx: ArqTxWindow,
    pub(crate) rx: ArqRxWindow,
    receiver: LaneReceiver,
}
impl ReliableLaneState {
    pub(crate) fn new(
        lane: Lane,
        config: ReliableLaneConfig,
        max_reliable_message: usize,
        chunk_payload: usize,
    ) -> Self {
        Self {
            tx: ArqTxWindow::new(lane, config, max_reliable_message, chunk_payload),
            rx: ArqRxWindow {
                lane,
                delayed_ack_us: config.delayed_ack_us,
                rx_una: 0,
                rx_sack: 0,
                last_rx_seq: 0,
                ack_dirty: false,
                ack_immediate: false,
                ack_dirty_since: Timestamp::ZERO,
            },
            receiver: LaneReceiver::new(
                lane,
                config.max_ordered_window,
                config.max_ordered_pending_bytes,
                max_reliable_message,
            ),
        }
    }
    pub(crate) fn on_chunk(
        &mut self,
        session: SessionId,
        chunk: IncomingChunk<'_>,
        now: Timestamp,
        out_messages: &mut Vec<InboundMessage>,
        credits: &mut Credits<'_>,
    ) {
        if chunk.msg_id == 0 || chunk.declared_total_bytes as usize > self.tx.max_reliable_message {
            return;
        }
        let Some(delta) = self.rx.pending_delta(chunk.chunk_seq, now) else {
            return;
        };
        if self
            .receiver
            .receive(session, chunk, now, credits, out_messages)
            .is_some()
        {
            self.rx.accept_rx_seq(chunk.chunk_seq, delta, now);
        } else {
            self.rx.mark_ack_dirty(now, true);
        }
    }
}
#[derive(Debug)]
pub(crate) struct ArqRxWindow {
    lane: Lane,
    delayed_ack_us: u64,
    rx_una: u32,
    rx_sack: u64,
    last_rx_seq: u32,
    ack_dirty: bool,
    ack_immediate: bool,
    ack_dirty_since: Timestamp,
}
impl ArqRxWindow {
    fn pending_delta(&mut self, chunk_seq: u32, now: Timestamp) -> Option<u32> {
        if chunk_seq == 0 {
            return None;
        }
        if chunk_seq <= self.rx_una {
            self.mark_ack_dirty(now, true);
            self.last_rx_seq = chunk_seq;
            return None;
        }
        let delta = chunk_seq - self.rx_una - 1;
        if delta >= 64 {
            self.mark_ack_dirty(now, true);
            return None;
        }
        if (self.rx_sack & (1u64 << delta)) != 0 {
            self.mark_ack_dirty(now, true);
            self.last_rx_seq = chunk_seq;
            return None;
        }
        Some(delta)
    }
    pub(crate) fn on_skip(&mut self, chunk_seq: u32, now: Timestamp) {
        if let Some(delta) = self.pending_delta(chunk_seq, now) {
            self.accept_rx_seq(chunk_seq, delta, now);
        }
    }
    fn accept_rx_seq(&mut self, chunk_seq: u32, delta: u32, now: Timestamp) {
        self.rx_sack |= 1u64 << delta;
        let out_of_order = delta > 0;
        while (self.rx_sack & 1) != 0 {
            self.rx_una = self.rx_una.saturating_add(1);
            self.rx_sack >>= 1;
        }
        self.last_rx_seq = chunk_seq;
        self.mark_ack_dirty(now, out_of_order);
    }

    fn mark_ack_dirty(&mut self, now: Timestamp, immediate: bool) {
        if !self.ack_dirty {
            self.ack_dirty = true;
            self.ack_dirty_since = now;
        }
        if immediate {
            self.ack_immediate = true;
        }
    }

    /// Returns a `ReliableAck` frame if an ACK is due (immediate or delayed-ACK timer elapsed, or piggyback).
    pub(crate) fn take_ack_frame(
        &mut self,
        now: Timestamp,
        force_piggyback: bool,
    ) -> Option<InnerFrame<'static>> {
        if !self.ack_dirty {
            return None;
        }
        let due = force_piggyback
            || self.ack_immediate
            || now.saturating_sub(self.ack_dirty_since) >= self.delayed_ack_us;
        if !due {
            return None;
        }
        self.ack_dirty = false;
        self.ack_immediate = false;
        Some(InnerFrame::ReliableAck {
            lane: self.lane,
            una: self.rx_una,
            sack_bits: self.rx_sack,
            echo_seq: self.last_rx_seq,
        })
    }

    pub(crate) fn next_ack_wakeup(&self, now: Timestamp) -> Option<Timestamp> {
        if !self.ack_dirty {
            return None;
        }
        if self.ack_immediate {
            Some(now)
        } else {
            Some(
                self.ack_dirty_since
                    .saturating_add_micros(self.delayed_ack_us),
            )
        }
    }
}
#[derive(Debug)]
pub(crate) struct ArqTxWindow {
    chunk_payload: usize,
    lane: Lane,
    config: ReliableLaneConfig,
    max_reliable_message: usize,
    // Transmit state
    next_msg_id: u32,
    next_chunk_seq: u32,
    highest_sent_seq: u32,
    peer_una: u32,
    pending_chunks: VecDeque<ChunkData>,
    in_flight: BTreeMap<u32, InFlightChunk>,
    tx_messages: BTreeMap<u32, TxMessage>,
    reserved_parts: u32,
    queued_bytes: usize,
    unacked_bytes: usize,
    software_retransmits: u64,
}
impl ArqTxWindow {
    fn new(
        lane: Lane,
        config: ReliableLaneConfig,
        max_reliable_message: usize,
        chunk_payload: usize,
    ) -> Self {
        let mut cfg = config;
        if cfg.min_rto_us > cfg.max_rto_us {
            core::mem::swap(&mut cfg.min_rto_us, &mut cfg.max_rto_us);
        }
        cfg.max_in_flight_chunks = cfg.max_in_flight_chunks.clamp(1, MAX_ARQ_WINDOW_CHUNKS);
        cfg.fast_resend_threshold = cfg.fast_resend_threshold.max(1);
        Self {
            lane,
            config: cfg,
            max_reliable_message,
            next_msg_id: 1,
            next_chunk_seq: 1,
            highest_sent_seq: 0,
            peer_una: 0,
            pending_chunks: VecDeque::new(),
            in_flight: BTreeMap::new(),
            tx_messages: BTreeMap::new(),
            reserved_parts: 0,
            queued_bytes: 0,
            unacked_bytes: 0,
            software_retransmits: 0,
            chunk_payload: chunk_payload.max(MIN_PMTU_PAYLOAD),
        }
    }

    fn plan_refragment(&self, clamped: usize) -> Option<RefragmentPlan> {
        let mut oversized_raw: BTreeMap<u32, (SharedMessage, u16, bool)> = BTreeMap::new();
        for entry in self.in_flight.values() {
            if let InFlightPayload::Chunk(c) = &entry.payload
                && c.len > clamped
            {
                let rec = oversized_raw
                    .entry(c.msg_id)
                    .or_insert_with(|| (c.message_buf.clone(), c.part_count, true));
                rec.2 = true;
            }
        }
        for chunk in &self.pending_chunks {
            if chunk.len > clamped {
                oversized_raw.entry(chunk.msg_id).or_insert_with(|| {
                    let partially_acked = self
                        .tx_messages
                        .get(&chunk.msg_id)
                        .map(|message| message.remaining_parts)
                        .unwrap_or(chunk.part_count)
                        < chunk.part_count;
                    (chunk.message_buf.clone(), chunk.part_count, partially_acked)
                });
            }
        }
        if oversized_raw.is_empty() {
            return Some(RefragmentPlan {
                cascade_from: None,
                oversized: BTreeMap::new(),
            });
        }

        // Any message that also has smaller in-flight chunks (e.g. a small tail) might already
        // have an incomplete slot on the receiver with `old_part_count`.
        for entry in self.in_flight.values() {
            if let InFlightPayload::Chunk(c) = &entry.payload
                && let Some(rec) = oversized_raw.get_mut(&c.msg_id)
            {
                rec.2 = true;
            }
        }

        let max_allowed_parts = self
            .max_reliable_message
            .div_ceil(MIN_PMTU_PAYLOAD)
            .saturating_add(usize::from(MAX_FRAGMENT_REFRAGMENTS))
            .clamp(1, usize::from(u16::MAX));
        let mut oversized = BTreeMap::new();
        let mut total_new_parts = 0usize;
        for (msg_id, (buf, old_part_count, might_exist_on_receiver)) in oversized_raw {
            let len = buf.payload.len();
            let min_parts = if len == 0 { 1 } else { len.div_ceil(clamped) };
            let desired_parts = if might_exist_on_receiver {
                min_parts.max(usize::from(old_part_count).saturating_add(1))
            } else {
                min_parts
            };
            if (len > 0 && desired_parts > len) || desired_parts > max_allowed_parts {
                return None;
            }
            let new_part_count = u16::try_from(desired_parts).ok()?;
            total_new_parts = total_new_parts.checked_add(desired_parts)?;
            oversized.insert(
                msg_id,
                OversizedMsgPlan {
                    buf,
                    new_part_count,
                },
            );
        }

        let kept_pending = self
            .pending_chunks
            .iter()
            .filter(|c| !oversized.contains_key(&c.msg_id))
            .count();
        // Both lanes reserve reassembly credit for the missing head. Retire
        // successor sequences too so they cannot pin UNA before its replacement.
        let cascade_from = oversized.keys().next().copied();
        let cascade_count = self
            .in_flight
            .values()
            .filter(|entry| {
                let InFlightPayload::Chunk(c) = &entry.payload else {
                    return false;
                };
                cascade_from.is_some_and(|id| c.msg_id >= id) && !oversized.contains_key(&c.msg_id)
            })
            .count();
        let total_pending_after = total_new_parts
            .checked_add(kept_pending)?
            .checked_add(cascade_count)?;
        let total_pending_u32 = u32::try_from(total_pending_after).ok()?;
        let base_seq = self.highest_sent_seq.checked_add(1)?;
        base_seq.checked_add(total_pending_u32)?;
        Some(RefragmentPlan {
            oversized,
            cascade_from,
        })
    }

    /// Pre-validates whether shrinking `max_chunk_payload` to `new_max_chunk` can re-fragment all
    /// oversized messages cleanly without overflowing `part_count` or `chunk_seq` budgets.
    #[must_use]
    pub(crate) fn can_refragment_for_max_chunk_payload(&self, new_max_chunk: usize) -> bool {
        let clamped = self.chunk_payload.min(new_max_chunk).max(64);
        if clamped >= self.chunk_payload {
            return true;
        }
        self.plan_refragment(clamped).is_some()
    }

    /// Shrinks `max_chunk_payload` and atomically re-fragments any oversized in-flight or pending
    /// messages:
    /// - Already-transmitted `in_flight` chunks are retired in-place into 6-byte `ReliableSkip`
    ///   tombstones (NEVER recycling already-sent `chunk_seq`s, eliminating delayed-ACK collisions).
    /// - Both `ReliableOrdered` and `ReliableBulk` preserve `msg_id` with strictly increasing
    ///   `part_count` (`> old_part_count` whenever the receiver could already hold a partial slot),
    ///   using balanced Euclidean chunking so every part fits `<= clamped`.
    /// - All rebuilt + remaining never-sent `pending_chunks` are sorted in strict `(msg_id, part_idx)`
    ///   FIFO order and assigned contiguous fresh `chunk_seq`s starting at `highest_sent_seq + 1`
    ///   (eliminating head-of-line deadlock behind queued small messages).
    pub(crate) fn refragment_for_max_chunk_payload(&mut self, new_max_chunk: usize) {
        let clamped = self.chunk_payload.min(new_max_chunk).max(64);
        if clamped >= self.chunk_payload {
            return;
        }
        let Some(plan) = self.plan_refragment(clamped) else {
            return;
        };
        self.chunk_payload = clamped;
        if plan.oversized.is_empty() {
            return;
        }

        let mut combined: Vec<ChunkData> = Vec::with_capacity(self.pending_chunks.len());
        for entry in self.in_flight.values_mut() {
            if let InFlightPayload::Chunk(c) = &entry.payload {
                if plan.oversized.contains_key(&c.msg_id) {
                    self.queued_bytes = self.queued_bytes.saturating_sub(c.len);
                } else if plan.cascade_from.is_some_and(|id| c.msg_id >= id) {
                    // Still charged to queued_bytes and tx_messages.
                    combined.push(c.clone());
                } else {
                    continue;
                }
                self.unacked_bytes = self.unacked_bytes.saturating_sub(c.len);
                entry.payload = InFlightPayload::Skip;
                entry.needs_immediate_tx = true;
                entry.loss_pending = None;
                entry.fastack_skips = 0;
            }
        }

        // 2. Drain `pending_chunks`, dropping oversized messages' unsent chunks and retaining others.
        while let Some(chunk) = self.pending_chunks.pop_front() {
            if plan.oversized.contains_key(&chunk.msg_id) {
                self.queued_bytes = self.queued_bytes.saturating_sub(chunk.len);
            } else {
                combined.push(chunk);
            }
        }

        // 3. Re-slice each oversized message cleanly into `new_part_count` balanced parts `<= clamped`.
        for (msg_id, msg_plan) in plan.oversized {
            let len = msg_plan.buf.payload.len();
            let parts = usize::from(msg_plan.new_part_count);
            let declared_total_bytes = u32::try_from(len).unwrap_or(u32::MAX);
            if len == 0 {
                combined.push(ChunkData {
                    chunk_seq: 0,
                    msg_id,
                    part_idx: 0,
                    part_count: 1,
                    declared_total_bytes: 0,
                    message_buf: msg_plan.buf,
                    offset: 0,
                    len: 0,
                });
            } else {
                let base = len / parts;
                let rem = len % parts;
                let mut offset = 0usize;
                for idx in 0..parts {
                    let take = base + usize::from(idx < rem);
                    combined.push(ChunkData {
                        chunk_seq: 0,
                        msg_id,
                        part_idx: idx as u16,
                        part_count: msg_plan.new_part_count,
                        declared_total_bytes,
                        message_buf: msg_plan.buf.clone(),
                        offset,
                        len: take,
                    });
                    offset += take;
                }
            }
            if let Some(message) = self.tx_messages.get_mut(&msg_id) {
                message.remaining_parts = msg_plan.new_part_count;
            }
            self.queued_bytes = self.queued_bytes.saturating_add(len);
        }

        // 4. Preserve strict `(msg_id, part_idx)` FIFO ordering and assign fresh contiguous seqs.
        combined.sort_unstable_by_key(|c| (c.msg_id, c.part_idx));
        let mut seq = self.highest_sent_seq.saturating_add(1);
        for chunk in &mut combined {
            chunk.chunk_seq = seq;
            seq = seq.saturating_add(1);
        }
        self.next_chunk_seq = seq;
        self.pending_chunks = combined.into();
    }

    pub(crate) fn enqueue(&mut self, message: OutboundMessage) -> Result<(), RejectedMessage> {
        let len = message.payload.len();
        // Path discovery tightens TX only. Continue accepting previously negotiated RX data.
        let maximum = self
            .max_reliable_message
            .min(self.config.max_queued_bytes)
            .min(max_refragmentable_message_bytes(MIN_PMTU_PAYLOAD));
        if self.config.max_queued_messages == 0 || len > maximum {
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual: len,
                    maximum,
                },
            });
        }
        if self.tx_messages.len() >= self.config.max_queued_messages
            || self.queued_bytes.saturating_add(len) > self.config.max_queued_bytes
        {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }

        let chunk_cap = self.chunk_payload;
        let part_count_usize = if len == 0 { 1 } else { len.div_ceil(chunk_cap) };
        let Ok(part_count) = u16::try_from(part_count_usize) else {
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual: len,
                    maximum: max_refragmentable_message_bytes(MIN_PMTU_PAYLOAD),
                },
            });
        };
        let Ok(declared_total_bytes) = u32::try_from(len) else {
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual: len,
                    maximum: u32::MAX as usize,
                },
            });
        };

        let Some(next_seq_end) = self.next_chunk_seq.checked_add(u32::from(part_count)) else {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        };
        // Leave sequence space for every live message across all remaining PMTU steps.
        let reserved_parts = declared_total_bytes
            .div_ceil(MIN_PMTU_PAYLOAD as u32)
            .max(1)
            .saturating_add(u32::from(MAX_FRAGMENT_REFRAGMENTS));
        let total_reserved = self.reserved_parts.saturating_add(reserved_parts);
        if total_reserved.saturating_mul(u32::from(MAX_FRAGMENT_REFRAGMENTS))
            > u32::MAX - next_seq_end
        {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        let Some(next_msg_after) = self.next_msg_id.checked_add(1) else {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        };

        let msg_id = self.next_msg_id;
        self.next_msg_id = next_msg_after;
        let mut seq = self.next_chunk_seq;
        self.next_chunk_seq = next_seq_end;

        let shared_buf: SharedMessage = SharedMessage {
            lane: message.lane,
            payload: message.payload,
        };
        if len == 0 {
            self.pending_chunks.push_back(ChunkData {
                chunk_seq: seq,
                msg_id,
                part_idx: 0,
                part_count: 1,
                declared_total_bytes: 0,
                message_buf: shared_buf,
                offset: 0,
                len: 0,
            });
        } else {
            let mut offset = 0usize;
            let mut part_idx = 0u16;
            while offset < len {
                let take = chunk_cap.min(len - offset);
                self.pending_chunks.push_back(ChunkData {
                    chunk_seq: seq,
                    msg_id,
                    part_idx,
                    part_count,
                    declared_total_bytes,
                    message_buf: shared_buf.clone(),
                    offset,
                    len: take,
                });
                offset += take;
                part_idx = part_idx.saturating_add(1);
                seq += 1;
            }
        }

        self.reserved_parts = total_reserved;
        self.tx_messages.insert(
            msg_id,
            TxMessage {
                remaining_parts: part_count,
                acked_parts: 0,
                reserved_parts,
                sent_prefix: 0,
            },
        );
        self.queued_bytes = self.queued_bytes.saturating_add(len);
        Ok(())
    }

    pub(crate) fn on_ack(
        &mut self,
        una: u32,
        sack_bits: u64,
        echo_seq: u32,
        now: Timestamp,
        rtt: &mut RttEstimator,
    ) -> AckProgress {
        let una_advanced = una > self.peer_una;
        if una_advanced {
            self.peer_una = una;
        }

        let mut highest_acked = self.peer_una;
        if sack_bits != 0 {
            let leading = sack_bits.leading_zeros();
            let bit_index = 63 - leading;
            let top = una.saturating_add(1).saturating_add(bit_index);
            if top > highest_acked {
                highest_acked = top;
            }
        }

        // Stack-allocated acked list (`in_flight.len() <= MAX_ARQ_WINDOW_CHUNKS == 64`): 0 heap alloc.
        let mut acked_seqs = [0u32; MAX_ARQ_WINDOW_CHUNKS];
        let mut acked_len = 0usize;
        for &seq in self.in_flight.keys() {
            let is_acked = if seq <= self.peer_una {
                true
            } else if seq > una {
                let delta = seq - una - 1;
                delta < 64 && ((sack_bits & (1u64 << delta)) != 0)
            } else {
                false
            };
            if is_acked && let Some(slot) = acked_seqs.get_mut(acked_len) {
                *slot = seq;
                acked_len += 1;
            }
        }

        let mut progress = AckProgress::default();
        for &seq in acked_seqs.get(..acked_len).unwrap_or(&[]) {
            if let Some(entry) = self.in_flight.remove(&seq) {
                let wire_bytes = entry
                    .last_tx_wire_bytes
                    .max(DATA_OVERHEAD_BYTES.saturating_add(entry.payload.wire_len()));
                progress.max_acked_wire_bytes = progress.max_acked_wire_bytes.max(wire_bytes);
                if let InFlightPayload::Chunk(chunk) = entry.payload {
                    let bytes = chunk.len;
                    progress.acked_bytes = progress.acked_bytes.saturating_add(bytes);
                    progress.acked_chunks = progress.acked_chunks.saturating_add(1);
                    self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
                    self.unacked_bytes = self.unacked_bytes.saturating_sub(bytes);
                    if seq == echo_seq && entry.retransmit_count == 0 {
                        let sample = now.saturating_sub(entry.first_sent_at);
                        rtt.observe(sample);
                        progress.rtt_sample_us = Some(sample);
                    }
                    if let Some(message) = self.tx_messages.get_mut(&chunk.msg_id) {
                        message.acked_parts = message.acked_parts.saturating_add(1);
                        message.remaining_parts = message.remaining_parts.saturating_sub(1);
                        if message.remaining_parts == 0 {
                            self.reserved_parts =
                                self.reserved_parts.saturating_sub(message.reserved_parts);
                            self.tx_messages.remove(&chunk.msg_id);
                        }
                    }
                }
            }
        }

        // KCP fast-retransmit accounting: ONLY advance skip counts when this ACK actually
        // acknowledged fresh progress, and honor each chunk's per-RTT recovery ceiling.
        if acked_len > 0 || una_advanced {
            for (&seq, entry) in &mut self.in_flight {
                if seq < highest_acked && highest_acked >= entry.fast_resend_after_seq {
                    entry.fastack_skips = entry.fastack_skips.saturating_add(1);
                }
            }
        }
        progress
    }

    /// Report each expiration once, even if pacing delays its actual emission.
    pub(crate) fn drive_timers(
        &mut self,
        now: Timestamp,
        mut loss: impl FnMut(bool, usize, Timestamp),
    ) {
        for entry in self.in_flight.values_mut() {
            if entry.needs_immediate_tx || entry.loss_pending.is_some() {
                continue;
            }
            let timeout = now.saturating_sub(entry.last_sent_at) >= entry.rto_us;
            if timeout || entry.fastack_skips >= self.config.fast_resend_threshold {
                entry.loss_pending = Some(timeout);
                loss(timeout, entry.last_tx_wire_bytes, entry.first_sent_at);
            }
        }
    }
    /// Append and advance one entry. Recovery bypasses the congestion window.
    /// Returns `(chunk_seq, newly_sent_payload_bytes, retransmitted_data_chunk)`.
    pub(crate) fn emit(
        &mut self,
        now: Timestamp,
        budget: TxChunkBudget,
        out: &mut Vec<u8>,
        rtt: &RttEstimator,
    ) -> Option<(u32, usize, bool)> {
        let base_rto = self.adaptive_rto_us(rtt);
        for (&seq, entry) in &mut self.in_flight {
            if (!entry.needs_immediate_tx && entry.loss_pending.is_none())
                || entry.payload.wire_len() > budget.max_bytes
            {
                continue;
            }
            let is_data_chunk = matches!(entry.payload, InFlightPayload::Chunk(_));
            let frame = match &entry.payload {
                InFlightPayload::Chunk(chunk) => chunk.frame(),
                InFlightPayload::Skip => InnerFrame::ReliableSkip {
                    lane: self.lane,
                    chunk_seq: seq,
                },
            };
            encode_inner_frame(&frame, out).ok()?;
            entry.last_sent_at = now;
            entry.needs_immediate_tx = false;
            entry.fastack_skips = 0;
            entry.fast_resend_after_seq = self.highest_sent_seq.saturating_add(1);
            let retransmitted_data_chunk = if let Some(timeout) = entry.loss_pending.take() {
                entry.retransmit_count = entry.retransmit_count.saturating_add(1);
                if timeout {
                    entry.rto_us = (entry.rto_us.saturating_mul(3) / 2)
                        .clamp(self.config.min_rto_us, self.config.max_rto_us);
                }
                self.software_retransmits = self.software_retransmits.saturating_add(1);
                is_data_chunk
            } else {
                entry.rto_us = base_rto;
                false
            };
            return Some((seq, 0, retransmitted_data_chunk));
        }
        let front = self.pending_chunks.front()?;
        if (budget.cap_unadmitted_probe && self.is_unadmitted_probe_capped(front))
            || self.in_flight.len() >= self.config.max_in_flight_chunks
            || front.chunk_seq > self.peer_una.saturating_add(MAX_ARQ_WINDOW_CHUNKS as u32)
            || (front.len > budget.cwnd_remaining_bytes && !budget.allow_min_progress)
            || INNER_RELIABLE_CHUNK_HEADER_BYTES + front.len > budget.max_bytes
        {
            return None;
        }
        encode_inner_frame(&front.frame(), out).ok()?;
        let chunk = self.pending_chunks.pop_front()?;
        let wire_len = INNER_RELIABLE_CHUNK_HEADER_BYTES + chunk.len;
        let newly_sent = self
            .tx_messages
            .get_mut(&chunk.msg_id)
            .map_or(0, |message| {
                let end = chunk.offset.saturating_add(chunk.len);
                let delta = end.saturating_sub(message.sent_prefix);
                message.sent_prefix = message.sent_prefix.max(end);
                delta
            });
        let payload_len = chunk.len;
        let seq = chunk.chunk_seq;
        self.highest_sent_seq = self.highest_sent_seq.max(seq);
        self.unacked_bytes = self.unacked_bytes.saturating_add(payload_len);
        self.in_flight.insert(
            seq,
            InFlightChunk {
                payload: InFlightPayload::Chunk(chunk),
                first_sent_at: now,
                last_sent_at: now,
                rto_us: base_rto,
                retransmit_count: 0,
                fastack_skips: 0,
                fast_resend_after_seq: 0,
                needs_immediate_tx: false,
                loss_pending: None,
                last_tx_wire_bytes: DATA_OVERHEAD_BYTES.saturating_add(wire_len),
            },
        );
        Some((seq, newly_sent, false))
    }

    /// Stamps the actual encrypted wire size of the UDP datagram that carried `seqs`.
    pub(crate) fn record_tx_packet_wire_bytes(&mut self, seqs: &[u32], wire_bytes: usize) {
        for &seq in seqs {
            if let Some(entry) = self.in_flight.get_mut(&seq) {
                entry.last_tx_wire_bytes = wire_bytes;
            }
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn unacked_bytes(&self) -> usize {
        self.unacked_bytes
    }

    #[inline]
    #[must_use]
    pub(crate) fn has_backlog(&self) -> bool {
        !self.pending_chunks.is_empty() || !self.in_flight.is_empty()
    }

    #[inline]
    fn is_unadmitted_multi_frag(&self, chunk: &ChunkData) -> bool {
        chunk.part_count > 1
            && self
                .tx_messages
                .get(&chunk.msg_id)
                .is_some_and(|m| m.acked_parts == 0)
    }

    #[inline]
    fn is_unadmitted_probe_capped(&self, front: &ChunkData) -> bool {
        self.is_unadmitted_multi_frag(front)
            && self.in_flight.values().any(|entry| {
                matches!(&entry.payload, InFlightPayload::Chunk(c) if c.msg_id == front.msg_id)
            })
    }

    /// True if this lane currently has any multi-fragment message pending or in flight.
    #[must_use]
    pub(crate) fn has_multi_frag_work(&self) -> bool {
        self.pending_chunks
            .front()
            .is_some_and(|c| c.part_count > 1)
            || self
                .in_flight
                .values()
                .any(|e| matches!(&e.payload, InFlightPayload::Chunk(c) if c.part_count > 1))
    }

    #[inline]
    fn is_admitted_multi_frag(&self, chunk: &ChunkData) -> bool {
        chunk.part_count > 1
            && self
                .tx_messages
                .get(&chunk.msg_id)
                .is_some_and(|m| m.acked_parts > 0)
    }

    /// True if this lane's next pending chunk belongs to a multi-fragment message already proven
    /// to hold receiver reassembly budget (`acked_parts > 0`).
    #[must_use]
    pub(crate) fn has_admitted_multi_frag_work(&self) -> bool {
        self.pending_chunks
            .front()
            .is_some_and(|front| self.is_admitted_multi_frag(front))
    }

    /// True if this lane has urgent retransmit / skip recovery work ready.
    #[must_use]
    pub(crate) fn has_recovery_work(&self) -> bool {
        self.in_flight
            .values()
            .any(|e| e.needs_immediate_tx || e.loss_pending.is_some())
    }

    /// True if this lane should be prioritized ahead of fresh single-chunk and probe traffic
    /// (receiver-admitted multi-fragment completions and retransmit/skip recovery).
    #[must_use]
    pub(crate) fn has_priority_work(&self) -> bool {
        self.has_admitted_multi_frag_work() || self.has_recovery_work()
    }

    /// In-flight payload bytes belonging strictly to receiver-admitted multi-fragment messages
    /// (`part_count > 1 && acked_parts > 0`). Unadmitted single-chunk messages are intentionally
    /// excluded so blocked single-chunk successors can never starve an admitted multi-fragment
    /// message holding receiver reassembly memory.
    #[must_use]
    pub(crate) fn admitted_multi_frag_unacked_bytes(&self) -> usize {
        self.in_flight
            .values()
            .filter_map(|e| match &e.payload {
                InFlightPayload::Chunk(c) if self.is_admitted_multi_frag(c) => Some(c.len),
                _ => None,
            })
            .fold(0, usize::saturating_add)
    }

    pub(crate) fn next_tx_wakeup(
        &self,
        now: Timestamp,
        cwnd_remaining_bytes: usize,
        allow_min_progress: bool,
        cap_unadmitted_probe: bool,
        max_tx_plaintext: usize,
    ) -> Option<Timestamp> {
        let mut earliest: Option<Timestamp> = None;
        let mut consider = |ts: Timestamp| {
            earliest = Some(match earliest {
                Some(cur) if cur < ts => cur,
                _ => ts,
            });
        };
        for entry in self.in_flight.values() {
            if entry.payload.wire_len() > max_tx_plaintext {
                continue;
            }
            if entry.needs_immediate_tx
                || entry.loss_pending.is_some()
                || entry.fastack_skips >= self.config.fast_resend_threshold
            {
                consider(now);
            } else {
                consider(entry.last_sent_at.saturating_add_micros(entry.rto_us));
            }
        }
        if let Some(front) = self.pending_chunks.front()
            && !(cap_unadmitted_probe && self.is_unadmitted_probe_capped(front))
            && self.in_flight.len() < self.config.max_in_flight_chunks
            && front.chunk_seq <= self.peer_una.saturating_add(MAX_ARQ_WINDOW_CHUNKS as u32)
            && (front.len <= cwnd_remaining_bytes || allow_min_progress)
            && INNER_RELIABLE_CHUNK_HEADER_BYTES + front.len <= max_tx_plaintext
        {
            consider(now);
        }
        earliest
    }

    pub(crate) fn telemetry(&self) -> LaneTelemetry {
        LaneTelemetry {
            queued_messages: self.tx_messages.len(),
            queued_bytes: self.queued_bytes,
            unacked_bytes: Some(self.unacked_bytes),
            software_retransmits: self.software_retransmits,
        }
    }

    fn adaptive_rto_us(&self, rtt: &RttEstimator) -> u64 {
        match (rtt.srtt_us(), rtt.jitter_us()) {
            (Some(srtt), Some(var)) => srtt
                .saturating_add(var.saturating_mul(4))
                .clamp(self.config.min_rto_us, self.config.max_rto_us),
            _ => self
                .config
                .initial_rto_us
                .clamp(self.config.min_rto_us, self.config.max_rto_us),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn chunk_count_boundary_is_checked_before_queue_pressure() {
        let cfg = ReliableLaneConfig {
            max_queued_bytes: usize::MAX,
            ..Default::default()
        };
        let mut lane = ArqTxWindow::new(Lane::ReliableOrdered, cfg, 5 * 1024 * 1024, 64);
        let maximum = (65535 - usize::from(MAX_FRAGMENT_REFRAGMENTS)) * 64;
        assert!(
            lane.enqueue(OutboundMessage::reliable_ordered(vec![0; maximum]))
                .is_ok()
        );
        assert_eq!(lane.pending_chunks.len(), maximum / 64);
        let rejected = lane.enqueue(OutboundMessage::reliable_ordered(vec![0; 65536 * 64]));
        assert_eq!(
            rejected.err().map(|r| r.error),
            Some(SendError::TooLarge {
                actual: 65536 * 64,
                maximum
            })
        );
    }
    #[test]
    fn admission_reserves_sequence_space_for_path_changes() {
        let mut lane = ArqTxWindow::new(Lane::ReliableBulk, Default::default(), 4096, 1147);
        lane.next_chunk_seq = u32::MAX - 10;
        let message = OutboundMessage::reliable_bulk(vec![1; 1024]);
        assert_eq!(
            lane.enqueue(message).err().map(|r| r.error),
            Some(SendError::Closed)
        );
        assert!(lane.pending_chunks.is_empty());
    }

    #[test]
    fn refragmented_prefix_counts_payload_once() {
        let mut lane = ArqTxWindow::new(Lane::ReliableBulk, Default::default(), 4096, 1147);
        assert!(
            lane.enqueue(OutboundMessage::reliable_bulk(vec![1; 1500]))
                .is_ok()
        );
        let budget = TxChunkBudget {
            max_bytes: 1200,
            cwnd_remaining_bytes: 4096,
            allow_min_progress: true,
            cap_unadmitted_probe: false,
        };
        let rtt = RttEstimator::default();
        let mut bytes = lane
            .emit(Timestamp::ZERO, budget, &mut vec![], &rtt)
            .map_or(0, |(_, n, _)| n);
        assert!(bytes > 500);
        lane.refragment_for_max_chunk_payload(500);
        for _ in 0..4 {
            bytes += lane
                .emit(Timestamp::ZERO, budget, &mut vec![], &rtt)
                .map_or(0, |(_, n, _)| n);
        }
        assert_eq!(bytes, 1500);
    }

    #[test]
    fn timer_expiration_does_not_charge_a_surviving_chunk() {
        let mut lane = ArqTxWindow::new(Lane::ReliableOrdered, Default::default(), 4096, 1147);
        assert!(
            lane.enqueue(OutboundMessage::reliable_ordered(vec![1; 40]))
                .is_ok()
        );
        let budget = TxChunkBudget {
            max_bytes: 1200,
            cwnd_remaining_bytes: 1200,
            allow_min_progress: true,
            cap_unadmitted_probe: false,
        };
        let rtt = RttEstimator::default();
        let first = lane.emit(Timestamp::ZERO, budget, &mut vec![], &rtt);
        let now = Timestamp::from_millis(10000);
        let mut losses = 0;
        for _ in 0..2 {
            lane.drive_timers(now, |_, _, _| losses += 1);
        }
        assert_eq!(losses, 1);
        lane.refragment_for_max_chunk_payload(500);
        assert_eq!(lane.telemetry().software_retransmits, 0);
        let retry = lane.emit(now, budget, &mut vec![], &rtt);
        assert_eq!(retry.map(|x| x.0), first.map(|x| x.0));
        assert_eq!(lane.telemetry().software_retransmits, 1);
    }
    #[test]
    fn cascade_preflight_reserves_even_unmodified_chunks_at_sequence_exhaustion() {
        let mut lane = ArqTxWindow::new(Lane::ReliableOrdered, Default::default(), 2048, 1147);
        for len in [1000, 1] {
            assert!(
                lane.enqueue(OutboundMessage::reliable_ordered(vec![1; len]))
                    .is_ok()
            );
            let sent = lane.emit(
                Timestamp::ZERO,
                TxChunkBudget {
                    max_bytes: 1200,
                    cwnd_remaining_bytes: 1200,
                    allow_min_progress: true,
                    cap_unadmitted_probe: false,
                },
                &mut vec![],
                &RttEstimator::default(),
            );
            assert!(sent.is_some());
        }
        // Two replacement parts and the single displaced successor need three fresh IDs.
        lane.highest_sent_seq = u32::MAX - 3;
        assert!(!lane.can_refragment_for_max_chunk_payload(500));
        lane.refragment_for_max_chunk_payload(500);
        assert!(lane.pending_chunks.is_empty());
        lane.highest_sent_seq -= 1;
        assert!(lane.can_refragment_for_max_chunk_payload(500));
        lane.refragment_for_max_chunk_payload(500);
        assert_eq!(lane.next_chunk_seq, u32::MAX);
        assert_eq!(lane.queued_bytes, 1001);
        assert_eq!(lane.unacked_bytes, 0);
        assert_eq!(
            lane.pending_chunks
                .iter()
                .map(|c| (c.msg_id, c.part_idx))
                .collect::<Vec<_>>(),
            [(1, 0), (1, 1), (2, 0)]
        );
    }

    #[test]
    fn paid_bulk_slot_accepts_out_of_order_parts_at_full_capacity() {
        let mut global = crate::fragment::ReassemblyLedger::new(4416);
        let mut peer = crate::fragment::ReassemblyLedger::new(4416);
        let mut lane = ReliableLaneState::new(Lane::ReliableBulk, Default::default(), 2048, 800);
        let mut out = Vec::new();
        for (seq, data) in [
            (1, [1; 800].as_slice()),
            (3, [3; 448].as_slice()),
            (2, [2; 800].as_slice()),
        ] {
            lane.on_chunk(
                SessionId::new(1, 1),
                IncomingChunk {
                    lane: Lane::ReliableBulk,
                    chunk_seq: seq,
                    msg_id: 1,
                    part_idx: (seq - 1) as u16,
                    part_count: 3,
                    declared_total_bytes: 2048,
                    data,
                },
                Timestamp::ZERO,
                &mut out,
                &mut Credits {
                    peer: &mut peer,
                    global: &mut global,
                },
            );
            if seq == 3 {
                assert_eq!(lane.rx.rx_sack, 2);
                assert_eq!(global.used(), 4416);
            }
        }
        assert_eq!(lane.rx.rx_una, 3);
        assert_eq!((peer.used(), global.used()), (0, 0));
        assert!(matches!(out.as_slice(), [message] if message.payload.len() == 2048));
    }

    #[test]
    fn two_step_bulk_shrink_keeps_successor_behind_replacement_head()
    -> Result<(), crate::wire::WireError> {
        use crate::wire::{WireError, decode_inner_frames_bounded};
        let limits = reelback_core::ReassemblyBudget {
            max_per_peer_reassembly_bytes: 89_789,
            max_global_reassembly_bytes: 89_789,
            ..Default::default()
        };
        let mut peer = crate::fragment::ReassemblyLedger::new(limits.max_per_peer_reassembly_bytes);
        let mut global = crate::fragment::ReassemblyLedger::new(limits.max_global_reassembly_bytes);
        let payload = |mtu: usize| mtu - DATA_OVERHEAD_BYTES - INNER_RELIABLE_CHUNK_HEADER_BYTES;
        let mut lane = ReliableLaneState::new(
            Lane::ReliableBulk,
            Default::default(),
            crate::fragment::message_ceiling(limits),
            payload(1200),
        );
        for (byte, len) in [(1, 44_733), (2, 1_046)] {
            assert!(
                lane.tx
                    .enqueue(OutboundMessage::reliable_bulk(vec![byte; len]))
                    .is_ok()
            );
        }
        let now = Timestamp::ZERO;
        let mut rtt = RttEstimator::default();
        let budget = |mtu: usize| TxChunkBudget {
            max_bytes: mtu - DATA_OVERHEAD_BYTES,
            cwnd_remaining_bytes: usize::MAX,
            allow_min_progress: true,
            cap_unadmitted_probe: false,
        };
        lane.tx.refragment_for_max_chunk_payload(payload(1024));
        // Lose a full window: 47 head parts and the first 523-byte successor part.
        for _ in 0..48 {
            assert!(lane.tx.emit(now, budget(1024), &mut vec![], &rtt).is_some());
        }
        assert_eq!(lane.tx.pending_chunks.len(), 1);
        lane.tx.refragment_for_max_chunk_payload(payload(576));
        let mut delivered = vec![];
        for _ in 0..160 {
            // Race the original successor against its skip. Even at UNA + 1
            // this fragment must leave the entire replacement head credit free.
            if lane.rx.rx_una == 47 {
                lane.on_chunk(
                    SessionId::new(1, 1),
                    IncomingChunk {
                        lane: Lane::ReliableBulk,
                        chunk_seq: 48,
                        msg_id: 2,
                        part_idx: 0,
                        part_count: 2,
                        declared_total_bytes: 1_046,
                        data: &[2; 523],
                    },
                    now,
                    &mut delivered,
                    &mut Credits {
                        peer: &mut peer,
                        global: &mut global,
                    },
                );
                assert_eq!((lane.rx.rx_una, peer.used(), global.used()), (47, 0, 0));
            }
            let mut wire = vec![];
            let Some((seq, _, _)) = lane.tx.emit(now, budget(576), &mut wire, &rtt) else {
                break;
            };
            let mut frames = vec![];
            decode_inner_frames_bounded(&wire, 1, &mut frames)?;
            match frames.first().copied() {
                Some(InnerFrame::ReliableSkip { chunk_seq, .. }) => lane.rx.on_skip(chunk_seq, now),
                Some(InnerFrame::ReliableChunk {
                    chunk_seq,
                    msg_id,
                    part_idx,
                    part_count,
                    declared_total_bytes,
                    data,
                    ..
                }) => {
                    lane.on_chunk(
                        SessionId::new(1, 1),
                        IncomingChunk {
                            lane: Lane::ReliableBulk,
                            chunk_seq,
                            msg_id,
                            part_idx,
                            part_count,
                            declared_total_bytes,
                            data,
                        },
                        now,
                        &mut delivered,
                        &mut Credits {
                            peer: &mut peer,
                            global: &mut global,
                        },
                    );
                }
                _ => return Err(WireError::OutOfBounds),
            }
            assert_eq!(lane.rx.rx_una, seq);
            lane.tx
                .on_ack(lane.rx.rx_una, lane.rx.rx_sack, seq, now, &mut rtt);
        }
        assert!(!lane.tx.has_backlog());
        assert_eq!((peer.used(), global.used()), (0, 0));
        assert!(
            matches!(delivered.as_slice(), [a,b] if a.payload == vec![1;44_733] && b.payload == vec![2;1_046])
        );
        Ok(())
    }

    #[test]
    fn full_bulk_budget_survives_tail_first_pmtu_drops() {
        let cap = 4 * (2048 + 128 + 35 * 64);
        let mut global = crate::fragment::ReassemblyLedger::new(cap);
        let mut peer = crate::fragment::ReassemblyLedger::new(cap);
        let mut lane = ReliableLaneState::new(Lane::ReliableBulk, Default::default(), 2048, 1147);
        let mut delivered = vec![];
        let mut seq = 0;
        for mtu in [1200, 1024, 576] {
            let data = [8; 2048];
            let chunk = mtu - DATA_OVERHEAD_BYTES - INNER_RELIABLE_CHUNK_HEADER_BYTES;
            let parts = data.chunks(chunk);
            let count = parts.len() as u16;
            for (part_idx, data) in parts.enumerate().rev() {
                for msg_id in 1..=4 {
                    seq += 1;
                    lane.on_chunk(
                        SessionId::new(1, 1),
                        IncomingChunk {
                            lane: Lane::ReliableBulk,
                            chunk_seq: seq,
                            msg_id,
                            part_idx: part_idx as u16,
                            part_count: count,
                            declared_total_bytes: 2048,
                            data,
                        },
                        Timestamp::ZERO,
                        &mut delivered,
                        &mut Credits {
                            peer: &mut peer,
                            global: &mut global,
                        },
                    );
                    assert_eq!(lane.rx.rx_una, seq);
                }
                assert_eq!(global.used(), if part_idx == 0 { 0 } else { cap });
                if mtu != 576 {
                    break;
                }
            }
        }
        assert_eq!(delivered.len(), 4);
        assert!(delivered.iter().all(|m| m.payload == [8; 2048]));
    }

    #[test]
    fn bulk_reassembly_charges_metadata_rejects_invalid_parts_and_releases_orphans() {
        let cap = 16384;
        let mut global = crate::fragment::ReassemblyLedger::new(cap);
        let mut peer = crate::fragment::ReassemblyLedger::new(cap);
        let mut lane = ReliableLaneState::new(Lane::ReliableBulk, Default::default(), 2048, 1147);
        let session = SessionId::new(1, 1);
        let mut out = vec![];
        let chunk = IncomingChunk {
            lane: Lane::ReliableBulk,
            chunk_seq: 1,
            msg_id: 1,
            part_idx: 0,
            part_count: 2,
            declared_total_bytes: 2048,
            data: &[4; 1024],
        };
        for bad in [
            IncomingChunk {
                part_count: 0,
                ..chunk
            },
            IncomingChunk {
                part_idx: 2,
                ..chunk
            },
            IncomingChunk {
                declared_total_bytes: u32::MAX,
                ..chunk
            },
            IncomingChunk {
                declared_total_bytes: 512,
                ..chunk
            },
            IncomingChunk {
                part_count: u16::MAX,
                ..chunk
            },
        ] {
            lane.on_chunk(
                session,
                bad,
                Timestamp::ZERO,
                &mut out,
                &mut Credits {
                    peer: &mut peer,
                    global: &mut global,
                },
            );
        }
        assert_eq!(lane.rx.rx_una, 0);
        for msg_id in 1..=256 {
            lane.on_chunk(
                session,
                IncomingChunk {
                    chunk_seq: lane.rx.rx_una + 1,
                    msg_id,
                    ..chunk
                },
                Timestamp::ZERO,
                &mut out,
                &mut Credits {
                    peer: &mut peer,
                    global: &mut global,
                },
            );

            assert!(global.used() <= 16384);
        }
        assert!(out.is_empty());
        assert!((1..16).contains(&lane.rx.rx_una));
        peer.close(&mut global);

        assert_eq!(global.used(), 0);
    }
}
