//! Per-lane KCP-style selective ARQ (UNA + 64-bit SACK, 1.5x RTO backoff, fast retransmit
//! after 2 out-of-order skips with per-RTT recovery ceiling) with semantically separated receivers:
//! - `Lane::ReliableBulk`: unordered [`reelback_core::LazyFragmentPool`] aligned with
//!   `max_reliable_message` and never silently evicting live ARQ-ACKed transfers.
//! - `Lane::ReliableOrdered`: single-source-of-truth `OrderedStreamReceiver` combining partial
//!   multi-part assembly and out-of-order FIFO buffering under one metadata-aware byte budget,
//!   OOM-safe final assembly, and zero silent fragment TTL eviction.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;

use reelback_core::{
    InboundMessage, Lane, LaneTelemetry, LazyFragmentPool, OutboundMessage, RejectedMessage,
    RttEstimator, SendError, SessionId, Timestamp,
};
use reelback_wire::DecodeBudget;

use crate::wire::{INNER_RELIABLE_CHUNK_HEADER_BYTES, InnerFrame, encode_inner_frame};

/// Maximum in-flight window size matching the 64-bit selective ACK bitmask.
pub const MAX_ARQ_WINDOW_CHUNKS: usize = 64;

/// Conservative per-slot heap metadata accounting on `OrderedStreamReceiver` to prevent
/// many-part tiny-chunk heap amplification past `max_ordered_pending_bytes`.
const ORDERED_SLOT_OVERHEAD_BYTES: usize = 64;
const ORDERED_PART_OVERHEAD_BYTES: usize = 32;
/// Maximum blackhole MTU re-fragmentation upgrades permitted per in-flight ordered slot.
const MAX_SLOT_REFRAGMENTS: u8 = 3;

/// Tuning parameters for each reliable semantic lane (`ReliableBulk` and `ReliableOrdered`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReliableLaneConfig {
    /// Maximum logical messages queued or in-flight per lane before returning `WouldBlock`.
    pub max_queued_messages: usize,
    /// Maximum cumulative payload bytes queued or in-flight per lane.
    pub max_queued_bytes: usize,
    /// Maximum simultaneous in-flight unacknowledged chunks (`1..=64`).
    pub max_in_flight_chunks: usize,
    /// Maximum payload bytes per single reliable chunk.
    pub max_chunk_payload: usize,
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
    /// Fragment reassembly TTL parameter preserved for config compatibility (live ARQ sessions
    /// retain transfers until completion or session close/idle timeout).
    pub fragment_ttl_us: u64,
}

impl Default for ReliableLaneConfig {
    fn default() -> Self {
        Self {
            max_queued_messages: 256,
            max_queued_bytes: 2 * 1024 * 1024,
            max_in_flight_chunks: 48,
            max_chunk_payload: 1080,
            initial_rto_us: 100_000,
            min_rto_us: 30_000,
            max_rto_us: 2_000_000,
            fast_resend_threshold: 2,
            delayed_ack_us: 10_000,
            max_ordered_window: 128,
            max_ordered_pending_bytes: 1024 * 1024,
            fragment_ttl_us: 10_000_000,
        }
    }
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
    message_buf: Arc<[u8]>,
    offset: usize,
    len: usize,
}

impl ChunkData {
    #[inline]
    fn payload(&self) -> &[u8] {
        self.message_buf
            .get(self.offset..self.offset.saturating_add(self.len))
            .unwrap_or(&[])
    }
}

/// Progress reported by [`ReliableLaneState::on_ack`] for congestion control & goodput telemetry.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AckProgress {
    pub(crate) acked_bytes: usize,
    pub(crate) max_acked_chunk_payload: usize,
    pub(crate) rtt_sample_us: Option<u64>,
}

/// Metadata reported when [`ReliableLaneState::write_tx_chunk_fitting`] emits a retransmission.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetransmitInfo {
    pub(crate) is_rto: bool,
    pub(crate) chunk_payload_len: usize,
    pub(crate) first_sent_at: Timestamp,
}

/// Outcome of attempting to encode one reliable chunk into an outbound packet.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TxChunkOutcome {
    pub(crate) wrote: bool,
    pub(crate) retransmitted: Option<RetransmitInfo>,
}

#[derive(Debug, Clone)]
struct InFlightChunk {
    chunk: ChunkData,
    first_sent_at: Timestamp,
    last_sent_at: Timestamp,
    rto_us: u64,
    retransmit_count: u32,
    fastack_skips: u16,
    /// Minimum `highest_acked` required before another fast-retransmit can fire (prevents
    /// intra-RTT fast-retransmit storms from ACKs already in flight before recovery).
    fast_resend_after_seq: u32,
}

/// Borrowed incoming chunk descriptor passed from wire frame decoding into [`ReliableLaneState::on_chunk`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct IncomingChunk<'a> {
    pub(crate) chunk_seq: u32,
    pub(crate) msg_id: u32,
    pub(crate) part_idx: u16,
    pub(crate) part_count: u16,
    pub(crate) declared_total_bytes: u32,
    pub(crate) data: &'a [u8],
}

#[inline]
const fn ordered_slot_budget(declared_len: usize, part_count: u16) -> usize {
    declared_len
        .saturating_add(ORDERED_SLOT_OVERHEAD_BYTES)
        .saturating_add((part_count as usize).saturating_mul(ORDERED_PART_OVERHEAD_BYTES))
}

#[derive(Debug)]
enum OrderedSlot {
    /// Partially reassembled multi-part ordered message (allocated lazily as chunks arrive).
    Inflight {
        part_count: u16,
        declared_total_bytes: usize,
        reserved_budget: usize,
        received_parts: u16,
        received_bytes: usize,
        refragment_count: u8,
        parts: BTreeMap<u16, Vec<u8>>,
    },
    /// Completed out-of-order message awaiting `next_msg_id` to advance to its `msg_id`.
    Complete {
        received_at: Timestamp,
        reserved_budget: usize,
        payload: Vec<u8>,
    },
}

/// Single-source-of-truth ordered stream receiver for `Lane::ReliableOrdered`.
///
/// Invariant: `ooo_reserved_bytes` ALWAYS equals the sum of `reserved_budget` across all entries
/// in `slots` with `u64::from(msg_id) > next_msg_id`. The head-of-line message
/// (`u64::from(msg_id) == next_msg_id`) never consumes `ooo_reserved_bytes`, so the ordered stream
/// can never deadlock against `max_buffered_bytes`.
#[derive(Debug)]
struct OrderedStreamReceiver {
    next_msg_id: u64,
    max_window: u64,
    max_buffered_bytes: usize,
    max_part_count: u16,
    ooo_reserved_bytes: usize,
    slots: BTreeMap<u32, OrderedSlot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrderedChunkOutcome {
    /// Chunk accepted (or redundant duplicate of an already-received/delivered message): ACK `chunk_seq`.
    Ack,
    /// Chunk rejected (outside window, over budget, OOM, or malformed): do NOT ACK `chunk_seq`.
    RejectNoAck,
}

impl OrderedStreamReceiver {
    fn new(max_window: u32, max_buffered_bytes: usize, max_reliable_message: usize) -> Self {
        let max_part_count = max_reliable_message
            .div_ceil(64)
            .clamp(1, usize::from(u16::MAX)) as u16;
        Self {
            next_msg_id: 1,
            max_window: u64::from(max_window.max(1)),
            max_buffered_bytes,
            max_part_count,
            ooo_reserved_bytes: 0,
            slots: BTreeMap::new(),
        }
    }

    fn update_max_reliable_message(&mut self, max_reliable_message: usize) {
        self.max_part_count = max_reliable_message
            .div_ceil(64)
            .clamp(1, usize::from(u16::MAX)) as u16;
    }

    fn clear(&mut self) {
        self.slots.clear();
        self.ooo_reserved_bytes = 0;
    }

    fn on_chunk(
        &mut self,
        session: SessionId,
        lane: Lane,
        chunk: IncomingChunk<'_>,
        now: Timestamp,
        out_messages: &mut Vec<InboundMessage>,
    ) -> OrderedChunkOutcome {
        let IncomingChunk {
            msg_id,
            part_idx,
            part_count,
            declared_total_bytes,
            data,
            ..
        } = chunk;
        let msg_id_u64 = u64::from(msg_id);
        let declared_len = declared_total_bytes as usize;

        if msg_id_u64 < self.next_msg_id {
            return OrderedChunkOutcome::Ack;
        }
        if msg_id_u64 - self.next_msg_id >= self.max_window {
            return OrderedChunkOutcome::RejectNoAck;
        }
        if part_count > self.max_part_count {
            return OrderedChunkOutcome::RejectNoAck;
        }
        if part_count > 1 {
            if data.is_empty() || usize::from(part_count) > declared_len {
                return OrderedChunkOutcome::RejectNoAck;
            }
        } else if data.len() != declared_len {
            return OrderedChunkOutcome::RejectNoAck;
        }
        if data.len() > declared_len {
            return OrderedChunkOutcome::RejectNoAck;
        }

        let is_ooo = msg_id_u64 > self.next_msg_id;

        // Bounded blackhole MTU re-fragmentation upgrade: if a sender shrunk path MTU mid-flight
        // (e.g. tiny tail arrived while full-size chunks were blackholed), allow replacing an
        // incomplete slot strictly when `declared_len` matches, `part_count` strictly increases,
        // `refragment_count < MAX_SLOT_REFRAGMENTS`, and the new metadata budget fits.
        let mut upgraded_refragment: Option<u8> = None;
        if let Some(OrderedSlot::Inflight {
            part_count: cur_pc,
            declared_total_bytes: cur_len,
            reserved_budget: cur_budget,
            refragment_count,
            ..
        }) = self.slots.get(&msg_id)
            && *cur_len == declared_len
            && part_count > *cur_pc
            && *refragment_count < MAX_SLOT_REFRAGMENTS
        {
            let remaining_parts = usize::from(part_count - 1);
            if data.len().saturating_add(remaining_parts) > declared_len {
                return OrderedChunkOutcome::RejectNoAck;
            }
            let new_budget = ordered_slot_budget(declared_len, part_count);
            if is_ooo {
                let base = self.ooo_reserved_bytes.saturating_sub(*cur_budget);
                if base.saturating_add(new_budget) > self.max_buffered_bytes {
                    return OrderedChunkOutcome::RejectNoAck;
                }
            }
            let next_refrag = refragment_count.saturating_add(1);
            if let Some(OrderedSlot::Inflight {
                reserved_budget: old_budget,
                ..
            }) = self.slots.remove(&msg_id)
            {
                self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_sub(old_budget);
            }
            upgraded_refragment = Some(next_refrag);
        }

        if let Some(existing) = self.slots.get(&msg_id) {
            let completing_now = match existing {
                OrderedSlot::Complete { .. } => return OrderedChunkOutcome::Ack,
                OrderedSlot::Inflight {
                    part_count: cur_pc,
                    declared_total_bytes: cur_len,
                    received_parts,
                    received_bytes,
                    parts,
                    ..
                } => {
                    if *cur_pc != part_count || *cur_len != declared_len {
                        return OrderedChunkOutcome::RejectNoAck;
                    }
                    if parts.contains_key(&part_idx) {
                        return OrderedChunkOutcome::Ack;
                    }
                    let Some(new_bytes) = received_bytes.checked_add(data.len()) else {
                        return OrderedChunkOutcome::RejectNoAck;
                    };
                    let new_parts = received_parts.saturating_add(1);
                    let remaining_parts = usize::from(part_count.saturating_sub(new_parts));
                    if new_bytes.saturating_add(remaining_parts) > declared_len {
                        return OrderedChunkOutcome::RejectNoAck;
                    }
                    if new_parts == part_count && new_bytes != declared_len {
                        return OrderedChunkOutcome::RejectNoAck;
                    }
                    new_parts == part_count
                }
            };

            // OOM-safe final assembly: reserve final buffer BEFORE removing/mutating `self.slots`
            // so a transient allocation failure never destroys already-ACKed parts!
            if completing_now {
                let mut assembled = Vec::new();
                if assembled.try_reserve_exact(declared_len).is_err() {
                    return OrderedChunkOutcome::RejectNoAck;
                }
                if let Some(OrderedSlot::Inflight {
                    reserved_budget,
                    parts,
                    ..
                }) = self.slots.remove(&msg_id)
                {
                    let mut final_written = false;
                    for (idx, part) in parts {
                        if !final_written && part_idx < idx {
                            assembled.extend_from_slice(data);
                            final_written = true;
                        }
                        assembled.extend_from_slice(&part);
                    }
                    if !final_written {
                        assembled.extend_from_slice(data);
                    }
                    if is_ooo {
                        // Release per-part metadata overhead when compacting to `Complete`.
                        let complete_budget = ordered_slot_budget(assembled.len(), 1);
                        let delta = reserved_budget.saturating_sub(complete_budget);
                        self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_sub(delta);
                        self.slots.insert(
                            msg_id,
                            OrderedSlot::Complete {
                                received_at: now,
                                reserved_budget: complete_budget,
                                payload: assembled,
                            },
                        );
                    } else {
                        self.deliver_head_and_drain(session, lane, now, assembled, out_messages);
                    }
                }
                return OrderedChunkOutcome::Ack;
            }

            let mut chunk_buf = Vec::new();
            if chunk_buf.try_reserve_exact(data.len()).is_err() {
                return OrderedChunkOutcome::RejectNoAck;
            }
            chunk_buf.extend_from_slice(data);

            if let Some(OrderedSlot::Inflight {
                received_parts,
                received_bytes,
                parts,
                ..
            }) = self.slots.get_mut(&msg_id)
            {
                parts.insert(part_idx, chunk_buf);
                *received_parts = received_parts.saturating_add(1);
                *received_bytes = received_bytes.saturating_add(data.len());
            }
            return OrderedChunkOutcome::Ack;
        }

        // Brand-new `msg_id`: enforce remaining-part minimum byte bound (1 B per remaining part).
        if part_count > 1 {
            let remaining_parts = usize::from(part_count - 1);
            if data.len().saturating_add(remaining_parts) > declared_len {
                return OrderedChunkOutcome::RejectNoAck;
            }
        }

        let slot_budget = ordered_slot_budget(declared_len, part_count);
        if is_ooo && self.ooo_reserved_bytes.saturating_add(slot_budget) > self.max_buffered_bytes {
            return OrderedChunkOutcome::RejectNoAck;
        }

        let mut payload = Vec::new();
        if payload.try_reserve_exact(data.len()).is_err() {
            return OrderedChunkOutcome::RejectNoAck;
        }
        payload.extend_from_slice(data);

        if part_count == 1 {
            if is_ooo {
                self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_add(slot_budget);
                self.slots.insert(
                    msg_id,
                    OrderedSlot::Complete {
                        received_at: now,
                        reserved_budget: slot_budget,
                        payload,
                    },
                );
            } else {
                self.deliver_head_and_drain(session, lane, now, payload, out_messages);
            }
        } else {
            let mut parts = BTreeMap::new();
            parts.insert(part_idx, payload);
            if is_ooo {
                self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_add(slot_budget);
            }
            self.slots.insert(
                msg_id,
                OrderedSlot::Inflight {
                    part_count,
                    declared_total_bytes: declared_len,
                    reserved_budget: if is_ooo { slot_budget } else { 0 },
                    received_parts: 1,
                    received_bytes: data.len(),
                    refragment_count: upgraded_refragment.unwrap_or(0),
                    parts,
                },
            );
        }
        OrderedChunkOutcome::Ack
    }

    fn deliver_head_and_drain(
        &mut self,
        session: SessionId,
        lane: Lane,
        now: Timestamp,
        head_payload: Vec<u8>,
        out_messages: &mut Vec<InboundMessage>,
    ) {
        out_messages.push(InboundMessage {
            session,
            lane,
            received_at: now,
            payload: head_payload,
        });
        self.next_msg_id = self.next_msg_id.saturating_add(1);

        while let Ok(next_u32) = u32::try_from(self.next_msg_id) {
            let is_complete = matches!(
                self.slots.get(&next_u32),
                Some(OrderedSlot::Complete { .. })
            );
            if !is_complete {
                break;
            }
            if let Some(OrderedSlot::Complete {
                received_at,
                reserved_budget,
                payload,
            }) = self.slots.remove(&next_u32)
            {
                self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_sub(reserved_budget);
                out_messages.push(InboundMessage {
                    session,
                    lane,
                    received_at,
                    payload,
                });
                self.next_msg_id = self.next_msg_id.saturating_add(1);
            }
        }

        // If the new head-of-line message is already in-flight, release its out-of-order
        // reservation so `ooo_reserved_bytes == sum_{id > next_msg_id} reserved_budget` holds.
        if let Ok(next_u32) = u32::try_from(self.next_msg_id)
            && let Some(OrderedSlot::Inflight {
                reserved_budget, ..
            }) = self.slots.get_mut(&next_u32)
        {
            self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_sub(*reserved_budget);
            *reserved_budget = 0;
        }
    }
}

#[derive(Debug)]
enum LaneReceiver {
    UnorderedBulk(LazyFragmentPool),
    OrderedStream(OrderedStreamReceiver),
}

/// Independent reliable channel engine serving either `Lane::ReliableBulk` (unordered) or
/// `Lane::ReliableOrdered` (strict FIFO by `msg_id`).
#[derive(Debug)]
pub(crate) struct ReliableLaneState {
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
    unacked_msg_parts: BTreeMap<u32, u16>,
    queued_bytes: usize,
    unacked_bytes: usize,
    software_retransmits: u64,
    // Receive state
    rx_una: u32,
    rx_sack: u64,
    last_rx_seq: u32,
    ack_dirty: bool,
    ack_immediate: bool,
    ack_dirty_since: Timestamp,
    receiver: LaneReceiver,
}

impl ReliableLaneState {
    pub(crate) fn new(
        lane: Lane,
        ordered: bool,
        config: ReliableLaneConfig,
        max_reliable_message: usize,
        mut decode_budget: DecodeBudget,
    ) -> Self {
        let mut cfg = config;
        cfg.max_in_flight_chunks = cfg.max_in_flight_chunks.clamp(1, MAX_ARQ_WINDOW_CHUNKS);
        cfg.max_chunk_payload = cfg.max_chunk_payload.max(64);
        cfg.fast_resend_threshold = cfg.fast_resend_threshold.max(1);
        cfg.max_ordered_window = cfg.max_ordered_window.max(1);

        // Keep `LazyFragmentPool` aligned with configured `max_reliable_message` (including
        // per-transfer 128 B + per-part 64 B metadata accounting) so raising
        // `UdpConfig::max_reliable_message` or using small chunks never creates a receiver wedge.
        decode_budget.max_reliable_message_bytes = decode_budget
            .max_reliable_message_bytes
            .max(max_reliable_message);
        let max_parts = max_reliable_message.div_ceil(64).min(usize::from(u16::MAX));
        let min_peer_budget = max_reliable_message
            .saturating_add(128)
            .saturating_add(max_parts.saturating_mul(64))
            .saturating_mul(2);
        decode_budget.max_per_peer_reassembly_bytes = decode_budget
            .max_per_peer_reassembly_bytes
            .max(min_peer_budget);
        decode_budget.max_global_reassembly_bytes = decode_budget
            .max_global_reassembly_bytes
            .max(decode_budget.max_per_peer_reassembly_bytes);

        let receiver = if ordered {
            LaneReceiver::OrderedStream(OrderedStreamReceiver::new(
                cfg.max_ordered_window,
                cfg.max_ordered_pending_bytes,
                max_reliable_message,
            ))
        } else {
            // Live ARQ sessions must never silently TTL-evict ACKed bulk fragments; dead peers
            // are reclaimed via `clear_session` on disconnect or `idle_timeout_us`.
            LaneReceiver::UnorderedBulk(LazyFragmentPool::new(decode_budget, u64::MAX))
        };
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
            unacked_msg_parts: BTreeMap::new(),
            queued_bytes: 0,
            unacked_bytes: 0,
            software_retransmits: 0,
            rx_una: 0,
            rx_sack: 0,
            last_rx_seq: 0,
            ack_dirty: false,
            ack_immediate: false,
            ack_dirty_since: Timestamp::ZERO,
            receiver,
        }
    }

    pub(crate) fn update_max_reliable_message(&mut self, max_reliable_message: usize) {
        self.max_reliable_message = max_reliable_message;
        if let LaneReceiver::OrderedStream(stream) = &mut self.receiver {
            stream.update_max_reliable_message(max_reliable_message);
        }
    }

    pub(crate) fn update_max_chunk_payload(&mut self, max_chunk_payload: usize) {
        self.config.max_chunk_payload =
            self.config.max_chunk_payload.min(max_chunk_payload).max(64);
    }

    /// Shrinks `max_chunk_payload` and atomically re-fragments any oversized in-flight or pending
    /// messages while recycling removed `chunk_seq` slots so receiver `rx_una` never wedges.
    pub(crate) fn refragment_for_max_chunk_payload(&mut self, new_max_chunk: usize) {
        let clamped = self.config.max_chunk_payload.min(new_max_chunk).max(64);
        if clamped >= self.config.max_chunk_payload {
            return;
        }
        self.config.max_chunk_payload = clamped;

        let has_oversized = self.in_flight.values().any(|e| e.chunk.len > clamped)
            || self.pending_chunks.iter().any(|c| c.len > clamped);
        if !has_oversized {
            return;
        }

        // 1. Identify all messages that contain at least one chunk larger than `clamped`.
        let mut oversized_msgs: BTreeMap<u32, Arc<[u8]>> = BTreeMap::new();
        for entry in self.in_flight.values() {
            if entry.chunk.len > clamped {
                oversized_msgs
                    .entry(entry.chunk.msg_id)
                    .or_insert_with(|| Arc::clone(&entry.chunk.message_buf));
            }
        }
        for chunk in &self.pending_chunks {
            if chunk.len > clamped {
                oversized_msgs
                    .entry(chunk.msg_id)
                    .or_insert_with(|| Arc::clone(&chunk.message_buf));
            }
        }
        if oversized_msgs.is_empty() {
            return;
        }

        // 2. Pre-validate part counts, chunk_seq budget, and Bulk fresh msg_id budget atomically.
        let is_bulk = matches!(self.receiver, LaneReceiver::UnorderedBulk(_));
        let mut total_new_parts: usize = 0;
        for buf in oversized_msgs.values() {
            let parts = if buf.is_empty() {
                1
            } else {
                buf.len().div_ceil(clamped)
            };
            if u16::try_from(parts).is_err() {
                return;
            }
            total_new_parts = total_new_parts.saturating_add(parts);
        }
        let mut recycled_count = 0usize;
        for entry in self.in_flight.values() {
            if oversized_msgs.contains_key(&entry.chunk.msg_id) {
                recycled_count += 1;
            }
        }
        for chunk in &self.pending_chunks {
            if oversized_msgs.contains_key(&chunk.msg_id) {
                recycled_count += 1;
            }
        }
        let extra_seqs = total_new_parts.saturating_sub(recycled_count);
        let Ok(extra_seqs_u32) = u32::try_from(extra_seqs) else {
            return;
        };
        if self.next_chunk_seq.checked_add(extra_seqs_u32).is_none() {
            return;
        }
        if is_bulk {
            let Ok(msg_delta) = u32::try_from(oversized_msgs.len()) else {
                return;
            };
            if self.next_msg_id.checked_add(msg_delta).is_none() {
                return;
            }
        }

        // 3. Remove all unacked chunks of oversized messages and harvest their `chunk_seq`s sorted.
        let mut recycled_seqs: Vec<u32> = Vec::with_capacity(recycled_count);
        let mut removed_inflight_seqs: Vec<u32> = Vec::new();
        for (&seq, entry) in &self.in_flight {
            if oversized_msgs.contains_key(&entry.chunk.msg_id) {
                removed_inflight_seqs.push(seq);
            }
        }
        for seq in removed_inflight_seqs {
            if let Some(entry) = self.in_flight.remove(&seq) {
                self.unacked_bytes = self.unacked_bytes.saturating_sub(entry.chunk.len);
                self.queued_bytes = self.queued_bytes.saturating_sub(entry.chunk.len);
                recycled_seqs.push(seq);
            }
        }
        let mut kept_pending = VecDeque::with_capacity(self.pending_chunks.len());
        while let Some(chunk) = self.pending_chunks.pop_front() {
            if oversized_msgs.contains_key(&chunk.msg_id) {
                self.queued_bytes = self.queued_bytes.saturating_sub(chunk.len);
                recycled_seqs.push(chunk.chunk_seq);
            } else {
                kept_pending.push_back(chunk);
            }
        }
        for &old_msg_id in oversized_msgs.keys() {
            self.unacked_msg_parts.remove(&old_msg_id);
        }

        recycled_seqs.sort_unstable();
        let mut recycled_queue: VecDeque<u32> = recycled_seqs.into();

        // 4. Re-slice each oversized message at `clamped`, reusing recycled seqs first (zero gaps).
        let mut rebuilt: Vec<ChunkData> = Vec::with_capacity(total_new_parts);
        for (old_msg_id, buf) in oversized_msgs {
            let target_msg_id = if is_bulk {
                let id = self.next_msg_id;
                self.next_msg_id = self.next_msg_id.saturating_add(1);
                id
            } else {
                old_msg_id
            };
            let len = buf.len();
            let part_count = if len == 0 {
                1u16
            } else {
                len.div_ceil(clamped) as u16
            };
            let declared_total_bytes = u32::try_from(len).unwrap_or(u32::MAX);
            if len == 0 {
                let seq = recycled_queue.pop_front().unwrap_or_else(|| {
                    let s = self.next_chunk_seq;
                    self.next_chunk_seq = self.next_chunk_seq.saturating_add(1);
                    s
                });
                rebuilt.push(ChunkData {
                    chunk_seq: seq,
                    msg_id: target_msg_id,
                    part_idx: 0,
                    part_count: 1,
                    declared_total_bytes: 0,
                    message_buf: Arc::clone(&buf),
                    offset: 0,
                    len: 0,
                });
            } else {
                let mut offset = 0usize;
                let mut part_idx = 0u16;
                while offset < len {
                    let take = clamped.min(len - offset);
                    let seq = recycled_queue.pop_front().unwrap_or_else(|| {
                        let s = self.next_chunk_seq;
                        self.next_chunk_seq = self.next_chunk_seq.saturating_add(1);
                        s
                    });
                    rebuilt.push(ChunkData {
                        chunk_seq: seq,
                        msg_id: target_msg_id,
                        part_idx,
                        part_count,
                        declared_total_bytes,
                        message_buf: Arc::clone(&buf),
                        offset,
                        len: take,
                    });
                    offset += take;
                    part_idx = part_idx.saturating_add(1);
                }
            }
            self.unacked_msg_parts.insert(target_msg_id, part_count);
            self.queued_bytes = self.queued_bytes.saturating_add(len);
        }

        // Merge with any non-oversized pending chunks in strictly ascending `chunk_seq` order.
        rebuilt.extend(kept_pending);
        rebuilt.sort_unstable_by_key(|c| c.chunk_seq);
        self.pending_chunks = rebuilt.into();
        self.highest_sent_seq = self
            .in_flight
            .keys()
            .next_back()
            .copied()
            .unwrap_or(self.peer_una);
    }

    pub(crate) fn enqueue(&mut self, message: OutboundMessage) -> Result<(), RejectedMessage> {
        let len = message.payload.len();
        if len > self.max_reliable_message {
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual: len,
                    maximum: self.max_reliable_message,
                },
            });
        }
        if self.unacked_msg_parts.len() >= self.config.max_queued_messages
            || self.queued_bytes.saturating_add(len) > self.config.max_queued_bytes
        {
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }

        let chunk_cap = self.config.max_chunk_payload;
        let part_count_usize = if len == 0 { 1 } else { len.div_ceil(chunk_cap) };
        let Ok(part_count) = u16::try_from(part_count_usize) else {
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual: len,
                    maximum: usize::from(u16::MAX).saturating_mul(chunk_cap),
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

        let shared_buf: Arc<[u8]> = Arc::from(message.payload);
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
                    message_buf: Arc::clone(&shared_buf),
                    offset,
                    len: take,
                });
                offset += take;
                part_idx = part_idx.saturating_add(1);
                seq += 1;
            }
        }

        self.unacked_msg_parts.insert(msg_id, part_count);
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
                let bytes = entry.chunk.len;
                progress.acked_bytes = progress.acked_bytes.saturating_add(bytes);
                progress.max_acked_chunk_payload = progress.max_acked_chunk_payload.max(bytes);
                self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
                self.unacked_bytes = self.unacked_bytes.saturating_sub(bytes);
                if seq == echo_seq && entry.retransmit_count == 0 {
                    let sample = now.saturating_sub(entry.first_sent_at);
                    rtt.observe(sample);
                    progress.rtt_sample_us = Some(sample);
                }
                if let Some(rem) = self.unacked_msg_parts.get_mut(&entry.chunk.msg_id) {
                    *rem = rem.saturating_sub(1);
                    if *rem == 0 {
                        self.unacked_msg_parts.remove(&entry.chunk.msg_id);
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

    pub(crate) fn on_chunk(
        &mut self,
        session: SessionId,
        chunk: IncomingChunk<'_>,
        now: Timestamp,
        out_messages: &mut Vec<InboundMessage>,
    ) {
        let IncomingChunk {
            chunk_seq,
            msg_id,
            part_idx,
            part_count,
            declared_total_bytes,
            data,
        } = chunk;
        if chunk_seq == 0 || msg_id == 0 || part_count == 0 || part_idx >= part_count {
            return;
        }
        let declared_len = declared_total_bytes as usize;
        if declared_len > self.max_reliable_message {
            return;
        }

        // Duplicate check within or behind UNA: re-trigger ACK so sender stops retransmitting.
        if chunk_seq <= self.rx_una {
            self.mark_ack_dirty(now, true);
            self.last_rx_seq = chunk_seq;
            return;
        }
        let delta = chunk_seq - self.rx_una - 1;
        if delta >= 64 {
            // Outside 64-segment receive window: drop without ACKing so sender paces down.
            self.mark_ack_dirty(now, true);
            return;
        }
        if (self.rx_sack & (1u64 << delta)) != 0 {
            self.mark_ack_dirty(now, true);
            self.last_rx_seq = chunk_seq;
            return;
        }

        let lane = self.lane;
        match &mut self.receiver {
            LaneReceiver::UnorderedBulk(pool) => {
                let completed_payload = if part_count == 1 {
                    if data.len() != declared_len {
                        self.mark_ack_dirty(now, true);
                        return;
                    }
                    Some(data.to_vec())
                } else {
                    let header = reelback_core::FragmentHeader {
                        transfer_id: msg_id,
                        part_idx,
                        part_count,
                        declared_total_bytes: declared_len,
                    };
                    match pool.insert_fragment(session, header, data, now) {
                        Ok(maybe_payload) => maybe_payload,
                        Err(_) => {
                            self.mark_ack_dirty(now, true);
                            return;
                        }
                    }
                };
                self.accept_rx_seq(chunk_seq, delta, now);
                if let Some(payload) = completed_payload {
                    out_messages.push(InboundMessage {
                        session,
                        lane,
                        received_at: now,
                        payload,
                    });
                }
            }
            LaneReceiver::OrderedStream(stream) => {
                match stream.on_chunk(session, lane, chunk, now, out_messages) {
                    OrderedChunkOutcome::Ack => self.accept_rx_seq(chunk_seq, delta, now),
                    OrderedChunkOutcome::RejectNoAck => self.mark_ack_dirty(now, true),
                }
            }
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
            || now.saturating_sub(self.ack_dirty_since) >= self.config.delayed_ack_us;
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

    /// Encodes the next due retransmission or fresh chunk fitting within `max_bytes` directly into
    /// `out` without cloning the chunk payload.
    ///
    /// Retransmissions bypass `cwnd_remaining_bytes` so loss recovery never stalls; fresh chunks
    /// require `chunk.len <= cwnd_remaining_bytes` (or `allow_min_progress` when nothing is in
    /// flight so a single chunk always makes forward progress).
    pub(crate) fn write_tx_chunk_fitting(
        &mut self,
        now: Timestamp,
        max_bytes: usize,
        cwnd_remaining_bytes: usize,
        allow_min_progress: bool,
        rtt: &RttEstimator,
        out: &mut Vec<u8>,
    ) -> TxChunkOutcome {
        let base_rto = self.adaptive_rto_us(rtt);

        // 1. Prioritize fast-retransmit or RTO-expired in-flight chunks.
        let mut selected_seq: Option<(u32, bool)> = None;
        for (&seq, entry) in &self.in_flight {
            let wire_len = INNER_RELIABLE_CHUNK_HEADER_BYTES + entry.chunk.len;
            if wire_len > max_bytes {
                continue;
            }
            if entry.fastack_skips >= self.config.fast_resend_threshold {
                selected_seq = Some((seq, true));
                break;
            }
            if now.saturating_sub(entry.last_sent_at) >= entry.rto_us {
                selected_seq = Some((seq, false));
                break;
            }
        }

        if let Some((seq, is_fast)) = selected_seq
            && let Some(entry) = self.in_flight.get_mut(&seq)
        {
            let frame = InnerFrame::ReliableChunk {
                lane: self.lane,
                chunk_seq: entry.chunk.chunk_seq,
                msg_id: entry.chunk.msg_id,
                part_idx: entry.chunk.part_idx,
                part_count: entry.chunk.part_count,
                declared_total_bytes: entry.chunk.declared_total_bytes,
                data: entry.chunk.payload(),
            };
            if encode_inner_frame(&frame, out).is_err() {
                return TxChunkOutcome::default();
            }
            let info = RetransmitInfo {
                is_rto: !is_fast,
                chunk_payload_len: entry.chunk.len,
                first_sent_at: entry.first_sent_at,
            };
            entry.last_sent_at = now;
            entry.retransmit_count = entry.retransmit_count.saturating_add(1);
            entry.fastack_skips = 0;
            // Recovery ceiling: ignore ACKs for chunks already transmitted prior to this
            // retransmit (both fast and RTO), while allowing subsequent fast recovery once newer
            // post-retransmit chunks are sent and ACKed.
            entry.fast_resend_after_seq = self.highest_sent_seq.saturating_add(1);
            if !is_fast {
                // KCP 1.5x RTO backoff (gentler than TCP's 2x backoff).
                entry.rto_us = (entry.rto_us.saturating_mul(3) / 2)
                    .clamp(self.config.min_rto_us, self.config.max_rto_us);
            }
            self.software_retransmits = self.software_retransmits.saturating_add(1);
            return TxChunkOutcome {
                wrote: true,
                retransmitted: Some(info),
            };
        }

        // 2. Promote fresh pending chunk within sliding window (`<= peer_una + 64`, `max_in_flight_chunks`, & `cwnd`).
        if self.in_flight.len() >= self.config.max_in_flight_chunks {
            return TxChunkOutcome::default();
        }
        let Some(front) = self.pending_chunks.front() else {
            return TxChunkOutcome::default();
        };
        let max_allowed_seq = self.peer_una.saturating_add(MAX_ARQ_WINDOW_CHUNKS as u32);
        if front.chunk_seq > max_allowed_seq {
            return TxChunkOutcome::default();
        }
        if front.len > cwnd_remaining_bytes && !allow_min_progress {
            return TxChunkOutcome::default();
        }
        let wire_len = INNER_RELIABLE_CHUNK_HEADER_BYTES + front.len;
        if wire_len > max_bytes {
            return TxChunkOutcome::default();
        }
        let Some(chunk) = self.pending_chunks.pop_front() else {
            return TxChunkOutcome::default();
        };
        let frame = InnerFrame::ReliableChunk {
            lane: self.lane,
            chunk_seq: chunk.chunk_seq,
            msg_id: chunk.msg_id,
            part_idx: chunk.part_idx,
            part_count: chunk.part_count,
            declared_total_bytes: chunk.declared_total_bytes,
            data: chunk.payload(),
        };
        if encode_inner_frame(&frame, out).is_err() {
            self.pending_chunks.push_front(chunk);
            return TxChunkOutcome::default();
        }
        let payload_len = chunk.len;
        self.highest_sent_seq = self.highest_sent_seq.max(chunk.chunk_seq);
        self.unacked_bytes = self.unacked_bytes.saturating_add(payload_len);
        self.in_flight.insert(
            chunk.chunk_seq,
            InFlightChunk {
                chunk,
                first_sent_at: now,
                last_sent_at: now,
                rto_us: base_rto,
                retransmit_count: 0,
                fastack_skips: 0,
                fast_resend_after_seq: 0,
            },
        );
        TxChunkOutcome {
            wrote: true,
            retransmitted: None,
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

    pub(crate) fn next_ack_wakeup(&self, now: Timestamp) -> Option<Timestamp> {
        if !self.ack_dirty {
            return None;
        }
        if self.ack_immediate {
            Some(now)
        } else {
            Some(
                self.ack_dirty_since
                    .saturating_add_micros(self.config.delayed_ack_us),
            )
        }
    }

    pub(crate) fn next_tx_wakeup(&self, now: Timestamp) -> Option<Timestamp> {
        let mut earliest: Option<Timestamp> = None;
        let mut consider = |ts: Timestamp| {
            earliest = Some(match earliest {
                Some(cur) if cur < ts => cur,
                _ => ts,
            });
        };
        for entry in self.in_flight.values() {
            if entry.fastack_skips >= self.config.fast_resend_threshold {
                consider(now);
            } else {
                consider(entry.last_sent_at.saturating_add_micros(entry.rto_us));
            }
        }
        if !self.pending_chunks.is_empty()
            && self.in_flight.len() < self.config.max_in_flight_chunks
            && self.pending_chunks.front().is_some_and(|c| {
                c.chunk_seq <= self.peer_una.saturating_add(MAX_ARQ_WINDOW_CHUNKS as u32)
            })
        {
            consider(now);
        }
        earliest
    }

    pub(crate) fn clear_session(&mut self, session: SessionId) {
        match &mut self.receiver {
            LaneReceiver::UnorderedBulk(pool) => pool.clear_session(session),
            LaneReceiver::OrderedStream(stream) => stream.clear(),
        }
    }

    pub(crate) fn telemetry(&self) -> LaneTelemetry {
        LaneTelemetry {
            queued_messages: self.unacked_msg_parts.len(),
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
