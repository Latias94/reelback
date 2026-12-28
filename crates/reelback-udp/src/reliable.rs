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

use reelback_core::ReassemblyBudget;
use reelback_core::{
    InboundMessage, Lane, LaneTelemetry, LazyFragmentPool, OutboundMessage, RejectedMessage,
    RttEstimator, SendError, SessionId, Timestamp,
};

use crate::wire::{
    DATA_OVERHEAD_BYTES, INNER_RELIABLE_CHUNK_HEADER_BYTES, INNER_RELIABLE_SKIP_BYTES, InnerFrame,
    encode_inner_frame,
};

/// Maximum in-flight window size matching the 64-bit selective ACK bitmask.
pub const MAX_ARQ_WINDOW_CHUNKS: usize = 64;

/// Conservative per-slot heap metadata accounting on `OrderedStreamReceiver` to prevent
/// many-part tiny-chunk heap amplification past `max_ordered_pending_bytes`.
const ORDERED_SLOT_OVERHEAD_BYTES: usize = 64;
const ORDERED_PART_OVERHEAD_BYTES: usize = 32;
// The smallest chunk supported by the wire decoder and the PMTU downshift path.
pub(crate) const MIN_PMTU_PAYLOAD: usize = 64;
/// Maximum blackhole MTU re-fragmentation upgrades permitted per in-flight ordered slot.
const MAX_SLOT_REFRAGMENTS: u8 = reelback_core::transport::MAX_FRAGMENT_REFRAGMENTS;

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
    pub(crate) max_acked_wire_bytes: usize,
    pub(crate) rtt_sample_us: Option<u64>,
}

/// Metadata reported when [`ReliableLaneState::write_tx_chunk_fitting`] emits a retransmission.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetransmitInfo {
    pub(crate) is_rto: bool,
    pub(crate) last_tx_wire_bytes: usize,
    pub(crate) first_sent_at: Timestamp,
}

/// Per-packet emission budget passed to [`ReliableLaneState::write_tx_chunk_fitting`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct TxChunkBudget {
    pub(crate) max_bytes: usize,
    pub(crate) cwnd_remaining_bytes: usize,
    pub(crate) allow_min_progress: bool,
    pub(crate) allow_rto: bool,
}

/// Outcome of attempting to encode one reliable chunk into an outbound packet.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TxChunkOutcome {
    pub(crate) emitted_seq: Option<u32>,
    pub(crate) retransmitted: Option<RetransmitInfo>,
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
    /// Actual encrypted wire size of the UDP datagram that last carried this entry (so blackhole
    /// detection catches coalesced multi-chunk packets that exceed the path MTU).
    last_tx_wire_bytes: usize,
}

struct OversizedMsgPlan {
    buf: Arc<[u8]>,
    new_part_count: u16,
}

struct RefragmentPlan {
    cascade_from: Option<u32>,
    oversized: BTreeMap<u32, OversizedMsgPlan>,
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
            .div_ceil(MIN_PMTU_PAYLOAD)
            .saturating_add(usize::from(MAX_SLOT_REFRAGMENTS))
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
        // `refragment_count < MAX_SLOT_REFRAGMENTS`, the new metadata budget fits, and the new
        // chunk buffer allocates cleanly BEFORE removing the existing slot (OOM-safe).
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
            let mut payload = Vec::new();
            if payload.try_reserve_exact(data.len()).is_err() {
                return OrderedChunkOutcome::RejectNoAck;
            }
            payload.extend_from_slice(data);

            let next_refrag = refragment_count.saturating_add(1);
            if let Some(OrderedSlot::Inflight {
                reserved_budget: old_budget,
                ..
            }) = self.slots.remove(&msg_id)
            {
                self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_sub(old_budget);
            }
            let mut parts = BTreeMap::new();
            parts.insert(part_idx, payload);
            if is_ooo {
                self.ooo_reserved_bytes = self.ooo_reserved_bytes.saturating_add(new_budget);
            }
            self.slots.insert(
                msg_id,
                OrderedSlot::Inflight {
                    part_count,
                    declared_total_bytes: declared_len,
                    reserved_budget: if is_ooo { new_budget } else { 0 },
                    received_parts: 1,
                    received_bytes: data.len(),
                    refragment_count: next_refrag,
                    parts,
                },
            );
            return OrderedChunkOutcome::Ack;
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
                    refragment_count: 0,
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

#[derive(Debug)]
struct TxMessage {
    remaining_parts: u16,
    reserved_parts: u32,
    // Chunks are first sent in offset order, including after PMTU re-slicing.
    sent_prefix: usize,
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
    tx_messages: BTreeMap<u32, TxMessage>,
    reserved_parts: u32,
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

/// A v1 fragment count fits in sixteen bits, including after path MTU reduction.
pub(crate) fn max_refragmentable_message_bytes(payload: usize) -> usize {
    usize::from(u16::MAX - u16::from(MAX_SLOT_REFRAGMENTS)).saturating_mul(payload)
}

impl ReliableLaneState {
    pub(crate) fn new(
        lane: Lane,
        ordered: bool,
        config: ReliableLaneConfig,
        max_reliable_message: usize,
        mut reassembly_budget: ReassemblyBudget,
    ) -> Self {
        let mut cfg = config;
        if cfg.min_rto_us > cfg.max_rto_us {
            core::mem::swap(&mut cfg.min_rto_us, &mut cfg.max_rto_us);
        }
        cfg.max_in_flight_chunks = cfg.max_in_flight_chunks.clamp(1, MAX_ARQ_WINDOW_CHUNKS);
        cfg.max_chunk_payload = cfg.max_chunk_payload.max(64);
        cfg.fast_resend_threshold = cfg.fast_resend_threshold.max(1);
        cfg.max_ordered_window = cfg.max_ordered_window.max(1);

        // Keep `LazyFragmentPool` aligned with configured `max_reliable_message` (including
        // per-transfer 128 B + per-part 64 B metadata accounting) so raising
        // `UdpConfig::max_reliable_message` or using small chunks never creates a receiver wedge.
        reassembly_budget.max_reliable_message_bytes = reassembly_budget
            .max_reliable_message_bytes
            .max(max_reliable_message);
        let max_parts = max_reliable_message
            .div_ceil(MIN_PMTU_PAYLOAD)
            .saturating_add(usize::from(MAX_SLOT_REFRAGMENTS))
            .min(usize::from(u16::MAX));
        let min_peer_budget = max_reliable_message
            .saturating_add(128)
            .saturating_add(max_parts.saturating_mul(64))
            .saturating_mul(2);
        reassembly_budget.max_per_peer_reassembly_bytes = reassembly_budget
            .max_per_peer_reassembly_bytes
            .max(min_peer_budget);
        reassembly_budget.max_global_reassembly_bytes = reassembly_budget
            .max_global_reassembly_bytes
            .max(reassembly_budget.max_per_peer_reassembly_bytes);

        let receiver = if ordered {
            LaneReceiver::OrderedStream(OrderedStreamReceiver::new(
                cfg.max_ordered_window,
                cfg.max_ordered_pending_bytes,
                max_reliable_message,
            ))
        } else {
            // Live ARQ sessions must never silently TTL-evict ACKed bulk fragments; dead peers
            // are reclaimed via `clear_session` on disconnect or `idle_timeout_us`.
            LaneReceiver::UnorderedBulk(LazyFragmentPool::with_refragment_floor(
                reassembly_budget,
                u64::MAX,
                MIN_PMTU_PAYLOAD,
            ))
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
            tx_messages: BTreeMap::new(),
            reserved_parts: 0,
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

    fn plan_refragment(&self, clamped: usize) -> Option<RefragmentPlan> {
        let mut oversized_raw: BTreeMap<u32, (Arc<[u8]>, u16, bool)> = BTreeMap::new();
        for entry in self.in_flight.values() {
            if let InFlightPayload::Chunk(c) = &entry.payload
                && c.len > clamped
            {
                let rec = oversized_raw
                    .entry(c.msg_id)
                    .or_insert_with(|| (Arc::clone(&c.message_buf), c.part_count, true));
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
                    (
                        Arc::clone(&chunk.message_buf),
                        chunk.part_count,
                        partially_acked,
                    )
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
            .saturating_add(usize::from(MAX_SLOT_REFRAGMENTS))
            .clamp(1, usize::from(u16::MAX));
        let mut oversized = BTreeMap::new();
        let mut total_new_parts = 0usize;
        for (msg_id, (buf, old_part_count, might_exist_on_receiver)) in oversized_raw {
            let len = buf.len();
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
        // Later ordered messages may be outside the peer's receive window. Their old
        // sequences must not pin UNA ahead of the replacement head.
        let cascade_from = if self.lane == Lane::ReliableOrdered {
            oversized.keys().next().copied()
        } else {
            None
        };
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
        let clamped = self.config.max_chunk_payload.min(new_max_chunk).max(64);
        if clamped >= self.config.max_chunk_payload {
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
        let clamped = self.config.max_chunk_payload.min(new_max_chunk).max(64);
        if clamped >= self.config.max_chunk_payload {
            return;
        }
        let Some(plan) = self.plan_refragment(clamped) else {
            return;
        };
        self.config.max_chunk_payload = clamped;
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
            let len = msg_plan.buf.len();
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
                        message_buf: Arc::clone(&msg_plan.buf),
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

        let chunk_cap = self.config.max_chunk_payload;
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
            .saturating_add(u32::from(MAX_SLOT_REFRAGMENTS));
        let total_reserved = self.reserved_parts.saturating_add(reserved_parts);
        if total_reserved.saturating_mul(u32::from(MAX_SLOT_REFRAGMENTS)) > u32::MAX - next_seq_end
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

        self.reserved_parts = total_reserved;
        self.tx_messages.insert(
            msg_id,
            TxMessage {
                remaining_parts: part_count,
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
                    self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
                    self.unacked_bytes = self.unacked_bytes.saturating_sub(bytes);
                    if seq == echo_seq && entry.retransmit_count == 0 {
                        let sample = now.saturating_sub(entry.first_sent_at);
                        rtt.observe(sample);
                        progress.rtt_sample_us = Some(sample);
                    }
                    if let Some(message) = self.tx_messages.get_mut(&chunk.msg_id) {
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
                    if pool.try_record_single_part(session, msg_id, now) {
                        Some(data.to_vec())
                    } else {
                        None
                    }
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

    /// Accepts an idempotent `ReliableSkip` tombstone retiring an obsolete `chunk_seq`.
    pub(crate) fn on_skip(&mut self, chunk_seq: u32, now: Timestamp) {
        if chunk_seq == 0 {
            return;
        }
        if chunk_seq <= self.rx_una {
            self.mark_ack_dirty(now, true);
            self.last_rx_seq = chunk_seq;
            return;
        }
        let delta = chunk_seq - self.rx_una - 1;
        if delta >= 64 {
            self.mark_ack_dirty(now, true);
            return;
        }
        if (self.rx_sack & (1u64 << delta)) != 0 {
            self.mark_ack_dirty(now, true);
            self.last_rx_seq = chunk_seq;
            return;
        }
        self.accept_rx_seq(chunk_seq, delta, now);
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

    /// Encodes the next due retransmission or fresh chunk fitting within `budget.max_bytes`
    /// directly into `out` without cloning the chunk payload.
    ///
    /// Retransmissions bypass `cwnd_remaining_bytes` so loss recovery never stalls; fresh chunks
    /// require `chunk.len <= cwnd_remaining_bytes` (or `allow_min_progress` when nothing is in
    /// flight so a single chunk always makes forward progress).
    pub(crate) fn write_tx_chunk_fitting(
        &self,
        now: Timestamp,
        budget: TxChunkBudget,
        out: &mut Vec<u8>,
    ) -> TxChunkOutcome {
        let TxChunkBudget {
            max_bytes,
            cwnd_remaining_bytes,
            allow_min_progress,
            allow_rto,
        } = budget;

        // 1. Prioritize newly retired `ReliableSkip` tombstones, fast-retransmits, or RTO-expired chunks.
        #[derive(Clone, Copy)]
        enum TxPick {
            InitialSkip,
            FastRetransmit,
            RtoRetransmit,
        }
        let mut selected: Option<(u32, TxPick)> = None;
        let mut saw_deferred_rto = false;
        for (&seq, entry) in &self.in_flight {
            if entry.payload.wire_len() > max_bytes {
                continue;
            }
            if entry.needs_immediate_tx {
                selected = Some((seq, TxPick::InitialSkip));
                break;
            }
            if entry.fastack_skips >= self.config.fast_resend_threshold {
                selected = Some((seq, TxPick::FastRetransmit));
                break;
            }
            if now.saturating_sub(entry.last_sent_at) >= entry.rto_us {
                if allow_rto {
                    selected = Some((seq, TxPick::RtoRetransmit));
                    break;
                }
                saw_deferred_rto = true;
            }
        }
        if selected.is_none() && saw_deferred_rto {
            return TxChunkOutcome::default();
        }

        if let Some((seq, pick)) = selected
            && let Some(entry) = self.in_flight.get(&seq)
        {
            let encode_ok = match &entry.payload {
                InFlightPayload::Chunk(chunk) => {
                    let frame = InnerFrame::ReliableChunk {
                        lane: self.lane,
                        chunk_seq: chunk.chunk_seq,
                        msg_id: chunk.msg_id,
                        part_idx: chunk.part_idx,
                        part_count: chunk.part_count,
                        declared_total_bytes: chunk.declared_total_bytes,
                        data: chunk.payload(),
                    };
                    encode_inner_frame(&frame, out).is_ok()
                }
                InFlightPayload::Skip => {
                    let frame = InnerFrame::ReliableSkip {
                        lane: self.lane,
                        chunk_seq: seq,
                    };
                    encode_inner_frame(&frame, out).is_ok()
                }
            };
            if !encode_ok {
                return TxChunkOutcome::default();
            }

            let prior_wire_bytes = entry
                .last_tx_wire_bytes
                .max(DATA_OVERHEAD_BYTES.saturating_add(entry.payload.wire_len()));
            return TxChunkOutcome {
                emitted_seq: Some(seq),
                retransmitted: (!matches!(pick, TxPick::InitialSkip)).then_some(RetransmitInfo {
                    is_rto: matches!(pick, TxPick::RtoRetransmit),
                    last_tx_wire_bytes: prior_wire_bytes,
                    first_sent_at: entry.first_sent_at,
                }),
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
        let chunk = front;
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
            return TxChunkOutcome::default();
        }
        TxChunkOutcome {
            emitted_seq: Some(chunk.chunk_seq),
            retransmitted: None,
        }
    }

    /// Commit only after the PMTU decision. Return newly transmitted application bytes.
    pub(crate) fn commit_tx(
        &mut self,
        tx: TxChunkOutcome,
        now: Timestamp,
        rtt: &RttEstimator,
    ) -> usize {
        let Some(seq) = tx.emitted_seq else {
            return 0;
        };
        let base_rto = self.adaptive_rto_us(rtt);
        if let Some(entry) = self.in_flight.get_mut(&seq) {
            entry.last_sent_at = now;
            entry.needs_immediate_tx = false;
            entry.fastack_skips = 0;
            entry.fast_resend_after_seq = self.highest_sent_seq.saturating_add(1);
            if let Some(info) = tx.retransmitted {
                entry.retransmit_count = entry.retransmit_count.saturating_add(1);
                if info.is_rto {
                    entry.rto_us = (entry.rto_us.saturating_mul(3) / 2)
                        .clamp(self.config.min_rto_us, self.config.max_rto_us);
                }
                self.software_retransmits = self.software_retransmits.saturating_add(1);
            } else {
                entry.rto_us = base_rto;
            }
            return 0;
        }
        let Some(chunk) = self.pending_chunks.pop_front() else {
            return 0;
        };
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
                last_tx_wire_bytes: DATA_OVERHEAD_BYTES.saturating_add(wire_len),
            },
        );
        newly_sent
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

    pub(crate) fn next_tx_wakeup(
        &self,
        now: Timestamp,
        cwnd_remaining_bytes: usize,
        allow_min_progress: bool,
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
            if entry.needs_immediate_tx || entry.fastack_skips >= self.config.fast_resend_threshold
            {
                consider(now);
            } else {
                consider(entry.last_sent_at.saturating_add_micros(entry.rto_us));
            }
        }
        if let Some(front) = self.pending_chunks.front()
            && self.in_flight.len() < self.config.max_in_flight_chunks
            && front.chunk_seq <= self.peer_una.saturating_add(MAX_ARQ_WINDOW_CHUNKS as u32)
            && (front.len <= cwnd_remaining_bytes || allow_min_progress)
            && INNER_RELIABLE_CHUNK_HEADER_BYTES + front.len <= max_tx_plaintext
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
            max_chunk_payload: 64,
            max_queued_bytes: usize::MAX,
            ..Default::default()
        };
        let mut lane = ReliableLaneState::new(
            Lane::ReliableOrdered,
            true,
            cfg,
            5 * 1024 * 1024,
            Default::default(),
        );
        let maximum = (65535 - usize::from(MAX_SLOT_REFRAGMENTS)) * 64;
        lane.enqueue(OutboundMessage::reliable_ordered(vec![0; maximum]))
            .unwrap();
        assert_eq!(lane.pending_chunks.len(), maximum / 64);
        let rejected = lane
            .enqueue(OutboundMessage::reliable_ordered(vec![0; 65536 * 64]))
            .unwrap_err();
        assert_eq!(
            rejected.error,
            SendError::TooLarge {
                actual: 65536 * 64,
                maximum
            }
        );
    }
    #[test]
    fn admission_reserves_sequence_space_for_path_changes() {
        let mut lane = ReliableLaneState::new(
            Lane::ReliableBulk,
            false,
            Default::default(),
            4096,
            Default::default(),
        );
        lane.next_chunk_seq = u32::MAX - 10;
        let message = OutboundMessage::reliable_bulk(vec![1; 1024]);
        assert_eq!(lane.enqueue(message).unwrap_err().error, SendError::Closed);
        assert!(lane.pending_chunks.is_empty());
    }

    #[test]
    fn refragmented_prefix_counts_payload_once() {
        let mut lane = ReliableLaneState::new(
            Lane::ReliableBulk,
            false,
            Default::default(),
            4096,
            Default::default(),
        );
        lane.enqueue(OutboundMessage::reliable_bulk(vec![1; 1500]))
            .unwrap();
        let budget = TxChunkBudget {
            max_bytes: 1200,
            cwnd_remaining_bytes: 4096,
            allow_min_progress: true,
            allow_rto: true,
        };
        let rtt = RttEstimator::default();
        let first = lane.write_tx_chunk_fitting(Timestamp::ZERO, budget, &mut vec![]);
        let mut bytes = lane.commit_tx(first, Timestamp::ZERO, &rtt);
        assert!(bytes > 500);
        lane.refragment_for_max_chunk_payload(500);
        for _ in 0..4 {
            let tx = lane.write_tx_chunk_fitting(Timestamp::ZERO, budget, &mut vec![]);
            bytes += lane.commit_tx(tx, Timestamp::ZERO, &rtt);
        }
        assert_eq!(bytes, 1500);
    }

    #[test]
    fn discarded_rto_selection_does_not_charge_a_surviving_chunk() {
        let mut lane = ReliableLaneState::new(
            Lane::ReliableOrdered,
            true,
            Default::default(),
            4096,
            Default::default(),
        );
        lane.enqueue(OutboundMessage::reliable_ordered(vec![1; 40]))
            .unwrap();
        let budget = TxChunkBudget {
            max_bytes: 1200,
            cwnd_remaining_bytes: 1200,
            allow_min_progress: true,
            allow_rto: true,
        };
        let rtt = RttEstimator::default();
        let first = lane.write_tx_chunk_fitting(Timestamp::ZERO, budget, &mut vec![]);
        lane.commit_tx(first, Timestamp::ZERO, &rtt);
        let now = Timestamp::from_millis(10000);
        let discarded = lane.write_tx_chunk_fitting(now, budget, &mut vec![]);
        assert!(discarded.retransmitted.is_some());
        lane.refragment_for_max_chunk_payload(500);
        assert_eq!(lane.telemetry().software_retransmits, 0);
        let retry = lane.write_tx_chunk_fitting(now, budget, &mut vec![]);
        assert_eq!(retry.emitted_seq, first.emitted_seq);
        lane.commit_tx(retry, now, &rtt);
        assert_eq!(lane.telemetry().software_retransmits, 1);
    }
    #[test]
    fn cascade_preflight_reserves_even_unmodified_chunks_at_sequence_exhaustion() {
        let mut lane = ReliableLaneState::new(
            Lane::ReliableOrdered,
            true,
            Default::default(),
            2048,
            Default::default(),
        );
        for len in [1000, 1] {
            lane.enqueue(OutboundMessage::reliable_ordered(vec![1; len]))
                .unwrap();
            let sent = lane.write_tx_chunk_fitting(
                Timestamp::ZERO,
                TxChunkBudget {
                    max_bytes: 1200,
                    cwnd_remaining_bytes: 1200,
                    allow_min_progress: true,
                    allow_rto: true,
                },
                &mut vec![],
            );
            assert!(sent.emitted_seq.is_some());
            lane.commit_tx(sent, Timestamp::ZERO, &RttEstimator::default());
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
    fn full_bulk_budget_survives_tail_first_pmtu_drops() {
        let cap = 4 * (2048 + 128 + 35 * 64);
        let budget = ReassemblyBudget {
            max_per_peer_reassembly_bytes: cap,
            max_global_reassembly_bytes: cap,
            ..Default::default()
        };
        let mut lane =
            ReliableLaneState::new(Lane::ReliableBulk, false, Default::default(), 2048, budget);
        let mut delivered = vec![];
        let mut seq = 0;
        for mtu in [1200, 1024, 576] {
            let data = [8; 2048];
            let chunk = (mtu - DATA_OVERHEAD_BYTES - INNER_RELIABLE_CHUNK_HEADER_BYTES).min(1080);
            let parts = data.chunks(chunk);
            let count = parts.len() as u16;
            for (part_idx, data) in parts.enumerate().rev() {
                for msg_id in 1..=4 {
                    seq += 1;
                    lane.on_chunk(
                        SessionId::new(1, 1),
                        IncomingChunk {
                            chunk_seq: seq,
                            msg_id,
                            part_idx: part_idx as u16,
                            part_count: count,
                            declared_total_bytes: 2048,
                            data,
                        },
                        Timestamp::ZERO,
                        &mut delivered,
                    );
                    assert_eq!(lane.rx_una, seq);
                }
                if let LaneReceiver::UnorderedBulk(pool) = &lane.receiver {
                    assert_eq!(
                        pool.global_accounted_bytes(),
                        if part_idx == 0 { 0 } else { cap }
                    );
                }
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
        let budget = ReassemblyBudget {
            max_per_peer_reassembly_bytes: 16384,
            max_global_reassembly_bytes: 16384,
            ..Default::default()
        };
        let mut lane =
            ReliableLaneState::new(Lane::ReliableBulk, false, Default::default(), 2048, budget);
        let session = SessionId::new(1, 1);
        let mut out = vec![];
        let chunk = IncomingChunk {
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
            lane.on_chunk(session, bad, Timestamp::ZERO, &mut out);
        }
        assert_eq!(lane.rx_una, 0);
        for msg_id in 1..=256 {
            lane.on_chunk(
                session,
                IncomingChunk {
                    chunk_seq: lane.rx_una + 1,
                    msg_id,
                    ..chunk
                },
                Timestamp::ZERO,
                &mut out,
            );
            let LaneReceiver::UnorderedBulk(pool) = &lane.receiver else {
                panic!()
            };
            assert!(pool.global_accounted_bytes() <= 16384);
        }
        assert!(out.is_empty());
        assert!((1..16).contains(&lane.rx_una));
        lane.clear_session(session);
        let LaneReceiver::UnorderedBulk(pool) = &lane.receiver else {
            panic!()
        };
        assert_eq!(pool.global_accounted_bytes(), 0);
    }
}
