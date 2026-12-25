//! Per-lane KCP-style selective ARQ (UNA + 64-bit SACK, 1.5x RTO backoff, fast retransmit
//! after 2 out-of-order skips) paired with [`reelback_core::LazyFragmentPool`].

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use reelback_core::{
    InboundMessage, Lane, LaneTelemetry, LazyFragmentPool, OutboundMessage, RejectedMessage,
    RttEstimator, SendError, SessionId, Timestamp,
};
use reelback_wire::DecodeBudget;

use crate::wire::{INNER_RELIABLE_CHUNK_HEADER_BYTES, InnerFrame};

/// Maximum in-flight window size matching the 64-bit selective ACK bitmask.
pub const MAX_ARQ_WINDOW_CHUNKS: usize = 64;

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
    /// Maximum total buffered bytes waiting for ordered delivery on `ReliableOrdered`.
    pub max_ordered_pending_bytes: usize,
    /// Fragment reassembly TTL in microseconds.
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
    payload: Vec<u8>,
}

#[derive(Debug, Clone)]
struct InFlightChunk {
    chunk: ChunkData,
    first_sent_at: Timestamp,
    last_sent_at: Timestamp,
    rto_us: u64,
    retransmit_count: u32,
    fastack_skips: u16,
}

/// Independent reliable channel engine serving either `Lane::ReliableBulk` (unordered) or
/// `Lane::ReliableOrdered` (strict FIFO by `msg_id`).
#[derive(Debug)]
pub(crate) struct ReliableLaneState {
    lane: Lane,
    ordered: bool,
    config: ReliableLaneConfig,
    max_reliable_message: usize,
    // Transmit state
    next_msg_id: u32,
    next_chunk_seq: u32,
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
    reassembly: LazyFragmentPool,
    next_ordered_msg_id: u32,
    ordered_pending: BTreeMap<u32, (Timestamp, Vec<u8>)>,
    ordered_pending_bytes: usize,
    ordered_inflight_msgs: BTreeMap<u32, usize>,
    ordered_inflight_bytes: usize,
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

impl ReliableLaneState {
    pub(crate) fn new(
        lane: Lane,
        ordered: bool,
        config: ReliableLaneConfig,
        max_reliable_message: usize,
        decode_budget: DecodeBudget,
    ) -> Self {
        let mut cfg = config;
        cfg.max_in_flight_chunks = cfg.max_in_flight_chunks.clamp(1, MAX_ARQ_WINDOW_CHUNKS);
        cfg.max_chunk_payload = cfg.max_chunk_payload.max(64);
        cfg.fast_resend_threshold = cfg.fast_resend_threshold.max(1);
        cfg.max_ordered_window = cfg.max_ordered_window.max(1);
        Self {
            lane,
            ordered,
            config: cfg,
            max_reliable_message,
            next_msg_id: 1,
            next_chunk_seq: 1,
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
            reassembly: LazyFragmentPool::new(decode_budget, cfg.fragment_ttl_us),
            next_ordered_msg_id: 1,
            ordered_pending: BTreeMap::new(),
            ordered_pending_bytes: 0,
            ordered_inflight_msgs: BTreeMap::new(),
            ordered_inflight_bytes: 0,
        }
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

        if len == 0 {
            self.pending_chunks.push_back(ChunkData {
                chunk_seq: seq,
                msg_id,
                part_idx: 0,
                part_count: 1,
                declared_total_bytes: 0,
                payload: Vec::new(),
            });
        } else {
            for (idx, slice) in message.payload.chunks(chunk_cap).enumerate() {
                let part_idx = idx as u16;
                self.pending_chunks.push_back(ChunkData {
                    chunk_seq: seq,
                    msg_id,
                    part_idx,
                    part_count,
                    declared_total_bytes,
                    payload: slice.to_vec(),
                });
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
    ) {
        if una > self.peer_una {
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

        let mut acked_seqs = Vec::new();
        for &seq in self.in_flight.keys() {
            let is_acked = if seq <= self.peer_una {
                true
            } else if seq > una {
                let delta = seq - una - 1;
                delta < 64 && ((sack_bits & (1u64 << delta)) != 0)
            } else {
                false
            };
            if is_acked {
                acked_seqs.push(seq);
            }
        }

        for seq in acked_seqs {
            if let Some(entry) = self.in_flight.remove(&seq) {
                let bytes = entry.chunk.payload.len();
                self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
                self.unacked_bytes = self.unacked_bytes.saturating_sub(bytes);
                if seq == echo_seq && entry.retransmit_count == 0 {
                    rtt.observe(now.saturating_sub(entry.first_sent_at));
                }
                if let Some(rem) = self.unacked_msg_parts.get_mut(&entry.chunk.msg_id) {
                    *rem = rem.saturating_sub(1);
                    if *rem == 0 {
                        self.unacked_msg_parts.remove(&entry.chunk.msg_id);
                    }
                }
            }
        }

        // KCP fast-retransmit accounting: any still-unacked chunk strictly older than `highest_acked`
        // accumulates a skip count.
        for (&seq, entry) in &mut self.in_flight {
            if seq < highest_acked {
                entry.fastack_skips = entry.fastack_skips.saturating_add(1);
            }
        }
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

        // Ordered lane bounds check BEFORE ACKing so we never ACK a message we cannot store.
        // Only out-of-order messages (`msg_id > next_ordered_msg_id`) consume reorder buffer
        // budget; the head-of-line message (`msg_id == next_ordered_msg_id`) is always accepted so
        // it can deliver immediately and drain `ordered_pending` without deadlocking.
        let mut newly_reserved_inflight = false;
        if self.ordered {
            if msg_id < self.next_ordered_msg_id {
                self.accept_rx_seq(chunk_seq, delta, now);
                return;
            }
            if msg_id - self.next_ordered_msg_id >= self.config.max_ordered_window {
                self.mark_ack_dirty(now, true);
                return;
            }
            if msg_id > self.next_ordered_msg_id
                && !self.ordered_pending.contains_key(&msg_id)
                && !self.ordered_inflight_msgs.contains_key(&msg_id)
            {
                let reserved = self
                    .ordered_pending_bytes
                    .saturating_add(self.ordered_inflight_bytes)
                    .saturating_add(declared_len);
                if reserved > self.config.max_ordered_pending_bytes {
                    self.mark_ack_dirty(now, true);
                    return;
                }
                if part_count > 1 {
                    newly_reserved_inflight = true;
                }
            }
        }

        // Reassemble or accept single-part payload before committing `rx_sack` bit.
        let completed_payload = if part_count == 1 {
            if data.len() != declared_len {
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
            match self.reassembly.insert_fragment(session, header, data, now) {
                Ok(maybe_payload) => maybe_payload,
                Err(_) => return,
            }
        };

        if newly_reserved_inflight && completed_payload.is_none() {
            self.ordered_inflight_msgs.insert(msg_id, declared_len);
            self.ordered_inflight_bytes = self.ordered_inflight_bytes.saturating_add(declared_len);
        }

        self.accept_rx_seq(chunk_seq, delta, now);

        let Some(payload) = completed_payload else {
            return;
        };

        if self.ordered
            && let Some(prev_reserved) = self.ordered_inflight_msgs.remove(&msg_id)
        {
            self.ordered_inflight_bytes = self.ordered_inflight_bytes.saturating_sub(prev_reserved);
        }

        if !self.ordered {
            out_messages.push(InboundMessage {
                session,
                lane: self.lane,
                received_at: now,
                payload,
            });
            return;
        }

        if msg_id == self.next_ordered_msg_id {
            out_messages.push(InboundMessage {
                session,
                lane: self.lane,
                received_at: now,
                payload,
            });
            self.next_ordered_msg_id = self.next_ordered_msg_id.saturating_add(1);
            while let Some((ts, next_payload)) =
                self.ordered_pending.remove(&self.next_ordered_msg_id)
            {
                self.ordered_pending_bytes = self
                    .ordered_pending_bytes
                    .saturating_sub(next_payload.len());
                out_messages.push(InboundMessage {
                    session,
                    lane: self.lane,
                    received_at: ts,
                    payload: next_payload,
                });
                self.next_ordered_msg_id = self.next_ordered_msg_id.saturating_add(1);
            }
            if let Some(hol_reserved) = self.ordered_inflight_msgs.remove(&self.next_ordered_msg_id)
            {
                self.ordered_inflight_bytes =
                    self.ordered_inflight_bytes.saturating_sub(hol_reserved);
            }
        } else if !self.ordered_pending.contains_key(&msg_id) {
            self.ordered_pending_bytes = self.ordered_pending_bytes.saturating_add(payload.len());
            self.ordered_pending.insert(msg_id, (now, payload));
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

    /// Selects up to `max_bytes` worth of due retransmissions or fresh chunks to pack into a datagram.
    pub(crate) fn pop_tx_chunk_fitting(
        &mut self,
        now: Timestamp,
        max_bytes: usize,
        rtt: &RttEstimator,
    ) -> Option<ChunkTx> {
        let base_rto = self.adaptive_rto_us(rtt);

        // 1. Prioritize fast-retransmit or RTO-expired in-flight chunks.
        let mut selected_seq: Option<(u32, bool)> = None;
        for (&seq, entry) in &self.in_flight {
            let wire_len = INNER_RELIABLE_CHUNK_HEADER_BYTES + entry.chunk.payload.len();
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
            entry.last_sent_at = now;
            entry.retransmit_count = entry.retransmit_count.saturating_add(1);
            entry.fastack_skips = 0;
            if !is_fast {
                // KCP 1.5x RTO backoff (gentler than TCP's 2x backoff).
                entry.rto_us = (entry.rto_us.saturating_mul(3) / 2)
                    .clamp(self.config.min_rto_us, self.config.max_rto_us);
            }
            self.software_retransmits = self.software_retransmits.saturating_add(1);
            return Some(ChunkTx {
                lane: self.lane,
                chunk_seq: entry.chunk.chunk_seq,
                msg_id: entry.chunk.msg_id,
                part_idx: entry.chunk.part_idx,
                part_count: entry.chunk.part_count,
                declared_total_bytes: entry.chunk.declared_total_bytes,
                payload: entry.chunk.payload.clone(),
            });
        }

        // 2. Promote fresh pending chunk within sliding window (`<= peer_una + 64` & `max_in_flight_chunks`).
        if self.in_flight.len() >= self.config.max_in_flight_chunks {
            return None;
        }
        let front = self.pending_chunks.front()?;
        let max_allowed_seq = self.peer_una.saturating_add(MAX_ARQ_WINDOW_CHUNKS as u32);
        if front.chunk_seq > max_allowed_seq {
            return None;
        }
        let wire_len = INNER_RELIABLE_CHUNK_HEADER_BYTES + front.payload.len();
        if wire_len > max_bytes {
            return None;
        }
        let chunk = self.pending_chunks.pop_front()?;
        let payload_len = chunk.payload.len();
        let tx = ChunkTx {
            lane: self.lane,
            chunk_seq: chunk.chunk_seq,
            msg_id: chunk.msg_id,
            part_idx: chunk.part_idx,
            part_count: chunk.part_count,
            declared_total_bytes: chunk.declared_total_bytes,
            payload: chunk.payload.clone(),
        };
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
            },
        );
        Some(tx)
    }

    /// Evicts expired incomplete transfers. Returns `true` when an already-ACKed ordered-lane
    /// transfer timed out (unrecoverable head-of-line gap requiring fail-closed disconnect).
    pub(crate) fn evict_expired(&mut self, now: Timestamp) -> bool {
        let freed = self.reassembly.evict_expired(now);
        self.ordered && freed > 0
    }

    pub(crate) fn clear_session(&mut self, session: SessionId) {
        self.reassembly.clear_session(session);
        self.ordered_pending.clear();
        self.ordered_pending_bytes = 0;
        self.ordered_inflight_msgs.clear();
        self.ordered_inflight_bytes = 0;
    }

    pub(crate) fn next_wakeup(&self, now: Timestamp) -> Option<Timestamp> {
        let mut earliest: Option<Timestamp> = None;
        let mut consider = |ts: Timestamp| {
            earliest = Some(match earliest {
                Some(cur) if cur < ts => cur,
                _ => ts,
            });
        };

        if self.ack_dirty {
            if self.ack_immediate {
                consider(now);
            } else {
                consider(
                    self.ack_dirty_since
                        .saturating_add_micros(self.config.delayed_ack_us),
                );
            }
        }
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

/// Owned reliable chunk ready to serialize into an encrypted `Data` datagram.
pub(crate) struct ChunkTx {
    pub(crate) lane: Lane,
    pub(crate) chunk_seq: u32,
    pub(crate) msg_id: u32,
    pub(crate) part_idx: u16,
    pub(crate) part_count: u16,
    pub(crate) declared_total_bytes: u32,
    pub(crate) payload: Vec<u8>,
}

impl ChunkTx {
    pub(crate) fn as_frame(&self) -> InnerFrame<'_> {
        InnerFrame::ReliableChunk {
            lane: self.lane,
            chunk_seq: self.chunk_seq,
            msg_id: self.msg_id,
            part_idx: self.part_idx,
            part_count: self.part_count,
            declared_total_bytes: self.declared_total_bytes,
            data: &self.payload,
        }
    }
}
