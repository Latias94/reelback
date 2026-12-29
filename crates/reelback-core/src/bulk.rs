//! Versioned reliable-bulk framing, strictly lazy bounded out-of-order reassembly, and multi-peer
//! bulk transfer management backed by zero-copy [`Payload`] buffers.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use reelback_wire::ByteReader;

use crate::wire_tags::*;
use crate::{Payload, PayloadLimits, SendError, SessionId, Timestamp};

const VERSION: u8 = 2;
const FLAG_DATA: u8 = 0;
const FLAG_CANCEL: u8 = 1;

/// Fixed cross-ISA accounting cost per disjoint received byte run `(u32, Vec<u8>)`.
///
/// Using a canonical 24-byte constant guarantees identical memory budget enforcement on 32-bit
/// (`wasm32`) and 64-bit (`x86_64`, `aarch64`) targets while charging only actually received bytes
/// (zero eager allocation amplification).
pub const BULK_INTERVAL_OVERHEAD_BYTES: usize = 24;

/// Maximum disjoint received byte runs retained per unfinished transfer before rejecting
/// pathological checkerboard fragmentation attacks.
pub const MAX_BULK_DISJOINT_RANGES: usize = 1024;

/// Failure to frame, schedule, or reassemble a bulk transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkError {
    /// A required capacity is zero or the frame cannot carry data.
    InvalidConfig,
    /// Transfer ID zero is reserved.
    ZeroTransferId,
    /// A frame or transfer exceeds its size limit.
    PayloadTooLarge {
        /// Observed size in bytes.
        actual: usize,
        /// Maximum allowed bytes.
        max: usize,
    },
    /// The frame cannot hold the required header or sender data.
    FrameTooSmall,
    /// Invalid flags, indices or body geometry.
    MalformedFrame,
    /// Unrecognized format version.
    UnsupportedVersion(u8),
    /// Metadata or bytes disagree with an active transfer.
    ConflictingChunk,
    /// All active transfer slots are occupied.
    TooManyConcurrentTransfers,
    /// Insufficient capacity for another payload or interval metadata entry.
    BufferBudgetExceeded,
    /// Chunk count exceeds the sender cursor limit.
    TooManyChunks,
    /// An unfinished transfer exceeded [`MAX_BULK_DISJOINT_RANGES`] non-adjacent byte runs.
    TooManyFragments,
    /// Target peer has not been registered with [`BulkTransferManager`].
    UnknownPeer,
}

impl fmt::Display for BulkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bulk transfer error: {self:?}")
    }
}
impl core::error::Error for BulkError {}

/// Per-peer frame and payload limits for [`BulkChunkSender`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkSenderConfig {
    /// Maximum frame including the chunk header, excluding outer room framing.
    pub max_chunk_wire_bytes: usize,
    /// Local sender preference excluding outer room framing. Zero selects the hard ceiling.
    pub preferred_chunk_wire_bytes: usize,
    /// Largest complete payload.
    pub max_reassembled_bytes: usize,
}

impl Default for BulkSenderConfig {
    fn default() -> Self {
        Self {
            max_chunk_wire_bytes: 256 * 1024 - 1,
            preferred_chunk_wire_bytes: 256 * 1024 - 1,
            max_reassembled_bytes: 4 * 1024 * 1024,
        }
    }
}

impl BulkSenderConfig {
    /// Computes sender limits after reserving outer protocol framing bytes.
    #[must_use]
    pub fn from_payload_limits(limits: PayloadLimits, framing_overhead_bytes: usize) -> Self {
        let max_chunk_wire_bytes = limits
            .max_reliable_message
            .saturating_sub(framing_overhead_bytes);
        let preferred_chunk_wire_bytes = if limits.preferred_bulk_chunk == 0 {
            max_chunk_wire_bytes
        } else {
            limits
                .preferred_bulk_chunk
                .saturating_sub(framing_overhead_bytes)
                .max(BULK_CHUNK_HEADER_BYTES + 1)
                .min(max_chunk_wire_bytes)
        };
        Self {
            max_chunk_wire_bytes,
            preferred_chunk_wire_bytes,
            ..Self::default()
        }
    }
}

/// Per-peer receiver ceilings.
///
/// `max_total_buffered_bytes` bounds the combined **actually received** payload bytes plus
/// fixed-width run metadata ([`BULK_INTERVAL_OVERHEAD_BYTES`] per disjoint received run) across
/// all unfinished transfers for one peer. Transfers never eagerly allocate `total` bytes before
/// those bytes arrive on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkReassemblerConfig {
    /// Maximum bytes in one chunk including its header.
    pub max_chunk_wire_bytes: usize,
    /// Maximum declared payload length per transfer.
    pub max_reassembled_bytes: usize,
    /// Maximum number of partial transfers per peer.
    pub max_concurrent_transfers: usize,
    /// Combined actually-received payload + run metadata budget of partial transfers.
    pub max_total_buffered_bytes: usize,
    /// Maximum idle time without new bytes in microseconds.
    pub stall_timeout_us: u64,
    /// Maximum total lifetime of an unfinished transfer in microseconds (`0` disables).
    /// Defeats slow-drip attacks that send 1 byte just before `stall_timeout_us`.
    pub max_transfer_duration_us: u64,
    /// Number of recently completed or cancelled IDs retained to suppress duplicates/resurrection.
    pub completed_capacity: usize,
}

impl Default for BulkReassemblerConfig {
    fn default() -> Self {
        Self {
            max_chunk_wire_bytes: 256 * 1024 - 1,
            max_reassembled_bytes: 4 * 1024 * 1024,
            max_concurrent_transfers: 4,
            max_total_buffered_bytes: 8 * 1024 * 1024,
            stall_timeout_us: 30_000_000,
            max_transfer_duration_us: 300_000_000,
            completed_capacity: 64,
        }
    }
}

impl BulkReassemblerConfig {
    /// Computes receiver ceilings after subtracting outer framing overhead.
    #[must_use]
    pub fn from_payload_limits(limits: PayloadLimits, framing_overhead_bytes: usize) -> Self {
        Self {
            max_chunk_wire_bytes: limits
                .max_reliable_message
                .saturating_sub(framing_overhead_bytes),
            ..Self::default()
        }
    }
}

fn check_size(actual: usize, max: usize) -> Result<(), BulkError> {
    if actual > max {
        return Err(BulkError::PayloadTooLarge { actual, max });
    }
    Ok(())
}

/// Encodes a wire cancel control frame (`FLAG_CANCEL`) telling the receiver to immediately release
/// partial reassembly buffers for `transfer_id` and suppress any late chunks.
#[must_use]
pub fn encode_bulk_cancel_frame(transfer_id: u32, prefix: Option<u8>) -> Payload {
    let mut out = Vec::with_capacity(BULK_CHUNK_HEADER_BYTES + usize::from(prefix.is_some()));
    if let Some(tag) = prefix {
        out.push(tag);
    }
    out.extend_from_slice(&[VERSION, FLAG_CANCEL]);
    out.extend_from_slice(&transfer_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    Payload::from(out)
}

/// Prepends a 1-byte application bulk kind discriminant to `payload`, returning an owned
/// [`Payload`] ready for zero-copy fan-out across [`BulkTransferManager`].
#[must_use]
pub fn encode_tagged_bulk(kind: u8, payload: &[u8]) -> Payload {
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(kind);
    buf.extend_from_slice(payload);
    Payload::from(buf)
}

/// Splits a 1-byte application bulk kind tag and shares the remaining bytes with zero copy.
#[must_use]
pub fn decode_tagged_bulk(payload: &Payload) -> Option<(u8, Payload)> {
    payload.strip_prefix_byte()
}

#[derive(Debug, Clone, Copy)]
struct ReplanLayout {
    max_chunk_wire_bytes: usize,
    chunk_size: usize,
    total_chunks: u16,
}

/// Owned, zero-copy bulk transfer sender cursor backed by [`Payload`].
///
/// Because it owns a refcounted [`Payload`] instead of borrowing `&[u8]`, it can live directly
/// inside long-lived session structs or [`BulkTransferManager`] queues and share one multi-megabyte
/// checkpoint across many peers in O(1) clone cost. Advance only after the transport accepts the
/// peeked frame.
#[derive(Debug, Clone)]
pub struct BulkChunkSender {
    transfer_id: u32,
    payload: Payload,
    max_chunk_wire_bytes: usize,
    chunk_size: usize,
    total_chunks: u16,
    index: u16,
    offset: usize,
    layout_epoch: u64,
}

impl BulkChunkSender {
    /// Plans a transfer without copying an owned [`Payload`], validating ceilings against `config`.
    /// Empty payloads use one zero-body frame.
    pub fn new(
        transfer_id: u32,
        payload: impl Into<Payload>,
        config: BulkSenderConfig,
    ) -> Result<Self, BulkError> {
        let payload = payload.into();
        if transfer_id == 0 {
            return Err(BulkError::ZeroTransferId);
        }
        if config.max_chunk_wire_bytes <= BULK_CHUNK_HEADER_BYTES {
            return Err(BulkError::FrameTooSmall);
        }
        if config.max_reassembled_bytes == 0 {
            return Err(BulkError::InvalidConfig);
        }
        check_size(payload.len(), config.max_reassembled_bytes)?;
        check_size(payload.len(), u32::MAX as usize)?;
        let preferred = match config.preferred_chunk_wire_bytes {
            0 => config.max_chunk_wire_bytes,
            bytes => bytes.min(config.max_chunk_wire_bytes),
        };
        // Widen only as much as needed to fit the u16 chunk cursor.
        let chunk_size = preferred
            .saturating_sub(BULK_CHUNK_HEADER_BYTES)
            .max(1)
            .max(payload.len().div_ceil(usize::from(u16::MAX)))
            .min(config.max_chunk_wire_bytes - BULK_CHUNK_HEADER_BYTES);
        let total_chunks = u16::try_from(payload.len().div_ceil(chunk_size).max(1))
            .map_err(|_| BulkError::TooManyChunks)?;
        Ok(Self {
            transfer_id,
            payload,
            max_chunk_wire_bytes: config.max_chunk_wire_bytes,
            chunk_size,
            total_chunks,
            index: 0,
            offset: 0,
            layout_epoch: 0,
        })
    }

    fn plan_reconfigure(&self, config: BulkSenderConfig) -> Result<ReplanLayout, BulkError> {
        if config.max_chunk_wire_bytes <= BULK_CHUNK_HEADER_BYTES {
            return Err(BulkError::FrameTooSmall);
        }
        if self.is_finished() {
            return Ok(ReplanLayout {
                max_chunk_wire_bytes: config.max_chunk_wire_bytes,
                chunk_size: self.chunk_size,
                total_chunks: self.total_chunks,
            });
        }
        let max_body = config.max_chunk_wire_bytes - BULK_CHUNK_HEADER_BYTES;
        let preferred = match config.preferred_chunk_wire_bytes {
            0 => config.max_chunk_wire_bytes,
            bytes => bytes.min(config.max_chunk_wire_bytes),
        };
        let remaining_bytes = self.payload.len().saturating_sub(self.offset);
        let remaining_slots = usize::from(u16::MAX.saturating_sub(self.index));
        if remaining_slots == 0 {
            return Err(BulkError::TooManyChunks);
        }
        let min_chunk_for_slots = remaining_bytes.div_ceil(remaining_slots).max(1);
        if min_chunk_for_slots > max_body {
            return Err(BulkError::TooManyChunks);
        }
        let chunk_size = preferred
            .saturating_sub(BULK_CHUNK_HEADER_BYTES)
            .max(1)
            .max(min_chunk_for_slots)
            .min(max_body);
        let remaining_chunks = remaining_bytes.div_ceil(chunk_size).max(1);
        let total_chunks = u16::try_from(remaining_chunks)
            .ok()
            .and_then(|n| self.index.checked_add(n))
            .ok_or(BulkError::TooManyChunks)?;
        Ok(ReplanLayout {
            max_chunk_wire_bytes: config.max_chunk_wire_bytes,
            chunk_size,
            total_chunks,
        })
    }

    fn commit_reconfigure(&mut self, layout: ReplanLayout) {
        if self.chunk_size != layout.chunk_size || self.total_chunks != layout.total_chunks {
            self.layout_epoch = self.layout_epoch.wrapping_add(1);
        }
        self.max_chunk_wire_bytes = layout.max_chunk_wire_bytes;
        self.chunk_size = layout.chunk_size;
        self.total_chunks = layout.total_chunks;
    }

    #[inline]
    const fn layout_epoch(&self) -> u64 {
        self.layout_epoch
    }

    #[inline]
    const fn current_offset(&self) -> usize {
        self.offset
    }

    fn peek_next_frame_staged(&self, prefix: Option<u8>) -> Option<(usize, usize, Payload)> {
        if self.is_finished() {
            return None;
        }
        let offset = self.offset;
        let end = offset
            .saturating_add(self.chunk_size)
            .min(self.payload.len());
        let body_len = end.saturating_sub(offset);
        let mut out = Vec::new();
        if self.peek_next_frame_with_prefix(prefix, &mut out) {
            Some((offset, body_len, Payload::from(out)))
        } else {
            None
        }
    }

    fn advance_exact(&mut self, body_len: usize) -> bool {
        if self.is_finished() {
            return false;
        }
        self.offset = self.offset.saturating_add(body_len).min(self.payload.len());
        self.index += 1;
        true
    }

    /// Replans only unsent bytes when transport `PayloadLimits` changes mid-transfer, preserving
    /// `preferred_chunk_wire_bytes` for fair interleaving while respecting the hard ceiling.
    pub fn reconfigure_limits(&mut self, config: BulkSenderConfig) -> Result<(), BulkError> {
        let layout = self.plan_reconfigure(config)?;
        self.commit_reconfigure(layout);
        Ok(())
    }

    /// Replaces `out` with the current chunk frame without consuming it. Returns `false` at end.
    pub fn peek_next_frame(&self, out: &mut Vec<u8>) -> bool {
        self.peek_next_frame_with_prefix(None, out)
    }

    /// Builds an owned [`Payload`] for the current chunk frame without advancing the cursor.
    #[must_use]
    pub fn peek_next_frame_payload(&self, prefix: Option<u8>) -> Option<Payload> {
        let mut out = Vec::new();
        if self.peek_next_frame_with_prefix(prefix, &mut out) {
            Some(Payload::from(out))
        } else {
            None
        }
    }

    /// Replaces `out` with an optional 1-byte outer protocol tag followed by the current chunk
    /// frame without consuming it. Returns `false` when already finished.
    pub fn peek_next_frame_with_prefix(&self, prefix: Option<u8>, out: &mut Vec<u8>) -> bool {
        out.clear();
        if self.is_finished() {
            return false;
        }
        let offset = self.offset;
        let end = offset
            .saturating_add(self.chunk_size)
            .min(self.payload.len());
        let Some(body) = self.payload.get(offset..end) else {
            return false;
        };
        out.reserve(BULK_CHUNK_HEADER_BYTES + usize::from(prefix.is_some()) + body.len());
        if let Some(tag) = prefix {
            out.push(tag);
        }
        out.extend_from_slice(&[VERSION, FLAG_DATA]);
        out.extend_from_slice(&self.transfer_id.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        true
    }

    /// Consumes the current chunk frame after transport acceptance. Returns `false` if finished.
    pub fn advance(&mut self) -> bool {
        if self.is_finished() {
            return false;
        }
        self.offset = self
            .offset
            .saturating_add(self.chunk_size)
            .min(self.payload.len());
        self.index += 1;
        true
    }

    /// Whether all frames have been consumed.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.index == self.total_chunks
    }

    /// Current planned chunk body size in bytes (excluding the 18-byte chunk header).
    #[must_use]
    pub const fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Total frames planned for this transfer.
    #[must_use]
    pub const fn total_chunks(&self) -> u16 {
        self.total_chunks
    }

    /// Number of chunk frames already accepted by the transport.
    #[must_use]
    pub const fn chunks_sent(&self) -> u16 {
        self.index
    }

    /// Remaining frames including the current frame.
    #[must_use]
    pub const fn chunks_remaining(&self) -> u16 {
        self.total_chunks - self.index
    }

    /// Nonzero wire transfer ID.
    #[must_use]
    pub const fn transfer_id(&self) -> u32 {
        self.transfer_id
    }

    /// Shared underlying application payload.
    #[must_use]
    pub const fn payload(&self) -> &Payload {
        &self.payload
    }

    /// Total byte length of the application payload.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.payload.len()
    }

    /// Unsent bytes remaining in this transfer.
    #[must_use]
    pub fn remaining_bytes(&self) -> usize {
        self.payload.len().saturating_sub(self.offset)
    }
}

/// Complete reassembled payload in byte-offset order, with framing removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedBulkTransfer {
    /// Nonzero wire ID.
    pub transfer_id: u32,
    /// Reassembled application bytes.
    pub payload: Payload,
}

#[derive(Debug)]
struct Transfer {
    declared_total: usize,
    /// Sorted, strictly non-overlapping and non-adjacent received byte runs `(start, bytes)`.
    /// Stored as [`VecDeque<u8>`] with small-into-large merging so both forward and reverse
    /// arrival orders stay O(1) amortized (and arbitrary adversarial bridge orders stay O(N log N)
    /// total copies without 2x peak allocation spikes), while forward in-order transfers still
    /// convert to [`Payload`] via zero-copy `Vec::from(deque)`.
    runs: Vec<(u32, VecDeque<u8>)>,
    received_bytes: usize,
    remaining: usize,
    created_at: Timestamp,
    last_progress: Timestamp,
}

fn deque_slice_eq(buf: &VecDeque<u8>, rel_start: usize, expected: &[u8]) -> bool {
    let Some(rel_end) = rel_start.checked_add(expected.len()) else {
        return false;
    };
    if rel_end > buf.len() {
        return false;
    }
    let (s1, s2) = buf.as_slices();
    let s1_len = s1.len();
    if rel_end <= s1_len {
        s1.get(rel_start..rel_end) == Some(expected)
    } else if rel_start >= s1_len {
        s2.get(rel_start - s1_len..rel_end - s1_len) == Some(expected)
    } else {
        let first_len = s1_len - rel_start;
        s1.get(rel_start..) == expected.get(..first_len)
            && s2.get(..expected.len() - first_len) == expected.get(first_len..)
    }
}

impl Transfer {
    #[inline]
    fn accounted_bytes(&self) -> usize {
        self.received_bytes
            .saturating_add(self.runs.len().saturating_mul(BULK_INTERVAL_OVERHEAD_BYTES))
    }
}

/// Strictly lazy bounded out-of-order reassembly using coalesced received byte runs.
///
/// Transfer IDs are scoped to one peer. Memory is allocated only for **actually received** bytes
/// plus fixed-width per-run overhead ([`BULK_INTERVAL_OVERHEAD_BYTES`], capped at
/// [`MAX_BULK_DISJOINT_RANGES`]), preventing small-chunk memory amplification attacks while
/// completing in-order transfers with zero final merge copy.
#[derive(Debug)]
pub struct BulkReassembler {
    config: BulkReassemblerConfig,
    active: BTreeMap<u32, Transfer>,
    buffered: usize,
    completed: VecDeque<u32>,
}

impl BulkReassembler {
    /// Validates configuration without reserving any transfer buffers.
    pub fn new(config: BulkReassemblerConfig) -> Result<Self, BulkError> {
        if config.max_chunk_wire_bytes <= BULK_CHUNK_HEADER_BYTES
            || config.max_reassembled_bytes == 0
            || config.max_concurrent_transfers == 0
            || config.max_total_buffered_bytes == 0
            || config.stall_timeout_us == 0
            || config.completed_capacity == 0
        {
            return Err(BulkError::InvalidConfig);
        }
        Ok(Self {
            config,
            active: BTreeMap::new(),
            buffered: 0,
            completed: VecDeque::new(),
        })
    }

    /// Current accepted single-chunk wire ceiling.
    #[inline]
    #[must_use]
    pub const fn max_chunk_wire_bytes(&self) -> usize {
        self.config.max_chunk_wire_bytes
    }

    /// Updates the accepted single-chunk wire ceiling.
    pub fn set_max_chunk_wire_bytes(
        &mut self,
        max_chunk_wire_bytes: usize,
    ) -> Result<(), BulkError> {
        if max_chunk_wire_bytes <= BULK_CHUNK_HEADER_BYTES {
            return Err(BulkError::FrameTooSmall);
        }
        self.config.max_chunk_wire_bytes = max_chunk_wire_bytes;
        Ok(())
    }

    /// Expires unfinished transfers that exceeded either `stall_timeout_us` (idle without new
    /// bytes) or `max_transfer_duration_us` (total wall lifetime, defeating slow-drip pinning).
    /// Transfers evicted for exceeding `max_transfer_duration_us` are recorded in the bounded
    /// terminated-ID history so late chunks cannot resurrect the same transfer ID past its
    /// configured lifetime cap.
    pub fn evict_stalled(&mut self, now: Timestamp) -> usize {
        let n = self.active.len();
        let stall = self.config.stall_timeout_us;
        let max_dur = self.config.max_transfer_duration_us;
        let mut lifetime_expired = Vec::new();
        self.active.retain(|&id, t| {
            let stalled = now.saturating_sub(t.last_progress) >= stall;
            let expired = max_dur > 0 && now.saturating_sub(t.created_at) >= max_dur;
            if stalled || expired {
                self.buffered = self.buffered.saturating_sub(t.accounted_bytes());
                if expired {
                    lifetime_expired.push(id);
                }
                false
            } else {
                true
            }
        });
        for id in lifetime_expired {
            self.record_completed(id);
        }
        n - self.active.len()
    }

    fn record_completed(&mut self, transfer_id: u32) {
        if self.completed.contains(&transfer_id) {
            return;
        }
        if self.completed.len() >= self.config.completed_capacity {
            self.completed.pop_front();
        }
        self.completed.push_back(transfer_id);
    }

    /// Accepts a chunk or cancel frame and returns the complete payload once all byte ranges have
    /// arrived.
    pub fn ingest(
        &mut self,
        frame: &[u8],
        now: Timestamp,
    ) -> Result<Option<CompletedBulkTransfer>, BulkError> {
        self.evict_stalled(now);
        check_size(frame.len(), self.config.max_chunk_wire_bytes)?;
        let (header, body) = frame
            .split_at_checked(BULK_CHUNK_HEADER_BYTES)
            .ok_or(BulkError::FrameTooSmall)?;
        let mut reader = ByteReader::new(header);
        let version = reader.read_u8().map_err(|_| BulkError::FrameTooSmall)?;
        if version != VERSION {
            return Err(BulkError::UnsupportedVersion(version));
        }
        let flags = reader.read_u8().map_err(|_| BulkError::FrameTooSmall)?;
        let mut field = || reader.read_u32_le().map_err(|_| BulkError::FrameTooSmall);
        let transfer_id = field()?;
        if transfer_id == 0 {
            return Err(BulkError::ZeroTransferId);
        }
        let total_u32 = field()?;
        let start_u32 = field()?;
        let len_u32 = field()?;

        if flags == FLAG_CANCEL {
            if total_u32 != 0 || start_u32 != 0 || len_u32 != 0 || !body.is_empty() {
                return Err(BulkError::MalformedFrame);
            }
            let _ = self.cancel_transfer(transfer_id);
            self.record_completed(transfer_id);
            return Ok(None);
        }
        if flags != FLAG_DATA {
            return Err(BulkError::MalformedFrame);
        }

        let total = total_u32 as usize;
        check_size(total, self.config.max_reassembled_bytes)?;
        let start = start_u32 as usize;
        let len = len_u32 as usize;
        if start.checked_add(len).is_none_or(|end| end > total) {
            return Err(BulkError::MalformedFrame);
        }
        if len != body.len() || (len == 0 && total != 0) {
            return Err(BulkError::MalformedFrame);
        }
        if self.completed.contains(&transfer_id) {
            return Ok(None);
        }
        // Empty payload completes in one zero-body frame, but must never hijack an active
        // non-empty transfer sharing the same ID.
        if total == 0 {
            if self.active.contains_key(&transfer_id) {
                return Err(BulkError::ConflictingChunk);
            }
            self.record_completed(transfer_id);
            return Ok(Some(CompletedBulkTransfer {
                transfer_id,
                payload: Payload::new(),
            }));
        }
        if self.active.len() >= self.config.max_concurrent_transfers
            && !self.active.contains_key(&transfer_id)
        {
            return Err(BulkError::TooManyConcurrentTransfers);
        }

        let end_u32 = start_u32
            .checked_add(len_u32)
            .ok_or(BulkError::MalformedFrame)?;

        if !self.active.contains_key(&transfer_id) {
            if len == total {
                let mut payload = Vec::new();
                payload
                    .try_reserve_exact(len)
                    .map_err(|_| BulkError::BufferBudgetExceeded)?;
                payload.extend_from_slice(body);
                self.record_completed(transfer_id);
                return Ok(Some(CompletedBulkTransfer {
                    transfer_id,
                    payload: Payload::from(payload),
                }));
            }
            let initial_cost = len
                .checked_add(BULK_INTERVAL_OVERHEAD_BYTES)
                .ok_or(BulkError::BufferBudgetExceeded)?;
            if initial_cost > self.config.max_total_buffered_bytes
                || self.buffered > self.config.max_total_buffered_bytes - initial_cost
            {
                return Err(BulkError::BufferBudgetExceeded);
            }
            let mut first_run = VecDeque::new();
            first_run
                .try_reserve_exact(len)
                .map_err(|_| BulkError::BufferBudgetExceeded)?;
            first_run.extend(body.iter().copied());
            let mut runs = Vec::new();
            runs.try_reserve(1)
                .map_err(|_| BulkError::BufferBudgetExceeded)?;
            runs.push((start_u32, first_run));
            self.buffered += initial_cost;
            self.active.insert(
                transfer_id,
                Transfer {
                    declared_total: total,
                    runs,
                    received_bytes: len,
                    remaining: total - len,
                    created_at: now,
                    last_progress: now,
                },
            );
            return Ok(None);
        }

        let t = self
            .active
            .get_mut(&transfer_id)
            .ok_or(BulkError::MalformedFrame)?;
        if t.declared_total != total {
            return Err(BulkError::ConflictingChunk);
        }

        // Locate insertion slot in sorted disjoint run table:
        // all runs in `0..idx` have `run_start <= start_u32`, all in `idx..` have `run_start > start_u32`.
        let idx = t.runs.partition_point(|(a, _)| *a <= start_u32);
        let prev_bounds = idx.checked_sub(1).and_then(|i| {
            t.runs
                .get(i)
                .map(|(a, buf)| (*a, a.saturating_add(buf.len() as u32)))
        });
        let next_start = t.runs.get(idx).map(|(a, _)| *a);

        if let Some((pa, pb)) = prev_bounds {
            if pa <= start_u32 && end_u32 <= pb {
                let rel_start = (start_u32 - pa) as usize;
                let matches = t
                    .runs
                    .get(idx - 1)
                    .is_some_and(|(_, buf)| deque_slice_eq(buf, rel_start, body));
                return if matches {
                    Ok(None)
                } else {
                    Err(BulkError::ConflictingChunk)
                };
            }
            if pb > start_u32 {
                return Err(BulkError::ConflictingChunk);
            }
        }
        if let Some(na) = next_start
            && na < end_u32
        {
            return Err(BulkError::ConflictingChunk);
        }

        let touch_prev = prev_bounds.is_some_and(|(_, pb)| pb == start_u32);
        let touch_next = next_start.is_some_and(|na| na == end_u32);

        if !touch_prev && !touch_next && t.runs.len() >= MAX_BULK_DISJOINT_RANGES {
            return Err(BulkError::TooManyFragments);
        }

        // Compute exact net budget change BEFORE allocating or mutating.
        let added_overhead = if !touch_prev && !touch_next {
            BULK_INTERVAL_OVERHEAD_BYTES
        } else {
            0
        };
        let freed_overhead = if touch_prev && touch_next {
            BULK_INTERVAL_OVERHEAD_BYTES
        } else {
            0
        };
        let extra_cost = len
            .checked_add(added_overhead)
            .ok_or(BulkError::BufferBudgetExceeded)?;
        let projected = self
            .buffered
            .saturating_sub(freed_overhead)
            .checked_add(extra_cost)
            .ok_or(BulkError::BufferBudgetExceeded)?;
        if projected > self.config.max_total_buffered_bytes {
            return Err(BulkError::BufferBudgetExceeded);
        }

        match (touch_prev, touch_next) {
            (true, true) => {
                // Small-into-large merge guarantees O(N log N) worst-case total byte copies
                // under arbitrary adversarial alternating-bridge arrival orders.
                let prev_len = t.runs.get(idx - 1).map_or(0, |(_, b)| b.len());
                let next_len = t.runs.get(idx).map_or(0, |(_, b)| b.len());
                if prev_len >= next_len {
                    if let Some((_, prev_buf)) = t.runs.get_mut(idx - 1) {
                        prev_buf
                            .try_reserve(len.saturating_add(next_len))
                            .map_err(|_| BulkError::BufferBudgetExceeded)?;
                    }
                    let (_, next_buf) = t.runs.remove(idx);
                    if let Some((_, prev_buf)) = t.runs.get_mut(idx - 1) {
                        prev_buf.extend(body.iter().copied());
                        prev_buf.extend(next_buf);
                    }
                } else {
                    if let Some((_, next_buf)) = t.runs.get_mut(idx) {
                        next_buf
                            .try_reserve(len.saturating_add(prev_len))
                            .map_err(|_| BulkError::BufferBudgetExceeded)?;
                    }
                    let (prev_start, prev_buf) = t.runs.remove(idx - 1);
                    if let Some((slot_start, next_buf)) = t.runs.get_mut(idx - 1) {
                        *slot_start = prev_start;
                        for &b in body.iter().rev() {
                            next_buf.push_front(b);
                        }
                        for b in prev_buf.into_iter().rev() {
                            next_buf.push_front(b);
                        }
                    }
                }
                if t.runs.capacity() > 64 && t.runs.len().saturating_mul(4) <= t.runs.capacity() {
                    t.runs.shrink_to_fit();
                }
            }
            (true, false) => {
                if let Some((_, prev_buf)) = t.runs.get_mut(idx - 1) {
                    prev_buf
                        .try_reserve(len)
                        .map_err(|_| BulkError::BufferBudgetExceeded)?;
                    prev_buf.extend(body.iter().copied());
                }
            }
            (false, true) => {
                if let Some((slot_start, next_buf)) = t.runs.get_mut(idx) {
                    next_buf
                        .try_reserve(len)
                        .map_err(|_| BulkError::BufferBudgetExceeded)?;
                    for &b in body.iter().rev() {
                        next_buf.push_front(b);
                    }
                    *slot_start = start_u32;
                }
            }
            (false, false) => {
                let mut run = VecDeque::new();
                run.try_reserve_exact(len)
                    .map_err(|_| BulkError::BufferBudgetExceeded)?;
                run.extend(body.iter().copied());
                t.runs
                    .try_reserve(1)
                    .map_err(|_| BulkError::BufferBudgetExceeded)?;
                t.runs.insert(idx, (start_u32, run));
            }
        }

        t.received_bytes += len;
        t.remaining -= len;
        t.last_progress = now.max(t.last_progress);
        self.buffered = projected;

        if t.remaining != 0 {
            return Ok(None);
        }

        let mut finished = self
            .active
            .remove(&transfer_id)
            .ok_or(BulkError::MalformedFrame)?;
        self.buffered = self.buffered.saturating_sub(finished.accounted_bytes());
        self.record_completed(transfer_id);
        let completed_buf = finished
            .runs
            .pop()
            .map(|(_, buf)| Vec::from(buf))
            .ok_or(BulkError::MalformedFrame)?;
        Ok(Some(CompletedBulkTransfer {
            transfer_id,
            payload: Payload::from(completed_buf),
        }))
    }

    /// Releases an unfinished transfer and records its ID in the bounded terminated-ID window so
    /// in-flight late chunks cannot resurrect it. Returns whether an active transfer existed.
    pub fn cancel_transfer(&mut self, transfer_id: u32) -> bool {
        let Some(t) = self.active.remove(&transfer_id) else {
            return false;
        };
        self.buffered = self.buffered.saturating_sub(t.accounted_bytes());
        self.record_completed(transfer_id);
        true
    }

    /// Discards all transfers, for example on disconnect.
    pub fn clear(&mut self) {
        self.active.clear();
        self.completed.clear();
        self.buffered = 0;
    }

    /// Count of unfinished transfers.
    #[must_use]
    pub fn active_transfers(&self) -> usize {
        self.active.len()
    }

    /// Total accounted memory (actually received payload bytes + fixed-width run metadata) across
    /// all unfinished transfers.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered
    }

    /// Sum of actually received payload bytes across unfinished transfers, excluding run metadata.
    #[must_use]
    pub fn payload_buffered_bytes(&self) -> usize {
        self.active.values().map(|t| t.received_bytes).sum()
    }
}

/// Configuration for [`BulkTransferManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkManagerConfig {
    /// Outer framing bytes reserved ahead of each bulk chunk header (e.g. `1` for room tag).
    pub framing_overhead_bytes: usize,
    /// Maximum complete payload bytes allowed on outbound or inbound transfers.
    pub max_reassembled_bytes: usize,
    /// Maximum concurrent outbound transfers queued per peer.
    pub max_outbound_transfers_per_peer: usize,
    /// Maximum cumulative outbound payload bytes queued per peer.
    pub max_outbound_bytes_per_peer: usize,
    /// Global ceiling across ALL peers' unfinished inbound reassembly buffers (prevents
    /// multi-peer cumulative RAM amplification).
    pub max_global_inbound_bytes: usize,
    /// Base per-peer inbound reassembler ceilings (chunk ceiling refreshed from `PayloadLimits`).
    pub reassembler: BulkReassemblerConfig,
}

impl Default for BulkManagerConfig {
    fn default() -> Self {
        Self {
            framing_overhead_bytes: 1,
            max_reassembled_bytes: 4 * 1024 * 1024,
            max_outbound_transfers_per_peer: 8,
            max_outbound_bytes_per_peer: 16 * 1024 * 1024,
            max_global_inbound_bytes: 32 * 1024 * 1024,
            reassembler: BulkReassemblerConfig::default(),
        }
    }
}

/// Structured permanent send failure recorded by [`BulkTransferManager::drive_peer`] or
/// [`BulkTransferManager::drive_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkDriveError {
    /// Peer session whose outbound send failed.
    pub session: SessionId,
    /// Transfer ID at the head of that peer's queue (`0` for a standalone cancel frame).
    pub transfer_id: u32,
    /// Underlying non-`WouldBlock` transport error.
    pub error: SendError,
}

/// Summary returned by [`BulkTransferManager::drive_peer`] and [`BulkTransferManager::drive_all`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BulkDriveOutcome {
    /// Chunk or cancel frames accepted by the transport.
    pub frames_sent: usize,
    /// Complete outbound transfers finished in this drive pass.
    pub transfers_completed: usize,
    /// True if at least one peer paused on `SendError::WouldBlock`.
    pub hit_would_block: bool,
    /// Per-peer permanent send errors encountered during this drive pass.
    pub errors: Vec<BulkDriveError>,
}

impl BulkDriveOutcome {
    /// Convenience accessor for the first non-`WouldBlock` error encountered, if any.
    #[inline]
    #[must_use]
    pub fn first_error(&self) -> Option<&BulkDriveError> {
        self.errors.first()
    }
}

struct StagedBulkFrame {
    transfer_id: u32,
    chunk_index: u16,
    offset: usize,
    body_len: usize,
    layout_epoch: u64,
    frame: Payload,
}

struct PeerBulkState {
    limits: PayloadLimits,
    next_transfer_id: u32,
    outbound: VecDeque<BulkChunkSender>,
    outbound_bytes: usize,
    /// Pending wire cancel frames for partially-sent cancelled transfers.
    pending_cancels: VecDeque<(u32, Payload)>,
    /// Cached next outbound data frame (`Payload` refcount reused on `WouldBlock` retries).
    staged_frame: Option<StagedBulkFrame>,
    reassembler: BulkReassembler,
}

impl PeerBulkState {
    fn alloc_transfer_id(&mut self) -> u32 {
        let id = self.next_transfer_id.max(1);
        self.next_transfer_id = id.wrapping_add(1).max(1);
        id
    }
}

/// Multi-peer owned manager for outbound bulk chunking, dynamic MTU re-planning, wire cancel
/// signaling, zero-copy retry caching, and globally-bounded strictly-lazy inbound reassembly.
///
/// Shares one [`Payload`] across multiple recipients in O(1) clone cost without heap copies.
pub struct BulkTransferManager {
    config: BulkManagerConfig,
    peers: BTreeMap<SessionId, PeerBulkState>,
    global_inbound_bytes: usize,
}

impl BulkTransferManager {
    /// Creates an empty bulk manager after validating static bounds.
    pub fn new(config: BulkManagerConfig) -> Result<Self, BulkError> {
        if config.max_reassembled_bytes == 0
            || config.max_outbound_transfers_per_peer == 0
            || config.max_outbound_bytes_per_peer == 0
            || config.max_global_inbound_bytes == 0
        {
            return Err(BulkError::InvalidConfig);
        }
        // Validate base reassembler parameters.
        let _ = BulkReassembler::new(config.reassembler)?;
        Ok(Self {
            config,
            peers: BTreeMap::new(),
            global_inbound_bytes: 0,
        })
    }

    /// Registers (or refreshes) a connected peer with its negotiated [`PayloadLimits`].
    pub fn register_peer(
        &mut self,
        session: SessionId,
        limits: PayloadLimits,
    ) -> Result<(), BulkError> {
        if self.peers.contains_key(&session) {
            return self.on_payload_limits_changed(session, limits);
        }
        let mut rx_cfg = self.config.reassembler;
        rx_cfg.max_chunk_wire_bytes = limits
            .max_reliable_message
            .saturating_sub(self.config.framing_overhead_bytes);
        rx_cfg.max_reassembled_bytes = rx_cfg
            .max_reassembled_bytes
            .min(self.config.max_reassembled_bytes);
        let reassembler = BulkReassembler::new(rx_cfg)?;
        self.peers.insert(
            session,
            PeerBulkState {
                limits,
                next_transfer_id: 1,
                outbound: VecDeque::new(),
                outbound_bytes: 0,
                pending_cancels: VecDeque::new(),
                staged_frame: None,
                reassembler,
            },
        );
        Ok(())
    }

    /// Atomically applies updated [`PayloadLimits`] to active outbound cursors while preserving
    /// `preferred_bulk_chunk` and keeping the inbound reassembler ceiling monotonic high-water so
    /// already-in-flight reliable chunks from before a TX shrink are never rejected.
    ///
    /// Stale updates (`limits.revision < current.revision`) are safely ignored as no-ops.
    pub fn on_payload_limits_changed(
        &mut self,
        session: SessionId,
        limits: PayloadLimits,
    ) -> Result<(), BulkError> {
        let peer = self.peers.get_mut(&session).ok_or(BulkError::UnknownPeer)?;
        if limits.revision < peer.limits.revision {
            return Ok(());
        }
        let reliable_limits_changed = limits.max_reliable_message
            != peer.limits.max_reliable_message
            || limits.preferred_bulk_chunk != peer.limits.preferred_bulk_chunk;
        if !reliable_limits_changed {
            // Unreliable MTU / revision-only updates do not alter reliable chunk geometry;
            // skip layout replanning so any cached `WouldBlock` frame stays exact.
            peer.limits = limits;
            return Ok(());
        }
        let mut sender_cfg =
            BulkSenderConfig::from_payload_limits(limits, self.config.framing_overhead_bytes);
        sender_cfg.max_reassembled_bytes = self.config.max_reassembled_bytes;
        if sender_cfg.max_chunk_wire_bytes <= BULK_CHUNK_HEADER_BYTES {
            return Err(BulkError::FrameTooSmall);
        }

        // Phase 1: Validate and compute all replanned layouts without mutating any state.
        let mut plans = Vec::with_capacity(peer.outbound.len());
        for sender in &peer.outbound {
            plans.push(sender.plan_reconfigure(sender_cfg)?);
        }
        let rx_high_water = peer
            .reassembler
            .max_chunk_wire_bytes()
            .max(sender_cfg.max_chunk_wire_bytes);

        // Phase 2: Commit atomically.
        peer.reassembler.set_max_chunk_wire_bytes(rx_high_water)?;
        for (sender, layout) in peer.outbound.iter_mut().zip(plans) {
            sender.commit_reconfigure(layout);
        }
        peer.staged_frame = None;
        peer.limits = limits;
        Ok(())
    }

    /// Removes all outbound and inbound transfer state for a disconnected peer.
    pub fn on_peer_disconnected(&mut self, session: SessionId) -> bool {
        let Some(removed) = self.peers.remove(&session) else {
            return false;
        };
        self.global_inbound_bytes = self
            .global_inbound_bytes
            .saturating_sub(removed.reassembler.buffered_bytes());
        true
    }

    /// Queues an owned [`Payload`] for reliable bulk delivery to `session`, returning its
    /// nonzero per-peer `transfer_id`.
    pub fn enqueue(
        &mut self,
        session: SessionId,
        payload: impl Into<Payload>,
    ) -> Result<u32, BulkError> {
        let payload = payload.into();
        let peer = self.peers.get_mut(&session).ok_or(BulkError::UnknownPeer)?;
        if peer.outbound.len() >= self.config.max_outbound_transfers_per_peer {
            return Err(BulkError::TooManyConcurrentTransfers);
        }
        let bytes = payload.len();
        if bytes > self.config.max_outbound_bytes_per_peer
            || peer.outbound_bytes > self.config.max_outbound_bytes_per_peer - bytes
        {
            return Err(BulkError::BufferBudgetExceeded);
        }
        let mut sender_cfg =
            BulkSenderConfig::from_payload_limits(peer.limits, self.config.framing_overhead_bytes);
        sender_cfg.max_reassembled_bytes = self.config.max_reassembled_bytes;
        let id = peer.alloc_transfer_id();
        let sender = BulkChunkSender::new(id, payload, sender_cfg)?;
        peer.outbound_bytes += bytes;
        peer.outbound.push_back(sender);
        Ok(id)
    }

    /// Fans out one shared [`Payload`] to multiple peers using O(1) refcount clones.
    pub fn enqueue_broadcast(
        &mut self,
        sessions: impl IntoIterator<Item = SessionId>,
        payload: impl Into<Payload>,
    ) -> Vec<(SessionId, Result<u32, BulkError>)> {
        let shared = payload.into();
        sessions
            .into_iter()
            .map(|sid| (sid, self.enqueue(sid, shared.clone())))
            .collect()
    }

    /// Cancels a queued or partially sent outbound transfer, returning whether it existed.
    ///
    /// If at least one chunk was already transmitted to the peer, a lightweight 18-byte cancel
    /// control frame (`FLAG_CANCEL`) is queued for emission on the next drive pass so the remote
    /// receiver frees partial reassembly buffers immediately instead of waiting for `stall_timeout_us`.
    pub fn cancel_outbound(&mut self, session: SessionId, transfer_id: u32) -> bool {
        let Some(peer) = self.peers.get_mut(&session) else {
            return false;
        };
        let Some(pos) = peer
            .outbound
            .iter()
            .position(|s| s.transfer_id() == transfer_id)
        else {
            return false;
        };
        if let Some(removed) = peer.outbound.remove(pos) {
            peer.outbound_bytes = peer.outbound_bytes.saturating_sub(removed.total_bytes());
            if peer
                .staged_frame
                .as_ref()
                .is_some_and(|staged| staged.transfer_id == transfer_id)
            {
                peer.staged_frame = None;
            }
            if removed.chunks_sent() > 0 {
                peer.pending_cancels
                    .push_back((transfer_id, encode_bulk_cancel_frame(transfer_id, None)));
            }
            return true;
        }
        false
    }

    /// Cancels an active inbound transfer for `session`, returning whether it existed.
    pub fn cancel_inbound(&mut self, session: SessionId, transfer_id: u32) -> bool {
        let Some(peer) = self.peers.get_mut(&session) else {
            return false;
        };
        let before = peer.reassembler.buffered_bytes();
        let existed = peer.reassembler.cancel_transfer(transfer_id);
        let after = peer.reassembler.buffered_bytes();
        self.global_inbound_bytes = self
            .global_inbound_bytes
            .saturating_sub(before.saturating_sub(after));
        existed
    }

    /// Drives up to `max_frames` queued outbound frames for `session`, handing the callback an
    /// owned [`Payload`] (cached across `SendError::WouldBlock` retries with zero re-encoding).
    ///
    /// Returns `Err(BulkError::UnknownPeer)` if `session` is not registered.
    pub fn drive_peer(
        &mut self,
        session: SessionId,
        max_frames: usize,
        mut send_frame: impl FnMut(Payload) -> Result<(), SendError>,
    ) -> Result<BulkDriveOutcome, BulkError> {
        let peer = self.peers.get_mut(&session).ok_or(BulkError::UnknownPeer)?;
        let mut out = BulkDriveOutcome::default();
        if max_frames == 0 {
            return Ok(out);
        }

        // Prioritize lightweight cancel frames so remote peers free memory before new data arrives.
        while out.frames_sent < max_frames {
            let Some((cancel_id, cancel_frame)) = peer.pending_cancels.front().cloned() else {
                break;
            };
            match send_frame(cancel_frame) {
                Ok(()) => {
                    let _ = peer.pending_cancels.pop_front();
                    out.frames_sent += 1;
                }
                Err(SendError::WouldBlock) => {
                    out.hit_would_block = true;
                    return Ok(out);
                }
                Err(error) => {
                    out.errors.push(BulkDriveError {
                        session,
                        transfer_id: cancel_id,
                        error,
                    });
                    return Ok(out);
                }
            }
        }

        while out.frames_sent < max_frames {
            let Some(front) = peer.outbound.front_mut() else {
                break;
            };
            if front.is_finished() {
                if let Some(done) = peer.outbound.pop_front() {
                    peer.outbound_bytes = peer.outbound_bytes.saturating_sub(done.total_bytes());
                    peer.staged_frame = None;
                    out.transfers_completed += 1;
                }
                continue;
            }
            let transfer_id = front.transfer_id();
            let chunk_index = front.chunks_sent();
            let current_offset = front.current_offset();
            let layout_epoch = front.layout_epoch();
            let cached_matches = peer.staged_frame.as_ref().is_some_and(|s| {
                s.transfer_id == transfer_id
                    && s.chunk_index == chunk_index
                    && s.offset == current_offset
                    && s.layout_epoch == layout_epoch
            });
            if !cached_matches {
                let Some((offset, body_len, frame)) = front.peek_next_frame_staged(None) else {
                    if let Some(done) = peer.outbound.pop_front() {
                        peer.outbound_bytes =
                            peer.outbound_bytes.saturating_sub(done.total_bytes());
                        out.transfers_completed += 1;
                    }
                    continue;
                };
                peer.staged_frame = Some(StagedBulkFrame {
                    transfer_id,
                    chunk_index,
                    offset,
                    body_len,
                    layout_epoch,
                    frame,
                });
            }
            let Some(staged) = peer.staged_frame.as_ref() else {
                break;
            };
            let staged_body_len = staged.body_len;
            match send_frame(staged.frame.clone()) {
                Ok(()) => {
                    peer.staged_frame = None;
                    let _ = front.advance_exact(staged_body_len);
                    out.frames_sent += 1;
                    if front.is_finished()
                        && let Some(done) = peer.outbound.pop_front()
                    {
                        peer.outbound_bytes =
                            peer.outbound_bytes.saturating_sub(done.total_bytes());
                        out.transfers_completed += 1;
                    }
                }
                Err(SendError::WouldBlock) => {
                    out.hit_would_block = true;
                    break;
                }
                Err(error) => {
                    out.errors.push(BulkDriveError {
                        session,
                        transfer_id,
                        error,
                    });
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Drives up to `max_frames_per_peer` outbound frames across all registered peers.
    pub fn drive_all(
        &mut self,
        max_frames_per_peer: usize,
        mut send_frame: impl FnMut(SessionId, Payload) -> Result<(), SendError>,
    ) -> BulkDriveOutcome {
        let sessions: Vec<SessionId> = self.peers.keys().copied().collect();
        let mut combined = BulkDriveOutcome::default();
        for session in sessions {
            let Ok(res) = self.drive_peer(session, max_frames_per_peer, |frame| {
                send_frame(session, frame)
            }) else {
                continue;
            };
            combined.frames_sent = combined.frames_sent.saturating_add(res.frames_sent);
            combined.transfers_completed = combined
                .transfers_completed
                .saturating_add(res.transfers_completed);
            combined.hit_would_block |= res.hit_would_block;
            combined.errors.extend(res.errors);
        }
        combined
    }

    /// Ingests an inbound chunk or cancel frame from `session`, enforcing both per-peer and global
    /// inbound memory caps, and returns the completed payload once all byte ranges have arrived.
    ///
    /// If another peer's stalled or expired transfer is pinning the shared global budget, this
    /// lazily runs [`Self::evict_stalled`] and retries once before failing.
    pub fn ingest_frame(
        &mut self,
        session: SessionId,
        frame: &[u8],
        now: Timestamp,
    ) -> Result<Option<CompletedBulkTransfer>, BulkError> {
        let mut attempt = 0u8;
        loop {
            let (result, tightened_by_global) = {
                let peer = self.peers.get_mut(&session).ok_or(BulkError::UnknownPeer)?;
                let before = peer.reassembler.buffered_bytes();
                let other_peers_bytes = self.global_inbound_bytes.saturating_sub(before);
                let global_headroom = self
                    .config
                    .max_global_inbound_bytes
                    .saturating_sub(other_peers_bytes);
                let saved_cap = peer.reassembler.config.max_total_buffered_bytes;
                let tightened = global_headroom < saved_cap;
                peer.reassembler.config.max_total_buffered_bytes = saved_cap.min(global_headroom);
                let res = peer.reassembler.ingest(frame, now);
                peer.reassembler.config.max_total_buffered_bytes = saved_cap;
                let after = peer.reassembler.buffered_bytes();
                self.global_inbound_bytes = other_peers_bytes.saturating_add(after);
                (res, tightened)
            };
            if attempt == 0
                && tightened_by_global
                && matches!(result, Err(BulkError::BufferBudgetExceeded))
                && self.evict_stalled(now) > 0
            {
                attempt = 1;
                continue;
            }
            return result;
        }
    }

    /// Evicts stalled or max-lifetime-expired inbound transfers across all registered peers.
    pub fn evict_stalled(&mut self, now: Timestamp) -> usize {
        let mut evicted = 0usize;
        let mut total_bytes = 0usize;
        for peer in self.peers.values_mut() {
            evicted = evicted.saturating_add(peer.reassembler.evict_stalled(now));
            total_bytes = total_bytes.saturating_add(peer.reassembler.buffered_bytes());
        }
        self.global_inbound_bytes = total_bytes;
        evicted
    }

    /// Number of registered peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Number of queued outbound transfers for `session`.
    #[must_use]
    pub fn pending_outbound_transfers(&self, session: SessionId) -> usize {
        self.peers.get(&session).map_or(0, |p| p.outbound.len())
    }

    /// Cumulative outbound payload bytes queued for `session`.
    #[must_use]
    pub fn pending_outbound_bytes(&self, session: SessionId) -> usize {
        self.peers.get(&session).map_or(0, |p| p.outbound_bytes)
    }

    /// Number of queued outbound wire cancel control frames awaiting transmission for `session`.
    #[must_use]
    pub fn pending_cancel_count(&self, session: SessionId) -> usize {
        self.peers
            .get(&session)
            .map_or(0, |p| p.pending_cancels.len())
    }

    /// Whether `session` has any outbound data chunks or wire cancel frames awaiting `drive_peer`.
    #[must_use]
    pub fn has_pending_outbound_work(&self, session: SessionId) -> bool {
        self.peers
            .get(&session)
            .is_some_and(|p| !p.outbound.is_empty() || !p.pending_cancels.is_empty())
    }

    /// Whether any registered peer has outbound data chunks or wire cancel frames awaiting `drive_all`.
    #[must_use]
    pub fn has_any_pending_outbound_work(&self) -> bool {
        self.peers
            .values()
            .any(|p| !p.outbound.is_empty() || !p.pending_cancels.is_empty())
    }

    /// Count of unfinished inbound transfers for `session`.
    #[must_use]
    pub fn active_inbound_transfers(&self, session: SessionId) -> usize {
        self.peers
            .get(&session)
            .map_or(0, |p| p.reassembler.active_transfers())
    }

    /// Total accounted inbound memory (actually received payload + run metadata) for `session`.
    #[must_use]
    pub fn buffered_inbound_bytes(&self, session: SessionId) -> usize {
        self.peers
            .get(&session)
            .map_or(0, |p| p.reassembler.buffered_bytes())
    }

    /// Total accounted inbound memory across ALL registered peers.
    #[must_use]
    pub const fn global_buffered_inbound_bytes(&self) -> usize {
        self.global_inbound_bytes
    }
}
