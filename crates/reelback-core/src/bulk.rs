//! Versioned reliable-bulk framing, bounded out-of-order reassembly, and multi-peer bulk
//! transfer management backed by zero-copy [`Payload`] buffers.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use reelback_wire::ByteReader;

use crate::wire_tags::*;
use crate::{Payload, PayloadLimits, SendError, SessionId, Timestamp};

const VERSION: u8 = 2;

/// Fixed cross-ISA accounting cost per disjoint received byte interval `(u32, u32)`.
///
/// Using fixed-width `u32` range pairs guarantees identical memory budget enforcement on 32-bit
/// (`wasm32`) and 64-bit (`x86_64`, `aarch64`) targets while replacing per-byte bitmaps (up to
/// 512 KiB for a 4 MiB transfer) with 8 bytes per contiguous received run.
pub const BULK_INTERVAL_OVERHEAD_BYTES: usize = core::mem::size_of::<(u32, u32)>();

/// Maximum disjoint received byte ranges retained per unfinished transfer before rejecting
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
        let preferred_chunk_wire_bytes = limits
            .preferred_bulk_chunk
            .saturating_sub(framing_overhead_bytes)
            .max(BULK_CHUNK_HEADER_BYTES + 1)
            .min(max_chunk_wire_bytes);
        Self {
            max_chunk_wire_bytes,
            preferred_chunk_wire_bytes,
            ..Self::default()
        }
    }
}

/// Per-peer receiver ceilings.
///
/// `max_total_buffered_bytes` bounds the combined declared payload length **plus** fixed-width
/// interval tracking metadata (`BULK_INTERVAL_OVERHEAD_BYTES` = 8 B per disjoint received run)
/// across all unfinished transfers for one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkReassemblerConfig {
    /// Maximum bytes in one chunk including its header.
    pub max_chunk_wire_bytes: usize,
    /// Maximum declared payload length per transfer.
    pub max_reassembled_bytes: usize,
    /// Maximum number of partial transfers per peer.
    pub max_concurrent_transfers: usize,
    /// Combined declared payload + interval metadata budget of partial transfers.
    pub max_total_buffered_bytes: usize,
    /// Maximum idle time without new bytes in microseconds.
    pub stall_timeout_us: u64,
    /// Number of recently completed IDs retained to suppress duplicates.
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
        })
    }

    /// Replans only unsent bytes when the transport `PayloadLimits` changes mid-transfer.
    pub fn set_max_chunk_wire_bytes(&mut self, limit: usize) -> Result<(), BulkError> {
        if self.is_finished() {
            return Ok(());
        }
        let n = limit
            .min(self.max_chunk_wire_bytes)
            .checked_sub(BULK_CHUNK_HEADER_BYTES)
            .filter(|n| *n > 0)
            .ok_or(BulkError::FrameTooSmall)?;
        let remaining = (self.payload.len() - self.offset).div_ceil(n).max(1);
        self.total_chunks = u16::try_from(remaining)
            .ok()
            .and_then(|n| self.index.checked_add(n))
            .ok_or(BulkError::TooManyChunks)?;
        self.chunk_size = n;
        Ok(())
    }

    /// Replaces `out` with the current chunk frame without consuming it. Returns `false` at end.
    pub fn peek_next_frame(&self, out: &mut Vec<u8>) -> bool {
        self.peek_next_frame_with_prefix(None, out)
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
        if let Some(tag) = prefix {
            out.push(tag);
        }
        out.extend_from_slice(&[VERSION, 0]);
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

    /// Total frames planned for this transfer.
    #[must_use]
    pub const fn total_chunks(&self) -> u16 {
        self.total_chunks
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
    payload: Vec<u8>,
    /// Sorted, strictly non-overlapping and non-adjacent half-open byte intervals `[start, end)`.
    received: Vec<(u32, u32)>,
    remaining: usize,
    last_progress: Timestamp,
}

impl Transfer {
    #[inline]
    fn accounted_bytes(&self) -> usize {
        self.payload.len().saturating_add(
            self.received
                .len()
                .saturating_mul(BULK_INTERVAL_OVERHEAD_BYTES),
        )
    }
}

/// Bounded out-of-order reassembly using coalesced half-open byte intervals.
///
/// Transfer IDs are scoped to one peer. Memory accounting includes both the declared payload
/// storage and the exact fixed-width interval metadata (`8` bytes per disjoint run, capped at
/// [`MAX_BULK_DISJOINT_RANGES`]).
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

    /// Updates the accepted single-chunk wire ceiling when transport `PayloadLimits` changes.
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

    /// Expires unfinished transfers by last useful progress. Duplicate chunks never renew timers.
    pub fn evict_stalled(&mut self, now: Timestamp) -> usize {
        let n = self.active.len();
        self.active.retain(|_, t| {
            if now.saturating_sub(t.last_progress) >= self.config.stall_timeout_us {
                self.buffered = self.buffered.saturating_sub(t.accounted_bytes());
                false
            } else {
                true
            }
        });
        n - self.active.len()
    }

    fn record_completed(&mut self, transfer_id: u32) {
        if self.completed.len() >= self.config.completed_capacity {
            self.completed.pop_front();
        }
        self.completed.push_back(transfer_id);
    }

    /// Accepts a chunk and returns the complete payload once all byte ranges are present.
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
        if reader.read_u8() != Ok(0) {
            return Err(BulkError::MalformedFrame);
        }
        let mut field = || reader.read_u32_le().map_err(|_| BulkError::FrameTooSmall);
        let transfer_id = field()?;
        if transfer_id == 0 {
            return Err(BulkError::ZeroTransferId);
        }
        let total_u32 = field()?;
        let total = total_u32 as usize;
        check_size(total, self.config.max_reassembled_bytes)?;
        let start_u32 = field()?;
        let len_u32 = field()?;
        let start = start_u32 as usize;
        let len = len_u32 as usize;
        let end = start
            .checked_add(len)
            .filter(|&end| end <= total)
            .ok_or(BulkError::MalformedFrame)?;
        if len != body.len() || (len == 0 && total != 0) {
            return Err(BulkError::MalformedFrame);
        }
        if self.completed.contains(&transfer_id) {
            return Ok(None);
        }
        // Empty payload completes in one zero-body frame without touching active buffers.
        if total == 0 {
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
            let initial_cost = total
                .checked_add(BULK_INTERVAL_OVERHEAD_BYTES)
                .ok_or(BulkError::BufferBudgetExceeded)?;
            if initial_cost > self.config.max_total_buffered_bytes
                || self.buffered > self.config.max_total_buffered_bytes - initial_cost
            {
                return Err(BulkError::BufferBudgetExceeded);
            }
            let mut payload = Vec::new();
            payload
                .try_reserve_exact(total)
                .map_err(|_| BulkError::BufferBudgetExceeded)?;
            payload.resize(total, 0);
            let slot = payload
                .get_mut(start..end)
                .ok_or(BulkError::MalformedFrame)?;
            slot.copy_from_slice(body);
            let remaining = total - len;
            if remaining == 0 {
                self.record_completed(transfer_id);
                return Ok(Some(CompletedBulkTransfer {
                    transfer_id,
                    payload: Payload::from(payload),
                }));
            }
            let mut received = Vec::new();
            received
                .try_reserve(1)
                .map_err(|_| BulkError::BufferBudgetExceeded)?;
            received.push((start_u32, end_u32));
            self.buffered += initial_cost;
            self.active.insert(
                transfer_id,
                Transfer {
                    payload,
                    received,
                    remaining,
                    last_progress: now,
                },
            );
            return Ok(None);
        }

        let t = self
            .active
            .get_mut(&transfer_id)
            .ok_or(BulkError::MalformedFrame)?;
        if t.payload.len() != total {
            return Err(BulkError::ConflictingChunk);
        }

        // Locate insertion slot in sorted disjoint interval table:
        // all intervals in `0..idx` have `a <= start_u32`, and all in `idx..` have `a > start_u32`.
        let idx = t.received.partition_point(|&(a, _)| a <= start_u32);
        let prev = idx.checked_sub(1).and_then(|i| t.received.get(i).copied());
        let next = t.received.get(idx).copied();

        if let Some((pa, pb)) = prev {
            if pa <= start_u32 && end_u32 <= pb {
                let existing = t.payload.get(start..end).ok_or(BulkError::MalformedFrame)?;
                return if existing == body {
                    Ok(None)
                } else {
                    Err(BulkError::ConflictingChunk)
                };
            }
            if pb > start_u32 {
                return Err(BulkError::ConflictingChunk);
            }
        }
        if let Some((na, _)) = next
            && na < end_u32
        {
            return Err(BulkError::ConflictingChunk);
        }

        let touch_prev = prev.is_some_and(|(_, pb)| pb == start_u32);
        let touch_next = next.is_some_and(|(na, _)| na == end_u32);

        if !touch_prev && !touch_next {
            if t.received.len() >= MAX_BULK_DISJOINT_RANGES {
                return Err(BulkError::TooManyFragments);
            }
            if self.buffered
                > self
                    .config
                    .max_total_buffered_bytes
                    .saturating_sub(BULK_INTERVAL_OVERHEAD_BYTES)
                || BULK_INTERVAL_OVERHEAD_BYTES > self.config.max_total_buffered_bytes
            {
                return Err(BulkError::BufferBudgetExceeded);
            }
            t.received
                .try_reserve(1)
                .map_err(|_| BulkError::BufferBudgetExceeded)?;
        }

        let slot = t
            .payload
            .get_mut(start..end)
            .ok_or(BulkError::MalformedFrame)?;
        slot.copy_from_slice(body);

        match (touch_prev, touch_next) {
            (true, true) => {
                let merged_end = next.map_or(end_u32, |(_, nb)| nb);
                if let Some(prev_slot) = t.received.get_mut(idx - 1) {
                    prev_slot.1 = merged_end;
                }
                t.received.remove(idx);
                self.buffered = self.buffered.saturating_sub(BULK_INTERVAL_OVERHEAD_BYTES);
            }
            (true, false) => {
                if let Some(prev_slot) = t.received.get_mut(idx - 1) {
                    prev_slot.1 = end_u32;
                }
            }
            (false, true) => {
                if let Some(next_slot) = t.received.get_mut(idx) {
                    next_slot.0 = start_u32;
                }
            }
            (false, false) => {
                t.received.insert(idx, (start_u32, end_u32));
                self.buffered = self.buffered.saturating_add(BULK_INTERVAL_OVERHEAD_BYTES);
            }
        }

        t.remaining -= len;
        t.last_progress = now.max(t.last_progress);
        if t.remaining != 0 {
            return Ok(None);
        }

        let finished = self
            .active
            .remove(&transfer_id)
            .ok_or(BulkError::MalformedFrame)?;
        self.buffered = self.buffered.saturating_sub(finished.accounted_bytes());
        self.record_completed(transfer_id);
        Ok(Some(CompletedBulkTransfer {
            transfer_id,
            payload: Payload::from(finished.payload),
        }))
    }

    /// Releases an unfinished transfer, returning whether it existed.
    pub fn cancel_transfer(&mut self, transfer_id: u32) -> bool {
        let Some(t) = self.active.remove(&transfer_id) else {
            return false;
        };
        self.buffered = self.buffered.saturating_sub(t.accounted_bytes());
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

    /// Total accounted memory (declared payload + fixed-width interval metadata) across all
    /// unfinished transfers.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered
    }

    /// Sum of declared payload sizes across unfinished transfers, excluding interval metadata.
    #[must_use]
    pub fn payload_buffered_bytes(&self) -> usize {
        self.active.values().map(|t| t.payload.len()).sum()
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
            reassembler: BulkReassemblerConfig::default(),
        }
    }
}

/// Summary returned by [`BulkTransferManager::drive_peer`] and [`BulkTransferManager::drive_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BulkDriveOutcome {
    /// Chunk frames accepted by the transport.
    pub frames_sent: usize,
    /// Complete outbound transfers finished in this drive pass.
    pub transfers_completed: usize,
    /// True if at least one peer paused on `SendError::WouldBlock`.
    pub hit_would_block: bool,
    /// First non-`WouldBlock` send error encountered, if any.
    pub fatal_error: Option<SendError>,
}

struct PeerBulkState {
    limits: PayloadLimits,
    next_transfer_id: u32,
    outbound: VecDeque<BulkChunkSender>,
    outbound_bytes: usize,
    reassembler: BulkReassembler,
}

impl PeerBulkState {
    fn alloc_transfer_id(&mut self) -> u32 {
        let id = self.next_transfer_id.max(1);
        self.next_transfer_id = id.wrapping_add(1).max(1);
        id
    }
}

/// Multi-peer owned manager for outbound bulk chunking, dynamic MTU re-planning, backpressure
/// resumption, and bounded inbound reassembly.
///
/// Shares one [`Payload`] across multiple recipients in O(1) clone cost without heap copies.
pub struct BulkTransferManager {
    config: BulkManagerConfig,
    peers: BTreeMap<SessionId, PeerBulkState>,
    frame_scratch: Vec<u8>,
}

impl BulkTransferManager {
    /// Creates an empty bulk manager after validating static bounds.
    pub fn new(config: BulkManagerConfig) -> Result<Self, BulkError> {
        if config.max_reassembled_bytes == 0
            || config.max_outbound_transfers_per_peer == 0
            || config.max_outbound_bytes_per_peer == 0
        {
            return Err(BulkError::InvalidConfig);
        }
        // Validate base reassembler parameters.
        let _ = BulkReassembler::new(config.reassembler)?;
        Ok(Self {
            config,
            peers: BTreeMap::new(),
            frame_scratch: Vec::new(),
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
                reassembler,
            },
        );
        Ok(())
    }

    /// Applies updated [`PayloadLimits`] to both active outbound cursors and the peer's
    /// inbound reassembler.
    pub fn on_payload_limits_changed(
        &mut self,
        session: SessionId,
        limits: PayloadLimits,
    ) -> Result<(), BulkError> {
        let peer = self.peers.get_mut(&session).ok_or(BulkError::UnknownPeer)?;
        let chunk_limit = limits
            .max_reliable_message
            .saturating_sub(self.config.framing_overhead_bytes);
        peer.reassembler.set_max_chunk_wire_bytes(chunk_limit)?;
        for sender in &mut peer.outbound {
            sender.set_max_chunk_wire_bytes(chunk_limit)?;
        }
        peer.limits = limits;
        Ok(())
    }

    /// Removes all outbound and inbound transfer state for a disconnected peer.
    pub fn on_peer_disconnected(&mut self, session: SessionId) -> bool {
        self.peers.remove(&session).is_some()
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
            return true;
        }
        false
    }

    /// Drives up to `max_frames` queued outbound frames for `session`.
    ///
    /// Stops cleanly on `SendError::WouldBlock` without advancing the cursor so the next tick
    /// retries the exact same chunk.
    pub fn drive_peer(
        &mut self,
        session: SessionId,
        max_frames: usize,
        mut send_frame: impl FnMut(&[u8]) -> Result<(), SendError>,
    ) -> BulkDriveOutcome {
        let mut out = BulkDriveOutcome::default();
        if max_frames == 0 {
            return out;
        }
        let Some(peer) = self.peers.get_mut(&session) else {
            return out;
        };
        let mut scratch = core::mem::take(&mut self.frame_scratch);
        while out.frames_sent < max_frames {
            let Some(front) = peer.outbound.front_mut() else {
                break;
            };
            if !front.peek_next_frame(&mut scratch) {
                if let Some(done) = peer.outbound.pop_front() {
                    peer.outbound_bytes = peer.outbound_bytes.saturating_sub(done.total_bytes());
                    out.transfers_completed += 1;
                }
                continue;
            }
            match send_frame(&scratch) {
                Ok(()) => {
                    let _ = front.advance();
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
                Err(err) => {
                    out.fatal_error = Some(err);
                    break;
                }
            }
        }
        self.frame_scratch = scratch;
        out
    }

    /// Drives up to `max_frames_per_peer` outbound frames across all registered peers.
    pub fn drive_all(
        &mut self,
        max_frames_per_peer: usize,
        mut send_frame: impl FnMut(SessionId, &[u8]) -> Result<(), SendError>,
    ) -> BulkDriveOutcome {
        let sessions: Vec<SessionId> = self.peers.keys().copied().collect();
        let mut combined = BulkDriveOutcome::default();
        for session in sessions {
            let res = self.drive_peer(session, max_frames_per_peer, |frame| {
                send_frame(session, frame)
            });
            combined.frames_sent = combined.frames_sent.saturating_add(res.frames_sent);
            combined.transfers_completed = combined
                .transfers_completed
                .saturating_add(res.transfers_completed);
            combined.hit_would_block |= res.hit_would_block;
            if combined.fatal_error.is_none() {
                combined.fatal_error = res.fatal_error;
            }
        }
        combined
    }

    /// Ingests an inbound chunk frame from `session`, returning the completed payload once all
    /// byte ranges have arrived.
    pub fn ingest_frame(
        &mut self,
        session: SessionId,
        frame: &[u8],
        now: Timestamp,
    ) -> Result<Option<CompletedBulkTransfer>, BulkError> {
        let peer = self.peers.get_mut(&session).ok_or(BulkError::UnknownPeer)?;
        peer.reassembler.ingest(frame, now)
    }

    /// Evicts stalled inbound transfers across all registered peers.
    pub fn evict_stalled(&mut self, now: Timestamp) -> usize {
        self.peers
            .values_mut()
            .map(|p| p.reassembler.evict_stalled(now))
            .sum()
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

    /// Count of unfinished inbound transfers for `session`.
    #[must_use]
    pub fn active_inbound_transfers(&self, session: SessionId) -> usize {
        self.peers
            .get(&session)
            .map_or(0, |p| p.reassembler.active_transfers())
    }

    /// Total accounted inbound memory (payload + interval metadata) for `session`.
    #[must_use]
    pub fn buffered_inbound_bytes(&self, session: SessionId) -> usize {
        self.peers
            .get(&session)
            .map_or(0, |p| p.reassembler.buffered_bytes())
    }
}
