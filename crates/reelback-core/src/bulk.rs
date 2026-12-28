//! Versioned reliable-bulk application frames. Use one reassembler per peer.
use crate::{PayloadLimits, Timestamp};
use alloc::collections::VecDeque;
use alloc::{collections::BTreeMap, vec::Vec};
use core::fmt;
use reelback_wire::ByteReader;

/// Version, reserved flags, transfer ID, payload length, byte offset and body length.
pub const BULK_CHUNK_HEADER_BYTES: usize = 18;
const VERSION: u8 = 2;

/// Failure to frame or reassemble a bulk transfer.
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
    /// Insufficient capacity for another payload.
    BufferBudgetExceeded,
    /// Chunk count exceeds the sender cursor limit.
    TooManyChunks,
}
impl fmt::Display for BulkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bulk transfer error: {self:?}")
    }
}
impl core::error::Error for BulkError {}

/// Per-peer frame and reassembly limits in bytes and transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkSenderConfig {
    /// Maximum frame including the chunk header, excluding the room tag.
    pub max_chunk_wire_bytes: usize,
    /// Local sender preference excluding the room tag. Zero selects the hard ceiling.
    pub preferred_chunk_wire_bytes: usize,
    /// Largest complete payload.
    pub max_reassembled_bytes: usize,
}
/// Per-peer receiver ceilings. The payload budget counts the full declared size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkReassemblerConfig {
    /// Maximum bytes in one chunk including its header.
    pub max_chunk_wire_bytes: usize,
    /// Maximum declared payload length per transfer.
    pub max_reassembled_bytes: usize,
    /// Maximum number of partial transfers per peer.
    pub max_concurrent_transfers: usize,
    /// Combined declared payload budget of partial transfers.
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
    /// Compute the receiver ceiling after subtracting the outer framing.
    pub fn from_payload_limits(limits: PayloadLimits, framing_overhead_bytes: usize) -> Self {
        Self {
            max_chunk_wire_bytes: limits
                .max_reliable_message
                .saturating_sub(framing_overhead_bytes),
            ..Self::default()
        }
    }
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
    /// Reserves the enclosing protocol framing.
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

fn check_size(actual: usize, max: usize) -> Result<(), BulkError> {
    if actual > max {
        return Err(BulkError::PayloadTooLarge { actual, max });
    }
    Ok(())
}

/// Borrowed sender cursor. Advance only after the transport accepts the frame.
#[derive(Debug)]
pub struct BulkChunkSender<'a> {
    transfer_id: u32,
    payload: &'a [u8],
    max_chunk_wire_bytes: usize,
    chunk_size: usize,
    total_chunks: u16,
    index: u16,
    offset: usize,
}
impl<'a> BulkChunkSender<'a> {
    /// Plans a transfer without copying its payload, validating transfer, buffer, and frame
    /// ceilings against `config`. Empty payloads use one frame.
    pub fn new(
        transfer_id: u32,
        payload: &'a [u8],
        config: BulkSenderConfig,
    ) -> Result<Self, BulkError> {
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
        // Widen only as much as needed to fit the sender cursor.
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
    /// Replan only unsent bytes when the transport MTU changes.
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
    /// Replaces the output with the current frame without consuming it. Returns false at end.
    pub fn peek_next_frame(&self, out: &mut Vec<u8>) -> bool {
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
        out.extend_from_slice(&[VERSION, 0]);
        out.extend_from_slice(&self.transfer_id.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        true
    }
    /// Consumes one frame, returning false if already finished.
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
    /// Number of frames in this transfer.
    #[must_use]
    pub const fn total_chunks(&self) -> u16 {
        self.total_chunks
    }
    /// Number of frames still to send, including the current frame.
    #[must_use]
    pub const fn chunks_remaining(&self) -> u16 {
        self.total_chunks - self.index
    }
    /// Nonzero wire transfer ID.
    #[must_use]
    pub const fn transfer_id(&self) -> u32 {
        self.transfer_id
    }
}

/// Complete payload in byte offset order, with framing removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedBulkTransfer {
    /// Nonzero wire ID.
    pub transfer_id: u32,
    /// Reassembled application bytes.
    pub payload: Vec<u8>,
}

#[derive(Debug)]
struct Transfer {
    payload: Vec<u8>,
    received: Vec<u64>,
    remaining: usize,
    last_progress: Timestamp,
}
/// Bounded out-of-order reassembly. Transfer IDs are scoped to one peer.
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
    /// Expire by last useful progress. Duplicate traffic cannot renew a transfer.
    pub fn evict_stalled(&mut self, now: Timestamp) -> usize {
        let n = self.active.len();
        self.active.retain(|_, t| {
            if now.saturating_sub(t.last_progress) >= self.config.stall_timeout_us {
                self.buffered -= t.payload.len();
                false
            } else {
                true
            }
        });
        n - self.active.len()
    }
    /// Accept a chunk and return the payload once all byte ranges are present.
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
        let total = field()? as usize;
        check_size(total, self.config.max_reassembled_bytes)?;
        let start = field()? as usize;
        let len = field()? as usize;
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
        if self.active.len() >= self.config.max_concurrent_transfers
            && !self.active.contains_key(&transfer_id)
        {
            return Err(BulkError::TooManyConcurrentTransfers);
        }
        if let alloc::collections::btree_map::Entry::Vacant(slot) = self.active.entry(transfer_id) {
            if self.buffered > self.config.max_total_buffered_bytes.saturating_sub(total)
                || total > self.config.max_total_buffered_bytes
            {
                return Err(BulkError::BufferBudgetExceeded);
            }
            let mut payload = Vec::new();
            payload
                .try_reserve_exact(total)
                .map_err(|_| BulkError::BufferBudgetExceeded)?;
            payload.resize(total, 0);
            let mut received = Vec::new();
            let words = total.div_ceil(64);
            received
                .try_reserve_exact(words)
                .map_err(|_| BulkError::BufferBudgetExceeded)?;
            received.resize(words, 0);
            slot.insert(Transfer {
                payload,
                received,
                remaining: total,
                last_progress: now,
            });
            self.buffered += total;
        }
        let t = self
            .active
            .get_mut(&transfer_id)
            .ok_or(BulkError::MalformedFrame)?;
        if t.payload.len() != total {
            return Err(BulkError::ConflictingChunk);
        }
        let slot = t
            .payload
            .get_mut(start..end)
            .ok_or(BulkError::MalformedFrame)?;
        let mut seen = 0;
        for i in start..end {
            if t.received
                .get(i / 64)
                .is_some_and(|w| w & (1 << (i % 64)) != 0)
            {
                seen += 1;
            }
        }
        if seen != 0 {
            return if seen == len && slot == body {
                Ok(None)
            } else {
                Err(BulkError::ConflictingChunk)
            };
        }
        slot.copy_from_slice(body);
        for i in start..end {
            if let Some(word) = t.received.get_mut(i / 64) {
                *word |= 1 << (i % 64);
            }
        }
        t.remaining -= len;
        t.last_progress = now.max(t.last_progress);
        if t.remaining != 0 {
            return Ok(None);
        }
        if self.completed.len() >= self.config.completed_capacity {
            self.completed.pop_front();
        }
        self.completed.push_back(transfer_id);
        let payload = self
            .active
            .remove(&transfer_id)
            .ok_or(BulkError::MalformedFrame)?
            .payload;
        self.buffered -= total;
        Ok(Some(CompletedBulkTransfer {
            transfer_id,
            payload,
        }))
    }
    /// Releases an unfinished transfer, returning whether it existed.
    pub fn cancel_transfer(&mut self, transfer_id: u32) -> bool {
        let Some(t) = self.active.remove(&transfer_id) else {
            return false;
        };
        self.buffered -= t.payload.len();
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
    /// Sum of announced payload sizes reserved by unfinished transfers.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered
    }
}
