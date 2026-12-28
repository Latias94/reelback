//! Versioned reliable-bulk application frames. Use one reassembler per peer.
use crate::PayloadLimits;
use alloc::{collections::BTreeMap, vec::Vec};
use core::fmt;

/// Version, reserved flags, transfer ID, payload length, chunk index and chunk count.
pub const BULK_CHUNK_HEADER_BYTES: usize = 14;
const VERSION: u8 = 1;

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
    /// Chunk count exceeds the wire limit.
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
pub struct BulkChunkConfig {
    /// Maximum frame including the chunk header, excluding the room tag.
    pub max_chunk_wire_bytes: usize,
    /// Local sender preference excluding the room tag. Zero selects the hard ceiling.
    pub preferred_chunk_wire_bytes: usize,
    /// Largest complete payload.
    pub max_reassembled_bytes: usize,
    /// Maximum number of simultaneous unfinished transfers.
    pub max_concurrent_transfers: usize,
    /// Cumulative reserved payload capacity across active transfers.
    pub max_total_buffered_bytes: usize,
}
impl Default for BulkChunkConfig {
    fn default() -> Self {
        Self {
            max_chunk_wire_bytes: 256 * 1024 - 1,
            preferred_chunk_wire_bytes: 256 * 1024 - 1,
            max_reassembled_bytes: 4 * 1024 * 1024,
            max_concurrent_transfers: 4,
            max_total_buffered_bytes: 8 * 1024 * 1024,
        }
    }
}
impl BulkChunkConfig {
    /// Reserves one reliable message byte for the application tag.
    #[must_use]
    pub fn from_payload_limits(limits: PayloadLimits) -> Self {
        let max_chunk_wire_bytes = limits.max_reliable_message.saturating_sub(1);
        let preferred_chunk_wire_bytes = limits
            .preferred_bulk_chunk
            .saturating_sub(1)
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
    chunk_size: usize,
    total_chunks: u16,
    index: u16,
}
impl<'a> BulkChunkSender<'a> {
    /// Plans a transfer without copying its payload, validating transfer, buffer, and frame
    /// ceilings against `config`. Empty payloads use one frame.
    pub fn new(
        transfer_id: u32,
        payload: &'a [u8],
        config: BulkChunkConfig,
    ) -> Result<Self, BulkError> {
        if transfer_id == 0 {
            return Err(BulkError::ZeroTransferId);
        }
        if config.max_chunk_wire_bytes <= BULK_CHUNK_HEADER_BYTES {
            return Err(BulkError::FrameTooSmall);
        }
        if config.max_reassembled_bytes == 0
            || config.max_total_buffered_bytes == 0
            || config.max_concurrent_transfers == 0
        {
            return Err(BulkError::InvalidConfig);
        }
        check_size(payload.len(), config.max_reassembled_bytes)?;
        if payload.len() > config.max_total_buffered_bytes {
            return Err(BulkError::BufferBudgetExceeded);
        }
        check_size(payload.len(), u32::MAX as usize)?;
        let preferred = match config.preferred_chunk_wire_bytes {
            0 => config.max_chunk_wire_bytes,
            bytes => bytes.min(config.max_chunk_wire_bytes),
        };
        // Widen only as much as needed to represent the count on the wire.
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
            chunk_size,
            total_chunks,
            index: 0,
        })
    }
    /// Replaces the output with the current frame without consuming it. Returns false at end.
    pub fn peek_next_frame(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        if self.is_finished() {
            return false;
        }
        let offset = usize::from(self.index) * self.chunk_size;
        let end = offset
            .saturating_add(self.chunk_size)
            .min(self.payload.len());
        let Some(body) = self.payload.get(offset..end) else {
            return false;
        };
        out.extend_from_slice(&[VERSION, 0]);
        out.extend_from_slice(&self.transfer_id.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&self.total_chunks.to_le_bytes());
        out.extend_from_slice(body);
        true
    }
    /// Consumes one frame, returning false if already finished.
    pub fn advance(&mut self) -> bool {
        if self.is_finished() {
            return false;
        }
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

/// Encodes all frames eagerly for hosts that do not need a retry cursor.
pub fn encode_bulk_chunks(
    transfer_id: u32,
    payload: &[u8],
    config: BulkChunkConfig,
) -> Result<Vec<Vec<u8>>, BulkError> {
    let mut sender = BulkChunkSender::new(transfer_id, payload, config)?;
    let mut frames = Vec::with_capacity(usize::from(sender.total_chunks()));
    let mut frame = Vec::new();
    while sender.peek_next_frame(&mut frame) {
        frames.push(core::mem::take(&mut frame));
        sender.advance();
    }
    Ok(frames)
}

/// Complete payload in chunk index order, with framing removed.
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
    chunk_size: usize,
    count: u16,
    received: Vec<u64>,
    remaining: u16,
}

// Infer the sender's stride even when the final chunk arrives first. The local
// frame limit may be larger than the sender's actual frame size.
fn chunk_stride(
    total: usize,
    count: u16,
    index: u16,
    len: usize,
    limit: usize,
) -> Result<usize, BulkError> {
    if index >= count {
        return Err(BulkError::MalformedFrame);
    }
    if count == 1 && len == total {
        return Ok(len);
    }
    if len == 0 || len >= total || count == 1 {
        return Err(BulkError::MalformedFrame);
    }
    let prefix = usize::from(count - 1);
    let stride = if usize::from(index) == prefix {
        if !(total - len).is_multiple_of(prefix) {
            return Err(BulkError::MalformedFrame);
        }
        (total - len) / prefix
    } else {
        len
    };
    if stride < len || stride > limit || total.div_ceil(stride) != usize::from(count) {
        return Err(BulkError::MalformedFrame);
    }
    Ok(stride)
}

fn take_header_field<const N: usize>(header: &mut &[u8]) -> Result<[u8; N], BulkError> {
    let (field, rest) = header.split_first_chunk().ok_or(BulkError::FrameTooSmall)?;
    *header = rest;
    Ok(*field)
}

/// Bounded out-of-order reassembly. Transfer IDs are scoped to one peer.
#[derive(Debug)]
pub struct BulkReassembler {
    config: BulkChunkConfig,
    active: BTreeMap<u32, Transfer>,
    buffered: usize,
}
impl BulkReassembler {
    /// Validates configuration without reserving any transfer buffers.
    pub fn new(config: BulkChunkConfig) -> Result<Self, BulkError> {
        if config.max_chunk_wire_bytes <= BULK_CHUNK_HEADER_BYTES
            || config.max_reassembled_bytes == 0
            || config.max_concurrent_transfers == 0
            || config.max_total_buffered_bytes == 0
        {
            return Err(BulkError::InvalidConfig);
        }
        Ok(Self {
            config,
            active: BTreeMap::new(),
            buffered: 0,
        })
    }
    /// Accepts one frame. Identical duplicates in an active transfer have no effect.
    pub fn ingest(&mut self, frame: &[u8]) -> Result<Option<CompletedBulkTransfer>, BulkError> {
        check_size(frame.len(), self.config.max_chunk_wire_bytes)?;
        let (mut header, body) = frame
            .split_at_checked(BULK_CHUNK_HEADER_BYTES)
            .ok_or(BulkError::FrameTooSmall)?;
        let [version, flags] = take_header_field(&mut header)?;
        if version != VERSION {
            return Err(BulkError::UnsupportedVersion(version));
        }
        if flags != 0 {
            return Err(BulkError::MalformedFrame);
        }
        let transfer_id = u32::from_le_bytes(take_header_field(&mut header)?);
        if transfer_id == 0 {
            return Err(BulkError::ZeroTransferId);
        }
        let total = u32::from_le_bytes(take_header_field(&mut header)?) as usize;
        check_size(total, self.config.max_reassembled_bytes)?;
        let index = u16::from_le_bytes(take_header_field(&mut header)?);
        let count = u16::from_le_bytes(take_header_field(&mut header)?);
        let chunk_size = chunk_stride(
            total,
            count,
            index,
            body.len(),
            self.config.max_chunk_wire_bytes - BULK_CHUNK_HEADER_BYTES,
        )?;
        if let Some(t) = self.active.get(&transfer_id) {
            if t.payload.len() != total || t.count != count || t.chunk_size != chunk_size {
                return Err(BulkError::ConflictingChunk);
            }
        } else {
            if self.active.len() >= self.config.max_concurrent_transfers {
                return Err(BulkError::TooManyConcurrentTransfers);
            }
            if total > self.config.max_total_buffered_bytes - self.buffered {
                return Err(BulkError::BufferBudgetExceeded);
            }
            let mut payload = Vec::new();
            payload
                .try_reserve_exact(total)
                .map_err(|_| BulkError::BufferBudgetExceeded)?;
            payload.resize(total, 0);
            self.active.insert(
                transfer_id,
                Transfer {
                    payload,
                    chunk_size,
                    count,
                    received: alloc::vec![0; usize::from(count).div_ceil(64)],
                    remaining: count,
                },
            );
            self.buffered += total;
        }
        let t = self
            .active
            .get_mut(&transfer_id)
            .ok_or(BulkError::MalformedFrame)?;
        let index = usize::from(index);
        let word = t
            .received
            .get_mut(index / 64)
            .ok_or(BulkError::MalformedFrame)?;
        let mask = 1u64 << (index % 64);
        // Validated geometry guarantees this range lies within total, even on wasm32.
        let start = index * chunk_size;
        let slot = t
            .payload
            .get_mut(start..start + body.len())
            .ok_or(BulkError::MalformedFrame)?;
        if *word & mask != 0 {
            if slot != body {
                return Err(BulkError::ConflictingChunk);
            }
            return Ok(None);
        }
        slot.copy_from_slice(body);
        *word |= mask;
        t.remaining -= 1;
        if t.remaining != 0 {
            return Ok(None);
        }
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
