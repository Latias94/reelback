//! Portable replay v1. Records contain a kind byte (1..=4), tick, optional player
//! or marker tag, u32 payload length and payload. All integers are little-endian.
use alloc::{boxed::Box, vec::Vec};
use core::ops::Range;
use reelback_wire::ByteReader;
use reelback_wire::{DecodeError, EncodeError};

/// Replay file signature.
pub const REELBACK_REPLAY_MAGIC: [u8; 8] = *b"RBRPLY01";
const HEADER_BYTES: usize = 88;
const VERSION: u16 = 1;

/// Metadata in the fixed 88-byte header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayHeader {
    /// Format version.
    pub version: u16,
    /// Deterministic session seed.
    pub match_seed: u64,
    /// Simulation steps per second.
    pub tick_rate_hz: u16,
    /// Application schema identity.
    pub schema_fingerprint: [u8; 32],
    /// Number of records.
    pub record_count: u32,
    /// Domain-separated BLAKE3 checksum of the encoded records.
    pub blake3_body_digest: [u8; 32],
}

/// A record in original file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayRecordKind<P = Vec<u8>> {
    /// Portable world checkpoint.
    Keyframe {
        /// Checkpoint boundary.
        tick: u64,
        /// Application checkpoint encoding.
        checkpoint_bytes: P,
    },
    /// One player's input.
    InputFrame {
        /// Input frame.
        tick: u64,
        /// Player slot.
        player: u8,
        /// Encoded input.
        payload: P,
    },
    /// Application state change.
    StateDelta {
        /// Simulation tick.
        tick: u64,
        /// Encoded change.
        payload: P,
    },
    /// Application timeline annotation.
    EventMarker {
        /// Marker tick.
        tick: u64,
        /// Event code.
        tag: u16,
        /// Encoded event data.
        payload: P,
    },
}

impl<P> ReplayRecordKind<P> {
    /// Simulation time of this record.
    #[must_use]
    pub fn tick(&self) -> u64 {
        match self {
            Self::Keyframe { tick, .. }
            | Self::InputFrame { tick, .. }
            | Self::StateDelta { tick, .. }
            | Self::EventMarker { tick, .. } => *tick,
        }
    }
}

/// A zero-copy record whose payload is borrowed from the validated file.
pub type ReplayRecordRef<'a> = ReplayRecordKind<&'a [u8]>;
impl<P> ReplayRecordKind<P> {
    fn map_payload<Q>(self, f: impl FnOnce(P) -> Q) -> ReplayRecordKind<Q> {
        match self {
            Self::Keyframe {
                tick,
                checkpoint_bytes,
            } => ReplayRecordKind::Keyframe {
                tick,
                checkpoint_bytes: f(checkpoint_bytes),
            },
            Self::InputFrame {
                tick,
                player,
                payload,
            } => ReplayRecordKind::InputFrame {
                tick,
                player,
                payload: f(payload),
            },
            Self::StateDelta { tick, payload } => ReplayRecordKind::StateDelta {
                tick,
                payload: f(payload),
            },
            Self::EventMarker { tick, tag, payload } => ReplayRecordKind::EventMarker {
                tick,
                tag,
                payload: f(payload),
            },
        }
    }
}
/// Append-only recorder with a serialized byte budget including the header.
pub struct ReplayRecorder {
    seed: u64,
    rate: u16,
    schema: [u8; 32],
    max_bytes: usize,
    count: u32,
    body: Vec<u8>,
}

impl ReplayRecorder {
    /// Starts an empty replay. Invalid rates and budgets fail before allocation.
    pub fn new(
        match_seed: u64,
        tick_rate_hz: u16,
        schema_fingerprint: [u8; 32],
        max_bytes: usize,
    ) -> Result<Self, EncodeError> {
        if tick_rate_hz == 0 {
            return Err(EncodeError::ValueOutOfRange);
        }
        if max_bytes < HEADER_BYTES {
            return Err(EncodeError::BudgetExceeded);
        }
        Ok(Self {
            seed: match_seed,
            rate: tick_rate_hz,
            schema: schema_fingerprint,
            max_bytes,
            count: 0,
            body: alloc::vec![0;HEADER_BYTES],
        })
    }

    fn size(&self, extra: usize) -> Result<usize, EncodeError> {
        self.body
            .len()
            .checked_add(extra)
            .filter(|&n| n <= self.max_bytes)
            .ok_or(EncodeError::BudgetExceeded)
    }

    fn append(
        &mut self,
        kind: u8,
        tick: u64,
        metadata: &[u8],
        payload: &[u8],
    ) -> Result<(), EncodeError> {
        let len = u32::try_from(payload.len()).map_err(|_| EncodeError::ValueOutOfRange)?;
        let count = self
            .count
            .checked_add(1)
            .ok_or(EncodeError::BudgetExceeded)?;
        let extra = payload
            .len()
            .checked_add(13 + metadata.len())
            .ok_or(EncodeError::BudgetExceeded)?;
        self.size(extra)?;
        self.body
            .try_reserve(extra)
            .map_err(|_| EncodeError::BufferFull)?;
        self.body.push(kind);
        self.body.extend_from_slice(&tick.to_le_bytes());
        self.body.extend_from_slice(metadata);
        self.body.extend_from_slice(&len.to_le_bytes());
        self.body.extend_from_slice(payload);
        self.count = count;
        Ok(())
    }

    /// Appends a checkpoint.
    pub fn record_keyframe(
        &mut self,
        tick: u64,
        checkpoint_bytes: impl AsRef<[u8]>,
    ) -> Result<(), EncodeError> {
        self.append(1, tick, &[], checkpoint_bytes.as_ref())
    }

    /// Appends one player's input, including late inputs.
    pub fn record_input(
        &mut self,
        tick: u64,
        player: u8,
        payload: impl AsRef<[u8]>,
    ) -> Result<(), EncodeError> {
        self.append(2, tick, &[player], payload.as_ref())
    }

    /// Appends a state delta.
    pub fn record_state_delta(
        &mut self,
        tick: u64,
        payload: impl AsRef<[u8]>,
    ) -> Result<(), EncodeError> {
        self.append(3, tick, &[], payload.as_ref())
    }

    /// Appends a tagged marker.
    pub fn record_marker(
        &mut self,
        tick: u64,
        tag: u16,
        payload: impl AsRef<[u8]>,
    ) -> Result<(), EncodeError> {
        self.append(4, tick, &tag.to_le_bytes(), payload.as_ref())
    }

    /// Takes a deterministic snapshot without closing the recorder.
    pub fn finalize(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        out.try_reserve_exact(self.size(0)?)
            .map_err(|_| EncodeError::BufferFull)?;
        out.extend_from_slice(&self.body);
        self.write_header(&mut out)?;
        Ok(out)
    }
    /// Finalizes the recorder without copying the serialized body.
    pub fn into_bytes(mut self) -> Result<Vec<u8>, EncodeError> {
        self.size(0)?;
        let mut out = core::mem::take(&mut self.body);
        self.write_header(&mut out)?;
        Ok(out)
    }
    fn write_header(&self, bytes: &mut [u8]) -> Result<(), EncodeError> {
        let (header, body) = bytes
            .split_at_mut_checked(HEADER_BYTES)
            .ok_or(EncodeError::BufferFull)?;
        let (prefix, digest) = header
            .split_at_mut_checked(56)
            .ok_or(EncodeError::BufferFull)?;
        let mut cursor = &mut *prefix;
        for field in [
            REELBACK_REPLAY_MAGIC.as_slice(),
            &VERSION.to_le_bytes(),
            &self.seed.to_le_bytes(),
            &self.rate.to_le_bytes(),
            &self.schema,
            &self.count.to_le_bytes(),
        ] {
            cursor
                .split_off_mut(..field.len())
                .ok_or(EncodeError::BufferFull)?
                .copy_from_slice(field);
        }
        let mut h = blake3::Hasher::new();
        h.update(b"reelback.replay.v1");
        h.update(prefix);
        h.update(body);
        digest.copy_from_slice(h.finalize().as_bytes());
        Ok(())
    }
}

type ReplayIndex = (
    ReplayHeader,
    Vec<ReplayRecordKind<Range<usize>>>,
    Vec<(u64, usize)>,
);

/// Validated, indexed playback data.
#[derive(Debug)]
pub struct ReplayPlayer {
    header: ReplayHeader,
    bytes: Box<[u8]>,
    records: Vec<ReplayRecordKind<Range<usize>>>,
    is_tick_monotonic: bool,
    keyframes: Vec<(u64, usize)>,
}

fn payload(reader: &mut ByteReader<'_>, size: usize) -> Result<Range<usize>, DecodeError> {
    let len = reader.read_u32_le()? as usize;
    let start = size - reader.remaining();
    reader.read_bytes(len)?;
    Ok(start..size - reader.remaining())
}
impl ReplayPlayer {
    /// Validates the file header metadata and body checksum before exposing any records.
    pub fn from_bytes(bytes: &[u8], max_bytes: usize) -> Result<Self, DecodeError> {
        Self::parse(bytes, max_bytes).map(|(header, records, keyframes)| Self {
            header,
            bytes: bytes.into(),
            is_tick_monotonic: records.is_sorted_by_key(ReplayRecordKind::tick),
            records,
            keyframes,
        })
    }
    /// Takes ownership of a replay without copying any file bytes.
    pub fn from_boxed_bytes(bytes: Box<[u8]>, max_bytes: usize) -> Result<Self, DecodeError> {
        let (header, records, keyframes) = Self::parse(&bytes, max_bytes)?;
        Ok(Self {
            header,
            bytes,
            is_tick_monotonic: records.is_sorted_by_key(ReplayRecordKind::tick),
            records,
            keyframes,
        })
    }
    fn parse(bytes: &[u8], max_bytes: usize) -> Result<ReplayIndex, DecodeError> {
        if bytes.len() > max_bytes {
            return Err(DecodeError::BudgetExceeded);
        }
        let file = bytes;
        let header_prefix = bytes.get(..56).ok_or(DecodeError::UnexpectedEof)?;
        let mut reader = ByteReader::new(file);
        if reader.read_bytes(8)? != REELBACK_REPLAY_MAGIC {
            return Err(DecodeError::SchemaMismatch);
        }
        let header = ReplayHeader {
            version: reader.read_u16_le()?,
            match_seed: reader.read_u64_le()?,
            tick_rate_hz: reader.read_u16_le()?,
            schema_fingerprint: reader
                .read_bytes(32)?
                .try_into()
                .map_err(|_| DecodeError::UnexpectedEof)?,
            record_count: reader.read_u32_le()?,
            blake3_body_digest: reader
                .read_bytes(32)?
                .try_into()
                .map_err(|_| DecodeError::UnexpectedEof)?,
        };
        let mut h = blake3::Hasher::new();
        h.update(b"reelback.replay.v1");
        h.update(header_prefix);
        h.update(file.get(HEADER_BYTES..).ok_or(DecodeError::UnexpectedEof)?);
        if header.version != VERSION || header.blake3_body_digest != *h.finalize().as_bytes() {
            return Err(DecodeError::SchemaMismatch);
        }
        if header.tick_rate_hz == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        if header.record_count as usize > reader.remaining() / 13 {
            return Err(DecodeError::UnexpectedEof);
        }
        let mut records = Vec::new();
        let mut keyframes = Vec::new();
        for _ in 0..header.record_count {
            let kind = reader.read_u8()?;
            let tick = reader.read_u64_le()?;
            let record = match kind {
                1 => {
                    keyframes
                        .try_reserve(1)
                        .map_err(|_| DecodeError::BudgetExceeded)?;
                    keyframes.push((tick, records.len()));
                    ReplayRecordKind::Keyframe {
                        tick,
                        checkpoint_bytes: payload(&mut reader, file.len())?,
                    }
                }
                2 => ReplayRecordKind::InputFrame {
                    tick,
                    player: reader.read_u8()?,
                    payload: payload(&mut reader, file.len())?,
                },
                3 => ReplayRecordKind::StateDelta {
                    tick,
                    payload: payload(&mut reader, file.len())?,
                },
                4 => ReplayRecordKind::EventMarker {
                    tick,
                    tag: reader.read_u16_le()?,
                    payload: payload(&mut reader, file.len())?,
                },
                _ => return Err(DecodeError::ReservedCode),
            };
            records
                .try_reserve(1)
                .map_err(|_| DecodeError::BudgetExceeded)?;
            records.push(record);
        }
        reader.finish()?;
        keyframes.sort_unstable();
        Ok((header, records, keyframes))
    }

    /// Decoded metadata.
    #[must_use]
    pub fn header(&self) -> &ReplayHeader {
        &self.header
    }

    /// Number of decoded records.
    #[must_use]
    pub fn total_records(&self) -> usize {
        self.records.len()
    }

    /// Finds the latest checkpoint in O(log K), returning file index, tick and bytes.
    /// Ties resolve to the last checkpoint written.
    #[must_use]
    pub fn seek_keyframe_at_or_before(&self, tick: u64) -> Option<(usize, u64, &[u8])> {
        let end = self.keyframes.partition_point(|&(t, _)| t <= tick);
        let &(t, index) = self.keyframes.get(end.checked_sub(1)?)?;
        let ReplayRecordKind::Keyframe {
            checkpoint_bytes, ..
        } = self.record_ref(index)?
        else {
            return None;
        };
        Some((index, t, checkpoint_bytes))
    }

    /// Borrows a single record without allocating.
    #[must_use]
    pub fn record_ref(&self, index: usize) -> Option<ReplayRecordRef<'_>> {
        let record = self.records.get(index)?;
        let range = match record {
            ReplayRecordKind::Keyframe {
                checkpoint_bytes, ..
            } => checkpoint_bytes,
            ReplayRecordKind::InputFrame { payload, .. }
            | ReplayRecordKind::StateDelta { payload, .. }
            | ReplayRecordKind::EventMarker { payload, .. } => payload,
        };
        let bytes = self.bytes.get(range.clone())?;
        Some(record.clone().map_payload(|_| bytes))
    }
    /// Iterates borrowed records in file order, including both bounds.
    pub fn records_in_tick_range(
        &self,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = ReplayRecordRef<'_>> {
        let range = if self.is_tick_monotonic {
            self.records.partition_point(|r| r.tick() < start)
                ..self.records.partition_point(|r| r.tick() <= end)
        } else {
            0..self.records.len()
        };
        range
            .filter_map(move |idx| self.record_ref(idx))
            .filter(move |r| (start..=end).contains(&r.tick()))
    }
}

use crate::CompletedTick;
/// Signature for a chained streaming segment.
pub const REELBACK_SEGMENT_MAGIC: [u8; 8] = *b"RBRSEG01";
const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SEGMENT_FRAMES: u32 = 65536;
// Magic, index, first tick, frame count, previous digest, anchor flag and trailing digest.
const SEGMENT_FIXED: usize = 8 + 4 + 8 + 4 + 32 + 1 + 32;

/// Portable state immediately after a completed tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointAnchor {
    /// Last included tick.
    pub tick: CompletedTick,
    /// Digest of the decoded world.
    pub state_digest: [u8; 32],
    /// Backend-specific checkpoint bytes.
    pub payload: Vec<u8>,
}
/// Metadata covered by the segment digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplaySegmentHeader {
    /// Monotonic segment number.
    pub segment_index: u32,
    /// First input tick, immediately after any anchor.
    pub start_tick: CompletedTick,
    /// Number of contiguous frames. Builders accept zero for automatic counting.
    pub frame_count: u32,
    /// Digest of the previous segment or a host-agreed initial value.
    pub prev_segment_digest: [u8; 32],
    /// State digest of the optional checkpoint.
    pub anchor_digest: Option<[u8; 32]>,
}
/// One application-encoded row of settled inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaySegmentFrame {
    /// Completed tick.
    pub tick: CompletedTick,
    /// Application encoding in player order.
    pub encoded_inputs: Vec<u8>,
    /// Optional post-step state digest.
    pub state_digest: Option<[u8; 32]>,
}
/// Immutable verified segment. The digest covers all preceding bytes, including the chain link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaySegment {
    header: ReplaySegmentHeader,
    anchor: Option<CheckpointAnchor>,
    frames: Vec<ReplaySegmentFrame>,
    segment_digest: [u8; 32],
}
/// Incremental segment encoder, limited to 65536 frames and 16 MiB including metadata.
pub struct ReplaySegmentBuilder {
    segment: ReplaySegment,
    bytes: usize,
}
impl ReplaySegmentBuilder {
    /// Start a segment. An anchor must describe the boundary before start_tick.
    pub fn new(header: ReplaySegmentHeader, anchor: Option<CheckpointAnchor>) -> Self {
        let bytes = anchor.as_ref().map_or(SEGMENT_FIXED, |a| {
            (SEGMENT_FIXED + 44).saturating_add(a.payload.len())
        });
        Self {
            segment: ReplaySegment {
                header,
                anchor,
                frames: Vec::new(),
                segment_digest: [0; 32],
            },
            bytes,
        }
    }
    /// Append the next contiguous tick. Invalid pushes leave the builder unchanged.
    pub fn push_frame(
        &mut self,
        tick: CompletedTick,
        encoded_inputs: impl AsRef<[u8]>,
        state_digest: impl Into<Option<[u8; 32]>>,
    ) -> Result<(), EncodeError> {
        let data = encoded_inputs.as_ref();
        let state_digest = state_digest.into();
        let n = self.segment.frames.len() as u32;
        let h = &self.segment.header;
        if h.start_tick.get().checked_add(u64::from(n)) != Some(tick.get())
            || tick.next_before().is_none()
            || (h.frame_count != 0 && n >= h.frame_count)
        {
            return Err(EncodeError::ValueOutOfRange);
        }
        let bytes = self
            .bytes
            .saturating_add(5 + 32 * usize::from(state_digest.is_some()))
            .saturating_add(data.len());
        if n >= MAX_SEGMENT_FRAMES || bytes > MAX_SEGMENT_BYTES {
            return Err(EncodeError::BudgetExceeded);
        }
        self.segment.frames.push(ReplaySegmentFrame {
            tick,
            encoded_inputs: data.to_vec(),
            state_digest,
        });
        self.bytes = bytes;
        Ok(())
    }
    /// Seal a nonempty segment and check declared metadata.
    pub fn finish(mut self) -> Result<ReplaySegment, EncodeError> {
        let s = &mut self.segment;
        let h = &mut s.header;
        if self.bytes > MAX_SEGMENT_BYTES {
            return Err(EncodeError::BudgetExceeded);
        }
        if s.frames.is_empty() || (h.frame_count != 0 && h.frame_count as usize != s.frames.len()) {
            return Err(EncodeError::ValueOutOfRange);
        }
        h.frame_count = s.frames.len() as u32;
        if let Some(a) = &s.anchor {
            if a.tick.get().checked_add(1) != Some(h.start_tick.get()) {
                return Err(EncodeError::ValueOutOfRange);
            }
            h.anchor_digest.get_or_insert(a.state_digest);
        }
        if h.anchor_digest != s.anchor.as_ref().map(|a| a.state_digest) {
            return Err(EncodeError::ValueOutOfRange);
        }
        let mut hash = segment_hasher();
        s.visit_bytes(|bytes| {
            hash.update(bytes);
        });
        s.segment_digest = *hash.finalize().as_bytes();
        Ok(self.segment)
    }
}
fn segment_hasher() -> blake3::Hasher {
    let mut h = blake3::Hasher::new();
    h.update(b"reelback.replay.segment.v1");
    h
}
fn read_digest(reader: &mut ByteReader<'_>) -> Result<[u8; 32], DecodeError> {
    reader
        .read_bytes(32)?
        .try_into()
        .map_err(|_| DecodeError::UnexpectedEof)
}
fn read_blob(reader: &mut ByteReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let len = reader.read_u32_le()? as usize;
    Ok(reader.read_bytes(len)?.to_vec())
}
impl ReplaySegment {
    /// Validated metadata.
    pub fn header(&self) -> &ReplaySegmentHeader {
        &self.header
    }
    /// Optional portable world preceding the first input.
    pub fn anchor(&self) -> Option<&CheckpointAnchor> {
        self.anchor.as_ref()
    }
    /// Chain link to supply to the next builder.
    pub fn segment_digest(&self) -> [u8; 32] {
        self.segment_digest
    }
    /// Rows in simulation order.
    pub fn frames(&self) -> impl ExactSizeIterator<Item = &ReplaySegmentFrame> {
        self.frames.iter()
    }
    /// Check sequence, contiguous tick range and digest linkage.
    pub fn verify_follows(&self, prev: &Self) -> bool {
        self.header.prev_segment_digest == prev.segment_digest
            && prev.header.segment_index.checked_add(1) == Some(self.header.segment_index)
            && prev
                .header
                .start_tick
                .get()
                .checked_add(u64::from(prev.header.frame_count))
                == Some(self.header.start_tick.get())
    }
    // Ticks are implicit. All integer fields use little endian encoding.
    fn visit_bytes(&self, mut put: impl FnMut(&[u8])) {
        let h = &self.header;
        put(&REELBACK_SEGMENT_MAGIC);
        put(&h.segment_index.to_le_bytes());
        put(&h.start_tick.get().to_le_bytes());
        put(&h.frame_count.to_le_bytes());
        put(&h.prev_segment_digest);
        put(&[u8::from(self.anchor.is_some())]);
        if let Some(a) = &self.anchor {
            put(&a.tick.get().to_le_bytes());
            put(&a.state_digest);
            put(&(a.payload.len() as u32).to_le_bytes());
            put(&a.payload);
        }
        for f in &self.frames {
            put(&[u8::from(f.state_digest.is_some())]);
            if let Some(d) = &f.state_digest {
                put(d);
            }
            put(&(f.encoded_inputs.len() as u32).to_le_bytes());
            put(&f.encoded_inputs);
        }
    }
    /// Serialize the segment with a trailing BLAKE3 digest.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut len = 32;
        self.visit_bytes(|b| len += b.len());
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| EncodeError::BufferFull)?;
        self.visit_bytes(|b| bytes.extend_from_slice(b));
        bytes.extend_from_slice(&self.segment_digest);
        Ok(bytes)
    }
    /// Verify the checksum before allocating payloads. Reject reserved flags, gaps and trailing data.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_SEGMENT_BYTES {
            return Err(DecodeError::BudgetExceeded);
        }
        if bytes.len() < SEGMENT_FIXED {
            return Err(DecodeError::UnexpectedEof);
        }
        let (body, tail) = bytes
            .split_at_checked(bytes.len() - 32)
            .ok_or(DecodeError::UnexpectedEof)?;
        let digest = *segment_hasher().update(body).finalize().as_bytes();
        if digest != tail {
            return Err(DecodeError::SchemaMismatch);
        }
        let mut r = ByteReader::new(body);
        if r.read_bytes(8)? != REELBACK_SEGMENT_MAGIC {
            return Err(DecodeError::SchemaMismatch);
        }
        let segment_index = r.read_u32_le()?;
        let start_tick = CompletedTick(r.read_u64_le()?);
        let frame_count = r.read_u32_le()?;
        if !(1..=MAX_SEGMENT_FRAMES).contains(&frame_count)
            || start_tick
                .get()
                .checked_add(u64::from(frame_count))
                .is_none()
        {
            return Err(DecodeError::ValueOutOfRange);
        }
        let prev_segment_digest = read_digest(&mut r)?;
        let anchor = match r.read_u8()? {
            0 => None,
            1 => {
                let tick = CompletedTick(r.read_u64_le()?);
                if tick.get().checked_add(1) != Some(start_tick.get()) {
                    return Err(DecodeError::ValueOutOfRange);
                }
                Some(CheckpointAnchor {
                    tick,
                    state_digest: read_digest(&mut r)?,
                    payload: read_blob(&mut r)?,
                })
            }
            _ => return Err(DecodeError::ReservedCode),
        };
        let header = ReplaySegmentHeader {
            segment_index,
            start_tick,
            frame_count,
            prev_segment_digest,
            anchor_digest: anchor.as_ref().map(|a| a.state_digest),
        };
        if frame_count as usize > r.remaining() / 5 {
            return Err(DecodeError::UnexpectedEof);
        }
        let mut frames = Vec::with_capacity(frame_count as usize);
        for i in 0..frame_count {
            let state_digest = match r.read_u8()? {
                0 => None,
                1 => Some(read_digest(&mut r)?),
                _ => return Err(DecodeError::ReservedCode),
            };
            frames.push(ReplaySegmentFrame {
                tick: CompletedTick(start_tick.get() + u64::from(i)),
                encoded_inputs: read_blob(&mut r)?,
                state_digest,
            });
        }
        r.finish()?;
        Ok(Self {
            header,
            anchor,
            frames,
            segment_digest: digest,
        })
    }
}
