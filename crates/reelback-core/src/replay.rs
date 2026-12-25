//! Portable replay v1. Records contain a kind byte (1..=4), tick, optional player
//! or marker tag, u32 payload length and payload. All integers are little-endian.
use alloc::{boxed::Box, vec::Vec};
use core::{cell::OnceCell, ops::Range};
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
    /// Starts an empty replay. Invalid rates and budgets fail on write.
    pub fn new(
        match_seed: u64,
        tick_rate_hz: u16,
        schema_fingerprint: [u8; 32],
        max_bytes: usize,
    ) -> Self {
        Self {
            seed: match_seed,
            rate: tick_rate_hz,
            schema: schema_fingerprint,
            max_bytes,
            count: 0,
            body: alloc::vec![0;HEADER_BYTES],
        }
    }

    fn size(&self, extra: usize) -> Result<usize, EncodeError> {
        if self.rate == 0 {
            return Err(EncodeError::ValueOutOfRange);
        }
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
        let extra = 13 + metadata.len() + payload.len();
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
    // Preserve the legacy iterator of references without copying payloads during parsing.
    owned: OnceCell<Vec<OnceCell<ReplayRecordKind>>>,
    keyframes: Vec<(u64, usize)>,
}

fn read<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], DecodeError> {
    let (head, rest) = bytes
        .split_first_chunk()
        .ok_or(DecodeError::UnexpectedEof)?;
    *bytes = rest;
    Ok(*head)
}

fn payload(bytes: &mut &[u8], size: usize) -> Result<Range<usize>, DecodeError> {
    let len = u32::from_le_bytes(read(bytes)?) as usize;
    let start = size - bytes.len();
    bytes.split_off(..len).ok_or(DecodeError::UnexpectedEof)?;
    Ok(start..size - bytes.len())
}

impl ReplayPlayer {
    /// Validates the file header metadata and body checksum before exposing any records.
    pub fn from_bytes(bytes: &[u8], max_bytes: usize) -> Result<Self, DecodeError> {
        Self::parse(bytes, max_bytes).map(|(header, records, keyframes)| Self {
            header,
            bytes: bytes.into(),
            records,
            keyframes,
            owned: OnceCell::new(),
        })
    }
    /// Takes ownership of a replay without copying any file bytes.
    pub fn from_boxed_bytes(bytes: Box<[u8]>, max_bytes: usize) -> Result<Self, DecodeError> {
        let (header, records, keyframes) = Self::parse(&bytes, max_bytes)?;
        Ok(Self {
            header,
            bytes,
            records,
            keyframes,
            owned: OnceCell::new(),
        })
    }
    fn parse(mut bytes: &[u8], max_bytes: usize) -> Result<ReplayIndex, DecodeError> {
        if bytes.len() > max_bytes {
            return Err(DecodeError::BudgetExceeded);
        }
        let file = bytes;
        let header_prefix = bytes.get(..56).ok_or(DecodeError::UnexpectedEof)?;
        if read::<8>(&mut bytes)? != REELBACK_REPLAY_MAGIC {
            return Err(DecodeError::SchemaMismatch);
        }
        let header = ReplayHeader {
            version: u16::from_le_bytes(read(&mut bytes)?),
            match_seed: u64::from_le_bytes(read(&mut bytes)?),
            tick_rate_hz: u16::from_le_bytes(read(&mut bytes)?),
            schema_fingerprint: read(&mut bytes)?,
            record_count: u32::from_le_bytes(read(&mut bytes)?),
            blake3_body_digest: read(&mut bytes)?,
        };
        let mut h = blake3::Hasher::new();
        h.update(b"reelback.replay.v1");
        h.update(header_prefix);
        h.update(bytes);
        if header.version != VERSION || header.blake3_body_digest != *h.finalize().as_bytes() {
            return Err(DecodeError::SchemaMismatch);
        }
        if header.tick_rate_hz == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        if header.record_count as usize > bytes.len() / 13 {
            return Err(DecodeError::UnexpectedEof);
        }
        let mut records = Vec::new();
        let mut keyframes = Vec::new();
        for _ in 0..header.record_count {
            let [kind] = read(&mut bytes)?;
            let tick = u64::from_le_bytes(read(&mut bytes)?);
            let record = match kind {
                1 => {
                    keyframes
                        .try_reserve(1)
                        .map_err(|_| DecodeError::BudgetExceeded)?;
                    keyframes.push((tick, records.len()));
                    ReplayRecordKind::Keyframe {
                        tick,
                        checkpoint_bytes: payload(&mut bytes, file.len())?,
                    }
                }
                2 => ReplayRecordKind::InputFrame {
                    tick,
                    player: u8::from_le_bytes(read(&mut bytes)?),
                    payload: payload(&mut bytes, file.len())?,
                },
                3 => ReplayRecordKind::StateDelta {
                    tick,
                    payload: payload(&mut bytes, file.len())?,
                },
                4 => ReplayRecordKind::EventMarker {
                    tick,
                    tag: u16::from_le_bytes(read(&mut bytes)?),
                    payload: payload(&mut bytes, file.len())?,
                },
                _ => return Err(DecodeError::ReservedCode),
            };
            records
                .try_reserve(1)
                .map_err(|_| DecodeError::BudgetExceeded)?;
            records.push(record);
        }
        if !bytes.is_empty() {
            return Err(DecodeError::TrailingData);
        }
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
    pub fn records_ref_in_tick_range(
        &self,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = ReplayRecordRef<'_>> {
        (0..self.records.len())
            .filter_map(move |idx| self.record_ref(idx))
            .filter(move |r| (start..=end).contains(&r.tick()))
    }
    /// Compatibility iterator. Only visited records materialize owned payloads.
    /// Iterates an inclusive tick range in original recording order.
    pub fn records_in_tick_range(
        &self,
        start_tick: u64,
        end_tick: u64,
    ) -> impl Iterator<Item = &ReplayRecordKind> {
        let owned = self
            .owned
            .get_or_init(|| (0..self.records.len()).map(|_| OnceCell::new()).collect());
        self.records
            .iter()
            .zip(owned)
            .enumerate()
            .filter_map(move |(idx, (meta, slot))| {
                if !(start_tick..=end_tick).contains(&meta.tick()) {
                    return None;
                }
                let record = self.record_ref(idx)?;
                Some(slot.get_or_init(|| record.map_payload(<[u8]>::to_vec)))
            })
    }
}
