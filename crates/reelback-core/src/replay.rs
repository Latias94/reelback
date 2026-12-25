//! Portable replay v1. Records contain a kind byte (1..=4), tick, optional player
//! or marker tag, u32 payload length and payload. All integers are little-endian.
use alloc::vec::Vec;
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
pub enum ReplayRecordKind {
    /// Portable world checkpoint.
    Keyframe {
        /// Checkpoint boundary.
        tick: u64,
        /// Application checkpoint encoding.
        checkpoint_bytes: Vec<u8>,
    },
    /// One player's input.
    InputFrame {
        /// Input frame.
        tick: u64,
        /// Player slot.
        player: u8,
        /// Encoded input.
        payload: Vec<u8>,
    },
    /// Application state change.
    StateDelta {
        /// Simulation tick.
        tick: u64,
        /// Encoded change.
        payload: Vec<u8>,
    },
    /// Application timeline annotation.
    EventMarker {
        /// Marker tick.
        tick: u64,
        /// Event code.
        tag: u16,
        /// Encoded event data.
        payload: Vec<u8>,
    },
}

impl ReplayRecordKind {
    /// Simulation time of this record.
    pub fn tick(&self) -> u64 {
        match self {
            Self::Keyframe { tick, .. }
            | Self::InputFrame { tick, .. }
            | Self::StateDelta { tick, .. }
            | Self::EventMarker { tick, .. } => *tick,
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
            body: Vec::new(),
        }
    }

    fn size(&self, extra: usize) -> Result<usize, EncodeError> {
        if self.rate == 0 {
            return Err(EncodeError::ValueOutOfRange);
        }
        HEADER_BYTES
            .checked_add(self.body.len())
            .and_then(|n| n.checked_add(extra))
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
        out.extend_from_slice(&REELBACK_REPLAY_MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.rate.to_le_bytes());
        out.extend_from_slice(&self.schema);
        out.extend_from_slice(&self.count.to_le_bytes());
        let mut h = blake3::Hasher::new();
        h.update(b"reelback.replay.v1");
        h.update(&out);
        h.update(&self.body);
        out.extend_from_slice(h.finalize().as_bytes());
        out.extend_from_slice(&self.body);
        Ok(out)
    }
}

/// Validated, indexed playback data.
#[derive(Debug)]
pub struct ReplayPlayer {
    header: ReplayHeader,
    records: Vec<ReplayRecordKind>,
    keyframes: Vec<(u64, usize)>,
}

fn read<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], DecodeError> {
    let (head, rest) = bytes
        .split_first_chunk()
        .ok_or(DecodeError::UnexpectedEof)?;
    *bytes = rest;
    Ok(*head)
}

fn payload(bytes: &mut &[u8]) -> Result<Vec<u8>, DecodeError> {
    let len = u32::from_le_bytes(read(bytes)?) as usize;
    let slice = bytes.split_off(..len).ok_or(DecodeError::UnexpectedEof)?;
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| DecodeError::BudgetExceeded)?;
    out.extend_from_slice(slice);
    Ok(out)
}

impl ReplayPlayer {
    /// Validates the file header metadata and body checksum before exposing any records.
    pub fn from_bytes(mut bytes: &[u8], max_bytes: usize) -> Result<Self, DecodeError> {
        if bytes.len() > max_bytes {
            return Err(DecodeError::BudgetExceeded);
        }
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
                        checkpoint_bytes: payload(&mut bytes)?,
                    }
                }
                2 => ReplayRecordKind::InputFrame {
                    tick,
                    player: u8::from_le_bytes(read(&mut bytes)?),
                    payload: payload(&mut bytes)?,
                },
                3 => ReplayRecordKind::StateDelta {
                    tick,
                    payload: payload(&mut bytes)?,
                },
                4 => ReplayRecordKind::EventMarker {
                    tick,
                    tag: u16::from_le_bytes(read(&mut bytes)?),
                    payload: payload(&mut bytes)?,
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
        Ok(Self {
            header,
            records,
            keyframes,
        })
    }

    /// Decoded metadata.
    pub fn header(&self) -> &ReplayHeader {
        &self.header
    }

    /// Number of decoded records.
    pub fn total_records(&self) -> usize {
        self.records.len()
    }

    /// Finds the latest checkpoint in O(log K), returning file index, tick and bytes.
    /// Ties resolve to the last checkpoint written.
    pub fn seek_keyframe_at_or_before(&self, tick: u64) -> Option<(usize, u64, &[u8])> {
        let end = self.keyframes.partition_point(|&(t, _)| t <= tick);
        let &(t, index) = self.keyframes.get(end.checked_sub(1)?)?;
        let ReplayRecordKind::Keyframe {
            checkpoint_bytes, ..
        } = self.records.get(index)?
        else {
            return None;
        };
        Some((index, t, checkpoint_bytes))
    }

    /// Iterates an inclusive tick range in original recording order.
    pub fn records_in_tick_range(
        &self,
        start_tick: u64,
        end_tick: u64,
    ) -> impl Iterator<Item = &ReplayRecordKind> {
        self.records
            .iter()
            .filter(move |r| (start_tick..=end_tick).contains(&r.tick()))
    }
}
