//! RBTRC02 uses little-endian integers, u32 counts and byte-length-prefixed UTF-8.
//! Frames follow declaration order. A six-bit presence mask precedes optional values.
use super::*;
use core::fmt;

const MAGIC: &[u8; 8] = b"RBTRC02\0";
const VERSION: u16 = 2;

// The tag determines the payload layout. Only CUSTOM has a category and host code.
const CUSTOM: u8 = 0;
const REPLAY: u8 = 1;
const ABORT: u8 = 2;
const DESYNC: u8 = 3;
const DROP: u8 = 4;
const OVERSIZED: u8 = 5;

// Preserve the original RBTRC02 lane tags when reading historical captures.
// These are file-format codes, independent of the transport discriminants.
const TRACE_LANES: [Lane; Lane::COUNT] = [
    Lane::UnreliableFast,
    Lane::ReliableBulk,
    Lane::ReliableOrdered,
    Lane::UnreliableLatest,
    Lane::ReliableUnordered,
    Lane::ReliableOrderedGameplay,
];

/// Errors during binary encoding or validated decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceError {
    /// Caller byte budget exceeded.
    TooLarge,
    /// Incomplete scalar, collection or trailer.
    Truncated,
    /// Digest differs from the trailer.
    IntegrityMismatch,
    /// Unrecognized signature.
    InvalidMagic,
    /// Unknown format revision.
    UnsupportedVersion,
    /// Invalid UTF-8.
    InvalidString,
    /// Unknown category or reserved mask bit.
    InvalidTag,
    /// Unrepresentable length or failed reservation.
    Overflow,
    /// Unexpected bytes before the checksum.
    TrailingBytes,
}
impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RBTRC02: {self:?}")
    }
}
impl core::error::Error for TraceError {}

type Result<T> = core::result::Result<T, TraceError>;
struct Encoder(Vec<u8>, usize);
impl Encoder {
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.1.saturating_sub(self.0.len()) {
            return Err(TraceError::TooLarge);
        }
        self.0
            .try_reserve(bytes.len())
            .map_err(|_| TraceError::Overflow)?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }
    fn count(&mut self, n: usize) -> Result<()> {
        self.put(
            &u32::try_from(n)
                .map_err(|_| TraceError::Overflow)?
                .to_le_bytes(),
        )
    }
    fn string(&mut self, s: &str) -> Result<()> {
        self.count(s.len())?;
        self.put(s.as_bytes())
    }
    fn frame(&mut self, f: &TraceTickFrame) -> Result<()> {
        for n in [f.tick.0, f.timestamp_us, f.total_bits] {
            self.put(&n.to_le_bytes())?;
        }
        for n in [f.rollback_steps, f.reconcile_wakes, f.budget_drops] {
            self.put(&n.to_le_bytes())?;
        }
        let mask = u8::from(f.rtt_us.is_some())
            | u8::from(f.jitter_us.is_some()) << 1
            | u8::from(f.packet_loss_ppm.is_some()) << 2
            | u8::from(f.queue_delay_us.is_some()) << 3
            | u8::from(f.estimated_bandwidth_bps.is_some()) << 4
            | u8::from(f.acked_bandwidth_bps.is_some()) << 5;
        self.put(&[mask])?;
        for n in [f.rtt_us, f.jitter_us].into_iter().flatten() {
            self.put(&n.to_le_bytes())?;
        }
        if let Some(n) = f.packet_loss_ppm {
            self.put(&n.to_le_bytes())?;
        }
        for n in [
            f.queue_delay_us,
            f.estimated_bandwidth_bps,
            f.acked_bandwidth_bps,
        ]
        .into_iter()
        .flatten()
        {
            self.put(&n.to_le_bytes())?;
        }
        self.put(&f.clock_speed_permille.to_le_bytes())?;
        self.put(&[f.input_delay_ticks])?;
        self.count(f.components.len())?;
        for c in &f.components {
            self.put(&c.component.0.to_le_bytes())?;
            for n in [
                c.record_count,
                c.full_count,
                c.delta_count,
                c.total_bits,
                c.max_record_bits,
            ] {
                self.put(&n.to_le_bytes())?;
            }
            self.count(c.field_bits.len())?;
            for (index, bits) in &c.field_bits {
                self.put(&index.to_le_bytes())?;
                self.put(&bits.to_le_bytes())?;
            }
        }
        self.count(f.events.len())?;
        for e in &f.events {
            use BuiltinTraceEvent::*;
            use TraceEventPayload::*;
            match e {
                Custom {
                    category,
                    kind,
                    a,
                    b,
                } => {
                    self.put(&[CUSTOM, *category as u8])?;
                    self.put(&kind.to_le_bytes())?;
                    self.put(&a.to_le_bytes())?;
                    self.put(&b.to_le_bytes())?;
                }
                Builtin(RollbackExecuted {
                    restore_frame,
                    steps,
                }) => {
                    self.put(&[REPLAY])?;
                    self.put(&restore_frame.0.to_le_bytes())?;
                    self.put(&steps.to_le_bytes())?;
                }
                Builtin(RollbackAborted { rescued }) => self.put(&[ABORT, u8::from(*rescued)])?,
                Builtin(DesyncDetected { peer, tick }) => {
                    self.put(&[DESYNC])?;
                    self.put(&peer.0.to_le_bytes())?;
                    self.put(&tick.0.to_le_bytes())?;
                }
                Builtin(BudgetDrop { lane, bytes }) => {
                    let code = TRACE_LANES
                        .iter()
                        .position(|l| l == lane)
                        .ok_or(TraceError::InvalidTag)?;
                    self.put(&[DROP, code as u8])?;
                    self.put(&bytes.to_le_bytes())?;
                }
                Builtin(OversizedUnit {
                    packing_group,
                    apply_group,
                    first_entity,
                    record_count,
                }) => {
                    self.put(&[OVERSIZED])?;
                    self.put(&packing_group.0.to_le_bytes())?;
                    self.put(&apply_group.0.to_le_bytes())?;
                    self.put(&first_entity.network_id.get().to_le_bytes())?;
                    self.put(&first_entity.spawn_incarnation.to_le_bytes())?;
                    self.put(&record_count.to_le_bytes())?;
                }
            }
        }
        Ok(())
    }
}
impl TraceRecorder {
    /// Encode committed frames, oldest first, with a BLAKE3 checksum over the entire body.
    pub fn encode_rbtrace(&self) -> Result<Vec<u8>> {
        self.header.encode(&self.history)
    }
}
impl Header {
    pub(super) fn encode<F: core::borrow::Borrow<TraceTickFrame>>(
        &self,
        history: &History<F>,
    ) -> Result<Vec<u8>> {
        let mut w = Encoder(Vec::new(), history.config.budgets.max_binary_snapshot_bytes);
        w.put(MAGIC)?;
        w.put(&VERSION.to_le_bytes())?;
        w.put(&self.tick_hz.to_le_bytes())?;
        w.string(&self.session_label)?;
        w.count(self.dict.components.len())?;
        for c in &self.dict.components {
            w.put(&c.id.0.to_le_bytes())?;
            w.string(&c.name)?;
            w.count(c.field_names.len())?;
            for name in &c.field_names {
                w.string(name)?;
            }
        }
        w.count(history.frames.len())?;
        for frame in &history.frames {
            w.frame(frame.borrow())?;
        }
        w.put(blake3::hash(&w.0).as_bytes())?;
        Ok(w.0)
    }
}

/// Budgeted, checksummed binary reader. The checksum detects corruption, not authorship.
pub struct TraceReader;
impl TraceReader {
    /// Validate before interpreting counts or allocating any document storage.
    pub fn from_bytes(bytes: &[u8], max_bytes: usize) -> Result<TraceDocument> {
        if bytes.len() > max_bytes {
            return Err(TraceError::TooLarge);
        }
        let (body, tail) = bytes
            .split_last_chunk::<32>()
            .ok_or(TraceError::Truncated)?;
        if !blake3::hash(body).eq(&blake3::Hash::from_bytes(*tail)) {
            return Err(TraceError::IntegrityMismatch);
        }
        let mut r = Decoder(body);
        if r.take(8)? != MAGIC {
            return Err(TraceError::InvalidMagic);
        }
        if r.u16()? != VERSION {
            return Err(TraceError::UnsupportedVersion);
        }
        let tick_hz = r.u16()?;
        let session_label = r.string()?;
        let components = r.list(16, |r| {
            Ok(ComponentDictEntry {
                id: ComponentId(r.u64()?),
                name: r.string()?,
                field_names: r.list(4, Decoder::string)?,
            })
        })?;
        let frames = r.list(48, Decoder::frame)?;
        if !r.0.is_empty() {
            return Err(TraceError::TrailingBytes);
        }
        Ok(TraceDocument {
            session_label,
            tick_hz,
            dict: TraceSchemaDict { components },
            frames,
        })
    }
}

struct Decoder<'a>(&'a [u8]);
impl<'a> Decoder<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (bytes, rest) = self.0.split_at_checked(n).ok_or(TraceError::Truncated)?;
        self.0 = rest;
        Ok(bytes)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| TraceError::Truncated)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_le_bytes(self.fixed()?))
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.fixed()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.fixed()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.fixed()?))
    }
    fn count(&mut self) -> Result<usize> {
        usize::try_from(self.u32()?).map_err(|_| TraceError::Overflow)
    }
    fn string(&mut self) -> Result<String> {
        let n = self.count()?;
        let s = core::str::from_utf8(self.take(n)?).map_err(|_| TraceError::InvalidString)?;
        let mut out = String::new();
        out.try_reserve_exact(n).map_err(|_| TraceError::Overflow)?;
        out.push_str(s);
        Ok(out)
    }
    // Check the minimum wire cost up front. Grow only as records successfully decode.
    fn list<T>(
        &mut self,
        min: usize,
        mut read: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>> {
        let n = self.count()?;
        if n.checked_mul(min).ok_or(TraceError::Overflow)? > self.0.len() {
            return Err(TraceError::Truncated);
        }
        let mut out = Vec::new();
        for _ in 0..n {
            let item = read(self)?;
            out.try_reserve(1).map_err(|_| TraceError::Overflow)?;
            out.push(item);
        }
        Ok(out)
    }
    fn frame(&mut self) -> Result<TraceTickFrame> {
        let tick = CompletedTick(self.u64()?);
        let timestamp_us = self.u64()?;
        let total_bits = self.u64()?;
        let rollback_steps = self.u32()?;
        let reconcile_wakes = self.u32()?;
        let budget_drops = self.u32()?;
        let mask = self.u8()?;
        if mask > 63 {
            return Err(TraceError::InvalidTag);
        }
        Ok(TraceTickFrame {
            tick,
            timestamp_us,
            total_bits,
            rollback_steps,
            reconcile_wakes,
            budget_drops,
            rtt_us: (mask & 1 != 0).then(|| self.u64()).transpose()?,
            jitter_us: (mask & 2 != 0).then(|| self.u64()).transpose()?,
            packet_loss_ppm: (mask & 4 != 0).then(|| self.u32()).transpose()?,
            queue_delay_us: (mask & 8 != 0).then(|| self.u64()).transpose()?,
            estimated_bandwidth_bps: (mask & 16 != 0).then(|| self.u64()).transpose()?,
            acked_bandwidth_bps: (mask & 32 != 0).then(|| self.u64()).transpose()?,
            clock_speed_permille: self.u16()?,
            input_delay_ticks: self.u8()?,
            components: self.list(32, |r| {
                Ok(TraceComponentSample {
                    component: ComponentId(r.u64()?),
                    record_count: r.u32()?,
                    full_count: r.u32()?,
                    delta_count: r.u32()?,
                    total_bits: r.u32()?,
                    max_record_bits: r.u32()?,
                    field_bits: r.list(6, |r| Ok((r.u16()?, r.u32()?)))?,
                })
            })?,
            // The shortest event is an abort tag plus one canonical boolean.
            events: self.list(2, Decoder::event)?,
        })
    }
    fn event(&mut self) -> Result<TraceEventPayload> {
        use BuiltinTraceEvent::*;
        let builtin = match self.u8()? {
            CUSTOM => {
                use TraceCategory::*;
                let category = match self.u8()? {
                    0 => Transport,
                    1 => Bandwidth,
                    2 => Rollback,
                    3 => Reconcile,
                    4 => Scope,
                    5 => Clock,
                    6 => Custom,
                    _ => return Err(TraceError::InvalidTag),
                };
                return Ok(TraceEventPayload::Custom {
                    category,
                    kind: self.u16()?,
                    a: self.u64()?,
                    b: self.u64()?,
                });
            }
            REPLAY => RollbackExecuted {
                restore_frame: BeforeFrame(self.u64()?),
                steps: self.u32()?,
            },
            ABORT => RollbackAborted {
                rescued: match self.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(TraceError::InvalidTag),
                },
            },
            DESYNC => DesyncDetected {
                peer: PeerId(self.u32()?),
                tick: CompletedTick(self.u64()?),
            },
            DROP => BudgetDrop {
                lane: *TRACE_LANES
                    .get(usize::from(self.u8()?))
                    .ok_or(TraceError::InvalidTag)?,
                bytes: self.u64()?,
            },
            OVERSIZED => OversizedUnit {
                packing_group: PackingGroupId(self.u32()?),
                apply_group: ApplyGroupId(self.u16()?),
                first_entity: EntityKey::try_from_raw(self.u64()?, self.u32()?)
                    .ok_or(TraceError::InvalidTag)?,
                record_count: self.u32()?,
            },
            _ => return Err(TraceError::InvalidTag),
        };
        Ok(TraceEventPayload::Builtin(builtin))
    }
}
