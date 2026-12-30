use super::ArenaRoomError;
use crate::{
    BeforeFrame, CompletedTick, FastAckMessage, PeerInputAckState, SendError, StageDigestEntry,
    TransportCapabilities, UnreliableCapability,
};
use alloc::vec::Vec;
use reelback_wire::ByteReader;
use reelback_wire::{DecodeError, EncodeError};

pub(super) use crate::wire_tags::*;
pub(super) const BUNDLE_HEADER: usize = 2 + 4 + 1; // tag, sender, epoch, count
// The digest is larger than even the largest (163-bit) InputAck.
pub(super) const ARENA_MIN_MTU: usize = 2 + 8 + 8 + 32; // digest tag, sender, tick, basis, prefix

/// Implement on the backend input type. Decoders must consume the entire payload.
pub trait InputCodec: Sized {
    /// Appends one deterministic input.
    fn encode_input(input: &Self, out: &mut Vec<u8>) -> Result<(), EncodeError>;
    /// Decodes exactly one input.
    fn decode_input(bytes: &[u8]) -> Result<Self, DecodeError>;
}

impl<const N: usize> InputCodec for [u8; N] {
    fn encode_input(input: &Self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.try_reserve(N).map_err(|_| EncodeError::BufferFull)?;
        out.extend_from_slice(input);
        Ok(())
    }

    fn decode_input(bytes: &[u8]) -> Result<Self, DecodeError> {
        bytes.try_into().map_err(|_| DecodeError::ValueOutOfRange)
    }
}

macro_rules! integer_codec {
    ($t:ty) => {
        impl InputCodec for $t {
            fn encode_input(input: &Self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
                <[u8; core::mem::size_of::<$t>()]>::encode_input(&input.to_le_bytes(), out)
            }
            fn decode_input(bytes: &[u8]) -> Result<Self, DecodeError> {
                Ok(Self::from_le_bytes(
                    bytes.try_into().map_err(|_| DecodeError::ValueOutOfRange)?,
                ))
            }
        }
    };
}

integer_codec!(u32);
integer_codec!(u64);
pub(super) fn decode_bundle<I: InputCodec>(
    bytes: &[u8],
    frames: &mut Vec<(BeforeFrame, I)>,
) -> Result<(), DecodeError> {
    frames.clear();
    let mut reader = ByteReader::new(bytes);
    let count = reader.read_u8()?;
    if count == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    for _ in 0..count {
        let frame = BeforeFrame(reader.read_u64_le()?);
        let len = reader.read_u16_le()?;
        let payload = reader.read_bytes(usize::from(len))?;
        if frames.last().is_some_and(|(prev, _)| *prev >= frame) {
            return Err(DecodeError::ValueOutOfRange);
        }
        frames.push((frame, I::decode_input(payload)?));
    }
    reader.finish()
}

pub(super) fn encode_input<E, I: InputCodec>(
    input: &I,
    bytes: &mut Vec<u8>,
) -> Result<u16, ArenaRoomError<E>> {
    bytes.clear();
    I::encode_input(input, bytes).map_err(ArenaRoomError::Encode)?;
    u16::try_from(bytes.len()).map_err(|_| ArenaRoomError::Encode(EncodeError::ValueOutOfRange))
}

pub(super) fn check_mtu<E>(actual: usize, maximum: usize) -> Result<(), ArenaRoomError<E>> {
    if actual > maximum {
        return Err(ArenaRoomError::Send(SendError::TooLarge {
            actual,
            maximum,
        }));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
/// Per-datagram framing and redundancy budget.
pub struct InputBundleLimits {
    /// Desired number of redundant frames on a datagram transport.
    pub desired_redundancy: u8,
    /// Current maximum fast-lane payload.
    pub max_payload_bytes: usize,
    /// Fixed envelope size before frame records.
    pub header_bytes: usize,
}
/// Select the oldest missing frame first and reserve the remainder for the newest
/// live sample before adding intermediate gaps. The callback includes frame headers.
pub fn pack_adaptive_input_bundle_into<'a, I: 'a>(
    history: impl IntoIterator<Item = (&'a BeforeFrame, &'a I)>,
    floor: BeforeFrame,
    ack: &PeerInputAckState,
    caps: &TransportCapabilities,
    limits: InputBundleLimits,
    frame_wire_len: impl Fn(&I) -> usize,
    out: &mut Vec<BeforeFrame>,
) {
    out.clear();
    let Some(mut left) = limits.max_payload_bytes.checked_sub(limits.header_bytes) else {
        return;
    };
    let reliable = caps.unreliable == UnreliableCapability::ReliableFallback;
    let next = ack.next_reliable_frame(floor);
    let cap = usize::from(caps.effective_input_redundancy(limits.desired_redundancy)).max(2);
    let mut lengths = [0usize; 256];
    for (&f, input) in history {
        if ack.is_acked(floor, f) || (reliable && Some(f) != next) {
            continue;
        }
        let n = frame_wire_len(input);
        if out.is_empty() {
            if n <= left {
                out.push(f);
                left -= n;
            }
            if reliable {
                return;
            }
            continue;
        }
        let mut available = left;
        let mut keep = out.len();
        while keep > 1 && (keep >= cap || n > available) {
            keep -= 1;
            available += lengths.get(keep).copied().unwrap_or_default();
        }
        if n <= available {
            out.truncate(keep);
            if let Some(slot) = lengths.get_mut(keep) {
                *slot = n;
            }
            out.push(f);
            left = available - n;
        }
    }
}

pub(super) fn encode_bundle<E>(
    sender: u8,
    epoch: u32,
    frames: &[BeforeFrame],
    history: &super::peer::EncodedInputRing,
) -> Result<Vec<u8>, ArenaRoomError<E>> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[WIRE_TAG_ARENA_INPUT_BUNDLE, sender]);
    bytes.extend_from_slice(&epoch.to_le_bytes());
    bytes.push(frames.len() as u8);
    for &f in frames {
        let data = history
            .get(f)
            .ok_or(ArenaRoomError::NeedsResync(crate::ResyncReason::InputGap))?;
        bytes.extend_from_slice(&f.get().to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u16).to_le_bytes());
        bytes.extend_from_slice(data);
    }
    Ok(bytes)
}

pub(super) use crate::MAX_FORENSICS_STAGES as MAX_STAGES;
pub(super) const MAX_DESYNC_PROBES: usize = 16;
pub(super) const DESYNC_PROBE_FLAG_WANT_STAGES: u8 = 0x01;
pub(super) const DESYNC_PROBE_HEADER_BYTES: usize = 16;
pub(super) const DESYNC_REPLY_HEADER_BYTES: usize = 16;

pub(super) struct DigestPacket {
    pub basis: u64,
    pub prefix: [u8; 32],
    pub stages: Vec<StageDigestEntry>,
}
pub(super) struct DesyncProbePacket {
    pub basis: u64,
    pub probe_id: u32,
    pub want_stages: bool,
    pub ticks: Vec<CompletedTick>,
}
pub(super) struct DesyncReplyPacket {
    pub basis: u64,
    pub probe_id: u32,
    pub entries: Vec<(CompletedTick, [u8; 32])>,
    pub stages: Vec<StageDigestEntry>,
}
/// Echo timestamp is the original sender timestamp plus residence time at
/// this peer, so clocks need no shared origin and periodic sends do not inflate RTT.
pub(super) struct ClockPacket {
    pub current_frame: BeforeFrame,
    pub seq: u32,
    pub sent_at_us: u64,
    pub echo_seq: u32,
    pub echo_ts_us: u64,
    pub observed_remote_adv_milli: i32,
}
impl ClockPacket {
    pub fn encode(&self, sender: u8, epoch: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(42);
        bytes.extend_from_slice(&[WIRE_TAG_ARENA_CLOCK_SYNC, sender]);
        bytes.extend_from_slice(&epoch.to_le_bytes());
        bytes.extend_from_slice(&self.current_frame.get().to_le_bytes());
        bytes.extend_from_slice(&self.seq.to_le_bytes());
        bytes.extend_from_slice(&self.sent_at_us.to_le_bytes());
        bytes.extend_from_slice(&self.echo_seq.to_le_bytes());
        bytes.extend_from_slice(&self.echo_ts_us.to_le_bytes());
        bytes.extend_from_slice(&self.observed_remote_adv_milli.to_le_bytes());
        bytes
    }
}
pub(super) enum Inbound<'a> {
    Bundle(u32, &'a [u8]),
    Ping(u32),
    Clock(u32, ClockPacket),
    Ack(BeforeFrame, FastAckMessage),
    Digest(CompletedTick, DigestPacket),
    DesyncProbe(DesyncProbePacket),
    DesyncReply(DesyncReplyPacket),
}
/// A short digest has no stage data. A diagnostic suffix contains complete
/// (step, stage, digest) records and is omitted when it would exceed the MTU.
pub(super) fn decode_packet(packet: &[u8], player: usize) -> Result<Inbound<'_>, DecodeError> {
    let mut r = ByteReader::new(packet);
    let tag = r.read_u8()?;
    if usize::from(r.read_u8()?) != player {
        return Err(DecodeError::ValueOutOfRange);
    }
    let message = match tag {
        WIRE_TAG_ARENA_INPUT_BUNDLE => {
            Inbound::Bundle(r.read_u32_le()?, r.read_bytes(r.remaining())?)
        }
        WIRE_TAG_ARENA_CLOCK_SYNC => Inbound::Clock(
            r.read_u32_le()?,
            ClockPacket {
                current_frame: BeforeFrame(r.read_u64_le()?),
                seq: r.read_u32_le()?,
                sent_at_us: r.read_u64_le()?,
                echo_seq: r.read_u32_le()?,
                echo_ts_us: r.read_u64_le()?,
                observed_remote_adv_milli: r.read_u32_le()? as i32,
            },
        ),
        WIRE_TAG_ARENA_ACK_PING => Inbound::Ping(r.read_u32_le()?),
        WIRE_TAG_ARENA_INPUT_ACK => Inbound::Ack(
            BeforeFrame(r.read_u64_le()?),
            FastAckMessage::decode(r.read_bytes(r.remaining())?)?,
        ),
        WIRE_TAG_ARENA_DIGEST => {
            let tick = CompletedTick(r.read_u64_le()?);
            let basis = r.read_u64_le()?;
            let prefix = r
                .read_bytes(32)?
                .try_into()
                .map_err(|_| DecodeError::UnexpectedEof)?;
            if !r.remaining().is_multiple_of(41) || r.remaining() / 41 > MAX_STAGES {
                return Err(DecodeError::TrailingData);
            }
            let mut stages = Vec::with_capacity(r.remaining() / 41);
            while r.remaining() > 0 {
                let step_index = r.read_u64_le()?;
                let stage_id = r.read_u8()?;
                if usize::from(stage_id) >= MAX_STAGES {
                    return Err(DecodeError::ValueOutOfRange);
                }
                stages.push(StageDigestEntry {
                    step_index,
                    stage_id,
                    digest: r
                        .read_bytes(32)?
                        .try_into()
                        .map_err(|_| DecodeError::UnexpectedEof)?,
                });
            }
            Inbound::Digest(
                tick,
                DigestPacket {
                    basis,
                    prefix,
                    stages,
                },
            )
        }
        WIRE_TAG_ARENA_DESYNC_PROBE => {
            let basis = r.read_u64_le()?;
            let probe_id = r.read_u32_le()?;
            let flags = r.read_u8()?;
            if (flags & !DESYNC_PROBE_FLAG_WANT_STAGES) != 0 {
                return Err(DecodeError::ReservedCode);
            }
            let want_stages = (flags & DESYNC_PROBE_FLAG_WANT_STAGES) != 0;
            let count = usize::from(r.read_u8()?);
            if count == 0 || count > MAX_DESYNC_PROBES || (want_stages && count != 1) {
                return Err(DecodeError::ValueOutOfRange);
            }
            let mut ticks = Vec::with_capacity(count);
            for _ in 0..count {
                let tick = CompletedTick(r.read_u64_le()?);
                if ticks.last().is_some_and(|&prev| tick <= prev) {
                    return Err(DecodeError::ValueOutOfRange);
                }
                ticks.push(tick);
            }
            Inbound::DesyncProbe(DesyncProbePacket {
                basis,
                probe_id,
                want_stages,
                ticks,
            })
        }
        WIRE_TAG_ARENA_DESYNC_REPLY => {
            let basis = r.read_u64_le()?;
            let probe_id = r.read_u32_le()?;
            let entry_count = usize::from(r.read_u8()?);
            let stage_count = usize::from(r.read_u8()?);
            if entry_count > MAX_DESYNC_PROBES || stage_count > MAX_STAGES {
                return Err(DecodeError::ValueOutOfRange);
            }
            let mut entries = Vec::with_capacity(entry_count);
            for _ in 0..entry_count {
                let tick = CompletedTick(r.read_u64_le()?);
                let prefix = r
                    .read_bytes(32)?
                    .try_into()
                    .map_err(|_| DecodeError::UnexpectedEof)?;
                if entries.last().is_some_and(|&(prev, _)| tick <= prev) {
                    return Err(DecodeError::ValueOutOfRange);
                }
                entries.push((tick, prefix));
            }
            let mut stages = Vec::with_capacity(stage_count);
            for _ in 0..stage_count {
                let step_index = r.read_u64_le()?;
                let stage_id = r.read_u8()?;
                if usize::from(stage_id) >= MAX_STAGES {
                    return Err(DecodeError::ValueOutOfRange);
                }
                stages.push(StageDigestEntry {
                    step_index,
                    stage_id,
                    digest: r
                        .read_bytes(32)?
                        .try_into()
                        .map_err(|_| DecodeError::UnexpectedEof)?,
                });
            }
            Inbound::DesyncReply(DesyncReplyPacket {
                basis,
                probe_id,
                entries,
                stages,
            })
        }
        _ => return Err(DecodeError::ReservedCode),
    };
    r.finish()?;
    Ok(message)
}

/// Maximum number of ticks to probe in one round so both the probe and its full reply fit inside `mtu`.
pub(super) const fn max_desync_probes_for_mtu(mtu: usize) -> usize {
    let probe_cap = mtu.saturating_sub(DESYNC_PROBE_HEADER_BYTES) / 8;
    let reply_cap = mtu.saturating_sub(DESYNC_REPLY_HEADER_BYTES) / 40;
    let min_cap = if probe_cap < reply_cap {
        probe_cap
    } else {
        reply_cap
    };
    if min_cap > MAX_DESYNC_PROBES {
        MAX_DESYNC_PROBES
    } else {
        min_cap
    }
}

pub(super) fn encode_desync_probe(
    sender: u8,
    basis: u64,
    probe_id: u32,
    want_stages: bool,
    probes: &[(CompletedTick, [u8; 32])],
) -> Vec<u8> {
    let count = probes.len().min(MAX_DESYNC_PROBES);
    let mut bytes = Vec::with_capacity(DESYNC_PROBE_HEADER_BYTES + 8 * count);
    bytes.extend_from_slice(&[WIRE_TAG_ARENA_DESYNC_PROBE, sender]);
    bytes.extend_from_slice(&basis.to_le_bytes());
    bytes.extend_from_slice(&probe_id.to_le_bytes());
    bytes.push(if want_stages {
        DESYNC_PROBE_FLAG_WANT_STAGES
    } else {
        0
    });
    bytes.push(count as u8);
    for &(tick, _) in probes.iter().take(count) {
        bytes.extend_from_slice(&tick.get().to_le_bytes());
    }
    bytes
}

pub(super) fn encode_desync_reply(
    sender: u8,
    basis: u64,
    probe_id: u32,
    entries: &[(CompletedTick, [u8; 32])],
    stages: &[StageDigestEntry],
    mtu: usize,
) -> Option<Vec<u8>> {
    if mtu < DESYNC_REPLY_HEADER_BYTES {
        return None;
    }
    let max_entries = ((mtu - DESYNC_REPLY_HEADER_BYTES) / 40)
        .min(entries.len())
        .min(MAX_DESYNC_PROBES);
    let used_after_entries = DESYNC_REPLY_HEADER_BYTES + 40 * max_entries;
    let include_stages = !stages.is_empty()
        && stages.len() <= MAX_STAGES
        && used_after_entries.saturating_add(41 * stages.len()) <= mtu;
    let stage_count = if include_stages { stages.len() } else { 0 };
    let mut bytes = Vec::with_capacity(used_after_entries + 41 * stage_count);
    bytes.extend_from_slice(&[WIRE_TAG_ARENA_DESYNC_REPLY, sender]);
    bytes.extend_from_slice(&basis.to_le_bytes());
    bytes.extend_from_slice(&probe_id.to_le_bytes());
    bytes.push(max_entries as u8);
    bytes.push(stage_count as u8);
    if entries.len() <= max_entries {
        for &(tick, prefix) in entries.iter().take(max_entries) {
            bytes.extend_from_slice(&tick.get().to_le_bytes());
            bytes.extend_from_slice(&prefix);
        }
    } else if max_entries > 0 {
        // Under asymmetric path MTU, sample evenly across `entries` instead of left-truncating
        // so exponential bisection still narrows right-side divergences cleanly.
        let total = entries.len();
        for k in 0..max_entries {
            let idx = ((k + 1).saturating_mul(total) / (max_entries + 1)).min(total - 1);
            if let Some(&(tick, prefix)) = entries.get(idx) {
                bytes.extend_from_slice(&tick.get().to_le_bytes());
                bytes.extend_from_slice(&prefix);
            }
        }
    }
    if include_stages {
        for stage in stages {
            bytes.extend_from_slice(&stage.step_index.to_le_bytes());
            bytes.push(stage.stage_id);
            bytes.extend_from_slice(&stage.digest);
        }
    }
    Some(bytes)
}
pub(super) fn encode_digest(
    sender: u8,
    entry: &crate::SettledPrefixEntry,
    stages: &[StageDigestEntry],
    mtu: usize,
) -> Vec<u8> {
    let mut bytes = alloc::vec![WIRE_TAG_ARENA_DIGEST, sender];
    bytes.extend_from_slice(&entry.tick.get().to_le_bytes());
    bytes.extend_from_slice(&entry.basis_token.to_le_bytes());
    bytes.extend_from_slice(&entry.cumulative_prefix);
    if stages.len() <= MAX_STAGES && ARENA_MIN_MTU + 41 * stages.len() <= mtu {
        for stage in stages {
            bytes.extend_from_slice(&stage.step_index.to_le_bytes());
            bytes.push(stage.stage_id);
            bytes.extend_from_slice(&stage.digest);
        }
    }
    bytes
}
