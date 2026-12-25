//! Internal wire framing codecs shared between `ServerRoom` and `ClientRoom`.

use alloc::vec::Vec;

use reelback_wire::{DecodeError, EncodeError, ViewMask};

use crate::identity::{EntityKey, NetworkEntityId, SessionEntitySlot};
use crate::priority::ScopeLifecycleCmd;
use crate::timeline::CompletedTick;
use crate::transport::{FastAckMessage, Lane, OutboundMessage};

use super::{
    MAX_CLIENT_INPUT_PAYLOAD_BYTES, MAX_INPUT_BUNDLE_ENTRIES, MAX_SCOPE_RECORDS_PER_MSG,
    SCOPE_BATCH_HEADER_BYTES, SCOPE_DESPAWN_OR_ACK_RECORD_BYTES, SCOPE_SPAWN_RECORD_BYTES,
    SERVER_INPUT_ACK_BYTES, WIRE_TAG_APP_MESSAGE, WIRE_TAG_CLIENT_INPUT,
    WIRE_TAG_CLIENT_INPUT_BUNDLE, WIRE_TAG_FAST_ACK, WIRE_TAG_SCOPE_ACK, WIRE_TAG_SCOPE_LIFECYCLE,
    WIRE_TAG_SERVER_INPUT_ACK,
};

pub(super) fn build_app_outbound_message(lane: Lane, payload: &[u8]) -> OutboundMessage {
    let mut framed = Vec::with_capacity(1 + payload.len());
    framed.push(WIRE_TAG_APP_MESSAGE);
    framed.extend_from_slice(payload);
    match lane {
        Lane::UnreliableFast => OutboundMessage::fast_input(framed, None),
        Lane::ReliableBulk => OutboundMessage::reliable_bulk(framed),
        Lane::ReliableOrdered => OutboundMessage::reliable_ordered(framed),
    }
}

pub(super) fn encode_tagged_fast_ack(ack: FastAckMessage) -> Result<OutboundMessage, EncodeError> {
    let mut raw = [0u8; 32];
    let len = ack.encode_into(&mut raw)?;
    let mut payload = Vec::with_capacity(1 + len);
    payload.push(WIRE_TAG_FAST_ACK);
    let body = raw.get(..len).ok_or(EncodeError::BufferFull)?;
    payload.extend_from_slice(body);
    Ok(OutboundMessage::fast_input(payload, None))
}

pub(super) fn encode_scope_lifecycle_batch(
    cmds: &[(ScopeLifecycleCmd, Option<SessionEntitySlot>)],
) -> Result<Vec<u8>, EncodeError> {
    if cmds.len() > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(EncodeError::BufferFull);
    }
    let mut out =
        Vec::with_capacity(SCOPE_BATCH_HEADER_BYTES + cmds.len() * SCOPE_SPAWN_RECORD_BYTES);
    out.push(WIRE_TAG_SCOPE_LIFECYCLE);
    out.extend_from_slice(&(cmds.len() as u16).to_le_bytes());
    for &(cmd, slot) in cmds {
        match cmd {
            ScopeLifecycleCmd::Spawn {
                entity,
                spawn_gen,
                view,
            } => {
                if !view.is_valid() {
                    return Err(EncodeError::InvalidSchema);
                }
                out.push(0u8);
                out.extend_from_slice(&entity.network_id.get().to_le_bytes());
                out.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
                out.extend_from_slice(&spawn_gen.to_le_bytes());
                out.push(view.0);
                let slot_bits: u32 = match slot {
                    Some(s) => (1u32 << 18) | s.to_u32_18(),
                    None => 0u32,
                };
                let sb = slot_bits.to_le_bytes();
                out.push(sb[0]);
                out.push(sb[1]);
                out.push(sb[2]);
            }
            ScopeLifecycleCmd::Despawn { entity, spawn_gen } => {
                out.push(1u8);
                out.extend_from_slice(&entity.network_id.get().to_le_bytes());
                out.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
                out.extend_from_slice(&spawn_gen.to_le_bytes());
            }
        }
    }
    Ok(out)
}

pub(super) fn decode_scope_lifecycle_batch_into(
    bytes: &[u8],
    out: &mut Vec<(ScopeLifecycleCmd, Option<SessionEntitySlot>)>,
) -> Result<(), DecodeError> {
    out.clear();
    if bytes.len() < SCOPE_BATCH_HEADER_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_SCOPE_LIFECYCLE) {
        return Err(DecodeError::SchemaMismatch);
    }
    let count = usize::from(read_u16_le(bytes, 1)?);
    if count > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(DecodeError::BudgetExceeded);
    }
    if out.capacity() < count {
        out.reserve(count - out.len());
    }
    let mut cursor = SCOPE_BATCH_HEADER_BYTES;
    for _ in 0..count {
        let kind = *bytes.get(cursor).ok_or(DecodeError::UnexpectedEof)?;
        cursor += 1;
        let raw_id = read_u64_le(bytes, cursor)?;
        let net_id = NetworkEntityId::new(raw_id).ok_or(DecodeError::ValueOutOfRange)?;
        let spawn_incarnation = read_u32_le(bytes, cursor + 8)?;
        let spawn_gen = read_u64_le(bytes, cursor + 12)?;
        if spawn_gen == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        cursor += 20;
        let entity = EntityKey::new(net_id, spawn_incarnation);
        match kind {
            0 => {
                let raw_view = *bytes.get(cursor).ok_or(DecodeError::UnexpectedEof)?;
                let view = ViewMask::from_bits(raw_view).ok_or(DecodeError::ValueOutOfRange)?;
                let sb0 = *bytes.get(cursor + 1).ok_or(DecodeError::UnexpectedEof)?;
                let sb1 = *bytes.get(cursor + 2).ok_or(DecodeError::UnexpectedEof)?;
                let sb2 = *bytes.get(cursor + 3).ok_or(DecodeError::UnexpectedEof)?;
                cursor += 4;
                let slot_bits = u32::from(sb0) | (u32::from(sb1) << 8) | (u32::from(sb2) << 16);
                let slot = if slot_bits == 0 {
                    None
                } else {
                    if (slot_bits & (1 << 18)) == 0 || (slot_bits >> 19) != 0 {
                        out.clear();
                        return Err(DecodeError::ValueOutOfRange);
                    }
                    Some(
                        SessionEntitySlot::from_u32_18(slot_bits & 0x3_ffff)
                            .ok_or(DecodeError::ValueOutOfRange)?,
                    )
                };
                out.push((
                    ScopeLifecycleCmd::Spawn {
                        entity,
                        spawn_gen,
                        view,
                    },
                    slot,
                ));
            }
            1 => {
                out.push((ScopeLifecycleCmd::Despawn { entity, spawn_gen }, None));
            }
            _ => return Err(DecodeError::ValueOutOfRange),
        }
    }
    if cursor != bytes.len() {
        out.clear();
        return Err(DecodeError::TrailingData);
    }
    Ok(())
}

pub(super) fn encode_scope_ack_batch(
    acks: &[(bool, EntityKey, u64)],
) -> Result<Vec<u8>, EncodeError> {
    if acks.len() > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(EncodeError::BufferFull);
    }
    let mut out = Vec::with_capacity(
        SCOPE_BATCH_HEADER_BYTES + acks.len() * SCOPE_DESPAWN_OR_ACK_RECORD_BYTES,
    );
    out.push(WIRE_TAG_SCOPE_ACK);
    out.extend_from_slice(&(acks.len() as u16).to_le_bytes());
    for &(is_spawn, entity, spawn_gen) in acks {
        out.push(u8::from(is_spawn));
        out.extend_from_slice(&entity.network_id.get().to_le_bytes());
        out.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
        out.extend_from_slice(&spawn_gen.to_le_bytes());
    }
    Ok(out)
}

pub(super) fn decode_scope_ack_batch_into(
    bytes: &[u8],
    out: &mut Vec<(bool, EntityKey, u64)>,
) -> Result<(), DecodeError> {
    out.clear();
    if bytes.len() < SCOPE_BATCH_HEADER_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_SCOPE_ACK) {
        return Err(DecodeError::SchemaMismatch);
    }
    let count = usize::from(read_u16_le(bytes, 1)?);
    if count > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(DecodeError::BudgetExceeded);
    }
    let expected_len = SCOPE_BATCH_HEADER_BYTES
        .checked_add(
            count
                .checked_mul(SCOPE_DESPAWN_OR_ACK_RECORD_BYTES)
                .ok_or(DecodeError::BudgetExceeded)?,
        )
        .ok_or(DecodeError::BudgetExceeded)?;
    if bytes.len() != expected_len {
        return Err(DecodeError::TrailingData);
    }
    if out.capacity() < count {
        out.reserve(count - out.len());
    }
    let mut cursor = SCOPE_BATCH_HEADER_BYTES;
    for _ in 0..count {
        let flag = *bytes.get(cursor).ok_or(DecodeError::UnexpectedEof)?;
        let is_spawn = match flag {
            0 => false,
            1 => true,
            _ => {
                out.clear();
                return Err(DecodeError::ValueOutOfRange);
            }
        };
        let raw_id = read_u64_le(bytes, cursor + 1)?;
        let net_id = NetworkEntityId::new(raw_id).ok_or(DecodeError::ValueOutOfRange)?;
        let spawn_incarnation = read_u32_le(bytes, cursor + 9)?;
        let spawn_gen = read_u64_le(bytes, cursor + 13)?;
        if spawn_gen == 0 {
            out.clear();
            return Err(DecodeError::ValueOutOfRange);
        }
        cursor += SCOPE_DESPAWN_OR_ACK_RECORD_BYTES;
        out.push((
            is_spawn,
            EntityKey::new(net_id, spawn_incarnation),
            spawn_gen,
        ));
    }
    Ok(())
}

pub(super) fn decode_client_input(bytes: &[u8]) -> Result<(CompletedTick, &[u8]), DecodeError> {
    if bytes.len() < 11 {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_CLIENT_INPUT) {
        return Err(DecodeError::SchemaMismatch);
    }
    let tick = CompletedTick(read_u64_le(bytes, 1)?);
    let len = usize::from(read_u16_le(bytes, 9)?);
    if len > MAX_CLIENT_INPUT_PAYLOAD_BYTES {
        return Err(DecodeError::BudgetExceeded);
    }
    let end = 11usize.checked_add(len).ok_or(DecodeError::UnexpectedEof)?;
    if bytes.len() != end {
        return Err(DecodeError::TrailingData);
    }
    let slice = bytes.get(11..end).ok_or(DecodeError::UnexpectedEof)?;
    Ok((tick, slice))
}

/// Decodes a `WIRE_TAG_CLIENT_INPUT_BUNDLE` datagram into `(tick, payload_start, payload_end)`
/// spans inside `bytes` without allocating per-entry buffers.
pub(super) fn decode_client_input_bundle_into(
    bytes: &[u8],
    out: &mut Vec<(CompletedTick, usize, usize)>,
) -> Result<(), DecodeError> {
    out.clear();
    if bytes.len() < 2 {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_CLIENT_INPUT_BUNDLE) {
        return Err(DecodeError::SchemaMismatch);
    }
    let count = usize::from(*bytes.get(1).ok_or(DecodeError::UnexpectedEof)?);
    if count == 0 || count > MAX_INPUT_BUNDLE_ENTRIES {
        return Err(DecodeError::BudgetExceeded);
    }
    let mut cursor = 2usize;
    for _ in 0..count {
        let tick = CompletedTick(read_u64_le(bytes, cursor)?);
        let len = usize::from(read_u16_le(bytes, cursor + 8)?);
        if len > MAX_CLIENT_INPUT_PAYLOAD_BYTES {
            out.clear();
            return Err(DecodeError::BudgetExceeded);
        }
        let start = cursor + 10;
        let end = start.checked_add(len).ok_or(DecodeError::UnexpectedEof)?;
        if end > bytes.len() {
            out.clear();
            return Err(DecodeError::UnexpectedEof);
        }
        out.push((tick, start, end));
        cursor = end;
    }
    if cursor != bytes.len() {
        out.clear();
        return Err(DecodeError::TrailingData);
    }
    Ok(())
}

/// Encodes a fixed 20-byte `WIRE_TAG_SERVER_INPUT_ACK` datagram for `Lane::UnreliableFast`.
pub(super) fn encode_server_input_ack(
    contiguous_through: Option<CompletedTick>,
    selective_bitmap: u64,
    clock_error_milli: i16,
) -> OutboundMessage {
    let mut payload = Vec::with_capacity(SERVER_INPUT_ACK_BYTES);
    payload.push(WIRE_TAG_SERVER_INPUT_ACK);
    match contiguous_through {
        Some(t) => {
            payload.push(1);
            payload.extend_from_slice(&t.get().to_le_bytes());
        }
        None => {
            payload.push(0);
            payload.extend_from_slice(&0u64.to_le_bytes());
        }
    }
    payload.extend_from_slice(&selective_bitmap.to_le_bytes());
    payload.extend_from_slice(&clock_error_milli.to_le_bytes());
    OutboundMessage::fast_input(payload, None)
}

/// Decodes a fixed 20-byte `WIRE_TAG_SERVER_INPUT_ACK` datagram.
pub(super) fn decode_server_input_ack(
    bytes: &[u8],
) -> Result<(Option<CompletedTick>, u64, i16), DecodeError> {
    if bytes.len() != SERVER_INPUT_ACK_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_SERVER_INPUT_ACK) {
        return Err(DecodeError::SchemaMismatch);
    }
    let has_contig = *bytes.get(1).ok_or(DecodeError::UnexpectedEof)?;
    let raw_contig = read_u64_le(bytes, 2)?;
    let contig = match has_contig {
        0 if raw_contig == 0 => None,
        1 => Some(CompletedTick(raw_contig)),
        _ => return Err(DecodeError::ValueOutOfRange),
    };
    let selective_bitmap = read_u64_le(bytes, 10)?;
    let clock_error_milli = read_u16_le(bytes, 18)? as i16;
    Ok((contig, selective_bitmap, clock_error_milli))
}

#[inline]
pub(super) fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, DecodeError> {
    let s = buf
        .get(offset..offset + 2)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 2] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u16::from_le_bytes(arr))
}

#[inline]
pub(super) fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, DecodeError> {
    let s = buf
        .get(offset..offset + 4)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u32::from_le_bytes(arr))
}

#[inline]
pub(super) fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, DecodeError> {
    let s = buf
        .get(offset..offset + 8)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 8] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u64::from_le_bytes(arr))
}
