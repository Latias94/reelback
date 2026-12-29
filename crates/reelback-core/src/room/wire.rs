//! Internal wire framing codecs shared between `ServerRoom` and `ClientRoom`.

use alloc::vec::Vec;

use reelback_wire::{ByteReader, DecodeError, EncodeError, ViewMask};

use super::{DeliveryDependency, GameplayEvent};
use crate::identity::{EntityKey, NetworkEntityId, SessionEntitySlot};
use crate::timeline::CompletedTick;
use crate::transport::{FastAckMessage, Lane, OutboundMessage};
use crate::{
    ExitReason, LifecycleStamp, PeerId, PredictionKey, ScopeId, ScopeLifecycleCmd, SpawnLayoutId,
};

use super::{
    MAX_CLIENT_INPUT_PAYLOAD_BYTES, MAX_INPUT_BUNDLE_ENTRIES, MAX_SCOPE_RECORDS_PER_MSG,
    SCOPE_ACK_RECORD_BYTES, SCOPE_BATCH_HEADER_BYTES, SCOPE_SPAWN_RECORD_BYTES,
    SERVER_INPUT_ACK_BYTES, WIRE_TAG_APP_MESSAGE, WIRE_TAG_CLIENT_INPUT_BUNDLE, WIRE_TAG_FAST_ACK,
    WIRE_TAG_SCOPE_ACK, WIRE_TAG_SCOPE_LIFECYCLE,
};

pub(crate) fn build_app_outbound_message(lane: Lane, payload: &[u8]) -> OutboundMessage {
    let mut framed = Vec::with_capacity(1 + payload.len());
    framed.push(WIRE_TAG_APP_MESSAGE);
    framed.extend_from_slice(payload);
    OutboundMessage {
        lane,
        payload: framed.into(),
        deadline: None,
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

pub(super) fn lifecycle_record_bytes(cmd: ScopeLifecycleCmd) -> usize {
    match cmd {
        ScopeLifecycleCmd::Spawn {
            layout,
            prediction_key,
            ..
        } => {
            SCOPE_SPAWN_RECORD_BYTES
                + 2 * usize::from(layout.is_some())
                + 14 * usize::from(prediction_key.is_some())
        }
        ScopeLifecycleCmd::Despawn { .. } => 34,
        ScopeLifecycleCmd::InsertComponent { .. } => 42,
        ScopeLifecycleCmd::RemoveComponent { .. } => 41,
    }
}
const EDIT_HEADER: usize = 1 + 4 + 8;
pub(super) fn component_edit_bytes(cmd: ScopeLifecycleCmd) -> usize {
    EDIT_HEADER + SCOPE_BATCH_HEADER_BYTES + lifecycle_record_bytes(cmd)
}
pub(super) fn encode_component_edit(
    scope: ScopeId,
    min_rev: u64,
    cmd: ScopeLifecycleCmd,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(component_edit_bytes(cmd));
    frame.push(super::WIRE_TAG_COMPONENT_EDIT);
    frame.extend(scope.0.to_le_bytes());
    frame.extend(min_rev.to_le_bytes());
    append_lifecycle(&mut frame, &[(cmd, None)]);
    frame
}
pub(super) fn decode_component_edit(
    payload: &[u8],
    cmds: &mut Vec<(ScopeLifecycleCmd, Option<SessionEntitySlot>)>,
) -> Result<(ScopeId, u64), DecodeError> {
    let mut r = ByteReader::at(payload, 1)?;
    let scope = ScopeId(r.read_u32_le()?);
    let min_rev = r.read_u64_le()?;
    decode_lifecycle_records(
        payload
            .get(EDIT_HEADER..)
            .ok_or(DecodeError::UnexpectedEof)?,
        cmds,
        true,
    )?;
    match cmds.as_slice() {
        [(ScopeLifecycleCmd::InsertComponent { .. }, None)] if min_rev != 0 => Ok((scope, min_rev)),
        [(ScopeLifecycleCmd::RemoveComponent { .. }, None)] if min_rev == 0 => Ok((scope, min_rev)),
        _ => Err(DecodeError::SchemaMismatch),
    }
}

pub(super) fn encode_scope_lifecycle_batch(
    cmds: &[(ScopeLifecycleCmd, Option<SessionEntitySlot>)],
) -> Result<Vec<u8>, EncodeError> {
    if cmds.len() > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(EncodeError::BufferFull);
    }
    let mut out = Vec::with_capacity(
        SCOPE_BATCH_HEADER_BYTES
            + cmds
                .iter()
                .map(|(cmd, _)| lifecycle_record_bytes(*cmd))
                .sum::<usize>(),
    );
    append_lifecycle(&mut out, cmds);
    Ok(out)
}
fn append_lifecycle(out: &mut Vec<u8>, cmds: &[(ScopeLifecycleCmd, Option<SessionEntitySlot>)]) {
    out.push(WIRE_TAG_SCOPE_LIFECYCLE);
    out.extend_from_slice(&(cmds.len() as u16).to_le_bytes());
    for &(cmd, slot) in cmds {
        let (entity, stamp) = cmd.identity();
        out.push(match cmd {
            ScopeLifecycleCmd::Spawn { .. } => 0,
            ScopeLifecycleCmd::Despawn { .. } => 1,
            ScopeLifecycleCmd::InsertComponent { .. } => 2,
            ScopeLifecycleCmd::RemoveComponent { .. } => 3,
        });
        out.extend(entity.network_id.get().to_le_bytes());
        out.extend(entity.spawn_incarnation.to_le_bytes());
        out.extend(stamp.spawn_gen.to_le_bytes());
        out.extend(stamp.effective_tick.get().to_le_bytes());
        out.extend(stamp.structural_epoch.to_le_bytes());
        match cmd {
            ScopeLifecycleCmd::Spawn {
                view,
                layout,
                prediction_key,
                ..
            } => {
                out.push(view.bits());
                let bits = slot.map_or(0, |s| (1u32 << 18) | s.to_u32_18());
                out.extend(bits.to_le_bytes().into_iter().take(3));
                out.push(u8::from(layout.is_some()) | (u8::from(prediction_key.is_some()) << 1));
                if let Some(id) = layout {
                    out.extend(id.0.to_le_bytes());
                }
                if let Some(k) = prediction_key {
                    out.extend(k.owner.0.to_le_bytes());
                    out.extend(k.input_tick.get().to_le_bytes());
                    out.extend(k.local_seq.to_le_bytes());
                }
            }
            ScopeLifecycleCmd::Despawn { reason, .. } => out.push(reason as u8),
            ScopeLifecycleCmd::InsertComponent {
                component, view, ..
            } => {
                out.extend(component.0.to_le_bytes());
                out.push(view.bits());
            }
            ScopeLifecycleCmd::RemoveComponent { component, .. } => {
                out.extend(component.0.to_le_bytes())
            }
        }
    }
}

pub(super) fn decode_scope_lifecycle_batch_into(
    bytes: &[u8],
    out: &mut Vec<(ScopeLifecycleCmd, Option<SessionEntitySlot>)>,
) -> Result<(), DecodeError> {
    decode_lifecycle_records(bytes, out, false)
}
fn decode_lifecycle_records(
    bytes: &[u8],
    out: &mut Vec<(ScopeLifecycleCmd, Option<SessionEntitySlot>)>,
    component_edit: bool,
) -> Result<(), DecodeError> {
    out.clear();
    if bytes.len() < SCOPE_BATCH_HEADER_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_SCOPE_LIFECYCLE) {
        return Err(DecodeError::SchemaMismatch);
    }
    let mut reader = ByteReader::at(bytes, 1)?;
    let count = usize::from(reader.read_u16_le()?);
    if count > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(DecodeError::BudgetExceeded);
    }
    if out.capacity() < count {
        out.reserve(count - out.len());
    }
    for _ in 0..count {
        let kind = reader.read_u8()?;
        if component_edit != matches!(kind, 2 | 3) {
            return Err(DecodeError::SchemaMismatch);
        }
        let raw_id = reader.read_u64_le()?;
        let net_id = NetworkEntityId::new(raw_id).ok_or(DecodeError::ValueOutOfRange)?;
        let spawn_incarnation = reader.read_u32_le()?;
        let spawn_gen = reader.read_u64_le()?;
        if spawn_gen == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        let entity = EntityKey::new(net_id, spawn_incarnation);
        let stamp = LifecycleStamp {
            spawn_gen,
            effective_tick: CompletedTick(reader.read_u64_le()?),
            structural_epoch: reader.read_u32_le()?,
        };
        match kind {
            0 => {
                let raw_view = reader.read_u8()?;
                let view = ViewMask::from_bits(raw_view).ok_or(DecodeError::ValueOutOfRange)?;
                let sb0 = reader.read_u8()?;
                let sb1 = reader.read_u8()?;
                let sb2 = reader.read_u8()?;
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
                let flags = reader.read_u8()?;
                if flags > 3 {
                    return Err(DecodeError::ValueOutOfRange);
                }
                let layout = if flags & 1 != 0 {
                    Some(SpawnLayoutId(reader.read_u16_le()?))
                } else {
                    None
                };
                let prediction_key = if flags & 2 != 0 {
                    Some(PredictionKey {
                        owner: PeerId(reader.read_u32_le()?),
                        input_tick: CompletedTick(reader.read_u64_le()?),
                        local_seq: reader.read_u16_le()?,
                    })
                } else {
                    None
                };
                out.push((
                    ScopeLifecycleCmd::Spawn {
                        entity,
                        stamp,
                        view,
                        layout,
                        prediction_key,
                    },
                    slot,
                ));
            }
            1 => {
                let reason = match reader.read_u8()? {
                    0 => ExitReason::OutOfInterest,
                    1 => ExitReason::Destroyed,
                    2 => ExitReason::Replaced,
                    _ => return Err(DecodeError::ValueOutOfRange),
                };
                out.push((
                    ScopeLifecycleCmd::Despawn {
                        entity,
                        stamp,
                        reason,
                    },
                    None,
                ));
            }
            2 | 3 => {
                let component = reelback_wire::ComponentId(reader.read_u64_le()?);
                let cmd = if kind == 2 {
                    let view = ViewMask::from_bits(reader.read_u8()?)
                        .ok_or(DecodeError::ValueOutOfRange)?;
                    ScopeLifecycleCmd::InsertComponent {
                        entity,
                        stamp,
                        component,
                        view,
                    }
                } else {
                    ScopeLifecycleCmd::RemoveComponent {
                        entity,
                        stamp,
                        component,
                    }
                };
                out.push((cmd, None));
            }
            _ => return Err(DecodeError::ValueOutOfRange),
        }
    }
    if reader.finish().is_err() {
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
    let mut out =
        Vec::with_capacity(SCOPE_BATCH_HEADER_BYTES + acks.len() * SCOPE_ACK_RECORD_BYTES);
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
    let mut reader = ByteReader::at(bytes, 1)?;
    let count = usize::from(reader.read_u16_le()?);
    if count > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(DecodeError::BudgetExceeded);
    }
    let expected_len = SCOPE_BATCH_HEADER_BYTES
        .checked_add(
            count
                .checked_mul(SCOPE_ACK_RECORD_BYTES)
                .ok_or(DecodeError::BudgetExceeded)?,
        )
        .ok_or(DecodeError::BudgetExceeded)?;
    if bytes.len() != expected_len {
        return Err(DecodeError::TrailingData);
    }
    if out.capacity() < count {
        out.reserve(count - out.len());
    }
    for _ in 0..count {
        let flag = reader.read_u8()?;
        let is_spawn = match flag {
            0 => false,
            1 => true,
            _ => {
                out.clear();
                return Err(DecodeError::ValueOutOfRange);
            }
        };
        let raw_id = reader.read_u64_le()?;
        let net_id = NetworkEntityId::new(raw_id).ok_or(DecodeError::ValueOutOfRange)?;
        let spawn_incarnation = reader.read_u32_le()?;
        let spawn_gen = reader.read_u64_le()?;
        if spawn_gen == 0 {
            out.clear();
            return Err(DecodeError::ValueOutOfRange);
        }
        out.push((
            is_spawn,
            EntityKey::new(net_id, spawn_incarnation),
            spawn_gen,
        ));
    }
    Ok(())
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
    let mut reader = ByteReader::at(bytes, 2)?;
    for _ in 0..count {
        let tick = CompletedTick(reader.read_u64_le()?);
        let len = usize::from(reader.read_u16_le()?);
        if len > MAX_CLIENT_INPUT_PAYLOAD_BYTES {
            out.clear();
            return Err(DecodeError::BudgetExceeded);
        }
        let start = bytes.len() - reader.remaining();
        if reader.read_bytes(len).is_err() {
            out.clear();
            return Err(DecodeError::UnexpectedEof);
        }
        out.push((tick, start, bytes.len() - reader.remaining()));
    }
    if reader.finish().is_err() {
        out.clear();
        return Err(DecodeError::TrailingData);
    }
    Ok(())
}

/// Write the same ACK body into a standalone packet or the prefix of a state datagram.
pub(super) fn encode_server_input_ack(
    out: &mut [u8; SERVER_INPUT_ACK_BYTES],
    tag: u8,
    simulation_tick: CompletedTick,
    feedback_seq: u64,
    (contiguous, bitmap, clock_error): (Option<CompletedTick>, u64, i16),
) {
    let [wire_tag, has_contig, body @ ..] = out;
    *wire_tag = tag;
    *has_contig = u8::from(contiguous.is_some());
    let (tick, rest) = body.split_at_mut(8);
    let (bits, suffix) = rest.split_at_mut(8);
    let (error, rest) = suffix.split_at_mut(2);
    let (simulation, seq) = rest.split_at_mut(8);
    seq.copy_from_slice(&feedback_seq.to_le_bytes());
    simulation.copy_from_slice(&simulation_tick.get().to_le_bytes());
    tick.copy_from_slice(&contiguous.map_or(0, CompletedTick::get).to_le_bytes());
    bits.copy_from_slice(&bitmap.to_le_bytes());
    error.copy_from_slice(&clock_error.to_le_bytes());
}

/// The caller has already matched the Lane 0 tag.
pub(super) fn decode_server_input_ack_body(
    bytes: &[u8],
) -> Result<(Option<CompletedTick>, u64, i16, CompletedTick, u64), DecodeError> {
    if bytes.len() != SERVER_INPUT_ACK_BYTES - 1 {
        return Err(DecodeError::UnexpectedEof);
    }
    let mut reader = ByteReader::new(bytes);
    let has_contig = reader.read_u8()?;
    let raw_contig = reader.read_u64_le()?;
    let contig = match has_contig {
        0 if raw_contig == 0 => None,
        1 => Some(CompletedTick(raw_contig)),
        _ => return Err(DecodeError::ValueOutOfRange),
    };
    let selective_bitmap = reader.read_u64_le()?;
    let clock_error_milli = reader.read_u16_le()? as i16;
    Ok((
        contig,
        selective_bitmap,
        clock_error_milli,
        CompletedTick(reader.read_u64_le()?),
        reader.read_u64_le()?,
    ))
}

pub(super) fn gameplay_message(event: &GameplayEvent) -> OutboundMessage {
    let mut bytes = alloc::vec![super::WIRE_TAG_GAMEPLAY_EVENT];
    bytes.extend(event.event_id.to_le_bytes());
    bytes.extend(event.tick.get().to_le_bytes());
    match event.dependency {
        DeliveryDependency::Immediate => bytes.push(0),
        DeliveryDependency::AfterSpawn(e) => {
            bytes.push(1);
            bytes.extend(e.network_id.get().to_le_bytes());
            bytes.extend(e.spawn_incarnation.to_le_bytes());
            bytes.extend(event.spawn_gen.to_le_bytes());
        }
        DeliveryDependency::AtStructuralEpoch { scope, epoch } => {
            bytes.push(2);
            bytes.extend(scope.0.to_le_bytes());
            bytes.extend(epoch.to_le_bytes());
        }
    }
    bytes.extend_from_slice(&event.payload);
    OutboundMessage {
        lane: Lane::ReliableOrderedGameplay,
        payload: bytes.into(),
        deadline: None,
    }
}
pub(super) fn decode_gameplay(payload: &crate::Payload) -> Result<GameplayEvent, DecodeError> {
    let mut r = ByteReader::at(payload, 1)?;
    let event_id = r.read_u16_le()?;
    let tick = CompletedTick(r.read_u64_le()?);
    let dependency = match r.read_u8()? {
        0 => DeliveryDependency::Immediate,
        1 => DeliveryDependency::AfterSpawn(
            EntityKey::try_from_raw(r.read_u64_le()?, r.read_u32_le()?)
                .ok_or(DecodeError::ValueOutOfRange)?,
        ),
        2 => DeliveryDependency::AtStructuralEpoch {
            scope: ScopeId(r.read_u32_le()?),
            epoch: r.read_u32_le()?,
        },
        _ => return Err(DecodeError::ValueOutOfRange),
    };
    let spawn_gen = if matches!(dependency, DeliveryDependency::AfterSpawn(_)) {
        r.read_u64_le()?
    } else {
        0
    };
    let payload = payload
        .try_slice(payload.len() - r.remaining()..payload.len())
        .ok_or(DecodeError::UnexpectedEof)?;
    Ok(GameplayEvent {
        spawn_gen,
        event_id,
        tick,
        dependency,
        payload,
    })
}
