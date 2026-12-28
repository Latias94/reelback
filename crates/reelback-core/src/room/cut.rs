//! View-filtered full component records. Lengths count bytes including zero bit padding.
use super::{
    ConfirmationCutEntry, WIRE_TAG_CONFIRMATION_CUT,
    wire::{read_u16_le, read_u32_le, read_u64_le},
};
use crate::{
    CompletedTick, ConfirmationCutPart, EntityKey, ReplicationError, ScopeId, ShadowTable,
};
use alloc::{vec, vec::Vec};
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentId, DecodeError, EncodeError, SchemaTable,
    StateEncoding, ViewMask, decode_component, encode_component_full,
};

const HEADER: usize = 25;
const RECORD: usize = 23;

pub(super) struct CutEncodeMeta {
    pub scope: ScopeId,
    pub tick: CompletedTick,
    pub epoch: u32,
    pub cut_gen: u32,
}

pub(super) fn encode_parts(
    schemas: &SchemaTable,
    shadow: &ShadowTable,
    mtu: usize,
    meta: CutEncodeMeta,
    entries: &[(EntityKey, ComponentId, ViewMask)],
) -> Result<Vec<Vec<u8>>, ReplicationError> {
    let CutEncodeMeta {
        scope,
        tick,
        epoch,
        cut_gen,
    } = meta;
    if cut_gen == 0 {
        return Err(EncodeError::ValueOutOfRange.into());
    }
    if mtu < HEADER {
        return Err(EncodeError::BufferFull.into());
    }
    let mut header = vec![WIRE_TAG_CONFIRMATION_CUT];
    header.extend_from_slice(&scope.0.to_le_bytes());
    header.extend_from_slice(&tick.get().to_le_bytes());
    header.extend_from_slice(&epoch.to_le_bytes());
    header.extend_from_slice(&cut_gen.to_le_bytes());
    header.resize(HEADER, 0);
    let mut parts = Vec::new();
    let mut packet = header.clone();
    let mut count = 0u16;
    let mut encoded = Vec::new();
    let mut part_count = 1;
    for &(entity, component, view) in entries {
        if !view.is_valid() {
            return Err(EncodeError::InvalidSchema.into());
        }
        let schema = schemas
            .get(component)
            .ok_or(ReplicationError::UnknownSchema(component))?;
        let (_, _, words) = shadow.resolve_for_tick(entity, component, tick, None)?;
        encoded.resize((schema.max_full_bits() as usize).div_ceil(8), 0);
        let mut writer = BitWriter::new(&mut encoded);
        encode_component_full(schema, words, view, &mut writer)?;
        let len = writer.finish()?;
        let size = u16::try_from(len).map_err(|_| EncodeError::BufferFull)?;
        if HEADER + RECORD + len > mtu {
            return Err(EncodeError::BufferFull.into());
        }
        if count == u16::MAX || RECORD + len > mtu - packet.len() {
            // Continue counting oversized cuts without retaining more than 64 packets.
            if part_count <= 64 {
                parts.push((packet, count));
            }
            packet = header.clone();
            part_count += 1;
            count = 0;
        }
        packet.extend_from_slice(&entity.network_id.get().to_le_bytes());
        packet.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
        packet.extend_from_slice(&component.0.to_le_bytes());
        packet.push(view.0);
        packet.extend_from_slice(&size.to_le_bytes());
        packet.extend_from_slice(encoded.get(..len).ok_or(EncodeError::BufferFull)?);
        count += 1;
    }
    if part_count > 64 {
        return Err(ReplicationError::BatchTooLarge { actual: part_count });
    }
    parts.push((packet, count));
    parts
        .into_iter()
        .enumerate()
        .map(|(index, (mut packet, count))| {
            let tail = packet.get_mut(21..HEADER).ok_or(EncodeError::BufferFull)?;
            let [lo, hi] = count.to_le_bytes();
            tail.copy_from_slice(&[index as u8, part_count as u8, lo, hi]);
            Ok(packet)
        })
        .collect()
}

pub(super) fn decode_header(
    bytes: &[u8],
    budget: &mut BudgetTracker,
) -> Result<(ConfirmationCutPart, u32), DecodeError> {
    budget.check_datagram_len(bytes.len())?;
    budget.charge_message()?;
    let cut_gen = read_u32_le(bytes, 17)?;
    if cut_gen == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    let part_index = *bytes.get(21).ok_or(DecodeError::UnexpectedEof)?;
    let expected_parts = *bytes.get(22).ok_or(DecodeError::UnexpectedEof)?;
    if expected_parts == 0 || expected_parts > 64 || part_index >= expected_parts {
        return Err(DecodeError::ValueOutOfRange);
    }
    let count = read_u16_le(bytes, 23)?;
    if count > budget.budget().max_records_per_packet {
        return Err(DecodeError::BudgetExceeded);
    }
    Ok((
        ConfirmationCutPart {
            scope: ScopeId(read_u32_le(bytes, 1)?),
            tick: CompletedTick(read_u64_le(bytes, 5)?),
            required_structural_epoch: read_u32_le(bytes, 13)?,
            part_index,
            expected_parts,
        },
        cut_gen,
    ))
}

/// Charge both wire bytes and expanded projections so sparse views cannot evade the cap.
pub(super) fn measure_entries(bytes: &[u8], schemas: &SchemaTable) -> Result<usize, DecodeError> {
    let mut charge = bytes.len();
    visit_entries(bytes, schemas, |_, _, _, schema, _| {
        charge = charge.saturating_add(
            size_of::<ConfirmationCutEntry>() + schema.word_count() * size_of::<u32>(),
        );
        Ok(())
    })?;
    Ok(charge)
}

fn visit_entries(
    bytes: &[u8],
    schemas: &SchemaTable,
    mut visit: impl FnMut(
        EntityKey,
        ComponentId,
        ViewMask,
        &reelback_wire::ComponentSchema,
        &[u8],
    ) -> Result<(), DecodeError>,
) -> Result<(), DecodeError> {
    let count = usize::from(read_u16_le(bytes, 23)?);
    let mut rest = bytes.get(HEADER..).ok_or(DecodeError::UnexpectedEof)?;
    if count > rest.len() / RECORD {
        return Err(DecodeError::UnexpectedEof);
    }
    for _ in 0..count {
        let (prefix, tail) = rest
            .split_at_checked(RECORD)
            .ok_or(DecodeError::UnexpectedEof)?;
        let entity = EntityKey::try_from_raw(read_u64_le(prefix, 0)?, read_u32_le(prefix, 8)?)
            .ok_or(DecodeError::ValueOutOfRange)?;
        let component = ComponentId(read_u64_le(prefix, 12)?);
        let view = ViewMask::from_bits(*prefix.get(20).ok_or(DecodeError::UnexpectedEof)?)
            .ok_or(DecodeError::ValueOutOfRange)?;
        let len = usize::from(read_u16_le(prefix, 21)?);
        let (data, next) = tail
            .split_at_checked(len)
            .ok_or(DecodeError::UnexpectedEof)?;
        let schema = schemas.get(component).ok_or(DecodeError::SchemaMismatch)?;
        visit(entity, component, view, schema, data)?;
        rest = next;
    }
    if !rest.is_empty() {
        return Err(DecodeError::TrailingData);
    }
    Ok(())
}

pub(super) fn decode_entries(
    bytes: &[u8],
    schemas: &SchemaTable,
    budget: &mut BudgetTracker,
) -> Result<Vec<ConfirmationCutEntry>, DecodeError> {
    let mut entries = Vec::with_capacity(usize::from(read_u16_le(bytes, 23)?));
    visit_entries(bytes, schemas, |entity, component, view, schema, data| {
        let mut words = vec![0; schema.word_count()];
        let mut reader = BitReader::new(data);
        // The wire codec charges one record and all visible fields to this shared budget.
        if decode_component(schema, None, view, &mut reader, budget, &mut words)?
            != StateEncoding::Full
        {
            return Err(DecodeError::SchemaMismatch);
        }
        reader.finish()?;
        entries.push(ConfirmationCutEntry {
            entity,
            component,
            view,
            words,
        });
        Ok(())
    })?;
    Ok(entries)
}
