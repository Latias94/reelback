use super::profile::RecordCosts;
use super::*;
use crate::{
    BitReader, BitWriter, BudgetTracker,
    bits::{mask_u64, varint_u64_bits, zigzag_encode_i64},
    quant::*,
};

/// Fields outside the materialized mask must not be applied or used as a baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedComponent {
    /// Encoding observed in the record header.
    pub encoding: StateEncoding,
    /// Schema field bits available in the destination.
    pub materialized_mask: u64,
}

impl ComponentSchema {
    /// Write the complete visible projection without a baseline.
    pub fn encode_full(
        &self,
        words: ValidatedWords<'_>,
        observer_view: ViewMask,
        writer: &mut BitWriter<'_>,
        stats: Option<&mut FieldBitStats>,
    ) -> Result<(), EncodeError> {
        let visible = self.fields_for_view(observer_view);
        let current = words.checked(self, visible)?;
        writer.write_bool(false)?;
        self.write_fields(current, None, visible, writer, stats, 1)
    }

    /// Returns zero without touching the writer or statistics for an unchanged projection.
    pub fn encode_delta(
        &self,
        base: ValidatedWords<'_>,
        current: ValidatedWords<'_>,
        observer_view: ViewMask,
        acked_view: ViewMask,
        writer: &mut BitWriter<'_>,
        stats: Option<&mut FieldBitStats>,
    ) -> Result<u64, EncodeError> {
        let visible = self.fields_for_view(observer_view);
        let base = base.checked(self, visible & self.fields_for_view(acked_view))?;
        let current = current.checked(self, visible)?;
        let (dirty, absolute) =
            diff_component_words(self, base, current, observer_view, acked_view)?;
        if dirty == 0 {
            return Ok(0);
        }
        let count = visible.count_ones() as u8;
        if count == 64 {
            writer.write_bool(true)?;
            writer.write_bits_u64(dirty, 64)?;
        } else if visible == mask_u64(count) {
            writer.write_bits_u64(1 | (dirty << 1), count + 1)?;
        } else {
            let mut rem = visible;
            let mut header = 1u64;
            for shift in 1..=count {
                header |= ((dirty >> rem.trailing_zeros()) & 1) << shift;
                rem &= rem - 1;
            }
            writer.write_bits_u64(header, count + 1)?;
        }
        self.write_fields(
            current,
            Some((base, absolute)),
            dirty,
            writer,
            stats,
            u64::from(count) + 1,
        )?;
        Ok(dirty)
    }

    #[inline]
    fn write_fields(
        &self,
        current: &[u32],
        delta: Option<(&[u32], u64)>,
        mut fields: u64,
        writer: &mut BitWriter<'_>,
        stats: Option<&mut FieldBitStats>,
        header: u64,
    ) -> Result<(), EncodeError> {
        let mut costs = stats.as_ref().map(|_| RecordCosts::new());
        while fields != 0 {
            let idx = fields.trailing_zeros() as usize;
            fields &= fields - 1;
            let field = self.fields.get(idx).ok_or(EncodeError::InvalidSchema)?;
            if delta.is_none() && !self.present(field, current) {
                continue;
            }
            let off = self
                .field_word_offset(idx)
                .ok_or(EncodeError::InvalidSchema)?;
            let width = self.field_width(idx);
            let start = writer.bits_written();
            if let Some((base, absolute)) = delta
                && field.kind.supports_residual()
            {
                if absolute & (1 << idx) != 0 {
                    writer.write_bool(true)?;
                    write_field_full(field, width, current, off, writer)?;
                } else {
                    write_field_residual(field, width, base, current, off, writer)?;
                }
            } else {
                write_field_full(field, width, current, off, writer)?;
            }
            if let Some(costs) = &mut costs {
                costs.field(idx, writer.bits_written() - start);
            }
        }
        if let Some((costs, stats)) = costs.zip(stats) {
            costs.commit(stats, header);
        }
        Ok(())
    }

    /// Consume one complete record even if its baseline is missing. Absolute fields
    /// are always checked. Only materialized fields may be inherited or applied.
    pub fn decode_into(
        &self,
        baseline: Option<(&[u32], u64)>,
        view: ViewMask,
        reader: &mut BitReader<'_>,
        budget: &mut BudgetTracker,
        out: &mut [u32],
    ) -> Result<DecodedComponent, DecodeError> {
        if out.len() != self.word_count() {
            return Err(DecodeError::WordCountMismatch);
        }
        budget.charge_record()?;
        let delta = reader.read_bool()?;
        let mut visible = self.fields_for_view(view);
        let (base, available) = baseline.unwrap_or_default();
        if delta && baseline.is_some() && base.len() != out.len() {
            return Err(DecodeError::WordCountMismatch);
        }
        let mut compact = if delta && visible != 0 {
            reader.read_bits_u64(visible.count_ones() as u8)?
        } else {
            0
        };
        budget.charge_work(if delta {
            compact.count_ones()
        } else {
            visible.count_ones()
        })?;
        out.fill(0);
        let mut materialized = 0u64;
        while visible != 0 {
            let idx = visible.trailing_zeros() as usize;
            visible &= visible - 1;
            let bit = 1u64 << idx;
            let changed = !delta || compact & 1 != 0;
            compact >>= 1;
            let field = self.fields.get(idx).ok_or(DecodeError::SchemaMismatch)?;
            let off = self
                .field_word_offset(idx)
                .ok_or(DecodeError::SchemaMismatch)?;
            let mut known = true;
            let mut inherited = available & bit != 0;
            if let Some(flag) = field.optional_presence_field {
                known = materialized & (1 << flag) != 0;
                if known && !self.present(field, out) {
                    if delta && changed {
                        return Err(DecodeError::ValueOutOfRange);
                    }
                    materialized |= bit;
                    continue;
                }
                inherited &= available & (1 << flag) != 0 && self.present(field, base);
            }
            if !changed {
                if !inherited || !known {
                    continue;
                }
                let range = off..off + usize::from(field.kind.word_count());
                out.get_mut(range.clone())
                    .ok_or(DecodeError::WordCountMismatch)?
                    .copy_from_slice(base.get(range).ok_or(DecodeError::WordCountMismatch)?);
            } else if delta && field.kind.supports_residual() && !reader.read_bool()? {
                let difference = read_residual_delta(field, reader)?;
                if !inherited || !known {
                    continue;
                }
                apply_residual(field, base, difference, out, off)?;
            } else if known {
                read_field_full(field, self.field_width(idx), reader, out, off)?;
            } else {
                // A missing presence flag prevents materialization. Still validate
                // the absolute payload, without putting it in an absent shadow.
                read_field_full(field, self.field_width(idx), reader, &mut [0; 2], 0)?;
                continue;
            }
            materialized |= bit;
        }
        Ok(DecodedComponent {
            encoding: if delta {
                StateEncoding::Delta
            } else {
                StateEncoding::Full
            },
            materialized_mask: materialized,
        })
    }
}

#[inline(always)]
fn write_field_full(
    field: &FieldDesc,
    width: u8,
    words: &[u32],
    off: usize,
    writer: &mut BitWriter<'_>,
) -> Result<(), EncodeError> {
    let w0 = *words.get(off).ok_or(EncodeError::WordCountMismatch)?;
    match field.kind {
        FieldKind::Bool => writer.write_bool(w0 != 0),
        FieldKind::EnumU32 { .. } | FieldKind::BoundedU32 { .. } | FieldKind::BoundedI32 { .. } => {
            if width == 0 {
                Ok(())
            } else {
                writer.write_bits(w0, width)
            }
        }
        FieldKind::UnitI16 => writer.write_bits(w0 & 0xffff, 16),
        FieldKind::Quat32 | FieldKind::SimF32 => writer.write_bits(w0, 32),
        FieldKind::Quat62 => {
            let w1 = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let packed = u64::from(w0) | (u64::from(w1) << 32);
            writer.write_bits_u64(packed, 62)
        }
        FieldKind::DyadicI64(cfg) => {
            let w1 = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let q_abs = (u64::from(w0) | (u64::from(w1) << 32)) as i64;
            let coord = split_cell_validated(q_abs, cfg)?;
            let cell_offset = coord.cell.abs_diff(cfg.cell_min);
            let total_bits = width + cfg.cell_bits;
            let packed = u64::from(cell_offset) | (u64::from(coord.local) << width);
            if total_bits <= 32 {
                writer.write_bits(packed as u32, total_bits)
            } else {
                writer.write_bits_u64(packed, total_bits)
            }
        }
        FieldKind::EntityRef => {
            let w1 = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let id = u64::from(w0) | (u64::from(w1) << 32);
            writer.write_bits_u64(id, 64)
        }
        FieldKind::InternedId { bits } => writer.write_bits(w0, bits),
    }
}

#[inline(always)]
fn read_field_full(
    field: &FieldDesc,
    width: u8,
    reader: &mut BitReader<'_>,
    out_words: &mut [u32],
    off: usize,
) -> Result<(), DecodeError> {
    match field.kind {
        FieldKind::Bool => {
            let b = reader.read_bool()?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = u32::from(b);
            Ok(())
        }
        FieldKind::EnumU32 { .. } | FieldKind::BoundedU32 { .. } | FieldKind::BoundedI32 { .. } => {
            let span = field.kind.code_max();
            let offset = if width == 0 {
                0
            } else {
                let raw = reader.read_bits(width)?;
                if raw > span {
                    return Err(DecodeError::ValueOutOfRange);
                }
                raw
            };
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = offset;
            Ok(())
        }
        FieldKind::UnitI16 => {
            let raw = reader.read_bits(16)? as u16;
            let _ = validate_unit_i16(raw as i16)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = u32::from(raw);
            Ok(())
        }
        FieldKind::Quat32 => {
            let raw = reader.read_bits(32)?;
            let valid = validate_quat_smallest_three_u32(raw)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = valid;
            Ok(())
        }
        FieldKind::Quat62 => {
            let raw = reader.read_bits_u64(62)?;
            let valid = validate_quat_smallest_three_u64(raw)?;
            let lo = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *lo = valid as u32;
            let hi = out_words
                .get_mut(off + 1)
                .ok_or(DecodeError::WordCountMismatch)?;
            *hi = (valid >> 32) as u32;
            Ok(())
        }
        FieldKind::DyadicI64(cfg) => {
            let total_bits = width + cfg.cell_bits;
            let raw = if total_bits <= 32 {
                u64::from(reader.read_bits(total_bits)?)
            } else {
                reader.read_bits_u64(total_bits)?
            };
            let cell_offset = if width == 0 {
                0u32
            } else {
                (raw & mask_u64(width)) as u32
            };
            if cell_offset > cfg.cell_max.abs_diff(cfg.cell_min) {
                return Err(DecodeError::ValueOutOfRange);
            }
            let local = (raw >> width) as u32;
            let cell = cfg.cell_min.wrapping_add_unsigned(cell_offset);
            let q_abs = ((i64::from(cell) << cfg.cell_bits) | i64::from(local)) as u64;
            let lo = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *lo = q_abs as u32;
            let hi = out_words
                .get_mut(off + 1)
                .ok_or(DecodeError::WordCountMismatch)?;
            *hi = (q_abs >> 32) as u32;
            Ok(())
        }
        FieldKind::SimF32 => {
            let raw = reader.read_bits(32)?;
            let _ = decode_sim_f32(raw)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = raw;
            Ok(())
        }
        FieldKind::EntityRef => {
            let id = reader.read_bits_u64(64)?;
            let lo = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *lo = id as u32;
            let hi = out_words
                .get_mut(off + 1)
                .ok_or(DecodeError::WordCountMismatch)?;
            *hi = (id >> 32) as u32;
            Ok(())
        }
        FieldKind::InternedId { bits } => {
            let val = reader.read_bits(bits)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = val;
            Ok(())
        }
    }
}

#[inline(always)]
fn signed_delta_for_field(
    field: &FieldDesc,
    base: &[u32],
    current: &[u32],
    off: usize,
) -> Result<i64, EncodeError> {
    let b0 = *base.get(off).ok_or(EncodeError::WordCountMismatch)?;
    let c0 = *current.get(off).ok_or(EncodeError::WordCountMismatch)?;
    match field.kind {
        FieldKind::EnumU32 { .. } | FieldKind::BoundedU32 { .. } | FieldKind::BoundedI32 { .. } => {
            Ok(i64::from(c0) - i64::from(b0))
        }
        FieldKind::UnitI16 => {
            let bv = i64::from((b0 as u16) as i16);
            let cv = i64::from((c0 as u16) as i16);
            Ok(cv - bv)
        }
        FieldKind::DyadicI64(_) => {
            let b1 = *base.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let c1 = *current.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let bq = (u64::from(b0) | (u64::from(b1) << 32)) as i64;
            let cq = (u64::from(c0) | (u64::from(c1) << 32)) as i64;
            dyadic_residual(bq, cq).ok_or(EncodeError::ValueOutOfRange)
        }
        _ => Err(EncodeError::InvalidSchema),
    }
}

#[inline(always)]
fn small_residual_bounds(bits: u8) -> (i64, i64) {
    let min = -(1i64 << (bits - 1));
    let max = (1i64 << (bits - 1)) - 1;
    (min, max)
}

#[inline(always)]
fn write_field_residual(
    field: &FieldDesc,
    width: u8,
    base: &[u32],
    current: &[u32],
    off: usize,
    writer: &mut BitWriter<'_>,
) -> Result<(), EncodeError> {
    let delta = signed_delta_for_field(field, base, current, off)?;
    if field.residual_bits != 0 {
        let (rmin, rmax) = small_residual_bounds(field.residual_bits);
        if u32::from(field.residual_bits) < field.kind.full_bits() && delta >= rmin && delta <= rmax
        {
            // Fused 1-bit `0` selector + `residual_bits` payload (`<= 25` bits) in one write.
            let mask = (1u32 << field.residual_bits) - 1;
            let payload = ((delta as i32 as u32) & mask) << 1;
            return writer.write_bits(payload, field.residual_bits + 1);
        }
        writer.write_bool(true)?; // 1 = absolute fallback
        return write_field_full(field, width, current, off, writer);
    }
    if varint_u64_bits(zigzag_encode_i64(delta)) < field.kind.full_bits() as usize {
        writer.write_bool(false)?;
        writer.write_zigzag_i64(delta, u64::MAX)
    } else {
        writer.write_bool(true)?;
        write_field_full(field, width, current, off, writer)
    }
}

#[inline(always)]
fn read_residual_delta(field: &FieldDesc, reader: &mut BitReader<'_>) -> Result<i64, DecodeError> {
    if field.residual_bits == 0 {
        return reader.read_zigzag_i64(u64::MAX);
    }
    let raw = reader.read_bits(field.residual_bits)?;
    let shift = 32 - u32::from(field.residual_bits);
    Ok(i64::from(((raw << shift) as i32) >> shift))
}

#[inline(always)]
fn apply_residual(
    field: &FieldDesc,
    base: &[u32],
    delta: i64,
    out_words: &mut [u32],
    off: usize,
) -> Result<(), DecodeError> {
    let b0 = *base.get(off).ok_or(DecodeError::WordCountMismatch)?;
    match field.kind {
        FieldKind::EnumU32 { .. } | FieldKind::BoundedU32 { .. } | FieldKind::BoundedI32 { .. } => {
            let span = field.kind.code_max();
            let next = i64::from(b0)
                .checked_add(delta)
                .ok_or(DecodeError::ValueOutOfRange)?;
            if next < 0 || next > i64::from(span) {
                return Err(DecodeError::ValueOutOfRange);
            }
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = next as u32;
            Ok(())
        }
        FieldKind::UnitI16 => {
            let bv = i64::from((b0 as u16) as i16);
            let next = bv.checked_add(delta).ok_or(DecodeError::ValueOutOfRange)?;
            let code = i16::try_from(next).map_err(|_| DecodeError::ValueOutOfRange)?;
            let valid = validate_unit_i16(code)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = u32::from(valid as u16);
            Ok(())
        }
        FieldKind::DyadicI64(cfg) => {
            let b1 = *base.get(off + 1).ok_or(DecodeError::WordCountMismatch)?;
            let bq = (u64::from(b0) | (u64::from(b1) << 32)) as i64;
            let next = bq.checked_add(delta).ok_or(DecodeError::ValueOutOfRange)?;
            // Enforce configured global cell bounds after applying unwrapped residual (zero idiv).
            if !dyadic_in_bounds_validated(next, cfg) {
                return Err(DecodeError::ValueOutOfRange);
            }
            let raw = next as u64;
            let lo = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *lo = raw as u32;
            let hi = out_words
                .get_mut(off + 1)
                .ok_or(DecodeError::WordCountMismatch)?;
            *hi = (raw >> 32) as u32;
            Ok(())
        }
        _ => Err(DecodeError::SchemaMismatch),
    }
}
