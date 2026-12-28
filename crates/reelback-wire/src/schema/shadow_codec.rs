//! Checked scalar accessors shared by generated and handwritten shadows.
use crate::{DecodeError, DyadicAxisConfig, EncodeError, quant};

#[inline(always)]
fn put(words: &mut [u32], off: usize, value: u32) -> Result<(), EncodeError> {
    *words.get_mut(off).ok_or(EncodeError::WordCountMismatch)? = value;
    Ok(())
}

#[inline(always)]
fn get(words: &[u32], off: usize) -> Result<u32, DecodeError> {
    words
        .get(off)
        .copied()
        .ok_or(DecodeError::WordCountMismatch)
}

/// Store a checked `entity_ref` value at the given word offset.
#[inline(always)]
pub fn encode_entity_ref(words: &mut [u32], off: usize, value: u64) -> Result<(), EncodeError> {
    let dst = words
        .get_mut(off..off.saturating_add(2))
        .ok_or(EncodeError::WordCountMismatch)?;
    dst.copy_from_slice(&super::i64_to_words(value as i64));
    Ok(())
}

/// Read a checked `entity_ref` value at the given word offset.
#[inline(always)]
pub fn decode_entity_ref(words: &[u32], off: usize) -> Result<u64, DecodeError> {
    Ok(super::words_to_i64(get(words, off)?, get(words, off.saturating_add(1))?) as u64)
}

/// Store a checked `bool` value at the given word offset.
#[inline(always)]
pub fn encode_bool(words: &mut [u32], off: usize, value: bool) -> Result<(), EncodeError> {
    put(words, off, u32::from(value))
}

/// Read a checked `bool` value at the given word offset.
#[inline(always)]
pub fn decode_bool(words: &[u32], off: usize) -> Result<bool, DecodeError> {
    match get(words, off)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DecodeError::ValueOutOfRange),
    }
}

/// Store a checked `bounded_u32` value at the given word offset.
#[inline(always)]
pub fn encode_bounded_u32(
    words: &mut [u32],
    off: usize,
    value: u32,
    min: u32,
    max: u32,
) -> Result<(), EncodeError> {
    if !(min..=max).contains(&value) {
        return Err(EncodeError::ValueOutOfRange);
    }
    put(words, off, value - min)
}

/// Read a checked `bounded_u32` value at the given word offset.
#[inline(always)]
pub fn decode_bounded_u32(
    words: &[u32],
    off: usize,
    min: u32,
    max: u32,
) -> Result<u32, DecodeError> {
    min.checked_add(get(words, off)?)
        .filter(|&v| v <= max)
        .ok_or(DecodeError::ValueOutOfRange)
}

/// Store a checked `bounded_i32` value at the given word offset.
#[inline(always)]
pub fn encode_bounded_i32(
    words: &mut [u32],
    off: usize,
    value: i32,
    min: i32,
    max: i32,
) -> Result<(), EncodeError> {
    if !(min..=max).contains(&value) {
        return Err(EncodeError::ValueOutOfRange);
    }
    put(words, off, value.abs_diff(min))
}

/// Read a checked `bounded_i32` value at the given word offset.
#[inline(always)]
pub fn decode_bounded_i32(
    words: &[u32],
    off: usize,
    min: i32,
    max: i32,
) -> Result<i32, DecodeError> {
    min.checked_add_unsigned(get(words, off)?)
        .filter(|&v| v <= max)
        .ok_or(DecodeError::ValueOutOfRange)
}

/// Store a checked `unit_i16` value at the given word offset.
#[inline(always)]
pub fn encode_unit_i16(words: &mut [u32], off: usize, value: i16) -> Result<(), EncodeError> {
    quant::validate_unit_i16(value).map_err(|_| EncodeError::InvalidQuantizedState)?;
    put(words, off, u32::from(value as u16))
}

/// Read a checked `unit_i16` value at the given word offset.
#[inline(always)]
pub fn decode_unit_i16(words: &[u32], off: usize) -> Result<i16, DecodeError> {
    quant::validate_unit_i16(
        u16::try_from(get(words, off)?).map_err(|_| DecodeError::ValueOutOfRange)? as i16,
    )
}

/// Store a checked `quat32` value at the given word offset.
#[inline(always)]
pub fn encode_quat32(words: &mut [u32], off: usize, value: u32) -> Result<(), EncodeError> {
    quant::validate_quat_smallest_three_u32(value)
        .map_err(|_| EncodeError::InvalidQuantizedState)?;
    put(words, off, value)
}

/// Read a checked `quat32` value at the given word offset.
#[inline(always)]
pub fn decode_quat32(words: &[u32], off: usize) -> Result<u32, DecodeError> {
    quant::validate_quat_smallest_three_u32(get(words, off)?)
}

/// Store a checked `quat62` value at the given word offset.
#[inline(always)]
pub fn encode_quat62(words: &mut [u32], off: usize, value: u64) -> Result<(), EncodeError> {
    quant::validate_quat_smallest_three_u64(value)
        .map_err(|_| EncodeError::InvalidQuantizedState)?;
    encode_entity_ref(words, off, value)
}

/// Read a checked `quat62` value at the given word offset.
#[inline(always)]
pub fn decode_quat62(words: &[u32], off: usize) -> Result<u64, DecodeError> {
    quant::validate_quat_smallest_three_u64(decode_entity_ref(words, off)?)
}

/// Store a checked `sim_f32` value at the given word offset.
#[inline(always)]
pub fn encode_sim_f32(words: &mut [u32], off: usize, value: f32) -> Result<(), EncodeError> {
    put(words, off, quant::encode_sim_f32(value)?)
}

/// Read a checked `sim_f32` value at the given word offset.
#[inline(always)]
pub fn decode_sim_f32(words: &[u32], off: usize) -> Result<f32, DecodeError> {
    quant::decode_sim_f32(get(words, off)?)
}

/// Store a checked `dyadic_i64` value at the given word offset.
#[inline(always)]
pub fn encode_dyadic_i64(
    words: &mut [u32],
    off: usize,
    value: i64,
    cfg: DyadicAxisConfig,
) -> Result<(), EncodeError> {
    quant::split_cell(value, cfg)?;
    encode_entity_ref(words, off, value as u64)
}

/// Read a checked `dyadic_i64` value at the given word offset.
#[inline(always)]
pub fn decode_dyadic_i64(
    words: &[u32],
    off: usize,
    cfg: DyadicAxisConfig,
) -> Result<i64, DecodeError> {
    let value = decode_entity_ref(words, off)? as i64;
    quant::split_cell(value, cfg).map_err(|_| DecodeError::ValueOutOfRange)?;
    Ok(value)
}

/// Store a checked `interned_id` value at the given word offset.
#[inline(always)]
pub fn encode_interned_id(
    words: &mut [u32],
    off: usize,
    value: u32,
    bits: u8,
) -> Result<(), EncodeError> {
    if !(1..=32).contains(&bits) {
        return Err(EncodeError::InvalidBitWidth);
    }
    encode_bounded_u32(words, off, value, 0, crate::bits::mask_u64(bits) as u32)
}

/// Read a checked `interned_id` value at the given word offset.
#[inline(always)]
pub fn decode_interned_id(words: &[u32], off: usize, bits: u8) -> Result<u32, DecodeError> {
    if !(1..=32).contains(&bits) {
        return Err(DecodeError::InvalidBitWidth);
    }
    decode_bounded_u32(words, off, 0, crate::bits::mask_u64(bits) as u32)
}

/// Store a checked `enum_u32` value at the given word offset.
#[inline(always)]
pub fn encode_enum_u32(
    words: &mut [u32],
    off: usize,
    value: u32,
    max: u32,
) -> Result<(), EncodeError> {
    encode_bounded_u32(words, off, value, 0, max)
}

/// Read a checked `enum_u32` value at the given word offset.
#[inline(always)]
pub fn decode_enum_u32(words: &[u32], off: usize, max: u32) -> Result<u32, DecodeError> {
    decode_bounded_u32(words, off, 0, max)
}
