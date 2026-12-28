//! Deterministic float wire gates, smallest-three quaternion sphere validation,
//! and canonical global dyadic fixed-point `CellPosition` coordinates (ADR-0002).

use crate::error::{DecodeError, EncodeError};

/// Matches `verim::math::SUBNORMAL_FLUSH_THRESHOLD` (`1e-20`) so wire raw floats satisfy
/// cross-ISA determinism before entering simulation.
pub const SUBNORMAL_FLUSH_THRESHOLD_F32: f32 = 1.0e-20;

const SUBNORMAL_FLUSH_BITS: u32 = SUBNORMAL_FLUSH_THRESHOLD_F32.to_bits();

/// Maximum safe `frac_bits` for dyadic `i64` quantization matching `verim`.
pub const MAX_DYADIC_FRAC_BITS: u8 = 24;

/// Maximum cell subdivision bits (`local in [0, 1 << cell_bits)`).
pub const MAX_CELL_BITS: u8 = 30;

/// Maximum exact integer magnitude representable in IEEE-754 `f64` significand (`2^53`).
const MAX_EXACT_F64_INT: i64 = 1i64 << 53;

/// Validates and canonicalizes a simulation `f32` for wire encoding.
///
/// Rejects `NaN`, `±Inf`, IEEE subnormals, and tiny normals `0 < |x| < 1e-20`.
/// Canonicalizes `-0.0` to `+0.0`.
#[inline]
pub fn encode_sim_f32(value: f32) -> Result<u32, EncodeError> {
    let bits = value.to_bits();
    let mag = bits & 0x7fff_ffff;
    if mag.wrapping_sub(SUBNORMAL_FLUSH_BITS) < (0x7f80_0000 - SUBNORMAL_FLUSH_BITS) {
        return Ok(bits);
    }
    if mag == 0 {
        return Ok(0);
    }
    if mag >= 0x7f80_0000 {
        return Err(EncodeError::NonFiniteFloat);
    }
    Err(EncodeError::NonCanonicalFloat)
}

/// Validates wire `f32` bits against the deterministic simulation domain.
///
/// Rejects `NaN`, `±Inf`, subnormals, `-0.0`, and tiny normals `0 < |x| < 1e-20`.
#[inline]
pub fn decode_sim_f32(bits: u32) -> Result<f32, DecodeError> {
    let mag = bits & 0x7fff_ffff;
    if mag.wrapping_sub(SUBNORMAL_FLUSH_BITS) < (0x7f80_0000 - SUBNORMAL_FLUSH_BITS) || bits == 0 {
        return Ok(f32::from_bits(bits));
    }
    if mag >= 0x7f80_0000 {
        return Err(DecodeError::NonFiniteFloat);
    }
    Err(DecodeError::NonCanonicalFloat)
}

/// Validates a signed unit-interval `i16` code (`-32767..=32767`), rejecting reserved `i16::MIN`.
#[inline]
pub const fn validate_unit_i16(code: i16) -> Result<i16, DecodeError> {
    if code == i16::MIN {
        return Err(DecodeError::ReservedCode);
    }
    Ok(code)
}

/// Validates a 32-bit smallest-three quaternion wire word (2-bit index + 3 × 10-bit signed codes).
///
/// Rejects reserved `-512` component codes and non-canonical tuples violating the unit-sphere
/// bound `a^2 + b^2 + c^2 <= 2 * 511^2` (exact integer check, zero floating-point drift).
#[inline]
pub const fn validate_quat_smallest_three_u32(packed: u32) -> Result<u32, DecodeError> {
    const MAX_CODE: i32 = 511;
    const MAX_SQ_SUM: i32 = 2 * MAX_CODE * MAX_CODE;
    let a = sign_extend_i32((packed >> 2) & 0x3ff, 10);
    let b = sign_extend_i32((packed >> 12) & 0x3ff, 10);
    let c = sign_extend_i32((packed >> 22) & 0x3ff, 10);
    if a < -MAX_CODE || b < -MAX_CODE || c < -MAX_CODE {
        return Err(DecodeError::ReservedCode);
    }
    if a * a + b * b + c * c > MAX_SQ_SUM {
        return Err(DecodeError::QuaternionSphereOverflow);
    }
    Ok(packed)
}

/// Validates a 62-bit smallest-three quaternion wire word (2-bit index + 3 × 20-bit signed codes).
///
/// Rejects non-zero top 2 bits, reserved `-524288` component codes, and unit-sphere overflow
/// `a^2 + b^2 + c^2 > 2 * 524287^2` using exact `i64` arithmetic (`3 * 524288^2 < 2^40`).
#[inline]
pub const fn validate_quat_smallest_three_u64(packed: u64) -> Result<u64, DecodeError> {
    const MAX_CODE: i64 = 524_287;
    const MAX_SQ_SUM: i64 = 2 * MAX_CODE * MAX_CODE;
    if (packed >> 62) != 0 {
        return Err(DecodeError::InvalidPadding);
    }
    let a = sign_extend_i32(((packed >> 2) & 0xf_ffff) as u32, 20) as i64;
    let b = sign_extend_i32(((packed >> 22) & 0xf_ffff) as u32, 20) as i64;
    let c = sign_extend_i32(((packed >> 42) & 0xf_ffff) as u32, 20) as i64;
    if a < -MAX_CODE || b < -MAX_CODE || c < -MAX_CODE {
        return Err(DecodeError::ReservedCode);
    }
    if a * a + b * b + c * c > MAX_SQ_SUM {
        return Err(DecodeError::QuaternionSphereOverflow);
    }
    Ok(packed)
}

#[inline]
const fn sign_extend_i32(raw: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((raw << shift) as i32) >> shift
}

/// Canonical half-open cell representation derived uniquely from an absolute dyadic `i64` lattice.
///
/// Every coordinate satisfies `q_abs = cell * (1 << cell_bits) + local` with
/// `0 <= local < (1 << cell_bits)`, giving a strict bijection with zero boundary aliasing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CellCoord {
    /// Global cell index along one axis (`q_abs.div_euclid(1 << cell_bits)`).
    pub cell: i32,
    /// Half-open cell-local quantum (`q_abs.rem_euclid(1 << cell_bits)`).
    pub local: u32,
}

/// Configuration for a global dyadic fixed-point coordinate axis (ADR-0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DyadicAxisConfig {
    /// Fractional precision bits (`quantum = 2^-frac_bits`, e.g., `10` => `0.9765625 mm`).
    pub frac_bits: u8,
    /// Bits per half-open cell (`cell_quanta = 1 << cell_bits`, e.g., `18` => `256 m` at `frac_bits=10`).
    pub cell_bits: u8,
    /// Minimum allowed global cell index.
    pub cell_min: i32,
    /// Maximum allowed global cell index.
    pub cell_max: i32,
}

impl DyadicAxisConfig {
    /// Validates axis parameters against bit-width and range limits.
    pub const fn validate(&self) -> Result<(), EncodeError> {
        if self.frac_bits > MAX_DYADIC_FRAC_BITS
            || self.cell_bits == 0
            || self.cell_bits > MAX_CELL_BITS
            || self.cell_min > self.cell_max
        {
            return Err(EncodeError::InvalidSchema);
        }
        Ok(())
    }
}

/// Quantizes a global `f64` coordinate onto the canonical dyadic `i64` lattice using
/// deterministic round-to-nearest-even (ties-to-even).
///
/// Delegates to `verim::quant::quantize_dyadic_i64` when the `verim` feature is enabled.
pub fn q_abs_from_f64(value: f64, frac_bits: u8) -> Result<i64, EncodeError> {
    if frac_bits > MAX_DYADIC_FRAC_BITS {
        return Err(EncodeError::InvalidSchema);
    }
    if !value.is_finite() {
        return Err(EncodeError::NonFiniteFloat);
    }
    #[cfg(feature = "verim")]
    {
        let scale = f64::from(1u32 << frac_bits);
        let scaled = value * scale;
        if !scaled.is_finite() || scaled.abs() > MAX_EXACT_F64_INT as f64 {
            return Err(EncodeError::ValueOutOfRange);
        }
        Ok(verim::quant::quantize_dyadic_i64(
            value,
            u32::from(frac_bits),
        ))
    }
    #[cfg(not(feature = "verim"))]
    {
        let scale = f64::from(1u32 << frac_bits);
        let scaled = value * scale;
        if !scaled.is_finite() || scaled.abs() > MAX_EXACT_F64_INT as f64 {
            return Err(EncodeError::ValueOutOfRange);
        }
        Ok(round_ties_even_f64(scaled))
    }
}

/// Reconstructs a global `f64` coordinate from its canonical dyadic `i64` lattice value.
#[inline]
#[must_use]
pub fn q_abs_to_f64(q_abs: i64, frac_bits: u8) -> f64 {
    let clamped = frac_bits.min(MAX_DYADIC_FRAC_BITS);
    #[cfg(feature = "verim")]
    {
        verim::quant::dequantize_dyadic_i64(q_abs, u32::from(clamped))
    }
    #[cfg(not(feature = "verim"))]
    {
        let inv = 1.0 / f64::from(1u32 << clamped);
        (q_abs as f64) * inv
    }
}

#[cfg(not(feature = "verim"))]
#[inline]
fn round_ties_even_f64(x: f64) -> i64 {
    // IEEE-754 RNE magic-number trick exact for |x| <= 2^52; exact integers beyond 2^52 need no rounding.
    const TWO_52: f64 = 4_503_599_627_370_496.0;
    if x.abs() >= TWO_52 {
        return x as i64;
    }
    let rounded = if x >= 0.0 {
        (x + TWO_52) - TWO_52
    } else {
        (x - TWO_52) + TWO_52
    };
    rounded as i64
}

/// Splits canonical `q_abs` into its unique half-open `(cell, local)` pair.
///
/// Uses power-of-two arithmetic right shift and masking (exact Euclidean division for
/// `1 <= cell_bits <= 30` across the entire `i64` domain, zero hardware division).
#[inline]
pub const fn split_cell(q_abs: i64, config: DyadicAxisConfig) -> Result<CellCoord, EncodeError> {
    if let Err(e) = config.validate() {
        return Err(e);
    }
    split_cell_validated(q_abs, config)
}

/// Fast power-of-two cell split assuming `config.validate().is_ok()`.
#[inline(always)]
pub(crate) const fn split_cell_validated(
    q_abs: i64,
    config: DyadicAxisConfig,
) -> Result<CellCoord, EncodeError> {
    let shift = config.cell_bits;
    let cell_i64 = q_abs >> shift;
    if cell_i64 < (config.cell_min as i64) || cell_i64 > (config.cell_max as i64) {
        return Err(EncodeError::ValueOutOfRange);
    }
    let local = (q_abs as u32) & ((1u32 << shift) - 1);
    Ok(CellCoord {
        cell: cell_i64 as i32,
        local,
    })
}

/// Fast power-of-two domain check assuming `config.validate().is_ok()`.
#[inline(always)]
pub(crate) const fn dyadic_in_bounds_validated(q_abs: i64, config: DyadicAxisConfig) -> bool {
    let cell_i64 = q_abs >> config.cell_bits;
    cell_i64 >= (config.cell_min as i64) && cell_i64 <= (config.cell_max as i64)
}

/// Recombines a validated half-open `(cell, local)` pair into canonical `q_abs: i64`.
#[inline]
pub const fn join_cell(coord: CellCoord, config: DyadicAxisConfig) -> Result<i64, DecodeError> {
    if config.validate().is_err() {
        return Err(DecodeError::SchemaMismatch);
    }
    if coord.cell < config.cell_min || coord.cell > config.cell_max {
        return Err(DecodeError::ValueOutOfRange);
    }
    let span = 1u32 << config.cell_bits;
    if coord.local >= span {
        return Err(DecodeError::ValueOutOfRange);
    }
    // `cell: i32` shifted left by `cell_bits <= 30` fits strictly inside `[-2^61, 2^61)` (no overflow).
    Ok(((coord.cell as i64) << config.cell_bits) | (coord.local as i64))
}

/// Computes the seamless unwrapped lattice residual `target_q - base_q` across cell boundaries.
#[inline]
#[must_use]
pub const fn dyadic_residual(base_q: i64, target_q: i64) -> Option<i64> {
    target_q.checked_sub(base_q)
}

/// `verim`-backed wire-validated quantization helpers.
#[cfg(feature = "verim")]
pub mod verim_codec {
    use super::{
        validate_quat_smallest_three_u32, validate_quat_smallest_three_u64, validate_unit_i16,
    };
    use crate::error::{DecodeError, EncodeError};
    use verim::{Quat, quant};

    /// Packs a finite, nonzero quaternion into a validated 32-bit smallest-three wire word.
    pub fn pack_quat32(q: Quat) -> Result<u32, EncodeError> {
        let len_sq = f64::from(q.x) * f64::from(q.x)
            + f64::from(q.y) * f64::from(q.y)
            + f64::from(q.z) * f64::from(q.z)
            + f64::from(q.w) * f64::from(q.w);
        if !(len_sq > 0.0 && len_sq.is_finite()) {
            return Err(EncodeError::NonFiniteFloat);
        }
        let packed = quant::pack_quat_smallest_three_u32(q);
        validate_quat_smallest_three_u32(packed).map_err(|_| EncodeError::InvalidQuantizedState)
    }

    /// Validates and unpacks a 32-bit smallest-three wire word into a unit quaternion.
    pub fn unpack_quat32(packed: u32) -> Result<Quat, DecodeError> {
        let valid = validate_quat_smallest_three_u32(packed)?;
        Ok(quant::unpack_quat_smallest_three_u32(valid))
    }

    /// Packs a finite, nonzero quaternion into a validated 62-bit smallest-three wire word.
    pub fn pack_quat62(q: Quat) -> Result<u64, EncodeError> {
        let len_sq = f64::from(q.x) * f64::from(q.x)
            + f64::from(q.y) * f64::from(q.y)
            + f64::from(q.z) * f64::from(q.z)
            + f64::from(q.w) * f64::from(q.w);
        if !(len_sq > 0.0 && len_sq.is_finite()) {
            return Err(EncodeError::NonFiniteFloat);
        }
        let packed = quant::pack_quat_smallest_three_u64(q);
        validate_quat_smallest_three_u64(packed).map_err(|_| EncodeError::InvalidQuantizedState)
    }

    /// Validates and unpacks a 62-bit smallest-three wire word into a unit quaternion.
    pub fn unpack_quat62(packed: u64) -> Result<Quat, DecodeError> {
        let valid = validate_quat_smallest_three_u64(packed)?;
        Ok(quant::unpack_quat_smallest_three_u64(valid))
    }

    /// Rejects finite values outside the inclusive range (min..=max).
    pub fn try_quantize_bounded_f32(
        value: f32,
        min: f32,
        max: f32,
        bits: u8,
    ) -> Result<u32, EncodeError> {
        let code = quantize_bounded_f32(value, min, max, bits)?;
        if !(min..=max).contains(&value) {
            return Err(EncodeError::ValueOutOfRange);
        }
        Ok(code)
    }

    /// Saturates out-of-range finite inputs to the nearest endpoint.
    /// Quantizes a finite `f32` in `[min, max]` onto a uniform `1..=24`-bit `verim` grid.
    pub fn quantize_bounded_f32(
        value: f32,
        min: f32,
        max: f32,
        bits: u8,
    ) -> Result<u32, EncodeError> {
        if bits == 0 || bits > 24 || !min.is_finite() || !max.is_finite() || min >= max {
            return Err(EncodeError::InvalidSchema);
        }
        if !value.is_finite() {
            return Err(EncodeError::NonFiniteFloat);
        }
        Ok(quant::quantize_u32(value, min, max, u32::from(bits)))
    }

    /// Validates and dequantizes a uniform `1..=24`-bit grid code back into `[min, max]`.
    pub fn dequantize_bounded_f32(
        code: u32,
        min: f32,
        max: f32,
        bits: u8,
    ) -> Result<f32, DecodeError> {
        if bits == 0 || bits > 24 || !min.is_finite() || !max.is_finite() || min >= max {
            return Err(DecodeError::SchemaMismatch);
        }
        let max_code = (1u32 << bits) - 1;
        if code > max_code {
            return Err(DecodeError::ValueOutOfRange);
        }
        let result = quant::dequantize_u32(code, min, max, u32::from(bits));
        Ok(if result == 0.0 { 0.0 } else { result })
    }

    /// Rejects finite values outside the inclusive range (-1.0..=1.0).
    pub fn try_quantize_unit_f32(value: f32) -> Result<i16, EncodeError> {
        let code = quantize_unit_f32(value)?;
        if !(-1.0..=1.0).contains(&value) {
            return Err(EncodeError::ValueOutOfRange);
        }
        Ok(code)
    }

    /// Saturates out-of-range finite inputs to the nearest endpoint.
    /// Quantizes a finite `[-1, 1]` scalar onto `-32767..=32767`.
    pub fn quantize_unit_f32(value: f32) -> Result<i16, EncodeError> {
        if !value.is_finite() {
            return Err(EncodeError::NonFiniteFloat);
        }
        Ok(quant::quantize_unit_i16(value))
    }

    /// Validates (rejecting `i16::MIN`) and dequantizes a signed unit scalar.
    pub fn dequantize_unit_f32(code: i16) -> Result<f32, DecodeError> {
        let valid = validate_unit_i16(code)?;
        Ok(quant::dequantize_unit_i16(valid))
    }
}
