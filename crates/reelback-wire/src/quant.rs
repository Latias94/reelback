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
/// Rejects nonzero magnitudes below `1e-20` before rounding. Both signed zeros map to zero.
/// Delegates to `verim::quant::quantize_dyadic_i64` when the `verim` feature is enabled.
pub fn q_abs_from_f64(value: f64, frac_bits: u8) -> Result<i64, EncodeError> {
    if frac_bits > MAX_DYADIC_FRAC_BITS {
        return Err(EncodeError::InvalidSchema);
    }
    if !value.is_finite() {
        return Err(EncodeError::NonFiniteFloat);
    }
    // Inspect the original bits before arithmetic can flush subnormals to zero.
    let magnitude = value.to_bits() & (u64::MAX >> 1);
    if magnitude != 0 && magnitude < 1e-20_f64.to_bits() {
        return Err(EncodeError::NonCanonicalFloat);
    }
    let scale = f64::from(1u32 << frac_bits);
    let scaled = value * scale;
    if !scaled.is_finite() || scaled.abs() > MAX_EXACT_F64_INT as f64 {
        return Err(EncodeError::ValueOutOfRange);
    }

    #[cfg(feature = "verim")]
    {
        Ok(verim::quant::quantize_dyadic_i64(
            value,
            u32::from(frac_bits),
        ))
    }

    #[cfg(not(feature = "verim"))]
    {
        Ok(round_ties_even_f64(scaled))
    }
}

/// Reconstructs a global `f64` coordinate from its canonical dyadic `i64` lattice value.
#[inline]
pub fn q_abs_to_f64(q_abs: i64, frac_bits: u8) -> Result<f64, EncodeError> {
    if frac_bits > MAX_DYADIC_FRAC_BITS {
        return Err(EncodeError::InvalidSchema);
    }
    Ok((q_abs as f64) / f64::from(1u32 << frac_bits))
}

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

/// Normalizes an XYZW rotation and packs it in the Quat32 smallest-three format.
/// The first largest magnitude wins ties. Opposite signs encode the same rotation.
pub fn pack_quat_smallest_three(q: [f32; 4]) -> Result<u32, EncodeError> {
    let mut norm = 0.0;
    let mut largest = 0;
    let mut omitted = 0.0f32;
    for (i, value) in q.into_iter().enumerate() {
        encode_sim_f32(value)?;
        norm += f64::from(value) * f64::from(value);
        if value.abs() > omitted.abs() {
            largest = i;
            omitted = value;
        }
    }
    if norm == 0.0 {
        return Err(EncodeError::InvalidQuantizedState);
    }
    let scale = (511.0 * core::f64::consts::SQRT_2 / quat_sqrt(norm)).copysign(f64::from(omitted));
    let mut packed = largest as u32;
    let mut shift = 2;
    for (i, value) in q.into_iter().enumerate() {
        if i != largest {
            let code = round_ties_even_f64(f64::from(value) * scale);
            packed |= (code as u32 & 0x3ff) << shift;
            shift += 10;
        }
    }
    validate_quat_smallest_three_u32(packed).map_err(|_| EncodeError::InvalidQuantizedState)
}

/// Validates a Quat32 word and reconstructs XYZW with a nonnegative omitted component.
pub fn unpack_quat_smallest_three(packed: u32) -> Result<[f32; 4], DecodeError> {
    validate_quat_smallest_three_u32(packed)?;
    let component = |shift: u32| {
        f64::from(sign_extend_i32((packed >> shift) & 0x3ff, 10))
            * (core::f64::consts::FRAC_1_SQRT_2 / 511.0)
    };
    let (a, b, c) = (component(2), component(12), component(22));
    let sum = a * a + b * b + c * c;
    let d = if sum < 1.0 { quat_sqrt(1.0 - sum) } else { 0.0 };
    Ok(match packed & 3 {
        0 => [d, a, b, c],
        1 => [a, d, b, c],
        2 => [a, b, d, c],
        _ => [a, b, c, d],
    }
    .map(|v| v as f32))
}

#[cfg(feature = "verim")]
fn quat_sqrt(x: f64) -> f64 {
    verim::math::sqrt_f64(x)
}

// Both callers supply positive normal f64 values. Scale the significand to 105 or
// 106 bits so its integer square root has 53 bits. A remainder above the root
// rounds up because (r + 1/2)^2 = r^2 + r + 1/4. No libm or allocation required.
#[cfg(not(feature = "verim"))]
fn quat_sqrt(x: f64) -> f64 {
    let bits = x.to_bits();
    let exponent = (bits >> 52) as i32 - 1023;
    let significand = (bits & ((1 << 52) - 1)) | (1 << 52);
    let scaled = u128::from(significand) << (52 + (exponent & 1));
    let root = scaled.isqrt();
    let rounded = root + u128::from(scaled - root * root > root);
    f64::from_bits(((((exponent >> 1) + 1022) as u64) << 52) + rounded as u64)
}

/// Checks that every code on an inclusive fixed grid decodes to a canonical `f32`
/// and quantizes back to itself. Run once when constructing a bounded-word schema.
#[must_use]
pub fn fixed_grid_is_canonical(min: f32, max: f32, bits: u8) -> bool {
    let Some(last) = fixed_limit(min, max, bits) else {
        return false;
    };
    let canonical = |code| dequantize_fixed(code, min, max, bits).is_ok();

    // Only the closest points on each side of zero can enter the tiny-float
    // exclusion zone without a closer nonzero point also entering it.
    if min <= 0.0 && max >= 0.0 {
        let zero = fixed_code(0.0, min, max, last);
        if !(zero.saturating_sub(1)..=(zero + 1).min(last)).all(canonical) {
            return false;
        }
    }

    // The largest f32 gap inside the interval is at its largest magnitude.
    // Rounding moves a grid point by at most half that gap. Leave a margin for
    // f64 interpolation and inverse scaling (at most 24 bits of code precision).
    let peak = if -min > max { -min } else { max };
    let gap = f64::from(peak) - f64::from(peak.next_down());
    let step = (f64::from(max) - f64::from(min)) / f64::from(last);
    let margin = 16.0 * f64::EPSILON * f64::from(last);
    if step - gap > step * margin {
        return true;
    }

    // On a grid aligned to that exact power-of-two gap, all points are already
    // representable. The endpoint indices and codes each fit in 24 bits, so
    // the weighted products in fixed_value are exact in f64.
    if step == gap
        && [min, max]
            .into_iter()
            .all(|bound| f64::from(bound) % gap == 0.0)
    {
        return true;
    }

    // Close to the precision limit, the largest gap alone is inconclusive.
    // Check the actual codec, starting at the coarsest end to catch aliases early.
    (0..=last).all(|i| canonical(if -min > max { i } else { last - i }))
}

/// Quantizes one bounded vector coordinate on an inclusive uniform grid.
/// Rejects inputs whose nearest grid point would decode to a noncanonical float.
pub fn quantize_fixed(value: f32, min: f32, max: f32, bits: u8) -> Result<u32, EncodeError> {
    let last = fixed_limit(min, max, bits).ok_or(EncodeError::InvalidSchema)?;
    encode_sim_f32(value)?;
    if !(min..=max).contains(&value) {
        return Err(EncodeError::ValueOutOfRange);
    }
    let code = fixed_code(value, min, max, last);
    let reconstructed = fixed_value(code, min, max, last);
    encode_sim_f32(reconstructed)?;
    Ok(code)
}

/// Reconstructs a bounded vector coordinate. Rejects out-of-grid codes and aliases
/// that round to the same f32 as another code on a grid finer than the local ULP.
pub fn dequantize_fixed(code: u32, min: f32, max: f32, bits: u8) -> Result<f32, DecodeError> {
    let last = fixed_limit(min, max, bits).ok_or(DecodeError::SchemaMismatch)?;
    if code > last {
        return Err(DecodeError::ValueOutOfRange);
    }
    let value = fixed_value(code, min, max, last);
    let value = decode_sim_f32(if value == 0.0 { 0 } else { value.to_bits() })?;
    if fixed_code(value, min, max, last) != code {
        return Err(DecodeError::NonCanonicalFloat);
    }
    Ok(value)
}

fn fixed_code(value: f32, min: f32, max: f32, last: u32) -> u32 {
    let [v, lo, hi] = [value, min, max].map(f64::from);
    round_ties_even_f64((v - lo) / (hi - lo) * f64::from(last)) as u32
}

fn fixed_value(code: u32, min: f32, max: f32, last: u32) -> f32 {
    let weighted = f64::from(last - code) * f64::from(min) + f64::from(code) * f64::from(max);
    (weighted / f64::from(last)) as f32
}

fn fixed_limit(min: f32, max: f32, bits: u8) -> Option<u32> {
    (encode_sim_f32(min).is_ok()
        && encode_sim_f32(max).is_ok()
        && min < max
        && (1..=24).contains(&bits))
    .then(|| (1u32 << bits) - 1)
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

    fn check_quat(q: Quat) -> Result<(), EncodeError> {
        if !q.is_finite() {
            return Err(EncodeError::NonFiniteFloat);
        }
        if q.x == 0. && q.y == 0. && q.z == 0. && q.w == 0. {
            return Err(EncodeError::InvalidQuantizedState);
        }
        Ok(())
    }

    /// Packs a finite, nonzero quaternion into a validated 32-bit smallest-three wire word.
    pub fn pack_quat32(q: Quat) -> Result<u32, EncodeError> {
        check_quat(q)?;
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
        check_quat(q)?;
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
        validate_bounds(value, min, max, bits)?;
        if !(min..=max).contains(&value) {
            return Err(EncodeError::ValueOutOfRange);
        }
        Ok(quant::quantize_u32(value, min, max, u32::from(bits)))
    }

    /// Saturates out-of-range finite inputs to the nearest endpoint.
    /// Quantizes a finite `f32` in `[min, max]` onto a uniform `1..=24`-bit `verim` grid.
    pub fn quantize_bounded_f32(
        value: f32,
        min: f32,
        max: f32,
        bits: u8,
    ) -> Result<u32, EncodeError> {
        validate_bounds(value, min, max, bits)?;
        Ok(quant::quantize_u32(value, min, max, u32::from(bits)))
    }

    fn validate_bounds(value: f32, min: f32, max: f32, bits: u8) -> Result<(), EncodeError> {
        if bits == 0 || bits > 24 || !min.is_finite() || !max.is_finite() || min >= max {
            return Err(EncodeError::InvalidSchema);
        }
        if !value.is_finite() {
            return Err(EncodeError::NonFiniteFloat);
        }
        Ok(())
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
        if !value.is_finite() {
            return Err(EncodeError::NonFiniteFloat);
        }
        if !(-1.0..=1.0).contains(&value) {
            return Err(EncodeError::ValueOutOfRange);
        }
        Ok(quant::quantize_unit_i16(value))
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
