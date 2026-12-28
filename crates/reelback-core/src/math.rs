//! Deterministic, platform-independent floating-point primitives.
/// Scale the extremes by an even power of two before the Newton iterations.
pub(crate) fn sqrt_f64(x: f64) -> f64 {
    if x == 0.0 || x == f64::INFINITY {
        return x;
    }
    if x < 0.0 || x.is_nan() {
        return f64::NAN;
    }
    const SCALE: f64 = (1u64 << 54) as f64;
    const ROOT: f64 = (1u64 << 27) as f64;
    let (x, factor) = if x < f64::MIN_POSITIVE {
        (x * SCALE, 1.0 / ROOT)
    } else if x > f64::MAX / SCALE {
        (x / SCALE, ROOT)
    } else {
        (x, 1.0)
    };
    let mut y = f64::from_bits((x.to_bits() >> 1) + 0x1ff8_0000_0000_0000);
    for _ in 0..6 {
        y = 0.5 * (y + x / y);
    }
    y * factor
}
/// `#![no_std]` deterministic inverse square root using 3 Newton-Raphson iterations in `f64`
/// (~1 ULP in `f32` across all ISAs without requiring `libm`/`std`).
#[inline]
pub(crate) fn inv_sqrt_f32(x: f32) -> f32 {
    let xf = f64::from(x);
    let i = 0x5fe6_eb50_c7b5_37a9u64.wrapping_sub(xf.to_bits() >> 1);
    let mut y = f64::from_bits(i);
    let half_x = 0.5 * xf;
    y *= 1.5 - half_x * y * y;
    y *= 1.5 - half_x * y * y;
    y *= 1.5 - half_x * y * y;
    y as f32
}

#[cfg(test)]
mod tests {
    #[test]
    fn square_root_scales_extreme_exponents() {
        for x in [
            f64::from_bits(1),
            f64::MIN_POSITIVE,
            0.25,
            2.,
            25.,
            f64::MAX,
        ] {
            assert!(super::sqrt_f64(x).to_bits().abs_diff(x.sqrt().to_bits()) <= 1);
        }
        assert_eq!(super::sqrt_f64(0.), 0.);
        assert!(super::sqrt_f64(-1.).is_nan());
    }
}
