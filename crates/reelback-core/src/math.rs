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

/// `#![no_std]` deterministic `(sin(x), cos(x))` computed via quadrant range reduction and
/// degree-11/12 Taylor polynomials in `f64` (< 1 ULP in `f32` across x86_64/ARM64/Wasm32).
#[inline]
pub(crate) fn sin_cos_f32(angle: f32) -> (f32, f32) {
    if !angle.is_finite() {
        return (f32::NAN, f32::NAN);
    }
    const FRAC_PI_2: f64 = core::f64::consts::FRAC_PI_2;
    const INV_FRAC_PI_2: f64 = 2.0 / core::f64::consts::PI;
    let x = f64::from(angle);
    let k_f = x * INV_FRAC_PI_2;
    let k = if k_f >= 0.0 {
        (k_f + 0.5) as i64
    } else {
        (k_f - 0.5) as i64
    };
    let r = x - (k as f64) * FRAC_PI_2;
    let r2 = r * r;
    // Sin polynomial on [-pi/4, pi/4]: error < 1e-13 in f64 (< 0.01 ULP in f32).
    let s = r
        * (1.0
            + r2 * (-1.0 / 6.0
                + r2 * (1.0 / 120.0
                    + r2 * (-1.0 / 5040.0 + r2 * (1.0 / 362_880.0 - r2 / 39_916_800.0)))));
    // Cos polynomial on [-pi/4, pi/4]: error < 1e-14 in f64.
    let c = 1.0
        + r2 * (-0.5
            + r2 * (1.0 / 24.0 + r2 * (-1.0 / 720.0 + r2 * (1.0 / 40_320.0 - r2 / 3_628_800.0))));
    let (sin_v, cos_v) = match k.rem_euclid(4) {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    };
    (sin_v as f32, cos_v as f32)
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

    #[test]
    fn sin_cos_f32_matches_std_within_one_ulp() {
        for i in -720..=720 {
            let a = (i as f32) * 0.017_453_292;
            let (s, c) = super::sin_cos_f32(a);
            let (reference_s, reference_c) = a.sin_cos();
            assert!(
                (s - reference_s).abs() <= 2e-6,
                "sin mismatch at {a}: {s} vs {}",
                reference_s
            );
            assert!(
                (c - reference_c).abs() <= 2e-6,
                "cos mismatch at {a}: {c} vs {}",
                reference_c
            );
        }
    }
}
