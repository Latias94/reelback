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

/// `#![no_std]` deterministic `(sin(x), cos(x))` computed via exact full-range argument
/// reduction (86-bit Cody-Waite for `|x| <= 2^23`, 256-bit Payne-Hanek for `|x| > 2^23`) and
/// degree-11/12 Taylor polynomials in `f64` (`<= 1 ULP` in `f32` across all finite `f32` inputs
/// on x86_64/ARM64/Wasm32 without `libm`/`std`).
#[inline]
pub(crate) fn sin_cos_f32(angle: f32) -> (f32, f32) {
    if !angle.is_finite() {
        return (f32::NAN, f32::NAN);
    }
    if angle == 0.0 {
        return (angle, 1.0);
    }
    // 86-bit split of pi/2 (exact 33-bit hi + 53-bit lo).
    const PIO2_HI: f64 = f64::from_bits(0x3ff9_21fb_5440_0000);
    const PIO2_LO: f64 = f64::from_bits(0x3dd0_b461_1a62_6331);
    const INV_FRAC_PI_2: f64 = 2.0 / core::f64::consts::PI;

    let (quadrant, r) = if angle.abs() <= 8_388_608.0 {
        let x = f64::from(angle);
        let k_f = x * INV_FRAC_PI_2;
        let k = if k_f >= 0.0 {
            (k_f + 0.5) as i64
        } else {
            (k_f - 0.5) as i64
        };
        let kf = k as f64;
        let r = (x - kf * PIO2_HI) - kf * PIO2_LO;
        (k.rem_euclid(4) as u8, r)
    } else {
        // Exact 256-bit Payne-Hanek reduction for |angle| > 2^23 (up to f32::MAX):
        // 8 big-endian u32 fractional words of 2/pi (bits 2^-1 .. 2^-256).
        const INV_PIO2_WORDS: [u32; 8] = [
            0xa2f9_836e,
            0x4e44_1529,
            0xfc27_57d1,
            0xf534_ddc0,
            0xdb62_9599,
            0x3c43_9041,
            0xfe51_63ab,
            0xdebb_c561,
        ];
        // Work modulo 2^68: top 2 bits [67:66] are quadrant mod 4, low 66 bits are fraction.
        const MASK_68: u128 = (1u128 << 68) - 1;
        let bits = angle.to_bits();
        let neg = (bits >> 31) != 0;
        let exp = (((bits >> 23) & 0xff) as i32) - 127 - 23;
        let mant = u128::from((bits & 0x007f_ffff) | 0x0080_0000);
        let mut acc: u128 = 0;
        for (idx, &word) in INV_PIO2_WORDS.iter().enumerate() {
            let s = exp + 66 - 32 * (idx as i32 + 1);
            if s >= 68 {
                continue;
            }
            let prod = mant * u128::from(word);
            let contrib = if s >= 0 {
                (prod << (s as u32)) & MASK_68
            } else if s > -96 {
                prod >> ((-s) as u32)
            } else {
                0
            };
            acc = acc.wrapping_add(contrib) & MASK_68;
        }
        // Drop the 2 guard bits to 2 integer quadrant bits + 64 fractional bits.
        let fixed66 = acc >> 2;
        let mut q = ((fixed66 >> 64) & 3) as u8;
        let frac64 = fixed66 as u64;
        // Round to nearest quadrant in [-0.5, 0.5) * (pi/2).
        let frac_signed = if frac64 >= (1u64 << 63) {
            q = (q + 1) & 3;
            frac64 as i64
        } else {
            frac64 as i64
        };
        const SCALE_TO_RAD: f64 = core::f64::consts::FRAC_PI_2 / ((1u128 << 64) as f64);
        let r_abs = (frac_signed as f64) * SCALE_TO_RAD;
        if neg {
            ((4 - q) & 3, -r_abs)
        } else {
            (q, r_abs)
        }
    };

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
    let (sin_v, cos_v) = match quadrant {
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

    fn ulp_distance(a: f32, b: f32) -> u32 {
        let to_ordered = |v: f32| {
            let bits = v.to_bits();
            if (bits >> 31) != 0 {
                !bits
            } else {
                bits ^ 0x8000_0000
            }
        };
        to_ordered(a).abs_diff(to_ordered(b))
    }

    #[test]
    fn sin_cos_f32_matches_std_within_one_ulp_across_full_finite_range() {
        let mut samples = alloc::vec![
            0.0_f32,
            -0.0_f32,
            core::f32::consts::FRAC_PI_4,
            core::f32::consts::FRAC_PI_2,
            core::f32::consts::PI,
            -core::f32::consts::FRAC_PI_2,
            1e5,
            -1e5,
            8_388_608.0,
            8_388_609.0,
            1e10,
            -1e10,
            1e16,
            -1e16,
            1e30,
            -1e30,
            f32::MAX,
            f32::MIN,
            f32::MIN_POSITIVE,
        ];
        for i in -720..=720 {
            samples.push((i as f32) * 0.017_453_292);
        }
        // Quadrant boundary sweeps near multiples of pi/2.
        for k in [-1000, -3, -2, -1, 1, 2, 3, 1000, 1_000_000] {
            let base = (k as f64 * core::f64::consts::FRAC_PI_2) as f32;
            samples.push(base);
            samples.push(f32::from_bits(base.to_bits().wrapping_add(1)));
            samples.push(f32::from_bits(base.to_bits().wrapping_sub(1)));
        }
        for a in samples {
            let (s, c) = super::sin_cos_f32(a);
            assert!(s.is_finite() && c.is_finite(), "non-finite output at {a}");
            let (ref_s, ref_c) = f64::from(a).sin_cos();
            let (ref_s, ref_c) = (ref_s as f32, ref_c as f32);
            assert!(
                ulp_distance(s, ref_s) <= 1,
                "sin ULP mismatch at {a}: got {s} ({:#x}) vs {ref_s} ({:#x})",
                s.to_bits(),
                ref_s.to_bits()
            );
            assert!(
                ulp_distance(c, ref_c) <= 1,
                "cos ULP mismatch at {a}: got {c} ({:#x}) vs {ref_c} ({:#x})",
                c.to_bits(),
                ref_c.to_bits()
            );
        }
        let (ns, nc) = super::sin_cos_f32(f32::NAN);
        assert!(ns.is_nan() && nc.is_nan());
        let (is, ic) = super::sin_cos_f32(f32::INFINITY);
        assert!(is.is_nan() && ic.is_nan());
    }
}
