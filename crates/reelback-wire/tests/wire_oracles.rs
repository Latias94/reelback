//! Mechanical oracle suite for `reelback-wire` (ADR-0002).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[cfg(feature = "alloc")]
use reelback_wire::SchemaTable;
use reelback_wire::bits::{zigzag_decode_i64, zigzag_encode_i64};
use reelback_wire::schema::{i64_to_words, words_to_i64};
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, CellCoord, ComponentSchema, DecodeBudget, DecodeError,
    DyadicAxisConfig, EncodeError, FieldDesc, FieldKind, StateEncoding, ViewMask,
    bits_required_u32, decode_sim_f32, dyadic_residual, encode_sim_f32, join_cell,
    mask_unused_high_bits, q_abs_from_f64, q_abs_to_f64, split_cell,
    validate_quat_smallest_three_u32, validate_quat_smallest_three_u64, validate_unit_i16,
};

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18, // 256 m half-open cells at ~0.9765625 mm quantum
    cell_min: -4096,
    cell_max: 4095,
};

const VEHICLE_FIELDS: &[FieldDesc] = &[
    FieldDesc::new("px", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::ALL)
        .with_residual_bits(7),
    FieldDesc::new("py", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::ALL)
        .with_residual_bits(7),
    FieldDesc::new("rot", FieldKind::Quat32).with_view(ViewMask::ALL),
    FieldDesc::new(
        "vx",
        FieldKind::BoundedI32 {
            min: -20000,
            max: 20000,
        },
    )
    .with_view(ViewMask::PREDICTED.union(ViewMask::OWNER))
    .with_residual_bits(8),
    FieldDesc::new("fuel", FieldKind::BoundedU32 { min: 0, max: 1000 }).with_view(ViewMask::OWNER),
    FieldDesc::new("driver", FieldKind::EntityRef).with_view(ViewMask::ALL),
    FieldDesc::new("grounded", FieldKind::Bool).with_view(ViewMask::ALL),
    FieldDesc::new("model_id", FieldKind::InternedId { bits: 12 }).with_view(ViewMask::ALL),
];

#[test]
fn dyadic_float_gate_checks_magnitude_before_rounding() {
    for bits in [0, 10, 24] {
        for sign in [1.0, -1.0] {
            for value in [0.0, 1e-20] {
                assert_eq!(q_abs_from_f64(sign * value, bits), Ok(0));
            }
            for tiny in [
                1e-20_f64.next_down(),
                1e-21,
                1e-30,
                f64::MIN_POSITIVE / 2.0,
                f64::from_bits(1),
            ] {
                assert_eq!(
                    q_abs_from_f64(sign * tiny, bits),
                    Err(EncodeError::NonCanonicalFloat)
                );
            }
            for value in [f64::NAN, f64::INFINITY] {
                assert_eq!(
                    q_abs_from_f64(sign * value, bits),
                    Err(EncodeError::NonFiniteFloat)
                );
            }
        }
    }
}

#[test]
fn bitstream_roundtrip_and_offset_aware_lengths() {
    for prefix_bits in 0..8u8 {
        let mut buf = [0u8; 64];
        let mut w = BitWriter::new(&mut buf);
        if prefix_bits > 0 {
            w.write_bits(0b1010_1010, prefix_bits).unwrap();
        }
        let start_offset = w.bits_written();

        w.write_bool(true).unwrap();

        w.write_bounded_u32(777, 100, 1000).unwrap();

        w.write_bounded_i32(-42, -500, 500).unwrap();

        w.write_bytes(b"rbk!").unwrap();

        w.write_var_u32(16_384, u32::MAX).unwrap();

        w.write_zigzag_i64(-123_456, u64::MAX).unwrap();
        assert_eq!(
            w.bits_written(),
            (start_offset + 21).next_multiple_of(8) + 32 + 24 + 24
        );
        let byte_len = w.finish().unwrap();

        // Read back from exact trimmed slice (zero hidden +8B padding!).
        let mut r = BitReader::new(&buf[..byte_len]);
        if prefix_bits > 0 {
            let _ = r.read_bits(prefix_bits).unwrap();
        }
        assert!(r.read_bool().unwrap());
        assert_eq!(r.read_bounded_u32(100, 1000).unwrap(), 777);
        assert_eq!(r.read_bounded_i32(-500, 500).unwrap(), -42);
        let mut tag = [0u8; 4];
        r.read_bytes_into(&mut tag).unwrap();
        assert_eq!(&tag, b"rbk!");
        assert_eq!(r.read_var_u32(u32::MAX).unwrap(), 16_384);
        assert_eq!(r.read_zigzag_i64(u64::MAX).unwrap(), -123_456);
        r.finish().unwrap();
    }
}

#[test]
fn bitstream_rejects_bad_padding_trailing_bytes_and_non_canonical_varints() {
    // Non-zero trailing padding bit in final byte.
    let mut r = BitReader::new(&[0b1000_0001]);
    assert!(r.read_bool().unwrap());
    assert_eq!(r.finish(), Err(DecodeError::InvalidPadding));

    // Trailing unconsumed whole byte.
    let mut r = BitReader::new(&[0b0000_0001, 0x00]);
    assert!(r.read_bool().unwrap());
    assert_eq!(r.finish(), Err(DecodeError::TrailingData));

    // Non-canonical overlong varint: 0 encoded as [0x80, 0x00].
    let mut r = BitReader::new(&[0x80, 0x00]);
    assert_eq!(
        r.read_var_u32(u32::MAX),
        Err(DecodeError::NonCanonicalVarint)
    );
    // Sticky error latch: subsequent reads keep returning the latched error.
    assert_eq!(r.read_bool(), Err(DecodeError::NonCanonicalVarint));

    // Out-of-range bounded code: [0, 5] uses 3 bits, code 6 must be rejected.
    let mut r = BitReader::new(&[6u8]);
    assert_eq!(r.read_bounded_u32(0, 5), Err(DecodeError::ValueOutOfRange));

    // Full u32 range bit width must never overflow.
    assert_eq!(bits_required_u32(0), 0);
    assert_eq!(bits_required_u32(1), 1);
    assert_eq!(bits_required_u32(u32::MAX), 32);

    // ZigZag roundtrip including extremes.
    for v in [0i64, -1, 1, -2, 2, i64::MIN, i64::MAX] {
        assert_eq!(zigzag_decode_i64(zigzag_encode_i64(v)), v);
    }

    // Sub-reader with non-byte-aligned bit limits crossing 64-bit refill boundary.
    let mut wide_buf = [0u8; 16];
    let mut w = BitWriter::new(&mut wide_buf);
    w.write_bits(0x1555_5555, 30).unwrap();
    w.write_bits(0x2AAA_AAAA, 30).unwrap();
    w.write_bits(0b101_0110, 7).unwrap();
    let total_bits = w.bits_written();
    assert_eq!(total_bits, 67);
    let _ = w.finish().unwrap();
    let mut r = BitReader::with_bit_limit(&wide_buf, total_bits).unwrap();
    assert_eq!(r.read_bits(30).unwrap(), 0x1555_5555);
    assert_eq!(r.read_bits(30).unwrap(), 0x2AAA_AAAA);
    assert_eq!(r.read_bits(7).unwrap(), 0b101_0110);
    assert_eq!(r.read_bool(), Err(DecodeError::UnexpectedEof));
    // Sticky latch must hold on subsequent reads.
    assert_eq!(r.read_bits(0), Err(DecodeError::UnexpectedEof));

    // Exact bit-limit finish accepts 0..7 zero pad bits and rejects non-zero pad bits.
    let mut r2 = BitReader::with_bit_limit(&[0b0010_0101, 0xFF], 6).unwrap();
    assert_eq!(r2.read_bits(3).unwrap(), 0b101);
    assert_eq!(r2.finish(), Err(DecodeError::InvalidPadding));
    let mut r3 = BitReader::with_bit_limit(&[0b0000_0101, 0xFF], 6).unwrap();
    assert_eq!(r3.read_bits(3).unwrap(), 0b101);
    r3.finish().unwrap();
}

#[test]
fn deterministic_wire_gates_reject_invalid_floats_and_quat_sphere_overflow() {
    // SimF32 rejections.
    assert_eq!(encode_sim_f32(f32::NAN), Err(EncodeError::NonFiniteFloat));
    assert_eq!(
        encode_sim_f32(f32::INFINITY),
        Err(EncodeError::NonFiniteFloat)
    );
    assert_eq!(
        encode_sim_f32(f32::MIN_POSITIVE / 2.0),
        Err(EncodeError::NonCanonicalFloat)
    );
    assert_eq!(encode_sim_f32(1e-25), Err(EncodeError::NonCanonicalFloat));
    // -0.0 canonicalizes to +0.0 on encode; raw -0.0 rejected on decode.
    assert_eq!(encode_sim_f32(-0.0).unwrap(), 0);
    assert_eq!(
        decode_sim_f32(0x8000_0000),
        Err(DecodeError::NonCanonicalFloat)
    );
    assert_eq!(
        decode_sim_f32(1e-25_f32.to_bits()),
        Err(DecodeError::NonCanonicalFloat)
    );
    assert_eq!(decode_sim_f32(encode_sim_f32(3.5).unwrap()).unwrap(), 3.5);

    // Unit i16 rejects i16::MIN.
    assert_eq!(validate_unit_i16(i16::MIN), Err(DecodeError::ReservedCode));
    assert_eq!(validate_unit_i16(-32767), Ok(-32767));

    // Quaternion 32-bit: valid identity (omitted W = 3, retained 0,0,0).
    assert_eq!(validate_quat_smallest_three_u32(3), Ok(3));
    // Reserved -512 code in component A (10-bit 0x200).
    let reserved_q32 = 3u32 | (0x200u32 << 2);
    assert_eq!(
        validate_quat_smallest_three_u32(reserved_q32),
        Err(DecodeError::ReservedCode)
    );
    // Unit-sphere overflow: a=b=c=511 => sum = 1.5 > 1.0!
    let overflow_q32 = 3u32 | (511u32 << 2) | (511u32 << 12) | (511u32 << 22);
    assert_eq!(
        validate_quat_smallest_three_u32(overflow_q32),
        Err(DecodeError::QuaternionSphereOverflow)
    );

    // Quaternion 62-bit: non-zero top 2 bits rejected, overflow rejected.
    assert_eq!(
        validate_quat_smallest_three_u64(3u64 | (1u64 << 62)),
        Err(DecodeError::InvalidPadding)
    );
    let overflow_q62 = 3u64 | (524_287u64 << 2) | (524_287u64 << 22) | (524_287u64 << 42);
    assert_eq!(
        validate_quat_smallest_three_u64(overflow_q62),
        Err(DecodeError::QuaternionSphereOverflow)
    );
}

#[test]
fn dyadic_cell_position_has_unique_bijection_and_zero_boundary_flip_residuals() {
    // Negative and positive boundary bijection.
    let q_neg = q_abs_from_f64(-0.000_976_562_5, POS_AXIS.frac_bits).unwrap(); // -1 quantum
    assert_eq!(q_neg, -1);
    let c_neg = split_cell(q_neg, POS_AXIS).unwrap();
    assert_eq!(
        c_neg,
        CellCoord {
            cell: -1,
            local: (1u32 << POS_AXIS.cell_bits) - 1,
        }
    );
    assert_eq!(join_cell(c_neg, POS_AXIS).unwrap(), q_neg);
    assert_eq!(
        q_abs_to_f64(q_neg, POS_AXIS.frac_bits).unwrap(),
        -0.000_976_562_5
    );

    // 60 frames oscillating across x = 256.0 m boundary (cell 0 <-> cell 1).
    let q_left = q_abs_from_f64(255.999_023_437_5, POS_AXIS.frac_bits).unwrap();
    let q_right = q_abs_from_f64(256.0, POS_AXIS.frac_bits).unwrap();
    assert_eq!(q_right - q_left, 1);
    assert_eq!(split_cell(q_left, POS_AXIS).unwrap().cell, 0);
    assert_eq!(split_cell(q_right, POS_AXIS).unwrap().cell, 1);

    // Unwrapped residual across 60 boundary oscillations stays ±1 (tiny 7-bit residual!).
    let mut prev = q_left;
    for frame in 0..60 {
        let cur = if frame % 2 == 0 { q_right } else { q_left };
        let dq = dyadic_residual(prev, cur).unwrap();
        assert_eq!(dq.abs(), 1);
        prev = cur;
    }
}

#[test]
fn runtime_schema_send_view_promotion_never_silently_corrupts_hidden_fields() {
    let schema = ComponentSchema::new("VehicleState", 1, VEHICLE_FIELDS).unwrap();
    assert_eq!(schema.word_count(), 11);

    let px_base = q_abs_from_f64(255.999_023_437_5, POS_AXIS.frac_bits).unwrap();
    let px_next = q_abs_from_f64(256.000_976_562_5, POS_AXIS.frac_bits).unwrap(); // +2 quanta across cell!
    let py = q_abs_from_f64(-12.5, POS_AXIS.frac_bits).unwrap();

    // Server shared shadow at T100: vx = 1500 (+20000 shifted = 21500), fuel = 850.
    let mut base_words = [0u32; 11];
    let [px_lo, px_hi] = i64_to_words(px_base);
    let [py_lo, py_hi] = i64_to_words(py);
    base_words[0] = px_lo;
    base_words[1] = px_hi;
    base_words[2] = py_lo;
    base_words[3] = py_hi;
    base_words[4] = 3; // identity quat32
    base_words[5] = 21_500; // vx = +1500
    base_words[6] = 850; // fuel = 850
    base_words[7] = 42; // driver EntityRef lo
    base_words[8] = 0; // driver EntityRef hi
    base_words[9] = 1; // grounded
    base_words[10] = 99; // model_id

    // Verify dirty high bits are scrubbed cleanly.
    let mut dirty_high = base_words;
    dirty_high[9] |= 0xffff_fffe;
    dirty_high[10] |= 0xffff_f000;
    mask_unused_high_bits(&schema, &mut dirty_high).unwrap();
    assert_eq!(dirty_high, base_words);

    // Step 1: Peer B starts as INTERPOLATED spectator — receives Full(INTERPOLATED) only.
    let mut wire = [0u8; 128];
    let mut w = BitWriter::new(&mut wire);
    schema
        .encode_full(
            schema.validate_words(&base_words).unwrap(),
            ViewMask::INTERPOLATED,
            &mut w,
            None,
        )
        .unwrap();
    let len = w.finish().unwrap();

    let mut peer_b_state = [0u32; 11];
    let mut r = BitReader::new(&wire[..len]);
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    let mode = schema
        .decode_into(
            None,
            ViewMask::INTERPOLATED,
            &mut r,
            &mut budget,
            &mut peer_b_state,
        )
        .unwrap();
    r.finish().unwrap();
    assert_eq!(mode.encoding, StateEncoding::Full);
    // Spectator never received vx or fuel (both stay 0 locally).
    assert_eq!(peer_b_state[5], 0);
    assert_eq!(peer_b_state[6], 0);

    // Step 2: Peer B boards vehicle -> promoted to OWNER | PREDICTED.
    // On server, px moved +2 quanta across cell seam, while vx=21500 and fuel=850 DID NOT CHANGE!
    let mut cur_words = base_words;
    let [nx_lo, nx_hi] = i64_to_words(px_next);
    cur_words[0] = nx_lo;
    cur_words[1] = nx_hi;

    let promoted = ViewMask::OWNER
        .union(ViewMask::PREDICTED)
        .union(ViewMask::INTERPOLATED);
    let mut delta_wire = [0u8; 128];
    let mut dw = BitWriter::new(&mut delta_wire);
    let changed = schema
        .encode_delta(
            schema.validate_words(&base_words).unwrap(),
            schema.validate_words(&cur_words).unwrap(),
            promoted,
            ViewMask::INTERPOLATED,
            &mut dw,
            None,
        )
        .unwrap();
    assert_ne!(changed, 0);
    let dlen = dw.finish().unwrap();

    // Decode on Peer B using its stale spectator baseline!
    let mut decoded_b = [0u32; 11];
    let mut dr = BitReader::new(&delta_wire[..dlen]);
    let mut dbudget = BudgetTracker::new(DecodeBudget::default());
    schema
        .decode_into(
            Some((&peer_b_state, u64::MAX)),
            promoted,
            &mut dr,
            &mut dbudget,
            &mut decoded_b,
        )
        .unwrap();
    dr.finish().unwrap();

    // Newly exposed vx and fuel MUST match server exactly, AND cross-cell px matches!
    assert_eq!(words_to_i64(decoded_b[0], decoded_b[1]), px_next);
    assert_eq!(decoded_b[5], 21_500);
    assert_eq!(decoded_b[6], 850);
    assert_eq!(decoded_b, cur_words);

    // Verify EntityRef discovery without host callbacks.
    let mut refs = [0u64; 4];
    let ref_count = schema.collect_entity_refs(&decoded_b, &mut refs).unwrap();
    assert_eq!(ref_count, 1);
    assert_eq!(refs[0], 42);
}

#[test]
fn bit_writer_atomic_errors_max_full_bits_and_view_filtered_nonzero_dyadic() {
    // 1. Atomic multi-step BitWriter: failed writes leave bits_written untouched.
    let mut small = [0u8; 5]; // 40 bits
    let mut w = BitWriter::new(&mut small);
    assert_eq!(
        w.write_bits_u64(0xFFFF_FFFF_FFFF, 62),
        Err(EncodeError::BufferFull)
    );
    assert_eq!(w.bits_written(), 0);
    w.write_bits(0b101, 3).unwrap();
    assert_eq!(
        w.write_bytes(&[1, 2, 3, 4, 5]),
        Err(EncodeError::BufferFull)
    );
    assert_eq!(w.bits_written(), 3);
    assert_eq!(
        w.write_var_u64(u64::MAX, u64::MAX),
        Err(EncodeError::BufferFull)
    );
    assert_eq!(w.bits_written(), 3);

    // 2. max_full_bits includes the 1-bit StateEncoding header.
    const SINGLE_BYTE_FIELDS: &[FieldDesc] =
        &[FieldDesc::new("id", FieldKind::InternedId { bits: 8 })];
    let s = ComponentSchema::new("Tiny", 1, SINGLE_BYTE_FIELDS).unwrap();
    assert_eq!(s.max_full_bits(), 9);
    let mut exact = [0; 2];
    let mut writer = BitWriter::new(&mut exact);
    s.encode_full(
        s.validate_words(&[0xAB]).unwrap(),
        ViewMask::ALL,
        &mut writer,
        None,
    )
    .unwrap();
    assert_eq!(writer.bits_written(), 9);

    // 3. View-filtered decode -> re-encode with hidden non-zero-origin DyadicI64 succeeds.
    const NONZERO_AXIS: DyadicAxisConfig = DyadicAxisConfig {
        frac_bits: 10,
        cell_bits: 18,
        cell_min: 10,
        cell_max: 20,
    };
    const HIDDEN_FIELDS: &[FieldDesc] = &[
        FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 100 })
            .with_view(ViewMask::PUBLIC),
        FieldDesc::new("secret_pos", FieldKind::DyadicI64(NONZERO_AXIS)).with_view(ViewMask::OWNER),
    ];
    let hs = ComponentSchema::new("HiddenOrigin", 1, HIDDEN_FIELDS).unwrap();
    let valid_q = join_cell(
        CellCoord {
            cell: 12,
            local: 500,
        },
        NONZERO_AXIS,
    )
    .unwrap();
    let [lo, hi] = i64_to_words(valid_q);
    let server_words = [77, lo, hi];

    let mut wire = [0u8; 32];
    let mut ew = BitWriter::new(&mut wire);
    hs.encode_full(
        hs.validate_words(&server_words).unwrap(),
        ViewMask::PUBLIC,
        &mut ew,
        None,
    )
    .unwrap();
    let len = ew.finish().unwrap();

    // Relay decodes PUBLIC view: hidden `secret_pos` stays `[0, 0]` (cell 0 < cell_min 10).
    let mut relay_words = [0u32; 3];
    let mut r = BitReader::new(&wire[..len]);
    let mut bt = BudgetTracker::new(DecodeBudget::default());
    hs.decode_into(None, ViewMask::PUBLIC, &mut r, &mut bt, &mut relay_words)
        .unwrap();
    assert_eq!(relay_words, [77, 0, 0]);

    assert!(hs.validate_words(&relay_words).is_err());
    let projection = hs
        .validate_words_for_view(&relay_words, ViewMask::PUBLIC)
        .unwrap();
    let mut wire2 = [0u8; 32];
    let mut ew2 = BitWriter::new(&mut wire2);
    assert_eq!(
        hs.encode_full(projection, ViewMask::ALL, &mut ew2, None),
        Err(EncodeError::InvalidSchema)
    );
    hs.encode_full(projection, ViewMask::PUBLIC, &mut ew2, None)
        .unwrap();
    let len2 = ew2.finish().unwrap();
    assert_eq!(&wire[..len], &wire2[..len2]);

    assert_eq!(
        q_abs_to_f64(1i64 << 25, 25),
        Err(EncodeError::InvalidSchema)
    );
    assert_eq!(q_abs_from_f64(0.0, 25), Err(EncodeError::InvalidSchema));
}

#[cfg(feature = "alloc")]
#[test]
fn schema_table_fingerprint_is_registration_order_independent() {
    let s1 = ComponentSchema::new("VehicleState", 1, VEHICLE_FIELDS).unwrap();
    const HEALTH_FIELDS: &[FieldDesc] = &[
        FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1000 }),
        FieldDesc::new("alive", FieldKind::Bool),
    ];
    let s2 = ComponentSchema::new("Health", 1, HEALTH_FIELDS).unwrap();

    let mut t_ab = SchemaTable::new();
    t_ab.register(s1).unwrap();
    t_ab.register(s2).unwrap();

    let mut t_ba = SchemaTable::new();
    t_ba.register(s2).unwrap();
    t_ba.register(s1).unwrap();

    assert_eq!(t_ab.fingerprint(), t_ba.fingerprint());
    assert_eq!(t_ab.get(s1.id()).unwrap().name(), "VehicleState");
    assert_eq!(t_ab.get(s2.id()).unwrap().name(), "Health");
}

#[test]
fn untrusted_fuzz_sweep_never_panics_and_respects_budget() {
    let schema = ComponentSchema::new("VehicleState", 1, VEHICLE_FIELDS).unwrap();
    let baseline = [0u32, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0];
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_u64 = || {
        rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    for _ in 0..5_000 {
        let len = (next_u64() as usize) % 48;
        let mut bytes = [0u8; 48];
        for chunk in bytes[..len].chunks_mut(8) {
            let v = next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        let mut reader = BitReader::new(&bytes[..len]);
        let mut budget = BudgetTracker::new(DecodeBudget {
            max_total_work_units: 16,
            ..DecodeBudget::default()
        });
        let mut out = [0u32; 11];
        if schema
            .decode_into(
                Some((&baseline, u64::MAX)),
                ViewMask::ALL,
                &mut reader,
                &mut budget,
                &mut out,
            )
            .is_ok()
        {
            // Any accepted decoded state must pass full wire validation!
            schema.validate_words(&out).unwrap();
        }
    }
}

#[cfg(feature = "verim")]
#[test]
fn verim_codec_integration_matches_wire_gates() {
    use reelback_wire::quant::verim_codec;
    use verim::{Quat, Vec3};

    let q = Quat::from_axis_angle(Vec3::Y, 0.75);
    let p32 = verim_codec::pack_quat32(q).unwrap();
    let u32_q = verim_codec::unpack_quat32(p32).unwrap();
    assert!(q.dot(u32_q).abs() > 0.9999);

    let p62 = verim_codec::pack_quat62(q).unwrap();
    let u62_q = verim_codec::unpack_quat62(p62).unwrap();
    assert!(q.dot(u62_q).abs() > 0.999_999);

    assert_eq!(
        verim_codec::pack_quat32(Quat::from_xyzw(f32::NAN, 0.0, 0.0, 1.0)),
        Err(EncodeError::NonFiniteFloat)
    );
    let q_code = verim_codec::quantize_bounded_f32(12.5, -100.0, 100.0, 16).unwrap();
    let deq = verim_codec::dequantize_bounded_f32(q_code, -100.0, 100.0, 16).unwrap();
    assert!((deq - 12.5).abs() < 0.005);
}

#[test]
fn reserved_view_mask_bits_are_rejected_everywhere() {
    for raw in 0..=255 {
        assert_eq!(
            ViewMask::from_bits(raw).map(ViewMask::bits),
            (raw < 16).then_some(raw)
        );
    }
}
#[test]
fn shared_fields_intersect_after_projection_and_missing_inputs_only_block_inheritance() {
    use reelback_wire::*;
    static FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("both", FieldKind::BoundedU32 { min: 0, max: 1023 })
            .with_residual_bits(4)
            .with_view(ViewMask::PUBLIC.union(ViewMask::OWNER)),
        FieldDesc::new("private", FieldKind::BoundedU32 { min: 0, max: 255 })
            .with_view(ViewMask::OWNER),
    ];
    let schema = ComponentSchema::new("Shared", 1, &FIELDS).unwrap();
    let public = ViewMask::PUBLIC;
    let owner = ViewMask::OWNER;
    for base in [[200, 19], [1024, 19]] {
        let current = [201, 0];
        let mut bytes = [0; 32];
        let mut profiled = [0; 32];
        let mut a = BitWriter::new(&mut bytes);
        let mut b = BitWriter::new(&mut profiled);
        if base[0] > 1023 {
            assert!(schema.validate_words(&base).is_err());
            continue;
        }
        let normal = schema.encode_delta(
            schema.validate_words(&base).unwrap(),
            schema.validate_words(&current).unwrap(),
            public,
            owner,
            &mut a,
            None,
        );
        let prof = schema.encode_delta(
            schema.validate_words(&base).unwrap(),
            schema.validate_words(&current).unwrap(),
            public,
            owner,
            &mut b,
            Some(&mut FieldBitStats::new()),
        );
        normal.unwrap();
        prof.unwrap();
        assert_eq!(a.bits_written(), 7);
        assert_eq!(a.bits_written(), b.bits_written());
        let len = a.finish().unwrap();
        assert_eq!(b.finish().unwrap(), len);
        assert_eq!(bytes, profiled);
        for mask in [0, 1] {
            let mut reader = BitReader::new(&bytes[..len]);
            let mut out = [42; 2];
            let mode = schema
                .decode_into(
                    Some((&base, mask)),
                    public,
                    &mut reader,
                    &mut BudgetTracker::new(DecodeBudget::default()),
                    &mut out,
                )
                .unwrap();
            reader.finish().unwrap();
            assert_eq!(mode.materialized_mask == 1, mask == 1);
            if mask == 1 {
                assert_eq!(out, current);
            }
        }
    }
    for (acked, current, available, success) in [
        (ViewMask::NONE, [5, 0], 0, true),
        (public, [900, 0], 0, true),
    ] {
        let base = [5, 77];
        let mut bytes = [0; 32];
        let mut writer = BitWriter::new(&mut bytes);
        schema
            .encode_delta(
                schema.validate_words(&base).unwrap(),
                schema.validate_words(&current).unwrap(),
                public,
                acked,
                &mut writer,
                None,
            )
            .unwrap();
        let len = writer.finish().unwrap();
        let mut reader = BitReader::new(&bytes[..len]);
        let mut out = [0; 2];
        let mode = schema
            .decode_into(
                Some((&base, available)),
                public,
                &mut reader,
                &mut BudgetTracker::new(DecodeBudget::default()),
                &mut out,
            )
            .unwrap();
        assert_eq!(mode.materialized_mask == 1, success);
        reader.finish().unwrap();
    }
}

#[test]
fn schema_names_optional_references() {
    use reelback_wire::{ComponentSchema, EncodeError, FieldDesc, FieldKind};
    const DUP: &[FieldDesc] = &[FieldDesc::new("a", FieldKind::Bool); 2];
    assert!(matches!(
        ComponentSchema::new("Dup", 1, DUP),
        Err(EncodeError::InvalidSchema)
    ));
    const FIELDS: &[FieldDesc] = &[
        FieldDesc::new("target_present", FieldKind::Bool),
        FieldDesc::new("target_value", FieldKind::EntityRef),
    ];
    let plain = ComponentSchema::new("Ref", 1, FIELDS).unwrap();
    assert_eq!(plain.collect_entity_refs(&[0, 42, 0], &mut [0]), Ok(1));
    const OPTIONAL: &[FieldDesc] = &[FIELDS[0], FIELDS[1].with_optional_presence_index(0)];
    let schema = ComponentSchema::new("Ref", 1, OPTIONAL).unwrap();
    assert_ne!(schema.fingerprint(), plain.fingerprint());
    let mut refs = [0];
    assert_eq!(schema.collect_entity_refs(&[0, 42, 0], &mut refs), Ok(0));
    assert_eq!(schema.collect_entity_refs(&[1, 42, 0], &mut refs), Ok(1));
    assert_eq!(refs, [42]);
}

#[test]
fn mask_width_boundaries_match_profiled_bytes() {
    use reelback_wire::FieldBitStats;
    const INVALID: &[FieldDesc] = &[FieldDesc::new("x", FieldKind::Bool).with_view(ViewMask::NONE)];
    assert!(matches!(
        ComponentSchema::new("Invalid", 1, INVALID),
        Err(EncodeError::InvalidSchema)
    ));
    for n in [30, 31, 62, 63, 64] {
        let fields = (0..n)
            .map(|i| FieldDesc::new(Box::leak(i.to_string().into_boxed_str()), FieldKind::Bool))
            .collect::<Vec<_>>()
            .leak();
        let schema = ComponentSchema::new("Edges", 1, fields).unwrap();
        let base = vec![0; n];
        let current = vec![1; n];
        let v = ViewMask::ALL;
        for delta in [false, true] {
            let mut a = [0; 32];
            let mut b = [0; 32];
            let mut stats = FieldBitStats::new();
            let mut plain = BitWriter::new(&mut a);
            let mut profiled = BitWriter::new(&mut b);
            if delta {
                assert!(
                    schema
                        .encode_delta(
                            schema.validate_words(&base).unwrap(),
                            schema.validate_words(&current).unwrap(),
                            v,
                            v,
                            &mut plain,
                            None
                        )
                        .unwrap()
                        != 0
                );
                assert_eq!(
                    schema
                        .encode_delta(
                            schema.validate_words(&base).unwrap(),
                            schema.validate_words(&current).unwrap(),
                            v,
                            v,
                            &mut profiled,
                            Some(&mut stats)
                        )
                        .unwrap(),
                    u64::MAX >> (64 - n)
                );
            } else {
                schema
                    .encode_full(
                        schema.validate_words(&current).unwrap(),
                        v,
                        &mut plain,
                        None,
                    )
                    .unwrap();
                schema
                    .encode_full(
                        schema.validate_words(&current).unwrap(),
                        v,
                        &mut profiled,
                        Some(&mut stats),
                    )
                    .unwrap();
            }
            assert_eq!(stats.total_bits(), plain.bits_written() as u64);
            assert_eq!(plain.finish(), profiled.finish());
            assert_eq!(a, b);
        }
    }
}
#[cfg(feature = "verim")]
#[test]
fn strict_quantizers_reject_clipping() {
    use reelback_wire::quant::verim_codec::*;
    for x in [-2.0, 2.0] {
        assert_eq!(try_quantize_unit_f32(x), Err(EncodeError::ValueOutOfRange));
        assert_eq!(
            try_quantize_bounded_f32(x, -1., 1., 8),
            Err(EncodeError::ValueOutOfRange)
        );
        assert_eq!(quantize_unit_f32(x), quantize_unit_f32(x.signum()));
        assert_eq!(
            quantize_bounded_f32(x, -1., 1., 8),
            quantize_bounded_f32(x.signum(), -1., 1., 8)
        );
    }
    assert_eq!(dequantize_bounded_f32(0, -0., 1., 8).unwrap().to_bits(), 0);
}

#[cfg(feature = "alloc")]
#[test]
fn validated_storage_cannot_cross_schemas_or_emit_empty_deltas() {
    use reelback_wire::{FieldBitStats, ValidatedWordArena, ValidatedWordSlab};
    static FIELDS: [FieldDesc; 1] = [FieldDesc::new("value", FieldKind::Bool)];
    let first = ComponentSchema::new("A", 1, &FIELDS).unwrap();
    let second = ComponentSchema::new("B", 1, &FIELDS).unwrap();
    let words = first.validate_words(&[1]).unwrap();
    let other = second.validate_words(&[1]).unwrap();
    let mut arena = ValidatedWordArena::new();
    let slot = arena.push(words);
    let mut history = ValidatedWordSlab::new(words, 2).unwrap();
    assert_eq!(history.set(1, other), Err(EncodeError::InvalidSchema));
    let mut stats = FieldBitStats::new();
    let mut data = [0xff; 4];
    let mut writer = BitWriter::new(&mut data);
    writer.write_bits(5, 3).unwrap();
    let view = ViewMask::ALL;
    assert_eq!(
        first.encode_delta(
            history.get(1).unwrap(),
            arena.get(slot).unwrap(),
            view,
            view,
            &mut writer,
            Some(&mut stats)
        ),
        Ok(0)
    );
    arena.set(slot, other).unwrap();
    assert_eq!(
        first.encode_full(arena.get(slot).unwrap(), view, &mut writer, None),
        Err(EncodeError::InvalidSchema)
    );
    assert_eq!(
        first.encode_delta(other, words, view, view, &mut writer, None),
        Err(EncodeError::InvalidSchema)
    );
    assert_eq!(writer.bits_written(), 3);
    assert_eq!(stats, FieldBitStats::new());
}

#[test]
fn byte_reader_checks_offsets_lengths_and_trailing_data() {
    use reelback_wire::ByteReader;
    let bytes = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut cursor = ByteReader::new(&bytes);
    assert_eq!(cursor.read_u8(), Ok(1));
    assert_eq!(cursor.read_u16_le(), Ok(0x0302));
    assert_eq!(cursor.read_u32_le(), Ok(0x07060504));
    assert_eq!(
        cursor.read_bytes(usize::MAX),
        Err(DecodeError::UnexpectedEof)
    );
    assert_eq!(cursor.remaining(), 1);
    assert_eq!(cursor.finish(), Err(DecodeError::TrailingData));
    assert_eq!(cursor.read_bytes(1), Ok(&[8][..]));
    assert_eq!(cursor.finish(), Ok(()));
    assert_eq!(
        ByteReader::new(&bytes).read_u64_le(),
        Ok(u64::from_le_bytes(bytes))
    );
    assert!(ByteReader::at(&bytes, 9).is_err());
}

#[cfg(feature = "verim")]
#[test]
fn zero_quaternion_is_finite_but_invalid() {
    use reelback_wire::quant::verim_codec::*;
    let q = verim::Quat::from_xyzw(0., -0., 0., 0.);
    assert_eq!(pack_quat32(q), Err(EncodeError::InvalidQuantizedState));
    assert_eq!(pack_quat62(q), Err(EncodeError::InvalidQuantizedState));
}

#[test]
fn optional_delta_skips_absent_values_and_checks_missing_baselines() {
    const FIELDS: &[FieldDesc] = &[
        FieldDesc::new("present", FieldKind::Bool),
        FieldDesc::new("value", FieldKind::EnumU32 { max: 2 }).with_optional_presence_index(0),
    ];
    let schema = ComponentSchema::new("Opt", 1, FIELDS).unwrap();
    let view = ViewMask::ALL;
    let some = schema.validate_words(&[1, 2]).unwrap();
    let none = schema.validate_words(&[0, 0]).unwrap();
    assert!(schema.validate_words(&[0, 2]).is_err());
    let mut bytes = [0xff];
    let mut writer = BitWriter::new(&mut bytes);
    assert_eq!(
        schema.encode_delta(some, none, view, view, &mut writer, None),
        Ok(1)
    );
    assert_eq!(writer.bits_written(), 4); // tag, two mask bits, false
    writer.finish().unwrap();
    let mut out = [42; 2];
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    let result = schema
        .decode_into(
            None,
            view,
            &mut BitReader::new(&bytes),
            &mut budget,
            &mut out,
        )
        .unwrap();
    assert_eq!(result.materialized_mask, 3);
    assert_eq!(out, [0, 0]);
    // Dirty payload with an inherited, unavailable flag. Absolute codes
    // still pass through the enum range gate, but cannot be applied.
    let mut reader = BitReader::new(&[0b101101]);
    let result = schema
        .decode_into(None, view, &mut reader, &mut budget, &mut out)
        .unwrap();
    reader.finish().unwrap();
    assert_eq!(result.materialized_mask, 0);
    assert_eq!(out, [0, 0]);
    for byte in [0b111101, 0b00111] {
        assert_eq!(
            schema.decode_into(
                None,
                view,
                &mut BitReader::new(&[byte]),
                &mut budget,
                &mut out
            ),
            Err(DecodeError::ValueOutOfRange)
        );
    }
}
