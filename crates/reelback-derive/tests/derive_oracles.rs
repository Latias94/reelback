//! Oracle tests for `#[derive(Replicate)]` integrating with `SchemaTable` and delta bit-codecs.

use reelback_derive::{Replicate, ReplicateEnum};
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, DecodeBudget, DecodeError, EncodeError, FieldKind,
    ReplicateShadow, SchemaTable, ViewMask,
};

#[derive(Debug, Clone, PartialEq, Replicate)]
#[reelback(name = "PlayerKinematics", version = 2)]
struct PlayerKinematics {
    #[reelback(bool, view = "public")]
    grounded: bool,
    #[reelback(bounded_u32(min = 0, max = 100), view = "public", residual_bits = 4)]
    health: u32,
    #[reelback(bounded_i32(min = -500, max = 500), view = "owner", residual_bits = 6)]
    stamina_delta: i32,
    #[reelback(
        dyadic_i64(frac_bits = 10, cell_bits = 16, cell_min = -1024, cell_max = 1024),
        residual_bits = 12
    )]
    pos_x: i64,
    #[reelback(sim_f32, view = "public")]
    speed: f32,
    #[reelback(entity_ref, view = "public")]
    vehicle_entity: u64,
    #[reelback(interned_id(bits = 12), view = "public")]
    weapon_skin: u32,
}

// Re-export alias verifying custom `crate_path` and field hygiene (including field named `words`!).
mod custom_wire_alias {
    pub use reelback_wire as wire_reexport;
}

#[derive(Debug, Clone, PartialEq, Replicate)]
#[reelback(
    name = "OrientationAndHygiene",
    version = 1,
    crate_path = "custom_wire_alias::wire_reexport"
)]
struct OrientationAndHygiene {
    // Field intentionally named `words` to verify macro hygiene does not shadow slice parameter!
    #[reelback(unit_i16, view = "public", residual_bits = 6)]
    words: i16,
    #[reelback(quat32, view = "public")]
    rot32: u32,
    #[reelback(quat62, view = "interpolated")]
    rot62: u64,
    #[reelback(interned_id(bits = 32), view = "owner")]
    full_u32_id: u32,
}

#[test]
fn derive_replicate_roundtrips_schema_table_full_delta_and_view_filtering() {
    let schema = PlayerKinematics::component_schema().unwrap();
    assert_eq!(schema.name(), "PlayerKinematics");
    assert_eq!(schema.version(), 2);

    let mut table = SchemaTable::new();
    let id = table.register(schema).unwrap();
    assert_eq!(table.get(id).unwrap().word_count(), schema.word_count());

    let p0 = PlayerKinematics {
        grounded: true,
        health: 95,
        stamina_delta: -25,
        pos_x: 65_530, // near cell boundary
        speed: 12.5,
        vehicle_entity: 0x0001_0002_0003_0004,
        weapon_skin: 1024,
    };
    let p1 = PlayerKinematics {
        grounded: true,
        health: 90,
        stamina_delta: 40, // owner-only field changed!
        pos_x: 65_542,     // crossed cell boundary (+12 dyadic units!)
        speed: 12.5,
        vehicle_entity: 0x0001_0002_0003_0004,
        weapon_skin: 1024,
    };

    let mut w0 = vec![0u32; schema.word_count()];
    let mut w1 = vec![0u32; schema.word_count()];
    p0.encode_shadow(&mut w0).unwrap();
    p1.encode_shadow(&mut w1).unwrap();
    assert_eq!(PlayerKinematics::decode_shadow(&w0).unwrap(), p0);
    assert_eq!(PlayerKinematics::decode_shadow(&w1).unwrap(), p1);

    // Encode Full -> Decode -> Residual Delta (ALL views) -> exact algebraic closure!
    let mut buf = [0u8; 256];
    let mut writer = BitWriter::new(&mut buf);
    schema
        .encode_full(
            schema.validate_words(&w0).unwrap(),
            ViewMask::ALL,
            &mut writer,
            None,
        )
        .unwrap();
    let full_len = writer.finish().unwrap();

    let mut rx_words = vec![0u32; schema.word_count()];
    let mut reader = BitReader::new(&buf[..full_len]);
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    let full = schema
        .decode_into(None, ViewMask::ALL, &mut reader, &mut budget, &mut rx_words)
        .unwrap();
    assert_eq!(
        full.materialized_mask,
        schema.fields_for_view(ViewMask::ALL)
    );
    reader.finish().unwrap();
    assert_eq!(PlayerKinematics::decode_shadow(&rx_words).unwrap(), p0);

    let mut delta_buf = [0u8; 256];
    let mut dw = BitWriter::new(&mut delta_buf);
    let changed = schema
        .encode_delta(
            schema.validate_words(&w0).unwrap(),
            schema.validate_words(&w1).unwrap(),
            ViewMask::ALL,
            ViewMask::ALL,
            &mut dw,
            None,
        )
        .unwrap();
    assert_ne!(changed, 0);
    let delta_len = dw.finish().unwrap();
    assert!(
        delta_len < full_len,
        "residual delta should be strictly smaller than full"
    );

    let base_rx = rx_words.clone();
    let mut dr = BitReader::new(&delta_buf[..delta_len]);
    let delta = schema
        .decode_into(
            Some((&base_rx, full.materialized_mask)),
            ViewMask::ALL,
            &mut dr,
            &mut budget,
            &mut rx_words,
        )
        .unwrap();
    assert_eq!(
        delta.materialized_mask,
        schema.fields_for_view(ViewMask::ALL)
    );
    dr.finish().unwrap();
    assert_eq!(PlayerKinematics::decode_shadow(&rx_words).unwrap(), p1);

    // Deterministic wire gate check: NaN `speed` MUST be rejected on encode!
    let mut bad = p0.clone();
    bad.speed = f32::NAN;
    assert_eq!(bad.encode_shadow(&mut w0), Err(EncodeError::NonFiniteFloat));

    // Out-of-range bounded_u32 MUST be rejected!
    let mut bad_hp = p0;
    bad_hp.health = 101;
    assert_eq!(
        bad_hp.encode_shadow(&mut w0),
        Err(EncodeError::ValueOutOfRange)
    );

    // Corrupted shadow word for bool (`2`) MUST be rejected on decode!
    let mut bad_words = w1.clone();
    bad_words[0] = 2;
    assert_eq!(
        PlayerKinematics::decode_shadow(&bad_words),
        Err(DecodeError::ValueOutOfRange)
    );
}

#[test]
fn derive_replicate_covers_unit_i16_quat32_quat62_crate_path_and_words_hygiene() {
    let schema = OrientationAndHygiene::component_schema().unwrap();
    // 1 (unit_i16) + 1 (quat32) + 2 (quat62) + 1 (interned_id 32) = 5 words.
    assert_eq!(schema.word_count(), 5);

    // Identity quaternion in smallest-three packing: bits 0..2 = largest_idx (3 = w), a=b=c=0.
    let id_q32: u32 = 3u32;
    let id_q62: u64 = 3u64;
    let state = OrientationAndHygiene {
        words: -12_345,
        rot32: id_q32,
        rot62: id_q62,
        full_u32_id: u32::MAX,
    };

    let mut words = vec![0u32; schema.word_count()];
    state.encode_shadow(&mut words).unwrap();
    assert_eq!(OrientationAndHygiene::decode_shadow(&words).unwrap(), state);

    // Reserved i16::MIN for unit_i16 MUST be rejected with InvalidQuantizedState.
    let mut bad_unit = state.clone();
    bad_unit.words = i16::MIN;
    assert_eq!(
        bad_unit.encode_shadow(&mut words),
        Err(EncodeError::InvalidQuantizedState)
    );

    // Non-zero high bits above bit 61 on quat62 MUST be rejected on encode.
    let mut bad_q62 = state.clone();
    bad_q62.rot62 = id_q62 | (1u64 << 62);
    assert_eq!(
        bad_q62.encode_shadow(&mut words),
        Err(EncodeError::InvalidQuantizedState)
    );

    // Quaternion sphere overflow on quat32 (all 3 smallest components at +511 -> 3*511^2 > 2*511^2).
    let mut overflow_q32 = state;
    overflow_q32.rot32 = 3u32 | (511u32 << 2) | (511u32 << 12) | (511u32 << 22);
    assert_eq!(
        overflow_q32.encode_shadow(&mut words),
        Err(EncodeError::InvalidQuantizedState)
    );

    // High-bit corruption in quat62 shadow word MUST be rejected on decode.
    let mut corrupted = words.clone();
    corrupted[3] |= 1u32 << 30;
    assert_eq!(
        OrientationAndHygiene::decode_shadow(&corrupted),
        Err(DecodeError::InvalidPadding)
    );
}

// Verify P2-8 (`const FIELDS` shadowing), P2-9 (conflicting `from` trait in scope),
// and P1-9 (partial-view decode when hidden `dyadic_i64` domain excludes 0).
mod hygiene_and_partial_view {
    use reelback_derive::Replicate;
    use reelback_wire::{
        BitReader, BitWriter, BudgetTracker, DecodeBudget, DecodeError, ReplicateShadow, ViewMask,
    };

    const FIELDS: u32 = 100;

    #[allow(dead_code)]
    trait ShadowingFrom {
        fn from(_: u32) -> Self;
    }
    impl ShadowingFrom for u64 {
        fn from(v: u32) -> Self {
            v as u64
        }
    }

    #[derive(Debug, Clone, PartialEq, Replicate)]
    struct NonZeroOriginOwnerComponent {
        #[reelback(bounded_u32(min = 0, max = FIELDS), view = "public")]
        public_score: u32,
        // Hidden to ViewMask::PUBLIC and valid cell domain [10, 20] EXCLUDES 0!
        #[reelback(
            dyadic_i64(frac_bits = 8, cell_bits = 12, cell_min = 10, cell_max = 20),
            view = "owner"
        )]
        owner_secret_coord: i64,
    }

    #[test]
    fn derive_partial_view_apply_skips_hidden_non_zero_dyadic_and_resists_shadowing() {
        let schema = NonZeroOriginOwnerComponent::component_schema().unwrap();
        let src = NonZeroOriginOwnerComponent {
            public_score: 88,
            owner_secret_coord: 12 * (1i64 << 12) + 42,
        };
        let mut src_words = vec![0u32; schema.word_count()];
        src.encode_shadow(&mut src_words).unwrap();

        let mut buf = [0u8; 64];
        let mut w = BitWriter::new(&mut buf);
        schema
            .encode_full(
                schema.validate_words(&src_words).unwrap(),
                ViewMask::PUBLIC,
                &mut w,
                None,
            )
            .unwrap();
        let len = w.finish().unwrap();

        let mut rx_words = vec![0u32; schema.word_count()];
        let mut r = BitReader::new(&buf[..len]);
        let mut budget = BudgetTracker::new(DecodeBudget::default());
        schema
            .decode_into(None, ViewMask::PUBLIC, &mut r, &mut budget, &mut rx_words)
            .unwrap();
        r.finish().unwrap();

        // Full `decode_shadow` rightly rejects zeroed hidden dyadic field outside [10, 20].
        assert_eq!(
            NonZeroOriginOwnerComponent::decode_shadow(&rx_words),
            Err(DecodeError::ValueOutOfRange)
        );

        // `apply_shadow_for_view(PUBLIC)` updates `public_score` cleanly and preserves hidden field!
        let mut observer_comp = NonZeroOriginOwnerComponent {
            public_score: 0,
            owner_secret_coord: 15 * (1i64 << 12) + 9,
        };
        observer_comp
            .apply_shadow_for_view(&rx_words, ViewMask::PUBLIC)
            .unwrap();
        assert_eq!(observer_comp.public_score, 88);
        assert_eq!(observer_comp.owner_secret_coord, 15 * (1i64 << 12) + 9);
    }

    #[derive(Debug, Clone, PartialEq, Replicate)]
    struct AtomicPartialViewComponent {
        #[reelback(bounded_u32(min = 0, max = 100), view = "public")]
        first: u32,
        #[reelback(bounded_u32(min = 10, max = 20), view = "public")]
        second: u32,
        #[reelback(bounded_u32(min = 0, max = 50), view = "owner")]
        hidden: u32,
    }

    struct ManualFullOnly(u32);
    static MANUAL_FIELDS: [reelback_wire::FieldDesc; 1] = [reelback_wire::FieldDesc::new(
        "v",
        reelback_wire::FieldKind::BoundedU32 { min: 0, max: 10 },
    )
    .with_view(ViewMask::PUBLIC)];

    impl ReplicateShadow for ManualFullOnly {
        fn component_schema() -> Result<reelback_wire::ComponentSchema, reelback_wire::EncodeError>
        {
            reelback_wire::ComponentSchema::new("ManualFullOnly", 1, &MANUAL_FIELDS)
        }
        fn encode_shadow(&self, out_words: &mut [u32]) -> Result<(), reelback_wire::EncodeError> {
            out_words[0] = self.0;
            Ok(())
        }
        fn decode_shadow(words: &[u32]) -> Result<Self, DecodeError> {
            Ok(Self(words[0]))
        }
    }

    #[test]
    fn td04_apply_shadow_for_view_is_atomic_and_default_fails_closed_on_partial_views() {
        // 1. Derived two-phase apply must NOT partially mutate `first` when `second` is invalid!
        let mut target = AtomicPartialViewComponent {
            first: 7,
            second: 15,
            hidden: 42,
        };
        let bad_words = [99u32, 250u32, 0u32]; // `first` valid (99), `second` out of [10, 20]!
        assert_eq!(
            target.apply_shadow_for_view(&bad_words, ViewMask::PUBLIC),
            Err(DecodeError::ValueOutOfRange)
        );
        assert_eq!(
            target,
            AtomicPartialViewComponent {
                first: 7,
                second: 15,
                hidden: 42
            },
            "failed partial-view apply must leave target completely untouched"
        );
        // Invalid reserved view bits fail closed too.
        assert!(ViewMask::from_bits(0x10).is_none());

        // 2. Default `ReplicateShadow::apply_shadow_for_view` rejects partial views fail-closed
        //    so manual impls cannot silently overwrite hidden fields!
        let mut manual = ManualFullOnly(3);
        assert_eq!(
            manual.apply_shadow_for_view(&[9], ViewMask::PUBLIC),
            Err(DecodeError::SchemaMismatch)
        );
        assert_eq!(manual.0, 3);
        manual.apply_shadow_for_view(&[9], ViewMask::ALL).unwrap();
        assert_eq!(manual.0, 9);
    }
}

#[derive(Debug, Copy, Clone, PartialEq, ReplicateEnum)]
#[repr(u16)]
enum Mode {
    Idle = 7,
    Moving = 25,
    Waiting = 99,
}

#[test]
fn schema_resolves_self_in_associated_types_and_bounds() {
    trait HasMode {
        type Mode;
    }
    #[derive(Debug, PartialEq, Replicate)]
    struct Player {
        #[reelback(enum_u32)]
        mode: <Self as HasMode>::Mode,
        #[reelback(bounded_u32(min = 0, max = Self::MAX_HP))]
        hp: u32,
    }
    impl HasMode for Player {
        type Mode = Mode;
    }
    impl Player {
        const MAX_HP: u32 = 100;
    }
    let mut player = Player {
        mode: Mode::Moving,
        hp: Player::MAX_HP,
    };
    let mut words = vec![0; Player::component_schema().unwrap().word_count()];
    player.encode_shadow(&mut words).unwrap();
    assert_eq!(Player::decode_shadow(&words).unwrap(), player);
    player.hp += 1;
    assert_eq!(
        player.encode_shadow(&mut words),
        Err(EncodeError::ValueOutOfRange)
    );
}

#[allow(non_upper_case_globals)]
mod pattern_hygiene {
    use super::*;

    const __val: u32 = 0;
    const __i: usize = 0;
    const __reelback_value: u32 = 0;

    #[derive(Debug, PartialEq, Replicate)]
    struct Scores {
        #[reelback(bounded_u32(min = 0, max = 100))]
        bonus: Option<u32>,
        #[reelback(bounded_u32(min = 0, max = 100))]
        rounds: [u32; 2],
    }

    #[test]
    fn module_constants_do_not_capture_pattern_bindings() {
        let scores = Scores {
            bonus: Some(7),
            rounds: [11, 42],
        };
        let mut words = vec![0; Scores::component_schema().unwrap().word_count()];
        scores.encode_shadow(&mut words).unwrap();
        let mut target = Scores {
            bonus: None,
            rounds: [__val, __reelback_value],
        };
        assert_eq!(words[__i], 1);
        target.apply_shadow_for_view(&words, ViewMask::ALL).unwrap();
        assert_eq!(target, scores);
    }
}

#[test]
fn enum_ordinals_and_custom_discriminants_obey_both_gates() {
    #[derive(Debug, Copy, Clone, PartialEq, ReplicateEnum)]
    enum Single {
        Only,
    }
    use reelback_wire::ReplicatedEnum;
    assert_eq!(Single::MAX_ORDINAL, 0);
    assert_eq!(Single::from_wire(0), Ok(Single::Only));
    assert!(Single::from_wire(1).is_err());
    assert_eq!(Mode::MAX_ORDINAL, 2);
    assert_eq!(Mode::TAG, "Idle=0;Moving=1;Waiting=2;");
    for (raw, value) in [(0, Mode::Idle), (1, Mode::Moving), (2, Mode::Waiting)] {
        assert_eq!(value.to_wire(), raw);
        assert_eq!(Mode::from_wire(raw), Ok(value));
    }
    assert!(Mode::from_wire(3).is_err());

    #[derive(Debug, Copy, Clone, PartialEq)]
    struct Sparse(u32);
    impl From<Sparse> for u32 {
        fn from(v: Sparse) -> Self {
            v.0
        }
    }
    impl TryFrom<u32> for Sparse {
        type Error = ();
        fn try_from(raw: u32) -> Result<Self, ()> {
            match raw {
                0 | 2 | 4 => Ok(Self(raw)),
                _ => Err(()),
            }
        }
    }
    const LIMIT: u32 = 1;
    #[derive(Debug, PartialEq, Replicate)]
    struct Pair {
        #[reelback(enum_u32, residual_bits = 3, view = "owner")]
        mode: Mode,
        #[reelback(enum_u32(max = LIMIT + 1, tag = "sparse.v1"))]
        code: Sparse,
    }
    #[derive(Replicate)]
    #[reelback(name = "Pair")]
    struct Remapped {
        #[reelback(enum_u32, residual_bits = 3, view = "owner")]
        mode: Mode,
        #[reelback(enum_u32(max = 2, tag = "sparse.v2"))]
        code: Sparse,
    }
    let schema = Pair::component_schema().unwrap();
    assert_ne!(
        schema.fingerprint(),
        Remapped::component_schema().unwrap().fingerprint()
    );
    let field = schema.fields()[0];
    assert_eq!(field.kind, FieldKind::EnumU32 { max: 2 });
    assert_eq!(field.residual_bits, 3);
    assert_eq!(field.view_mask, ViewMask::OWNER);
    let mut state = Pair {
        mode: Mode::Moving,
        code: Sparse(2),
    };
    let mut words = [0; 2];
    state.encode_shadow(&mut words).unwrap();
    assert_eq!(words, [1, 2]);
    assert_eq!(Pair::decode_shadow(&words).unwrap(), state);
    // 1 is a hole in the mapping. 4 is convertible but exceeds the field limit.
    for bad in [[3, 2], [1, 1], [1, 4]] {
        assert_eq!(Pair::decode_shadow(&bad), Err(DecodeError::ValueOutOfRange));
    }
    state.code = Sparse(1);
    assert_eq!(
        state.encode_shadow(&mut words),
        Err(EncodeError::ValueOutOfRange)
    );
    state.code = Sparse(4);
    assert_eq!(
        state.encode_shadow(&mut words),
        Err(EncodeError::ValueOutOfRange)
    );
}

/// Encode a full frame followed by deltas against the last *received* words.
fn check_wire_sequence<T: ReplicateShadow + PartialEq + core::fmt::Debug>(states: &[T]) {
    let mut table = SchemaTable::new();
    let id = table.register_replicated::<T>().unwrap().id();
    let schema = table.get(id).unwrap();
    assert_eq!(T::word_count().unwrap(), schema.word_count());
    let mut baseline: Option<(Vec<u32>, u64)> = None;
    for state in states {
        let mut words = vec![u32::MAX; schema.word_count()];
        state.encode_shadow(&mut words).unwrap();
        let mut bytes = [0; 512];
        let mut writer = BitWriter::new(&mut bytes);
        if let Some((base, _)) = &baseline {
            assert!(
                schema
                    .encode_delta(
                        schema.validate_words(base).unwrap(),
                        schema.validate_words(&words).unwrap(),
                        ViewMask::ALL,
                        ViewMask::ALL,
                        &mut writer,
                        None
                    )
                    .unwrap()
                    != 0
            );
        } else {
            schema
                .encode_full(
                    schema.validate_words(&words).unwrap(),
                    ViewMask::ALL,
                    &mut writer,
                    None,
                )
                .unwrap();
        }
        let len = writer.finish().unwrap();
        let mut reader = BitReader::new(&bytes[..len]);
        let mut received = vec![0; words.len()];
        let decoded = schema
            .decode_into(
                baseline
                    .as_ref()
                    .map(|(words, mask)| (words.as_slice(), *mask)),
                ViewMask::ALL,
                &mut reader,
                &mut BudgetTracker::new(DecodeBudget::default()),
                &mut received,
            )
            .unwrap();
        reader.finish().unwrap();
        assert_eq!(received, words);
        assert_eq!(&T::decode_shadow(&received).unwrap(), state);
        assert_eq!(
            decoded.materialized_mask,
            schema.fields_for_view(ViewMask::ALL)
        );
        baseline = Some((received, decoded.materialized_mask));
    }
}

#[derive(Debug, Clone, PartialEq, Replicate)]
#[reelback(crate_path = "custom_wire_alias::wire_reexport")]
struct Arrays {
    #[reelback(bool)]
    enabled: [bool; 1],
    #[reelback(bounded_u32(min = 10, max = 100), name = "hp", residual_bits = 4)]
    health: [u32; 3],
    #[reelback(bounded_i32(min = -20, max = 20))]
    velocity: [i32; 2],
    #[reelback(unit_i16)]
    normal: [i16; 2],
    #[reelback(quat32)]
    rot: [u32; 2],
    #[reelback(quat62)]
    precise: [u64; 2],
    #[reelback(dyadic_i64(frac_bits = 8, cell_bits = 12, cell_min = -20, cell_max = 20))]
    position: [i64; 2],
    #[reelback(sim_f32)]
    speed: [f32; 2],
    #[reelback(entity_ref)]
    ids: [u64; 2],
    #[reelback(enum_u32)]
    modes: [Mode; 2],
    #[reelback(interned_id(bits = 5), view = "owner")]
    skins: [u32; 2],
}

#[test]
fn arrays_expand_in_order_and_apply_atomically_across_word_widths() {
    let schema = Arrays::component_schema().unwrap();
    assert_eq!(schema.fields().len(), 22);
    assert_eq!(schema.word_count(), 28);
    assert_eq!(schema.fields()[0].name, "enabled_0");
    for (i, field) in schema.fields()[1..4].iter().enumerate() {
        assert_eq!(field.name, format!("hp_{i}"));
        assert_eq!(field.kind, FieldKind::BoundedU32 { min: 10, max: 100 });
        assert_eq!(field.view_mask, ViewMask::ALL);
        assert_eq!(field.residual_bits, 4);
    }
    let initial = Arrays {
        enabled: [true],
        health: [10, 93, 100],
        velocity: [-20, 19],
        normal: [-123, 456],
        rot: [3, 2],
        precise: [3, 1 << 44],
        position: [-8191, 4095],
        speed: [0.5, -1.5],
        ids: [u64::MAX, 7 << 40],
        modes: [Mode::Idle, Mode::Moving],
        skins: [3, 31],
    };
    let mut next = initial.clone();
    next.health[1] -= 2;
    next.position[1] += 2;
    next.modes[1] = Mode::Waiting;
    next.skins[0] = 1;
    check_wire_sequence(&[initial.clone(), next.clone()]);
    let mut words = [0; 28];
    next.encode_shadow(&mut words).unwrap();
    let mut target = initial.clone();
    words[27] = 32;
    target
        .apply_shadow_for_view(&words, ViewMask::PUBLIC)
        .unwrap();
    assert_eq!(
        target,
        Arrays {
            skins: initial.skins,
            ..next.clone()
        }
    );
    target = initial.clone();
    assert_eq!(
        target.apply_shadow_for_view(&words, ViewMask::ALL),
        Err(DecodeError::ValueOutOfRange)
    );
    assert_eq!(target, initial);
    words[25] = 3;
    assert_eq!(
        target.apply_shadow_for_view(&words, ViewMask::PUBLIC),
        Err(DecodeError::ValueOutOfRange)
    );
    assert_eq!(target, initial);
    next.normal[1] = i16::MIN;
    assert_eq!(
        next.encode_shadow(&mut words),
        Err(EncodeError::InvalidQuantizedState)
    );
}

#[derive(Debug, Clone, Default, PartialEq, Replicate)]
struct Options {
    #[reelback(bounded_u32(min = 10, max = 20), name = "hp", residual_bits = 3)]
    health: Option<u32>,
    #[reelback(bounded_i32(min = -40, max = -20))]
    delta: core::option::Option<i32>,
    #[reelback(quat32)]
    rot: std::option::Option<u32>,
    #[reelback(quat62)]
    precise: ::core::option::Option<u64>,
    #[reelback(enum_u32)]
    mode: Option<Mode>,
    #[reelback(dyadic_i64(frac_bits = 8, cell_bits = 12, cell_min = -20, cell_max = -10), view = "owner", residual_bits = 6)]
    secret: Option<i64>,
}

#[test]
fn optional_payloads_use_valid_canonical_words_and_roundtrip_both_transitions() {
    let schema = Options::component_schema().unwrap();
    assert_eq!(schema.fields().len(), 12);
    let fields = schema.fields();
    assert_eq!(fields[0].name, "hp_present");
    assert_eq!(fields[0].kind, FieldKind::Bool);
    assert_eq!(fields[0].residual_bits, 0);
    assert_eq!(fields[1].name, "hp_value");
    assert_eq!(fields[1].residual_bits, 3);
    assert_eq!(fields[10].view_mask, ViewMask::OWNER);
    assert_eq!(fields[11].view_mask, ViewMask::OWNER);
    assert_eq!(fields[10].residual_bits, 0);
    assert_eq!(fields[11].residual_bits, 6);
    let absent = Options::default();
    let mut words = [u32::MAX; 14];
    absent.encode_shadow(&mut words).unwrap();
    assert_eq!(words, [0; 14]);
    assert_eq!(Options::decode_shadow(&words).unwrap(), absent);
    let present = Options {
        health: Some(12),
        delta: Some(-22),
        rot: Some(2),
        precise: Some(1 << 43),
        mode: Some(Mode::Moving),
        secret: Some((-20 << 12) + 7),
    };
    let mut partial = present.clone();
    partial.mode = None;
    partial.health = None;
    check_wire_sequence(&[absent.clone(), present.clone(), partial, absent.clone()]);
    let mut target = present;
    target
        .apply_shadow_for_view(&words, ViewMask::PUBLIC)
        .unwrap();
    assert_eq!(
        target,
        Options {
            secret: Some((-20 << 12) + 7),
            ..Options::default()
        }
    );
    target
        .apply_shadow_for_view(&words, ViewMask::OWNER)
        .unwrap();
    assert_eq!(target, absent);
}

#[test]
fn absent_payloads_still_validate_and_hidden_options_are_untouched() {
    let absent = Options::default();
    let mut words = [0; 14];
    absent.encode_shadow(&mut words).unwrap();
    let initial = Options {
        health: Some(18),
        secret: Some(-65536),
        ..Options::default()
    };
    for (index, bad, error) in [
        (0, 2, DecodeError::ValueOutOfRange),
        (1, 11, DecodeError::ValueOutOfRange),
        (3, 21, DecodeError::ValueOutOfRange),
        (5, 512 << 2, DecodeError::ValueOutOfRange),
        (8, 1 << 30, DecodeError::ValueOutOfRange),
        (10, 3, DecodeError::ValueOutOfRange),
        (11, 2, DecodeError::ValueOutOfRange),
        (13, 1, DecodeError::ValueOutOfRange),
    ] {
        let mut bad_words = words;
        bad_words[index] = bad;
        assert_eq!(Options::decode_shadow(&bad_words), Err(error));
        let mut target = initial.clone();
        assert_eq!(
            target.apply_shadow_for_view(&bad_words, ViewMask::ALL),
            Err(error)
        );
        assert_eq!(target, initial);
        if index >= 11 {
            target
                .apply_shadow_for_view(&bad_words, ViewMask::PUBLIC)
                .unwrap();
            assert_eq!(target.health, None);
            assert_eq!(target.secret, initial.secret);
        }
    }
    words[1] = 4;
    assert_eq!(
        Options::decode_shadow(&words),
        Err(DecodeError::ValueOutOfRange)
    );
    let bad = Options {
        health: Some(9),
        ..Options::default()
    };
    assert_eq!(
        bad.encode_shadow(&mut words),
        Err(EncodeError::ValueOutOfRange)
    );
    let bad = Options {
        precise: Some(1 << 62),
        ..Options::default()
    };
    assert_eq!(
        bad.encode_shadow(&mut words),
        Err(EncodeError::InvalidQuantizedState)
    );
}

#[test]
fn sixty_four_expanded_fields_can_occupy_more_than_sixty_four_words() {
    #[derive(Debug, PartialEq, Replicate)]
    struct Links {
        #[reelback(entity_ref)]
        refs: [u64; 64],
    }
    let schema = Links::component_schema().unwrap();
    assert_eq!(schema.fields()[63].name, "refs_63");
    assert_eq!(schema.word_count(), 128);
    let state = Links {
        refs: core::array::from_fn(|i| (i as u64) << 40),
    };
    let mut words = [0; 128];
    state.encode_shadow(&mut words).unwrap();
    assert_eq!(Links::decode_shadow(&words).unwrap(), state);
}

#[test]
fn optional_scalar_gates_and_positive_cell_origin() {
    #[derive(Debug, Default, PartialEq, Replicate)]
    struct Inputs {
        #[reelback(bool)]
        active: Option<bool>,
        #[reelback(unit_i16)]
        axis: Option<i16>,
        #[reelback(sim_f32)]
        scale: Option<f32>,
        #[reelback(entity_ref)]
        parent: Option<u64>,
        #[reelback(interned_id(bits = 8))]
        id: Option<u32>,
        #[reelback(dyadic_i64(frac_bits = 8, cell_bits = 12, cell_min = 10, cell_max = 12))]
        x: Option<i64>,
    }
    let mut words = [u32::MAX; 14];
    Inputs::default().encode_shadow(&mut words).unwrap();
    assert_eq!(words, [0; 14]);
    let schema = Inputs::component_schema().unwrap();
    assert_eq!(schema.fields()[7].optional_presence_field, Some(6));
    words[7] = 42;
    let mut refs = [0];
    assert_eq!(schema.collect_entity_refs(&words, &mut refs), Ok(0));
    words[6] = 1;
    assert_eq!(schema.collect_entity_refs(&words, &mut refs), Ok(1));
    assert_eq!(refs, [42]);
    words[4] = 1;
    words[5] = f32::NAN.to_bits();
    assert_eq!(
        Inputs::decode_shadow(&words),
        Err(DecodeError::NonFiniteFloat)
    );
    let mut state = Inputs {
        active: Some(false),
        axis: Some(-123),
        scale: Some(f32::INFINITY),
        parent: Some(1 << 45),
        id: Some(255),
        x: Some(11 << 12),
    };
    assert_eq!(
        state.encode_shadow(&mut words),
        Err(EncodeError::NonFiniteFloat)
    );
    state.scale = Some(0.5);
    check_wire_sequence(&[state, Inputs::default()]);
}

#[test]
fn enum_order_is_part_of_component_and_handshake_identity() {
    use reelback_wire::ReplicatedEnum;
    #[derive(Debug, Clone, Copy, PartialEq, ReplicateEnum)]
    enum Reverse {
        Moving,
        Idle,
        Waiting,
    }
    #[derive(Replicate)]
    #[reelback(name = "Protocol", version = 1)]
    struct A {
        #[reelback(enum_u32)]
        mode: Mode,
    }
    #[derive(Replicate)]
    #[reelback(name = "Protocol", version = 1)]
    struct B {
        #[reelback(enum_u32)]
        mode: Reverse,
    }
    assert_eq!(Mode::VARIANT_NAMES, ["Idle", "Moving", "Waiting"]);
    assert_eq!(Mode::Moving.to_wire(), 1);
    assert_eq!(Mode::from_wire(3), Err(DecodeError::ValueOutOfRange));
    assert_ne!(Mode::TAG, Reverse::TAG);
    let mut a = SchemaTable::new();
    let mut b = SchemaTable::new();
    a.register_replicated::<A>().unwrap();
    b.register_replicated::<B>().unwrap();
    assert_ne!(a.fingerprint(), b.fingerprint());
    assert_ne!(
        A::component_schema().unwrap().fingerprint(),
        B::component_schema().unwrap().fingerprint()
    );
}

#[test]
fn enum_codegen_avoids_caller_bindings_and_primitive_aliases() {
    #[allow(non_upper_case_globals)]
    const raw: u32 = 99;
    #[allow(non_upper_case_globals)]
    const value: u32 = 42;
    #[allow(non_camel_case_types)]
    type str = u8;
    #[derive(Clone, Copy, ReplicateEnum)]
    enum Direction {
        Left,
        Right,
    }
    #[derive(Replicate)]
    struct Input {
        #[reelback(enum_u32)]
        __reelback_f0: Direction,
    }
    let words = [1];
    assert!(matches!(
        Input::decode_shadow(&words).unwrap().__reelback_f0,
        Direction::Right
    ));
    assert_eq!(raw - value, 57 as str as u32);
}

#[test]
fn absent_entity_and_quat_only_write_presence_bits() {
    #[derive(Debug, PartialEq, Replicate)]
    struct Links {
        #[reelback(entity_ref)]
        parent: Option<u64>,
        #[reelback(quat62)]
        rotation: Option<u64>,
    }
    let none = Links {
        parent: None,
        rotation: None,
    };
    let schema = Links::component_schema().unwrap();
    let mut words = [u32::MAX; 6];
    none.encode_shadow(&mut words).unwrap();
    assert_eq!(words, [0; 6]);
    let mut stats = reelback_wire::FieldBitStats::new();
    let mut bytes = [0xff];
    let mut writer = BitWriter::new(&mut bytes);
    schema
        .encode_full(
            schema.validate_words(&words).unwrap(),
            ViewMask::ALL,
            &mut writer,
            Some(&mut stats),
        )
        .unwrap();
    assert_eq!(writer.bits_written(), 3);
    assert_eq!(stats.header_bits, 1);
    assert_eq!(&stats.field_bits[..4], &[1, 0, 1, 0]);
    assert_eq!(&stats.field_writes[..4], &[1, 0, 1, 0]);
    assert_eq!(writer.finish(), Ok(1));
    assert_eq!(bytes, [0]);
    let zero = Links {
        parent: Some(0),
        rotation: Some(0),
    };
    let mut present = [0; 6];
    zero.encode_shadow(&mut present).unwrap();
    // Both values become absolute even though their shadow words are still zero.
    let view = ViewMask::ALL;
    assert_eq!(
        reelback_wire::diff_component_words(&schema, &words, &present, view, view),
        Ok((0b1111, 0b1010))
    );
    stats.reset();
    let mut delta = [0; 17];
    let mut writer = BitWriter::new(&mut delta);
    let dirty = schema
        .encode_delta(
            schema.validate_words(&words).unwrap(),
            schema.validate_words(&present).unwrap(),
            view,
            view,
            &mut writer,
            Some(&mut stats),
        )
        .unwrap();
    assert_eq!(dirty, 0b1111);
    assert_eq!(stats.header_bits, 5);
    assert_eq!(&stats.field_bits[..4], &[1, 64, 1, 62]);
    assert_eq!(writer.bits_written(), 133);
    assert_eq!(writer.finish(), Ok(17));
    check_wire_sequence(&[
        none,
        zero,
        Links {
            parent: None,
            rotation: None,
        },
    ]);
}

#[test]
fn optional_manual_enum_never_decodes_zero_and_composite_views_apply_atomically() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Seven;
    impl From<Seven> for u32 {
        fn from(_: Seven) -> Self {
            7
        }
    }
    impl TryFrom<u32> for Seven {
        type Error = ();
        fn try_from(code: u32) -> Result<Self, ()> {
            (code == 7).then_some(Self).ok_or(())
        }
    }
    #[derive(Debug, PartialEq, Replicate)]
    struct Status {
        #[reelback(enum_u32(max = 7, tag = "seven.v1"), view = "predicted | owner")]
        code: Option<Seven>,
        #[reelback(bool)]
        active: bool,
    }
    let schema = Status::component_schema().unwrap();
    assert_eq!(
        schema.fields()[0].view_mask,
        ViewMask::PREDICTED.union(ViewMask::OWNER)
    );
    assert_eq!(schema.fields()[2].view_mask, ViewMask::ALL);
    let mut status = Status {
        code: Some(Seven),
        active: false,
    };
    status
        .apply_shadow_for_view(&[0, 0, 1], ViewMask::INTERPOLATED)
        .unwrap();
    assert_eq!(status.code, Some(Seven));
    assert!(status.active);
    status
        .apply_shadow_for_view(&[0, 0, 0], ViewMask::PREDICTED)
        .unwrap();
    assert_eq!(status.code, None);
    check_wire_sequence(&[
        status,
        Status {
            code: Some(Seven),
            active: false,
        },
        Status {
            code: None,
            active: false,
        },
    ]);
}

#[test]
fn associated_field_type_resolves_self_in_both_decoders() {
    trait HasId {
        type Id;
    }
    #[derive(Debug, PartialEq, Replicate)]
    struct Link {
        #[reelback(entity_ref)]
        id: <Self as HasId>::Id,
    }
    impl HasId for Link {
        type Id = u64;
    }
    let mut link = Link { id: 0 };
    let words = [7, 1];
    link.apply_shadow_for_view(&words, ViewMask::ALL).unwrap();
    assert_eq!(link.id, (1 << 32) + 7);
    assert_eq!(Link::decode_shadow(&words).unwrap(), link);
}

mod caller_with_word_constant {
    use super::*;
    #[allow(non_upper_case_globals)]
    const word: u32 = 0;

    #[derive(Debug, PartialEq, Replicate)]
    struct Flag {
        #[reelback(bool)]
        enabled: Option<bool>,
    }

    #[test]
    fn absent_payload_does_not_bind_caller_constant() {
        let mut flag = Flag {
            enabled: Some(true),
        };
        flag.apply_shadow_for_view(&[word; 2], ViewMask::ALL)
            .unwrap();
        assert_eq!(flag.enabled, None);
        assert_eq!(Flag::decode_shadow(&[word; 2]).unwrap(), flag);
    }
}
