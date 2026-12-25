//! Oracle tests for `#[derive(Replicate)]` integrating with `SchemaTable` and delta bit-codecs.

use reelback_derive::Replicate;
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, DecodeBudget, DecodeError, EncodeError, ReplicateShadow,
    SchemaTable, ViewMask, decode_component, encode_component_delta, encode_component_full,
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
    encode_component_full(&schema, &w0, ViewMask::ALL, &mut writer).unwrap();
    let full_len = writer.finish().unwrap();

    let mut rx_words = vec![0u32; schema.word_count()];
    let mut reader = BitReader::new(&buf[..full_len]);
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    decode_component(
        &schema,
        None,
        ViewMask::ALL,
        &mut reader,
        &mut budget,
        &mut rx_words,
    )
    .unwrap();
    reader.finish().unwrap();
    assert_eq!(PlayerKinematics::decode_shadow(&rx_words).unwrap(), p0);

    let mut delta_buf = [0u8; 256];
    let mut dw = BitWriter::new(&mut delta_buf);
    let changed = encode_component_delta(
        &schema,
        &w0,
        &w1,
        ViewMask::ALL,
        ViewMask::ALL,
        true,
        &mut dw,
    )
    .unwrap();
    assert!(changed);
    let delta_len = dw.finish().unwrap();
    assert!(
        delta_len < full_len,
        "residual delta should be strictly smaller than full"
    );

    let base_rx = rx_words.clone();
    let mut dr = BitReader::new(&delta_buf[..delta_len]);
    decode_component(
        &schema,
        Some(&base_rx),
        ViewMask::ALL,
        &mut dr,
        &mut budget,
        &mut rx_words,
    )
    .unwrap();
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
        Err(DecodeError::ValueOutOfRange)
    );
}

// Verify P2-8 (`const FIELDS` shadowing), P2-9 (conflicting `from` trait in scope),
// and P1-9 (partial-view decode when hidden `dyadic_i64` domain excludes 0).
mod hygiene_and_partial_view {
    use reelback_derive::Replicate;
    use reelback_wire::{
        BitReader, BitWriter, BudgetTracker, DecodeBudget, DecodeError, ReplicateShadow, ViewMask,
        decode_component, encode_component_full,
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
        encode_component_full(&schema, &src_words, ViewMask::PUBLIC, &mut w).unwrap();
        let len = w.finish().unwrap();

        let mut rx_words = vec![0u32; schema.word_count()];
        let mut r = BitReader::new(&buf[..len]);
        let mut budget = BudgetTracker::new(DecodeBudget::default());
        decode_component(
            &schema,
            None,
            ViewMask::PUBLIC,
            &mut r,
            &mut budget,
            &mut rx_words,
        )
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
        assert_eq!(
            target.apply_shadow_for_view(&[10, 12, 5], ViewMask(0x10)),
            Err(DecodeError::ValueOutOfRange)
        );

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
