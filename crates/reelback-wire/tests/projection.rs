//! Projection checks for handwritten codecs, also built without alloc.
use reelback_wire::{
    ComponentId, ComponentProjection, ComponentSchema, DecodeError, EncodeError, FieldDesc,
    FieldKind, ReplicateShadow, TypedComponent, ViewMask, shadow_codec,
};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Flags(bool, bool);
impl ReplicateShadow for Flags {
    fn component_schema() -> Result<ComponentSchema, EncodeError> {
        const FIELDS: &[FieldDesc] = &[
            FieldDesc::new("alive", FieldKind::Bool).with_view(ViewMask::PUBLIC),
            FieldDesc::new("ready", FieldKind::Bool).with_view(ViewMask::OWNER),
        ];
        Ok(ComponentSchema::new("Flags", 1, FIELDS)?.with_id(ComponentId(42)))
    }
    fn encode_shadow(&self, words: &mut [u32]) -> Result<(), EncodeError> {
        shadow_codec::encode_bool(words, 0, self.0)?;
        shadow_codec::encode_bool(words, 1, self.1)
    }
    fn decode_shadow(words: &[u32]) -> Result<Self, DecodeError> {
        Ok(Self(
            shadow_codec::decode_bool(words, 0)?,
            shadow_codec::decode_bool(words, 1)?,
        ))
    }
    fn apply_shadow_for_view(&mut self, words: &[u32], view: ViewMask) -> Result<(), DecodeError> {
        let mut next = *self;
        if view.intersects(ViewMask::PUBLIC) {
            next.0 = shadow_codec::decode_bool(words, 0)?;
        }
        if view.intersects(ViewMask::OWNER) {
            next.1 = shadow_codec::decode_bool(words, 1)?;
        }
        *self = next;
        Ok(())
    }
}

#[test]
fn partial_shadows_only_support_apply() {
    let handle = TypedComponent::<Flags>::new().unwrap();
    let schema = handle.schema().unwrap();
    let mut target = Flags(false, true);
    let partial = ComponentProjection::new(handle.id(), ViewMask::PUBLIC, &[1, 77]);
    partial.apply(handle, &mut target).unwrap();
    assert_eq!(target, Flags(true, true));
    assert!(!partial.is_complete_for(&schema));
    assert_eq!(
        partial.decode(handle, &schema),
        Err(DecodeError::SchemaMismatch)
    );
    assert_eq!(
        partial.decode_complete(handle),
        Err(DecodeError::SchemaMismatch)
    );
    let complete = ComponentProjection::new(
        handle.id(),
        ViewMask::PUBLIC.union(ViewMask::OWNER),
        &[1, 0],
    );
    assert!(complete.is_complete_for(&schema));
    assert_eq!(complete.decode(handle, &schema), Ok(Flags(true, false)));
    assert_eq!(complete.decode_complete(handle), Ok(Flags(true, false)));
}

#[test]
fn projection_checks_ids_layout_and_exact_word_count_before_dispatch() {
    let handle = TypedComponent::<Flags>::new().unwrap();
    let schema = handle.schema().unwrap();
    let other = ComponentId(handle.id().0 ^ 1);
    let full = ComponentProjection::new(handle.id(), ViewMask::ALL, &[1, 1]);
    assert_eq!(
        full.decode(handle, &schema.with_id(other)),
        Err(DecodeError::SchemaMismatch)
    );
    let wrong = ComponentSchema::new("Wrong", 1, schema.fields())
        .unwrap()
        .with_id(handle.id());
    assert_eq!(
        full.decode(handle, &wrong),
        Err(DecodeError::SchemaMismatch)
    );
    let mut target = Flags(false, false);
    for (projection, error) in [
        (
            ComponentProjection { id: other, ..full },
            DecodeError::SchemaMismatch,
        ),
        (
            ComponentProjection {
                words: &[1],
                ..full
            },
            DecodeError::WordCountMismatch,
        ),
        (
            ComponentProjection {
                words: &[1, 1, 1],
                ..full
            },
            DecodeError::WordCountMismatch,
        ),
    ] {
        assert!(!projection.is_complete_for(&schema));
        assert_eq!(projection.apply(handle, &mut target), Err(error));
        assert_eq!(
            projection.apply_with_schema(handle, &schema, &mut target),
            Err(error)
        );
        assert_eq!(projection.decode(handle, &schema), Err(error));
        assert_eq!(projection.decode_complete(handle), Err(error));
        assert_eq!(target, Flags(false, false));
    }
}

#[test]
fn bound_projections_reject_reused_ids_even_at_the_same_width() {
    let handle = TypedComponent::<Flags>::new().unwrap();
    let schema = Flags::component_schema().unwrap();
    const OLD: &[FieldDesc] = &[
        FieldDesc::new("alive", FieldKind::Bool).with_view(ViewMask::OWNER),
        FieldDesc::new("ready", FieldKind::Bool).with_view(ViewMask::PUBLIC),
    ];
    let old = ComponentSchema::new("Flags", 1, OLD)
        .unwrap()
        .with_id(ComponentId(42));
    assert_eq!(old.id(), handle.id());
    assert_eq!(old.word_count(), handle.word_count());
    assert_ne!(old.fingerprint(), handle.fingerprint());
    let mut target = Flags(false, false);
    let mismatch = DecodeError::SchemaMismatch;
    let stale = ComponentProjection::from_schema(&old, ViewMask::ALL, &[1, 1]);
    assert!(!stale.is_complete_for(&schema));
    assert_eq!(stale.apply(handle, &mut target), Err(mismatch));
    assert_eq!(stale.decode_complete(handle), Err(mismatch));
    for supplied in [&schema, &old] {
        assert_eq!(
            stale.apply_with_schema(handle, supplied, &mut target),
            Err(mismatch)
        );
        assert_eq!(stale.decode(handle, supplied), Err(mismatch));
    }
    let current = ComponentProjection::from_schema(&schema, ViewMask::ALL, &[1, 1]);
    assert_eq!(
        current.apply_with_schema(handle, &old, &mut target),
        Err(mismatch)
    );
    assert_eq!(current.decode(handle, &old), Err(mismatch));
    assert_eq!(target, Flags(false, false));
}

#[test]
fn manual_apply_preserves_local_state_without_rebuilding_the_schema() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static BUILDS: AtomicUsize = AtomicUsize::new(0);
    #[derive(Debug, PartialEq)]
    struct LocalFlags {
        flags: Flags,
        cache: u32,
    }
    impl ReplicateShadow for LocalFlags {
        fn component_schema() -> Result<ComponentSchema, EncodeError> {
            BUILDS.fetch_add(1, Ordering::Relaxed);
            Flags::component_schema()
        }
        fn encode_shadow(&self, words: &mut [u32]) -> Result<(), EncodeError> {
            self.flags.encode_shadow(words)
        }
        fn decode_shadow(words: &[u32]) -> Result<Self, DecodeError> {
            Ok(Self {
                flags: Flags::decode_shadow(words)?,
                cache: 0,
            })
        }
        fn apply_shadow_for_view(
            &mut self,
            words: &[u32],
            view: ViewMask,
        ) -> Result<(), DecodeError> {
            self.flags.apply_shadow_for_view(words, view)
        }
    }
    let schema = Flags::component_schema().unwrap();
    let handle = TypedComponent::<LocalFlags>::new().unwrap();
    assert_eq!(BUILDS.load(Ordering::Relaxed), 1);
    assert_eq!(handle.fingerprint(), schema.fingerprint());
    assert_eq!(handle.word_count(), schema.word_count());
    #[cfg(feature = "alloc")]
    let handle = {
        let registered = reelback_wire::SchemaTable::new()
            .register_replicated::<LocalFlags>()
            .unwrap();
        assert_eq!(registered, handle);
        assert_eq!(BUILDS.load(Ordering::Relaxed), 2);
        registered
    };
    let before = BUILDS.load(Ordering::Relaxed);
    let mut target = LocalFlags {
        flags: Flags(false, false),
        cache: 99,
    };
    target.apply_shadow(&[1, 1]).unwrap();
    assert_eq!(target.flags, Flags(true, true));
    assert_eq!(target.cache, 99);
    for bits in 0..=ViewMask::ALL.bits() {
        let view = ViewMask::from_bits(bits).unwrap();
        let projection = ComponentProjection::from_schema(&schema, view, &[0, 1]);
        projection.apply(handle, &mut target).unwrap();
        projection
            .apply_with_schema(handle, &schema, &mut target)
            .unwrap();
        assert_eq!(target.cache, 99);
        let decoded = projection.decode_complete(handle);
        assert_eq!(decoded.is_ok(), schema.is_full_view(view));
        assert_eq!(projection.decode(handle, &schema), decoded);
    }
    assert_eq!(target.flags, Flags(false, true));
    assert_eq!(BUILDS.load(Ordering::Relaxed), before);
}

#[test]
fn quaternion_rotation_signs_ties_and_invalid_words() {
    use reelback_wire::{pack_quat_smallest_three as pack, unpack_quat_smallest_three as unpack};
    for (i, q) in [
        [1., 0., 0., 0.],
        [0., 1., 0., 0.],
        [0., 0., 1., 0.],
        [0., 0., 0., 1.],
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(pack(q), Ok(i as u32));
        assert_eq!(unpack(i as u32), Ok(q));
    }
    for q in [
        [1., -1., 0., 0.],
        [0.1, 0.2, -0.3, 0.4],
        [f32::MAX; 4],
        [0., 1e-20, 0., 1e-20],
    ] {
        let code = pack(q).unwrap();
        assert_eq!(pack(q.map(|v| -v)), Ok(code));
        let norm: f32 = unpack(code).unwrap().iter().map(|v| v * v).sum();
        assert!((norm - 1.).abs() < 1e-6);
        #[cfg(feature = "verim")]
        {
            let [x, y, z, w] = q;
            assert_eq!(
                code,
                verim::quant::pack_quat_smallest_three_u32(verim::Quat::from_xyzw(x, y, z, w))
            );
        }
    }
    assert_eq!(pack([1., -1., 0., 0.]), Ok(513 << 2));
    assert_eq!(pack([f32::NAN; 4]), Err(EncodeError::NonFiniteFloat));
    assert_eq!(
        unpack((511 << 2) | (511 << 12) | (511 << 22)),
        Err(DecodeError::QuaternionSphereOverflow)
    );
}

#[test]
fn fixed_codes_check_bounds_and_reencode_canonically() {
    use reelback_wire::quant::{dequantize_fixed, quantize_fixed};
    for (lo, hi, bits) in [
        (0., 1., 0),
        (0., 1., 25),
        (1., 1., 8),
        (0., f32::INFINITY, 8),
        (1e-30, 1., 8),
    ] {
        assert_eq!(
            dequantize_fixed(0, lo, hi, bits),
            Err(DecodeError::SchemaMismatch)
        );
        assert_eq!(
            quantize_fixed(0., lo, hi, bits),
            Err(EncodeError::InvalidSchema)
        );
    }
    assert_eq!(
        dequantize_fixed(256, 0., 1., 8),
        Err(DecodeError::ValueOutOfRange)
    );
    for code in 0..=4095 {
        let value = dequantize_fixed(code, -10., 10., 12).unwrap();
        assert_eq!(quantize_fixed(value, -10., 10., 12), Ok(code));
    }
}

#[test]
fn fixed_grid_validation_matches_the_scalar_codec_at_precision_boundaries() {
    use reelback_wire::quant::{dequantize_fixed, fixed_grid_is_canonical, quantize_fixed};
    for bits in 1..=12 {
        let last = (1u32 << bits) - 1;
        let aligned = f32::from_bits(1f32.to_bits() + last);
        for (min, max) in [
            (1., aligned.next_down()),
            (1., aligned),
            (-aligned, -1.),
            (1., aligned.next_up()),
            (0., 1e-20),
            (-1e-20, 0.),
            (-1e-20, 2e-20),
            (-1., 2.),
            (-f32::MAX, f32::MAX),
        ] {
            let mut previous = f32::NEG_INFINITY;
            let valid = (0..=last).all(|code| {
                let Ok(value) = dequantize_fixed(code, min, max, bits) else {
                    return false;
                };
                let increasing = value > previous;
                previous = value;
                increasing && quantize_fixed(value, min, max, bits) == Ok(code)
            });
            assert_eq!(
                fixed_grid_is_canonical(min, max, bits),
                valid,
                "{min}..{max} at {bits} bits"
            );
        }
    }
    assert!(fixed_grid_is_canonical(0., 1., 24));
    assert!(fixed_grid_is_canonical(0., 16_777_215., 24));
    assert!(!fixed_grid_is_canonical(1., 2., 24));
}

#[test]
fn validation_proofs_are_bound_to_the_layout_even_with_explicit_ids() {
    use reelback_wire::BitWriter;
    const OLD: &[FieldDesc] = &[FieldDesc::new(
        "level",
        FieldKind::BoundedU32 { min: 0, max: 3 },
    )];
    const NEW: &[FieldDesc] = &[FieldDesc::new("ready", FieldKind::Bool)];
    let a = ComponentSchema::new("State", 1, OLD)
        .unwrap()
        .with_id(ComponentId(7));
    let b = ComponentSchema::new("State", 2, NEW)
        .unwrap()
        .with_id(ComponentId(7));
    let proof = a.validate_words(&[3]).unwrap();
    let mut buf = [0; 8];
    assert_eq!(
        b.encode_full(proof, ViewMask::ALL, &mut BitWriter::new(&mut buf), None),
        Err(EncodeError::InvalidSchema)
    );
    #[cfg(feature = "alloc")]
    {
        let mut slab = reelback_wire::ValidatedWordSlab::new(proof, 1).unwrap();
        let mut arena = reelback_wire::ValidatedWordArena::new();
        let index = arena.push(b.validate_words(&[1]).unwrap());
        assert_eq!(
            slab.set(0, arena.get(index).unwrap()),
            Err(EncodeError::InvalidSchema)
        );
        arena.set(index, slab.get(0).unwrap()).unwrap();
        assert_eq!(
            b.encode_full(
                arena.get(index).unwrap(),
                ViewMask::ALL,
                &mut BitWriter::new(&mut buf),
                None
            ),
            Err(EncodeError::InvalidSchema)
        );
    }
}
