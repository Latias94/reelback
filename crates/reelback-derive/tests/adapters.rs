//! Integration tests for ergonomic shadow adapters, including the facade path.
extern crate self as reelback;
use core::num::NonZeroU64;
use reelback_derive::{Replicate, ReplicateEnum};
pub use reelback_wire as wire;
use wire::{
    ComponentId, ComponentProjection, DecodeError, EncodeError, FieldKind, ReplicateShadow,
    ReplicatedEntityId, TypedComponent, ViewMask,
};

#[derive(Clone, Copy, Debug, PartialEq, ReplicateEnum)]
#[reelback(facade)]
enum Mode {
    Idle,
    Active,
}

#[derive(Debug, PartialEq, Replicate)]
#[reelback(component_id = 1, facade)]
struct Actor {
    #[reelback(skip)]
    cache: String,
    #[reelback(enum_u32, view = "public")]
    mode: Mode,
    #[reelback(skip, default = "42")]
    local: u32,
    #[reelback(bool, view = "owner")]
    owned: bool,
}

#[test]
fn skip_is_local_on_both_partial_and_full_apply() {
    let handle = TypedComponent::<Actor>::new().unwrap();
    assert_eq!(handle.id(), ComponentId(1));
    let schema = handle.schema().unwrap();
    assert_eq!(schema.fields().len(), 2);
    assert_eq!(schema.word_count(), 2);
    let mut target = Actor {
        cache: "keep".into(),
        mode: Mode::Idle,
        local: 9,
        owned: false,
    };
    let mut words = [99; 2];
    target.encode_shadow(&mut words).unwrap();
    assert_eq!(words, [0, 0]);
    let view = ComponentProjection::new(handle.id(), ViewMask::PUBLIC, &[1, 99]);
    view.apply(handle, &mut target).unwrap();
    assert_eq!(
        target,
        Actor {
            cache: "keep".into(),
            mode: Mode::Active,
            local: 9,
            owned: false
        }
    );
    target.apply_shadow(&[0, 1]).unwrap();
    assert_eq!(
        target,
        Actor {
            cache: "keep".into(),
            mode: Mode::Idle,
            local: 9,
            owned: true
        }
    );
    assert_eq!(
        Actor::decode_shadow(&[0, 1]).unwrap(),
        Actor {
            cache: String::new(),
            mode: Mode::Idle,
            local: 42,
            owned: true
        }
    );
}

#[test]
fn skipped_defaults_accept_rust_expressions_without_syn_full() {
    struct Cache {
        count: u32,
    }
    #[derive(Replicate)]
    struct Defaults {
        #[reelback(bool)]
        active: bool,
        #[reelback(skip, default = "[0; 4]")]
        buffer: [u8; 4],
        #[reelback(skip, default = "Some(42)")]
        option: Option<u32>,
        #[reelback(skip, default = "Cache { count: 7 }")]
        cache: Cache,
        #[reelback(skip, default = "{ let base = 4; base + 1 }")]
        local: u32,
        #[reelback(skip, default = "|n| n + 1")]
        increment: fn(u32) -> u32,
    }
    let value = Defaults::decode_shadow(&[1]).unwrap();
    assert!(value.active);
    assert_eq!(value.buffer, [0; 4]);
    assert_eq!(value.option, Some(42));
    assert_eq!(value.cache.count, 7);
    assert_eq!((value.increment)(value.local), 6);
}

#[derive(Debug, Clone, PartialEq, Replicate)]
struct Pose {
    #[reelback(dyadic_vec3, frac_bits = 10, residual_bits = 8, view = "public")]
    pos: [f64; 3],
    #[reelback(quat, view = "public")]
    rot: [f32; 4],
    #[reelback(fixed_vec3, min=-10.0, max=10, bits=12, view="owner")]
    speed: [f32; 3],
}

#[test]
fn pose_roundtrips_through_full_bitstream_and_partial_apply() {
    let handle = TypedComponent::<Pose>::new().unwrap();
    let schema = handle.schema().unwrap();
    assert_eq!(
        schema.fields().iter().map(|f| f.name).collect::<Vec<_>>(),
        [
            "pos_0", "pos_1", "pos_2", "rot", "speed_0", "speed_1", "speed_2"
        ]
    );
    assert_eq!(schema.fields()[3].kind, FieldKind::Quat32);
    assert_eq!(schema.word_count(), 10);
    let src = Pose {
        pos: [-4100.25, 0.5, 5000.125],
        rot: [0., 0.6, 0., 0.8],
        speed: [-10., 1.25, 10.],
    };
    let mut words = [0; 10];
    src.encode_shadow(&mut words).unwrap();
    let mut buf = [0; 64];
    let mut writer = wire::BitWriter::new(&mut buf);
    schema
        .encode_full(
            schema.validate_words(&words).unwrap(),
            ViewMask::ALL,
            &mut writer,
            None,
        )
        .unwrap();
    let n = writer.finish().unwrap();
    let mut reader = wire::BitReader::new(&buf[..n]);
    let mut received = [0; 10];
    schema
        .decode_into(
            None,
            ViewMask::ALL,
            &mut reader,
            &mut wire::BudgetTracker::new(wire::DecodeBudget::default()),
            &mut received,
        )
        .unwrap();
    reader.finish().unwrap();
    assert_eq!(received, words);
    let decoded = Pose::decode_shadow(&received).unwrap();
    assert_eq!(decoded.pos, src.pos);
    for (a, b) in decoded.rot.into_iter().zip(src.rot) {
        assert!((a - b).abs() < 0.002);
    }
    for (a, b) in decoded.speed.into_iter().zip(src.speed) {
        assert!((a - b).abs() < 0.0025);
    }
    let mut target = Pose {
        pos: [0.; 3],
        rot: [0.; 4],
        speed: [3.; 3],
    };
    received[9] = 4096;
    ComponentProjection::new(handle.id(), ViewMask::PUBLIC, &received)
        .apply(handle, &mut target)
        .unwrap();
    assert_eq!(target.pos, src.pos);
    assert_eq!(target.rot, decoded.rot);
    assert_eq!(target.speed, [3.; 3]);
    let old = target.clone();
    received[0] = 0;
    assert_eq!(
        target.apply_shadow(&received),
        Err(DecodeError::ValueOutOfRange)
    );
    assert_eq!(target, old);
    target
        .apply_shadow_for_view(&words, ViewMask::OWNER)
        .unwrap();
    assert_eq!(target, decoded);
}

#[test]
fn adapters_reject_invalid_inputs() {
    let mut pose = Pose {
        pos: [0.; 3],
        rot: [0.; 4],
        speed: [0.; 3],
    };
    let mut words = [0; 10];
    assert_eq!(
        pose.encode_shadow(&mut words),
        Err(EncodeError::InvalidQuantizedState)
    );
    pose.rot[2] = f32::INFINITY;
    assert_eq!(
        pose.encode_shadow(&mut words),
        Err(EncodeError::NonFiniteFloat)
    );
    pose.rot = [0., 0., 0., 1.];
    pose.speed[1] = 10.1;
    assert_eq!(
        pose.encode_shadow(&mut words),
        Err(EncodeError::ValueOutOfRange)
    );
    pose.speed[1] = 0.;
    pose.pos[0] = -1e-21;
    assert_eq!(
        pose.encode_shadow(&mut words),
        Err(EncodeError::NonCanonicalFloat)
    );
    pose.pos[0] = f64::NAN;
    assert_eq!(
        pose.encode_shadow(&mut words),
        Err(EncodeError::NonFiniteFloat)
    );
    words[6] = 512 << 2;
    assert_eq!(Pose::decode_shadow(&words), Err(DecodeError::ReservedCode));
}

#[test]
fn fixed_aliases_and_tiny_grid_points_fail_atomically() {
    #[derive(Replicate)]
    struct Aliased {
        #[reelback(fixed_vec2, min = 1, max = 1.0000001, bits = 8)]
        narrow: [f32; 2],
    }
    #[derive(Replicate)]
    struct Tiny {
        #[reelback(fixed_vec2, min = -1e-20, max = 1e-20, bits = 2, view = "owner")]
        tiny: [f32; 2],
    }
    for schema in [Aliased::component_schema(), Tiny::component_schema()] {
        assert!(matches!(schema, Err(EncodeError::InvalidSchema)));
    }
    let mut table = wire::SchemaTable::new();
    assert_eq!(
        table.register_replicated::<Aliased>(),
        Err(EncodeError::InvalidSchema)
    );
    assert_eq!(
        table.register_replicated::<Tiny>(),
        Err(EncodeError::InvalidSchema)
    );
    assert!(table.schemas().is_empty());
}

#[test]
fn every_fixed_code_survives_schema_bitstream_and_typed_roundtrip() {
    #[derive(Replicate)]
    struct Pair {
        #[reelback(fixed_vec2, min = -1, max = 2, bits = 8)]
        v: [f32; 2],
    }
    let schema = Pair::component_schema().unwrap();
    for code in 0..=255 {
        let words = [code, 255 - code];
        let mut buf = [0; 16];
        let mut writer = wire::BitWriter::new(&mut buf);
        schema
            .encode_full(
                schema.validate_words(&words).unwrap(),
                ViewMask::ALL,
                &mut writer,
                None,
            )
            .unwrap();
        let len = writer.finish().unwrap();
        let mut reader = wire::BitReader::new(&buf[..len]);
        let mut received = [0; 2];
        schema
            .decode_into(
                None,
                ViewMask::ALL,
                &mut reader,
                &mut wire::BudgetTracker::new(wire::DecodeBudget::default()),
                &mut received,
            )
            .unwrap();
        reader.finish().unwrap();
        assert_eq!(received, words);
        let proof = schema.validate_words(&received).unwrap();
        let decoded = Pair::decode_shadow(proof.as_slice()).unwrap();
        let mut encoded = [0; 2];
        decoded.encode_shadow(&mut encoded).unwrap();
        assert_eq!(encoded, words);
    }
    let invalid = [0, 256];
    assert!(schema.validate_words(&invalid).is_err());
    assert!(Pair::decode_shadow(&invalid).is_err());
    let mut target = Pair { v: [1., 2.] };
    assert_eq!(
        target.apply_shadow(&invalid),
        Err(DecodeError::ValueOutOfRange)
    );
    assert_eq!(target.v, [1., 2.]);
}

#[test]
fn vector_pairs_include_the_grid_in_the_fingerprint() {
    #[derive(Replicate)]
    #[reelback(name = "Pair")]
    struct A {
        #[reelback(fixed_vec2, min = 0, max = 1, bits = 8)]
        v: [f32; 2],
        #[reelback(dyadic_vec2, frac_bits = 2)]
        p: [f64; 2],
    }
    #[derive(Replicate)]
    #[reelback(name = "Pair")]
    struct B {
        #[reelback(fixed_vec2,min=-1,max=1,bits=8)]
        v: [f32; 2],
        #[reelback(dyadic_vec2, frac_bits = 2)]
        p: [f64; 2],
    }
    assert_ne!(
        A::component_schema().unwrap().fingerprint(),
        B::component_schema().unwrap().fingerprint()
    );
    let mut words = [0; 6];
    A {
        v: [0., 1.],
        p: [-0.375, 0.125],
    }
    .encode_shadow(&mut words)
    .unwrap();
    let pair = A::decode_shadow(&words).unwrap();
    assert_eq!(pair.v, [0., 1.]);
    assert_eq!(pair.p, [-0.5, 0.]);
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct NetId(u64);
impl ReplicatedEntityId for NetId {
    fn to_wire_u64(self) -> u64 {
        self.0
    }
    fn from_wire_u64(raw: u64) -> Result<Self, DecodeError> {
        if raw == 0 {
            Err(DecodeError::ValueOutOfRange)
        } else {
            Ok(Self(raw))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Replicate)]
struct Links {
    #[reelback(entity_ref)]
    raw: Option<u64>,
    #[reelback(entity_ref)]
    key: NetId,
    #[reelback(entity_ref)]
    parent: Option<NetId>,
    #[reelback(entity_ref)]
    other: NonZeroU64,
}

#[test]
fn entity_refs_preserve_presence_and_validate_wrappers_atomically() {
    let mut links = Links {
        raw: Some(0),
        key: NetId(u64::MAX),
        parent: None,
        other: NonZeroU64::MIN,
    };
    let mut words = [99; 10];
    links.encode_shadow(&mut words).unwrap();
    assert_eq!(words, [1, 0, 0, u32::MAX, u32::MAX, 0, 0, 0, 1, 0]);
    assert_eq!(Links::decode_shadow(&words).unwrap(), links);
    links.parent = Some(NetId(1 << 40));
    links.raw = None;
    links.encode_shadow(&mut words).unwrap();
    assert_eq!(Links::decode_shadow(&words).unwrap(), links);
    words[7] = 0;
    words[3] = 1;
    let before = links.clone();
    assert_eq!(
        links.apply_shadow(&words),
        Err(DecodeError::ValueOutOfRange)
    );
    assert_eq!(links, before);
    words[5] = 0;
    words[8] = 0;
    assert_eq!(
        Links::decode_shadow(&words),
        Err(DecodeError::ValueOutOfRange)
    );
}
