//! Procedural `#[derive(Replicate)]` and `#[derive(ReplicateEnum)]` macros for Reelback runtime `SchemaTable` components (ADR-0002).
//!
//! Generates a zero-panic implementation of `reelback_wire::ReplicateShadow` for named structs:
//! - Static `ComponentSchema` with deterministic BLAKE3 fingerprint
//! - `encode_shadow(&self, words: &mut [u32])` validating bounds and zeroing unused high bits
//! - `decode_shadow(words: &[u32]) -> Result<Self, DecodeError>`
//!
//! # Supported Struct Attributes
//! - `#[reelback(name = "CustomName", version = 2, crate_path = "::reelback::wire")]`
//! - `#[reelback(component_id = 1, facade)]` selects `::reelback::wire` and an explicit ID.
//!   Both options are independent. The macro selects the facade when normal dependencies
//!   name `reelback` without `reelback-wire`. It considers all target tables without
//!   evaluating their predicates. Use `crate_path` for aliases or conflicting targets. By default the
//!   schema hash determines the ID. Assign unique IDs when managing them explicitly.
//!
//! # Supported Field Attributes
//! - `#[reelback(skip)]` preserves local state on apply. Decode uses `Default::default()`
//!   or the expression supplied in `#[reelback(skip, default = "42")]`.
//! - `#[reelback(quat)]` normalizes an XYZW `[f32; 4]` into one Quat32 field.
//! - `#[reelback(dyadic_vec3, frac_bits = 10)]` maps `[f64; 3]` to three dyadic axes.
//!   Precision is 0..=24 bits. Each axis stores a signed 54-bit lattice coordinate.
//! - `#[reelback(fixed_vec3, min = -10, max = 10, bits = 12)]` maps `[f32; 3]` to
//!   inclusive uniform grids with 1..=24 bits. Supply numeric literals for the bounds.
//!   Schema construction rejects grids with aliased or noncanonical decoded values.
//!   Use `fixed_vec2` or `dyadic_vec2` for pairs. Each axis supports residuals.
//! - `#[reelback(bool)]` (`bool`)
//! - `#[reelback(bounded_u32(min = 0, max = 100))]` (`u32`)
//! - `#[reelback(bounded_i32(min = -50, max = 50))]` (`i32`)
//! - `#[reelback(unit_i16)]` (`i16`)
//! - `#[reelback(quat32)]` (`u32`)
//! - `#[reelback(quat62)]` (`u64`)
//! - `#[reelback(dyadic_i64(frac_bits = 10, cell_bits = 16, cell_min = -1024, cell_max = 1024))]` (`i64`)
//! - `#[reelback(sim_f32)]` (`f32`)
//! - `#[reelback(entity_ref)]` (`u64`, `NonZeroU64` or any `ReplicatedEntityId` wrapper)
//! - `#[reelback(interned_id(bits = 16))]` (`u32`)
//! - `#[reelback(enum_u32)]` (see [`ReplicateEnum`]) or `#[reelback(enum_u32(max = LIMIT, tag = "mode.v1"))]`
//!   for a `Copy + Into<u32> + TryFrom<u32>` type with a custom wire mapping.
//! - Optional modifiers: `name = "wire_field"`, `view = "public" | "interpolated" | "predicted" | "owner" | "all"`,
//!   `residual_bits = 8` (`2..=24`, only on `enum_u32`, `bounded_u32`, `bounded_i32`, `unit_i16`, `dyadic_i64` or quantized vectors).
//!
//! Manual mappings must bump their tag whenever wire assignments change.
//! Bare `#[reelback(enum_u32)]` hashes `ReplicatedEnum::TAG` into `SchemaFingerprint`.
//!
//! Any scalar codec can be used on `[T; N]` (literal length 1..=64) or `Option<T>`. Arrays expand
//! to fields named `name_0` through `name_{N-1}`. Options expand to `name_present` and
//! `name_value`. Absent payloads are zeroed and take no wire bits.
//! Views default to all and can be combined, e.g. `view = "predicted | owner"`.
//! The schema allows at most 64 fields after expansion.
//!
//! # Example
//!
//! ```rust
//! use reelback_derive::Replicate;
//! use reelback_wire::{ReplicateShadow, SchemaTable, ViewMask};
//!
//! #[derive(Debug, Default, PartialEq, Replicate)]
//! #[reelback(name = "PlayerStats", version = 1)]
//! struct PlayerStats {
//!     #[reelback(bounded_u32(min = 0, max = 1000), view = "public", residual_bits = 6)]
//!     hp: u32,
//!     #[reelback(bool, view = "public")]
//!     alive: bool,
//!     #[reelback(bounded_u32(min = 0, max = 255), view = "owner")]
//!     ammo: u32,
//! }
//!
//! let mut schemas = SchemaTable::new();
//! let comp = schemas.register_replicated::<PlayerStats>().unwrap();
//! assert!(schemas.get(comp.id()).is_some());
//!
//! let src = PlayerStats { hp: 850, alive: true, ammo: 24 };
//! let mut words = vec![0u32; PlayerStats::word_count().unwrap()];
//! src.encode_shadow(&mut words).unwrap();
//! assert_eq!(PlayerStats::decode_shadow(&words).unwrap(), src);
//!
//! // Spectators decode only PUBLIC fields without touching hidden OWNER values:
//! let mut spectator = PlayerStats { hp: 0, alive: false, ammo: 99 };
//! spectator.apply_shadow_for_view(&words, ViewMask::PUBLIC).unwrap();
//! assert_eq!(spectator, PlayerStats { hp: 850, alive: true, ammo: 99 });
//! ```

#![forbid(unsafe_code)]
#![doc(html_logo_url = "https://frankorz.com/reelback/mark.svg")]
#![doc(html_favicon_url = "https://frankorz.com/reelback/mark.svg")]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing
    )
)]

use proc_macro::TokenStream;
use syn::{DeriveInput, Expr, Ident, parse_macro_input};
mod adapters;
mod attr;
mod codegen;
use codegen::expand_replicate;
mod replicate_enum;
mod shape;
use shape::Shape;

/// Derives dense wire ordinals for a unit enum. Declaration order is part of the protocol,
/// regardless of explicit Rust discriminants. Derive `Copy` as well to use it in a component.
///
/// ```rust
/// use reelback_derive::{Replicate, ReplicateEnum};
/// use reelback_wire::ReplicateShadow;
///
/// #[derive(Clone, Copy, ReplicateEnum)]
/// enum Action { Idle, Run, Jump }
///
/// #[derive(Replicate)]
/// struct Commands {
///     #[reelback(enum_u32)]
///     recent: [Action; 2],
///     #[reelback(enum_u32)]
///     pending: Option<Action>,
/// }
///
/// let commands = Commands { recent: [Action::Run, Action::Jump], pending: None };
/// let mut words = [0; 4];
/// commands.encode_shadow(&mut words).unwrap();
/// assert_eq!(words, [1, 2, 0, 0]);
/// ```
#[proc_macro_derive(ReplicateEnum, attributes(reelback))]
pub fn derive_replicate_enum(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    match replicate_enum::expand(&ast) {
        Ok(ts) => ts.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

/// Maximum number of fields supported by `reelback_wire::ComponentSchema` (64-bit dirty mask).
const MAX_SCHEMA_FIELDS: usize = 64;

/// Derives `reelback_wire::ReplicateShadow` for a named struct with `#[reelback(...)]` annotations.
///
/// Local fields cannot carry wire metadata.
/// ```compile_fail
/// #[derive(reelback_derive::Replicate)]
/// struct Local { #[reelback(skip, view = "owner")] cache: String }
/// ```
///
/// A quoted default must be a valid Rust expression.
/// ```compile_fail
/// #[derive(reelback_derive::Replicate)]
/// struct InvalidDefault {
///     #[reelback(bool)] active: bool,
///     #[reelback(skip, default = "[0; ]")] cache: [u8; 4],
/// }
/// ```
///
/// A rotation uses four XYZW values.
/// ```compile_fail
/// #[derive(reelback_derive::Replicate)]
/// struct Rotation { #[reelback(quat)] rot: [f32; 3] }
/// ```
///
/// Fixed vectors require a nonempty range.
/// ```compile_fail
/// #[derive(reelback_derive::Replicate)]
/// struct Speed { #[reelback(fixed_vec2, min=5, max=5, bits=8)] v: [f32; 2] }
/// ```
///
/// Count expanded axes against the 64-field mask.
/// ```compile_fail
/// #[derive(reelback_derive::Replicate)]
/// struct Oversized {
///     #[reelback(bool)] flags: [bool; 62],
///     #[reelback(dyadic_vec3, frac_bits=8)] pos: [f64; 3],
/// }
/// ```
///
/// Wrappers must implement the entity reference conversion trait.
/// ```compile_fail,E0277
/// #[derive(Clone, Copy)]
/// struct NetId(u64);
/// #[derive(reelback_derive::Replicate)]
/// struct Link { #[reelback(entity_ref)] parent: Option<NetId> }
/// ```
///
/// Select one wire path.
/// ```compile_fail
/// #[derive(reelback_derive::Replicate)]
/// #[reelback(facade, crate_path = "::reelback_wire")]
/// struct Duplicate { #[reelback(bool)] flag: bool }
/// ```
#[proc_macro_derive(Replicate, attributes(reelback))]
pub fn derive_replicate(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    match expand_replicate(&ast) {
        Ok(ts) => ts.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

enum ParsedFieldKind {
    Bool,
    EnumU32 {
        tag: Option<String>,
        max: Option<Box<Expr>>,
    },
    BoundedU32 {
        min: Box<Expr>,
        max: Box<Expr>,
    },
    BoundedI32 {
        min: Box<Expr>,
        max: Box<Expr>,
    },
    UnitI16,
    Quat,
    DyadicVec {
        len: usize,
        frac_bits: u8,
    },
    FixedVec {
        len: usize,
        min: f32,
        max: f32,
        bits: u8,
    },
    Quat32,
    Quat62,
    DyadicI64 {
        frac_bits: Box<Expr>,
        cell_bits: Box<Expr>,
        cell_min: Box<Expr>,
        cell_max: Box<Expr>,
    },
    SimF32,
    EntityRef,
    InternedId {
        bits: Box<Expr>,
    },
}

impl ParsedFieldKind {
    const fn supports_residual(&self) -> bool {
        matches!(
            self,
            Self::EnumU32 { .. }
                | Self::BoundedU32 { .. }
                | Self::BoundedI32 { .. }
                | Self::UnitI16
                | Self::DyadicI64 { .. }
                | Self::FixedVec { .. }
                | Self::DyadicVec { .. }
        )
    }
}

struct ParsedField<'a> {
    shape: Shape,
    value_type: &'a syn::Type,
    ident: Ident,
    wire_name: String,
    kind: ParsedFieldKind,
    view: String,
    residual_bits: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_errors_identify_the_invalid_field_contract() {
        for (fields, expected) in [
            (
                r#"#[reelback(skip, default = "")] a: ()"#,
                "nonempty default expression",
            ),
            ("#[reelback(skip, id=1)] a: u32", "skip cannot be combined"),
            (
                "#[reelback(bits=8, skip)] a: u32",
                "skip cannot be combined",
            ),
            (
                "#[reelback(bool)] #[reelback(skip)] a: bool",
                "skip cannot be combined",
            ),
            ("#[reelback(quat)] a: [f64; 4]", "expected [f32; 4]"),
            (
                "#[reelback(fixed_vec3,min=0,max=1,bits=25)] a: [f32; 3]",
                "bits in 1..=24",
            ),
            (
                "#[reelback(fixed_vec3,min=0,max=1,bits=8)] a: [f32; 2]",
                "expected [f32; 3]",
            ),
            (
                "#[reelback(dyadic_vec3,frac_bits=25)] a: [f64; 3]",
                "frac_bits in 0..=24",
            ),
            (
                "#[reelback(dyadic_vec3)] a: [f64; 3]",
                "frac_bits in 0..=24",
            ),
            (
                "#[reelback(dyadic_vec3,frac_bits=8)] a: [f64; 3], #[reelback(bool)] a_2: bool",
                "duplicate expanded field",
            ),
            (
                "#[reelback(bool)] a: [bool;62], #[reelback(dyadic_vec3,frac_bits=8)] v: [f64;3]",
                "at most 64 fields",
            ),
        ] {
            let input = format!("struct Invalid {{ {fields} }}");
            let ast = syn::parse_str(&input).unwrap();
            let err = expand_replicate(&ast).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "{fields} produced {err}"
            );
        }
    }

    #[test]
    fn rejects_expanded_name_collisions() {
        for fields in [
            "#[reelback(bool)] slot: [bool; 1], #[reelback(bool)] slot_0: bool",
            "#[reelback(bool)] x: Option<bool>, #[reelback(bool)] x_present: bool",
            "#[reelback(bool)] x_value: bool, #[reelback(bool)] x: Option<bool>",
        ] {
            let ast = syn::parse_str(&format!("struct Collision {{ {fields} }}")).unwrap();
            assert!(
                expand_replicate(&ast)
                    .unwrap_err()
                    .to_string()
                    .contains("duplicate expanded field")
            );
        }
    }

    #[test]
    fn rejects_invalid_lengths_and_excess_expanded_fields() {
        for length in ["0", "65", "COUNT", "1 + 1"] {
            let input = format!("struct State {{ #[reelback(bool)] flags: [bool; {length}] }}");
            let ast = syn::parse_str(&input).unwrap();
            let error = expand_replicate(&ast).unwrap_err();
            assert!(error.to_string().contains("integer literal in 1..=64"));
        }
        let ast = syn::parse_str(
            "struct State {
            #[reelback(bool)] flags: [bool; 63],
            #[reelback(bool)] extra: Option<bool>,
        }",
        )
        .unwrap();
        let error = expand_replicate(&ast).unwrap_err();
        assert!(error.to_string().contains("at most 64 fields"));
    }

    #[test]
    fn rejects_unsupported_enum_shapes_and_attributes() {
        for input in [
            r#"#[reelback(crate_path="a",crate_path="b")] enum State { A }"#,
            "struct State;",
            "enum State {}",
            "enum State { Value(u8) }",
            "enum State { Data { flag: bool } }",
            "#[repr(i32)] enum State { First }",
        ] {
            let ast = syn::parse_str(input).unwrap();
            assert!(replicate_enum::expand(&ast).is_err(), "{input}");
        }
        for attr in [
            "enum_u32(max = 1, max = 2)",
            "enum_u32(min = 1)",
            "enum_u32(max = 2)",
            r#"enum_u32(max = 2, tag = "")"#,
            "enum_u32, bool",
        ] {
            let input = format!("struct State {{ #[reelback({attr})] mode: Mode }}");
            let ast = syn::parse_str(&input).unwrap();
            assert!(expand_replicate(&ast).is_err(), "{attr}");
        }
    }
}
