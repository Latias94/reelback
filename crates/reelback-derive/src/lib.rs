//! Procedural `#[derive(Replicate)]` macro for Reelback runtime `SchemaTable` components (ADR-0002).
//!
//! Generates a zero-panic implementation of `reelback_wire::ReplicateShadow` for named structs:
//! - Static `ComponentSchema` with deterministic BLAKE3 fingerprint
//! - `encode_shadow(&self, words: &mut [u32])` validating bounds and zeroing unused high bits
//! - `decode_shadow(words: &[u32]) -> Result<Self, DecodeError>`
//!
//! # Supported Struct Attributes
//! - `#[reelback(name = "CustomName", version = 2, crate_path = "::reelback::wire")]`
//!   (defaults to `::reelback_wire`; pass `crate_path = "::reelback::wire"` when using the root
//!   `reelback` facade crate with `features = ["derive"]`).
//!
//! # Supported Field Attributes
//! - `#[reelback(bool)]` (`bool`)
//! - `#[reelback(bounded_u32(min = 0, max = 100))]` (`u32`)
//! - `#[reelback(bounded_i32(min = -50, max = 50))]` (`i32`)
//! - `#[reelback(unit_i16)]` (`i16`)
//! - `#[reelback(quat32)]` (`u32`)
//! - `#[reelback(quat62)]` (`u64`)
//! - `#[reelback(dyadic_i64(frac_bits = 10, cell_bits = 16, cell_min = -1024, cell_max = 1024))]` (`i64`)
//! - `#[reelback(sim_f32)]` (`f32`)
//! - `#[reelback(entity_ref)]` (`u64`)
//! - `#[reelback(interned_id(bits = 16))]` (`u32`)
//! - Optional modifiers: `name = "wire_field"`, `view = "public" | "interpolated" | "predicted" | "owner" | "all"`,
//!   `residual_bits = 8` (`2..=24`, only on `bounded_u32`, `bounded_i32`, `unit_i16`, or `dyadic_i64`).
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
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{Data, DeriveInput, Expr, Fields, Ident, LitInt, LitStr, Path, parse_macro_input};

/// Maximum number of fields supported by `reelback_wire::ComponentSchema` (64-bit dirty mask).
const MAX_SCHEMA_FIELDS: usize = 64;

/// Derives `reelback_wire::ReplicateShadow` for a named struct with `#[reelback(...)]` annotations.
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
    BoundedU32 {
        min: Box<Expr>,
        max: Box<Expr>,
    },
    BoundedI32 {
        min: Box<Expr>,
        max: Box<Expr>,
    },
    UnitI16,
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
            Self::BoundedU32 { .. }
                | Self::BoundedI32 { .. }
                | Self::UnitI16
                | Self::DyadicI64 { .. }
        )
    }
}

struct ParsedField {
    ident: Ident,
    wire_name: String,
    kind: ParsedFieldKind,
    view: String,
    residual_bits: u8,
}

fn set_kind_once(
    slot: &mut Option<ParsedFieldKind>,
    value: ParsedFieldKind,
    meta: &syn::meta::ParseNestedMeta<'_>,
) -> syn::Result<()> {
    if slot.is_some() {
        return Err(meta.error("duplicate field codec kind in #[reelback(...)]"));
    }
    *slot = Some(value);
    Ok(())
}

fn expand_replicate(ast: &DeriveInput) -> syn::Result<TokenStream2> {
    let struct_ident = &ast.ident;
    if !ast.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &ast.generics,
            "#[derive(Replicate)] does not support generic type parameters",
        ));
    }

    let mut schema_name = struct_ident.to_string();
    let mut schema_version: u16 = 1;
    let mut wire_crate: Path = syn::parse_str("::reelback_wire")?;
    let mut seen_name = false;
    let mut seen_version = false;
    let mut seen_crate_path = false;

    for attr in &ast.attrs {
        if !attr.path().is_ident("reelback") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("name") {
                if seen_name {
                    return Err(meta.error("duplicate `name` in struct-level #[reelback(...)]"));
                }
                let s: LitStr = meta.value()?.parse()?;
                if s.value().is_empty() {
                    return Err(meta.error("struct `name` must not be empty"));
                }
                schema_name = s.value();
                seen_name = true;
                Ok(())
            } else if meta.path.is_ident("version") {
                if seen_version {
                    return Err(meta.error("duplicate `version` in struct-level #[reelback(...)]"));
                }
                let lit: LitInt = meta.value()?.parse()?;
                schema_version = lit.base10_parse::<u16>()?;
                seen_version = true;
                Ok(())
            } else if meta.path.is_ident("crate_path") {
                if seen_crate_path {
                    return Err(
                        meta.error("duplicate `crate_path` in struct-level #[reelback(...)]")
                    );
                }
                let s: LitStr = meta.value()?.parse()?;
                wire_crate = syn::parse_str(&s.value())?;
                seen_crate_path = true;
                Ok(())
            } else {
                Err(meta.error("unsupported struct-level #[reelback(...)] attribute"))
            }
        })?;
    }

    let Data::Struct(data_struct) = &ast.data else {
        return Err(syn::Error::new_spanned(
            struct_ident,
            "#[derive(Replicate)] only supports named structs",
        ));
    };
    let Fields::Named(named) = &data_struct.fields else {
        return Err(syn::Error::new_spanned(
            struct_ident,
            "#[derive(Replicate)] requires a struct with named fields",
        ));
    };

    if named.named.len() > MAX_SCHEMA_FIELDS {
        return Err(syn::Error::new_spanned(
            struct_ident,
            "#[derive(Replicate)] supports at most 64 fields per ComponentSchema",
        ));
    }

    let mut parsed_fields = Vec::with_capacity(named.named.len());
    for field in &named.named {
        let Some(ident) = field.ident.clone() else {
            return Err(syn::Error::new_spanned(field, "expected named field"));
        };
        let mut wire_name = ident.to_string();
        let mut view = String::from("public");
        let mut residual_bits: u8 = 0;
        let mut kind: Option<ParsedFieldKind> = None;
        let mut seen_wire_name = false;
        let mut seen_view = false;
        let mut seen_residual_bits = false;

        for attr in &field.attrs {
            if !attr.path().is_ident("reelback") {
                continue;
            }
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("bool") {
                    set_kind_once(&mut kind, ParsedFieldKind::Bool, &meta)
                } else if meta.path.is_ident("unit_i16") {
                    set_kind_once(&mut kind, ParsedFieldKind::UnitI16, &meta)
                } else if meta.path.is_ident("quat32") {
                    set_kind_once(&mut kind, ParsedFieldKind::Quat32, &meta)
                } else if meta.path.is_ident("quat62") {
                    set_kind_once(&mut kind, ParsedFieldKind::Quat62, &meta)
                } else if meta.path.is_ident("sim_f32") {
                    set_kind_once(&mut kind, ParsedFieldKind::SimF32, &meta)
                } else if meta.path.is_ident("entity_ref") {
                    set_kind_once(&mut kind, ParsedFieldKind::EntityRef, &meta)
                } else if meta.path.is_ident("bounded_u32") {
                    let mut min: Option<Expr> = None;
                    let mut max: Option<Expr> = None;
                    meta.parse_nested_meta(|nested| {
                        if nested.path.is_ident("min") {
                            if min.is_some() {
                                return Err(nested.error("duplicate `min` inside bounded_u32(...)"));
                            }
                            min = Some(nested.value()?.parse()?);
                            Ok(())
                        } else if nested.path.is_ident("max") {
                            if max.is_some() {
                                return Err(nested.error("duplicate `max` inside bounded_u32(...)"));
                            }
                            max = Some(nested.value()?.parse()?);
                            Ok(())
                        } else {
                            Err(nested.error("expected `min` or `max` inside bounded_u32(...)"))
                        }
                    })?;
                    let min =
                        Box::new(min.ok_or_else(|| meta.error("bounded_u32 requires `min`"))?);
                    let max =
                        Box::new(max.ok_or_else(|| meta.error("bounded_u32 requires `max`"))?);
                    set_kind_once(&mut kind, ParsedFieldKind::BoundedU32 { min, max }, &meta)
                } else if meta.path.is_ident("bounded_i32") {
                    let mut min: Option<Expr> = None;
                    let mut max: Option<Expr> = None;
                    meta.parse_nested_meta(|nested| {
                        if nested.path.is_ident("min") {
                            if min.is_some() {
                                return Err(nested.error("duplicate `min` inside bounded_i32(...)"));
                            }
                            min = Some(nested.value()?.parse()?);
                            Ok(())
                        } else if nested.path.is_ident("max") {
                            if max.is_some() {
                                return Err(nested.error("duplicate `max` inside bounded_i32(...)"));
                            }
                            max = Some(nested.value()?.parse()?);
                            Ok(())
                        } else {
                            Err(nested.error("expected `min` or `max` inside bounded_i32(...)"))
                        }
                    })?;
                    let min =
                        Box::new(min.ok_or_else(|| meta.error("bounded_i32 requires `min`"))?);
                    let max =
                        Box::new(max.ok_or_else(|| meta.error("bounded_i32 requires `max`"))?);
                    set_kind_once(&mut kind, ParsedFieldKind::BoundedI32 { min, max }, &meta)
                } else if meta.path.is_ident("dyadic_i64") {
                    let mut frac_bits: Option<Expr> = None;
                    let mut cell_bits: Option<Expr> = None;
                    let mut cell_min: Option<Expr> = None;
                    let mut cell_max: Option<Expr> = None;
                    meta.parse_nested_meta(|nested| {
                        if nested.path.is_ident("frac_bits") {
                            if frac_bits.is_some() {
                                return Err(
                                    nested.error("duplicate `frac_bits` in dyadic_i64(...)")
                                );
                            }
                            frac_bits = Some(nested.value()?.parse()?);
                            Ok(())
                        } else if nested.path.is_ident("cell_bits") {
                            if cell_bits.is_some() {
                                return Err(
                                    nested.error("duplicate `cell_bits` in dyadic_i64(...)")
                                );
                            }
                            cell_bits = Some(nested.value()?.parse()?);
                            Ok(())
                        } else if nested.path.is_ident("cell_min") {
                            if cell_min.is_some() {
                                return Err(nested.error("duplicate `cell_min` in dyadic_i64(...)"));
                            }
                            cell_min = Some(nested.value()?.parse()?);
                            Ok(())
                        } else if nested.path.is_ident("cell_max") {
                            if cell_max.is_some() {
                                return Err(nested.error("duplicate `cell_max` in dyadic_i64(...)"));
                            }
                            cell_max = Some(nested.value()?.parse()?);
                            Ok(())
                        } else {
                            Err(nested.error("unknown key in dyadic_i64(...)"))
                        }
                    })?;
                    set_kind_once(
                        &mut kind,
                        ParsedFieldKind::DyadicI64 {
                            frac_bits: Box::new(
                                frac_bits
                                    .ok_or_else(|| meta.error("dyadic_i64 requires `frac_bits`"))?,
                            ),
                            cell_bits: Box::new(
                                cell_bits
                                    .ok_or_else(|| meta.error("dyadic_i64 requires `cell_bits`"))?,
                            ),
                            cell_min: Box::new(
                                cell_min
                                    .ok_or_else(|| meta.error("dyadic_i64 requires `cell_min`"))?,
                            ),
                            cell_max: Box::new(
                                cell_max
                                    .ok_or_else(|| meta.error("dyadic_i64 requires `cell_max`"))?,
                            ),
                        },
                        &meta,
                    )
                } else if meta.path.is_ident("interned_id") {
                    let mut bits: Option<Expr> = None;
                    meta.parse_nested_meta(|nested| {
                        if nested.path.is_ident("bits") {
                            if bits.is_some() {
                                return Err(
                                    nested.error("duplicate `bits` inside interned_id(...)")
                                );
                            }
                            bits = Some(nested.value()?.parse()?);
                            Ok(())
                        } else {
                            Err(nested.error("expected `bits` inside interned_id(...)"))
                        }
                    })?;
                    set_kind_once(
                        &mut kind,
                        ParsedFieldKind::InternedId {
                            bits: Box::new(
                                bits.ok_or_else(|| meta.error("interned_id requires `bits`"))?,
                            ),
                        },
                        &meta,
                    )
                } else if meta.path.is_ident("name") {
                    if seen_wire_name {
                        return Err(meta.error("duplicate `name` in field #[reelback(...)]"));
                    }
                    let s: LitStr = meta.value()?.parse()?;
                    if s.value().is_empty() {
                        return Err(meta.error("field `name` must not be empty"));
                    }
                    wire_name = s.value();
                    seen_wire_name = true;
                    Ok(())
                } else if meta.path.is_ident("view") {
                    if seen_view {
                        return Err(meta.error("duplicate `view` in field #[reelback(...)]"));
                    }
                    let s: LitStr = meta.value()?.parse()?;
                    view = s.value();
                    seen_view = true;
                    Ok(())
                } else if meta.path.is_ident("residual_bits") {
                    if seen_residual_bits {
                        return Err(
                            meta.error("duplicate `residual_bits` in field #[reelback(...)]")
                        );
                    }
                    let lit: LitInt = meta.value()?.parse()?;
                    residual_bits = lit.base10_parse::<u8>()?;
                    seen_residual_bits = true;
                    Ok(())
                } else {
                    Err(meta.error("unsupported field-level #[reelback(...)] attribute"))
                }
            })?;
        }

        let kind = kind.ok_or_else(|| {
            syn::Error::new_spanned(
                &ident,
                "field missing #[reelback(<kind>)] codec annotation (e.g. bool, bounded_u32(...), sim_f32, dyadic_i64(...))",
            )
        })?;
        if residual_bits != 0 {
            if !kind.supports_residual() {
                return Err(syn::Error::new_spanned(
                    &ident,
                    "`residual_bits` is only valid on bounded_u32, bounded_i32, unit_i16, or dyadic_i64 fields",
                ));
            }
            if !(2..=24).contains(&residual_bits) {
                return Err(syn::Error::new_spanned(
                    &ident,
                    "`residual_bits` must be 0 (disabled) or in 2..=24",
                ));
            }
        }
        parsed_fields.push(ParsedField {
            ident,
            wire_name,
            kind,
            view,
            residual_bits,
        });
    }

    let mut desc_tokens = Vec::with_capacity(parsed_fields.len());
    let mut const_asserts = Vec::new();
    let mut encode_stmts = Vec::with_capacity(parsed_fields.len());
    let mut decode_stmts = Vec::with_capacity(parsed_fields.len());
    let mut apply_decode_stmts = Vec::with_capacity(parsed_fields.len());
    let mut apply_commit_stmts = Vec::with_capacity(parsed_fields.len());
    let mut field_inits = Vec::with_capacity(parsed_fields.len());

    let mut word_cursor: usize = 0;

    for (field_idx, pf) in parsed_fields.iter().enumerate() {
        let ident = &pf.ident;
        let tmp_ident = Ident::new(&format!("__reelback_f{field_idx}"), ident.span());
        let wire_name = &pf.wire_name;
        let view_expr = match pf.view.as_str() {
            "public" => quote!(#wire_crate::ViewMask::PUBLIC),
            "interpolated" => quote!(#wire_crate::ViewMask::INTERPOLATED),
            "predicted" => quote!(#wire_crate::ViewMask::PREDICTED),
            "owner" => quote!(#wire_crate::ViewMask::OWNER),
            "all" => quote!(#wire_crate::ViewMask::ALL),
            other => {
                return Err(syn::Error::new_spanned(
                    ident,
                    format!(
                        "unknown view `{other}` (expected public|interpolated|predicted|owner|all)"
                    ),
                ));
            }
        };
        let residual_bits = pf.residual_bits;
        let off = word_cursor;

        let decode_value_expr: TokenStream2 = match &pf.kind {
            ParsedFieldKind::Bool => {
                word_cursor += 1;
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(#wire_name, #wire_crate::FieldKind::Bool)
                        .with_view(#view_expr)
                        .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    *__reelback_words
                        .get_mut(#off)
                        .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                        <::core::primitive::u32 as ::core::convert::From<::core::primitive::bool>>::from(
                            self.#ident,
                        );
                });
                quote! {
                    match *__reelback_words
                        .get(#off)
                        .ok_or(#wire_crate::DecodeError::WordCountMismatch)?
                    {
                        0 => false,
                        1 => true,
                        _ => {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::ValueOutOfRange,
                            );
                        }
                    }
                }
            }
            ParsedFieldKind::BoundedU32 { min, max } => {
                word_cursor += 1;
                const_asserts.push(quote! {
                    const _: () = {
                        let __min: ::core::primitive::u32 = #min;
                        let __max: ::core::primitive::u32 = #max;
                        ::core::assert!(
                            __min <= __max,
                            "#[reelback(bounded_u32(...))] requires min <= max",
                        );
                    };
                });
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(
                        #wire_name,
                        #wire_crate::FieldKind::BoundedU32 { min: #min, max: #max },
                    )
                    .with_view(#view_expr)
                    .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    {
                        let __min: ::core::primitive::u32 = #min;
                        let __max: ::core::primitive::u32 = #max;
                        if __min > __max {
                            return ::core::result::Result::Err(
                                #wire_crate::EncodeError::InvalidSchema,
                            );
                        }
                        let __v: ::core::primitive::u32 = self.#ident;
                        if __v < __min || __v > __max {
                            return ::core::result::Result::Err(
                                #wire_crate::EncodeError::ValueOutOfRange,
                            );
                        }
                        *__reelback_words
                            .get_mut(#off)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? = __v - __min;
                    }
                });
                quote! {
                    {
                        let __min: ::core::primitive::u32 = #min;
                        let __max: ::core::primitive::u32 = #max;
                        if __min > __max {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::SchemaMismatch,
                            );
                        }
                        let __raw = *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        let __span = __max - __min;
                        if __raw > __span {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::ValueOutOfRange,
                            );
                        }
                        __min.wrapping_add(__raw)
                    }
                }
            }
            ParsedFieldKind::BoundedI32 { min, max } => {
                word_cursor += 1;
                const_asserts.push(quote! {
                    const _: () = {
                        let __min: ::core::primitive::i32 = #min;
                        let __max: ::core::primitive::i32 = #max;
                        ::core::assert!(
                            __min <= __max,
                            "#[reelback(bounded_i32(...))] requires min <= max",
                        );
                    };
                });
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(
                        #wire_name,
                        #wire_crate::FieldKind::BoundedI32 { min: #min, max: #max },
                    )
                    .with_view(#view_expr)
                    .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    {
                        let __min: ::core::primitive::i32 = #min;
                        let __max: ::core::primitive::i32 = #max;
                        if __min > __max {
                            return ::core::result::Result::Err(
                                #wire_crate::EncodeError::InvalidSchema,
                            );
                        }
                        let __v: ::core::primitive::i32 = self.#ident;
                        if __v < __min || __v > __max {
                            return ::core::result::Result::Err(
                                #wire_crate::EncodeError::ValueOutOfRange,
                            );
                        }
                        *__reelback_words
                            .get_mut(#off)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                            __v.abs_diff(__min);
                    }
                });
                quote! {
                    {
                        let __min: ::core::primitive::i32 = #min;
                        let __max: ::core::primitive::i32 = #max;
                        if __min > __max {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::SchemaMismatch,
                            );
                        }
                        let __raw = *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        let __span = __max.abs_diff(__min);
                        if __raw > __span {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::ValueOutOfRange,
                            );
                        }
                        __min.wrapping_add_unsigned(__raw)
                    }
                }
            }
            ParsedFieldKind::UnitI16 => {
                word_cursor += 1;
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(#wire_name, #wire_crate::FieldKind::UnitI16)
                        .with_view(#view_expr)
                        .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    {
                        let __v: ::core::primitive::i16 = self.#ident;
                        #wire_crate::validate_unit_i16(__v)
                            .map_err(|_| #wire_crate::EncodeError::InvalidQuantizedState)?;
                        *__reelback_words
                            .get_mut(#off)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                            <::core::primitive::u32 as ::core::convert::From<::core::primitive::u16>>::from(
                                __v as ::core::primitive::u16,
                            );
                    }
                });
                quote! {
                    {
                        let __w = *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        if (__w >> 16) != 0 {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::ValueOutOfRange,
                            );
                        }
                        let __v = (__w as ::core::primitive::u16) as ::core::primitive::i16;
                        #wire_crate::validate_unit_i16(__v)?;
                        __v
                    }
                }
            }
            ParsedFieldKind::Quat32 => {
                word_cursor += 1;
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(#wire_name, #wire_crate::FieldKind::Quat32)
                        .with_view(#view_expr)
                        .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    {
                        let __q: ::core::primitive::u32 = self.#ident;
                        #wire_crate::validate_quat_smallest_three_u32(__q)
                            .map_err(|_| #wire_crate::EncodeError::InvalidQuantizedState)?;
                        *__reelback_words
                            .get_mut(#off)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? = __q;
                    }
                });
                quote! {
                    {
                        let __q = *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        #wire_crate::validate_quat_smallest_three_u32(__q)?;
                        __q
                    }
                }
            }
            ParsedFieldKind::Quat62 => {
                let off1 = off + 1;
                word_cursor += 2;
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(#wire_name, #wire_crate::FieldKind::Quat62)
                        .with_view(#view_expr)
                        .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    {
                        let __q: ::core::primitive::u64 = self.#ident;
                        if (__q >> 62) != 0 {
                            return ::core::result::Result::Err(
                                #wire_crate::EncodeError::InvalidQuantizedState,
                            );
                        }
                        #wire_crate::validate_quat_smallest_three_u64(__q)
                            .map_err(|_| #wire_crate::EncodeError::InvalidQuantizedState)?;
                        *__reelback_words
                            .get_mut(#off)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                            (__q & 0xffff_ffff) as ::core::primitive::u32;
                        *__reelback_words
                            .get_mut(#off1)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                            ((__q >> 32) & 0x3fff_ffff) as ::core::primitive::u32;
                    }
                });
                quote! {
                    {
                        let __lo = *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        let __hi = *__reelback_words
                            .get(#off1)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        if (__hi >> 30) != 0 {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::ValueOutOfRange,
                            );
                        }
                        let __q = <::core::primitive::u64 as ::core::convert::From<::core::primitive::u32>>::from(__lo)
                            | (<::core::primitive::u64 as ::core::convert::From<::core::primitive::u32>>::from(__hi) << 32);
                        #wire_crate::validate_quat_smallest_three_u64(__q)?;
                        __q
                    }
                }
            }
            ParsedFieldKind::DyadicI64 {
                frac_bits,
                cell_bits,
                cell_min,
                cell_max,
            } => {
                let off1 = off + 1;
                word_cursor += 2;
                const_asserts.push(quote! {
                    const _: () = {
                        let __cfg = #wire_crate::DyadicAxisConfig {
                            frac_bits: #frac_bits,
                            cell_bits: #cell_bits,
                            cell_min: #cell_min,
                            cell_max: #cell_max,
                        };
                        ::core::assert!(
                            __cfg.validate().is_ok(),
                            "#[reelback(dyadic_i64(...))] has invalid DyadicAxisConfig",
                        );
                    };
                });
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(
                        #wire_name,
                        #wire_crate::FieldKind::DyadicI64(#wire_crate::DyadicAxisConfig {
                            frac_bits: #frac_bits,
                            cell_bits: #cell_bits,
                            cell_min: #cell_min,
                            cell_max: #cell_max,
                        }),
                    )
                    .with_view(#view_expr)
                    .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    {
                        let __cfg = #wire_crate::DyadicAxisConfig {
                            frac_bits: #frac_bits,
                            cell_bits: #cell_bits,
                            cell_min: #cell_min,
                            cell_max: #cell_max,
                        };
                        let __q: ::core::primitive::i64 = self.#ident;
                        let _ = #wire_crate::split_cell(__q, __cfg)?;
                        let __bits = __q as ::core::primitive::u64;
                        *__reelback_words
                            .get_mut(#off)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                            (__bits & 0xffff_ffff) as ::core::primitive::u32;
                        *__reelback_words
                            .get_mut(#off1)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                            (__bits >> 32) as ::core::primitive::u32;
                    }
                });
                quote! {
                    {
                        let __cfg = #wire_crate::DyadicAxisConfig {
                            frac_bits: #frac_bits,
                            cell_bits: #cell_bits,
                            cell_min: #cell_min,
                            cell_max: #cell_max,
                        };
                        let __lo = *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        let __hi = *__reelback_words
                            .get(#off1)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        let __q = (<::core::primitive::u64 as ::core::convert::From<::core::primitive::u32>>::from(__lo)
                            | (<::core::primitive::u64 as ::core::convert::From<::core::primitive::u32>>::from(__hi) << 32))
                            as ::core::primitive::i64;
                        let _ = #wire_crate::split_cell(__q, __cfg)
                            .map_err(|_| #wire_crate::DecodeError::ValueOutOfRange)?;
                        __q
                    }
                }
            }
            ParsedFieldKind::SimF32 => {
                word_cursor += 1;
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(#wire_name, #wire_crate::FieldKind::SimF32)
                        .with_view(#view_expr)
                        .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    *__reelback_words
                        .get_mut(#off)
                        .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                        #wire_crate::encode_sim_f32(self.#ident)?;
                });
                quote! {
                    #wire_crate::decode_sim_f32(
                        *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?,
                    )?
                }
            }
            ParsedFieldKind::EntityRef => {
                let off1 = off + 1;
                word_cursor += 2;
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(#wire_name, #wire_crate::FieldKind::EntityRef)
                        .with_view(#view_expr)
                        .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    {
                        let __id: ::core::primitive::u64 = self.#ident;
                        *__reelback_words
                            .get_mut(#off)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                            (__id & 0xffff_ffff) as ::core::primitive::u32;
                        *__reelback_words
                            .get_mut(#off1)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? =
                            (__id >> 32) as ::core::primitive::u32;
                    }
                });
                quote! {
                    {
                        let __lo = *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        let __hi = *__reelback_words
                            .get(#off1)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        <::core::primitive::u64 as ::core::convert::From<::core::primitive::u32>>::from(__lo)
                            | (<::core::primitive::u64 as ::core::convert::From<::core::primitive::u32>>::from(__hi) << 32)
                    }
                }
            }
            ParsedFieldKind::InternedId { bits } => {
                word_cursor += 1;
                const_asserts.push(quote! {
                    const _: () = {
                        let __bits: ::core::primitive::u8 = #bits;
                        ::core::assert!(
                            __bits >= 1 && __bits <= 32,
                            "#[reelback(interned_id(bits = ...))] requires bits in 1..=32",
                        );
                    };
                });
                desc_tokens.push(quote! {
                    #wire_crate::FieldDesc::new(
                        #wire_name,
                        #wire_crate::FieldKind::InternedId { bits: #bits },
                    )
                    .with_view(#view_expr)
                    .with_residual_bits(#residual_bits)
                });
                encode_stmts.push(quote! {
                    {
                        let __bits: ::core::primitive::u8 = #bits;
                        if __bits == 0 || __bits > 32 {
                            return ::core::result::Result::Err(
                                #wire_crate::EncodeError::InvalidSchema,
                            );
                        }
                        let __v: ::core::primitive::u32 = self.#ident;
                        let __max: ::core::primitive::u32 = if __bits == 32 {
                            ::core::primitive::u32::MAX
                        } else {
                            (1u32 << __bits) - 1
                        };
                        if __v > __max {
                            return ::core::result::Result::Err(
                                #wire_crate::EncodeError::ValueOutOfRange,
                            );
                        }
                        *__reelback_words
                            .get_mut(#off)
                            .ok_or(#wire_crate::EncodeError::WordCountMismatch)? = __v;
                    }
                });
                quote! {
                    {
                        let __bits: ::core::primitive::u8 = #bits;
                        if __bits == 0 || __bits > 32 {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::SchemaMismatch,
                            );
                        }
                        let __v = *__reelback_words
                            .get(#off)
                            .ok_or(#wire_crate::DecodeError::WordCountMismatch)?;
                        let __max: ::core::primitive::u32 = if __bits == 32 {
                            ::core::primitive::u32::MAX
                        } else {
                            (1u32 << __bits) - 1
                        };
                        if __v > __max {
                            return ::core::result::Result::Err(
                                #wire_crate::DecodeError::ValueOutOfRange,
                            );
                        }
                        __v
                    }
                }
            }
        };

        decode_stmts.push(quote! {
            let #tmp_ident = #decode_value_expr;
        });
        apply_decode_stmts.push(quote! {
            let #tmp_ident = if ((#view_expr).0 & __reelback_view.0) != 0 {
                ::core::option::Option::Some(#decode_value_expr)
            } else {
                ::core::option::Option::None
            };
        });
        apply_commit_stmts.push(quote! {
            if let ::core::option::Option::Some(__val) = #tmp_ident {
                self.#ident = __val;
            }
        });
        field_inits.push(quote!(#ident: #tmp_ident));
    }

    let total_words = word_cursor;

    Ok(quote! {
        #[automatically_derived]
        impl #wire_crate::ReplicateShadow for #struct_ident {
            fn component_schema() -> ::core::result::Result<#wire_crate::ComponentSchema, #wire_crate::EncodeError> {
                #( #const_asserts )*
                static __REELBACK_SCHEMA_FIELDS: &[#wire_crate::FieldDesc] = &[
                    #( #desc_tokens ),*
                ];
                #wire_crate::ComponentSchema::new(#schema_name, #schema_version, __REELBACK_SCHEMA_FIELDS)
            }

            fn word_count() -> ::core::result::Result<::core::primitive::usize, #wire_crate::EncodeError> {
                ::core::result::Result::Ok(#total_words)
            }

            fn encode_shadow(
                &self,
                __reelback_words: &mut [::core::primitive::u32],
            ) -> ::core::result::Result<(), #wire_crate::EncodeError> {
                if __reelback_words.len() != #total_words {
                    return ::core::result::Result::Err(#wire_crate::EncodeError::WordCountMismatch);
                }
                #( #encode_stmts )*
                ::core::result::Result::Ok(())
            }

            fn decode_shadow(
                __reelback_words: &[::core::primitive::u32],
            ) -> ::core::result::Result<Self, #wire_crate::DecodeError> {
                if __reelback_words.len() != #total_words {
                    return ::core::result::Result::Err(#wire_crate::DecodeError::WordCountMismatch);
                }
                #( #decode_stmts )*
                ::core::result::Result::Ok(Self {
                    #( #field_inits ),*
                })
            }

            fn apply_shadow_for_view(
                &mut self,
                __reelback_words: &[::core::primitive::u32],
                __reelback_view: #wire_crate::ViewMask,
            ) -> ::core::result::Result<(), #wire_crate::DecodeError> {
                if !__reelback_view.is_valid() {
                    return ::core::result::Result::Err(#wire_crate::DecodeError::ValueOutOfRange);
                }
                if __reelback_words.len() != #total_words {
                    return ::core::result::Result::Err(#wire_crate::DecodeError::WordCountMismatch);
                }
                #( #apply_decode_stmts )*
                #( #apply_commit_stmts )*
                ::core::result::Result::Ok(())
            }
        }
    })
}
