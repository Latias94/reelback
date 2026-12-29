use super::*;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{format_ident, quote};
use syn::Path;
pub(super) fn expand_replicate(ast: &DeriveInput) -> syn::Result<TokenStream2> {
    let struct_ident = &ast.ident;
    let attr::Component {
        name: schema_name,
        version: schema_version,
        wire: wire_crate,
        id,
        fields: parsed_fields,
        skipped,
    } = attr::parse(ast)?;
    let assign_id =
        id.map(|id| quote!(.map(|__reelback_schema| __reelback_schema.with_id(#wire_crate::ComponentId(#id)))));
    let mut desc_tokens = Vec::new();
    let mut schema_checks = Vec::new();
    let mut encode_stmts = Vec::with_capacity(parsed_fields.len());
    let mut decode_stmts = Vec::with_capacity(parsed_fields.len());
    let mut apply_decode_stmts = Vec::with_capacity(parsed_fields.len());
    let mut apply_commit_stmts = Vec::with_capacity(parsed_fields.len());
    let mut field_inits = Vec::with_capacity(parsed_fields.len());

    for (ident, default) in skipped {
        let init = match default {
            Some(expr) => quote!((#expr)),
            None => quote!(::core::default::Default::default()),
        };
        field_inits.push(quote!(#ident: #init));
    }
    let mut names = std::collections::BTreeSet::new();
    let mut word_cursor: usize = 0;
    // Mixed-site hygiene covers locals, but bare patterns also resolve module
    // constants. Use dedicated names for the generated bindings as well.
    let val = Ident::new("__reelback_applied_field", Span::mixed_site());

    for (field_idx, pf) in parsed_fields.iter().enumerate() {
        let ident = &pf.ident;
        for i in 0..pf.shape.field_count() {
            let name = pf.shape.field_name(&pf.wire_name, i);
            if !names.insert(name.clone()) {
                return Err(syn::Error::new_spanned(
                    ident,
                    format!("duplicate expanded field name {name}"),
                ));
            }
        }
        let tmp_ident = Ident::new(&format!("__reelback_f{field_idx}"), Span::mixed_site());
        let mut view_expr = quote!(#wire_crate::ViewMask::NONE);
        for part in pf.view.split('|').map(str::trim) {
            let mask = match part {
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
            view_expr = quote!((#view_expr).union(#mask));
        }
        let codec = pf.scalar_codec(&wire_crate, &mut schema_checks);
        let (encode_field, decode_value_expr) = pf.expand_shape(
            &wire_crate,
            &view_expr,
            codec,
            &mut desc_tokens,
            &mut word_cursor,
        );
        encode_stmts.push(encode_field);
        decode_stmts.push(quote! {
            let #tmp_ident = #decode_value_expr;
        });
        apply_decode_stmts.push(quote! {
            let #tmp_ident = if (#view_expr).intersects(__reelback_view) {
                ::core::option::Option::Some(#decode_value_expr)
            } else {
                ::core::option::Option::None
            };
        });
        apply_commit_stmts.push(quote! {
            if let ::core::option::Option::Some(#val) = #tmp_ident {
                self.#ident = #val;
            }
        });
        field_inits.push(quote!(#ident: #tmp_ident));
    }

    let total_words = word_cursor;

    Ok(quote! {
        const _: () = {
            #[automatically_derived]
            impl #wire_crate::ReplicateShadow for #struct_ident {
                fn component_schema() -> ::core::result::Result<#wire_crate::ComponentSchema, #wire_crate::EncodeError> {
                    #( #schema_checks )*
                    #wire_crate::ComponentSchema::new(
                        #schema_name, #schema_version, const { &[ #( #desc_tokens ),* ] }
                    ) #assign_id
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
                    if __reelback_words.len() != #total_words {
                        return ::core::result::Result::Err(#wire_crate::DecodeError::WordCountMismatch);
                    }
                    #( #apply_decode_stmts )*
                    #( #apply_commit_stmts )*
                    ::core::result::Result::Ok(())
                }
            }
        };
    })
}

impl ParsedField<'_> {
    fn scalar_codec(
        &self,
        wire_crate: &Path,
        schema_checks: &mut Vec<TokenStream2>,
    ) -> shape::ScalarCodec {
        let value_type = self.value_type;

        let binding = Ident::new("__reelback_encode_value", Span::mixed_site());
        let mut value = quote!(#binding);
        let (name, width, kind, args) = match &self.kind {
            ParsedFieldKind::Bool => ("bool", 1, quote!(Bool), quote!()),
            ParsedFieldKind::BoundedU32 { min, max } => (
                "bounded_u32",
                1,
                quote!(BoundedU32{min:#min,max:#max}),
                quote!(,#min,#max),
            ),
            ParsedFieldKind::BoundedI32 { min, max } => (
                "bounded_i32",
                1,
                quote!(BoundedI32{min:#min,max:#max}),
                quote!(,#min,#max),
            ),
            ParsedFieldKind::UnitI16 => ("unit_i16", 1, quote!(UnitI16), quote!()),
            ParsedFieldKind::Quat32 => ("quat32", 1, quote!(Quat32), quote!()),
            ParsedFieldKind::Quat62 => ("quat62", 2, quote!(Quat62), quote!()),
            ParsedFieldKind::SimF32 => ("sim_f32", 1, quote!(SimF32), quote!()),
            ParsedFieldKind::EntityRef => {
                value =
                    quote!(<#value_type as #wire_crate::ReplicatedEntityId>::to_wire_u64(#binding));
                ("entity_ref", 2, quote!(EntityRef), quote!())
            }
            ParsedFieldKind::Quat => {
                value = quote!(#wire_crate::pack_quat_smallest_three(#binding)?);
                ("quat32", 1, quote!(Quat32), quote!())
            }
            ParsedFieldKind::FixedVec { min, max, bits, .. } => {
                schema_checks.push(quote! {
                    if !#wire_crate::quant::fixed_grid_is_canonical(#min, #max, #bits) {
                        return ::core::result::Result::Err(#wire_crate::EncodeError::InvalidSchema);
                    }
                });
                let last = (1u32 << bits) - 1;
                value = quote!(#wire_crate::quant::quantize_fixed(#binding,#min,#max,#bits)?);
                (
                    "bounded_u32",
                    1,
                    quote!(BoundedU32 {min:0,max:#last}),
                    quote!(,0,#last),
                )
            }
            ParsedFieldKind::DyadicVec { frac_bits, .. } => {
                // A signed 32-bit cell plus 22 local bits stays exactly representable in f64.
                let config = quote!(#wire_crate::DyadicAxisConfig {
                    frac_bits: #frac_bits,
                    cell_bits: 22,
                    cell_min: ::core::primitive::i32::MIN,
                    cell_max: ::core::primitive::i32::MAX,
                });
                value = quote!(#wire_crate::q_abs_from_f64(#binding,#frac_bits)?);
                (
                    "dyadic_i64",
                    2,
                    quote!(DyadicI64(#config)),
                    quote!(,#config),
                )
            }
            ParsedFieldKind::InternedId { bits } => (
                "interned_id",
                1,
                quote!(InternedId{bits:#bits}),
                quote!(,#bits),
            ),
            ParsedFieldKind::DyadicI64 {
                frac_bits,
                cell_bits,
                cell_min,
                cell_max,
            } => {
                let config = quote!(#wire_crate::DyadicAxisConfig {
                    frac_bits: #frac_bits,
                    cell_bits: #cell_bits,
                    cell_min: #cell_min,
                    cell_max: #cell_max,
                });
                (
                    "dyadic_i64",
                    2,
                    quote!(DyadicI64(#config)),
                    quote!(,#config),
                )
            }
            ParsedFieldKind::EnumU32 { max, .. } => {
                let limit = if let Some(max) = max {
                    value = quote!({
                        let __reelback_raw = <#value_type as ::core::convert::Into<::core::primitive::u32>>::into(#binding);
                        <#value_type as ::core::convert::TryFrom<::core::primitive::u32>>::try_from(__reelback_raw)
                            .map_err(|_| #wire_crate::EncodeError::ValueOutOfRange)?;
                        __reelback_raw
                    });
                    quote!(#max)
                } else {
                    value = quote!(<#value_type as #wire_crate::ReplicatedEnum>::to_wire(#binding));
                    schema_checks.push(quote! {
                        const { ::core::assert!(
                            <#value_type as #wire_crate::ReplicatedEnum>::VARIANT_NAMES.len() as ::core::primitive::u64
                                == <#value_type as #wire_crate::ReplicatedEnum>::MAX_ORDINAL as ::core::primitive::u64 + 1
                        ) };
                    });
                    quote!(<#value_type as #wire_crate::ReplicatedEnum>::MAX_ORDINAL)
                };
                ("enum_u32", 1, quote!(EnumU32{max:#limit}), quote!(,#limit))
            }
        };
        let kind = quote!(#wire_crate::FieldKind::#kind);
        schema_checks.push(quote!(
            const { ::core::assert!((#kind).validate().is_ok(),"invalid reelback field parameters") };
        ));
        let write = format_ident!("encode_{}", name);
        let read = format_ident!("decode_{}", name);
        let encode = quote!(#wire_crate::shadow_codec::#write(__reelback_words,__reelback_offset,#value #args)?;);
        let raw =
            quote!(#wire_crate::shadow_codec::#read(__reelback_words,__reelback_offset #args)?);
        let decode = match &self.kind {
            ParsedFieldKind::EnumU32 { max: None, .. } => {
                quote!(<#value_type as #wire_crate::ReplicatedEnum>::from_wire(#raw)?)
            }
            ParsedFieldKind::EnumU32 { .. } => {
                quote!(<#value_type as ::core::convert::TryFrom<::core::primitive::u32>>::try_from(#raw).map_err(|_|#wire_crate::DecodeError::ValueOutOfRange)?)
            }
            ParsedFieldKind::EntityRef => {
                quote!(<#value_type as #wire_crate::ReplicatedEntityId>::from_wire_u64(#raw)?)
            }
            ParsedFieldKind::Quat => quote!(#wire_crate::unpack_quat_smallest_three(#raw)?),
            ParsedFieldKind::FixedVec { min, max, bits, .. } => {
                quote!(#wire_crate::quant::dequantize_fixed(#raw,#min,#max,#bits)?)
            }
            ParsedFieldKind::DyadicVec { frac_bits, .. } => {
                quote!(#wire_crate::q_abs_to_f64(#raw,#frac_bits).map_err(|_| #wire_crate::DecodeError::SchemaMismatch)?)
            }
            _ => raw,
        };
        shape::ScalarCodec {
            binding,
            width,
            kind,
            encode,
            decode,
        }
    }
}
