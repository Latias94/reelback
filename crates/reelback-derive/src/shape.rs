use proc_macro2::TokenStream;
use quote::quote;
use syn::{Expr, GenericArgument, Lit, PathArguments, Type};

use super::{MAX_SCHEMA_FIELDS, ParsedField, ParsedFieldKind};

#[derive(Clone, Copy)]
pub(super) enum Shape {
    Scalar,
    Array(usize),
    Optional,
}

impl Shape {
    pub(super) fn parse(ty: &Type) -> syn::Result<(Self, &Type)> {
        if let Type::Array(array) = ty {
            let invalid = || {
                syn::Error::new_spanned(
                    &array.len,
                    "Replicate array length must be an integer literal in 1..=64",
                )
            };
            let Expr::Lit(literal) = &array.len else {
                return Err(invalid());
            };
            let Lit::Int(len) = &literal.lit else {
                return Err(invalid());
            };
            let len = len.base10_parse::<usize>().map_err(|_| invalid())?;
            if !(1..=MAX_SCHEMA_FIELDS).contains(&len) {
                return Err(invalid());
            }
            return Ok((Self::Array(len), &array.elem));
        }
        if let Some(args) = option_arguments(ty) {
            if let PathArguments::AngleBracketed(args) = args
                && args.args.len() == 1
                && let Some(GenericArgument::Type(inner)) = args.args.first()
            {
                return Ok((Self::Optional, inner));
            }
            return Err(syn::Error::new_spanned(ty, "expected Option<T>"));
        }
        Ok((Self::Scalar, ty))
    }

    pub(super) fn field_name(self, name: &str, index: usize) -> String {
        match self {
            Self::Scalar => name.to_owned(),
            Self::Array(_) => format!("{name}_{index}"),
            Self::Optional if index == 0 => format!("{name}_present"),
            Self::Optional => format!("{name}_value"),
        }
    }

    pub(super) fn field_count(self) -> usize {
        match self {
            Self::Scalar => 1,
            Self::Array(n) => n,
            Self::Optional => 2,
        }
    }
}

fn option_arguments(ty: &Type) -> Option<&PathArguments> {
    let Type::Path(path) = ty else { return None };
    let mut segments = path.path.segments.iter().rev();
    let last = segments.next()?;
    if path.qself.is_some() || last.ident != "Option" {
        return None;
    }
    match (segments.next(), segments.next(), segments.next()) {
        (None, None, None) => Some(&last.arguments),
        (Some(module), Some(root), None)
            if module.ident == "option" && (root.ident == "core" || root.ident == "std") =>
        {
            Some(&last.arguments)
        }
        _ => None,
    }
}

/// Scalar snippets read at `__reelback_offset` and encode `__reelback_value`.
pub(super) struct ScalarCodec {
    pub width: usize,
    pub kind: TokenStream,
    pub encode: TokenStream,
    pub decode: TokenStream,
}

impl ParsedField<'_> {
    /// Emit one decode expression per Rust field, so a partial view stages whole fields
    /// before any assignment, including arrays and explicit transitions to None.
    pub(super) fn expand_shape(
        &self,
        wire: &syn::Path,
        view: &TokenStream,
        codec: ScalarCodec,
        descriptors: &mut Vec<TokenStream>,
        cursor: &mut usize,
    ) -> (TokenStream, TokenStream) {
        let ScalarCodec {
            width,
            kind,
            encode,
            decode,
        } = codec;
        let ident = &self.ident;
        let name = &self.wire_name;
        let residual = self.residual_bits;
        let ty = self.value_type;
        let tag = match &self.kind {
            ParsedFieldKind::EnumU32 {
                tag: Some(hash), ..
            } => quote!(.with_semantic_tag(#hash)),
            ParsedFieldKind::EnumU32 { .. } => {
                quote!(.with_semantic_tag(<#ty as #wire::ReplicatedEnum>::VARIANT_SIGNATURE))
            }
            _ => TokenStream::new(),
        };
        let desc = |name: &str| {
            quote! {
                #wire::FieldDesc::new(#name, #kind).with_view(#view).with_residual_bits(#residual) #tag
            }
        };
        let start = *cursor;
        match self.shape {
            Shape::Scalar => {
                descriptors.push(desc(name));
                *cursor += width;
                (
                    quote! {{
                        let __reelback_offset = #start;
                        let __reelback_value = self.#ident;
                        #encode
                    }},
                    quote! {{
                        let __reelback_offset = #start;
                        #decode
                    }},
                )
            }
            Shape::Array(len) => {
                descriptors.extend((0..len).map(|i| desc(&self.shape.field_name(name, i))));
                *cursor += len * width;
                let offsets = (0..len).map(|i| start + i * width);
                let ty = self.value_type;
                (
                    quote! {
                        for (__i, __reelback_value) in self.#ident.iter().copied().enumerate() {
                            let __reelback_offset = #start + __i * #width;
                            #encode
                        }
                    },
                    quote! {{
                        let __read = |__reelback_offset: ::core::primitive::usize|
                            -> ::core::result::Result<#ty, #wire::DecodeError> {
                            let __value = #decode;
                        ::core::result::Result::Ok(__value)
                        };
                        [#(__read(#offsets)?),*]
                    }},
                )
            }
            Shape::Optional => {
                let presence = descriptors.len() as u8;
                let present = self.shape.field_name(name, 0);
                descriptors.push(quote! {
                    #wire::FieldDesc::new(#present, #wire::FieldKind::Bool).with_view(#view)
                });
                let payload = desc(&self.shape.field_name(name, 1));
                descriptors.push(quote!(#payload.with_optional_presence_index(#presence)));
                let value_offset = start + 1;
                *cursor += 1 + width;
                let absent = self.absent_words(wire, width);
                (
                    quote! {{
                        *__reelback_words.get_mut(#start).ok_or(#wire::EncodeError::WordCountMismatch)? =
                            self.#ident.is_some() as ::core::primitive::u32;
                        let __reelback_offset = #value_offset;
                        if let ::core::option::Option::Some(__reelback_value) = self.#ident {
                            #encode
                        } else {
                            #absent
                        }
                    }},
                    quote! {{
                        let __present = *__reelback_words.get(#start)
                            .ok_or(#wire::DecodeError::WordCountMismatch)?;
                        if __present > 1 {
                            return ::core::result::Result::Err(#wire::DecodeError::ValueOutOfRange);
                        }
                        let __reelback_offset = #value_offset;
                        // Always validate the payload, even when the presence bit is clear.
                        let __inner = #decode;
                        (__present == 1).then_some(__inner)
                    }},
                )
            }
        }
    }

    fn absent_words(&self, wire: &syn::Path, width: usize) -> TokenStream {
        let enum_zero_check = match &self.kind {
            ParsedFieldKind::EnumU32 { max: Some(_), .. } => {
                let ty = self.value_type;
                quote! {
                    <#ty as ::core::convert::TryFrom<::core::primitive::u32>>::try_from(0u32)
                        .map_err(|_| #wire::EncodeError::InvalidQuantizedState)?;
                }
            }
            _ => quote! {},
        };
        let bits = match &self.kind {
            ParsedFieldKind::DyadicI64 {
                cell_min,
                cell_bits,
                ..
            } => quote! {{
                let __min: ::core::primitive::i32 = #cell_min;
                let __shift: ::core::primitive::u8 = #cell_bits;
                ((__min as ::core::primitive::i64) << __shift) as ::core::primitive::u64
            }},
            // The omitted component index occupies the low two bits. Identity omits w.
            ParsedFieldKind::Quat32 | ParsedFieldKind::Quat62 => quote!(3u64),
            // Zero is the minimum for biased integer words, including nonzero minima.
            _ => quote!(0u64),
        };
        let writes = (0..width).map(|i| {
            let shift = 32 * i;
            quote! {
                *__reelback_words.get_mut(__reelback_offset + #i)
                    .ok_or(#wire::EncodeError::WordCountMismatch)? =
                    (__bits >> #shift) as ::core::primitive::u32;
            }
        });
        quote! {
            #enum_zero_check
            let __bits = #bits;
            #(#writes)*
        }
    }
}
