use proc_macro2::{Ident, Span, TokenStream};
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
    pub(super) fn for_codec<'a>(
        ty: &'a Type,
        kind: &ParsedFieldKind,
    ) -> syn::Result<(Self, &'a Type)> {
        let (shape, inner) = Self::parse(ty)?;
        let (n, primitive) = match kind {
            ParsedFieldKind::Quat => (4, "f32"),
            ParsedFieldKind::FixedVec { len, .. } => (*len, "f32"),
            ParsedFieldKind::DyadicVec { len, .. } => (*len, "f64"),
            _ => return Ok((shape, inner)),
        };
        if !matches!(shape, Self::Array(len) if len == n)
            || !matches!(inner, Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == primitive))
        {
            return Err(syn::Error::new_spanned(
                ty,
                format!("expected [{primitive}; {n}] for this codec"),
            ));
        }
        if matches!(kind, ParsedFieldKind::Quat) {
            Ok((Self::Scalar, ty))
        } else {
            Ok((shape, inner))
        }
    }

    fn parse(ty: &Type) -> syn::Result<(Self, &Type)> {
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

/// Scalar snippets read at `__reelback_offset` and encode the supplied binding.
pub(super) struct ScalarCodec {
    pub binding: Ident,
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
            binding,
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
            ParsedFieldKind::EnumU32 { tag: Some(tag), .. } => quote!(.with_semantic_tag(#tag)),
            ParsedFieldKind::EnumU32 { .. } => {
                quote!(.with_semantic_tag(<#ty as #wire::ReplicatedEnum>::TAG))
            }
            ParsedFieldKind::FixedVec { min, max, .. } => {
                let tag = format!("fixed.v1:{:08x}:{:08x}", min.to_bits(), max.to_bits());
                quote!(.with_semantic_tag(#tag))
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
                        let #binding = self.#ident;
                        #encode
                    }},
                    quote! {{
                        let __reelback_offset = #start;
                        #decode
                    }},
                )
            }
            Shape::Array(len) => {
                let index = Ident::new("__reelback_array_index", Span::mixed_site());
                descriptors.extend((0..len).map(|i| desc(&self.shape.field_name(name, i))));
                *cursor += len * width;
                let offsets = (0..len).map(|i| start + i * width);
                let ty = self.value_type;
                (
                    quote! {
                        for (#index, #binding) in self.#ident.iter().copied().enumerate() {
                            let __reelback_offset = #start + #index * #width;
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
                let end = *cursor;
                (
                    quote! {{
                        #wire::shadow_codec::encode_bool(__reelback_words, #start, self.#ident.is_some())?;
                        let __reelback_offset = #value_offset;
                        if let ::core::option::Option::Some(#binding) = self.#ident {
                            #encode
                        } else {
                            __reelback_words.get_mut(#value_offset..#end)
                                .ok_or(#wire::EncodeError::WordCountMismatch)?.fill(0);
                        }
                    }},
                    quote! {{
                        if #wire::shadow_codec::decode_bool(__reelback_words, #start)? {
                            let __reelback_offset = #value_offset;
                            ::core::option::Option::Some(#decode)
                        } else {
                            let __payload = __reelback_words.get(#value_offset..#end)
                                .ok_or(#wire::DecodeError::WordCountMismatch)?;
                            if __payload != [0; #width] {
                                return ::core::result::Result::Err(#wire::DecodeError::ValueOutOfRange);
                            }
                            ::core::option::Option::None
                        }
                    }},
                )
            }
        }
    }
}
