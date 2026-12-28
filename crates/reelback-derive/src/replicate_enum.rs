use proc_macro2::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields};

// FNV-1a is the field tag. The schema hashes it in its BLAKE3 domain.
pub(super) fn signature(tag: &str) -> u64 {
    tag.bytes()
        .fold(0xcbf29ce484222325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
        })
        .max(1)
}

pub(super) fn expand(ast: &DeriveInput) -> syn::Result<TokenStream> {
    let ident = &ast.ident;
    let Data::Enum(data) = &ast.data else {
        return Err(syn::Error::new_spanned(
            ident,
            "ReplicateEnum requires a unit enum",
        ));
    };
    if !ast.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &ast.generics,
            "ReplicateEnum does not support generics",
        ));
    }
    for attr in ast.attrs.iter().filter(|attr| attr.path().is_ident("repr")) {
        attr.parse_nested_meta(|meta| {
            if ["u8", "u16", "u32"]
                .iter()
                .any(|repr| meta.path.is_ident(repr))
            {
                Ok(())
            } else {
                Err(meta
                    .error("ReplicateEnum supports plain enums or repr(u8), repr(u16), repr(u32)"))
            }
        })?;
    }
    let mut seen_path = false;
    let mut wire: syn::Path = syn::parse_str("::reelback_wire")?;
    for attr in ast
        .attrs
        .iter()
        .filter(|a| a.path().is_ident("reelback") || a.path().is_ident("net"))
    {
        attr.parse_nested_meta(|m| {
            if !m.path.is_ident("crate_path") {
                return Err(m.error("expected crate_path"));
            }
            if seen_path {
                return Err(m.error("duplicate crate_path"));
            }
            seen_path = true;
            wire = m.value()?.parse::<syn::LitStr>()?.parse()?;
            Ok(())
        })?;
    }
    let count = data.variants.len();
    if !(1..=65535).contains(&count) {
        return Err(syn::Error::new_spanned(
            ident,
            "ReplicateEnum requires 1..=65535 variants",
        ));
    }
    let mut variants = Vec::with_capacity(count);
    for variant in &data.variants {
        if !matches!(variant.fields, Fields::Unit) {
            return Err(syn::Error::new_spanned(
                variant,
                "ReplicateEnum requires unit variants",
            ));
        }
        variants.push(&variant.ident);
    }
    // Dense ordinals keep the schema independent of explicit Rust discriminants.
    let max = (count - 1) as u32;
    let codes: Vec<_> = (0..=max).collect();
    let names: Vec<_> = variants.iter().map(|v| v.to_string()).collect();
    let tag = names
        .iter()
        .zip(&codes)
        .map(|(name, code)| format!("{name}={code};"))
        .collect::<String>();
    let signature = signature(&tag);
    Ok(quote! {
        #[automatically_derived]
        impl #wire::ReplicatedEnum for #ident {
            const VARIANT_NAMES: &'static [&'static ::core::primitive::str] = &[#(#names),*];
            const VARIANT_SIGNATURE: ::core::primitive::u64 = #signature;
            fn to_wire(self) -> ::core::primitive::u32 { self.to_wire_u32() }
            fn from_wire(__reelback_raw: ::core::primitive::u32) -> ::core::result::Result<Self, #wire::DecodeError> {
                Self::from_wire_u32(__reelback_raw).ok_or(#wire::DecodeError::ValueOutOfRange)
            }
        }

        #[automatically_derived]
        impl #ident {
            /// Canonical variant names and their dense wire ordinals.
            pub const REELBACK_ENUM_SEMANTIC_TAG: &'static ::core::primitive::str = #tag;
            /// Largest valid wire ordinal (inclusive).
            pub const REELBACK_ENUM_MAX: ::core::primitive::u32 = #max;

            /// Returns the zero-based declaration order of this variant.
            pub const fn to_wire_u32(self) -> ::core::primitive::u32 {
                match self { #( Self::#variants => #codes, )* }
            }

            /// Returns the variant at the given wire ordinal, if any.
            pub const fn from_wire_u32(__reelback_raw: ::core::primitive::u32) -> ::core::option::Option<Self> {
                match __reelback_raw {
                    #( #codes => ::core::option::Option::Some(Self::#variants), )*
                    _ => ::core::option::Option::None,
                }
            }
        }

        #[automatically_derived]
        impl ::core::convert::From<#ident> for ::core::primitive::u32 {
            fn from(__reelback_value: #ident) -> Self { __reelback_value.to_wire_u32() }
        }

        #[automatically_derived]
        impl ::core::convert::TryFrom<::core::primitive::u32> for #ident {
            type Error = ();
            fn try_from(__reelback_raw: ::core::primitive::u32) -> ::core::result::Result<Self, ()> {
                Self::from_wire_u32(__reelback_raw).ok_or(())
            }
        }
    })
}
