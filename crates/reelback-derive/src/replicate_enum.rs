use proc_macro2::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields};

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
    let mut wire: syn::Path = syn::parse_str("::reelback_wire")?;
    for attr in ast.attrs.iter().filter(|a| a.path().is_ident("reelback")) {
        attr.parse_nested_meta(|m| {
            if !m.path.is_ident("crate_path") {
                return Err(m.error("expected crate_path"));
            }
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
    // FNV-1a over NUL-delimited names at macro expansion time.
    let signature = names
        .iter()
        .flat_map(|n| n.bytes().chain(core::iter::once(0)))
        .fold(0xcbf29ce484222325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
        })
        .max(1);
    Ok(quote! {
        #[automatically_derived]
        impl #wire::ReplicatedEnum for #ident {
            const VARIANT_NAMES: &'static [&'static str] = &[#(#names),*];
            const VARIANT_SIGNATURE: ::core::primitive::u64 = #signature;
            fn to_wire(self) -> ::core::primitive::u32 { self.to_wire_u32() }
            fn from_wire(raw: ::core::primitive::u32) -> ::core::result::Result<Self, #wire::DecodeError> {
                Self::from_wire_u32(raw).ok_or(#wire::DecodeError::ValueOutOfRange)
            }
        }

        #[automatically_derived]
        impl #ident {
            /// Largest valid wire ordinal (inclusive).
            pub const REELBACK_ENUM_MAX: ::core::primitive::u32 = #max;

            /// Returns the zero-based declaration order of this variant.
            pub const fn to_wire_u32(self) -> ::core::primitive::u32 {
                match self { #( Self::#variants => #codes, )* }
            }

            /// Returns the variant at the given wire ordinal, if any.
            pub const fn from_wire_u32(raw: ::core::primitive::u32) -> ::core::option::Option<Self> {
                match raw {
                    #( #codes => ::core::option::Option::Some(Self::#variants), )*
                    _ => ::core::option::Option::None,
                }
            }
        }

        #[automatically_derived]
        impl ::core::convert::From<#ident> for ::core::primitive::u32 {
            fn from(value: #ident) -> Self { value.to_wire_u32() }
        }

        #[automatically_derived]
        impl ::core::convert::TryFrom<::core::primitive::u32> for #ident {
            type Error = ();
            fn try_from(raw: ::core::primitive::u32) -> ::core::result::Result<Self, ()> {
                Self::from_wire_u32(raw).ok_or(())
            }
        }
    })
}
