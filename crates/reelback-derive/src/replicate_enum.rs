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
    let wire =
        super::attr::crate_path(
            &ast.attrs,
            |m| Err(m.error("expected crate_path or facade")),
        )?;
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
    Ok(quote! {
        #[automatically_derived]
        impl #wire::ReplicatedEnum for #ident {
            const VARIANT_NAMES: &'static [&'static ::core::primitive::str] = &[#(#names),*];
            const MAX_ORDINAL: ::core::primitive::u32 = #max;
            const TAG: &'static ::core::primitive::str = #tag;

            fn to_wire(self) -> ::core::primitive::u32 {
                match self { #(Self::#variants => #codes,)* }
            }

            fn from_wire(__reelback_raw: ::core::primitive::u32)
                -> ::core::result::Result<Self, #wire::DecodeError>
            {
                match __reelback_raw {
                    #(#codes => ::core::result::Result::Ok(Self::#variants),)*
                    _ => ::core::result::Result::Err(#wire::DecodeError::ValueOutOfRange),
                }
            }
        }
    })
}
