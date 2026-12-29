use super::*;
use syn::{Data, Fields, LitInt, LitStr, Path};

pub(super) fn crate_path(
    attrs: &[syn::Attribute],
    mut other: impl FnMut(syn::meta::ParseNestedMeta<'_>) -> syn::Result<()>,
) -> syn::Result<Path> {
    let mut path = None;
    for attr in attrs.iter().filter(|a| a.path().is_ident("reelback")) {
        attr.parse_nested_meta(|meta| {
            let facade = meta.path.is_ident("facade");
            if !facade && !meta.path.is_ident("crate_path") {
                return other(meta);
            }
            if path.is_some() {
                return Err(meta.error("specify only one crate_path or facade"));
            }
            path = Some(if facade {
                syn::parse_str("::reelback::wire")?
            } else {
                meta.value()?.parse::<LitStr>()?.parse()?
            });
            Ok(())
        })?;
    }
    path.map_or_else(|| syn::parse_str(default_wire_path()), Ok)
}

fn default_wire_path() -> &'static str {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(|dir| std::path::PathBuf::from(dir).join("Cargo.toml"))
        .and_then(|path| std::fs::read_to_string(path).ok());
    if manifest.as_deref().is_some_and(facade_only) {
        "::reelback::wire"
    } else {
        "::reelback_wire"
    }
}

// Detect conventional Cargo dependency names only. Do not guess at renamed packages,
// target predicates or arbitrary re-exports. Explicit paths always take precedence.
fn facade_only(manifest: &str) -> bool {
    let mut dependencies = false;
    let mut facade = false;
    for line in manifest.lines() {
        let line = line
            .split_once('#')
            .map_or(line, |(prefix, _)| prefix)
            .trim();
        let key = if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let section = section.trim();
            dependencies = section == "dependencies";
            section.strip_prefix("dependencies.")
        } else if dependencies {
            line.split_once('=')
                .and_then(|(key, _)| key.split('.').next())
        } else {
            None
        };
        if let Some(key) = key {
            match key.trim().trim_matches(['"', '\'']) {
                "reelback-wire" | "reelback_wire" => return false,
                "reelback" => facade = true,
                _ => {}
            }
        }
    }
    facade
}

fn parameters<const N: usize>(
    meta: &syn::meta::ParseNestedMeta<'_>,
    keys: [&str; N],
) -> syn::Result<[Box<Expr>; N]> {
    let mut values = std::collections::BTreeMap::new();
    meta.parse_nested_meta(|nested| {
        let key = keys
            .iter()
            .copied()
            .find(|key| nested.path.is_ident(key))
            .ok_or_else(|| nested.error("unknown codec parameter"))?;
        if values
            .insert(key, nested.value()?.parse::<Expr>()?)
            .is_some()
        {
            return Err(nested.error(format!("duplicate `{key}`")));
        }
        Ok(())
    })?;
    let mut ordered = Vec::with_capacity(N);
    for key in keys {
        ordered.push(Box::new(
            values
                .remove(key)
                .ok_or_else(|| meta.error(format!("missing `{key}`")))?,
        ));
    }
    ordered
        .try_into()
        .map_err(|_| meta.error("invalid codec parameters"))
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

pub(super) struct Component<'a> {
    pub name: String,
    pub version: u16,
    pub id: Option<u64>,
    pub wire: Path,
    pub fields: Vec<ParsedField<'a>>,
    pub skipped: Vec<(Ident, Option<Expr>)>,
}

pub(super) fn parse(ast: &DeriveInput) -> syn::Result<Component<'_>> {
    let struct_ident = &ast.ident;
    if !ast.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &ast.generics,
            "#[derive(Replicate)] does not support generic type parameters",
        ));
    }

    let mut schema_name = struct_ident.to_string();
    let mut schema_version: u16 = 1;
    let mut seen_name = false;
    let mut seen_version = false;
    let mut component_id = None;
    let wire_crate = crate_path(&ast.attrs, |meta| {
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
        } else if meta.path.is_ident("component_id") {
            if component_id.is_some() {
                return Err(meta.error("duplicate component_id"));
            }
            component_id = Some(meta.value()?.parse::<LitInt>()?.base10_parse::<u64>()?);
            Ok(())
        } else if meta.path.is_ident("version") {
            if seen_version {
                return Err(meta.error("duplicate `version` in struct-level #[reelback(...)]"));
            }
            let lit: LitInt = meta.value()?.parse()?;
            schema_version = lit.base10_parse::<u16>()?;
            seen_version = true;
            Ok(())
        } else {
            Err(meta.error("unsupported struct-level #[reelback(...)] attribute"))
        }
    })?;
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

    let mut field_count = 0;
    let mut skipped = Vec::new();
    let mut parsed_fields = Vec::with_capacity(named.named.len());
    for field in &named.named {
        let Some(ident) = field.ident.clone() else {
            return Err(syn::Error::new_spanned(field, "expected named field"));
        };
        if let Some(init) = adapters::skipped(field)? {
            skipped.push((ident, init));
            continue;
        }
        let mut adapter = adapters::Adapter::default();
        let mut wire_name = ident.to_string();
        let mut view = String::from("all");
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
                if meta.path.is_ident("quat") {
                    set_kind_once(&mut kind, ParsedFieldKind::Quat, &meta)
                } else if adapter.parse(&meta)? {
                    Ok(())
                } else if meta.path.is_ident("bool") {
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
                } else if meta.path.is_ident("enum_u32") {
                    let mut tag = None;
                    let mut max = None;
                    if meta.input.peek(syn::token::Paren) {
                        meta.parse_nested_meta(|nested| {
                            if nested.path.is_ident("tag") {
                                let value = nested.value()?.parse::<syn::LitStr>()?.value();
                                if tag.is_some() || value.trim().is_empty() {
                                    return Err(nested.error("expected one non-empty enum tag"));
                                }
                                tag = Some(value);
                                return Ok(());
                            }
                            if !nested.path.is_ident("max") {
                                return Err(nested.error("expected max or tag inside enum_u32(...)"));
                            }
                            if max.is_some() {
                                return Err(nested.error("duplicate `max` inside enum_u32(...)"));
                            }
                            max = Some(nested.value()?.parse()?);
                            Ok(())
                        })?;
                    }
                    if max.is_some() != tag.is_some() {
                        return Err(meta.error("manual enum_u32 requires both max and tag. Change tag whenever wire codes change"));
                    }
                    set_kind_once(&mut kind, ParsedFieldKind::EnumU32 { max, tag }, &meta)

                } else if meta.path.is_ident("bounded_u32") || meta.path.is_ident("bounded_i32") {
                    let [min, max] = parameters(&meta, ["min", "max"])?;
                    let bounded = if meta.path.is_ident("bounded_u32") {
                        ParsedFieldKind::BoundedU32 { min, max }
                    } else {
                        ParsedFieldKind::BoundedI32 { min, max }
                    };
                    set_kind_once(&mut kind, bounded, &meta)
                } else if meta.path.is_ident("dyadic_i64") {
                    let [frac_bits, cell_bits, cell_min, cell_max] = parameters(&meta, ["frac_bits", "cell_bits", "cell_min", "cell_max"])?;
                    set_kind_once(&mut kind, ParsedFieldKind::DyadicI64 { frac_bits, cell_bits, cell_min, cell_max }, &meta)
                } else if meta.path.is_ident("interned_id") {
                    let [bits] = parameters(&meta, ["bits"])?;
                    set_kind_once(&mut kind, ParsedFieldKind::InternedId { bits }, &meta)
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

        let kind = adapter.finish(kind, &ident)?.ok_or_else(|| {
            syn::Error::new_spanned(
                &ident,
                "field missing #[reelback(<kind>)] codec annotation (e.g. bool, bounded_u32(...), sim_f32, dyadic_i64(...))",
            )
        })?;
        let (shape, value_type) = Shape::for_codec(&field.ty, &kind)?;
        field_count += shape.field_count();
        if field_count > MAX_SCHEMA_FIELDS {
            return Err(syn::Error::new_spanned(
                field,
                "#[derive(Replicate)] supports at most 64 fields per ComponentSchema after vector, array and Option expansion",
            ));
        }
        if residual_bits != 0 {
            if !kind.supports_residual() {
                return Err(syn::Error::new_spanned(
                    &ident,
                    "`residual_bits` is only valid on enum_u32, bounded_u32, bounded_i32, unit_i16, dyadic_i64 or quantized vector fields",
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
            shape,
            value_type,
            ident,
            wire_name,
            kind,
            view,
            residual_bits,
        });
    }
    Ok(Component {
        name: schema_name,
        version: schema_version,
        id: component_id,
        wire: wire_crate,
        fields: parsed_fields,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn selects_the_facade_only_for_direct_facade_dependencies() {
        for manifest in [
            "[dependencies]\nreelback = { version = '1', features = ['derive'] } # facade",
            "[dependencies.reelback]\nworkspace = true",
            "[dependencies]\n'reelback'.workspace = true\n[dev-dependencies]\nreelback-wire = '1'",
        ] {
            assert!(super::facade_only(manifest), "{manifest}");
        }
        for manifest in [
            "[workspace.dependencies]\nreelback = '1'",
            "[dependencies]\nreelback = '1'\nreelback-wire = '1'",
            "[dependencies.reelback-wire]\nversion = '1'\n[dependencies.reelback]",
            "[dependencies]\n# reelback = '1'\nreelback-derive = '1'",
        ] {
            assert!(!super::facade_only(manifest), "{manifest}");
        }
    }
}
