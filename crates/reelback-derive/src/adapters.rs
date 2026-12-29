use super::ParsedFieldKind;
use proc_macro2::TokenStream;
use syn::{
    Error, Expr, Field, Ident, Lit, LitInt, Meta, Result, Token, meta::ParseNestedMeta,
    punctuated::Punctuated,
};

// Resolve skip before inspecting the shape. Local fields can have arbitrary Rust types.
pub(super) fn skipped(field: &Field) -> Result<Option<Option<TokenStream>>> {
    let mut skip = false;
    let mut default = None;
    let mut wire = None;
    for attr in field.attrs.iter().filter(|a| a.path().is_ident("reelback")) {
        for item in attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)? {
            if item.path().is_ident("skip") {
                if skip || !matches!(item, Meta::Path(_)) {
                    return Err(Error::new_spanned(item, "expected a single bare skip"));
                }
                skip = true;
            } else if item.path().is_ident("default") {
                let Meta::NameValue(pair) = &item else {
                    return Err(Error::new_spanned(
                        item,
                        "expected default = a quoted expression",
                    ));
                };
                if let Expr::Lit(expr) = &pair.value
                    && let Lit::Str(s) = &expr.lit
                    && default.is_none()
                {
                    // Let rustc parse the parenthesized expression in its original context.
                    // Tokenization checks delimiters without requiring syn's full grammar.
                    let tokens = s.parse::<TokenStream>()?;
                    if tokens.is_empty() {
                        return Err(Error::new_spanned(
                            s,
                            "expected a nonempty default expression",
                        ));
                    }
                    default = Some(tokens);
                } else {
                    return Err(Error::new_spanned(
                        item,
                        "expected one quoted default expression",
                    ));
                }
            } else {
                wire = Some(item);
            }
        }
    }
    if skip && let Some(item) = wire {
        return Err(Error::new_spanned(
            item,
            "skip cannot be combined with wire attributes",
        ));
    }
    if !skip && default.is_some() {
        return Err(Error::new_spanned(field, "default requires skip"));
    }
    Ok(skip.then_some(default))
}

#[derive(Default)]
pub(super) struct Adapter {
    vector: Option<(bool, usize)>,
    frac_bits: Option<u8>,
    bits: Option<u8>,
    min: Option<f32>,
    max: Option<f32>,
}

impl Adapter {
    pub fn parse(&mut self, meta: &ParseNestedMeta<'_>) -> Result<bool> {
        let Some(key) = meta.path.get_ident() else {
            return Ok(false);
        };
        let duplicate = || meta.error(format!("duplicate {key}"));
        match key.to_string().as_str() {
            name @ ("dyadic_vec2" | "dyadic_vec3" | "fixed_vec2" | "fixed_vec3") => {
                if self.vector.is_some() {
                    return Err(meta.error("duplicate vector codec"));
                }
                self.vector = Some((
                    name.starts_with("dyadic"),
                    if name.ends_with('2') { 2 } else { 3 },
                ));
            }
            "bits" | "frac_bits" => {
                let slot = if key == "bits" {
                    &mut self.bits
                } else {
                    &mut self.frac_bits
                };
                if slot.is_some() {
                    return Err(duplicate());
                }
                *slot = Some(meta.value()?.parse::<LitInt>()?.base10_parse()?);
            }
            "min" | "max" => {
                let slot = if key == "min" {
                    &mut self.min
                } else {
                    &mut self.max
                };
                if slot.is_some() {
                    return Err(duplicate());
                }
                let input = meta.value()?;
                let negative = input.parse::<Option<Token![-]>>()?.is_some();
                let n: f32 = match input.parse::<Lit>()? {
                    Lit::Int(n) => n.base10_parse()?,
                    Lit::Float(n) => n.base10_parse()?,
                    _ => return Err(meta.error("expected a finite numeric literal")),
                };
                if !n.is_finite() || (n != 0.0 && n.abs() < 1e-20) {
                    return Err(meta.error("expected a canonical finite f32 bound"));
                }
                *slot = Some(if negative && n != 0.0 { -n } else { n });
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub fn finish(
        self,
        kind: Option<ParsedFieldKind>,
        ident: &Ident,
    ) -> Result<Option<ParsedFieldKind>> {
        let error = |msg: &str| Error::new_spanned(ident, msg);
        let fixed_params = self.min.is_some() || self.max.is_some() || self.bits.is_some();
        let Some((dyadic, len)) = self.vector else {
            if fixed_params || self.frac_bits.is_some() {
                return Err(error("vector parameters require a vector codec"));
            }
            return Ok(kind);
        };
        if kind.is_some() {
            return Err(error("duplicate field codec kind"));
        }
        if dyadic {
            let Some(frac_bits @ 0..=24) = self.frac_bits.filter(|_| !fixed_params) else {
                return Err(error("dyadic vectors require only frac_bits in 0..=24"));
            };
            Ok(Some(ParsedFieldKind::DyadicVec { len, frac_bits }))
        } else {
            let (Some(min), Some(max), Some(bits @ 1..=24), None) =
                (self.min, self.max, self.bits, self.frac_bits)
            else {
                return Err(error("fixed vectors require min, max and bits in 1..=24"));
            };
            if min >= max {
                return Err(error("fixed vectors require min < max"));
            }
            Ok(Some(ParsedFieldKind::FixedVec {
                len,
                min,
                max,
                bits,
            }))
        }
    }
}
