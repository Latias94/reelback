//! Strict JSON reader for benchmark reports. Reject ambiguous keys and limit nesting.
use std::{collections::BTreeMap, fs, path::Path};

type Result<T> = std::result::Result<T, &'static str>;

enum Value {
    Object(BTreeMap<String, Value>),
    Array(Vec<Value>),
    Text(String),
    Number(f64),
    Literal,
}

struct Reader<'a>(&'a str);

impl Reader<'_> {
    fn take(&mut self, prefix: &str) -> bool {
        if let Some(rest) = self.0.strip_prefix(prefix) {
            self.0 = rest;
            true
        } else {
            false
        }
    }
    fn space(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\n', '\r']);
    }
    fn next(&mut self) -> Result<char> {
        let ch = self.0.chars().next().ok_or("unexpected end of JSON")?;
        self.0 = &self.0[ch.len_utf8()..];
        Ok(ch)
    }
    fn hex(&mut self) -> Result<u32> {
        let mut n = 0;
        for _ in 0..4 {
            n = n * 16 + self.next()?.to_digit(16).ok_or("invalid Unicode escape")?;
        }
        Ok(n)
    }
    fn string(&mut self) -> Result<String> {
        if !self.take("\"") {
            return Err("expected JSON string");
        }
        let mut out = String::new();
        loop {
            out.push(match self.next()? {
                '"' => return Ok(out),
                '\\' => match self.next()? {
                    c @ ('"' | '/' | '\\') => c,
                    'b' => '\x08',
                    't' => '\t',
                    'n' => '\n',
                    'f' => '\x0c',
                    'r' => '\r',
                    'u' => {
                        let mut code = self.hex()?;
                        if (0xd800..=0xdbff).contains(&code) && self.take("\\u") {
                            let low = self.hex()?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return Err("invalid surrogate");
                            }
                            code = 0x10000 + ((code - 0xd800) << 10) + low - 0xdc00;
                        }
                        char::from_u32(code).ok_or("invalid Unicode")?
                    }
                    _ => return Err("invalid escape"),
                },
                c if c < ' ' => return Err("unescaped control character"),
                c => c,
            });
        }
    }
    fn digits(&mut self) -> Result<()> {
        let start = self.0;
        self.0 = start.trim_start_matches(|c: char| c.is_ascii_digit());
        if start == self.0 {
            return Err("expected digits");
        }
        Ok(())
    }
    fn number(&mut self) -> Result<Value> {
        let start = self.0;
        self.take("-");
        if !self.take("0") {
            self.digits()?;
        }
        if self.take(".") {
            self.digits()?;
        }
        if self.take("e") || self.take("E") {
            if !self.take("+") {
                self.take("-");
            }
            self.digits()?;
        }
        let n: f64 = start[..start.len() - self.0.len()]
            .parse()
            .map_err(|_| "bad number")?;
        if !n.is_finite() || n.is_sign_negative() {
            return Err("invalid benchmark number");
        }
        Ok(Value::Number(n))
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > 64 {
            return Err("JSON nesting limit");
        }
        self.space();
        if self.take("{") {
            let mut map = BTreeMap::new();
            self.space();
            if !self.take("}") {
                loop {
                    self.space();
                    let key = self.string()?;
                    self.space();
                    if !self.take(":") {
                        return Err("expected colon");
                    }
                    if map.insert(key, self.value(depth + 1)?).is_some() {
                        return Err("duplicate field");
                    }
                    self.space();
                    if self.take("}") {
                        break;
                    }
                    if !self.take(",") {
                        return Err("expected comma");
                    }
                }
            }
            Ok(Value::Object(map))
        } else if self.take("[") {
            let mut values = Vec::new();
            self.space();
            if !self.take("]") {
                loop {
                    values.push(self.value(depth + 1)?);
                    self.space();
                    if self.take("]") {
                        break;
                    }
                    if !self.take(",") {
                        return Err("expected comma");
                    }
                }
            }
            Ok(Value::Array(values))
        } else if self.0.starts_with('"') {
            self.string().map(Value::Text)
        } else if self.take("true") || self.take("false") || self.take("null") {
            Ok(Value::Literal)
        } else {
            self.number()
        }
    }
}

pub(super) fn parse(raw: &str) -> Result<BTreeMap<String, f64>> {
    let mut reader = Reader(raw);
    let Value::Object(mut root) = reader.value(0)? else {
        return Err("expected report object");
    };
    reader.space();
    if !reader.0.is_empty() {
        return Err("trailing JSON");
    }
    let Some(Value::Array(rows)) = root.remove("benchmarks") else {
        return Err("missing benchmarks");
    };
    let mut map = BTreeMap::new();
    for row in rows {
        let Value::Object(mut record) = row else {
            return Err("expected benchmark object");
        };
        let Some(Value::Text(name)) = record.remove("name") else {
            return Err("missing benchmark name");
        };
        let Some(Value::Number(p50)) = record.remove("p50_ns") else {
            return Err("missing p50_ns");
        };
        if name.trim().is_empty() || p50 <= 0.0 {
            return Err("empty name or nonpositive p50_ns");
        }
        if map.insert(name, p50).is_some() {
            return Err("duplicate benchmark name");
        }
    }
    if map.is_empty() {
        return Err("empty benchmark report");
    }
    Ok(map)
}

pub(super) fn read(path: &Path, out: Option<&Path>) -> Result<BTreeMap<String, f64>> {
    let base = path.canonicalize().map_err(|_| "cannot resolve baseline")?;
    if let Some(dest) = out
        && dest
            .try_exists()
            .map_err(|_| "cannot inspect output path")?
        && dest.canonicalize().map_err(|_| "cannot resolve output")? == base
    {
        return Err("baseline and output paths must differ");
    }
    parse(&fs::read_to_string(base).map_err(|_| "cannot read baseline")?)
}

pub(super) fn coverage(
    current: &BTreeMap<String, f64>,
    baseline: &BTreeMap<String, f64>,
) -> Result<()> {
    let matched = current.keys().filter(|k| baseline.contains_key(*k)).count();
    println!(
        "Coverage: {matched} matched, {} current, {} required",
        current.len(),
        baseline.len()
    );
    if matched == 0 || matched != current.len() || matched != baseline.len() {
        return Err("incomplete benchmark coverage");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_and_pretty() {
        let compact = parse(r#"{"benchmarks":[{"name":"a","p50_ns":1}]}"#).unwrap();
        let pretty = parse(
            r#"{
            "benchmarks": [ { "p50_ns": 1e+0,
                "name": "\u0061", "more": [true, false, null] } ]
        }"#,
        )
        .unwrap();
        assert_eq!(compact, pretty);
        coverage(&compact, &pretty).unwrap();
    }
    #[test]
    fn reject_incomplete_coverage() {
        let a = BTreeMap::from([("a".into(), 1.0)]);
        let mut b = BTreeMap::from([("b".into(), 1.0)]);
        assert!(coverage(&a, &b).is_err());
        b.extend(a.clone());
        assert!(coverage(&a, &b).is_err());
        assert!(coverage(&b, &a).is_err());
    }
    #[test]
    fn reject_duplicates_and_invalid_metrics() {
        assert!(
            parse(r#"{"benchmarks":[{"name":"a","p50_ns":1},{"name":"a","p50_ns":2}]}"#).is_err()
        );
        for n in [
            "-1", "NaN", "Infinity", "1e999", "0", "01", "1.", "null", "1,",
        ] {
            assert!(
                parse(&format!(
                    r#"{{"benchmarks":[{{"name":"a","p50_ns":{n}}}]}}"#
                ))
                .is_err()
            );
        }
    }
    #[test]
    fn reject_same_path_before_parsing() {
        let path = Path::new("Cargo.toml");
        assert_eq!(
            read(path, Some(path)).unwrap_err(),
            "baseline and output paths must differ"
        );
    }
}
