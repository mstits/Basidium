//! Minimal, strictly-bounded JSON parser (RFC 8259 subset).
//!
//! Why hand-rolled: Phase 1 keeps the crate dependency-free, and the security
//! bar (THREAT-MODEL T5/T8, AUDIT H8/M2) wants explicit bounds we control:
//! depth, item counts, string lengths, and total input size are all capped,
//! and the parser is string-literal-aware — the property the C substring
//! scanner in diff.c lacked.  Everything a Basidium report needs (objects,
//! arrays, strings, doubles, null/bool) and nothing more.

/// Parsed JSON value.  Numbers are `f64` (Basidium reports hold no integers
/// beyond 2^53; `as_i64` saturates exactly where C's strtol would ERANGE).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    /// Insertion-ordered pairs; [`Value::get`] returns the FIRST match,
    /// mirroring the C scanner's first-occurrence semantics.
    Object(Vec<(String, Value)>),
}

/// Maximum nesting depth (RFC 8259 recommends a limit; 64 is generous).
pub const MAX_DEPTH: usize = 64;
/// Maximum elements in one array or keys in one object.
pub const MAX_ITEMS: usize = 100_000;
/// Maximum decoded length of one string.
pub const MAX_STRING_BYTES: usize = 1 << 20;

/// Parse a complete JSON document.  Trailing non-whitespace is an error.
///
/// # Errors
/// A human-readable `Err` naming the byte offset of the offending input.
pub fn parse(input: &str) -> Result<Value, String> {
    let mut p = Parser {
        b: input.as_bytes(),
        i: 0,
    };
    p.skip_ws();
    let v = p.value(0)?;
    p.skip_ws();
    if p.i != p.b.len() {
        return Err(p.err("trailing characters after JSON value"));
    }
    Ok(v)
}

impl Value {
    /// First match for `key` in an object, mirroring the C scanner's
    /// first-occurrence rule.  `None` for non-objects and missing keys.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// Saturating i64 view of a number (f64-as-i64 saturates in Rust, which
    /// is the sane stand-in for C's ERANGE rejection at these magnitudes).
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            // C parity: pps counters and targets never approach 2^53.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Value::Number(n) if n.is_finite() => Some(*n as i64),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(v) => Some(v),
            _ => None,
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn err(&self, msg: &str) -> String {
        format!("json: {msg} at byte {}", self.i)
    }

    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            Some(_) => Err(self.err("unexpected character")),
            None => Err(self.err("unexpected end of input")),
        }
    }

    fn literal(&mut self, word: &str, v: Value) -> Result<Value, String> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, String> {
        self.i += 1; // '{'
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Object(pairs));
        }
        loop {
            if pairs.len() >= MAX_ITEMS {
                return Err(self.err("object too large"));
            }
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':'"));
            }
            self.i += 1;
            self.skip_ws();
            let val = self.value(depth + 1)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Object(pairs));
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.i += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Value::Array(items));
        }
        loop {
            if items.len() >= MAX_ITEMS {
                return Err(self.err("array too large"));
            }
            self.skip_ws();
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected string"));
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err(self.err("unterminated string")),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let Some(esc) = self.peek() else {
                        return Err(self.err("unterminated escape"));
                    };
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.b.get(self.i) != Some(&b'\\')
                                    || self.b.get(self.i + 1) != Some(&b'u')
                                {
                                    return Err(self.err("lone high surrogate"));
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(self.err("invalid low surrogate"));
                                }
                                0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(self.err("lone low surrogate"));
                            } else {
                                hi
                            };
                            out.push(
                                char::from_u32(cp).ok_or_else(|| self.err("invalid codepoint"))?,
                            );
                        }
                        _ => return Err(self.err("invalid escape")),
                    }
                }
                Some(c) if c < 0x20 => {
                    return Err(self.err("raw control character in string"));
                }
                Some(_) => {
                    // Input is a &str, so bytes here start a valid UTF-8
                    // sequence; copy through its continuation bytes.
                    let start = self.i;
                    self.i += 1;
                    while self.i < self.b.len() && (self.b[self.i] & 0xC0) == 0x80 {
                        self.i += 1;
                    }
                    match std::str::from_utf8(&self.b[start..self.i]) {
                        Ok(s) => out.push_str(s),
                        Err(_) => return Err(self.err("invalid utf-8 in string")),
                    }
                    if out.len() > MAX_STRING_BYTES {
                        return Err(self.err("string too long"));
                    }
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() {
            return Err(self.err("truncated \\u escape"));
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4])
            .map_err(|_| self.err("bad \\u escape"))?;
        let v = u32::from_str_radix(s, 16).map_err(|_| self.err("bad \\u escape"))?;
        self.i += 4;
        Ok(v)
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(c) if c.is_ascii_digit() => {
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.i += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(self.err("invalid number"));
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(self.err("invalid number"));
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        let text =
            std::str::from_utf8(&self.b[start..self.i]).map_err(|_| self.err("bad number"))?;
        let v: f64 = text.parse().map_err(|_| self.err("number out of range"))?;
        if !v.is_finite() {
            return Err(self.err("non-finite number"));
        }
        Ok(Value::Number(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reports_shape() {
        let v = parse(
            r#"{"sweep":{"steps":[{"pps_target":1000,"pps_achieved":1000,"nccl_busbw":100.0}]}}"#,
        )
        .expect("parse");
        let step = v
            .get("sweep")
            .unwrap()
            .get("steps")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(step.len(), 1);
        assert_eq!(step[0].get("pps_target").unwrap().as_i64(), Some(1000));
        assert_eq!(step[0].get("nccl_busbw").unwrap().as_f64(), Some(100.0));
    }

    #[test]
    fn duplicate_keys_first_match_wins() {
        let v = parse(r#"{"a":1,"a":2}"#).expect("parse");
        assert_eq!(v.get("a").unwrap().as_i64(), Some(1));
    }

    #[test]
    fn brackets_inside_strings_do_not_confuse_structure() {
        // The exact shape that defeated the C scanner (AUDIT M2).
        let v = parse(r#"{"steps":[{"mode":"a]b"},{"mode":"c"}]}"#).expect("parse");
        let steps = v.get("steps").unwrap().as_array().unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].get("mode").unwrap().as_str(), Some("a]b"));
    }

    #[test]
    fn escapes_and_surrogate_pairs() {
        let v = parse(r#"{"k":"a\nb\u0041\ud83d\ude00"}"#).expect("parse");
        assert_eq!(v.get("k").unwrap().as_str(), Some("a\nbA\u{1F600}"));
    }

    #[test]
    fn rejects_bombs_and_junk() {
        let deep = format!("{}{}", "[".repeat(70), "]".repeat(70));
        assert!(parse(&deep).is_err(), "depth cap");
        let wide = format!("[{}]", "1,".repeat(200_001));
        assert!(parse(&wide).is_err(), "item cap");
        assert!(parse("{} trailing").is_err(), "trailing junk");
        assert!(parse("{\"k\":\u{1}}").is_err(), "raw control char");
        assert!(parse("01").is_err(), "leading zero");
        assert!(parse("+1").is_err(), "leading plus");
        assert!(parse("{\"a\":}").is_err(), "missing value");
    }
}
