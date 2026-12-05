//! Decrypted JSON records. Field values and names are secrets; they live in
//! zeroizing strings. Key order is not part of the contract.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keys::SecretBytes;
use crate::{CryptoError, Result};

/// A string that is zeroed on drop and never printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// A secret's fields (`SecretFields` on the web): `value`, `username`,
/// `password`, `url`, `codes`, `body`, `notes`, ...
pub type Fields = BTreeMap<String, SecretString>;

/// Private soft payload / team soft payload: `{name, type, fields}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftRecord {
    pub name: SecretString,
    #[serde(rename = "type")]
    pub kind: String,
    pub fields: Fields,
}

/// Top meta (private and team): `{name, type}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopMeta {
    pub name: SecretString,
    #[serde(rename = "type")]
    pub kind: String,
}

const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

/// The web decodes plaintext with `TextDecoder`, which drops a leading BOM.
pub(crate) fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes)
}

/// Parses a decrypted UTF-8 JSON payload. The plaintext buffer is zeroed when
/// the caller drops it.
///
/// Accepts what the web's `JSON.parse(TextDecoder.decode(bytes))` accepts: a
/// leading BOM is skipped, and a lone UTF-16 surrogate escape (which
/// `JSON.stringify` emits for a lone surrogate) becomes U+FFFD, because a
/// Rust `String` cannot hold it. Display and copy are lossy for such a value;
/// M3 must not write it back unedited.
///
/// Known limits (M1): serde_json's scratch buffer for strings with escapes is
/// not zeroed, and unknown top-level keys are dropped (M3 must preserve them
/// before editing).
pub fn parse<T: DeserializeOwned>(plaintext: &SecretBytes) -> Result<T> {
    let json = strip_bom(plaintext.expose());
    match serde_json::from_slice(json) {
        Ok(value) => Ok(value),
        Err(_) => {
            let repaired = replace_lone_surrogates(json);
            serde_json::from_slice(&repaired).map_err(|_| CryptoError::Record)
        }
    }
}

fn hex4(bytes: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(bytes.get(..4)?).ok()?;
    u16::from_str_radix(text, 16).ok()
}

/// Rewrites `\uD800`–`\uDFFF` escapes that are not part of a valid
/// surrogate pair to `�`, in string VALUES only. Object keys are left
/// alone (and still fail to parse) so two distinct keys can never collapse
/// into one and silently drop a field.
fn replace_lone_surrogates(json: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(json.len()));
    let mut i = 0;
    while i < json.len() {
        if json[i] != b'"' {
            out.push(json[i]);
            i += 1;
            continue;
        }
        // A string starts at `i`. Build its repaired form, then decide.
        let start = i;
        let mut repaired = Zeroizing::new(vec![b'"']);
        i += 1;
        let mut closed = false;
        while i < json.len() {
            match json[i] {
                b'"' => {
                    repaired.push(b'"');
                    i += 1;
                    closed = true;
                    break;
                }
                b'\\' if json.get(i + 1) == Some(&b'u') => match hex4(&json[i + 2..]) {
                    Some(0xD800..=0xDBFF) => {
                        let low = (json.get(i + 6) == Some(&b'\\') && json.get(i + 7) == Some(&b'u'))
                            .then(|| hex4(&json[i + 8..]))
                            .flatten();
                        if matches!(low, Some(0xDC00..=0xDFFF)) {
                            repaired.extend_from_slice(&json[i..i + 12]);
                            i += 12;
                        } else {
                            repaired.extend_from_slice(b"\\uFFFD");
                            i += 6;
                        }
                    }
                    Some(0xDC00..=0xDFFF) => {
                        repaired.extend_from_slice(b"\\uFFFD");
                        i += 6;
                    }
                    _ => {
                        let end = (i + 6).min(json.len());
                        repaired.extend_from_slice(&json[i..end]);
                        i = end;
                    }
                },
                b'\\' => {
                    let end = (i + 2).min(json.len());
                    repaired.extend_from_slice(&json[i..end]);
                    i = end;
                }
                b => {
                    repaired.push(b);
                    i += 1;
                }
            }
        }
        let is_key = closed
            && json[i..]
                .iter()
                .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
                .is_some_and(|b| *b == b':');
        if is_key || !closed {
            out.extend_from_slice(&json[start..i]);
        } else {
            out.extend_from_slice(&repaired);
        }
    }
    out
}

/// A `Write` sink that never frees plaintext unwiped: when it must grow it
/// copies into a new zeroizing buffer and the old one is wiped on drop.
struct ZeroizingWriter(Zeroizing<Vec<u8>>);

impl std::io::Write for ZeroizingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let needed = self.0.len() + data.len();
        if needed > self.0.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity(needed.max(self.0.capacity() * 2)));
            bigger.extend_from_slice(&self.0);
            self.0 = bigger;
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialises a record to the UTF-8 JSON bytes that get encrypted. Every
/// intermediate buffer is wiped, including on error.
pub fn to_json<T: Serialize>(record: &T) -> Result<Zeroizing<Vec<u8>>> {
    let mut writer = ZeroizingWriter(Zeroizing::new(Vec::with_capacity(512)));
    serde_json::to_writer(&mut writer, record).map_err(|_| CryptoError::Record)?;
    Ok(writer.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(json: &[u8]) -> Result<SoftRecord> {
        parse(&SecretBytes::new(json.to_vec()))
    }

    #[test]
    fn leading_bom_is_ignored_like_text_decoder() {
        let mut json = UTF8_BOM.to_vec();
        json.extend_from_slice(br#"{"name":"n","type":"api_key","fields":{"value":"v"}}"#);
        assert_eq!(parse_str(&json).unwrap().fields["value"].expose(), "v");
    }

    #[test]
    fn lone_surrogates_become_replacement_characters() {
        // JSON.stringify("a\uD800b") === '"a\\ud800b"'
        let json =
            br#"{"name":"x\ud800y","type":"login","fields":{"password":"\udfff","ok":"\ud83d\udd10","esc":"\\ud800"}}"#;
        let record = parse_str(json).unwrap();
        assert_eq!(record.name.expose(), "x\u{FFFD}y");
        assert_eq!(record.fields["password"].expose(), "\u{FFFD}");
        assert_eq!(record.fields["ok"].expose(), "🔐");
        // An escaped backslash followed by "ud800" is literal text, untouched.
        assert_eq!(record.fields["esc"].expose(), "\\ud800");
    }

    #[test]
    fn lone_surrogates_in_keys_are_not_repaired_so_fields_cannot_collapse() {
        let json = br#"{"name":"n","type":"login","fields":{"\ud800":"a","\ud801" : "b"}}"#;
        assert_eq!(parse_str(json).unwrap_err(), CryptoError::Record);
        // Truncated input never panics.
        for cut in [
            br#"{"name":"\ud8"#.as_slice(),
            br#"{"name":"\"#,
            br#"{"name":"x\ud800"#,
            br"\",
        ] {
            assert_eq!(parse_str(cut).unwrap_err(), CryptoError::Record);
        }
    }

    #[test]
    fn to_json_round_trips_and_grows() {
        let mut fields = Fields::new();
        fields.insert("password".into(), SecretString::new("ż".repeat(2000)));
        let record = SoftRecord {
            name: SecretString::new("n".into()),
            kind: "login".into(),
            fields,
        };
        let json = to_json(&record).unwrap();
        assert!(json.len() > 512);
        assert_eq!(parse_str(&json).unwrap(), record);
    }
}
