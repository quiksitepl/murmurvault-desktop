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
/// Known limits: serde_json's scratch buffer for strings with escapes is not
/// zeroed, and unknown top-level keys are dropped. An edit reads the record
/// with [`parse_doc`] instead, which keeps them and never repairs.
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

/// A record as an edit reads it, to write it back: a soft payload
/// (`{name, type, fields}`) or a top meta (`{name, type}`, no `fields`),
/// plus every other top-level key exactly as it was, so an edit made here
/// never drops data a newer web client added. Those keys keep their raw
/// JSON text, wiped on drop like the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordDoc {
    pub name: SecretString,
    pub kind: String,
    /// `None` for a top meta.
    pub fields: Option<Fields>,
    extra: Vec<(String, SecretString)>,
}

impl RecordDoc {
    /// A new record with no other keys.
    pub fn new(name: SecretString, kind: String, fields: Option<Fields>) -> Self {
        Self {
            name,
            kind,
            fields,
            extra: Vec::new(),
        }
    }

    /// The top-level keys this client doesn't know, in their order.
    pub fn extra_keys(&self) -> impl Iterator<Item = &str> {
        self.extra.iter().map(|(k, _)| k.as_str())
    }
}

impl Serialize for RecordDoc {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeMap};
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("type", &self.kind)?;
        if let Some(fields) = &self.fields {
            map.serialize_entry("fields", fields)?;
        }
        for (key, raw) in &self.extra {
            // Borrowed: the text is written as it is, never copied.
            let raw: &serde_json::value::RawValue = serde_json::from_str(raw.expose()).map_err(S::Error::custom)?;
            map.serialize_entry(key, raw)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for RecordDoc {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, Visitor};

        struct Doc;

        impl<'de> Visitor<'de> for Doc {
            type Value = RecordDoc;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a record object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<RecordDoc, A::Error> {
                let (mut name, mut kind, mut fields) = (None, None, None);
                let mut extra: Vec<(String, SecretString)> = Vec::new();
                // JSON.parse keeps the last of two equal keys; refusing them
                // is safer than guessing which one an edit should keep.
                while let Some(key) = map.next_key::<String>()? {
                    let duplicate = match key.as_str() {
                        "name" => name.replace(map.next_value::<SecretString>()?).is_some(),
                        "type" => kind.replace(map.next_value::<String>()?).is_some(),
                        "fields" => fields.replace(map.next_value::<Fields>()?).is_some(),
                        _ => {
                            let raw: Box<serde_json::value::RawValue> = map.next_value()?;
                            let text = SecretString::new(String::from(Box::<str>::from(raw)));
                            let seen = extra.iter().any(|(k, _)| *k == key);
                            extra.push((key, text));
                            seen
                        }
                    };
                    if duplicate {
                        return Err(A::Error::custom("duplicate key"));
                    }
                }
                Ok(RecordDoc {
                    name: name.ok_or_else(|| A::Error::missing_field("name"))?,
                    kind: kind.ok_or_else(|| A::Error::missing_field("type"))?,
                    fields,
                    extra,
                })
            }
        }

        d.deserialize_map(Doc)
    }
}

/// Parses a decrypted record for an edit. Unlike [`parse`] it never
/// repairs: a record holding a lone surrogate (which the display shows as
/// U+FFFD) fails with [`CryptoError::Record`], so an edit can't write the
/// lossy copy back.
pub fn parse_doc(plaintext: &SecretBytes) -> Result<RecordDoc> {
    serde_json::from_slice(strip_bom(plaintext.expose())).map_err(|_| CryptoError::Record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(json: &[u8]) -> Result<RecordDoc> {
        parse_doc(&SecretBytes::new(json.to_vec()))
    }

    #[test]
    fn a_doc_keeps_unknown_keys_and_writes_them_back() {
        let json =
            br#"{"name":"n","later":{"a":[1,"\u00e9"]},"type":"login","fields":{"password":"p","extra":"x"},"z":null}"#;
        let mut record = doc(json).unwrap();
        assert_eq!(record.extra_keys().collect::<Vec<_>>(), ["later", "z"]);
        record.name = SecretString::new("renamed".into());
        let written: serde_json::Value = serde_json::from_slice(&to_json(&record).unwrap()).unwrap();
        assert_eq!(
            written,
            serde_json::json!({
                "name": "renamed", "type": "login", "fields": {"password": "p", "extra": "x"},
                "later": {"a": [1, "é"]}, "z": null
            })
        );
        // Top meta: no `fields` in, none out.
        let meta = doc(br#"{"name":"n","type":"login"}"#).unwrap();
        assert!(meta.fields.is_none());
        assert_eq!(&to_json(&meta).unwrap()[..], br#"{"name":"n","type":"login"}"#);
    }

    #[test]
    fn a_doc_is_never_repaired_or_guessed() {
        // A lone surrogate the display would show as U+FFFD.
        assert_eq!(
            doc(br#"{"name":"x\ud800","type":"login","fields":{}}"#).unwrap_err(),
            CryptoError::Record
        );
        assert_eq!(
            doc(br#"{"name":"n","type":"login","fields":{"p":"\udfff"}}"#).unwrap_err(),
            CryptoError::Record
        );
        // Duplicate keys, known or not.
        assert!(doc(br#"{"name":"a","name":"b","type":"login"}"#).is_err());
        assert!(doc(br#"{"name":"a","type":"login","x":1,"x":2}"#).is_err());
        // Missing name or type; non-string field values.
        assert!(doc(br#"{"type":"login"}"#).is_err());
        assert!(doc(br#"{"name":"a"}"#).is_err());
        assert!(doc(br#"{"name":"a","type":"login","fields":{"p":1}}"#).is_err());
        // A BOM is still skipped, like TextDecoder.
        let mut json = UTF8_BOM.to_vec();
        json.extend_from_slice(br#"{"name":"n","type":"secure_note","fields":{"body":"b"}}"#);
        assert_eq!(doc(&json).unwrap().name.expose(), "n");
    }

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
