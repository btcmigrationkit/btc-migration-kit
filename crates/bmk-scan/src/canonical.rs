//! Canonical JSON for the report digest: object keys sorted by their UTF-8
//! bytes, no whitespace, strings escaped as `serde_json` does, integers written
//! in full. For the value types a report holds (strings, unsigned integers,
//! booleans, null, arrays and objects, with ASCII member names) this matches
//! RFC 8785 as long as every integer is at most 2^53; RFC 8785 writes numbers as
//! ECMAScript does, which rounds a larger integer, where this form keeps every
//! digit. The amounts of a report stay below 2^53 (21 million bitcoin is about
//! 2^51 satoshis); only a count copied from a facts document can exceed it.

use bitcoin::hex::DisplayHex;
use serde_json::Value;

/// A JSON string with the escapes `serde_json` writes (those of RFC 8785).
fn write_string(canonical: &mut String, text: &str) {
    canonical.push('"');
    for character in text.chars() {
        match character {
            '"' => canonical.push_str("\\\""),
            '\\' => canonical.push_str("\\\\"),
            '\u{08}' => canonical.push_str("\\b"),
            '\u{0c}' => canonical.push_str("\\f"),
            '\n' => canonical.push_str("\\n"),
            '\r' => canonical.push_str("\\r"),
            '\t' => canonical.push_str("\\t"),
            control if u32::from(control) < 0x20 => {
                let escape = format!("\\u{:04x}", u32::from(control));
                canonical.push_str(&escape);
            }
            other => canonical.push(other),
        }
    }
    canonical.push('"');
}

fn write_value(canonical: &mut String, value: &Value) {
    match value {
        Value::Null => canonical.push_str("null"),
        Value::Bool(flag) => canonical.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => canonical.push_str(&number.to_string()),
        Value::String(text) => write_string(canonical, text),
        Value::Array(items) => {
            canonical.push('[');
            for (position, item) in items.iter().enumerate() {
                if position > 0 {
                    canonical.push(',');
                }
                write_value(canonical, item);
            }
            canonical.push(']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<(&String, &Value)> = members.iter().collect();
            sorted.sort_by(|(first, _), (second, _)| first.as_bytes().cmp(second.as_bytes()));
            canonical.push('{');
            for (position, (name, member)) in sorted.into_iter().enumerate() {
                if position > 0 {
                    canonical.push(',');
                }
                write_string(canonical, name);
                canonical.push(':');
                write_value(canonical, member);
            }
            canonical.push('}');
        }
    }
}

/// The canonical form of `value`.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    let mut canonical = String::new();
    write_value(&mut canonical, value);
    canonical
}

/// The digest of a report: SHA-256 of the canonical form of the report with its
/// `digest` member removed, written `sha256:<hex>`.
#[must_use]
pub fn report_digest(report: &Value) -> String {
    let mut without_digest = report.clone();
    if let Value::Object(members) = &mut without_digest {
        members.remove("digest");
    }
    let hash = bmk_core::hashes::sha256(canonical_json(&without_digest).as_bytes());
    format!("sha256:{}", hash.to_lower_hex_string())
}
