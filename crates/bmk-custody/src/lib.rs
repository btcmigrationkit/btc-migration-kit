//! The custodian mode of the migration kit.
//!
//! * [`policy`]: the custodian's rules in a JSON file (`custody-policy/1`): network, limits per
//!   transaction and per batch, fee rate and fee caps, the hours a plan may run, the destinations
//!   allowed, and the approvers with their quorums. The file counts only once a quorum of its own
//!   approvers has signed its SHA-256.
//! * [`approval`]: BIP 340 signatures by approvers over a policy or a plan, with domain separation,
//!   and the quorum check.
//! * [`engine`]: a plan held to a policy, check by check, at a given time.
//! * [`log`]: an append-only log of JSON lines, each carrying the SHA-256 of the line before it
//!   and the digest of the policy in force, with checkpoints signed by approvers; its verification
//!   redoes the chain. The word is "alteration detectable", not "unalterable": whoever holds the
//!   file can rewrite it whole, and only the checkpoints signed by others, or a head published
//!   elsewhere, show it.
//! * [`export`]: one batch for reporting, as JSON and CSV, exposure before and after, tied to
//!   the head of the log.
//! * [`key`]: an approver's secret key, read from the text of its file and wiped from memory when
//!   dropped, with every copy the kit makes of it.
//!
//! The library performs no I/O. JSON rather than TOML: the kit already reads JSON
//! with one parser, and a policy file is not worth a second one in a tool meant to be audited.

#![forbid(unsafe_code)]

pub mod approval;
pub mod engine;
pub mod export;
pub mod key;
pub mod log;
pub mod policy;

use bitcoin::hashes::{sha256, Hash};

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

/// The first member an object of the JSON text `text` names twice, and the line of its second
/// writing, or `None` when every object names each of its members once. A JSON reader keeps the
/// last of the two, where a person reading the text from its top sees the first: the kit refuses
/// such a text (a policy, an approval, a plan, a report, a label). Names are compared once their
/// escapes are read (`"ab"` is `"ab"`). `text` must already have been read as JSON: this
/// only finds the names.
pub fn member_written_twice(text: &str) -> Option<(String, usize)> {
    let b = text.as_bytes();
    // Each open object's names so far, or `None` for an array; and whether the next string is a name.
    let mut open: Vec<Option<std::collections::BTreeSet<String>>> = Vec::new();
    let mut name_next = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' => {
                open.push(Some(std::collections::BTreeSet::new()));
                name_next = true;
            }
            b'[' => {
                open.push(None);
                name_next = false;
            }
            b'}' | b']' => {
                open.pop();
                name_next = false;
            }
            b',' => name_next = matches!(open.last(), Some(Some(_))),
            b'"' => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                if name_next {
                    let name = text.get(start..=i).and_then(|literal| serde_json::from_str::<String>(literal).ok());
                    if let (Some(name), Some(Some(names))) = (name, open.last_mut()) {
                        if !names.insert(name.clone()) {
                            return Some((name, text[..start].matches('\n').count() + 1));
                        }
                    }
                    name_next = false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The BIP 340 tagged hash `SHA256(SHA256(tag) || SHA256(tag) || data)`.
pub fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let t = sha256(tag);
    let mut buf = Vec::with_capacity(64 + data.len());
    buf.extend_from_slice(&t);
    buf.extend_from_slice(&t);
    buf.extend_from_slice(data);
    sha256(&buf)
}
