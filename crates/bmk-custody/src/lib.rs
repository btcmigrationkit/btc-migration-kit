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
//! The library opens no file: [`log`] reads a log through a reader its caller opened, up to the
//! one limit, and nothing else performs I/O. JSON rather than TOML: the kit already reads JSON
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
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

/// The first member an object of the JSON text `text` names twice, and the line of its second
/// writing, or `None` when every object names each of its members once. A JSON reader keeps the
/// last of the two, where a person reading the text from its top sees the first: the kit refuses
/// such a text (a policy, an approval, a plan, a report, a label). Names are compared once their
/// escapes are read (`"ab"` is `"ab"`). `text` must already have been read as JSON: this
/// only finds the names.
#[must_use]
pub fn member_written_twice(text: &str) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    // Each open object's names so far, or `None` for an array; and whether the next string is a name.
    let mut open: Vec<Option<std::collections::BTreeSet<String>>> = Vec::new();
    let mut is_name_next = false;
    let mut position = 0;
    while position < bytes.len() {
        match bytes[position] {
            b'{' => {
                open.push(Some(std::collections::BTreeSet::new()));
                is_name_next = true;
            }
            b'[' => {
                open.push(None);
                is_name_next = false;
            }
            b'}' | b']' => {
                open.pop();
                is_name_next = false;
            }
            b',' => is_name_next = matches!(open.last(), Some(Some(_))),
            b'"' => {
                let start = position;
                position = closing_quote(bytes, position);
                if is_name_next {
                    let name =
                        text.get(start..=position).and_then(|literal| serde_json::from_str::<String>(literal).ok());
                    if let (Some(name), Some(Some(names))) = (name, open.last_mut()) {
                        if !names.insert(name.clone()) {
                            let line = text[..start].matches('\n').count() + 1;
                            return Some((name, line));
                        }
                    }
                    is_name_next = false;
                }
            }
            _ => {}
        }
        position += 1;
    }
    None
}

/// The position of the quote that closes the JSON string opened at `opening`, past every escaped
/// character (a backslash and the byte after it); the end of `bytes` when it is not closed.
fn closing_quote(bytes: &[u8], opening: usize) -> usize {
    let mut position = opening + 1;
    while position < bytes.len() && bytes[position] != b'"' {
        let is_escape = bytes[position] == b'\\';
        if is_escape {
            position += 2;
        } else {
            position += 1;
        }
    }
    position
}

/// Why a clock that reads a time before 1970 is refused: the custodian's hours and the log's times
/// are Unix times, and reading such a clock as time 0 would check the hours of a Thursday at 00:00
/// and write a log line dated 1970.
pub const CLOCK_BEFORE_1970: &str =
    "the machine's clock reads a time before 1970-01-01: set the clock right and try again; nothing was done";

/// The Unix time of `time`, in whole seconds. Every program of the kit reads its clock through this.
///
/// # Errors
///
/// [`CLOCK_BEFORE_1970`] when `time` is before 1970-01-01: it is never read as time 0.
pub fn unix_time_of(time: std::time::SystemTime) -> Result<u64, String> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(since_epoch) => Ok(since_epoch.as_secs()),
        Err(_) => Err(CLOCK_BEFORE_1970.to_string()),
    }
}

/// The Unix time now, by this machine's clock ([`unix_time_of`]).
///
/// # Errors
///
/// [`CLOCK_BEFORE_1970`] when the clock reads a time before 1970-01-01.
pub fn unix_time_now() -> Result<u64, String> {
    unix_time_of(std::time::SystemTime::now())
}

/// The BIP 340 tagged hash `SHA256(SHA256(tag) || SHA256(tag) || data)`.
#[must_use]
pub fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut preimage = Vec::with_capacity(2 * tag_hash.len() + data.len());
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(data);
    sha256(&preimage)
}
