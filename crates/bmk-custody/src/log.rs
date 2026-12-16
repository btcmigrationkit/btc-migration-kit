//! The audit log: JSON lines, appended only.
//!
//! Each line is one JSON object with sorted members and no spaces:
//!
//! ```text
//! {"event":{...},"policy":"<64 hex>","prev":"<64 hex>","seq":0,"time":1797000000}
//! ```
//!
//! `seq` counts from 0; `time` is the Unix time the entry was written; `prev` is the SHA-256 of the
//! previous line's exact bytes (64 zeros for the first line); `policy` the digest of the policy in
//! force. The log's head is the SHA-256 of its last line. A checkpoint is an entry whose event is
//! `{"kind": "checkpoint", "key": "<x-only>", "signature": "<BIP 340>"}`, a signature by an approver
//! of `SHA256(T || T || prev)` with `T = SHA256("bmk/custody-log-checkpoint/1")`: the approver
//! vouches for everything before it.
//!
//! Verifying redoes the chain: a changed, removed, inserted or reordered line breaks it at the
//! first place it differs. Whoever holds the file can still rewrite it whole from some line on; a
//! checkpoint signed by someone else, or a head published elsewhere, is what shows that.

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{json, Map, Value};

use crate::policy::Approver;
use crate::{sha256, tagged_hash};

const CHECKPOINT_TAG: &[u8] = b"bmk/custody-log-checkpoint/1";
/// The `prev` of the first line.
pub const GENESIS: [u8; 32] = [0; 32];

/// The line of an entry: its JSON with sorted members and no spaces (no newline).
#[must_use]
pub fn line(seq: u64, time: u64, prev: &[u8; 32], policy: &[u8; 32], event: &Value) -> String {
    json!({
        "seq": seq,
        "time": time,
        "prev": prev.to_lower_hex_string(),
        "policy": policy.to_lower_hex_string(),
        "event": event,
    })
    .to_string()
}

/// The head of a log: the SHA-256 of its last line, or [`GENESIS`] when it is empty.
#[must_use]
pub fn head_of(text: &str) -> [u8; 32] {
    let last_line = text.lines().rfind(|line| !line.is_empty());
    match last_line {
        Some(line) => sha256(line.as_bytes()),
        None => GENESIS,
    }
}

/// The largest audit log any program of the kit reads, in bytes (64 MiB, some 200,000 entries): a
/// log above it is refused by every reader and writer alike, so that no program appends to a log
/// another one cannot read back.
pub const MAX_LOG_BYTES: u64 = 64 << 20;

/// The text of a log read from `reader`, at most `max_bytes` bytes of UTF-8 ([`MAX_LOG_BYTES`] for
/// the programs of the kit); the reader is never read past one byte more than that.
///
/// # Errors
///
/// A reader that fails, a log above `max_bytes` or one that is not UTF-8: the error says which,
/// never the text.
pub fn read_text_up_to(reader: impl std::io::Read, max_bytes: u64) -> Result<String, String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    let read = reader.take(max_bytes.saturating_add(1)).read_to_end(&mut bytes);
    if let Err(error) = read {
        return Err(format!("cannot read the log: {}", error.kind()));
    }
    let is_too_large = u64::try_from(bytes.len()).map_or(true, |length| length > max_bytes);
    if is_too_large {
        return Err(format!("the log is larger than {} MiB, the most the kit reads", max_bytes >> 20));
    }
    String::from_utf8(bytes).map_err(|_| "the log is not UTF-8 text".to_string())
}

/// Why a writer appends nothing to a log whose last line lost its line break: a line appended to it
/// would continue that last line, and the two entries, merged, would break the log for good.
pub const CUT_LOG: &str = "the log's last line is not complete: the log was cut or edited";

/// The next line to append to `text` (the log so far): its sequence number follows the last one,
/// its `prev` is the head. Refused when `text` does not end with a line break ([`CUT_LOG`]: every
/// writer of the kit appends the line, then a line break, to the text it read), after a line of the
/// largest sequence number, which none follows, and at a `time` before the last line's: the
/// machine's clock was set back (or the last line was written by a clock set ahead). [`verify`]
/// refuses a log whose times go back, so such a line would break the log for good; nothing is
/// written instead, and the writer says why. The time is never changed to hide it: a clock that goes
/// back is what the log must show, by refusing.
///
/// # Errors
///
/// The refusals above, in words for the person who runs the writer.
pub fn next_line(text: &str, time: u64, policy: &[u8; 32], event: &Value) -> Result<String, String> {
    let has_cut_last_line = !text.is_empty() && !text.ends_with('\n');
    if has_cut_last_line {
        return Err(CUT_LOG.to_string());
    }
    let last_line = text.lines().rfind(|line| !line.is_empty());
    let seq = match last_line {
        None => 0,
        Some(line) => seq_after(line, time)?,
    };
    Ok(line(seq, time, &head_of(text), policy, event))
}

/// The sequence number of the entry after the log's last line `last_line`, written at `time`.
fn seq_after(last_line: &str, time: u64) -> Result<u64, String> {
    let last_entry: Value =
        serde_json::from_str(last_line).map_err(|_| "the log's last line is not JSON".to_string())?;
    if let Some(last_time) = last_entry["time"].as_u64() {
        if time < last_time {
            return Err(format!(
                "the machine's clock reads {time}, before the time of the log's last line ({last_time}): the \
                 clock was set back, or that line was written by a clock set ahead. Nothing was written, since \
                 a line before the last would break the log; set the clock right and try again"
            ));
        }
    }
    let last_seq = last_entry["seq"].as_u64().ok_or("the log's last line has no seq")?;
    last_seq
        .checked_add(1)
        .ok_or_else(|| "the log's last line has no next seq: its seq is the largest there is".to_string())
}

/// The message a checkpoint signs: the tagged hash of the log's head before it.
#[must_use]
pub fn checkpoint_message(prev: &[u8; 32]) -> [u8; 32] {
    tagged_hash(CHECKPOINT_TAG, prev)
}

/// The event of a checkpoint of the log whose head is `prev`, signed with `secret`.
#[must_use]
pub fn checkpoint_event(prev: &[u8; 32], secret: &SecretKey) -> Value {
    let secp = Secp256k1::signing_only();
    let mut keypair = Keypair::from_secret_key(&secp, secret);
    let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(checkpoint_message(prev)), &keypair);
    let key = keypair.x_only_public_key().0;
    // The key pair holds a copy of the secret key: wiped before it is dropped.
    keypair.non_secure_erase();
    json!({
        "kind": "checkpoint",
        "key": key.serialize().to_lower_hex_string(),
        "signature": signature.serialize().to_lower_hex_string(),
    })
}

/// What verifying a log finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogReport {
    /// How many entries the log holds.
    pub entries: u64,
    /// The SHA-256 of the last line.
    pub head: [u8; 32],
    /// Checkpoints whose signature holds and whose key is an approver's: (seq, approver name).
    pub checkpoints: Vec<(u64, String)>,
    /// Where the policy in force changed: (seq, policy digest hex).
    pub policies: Vec<(u64, String)>,
    /// The problems, in order; empty when the log holds.
    pub problems: Vec<String>,
}

impl LogReport {
    /// Whether the log holds: no problem found.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// The members of every line, each one required: an entry has these five and no other.
const MEMBERS: [&str; 5] = ["event", "policy", "prev", "seq", "time"];

/// The chain as far as a log is verified: the head so far, the time and the policy of the last
/// entry.
struct Chain {
    prev: [u8; 32],
    last_time: u64,
    last_policy: String,
}

/// Verifies a log against the approvers who may sign its checkpoints, in time linear in its size.
#[must_use]
pub fn verify(text: &str, approvers: &[Approver]) -> LogReport {
    let mut report =
        LogReport { entries: 0, head: GENESIS, checkpoints: Vec::new(), policies: Vec::new(), problems: Vec::new() };
    let mut chain = Chain { prev: GENESIS, last_time: 0, last_policy: String::new() };
    // The piece after the last line break: empty when every line ends with one, as the kit writes.
    let last_piece = text.matches('\n').count();
    for (index, text_line) in text.split('\n').enumerate() {
        let line_number = index + 1;
        if text_line.is_empty() {
            if index != last_piece {
                report.problems.push(format!("line {line_number}: empty"));
            }
            continue;
        }
        // A line's index is its expected seq: a `usize` always fits in 64 bits on the targets of the kit.
        let seq = u64::try_from(index).unwrap_or(u64::MAX);
        if let Err(problem) = verify_entry(text_line, seq, approvers, &mut chain, &mut report) {
            report.problems.push(format!("line {line_number}: {problem}"));
            break;
        }
        chain.prev = sha256(text_line.as_bytes());
        report.entries += 1;
    }
    report.head = chain.prev;
    report
}

/// Holds one line of the log, expected to be entry `seq`, to the chain so far: the problem that
/// breaks the chain there (the verification stops at it), or the entry's policy and checkpoint added
/// to `report`. A checkpoint that does not hold is a problem of the report, after which the
/// verification goes on.
fn verify_entry(
    text_line: &str,
    seq: u64,
    approvers: &[Approver],
    chain: &mut Chain,
    report: &mut LogReport,
) -> Result<(), String> {
    let entry: Value = serde_json::from_str(text_line).map_err(|_| "not JSON".to_string())?;
    // Each member read by its name: a line that lacks one is named, never read as a default.
    let members: &Map<String, Value> = match entry.as_object() {
        Some(members) if members.len() == MEMBERS.len() && MEMBERS.iter().all(|name| members.contains_key(*name)) => {
            members
        }
        _ => return Err(format!("not an entry of five members ({})", MEMBERS.join(", "))),
    };
    // The line must be exactly the canonical form of its content: no member can be rewritten
    // in another spelling.
    if serde_json::to_string(&entry).ok().as_deref() != Some(text_line) {
        return Err("not in canonical form".to_string());
    }
    let seq_written = members.get("seq");
    if seq_written.and_then(Value::as_u64) != Some(seq) {
        return Err(format!("seq {seq_written:?}, expected {seq}"));
    }
    if members.get("prev").and_then(Value::as_str) != Some(chain.prev.to_lower_hex_string().as_str()) {
        return Err("its prev is not the SHA-256 of the line before it".to_string());
    }
    let time = members.get("time").and_then(Value::as_u64).ok_or("its time is not a Unix time")?;
    if time < chain.last_time {
        return Err("its time is before the previous entry's".to_string());
    }
    chain.last_time = time;
    let policy = members
        .get("policy")
        .and_then(Value::as_str)
        .filter(|digest| <[u8; 32]>::from_hex(digest).is_ok())
        .ok_or("its policy is not a SHA-256 digest")?;
    if policy != chain.last_policy {
        report.policies.push((seq, policy.to_string()));
        chain.last_policy = policy.to_string();
    }
    let event = members.get("event").filter(|event| event.is_object()).ok_or("its event is not an object")?;
    if event["kind"] == "checkpoint" {
        let line_number = seq.saturating_add(1);
        match checkpoint_signer(event, &chain.prev, approvers) {
            CheckpointSigner::Approver(name) => report.checkpoints.push((seq, name)),
            CheckpointSigner::SignatureDoesNotHold => {
                report.problems.push(format!("line {line_number}: a checkpoint whose signature does not hold"));
            }
            CheckpointSigner::NoApprover => {
                report.problems.push(format!("line {line_number}: a checkpoint by a key no approver holds"));
            }
        }
    }
    Ok(())
}

/// Who signed a checkpoint, as the policy's approvers know it.
enum CheckpointSigner {
    /// An approver, by name, whose signature holds.
    Approver(String),
    /// An approver's key, but a signature that does not hold.
    SignatureDoesNotHold,
    /// A key no approver holds, or no key at all.
    NoApprover,
}

/// The signer of the checkpoint `event`, over the head `prev` of the log before it.
fn checkpoint_signer(event: &Value, prev: &[u8; 32], approvers: &[Approver]) -> CheckpointSigner {
    let key = <[u8; 32]>::from_hex(event["key"].as_str().unwrap_or_default())
        .ok()
        .and_then(|key_bytes| XOnlyPublicKey::from_slice(&key_bytes).ok());
    let signature = <[u8; 64]>::from_hex(event["signature"].as_str().unwrap_or_default())
        .ok()
        .and_then(|signature_bytes| schnorr::Signature::from_slice(&signature_bytes).ok());
    let holds = match (key, signature) {
        (Some(key), Some(signature)) => Secp256k1::verification_only()
            .verify_schnorr(&signature, &Message::from_digest(checkpoint_message(prev)), &key)
            .is_ok(),
        _ => false,
    };
    let approver = key.and_then(|key| approvers.iter().find(|approver| approver.key == key));
    match approver {
        Some(approver) if holds => CheckpointSigner::Approver(approver.name.clone()),
        Some(_) => CheckpointSigner::SignatureDoesNotHold,
        None => CheckpointSigner::NoApprover,
    }
}
