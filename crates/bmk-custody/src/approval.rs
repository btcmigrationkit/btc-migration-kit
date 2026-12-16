//! Approvals: BIP 340 signatures by an approver over a policy or a plan.
//!
//! The message signed is the tagged hash `SHA256(T || T || kind || digest)` with
//! `T = SHA256("bmk/custody-approval/1")`, `kind` one byte (`0x01` a policy, `0x02` a plan) and
//! `digest` the 32 bytes of the document's digest (a policy's: the SHA-256 of its file; a plan's:
//! its `digest` member, the SHA-256 of its canonical JSON). An approval of a policy never counts
//! for a plan of the same digest, nor the reverse. Signatures are made without auxiliary
//! randomness (BIP 340 allows it): the same approver, document and key give the same signature.
//!
//! An approvals file holds one JSON object per line:
//! `{"kind": "plan", "digest": "<64 hex>", "key": "<64 hex>", "signature": "<128 hex>"}`.

use std::collections::BTreeSet;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{json, Value};

use crate::policy::Approver;
use crate::tagged_hash;

const TAG: &[u8] = b"bmk/custody-approval/1";
/// The byte of the message signed that says a policy is approved.
const POLICY_KIND_BYTE: u8 = 1;
/// The byte of the message signed that says a plan is approved.
const PLAN_KIND_BYTE: u8 = 2;
/// The members of an approval, each required, no other taken.
const APPROVAL_MEMBERS: [&str; 4] = ["kind", "digest", "key", "signature"];

/// What an approval is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A policy, by the SHA-256 of its file.
    Policy([u8; 32]),
    /// A plan, by its digest.
    Plan([u8; 32]),
}

impl Subject {
    /// The subject's kind as an approvals file names it, its byte in the message signed, and its
    /// digest.
    fn kind(&self) -> (&'static str, u8, &[u8; 32]) {
        match self {
            Subject::Policy(digest) => ("policy", POLICY_KIND_BYTE, digest),
            Subject::Plan(digest) => ("plan", PLAN_KIND_BYTE, digest),
        }
    }
}

/// The 32 bytes an approval signs.
#[must_use]
pub fn message(subject: &Subject) -> [u8; 32] {
    let (_, kind, digest) = subject.kind();
    let mut data = Vec::with_capacity(1 + digest.len());
    data.push(kind);
    data.extend_from_slice(digest);
    tagged_hash(TAG, &data)
}

/// One approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    /// The policy or the plan approved.
    pub subject: Subject,
    /// The approver's x-only key (BIP 340).
    pub key: XOnlyPublicKey,
    /// The BIP 340 signature over [`message`] of the subject.
    pub signature: [u8; 64],
}

impl Approval {
    /// Signs `subject` with `secret`.
    #[must_use]
    pub fn sign(subject: Subject, secret: &SecretKey) -> Approval {
        let secp = Secp256k1::signing_only();
        let mut keypair = Keypair::from_secret_key(&secp, secret);
        let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(message(&subject)), &keypair).serialize();
        let key = keypair.x_only_public_key().0;
        // The key pair holds a copy of the secret key: wiped before it is dropped.
        keypair.non_secure_erase();
        Approval { subject, key, signature }
    }

    /// Whether the signature holds.
    #[must_use]
    pub fn holds(&self) -> bool {
        let Ok(signature) = schnorr::Signature::from_slice(&self.signature) else { return false };
        Secp256k1::verification_only()
            .verify_schnorr(&signature, &Message::from_digest(message(&self.subject)), &self.key)
            .is_ok()
    }

    /// The line of an approvals file.
    #[must_use]
    pub fn to_line(&self) -> String {
        let (kind, _, digest) = self.subject.kind();
        json!({
            "kind": kind,
            "digest": digest.to_lower_hex_string(),
            "key": self.key.serialize().to_lower_hex_string(),
            "signature": self.signature.to_lower_hex_string(),
        })
        .to_string()
    }

    /// Reads a line of an approvals file.
    ///
    /// # Errors
    ///
    /// The refusal, in words: what was refused and why, never the secret or the path it was given.
    pub fn from_line(line: &str) -> Result<Approval, String> {
        let value: Value = serde_json::from_str(line).map_err(|_| "an approval is not JSON".to_string())?;
        // A member written twice is read with its last value, where a person sees the first.
        if crate::member_written_twice(line).is_some() {
            return Err("an approval names one of its members twice".to_string());
        }
        let members = value.as_object().ok_or("an approval is not an object")?;
        // Each member is named: a misspelt one (`sig` for `signature`) is refused as such, never
        // read as a missing one.
        let has_other_members = members.len() != APPROVAL_MEMBERS.len()
            || members.keys().any(|name| !APPROVAL_MEMBERS.contains(&name.as_str()));
        if has_other_members {
            return Err("an approval has members other than kind, digest, key and signature".to_string());
        }
        let text_of = |name: &str| members.get(name).and_then(Value::as_str).unwrap_or_default();
        let digest =
            <[u8; 32]>::from_hex(text_of("digest")).map_err(|_| "an approval's digest is not 32 bytes of hex")?;
        let subject = match text_of("kind") {
            "policy" => Subject::Policy(digest),
            "plan" => Subject::Plan(digest),
            _ => return Err("an approval's kind is neither policy nor plan".to_string()),
        };
        let key = <[u8; 32]>::from_hex(text_of("key"))
            .ok()
            .and_then(|key_bytes| XOnlyPublicKey::from_slice(&key_bytes).ok())
            .ok_or("an approval's key is not an x-only public key")?;
        let signature =
            <[u8; 64]>::from_hex(text_of("signature")).map_err(|_| "an approval's signature is not 64 bytes of hex")?;
        Ok(Approval { subject, key, signature })
    }
}

/// Reads an approvals file: one approval per non-empty line.
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn parse_file(text: &str) -> Result<Vec<Approval>, String> {
    let mut approvals = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let approval =
            Approval::from_line(trimmed).map_err(|refusal| format!("approvals, line {}: {refusal}", index + 1))?;
        approvals.push(approval);
    }
    Ok(approvals)
}

/// What a set of approvals gives for one subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quorum {
    /// The approvers whose valid signature counts, each once, in the policy's order.
    pub approved_by: Vec<String>,
    /// Signatures for this subject that do not hold.
    pub invalid: usize,
    /// Valid signatures by keys the policy does not list.
    pub unknown_keys: usize,
    /// How many approvers the policy requires for this subject.
    pub needed: usize,
}

impl Quorum {
    /// Whether enough approvers signed.
    #[must_use]
    pub fn met(&self) -> bool {
        self.approved_by.len() >= self.needed
    }
}

/// Counts the approvers of `subject` among `approvals`. Approvals of another subject are not
/// looked at; an approver counts once however many times they signed.
#[must_use]
pub fn quorum(subject: &Subject, approvals: &[Approval], approvers: &[Approver], needed: usize) -> Quorum {
    let mut signed = BTreeSet::new();
    let mut invalid = 0;
    let mut unknown_keys = 0;
    for approval in approvals.iter().filter(|approval| approval.subject == *subject) {
        let is_approvers_key = approvers.iter().any(|approver| approver.key == approval.key);
        if !approval.holds() {
            invalid += 1;
        } else if is_approvers_key {
            signed.insert(approval.key.serialize());
        } else {
            unknown_keys += 1;
        }
    }
    let approved_by = approvers
        .iter()
        .filter(|approver| signed.contains(&approver.key.serialize()))
        .map(|approver| approver.name.clone())
        .collect();
    Quorum { approved_by, invalid, unknown_keys, needed }
}
