//! Address lists: one address per line; blank lines and lines starting with
//! `#` are skipped; an address may be followed by a `# comment`.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network, ScriptBuf};

use crate::secrets::{
    contains_private_key, contains_recovery_phrase, is_hex_key, lines_hold_recovery_phrase, Secret, HEX_KEY_REFUSAL,
};
use crate::InputError;

/// Longest address accepted, in characters.
pub const MAX_ADDRESS_LEN: usize = 100;

/// One address of a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressEntry {
    /// Line number, from 1.
    pub line: usize,
    /// The address as written.
    pub address: String,
    /// Its `scriptPubKey`.
    pub script_pubkey: ScriptBuf,
}

/// The part of a line before its `# comment`, if any (a `#` at the start of
/// the line or after a space or tab).
fn before_comment(line: &str) -> &str {
    let starts_a_comment =
        |&(at, character): &(usize, char)| character == '#' && (at == 0 || line[..at].ends_with([' ', '\t']));
    match line.char_indices().find(starts_a_comment) {
        Some((comment_start, _)) => &line[..comment_start],
        None => line,
    }
}

/// A line without the white space around it, nor a byte order mark (U+FEFF),
/// which a text saved as "UTF-8 with BOM" starts with, and which a list made
/// of several such files holds at the start of a line.
fn trimmed(line: &str) -> &str {
    line.trim_matches(|character: char| character.is_whitespace() || character == '\u{feff}')
}

/// Parses an address list for `network`. Duplicates are kept once, at their
/// first line.
///
/// A line holding private key material is refused, comment lines included; a
/// line whose content before its comment looks like a recovery phrase, or is
/// 64 hexadecimal digits (the form of a private key written in hexadecimal),
/// is refused too, and so is a list whose lines, before their comments, hold a
/// phrase written across them (one word per line, numbered or not): the whole
/// list, before any line is read. Comments are never parsed nor repeated. A
/// byte order mark is read as white space. Private key material is looked
/// for in the whole list before any line is read, so that a key written
/// across lines (an extended private key or a BIP 38 key cut by a line break)
/// is named too: at its line when one line holds it.
pub fn parse_address_list(text: &str, network: Network, label: &str) -> Result<Vec<AddressEntry>, InputError> {
    let content = text.lines().map(trimmed).filter(|line| !line.starts_with('#')).map(before_comment);
    if lines_hold_recovery_phrase(content) {
        return Err(InputError::new(label, Secret::RecoveryPhrase.refusal()));
    }
    if contains_private_key(text) {
        let input = match text.lines().position(|line| contains_private_key(trimmed(line))) {
            Some(line_index) => format!("{label}, line {}", line_index + 1),
            None => label.to_string(),
        };
        return Err(InputError::new(input, Secret::PrivateKey.refusal()));
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (line_index, raw) in text.lines().enumerate() {
        let line_no = line_index + 1;
        let at = || format!("{label}, line {line_no}");
        let line = trimmed(raw);
        if contains_private_key(line) {
            return Err(InputError::new(at(), Secret::PrivateKey.refusal()));
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if contains_recovery_phrase(before_comment(line)) {
            return Err(InputError::new(at(), Secret::RecoveryPhrase.refusal()));
        }
        if is_hex_key(before_comment(line)) {
            return Err(InputError::new(at(), HEX_KEY_REFUSAL));
        }
        let mut tokens = line.split_whitespace();
        let token = tokens.next().unwrap_or_default();
        if let Some(rest) = tokens.next() {
            if !rest.starts_with('#') {
                return Err(InputError::new(at(), "expected one address, optionally followed by a # comment"));
            }
        }
        if token.len() > MAX_ADDRESS_LEN {
            return Err(InputError::new(at(), "too long to be an address"));
        }
        let unchecked = Address::<NetworkUnchecked>::from_str(token)
            .map_err(|_| InputError::new(at(), "not a valid Bitcoin address"))?;
        let address =
            unchecked.require_network(network).map_err(|_| InputError::new(at(), "an address for another network"))?;
        let script_pubkey = address.script_pubkey();
        if seen.insert(script_pubkey.clone()) {
            out.push(AddressEntry { line: line_no, address: token.to_string(), script_pubkey });
        }
    }
    if out.is_empty() {
        return Err(InputError::new(label, "contains no address"));
    }
    Ok(out)
}
