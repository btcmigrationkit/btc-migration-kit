//! Coldcard's multisig setup file (Settings, Multisig Wallets, export; also what Sparrow and other
//! coordinators write for it): the wallet itself, where Coldcard's generic export only gives the
//! device's own cosigner key for each multisig path (its `bip45`, `bip48_1` and `bip48_2` sections
//! hold a descriptor template, `sortedmulti(M,<this key>,...)`).
//!
//! ```text
//! # Coldcard Multisig setup file (created on 73C5DA0A)
//! #
//! Name: Vault
//! Policy: 2 of 3
//! Format: P2WSH
//!
//! Derivation: m/48'/0'/0'/2'
//!
//! 73C5DA0A: xpub6E...
//! 0F056943: xpub6F...
//! ```
//!
//! Read as Coldcard reads it (firmware `multisig.py`, `from_simple_text`): `#` starts a comment
//! (unless a digit follows it), labels are case-insensitive, `Policy` accepts `2 of 3`, `2/3`,
//! `2,3`; `Format` is `p2sh` (the default), `p2wsh`, `p2sh-p2wsh` or its old alias `p2wsh-p2sh`;
//! a `Derivation` line applies to the keys that follow it; each key line is the cosigner's master
//! fingerprint (8 hex digits), a colon, and its extended public key.
//!
//! The file becomes one descriptor, `sortedmulti` (BIP 67, as Coldcard signs) with both chains
//! (`/<0;1>/*`) and each key's origin. What the file states is checked: 1 <= M <= N <= 15; N keys;
//! no key twice; each key's depth is the length of its derivation; a BIP 48 path names the script
//! type of the format (`1'` for P2SH-P2WSH, `2'` for P2WSH), and a P2SH wallet takes no BIP 48
//! path. A key without its fingerprint, or before any `Derivation` line, is refused: the origin is
//! part of what a signer checks. Error messages are fixed texts naming the line, never its values.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::Network;

use crate::descriptors::{parse_descriptor, ParsedDescriptor};
use crate::secrets::{contains_private_key, contains_recovery_phrase, Secret};
use crate::xpub::{origin_contradiction, parse_extended_key};
use crate::InputError;

/// Most keys in a Coldcard multisig wallet (and in a P2SH `CHECKMULTISIG` script of compressed
/// keys that fits 520 bytes).
pub const MAX_SIGNERS: usize = 15;

/// The script type of a multisig wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MultisigFormat {
    /// `sh(sortedmulti(...))` (BIP 45 paths).
    P2sh,
    /// `sh(wsh(sortedmulti(...)))` (BIP 48 script type 1).
    P2shP2wsh,
    /// `wsh(sortedmulti(...))` (BIP 48 script type 2).
    P2wsh,
}

impl MultisigFormat {
    /// The format a `Format:` value names, as Coldcard spells them.
    pub fn from_label(label: &str) -> Option<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "p2sh" => Some(MultisigFormat::P2sh),
            "p2wsh" => Some(MultisigFormat::P2wsh),
            "p2sh-p2wsh" | "p2wsh-p2sh" => Some(MultisigFormat::P2shP2wsh),
            _ => None,
        }
    }

    /// The BIP 48 script type of the format, if BIP 48 defines one.
    pub fn bip48_script_type(self) -> Option<u32> {
        match self {
            MultisigFormat::P2shP2wsh => Some(1),
            MultisigFormat::P2wsh => Some(2),
            MultisigFormat::P2sh => None,
        }
    }

    /// The descriptor around `inner` (a `sortedmulti(...)` expression).
    pub fn wrap(self, inner: &str) -> String {
        match self {
            MultisigFormat::P2sh => format!("sh({inner})"),
            MultisigFormat::P2shP2wsh => format!("sh(wsh({inner}))"),
            MultisigFormat::P2wsh => format!("wsh({inner})"),
        }
    }
}

/// One cosigner of a multisig wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cosigner {
    /// Its master key fingerprint.
    pub xfp: Fingerprint,
    /// The derivation from that master key to `xpub`.
    pub deriv: DerivationPath,
    /// Its extended public key at `deriv`.
    pub xpub: Xpub,
}

/// A parsed multisig setup file.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ColdcardMultisig {
    /// The wallet's name, if the file gives one.
    pub name: Option<String>,
    /// Signatures required.
    pub m: usize,
    /// Keys in the wallet.
    pub n: usize,
    /// Script type.
    pub format: MultisigFormat,
    /// The keys, in the file's order.
    pub cosigners: Vec<Cosigner>,
    /// The wallet as a descriptor.
    pub descriptor: ParsedDescriptor,
    /// The descriptor's text, without checksum.
    pub descriptor_text: String,
}

/// Hexadecimal digits of a master key fingerprint (4 bytes, BIP 32).
const FINGERPRINT_DIGITS: usize = 8;

fn is_xfp_label(label: &str) -> bool {
    label.len() == FINGERPRINT_DIGITS && label.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The line without its comment: `#` at the start drops the line; elsewhere it cuts the line,
/// unless a digit follows it.
fn strip_comment(line: &str) -> Option<&str> {
    match line.find('#') {
        Some(0) => None,
        Some(hash) if !line[hash + 1..].starts_with(|character: char| character.is_ascii_digit()) => {
            Some(&line[..hash])
        }
        _ => Some(line),
    }
}

/// Whether `text` looks like a Coldcard multisig setup file: a `Policy:` line and at least one key
/// line labelled by a fingerprint.
pub fn is_coldcard_multisig(text: &str) -> bool {
    let mut policy = false;
    let mut key = false;
    for line in text.lines().filter_map(strip_comment) {
        if let Some((label, _)) = line.trim().split_once(':') {
            let label = label.trim();
            policy |= label.eq_ignore_ascii_case("policy");
            key |= is_xfp_label(label);
        }
    }
    policy && key
}

/// `M` and `N` of a `Policy:` value (`2 of 3`, `2/3`, `2,3`, `2 3`).
fn parse_policy(value: &str) -> Option<(usize, usize)> {
    let mut numbers = value.split(|character: char| !character.is_ascii_digit()).filter(|digits| !digits.is_empty());
    let required = numbers.next()?.parse().ok()?;
    let keys = numbers.next()?.parse().ok()?;
    if numbers.next().is_some() {
        return None;
    }
    Some((required, keys))
}

/// The path written with `h` for hardened steps, without the leading `m`: `48h/0h/0h/2h`.
fn origin_path(path: &DerivationPath) -> String {
    path.into_iter()
        .map(|step| match step {
            ChildNumber::Hardened { index } => format!("{index}h"),
            ChildNumber::Normal { index } => format!("{index}"),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The position of the script type step in a BIP 48 path, `m/48'/coin'/account'/script_type'`.
pub(crate) const BIP48_SCRIPT_TYPE_STEP: usize = 3;

/// Checks a key's derivation against the wallet's format (BIP 48 script type, BIP 45 for P2SH).
fn check_path_format(path: &DerivationPath, format: MultisigFormat, at: &str) -> Result<(), InputError> {
    let steps: Vec<ChildNumber> = path.into_iter().copied().collect();
    if steps.first() != Some(&ChildNumber::Hardened { index: 48 }) {
        return Ok(());
    }
    let stated = match steps.get(BIP48_SCRIPT_TYPE_STEP) {
        Some(ChildNumber::Hardened { index }) => *index,
        _ => return Err(InputError::new(at, "a BIP 48 path needs a hardened script type as its fourth step")),
    };
    match format.bip48_script_type() {
        Some(script_type) if script_type == stated => Ok(()),
        Some(_) => Err(InputError::new(at, "its BIP 48 script type does not match the file's Format")),
        None => Err(InputError::new(at, "a P2SH wallet takes no BIP 48 path (BIP 48 defines P2SH-P2WSH and P2WSH)")),
    }
}

/// What the lines of a setup file say, before the wallet they describe is checked.
#[derive(Default)]
struct SetupLines {
    name: Option<String>,
    /// `M` and `N` of its `Policy:` line.
    policy: Option<(usize, usize)>,
    /// Its `Format:`; P2SH when the file names none, as Coldcard reads it.
    format: Option<MultisigFormat>,
    /// The last `Derivation:` line read: the origin of the key lines after it.
    deriv: Option<DerivationPath>,
    cosigners: Vec<Cosigner>,
}

/// Parses a Coldcard multisig setup file for `network`.
///
/// # Errors
///
/// An [`InputError`] naming the line or the key at fault: a secret in the file, a line that does
/// not read, a key whose origin the file contradicts, or a wallet its policy and format refuse.
pub fn parse_coldcard_multisig(text: &str, network: Network, label: &str) -> Result<ColdcardMultisig, InputError> {
    refuse_secrets(text, label)?;
    let lines = read_setup_lines(text, network, label)?;
    let (required_signatures, key_count) = lines.policy.ok_or_else(|| InputError::new(label, "no Policy line"))?;
    let format = lines.format.unwrap_or(MultisigFormat::P2sh);
    check_cosigners(&lines.cosigners, key_count, format, label)?;
    let keys: Vec<String> = lines.cosigners.iter().map(key_expression).collect();
    let descriptor_text = format.wrap(&format!("sortedmulti({required_signatures},{})", keys.join(",")));
    let descriptor = parse_descriptor(&descriptor_text, network, label)?;
    // `m` and `n` are the public field names of the wallet, as a multisig policy writes them (M of N).
    Ok(ColdcardMultisig {
        name: lines.name,
        m: required_signatures,
        n: key_count,
        format,
        cosigners: lines.cosigners,
        descriptor,
        descriptor_text,
    })
}

/// Refuses a file that holds a private key, or what looks like a recovery phrase on any line that is
/// not a comment, or over several of them: the file stands where a descriptor is expected.
fn refuse_secrets(text: &str, label: &str) -> Result<(), InputError> {
    if contains_private_key(text) {
        return Err(InputError::new(label, Secret::PrivateKey.refusal()));
    }
    let content: Vec<&str> = text.lines().filter_map(strip_comment).collect();
    if contains_recovery_phrase(&content.join("\n")) {
        return Err(InputError::new(label, Secret::RecoveryPhrase.refusal()));
    }
    Ok(())
}

/// Reads every line of a setup file: its name, policy, format, derivations and keys.
fn read_setup_lines(text: &str, network: Network, label: &str) -> Result<SetupLines, InputError> {
    let mut lines = SetupLines::default();
    for (line_index, raw) in text.lines().enumerate() {
        let at = format!("{label}, line {}", line_index + 1);
        let Some(line) = strip_comment(raw) else { continue };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            if line.contains("pub") {
                return Err(InputError::new(&at, "a key without its master fingerprint; write it as XFP: key"));
            }
            continue;
        };
        read_setup_line(&mut lines, key.trim(), value.trim(), network, &at)?;
    }
    Ok(lines)
}

/// Reads one `key: value` line of a setup file into `lines`; a line it does not know is passed over.
fn read_setup_line(
    lines: &mut SetupLines,
    key: &str,
    value: &str,
    network: Network,
    at: &str,
) -> Result<(), InputError> {
    match key.to_ascii_lowercase().as_str() {
        "name" => lines.name = Some(value.to_string()),
        "policy" => {
            let policy = read_policy(value, at)?;
            if lines.policy.replace(policy).is_some() {
                return Err(InputError::new(at, "a second Policy line"));
            }
        }
        "format" => {
            let format = MultisigFormat::from_label(value)
                .ok_or_else(|| InputError::new(at, "Format is not p2sh, p2wsh or p2sh-p2wsh"))?;
            lines.format = Some(format);
        }
        "derivation" => {
            let path =
                DerivationPath::from_str(value).map_err(|_| InputError::new(at, "Derivation is not a BIP 32 path"))?;
            lines.deriv = Some(path);
        }
        xfp_label if is_xfp_label(xfp_label) => {
            let cosigner = read_key_line(xfp_label, value, lines.deriv.as_ref(), network, at)?;
            lines.cosigners.push(cosigner);
        }
        _ => {}
    }
    Ok(())
}

/// `M` and `N` of a `Policy:` line, within 1 <= M <= N <= [`MAX_SIGNERS`].
fn read_policy(value: &str, at: &str) -> Result<(usize, usize), InputError> {
    let (required, keys) = parse_policy(value).ok_or_else(|| InputError::new(at, "Policy is not \"M of N\""))?;
    if !(1 <= required && required <= keys && keys <= MAX_SIGNERS) {
        return Err(InputError::new(at, "Policy needs 1 <= M <= N <= 15"));
    }
    Ok((required, keys))
}

/// One `XFP: key` line, its origin the master fingerprint and the last `Derivation:` line read.
fn read_key_line(
    xfp_label: &str,
    value: &str,
    deriv: Option<&DerivationPath>,
    network: Network,
    at: &str,
) -> Result<Cosigner, InputError> {
    let xfp = Fingerprint::from_str(xfp_label).map_err(|_| InputError::new(at, "not a fingerprint"))?;
    let path =
        deriv.cloned().ok_or_else(|| InputError::new(at, "a key before any Derivation line: its origin is unknown"))?;
    let parsed = parse_extended_key(value, network, at)?;
    if parsed.origin.is_some() {
        return Err(InputError::new(at, "a key line takes the key alone, its origin comes from the file"));
    }
    // A Derivation line starts at the master the fingerprint names: as many steps as the key's depth.
    if usize::from(parsed.xpub.depth) != path.len() {
        return Err(InputError::new(at, "the key's depth is not the length of its Derivation"));
    }
    if let Some(problem) = origin_contradiction(&parsed.xpub, xfp, &path) {
        return Err(InputError::new(at, problem));
    }
    Ok(Cosigner { xfp, deriv: path, xpub: parsed.xpub })
}

/// Checks the keys against the policy's `N` and the format: each key once, each path of the format.
fn check_cosigners(
    cosigners: &[Cosigner],
    key_count: usize,
    format: MultisigFormat,
    label: &str,
) -> Result<(), InputError> {
    if cosigners.len() != key_count {
        return Err(InputError::new(label, "the number of keys is not the N of its Policy"));
    }
    let mut seen = BTreeSet::new();
    for (key_index, cosigner) in cosigners.iter().enumerate() {
        let at = format!("{label}, key {}", key_index + 1);
        if !seen.insert(cosigner.xpub.encode()) {
            return Err(InputError::new(&at, "the same key twice"));
        }
        check_path_format(&cosigner.deriv, format, &at)?;
    }
    Ok(())
}

/// A cosigner's key expression in the wallet's descriptor: `[xfp/path]xpub/<0;1>/*`.
fn key_expression(cosigner: &Cosigner) -> String {
    let path = origin_path(&cosigner.deriv);
    let origin = if path.is_empty() { cosigner.xfp.to_string() } else { format!("{}/{path}", cosigner.xfp) };
    format!("[{origin}]{}/<0;1>/*", cosigner.xpub)
}
