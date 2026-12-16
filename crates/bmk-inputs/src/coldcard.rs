//! Coldcard's "generic JSON" wallet export (Advanced/Tools, Export Wallet, Generic JSON),
//! as the firmware writes it (`export.py`, `generate_generic_export`): one object with the master
//! fingerprint `xfp`, and one section per account type. Each section has its `deriv` path, its
//! extended public key `xpub` (BIP 32 form; `_pub` holds the SLIP-132 form), the fingerprint `xfp`
//! of that key (the section's own node, not the master), and a `desc`.
//!
//! Single-key sections, `bip44` (P2PKH), `bip49` (P2SH-P2WPKH), `bip84` (P2WPKH), and `bip86`
//! (P2TR) where present, become a descriptor with both chains (`/<0;1>/*`) and the key origin
//! `[xfp/deriv]`. What the section states is checked: the `deriv` is a hardened account path of its
//! purpose; the section's `xfp` is its key's fingerprint; its `desc`, when given, is the
//! descriptor built here; its `first` receive address, when given, is the descriptor's address at
//! index 0. Any disagreement refuses the export.
//!
//! Multisig sections, `bip45` (P2SH), `bip48_1` (P2SH-P2WSH) and `bip48_2` (P2WSH), give the
//! device's own cosigner key and a template, `sortedmulti(M,<this key>,...)`: they cannot become a
//! wallet alone. Each is read and checked the same way (fingerprint, depth, BIP 48 script type,
//! the template naming this key at this path), and kept as a [`CosignerSection`]: a Coldcard
//! multisig setup file given with it ([`crate::coldcard_multisig`]) supplies the wallet, and its
//! key for this device must be this one ([`crate::descriptors::resolve_cosigner_sections`]).
//! Error messages are fixed texts naming the section, never its values.

use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::{Address, Network};
use serde_json::Value;

use crate::coldcard_multisig::{MultisigFormat, BIP48_SCRIPT_TYPE_STEP};
use crate::descriptors::{parse_descriptor, Deriver, ParsedDescriptor};
use crate::secrets::{contains_private_key, contains_recovery_phrase, Secret};
use crate::xpub::{origin_contradiction, parse_extended_key};
use crate::InputError;

/// The single-key sections read, with their descriptor template and BIP 44 purpose.
const SECTIONS: [(&str, &str, &str, u32); 4] = [
    ("bip44", "pkh(", ")", 44),
    ("bip49", "sh(wpkh(", "))", 49),
    ("bip84", "wpkh(", ")", 84),
    ("bip86", "tr(", ")", 86),
];

/// The index of the address a section's `first` names: the first of its receive chain.
const FIRST_RECEIVE_INDEX: u32 = 0;

/// The multisig sections, with their format and purpose (45 or 48).
const MULTISIG_SECTIONS: [(&str, MultisigFormat, u32); 3] = [
    ("bip45", MultisigFormat::P2sh, 45),
    ("bip48_1", MultisigFormat::P2shP2wsh, 48),
    ("bip48_2", MultisigFormat::P2wsh, 48),
];

/// The device's own key for a multisig path: one cosigner of a wallet the export does not describe.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CosignerSection {
    /// The section's name (`bip48_2`, ...).
    pub name: &'static str,
    /// The wallet format the section is for.
    pub format: MultisigFormat,
    /// The device's master fingerprint (the export's `xfp`).
    pub master: Fingerprint,
    /// The path from the master key.
    pub deriv: DerivationPath,
    /// The key at that path.
    pub xpub: Xpub,
}

/// A parsed export.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ColdcardExport {
    /// The master key fingerprint.
    pub xfp: Fingerprint,
    /// One descriptor per single-key section read, with the section's name.
    pub descriptors: Vec<(&'static str, ParsedDescriptor)>,
    /// The multisig sections, read and checked: the device's cosigner keys.
    pub cosigners: Vec<CosignerSection>,
}

impl ColdcardExport {
    /// The names of the multisig sections.
    pub fn cosigner_names(&self) -> Vec<String> {
        self.cosigners.iter().map(|cosigner| cosigner.name.to_string()).collect()
    }
}

/// Whether `text` looks like a Coldcard generic export (a JSON object with `xfp` and a `bip84`,
/// `bip44` or `bip49` section), so that callers can tell it from `listdescriptors` output.
pub fn is_coldcard_export(text: &str) -> bool {
    serde_json::from_str::<Value>(text).ok().is_some_and(|export| {
        let has_single_key_section = ["bip84", "bip44", "bip49"].iter().any(|name| export.get(name).is_some());
        export.get("xfp").is_some() && has_single_key_section
    })
}

/// A descriptor as Coldcard writes it, reduced for comparison: no checksum, lowercase, `h` for
/// hardened steps.
fn normalized(desc: &str) -> String {
    desc.split('#').next().unwrap_or_default().trim().to_ascii_lowercase().replace('\'', "h")
}

/// The section's path, checked: hardened steps only, starting with `purpose`.
fn section_path(section: &Value, purpose: u32, at: &str) -> Result<(String, DerivationPath), InputError> {
    let deriv = section.get("deriv").and_then(Value::as_str).ok_or_else(|| InputError::new(at, "no \"deriv\" path"))?;
    let path = DerivationPath::from_str(deriv).map_err(|_| InputError::new(at, "\"deriv\" is not a BIP 32 path"))?;
    let steps: Vec<_> = path.into_iter().collect();
    let starts_with_purpose = steps.first() == Some(&&ChildNumber::Hardened { index: purpose });
    if !starts_with_purpose || steps.iter().any(|step| step.is_normal()) {
        return Err(InputError::new(at, "\"deriv\" is not a hardened account path of this section's purpose"));
    }
    Ok((deriv.trim_start_matches("m/").replace('\'', "h"), path))
}

/// The section's key, checked against its depth, its origin (the export's master fingerprint and
/// the section's path) and its stated fingerprint.
fn section_key(
    section: &Value,
    master: Fingerprint,
    path: &DerivationPath,
    network: Network,
    at: &str,
) -> Result<Xpub, InputError> {
    let key_text = section.get("xpub").and_then(Value::as_str).ok_or_else(|| InputError::new(at, "no \"xpub\""))?;
    let key: Xpub = parse_extended_key(key_text, network, at)?.xpub;
    // A Coldcard path starts at the master: it has as many steps as the key's depth.
    if usize::from(key.depth) != path.len() {
        return Err(InputError::new(at, "its key's depth is not the length of its \"deriv\""));
    }
    if let Some(problem) = origin_contradiction(&key, master, path) {
        return Err(InputError::new(at, problem));
    }
    // The firmware writes the fingerprint of the section's own key (its node), not the master's.
    if let Some(stated) = section.get("xfp").and_then(Value::as_str) {
        if !stated.eq_ignore_ascii_case(&key.fingerprint().to_string()) {
            return Err(InputError::new(at, "its \"xfp\" is not the fingerprint of its \"xpub\""));
        }
    }
    Ok(key)
}

/// Whether a text of `value`, a member's name or a string at any depth, looks like a recovery phrase.
fn holds_phrase(value: &Value) -> bool {
    match value {
        Value::String(text) => contains_recovery_phrase(text),
        Value::Array(items) => items.iter().any(holds_phrase),
        Value::Object(members) => {
            members.iter().any(|(name, member)| contains_recovery_phrase(name) || holds_phrase(member))
        }
        _ => false,
    }
}

/// Parses a Coldcard generic JSON export for `network`.
pub fn parse_coldcard_export(text: &str, network: Network, label: &str) -> Result<ColdcardExport, InputError> {
    if contains_private_key(text) {
        return Err(InputError::new(label, Secret::PrivateKey.refusal()));
    }
    let export: Value = serde_json::from_str(text).map_err(|error| {
        InputError::new(label, format!("not valid JSON (line {}, column {})", error.line(), error.column()))
    })?;
    // The export stands where a descriptor is expected: what looks like a recovery phrase in any of
    // its texts, members it does not read included, is refused before its sections are read.
    if holds_phrase(&export) {
        return Err(InputError::new(label, Secret::RecoveryPhrase.refusal()));
    }
    let xfp_text = export
        .get("xfp")
        .and_then(Value::as_str)
        .ok_or_else(|| InputError::new(label, "no \"xfp\" master fingerprint"))?;
    let xfp = Fingerprint::from_str(xfp_text).map_err(|_| InputError::new(label, "\"xfp\" is not 8 hex digits"))?;
    let deriver = Deriver::default();
    let mut descriptors = Vec::new();
    for (name, open, close, purpose) in SECTIONS {
        let Some(section) = export.get(name) else { continue };
        let at = format!("{label}, section {name}");
        let (origin, path) = section_path(section, purpose, &at)?;
        let key = section_key(section, xfp, &path, network, &at)?;
        let text = format!("{open}[{xfp}/{origin}]{key}/<0;1>/*{close}");
        if let Some(desc) = section.get("desc").and_then(Value::as_str) {
            if normalized(desc) != normalized(&text) {
                return Err(InputError::new(&at, "its \"desc\" is not the descriptor of its key and path"));
            }
        }
        let parsed = parse_descriptor(&text, network, &at)?;
        if let Some(first) = section.get("first").and_then(Value::as_str) {
            let Some(receive) = parsed.singles.first() else {
                return Err(InputError::new(&at, "its descriptor has no receive chain"));
            };
            let first_receive = deriver.derive(receive, FIRST_RECEIVE_INDEX, &at)?;
            let address = Address::from_script(&first_receive.script_pubkey, network)
                .map_err(|_| InputError::new(&at, "no address"))?;
            if address.to_string() != first {
                return Err(InputError::new(
                    &at,
                    "its key does not give its own \"first\" address: the export is refused",
                ));
            }
        }
        descriptors.push((name, parsed));
    }
    let mut cosigners = Vec::new();
    for (name, format, purpose) in MULTISIG_SECTIONS {
        let Some(section) = export.get(name) else { continue };
        let at = format!("{label}, section {name}");
        let (origin, path) = section_path(section, purpose, &at)?;
        if let Some(script_type) = format.bip48_script_type() {
            if path.into_iter().nth(BIP48_SCRIPT_TYPE_STEP) != Some(&ChildNumber::Hardened { index: script_type }) {
                return Err(InputError::new(&at, "its BIP 48 script type is not this section's"));
            }
        }
        let key = section_key(section, xfp, &path, network, &at)?;
        // The firmware's template: wrapper(sortedmulti(M,[master/deriv]xpub/0/*,...)).
        if let Some(desc) = section.get("desc").and_then(Value::as_str) {
            let expected = normalized(&format.wrap(&format!("sortedmulti(M,[{xfp}/{origin}]{key}/0/*,...)")));
            if normalized(desc) != expected {
                return Err(InputError::new(&at, "its \"desc\" template does not name this key at this path"));
            }
        }
        cosigners.push(CosignerSection { name, format, master: xfp, deriv: path, xpub: key });
    }
    if descriptors.is_empty() && cosigners.is_empty() {
        return Err(InputError::new(label, "no section (bip44, bip49, bip84, bip86, bip45, bip48_1, bip48_2) to read"));
    }
    Ok(ColdcardExport { xfp, descriptors, cosigners })
}
