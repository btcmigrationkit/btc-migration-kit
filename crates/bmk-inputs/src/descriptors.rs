//! Output descriptors (BIP 380 to 386) and Bitcoin Core `listdescriptors`
//! exports.
//!
//! `pk`, `pkh`, `wpkh`, `sh`, `wsh`, `tr`, `multi`, `sortedmulti` and
//! miniscript are read by the `miniscript` crate. The four top-level forms it
//! does not read are handled here, as Bitcoin Core writes them in the exports
//! of watch-only and migrated wallets:
//!
//! * `addr(ADDRESS)` and `raw(HEX)` (BIP 385): one fixed `scriptPubKey`;
//! * `rawtr(KEY)` (BIP 386): a P2TR output whose output key is `KEY` itself,
//!   without a tweak;
//! * `combo(KEY)` (BIP 384): the `pk` and `pkh` scripts of `KEY` and, when it
//!   is compressed (extended keys always are), its `wpkh` and `sh(wpkh)`
//!   scripts.
//!
//! Error messages are fixed texts, with at most a character position computed
//! here: the parser's own message is never shown, since it may quote the
//! input, which can be a mistyped secret.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::key::TweakedPublicKey;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::{Address, Network, NetworkKind, ScriptBuf};
use bmk_core::keys::{x_of, XCoord};
use miniscript::descriptor::checksum::{verify_checksum, Engine, Error as ChecksumError};
use miniscript::descriptor::{DescriptorXKey, SinglePub, SinglePubKey, Wildcard};
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey};
use serde_json::Value;

use crate::secrets::{
    contains_private_key, find_secret, is_hex_key, lines_hold_recovery_phrase, Secret, HEX_KEY_REFUSAL,
};
use crate::InputError;

/// What one derivation path of a descriptor computes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SingleForm {
    /// A descriptor the `miniscript` crate reads, with one derivation path per key.
    Miniscript(Descriptor<DescriptorPublicKey>),
    /// `addr(ADDRESS)` or `raw(HEX)`: one fixed `scriptPubKey`.
    Script(ScriptBuf),
    /// `rawtr(KEY)`: P2TR outputs whose output key is the key itself.
    RawTr(DescriptorPublicKey),
}

/// A descriptor with one derivation path per key (multipath `<a;b>` keys are
/// split into one single descriptor per path).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SingleDescriptor {
    /// What it computes.
    pub form: SingleForm,
    /// Whether it has a wildcard (`/*`).
    pub ranged: bool,
}

impl SingleDescriptor {
    /// Every key expression of the descriptor.
    pub fn keys(&self) -> Vec<DescriptorPublicKey> {
        match &self.form {
            SingleForm::Miniscript(descriptor) => {
                let mut out = Vec::new();
                descriptor.for_each_key(|key| {
                    out.push(key.clone());
                    true
                });
                out
            }
            SingleForm::RawTr(key) => vec![key.clone()],
            SingleForm::Script(_) => Vec::new(),
        }
    }

    /// The extended public keys of the descriptor, with their origin and path.
    pub fn xkeys(&self) -> Vec<DescriptorXKey<Xpub>> {
        self.keys()
            .into_iter()
            .filter_map(|key| match key {
                DescriptorPublicKey::XPub(extended) => Some(extended),
                _ => None,
            })
            .collect()
    }
}

/// A parsed descriptor input.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParsedDescriptor {
    /// The descriptor checksum (BIP 380) of its public form.
    pub checksum: String,
    /// Master key fingerprints named in key origins, as lowercase hex.
    pub fingerprints: Vec<String>,
    /// One entry per derivation path.
    pub singles: Vec<SingleDescriptor>,
    /// The descriptor in its public form as the kit writes it, its checksum after `#`: what
    /// [`parse_descriptor`] reads back to this same descriptor, whatever the form it was given in (a
    /// line of a file, a member of an export, the parts of an account's code), so that a command can
    /// pass on the descriptors of a file as another command read them.
    pub text: String,
}

/// Top-level forms read here rather than by `miniscript`.
const OWN_FORMS: [&str; 4] = ["addr", "raw", "rawtr", "combo"];

fn has_hardened_step(extended: &DescriptorXKey<Xpub>) -> bool {
    extended.wildcard == Wildcard::Hardened || extended.derivation_path.into_iter().any(ChildNumber::is_hardened)
}

/// What an extended key's origin, when it has one, says that the key contradicts
/// ([`crate::xpub::origin_contradiction`]).
fn contradiction_of(xkey: &Xpub, origin: Option<&(Fingerprint, DerivationPath)>) -> Option<&'static str> {
    let (fingerprint, path) = origin?;
    crate::xpub::origin_contradiction(xkey, *fingerprint, path)
}

/// The BIP 380 checksum of a descriptor written without one; `None` for a text with a character the
/// checksum does not cover.
fn checksum_of(descriptor: &str) -> Option<String> {
    let mut engine = Engine::new();
    engine.input(descriptor).ok()?;
    Some(engine.checksum())
}

/// A fixed description of a checksum problem; at most a position is computed.
fn checksum_problem(text: &str, error: ChecksumError) -> String {
    match error {
        ChecksumError::InvalidCharacter { pos, .. } => {
            let position = text.get(..pos).map_or(pos, |before| before.chars().count()) + 1;
            format!("character {position} is not allowed in a descriptor")
        }
        ChecksumError::InvalidChecksumLength { .. } => "its checksum, after #, is not 8 characters long".to_string(),
        ChecksumError::InvalidChecksum { .. } => "its checksum does not match the descriptor".to_string(),
    }
}

/// Whether one of the forms read here appears inside another expression.
fn nested_own_form(body: &str) -> bool {
    OWN_FORMS.iter().any(|name| {
        let pattern = format!("{name}(");
        let inside_an_expression = |(at, _): (usize, &str)| at > 0 && body[..at].ends_with(['(', ',', '{', ':']);
        body.match_indices(&pattern).any(inside_an_expression)
    })
}

/// A fixed description of why `miniscript` refused a descriptor, from what can
/// be computed here without quoting it.
fn descriptor_problem(body: &str) -> String {
    let mut depth: i64 = 0;
    for character in body.chars() {
        match character {
            '(' | '{' => depth += 1,
            ')' | '}' => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return "its parentheses or braces do not balance".to_string();
    }
    if !body.contains('(') {
        return "it is not a script expression such as wpkh(...); an extended public key alone is not a descriptor"
            .to_string();
    }
    if nested_own_form(body) {
        return "addr(), raw(), rawtr() and combo() are read only at the top level".to_string();
    }
    "it is not a valid public output descriptor (BIP 380 to 386); the parser's own message is not shown, since it \
     may quote the input"
        .to_string()
}

/// `name(argument)` for one of the forms read here, when the whole body is one.
fn own_form(body: &str) -> Option<(&'static str, &str)> {
    OWN_FORMS
        .iter()
        .find_map(|name| body.strip_prefix(name)?.strip_prefix('(')?.strip_suffix(')').map(|inner| (*name, inner)))
}

fn split(descriptor: Descriptor<DescriptorPublicKey>, label: &str) -> Result<Vec<SingleDescriptor>, InputError> {
    Ok(descriptor
        .into_single_descriptors()
        .map_err(|_| InputError::new(label, "its multipath key expressions do not have the same number of paths"))?
        .into_iter()
        .map(|single| SingleDescriptor { ranged: single.has_wildcard(), form: SingleForm::Miniscript(single) })
        .collect())
}

fn parse_own_form(
    name: &str,
    argument: &str,
    network: Network,
    label: &str,
) -> Result<(Vec<SingleDescriptor>, String), InputError> {
    if argument.contains(['(', ')', '{', '}']) {
        return Err(InputError::new(label, format!("{name}() takes one argument, not an expression")));
    }
    match name {
        "addr" => {
            let address = Address::<NetworkUnchecked>::from_str(argument)
                .map_err(|_| InputError::new(label, "addr() holds no valid Bitcoin address"))?
                .require_network(network)
                .map_err(|_| InputError::new(label, "addr() holds an address for another network"))?;
            let single = SingleDescriptor { form: SingleForm::Script(address.script_pubkey()), ranged: false };
            Ok((vec![single], format!("addr({argument})")))
        }
        "raw" => {
            let bytes = Vec::<u8>::from_hex(argument)
                .map_err(|_| InputError::new(label, "raw() holds no even-length hexadecimal script"))?;
            let rendered = format!("raw({})", bytes.to_lower_hex_string());
            Ok((
                vec![SingleDescriptor { form: SingleForm::Script(ScriptBuf::from_bytes(bytes)), ranged: false }],
                rendered,
            ))
        }
        "rawtr" => {
            let key = DescriptorPublicKey::from_str(argument)
                .map_err(|_| InputError::new(label, "rawtr() needs one x-only, compressed or extended public key"))?;
            if let DescriptorPublicKey::Single(SinglePub { key: SinglePubKey::FullKey(pk), .. }) = &key {
                if !pk.compressed {
                    return Err(InputError::new(label, "rawtr() does not take an uncompressed key"));
                }
            }
            let rendered = format!("rawtr({key})");
            let singles = key
                .into_single_keys()
                .into_iter()
                .map(|single| SingleDescriptor { ranged: single.has_wildcard(), form: SingleForm::RawTr(single) })
                .collect();
            Ok((singles, rendered))
        }
        _ => {
            let key = DescriptorPublicKey::from_str(argument).map_err(|_| {
                InputError::new(label, "combo() needs one compressed, uncompressed or extended public key")
            })?;
            let compressed = match &key {
                DescriptorPublicKey::Single(SinglePub { key: SinglePubKey::XOnly(_), .. }) => {
                    return Err(InputError::new(label, "combo() does not take an x-only key"));
                }
                DescriptorPublicKey::Single(SinglePub { key: SinglePubKey::FullKey(pk), .. }) => pk.compressed,
                _ => true,
            };
            let mut forms = vec![format!("pk({argument})"), format!("pkh({argument})")];
            if compressed {
                forms.push(format!("wpkh({argument})"));
                forms.push(format!("sh(wpkh({argument}))"));
            }
            let mut singles = Vec::new();
            for form in forms {
                let descriptor = Descriptor::<DescriptorPublicKey>::from_str(&form)
                    .map_err(|_| InputError::new(label, "combo() holds a key that cannot be used in its scripts"))?;
                singles.extend(split(descriptor, label)?);
            }
            Ok((singles, format!("combo({key})")))
        }
    }
}

/// Parses one public output descriptor for `network`.
pub fn parse_descriptor(text: &str, network: Network, label: &str) -> Result<ParsedDescriptor, InputError> {
    if let Some(secret) = find_secret(text) {
        return Err(InputError::new(label, secret.refusal()));
    }
    // 64 hexadecimal digits alone are no descriptor: inside one (`tr()`, `rawtr()`) they are an
    // x-only key, alone they have the form of a private key.
    if is_hex_key(text) {
        return Err(InputError::new(label, HEX_KEY_REFUSAL));
    }
    let text = text.trim();
    let body = verify_checksum(text).map_err(|error| InputError::new(label, checksum_problem(text, error)))?;
    let (singles, checksum, rendered) = match own_form(body) {
        Some((name, argument)) => {
            let (singles, rendered) = parse_own_form(name, argument, network, label)?;
            // Every form read here is written with the characters of an address, a key or hex digits,
            // all of which the checksum covers.
            let checksum = checksum_of(&rendered)
                .ok_or_else(|| InputError::new(label, "it cannot be written back with a BIP 380 checksum"))?;
            let rendered = format!("{rendered}#{checksum}");
            (singles, checksum, rendered)
        }
        None => {
            let descriptor = Descriptor::<DescriptorPublicKey>::from_str(text)
                .map_err(|_| InputError::new(label, descriptor_problem(body)))?;
            let rendered = descriptor.to_string();
            let checksum =
                rendered.rsplit_once('#').map(|(_, written_checksum)| written_checksum.to_string()).unwrap_or_default();
            (split(descriptor, label)?, checksum, rendered)
        }
    };
    let mut wrong_network = false;
    let mut hardened = false;
    let mut origin_problem = None;
    let mut fingerprints = Vec::new();
    for single in &singles {
        for key in single.keys() {
            let origin = match &key {
                DescriptorPublicKey::Single(single_key) => single_key.origin.clone(),
                DescriptorPublicKey::XPub(extended) => {
                    hardened |= has_hardened_step(extended);
                    wrong_network |= extended.xkey.network != NetworkKind::from(network);
                    origin_problem =
                        origin_problem.or_else(|| contradiction_of(&extended.xkey, extended.origin.as_ref()));
                    extended.origin.clone()
                }
                DescriptorPublicKey::MultiXPub(extended) => {
                    let hardened_path = |path: &DerivationPath| path.into_iter().any(ChildNumber::is_hardened);
                    hardened |= extended.wildcard == Wildcard::Hardened
                        || extended.derivation_paths.paths().iter().any(hardened_path);
                    wrong_network |= extended.xkey.network != NetworkKind::from(network);
                    origin_problem =
                        origin_problem.or_else(|| contradiction_of(&extended.xkey, extended.origin.as_ref()));
                    extended.origin.clone()
                }
            };
            if let Some((fingerprint, _)) = origin {
                fingerprints.push(fingerprint.to_string());
            }
        }
    }
    if wrong_network {
        return Err(InputError::new(label, "an extended public key in it belongs to another network"));
    }
    if hardened {
        return Err(InputError::new(
            label,
            "it derives a hardened step after an extended public key, which needs the private key",
        ));
    }
    if let Some(problem) = origin_problem {
        return Err(InputError::new(label, problem));
    }
    fingerprints.sort();
    fingerprints.dedup();
    Ok(ParsedDescriptor { checksum, fingerprints, singles, text: rendered })
}

/// Parses a file of descriptors: Bitcoin Core's `listdescriptors` output (a
/// JSON object with a `descriptors` array whose items carry `desc`), a Coldcard
/// generic JSON export (see [`crate::coldcard`]), a Coldcard multisig setup file
/// (see [`crate::coldcard_multisig`]), the parts of an account's code one per
/// line (`ur:crypto-account`, or NGRAVE's `ur:detailed-account` and
/// `ur:portfolio`: see [`crate::ur_account`]), or plain text with one descriptor
/// per line (blank lines and lines starting with `#` are skipped). A byte order
/// mark before the text is passed over.
///
/// Private key material anywhere is refused, and so is a plain text file whose
/// lines, comment lines aside, hold a recovery phrase written across them (one
/// word per line, numbered or not): before any line is read, and without
/// repeating it.
///
/// A script described twice is one script: a descriptor whose every derivation path the file's
/// other descriptors describe too is passed over, so that it is derived, counted and listed once.
/// Sparrow's "Output Descriptor" export writes its wallet as `<0;1>` and then each chain again,
/// `/0/*` and `/1/*`: it is read as its `<0;1>` line alone. The descriptors of more paths are kept
/// first, and those kept stay in the file's order.
pub fn parse_descriptor_file(text: &str, network: Network, label: &str) -> Result<Vec<ParsedDescriptor>, InputError> {
    parse_descriptor_file_noting(text, network, label).map(|file| file.descriptors)
}

/// A descriptor file as read, with what a Coldcard file says beyond its descriptors.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DescriptorFile {
    /// The descriptors (possibly none, for a Coldcard export that holds only multisig sections).
    pub descriptors: Vec<ParsedDescriptor>,
    /// A Coldcard export's multisig sections: the device's cosigner keys.
    pub cosigner_sections: Vec<crate::coldcard::CosignerSection>,
    /// A Coldcard multisig setup file: the wallet, its format and its keys.
    pub multisig: Option<crate::coldcard_multisig::ColdcardMultisig>,
}

/// [`parse_descriptor_file`], keeping what a Coldcard file says beyond its descriptors.
pub fn parse_descriptor_file_noting(text: &str, network: Network, label: &str) -> Result<DescriptorFile, InputError> {
    let mut file = read_descriptor_file(text, network, label)?;
    file.descriptors = without_repeats(file.descriptors);
    Ok(file)
}

/// What one derivation path computes, written: two that are written alike give the same scripts.
fn written(single: &SingleDescriptor) -> String {
    match &single.form {
        SingleForm::Miniscript(descriptor) => descriptor.to_string(),
        SingleForm::Script(script) => format!("raw({})", script.to_hex_string()),
        SingleForm::RawTr(key) => format!("rawtr({key})"),
    }
}

/// `descriptors` without each one whose every derivation path those kept describe already: the ones
/// of more paths are taken first (among as many, the first written), and those kept stay in order.
fn without_repeats(descriptors: Vec<ParsedDescriptor>) -> Vec<ParsedDescriptor> {
    let mut order: Vec<usize> = (0..descriptors.len()).collect();
    order.sort_by_key(|&position| std::cmp::Reverse(descriptors[position].singles.len()));
    let mut described = BTreeSet::new();
    let mut kept = vec![false; descriptors.len()];
    for position in order {
        for single in &descriptors[position].singles {
            kept[position] |= described.insert(written(single));
        }
    }
    descriptors.into_iter().zip(kept).filter_map(|(descriptor, keep)| keep.then_some(descriptor)).collect()
}

/// The descriptors of a file as it writes them, repeats included.
fn read_descriptor_file(text: &str, network: Network, label: &str) -> Result<DescriptorFile, InputError> {
    // A text saved as "UTF-8 with BOM" starts with U+FEFF, which is not white space to `str::trim`.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if contains_private_key(text) {
        return Err(InputError::new(label, Secret::PrivateKey.refusal()));
    }
    let trimmed = text.trim_start();
    let mut out = Vec::new();
    // The parts of an account's code (Locker Vault's watch-only export of an account, a Keystone's
    // for Sparrow, an NGRAVE ZERO's) are read as the descriptors of the account's outputs.
    if crate::ur_account::is_account_code(trimmed) {
        return Ok(DescriptorFile {
            descriptors: crate::ur_account::parse_account_code(text, network, label)?,
            cosigner_sections: Vec::new(),
            multisig: None,
        });
    }
    // A Coldcard generic JSON export (M1c) is read as the descriptors of its sections.
    if trimmed.starts_with('{') && crate::coldcard::is_coldcard_export(trimmed) {
        let export = crate::coldcard::parse_coldcard_export(trimmed, network, label)?;
        return Ok(DescriptorFile {
            descriptors: export.descriptors.into_iter().map(|(_, d)| d).collect(),
            cosigner_sections: export.cosigners,
            multisig: None,
        });
    }
    // A Coldcard multisig setup file is one wallet.
    if !trimmed.starts_with('{') && crate::coldcard_multisig::is_coldcard_multisig(trimmed) {
        let wallet = crate::coldcard_multisig::parse_coldcard_multisig(text, network, label)?;
        return Ok(DescriptorFile {
            descriptors: vec![wallet.descriptor.clone()],
            cosigner_sections: Vec::new(),
            multisig: Some(wallet),
        });
    }
    if trimmed.starts_with('{') {
        let root: Value = serde_json::from_str(trimmed).map_err(|error| {
            InputError::new(label, format!("not valid JSON (line {}, column {})", error.line(), error.column()))
        })?;
        let items = root
            .get("descriptors")
            .and_then(Value::as_array)
            .ok_or_else(|| InputError::new(label, "expected a \"descriptors\" array, as listdescriptors writes"))?;
        for (position, item) in items.iter().enumerate() {
            let item_label = format!("{label}, descriptors[{position}]");
            let desc = item
                .get("desc")
                .and_then(Value::as_str)
                .ok_or_else(|| InputError::new(&item_label, "missing \"desc\" string"))?;
            out.push(parse_descriptor(desc, network, &item_label)?);
        }
    } else {
        // A phrase written across the lines (a Coldcard setup file checks its own above).
        if lines_hold_recovery_phrase(text.lines().map(str::trim).filter(|line| !line.starts_with('#'))) {
            return Err(InputError::new(label, Secret::RecoveryPhrase.refusal()));
        }
        for (line_index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            out.push(parse_descriptor(line, network, &format!("{label}, line {}", line_index + 1))?);
        }
    }
    if out.is_empty() {
        return Err(InputError::new(label, "contains no descriptor"));
    }
    Ok(DescriptorFile { descriptors: out, cosigner_sections: Vec::new(), multisig: None })
}

/// The label of file `position`, or its position counted from 1 when `labels` names fewer files.
fn label_of(labels: &[String], position: usize) -> String {
    labels.get(position).cloned().unwrap_or_else(|| format!("file {}", position + 1))
}

/// For each file, the names of its Coldcard multisig sections that no multisig setup file among
/// `files` covers. A section is covered by a setup file of its format that lists the device's
/// master fingerprint at the section's path: that key must be the section's, or the files
/// contradict each other and the whole input is refused. `labels[i]` names `files[i]`.
pub fn resolve_cosigner_sections(files: &[DescriptorFile], labels: &[String]) -> Result<Vec<Vec<String>>, InputError> {
    let wallets: Vec<(usize, &crate::coldcard_multisig::ColdcardMultisig)> = files
        .iter()
        .enumerate()
        .filter_map(|(position, file)| file.multisig.as_ref().map(|wallet| (position, wallet)))
        .collect();
    let mut uncovered = Vec::with_capacity(files.len());
    for (file_position, file) in files.iter().enumerate() {
        let mut names = Vec::new();
        for section in &file.cosigner_sections {
            let mut covered = false;
            for (wallet_position, wallet) in &wallets {
                let at_this_path = |cosigner: &&crate::coldcard_multisig::Cosigner| {
                    cosigner.xfp == section.master && cosigner.deriv == section.deriv
                };
                for cosigner in wallet.cosigners.iter().filter(at_this_path) {
                    if wallet.format != section.format || cosigner.xpub != section.xpub {
                        return Err(InputError::new(
                            format!("{}, section {}", label_of(labels, file_position), section.name),
                            format!(
                                "{} lists this device at this path with another key or format: the files contradict each other",
                                label_of(labels, *wallet_position)
                            ),
                        ));
                    }
                    covered = true;
                }
            }
            if !covered {
                names.push(section.name.to_string());
            }
        }
        uncovered.push(names);
    }
    Ok(uncovered)
}

/// One derived output script.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DerivedScript {
    /// The `scriptPubKey`.
    pub script_pubkey: ScriptBuf,
    /// x-coordinates of every public key the script uses, when known.
    pub keys: Vec<XCoord>,
    /// The derivation index, for ranged descriptors.
    pub index: Option<u32>,
}

/// Derives scripts from descriptors. Holds one verification context.
pub struct Deriver {
    secp: Secp256k1<VerifyOnly>,
}

impl Default for Deriver {
    fn default() -> Self {
        Deriver { secp: Secp256k1::verification_only() }
    }
}

impl Deriver {
    /// The verification context, for callers that derive keys themselves.
    pub fn secp(&self) -> &Secp256k1<VerifyOnly> {
        &self.secp
    }

    /// Derives the script of `single` at `index` (ignored if not ranged).
    pub fn derive(&self, single: &SingleDescriptor, index: u32, label: &str) -> Result<DerivedScript, InputError> {
        let cannot = || InputError::new(label, format!("cannot derive index {index}"));
        let derived_index = single.ranged.then_some(index);
        match &single.form {
            SingleForm::Miniscript(descriptor) => {
                let derived = descriptor.derived_descriptor(&self.secp, index).map_err(|_| cannot())?;
                let keys = derived.iter_pk().map(|public_key| x_of(&public_key.inner)).collect();
                Ok(DerivedScript { script_pubkey: derived.script_pubkey(), keys, index: derived_index })
            }
            SingleForm::Script(script) => {
                Ok(DerivedScript { script_pubkey: script.clone(), keys: Vec::new(), index: None })
            }
            SingleForm::RawTr(key) => {
                let definite = key.clone().at_derivation_index(index).map_err(|_| cannot())?;
                let (xonly, _) = definite.derive_public_key(&self.secp).inner.x_only_public_key();
                let script_pubkey = ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(xonly));
                Ok(DerivedScript { script_pubkey, keys: vec![xonly.serialize()], index: derived_index })
            }
        }
    }
}
