//! Extended public keys, in BIP 32 form or with SLIP-132 version bytes, turned
//! into the usual single-key descriptors.
//!
//! * `xpub` / `tpub` (no script type in the version): the type the purpose
//!   of its origin names, the first step of `[fingerprint/purpose/...]`
//!   (BIP 43: `44h` `pkh`, `49h` `sh(wpkh)`, `84h` `wpkh`, `86h` `tr`);
//!   without an origin, or under another purpose, `pkh`, `sh(wpkh)`, `wpkh`
//!   and `tr` descriptors, since the key alone does not tell which one the
//!   wallet used;
//! * `ypub` / `upub`: `sh(wpkh)` (BIP 49);
//! * `zpub` / `vpub`: `wpkh` (BIP 84);
//! * `Ypub`, `Zpub`, `Upub`, `Vpub` (multisig): refused, since the other keys
//!   and the threshold are needed; give the wallet's descriptor instead.
//!
//! Each descriptor covers the receive and change chains (`/<0;1>/*`).

use std::str::FromStr;

use bitcoin::base58;
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::{Network, NetworkKind};

use crate::descriptors::{parse_descriptor, ParsedDescriptor};
use crate::secrets::{find_secret, is_hex_key, HEX_KEY_REFUSAL};
use crate::InputError;

/// The script types a SLIP-132 version implies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum XpubKind {
    /// Plain BIP 32 version: every single-key type.
    AnySingleKey,
    /// P2SH-P2WPKH (BIP 49).
    NestedSegwit,
    /// P2WPKH (BIP 84).
    NativeSegwit,
    /// A SLIP-132 multisig version.
    Multisig,
}

/// Bytes of a serialized extended key (BIP 32): version, depth, parent fingerprint, child number,
/// chain code and key.
pub(crate) const EXTENDED_KEY_BYTES: usize = 78;

/// Bytes of an extended key's version, its first field.
const VERSION_BYTES: usize = 4;

const VERSIONS: [([u8; VERSION_BYTES], NetworkKind, XpubKind); 10] = [
    ([0x04, 0x88, 0xb2, 0x1e], NetworkKind::Main, XpubKind::AnySingleKey),
    ([0x04, 0x9d, 0x7c, 0xb2], NetworkKind::Main, XpubKind::NestedSegwit),
    ([0x04, 0xb2, 0x47, 0x46], NetworkKind::Main, XpubKind::NativeSegwit),
    ([0x02, 0x95, 0xb4, 0x3f], NetworkKind::Main, XpubKind::Multisig),
    ([0x02, 0xaa, 0x7e, 0xd3], NetworkKind::Main, XpubKind::Multisig),
    ([0x04, 0x35, 0x87, 0xcf], NetworkKind::Test, XpubKind::AnySingleKey),
    ([0x04, 0x4a, 0x52, 0x62], NetworkKind::Test, XpubKind::NestedSegwit),
    ([0x04, 0x5f, 0x1c, 0xf6], NetworkKind::Test, XpubKind::NativeSegwit),
    ([0x02, 0x42, 0x89, 0xef], NetworkKind::Test, XpubKind::Multisig),
    ([0x02, 0x57, 0x54, 0x83], NetworkKind::Test, XpubKind::Multisig),
];

/// An extended public key with its optional `[fingerprint/path]` origin.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtendedKey {
    /// The key, in standard BIP 32 form.
    pub xpub: Xpub,
    /// What its version implies.
    pub kind: XpubKind,
    /// The key origin, if given.
    pub origin: Option<(Fingerprint, DerivationPath)>,
    /// The origin as written (`[d34db33f/84h/0h/0h]`), or empty.
    pub origin_text: String,
}

/// Parses `[origin]key`, where `key` is an extended public key with BIP 32 or
/// SLIP-132 version bytes, for `network`. Private key material, what looks
/// like a recovery phrase and 64 hexadecimal digits are refused before
/// parsing, and not repeated.
pub fn parse_extended_key(text: &str, network: Network, label: &str) -> Result<ExtendedKey, InputError> {
    if let Some(secret) = find_secret(text) {
        return Err(InputError::new(label, secret.refusal()));
    }
    if is_hex_key(text) {
        return Err(InputError::new(label, HEX_KEY_REFUSAL));
    }
    let text = text.trim();
    let (origin_text, key) = match text.strip_prefix('[') {
        Some(rest) => {
            let (inside, key) =
                rest.split_once(']').ok_or_else(|| InputError::new(label, "key origin is missing its closing ]"))?;
            (format!("[{inside}]"), key)
        }
        None => (String::new(), text),
    };
    let origin = if origin_text.is_empty() {
        None
    } else {
        let inside =
            origin_text.strip_prefix('[').and_then(|bracketed| bracketed.strip_suffix(']')).unwrap_or_default();
        let (fingerprint_text, path) = inside.split_once('/').unwrap_or((inside, ""));
        let fingerprint = Fingerprint::from_str(fingerprint_text)
            .map_err(|_| InputError::new(label, "key origin fingerprint is not 8 hex digits"))?;
        let path = if path.is_empty() { "m".to_string() } else { format!("m/{path}") };
        let path = DerivationPath::from_str(&path)
            .map_err(|_| InputError::new(label, "key origin path is not a BIP 32 path"))?;
        Some((fingerprint, path))
    };
    if key.contains('/') {
        return Err(InputError::new(
            label,
            "give the account key without a derivation suffix; use a descriptor for other paths",
        ));
    }
    let mut data =
        base58::decode_check(key).map_err(|_| InputError::new(label, "not a base58check extended public key"))?;
    if data.len() != EXTENDED_KEY_BYTES {
        return Err(InputError::new(label, "an extended key is 78 bytes"));
    }
    let version: [u8; VERSION_BYTES] = [data[0], data[1], data[2], data[3]];
    let (kind_network, kind) = VERSIONS
        .iter()
        .find(|(known, _, _)| *known == version)
        .map(|(_, network_kind, key_kind)| (*network_kind, *key_kind))
        .ok_or_else(|| InputError::new(label, "unknown extended public key version"))?;
    if kind_network != NetworkKind::from(network) {
        return Err(InputError::new(label, "the key belongs to another network"));
    }
    let standard = match kind_network {
        NetworkKind::Main => [0x04, 0x88, 0xb2, 0x1e],
        NetworkKind::Test => [0x04, 0x35, 0x87, 0xcf],
    };
    data[..VERSION_BYTES].copy_from_slice(&standard);
    let xpub = Xpub::decode(&data).map_err(|_| InputError::new(label, "not a valid extended public key"))?;
    if let Some((fingerprint, path)) = &origin {
        if let Some(problem) = origin_contradiction(&xpub, *fingerprint, path) {
            return Err(InputError::new(label, problem));
        }
    }
    Ok(ExtendedKey { xpub, kind, origin, origin_text })
}

/// What a key origin `[fingerprint/path]` says that the extended key `xpub` contradicts, if
/// anything. BIP 380: the fingerprint is that of the key the derivation starts from, and the path
/// its steps from that key to `xpub`. So the path cannot have more steps than the key's depth, its
/// last step is the key's child number, and with no step at all the fingerprint is the key's own. A
/// shorter path than the depth starts below the master, which BIP 380 allows. A signer finds its key
/// in a PSBT by this origin: one that does not describe the key makes it sign nothing, at the last
/// step of a migration.
pub(crate) fn origin_contradiction(
    xpub: &Xpub,
    fingerprint: Fingerprint,
    path: &DerivationPath,
) -> Option<&'static str> {
    if path.len() > usize::from(xpub.depth) {
        return Some("its key origin path has more steps than the key's depth");
    }
    let Some(last_step) = path.into_iter().last() else {
        if fingerprint != xpub.fingerprint() {
            return Some("its key origin names no step and another fingerprint than the key's own");
        }
        return None;
    };
    if *last_step != xpub.child_number {
        return Some("its key origin path does not end with the key's own child number");
    }
    None
}

/// The descriptors an extended public key stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct XpubInput {
    /// The key.
    pub key: ExtendedKey,
    /// `(script type name, descriptor)` pairs.
    pub descriptors: Vec<(&'static str, ParsedDescriptor)>,
}

/// The single-key script types, by name, with the text around the key of each one's descriptor.
const SINGLE_KEY: [(&str, &str, &str); 4] =
    [("pkh", "pkh(", ")"), ("sh_wpkh", "sh(wpkh(", "))"), ("wpkh", "wpkh(", ")"), ("tr", "tr(", ")")];

/// The script type the purpose of a key's origin names, the first step of its path (BIP 43): `44h`
/// `pkh` (BIP 44), `49h` `sh(wpkh)` (BIP 49), `84h` `wpkh` (BIP 84), `86h` `tr` (BIP 86). None
/// without an origin, or under another purpose (`48h` of a multisig cosigner, an unhardened step).
fn purpose_type(key: &ExtendedKey) -> Option<&'static str> {
    let (_, path) = key.origin.as_ref()?;
    match path.into_iter().next()? {
        ChildNumber::Hardened { index: 44 } => Some("pkh"),
        ChildNumber::Hardened { index: 49 } => Some("sh_wpkh"),
        ChildNumber::Hardened { index: 84 } => Some("wpkh"),
        ChildNumber::Hardened { index: 86 } => Some("tr"),
        _ => None,
    }
}

/// The script types the key's version allows: every single-key type for a plain BIP 32 version, the
/// one a SLIP-132 version names; a multisig version is refused.
fn version_types(key: &ExtendedKey, label: &str) -> Result<&'static [&'static str], InputError> {
    match key.kind {
        XpubKind::AnySingleKey => Ok(&["pkh", "sh_wpkh", "wpkh", "tr"]),
        XpubKind::NestedSegwit => Ok(&["sh_wpkh"]),
        XpubKind::NativeSegwit => Ok(&["wpkh"]),
        XpubKind::Multisig => Err(InputError::new(
            label,
            "is a SLIP-132 multisig key; the other keys and the threshold are needed, so give the wallet's descriptor",
        )),
    }
}

/// The text of the key's descriptor of each script type of `types`, with the type's name, each over
/// its receive and change chains.
fn texts_of(key: &ExtendedKey, types: &[&str]) -> Vec<(&'static str, String)> {
    let expression = format!("{}{}/<0;1>/*", key.origin_text, key.xpub);
    let asked = SINGLE_KEY.iter().filter(|(name, _, _)| types.contains(name));
    asked.map(|(name, open, close)| (*name, format!("{open}{expression}{close}"))).collect()
}

/// The key's descriptors of the script types `types`.
fn descriptors_of(key: ExtendedKey, types: &[&str], network: Network, label: &str) -> Result<XpubInput, InputError> {
    let mut descriptors = Vec::new();
    for (name, text) in texts_of(&key, types) {
        descriptors.push((name, parse_descriptor(&text, network, &format!("{label} ({name})"))?));
    }
    Ok(XpubInput { key, descriptors })
}

/// The script types [`parse_xpub`] reads a key as: the one its origin's purpose names, for a key
/// whose version names none; else every type its version allows.
fn types_read(key: &ExtendedKey, label: &str) -> Result<Vec<&'static str>, InputError> {
    let allowed = version_types(key, label)?;
    Ok(match (key.kind, purpose_type(key)) {
        (XpubKind::AnySingleKey, Some(named)) => vec![named],
        _ => allowed.to_vec(),
    })
}

/// The descriptors [`parse_xpub`] reads `text` as, written, for a reader that hands out texts.
pub(crate) fn descriptor_texts(text: &str, network: Network, label: &str) -> Result<Vec<String>, InputError> {
    let key = parse_extended_key(text, network, label)?;
    let types = types_read(&key, label)?;
    Ok(texts_of(&key, &types).into_iter().map(|(_, text)| text).collect())
}

/// Parses an extended public key and builds its single-key descriptors: the script type its origin's
/// purpose names, for a key whose version names none (`[d34db33f/86h/0h/0h]xpub...` is read as `tr`
/// only, as the wallet that exported it uses it); else every type its version allows. The other forms
/// of the key's scripts stay what they are for any key: neighbour scripts a source asks about, as
/// proofs that a key was shown, not scripts of the wallet.
pub fn parse_xpub(text: &str, network: Network, label: &str) -> Result<XpubInput, InputError> {
    let key = parse_extended_key(text, network, label)?;
    let types = types_read(&key, label)?;
    descriptors_of(key, &types, network, label)
}

/// Parses an extended public key and builds every single-key descriptor its version allows, whatever
/// the purpose of its origin: the four types for a key whose version names none. A scan of the kit
/// before 0.1.4 read such a key so; `bmk plan` matches these against the report of such a scan, which
/// records their checksums. [`parse_xpub`] is how the kit reads a key.
pub fn parse_xpub_every_type(text: &str, network: Network, label: &str) -> Result<XpubInput, InputError> {
    let key = parse_extended_key(text, network, label)?;
    let allowed = version_types(&key, label)?;
    descriptors_of(key, allowed, network, label)
}
