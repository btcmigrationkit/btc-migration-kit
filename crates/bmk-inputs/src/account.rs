//! What a key's origin says of the account it belongs to: whether a signer that holds the seed can
//! find the key in a PSBT, and which script type the account's path names.
//!
//! * A PSBT names each key by the fingerprint of the master key and the path from it (BIP 174). An
//!   extended key below the master (its depth above 0) given without its origin `[fingerprint/path]`
//!   can only be named by its own fingerprint: a signer that holds the seed (Coldcard, Jade,
//!   Keystone, Passport, SeedSigner, Krux) finds no key of its own and signs nothing.
//! * BIP 44, 49, 84 and 86 each name one script type for their accounts (`pkh`, `sh(wpkh)`, `wpkh`,
//!   `tr`). Wallets, and a restore of the seed, look for that type only on that path: coins sent to
//!   another type there are seen by none of them.

use bitcoin::bip32::ChildNumber;
use miniscript::descriptor::DescriptorType;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey};

/// The purposes of BIP 44, 49, 84 and 86, with the script type each names.
const PURPOSES: [(u32, DescriptorType, &str); 4] = [
    (44, DescriptorType::Pkh, "pkh"),
    (49, DescriptorType::ShWpkh, "sh(wpkh)"),
    (84, DescriptorType::Wpkh, "wpkh"),
    (86, DescriptorType::Tr, "tr"),
];

/// Whether `key` is an extended key below a master key (its depth above 0) given without its key
/// origin `[fingerprint/path]`. A master key (depth 0) needs none: its own fingerprint is the
/// master's.
pub fn without_origin(key: &DescriptorPublicKey) -> bool {
    match key {
        DescriptorPublicKey::XPub(x) => x.origin.is_none() && x.xkey.depth > 0,
        DescriptorPublicKey::MultiXPub(x) => x.origin.is_none() && x.xkey.depth > 0,
        DescriptorPublicKey::Single(_) => false,
    }
}

/// The path of `key` from the master, as far as its origin and its derivation say.
fn steps(key: &DescriptorPublicKey) -> Vec<ChildNumber> {
    let mut out: Vec<ChildNumber> = Vec::new();
    match key {
        DescriptorPublicKey::XPub(x) => {
            if let Some((_, p)) = &x.origin {
                out.extend(p.into_iter().copied());
            }
            if x.xkey.depth == 0 || x.origin.is_some() {
                out.extend(x.derivation_path.into_iter().copied());
            }
        }
        DescriptorPublicKey::MultiXPub(x) => {
            if let Some((_, p)) = &x.origin {
                out.extend(p.into_iter().copied());
            }
        }
        DescriptorPublicKey::Single(s) => {
            if let Some((_, p)) = &s.origin {
                out.extend(p.into_iter().copied());
            }
        }
    }
    out
}

/// The account path `m/purpose'/coin'/account'` of `steps`, written with `h`.
fn account_path(steps: &[ChildNumber]) -> String {
    let mut out = String::from("m");
    for s in steps.iter().take(3) {
        match s {
            ChildNumber::Hardened { index } => out.push_str(&format!("/{index}h")),
            ChildNumber::Normal { index } => out.push_str(&format!("/{index}")),
        }
    }
    out
}

/// For a single-key descriptor (`pkh`, `sh(wpkh)`, `wpkh`, `tr`) whose key path starts with the
/// purpose of another of these types: the account's path (`m/44h/0h/0h`) and the script type it
/// names (`pkh`). `None` for any other descriptor, and for a path that names no such purpose.
pub fn off_purpose(d: &Descriptor<DescriptorPublicKey>) -> Option<(String, &'static str)> {
    let t = d.desc_type();
    if !PURPOSES.iter().any(|(_, k, _)| *k == t) {
        return None;
    }
    let mut out = None;
    d.for_each_key(|k| {
        let steps = steps(k);
        if let Some(ChildNumber::Hardened { index }) = steps.first() {
            if let Some((_, want, name)) = PURPOSES.iter().find(|(p, _, _)| p == index) {
                if *want != t {
                    out = Some((account_path(&steps), *name));
                }
            }
        }
        true
    });
    out
}

/// The name of a single-key descriptor type, as the descriptor writes it (`sh(wpkh)`).
pub fn type_name(d: &Descriptor<DescriptorPublicKey>) -> Option<&'static str> {
    let t = d.desc_type();
    PURPOSES.iter().find(|(_, k, _)| *k == t).map(|(_, _, n)| *n)
}
