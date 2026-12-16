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
//! * The step after the purpose (BIP 44, 48, 49, 84, 86) is the coin type (SLIP-44): `0h` on Bitcoin's
//!   main network, `1h` on every test network. A wallet restored on the main network looks under `0h`
//!   only: coins sent to an account under `1h` there are seen by none of them.

use bitcoin::bip32::ChildNumber;
use bitcoin::{Network, NetworkKind};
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
        DescriptorPublicKey::XPub(extended) => extended.origin.is_none() && extended.xkey.depth > 0,
        DescriptorPublicKey::MultiXPub(extended) => extended.origin.is_none() && extended.xkey.depth > 0,
        DescriptorPublicKey::Single(_) => false,
    }
}

/// The purposes whose path names a coin type as its second step: BIP 44, 48 (multisig), 49, 84 and 86.
const PURPOSES_WITH_COIN_TYPE: [u32; 5] = [44, 48, 49, 84, 86];

/// SLIP-44 coin type of Bitcoin's main network.
const COIN_TYPE_MAIN: u32 = 0;

/// SLIP-44 coin type of every Bitcoin test network (testnet, testnet4, signet, regtest).
const COIN_TYPE_TEST: u32 = 1;

/// The SLIP-44 coin type of `network`: 0 on the main network, 1 on the test networks.
pub fn coin_type_of(network: Network) -> u32 {
    match NetworkKind::from(network) {
        NetworkKind::Main => COIN_TYPE_MAIN,
        NetworkKind::Test => COIN_TYPE_TEST,
    }
}

/// For a descriptor with a key whose path starts with a purpose that names a coin type (BIP 44, 48,
/// 49, 84, 86) and whose coin type step is not `network`'s (SLIP-44: `0h` on the main network, `1h`
/// on the test networks): the path as far as the coin type (`m/84h/1h`) and the coin type `network`
/// asks for. `None` when every such key is on its network's coin type, and for keys on no such path.
/// A destination off its coin type receives coins that a restore of the seed on `network` does not
/// look for.
pub fn off_coin_type(descriptor: &Descriptor<DescriptorPublicKey>, network: Network) -> Option<(String, u32)> {
    let expected = coin_type_of(network);
    let mut found = None;
    descriptor.for_each_key(|key| {
        let key_steps = key_path(key);
        let Some(ChildNumber::Hardened { index: purpose }) = key_steps.first() else {
            return true;
        };
        if !PURPOSES_WITH_COIN_TYPE.contains(purpose) {
            return true;
        }
        let on_its_coin_type = key_steps.get(1) == Some(&ChildNumber::Hardened { index: expected });
        if on_its_coin_type {
            return true;
        }
        let as_far_as_coin_type: Vec<ChildNumber> = key_steps.iter().take(2).copied().collect();
        found = Some((written_path(&as_far_as_coin_type), expected));
        false
    });
    found
}

/// The path of `key` from the master, as far as its origin and its derivation say: its origin's
/// path, then its own. A key below the master given without its origin names no path from it (an
/// empty one). The one rule the kit reads a key's path by (`bmk-ops` checks a destination's chain
/// with it).
pub fn key_path(key: &DescriptorPublicKey) -> Vec<ChildNumber> {
    let mut path: Vec<ChildNumber> = Vec::new();
    match key {
        DescriptorPublicKey::XPub(extended) => {
            if let Some((_, origin_path)) = &extended.origin {
                path.extend(origin_path.into_iter().copied());
            }
            // Without an origin, a key below the master says nothing of its path from it.
            if extended.xkey.depth == 0 || extended.origin.is_some() {
                path.extend(extended.derivation_path.into_iter().copied());
            }
        }
        DescriptorPublicKey::MultiXPub(extended) => {
            if let Some((_, origin_path)) = &extended.origin {
                path.extend(origin_path.into_iter().copied());
            }
        }
        DescriptorPublicKey::Single(single) => {
            if let Some((_, origin_path)) = &single.origin {
                path.extend(origin_path.into_iter().copied());
            }
        }
    }
    path
}

/// Steps of an account path: `m/purpose'/coin'/account'`.
const ACCOUNT_DEPTH: usize = 3;

/// `steps` written from `m`, with `h` for hardened steps (`m/84h/0h/0h/0`).
pub fn written_path(steps: &[ChildNumber]) -> String {
    let mut written_steps = vec!["m".to_string()];
    for step in steps {
        let written_step = match step {
            ChildNumber::Hardened { index } => format!("{index}h"),
            ChildNumber::Normal { index } => index.to_string(),
        };
        written_steps.push(written_step);
    }
    written_steps.join("/")
}

/// The account path `m/purpose'/coin'/account'` of `steps`, written with `h`.
pub fn account_path(steps: &[ChildNumber]) -> String {
    written_path(&steps[..steps.len().min(ACCOUNT_DEPTH)])
}

/// Whether `step`, the first of a key's path, is the purpose of BIP 44, 49, 84 or 86: an account
/// whose path goes on with a coin type, an account, then a receive or change chain.
pub fn is_account_purpose(step: &ChildNumber) -> bool {
    matches!(step, ChildNumber::Hardened { index } if PURPOSES.iter().any(|(purpose, _, _)| purpose == index))
}

/// For a single-key descriptor (`pkh`, `sh(wpkh)`, `wpkh`, `tr`) whose key path starts with the
/// purpose of another of these types: the account's path (`m/44h/0h/0h`) and the script type it
/// names (`pkh`). `None` for any other descriptor, and for a path that names no such purpose.
pub fn off_purpose(descriptor: &Descriptor<DescriptorPublicKey>) -> Option<(String, &'static str)> {
    let given_type = descriptor.desc_type();
    if !PURPOSES.iter().any(|(_, purpose_type, _)| *purpose_type == given_type) {
        return None;
    }
    let mut found = None;
    descriptor.for_each_key(|key| {
        let key_steps = key_path(key);
        let Some(ChildNumber::Hardened { index }) = key_steps.first() else {
            return true;
        };
        let named = PURPOSES.iter().find(|(purpose, _, _)| purpose == index);
        if let Some((_, purpose_type, name)) = named {
            if *purpose_type != given_type {
                found = Some((account_path(&key_steps), *name));
            }
        }
        true
    });
    found
}

/// The name of a single-key descriptor type, as the descriptor writes it (`sh(wpkh)`).
pub fn type_name(descriptor: &Descriptor<DescriptorPublicKey>) -> Option<&'static str> {
    let given_type = descriptor.desc_type();
    let purpose = PURPOSES.iter().find(|(_, purpose_type, _)| *purpose_type == given_type);
    purpose.map(|(_, _, name)| *name)
}
