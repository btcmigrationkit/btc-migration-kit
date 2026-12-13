//! What a key's origin says of its account (`bmk_inputs::account`), five test classes, on test keys
//! from fixed seeds.
//!
//!   PASSING   an account key with its origin, and a master key, are keys a signer finds; a
//!             descriptor of its account's own script type is on its path;
//!   BREAKING  an account key (depth 3) without its origin is one a signer cannot find, alone or
//!             in a multipath key; a single-key descriptor of another type than its path's is named,
//!             with its account path and the type to give;
//!   NEUTRAL   a plain public key, a master key's path and a multisig on a BIP 48 path are none of
//!             this module's concern;
//!   INVERSE   the four purposes and the four single-key types, both ways: refused exactly when they
//!             differ;
//!   DERIVED   the account path is written with h, from the origin and as far as the account, whatever
//!             follows it.

use std::str::FromStr as _;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::NetworkKind;
use bmk_inputs::account::{off_purpose, type_name, without_origin};
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey as _};

fn master() -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[7; 32]).expect("master")
}

fn account(path: &str) -> (String, Xpub) {
    let secp = Secp256k1::new();
    let m = master();
    let x = Xpub::from_priv(&secp, &m.derive_priv(&secp, &DerivationPath::from_str(path).expect("path")).expect("d"));
    (m.fingerprint(&secp).to_string(), x)
}

fn d(text: &str) -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(text).expect("descriptor")
}

fn any_without_origin(text: &str) -> bool {
    !d(text).for_each_key(|k| !without_origin(k))
}

#[test]
fn passing_an_account_key_with_its_origin_and_a_master_key_are_found_and_on_their_path() {
    let (fp, x) = account("m/84h/1h/0h");
    assert!(!any_without_origin(&format!("wpkh([{fp}/84h/1h/0h]{x}/0/*)")));
    let m = Xpub::from_priv(&Secp256k1::new(), &master());
    assert!(!any_without_origin(&format!("wpkh({m}/0/*)")), "a master key needs no origin");
    assert_eq!(off_purpose(&d(&format!("wpkh([{fp}/84h/1h/0h]{x}/0/*)"))), None);
}

#[test]
fn breaking_an_account_key_without_its_origin_and_a_type_off_its_path_are_named() {
    let (fp, x) = account("m/84h/1h/0h");
    assert!(any_without_origin(&format!("wpkh({x}/0/*)")));
    assert!(any_without_origin(&format!("wpkh({x}/<0;1>/*)")), "a multipath key too");
    let (fp44, x44) = account("m/44h/1h/0h");
    assert_eq!(
        off_purpose(&d(&format!("wpkh([{fp44}/44h/1h/0h]{x44}/0/*)"))),
        Some(("m/44h/1h/0h".to_string(), "pkh"))
    );
    assert_eq!(
        off_purpose(&d(&format!("sh(wpkh([{fp}/84h/1h/0h]{x}/1/*))"))),
        Some(("m/84h/1h/0h".to_string(), "wpkh"))
    );
}

#[test]
fn neutral_a_plain_key_a_master_path_and_a_bip48_multisig_are_none_of_its_concern() {
    let (fp, x) = account("m/48h/1h/0h/2h");
    let k = x.public_key;
    assert!(!any_without_origin(&format!("wpkh({k})")), "a plain key carries no derivation to find");
    let m = Xpub::from_priv(&Secp256k1::new(), &master());
    for t in ["pkh", "wpkh"] {
        assert_eq!(off_purpose(&d(&format!("{t}({m}/0/*)"))), None, "{t}: m/0 names no purpose");
    }
    let multi = format!("wsh(sortedmulti(1,[{fp}/48h/1h/0h/2h]{x}/0/*,[{fp}/48h/1h/0h/2h]{x}/1/*))");
    assert_eq!(off_purpose(&d(&multi)), None);
    assert_eq!(type_name(&d(&multi)), None);
}

#[test]
fn inverse_the_four_purposes_and_the_four_single_key_types_both_ways() {
    let types = [("pkh", "pkh(", ")"), ("sh(wpkh)", "sh(wpkh(", "))"), ("wpkh", "wpkh(", ")"), ("tr", "tr(", ")")];
    for (purpose, own) in [(44, "pkh"), (49, "sh(wpkh)"), (84, "wpkh"), (86, "tr")] {
        let (fp, x) = account(&format!("m/{purpose}h/1h/0h"));
        for (name, open, close) in types {
            let desc = d(&format!("{open}[{fp}/{purpose}h/1h/0h]{x}/0/*{close}"));
            assert_eq!(type_name(&desc), Some(name));
            let expected = (name != own).then(|| (format!("m/{purpose}h/1h/0h"), own));
            assert_eq!(off_purpose(&desc), expected, "{name} on {purpose}");
        }
    }
}

#[test]
fn derived_the_account_path_is_written_with_h_as_far_as_the_account() {
    let (fp, x) = account("m/44h/0h/5h/0");
    // An origin that goes one step past the account: the path named stops at the account.
    let desc = d(&format!("wpkh([{fp}/44h/0h/5h/0]{x}/*)"));
    assert_eq!(off_purpose(&desc), Some(("m/44h/0h/5h".to_string(), "pkh")));
}
