//! Correction of audit 3, lot "suite-a", n° 3: a BIP 38 encrypted private key (`6P...`, 58
//! base58 characters) and an extended private key cut by a line break are named as private key
//! material by every parser of the kit, without naming an address, a descriptor or an extended
//! public key, whole or wrapped. And the rule that keeps a secret out of a file's name
//! ([`path_holds_secret`], n° 1), which the command lines apply.
//!
//!   PASSING   a BIP 38 key of each kind, and an extended private key (xprv, tprv, zprv) cut
//!             anywhere by a line break, a carriage return, spaces or a blank line, are named by
//!             every parser, comment lines and descriptor wrappers included
//!   BREAKING  no refusal repeats twelve characters of the key or of one of its pieces, and an
//!             address list that holds one is refused as a whole, before any address is read
//!   NEUTRAL   addresses of every type, the proof's descriptors, extended public keys whole or
//!             wrapped, and keys whose checksum fails are not named
//!   INVERSE   the same key whole, cut or wrapped in a descriptor gives the same refusal, and its
//!             extended public key cut the same way gives none
//!   DERIVED   find_secret, contains_private_key, holds_key_in_pieces, arguments_hold_secret and
//!             path_holds_secret agree; a path is read component by component
//!
//! Data: keys made here from fixed bytes (no real key); the proof's public descriptors and
//! addresses, and the first addresses of the public test phrase (BIP 44, 49, 84, 86).

use std::path::Path;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Network, NetworkKind};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file};
use bmk_inputs::disclosure::parse_disclosed_xpub;
use bmk_inputs::secrets::{
    arguments_hold_secret, contains_private_key, find_secret, holds_key_in_pieces, path_holds_secret, Secret,
};
use bmk_inputs::xpub::parse_xpub;
use bmk_inputs::InputError;

const DESCRIPTORS: &str = include_str!("../../../examples/mainnet-proof-2026-12/descriptors.txt");
const ADDRESSES: [&str; 6] = [
    "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
    "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
    "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf",
    "bc1qh8djgs082hdzvj74kzrf6clwdpv78jarjqty6a",
    "BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU",
];

/// A BIP 38 key: `0x01`, `0x42` (or `0x43` made by EC multiplication), its flag byte, four bytes
/// of address hash and 32 bytes, in base58check.
fn bip38(ec: bool, flag: u8, seed: u8) -> String {
    let mut payload = vec![0x01, if ec { 0x43 } else { 0x42 }, flag];
    payload.extend([seed; 4]);
    payload.extend((0..32u8).map(|i| i.wrapping_mul(seed).wrapping_add(7)));
    let key = bitcoin::base58::encode_check(&payload);
    assert!(key.starts_with("6P") && key.len() == 58, "the form BIP 38 gives: {key}");
    key
}

fn bip38_keys() -> Vec<String> {
    vec![bip38(false, 0xc0, 1), bip38(false, 0xe0, 2), bip38(true, 0x00, 3), bip38(true, 0x20, 4), bip38(true, 0x04, 5)]
}

fn xprv(kind: NetworkKind, seed: u8) -> Xpriv {
    Xpriv::new_master(kind, &[seed; 32]).expect("master")
}

/// An extended private key of the main network re-encoded with SLIP-132's zprv version.
fn zprv(seed: u8) -> String {
    let mut payload = bitcoin::base58::decode_check(&xprv(NetworkKind::Main, seed).to_string()).expect("xprv");
    payload[..4].copy_from_slice(&[0x04, 0xb2, 0x43, 0x0c]);
    let key = bitcoin::base58::encode_check(&payload);
    assert!(key.starts_with("zprv") && key.len() == 111, "{key}");
    key
}

fn extended_keys() -> Vec<String> {
    vec![xprv(NetworkKind::Main, 1).to_string(), xprv(NetworkKind::Test, 2).to_string(), zprv(3)]
}

/// `key` cut at `at` by `separator`.
fn cut(key: &str, at: usize, separator: &str) -> String {
    format!("{}{separator}{}", &key[..at], &key[at..])
}

const SEPARATORS: [&str; 5] = ["\n", "\r\n", "\n    ", " ", "\n\n"];

/// Every way the tests cut `key`: at each seventh character from the fourth, by every separator,
/// and in three pieces.
fn cuts(key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for at in (4..key.len() - 1).step_by(7) {
        for sep in SEPARATORS {
            out.push(cut(key, at, sep));
        }
    }
    let third = key.len() / 3;
    out.push(format!("{}\n{}\n{}", &key[..third], &key[third..2 * third], &key[2 * third..]));
    out
}

/// The refusals of every parser of the kit given `text` (on the main network, and on testnet for
/// tprv), each as its whole message.
fn refusals(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for network in [Network::Bitcoin, Network::Testnet] {
        let errors: Vec<Option<InputError>> = vec![
            parse_address_list(text, network, "list").err(),
            parse_address_list(&format!("{}\n{text}\n", ADDRESSES[0]), network, "list").err(),
            parse_descriptor(text, network, "d").err(),
            parse_descriptor_file(text, network, "file").err(),
            parse_descriptor_file(&format!("# a comment\n{text}\n"), network, "file").err(),
            parse_xpub(text, network, "x").err(),
            parse_disclosed_xpub(text, network, "y").err(),
        ];
        out.extend(errors.into_iter().map(|e| e.map(|e| e.to_string()).unwrap_or_default()));
    }
    out
}

/// What of `key` a message repeats: twelve characters in a row.
fn repeated(message: &str, key: &str) -> Option<String> {
    let chars: Vec<char> = key.chars().filter(|c| !c.is_whitespace()).collect();
    chars.windows(12).map(|w| w.iter().collect::<String>()).find(|run| message.contains(run.as_str()))
}

#[test]
fn passing_a_bip38_key_of_each_kind_and_an_extended_private_key_cut_anywhere_are_named_by_every_parser() {
    for key in bip38_keys() {
        assert_eq!(find_secret(&key), Some(Secret::PrivateKey), "{key}");
        for (i, e) in refusals(&key).iter().enumerate() {
            assert!(e.contains("private key material"), "parser {i} on a BIP 38 key: {e:?}");
        }
        // On a line of its own after an address, or in a comment.
        assert!(contains_private_key(&format!("{}\n# my key {key}\n", ADDRESSES[0])));
    }
    for key in extended_keys() {
        for text in cuts(&key) {
            assert_eq!(find_secret(&text), Some(Secret::PrivateKey), "{text:?}");
            for (i, e) in refusals(&text).iter().enumerate() {
                assert!(e.contains("private key material"), "parser {i} on a cut key: {e:?}");
            }
        }
    }
    // A BIP 38 key wrapped too.
    for key in bip38_keys() {
        for text in cuts(&key) {
            assert!(holds_key_in_pieces(&text), "{text:?}");
        }
    }
}

#[test]
fn breaking_no_refusal_repeats_the_key_or_a_piece_and_a_list_holding_one_is_refused_before_any_address() {
    let mut texts: Vec<String> = bip38_keys();
    for key in extended_keys() {
        texts.extend(cuts(&key));
    }
    for text in &texts {
        for e in refusals(text) {
            assert_eq!(repeated(&e, text), None, "{e}");
        }
    }
    // The first piece of a cut key, alone on its line, is not "not a valid Bitcoin address" at that
    // line: the list is refused as private key material before any line is read.
    let key = xprv(NetworkKind::Main, 9).to_string();
    let list = format!("{}\n{}\n{}\n{}\n", ADDRESSES[0], &key[..60], &key[60..], ADDRESSES[2]);
    let e = parse_address_list(&list, Network::Bitcoin, "list").expect_err("refused");
    assert_eq!(e.input, "list", "no one line holds the key: the list is named");
    assert!(e.message.contains("private key material"), "{e}");
    // A key whole on a line after an invalid line is named at its own line, not the invalid one.
    let list = format!("not-an-address\n{}\n", bip38_keys()[0]);
    let e = parse_address_list(&list, Network::Bitcoin, "list").expect_err("refused");
    assert_eq!(e.input, "list, line 2");
    assert!(e.message.contains("private key material"), "{e}");
}

#[test]
fn neutral_addresses_descriptors_extended_public_keys_whole_or_wrapped_and_failed_checksums_are_not_named() {
    for a in ADDRESSES {
        assert_eq!(find_secret(a), None, "{a}");
        assert!(!holds_key_in_pieces(a));
    }
    assert_eq!(find_secret(&ADDRESSES.join("\n")), None);
    assert!(parse_address_list(&ADDRESSES[..5].join("\n"), Network::Bitcoin, "list").is_ok());
    assert_eq!(find_secret(DESCRIPTORS), None);
    assert!(parse_descriptor_file(DESCRIPTORS, Network::Bitcoin, "file").is_ok());
    let secp = Secp256k1::new();
    for kind in [NetworkKind::Main, NetworkKind::Test] {
        let xpub = Xpub::from_priv(&secp, &xprv(kind, 4)).to_string();
        for text in std::iter::once(xpub.clone()).chain(cuts(&xpub)) {
            assert_eq!(find_secret(&text), None, "{text:?}");
        }
    }
    // A BIP 38 form whose checksum fails, and an extended private key's prefix with 107 other
    // characters, are not keys: their checksum is what names a key in pieces.
    let mut bad = bip38_keys()[0].clone().into_bytes();
    bad[30] = if bad[30] == b'z' { b'y' } else { b'z' };
    let bad = String::from_utf8(bad).expect("ascii");
    assert!(!holds_key_in_pieces(&bad) && find_secret(&bad).is_none(), "{bad}");
    let fake = format!("xprv{}", "9".repeat(50));
    assert!(!holds_key_in_pieces(&cut(&fake, 20, "\n")));
    // Words that start as a prefix does, in prose.
    for prose in ["# xprv keys are refused here\n", "6P is the start of a BIP 38 key\n", "Vprv Uprv Yprv Zprv\n"] {
        assert_eq!(find_secret(prose), None, "{prose}");
    }
}

#[test]
fn inverse_the_same_key_whole_cut_or_in_a_descriptor_gives_one_refusal_and_its_public_key_cut_alike_none() {
    let secp = Secp256k1::new();
    for seed in [5u8, 6] {
        let private = xprv(NetworkKind::Main, seed);
        let public = Xpub::from_priv(&secp, &private).to_string();
        let private = private.to_string();
        let whole = parse_descriptor(&format!("wpkh({private}/0/*)"), Network::Bitcoin, "d").expect_err("whole");
        for at in [10, 55, 100] {
            let wrapped = format!("wpkh({}/0/*)", cut(&private, at, "\n"));
            let e = parse_descriptor(&wrapped, Network::Bitcoin, "d").expect_err("cut");
            assert_eq!(e.message, whole.message, "the same refusal, cut or not");
            assert_eq!(e.message, Secret::PrivateKey.refusal());
            let public_wrapped = format!("wpkh({}/0/*)", cut(&public, at, "\n"));
            assert_eq!(find_secret(&public_wrapped), None, "its public key, cut alike, is not named");
        }
    }
}

#[test]
fn derived_the_rules_of_every_gate_agree_and_a_path_is_read_component_by_component() {
    let mut keys: Vec<String> = bip38_keys();
    for key in extended_keys() {
        keys.extend(cuts(&key).into_iter().take(10));
    }
    for text in &keys {
        assert!(holds_key_in_pieces(text) || contains_private_key(text), "{text:?}");
        assert!(contains_private_key(text));
        assert_eq!(find_secret(text), Some(Secret::PrivateKey));
        assert!(arguments_hold_secret(&[text.as_str()]));
        // A path whose file name is the key: the command lines make no file of it.
        if !text.contains('/') {
            assert!(path_holds_secret(&Path::new("/tmp/reports").join(text)), "{text:?}");
        }
    }
    // The rule of a path: one component that holds a secret, never the words of several.
    let phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident";
    assert_eq!(find_secret(phrase), Some(Secret::RecoveryPhrase));
    assert!(path_holds_secret(&Path::new("/tmp").join(format!("{phrase}.json"))));
    assert!(path_holds_secret(&Path::new(phrase).join("report.json")), "a folder named by it");
    let deep = Path::new("/home/user/documents/wallets/cold/storage/backup/reports/today/final/check/plan/out.json");
    assert!(!path_holds_secret(deep), "a deep path of plain words is no phrase");
    assert!(find_secret(&deep.to_string_lossy()).is_some(), "read whole, it would be one");
    for a in ADDRESSES {
        assert!(!path_holds_secret(&Path::new("/tmp").join(format!("{a}.json"))));
    }
    let wif = bitcoin::PrivateKey::new(
        bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).expect("key"),
        NetworkKind::Main,
    )
    .to_wif();
    assert!(path_holds_secret(&Path::new("/tmp").join(&wif)));
    for p in [Path::new("/"), Path::new(""), Path::new("."), Path::new("../report.json"), Path::new("-")] {
        assert!(!path_holds_secret(p), "{}", p.display());
    }
}
