//! Correction of audit 3, lot "suite-b", after lot "suite-a" (n° 3): a BIP 38 encrypted private key
//! (`6P...`, 58 base58 characters) and an extended private key cut by a line break, pasted or opened in
//! the window, in five families. The window's `wallet` command refuses both as secrets before anything
//! is read, comment lines included, and repeats nothing of them: the page then empties the field and
//! the files (personal.js, readWallet; desktop/dev/fix3-suite-page.test.mjs, section F). An address,
//! a descriptor or an extended public key, whole or wrapped, is never taken for one.
//!
//!   PASSING   a BIP 38 key of each kind, and an extended private key (xprv, tprv, zprv) cut by a line
//!             break, a carriage return, spaces or a blank line, are refused as secrets, pasted or opened
//!   BREAKING  on a comment line, after an address or in a list, still refused, and no refusal repeats
//!             twelve characters of the key or of one of its pieces
//!   NEUTRAL   addresses, descriptors and an extended public key are still read; the extended public
//!             key wrapped, a key whose checksum fails and prose about keys are no secret
//!   INVERSE   the same key whole, cut or wrapped in a descriptor gives the same refusal, and its
//!             extended public key cut the same way gives none
//!   DERIVED   the window names a key exactly where the kit's own rule does (contains_private_key)
//!
//! Keys made here from fixed bytes (no real key), as lot suite-a's tests make them; BIP 84's account
//! key of the public test phrase.

use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Address, Network, NetworkKind};
use bmk_desktop::personal::wallet;
use bmk_inputs::secrets::{contains_private_key, Secret};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

/// BIP 84's account key of the "abandon ... about" test phrase, with its origin (public test data).
const ACCOUNT: &str = "[73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";

/// The receiving address `i` of the account.
fn address(i: u32) -> String {
    let d = Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({ACCOUNT}/0/*)")).expect("descriptor");
    let script = d.at_derivation_index(i).expect("index").script_pubkey();
    Address::from_script(&script, Network::Bitcoin).expect("address").to_string()
}

/// A BIP 38 key: `0x01`, `0x42` (or `0x43` made by EC multiplication), its flag byte, four bytes of
/// address hash and 32 bytes, in base58check.
fn bip38(ec: bool, flag: u8, seed: u8) -> String {
    let mut payload = vec![0x01, if ec { 0x43 } else { 0x42 }, flag];
    payload.extend([seed; 4]);
    payload.extend((0..32u8).map(|i| i.wrapping_mul(seed).wrapping_add(11)));
    let key = bitcoin::base58::encode_check(&payload);
    assert!(key.starts_with("6P") && key.len() == 58, "the form BIP 38 gives: {key}");
    key
}

fn bip38_keys() -> Vec<String> {
    vec![bip38(false, 0xc0, 21), bip38(false, 0xe0, 22), bip38(true, 0x00, 23), bip38(true, 0x24, 24)]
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
    vec![xprv(NetworkKind::Main, 31).to_string(), xprv(NetworkKind::Test, 32).to_string(), zprv(33)]
}

/// `key` cut by `separator` at every eleventh character from the fifth, and in three pieces.
fn cuts(key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for at in (5..key.len() - 1).step_by(11) {
        for separator in ["\n", "\r\n", "\n    ", " ", "\n\n"] {
            out.push(format!("{}{separator}{}", &key[..at], &key[at..]));
        }
    }
    let third = key.len() / 3;
    out.push(format!("{}\n{}\n{}", &key[..third], &key[third..2 * third], &key[2 * third..]));
    out
}

/// The window's answers to `text`: pasted, and opened as a file.
fn answers(text: &str) -> [Result<Value, Value>; 2] {
    [
        wallet(&json!({ "network": "bitcoin", "text": text, "files": [] })),
        wallet(&json!({ "network": "bitcoin", "text": "", "files": [{ "name": "wallet.txt", "text": text }] })),
    ]
}

/// The window refused `text` as a secret, pasted and opened, in its fixed words of private key material.
fn refused_as_key(text: &str) {
    for answer in answers(text) {
        let e = answer.expect_err("refused");
        assert_eq!(e["kind"], "secret", "{text:?}: {e}");
        let message = e["message"].as_str().expect("message");
        assert!(message.contains(Secret::PrivateKey.refusal()), "{message}");
        assert!(message.ends_with("Nothing of it was kept."), "{message}");
    }
}

/// Whether `said` repeats twelve characters in a row of `key`.
fn repeats(said: &str, key: &str) -> bool {
    key.as_bytes().windows(12).any(|w| said.contains(std::str::from_utf8(w).expect("base58")))
}

// Fixed in 0.1.3: the kit names these keys (lot suite-a, bmk-inputs secrets.rs, holds_key_in_pieces), and the
// window's no_secret asks the kit's contains_private_key of the whole text, comment lines included.
#[test]
fn passing_a_bip38_key_and_an_extended_private_key_cut_by_a_line_break_are_refused_as_secrets_pasted_or_opened() {
    for key in bip38_keys() {
        refused_as_key(&key);
        for text in cuts(&key) {
            refused_as_key(&text);
        }
    }
    for key in extended_keys() {
        for text in cuts(&key) {
            refused_as_key(&text);
        }
    }
}

#[test]
fn breaking_on_a_comment_line_after_an_address_or_in_a_list_still_refused_and_never_repeated() {
    let (a, b) = (address(0), address(1));
    let keys: Vec<String> = bip38_keys().into_iter().chain(extended_keys()).collect();
    for key in &keys {
        let wrapped = format!("{}\n{}", &key[..30], &key[30..]);
        for text in [
            format!("{a}\n# my key {key}\n{b}\n"),
            format!("{a} # {key}\n{b}\n"),
            format!("{a}\n{wrapped}\n{b}\n"),
            format!("# {wrapped}\n{a}\n"),
        ] {
            refused_as_key(&text);
            for answer in answers(&text) {
                let said = answer.expect_err("refused").to_string();
                assert!(!repeats(&said, key), "a piece of the key is repeated: {said}");
            }
        }
    }
}

#[test]
fn neutral_addresses_descriptors_and_an_extended_public_key_are_read_and_no_look_alike_is_a_secret() {
    let (a, b) = (address(0), address(1));
    // Pasted or opened, as the guide says to give them (find-your-public-data.md: "paste or open it"),
    // the extended public key with its origin included: opened, it was read as an address list until the
    // single pass of 0.1.3 found it (personal.rs, wallet: its lines are now read as the pasted ones).
    for (text, read) in [
        (format!("{a}\n{b}\n"), 2),
        (format!("wpkh({ACCOUNT}/0/*)\nwpkh({ACCOUNT}/1/*)\n"), 2),
        (format!("{ACCOUNT}\n"), 2),
        (format!("\u{feff}{ACCOUNT}\r\n{a}\r\n"), 3),
    ] {
        for answer in answers(&text) {
            let v = answer.unwrap_or_else(|e| panic!("{text:?}: {e}"));
            assert!(v["descriptors"].as_array().map_or(0, Vec::len) >= read, "{text:?}: {v}");
        }
    }
    // The extended public key wrapped, a BIP 38 key whose checksum fails, prose about keys: no secret.
    let xpub = ACCOUNT.split(']').nth(1).expect("key");
    let mut broken = bip38(false, 0xc0, 21);
    broken.replace_range(20..21, if &broken[20..21] == "a" { "b" } else { "a" });
    for text in [
        format!("{}\n{}\n", &xpub[..40], &xpub[40..]),
        format!("{broken}\n"),
        "# 6P is the start of a BIP 38 key, xprv of an extended private one\n".to_string(),
    ] {
        for answer in answers(&text) {
            if let Err(e) = answer {
                assert_ne!(e["kind"], "secret", "{text:?}: {e}");
            }
        }
    }
}

#[test]
fn inverse_the_same_key_whole_cut_or_in_a_descriptor_gives_the_same_refusal_and_its_xpub_cut_none() {
    let secp = Secp256k1::new();
    for seed in [41u8, 42] {
        let key = xprv(NetworkKind::Main, seed);
        let text = key.to_string();
        let said =
            |t: &str| answers(t).map(|a| a.expect_err("refused")["message"].as_str().expect("message").to_string());
        let whole = said(&text);
        for other in
            [format!("{}\n{}", &text[..50], &text[50..]), format!("wpkh({}\n{}/0/*)", &text[..50], &text[50..])]
        {
            assert_eq!(said(&other), whole, "{other:?}");
        }
        let public = Xpub::from_priv(&secp, &key).to_string();
        for cut in cuts(&public) {
            for answer in answers(&cut) {
                if let Err(e) = answer {
                    assert_ne!(e["kind"], "secret", "{cut:?}: {e}");
                }
            }
        }
    }
}

#[test]
fn derived_the_window_names_a_key_exactly_where_the_kit_s_own_rule_does() {
    let a = address(0);
    let mut corpus: Vec<String> = Vec::new();
    for key in bip38_keys().into_iter().chain(extended_keys()) {
        corpus.push(key.clone());
        corpus.extend(cuts(&key).into_iter().take(6));
        corpus.push(format!("{a}\n# {key}\n"));
    }
    let public = ACCOUNT.split(']').nth(1).expect("key").to_string();
    corpus.extend([
        a.clone(),
        public.clone(),
        format!("{}\n{}", &public[..55], &public[55..]),
        format!("wpkh({ACCOUNT}/0/*)"),
    ]);
    for text in &corpus {
        let kit = contains_private_key(text);
        for answer in answers(text) {
            let secret = answer.as_ref().err().is_some_and(|e| e["kind"] == "secret");
            assert_eq!(secret, kit, "{text:?}: {answer:?}");
        }
    }
}
