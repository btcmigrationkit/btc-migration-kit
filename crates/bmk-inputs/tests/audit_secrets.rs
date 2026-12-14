//! Audit of 2026-12-13: a recovery phrase or a private key given where public data is expected,
//! in the two Coldcard files a scan reads. Five test classes.
//!
//! The README, docs/developers/what-it-does.md and the threat model say that what looks like a recovery phrase is refused, before
//! parsing and without being repeated, where a descriptor, an extended key, an address or a
//! signature is expected; comment lines are prose. The Coldcard files come in through
//! `--descriptor-file`, like a descriptor: before the audit, a phrase written on a line of a
//! multisig setup file, or as a member of a generic export, was skipped and the file accepted.
//! Keys: the BIP 39 test phrase "abandon ... about" and two more masters, as in coldcard.rs.

use std::str::FromStr;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Network;
use bmk_inputs::coldcard::parse_coldcard_export;
use bmk_inputs::coldcard_multisig::parse_coldcard_multisig;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file};
use bmk_inputs::secrets::contains_recovery_phrase;
use bmk_inputs::xpub::parse_xpub;
use bmk_inputs::InputError;
use serde_json::{json, Value};

/// The BIP 39 test phrase (public test data).
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// A SLIP-39 share of its test vectors (20 words, public test data).
const SLIP39_SHARE: &str = "duckling enlarge academic academic agency result length solution fridge kidney coal piece \
     deal husband erode duke ajar critical decision keyboard";
const ABANDON_SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

fn master(seed: &[u8]) -> Xpriv {
    Xpriv::new_master(Network::Bitcoin, seed).expect("master")
}

fn abandon() -> Xpriv {
    master(&Vec::<u8>::from_hex(ABANDON_SEED).expect("hex"))
}

fn xpub_at(m: &Xpriv, path: &str) -> Xpub {
    let secp = Secp256k1::new();
    Xpub::from_priv(&secp, &m.derive_priv(&secp, &DerivationPath::from_str(path).expect("path")).expect("derive"))
}

/// A 2-of-3 P2WSH setup file as the firmware writes it, with `extra` lines after the name.
fn setup_file(extra: &str) -> String {
    let mut t = String::from("# Coldcard Multisig setup file (created on 73C5DA0A)\n#\nName: Vault\n");
    t.push_str(extra);
    t.push_str("Policy: 2 of 3\nFormat: P2WSH\n\nDerivation: m/48'/0'/0'/2'\n\n");
    for m in [abandon(), master(&[0x11; 32]), master(&[0x22; 32])] {
        let fp = Xpub::from_priv(&Secp256k1::new(), &m).fingerprint().to_string().to_uppercase();
        t.push_str(&format!("{fp}: {}\n", xpub_at(&m, "m/48h/0h/0h/2h")));
    }
    t
}

/// A generic export of the "abandon" device with its `bip84` section only, and `extra` members.
fn export(extra: Value) -> String {
    let x = xpub_at(&abandon(), "m/84h/0h/0h");
    let mut v = json!({
        "chain": "BTC", "xfp": "73C5DA0A", "account": 0,
        "bip84": { "name": "p2wpkh", "xfp": x.fingerprint().to_string().to_uppercase(), "deriv": "m/84h/0h/0h", "xpub": x.to_string() },
    });
    for (k, value) in extra.as_object().expect("object") {
        v[k] = value.clone();
    }
    v.to_string()
}

fn no_word_repeated(e: &InputError, secret: &str) -> bool {
    let shown = e.to_string();
    secret.split_whitespace().all(|w| !shown.contains(w))
}

#[test]
fn breaking_a_phrase_on_a_line_of_a_coldcard_setup_file_is_refused_unrepeated() {
    let b = Network::Bitcoin;
    for file in [setup_file(&format!("{PHRASE}\n")), setup_file(&format!("Seed words: {PHRASE}\n"))] {
        for e in [
            parse_coldcard_multisig(&file, b, "descriptor file 1").expect_err("a phrase in the file"),
            parse_descriptor_file(&file, b, "descriptor file 1").expect_err("a phrase in the file"),
        ] {
            assert!(e.message.contains("recovery phrase"), "{e}");
            assert!(no_word_repeated(&e, PHRASE), "{e}");
        }
    }
}

#[test]
fn breaking_a_phrase_in_a_member_of_a_coldcard_generic_export_is_refused_unrepeated() {
    let b = Network::Bitcoin;
    for extra in [json!({ "words": PHRASE }), json!({ "notes": { "backup": [PHRASE] } })] {
        let text = export(extra);
        for e in [
            parse_coldcard_export(&text, b, "descriptor file 1").expect_err("a phrase in the export"),
            parse_descriptor_file(&text, b, "descriptor file 1").expect_err("a phrase in the export"),
        ] {
            assert!(e.message.contains("recovery phrase"), "{e}");
            assert!(no_word_repeated(&e, PHRASE), "{e}");
        }
    }
}

#[test]
fn passing_private_keys_in_either_coldcard_file_are_refused_unrepeated() {
    let b = Network::Bitcoin;
    let xprv =
        abandon().derive_priv(&Secp256k1::new(), &DerivationPath::from_str("m/48h/0h/0h/2h").expect("p")).expect("d");
    let setup = setup_file("").replacen(&xpub_at(&abandon(), "m/48h/0h/0h/2h").to_string(), &xprv.to_string(), 1);
    let e = parse_descriptor_file(&setup, b, "descriptor file 1").expect_err("a private key");
    assert!(e.message.contains("private key material") && !e.to_string().contains(&xprv.to_string()[4..20]), "{e}");
    let text = export(json!({ "xprv": abandon().to_string() }));
    let e = parse_descriptor_file(&text, b, "descriptor file 1").expect_err("a private key");
    assert!(
        e.message.contains("private key material") && !e.to_string().contains(&abandon().to_string()[4..20]),
        "{e}"
    );
}

#[test]
fn neutral_prose_in_the_comment_lines_of_a_setup_file_is_still_read_as_prose() {
    let prose = "the funds were moved from this wallet after the hardware device broke during travel";
    assert!(contains_recovery_phrase(prose), "prose of this shape looks like a phrase");
    let file = setup_file(&format!("# {prose}\n"));
    let w = parse_coldcard_multisig(&file, Network::Bitcoin, "setup").expect("comments are prose");
    let plain = parse_coldcard_multisig(&setup_file(""), Network::Bitcoin, "setup").expect("setup");
    assert_eq!(w.descriptor_text, plain.descriptor_text);
}

#[test]
fn inverse_the_coldcard_files_without_a_secret_read_as_before() {
    let b = Network::Bitcoin;
    let w = parse_coldcard_multisig(&setup_file(""), b, "setup").expect("setup");
    assert!(w.descriptor_text.starts_with("wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]xpub"), "{}", w.descriptor_text);
    assert_eq!(parse_descriptor_file(&setup_file(""), b, "f").expect("file").len(), 1);
    // A short name, labels and keys: nothing of the shape of a phrase.
    let e = parse_coldcard_export(&export(json!({ "notes": "cold storage" })), b, "export").expect("export");
    assert_eq!(e.descriptors.len(), 1);
}

#[test]
fn derived_a_slip39_share_is_refused_as_a_phrase_wherever_a_bip39_phrase_is() {
    let b = Network::Bitcoin;
    assert!(contains_recovery_phrase(SLIP39_SHARE));
    let refused = [
        parse_descriptor(SLIP39_SHARE, b, "descriptor 1").expect_err("descriptor"),
        parse_xpub(SLIP39_SHARE, b, "extended public key 1").expect_err("xpub"),
        parse_descriptor_file(&setup_file(&format!("{SLIP39_SHARE}\n")), b, "descriptor file 1").expect_err("setup"),
        parse_descriptor_file(&export(json!({ "share": SLIP39_SHARE })), b, "descriptor file 1").expect_err("export"),
    ];
    for e in refused {
        assert!(e.message.contains("recovery phrase"), "{e}");
        assert!(no_word_repeated(&e, SLIP39_SHARE), "{e}");
    }
}

/// Red on 0.1.0, fixed (bmk-inputs, `secrets::lines_hold_recovery_phrase`, and the module of wasm/pkg
/// rebuilt): a phrase is most often written one word per line, numbered. The address list and the
/// descriptor file looked for a phrase within one line, so such a file was refused as "not an address"
/// or "not a descriptor" at its first line: nothing was repeated, but the person was not told that what
/// they gave is a recovery phrase. Both now read the phrase across the lines, before any line.
#[test]
fn breaking_a_phrase_written_one_word_per_line_is_named_as_a_recovery_phrase() {
    let b = Network::Bitcoin;
    let numbered: String = PHRASE.split(' ').enumerate().map(|(i, w)| format!("{}. {w}\n", i + 1)).collect();
    let bare: String = PHRASE.split(' ').map(|w| format!("{w}\n")).collect();
    for text in [&numbered, &bare] {
        for e in [
            bmk_inputs::addresses::parse_address_list(text, b, "address list 1").expect_err("not addresses"),
            parse_descriptor_file(text, b, "descriptor file 1").expect_err("not descriptors"),
        ] {
            assert!(no_word_repeated(&e, PHRASE), "{e}");
            assert!(e.message.contains("recovery phrase"), "not named as a phrase: {e}");
        }
    }
}
