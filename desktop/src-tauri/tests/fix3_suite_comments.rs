//! Correction of audit 3, lot "suite-b": what the window's `wallet` command makes of a comment line, in
//! five families. The rule is the kit's parsers' own (README, "No keys"): private key material is
//! refused wherever it is written, comment lines included, since its form (a checksum, a prefix and a
//! length, a mini key's own check) is never prose; a recovery phrase is looked for outside the comments,
//! since a comment is prose and twelve ordinary words of it are no phrase (classification.md, section 5,
//! and correction-secrets.md, section 7, of the third audit); a `#` followed by a digit numbers a word
//! (`#1 abandon`) and starts no comment. And what one of the kit's parsers refuses as a secret, the
//! window refuses as a secret: the page then empties the field and the files.
//!
//! Test keys only, made here from fixed bytes; BIP 84's account key of the "abandon ... about" test
//! phrase, public.

use std::str::FromStr as _;

use bitcoin::bip32::Xpriv;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Address, Network, NetworkKind, PrivateKey};
use bmk_desktop::personal::{outside_comments, wallet};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::parse_descriptor_file_noting;
use bmk_inputs::secrets::{Secret, HEX_KEY_REFUSAL};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

/// BIP 84's account key of the "abandon ... about" test phrase, with its origin (public test data).
const ACCOUNT: &str = "[73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
/// Thirteen ordinary words, none of fewer than three letters: what a person writes on a comment line.
const PROSE: &str =
    "receiving addresses exported from sparrow wallet during december before moving coins somewhere safer";
/// The words of BIP 39's own test phrase, public: the form of a recovery phrase.
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// The receiving address `i` of the account.
fn address(i: u32) -> String {
    let d = Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({ACCOUNT}/0/*)")).expect("descriptor");
    let script = d.at_derivation_index(i).expect("index").script_pubkey();
    Address::from_script(&script, Network::Bitcoin).expect("address").to_string()
}

/// The window's answers to `text`: pasted, and opened as a file.
fn answers(text: &str) -> [Result<Value, Value>; 2] {
    [
        wallet(&json!({ "network": "bitcoin", "text": text, "files": [] })),
        wallet(&json!({ "network": "bitcoin", "text": "", "files": [{ "name": "wallet.txt", "text": text }] })),
    ]
}

fn wif() -> String {
    PrivateKey::new(SecretKey::from_slice(&[0x5c; 32]).expect("key"), NetworkKind::Main).to_wif()
}

fn xprv() -> String {
    Xpriv::new_master(NetworkKind::Main, &[0x5d; 32]).expect("master").to_string()
}

/// A Casascius mini key: `S` and 29 base58 characters whose SHA-256 with `?` starts with a zero byte.
fn mini_key() -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    for n in 0u32.. {
        let seed = sha256::Hash::hash(format!("fix3 suite-b mini key {n}").as_bytes()).to_byte_array();
        let key: String =
            std::iter::once('S').chain(seed[..29].iter().map(|b| ALPHABET[usize::from(*b) % 58] as char)).collect();
        if sha256::Hash::hash(format!("{key}?").as_bytes()).to_byte_array()[0] == 0 {
            return key;
        }
    }
    unreachable!()
}

fn hex_key() -> String {
    sha256::Hash::hash(b"fix3 suite-b hex key").to_byte_array().iter().map(|b| format!("{b:02x}")).collect()
}

/// The comments a person writes around an address list: a line of prose, prose after an address, prose
/// over two lines.
fn commented_lists() -> Vec<String> {
    let (a, b) = (address(0), address(1));
    vec![
        format!("# {PROSE}\n{a}\n{b}\n"),
        format!("{a} # {PROSE}\n{b}\n"),
        format!("# receiving addresses exported from sparrow wallet\n# during december before moving coins somewhere safer\n{a}\n{b}\n"),
        format!("\u{feff}# {PROSE}\r\n{a}\r\n{b}\r\n"),
        format!("  \t# {PROSE}\n{a}\n\n{b}  # {PROSE}\n"),
    ]
}

fn read_count(answer: &Result<Value, Value>) -> usize {
    match answer {
        Ok(v) => v["descriptors"].as_array().map_or(0, Vec::len),
        Err(e) => panic!("refused: {e}"),
    }
}

// Fixed in 0.1.3: the window's no_secret looks for a recovery phrase outside the comments, as the kit's
// parsers do (desktop/src-tauri/src/personal.rs, no_secret and outside_comments).
#[test]
fn passing_an_address_list_with_a_comment_of_twelve_ordinary_words_is_read_pasted_or_opened() {
    for text in commented_lists() {
        for answer in answers(&text) {
            assert_eq!(read_count(&answer), 2, "{text:?}");
        }
    }
}

#[test]
fn breaking_a_private_key_on_a_comment_line_and_a_phrase_outside_one_are_still_refused_as_secrets() {
    let a = address(0);
    for key in [wif(), xprv(), mini_key()] {
        for text in [format!("{a}\n# my key {key}\n"), format!("{a} # {key}\n"), format!("# {key}\n{a}\n")] {
            for answer in answers(&text) {
                let e = answer.expect_err("refused");
                assert_eq!(e["kind"], "secret", "{text}: {e}");
                let message = e["message"].as_str().expect("message");
                assert!(message.contains(Secret::PrivateKey.refusal()), "{message}");
                assert!(message.ends_with("Nothing of it was kept."), "{message}");
                assert!(!e.to_string().contains(&key[..12]), "the key is repeated: {e}");
            }
        }
    }
    // A phrase on a line that is no comment, alone, after an address, or one word per line; and a phrase
    // numbered `#1`, `#2`...: a `#` followed by a digit numbers a word and starts no comment.
    let numbered: Vec<String> = PHRASE.split(' ').enumerate().map(|(i, w)| format!("#{} {w}", i + 1)).collect();
    for text in [
        format!("{a}\n{PHRASE}\n"),
        format!("# {PROSE}\n{PHRASE}\n"),
        format!("{a}\n{}\n", PHRASE.replace(' ', "\n")),
        format!("{a}\n# a note\n{}\n", PHRASE.replace(' ', "\n# x\n")),
        format!("{}\n{a}\n", numbered.join("\n")),
        format!("{a} {}\n", numbered.join(" ")),
    ] {
        for answer in answers(&text) {
            let e = answer.expect_err("refused");
            assert_eq!(e["kind"], "secret", "{text}: {e}");
            assert!(e["message"].as_str().expect("message").contains(Secret::RecoveryPhrase.refusal()), "{e}");
        }
    }
}

#[test]
fn neutral_a_text_without_a_comment_is_read_or_refused_as_before() {
    let (a, b) = (address(0), address(1));
    for answer in answers(&format!("{a}\n{b}\n")) {
        assert_eq!(read_count(&answer), 2);
    }
    for answer in answers(&format!("wpkh({ACCOUNT}/0/*)\n")) {
        assert!(read_count(&answer) >= 1);
    }
    for (text, refusal) in [
        (PHRASE.to_string(), Secret::RecoveryPhrase.refusal()),
        (PHRASE.replace(' ', "\n"), Secret::RecoveryPhrase.refusal()),
        (format!("{a}\n{}\n", hex_key()), HEX_KEY_REFUSAL),
        (format!("{a}\n{} # mine\n", hex_key()), HEX_KEY_REFUSAL),
        (wif(), Secret::PrivateKey.refusal()),
    ] {
        for answer in answers(&text) {
            let e = answer.expect_err("refused");
            assert_eq!(e["kind"], "secret", "{text}: {e}");
            assert!(e["message"].as_str().expect("message").contains(refusal), "{e}");
        }
    }
    // A transaction id in a comment is prose, as before.
    for answer in answers(&format!("# paid by {}\n{a}\n", hex_key())) {
        assert_eq!(read_count(&answer), 1);
    }
}

#[test]
fn inverse_the_kit_s_own_parsers_read_the_same_comments_and_refuse_the_same_keys() {
    for text in commented_lists() {
        let read = parse_address_list(&text, Network::Bitcoin, "list").unwrap_or_else(|e| panic!("{text:?}: {e}"));
        assert_eq!(read.len(), 2, "{text:?}");
    }
    // A descriptor file with a comment of prose: the kit's parser reads it, and the window too.
    let file = format!("# {PROSE}\nwpkh({ACCOUNT}/0/*)\n# {PROSE}\nwpkh({ACCOUNT}/1/*)\n");
    let parsed = parse_descriptor_file_noting(&file, Network::Bitcoin, "file").expect("read by the kit");
    assert_eq!(parsed.descriptors.len(), 2);
    for answer in answers(&file) {
        assert_eq!(read_count(&answer), 2, "{file}");
    }
    // A key on a comment line: refused by the kit's parser, and by the window, both as private key material.
    for key in [wif(), xprv(), mini_key()] {
        let text = format!("{}\n# {key}\n", address(0));
        let e = parse_address_list(&text, Network::Bitcoin, "list").expect_err("refused by the kit");
        assert_eq!(e.message, Secret::PrivateKey.refusal());
        for answer in answers(&text) {
            assert_eq!(answer.expect_err("refused by the window")["kind"], "secret");
        }
    }
}

#[test]
fn derived_the_window_refuses_as_a_secret_whatever_the_kit_s_parsers_refuse_as_one_and_reads_what_they_read() {
    let (a, b) = (address(0), address(1));
    let secrets = [Secret::PrivateKey.refusal(), Secret::RecoveryPhrase.refusal(), HEX_KEY_REFUSAL];
    let mut corpus = commented_lists();
    for key in [wif(), xprv(), mini_key(), hex_key()] {
        corpus.push(format!("{a}\n# {key}\n"));
        corpus.push(format!("{a}\n{key}\n"));
        corpus.push(format!("{a} # {key}\n{b}\n"));
    }
    corpus.extend([
        format!("{a}\n{PHRASE}\n"),
        format!("{a}\n{}\n", PHRASE.replace(' ', "\n")),
        // A phrase written on comment lines is prose by the rule, for the kit as for the window.
        format!("{a}\n{}\n", PHRASE.split(' ').map(|w| format!("# {w}")).collect::<Vec<_>>().join("\n")),
        format!("{a} # {PHRASE}\n"),
        format!("# {PHRASE}\n{a}\n"),
    ]);
    for text in &corpus {
        let kit = parse_address_list(text, Network::Bitcoin, "list");
        let kit_secret = kit.as_ref().err().is_some_and(|e| secrets.contains(&e.message.as_str()));
        for answer in answers(text) {
            match (&kit, &answer) {
                (Ok(_), Ok(_)) => {}
                (Ok(_), Err(e)) => panic!("the kit reads {text:?}, the window refuses it: {e}"),
                (Err(_), Ok(v)) => panic!("the kit refuses {text:?}, the window reads it: {v}"),
                (Err(_), Err(e)) => {
                    assert_eq!(e["kind"] == "secret", kit_secret, "{text:?}: {e}");
                    let said = e.to_string();
                    assert!(!said.contains("sparrow") && !said.contains("abandon"), "a comment is repeated: {said}");
                }
            }
        }
    }
    // A descriptor followed by what looks like a comment of a phrase: the kit's parser of descriptors refuses
    // the whole line as a phrase, and the window says it is a secret.
    for answer in answers(&format!("wpkh({ACCOUNT}/0/*) # {PHRASE}\n")) {
        let e = answer.expect_err("refused");
        assert_eq!(e["kind"], "secret", "{e}");
    }
    // What is looked at: the lines outside the comments, a checksum kept, a numbered word kept, a JSON
    // document whole.
    let checksummed = "wpkh([73c5da0a/84h/0h/0h]xpub/0/*)#abcdefgh # a note\n# a comment\n#1 word\n";
    assert_eq!(outside_comments(checksummed), "wpkh([73c5da0a/84h/0h/0h]xpub/0/*)#abcdefgh \n#1 word\n");
    let json = "{\n  \"label\": \"wallet # 1\"\n}\n";
    assert_eq!(outside_comments(json), json);
}
