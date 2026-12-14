//! Correction of audit 3, lot "secrets": what the window's `wallet` command refuses as a secret from
//! 0.1.3, in five families. A phrase of each of the ten BIP 39 lists, 64 hexadecimal digits and a
//! mini key are refused as secrets (the field and the files then emptied by the page), pasted or
//! opened; a wallet export and a descriptor holding 64 digits as a key are still read; nothing of a
//! secret is repeated.
//!
//! Data: the phrases of `crates/bmk-inputs/tests/audit3_secrets/phrases.json` (public entropy).

use bitcoin::hashes::{sha256, Hash};
use bmk_desktop::personal::wallet;
use serde_json::{json, Value};

const PHRASES: &str = include_str!("../../../crates/bmk-inputs/tests/audit3_secrets/phrases.json");
const ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
/// BIP 84's account key of the "abandon ... about" test phrase, with its origin (public test data).
const ACCOUNT: &str = "[73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
const GENERATOR_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn phrases(list: &str) -> Vec<String> {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    ["nfc", "nfkd"]
        .iter()
        .filter_map(|form| all[list][form].as_array())
        .flatten()
        .map(|p| p.as_str().expect("text").to_string())
        .collect()
}

fn lists() -> Vec<String> {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    all.as_object().expect("lists").keys().cloned().collect()
}

/// The window's answers to `text`: pasted, and opened as a file.
fn answers(text: &str) -> [Result<Value, Value>; 2] {
    [
        wallet(&json!({ "network": "bitcoin", "text": text, "files": [] })),
        wallet(&json!({ "network": "bitcoin", "text": "", "files": [{ "name": "wallet.txt", "text": text }] })),
    ]
}

fn hex_key() -> String {
    sha256::Hash::hash(b"fix3 window hex key").to_byte_array().iter().map(|b| format!("{b:02x}")).collect()
}

fn mini_key() -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    for n in 0u32.. {
        let seed = sha256::Hash::hash(format!("fix3 window mini key {n}").as_bytes()).to_byte_array();
        let key: String =
            std::iter::once('S').chain(seed[..29].iter().map(|b| ALPHABET[usize::from(*b) % 58] as char)).collect();
        if sha256::Hash::hash(format!("{key}?").as_bytes()).to_byte_array()[0] == 0 {
            return key;
        }
    }
    unreachable!()
}

/// Whether `said` repeats something of `secret`: two of its words in a row, a word that is not plain
/// ASCII, or twelve of its characters in a row.
fn repeats(said: &str, secret: &str) -> bool {
    let words: Vec<&str> = secret.split_whitespace().collect();
    let chars: Vec<char> = secret.chars().collect();
    words.windows(2).any(|w| said.contains(&format!("{} {}", w[0], w[1])))
        || words.iter().any(|w| !w.is_ascii() && said.contains(w))
        || chars
            .windows(12)
            .any(|w| !w.iter().any(|c| c.is_whitespace()) && said.contains(&w.iter().collect::<String>()))
}

#[test]
fn passing_a_phrase_of_each_of_the_ten_lists_is_refused_as_a_secret_pasted_or_opened() {
    let mut missed = Vec::new();
    for list in lists() {
        for phrase in phrases(&list) {
            let words: Vec<&str> = phrase.split(' ').collect();
            let mut texts = vec![phrase.clone(), words.join("\n"), words.join("\u{3000}")];
            if words.iter().all(|w| w.chars().count() == 1) {
                texts.push(words.concat());
            }
            for text in texts {
                for answer in answers(&text) {
                    match answer {
                        Err(e) if e["kind"] == "secret" => {}
                        other => missed.push(format!("{list}: {other:?}")),
                    }
                }
            }
        }
    }
    assert!(missed.is_empty(), "{} not named:\n{}", missed.len(), missed[..missed.len().min(10)].join("\n"));
}

#[test]
fn breaking_sixty_four_hex_digits_and_a_mini_key_are_refused_as_secrets_pasted_or_opened() {
    let hex = hex_key();
    for text in [
        hex.clone(),
        format!("0x{hex}"),
        format!("{ADDRESS}\n{hex} # my key\n"),
        mini_key(),
        format!("{ADDRESS}\n# {}\n", mini_key()),
    ] {
        for answer in answers(&text) {
            let e = answer.expect_err("refused");
            assert_eq!(e["kind"], "secret", "{text}: {e}");
            let message = e["message"].as_str().expect("message");
            assert!(message.ends_with("Nothing of it was kept."), "{message}");
        }
    }
    let e = answers(&hex)[0].clone().expect_err("refused");
    assert!(e["message"].as_str().expect("message").contains("64 hexadecimal digits"), "{e}");
}

#[test]
fn neutral_a_wallet_export_and_sixty_four_digits_inside_a_descriptor_are_still_read() {
    // Bitcoin Core's listdescriptors answer, pasted whole, checksums without a digit: its members'
    // names never add up to a phrase.
    let desc = |chain: u8| format!("wpkh({ACCOUNT}/{chain}/*)");
    let export = format!(
        "{{\n  \"wallet_name\": \"cold storage wallet\",\n  \"descriptors\": [\n    {{\n      \"desc\": \"{}\",\n      \
         \"timestamp\": 1690000000,\n      \"active\": true,\n      \"internal\": false,\n      \"range\": [\n        0,\n        \
         999\n      ],\n      \"next\": 0,\n      \"next_index\": 0\n    }},\n    {{\n      \"desc\": \"{}\",\n      \
         \"timestamp\": 1690000000,\n      \"active\": true,\n      \"internal\": true,\n      \"range\": [\n        0,\n        \
         999\n      ],\n      \"next\": 0,\n      \"next_index\": 0\n    }}\n  ]\n}}",
        desc(0),
        desc(1)
    );
    let read = wallet(&json!({ "network": "bitcoin", "text": export, "files": [] })).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read["descriptors"].as_array().map(Vec::len), Some(2), "{read}");
    // An address list in capitals is read.
    let read = wallet(&json!({ "network": "bitcoin", "text": ADDRESS.to_uppercase(), "files": [] }));
    assert!(read.is_ok(), "{read:?}");
    // 64 digits as a Taproot key inside a descriptor: not a secret (the window then asks for the
    // origin a signer needs, which is no refusal of a secret).
    for answer in answers(&format!("tr({GENERATOR_X})")) {
        if let Err(e) = answer {
            assert_ne!(e["kind"], "secret", "{e}");
        }
    }
}

#[test]
fn inverse_a_transaction_id_in_a_comment_is_prose_and_the_list_is_read() {
    let text = format!("# paid by {}\n{ADDRESS} # {}\n", hex_key(), hex_key());
    for answer in answers(&text) {
        let read = answer.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read["descriptors"].as_array().map(Vec::len), Some(1), "{read}");
    }
}

#[test]
fn derived_no_refusal_of_the_window_repeats_a_secret_of_any_list_or_form() {
    let mut secrets = vec![hex_key(), format!("0x{}", hex_key()), mini_key()];
    for list in lists() {
        secrets.extend(phrases(&list));
    }
    for secret in &secrets {
        for text in
            [secret.clone(), secret.replace(' ', "\n"), format!("wsh({secret})"), format!("{ADDRESS}\n{secret}")]
        {
            for answer in answers(&text) {
                let e = answer.expect_err("refused");
                assert!(!repeats(&e.to_string(), secret), "{e}");
            }
        }
    }
}
