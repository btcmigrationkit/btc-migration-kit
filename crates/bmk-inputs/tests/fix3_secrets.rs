//! Correction of audit 3, lot "secrets": what bmk-inputs names as a secret from 0.1.3, in five
//! families. A phrase of each of the ten BIP 39 lists is named in every layout by every door; a mini
//! key and 64 hexadecimal digits are refused as private key material wherever public data is
//! expected; no address, descriptor, export or signature is taken for a secret; a byte order mark
//! is white space.
//!
//! Data: `audit3_secrets/phrases.json`, valid phrases of the ten lists made from public entropy
//! (test data, they guard nothing). The keys below are made here from fixed bytes.

use bitcoin::bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
use bitcoin::bech32::{Bech32m, Fe32, Hrp};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Address, Network, NetworkKind, PrivateKey, PubkeyHash, ScriptHash};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file};
use bmk_inputs::disclosure::{parse_disclosed_xpub, parse_signed_message};
use bmk_inputs::secrets::{
    arguments_hold_secret, contains_private_key, contains_recovery_phrase, find_secret, is_hex_key, is_phrase_word,
    lines_hold_recovery_phrase, Secret, HEX_KEY_REFUSAL,
};
use bmk_inputs::xpub::parse_xpub;
use bmk_inputs::InputError;
use serde_json::Value;

const PHRASES: &str = include_str!("audit3_secrets/phrases.json");
const NET: Network = Network::Bitcoin;
const ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const LISTS: [&str; 10] = [
    "english",
    "portuguese",
    "czech",
    "french",
    "spanish",
    "italian",
    "japanese",
    "korean",
    "simplified-chinese",
    "traditional-chinese",
];
/// BIP 84's account key of the "abandon ... about" test phrase, with its origin (public test data).
const ACCOUNT: &str = "[73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
/// The generator's x-coordinate: public data of the form of a hexadecimal private key.
const GENERATOR_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// Every phrase of `list`, composed (NFC) and, where it differs, decomposed (NFKD).
fn phrases(list: &str) -> Vec<String> {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    ["nfc", "nfkd"]
        .iter()
        .filter_map(|form| all[list][form].as_array())
        .flatten()
        .map(|p| p.as_str().expect("text").to_string())
        .collect()
}

/// The ways a person writes a phrase down, and the separators of the lists' own languages.
fn layouts(phrase: &str) -> Vec<(&'static str, String)> {
    let words: Vec<&str> = phrase.split(' ').collect();
    let numbered = |sep: &str, end: &str| {
        words.iter().enumerate().map(|(i, w)| format!("{}{sep}{w}", i + 1)).collect::<Vec<_>>().join(end)
    };
    let mut out = vec![
        ("one line", phrase.to_string()),
        ("one word per line", words.join("\n")),
        ("one word per line, CRLF", words.join("\r\n")),
        ("commas", words.join(", ")),
        ("tabs", words.join("\t")),
        ("numbered lines", numbered(". ", "\n")),
        ("numbered on one line", numbered(") ", " ")),
        ("four per line", words.chunks(4).map(|c| c.join(" ")).collect::<Vec<_>>().join("\n")),
        // BIP 39 writes Japanese phrases with the ideographic space.
        ("ideographic spaces", words.join("\u{3000}")),
        ("as a JSON array", format!("[\"{}\"]", words.join("\", \""))),
    ];
    if words.iter().all(|w| w.chars().count() == 1) {
        // Chinese words are one character each: written without spaces too.
        out.push(("without spaces", words.concat()));
    }
    out
}

/// Every parser of the crate that takes a text, by name.
fn doors(text: &str) -> Vec<(&'static str, Result<(), InputError>)> {
    vec![
        ("address list", parse_address_list(text, NET, "input").map(|_| ())),
        ("descriptor", parse_descriptor(text, NET, "input").map(|_| ())),
        ("descriptor file", parse_descriptor_file(text, NET, "input").map(|_| ())),
        ("extended public key", parse_xpub(text, NET, "input").map(|_| ())),
        ("disclosed extended public key", parse_disclosed_xpub(text, NET, "input").map(|_| ())),
        ("signed message", parse_signed_message(text, NET, "input").map(|_| ())),
    ]
}

/// A Casascius mini key of `len` characters (22, 26 or 30): `S`, then base58 characters made from
/// fixed bytes, the first such text whose SHA-256 with `?` appended starts with a zero byte.
fn mini_key(len: usize, salt: &str) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    for n in 0u32.. {
        let seed = sha256::Hash::hash(format!("fix3 mini key {salt} {n}").as_bytes()).to_byte_array();
        let key: String = std::iter::once('S')
            .chain(seed[..len - 1].iter().map(|b| ALPHABET[usize::from(*b) % 58] as char))
            .collect();
        if sha256::Hash::hash(format!("{key}?").as_bytes()).to_byte_array()[0] == 0 {
            return key;
        }
    }
    unreachable!()
}

fn hex_key() -> String {
    sha256::Hash::hash(b"fix3 hex private key").to_byte_array().iter().map(|b| format!("{b:02x}")).collect()
}

fn wif() -> String {
    PrivateKey::new(SecretKey::from_slice(&[0x5b; 32]).expect("key"), NetworkKind::Main).to_wif()
}

/// Whether `shown` repeats something of `secret`: a run of twelve of its characters, or a word of it
/// that is not plain ASCII.
fn repeats(shown: &str, secret: &str) -> bool {
    let chars: Vec<char> = secret.chars().collect();
    chars.windows(12).any(|w| !w.iter().any(|c| c.is_whitespace()) && shown.contains(&w.iter().collect::<String>()))
        || secret.split_whitespace().any(|w| !w.is_ascii() && shown.contains(w))
}

#[test]
fn passing_a_phrase_of_each_of_the_ten_lists_is_named_in_every_layout_by_every_door() {
    let mut missed = Vec::new();
    let mut checked = 0usize;
    for list in LISTS {
        for phrase in phrases(list) {
            for (layout, text) in layouts(&phrase) {
                if find_secret(&text) != Some(Secret::RecoveryPhrase) {
                    missed.push(format!("{list}, {layout}: find_secret"));
                }
                for (door, result) in doors(&text) {
                    checked += 1;
                    match result {
                        Err(e) if e.message == Secret::RecoveryPhrase.refusal() => {
                            assert!(!repeats(&e.to_string(), &phrase), "{list}, {layout}, {door}: {e}");
                        }
                        Err(e) => missed.push(format!("{list}, {layout}, {door}: {}", e.message)),
                        Ok(()) => missed.push(format!("{list}, {layout}, {door}: read")),
                    }
                }
            }
        }
    }
    // 308 phrases (220 composed, 88 decomposed) in 10 layouts, the 44 Chinese ones also without
    // spaces, each by 6 doors.
    assert_eq!(checked, (308 * 10 + 44) * 6);
    // In one JSON string, after a member's name: the end of the name breaks nothing of the phrase.
    for list in LISTS {
        for phrase in phrases(list) {
            let text = format!("{{\"wallet_name\": \"x\", \"mnemonic\": \"{phrase}\"}}");
            if find_secret(&text) != Some(Secret::RecoveryPhrase) {
                missed.push(format!("{list}, in one JSON string: find_secret"));
            }
        }
    }
    missed.dedup();
    assert!(missed.is_empty(), "{} not named:\n{}", missed.len(), missed[..missed.len().min(20)].join("\n"));
}

#[test]
fn breaking_a_mini_key_and_sixty_four_hex_digits_are_refused_as_private_key_material_wherever_they_stand() {
    // A mini key of each length, alone or wherever a person may have written it.
    for len in [22, 26, 30] {
        let mini = mini_key(len, "breaking");
        for text in [
            mini.clone(),
            format!("wpkh({mini})"),
            format!("p2wpkh:{mini}"),
            format!("\"{mini}\""),
            format!("my old key is {mini}."),
            format!("{ADDRESS} # {mini}"),
            format!("# backup {mini}\n{ADDRESS}\n"),
        ] {
            assert_eq!(find_secret(&text), Some(Secret::PrivateKey), "{len}: {text}");
            for (door, result) in doors(&text) {
                let e = result.expect_err("a private key is never read");
                assert_eq!(e.message, Secret::PrivateKey.refusal(), "{len}, {door}");
                assert!(!e.to_string().contains(&mini[1..13]), "{door}: {e}");
            }
        }
    }
    // 64 hexadecimal digits, in either case, with or without 0x, where an address or a key is expected.
    let hex = hex_key();
    for digits in [hex.clone(), format!("0x{hex}"), format!("0X{}", hex.to_uppercase()), format!("  {hex}  ")] {
        for (door, said) in [
            ("extended public key", parse_xpub(&digits, NET, "key").map(|_| ())),
            ("disclosed extended public key", parse_disclosed_xpub(&digits, NET, "key").map(|_| ())),
            ("descriptor", parse_descriptor(&digits, NET, "descriptor").map(|_| ())),
        ] {
            let e = said.expect_err("refused");
            assert_eq!(e.message, HEX_KEY_REFUSAL, "{door}");
            assert!(!e.to_string().contains(&hex[..12]), "{door}: {e}");
        }
        for list in [digits.clone(), format!("{ADDRESS}\n{digits}\n"), format!("{digits} # my key\n{ADDRESS}\n")] {
            let e = parse_address_list(&list, NET, "address list 1").expect_err("refused");
            assert_eq!(e.message, HEX_KEY_REFUSAL);
            assert!(e.input.starts_with("address list 1, line "), "the line is named: {e}");
        }
        let e = parse_descriptor_file(&format!("{digits}\n"), NET, "descriptor file 1").expect_err("refused");
        assert_eq!(e.message, HEX_KEY_REFUSAL);
    }
    // A private key on a comment line of an address list: refused, the line named, the key not repeated.
    for key in [wif(), mini_key(30, "comment")] {
        let e = parse_address_list(&format!("{ADDRESS}\n# backup {key}\n"), NET, "address list 1").unwrap_err();
        assert_eq!((e.input.as_str(), e.message.as_str()), ("address list 1, line 2", Secret::PrivateKey.refusal()));
        assert!(!e.to_string().contains(&key[1..13]));
    }
}

#[test]
fn neutral_public_data_is_read_as_before_and_never_named() {
    // Every address form, lowercase and in capitals: one token each, never words.
    let mut addresses = vec![
        ADDRESS.to_string(),
        "bc1pvcc0qsg6egh86shgeu2qzecg0ckj6urd6spd2pgn0vws0lvhmg8qzgqcgw".to_string(),
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
        "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf".to_string(),
        "bc1pfeessrawgf".to_string(),
    ];
    for n in 0..20_000u32 {
        let program = sha256::Hash::hash(format!("fix3 program {n}").as_bytes()).to_byte_array();
        let hrp = Hrp::parse("bc").expect("hrp");
        let v1 = Fe32::try_from(1u8).expect("version");
        addresses.push(
            program
                .iter()
                .copied()
                .bytes_to_fes()
                .with_checksum::<Bech32m>(&hrp)
                .with_witness_version(v1)
                .chars()
                .collect(),
        );
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&program[..20]);
        addresses.push(Address::p2pkh(PubkeyHash::from_byte_array(hash), NET).to_string());
        addresses.push(Address::p2sh_from_hash(ScriptHash::from_byte_array(hash), NET).to_string());
    }
    for a in &addresses {
        for text in [a.clone(), a.to_uppercase()] {
            if text != *a && !a.starts_with("bc1") {
                continue; // base58 has no other case
            }
            assert_eq!(find_secret(&text), None, "{text}");
            assert!(!is_hex_key(&text), "{text}");
        }
    }
    let list: String = addresses.iter().map(|a| format!("{a}\n")).collect();
    assert_eq!(parse_address_list(&list, NET, "list").expect("read").len(), addresses.len());
    // A Bitcoin Core listdescriptors answer, members and all, its checksums without a digit: the
    // members' names never add up to a phrase, read whole as the window reads a paste.
    let descriptor = |chain: u8| format!("wpkh({ACCOUNT}/{chain}/*)");
    let export = format!(
        "{{\n  \"wallet_name\": \"cold storage wallet\",\n  \"descriptors\": [\n{}\n  ]\n}}",
        [0u8, 1]
            .iter()
            .map(|c| format!(
                "    {{\n      \"desc\": \"{}#qpzrygft\",\n      \"timestamp\": 1690000000,\n      \"active\": true,\n      \
                 \"internal\": {},\n      \"range\": [\n        0,\n        999\n      ],\n      \"next\": 0,\n      \
                 \"next_index\": 0\n    }}",
                descriptor(*c),
                *c == 1
            ))
            .collect::<Vec<_>>()
            .join(",\n")
    );
    assert_eq!(find_secret(&export), None, "{export}");
    assert!(!lines_hold_recovery_phrase(export.lines()));
    // The same members without a descriptor between them still are no phrase.
    let members = "\"timestamp\": 1, \"active\": true, \"internal\": false, \"range\": [0, 999], \"next\": 0, \
                   \"next_index\": 0, \"timestamp\": 2, \"active\": true, \"internal\": true, \"range\": [0, 999]";
    assert_eq!(find_secret(members), None);
    // Descriptors with long fragment names, signatures in base64, 64 digits inside a descriptor.
    for text in [
        format!("wsh(sortedmulti(2,{ACCOUNT}/0/*,{ACCOUNT}/1/*))"),
        format!("tr({GENERATOR_X})"),
        format!("rawtr({GENERATOR_X})"),
        "IHtbmN0PB3jmtWDF1jjLQQTJBLcMvXKkXyMUJpMSOvnZbjzO0vKuRDOCbOyCKODfZ4hrw3cr3ksePvdSJ0Ft8MU=".to_string(),
        "Name: cold storage\nPolicy: 2 of 3\nDerivation: m/48h/0h/0h/2h\nFormat: P2WSH".to_string(),
    ] {
        assert_eq!(find_secret(&text), None, "{text}");
    }
    assert_eq!(parse_descriptor(&format!("tr({GENERATOR_X})"), NET, "d").expect("tr").singles.len(), 1);
    // A base58 text of a mini key's form whose check fails is not a key.
    let near: String = mini_key(30, "near").chars().rev().collect::<String>();
    let near = format!("S{}", &near[..29]);
    if sha256::Hash::hash(format!("{near}?").as_bytes()).to_byte_array()[0] != 0 {
        assert!(!contains_private_key(&near), "{near}");
    }
}

#[test]
fn inverse_the_detectors_of_each_door_agree_whichever_way_a_phrase_is_given() {
    for list in LISTS {
        for phrase in phrases(list) {
            let words: Vec<&str> = phrase.split(' ').collect();
            // Typed without quotes: one argument per word.
            assert!(arguments_hold_secret(&words), "{list}: {phrase}");
            assert!(words.iter().all(|w| is_phrase_word(w)), "{list}: {phrase}");
            // Across lines and on one line, the same answer.
            assert!(lines_hold_recovery_phrase(words.iter().copied()), "{list}");
            assert!(contains_recovery_phrase(&words.join("\n")), "{list}");
            // Eleven words are no phrase, whichever way.
            let eleven = &words[..11];
            assert!(!arguments_hold_secret(eleven), "{list}");
            assert!(!contains_recovery_phrase(&eleven.join(" ")), "{list}");
            assert!(!lines_hold_recovery_phrase(eleven.iter().copied()), "{list}");
        }
    }
    // A byte order mark: the files read with it are the files read without it.
    let descriptor = format!("wpkh({ACCOUNT}/0/*)");
    let list = format!("{ADDRESS}\n1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n");
    assert_eq!(
        parse_address_list(&format!("\u{feff}{list}"), NET, "l").expect("with"),
        parse_address_list(&list, NET, "l").expect("without")
    );
    // Two lists saved with a mark, put together.
    assert_eq!(
        parse_address_list(&format!("\u{feff}{ADDRESS}\n\u{feff}1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n"), NET, "l")
            .expect("both")
            .len(),
        2
    );
    for file in [format!("{descriptor}\n"), format!("{{\"descriptors\":[{{\"desc\":\"{descriptor}\"}}]}}")] {
        assert_eq!(
            parse_descriptor_file(&format!("\u{feff}{file}"), NET, "f").expect("with"),
            parse_descriptor_file(&file, NET, "f").expect("without")
        );
    }
}

#[test]
fn derived_sixty_four_hex_digits_have_one_form_whatever_they_are() {
    // A private key and the generator's x-coordinate are both 64 hexadecimal digits: a rule on the
    // text alone gives them the same answer. `find_secret` leaves both unnamed, since a descriptor
    // reads them as a key; the doors where a key cannot stand refuse both with the same fixed text.
    let key = hex_key();
    assert_eq!((key.len(), GENERATOR_X.len()), (64, 64));
    assert!(key.bytes().chain(GENERATOR_X.bytes()).all(|b| b.is_ascii_hexdigit()));
    assert_eq!(find_secret(&key), find_secret(GENERATOR_X));
    assert_eq!(find_secret(&key), None);
    for text in [key.as_str(), GENERATOR_X] {
        assert!(is_hex_key(text));
        assert_eq!(parse_address_list(text, NET, "l").unwrap_err().message, HEX_KEY_REFUSAL);
        assert_eq!(parse_xpub(text, NET, "k").unwrap_err().message, HEX_KEY_REFUSAL);
    }
    // Every word of every phrase of the ten lists has the word form, composed or decomposed, and the
    // answer does not depend on the normalization.
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    for list in LISTS {
        let nfc: Vec<&str> =
            all[list]["nfc"].as_array().expect("nfc").iter().map(|p| p.as_str().expect("text")).collect();
        for p in &nfc {
            assert!(p.split(' ').all(is_phrase_word), "{list}: {p}");
        }
        if let Some(nfkd) = all[list]["nfkd"].as_array() {
            for (c, d) in nfc.iter().zip(nfkd) {
                let d = d.as_str().expect("text");
                assert_eq!(find_secret(c), find_secret(d), "{list}");
                assert!(d.split(' ').all(is_phrase_word), "{list}: {d}");
            }
        }
    }
    // The refusals are fixed texts: the same for every secret of a kind.
    let texts: Vec<String> = LISTS
        .iter()
        .flat_map(|l| phrases(l))
        .flat_map(|p| doors(&p).into_iter().map(|(_, r)| r.unwrap_err().message))
        .collect();
    assert!(texts.len() > 1000 && texts.iter().all(|t| t == Secret::RecoveryPhrase.refusal()));
}
