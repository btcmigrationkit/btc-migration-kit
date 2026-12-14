//! Audit 3, scope "classification": what the secret refusal of bmk-inputs recognizes beyond the
//! one English phrase the other tests give it, and what it repeats when it recognizes nothing.
//!
//! Data: `audit3_secrets/phrases.json`, valid BIP 39 phrases of the ten official word lists made
//! from public entropy by `audit3_secrets/make-phrases.mjs` (test data, they guard nothing).
//! The private keys below are made here from fixed bytes, so that this file carries no key text.

use bitcoin::bip32::Xpriv;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::SecretKey;
use bitcoin::{base58, Network, NetworkKind, PrivateKey};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file};
use bmk_inputs::disclosure::{parse_disclosed_xpub, parse_signed_message};
use bmk_inputs::secrets::{contains_private_key, find_secret, Secret, HEX_KEY_REFUSAL};
use bmk_inputs::xpub::parse_xpub;
use bmk_inputs::InputError;
use serde_json::Value;

const PHRASES: &str = include_str!("audit3_secrets/phrases.json");
const NET: Network = Network::Bitcoin;
/// A public address (BIP 84's first receive address), to stand beside a secret in a file.
const ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

fn phrases(list: &str, form: &str) -> Vec<String> {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    let forms = &all[list];
    assert_eq!(forms["words_in_list"], 2048, "{list}");
    forms[form]
        .as_array()
        .map(|a| a.iter().map(|p| p.as_str().expect("text").to_string()).collect())
        .unwrap_or_default()
}

/// The ways a person writes a phrase down.
fn layouts(phrase: &str) -> Vec<(&'static str, String)> {
    let words: Vec<&str> = phrase.split(' ').collect();
    let numbered = |sep: &str, end: &str| {
        words.iter().enumerate().map(|(i, w)| format!("{}{sep}{w}", i + 1)).collect::<Vec<_>>().join(end)
    };
    vec![
        ("one line", phrase.to_string()),
        ("one word per line", words.join("\n")),
        ("one word per line, CRLF", words.join("\r\n")),
        ("commas", words.join(", ")),
        ("tabs", words.join("\t")),
        ("numbered lines", numbered(". ", "\n")),
        ("numbered on one line", numbered(") ", " ")),
        ("four per line", words.chunks(4).map(|c| c.join(" ")).collect::<Vec<_>>().join("\n")),
    ]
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

/// Whether `shown` repeats something of `secret`: two of its words in a row, a word that is not
/// plain ASCII (no fixed English message holds one), or a run of twelve of its characters.
fn repeats(shown: &str, secret: &str) -> bool {
    let words: Vec<&str> =
        secret.split(|c: char| c.is_whitespace() || ",.)".contains(c)).filter(|w| !w.is_empty()).collect();
    let pair = words.windows(2).any(|w| shown.contains(&format!("{} {}", w[0], w[1])));
    let foreign = words.iter().any(|w| !w.is_ascii() && shown.contains(w));
    let chars: Vec<char> = secret.chars().collect();
    let run = chars
        .windows(12)
        .any(|w| !w.iter().any(|c| c.is_whitespace()) && shown.contains(&w.iter().collect::<String>()));
    pair || foreign || run
}

fn named_as_phrase(e: &InputError) -> bool {
    e.message == Secret::RecoveryPhrase.refusal()
}

/// How many phrases of `list` (in `form`) `find_secret` names, of how many.
fn named(list: &str, form: &str) -> (usize, usize) {
    let all = phrases(list, form);
    (all.iter().filter(|p| find_secret(p) == Some(Secret::RecoveryPhrase)).count(), all.len())
}

fn hex_private_key() -> String {
    sha256::Hash::hash(b"audit3 hex private key").to_byte_array().iter().map(|b| format!("{b:02x}")).collect()
}

/// A Casascius mini private key: `S` and 29 base58 characters whose SHA-256, with `?` appended,
/// starts with a zero byte (the format's own check).
fn mini_key() -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    for n in 0u32.. {
        let seed = sha256::Hash::hash(format!("audit3 mini key {n}").as_bytes()).to_byte_array();
        let key: String =
            std::iter::once('S').chain(seed[..29].iter().map(|b| ALPHABET[usize::from(*b) % 58] as char)).collect();
        if sha256::Hash::hash(format!("{key}?").as_bytes()).to_byte_array()[0] == 0 {
            return key;
        }
    }
    unreachable!()
}

fn wif(compressed: bool, kind: NetworkKind) -> String {
    let key = SecretKey::from_slice(&[0x5a; 32]).expect("key");
    let mut k = PrivateKey::new(key, kind);
    k.compressed = compressed;
    k.to_wif()
}

/// An extended private key under each BIP 32 and SLIP-132 version, with the prefix it must show.
fn extended_private_keys() -> Vec<(&'static str, String)> {
    let master = Xpriv::new_master(NetworkKind::Main, &[0x33; 32]).expect("master");
    let payload = master.encode();
    [
        ("xprv", [0x04, 0x88, 0xad, 0xe4]),
        ("yprv", [0x04, 0x9d, 0x78, 0x78]),
        ("zprv", [0x04, 0xb2, 0x43, 0x0c]),
        ("Yprv", [0x02, 0x95, 0xb0, 0x05]),
        ("Zprv", [0x02, 0xaa, 0x7a, 0x99]),
        ("tprv", [0x04, 0x35, 0x83, 0x94]),
        ("uprv", [0x04, 0x4a, 0x4e, 0x28]),
        ("vprv", [0x04, 0x5f, 0x18, 0xbc]),
        ("Uprv", [0x02, 0x42, 0x85, 0xb5]),
        ("Vprv", [0x02, 0x57, 0x50, 0x48]),
    ]
    .into_iter()
    .map(|(prefix, version)| {
        let mut bytes = payload;
        bytes[..4].copy_from_slice(&version);
        let text = base58::encode_check(&bytes);
        assert!(text.starts_with(prefix), "{prefix}: the version bytes give {}", &text[..4]);
        (prefix, text)
    })
    .collect()
}

#[test]
fn passing_phrases_of_the_english_portuguese_and_czech_lists_are_named_in_every_layout_by_every_door() {
    for list in ["english", "portuguese", "czech"] {
        let all = phrases(list, "nfc");
        assert_eq!(all.len(), 22, "{list}");
        for phrase in &all {
            let words = phrase.split(' ').count();
            assert!([12, 15, 18, 21, 24].contains(&words), "{list}: {words} words");
            for (layout, text) in layouts(phrase) {
                assert_eq!(find_secret(&text), Some(Secret::RecoveryPhrase), "{list}, {words} words, {layout}");
                for (door, result) in doors(&text) {
                    let e = result.expect_err("a phrase is never read");
                    assert!(named_as_phrase(&e), "{list}, {words} words, {layout}, {door}: {e}");
                    assert!(e.input.starts_with("input"), "{door}: {}", e.input);
                }
            }
        }
    }
}

// Fixed in 0.1.3: a word of a phrase is a run of 3 to 12 letters of any script with case, accents
// composed or decomposed (NFKD marks belong to their letter), in one case form (bmk-inputs,
// secrets.rs, `is_phrase_word` and the tokens of `contains_recovery_phrase`).
#[test]
fn breaking_phrases_of_the_french_spanish_and_italian_lists_are_named_as_recovery_phrases() {
    let mut missed = Vec::new();
    for list in ["french", "spanish", "italian"] {
        for form in ["nfc", "nfkd"] {
            let (named, of) = named(list, form);
            if named != of {
                missed.push(format!("{list} ({form}): {named} of {of} phrases named"));
            }
        }
    }
    assert!(missed.is_empty(), "phrases not named as a recovery phrase: {missed:?}");
}

// Fixed in 0.1.3: a word of a script without case (kana, Hangul) has 1 to 12 letters, and every Han
// character is a word alone (bmk-inputs, secrets.rs, `is_phrase_word` and `tokens`).
#[test]
fn breaking_phrases_of_the_japanese_korean_and_chinese_lists_are_named_as_recovery_phrases() {
    let mut missed = Vec::new();
    for list in ["japanese", "korean", "simplified-chinese", "traditional-chinese"] {
        let (named, of) = named(list, "nfc");
        if named != of {
            missed.push(format!("{list}: {named} of {of} phrases named"));
        }
    }
    assert!(missed.is_empty(), "phrases not named as a recovery phrase: {missed:?}");
}

// Fixed in 0.1.3: a word has up to 12 letters (bmk-inputs, secrets.rs, `is_phrase_word`).
#[test]
fn breaking_an_old_electrum_seed_with_one_long_word_is_named_as_a_recovery_phrase() {
    let seed = "like just love know never something want time out there make look";
    assert_eq!(seed.split(' ').count(), 12);
    assert_eq!(find_secret(seed), Some(Secret::RecoveryPhrase));
}

#[test]
fn derived_a_phrase_or_a_key_no_door_names_is_refused_by_every_door_and_never_repeated() {
    let mut secrets = vec![hex_private_key(), format!("0x{}", hex_private_key()), mini_key()];
    secrets.push("like just love know never something want time out there make look".to_string());
    for list in ["french", "spanish", "italian", "japanese", "korean", "simplified-chinese", "traditional-chinese"] {
        for form in ["nfc", "nfkd"] {
            secrets.extend(phrases(list, form));
        }
    }
    assert!(secrets.len() > 200);
    for secret in &secrets {
        let mut texts = layouts(secret);
        texts.push(("after an address", format!("{ADDRESS}\n{secret}")));
        texts.push(("inside wsh()", format!("wsh({secret})")));
        texts.push(("with the ideographic space", secret.replace(' ', "\u{3000}")));
        for (layout, text) in texts {
            for (door, result) in doors(&text) {
                let e = result.expect_err("never read as public data");
                assert!(!repeats(&e.to_string(), secret), "{layout}, {door}: the refusal repeats the input: {e}");
            }
        }
    }
}

#[test]
fn passing_every_extended_private_key_version_and_wif_form_is_named_by_every_door() {
    let mut keys: Vec<(String, String)> =
        extended_private_keys().into_iter().map(|(p, k)| (p.to_string(), k)).collect();
    for (name, compressed, kind) in [
        ("WIF compressed", true, NetworkKind::Main),
        ("WIF uncompressed", false, NetworkKind::Main),
        ("WIF compressed, test", true, NetworkKind::Test),
        ("WIF uncompressed, test", false, NetworkKind::Test),
    ] {
        keys.push((name.to_string(), wif(compressed, kind)));
    }
    for (name, key) in &keys {
        let forms = [
            key.clone(),
            format!("wpkh({key})"),
            format!("wpkh([d34db33f/84h/0h/0h]{key}/0/*)"),
            format!("p2wpkh:{key}"),
            format!("{{\"descriptors\":[{{\"desc\":\"wpkh({key}/84h/0h/0h/0/*)#aaaaaaaa\"}}]}}"),
            format!("{ADDRESS} # {key}"),
            format!("# watch only\n{ADDRESS}\n{key}\n"),
        ];
        for text in &forms {
            assert_eq!(find_secret(text), Some(Secret::PrivateKey), "{name}");
            for (door, result) in doors(text) {
                let e = result.expect_err("a private key is never read");
                assert_eq!(e.message, Secret::PrivateKey.refusal(), "{name}, {door}");
            }
        }
    }
}

// Fixed in 0.1.3: `parse_address_list` (bmk-inputs, addresses.rs) looks for private key material on
// every line, comment lines included, before it skips them.
#[test]
fn breaking_a_private_key_on_a_comment_line_of_an_address_list_is_refused() {
    for key in [wif(true, NetworkKind::Main), extended_private_keys()[0].1.clone()] {
        let list = format!("# backup {key}\n{ADDRESS}\n");
        assert!(contains_private_key(&list));
        let read = parse_address_list(&list, NET, "address list 1");
        assert!(
            read.is_err(),
            "the list was read with a private key on its comment line: {} address(es)",
            read.unwrap().len()
        );
    }
}

#[test]
fn inverse_a_private_key_after_an_address_or_on_a_comment_line_of_a_descriptor_file_is_refused() {
    let descriptor = format!("addr({ADDRESS})");
    for key in [wif(true, NetworkKind::Main), extended_private_keys()[0].1.clone()] {
        let e = parse_address_list(&format!("{ADDRESS} # backup {key}\n"), NET, "list").unwrap_err();
        assert_eq!(e.message, Secret::PrivateKey.refusal());
        let e = parse_descriptor_file(&format!("# backup {key}\n{descriptor}\n"), NET, "file").unwrap_err();
        assert_eq!(e.message, Secret::PrivateKey.refusal());
    }
    // Without the key, both files are read.
    assert_eq!(parse_address_list(&format!("# backup\n{ADDRESS}\n"), NET, "list").unwrap().len(), 1);
    assert_eq!(parse_descriptor_file(&format!("# backup\n{descriptor}\n"), NET, "file").unwrap().len(), 1);
}

// Fixed in 0.1.3: a mini key is private key material (bmk-inputs, secrets.rs,
// `contains_private_key`); 64 hexadecimal digits, with or without 0x, are refused with a text of
// their own, `HEX_KEY_REFUSAL`, where an address or an extended key is expected and where they stand
// alone as a descriptor (`is_hex_key` in addresses.rs, xpub.rs, descriptors.rs).
// The test asked `find_secret` to name the 64 digits; it now asks the doors. `find_secret` reads a
// text alone, and the NEUTRAL test below needs it to leave the generator's x-coordinate unnamed:
// that is 64 hexadecimal digits too, so no rule on the text alone can name one and not the other
// (`derived_sixty_four_hex_digits_have_one_form_whatever_they_are`, crates/bmk-inputs/tests/fix3_secrets.rs).
#[test]
fn breaking_a_hex_private_key_and_a_mini_key_are_named_as_private_key_material() {
    let mini = mini_key();
    assert!(mini.len() == 30 && mini.starts_with('S'));
    let mut missed = Vec::new();
    if find_secret(&mini) != Some(Secret::PrivateKey) {
        let said = parse_address_list(&mini, NET, "list").unwrap_err();
        missed.push(format!("mini key: not named; the address list says \"{}\"", said.message));
    }
    for (name, text) in
        [("64 hex digits", hex_private_key()), ("0x and 64 hex digits", format!("0x{}", hex_private_key()))]
    {
        for (door, said) in [
            ("address list", parse_address_list(&text, NET, "list").map(|_| ())),
            ("extended public key", parse_xpub(&text, NET, "key").map(|_| ())),
            ("disclosed extended public key", parse_disclosed_xpub(&text, NET, "key").map(|_| ())),
            ("descriptor", parse_descriptor(&text, NET, "descriptor").map(|_| ())),
        ] {
            let said = said.expect_err("never read");
            if said.message != HEX_KEY_REFUSAL {
                missed.push(format!("{name}, {door}: not named; it says \"{}\"", said.message));
            }
        }
    }
    assert!(missed.is_empty(), "{missed:?}");
}

#[test]
fn neutral_sixty_four_hex_digits_inside_a_descriptor_are_a_public_key_and_are_still_read() {
    // The generator's x-coordinate: public data of this form must stay readable whatever the fix.
    let x = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    assert_eq!(find_secret(x), None);
    for descriptor in [format!("tr({x})"), format!("rawtr({x})")] {
        let parsed = parse_descriptor(&descriptor, NET, "descriptor 1").unwrap_or_else(|e| panic!("{descriptor}: {e}"));
        assert_eq!(parsed.singles.len(), 1, "{descriptor}");
    }
    // A transaction id in a comment is prose.
    assert_eq!(parse_address_list(&format!("{ADDRESS} # paid by {x}\n"), NET, "list").unwrap().len(), 1);
}
