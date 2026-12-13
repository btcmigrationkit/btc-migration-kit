//! Audit 3, scope "classification": the WebAssembly module's door, through the plain functions
//! behind its exports. No refusal repeats what it was given, whether or not the kit names it.
//!
//! Data: the phrases of `crates/bmk-inputs/tests/audit3_secrets/phrases.json` (public entropy).

use bitcoin::hashes::{sha256, Hash};
use bmk_wasm::api;
use serde_json::Value;

const PHRASES: &str = include_str!("../../bmk-inputs/tests/audit3_secrets/phrases.json");
const ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const FACTS: &str = r#"{"format":"chain-facts/1","network":"bitcoin","tip":{"height":0,"hash":"0000000000000000000000000000000000000000000000000000000000000000"},"history":"partial","bip360_active":false}"#;

fn phrases(list: &str) -> Vec<String> {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    all[list]["nfc"].as_array().expect("list").iter().map(|p| p.as_str().expect("text").to_string()).collect()
}

fn repeats(said: &str, secret: &str) -> bool {
    let words: Vec<&str> = secret.split(' ').collect();
    words.windows(2).any(|w| said.contains(&format!("{} {}", w[0], w[1])))
        || words.iter().any(|w| (!w.is_ascii() || w.len() >= 12) && said.contains(w))
}

/// Every export that takes a text, given `text` in each of its places.
fn refusals(text: &str) -> Vec<(&'static str, String)> {
    vec![
        ("classify_address, address", api::classify_address(FACTS, text, "bitcoin").expect_err("refused")),
        ("classify_address, facts", api::classify_address(text, ADDRESS, "bitcoin").expect_err("refused")),
        ("classify_address, network", api::classify_address(FACTS, ADDRESS, text).expect_err("refused")),
        ("parse_addresses, list", api::parse_addresses(text, "bitcoin").expect_err("refused")),
        ("parse_addresses, network", api::parse_addresses(ADDRESS, text).expect_err("refused")),
        ("scan_address_list, list", api::scan_address_list(FACTS, text, "bitcoin").expect_err("refused")),
        ("scan_address_list, facts", api::scan_address_list(text, ADDRESS, "bitcoin").expect_err("refused")),
        ("scan_address_list, network", api::scan_address_list(FACTS, ADDRESS, text).expect_err("refused")),
    ]
}

#[test]
fn passing_a_phrase_the_kit_names_is_refused_by_name_in_a_list() {
    for list in ["english", "portuguese", "czech"] {
        for phrase in phrases(list) {
            for said in [
                api::parse_addresses(&phrase, "bitcoin"),
                api::scan_address_list(FACTS, &phrase.replace(' ', "\n"), "bitcoin"),
            ] {
                let said = said.expect_err("refused");
                assert!(
                    said.starts_with("input refused: address list 1") && said.contains("looks like a recovery phrase"),
                    "{list}: {said}"
                );
            }
        }
    }
}

#[test]
fn derived_no_refusal_of_the_module_repeats_a_secret_whether_the_kit_names_it_or_not() {
    let hex: String =
        sha256::Hash::hash(b"audit3 hex private key").to_byte_array().iter().map(|b| format!("{b:02x}")).collect();
    let mut secrets = vec![hex, "like just love know never something want time out there make look".to_string()];
    for list in
        ["english", "french", "spanish", "italian", "japanese", "korean", "simplified-chinese", "traditional-chinese"]
    {
        secrets.extend(phrases(list));
    }
    for secret in &secrets {
        for text in [secret.clone(), secret.replace(' ', "\n"), format!("{ADDRESS}\n{secret}")] {
            for (place, said) in refusals(&text) {
                assert!(!repeats(&said, secret), "{place}: {said}");
            }
        }
    }
}

#[test]
fn neutral_classify_address_has_one_fixed_answer_for_what_is_not_an_address() {
    // Its documentation says so: "parsed by rust-bitcoin, without the kit's input checks". A secret
    // given to it is refused in fixed words, not named as a secret.
    let english = &phrases("english")[0];
    for text in [english.as_str(), "not an address", ""] {
        assert_eq!(api::classify_address(FACTS, text, "bitcoin").expect_err("refused"), "not a valid Bitcoin address");
    }
}
