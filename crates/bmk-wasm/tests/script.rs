//! The export `classify_script` of the page module (src/script.rs), natively.
//!
//!   passing   every script vector of the BIP's text gets its level under a complete history that
//!             discloses nothing;
//!   breaking  a private key, a recovery phrase, 64 hexadecimal digits, a text that is no script, a
//!             script past the consensus limit, another network's facts: refused, never repeated;
//!   neutral   spaces, line breaks and capitals write the same script and give the same answer;
//!   inverse   the script of each address gets the level classify_address gives the address, and the
//!             address it names is that address;
//!   derived   the evidence names what set the level: the key in the script, nothing read, or the
//!             spend that published the key, at its height.

use bmk_wasm::{api, script};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../vectors/bip362-0.8.1-text.json");
const FACTS: &str = include_str!("../../../examples/regtest-facts.json");
const ADDRESSES: &str = include_str!("../../../examples/regtest-addresses.txt");

fn facts(network: &str, history: &str) -> String {
    serde_json::json!({
        "format": "chain-facts/1",
        "network": network,
        "tip": { "height": 0, "hash": "0".repeat(64) },
        "history": history,
        "bip360_active": false,
    })
    .to_string()
}

fn classified(facts: &str, script_pubkey: &str, network: &str) -> Value {
    serde_json::from_str(&script::classify_script(facts, script_pubkey, network).unwrap()).unwrap()
}

fn vectors() -> Vec<Value> {
    serde_json::from_str::<Value>(VECTORS).unwrap()["script_vectors"].as_array().unwrap().clone()
}

#[test]
fn passing_every_script_vector_of_the_bip_gets_its_level() {
    let complete = facts("bitcoin", "complete");
    let all = vectors();
    assert_eq!(all.len(), 11);
    for v in &all {
        let out = classified(&complete, v["script_pubkey"].as_str().unwrap(), "bitcoin");
        assert_eq!(out["level"], v["expected"], "{}", v["id"]);
    }
}

#[test]
fn breaking_secrets_and_what_is_no_script_are_refused_without_being_repeated() {
    let partial = facts("bitcoin", "partial");
    let refused = |text: &str| script::classify_script(&partial, text, "bitcoin").unwrap_err();
    let wif = "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d";
    let phrase = "abandon ".repeat(11) + "about";
    let hex_key = "1".repeat(64);
    for secret in [wif, phrase.as_str(), hex_key.as_str(), &format!("0x{hex_key}")] {
        let message = refused(secret);
        assert!(message.starts_with("input refused:"), "{message}");
        assert!(!message.contains(secret), "a refusal never repeats the input");
        assert_ne!(message, script::NOT_A_SCRIPT, "a secret is named as one");
    }
    for no_script in ["", "   ", "0", "zz", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "76a914abc"] {
        assert_eq!(refused(no_script), script::NOT_A_SCRIPT, "{no_script}");
    }
    let too_long = "00".repeat(script::MAX_SCRIPT_BYTES + 1);
    assert_eq!(refused(&too_long), script::NOT_A_SCRIPT);
    assert!(script::classify_script(&partial, &"00".repeat(script::MAX_SCRIPT_BYTES), "bitcoin").is_ok());
    assert!(script::classify_script(&facts("signet", "partial"), "6a", "bitcoin")
        .unwrap_err()
        .starts_with("facts refused:"));
    assert!(script::classify_script("{", "6a", "bitcoin").unwrap_err().starts_with("facts refused:"));
    assert_eq!(
        script::classify_script(&partial, "6a", "litecoin").unwrap_err(),
        "the network must be bitcoin, testnet, testnet4, signet or regtest"
    );
}

#[test]
fn neutral_spaces_line_breaks_and_capitals_write_the_same_script() {
    let partial = facts("bitcoin", "partial");
    for v in vectors() {
        let plain = v["script_pubkey"].as_str().unwrap();
        let spaced = format!("  {}\n  {}  ", &plain[..8], plain[8..].to_uppercase());
        assert_eq!(
            script::classify_script(&partial, &spaced, "bitcoin"),
            script::classify_script(&partial, plain, "bitcoin"),
            "{}",
            v["id"]
        );
    }
}

#[test]
fn inverse_the_script_of_each_address_gets_the_level_of_the_address() {
    let entries: Vec<Value> = serde_json::from_str(&api::parse_addresses(ADDRESSES, "regtest").unwrap()).unwrap();
    assert!(entries.len() >= 4);
    for entry in entries {
        let (address, spk) = (entry["address"].as_str().unwrap(), entry["script_pubkey"].as_str().unwrap());
        let by_address: Value =
            serde_json::from_str(&api::classify_address(FACTS, address, "regtest").unwrap()).unwrap();
        let by_script = classified(FACTS, spk, "regtest");
        for member in ["level", "action", "script_type", "p2mr_pre_activation"] {
            assert_eq!(by_script[member], by_address[member], "{address} {member}");
        }
        // A bech32 address written in capitals is the same address, named in lowercase.
        let written =
            if address.to_lowercase().starts_with("bcrt1") { address.to_lowercase() } else { address.to_string() };
        assert_eq!(by_script["address"].as_str(), Some(written.as_str()));
    }
}

#[test]
fn derived_the_evidence_names_what_set_the_level() {
    let p2pk = classified(&facts("bitcoin", "partial"), vectors()[0]["script_pubkey"].as_str().unwrap(), "bitcoin");
    assert_eq!(p2pk["evidence"], serde_json::json!([{ "kind": "structural", "valid_keys": 1 }]));
    assert_eq!(p2pk["address"], Value::Null, "a pay-to-public-key script has no address");
    let p2pkh = vectors()[2]["script_pubkey"].as_str().unwrap().to_string();
    let unread = classified(&facts("bitcoin", "partial"), &p2pkh, "bitcoin");
    assert_eq!(unread["level"], "UNDETERMINED");
    assert_eq!(unread["evidence"], serde_json::json!([{ "kind": "partial", "spend_count": null }]));
    let complete = classified(&facts("bitcoin", "complete"), &p2pkh, "bitcoin");
    assert_eq!(complete["level"], "EXPOSED_ON_SPEND");
    assert_eq!(complete["evidence"][0]["kind"], "not_met");
    // The regtest example's first transaction spends a P2PKH output, publishing its key.
    let example: Value = serde_json::from_str(FACTS).unwrap();
    let spent = example["transactions"][0]["prevout_scripts"][0].as_str().unwrap();
    let out = classified(FACTS, spent, "regtest");
    assert_eq!(out["level"], "EXPOSED_AT_REST");
    let height = example["transactions"][0]["height"].clone();
    assert!(out["evidence"].as_array().unwrap().iter().any(|e| e["height"] == height), "{out}");
}
