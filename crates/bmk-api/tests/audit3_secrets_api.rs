//! Audit 3, scope "classification": the local API's door. A secret the kit does not name (a phrase
//! of another language, a hexadecimal private key, a mini key, an old Electrum seed) sent in any
//! text parameter of `scan` is never repeated in the answer, nor in an event of the audit log.
//!
//! Data: the phrases of `crates/bmk-inputs/tests/audit3_secrets/phrases.json` (public entropy).

use bitcoin::hashes::{sha256, Hash};
use serde_json::{json, Value};

const PHRASES: &str = include_str!("../../bmk-inputs/tests/audit3_secrets/phrases.json");
const ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const FACTS: &str = r#"{"format":"chain-facts/1","network":"bitcoin","tip":{"height":0,"hash":"0000000000000000000000000000000000000000000000000000000000000000"},"history":"partial","bip360_active":false}"#;

fn secrets() -> Vec<(String, String)> {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    let mut out = Vec::new();
    for list in [
        "english",
        "portuguese",
        "french",
        "spanish",
        "italian",
        "japanese",
        "korean",
        "simplified-chinese",
        "traditional-chinese",
    ] {
        for i in [0, 21] {
            out.push((format!("{list} phrase {i}"), all[list]["nfc"][i].as_str().expect("phrase").to_string()));
        }
    }
    let hex: String =
        sha256::Hash::hash(b"audit3 hex private key").to_byte_array().iter().map(|b| format!("{b:02x}")).collect();
    out.push(("64 hex digits".to_string(), hex));
    out.push((
        "old Electrum seed".to_string(),
        "like just love know never something want time out there make look".to_string(),
    ));
    out
}

/// Whether `said` repeats two words of `secret` in a row, a word that is not plain ASCII, or twelve
/// of its characters in a row.
fn repeats(said: &str, secret: &str) -> bool {
    let words: Vec<&str> = secret.split(' ').collect();
    words.windows(2).any(|w| said.contains(&format!("{} {}", w[0], w[1])))
        || words.iter().any(|w| (!w.is_ascii() || w.len() >= 12) && said.contains(w))
}

fn scan(params: &Value) -> (String, String) {
    let server = bmk_api::Server { writes_log: true, log_text: Some(String::new()), now: 1_797_000_000 };
    let a = bmk_api::call("scan", params, &server);
    let text = match &a.result {
        Ok(v) => v.to_string(),
        Err(e) => e.message.clone(),
    };
    (text, format!("{:?}", a.log_event.as_ref().map(|(_, e)| e)))
}

#[test]
fn passing_the_scan_of_public_data_answers_a_report() {
    let (text, _) = scan(&json!({ "network": "bitcoin", "address_lists": [format!("{ADDRESS}\n")], "facts": FACTS }));
    let report: Value =
        serde_json::from_str(serde_json::from_str::<Value>(&text).expect("answer")["report"].as_str().expect("report"))
            .expect("JSON");
    assert_eq!(report["network"], "bitcoin");
}

#[test]
fn derived_no_answer_of_scan_repeats_a_secret_whether_the_kit_names_it_or_not() {
    let mut calls = 0;
    let mut leaks = Vec::new();
    for (name, secret) in secrets() {
        let forms =
            [secret.clone(), format!("wpkh({secret})"), format!("{ADDRESS}\n{secret}\n"), secret.replace(' ', "\n")];
        for form in &forms {
            for param in [
                "network",
                "descriptors",
                "descriptor_files",
                "xpubs",
                "address_lists",
                "disclosed_xpubs",
                "signed_messages",
                "facts",
            ] {
                let mut params =
                    json!({ "network": "bitcoin", "address_lists": [format!("{ADDRESS}\n")], "facts": FACTS });
                params[param] = if ["network", "facts"].contains(&param) { json!(form) } else { json!([form]) };
                let (text, logged) = scan(&params);
                calls += 1;
                assert!(serde_json::from_str::<Value>(&text).is_err(), "{name} in {param}: the scan answered a report");
                if repeats(&text, &secret) || repeats(&logged, &secret) {
                    leaks.push(format!("{name} in {param}: {text:.160}"));
                }
            }
        }
    }
    assert_eq!(calls, 20 * 4 * 8);
    assert!(leaks.is_empty(), "{} leak(s):\n{}", leaks.len(), leaks.join("\n"));
}
