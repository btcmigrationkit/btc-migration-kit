//! Audit 3, scope "classification": the window's native door (`wallet`, the command that reads what
//! a person pastes or opens). Data: the phrases of
//! `crates/bmk-inputs/tests/audit3_secrets/phrases.json` (public entropy, they guard nothing).

use bmk_desktop::personal::wallet;
use serde_json::{json, Value};

const PHRASES: &str = include_str!("../../../crates/bmk-inputs/tests/audit3_secrets/phrases.json");

fn phrases(list: &str) -> Vec<String> {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    all[list]["nfc"].as_array().expect("list").iter().map(|p| p.as_str().expect("text").to_string()).collect()
}

/// The window's refusals of `text`: pasted, and opened as a file.
fn refusals(text: &str) -> [Value; 2] {
    [
        wallet(&json!({ "network": "bitcoin", "text": text, "files": [] })).expect_err("refused"),
        wallet(&json!({ "network": "bitcoin", "text": "", "files": [{ "name": "wallet.txt", "text": text }] }))
            .expect_err("refused"),
    ]
}

fn repeats(said: &str, secret: &str) -> bool {
    let words: Vec<&str> = secret.split(' ').collect();
    words.windows(2).any(|w| said.contains(&format!("{} {}", w[0], w[1])))
        || words.iter().any(|w| (!w.is_ascii() || w.len() >= 12) && said.contains(w))
}

#[test]
fn passing_a_phrase_of_the_english_portuguese_or_czech_list_is_refused_as_a_secret_pasted_or_opened() {
    for list in ["english", "portuguese", "czech"] {
        for phrase in phrases(list) {
            for text in [phrase.clone(), phrase.replace(' ', "\n")] {
                for e in refusals(&text) {
                    assert_eq!(e["kind"], "secret", "{list}: {e}");
                    assert!(!repeats(&e.to_string(), &phrase), "{e}");
                }
            }
        }
    }
}

// RED: the window, like the page, does not name a recovery phrase of the French, Spanish, Italian,
// Japanese, Korean or Chinese BIP 39 list: it answers as for a mistyped address ("input"), not as
// for a secret ("secret": "The pasted text was not read: it looks like a recovery phrase...").
// Severity: HAUTE (the same root as crates/bmk-inputs/tests/audit3_secrets.rs: `find_secret`).
// Proposed fix: the wider phrase rule proposed there. Vectors: unchanged. API: unchanged.
#[test]
fn breaking_a_phrase_of_another_language_is_refused_as_a_secret_pasted_or_opened() {
    let mut missed = Vec::new();
    for list in ["french", "spanish", "italian", "japanese", "korean", "simplified-chinese", "traditional-chinese"] {
        let all = phrases(list);
        let named = all.iter().filter(|p| refusals(p).iter().all(|e| e["kind"] == "secret")).count();
        if named != all.len() {
            missed.push(format!("{list}: {named} of {} named", all.len()));
        }
    }
    assert!(missed.is_empty(), "{missed:?}");
}

#[test]
fn derived_no_refusal_of_the_window_repeats_a_secret_whether_it_names_it_or_not() {
    let mut secrets = vec![
        "8b5f87ffeecc8315203e90732822c217ec725d0c80ee42ab4b72d9a07c68da22".to_string(),
        "0x8b5f87ffeecc8315203e90732822c217ec725d0c80ee42ab4b72d9a07c68da22".to_string(),
        "like just love know never something want time out there make look".to_string(),
    ];
    for list in ["french", "spanish", "italian", "japanese", "korean", "simplified-chinese", "traditional-chinese"] {
        secrets.extend(phrases(list));
    }
    for secret in &secrets {
        for text in [
            secret.clone(),
            secret.replace(' ', "\n"),
            format!("wsh({secret})"),
            format!("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu\n{secret}"),
        ] {
            for e in refusals(&text) {
                assert!(!repeats(&e.to_string(), secret), "{e}");
            }
        }
    }
}
