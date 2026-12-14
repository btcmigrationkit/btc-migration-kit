//! Audit 3, scope "classification": the command line's door. A secret given where the command line
//! expects a path, a number or nothing must never be written back to the terminal, whether or not
//! its form is one the kit names (THREAT-MODEL.md: a phrase "in a script other than ASCII letters,
//! is not named as a secret, but it is not repeated either").
//!
//! Data: the phrases of `crates/bmk-inputs/tests/audit3_secrets/phrases.json` (public entropy).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::hashes::{sha256, Hash};
use bmk_inputs::secrets::find_secret;
use serde_json::Value;

const PHRASES: &str = include_str!("../../bmk-inputs/tests/audit3_secrets/phrases.json");
const ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

fn bmk(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("run bmk")
}

fn tmp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("audit3-secrets-cli");
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir.join(name)
}

fn phrases(list: &str) -> Vec<String> {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    all[list]["nfc"].as_array().expect("list").iter().map(|p| p.as_str().expect("text").to_string()).collect()
}

fn hex_private_key() -> String {
    sha256::Hash::hash(b"audit3 hex private key").to_byte_array().iter().map(|b| format!("{b:02x}")).collect()
}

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

/// Every place of a `bmk scan` command line where a text that is not public data can land.
fn positions(secret: &str) -> Vec<(&'static str, Vec<String>)> {
    let list = tmp("addresses.txt");
    std::fs::write(&list, format!("{ADDRESS}\n")).expect("address list");
    let list = list.to_str().expect("path").to_string();
    let missing = tmp("no-such-facts.json").to_str().expect("path").to_string();
    let scan = |rest: &[&str]| -> Vec<String> {
        ["scan", "--network", "bitcoin"].iter().chain(rest.iter()).map(|s| s.to_string()).collect()
    };
    let mut out = vec![
        ("the path of --addresses", scan(&["--facts", &missing, "--addresses", secret])),
        ("the path of --descriptor-file", scan(&["--facts", &missing, "--descriptor-file", secret])),
        (
            "the path of --signed-message",
            scan(&["--facts", &missing, "--addresses", &list, "--signed-message", secret]),
        ),
        ("the path of --facts", scan(&["--addresses", &list, "--facts", secret])),
        ("the value of --gap-limit", scan(&["--facts", &missing, "--addresses", &list, "--gap-limit", secret])),
        ("an argument alone", vec!["scan".to_string(), secret.to_string()]),
    ];
    if secret.contains(' ') {
        let mut unquoted = scan(&["--facts", &missing, "--addresses"]);
        unquoted.extend(secret.split(' ').map(str::to_string));
        out.push(("typed without quotes after --addresses", unquoted));
    }
    out
}

/// What of `secret` the output `said` repeats, if anything: two words in a row, a word that is not
/// plain ASCII, a word between the quotes the argument parser writes, or twelve characters in a row.
fn repeated(said: &str, secret: &str) -> Option<String> {
    let words: Vec<&str> = secret.split(' ').collect();
    if let Some(w) = words.windows(2).find(|w| said.contains(&format!("{} {}", w[0], w[1]))) {
        return Some(format!("the words {} and {}, in a row", w[0], w[1]));
    }
    if let Some(w) = words.iter().find(|w| (!w.is_ascii() || w.len() >= 12) && said.contains(**w)) {
        return Some(w.to_string());
    }
    words.iter().find(|w| said.contains(&format!("'{w}'"))).map(|w| format!("the word {w}, quoted"))
}

fn leaks(secrets: &[(String, String)]) -> Vec<String> {
    let mut leaks = Vec::new();
    for (name, secret) in secrets {
        for (position, args) in positions(secret) {
            let o = bmk(&args);
            assert!(!o.status.success(), "{name} as {position}: the command succeeded");
            let said = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            if let Some(what) = repeated(&said, secret) {
                let line = said.lines().next().unwrap_or_default();
                leaks.push(format!("{name} as {position}: repeats {what}: {line}"));
            }
        }
    }
    leaks
}

#[test]
fn passing_a_phrase_of_the_portuguese_or_czech_list_is_repeated_nowhere_on_the_command_line() {
    let mut secrets = Vec::new();
    for list in ["portuguese", "czech"] {
        for (i, p) in phrases(list).into_iter().enumerate().filter(|(i, _)| [0, 10, 21].contains(i)) {
            assert!(find_secret(&p).is_some());
            secrets.push((format!("{list} phrase {i}"), p));
        }
    }
    assert_eq!(leaks(&secrets), Vec::<String>::new());
}

// Fixed in 0.1.3: the command line repeats no text it could not use, whether or not the kit names
// it: `shown()` (bmk-cli/src/main.rs) names a path by its option and its rank ("cannot open the
// address list (path of --addresses no. 1)"), and `usage_error()` answers a command line the parser
// refused with the kind of the fault, the option, the position of the argument and the usage,
// never with the parser's own message. The phrases of these lists are now named too (bmk-inputs,
// secrets.rs): the test takes a phrase the kit does not name when there is one, else the first.
#[test]
fn breaking_a_phrase_of_another_language_is_repeated_nowhere_on_the_command_line() {
    let mut secrets = Vec::new();
    for list in ["french", "spanish", "italian", "japanese", "korean", "simplified-chinese", "traditional-chinese"] {
        let all = phrases(list);
        let phrase = all.iter().find(|p| find_secret(p).is_none()).unwrap_or(&all[0]).clone();
        secrets.push((format!("{list} phrase"), phrase));
    }
    let leaks = leaks(&secrets);
    assert!(leaks.is_empty(), "{} leak(s):\n{}", leaks.len(), leaks.join("\n"));
}

// Fixed in 0.1.3: the fix of the test above (no text the command line could not use is printed
// back); the 64 hexadecimal digits stay unnamed by `find_secret` (a descriptor reads them as a key)
// and are repeated nowhere all the same.
#[test]
fn breaking_a_hex_private_key_a_mini_key_and_an_old_electrum_seed_are_repeated_nowhere_on_the_command_line() {
    let secrets = vec![
        ("64 hex digits".to_string(), hex_private_key()),
        ("mini key".to_string(), mini_key()),
        (
            "old Electrum seed".to_string(),
            "like just love know never something want time out there make look".to_string(),
        ),
    ];
    let leaks = leaks(&secrets);
    assert!(leaks.is_empty(), "{} leak(s):\n{}", leaks.len(), leaks.join("\n"));
}
