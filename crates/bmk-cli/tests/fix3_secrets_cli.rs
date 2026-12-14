//! Correction of audit 3, lot "secrets": what the command line says when it cannot use a text, in
//! five families. A path it cannot open, read or write is named by its option and its rank; a
//! command line the parser refuses is answered with the kind of the fault, the option, the
//! position of the argument and the usage; no text it could not use is repeated, whether or not
//! the kit names it as a secret.
//!
//! Data: the phrases of `crates/bmk-inputs/tests/audit3_secrets/phrases.json` (public entropy) and
//! the examples of the repository.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::hashes::{sha256, Hash};
use bmk_inputs::secrets::find_secret;
use serde_json::Value;

const PHRASES: &str = include_str!("../../bmk-inputs/tests/audit3_secrets/phrases.json");

fn bmk(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("run bmk")
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

fn tmp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fix3-secrets-cli");
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir.join(name)
}

fn example(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples").join(name).to_str().expect("path").to_string()
}

fn said(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn phrase(list: &str, i: usize) -> String {
    let all: Value = serde_json::from_str(PHRASES).expect("phrases.json");
    all[list]["nfc"][i].as_str().expect("text").to_string()
}

fn hex_key() -> String {
    sha256::Hash::hash(b"fix3 cli hex key").to_byte_array().iter().map(|b| format!("{b:02x}")).collect()
}

/// What of `secret` the output `said` repeats, if anything: two of its words in a row, a word that
/// is not plain ASCII or has 10 letters or more, a word between quotes, or twelve characters in a row.
fn repeated(said: &str, secret: &str) -> Option<String> {
    let words: Vec<&str> = secret.split(' ').collect();
    if let Some(w) = words.windows(2).find(|w| said.contains(&format!("{} {}", w[0], w[1]))) {
        return Some(format!("{} {}", w[0], w[1]));
    }
    if let Some(w) = words.iter().find(|w| (!w.is_ascii() || w.len() >= 10) && said.contains(**w)) {
        return Some(w.to_string());
    }
    if let Some(w) = words.iter().find(|w| said.contains(&format!("'{w}'"))) {
        return Some(format!("'{w}'"));
    }
    let chars: Vec<char> = secret.chars().collect();
    chars.windows(12).map(|w| w.iter().collect::<String>()).find(|run| said.contains(run.as_str()))
}

/// The command lines of `bmk scan` that the parser refuses, with a secret at fault, and what the
/// answer must say: the kind, the option, the position.
fn refused_lines(secret: &str) -> Vec<(Vec<String>, String)> {
    let (facts, list) = (example("regtest-facts.json"), example("regtest-addresses.txt"));
    let scan = |rest: &[&str]| -> Vec<String> {
        ["scan", "--network", "regtest", "--facts", &facts, "--addresses", &list]
            .iter()
            .chain(rest)
            .map(|s| s.to_string())
            .collect()
    };
    vec![
        (
            strings(&["scan", secret]),
            "unexpected argument: argument 2 of the command line, not repeated here".to_string(),
        ),
        (strings(&[secret]), "unknown command: argument 1 of the command line, not repeated here".to_string()),
        (
            scan(&["--gap-limit", secret]),
            "invalid value for --gap-limit <N>: argument 9 of the command line, not repeated here".to_string(),
        ),
        (
            scan(&[&format!("--gap-limit={secret}")]),
            "invalid value for --gap-limit <N>: argument 8 of the command line, not repeated here".to_string(),
        ),
        (scan(&["--network", secret]), "--network <NETWORK> cannot be given more than once".to_string()),
        (
            scan(&["--addresses", &list, secret]),
            "unexpected argument: argument 10 of the command line, not repeated here".to_string(),
        ),
    ]
}

#[test]
fn passing_a_path_that_cannot_be_opened_is_named_by_its_option_and_its_rank() {
    let (facts, list) = (example("regtest-facts.json"), example("regtest-addresses.txt"));
    let missing = tmp("no-such-file.txt").to_str().expect("path").to_string();
    let cases = [
        (
            strings(&[
                "scan",
                "--network",
                "regtest",
                "--facts",
                &facts,
                "--addresses",
                &list,
                "--addresses",
                &missing,
            ]),
            3,
            "cannot open the address list (path of --addresses no. 2): ",
        ),
        (
            strings(&["scan", "--network", "regtest", &format!("--facts={missing}"), "--addresses", &list]),
            4,
            "cannot open the facts file (path of --facts no. 1): ",
        ),
        (
            strings(&["scan", "--network", "regtest", "--facts", &facts, "--descriptor-file", &missing]),
            3,
            "cannot open the descriptor file (path of --descriptor-file no. 1): ",
        ),
        (
            strings(&[
                "scan",
                "--network",
                "regtest",
                "--facts",
                &facts,
                "--addresses",
                &list,
                "--signed-message",
                &list,
                "--signed-message",
                &missing,
            ]),
            3,
            "cannot open the signed message (path of --signed-message no. 2): ",
        ),
        (
            strings(&["report-pdf", "--report", &missing, "--out", &missing]),
            3,
            "cannot open the report (path of --report no. 1): ",
        ),
    ];
    for (args, code, start) in cases {
        let o = bmk(&args);
        assert_eq!(o.status.code(), Some(code), "{args:?}: {}", said(&o));
        let text = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(text.starts_with(&format!("error: {start}")), "{args:?}: {text}");
        assert!(!text.contains("no-such-file"), "{text}");
    }
}

#[test]
fn breaking_every_command_line_the_parser_refuses_is_answered_by_kind_option_and_position_never_by_its_text() {
    let mut secrets = vec![phrase("french", 0), phrase("japanese", 3), hex_key()];
    // Eleven words of a phrase: no phrase to the kit, a secret all the same.
    let eleven: Vec<String> = phrase("english", 1).split(' ').take(11).map(str::to_string).collect();
    secrets.push(eleven.join(" "));
    assert_eq!(find_secret(&secrets[3]), None, "a text the kit does not name");
    assert_eq!(find_secret(&secrets[2]), None, "64 digits are not named outside a descriptor's door");
    for secret in &secrets {
        for (args, expected) in refused_lines(secret) {
            let o = bmk(&args);
            assert_eq!(o.status.code(), Some(2), "{expected}: {}", said(&o));
            let text = said(&o);
            assert!(text.starts_with(&format!("error: {expected}\n")), "{text}");
            assert!(text.contains("\nUsage: bmk"), "the usage is given: {text}");
            assert!(text.trim_end().ends_with("--help'."), "{text}");
            assert_eq!(repeated(&text, secret), None, "{expected}: {text}");
        }
    }
    // A value missing, the required options missing: named from the command's own definition.
    let o = bmk(&strings(&["scan", "--network", "regtest", "--facts"]));
    assert!(said(&o).starts_with("error: a value is required for --facts <PATH>\n"), "{}", said(&o));
    let o = bmk(&strings(&["scan"]));
    assert!(
        said(&o).starts_with("error: required arguments were not given: --facts <PATH>, --network <NETWORK>"),
        "{}",
        said(&o)
    );
    let o = bmk(&strings(&[]));
    assert!(said(&o).starts_with("error: a command is required: scan, vectors, report-pdf"), "{}", said(&o));
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn neutral_help_version_and_a_scan_that_succeeds_say_what_they_said() {
    for args in [&["--help"][..], &["--version"][..], &["scan", "--help"][..]] {
        let o = bmk(&strings(args));
        assert_eq!(o.status.code(), Some(0), "{args:?}");
        assert!(o.stderr.is_empty(), "{args:?}");
    }
    assert!(String::from_utf8_lossy(&bmk(&strings(&["scan", "--help"])).stdout).contains("Usage: bmk scan [OPTIONS]"));
    let out = tmp("report.json");
    let o = bmk(&strings(&[
        "scan",
        "--network",
        "regtest",
        "--facts",
        &example("regtest-facts.json"),
        "--addresses",
        &example("regtest-addresses.txt"),
        "--out",
        out.to_str().expect("path"),
    ]));
    assert_eq!(o.status.code(), Some(0), "{}", said(&o));
    // A path the command could write is named as given: the person chose it.
    assert!(
        String::from_utf8_lossy(&o.stderr).contains(&format!("report: {} (digest ", out.display())),
        "{}",
        said(&o)
    );
}

#[test]
fn inverse_a_path_the_command_cannot_write_is_named_by_its_option_too() {
    let (facts, list) = (example("regtest-facts.json"), example("regtest-addresses.txt"));
    // A phrase the kit does not name (Korean words without spaces): since 0.1.3 a path the kit names
    // as a secret is refused before any write (tests/fix3_suite_out.rs), so the write error is
    // reached by one it does not name, which is not repeated either.
    let secret: String = phrase("korean", 2).split(' ').collect();
    assert_eq!(find_secret(&secret), None, "a phrase the kit does not name");
    let unwritable = format!("/nonexistent-folder/{secret}/report.json");
    let o =
        bmk(&strings(&["scan", "--network", "regtest", "--facts", &facts, "--addresses", &list, "--out", &unwritable]));
    assert_eq!(o.status.code(), Some(5), "{}", said(&o));
    assert!(said(&o).starts_with("error: cannot write the report to (path of --out no. 1): "), "{}", said(&o));
    assert_eq!(repeated(&said(&o), &secret), None);
    assert!(!said(&o).contains("nonexistent-folder"));
    // A path that could be written but looks like a secret: since 0.1.3 (lot suite-a) no file is made
    // of that name, and the refusal names the option (before, the file was written and the summary
    // did not show its path; tests/fix3_suite_out.rs holds the five families).
    let looks = tmp(&format!("{}.json", phrase("spanish", 1)));
    let o = bmk(&strings(&[
        "scan",
        "--network",
        "regtest",
        "--facts",
        &facts,
        "--addresses",
        &list,
        "--out",
        looks.to_str().expect("path"),
    ]));
    assert_eq!(o.status.code(), Some(2), "{}", said(&o));
    assert!(
        said(&o).starts_with(
            "error: refused (path of --out no. 1): it looks like private key material or a recovery phrase"
        ),
        "{}",
        said(&o)
    );
    assert!(!looks.exists(), "no file of that name");
    assert_eq!(repeated(&said(&o), &phrase("spanish", 1)), None, "{}", said(&o));
}

#[test]
fn derived_no_text_the_command_line_could_not_use_is_repeated_at_any_place_whether_or_not_the_kit_names_it() {
    let missing = tmp("absent-facts.json").to_str().expect("path").to_string();
    let list = example("regtest-addresses.txt");
    let korean_without_spaces: String = phrase("korean", 5).split(' ').collect();
    let mut secrets = vec![korean_without_spaces.clone(), hex_key(), phrase("traditional-chinese", 4)];
    for list_name in
        ["english", "portuguese", "czech", "french", "spanish", "italian", "japanese", "korean", "simplified-chinese"]
    {
        secrets.push(phrase(list_name, 7));
    }
    assert_eq!(find_secret(&korean_without_spaces), None, "a phrase the kit does not name");
    for secret in &secrets {
        let scan = |rest: &[&str]| -> Vec<String> {
            ["scan", "--network", "regtest"].iter().chain(rest.iter()).map(|s| s.to_string()).collect()
        };
        let mut places = vec![
            scan(&["--facts", &missing, "--addresses", secret]),
            scan(&["--facts", &missing, "--descriptor-file", secret]),
            scan(&["--facts", &missing, "--addresses", &list, "--signed-message", secret]),
            scan(&["--addresses", &list, "--facts", secret]),
            scan(&["--facts", &missing, "--addresses", &list, "--gap-limit", secret]),
            strings(&["scan", secret]),
            strings(&["report-pdf", "--report", secret, "--out", &missing]),
            strings(&["vectors", "--reference", secret]),
        ];
        let mut unquoted = scan(&["--facts", &missing, "--addresses"]);
        unquoted.extend(secret.split(' ').map(str::to_string));
        places.push(unquoted);
        for args in places {
            let o = bmk(&args);
            assert!(!o.status.success(), "{args:?}");
            assert_eq!(repeated(&said(&o), secret), None, "{}", said(&o));
        }
    }
}
