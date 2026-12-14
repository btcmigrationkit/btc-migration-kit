//! Correction of audit 3, lot "suite-a": what `bmk` makes of the paths it writes, and two gates.
//!
//! n° 1, a text that looks like a secret never becomes a file's name, nor is repeated:
//!
//!   PASSING   `--out` of scan, report-pdf, plan and finalize, `--out-dir` of psbt and `--log`,
//!             given a phrase, an extended private key, a WIF key or a BIP 38 key as a file's name,
//!             are refused with exit code 2, no file made, the text not repeated
//!   BREAKING  the same text as a folder of the path: no folder is made, and nothing is read first
//!   NEUTRAL   a deep path of plain words, an address as a file's name, and standard output are
//!             written as before, the summary naming the path
//!   INVERSE   the same text as the path of an input is not refused as a name: it cannot be opened,
//!             and the output is checked before any input is read
//!   DERIVED   one fixed refusal for every option, naming the option only, exactly when
//!             bmk_inputs::secrets::path_holds_secret says so
//!
//! n° 3 at the command line (a BIP 38 key, an extended private key cut by a line break) and n° 5
//! at the command line (a plan or a report that writes a member twice) have one test each here;
//! their five families are in crates/bmk-inputs/tests/fix3_suite_keys.rs and
//! crates/bmk-ops/tests/fix3_suite_json.rs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::bip32::Xpriv;
use bitcoin::NetworkKind;
use bmk_inputs::secrets::path_holds_secret;

const BMK: &str = env!("CARGO_BIN_EXE_bmk");
const PHRASE: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident";

fn bmk(args: &[&str]) -> Output {
    Command::new(BMK).args(args).output().expect("run bmk")
}

fn said(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("fix3-suite-out-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn s(p: &Path) -> String {
    p.to_str().expect("path").to_string()
}

fn kit(path: &str) -> String {
    s(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(path))
}

/// The texts typed where a path is expected: a phrase, an extended private key, a WIF key, a BIP 38
/// key (made here from fixed bytes).
fn secrets() -> Vec<String> {
    let xprv = Xpriv::new_master(NetworkKind::Main, &[21; 32]).expect("master").to_string();
    let wif =
        bitcoin::PrivateKey::new(bitcoin::secp256k1::SecretKey::from_slice(&[22; 32]).expect("key"), NetworkKind::Main)
            .to_wif();
    let mut bip38 = vec![0x01, 0x42, 0xe0, 1, 2, 3, 4];
    bip38.extend([23u8; 32]);
    vec![PHRASE.to_string(), xprv, wif, bitcoin::base58::encode_check(&bip38)]
}

/// Twelve characters of `secret` in a row, if `said` repeats them.
fn repeated(said: &str, secret: &str) -> Option<String> {
    let chars: Vec<char> = secret.chars().collect();
    chars.windows(12).map(|w| w.iter().collect::<String>()).find(|run| said.contains(run.as_str()))
}

const REFUSED: &str = "it looks like private key material or a recovery phrase; no file is made of that name, \
                       nothing was written, and the text is not repeated here";

/// Each command that writes, with `path` given to its output option, the option's name.
fn writers(path: &str, d: &Path) -> Vec<(Vec<String>, &'static str)> {
    let missing = s(&d.join("missing.json"));
    let plan = kit("examples/mainnet-proof-2026-12/2-raised/plan.json");
    let v = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    vec![
        (v(&["scan", "--network", "regtest", "--facts", &missing, "--addresses", &missing, "--out", path]), "--out"),
        (v(&["report-pdf", "--report", &missing, "--out", path]), "--out"),
        (
            v(&[
                "plan",
                "--report",
                &missing,
                "--facts",
                &missing,
                "--network",
                "regtest",
                "--destination",
                "wpkh(x)",
                "--fee-rate",
                "1",
                "--max-fee",
                "1000",
                "--out",
                path,
            ]),
            "--out",
        ),
        (v(&["psbt", "--plan", &plan, "--signer", "bitcoin-core", "--out-dir", path]), "--out-dir"),
        (v(&["finalize", "--plan", &plan, "--psbt", &missing, "--answer", &missing, "--out", path]), "--out"),
        (
            v(&[
                "psbt",
                "--plan",
                &plan,
                "--signer",
                "bitcoin-core",
                "--out-dir",
                &s(&d.join("batch")),
                "--policy",
                &missing,
                "--approvals",
                &missing,
                "--log",
                path,
            ]),
            "--log",
        ),
    ]
}

#[test]
fn passing_a_secret_as_the_name_of_any_file_bmk_writes_is_refused_and_no_file_is_made() {
    let d = dir("passing");
    for secret in secrets() {
        let path = d.join(format!("{secret}.json"));
        for (args, option) in writers(&s(&path), &d) {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let o = bmk(&args);
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", said(&o));
            let start = format!("error: refused (path of {option} no. 1): {REFUSED}");
            assert!(String::from_utf8_lossy(&o.stderr).starts_with(&start), "{args:?}: {}", said(&o));
            assert!(!path.exists(), "no file of that name: {args:?}");
            assert_eq!(repeated(&said(&o), &secret), None, "{}", said(&o));
        }
        assert!(!d.join("batch").exists(), "nothing written beside it either");
    }
}

#[test]
fn breaking_a_secret_as_a_folder_of_the_path_makes_no_folder_and_reads_nothing_first() {
    let d = dir("breaking");
    for secret in secrets() {
        let folder = d.join(&secret);
        let o = bmk(&[
            "psbt",
            "--plan",
            &s(&d.join("no-such-plan.json")),
            "--signer",
            "bitcoin-core",
            "--out-dir",
            &s(&folder.join("batch")),
        ]);
        // The plan cannot be read (exit 3), but the output is refused before it is opened.
        assert_eq!(o.status.code(), Some(2), "{}", said(&o));
        assert!(!folder.exists(), "no folder named by the secret");
        assert_eq!(repeated(&said(&o), &secret), None, "{}", said(&o));
        let o = bmk(&["report-pdf", "--report", &s(&d.join("absent.json")), "--out", &s(&folder.join("r.pdf"))]);
        assert_eq!(o.status.code(), Some(2), "{}", said(&o));
        assert!(said(&o).contains("(path of --out no. 1)"), "{}", said(&o));
    }
}

#[test]
fn neutral_a_deep_path_of_plain_words_an_address_and_standard_output_are_written_as_before() {
    let d = dir("neutral");
    let deep = d.join("home/user/documents/wallets/cold/storage/backup/reports/today/final/check/plan");
    std::fs::create_dir_all(&deep).expect("folders");
    let (facts, list) = (kit("examples/regtest-facts.json"), kit("examples/regtest-addresses.txt"));
    let scan =
        |out: &str| bmk(&["scan", "--network", "regtest", "--facts", &facts, "--addresses", &list, "--out", out]);
    let to_stdout = scan("-");
    assert_eq!(to_stdout.status.code(), Some(0), "{}", said(&to_stdout));
    for path in [deep.join("report.json"), d.join("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080.json")] {
        assert!(!path_holds_secret(&path), "{}", path.display());
        let o = scan(&s(&path));
        assert_eq!(o.status.code(), Some(0), "{}", said(&o));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(&format!("report: {} (digest ", path.display())),
            "{}",
            said(&o)
        );
        assert_eq!(std::fs::read(&path).expect("written"), to_stdout.stdout, "the same report as on standard output");
    }
}

#[test]
fn inverse_a_secret_as_an_input_path_cannot_be_opened_and_the_output_is_checked_before_any_input() {
    let d = dir("inverse");
    let list = kit("examples/regtest-addresses.txt");
    for secret in secrets() {
        let input = s(&d.join(format!("{secret}.json")));
        let o = bmk(&["scan", "--network", "regtest", "--facts", &input, "--addresses", &list, "--out", "-"]);
        assert_eq!(o.status.code(), Some(4), "{}", said(&o));
        assert!(
            String::from_utf8_lossy(&o.stderr).starts_with("error: cannot open the facts file (path of --facts no. 1)")
        );
        assert_eq!(repeated(&said(&o), &secret), None);
        // The same input with a secret as the output: refused for the output, before the input.
        let out = s(&d.join(format!("{secret}.out")));
        let o = bmk(&["scan", "--network", "regtest", "--facts", &input, "--addresses", &list, "--out", &out]);
        assert_eq!(o.status.code(), Some(2), "{}", said(&o));
        assert!(said(&o).contains("(path of --out no. 1)") && !said(&o).contains("--facts"), "{}", said(&o));
    }
}

#[test]
fn derived_one_fixed_refusal_for_every_option_exactly_when_the_rule_names_a_component() {
    let d = dir("derived");
    let (facts, list) = (kit("examples/regtest-facts.json"), kit("examples/regtest-addresses.txt"));
    let mut cases: Vec<PathBuf> = secrets().iter().map(|x| d.join(x)).collect();
    cases.push(d.join("report.json"));
    cases.push(d.join("abandon ability able.json"));
    cases.push(d.join(format!("{}/report.json", PHRASE.replace(' ', "/"))));
    for path in cases {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("folders");
        }
        let o = bmk(&["scan", "--network", "regtest", "--facts", &facts, "--addresses", &list, "--out", &s(&path)]);
        let refused = o.status.code() == Some(2);
        assert_eq!(refused, path_holds_secret(&path), "{}: {}", path.display(), said(&o));
        if refused {
            assert_eq!(
                String::from_utf8_lossy(&o.stderr),
                format!("error: refused (path of --out no. 1): {REFUSED}\n")
            );
        } else {
            assert_eq!(o.status.code(), Some(0), "{}", said(&o));
        }
    }
}

// n° 3 at the command line: a BIP 38 key given as an extended key, and an extended private key
// cut by a line break in a descriptor and in an address list, are refused as private key material.
#[test]
fn breaking_a_bip38_key_and_a_cut_extended_private_key_are_refused_at_the_command_line_unrepeated() {
    let d = dir("keys");
    let facts = kit("examples/regtest-facts.json");
    let tprv = Xpriv::new_master(NetworkKind::Test, &[24; 32]).expect("master").to_string();
    let cut = format!("{}\n{}", &tprv[..64], &tprv[64..]);
    let bip38 = secrets().pop().expect("a BIP 38 key");
    let list = d.join("list.txt");
    std::fs::write(&list, format!("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080\n{cut}\n")).expect("list");
    let descriptor = format!("wpkh({cut}/0/*)");
    let list = s(&list);
    let cases = [
        (["--xpub", bip38.as_str()], bip38.as_str()),
        (["--descriptor", descriptor.as_str()], tprv.as_str()),
        (["--addresses", list.as_str()], tprv.as_str()),
    ];
    for (rest, secret) in cases {
        let mut args = vec!["scan", "--network", "regtest", "--facts", facts.as_str()];
        args.extend_from_slice(&rest);
        let o = bmk(&args);
        assert_eq!(o.status.code(), Some(3), "{}", said(&o));
        assert!(said(&o).contains("private key material"), "{}", said(&o));
        assert_eq!(repeated(&said(&o), secret), None, "{}", said(&o));
    }
}

// n° 5 at the command line: a plan or a report that writes a member twice is refused, where the
// same file written once is read.
#[test]
fn breaking_a_plan_or_a_report_that_writes_a_member_twice_is_refused_by_bmk() {
    let d = dir("twice");
    let proof = |p: &str| kit(&format!("examples/mainnet-proof-2026-12/{p}"));
    let plan = std::fs::read_to_string(proof("2-raised/plan.json")).expect("plan");
    let twice = plan.replacen("{\n", &format!("{{\n  \"digest\": \"{}\",\n", "0".repeat(64)), 1);
    let dup = d.join("plan.json");
    std::fs::write(&dup, &twice).expect("plan");
    let after = |plan: &str| {
        bmk(&["after", "--plan", plan, "--before", &proof("report.json"), "--after", &proof("after/report-after.json")])
    };
    let o = after(&proof("2-raised/plan.json"));
    assert_eq!(o.status.code(), Some(0), "the proof's plan as written: {}", said(&o));
    let o = after(&s(&dup));
    assert_eq!(o.status.code(), Some(3), "{}", said(&o));
    let line =
        twice.lines().position(|l| l.trim_start().starts_with("\"digest\"") && !l.contains("00000000")).expect("line")
            + 1;
    assert!(said(&o).contains(&format!("the plan names a member twice in one object (line {line})")), "{}", said(&o));
    let out = d.join("psbts");
    let o = bmk(&["psbt", "--plan", &s(&dup), "--signer", "bitcoin-core", "--out-dir", &s(&out)]);
    assert_eq!(o.status.code(), Some(3), "{}", said(&o));
    assert!(!out.exists(), "nothing written");
    let report = std::fs::read_to_string(proof("report.json")).expect("report");
    let report_twice = d.join("report.json");
    std::fs::write(&report_twice, report.replacen("{\n", "{\n  \"format\": \"exposure-report/0\",\n", 1))
        .expect("report");
    let o = bmk(&[
        "after",
        "--plan",
        &proof("2-raised/plan.json"),
        "--before",
        &s(&report_twice),
        "--after",
        &proof("after/report-after.json"),
    ]);
    assert_eq!(o.status.code(), Some(3), "{}", said(&o));
    assert!(said(&o).contains("the report before names a member twice in one object"), "{}", said(&o));
}
