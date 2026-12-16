//! Correction of audit 3, lot "suite-a".
//!
//! n° 7, the audit log and a clock set back: a writer appended a line whose time was before the
//! last line's, and the log no longer verified, for good. The correction chosen is the safest one:
//! `log::next_line` refuses to write such a line, and says why (the time is never changed to hide a
//! clock that went back); every writer of the kit goes through it (`bmk`, `bmk-custody`, `bmk-api`,
//! the window).
//!
//!   PASSING   a clock that stands still or goes on writes lines that verify, `bmk-custody
//!             log-checkpoint` included
//!   BREAKING  a time before the last line's is refused, naming both times; `bmk-custody
//!             log-checkpoint` after a line written by a clock set ahead writes nothing, exit 3
//!   NEUTRAL   an empty log takes any time, a last line without a time is left to the verifier as
//!             before, and a log written in order verifies as before
//!   INVERSE   the writer refuses exactly the lines the verifier would refuse for their time
//!   DERIVED   a refusal says nothing of the event, and a log the writer accepts always verifies
//!
//! n° 5 here: an approval, and a plan or a report given to `bmk-custody`, that writes a member
//! twice is refused (the policy since the decoders' n° 8). And the command line of `bmk-custody`
//! names an argument it cannot use by its position, never repeating it.
//!
//! n° 1 in `bmk-custody`: no file it writes or makes takes a name that looks like private key
//! material or a recovery phrase (the approvals `approve` appends to, the log `check`,
//! `log-checkpoint` and `export` append to, the export's JSON and CSV), by the rule of `bmk`:
//!
//!   PASSING   a phrase, an extended private key, a WIF key or a BIP 38 key as the name of any of
//!             them is refused with exit code 2, no file made, the text not repeated
//!   BREAKING  the same text as a folder of the path makes no folder, and is refused before any
//!             input (the policy, the key) is read
//!   NEUTRAL   ordinary paths, a deep path of plain words included, are written as before, and the
//!             commands that write nothing are unchanged
//!   INVERSE   the same text as a path the command only reads is answered as a file that cannot be
//!             read, or an empty log, never refused as a name
//!   DERIVED   one fixed refusal for each option, exactly when bmk_inputs::secrets::path_holds_secret
//!             names a component of the path

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::NetworkKind;
use bmk_custody::approval::{parse_file, Approval};
use bmk_custody::log::{line, next_line, verify, GENESIS};
use bmk_custody::policy::parse;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_bmk-custody");
/// 2100-01-01: the time of a line written by a clock set ahead.
const AHEAD: u64 = 4_102_444_800;

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("custody-suite-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("run bmk-custody")
}

fn said(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn secret(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).expect("key")
}

fn xonly(i: u8) -> String {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(i)).x_only_public_key().0.serialize().to_lower_hex_string()
}

/// A regtest policy at any time, one approver (key 11) for both quorums.
fn policy_bytes() -> Vec<u8> {
    let tpub = Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[5; 32]).expect("master"));
    serde_json::to_vec_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": {
            "max_sats_per_tx": 1_000_000_000,
            "max_sats_per_batch": 1_000_000_000,
            "max_feerate_sat_vb": 1_000,
            "max_fee_sats_per_tx": 1_000_000,
            "windows_utc": [],
        },
        "destinations": { "allowed_descriptors": [format!("wpkh({tpub}/0/*)")] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "Treasury", "key": xonly(11) }] },
    }))
    .expect("policy")
}

/// The policy, approver 11's key file (its owner's only) and a log of one line at `time`, in `d`.
fn files(d: &Path, time: u64) -> (PathBuf, PathBuf, PathBuf) {
    let (policy, key, log) = (d.join("policy.json"), d.join("approver.key"), d.join("audit.log"));
    let bytes = policy_bytes();
    std::fs::write(&policy, &bytes).expect("policy");
    std::fs::write(&key, format!("{}\n", secret(11).secret_bytes().to_lower_hex_string())).expect("key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let first = line(0, time, &GENESIS, &bmk_custody::sha256(&bytes), &json!({ "kind": "plan-checked" }));
    std::fs::write(&log, format!("{first}\n")).expect("log");
    (policy, key, log)
}

fn event(n: u64) -> Value {
    json!({ "kind": "plan-checked", "n": n })
}

#[test]
fn passing_a_clock_that_stands_still_or_goes_on_writes_lines_that_verify() {
    let p = parse(&policy_bytes()).expect("policy");
    let mut log = String::new();
    for (n, t) in [100u64, 100, 101, 101, 5_000].into_iter().enumerate() {
        log.push_str(&next_line(&log, t, &p.digest, &event(n as u64)).expect("written"));
        log.push('\n');
    }
    let r = verify(&log, &p.approvers);
    assert!(r.ok(), "{:?}", r.problems);
    assert_eq!(r.entries, 5);
    // The command: a checkpoint after a line of the past is appended and the log verifies.
    let d = dir("passing");
    let (policy, key, log_path) = files(&d, 1_000);
    let o = run(&["log-checkpoint", "--log", &s(&log_path), "--policy", &s(&policy), "--secret-key-file", &s(&key)]);
    assert_eq!(o.status.code(), Some(0), "{}", said(&o));
    let r = verify(&std::fs::read_to_string(&log_path).expect("log"), &p.approvers);
    assert!(r.ok() && r.entries == 2 && r.checkpoints.len() == 1, "{r:?}");
}

#[test]
fn breaking_a_time_before_the_last_line_s_is_refused_and_the_command_writes_nothing() {
    let p = parse(&policy_bytes()).expect("policy");
    let first = format!("{}\n", next_line("", 200, &p.digest, &event(0)).expect("first"));
    let e = next_line(&first, 199, &p.digest, &event(1)).expect_err("refused");
    assert!(e.starts_with("the machine's clock reads 199, before the time of the log's last line (200)"), "{e}");
    assert!(e.contains("Nothing was written"), "{e}");
    // After a line written by a clock set ahead, the command's clock (now) is before it.
    let d = dir("breaking");
    let (policy, key, log_path) = files(&d, AHEAD);
    let before = std::fs::read(&log_path).expect("log");
    let o = run(&["log-checkpoint", "--log", &s(&log_path), "--policy", &s(&policy), "--secret-key-file", &s(&key)]);
    assert_eq!(o.status.code(), Some(3), "{}", said(&o));
    assert!(said(&o).contains(&format!("before the time of the log's last line ({AHEAD})")), "{}", said(&o));
    assert_eq!(std::fs::read(&log_path).expect("log"), before, "nothing written");
    assert!(verify(&String::from_utf8(before).expect("text"), &p.approvers).ok(), "the log still verifies");
}

#[test]
fn neutral_an_empty_log_takes_any_time_and_a_last_line_without_a_time_is_left_to_the_verifier() {
    let p = parse(&policy_bytes()).expect("policy");
    for t in [0, 1, AHEAD, u64::MAX] {
        assert!(next_line("", t, &p.digest, &event(0)).is_ok(), "{t}");
    }
    // A last line without a time (written by hand): its sequence number is followed, as before; the
    // verifier names the line.
    let hand = "{\"seq\":3}\n";
    let next: Value = serde_json::from_str(&next_line(hand, 1, &p.digest, &event(4)).expect("written")).expect("json");
    assert_eq!(next["seq"], 4);
    assert!(!verify(hand, &p.approvers).ok());
    // A log written in order verifies as before.
    let mut log = String::new();
    for t in 0..20u64 {
        log.push_str(&next_line(&log, 1_000 + t / 3, &p.digest, &event(t)).expect("written"));
        log.push('\n');
    }
    assert!(verify(&log, &p.approvers).ok());
}

#[test]
fn inverse_the_writer_refuses_exactly_the_lines_the_verifier_refuses_for_their_time() {
    let p = parse(&policy_bytes()).expect("policy");
    let mut log = String::new();
    let mut last = 0u64;
    let mut state = 7u64;
    for n in 0..60u64 {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let t = 1_000 + (state >> 33) % 50;
        let seq = log.lines().count() as u64;
        let built = line(seq, t, &bmk_custody::log::head_of(&log), &p.digest, &event(n));
        let verified = verify(&format!("{log}{built}\n"), &p.approvers);
        match next_line(&log, t, &p.digest, &event(n)) {
            Ok(written) => {
                assert!(t >= last, "{t} after {last}");
                assert!(verified.ok(), "{:?}", verified.problems);
                log.push_str(&written);
                log.push('\n');
                last = t;
            }
            Err(_) => {
                assert!(t < last);
                assert!(verified.problems.iter().any(|p| p.contains("before the previous entry")), "{verified:?}");
            }
        }
    }
    assert!(verify(&log, &p.approvers).ok());
}

#[test]
fn derived_a_refusal_says_nothing_of_the_event_and_a_log_the_writer_accepts_always_verifies() {
    let p = parse(&policy_bytes()).expect("policy");
    let mut log = format!("{}\n", next_line("", 500, &p.digest, &event(0)).expect("first"));
    let secret_like = json!({ "kind": "plan-checked", "note": "abandon ability able about above absent absorb" });
    let e = next_line(&log, 499, &p.digest, &secret_like).expect_err("refused");
    assert!(!e.contains("abandon") && !e.contains("plan-checked"), "{e}");
    for t in [500, 501, 499, 0, 10_000, 9_999] {
        if let Ok(l) = next_line(&log, t, &p.digest, &event(t)) {
            log.push_str(&l);
            log.push('\n');
        }
        assert!(verify(&log, &p.approvers).ok(), "after {t}: {log}");
    }
    assert_eq!(verify(&log, &p.approvers).entries, 4, "500, 501, then 10,000: 499, 0 and 9,999 refused");
}

// n° 5: an approval that writes a member twice is refused (a reader kept the last), and so is a
// plan given to `bmk-custody approve`, before it is signed.
#[test]
fn breaking_an_approval_or_a_plan_that_writes_a_member_twice_is_refused_by_the_custodian_s_tools() {
    let digest = [9u8; 32];
    let approval = Approval::sign(bmk_custody::approval::Subject::Plan(digest), &secret(11)).to_line();
    assert!(Approval::from_line(&approval).is_ok());
    let twice = approval.replacen('{', &format!("{{\"digest\":\"{}\",", "aa".repeat(32)), 1);
    assert_eq!(Approval::from_line(&twice).expect_err("refused"), "an approval names one of its members twice");
    assert_eq!(
        parse_file(&format!("{approval}\n{twice}\n")).expect_err("refused"),
        "approvals, line 2: an approval names one of its members twice"
    );
    let d = dir("twice");
    let (_, key, _) = files(&d, 1);
    let plan = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/mainnet-proof-2026-12/2-raised/plan.json"),
    )
    .expect("plan");
    let plan_twice = d.join("plan.json");
    std::fs::write(&plan_twice, plan.replacen("{\n", &format!("{{\n  \"digest\": \"{}\",\n", "0".repeat(64)), 1))
        .expect("plan");
    let approvals = d.join("approvals.txt");
    let o = run(&["approve", "--plan", &s(&plan_twice), "--secret-key-file", &s(&key), "--approvals", &s(&approvals)]);
    assert_eq!(o.status.code(), Some(3), "{}", said(&o));
    assert!(said(&o).contains("the plan names a member twice in one object (line 13)"), "{}", said(&o));
    assert!(!approvals.exists(), "nothing signed");
}

// The command line of `bmk-custody` names an argument it cannot use by its position.
#[test]
fn breaking_an_argument_bmk_custody_cannot_use_is_named_by_its_position_never_repeated() {
    let phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident";
    let option = format!("--{phrase}");
    // Since the external audit of 2026-12-16 (BMK-CUST-02), an option the subcommand does not take is
    // refused before its value is looked for: the phrase as an option is an unknown one, and the two
    // other faults are shown on an option `check` takes.
    let unknown = "unknown option (argument 2 of the command line, not repeated here): bmk-custody check takes \
                   --policy, --approvals, --plan, --at and --log";
    for (args, says) in [
        (vec!["check", option.as_str()], unknown),
        (vec!["check", option.as_str(), "a"], unknown),
        (
            vec!["check", "--log", phrase, "--log"],
            "an option needs a value (argument 4 of the command line, not repeated here)",
        ),
        (
            vec!["check", phrase, "x"],
            "an argument must start with -- (argument 2 of the command line, not repeated here)",
        ),
        (
            vec!["check", "--log", phrase, "--log", phrase],
            "an option is given twice (argument 4 of the command line, not repeated here)",
        ),
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(2), "{}", said(&o));
        assert_eq!(String::from_utf8_lossy(&o.stderr), format!("error: {says}\n"));
        assert!(!said(&o).contains("abandon ability"), "{}", said(&o));
    }
}

/// The texts typed where a path is expected: a phrase, an extended private key, a WIF key and a
/// BIP 38 key (from fixed bytes).
fn secrets() -> Vec<String> {
    let xprv = Xpriv::new_master(NetworkKind::Main, &[51; 32]).expect("master").to_string();
    let wif = bitcoin::PrivateKey::new(secret(52), NetworkKind::Main).to_wif();
    let mut bip38 = vec![0x01, 0x42, 0xc0, 5, 6, 7, 8];
    bip38.extend([53u8; 32]);
    vec![PHRASE.to_string(), xprv, wif, bitcoin::base58::encode_check(&bip38)]
}

const PHRASE: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident";

/// Twelve characters of `secret` in a row, if `said` repeats them.
fn repeated(said: &str, secret: &str) -> Option<String> {
    let chars: Vec<char> = secret.chars().collect();
    chars.windows(12).map(|w| w.iter().collect::<String>()).find(|run| said.contains(run.as_str()))
}

/// The refusal of a path the command would write, for `option` (`--log`, ...).
fn refusal(option: &str) -> String {
    format!(
        "error: refused {option}: its path looks like private key material or a recovery phrase; no file is made \
         of that name, nothing was written, and the text is not repeated here\n"
    )
}

/// Each command that writes a path, with `path` given to that option and every other argument
/// a file that is not there: the refusal comes before any of them is read.
fn writers(d: &Path, path: &str) -> Vec<(Vec<String>, &'static str)> {
    let missing = s(&d.join("missing"));
    let v = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let export = |option: &str| {
        let mut a = v(&["export", "--plan", &missing, "--before", &missing, "--policy", &missing]);
        for o in ["--log", "--out-json", "--out-csv"] {
            a.push(o.to_string());
            a.push(if o == option { path.to_string() } else { s(&d.join(format!("x{}", &o[2..]))) });
        }
        a
    };
    vec![
        (v(&["approve", "--policy", &missing, "--secret-key-file", &missing, "--approvals", path]), "--approvals"),
        (v(&["check", "--policy", &missing, "--approvals", &missing, "--plan", &missing, "--log", path]), "--log"),
        (v(&["log-checkpoint", "--log", path, "--policy", &missing, "--secret-key-file", &missing]), "--log"),
        (export("--log"), "--log"),
        (export("--out-json"), "--out-json"),
        (export("--out-csv"), "--out-csv"),
    ]
}

#[test]
fn passing_a_secret_as_the_name_of_a_file_bmk_custody_writes_is_refused_and_no_file_is_made() {
    let d = dir("paths-passing");
    for secret in secrets() {
        let path = d.join(format!("{secret}.txt"));
        for (args, option) in writers(&d, &s(&path)) {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let o = run(&args);
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", said(&o));
            assert_eq!(String::from_utf8_lossy(&o.stderr), refusal(option), "{args:?}");
            assert!(!path.exists(), "no file of that name: {args:?}");
            assert_eq!(repeated(&said(&o), &secret), None, "{}", said(&o));
        }
    }
    assert_eq!(std::fs::read_dir(&d).expect("folder").count(), 0, "nothing written beside it either");
}

#[test]
fn breaking_a_secret_as_a_folder_of_the_path_makes_no_folder_and_is_refused_before_any_input_is_read() {
    let d = dir("paths-breaking");
    for secret in secrets() {
        let folder = d.join(&secret);
        for (args, option) in writers(&d, &s(&folder.join("file.txt"))) {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let o = run(&args);
            // Every input is missing (exit 3 if read): the path is refused first.
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", said(&o));
            assert!(said(&o).contains(&format!("refused {option}:")), "{}", said(&o));
            assert!(!folder.exists(), "no folder named by the secret");
            assert_eq!(repeated(&said(&o), &secret), None, "{}", said(&o));
        }
    }
}

#[test]
fn neutral_ordinary_paths_are_written_as_before_and_commands_that_write_nothing_are_unchanged() {
    let d = dir("paths-neutral");
    let (policy, key, _) = files(&d, 1_000);
    let deep = d.join("home/user/documents/custody/approvals/today/final/check/policy/signed/kept/here");
    std::fs::create_dir_all(&deep).expect("folders");
    for path in [deep.join("approvals.txt"), d.join("approvals.txt")] {
        assert!(!bmk_inputs::secrets::path_holds_secret(&path));
        let o = run(&["approve", "--policy", &s(&policy), "--secret-key-file", &s(&key), "--approvals", &s(&path)]);
        assert_eq!(o.status.code(), Some(0), "{}", said(&o));
        let text = std::fs::read_to_string(&path).expect("appended");
        assert!(Approval::from_line(text.trim_end()).expect("an approval").holds());
    }
    // Without --approvals the approval is printed, as before; pubkey writes nothing.
    let o = run(&["approve", "--policy", &s(&policy), "--secret-key-file", &s(&key)]);
    assert_eq!(o.status.code(), Some(0), "{}", said(&o));
    assert!(Approval::from_line(String::from_utf8_lossy(&o.stdout).trim_end()).is_ok());
    let o = run(&["pubkey", "--secret-key-file", &s(&key)]);
    assert_eq!((o.status.code(), String::from_utf8_lossy(&o.stdout).trim().to_string()), (Some(0), xonly(11)));
}

#[test]
fn inverse_a_secret_as_a_path_the_command_only_reads_is_answered_as_unreadable_never_refused_as_a_name() {
    let d = dir("paths-inverse");
    let (policy, _, _) = files(&d, 1_000);
    let plan = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/mainnet-proof-2026-12/2-raised/plan.json");
    for secret in secrets() {
        let read_only = d.join(format!("{secret}.txt"));
        // The approvals `check` reads: a file that is not there, not a name refused.
        let o = run(&["check", "--policy", &s(&policy), "--approvals", &s(&read_only), "--plan", &s(&plan)]);
        assert_eq!(o.status.code(), Some(3), "{}", said(&o));
        assert!(said(&o).contains("cannot read the approvals file"), "{}", said(&o));
        assert_eq!(repeated(&said(&o), &secret), None, "{}", said(&o));
        // The log `log-verify` reads: absent, it is an empty log, and nothing is made.
        let o = run(&["log-verify", "--log", &s(&read_only), "--policy", &s(&policy)]);
        assert_eq!(o.status.code(), Some(0), "{}", said(&o));
        assert!(!read_only.exists());
    }
}

#[test]
fn derived_one_fixed_refusal_for_each_option_exactly_when_the_rule_names_a_component() {
    let d = dir("paths-derived");
    let (policy, key, _) = files(&d, 1_000);
    let mut cases: Vec<PathBuf> = secrets().iter().map(|x| d.join(x)).collect();
    cases.push(d.join("approvals.txt"));
    cases.push(d.join("abandon ability able.txt"));
    cases.push(d.join(format!("{}/approvals.txt", PHRASE.replace(' ', "/"))));
    for path in cases {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("folders");
        }
        let o = run(&["approve", "--policy", &s(&policy), "--secret-key-file", &s(&key), "--approvals", &s(&path)]);
        let refused = o.status.code() == Some(2);
        assert_eq!(refused, bmk_inputs::secrets::path_holds_secret(&path), "{}: {}", path.display(), said(&o));
        if refused {
            assert_eq!(String::from_utf8_lossy(&o.stderr), refusal("--approvals"));
            assert!(!path.exists());
        } else {
            assert_eq!(o.status.code(), Some(0), "{}", said(&o));
            assert!(path.exists());
        }
    }
}
