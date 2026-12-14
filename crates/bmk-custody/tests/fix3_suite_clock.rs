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
    let plan = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/mainnet-proof-2026-12/2-raised/plan.json"))
        .expect("plan");
    let plan_twice = d.join("plan.json");
    std::fs::write(&plan_twice, plan.replacen("{\n", &format!("{{\n  \"digest\": \"{}\",\n", "0".repeat(64)), 1)).expect("plan");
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
    for (args, says) in [
        (vec!["check", option.as_str()], "an option needs a value (argument 2 of the command line, not repeated here)"),
        (vec!["check", phrase, "x"], "an argument must start with -- (argument 2 of the command line, not repeated here)"),
        (
            vec!["check", option.as_str(), "a", option.as_str(), "b"],
            "an option is given twice (argument 4 of the command line, not repeated here)",
        ),
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(2), "{}", said(&o));
        assert_eq!(String::from_utf8_lossy(&o.stderr), format!("error: {says}\n"));
        assert!(!said(&o).contains("abandon ability"), "{}", said(&o));
    }
}
