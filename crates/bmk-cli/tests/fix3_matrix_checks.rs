//! `bmk psbt` and `bmk finalize` under `--policy` print every check of the custodian's gate, held or
//! not, as `bmk-custody check` does: what `THREAT-MODEL.md` and `docs/developers/migration.md` say ("every check is
//! printed"). Found on the main network by the matrix of 0.1.3 (M3): they printed the failed checks
//! and the two quorums only.
//!
//!   PASSING   `bmk psbt` under a policy the plan holds to prints each check as held, then the quorums
//!   BREAKING  under a policy whose fee rate the plan passes, the failed check is printed beside the
//!             held ones, and nothing is written
//!   NEUTRAL   without `--policy` no check is printed; the local API's refusal still names the failed
//!             checks only
//!   INVERSE   `bmk finalize` under the policy prints every check too
//!   DERIVED   the lines printed are those of the evaluation (`bmk_ops::custody::check_lines`), and the
//!             texts that say so are still there
//!
//! On the migration vector `wpkh-at-rest`, its policy approved by one approver (key 11).

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use serde_json::{json, Value};

fn bmk(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-fix3-checks-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn case() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON");
    v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case").clone()
}

/// The files of a custodian in `d` for the case's plan, under a policy of `max_feerate` sat/vB at
/// most: (policy's bytes, approvals' text, the plan's JSON), and the arguments the gate takes.
fn custodian(d: &Path, max_feerate: u64) -> (Vec<u8>, String, Value, Vec<String>) {
    let c = case();
    let sk = SecretKey::from_slice(&[11; 32]).expect("key");
    let key = Keypair::from_secret_key(&Secp256k1::new(), &sk).x_only_public_key().0.serialize();
    let policy = serde_json::to_vec_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": max_feerate,
                    "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [c["destination"]] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "A", "key": key.to_lower_hex_string() }] },
    }))
    .expect("policy");
    let plan_text = c["plan"]["text"].as_str().expect("plan");
    let plan: Value = serde_json::from_str(plan_text).expect("plan");
    let digest = bmk_custody::engine::plan_digest(&plan).expect("digest");
    let approvals = [
        Approval::sign(Subject::Policy(bmk_custody::sha256(&policy)), &sk).to_line(),
        Approval::sign(Subject::Plan(digest), &sk).to_line(),
    ]
    .join("\n")
        + "\n";
    std::fs::write(d.join("policy.json"), &policy).expect("policy");
    std::fs::write(d.join("approvals.jsonl"), &approvals).expect("approvals");
    std::fs::write(d.join("plan.json"), plan_text).expect("plan");
    let gate = ["--policy", "policy.json", "--approvals", "approvals.jsonl", "--log", "audit.log"]
        .iter()
        .enumerate()
        .map(|(i, a)| if i % 2 == 1 { s(&d.join(a)) } else { a.to_string() })
        .collect();
    (policy, approvals, plan, gate)
}

/// `bmk psbt` of the case's plan in `d`, with `gate` (the policy's arguments, or none).
fn psbt(d: &Path, gate: &[String]) -> Output {
    let c = case();
    let prev: String =
        c["prev_txs"].as_array().expect("prev").iter().map(|t| format!("{}\n", t.as_str().expect("tx"))).collect();
    std::fs::write(d.join("prev.txt"), prev).expect("prev");
    let mut args: Vec<String> = ["psbt", "--plan", "", "--prev-txs", "", "--signer", "bitcoin-core", "--out-dir", ""]
        .iter()
        .map(|a| a.to_string())
        .collect();
    (args[2], args[4], args[8]) = (s(&d.join("plan.json")), s(&d.join("prev.txt")), s(&d.join("psbt")));
    args.extend(gate.iter().cloned());
    bmk(&args)
}

/// The lines of the gate a command printed: each check and each quorum, held or not.
fn gate_lines(o: &Output) -> Vec<String> {
    stderr(o).lines().filter(|l| l.starts_with("ok   ") || l.starts_with("FAIL ")).map(str::to_string).collect()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs()
}

#[test]
fn passing_bmk_psbt_under_a_policy_the_plan_holds_to_prints_each_check_as_held_then_the_quorums() {
    let d = dir("passing");
    let (policy, approvals, plan, gate) = custodian(&d, 10);
    let o = psbt(&d, &gate);
    assert!(o.status.success(), "{}", stderr(&o));
    let (_, e) = bmk_ops::custody::check(&policy, &approvals, &plan, now()).expect("evaluation");
    let lines = gate_lines(&o);
    assert_eq!(lines.len(), e.checks.len() + 2, "{lines:#?}");
    for check in &e.checks {
        assert!(lines.iter().any(|l| l.starts_with(&format!("ok   {}: ", check.name))), "{}: {lines:#?}", check.name);
    }
    assert_eq!(
        lines[lines.len() - 2..],
        ["ok   policy approved by 1 of 1 needed: A", "ok   plan approved by 1 of 1 needed: A"]
    );
    assert!(d.join("psbt").join("tx-0.psbt").exists());
}

#[test]
fn breaking_a_plan_above_the_policy_s_fee_rate_is_refused_with_its_failed_check_beside_the_held_ones() {
    let d = dir("breaking");
    let (_, _, _, gate) = custodian(&d, 1);
    let o = psbt(&d, &gate);
    assert_eq!(o.status.code(), Some(7), "{}", stderr(&o));
    let lines = gate_lines(&o);
    assert!(lines.contains(&"FAIL the fee rate is under the policy's: 2 sat/vB, at most 1".to_string()), "{lines:#?}");
    assert!(lines.iter().any(|l| l.starts_with("ok   the plan is for the policy's network: ")), "{lines:#?}");
    assert!(lines.iter().any(|l| l.starts_with("ok   the transactions are the ones the plan states")), "{lines:#?}");
    assert!(!d.join("psbt").join("tx-0.psbt").exists(), "nothing written");
}

#[test]
fn neutral_without_a_policy_no_check_is_printed_and_the_api_s_refusal_names_the_failed_checks_only() {
    let d = dir("neutral");
    let (policy, approvals, _, _) = custodian(&d, 1);
    let o = psbt(&d, &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(gate_lines(&o), Vec::<String>::new());
    let c = case();
    let prev: String =
        c["prev_txs"].as_array().expect("prev").iter().map(|t| format!("{}\n", t.as_str().expect("tx"))).collect();
    let params = json!({
        "plan": c["plan"]["text"], "prev_txs": prev, "signer": "bitcoin-core",
        "policy": String::from_utf8(policy).expect("policy"), "approvals": approvals,
    });
    let refused = bmk_api::local::call("psbt", &params, None, now()).expect_err("refused");
    assert!(
        refused.message.contains("FAIL the fee rate is under the policy's: 2 sat/vB, at most 1"),
        "{}",
        refused.message
    );
    assert!(!refused.message.contains("ok   the plan is for the policy's network"), "{}", refused.message);
}

#[test]
fn inverse_bmk_finalize_under_the_policy_prints_every_check_too() {
    let d = dir("inverse");
    let (policy, approvals, plan, gate) = custodian(&d, 10);
    let c = case();
    std::fs::write(d.join("tx-0.psbt.txt"), c["psbts"][0]["base64"].as_str().expect("psbt")).expect("psbt");
    let mut args: Vec<String> = vec!["finalize".into(), "--plan".into(), s(&d.join("plan.json"))];
    args.extend(["--psbt".to_string(), s(&d.join("tx-0.psbt.txt")), "--out".into(), s(&d.join("tx.hex"))]);
    for (n, answer) in c["answers"][0].as_array().expect("answers").iter().enumerate() {
        let path = d.join(format!("answer-{n}.txt"));
        std::fs::write(&path, answer.as_str().expect("answer")).expect("answer");
        args.extend(["--answer".to_string(), s(&path)]);
    }
    args.extend(gate);
    let o = bmk(&args);
    assert!(o.status.success(), "{}", stderr(&o));
    let (_, e) = bmk_ops::custody::check(&policy, &approvals, &plan, now()).expect("evaluation");
    let lines = gate_lines(&o);
    assert_eq!(lines.len(), e.checks.len() + 2, "{lines:#?}");
    assert!(e.checks.iter().all(|k| lines.iter().any(|l| l.starts_with(&format!("ok   {}: ", k.name)))), "{lines:#?}");
    assert!(d.join("tx.hex").exists());
}

#[test]
fn derived_the_lines_printed_are_those_of_the_evaluation_and_the_texts_that_say_so_are_still_there() {
    let d = dir("derived");
    let (policy, approvals, plan, gate) = custodian(&d, 10);
    let o = psbt(&d, &gate);
    assert!(o.status.success(), "{}", stderr(&o));
    let (_, e) = bmk_ops::custody::check(&policy, &approvals, &plan, now()).expect("evaluation");
    let expected = bmk_ops::custody::check_lines(&e);
    let printed = gate_lines(&o);
    assert_eq!(printed.len(), expected.len());
    for (p, x) in printed.iter().zip(&expected) {
        // The hours' check names the Unix time of its own run.
        if x.starts_with("ok   the time is within the policy's hours: ") {
            assert!(p.starts_with("ok   the time is within the policy's hours: Unix time "), "{p}");
        } else {
            assert_eq!(p, x);
        }
    }
    let flat = |path: &str| {
        let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)).expect(path);
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    assert!(flat("THREAT-MODEL.md").contains("every check is printed"));
    assert!(flat("docs/developers/migration.md").contains("every check is printed"));
}

/// BMK-CUST-16 (external audit of 2026-12-16): `bmk psbt` prints the quorum lines of
/// `bmk-custody check`, an approval by a key the policy does not list named in them; the plan's
/// quorum still met by the approver it lists.
#[test]
fn derived_an_approval_by_a_key_the_policy_does_not_list_is_named_in_the_quorum_lines_of_bmk_psbt() {
    let d = dir("cust16");
    let (policy, approvals, plan, gate) = custodian(&d, 10);
    let stranger = SecretKey::from_slice(&[12; 32]).expect("key");
    let digest = bmk_custody::engine::plan_digest(&plan).expect("digest");
    let with_stranger = format!("{approvals}{}\n", Approval::sign(Subject::Plan(digest), &stranger).to_line());
    std::fs::write(d.join("approvals.jsonl"), &with_stranger).expect("approvals");
    let o = psbt(&d, &gate);
    assert!(o.status.success(), "{}", stderr(&o));
    let lines = gate_lines(&o);
    let (_, evaluation) = bmk_ops::custody::check(&policy, &with_stranger, &plan, now()).expect("evaluation");
    assert_eq!(lines[lines.len() - 2..], bmk_custody::engine::quorum_lines(&evaluation)[..]);
    assert_eq!(
        lines.last().map(String::as_str),
        Some("ok   plan approved by 1 of 1 needed, 1 by keys the policy does not list: A")
    );
}

/// BMK-CUST-14 (external audit of 2026-12-16): `bmk` reads the audit log up to the one limit of every
/// program of the kit (`bmk_custody::log::MAX_LOG_BYTES`, 64 MiB), no longer 256 MiB: a log one byte
/// above it is refused, named, and nothing is appended. The log is a sparse file, cheap to make.
#[test]
fn breaking_a_log_one_byte_above_the_kit_s_limit_is_refused_by_bmk_too() {
    let d = dir("cust14");
    let (_, _, _, gate) = custodian(&d, 10);
    let log = std::fs::File::create(d.join("audit.log")).expect("log");
    log.set_len(bmk_custody::log::MAX_LOG_BYTES + 1).expect("a sparse log");
    drop(log);
    let o = psbt(&d, &gate);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("the log is larger than 64 MiB"), "{}", stderr(&o));
    let length = std::fs::metadata(d.join("audit.log")).expect("log").len();
    assert_eq!(length, bmk_custody::log::MAX_LOG_BYTES + 1, "nothing appended");
}
