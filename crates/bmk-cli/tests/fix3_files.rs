//! Correction of audit 3 (decoders), the files `bmk` writes: n° 15 (the report, the PDF, the plan,
//! the PSBTs and the transaction written whole), n° 2 and 10 (the custodian's log: one writer at a
//! time, its owner's only). `bmk-custody`'s side is in `crates/bmk-custody/tests/fix3_log.rs`, the
//! API's in `crates/bmk-api/tests/fix3_api.rs`.
//!
//!   PASSING   `bmk scan` and `bmk plan` stopped part of the way leave the report and the plan
//!             that were at their path
//!   BREAKING  `bmk psbt` cannot log while another program holds the log: it waits, writes nothing
//!             meanwhile, then chains after that program's line
//!   NEUTRAL   what `bmk` writes is the same bytes as before (the vectors' plan and PSBT), and no
//!             file of its own is left beside them
//!   INVERSE   a file `bmk` writes again keeps the mode of the one it replaces; a read-only one is
//!             not replaced
//!   DERIVED   the log `bmk` makes is its owner's only, and `bmk psbt` and the window's calls at
//!             once on one log chain one after the other

#![cfg(unix)]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use serde_json::{json, Value};

const BMK: &str = env!("CARGO_BIN_EXE_bmk");

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-fix3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777
}

/// `bmk` with `args`, under the umask 022, and a file size limit of one block when `cut`.
fn bmk(args: &[String], cut: bool) -> Output {
    let script = if cut { "umask 022; ulimit -f 1; exec \"$0\" \"$@\"" } else { "umask 022; exec \"$0\" \"$@\"" };
    Command::new("/bin/sh").args(["-c", script, BMK]).args(args).output().expect("bmk")
}

fn ok(o: &Output) {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

fn case() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON");
    v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case").clone()
}

/// The files of the case in `d`, and the arguments of `bmk scan` and `bmk plan` that write
/// `report.json` and `plan.json` there.
fn inputs(d: &Path) -> (Vec<String>, Vec<String>) {
    let c = case();
    std::fs::write(d.join("facts.json"), c["facts"].as_str().expect("facts")).expect("facts");
    std::fs::write(d.join("report-in.json"), c["report"].as_str().expect("report")).expect("report");
    let descriptor = c["descriptors"][0].as_str().expect("descriptor").to_string();
    let scan = vec![
        "scan".to_string(),
        "--facts".into(),
        s(&d.join("facts.json")),
        "--network".into(),
        "regtest".into(),
        "--descriptor".into(),
        descriptor.clone(),
        "--out".into(),
        s(&d.join("report.json")),
    ];
    let plan = vec![
        "plan".to_string(),
        "--report".into(),
        s(&d.join("report-in.json")),
        "--facts".into(),
        s(&d.join("facts.json")),
        "--network".into(),
        "regtest".into(),
        "--descriptor".into(),
        descriptor,
        "--destination".into(),
        c["destination"].as_str().expect("destination").to_string(),
        "--fee-rate".into(),
        c["plan_args"]["fee_rate_sat_vb"].to_string(),
        "--max-fee".into(),
        c["plan_args"]["max_fee_sats"].to_string(),
        "--out".into(),
        s(&d.join("plan.json")),
    ];
    (scan, plan)
}

/// The custodian's files of the case in `d` (a policy that allows its plan, approved with it by key
/// 11), and the arguments of `bmk psbt` with them, logging to `log`.
fn psbt_args(d: &Path, log: &Path) -> (Vec<String>, String, String, String) {
    let c = case();
    let sk = SecretKey::from_slice(&[11; 32]).expect("key");
    let key = Keypair::from_secret_key(&Secp256k1::new(), &sk).x_only_public_key().0.serialize();
    let policy = serde_json::to_string_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": 10,
                    "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [c["destination"]] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "A", "key": key.to_lower_hex_string() }] },
    }))
    .expect("policy");
    let plan = c["plan"]["text"].as_str().expect("plan").to_string();
    let digest = bmk_custody::engine::plan_digest(&serde_json::from_str(&plan).expect("plan")).expect("digest");
    let approvals = [
        Approval::sign(Subject::Policy(bmk_custody::sha256(policy.as_bytes())), &sk).to_line(),
        Approval::sign(Subject::Plan(digest), &sk).to_line(),
    ]
    .join("\n")
        + "\n";
    std::fs::write(d.join("policy.json"), &policy).expect("policy");
    std::fs::write(d.join("approvals.jsonl"), &approvals).expect("approvals");
    std::fs::write(d.join("case-plan.json"), &plan).expect("plan");
    let prev: String =
        c["prev_txs"].as_array().expect("prev").iter().map(|t| format!("{}\n", t.as_str().expect("tx"))).collect();
    std::fs::write(d.join("prev.txt"), prev).expect("prev");
    let args = vec![
        "psbt".to_string(),
        "--plan".into(),
        s(&d.join("case-plan.json")),
        "--prev-txs".into(),
        s(&d.join("prev.txt")),
        "--signer".into(),
        c["signer"].as_str().expect("signer").to_string(),
        "--out-dir".into(),
        s(&d.join("psbt")),
        "--policy".into(),
        s(&d.join("policy.json")),
        "--approvals".into(),
        s(&d.join("approvals.jsonl")),
        "--log".into(),
        s(log),
    ];
    (args, policy, approvals, plan)
}

fn left_beside(d: &Path) -> Vec<String> {
    std::fs::read_dir(d)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect()
}

fn verified(log: &Path, entries: u64) -> String {
    let text = std::fs::read_to_string(log).expect("log");
    let r = bmk_custody::log::verify(&text, &[]);
    assert!(r.ok() && r.entries == entries, "{entries} entries expected: {:?} in {}", r.problems, r.entries);
    text
}

#[test]
fn passing_bmk_scan_and_bmk_plan_stopped_part_of_the_way_leave_the_files_that_were_there() {
    let d = dir("cut");
    let (scan, plan) = inputs(&d);
    for (args, file) in [(&scan, "report.json"), (&plan, "plan.json")] {
        ok(&bmk(args, false));
        let whole = std::fs::read(d.join(file)).expect("written");
        assert!(whole.len() > 1_024, "{file}: {} bytes", whole.len());
        let cut = bmk(args, true);
        assert!(!cut.status.success(), "{file}: {} bytes written within one block", whole.len());
        assert_eq!(std::fs::read(d.join(file)).expect("still there"), whole, "{file}: the one that was there");
    }
}

#[test]
fn breaking_bmk_psbt_cannot_log_while_another_program_holds_the_log() {
    let d = dir("held");
    let log = d.join("audit.log");
    std::fs::write(&log, "").expect("log");
    let (args, policy, _, _) = psbt_args(&d, &log);
    let other = std::fs::OpenOptions::new().read(true).append(true).open(&log).expect("log");
    other.lock().expect("lock");
    let mut child = Command::new(BMK).args(&args).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("bmk");
    std::thread::sleep(Duration::from_millis(800));
    assert!(child.try_wait().expect("wait").is_none(), "bmk psbt went on while another program held the log");
    assert_eq!(std::fs::read_to_string(&log).expect("log"), "");
    assert!(!d.join("psbt").join("tx-0.psbt").exists(), "no PSBT before the check is logged");
    let first =
        bmk_custody::log::next_line("", 7, &bmk_custody::sha256(policy.as_bytes()), &json!({ "kind": "other" }))
            .expect("line");
    (&other).write_all(format!("{first}\n").as_bytes()).expect("append");
    drop(other);
    ok(&child.wait_with_output().expect("bmk"));
    let text = verified(&log, 3);
    let kinds: Vec<String> = text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("json")["event"]["kind"].as_str().expect("kind").to_string())
        .collect();
    assert_eq!(kinds, ["other", "plan-checked", "psbts-written"]);
}

#[test]
fn neutral_what_bmk_writes_is_the_same_bytes_as_before_and_nothing_is_left_beside_it() {
    let d = dir("same");
    let (_, plan) = inputs(&d);
    ok(&bmk(&plan, false));
    let c = case();
    assert_eq!(std::fs::read_to_string(d.join("plan.json")).expect("plan"), c["plan"]["text"].as_str().expect("plan"));
    let (args, _, _, _) = psbt_args(&d, &d.join("audit.log"));
    ok(&bmk(&args, false));
    let psbt = std::fs::read_to_string(d.join("psbt").join("tx-0.psbt.txt")).expect("psbt");
    assert_eq!(psbt.trim(), c["psbts"][0]["base64"].as_str().expect("psbt"));
    assert!(left_beside(&d).is_empty() && left_beside(&d.join("psbt")).is_empty());
    // A link is followed, as before: the file it names is written, the link stays.
    std::fs::create_dir_all(d.join("kept")).expect("dir");
    std::fs::write(d.join("kept").join("plan.json"), "old\n").expect("plan");
    std::os::unix::fs::symlink(d.join("kept").join("plan.json"), d.join("link.json")).expect("link");
    let through: Vec<String> =
        plan.iter().map(|a| if a.ends_with("plan.json") { s(&d.join("link.json")) } else { a.clone() }).collect();
    ok(&bmk(&through, false));
    assert!(std::fs::symlink_metadata(d.join("link.json")).expect("link").file_type().is_symlink());
    assert_eq!(
        std::fs::read_to_string(d.join("kept").join("plan.json")).expect("plan"),
        c["plan"]["text"].as_str().expect("plan")
    );
    // A device is written to as before: the report on standard output.
    let (scan, _) = inputs(&d);
    let to_stdout: Vec<String> =
        scan.iter().map(|a| if a.ends_with("report.json") { "/dev/stdout".to_string() } else { a.clone() }).collect();
    let o = bmk(&to_stdout, false);
    ok(&o);
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"format\": \"exposure-report/1\""), "the report on stdout");
}

#[test]
fn inverse_a_file_bmk_writes_again_keeps_the_mode_of_the_one_it_replaces_and_a_read_only_one_stays() {
    let d = dir("modes");
    let (_, plan) = inputs(&d);
    ok(&bmk(&plan, false));
    assert_eq!(mode(&d.join("plan.json")), 0o644, "a new file, under the umask 022");
    std::fs::set_permissions(d.join("plan.json"), std::fs::Permissions::from_mode(0o600)).expect("chmod");
    ok(&bmk(&plan, false));
    assert_eq!(mode(&d.join("plan.json")), 0o600, "the mode of the plan it replaced");
    std::fs::write(d.join("plan.json"), "kept\n").expect("plan");
    std::fs::set_permissions(d.join("plan.json"), std::fs::Permissions::from_mode(0o444)).expect("chmod");
    let refused = bmk(&plan, false);
    assert_eq!(refused.status.code(), Some(5), "{}", String::from_utf8_lossy(&refused.stderr));
    assert_eq!(std::fs::read_to_string(d.join("plan.json")).expect("plan"), "kept\n");
    assert!(left_beside(&d).is_empty());
}

#[test]
fn derived_the_log_bmk_makes_is_its_owner_s_and_bmk_and_the_window_at_once_chain_on_it() {
    let d = dir("window");
    let log = d.join("audit.log");
    let (args, policy, approvals, plan) = psbt_args(&d, &log);
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
    for _ in 0..10 {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "umask 022; exec \"$0\" \"$@\"", BMK])
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("bmk");
        let v = bmk_api::local::call_at(
            "custody_check",
            &json!({ "policy": policy, "approvals": approvals, "plan": plan }),
            Some(&log),
            now,
        );
        assert!(v.is_ok_and(|v| v["ok"] == true));
        assert!(child.wait().expect("bmk").success());
    }
    assert_eq!(mode(&log), 0o600, "the log bmk or the window made");
    verified(&log, 30);
}
