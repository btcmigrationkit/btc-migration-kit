//! Security audit of 2026-12-13 (second): what the custodian's check and export write of a plan.
//! Five test classes.
//!
//! On 0.1.1 the check wrote back a plan's destination when it could not read it as a descriptor,
//! a private key or a recovery phrase pasted there included, on the standard error of
//! `bmk-custody check` and in the API's answer; the export copied the plan's network, whatever its
//! text; and `bmk-custody check --at` logged a check at the time it chose as one made at the time
//! of its line. Was RED on 0.1.1 (bmk-custody), fixed.

use std::path::{Path, PathBuf};
use std::process::Command;

use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use serde_json::{json, Value};

fn case() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON");
    v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case").clone()
}

fn temp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("audit2-check-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// JSON with object keys sorted and no white space: the form a plan's digest is taken of.
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let body: Vec<String> =
                keys.iter().map(|k| format!("{}:{}", Value::String((*k).clone()), canonical(&m[*k]))).collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

/// The plan with its context member `field` set to `value`, its digest made again.
fn plan_with(plan: &Value, field: &str, value: &str) -> Value {
    let mut v = plan.clone();
    v["context"][field] = json!(value);
    v.as_object_mut().expect("object").remove("digest");
    let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&v).as_bytes()).to_string();
    v["digest"] = json!(digest);
    v
}

/// The policy (approver 11, quorums of one, the case's destination) and the approvals of it and of
/// `plan`.
fn custody(c: &Value, plan: &Value) -> (String, String) {
    let sk = SecretKey::from_slice(&[11; 32]).expect("key");
    let key = Keypair::from_secret_key(&Secp256k1::new(), &sk).x_only_public_key().0.serialize().to_lower_hex_string();
    let policy = serde_json::to_string_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": 10,
                    "max_fee_sats_per_tx": 10_000, "windows_utc": ["Mon-Fri 08:00-18:00"] },
        "destinations": { "allowed_descriptors": [c["destination"]] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "A", "key": key }] },
    }))
    .expect("policy");
    let digest = bmk_custody::engine::plan_digest(plan).expect("digest");
    let approvals = [
        Approval::sign(Subject::Policy(bmk_custody::sha256(policy.as_bytes())), &sk).to_line(),
        Approval::sign(Subject::Plan(digest), &sk).to_line(),
    ]
    .join("\n");
    (policy, approvals)
}

/// `bmk-custody check` on files written in `d`: its exit code, its standard error, and the log.
fn check(d: &Path, plan: &Value, policy: &str, approvals: &str, at: Option<u64>) -> (i32, String, String) {
    let (pl, po, ap, log) = (d.join("plan.json"), d.join("policy.json"), d.join("approvals"), d.join("audit.log"));
    std::fs::write(&pl, serde_json::to_string_pretty(plan).expect("plan")).expect("write");
    std::fs::write(&po, policy).expect("write");
    std::fs::write(&ap, approvals).expect("write");
    let _ = std::fs::remove_file(&log);
    let mut args: Vec<String> =
        ["check", "--policy", &po.display().to_string(), "--approvals", &ap.display().to_string()]
            .iter()
            .map(|s| s.to_string())
            .collect();
    args.extend(["--plan".to_string(), pl.display().to_string(), "--log".to_string(), log.display().to_string()]);
    if let Some(t) = at {
        args.extend(["--at".to_string(), t.to_string()]);
    }
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-custody")).args(&args).output().expect("run");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stderr).to_string(),
        std::fs::read_to_string(&log).unwrap_or_default(),
    )
}

/// Monday 2026-12-14 09:30 UTC, in the policy's hours, and Saturday 2026-12-12 00:00 UTC, outside.
const MONDAY_0930: u64 = 1_797_240_600;
const SATURDAY: u64 = 1_797_033_600;

#[test]
fn breaking_a_check_at_a_time_given_by_at_says_so_in_the_log() {
    let c = case();
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let (policy, approvals) = custody(&c, &plan);
    let d = temp("at");
    let (code, err, log) = check(&d, &plan, &policy, &approvals, Some(MONDAY_0930));
    assert_eq!(code, 0, "{err}");
    let line: Value = serde_json::from_str(log.lines().next().expect("a line")).expect("json");
    assert_eq!(line["event"]["ok"], true);
    assert_eq!(line["event"]["at"], MONDAY_0930, "the log says when the hours were checked: {line}");
    assert_ne!(line["time"], MONDAY_0930, "the line's own time is now");
}

#[test]
fn neutral_a_check_at_the_present_time_logs_as_before() {
    let c = case();
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let (policy, approvals) = custody(&c, &plan);
    let d = temp("now");
    let (_, _, log) = check(&d, &plan, &policy, &approvals, None);
    let line: Value = serde_json::from_str(log.lines().next().expect("a line")).expect("json");
    assert!(line["event"].get("at").is_none(), "{line}");
    let keys: Vec<&String> = line["event"].as_object().expect("event").keys().collect();
    assert_eq!(keys, ["approved_by", "failed", "kind", "ok", "plan", "step"]);
}

#[test]
fn passing_a_check_repeats_nothing_of_a_destination_or_a_network_it_cannot_read() {
    let c = case();
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let xprv = bitcoin::bip32::Xpriv::new_master(bitcoin::NetworkKind::Test, &[7; 32]).expect("master").to_string();
    let d = temp("secret");
    for (field, value, mark) in [
        ("destination", format!("wpkh({xprv}/0/*)"), xprv[4..40].to_string()),
        ("destination", phrase.to_string(), "abandon abandon".to_string()),
        ("network", xprv.clone(), xprv[4..40].to_string()),
    ] {
        let spoiled = plan_with(&plan, field, &value);
        let (policy, approvals) = custody(&c, &spoiled);
        let (code, err, log) = check(&d, &spoiled, &policy, &approvals, Some(SATURDAY));
        assert_eq!(code, 7, "{field}: {err}");
        assert!(!err.contains(&mark) && !log.contains(&mark), "{field}: the check repeats it: {err}");
        assert!(err.contains("(not repeated)"), "{field}: {err}");
    }
}

#[test]
fn inverse_an_export_of_a_plan_for_another_network_than_the_policy_s_is_refused() {
    let c = case();
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let other = plan_with(&plan, "network", "bitcoin");
    let (policy_text, _) = custody(&c, &plan);
    let policy = bmk_custody::policy::parse(policy_text.as_bytes()).expect("policy");
    let before: Value = serde_json::from_str(c["report"].as_str().expect("report")).expect("report");
    let e = bmk_custody::export::export(&bmk_custody::export::ExportInput {
        plan: &other,
        before: &before,
        after: None,
        policy: &policy,
        log_text: "",
        at: MONDAY_0930,
    })
    .expect_err("another network");
    assert_eq!(e, "plan refused: it is not for the policy's network");
}

#[test]
fn derived_an_export_names_the_policy_s_network() {
    let c = case();
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let (policy_text, _) = custody(&c, &plan);
    let policy = bmk_custody::policy::parse(policy_text.as_bytes()).expect("policy");
    let before: Value = serde_json::from_str(c["report"].as_str().expect("report")).expect("report");
    let e = bmk_custody::export::export(&bmk_custody::export::ExportInput {
        plan: &plan,
        before: &before,
        after: None,
        policy: &policy,
        log_text: "",
        at: MONDAY_0930,
    })
    .expect("export");
    assert_eq!(e.json["network"], "regtest");
    assert_eq!(e.json["network"], plan["context"]["network"]);
}
