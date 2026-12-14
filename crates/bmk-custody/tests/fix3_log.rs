//! Correction of audit 3 (decoders), the audit log and the files of `bmk-custody`: n° 2 (one
//! writer at a time, here `bmk-custody`'s), n° 4 (a line read member by member), n° 10 (the log
//! its owner's only), n° 11 and 12 (in `audit3_custody.rs`), n° 15 (an export written whole). The
//! API's side is in `crates/bmk-api/tests/fix3_api.rs`, `bmk`'s in `crates/bmk-cli/tests/fix3_files.rs`.
//!
//!   PASSING   eight `bmk-custody check` at once, again and again, on one log: a chain that verifies
//!   BREAKING  a line that lacks one of its five members, or holds one of another type, is named
//!   NEUTRAL   a log the kit writes verifies as before; an empty line is named as before
//!   INVERSE   a writer waits for the lock another program holds, and chains after its line
//!   DERIVED   the log `bmk-custody` makes is its owner's only, one already there keeps its mode;
//!             an export written again keeps the mode of the one it replaces, and a read-only one
//!             is not replaced

#![cfg(unix)]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::Duration;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Txid};
use bmk_core::Level;
use bmk_custody::approval::{Approval, Subject};
use bmk_custody::engine::plan_digest;
use bmk_custody::log::{line, next_line, verify};
use bmk_custody::policy::parse;
use bmk_plan::{Candidate, Destination, Grouping, Options};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Map, Value};

const BIN: &str = env!("CARGO_BIN_EXE_bmk-custody");

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("custody-fix3-{name}-{}", std::process::id()));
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

fn secret(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).expect("key")
}

fn xonly(i: u8) -> String {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(i)).x_only_public_key().0.serialize().to_lower_hex_string()
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

/// A policy at any time for `network` and `destination`, one approver (key 11) for both quorums.
fn policy_bytes(network: &str, destination: &str) -> Vec<u8> {
    let v = json!({
        "format": "custody-policy/1",
        "network": network,
        "limits": {
            "max_sats_per_tx": 1_000_000_000,
            "max_sats_per_batch": 1_000_000_000,
            "max_feerate_sat_vb": 1_000,
            "max_fee_sats_per_tx": 1_000_000,
            "windows_utc": [],
        },
        "destinations": { "allowed_descriptors": [destination] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "Treasury", "key": xonly(11) }] },
    });
    (serde_json::to_string_pretty(&v).expect("json") + "\n").into_bytes()
}

/// A plan of the planner moving two outputs of one wallet at 2 sat/vB to the destination (seed 2).
fn plan() -> Value {
    let wallet = Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({}/0/*)", tpub(1))).expect("wallet");
    let candidates: Vec<Candidate> = [40_000u64, 30_000]
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let d = wallet.at_derivation_index(i as u32).expect("index");
            Candidate {
                outpoint: OutPoint { txid: Txid::from_byte_array([i as u8 + 1; 32]), vout: 0 },
                value: Amount::from_sat(*v),
                script_pubkey: d.script_pubkey(),
                level: Level::ExposedAtRest,
                descriptor: Some(d),
                cluster: Some(format!("c{i}")),
            }
        })
        .collect();
    let dest = Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({}/0/*)", tpub(2))).expect("destination");
    let options = Options {
        fee_rate: FeeRate::from_sat_per_vb(2).expect("rate"),
        max_fee: Amount::from_sat(1_000_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    };
    bmk_plan::plan(&candidates, &Destination { descriptor: dest.clone(), first_fresh_index: 0 }, &options)
        .expect("plan")
        .to_value_with(json!({
            "network": "regtest",
            "report_digest": "sha256:00",
            "destination": dest.to_string(),
            "first_fresh_index": 0,
            "fee_rate_sat_vb": 2,
            "max_fee_sats": 1_000_000,
        }))
}

/// The files of a check in `d`: the policy, its approvals and the plan's; the policy's bytes.
fn check_files(d: &Path) -> (Vec<u8>, [String; 3]) {
    let p = plan();
    let policy = policy_bytes("regtest", p["context"]["destination"].as_str().expect("destination"));
    std::fs::write(d.join("policy.json"), &policy).expect("policy");
    std::fs::write(d.join("plan.json"), serde_json::to_string_pretty(&p).expect("plan")).expect("plan");
    let approvals = [
        Approval::sign(Subject::Policy(bmk_custody::sha256(&policy)), &secret(11)).to_line(),
        Approval::sign(Subject::Plan(plan_digest(&p).expect("digest")), &secret(11)).to_line(),
    ];
    std::fs::write(d.join("approvals.jsonl"), approvals.join("\n") + "\n").expect("approvals");
    (policy, [s(&d.join("policy.json")), s(&d.join("approvals.jsonl")), s(&d.join("plan.json"))])
}

/// `bmk-custody check` of those files, logging to `log`, under the umask 022.
fn check(files: &[String; 3], log: &Path) -> Child {
    Command::new("/bin/sh")
        .args(["-c", "umask 022; exec \"$0\" \"$@\"", BIN, "check"])
        .args(["--policy", &files[0], "--approvals", &files[1], "--plan", &files[2], "--log", &s(log)])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("bmk-custody")
}

fn held(child: Child) {
    let out = child.wait_with_output().expect("bmk-custody");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn passing_eight_checks_at_once_on_one_log_leave_a_chain_that_verifies() {
    let d = dir("eight");
    let (policy, files) = check_files(&d);
    let log = d.join("audit.log");
    for _ in 0..6 {
        let children: Vec<Child> = (0..8).map(|_| check(&files, &log)).collect();
        children.into_iter().for_each(held);
    }
    let text = std::fs::read_to_string(&log).expect("log");
    let r = verify(&text, &parse(&policy).expect("policy").approvers);
    assert!(r.ok(), "{:?}", r.problems);
    assert_eq!(r.entries, 48);
}

#[test]
fn breaking_a_line_that_lacks_one_of_its_five_members_or_holds_one_of_another_type_is_named() {
    let good: Map<String, Value> =
        serde_json::from_str(&line(0, 1, &[0; 32], &[1; 32], &json!({ "kind": "x" }))).expect("a line");
    let text = |o: &Map<String, Value>| format!("{}\n", serde_json::to_string(o).expect("json"));
    for member in ["event", "policy", "prev", "seq", "time"] {
        let mut o = good.clone();
        let v = o.remove(member).expect("member");
        o.insert(format!("{member}_"), v);
        let r = std::panic::catch_unwind(|| verify(&text(&o), &[])).unwrap_or_else(|_| panic!("{member}: a panic"));
        assert_eq!(r.problems, ["line 1: not an entry of five members (event, policy, prev, seq, time)"], "{member}");
    }
    for (member, value, problem) in [
        ("time", json!("1"), "line 1: its time is not a Unix time"),
        ("time", json!(-1), "line 1: its time is not a Unix time"),
        ("policy", json!("zz"), "line 1: its policy is not a SHA-256 digest"),
        ("policy", json!(1), "line 1: its policy is not a SHA-256 digest"),
        ("event", json!(5), "line 1: its event is not an object"),
        ("event", json!(["kind"]), "line 1: its event is not an object"),
    ] {
        let mut o = good.clone();
        o.insert(member.to_string(), value.clone());
        let r = verify(&text(&o), &[]);
        assert_eq!(r.problems, [problem], "{member} {value}");
        assert_eq!(r.entries, 0);
    }
}

#[test]
fn neutral_a_log_the_kit_writes_verifies_as_before_and_an_empty_line_is_named_as_before() {
    let mut log = String::new();
    for t in 0..3 {
        log.push_str(&next_line(&log, 100 + t, &[1; 32], &json!({ "kind": "plan-checked", "n": t })).expect("line"));
        log.push('\n');
    }
    let r = verify(&log, &[]);
    assert!(r.ok() && r.entries == 3, "{:?}", r.problems);
    assert_eq!(r.head, bmk_custody::log::head_of(&log));
    // Without its last line break, the last line is still one.
    assert_eq!(verify(log.trim_end(), &[]).entries, 3);
    // An empty line between two: named, and the next line's place is counted as before.
    let lines: Vec<&str> = log.lines().collect();
    let broken = format!("{}\n\n{}\n", lines[0], lines[1]);
    assert_eq!(verify(&broken, &[]).problems, ["line 2: empty", "line 3: seq Some(Number(1)), expected 2"]);
}

#[test]
fn inverse_a_writer_waits_for_the_lock_another_program_holds_and_chains_after_its_line() {
    let d = dir("lock");
    let (policy, files) = check_files(&d);
    let digest = parse(&policy).expect("policy").digest;
    let log = d.join("audit.log");
    std::fs::write(&log, "").expect("log");
    let other = std::fs::OpenOptions::new().read(true).append(true).open(&log).expect("log");
    other.lock().expect("lock");
    let child = check(&files, &log);
    std::thread::sleep(Duration::from_millis(800));
    let mut child = child;
    assert!(child.try_wait().expect("wait").is_none(), "the check went on while another program held the log");
    assert_eq!(std::fs::read_to_string(&log).expect("log"), "", "nothing written under another's lock");
    // The other program appends its line, then lets the log go.
    let first = next_line("", 7, &digest, &json!({ "kind": "other" })).expect("line");
    (&other).write_all(format!("{first}\n").as_bytes()).expect("append");
    drop(other);
    held(child);
    let text = std::fs::read_to_string(&log).expect("log");
    let r = verify(&text, &parse(&policy).expect("policy").approvers);
    assert!(r.ok() && r.entries == 2, "{:?}", r.problems);
    let second: Value = serde_json::from_str(text.lines().nth(1).expect("its line")).expect("json");
    assert_eq!((second["seq"].as_u64(), second["event"]["kind"].as_str()), (Some(1), Some("plan-checked")));
}

#[test]
fn derived_the_log_and_the_exports_bmk_custody_writes_keep_to_their_owner_s_modes() {
    let d = dir("modes");
    let (_, files) = check_files(&d);
    // A log it makes: its owner's only, under the usual umask.
    let log = d.join("new.log");
    held(check(&files, &log));
    assert_eq!(mode(&log), 0o600);
    // A log already there keeps the mode its owner gave it.
    let open = d.join("open.log");
    std::fs::write(&open, "").expect("log");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    held(check(&files, &open));
    assert_eq!((mode(&open), std::fs::read_to_string(&open).expect("log").lines().count()), (0o644, 1));

    // The export of a plan of the vectors, twice: the second replaces the first, in its mode.
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json"),
        )
        .expect("vectors"),
    )
    .expect("JSON");
    let case = &vectors["cases"][0];
    let p: Value = serde_json::from_str(case["plan"]["text"].as_str().expect("plan")).expect("plan");
    let policy = policy_bytes(
        p["context"]["network"].as_str().expect("network"),
        p["context"]["destination"].as_str().expect("destination"),
    );
    std::fs::write(d.join("p.json"), &policy).expect("policy");
    std::fs::write(d.join("x.json"), case["plan"]["text"].as_str().expect("plan")).expect("plan");
    std::fs::write(d.join("before.json"), case["report"].as_str().expect("report")).expect("report");
    let export = || {
        Command::new(BIN)
            .args(["export", "--policy", &s(&d.join("p.json")), "--plan", &s(&d.join("x.json"))])
            .args(["--before", &s(&d.join("before.json")), "--log", &s(&d.join("export.log"))])
            .args(["--out-json", &s(&d.join("export.json")), "--out-csv", &s(&d.join("export.csv"))])
            .output()
            .expect("bmk-custody")
    };
    assert!(export().status.success());
    std::fs::set_permissions(d.join("export.json"), std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let first = std::fs::read(d.join("export.json")).expect("export");
    let again = export();
    assert!(again.status.success(), "{}", String::from_utf8_lossy(&again.stderr));
    assert_ne!(std::fs::read(d.join("export.json")).expect("export"), first, "written again, tied to a longer log");
    assert_eq!(mode(&d.join("export.json")), 0o600, "the mode of the export it replaced");
    // A read-only export is not replaced: the command says it could not write.
    std::fs::set_permissions(d.join("export.json"), std::fs::Permissions::from_mode(0o444)).expect("chmod");
    let kept = std::fs::read(d.join("export.json")).expect("export");
    let refused = export();
    assert_eq!(refused.status.code(), Some(5), "{}", String::from_utf8_lossy(&refused.stderr));
    assert_eq!(std::fs::read(d.join("export.json")).expect("export"), kept);
    // And no file of its own is left beside it.
    let left: Vec<String> = std::fs::read_dir(&d)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}
