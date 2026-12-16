//! External audit of 2026-12-16, custodian part (BMK-CUST), the findings of `bmk-custody`: the
//! report is `locker-audit-notes/audit-externe-kit-2026-12-16/sections/CUST.md`.
//!
//!   BMK-CUST-01  a writer appended to a log whose last line had lost its line break, and merged two
//!                entries into one line that no reader takes: the log was broken for good
//!   BMK-CUST-02  an option a subcommand does not take was ignored: `--lgo` for `--log` ran the check
//!                without logging it, and exited 0
//!   BMK-CUST-03  `export` wrote its two files before it knew its log line could be written: a refused
//!                line left an export that the log does not record
//!   BMK-CUST-07  an approver's name could hold control characters, which `check` prints to a terminal
//!                as they are, and its length was counted in bytes where the refusal says characters
//!
//!   PASSING   a log that ends with its line break takes the next line; every option a subcommand's
//!             usage names is taken; an export whose line can be written writes its files; a name of 64
//!             accented letters is an approver's name
//!   BREAKING  each of the four faults above is refused, with nothing written
//!   NEUTRAL   a refused writer leaves the log byte for byte as it was, and it still verifies
//!   INVERSE   the option of another subcommand is refused as an unknown one; the local API refuses the
//!             log without its line break with the same words as the command
//!   DERIVED   the options each subcommand takes are exactly those its usage line names; the log line is
//!             JSON whose members are sorted whatever `serde_json`'s features, which the canonical form
//!             of a line relies on

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Txid};
use bmk_core::Level;
use bmk_custody::approval::{Approval, Subject};
use bmk_custody::engine::plan_digest;
use bmk_custody::log::{next_line, verify};
use bmk_custody::policy::parse;
use bmk_plan::{Candidate, Destination, Grouping, Options};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_bmk-custody");

/// The words every writer of the log refuses a log whose last line lost its line break with.
const CUT_LOG: &str = "the log's last line is not complete: the log was cut or edited";

fn work_dir(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("custody-ext-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("work directory");
    path
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}

fn approver_secret(seed: u8) -> SecretKey {
    SecretKey::from_slice(&[seed; 32]).expect("secret key")
}

fn approver_key(seed: u8) -> String {
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), &approver_secret(seed));
    keypair.x_only_public_key().0.serialize().to_lower_hex_string()
}

fn test_xpub(seed: u8) -> Xpub {
    let master = Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master key");
    Xpub::from_priv(&Secp256k1::new(), &master)
}

/// A policy at any hour for `destination` on regtest, approver 11 alone for both quorums.
fn policy_text(destination: &str, approver_name: &str) -> String {
    let policy = json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": {
            "max_sats_per_tx": 1_000_000_000,
            "max_sats_per_batch": 1_000_000_000,
            "max_feerate_sat_vb": 1_000,
            "max_fee_sats_per_tx": 1_000_000,
            "windows_utc": [],
        },
        "destinations": { "allowed_descriptors": [destination] },
        "approvals": {
            "policy_quorum": 1,
            "plan_quorum": 1,
            "approvers": [{ "name": approver_name, "key": approver_key(11) }],
        },
    });
    serde_json::to_string_pretty(&policy).expect("policy") + "\n"
}

/// A plan of the planner moving two outputs of one wallet at 2 sat/vB to the destination of seed 2.
fn two_output_plan() -> Value {
    let wallet = Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({}/0/*)", test_xpub(1))).expect("wallet");
    let mut candidates = Vec::new();
    for (index, value_sats) in [40_000u64, 30_000].into_iter().enumerate() {
        let derived = wallet.at_derivation_index(u32::try_from(index).expect("index")).expect("derived");
        let txid_byte = u8::try_from(index + 1).expect("byte");
        candidates.push(Candidate {
            outpoint: OutPoint { txid: Txid::from_byte_array([txid_byte; 32]), vout: 0 },
            value: Amount::from_sat(value_sats),
            script_pubkey: derived.script_pubkey(),
            level: Level::ExposedAtRest,
            descriptor: Some(derived),
            cluster: Some(format!("cluster {index}")),
        });
    }
    let destination =
        Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({}/0/*)", test_xpub(2))).expect("destination");
    let options = Options {
        fee_rate: FeeRate::from_sat_per_vb(2).expect("rate"),
        max_fee: Amount::from_sat(1_000_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    };
    let planned =
        bmk_plan::plan(&candidates, &Destination { descriptor: destination.clone(), first_fresh_index: 0 }, &options)
            .expect("plan");
    planned.to_value_with(json!({
        "network": "regtest",
        "report_digest": "sha256:00",
        "destination": destination.to_string(),
        "first_fresh_index": 0,
        "fee_rate_sat_vb": 2,
        "max_fee_sats": 1_000_000,
    }))
}

/// The files of a check in `directory`: the policy, its approvals and the plan, by path; and the
/// policy's digest.
struct CheckFiles {
    policy: String,
    approvals: String,
    plan: String,
    policy_digest: [u8; 32],
}

fn check_files(directory: &Path) -> CheckFiles {
    let plan = two_output_plan();
    let policy = policy_text(plan["context"]["destination"].as_str().expect("destination"), "Treasury");
    std::fs::write(directory.join("policy.json"), &policy).expect("policy");
    std::fs::write(directory.join("plan.json"), serde_json::to_string_pretty(&plan).expect("plan")).expect("plan");
    let policy_digest = bmk_custody::sha256(policy.as_bytes());
    let approvals = [
        Approval::sign(Subject::Policy(policy_digest), &approver_secret(11)).to_line(),
        Approval::sign(Subject::Plan(plan_digest(&plan).expect("digest")), &approver_secret(11)).to_line(),
    ];
    std::fs::write(directory.join("approvals.jsonl"), approvals.join("\n") + "\n").expect("approvals");
    CheckFiles {
        policy: shown(&directory.join("policy.json")),
        approvals: shown(&directory.join("approvals.jsonl")),
        plan: shown(&directory.join("plan.json")),
        policy_digest,
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("bmk-custody")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A log of two entries under `policy_digest`, as the kit writes it (each line ends with a break).
fn two_entry_log(policy_digest: &[u8; 32]) -> String {
    let mut log = String::new();
    for time in [100, 200] {
        let line = next_line(&log, time, policy_digest, &json!({ "kind": "plan-checked" })).expect("line");
        log.push_str(&line);
        log.push('\n');
    }
    log
}

/// The approver key file of seed 11, readable by its owner only.
fn key_file(directory: &Path) -> String {
    use std::os::unix::fs::PermissionsExt as _;
    let path = directory.join("approver.key");
    std::fs::write(&path, format!("{}\n", approver_secret(11).secret_bytes().to_lower_hex_string())).expect("key");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    shown(&path)
}

// ---- BMK-CUST-01: a log whose last line lost its line break ----

#[test]
fn breaking_next_line_refuses_a_log_whose_last_line_lost_its_line_break() {
    let log = two_entry_log(&[1; 32]);
    let cut = log.trim_end_matches('\n');
    let refused = next_line(cut, 300, &[1; 32], &json!({ "kind": "plan-checked" }));
    assert_eq!(refused, Err(CUT_LOG.to_string()));
}

#[test]
fn breaking_each_writer_of_the_command_refuses_the_cut_log_and_leaves_it_as_it_was() {
    let directory = work_dir("cut");
    let files = check_files(&directory);
    let key = key_file(&directory);
    let log_path = directory.join("audit.log");
    let cut = two_entry_log(&files.policy_digest).trim_end_matches('\n').to_string();
    let log = shown(&log_path);
    let writers: [Vec<&str>; 2] = [
        vec!["check", "--policy", &files.policy, "--approvals", &files.approvals, "--plan", &files.plan, "--log", &log],
        vec!["log-checkpoint", "--log", &log, "--policy", &files.policy, "--secret-key-file", &key],
    ];
    for writer in writers {
        std::fs::write(&log_path, &cut).expect("log");
        let output = run(&writer);
        assert_eq!(output.status.code(), Some(3), "{}: {}", writer[0], stderr_of(&output));
        assert!(stderr_of(&output).contains(CUT_LOG), "{}: {}", writer[0], stderr_of(&output));
        assert_eq!(std::fs::read_to_string(&log_path).expect("log"), cut, "{} wrote to the cut log", writer[0]);
    }
}

#[test]
fn passing_a_log_that_ends_with_its_line_break_takes_the_next_line() {
    let log = two_entry_log(&[1; 32]);
    let line = next_line(&log, 300, &[1; 32], &json!({ "kind": "plan-checked" })).expect("next line");
    let longer = format!("{log}{line}\n");
    let report = verify(&longer, &[]);
    assert!(report.ok(), "{:?}", report.problems);
    assert_eq!(report.entries, 3);
}

#[test]
fn neutral_the_cut_log_left_by_a_refused_writer_still_verifies_with_its_entries() {
    let log = two_entry_log(&[1; 32]);
    let cut = log.trim_end_matches('\n');
    assert!(next_line(cut, 300, &[1; 32], &json!({ "kind": "plan-checked" })).is_err());
    let report = verify(cut, &[]);
    assert!(report.ok(), "{:?}", report.problems);
    assert_eq!((report.entries, report.head), (2, bmk_custody::log::head_of(&log)));
}

#[test]
fn derived_whatever_line_follows_a_log_of_the_kit_the_longer_log_verifies() {
    // Every writer reads the log, asks next_line for its line, appends it and a line break: the
    // longer log verifies at each step, for events of any member names.
    let mut log = String::new();
    for step in 0..40u64 {
        let event = json!({ "kind": "plan-checked", format!("member {}", 40 - step): step, "a": [step] });
        let line = next_line(&log, 1_000 + step, &[7; 32], &event).expect("line");
        log.push_str(&line);
        log.push('\n');
        let report = verify(&log, &[]);
        assert!(report.ok(), "step {step}: {:?}", report.problems);
        assert_eq!(report.entries, step + 1);
    }
}

#[test]
fn derived_a_log_line_lists_its_members_sorted_whatever_serde_json_s_features() {
    // The canonical form of a line (`verify`) is serde_json's own writing of it: sorted members, which
    // holds only while serde_json keeps its maps sorted (no `preserve_order` feature in the build).
    let unsorted = json!({ "b": 1, "a": { "d": 2, "c": 3 } });
    assert_eq!(unsorted.to_string(), r#"{"a":{"c":3,"d":2},"b":1}"#);
    let line = bmk_custody::log::line(0, 1, &[0; 32], &[1; 32], &json!({ "z": 1, "kind": "x" }));
    let members: Vec<&str> = ["\"event\":", "\"policy\":", "\"prev\":", "\"seq\":", "\"time\":"].to_vec();
    let places: Vec<usize> = members.iter().map(|m| line.find(m).expect("member")).collect();
    assert!(places.windows(2).all(|pair| pair[0] < pair[1]), "{line}");
    assert!(line.find("\"kind\"").expect("kind") < line.find("\"z\"").expect("z"), "{line}");
}

// ---- BMK-CUST-02: an option a subcommand does not take ----

#[test]
fn breaking_a_misspelt_log_option_is_refused_and_no_check_runs_unlogged() {
    let directory = work_dir("misspelt");
    let files = check_files(&directory);
    let log = directory.join("audit.log");
    let output = run(&[
        "check",
        "--policy",
        &files.policy,
        "--approvals",
        &files.approvals,
        "--plan",
        &files.plan,
        "--lgo",
        &shown(&log),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("argument 8 of the command line"), "{}", stderr_of(&output));
    assert!(!stderr_of(&output).contains("lgo"), "the option sent is repeated: {}", stderr_of(&output));
    assert!(!log.exists());
}

#[test]
fn inverse_the_option_of_another_subcommand_is_refused_as_an_unknown_one() {
    let directory = work_dir("other-option");
    let files = check_files(&directory);
    let key = key_file(&directory);
    let output = run(&[
        "log-verify",
        "--log",
        &shown(&directory.join("a.log")),
        "--policy",
        &files.policy,
        "--secret-key-file",
        &key,
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("log-verify takes --log and --policy"), "{}", stderr_of(&output));
}

#[test]
fn passing_every_option_the_check_s_usage_names_is_taken() {
    let directory = work_dir("all-options");
    let files = check_files(&directory);
    let log = directory.join("audit.log");
    let output = run(&[
        "check",
        "--policy",
        &files.policy,
        "--approvals",
        &files.approvals,
        "--plan",
        &files.plan,
        "--at",
        "1797000000",
        "--log",
        &shown(&log),
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let report = verify(&std::fs::read_to_string(&log).expect("log"), &[]);
    assert_eq!(report.entries, 1);
}

/// The options of `subcommand` as the header of the command's source writes its usage line.
fn usage_options(subcommand: &str) -> Vec<String> {
    let source = include_str!("../src/bin/bmk-custody.rs");
    let usage: String = source
        .lines()
        .take_while(|line| line.starts_with("//!"))
        .skip_while(|line| !line.contains(&format!("bmk-custody {subcommand} ")))
        .take_while(|line| {
            line.contains(&format!("bmk-custody {subcommand} ")) || line.trim_start_matches("//!").starts_with("    ")
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mut options: Vec<String> = usage
        .split(|c: char| c.is_whitespace() || "()[]|".contains(c))
        .filter(|word| word.starts_with("--"))
        .map(|word| word.trim_start_matches("--").to_string())
        .collect();
    options.sort();
    options.dedup();
    options
}

#[test]
fn derived_each_subcommand_takes_exactly_the_options_its_usage_line_names() {
    let directory = work_dir("usage");
    for subcommand in ["pubkey", "approve", "check", "log-checkpoint", "log-verify", "export"] {
        let named = usage_options(subcommand);
        assert!(!named.is_empty(), "{subcommand}: no usage line");
        // Each option named is taken: refused for a missing file or input, never as an unknown option.
        for option in &named {
            let path = shown(&directory.join("absent"));
            let output = run(&[subcommand, &format!("--{option}"), &path]);
            assert!(!stderr_of(&output).contains("unknown option"), "{subcommand} --{option}: {}", stderr_of(&output));
        }
        // An option no usage line names is refused as unknown.
        let output = run(&[subcommand, "--unnamed", "value"]);
        assert_eq!(output.status.code(), Some(2), "{subcommand}");
        assert!(stderr_of(&output).contains("unknown option"), "{subcommand}: {}", stderr_of(&output));
    }
}

// ---- BMK-CUST-03: an export whose log line is refused ----

fn vector_case(id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("JSON");
    vectors["cases"].as_array().expect("cases").iter().find(|case| case["id"] == id).expect(id).clone()
}

/// The files of an export of the vectors' case `wpkh-at-rest` in `directory`, by option.
fn export_files(directory: &Path) -> (Vec<(String, String)>, [u8; 32]) {
    let case = vector_case("wpkh-at-rest");
    let policy = policy_text(case["destination"].as_str().expect("destination"), "Treasury");
    let mut files = Vec::new();
    for (option, name, text) in [
        ("policy", "policy.json", policy.clone()),
        ("plan", "plan.json", case["plan"]["text"].as_str().expect("plan").to_string()),
        ("before", "before.json", case["report"].as_str().expect("report").to_string()),
    ] {
        std::fs::write(directory.join(name), text).expect("file");
        files.push((option.to_string(), shown(&directory.join(name))));
    }
    (files, bmk_custody::sha256(policy.as_bytes()))
}

fn export_args(files: &[(String, String)], directory: &Path) -> Vec<String> {
    let mut args = vec!["export".to_string()];
    for (option, path) in files {
        args.push(format!("--{option}"));
        args.push(path.clone());
    }
    for (option, name) in [("log", "audit.log"), ("out-json", "export.json"), ("out-csv", "export.csv")] {
        args.push(format!("--{option}"));
        args.push(shown(&directory.join(name)));
    }
    args
}

#[test]
fn breaking_an_export_whose_log_line_is_refused_writes_neither_file() {
    let directory = work_dir("export-refused");
    let (files, policy_digest) = export_files(&directory);
    // A last line written by a clock set far ahead: the export's own line is refused.
    let ahead = next_line("", u64::MAX / 2, &policy_digest, &json!({ "kind": "plan-checked" })).expect("line");
    std::fs::write(directory.join("audit.log"), format!("{ahead}\n")).expect("log");
    let args = export_args(&files, &directory);
    let output = Command::new(BIN).args(&args).output().expect("bmk-custody");
    assert_eq!(output.status.code(), Some(3), "{}", stderr_of(&output));
    assert!(!directory.join("export.json").exists(), "the JSON export was written with no log line");
    assert!(!directory.join("export.csv").exists(), "the CSV export was written with no log line");
}

#[test]
fn passing_an_export_whose_log_line_can_be_written_writes_both_files_and_the_line() {
    let directory = work_dir("export-written");
    let (files, policy_digest) = export_files(&directory);
    std::fs::write(directory.join("audit.log"), two_entry_log(&policy_digest)).expect("log");
    let args = export_args(&files, &directory);
    let output = Command::new(BIN).args(&args).output().expect("bmk-custody");
    assert!(output.status.success(), "{}", stderr_of(&output));
    let exported: Value =
        serde_json::from_str(&std::fs::read_to_string(directory.join("export.json")).expect("json")).expect("JSON");
    let log = std::fs::read_to_string(directory.join("audit.log")).expect("log");
    let last: Value = serde_json::from_str(log.lines().last().expect("line")).expect("JSON");
    assert_eq!(last["event"]["export"], exported["digest"]);
    assert!(directory.join("export.csv").exists());
}

// ---- BMK-CUST-07: an approver's name ----

#[test]
fn breaking_an_approver_name_with_a_control_character_is_refused() {
    let destination = format!("wpkh({}/0/*)", test_xpub(2));
    for name in ["\u{1b}[2J", "Treasury\nFAIL", "Tab\there", "bell\u{7}"] {
        let message = parse(policy_text(&destination, name).as_bytes()).expect_err(name);
        assert!(message.contains("approvers[0].name"), "{name:?}: {message}");
        assert!(message.contains("control character"), "{name:?}: {message}");
    }
}

#[test]
fn passing_a_name_of_64_accented_letters_is_an_approver_s_name() {
    let destination = format!("wpkh({}/0/*)", test_xpub(2));
    let name: String = std::iter::repeat_n('é', 64).collect();
    let policy = parse(policy_text(&destination, &name).as_bytes()).expect("a name of 64 characters");
    assert_eq!(policy.approvers[0].name, name);
    let longer: String = std::iter::repeat_n('é', 65).collect();
    assert!(parse(policy_text(&destination, &longer).as_bytes()).is_err());
}
