//! External audit of 2026-12-16, custodian part (BMK-CUST), the open findings of `bmk-custody`
//! corrected in the single correction pass: the report is the audit's section `CUST.md`.
//!
//!   BMK-CUST-14  the three writers of the log read it up to different limits (and `bmk-api` up to
//!                none): one limit, `bmk_custody::log::MAX_LOG_BYTES`, for every reader
//!   BMK-CUST-15  a clock before 1970 was read as time 0: it is refused
//!   BMK-CUST-16  `bmk-custody check` printed its quorum lines with words the API and `bmk psbt` left
//!                out: one function, `engine::quorum_lines`, for all of them
//!   BMK-CUST-17  `export --min-confirmations` without `--after` was ignored: it is refused
//!   BMK-CUST-18  a window's hour or minute with a sign (`+8:00`) was read as a time: it is refused
//!   BMK-CUST-22  an approval with a misnamed member got a refusal about another member
//!   BMK-CUST-26  a standard error that cannot be written made the command panic (exit 101) instead
//!                of exiting with its verdict; a result that cannot be written to the standard output
//!                made it panic too

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{parse_file, Approval, Subject};
use bmk_custody::engine::{evaluate, plan_digest, quorum_lines};
use bmk_custody::log::{next_line, read_text_up_to, verify, MAX_LOG_BYTES};
use bmk_custody::policy::{parse, parse_window, window_text};
use bmk_custody::{unix_time_now, unix_time_of, CLOCK_BEFORE_1970};
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_bmk-custody");
/// A time the tests check at, inside every window they write.
const AT: u64 = 1_797_240_600;

fn work_dir(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("custody-fix-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("work directory");
    path
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}

fn case(id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("JSON");
    vectors["cases"].as_array().expect("cases").iter().find(|each| each["id"] == id).expect(id).clone()
}

fn secret(seed: u8) -> SecretKey {
    SecretKey::from_slice(&[seed; 32]).expect("secret key")
}

fn key(seed: u8) -> String {
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret(seed));
    keypair.x_only_public_key().0.serialize().to_lower_hex_string()
}

/// A policy at any hour for the destination of the vector `migration`, approvers 11 and 12, one of
/// them for each quorum.
fn policy_text(migration: &Value) -> String {
    let policy = json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 10_000_000, "max_sats_per_batch": 10_000_000, "max_feerate_sat_vb": 50,
                    "max_fee_sats_per_tx": 100_000, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [migration["destination"]] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1,
                       "approvers": [{ "name": "A", "key": key(11) }, { "name": "B", "key": key(12) }] },
    });
    serde_json::to_string_pretty(&policy).expect("policy") + "\n"
}

fn plan_of(migration: &Value) -> Value {
    serde_json::from_str(migration["plan"]["text"].as_str().expect("plan")).expect("plan JSON")
}

/// The files of the vector `wpkh-at-rest` in `directory`, by path, with approvals by approver 11
/// and the lines `extra_approvals` after them.
struct Files {
    policy: String,
    approvals: String,
    plan: String,
    before: String,
    after: String,
    log: String,
}

fn files(directory: &Path, extra_approvals: &[String]) -> Files {
    let migration = case("wpkh-at-rest");
    let policy = policy_text(&migration);
    let plan = plan_of(&migration);
    let policy_digest = bmk_custody::sha256(policy.as_bytes());
    let mut approvals = vec![
        Approval::sign(Subject::Policy(policy_digest), &secret(11)).to_line(),
        Approval::sign(Subject::Plan(plan_digest(&plan).expect("digest")), &secret(11)).to_line(),
    ];
    approvals.extend(extra_approvals.iter().cloned());
    let write = |name: &str, text: &str| {
        let path = directory.join(name);
        std::fs::write(&path, text).expect("write");
        shown(&path)
    };
    Files {
        policy: write("policy.json", &policy),
        approvals: write("approvals.jsonl", &(approvals.join("\n") + "\n")),
        plan: write("plan.json", migration["plan"]["text"].as_str().expect("plan")),
        before: write("before.json", migration["report"].as_str().expect("report")),
        after: write("after.json", migration["after"]["report"].as_str().expect("after")),
        log: shown(&directory.join("audit.log")),
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("bmk-custody")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs the command with its standard error (`broken_stderr`) or its standard output a pipe whose
/// reading end is closed: every write to it fails (EPIPE).
fn run_with_a_broken_pipe(args: &[&str], broken_stderr: bool) -> Output {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let mut command = Command::new(BIN);
    command.args(args);
    if broken_stderr {
        command.stderr(Stdio::from(writer)).stdout(Stdio::piped());
    } else {
        command.stdout(Stdio::from(writer)).stderr(Stdio::piped());
    }
    command.output().expect("bmk-custody")
}

// BMK-CUST-14: one limit of the log for every reader.

#[test]
fn passing_a_log_at_the_limit_is_read_whole() {
    let text = "\n".repeat(1024);
    assert_eq!(read_text_up_to(text.as_bytes(), 1024).expect("at the limit"), text);
}

#[test]
fn breaking_a_log_one_byte_above_the_limit_is_refused_and_named() {
    let refused = read_text_up_to("\n".repeat(1025).as_bytes(), 1024).expect_err("above the limit");
    assert!(refused.contains("larger than") && refused.contains("the most the kit reads"), "{refused}");
    let not_text = read_text_up_to(&[0xff, b'\n'][..], 1024).expect_err("not UTF-8");
    assert_eq!(not_text, "the log is not UTF-8 text");
}

#[test]
fn derived_every_writer_reads_the_log_up_to_one_limit() {
    // The command refuses a log above `MAX_LOG_BYTES` before anything else, as `bmk-api` does
    // (`bmk_api::local::read_log`, tests/extaudit_fix_api.rs): one constant for both.
    let directory = work_dir("limit");
    let paths = files(&directory, &[]);
    let over = vec![b'\n'; usize::try_from(MAX_LOG_BYTES + 1).expect("64 MiB")];
    std::fs::write(&paths.log, &over).expect("log");
    let output = run(&["log-verify", "--log", &paths.log, "--policy", &paths.policy]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("larger than 64 MiB"), "{}", stderr_of(&output));
    let output = run(&["check", "--policy", &paths.policy, "--approvals", &paths.approvals, "--plan", &paths.plan]);
    assert_eq!(output.status.code(), Some(0), "a check without --log reads no log: {}", stderr_of(&output));
    let checked = run(&[
        "check",
        "--policy",
        &paths.policy,
        "--approvals",
        &paths.approvals,
        "--plan",
        &paths.plan,
        "--log",
        &paths.log,
    ]);
    assert_eq!(checked.status.code(), Some(3), "{}", stderr_of(&checked));
    assert_eq!(std::fs::metadata(&paths.log).expect("log").len(), MAX_LOG_BYTES + 1, "nothing appended");
}

// BMK-CUST-15: a clock before 1970.

#[test]
fn breaking_a_time_before_the_epoch_is_refused() {
    let before = UNIX_EPOCH.checked_sub(Duration::from_secs(1)).expect("a time before 1970");
    assert_eq!(unix_time_of(before), Err(CLOCK_BEFORE_1970.to_string()));
}

#[test]
fn passing_a_time_after_the_epoch_is_its_whole_seconds() {
    assert_eq!(unix_time_of(UNIX_EPOCH + Duration::from_millis(5_999)), Ok(5));
}

#[test]
fn inverse_the_epoch_itself_is_time_zero_not_a_refusal() {
    assert_eq!(unix_time_of(UNIX_EPOCH), Ok(0));
}

#[test]
fn neutral_the_clock_of_this_machine_reads_as_before() {
    let read = unix_time_now().expect("a clock after 1970");
    let expected = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
    assert!(read <= expected && expected - read <= 1, "{read} {expected}");
}

#[test]
fn derived_the_refusal_says_what_to_do_and_that_nothing_was_done() {
    assert!(CLOCK_BEFORE_1970.contains("before 1970") && CLOCK_BEFORE_1970.contains("nothing was done"));
}

// BMK-CUST-16: one text of the quorum lines.

/// An approval of the plan by approver 12 whose signature does not hold, and one by key 13, which
/// the policy does not list.
fn bad_and_unknown_approvals() -> Vec<String> {
    let plan = plan_of(&case("wpkh-at-rest"));
    let digest = plan_digest(&plan).expect("digest");
    let mut bad: Value =
        serde_json::from_str(&Approval::sign(Subject::Plan(digest), &secret(12)).to_line()).expect("JSON");
    bad["signature"] = json!("00".repeat(64));
    let unknown = Approval::sign(Subject::Plan(digest), &secret(13)).to_line();
    vec![bad.to_string(), unknown]
}

#[test]
fn derived_the_command_and_the_api_print_the_same_quorum_lines() {
    let directory = work_dir("quorum-lines");
    let paths = files(&directory, &bad_and_unknown_approvals());
    let output = run(&["check", "--policy", &paths.policy, "--approvals", &paths.approvals, "--plan", &paths.plan]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let policy = parse(&std::fs::read(&paths.policy).expect("policy")).expect("policy");
    let approvals = parse_file(&std::fs::read_to_string(&paths.approvals).expect("approvals")).expect("approvals");
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(&paths.plan).expect("plan")).expect("plan");
    let evaluation = evaluate(&policy, &approvals, &plan, AT).expect("evaluation");
    let lines = quorum_lines(&evaluation);
    assert_eq!(
        lines[1],
        "ok   plan approved by 1 of 1 needed, 1 signature(s) that do not hold, 1 by keys the policy does not list: A"
    );
    for line in &lines {
        assert!(stderr_of(&output).lines().any(|printed| printed == line), "{line}\n{}", stderr_of(&output));
    }
    // `bmk psbt` and the local API print `bmk_ops::custody::check_lines` and `report_lines`, which
    // are this crate's `engine::check_lines` and `quorum_lines` (re-exported by bmk-ops): the API's
    // side is tests/extaudit_fix_api.rs.
    let check_lines = bmk_custody::engine::check_lines(&evaluation);
    assert_eq!(&check_lines[check_lines.len() - 2..], &lines[..]);
}

#[test]
fn neutral_a_quorum_without_bad_or_unknown_signatures_prints_as_before() {
    let directory = work_dir("quorum-plain");
    let paths = files(&directory, &[]);
    let output = run(&["check", "--policy", &paths.policy, "--approvals", &paths.approvals, "--plan", &paths.plan]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("ok   plan approved by 1 of 1 needed: A\n"), "{}", stderr_of(&output));
}

// BMK-CUST-17: --min-confirmations goes with --after.

fn export_args<'a>(paths: &'a Files, json_path: &'a str, csv_path: &'a str) -> Vec<&'a str> {
    vec![
        "export",
        "--plan",
        &paths.plan,
        "--before",
        &paths.before,
        "--policy",
        &paths.policy,
        "--log",
        &paths.log,
        "--out-json",
        json_path,
        "--out-csv",
        csv_path,
    ]
}

#[test]
fn breaking_min_confirmations_without_after_is_refused() {
    let directory = work_dir("min-conf");
    let paths = files(&directory, &[]);
    let (json_path, csv_path) = (shown(&directory.join("export.json")), shown(&directory.join("export.csv")));
    let mut args = export_args(&paths, &json_path, &csv_path);
    args.extend(["--min-confirmations", "3"]);
    let output = run(&args);
    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("--min-confirmations goes with --after"), "{}", stderr_of(&output));
    assert!(!Path::new(&json_path).exists() && !Path::new(&csv_path).exists() && !Path::new(&paths.log).exists());
}

#[test]
fn passing_min_confirmations_with_after_is_taken() {
    let directory = work_dir("min-conf-after");
    let paths = files(&directory, &[]);
    let (json_path, csv_path) = (shown(&directory.join("export.json")), shown(&directory.join("export.csv")));
    let mut args = export_args(&paths, &json_path, &csv_path);
    args.extend(["--after", &paths.after, "--min-confirmations", "1"]);
    let output = run(&args);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let exported: Value = serde_json::from_str(&std::fs::read_to_string(&json_path).expect("json")).expect("JSON");
    assert!(exported["after_check"].is_object(), "{exported}");
}

#[test]
fn neutral_an_export_without_after_nor_confirmations_is_written_as_before() {
    let directory = work_dir("min-conf-none");
    let paths = files(&directory, &[]);
    let (json_path, csv_path) = (shown(&directory.join("export.json")), shown(&directory.join("export.csv")));
    let output = run(&export_args(&paths, &json_path, &csv_path));
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let exported: Value = serde_json::from_str(&std::fs::read_to_string(&json_path).expect("json")).expect("JSON");
    assert!(exported["after_check"].is_null(), "{exported}");
}

#[test]
fn inverse_after_without_min_confirmations_takes_the_default_of_six() {
    let directory = work_dir("min-conf-default");
    let paths = files(&directory, &[]);
    let (json_path, csv_path) = (shown(&directory.join("export.json")), shown(&directory.join("export.csv")));
    let mut default_args = export_args(&paths, &json_path, &csv_path);
    default_args.extend(["--after", &paths.after]);
    assert_eq!(run(&default_args).status.code(), Some(0));
    let by_default: Value = serde_json::from_str(&std::fs::read_to_string(&json_path).expect("json")).expect("JSON");
    let migration = case("wpkh-at-rest");
    let plan = plan_of(&migration);
    let before: Value = serde_json::from_str(migration["report"].as_str().expect("report")).expect("report");
    let after: Value = serde_json::from_str(migration["after"]["report"].as_str().expect("after")).expect("after");
    let six = bmk_plan::after::verify_value(&plan, &before, &after, 6);
    assert_eq!(by_default["after_check"]["ok"], json!(six.ok()));
}

#[test]
fn derived_the_help_says_min_confirmations_goes_with_after() {
    let output = run(&["--help"]);
    let help = String::from_utf8_lossy(&output.stdout);
    // The help wraps its lines: the sentence is read with its words joined by single spaces.
    let help_in_one_line = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(help_in_one_line.contains("(default 6); only with --after"), "{help}");
}

// BMK-CUST-18: a window's time is two digits, a colon and two digits.

#[test]
fn breaking_a_window_whose_hour_has_a_sign_is_refused() {
    for window in ["Mon +8:00-18:00", "Mon 08:+5-18:00", "Mon 08:00--1:00", "Mon 08:00-+9:00", "Mon 0x:00-18:00"] {
        assert!(parse_window(window).is_err(), "{window}");
    }
}

#[test]
fn passing_a_window_of_two_digit_times_is_read() {
    let window = parse_window("Mon-Fri 08:00-18:30").expect("window");
    assert_eq!((window.start, window.end), (8 * 60, 18 * 60 + 30));
}

#[test]
fn neutral_the_end_of_the_day_is_still_24_00_and_no_later() {
    assert_eq!(parse_window("Sun 22:00-24:00").expect("window").end, 24 * 60);
    assert!(parse_window("Sun 22:00-24:01").is_err());
    assert!(parse_window("Sun 22:00-23:60").is_err());
}

#[test]
fn inverse_a_window_written_back_is_read_as_the_same_window() {
    let window = parse_window("Mon,Wed-Fri 09:05-10:30").expect("window");
    assert_eq!(parse_window(&window_text(&window)).expect("read back"), window);
}

#[test]
fn derived_a_policy_whose_window_has_a_sign_is_refused_at_that_window() {
    let migration = case("wpkh-at-rest");
    let mut policy: Value = serde_json::from_str(&policy_text(&migration)).expect("policy");
    policy["limits"]["windows_utc"] = json!(["Mon-Fri 08:00-18:00", "Sat +8:00-12:00"]);
    let refused = parse(policy.to_string().as_bytes()).expect_err("a signed hour");
    assert!(refused.starts_with("policy refused: policy.limits.windows_utc[1]: window"), "{refused}");
}

// BMK-CUST-22: an approval's members are named.

fn approval_value() -> Value {
    let line = Approval::sign(Subject::Policy([7; 32]), &secret(11)).to_line();
    serde_json::from_str(&line).expect("approval")
}

const OTHER_MEMBERS: &str = "an approval has members other than kind, digest, key and signature";

#[test]
fn breaking_an_approval_with_another_member_names_it() {
    let mut misnamed = approval_value();
    let signature = misnamed.as_object_mut().expect("object").remove("signature").expect("signature");
    misnamed["sig"] = signature;
    assert_eq!(Approval::from_line(&misnamed.to_string()), Err(OTHER_MEMBERS.to_string()));
}

#[test]
fn passing_an_approval_of_its_four_members_is_read() {
    let approval = approval_value();
    assert!(Approval::from_line(&approval.to_string()).expect("approval").holds());
}

#[test]
fn neutral_a_fifth_member_or_a_missing_one_is_refused_with_the_same_words() {
    let mut fifth = approval_value();
    fifth["note"] = json!("x");
    assert_eq!(Approval::from_line(&fifth.to_string()), Err(OTHER_MEMBERS.to_string()));
    let mut missing = approval_value();
    missing.as_object_mut().expect("object").remove("key");
    assert_eq!(Approval::from_line(&missing.to_string()), Err(OTHER_MEMBERS.to_string()));
}

#[test]
fn inverse_an_approval_written_is_read_back_as_itself() {
    let approval = Approval::sign(Subject::Plan([9; 32]), &secret(12));
    assert_eq!(Approval::from_line(&approval.to_line()), Ok(approval));
}

#[test]
fn derived_a_misnamed_member_in_a_file_is_named_with_its_line() {
    let mut misnamed = approval_value();
    let digest = misnamed.as_object_mut().expect("object").remove("digest").expect("digest");
    misnamed["digests"] = digest;
    let file = format!("{}\n\n{misnamed}\n", approval_value());
    assert_eq!(parse_file(&file), Err(format!("approvals, line 3: {OTHER_MEMBERS}")));
}

// BMK-CUST-26: the terminal's errors.

#[test]
fn neutral_a_closed_stderr_does_not_change_the_exit_code_and_a_check_still_fails_with_7() {
    let directory = work_dir("stderr");
    let paths = files(&directory, &[]);
    // A plan approved by no one: the check fails, and says so on a standard error that takes nothing.
    std::fs::write(&paths.approvals, "").expect("no approvals");
    let output = run_with_a_broken_pipe(
        &[
            "check",
            "--policy",
            &paths.policy,
            "--approvals",
            &paths.approvals,
            "--plan",
            &paths.plan,
            "--log",
            &paths.log,
        ],
        true,
    );
    assert_eq!(output.status.code(), Some(7));
    let log = std::fs::read_to_string(&paths.log).expect("the check is logged");
    let policy = parse(&std::fs::read(&paths.policy).expect("policy")).expect("policy");
    assert!(verify(&log, &policy.approvers).ok() && log.lines().count() == 1, "{log}");
}

#[test]
fn passing_a_check_that_holds_exits_0_whatever_its_standard_error() {
    let directory = work_dir("stderr-ok");
    let paths = files(&directory, &[]);
    let output = run_with_a_broken_pipe(
        &["check", "--policy", &paths.policy, "--approvals", &paths.approvals, "--plan", &paths.plan],
        true,
    );
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn breaking_a_public_key_that_cannot_be_printed_exits_5_not_a_panic() {
    let directory = work_dir("stdout");
    let key_file = directory.join("approver.key");
    std::fs::write(&key_file, format!("{}\n", [11u8; 32].to_lower_hex_string())).expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let output = run_with_a_broken_pipe(&["pubkey", "--secret-key-file", &shown(&key_file)], false);
    assert_eq!(output.status.code(), Some(5), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("cannot write to the standard output"), "{}", stderr_of(&output));
}

#[test]
fn inverse_an_approval_that_cannot_be_printed_exits_5_and_one_appended_to_its_file_does_not_print() {
    let directory = work_dir("stdout-approve");
    let paths = files(&directory, &[]);
    let key_file = directory.join("approver.key");
    std::fs::write(&key_file, [11u8; 32].to_lower_hex_string()).expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let printed =
        run_with_a_broken_pipe(&["approve", "--plan", &paths.plan, "--secret-key-file", &shown(&key_file)], false);
    assert_eq!(printed.status.code(), Some(5), "{}", stderr_of(&printed));
    let appended = run_with_a_broken_pipe(
        &["approve", "--plan", &paths.plan, "--secret-key-file", &shown(&key_file), "--approvals", &paths.approvals],
        false,
    );
    assert_eq!(appended.status.code(), Some(0), "{}", stderr_of(&appended));
}

#[test]
fn derived_a_refusal_on_a_standard_error_that_takes_nothing_keeps_its_own_exit_code() {
    let usage = run_with_a_broken_pipe(&["check", "--lgo", "x"], true);
    assert_eq!(usage.status.code(), Some(2));
    let input =
        run_with_a_broken_pipe(&["log-verify", "--log", "/nonexistent/log", "--policy", "/nonexistent/p"], true);
    assert_eq!(input.status.code(), Some(3));
    let help = run(&["--help"]);
    assert!(String::from_utf8_lossy(&help.stdout).contains("or the standard output could not be written"));
}

/// The log line a check appends is the same as before the correction: its event, from the same
/// evaluation, at the time it is written.
#[test]
fn neutral_a_logged_check_appends_the_line_next_line_gives() {
    let directory = work_dir("logged");
    let paths = files(&directory, &[]);
    let output = run(&[
        "check",
        "--policy",
        &paths.policy,
        "--approvals",
        &paths.approvals,
        "--plan",
        &paths.plan,
        "--log",
        &paths.log,
        "--at",
        &AT.to_string(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let log = std::fs::read_to_string(&paths.log).expect("log");
    let entry: Value = serde_json::from_str(log.lines().next().expect("a line")).expect("JSON");
    let policy = parse(&std::fs::read(&paths.policy).expect("policy")).expect("policy");
    let approvals = parse_file(&std::fs::read_to_string(&paths.approvals).expect("approvals")).expect("approvals");
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(&paths.plan).expect("plan")).expect("plan");
    let mut event = bmk_custody::engine::checked_event(&evaluate(&policy, &approvals, &plan, AT).expect("e"), "check");
    event["at"] = json!(AT);
    let time = entry["time"].as_u64().expect("time");
    assert_eq!(log, next_line("", time, &policy.digest, &event).expect("line") + "\n");
}
