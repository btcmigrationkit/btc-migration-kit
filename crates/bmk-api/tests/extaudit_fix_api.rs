//! External audit of 2026-12-16, custodian part (BMK-CUST), the open findings of `bmk-api` corrected
//! in the single correction pass: the report is the audit's section `CUST.md`. The findings read
//! inside the server's own functions (BMK-CUST-12 the body, 13 the socket, 19 the headers) are
//! tested in `src/bin/bmk-api.rs`.
//!
//!   BMK-CUST-11  a server started with `--log` served `psbt` and `finalize` without a policy, and
//!                logged nothing of them; `--policy` now fixes the server's policy
//!   BMK-CUST-14  every call, `getinfo` included, took the log's lock and read the whole log, with no
//!                limit: a program that held the log held every call
//!   BMK-CUST-15  the server read a clock before 1970 as time 0
//!   BMK-CUST-16  the API's refusal left out the quorum words of `bmk-custody check`
//!   BMK-CUST-20  the scheme `basic` in lower case was refused (RFC 7617: any case)
//!   BMK-CUST-21  a notification was answered, and an `id` of any type echoed
//!   BMK-CUST-23  the cookie file outlives the server: documented, and shown to open nothing

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_api::local::{call_at, call_with, read_log, Setup};
use bmk_custody::approval::{Approval, Subject};
use bmk_custody::log::MAX_LOG_BYTES;
use serde_json::{json, Value};

/// A time the tests call at, inside the policy's hours (it has none).
const NOW: u64 = 1_797_000_000;
/// The usage code of a refusal of the call as given (`-32000 - 2`).
const USAGE_REFUSED: i64 = -32002;

fn work_dir(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("api-fix-{name}-{}", std::process::id()));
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
    Keypair::from_secret_key(&Secp256k1::new(), &secret(seed)).x_only_public_key().0.serialize().to_lower_hex_string()
}

/// A policy at any hour for the vector's destination, approver 11 alone, a fee rate up to
/// `max_feerate_sat_vb` (two policies of different bytes); and the approvals of it and of the plan.
fn custody(migration: &Value, max_feerate_sat_vb: u64) -> (String, String) {
    let policy = serde_json::to_string_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000,
                    "max_feerate_sat_vb": max_feerate_sat_vb, "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [migration["destination"]] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "A", "key": key(11) }] },
    }))
    .expect("policy");
    let plan: Value = serde_json::from_str(migration["plan"]["text"].as_str().expect("plan")).expect("plan");
    let plan_digest = bmk_custody::engine::plan_digest(&plan).expect("digest");
    let policy_digest = bmk_custody::sha256(policy.as_bytes());
    let lines = [
        Approval::sign(Subject::Policy(policy_digest), &secret(11)).to_line(),
        Approval::sign(Subject::Plan(plan_digest), &secret(11)).to_line(),
    ];
    (policy, lines.join("\n") + "\n")
}

fn previous_transactions(migration: &Value) -> String {
    migration["prev_txs"]
        .as_array()
        .expect("previous")
        .iter()
        .map(|hex| format!("{}\n", hex.as_str().expect("hex")))
        .collect()
}

fn psbt_params(migration: &Value) -> Value {
    json!({ "plan": migration["plan"]["text"], "prev_txs": previous_transactions(migration), "signer": migration["signer"] })
}

fn finalize_params(migration: &Value) -> Value {
    json!({ "plan": migration["plan"]["text"], "psbt": migration["psbts"][0]["base64"], "answers": migration["answers"][0] })
}

fn with_custody(mut params: Value, policy: &str, approvals: &str) -> Value {
    params["policy"] = json!(policy);
    params["approvals"] = json!(approvals);
    params
}

fn log_setup(log: &Path) -> Setup<'_> {
    Setup { log: Some(log), policy_text: None }
}

// BMK-CUST-11: with a log, psbt and finalize are held to a policy; --policy fixes it.

#[test]
fn breaking_a_server_that_keeps_a_log_refuses_psbt_and_finalize_without_a_policy() {
    let directory = work_dir("gate-psbt");
    let log = directory.join("audit.log");
    let migration = case("wpkh-at-rest");
    let refused = call_with("psbt", &psbt_params(&migration), &log_setup(&log), || Ok(NOW)).expect_err("no policy");
    assert_eq!(refused.code, USAGE_REFUSED, "{refused:?}");
    assert!(refused.message.contains("give policy and approvals"), "{}", refused.message);
    assert!(!log.exists(), "nothing logged, no log made");
    std::fs::write(&log, "").expect("an empty log");
    assert!(call_at("psbt", &psbt_params(&migration), Some(&log), || NOW).is_err());
    assert_eq!(std::fs::read_to_string(&log).expect("log"), "", "the log unchanged");
}

#[test]
fn inverse_finalize_is_held_to_the_same_rule() {
    let directory = work_dir("gate-finalize");
    let log = directory.join("audit.log");
    let migration = case("wpkh-at-rest");
    let refused =
        call_with("finalize", &finalize_params(&migration), &log_setup(&log), || Ok(NOW)).expect_err("no policy");
    assert_eq!(refused.code, USAGE_REFUSED, "{refused:?}");
    assert!(refused.message.contains("finalize is held to a policy"), "{}", refused.message);
    assert!(!log.exists());
}

#[test]
fn passing_with_a_policy_and_its_approvals_the_psbts_are_written_and_logged() {
    let directory = work_dir("gate-passing");
    let log = directory.join("audit.log");
    let migration = case("wpkh-at-rest");
    let (policy, approvals) = custody(&migration, 10);
    let params = with_custody(psbt_params(&migration), &policy, &approvals);
    let written = call_with("psbt", &params, &log_setup(&log), || Ok(NOW)).expect("PSBTs");
    assert_eq!(written["psbts"].as_array().expect("psbts").len(), 1);
    let kinds: Vec<Value> = std::fs::read_to_string(&log)
        .expect("log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("JSON")["event"]["kind"].clone())
        .collect();
    assert_eq!(kinds, [json!("plan-checked"), json!("psbts-written")]);
}

#[test]
fn neutral_without_a_log_psbt_without_a_policy_is_answered_as_before() {
    let migration = case("wpkh-at-rest");
    let written = call_at("psbt", &psbt_params(&migration), None, || NOW).expect("PSBTs");
    assert_eq!(written["psbts"][0]["base64"], migration["psbts"][0]["base64"]);
}

#[test]
fn derived_a_server_policy_holds_every_call_and_refuses_another_one() {
    let migration = case("wpkh-at-rest");
    let (servers_policy, approvals) = custody(&migration, 10);
    let (other_policy, _) = custody(&migration, 11);
    let setup = Setup { log: None, policy_text: Some(&servers_policy) };
    let another = with_custody(psbt_params(&migration), &other_policy, &approvals);
    let refused = call_with("psbt", &another, &setup, || Ok(NOW)).expect_err("another policy");
    assert_eq!(refused.code, USAGE_REFUSED, "{refused:?}");
    assert!(refused.message.contains("started with (--policy)"), "{}", refused.message);
    let checked = call_with(
        "custody_check",
        &json!({ "approvals": approvals, "plan": migration["plan"]["text"] }),
        &setup,
        || Ok(NOW),
    )
    .expect("held to the server's policy");
    assert_eq!(checked["policy_digest"], json!(bmk_custody::sha256(servers_policy.as_bytes()).to_lower_hex_string()));
    let same = with_custody(psbt_params(&migration), &servers_policy, &approvals);
    assert!(call_with("psbt", &same, &setup, || Ok(NOW)).is_ok());
    let without = json!({ "plan": migration["plan"]["text"], "prev_txs": previous_transactions(&migration),
                          "signer": migration["signer"], "approvals": approvals });
    assert!(call_with("psbt", &without, &setup, || Ok(NOW)).is_ok(), "psbt held to the server's policy");
}

#[test]
fn derived_a_policy_file_that_is_no_policy_stops_the_server_at_start() {
    let directory = work_dir("policy-start");
    let not_a_policy = directory.join("policy.json");
    std::fs::write(&not_a_policy, "{}").expect("file");
    let output = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(["--listen", "127.0.0.1:0", "--cookie-file", &shown(&directory.join("cookie"))])
        .args(["--policy", &shown(&not_a_policy)])
        .output()
        .expect("bmk-api");
    assert_eq!(output.status.code(), Some(2), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(String::from_utf8_lossy(&output.stderr).contains("refused --policy: policy refused"));
    assert!(!directory.join("cookie").exists(), "no cookie written");
}

// BMK-CUST-14: only the calls that need the log hold it, up to one limit.

/// The log held by another program, under an exclusive lock, until this is dropped.
fn hold_the_log(log: &Path) -> std::fs::File {
    let file = std::fs::OpenOptions::new().read(true).append(true).create(true).open(log).expect("log");
    file.lock().expect("lock");
    file
}

#[test]
fn breaking_a_call_that_needs_no_log_answers_while_another_program_holds_it() {
    let directory = work_dir("held-getinfo");
    let log = directory.join("audit.log");
    let held = hold_the_log(&log);
    let thread_log = log.clone();
    let started = Instant::now();
    let answered = std::thread::spawn(move || call_at("getinfo", &json!({}), Some(&thread_log), || NOW));
    while !answered.is_finished() && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(answered.is_finished(), "getinfo waited for the log's lock");
    let info = answered.join().expect("thread").expect("getinfo");
    assert_eq!(info["writes_log"], true);
    drop(held);
}

#[test]
fn inverse_a_call_that_logs_waits_for_the_log_and_answers_once_it_is_released() {
    let directory = work_dir("held-check");
    let log = directory.join("audit.log");
    let migration = case("wpkh-at-rest");
    let (policy, approvals) = custody(&migration, 10);
    let params = json!({ "policy": policy, "approvals": approvals, "plan": migration["plan"]["text"] });
    let held = hold_the_log(&log);
    let thread_log = log.clone();
    let checked = std::thread::spawn(move || call_at("custody_check", &params, Some(&thread_log), || NOW));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!checked.is_finished(), "a call that logs holds the log, after the other program");
    drop(held);
    assert_eq!(checked.join().expect("thread").expect("checked")["ok"], true);
    assert_eq!(std::fs::read_to_string(&log).expect("log").lines().count(), 1);
}

#[test]
fn neutral_a_call_that_needs_no_log_answers_even_when_the_log_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = work_dir("unreadable");
    let log = directory.join("audit.log");
    std::fs::write(&log, "").expect("log");
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let info = call_at("getinfo", &json!({}), Some(&log), || NOW);
    let policy =
        call_at("custody_policy", &json!({ "policy": custody(&case("wpkh-at-rest"), 10).0 }), Some(&log), || NOW);
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).expect("chmod back");
    assert_eq!(info.expect("getinfo")["writes_log"], true);
    assert!(policy.is_ok(), "{policy:?}");
}

#[test]
fn derived_every_writer_reads_the_log_up_to_one_limit() {
    // `bmk-custody` refuses the same log with the same limit (its tests/extaudit_fix_custody.rs).
    let directory = work_dir("limit");
    let log = directory.join("audit.log");
    let limit = usize::try_from(MAX_LOG_BYTES).expect("64 MiB");
    std::fs::write(&log, vec![b'\n'; limit]).expect("log");
    assert_eq!(read_log(&log).expect("a log at the limit").len(), limit);
    std::fs::write(&log, vec![b'\n'; limit + 1]).expect("log");
    let refused = read_log(&log).expect_err("a log above the limit");
    assert!(refused.contains("larger than 64 MiB"), "{refused}");
    let verified =
        call_at("log_verify", &json!({ "policy": custody(&case("wpkh-at-rest"), 10).0 }), Some(&log), || NOW)
            .expect_err("a call that reads the log");
    assert_eq!(verified.code, -32005, "{verified:?}");
}

#[test]
fn breaking_a_log_above_the_limit_is_refused_by_a_call_that_appends_and_nothing_is_appended() {
    let directory = work_dir("limit-append");
    let log = directory.join("audit.log");
    let limit = usize::try_from(MAX_LOG_BYTES).expect("64 MiB");
    let migration = case("wpkh-at-rest");
    let (policy, approvals) = custody(&migration, 10);
    let params = json!({ "policy": policy, "approvals": approvals, "plan": migration["plan"]["text"] });
    let above_the_limit = vec![b'\n'; limit + 1];
    std::fs::write(&log, &above_the_limit).expect("log");
    let refused = call_with("custody_check", &params, &log_setup(&log), || Ok(NOW)).expect_err("above the limit");
    assert_eq!(refused.code, -32005, "{refused:?}");
    assert!(refused.message.contains("larger than 64 MiB"), "{}", refused.message);
    assert!(std::fs::read(&log).expect("log") == above_the_limit, "nothing appended");
    // A log at the limit is read: the call goes on to its own answer, not the log's refusal.
    std::fs::write(&log, vec![b'\n'; limit]).expect("log");
    let answered = call_with("custody_check", &params, &log_setup(&log), || Ok(NOW));
    assert!(answered.as_ref().err().is_none_or(|error| error.code != -32005), "{answered:?}");
}

// BMK-CUST-15: a clock that cannot be read.

#[test]
fn derived_a_clock_before_1970_refuses_the_call_and_appends_nothing() {
    let directory = work_dir("clock");
    let log = directory.join("audit.log");
    let migration = case("wpkh-at-rest");
    let (policy, approvals) = custody(&migration, 10);
    let params = json!({ "policy": policy, "approvals": approvals, "plan": migration["plan"]["text"] });
    let before_1970 = || Err(bmk_custody::CLOCK_BEFORE_1970.to_string());
    let refused = call_with("custody_check", &params, &log_setup(&log), before_1970).expect_err("clock");
    assert_eq!((refused.code, refused.message.as_str()), (-32003, bmk_custody::CLOCK_BEFORE_1970));
    assert!(!log.exists() || std::fs::read_to_string(&log).expect("log").is_empty());
    let info = call_with("getinfo", &json!({}), &Setup::default(), before_1970).expect_err("clock");
    assert_eq!(info.code, -32003);
}

// BMK-CUST-16: the API's refusal in the command's words.

#[test]
fn derived_the_refusal_of_the_api_gives_the_quorum_lines_of_the_command() {
    let migration = case("wpkh-at-rest");
    let (policy, approvals) = custody(&migration, 10);
    let plan: Value = serde_json::from_str(migration["plan"]["text"].as_str().expect("plan")).expect("plan");
    let plan_digest = bmk_custody::engine::plan_digest(&plan).expect("digest");
    // Approver 11's plan approval left out, one by key 13 (not listed) put in: the plan's quorum fails.
    let policy_line = approvals.lines().next().expect("policy approval");
    let unknown = Approval::sign(Subject::Plan(plan_digest), &secret(13)).to_line();
    let approvals = format!("{policy_line}\n{unknown}\n");
    let params = with_custody(psbt_params(&migration), &policy, &approvals);
    let refused = call_at("psbt", &params, None, || NOW).expect_err("quorum not met");
    let parsed_policy = bmk_custody::policy::parse(policy.as_bytes()).expect("policy");
    let parsed_approvals = bmk_custody::approval::parse_file(&approvals).expect("approvals");
    let evaluation = bmk_custody::engine::evaluate(&parsed_policy, &parsed_approvals, &plan, NOW).expect("evaluation");
    for line in bmk_custody::engine::quorum_lines(&evaluation) {
        assert!(refused.message.contains(&line), "{line}\n{}", refused.message);
    }
    assert!(refused.message.contains("FAIL plan approved by 0 of 1 needed, 1 by keys the policy does not list: "));
}

// BMK-CUST-20: the scheme in any case.

fn header_of(scheme: &str, credential: &str) -> String {
    format!("{scheme} {}", STANDARD.encode(credential))
}

const CREDENTIAL: &str = "__cookie__:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn passing_the_scheme_in_any_case_with_the_cookie_is_taken() {
    for scheme in ["Basic", "basic", "BASIC", "bAsIc"] {
        assert!(bmk_api::authorized(Some(&header_of(scheme, CREDENTIAL)), CREDENTIAL), "{scheme}");
    }
    let two_spaces = format!("Basic  {}", STANDARD.encode(CREDENTIAL));
    assert!(bmk_api::authorized(Some(&two_spaces), CREDENTIAL), "spaces after the scheme (RFC 9110: 1*SP)");
}

#[test]
fn breaking_another_scheme_or_another_cookie_is_refused() {
    let other = CREDENTIAL.replace('0', "1");
    assert!(!bmk_api::authorized(Some(&header_of("Bearer", CREDENTIAL)), CREDENTIAL));
    assert!(!bmk_api::authorized(Some(&header_of("Basic", &other)), CREDENTIAL));
    assert!(!bmk_api::authorized(Some(&format!("Basic{}", STANDARD.encode(CREDENTIAL))), CREDENTIAL));
    assert!(!bmk_api::authorized(Some("Basic"), CREDENTIAL));
    assert!(!bmk_api::authorized(None, CREDENTIAL));
}

#[test]
fn inverse_the_scheme_is_read_in_any_case_but_the_credential_is_not() {
    let encoded = STANDARD.encode(CREDENTIAL);
    let swapped: String = encoded
        .chars()
        .map(|character| {
            if character.is_ascii_lowercase() {
                character.to_ascii_uppercase()
            } else {
                character.to_ascii_lowercase()
            }
        })
        .collect();
    assert_ne!(swapped, encoded);
    assert!(!bmk_api::authorized(Some(&format!("basic {swapped}")), CREDENTIAL));
}

#[test]
fn neutral_the_header_curl_sends_is_taken_as_before() {
    assert!(bmk_api::authorized(Some(&header_of("Basic", CREDENTIAL)), CREDENTIAL));
}

// BMK-CUST-21: ids and notifications.

#[test]
fn breaking_an_id_that_is_an_object_is_an_invalid_request() {
    for id in [json!({}), json!([1]), json!(true)] {
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": "getinfo" }).to_string();
        let called = AtomicUsize::new(0);
        let answer = bmk_api::handle(body.as_bytes(), |_, _| {
            called.fetch_add(1, Ordering::SeqCst);
            Ok(json!(1))
        })
        .expect("an answer");
        assert_eq!(answer["error"]["code"], bmk_api::INVALID_REQUEST, "{answer}");
        assert_eq!(answer["id"], Value::Null, "{answer}");
        assert_eq!(called.load(Ordering::SeqCst), 0, "the call is not made");
    }
}

#[test]
fn passing_a_string_a_number_or_null_id_is_echoed() {
    for id in [json!("seven"), json!(7), json!(7.5), Value::Null] {
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": "getinfo" }).to_string();
        let answer = bmk_api::handle(body.as_bytes(), |_, _| Ok(json!("done"))).expect("an answer");
        assert_eq!((answer["id"].clone(), answer["result"].clone()), (id, json!("done")));
    }
}

#[test]
fn inverse_a_notification_is_called_and_answered_with_nothing() {
    let called = AtomicUsize::new(0);
    let body = json!({ "jsonrpc": "2.0", "method": "getinfo" }).to_string();
    let answer = bmk_api::handle(body.as_bytes(), |_, _| {
        called.fetch_add(1, Ordering::SeqCst);
        Err(bmk_api::RpcError { code: -32007, message: "refused".to_string() })
    });
    assert_eq!(answer, None);
    assert_eq!(called.load(Ordering::SeqCst), 1);
}

#[test]
fn neutral_a_request_that_cannot_be_read_is_answered_even_without_an_id() {
    let not_json = bmk_api::handle(b"{not json", |_, _| Ok(json!(1))).expect("an answer");
    assert_eq!(not_json["error"]["code"], bmk_api::PARSE_ERROR);
    let no_version = bmk_api::handle(br#"{"method":"getinfo"}"#, |_, _| Ok(json!(1))).expect("an answer");
    assert_eq!(
        (no_version["error"]["code"].clone(), no_version["id"].clone()),
        (json!(bmk_api::INVALID_REQUEST), Value::Null)
    );
}

/// A running server, stopped when dropped.
struct Served {
    child: Child,
    address: String,
    credential: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(cookie: &Path) -> Served {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(["--listen", "127.0.0.1:0", "--cookie-file", &shown(cookie)])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start bmk-api");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("listening line");
    let address = line.trim().strip_prefix("listening on ").expect("listening on ...").to_string();
    let credential = std::fs::read_to_string(cookie).expect("cookie").trim().to_string();
    Served { child, address, credential }
}

/// One request of `body` with `credential`: the answer's head and body.
fn exchange(address: &str, credential: &str, body: &str) -> (String, String) {
    let mut connection = TcpStream::connect(address).expect("connect");
    connection.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: basic {}\r\nContent-Length: {}\r\n\r\n{body}",
        STANDARD.encode(credential),
        body.len()
    );
    connection.write_all(request.as_bytes()).expect("send");
    let mut answer = Vec::new();
    connection.read_to_end(&mut answer).expect("answer");
    let text = String::from_utf8_lossy(&answer).to_string();
    let (head, body) = text.split_once("\r\n\r\n").expect("a head and a body");
    (head.to_string(), body.to_string())
}

#[test]
fn derived_over_http_a_notification_gets_204_without_a_body_and_a_lower_case_scheme_is_answered() {
    let directory = work_dir("notification");
    let served = start(&directory.join("cookie"));
    let notification = json!({ "jsonrpc": "2.0", "method": "getinfo" }).to_string();
    let (head, body) = exchange(&served.address, &served.credential, &notification);
    assert!(head.starts_with("HTTP/1.1 204 No Content"), "{head}");
    assert!(!head.to_ascii_lowercase().contains("content-length"), "{head}");
    assert_eq!(body, "");
    let request = json!({ "jsonrpc": "2.0", "id": 3, "method": "getinfo" }).to_string();
    let (head, body) = exchange(&served.address, &served.credential, &request);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(serde_json::from_str::<Value>(&body).expect("JSON")["id"], 3);
}

// BMK-CUST-23: the cookie file a stopped server leaves.

#[test]
fn passing_the_cookie_a_stopped_server_left_opens_nothing_at_the_next_start() {
    let directory = work_dir("cookie-left");
    let cookie = directory.join("cookie");
    let first = start(&cookie);
    let first_credential = first.credential.clone();
    drop(first);
    assert_eq!(std::fs::read_to_string(&cookie).expect("left").trim(), first_credential, "the file is left");
    let second = start(&cookie);
    assert_ne!(second.credential, first_credential, "a new cookie at each start");
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "getinfo" }).to_string();
    let (head, _) = exchange(&second.address, &first_credential, &request);
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
}

#[test]
fn derived_the_help_says_the_cookie_file_is_left_and_opens_nothing() {
    let output = Command::new(env!("CARGO_BIN_EXE_bmk-api")).arg("--help").output().expect("help");
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("The file is left when the server stops: it opens nothing then"), "{help}");
}
