//! Correction of audit 3 (decoders), the local API: n° 2 and 3 (one writer of the log at a time),
//! n° 5 (a call that panics gives its connection back, and answers), n° 10 (the log the server
//! makes is its owner's only). The audit's own tests are in `audit3_api.rs`.
//!
//!   PASSING   a call that panics answers -32603 with its id; a place held by a thread that panics
//!             comes back
//!   BREAKING  a call cannot append while another program holds the log: it waits, then chains after
//!             that program's line
//!   NEUTRAL   a log the server cannot write still answers the calls that log nothing, and is read
//!   INVERSE   a log already there keeps the mode its owner gave it; one the server makes is its
//!             owner's only
//!   DERIVED   the window's calls (in process) and a server's, at once on one log, chain one after
//!             the other, and the export is made from it; a call that waited for another program's
//!             line reads the time once it holds the log, and writes none before that line's

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use serde_json::{json, Value};

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("api-fix3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777
}

struct Served {
    child: Child,
    addr: String,
    credential: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `bmk-api` on a loopback port with the log `log`, under the umask 022.
fn start(d: &Path, log: &Path) -> Served {
    let cookie = d.join("cookie");
    let mut child = Command::new("/bin/sh")
        .args(["-c", "umask 022; exec \"$0\" \"$@\"", env!("CARGO_BIN_EXE_bmk-api")])
        .args(["--listen", "127.0.0.1:0", "--cookie-file", &cookie.display().to_string()])
        .args(["--log", &log.display().to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("bmk-api");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("listening line");
    let addr = line.trim().strip_prefix("listening on ").expect("listening on").to_string();
    let credential = std::fs::read_to_string(cookie).expect("cookie").trim().to_string();
    Served { child, addr, credential }
}

fn rpc(s: &Served, method: &str, params: &Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let mut c = TcpStream::connect(&s.addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(120))).expect("timeout");
    let auth = STANDARD.encode(&s.credential);
    write!(c, "POST / HTTP/1.1\r\nAuthorization: Basic {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        .expect("send");
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("answer");
    let text = String::from_utf8_lossy(&out).to_string();
    serde_json::from_str(text.split_once("\r\n\r\n").expect("a head and a body").1).expect("JSON")
}

/// The parameters of the custodian's methods, from the case `wpkh-at-rest` of the migration
/// vectors, with a policy that allows its plan and the approvals of both (one approver, key 11).
struct Calls {
    policy: String,
    approvals: String,
    plan: String,
    before: Value,
    after: Value,
}

impl Calls {
    fn new() -> Calls {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
        let vectors: Value = serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON");
        let c = vectors["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case");
        let sk = SecretKey::from_slice(&[11; 32]).expect("key");
        let key = Keypair::from_secret_key(&Secp256k1::new(), &sk).x_only_public_key().0.serialize();
        let policy = serde_json::to_string_pretty(&json!({
            "format": "custody-policy/1",
            "network": "regtest",
            "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": 10,
                        "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
            "destinations": { "allowed_descriptors": [c["destination"]] },
            "approvals": { "policy_quorum": 1, "plan_quorum": 1,
                           "approvers": [{ "name": "A", "key": key.to_lower_hex_string() }] },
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
        Calls { policy, approvals, plan, before: c["report"].clone(), after: c["after"]["report"].clone() }
    }

    fn check(&self) -> Value {
        json!({ "policy": self.policy, "approvals": self.approvals, "plan": self.plan })
    }

    fn digest(&self) -> [u8; 32] {
        bmk_custody::sha256(self.policy.as_bytes())
    }
}

fn verified(log: &Path, entries: u64) -> String {
    let text = std::fs::read_to_string(log).expect("log");
    let r = bmk_custody::log::verify(&text, &[]);
    assert!(r.ok() && r.entries == entries, "{entries} entries expected: {:?} in {} entries", r.problems, r.entries);
    text
}

#[test]
fn passing_a_call_that_panics_answers_internal_error_and_a_place_held_by_a_thread_that_panics_comes_back() {
    let body = br#"{"jsonrpc":"2.0","id":9,"method":"getinfo","params":{}}"#;
    let v = bmk_api::handle(body, |_, _| panic!("a defect of the kit")).expect("a request with an id is answered");
    assert_eq!((v["id"].clone(), v["error"]["code"].clone()), (json!(9), json!(bmk_api::INTERNAL_ERROR)), "{v}");
    assert!(v.get("result").is_none(), "{v}");
    assert_eq!(bmk_api::INTERNAL_ERROR, -32603);
    // The places: four, each held by a thread that panics, all of them given back. The threads wait
    // until the four places are seen held, then panic: the panics "a call that stops" are the test's.
    let slots = bmk_api::Slots::new(4);
    let held = Arc::new(std::sync::Barrier::new(5));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let (slot, held) = (slots.take().expect("a place"), Arc::clone(&held));
            std::thread::spawn(move || {
                let _slot = slot;
                held.wait();
                panic!("a call that stops");
            })
        })
        .collect();
    assert!(slots.take().is_none(), "four places held");
    held.wait();
    for t in threads {
        assert!(t.join().is_err(), "the thread panicked");
    }
    assert_eq!(slots.taken(), 0, "every place came back");
    let again: Vec<_> = (0..4).map(|_| slots.take().expect("a place again")).collect();
    assert!(slots.take().is_none());
    drop(again);
    assert_eq!(slots.taken(), 0);
}

#[test]
fn breaking_a_call_cannot_append_while_another_program_holds_the_log() {
    let d = dir("held");
    let log = d.join("audit.log");
    std::fs::write(&log, "").expect("log");
    let s = Arc::new(start(&d, &log));
    let calls = Arc::new(Calls::new());
    let other = std::fs::OpenOptions::new().read(true).append(true).open(&log).expect("log");
    other.lock().expect("lock");
    let (tx, rx) = mpsc::channel();
    {
        let (s, calls) = (Arc::clone(&s), Arc::clone(&calls));
        std::thread::spawn(move || tx.send(rpc(&s, "custody_check", &calls.check())).expect("send"));
    }
    assert!(
        rx.recv_timeout(Duration::from_millis(800)).is_err(),
        "the call answered while another program held the log"
    );
    assert_eq!(std::fs::read_to_string(&log).expect("log"), "");
    let first = bmk_custody::log::next_line("", 7, &calls.digest(), &json!({ "kind": "other" })).expect("line");
    (&other).write_all(format!("{first}\n").as_bytes()).expect("append");
    drop(other);
    let v = rx.recv_timeout(Duration::from_secs(60)).expect("the call answers once the log is let go");
    assert_eq!(v["result"]["ok"], true, "{v}");
    let text = verified(&log, 2);
    let second: Value = serde_json::from_str(text.lines().nth(1).expect("its line")).expect("json");
    assert_eq!((second["seq"].as_u64(), second["event"]["kind"].as_str()), (Some(1), Some("plan-checked")));
}

#[test]
fn neutral_a_log_the_server_cannot_write_answers_the_calls_that_log_nothing_and_is_read() {
    let d = dir("readonly");
    let log = d.join("audit.log");
    let calls = Calls::new();
    let first = bmk_custody::log::next_line("", 7, &calls.digest(), &json!({ "kind": "other" })).expect("line");
    std::fs::write(&log, format!("{first}\n")).expect("log");
    let s = start(&d, &log);
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o400)).expect("read-only");
    assert_eq!(rpc(&s, "getinfo", &json!({}))["result"]["writes_log"], true);
    let v = rpc(&s, "log_verify", &json!({ "policy": calls.policy }));
    assert_eq!((v["result"]["ok"].clone(), v["result"]["entries"].clone()), (json!(true), json!(1)), "{v}");
    let v = rpc(&s, "custody_check", &calls.check());
    assert_eq!(v["error"]["code"], -32005, "{v}");
    assert!(v.get("result").is_none(), "{v}");
    assert_eq!(std::fs::read_to_string(&log).expect("log"), format!("{first}\n"));
}

#[test]
fn inverse_a_log_already_there_keeps_its_mode_and_one_the_server_makes_is_its_owner_s() {
    let calls = Calls::new();
    let d = dir("modes");
    let open = d.join("open.log");
    std::fs::write(&open, "").expect("log");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let s = start(&d, &open);
    assert_eq!(rpc(&s, "custody_check", &calls.check())["result"]["ok"], true);
    assert_eq!(mode(&open), 0o644, "the mode its owner gave it");
    verified(&open, 1);
    let d = dir("modes-new");
    let new = d.join("new.log");
    let s = start(&d, &new);
    assert_eq!(rpc(&s, "custody_check", &calls.check())["result"]["ok"], true);
    assert_eq!(mode(&new), 0o600);
    verified(&new, 1);
}

#[test]
fn derived_the_window_s_calls_and_a_server_s_at_once_on_one_log_chain_one_after_the_other() {
    let d = dir("window");
    let log = d.join("audit.log");
    let s = Arc::new(start(&d, &log));
    let calls = Arc::new(Calls::new());
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
    for _ in 0..30 {
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let server = {
            let (s, calls, barrier) = (Arc::clone(&s), Arc::clone(&calls), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                rpc(&s, "custody_check", &calls.check())["result"]["ok"] == true
            })
        };
        let window = {
            let (calls, barrier, log) = (Arc::clone(&calls), Arc::clone(&barrier), log.clone());
            std::thread::spawn(move || {
                barrier.wait();
                bmk_api::local::call_at("custody_check", &calls.check(), Some(&log), now).is_ok_and(|v| v["ok"] == true)
            })
        };
        assert!(server.join().expect("server") && window.join().expect("window"));
    }
    verified(&log, 60);
    let export = bmk_api::local::call(
        "custody_export",
        &json!({ "plan": calls.plan, "before": calls.before, "after": calls.after, "policy": calls.policy }),
        Some(&log),
        now(),
    );
    assert!(export.is_ok(), "{export:?}");
    verified(&log, 61);
}

#[test]
fn derived_a_call_that_waited_for_another_program_s_line_writes_no_time_before_it() {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    let d = dir("clock");
    let log = d.join("audit.log");
    std::fs::write(&log, "").expect("log");
    let calls = Arc::new(Calls::new());
    // The clock the call reads: 1,000 while another program holds the log, 2,000 once it lets go.
    let clock = Arc::new(AtomicU64::new(1_000));
    let other = std::fs::OpenOptions::new().read(true).append(true).open(&log).expect("log");
    other.lock().expect("lock");
    let call = {
        let (calls, clock, log) = (Arc::clone(&calls), Arc::clone(&clock), log.clone());
        std::thread::spawn(move || {
            bmk_api::local::call_at("custody_check", &calls.check(), Some(&log), || clock.load(SeqCst))
        })
    };
    std::thread::sleep(Duration::from_millis(500));
    let first = bmk_custody::log::next_line("", 1_500, &calls.digest(), &json!({ "kind": "other" })).expect("line");
    (&other).write_all(format!("{first}\n").as_bytes()).expect("append");
    clock.store(2_000, SeqCst);
    drop(other);
    let v = call.join().expect("the call");
    assert!(v.as_ref().is_ok_and(|v| v["ok"] == true), "{v:?}");
    let text = verified(&log, 2);
    let second: Value = serde_json::from_str(text.lines().nth(1).expect("its line")).expect("json");
    assert_eq!(second["time"], 2_000, "the time read once the log was held");
}
