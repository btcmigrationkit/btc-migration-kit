//! Audit 3 (decoders): the local API as another program of the machine sees it, and its audit log
//! as two writers leave it.
//!
//!   PASSING   the cookie is made owner-only in place of whatever was at its path (a link, a file
//!             open to all), and the socket is owner-only, whatever the umask
//!   BREAKING  two servers that write one log leave a chain that no longer verifies (RED); a call
//!             that panics takes one of the server's connections for good (RED); the log the
//!             server makes is readable by every user of the machine (RED)
//!   NEUTRAL   without `--log` the server writes no file, whatever is called; request bodies of
//!             arbitrary JSON are answered, never a panic; a descriptor nested as deep as its
//!             parser allows does not bring the server down
//!   INVERSE   with the cookie, a request that names another origin is answered without any grant a
//!             browser would need to read it
//!   DERIVED   the log two writers broke stays broken: what the kit appends next does not mend it,
//!             and no export is made from it (same RED as the two writers, its consequence)

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use serde_json::{json, Value};

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("api-audit3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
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

/// Starts `bmk-api` with `args` and the cookie file `cookie`, in the directory `cwd`, under `umask`.
fn start(cwd: &Path, cookie: &Path, umask: &str, args: &[&str]) -> Served {
    let mut child = Command::new("/bin/sh")
        .args(["-c", &format!("umask {umask}; exec \"$0\" \"$@\""), env!("CARGO_BIN_EXE_bmk-api")])
        .args(args)
        .args(["--cookie-file", &cookie.display().to_string()])
        .current_dir(cwd)
        .env("HOME", cwd)
        .env("TMPDIR", cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start bmk-api");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("listening line");
    let addr = line.trim().strip_prefix("listening on ").expect("listening on ...").to_string();
    let credential = std::fs::read_to_string(cookie).expect("cookie").trim().to_string();
    Served { child, addr, credential }
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).expect("metadata").permissions().mode() & 0o777
}

/// One HTTP exchange: the answer's head and body.
fn exchange(addr: &str, head_lines: &str, body: &str) -> (String, String) {
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(120))).expect("timeout");
    let request = format!("POST / HTTP/1.1\r\n{head_lines}Content-Length: {}\r\n\r\n{body}", body.len());
    c.write_all(request.as_bytes()).expect("send");
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("answer");
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").expect("a head and a body");
    (head.to_string(), body.to_string())
}

/// One call, when the server answers it: `None` when it closes the connection without a word.
fn try_rpc(s: &Served, method: &str, params: &Value) -> Option<Value> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let mut c = TcpStream::connect(&s.addr).ok()?;
    c.set_read_timeout(Some(Duration::from_secs(60))).ok()?;
    let auth = STANDARD.encode(&s.credential);
    let _ = write!(c, "POST / HTTP/1.1\r\nAuthorization: Basic {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    serde_json::from_str(text.split_once("\r\n\r\n")?.1).ok()
}

fn rpc(s: &Served, method: &str, params: &Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let auth = format!("Host: 127.0.0.1\r\nAuthorization: Basic {}\r\n", STANDARD.encode(&s.credential));
    let (head, answer) = exchange(&s.addr, &auth, &body);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    serde_json::from_str(&answer).expect("JSON")
}

fn vectors() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON")
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

/// The valid parameters of every method, from the case `wpkh-at-rest` of the migration vectors, with
/// a policy that allows its plan and the approvals of both (one approver, key 11).
struct Calls {
    c: Value,
    destination: String,
    policy: String,
    approvals: String,
    plan: String,
    prev_txs: String,
    descriptors: Vec<String>,
}

impl Calls {
    fn new() -> Calls {
        let c = vectors()["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|c| c["id"] == "wpkh-at-rest")
            .expect("case")
            .clone();
        let destination = c["destination"].as_str().expect("destination").to_string();
        let sk = SecretKey::from_slice(&[11; 32]).expect("key");
        let key = Keypair::from_secret_key(&Secp256k1::new(), &sk).x_only_public_key().0.serialize();
        let policy = serde_json::to_string_pretty(&json!({
            "format": "custody-policy/1",
            "network": "regtest",
            "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": 10,
                        "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
            "destinations": { "allowed_descriptors": [destination] },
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
        let prev_txs: String = texts(&c["prev_txs"]).iter().map(|t| format!("{t}\n")).collect();
        let mut descriptors = texts(&c["descriptors"]);
        descriptors.push(destination.clone());
        Calls { c, destination, policy, approvals, plan, prev_txs, descriptors }
    }

    /// The case's facts with its previous transactions listed, as `bmk-facts` writes them.
    fn facts_with_transactions(&self) -> String {
        let mut facts: Value = serde_json::from_str(self.c["facts"].as_str().expect("facts")).expect("facts");
        let listed: Vec<Value> = texts(&self.c["prev_txs"])
            .iter()
            .map(|hex| {
                let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(hex).expect("transaction");
                json!({ "txid": tx.compute_txid().to_string(), "hex": hex })
            })
            .collect();
        facts["transactions"] = Value::Array(listed);
        facts.to_string()
    }

    fn base(&self, method: &str) -> Value {
        let Calls { c, destination, policy, approvals, plan, prev_txs, descriptors } = self;
        match method {
            "scan" => json!({ "network": "regtest", "descriptors": descriptors, "facts": c["facts"] }),
            "plan" => json!({
                "network": "regtest", "report": c["report"], "facts": c["facts"], "descriptors": c["descriptors"],
                "destination": destination, "fee_rate": c["plan_args"]["fee_rate_sat_vb"],
                "max_fee": c["plan_args"]["max_fee_sats"], "labels": c["plan_args"]["labels"],
            }),
            "psbt" => {
                json!({ "plan": plan, "prev_txs": prev_txs, "signer": c["signer"], "policy": policy, "approvals": approvals })
            }
            "finalize" => json!({
                "plan": plan, "psbt": c["psbts"][0]["base64"], "answers": c["answers"][0],
                "policy": policy, "approvals": approvals,
            }),
            "after" => json!({ "plan": plan, "before": c["report"], "after": c["after"]["report"] }),
            "custody_policy" => json!({ "policy": policy, "approvals": approvals }),
            "custody_check" => json!({ "policy": policy, "approvals": approvals, "plan": plan }),
            "log_verify" => json!({ "policy": policy }),
            "custody_export" => {
                json!({ "plan": plan, "before": c["report"], "after": c["after"]["report"], "policy": policy })
            }
            _ => json!({}),
        }
    }
}

#[test]
fn passing_the_cookie_and_the_socket_are_owner_only_in_place_of_whatever_was_at_their_path() {
    let d = dir("cookie");
    // A link left at the cookie's path, to a file of the owner's: the cookie replaces the link, the
    // file it named is not written. The umask grants everything: the modes are the server's own.
    let victim = d.join("victim.txt");
    std::fs::write(&victim, "NOT-A-COOKIE\n").expect("victim");
    let linked = d.join("cookie-linked");
    std::os::unix::fs::symlink(&victim, &linked).expect("link");
    let s = start(&d, &linked, "000", &["--listen", "127.0.0.1:0"]);
    assert_eq!(std::fs::read_to_string(&victim).expect("victim"), "NOT-A-COOKIE\n");
    let meta = std::fs::symlink_metadata(&linked).expect("cookie");
    assert!(meta.file_type().is_file(), "the cookie's path is still a link");
    assert_eq!(mode(&linked), 0o600);
    let hex = s.credential.strip_prefix("__cookie__:").expect("the cookie's user");
    assert!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()), "{}", hex.len());
    assert_eq!(rpc(&s, "getinfo", &json!({}))["result"]["writes_log"], false);
    drop(s);
    // A cookie file of an earlier run, opened to all since: replaced, owner-only again.
    let loose = d.join("cookie-loose");
    std::fs::write(&loose, "__cookie__:old\n").expect("old cookie");
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    let s = start(&d, &loose, "000", &["--listen", "127.0.0.1:0"]);
    assert_eq!(mode(&loose), 0o600);
    assert_ne!(s.credential, "__cookie__:old");
    drop(s);
    // The socket: owner-only under the same umask, and it answers its owner.
    let socket = std::env::temp_dir().join(format!("bmk-a3-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let s = start(&d, &d.join("cookie-socket"), "000", &["--socket", &socket.display().to_string()]);
    assert_eq!(mode(&socket), 0o600);
    assert_eq!(mode(&d.join("cookie-socket")), 0o600);
    let mut c = std::os::unix::net::UnixStream::connect(&socket).expect("connect");
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "getinfo" }).to_string();
    let auth = STANDARD.encode(&s.credential);
    write!(c, "POST / HTTP/1.1\r\nAuthorization: Basic {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        .expect("send");
    let mut answer = String::new();
    c.read_to_string(&mut answer).expect("answer");
    assert!(answer.starts_with("HTTP/1.1 200") && answer.contains("btc-migration-kit"), "{answer}");
    drop(s);
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn neutral_without_a_log_the_server_writes_no_file_whatever_is_called() {
    let d = dir("readonly");
    let (work, cookies) = (d.join("work"), d.join("cookies"));
    std::fs::create_dir_all(&work).expect("work");
    std::fs::create_dir_all(&cookies).expect("cookies");
    let s = start(&work, &cookies.join("cookie"), "022", &["--listen", "127.0.0.1:0"]);
    let calls = Calls::new();
    let mut answered = 0;
    for method in bmk_api::METHODS {
        let v = rpc(&s, method, &calls.base(method));
        match method {
            // The two methods that need the log say so, and return nothing.
            "log_verify" | "custody_export" => assert_eq!(v["error"]["code"], -32602, "{method}: {v}"),
            _ => assert!(v["result"].is_object(), "{method}: {:.300}", v.to_string()),
        }
        answered += 1;
    }
    assert_eq!(answered, 10);
    // The gate held a plan and PSBTs were written and a transaction finalized: nothing on disk.
    let listed = |p: &Path| -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(p)
            .expect("directory")
            .map(|e| e.expect("entry").file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    };
    assert_eq!(listed(&work), Vec::<String>::new());
    assert_eq!(listed(&cookies), ["cookie"]);
}

#[test]
fn inverse_with_the_cookie_a_request_naming_another_origin_is_answered_without_any_grant_to_read_it() {
    // The cookie is the one barrier: the server reads neither Host nor Origin (a page of another
    // origin, or a name rebound to 127.0.0.1, does not hold the cookie: audit 2, verdict 17). What a
    // browser would need to hand the answer to such a page is never sent.
    let d = dir("origin");
    let s = start(&d, &d.join("cookie"), "022", &["--listen", "127.0.0.1:0"]);
    let body = json!({ "jsonrpc": "2.0", "id": 7, "method": "getinfo" }).to_string();
    let auth = STANDARD.encode(&s.credential);
    for origin in ["https://evil.example", "http://rebound.example:8339", "null"] {
        let host = origin.split("//").last().expect("host");
        let head = format!("Host: {host}\r\nOrigin: {origin}\r\nAuthorization: Basic {auth}\r\n");
        let (answer_head, answer) = exchange(&s.addr, &head, &body);
        assert!(answer_head.starts_with("HTTP/1.1 200"), "{answer_head}");
        assert!(answer.contains("\"id\":7") && answer.contains("btc-migration-kit"), "{answer}");
        let lower = answer_head.to_ascii_lowercase();
        assert!(!lower.contains("access-control-") && !lower.contains("www-authenticate"), "{answer_head}");
        assert!(lower.contains("content-type: application/json"), "{answer_head}");
    }
}

// RED: the audit log the server makes (`local::append`: `OpenOptions::new().create(true)
// .append(true)`, no mode) is readable by every user of the machine under the usual umask, 022,
// while the cookie and the socket are made owner-only whatever the umask. The log names every plan
// checked, the transactions finalized (txid) and the approvers.
// Severity: LOW (another user of the machine reads what the custodian did and when; nothing lets
// them write it). `bmk` and `bmk-custody` make the log the same way.
// Proposed fix: create the log with `.mode(0o600)` (`OpenOptionsExt`) at the three places that
// append to it (bmk-api local.rs, bmk-cli migrate.rs `custody_log`, bmk-custody `append`).
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_the_audit_log_the_server_makes_is_readable_by_its_owner_only() {
    let d = dir("logmode");
    let log = d.join("audit.log");
    let s = start(&d, &d.join("cookie"), "022", &["--listen", "127.0.0.1:0", "--log", &log.display().to_string()]);
    let calls = Calls::new();
    let v = rpc(&s, "custody_check", &calls.base("custody_check"));
    assert_eq!(v["result"]["ok"], true, "{v}");
    assert_eq!(std::fs::read_to_string(&log).expect("log").lines().count(), 1);
    assert_eq!(mode(&d.join("cookie")), 0o600);
    assert_eq!(mode(&log) & 0o077, 0, "the log's mode is {:o}: other users of the machine read it", mode(&log));
}

// RED: a call that panics takes one of the server's 32 connections for good. `dispatch` counts a
// connection down only after `serve` returns (`mine.open.fetch_sub` on the line after it), so a
// thread that unwinds never gives its place back; the lock of the calls is taken over when it is
// poisoned, the count is not. One panic is known today, and it needs no overflow: `log_verify` and
// `custody_export` on a log one line of which has no `event` (bmk-custody log.rs:158, held by
// bmk-custody tests/audit3_custody.rs, `breaking_a_log_line_without_its_event_is_named_not_a_panic`).
// Whoever can write that line into the log (an operator, any process of the same user) makes the
// server answer no one after 32 such calls, the cookie's holder included, until it is started again.
// Severity: MEDIUM (the API of a custodian stops for good from one line of a file).
// Proposed fix, the smallest that holds: count the connection down in the `Drop` of a guard held by
// the thread, and answer -32603 for a call that panicked (`catch_unwind` around `handle`); fix the
// panic itself in `log::verify`.
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_a_call_the_server_could_not_answer_gives_its_connection_back() {
    let d = dir("slots");
    let log = d.join("audit.log");
    let line = format!(
        "{{\"evenement\":{{}},\"policy\":\"{}\",\"prev\":\"{}\",\"seq\":0,\"time\":1}}",
        "01".repeat(32),
        "00".repeat(32)
    );
    std::fs::write(&log, format!("{line}\n")).expect("log");
    let s = start(&d, &d.join("cookie"), "022", &["--listen", "127.0.0.1:0", "--log", &log.display().to_string()]);
    let calls = Calls::new();
    assert_eq!(rpc(&s, "getinfo", &json!({}))["result"]["writes_log"], true);
    let unanswered = (0..40).filter(|_| try_rpc(&s, "log_verify", &calls.base("log_verify")).is_none()).count();
    let after = try_rpc(&s, "getinfo", &json!({}));
    assert!(
        after.is_some(),
        "{unanswered} of 40 calls of log_verify got no answer (the call panics on the log's line {line}); the \
         server then answers no one, its owner's getinfo included"
    );
}

#[test]
fn neutral_a_descriptor_nested_as_deep_as_its_parser_allows_does_not_bring_the_server_down() {
    // The server reads each connection in a thread of the default stack: a descriptor nested 100
    // deep is read, one nested 395 deep (the parser stops at 402) is refused, and the server lives.
    let d = dir("deep");
    let s = start(&d, &d.join("cookie"), "022", &["--listen", "127.0.0.1:0"]);
    let calls = Calls::new();
    let tpub = calls.descriptors[0].split('(').nth(1).and_then(|k| k.split('/').next()).expect("a key").to_string();
    let nested = |depth: usize| {
        let mut m = format!("pk({tpub}/{depth}/*)");
        for i in (1..depth).rev() {
            m = format!("and_v(v:pk({tpub}/{i}/*),{m})");
        }
        format!("wsh({m})")
    };
    for (depth, read) in [(100, true), (395, false)] {
        let descriptor = nested(depth);
        let mut policy: Value = serde_json::from_str(&calls.policy).expect("policy");
        policy["destinations"]["allowed_descriptors"] = json!([descriptor]);
        let v = rpc(&s, "custody_policy", &json!({ "policy": policy.to_string() }));
        assert_eq!(v["result"]["allowed_destinations"].is_array(), read, "{depth}: {:.200}", v.to_string());
        assert_eq!(v["error"]["code"] == -32003, !read, "{depth}: {:.200}", v.to_string());
        let v =
            rpc(&s, "scan", &json!({ "network": "regtest", "descriptors": [descriptor], "facts": calls.c["facts"] }));
        assert_eq!(v["result"]["report"].is_string(), read, "{depth}: {:.200}", v.to_string());
        assert_eq!(rpc(&s, "getinfo", &json!({}))["result"]["name"], "btc-migration-kit");
    }
}

/// Two servers started on one log, each asked to check the plan at the same moment, `rounds`
/// times or until the log no longer verifies: the report of `log_verify`, and the log's text.
fn two_writers(name: &str, rounds: usize) -> (Value, String, usize) {
    let d = dir(name);
    let log = d.join("audit.log");
    let log_arg = log.display().to_string();
    let servers: Vec<Arc<Served>> = (0..2)
        .map(|n| {
            let cookie = d.join(format!("cookie-{n}"));
            Arc::new(start(&d, &cookie, "022", &["--listen", "127.0.0.1:0", "--log", &log_arg]))
        })
        .collect();
    let calls = Arc::new(Calls::new());
    let mut written = 0;
    for _ in 0..rounds {
        let barrier = Arc::new(Barrier::new(2));
        let threads: Vec<_> = servers
            .iter()
            .map(|s| {
                let (s, calls, barrier) = (Arc::clone(s), Arc::clone(&calls), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    rpc(&s, "custody_check", &calls.base("custody_check"))
                })
            })
            .collect();
        for t in threads {
            let v = t.join().expect("thread");
            assert_eq!(v["result"]["ok"], true, "{v}");
            written += 1;
        }
        let report = rpc(&servers[0], "log_verify", &calls.base("log_verify"));
        if report["result"]["ok"] != true {
            return (report, std::fs::read_to_string(&log).expect("log"), written);
        }
    }
    let report = rpc(&servers[0], "log_verify", &calls.base("log_verify"));
    (report, std::fs::read_to_string(&log).expect("log"), written)
}

// RED: every writer of the audit log reads it, computes the next line from its last one, and
// appends, with nothing that keeps another writer out between the read and the append
// (`bmk_api::local::append`, `bmk`'s `custody_log`, `bmk-custody`'s `append`; the server's own lock
// holds its own calls only). Two programs that log at the same moment (two servers here; a server
// and the command line, or the window and either, as well) both chain to the same line: the log
// then holds two lines of one sequence number and `log_verify` refuses it from there on. Each call
// answered `ok` and returned its result: no writer saw anything.
// Severity: MEDIUM (the custodian's record stops verifying without anyone acting against it, and
// what comes after the break is no longer checked; no export is made from it: see the next test).
// Proposed fix, the smallest that holds: take an exclusive lock on the log file (`File::lock`,
// std since Rust 1.89, no unsafe; the workspace asks for 1.92) around the read and the append, in
// the three writers.
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_two_servers_that_write_one_log_leave_a_chain_that_verifies() {
    let (report, log, written) = two_writers("twowriters", 60);
    let seqs: Vec<u64> =
        log.lines().map(|l| serde_json::from_str::<Value>(l).expect("line")["seq"].as_u64().expect("seq")).collect();
    assert_eq!(seqs.len(), written, "every check answered ok wrote its line");
    assert!(
        report["result"]["ok"] == true,
        "after {written} checks answered ok by two servers on one log, log_verify says: {} (sequence numbers \
         written: {seqs:?})",
        report["result"]["problems"]
    );
}

// RED, the consequence of the test above (same cause, same fix): once two writers broke the chain,
// what the kit appends next chains to the last line and does not mend it, and `custody_export`
// refuses the log for good. The custodian is left to rewrite the log by hand, which is what the
// chain exists to show.
// Severity: MEDIUM (with the test above). Published vectors and API: unchanged.
#[test]
fn derived_a_log_two_writers_shared_still_gives_an_export() {
    let (report, log, _) = two_writers("twowriters-export", 60);
    let d = dir("twowriters-export-after");
    let path = d.join("audit.log");
    std::fs::write(&path, &log).expect("log");
    let calls = Calls::new();
    // One more check, by one writer alone, a moment later, then the export of the plan.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs() + 1;
    let check = bmk_api::local::call("custody_check", &calls.base("custody_check"), Some(&path), now);
    assert!(check.is_ok(), "{check:?}");
    let export = bmk_api::local::call("custody_export", &calls.base("custody_export"), Some(&path), now);
    assert!(
        export.is_ok(),
        "log_verify said {}; then the export: {:?}",
        report["result"]["problems"],
        export.err().map(|e| e.message)
    );
}

/// A small generator of the tests' arbitrary inputs (xorshift64*): the same on every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const PIECES: [&str; 18] = [
    "18446744073709551615",
    "18446744073709551616",
    "9223372036854775808",
    "2100000000000001",
    "4294967296",
    "-1",
    "1e400",
    "0.0001",
    "null",
    "[]",
    "{}",
    "\"\"",
    "ffffffff",
    "00",
    "é",
    "[[[[[[[[[[[[[[[[",
    "\\u0000",
    "\"digest\":",
];

/// `bytes` with a few of them changed, removed, repeated or replaced by a piece parsers trip on.
fn mutated_bytes(bytes: &[u8], r: &mut Random) -> Vec<u8> {
    let mut b = bytes.to_vec();
    for _ in 0..1 + r.below(3) {
        if b.is_empty() {
            break;
        }
        let at = r.below(b.len());
        match r.below(6) {
            0 => b[at] = r.next() as u8,
            1 => b[at] ^= 1 << r.below(8),
            2 => {
                b.remove(at);
            }
            3 => {
                let end = (at + 1 + r.below(64)).min(b.len());
                let piece = b[at..end].to_vec();
                b.splice(at..at, piece);
            }
            4 => {
                let end = (at + r.below(12)).min(b.len());
                b.splice(at..end, PIECES[r.below(PIECES.len())].bytes());
            }
            _ => b.truncate(at),
        }
    }
    b
}

/// A text parameter changed as the format it holds allows: its characters, or, for base64 and hex,
/// the bytes under them (so that the change reaches the reader behind the decoding).
fn mutated_text(text: &str, r: &mut Random) -> String {
    let compact: String = text.split_whitespace().collect();
    match r.below(3) {
        0 => {
            if let Ok(bytes) = STANDARD.decode(&compact) {
                return STANDARD.encode(mutated_bytes(&bytes, r));
            }
        }
        1 => {
            if let Ok(bytes) = <Vec<u8> as bitcoin::hex::FromHex>::from_hex(&compact) {
                return mutated_bytes(&bytes, r).to_lower_hex_string();
            }
        }
        _ => {}
    }
    String::from_utf8_lossy(&mutated_bytes(text.as_bytes(), r)).into_owned()
}

/// A plan, a report or an export whose content was changed and whose digest was made again: what
/// anyone who writes the file can do, and what takes a change past the digest's check.
fn redigested(text: &str, r: &mut Random) -> Option<String> {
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
    let mut v: Value = serde_json::from_str(&mutated_text(text, r)).ok()?;
    let o = v.as_object_mut()?;
    o.remove("digest")?;
    let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&v).as_bytes()).to_string();
    v["digest"] = json!(digest);
    Some(v.to_string())
}

#[test]
fn neutral_request_bodies_of_arbitrary_json_are_answered_never_a_panic() {
    let calls = Calls::new();
    let mut r = Random(0x00a3_d1c0_de00_0002);
    let server = bmk_api::Server { writes_log: true, log_text: Some(String::new()), now: 1_797_240_600 };
    let (mut results, mut errors) = (0u32, 0u32);
    for round in 0..1_500 {
        let method = bmk_api::METHODS[r.below(bmk_api::METHODS.len())];
        let mut params = calls.base(method);
        // `psbt` reads the previous transactions from the facts too, or from them alone.
        if method == "psbt" && r.below(2) == 0 {
            params["facts"] = json!(calls.facts_with_transactions());
            if r.below(2) == 0 {
                params.as_object_mut().expect("params").remove("prev_txs");
            }
        }
        let names: Vec<String> = params.as_object().expect("params").keys().cloned().collect();
        let mut changed = String::from("the body");
        let body = if names.is_empty() || r.below(5) == 0 {
            // The whole body as bytes: the envelope's reader.
            let body = json!({ "jsonrpc": "2.0", "id": round, "method": method, "params": params }).to_string();
            mutated_bytes(body.as_bytes(), &mut r)
        } else {
            // One parameter, through the format it holds.
            let name = &names[r.below(names.len())];
            changed = name.clone();
            params[name] = match &params[name] {
                Value::String(s)
                    if matches!(name.as_str(), "plan" | "report" | "before" | "after") && r.below(2) == 0 =>
                {
                    json!(redigested(s, &mut r).unwrap_or_else(|| mutated_text(s, &mut r)))
                }
                Value::String(s) => json!(mutated_text(s, &mut r)),
                Value::Array(a) => Value::Array(
                    a.iter().map(|x| x.as_str().map_or(x.clone(), |s| json!(mutated_text(s, &mut r)))).collect(),
                ),
                _ => serde_json::from_str(PIECES[r.below(PIECES.len())]).unwrap_or(Value::Null),
            };
            json!({ "jsonrpc": "2.0", "id": round, "method": method, "params": params }).to_string().into_bytes()
        };
        let outcome = std::panic::catch_unwind(|| {
            bmk_api::handle(&body, |method, params| bmk_api::call(method, params, &server).result)
        });
        match outcome {
            Ok(v) if v["result"].is_null() => errors += 1,
            Ok(_) => results += 1,
            Err(_) => panic!(
                "round {round}: {method} panics when {changed} is changed: {:.600}",
                String::from_utf8_lossy(&body)
            ),
        }
    }
    // The generator reaches both sides: calls still answered, and calls refused.
    assert!(results > 20 && errors > 500, "{results} results, {errors} errors");
}
