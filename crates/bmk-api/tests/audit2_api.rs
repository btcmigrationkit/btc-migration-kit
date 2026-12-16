//! Security audit of 2026-12-13 (second): the local API's server as a client without the cookie, a
//! browser page or a slow connection sees it, and what any of its answers repeats of a secret.
//! Five test classes.
//!
//! Three defects of 0.1.1, RED then fixed (bmk-api):
//! - the server read a whole body, up to 300 MiB, before it looked at the cookie: any user of the
//!   machine, 32 connections at once, made it hold 9.6 GiB;
//! - its timeout was per read, not per request: a connection that sends a byte now and then was
//!   kept far beyond the 60 seconds THREAT-MODEL.md gives it, and 32 of them closed the API;
//! - the cookie was compared with `!=`, in a time that depends on where the strings differ.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use serde_json::{json, Value};

#[cfg(unix)]
mod socket_dir;

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("api-audit2-{name}-{}", std::process::id()));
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

fn start(d: &Path, transport: &[&str]) -> Served {
    let cookie = d.join("cookie");
    let mut child = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(transport)
        .args(["--cookie-file", &cookie.display().to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start bmk-api");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("listening line");
    let addr = line.trim().strip_prefix("listening on ").expect("listening on ...").to_string();
    let credential = std::fs::read_to_string(&cookie).expect("cookie").trim().to_string();
    Served { child, addr, credential }
}

fn basic(credential: &str) -> String {
    format!("Basic {}", STANDARD.encode(credential))
}

fn getinfo() -> String {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "getinfo", "params": {} }).to_string()
}

fn request(body: &str, authorization: Option<&str>) -> Vec<u8> {
    let auth = authorization.map(|a| format!("Authorization: {a}\r\n")).unwrap_or_default();
    format!("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// Sends `bytes` and reads the whole answer, waiting at most `wait`: its head and body, or None.
fn exchange_on(mut c: impl Read + Write, bytes: &[u8]) -> Option<(String, Vec<u8>)> {
    c.write_all(bytes).ok()?;
    let mut out = Vec::new();
    c.read_to_end(&mut out).ok()?;
    let split = out.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((String::from_utf8_lossy(&out[..split]).to_string(), out[split + 4..].to_vec()))
}

fn exchange(addr: &str, bytes: &[u8], wait: Duration) -> Option<(String, Vec<u8>)> {
    let c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(wait)).expect("timeout");
    exchange_on(c, bytes)
}

fn status(head: &str) -> u16 {
    head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).expect("a status")
}

#[test]
fn breaking_a_client_without_the_cookie_is_refused_before_its_body_is_read() {
    let d = dir("body");
    let s = start(&d, &["--listen", "127.0.0.1:0"]);
    // 200 MiB announced, nothing sent: on 0.1.1 the server made room for the body and waited for it
    // (60 seconds) before it looked at the cookie.
    let head = "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 209715200\r\n\r\n";
    let t = Instant::now();
    let answer = exchange(&s.addr, head.as_bytes(), Duration::from_secs(5));
    let waited = t.elapsed();
    let (head, _) = answer.unwrap_or_else(|| panic!("no answer in {waited:?}: the body is read before the cookie"));
    assert_eq!(status(&head), 401, "{head}");
    // A wrong cookie with a small body gets its 401 too, the body read and dropped.
    let wrong = format!("{}0", &s.credential[..s.credential.len() - 1]);
    let wrong = if wrong == s.credential { format!("{}1", &s.credential[..s.credential.len() - 1]) } else { wrong };
    let (head, _) =
        exchange(&s.addr, &request(&getinfo(), Some(&basic(&wrong))), Duration::from_secs(5)).expect("an answer");
    assert_eq!(status(&head), 401);
}

#[test]
fn breaking_a_connection_that_sends_slowly_is_closed_sixty_seconds_after_it_opened() {
    let d = dir("slow");
    let s = start(&d, &["--listen", "127.0.0.1:0"]);
    let mut c = TcpStream::connect(&s.addr).expect("connect");
    let mut writer = c.try_clone().expect("clone");
    let opened = Instant::now();
    // A byte every three seconds, each read well within the 60 seconds: on 0.1.1 each byte gave the
    // connection another 60 seconds, and its 16 KiB of headers would have held it for 13 hours.
    let feeder = std::thread::spawn(move || {
        let _ = writer.write_all(b"POST / HTTP/1.1\r\nX-Slow: ");
        while opened.elapsed() < Duration::from_secs(80) {
            std::thread::sleep(Duration::from_secs(3));
            if writer.write_all(b"a").is_err() {
                break;
            }
        }
    });
    c.set_read_timeout(Some(Duration::from_secs(85))).expect("timeout");
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    let closed = opened.elapsed();
    drop(c);
    let _ = feeder.join();
    assert!(
        closed >= Duration::from_secs(55) && closed <= Duration::from_secs(70),
        "the slow connection was closed after {closed:?}, not about 60 seconds after it opened"
    );
}

#[test]
fn passing_the_cookie_opens_the_api_and_any_other_header_does_not() {
    let credential = "__cookie__:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let good = basic(credential);
    assert!(bmk_api::authorized(Some(&good), credential));
    // The scheme is read in any case (RFC 7617, BMK-CUST-20 of the external audit of 2026-12-16).
    for scheme_in_another_case in [good.replace("Basic", "basic"), good.replace("Basic", "BASIC")] {
        assert!(bmk_api::authorized(Some(&scheme_in_another_case), credential), "{scheme_in_another_case}");
    }
    let mut first = good.clone().into_bytes();
    first[6] ^= 0x01;
    let mut last = good.clone().into_bytes();
    *last.last_mut().expect("a byte") ^= 0x01;
    for refused in [
        None,
        Some(String::new()),
        Some(String::from_utf8(first).expect("text")),
        Some(String::from_utf8(last).expect("text")),
        Some(format!("{good}=")),
        Some(good.replace("Basic ", "Basic")),
        Some(good.replace("Basic", "Basics")),
        Some(good.replace("Basic", "Bearer")),
        Some(format!("Basic {}", STANDARD.encode("__cookie__:00"))),
    ] {
        assert!(!bmk_api::authorized(refused.as_deref(), credential), "{refused:?}");
    }
    // Through the server: the cookie gets 200.
    let d = dir("cookie");
    let s = start(&d, &["--listen", "127.0.0.1:0"]);
    let (head, body) =
        exchange(&s.addr, &request(&getinfo(), Some(&basic(&s.credential))), Duration::from_secs(10)).expect("answer");
    assert_eq!(status(&head), 200);
    assert_eq!(serde_json::from_slice::<Value>(&body).expect("json")["result"]["name"], "btc-migration-kit");
}

/// The server's source compares the header only through `bmk_api::authorized`, whose comparison
/// reads every byte (no early exit): RED on 0.1.1, where `serve` compared with `!=`.
#[test]
fn derived_the_cookie_is_compared_in_time_that_does_not_depend_on_where_it_differs() {
    let server = include_str!("../src/bin/bmk-api.rs");
    assert!(
        !server.contains("!= Some(expected") && !server.contains("== Some(expected"),
        "the server compares the authorization header with == or !="
    );
    assert!(server.contains("authorized(headers.get(\"authorization\")"), "the server does not call authorized");
    let lib = include_str!("../src/lib.rs");
    let body = lib.split("pub fn authorized(").nth(1).expect("authorized").split("\n}\n").next().expect("its body");
    assert!(
        body.contains(
            ".fold(0u8, |differing_bits, (given_byte, expected_byte)| differing_bits | (given_byte ^ expected_byte))"
        ),
        "authorized does not fold over every byte"
    );
    assert!(!body.contains("given == expected") && !body.contains("== expected"), "authorized compares with ==");
}

#[test]
fn neutral_a_page_of_another_origin_or_a_rebound_name_gets_nothing_without_the_cookie() {
    let d = dir("browser");
    let s = start(&d, &["--listen", "127.0.0.1:0"]);
    let body = getinfo();
    // A form or fetch() a page may send without a preflight: text/plain, its origin named; then the
    // name of a DNS rebinding attack in Host; then a preflight.
    let simple = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let rebound = format!("POST / HTTP/1.1\r\nHost: evil.example:8339\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let preflight = "OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: authorization\r\n\r\n";
    for (bytes, expected) in [(simple.as_bytes(), 401), (rebound.as_bytes(), 401), (preflight.as_bytes(), 405)] {
        let (head, out) = exchange(&s.addr, bytes, Duration::from_secs(10)).expect("an answer");
        assert_eq!(status(&head), expected, "{head}");
        assert!(!head.to_ascii_lowercase().contains("access-control-"), "a CORS header: {head}");
        assert!(out.is_empty(), "a body without the cookie: {}", String::from_utf8_lossy(&out));
    }
}

#[cfg(unix)]
#[test]
fn inverse_through_the_unix_socket_a_client_without_the_cookie_is_refused_before_its_body_too() {
    let d = dir("socket");
    let sd = socket_dir::SocketDir::new("a2");
    let path = sd.socket();
    let s = start(&d, &["--socket", &path.display().to_string()]);
    let c = std::os::unix::net::UnixStream::connect(&path).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let head = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 209715200\r\n\r\n";
    let (head, _) = exchange_on(c, head.as_bytes()).expect("an answer within 5 seconds");
    assert_eq!(status(&head), 401);
    let c = std::os::unix::net::UnixStream::connect(&path).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let (head, _) = exchange_on(c, &request(&getinfo(), Some(&basic(&s.credential)))).expect("an answer");
    assert_eq!(status(&head), 200);
}

// ---- What an answer repeats of a secret, every text parameter of every method. ----

fn vectors() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON")
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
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

/// A plan whose context member `field` is `value`, its digest made again: what an operator who
/// rewrites a plan gives the custodian's check.
fn plan_with(plan_text: &str, field: &str, value: &str) -> String {
    let mut v: Value = serde_json::from_str(plan_text).expect("plan");
    v["context"][field] = json!(value);
    v.as_object_mut().expect("object").remove("digest");
    let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&v).as_bytes()).to_string();
    v["digest"] = json!(digest);
    serde_json::to_string_pretty(&v).expect("plan")
}

fn custody_texts(c: &Value, allowed: &str) -> (String, String) {
    let sk = |i: u8| SecretKey::from_slice(&[i; 32]).expect("key");
    let key = |i: u8| {
        Keypair::from_secret_key(&Secp256k1::new(), &sk(i)).x_only_public_key().0.serialize().to_lower_hex_string()
    };
    let policy = serde_json::to_string_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": 10,
                    "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [allowed] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "A", "key": key(11) }] },
    }))
    .expect("policy");
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let digest = bmk_custody::engine::plan_digest(&plan).expect("digest");
    let lines = [
        Approval::sign(Subject::Policy(bmk_custody::sha256(policy.as_bytes())), &sk(11)).to_line(),
        Approval::sign(Subject::Plan(digest), &sk(11)).to_line(),
    ];
    (policy, lines.join("\n") + "\n")
}

/// The secrets a person may paste by mistake, and what of each must never come back.
fn secrets() -> Vec<(String, String)> {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    // Keys of fixed seeds, made here so that this file carries no private key text.
    let xprv = bitcoin::bip32::Xpriv::new_master(bitcoin::NetworkKind::Test, &[7; 32]).expect("master").to_string();
    let wif =
        bitcoin::PrivateKey::new(SecretKey::from_slice(&[9; 32]).expect("key"), bitcoin::NetworkKind::Test).to_wif();
    vec![
        (phrase.to_string(), "abandon abandon".to_string()),
        (xprv.clone(), xprv[4..40].to_string()),
        (wif.clone(), wif[2..40].to_string()),
    ]
}

/// A valid call of each method, from the vectors' first case, which the tests spoil one parameter
/// at a time.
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
        let (policy, approvals) = custody_texts(&c, &destination);
        let plan = c["plan"]["text"].as_str().expect("plan").to_string();
        let prev_txs: String = texts(&c["prev_txs"]).iter().map(|t| format!("{t}\n")).collect();
        let mut descriptors = texts(&c["descriptors"]);
        descriptors.push(destination.clone());
        Calls { c, destination, policy, approvals, plan, prev_txs, descriptors }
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
fn derived_no_answer_of_any_method_repeats_a_secret_given_in_any_text_parameter() {
    let schema: Value = serde_json::from_str(include_str!("../../../schema/bmk-api-1.json")).expect("schema");
    let calls_ = Calls::new();
    let base = |method: &str| calls_.base(method);
    let (c, plan, policy, approvals) = (&calls_.c, &calls_.plan, &calls_.policy, &calls_.approvals);
    let server = bmk_api::Server { writes_log: true, log_text: Some(String::new()), now: 1_797_000_000 };
    let mut calls = 0;
    let mut leaks = Vec::new();
    for (secret, mark) in secrets() {
        // Where a person would paste it: alone, in a descriptor, in a line of a list.
        let forms = [secret.clone(), format!("wpkh({secret}/0/*)"), format!("{secret}\n")];
        for m in schema["methods"].as_array().expect("methods") {
            let method = m["name"].as_str().expect("name");
            for p in m["params"].as_array().into_iter().flatten() {
                let name = p["name"].as_str().expect("name");
                let ty = p["schema"]["type"].as_str().unwrap_or_default();
                for form in &forms {
                    let mut params = base(method);
                    params[name] = match ty {
                        "string" => json!(form),
                        "array" => json!([form]),
                        _ => continue,
                    };
                    let a = bmk_api::call(method, &params, &server);
                    let text = match &a.result {
                        Ok(v) => v.to_string(),
                        Err(e) => e.message.clone(),
                    };
                    let logged = format!("{:?}", a.log_event.as_ref().map(|(_, e)| e));
                    calls += 1;
                    if text.contains(&mark) || logged.contains(&mark) {
                        leaks.push(format!("{method}.{name} = {form:.20}...: {text:.200}"));
                    }
                }
            }
        }
        // Deeper: a plan rewritten with the secret as its destination or its network (its digest
        // made again), and a policy that allows it, held by the custodian's check.
        let (spoiled_policy, spoiled_approvals) = custody_texts(c, &forms[1]);
        for (spoiled_plan, (policy, approvals)) in [
            plan_with(plan, "destination", &forms[1]),
            plan_with(plan, "destination", &secret),
            plan_with(plan, "network", &secret),
        ]
        .into_iter()
        .flat_map(|p| [(p.clone(), (policy, approvals)), (p, (&spoiled_policy, &spoiled_approvals))])
        {
            for method in ["custody_check", "psbt", "finalize", "custody_export"] {
                let mut params = base(method);
                params["plan"] = json!(spoiled_plan);
                params["policy"] = json!(policy);
                if method != "custody_export" {
                    params["approvals"] = json!(approvals);
                }
                let a = bmk_api::call(method, &params, &server);
                let text = match &a.result {
                    Ok(v) => v.to_string(),
                    Err(e) => e.message.clone(),
                };
                calls += 1;
                if text.contains(&mark) {
                    leaks.push(format!("{method} with a plan whose destination holds it: {text:.300}"));
                }
            }
        }
    }
    assert!(calls > 200, "{calls} calls");
    assert!(leaks.is_empty(), "answers that repeat a secret:\n{}", leaks.join("\n"));
}

/// On 0.1.1 `custody_check` (and `bmk-custody check --at`) logged a check made at a time the
/// caller chose as one made at the time of its line: a check outside the policy's hours could be
/// logged as passed. Was RED (bmk-api, bmk-custody), fixed: the event names the time it was checked
/// at. The gates of `psbt` and `finalize` always check at the server's own time.
#[test]
fn breaking_a_check_at_a_time_the_caller_chose_says_so_in_the_log() {
    let c =
        vectors()["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case").clone();
    let (policy, approvals) = custody_texts(&c, c["destination"].as_str().expect("destination"));
    let plan = c["plan"]["text"].as_str().expect("plan");
    let server = bmk_api::Server { writes_log: true, log_text: Some(String::new()), now: 1_797_000_000 };
    let event = |params: Value| {
        let a = bmk_api::call("custody_check", &params, &server);
        assert!(a.result.is_ok(), "{:?}", a.result);
        a.log_event.expect("an event").1[0].clone()
    };
    let chosen = event(json!({ "policy": policy, "approvals": approvals, "plan": plan, "at": 1_700_000_000u64 }));
    assert_eq!(chosen["at"], 1_700_000_000u64, "{chosen}");
    // At the server's own time, the event is as before.
    let own = event(json!({ "policy": policy, "approvals": approvals, "plan": plan }));
    assert!(own.get("at").is_none(), "{own}");
    assert_eq!(own["kind"], "plan-checked");
}

/// THREAT-MODEL.md: "A policy lists its own approvers, so their signatures prove only that whoever
/// wrote it agreed [...] the log records the digest in force at each entry, and log-verify lists
/// every change." An operator who writes a policy naming only themselves passes the gate with it;
/// the audit log is what shows the change. A limit of the design, held here as the documents state it.
#[test]
fn inverse_a_policy_its_operator_writes_and_signs_alone_passes_the_gate_and_the_log_names_the_change() {
    let c =
        vectors()["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case").clone();
    let destination = c["destination"].as_str().expect("destination");
    let plan = c["plan"]["text"].as_str().expect("plan");
    let prev_txs: String = texts(&c["prev_txs"]).iter().map(|t| format!("{t}\n")).collect();
    let d = dir("own-policy");
    let log = d.join("audit.log");
    // The custodian's policy, approver 11, and then the operator's own, approver 12 alone.
    let (custodian, custodian_approvals) = custody_texts(&c, destination);
    let operator = custodian.replace(
        &Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[11; 32]).expect("key"))
            .x_only_public_key()
            .0
            .serialize()
            .to_lower_hex_string(),
        &Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[12; 32]).expect("key"))
            .x_only_public_key()
            .0
            .serialize()
            .to_lower_hex_string(),
    );
    assert_ne!(operator, custodian);
    let digest = bmk_custody::engine::plan_digest(&serde_json::from_str(plan).expect("plan")).expect("digest");
    let sk12 = SecretKey::from_slice(&[12; 32]).expect("key");
    let operator_approvals = [
        Approval::sign(Subject::Policy(bmk_custody::sha256(operator.as_bytes())), &sk12).to_line(),
        Approval::sign(Subject::Plan(digest), &sk12).to_line(),
    ]
    .join("\n");
    let now = 1_797_000_000;
    let call = |method: &str, params: Value| bmk_api::local::call(method, &params, Some(&log), now);
    call("custody_check", json!({ "policy": custodian, "approvals": custodian_approvals, "plan": plan }))
        .expect("checked");
    let w = call(
        "psbt",
        json!({ "plan": plan, "prev_txs": prev_txs, "signer": "bitcoin-core", "policy": operator, "approvals": operator_approvals }),
    )
    .expect("the operator's own policy passes the gate");
    assert_eq!(w["psbts"][0]["base64"], c["psbts"][0]["base64"]);
    let v = call("log_verify", json!({ "policy": operator })).expect("verified");
    assert_eq!(v["ok"], true, "{v}");
    let changes: Vec<&str> =
        v["policies"].as_array().expect("policies").iter().filter_map(|p| p["digest"].as_str()).collect();
    assert_eq!(
        changes,
        [
            bmk_custody::sha256(custodian.as_bytes()).to_lower_hex_string(),
            bmk_custody::sha256(operator.as_bytes()).to_lower_hex_string()
        ],
        "the log names the policy in force at each entry, and the change"
    );
}

/// The API takes texts, never paths: a path given where a text is expected is read as that text,
/// and no answer holds a byte of the file it names. The one file the server touches is its log.
#[test]
fn neutral_a_path_given_where_a_text_is_expected_is_read_as_text_never_as_a_file() {
    let schema: Value = serde_json::from_str(include_str!("../../../schema/bmk-api-1.json")).expect("schema");
    let d = dir("paths");
    let target = d.join("wallet.txt");
    std::fs::write(&target, "FILE-CONTENT-THE-API-MUST-NOT-READ\n").expect("write");
    let server = bmk_api::Server { writes_log: true, log_text: Some(String::new()), now: 1_797_000_000 };
    let valid = Calls::new();
    let mut calls = 0;
    for path in
        [target.display().to_string(), format!("file://{}", target.display()), "../../../../etc/passwd".to_string()]
    {
        for m in schema["methods"].as_array().expect("methods") {
            let method = m["name"].as_str().expect("name");
            for p in m["params"].as_array().into_iter().flatten() {
                let name = p["name"].as_str().expect("name");
                let mut params = valid.base(method);
                params[name] = match p["schema"]["type"].as_str() {
                    Some("string") => json!(path),
                    Some("array") => json!([path]),
                    _ => continue,
                };
                let a = bmk_api::call(method, &params, &server);
                let text = format!("{:?}", a.result);
                calls += 1;
                assert!(!text.contains("FILE-CONTENT") && !text.contains("root:"), "{method}: {text:.300}");
            }
        }
    }
    assert!(calls > 60, "{calls}");
}
