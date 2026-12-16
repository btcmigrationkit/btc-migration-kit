//! External audit of 2026-12-16, custodian part (BMK-CUST), the findings of `bmk-api`: the report
//! is `locker-audit-notes/audit-externe-kit-2026-12-16/sections/CUST.md`.
//!
//!   BMK-CUST-04  a second server started on the address or the socket of a running one wrote a new
//!                cookie before it failed to bind: the running server's clients were locked out
//!   BMK-CUST-09  `docs/API.md` said a server started with `--log` appends the PSBTs written: only a
//!                call that gives a policy was gated and logged; since BMK-CUST-11 such a server
//!                refuses `psbt` without a policy (test below, tests/extaudit_fix_api.rs)
//!   BMK-CUST-05  the TCP listener read neither `Origin` nor `Host`: a request a browser sends for a
//!                page (another origin, or a name rebound to 127.0.0.1) was answered when it carried
//!                the cookie (cached basic credentials of the address, for one)
//!
//!   PASSING   the first server keeps its cookie and answers with it; the Host curl sends, the
//!             loopback names and a request without Host are answered
//!   BREAKING  the second server exits 5 and leaves the cookie file as it was; with the cookie, a
//!             request naming an origin, or a Host that is no loopback name, is refused with 403
//!   NEUTRAL   without the cookie, the answer is still 401, whatever Origin and Host say
//!   INVERSE   over the Unix socket, which no browser reaches, any Host is answered, and an Origin is
//!             still refused; the second server on the socket leaves the cookie too
//!   DERIVED   a refusal for its origin or its host carries no body and no CORS header, and the client
//!             reads it whole (no reset); the local API refuses a log whose last line lost its line
//!             break with the words of the command

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use serde_json::json;

mod socket_dir;

fn work_dir(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("api-ext-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("work directory");
    path
}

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

fn shown(path: &Path) -> String {
    path.display().to_string()
}

/// Starts `bmk-api` with `transport` and the cookie file `cookie`; waits for its listening line.
fn start(transport: &[&str], cookie: &Path) -> Served {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(transport)
        .args(["--cookie-file", &shown(cookie)])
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

fn getinfo() -> String {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "getinfo" }).to_string()
}

fn basic(credential: &str) -> String {
    format!("Authorization: Basic {}\r\n", STANDARD.encode(credential))
}

/// A request for `getinfo` with the header lines `head_lines`.
fn request(head_lines: &str) -> Vec<u8> {
    let body = getinfo();
    format!("POST / HTTP/1.1\r\n{head_lines}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// The status, the head and the body of the answer to `bytes`, read whole.
fn exchange_on(mut connection: impl Read + Write, bytes: &[u8]) -> (u16, String, String) {
    connection.write_all(bytes).expect("send");
    let mut answer = Vec::new();
    connection.read_to_end(&mut answer).expect("the answer, read whole");
    let text = String::from_utf8_lossy(&answer).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("a head and a body");
    let status = head.split_whitespace().nth(1).and_then(|code| code.parse().ok()).expect("a status");
    (status, head.to_string(), body.to_string())
}

fn exchange(address: &str, bytes: &[u8]) -> (u16, String, String) {
    let connection = TcpStream::connect(address).expect("connect");
    connection.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    exchange_on(connection, bytes)
}

fn port_of(address: &str) -> &str {
    address.rsplit(':').next().expect("port")
}

// ---- BMK-CUST-04: a second server and the cookie of the first ----

#[test]
fn breaking_a_second_server_that_cannot_bind_the_address_leaves_the_first_one_s_cookie() {
    let directory = work_dir("second-tcp");
    let cookie = directory.join("api.cookie");
    let first = start(&["--listen", "127.0.0.1:0"], &cookie);
    let second = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(["--listen", &first.address, "--cookie-file", &shown(&cookie)])
        .output()
        .expect("second bmk-api");
    assert_eq!(second.status.code(), Some(5), "{}", String::from_utf8_lossy(&second.stderr));
    let cookie_now = std::fs::read_to_string(&cookie).expect("cookie").trim().to_string();
    assert_eq!(cookie_now, first.credential, "the second server replaced the running one's cookie");
    let (status, _, body) = exchange(&first.address, &request(&basic(&cookie_now)));
    assert_eq!(status, 200, "{body}");
}

#[test]
fn inverse_a_second_server_on_the_socket_of_a_running_one_leaves_its_cookie_too() {
    let directory = work_dir("second-socket");
    let socket = socket_dir::SocketDir::new("ext4");
    let cookie = directory.join("api.cookie");
    let socket_path = shown(&socket.socket());
    let first = start(&["--socket", &socket_path], &cookie);
    let second = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(["--socket", &socket_path, "--cookie-file", &shown(&cookie)])
        .output()
        .expect("second bmk-api");
    assert_eq!(second.status.code(), Some(5), "{}", String::from_utf8_lossy(&second.stderr));
    assert_eq!(std::fs::read_to_string(&cookie).expect("cookie").trim(), first.credential);
    let connection = std::os::unix::net::UnixStream::connect(&socket_path).expect("connect");
    let (status, _, _) = exchange_on(connection, &request(&basic(&first.credential)));
    assert_eq!(status, 200);
}

// ---- BMK-CUST-05: Origin and Host ----

#[test]
fn breaking_with_the_cookie_a_request_naming_an_origin_is_refused() {
    let directory = work_dir("origin");
    let served = start(&["--listen", "127.0.0.1:0"], &directory.join("api.cookie"));
    let host = format!("Host: {}\r\n", served.address);
    for origin in ["https://evil.example", "http://127.0.0.1:1", "null", &format!("http://{}", served.address)] {
        let head = format!("{host}Origin: {origin}\r\n{}", basic(&served.credential));
        let (status, answer_head, body) = exchange(&served.address, &request(&head));
        assert_eq!(status, 403, "{origin}: {answer_head}");
        assert!(body.is_empty(), "{origin}: {body}");
    }
}

#[test]
fn breaking_with_the_cookie_a_host_that_is_no_loopback_name_is_refused() {
    let directory = work_dir("host");
    let served = start(&["--listen", "127.0.0.1:0"], &directory.join("api.cookie"));
    let port = port_of(&served.address);
    let hosts = [
        format!("evil.example:{port}"),
        format!("127.0.0.1.evil.example:{port}"),
        format!("localhost.evil.example:{port}"),
        "x".to_string(),
        format!("10.0.0.1:{port}"),
        String::new(),
    ];
    for host in hosts {
        let head = format!("Host: {host}\r\n{}", basic(&served.credential));
        let (status, answer_head, _) = exchange(&served.address, &request(&head));
        assert_eq!(status, 403, "Host {host:?}: {answer_head}");
    }
}

#[test]
fn passing_the_host_curl_sends_the_loopback_names_and_no_host_are_answered() {
    let directory = work_dir("host-ok");
    let served = start(&["--listen", "127.0.0.1:0"], &directory.join("api.cookie"));
    let port = port_of(&served.address);
    let hosts = [
        Some(served.address.clone()),
        Some(format!("localhost:{port}")),
        Some(format!("LocalHost:{port}")),
        Some("127.0.0.1".to_string()),
        Some(format!("[::1]:{port}")),
        None,
    ];
    for host in hosts {
        let host_line = host.as_ref().map(|h| format!("Host: {h}\r\n")).unwrap_or_default();
        let head = format!("{host_line}{}", basic(&served.credential));
        let (status, _, body) = exchange(&served.address, &request(&head));
        assert_eq!(status, 200, "Host {host:?}");
        assert!(body.contains("btc-migration-kit"), "{body}");
    }
}

#[test]
fn neutral_without_the_cookie_the_answer_is_401_whatever_origin_and_host_say() {
    let directory = work_dir("no-cookie");
    let served = start(&["--listen", "127.0.0.1:0"], &directory.join("api.cookie"));
    for head in ["Host: evil.example\r\nOrigin: https://evil.example\r\n", "Host: 127.0.0.1\r\n", ""] {
        let (status, _, body) = exchange(&served.address, &request(head));
        assert_eq!(status, 401, "{head:?}");
        assert!(body.is_empty());
    }
}

#[test]
fn inverse_over_the_unix_socket_any_host_is_answered_and_an_origin_still_refused() {
    let directory = work_dir("socket-host");
    let socket = socket_dir::SocketDir::new("ext5");
    let socket_path = shown(&socket.socket());
    let served = start(&["--socket", &socket_path], &directory.join("api.cookie"));
    for host in ["x", "localhost", "evil.example"] {
        let connection = std::os::unix::net::UnixStream::connect(&socket_path).expect("connect");
        let head = format!("Host: {host}\r\n{}", basic(&served.credential));
        let (status, _, _) = exchange_on(connection, &request(&head));
        assert_eq!(status, 200, "Host {host}");
    }
    let connection = std::os::unix::net::UnixStream::connect(&socket_path).expect("connect");
    let head = format!("Host: localhost\r\nOrigin: https://evil.example\r\n{}", basic(&served.credential));
    let (status, _, _) = exchange_on(connection, &request(&head));
    assert_eq!(status, 403);
}

#[test]
fn derived_a_refusal_for_its_origin_or_host_has_no_body_no_cors_header_and_is_read_whole() {
    let directory = work_dir("refusal-form");
    let served = start(&["--listen", "127.0.0.1:0"], &directory.join("api.cookie"));
    // A body of 60 KiB: below the 64 KiB a refused request is read and dropped up to, so the client
    // reads the 403 rather than a reset connection.
    let body = format!("{{\"pad\":\"{}\"}}", "a".repeat(60 << 10));
    let head = format!(
        "POST / HTTP/1.1\r\nHost: evil.example\r\nOrigin: https://evil.example\r\n{}Content-Length: {}\r\n\r\n{body}",
        basic(&served.credential),
        body.len()
    );
    let (status, answer_head, answer_body) = exchange(&served.address, head.as_bytes());
    assert_eq!(status, 403);
    assert!(answer_body.is_empty(), "{answer_body}");
    assert!(!answer_head.to_ascii_lowercase().contains("access-control-"), "{answer_head}");
}

// ---- BMK-CUST-01, the API's side ----

#[test]
fn derived_the_api_refuses_a_log_whose_last_line_lost_its_break_with_the_words_of_the_command() {
    let vectors_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path).expect("vectors")).expect("JSON");
    let destination = vectors["cases"][0]["destination"].clone();
    let policy_text = json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1, "max_sats_per_batch": 1, "max_feerate_sat_vb": 1,
                    "max_fee_sats_per_tx": 1, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [destination] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1,
                       "approvers": [{ "name": "A", "key": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" }] },
    })
    .to_string();
    let policy = bmk_custody::policy::parse(policy_text.as_bytes()).expect("policy");
    let first = bmk_custody::log::next_line("", 1, &policy.digest, &json!({ "kind": "plan-checked" })).expect("line");
    let events = Some((policy, vec![json!({ "kind": "plan-checked" })]));
    // The first line without its line break: the API and the command refuse it with the same words.
    let refused = bmk_api::log_lines(&first, 2, &events).expect_err("a cut log");
    assert_eq!(refused, "the log's last line is not complete: the log was cut or edited");
}

// ---- BMK-CUST-09: what a server that keeps a log records of a call without a policy ----

#[test]
fn derived_on_a_server_that_keeps_a_log_a_psbt_call_without_a_policy_is_refused_and_records_nothing() {
    let vectors_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path).expect("vectors")).expect("JSON");
    let case = vectors["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case");
    let previous: String = case["prev_txs"]
        .as_array()
        .expect("previous")
        .iter()
        .map(|t| format!("{}\n", t.as_str().expect("hex")))
        .collect();
    let params = json!({ "plan": case["plan"]["text"], "prev_txs": previous, "signer": case["signer"] });
    let server = bmk_api::Server { writes_log: true, log_text: Some(String::new()), now: 1_797_000_000 };
    let answer = bmk_api::call("psbt", &params, &server);
    // BMK-CUST-11: a server that keeps a log holds psbt to a policy, as `bmk psbt --log` needs one.
    let refused = answer.result.expect_err("no PSBT without a policy on a server that keeps a log");
    assert_eq!(refused.code, -32002, "{refused:?}");
    assert!(answer.log_event.is_none());
}
