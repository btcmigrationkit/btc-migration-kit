//! Audit of 2026-12-13: the local API's server, on what a client without the cookie can do, and on
//! what the cookie and the socket give their owner. Five test classes.
//!
//! The threat model says that a slow or large call delays the next, "a local denial of service by a
//! process of the same user". The server reads a whole request, waiting up to 60 seconds for each
//! read, before it looks at the cookie: a client that holds no cookie, any user's process on a
//! machine of several users, holds the server as long as it keeps its connection open.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use serde_json::{json, Value};

#[cfg(unix)]
mod socket_dir;

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("api-audit-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

struct Served {
    child: Child,
    addr: String,
    credential: String,
    cookie: PathBuf,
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
        .stderr(Stdio::piped())
        .spawn()
        .expect("start bmk-api");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("listening line");
    let addr = line.trim().strip_prefix("listening on ").expect("listening on ...").to_string();
    let credential = std::fs::read_to_string(&cookie).expect("cookie").trim().to_string();
    Served { child, addr, credential, cookie }
}

fn request(body: &str, credential: Option<&str>) -> Vec<u8> {
    let auth = credential.map(|a| format!("Authorization: Basic {}\r\n", STANDARD.encode(a))).unwrap_or_default();
    format!("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// Sends `bytes` and reads the answer, waiting at most `wait`: (status, body), or None.
fn exchange(addr: &str, bytes: &[u8], wait: Duration) -> Option<(u16, Vec<u8>)> {
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(wait)).expect("timeout");
    c.write_all(bytes).expect("write");
    let mut out = Vec::new();
    c.read_to_end(&mut out).ok()?;
    let split = out.windows(4).position(|w| w == b"\r\n\r\n")?;
    let status = String::from_utf8_lossy(&out[..split]).split_whitespace().nth(1)?.parse().ok()?;
    Some((status, out[split + 4..].to_vec()))
}

fn getinfo() -> String {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "getinfo", "params": {} }).to_string()
}

/// Was RED on 0.1.0 (bmk-api), fixed: the owner's call waited for the connection of a client without
/// the cookie. Each connection is now read in a thread of its own.
#[test]
fn breaking_a_connection_without_the_cookie_does_not_hold_the_owner_s_calls() {
    let d = dir("idle");
    let s = start(&d, &["--listen", "127.0.0.1:0"]);
    // A client without the cookie opens a connection and sends the start of a request, then waits.
    let mut idle = TcpStream::connect(&s.addr).expect("connect");
    idle.write_all(b"POST / HTTP/1.1\r\n").expect("write");
    std::thread::sleep(Duration::from_millis(200));
    let t = Instant::now();
    let answer = exchange(&s.addr, &request(&getinfo(), Some(&s.credential)), Duration::from_secs(5));
    let waited = t.elapsed();
    drop(idle);
    assert!(
        answer.as_ref().is_some_and(|(status, _)| *status == 200),
        "the owner's call got no answer in {waited:?}: a connection without the cookie holds the server"
    );
}

#[test]
fn breaking_a_body_above_the_limit_is_refused_before_it_is_read_or_authenticated() {
    let d = dir("large");
    let s = start(&d, &["--listen", "127.0.0.1:0"]);
    let head = format!("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n", (300u64 << 20) + 1);
    let (status, _) = exchange(&s.addr, head.as_bytes(), Duration::from_secs(10)).expect("an answer");
    assert_eq!(status, 413);
    // The server still answers its owner afterwards.
    let (status, body) =
        exchange(&s.addr, &request(&getinfo(), Some(&s.credential)), Duration::from_secs(10)).expect("an answer");
    assert_eq!(status, 200);
    let v: Value = serde_json::from_slice(&body).expect("json");
    assert!(v["result"]["methods"].as_array().is_some_and(|m| m.len() == 10), "{v}");
}

#[cfg(unix)]
#[test]
fn passing_the_cookie_is_its_owner_s_alone_and_new_at_each_start() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("cookie");
    let first = {
        let s = start(&d, &["--listen", "127.0.0.1:0"]);
        let mode = std::fs::metadata(&s.cookie).expect("cookie").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let (user, secret) = s.credential.split_once(':').expect("user:secret");
        assert_eq!(user, "__cookie__");
        assert_eq!(secret.len(), 64);
        assert!(secret.bytes().all(|b| b.is_ascii_hexdigit()));
        s.credential.clone()
    };
    let s = start(&d, &["--listen", "127.0.0.1:0"]);
    assert_ne!(s.credential, first, "a new cookie at each start");
    // The old cookie no longer opens the API.
    let (status, _) = exchange(&s.addr, &request(&getinfo(), Some(&first)), Duration::from_secs(10)).expect("answer");
    assert_eq!(status, 401);
}

#[test]
fn neutral_a_secret_sent_where_a_descriptor_is_expected_is_refused_and_never_repeated() {
    let d = dir("secret");
    let s = start(&d, &["--listen", "127.0.0.1:0"]);
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    // A test key of a fixed seed, made here so that this file carries no private key text.
    let xprv = bitcoin::bip32::Xpriv::new_master(bitcoin::NetworkKind::Test, &[7; 32]).expect("master").to_string();
    let facts =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/regtest-facts.json"))
            .expect("facts");
    for secret in [phrase, xprv.as_str()] {
        let body = json!({
            "jsonrpc": "2.0", "id": 2, "method": "scan",
            "params": { "network": "regtest", "facts": facts, "descriptors": [format!("wpkh({secret}/0/*)")] },
        })
        .to_string();
        let (status, out) =
            exchange(&s.addr, &request(&body, Some(&s.credential)), Duration::from_secs(30)).expect("answer");
        assert_eq!(status, 200);
        let text = String::from_utf8_lossy(&out).to_string();
        let v: Value = serde_json::from_str(&text).expect("json");
        assert!(
            v["error"]["message"].as_str().is_some_and(|m| m.contains("private key") || m.contains("recovery phrase")),
            "{v}"
        );
        assert!(!text.contains("abandon") && !text.contains(&xprv[4..30]), "the answer repeats the secret: {text}");
    }
}

#[cfg(unix)]
#[test]
fn inverse_the_unix_socket_is_its_owner_s_alone_and_answers_as_the_address_does() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("socket");
    let sd = socket_dir::SocketDir::new("a1");
    let path = sd.socket();
    let s = start(&d, &["--socket", &path.display().to_string()]);
    let mode = std::fs::metadata(&path).expect("socket").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let mut c = std::os::unix::net::UnixStream::connect(&path).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    c.write_all(&request(&getinfo(), Some(&s.credential))).expect("write");
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("read");
    assert!(out.starts_with(b"HTTP/1.1 200 OK"), "{}", String::from_utf8_lossy(&out));
}

/// THREAT-MODEL.md: the server "listens on a loopback address (any other is refused at start)".
#[test]
fn derived_an_address_that_is_not_a_loopback_one_is_refused_at_start() {
    let d = dir("listen");
    for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        let o = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
            .args(["--listen", addr, "--cookie-file", &d.join("c").display().to_string()])
            .output()
            .expect("run");
        assert_eq!(o.status.code(), Some(2), "{addr}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("loopback"), "{addr}");
        assert!(!d.join("c").exists(), "{addr}: no cookie written before the refusal");
    }
}

/// Found by the main agent during the audit. Was RED on 0.1.0 (bmk-api), fixed: `bmk-api --help`
/// answered "error: --help needs a value" with exit code 2. A person cannot learn the
/// command's options without reading its source.
#[test]
fn passing_bmk_api_help_exits_0_and_names_every_option() {
    let source = include_str!("../src/bin/bmk-api.rs");
    let header: String =
        source.lines().take_while(|l| l.starts_with("//!") || l.is_empty()).collect::<Vec<_>>().join(" ");
    let mut options: Vec<&str> = header
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| w.starts_with("--") && w.len() > 2)
        .collect();
    options.sort();
    options.dedup();
    assert_eq!(options, ["--cookie-file", "--listen", "--log", "--policy", "--socket"]);
    for args in [&["--help"][..], &["-h"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_bmk-api")).args(args).output().expect("run");
        let help = String::from_utf8_lossy(&o.stdout).to_string();
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", String::from_utf8_lossy(&o.stderr).trim());
        for opt in &options {
            assert!(help.contains(opt), "{args:?}: {opt} is not described");
        }
    }
}
