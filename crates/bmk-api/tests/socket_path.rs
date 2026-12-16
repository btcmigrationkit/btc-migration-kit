//! The length of the socket's path (2026-12-16): a socket's path takes at most 103 bytes on macOS,
//! 107 on Linux. The tests that bound one under a long `CARGO_TARGET_DIR` failed for their
//! environment (111 bytes), and a user giving `--socket` a path too long got "cannot bind the
//! socket: path must be shorter than SUN_LEN", after the cookie was written. Five test classes.
#![cfg(unix)]

mod socket_dir;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use serde_json::json;
use socket_dir::SocketDir;

/// A directory whose own path is longer than any socket path: as under a long target directory.
fn long_dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("socket-path-{name}-{}", std::process::id()))
        .join("a-target-directory-as-long-as-some-continuous-integration-runners-give-their-jobs")
        .join("x".repeat(40));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    assert!(d.as_os_str().len() > 120, "{}", d.as_os_str().len());
    d
}

/// The longest path this system's `sockaddr_un` takes, found by asking the standard library.
fn system_limit() -> usize {
    (1..512)
        .take_while(|n| std::os::unix::net::SocketAddr::from_pathname(format!("/{}", "a".repeat(n - 1))).is_ok())
        .last()
        .expect("a limit")
}

struct Served(Child);

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts the server on `socket` (as given, relative or not) from `cwd`; returns it and its credential.
fn start(cwd: &Path, socket: &Path, cookie: &Path) -> (Served, String) {
    let (s, line, credential) = start_on(cwd, &["--socket", &socket.display().to_string()], cookie);
    assert_eq!(line, format!("listening on {}", socket.display()));
    (s, credential)
}

/// Starts the server with `transport` from `cwd`; returns it, its `listening on` line and its credential.
fn start_on(cwd: &Path, transport: &[&str], cookie: &Path) -> (Served, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .current_dir(cwd)
        .args(transport)
        .args(["--cookie-file", &cookie.display().to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start bmk-api");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("listening line");
    let credential = std::fs::read_to_string(cookie).expect("cookie").trim().to_string();
    (Served(child), line.trim().to_string(), credential)
}

fn getinfo(socket: &Path, credential: &str) -> String {
    let mut c = std::os::unix::net::UnixStream::connect(socket).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "getinfo" }).to_string();
    let auth = STANDARD.encode(credential);
    write!(c, "POST / HTTP/1.1\r\nAuthorization: Basic {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        .expect("send");
    let mut answer = String::new();
    c.read_to_string(&mut answer).expect("answer");
    answer
}

/// Runs the server on a path it must refuse; returns (exit code, standard error).
fn refused(socket: &Path, cookie: &Path) -> (Option<i32>, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(["--socket", &socket.display().to_string(), "--cookie-file", &cookie.display().to_string()])
        .output()
        .expect("run");
    (o.status.code(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn passing_under_a_long_target_directory_the_tests_socket_is_short_and_the_server_answers_on_it() {
    let long = long_dir("passing");
    let sd = SocketDir::new("sp-pass");
    let socket = sd.socket();
    assert!(socket.as_os_str().len() <= socket_dir::SHORT, "{}", socket.display());
    let (_s, credential) = start(&long, &socket, &long.join("cookie"));
    assert_eq!(std::fs::metadata(&socket).expect("socket").permissions().mode() & 0o777, 0o600);
    let answer = getinfo(&socket, &credential);
    assert!(answer.starts_with("HTTP/1.1 200") && answer.contains("btc-migration-kit"), "{answer}");
}

#[test]
fn breaking_a_socket_path_longer_than_the_system_takes_is_refused_plainly_before_the_cookie_is_written() {
    let long = long_dir("breaking");
    let limit = system_limit();
    let sd = SocketDir::new("sp-break");
    for socket in [long.join("api.sock"), sd.path().join("s".repeat(limit + 1 - sd.path().as_os_str().len()))] {
        let len = socket.as_os_str().len();
        assert!(len > limit, "{len}");
        let cookie = long.join(format!("cookie-{len}"));
        let (code, err) = refused(&socket, &cookie);
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains(&format!("refused --socket: its path is {len} bytes long")), "{err}");
        assert!(err.contains(&format!("at most {limit} bytes here")) && err.contains("under /tmp"), "{err}");
        assert!(!err.contains("SUN_LEN") && !err.contains("cannot bind"), "the obscure error: {err}");
        assert!(!err.contains(&socket.display().to_string()), "the path is not repeated: {err}");
        assert!(!cookie.exists(), "no cookie written before the refusal");
        assert!(!socket.exists(), "no socket made");
    }
}

#[test]
fn neutral_a_path_of_exactly_the_system_s_limit_is_bound_and_answers_as_before() {
    let limit = system_limit();
    let sd = SocketDir::new("sp-neut");
    let socket = sd.path().join("s".repeat(limit - 1 - sd.path().as_os_str().len()));
    assert_eq!(socket.as_os_str().len(), limit);
    let (_s, credential) = start(sd.path(), &socket, &sd.path().join("c"));
    assert_eq!(std::fs::metadata(&socket).expect("socket").permissions().mode() & 0o777, 0o600);
    let answer = getinfo(&socket, &credential);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    // --listen is not concerned by the check: from a long directory, with a cookie path over the
    // limit, it starts as before.
    let long = long_dir("neutral");
    let cookie = long.join("cookie");
    assert!(cookie.as_os_str().len() > limit);
    let (_t, line, credential) = start_on(&long, &["--listen", "127.0.0.1:0"], &cookie);
    assert!(line.starts_with("listening on 127.0.0.1:"), "{line}");
    assert!(credential.starts_with("__cookie__:"), "{credential}");
}

#[test]
fn inverse_a_short_relative_path_from_a_long_directory_is_taken_the_length_is_the_path_as_given() {
    let long = long_dir("inverse");
    let absolute = long.join("api.sock");
    assert!(absolute.as_os_str().len() > system_limit());
    let (_s, credential) = start(&long, Path::new("api.sock"), &long.join("cookie"));
    assert!(absolute.exists(), "the socket is made in the directory it was started from");
    assert_eq!(std::fs::metadata(&absolute).expect("socket").permissions().mode() & 0o777, 0o600);
    // The client, whose own path to it is too long, reaches it by a short link to it.
    let sd = SocketDir::new("sp-inv");
    let link = sd.path().join("l");
    std::os::unix::fs::symlink(&absolute, &link).expect("link");
    let answer = getinfo(&link, &credential);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

#[test]
fn derived_the_limit_written_in_the_refusal_the_help_and_the_docs_is_the_one_the_system_enforces() {
    let limit = system_limit();
    let expected = if cfg!(any(target_os = "linux", target_os = "android")) { 107 } else { 103 };
    if cfg!(any(target_os = "linux", target_os = "android", target_os = "macos")) {
        assert_eq!(limit, expected, "the limit of this system");
    }
    let long = long_dir("derived");
    let (code, first) = refused(&long.join("api.sock"), &long.join("c"));
    let (_, second) = refused(&long.join("api.sock"), &long.join("c"));
    assert_eq!((code, &first), (Some(2), &second), "the same refusal at each run");
    assert!(first.contains(&format!("at most {limit} bytes here")), "{first}");
    let help = Command::new(env!("CARGO_BIN_EXE_bmk-api")).arg("--help").output().expect("help");
    let help = String::from_utf8_lossy(&help.stdout).split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(help.contains("its path takes at most 103 bytes on macOS, 107 on Linux"), "{help}");
    let api = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/API.md")).expect("API.md");
    let api = api.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(api.contains("whose path takes at most 103 bytes on macOS and 107 on Linux"), "docs/API.md");
    // Every test of the crate that binds a socket takes it from the short directory.
    for e in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests")).expect("tests") {
        let p = e.expect("entry").path();
        if p.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&p).expect("read");
        if text.contains("UnixStream::connect") {
            assert!(text.contains("mod socket_dir;"), "{} binds a socket outside socket_dir", p.display());
        }
    }
}
