//! A minimal JSON-RPC client of Bitcoin Core (HTTP/1.0 POST, cookie authentication), for the
//! utxo-set mode (`scantxoutset`) and the watch-only wallet mode (wallet calls under
//! `/wallet/<name>`).
//!
//! The cookie is read from the file the user names (Bitcoin Core's `.cookie`, or any file holding
//! `user:password`), kept in memory only for the `Authorization` header, and never written to an
//! error, a log or the facts. An answer longer than [`MAX_RESPONSE`] is refused.
//!
//! A call that only reads ([`READS`]) is made again up to [`MAX_FAILURE_RETRIES`] times when its
//! answer timed out or was cut, when the node's work queue is full (HTTP 503), or when a node that
//! had been answering cannot be reached ([`crate::patience`]). A call that changes something, or
//! starts a long work the node goes on with (a rescan, a scan of the UTXO set), is made once.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::patience::{backoff, gave_up, Bounded, Progress, CONNECT_TIMEOUT, MAX_FAILURE_RETRIES, WRITE_TIMEOUT};
use crate::{connect_any, resolve_all, server_text, Reach, MAX_SERVER_WORDS};

/// The calls made again after a failure in passing: each only reads.
pub const READS: [&str; 12] = [
    "getbestblockhash",
    "getblockchaininfo",
    "getblockhash",
    "getblockheader",
    "getnetworkinfo",
    "getrawtransaction",
    "gettransaction",
    "gettxoutproof",
    "getwalletinfo",
    "listdescriptors",
    "listsinceblock",
    "listwallets",
];

/// Longest RPC answer accepted, in bytes.
pub const MAX_RESPONSE: u64 = 64 << 20;
/// Longest cookie file read, in bytes (Bitcoin Core writes 75).
const MAX_COOKIE: u64 = 1024;

pub struct Rpc {
    addr: String,
    /// Every address of `addr`, tried in turn at each call.
    socks: Vec<SocketAddr>,
    /// `user:password` in base64, for the `Authorization` header.
    auth: Zeroizing<String>,
    /// Calls made.
    pub calls: u64,
    /// Whether any address of the node is not a loopback address.
    pub remote: bool,
    /// How long one call may take (a `scantxoutset` reads the whole UTXO set).
    pub timeout: Duration,
    /// The first wait before a call that failed in passing is made again (1 s).
    pub retry_delay: Duration,
    /// Calls made again after a failure in passing.
    pub failures_retried: u64,
    /// What a long reading says meanwhile (on the error output by default).
    pub progress: Progress,
}

impl Rpc {
    /// `url` is `http://host:port`; `cookie` a file holding `user:password` on its first line.
    pub fn new(url: &str, cookie: &Path, reach: Reach) -> Result<Self, String> {
        let rest = url.strip_prefix("http://").ok_or("the RPC URL must start with http://")?;
        let addr = rest.trim_end_matches('/');
        if addr.is_empty() || addr.contains('/') {
            return Err("the RPC URL must be http://host:port".to_string());
        }
        let socks = resolve_all(addr, reach)?;
        // The cookie grants every call of the node: each copy of it is wiped when dropped.
        let mut bytes = Zeroizing::new(Vec::new());
        std::fs::File::open(cookie)
            .and_then(|f| f.take(MAX_COOKIE + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("cannot read the RPC cookie file: {}", e.kind()))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "the RPC cookie file is not text".to_string())?;
        let line = text.lines().next().unwrap_or_default().trim();
        if text.len() as u64 > MAX_COOKIE || !line.contains(':') {
            return Err("the RPC cookie file does not hold user:password".to_string());
        }
        Ok(Rpc {
            addr: addr.to_string(),
            remote: socks.iter().any(|sock| !sock.ip().is_loopback()),
            socks,
            auth: Zeroizing::new(STANDARD.encode(line)),
            calls: 0,
            timeout: Duration::from_secs(600),
            retry_delay: Duration::from_secs(1),
            failures_retried: 0,
            progress: Progress::default(),
        })
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// One call; the node's error is returned as its code and message.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.call_at("/", method, params)
    }

    /// One call to the wallet `wallet` (`/wallet/<name>`); the name must be letters, digits, `-`
    /// and `_` ([`valid_wallet_name`]).
    pub fn call_wallet(&mut self, wallet: &str, method: &str, params: Value) -> Result<Value, String> {
        if !valid_wallet_name(wallet) {
            return Err("a wallet name may hold only letters, digits, - and _ (1 to 64)".to_string());
        }
        self.call_at(&format!("/wallet/{wallet}"), method, params)
    }

    fn call_at(&mut self, path: &str, method: &str, params: Value) -> Result<Value, String> {
        let mut failures = 0;
        loop {
            match self.try_call(path, method, &params) {
                Ok(result) => return Ok(result),
                Err((message, passing)) => {
                    if !passing || !READS.contains(&method) {
                        return Err(message);
                    }
                    if failures == MAX_FAILURE_RETRIES {
                        return Err(gave_up(&message, failures + 1));
                    }
                    failures += 1;
                    self.failures_retried += 1;
                    let wait = backoff(self.retry_delay, failures);
                    self.progress.retried(&message, wait, failures);
                    std::thread::sleep(wait);
                }
            }
        }
    }

    /// One try of a call: its result, or why none, and whether that may pass.
    fn try_call(&mut self, path: &str, method: &str, params: &Value) -> Result<Value, (String, bool)> {
        let body = json!({"jsonrpc": "1.0", "id": self.calls + 1, "method": method, "params": params}).to_string();
        let answered = self.calls > 0;
        let (_, mut s) = connect_any(&self.addr, &self.socks, CONNECT_TIMEOUT).map_err(|e| (e, answered))?;
        let failed = |e: std::io::Error| (format!("{method}: {e}"), true);
        s.set_write_timeout(Some(WRITE_TIMEOUT)).map_err(failed)?;
        write!(
            s,
            "POST {path} HTTP/1.0\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr,
            self.auth.as_str(),
            body.len()
        )
        .map_err(failed)?;
        let mut buf = Vec::new();
        let answer = Bounded::new(s, self.timeout, self.timeout);
        answer.take(MAX_RESPONSE + 1).read_to_end(&mut buf).map_err(failed)?;
        if buf.len() as u64 > MAX_RESPONSE {
            return Err((format!("{method}: the answer is longer than {MAX_RESPONSE} bytes; refused"), false));
        }
        let split =
            buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| (format!("{method}: no HTTP header"), true))?;
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status == 401 || status == 403 {
            return Err((format!("{method}: the node refused the cookie (HTTP {status})"), false));
        }
        // An answer cut: fewer bytes than the header announced.
        let announced = head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
        });
        let cut = announced.is_some_and(|n| buf.len() - split - 4 < n);
        let v: Value = serde_json::from_slice(&buf[split + 4..])
            .map_err(|_| (format!("{method}: HTTP {status}, the answer is not JSON"), cut || status == 503))?;
        // Counted once answered: a call made again after a failure counts once.
        self.calls += 1;
        self.progress.answered(1);
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = server_text(e.get("message").and_then(Value::as_str).unwrap_or(""), MAX_SERVER_WORDS);
            return Err((format!("{method}: error {code}: {message}"), false));
        }
        if status != 200 {
            return Err((format!("{method}: HTTP {status}"), false));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

/// Whether `name` is a wallet name the kit uses: 1 to 64 letters, digits, `-` and `_`, so that it
/// goes into a URL path as it is.
pub fn valid_wallet_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cookie grants every RPC call of the node: it is held where it is wiped when dropped.
    #[test]
    fn derived_src08_the_cookie_is_held_in_memory_that_is_wiped_when_dropped() {
        let path = std::env::temp_dir().join(format!("bmk-src10-cookie-{}", std::process::id()));
        std::fs::write(&path, "__cookie__:secret\n").expect("cookie");
        let rpc = Rpc::new("http://127.0.0.1:1", &path, Reach::LocalOnly).expect("rpc");
        let held: &zeroize::Zeroizing<String> = &rpc.auth;
        assert_eq!(held.as_str(), STANDARD.encode("__cookie__:secret"));
        let _ = std::fs::remove_file(&path);
    }
}
