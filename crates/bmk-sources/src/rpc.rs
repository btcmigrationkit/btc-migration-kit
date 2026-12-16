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

use crate::http::{field_values, split_answer, status_of, HTTP_OK, HTTP_SERVICE_UNAVAILABLE};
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
/// How long one call may take by default: a `scantxoutset` reads the whole UTXO set.
const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(600);
/// The first wait before a call that failed in passing is made again, by default.
const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(1);
/// The statuses of a cookie the node refuses (RFC 9110, sections 15.5.2 and 15.5.4).
const HTTP_UNAUTHORIZED: u16 = 401;
const HTTP_FORBIDDEN: u16 = 403;
/// The longest wallet name the kit uses, in bytes.
const MAX_WALLET_NAME: usize = 64;

/// Why one try of a call gave no result, and whether trying again may give one.
type CallFailure = (String, bool);

pub struct Rpc {
    /// The node's `host:port`.
    server_address: String,
    /// Every address of `server_address`, tried in turn at each call.
    addresses: Vec<SocketAddr>,
    /// `user:password` in base64, for the `Authorization` header.
    basic_credentials: Zeroizing<String>,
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

/// The `host:port` of an RPC URL `http://host:port`.
fn server_address_of(url: &str) -> Result<&str, String> {
    let after_scheme = url.strip_prefix("http://").ok_or("the RPC URL must start with http://")?;
    let server_address = after_scheme.trim_end_matches('/');
    if server_address.is_empty() || server_address.contains('/') {
        return Err("the RPC URL must be http://host:port".to_string());
    }
    Ok(server_address)
}

/// The `user:password` of the cookie file's first line, in base64. The cookie grants every call of
/// the node: each copy of it is wiped when dropped.
fn read_cookie(cookie: &Path) -> Result<Zeroizing<String>, String> {
    let mut cookie_bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(cookie)
        .and_then(|file| file.take(MAX_COOKIE + 1).read_to_end(&mut cookie_bytes))
        .map_err(|error| format!("cannot read the RPC cookie file: {}", error.kind()))?;
    let text = std::str::from_utf8(&cookie_bytes).map_err(|_| "the RPC cookie file is not text".to_string())?;
    let first_line = text.lines().next().unwrap_or_default().trim();
    if text.len() as u64 > MAX_COOKIE || !first_line.contains(':') {
        return Err("the RPC cookie file does not hold user:password".to_string());
    }
    Ok(Zeroizing::new(STANDARD.encode(first_line)))
}

impl Rpc {
    /// `url` is `http://host:port`; `cookie` a file holding `user:password` on its first line.
    ///
    /// # Errors
    ///
    /// When the URL is not of that form, its address cannot be used under `reach`, or the cookie
    /// file cannot be read or holds no `user:password`.
    pub fn new(url: &str, cookie: &Path, reach: Reach) -> Result<Self, String> {
        let server_address = server_address_of(url)?;
        let addresses = resolve_all(server_address, reach)?;
        let basic_credentials = read_cookie(cookie)?;
        let remote = addresses.iter().any(|address| !address.ip().is_loopback());
        Ok(Rpc {
            server_address: server_address.to_string(),
            remote,
            addresses,
            basic_credentials,
            calls: 0,
            timeout: DEFAULT_CALL_TIMEOUT,
            retry_delay: DEFAULT_RETRY_DELAY,
            failures_retried: 0,
            progress: Progress::default(),
        })
    }

    /// The node's `host:port`.
    #[must_use]
    pub fn addr(&self) -> &str {
        &self.server_address
    }

    /// One call; the node's error is returned as its code and message.
    ///
    /// # Errors
    ///
    /// When the node cannot be reached or refuses the call, or its answer is not a JSON-RPC one.
    #[expect(clippy::needless_pass_by_value, reason = "the signature the other crates call")]
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.call_at("/", method, &params)
    }

    /// One call to the wallet `wallet` (`/wallet/<name>`); the name must be letters, digits, `-`
    /// and `_` ([`valid_wallet_name`]).
    ///
    /// # Errors
    ///
    /// When the wallet name is not one the kit uses, and as [`Rpc::call`].
    #[expect(clippy::needless_pass_by_value, reason = "the signature the other crates call")]
    pub fn call_wallet(&mut self, wallet: &str, method: &str, params: Value) -> Result<Value, String> {
        if !valid_wallet_name(wallet) {
            return Err("a wallet name may hold only letters, digits, - and _ (1 to 64)".to_string());
        }
        self.call_at(&format!("/wallet/{wallet}"), method, &params)
    }

    fn call_at(&mut self, path: &str, method: &str, params: &Value) -> Result<Value, String> {
        let mut failures = 0;
        loop {
            let (message, is_passing) = match self.try_call(path, method, params) {
                Ok(result) => return Ok(result),
                Err(failure) => failure,
            };
            if !is_passing || !READS.contains(&method) {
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

    /// One try of a call: its result, or why none, and whether that may pass.
    fn try_call(&mut self, path: &str, method: &str, params: &Value) -> Result<Value, CallFailure> {
        let answer = self.exchange(path, method, params)?;
        let (head, body) = split_answer(&answer).ok_or_else(|| (format!("{method}: no HTTP header"), true))?;
        let status = status_of(&head).unwrap_or(0);
        if status == HTTP_UNAUTHORIZED || status == HTTP_FORBIDDEN {
            return Err((format!("{method}: the node refused the cookie (HTTP {status})"), false));
        }
        // An answer cut: fewer bytes than the header announced.
        let announced = field_values(&head, "content-length").find_map(|value| value.parse::<usize>().ok());
        let is_cut = announced.is_some_and(|announced_length| body.len() < announced_length);
        let reply: Value = serde_json::from_slice(body).map_err(|_| {
            let is_passing = is_cut || status == HTTP_SERVICE_UNAVAILABLE;
            (format!("{method}: HTTP {status}, the answer is not JSON"), is_passing)
        })?;
        // Counted once answered: a call made again after a failure counts once.
        self.calls += 1;
        self.progress.answered(1);
        if let Some(error) = reply.get("error").filter(|error| !error.is_null()) {
            let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
            let node_words = error.get("message").and_then(Value::as_str).unwrap_or("");
            let message = server_text(node_words, MAX_SERVER_WORDS);
            return Err((format!("{method}: error {code}: {message}"), false));
        }
        if status != HTTP_OK {
            return Err((format!("{method}: HTTP {status}"), false));
        }
        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Sends the call and reads the whole answer, header and body, refused past [`MAX_RESPONSE`].
    fn exchange(&self, path: &str, method: &str, params: &Value) -> Result<Vec<u8>, CallFailure> {
        let request = json!({"jsonrpc": "1.0", "id": self.calls + 1, "method": method, "params": params});
        let body = request.to_string();
        let has_answered = self.calls > 0;
        let (_, mut stream) = connect_any(&self.server_address, &self.addresses, CONNECT_TIMEOUT)
            .map_err(|error| (error, has_answered))?;
        let failed = |error: std::io::Error| (format!("{method}: {error}"), true);
        stream.set_write_timeout(Some(WRITE_TIMEOUT)).map_err(failed)?;
        write!(
            stream,
            "POST {path} HTTP/1.0\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.server_address,
            self.basic_credentials.as_str(),
            body.len()
        )
        .map_err(failed)?;
        let mut answer = Vec::new();
        let bounded = Bounded::new(stream, self.timeout, self.timeout);
        bounded.take(MAX_RESPONSE + 1).read_to_end(&mut answer).map_err(failed)?;
        if answer.len() as u64 > MAX_RESPONSE {
            return Err((format!("{method}: the answer is longer than {MAX_RESPONSE} bytes; refused"), false));
        }
        Ok(answer)
    }
}

/// Whether `name` is a wallet name the kit uses: 1 to 64 letters, digits, `-` and `_`, so that it
/// goes into a URL path as it is.
#[must_use]
pub fn valid_wallet_name(name: &str) -> bool {
    let has_valid_length = (1..=MAX_WALLET_NAME).contains(&name.len());
    let has_valid_characters =
        name.chars().all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '_');
    has_valid_length && has_valid_characters
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cookie grants every RPC call of the node: it is held where it is wiped when dropped.
    #[test]
    fn derived_src08_the_cookie_is_held_in_memory_that_is_wiped_when_dropped() {
        // A name of its own by the clock: the one file of this crate that runs a program is esplora.rs
        // (crates/bmk-cli/tests/no_network.rs), so no process API here, not even its id.
        let nanoseconds_since_1970 =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock after 1970").as_nanos();
        let path = std::env::temp_dir().join(format!("bmk-src10-cookie-{nanoseconds_since_1970}"));
        std::fs::write(&path, "__cookie__:secret\n").expect("cookie");
        let rpc = Rpc::new("http://127.0.0.1:1", &path, Reach::LocalOnly).expect("rpc");
        let held: &zeroize::Zeroizing<String> = &rpc.basic_credentials;
        assert_eq!(held.as_str(), STANDARD.encode("__cookie__:secret"));
        std::fs::remove_file(&path).expect("the test's cookie file removed");
    }
}
