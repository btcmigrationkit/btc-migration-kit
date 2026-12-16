//! Light mode from an Esplora server (Blockstream's electrs in its Esplora flavour, or the backend
//! of a mempool instance): the same scan as [`crate::light`], over Esplora's HTTP interface.
//!
//! The server indexes by script, so the facts say `history: partial` (BIP 362, "Classification
//! Under Partial History"): the kit gives `EXPOSED_AT_REST` where the listed transactions show it and
//! `UNDETERMINED` otherwise. Each script is asked by its script hash (`/scripthash/<hash>`: the
//! SHA-256 of the script in its natural byte order, not reversed as the Electrum protocol's is; a
//! reversed hash names no script, and the server answers an empty history for it), so no address
//! is ever formed; its confirmed history is read page by page
//! (`/txs/chain`, then `/txs/chain/<last txid>`) until a page comes back empty, never cut at a page
//! size the server might not share. Every listed transaction is fetched raw and checked against its
//! txid, then checked against the header of the block the server names for it by a Merkle proof
//! (`/tx/<txid>/merkle-proof`, the header read by height and checked against its hash). The
//! server's genesis block must be the network's, and the tip it names must be the block its chain
//! holds at that height ([`crate::script_scan::check_tip`]); on the main network every header
//! relied on must carry the work the network asks, and the tip's height is read from its first
//! transaction (`/block/<hash>/txid/0`, under a Merkle proof; BIP 34). The tip is read again at the
//! end: a block added on top during the reading changes nothing (every entry above the first tip is
//! left out as unconfirmed, and pages are asked by the last txid seen, not by rank); if the tip
//! moved, the block at the first tip's height must still be the same, or the reading fails (a
//! reorganisation). For each script that holds unspent outputs, the transactions the server lists
//! as waiting in its mempool (`/scripthash/<hash>/txs/mempool`) are fetched and checked against
//! their txid: an unspent output one of them spends is named in the facts (`mempool_spends`), for
//! the plan to say so, and is never counted as spent. The mempool is asked too for the first unused
//! script of each chain, and the next while each has a waiting transaction: a script one pays is
//! named (`mempool_pays`), and a plan takes none of them as a new address. A server that does not
//! answer that question says nothing of it.
//!
//! Transport: an `http://` address is read with the standard library's sockets, as the other
//! sources do. The kit holds no TLS code: an `https://` address is read by the system's `curl`,
//! run without a shell, its configuration files ignored (`-q`), with no redirect, a bound on every
//! answer, and the address the kit checked pinned (`--resolve`), so the name is not resolved twice.
//! A name with several addresses is read at the first that can be reached: an address where no
//! connection could be made is left for the next one; an answer or a failure of a server reached
//! is never asked again elsewhere ([`crate::first_reached`]).
//!
//! A request of a reading that timed out or failed in passing (no whole answer within
//! [`Esplora::request_timeout`], a connection cut, or refused by a server that had been answering, a
//! gateway's error: HTTP 408, 502, 504 or 520 to 524) is tried again up to [`MAX_FAILURE_RETRIES`]
//! times, apart from the refusals for load, and a reading stops at [`Esplora::time_limit`]; what a long
//! reading says meanwhile goes to the error output ([`crate::patience`]). None of it changes the facts
//! written.
//!
//! A public instance sees every script the wallet asks about, and its operator can link them: the
//! address is refused unless the caller allows a remote server, and the facts then say so. A
//! server can also leave a transaction out: a Merkle proof shows that a transaction is in a block,
//! never that no other one is. Only a full index of the chain (full mode) closes that.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::{Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, Network, ScriptBuf, Txid};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::{json, Value};

use crate::merkle::branch_of_answer;
use crate::patience::{backoff, gave_up, Bounded, Progress, MAX_FAILURE_RETRIES, TIME_LIMIT};
use crate::script_scan::{branch_proves, check_past_block, check_tip, holds_block, scan_bounded, History, ScriptIndex};
use crate::{counted, first_reached, resolve_all, server_text, work, Attempt, Provenance, Reach, MAX_SERVER_WORDS};

/// Longest answer accepted, in bytes (a page of 25 transactions in JSON, a raw transaction).
pub const MAX_RESPONSE: u64 = 64 << 20;
/// Most history entries read for one script: beyond, the reading fails (use full mode).
pub const MAX_HISTORY: usize = 100_000;
/// Times a request refused for load (HTTP 429 or 503) is tried again, waiting twice as long each time.
pub const MAX_RETRIES: u32 = 4;
/// Answers in a row without a refusal for load after which the requests are no longer spaced: a
/// single refusal slows the next requests, not the whole rest of a long reading. The next refusal
/// spaces them again.
pub const CALM_ANSWERS: u32 = 30;
/// The longest wait a server's `Retry-After` gets, in seconds: a refusal for load that asks more ends
/// the reading at once, and its error says how long the server asks to wait, in minutes.
pub const MAX_RETRY_AFTER: u64 = 60;
/// What the error says when a server named a block as its tip and then did not find it (HTTP 404 on
/// `/block/<hash>` after `/blocks/tip/hash`, tried again as a refusal for load): its machines are not
/// all at the same height. The window takes it as a server busy, to try again.
pub const TIP_NOT_FOUND: &str = "as its tip, then did not find it";
/// Longest address accepted (the facts' `provenance.server` holds at most 256 bytes).
pub const MAX_URL: usize = 200;

/// Longest one request may take, its whole answer, unless [`Esplora::request_timeout`] is set.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Length of an IMF-fixdate (RFC 9110, section 5.6.7: `Sun, 06 Nov 1994 08:49:37 GMT`), the longest
/// `Retry-After` value [`retry_after_secs`] reads; a number of seconds it reads is shorter.
pub const IMF_FIXDATE_LENGTH: u64 = 29;
/// Digits of an HTTP status code (RFC 9110, section 15).
const HTTP_STATUS_DIGITS: u64 = 3;
/// What curl writes after the body ([`CURL_WRITE_OUT`]): a line break, the `Retry-After` value, a
/// line break and the status. Bounded by the longest value read, so that an answer whose body is at
/// the limit is read whatever the form of its `Retry-After` (BMK-SRC-14).
pub const CURL_TRAILER_MAX: u64 = 1 + IMF_FIXDATE_LENGTH + 1 + HTTP_STATUS_DIGITS;
/// curl's `-w` format: the body is followed by the `Retry-After` value (empty without it; the format
/// itself from a curl older than 7.84, which does not know it), then the status.
const CURL_WRITE_OUT: &str = "\n%header{retry-after}\n%{http_code}";
/// curl's exit codes of a failure in passing: 16 and 92 (HTTP/2), 18 (an answer cut), 28 (a time out),
/// 35 (the TLS handshake), 52 (no answer), 55 and 56 (the connection cut).
const CURL_PASSING: [i32; 8] = [16, 18, 28, 35, 52, 55, 56, 92];

/// One answer: its status, its body, and its `Retry-After` header's value when it has one.
type Answer = (u16, Vec<u8>, Option<String>);

/// Why one try at one address gave no answer.
struct Trouble {
    attempt: Attempt,
    /// Whether trying again may give one: a time out or a failure in passing, not an answer refused.
    passing: bool,
}

impl Trouble {
    fn unreached(message: String) -> Self {
        Trouble { attempt: Attempt::Unreached(message), passing: false }
    }

    fn passing(message: String) -> Self {
        Trouble { attempt: Attempt::Failed(message), passing: true }
    }

    fn lasting(message: String) -> Self {
        Trouble { attempt: Attempt::Failed(message), passing: false }
    }
}

/// Whether `status` is a gateway's failure in passing, or a time out: the same request may be answered
/// a moment later. A 429 or a 503 is a refusal for load, with its own rules; a 500 is the server's
/// answer.
fn passing_status(status: u16) -> bool {
    matches!(status, 408 | 502 | 504 | 520..=524)
}

/// How the requests travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// The standard library's sockets, HTTP/1.0 (`http://` only).
    Socket,
    /// The system's `curl` (the default for `https://`).
    Curl,
}

/// Esplora's script hash: the SHA-256 of the `scriptPubKey`, hex, in its natural byte order (the
/// Electrum protocol's, [`crate::electrum::scripthash`], is the same hash reversed).
pub fn esplora_scripthash(script: &bitcoin::Script) -> String {
    sha256::Hash::hash(script.as_bytes()).to_byte_array().to_lower_hex_string()
}

/// An Esplora address, `http(s)://host[:port][/prefix]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsploraUrl {
    pub https: bool,
    /// The host as written (an IPv6 address keeps its brackets).
    pub host: String,
    pub port: u16,
    /// The path before every route (`/api` for a mempool instance), without a trailing slash.
    pub prefix: String,
}

impl EsploraUrl {
    /// `host:port`, as [`resolve`] takes it.
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    fn scheme(&self) -> &'static str {
        if self.https {
            "https"
        } else {
            "http"
        }
    }

    fn default_port(&self) -> bool {
        self.port == if self.https { 443 } else { 80 }
    }

    /// The `Host` header's value.
    fn host_header(&self) -> String {
        if self.default_port() {
            self.host.clone()
        } else {
            self.authority()
        }
    }
}

impl std::fmt::Display for EsploraUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}{}", self.scheme(), self.host_header(), self.prefix)
    }
}

/// Parses an Esplora address. No user name, password, query or fragment; the path holds only
/// letters, digits and `-._~/`.
pub fn parse_url(url: &str) -> Result<EsploraUrl, String> {
    if url.len() > MAX_URL {
        return Err(format!("the Esplora address is longer than {MAX_URL} characters"));
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("the Esplora address must start with http:// or https://".to_string());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let prefix = path.trim_end_matches('/').to_string();
    if !prefix.chars().all(|c| c.is_ascii_alphanumeric() || "-._~/".contains(c)) || prefix.contains("//") {
        return Err("the Esplora address's path may hold only letters, digits and -._~/".to_string());
    }
    if prefix.split('/').any(|seg| seg == "." || seg == "..") {
        return Err("the Esplora address's path may not hold . or ..".to_string());
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let end = r.find(']').ok_or("the Esplora address has an unclosed [")?;
        let ip = &r[..end];
        ip.parse::<std::net::Ipv6Addr>().map_err(|_| "the Esplora address's [...] is not an IPv6 address")?;
        (format!("[{ip}]"), &r[end + 1..])
    } else {
        match authority.find(':') {
            Some(i) => (authority[..i].to_string(), &authority[i..]),
            None => (authority.to_string(), ""),
        }
    };
    let host_ok = host.starts_with('[')
        || (!host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'));
    if !host_ok {
        return Err("the Esplora address's host may hold only letters, digits, - and .".to_string());
    }
    let port = match port {
        "" => {
            if https {
                443
            } else {
                80
            }
        }
        p => p
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or("the Esplora address's port is not a port number")?,
    };
    Ok(EsploraUrl { https, host, port, prefix })
}

/// A client of an Esplora server.
pub struct Esplora {
    url: EsploraUrl,
    reach: Reach,
    transport: Transport,
    /// Longest answer accepted, in bytes ([`MAX_RESPONSE`] by default).
    pub max_response: u64,
    /// The first wait before a request refused for load is tried again (1 s by default).
    pub retry_delay: Duration,
    /// Requests answered (each try counts, but one tried again after a failure in passing).
    pub requests: u64,
    /// Longest one request may take, its whole answer ([`REQUEST_TIMEOUT`] by default).
    pub request_timeout: Duration,
    /// Longest a whole reading ([`facts_from`]) may last ([`TIME_LIMIT`] by default); `None`: no limit.
    pub time_limit: Option<Duration>,
    /// The least time between the starts of two requests, whatever the server answers (`None` by
    /// default: the requests follow each other, spaced only after a refusal for load). For a public
    /// server that asks its users to stay under a rate, such as one request a second.
    pub request_interval: Option<Duration>,
    /// Read the chain as it stood at this block of the server's best chain, below its tip (`None` by
    /// default: at the tip). Every history entry above it is left out, as one above the tip is, and
    /// the mempool is not asked: the facts are those of that block.
    pub at_height: Option<u32>,
    /// The most previous transactions a reading fetches for the scripts the listed transactions spend
    /// (`None` by default: every one). Past it, a transaction that would need more is left out of the
    /// facts, which say so ([`crate::script_scan::scan_bounded`]).
    pub max_prevout_fetches: Option<usize>,
    /// What a long reading says meanwhile (on the error output by default).
    pub progress: Progress,
    /// Requests of a reading tried again after a time out or a failure in passing. The facts do not
    /// count them: they are those of a reading without one.
    pub failures_retried: u64,
    /// When the reading under way started; `None` outside one, where nothing is tried again after a
    /// failure (the window's fee estimates and its tip before a broadcast).
    started: Option<Instant>,
    /// The tries the last request took when each failed in passing.
    tried: u32,
    /// Body bytes received.
    pub bytes_in: u64,
    /// Requests tried again after HTTP 429 or 503 (or a tip not found, see [`TIP_NOT_FOUND`]).
    pub retries: u64,
    /// Whether any request went to an address that is not a loopback address.
    pub remote: bool,
    /// Whether the server refused a request for load during this reading, and has not answered
    /// [`CALM_ANSWERS`] requests in a row since without one: the next requests are then spaced by
    /// [`Esplora::retry_delay`] at least.
    paced: bool,
    /// Answers in a row without a refusal for load since the last one.
    calm: u32,
    /// When the last request started.
    last_start: Option<Instant>,
    /// The wait, in seconds, a refusal for load asked for when it ended the reading (more than
    /// [`MAX_RETRY_AFTER`]): its error says it.
    asked_wait: Option<u64>,
}

impl Esplora {
    /// `transport` defaults to sockets for `http://` and `curl` for `https://`.
    pub fn new(url: &str, reach: Reach, transport: Option<Transport>) -> Result<Self, String> {
        let url = parse_url(url)?;
        let transport = transport.unwrap_or(if url.https { Transport::Curl } else { Transport::Socket });
        if url.https && transport == Transport::Socket {
            return Err("the kit holds no TLS code: an https:// address is read through curl".to_string());
        }
        resolve_all(&url.authority(), reach)?;
        Ok(Esplora {
            url,
            reach,
            transport,
            max_response: MAX_RESPONSE,
            retry_delay: Duration::from_secs(1),
            requests: 0,
            request_timeout: REQUEST_TIMEOUT,
            time_limit: Some(TIME_LIMIT),
            request_interval: None,
            at_height: None,
            max_prevout_fetches: None,
            progress: Progress::default(),
            failures_retried: 0,
            started: None,
            tried: 0,
            bytes_in: 0,
            retries: 0,
            remote: false,
            paced: false,
            calm: 0,
            last_start: None,
            asked_wait: None,
        })
    }

    /// Starts a reading: no spacing and no asked wait carried over from an earlier one.
    fn start_reading(&mut self) {
        self.paced = false;
        self.calm = 0;
        self.last_start = None;
        self.asked_wait = None;
        self.tried = 0;
        self.started = Some(Instant::now());
    }

    pub fn url(&self) -> &EsploraUrl {
        &self.url
    }

    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// The body of `GET <prefix><path>`, an answer of status 200; a refusal for load is tried
    /// again up to [`MAX_RETRIES`] times.
    fn get(&mut self, path: &str) -> Result<Vec<u8>, String> {
        match self.answer(path)? {
            (200, body) => Ok(body),
            (status, body) => Err(self.refusal(path, status, &body)),
        }
    }

    /// The error of an answer other than 200 ([`refusal`]), led by the wait the server asked for when
    /// that ended the reading: "the server asks to wait 58 minutes: GET /x: HTTP 429: ...".
    fn refusal(&self, path: &str, status: u16, body: &[u8]) -> String {
        let r = refusal(path, status, body);
        match self.asked_wait {
            Some(secs) if status == 429 || status == 503 || passing_status(status) => {
                format!("{}: {r}", wait_words(secs))
            }
            // Before the status, never after: what follows it is read as the server's words.
            _ if self.tried > 1 && passing_status(status) => {
                format!("tried {} times, run again or read from another server: {r}", self.tried)
            }
            _ => r,
        }
    }

    /// The status and body of `GET <prefix><path>`, a body of status 200 counted in
    /// [`Esplora::bytes_in`]; a refusal for load is tried again up to [`MAX_RETRIES`] times.
    ///
    /// After a refusal for load (429 or 503) the requests that follow, to this server, start
    /// [`Esplora::retry_delay`] apart at least (1 s by default), until [`CALM_ANSWERS`] answers in a
    /// row come without such a refusal; the next refusal spaces them again. A refusal that
    /// carries `Retry-After` (seconds, or an HTTP date) is tried again after that wait instead of the
    /// doubled one when it is [`MAX_RETRY_AFTER`] seconds or less; when it is more, nothing is tried
    /// again and the error says how long the server asks to wait. Without the header, the waits
    /// double from [`Esplora::retry_delay`]. With [`Esplora::request_interval`] set, every request
    /// starts that long after the start of the one before, at least.
    ///
    /// In a reading, a try that timed out or failed in passing is made again up to
    /// [`MAX_FAILURE_RETRIES`] times, the waits doubling from [`Esplora::retry_delay`]; a gateway's
    /// `Retry-After` is read as a refusal for load's is. Every try starts within the reading's time
    /// limit, and keeps the spacing above.
    fn answer(&mut self, path: &str) -> Result<(u16, Vec<u8>), String> {
        let mut wait = self.retry_delay;
        let mut tries = 0;
        let mut failures = 0;
        self.asked_wait = None;
        self.tried = 0;
        loop {
            self.progress.within(self.started, self.time_limit)?;
            let paced = if self.paced { self.retry_delay } else { Duration::ZERO };
            let spacing = paced.max(self.request_interval.unwrap_or(Duration::ZERO));
            if let Some(last) = self.last_start {
                if let Some(rest) = spacing.checked_sub(last.elapsed()) {
                    std::thread::sleep(rest);
                }
            }
            let (status, body, retry_after) = match self.try_once(path) {
                Ok(answer) => answer,
                Err((message, passing)) => {
                    if !passing || self.started.is_none() {
                        return Err(message);
                    }
                    if failures == MAX_FAILURE_RETRIES {
                        return Err(gave_up(&message, failures + 1));
                    }
                    failures += 1;
                    // The path names a script of the wallet: the line says what failed, not where.
                    let what = message.split_once(": ").map_or(message.as_str(), |(_, what)| what);
                    self.try_again(what, backoff(self.retry_delay, failures), failures);
                    continue;
                }
            };
            self.requests += 1;
            self.progress.answered(1);
            if status != 429 && status != 503 && self.paced {
                self.calm += 1;
                if self.calm >= CALM_ANSWERS {
                    self.paced = false;
                }
            }
            if status == 429 || status == 503 {
                self.paced = true;
                self.calm = 0;
                let asked = retry_after.as_deref().and_then(retry_after_secs);
                if let Some(secs) = asked.filter(|s| *s > MAX_RETRY_AFTER) {
                    self.asked_wait = Some(secs);
                    return Ok((status, body));
                }
                if tries < MAX_RETRIES {
                    tries += 1;
                    self.retries += 1;
                    std::thread::sleep(asked.map_or(wait, Duration::from_secs));
                    wait *= 2;
                    continue;
                }
            }
            if passing_status(status) && self.started.is_some() {
                let asked = retry_after.as_deref().and_then(retry_after_secs);
                if let Some(secs) = asked.filter(|s| *s > MAX_RETRY_AFTER) {
                    self.asked_wait = Some(secs);
                    return Ok((status, body));
                }
                if failures < MAX_FAILURE_RETRIES {
                    failures += 1;
                    // Not counted, as a try without an answer is not: the facts are those of a
                    // reading without the failure.
                    self.requests -= 1;
                    let wait = asked.map_or_else(|| backoff(self.retry_delay, failures), Duration::from_secs);
                    self.try_again(&format!("HTTP {status}"), wait, failures);
                    continue;
                }
                self.tried = failures + 1;
            }
            if status == 200 {
                self.bytes_in += body.len() as u64;
            }
            return Ok((status, body));
        }
    }

    /// Counts and says a failure in passing, then waits before the next try.
    fn try_again(&mut self, what: &str, wait: Duration, failures: u32) {
        self.failures_retried += 1;
        self.progress.retried(what, wait, failures);
        std::thread::sleep(wait);
    }

    /// One try of `GET <prefix><path>`, at the first address of the server that can be reached: its
    /// answer, or why none came and whether that may pass.
    fn try_once(&mut self, path: &str) -> Result<Answer, (String, bool)> {
        // A server that has answered and now cannot be reached fails in passing; one that never did
        // is most often a wrong address, said at once.
        let answered = self.requests > 0 || self.failures_retried > 0;
        let authority = self.url.authority();
        let socks = resolve_all(&authority, self.reach).map_err(|e| {
            let passing = answered && !e.contains("is not on this machine");
            (e, passing)
        })?;
        // Any address of the name may be the one that answers: the facts say remote when one is.
        self.remote |= socks.iter().any(|sock| !sock.ip().is_loopback());
        let full = format!("{}{path}", self.url.prefix);
        self.last_start = Some(Instant::now());
        let mut passing = None;
        first_reached(&authority, &socks, |sock| {
            let got = match self.transport {
                Transport::Socket => self.get_socket(sock, &full),
                Transport::Curl => self.get_curl(sock, &full),
            };
            got.map_err(|trouble| {
                if matches!(trouble.attempt, Attempt::Failed(_)) {
                    passing = Some(trouble.passing);
                }
                trouble.attempt
            })
        })
        .map(|(_, answer)| answer)
        // No address reached at all: `passing` was never set.
        .map_err(|e| (e, passing.unwrap_or(answered)))
    }

    /// One request at `sock`: [`Attempt::Unreached`] when no connection could be made.
    fn get_socket(&self, sock: SocketAddr, path: &str) -> Result<Answer, Trouble> {
        let s = TcpStream::connect_timeout(&sock, Duration::from_secs(10).min(self.request_timeout))
            .map_err(|e| Trouble::unreached(e.to_string()))?;
        self.read_socket(s, path)
    }

    fn read_socket(&self, mut s: TcpStream, path: &str) -> Result<Answer, Trouble> {
        use std::io::Write;
        let failed = |e: std::io::Error| Trouble::passing(format!("GET {path}: {e}"));
        s.set_write_timeout(Some(self.request_timeout)).map_err(failed)?;
        write!(
            s,
            "GET {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: btc-migration-kit\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.url.host_header()
        )
        .map_err(failed)?;
        let mut buf = Vec::new();
        // The header's few hundred bytes on top of the longest body.
        let cap = self.max_response + 16 * 1024;
        let answer = Bounded::new(s, self.request_timeout, self.request_timeout);
        answer.take(cap + 1).read_to_end(&mut buf).map_err(failed)?;
        if buf.len() as u64 > cap {
            return Err(Trouble::lasting(format!(
                "GET {path}: the answer is longer than {} bytes; refused",
                self.max_response
            )));
        }
        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| Trouble::passing(format!("GET {path}: no HTTP header")))?;
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let mut body = buf[split + 4..].to_vec();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Trouble::passing(format!("GET {path}: no HTTP status")))?;
        let mut length = None;
        let mut chunked = false;
        let mut retry_after = None;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let (k, v) = (k.trim(), v.trim());
                if k.eq_ignore_ascii_case("content-length") {
                    length = Some(
                        v.parse::<usize>().map_err(|_| Trouble::lasting(format!("GET {path}: bad Content-Length")))?,
                    );
                } else if k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else if k.eq_ignore_ascii_case("retry-after") {
                    retry_after = Some(v.to_string());
                }
            }
        }
        if chunked {
            body = dechunk(&body)
                .ok_or_else(|| Trouble::passing(format!("GET {path}: a chunked answer that does not parse")))?;
        } else if let Some(n) = length {
            if n != body.len() {
                return Err(Trouble::passing(format!("GET {path}: {} bytes received, {n} announced", body.len())));
            }
        }
        if body.len() as u64 > self.max_response {
            return Err(Trouble::lasting(format!(
                "GET {path}: the answer is longer than {} bytes; refused",
                self.max_response
            )));
        }
        Ok((status, body, retry_after))
    }

    /// One request at `sock` through `curl`: [`Attempt::Unreached`] when curl could connect to no
    /// address ([`curl_unreached`]).
    fn get_curl(&self, sock: SocketAddr, path: &str) -> Result<Answer, Trouble> {
        let (exit, err, mut out) = self.run_curl(sock, path).map_err(Trouble::lasting)?;
        if !exit.success() {
            let code = exit.code().unwrap_or(-1);
            if code == 63 {
                return Err(Trouble::lasting(format!(
                    "GET {path}: the answer is longer than {} bytes; refused",
                    self.max_response
                )));
            }
            let message = format!("GET {path}: curl failed ({code}): {}", err.lines().next().unwrap_or("").trim());
            return Err(if curl_unreached(code, &err) {
                Trouble::unreached(message)
            } else if CURL_PASSING.contains(&code) {
                Trouble::passing(message)
            } else {
                Trouble::lasting(message)
            });
        }
        // The body, then the Retry-After header's value (empty without it; the format itself from a
        // curl older than 7.84, which does not know it), then the status: two lines `-w` adds.
        let no_status = || Trouble::lasting(format!("GET {path}: curl gave no status"));
        let cut = out.iter().rposition(|b| *b == b'\n').ok_or_else(no_status)?;
        let status: u16 =
            std::str::from_utf8(&out[cut + 1..]).ok().and_then(|s| s.trim().parse().ok()).ok_or_else(no_status)?;
        out.truncate(cut);
        let mut retry_after = None;
        if let Some(cut) = out.iter().rposition(|b| *b == b'\n') {
            retry_after = std::str::from_utf8(&out[cut + 1..])
                .ok()
                .map(str::trim)
                .filter(|v| !v.is_empty() && !v.contains('%'))
                .map(str::to_string);
            out.truncate(cut);
        }
        Ok((status, out, retry_after))
    }

    /// Runs curl for one request: its exit, the start of its error output, and its output.
    fn run_curl(&self, sock: SocketAddr, path: &str) -> Result<(ExitStatus, String, Vec<u8>), String> {
        let url = format!("{}://{}{path}", self.url.scheme(), self.url.host_header());
        let mut cmd = Command::new("curl");
        // -q first: no .curlrc. No redirect, no other protocol, bounded in time and size.
        cmd.args(["-q", "-sS", "--globoff", "--max-redirs", "0", "--connect-timeout", "10"])
            .args(["--max-time", &self.request_timeout.as_secs_f64().to_string()])
            .args(["--proto", if self.url.https { "=https" } else { "=http" }])
            .args(["--max-filesize", &self.max_response.to_string()])
            .args(["-A", "btc-migration-kit", "-o", "-", "-w", CURL_WRITE_OUT]);
        if self.url.host.parse::<IpAddr>().is_err() && !self.url.host.starts_with('[') {
            // The address checked by `resolve_all`, so curl does not resolve the name again.
            let ip = match sock.ip() {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            cmd.args(["--resolve", &format!("{}:{}:{ip}", self.url.host, self.url.port)]);
        }
        cmd.arg(&url).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            format!("an https:// address is read through curl, which could not be run: {e}; install curl or use a local http:// Esplora")
        })?;
        let mut out = Vec::new();
        let cap = self.max_response.saturating_add(CURL_TRAILER_MAX);
        let read = child.stdout.take().ok_or("curl: no output")?.take(cap.saturating_add(1)).read_to_end(&mut out);
        if let Err(e) = read {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("GET {path}: reading curl's output: {e}"));
        }
        if out.len() as u64 > cap {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("GET {path}: the answer is longer than {} bytes; refused", self.max_response));
        }
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = (&mut e).take(4096).read_to_string(&mut err);
        }
        let exit = child.wait().map_err(|e| format!("curl: {e}"))?;
        Ok((exit, err, out))
    }

    fn get_json(&mut self, path: &str) -> Result<Value, String> {
        let body = self.get(path)?;
        serde_json::from_slice(&body).map_err(|_| format!("GET {path}: not JSON"))
    }

    fn get_text(&mut self, path: &str) -> Result<String, String> {
        let body = self.get(path)?;
        let text = String::from_utf8(body).map_err(|_| format!("GET {path}: not text"))?;
        Ok(text.trim().to_string())
    }

    /// The server's fee estimates (`GET /fee-estimates`): for each confirmation target, in blocks,
    /// the fee rate in sat/vB it expects to confirm within it, in the order of the targets. A target
    /// or a rate that is not a number is left out; an empty list when the server has none (a regtest
    /// server). An estimate is the server's guess, never a fact the kit checks.
    ///
    /// mempool.space answers this path, which it calls deprecated, with the status 203
    /// (Non-Authoritative Information) and the estimates in the body: a 203 is read here as a 200.
    /// Every other path still takes a 200 only.
    pub fn fee_estimates(&mut self) -> Result<Vec<(u32, f64)>, String> {
        const PATH: &str = "/fee-estimates";
        let body = match self.answer(PATH)? {
            (200 | 203, body) => body,
            (status, body) => return Err(self.refusal(PATH, status, &body)),
        };
        let v: Value = serde_json::from_slice(&body).map_err(|_| format!("GET {PATH}: not JSON"))?;
        let map = v.as_object().ok_or("GET /fee-estimates: not an object of targets")?;
        let mut out: Vec<(u32, f64)> = map
            .iter()
            .filter_map(|(k, r)| Some((k.parse::<u32>().ok()?, r.as_f64().filter(|r| r.is_finite() && *r > 0.0)?)))
            .collect();
        out.sort_by_key(|(target, _)| *target);
        Ok(out)
    }

    /// The hash of the block at `height` on the server's chain.
    pub fn hash_at(&mut self, height: u32) -> Result<BlockHash, String> {
        let text = self.get_text(&format!("/block-height/{height}"))?;
        BlockHash::from_str(&text).map_err(|_| format!("block-height {height}: not a block hash"))
    }

    /// The server's tip: its hash, then the height of the block of that hash. A server whose machines
    /// are not all at the same height may name a tip one of them has not seen yet: a 404 for that
    /// block is tried again as a refusal for load, up to [`MAX_RETRIES`] times ([`TIP_NOT_FOUND`]).
    pub fn tip(&mut self) -> Result<ChainTip, String> {
        let text = self.get_text("/blocks/tip/hash")?;
        let hash = BlockHash::from_str(&text).map_err(|_| "tip: not a block hash")?;
        let path = format!("/block/{hash}");
        let (mut wait, mut tries) = (self.retry_delay, 0);
        let body = loop {
            match self.answer(&path)? {
                (200, body) => break body,
                (404, _) if tries < MAX_RETRIES => {
                    tries += 1;
                    self.retries += 1;
                    std::thread::sleep(wait);
                    wait *= 2;
                }
                (404, _) => {
                    return Err(format!(
                        "the Esplora server named block {hash} {TIP_NOT_FOUND}, {} times (404): its machines are \
                         not all at the same height; run again",
                        MAX_RETRIES + 1
                    ))
                }
                (status, body) => return Err(self.refusal(&path, status, &body)),
            }
        };
        let v: Value = serde_json::from_slice(&body).map_err(|_| format!("GET {path}: not JSON"))?;
        if v.get("id").and_then(Value::as_str) != Some(text.as_str()) {
            return Err("tip: the block the server describes is not the tip it named".to_string());
        }
        let height = v.get("height").and_then(Value::as_u64).ok_or("tip: no height")?;
        let height = u32::try_from(height).map_err(|_| "tip: height out of range")?;
        Ok(ChainTip { height, hash })
    }

    /// The transactions the server lists as waiting in its mempool for the script `s`
    /// (`/scripthash/<hash>/txs/mempool`): their txids. A server without that route (HTTP 404) says
    /// nothing of its mempool.
    fn mempool(&mut self, s: &ScriptBuf) -> Result<Vec<Txid>, String> {
        let path = format!("/scripthash/{}/txs/mempool", esplora_scripthash(s));
        let body = match self.answer(&path)? {
            (200, body) => body,
            (404, _) => return Ok(Vec::new()),
            (status, body) => return Err(self.refusal(&path, status, &body)),
        };
        let v: Value = serde_json::from_slice(&body).map_err(|_| format!("GET {path}: not JSON"))?;
        let list = v.as_array().ok_or("mempool: not a list")?;
        list.iter()
            .map(|e| {
                let txid = e.get("txid").and_then(Value::as_str).ok_or("mempool: an entry without txid")?;
                Txid::from_str(txid).map_err(|_| "mempool: a bad txid".to_string())
            })
            .collect()
    }

    fn history(&mut self, s: &ScriptBuf, tip_height: u32) -> Result<History, String> {
        let sh = esplora_scripthash(s);
        let mut h = History::default();
        let mut seen: BTreeSet<Txid> = BTreeSet::new();
        let mut last: Option<Txid> = None;
        loop {
            let path = match last {
                None => format!("/scripthash/{sh}/txs/chain"),
                Some(t) => format!("/scripthash/{sh}/txs/chain/{t}"),
            };
            let page = self.get_json(&path)?;
            let page = page.as_array().ok_or("history: not a list")?;
            if page.is_empty() {
                return Ok(h);
            }
            for e in page {
                let txid = e.get("txid").and_then(Value::as_str).ok_or("history: an entry without txid")?;
                let txid = Txid::from_str(txid).map_err(|_| "history: a bad txid")?;
                if !seen.insert(txid) {
                    // A tip that moved shifts the pages; anything else is a server that loops.
                    return Err(format!("history: the server lists {txid} twice for one script; run again"));
                }
                let status = e.get("status").ok_or("history: an entry without status")?;
                let confirmed = status.get("confirmed").and_then(Value::as_bool).ok_or("history: no confirmed flag")?;
                let height = status.get("block_height").and_then(Value::as_u64);
                match (confirmed, height) {
                    (true, Some(height)) if height >= 1 && height <= u64::from(tip_height) => {
                        h.confirmed.push((txid, height as u32))
                    }
                    (true, None) => return Err("history: a confirmed entry without block_height".to_string()),
                    // In the mempool, or in a block above the tip read at the start.
                    _ => h.unconfirmed += 1,
                }
                last = Some(txid);
            }
            if seen.len() > MAX_HISTORY {
                return Err(format!(
                    "history: a script with more than {MAX_HISTORY} transactions; read it in full mode"
                ));
            }
        }
    }
}

/// The error of an answer other than 200: its status and the start of its body (400 bytes, room for
/// the 300 characters of a server's words the window keeps), control characters blanked.
fn refusal(path: &str, status: u16, body: &[u8]) -> String {
    let start = String::from_utf8_lossy(&body[..body.len().min(MAX_SERVER_WORDS)]);
    format!("GET {path}: HTTP {status}: {}", server_text(&start, MAX_SERVER_WORDS))
}

/// The wait a `Retry-After` value asks for, in seconds from now: a number of seconds, or an HTTP date
/// (`Sun, 06 Nov 1994 08:49:37 GMT`, RFC 9110's IMF-fixdate), a date already past being no wait.
/// None for anything else: the refusal is then taken as one without the header.
pub fn retry_after_secs(value: &str) -> Option<u64> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(value.parse::<u64>().unwrap_or(u64::MAX));
    }
    let at = http_date(value)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(at.saturating_sub(now))
}

/// The Unix time of an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn http_date(value: &str) -> Option<u64> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    let [weekday, day, month, year, time, "GMT"] = parts.as_slice() else { return None };
    if !weekday.ends_with(',') || day.len() != 2 || year.len() != 4 {
        return None;
    }
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = MONTHS.iter().position(|m| m == month)? as u64 + 1;
    let (day, year): (u64, u64) = (day.parse().ok()?, year.parse().ok()?);
    let hms: Vec<u64> = time.split(':').map(|x| x.parse().ok().filter(|_| x.len() == 2)).collect::<Option<_>>()?;
    let [h, m, sec] = hms.as_slice() else { return None };
    if !(1..=31).contains(&day) || year < 1970 || *h > 23 || *m > 59 || *sec > 60 {
        return None;
    }
    // Days since 1970-01-01 of a date of the Gregorian calendar (H. Hinnant's days_from_civil).
    let (y, mp) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let (era, yoe) = (y / 400, y % 400);
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146_097 + doe).checked_sub(719_468)?;
    Some(days * 86_400 + h * 3_600 + m * 60 + sec)
}

/// "the server asks to wait N minutes", `secs` rounded up to whole minutes.
fn wait_words(secs: u64) -> String {
    match secs.div_ceil(60) {
        1 => "the server asks to wait 1 minute".to_string(),
        n => format!("the server asks to wait {n} minutes"),
    }
}

/// Whether curl's exit `code` and error output `err` say that no connection could be made, so
/// nothing reached the server: 7 (could not connect), or 28 (a timeout) during the connection. A
/// timeout once connected, a TLS failure or any other failure is the server's, never tried elsewhere.
pub fn curl_unreached(code: i32, err: &str) -> bool {
    code == 7 || (code == 28 && err.contains("Failed to connect"))
}

/// The end of a chunk's size line and of its data (RFC 9112, section 7.1).
const CRLF: &[u8; 2] = b"\r\n";

/// Decodes a body sent with `Transfer-Encoding: chunked`; `None` when it does not parse. Every size
/// is the server's: none is added to before it is checked against the bytes received.
fn dechunk(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let size_line_end = rest.windows(CRLF.len()).position(|pair| pair == CRLF)?;
        let size_line = std::str::from_utf8(rest.get(..size_line_end)?).ok()?;
        // A chunk extension (";name=value") follows the size and is ignored.
        let size_hex = size_line.split(';').next()?.trim();
        let chunk_bytes = usize::from_str_radix(size_hex, 16).ok()?;
        rest = rest.get(size_line_end + CRLF.len()..)?;
        if chunk_bytes == 0 {
            return Some(body);
        }
        let chunk = rest.get(..chunk_bytes)?;
        let chunk_end = chunk_bytes.checked_add(CRLF.len())?;
        if rest.get(chunk_bytes..chunk_end)? != CRLF {
            return None;
        }
        body.extend_from_slice(chunk);
        rest = rest.get(chunk_end..)?;
    }
}

impl ScriptIndex for Esplora {
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String> {
        self.progress.step("script histories", "read", scripts.len());
        scripts
            .iter()
            .map(|s| {
                let h = self.history(s, tip_height);
                self.progress.advance(1);
                h
            })
            .collect()
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        if !txids.is_empty() {
            self.progress.step("transactions", "read", txids.len());
        }
        txids
            .iter()
            .map(|t| {
                let raw = self.get(&format!("/tx/{t}/raw"));
                self.progress.advance(1);
                raw
            })
            .collect()
    }

    fn progress(&self) -> Option<&Progress> {
        Some(&self.progress)
    }

    fn mempool_txids(&mut self, script: &ScriptBuf) -> Result<Vec<Txid>, String> {
        // A reading of a block below the tip says nothing of what waits to be mined now.
        if self.at_height.is_some() {
            return Ok(Vec::new());
        }
        self.mempool(script)
    }

    fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        let hash = self.hash_at(height)?;
        let hex = self.get_text(&format!("/block/{hash}/header"))?;
        let bytes = Vec::<u8>::from_hex(&hex).map_err(|_| format!("header {hash}: not hex"))?;
        let header: bitcoin::block::Header =
            bitcoin::consensus::deserialize(&bytes).map_err(|_| format!("header {hash}: not a block header"))?;
        if header.block_hash() != hash {
            return Err(format!("the header the server gives for block {hash} is another block's"));
        }
        Ok(header)
    }

    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &bitcoin::block::Header) -> Result<bool, String> {
        let (at, pos, branch) = self.merkle_proof(txid)?;
        if at != u64::from(height) {
            return Err(format!(
                "the server puts {txid} at height {height} in the history and at {at} in its Merkle proof"
            ));
        }
        Ok(branch_proves(txid, pos, &branch, header))
    }

    fn coinbase(&mut self, height: u32, header: &bitcoin::block::Header) -> Result<bitcoin::Transaction, String> {
        let hash = header.block_hash();
        let text = self.get_text(&format!("/block/{hash}/txid/0"))?;
        let txid = Txid::from_str(&text).map_err(|_| format!("block {hash}: its first txid is not a txid"))?;
        let raw = self.get(&format!("/tx/{txid}/raw"))?;
        let first = work::first_transaction(&raw, &txid, height)?;
        let (at, pos, branch) = self.merkle_proof(&txid)?;
        if at != u64::from(height) || pos != 0 || !branch_proves(&txid, 0, &branch, header) {
            return Err(format!("the server's Merkle proof does not put {txid} first in the block at height {height}"));
        }
        Ok(first)
    }
}

impl Esplora {
    /// The server's Merkle proof of `txid` (`/tx/<txid>/merkle-proof`): the height it gives, the
    /// position in the block, and the branch in internal byte order.
    fn merkle_proof(&mut self, txid: &Txid) -> Result<(u64, u64, Vec<[u8; 32]>), String> {
        let v = self.get_json(&format!("/tx/{txid}/merkle-proof"))?;
        let at = v.get("block_height").and_then(Value::as_u64).ok_or("merkle-proof: no block_height")?;
        let pos = v.get("pos").and_then(Value::as_u64).ok_or("merkle-proof: no pos")?;
        let branch = branch_of_answer(&v, "merkle-proof")?;
        Ok((at, pos, branch))
    }
}

pub struct EsploraOptions {
    pub esplora: String,
    pub reach: Reach,
    pub network: Network,
    pub gap_limit: u32,
    pub neighbours: bool,
    /// `None`: sockets for `http://`, `curl` for `https://`.
    pub transport: Option<Transport>,
}

/// Writes the facts; returns a one-line summary.
pub fn facts(parsed: &[ParsedDescriptor], o: &EsploraOptions) -> Result<(Value, String), String> {
    let mut es = Esplora::new(&o.esplora, o.reach, o.transport)?;
    facts_from(&mut es, parsed, o.network, o.gap_limit, o.neighbours)
}

/// [`facts`] with a client already made (its bounds set by the caller).
pub fn facts_from(
    es: &mut Esplora,
    parsed: &[ParsedDescriptor],
    network: Network,
    gap_limit: u32,
    neighbours: bool,
) -> Result<(Value, String), String> {
    es.start_reading();
    let beat = es.progress.begin("esplora", "request");
    let written = read_facts(es, parsed, network, gap_limit, neighbours);
    drop(beat);
    es.started = None;
    written
}

fn read_facts(
    es: &mut Esplora,
    parsed: &[ParsedDescriptor],
    network: Network,
    gap_limit: u32,
    neighbours: bool,
) -> Result<(Value, String), String> {
    let genesis = es.hash_at(0)?;
    if genesis != bitcoin::constants::genesis_block(network).block_hash() {
        return Err(format!(
            "the Esplora server's chain is not {}: its genesis block is {genesis}",
            network_name(network)
        ));
    }
    let tip = match es.at_height {
        None => {
            let tip = es.tip()?;
            check_tip(&mut *es, network, &tip)?;
            tip
        }
        Some(height) => {
            let top = es.tip()?;
            if height > top.height {
                return Err(format!("block {height} is above the Esplora server's tip, block {}", top.height));
            }
            check_tip(&mut *es, network, &top)?;
            let block = ChainTip { height, hash: es.hash_at(height)? };
            check_past_block(&mut *es, network, &block)?;
            block
        }
    };
    let bound = es.max_prevout_fetches;
    let found = scan_bounded(&mut *es, parsed, gap_limit, neighbours, tip.height, network, bound)?;
    let left_out = found.left_out_words();
    if let Some(words) = &left_out {
        es.progress.note(words);
    }
    // Pages read at several moments. A block added on top shifts nothing: every entry above the
    // first tip was left out, and pages follow the last txid seen. A chain that changed at or below
    // the first tip (a reorganisation) may have, and fails the reading.
    let tip_now = es.tip()?;
    if tip_now != tip && !holds_block(&tip_now, &tip, |height| es.hash_at(height))? {
        return Err(format!(
            "the Esplora server's chain changed at or below block {} while it was read (a reorganisation); run again",
            tip.height
        ));
    }
    let server = es.url().to_string();
    let provenance = Provenance {
        mode: "light",
        server_kind: "esplora",
        server: server.clone(),
        software: None,
        remote: es.remote,
        scripts_asked: (found.wallet_scripts + found.neighbour_scripts) as u64,
        neighbour_scripts_asked: found.neighbour_scripts as u64,
        merkle_proofs_checked: found.merkle_checked,
        unconfirmed_ignored: found.unconfirmed,
    };
    let source = format!(
        "light mode: Esplora server {server}{}, indexed by script, so the history is partial. \
         {}{} wallet scripts asked{}; {} requests, {} bytes received{}; {} {} ignored{}. \
         The server saw every script asked{}.{}",
        if es.transport() == Transport::Curl { " (read through curl)" } else { "" },
        match es.at_height {
            Some(h) => format!("read as the chain stood at block {h}, below the server's tip; "),
            None => String::new(),
        },
        found.wallet_scripts,
        if neighbours {
            format!(
                ", and {} neighbour scripts (other encodings and wrappers of their keys and scripts), {} with history",
                found.neighbour_scripts, found.neighbours_with_history
            )
        } else {
            ", no neighbour scripts".to_string()
        },
        es.requests,
        es.bytes_in,
        if es.retries > 0 { format!(", {} tried again after a refusal for load", es.retries) } else { String::new() },
        found.unconfirmed,
        if es.at_height.is_some() {
            "history entries above that block or unconfirmed"
        } else {
            "unconfirmed history entries"
        },
        match found.mempool_spends.len() {
            0 => String::new(),
            n => format!(
                "; {n} unspent outputs already spent by a transaction waiting in the mempool, as the server says \
                 (mempool_spends: named to the person, never counted)"
            ),
        },
        if es.remote { ", and it is not on this machine: its operator can link them" } else { "" },
        left_out.map(|w| format!(" {w}.")).unwrap_or_default()
    );
    let summary = format!(
        "esplora: tip {} ({}); {}, {}, {} listed and checked by Merkle proof, {}; {}{}",
        tip.height,
        tip.hash,
        counted(found.wallet_scripts as u64, "wallet script", "wallet scripts"),
        counted(found.neighbour_scripts as u64, "neighbour script", "neighbour scripts"),
        counted(found.transactions.len() as u64, "transaction", "transactions"),
        counted(found.utxos.len() as u64, "unspent output", "unspent outputs"),
        counted(es.requests, "request", "requests"),
        match found.left_out {
            0 => String::new(),
            n => format!(
                "; {} (--max-prevout-fetches)",
                counted(n as u64, "transaction left out", "transactions left out")
            ),
        }
    );
    let mut facts = json!({
        "format": "chain-facts/1",
        "network": network_name(network),
        "tip": {"height": tip.height, "hash": tip.hash.to_string()},
        "history": "partial",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": found.utxos,
        "transactions": found.transactions,
    });
    // Only when the server lists one: facts without them are written as before.
    found.write_mempool(&mut facts);
    Ok((facts, summary))
}
