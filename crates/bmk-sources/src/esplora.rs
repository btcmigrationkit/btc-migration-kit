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
//! A script whose history passes [`Esplora::history_limit`] (100,000 transactions by default) is not
//! read whole: at the tip, the server's counts of it (`/scripthash/<hash>`, `chain_stats`) go into the
//! facts (`scripts[].spend_count`: a spend shows the key of a P2PKH, P2WPKH, P2SH or P2WSH script),
//! and its unspent outputs (`/scripthash/<hash>/utxo`) are proven like any listed transaction; the
//! facts' `source` says that its history itself was not read. At a past block those counts are not
//! that block's: the reading is refused, saying to read at the tip or in full mode.
//!
//! A public instance sees every script the wallet asks about, and its operator can link them: the
//! address is refused unless the caller allows a remote server, and the facts then say so. A
//! server can also leave a transaction out: a Merkle proof shows that a transaction is in a block,
//! never that no other one is. Only a full index of the chain (full mode) closes that.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, Network, ScriptBuf, Txid};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::Value;

use crate::calendar::{self, SECONDS_PER_DAY, SECONDS_PER_HOUR, SECONDS_PER_MINUTE};
use crate::http::{field_values, split_answer, status_of, HTTP_OK, HTTP_SERVICE_UNAVAILABLE};
use crate::merkle::branch_of_answer;
use crate::patience::{backoff, gave_up, Bounded, Progress, MAX_FAILURE_RETRIES, TIME_LIMIT};
use crate::script_scan::{
    branch_proves, check_past_block, check_tip, holds_block, scan_bounded, CountedHistory, History, Scanned,
    ScriptIndex,
};
use crate::{counted, first_reached, resolve_all, server_text, work, Attempt, Reach, MAX_SERVER_WORDS};

/// Longest answer accepted, in bytes (a page of 25 transactions in JSON, a raw transaction).
pub const MAX_RESPONSE: u64 = 64 << 20;
/// Most history entries read for one script ([`Esplora::history_limit`] by default): beyond, a
/// reading at the tip counts the script's history instead of reading it (BMK-PQX-01), and a reading
/// at a past block fails (use full mode).
pub const MAX_HISTORY: usize = 100_000;
/// History entries read for one script after which the server's counts are asked: a script far past
/// [`Esplora::history_limit`] is then counted without its whole history read first.
const COUNTS_ASKED_AT: usize = 1_000;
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
/// Longest wait for a connection to the server, by the sockets and by curl alike (never more than
/// the request's own timeout).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The first wait before a request refused for load is tried again, by default.
const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(1);
/// Room for an answer's header on top of the longest body, read through the sockets: a header is a
/// few hundred bytes.
const HEADER_ROOM_BYTES: u64 = 16 * 1024;
/// The most bytes of curl's error output read: its first line is all an error shows.
const CURL_ERROR_OUTPUT_BYTES: u64 = 4096;
/// curl's exit code when the answer is longer than `--max-filesize` (`CURLE_FILESIZE_EXCEEDED`).
const CURL_FILE_TOO_LARGE: i32 = 63;
/// curl's exit code when it could not connect (`CURLE_COULDNT_CONNECT`).
const CURL_COULD_NOT_CONNECT: i32 = 7;
/// curl's exit code of a time out (`CURLE_OPERATION_TIMEDOUT`).
const CURL_TIMED_OUT: i32 = 28;
/// The exit code said for a curl stopped by a signal, which has none.
const NO_EXIT_CODE: i32 = -1;
/// The ports of an address that names none (RFC 9110, sections 4.2.1 and 4.2.2).
const HTTPS_DEFAULT_PORT: u16 = 443;
const HTTP_DEFAULT_PORT: u16 = 80;
/// The statuses the client reads apart from 200 (RFC 9110, section 15; RFC 6585 for 429).
const HTTP_NON_AUTHORITATIVE: u16 = 203;
const HTTP_NOT_FOUND: u16 = 404;
const HTTP_TOO_MANY_REQUESTS: u16 = 429;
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

/// Whether `status` is a refusal for load: too many requests, or a server unavailable for a while.
fn is_load_refusal(status: u16) -> bool {
    status == HTTP_TOO_MANY_REQUESTS || status == HTTP_SERVICE_UNAVAILABLE
}

/// The error of an answer too long to be read.
fn too_long(path: &str, max_response: u64) -> String {
    format!("GET {path}: the answer is longer than {max_response} bytes; refused")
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
#[must_use]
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
    #[must_use]
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    fn scheme(&self) -> &'static str {
        if self.https {
            return "https";
        }
        "http"
    }

    fn has_default_port(&self) -> bool {
        self.port == default_port(self.https)
    }

    /// The `Host` header's value.
    fn host_header(&self) -> String {
        if self.has_default_port() {
            return self.host.clone();
        }
        self.authority()
    }
}

fn default_port(https: bool) -> u16 {
    if https {
        return HTTPS_DEFAULT_PORT;
    }
    HTTP_DEFAULT_PORT
}

impl std::fmt::Display for EsploraUrl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}://{}{}", self.scheme(), self.host_header(), self.prefix)
    }
}

/// Parses an Esplora address. No user name, password, query or fragment; the path holds only
/// letters, digits and `-._~/`.
///
/// # Errors
///
/// When the address is too long, of another scheme, or its path, host or port is not of that form.
pub fn parse_url(url: &str) -> Result<EsploraUrl, String> {
    if url.len() > MAX_URL {
        return Err(format!("the Esplora address is longer than {MAX_URL} characters"));
    }
    let (https, after_scheme) = split_scheme(url)?;
    let (authority, path) = match after_scheme.find('/') {
        Some(slash) => (&after_scheme[..slash], &after_scheme[slash..]),
        None => (after_scheme, ""),
    };
    let prefix = path.trim_end_matches('/').to_string();
    check_prefix(&prefix)?;
    let (host, port_part) = split_host(authority)?;
    let is_host_valid = host.starts_with('[')
        || (!host.is_empty()
            && host.chars().all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '.'));
    if !is_host_valid {
        return Err("the Esplora address's host may hold only letters, digits, - and .".to_string());
    }
    let port = parse_port(port_part, https)?;
    Ok(EsploraUrl { https, host, port, prefix })
}

/// Whether the address is `https://`, and what follows its scheme.
fn split_scheme(url: &str) -> Result<(bool, &str), String> {
    if let Some(after_scheme) = url.strip_prefix("https://") {
        return Ok((true, after_scheme));
    }
    if let Some(after_scheme) = url.strip_prefix("http://") {
        return Ok((false, after_scheme));
    }
    Err("the Esplora address must start with http:// or https://".to_string())
}

/// Refuses a path that could leave the prefix or hold more than plain segments.
fn check_prefix(prefix: &str) -> Result<(), String> {
    let has_plain_characters =
        prefix.chars().all(|character| character.is_ascii_alphanumeric() || "-._~/".contains(character));
    if !has_plain_characters || prefix.contains("//") {
        return Err("the Esplora address's path may hold only letters, digits and -._~/".to_string());
    }
    if prefix.split('/').any(|segment| segment == "." || segment == "..") {
        return Err("the Esplora address's path may not hold . or ..".to_string());
    }
    Ok(())
}

/// The host of an authority (an IPv6 address in brackets kept so), and what follows it (`:port` or
/// nothing).
fn split_host(authority: &str) -> Result<(String, &str), String> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket.find(']').ok_or("the Esplora address has an unclosed [")?;
        let address = &after_bracket[..end];
        address.parse::<std::net::Ipv6Addr>().map_err(|_| "the Esplora address's [...] is not an IPv6 address")?;
        return Ok((format!("[{address}]"), &after_bracket[end + 1..]));
    }
    match authority.find(':') {
        Some(colon) => Ok((authority[..colon].to_string(), &authority[colon..])),
        None => Ok((authority.to_string(), "")),
    }
}

/// The port of `:port`, or the scheme's default port when nothing follows the host.
fn parse_port(port_part: &str, https: bool) -> Result<u16, String> {
    if port_part.is_empty() {
        return Ok(default_port(https));
    }
    let port = port_part.strip_prefix(':').and_then(|digits| digits.parse::<u16>().ok()).filter(|port| *port != 0);
    port.ok_or_else(|| "the Esplora address's port is not a port number".to_string())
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
    /// Most history entries read for one script ([`MAX_HISTORY`] by default). Past it, a reading at
    /// the tip asks the server's counts of the script and its unspent outputs instead
    /// ([`crate::script_scan::CountedHistory`]); a reading at a past block fails, the counts being
    /// the tip's.
    pub history_limit: usize,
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
    ///
    /// # Errors
    ///
    /// When the address does not parse, names `https://` with sockets, or cannot be used under
    /// `reach`.
    pub fn new(url: &str, reach: Reach, transport: Option<Transport>) -> Result<Self, String> {
        let url = parse_url(url)?;
        let default_transport = if url.https { Transport::Curl } else { Transport::Socket };
        let transport = transport.unwrap_or(default_transport);
        if url.https && transport == Transport::Socket {
            return Err("the kit holds no TLS code: an https:// address is read through curl".to_string());
        }
        resolve_all(&url.authority(), reach)?;
        Ok(Esplora {
            url,
            reach,
            transport,
            max_response: MAX_RESPONSE,
            retry_delay: DEFAULT_RETRY_DELAY,
            requests: 0,
            request_timeout: REQUEST_TIMEOUT,
            time_limit: Some(TIME_LIMIT),
            request_interval: None,
            at_height: None,
            max_prevout_fetches: None,
            history_limit: MAX_HISTORY,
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

    #[must_use]
    pub fn url(&self) -> &EsploraUrl {
        &self.url
    }

    #[must_use]
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// The body of `GET <prefix><path>`, an answer of status 200; a refusal for load is tried
    /// again up to [`MAX_RETRIES`] times.
    fn get(&mut self, path: &str) -> Result<Vec<u8>, String> {
        match self.answer(path)? {
            (HTTP_OK, body) => Ok(body),
            (status, body) => Err(self.refusal(path, status, &body)),
        }
    }

    /// The error of an answer other than 200 ([`refusal`]), led by the wait the server asked for when
    /// that ended the reading: "the server asks to wait 58 minutes: GET /x: HTTP 429: ...".
    fn refusal(&self, path: &str, status: u16, body: &[u8]) -> String {
        let refused = refusal(path, status, body);
        match self.asked_wait {
            Some(asked_seconds) if is_load_refusal(status) || passing_status(status) => {
                format!("{}: {refused}", wait_words(asked_seconds))
            }
            // Before the status, never after: what follows it is read as the server's words.
            _ if self.tried > 1 && passing_status(status) => {
                format!("tried {} times, run again or read from another server: {refused}", self.tried)
            }
            _ => refused,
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
        let mut load_wait = self.retry_delay;
        let mut load_retries = 0;
        let mut failures = 0;
        self.asked_wait = None;
        self.tried = 0;
        loop {
            self.progress.within(self.started, self.time_limit)?;
            self.keep_spacing();
            let (status, body, retry_after) = match self.try_once(path) {
                Ok(answer) => answer,
                Err((message, is_passing)) => {
                    self.after_failure(&message, is_passing, &mut failures)?;
                    continue;
                }
            };
            self.requests += 1;
            self.progress.answered(1);
            self.note_calm(status);
            let asked_seconds = retry_after.as_deref().and_then(retry_after_secs);
            if is_load_refusal(status) {
                self.paced = true;
                self.calm = 0;
                if self.asks_too_long(asked_seconds) {
                    return Ok((status, body));
                }
                if load_retries < MAX_RETRIES {
                    load_retries += 1;
                    self.retries += 1;
                    std::thread::sleep(asked_seconds.map_or(load_wait, Duration::from_secs));
                    load_wait *= 2;
                    continue;
                }
            }
            if passing_status(status) && self.started.is_some() {
                if self.asks_too_long(asked_seconds) {
                    return Ok((status, body));
                }
                if failures < MAX_FAILURE_RETRIES {
                    failures += 1;
                    // Not counted, as a try without an answer is not: the facts are those of a
                    // reading without the failure.
                    self.requests -= 1;
                    let wait = asked_seconds.map_or_else(|| backoff(self.retry_delay, failures), Duration::from_secs);
                    self.try_again(&format!("HTTP {status}"), wait, failures);
                    continue;
                }
                self.tried = failures + 1;
            }
            if status == HTTP_OK {
                self.bytes_in += body.len() as u64;
            }
            return Ok((status, body));
        }
    }

    /// Waits, before a request, until it starts as far from the one before as the pacing after a
    /// refusal for load and [`Esplora::request_interval`] ask.
    fn keep_spacing(&self) {
        let paced = if self.paced { self.retry_delay } else { Duration::ZERO };
        let spacing = paced.max(self.request_interval.unwrap_or(Duration::ZERO));
        let Some(last_start) = self.last_start else {
            return;
        };
        if let Some(left) = spacing.checked_sub(last_start.elapsed()) {
            std::thread::sleep(left);
        }
    }

    /// Counts an answer without a refusal for load while the requests are spaced: enough of them in a
    /// row end the spacing.
    fn note_calm(&mut self, status: u16) {
        if is_load_refusal(status) || !self.paced {
            return;
        }
        self.calm += 1;
        if self.calm >= CALM_ANSWERS {
            self.paced = false;
        }
    }

    /// Whether the server asks to wait longer than [`MAX_RETRY_AFTER`]: the wait is then kept for the
    /// error, and nothing is tried again.
    fn asks_too_long(&mut self, asked_seconds: Option<u64>) -> bool {
        let Some(asked_seconds) = asked_seconds.filter(|seconds| *seconds > MAX_RETRY_AFTER) else {
            return false;
        };
        self.asked_wait = Some(asked_seconds);
        true
    }

    /// After a try without an answer: the error when it may not pass, or is outside a reading, or
    /// was the last try; otherwise counted, said, and waited for before the next try.
    fn after_failure(&mut self, message: &str, is_passing: bool, failures: &mut u32) -> Result<(), String> {
        if !is_passing || self.started.is_none() {
            return Err(message.to_string());
        }
        if *failures == MAX_FAILURE_RETRIES {
            return Err(gave_up(message, *failures + 1));
        }
        *failures += 1;
        // The path names a script of the wallet: the line says what failed, not where.
        let what = message.split_once(": ").map_or(message, |(_, what)| what);
        self.try_again(what, backoff(self.retry_delay, *failures), *failures);
        Ok(())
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
        let has_answered = self.requests > 0 || self.failures_retried > 0;
        let authority = self.url.authority();
        let addresses = resolve_all(&authority, self.reach).map_err(|error| {
            let is_passing = has_answered && !error.contains("is not on this machine");
            (error, is_passing)
        })?;
        // Any address of the name may be the one that answers: the facts say remote when one is.
        self.remote |= addresses.iter().any(|address| !address.ip().is_loopback());
        let full_path = format!("{}{path}", self.url.prefix);
        self.last_start = Some(Instant::now());
        let mut is_passing = None;
        first_reached(&authority, &addresses, |address| {
            let fetched = match self.transport {
                Transport::Socket => self.get_socket(address, &full_path),
                Transport::Curl => self.get_curl(address, &full_path),
            };
            fetched.map_err(|trouble| {
                if matches!(trouble.attempt, Attempt::Failed(_)) {
                    is_passing = Some(trouble.passing);
                }
                trouble.attempt
            })
        })
        .map(|(_, answer)| answer)
        // No address reached at all: `is_passing` was never set.
        .map_err(|error| (error, is_passing.unwrap_or(has_answered)))
    }

    /// One request at `address`: [`Attempt::Unreached`] when no connection could be made.
    fn get_socket(&self, address: SocketAddr, path: &str) -> Result<Answer, Trouble> {
        let connect_timeout = CONNECT_TIMEOUT.min(self.request_timeout);
        let stream = TcpStream::connect_timeout(&address, connect_timeout)
            .map_err(|error| Trouble::unreached(error.to_string()))?;
        self.read_socket(stream, path)
    }

    fn read_socket(&self, mut stream: TcpStream, path: &str) -> Result<Answer, Trouble> {
        let failed = |error: std::io::Error| Trouble::passing(format!("GET {path}: {error}"));
        stream.set_write_timeout(Some(self.request_timeout)).map_err(failed)?;
        let request = format!(
            "GET {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: btc-migration-kit\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.url.host_header()
        );
        stream.write_all(request.as_bytes()).map_err(failed)?;
        let mut answer = Vec::new();
        let cap = self.max_response.saturating_add(HEADER_ROOM_BYTES);
        let bounded = Bounded::new(stream, self.request_timeout, self.request_timeout);
        bounded.take(cap.saturating_add(1)).read_to_end(&mut answer).map_err(failed)?;
        if answer.len() as u64 > cap {
            return Err(Trouble::lasting(too_long(path, self.max_response)));
        }
        self.parse_socket_answer(&answer, path)
    }

    /// The status, body and `Retry-After` of an answer read through the sockets, its length checked
    /// against what its header announces and against [`Esplora::max_response`].
    fn parse_socket_answer(&self, answer: &[u8], path: &str) -> Result<Answer, Trouble> {
        let (head, received) =
            split_answer(answer).ok_or_else(|| Trouble::passing(format!("GET {path}: no HTTP header")))?;
        let status = status_of(&head).ok_or_else(|| Trouble::passing(format!("GET {path}: no HTTP status")))?;
        let mut announced_length = None;
        for announced in field_values(&head, "content-length") {
            let length =
                announced.parse::<usize>().map_err(|_| Trouble::lasting(format!("GET {path}: bad Content-Length")))?;
            announced_length = Some(length);
        }
        let is_chunked = field_values(&head, "transfer-encoding").any(|value| value.eq_ignore_ascii_case("chunked"));
        let retry_after = field_values(&head, "retry-after").last().map(str::to_string);
        let mut body = received.to_vec();
        if is_chunked {
            body = dechunk(&body)
                .ok_or_else(|| Trouble::passing(format!("GET {path}: a chunked answer that does not parse")))?;
        } else if let Some(announced) = announced_length {
            if announced != body.len() {
                let received_length = body.len();
                return Err(Trouble::passing(format!(
                    "GET {path}: {received_length} bytes received, {announced} announced"
                )));
            }
        }
        if body.len() as u64 > self.max_response {
            return Err(Trouble::lasting(too_long(path, self.max_response)));
        }
        Ok((status, body, retry_after))
    }

    /// One request at `address` through `curl`: [`Attempt::Unreached`] when curl could connect to no
    /// address ([`curl_unreached`]).
    fn get_curl(&self, address: SocketAddr, path: &str) -> Result<Answer, Trouble> {
        let (exit, error_output, output) = self.run_curl(address, path).map_err(Trouble::lasting)?;
        if !exit.success() {
            return Err(self.curl_failure(exit, &error_output, path));
        }
        let (body, status, retry_after) =
            split_curl_trailer(output).ok_or_else(|| Trouble::lasting(format!("GET {path}: curl gave no status")))?;
        Ok((status, body, retry_after))
    }

    /// Why curl failed: an answer too long, a failure of reaching the server, one in passing, or one
    /// that lasts.
    fn curl_failure(&self, exit: ExitStatus, error_output: &str, path: &str) -> Trouble {
        let code = exit.code().unwrap_or(NO_EXIT_CODE);
        if code == CURL_FILE_TOO_LARGE {
            return Trouble::lasting(too_long(path, self.max_response));
        }
        let first_error_line = error_output.lines().next().unwrap_or("").trim();
        let message = format!("GET {path}: curl failed ({code}): {first_error_line}");
        if curl_unreached(code, error_output) {
            return Trouble::unreached(message);
        }
        if CURL_PASSING.contains(&code) {
            return Trouble::passing(message);
        }
        Trouble::lasting(message)
    }

    /// The curl command of one request at `address`: no configuration file (`-q` first), no redirect,
    /// no other protocol, bounded in time and size, and the address checked by `resolve_all` pinned
    /// so that curl does not resolve the name again.
    fn curl_command(&self, address: SocketAddr, path: &str) -> Command {
        let url = format!("{}://{}{path}", self.url.scheme(), self.url.host_header());
        let protocol = if self.url.https { "=https" } else { "=http" };
        let connect_timeout = CONNECT_TIMEOUT.as_secs().to_string();
        let mut command = Command::new("curl");
        command.args(["-q", "-sS", "--globoff", "--max-redirs", "0", "--connect-timeout", &connect_timeout]);
        command.args(["--max-time", &self.request_timeout.as_secs_f64().to_string()]);
        command.args(["--proto", protocol]);
        command.args(["--max-filesize", &self.max_response.to_string()]);
        command.args(["-A", "btc-migration-kit", "-o", "-", "-w", CURL_WRITE_OUT]);
        let is_name = self.url.host.parse::<IpAddr>().is_err() && !self.url.host.starts_with('[');
        if is_name {
            let pinned_address = match address.ip() {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            command.args(["--resolve", &format!("{}:{}:{pinned_address}", self.url.host, self.url.port)]);
        }
        command.arg(&url).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    /// Runs curl for one request: its exit, the start of its error output, and its output.
    fn run_curl(&self, address: SocketAddr, path: &str) -> Result<(ExitStatus, String, Vec<u8>), String> {
        let mut child = self.curl_command(address, path).spawn().map_err(|error| {
            format!("an https:// address is read through curl, which could not be run: {error}; install curl or use a local http:// Esplora")
        })?;
        let mut output = Vec::new();
        let cap = self.max_response.saturating_add(CURL_TRAILER_MAX);
        let read = child.stdout.take().ok_or("curl: no output")?.take(cap.saturating_add(1)).read_to_end(&mut output);
        if let Err(error) = read {
            stop(&mut child);
            return Err(format!("GET {path}: reading curl's output: {error}"));
        }
        if output.len() as u64 > cap {
            stop(&mut child);
            return Err(too_long(path, self.max_response));
        }
        let mut error_output = String::new();
        if let Some(stderr) = child.stderr.take() {
            // The error output only adds words to a failure the exit code already says: unreadable,
            // it is left empty.
            let _unread = stderr.take(CURL_ERROR_OUTPUT_BYTES).read_to_string(&mut error_output);
        }
        let exit = child.wait().map_err(|error| format!("curl: {error}"))?;
        Ok((exit, error_output, output))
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
    ///
    /// # Errors
    ///
    /// When the server cannot be read, refuses the request, or answers something other than an
    /// object of targets.
    pub fn fee_estimates(&mut self) -> Result<Vec<(u32, f64)>, String> {
        const PATH: &str = "/fee-estimates";
        let body = match self.answer(PATH)? {
            (HTTP_OK | HTTP_NON_AUTHORITATIVE, body) => body,
            (status, body) => return Err(self.refusal(PATH, status, &body)),
        };
        let answer: Value = serde_json::from_slice(&body).map_err(|_| format!("GET {PATH}: not JSON"))?;
        let targets = answer.as_object().ok_or("GET /fee-estimates: not an object of targets")?;
        let mut estimates: Vec<(u32, f64)> = Vec::new();
        for (target_text, rate) in targets {
            let Ok(target_blocks) = target_text.parse::<u32>() else {
                continue;
            };
            let Some(rate_sat_per_vbyte) = rate.as_f64().filter(|rate| rate.is_finite() && *rate > 0.0) else {
                continue;
            };
            estimates.push((target_blocks, rate_sat_per_vbyte));
        }
        estimates.sort_by_key(|(target_blocks, _)| *target_blocks);
        Ok(estimates)
    }

    /// The hash of the block at `height` on the server's chain.
    ///
    /// # Errors
    ///
    /// When the server cannot be read or its answer is not a block hash.
    pub fn hash_at(&mut self, height: u32) -> Result<BlockHash, String> {
        let text = self.get_text(&format!("/block-height/{height}"))?;
        BlockHash::from_str(&text).map_err(|_| format!("block-height {height}: not a block hash"))
    }

    /// The server's tip: its hash, then the height of the block of that hash. A server whose machines
    /// are not all at the same height may name a tip one of them has not seen yet: a 404 for that
    /// block is tried again as a refusal for load, up to [`MAX_RETRIES`] times ([`TIP_NOT_FOUND`]).
    ///
    /// # Errors
    ///
    /// When the server cannot be read, never finds the block it named, or describes another block.
    pub fn tip(&mut self) -> Result<ChainTip, String> {
        let tip_text = self.get_text("/blocks/tip/hash")?;
        let hash = BlockHash::from_str(&tip_text).map_err(|_| "tip: not a block hash")?;
        let path = format!("/block/{hash}");
        let body = self.tip_block(&path, &hash)?;
        let block: Value = serde_json::from_slice(&body).map_err(|_| format!("GET {path}: not JSON"))?;
        if block.get("id").and_then(Value::as_str) != Some(tip_text.as_str()) {
            return Err("tip: the block the server describes is not the tip it named".to_string());
        }
        let height = block.get("height").and_then(Value::as_u64).ok_or("tip: no height")?;
        let height = u32::try_from(height).map_err(|_| "tip: height out of range")?;
        Ok(ChainTip { height, hash })
    }

    /// The description of the tip block `hash` at `path`, a 404 tried again as a refusal for load.
    fn tip_block(&mut self, path: &str, hash: &BlockHash) -> Result<Vec<u8>, String> {
        let mut wait = self.retry_delay;
        let mut tries = 0;
        loop {
            match self.answer(path)? {
                (HTTP_OK, body) => return Ok(body),
                (HTTP_NOT_FOUND, _) if tries < MAX_RETRIES => {
                    tries += 1;
                    self.retries += 1;
                    std::thread::sleep(wait);
                    wait *= 2;
                }
                (HTTP_NOT_FOUND, _) => {
                    return Err(format!(
                        "the Esplora server named block {hash} {TIP_NOT_FOUND}, {} times (404): its machines are \
                         not all at the same height; run again",
                        MAX_RETRIES + 1
                    ))
                }
                (status, body) => return Err(self.refusal(path, status, &body)),
            }
        }
    }

    /// The transactions the server lists as waiting in its mempool for `script`
    /// (`/scripthash/<hash>/txs/mempool`): their txids. A server without that route (HTTP 404) says
    /// nothing of its mempool.
    fn mempool(&mut self, script: &ScriptBuf) -> Result<Vec<Txid>, String> {
        let path = format!("/scripthash/{}/txs/mempool", esplora_scripthash(script));
        let body = match self.answer(&path)? {
            (HTTP_OK, body) => body,
            (HTTP_NOT_FOUND, _) => return Ok(Vec::new()),
            (status, body) => return Err(self.refusal(&path, status, &body)),
        };
        let answer: Value = serde_json::from_slice(&body).map_err(|_| format!("GET {path}: not JSON"))?;
        let entries = answer.as_array().ok_or("mempool: not a list")?;
        let mut txids = Vec::with_capacity(entries.len());
        for entry in entries {
            let txid = entry.get("txid").and_then(Value::as_str).ok_or("mempool: an entry without txid")?;
            txids.push(Txid::from_str(txid).map_err(|_| "mempool: a bad txid".to_string())?);
        }
        Ok(txids)
    }

    /// The confirmed history of `script` up to `tip_height`, page by page until an empty one; the
    /// entries above that height or waiting in the mempool only counted.
    fn history(&mut self, script: &ScriptBuf, tip_height: u32) -> Result<History, String> {
        let script_hash = esplora_scripthash(script);
        let mut history = History::default();
        let mut seen: BTreeSet<Txid> = BTreeSet::new();
        let mut last_seen: Option<Txid> = None;
        loop {
            let path = match last_seen {
                None => format!("/scripthash/{script_hash}/txs/chain"),
                Some(last_txid) => format!("/scripthash/{script_hash}/txs/chain/{last_txid}"),
            };
            let page = self.get_json(&path)?;
            let entries = page.as_array().ok_or("history: not a list")?;
            if entries.is_empty() {
                return Ok(history);
            }
            for entry in entries {
                let txid_text = entry.get("txid").and_then(Value::as_str).ok_or("history: an entry without txid")?;
                let txid = Txid::from_str(txid_text).map_err(|_| "history: a bad txid")?;
                if !seen.insert(txid) {
                    // A tip that moved shifts the pages; anything else is a server that loops.
                    return Err(format!("history: the server lists {txid} twice for one script; run again"));
                }
                record_history_entry(entry, txid, tip_height, &mut history)?;
                last_seen = Some(txid);
            }
            let past_the_limit = seen.len() > self.history_limit;
            let counts_due = seen.len() >= COUNTS_ASKED_AT && seen.len() - entries.len() < COUNTS_ASKED_AT;
            if past_the_limit || (counts_due && self.counted_past_the_limit(&script_hash)?) {
                return self.counted_history(&script_hash, tip_height);
            }
        }
    }

    /// Whether the server counts more confirmed transactions for the script hashed `script_hash`
    /// than [`Esplora::history_limit`]: its history is then counted, not read whole.
    fn counted_past_the_limit(&mut self, script_hash: &str) -> Result<bool, String> {
        let (tx_count, _) = self.chain_stats(script_hash)?;
        Ok(usize::try_from(tx_count).map_or(true, |count| count > self.history_limit))
    }

    /// The server's counts of the script hashed `script_hash` (`/scripthash/<hash>`, its
    /// `chain_stats`): its confirmed transactions and its spent outputs.
    fn chain_stats(&mut self, script_hash: &str) -> Result<(u64, u64), String> {
        let answer = self.get_json(&format!("/scripthash/{script_hash}"))?;
        let stats = answer.get("chain_stats").ok_or("scripthash: no chain_stats")?;
        let count_of = |member: &str| {
            stats.get(member).and_then(Value::as_u64).ok_or_else(|| format!("scripthash: chain_stats without {member}"))
        };
        Ok((count_of("tx_count")?, count_of("spent_txo_count")?))
    }

    /// The history of a script too long to read whole (BMK-PQX-01): the server's counts of it at its
    /// tip, and the unspent outputs it lists (`/scripthash/<hash>/utxo`), each confirmed at or below
    /// `tip_height`; their transactions are then fetched and proven like any listed one. At a past
    /// block the counts are not that block's: refused, saying what to do.
    fn counted_history(&mut self, script_hash: &str, tip_height: u32) -> Result<History, String> {
        let limit = self.history_limit;
        if let Some(height) = self.at_height {
            return Err(format!(
                "history: a script with more than {limit} transactions, read at block {height}: the server counts its \
                 spends only at its tip, so they cannot stand for that block; read it at the tip (without --height), \
                 or in full mode from a node of your own"
            ));
        }
        let (tx_count, spend_count) = self.chain_stats(script_hash)?;
        let listed = self.get_json(&format!("/scripthash/{script_hash}/utxo"))?;
        let entries = listed.as_array().ok_or("utxo: not a list")?;
        if entries.len() > limit {
            return Err(format!(
                "utxo: a script with more than {limit} unspent outputs and more than {limit} transactions; read it in \
                 full mode"
            ));
        }
        let mut history = History::default();
        let mut unspent = BTreeSet::new();
        let mut confirmed_txids = BTreeSet::new();
        for entry in entries {
            let txid_text = entry.get("txid").and_then(Value::as_str).ok_or("utxo: an entry without txid")?;
            let txid = Txid::from_str(txid_text).map_err(|_| "utxo: a bad txid")?;
            let vout = entry.get("vout").and_then(Value::as_u64).ok_or("utxo: an entry without vout")?;
            let vout = u32::try_from(vout).map_err(|_| "utxo: a bad vout")?;
            let before = history.confirmed.len();
            record_history_entry(entry, txid, tip_height, &mut history)?;
            let is_confirmed = history.confirmed.len() > before;
            if !is_confirmed {
                continue;
            }
            unspent.insert(bitcoin::OutPoint { txid, vout });
            // One entry per transaction, as a history lists it: the outputs are told apart by `unspent`.
            if !confirmed_txids.insert(txid) {
                history.confirmed.pop();
            }
        }
        history.counted = Some(CountedHistory { tx_count, spend_count, unspent });
        let unspent_listed = history.confirmed.len();
        self.progress.note(&format!(
            "a script with more than {limit} transactions: counted by the server ({tx_count} transactions, \
             {spend_count} spent outputs), its unspent outputs as it lists them ({unspent_listed} transactions to \
             prove); its history itself is not read"
        ));
        Ok(history)
    }
}

/// Stops a curl whose output is refused, then reaps it. A failure to kill means it already ended,
/// and the wait only reaps it: neither changes the error the caller returns.
fn stop(child: &mut Child) {
    let _already_ended = child.kill();
    let _reaped = child.wait();
}

/// The body, the status and the `Retry-After` value of curl's output: the body, then the two lines
/// [`CURL_WRITE_OUT`] adds. `None` when no status ends it.
fn split_curl_trailer(mut output: Vec<u8>) -> Option<(Vec<u8>, u16, Option<String>)> {
    let status_line_start = output.iter().rposition(|byte| *byte == b'\n')?;
    let status_text = std::str::from_utf8(&output[status_line_start + 1..]).ok()?;
    let status: u16 = status_text.trim().parse().ok()?;
    output.truncate(status_line_start);
    let mut retry_after = None;
    if let Some(retry_after_line_start) = output.iter().rposition(|byte| *byte == b'\n') {
        let value = std::str::from_utf8(&output[retry_after_line_start + 1..]).ok().map(str::trim);
        // Empty without the header; the format itself, `%` included, from a curl that does not know it.
        let read_value = value.filter(|value| !value.is_empty() && !value.contains('%'));
        retry_after = read_value.map(str::to_string);
        output.truncate(retry_after_line_start);
    }
    Some((output, status, retry_after))
}

/// Records the entry `txid` of a history page in `history`: confirmed at a height up to
/// `tip_height`, or counted as unconfirmed.
fn record_history_entry(entry: &Value, txid: Txid, tip_height: u32, history: &mut History) -> Result<(), String> {
    let status = entry.get("status").ok_or("history: an entry without status")?;
    let is_confirmed = status.get("confirmed").and_then(Value::as_bool).ok_or("history: no confirmed flag")?;
    let block_height = status.get("block_height").and_then(Value::as_u64);
    match (is_confirmed, block_height) {
        (true, Some(height)) if height >= 1 && height <= u64::from(tip_height) => {
            let height = u32::try_from(height).map_err(|_| "history: a bad block_height")?;
            history.confirmed.push((txid, height));
        }
        (true, None) => return Err("history: a confirmed entry without block_height".to_string()),
        // In the mempool, or in a block above the tip read at the start.
        _ => history.unconfirmed += 1,
    }
    Ok(())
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
#[must_use]
pub fn retry_after_secs(value: &str) -> Option<u64> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        // Only digits: a number past u64 is a wait longer than any the client takes.
        return Some(value.parse::<u64>().unwrap_or(u64::MAX));
    }
    let asked_time = http_date(value)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(asked_time.saturating_sub(now))
}

/// The Unix time of an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn http_date(value: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let parts: Vec<&str> = value.split_whitespace().collect();
    let [weekday, day, month, year, time, "GMT"] = parts.as_slice() else { return None };
    if !weekday.ends_with(',') || day.len() != 2 || year.len() != 4 {
        return None;
    }
    let month_index = MONTHS.iter().position(|name| name == month)?;
    let month = u64::try_from(month_index).ok()? + 1;
    let day: u64 = day.parse().ok()?;
    let year: u64 = year.parse().ok()?;
    let (hours, minutes, seconds) = time_of_day(time)?;
    if !(1..=31).contains(&day) || year < 1970 || hours > 23 || minutes > 59 || seconds > 60 {
        return None;
    }
    let days = calendar::days_since_unix_epoch(year, month, day)?;
    Some(days * SECONDS_PER_DAY + hours * SECONDS_PER_HOUR + minutes * SECONDS_PER_MINUTE + seconds)
}

/// The hours, minutes and seconds of `hh:mm:ss`, two digits each.
fn time_of_day(time: &str) -> Option<(u64, u64, u64)> {
    let mut fields = Vec::with_capacity(3);
    for field in time.split(':') {
        if field.len() != 2 {
            return None;
        }
        fields.push(field.parse::<u64>().ok()?);
    }
    let [hours, minutes, seconds] = fields.as_slice() else { return None };
    Some((*hours, *minutes, *seconds))
}

/// "the server asks to wait N minutes", `seconds` rounded up to whole minutes.
fn wait_words(seconds: u64) -> String {
    match seconds.div_ceil(SECONDS_PER_MINUTE) {
        1 => "the server asks to wait 1 minute".to_string(),
        minutes => format!("the server asks to wait {minutes} minutes"),
    }
}

/// Whether curl's exit `code` and error output `error_output` say that no connection could be made,
/// so nothing reached the server: 7 (could not connect), or 28 (a timeout) during the connection. A
/// timeout once connected, a TLS failure or any other failure is the server's, never tried elsewhere.
#[must_use]
pub fn curl_unreached(code: i32, error_output: &str) -> bool {
    code == CURL_COULD_NOT_CONNECT || (code == CURL_TIMED_OUT && error_output.contains("Failed to connect"))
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

/// The server's Merkle proof of a transaction (`/tx/<txid>/merkle-proof`).
struct MerkleProof {
    /// The height the server gives.
    height: u64,
    /// The position of the transaction in its block.
    position: u64,
    /// The branch, in internal byte order.
    branch: Vec<[u8; 32]>,
}

impl ScriptIndex for Esplora {
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String> {
        self.progress.step("script histories", "read", scripts.len());
        let mut histories = Vec::with_capacity(scripts.len());
        for script in scripts {
            let history = self.history(script, tip_height);
            self.progress.advance(1);
            histories.push(history?);
        }
        Ok(histories)
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        if !txids.is_empty() {
            self.progress.step("transactions", "read", txids.len());
        }
        let mut raw_transactions = Vec::with_capacity(txids.len());
        for txid in txids {
            let raw = self.get(&format!("/tx/{txid}/raw"));
            self.progress.advance(1);
            raw_transactions.push(raw?);
        }
        Ok(raw_transactions)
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
        let proof = self.merkle_proof(txid)?;
        if proof.height != u64::from(height) {
            let proof_height = proof.height;
            return Err(format!(
                "the server puts {txid} at height {height} in the history and at {proof_height} in its Merkle proof"
            ));
        }
        Ok(branch_proves(txid, proof.position, &proof.branch, header))
    }

    fn coinbase(&mut self, height: u32, header: &bitcoin::block::Header) -> Result<bitcoin::Transaction, String> {
        let hash = header.block_hash();
        let text = self.get_text(&format!("/block/{hash}/txid/0"))?;
        let txid = Txid::from_str(&text).map_err(|_| format!("block {hash}: its first txid is not a txid"))?;
        let raw = self.get(&format!("/tx/{txid}/raw"))?;
        let first = work::first_transaction(&raw, &txid, height)?;
        let proof = self.merkle_proof(&txid)?;
        let puts_it_first =
            proof.height == u64::from(height) && proof.position == 0 && branch_proves(&txid, 0, &proof.branch, header);
        if !puts_it_first {
            return Err(format!("the server's Merkle proof does not put {txid} first in the block at height {height}"));
        }
        Ok(first)
    }
}

impl Esplora {
    /// The server's Merkle proof of `txid` (`/tx/<txid>/merkle-proof`).
    fn merkle_proof(&mut self, txid: &Txid) -> Result<MerkleProof, String> {
        let answer = self.get_json(&format!("/tx/{txid}/merkle-proof"))?;
        let height = answer.get("block_height").and_then(Value::as_u64).ok_or("merkle-proof: no block_height")?;
        let position = answer.get("pos").and_then(Value::as_u64).ok_or("merkle-proof: no pos")?;
        let branch = branch_of_answer(&answer, "merkle-proof")?;
        Ok(MerkleProof { height, position, branch })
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
///
/// # Errors
///
/// As [`facts_from`], and when the client cannot be made.
pub fn facts(parsed: &[ParsedDescriptor], options: &EsploraOptions) -> Result<(Value, String), String> {
    let mut client = Esplora::new(&options.esplora, options.reach, options.transport)?;
    facts_from(&mut client, parsed, options.network, options.gap_limit, options.neighbours)
}

/// [`facts`] with a client already made (its bounds set by the caller).
///
/// # Errors
///
/// When the server cannot be read, is of another network, proves less than it lists, or its chain
/// changes below the tip during the reading.
pub fn facts_from(
    client: &mut Esplora,
    parsed: &[ParsedDescriptor],
    network: Network,
    gap_limit: u32,
    neighbours: bool,
) -> Result<(Value, String), String> {
    client.start_reading();
    let heartbeat = client.progress.begin("esplora", "request");
    let written = read_facts(client, parsed, network, gap_limit, neighbours);
    drop(heartbeat);
    client.started = None;
    written
}

fn read_facts(
    client: &mut Esplora,
    parsed: &[ParsedDescriptor],
    network: Network,
    gap_limit: u32,
    neighbours: bool,
) -> Result<(Value, String), String> {
    check_genesis(client, network)?;
    let tip = reading_tip(client, network)?;
    let prevout_limit = client.max_prevout_fetches;
    let found = scan_bounded(&mut *client, parsed, gap_limit, neighbours, tip.height, network, prevout_limit)?;
    let left_out = found.left_out_words();
    if let Some(words) = &left_out {
        client.progress.note(words);
    }
    check_tip_still_holds(client, &tip)?;
    let server = client.url().to_string();
    let provenance = found.provenance("esplora", server.clone(), None, client.remote);
    let source = source_words(client, &found, &server, neighbours, left_out.as_deref());
    let summary = summary_words(client, &found, &tip);
    let facts = found.facts_document(network, &tip, &source, &provenance);
    Ok((facts, summary))
}

/// Refuses a server whose genesis block is not the network's.
fn check_genesis(client: &mut Esplora, network: Network) -> Result<(), String> {
    let genesis = client.hash_at(0)?;
    if genesis != bitcoin::constants::genesis_block(network).block_hash() {
        return Err(format!(
            "the Esplora server's chain is not {}: its genesis block is {genesis}",
            network_name(network)
        ));
    }
    Ok(())
}

/// The block the reading reads the chain at: the server's tip, or the block of
/// [`Esplora::at_height`] below it, each checked.
fn reading_tip(client: &mut Esplora, network: Network) -> Result<ChainTip, String> {
    let Some(height) = client.at_height else {
        let tip = client.tip()?;
        check_tip(&mut *client, network, &tip)?;
        return Ok(tip);
    };
    let server_tip = client.tip()?;
    if height > server_tip.height {
        return Err(format!("block {height} is above the Esplora server's tip, block {}", server_tip.height));
    }
    check_tip(&mut *client, network, &server_tip)?;
    let block = ChainTip { height, hash: client.hash_at(height)? };
    check_past_block(&mut *client, network, &block)?;
    Ok(block)
}

/// Pages read at several moments. A block added on top shifts nothing: every entry above the first
/// tip was left out, and pages follow the last txid seen. A chain that changed at or below the first
/// tip (a reorganisation) may have, and fails the reading.
fn check_tip_still_holds(client: &mut Esplora, tip: &ChainTip) -> Result<(), String> {
    let tip_now = client.tip()?;
    if tip_now != *tip && !holds_block(&tip_now, tip, |height| client.hash_at(height))? {
        return Err(format!(
            "the Esplora server's chain changed at or below block {} while it was read (a reorganisation); run again",
            tip.height
        ));
    }
    Ok(())
}

/// The facts' `source` text.
fn source_words(client: &Esplora, found: &Scanned, server: &str, neighbours: bool, left_out: Option<&str>) -> String {
    let transport_words = if client.transport() == Transport::Curl { " (read through curl)" } else { "" };
    let past_block_words = match client.at_height {
        Some(height) => format!("read as the chain stood at block {height}, below the server's tip; "),
        None => String::new(),
    };
    let neighbour_words = found.neighbour_words(neighbours);
    let retry_words = if client.retries > 0 {
        format!(", {} tried again after a refusal for load", client.retries)
    } else {
        String::new()
    };
    let ignored_words = if client.at_height.is_some() {
        "history entries above that block or unconfirmed"
    } else {
        "unconfirmed history entries"
    };
    let mempool_words = match found.mempool_spends.len() {
        0 => String::new(),
        spend_count => format!(
            "; {spend_count} unspent outputs already spent by a transaction waiting in the mempool, as the server says \
             (mempool_spends: named to the person, never counted)"
        ),
    };
    let remote_words = if client.remote { ", and it is not on this machine: its operator can link them" } else { "" };
    let left_out_words = left_out.map(|words| format!(" {words}.")).unwrap_or_default();
    let counted_words = found.counted_words().map(|words| format!(" {words}.")).unwrap_or_default();
    let wallet_scripts = found.wallet_scripts;
    let requests = client.requests;
    let bytes_in = client.bytes_in;
    let unconfirmed = found.unconfirmed;
    format!(
        "light mode: Esplora server {server}{transport_words}, indexed by script, so the history is partial. \
         {past_block_words}{wallet_scripts} wallet scripts asked{neighbour_words}; {requests} requests, {bytes_in} bytes received{retry_words}; {unconfirmed} {ignored_words} ignored{mempool_words}. \
         The server saw every script asked{remote_words}.{left_out_words}{counted_words}"
    )
}

/// The one-line summary of the reading.
fn summary_words(client: &Esplora, found: &Scanned, tip: &ChainTip) -> String {
    let [wallet_scripts, neighbour_scripts, transactions, unspent_outputs] = found.summary_counts();
    let requests = counted(client.requests, "request", "requests");
    let left_out = found.summary_left_out();
    format!(
        "esplora: tip {} ({}); {wallet_scripts}, {neighbour_scripts}, {transactions} listed and checked by Merkle proof, {unspent_outputs}; {requests}{left_out}",
        tip.height, tip.hash
    )
}
