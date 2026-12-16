//! A minimal client of Bitcoin Core's REST interface (`-rest=1`): HTTP/1.0 GET
//! on a local address, no credentials. Only the endpoints the index reads.
//!
//! A request whose answer timed out, was cut, or said the node's work queue is full (HTTP 503) is
//! made again up to [`MAX_FAILURE_RETRIES`] times ([`crate::patience`]); so is one a node that had
//! been answering cannot be reached for.

use std::io::{Read, Write};
use std::str::FromStr;
use std::time::Duration;

use bitcoin::consensus::encode::{Decodable, VarInt};
use bitcoin::{BlockHash, TxOut};
use serde_json::Value;

use crate::http::{field_values, split_answer, status_of, HTTP_OK, HTTP_SERVICE_UNAVAILABLE};
use crate::patience::{backoff, gave_up, Bounded, Progress, CONNECT_TIMEOUT, MAX_FAILURE_RETRIES};
use crate::{connect_any, resolve_all, server_text, Reach, MAX_SERVER_WORDS};

/// Longest REST answer accepted, in bytes. A block is at most 4 MB and its spent outputs less:
/// 64 MiB bounds a hostile answer.
pub const MAX_RESPONSE: u64 = 64 << 20;
/// Longest silence of the node before a request fails, by default.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// How many silences a whole answer may last: a block read from a slow disk comes in pieces.
const WHOLE_ANSWER_TIMEOUTS: u32 = 10;
/// The first wait before a request that failed in passing is made again, by default.
const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(1);
/// The most entries reserved before they are read: a count is the node's word until its entries
/// are there.
const MAX_RESERVED_ENTRIES: u64 = 100_000;

/// Why one try of a request gave no answer, and whether trying again may give one.
type RequestFailure = (String, bool);

pub struct Rest {
    /// The node's `host:port`.
    server_address: String,
    reach: Reach,
    /// Requests made.
    pub requests: u64,
    /// Body bytes received.
    pub bytes_in: u64,
    /// Whether any request went to an address that is not a loopback address.
    pub remote: bool,
    /// Longest silence of the node before a request fails (60 s); a whole answer may take ten times
    /// as long.
    pub timeout: Duration,
    /// The first wait before a request that failed in passing is made again (1 s).
    pub retry_delay: Duration,
    /// Requests made again after a failure in passing.
    pub failures_retried: u64,
    /// What a long reading says meanwhile (on the error output by default).
    pub progress: Progress,
}

impl Rest {
    /// `url` is `http://host:port` (a trailing slash is allowed).
    ///
    /// # Errors
    ///
    /// When the URL is not of that form or its address cannot be used under `reach`.
    pub fn new(url: &str, reach: Reach) -> Result<Self, String> {
        let after_scheme = url.strip_prefix("http://").ok_or("the REST URL must start with http://")?;
        let server_address = after_scheme.trim_end_matches('/');
        if server_address.is_empty() || server_address.contains('/') {
            return Err("the REST URL must be http://host:port".to_string());
        }
        resolve_all(server_address, reach)?;
        Ok(Rest {
            server_address: server_address.to_string(),
            reach,
            requests: 0,
            bytes_in: 0,
            remote: false,
            timeout: DEFAULT_TIMEOUT,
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

    fn get(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let mut failures = 0;
        loop {
            let (message, is_passing) = match self.try_get(path) {
                Ok(body) => return Ok(body),
                Err(failure) => failure,
            };
            if !is_passing {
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

    /// One try: the body of an answer of status 200, or why none, and whether that may pass.
    fn try_get(&mut self, path: &str) -> Result<Vec<u8>, RequestFailure> {
        let answer = self.exchange(path)?;
        self.requests += 1;
        self.progress.answered(1);
        let (head, body) = split_answer(&answer).ok_or_else(|| (format!("GET {path}: no HTTP header"), true))?;
        let status = status_of(&head).unwrap_or(0);
        if status != HTTP_OK {
            let start = String::from_utf8_lossy(&body[..body.len().min(MAX_SERVER_WORDS)]);
            let words = server_text(&start, MAX_SERVER_WORDS);
            return Err((format!("GET {path}: HTTP {status}: {words}"), status == HTTP_SERVICE_UNAVAILABLE));
        }
        for announced in field_values(&head, "content-length") {
            let announced_length: usize =
                announced.parse().map_err(|_| (format!("GET {path}: bad Content-Length"), false))?;
            if announced_length != body.len() {
                let received = body.len();
                return Err((format!("GET {path}: {received} bytes received, {announced_length} announced"), true));
            }
        }
        self.bytes_in += body.len() as u64;
        Ok(body.to_vec())
    }

    /// Sends the request to the first address of the node that accepts it and reads the whole
    /// answer, refused past [`MAX_RESPONSE`].
    fn exchange(&mut self, path: &str) -> Result<Vec<u8>, RequestFailure> {
        let has_answered = self.requests > 0;
        let addresses = resolve_all(&self.server_address, self.reach).map_err(|error| (error, false))?;
        let (address, mut stream) =
            connect_any(&self.server_address, &addresses, CONNECT_TIMEOUT).map_err(|error| (error, has_answered))?;
        self.remote |= !address.ip().is_loopback();
        let failed = |error: std::io::Error| (format!("GET {path}: {error}"), true);
        let request = format!("GET {path} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n", self.server_address);
        stream.write_all(request.as_bytes()).map_err(failed)?;
        let mut answer = Vec::new();
        let whole_answer_timeout = self.timeout.saturating_mul(WHOLE_ANSWER_TIMEOUTS);
        let bounded = Bounded::new(stream, self.timeout, whole_answer_timeout);
        bounded.take(MAX_RESPONSE + 1).read_to_end(&mut answer).map_err(failed)?;
        if answer.len() as u64 > MAX_RESPONSE {
            return Err((format!("GET {path}: the answer is longer than {MAX_RESPONSE} bytes; refused"), false));
        }
        Ok(answer)
    }

    /// The node's best chain: (chain name, height, best block hash).
    ///
    /// # Errors
    ///
    /// When the node cannot be read, or its answer is not a chain's information.
    pub fn chain_info(&mut self) -> Result<(String, u32, BlockHash), String> {
        let body = self.get("/rest/chaininfo.json")?;
        let info: Value = serde_json::from_slice(&body).map_err(|_| "chaininfo.json is not JSON")?;
        let chain = info.get("chain").and_then(Value::as_str).ok_or("chaininfo: no chain")?.to_string();
        let height = info.get("blocks").and_then(Value::as_u64).ok_or("chaininfo: no blocks")?;
        let height = u32::try_from(height).map_err(|_| "chaininfo: height out of range")?;
        let best_hex = info.get("bestblockhash").and_then(Value::as_str).ok_or("chaininfo: no bestblockhash")?;
        let best = BlockHash::from_str(best_hex).map_err(|_| "chaininfo: bad bestblockhash")?;
        Ok((chain, height, best))
    }

    /// The hash of the block at `height` on the node's best chain.
    ///
    /// # Errors
    ///
    /// When the node cannot be read, or its answer is not a block hash.
    pub fn hash_at(&mut self, height: u32) -> Result<BlockHash, String> {
        let body = self.get(&format!("/rest/blockhashbyheight/{height}.hex"))?;
        let text = String::from_utf8(body).map_err(|_| "blockhashbyheight: not text")?;
        BlockHash::from_str(text.trim()).map_err(|_| format!("blockhashbyheight {height}: not a block hash"))
    }

    /// The serialized block.
    ///
    /// # Errors
    ///
    /// When the node cannot be read.
    pub fn block(&mut self, hash: &BlockHash) -> Result<Vec<u8>, String> {
        self.get(&format!("/rest/block/{hash}.bin"))
    }

    /// The outputs the block's transactions spend (`/rest/spenttxouts`, Bitcoin
    /// Core 30 and later), serialized.
    ///
    /// # Errors
    ///
    /// When the node cannot be read.
    pub fn spent_txouts(&mut self, hash: &BlockHash) -> Result<Vec<u8>, String> {
        self.get(&format!("/rest/spenttxouts/{hash}.bin"))
    }
}

/// Parses `/rest/spenttxouts/<hash>.bin`: a count of transactions (coinbase
/// included), then for each one the outputs its inputs spend (none for the
/// coinbase).
///
/// # Errors
///
/// When the count or an entry does not decode, or bytes follow the last entry.
pub fn parse_spent_txouts(bytes: &[u8]) -> Result<Vec<Vec<TxOut>>, String> {
    let mut reader: &[u8] = bytes;
    let entry_count = VarInt::consensus_decode(&mut reader).map_err(|_| "spenttxouts: bad count")?.0;
    let reserved = usize::try_from(entry_count.min(MAX_RESERVED_ENTRIES)).unwrap_or(0);
    let mut entries = Vec::with_capacity(reserved);
    for entry_index in 0..entry_count {
        let spent_outputs =
            Vec::<TxOut>::consensus_decode(&mut reader).map_err(|_| format!("spenttxouts: bad entry {entry_index}"))?;
        entries.push(spent_outputs);
    }
    if !reader.is_empty() {
        return Err("spenttxouts: trailing bytes".to_string());
    }
    Ok(entries)
}
