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

use crate::patience::{backoff, gave_up, Bounded, Progress, CONNECT_TIMEOUT, MAX_FAILURE_RETRIES};
use crate::{connect_any, resolve_all, server_text, Reach, MAX_SERVER_WORDS};

/// Longest REST answer accepted, in bytes.
pub const MAX_RESPONSE: u64 = 64 << 20;

pub struct Rest {
    addr: String,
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
    pub fn new(url: &str, reach: Reach) -> Result<Self, String> {
        let rest = url.strip_prefix("http://").ok_or("the REST URL must start with http://")?;
        let addr = rest.trim_end_matches('/');
        if addr.is_empty() || addr.contains('/') {
            return Err("the REST URL must be http://host:port".to_string());
        }
        resolve_all(addr, reach)?;
        Ok(Rest {
            addr: addr.to_string(),
            reach,
            requests: 0,
            bytes_in: 0,
            remote: false,
            timeout: Duration::from_secs(60),
            retry_delay: Duration::from_secs(1),
            failures_retried: 0,
            progress: Progress::default(),
        })
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    fn get(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let mut failures = 0;
        loop {
            match self.try_get(path) {
                Ok(body) => return Ok(body),
                Err((message, passing)) => {
                    if !passing {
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

    /// One try: the body of an answer of status 200, or why none, and whether that may pass.
    fn try_get(&mut self, path: &str) -> Result<Vec<u8>, (String, bool)> {
        let answered = self.requests > 0;
        let socks = resolve_all(&self.addr, self.reach).map_err(|e| (e, false))?;
        let (sock, mut s) = connect_any(&self.addr, &socks, CONNECT_TIMEOUT).map_err(|e| (e, answered))?;
        self.remote |= !sock.ip().is_loopback();
        let failed = |e: std::io::Error| (format!("GET {path}: {e}"), true);
        write!(s, "GET {path} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n", self.addr).map_err(failed)?;
        // A block is at most 4 MB; its spent outputs less: 64 MiB bounds a hostile answer.
        let mut buf = Vec::new();
        let answer = Bounded::new(s, self.timeout, self.timeout.saturating_mul(10));
        answer.take(MAX_RESPONSE + 1).read_to_end(&mut buf).map_err(failed)?;
        if buf.len() as u64 > MAX_RESPONSE {
            return Err((format!("GET {path}: the answer is longer than {MAX_RESPONSE} bytes; refused"), false));
        }
        self.requests += 1;
        self.progress.answered(1);
        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| (format!("GET {path}: no HTTP header"), true))?;
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let body = buf[split + 4..].to_vec();
        let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status != 200 {
            let start = String::from_utf8_lossy(&body[..body.len().min(MAX_SERVER_WORDS)]);
            let words = server_text(&start, MAX_SERVER_WORDS);
            return Err((format!("GET {path}: HTTP {status}: {words}"), status == 503));
        }
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    let n: usize = v.trim().parse().map_err(|_| (format!("GET {path}: bad Content-Length"), false))?;
                    if n != body.len() {
                        return Err((format!("GET {path}: {} bytes received, {n} announced", body.len()), true));
                    }
                }
            }
        }
        self.bytes_in += body.len() as u64;
        Ok(body)
    }

    /// The node's best chain: (chain name, height, best block hash).
    pub fn chain_info(&mut self) -> Result<(String, u32, BlockHash), String> {
        let body = self.get("/rest/chaininfo.json")?;
        let v: Value = serde_json::from_slice(&body).map_err(|_| "chaininfo.json is not JSON")?;
        let chain = v.get("chain").and_then(Value::as_str).ok_or("chaininfo: no chain")?.to_string();
        let height = v.get("blocks").and_then(Value::as_u64).ok_or("chaininfo: no blocks")?;
        let height = u32::try_from(height).map_err(|_| "chaininfo: height out of range")?;
        let best = v.get("bestblockhash").and_then(Value::as_str).ok_or("chaininfo: no bestblockhash")?;
        let best = BlockHash::from_str(best).map_err(|_| "chaininfo: bad bestblockhash")?;
        Ok((chain, height, best))
    }

    /// The hash of the block at `height` on the node's best chain.
    pub fn hash_at(&mut self, height: u32) -> Result<BlockHash, String> {
        let body = self.get(&format!("/rest/blockhashbyheight/{height}.hex"))?;
        let text = String::from_utf8(body).map_err(|_| "blockhashbyheight: not text")?;
        BlockHash::from_str(text.trim()).map_err(|_| format!("blockhashbyheight {height}: not a block hash"))
    }

    /// The serialized block.
    pub fn block(&mut self, hash: &BlockHash) -> Result<Vec<u8>, String> {
        self.get(&format!("/rest/block/{hash}.bin"))
    }

    /// The outputs the block's transactions spend (`/rest/spenttxouts`, Bitcoin
    /// Core 30 and later), serialized.
    pub fn spent_txouts(&mut self, hash: &BlockHash) -> Result<Vec<u8>, String> {
        self.get(&format!("/rest/spenttxouts/{hash}.bin"))
    }
}

/// Parses `/rest/spenttxouts/<hash>.bin`: a count of transactions (coinbase
/// included), then for each one the outputs its inputs spend (none for the
/// coinbase).
pub fn parse_spent_txouts(bytes: &[u8]) -> Result<Vec<Vec<TxOut>>, String> {
    let mut r: &[u8] = bytes;
    let n = VarInt::consensus_decode(&mut r).map_err(|_| "spenttxouts: bad count")?.0;
    let mut out = Vec::with_capacity(n.min(100_000) as usize);
    for i in 0..n {
        let outs = Vec::<TxOut>::consensus_decode(&mut r).map_err(|_| format!("spenttxouts: bad entry {i}"))?;
        out.push(outs);
    }
    if !r.is_empty() {
        return Err("spenttxouts: trailing bytes".to_string());
    }
    Ok(out)
}
