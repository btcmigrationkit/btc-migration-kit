//! A minimal Electrum protocol client: JSON-RPC 2.0 over TCP, one JSON value per line, with batch
//! requests. A reply line longer than [`MAX_LINE`] is refused: a hostile server cannot make the
//! client hold an unbounded line in memory, and each reply has a deadline.
//!
//! In a reading ([`crate::light`]), a batch whose reply timed out or whose connection failed is sent
//! again on a new connection, up to [`MAX_FAILURE_RETRIES`] times, and the reading stops at its time
//! limit ([`crate::patience`]). Outside one (the window's fee estimates and its broadcast) nothing is
//! sent again. A server's error is its answer, never asked again.
//!
//! A reading keeps to a [`Pace`]: at most so many calls in one batch, and, when it says so, every
//! request (one line: a call or a batch) started at least so long after the one before, across every
//! connection of the reading. Outside one, the batches hold [`BATCH`] calls and nothing is spaced.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, Script};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::MAX_PROVENANCE_TEXT;
use serde_json::{json, Value};

use crate::patience::{
    backoff, gave_up, Bounded, Progress, Waits, CONNECT_TIMEOUT, MAX_FAILURE_RETRIES, WRITE_TIMEOUT,
};
use crate::{connect_any, resolve_all, server_text, Reach, MAX_SERVER_WORDS};

/// How often [`wait_tip`] asks the server's tip again while it waits for another one.
const TIP_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// The first call of every connection.
const VERSION: &str = "server.version";

/// Calls per batch request at most, and per batch to a server on this machine by default.
pub const BATCH: usize = 100;

/// Calls per batch to a server that is not on this machine, by default ([`Pace::for_server`]).
pub const REMOTE_BATCH: usize = 10;

/// The least time between the starts of two requests to a server that is not on this machine, by
/// default: with [`REMOTE_BATCH`] calls a request, ten calls a second, the rate at which Fulcrum's
/// default throttle lets a client's calls to its node through (`bitcoind_throttle`, ten a second).
pub const REMOTE_REQUEST_INTERVAL: Duration = Duration::from_secs(1);

/// How fast a reading asks: the most calls in one batch, and the least time between the starts of
/// two requests (one line written: a call or a batch, the first `server.version` of a connection
/// included). Clones share the time of the last request, so every connection of one reading keeps
/// to it.
#[derive(Clone, Debug)]
pub struct Pace {
    /// The least time between the starts of two requests; `None`: they follow each other.
    pub interval: Option<Duration>,
    /// The most calls in one batch, from 1 to [`BATCH`].
    pub batch: usize,
    last: Arc<Mutex<Option<Instant>>>,
}

impl Default for Pace {
    /// [`BATCH`] calls a batch, nothing spaced: the pace outside a reading, and on this machine.
    fn default() -> Self {
        Pace::new(None, BATCH)
    }
}

impl Pace {
    /// `batch` is brought within 1 to [`BATCH`].
    #[must_use]
    pub fn new(interval: Option<Duration>, batch: usize) -> Self {
        Pace { interval, batch: batch.clamp(1, BATCH), last: Arc::default() }
    }

    /// The pace of a reading from a server `remote` or on this machine, `interval` and `batch` as the
    /// caller set them, else by where the server is: on this machine [`BATCH`] calls a batch and
    /// nothing spaced, as before; on another, [`REMOTE_BATCH`] calls a batch and
    /// [`REMOTE_REQUEST_INTERVAL`] between requests.
    #[must_use]
    pub fn for_server(remote: bool, interval: Option<Duration>, batch: Option<usize>) -> Self {
        if remote {
            let remote_interval = interval.or(Some(REMOTE_REQUEST_INTERVAL));
            return Pace::new(remote_interval, batch.unwrap_or(REMOTE_BATCH));
        }
        Pace::new(interval, batch.unwrap_or(BATCH))
    }

    /// Waits until the next request may start, and notes that it starts now.
    fn wait_turn(&self) {
        let Some(interval) = self.interval else {
            return;
        };
        let mut last_start = self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let left = last_start.and_then(|started| interval.checked_sub(started.elapsed()));
        if let Some(left) = left {
            std::thread::sleep(left);
        }
        *last_start = Some(Instant::now());
    }
}

/// Longest reply line accepted, in bytes (a batch of 100 raw transactions of 400 kB fits).
pub const MAX_LINE: u64 = 64 << 20;

/// Why one batch gave no result to keep.
struct Trouble {
    message: String,
    /// Whether sending it again may give one: a time out or a connection that failed.
    passing: bool,
}

impl Trouble {
    fn passing(message: String) -> Self {
        Trouble { message, passing: true }
    }

    fn lasting(message: impl Into<String>) -> Self {
        Trouble { message: message.into(), passing: false }
    }
}

/// A connection: its two ends, and whether the address reached is not a loopback address.
fn dial(server_address: &str, reach: Reach, waits: &Waits) -> Result<Connection, String> {
    let addresses = resolve_all(server_address, reach)?;
    let (address, stream) = connect_any(server_address, &addresses, CONNECT_TIMEOUT)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT)).map_err(|error| error.to_string())?;
    // Requests are small and answered one batch at a time: send each as soon as it is written.
    stream.set_nodelay(true).map_err(|error| error.to_string())?;
    let reading_end = stream.try_clone().map_err(|error| error.to_string())?;
    let reader = BufReader::new(Bounded::new(reading_end, waits.idle, waits.reply));
    Ok(Connection { writer: stream, reader, is_remote: !address.ip().is_loopback() })
}

/// A connection to the server: the end requests are written to, the bounded end replies are read
/// from, and whether the address reached is not a loopback address.
struct Connection {
    writer: TcpStream,
    reader: BufReader<Bounded>,
    is_remote: bool,
}

fn version_params() -> Value {
    json!(["btc-migration-kit", "1.4"])
}

pub struct Electrum {
    writer: TcpStream,
    reader: BufReader<Bounded>,
    address: String,
    reach: Reach,
    waits: Waits,
    pace: Pace,
    /// When the reading under way started; `None` outside one.
    started: Option<Instant>,
    /// The connection failed: the next batch opens another.
    broken: bool,
    next_id: u64,
    /// Batches sent again after a time out or a connection that failed.
    pub failures_retried: u64,
    /// Calls answered (each call of a batch counts; one sent again after a failure counts once).
    pub calls: u64,
    /// Bytes received.
    pub bytes_in: u64,
    /// Whether the address connected to is not a loopback address.
    pub remote: bool,
    /// The software the server named in its answer to `server.version`, sent once, at the connection:
    /// `Fulcrum` and `ElectrumX` refuse a second one on a connection ("server.version already sent").
    software: String,
}

impl Electrum {
    /// A connection to the server at `server_address`, outside a reading: it waits as
    /// [`Waits::default`] says, never tries a call again, and keeps no pace.
    ///
    /// # Errors
    ///
    /// When the server cannot be reached under `reach` or does not answer `server.version`.
    pub fn connect(server_address: &str, reach: Reach) -> Result<Self, String> {
        Self::open(server_address, reach, Waits::default(), Pace::default(), None)
    }

    /// A connection of a reading started at `started`, which waits and tries again as `waits` says and
    /// keeps to `pace` (shared with the reading's other connections).
    pub(crate) fn reading(
        server_address: &str,
        reach: Reach,
        waits: &Waits,
        pace: &Pace,
        started: Instant,
    ) -> Result<Self, String> {
        Self::open(server_address, reach, waits.clone(), pace.clone(), Some(started))
    }

    fn open(
        server_address: &str,
        reach: Reach,
        waits: Waits,
        pace: Pace,
        started: Option<Instant>,
    ) -> Result<Self, String> {
        let connection = dial(server_address, reach, &waits)?;
        let mut client = Electrum {
            writer: connection.writer,
            reader: connection.reader,
            address: server_address.to_string(),
            reach,
            waits,
            pace,
            started,
            broken: false,
            next_id: 1,
            failures_retried: 0,
            calls: 0,
            bytes_in: 0,
            remote: connection.is_remote,
            software: String::new(),
        };
        let version = client.call(VERSION, version_params())?;
        let named = version.get(0).and_then(Value::as_str).unwrap_or("unknown");
        // The server's own words go into the facts, whose provenance holds at most so many bytes.
        client.software = server_text(named, MAX_PROVENANCE_TEXT);
        Ok(client)
    }

    /// What a long reading says meanwhile.
    pub(crate) fn progress(&self) -> &Progress {
        &self.waits.progress
    }

    /// The most calls this connection puts in one batch.
    pub(crate) fn batch_size(&self) -> usize {
        self.pace.batch
    }

    /// A connection that failed: the next batch opens another.
    fn lost(&mut self, message: String) -> Trouble {
        self.broken = true;
        Trouble::passing(message)
    }

    /// The next reply, skipping server notifications (they carry a method and no id); its bytes and
    /// theirs are added to `received`.
    fn read_reply(&mut self, received: &mut u64) -> Result<Value, Trouble> {
        loop {
            let mut raw = Vec::new();
            let read = (&mut self.reader).take(MAX_LINE + 1).read_until(b'\n', &mut raw);
            let line_length = read.map_err(|error| self.lost(format!("electrum read: {error}")))?;
            if line_length == 0 {
                return Err(self.lost("the electrum server closed the connection".to_string()));
            }
            if line_length as u64 > MAX_LINE {
                return Err(Trouble::lasting(format!("an electrum reply is longer than {MAX_LINE} bytes; refused")));
            }
            if !raw.ends_with(b"\n") {
                return Err(self.lost("the electrum server closed the connection in the middle of a reply".to_string()));
            }
            let line = String::from_utf8(raw).map_err(|_| Trouble::lasting("an electrum reply is not UTF-8"))?;
            *received += line_length as u64;
            let reply: Value = serde_json::from_str(&line)
                .map_err(|error| Trouble::lasting(format!("electrum reply is not JSON: {error}")))?;
            let is_notification = reply.is_object() && reply.get("method").is_some() && reply.get("id").is_none();
            if !is_notification {
                return Ok(reply);
            }
        }
    }

    /// One call: its result.
    ///
    /// # Errors
    ///
    /// As [`Electrum::batch`].
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        Ok(self.batch(&[(method.to_string(), params)])?.remove(0))
    }

    /// Sends the calls in batches of the pace's size at most and returns their results in order.
    ///
    /// # Errors
    ///
    /// When a batch cannot be sent or read (in a reading, after its tries again), or the server
    /// answers a call with an error or leaves one out.
    pub fn batch(&mut self, calls: &[(String, Value)]) -> Result<Vec<Value>, String> {
        let mut results = Vec::with_capacity(calls.len());
        for chunk in calls.chunks(self.pace.batch) {
            results.extend(self.send(chunk)?);
        }
        Ok(results)
    }

    /// One batch; in a reading, sent again when its reply timed out or its connection failed.
    fn send(&mut self, chunk: &[(String, Value)]) -> Result<Vec<Value>, String> {
        let mut failures = 0;
        // A batch sent again keeps its numbers: it goes on a new connection, where none of them was
        // used, so its replies, and the bytes counted from them (which the facts state), are those of
        // a reading without the failure.
        let first_id = self.next_id;
        loop {
            self.waits.progress.within(self.started, self.waits.time_limit)?;
            self.next_id = first_id;
            match self.try_batch(chunk) {
                Ok((results, received)) => {
                    self.calls += chunk.len() as u64;
                    self.bytes_in += received;
                    self.waits.progress.answered(chunk.len() as u64);
                    return Ok(results);
                }
                Err(Trouble { message, passing }) => {
                    if !passing || self.started.is_none() {
                        return Err(message);
                    }
                    if failures == MAX_FAILURE_RETRIES {
                        return Err(gave_up(&message, failures + 1));
                    }
                    failures += 1;
                    self.failures_retried += 1;
                    let wait = backoff(self.waits.retry_delay, failures);
                    self.waits.progress.retried(&message, wait, failures);
                    std::thread::sleep(wait);
                }
            }
        }
    }

    /// One try of a batch, on a new connection when the last one failed: its results, and the bytes
    /// of their reply.
    fn try_batch(&mut self, chunk: &[(String, Value)]) -> Result<(Vec<Value>, u64), Trouble> {
        if self.broken {
            let connection = dial(&self.address, self.reach, &self.waits).map_err(Trouble::passing)?;
            self.writer = connection.writer;
            self.reader = connection.reader;
            self.broken = false;
            self.remote |= connection.is_remote;
            // Its version said first, unless the batch sent again is that very call.
            if chunk.first().is_some_and(|(method, _)| method != VERSION) {
                // Numbered 0, which no call of a reading is, so the batch keeps its numbers.
                let saved_next_id = std::mem::replace(&mut self.next_id, 0);
                let said = self.exchange(&[(VERSION.to_string(), version_params())]);
                self.next_id = saved_next_id;
                said?;
            }
        }
        self.exchange(chunk)
    }

    /// Writes one batch, when the pace lets it start, and reads its reply.
    fn exchange(&mut self, chunk: &[(String, Value)]) -> Result<(Vec<Value>, u64), Trouble> {
        self.pace.wait_turn();
        let first_id = self.next_id;
        let mut requests: Vec<Value> = Vec::with_capacity(chunk.len());
        let mut call_id = first_id;
        for (method, params) in chunk {
            requests.push(json!({"jsonrpc": "2.0", "id": call_id, "method": method, "params": params}));
            call_id += 1;
        }
        self.next_id = call_id;
        let text = if requests.len() == 1 { requests[0].to_string() } else { Value::Array(requests).to_string() };
        // One write for the request and its newline: two small writes let Nagle's algorithm and a
        // delayed ACK hold the newline back (about 40 ms on Linux), which the pace would then count.
        let mut line = text.into_bytes();
        line.push(b'\n');
        let sent = self.writer.write_all(&line);
        sent.map_err(|error| self.lost(format!("electrum write: {error}")))?;
        self.reader.get_mut().restart();
        let mut received = 0;
        let replies = match self.read_reply(&mut received)? {
            Value::Array(replies) => replies,
            single_reply => vec![single_reply],
        };
        let results = results_in_order(chunk, first_id, replies)?;
        Ok((results, received))
    }

    /// The server's tip, from `blockchain.headers.subscribe`.
    ///
    /// # Errors
    ///
    /// As [`Electrum::call`], and when the answer holds no height or no block header.
    pub fn tip(&mut self) -> Result<ChainTip, String> {
        let answer = self.call("blockchain.headers.subscribe", json!([]))?;
        let height = answer.get("height").and_then(Value::as_u64).ok_or("headers.subscribe: no height")?;
        let height = u32::try_from(height).map_err(|_| "headers.subscribe: height out of range")?;
        let hex = answer.get("hex").and_then(Value::as_str).ok_or("headers.subscribe: no header")?;
        let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "headers.subscribe: header is not hex")?;
        let header: bitcoin::block::Header =
            bitcoin::consensus::deserialize(&bytes).map_err(|_| "headers.subscribe: not a block header")?;
        Ok(ChainTip { height, hash: header.block_hash() })
    }
}

impl Electrum {
    /// The block header at `height` (`blockchain.block.header`).
    ///
    /// # Errors
    ///
    /// As [`Electrum::call`], and when the answer is not a block header in hex.
    pub fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        let answer = self.call("blockchain.block.header", json!([height]))?;
        let hex = answer.as_str().ok_or("block.header: not hex")?;
        let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "block.header: not hex")?;
        bitcoin::consensus::deserialize(&bytes).map_err(|_| "block.header: not a block header".to_string())
    }

    /// The software the server named in `server.version`, at the connection (never asked twice).
    #[must_use]
    pub fn software(&self) -> &str {
        &self.software
    }
}

/// The results of a batch's replies in the order of its calls, numbered from `first_id`: a reply
/// missing, without a numeric id, or carrying an error refuses the batch.
fn results_in_order(chunk: &[(String, Value)], first_id: u64, replies: Vec<Value>) -> Result<Vec<Value>, Trouble> {
    let mut by_id = BTreeMap::new();
    for reply in replies {
        let id = reply.get("id").and_then(Value::as_u64);
        let id = id.ok_or_else(|| Trouble::lasting("electrum reply without a numeric id"))?;
        by_id.insert(id, reply);
    }
    let mut results = Vec::with_capacity(chunk.len());
    let mut call_id = first_id;
    for (method, _) in chunk {
        let reply = by_id.remove(&call_id).ok_or_else(|| Trouble::lasting("electrum batch reply misses a call"))?;
        call_id += 1;
        if let Some(error) = reply.get("error").filter(|error| !error.is_null()) {
            let words = server_text(&error.to_string(), MAX_SERVER_WORDS);
            return Err(Trouble::lasting(format!("electrum error for {method}: {words}")));
        }
        results.push(reply.get("result").cloned().unwrap_or(Value::Null));
    }
    Ok(results)
}

/// The Electrum script hash: SHA-256 of the `scriptPubKey`, bytes reversed, hex.
#[must_use]
pub fn scripthash(script: &Script) -> String {
    let mut hash_bytes = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    hash_bytes.reverse();
    hash_bytes.to_lower_hex_string()
}

/// Waits until the server's tip is `hash` (or returns the current tip when `hash` is `None`).
///
/// # Errors
///
/// When the server cannot be read, or is not at `hash` once `timeout` has passed.
pub fn wait_tip(
    server_address: &str,
    reach: Reach,
    hash: Option<BlockHash>,
    timeout: Duration,
) -> Result<ChainTip, String> {
    poll_tip(|| Electrum::connect(server_address, reach), hash, timeout)
}

/// [`wait_tip`] over the connections `connect` opens.
pub(crate) fn poll_tip(
    connect: impl Fn() -> Result<Electrum, String>,
    hash: Option<BlockHash>,
    timeout: Duration,
) -> Result<ChainTip, String> {
    let start = Instant::now();
    loop {
        let tip = connect()?.tip()?;
        match hash {
            None => return Ok(tip),
            Some(awaited) if awaited == tip.hash => return Ok(tip),
            Some(awaited) => {
                if start.elapsed() > timeout {
                    return Err(format!(
                        "the electrum server is at {} ({}) and not at {awaited} after {}s",
                        tip.height,
                        tip.hash,
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(TIP_POLL_INTERVAL);
            }
        }
    }
}
