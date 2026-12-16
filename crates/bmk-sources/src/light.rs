//! Light mode: chain facts from an Electrum server (`electrs`, `Fulcrum`, `ElectrumX`), local by default.
//!
//! The server indexes by script, so the facts say `history: partial`: the
//! kit then gives `EXPOSED_AT_REST` where the evidence shows it and
//! `UNDETERMINED` otherwise, never `EXPOSED_ON_SPEND` (BIP 362, fail-closed).
//!
//! For every wallet script, its history (`blockchain.scripthash.get_history`,
//! confirmed entries only) and the raw transactions in it are listed in the
//! facts; the kit extracts the published keys, revealed scripts and leaves,
//! and counts the spends itself. Unspent outputs are computed from the
//! confirmed history alone, so a spend waiting in the mempool never hides an
//! output and never counts. For the scripts that hold unspent outputs, the
//! adapter also asks for the "neighbour" scripts: the other encodings and
//! wrappers of the same keys (P2PK, P2PKH, P2WPKH, P2SH-P2WPKH, an untweaked
//! P2TR) and of the same script (P2SH, P2WSH, P2SH-P2WSH). A key published
//! only inside another script or a Taproot leaf stays out of reach: only a
//! chain-wide index finds it.
//!
//! Every listed transaction is checked against the header of the block the server names for it,
//! by a Merkle proof (`blockchain.transaction.get_merkle`); a 64-byte transaction, which a proof
//! cannot tell from an inner node, is refused. The server's genesis block must be the network's,
//! and the tip it names the block its chain holds at that height; on the main network every header
//! relied on must carry the work the network asks, and the tip's height is read from its first
//! transaction (`blockchain.transaction.id_from_pos`, with its Merkle proof; BIP 34). `server.version`
//! is sent once per connection, as `Fulcrum` and `ElectrumX` require. A block added on top while the
//! wallet is read changes nothing; a chain that changed at or below the first tip fails the reading.
//!
//! The scan itself ([`crate::script_scan`]) is shared with the Esplora source ([`crate::esplora`]).
//! A reading waits, sends again what failed in passing and says where it is as [`crate::patience`]
//! says ([`facts_with`]); none of it changes the facts written.
//!
//! A server that is not on this machine, a public one most often, is asked politely by default
//! ([`bounds`]): ten calls a batch, a request a second at most ([`Pace::for_server`]), and at most
//! [`REMOTE_MAX_PREVOUT_FETCHES`] previous transactions fetched for the scripts the listed
//! transactions spend. One transaction can spend tens of thousands of outputs: past the bound, the
//! transactions that would need more are left out of the facts, which say so, and the error output
//! too ([`crate::script_scan::scan_bounded`]). A server on this machine is read as before: a
//! hundred calls a batch, nothing spaced, every parent fetched.

use std::str::FromStr;
use std::time::{Duration, Instant};

use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, Network, ScriptBuf, Txid};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::{json, Value};

use crate::electrum::{poll_tip, scripthash, Electrum, Pace};
use crate::merkle::branch_of_answer;
use crate::patience::{Progress, Waits};
use crate::script_scan::{branch_proves, check_tip, holds_block, scan_bounded, History, Scanned, ScriptIndex};
use crate::{counted, resolve_all, work, Reach};

/// The most previous transactions a reading from a server that is not on this machine fetches by
/// default: at [`crate::electrum::REMOTE_BATCH`] calls a second, a little over three minutes.
pub const REMOTE_MAX_PREVOUT_FETCHES: usize = 2000;
/// The gap limit of a reading whose caller sets none: 20 unused addresses in a row end a chain
/// (BIP 44's address gap limit).
const DEFAULT_GAP_LIMIT: u32 = 20;
/// The longest wait for the server to reach the tip the caller asks for (`--wait-tip`).
const TIP_WAIT_TIMEOUT: Duration = Duration::from_secs(90);

pub struct LightOptions {
    pub electrum: String,
    pub reach: Reach,
    pub network: Network,
    pub gap_limit: u32,
    pub neighbours: bool,
    pub wait_tip: Option<BlockHash>,
    /// The least time between the starts of two requests; `None`: by where the server is
    /// ([`Pace::for_server`]).
    pub request_interval: Option<Duration>,
    /// The most calls in one batch, from 1 to [`crate::electrum::BATCH`]; `None`: by where the server is.
    pub batch_size: Option<usize>,
    /// The most previous transactions fetched; `None`: by where the server is
    /// ([`REMOTE_MAX_PREVOUT_FETCHES`] on another machine, no bound on this one).
    pub max_prevout_fetches: Option<usize>,
}

impl LightOptions {
    /// The options of a reading of `electrum`, every bound left to the kit.
    pub fn new(electrum: impl Into<String>, reach: Reach, network: Network) -> Self {
        LightOptions {
            electrum: electrum.into(),
            reach,
            network,
            gap_limit: DEFAULT_GAP_LIMIT,
            neighbours: true,
            wait_tip: None,
            request_interval: None,
            batch_size: None,
            max_prevout_fetches: None,
        }
    }
}

/// What a reading of [`LightOptions`] keeps to.
#[derive(Clone, Debug)]
pub struct Bounds {
    /// Whether an address of the server is not a loopback address.
    pub remote: bool,
    pub pace: Pace,
    /// The most previous transactions fetched; `None`: no bound.
    pub max_prevout_fetches: Option<usize>,
}

/// The pace and the bound on previous transactions of a reading of `options`: as `options` sets
/// them, else by where the server is (any address of its name not a loopback address makes it
/// remote).
///
/// # Errors
///
/// When the server's address cannot be used under the options' reach.
pub fn bounds(options: &LightOptions) -> Result<Bounds, String> {
    let addresses = resolve_all(&options.electrum, options.reach)?;
    let remote = addresses.iter().any(|address| !address.ip().is_loopback());
    let max_prevout_fetches = match options.max_prevout_fetches {
        Some(limit) => Some(limit),
        None if remote => Some(REMOTE_MAX_PREVOUT_FETCHES),
        None => None,
    };
    let pace = Pace::for_server(remote, options.request_interval, options.batch_size);
    Ok(Bounds { remote, pace, max_prevout_fetches })
}

/// The history of one script from a `blockchain.scripthash.get_history` result, entries above
/// `tip_height` or waiting in the mempool counted as unconfirmed.
fn history_of(result: &Value, tip_height: u32) -> Result<History, String> {
    let mut history = History::default();
    for entry in result.as_array().ok_or("get_history: not a list")? {
        let txid = entry.get("tx_hash").and_then(Value::as_str).ok_or("get_history: no tx_hash")?;
        let txid = Txid::from_str(txid).map_err(|_| "get_history: bad tx_hash")?;
        let height = entry.get("height").and_then(Value::as_i64).ok_or("get_history: no height")?;
        let confirmed_height = u32::try_from(height).ok().filter(|height| *height >= 1 && *height <= tip_height);
        if let Some(confirmed_height) = confirmed_height {
            history.confirmed.push((txid, confirmed_height));
            continue;
        }
        // Mempool entries (0 or -1), or a block above the tip read at the start.
        history.unconfirmed += 1;
        if height <= 0 {
            history.waiting.push(txid);
        }
    }
    Ok(history)
}

impl ScriptIndex for Electrum {
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String> {
        let mut calls: Vec<(String, Value)> = Vec::with_capacity(scripts.len());
        for script in scripts {
            calls.push(("blockchain.scripthash.get_history".to_string(), json!([scripthash(script)])));
        }
        let mut histories = Vec::with_capacity(scripts.len());
        for result in said(self, "script histories", &calls)? {
            histories.push(history_of(&result, tip_height)?);
        }
        Ok(histories)
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        let mut calls: Vec<(String, Value)> = Vec::with_capacity(txids.len());
        for txid in txids {
            calls.push(("blockchain.transaction.get".to_string(), json!([txid.to_string()])));
        }
        let mut raw_transactions = Vec::with_capacity(txids.len());
        for result in said(self, "transactions", &calls)? {
            let hex = result.as_str().ok_or("transaction.get: not hex")?;
            raw_transactions.push(Vec::<u8>::from_hex(hex).map_err(|_| "transaction.get: not hex".to_string())?);
        }
        Ok(raw_transactions)
    }

    fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        Electrum::header(self, height)
    }

    fn progress(&self) -> Option<&Progress> {
        Some(Electrum::progress(self))
    }

    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &bitcoin::block::Header) -> Result<bool, String> {
        let answer = self.call("blockchain.transaction.get_merkle", json!([txid.to_string(), height]))?;
        let position = answer.get("pos").and_then(Value::as_u64).ok_or("get_merkle: no pos")?;
        let branch = branch_of_answer(&answer, "get_merkle")?;
        Ok(branch_proves(txid, position, &branch, header))
    }

    fn coinbase(&mut self, height: u32, header: &bitcoin::block::Header) -> Result<bitcoin::Transaction, String> {
        let answer = self.call("blockchain.transaction.id_from_pos", json!([height, 0, true]))?;
        let txid = answer
            .get("tx_hash")
            .and_then(Value::as_str)
            .and_then(|txid_text| Txid::from_str(txid_text).ok())
            .ok_or("id_from_pos: no tx_hash")?;
        let branch = branch_of_answer(&answer, "id_from_pos")?;
        if !branch_proves(&txid, 0, &branch, header) {
            return Err(format!("the server's Merkle proof does not put {txid} first in the block at height {height}"));
        }
        let raw = self.raw_transactions(&[&txid])?.pop().ok_or("transaction.get: no answer")?;
        work::first_transaction(&raw, &txid, height)
    }
}

/// The results of `calls`, batch by batch, the reading's progress saying how many of them are read.
fn said(electrum: &mut Electrum, step: &'static str, calls: &[(String, Value)]) -> Result<Vec<Value>, String> {
    if !calls.is_empty() {
        electrum.progress().step(step, "read", calls.len());
    }
    let mut results = Vec::with_capacity(calls.len());
    for chunk in calls.chunks(electrum.batch_size()) {
        results.extend(electrum.batch(chunk)?);
        electrum.progress().advance(chunk.len());
    }
    Ok(results)
}

/// Refuses a reading if the server's chain no longer holds the tip read first. A block added on top
/// changes nothing: every history entry above the first tip is left out as unconfirmed.
fn still_at(electrum: &mut Electrum, first_tip: &ChainTip) -> Result<(), String> {
    let tip_now = electrum.tip()?;
    if tip_now == *first_tip {
        return Ok(());
    }
    let holds_first_tip =
        holds_block(&tip_now, first_tip, |height| electrum.header(height).map(|header| header.block_hash()))?;
    if !holds_first_tip {
        return Err(format!(
            "the electrum server's chain changed at or below block {} while it was read (a reorganisation); run again",
            first_tip.height
        ));
    }
    Ok(())
}

/// Writes the facts; returns a one-line summary.
///
/// # Errors
///
/// As [`facts_with`].
pub fn facts(parsed: &[ParsedDescriptor], options: &LightOptions) -> Result<(Value, String), String> {
    facts_with(parsed, options, &Waits::default())
}

/// [`facts`], waiting for the server as `waits` says, at the pace and within the bound of [`bounds`].
///
/// # Errors
///
/// When the server cannot be read, is of another network, proves less than it lists, or its chain
/// changes below the tip during the reading.
pub fn facts_with(
    parsed: &[ParsedDescriptor],
    options: &LightOptions,
    waits: &Waits,
) -> Result<(Value, String), String> {
    let started = Instant::now();
    let reading_bounds = bounds(options)?;
    let _heartbeat = waits.progress.begin("electrum", "call");
    let connect = || Electrum::reading(&options.electrum, options.reach, waits, &reading_bounds.pace, started);
    let tip = poll_tip(connect, options.wait_tip, TIP_WAIT_TIMEOUT)?;
    let mut electrum = connect()?;
    let software = electrum.software().to_string();
    check_genesis(&mut electrum, options.network)?;
    still_at(&mut electrum, &tip)?;
    check_tip(&mut electrum, options.network, &tip)?;

    let prevout_limit = reading_bounds.max_prevout_fetches;
    let found = scan_bounded(
        &mut electrum,
        parsed,
        options.gap_limit,
        options.neighbours,
        tip.height,
        options.network,
        prevout_limit,
    )?;
    let left_out = found.left_out_words();
    if let Some(words) = &left_out {
        waits.progress.note(words);
    }
    still_at(&mut electrum, &tip)?;
    // The address actually connected to, not a second resolution of the name.
    let provenance = found.provenance("electrum", options.electrum.clone(), Some(software.clone()), electrum.remote);
    let source = source_words(&electrum, &found, options, &software, left_out.as_deref());
    let summary = summary_words(&electrum, &found, &tip);
    let facts = found.facts_document(options.network, &tip, &source, &provenance);
    Ok((facts, summary))
}

/// Refuses a server whose genesis block is not the network's.
fn check_genesis(electrum: &mut Electrum, network: Network) -> Result<(), String> {
    let genesis = electrum.header(0)?.block_hash();
    if genesis != bitcoin::constants::genesis_block(network).block_hash() {
        return Err(format!(
            "the electrum server's chain is not {}: its genesis block is {genesis}",
            network_name(network)
        ));
    }
    Ok(())
}

/// The facts' `source` text.
fn source_words(
    electrum: &Electrum,
    found: &Scanned,
    options: &LightOptions,
    software: &str,
    left_out: Option<&str>,
) -> String {
    let server = &options.electrum;
    let wallet_scripts = found.wallet_scripts;
    let neighbour_words = found.neighbour_words(options.neighbours);
    let calls = electrum.calls;
    let bytes_in = electrum.bytes_in;
    let unconfirmed = found.unconfirmed;
    let left_out_words = left_out.map(|words| format!(" {words}.")).unwrap_or_default();
    format!(
        "light mode: Electrum server {server} ({software}), indexed by script, so the history is partial. \
         {wallet_scripts} wallet scripts asked{neighbour_words}; {calls} calls, {bytes_in} bytes received; {unconfirmed} unconfirmed history entries ignored. \
         The server saw every script asked.{left_out_words}"
    )
}

/// The one-line summary of the reading.
fn summary_words(electrum: &Electrum, found: &Scanned, tip: &ChainTip) -> String {
    let [wallet_scripts, neighbour_scripts, transactions, unspent_outputs] = found.summary_counts();
    let calls = counted(electrum.calls, "electrum call", "electrum calls");
    let left_out = found.summary_left_out();
    format!(
        "light: tip {} ({}); {wallet_scripts}, {neighbour_scripts}, {transactions} listed and checked by Merkle proof, {unspent_outputs}; {calls}{left_out}",
        tip.height, tip.hash
    )
}
