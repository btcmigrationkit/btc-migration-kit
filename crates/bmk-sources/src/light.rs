//! Light mode: chain facts from an Electrum server (electrs, Fulcrum, ElectrumX), local by default.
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
//! is sent once per connection, as Fulcrum and ElectrumX require. A block added on top while the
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
use crate::patience::{Progress, Waits};
use crate::script_scan::{branch_proves, check_tip, scan_bounded, History, ScriptIndex};
use crate::{counted, resolve_all, work, Provenance, Reach};

/// The most previous transactions a reading from a server that is not on this machine fetches by
/// default: at [`crate::electrum::REMOTE_BATCH`] calls a second, a little over three minutes.
pub const REMOTE_MAX_PREVOUT_FETCHES: usize = 2000;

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
            gap_limit: 20,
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

/// The pace and the bound on previous transactions of a reading of `o`: as `o` sets them, else by
/// where the server is (any address of its name not a loopback address makes it remote).
pub fn bounds(o: &LightOptions) -> Result<Bounds, String> {
    let remote = resolve_all(&o.electrum, o.reach)?.iter().any(|sock| !sock.ip().is_loopback());
    let max_prevout_fetches = match o.max_prevout_fetches {
        Some(n) => Some(n),
        None if remote => Some(REMOTE_MAX_PREVOUT_FETCHES),
        None => None,
    };
    Ok(Bounds { remote, pace: Pace::for_server(remote, o.request_interval, o.batch_size), max_prevout_fetches })
}

impl ScriptIndex for Electrum {
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String> {
        let calls: Vec<(String, Value)> =
            scripts.iter().map(|s| ("blockchain.scripthash.get_history".to_string(), json!([scripthash(s)]))).collect();
        let mut out = Vec::with_capacity(scripts.len());
        for r in said(self, "script histories", &calls)? {
            let mut h = History::default();
            for e in r.as_array().ok_or("get_history: not a list")? {
                let txid = e.get("tx_hash").and_then(Value::as_str).ok_or("get_history: no tx_hash")?;
                let txid = Txid::from_str(txid).map_err(|_| "get_history: bad tx_hash")?;
                let height = e.get("height").and_then(Value::as_i64).ok_or("get_history: no height")?;
                if height >= 1 && height <= i64::from(tip_height) {
                    h.confirmed.push((txid, height as u32));
                } else {
                    // Mempool entries (0 or -1), or a block above the tip read at the start.
                    h.unconfirmed += 1;
                    if height <= 0 {
                        h.waiting.push(txid);
                    }
                }
            }
            out.push(h);
        }
        Ok(out)
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        let calls: Vec<(String, Value)> =
            txids.iter().map(|t| ("blockchain.transaction.get".to_string(), json!([t.to_string()]))).collect();
        said(self, "transactions", &calls)?
            .into_iter()
            .map(|r| {
                let hex = r.as_str().ok_or("transaction.get: not hex")?;
                Vec::<u8>::from_hex(hex).map_err(|_| "transaction.get: not hex".to_string())
            })
            .collect()
    }

    fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        Electrum::header(self, height)
    }

    fn progress(&self) -> Option<&Progress> {
        Some(Electrum::progress(self))
    }

    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &bitcoin::block::Header) -> Result<bool, String> {
        let v = self.call("blockchain.transaction.get_merkle", json!([txid.to_string(), height]))?;
        let pos = v.get("pos").and_then(Value::as_u64).ok_or("get_merkle: no pos")?;
        Ok(branch_proves(txid, pos, &merkle_branch(&v, "get_merkle")?, header))
    }

    fn coinbase(&mut self, height: u32, header: &bitcoin::block::Header) -> Result<bitcoin::Transaction, String> {
        let v = self.call("blockchain.transaction.id_from_pos", json!([height, 0, true]))?;
        let txid = v
            .get("tx_hash")
            .and_then(Value::as_str)
            .and_then(|t| Txid::from_str(t).ok())
            .ok_or("id_from_pos: no tx_hash")?;
        if !branch_proves(&txid, 0, &merkle_branch(&v, "id_from_pos")?, header) {
            return Err(format!("the server's Merkle proof does not put {txid} first in the block at height {height}"));
        }
        let raw = self.raw_transactions(&[&txid])?.pop().ok_or("transaction.get: no answer")?;
        work::first_transaction(&raw, &txid, height)
    }
}

/// The results of `calls`, batch by batch, the reading's progress saying how many of them are read.
fn said(el: &mut Electrum, step: &'static str, calls: &[(String, Value)]) -> Result<Vec<Value>, String> {
    if !calls.is_empty() {
        el.progress().step(step, "read", calls.len());
    }
    let mut out = Vec::with_capacity(calls.len());
    for chunk in calls.chunks(el.batch_size()) {
        out.extend(el.batch(chunk)?);
        el.progress().advance(chunk.len());
    }
    Ok(out)
}

/// The Merkle branch of an answer (`merkle`, hex in display order), in internal byte order.
fn merkle_branch(v: &Value, what: &str) -> Result<Vec<[u8; 32]>, String> {
    v.get("merkle")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{what}: no merkle"))?
        .iter()
        .map(|h| {
            let mut b =
                <[u8; 32]>::from_hex(h.as_str().unwrap_or_default()).map_err(|_| format!("{what}: bad hash"))?;
            b.reverse(); // hex is in display order
            Ok(b)
        })
        .collect()
}

/// Refuses a reading if the server's chain no longer holds the tip read first. A block added on top
/// changes nothing: every history entry above the first tip is left out as unconfirmed.
fn still_at(el: &mut Electrum, tip: &ChainTip) -> Result<(), String> {
    if el.tip()? != *tip && el.header(tip.height).map(|h| h.block_hash()).ok() != Some(tip.hash) {
        return Err(format!(
            "the electrum server's chain changed at or below block {} while it was read (a reorganisation); run again",
            tip.height
        ));
    }
    Ok(())
}

/// Writes the facts; returns a one-line summary.
pub fn facts(parsed: &[ParsedDescriptor], o: &LightOptions) -> Result<(Value, String), String> {
    facts_with(parsed, o, &Waits::default())
}

/// [`facts`], waiting for the server as `waits` says, at the pace and within the bound of [`bounds`].
pub fn facts_with(parsed: &[ParsedDescriptor], o: &LightOptions, waits: &Waits) -> Result<(Value, String), String> {
    let started = Instant::now();
    let b = bounds(o)?;
    let _beat = waits.progress.begin("electrum", "call");
    let connect = || Electrum::reading(&o.electrum, o.reach, waits, &b.pace, started);
    let tip = poll_tip(connect, o.wait_tip, Duration::from_secs(90))?;
    let mut el = connect()?;
    let server = el.software().to_string();
    let genesis = el.header(0)?.block_hash();
    if genesis != bitcoin::constants::genesis_block(o.network).block_hash() {
        return Err(format!(
            "the electrum server's chain is not {}: its genesis block is {genesis}",
            network_name(o.network)
        ));
    }
    still_at(&mut el, &tip)?;
    check_tip(&mut el, o.network, &tip)?;

    let found = scan_bounded(&mut el, parsed, o.gap_limit, o.neighbours, tip.height, o.network, b.max_prevout_fetches)?;
    let left_out = found.left_out_words();
    if let Some(words) = &left_out {
        waits.progress.note(words);
    }
    still_at(&mut el, &tip)?;
    let provenance = Provenance {
        mode: "light",
        server_kind: "electrum",
        server: o.electrum.clone(),
        software: Some(server.clone()),
        // The address actually connected to, not a second resolution of the name.
        remote: el.remote,
        scripts_asked: (found.wallet_scripts + found.neighbour_scripts) as u64,
        neighbour_scripts_asked: found.neighbour_scripts as u64,
        merkle_proofs_checked: found.merkle_checked,
        unconfirmed_ignored: found.unconfirmed,
    };
    let source = format!(
        "light mode: Electrum server {} ({server}), indexed by script, so the history is partial. \
         {} wallet scripts asked{}; {} calls, {} bytes received; {} unconfirmed history entries ignored. \
         The server saw every script asked.{}",
        o.electrum,
        found.wallet_scripts,
        if o.neighbours {
            format!(
                ", and {} neighbour scripts (other encodings and wrappers of their keys and scripts), {} with history",
                found.neighbour_scripts, found.neighbours_with_history
            )
        } else {
            ", no neighbour scripts".to_string()
        },
        el.calls,
        el.bytes_in,
        found.unconfirmed,
        left_out.map(|w| format!(" {w}.")).unwrap_or_default()
    );
    let summary = format!(
        "light: tip {} ({}); {}, {}, {} listed and checked by Merkle proof, {}; {}{}",
        tip.height,
        tip.hash,
        counted(found.wallet_scripts as u64, "wallet script", "wallet scripts"),
        counted(found.neighbour_scripts as u64, "neighbour script", "neighbour scripts"),
        counted(found.transactions.len() as u64, "transaction", "transactions"),
        counted(found.utxos.len() as u64, "unspent output", "unspent outputs"),
        counted(el.calls, "electrum call", "electrum calls"),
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
        "network": network_name(o.network),
        "tip": {"height": tip.height, "hash": tip.hash.to_string()},
        "history": "partial",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": found.utxos,
        "transactions": found.transactions,
    });
    found.write_mempool(&mut facts);
    Ok((facts, summary))
}
