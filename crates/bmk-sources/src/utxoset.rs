//! Utxo-set mode: the wallet's unspent outputs read from Bitcoin Core's UTXO set
//! (`scantxoutset`, RPC with the node's cookie), at the node's tip.
//!
//! The UTXO set holds no history: no spend, no published key, no revealed script. The facts
//! therefore say `history: partial`, and the scan gives `EXPOSED_AT_REST` only where the output
//! itself shows a key (P2PK, bare multisig, P2TR) and `UNDETERMINED` for hash-committed outputs.
//! What the mode gives is fast: one pass over the UTXO set per batch of scripts, no index to
//! build; and a second, independent reading of the unspent outputs that the full mode's index
//! computes from the blocks.
//!
//! Each script is sent to the node as a `raw()` descriptor, derived by the kit's own code with the
//! scan's gap limit; a script counts as used when it holds an unspent output (an address emptied
//! long ago looks unused here). Every call must report the same tip, or the facts are refused.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use bitcoin::{BlockHash, Network, OutPoint, ScriptBuf, Txid};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::{network_name, MAX_PROVENANCE_TEXT};
use bmk_inputs::descriptors::ParsedDescriptor;
use bmk_scan::ScriptUse;
use serde_json::{json, Value};

use crate::derive::derive_wallet;
use crate::rpc::Rpc;
use crate::{counted, network_of_chain, server_text, Provenance};

/// The most bitcoins there will ever be: no amount is above.
const MAX_BITCOINS: f64 = 21_000_000.0;
/// Satoshis in a bitcoin.
const SATS_PER_BITCOIN: f64 = 100_000_000.0;

/// Satoshis of an amount in bitcoins as Bitcoin Core writes it (8 decimals). Every valid amount
/// (at most 21 million coins, 2.1e15 satoshis) is below 2^53, so the conversion is exact.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the amount is checked to lie in 0 to 2.1e15 satoshis, a whole number below 2^53 once rounded"
)]
fn sats(amount: &Value) -> Result<u64, String> {
    let bitcoins = amount.as_f64().ok_or("scantxoutset: an amount is not a number")?;
    if !(0.0..=MAX_BITCOINS).contains(&bitcoins) {
        return Err("scantxoutset: an amount is out of range".to_string());
    }
    Ok((bitcoins * SATS_PER_BITCOIN).round() as u64)
}

struct Unspent {
    outpoint: OutPoint,
    script: ScriptBuf,
    value: u64,
    height: u32,
}

/// One `scantxoutset` over `scripts`: the node's tip and the unspent outputs of those scripts.
fn scan(rpc: &mut Rpc, scripts: &[ScriptBuf]) -> Result<(ChainTip, Vec<Unspent>), String> {
    let mut descriptors: Vec<Value> = Vec::with_capacity(scripts.len());
    for script in scripts {
        descriptors.push(json!(format!("raw({})", script.to_hex_string())));
    }
    // One call over the whole set, which says nothing itself.
    rpc.progress.step(
        format!("the node is scanning its UTXO set for {}", counted(scripts.len() as u64, "script", "scripts")),
        "",
        0,
    );
    let answer = rpc.call("scantxoutset", json!(["start", descriptors]))?;
    if answer.get("success").and_then(Value::as_bool) != Some(true) {
        return Err("scantxoutset did not complete (another scan running, or aborted)".to_string());
    }
    let height = answer.get("height").and_then(Value::as_u64).ok_or("scantxoutset: no height")?;
    let height = u32::try_from(height).map_err(|_| "scantxoutset: height out of range")?;
    let best = answer.get("bestblock").and_then(Value::as_str).ok_or("scantxoutset: no bestblock")?;
    let best = BlockHash::from_str(best).map_err(|_| "scantxoutset: bad bestblock")?;
    let asked: BTreeSet<&ScriptBuf> = scripts.iter().collect();
    let entries = answer.get("unspents").and_then(Value::as_array).ok_or("scantxoutset: no unspents")?;
    let mut unspent = Vec::with_capacity(entries.len());
    for entry in entries {
        unspent.push(read_unspent(entry, &asked, height)?);
    }
    Ok((ChainTip { height, hash: best }, unspent))
}

/// One entry of `scantxoutset`'s `unspents`, refused when its script was not asked or its height is
/// not one of the chain at `tip_height`.
fn read_unspent(entry: &Value, asked: &BTreeSet<&ScriptBuf>, tip_height: u32) -> Result<Unspent, String> {
    let txid = entry.get("txid").and_then(Value::as_str).ok_or("scantxoutset: an unspent has no txid")?;
    let txid = Txid::from_str(txid).map_err(|_| "scantxoutset: bad txid")?;
    let vout = entry.get("vout").and_then(Value::as_u64).ok_or("scantxoutset: an unspent has no vout")?;
    let vout = u32::try_from(vout).map_err(|_| "scantxoutset: vout out of range")?;
    let script_hex =
        entry.get("scriptPubKey").and_then(Value::as_str).ok_or("scantxoutset: an unspent has no script")?;
    let script = ScriptBuf::from_hex(script_hex).map_err(|_| "scantxoutset: a script is not hex")?;
    if !asked.contains(&script) {
        return Err(format!("scantxoutset returned {txid}:{vout}, whose script was not asked"));
    }
    let height = entry.get("height").and_then(Value::as_u64).ok_or("scantxoutset: an unspent has no height")?;
    let height = u32::try_from(height).map_err(|_| "scantxoutset: height out of range")?;
    if height == 0 || height > tip_height {
        return Err(format!("scantxoutset: {txid}:{vout} has height {height}, outside 1 to the tip {tip_height}"));
    }
    let value = sats(entry.get("amount").unwrap_or(&Value::Null))?;
    Ok(Unspent { outpoint: OutPoint { txid, vout }, script, value, height })
}

/// What the scans of a reading found: the tip they all read at, the unspent outputs, the scripts
/// holding one, and the scripts asked.
#[derive(Default)]
struct Scans {
    tip: Option<ChainTip>,
    unspent: BTreeMap<OutPoint, Unspent>,
    holding: BTreeSet<ScriptBuf>,
    asked: BTreeSet<ScriptBuf>,
    count: u64,
}

impl Scans {
    /// Scans the scripts of `scripts` not asked yet, then says of each whether it holds an unspent
    /// output: in the node's set of unspent outputs, a script is used when it holds one.
    fn scan_new(&mut self, rpc: &mut Rpc, scripts: &[ScriptBuf]) -> Result<Vec<ScriptUse>, String> {
        let to_scan: Vec<ScriptBuf> = scripts.iter().filter(|script| !self.asked.contains(*script)).cloned().collect();
        if !to_scan.is_empty() {
            let (tip, found) = scan(rpc, &to_scan)?;
            self.count += 1;
            if let Some(first_tip) = self.tip.filter(|first_tip| *first_tip != tip) {
                return Err(format!(
                    "the node's tip moved between two scans ({} then {}); run again",
                    first_tip.height, tip.height
                ));
            }
            self.tip = Some(tip);
            self.asked.extend(to_scan);
            for unspent in found {
                self.holding.insert(unspent.script.clone());
                self.unspent.insert(unspent.outpoint, unspent);
            }
        }
        let mut uses = Vec::with_capacity(scripts.len());
        for script in scripts {
            let is_holding = self.holding.contains(script);
            uses.push(ScriptUse { used: is_holding, holding: is_holding });
        }
        Ok(uses)
    }
}

/// Refuses a node of another network.
fn check_chain(rpc: &mut Rpc, network: Network) -> Result<(), String> {
    let chain_info = rpc.call("getblockchaininfo", json!([]))?;
    let chain = chain_info.get("chain").and_then(Value::as_str).ok_or("getblockchaininfo: no chain")?;
    if network_of_chain(chain) != Some(network) {
        return Err(format!("the node runs {chain}, not the network asked"));
    }
    Ok(())
}

/// Writes the facts; returns a one-line summary.
///
/// # Errors
///
/// When the node is of another network, cannot be read, gives an unspent output it was not asked
/// about, or moves its tip between two scans.
pub fn facts(
    parsed: &[ParsedDescriptor],
    rpc: &mut Rpc,
    network: Network,
    gap_limit: u32,
) -> Result<(Value, String), String> {
    let progress = rpc.progress.clone();
    let _heartbeat = progress.begin("utxo-set", "call");
    check_chain(rpc, network)?;
    // What the node says it runs, when it says: the facts hold without it.
    let network_info = rpc.call("getnetworkinfo", json!([])).ok();
    let subversion = network_info.as_ref().and_then(|info| info.get("subversion")).and_then(Value::as_str);
    let software = subversion.map(|named| server_text(named, MAX_PROVENANCE_TEXT));

    let mut scans = Scans::default();
    derive_wallet(parsed, gap_limit, &mut |scripts| scans.scan_new(rpc, scripts))?;
    let tip = scans.tip.ok_or("no script to scan")?;

    let mut utxos: Vec<Value> = Vec::with_capacity(scans.unspent.len());
    for unspent in scans.unspent.values() {
        utxos.push(json!({
            "outpoint": unspent.outpoint.to_string(),
            "script_pubkey": unspent.script.to_hex_string(),
            "value_sats": unspent.value,
            "height": unspent.height,
        }));
    }
    let provenance = Provenance {
        mode: "utxo-set",
        server_kind: "bitcoin-core-rpc",
        server: rpc.addr().to_string(),
        software: software.clone(),
        remote: rpc.remote,
        scripts_asked: scans.asked.len() as u64,
        neighbour_scripts_asked: 0,
        merkle_proofs_checked: 0,
        unconfirmed_ignored: 0,
    };
    let height = tip.height;
    let hash = tip.hash;
    let software_words = software.as_deref().unwrap_or("software not named");
    let server = rpc.addr();
    let scripts_asked = scans.asked.len();
    let scan_count = scans.count;
    let source = format!(
        "utxo-set mode: Bitcoin Core's UTXO set at {height} ({software_words}), read by scantxoutset over RPC at {server}; {scripts_asked} scripts asked in \
         {scan_count} scan(s). The UTXO set holds no history: no spend, no published key, no revealed script, so the \
         history is partial."
    );
    let summary = format!(
        "utxo-set: tip {height} ({hash}); {} asked in {}, {}",
        counted(scripts_asked as u64, "script", "scripts"),
        counted(scan_count, "scan", "scans"),
        counted(utxos.len() as u64, "unspent output", "unspent outputs")
    );
    let facts = json!({
        "format": "chain-facts/1",
        "network": network_name(network),
        "tip": {"height": height, "hash": hash.to_string()},
        "history": "partial",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": utxos,
    });
    Ok((facts, summary))
}
