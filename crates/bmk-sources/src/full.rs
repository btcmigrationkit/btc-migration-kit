//! Full mode: chain facts from the local index of the whole best chain.
//!
//! Every confirmed transaction from the first block to the tip was examined
//! and every confirmed spend is counted, so the facts say `history: complete`
//! and a hash-committed output with no evidence can be `EXPOSED_ON_SPEND`.
//! The facts carry, for the wallet's scripts, their unspent outputs, their
//! transaction and spend counts, and the raw transactions that published a
//! key or revealed a script or leaf matching one of their commitments: the kit
//! extracts that evidence again itself.

use std::collections::BTreeSet;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Network, ScriptBuf, Txid};
use bmk_core::classify::derived_lookups;
use bmk_core::facts_json::network_name;
use bmk_core::{recognize, ChainFacts};
use bmk_inputs::descriptors::ParsedDescriptor;
use bmk_scan::ScriptUse;
use serde_json::{json, Value};

use crate::derive::{derive_wallet, WalletScript};
use crate::index::Replayed;
use crate::{counted, Provenance};

/// What the replayed chain says of the wallet's scripts, each counted once.
#[derive(Default)]
struct WalletFacts {
    /// The wallet's distinct scripts.
    seen: BTreeSet<ScriptBuf>,
    /// The `scripts[]` entries: each script with a history, its transaction and spend counts.
    scripts: Vec<Value>,
    /// The `utxos[]` entries.
    utxos: Vec<Value>,
    /// The transactions that published a commitment of a wallet script.
    evidence_txids: BTreeSet<Txid>,
    /// Commitments of the wallet's scripts looked up in the evidence.
    lookups: u64,
}

impl WalletFacts {
    /// Adds what the replayed chain says of `wallet_script`, unless it was added already.
    fn add(&mut self, replayed: &Replayed, wallet_script: &WalletScript) {
        let script = &wallet_script.script;
        if !self.seen.insert(script.clone()) {
            return;
        }
        if let Some(entry) = script_entry(replayed, script) {
            self.scripts.push(entry);
        }
        if let Some(outputs) = replayed.utxos.get(script) {
            for (outpoint, value, height) in outputs {
                self.utxos.push(json!({
                    "outpoint": outpoint.to_string(),
                    "script_pubkey": script.to_hex_string(),
                    "value_sats": value.to_sat(),
                    "height": height,
                }));
            }
        }
        for (_, lookup) in derived_lookups(&recognize(script.as_bytes())) {
            self.lookups += 1;
            if let Some(published_at) = replayed.evidence.lookup(&lookup).and_then(|sighting| sighting.at) {
                self.evidence_txids.insert(published_at.txid);
            }
        }
    }
}

/// The `scripts[]` entry of `script`, when some transaction of the chain touches it: its transaction
/// count, and its spend count and first spend when it was spent.
fn script_entry(replayed: &Replayed, script: &ScriptBuf) -> Option<Value> {
    let transaction_count = replayed.tx_counts.get(script)?;
    let mut entry = json!({"script_pubkey": script.to_hex_string(), "tx_count": transaction_count});
    if let Some(spends) = replayed.spends.get(script).filter(|spends| spends.count > 0) {
        entry["spend_count"] = json!(spends.count);
        if let Some(first_spend) = spends.first {
            entry["first_spend"] = json!({"txid": first_spend.txid.to_string(), "height": first_spend.height});
        }
    }
    Some(entry)
}

/// The `transactions[]` entry of the replayed transaction `txid`: its height, its bytes and the
/// scripts its inputs spend.
fn transaction_entry(replayed: &Replayed, txid: &Txid) -> Option<Value> {
    let (height, transaction, prevouts) = replayed.txs.get(txid)?;
    let mut prevout_scripts: Vec<Value> = Vec::with_capacity(prevouts.len());
    for prevout in prevouts {
        let prevout_script = prevout.as_ref().map_or(Value::Null, |script| json!(script.to_hex_string()));
        prevout_scripts.push(prevout_script);
    }
    Some(json!({
        "txid": txid.to_string(),
        "height": height,
        "hex": serialize_hex(transaction),
        "prevout_scripts": prevout_scripts,
    }))
}

/// The facts of the wallet `parsed` from the replayed chain, read from the node's REST interface at
/// `rest_addr`; returns them with a one-line summary.
///
/// # Errors
///
/// When the wallet cannot be derived.
pub fn facts(
    parsed: &[ParsedDescriptor],
    replayed: &Replayed,
    gap_limit: u32,
    rest_addr: &str,
    network: Network,
    remote: bool,
) -> Result<(Value, String), String> {
    let wallet = derive_wallet(parsed, gap_limit, &mut |scripts| {
        let mut uses = Vec::with_capacity(scripts.len());
        for script in scripts {
            let holding = replayed.utxos.get(script).is_some_and(|outputs| !outputs.is_empty());
            uses.push(ScriptUse { used: replayed.used(script), holding });
        }
        Ok(uses)
    })?;
    let mut wallet_facts = WalletFacts::default();
    for wallet_script in &wallet {
        wallet_facts.add(replayed, wallet_script);
    }
    let mut transactions = Vec::with_capacity(wallet_facts.evidence_txids.len());
    for txid in &wallet_facts.evidence_txids {
        // Every evidence transaction is one the replay listed.
        let entry = transaction_entry(replayed, txid).ok_or_else(|| format!("tx {txid}: unknown to the index"))?;
        transactions.push(entry);
    }
    let provenance = Provenance {
        mode: "full",
        server_kind: "bitcoin-core-rest",
        server: rest_addr.to_string(),
        software: None,
        remote,
        // The index reads whole blocks: the node is never asked about a script.
        scripts_asked: 0,
        neighbour_scripts_asked: 0,
        merkle_proofs_checked: 0,
        unconfirmed_ignored: 0,
    };
    let tip_height = replayed.tip.height;
    let examined = replayed.transactions;
    let source = format!(
        "full mode: local index of every block of the node's best chain, 0 to {tip_height}, read from Bitcoin Core's \
         REST interface at {rest_addr} (/rest/block and /rest/spenttxouts; the spent outputs checked against the \
         outputs replayed); {examined} transactions examined, every confirmed spend counted; stored block hashes compared \
         with the node's best chain at each sync, so blocks reorganised away are dropped. No script was asked of the node."
    );
    let summary = summary_words(replayed, &wallet_facts, transactions.len());
    let facts = json!({
        "format": "chain-facts/1",
        "network": network_name(network),
        "tip": {"height": replayed.tip.height, "hash": replayed.tip.hash.to_string()},
        "history": "complete",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": wallet_facts.utxos,
        "scripts": wallet_facts.scripts,
        "transactions": transactions,
    });
    Ok((facts, summary))
}

/// The one-line summary of the facts.
fn summary_words(replayed: &Replayed, wallet_facts: &WalletFacts, transaction_count: usize) -> String {
    let wallet_scripts = counted(wallet_facts.seen.len() as u64, "wallet script", "wallet scripts");
    let scripts_with_history = wallet_facts.scripts.len();
    let unspent_outputs = counted(wallet_facts.utxos.len() as u64, "unspent output", "unspent outputs");
    let lookups = counted(wallet_facts.lookups, "commitment lookup", "commitment lookups");
    let transactions = counted(transaction_count as u64, "evidence transaction", "evidence transactions");
    format!(
        "full: tip {} ({}); {wallet_scripts}, {scripts_with_history} with history, {unspent_outputs}, {lookups}, {transactions} listed",
        replayed.tip.height, replayed.tip.hash
    )
}
