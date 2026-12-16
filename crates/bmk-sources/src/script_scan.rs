//! The scan shared by the sources that index the chain by script: an Electrum server ([`crate::light`])
//! and an Esplora server ([`crate::esplora`]).
//!
//! The wallet's scripts are derived up to the gap limit, each script's confirmed history is listed
//! and every transaction in it is fetched, checked against its txid, and checked against the header
//! of the block the server names for it by a Merkle proof; a 64-byte transaction, which a proof
//! cannot tell from an inner node, is refused, and so is a transaction the server puts in a block
//! its lock time keeps it out of. On the main network every header relied on must carry the work
//! the network asks ([`crate::work`]), and a block at or above the kit's checkpoint counts only
//! with the five blocks above it linked to it (or up to the tip); the tip itself is checked by
//! [`check_tip`]. Unspent outputs are computed from the confirmed history alone, so a spend waiting
//! in the mempool never hides an output and never counts; a source that lists its mempool
//! ([`ScriptIndex::mempool_txids`], Esplora) or a script's waiting entries in its history
//! (Electrum) names the outputs a waiting transaction spends (`mempool_spends`, with its fee and
//! size when its inputs are all known), for the plan to say so, and the unused scripts of each
//! chain a waiting transaction pays (`mempool_pays`), which a plan never takes as new. For the
//! scripts that hold unspent outputs, the "neighbour" scripts are asked too: the other encodings
//! and wrappers of the same keys (P2PK, P2PKH, P2WPKH, P2SH-P2WPKH, an untweaked P2TR) and of the
//! same script (P2SH, P2WSH, P2SH-P2WSH). The parents of every listed transaction are fetched for
//! the scripts their spent outputs carry, unless the server gives those scripts itself (a node,
//! from its undo data). A reading may bound how many parents it fetches ([`scan_bounded`]): the
//! transactions that need the fewest are completed first, and a transaction whose parents would pass
//! the bound is left out of the facts, so that what it would show is not evidence there (an output
//! only it shows exposed comes out `UNDETERMINED`, the history being partial); the facts' `source`
//! text says how many were left out.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::absolute::LockTime;
use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, Txid};
use bmk_core::facts::ChainTip;
use bmk_inputs::descriptors::ParsedDescriptor;
use bmk_scan::ScriptUse;
use serde_json::{json, Value};

use crate::derive::{derive_wallet, key_neighbours, script_neighbours};
use crate::merkle::{is_64_byte_transaction, proves_inclusion};
use crate::patience::Progress;
use crate::work;

/// A script's history as a server lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct History {
    /// Confirmed entries at or below the tip: the transaction and the height of its block.
    pub confirmed: Vec<(Txid, u32)>,
    /// Entries left out: in the mempool, or in a block above the tip read at the start.
    pub unconfirmed: usize,
    /// Of those, the entries waiting in the mempool, when the server lists them in the history (an
    /// Electrum server): their txids. An Esplora server's history is confirmed only.
    pub waiting: Vec<Txid>,
}

/// A server that lists the history of a script.
pub trait ScriptIndex {
    /// The history of each script, in the order given, at `tip_height`.
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String>;
    /// The serialized transactions, in the order given; [`scan`] checks each against its txid.
    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String>;
    /// The header of the block at `height` on the server's chain.
    fn header(&mut self, height: u32) -> Result<Header, String>;
    /// Whether the server's proof puts `txid` in the block at `height`, whose header is `header`.
    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &Header) -> Result<bool, String>;
    /// The transactions the server lists as waiting in its mempool for `script` (their txids), when
    /// it says; none by default. Asked only for the scripts that hold unspent outputs; [`scan`]
    /// fetches each with [`ScriptIndex::raw_transactions`] and checks it against its txid.
    fn mempool_txids(&mut self, _script: &ScriptBuf) -> Result<Vec<Txid>, String> {
        Ok(Vec::new())
    }
    /// The scripts of the outputs `tx` spends (`None` for a coinbase input), when the server gives
    /// them without the parent transactions (a node, from the block's undo data). `Ok(None)`, the
    /// default: [`scan`] fetches the parents with [`ScriptIndex::raw_transactions`].
    fn prevout_scripts(&mut self, _tx: &Transaction, _height: u32) -> Result<Option<Vec<Option<ScriptBuf>>>, String> {
        Ok(None)
    }
    /// Where a long reading says how far it is; none by default.
    fn progress(&self) -> Option<&Progress> {
        None
    }
    /// The first transaction of the block at `height`, whose header is `header`: checked against its
    /// txid and, by a Merkle proof, as the first of that block. Asked of the tip on the main network,
    /// for the height it states (BIP 34, [`check_tip`]); a source that cannot give it refuses.
    fn coinbase(&mut self, height: u32, _header: &Header) -> Result<Transaction, String> {
        Err(format!("this source cannot give the first transaction of block {height}"))
    }
}

/// Checks the tip a server names against its own chain: the block it holds at that height must be
/// that tip, so the height is not only a number in an answer. On the main network the tip's header
/// must also carry the work the network asks there ([`work::check_header`]), the tip must be at or
/// above the kit's checkpoint, and its first transaction must state its height (BIP 34) under a
/// Merkle proof: that height becomes the lock time of the plan's transactions.
pub fn check_tip<I: ScriptIndex>(ix: &mut I, network: Network, tip: &ChainTip) -> Result<(), String> {
    check_block(ix, network, tip, true)
}

/// [`check_tip`] for a block below the tip, read as the chain stood there (`bmk-facts esplora
/// --height`): the same checks, but for the kit's checkpoint, which a block older than it is below
/// (the server's own tip is checked against it first).
pub fn check_past_block<I: ScriptIndex>(ix: &mut I, network: Network, block: &ChainTip) -> Result<(), String> {
    check_block(ix, network, block, false)
}

fn check_block<I: ScriptIndex>(ix: &mut I, network: Network, tip: &ChainTip, checkpoint: bool) -> Result<(), String> {
    let header = ix.header(tip.height).map_err(|e| {
        format!(
            "the server names block {} ({}) as its tip, and its chain holds no block at that height: {e}",
            tip.height, tip.hash
        )
    })?;
    if header.block_hash() != tip.hash {
        return Err(format!(
            "the server names {} as its tip, at height {}, and its chain holds another block there ({})",
            tip.hash,
            tip.height,
            header.block_hash()
        ));
    }
    if network == Network::Bitcoin {
        work::check_header(tip.height, &header)?;
        if checkpoint && tip.height < work::CHECKPOINT_HEIGHT {
            return Err(format!(
                "the server's tip, block {}, is below block {}, which the main network has reached: the server is \
                 behind, or its chain is not the main network's",
                tip.height,
                work::CHECKPOINT_HEIGHT
            ));
        }
        let first = ix.coinbase(tip.height, &header)?;
        work::check_coinbase_height(&first, tip.height)?;
    }
    Ok(())
}

/// Whether a server's chain, whose tip is now `tip_now`, still holds `first_tip`: the block at its
/// height, asked with `hash_at`, is that block. A chain whose tip is now below that height holds no
/// block there (a reorganisation to a shorter chain). A failure to answer is the server's failure, and
/// is said as such, never taken for a reorganisation.
pub fn holds_block(
    tip_now: &ChainTip,
    first_tip: &ChainTip,
    mut hash_at: impl FnMut(u32) -> Result<BlockHash, String>,
) -> Result<bool, String> {
    if tip_now.height < first_tip.height {
        return Ok(false);
    }
    let hash_there = hash_at(first_tip.height)?;
    Ok(hash_there == first_tip.hash)
}

/// Whether the Merkle branch `branch` puts `txid` at `position` under `header`'s Merkle root.
pub fn branch_proves(txid: &Txid, position: u64, branch: &[[u8; 32]], header: &Header) -> bool {
    proves_inclusion(txid, position, branch, &header.merkle_root)
}

/// What a scan found, for the facts document.
#[derive(Clone, Debug, PartialEq)]
pub struct Scanned {
    /// The `transactions` member: every listed transaction, its height, its hex and the scripts of
    /// the outputs it spends.
    pub transactions: Vec<Value>,
    /// The `utxos` member: the wallet's unspent outputs.
    pub utxos: Vec<Value>,
    pub wallet_scripts: usize,
    pub neighbour_scripts: usize,
    pub neighbours_with_history: usize,
    /// Listed transactions checked by a Merkle proof (all of them).
    pub merkle_checked: u64,
    /// History entries left out because they were not confirmed at the tip.
    pub unconfirmed: u64,
    /// The `mempool_spends` member: each unspent output that a transaction the server lists as
    /// waiting in its mempool spends, with that transaction's txid, and its fee and virtual size when
    /// every output it spends is the wallet's. Never evidence: the plan names them.
    pub mempool_spends: Vec<Value>,
    /// The `mempool_pays` member: each unused script of the wallet that a transaction the server
    /// lists as waiting in its mempool pays, with that transaction's txid. Never evidence: a plan does
    /// not take it as a new address.
    pub mempool_pays: Vec<Value>,
    /// The bound on the parent transactions fetched, when the reading set one.
    pub prevout_limit: Option<usize>,
    /// Parent transactions fetched for the scripts of the outputs the listed transactions spend.
    pub parents_fetched: usize,
    /// Transactions of the wallet's history left out of `transactions`: their parents would have
    /// passed [`Scanned::prevout_limit`].
    pub left_out: usize,
    /// The parent transactions they would still have needed.
    pub parents_not_fetched: usize,
}

impl Scanned {
    /// What the facts' `source` text and the error output say when transactions were left out for the
    /// bound on parent transactions; `None` when none was.
    pub fn left_out_words(&self) -> Option<String> {
        if self.left_out == 0 {
            return None;
        }
        Some(format!(
            "{} of the wallet's transactions left out of these facts: the outputs they spend would have needed \
             {} more previous transactions, past the limit of {} (--max-prevout-fetches). What they would show \
             is not evidence here: an output that only they show exposed comes out UNDETERMINED",
            self.left_out,
            self.parents_not_fetched,
            self.prevout_limit.unwrap_or_default()
        ))
    }

    /// Writes `mempool_spends` and `mempool_pays` into `facts`, each when it names something: a file
    /// without them says nothing waits for the wallet, as far as the server said.
    pub fn write_mempool(&self, facts: &mut Value) {
        if !self.mempool_spends.is_empty() {
            facts["mempool_spends"] = json!(self.mempool_spends);
        }
        if !self.mempool_pays.is_empty() {
            facts["mempool_pays"] = json!(self.mempool_pays);
        }
    }
}

/// Lists the wallet's scripts, their transactions and their unspent outputs at `tip_height`, on
/// `network` (the main network's headers are checked for work).
pub fn scan<I: ScriptIndex>(
    ix: &mut I,
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    neighbours: bool,
    tip_height: u32,
    network: Network,
) -> Result<Scanned, String> {
    scan_bounded(ix, parsed, gap_limit, neighbours, tip_height, network, None)
}

/// [`scan`], fetching at most `prevout_limit` parent transactions (`None`: every one). The listed
/// transactions whose parents are already at hand come first, then those that need the fewest more
/// (by txid among equals); one whose parents would pass the bound is left out of `transactions`, and
/// counted in [`Scanned::left_out`]. The unspent outputs and the Merkle proofs are as without a bound:
/// nothing but evidence is lost, and a source's history being partial, an output without evidence
/// comes out `UNDETERMINED`, never at a lower level.
pub fn scan_bounded<I: ScriptIndex>(
    ix: &mut I,
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    neighbours: bool,
    tip_height: u32,
    network: Network,
    prevout_limit: Option<usize>,
) -> Result<Scanned, String> {
    let mut hist: BTreeMap<ScriptBuf, History> = BTreeMap::new();
    let mut txs: BTreeMap<Txid, Transaction> = BTreeMap::new();
    let wallet = derive_wallet(parsed, gap_limit, &mut |scripts| {
        fetch_histories(ix, scripts, tip_height, &mut hist)?;
        // The transactions of the scripts used, for the outputs they still hold: a script's history
        // lists the transactions that pay it and those that spend from it.
        let want: BTreeSet<Txid> = scripts.iter().flat_map(|s| hist[s].confirmed.iter().map(|(t, _)| *t)).collect();
        fetch_txs(ix, &want, &mut txs)?;
        let spent = spent_in(&txs);
        Ok(scripts
            .iter()
            .map(|s| ScriptUse {
                used: !hist[s].confirmed.is_empty(),
                holding: !unspent_of(&hist, &txs, &spent, s).is_empty(),
            })
            .collect())
    })?;
    let wallet_scripts: BTreeSet<ScriptBuf> = wallet.iter().map(|w| w.script.clone()).collect();

    // The wallet's transactions, and its unspent outputs.
    let mut heights: BTreeMap<Txid, u32> = BTreeMap::new();
    let mut want: BTreeSet<Txid> = BTreeSet::new();
    for s in &wallet_scripts {
        for (t, h) in &hist[s].confirmed {
            want.insert(*t);
            note_height(&mut heights, *t, *h)?;
        }
    }
    fetch_txs(ix, &want, &mut txs)?;

    // Neighbour scripts of the scripts that hold unspent outputs.
    let mut near: BTreeSet<ScriptBuf> = BTreeSet::new();
    if neighbours {
        let spent = spent_in(&txs);
        for w in &wallet {
            if unspent_of(&hist, &txs, &spent, &w.script).is_empty() {
                continue;
            }
            for x in &w.keys {
                near.extend(key_neighbours(x));
            }
            if let Some(inner) = &w.inner {
                near.extend(script_neighbours(inner));
            }
        }
        near.retain(|s| !wallet_scripts.contains(s));
        let list: Vec<ScriptBuf> = near.iter().cloned().collect();
        fetch_histories(ix, &list, tip_height, &mut hist)?;
        let mut more = BTreeSet::new();
        for s in &near {
            for (t, h) in &hist[s].confirmed {
                more.insert(*t);
                note_height(&mut heights, *t, *h)?;
            }
        }
        fetch_txs(ix, &more, &mut txs)?;
    }
    let neighbours_with_history = near.iter().filter(|s| !hist[*s].confirmed.is_empty()).count();

    // Prevout scripts: given by the server, or read from the parents of the listed transactions.
    let (mut left_out, mut parents_not_fetched) = (0, 0);
    let listed: Vec<Txid> = txs.keys().copied().collect();
    let mut given: BTreeMap<Txid, Vec<Option<ScriptBuf>>> = BTreeMap::new();
    for t in &listed {
        if let Some(scripts) = ix.prevout_scripts(&txs[t], heights[t])? {
            let tx = &txs[t];
            let shaped = scripts.len() == tx.input.len()
                && tx.input.iter().zip(&scripts).all(|(i, s)| i.previous_output.is_null() == s.is_none());
            if !shaped {
                return Err(format!("the server's spent outputs of {t} do not match its inputs"));
            }
            given.insert(*t, scripts);
        }
    }
    let (parents, kept_out) = parents_within(&txs, &given, prevout_limit);
    if !kept_out.is_empty() {
        let missing: BTreeSet<Txid> = kept_out.values().flatten().filter(|p| !parents.contains(*p)).copied().collect();
        (left_out, parents_not_fetched) = (kept_out.len(), missing.len());
    }
    let mut all = txs.clone();
    fetch_txs(ix, &parents, &mut all)?;

    let mut transactions = Vec::new();
    for t in &listed {
        if kept_out.contains_key(t) {
            continue;
        }
        let tx = &txs[t];
        let mut prevouts = Vec::new();
        for (n, i) in tx.input.iter().enumerate() {
            if i.previous_output.is_null() {
                prevouts.push(Value::Null);
            } else if let Some(scripts) = given.get(t) {
                let s = scripts[n].as_ref().ok_or_else(|| format!("{t}: no spent output for input {n}"))?;
                prevouts.push(json!(s.to_hex_string()));
            } else {
                let parent = &all[&i.previous_output.txid];
                let out = parent
                    .output
                    .get(i.previous_output.vout as usize)
                    .ok_or_else(|| format!("{t} spends a missing output"))?;
                prevouts.push(json!(out.script_pubkey.to_hex_string()));
            }
        }
        transactions.push(json!({
            "txid": t.to_string(),
            "height": heights[t],
            "hex": serialize_hex(tx),
            "prevout_scripts": prevouts,
        }));
    }
    let mut utxos = Vec::new();
    let spent = spent_in(&txs);
    for s in &wallet_scripts {
        for (op, value) in unspent_of(&hist, &txs, &spent, s) {
            utxos.push(json!({
                "outpoint": op.to_string(),
                "script_pubkey": s.to_hex_string(),
                "value_sats": value,
                "height": heights[&op.txid],
            }));
        }
    }
    // What waits in the mempool, as the server says: the transactions it lists for a script holding
    // unspent outputs that spend one of them. Not evidence (nothing proves what a mempool holds, and
    // it changes): the outputs stay unspent in the facts, and the plan names them.
    let held: BTreeSet<OutPoint> =
        wallet_scripts.iter().flat_map(|s| unspent_of(&hist, &txs, &spent, s)).map(|(op, _)| op).collect();
    let mut waiting: BTreeMap<Txid, Transaction> = BTreeMap::new();
    let mut pending: BTreeMap<OutPoint, Txid> = BTreeMap::new();
    for s in &wallet_scripts {
        if unspent_of(&hist, &txs, &spent, s).is_empty() {
            continue;
        }
        let mut listed: BTreeSet<Txid> = ix.mempool_txids(s)?.into_iter().collect();
        listed.extend(hist[s].waiting.iter().copied());
        listed.retain(|t| !txs.contains_key(t));
        fetch_txs(ix, &listed, &mut waiting)?;
        for t in &listed {
            for i in &waiting[t].input {
                if held.contains(&i.previous_output) {
                    pending.entry(i.previous_output).or_insert(*t);
                }
            }
        }
    }
    // A waiting transaction's fee, when every output it spends is the wallet's (their amounts are
    // known), and its virtual size: what a plan that replaces it must pay more than.
    let value_of: BTreeMap<OutPoint, u64> =
        wallet_scripts.iter().flat_map(|s| unspent_of(&hist, &txs, &spent, s)).collect();
    let mut mempool_spends = Vec::with_capacity(pending.len());
    for (outpoint, waiting_txid) in &pending {
        let mut entry = json!({ "outpoint": outpoint.to_string(), "txid": waiting_txid.to_string() });
        let waiting_tx = &waiting[waiting_txid];
        if let Some(fee_sats) = waiting_fee(waiting_txid, waiting_tx, &value_of)? {
            entry["fee_sats"] = json!(fee_sats);
            entry["vsize"] = json!(waiting_tx.weight().to_vbytes_ceil());
        }
        mempool_spends.push(entry);
    }
    // The unused scripts a waiting transaction pays: a plan must not take one as new. The waiting
    // entries of every unused script's history (Electrum); and, for a server whose history is
    // confirmed only (Esplora), its mempool asked for the first unused script of each chain past
    // its last used one, and for the next while each has a waiting transaction. A question about the
    // mempool the server does not answer ends that chain's: the mempool is never evidence.
    let mut pays: BTreeSet<(ScriptBuf, Txid)> = BTreeSet::new();
    for s in &wallet_scripts {
        if hist[s].confirmed.is_empty() {
            pays.extend(hist[s].waiting.iter().filter(|t| !txs.contains_key(*t)).map(|t| (s.clone(), *t)));
        }
    }
    let mut chains: BTreeMap<usize, Vec<(u32, &ScriptBuf)>> = BTreeMap::new();
    for w in &wallet {
        if let Some((k, index)) = w.chain {
            chains.entry(k).or_default().push((index, &w.script));
        }
    }
    for scripts in chains.values_mut() {
        scripts.sort_by_key(|(index, _)| *index);
        let past = scripts.iter().rposition(|(_, s)| !hist[*s].confirmed.is_empty()).map_or(0, |p| p + 1);
        for (_, s) in &scripts[past..] {
            let Ok(asked) = ix.mempool_txids(s) else { break };
            let listed: BTreeSet<Txid> =
                asked.into_iter().chain(hist[*s].waiting.iter().copied()).filter(|t| !txs.contains_key(t)).collect();
            if listed.is_empty() {
                break;
            }
            pays.extend(listed.into_iter().map(|t| ((*s).clone(), t)));
        }
    }
    let mempool_pays =
        pays.iter().map(|(s, t)| json!({ "script_pubkey": s.to_hex_string(), "txid": t.to_string() })).collect();
    for (t, h) in &heights {
        check_final(t, &txs[t], *h)?;
    }
    let merkle_checked = check_inclusion(ix, &heights, network, tip_height)?;
    Ok(Scanned {
        transactions,
        utxos,
        wallet_scripts: wallet_scripts.len(),
        neighbour_scripts: near.len(),
        neighbours_with_history,
        merkle_checked,
        unconfirmed: hist.values().map(|h| h.unconfirmed as u64).sum(),
        mempool_spends,
        mempool_pays,
        prevout_limit,
        parents_fetched: parents.len(),
        left_out,
        parents_not_fetched,
    })
}

/// The fee of the waiting transaction `tx` when every output it spends is the wallet's (`value_of`
/// holds their amounts); `None` when one is not, or when it pays out more than it spends. Its outputs,
/// or the wallet's outputs it spends, adding up past the 21 million bitcoins the network allows
/// (`MAX_MONEY`, Bitcoin Core's `amount.h`) is no transaction any node holds: the server made it up,
/// and the reading is refused rather than summing past what a `u64` holds.
fn waiting_fee(txid: &Txid, tx: &Transaction, value_of: &BTreeMap<OutPoint, u64>) -> Result<Option<u64>, String> {
    let impossible = || {
        format!(
            "the server lists {txid} as waiting in its mempool, and its amounts add up past 21,000,000 bitcoins: \
             no node holds such a transaction"
        )
    };
    let paid_out_sats = sum_within_max_money(tx.output.iter().map(|output| output.value.to_sat()));
    let paid_out_sats = paid_out_sats.ok_or_else(impossible)?;
    let mut spent_sats = Vec::with_capacity(tx.input.len());
    for input in &tx.input {
        let Some(value_sats) = value_of.get(&input.previous_output) else {
            return Ok(None);
        };
        spent_sats.push(*value_sats);
    }
    let paid_in_sats = sum_within_max_money(spent_sats).ok_or_else(impossible)?;
    Ok(paid_in_sats.checked_sub(paid_out_sats))
}

/// The sum of `amounts_sats`, or `None` once it passes [`Amount::MAX_MONEY`].
fn sum_within_max_money(amounts_sats: impl IntoIterator<Item = u64>) -> Option<u64> {
    let mut total_sats: u64 = 0;
    for amount_sats in amounts_sats {
        total_sats = total_sats.checked_add(amount_sats).filter(|sum_sats| *sum_sats <= Amount::MAX_MONEY.to_sat())?;
    }
    Some(total_sats)
}

/// The parent transactions to fetch for the transactions of `txs` whose spent outputs the server did
/// not give (`given`), at most `limit` of them, and the transactions left out for the bound, each with
/// the parents it lacks. A parent already in `txs` costs nothing. The transactions are taken by the
/// number of parents they still need, fewest first, then by txid: the same answers give the same
/// choice.
fn parents_within(
    txs: &BTreeMap<Txid, Transaction>,
    given: &BTreeMap<Txid, Vec<Option<ScriptBuf>>>,
    limit: Option<usize>,
) -> (BTreeSet<Txid>, BTreeMap<Txid, BTreeSet<Txid>>) {
    let mut need: Vec<(Txid, BTreeSet<Txid>)> = txs
        .iter()
        .filter(|(t, _)| !given.contains_key(*t))
        .map(|(t, tx)| {
            let lacking = tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .filter(|op| !op.is_null() && !txs.contains_key(&op.txid))
                .map(|op| op.txid)
                .collect();
            (*t, lacking)
        })
        .collect();
    let mut parents = BTreeSet::new();
    let mut kept_out = BTreeMap::new();
    let Some(limit) = limit else {
        parents.extend(need.into_iter().flat_map(|(_, lacking)| lacking));
        return (parents, kept_out);
    };
    need.sort_by(|(a, x), (b, y)| x.len().cmp(&y.len()).then(a.cmp(b)));
    for (t, lacking) in need {
        let more = lacking.iter().filter(|p| !parents.contains(*p)).count();
        if parents.len() + more <= limit {
            parents.extend(lacking);
        } else {
            kept_out.insert(t, lacking);
        }
    }
    (parents, kept_out)
}

/// A transaction listed under two scripts must be at one height.
fn note_height(heights: &mut BTreeMap<Txid, u32>, t: Txid, h: u32) -> Result<(), String> {
    match heights.insert(t, h) {
        Some(before) if before != h => {
            Err(format!("the server puts {t} at height {before} under one script and at {h} under another"))
        }
        _ => Ok(()),
    }
}

fn fetch_histories<I: ScriptIndex>(
    ix: &mut I,
    scripts: &[ScriptBuf],
    tip_height: u32,
    out: &mut BTreeMap<ScriptBuf, History>,
) -> Result<(), String> {
    let todo: Vec<&ScriptBuf> = scripts.iter().filter(|s| !out.contains_key(*s)).collect();
    let answers = ix.histories(&todo, tip_height)?;
    if answers.len() != todo.len() {
        return Err("the server's answer misses a script's history".to_string());
    }
    for (s, h) in todo.into_iter().zip(answers) {
        out.insert(s.clone(), h);
    }
    Ok(())
}

fn fetch_txs<I: ScriptIndex>(
    ix: &mut I,
    txids: &BTreeSet<Txid>,
    out: &mut BTreeMap<Txid, Transaction>,
) -> Result<(), String> {
    let todo: Vec<&Txid> = txids.iter().filter(|t| !out.contains_key(*t)).collect();
    let answers = ix.raw_transactions(&todo)?;
    if answers.len() != todo.len() {
        return Err("the server's answer misses a transaction".to_string());
    }
    for (t, bytes) in todo.into_iter().zip(answers) {
        let tx: Transaction = bitcoin::consensus::deserialize(&bytes)
            .map_err(|_| format!("the server's answer for {t} is not a transaction"))?;
        if tx.compute_txid() != *t {
            return Err(format!("the server returned another transaction for {t}"));
        }
        if is_64_byte_transaction(&tx) {
            return Err(format!("{t} is 64 bytes without its witness; a Merkle proof cannot vouch for it"));
        }
        out.insert(*t, tx);
    }
    Ok(())
}

/// The outputs the transactions `txs` spend.
fn spent_in(txs: &BTreeMap<Txid, Transaction>) -> BTreeSet<OutPoint> {
    txs.values().flat_map(|t| t.input.iter().map(|i| i.previous_output)).collect()
}

/// The outputs paying `s` in its confirmed history that no listed transaction spends (`spent`, the
/// outputs `txs` spend).
fn unspent_of(
    hist: &BTreeMap<ScriptBuf, History>,
    txs: &BTreeMap<Txid, Transaction>,
    spent: &BTreeSet<OutPoint>,
    s: &ScriptBuf,
) -> Vec<(OutPoint, u64)> {
    let mut v = Vec::new();
    for (t, _) in &hist[s].confirmed {
        for (vout, out) in txs[t].output.iter().enumerate() {
            let op = OutPoint { txid: *t, vout: vout as u32 };
            if &out.script_pubkey == s && !spent.contains(&op) {
                v.push((op, out.value.to_sat()));
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

/// Refuses a transaction the server puts in block `height` while its lock time keeps it out of every
/// block up to that one: a height lock at or above `height`, with an input that does not disable it
/// (Bitcoin Core, `IsFinalTx`). A lock in time (500,000,000 and above) is left to the server: the kit
/// does not know the block's median time.
fn check_final(txid: &Txid, tx: &Transaction, height: u32) -> Result<(), String> {
    match tx.lock_time {
        LockTime::Blocks(lock) if tx.is_lock_time_enabled() && lock.to_consensus_u32() >= height => Err(format!(
            "the server puts {txid} in block {height}, and its lock time keeps it out of every block up to {lock}: \
             no chain holds it there"
        )),
        _ => Ok(()),
    }
}

/// Checks every listed transaction against its block header by a Merkle proof. On the main network
/// every header relied on must carry the work the network asks ([`work::check_header`]), and each
/// block at or above the kit's checkpoint must have the five blocks above it linked to it by their
/// headers, or every block up to the tip ([`work::LINKED`]).
fn check_inclusion<I: ScriptIndex>(
    ix: &mut I,
    heights: &BTreeMap<Txid, u32>,
    network: Network,
    tip_height: u32,
) -> Result<u64, String> {
    let mut headers: BTreeMap<u32, Header> = BTreeMap::new();
    let mut checked = 0u64;
    let progress = ix.progress().cloned();
    if let Some(p) = &progress {
        p.step("Merkle proofs", "checked", heights.len());
    }
    for (txid, height) in heights {
        let header = header_at(ix, &mut headers, network, *height)?;
        if !ix.proves_inclusion(txid, *height, &header)? {
            return Err(format!("the server's Merkle proof does not put {txid} in the block at height {height}"));
        }
        checked += 1;
        if let Some(p) = &progress {
            p.advance(1);
        }
    }
    if network == Network::Bitcoin {
        let recent: BTreeSet<u32> = heights.values().copied().filter(|h| *h >= work::CHECKPOINT_HEIGHT).collect();
        for height in recent {
            let top = height.saturating_add(work::LINKED - 1).min(tip_height);
            for above in height + 1..=top {
                let below = header_at(ix, &mut headers, network, above - 1)?.block_hash();
                if header_at(ix, &mut headers, network, above)?.prev_blockhash != below {
                    return Err(format!(
                        "the block the server gives at height {above} does not follow its block {}: the block at \
                         {height} is not under the work of the chain above it",
                        above - 1
                    ));
                }
            }
        }
    }
    Ok(checked)
}

/// The header of the block at `height`, asked once; on the main network, checked for its work.
fn header_at<I: ScriptIndex>(
    ix: &mut I,
    headers: &mut BTreeMap<u32, Header>,
    network: Network,
    height: u32,
) -> Result<Header, String> {
    if let Some(header) = headers.get(&height) {
        return Ok(*header);
    }
    let header = ix.header(height)?;
    if network == Network::Bitcoin {
        work::check_header(height, &header)?;
    }
    headers.insert(height, header);
    Ok(header)
}
