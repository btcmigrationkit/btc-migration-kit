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
//! text says how many were left out. A script given as it is (`raw()`, `addr()`), whose keys the kit
//! does not know, has the other forms of its key hash or script hash asked instead (P2PKH, P2WPKH
//! and P2SH-P2WPKH of one key hash; P2SH-P2WSH of a P2WSH). The genesis block's coinbase is in no
//! index by script: when a wallet script commits to its key, the facts carry that key as published
//! at height 0 (`published_keys`).

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::absolute::LockTime;
use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex as _;
use bitcoin::{Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, Txid};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use bmk_scan::ScriptUse;
use serde_json::{json, Value};

use crate::derive::{derive_wallet, hash_neighbours, key_neighbours, script_neighbours, WalletScript};
use crate::merkle::{is_64_byte_transaction, proves_inclusion};
use crate::patience::Progress;
use crate::{counted, work, Provenance};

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
    /// For a history too long to read whole, what the server counts of it instead
    /// ([`CountedHistory`]); `confirmed` then lists only the transactions that pay the unspent
    /// outputs it names. `None` for a history read whole.
    pub counted: Option<CountedHistory>,
}

/// What a server counts of a script whose history is too long to read whole (an Esplora server's
/// `chain_stats`, BMK-PQX-01): its confirmed transactions, its spent outputs, and the unspent
/// outputs it lists. A positive spend count establishes `EXPOSED_AT_REST` for P2PKH, P2WPKH, P2SH
/// and P2WSH without the spend itself (`scripts[].spend_count` of the facts); the history itself
/// stays unread, which the facts say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CountedHistory {
    /// Confirmed transactions that fund or spend the script, as the server counts them.
    pub tx_count: u64,
    /// Confirmed spends of outputs with the script, as the server counts them.
    pub spend_count: u64,
    /// The unspent outputs the server lists for the script.
    pub unspent: BTreeSet<OutPoint>,
}

/// A server that lists the history of a script.
pub trait ScriptIndex {
    /// The history of each script, in the order given, at `tip_height`.
    ///
    /// # Errors
    ///
    /// When the server cannot be read, or its answer is not a history.
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String>;
    /// The serialized transactions, in the order given; [`scan`] checks each against its txid.
    ///
    /// # Errors
    ///
    /// When the server cannot be read, or does not give a transaction asked.
    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String>;
    /// The header of the block at `height` on the server's chain.
    ///
    /// # Errors
    ///
    /// When the server cannot be read, or holds no header there.
    fn header(&mut self, height: u32) -> Result<Header, String>;
    /// Whether the server's proof puts `txid` in the block at `height`, whose header is `header`.
    ///
    /// # Errors
    ///
    /// When the server cannot be read, or its proof does not parse.
    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &Header) -> Result<bool, String>;
    /// The transactions the server lists as waiting in its mempool for `script` (their txids), when
    /// it says; none by default. Asked only for the scripts that hold unspent outputs; [`scan`]
    /// fetches each with [`ScriptIndex::raw_transactions`] and checks it against its txid.
    ///
    /// # Errors
    ///
    /// When the server cannot be read, or its answer is not a list of txids.
    fn mempool_txids(&mut self, _script: &ScriptBuf) -> Result<Vec<Txid>, String> {
        Ok(Vec::new())
    }
    /// The scripts of the outputs `tx` spends (`None` for a coinbase input), when the server gives
    /// them without the parent transactions (a node, from the block's undo data). `Ok(None)`, the
    /// default: [`scan`] fetches the parents with [`ScriptIndex::raw_transactions`].
    ///
    /// # Errors
    ///
    /// When the server cannot be read, or its answer does not parse.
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
    ///
    /// # Errors
    ///
    /// When the source cannot give it (the default), or the transaction fails a check.
    fn coinbase(&mut self, height: u32, _header: &Header) -> Result<Transaction, String> {
        Err(format!("this source cannot give the first transaction of block {height}"))
    }
}

/// Whether a block's check also asks it to be at or above the kit's checkpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckpointRule {
    /// The server's tip: it must have reached the checkpoint.
    AtOrAbove,
    /// A block below the tip, read as the chain stood there: it may be older than the checkpoint.
    Ignored,
}

/// Checks the tip a server names against its own chain: the block it holds at that height must be
/// that tip, so the height is not only a number in an answer. On the main network the tip's header
/// must also carry the work the network asks there ([`work::check_header`]), the tip must be at or
/// above the kit's checkpoint, and its first transaction must state its height (BIP 34) under a
/// Merkle proof: that height becomes the lock time of the plan's transactions.
///
/// # Errors
///
/// When the server holds another block, or no block, at the tip's height, or a main-network check
/// fails.
pub fn check_tip<I: ScriptIndex>(server: &mut I, network: Network, tip: &ChainTip) -> Result<(), String> {
    check_block(server, network, tip, CheckpointRule::AtOrAbove)
}

/// [`check_tip`] for a block below the tip, read as the chain stood there (`bmk-facts esplora
/// --height`): the same checks, but for the kit's checkpoint, which a block older than it is below
/// (the server's own tip is checked against it first).
///
/// # Errors
///
/// As [`check_tip`], the checkpoint aside.
pub fn check_past_block<I: ScriptIndex>(server: &mut I, network: Network, block: &ChainTip) -> Result<(), String> {
    check_block(server, network, block, CheckpointRule::Ignored)
}

fn check_block<I: ScriptIndex>(
    server: &mut I,
    network: Network,
    block: &ChainTip,
    checkpoint_rule: CheckpointRule,
) -> Result<(), String> {
    let header = server.header(block.height).map_err(|error| {
        format!(
            "the server names block {} ({}) as its tip, and its chain holds no block at that height: {error}",
            block.height, block.hash
        )
    })?;
    let hash_there = header.block_hash();
    if hash_there != block.hash {
        return Err(format!(
            "the server names {} as its tip, at height {}, and its chain holds another block there ({})",
            block.hash, block.height, hash_there
        ));
    }
    if network != Network::Bitcoin {
        return Ok(());
    }
    // A past block (`--height`) older than BIP 34 cannot be held to its height (BMK-PQX-02); a tip
    // below the checkpoint is refused for that below.
    if checkpoint_rule == CheckpointRule::Ignored {
        work::check_height_stated(block.height)?;
    }
    work::check_header(block.height, &header)?;
    let is_below_checkpoint = block.height < work::CHECKPOINT_HEIGHT;
    if checkpoint_rule == CheckpointRule::AtOrAbove && is_below_checkpoint {
        return Err(format!(
            "the server's tip, block {}, is below block {}, which the main network has reached: the server is \
             behind, or its chain is not the main network's",
            block.height,
            work::CHECKPOINT_HEIGHT
        ));
    }
    let first_transaction = server.coinbase(block.height, &header)?;
    work::check_coinbase_height(&first_transaction, block.height)
}

/// Whether a server's chain, whose tip is now `tip_now`, still holds `first_tip`: the block at its
/// height, asked with `hash_at`, is that block. A chain whose tip is now below that height holds no
/// block there (a reorganisation to a shorter chain). A failure to answer is the server's failure, and
/// is said as such, never taken for a reorganisation.
///
/// # Errors
///
/// When `hash_at` fails: the server did not answer.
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
#[must_use]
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
    /// The `scripts` member: one entry per wallet script whose history was too long to read whole,
    /// with the counts the server gave ([`CountedHistory`]).
    pub counted_scripts: Vec<Value>,
    /// The `published_keys` member: the key of the genesis block's coinbase output, when a wallet
    /// script commits to it (BMK-PQX-04); empty otherwise.
    pub genesis_keys: Vec<Value>,
}

impl Scanned {
    /// What the facts' `source` text says of the scripts whose history was only counted
    /// (BMK-PQX-01); `None` when every history was read whole.
    #[must_use]
    pub fn counted_words(&self) -> Option<String> {
        if self.counted_scripts.is_empty() {
            return None;
        }
        Some(format!(
            "{} with more transactions than the reading takes: their spends counted by the server at its tip \
             (scripts[].spend_count, chain_stats), their unspent outputs as it lists them; their history itself \
             is not read, and what it alone would show is not in these facts",
            counted(self.counted_scripts.len() as u64, "wallet script", "wallet scripts")
        ))
    }

    /// What the facts' `source` text and the error output say when transactions were left out for the
    /// bound on parent transactions; `None` when none was.
    #[must_use]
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

    /// What the facts' `source` text says of the neighbour scripts: how many were asked and how many
    /// have a history, or that none was asked.
    pub(crate) fn neighbour_words(&self, neighbours: bool) -> String {
        if !neighbours {
            return ", no neighbour scripts".to_string();
        }
        format!(
            ", and {} neighbour scripts (other encodings and wrappers of their keys and scripts), {} with history",
            self.neighbour_scripts, self.neighbours_with_history
        )
    }

    /// The counts the one-line summary of a reading by script gives, in its order: wallet scripts,
    /// neighbour scripts, transactions, unspent outputs.
    pub(crate) fn summary_counts(&self) -> [String; 4] {
        [
            counted(self.wallet_scripts as u64, "wallet script", "wallet scripts"),
            counted(self.neighbour_scripts as u64, "neighbour script", "neighbour scripts"),
            counted(self.transactions.len() as u64, "transaction", "transactions"),
            counted(self.utxos.len() as u64, "unspent output", "unspent outputs"),
        ]
    }

    /// The end of the one-line summary when transactions were left out for the bound on parent
    /// transactions; empty when none was.
    pub(crate) fn summary_left_out(&self) -> String {
        if self.left_out == 0 {
            return String::new();
        }
        format!(
            "; {} (--max-prevout-fetches)",
            counted(self.left_out as u64, "transaction left out", "transactions left out")
        )
    }

    /// The `provenance` of facts read from a server by script: what it was asked and what was
    /// checked.
    pub(crate) fn provenance(
        &self,
        server_kind: &'static str,
        server: String,
        software: Option<String>,
        remote: bool,
    ) -> Provenance {
        Provenance {
            mode: "light",
            server_kind,
            server,
            software,
            remote,
            scripts_asked: (self.wallet_scripts + self.neighbour_scripts) as u64,
            neighbour_scripts_asked: self.neighbour_scripts as u64,
            merkle_proofs_checked: self.merkle_checked,
            unconfirmed_ignored: self.unconfirmed,
        }
    }

    /// The facts document of a reading by script, read at `tip` on `network`, with its `source` text
    /// and its `provenance`.
    pub(crate) fn facts_document(
        &self,
        network: Network,
        tip: &ChainTip,
        source: &str,
        provenance: &Provenance,
    ) -> Value {
        let mut facts = json!({
            "format": "chain-facts/1",
            "network": network_name(network),
            "tip": {"height": tip.height, "hash": tip.hash.to_string()},
            "history": "partial",
            "bip360_active": false,
            "source": source,
            "provenance": provenance.to_json(),
            "utxos": self.utxos,
            "transactions": self.transactions,
        });
        // Only when there is one: facts without them are written as before.
        if !self.counted_scripts.is_empty() {
            facts["scripts"] = json!(self.counted_scripts);
        }
        if !self.genesis_keys.is_empty() {
            facts["published_keys"] = json!(self.genesis_keys);
        }
        self.write_mempool(&mut facts);
        facts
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
///
/// # Errors
///
/// As [`scan_bounded`].
pub fn scan<I: ScriptIndex>(
    server: &mut I,
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    neighbours: bool,
    tip_height: u32,
    network: Network,
) -> Result<Scanned, String> {
    scan_bounded(server, parsed, gap_limit, neighbours, tip_height, network, None)
}

/// What the scan has read from the server: each script's history, and each transaction those
/// histories list (the parents of the listed transactions and the waiting ones are kept apart).
#[derive(Default)]
struct ChainRead {
    histories: BTreeMap<ScriptBuf, History>,
    transactions: BTreeMap<Txid, Transaction>,
    /// The height of each listed transaction, the same under every script that lists it.
    heights: BTreeMap<Txid, u32>,
}

impl ChainRead {
    /// Whether some confirmed transaction of `script`'s history pays or spends it.
    fn is_used(&self, script: &ScriptBuf) -> bool {
        !self.histories[script].confirmed.is_empty()
    }

    /// The outputs the listed transactions spend.
    fn spent_outputs(&self) -> BTreeSet<OutPoint> {
        let mut spent = BTreeSet::new();
        for transaction in self.transactions.values() {
            for input in &transaction.input {
                spent.insert(input.previous_output);
            }
        }
        spent
    }

    /// The outputs paying `script` in its confirmed history that no listed transaction spends
    /// (`spent`, from [`ChainRead::spent_outputs`]), with their amounts in satoshis. For a history
    /// only counted, the outputs the server lists as unspent among them.
    fn unspent_outputs(&self, spent: &BTreeSet<OutPoint>, script: &ScriptBuf) -> Vec<(OutPoint, u64)> {
        let history = &self.histories[script];
        let listed_unspent = history.counted.as_ref().map(|counted| &counted.unspent);
        let mut unspent = Vec::new();
        for (txid, _) in &history.confirmed {
            // A transaction's outputs are numbered from 0 by a u32 (the outpoint's `vout`).
            for (vout, output) in (0u32..).zip(&self.transactions[txid].output) {
                let outpoint = OutPoint { txid: *txid, vout };
                let listed = listed_unspent.is_none_or(|listed| listed.contains(&outpoint));
                if &output.script_pubkey == script && !spent.contains(&outpoint) && listed {
                    unspent.push((outpoint, output.value.to_sat()));
                }
            }
        }
        unspent.sort_unstable();
        unspent.dedup();
        unspent
    }

    /// The unspent outputs of every script of `scripts`, with their amounts in satoshis.
    fn unspent_outputs_of_all(
        &self,
        spent: &BTreeSet<OutPoint>,
        scripts: &BTreeSet<ScriptBuf>,
    ) -> BTreeMap<OutPoint, u64> {
        let mut unspent = BTreeMap::new();
        for script in scripts {
            unspent.extend(self.unspent_outputs(spent, script));
        }
        unspent
    }

    /// Notes the height of every confirmed entry of `scripts`' histories, and returns their txids.
    fn note_confirmed<'script>(
        &mut self,
        scripts: impl IntoIterator<Item = &'script ScriptBuf>,
    ) -> Result<BTreeSet<Txid>, String> {
        let mut txids = BTreeSet::new();
        for script in scripts {
            for (txid, height) in &self.histories[script].confirmed {
                txids.insert(*txid);
                note_height(&mut self.heights, *txid, *height)?;
            }
        }
        Ok(txids)
    }
}

/// [`scan`], fetching at most `prevout_limit` parent transactions (`None`: every one). The listed
/// transactions whose parents are already at hand come first, then those that need the fewest more
/// (by txid among equals); one whose parents would pass the bound is left out of `transactions`, and
/// counted in [`Scanned::left_out`]. The unspent outputs and the Merkle proofs are as without a bound:
/// nothing but evidence is lost, and a source's history being partial, an output without evidence
/// comes out `UNDETERMINED`, never at a lower level.
///
/// The server is asked in this order, which the pacing tests count: the wallet's histories and
/// transactions while it is derived, the neighbours, the spent outputs it gives, the parents, the
/// mempool of the scripts holding outputs, the mempool past each chain's last used script, then the
/// headers and the Merkle proofs.
///
/// # Errors
///
/// When the server cannot be read, or an answer of it fails a check (a transaction against its
/// txid, a Merkle proof, a lock time, a header's work, an amount past the 21 million bitcoins).
pub fn scan_bounded<I: ScriptIndex>(
    server: &mut I,
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    neighbours: bool,
    tip_height: u32,
    network: Network,
    prevout_limit: Option<usize>,
) -> Result<Scanned, String> {
    let mut read = ChainRead::default();
    let wallet = derive_and_read_wallet(server, parsed, gap_limit, tip_height, &mut read)?;
    let wallet_scripts: BTreeSet<ScriptBuf> = wallet.iter().map(|wallet_script| wallet_script.script.clone()).collect();
    let wallet_txids = read.note_confirmed(&wallet_scripts)?;
    fetch_txs(server, &wallet_txids, &mut read.transactions)?;

    let mut neighbour_scripts = BTreeSet::new();
    if neighbours {
        neighbour_scripts = read_neighbours(server, &wallet, &wallet_scripts, tip_height, &mut read)?;
    }
    let neighbours_with_history = neighbour_scripts.iter().filter(|script| read.is_used(script)).count();

    let given = prevout_scripts_given(server, &read)?;
    let parent_choice = choose_parents(&read.transactions, &given, prevout_limit);
    let mut with_parents = read.transactions.clone();
    fetch_txs(server, &parent_choice.parents, &mut with_parents)?;
    let transactions = transactions_member(&read, &given, &with_parents, &parent_choice.left_out)?;

    let spent = read.spent_outputs();
    let utxos = utxos_member(&read, &spent, &wallet_scripts);
    let mempool_spends = mempool_spends_member(server, &read, &spent, &wallet_scripts)?;
    let mempool_pays = mempool_pays_member(server, &read, &wallet, &wallet_scripts);

    for (txid, height) in &read.heights {
        check_final(txid, &read.transactions[txid], *height)?;
    }
    let merkle_checked = check_inclusion(server, &read.heights, network, tip_height)?;
    let unconfirmed = read.histories.values().map(|history| history.unconfirmed as u64).sum();
    let counted_scripts = counted_scripts_member(&read, &wallet_scripts);
    let genesis_keys = genesis_keys_member(network, &wallet_scripts);
    Ok(Scanned {
        transactions,
        utxos,
        wallet_scripts: wallet_scripts.len(),
        neighbour_scripts: neighbour_scripts.len(),
        neighbours_with_history,
        merkle_checked,
        unconfirmed,
        mempool_spends,
        mempool_pays,
        prevout_limit,
        parents_fetched: parent_choice.parents.len(),
        left_out: parent_choice.left_out.len(),
        parents_not_fetched: parent_choice.parents_not_fetched,
        counted_scripts,
        genesis_keys,
    })
}

/// The `scripts` member of the facts: each wallet script whose history the server only counted
/// (BMK-PQX-01), with its counts.
fn counted_scripts_member(read: &ChainRead, wallet_scripts: &BTreeSet<ScriptBuf>) -> Vec<Value> {
    let mut counted_scripts = Vec::new();
    for script in wallet_scripts {
        if let Some(counted) = &read.histories[script].counted {
            counted_scripts.push(json!({
                "script_pubkey": script.to_hex_string(),
                "tx_count": counted.tx_count,
                "spend_count": counted.spend_count,
            }));
        }
    }
    counted_scripts
}

/// The `published_keys` member of the facts: the key of the genesis block's coinbase output, at
/// height 0, when a wallet script commits to it (BMK-PQX-04). That coinbase is in the chain but in
/// no index by script (Bitcoin Core never indexed it: its output cannot be spent), so no server lists
/// it. It is read from the network's own genesis block.
fn genesis_keys_member(network: Network, wallet_scripts: &BTreeSet<ScriptBuf>) -> Vec<Value> {
    let genesis = bitcoin::constants::genesis_block(network);
    let Some(coinbase) = genesis.txdata.first() else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for output in &coinbase.output {
        let bmk_core::ScriptType::P2pk { key } = bmk_core::recognize(output.script_pubkey.as_bytes()) else {
            continue;
        };
        let Some(x_coordinate) = bmk_core::keys::sec_key_x(&key) else {
            continue;
        };
        let committed =
            wallet_scripts.iter().any(|script| bmk_core::classify::script_commits_to_key(script, &x_coordinate));
        if committed {
            keys.push(json!({
                "key": key.to_lower_hex_string(),
                "txid": coinbase.compute_txid().to_string(),
                "height": 0,
            }));
        }
    }
    keys
}

/// Derives the wallet's scripts by the scan's rule, reading each batch's histories and transactions
/// as it goes: whether a script is used, and whether it holds unspent outputs, decides how far the
/// derivation goes.
fn derive_and_read_wallet<I: ScriptIndex>(
    server: &mut I,
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    tip_height: u32,
    read: &mut ChainRead,
) -> Result<Vec<WalletScript>, String> {
    derive_wallet(parsed, gap_limit, &mut |scripts| {
        fetch_histories(server, scripts, tip_height, &mut read.histories)?;
        // The transactions of the scripts used, for the outputs they still hold: a script's history
        // lists the transactions that pay it and those that spend from it.
        let mut wanted = BTreeSet::new();
        for script in scripts {
            for (txid, _) in &read.histories[script].confirmed {
                wanted.insert(*txid);
            }
        }
        fetch_txs(server, &wanted, &mut read.transactions)?;
        let spent = read.spent_outputs();
        let mut script_uses = Vec::with_capacity(scripts.len());
        for script in scripts {
            let is_used = read.is_used(script);
            let is_holding = !read.unspent_outputs(&spent, script).is_empty();
            script_uses.push(ScriptUse { used: is_used, holding: is_holding });
        }
        Ok(script_uses)
    })
}

/// Reads the neighbour scripts of the wallet's scripts that hold unspent outputs (the other
/// encodings and wrappers of their keys and scripts, the wallet's own left out): their histories and
/// transactions. Returns those neighbours.
fn read_neighbours<I: ScriptIndex>(
    server: &mut I,
    wallet: &[WalletScript],
    wallet_scripts: &BTreeSet<ScriptBuf>,
    tip_height: u32,
    read: &mut ChainRead,
) -> Result<BTreeSet<ScriptBuf>, String> {
    let spent = read.spent_outputs();
    let mut neighbour_scripts: BTreeSet<ScriptBuf> = BTreeSet::new();
    for wallet_script in wallet {
        if read.unspent_outputs(&spent, &wallet_script.script).is_empty() {
            continue;
        }
        for key in &wallet_script.keys {
            neighbour_scripts.extend(key_neighbours(key));
        }
        if let Some(inner_script) = &wallet_script.inner {
            neighbour_scripts.extend(script_neighbours(inner_script));
        }
        // A script given as it is (`raw()`, `addr()`): its keys are not known, but the other forms
        // of its key hash or script hash are (BMK-PQX-03).
        let knows_nothing_inside = wallet_script.keys.is_empty() && wallet_script.inner.is_none();
        if knows_nothing_inside {
            neighbour_scripts.extend(hash_neighbours(&wallet_script.script));
        }
    }
    neighbour_scripts.retain(|script| !wallet_scripts.contains(script));
    let neighbour_list: Vec<ScriptBuf> = neighbour_scripts.iter().cloned().collect();
    fetch_histories(server, &neighbour_list, tip_height, &mut read.histories)?;
    let neighbour_txids = read.note_confirmed(&neighbour_scripts)?;
    fetch_txs(server, &neighbour_txids, &mut read.transactions)?;
    Ok(neighbour_scripts)
}

/// The scripts of the outputs each listed transaction spends, for the transactions whose spent
/// outputs the server gives itself ([`ScriptIndex::prevout_scripts`]), each checked to have one
/// entry per input, `None` exactly for a coinbase input.
fn prevout_scripts_given<I: ScriptIndex>(
    server: &mut I,
    read: &ChainRead,
) -> Result<BTreeMap<Txid, Vec<Option<ScriptBuf>>>, String> {
    let mut given = BTreeMap::new();
    for (txid, transaction) in &read.transactions {
        let Some(scripts) = server.prevout_scripts(transaction, read.heights[txid])? else {
            continue;
        };
        let has_one_per_input = scripts.len() == transaction.input.len();
        let coinbase_inputs_match = transaction
            .input
            .iter()
            .zip(&scripts)
            .all(|(input, script)| input.previous_output.is_null() == script.is_none());
        if !has_one_per_input || !coinbase_inputs_match {
            return Err(format!("the server's spent outputs of {txid} do not match its inputs"));
        }
        given.insert(*txid, scripts);
    }
    Ok(given)
}

/// The parents a reading fetches, and the transactions it leaves out for its bound.
struct ParentChoice {
    /// The parent transactions to fetch.
    parents: BTreeSet<Txid>,
    /// The transactions left out, each with the parents it lacks.
    left_out: BTreeMap<Txid, BTreeSet<Txid>>,
    /// The parents the transactions left out would still have needed.
    parents_not_fetched: usize,
}

/// [`parents_within`], with the count of the parents the transactions left out still lack.
fn choose_parents(
    transactions: &BTreeMap<Txid, Transaction>,
    given: &BTreeMap<Txid, Vec<Option<ScriptBuf>>>,
    prevout_limit: Option<usize>,
) -> ParentChoice {
    let (parents, left_out) = parents_within(transactions, given, prevout_limit);
    let mut missing: BTreeSet<Txid> = BTreeSet::new();
    for lacking in left_out.values() {
        for parent in lacking {
            if !parents.contains(parent) {
                missing.insert(*parent);
            }
        }
    }
    ParentChoice { parents, left_out, parents_not_fetched: missing.len() }
}

/// The `transactions` member: every listed transaction not left out, with its height, its hex and
/// the scripts of the outputs it spends.
fn transactions_member(
    read: &ChainRead,
    given: &BTreeMap<Txid, Vec<Option<ScriptBuf>>>,
    with_parents: &BTreeMap<Txid, Transaction>,
    left_out: &BTreeMap<Txid, BTreeSet<Txid>>,
) -> Result<Vec<Value>, String> {
    let mut members = Vec::new();
    for (txid, transaction) in &read.transactions {
        if left_out.contains_key(txid) {
            continue;
        }
        let prevouts = prevout_scripts_member(txid, transaction, given.get(txid), with_parents)?;
        members.push(json!({
            "txid": txid.to_string(),
            "height": read.heights[txid],
            "hex": serialize_hex(transaction),
            "prevout_scripts": prevouts,
        }));
    }
    Ok(members)
}

/// The scripts of the outputs `transaction` spends, in hex, `null` for a coinbase input: the ones the
/// server gave (`given_scripts`), or else read from the parents (`with_parents`).
fn prevout_scripts_member(
    txid: &Txid,
    transaction: &Transaction,
    given_scripts: Option<&Vec<Option<ScriptBuf>>>,
    with_parents: &BTreeMap<Txid, Transaction>,
) -> Result<Vec<Value>, String> {
    let mut prevouts = Vec::with_capacity(transaction.input.len());
    for (input_number, input) in transaction.input.iter().enumerate() {
        if input.previous_output.is_null() {
            prevouts.push(Value::Null);
            continue;
        }
        if let Some(scripts) = given_scripts {
            let script = scripts[input_number]
                .as_ref()
                .ok_or_else(|| format!("{txid}: no spent output for input {input_number}"))?;
            prevouts.push(json!(script.to_hex_string()));
            continue;
        }
        let parent = &with_parents[&input.previous_output.txid];
        let output_index = usize::try_from(input.previous_output.vout).ok();
        let spent_output = output_index
            .and_then(|output_index| parent.output.get(output_index))
            .ok_or_else(|| format!("{txid} spends a missing output"))?;
        prevouts.push(json!(spent_output.script_pubkey.to_hex_string()));
    }
    Ok(prevouts)
}

/// The `utxos` member: the unspent outputs of the wallet's scripts.
fn utxos_member(read: &ChainRead, spent: &BTreeSet<OutPoint>, wallet_scripts: &BTreeSet<ScriptBuf>) -> Vec<Value> {
    let mut utxos = Vec::new();
    for script in wallet_scripts {
        for (outpoint, value_sats) in read.unspent_outputs(spent, script) {
            utxos.push(json!({
                "outpoint": outpoint.to_string(),
                "script_pubkey": script.to_hex_string(),
                "value_sats": value_sats,
                "height": read.heights[&outpoint.txid],
            }));
        }
    }
    utxos
}

/// The `mempool_spends` member. What waits in the mempool, as the server says: the transactions it
/// lists for a script holding unspent outputs that spend one of them. Not evidence (nothing proves
/// what a mempool holds, and it changes): the outputs stay unspent in the facts, and the plan names
/// them. A waiting transaction's fee comes with it when every output it spends is the wallet's (their
/// amounts are known), and its virtual size: what a plan that replaces it must pay more than.
fn mempool_spends_member<I: ScriptIndex>(
    server: &mut I,
    read: &ChainRead,
    spent: &BTreeSet<OutPoint>,
    wallet_scripts: &BTreeSet<ScriptBuf>,
) -> Result<Vec<Value>, String> {
    let held = read.unspent_outputs_of_all(spent, wallet_scripts);
    let mut waiting: BTreeMap<Txid, Transaction> = BTreeMap::new();
    let mut pending: BTreeMap<OutPoint, Txid> = BTreeMap::new();
    for script in wallet_scripts {
        if read.unspent_outputs(spent, script).is_empty() {
            continue;
        }
        let mut listed: BTreeSet<Txid> = server.mempool_txids(script)?.into_iter().collect();
        listed.extend(read.histories[script].waiting.iter().copied());
        listed.retain(|txid| !read.transactions.contains_key(txid));
        fetch_txs(server, &listed, &mut waiting)?;
        for waiting_txid in &listed {
            for input in &waiting[waiting_txid].input {
                if held.contains_key(&input.previous_output) {
                    pending.entry(input.previous_output).or_insert(*waiting_txid);
                }
            }
        }
    }
    let mut mempool_spends = Vec::with_capacity(pending.len());
    for (outpoint, waiting_txid) in &pending {
        let mut entry = json!({ "outpoint": outpoint.to_string(), "txid": waiting_txid.to_string() });
        let waiting_transaction = &waiting[waiting_txid];
        if let Some(fee_sats) = waiting_fee(waiting_txid, waiting_transaction, &held)? {
            entry["fee_sats"] = json!(fee_sats);
            entry["vsize"] = json!(waiting_transaction.weight().to_vbytes_ceil());
        }
        mempool_spends.push(entry);
    }
    Ok(mempool_spends)
}

/// The `mempool_pays` member: the unused scripts a waiting transaction pays, which a plan must not
/// take as new. The waiting entries of every unused script's history (Electrum); and, for a server
/// whose history is confirmed only (Esplora), its mempool asked for the first unused script of each
/// chain past its last used one, and for the next while each has a waiting transaction.
fn mempool_pays_member<I: ScriptIndex>(
    server: &mut I,
    read: &ChainRead,
    wallet: &[WalletScript],
    wallet_scripts: &BTreeSet<ScriptBuf>,
) -> Vec<Value> {
    let mut pays: BTreeSet<(ScriptBuf, Txid)> = BTreeSet::new();
    for script in wallet_scripts {
        if read.is_used(script) {
            continue;
        }
        for waiting_txid in &read.histories[script].waiting {
            if !read.transactions.contains_key(waiting_txid) {
                pays.insert((script.clone(), *waiting_txid));
            }
        }
    }
    for chain_scripts in wallet_chains(wallet).values() {
        pays.extend(waiting_past_last_used(server, read, chain_scripts));
    }
    let mut members = Vec::with_capacity(pays.len());
    for (script, txid) in &pays {
        members.push(json!({ "script_pubkey": script.to_hex_string(), "txid": txid.to_string() }));
    }
    members
}

/// The scripts of each ranged descriptor of the wallet (by its position among the wallet's single
/// descriptors), in index order.
fn wallet_chains(wallet: &[WalletScript]) -> BTreeMap<usize, Vec<(u32, &ScriptBuf)>> {
    let mut chains: BTreeMap<usize, Vec<(u32, &ScriptBuf)>> = BTreeMap::new();
    for wallet_script in wallet {
        if let Some((descriptor_position, derivation_index)) = wallet_script.chain {
            chains.entry(descriptor_position).or_default().push((derivation_index, &wallet_script.script));
        }
    }
    for chain_scripts in chains.values_mut() {
        chain_scripts.sort_by_key(|(derivation_index, _)| *derivation_index);
    }
    chains
}

/// The waiting transactions that pay the scripts of one chain past its last used one: the mempool is
/// asked for the first, then for the next while each has a waiting transaction.
fn waiting_past_last_used<I: ScriptIndex>(
    server: &mut I,
    read: &ChainRead,
    chain_scripts: &[(u32, &ScriptBuf)],
) -> BTreeSet<(ScriptBuf, Txid)> {
    let mut pays = BTreeSet::new();
    let last_used = chain_scripts.iter().rposition(|(_, script)| read.is_used(script));
    let first_unused = last_used.map_or(0, |position| position + 1);
    for (_, script) in &chain_scripts[first_unused..] {
        // A question about the mempool the server does not answer ends this chain's: the mempool is
        // never evidence, so its silence costs the plan a warning, never the reading.
        let Ok(asked) = server.mempool_txids(script) else {
            break;
        };
        let mut listed: BTreeSet<Txid> = asked.into_iter().collect();
        listed.extend(read.histories[*script].waiting.iter().copied());
        listed.retain(|txid| !read.transactions.contains_key(txid));
        if listed.is_empty() {
            break;
        }
        for txid in listed {
            pays.insert(((*script).clone(), txid));
        }
    }
    pays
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
    let max_money_sats = Amount::MAX_MONEY.to_sat();
    let mut total_sats: u64 = 0;
    for amount_sats in amounts_sats {
        total_sats = total_sats.checked_add(amount_sats).filter(|sum_sats| *sum_sats <= max_money_sats)?;
    }
    Some(total_sats)
}

/// The parent transactions to fetch for the transactions of `transactions` whose spent outputs the
/// server did not give (`given`), at most `limit` of them, and the transactions left out for the
/// bound, each with the parents it lacks. A parent already in `transactions` costs nothing. The
/// transactions are taken by the number of parents they still need, fewest first, then by txid: the
/// same answers give the same choice.
fn parents_within(
    transactions: &BTreeMap<Txid, Transaction>,
    given: &BTreeMap<Txid, Vec<Option<ScriptBuf>>>,
    limit: Option<usize>,
) -> (BTreeSet<Txid>, BTreeMap<Txid, BTreeSet<Txid>>) {
    let mut needs: Vec<(Txid, BTreeSet<Txid>)> = Vec::new();
    for (txid, transaction) in transactions {
        if given.contains_key(txid) {
            continue;
        }
        needs.push((*txid, parents_lacking(transaction, transactions)));
    }
    let mut parents = BTreeSet::new();
    let mut left_out = BTreeMap::new();
    let Some(limit) = limit else {
        for (_, lacking) in needs {
            parents.extend(lacking);
        }
        return (parents, left_out);
    };
    needs.sort_by(|(txid_a, lacking_a), (txid_b, lacking_b)| {
        lacking_a.len().cmp(&lacking_b.len()).then(txid_a.cmp(txid_b))
    });
    for (txid, lacking) in needs {
        let more_parents = lacking.iter().filter(|parent| !parents.contains(*parent)).count();
        if parents.len() + more_parents <= limit {
            parents.extend(lacking);
        } else {
            left_out.insert(txid, lacking);
        }
    }
    (parents, left_out)
}

/// The parents of `transaction` that `transactions` does not hold.
fn parents_lacking(transaction: &Transaction, transactions: &BTreeMap<Txid, Transaction>) -> BTreeSet<Txid> {
    let mut lacking = BTreeSet::new();
    for input in &transaction.input {
        let outpoint = input.previous_output;
        if !outpoint.is_null() && !transactions.contains_key(&outpoint.txid) {
            lacking.insert(outpoint.txid);
        }
    }
    lacking
}

/// A transaction listed under two scripts must be at one height.
fn note_height(heights: &mut BTreeMap<Txid, u32>, txid: Txid, height: u32) -> Result<(), String> {
    match heights.insert(txid, height) {
        Some(before) if before != height => {
            Err(format!("the server puts {txid} at height {before} under one script and at {height} under another"))
        }
        _ => Ok(()),
    }
}

/// Reads the histories of the `scripts` not yet in `histories` into it.
fn fetch_histories<I: ScriptIndex>(
    server: &mut I,
    scripts: &[ScriptBuf],
    tip_height: u32,
    histories: &mut BTreeMap<ScriptBuf, History>,
) -> Result<(), String> {
    let to_read: Vec<&ScriptBuf> = scripts.iter().filter(|script| !histories.contains_key(*script)).collect();
    let answers = server.histories(&to_read, tip_height)?;
    if answers.len() != to_read.len() {
        return Err("the server's answer misses a script's history".to_string());
    }
    for (script, history) in to_read.into_iter().zip(answers) {
        histories.insert(script.clone(), history);
    }
    Ok(())
}

/// Reads the transactions of `txids` not yet in `transactions` into it, each checked against its
/// txid and refused at 64 bytes without its witness.
fn fetch_txs<I: ScriptIndex>(
    server: &mut I,
    txids: &BTreeSet<Txid>,
    transactions: &mut BTreeMap<Txid, Transaction>,
) -> Result<(), String> {
    let to_read: Vec<&Txid> = txids.iter().filter(|txid| !transactions.contains_key(*txid)).collect();
    let answers = server.raw_transactions(&to_read)?;
    if answers.len() != to_read.len() {
        return Err("the server's answer misses a transaction".to_string());
    }
    for (txid, bytes) in to_read.into_iter().zip(answers) {
        let transaction: Transaction = bitcoin::consensus::deserialize(&bytes)
            .map_err(|_| format!("the server's answer for {txid} is not a transaction"))?;
        if transaction.compute_txid() != *txid {
            return Err(format!("the server returned another transaction for {txid}"));
        }
        if is_64_byte_transaction(&transaction) {
            return Err(format!("{txid} is 64 bytes without its witness; a Merkle proof cannot vouch for it"));
        }
        transactions.insert(*txid, transaction);
    }
    Ok(())
}

/// Refuses a transaction the server puts in block `height` while its lock time keeps it out of every
/// block up to that one: a height lock at or above `height`, with an input that does not disable it
/// (Bitcoin Core, `IsFinalTx`). A lock in time (500,000,000 and above) is left to the server: the kit
/// does not know the block's median time.
fn check_final(txid: &Txid, tx: &Transaction, height: u32) -> Result<(), String> {
    let LockTime::Blocks(lock) = tx.lock_time else {
        return Ok(());
    };
    let keeps_out = tx.is_lock_time_enabled() && lock.to_consensus_u32() >= height;
    if keeps_out {
        return Err(format!(
            "the server puts {txid} in block {height}, and its lock time keeps it out of every block up to {lock}: \
             no chain holds it there"
        ));
    }
    Ok(())
}

/// Checks every listed transaction against its block header by a Merkle proof. On the main network
/// every header relied on must carry the work the network asks ([`work::check_header`]), and each
/// block at or above the kit's checkpoint must have the five blocks above it linked to it by their
/// headers, or every block up to the tip ([`work::LINKED`]).
fn check_inclusion<I: ScriptIndex>(
    server: &mut I,
    heights: &BTreeMap<Txid, u32>,
    network: Network,
    tip_height: u32,
) -> Result<u64, String> {
    let mut headers: BTreeMap<u32, Header> = BTreeMap::new();
    let mut checked = 0u64;
    let progress = server.progress().cloned();
    if let Some(progress) = &progress {
        progress.step("Merkle proofs", "checked", heights.len());
    }
    for (txid, height) in heights {
        let header = header_at(server, &mut headers, network, *height)?;
        if !server.proves_inclusion(txid, *height, &header)? {
            return Err(format!("the server's Merkle proof does not put {txid} in the block at height {height}"));
        }
        checked += 1;
        if let Some(progress) = &progress {
            progress.advance(1);
        }
    }
    if network == Network::Bitcoin {
        check_linked_above(server, &mut headers, heights, tip_height)?;
    }
    Ok(checked)
}

/// On the main network, refuses a block at or above the kit's checkpoint whose next blocks, up to
/// [`work::LINKED`] with it or to the tip, do not each name the one below as their parent.
fn check_linked_above<I: ScriptIndex>(
    server: &mut I,
    headers: &mut BTreeMap<u32, Header>,
    heights: &BTreeMap<Txid, u32>,
    tip_height: u32,
) -> Result<(), String> {
    let network = Network::Bitcoin;
    let recent: BTreeSet<u32> = heights.values().copied().filter(|height| *height >= work::CHECKPOINT_HEIGHT).collect();
    for height in recent {
        let top = height.saturating_add(work::LINKED - 1).min(tip_height);
        for above in height + 1..=top {
            let below_hash = header_at(server, headers, network, above - 1)?.block_hash();
            let parent_named = header_at(server, headers, network, above)?.prev_blockhash;
            if parent_named != below_hash {
                return Err(format!(
                    "the block the server gives at height {above} does not follow its block {}: the block at \
                     {height} is not under the work of the chain above it",
                    above - 1
                ));
            }
        }
    }
    Ok(())
}

/// The header of the block at `height`, asked once; on the main network, checked for its work.
fn header_at<I: ScriptIndex>(
    server: &mut I,
    headers: &mut BTreeMap<u32, Header>,
    network: Network,
    height: u32,
) -> Result<Header, String> {
    if let Some(header) = headers.get(&height) {
        return Ok(*header);
    }
    let header = server.header(height)?;
    if network == Network::Bitcoin {
        work::check_header(height, &header)?;
    }
    headers.insert(height, header);
    Ok(header)
}
