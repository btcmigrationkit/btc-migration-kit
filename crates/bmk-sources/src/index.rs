//! The full-mode source: a local index of every block of the node's best
//! chain, read through Bitcoin Core's REST interface.
//!
//! The index keeps the list of the best chain's block hashes it was built from
//! (`chain.txt`) and a cache of each block and of the outputs it spends
//! (`/rest/spenttxouts`). A sync compares the stored hashes with the node's
//! best chain, walking down from the stored tip until they agree: blocks above
//! that height were reorganised away and are dropped, then the node's blocks
//! are appended. The evidence is replayed from the cached blocks of the stored
//! chain only, so a stale block never contributes a key, a script or a spend.
//!
//! Prototype limits: every query replays the whole stored chain in memory
//! (fine on regtest, not on mainnet), and the raw transactions are kept so
//! that the facts file can list the ones that carry evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bitcoin::{Amount, Block, BlockHash, Network, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid};
use bmk_core::facts::{ChainTip, History, Lookup, TxRef};
use bmk_core::EvidenceIndex;

use crate::patience::Progress;
use crate::rest::{parse_spent_txouts, Rest};
use crate::tables::{build_tables, BuiltTables, Funded};

/// The list of the stored chain's block hashes, one `<height> <hash>` line each.
const CHAIN_LIST: &str = "chain.txt";
/// The cache directory of the blocks.
const BLOCKS_DIRECTORY: &str = "blocks";
/// The cache directory of the outputs each block spends (`/rest/spenttxouts`).
const UNDO_DIRECTORY: &str = "undo";

/// Opcodes and pushes of the output templates the filter's entries are funded by (BIP 141 for the
/// witness programs; the P2MR program is witness version 2, `OP_2`, of 32 bytes).
const OP_0: u8 = 0x00;
const OP_2: u8 = 0x52;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_CHECKSIG: u8 = 0xac;
const PUSH_20_BYTES: u8 = 0x14;
const PUSH_32_BYTES: u8 = 0x20;

pub struct Store {
    dir: PathBuf,
    /// `chain[h]` is the hash of the stored block at height `h`.
    chain: Vec<BlockHash>,
    /// What a long replay says meanwhile (on the error output by default).
    pub progress: Progress,
}

/// What a sync did.
pub struct SyncReport {
    /// Stored blocks no longer on the node's best chain, highest last.
    pub dropped: Vec<(u32, BlockHash)>,
    /// Blocks read from the node.
    pub added: u32,
    pub tip: ChainTip,
    pub chain_name: String,
}

/// A spend count and the first spend.
#[derive(Clone, Copy, Default)]
pub struct Spends {
    pub count: u64,
    pub first: Option<TxRef>,
}

/// The chain replayed from the stored blocks.
pub struct Replayed {
    pub tip: ChainTip,
    /// The hash of every replayed block, from height 0 to the tip.
    pub hashes: Vec<BlockHash>,
    pub evidence: EvidenceIndex,
    pub spends: BTreeMap<ScriptBuf, Spends>,
    pub tx_counts: BTreeMap<ScriptBuf, u64>,
    pub utxos: BTreeMap<ScriptBuf, Vec<(OutPoint, Amount, u32)>>,
    /// Every transaction, with its height and the scripts its inputs spend.
    pub txs: BTreeMap<Txid, (u32, Transaction, Vec<Option<ScriptBuf>>)>,
    pub transactions: u64,
    pub inputs_checked: u64,
}

/// The first height at which each commitment is funded as the matching output type, by kind of
/// commitment.
#[derive(Default)]
struct FundedHeights {
    /// Key hashes paid as P2PKH or P2WPKH.
    key_hashes: BTreeMap<[u8; 20], u32>,
    /// Script hashes paid as P2SH.
    script_hashes: BTreeMap<[u8; 20], u32>,
    /// Script SHA-256 paid as P2WSH.
    witness_script_hashes: BTreeMap<[u8; 32], u32>,
    /// Roots paid as P2MR.
    p2mr_roots: BTreeMap<[u8; 32], u32>,
}

impl FundedHeights {
    /// Notes the output script `script_pubkey`, funded at `height`, under its template.
    fn record(&mut self, script_pubkey: &[u8], height: u32) {
        match script_pubkey {
            [OP_DUP, OP_HASH160, PUSH_20_BYTES, payload @ .., OP_EQUALVERIFY, OP_CHECKSIG]
            | [OP_0, PUSH_20_BYTES, payload @ ..] => record_earliest(&mut self.key_hashes, payload, height),
            [OP_HASH160, PUSH_20_BYTES, payload @ .., OP_EQUAL] => {
                record_earliest(&mut self.script_hashes, payload, height);
            }
            [OP_0, PUSH_32_BYTES, payload @ ..] => record_earliest(&mut self.witness_script_hashes, payload, height),
            [OP_2, PUSH_32_BYTES, payload @ ..] => record_earliest(&mut self.p2mr_roots, payload, height),
            _ => {}
        }
    }

    /// The first height at which `lookup` is funded as its matching type. A tap node is funded as
    /// the root of a P2WSH-shaped program or of a P2MR one, whichever came first.
    fn funded_at(&self, lookup: &Lookup) -> Option<u32> {
        match lookup {
            Lookup::KeyHash(hash) => self.key_hashes.get(hash).copied(),
            Lookup::WrappedKeyHash(hash) | Lookup::ScriptHash(hash) | Lookup::WrappedScriptHash(hash) => {
                self.script_hashes.get(hash).copied()
            }
            Lookup::ScriptSha256(hash) => self.witness_script_hashes.get(hash).copied(),
            Lookup::TapNode(hash) => {
                let as_witness_script = self.witness_script_hashes.get(hash).copied();
                let as_p2mr_root = self.p2mr_roots.get(hash).copied();
                match (as_witness_script, as_p2mr_root) {
                    (Some(witness_height), Some(p2mr_height)) => Some(witness_height.min(p2mr_height)),
                    (witness_height, p2mr_height) => witness_height.or(p2mr_height),
                }
            }
        }
    }
}

/// Keeps the lower of the stored height and `height` for `payload`, when it has the map's length
/// (a push of the template's length always has it).
fn record_earliest<const LENGTH: usize>(map: &mut BTreeMap<[u8; LENGTH], u32>, payload: &[u8], height: u32) {
    let Ok(commitment) = <[u8; LENGTH]>::try_from(payload) else {
        return;
    };
    let earliest = map.entry(commitment).or_insert(height);
    *earliest = (*earliest).min(height);
}

impl Replayed {
    /// Used for the gap limit: some confirmed transaction funds or spends it.
    #[must_use]
    pub fn used(&self, script: &Script) -> bool {
        self.tx_counts.get(script).is_some_and(|transaction_count| *transaction_count > 0)
    }

    /// The tables of a chain-wide index in the format of `btc-exposure-index`, for the replayed
    /// chain: the commitments of its published keys and revealed scripts, each kept where some
    /// output of the chain funds it as the matching type (see [`crate::tables::build_tables`]).
    #[must_use]
    pub fn tables(&self) -> BuiltTables {
        let mut funded = Funded::default();
        for (_, transaction, _) in self.txs.values() {
            for output in &transaction.output {
                funded.add(output.script_pubkey.as_bytes());
            }
        }
        build_tables(self.evidence.lookups(), &funded)
    }

    /// The entries of the compact filter of the replayed chain (see [`crate::filter`]): the
    /// commitments the tables hold, and also the leaf and branch hashes funded as the root of a
    /// P2MR output (witness version 2, 32 bytes), which the tables' format leaves out. Each comes
    /// with two heights: the first block that published it, which the filter stores so that a hit
    /// is confirmed by reading that block, and the block from which it is held, published and
    /// funded as the matching type, which decides the file of a set it belongs to.
    #[must_use]
    pub fn filter_entries_held(&self) -> BTreeMap<Lookup, (u32, u32)> {
        let mut funded_heights = FundedHeights::default();
        for (height, transaction, _) in self.txs.values() {
            for output in &transaction.output {
                funded_heights.record(output.script_pubkey.as_bytes(), *height);
            }
        }
        let mut entries = BTreeMap::new();
        for (lookup, sighting) in self.evidence.sightings() {
            let Some(published_at) = sighting.at else {
                continue;
            };
            let Some(funded_height) = funded_heights.funded_at(lookup) else {
                continue;
            };
            let published_height = published_at.height;
            let held_height = published_height.max(funded_height);
            entries.insert(*lookup, (published_height, held_height));
        }
        entries
    }

    /// The entries of the base filter of the replayed chain: each commitment held at its tip, with
    /// the first block that published it.
    #[must_use]
    pub fn filter_entries(&self) -> BTreeMap<Lookup, u32> {
        let mut entries = BTreeMap::new();
        for (lookup, (published_height, _held_height)) in self.filter_entries_held() {
            entries.insert(lookup, published_height);
        }
        entries
    }
}

/// Refuses spent outputs (`/rest/spenttxouts`) that do not cover every transaction of `block`, one
/// entry each.
fn check_undo_covers(hash: &BlockHash, block: &Block, spent: &[Vec<TxOut>]) -> Result<(), String> {
    if spent.len() != block.txdata.len() {
        return Err(format!(
            "undo {hash}: the spent outputs cover {} transactions, the block has {}",
            spent.len(),
            block.txdata.len()
        ));
    }
    Ok(())
}

/// The height of the block at `index` of a chain, which a block height of the protocol (a `u32`)
/// always bounds.
fn height_at_index(index: usize) -> Result<u32, String> {
    u32::try_from(index).map_err(|_| format!("height {index} is past what a block height holds"))
}

fn decode_block(hash: &BlockHash, bytes: &[u8]) -> Result<Block, String> {
    bitcoin::consensus::deserialize(bytes).map_err(|_| format!("block {hash}: not a block"))
}

/// Suffix of the temporary file a file of the index is written to before it takes its name.
pub const TEMPORARY_SUFFIX: &str = ".tmp";

/// Writes `bytes` to `path` so that the path holds either its old content or the whole new one,
/// never a part of it (BMK-SRC-13): a temporary file in the same directory, so that the rename
/// stays on one file system, flushed to the disk, then renamed over `path`. An interruption
/// (a crash, a full disk, Ctrl-C) leaves at most the temporary file, which the next write replaces
/// and which nothing reads: a sync that skips the files already cached never meets a truncated one
/// under its final name.
///
/// # Errors
///
/// When `path` names no file, or the temporary file cannot be written, flushed or renamed.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = path.file_name().ok_or_else(|| format!("{}: not a file path", path.display()))?;
    let mut temporary_name = file_name.to_os_string();
    temporary_name.push(TEMPORARY_SUFFIX);
    let temporary_path = path.with_file_name(temporary_name);
    let temporary_error = |error: std::io::Error| format!("{}: {error}", temporary_path.display());
    let mut temporary_file = fs::File::create(&temporary_path).map_err(temporary_error)?;
    temporary_file.write_all(bytes).map_err(temporary_error)?;
    temporary_file.sync_all().map_err(temporary_error)?;
    drop(temporary_file);
    fs::rename(&temporary_path, path).map_err(|error| format!("{}: {error}", path.display()))
}

fn cache_path(dir: &Path, kind: &str, hash: &BlockHash) -> PathBuf {
    dir.join(kind).join(format!("{hash}.bin"))
}

/// The hashes of `chain.txt`'s lines, checked to run from height 0 without a gap.
fn parse_chain_list(text: &str) -> Result<Vec<BlockHash>, String> {
    let mut chain = Vec::new();
    for (line_index, line) in text.lines().enumerate() {
        let line_number = line_index + 1;
        let (height, hash) = line.split_once(' ').ok_or_else(|| format!("chain.txt line {line_number}: bad line"))?;
        if height.parse::<usize>().ok() != Some(chain.len()) {
            return Err(format!("chain.txt line {line_number}: heights must run from 0 without gaps"));
        }
        let block_hash = BlockHash::from_str(hash).map_err(|_| format!("chain.txt line {line_number}: bad hash"))?;
        chain.push(block_hash);
    }
    Ok(chain)
}

/// Refuses a block read from the node at `height` that is not the one the chain expects there.
fn check_appended_block(
    block: &Block,
    hash: &BlockHash,
    height: u32,
    parent: Option<&BlockHash>,
) -> Result<(), String> {
    if block.block_hash() != *hash {
        return Err(format!("block {height}: the bytes do not hash to {hash}"));
    }
    if let Some(parent) = parent {
        if block.header.prev_blockhash != *parent {
            return Err(format!("block {height}: its parent is not the stored block; the chain moved, run again"));
        }
    }
    if !block.check_merkle_root() {
        return Err(format!("block {height}: bad Merkle root"));
    }
    if !block.check_witness_commitment() {
        return Err(format!("block {height}: bad witness commitment"));
    }
    Ok(())
}

impl Store {
    /// Opens the index at `dir`, creating its cache directories, with the chain `chain.txt` lists.
    ///
    /// # Errors
    ///
    /// When a directory cannot be created, or `chain.txt` cannot be read or does not parse.
    pub fn open(dir: &Path) -> Result<Self, String> {
        for subdirectory in [BLOCKS_DIRECTORY, UNDO_DIRECTORY] {
            fs::create_dir_all(dir.join(subdirectory)).map_err(|error| format!("{}: {error}", dir.display()))?;
        }
        let list = dir.join(CHAIN_LIST);
        let mut chain = Vec::new();
        if list.exists() {
            let text = fs::read_to_string(&list).map_err(|error| format!("{}: {error}", list.display()))?;
            chain = parse_chain_list(&text)?;
        }
        Ok(Store { dir: dir.to_path_buf(), chain, progress: Progress::default() })
    }

    fn save(&self) -> Result<(), String> {
        let mut text = String::new();
        for (height, hash) in self.chain.iter().enumerate() {
            let line = format!("{height} {hash}\n");
            text.push_str(&line);
        }
        write_atomically(&self.dir.join(CHAIN_LIST), text.as_bytes())
    }

    /// Reads the block `hash` and the outputs it spends from the node into the cache, unless the
    /// cache already holds them.
    fn fetch(&self, rest: &mut Rest, hash: &BlockHash) -> Result<(), String> {
        let block_path = cache_path(&self.dir, BLOCKS_DIRECTORY, hash);
        if !block_path.exists() {
            let bytes = rest.block(hash)?;
            // Checked before it enters the cache: a bad answer kept there would be read back on
            // every later run and fail it the same way.
            let block = decode_block(hash, &bytes)?;
            if block.block_hash() != *hash {
                return Err(format!("block {hash}: the node's bytes hash to another block"));
            }
            write_atomically(&block_path, &bytes)?;
        }
        let undo_path = cache_path(&self.dir, UNDO_DIRECTORY, hash);
        if !undo_path.exists() {
            let bytes = rest.spent_txouts(hash)?;
            // Parsed and counted before it enters the cache, for the same reason; its outputs are
            // checked against the replayed ones at every replay.
            let cached_block = fs::read(&block_path).map_err(|error| format!("block {hash}: {error}"))?;
            let block = decode_block(hash, &cached_block)?;
            let spent = parse_spent_txouts(&bytes)?;
            check_undo_covers(hash, &block, &spent)?;
            write_atomically(&undo_path, &bytes)?;
        }
        Ok(())
    }

    fn load(&self, hash: &BlockHash) -> Result<(Block, Vec<Vec<TxOut>>), String> {
        let block_bytes = fs::read(cache_path(&self.dir, BLOCKS_DIRECTORY, hash))
            .map_err(|error| format!("block {hash}: {error}"))?;
        let block = decode_block(hash, &block_bytes)?;
        let undo_bytes =
            fs::read(cache_path(&self.dir, UNDO_DIRECTORY, hash)).map_err(|error| format!("undo {hash}: {error}"))?;
        let spent = parse_spent_txouts(&undo_bytes)?;
        // Read again from the cache, which a crash, a full disk or a hand may have changed since it was
        // checked: the replay indexes the spent outputs by transaction.
        check_undo_covers(hash, &block, &spent)?;
        Ok((block, spent))
    }

    /// Brings the stored chain to the node's best chain.
    ///
    /// # Errors
    ///
    /// When the node cannot be read, gives a block that does not fit the chain, or moves its tip
    /// during the sync; or when the cache cannot be written.
    pub fn sync(&mut self, rest: &mut Rest) -> Result<SyncReport, String> {
        let progress = rest.progress.clone();
        let _beat = progress.begin("index", "REST request");
        let (chain_name, node_height, node_best) = rest.chain_info()?;
        let kept_length = self.common_length(rest, node_height)?;
        let dropped = self.drop_above(kept_length)?;
        let added = self.append_from_node(rest, &progress, node_height)?;
        let tip_hash = *self.chain.last().ok_or("empty chain")?;
        if tip_hash != node_best {
            return Err("the node's tip moved during the sync; run again".to_string());
        }
        self.save()?;
        Ok(SyncReport { dropped, added, tip: ChainTip { height: node_height, hash: tip_hash }, chain_name })
    }

    /// How many stored blocks, from height 0, are still on the node's best chain: walks down from
    /// the stored tip (or the node's, if lower) until a stored hash is the node's.
    fn common_length(&self, rest: &mut Rest, node_height: u32) -> Result<usize, String> {
        let node_length = node_height as usize + 1;
        let mut length = self.chain.len().min(node_length);
        while length > 0 {
            let height = height_at_index(length - 1)?;
            if rest.hash_at(height)? == self.chain[length - 1] {
                return Ok(length);
            }
            length -= 1;
        }
        Ok(0)
    }

    /// Drops the stored blocks from `kept_length` up, reorganised away: their heights and hashes,
    /// highest last.
    fn drop_above(&mut self, kept_length: usize) -> Result<Vec<(u32, BlockHash)>, String> {
        let mut dropped = Vec::new();
        for (offset, hash) in self.chain[kept_length..].iter().enumerate() {
            dropped.push((height_at_index(kept_length + offset)?, *hash));
        }
        self.chain.truncate(kept_length);
        Ok(dropped)
    }

    /// Reads the node's blocks above the stored chain up to `node_height`, each checked before it
    /// is appended. Returns how many were appended.
    fn append_from_node(&mut self, rest: &mut Rest, progress: &Progress, node_height: u32) -> Result<u32, String> {
        let first_height = height_at_index(self.chain.len())?;
        let node_length = node_height as usize + 1;
        progress.step("blocks", "read", node_length.saturating_sub(self.chain.len()));
        let mut added = 0;
        for height in first_height..=node_height {
            let hash = rest.hash_at(height)?;
            self.fetch(rest, &hash)?;
            // Loading checks that the spent outputs cover every transaction of the block.
            let (block, _spent) = self.load(&hash)?;
            check_appended_block(&block, &hash, height, self.chain.last())?;
            self.chain.push(hash);
            added += 1;
            progress.advance(1);
        }
        Ok(added)
    }

    /// Replays the stored chain from its first block.
    ///
    /// # Errors
    ///
    /// As [`Self::replay_to`].
    pub fn replay(&self, network: Network) -> Result<Replayed, String> {
        self.replay_to(network, None)
    }

    /// Replays the stored chain from its first block up to `height` included, or to its tip.
    ///
    /// # Errors
    ///
    /// When the index is empty, `height` is past its tip, or a cached block or its spent outputs
    /// cannot be read or disagree with the outputs replayed so far.
    pub fn replay_to(&self, network: Network, height: Option<u32>) -> Result<Replayed, String> {
        let stored_tip = self.chain.len().checked_sub(1).ok_or("the index is empty")?;
        let last = match height {
            Some(asked) if asked as usize > stored_tip => {
                return Err(format!("height {asked} is past the index's tip, {stored_tip}; run index-sync"));
            }
            Some(asked) => asked as usize,
            None => stored_tip,
        };
        let tip = ChainTip { height: height_at_index(last)?, hash: self.chain[last] };
        let mut replay = Replay::new(network, tip, self.chain[..=last].to_vec());
        let _beat = self.progress.begin("index", "");
        self.progress.step("stored blocks", "replayed", last + 1);
        for (index, hash) in self.chain.iter().enumerate().take(last + 1) {
            self.progress.advance(1);
            let (block, spent) = self.load(hash)?;
            replay.replay_block(height_at_index(index)?, &block, &spent)?;
        }
        Ok(replay.finish())
    }
}

/// A replay under way: what it has gathered, and the outputs still unspent.
struct Replay {
    replayed: Replayed,
    /// Each unspent output's script, amount and height.
    unspent: BTreeMap<OutPoint, (ScriptBuf, Amount, u32)>,
}

impl Replay {
    fn new(network: Network, tip: ChainTip, hashes: Vec<BlockHash>) -> Self {
        let replayed = Replayed {
            tip,
            hashes,
            evidence: EvidenceIndex::new(network, tip, History::Complete, false),
            spends: BTreeMap::new(),
            tx_counts: BTreeMap::new(),
            utxos: BTreeMap::new(),
            txs: BTreeMap::new(),
            transactions: 0,
            inputs_checked: 0,
        };
        Replay { replayed, unspent: BTreeMap::new() }
    }

    /// Replays the transactions of `block`, at `height`, with the outputs each spends.
    fn replay_block(&mut self, height: u32, block: &Block, spent: &[Vec<TxOut>]) -> Result<(), String> {
        for (transaction, spent_outputs) in block.txdata.iter().zip(spent) {
            self.replay_transaction(height, transaction, spent_outputs)?;
        }
        Ok(())
    }

    fn replay_transaction(
        &mut self,
        height: u32,
        transaction: &Transaction,
        spent_outputs: &[TxOut],
    ) -> Result<(), String> {
        let txid = transaction.compute_txid();
        let at = TxRef { txid, height };
        let prevouts = self.spend_inputs(at, transaction, spent_outputs)?;
        let prevout_refs: Vec<Option<&Script>> = prevouts.iter().map(Option::as_deref).collect();
        self.replayed
            .evidence
            .add_transaction(transaction, &prevout_refs, Some(at))
            .map_err(|error| format!("tx {txid}: {error}"))?;
        let mut touched: BTreeSet<ScriptBuf> = BTreeSet::new();
        for prevout in prevouts.iter().flatten() {
            self.count_spend(prevout, at);
            touched.insert(prevout.clone());
        }
        for (output_index, output) in (0u32..).zip(&transaction.output) {
            let outpoint = OutPoint { txid, vout: output_index };
            self.unspent.insert(outpoint, (output.script_pubkey.clone(), output.value, height));
            touched.insert(output.script_pubkey.clone());
        }
        for script in touched {
            *self.replayed.tx_counts.entry(script).or_default() += 1;
        }
        self.replayed.transactions += 1;
        self.replayed.txs.insert(txid, (height, transaction.clone(), prevouts));
        Ok(())
    }

    /// The scripts the inputs of `transaction`, at `at`, spend (`None` for a coinbase), each spent
    /// output taken off the unspent ones after checking that the node's undo data agrees with it.
    fn spend_inputs(
        &mut self,
        at: TxRef,
        transaction: &Transaction,
        spent_outputs: &[TxOut],
    ) -> Result<Vec<Option<ScriptBuf>>, String> {
        let TxRef { txid, height } = at;
        if transaction.is_coinbase() {
            return Ok(vec![None]);
        }
        if spent_outputs.len() != transaction.input.len() {
            return Err(format!("block {height}, tx {txid}: spent outputs do not match its inputs"));
        }
        let mut prevouts: Vec<Option<ScriptBuf>> = Vec::with_capacity(transaction.input.len());
        for (input, spent_output) in transaction.input.iter().zip(spent_outputs) {
            // The node's undo data must agree with the outputs replayed so far.
            let (replayed_script, replayed_value, _) = self
                .unspent
                .remove(&input.previous_output)
                .ok_or_else(|| format!("tx {txid} spends {} unknown to the index", input.previous_output))?;
            if replayed_script != spent_output.script_pubkey || replayed_value != spent_output.value {
                return Err(format!("tx {txid}: spent output {} differs from the node's", input.previous_output));
            }
            self.replayed.inputs_checked += 1;
            prevouts.push(Some(spent_output.script_pubkey.clone()));
        }
        Ok(prevouts)
    }

    /// Counts a spend of `script` at `at`, keeping the first spend in chain order.
    fn count_spend(&mut self, script: &ScriptBuf, at: TxRef) {
        let spends = self.replayed.spends.entry(script.clone()).or_default();
        spends.count += 1;
        let is_first = spends.first.is_none_or(|first| (at.height, at.txid) < (first.height, first.txid));
        if is_first {
            spends.first = Some(at);
        }
    }

    /// The replayed chain, the outputs left unspent listed by script.
    fn finish(mut self) -> Replayed {
        for (outpoint, (script, value, height)) in self.unspent {
            self.replayed.utxos.entry(script).or_default().push((outpoint, value, height));
        }
        self.replayed
    }
}
