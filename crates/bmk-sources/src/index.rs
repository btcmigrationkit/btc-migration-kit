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

use bitcoin::{Amount, Block, BlockHash, Network, OutPoint, Script, ScriptBuf, Transaction, Txid};
use bmk_core::facts::{ChainTip, History, Lookup, TxRef};
use bmk_core::EvidenceIndex;

use crate::patience::Progress;
use crate::rest::{parse_spent_txouts, Rest};
use crate::tables::{build_tables, BuiltTables, Funded};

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

impl Replayed {
    /// Used for the gap limit: some confirmed transaction funds or spends it.
    pub fn used(&self, script: &Script) -> bool {
        self.tx_counts.get(script).is_some_and(|n| *n > 0)
    }

    /// The tables of a chain-wide index in the format of `btc-exposure-index`, for the replayed
    /// chain: the commitments of its published keys and revealed scripts, each kept where some
    /// output of the chain funds it as the matching type (see [`crate::tables::build_tables`]).
    pub fn tables(&self) -> BuiltTables {
        let mut funded = Funded::default();
        for (_, tx, _) in self.txs.values() {
            for out in &tx.output {
                funded.add(out.script_pubkey.as_bytes());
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
    pub fn filter_entries_held(&self) -> BTreeMap<Lookup, (u32, u32)> {
        fn earliest<K: Ord>(map: &mut BTreeMap<K, u32>, k: K, h: u32) {
            let e = map.entry(k).or_insert(h);
            *e = (*e).min(h);
        }
        let mut key: BTreeMap<[u8; 20], u32> = BTreeMap::new();
        let mut sh: BTreeMap<[u8; 20], u32> = BTreeMap::new();
        let mut wsh: BTreeMap<[u8; 32], u32> = BTreeMap::new();
        let mut mr: BTreeMap<[u8; 32], u32> = BTreeMap::new();
        for (height, tx, _) in self.txs.values() {
            for out in &tx.output {
                match out.script_pubkey.as_bytes() {
                    [0x76, 0xa9, 0x14, p @ .., 0x88, 0xac] | [0x00, 0x14, p @ ..] => {
                        if let Ok(p) = <[u8; 20]>::try_from(p) {
                            earliest(&mut key, p, *height);
                        }
                    }
                    [0xa9, 0x14, p @ .., 0x87] => {
                        if let Ok(p) = <[u8; 20]>::try_from(p) {
                            earliest(&mut sh, p, *height);
                        }
                    }
                    [0x00, 0x20, p @ ..] => {
                        if let Ok(p) = <[u8; 32]>::try_from(p) {
                            earliest(&mut wsh, p, *height);
                        }
                    }
                    [0x52, 0x20, p @ ..] => {
                        if let Ok(p) = <[u8; 32]>::try_from(p) {
                            earliest(&mut mr, p, *height);
                        }
                    }
                    _ => {}
                }
            }
        }
        let funded_at = |l: &Lookup| -> Option<u32> {
            match l {
                Lookup::KeyHash(h) => key.get(h).copied(),
                Lookup::WrappedKeyHash(h) | Lookup::ScriptHash(h) | Lookup::WrappedScriptHash(h) => sh.get(h).copied(),
                Lookup::ScriptSha256(h) => wsh.get(h).copied(),
                Lookup::TapNode(h) => match (wsh.get(h), mr.get(h)) {
                    (Some(a), Some(b)) => Some(*a.min(b)),
                    (a, b) => a.or(b).copied(),
                },
            }
        };
        self.evidence
            .sightings()
            .filter_map(|(l, s)| {
                let published = s.at?.height;
                let funded = funded_at(l)?;
                Some((*l, (published, published.max(funded))))
            })
            .collect()
    }

    /// The entries of the base filter of the replayed chain: each commitment held at its tip, with
    /// the first block that published it.
    pub fn filter_entries(&self) -> BTreeMap<Lookup, u32> {
        self.filter_entries_held().into_iter().map(|(l, (published, _))| (l, published)).collect()
    }
}

/// Refuses spent outputs (`/rest/spenttxouts`) that do not cover every transaction of `block`, one
/// entry each.
fn check_undo_covers(hash: &BlockHash, block: &Block, spent: &[Vec<bitcoin::TxOut>]) -> Result<(), String> {
    if spent.len() != block.txdata.len() {
        return Err(format!(
            "undo {hash}: the spent outputs cover {} transactions, the block has {}",
            spent.len(),
            block.txdata.len()
        ));
    }
    Ok(())
}

/// Suffix of the temporary file a file of the index is written to before it takes its name.
pub const TEMPORARY_SUFFIX: &str = ".tmp";

/// Writes `bytes` to `path` so that the path holds either its old content or the whole new one,
/// never a part of it (BMK-SRC-13): a temporary file in the same directory, so that the rename
/// stays on one file system, flushed to the disk, then renamed over `path`. An interruption
/// (a crash, a full disk, Ctrl-C) leaves at most the temporary file, which the next write replaces
/// and which nothing reads: a sync that skips the files already cached never meets a truncated one
/// under its final name.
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

impl Store {
    pub fn open(dir: &Path) -> Result<Self, String> {
        for sub in ["blocks", "undo"] {
            fs::create_dir_all(dir.join(sub)).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let mut chain = Vec::new();
        let list = dir.join("chain.txt");
        if list.exists() {
            let text = fs::read_to_string(&list).map_err(|e| format!("{}: {e}", list.display()))?;
            for (i, line) in text.lines().enumerate() {
                let (h, hash) = line.split_once(' ').ok_or_else(|| format!("chain.txt line {}: bad line", i + 1))?;
                if h.parse::<usize>().ok() != Some(chain.len()) {
                    return Err(format!("chain.txt line {}: heights must run from 0 without gaps", i + 1));
                }
                chain.push(BlockHash::from_str(hash).map_err(|_| format!("chain.txt line {}: bad hash", i + 1))?);
            }
        }
        Ok(Store { dir: dir.to_path_buf(), chain, progress: Progress::default() })
    }

    fn save(&self) -> Result<(), String> {
        let mut text = String::new();
        for (h, hash) in self.chain.iter().enumerate() {
            text.push_str(&format!("{h} {hash}\n"));
        }
        write_atomically(&self.dir.join("chain.txt"), text.as_bytes())
    }

    fn fetch(&self, rest: &mut Rest, hash: &BlockHash) -> Result<(), String> {
        let b = cache_path(&self.dir, "blocks", hash);
        if !b.exists() {
            let bytes = rest.block(hash)?;
            // Checked before it enters the cache: a bad answer kept there would be read back on
            // every later run and fail it the same way.
            let block: Block =
                bitcoin::consensus::deserialize(&bytes).map_err(|_| format!("block {hash}: not a block"))?;
            if block.block_hash() != *hash {
                return Err(format!("block {hash}: the node's bytes hash to another block"));
            }
            write_atomically(&b, &bytes)?;
        }
        let u = cache_path(&self.dir, "undo", hash);
        if !u.exists() {
            let bytes = rest.spent_txouts(hash)?;
            // Parsed and counted before it enters the cache, for the same reason; its outputs are
            // checked against the replayed ones at every replay.
            let block: Block =
                bitcoin::consensus::deserialize(&fs::read(&b).map_err(|e| format!("block {hash}: {e}"))?)
                    .map_err(|_| format!("block {hash}: not a block"))?;
            let spent = parse_spent_txouts(&bytes)?;
            check_undo_covers(hash, &block, &spent)?;
            write_atomically(&u, &bytes)?;
        }
        Ok(())
    }

    fn load(&self, hash: &BlockHash) -> Result<(Block, Vec<Vec<bitcoin::TxOut>>), String> {
        let b = fs::read(cache_path(&self.dir, "blocks", hash)).map_err(|e| format!("block {hash}: {e}"))?;
        let block: Block = bitcoin::consensus::deserialize(&b).map_err(|_| format!("block {hash}: not a block"))?;
        let u = fs::read(cache_path(&self.dir, "undo", hash)).map_err(|e| format!("undo {hash}: {e}"))?;
        let spent = parse_spent_txouts(&u)?;
        // Read again from the cache, which a crash, a full disk or a hand may have changed since it was
        // checked: the replay indexes the spent outputs by transaction.
        check_undo_covers(hash, &block, &spent)?;
        Ok((block, spent))
    }

    /// Brings the stored chain to the node's best chain.
    pub fn sync(&mut self, rest: &mut Rest) -> Result<SyncReport, String> {
        let progress = rest.progress.clone();
        let _beat = progress.begin("index", "REST request");
        let (chain_name, node_height, node_best) = rest.chain_info()?;
        // The highest stored block that is still on the node's best chain.
        let mut keep = 0usize;
        let mut h = self.chain.len().min(node_height as usize + 1);
        while h > 0 {
            if rest.hash_at((h - 1) as u32)? == self.chain[h - 1] {
                keep = h;
                break;
            }
            h -= 1;
        }
        let dropped: Vec<(u32, BlockHash)> =
            self.chain[keep..].iter().enumerate().map(|(i, hash)| ((keep + i) as u32, *hash)).collect();
        self.chain.truncate(keep);
        let mut added = 0;
        progress.step("blocks", "read", (node_height as usize + 1).saturating_sub(keep));
        for height in keep as u32..=node_height {
            let hash = rest.hash_at(height)?;
            self.fetch(rest, &hash)?;
            // Loading checks that the spent outputs cover every transaction of the block.
            let (block, _spent) = self.load(&hash)?;
            if block.block_hash() != hash {
                return Err(format!("block {height}: the bytes do not hash to {hash}"));
            }
            if height > 0 && block.header.prev_blockhash != self.chain[height as usize - 1] {
                return Err(format!("block {height}: its parent is not the stored block; the chain moved, run again"));
            }
            if !block.check_merkle_root() {
                return Err(format!("block {height}: bad Merkle root"));
            }
            if !block.check_witness_commitment() {
                return Err(format!("block {height}: bad witness commitment"));
            }
            self.chain.push(hash);
            added += 1;
            progress.advance(1);
        }
        let tip_hash = *self.chain.last().ok_or("empty chain")?;
        if tip_hash != node_best {
            return Err("the node's tip moved during the sync; run again".to_string());
        }
        self.save()?;
        Ok(SyncReport { dropped, added, tip: ChainTip { height: node_height, hash: tip_hash }, chain_name })
    }

    /// Replays the stored chain from its first block.
    pub fn replay(&self, network: Network) -> Result<Replayed, String> {
        self.replay_to(network, None)
    }

    /// Replays the stored chain from its first block up to `height` included, or to its tip.
    pub fn replay_to(&self, network: Network, height: Option<u32>) -> Result<Replayed, String> {
        let stored_tip = self.chain.len().checked_sub(1).ok_or("the index is empty")?;
        let last = match height {
            Some(h) if h as usize > stored_tip => {
                return Err(format!("height {h} is past the index's tip, {stored_tip}; run index-sync"));
            }
            Some(h) => h as usize,
            None => stored_tip,
        };
        let tip = ChainTip { height: last as u32, hash: self.chain[last] };
        let mut r = Replayed {
            tip,
            hashes: self.chain[..=last].to_vec(),
            evidence: EvidenceIndex::new(network, tip, History::Complete, false),
            spends: BTreeMap::new(),
            tx_counts: BTreeMap::new(),
            utxos: BTreeMap::new(),
            txs: BTreeMap::new(),
            transactions: 0,
            inputs_checked: 0,
        };
        let mut unspent: BTreeMap<OutPoint, (ScriptBuf, Amount, u32)> = BTreeMap::new();
        let _beat = self.progress.begin("index", "");
        self.progress.step("stored blocks", "replayed", last + 1);
        for (height, hash) in self.chain.iter().enumerate().take(last + 1) {
            self.progress.advance(1);
            let height = height as u32;
            let (block, spent) = self.load(hash)?;
            for (i, tx) in block.txdata.iter().enumerate() {
                let txid = tx.compute_txid();
                let at = TxRef { txid, height };
                let mut prevouts: Vec<Option<ScriptBuf>> = Vec::with_capacity(tx.input.len());
                if tx.is_coinbase() {
                    prevouts.push(None);
                } else {
                    if spent[i].len() != tx.input.len() {
                        return Err(format!("block {height}, tx {txid}: spent outputs do not match its inputs"));
                    }
                    for (input, out) in tx.input.iter().zip(&spent[i]) {
                        // The node's undo data must agree with the outputs replayed so far.
                        let mine = unspent.remove(&input.previous_output).ok_or_else(|| {
                            format!("tx {txid} spends {} unknown to the index", input.previous_output)
                        })?;
                        if mine.0 != out.script_pubkey || mine.1 != out.value {
                            return Err(format!(
                                "tx {txid}: spent output {} differs from the node's",
                                input.previous_output
                            ));
                        }
                        r.inputs_checked += 1;
                        prevouts.push(Some(out.script_pubkey.clone()));
                    }
                }
                let refs: Vec<Option<&Script>> = prevouts.iter().map(|p| p.as_deref()).collect();
                r.evidence.add_transaction(tx, &refs, Some(at)).map_err(|e| format!("tx {txid}: {e}"))?;
                let mut touched: BTreeSet<&ScriptBuf> = BTreeSet::new();
                for p in prevouts.iter().flatten() {
                    let s = r.spends.entry(p.clone()).or_default();
                    s.count += 1;
                    if s.first.is_none_or(|f| (height, txid) < (f.height, f.txid)) {
                        s.first = Some(at);
                    }
                    touched.insert(p);
                }
                for (vout, out) in tx.output.iter().enumerate() {
                    unspent
                        .insert(OutPoint { txid, vout: vout as u32 }, (out.script_pubkey.clone(), out.value, height));
                    touched.insert(&out.script_pubkey);
                }
                for s in touched {
                    *r.tx_counts.entry(s.clone()).or_default() += 1;
                }
                r.transactions += 1;
                r.txs.insert(txid, (height, tx.clone(), prevouts));
            }
        }
        for (outpoint, (script, value, height)) in unspent {
            r.utxos.entry(script).or_default().push((outpoint, value, height));
        }
        Ok(r)
    }
}
