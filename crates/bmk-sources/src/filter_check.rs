//! The checker of the compact filter (lot K2): a wallet's outputs looked up in the filter on this
//! machine, each hit confirmed by reading the one block whose height the filter stores with it.
//!
//! What leaves the machine is the hash of that block, never an address, a script or a commitment:
//! the blocks come from a directory the person fills by any means (a public Esplora's
//! `/block/<hash>/raw`, fetched with `curl`), or from a node's REST interface.
//!
//! A block read is checked against the filter before anything is taken from it: its bytes hash to
//! the hash the filter lists at that height, its parent is the block the filter lists below, its
//! Merkle root and its witness commitment hold.
//!
//! To confirm a hit, every byte string of the block that could be a key, a script or a leaf is
//! taken as one: each push of an output script, each push of a scriptSig, each witness element, and
//! each script path that a control block of a Taproot (33 + 32k bytes) or P2MR (1 + 32m bytes,
//! low bit set) shape proves. This is wider than the extraction of BIP 362, on purpose: a hit is
//! confirmed only if one of these strings hashes to the commitment of the wallet's own output, so a
//! string confirmed is its preimage, published in that block whatever its role. Wider can only
//! confirm what the filter's builder found; narrower could miss it.

use bmk_core::keys::KeyForms;
use std::collections::{BTreeMap, BTreeSet};

use bitcoin::blockdata::script::Instruction;
use bitcoin::{Block, BlockHash, Script, Transaction};
use bmk_core::classify::derived_lookups;
use bmk_core::facts::{ChainTip, Disclosure, History, Lookup, TxRef};
use bmk_core::hashes::sha256;
use bmk_core::leaf::RevealedLeaf;
use bmk_core::{recognize, ChainFacts, EvidenceIndex};

use crate::filter::FilterSet;

/// `OP_1` and a push of 32 bytes: the start of a P2TR output, whose program is its output key
/// (BIP 341).
const P2TR_PREFIX: [u8; 2] = [0x51, 0x20];
/// The first byte of a Taproot annex, the last witness element when there are at least two others
/// (BIP 341).
const ANNEX_TAG: u8 = 0x50;
/// Witness elements a script path spend has at least with an annex: the script, the control block
/// and the annex.
const SCRIPT_PATH_WITH_ANNEX: usize = 3;
/// Bytes of a hash of a Merkle path, and of an x-only key.
const NODE_BYTES: usize = 32;
/// Bytes of a Taproot control block before its path: the leaf version and parity, and the internal
/// key (BIP 341).
const TAPROOT_CONTROL_BASE: usize = 1 + NODE_BYTES;
/// Bytes of a P2MR control block before its path: the leaf version and its marker bit.
const P2MR_CONTROL_BASE: usize = 1;
/// The bits of a control block's first byte that hold the leaf version; the low bit is the parity
/// (Taproot) or the marker set to 1 (P2MR).
const LEAF_VERSION_MASK: u8 = 0xfe;
const LOW_BIT: u8 = 1;

/// A commitment the filter reports present, with the block that should publish it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub lookup: Lookup,
    pub height: u32,
    pub hash: BlockHash,
}

/// The derived-condition lookups of `scripts` that the filter reports present, each once, in
/// order of height. A stored height past the filter's last block is a false positive found
/// without a read: it is returned in the second list.
#[must_use]
pub fn hits<'scripts>(
    filter: &FilterSet,
    scripts: impl IntoIterator<Item = &'scripts Script>,
) -> (Vec<Hit>, Vec<Lookup>) {
    let mut found = BTreeSet::new();
    let mut outside = BTreeSet::new();
    for script in scripts {
        for (_, lookup) in derived_lookups(&recognize(script.as_bytes())) {
            for height in filter.lookup(&lookup) {
                match filter.hash_at(height) {
                    Some(hash) => {
                        found.insert((height, lookup, hash));
                    }
                    None => {
                        outside.insert(lookup);
                    }
                }
            }
        }
    }
    let hits = found.into_iter().map(|(height, lookup, hash)| Hit { lookup, height, hash }).collect();
    (hits, outside.into_iter().collect())
}

/// Checks the bytes read for the block at `height` against the filter and returns the block.
///
/// # Errors
///
/// When the height is past the filter, or the bytes are not the block the filter lists there, with
/// the parent it lists below, a valid Merkle root and a valid witness commitment.
pub fn check_block(filter: &FilterSet, height: u32, bytes: &[u8]) -> Result<Block, String> {
    let listed = filter.hash_at(height).ok_or_else(|| format!("height {height} is past the filter"))?;
    let block: Block =
        bitcoin::consensus::deserialize(bytes).map_err(|_| format!("block {height}: the bytes are not one block"))?;
    if block.block_hash() != listed {
        return Err(format!("block {height}: the bytes are block {}, the filter lists {listed}", block.block_hash()));
    }
    if height > 0 && Some(block.header.prev_blockhash) != filter.hash_at(height - 1) {
        return Err(format!("block {height}: its parent is not the block the filter lists below it"));
    }
    if !block.check_merkle_root() {
        return Err(format!("block {height}: bad Merkle root"));
    }
    if !block.check_witness_commitment() {
        return Err(format!("block {height}: bad witness commitment"));
    }
    Ok(block)
}

/// Everything a block could publish, with the preimages kept so that a confirmed commitment can be
/// written out as the key, script or leaf that publishes it.
pub struct BlockEvidence {
    pub index: EvidenceIndex,
    scripts: BTreeMap<[u8; 32], Vec<u8>>,
    /// The leaves found, by leaf hash: one leaf can be read with several paths (a 33-byte control
    /// block is a Taproot one with no path and a P2MR one with a path of one hash).
    leaves: BTreeMap<[u8; 32], Vec<RevealedLeaf>>,
}

/// The data pushes of a script, up to the first push that runs past its end.
fn pushes(script: &[u8]) -> Vec<&[u8]> {
    Script::from_bytes(script)
        .instructions()
        .map_while(Result::ok)
        .filter_map(|instruction| match instruction {
            Instruction::PushBytes(push) => Some(push.as_bytes()),
            Instruction::Op(_) => None,
        })
        .collect()
}

impl BlockEvidence {
    fn candidate(&mut self, bytes: &[u8], at: Option<TxRef>) {
        self.index.publish_key(bytes, KeyForms::Sec, at);
        if !bytes.is_empty() {
            self.index.reveal_script(bytes, at);
            self.scripts.entry(sha256(bytes)).or_insert_with(|| bytes.to_vec());
        }
    }

    fn leaf(&mut self, version: u8, script: &[u8], path: &[u8], at: Option<TxRef>) {
        // `chunks_exact` gives whole hashes only: every conversion holds.
        let path: Vec<[u8; 32]> =
            path.chunks_exact(NODE_BYTES).filter_map(|node| <[u8; 32]>::try_from(node).ok()).collect();
        let Ok(leaf) = RevealedLeaf::new(version, script.to_vec(), path) else {
            return;
        };
        self.index.reveal_leaf(&leaf, at);
        let Some(leaf_hash) = leaf.node_hashes().first().copied() else {
            return;
        };
        let same_leaf_hash = self.leaves.entry(leaf_hash).or_default();
        if !same_leaf_hash.contains(&leaf) {
            same_leaf_hash.push(leaf);
        }
    }

    fn transaction(&mut self, tx: &Transaction, height: u32) {
        let at = Some(TxRef { txid: tx.compute_txid(), height });
        for output in &tx.output {
            let script_pubkey = output.script_pubkey.as_bytes();
            if let Some(output_key) = script_pubkey.strip_prefix(&P2TR_PREFIX[..]) {
                self.index.publish_key(output_key, KeyForms::SecOrXOnly, at);
            }
            for push in pushes(script_pubkey) {
                self.index.publish_key(push, KeyForms::Sec, at);
            }
        }
        if tx.is_coinbase() {
            return;
        }
        for input in &tx.input {
            for push in pushes(input.script_sig.as_bytes()) {
                self.candidate(push, at);
            }
            let elements: Vec<&[u8]> = input.witness.iter().collect();
            for element in &elements {
                self.candidate(element, at);
            }
            self.script_path(&elements, at);
        }
    }

    /// The script paths a witness's last elements prove, read as a Taproot control block and as a
    /// P2MR one wherever their shapes fit, the annex left out.
    fn script_path(&mut self, elements: &[&[u8]], at: Option<TxRef>) {
        let mut rest = elements;
        let has_annex =
            rest.len() >= SCRIPT_PATH_WITH_ANNEX && rest.last().is_some_and(|last| last.first() == Some(&ANNEX_TAG));
        if has_annex {
            rest = &rest[..rest.len() - 1];
        }
        let [.., script, control] = rest else {
            return;
        };
        let control_length = control.len();
        let is_taproot_shape = control_length >= TAPROOT_CONTROL_BASE
            && (control_length - TAPROOT_CONTROL_BASE).is_multiple_of(NODE_BYTES);
        if is_taproot_shape {
            self.index.publish_key(&control[1..TAPROOT_CONTROL_BASE], KeyForms::SecOrXOnly, at);
            self.leaf(control[0] & LEAF_VERSION_MASK, script, &control[TAPROOT_CONTROL_BASE..], at);
        }
        let is_p2mr_shape = control_length >= P2MR_CONTROL_BASE
            && (control_length - P2MR_CONTROL_BASE).is_multiple_of(NODE_BYTES)
            && control[0] & LOW_BIT == LOW_BIT;
        if is_p2mr_shape {
            self.leaf(control[0] & LEAF_VERSION_MASK, script, &control[P2MR_CONTROL_BASE..], at);
        }
    }
}

/// Every key, script and leaf the block at `height` could publish.
#[must_use]
pub fn block_evidence(network: bitcoin::Network, block: &Block, height: u32) -> BlockEvidence {
    let tip = ChainTip { height, hash: block.block_hash() };
    let mut evidence = BlockEvidence {
        index: EvidenceIndex::new(network, tip, History::Partial, false),
        scripts: BTreeMap::new(),
        leaves: BTreeMap::new(),
    };
    for transaction in &block.txdata {
        evidence.transaction(transaction, height);
    }
    evidence
}

/// What confirmed a hit: the key, script or leaf that the block publishes, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// A key, by its x-coordinate.
    Key {
        x: [u8; 32],
        at: TxRef,
    },
    Script {
        script: Vec<u8>,
        at: TxRef,
    },
    Leaf {
        leaf: RevealedLeaf,
        at: TxRef,
    },
}

impl BlockEvidence {
    /// What in this block publishes `lookup`, if anything.
    #[must_use]
    pub fn confirm(&self, lookup: &Lookup) -> Option<Found> {
        let sighting = self.index.lookup(lookup)?;
        let at = sighting.at?;
        match sighting.disclosure {
            Disclosure::PublishedKey { x_coordinate, .. } => Some(Found::Key { x: x_coordinate, at }),
            Disclosure::RevealedScript { script_sha256 } => {
                self.scripts.get(&script_sha256).map(|script| Found::Script { script: script.clone(), at })
            }
            Disclosure::RevealedLeaf { leaf_hash, .. } => {
                let Lookup::TapNode(node) = lookup else {
                    return None;
                };
                let leaves = self.leaves.get(&leaf_hash)?;
                let leaf = leaves.iter().find(|leaf| leaf.node_hashes().contains(node))?;
                Some(Found::Leaf { leaf: leaf.clone(), at })
            }
            Disclosure::Indexed { .. } => None,
        }
    }
}

/// The result of a check.
#[derive(Debug, Default)]
pub struct Checked {
    /// Each confirmed commitment with what publishes it.
    pub found: Vec<(Lookup, Found)>,
    /// Hits that the block read does not publish, and hits whose height is past the filter.
    pub false_positives: Vec<Lookup>,
    /// Blocks read: height, hash and size.
    pub read: Vec<(u32, BlockHash, usize)>,
    /// Blocks needed and not available.
    pub missing: Vec<(u32, BlockHash)>,
}

/// Confirms `hits` with the blocks `source` gives (`Ok(None)` for a block it does not have).
/// A block that does not match the filter is an error: nothing is confirmed from it.
///
/// # Errors
///
/// When `source` fails, or a block it gives does not match the filter.
pub fn confirm(
    filter: &FilterSet,
    hits: &[Hit],
    outside: &[Lookup],
    mut source: impl FnMut(&BlockHash) -> Result<Option<Vec<u8>>, String>,
) -> Result<Checked, String> {
    let mut checked = Checked { false_positives: outside.to_vec(), ..Checked::default() };
    let mut by_height: BTreeMap<u32, Vec<&Hit>> = BTreeMap::new();
    for hit in hits {
        by_height.entry(hit.height).or_default().push(hit);
    }
    for (height, group) in by_height {
        let hash = group[0].hash;
        let Some(bytes) = source(&hash)? else {
            checked.missing.push((height, hash));
            continue;
        };
        let block = check_block(filter, height, &bytes)?;
        checked.read.push((height, hash, bytes.len()));
        let evidence = block_evidence(filter.network(), &block, height);
        for hit in group {
            match evidence.confirm(&hit.lookup) {
                Some(found) => checked.found.push((hit.lookup, found)),
                None => checked.false_positives.push(hit.lookup),
            }
        }
    }
    Ok(checked)
}
