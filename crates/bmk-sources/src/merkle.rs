//! Merkle inclusion proofs (`blockchain.transaction.get_merkle` of the Electrum protocol): a
//! transaction id, its position in the block and the sibling hashes from the leaf upwards give the
//! block's Merkle root, which the block header commits to.

use bitcoin::hashes::{sha256d, Hash};
use bitcoin::hex::FromHex;
use bitcoin::{TxMerkleNode, Txid};
use serde_json::Value;

/// Longest branch accepted: a block of 2^32 transactions has a branch of 32 hashes.
pub const MAX_BRANCH: usize = 32;
/// Bytes of a hash of the tree (double SHA-256).
const HASH_BYTES: usize = 32;
/// Bytes of an inner node's preimage: its two children's hashes, one after the other.
const INNER_NODE_BYTES: usize = 2 * HASH_BYTES;

/// The Merkle root that `txid` at `position` and `branch` lead to, or `None` if the branch is
/// longer than [`MAX_BRANCH`] or the position does not fit it.
#[must_use]
pub fn root_from_branch(txid: &Txid, position: u64, branch: &[[u8; 32]]) -> Option<TxMerkleNode> {
    // The branch is at most 32 hashes long, so the shift below stays within the 64 bits of `position`.
    if branch.len() > MAX_BRANCH || position >> branch.len() != 0 {
        return None;
    }
    let mut node = txid.to_byte_array();
    let mut position_at_level = position;
    for sibling in branch {
        let mut pair = [0u8; INNER_NODE_BYTES];
        let is_left_child = position_at_level & 1 == 0;
        if is_left_child {
            pair[..HASH_BYTES].copy_from_slice(&node);
            pair[HASH_BYTES..].copy_from_slice(sibling);
        } else {
            pair[..HASH_BYTES].copy_from_slice(sibling);
            pair[HASH_BYTES..].copy_from_slice(&node);
        }
        node = sha256d::Hash::hash(&pair).to_byte_array();
        position_at_level >>= 1;
    }
    Some(TxMerkleNode::from_byte_array(node))
}

/// Whether `txid` is in the block whose header has `merkle_root`.
///
/// A proof alone cannot tell a transaction from an inner node of the tree when the "transaction"
/// is 64 bytes long (the concatenation of two child hashes): callers refuse transactions whose
/// serialization without witness is 64 bytes ([`is_64_byte_transaction`]).
#[must_use]
pub fn proves_inclusion(txid: &Txid, position: u64, branch: &[[u8; 32]], merkle_root: &TxMerkleNode) -> bool {
    root_from_branch(txid, position, branch).is_some_and(|root| root == *merkle_root)
}

/// Whether `tx`, serialized without its witness, is 64 bytes: such a transaction could pose as an
/// inner node of a Merkle tree, so a Merkle proof cannot vouch for it.
#[must_use]
pub fn is_64_byte_transaction(transaction: &bitcoin::Transaction) -> bool {
    transaction.base_size() == INNER_NODE_BYTES
}

/// The Merkle branch of a server's answer (its `merkle` member: hashes in hex, in display order), in
/// internal byte order; `what` names the answer in the errors. Every entry must be a hash.
///
/// # Errors
///
/// When the answer has no `merkle` list, or an entry of it is not a hash in hex.
pub fn branch_of_answer(answer: &Value, what: &str) -> Result<Vec<[u8; 32]>, String> {
    let entries = answer.get("merkle").and_then(Value::as_array).ok_or_else(|| format!("{what}: no merkle"))?;
    let mut branch = Vec::with_capacity(entries.len().min(MAX_BRANCH + 1));
    for entry in entries {
        let hex = entry.as_str().ok_or_else(|| format!("{what}: bad hash"))?;
        let mut hash = <[u8; HASH_BYTES]>::from_hex(hex).map_err(|_| format!("{what}: bad hash"))?;
        // The hex is in display order, the reverse of the bytes hashed.
        hash.reverse();
        branch.push(hash);
    }
    Ok(branch)
}
