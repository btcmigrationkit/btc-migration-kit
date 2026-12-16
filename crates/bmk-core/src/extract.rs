//! Evidence extraction from one confirmed transaction (BIP 362, "Terminology":
//! published keys, revealed scripts and revealed leaves).
//!
//! Extraction never executes scripts and never checks signatures. The caller
//! gives only transactions confirmed in the best chain, with the
//! `scriptPubKey` of every output they spend. Conventions where BIP 362 leaves
//! a choice open follow its reference implementation:
//!
//! * valid SEC keys count in output pushes, `scriptSig` pushes, whole witness
//!   elements, and pushes of revealed scripts and leaves;
//! * valid P2TR output keys and control block internal keys count as x-only
//!   keys, and so does every 32-byte push of a revealed leaf and every 32-byte
//!   witness argument of a P2TR or P2MR script-path spend;
//! * a 32-byte item anywhere else (a P2WPKH witness, a `scriptSig` push, a
//!   non-P2TR output) is not read as a key.

use std::collections::BTreeSet;

use bitcoin::{Script, Transaction};

use crate::hashes::{hash160, sha256};
use crate::keys::{key_x, sec_key_x, xonly_key_x, KeyForms, XCoord};
use crate::leaf::{RevealedLeaf, MAX_PATH_LEN};
use crate::script::{decode, pushed_item, pushes, recognize, ScriptType};

/// First byte of an annex, the last witness item set aside when there are at least two (BIP 341).
const ANNEX_TAG: u8 = 0x50;
/// A P2TR control block: one byte (leaf version and parity), the 32-byte internal key, then the path.
const TAPROOT_CONTROL_BASE_LEN: usize = 33;
/// A P2MR control block: one byte (leaf version, lowest bit set), then the path (BIP 360).
const P2MR_CONTROL_BASE_LEN: usize = 1;
/// The bytes of one Merkle path step.
const PATH_STEP_LEN: usize = 32;
/// The leaf version is the first control byte with its lowest bit cleared (BIP 341, BIP 360).
const LEAF_VERSION_MASK: u8 = 0xfe;
/// The lowest bit of the first control byte, which BIP 360 requires set.
const P2MR_CONTROL_MARKER: u8 = 0x01;

/// Evidence one confirmed transaction contributes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Extracted {
    /// x-coordinates of keys published directly (outputs, `scriptSig`, witness),
    /// not counting the keys inside revealed scripts and leaves.
    pub direct_keys: BTreeSet<XCoord>,
    /// Revealed redeem scripts and witness scripts.
    pub revealed_scripts: BTreeSet<Vec<u8>>,
    /// Revealed leaves, in input order.
    pub revealed_leaves: Vec<RevealedLeaf>,
}

impl Extracted {
    /// Every published x-coordinate: direct keys, plus the keys inside revealed
    /// scripts and revealed leaves.
    #[must_use]
    pub fn all_published_keys(&self) -> BTreeSet<XCoord> {
        let mut keys = self.direct_keys.clone();
        for script in &self.revealed_scripts {
            keys.extend(keys_in_revealed_script(script));
        }
        for leaf in &self.revealed_leaves {
            keys.extend(keys_in_revealed_leaf(leaf));
        }
        keys
    }
}

/// Why a transaction cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractError {
    /// The number of prevout scripts differs from the number of inputs.
    PrevoutCount {
        /// Inputs in the transaction.
        inputs: usize,
        /// Prevout scripts given.
        prevouts: usize,
    },
    /// A non-coinbase input has no prevout script.
    MissingPrevout(usize),
}

impl core::fmt::Display for ExtractError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ExtractError::PrevoutCount { inputs, prevouts } => {
                write!(formatter, "{prevouts} prevout scripts given for {inputs} inputs")
            }
            ExtractError::MissingPrevout(input) => {
                write!(formatter, "input {input} spends an output whose script is not given")
            }
        }
    }
}

impl std::error::Error for ExtractError {}

/// Keys a revealed redeem script or witness script publishes: the script
/// itself if it is an SEC key, and every SEC key it pushes.
pub fn keys_in_revealed_script(script: &[u8]) -> Vec<XCoord> {
    let mut keys = Vec::new();
    keys.extend(sec_key_x(script));
    keys.extend(pushes(script).filter_map(sec_key_x));
    keys
}

/// Keys a revealed leaf publishes: the leaf script itself if it is an SEC key,
/// and every SEC or x-only key it pushes.
#[must_use]
pub fn keys_in_revealed_leaf(leaf: &RevealedLeaf) -> Vec<XCoord> {
    let mut keys = Vec::new();
    keys.extend(sec_key_x(leaf.script()));
    keys.extend(pushes(leaf.script()).filter_map(|pushed| key_x(pushed, KeyForms::SecOrXOnly)));
    keys
}

/// The redeem script (and, for P2SH-P2WSH, the witness script) an input
/// spending a P2SH output with `script_hash` reveals.
///
/// Among the pushed items of the `scriptSig`, the last whose `HASH160` equals
/// the script hash is the revealed redeem script. When it is `0x0020` followed
/// by a 32-byte program, the last witness item is the revealed witness script
/// if its `SHA256` equals that program.
pub fn revealed_by_p2sh_spend(script_hash: &[u8; 20], script_sig: &[u8], witness: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut revealed = Vec::new();
    let decoded = decode(script_sig);
    // The last pushed item that hashes to the script hash.
    let redeem = decoded.instructions.iter().rev().filter_map(pushed_item).find(|item| hash160(item) == *script_hash);
    if let Some(redeem) = redeem {
        // A P2SH-P2WSH redeem script `0x0020 || program` points at the witness script.
        let nested_program =
            if let ScriptType::P2wsh { script_sha256 } = recognize(&redeem) { Some(script_sha256) } else { None };
        revealed.push(redeem);
        if let Some(program) = nested_program {
            revealed.extend(revealed_by_p2wsh_spend(&program, witness));
        }
    }
    revealed
}

/// The witness script an input spending a P2WSH output with `program` reveals:
/// the last witness item, if its `SHA256` equals the program.
#[must_use]
pub fn revealed_by_p2wsh_spend(program: &[u8; 32], witness: &[&[u8]]) -> Option<Vec<u8>> {
    witness.last().filter(|item| sha256(item) == *program).map(|item| item.to_vec())
}

/// Which kind of script-path spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptPath {
    /// BIP 341 (control block `33 + 32m` bytes).
    Taproot,
    /// BIP 360 (control block `1 + 32m` bytes, lowest bit of the first byte set).
    MerkleRoot,
}

/// What a script-path spend reveals.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScriptPathReveal {
    /// The revealed leaf.
    pub leaf: RevealedLeaf,
    /// The control block internal key, for P2TR, if it is a valid x-only key.
    pub internal_key: Option<XCoord>,
    /// Valid x-only keys among the 32-byte witness arguments.
    pub argument_keys: Vec<XCoord>,
}

/// The leaf a P2TR or P2MR script-path spend reveals, following BIP 362: an
/// annex (last item starting with `0x50`, when there are at least two items)
/// is set aside; with fewer than two items left nothing is revealed; else the
/// second-to-last item is the leaf script and the last the control block,
/// which must meet the length (and for P2MR first-byte) rule.
#[must_use]
pub fn revealed_by_script_path(kind: ScriptPath, witness: &[&[u8]]) -> Option<ScriptPathReveal> {
    let has_annex = witness.len() >= 2 && witness.last().and_then(|item| item.first()) == Some(&ANNEX_TAG);
    let stack = if has_annex { &witness[..witness.len() - 1] } else { witness };
    let [arguments @ .., script, control] = stack else {
        return None;
    };
    let base_len = match kind {
        ScriptPath::Taproot => TAPROOT_CONTROL_BASE_LEN,
        ScriptPath::MerkleRoot => P2MR_CONTROL_BASE_LEN,
    };
    let path_bytes = control.get(base_len..)?;
    if !path_bytes.len().is_multiple_of(PATH_STEP_LEN) || path_bytes.len() / PATH_STEP_LEN > MAX_PATH_LEN {
        return None;
    }
    // At least `base_len` (one or more) bytes: the first exists.
    let first_control_byte = control[0];
    if kind == ScriptPath::MerkleRoot && first_control_byte & P2MR_CONTROL_MARKER == 0 {
        return None;
    }
    let internal_key = match kind {
        ScriptPath::Taproot => xonly_key_x(&control[1..TAPROOT_CONTROL_BASE_LEN]),
        ScriptPath::MerkleRoot => None,
    };
    let mut path = Vec::with_capacity(path_bytes.len() / PATH_STEP_LEN);
    for step in path_bytes.chunks_exact(PATH_STEP_LEN) {
        let mut hash = [0u8; PATH_STEP_LEN];
        hash.copy_from_slice(step);
        path.push(hash);
    }
    // The version is even (masked) and the path at most MAX_PATH_LEN hashes (checked above), so the
    // leaf is always built; were it not, nothing would be revealed.
    let leaf = RevealedLeaf::new(first_control_byte & LEAF_VERSION_MASK, script.to_vec(), path).ok()?;
    let argument_keys = arguments.iter().filter_map(|argument| xonly_key_x(argument)).collect();
    Some(ScriptPathReveal { leaf, internal_key, argument_keys })
}

/// The keys the `scriptPubKey` of an output shows: its pushes that are valid
/// SEC keys (P2PK, bare multisig, a key pushed anywhere else in it) and, for
/// P2TR, its output key. Read for the outputs of a listed transaction, and for
/// the unspent outputs of a facts document whose transaction is not listed.
pub(crate) fn output_script_keys(script_pubkey: &[u8]) -> Vec<XCoord> {
    let mut keys: Vec<XCoord> = pushes(script_pubkey).filter_map(sec_key_x).collect();
    if let ScriptType::P2tr { output_key } = recognize(script_pubkey) {
        keys.extend(xonly_key_x(&output_key));
    }
    keys
}

/// Extracts the published keys, revealed scripts and revealed leaves of one
/// confirmed transaction. `prevout_scripts[i]` is the `scriptPubKey` spent by
/// input `i`; it may be `None` only for a coinbase input.
///
/// # Errors
///
/// [`ExtractError`] when the number of prevout scripts is not the number of inputs, or when a
/// non-coinbase input has none.
pub fn extract(tx: &Transaction, prevout_scripts: &[Option<&Script>]) -> Result<Extracted, ExtractError> {
    if prevout_scripts.len() != tx.input.len() {
        return Err(ExtractError::PrevoutCount { inputs: tx.input.len(), prevouts: prevout_scripts.len() });
    }
    let mut extracted = Extracted::default();
    for output in &tx.output {
        extracted.direct_keys.extend(output_script_keys(output.script_pubkey.as_bytes()));
    }
    for (input_index, (input, prevout)) in tx.input.iter().zip(prevout_scripts).enumerate() {
        let script_sig = input.script_sig.as_bytes();
        extracted.direct_keys.extend(pushes(script_sig).filter_map(sec_key_x));
        let witness: Vec<&[u8]> = input.witness.iter().collect();
        extracted.direct_keys.extend(witness.iter().filter_map(|element| sec_key_x(element)));
        if input.previous_output.is_null() {
            continue;
        }
        let prevout = prevout.ok_or(ExtractError::MissingPrevout(input_index))?;
        match recognize(prevout.as_bytes()) {
            ScriptType::P2sh { script_hash } => {
                extracted.revealed_scripts.extend(revealed_by_p2sh_spend(&script_hash, script_sig, &witness));
            }
            ScriptType::P2wsh { script_sha256 } => {
                extracted.revealed_scripts.extend(revealed_by_p2wsh_spend(&script_sha256, &witness));
            }
            ScriptType::P2tr { .. } => {
                if let Some(reveal) = revealed_by_script_path(ScriptPath::Taproot, &witness) {
                    extracted.direct_keys.extend(reveal.internal_key);
                    extracted.direct_keys.extend(reveal.argument_keys);
                    extracted.revealed_leaves.push(reveal.leaf);
                }
            }
            ScriptType::P2mr { .. } => {
                if let Some(reveal) = revealed_by_script_path(ScriptPath::MerkleRoot, &witness) {
                    extracted.direct_keys.extend(reveal.argument_keys);
                    extracted.revealed_leaves.push(reveal.leaf);
                }
            }
            // Spending these reveals no script and no leaf; their keys are read above.
            ScriptType::P2pk { .. }
            | ScriptType::P2ms { .. }
            | ScriptType::P2pkh { .. }
            | ScriptType::P2wpkh { .. }
            | ScriptType::WitnessUnknown { .. }
            | ScriptType::NonStandard => {}
        }
    }
    Ok(extracted)
}
