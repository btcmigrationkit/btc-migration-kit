//! The wallet's scripts, derived with the kit's own `Deriver` and the scan's own
//! derivation rule ([`bmk_scan::derivation_reach`]: the gap limit, then room for
//! a migration plan's new addresses), so that the facts a source writes cover
//! exactly the scripts the scan will look up. The source answers "used? holding
//! unspent outputs?" for a batch of scripts at a time.

use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_PUSHBYTES_32, OP_PUSHNUM_1};
use bitcoin::{PubkeyHash, ScriptBuf, ScriptHash, WPubkeyHash, WScriptHash};
use bmk_core::hashes::{hash160, p2sh_p2wpkh_hash, p2sh_p2wsh_hash, sha256};
use bmk_core::keys::{six_encodings, XCoord};
use bmk_inputs::descriptors::{Deriver, ParsedDescriptor, SingleDescriptor, SingleForm};
use bmk_scan::{derivation_reach, ScriptUse, MAX_DERIVATION_INDEX};
use miniscript::descriptor::DescriptorType;

pub struct WalletScript {
    pub script: ScriptBuf,
    /// x-coordinates of the keys the script uses.
    pub keys: Vec<XCoord>,
    /// The redeem or witness script of a script-hash output.
    pub inner: Option<ScriptBuf>,
    /// For a ranged descriptor: its position among the wallet's single descriptors, and the index.
    pub chain: Option<(usize, u32)>,
}

/// Bytes of a compressed SEC public key: the encodings that segregated witness accepts.
const COMPRESSED_KEY_BYTES: usize = 33;

fn derive_one(deriver: &Deriver, single: &SingleDescriptor, index: u32) -> Result<WalletScript, String> {
    let derived_script = deriver.derive(single, index, "descriptor").map_err(|error| error.to_string())?;
    let inner = inner_script(deriver, single, index)?;
    Ok(WalletScript { script: derived_script.script_pubkey, keys: derived_script.keys, inner, chain: None })
}

/// The redeem or witness script of the output `single` derives at `index`, when it is a
/// script-hash output.
fn inner_script(deriver: &Deriver, single: &SingleDescriptor, index: u32) -> Result<Option<ScriptBuf>, String> {
    let SingleForm::Miniscript(descriptor) = &single.form else {
        return Ok(None);
    };
    let derived_descriptor = descriptor.derived_descriptor(deriver.secp(), index).map_err(|error| error.to_string())?;
    let is_script_hash = matches!(
        derived_descriptor.desc_type(),
        DescriptorType::Sh
            | DescriptorType::Wsh
            | DescriptorType::ShWsh
            | DescriptorType::ShSortedMulti
            | DescriptorType::WshSortedMulti
            | DescriptorType::ShWshSortedMulti
    );
    if !is_script_hash {
        return Ok(None);
    }
    Ok(derived_descriptor.explicit_script().ok())
}

/// The source's answer for a batch of scripts, one per script: whether it was used, and whether it
/// holds unspent outputs.
pub type UsedScripts<'a> = dyn FnMut(&[ScriptBuf]) -> Result<Vec<ScriptUse>, String> + 'a;

/// Derives every script of the descriptors, by the scan's rule ([`bmk_scan::derivation_reach`]): a
/// ranged descriptor until `gap_limit` consecutive scripts after the last used one are unused, then
/// every ranged descriptor at least up to the wallet's highest used index, plus one, plus one per
/// script holding unspent outputs (the room a migration plan needs for its new addresses). The
/// scripts come out descriptor by descriptor, in index order.
///
/// # Errors
///
/// When a script cannot be derived, or the source cannot say whether one is used or answers for
/// fewer scripts than asked.
pub fn derive_wallet(
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    used: &mut UsedScripts<'_>,
) -> Result<Vec<WalletScript>, String> {
    let deriver = Deriver::default();
    let single_descriptors: Vec<&SingleDescriptor> =
        parsed.iter().flat_map(|descriptor| descriptor.singles.iter()).collect();
    let ranged: Vec<bool> = single_descriptors.iter().map(|single_descriptor| single_descriptor.ranged).collect();
    let mut scripts_by_descriptor: Vec<Vec<WalletScript>> =
        single_descriptors.iter().map(|_| Vec::<WalletScript>::new()).collect();
    derivation_reach(&ranged, gap_limit, MAX_DERIVATION_INDEX, &mut |descriptor_index, start, end| {
        let single_descriptor = single_descriptors[descriptor_index];
        let mut batch: Vec<WalletScript> = Vec::new();
        for index in start..end {
            let mut wallet_script = derive_one(&deriver, single_descriptor, index)?;
            wallet_script.chain = single_descriptor.ranged.then_some((descriptor_index, index));
            batch.push(wallet_script);
        }
        let scripts: Vec<ScriptBuf> = batch.iter().map(|wallet_script| wallet_script.script.clone()).collect();
        let script_uses = used(&scripts)?;
        if script_uses.len() != scripts.len() {
            return Err("the source's answer misses a script".to_string());
        }
        scripts_by_descriptor[descriptor_index].extend(batch);
        Ok(script_uses)
    })
    .map_err(|refusal| refusal.to_string())?;
    Ok(scripts_by_descriptor.into_iter().flatten().collect())
}

/// `OP_DUP OP_HASH160 <key hash> OP_EQUALVERIFY OP_CHECKSIG`.
fn p2pkh(key_hash: &[u8; 20]) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(*key_hash))
}

/// `OP_0 <key hash>` (BIP 141).
fn p2wpkh(key_hash: &[u8; 20]) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(*key_hash))
}

/// `OP_HASH160 <script hash> OP_EQUAL` (BIP 16).
fn p2sh(script_hash: &[u8; 20]) -> ScriptBuf {
    ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(*script_hash))
}

/// `OP_0 <script SHA-256>` (BIP 141).
fn p2wsh(script_sha256: &[u8; 32]) -> ScriptBuf {
    ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array(*script_sha256))
}

/// `<key> OP_CHECKSIG`, the key pushed as it is encoded; `None` for an encoding longer than one
/// direct push holds (an SEC encoding is 33 or 65 bytes, never that).
fn p2pk(encoding: &[u8]) -> Option<ScriptBuf> {
    let push_length = u8::try_from(encoding.len()).ok()?;
    let mut script = vec![push_length];
    script.extend_from_slice(encoding);
    script.push(OP_CHECKSIG.to_u8());
    Some(ScriptBuf::from_bytes(script))
}

/// `OP_1 <output key>` (BIP 341).
fn p2tr(output_key: &XCoord) -> ScriptBuf {
    let mut script = vec![OP_PUSHNUM_1.to_u8(), OP_PUSHBYTES_32.to_u8()];
    script.extend_from_slice(output_key);
    ScriptBuf::from_bytes(script)
}

/// The scripts in which the key `x` would be published or committed to by
/// hash, other than through a revealed script: P2PK and P2PKH under each of the
/// six SEC encodings, P2WPKH and P2SH-P2WPKH under the two compressed ones,
/// and a P2TR output whose output key is `x` itself.
#[must_use]
pub fn key_neighbours(x: &XCoord) -> Vec<ScriptBuf> {
    let mut neighbours = Vec::new();
    if let Some(encodings) = six_encodings(x) {
        for (_, encoding) in &encodings {
            let key_hash = hash160(encoding);
            neighbours.push(p2pkh(&key_hash));
            neighbours.extend(p2pk(encoding));
            if encoding.len() == COMPRESSED_KEY_BYTES {
                neighbours.push(p2wpkh(&key_hash));
                neighbours.push(p2sh(&p2sh_p2wpkh_hash(&key_hash)));
            }
        }
    }
    neighbours.push(p2tr(x));
    neighbours
}

/// The other outputs that commit to the same key hash or script hash as `script`, for a script
/// whose keys and inner script the kit does not know (a `raw()` or `addr()` descriptor, an address
/// list; BMK-PQX-03): a P2PKH or P2WPKH output gives the key hash its two others share (P2PKH,
/// P2WPKH, P2SH-P2WPKH of the same compressed key), a P2WSH output its P2SH-P2WSH wrapper. A key
/// published through any of them shows the key of `script` too. None for another type (a P2SH
/// output's hash hides whether it wraps a key or a script; P2PK and P2TR show their key already).
#[must_use]
pub fn hash_neighbours(script: &ScriptBuf) -> Vec<ScriptBuf> {
    let neighbours = match bmk_core::recognize(script.as_bytes()) {
        bmk_core::ScriptType::P2pkh { key_hash } | bmk_core::ScriptType::P2wpkh { key_hash } => {
            vec![p2pkh(&key_hash), p2wpkh(&key_hash), p2sh(&p2sh_p2wpkh_hash(&key_hash))]
        }
        bmk_core::ScriptType::P2wsh { script_sha256 } => vec![p2sh(&p2sh_p2wsh_program_hash(&script_sha256))],
        _ => Vec::new(),
    };
    neighbours.into_iter().filter(|neighbour| neighbour != script).collect()
}

/// The P2SH hash of the P2SH-P2WSH wrapper of a witness script of SHA-256 `script_sha256`: the
/// HASH160 of its witness program, `OP_0 <script_sha256>`.
fn p2sh_p2wsh_program_hash(script_sha256: &[u8; 32]) -> [u8; 20] {
    let witness_program = p2wsh(script_sha256);
    hash160(witness_program.as_bytes())
}

/// The three outputs that commit to `script`: P2SH, P2WSH and P2SH-P2WSH.
#[must_use]
pub fn script_neighbours(script: &ScriptBuf) -> Vec<ScriptBuf> {
    let bytes = script.as_bytes();
    vec![p2sh(&hash160(bytes)), p2wsh(&sha256(bytes)), p2sh(&p2sh_p2wsh_hash(bytes))]
}
