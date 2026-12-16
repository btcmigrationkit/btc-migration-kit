//! Script decoding and output type recognition (BIP 362, "Classification by
//! Output Type").
//!
//! Conventions where BIP 362 leaves a choice open follow its reference
//! implementation, so that both give the same level for the same bytes:
//!
//! * script decoding stops at the first incomplete push;
//! * a P2PK output is one push of 33 or 65 bytes followed by `OP_CHECKSIG`,
//!   with no other byte, whatever the push opcode;
//! * a bare multisig output is a small integer `m`, exactly `n` pushes of 33 or
//!   65 bytes, a small integer `n` and `OP_CHECKMULTISIG`, with `m <= n <= 16`;
//! * a witness program is a version opcode (`OP_0`, `OP_1` to `OP_16`) followed
//!   by one direct push of 2 to 40 bytes that ends the script (BIP 141);
//! * any script that starts with `OP_RETURN`, or that matches no form above, is
//!   not recognized.

use serde::{Deserialize, Serialize};

const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1NEGATE: u8 = 0x4f;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_RETURN: u8 = 0x6a;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;
/// The direct push of 20 bytes, as in the P2PKH and P2SH templates.
const PUSH_20: u8 = 0x14;
/// Lengths of a pushed SEC public key: compressed, uncompressed or hybrid.
const COMPRESSED_KEY_LEN: usize = 33;
const UNCOMPRESSED_KEY_LEN: usize = 65;
/// A witness program is 2 to 40 bytes (BIP 141), so its script is 4 to 42 bytes.
const MIN_WITNESS_SCRIPT_LEN: usize = 4;
const MAX_WITNESS_SCRIPT_LEN: usize = 42;
/// Template lengths: P2PKH (`OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG`) and P2SH
/// (`OP_HASH160 <20> OP_EQUAL`).
const P2PKH_LEN: usize = 25;
const P2SH_LEN: usize = 23;

/// Whether `data` has the length of a pushed SEC public key.
fn is_key_push(data: &[u8]) -> bool {
    matches!(data.len(), COMPRESSED_KEY_LEN | UNCOMPRESSED_KEY_LEN)
}

/// One decoded script instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instruction<'a> {
    /// The opcode byte (for a push, the push opcode itself).
    pub opcode: u8,
    /// The pushed bytes, for push opcodes (`0x00` to `0x4e`).
    pub data: Option<&'a [u8]>,
}

/// The result of decoding a script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded<'a> {
    /// The instructions decoded before the end of the script or the first incomplete push.
    pub instructions: Vec<Instruction<'a>>,
    /// Whether every byte of the script was decoded.
    pub complete: bool,
}

/// The width of the length that follows a `OP_PUSHDATA` opcode, or `None` for a direct push.
fn pushdata_length_width(opcode: u8) -> Option<usize> {
    match opcode {
        OP_PUSHDATA1 => Some(1),
        OP_PUSHDATA2 => Some(2),
        OP_PUSHDATA4 => Some(4),
        _ => None,
    }
}

/// Decodes `script` into instructions, stopping at the first incomplete push.
#[must_use]
pub fn decode(script: &[u8]) -> Decoded<'_> {
    let incomplete = |instructions| Decoded { instructions, complete: false };
    let mut instructions = Vec::new();
    let mut rest = script;
    while let Some((&opcode, after_opcode)) = rest.split_first() {
        rest = after_opcode;
        if opcode > OP_PUSHDATA4 {
            instructions.push(Instruction { opcode, data: None });
            continue;
        }
        let size = match pushdata_length_width(opcode) {
            None => usize::from(opcode),
            Some(width) => {
                let Some((length_bytes, after_length)) = rest.split_at_checked(width) else {
                    return incomplete(instructions);
                };
                rest = after_length;
                let mut little_endian = [0u8; 8];
                little_endian[..width].copy_from_slice(length_bytes);
                // A length that does not fit memory cannot fit the script either.
                usize::try_from(u64::from_le_bytes(little_endian)).unwrap_or(usize::MAX)
            }
        };
        let Some((data, after_data)) = rest.split_at_checked(size) else {
            return incomplete(instructions);
        };
        instructions.push(Instruction { opcode, data: Some(data) });
        rest = after_data;
    }
    Decoded { instructions, complete: true }
}

/// The data pushes of `script`, up to the first incomplete push.
pub fn pushes(script: &[u8]) -> impl Iterator<Item = &[u8]> {
    decode(script).instructions.into_iter().filter_map(|instruction| instruction.data)
}

/// The value of a small-integer opcode (`OP_0` is 0, `OP_1` to `OP_16` are 1 to 16).
#[must_use]
pub fn small_int(opcode: u8) -> Option<u8> {
    match opcode {
        OP_0 => Some(0),
        OP_1..=OP_16 => Some(opcode - OP_1 + 1),
        _ => None,
    }
}

/// The item a `scriptSig` instruction contributes to the P2SH redeem script
/// search of BIP 362: data pushes, `OP_0` (empty), `OP_1NEGATE` (`0x81`) and
/// `OP_1` to `OP_16` (`0x01` to `0x10`). Other opcodes contribute nothing.
#[must_use]
pub fn pushed_item(instruction: &Instruction<'_>) -> Option<Vec<u8>> {
    match (instruction.data, instruction.opcode) {
        (Some(data), _) => Some(data.to_vec()),
        (None, OP_1NEGATE) => Some(vec![0x81]),
        (None, op @ OP_1..=OP_16) => Some(vec![op - OP_1 + 1]),
        _ => None,
    }
}

/// The output types BIP 362 classifies, and the commitment each carries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ScriptType {
    /// Pay to public key: one key, in full.
    P2pk {
        /// The pushed key bytes (33 or 65, valid or not).
        key: Vec<u8>,
    },
    /// Bare multisig: `n` keys, in full.
    P2ms {
        /// Signatures required.
        required: u8,
        /// The pushed key bytes (33 or 65 each, valid or not).
        keys: Vec<Vec<u8>>,
    },
    /// Pay to public key hash.
    P2pkh {
        /// `HASH160` of the key.
        key_hash: [u8; 20],
    },
    /// Pay to script hash.
    P2sh {
        /// `HASH160` of the redeem script.
        script_hash: [u8; 20],
    },
    /// Witness version 0, 20-byte program.
    P2wpkh {
        /// `HASH160` of the key.
        key_hash: [u8; 20],
    },
    /// Witness version 0, 32-byte program.
    P2wsh {
        /// `SHA256` of the witness script.
        script_sha256: [u8; 32],
    },
    /// Witness version 1, 32-byte program.
    P2tr {
        /// The x-only output key (valid or not).
        output_key: [u8; 32],
    },
    /// Witness version 2, 32-byte program (BIP 360), recognized whether or not
    /// BIP 360 is active (BIP 362, "Limitations").
    P2mr {
        /// The script tree Merkle root.
        merkle_root: [u8; 32],
    },
    /// Any other witness version or program length.
    WitnessUnknown {
        /// Witness version (0 to 16).
        version: u8,
        /// Program length in bytes.
        program_len: usize,
    },
    /// Non-standard, unparsable or `OP_RETURN` script.
    NonStandard,
}

impl ScriptType {
    /// Short name used in reports: the name of its [`ScriptTypeName`], so that the two never differ.
    #[must_use]
    pub fn name(&self) -> &'static str {
        ScriptTypeName::from(self).as_str()
    }

    /// Whether the level of this type depends on which transactions have been
    /// confirmed (P2PKH, P2WPKH, P2SH, P2WSH and P2MR).
    #[must_use]
    pub fn is_hash_committed(&self) -> bool {
        matches!(
            self,
            ScriptType::P2pkh { .. }
                | ScriptType::P2sh { .. }
                | ScriptType::P2wpkh { .. }
                | ScriptType::P2wsh { .. }
                | ScriptType::P2mr { .. }
        )
    }
}

/// Names of the script types, as they appear in reports. They are written by [`ScriptTypeName::as_str`]
/// alone, which serialization and [`ScriptType::name`] both read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScriptTypeName {
    /// Pay to public key.
    P2pk,
    /// Bare multisig.
    P2ms,
    /// Pay to public key hash.
    P2pkh,
    /// Pay to script hash.
    P2sh,
    /// Witness v0 key hash.
    P2wpkh,
    /// Witness v0 script hash.
    P2wsh,
    /// Taproot.
    P2tr,
    /// Pay to Merkle root (BIP 360).
    P2mr,
    /// Other witness versions or program lengths.
    WitnessUnknown,
    /// Non-standard scripts.
    Nonstandard,
}

impl ScriptTypeName {
    /// Every script type name, in declaration order.
    pub const ALL: [ScriptTypeName; 10] = [
        ScriptTypeName::P2pk,
        ScriptTypeName::P2ms,
        ScriptTypeName::P2pkh,
        ScriptTypeName::P2sh,
        ScriptTypeName::P2wpkh,
        ScriptTypeName::P2wsh,
        ScriptTypeName::P2tr,
        ScriptTypeName::P2mr,
        ScriptTypeName::WitnessUnknown,
        ScriptTypeName::Nonstandard,
    ];

    /// The name as reports write it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ScriptTypeName::P2pk => "p2pk",
            ScriptTypeName::P2ms => "p2ms",
            ScriptTypeName::P2pkh => "p2pkh",
            ScriptTypeName::P2sh => "p2sh",
            ScriptTypeName::P2wpkh => "p2wpkh",
            ScriptTypeName::P2wsh => "p2wsh",
            ScriptTypeName::P2tr => "p2tr",
            ScriptTypeName::P2mr => "p2mr",
            ScriptTypeName::WitnessUnknown => "witness_unknown",
            ScriptTypeName::Nonstandard => "nonstandard",
        }
    }
}

impl Serialize for ScriptTypeName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ScriptTypeName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        ScriptTypeName::ALL
            .into_iter()
            .find(|script_type| script_type.as_str() == name)
            .ok_or_else(|| serde::de::Error::custom("not a script type name"))
    }
}

impl From<&ScriptType> for ScriptTypeName {
    fn from(script_type: &ScriptType) -> Self {
        match script_type {
            ScriptType::P2pk { .. } => ScriptTypeName::P2pk,
            ScriptType::P2ms { .. } => ScriptTypeName::P2ms,
            ScriptType::P2pkh { .. } => ScriptTypeName::P2pkh,
            ScriptType::P2sh { .. } => ScriptTypeName::P2sh,
            ScriptType::P2wpkh { .. } => ScriptTypeName::P2wpkh,
            ScriptType::P2wsh { .. } => ScriptTypeName::P2wsh,
            ScriptType::P2tr { .. } => ScriptTypeName::P2tr,
            ScriptType::P2mr { .. } => ScriptTypeName::P2mr,
            ScriptType::WitnessUnknown { .. } => ScriptTypeName::WitnessUnknown,
            ScriptType::NonStandard => ScriptTypeName::Nonstandard,
        }
    }
}

/// The witness version and program of `script`, if it is a witness program.
#[must_use]
pub fn witness_program(script: &[u8]) -> Option<(u8, &[u8])> {
    if !(MIN_WITNESS_SCRIPT_LEN..=MAX_WITNESS_SCRIPT_LEN).contains(&script.len()) {
        return None;
    }
    let [version_opcode, push_opcode, program @ ..] = script else {
        return None;
    };
    let version = small_int(*version_opcode)?;
    if usize::from(*push_opcode) != program.len() {
        return None;
    }
    Some((version, program))
}

/// The commitment of a template, whose length the caller has checked.
fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut commitment = [0u8; N];
    commitment.copy_from_slice(bytes);
    commitment
}

/// The key hash of a P2PKH script: `OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG`.
fn p2pkh_key_hash(script: &[u8]) -> Option<[u8; 20]> {
    let [OP_DUP, OP_HASH160, PUSH_20, key_hash @ .., OP_EQUALVERIFY, OP_CHECKSIG] = script else {
        return None;
    };
    (script.len() == P2PKH_LEN).then(|| array(key_hash))
}

/// The script hash of a P2SH script: `OP_HASH160 <20 bytes> OP_EQUAL`.
fn p2sh_script_hash(script: &[u8]) -> Option<[u8; 20]> {
    let [OP_HASH160, PUSH_20, script_hash @ .., OP_EQUAL] = script else {
        return None;
    };
    (script.len() == P2SH_LEN).then(|| array(script_hash))
}

/// A P2PK script: one key push of 33 or 65 bytes, by any push opcode, then `OP_CHECKSIG`.
fn p2pk_key(instructions: &[Instruction<'_>]) -> Option<Vec<u8>> {
    let [key_push, last] = instructions else {
        return None;
    };
    let key = key_push.data.filter(|data| is_key_push(data))?;
    (last.opcode == OP_CHECKSIG).then(|| key.to_vec())
}

/// A bare multisig script: a small integer `m`, exactly `n` key pushes of 33 or 65 bytes, a small
/// integer `n` and `OP_CHECKMULTISIG`, with `m <= n <= 16`.
fn bare_multisig(instructions: &[Instruction<'_>]) -> Option<ScriptType> {
    let [required_opcode, key_pushes @ .., count_opcode, last] = instructions else {
        return None;
    };
    if last.opcode != OP_CHECKMULTISIG {
        return None;
    }
    let required = small_int(required_opcode.opcode)?;
    let key_count = small_int(count_opcode.opcode)?;
    let mut keys = Vec::with_capacity(key_pushes.len());
    for key_push in key_pushes {
        keys.push(key_push.data.filter(|data| is_key_push(data))?.to_vec());
    }
    let counts_agree = required <= key_count && usize::from(key_count) == keys.len();
    counts_agree.then_some(ScriptType::P2ms { required, keys })
}

/// Recognizes the output type of `script_pubkey`.
#[must_use]
pub fn recognize(script_pubkey: &[u8]) -> ScriptType {
    if script_pubkey.first() == Some(&OP_RETURN) {
        return ScriptType::NonStandard;
    }
    if let Some((version, program)) = witness_program(script_pubkey) {
        return match (version, program.len()) {
            (0, 20) => ScriptType::P2wpkh { key_hash: array(program) },
            (0, 32) => ScriptType::P2wsh { script_sha256: array(program) },
            (1, 32) => ScriptType::P2tr { output_key: array(program) },
            (2, 32) => ScriptType::P2mr { merkle_root: array(program) },
            (version, program_len) => ScriptType::WitnessUnknown { version, program_len },
        };
    }
    if let Some(key_hash) = p2pkh_key_hash(script_pubkey) {
        return ScriptType::P2pkh { key_hash };
    }
    if let Some(script_hash) = p2sh_script_hash(script_pubkey) {
        return ScriptType::P2sh { script_hash };
    }
    let decoded = decode(script_pubkey);
    if !decoded.complete {
        return ScriptType::NonStandard;
    }
    if let Some(key) = p2pk_key(&decoded.instructions) {
        return ScriptType::P2pk { key };
    }
    bare_multisig(&decoded.instructions).unwrap_or(ScriptType::NonStandard)
}
