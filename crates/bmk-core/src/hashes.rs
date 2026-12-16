//! The hash functions the derived condition of BIP 362 compares against.

use bitcoin::hashes::{hash160, sha256, Hash, HashEngine};

/// `OP_0`, the witness version 0 opcode that starts a P2SH-wrapped witness program.
const OP_0: u8 = 0x00;
/// The push of a 20-byte witness program (P2WPKH).
const PUSH_20: u8 = 0x14;
/// The push of a 32-byte witness program (P2WSH).
const PUSH_32: u8 = 0x20;
/// `CompactSize` markers of a 2-, 4- and 8-byte value; a value below the first is its own byte.
const COMPACT_SIZE_U16: u8 = 0xfd;
const COMPACT_SIZE_U32: u8 = 0xfe;
const COMPACT_SIZE_U64: u8 = 0xff;

/// `HASH160(data)`: RIPEMD-160 of SHA-256, as committed to by P2PKH, P2WPKH and P2SH.
#[must_use]
pub fn hash160(data: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(data).to_byte_array()
}

/// `SHA256(data)`, as committed to by P2WSH.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

/// BIP 340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || data)`.
#[must_use]
pub fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag).to_byte_array();
    let mut engine = sha256::Hash::engine();
    engine.input(&tag_hash);
    engine.input(&tag_hash);
    engine.input(data);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Script hash of the P2SH-P2WPKH redeem script `0x0014 || key_hash`.
#[must_use]
pub fn p2sh_p2wpkh_hash(key_hash: &[u8; 20]) -> [u8; 20] {
    let mut redeem = [0u8; 22];
    redeem[0] = OP_0;
    redeem[1] = PUSH_20;
    redeem[2..].copy_from_slice(key_hash);
    hash160(&redeem)
}

/// Script hash of the P2SH-P2WSH redeem script `0x0020 || SHA256(script)`.
#[must_use]
pub fn p2sh_p2wsh_hash(script: &[u8]) -> [u8; 20] {
    let mut redeem = [0u8; 34];
    redeem[0] = OP_0;
    redeem[1] = PUSH_32;
    redeem[2..].copy_from_slice(&sha256(script));
    hash160(&redeem)
}

/// Bitcoin `CompactSize` encoding of `n`.
#[must_use]
pub fn compact_size(n: u64) -> Vec<u8> {
    if let Ok(byte) = u8::try_from(n) {
        if byte < COMPACT_SIZE_U16 {
            return vec![byte];
        }
    }
    if let Ok(value) = u16::try_from(n) {
        return [&[COMPACT_SIZE_U16][..], &value.to_le_bytes()].concat();
    }
    if let Ok(value) = u32::try_from(n) {
        return [&[COMPACT_SIZE_U32][..], &value.to_le_bytes()].concat();
    }
    [&[COMPACT_SIZE_U64][..], &n.to_le_bytes()].concat()
}
