//! The compact filter a person without a node downloads once (lot K2): every derived commitment
//! that the tables of a chain-wide index hold (see [`crate::tables`]), in a binary fuse filter whose
//! cells carry a fingerprint and the height of a block that published the commitment.
//!
//! A commitment that was added is always found, with its height: the filter has no false negative.
//! Another is reported present with probability 2^-`fp_bits`; its height is then meaningless, and
//! reading that block, which does not publish it, shows the false positive. The checker asks for
//! that one block and never names an address, a script or a hash.
//!
//! The table is the 3-wise binary fuse filter of Graf and Lemire ("Binary Fuse Filters: Fast and
//! Smaller Than Xor Filters", 2022), about 1.125 cells per entry for large sets. Each cell holds
//! `fingerprint | height << fp_bits`, the XOR of a key's three cells giving back its own.
//!
//! A publisher keeps a filter current with updates: a file of the commitments that became held
//! in a range of blocks, anchored on the last block of the file before it ([`FilterSet`]), and lists
//! the files in a manifest it signs ([`crate::manifest`]).
//!
//! A commitment's key is the first 8 bytes, little-endian, of
//! `SHA256(salt (8 bytes, little-endian) || kind (1 byte) || commitment)`. Distinct commitments can
//! share a 64-bit key (about one chance in six among the 2.4 billion of the main network): the
//! builder then takes the next salt, so the keys of one file are always distinct.
//!
//! File layout (little-endian):
//!
//! | Field | Bytes |
//! | --- | --- |
//! | magic `BMKBF\0\x01\0` | 8 |
//! | network name length, then the name (ASCII) | 1 + n |
//! | `fp_bits` (8 or 16), `height_bits` (24) | 1 + 1 |
//! | salt, seed | 8 + 8 |
//! | segment length, segment count length, array length | 4 + 4 + 4 |
//! | entries | 8 |
//! | first and last height of the blocks covered (first is 0 for a base file) | 4 + 4 |
//! | for an update, the hash of the block below its first (the anchor) | 32 |
//! | the hash of each block, first to last | 32 each |
//! | the cells, `(fp_bits + height_bits) / 8` bytes each | |

use std::collections::BTreeMap;

use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, Network};
use bmk_core::facts::Lookup;
use bmk_core::facts_json::{network_name, parse_network};
use bmk_core::hashes::sha256;

const MAGIC: &[u8; 8] = b"BMKBF\x00\x01\x00";
/// Bytes of one block hash in the file.
pub const BLOCK_HASH_BYTES: usize = 32;
/// The error of a file that ends before what its header declares.
const TRUNCATED: &str = "filter file: truncated";
/// The error of a file whose range of blocks runs backwards.
const LAST_BELOW_FIRST: &str = "filter file: its last block is below its first";
/// Bits of the stored height: blocks up to 16,777,215.
pub const HEIGHT_BITS: u8 = 24;
/// Seeds tried for one set of keys before the build gives up (a failure is about one in a
/// hundred per seed for a large set).
const SEED_TRIES: u32 = 1000;
/// Salts tried before the build gives up on distinct keys.
const SALT_TRIES: u64 = 64;
/// The first seed tried: the ASCII of `bmk_fuse`, so that every build starts from the same one.
const FIRST_SEED: u64 = 0x626d_6b5f_6675_7365;
/// Combined by XOR with a seed before it is mixed into the next one: 2^64 divided by the golden ratio (the
/// increment of `SplitMix64`), which spreads successive seeds over the whole range.
const SEED_STEP: u64 = 0x9e37_79b9_7f4a_7c15;
/// The two multipliers of the 64-bit finalizer of `MurmurHash3` (`fmix64`).
const FMIX64_FIRST_MULTIPLIER: u64 = 0xff51_afd7_ed55_8ccd;
const FMIX64_SECOND_MULTIPLIER: u64 = 0xc4ce_b9fe_1a85_ec53;
/// The shift between the multiplications of `fmix64`.
const FMIX64_SHIFT: u32 = 33;
/// Bytes of a key's preimage: the salt (8), the kind (1) and the longest commitment (32).
const KEY_PREIMAGE_BYTES: usize = 8 + 1 + 32;
/// Bytes of the digest that make a commitment's key: its first 8, little-endian.
const KEY_BYTES: usize = 8;
/// Bytes of a file's header before its block hashes, the network's name aside: magic (8), name
/// length (1), widths (2), salt and seed (16), geometry (12), entries (8), first and last (8),
/// anchor (32), rounded up.
const HEADER_BYTES: usize = 96;
/// Fingerprint widths a file may use, in bits.
const FINGERPRINT_WIDTHS: [u8; 2] = [8, 16];

/// The `bit_count` low bits set.
fn low_bits_mask(bit_count: u8) -> u64 {
    if bit_count >= 64 {
        return u64::MAX;
    }
    (1u64 << bit_count) - 1
}

/// The 64-bit finalizer of `MurmurHash3` (`fmix64`).
fn mix(mut hash: u64) -> u64 {
    hash ^= hash >> FMIX64_SHIFT;
    hash = hash.wrapping_mul(FMIX64_FIRST_MULTIPLIER);
    hash ^= hash >> FMIX64_SHIFT;
    hash = hash.wrapping_mul(FMIX64_SECOND_MULTIPLIER);
    hash ^= hash >> FMIX64_SHIFT;
    hash
}

/// The fingerprint of a mixed key, `fingerprint_bits` wide.
fn fingerprint(hash: u64, fingerprint_bits: u8) -> u64 {
    (hash ^ (hash >> 32)) & low_bits_mask(fingerprint_bits)
}

fn is_fingerprint_width(fingerprint_bits: u8) -> bool {
    FINGERPRINT_WIDTHS.contains(&fingerprint_bits)
}

/// The kind byte of a commitment, part of its key.
#[must_use]
pub fn kind_byte(lookup: &Lookup) -> u8 {
    match lookup {
        Lookup::KeyHash(_) => 1,
        Lookup::WrappedKeyHash(_) => 2,
        Lookup::ScriptHash(_) => 3,
        Lookup::WrappedScriptHash(_) => 4,
        Lookup::ScriptSha256(_) => 5,
        Lookup::TapNode(_) => 6,
    }
}

fn commitment_bytes(lookup: &Lookup) -> &[u8] {
    match lookup {
        Lookup::KeyHash(hash)
        | Lookup::WrappedKeyHash(hash)
        | Lookup::ScriptHash(hash)
        | Lookup::WrappedScriptHash(hash) => hash,
        Lookup::ScriptSha256(hash) | Lookup::TapNode(hash) => hash,
    }
}

/// The 64-bit key of a commitment under `salt`.
#[must_use]
pub fn lookup_key(salt: u64, lookup: &Lookup) -> u64 {
    let mut preimage = Vec::with_capacity(KEY_PREIMAGE_BYTES);
    preimage.extend_from_slice(&salt.to_le_bytes());
    preimage.push(kind_byte(lookup));
    preimage.extend_from_slice(commitment_bytes(lookup));
    let digest = sha256(&preimage);
    let mut key_bytes = [0u8; KEY_BYTES];
    key_bytes.copy_from_slice(&digest[..KEY_BYTES]);
    u64::from_le_bytes(key_bytes)
}

/// The geometry of a binary fuse table of arity 3 for `size` keys, as the reference
/// implementation computes it (`binary_fuse8_allocate`): its segment length, segment count length
/// and array length. The floating-point steps and their truncations are the reference's own, kept
/// so that a file of any size gets the geometry the reference gives it.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the reference implementation's own conversions, on values it bounds (exponent at most 18, capacity under 2^32)"
)]
fn geometry(size: u32) -> (u32, u32, u32) {
    let size_float = f64::from(size);
    let segment_length = if size == 0 {
        4
    } else {
        let exponent = (size_float.ln() / 3.33f64.ln() + 2.25).floor();
        (1u32 << (exponent.max(0.0) as u32).min(18)).min(262_144)
    };
    let size_factor = if size <= 1 { 0.0 } else { (0.875 + 0.25 * 1_000_000f64.ln() / size_float.ln()).max(1.125) };
    let capacity = if size <= 1 { 0 } else { (size_float * size_factor).round() as u32 };
    let initial_segment_count = capacity.div_ceil(segment_length).saturating_sub(2);
    let initial_array_length = (initial_segment_count + 2) * segment_length;
    let rounded_segment_count = initial_array_length.div_ceil(segment_length);
    let segment_count = if rounded_segment_count <= 2 { 1 } else { rounded_segment_count - 2 };
    let array_length = (segment_count + 2) * segment_length;
    (segment_length, segment_count * segment_length, array_length)
}

/// A built binary fuse table with a value stored with each key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuseTable {
    pub seed: u64,
    pub segment_length: u32,
    pub segment_count_length: u32,
    pub fp_bits: u8,
    pub cells: Vec<u64>,
}

/// The peeling of a set of keys into the table: each key with the cell it was peeled from, in the
/// order of the peeling.
struct Peeling {
    peeled: Vec<(usize, usize)>,
}

impl FuseTable {
    /// The three cells of a mixed key, one in each of three consecutive segments.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the multiply-shift lands below segment_count_length, a u32; the other two keep the low bits on purpose"
    )]
    fn positions(&self, hash: u64) -> [usize; 3] {
        let first = ((u128::from(hash) * u128::from(self.segment_count_length)) >> 64) as u32;
        let segment_mask = self.segment_length - 1;
        let second = (first + self.segment_length) ^ ((hash >> 18) as u32 & segment_mask);
        let third = (first + 2 * self.segment_length) ^ (hash as u32 & segment_mask);
        [first as usize, second as usize, third as usize]
    }

    /// Builds the table. `keys` must be distinct; `values[i]` (at most `HEIGHT_BITS` bits) goes
    /// with `keys[i]`.
    ///
    /// # Errors
    ///
    /// When the keys and values differ in number, the width is not 8 or 16 bits, a value is too
    /// wide, two keys are equal, or no seed among [`SEED_TRIES`] builds the table.
    pub fn build(keys: &[u64], values: &[u32], fp_bits: u8) -> Result<FuseTable, String> {
        check_build_inputs(keys, values, fp_bits)?;
        let key_count = u32::try_from(keys.len()).map_err(|_| "too many entries for one table".to_string())?;
        let (segment_length, segment_count_length, array_length) = geometry(key_count);
        let cell_count = array_length as usize;
        let mut seed = FIRST_SEED;
        for _ in 0..SEED_TRIES {
            let mut table = FuseTable { seed, segment_length, segment_count_length, fp_bits, cells: Vec::new() };
            let hashes: Vec<u64> = keys.iter().map(|key| mix(key.wrapping_add(seed))).collect();
            if let Some(peeling) = table.peel(&hashes, cell_count) {
                table.cells = table.assign_cells(&peeling, &hashes, values, cell_count);
                return Ok(table);
            }
            seed = mix(seed ^ SEED_STEP);
        }
        Err(format!("the table could not be built with {SEED_TRIES} seeds"))
    }

    /// Peels the mixed keys off the cells, a cell holding a single key at a time; `None` when some
    /// key cannot be peeled under this seed.
    fn peel(&self, hashes: &[u64], cell_count: usize) -> Option<Peeling> {
        let mut keys_per_cell = vec![0u32; cell_count];
        let mut xor_of_key_indexes = vec![0usize; cell_count];
        for (key_index, hash) in hashes.iter().enumerate() {
            for cell in self.positions(*hash) {
                keys_per_cell[cell] += 1;
                xor_of_key_indexes[cell] ^= key_index;
            }
        }
        let mut single_key_cells: Vec<usize> = (0..cell_count).filter(|cell| keys_per_cell[*cell] == 1).collect();
        let mut peeled: Vec<(usize, usize)> = Vec::with_capacity(hashes.len());
        while let Some(cell) = single_key_cells.pop() {
            if keys_per_cell[cell] != 1 {
                continue;
            }
            let key_index = xor_of_key_indexes[cell];
            peeled.push((key_index, cell));
            for other_cell in self.positions(hashes[key_index]) {
                keys_per_cell[other_cell] -= 1;
                xor_of_key_indexes[other_cell] ^= key_index;
                if keys_per_cell[other_cell] == 1 {
                    single_key_cells.push(other_cell);
                }
            }
        }
        if peeled.len() != hashes.len() {
            return None;
        }
        Some(Peeling { peeled })
    }

    /// The cells, filled in the reverse order of the peeling so that the XOR of a key's three
    /// cells gives its fingerprint and its value.
    fn assign_cells(&self, peeling: &Peeling, hashes: &[u64], values: &[u32], cell_count: usize) -> Vec<u64> {
        let mut cells = vec![0u64; cell_count];
        for &(key_index, peeled_cell) in peeling.peeled.iter().rev() {
            let hash = hashes[key_index];
            let [first, second, third] = self.positions(hash);
            let stored = fingerprint(hash, self.fp_bits) | (u64::from(values[key_index]) << self.fp_bits);
            cells[peeled_cell] = 0;
            cells[peeled_cell] = stored ^ cells[first] ^ cells[second] ^ cells[third];
        }
        cells
    }

    /// The value stored with `key` if the table holds it (or, with probability 2^-`fp_bits`,
    /// if it does not).
    #[must_use]
    pub fn get(&self, key: u64) -> Option<u32> {
        if self.cells.is_empty() {
            return None;
        }
        let hash = mix(key.wrapping_add(self.seed));
        let [first, second, third] = self.positions(hash);
        let stored = self.cells[first] ^ self.cells[second] ^ self.cells[third];
        if stored & low_bits_mask(self.fp_bits) != fingerprint(hash, self.fp_bits) {
            return None;
        }
        let height = (stored >> self.fp_bits) & low_bits_mask(HEIGHT_BITS);
        u32::try_from(height).ok()
    }

    /// Bytes of one serialized cell.
    #[must_use]
    pub fn cell_bytes(&self) -> usize {
        (usize::from(self.fp_bits) + usize::from(HEIGHT_BITS)) / 8
    }
}

/// Refuses keys and values that the table cannot hold.
fn check_build_inputs(keys: &[u64], values: &[u32], fp_bits: u8) -> Result<(), String> {
    if keys.len() != values.len() {
        return Err("as many values as keys are needed".into());
    }
    if !is_fingerprint_width(fp_bits) {
        return Err("the fingerprint is 8 or 16 bits".into());
    }
    if values.iter().any(|value| u64::from(*value) > low_bits_mask(HEIGHT_BITS)) {
        return Err(format!("a value needs more than {HEIGHT_BITS} bits"));
    }
    if has_duplicate(keys) {
        return Err("two entries share a key".into());
    }
    Ok(())
}

fn has_duplicate(keys: &[u64]) -> bool {
    let mut sorted = keys.to_vec();
    sorted.sort_unstable();
    sorted.windows(2).any(|pair| pair[0] == pair[1])
}

/// A compact filter file. A base file covers blocks 0 to `last`; an update covers `first` to `last`
/// and is anchored on the hash of block `first - 1`, the last block of the file before it. Each
/// file holds the commitments that became held in its range: published and funded as the matching
/// type, by its last block and not before its first. The height stored with a commitment is the
/// block that published it, which can lie in an earlier file of the set (a key published long
/// before an output paid it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterFile {
    pub network: Network,
    pub salt: u64,
    pub entries: u64,
    pub first: u32,
    pub last: u32,
    /// The hash of block `first - 1`, for an update; `None` for a base file.
    pub anchor: Option<BlockHash>,
    /// The hash of each block from `first` to `last`.
    pub hashes: Vec<BlockHash>,
    pub table: FuseTable,
}

impl FilterFile {
    /// Builds the base filter of `entries` (each commitment with the height of a block that
    /// publishes it) for a chain whose block hashes, from height 0, are `hashes`.
    ///
    /// # Errors
    ///
    /// As [`Self::build_keyed`].
    pub fn build(
        network: Network,
        entries: &BTreeMap<Lookup, u32>,
        hashes: Vec<BlockHash>,
        fp_bits: u8,
    ) -> Result<FilterFile, String> {
        Self::build_keyed(network, entries, 0, None, hashes, fp_bits, lookup_key)
    }

    /// Builds the update of blocks `first` to `first + hashes.len() - 1`, anchored on `anchor`,
    /// the hash of block `first - 1`.
    ///
    /// # Errors
    ///
    /// When `first` is 0, and as [`Self::build_keyed`].
    pub fn build_update(
        network: Network,
        entries: &BTreeMap<Lookup, u32>,
        first: u32,
        anchor: BlockHash,
        hashes: Vec<BlockHash>,
        fp_bits: u8,
    ) -> Result<FilterFile, String> {
        if first == 0 {
            return Err("an update starts after block 0".into());
        }
        Self::build_keyed(network, entries, first, Some(anchor), hashes, fp_bits, lookup_key)
    }

    /// [`Self::build`] and [`Self::build_update`] with another key function, so that a test can
    /// make two commitments share a key under one salt. The file is read with [`lookup_key`] only.
    ///
    /// # Errors
    ///
    /// When there is no block, the anchor does not match the kind of file, an entry is past the
    /// last block, no salt among [`SALT_TRIES`] gives distinct keys, or the table cannot be built.
    #[doc(hidden)]
    pub fn build_keyed(
        network: Network,
        entries: &BTreeMap<Lookup, u32>,
        first: u32,
        anchor: Option<BlockHash>,
        hashes: Vec<BlockHash>,
        fp_bits: u8,
        key: impl Fn(u64, &Lookup) -> u64,
    ) -> Result<FilterFile, String> {
        let block_count = u32::try_from(hashes.len()).map_err(|_| "too many blocks".to_string())?;
        let last = block_count
            .checked_sub(1)
            .and_then(|span| first.checked_add(span))
            .ok_or("the filter needs at least one block")?;
        let is_base_file = first == 0;
        if is_base_file != anchor.is_none() {
            return Err("a base file has no anchor, an update has one".into());
        }
        if let Some((lookup, height)) = entries.iter().find(|(_, height)| **height > last) {
            return Err(format!(
                "{lookup:?} is said published at height {height}, past the filter's last block {last}"
            ));
        }
        let values: Vec<u32> = entries.values().copied().collect();
        for salt in 0..SALT_TRIES {
            let keys: Vec<u64> = entries.keys().map(|lookup| key(salt, lookup)).collect();
            if has_duplicate(&keys) {
                continue;
            }
            let table = FuseTable::build(&keys, &values, fp_bits)?;
            let entry_count = keys.len() as u64;
            return Ok(FilterFile { network, salt, entries: entry_count, first, last, anchor, hashes, table });
        }
        Err(format!("no salt among {SALT_TRIES} gives distinct keys"))
    }

    /// The height stored with `lookup`, if the filter reports it present.
    #[must_use]
    pub fn lookup(&self, lookup: &Lookup) -> Option<u32> {
        self.table.get(lookup_key(self.salt, lookup))
    }

    /// The hash of the block at `height`, if the file covers it.
    #[must_use]
    pub fn hash_at(&self, height: u32) -> Option<BlockHash> {
        let offset = height.checked_sub(self.first)?;
        let index = usize::try_from(offset).ok()?;
        self.hashes.get(index).copied()
    }

    /// The file's bytes, in the layout of the module's documentation.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a network's name is a few ASCII letters and the cell count comes from geometry(), a u32"
    )]
    pub fn to_bytes(&self) -> Vec<u8> {
        let cell_width = self.table.cell_bytes();
        let capacity = HEADER_BYTES + BLOCK_HASH_BYTES * self.hashes.len() + self.table.cells.len() * cell_width;
        let mut file_bytes = Vec::with_capacity(capacity);
        file_bytes.extend_from_slice(MAGIC);
        let name = network_name(self.network).as_bytes();
        file_bytes.push(name.len() as u8);
        file_bytes.extend_from_slice(name);
        file_bytes.push(self.table.fp_bits);
        file_bytes.push(HEIGHT_BITS);
        file_bytes.extend_from_slice(&self.salt.to_le_bytes());
        file_bytes.extend_from_slice(&self.table.seed.to_le_bytes());
        file_bytes.extend_from_slice(&self.table.segment_length.to_le_bytes());
        file_bytes.extend_from_slice(&self.table.segment_count_length.to_le_bytes());
        file_bytes.extend_from_slice(&(self.table.cells.len() as u32).to_le_bytes());
        file_bytes.extend_from_slice(&self.entries.to_le_bytes());
        file_bytes.extend_from_slice(&self.first.to_le_bytes());
        file_bytes.extend_from_slice(&self.last.to_le_bytes());
        if let Some(anchor) = &self.anchor {
            file_bytes.extend_from_slice(anchor.as_byte_array());
        }
        for block_hash in &self.hashes {
            file_bytes.extend_from_slice(block_hash.as_byte_array());
        }
        for cell in &self.table.cells {
            file_bytes.extend_from_slice(&cell.to_le_bytes()[..cell_width]);
        }
        file_bytes
    }

    /// Reads a filter file. Every field is checked before it is used: a downloaded file is
    /// refused, never trusted to index past its own bytes, nor to size a reservation larger than
    /// the bytes it holds.
    ///
    /// # Errors
    ///
    /// When the file is not of this format, is cut short, has trailing bytes, or declares a
    /// network, widths, a geometry or a range of blocks that do not hold together.
    pub fn from_bytes(file_bytes: &[u8]) -> Result<FilterFile, String> {
        let mut reader = ByteReader::new(file_bytes);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err("filter file: not a filter of this format (magic)".into());
        }
        let network = read_network(&mut reader)?;
        let fp_bits = reader.read_u8()?;
        let height_bits = reader.read_u8()?;
        if !is_fingerprint_width(fp_bits) || height_bits != HEIGHT_BITS {
            return Err("filter file: unsupported fingerprint or height width".into());
        }
        let salt = reader.read_u64_le()?;
        let seed = reader.read_u64_le()?;
        let segment_length = reader.read_u32_le()?;
        let segment_count_length = reader.read_u32_le()?;
        let array_length = reader.read_u32_le()?;
        let entries = reader.read_u64_le()?;
        let first = reader.read_u32_le()?;
        let last = reader.read_u32_le()?;
        let entry_count = u32::try_from(entries).map_err(|_| "filter file: entry count")?;
        if (segment_length, segment_count_length, array_length) != geometry(entry_count) {
            return Err("filter file: the table's geometry is not the one of its entry count".into());
        }
        if last < first {
            return Err(LAST_BELOW_FIRST.into());
        }
        let anchor = if first > 0 { Some(reader.read_block_hash()?) } else { None };
        let hashes = read_block_hashes(&mut reader, first, last)?;
        let cells = read_cells(&mut reader, array_length, fp_bits)?;
        if reader.bytes_left() != 0 {
            return Err("filter file: trailing bytes".into());
        }
        let table = FuseTable { seed, segment_length, segment_count_length, fp_bits, cells };
        Ok(FilterFile { network, salt, entries, first, last, anchor, hashes, table })
    }
}

/// The network named by a filter file: its name's length on one byte, then the name.
fn read_network(reader: &mut ByteReader<'_>) -> Result<Network, String> {
    let name_length = usize::from(reader.read_u8()?);
    let name = std::str::from_utf8(reader.take(name_length)?).map_err(|_| "filter file: network name")?;
    let network = parse_network(name).ok_or("filter file: unknown network")?;
    Ok(network)
}

/// The hash of each block from `first` to `last`, the capacity checked against the bytes left first.
fn read_block_hashes(reader: &mut ByteReader<'_>, first: u32, last: u32) -> Result<Vec<BlockHash>, String> {
    let block_count = block_hash_capacity(first, last, reader.bytes_left())?;
    let mut hashes = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        hashes.push(reader.read_block_hash()?);
    }
    Ok(hashes)
}

/// The `array_length` cells of the table, each `(fp_bits + HEIGHT_BITS) / 8` bytes, little-endian.
fn read_cells(reader: &mut ByteReader<'_>, array_length: u32, fp_bits: u8) -> Result<Vec<u64>, String> {
    let cell_width = (usize::from(fp_bits) + usize::from(HEIGHT_BITS)) / 8;
    let cell_count = usize::try_from(array_length).map_err(|_| "filter file: array length")?;
    let cell_area_length = cell_count.checked_mul(cell_width).ok_or(TRUNCATED)?;
    let cell_area = reader.take(cell_area_length)?;
    let mut cells = Vec::with_capacity(cell_count);
    for cell_bytes in cell_area.chunks_exact(cell_width) {
        let mut little_endian = [0u8; 8];
        little_endian[..cell_width].copy_from_slice(cell_bytes);
        cells.push(u64::from_le_bytes(little_endian));
    }
    Ok(cells)
}

/// How many block hashes a filter file covering blocks `first` to `last` holds, once checked that
/// the `bytes_left` of the file hold them all ([`BLOCK_HASH_BYTES`] each): a header that declares
/// more blocks than the file holds is refused before anything is reserved for them (BMK-SRC-12).
///
/// # Errors
///
/// When `last` is below `first`, or the bytes left cannot hold every block's hash.
pub fn block_hash_capacity(first: u32, last: u32, bytes_left: usize) -> Result<usize, String> {
    let span = last.checked_sub(first).ok_or(LAST_BELOW_FIRST)?;
    let block_count = usize::try_from(span).ok().and_then(|span| span.checked_add(1)).ok_or(TRUNCATED)?;
    let bytes_needed = block_count.checked_mul(BLOCK_HASH_BYTES).ok_or(TRUNCATED)?;
    if bytes_needed > bytes_left {
        return Err(TRUNCATED.into());
    }
    Ok(block_count)
}

/// A cursor over the bytes of a downloaded file: every read is bounded by what is left.
struct ByteReader<'bytes> {
    bytes: &'bytes [u8],
    position: usize,
}

impl<'bytes> ByteReader<'bytes> {
    fn new(bytes: &'bytes [u8]) -> Self {
        ByteReader { bytes, position: 0 }
    }

    fn bytes_left(&self) -> usize {
        self.bytes.len() - self.position
    }

    /// The next `length` bytes, refused when the file ends before them.
    fn take(&mut self, length: usize) -> Result<&'bytes [u8], String> {
        let end = self.position.checked_add(length).filter(|end| *end <= self.bytes.len());
        let end = end.ok_or(TRUNCATED)?;
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn take_array<const LENGTH: usize>(&mut self) -> Result<[u8; LENGTH], String> {
        let slice = self.take(LENGTH)?;
        <[u8; LENGTH]>::try_from(slice).map_err(|_| TRUNCATED.to_string())
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let [byte] = self.take_array::<1>()?;
        Ok(byte)
    }

    fn read_u32_le(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take_array()?))
    }

    fn read_u64_le(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take_array()?))
    }

    fn read_block_hash(&mut self) -> Result<BlockHash, String> {
        Ok(BlockHash::from_byte_array(self.take_array()?))
    }
}

/// A base file and the updates that follow it, checked to form one chain: the base covers block
/// 0, each update starts at the block after the file before it and is anchored on that file's last
/// block, all of one network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterSet {
    files: Vec<FilterFile>,
}

impl FilterSet {
    /// The set of `files`, a base file first.
    ///
    /// # Errors
    ///
    /// When there is no file, the first is not a base file, or the files are not of one network
    /// or do not follow each other, each anchored on the last block of the one before.
    pub fn new(files: Vec<FilterFile>) -> Result<FilterSet, String> {
        let base = files.first().ok_or("a filter set needs a base file")?;
        if base.first != 0 {
            return Err("the first file of a set must be a base file, from block 0".into());
        }
        for pair in files.windows(2) {
            let before = &pair[0];
            let after = &pair[1];
            if after.network != base.network {
                return Err("the files of a set are not all of one network".into());
            }
            if after.first != before.last + 1 {
                return Err(format!(
                    "an update starts at block {}, the file before it ends at {}",
                    after.first, before.last
                ));
            }
            if after.anchor != before.hashes.last().copied() {
                return Err(format!(
                    "the update from block {} is anchored on another block {} than the file before it ends with",
                    after.first, before.last
                ));
            }
        }
        Ok(FilterSet { files })
    }

    #[must_use]
    pub fn files(&self) -> &[FilterFile] {
        &self.files
    }

    #[must_use]
    pub fn network(&self) -> Network {
        self.files[0].network
    }

    /// The last block the set covers.
    #[must_use]
    pub fn last(&self) -> u32 {
        self.files[self.files.len() - 1].last
    }

    /// The hash of the block at `height`, if the set covers it.
    #[must_use]
    pub fn hash_at(&self, height: u32) -> Option<BlockHash> {
        self.files.iter().find_map(|file| file.hash_at(height))
    }

    /// The height each file stores with `lookup`, for the files that report it present.
    #[must_use]
    pub fn lookup(&self, lookup: &Lookup) -> Vec<u32> {
        self.files.iter().filter_map(|file| file.lookup(lookup)).collect()
    }
}
