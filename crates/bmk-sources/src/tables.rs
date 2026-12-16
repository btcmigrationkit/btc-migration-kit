//! The tables of a chain-wide index of published keys, in the format of `btc-exposure-index`
//! (its `docs/extraction-rules.md`, section 5): header-less files of fixed-width records, sorted by
//! unsigned byte order, without duplicates; one lookup is a binary search over the file.
//!
//! | File | Width | Holds |
//! | --- | --- | --- |
//! | `pubkey_hash_index.bin` | 20 | key hashes `K_i(x)` funded as P2PKH or P2WPKH, wrapped hashes `W_i(x)` funded as P2SH |
//! | `script_hash_index_20.bin` | 20 | funded P2SH programs of revealed scripts (P2SH and P2SH-P2WSH forms) |
//! | `script_hash_index_32.bin` | 32 | funded P2WSH programs of revealed scripts |
//!
//! The kit also writes tables in this format from its own index (see [`build_tables`] and
//! [`write_tables`]): the same three files and the same funded filter, computed from the outputs a
//! transaction really spends rather than from the shape of its inputs.
//!
//! Before any lookup, every file is checked against the `SHA256SUMS` of the tables' directory: a
//! table whose digest differs is refused, never read. The index checks the derived condition only
//! within the limits its document lists (section 11.2): a program found is evidence of exposure; a
//! program not found is no evidence of anything, so facts written from tables say
//! `history: partial`, and the kit gives `UNDETERMINED` where no other evidence exists (section
//! 11.4 of that document; BIP 362, fail-closed rule).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::hex::DisplayHex;
use bmk_core::classify::derived_lookups;
use bmk_core::facts::Lookup;
use bmk_core::recognize;

use crate::index::write_chunks_atomically;

/// Opcodes and pushes of the output templates whose programs the tables and the filter read (BIP 141
/// for the witness programs; the P2MR program is witness version 2, `OP_2`, of 32 bytes).
const OP_0: u8 = 0x00;
const OP_2: u8 = 0x52;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_CHECKSIG: u8 = 0xac;
const PUSH_20_BYTES: u8 = 0x14;
const PUSH_32_BYTES: u8 = 0x20;
/// The file of the height the tables were built at.
const HEIGHT_FILE: &str = "last_indexed_height";
/// The file of the tables' digests.
const SUMS_FILE: &str = "SHA256SUMS";
/// Hex digits of a SHA-256 digest, the start of a `SHA256SUMS` line.
const DIGEST_HEX_LENGTH: usize = 64;
/// Bytes read at a time when a file is hashed.
const HASH_READ_BYTES: usize = 1 << 20;

/// The program of an output whose script has one of the shapes the tables and the filter read,
/// recognised by its exact bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputProgram {
    P2pkh([u8; 20]),
    P2wpkh([u8; 20]),
    P2sh([u8; 20]),
    P2wsh([u8; 32]),
    /// The root of a P2MR output (witness version 2).
    P2mr([u8; 32]),
}

/// The program of `script_pubkey`, when it is P2PKH, P2WPKH, P2SH, P2WSH or P2MR.
pub(crate) fn output_program(script_pubkey: &[u8]) -> Option<OutputProgram> {
    match script_pubkey {
        [OP_DUP, OP_HASH160, PUSH_20_BYTES, program @ .., OP_EQUALVERIFY, OP_CHECKSIG] => {
            program.try_into().ok().map(OutputProgram::P2pkh)
        }
        [OP_HASH160, PUSH_20_BYTES, program @ .., OP_EQUAL] => program.try_into().ok().map(OutputProgram::P2sh),
        [OP_0, PUSH_20_BYTES, program @ ..] => program.try_into().ok().map(OutputProgram::P2wpkh),
        [OP_0, PUSH_32_BYTES, program @ ..] => program.try_into().ok().map(OutputProgram::P2wsh),
        [OP_2, PUSH_32_BYTES, program @ ..] => program.try_into().ok().map(OutputProgram::P2mr),
        _ => None,
    }
}

/// The three tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Table {
    PubkeyHash,
    ScriptHash20,
    ScriptHash32,
}

impl Table {
    pub const ALL: [Table; 3] = [Table::PubkeyHash, Table::ScriptHash20, Table::ScriptHash32];

    #[must_use]
    pub fn file_name(self) -> &'static str {
        match self {
            Table::PubkeyHash => "pubkey_hash_index.bin",
            Table::ScriptHash20 => "script_hash_index_20.bin",
            Table::ScriptHash32 => "script_hash_index_32.bin",
        }
    }

    /// Bytes of one record.
    #[must_use]
    pub fn width(self) -> usize {
        match self {
            Table::ScriptHash32 => 32,
            Table::PubkeyHash | Table::ScriptHash20 => 20,
        }
    }

    /// Bytes of one record, as a file offset.
    fn record_bytes(self) -> u64 {
        self.width() as u64
    }
}

/// The table and the 20- or 32-byte value a derived-condition lookup reads, if the tables can
/// answer it. P2MR roots (leaf and branch hashes) are not answered: the tables keep `TapLeaf` and
/// `TapBranch` hashes only where they equal a funded P2WSH program.
#[must_use]
pub fn table_of(lookup: &Lookup) -> Option<(Table, Vec<u8>)> {
    match lookup {
        Lookup::KeyHash(hash) | Lookup::WrappedKeyHash(hash) => Some((Table::PubkeyHash, hash.to_vec())),
        Lookup::ScriptHash(hash) | Lookup::WrappedScriptHash(hash) => Some((Table::ScriptHash20, hash.to_vec())),
        Lookup::ScriptSha256(hash) => Some((Table::ScriptHash32, hash.to_vec())),
        Lookup::TapNode(_) => None,
    }
}

/// The name a facts document gives a lookup kind.
#[must_use]
pub fn lookup_kind(lookup: &Lookup) -> &'static str {
    match lookup {
        Lookup::KeyHash(_) => "key_hash",
        Lookup::WrappedKeyHash(_) => "wrapped_key_hash",
        Lookup::ScriptHash(_) => "script_hash",
        Lookup::WrappedScriptHash(_) => "wrapped_script_hash",
        Lookup::ScriptSha256(_) => "script_sha256",
        Lookup::TapNode(_) => "tap_node",
    }
}

/// The funded sets of section 4 of the index's rules: the program of every output created on the
/// chain, spent or not, by type. Types are recognised by their exact bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Funded {
    pub p2pkh: BTreeSet<[u8; 20]>,
    pub p2wpkh: BTreeSet<[u8; 20]>,
    pub p2sh: BTreeSet<[u8; 20]>,
    pub p2wsh: BTreeSet<[u8; 32]>,
}

impl Funded {
    /// Adds the program of an output, if its script is P2PKH, P2WPKH, P2SH or P2WSH.
    pub fn add(&mut self, script_pubkey: &[u8]) {
        match output_program(script_pubkey) {
            Some(OutputProgram::P2pkh(program)) => {
                self.p2pkh.insert(program);
            }
            Some(OutputProgram::P2sh(program)) => {
                self.p2sh.insert(program);
            }
            Some(OutputProgram::P2wpkh(program)) => {
                self.p2wpkh.insert(program);
            }
            Some(OutputProgram::P2wsh(program)) => {
                self.p2wsh.insert(program);
            }
            Some(OutputProgram::P2mr(_)) | None => {}
        }
    }
}

/// The records of the three tables, sorted and without duplicates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuiltTables {
    pub pubkey_hash: BTreeSet<[u8; 20]>,
    pub script_hash_20: BTreeSet<[u8; 20]>,
    pub script_hash_32: BTreeSet<[u8; 32]>,
}

impl BuiltTables {
    /// The records of `table`, in file order.
    #[must_use]
    pub fn records(&self, table: Table) -> Vec<&[u8]> {
        match table {
            Table::PubkeyHash => self.pubkey_hash.iter().map(|record| &record[..]).collect(),
            Table::ScriptHash20 => self.script_hash_20.iter().map(|record| &record[..]).collect(),
            Table::ScriptHash32 => self.script_hash_32.iter().map(|record| &record[..]).collect(),
        }
    }
}

/// The three tables of section 5 of the index's rules, from the derived commitments of the
/// published keys and revealed scripts (an [`bmk_core::EvidenceIndex`]'s lookups) and the funded
/// sets: each commitment is kept only where it is funded as the matching type.
///
/// | Commitment | Kept if funded as | Table |
/// | --- | --- | --- |
/// | key hash `K_i(x)` | P2PKH or P2WPKH | `pubkey_hash_index.bin` |
/// | wrapped key hash `W_i(x)` | P2SH | `pubkey_hash_index.bin` |
/// | `HASH160(S)`, `HASH160(0x0020 ‖ SHA256(S))` | P2SH | `script_hash_index_20.bin` |
/// | `SHA256(S)`, a leaf or branch hash | P2WSH | `script_hash_index_32.bin` |
pub fn build_tables<'lookups>(lookups: impl IntoIterator<Item = &'lookups Lookup>, funded: &Funded) -> BuiltTables {
    let mut tables = BuiltTables::default();
    for lookup in lookups {
        match lookup {
            Lookup::KeyHash(hash) if funded.p2pkh.contains(hash) || funded.p2wpkh.contains(hash) => {
                tables.pubkey_hash.insert(*hash);
            }
            Lookup::WrappedKeyHash(hash) if funded.p2sh.contains(hash) => {
                tables.pubkey_hash.insert(*hash);
            }
            Lookup::ScriptHash(hash) | Lookup::WrappedScriptHash(hash) if funded.p2sh.contains(hash) => {
                tables.script_hash_20.insert(*hash);
            }
            Lookup::ScriptSha256(hash) | Lookup::TapNode(hash) if funded.p2wsh.contains(hash) => {
                tables.script_hash_32.insert(*hash);
            }
            _ => {}
        }
    }
    tables
}

/// The SHA-256 of `chunks` one after the other, hex.
fn sha256_of_chunks(chunks: &[&[u8]]) -> String {
    let mut engine = sha256::Hash::engine();
    for chunk in chunks {
        engine.input(chunk);
    }
    sha256::Hash::from_engine(engine).to_byte_array().to_lower_hex_string()
}

/// Writes `chunks` as the file `name` of `dir`, atomically, and returns its SHA-256, hex.
fn write_hashed(dir: &Path, name: &str, chunks: &[&[u8]]) -> Result<String, String> {
    write_chunks_atomically(&dir.join(name), chunks)?;
    Ok(sha256_of_chunks(chunks))
}

/// Writes `tables` at `height` into `dir`, which must be new or empty: the three tables,
/// `last_indexed_height`, then `SHA256SUMS` listing the four. Each file is written under a
/// temporary name, synced and renamed, `SHA256SUMS` last, so a directory with a `SHA256SUMS` has
/// all its files. Returns the SHA-256 of each file, hex.
///
/// # Errors
///
/// When `dir` cannot be created or read, is not empty, or a file cannot be written.
pub fn write_tables(dir: &Path, tables: &BuiltTables, height: u32) -> Result<BTreeMap<String, String>, String> {
    let directory_error = |error: std::io::Error| format!("{}: {error}", dir.display());
    std::fs::create_dir_all(dir).map_err(directory_error)?;
    if std::fs::read_dir(dir).map_err(directory_error)?.next().is_some() {
        return Err(format!("{}: not empty; the tables are written into a new directory", dir.display()));
    }
    let mut digests = BTreeMap::new();
    let mut sums = String::new();
    for table in Table::ALL {
        let digest = write_hashed(dir, table.file_name(), &tables.records(table))?;
        let sum_line = format!("{digest}  {}\n", table.file_name());
        sums.push_str(&sum_line);
        digests.insert(table.file_name().to_string(), digest);
    }
    let height_line = format!("{height}\n");
    let digest = write_hashed(dir, HEIGHT_FILE, &[height_line.as_bytes()])?;
    let sum_line = format!("{digest}  last_indexed_height\n");
    sums.push_str(&sum_line);
    digests.insert(HEIGHT_FILE.to_string(), digest);
    write_hashed(dir, SUMS_FILE, &[sums.as_bytes()])?;
    Ok(digests)
}

struct Opened {
    file: File,
    records: u64,
}

/// Tables checked against their published digests, ready for lookups.
pub struct IndexTables {
    dir: PathBuf,
    height: u32,
    tables: BTreeMap<Table, Opened>,
    /// SHA-256 of each file checked, hex.
    pub digests: BTreeMap<String, String>,
    /// Lookups made.
    pub lookups: u64,
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let file_error = |error: std::io::Error| format!("{}: {error}", path.display());
    let mut file = File::open(path).map_err(file_error)?;
    let mut engine = sha256::Hash::engine();
    let mut buffer = vec![0u8; HASH_READ_BYTES];
    loop {
        let read_length = file.read(&mut buffer).map_err(file_error)?;
        if read_length == 0 {
            break;
        }
        engine.input(&buffer[..read_length]);
    }
    Ok(sha256::Hash::from_engine(engine).to_byte_array().to_lower_hex_string())
}

/// `<64 hex>  <name>` lines (two spaces, or a space and `*`).
fn parse_sums(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut sums = BTreeMap::new();
    for (line_index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_number = line_index + 1;
        let not_a_sum_line = || format!("SHA256SUMS line {line_number}: not a sum line");
        let (hash, rest) = line.split_at_checked(DIGEST_HEX_LENGTH).ok_or_else(not_a_sum_line)?;
        let name = rest.strip_prefix("  ").or_else(|| rest.strip_prefix(" *")).ok_or_else(not_a_sum_line)?;
        let is_hex = hash.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !is_hex || name.is_empty() || name.contains('/') {
            return Err(not_a_sum_line());
        }
        if sums.insert(name.to_string(), hash.to_ascii_lowercase()).is_some() {
            return Err(format!("SHA256SUMS line {line_number}: {name} listed twice"));
        }
    }
    Ok(sums)
}

/// Checks every file `SHA256SUMS` must list against its sum: the three tables and the height.
/// Returns their digests.
fn check_sums(dir: &Path, sums: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>, String> {
    let mut digests = BTreeMap::new();
    let names: Vec<&str> = Table::ALL.iter().map(|table| table.file_name()).chain([HEIGHT_FILE]).collect();
    for name in names {
        let listed = sums.get(name).ok_or_else(|| format!("SHA256SUMS does not list {name}"))?;
        let computed = sha256_file(&dir.join(name))?;
        if &computed != listed {
            return Err(format!("{name}: its SHA-256 is {computed}, SHA256SUMS says {listed}; the tables are refused"));
        }
        digests.insert(name.to_string(), computed);
    }
    Ok(digests)
}

/// Opens the file of `table` in `dir`, refused when it does not hold a whole number of records.
fn open_table(dir: &Path, table: Table) -> Result<Opened, String> {
    let path = dir.join(table.file_name());
    let file_error = |error: std::io::Error| format!("{}: {error}", path.display());
    let file = File::open(&path).map_err(file_error)?;
    let length = file.metadata().map_err(file_error)?.len();
    if length % table.record_bytes() != 0 {
        return Err(format!(
            "{}: {length} bytes is not a whole number of {}-byte records",
            table.file_name(),
            table.width()
        ));
    }
    Ok(Opened { file, records: length / table.record_bytes() })
}

impl IndexTables {
    /// Opens the tables of `dir`: `SHA256SUMS` must list the three tables and `last_indexed_height`,
    /// and every file must match its sum.
    ///
    /// # Errors
    ///
    /// When a file is missing, unreadable, not listed, or does not match its sum, or the height or a
    /// table is malformed.
    pub fn open(dir: &Path) -> Result<Self, String> {
        let sums_path = dir.join(SUMS_FILE);
        let sums_text =
            std::fs::read_to_string(&sums_path).map_err(|error| format!("{}: {error}", sums_path.display()))?;
        let sums = parse_sums(&sums_text)?;
        let digests = check_sums(dir, &sums)?;
        let height_text =
            std::fs::read_to_string(dir.join(HEIGHT_FILE)).map_err(|error| format!("last_indexed_height: {error}"))?;
        let height: u32 = height_text.trim().parse().map_err(|_| "last_indexed_height: not a height".to_string())?;
        let mut tables = BTreeMap::new();
        for table in Table::ALL {
            tables.insert(table, open_table(dir, table)?);
        }
        Ok(IndexTables { dir: dir.to_path_buf(), height, tables, digests, lookups: 0 })
    }

    /// The height the tables were built at.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Records in a table.
    #[must_use]
    pub fn records(&self, table: Table) -> u64 {
        self.tables.get(&table).map_or(0, |opened| opened.records)
    }

    /// Whether `value` is a record of `table` (binary search; at most 64 reads).
    ///
    /// # Errors
    ///
    /// When `value` is not of the table's width, or the file cannot be read.
    pub fn contains(&mut self, table: Table, value: &[u8]) -> Result<bool, String> {
        if value.len() != table.width() {
            return Err(format!("a lookup in {} takes {} bytes", table.file_name(), table.width()));
        }
        self.lookups += 1;
        let Some(opened) = self.tables.get_mut(&table) else {
            return Ok(false);
        };
        let mut low = 0u64;
        let mut high = opened.records;
        let mut record = vec![0u8; table.width()];
        while low < high {
            let middle = low + (high - low) / 2;
            opened.file.seek(SeekFrom::Start(middle * table.record_bytes())).map_err(|error| error.to_string())?;
            opened.file.read_exact(&mut record).map_err(|error| error.to_string())?;
            match record.as_slice().cmp(value) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Ok(true),
            }
        }
        Ok(false)
    }

    /// The derived-condition lookups of `script_pubkey` that the tables answer with a record.
    ///
    /// # Errors
    ///
    /// When a table cannot be read.
    pub fn hits(&mut self, script_pubkey: &[u8]) -> Result<Vec<(Lookup, Table)>, String> {
        let mut hits = Vec::new();
        for (_, lookup) in derived_lookups(&recognize(script_pubkey)) {
            let Some((table, value)) = table_of(&lookup) else {
                continue;
            };
            if self.contains(table, &value)? {
                hits.push((lookup, table));
            }
        }
        Ok(hits)
    }
}
