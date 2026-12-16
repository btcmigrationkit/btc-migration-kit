//! The offline chain facts source: a JSON document, format `chain-facts/1`.
//!
//! The document is described in `docs/FACTS-FORMAT.md`. This module parses it
//! from a string the caller has already read; it performs no I/O. Parsing is
//! strict, so that a malformed or self-contradicting document never yields a
//! level: unknown or repeated members, heights above the tip, values above 21
//! million bitcoin, malformed transactions, transaction ids that do not match
//! their transaction, missing prevout scripts, entries listed twice, and
//! listed transactions that contradict the unspent outputs, each other or the
//! per-script counts are all refused, with the location of the problem.
//!
//! Error messages name a location (`scripts[0].spend_count`, or a line and
//! column) and say what is wrong in fixed words. They never repeat a text of
//! the document (a string value, or a member name that is not a plain
//! identifier); they may name a number it holds, such as a height above the
//! tip or a count below what the listed transactions show.
//!
//! The confirmed spends that the listed transactions make are counted: every
//! non-coinbase input spends an output with the `scriptPubKey` its prevout
//! script gives (BIP 362, "Classification Under Partial History": a spend
//! confirmed under earlier rules may publish no key and reveal no script, yet
//! a positive count establishes `EXPOSED_AT_REST` for P2PKH, P2WPKH, P2SH and
//! P2WSH).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, BlockHash, Network, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid};
use serde::Deserialize;
use serde_json::Value;

use crate::facts::{ChainTip, History, IndexTable, Lookup, SpendCount, TxRef, Utxo};
use crate::index::EvidenceIndex;
use crate::keys::KeyForms;
use crate::leaf::{RevealedLeaf, MAX_PATH_LEN};

/// The value of the `format` field this version reads.
pub const FACTS_FORMAT: &str = "chain-facts/1";

/// Longest `source` description accepted, in bytes.
pub const MAX_SOURCE_LEN: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FactsDoc {
    format: String,
    network: String,
    tip: TipDoc,
    history: History,
    bip360_active: bool,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    utxos: Vec<UtxoDoc>,
    #[serde(default)]
    scripts: Vec<ScriptDoc>,
    #[serde(default)]
    published_keys: Vec<KeyDoc>,
    #[serde(default)]
    revealed_scripts: Vec<RevealedScriptDoc>,
    #[serde(default)]
    revealed_leaves: Vec<LeafDoc>,
    #[serde(default)]
    transactions: Vec<TxDoc>,
    #[serde(default)]
    indexed_commitments: Vec<IndexedDoc>,
    #[serde(default)]
    provenance: Option<Provenance>,
    #[serde(default)]
    mempool_spends: Vec<MempoolSpendDoc>,
    #[serde(default)]
    mempool_pays: Vec<MempoolPayDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MempoolSpendDoc {
    outpoint: String,
    txid: String,
    #[serde(default)]
    fee_sats: Option<u64>,
    #[serde(default)]
    vsize: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MempoolPayDoc {
    script_pubkey: String,
    txid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexedDoc {
    lookup: String,
    hash: String,
    table: String,
    index_height: u32,
}

/// Where a facts document says its facts come from (the `provenance` member, written by the
/// sources of `bmk-facts`). The parser reads it as it is written; [`parse_facts`] then checks it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Provenance {
    /// `light`, `full`, `utxo-set` or `tables` ([`PROVENANCE_MODES`]).
    pub mode: String,
    /// The kind of server asked.
    pub server_kind: String,
    /// Its address, or the tables' directory.
    pub server: String,
    /// What it says it runs.
    #[serde(default)]
    pub software: Option<String>,
    /// Whether it is on another machine than the one the facts were written on.
    pub remote: bool,
    /// Scripts it was asked about.
    pub scripts_asked: u64,
    /// Of those, neighbour scripts.
    pub neighbour_scripts_asked: u64,
    /// Listed transactions checked against their block header by a Merkle proof.
    pub merkle_proofs_checked: u64,
    /// History entries left out because they were not confirmed at the tip.
    pub unconfirmed_ignored: u64,
}

/// Longest text accepted in a `provenance` member, in bytes.
pub const MAX_PROVENANCE_TEXT: usize = 256;

/// The provenance modes this version reads.
pub const PROVENANCE_MODES: [&str; 4] = ["light", "full", "utxo-set", "tables"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TipDoc {
    height: u32,
    hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UtxoDoc {
    outpoint: String,
    script_pubkey: String,
    value_sats: u64,
    height: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptDoc {
    script_pubkey: String,
    #[serde(default)]
    tx_count: Option<u64>,
    #[serde(default)]
    spend_count: Option<u64>,
    #[serde(default)]
    first_spend: Option<TxRefDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TxRefDoc {
    txid: String,
    height: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyDoc {
    key: String,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevealedScriptDoc {
    script: String,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafDoc {
    leaf_version: u8,
    script: String,
    path: Vec<String>,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TxDoc {
    txid: String,
    height: u32,
    hex: String,
    prevout_scripts: Vec<Option<String>>,
}

/// A facts document that cannot be used. `at` locates the offending member
/// (for example `transactions[2].txid`), or gives a line and column when the
/// problem has no member to name.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactsError {
    /// Where the problem is.
    pub at: String,
    /// What is wrong.
    pub message: String,
}

impl core::fmt::Display for FactsError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.at.is_empty() {
            formatter.write_str(&self.message)
        } else {
            write!(formatter, "{}: {}", self.at, self.message)
        }
    }
}

impl std::error::Error for FactsError {}

fn err(at: impl Into<String>, message: impl Into<String>) -> FactsError {
    FactsError { at: at.into(), message: message.into() }
}

/// The shape the strict parser expects, used only to locate the problem once
/// the strict parse has failed. It mirrors the `serde` structures above.
#[derive(Clone, Copy)]
enum Shape {
    Text,
    /// A non-negative integer up to the given bound.
    Integer(u64),
    Flag,
    OneOf(&'static [&'static str]),
    OrNull(&'static Shape),
    List(&'static Shape),
    /// Members: name, whether required, shape.
    Object(&'static [(&'static str, bool, Shape)]),
}

const TEXT: Shape = Shape::Text;
const HEIGHT: Shape = Shape::Integer(u32::MAX as u64);
const COUNT: Shape = Shape::Integer(u64::MAX);
const BYTE: Shape = Shape::Integer(u8::MAX as u64);
const OPT_TEXT: Shape = Shape::OrNull(&TEXT);
const OPT_HEIGHT: Shape = Shape::OrNull(&HEIGHT);
const OPT_COUNT: Shape = Shape::OrNull(&COUNT);
const TIP: Shape = Shape::Object(&[("height", true, HEIGHT), ("hash", true, TEXT)]);
const TXREF: Shape = Shape::Object(&[("txid", true, TEXT), ("height", true, HEIGHT)]);
const OPT_TXREF: Shape = Shape::OrNull(&TXREF);
const UTXO: Shape = Shape::Object(&[
    ("outpoint", true, TEXT),
    ("script_pubkey", true, TEXT),
    ("value_sats", true, COUNT),
    ("height", true, HEIGHT),
]);
const SCRIPT: Shape = Shape::Object(&[
    ("script_pubkey", true, TEXT),
    ("tx_count", false, OPT_COUNT),
    ("spend_count", false, OPT_COUNT),
    ("first_spend", false, OPT_TXREF),
]);
const KEY: Shape = Shape::Object(&[("key", true, TEXT), ("txid", false, OPT_TEXT), ("height", false, OPT_HEIGHT)]);
const REVEALED_SCRIPT: Shape =
    Shape::Object(&[("script", true, TEXT), ("txid", false, OPT_TEXT), ("height", false, OPT_HEIGHT)]);
const HASHES: Shape = Shape::List(&TEXT);
const LEAF: Shape = Shape::Object(&[
    ("leaf_version", true, BYTE),
    ("script", true, TEXT),
    ("path", true, HASHES),
    ("txid", false, OPT_TEXT),
    ("height", false, OPT_HEIGHT),
]);
const PREVOUTS: Shape = Shape::List(&OPT_TEXT);
const TX: Shape = Shape::Object(&[
    ("txid", true, TEXT),
    ("height", true, HEIGHT),
    ("hex", true, TEXT),
    ("prevout_scripts", true, PREVOUTS),
]);
const INDEXED: Shape = Shape::Object(&[
    ("lookup", true, Shape::OneOf(&INDEXED_LOOKUP_NAMES)),
    ("hash", true, TEXT),
    ("table", true, Shape::OneOf(&INDEX_TABLE_NAMES)),
    ("index_height", true, HEIGHT),
]);
const PROVENANCE: Shape = Shape::Object(&[
    ("mode", true, Shape::OneOf(&PROVENANCE_MODES)),
    ("server_kind", true, TEXT),
    ("server", true, TEXT),
    ("software", false, OPT_TEXT),
    ("remote", true, Shape::Flag),
    ("scripts_asked", true, COUNT),
    ("neighbour_scripts_asked", true, COUNT),
    ("merkle_proofs_checked", true, COUNT),
    ("unconfirmed_ignored", true, COUNT),
]);
const MEMPOOL_SPEND: Shape = Shape::Object(&[
    ("outpoint", true, TEXT),
    ("txid", true, TEXT),
    ("fee_sats", false, OPT_COUNT),
    ("vsize", false, OPT_COUNT),
]);
const MEMPOOL_SPENDS: Shape = Shape::List(&MEMPOOL_SPEND);
const MEMPOOL_PAY: Shape = Shape::Object(&[("script_pubkey", true, TEXT), ("txid", true, TEXT)]);
const MEMPOOL_PAYS: Shape = Shape::List(&MEMPOOL_PAY);
const INDEXED_LIST: Shape = Shape::List(&INDEXED);
const OPT_PROVENANCE: Shape = Shape::OrNull(&PROVENANCE);
const UTXOS: Shape = Shape::List(&UTXO);
const SCRIPTS: Shape = Shape::List(&SCRIPT);
const KEYS: Shape = Shape::List(&KEY);
const REVEALED_SCRIPTS: Shape = Shape::List(&REVEALED_SCRIPT);
const LEAVES: Shape = Shape::List(&LEAF);
const TXS: Shape = Shape::List(&TX);
const DOCUMENT: Shape = Shape::Object(&[
    ("format", true, TEXT),
    ("network", true, TEXT),
    ("tip", true, TIP),
    ("history", true, Shape::OneOf(&["complete", "partial"])),
    ("bip360_active", true, Shape::Flag),
    ("source", false, OPT_TEXT),
    ("utxos", false, UTXOS),
    ("scripts", false, SCRIPTS),
    ("published_keys", false, KEYS),
    ("revealed_scripts", false, REVEALED_SCRIPTS),
    ("revealed_leaves", false, LEAVES),
    ("transactions", false, TXS),
    ("indexed_commitments", false, INDEXED_LIST),
    ("provenance", false, OPT_PROVENANCE),
    ("mempool_spends", false, MEMPOOL_SPENDS),
    ("mempool_pays", false, MEMPOOL_PAYS),
]);

fn member_path(at: &str, name: &str) -> String {
    if at.is_empty() {
        name.to_string()
    } else {
        format!("{at}.{name}")
    }
}

/// An unknown member is named only when its name is a short plain identifier,
/// like a misspelt member; any other name is not repeated.
fn unknown_member(at: &str, name: &str) -> FactsError {
    let plain =
        !name.is_empty() && name.len() <= 32 && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if plain {
        err(member_path(at, name), "unknown member")
    } else {
        err(at, "a member has a name that is not one of this object's members (the name is not repeated here)")
    }
}

/// The first place where `value` departs from `shape`, in a fixed order.
fn locate(value: &Value, shape: &Shape, at: &str) -> Option<FactsError> {
    match *shape {
        Shape::Text => (!value.is_string()).then(|| err(at, "expected a string")),
        Shape::Integer(max) => match value.as_u64() {
            Some(number) if number <= max => None,
            _ if max == u64::MAX => Some(err(at, "expected a non-negative integer")),
            _ => Some(err(at, format!("expected an integer from 0 to {max}"))),
        },
        Shape::Flag => (!value.is_boolean()).then(|| err(at, "expected true or false")),
        Shape::OneOf(options) => match value.as_str() {
            Some(text) if options.contains(&text) => None,
            _ => Some(err(at, format!("expected one of: {}", options.join(", ")))),
        },
        Shape::OrNull(inner) => {
            if value.is_null() {
                None
            } else {
                locate(value, inner, at)
            }
        }
        Shape::List(inner) => match value.as_array() {
            None => Some(err(at, "expected an array")),
            Some(items) => {
                items.iter().enumerate().find_map(|(position, item)| locate(item, inner, &format!("{at}[{position}]")))
            }
        },
        Shape::Object(members) => {
            let Some(map) = value.as_object() else {
                return Some(if at.is_empty() {
                    err(at, "the document must be a JSON object")
                } else {
                    err(at, "expected an object")
                });
            };
            for (name, item) in map {
                match members.iter().find(|(member_name, _, _)| member_name == name) {
                    Some((_, _, member)) => {
                        if let Some(problem) = locate(item, member, &member_path(at, name)) {
                            return Some(problem);
                        }
                    }
                    None => return Some(unknown_member(at, name)),
                }
            }
            members
                .iter()
                .find(|(name, required, _)| *required && !map.contains_key(*name))
                .map(|(name, _, _)| err(member_path(at, name), "missing"))
        }
    }
}

/// The hash of a kind of commitment an `indexed_commitments[]` entry names: its width, and how the
/// commitment is built from it.
#[derive(Clone, Copy)]
enum IndexedHash {
    /// A `HASH160`.
    Hash160(fn([u8; HASH160_LEN]) -> Lookup),
    /// A `SHA256`.
    Sha256(fn([u8; SHA256_LEN]) -> Lookup),
}

/// Widths of the two hashes, in bytes.
const HASH160_LEN: usize = 20;
const SHA256_LEN: usize = 32;

/// The kinds of commitment `indexed_commitments[].lookup` names: the one table the parser, the shape
/// and the error text read.
const INDEXED_LOOKUPS: [(&str, IndexedHash); 5] = [
    ("key_hash", IndexedHash::Hash160(Lookup::KeyHash)),
    ("wrapped_key_hash", IndexedHash::Hash160(Lookup::WrappedKeyHash)),
    ("script_hash", IndexedHash::Hash160(Lookup::ScriptHash)),
    ("wrapped_script_hash", IndexedHash::Hash160(Lookup::WrappedScriptHash)),
    ("script_sha256", IndexedHash::Sha256(Lookup::ScriptSha256)),
];

/// The names of [`INDEXED_LOOKUPS`].
const INDEXED_LOOKUP_NAMES: [&str; INDEXED_LOOKUPS.len()] = indexed_lookup_names();

const fn indexed_lookup_names() -> [&'static str; INDEXED_LOOKUPS.len()] {
    let mut names = [""; INDEXED_LOOKUPS.len()];
    let mut position = 0;
    while position < names.len() {
        names[position] = INDEXED_LOOKUPS[position].0;
        position += 1;
    }
    names
}

/// The table names `indexed_commitments[].table` accepts, as [`IndexTable::file_name`] writes them.
const INDEX_TABLE_NAMES: [&str; IndexTable::ALL.len()] = index_table_names();

const fn index_table_names() -> [&'static str; IndexTable::ALL.len()] {
    let mut names = [""; IndexTable::ALL.len()];
    let mut position = 0;
    while position < names.len() {
        names[position] = IndexTable::ALL[position].file_name();
        position += 1;
    }
    names
}

/// Turns a failed strict parse into a located error that repeats nothing of
/// the document.
fn explain(text: &str, error: &serde_json::Error) -> FactsError {
    let position = format!("line {}, column {}", error.line(), error.column());
    let value: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(_) => return err(position, "not valid JSON, or nested too deeply"),
    };
    if let Some(problem) = locate(&value, &DOCUMENT, "") {
        return problem;
    }
    if error.to_string().starts_with("duplicate field") {
        return err(position, "a member appears twice in the same object");
    }
    err(position, "not a valid facts document")
}

/// Counts of what a facts document contains.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactsCounts {
    /// Unspent outputs listed.
    pub utxos: usize,
    /// Script entries listed.
    pub scripts: usize,
    /// Published key entries listed.
    pub published_keys: usize,
    /// Published key entries ignored because they are not valid points.
    pub ignored_keys: usize,
    /// Revealed script entries listed.
    pub revealed_scripts: usize,
    /// Revealed leaf entries listed.
    pub revealed_leaves: usize,
    /// Raw transactions listed.
    pub transactions: usize,
    /// Records of a chain-wide index listed.
    pub indexed_commitments: usize,
    /// Unspent outputs a transaction waiting in the mempool spends, as the server said: never
    /// evidence (no proof of a mempool exists), read by the plan to name them.
    pub mempool_spends: usize,
    /// Unused scripts of the wallet a transaction waiting in the mempool pays, as the server said:
    /// never evidence, read by the plan, which takes none of them as a new address.
    pub mempool_pays: usize,
}

/// What a facts document says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactsMeta {
    /// The `format` field.
    pub format: String,
    /// The network.
    pub network: Network,
    /// The tip the facts were read at.
    pub tip: ChainTip,
    /// History coverage.
    pub history: History,
    /// Whether BIP 360 is active at the tip.
    pub bip360_active: bool,
    /// Free text describing how the facts were produced.
    pub source: Option<String>,
    /// Entry counts.
    pub counts: FactsCounts,
    /// Where the facts come from, when the document says.
    pub provenance: Option<Provenance>,
}

/// A parsed facts document.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ParsedFacts {
    /// The facts, ready for the classifier.
    pub index: EvidenceIndex,
    /// What the document says about itself.
    pub meta: FactsMeta,
}

/// The largest virtual size a waiting transaction of `mempool_spends` may have: four million weight
/// units, the most a block holds (BIP 141), in virtual bytes.
const MAX_WAITING_VSIZE: u64 = 1_000_000;

/// Lengths of a public key, in bytes: x-only (BIP 340), compressed SEC, uncompressed or hybrid SEC.
const XONLY_KEY_LEN: usize = 32;
const COMPRESSED_KEY_LEN: usize = 33;
const UNCOMPRESSED_KEY_LEN: usize = 65;

fn hex_bytes(at: &str, hex: &str) -> Result<Vec<u8>, FactsError> {
    Vec::<u8>::from_hex(hex).map_err(|_| err(at, "not an even-length hexadecimal string"))
}

fn hex32(at: &str, hex: &str) -> Result<[u8; 32], FactsError> {
    let bytes = hex_bytes(at, hex)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| err(at, "must be 32 bytes"))
}

fn txid(at: &str, hex: &str) -> Result<Txid, FactsError> {
    if hex.len() != 64 {
        return Err(err(at, "a transaction id is 64 hexadecimal characters"));
    }
    Txid::from_str(hex).map_err(|_| err(at, "not a transaction id"))
}

fn check_height(at: &str, height: u32, tip: &ChainTip) -> Result<(), FactsError> {
    if height > tip.height {
        return Err(err(at, format!("height {height} is above the tip height {}", tip.height)));
    }
    Ok(())
}

/// The transaction an entry names by its optional `txid` and `height`, given together or not at all.
fn optional_ref(
    at: &str,
    txid_text: Option<&str>,
    height: Option<u32>,
    tip: &ChainTip,
) -> Result<Option<TxRef>, FactsError> {
    match (txid_text, height) {
        (None, None) => Ok(None),
        (Some(txid_text), Some(height)) => {
            check_height(&format!("{at}.height"), height, tip)?;
            Ok(Some(TxRef { txid: txid(&format!("{at}.txid"), txid_text)?, height }))
        }
        _ => Err(err(at, "txid and height must be given together")),
    }
}

/// Parses the network names this tool accepts.
#[must_use]
pub fn parse_network(name: &str) -> Option<Network> {
    match name {
        "bitcoin" => Some(Network::Bitcoin),
        "testnet" => Some(Network::Testnet),
        "testnet4" => Some(Network::Testnet4),
        "signet" => Some(Network::Signet),
        "regtest" => Some(Network::Regtest),
        _ => None,
    }
}

/// The name of a network as this tool writes it.
#[must_use]
pub fn network_name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "bitcoin",
        Network::Testnet => "testnet",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

/// One `scripts[]` entry, kept until the listed transactions are counted.
struct Declared {
    entry: usize,
    script_pubkey: ScriptBuf,
    tx_count: Option<u64>,
    spend_count: Option<u64>,
    first_spend: Option<TxRef>,
}

/// One `transactions[]` entry, decoded.
struct Listed {
    at: String,
    tx: Transaction,
    txref: TxRef,
    prevouts: Vec<Option<ScriptBuf>>,
}

/// What the listed transactions show about one `scriptPubKey`.
#[derive(Default)]
struct Listing {
    /// Inputs that spend an output with this script.
    spends: u64,
    /// The earliest of those spends, by height then transaction id.
    earliest_spend: Option<TxRef>,
    /// Listed transactions that fund or spend this script.
    txids: BTreeSet<Txid>,
}

fn earlier(candidate: &TxRef, current: &TxRef) -> bool {
    (candidate.height, candidate.txid.to_byte_array()) < (current.height, current.txid.to_byte_array())
}

/// The `utxos[]` entries, read, and the entry that lists each outpoint.
struct UnspentList {
    utxos: Vec<Utxo>,
    entry_of: BTreeMap<OutPoint, usize>,
}

/// The `transactions[]` entries, decoded, and the entry that lists each transaction id.
struct TransactionList {
    listed: Vec<Listed>,
    entry_of: BTreeMap<Txid, usize>,
}

/// The tip, checked: a 64-character block hash.
fn parse_tip(tip: &TipDoc) -> Result<ChainTip, FactsError> {
    if tip.hash.len() != 64 {
        return Err(err("tip.hash", "a block hash is 64 hexadecimal characters"));
    }
    let hash = BlockHash::from_str(&tip.hash).map_err(|_| err("tip.hash", "not a block hash"))?;
    Ok(ChainTip { height: tip.height, hash })
}

/// The unspent outputs: each outpoint once, each value and their sum at most 21 million bitcoin, no
/// height above the tip.
fn parse_utxos(entries: &[UtxoDoc], tip: &ChainTip) -> Result<UnspentList, FactsError> {
    let mut list = UnspentList { utxos: Vec::with_capacity(entries.len()), entry_of: BTreeMap::new() };
    let mut total = Amount::ZERO;
    for (entry, utxo) in entries.iter().enumerate() {
        let at = format!("utxos[{entry}]");
        let outpoint = OutPoint::from_str(&utxo.outpoint)
            .map_err(|_| err(format!("{at}.outpoint"), "expected <txid>:<output index>"))?;
        if list.entry_of.insert(outpoint, entry).is_some() {
            return Err(err(format!("{at}.outpoint"), "listed twice"));
        }
        let value = Amount::from_sat(utxo.value_sats);
        if value > Amount::MAX_MONEY {
            return Err(err(format!("{at}.value_sats"), "above 21,000,000 BTC"));
        }
        total = total
            .checked_add(value)
            .filter(|sum| *sum <= Amount::MAX_MONEY)
            .ok_or_else(|| err(format!("{at}.value_sats"), "the unspent outputs add up to more than 21,000,000 BTC"))?;
        check_height(&format!("{at}.height"), utxo.height, tip)?;
        let script_pubkey = ScriptBuf::from_bytes(hex_bytes(&format!("{at}.script_pubkey"), &utxo.script_pubkey)?);
        list.utxos.push(Utxo { outpoint, value, script_pubkey, height: utxo.height });
    }
    Ok(list)
}

/// The outputs a transaction waiting in the mempool spends, as a server said: never evidence of
/// anything, only read by the plan to name the outputs a waiting transaction already spends. Each
/// names an output of `utxos[]`, once; a fee and a virtual size come together, the same for each
/// output the same transaction spends. Returns how many there are.
fn check_mempool_spends(entries: &[MempoolSpendDoc], unspent: &UnspentList) -> Result<usize, FactsError> {
    let mut pending = BTreeSet::new();
    let mut fee_and_size_of: BTreeMap<Txid, (u64, u64)> = BTreeMap::new();
    for (entry, spend) in entries.iter().enumerate() {
        let at = format!("mempool_spends[{entry}]");
        let outpoint = OutPoint::from_str(&spend.outpoint)
            .map_err(|_| err(format!("{at}.outpoint"), "expected <txid>:<output index>"))?;
        if !unspent.entry_of.contains_key(&outpoint) {
            return Err(err(format!("{at}.outpoint"), "names no output of utxos[]"));
        }
        if !pending.insert(outpoint) {
            return Err(err(format!("{at}.outpoint"), "listed twice"));
        }
        let spender = txid(&format!("{at}.txid"), &spend.txid)?;
        let (fee_sats, vsize) = match (spend.fee_sats, spend.vsize) {
            (None, None) => continue,
            (Some(fee_sats), Some(vsize)) => (fee_sats, vsize),
            (Some(_), None) => return Err(err(format!("{at}.vsize"), "required with fee_sats")),
            (None, Some(_)) => return Err(err(format!("{at}.fee_sats"), "required with vsize")),
        };
        if Amount::from_sat(fee_sats) > Amount::MAX_MONEY {
            return Err(err(format!("{at}.fee_sats"), "more than 21,000,000 BTC"));
        }
        if vsize == 0 || vsize > MAX_WAITING_VSIZE {
            return Err(err(format!("{at}.vsize"), format!("must be from 1 to {MAX_WAITING_VSIZE}")));
        }
        let said_before = fee_and_size_of.insert(spender, (fee_sats, vsize));
        if said_before.is_some_and(|earlier_pair| earlier_pair != (fee_sats, vsize)) {
            return Err(err(format!("{at}.fee_sats"), "another fee or size than an entry of the same txid"));
        }
    }
    Ok(entries.len())
}

/// The unused scripts of the wallet a waiting transaction pays: each pair once. Returns how many
/// there are.
fn check_mempool_pays(entries: &[MempoolPayDoc]) -> Result<usize, FactsError> {
    let mut paid = BTreeSet::new();
    for (entry, payment) in entries.iter().enumerate() {
        let at = format!("mempool_pays[{entry}]");
        let script = hex_bytes(&format!("{at}.script_pubkey"), &payment.script_pubkey)?;
        let spender = txid(&format!("{at}.txid"), &payment.txid)?;
        if !paid.insert((script, spender)) {
            return Err(err(at, "listed twice"));
        }
    }
    Ok(entries.len())
}

/// The `scripts[]` entries: each script once, a first spend only with a positive spend count.
fn parse_declared_scripts(entries: &[ScriptDoc], tip: &ChainTip) -> Result<Vec<Declared>, FactsError> {
    let mut declared = Vec::with_capacity(entries.len());
    let mut seen_scripts = BTreeSet::new();
    for (entry, script) in entries.iter().enumerate() {
        let at = format!("scripts[{entry}]");
        let script_pubkey = ScriptBuf::from_bytes(hex_bytes(&format!("{at}.script_pubkey"), &script.script_pubkey)?);
        if !seen_scripts.insert(script_pubkey.clone()) {
            return Err(err(format!("{at}.script_pubkey"), "listed twice"));
        }
        let first_spend = match (script.spend_count, &script.first_spend) {
            (None, Some(_)) => return Err(err(format!("{at}.first_spend"), "given without spend_count")),
            (Some(0), Some(_)) => return Err(err(format!("{at}.first_spend"), "given with a spend_count of 0")),
            (_, Some(first)) => {
                check_height(&format!("{at}.first_spend.height"), first.height, tip)?;
                let first_txid = txid(&format!("{at}.first_spend.txid"), &first.txid)?;
                Some(TxRef { txid: first_txid, height: first.height })
            }
            (_, None) => None,
        };
        declared.push(Declared {
            entry,
            script_pubkey,
            tx_count: script.tx_count,
            spend_count: script.spend_count,
            first_spend,
        });
    }
    Ok(declared)
}

/// Records the `published_keys[]` entries; returns how many there are and how many were ignored
/// as not valid points.
fn add_published_keys(
    entries: &[KeyDoc],
    tip: &ChainTip,
    index: &mut EvidenceIndex,
) -> Result<(usize, usize), FactsError> {
    let mut seen_keys = BTreeSet::new();
    let mut ignored = 0;
    for (entry, key) in entries.iter().enumerate() {
        let at = format!("published_keys[{entry}]");
        let bytes = hex_bytes(&format!("{at}.key"), &key.key)?;
        if !matches!(bytes.len(), XONLY_KEY_LEN | COMPRESSED_KEY_LEN | UNCOMPRESSED_KEY_LEN) {
            return Err(err(format!("{at}.key"), "a public key is 32, 33 or 65 bytes"));
        }
        let at_ref = optional_ref(&at, key.txid.as_deref(), key.height, tip)?;
        if !seen_keys.insert((bytes.clone(), at_ref)) {
            return Err(err(&at, "repeats an earlier entry: same key, txid and height"));
        }
        // A 32-byte entry is an x-only key (BIP 362, "Terminology").
        let is_recorded = index.publish_key(&bytes, KeyForms::SecOrXOnly, at_ref);
        if !is_recorded {
            ignored += 1;
        }
    }
    Ok((entries.len(), ignored))
}

/// Records the `revealed_scripts[]` entries; returns how many there are.
fn add_revealed_scripts(
    entries: &[RevealedScriptDoc],
    tip: &ChainTip,
    index: &mut EvidenceIndex,
) -> Result<usize, FactsError> {
    let mut seen_revealed = BTreeSet::new();
    for (entry, revealed) in entries.iter().enumerate() {
        let at = format!("revealed_scripts[{entry}]");
        let script = hex_bytes(&format!("{at}.script"), &revealed.script)?;
        let at_ref = optional_ref(&at, revealed.txid.as_deref(), revealed.height, tip)?;
        if !seen_revealed.insert((script.clone(), at_ref)) {
            return Err(err(&at, "repeats an earlier entry: same script, txid and height"));
        }
        index.reveal_script(&script, at_ref);
    }
    Ok(entries.len())
}

/// Records the `revealed_leaves[]` entries; returns how many there are.
fn add_revealed_leaves(entries: &[LeafDoc], tip: &ChainTip, index: &mut EvidenceIndex) -> Result<usize, FactsError> {
    let mut seen_leaves = BTreeSet::new();
    for (entry, revealed) in entries.iter().enumerate() {
        let at = format!("revealed_leaves[{entry}]");
        if revealed.path.len() > MAX_PATH_LEN {
            return Err(err(format!("{at}.path"), format!("more than {MAX_PATH_LEN} hashes")));
        }
        let mut path = Vec::with_capacity(revealed.path.len());
        for (step, hash) in revealed.path.iter().enumerate() {
            path.push(hex32(&format!("{at}.path[{step}]"), hash)?);
        }
        let script = hex_bytes(&format!("{at}.script"), &revealed.script)?;
        let leaf = RevealedLeaf::new(revealed.leaf_version, script, path)
            .map_err(|leaf_error| err(format!("{at}.leaf_version"), leaf_error.to_string()))?;
        let at_ref = optional_ref(&at, revealed.txid.as_deref(), revealed.height, tip)?;
        if !seen_leaves.insert((leaf.clone(), at_ref)) {
            return Err(err(&at, "repeats an earlier entry: same leaf, path, txid and height"));
        }
        index.reveal_leaf(&leaf, at_ref);
    }
    Ok(entries.len())
}

/// The `transactions[]` entries, decoded: each id matches its transaction and is listed once, one
/// prevout script per input, null only for a coinbase input.
fn parse_transactions(entries: &[TxDoc], tip: &ChainTip) -> Result<TransactionList, FactsError> {
    let mut list = TransactionList { listed: Vec::with_capacity(entries.len()), entry_of: BTreeMap::new() };
    for (entry, listed) in entries.iter().enumerate() {
        let at = format!("transactions[{entry}]");
        let declared_txid = txid(&format!("{at}.txid"), &listed.txid)?;
        check_height(&format!("{at}.height"), listed.height, tip)?;
        let bytes = hex_bytes(&format!("{at}.hex"), &listed.hex)?;
        let tx: Transaction = deserialize(&bytes).map_err(|decode_error| {
            err(format!("{at}.hex"), format!("not a serialized transaction: {decode_error}"))
        })?;
        if tx.compute_txid() != declared_txid {
            return Err(err(format!("{at}.txid"), "does not match the transaction"));
        }
        if list.entry_of.insert(declared_txid, entry).is_some() {
            return Err(err(format!("{at}.txid"), "listed twice"));
        }
        if listed.prevout_scripts.len() != tx.input.len() {
            return Err(err(
                format!("{at}.prevout_scripts"),
                format!("{} entries for {} inputs", listed.prevout_scripts.len(), tx.input.len()),
            ));
        }
        let mut prevouts = Vec::with_capacity(listed.prevout_scripts.len());
        for (input_index, (prevout, input)) in listed.prevout_scripts.iter().zip(&tx.input).enumerate() {
            let prevout_at = format!("{at}.prevout_scripts[{input_index}]");
            match prevout {
                Some(hex) => prevouts.push(Some(ScriptBuf::from_bytes(hex_bytes(&prevout_at, hex)?))),
                None if input.previous_output.is_null() => prevouts.push(None),
                None => return Err(err(prevout_at, "null is allowed only for a coinbase input")),
            }
        }
        let txref = TxRef { txid: declared_txid, height: listed.height };
        list.listed.push(Listed { at, tx, txref, prevouts });
    }
    Ok(list)
}

/// Every output the listed transactions create, with the entry that creates it.
fn created_outputs(transactions: &TransactionList) -> BTreeMap<OutPoint, (usize, &TxOut)> {
    let mut created = BTreeMap::new();
    for (entry, listed) in transactions.listed.iter().enumerate() {
        for (vout, output) in (0u32..).zip(&listed.tx.output) {
            created.insert(OutPoint { txid: listed.txref.txid, vout }, (entry, output));
        }
    }
    created
}

/// Each unspent output a listed transaction creates has its script, value and height.
fn check_utxos_against_creations(
    unspent: &UnspentList,
    transactions: &TransactionList,
    created: &BTreeMap<OutPoint, (usize, &TxOut)>,
) -> Result<(), FactsError> {
    for (entry, utxo) in unspent.utxos.iter().enumerate() {
        let at = format!("utxos[{entry}]");
        let Some(&(creator, output)) = created.get(&utxo.outpoint) else {
            if let Some(&creator) = transactions.entry_of.get(&utxo.outpoint.txid) {
                return Err(err(format!("{at}.outpoint"), format!("transactions[{creator}] has no such output")));
            }
            continue;
        };
        let creator_at = &transactions.listed[creator].at;
        if output.script_pubkey != utxo.script_pubkey {
            return Err(err(format!("{at}.script_pubkey"), format!("differs from the output {creator_at} creates")));
        }
        if output.value != utxo.value {
            return Err(err(format!("{at}.value_sats"), format!("differs from the output {creator_at} creates")));
        }
        if transactions.listed[creator].txref.height != utxo.height {
            return Err(err(format!("{at}.height"), format!("differs from the height of {creator_at}")));
        }
    }
    Ok(())
}

/// No listed input spends an unspent output or an output another input spends; an input that
/// spends a listed output gives its script and comes no lower than it.
fn check_listed_spends(
    unspent: &UnspentList,
    transactions: &TransactionList,
    created: &BTreeMap<OutPoint, (usize, &TxOut)>,
) -> Result<(), FactsError> {
    let mut spent: BTreeMap<OutPoint, (usize, usize)> = BTreeMap::new();
    for (entry, listed) in transactions.listed.iter().enumerate() {
        for (input_index, input) in listed.tx.input.iter().enumerate() {
            let outpoint = input.previous_output;
            if outpoint.is_null() {
                continue;
            }
            if let Some(&utxo_entry) = unspent.entry_of.get(&outpoint) {
                return Err(err(
                    &listed.at,
                    format!("input {input_index} spends utxos[{utxo_entry}], which is listed as unspent"),
                ));
            }
            if let Some((other_entry, other_input)) = spent.insert(outpoint, (entry, input_index)) {
                return Err(err(
                    &listed.at,
                    format!("input {input_index} spends the same output as input {other_input} of transactions[{other_entry}]"),
                ));
            }
            let Some(&(creator, output)) = created.get(&outpoint) else {
                continue;
            };
            if listed.prevouts[input_index].as_ref() != Some(&output.script_pubkey) {
                return Err(err(
                    format!("{}.prevout_scripts[{input_index}]", listed.at),
                    format!("differs from the output it spends, created by transactions[{creator}]"),
                ));
            }
            if listed.txref.height < transactions.listed[creator].txref.height {
                return Err(err(
                    format!("{}.height", listed.at),
                    format!("below the height of transactions[{creator}], whose output input {input_index} spends"),
                ));
            }
        }
    }
    Ok(())
}

/// Records the evidence of every listed transaction, and returns the spends and transactions the
/// listing shows per script.
fn add_listed_evidence(
    transactions: &TransactionList,
    index: &mut EvidenceIndex,
) -> Result<BTreeMap<ScriptBuf, Listing>, FactsError> {
    let mut listing: BTreeMap<ScriptBuf, Listing> = BTreeMap::new();
    for listed in &transactions.listed {
        let prevout_refs: Vec<Option<&Script>> = listed.prevouts.iter().map(Option::as_deref).collect();
        index
            .add_transaction(&listed.tx, &prevout_refs, Some(listed.txref))
            .map_err(|extract_error| err(&listed.at, extract_error.to_string()))?;
        for (input, prevout) in listed.tx.input.iter().zip(&listed.prevouts) {
            if input.previous_output.is_null() {
                continue;
            }
            let Some(spent_script) = prevout else {
                continue;
            };
            let shown = listing.entry(spent_script.clone()).or_default();
            shown.spends += 1;
            let is_earliest = shown.earliest_spend.as_ref().is_none_or(|earliest| earlier(&listed.txref, earliest));
            if is_earliest {
                shown.earliest_spend = Some(listed.txref);
            }
            shown.txids.insert(listed.txref.txid);
        }
        for output in &listed.tx.output {
            listing.entry(output.script_pubkey.clone()).or_default().txids.insert(listed.txref.txid);
        }
    }
    Ok(listing)
}

/// A declared first spend agrees with the listed transactions: none spends the script earlier, and
/// a listed transaction it names spends the script at that height.
fn check_first_spend(
    at: &str,
    declared: &Declared,
    first: &TxRef,
    shown: Option<&Listing>,
    transactions: &TransactionList,
) -> Result<(), FactsError> {
    let earliest_listed = shown.and_then(|listing| listing.earliest_spend);
    if let Some(earliest) = earliest_listed.filter(|earliest| earliest.height < first.height) {
        return Err(err(
            format!("{at}.first_spend"),
            format!("a listed transaction spends this script at height {}, before it", earliest.height),
        ));
    }
    let Some(&entry) = transactions.entry_of.get(&first.txid) else {
        return Ok(());
    };
    let named = &transactions.listed[entry];
    let spends_the_script =
        named.tx.input.iter().zip(&named.prevouts).any(|(input, prevout)| {
            !input.previous_output.is_null() && prevout.as_ref() == Some(&declared.script_pubkey)
        });
    if !spends_the_script {
        return Err(err(
            format!("{at}.first_spend.txid"),
            format!("names {}, which spends no output with this script", named.at),
        ));
    }
    if named.txref.height != first.height {
        return Err(err(format!("{at}.first_spend.height"), format!("differs from the height of {}", named.at)));
    }
    Ok(())
}

/// Records the transaction and spend counts of every script: a declared count may exceed what the
/// listing shows (the listing need not be every transaction), never fall below it; a script the
/// listing shows and no entry declares gets the listing's counts.
fn record_counts(
    declared_scripts: &[Declared],
    mut listing: BTreeMap<ScriptBuf, Listing>,
    transactions: &TransactionList,
    index: &mut EvidenceIndex,
) -> Result<(), FactsError> {
    for declared in declared_scripts {
        let at = format!("scripts[{}]", declared.entry);
        let shown = listing.remove(&declared.script_pubkey);
        let listed_spends = shown.as_ref().map_or(0, |listing| listing.spends);
        let listed_txs = shown.as_ref().map_or(0, |listing| listing.txids.len() as u64);
        if let Some(tx_count) = declared.tx_count.filter(|tx_count| *tx_count < listed_txs) {
            return Err(err(
                format!("{at}.tx_count"),
                format!("{tx_count} is lower than the {listed_txs} listed transactions that fund or spend this script"),
            ));
        }
        if let Some(spend_count) = declared.spend_count.filter(|spend_count| *spend_count < listed_spends) {
            return Err(err(
                format!("{at}.spend_count"),
                format!(
                    "{spend_count} is lower than the {listed_spends} spends of this script in the listed transactions"
                ),
            ));
        }
        if let Some(first) = &declared.first_spend {
            check_first_spend(&at, declared, first, shown.as_ref(), transactions)?;
        }
        let shown_tx_count = (listed_txs > 0).then_some(listed_txs);
        if let Some(tx_count) = declared.tx_count.or(shown_tx_count) {
            index.set_tx_count(declared.script_pubkey.clone(), tx_count);
        }
        let shown_spend_count = (listed_spends > 0).then_some(listed_spends);
        if let Some(count) = declared.spend_count.or(shown_spend_count) {
            let first_spend = declared.first_spend.or(shown.and_then(|listing| listing.earliest_spend));
            index.set_spend_count(declared.script_pubkey.clone(), SpendCount { count, first_spend });
        }
    }
    for (script_pubkey, shown) in listing {
        index.set_tx_count(script_pubkey.clone(), shown.txids.len() as u64);
        if shown.spends > 0 {
            let count = SpendCount { count: shown.spends, first_spend: shown.earliest_spend };
            index.set_spend_count(script_pubkey, count);
        }
    }
    Ok(())
}

/// Records the unspent outputs, and the keys their scripts show.
fn add_unspent_outputs(utxos: Vec<Utxo>, index: &mut EvidenceIndex) {
    for utxo in utxos {
        // BIP 362, "Published": a key in a scriptPubKey of a confirmed transaction. An unspent
        // output of P2PK, bare multisig or P2TR shows its keys itself: they are published by the
        // transaction that created it, at its height, whether that transaction is listed or not.
        let created_by = Some(TxRef { txid: utxo.outpoint.txid, height: utxo.height });
        for x_coordinate in crate::extract::output_script_keys(utxo.script_pubkey.as_bytes()) {
            index.publish_x(&x_coordinate, created_by);
        }
        index.add_utxo(utxo);
    }
}

/// The commitment an `indexed_commitments[]` entry names: its kind first, then its hash, of the
/// width of that kind.
fn indexed_lookup(at: &str, record: &IndexedDoc) -> Result<Lookup, FactsError> {
    let kind = INDEXED_LOOKUPS.iter().find(|(name, _)| *name == record.lookup).map(|(_, kind)| *kind);
    let Some(kind) = kind else {
        return Err(err(format!("{at}.lookup"), format!("expected one of: {}", INDEXED_LOOKUP_NAMES.join(", "))));
    };
    let bytes = hex_bytes(&format!("{at}.hash"), &record.hash)?;
    let wrong_width = |width: usize| err(format!("{at}.hash"), format!("a {} is {width} bytes", record.lookup));
    let lookup = match kind {
        IndexedHash::Hash160(make) => {
            let hash = <[u8; HASH160_LEN]>::try_from(bytes.as_slice()).map_err(|_| wrong_width(HASH160_LEN))?;
            make(hash)
        }
        IndexedHash::Sha256(make) => {
            let hash = <[u8; SHA256_LEN]>::try_from(bytes.as_slice()).map_err(|_| wrong_width(SHA256_LEN))?;
            make(hash)
        }
    };
    Ok(lookup)
}

/// Records the `indexed_commitments[]` entries (a commitment disclosed at or below the index's
/// height); returns how many there are.
fn add_indexed_commitments(
    entries: &[IndexedDoc],
    tip: &ChainTip,
    index: &mut EvidenceIndex,
) -> Result<usize, FactsError> {
    let mut seen_indexed = BTreeSet::new();
    for (entry, record) in entries.iter().enumerate() {
        let at = format!("indexed_commitments[{entry}]");
        let lookup = indexed_lookup(&at, record)?;
        let table =
            IndexTable::from_file_name(&record.table).ok_or_else(|| err(format!("{at}.table"), "not a table"))?;
        check_height(&format!("{at}.index_height"), record.index_height, tip)?;
        if !index.index_record(lookup, table, record.index_height) {
            return Err(err(format!("{at}.table"), format!("{} does not hold a {}", record.table, record.lookup)));
        }
        if !seen_indexed.insert(lookup) {
            return Err(err(&at, "repeats an earlier entry: same lookup and hash"));
        }
    }
    Ok(entries.len())
}

/// The `provenance` member, checked: a known mode, bounded texts, no more neighbour scripts than
/// scripts.
fn parse_provenance(provenance: Option<Provenance>) -> Result<Option<Provenance>, FactsError> {
    let Some(provenance) = provenance else {
        return Ok(None);
    };
    if !PROVENANCE_MODES.contains(&provenance.mode.as_str()) {
        return Err(err("provenance.mode", format!("expected one of: {}", PROVENANCE_MODES.join(", "))));
    }
    let texts = [
        ("server_kind", Some(&provenance.server_kind)),
        ("server", Some(&provenance.server)),
        ("software", provenance.software.as_ref()),
    ];
    for (name, text) in texts {
        if text.is_some_and(|text| text.len() > MAX_PROVENANCE_TEXT) {
            return Err(err(format!("provenance.{name}"), format!("longer than {MAX_PROVENANCE_TEXT} bytes")));
        }
    }
    if provenance.neighbour_scripts_asked > provenance.scripts_asked {
        return Err(err("provenance.neighbour_scripts_asked", "above scripts_asked"));
    }
    Ok(Some(provenance))
}

/// Parses a facts document.
///
/// The members are read and checked in a fixed order (header, unspent outputs, mempool entries,
/// scripts, published keys, revealed scripts and leaves, transactions, then the agreement of the
/// transactions with the rest, the indexed commitments and the provenance), so that a document
/// with several problems is always refused at the same one.
///
/// # Errors
///
/// [`FactsError`], naming the first problem found and where it is.
pub fn parse_facts(text: &str) -> Result<ParsedFacts, FactsError> {
    let document: FactsDoc = serde_json::from_str(text).map_err(|parse_error| explain(text, &parse_error))?;
    if document.format != FACTS_FORMAT {
        return Err(err("format", format!("expected \"{FACTS_FORMAT}\"")));
    }
    let network = parse_network(&document.network)
        .ok_or_else(|| err("network", "expected bitcoin, testnet, testnet4, signet or regtest"))?;
    let tip = parse_tip(&document.tip)?;
    if document.source.as_ref().is_some_and(|source| source.len() > MAX_SOURCE_LEN) {
        return Err(err("source", format!("longer than {MAX_SOURCE_LEN} bytes")));
    }
    let mut index = EvidenceIndex::new(network, tip, document.history, document.bip360_active);
    let mut counts = FactsCounts::default();

    let unspent = parse_utxos(&document.utxos, &tip)?;
    counts.utxos = unspent.utxos.len();
    counts.mempool_spends = check_mempool_spends(&document.mempool_spends, &unspent)?;
    counts.mempool_pays = check_mempool_pays(&document.mempool_pays)?;
    let declared_scripts = parse_declared_scripts(&document.scripts, &tip)?;
    counts.scripts = declared_scripts.len();
    (counts.published_keys, counts.ignored_keys) = add_published_keys(&document.published_keys, &tip, &mut index)?;
    counts.revealed_scripts = add_revealed_scripts(&document.revealed_scripts, &tip, &mut index)?;
    counts.revealed_leaves = add_revealed_leaves(&document.revealed_leaves, &tip, &mut index)?;
    let transactions = parse_transactions(&document.transactions, &tip)?;
    counts.transactions = transactions.listed.len();

    // The listed transactions must agree with the unspent outputs and with each other.
    let created = created_outputs(&transactions);
    check_utxos_against_creations(&unspent, &transactions, &created)?;
    check_listed_spends(&unspent, &transactions, &created)?;
    let listing = add_listed_evidence(&transactions, &mut index)?;
    record_counts(&declared_scripts, listing, &transactions, &mut index)?;
    add_unspent_outputs(unspent.utxos, &mut index);
    counts.indexed_commitments = add_indexed_commitments(&document.indexed_commitments, &tip, &mut index)?;
    let provenance = parse_provenance(document.provenance)?;

    let meta = FactsMeta {
        format: document.format,
        network,
        tip,
        history: document.history,
        bip360_active: document.bip360_active,
        source: document.source,
        counts,
        provenance,
    };
    Ok(ParsedFacts { index, meta })
}
