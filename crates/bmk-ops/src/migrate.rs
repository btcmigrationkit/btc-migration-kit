//! The migration on values in memory: the plan (`bmk plan`), the PSBTs for a
//! signer (`bmk psbt`), a signer's answer read in any of its forms, the finalization held to the
//! plan (`bmk finalize`) and the check after the migration (`bmk after`).
//!
//! Every check of freshness reads the facts the report was computed from: a destination must be one
//! the same scan derived, given to it or the branch of a `<0;1>` descriptor given to it (so the facts
//! cover its window), the facts must hold the complete history, and each destination index the plan
//! takes must have no history and no published key.
//!
//! A partial history (a server's index of the wallet's scripts, from `bmk-facts` light, esplora or
//! wallet) proves a destination fresh only as far as that server says, since a server can leave a
//! transaction out. It is accepted when the caller asks for it ([`PlanRequest::accept_partial_history`])
//! and only under the conditions of [`partial_freshness`]; the plan then records it
//! ([`FRESH_PARTIAL`] in its context).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;

use bitcoin::absolute::Height;
use bitcoin::bip32::{ChildNumber, Xpub};
use bitcoin::consensus::encode::{deserialize, deserialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::{Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Weight};
use bmk_core::facts_json::{network_name, parse_network};
use bmk_core::hashes::{hash160, p2sh_p2wpkh_hash, p2sh_p2wsh_hash, sha256};
use bmk_core::keys::six_encodings;
use bmk_core::{ChainFacts as _, EvidenceIndex, Level};
use bmk_inputs::descriptors::{parse_descriptor, Deriver, SingleDescriptor, SingleForm};
use bmk_plan::{Candidate, Destination, Grouping, Kept, KeptReason, Options, Plan, PlannedOutput, PlannedTransaction};
use bmk_scan::{derivation_reach, DerivationReach, ScriptUse, MAX_DERIVATION_INDEX, MAX_GAP_LIMIT};
use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorType, DescriptorXKey, Wildcard};
use miniscript::psbt::{PsbtInputExt as _, PsbtOutputExt as _};
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey as _};
use serde_json::{json, Value};

use crate::{fail, input_error, Failure, EXIT_CHECKS, EXIT_FACTS, EXIT_INPUT, EXIT_USAGE};

/// How far the destination's history is searched for its last used index.
const USED_INDEX_SEARCH: u32 = 1_000;

/// How many unused addresses in a row a wallet reads past the last used one before it stops looking
/// (BIP 44, "Address gap limit": "If the software hits 20 unused addresses in a row, it expects there
/// are no used addresses beyond this point"). A restore of the seed reads that far too: a plan never
/// pays an address with this many unused ones before it on its chain.
pub const GAP_LIMIT: u32 = 20;

/// What Bitcoin Core asks a replacement to pay on top of the fees of what it replaces, in sat per
/// 1,000 virtual bytes of the replacement: its default `-incrementalrelayfee`
/// (`DEFAULT_INCREMENTAL_RELAY_FEE{100}`, src/policy/policy.h:48 at the tags v29.1 to v32.1; 1,000
/// at v29.0 and before).
pub const INCREMENTAL_RELAY_SAT_KVB: u64 = 100;

/// How the plan's destination was proven fresh: from a complete history (full mode).
pub const FRESH_COMPLETE: &str = "complete history";
/// How the plan's destination was proven fresh: from a server's index of a partial history, which the
/// user accepted (`--accept-partial-history`). The plan's context says so (`freshness`).
pub const FRESH_PARTIAL: &str = "server index, partial history, accepted by the user";

/// Why a key without its origin is refused before any PSBT is written, and what to give instead.
pub const NO_ORIGIN: &str = "its extended public key is given without its key origin [fingerprint/path], and is \
     not a master key: a signer that holds the recovery phrase finds its keys by the master fingerprint and their \
     paths, would find none in this PSBT, and would sign nothing. Give the wallet's descriptor with its key \
     origin, as the wallet exports it (Sparrow: the wallet's settings; Bitcoin Core: listdescriptors; a \
     Coldcard: its export menu), or write the origin before the key ([fingerprint/84h/0h/0h]zpub...); then \
     scan and plan again with it (the facts stay valid: the origin changes no address)";

/// The refusal of a partial history.
pub const PARTIAL_REFUSED: &str = "facts refused: a fresh destination can only be proven from a complete history";
/// What the refusal adds when the option could accept the facts (a server asked about the wallet's
/// scripts and their neighbours): the option, and its risk.
pub const PARTIAL_OPTION: &str = "; to accept this server's index of a partial history instead, give \
     --accept-partial-history (accept_partial_history in the API): a server can leave a transaction out, \
     so the destination is then fresh only as far as that server knows";

/// Weight units in a virtual byte (BIP 141: a transaction's virtual size is its weight divided by 4).
const WEIGHT_UNITS_PER_VBYTE: u64 = 4;
/// Virtual bytes in the kilo-virtual-byte of Bitcoin Core's relay fees (sat/kvB): a rate of 1 sat/vB
/// is 1,000 sat/kvB.
const VBYTES_PER_KVB: u64 = 1_000;
/// Weight units in the kilo-weight-unit `FeeRate` keeps a rate in (sat/kwu).
const WEIGHT_UNITS_PER_KWU: u64 = 1_000;
/// A rate of 1 sat/vB in sat/kwu: 1,000 weight units are 250 virtual bytes (BIP 141).
const SAT_KWU_PER_SAT_VB: u64 = WEIGHT_UNITS_PER_KWU / WEIGHT_UNITS_PER_VBYTE;
/// Tenths in a unit: the rate a refusal suggests is written to a tenth of a sat/vB.
const TENTHS_PER_UNIT: u64 = 10;
/// A rate of a tenth of a sat/vB in sat/kwu (25), as [`fee_rate`] keeps it.
const SAT_KWU_PER_TENTH_SAT_VB: u64 = SAT_KWU_PER_SAT_VB / TENTHS_PER_UNIT;
/// The decimal places a fee rate in sat/vB may have: its thousandths are sat/kvB, the unit of
/// Bitcoin Core's relay fees.
const FEE_RATE_DECIMAL_PLACES: usize = 3;

/// The length of a key's x-coordinate, and of a key written by it alone (BIP 340).
const X_ONLY_KEY_LENGTH: usize = 32;
/// The length of a compressed SEC 1 key: a parity byte, then its x-coordinate.
const COMPRESSED_KEY_LENGTH: usize = 33;
/// The length of an uncompressed or hybrid SEC 1 key: a prefix byte, then its x and y coordinates.
const UNCOMPRESSED_KEY_LENGTH: usize = 65;

/// The time between two blocks the main network aims at, in seconds: ten minutes (Bitcoin Core's
/// `consensus.nPowTargetSpacing`, src/kernel/chainparams.cpp).
const TARGET_BLOCK_SPACING_SECONDS: u64 = 600;
/// How many times the blocks of ten minutes since the genesis block a main-network tip may reach: the
/// chain has run at about one, twice leaves room for a clock or a chain ahead of it.
const TIP_REACH_FACTOR: u64 = 2;

/// The receive chain of an account (BIP 44: change 0, "external chain").
const RECEIVE_CHAIN: u32 = 0;
/// The change chain of an account (BIP 44: change 1, "internal chain").
const CHANGE_CHAIN: u32 = 1;

/// The bytes of the PSBT each frame of a UR code carries: the size `bmk psbt` has always written
/// (bmk-transport's README writes it too).
const UR_FRAGMENT_BYTES: usize = 120;
/// The mixed fountain frames a UR code adds after its pure fragments: none, the file goes with it.
const UR_EXTRA_FRAMES: usize = 0;
/// The largest QR code version of a `BBQr` part (bmk-transport's README writes the same).
const BBQR_MAX_VERSION: u8 = 12;
/// The length of a SHA-256 digest written in hexadecimal.
const SHA256_HEX_DIGITS: usize = 64;

/// The checksums of the descriptors the report's scan derived, every input's.
fn scanned_checksums(report: &Value) -> BTreeSet<String> {
    report_inputs(report)
        .flat_map(|input| input["descriptor_checksums"].as_array().into_iter().flatten())
        .filter_map(|checksum| checksum.as_str().map(str::to_string))
        .collect()
}

/// The inputs of a report's scan, in its order; none when it lists none.
fn report_inputs(report: &Value) -> impl Iterator<Item = &Value> {
    report["inputs"].as_array().into_iter().flatten()
}

/// The single miniscript descriptors of a descriptor argument, after checking the report scanned it.
fn scanned_singles(
    text: &str,
    network: Network,
    label: &str,
    scanned: &BTreeSet<String>,
) -> Result<Vec<Descriptor<DescriptorPublicKey>>, Failure> {
    let parsed = parse_descriptor(text, network, label).map_err(input_error)?;
    if !scanned.contains(&parsed.checksum) {
        return Err(fail(
            EXIT_INPUT,
            format!("{label} (checksum {}) is not one the report's scan derived", parsed.checksum),
        ));
    }
    Ok(miniscript_singles(parsed.singles))
}

/// The single descriptors `miniscript` reads, among `singles`.
fn miniscript_singles(singles: Vec<SingleDescriptor>) -> Vec<Descriptor<DescriptorPublicKey>> {
    singles
        .into_iter()
        .filter_map(|single| match single.form {
            SingleForm::Miniscript(descriptor) => Some(descriptor),
            _ => None,
        })
        .collect()
}

/// The single descriptors of each descriptor given to the plan (the wallet's and the destination),
/// by its checksum: what [`partial_freshness`] reads to count once a script two inputs of the scan
/// derive, and to derive again the chains of an input that holds the destination.
fn given_singles(request: &PlanRequest, network: Network) -> BTreeMap<String, Vec<SingleDescriptor>> {
    request
        .descriptors
        .iter()
        .map(String::as_str)
        .chain([request.destination])
        // The plan read each of them before, and refused any it could not: none is left out here.
        .filter_map(|text| parse_descriptor(text, network, "descriptor").ok())
        .map(|parsed| (parsed.checksum, parsed.singles))
        .collect()
}

/// Scripts with any history in the facts, the x-coordinates of the keys they list as published, and
/// those the listed transactions publish (outputs, inputs, revealed scripts and leaves).
struct Seen {
    /// The scripts with history: those listed, those the listed transactions spend from and pay.
    scripts: BTreeSet<ScriptBuf>,
    /// The x-coordinates of the keys the facts list as published.
    published_x: BTreeSet<[u8; 32]>,
    /// The x-coordinates of the keys the listed transactions publish.
    in_transactions_x: BTreeSet<[u8; 32]>,
}

/// A refusal of the facts: what in them cannot be read.
fn facts_refused(what: &str) -> Failure {
    fail(EXIT_FACTS, format!("facts refused: {what}"))
}

/// What the facts show was seen: refused on a script, a transaction or a key that cannot be read.
fn seen_in(facts: &Value) -> Result<Seen, Failure> {
    let mut scripts = scripts_listed(facts)?;
    let in_transactions_x = transactions_listed(facts, &mut scripts)?;
    let published_x = keys_published(facts)?;
    Ok(Seen { scripts, published_x, in_transactions_x })
}

/// The scripts the facts list (`scripts` and `utxos`).
fn scripts_listed(facts: &Value) -> Result<BTreeSet<ScriptBuf>, Failure> {
    let mut scripts = BTreeSet::new();
    for member in ["scripts", "utxos"] {
        for entry in facts[member].as_array().into_iter().flatten() {
            let hex = entry["script_pubkey"].as_str().ok_or_else(|| facts_refused("a script without script_pubkey"))?;
            scripts.insert(script_from_hex(hex)?);
        }
    }
    Ok(scripts)
}

/// A script the facts write in hexadecimal.
fn script_from_hex(hex: &str) -> Result<ScriptBuf, Failure> {
    let bytes = Vec::<u8>::from_hex(hex).map_err(|_| facts_refused("a script that is not hex"))?;
    Ok(ScriptBuf::from_bytes(bytes))
}

/// The x-coordinates of the keys the transactions the facts list publish; the scripts they spend
/// from and pay are added to `scripts`.
fn transactions_listed(facts: &Value, scripts: &mut BTreeSet<ScriptBuf>) -> Result<BTreeSet<[u8; 32]>, Failure> {
    let mut in_transactions_x = BTreeSet::new();
    for listed in facts["transactions"].as_array().into_iter().flatten() {
        let raw = Vec::<u8>::from_hex(listed["hex"].as_str().unwrap_or_default())
            .map_err(|_| facts_refused("a transaction that is not hex"))?;
        let transaction: Transaction =
            deserialize(&raw).map_err(|_| facts_refused("a transaction that does not decode"))?;
        let prevouts = prevout_scripts(listed)?;
        let prevout_refs: Vec<Option<&bitcoin::Script>> = prevouts.iter().map(Option::as_deref).collect();
        // A transaction whose spent scripts the facts do not give publishes what its outputs show.
        if let Ok(extracted) = bmk_core::extract::extract(&transaction, &prevout_refs) {
            in_transactions_x.extend(extracted.all_published_keys());
        }
        scripts.extend(prevouts.into_iter().flatten());
        scripts.extend(transaction.output.into_iter().map(|output| output.script_pubkey));
    }
    Ok(in_transactions_x)
}

/// The scripts a listed transaction spends from (`prevout_scripts`), none where the facts give no
/// text.
fn prevout_scripts(listed: &Value) -> Result<Vec<Option<ScriptBuf>>, Failure> {
    let mut prevouts = Vec::new();
    for entry in listed["prevout_scripts"].as_array().into_iter().flatten() {
        prevouts.push(entry.as_str().map(script_from_hex).transpose()?);
    }
    Ok(prevouts)
}

/// The x-coordinates of the keys the facts list as published (`published_keys`).
fn keys_published(facts: &Value) -> Result<BTreeSet<[u8; 32]>, Failure> {
    let mut published_x = BTreeSet::new();
    for published in facts["published_keys"].as_array().into_iter().flatten() {
        let raw = Vec::<u8>::from_hex(published["key"].as_str().unwrap_or_default())
            .map_err(|_| facts_refused("a key that is not hex"))?;
        // A text of another length is no key the kit reads: it publishes nothing.
        if let Some(x_coordinate) = x_coordinate_of(&raw) {
            published_x.insert(x_coordinate);
        }
    }
    Ok(published_x)
}

/// The x-coordinate of a key written x-only, compressed, uncompressed or hybrid; none for bytes of
/// another length.
fn x_coordinate_of(key: &[u8]) -> Option<[u8; 32]> {
    let x_only = match key.len() {
        X_ONLY_KEY_LENGTH => key,
        COMPRESSED_KEY_LENGTH | UNCOMPRESSED_KEY_LENGTH => key.get(1..=X_ONLY_KEY_LENGTH)?,
        _ => return None,
    };
    x_only.try_into().ok()
}

/// The x-coordinates of the keys `descriptor` uses at `index`.
fn xcoords_at(descriptor: &Descriptor<DescriptorPublicKey>, index: u32) -> Result<Vec<[u8; 32]>, Failure> {
    let secp = Secp256k1::verification_only();
    let definite = descriptor
        .at_derivation_index(index)
        .map_err(|error| fail(EXIT_INPUT, format!("destination index {index}: {error}")))?;
    let mut x_coordinates = Vec::new();
    definite.for_each_key(|key| {
        let (x_only, _parity) = key.derive_public_key(&secp).inner.x_only_public_key();
        x_coordinates.push(x_only.serialize());
        true
    });
    Ok(x_coordinates)
}

/// The script `descriptor` gives at `index`.
fn script_at(descriptor: &Descriptor<DescriptorPublicKey>, index: u32) -> Result<ScriptBuf, Failure> {
    let definite =
        descriptor.at_derivation_index(index).map_err(|error| fail(EXIT_INPUT, format!("index {index}: {error}")))?;
    Ok(definite.script_pubkey())
}

/// Labels by address and by outpoint.
type Labels = (BTreeMap<String, String>, BTreeMap<String, String>);

/// The clusters of a BIP 329 labels file (JSON lines): the labels of addresses and of outputs.
/// Other kinds of label are not read.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn clusters(text: &str) -> Result<Labels, Failure> {
    let mut by_address = BTreeMap::new();
    let mut by_output = BTreeMap::new();
    for (line_index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_number = line_index + 1;
        let entry: Value = serde_json::from_str(line)
            .map_err(|_| fail(EXIT_INPUT, format!("labels: line {line_number} is not JSON")))?;
        // A label written twice would be read as its last, where a person sees the first.
        if bmk_custody::member_written_twice(line).is_some() {
            return Err(fail(EXIT_INPUT, format!("labels: line {line_number} names a member twice")));
        }
        let (Some(kind), Some(reference), Some(label)) =
            (entry["type"].as_str(), entry["ref"].as_str(), entry["label"].as_str())
        else {
            continue;
        };
        match kind {
            "addr" => {
                by_address.insert(reference.to_string(), label.to_string());
            }
            "output" => {
                by_output.insert(reference.to_string(), label.to_string());
            }
            _ => {}
        }
    }
    Ok((by_address, by_output))
}

/// What `bmk plan` reads: the report and the facts it was computed from (as values), the wallet's
/// descriptors, the destination, the options, and the text of a BIP 329 labels file.
pub struct PlanRequest<'a> {
    /// `bitcoin`, `testnet`, `testnet4`, `signet` or `regtest`.
    pub network: &'a str,
    /// The exposure report (`exposure-report/1`), its digest checked.
    pub report: &'a Value,
    /// The text of the facts the report was computed from (`chain-facts/1`, as `bmk-facts` wrote
    /// it): its SHA-256 must be the one the report records. A complete history, or a partial one
    /// with [`PlanRequest::accept_partial_history`].
    pub facts: &'a str,
    /// The wallet's descriptors, each one the report's scan derived.
    pub descriptors: &'a [String],
    /// The destination: one ranged descriptor the report's scan derived, never `tr()`.
    pub destination: &'a str,
    /// The fee rate, at least [`MIN_FEE_RATE_SAT_KVB`]; [`fee_rate`] reads it as a person writes it
    /// in sat/vB (`4`, `0.5`).
    pub fee_rate: FeeRate,
    /// The highest fee of a transaction, in satoshis.
    pub max_fee: u64,
    /// One transaction per cluster of labels, so that no transaction links two of them.
    pub per_cluster: bool,
    /// Move the small outputs too (they stay by default: one may carry an inscription or a rune).
    pub include_small: bool,
    /// The text of a BIP 329 labels file, for the clusters.
    pub labels: Option<&'a str>,
    /// Accept facts with a partial history as proof that the destination is fresh, under the
    /// conditions of [`partial_freshness`]; without it, only a complete history is.
    pub accept_partial_history: bool,
    /// The texts of the earlier versions of this migration's plan (`migration-plan/1`), when it is
    /// made again once a transaction was sent: a fee bump, or the rest of a plan. Read from a
    /// server's partial history, the outputs the migration itself paid are `UNDETERMINED` like any
    /// other; every output on an address a transaction of these plans pays stays where it is, kept
    /// with the reason `paid_by_this_migration`. Each must hold its digest and be of the same network.
    pub earlier_plans: &'a [String],
}

/// A plan and what `bmk plan` says of it.
pub struct PlanResult {
    /// The plan (`migration-plan/1`), its digest included.
    pub value: Value,
    /// How many transactions it makes.
    pub transactions: usize,
    /// How many outputs move.
    pub moving: usize,
    /// How many outputs stay.
    pub kept: usize,
    /// What the person should know before signing, one sentence each: a transaction that links
    /// clusters, transactions cut by weight or by signature operations, a first sat that goes to the
    /// fee, an output a transaction waiting in the mempool spends (and whether this plan replaces it),
    /// a small output left on an address the plan spends from, facts that say nothing of the mempool.
    pub warnings: Vec<String>,
    /// How the destination was proven fresh: [`FRESH_COMPLETE`] or [`FRESH_PARTIAL`].
    pub freshness: &'static str,
}

/// The lowest fee rate a plan takes, in sat/kvB: 100, which is 0.1 sat/vB, the default minimum relay
/// fee of Bitcoin Core since its version 29.1 (`-minrelaytxfee`, `DEFAULT_MIN_RELAY_TX_FEE` in
/// `src/policy/policy.h`, still 100 in 32.1). A node that keeps the older default, 1,000 sat/kvB,
/// does not relay a transaction below 1 sat/vB, and a miner may not take it.
pub const MIN_FEE_RATE_SAT_KVB: u64 = 100;

/// Why a fee rate is refused: what to give.
const FEE_RATE_FORM: &str = "--fee-rate must be a number of sat/vB, a whole number or a decimal of at most three \
     places (4, 0.5, 1.25)";

/// A fee rate in sat/vB as a person writes it: a whole number or a decimal of at most three places
/// (`4`, `0.5`, `1.25`), at least 0.1 ([`MIN_FEE_RATE_SAT_KVB`]). The plan pays at least that rate:
/// the rate is kept in satoshis per 1,000 weight units, so a decimal that is not a multiple of
/// 0.004 sat/vB is rounded up to the next one (0.15 to 0.152); a whole number is kept as it is.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn fee_rate(text: &str) -> Result<FeeRate, Failure> {
    let trimmed = text.trim();
    let (whole, fraction) = match trimmed.split_once('.') {
        Some((whole, fraction)) if !fraction.is_empty() => (whole, fraction),
        Some(_) => return Err(fail(EXIT_USAGE, FEE_RATE_FORM)),
        None => (trimmed, ""),
    };
    let all_digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    let well_formed =
        !whole.is_empty() && all_digits(whole) && all_digits(fraction) && fraction.len() <= FEE_RATE_DECIMAL_PLACES;
    if !well_formed {
        return Err(fail(EXIT_USAGE, FEE_RATE_FORM));
    }
    let sat_kvb = sat_kvb_of(whole, fraction)?;
    if sat_kvb < MIN_FEE_RATE_SAT_KVB {
        return Err(below_min_relay());
    }
    Ok(FeeRate::from_sat_per_kwu(sat_kvb.div_ceil(WEIGHT_UNITS_PER_VBYTE)))
}

/// A rate of `whole`.`fraction` sat/vB in sat/kvB, both parts already checked to be digits and the
/// fraction of at most [`FEE_RATE_DECIMAL_PLACES`].
fn sat_kvb_of(whole: &str, fraction: &str) -> Result<u64, Failure> {
    // Thousandths of a sat/vB are sat/kvB: the fraction padded to three places counts them.
    let padded = format!("{fraction:0<FEE_RATE_DECIMAL_PLACES$}");
    let thousandths: u64 = padded.parse().map_err(|_| fail(EXIT_USAGE, FEE_RATE_FORM))?;
    let too_large = || fail(EXIT_USAGE, "--fee-rate is too large");
    let whole_sat_vb: u64 = whole.parse().map_err(|_| too_large())?;
    whole_sat_vb
        .checked_mul(VBYTES_PER_KVB)
        .and_then(|whole_sat_kvb| whole_sat_kvb.checked_add(thousandths))
        .ok_or_else(too_large)
}

fn below_min_relay() -> Failure {
    fail(
        EXIT_USAGE,
        "--fee-rate must be at least 0.1 sat/vB, the lowest rate a node relays by default (Bitcoin Core's \
         minrelaytxfee since 29.1)",
    )
}

/// The rate the plan's context records, in sat/vB: a whole number as before, or a decimal.
#[allow(clippy::cast_precision_loss)]
fn rate_in_context(rate: FeeRate) -> Value {
    let sat_kwu = rate.to_sat_per_kwu();
    if sat_kwu.is_multiple_of(SAT_KWU_PER_SAT_VB) {
        return json!(sat_kwu / SAT_KWU_PER_SAT_VB);
    }
    // A decimal is written as JSON writes a double: exact below 2^53 sat/kwu, far above any rate a
    // transaction pays; above it, the nearest double, as it always was.
    json!(sat_kwu as f64 / SAT_KWU_PER_SAT_VB as f64)
}

/// Checks what needs no input file: the network and the fee rate.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn precheck_plan(network: &str, fee_rate: FeeRate) -> Result<Network, Failure> {
    let network = crate::scan::network(network)?;
    if fee_rate.to_sat_per_kwu() < MIN_FEE_RATE_SAT_KVB.div_ceil(WEIGHT_UNITS_PER_VBYTE) {
        return Err(below_min_relay());
    }
    Ok(network)
}

/// Makes the plan as `bmk plan` makes it without `--keep-undetermined`: every output the report says
/// to migrate moves, those at `UNDETERMINED` included ([`plan_keeping`] with `keep_undetermined` false).
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn plan(request: &PlanRequest) -> Result<PlanResult, Failure> {
    plan_keeping(request, false)
}

/// What a plan does with the outputs at `UNDETERMINED`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UndeterminedOutputs {
    /// They move, as every output the report says to migrate.
    Move,
    /// They stay, every output of a script all of whose outputs are at that level.
    Keep,
}

/// How the destination was proven fresh.
#[derive(Clone, Copy)]
enum HistoryProof {
    /// From a complete history.
    Complete,
    /// From a server's index of a partial history, which the server was asked about for the
    /// destination's first `window` addresses ([`partial_freshness`]).
    Partial { window: u64 },
}

impl HistoryProof {
    /// Whether the proof is a server's partial history.
    fn is_partial(self) -> bool {
        matches!(self, Self::Partial { .. })
    }

    /// The words the plan's result gives this proof.
    fn freshness(self) -> &'static str {
        match self {
            Self::Complete => FRESH_COMPLETE,
            Self::Partial { .. } => FRESH_PARTIAL,
        }
    }
}

/// What a plan is made from, read from its request and checked.
struct CheckedRequest {
    /// The network of the request.
    network: Network,
    /// The earlier versions of the plan ([`PlanRequest::earlier_plans`]).
    earlier: Vec<PlanFile>,
    /// The facts the report was computed from.
    facts: Value,
    /// The single descriptors of the wallet's descriptors.
    wallet: Vec<Descriptor<DescriptorPublicKey>>,
    /// The destination: one ranged descriptor on an account's receive or change chain.
    destination: Descriptor<DescriptorPublicKey>,
    /// Every output of the report, in its order.
    candidates: Vec<Candidate>,
    /// What the facts show was seen.
    seen: Seen,
    /// How the destination is proven fresh.
    proof: HistoryProof,
}

/// Makes the plan; with `keep_undetermined`, the outputs at `UNDETERMINED` stay where they are,
/// every output of a script all of whose outputs are at that level, each one listed in the plan's
/// `kept` with the reason `undetermined`.
///
/// Read from a server's partial history, every output that commits to its key by a hash and whose
/// spend no server showed is `UNDETERMINED` (BIP 362), the coins a migration just moved included:
/// moving them by default would never end, each time at a fee, each time linking the wallet's
/// addresses. The outputs whose key the facts show (`EXPOSED_AT_REST`) move either way. The app
/// keeps them by default on a partial history, and moves them when the person asks (the local
/// API's `keep_undetermined`); `bmk plan` moves them unless given `--keep-undetermined`.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn plan_keeping(request: &PlanRequest, keep_undetermined: bool) -> Result<PlanResult, Failure> {
    let undetermined = if keep_undetermined { UndeterminedOutputs::Keep } else { UndeterminedOutputs::Move };
    let checked = checked_request(request)?;
    // What the server said waits in the mempool (never evidence): the outputs a waiting transaction
    // spends, and the unused scripts of the wallet one pays.
    let pending = mempool_spends(&checked.facts)?;
    let waiting_pays = mempool_pays(&checked.facts)?;
    let search = FreshIndexSearch::new(&checked, &waiting_pays);
    let first_new = search.first_new(&BTreeSet::new())?;
    let tip_height = lock_height(&checked.facts, checked.network)?;
    let grouping = if request.per_cluster { Grouping::OnePerCluster } else { Grouping::OneTransaction };
    let options = Options {
        fee_rate: request.fee_rate,
        max_fee: Amount::from_sat(request.max_fee),
        grouping,
        include_small: request.include_small,
        tip_height,
    };
    let held = Held::new(&checked.candidates, &checked.earlier, undetermined);
    let moving: Vec<Candidate> = checked
        .candidates
        .iter()
        .filter(|candidate| !held.scripts.contains(&candidate.script_pubkey))
        .cloned()
        .collect();
    let planning = Planning { moving: &moving, destination: &checked.destination, options: &options };
    let Planned { mut plan, first_new, replaced } = planning.plan_replacing(&search, &pending, first_new)?;
    check_gap_limit(first_new)?;
    keep_in_report_order(&mut plan, &checked.candidates, &held);
    let paid_while_waiting: BTreeSet<&ScriptBuf> = scripts_paid_while_waiting(&waiting_pays, &replaced).collect();
    check_outputs_fresh(&plan, &checked, &paid_while_waiting)?;
    let context = plan_context(request, &checked, first_new.first_fresh_index, tip_height);
    let value = plan.to_value_with(context);
    let moving_outputs: usize = plan.transactions.iter().map(|transaction| transaction.inputs.len()).sum();
    let warnings = plan_warnings(&plan, &checked, &pending, grouping);
    Ok(PlanResult {
        value,
        transactions: plan.transactions.len(),
        moving: moving_outputs,
        kept: plan.kept.len(),
        warnings,
        freshness: checked.proof.freshness(),
    })
}

/// Reads and checks what a plan is made from, in the order of its refusals: the network and the
/// fee rate, the earlier plans, the report's digest, the facts, their history, the wallet's
/// descriptors, the destination, the labels, the report's outputs, what the facts show, and, from a
/// partial history, the conditions of [`partial_freshness`].
fn checked_request(request: &PlanRequest) -> Result<CheckedRequest, Failure> {
    let network = precheck_plan(request.network, request.fee_rate)?;
    let earlier = read_earlier(request.earlier_plans, network)?;
    check_report_digest(request.report, "report")?;
    let facts = facts_of_report(request)?;
    let complete_history = facts["history"].as_str() == Some("complete");
    if !complete_history && !request.accept_partial_history {
        return Err(partial_history_refused(&facts));
    }
    let scanned = scanned_checksums(request.report);
    let wallet = wallet_singles(request, network, &scanned)?;
    let destination = scanned_destination(request, network, &scanned, &wallet)?;
    check_destination_path(&destination, network)?;
    let labels = match request.labels {
        Some(text) => clusters(text)?,
        None => Labels::default(),
    };
    let candidates = candidates_of(request.report, &wallet, &labels)?;
    let seen = seen_in(&facts)?;
    let proof = if complete_history {
        HistoryProof::Complete
    } else {
        HistoryProof::Partial { window: partial_window(request, network, &facts, &destination)? }
    };
    Ok(CheckedRequest { network, earlier, facts, wallet, destination, candidates, seen, proof })
}

/// Refuses a report whose digest is not the SHA-256 of its content; `what` names it.
fn check_report_digest(report: &Value, what: &str) -> Result<(), Failure> {
    let stated = report["digest"].as_str().unwrap_or_default();
    if bmk_scan::canonical::report_digest(report) != stated {
        return Err(fail(EXIT_INPUT, format!("{what} refused: its digest is not the SHA-256 of its content")));
    }
    Ok(())
}

/// The facts of the request, read as JSON, refused when they are not those the report was computed
/// from.
fn facts_of_report(request: &PlanRequest) -> Result<Value, Failure> {
    let facts_sha256 = bmk_core::hashes::sha256(request.facts.as_bytes()).to_lower_hex_string();
    let facts = crate::json_text(request.facts, "facts file", EXIT_FACTS)?;
    let named = request.report["facts"]["sha256"].as_str();
    if named != Some(facts_sha256.as_str()) {
        return Err(fail(
            EXIT_FACTS,
            format!(
                "facts refused: they are not those the report was computed from (the report names facts of \
                 SHA-256 {}, these are {facts_sha256})",
                digest_named(named)
            ),
        ));
    }
    Ok(facts)
}

/// The refusal of a partial history the request did not accept.
fn partial_history_refused(facts: &Value) -> Failure {
    // The option is named where it could apply; elsewhere the refusal is the one it always was.
    let option = if by_script_source(facts) { PARTIAL_OPTION } else { "" };
    fail(EXIT_FACTS, format!("{PARTIAL_REFUSED}{option}"))
}

/// The single descriptors of the wallet's descriptors, each one the report's scan derived.
fn wallet_singles(
    request: &PlanRequest,
    network: Network,
    scanned: &BTreeSet<String>,
) -> Result<Vec<Descriptor<DescriptorPublicKey>>, Failure> {
    let mut wallet = Vec::new();
    for (position, text) in request.descriptors.iter().enumerate() {
        let label = format!("descriptor {}", position + 1);
        wallet.extend(scanned_singles(text, network, &label, scanned)?);
    }
    Ok(wallet)
}

/// The destination the scan derived: one of the descriptors it was given, or a branch of one, the
/// receive chain `/0/*` of a wallet given as `<0;1>` (BIP 389), whose scripts the scan derived
/// under the wallet's checksum. It must be one ranged descriptor.
fn scanned_destination(
    request: &PlanRequest,
    network: Network,
    scanned: &BTreeSet<String>,
    wallet: &[Descriptor<DescriptorPublicKey>],
) -> Result<Descriptor<DescriptorPublicKey>, Failure> {
    let singles = match scanned_singles(request.destination, network, "destination", scanned) {
        Ok(singles) => singles,
        Err(not_scanned) => {
            let branch = wallet_branch(request.destination, network, wallet)?;
            vec![branch.ok_or(not_scanned)?]
        }
    };
    match singles.as_slice() {
        [single] if single.has_wildcard() => Ok(single.clone()),
        _ => Err(fail(EXIT_INPUT, "the destination must be one ranged descriptor with one derivation path")),
    }
}

/// The destination as a branch of the wallet's descriptors: its one single descriptor, when the
/// wallet's hold it.
fn wallet_branch(
    text: &str,
    network: Network,
    wallet: &[Descriptor<DescriptorPublicKey>],
) -> Result<Option<Descriptor<DescriptorPublicKey>>, Failure> {
    let parsed = parse_descriptor(text, network, "destination").map_err(input_error)?;
    match miniscript_singles(parsed.singles).as_slice() {
        [single] if wallet.contains(single) => Ok(Some(single.clone())),
        _ => Ok(None),
    }
}

/// Refuses a destination a wallet, and a restore of the seed, would not see: `tr()`, whose output
/// shows its key; addresses of another type than their account path's; a path under the coin type
/// of another network than `network`'s (BMK-PLAN-04); a path off the account's receive and change
/// chains.
fn check_destination_path(destination: &Descriptor<DescriptorPublicKey>, network: Network) -> Result<(), Failure> {
    if destination.desc_type() == DescriptorType::Tr {
        return Err(fail(EXIT_INPUT, bmk_plan::PlanError::DestinationExposedOnReceipt.to_string()));
    }
    if let Some((path, coin_type)) = bmk_inputs::account::off_coin_type(destination, network) {
        return Err(fail(
            EXIT_INPUT,
            format!(
                "the destination is under {path}, whose coin type is not the one of the network {network}: a \
                 wallet, and a restore of the seed, on {network} look under the coin type {coin_type}h only \
                 (SLIP-44: 0h on the main network, 1h on every test network), so the coins would be seen by none \
                 of them. Give the destination of an account under coin type {coin_type}h"
            ),
        ));
    }
    if let Some((path, kind)) = bmk_inputs::account::off_purpose(destination) {
        let given = bmk_inputs::account::type_name(destination).unwrap_or("another type");
        return Err(fail(
            EXIT_INPUT,
            format!(
                "the destination gives {given} addresses on the account path {path}, whose script type is {kind}: \
                 neither a wallet that follows this path nor a restore of the seed looks for {given} addresses \
                 there, so the coins would be seen by none of them. Give the destination of the account's own \
                 type, {kind}(...) on {path}, or a descriptor of another account of the wallet (wpkh on m/84h/..., \
                 sh(wpkh) on m/49h/..., pkh on m/44h/...)"
            ),
        ));
    }
    if let Some((path, account)) = off_chain(destination) {
        return Err(fail(
            EXIT_INPUT,
            format!(
                "the destination's addresses are on the path {path}, where neither a wallet that follows its \
                 account's path (BIP 44: m/purpose'/coin'/account'/change/index) nor a restore of the seed looks: \
                 they derive an account's receive chain (0) and change chain (1) only, so the coins would be seen \
                 by none of them. Give the destination on {account}/0/* (the receive chain) or {account}/1/*"
            ),
        ));
    }
    Ok(())
}

/// The report's outputs as the planner reads them, in the report's order.
fn candidates_of(
    report: &Value,
    wallet: &[Descriptor<DescriptorPublicKey>],
    labels: &Labels,
) -> Result<Vec<Candidate>, Failure> {
    report["outputs"].as_array().into_iter().flatten().map(|output| candidate_of(output, wallet, labels)).collect()
}

/// One output of the report as the planner reads it: its descriptor among the wallet's, and its
/// cluster, the label of the output or else of its address.
fn candidate_of(
    output: &Value,
    wallet: &[Descriptor<DescriptorPublicKey>],
    labels: &Labels,
) -> Result<Candidate, Failure> {
    let unreadable = || fail(EXIT_INPUT, "report refused: an output it lists cannot be read");
    let outpoint = OutPoint::from_str(output["outpoint"].as_str().ok_or_else(unreadable)?).map_err(|_| unreadable())?;
    let script_hex = output["script_pubkey"].as_str().ok_or_else(unreadable)?;
    let script_pubkey = ScriptBuf::from_bytes(Vec::<u8>::from_hex(script_hex).map_err(|_| unreadable())?);
    let level: Level = serde_json::from_value(output["level"].clone()).map_err(|_| unreadable())?;
    // A derivation index is 32 bits (BIP 32): a larger one is no index, refused rather than cut to
    // its low bits.
    let index = match output["source"]["derivation_index"].as_u64() {
        Some(index) => Some(u32::try_from(index).map_err(|_| unreadable())?),
        None => None,
    };
    let descriptor = wallet_descriptor_of(wallet, &script_pubkey, index);
    let (by_address, by_output) = labels;
    let address = output["address"].as_str().unwrap_or_default();
    let cluster = by_output.get(&outpoint.to_string()).or_else(|| by_address.get(address)).cloned();
    let value = Amount::from_sat(output["value_sats"].as_u64().ok_or_else(unreadable)?);
    Ok(Candidate { outpoint, value, script_pubkey, level, descriptor, cluster })
}

/// The descriptor of the wallet that gives `script_pubkey` at `index`, at that index. Of a script
/// written two ways, the writing that carries its keys' origins: a signer finds its key by them.
fn wallet_descriptor_of(
    wallet: &[Descriptor<DescriptorPublicKey>],
    script_pubkey: &ScriptBuf,
    index: Option<u32>,
) -> Option<Descriptor<DefiniteDescriptorKey>> {
    let derives = |descriptor: &Descriptor<DescriptorPublicKey>| derived_giving(descriptor, script_pubkey, index);
    wallet
        .iter()
        .filter(|descriptor| every_key_has_origin(descriptor))
        .find_map(derives)
        .or_else(|| wallet.iter().find_map(derives))
}

/// `descriptor` at `index` (at 0 when it has no wildcard), when it gives `script_pubkey` there.
fn derived_giving(
    descriptor: &Descriptor<DescriptorPublicKey>,
    script_pubkey: &ScriptBuf,
    index: Option<u32>,
) -> Option<Descriptor<DefiniteDescriptorKey>> {
    let at = if descriptor.has_wildcard() { index? } else { 0 };
    let definite = descriptor.at_derivation_index(at).ok()?;
    (definite.script_pubkey() == *script_pubkey).then_some(definite)
}

/// Whether every key of `descriptor` carries its origin, or is a master key.
fn every_key_has_origin(descriptor: &Descriptor<DescriptorPublicKey>) -> bool {
    descriptor.for_each_key(|key| !bmk_inputs::account::without_origin(key))
}

/// How many of the destination's addresses the server was asked about, under the conditions of
/// [`partial_freshness`].
fn partial_window(
    request: &PlanRequest,
    network: Network,
    facts: &Value,
    destination: &Descriptor<DescriptorPublicKey>,
) -> Result<u64, Failure> {
    let parsed = parse_descriptor(request.destination, network, "destination").map_err(input_error)?;
    let given = given_singles(request, network);
    partial_freshness(facts, request.facts, request.report, destination, &parsed.checksum, &given)
}

/// The first new index of the destination, and the last index its own chain used.
#[derive(Clone, Copy)]
struct FirstNew {
    /// Past the last index the destination's own chain used, and past the last one the wallet's
    /// descriptors that derive the same keys used.
    first_fresh_index: u32,
    /// The last index the destination's own chain used, if any.
    own_last: Option<u32>,
}

/// Where the plan's new addresses start, from what the facts show used and what a transaction
/// waiting in the mempool pays.
struct FreshIndexSearch<'a> {
    /// The destination.
    destination: &'a Descriptor<DescriptorPublicKey>,
    /// The wallet's descriptors that derive the destination's keys at the same indexes (the same
    /// chain of keys under another script type, or a multisig that holds them): an index one of them
    /// used is not new, though the destination's own script there has no history.
    same_keys: Vec<&'a Descriptor<DescriptorPublicKey>>,
    /// The scripts with history in the facts.
    seen_scripts: &'a BTreeSet<ScriptBuf>,
    /// The unused scripts of the wallet a transaction waiting in the mempool pays, with its txid.
    waiting_pays: &'a [(ScriptBuf, String)],
}

impl<'a> FreshIndexSearch<'a> {
    fn new(checked: &'a CheckedRequest, waiting_pays: &'a [(ScriptBuf, String)]) -> Self {
        let same_keys =
            checked.wallet.iter().filter(|descriptor| shares_keys(descriptor, &checked.destination)).collect();
        Self { destination: &checked.destination, same_keys, seen_scripts: &checked.seen.scripts, waiting_pays }
    }

    /// The first new index: past the last one the destination's own chain used, and past the last
    /// one the descriptors of the same keys used, a script a transaction waiting in the mempool pays
    /// counted as used unless this plan replaces that transaction (`replaced`: it spends an output
    /// that one spends).
    fn first_new(&self, replaced: &BTreeSet<String>) -> Result<FirstNew, Failure> {
        let mut used = self.seen_scripts.clone();
        used.extend(scripts_paid_while_waiting(self.waiting_pays, replaced).cloned());
        let own_last = last_used_index(self.destination, &used)?;
        let mut last = own_last;
        for descriptor in &self.same_keys {
            last = last.max(last_used_index(descriptor, &used)?);
        }
        let first_fresh_index = last.map_or(0, |last_used| last_used + 1);
        Ok(FirstNew { first_fresh_index, own_last })
    }
}

/// The scripts a transaction waiting in the mempool pays, but for the transactions `replaced`.
fn scripts_paid_while_waiting<'a>(
    waiting_pays: &'a [(ScriptBuf, String)],
    replaced: &'a BTreeSet<String>,
) -> impl Iterator<Item = &'a ScriptBuf> {
    waiting_pays.iter().filter(|(_, txid)| !replaced.contains(txid)).map(|(script, _)| script)
}

/// The lock time of every transaction: the height of the tip the facts were read at, which every
/// facts file gives (chain-facts/1); none if it is not a block height, which no chain reaches. On
/// the main network, a tip no chain can have reached by this computer's clock is refused.
fn lock_height(facts: &Value, network: Network) -> Result<Option<Height>, Failure> {
    let tip_height = facts["tip"]["height"]
        .as_u64()
        .and_then(|height| u32::try_from(height).ok())
        .and_then(|height| Height::from_consensus(height).ok());
    if network == Network::Bitcoin {
        check_tip_reachable(tip_height)?;
    }
    Ok(tip_height)
}

/// Refuses a main-network tip beyond twice the blocks of ten minutes since the genesis block (the
/// chain has run at about one). No node would take a transaction locked to it before that block.
/// Read through the kit's own sources, the tip's height is also read from its first transaction
/// (BIP 34), under the work the network asks.
fn check_tip_reachable(tip_height: Option<Height>) -> Result<(), Failure> {
    let genesis = u64::from(bitcoin::constants::genesis_block(Network::Bitcoin).header.time);
    // A clock set before 1970 is refused as such, never read as time 0 (which no tip could follow).
    let now = bmk_custody::unix_time_now().map_err(|problem| fail(EXIT_FACTS, format!("facts refused: {problem}")))?;
    let reach = now.saturating_sub(genesis) / TARGET_BLOCK_SPACING_SECONDS * TIP_REACH_FACTOR;
    let Some(height) = tip_height.filter(|height| u64::from(height.to_consensus_u32()) > reach) else {
        return Ok(());
    };
    Err(fail(
        EXIT_FACTS,
        format!(
            "facts refused: their tip, block {height}, is beyond what the main network can have reached by this \
             computer's clock (block {reach} at most), and the plan's lock time would keep its transactions \
             out of every block until then: the server overstated it, or this computer's clock is wrong"
        ),
    ))
}

/// The scripts whose outputs stay where they are, whatever the planner says.
struct Held<'a> {
    /// Every script held: the undetermined ones when they stay, and the migration's own.
    scripts: BTreeSet<&'a ScriptBuf>,
    /// The migration's own new addresses: a transaction of an earlier version of this plan pays
    /// them. Every output on one stays, whatever its level, and whichever transaction paid it.
    ours: BTreeSet<&'a ScriptBuf>,
}

impl<'a> Held<'a> {
    fn new(candidates: &'a [Candidate], earlier: &'a [PlanFile], undetermined: UndeterminedOutputs) -> Self {
        let mut scripts = match undetermined {
            UndeterminedOutputs::Keep => undetermined_scripts(candidates),
            UndeterminedOutputs::Move => BTreeSet::new(),
        };
        let ours = scripts_paid_by(earlier);
        scripts
            .extend(candidates.iter().map(|candidate| &candidate.script_pubkey).filter(|script| ours.contains(script)));
        Self { scripts, ours }
    }

    /// The line of `kept` of a candidate on a held script, with its reason.
    fn kept(&self, candidate: &Candidate) -> Option<Kept> {
        if !self.scripts.contains(&candidate.script_pubkey) {
            return None;
        }
        let reason = if self.ours.contains(&candidate.script_pubkey) {
            KeptReason::PaidByThisMigration
        } else {
            KeptReason::Undetermined
        };
        Some(Kept { outpoint: candidate.outpoint, reason })
    }
}

/// The scripts all of whose outputs are at `UNDETERMINED`: a script moves whole, so it stays as
/// undetermined only when none of its outputs is at another level.
fn undetermined_scripts(candidates: &[Candidate]) -> BTreeSet<&ScriptBuf> {
    let elsewhere: BTreeSet<&ScriptBuf> = candidates
        .iter()
        .filter(|candidate| candidate.level != Level::Undetermined)
        .map(|candidate| &candidate.script_pubkey)
        .collect();
    candidates.iter().map(|candidate| &candidate.script_pubkey).filter(|script| !elsewhere.contains(script)).collect()
}

/// The scripts the transactions of the earlier versions of a plan pay.
fn scripts_paid_by(earlier: &[PlanFile]) -> BTreeSet<&ScriptBuf> {
    earlier
        .iter()
        .flat_map(|plan| &plan.txs)
        .flat_map(|planned| &planned.unsigned.output)
        .map(|output| &output.script_pubkey)
        .collect()
}

/// What the planner is given, but for the first new index.
struct Planning<'a> {
    /// The outputs that move.
    moving: &'a [Candidate],
    /// The destination.
    destination: &'a Descriptor<DescriptorPublicKey>,
    /// The plan's options.
    options: &'a Options,
}

/// A plan, the first new index it was made from, and the waiting transactions it replaces.
struct Planned {
    plan: Plan,
    first_new: FirstNew,
    replaced: BTreeSet<String>,
}

impl Planning<'_> {
    /// The plan from `first_fresh_index`.
    fn plan_from(&self, first_fresh_index: u32) -> Result<Plan, Failure> {
        let destination = Destination { descriptor: self.destination.clone(), first_fresh_index };
        bmk_plan::plan(self.moving, &destination, self.options)
            .map_err(|error| fail(EXIT_INPUT, format!("no plan: {error}")))
    }

    /// The plan from `first_new`, made again from a later index when it replaces a waiting
    /// transaction whose payments were counted as used: at most one of the two confirms, so what
    /// they pay may be paid again.
    fn plan_replacing(
        &self,
        search: &FreshIndexSearch,
        pending: &BTreeMap<String, Waiting>,
        first_new: FirstNew,
    ) -> Result<Planned, Failure> {
        let plan = self.plan_from(first_new.first_fresh_index)?;
        // The outputs a plan spends do not depend on its destination indexes: the transactions it
        // replaces are the same from any first index.
        let replaced = replaced_by(&plan, pending);
        if replaced.is_empty() || search.waiting_pays.is_empty() {
            return Ok(Planned { plan, first_new, replaced });
        }
        let again = search.first_new(&replaced)?;
        if again.first_fresh_index == first_new.first_fresh_index {
            return Ok(Planned { plan, first_new, replaced });
        }
        let plan = self.plan_from(again.first_fresh_index)?;
        Ok(Planned { plan, first_new: again, replaced })
    }
}

/// The txids of the waiting transactions that spend an output the plan spends.
fn replaced_by(plan: &Plan, pending: &BTreeMap<String, Waiting>) -> BTreeSet<String> {
    plan.transactions
        .iter()
        .flat_map(|transaction| &transaction.inputs)
        .filter_map(|input| pending.get(&input.candidate.outpoint.to_string()))
        .map(|waiting| waiting.txid.clone())
        .collect()
}

/// Refuses a first new address beyond the gap limit of the destination's own chain: a wallet, and
/// a restore of the seed, stop looking after that many unused addresses in a row.
fn check_gap_limit(first_new: FirstNew) -> Result<(), Failure> {
    let first_fresh_index = first_new.first_fresh_index;
    let unused_before = first_fresh_index - first_new.own_last.map_or(0, |last_used| last_used + 1);
    if unused_before < GAP_LIMIT {
        return Ok(());
    }
    Err(fail(
        EXIT_INPUT,
        format!(
            "the destination's first new address would be index {first_fresh_index}, with {unused_before} unused \
             addresses before it on its chain: a wallet stops looking after {GAP_LIMIT} unused addresses in a row \
             (BIP 44's gap limit), so neither the wallet nor a restore of the seed would see the coins. A \
             descriptor of the wallet derives the same keys and used them up to index {}: give the destination \
             of another account, whose keys no descriptor of the wallet uses",
            first_fresh_index - 1
        ),
    ))
}

/// Lists every kept output in the report's order, when some scripts are held: the planner's own
/// reasons, the migration's own addresses, and the undetermined.
fn keep_in_report_order(plan: &mut Plan, candidates: &[Candidate], held: &Held) {
    if held.scripts.is_empty() {
        return;
    }
    let mut by_outpoint: BTreeMap<OutPoint, Kept> = plan.kept.drain(..).map(|kept| (kept.outpoint, kept)).collect();
    plan.kept = candidates
        .iter()
        .filter_map(|candidate| by_outpoint.remove(&candidate.outpoint).or_else(|| held.kept(candidate)))
        .collect();
}

/// Refuses a plan that pays a destination index that is not fresh.
fn check_outputs_fresh(
    plan: &Plan,
    checked: &CheckedRequest,
    paid_while_waiting: &BTreeSet<&ScriptBuf>,
) -> Result<(), Failure> {
    for output in plan.transactions.iter().flat_map(|transaction| &transaction.outputs) {
        check_output_fresh(output, checked, paid_while_waiting)?;
    }
    Ok(())
}

/// Refuses an output on a destination index the facts show used or whose key they show published,
/// one a transaction waiting in the mempool pays, or, from a partial history, one
/// [`partial_index_fresh`] refuses.
fn check_output_fresh(
    output: &PlannedOutput,
    checked: &CheckedRequest,
    paid_while_waiting: &BTreeSet<&ScriptBuf>,
) -> Result<(), Failure> {
    let keys = xcoords_at(&checked.destination, output.index)?;
    let published = keys.iter().any(|x_coordinate| checked.seen.published_x.contains(x_coordinate));
    if checked.seen.scripts.contains(&output.script_pubkey) || published {
        return Err(fail(
            EXIT_INPUT,
            format!("destination index {} is not fresh: the facts show it used or its key published", output.index),
        ));
    }
    if paid_while_waiting.contains(&output.script_pubkey) {
        return Err(fail(
            EXIT_INPUT,
            format!("destination index {} is not fresh: a transaction waiting in the mempool pays it", output.index),
        ));
    }
    if let HistoryProof::Partial { window } = checked.proof {
        partial_index_fresh(&checked.destination, output.index, &keys, window, &checked.seen)?;
    }
    Ok(())
}

/// The plan's context: what it was made from.
fn plan_context(
    request: &PlanRequest,
    checked: &CheckedRequest,
    first_fresh_index: u32,
    tip_height: Option<Height>,
) -> Value {
    let mut context = json!({
        "network": checked.network.to_string(),
        "report_digest": request.report["digest"],
        "destination": checked.destination.to_string(),
        "first_fresh_index": first_fresh_index,
        "fee_rate_sat_vb": rate_in_context(request.fee_rate),
        "max_fee_sats": request.max_fee,
        "lock_time": tip_height.map_or(0, Height::to_consensus_u32),
    });
    // A plan from a complete history is written as before; one from a partial history says so.
    if checked.proof.is_partial() {
        context["freshness"] = json!(FRESH_PARTIAL);
    }
    context
}

/// What the person should know before signing: the planner's warnings, then, said to the person
/// and kept out of the plan's file, what each transaction tells the chain, what the server said
/// waits in the mempool, and what a transaction shows of an address it leaves.
fn plan_warnings(
    plan: &Plan,
    checked: &CheckedRequest,
    pending: &BTreeMap<String, Waiting>,
    grouping: Grouping,
) -> Vec<String> {
    let mut warnings: Vec<String> = plan.warnings.iter().map(ToString::to_string).collect();
    let context = WarningContext { pending, proof: checked.proof, grouping };
    for (position, transaction) in plan.transactions.iter().enumerate() {
        warnings.extend(context.of_transaction(position, transaction));
    }
    let facts = &checked.facts;
    let mempool_unread =
        facts.get("mempool_spends").is_none() && facts.get("mempool_pays").is_none() && !reads_mempool(facts);
    if mempool_unread {
        warnings.push(MEMPOOL_UNREAD.to_string());
    }
    warnings
}

/// What the warnings of a transaction of the plan read.
struct WarningContext<'a> {
    /// The outputs a transaction waiting in the mempool spends.
    pending: &'a BTreeMap<String, Waiting>,
    /// How the destination was proven fresh.
    proof: HistoryProof,
    /// How the transactions are cut.
    grouping: Grouping,
}

impl WarningContext<'_> {
    /// The warnings of transaction `position`: the addresses it links and the waiting transactions
    /// it conflicts with.
    fn of_transaction(&self, position: usize, transaction: &PlannedTransaction) -> Vec<String> {
        let mut warnings = Vec::new();
        let addresses: BTreeSet<&ScriptBuf> =
            transaction.inputs.iter().map(|input| &input.candidate.script_pubkey).collect();
        if addresses.len() > 1 {
            warnings.push(links_addresses(position, addresses.len(), self.proof, self.grouping));
        }
        warnings.extend(self.spent_in_mempool(position, transaction));
        // The small outputs it leaves on an address whose key it shows are the plan's own warning
        // (bmk_plan::Warning::ShowsKeyOfKept), in its file and covered by its digest.
        warnings
    }

    /// One warning per waiting transaction that spends an output transaction `position` spends.
    fn spent_in_mempool(&self, position: usize, transaction: &PlannedTransaction) -> Vec<String> {
        let mut by_spender: BTreeMap<&str, (Vec<String>, &Waiting)> = BTreeMap::new();
        for input in &transaction.inputs {
            let outpoint = input.candidate.outpoint.to_string();
            if let Some(waiting) = self.pending.get(&outpoint) {
                let (outpoints, _) = by_spender.entry(waiting.txid.as_str()).or_insert_with(|| (Vec::new(), waiting));
                outpoints.push(outpoint);
            }
        }
        if by_spender.is_empty() {
            return Vec::new();
        }
        let waiting: Vec<&Waiting> = by_spender.values().map(|(_, waiting)| *waiting).collect();
        let verdict = replacement_verdict(&waiting, transaction.fee.to_sat(), transaction.weight);
        by_spender
            .iter()
            .map(|(spender, (outpoints, _))| spent_in_mempool(position, outpoints, spender, &verdict))
            .collect()
    }
}

/// What a transaction that spends several addresses tells the chain, in the words of the site's page.
/// Read through a server, no output can be shown safe to leave: every address holding coins moves.
fn links_addresses(transaction: usize, addresses: usize, proof: HistoryProof, grouping: Grouping) -> String {
    let mut warning = format!(
        "transaction {transaction} spends {addresses} addresses: moving several addresses in one transaction tells \
         the chain they belong together, for anyone to see from then on"
    );
    let one_transaction = grouping == Grouping::OneTransaction;
    if proof.is_partial() && one_transaction {
        warning.push_str(
            "; read through a server, a public one included, no output can be shown safe to leave, so every \
             address holding coins moves: the whole wallet goes together",
        );
    }
    if one_transaction {
        warning.push_str(
            "; to keep addresses apart, label them (BIP 329) and plan one transaction per label (--labels and \
             --per-cluster; labels and per_cluster in the API)",
        );
    }
    warning
}

/// The largest virtual size of a transaction, a whole block's: 4,000,000 weight units (BIP 141's
/// `MAX_BLOCK_WEIGHT`) are 1,000,000 virtual bytes.
const MAX_BLOCK_VBYTES: u64 = 1_000_000;

/// A transaction waiting in the mempool that spends an output of the facts, as the server said:
/// its txid, and its fee and virtual size when the source could count them (`mempool_spends`).
struct Waiting {
    txid: String,
    fee: Option<u64>,
    vsize: Option<u64>,
}

/// The outputs a transaction waiting in the mempool already spends, by outpoint: what the server
/// said when the facts were read (`mempool_spends`, written by `bmk-facts esplora` and `light`). Not
/// evidence: nothing proves what a mempool holds, and it changes.
fn mempool_spends(facts: &Value) -> Result<BTreeMap<String, Waiting>, Failure> {
    let unreadable = || facts_refused("an entry of mempool_spends cannot be read");
    let mut spends = BTreeMap::new();
    for entry in facts["mempool_spends"].as_array().into_iter().flatten() {
        let outpoint =
            OutPoint::from_str(entry["outpoint"].as_str().ok_or_else(unreadable)?).map_err(|_| unreadable())?;
        let txid = Txid::from_str(entry["txid"].as_str().ok_or_else(unreadable)?).map_err(|_| unreadable())?;
        // A fee above all the bitcoin there is, or a size above a block's, is no mempool's: the
        // server's entry is refused rather than counted.
        let fee = entry["fee_sats"].as_u64();
        if fee.is_some_and(|fee_sats| fee_sats > Amount::MAX_MONEY.to_sat()) {
            return Err(unreadable());
        }
        let vsize = entry["vsize"].as_u64().filter(|vsize| *vsize > 0);
        if vsize.is_some_and(|vbytes| vbytes > MAX_BLOCK_VBYTES) {
            return Err(unreadable());
        }
        spends.insert(outpoint.to_string(), Waiting { txid: txid.to_string(), fee, vsize });
    }
    Ok(spends)
}

/// The unused scripts of the wallet that a transaction waiting in the mempool pays, with that
/// transaction's txid: what the server said when the facts were read (`mempool_pays`). Not
/// evidence; a plan counts them as used when it chooses its new addresses.
fn mempool_pays(facts: &Value) -> Result<Vec<(ScriptBuf, String)>, Failure> {
    let unreadable = || facts_refused("an entry of mempool_pays cannot be read");
    let mut pays = Vec::new();
    for entry in facts["mempool_pays"].as_array().into_iter().flatten() {
        let script =
            Vec::<u8>::from_hex(entry["script_pubkey"].as_str().ok_or_else(unreadable)?).map_err(|_| unreadable())?;
        let txid = Txid::from_str(entry["txid"].as_str().ok_or_else(unreadable)?).map_err(|_| unreadable())?;
        pays.push((ScriptBuf::from_bytes(script), txid.to_string()));
    }
    Ok(pays)
}

/// Whether the facts come from a server that lists what waits in its mempool for the wallet's
/// scripts: an Esplora or an Electrum server (`bmk-facts esplora` and `light`), which name it in
/// `mempool_spends` and `mempool_pays`, and say nothing when nothing waits.
fn reads_mempool(facts: &Value) -> bool {
    by_script_source(facts) && matches!(facts["provenance"]["server_kind"].as_str(), Some("electrum" | "esplora"))
}

/// What a plan says when its facts say nothing of the mempool.
const MEMPOOL_UNREAD: &str = "the facts say nothing of what waits in the mempool (read from a node's blocks, from \
     a wallet, or written without it): a migration to this destination sent earlier and still waiting for a \
     block is not counted, and this plan would pay its new addresses again; if one waits, let it confirm, then \
     read the facts again";

/// The least fee a transaction of `vsize` virtual bytes pays to replace the transactions waiting in
/// the mempool whose fees and virtual sizes are `waiting`, as Bitcoin Core 32.1 asks by default
/// (`MemPoolAccept::ReplacementChecks`, src/validation.cpp:981, and `PaysForRBF`, src/policy/rbf.cpp:100,
/// at the tag v32.1): at least their fees (rule 3), plus [`INCREMENTAL_RELAY_SAT_KVB`] of its own
/// size, rounded up (rule 4, `CFeeRate::GetFee`, src/policy/feerate.cpp:21), and at a higher rate
/// than each (the feerate diagram must improve: for a transaction with nothing else waiting in its
/// cluster, a higher rate and a higher fee). A transaction waiting that spends their outputs would
/// ask its fee too.
/// The fees and sizes come from the facts, which no one checks: the sums saturate at `u64::MAX`, a
/// minimum no fee reaches, rather than overflow.
pub fn replacement_minimum(waiting: &[(u64, u64)], vsize: u64) -> u64 {
    let fees = waiting.iter().map(|(fee, _)| *fee).fold(0, u64::saturating_add);
    let own_size = incremental_fee(vsize);
    let higher_rate = waiting.iter().map(|&(fee, size)| fee_at_rate_of(fee, size, vsize).saturating_add(1));
    higher_rate.fold(fees.saturating_add(own_size), u64::max)
}

/// What [`INCREMENTAL_RELAY_SAT_KVB`] asks of `vsize` virtual bytes, rounded up.
fn incremental_fee(vsize: u64) -> u64 {
    INCREMENTAL_RELAY_SAT_KVB.saturating_mul(vsize).div_ceil(VBYTES_PER_KVB)
}

/// The fee of `vsize` virtual bytes at the rate of a transaction of `size` virtual bytes that pays
/// `fee`, rounded down (a size of 0 counted as 1); `u64::MAX` past what 64 bits hold.
fn fee_at_rate_of(fee: u64, size: u64, vsize: u64) -> u64 {
    // In 128 bits the product cannot overflow; a quotient past 64 bits is a fee no plan pays.
    let fee_at_rate = u128::from(fee) * u128::from(vsize) / u128::from(size.max(1));
    u64::try_from(fee_at_rate).unwrap_or(u64::MAX)
}

/// The end of the sentence that names a waiting transaction a transaction of the plan conflicts with:
/// whether it replaces it, when the facts give the waiting fees and sizes, and what it takes otherwise.
fn replacement_verdict(waiting: &[&Waiting], fee: u64, weight: Weight) -> String {
    let vsize = weight.to_vbytes_ceil();
    let own_size = incremental_fee(vsize);
    let known: Option<Vec<(u64, u64)>> = waiting.iter().map(|spender| Some((spender.fee?, spender.vsize?))).collect();
    let Some(known) = known else {
        return format!(
            "this plan replaces it (the fee bump) only if it pays at least the waiting transaction's fee plus \
             {own_size} sats for its own size, at a higher rate (what Bitcoin Core 32.1 asks of a replacement): a \
             smaller raise is refused"
        );
    };
    let minimum = replacement_minimum(&known, vsize);
    let fees = known.iter().map(|(spender_fee, _)| *spender_fee).fold(0, u64::saturating_add);
    if fee >= minimum {
        return format!(
            "this plan replaces it (the fee bump): it pays {fee} sats, at least the {fees} sats of what it replaces \
             plus {own_size} sats for its own size, at a higher rate, as Bitcoin Core 32.1 asks of a replacement"
        );
    }
    format!(
        "this plan does not pay enough to replace it: Bitcoin Core 32.1 takes a replacement only if it pays at \
         least {minimum} sats here (the {fees} sats of what it replaces, plus {own_size} sats for its own size, \
         at a higher rate), and this plan pays {fee}: make it again at {} sat/vB or more",
        tenths_written(least_tenths(minimum, weight))
    )
}

/// The least rate, in tenths of a sat/vB, at which the plan pays at least `fee` for `weight`.
///
/// A rate whose fee is past what 64 bits hold counts as paying any fee, so the search always has an
/// answer: at worst the first such rate.
fn least_tenths(fee: u64, weight: Weight) -> u64 {
    let fee_paid_at = |tenths: u64| {
        let rate = FeeRate::from_sat_per_kwu(SAT_KWU_PER_TENTH_SAT_VB.saturating_mul(tenths));
        rate.fee_wu(weight).map_or(u64::MAX, Amount::to_sat)
    };
    least_value_that_holds(1, u64::MAX, |tenths| fee_paid_at(tenths) >= fee)
}

/// The least value of `lowest..=highest` at which `holds` is true, for a `holds` that is false up
/// to some value and true from it on (the fee paid grows with the rate); `highest` when it holds
/// nowhere below. Each step halves the range left, so the search asks `holds` at most 64 times
/// whatever the bounds: walking one value at a time from a guess took 10^17 steps for a fee near
/// the largest 64 bits hold, where the fee's computation runs past 64 bits for every rate near it.
fn least_value_that_holds(lowest: u64, highest: u64, mut holds: impl FnMut(u64) -> bool) -> u64 {
    let mut low = lowest;
    let mut high = highest;
    while low < high {
        let middle = low + (high - low) / 2;
        if holds(middle) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low
}

/// A rate in tenths of a sat/vB, as a person writes it.
fn tenths_written(tenths: u64) -> String {
    if tenths.is_multiple_of(TENTHS_PER_UNIT) {
        return (tenths / TENTHS_PER_UNIT).to_string();
    }
    format!("{}.{}", tenths / TENTHS_PER_UNIT, tenths % TENTHS_PER_UNIT)
}

/// The outputs of a transaction of the plan that a transaction waiting in the mempool already spends.
fn spent_in_mempool(transaction: usize, outpoints: &[String], spender: &str, verdict: &str) -> String {
    format!(
        "transaction {transaction} spends {}, which {spender}, a transaction waiting in the mempool, already spends \
         (as the server said when the facts were read): if that is a payment you made, this plan would replace \
         it at a higher fee and the payment would not happen: wait until it confirms, then read the facts again; \
         if it is this migration's own transaction, still waiting, {verdict}",
        outpoints.join(", ")
    )
}

/// The last index of the ranged `descriptor` whose script is among `used` (those with history in
/// the facts, and those a transaction waiting in the mempool pays), searched up to
/// [`USED_INDEX_SEARCH`]; none for a descriptor without a wildcard.
fn last_used_index(
    descriptor: &Descriptor<DescriptorPublicKey>,
    used: &BTreeSet<ScriptBuf>,
) -> Result<Option<u32>, Failure> {
    if !descriptor.has_wildcard() {
        return Ok(None);
    }
    let mut last = None;
    for index in 0..USED_INDEX_SEARCH {
        if used.contains(&script_at(descriptor, index)?) {
            last = Some(index);
        }
    }
    Ok(last)
}

/// Whether the ranged `descriptor` derives a key of the destination's at the same index: the same
/// chain of keys under another script type, or a multisig that holds one of them.
fn shares_keys(descriptor: &Descriptor<DescriptorPublicKey>, destination: &Descriptor<DescriptorPublicKey>) -> bool {
    if !descriptor.has_wildcard() {
        return false;
    }
    // Keys that cannot be derived at index 0 are no keys the two could share.
    let (Ok(own_keys), Ok(destination_keys)) = (xcoords_at(descriptor, 0), xcoords_at(destination, 0)) else {
        return false;
    };
    own_keys.iter().any(|key| destination_keys.contains(key))
}

/// For a single-key destination whose key path starts with the purpose of BIP 44, 49, 84 or 86: the
/// path of its addresses, and its account's, when that path is not an account's receive or change
/// chain (m/purpose'/coin'/account'/0 or 1, then the address index), the only two chains a wallet,
/// and a restore of the seed, derive. A key without its origin names no path. The path is read by
/// the inputs' own rule ([`bmk_inputs::account::key_path`]), the one `off_purpose` and
/// `off_coin_type` read.
fn off_chain(destination: &Descriptor<DescriptorPublicKey>) -> Option<(String, String)> {
    let single_key = matches!(
        destination.desc_type(),
        DescriptorType::Pkh | DescriptorType::Wpkh | DescriptorType::ShWpkh | DescriptorType::Tr
    );
    if !single_key {
        return None;
    }
    let mut found = None;
    destination.for_each_key(|key| {
        if let DescriptorPublicKey::XPub(xpub) = key {
            let steps = bmk_inputs::account::key_path(key);
            if let Some(paths) = off_chain_paths(&steps, xpub.wildcard) {
                found = Some(paths);
            }
        }
        true
    });
    found
}

/// The path of an extended key's addresses (`steps`, then `wildcard`) and its account's, when it
/// starts with an account's purpose and is not on its receive or change chain.
fn off_chain_paths(steps: &[ChildNumber], wildcard: Wildcard) -> Option<(String, String)> {
    let account_purpose = steps.first().is_some_and(bmk_inputs::account::is_account_purpose);
    if !account_purpose || on_account_chain(steps, wildcard) {
        return None;
    }
    let addresses_path = format!("{}/*", bmk_inputs::account::written_path(steps));
    Some((addresses_path, bmk_inputs::account::account_path(steps)))
}

/// Whether `steps`, then an unhardened wildcard, are an account's receive or change chain:
/// m/purpose'/coin'/account'/0 or 1, then the address index.
fn on_account_chain(steps: &[ChildNumber], wildcard: Wildcard) -> bool {
    let [purpose, coin, account, chain] = steps else {
        return false;
    };
    let account_hardened = [purpose, coin, account].iter().all(|step| step.is_hardened());
    let receive_or_change = matches!(chain, ChildNumber::Normal { index: RECEIVE_CHAIN | CHANGE_CHAIN });
    account_hardened && receive_or_change && wildcard == Wildcard::Unhardened
}

/// The conditions under which a partial history proves a destination fresh, checked before the plan
/// is made; returns how many of the destination's addresses the server was asked about.
///
/// 1. The facts come from a source that asks a server about the wallet's scripts and about their
///    neighbour scripts (the other encodings and wrappers of their keys): `bmk-facts` light,
///    esplora or wallet, with the neighbours.
/// 2. The server was asked about the scripts the report's scan derived, no fewer and no more, and the
///    kit knows which of the destination's addresses the server was asked about (the returned
///    window): the destination was scanned as a descriptor of its own, or it is a chain of a
///    descriptor the scan was given, the receive chain `/0/*` of a wallet read as `<0;1>` from a
///    device's export or from an extended public key, whose chains the plan derives again as the scan
///    did (the private `chain_window`). A script two inputs of the scan derive is counted once, as the server
///    was asked about it once: an input whose single descriptors (`given`, by checksum) another input
///    derives too, such as the destination given beside the `<0;1>` wallet whose receive chain it is,
///    adds none ([`bmk_scan::scripts_counted_by_inputs`]). A script written two ways, which the
///    inputs' numbers cannot show (an address list beside its descriptor, a chain with and without its
///    key origin), is counted once by the scan, which then gives the distinct number in the report
///    (`distinct_scripts`). When the numbers differ and the report gives none, the refusal names the
///    inputs the plan was not given, if any, before it says that the facts and the scan read different
///    scripts.
/// 3. The user declared no disclosure of the destination's extended public key (`bmk scan
///    --disclosed-xpub`): a key given to a third party lets it see, or pay, every address.
///
/// Then, for each destination index the plan takes: the index is past the last one the destination's
/// own chain used (and the last one any descriptor of the wallet that derives the same keys used),
/// within the gap limit of that chain, and within the window; the address and every other form of
/// its key have no transaction the server listed, and the key appears in none.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn partial_freshness(
    facts: &Value,
    facts_text: &str,
    report: &Value,
    destination: &Descriptor<DescriptorPublicKey>,
    destination_checksum: &str,
    given: &BTreeMap<String, Vec<SingleDescriptor>>,
) -> Result<u64, Failure> {
    let asked = scripts_asked(facts)?;
    check_scripts_counted(report, given, asked)?;
    let window = destination_window(facts_text, report, given, destination, destination_checksum)?;
    check_destination_undisclosed(report, destination)?;
    Ok(window)
}

/// The refusal of a partial history, saying `what` does not hold.
fn partial_refused(what: &str) -> Failure {
    fail(EXIT_FACTS, format!("partial history refused: {what}"))
}

/// How many scripts the server was asked about.
#[derive(Clone, Copy)]
struct ScriptsAsked {
    /// Every script: the wallet's and their neighbours.
    all: u64,
    /// The neighbour scripts alone.
    neighbours: u64,
}

/// How many scripts the facts say the server was asked about; refused when they come from no server
/// asked about the wallet's scripts one by one, or when it was asked about no neighbour script.
fn scripts_asked(facts: &Value) -> Result<ScriptsAsked, Failure> {
    if !by_script_source(facts) {
        return Err(partial_refused(
            "it is accepted only from a server asked about the wallet's scripts and their neighbour scripts \
             (bmk-facts light, esplora or wallet); these facts do not come from one",
        ));
    }
    let provenance = &facts["provenance"];
    let all = provenance["scripts_asked"].as_u64().unwrap_or(0);
    let neighbours = provenance["neighbour_scripts_asked"].as_u64().unwrap_or(0);
    if neighbours == 0 {
        return Err(partial_refused(
            "the server was asked about no neighbour script (read without them, or no output to move): \
             read the facts again with the neighbours",
        ));
    }
    Ok(ScriptsAsked { all, neighbours })
}

/// One input of the scan: how many scripts it derived, and its single descriptors when every
/// descriptor it names was given to the plan.
type InputScripts<'a> = (u64, Option<Vec<&'a SingleForm>>);

/// Refuses facts whose server was not asked about the scripts the report's scan derived, no fewer
/// and no more; the refusal names first the inputs of the scan the plan was not given, if any.
fn check_scripts_counted(
    report: &Value,
    given: &BTreeMap<String, Vec<SingleDescriptor>>,
    asked: ScriptsAsked,
) -> Result<(), Failure> {
    let inputs: Vec<InputScripts> = report_inputs(report)
        .map(|input| (input["scripts"].as_u64().unwrap_or(0), forms_given(input, given)))
        .collect();
    let distinct = report["distinct_scripts"].as_u64();
    let derived = distinct.unwrap_or_else(|| bmk_scan::scripts_counted_by_inputs(&inputs));
    if asked.all.checked_sub(asked.neighbours) == Some(derived) {
        return Ok(());
    }
    let wallet_scripts = asked.all.saturating_sub(asked.neighbours);
    // An input of the scan whose descriptors the plan was not given: the plan cannot tell which of
    // its scripts another input derives too, and counts them all. Say so before blaming the facts.
    let not_given = inputs_not_given(report, &inputs);
    if distinct.is_none() && !not_given.is_empty() {
        return Err(partial_refused(&format!(
            "the server was asked about {wallet_scripts} wallet scripts and the report's scan derived {derived}, \
             counted without knowing which scripts of {} (not given to bmk plan) another input derives too: give \
             bmk plan every descriptor, descriptor file and extended public key given to bmk scan (--descriptor, \
             --descriptor-file, --xpub), so that it counts once a script two of them derive",
            not_given.join(", ")
        )));
    }
    let counted = match distinct {
        Some(_) => "each counted once",
        None => "with every input of the scan given to bmk plan",
    };
    Err(partial_refused(&format!(
        "the server was asked about {wallet_scripts} wallet scripts and the report's scan derived {derived}, \
         {counted}: the facts and the scan read different scripts; read the facts and scan the wallet with the \
         same inputs and the same gap limit"
    )))
}

/// The single descriptors of an input of the scan, when it names descriptors and every one of them
/// was given to the plan.
fn forms_given<'a>(input: &Value, given: &'a BTreeMap<String, Vec<SingleDescriptor>>) -> Option<Vec<&'a SingleForm>> {
    let checksums = input["descriptor_checksums"].as_array().filter(|checksums| !checksums.is_empty())?;
    let mut forms = Vec::new();
    for checksum in checksums {
        let singles = given.get(checksum.as_str()?)?;
        forms.extend(singles.iter().map(|single| &single.form));
    }
    Some(forms)
}

/// The labels of the inputs of the scan that name descriptors the plan was not given.
fn inputs_not_given<'a>(report: &'a Value, inputs: &[InputScripts]) -> Vec<&'a str> {
    report_inputs(report)
        .zip(inputs)
        .filter(|(input, (_, forms))| forms.is_none() && names_descriptors(input))
        .filter_map(|(input, _)| input["label"].as_str())
        .collect()
}

/// Whether an input of the scan names at least one descriptor.
fn names_descriptors(input: &Value) -> bool {
    input["descriptor_checksums"].as_array().is_some_and(|checksums| !checksums.is_empty())
}

/// How many of the destination's addresses the server was asked about: those its own input of the
/// scan derived, or those of its chain in an input that holds it ([`chain_window`]); refused when
/// the kit cannot tell.
fn destination_window(
    facts_text: &str,
    report: &Value,
    given: &BTreeMap<String, Vec<SingleDescriptor>>,
    destination: &Descriptor<DescriptorPublicKey>,
    destination_checksum: &str,
) -> Result<u64, Failure> {
    let own_input = report_inputs(report)
        .find(|input| input["descriptor_checksums"] == json!([destination_checksum]))
        .and_then(|input| input["scripts"].as_u64());
    own_input.or_else(|| chain_window(facts_text, report, given, destination)).ok_or_else(|| {
        partial_refused(
            "the kit cannot tell which of the destination's addresses the server was asked about: give bmk \
             plan every descriptor, descriptor file and extended public key given to bmk scan (--descriptor, \
             --descriptor-file, --xpub), the destination among them or a chain of one of them, such as the \
             receive chain .../0/* of a <0;1> descriptor; or scan the destination as a descriptor of its own \
             (--descriptor, for bmk-facts and bmk scan alike)",
        )
    })
}

/// Refuses a destination derived from an extended public key the person declared disclosed.
fn check_destination_undisclosed(report: &Value, destination: &Descriptor<DescriptorPublicKey>) -> Result<(), Failure> {
    let fingerprints = destination_fingerprints(destination);
    for declaration in report["declarations"].as_array().into_iter().flatten() {
        let Some(reference) = declaration["reference"].as_str() else {
            continue;
        };
        if declaration["via"] == "extended_public_key" && fingerprints.contains(reference) {
            return Err(partial_refused(&format!(
                "the extended public key {reference} was declared disclosed, and the destination derives from it: \
                 whoever holds it can see and pay its addresses"
            )));
        }
    }
    Ok(())
}

/// One item the scan derived: the input it belongs to, and its single descriptor; none for a fixed
/// script of an address list that holds coins.
struct ScanItem<'a> {
    input: usize,
    single: Option<&'a SingleDescriptor>,
}

/// The scan's items, input by input, each descriptor's chains in their order, and what the report
/// says each input derived.
struct ScanItems<'a> {
    items: Vec<ScanItem<'a>>,
    /// Per input, the scripts the report records.
    recorded: Vec<u64>,
}

impl<'a> ScanItems<'a> {
    /// The items of the report's inputs; none when an input names a descriptor not `given`, or
    /// holds more scripts with unspent outputs than the facts list (`utxos`).
    fn of_report(report: &Value, given: &'a BTreeMap<String, Vec<SingleDescriptor>>, utxos: usize) -> Option<Self> {
        let mut items = Vec::new();
        let mut recorded = Vec::new();
        for (input, scanned) in report["inputs"].as_array()?.iter().enumerate() {
            let checksums = scanned["descriptor_checksums"].as_array()?;
            for checksum in checksums {
                let singles = given.get(checksum.as_str()?)?;
                items.extend(singles.iter().map(|single| ScanItem { input, single: Some(single) }));
            }
            if !checksums.is_empty() {
                recorded.push(scanned["scripts"].as_u64()?);
                continue;
            }
            // An address list: its scripts are fixed, and only those holding coins count, no more
            // than the facts' unspent outputs.
            let holding = scanned["scripts_with_unspent_outputs"].as_u64()?;
            if holding > u64::try_from(utxos).ok()? {
                return None;
            }
            items.extend((0..holding).map(|_| ScanItem { input, single: None }));
            recorded.push(holding);
        }
        Some(Self { items, recorded })
    }

    /// The places of the ranged items whose single descriptor is `target`.
    fn positions_of(&self, target: &SingleForm) -> Vec<usize> {
        self.items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.single.is_some_and(|single| single.ranged && single.form == *target))
            .map(|(position, _)| position)
            .collect()
    }

    /// The scripts each input derives, per `reach`.
    fn totals(&self, reach: &DerivationReach) -> Vec<u64> {
        let mut totals = vec![0u64; self.recorded.len()];
        for (position, item) in self.items.iter().enumerate() {
            totals[item.input] += reach.scripts[position];
        }
        totals
    }
}

/// How many addresses of the destination the scan derived, when the destination is no input of its
/// own but a chain of a descriptor the scan was given: the receive chain `/0/*` of a wallet read as
/// `<0;1>` (BIP 389), from a device's export (Jade's, Keystone's `crypto-account`) or written so.
/// The report gives each input's scripts, not each chain's: the plan derives the scan's items again,
/// input by input, by the scan's own rule ([`bmk_scan::derivation_reach`]) over the facts, at the gap
/// limit at which every input derives the number of scripts the report records (each chain's count
/// grows with the gap limit, so every such limit gives the same chains). An input that names no
/// descriptor, an address list, is not given to the plan: its scripts are fixed, and in that rule only
/// those holding unspent outputs count, which the report gives. None when a descriptor of the report
/// was not given to the plan, when the destination is no ranged chain of the inputs, or when
/// no gap limit gives the report's numbers: then nothing says which addresses the server was asked
/// about, and no destination is taken on a server's word.
fn chain_window(
    facts_text: &str,
    report: &Value,
    given: &BTreeMap<String, Vec<SingleDescriptor>>,
    destination: &Descriptor<DescriptorPublicKey>,
) -> Option<u64> {
    let facts = bmk_core::facts_json::parse_facts(facts_text).ok()?;
    let items = ScanItems::of_report(report, given, facts.meta.counts.utxos)?;
    let destination_items = items.positions_of(&SingleForm::Miniscript(destination.clone()));
    if destination_items.is_empty() {
        return None;
    }
    let mut walk = ItemWalk::new(&items, &facts.index);
    let gap = smallest_gap(&mut walk, &items)?;
    let reach = walk.reach(gap)?;
    let matches_report = items.totals(&reach) == items.recorded;
    matches_report.then(|| destination_items.iter().map(|&position| reach.scripts[position]).max().unwrap_or(0))
}

/// The scan's rule walked over the items again: what the facts show of each item's scripts, derived
/// once and kept from one gap limit to the next.
struct ItemWalk<'a> {
    /// Each item's single descriptor; none for a fixed script that holds coins.
    singles: Vec<Option<&'a SingleDescriptor>>,
    /// Whether each item is ranged.
    ranged: Vec<bool>,
    /// The facts.
    chain: &'a EvidenceIndex,
    /// Derives an item's scripts.
    deriver: Deriver,
    /// What the facts show of each item's scripts derived so far, from index 0.
    known: Vec<Vec<ScriptUse>>,
}

/// What the scan's rule reads of a fixed script that holds coins: used, and holding.
const FIXED_SCRIPT_HOLDING: ScriptUse = ScriptUse { used: true, holding: true };

impl<'a> ItemWalk<'a> {
    fn new(items: &ScanItems<'a>, chain: &'a EvidenceIndex) -> Self {
        let singles: Vec<Option<&SingleDescriptor>> = items.items.iter().map(|item| item.single).collect();
        let ranged = singles.iter().map(|single| single.is_some_and(|single| single.ranged)).collect();
        let known = vec![Vec::new(); singles.len()];
        Self { singles, ranged, chain, deriver: Deriver::default(), known }
    }

    /// How far the scan's rule derives each item at `gap`; none when a script cannot be derived.
    fn reach(&mut self, gap: u32) -> Option<DerivationReach> {
        let singles = &self.singles;
        let chain = self.chain;
        let deriver = &self.deriver;
        let known = &mut self.known;
        let mut ask = |item: usize, start: u32, end: u32| match singles[item] {
            None => Ok(vec![FIXED_SCRIPT_HOLDING]),
            Some(single) => script_uses(&mut known[item], single, chain, deriver, start, end),
        };
        derivation_reach(&self.ranged, gap, MAX_DERIVATION_INDEX, &mut ask).ok()
    }
}

/// What the facts show of the scripts `single` derives at the indexes `start` to `end`, each derived
/// once and kept in `known`. A script that cannot be derived leaves the window unknown.
fn script_uses(
    known: &mut Vec<ScriptUse>,
    single: &SingleDescriptor,
    chain: &EvidenceIndex,
    deriver: &Deriver,
    start: u32,
    end: u32,
) -> Result<Vec<ScriptUse>, ()> {
    let end = usize::try_from(end).map_err(|_| ())?;
    while known.len() < end {
        let index = u32::try_from(known.len()).map_err(|_| ())?;
        let script = deriver.derive(single, index, "descriptor").map_err(|_| ())?.script_pubkey;
        known.push(ScriptUse { used: chain.script_used(&script), holding: !chain.unspent_outputs(&script).is_empty() });
    }
    let start = usize::try_from(start).map_err(|_| ())?;
    Ok(known[start..end].to_vec())
}

/// The smallest gap limit whose derivation reaches the report's numbers: doubled, then halved; none
/// when even [`MAX_GAP_LIMIT`] does not, or when a script cannot be derived.
fn smallest_gap(walk: &mut ItemWalk, items: &ScanItems) -> Option<u32> {
    let wanted: u64 = items.recorded.iter().sum();
    let mut reaches = |gap: u32| -> Option<bool> {
        let reach = walk.reach(gap)?;
        Some(items.totals(&reach).iter().sum::<u64>() >= wanted)
    };
    let mut below = 0u32;
    let mut gap = 1u32;
    while !reaches(gap)? {
        if gap == MAX_GAP_LIMIT {
            return None;
        }
        below = gap;
        gap = gap.saturating_mul(2).min(MAX_GAP_LIMIT);
    }
    while gap - below > 1 {
        let middle = below + (gap - below) / 2;
        if reaches(middle)? {
            gap = middle;
        } else {
            below = middle;
        }
    }
    Some(gap)
}

/// Whether the facts say they come from a server asked about the wallet's scripts one by one, with
/// their neighbour scripts available: `bmk-facts` light, esplora or wallet.
fn by_script_source(facts: &Value) -> bool {
    let provenance = &facts["provenance"];
    let light = provenance["mode"] == "light";
    light && matches!(provenance["server_kind"].as_str(), Some("electrum" | "esplora" | "bitcoin-core-wallet"))
}

/// The fingerprints of the destination's extended keys, of each key along their unhardened paths,
/// of their parents, and of their origins: a declared key with one of them may derive the destination.
fn destination_fingerprints(destination: &Descriptor<DescriptorPublicKey>) -> BTreeSet<String> {
    let secp = Secp256k1::verification_only();
    let mut fingerprints = BTreeSet::new();
    destination.for_each_key(|key| {
        if let DescriptorPublicKey::XPub(xpub) = key {
            fingerprints.extend(xpub_fingerprints(xpub, &secp));
        }
        true
    });
    fingerprints
}

/// The fingerprints of an extended key, of its parent, of its origin, and of each key along its
/// unhardened path.
fn xpub_fingerprints(xpub: &DescriptorXKey<Xpub>, secp: &Secp256k1<VerifyOnly>) -> Vec<String> {
    let mut fingerprints = vec![xpub.xkey.fingerprint().to_string(), xpub.xkey.parent_fingerprint.to_string()];
    if let Some((origin_fingerprint, _)) = &xpub.origin {
        fingerprints.push(origin_fingerprint.to_string());
    }
    let mut current = xpub.xkey;
    for step in xpub.derivation_path.into_iter().take_while(|step| step.is_normal()) {
        // A step that cannot be derived ends the path: no key past it exists.
        let Ok(next) = current.ckd_pub(secp, *step) else {
            break;
        };
        fingerprints.push(next.fingerprint().to_string());
        current = next;
    }
    fingerprints
}

/// The scripts in which the key `x_coordinate` would be paid or committed to by hash, other than
/// through a revealed script: P2PK and P2PKH under each of its six SEC encodings, P2WPKH and
/// P2SH-P2WPKH under the two compressed ones, and a P2TR output whose output key is the
/// x-coordinate itself (the neighbour scripts `bmk-facts` asks a server about).
fn key_forms(x_coordinate: &[u8; 32]) -> Vec<ScriptBuf> {
    use bitcoin::opcodes::all::{OP_PUSHBYTES_32, OP_PUSHNUM_1};
    let mut forms = Vec::new();
    if let Some(encodings) = six_encodings(x_coordinate) {
        for (_, encoding) in &encodings {
            forms.extend(encoding_forms(encoding));
        }
    }
    let mut taproot = vec![OP_PUSHNUM_1.to_u8(), OP_PUSHBYTES_32.to_u8()];
    taproot.extend_from_slice(x_coordinate);
    forms.push(ScriptBuf::from_bytes(taproot));
    forms
}

/// The scripts that pay one SEC encoding of a key: P2PKH and P2PK, then P2WPKH and P2SH-P2WPKH for
/// a compressed one.
fn encoding_forms(encoding: &[u8]) -> Vec<ScriptBuf> {
    use bitcoin::opcodes::all::OP_CHECKSIG;
    let key_hash = hash160(encoding);
    let mut forms = vec![ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array(key_hash))];
    // P2PK: the key pushed by its length, which for 33 or 65 bytes is its own push opcode, then
    // OP_CHECKSIG. A SEC encoding always fits a one-byte length.
    if let Ok(push_length) = u8::try_from(encoding.len()) {
        let mut pay_to_key = vec![push_length];
        pay_to_key.extend_from_slice(encoding);
        pay_to_key.push(OP_CHECKSIG.to_u8());
        forms.push(ScriptBuf::from_bytes(pay_to_key));
    }
    if encoding.len() == COMPRESSED_KEY_LENGTH {
        forms.push(ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(key_hash)));
        forms.push(ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_byte_array(p2sh_p2wpkh_hash(&key_hash))));
    }
    forms
}

/// The three outputs that commit to `script`: P2SH, P2WSH and P2SH-P2WSH.
fn script_forms(script: &bitcoin::Script) -> Vec<ScriptBuf> {
    let bytes = script.as_bytes();
    vec![
        ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_byte_array(hash160(bytes))),
        ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array(sha256(bytes))),
        ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_byte_array(p2sh_p2wsh_hash(bytes))),
    ]
}

/// One destination index under a partial history: past the last used index of its chain (the plan
/// starts there), within the addresses the server was asked about, and neither the address, nor any
/// other form of its keys or script, nor the keys themselves in any transaction the server listed.
fn partial_index_fresh(
    destination: &Descriptor<DescriptorPublicKey>,
    index: u32,
    keys: &[[u8; 32]],
    window: u64,
    seen: &Seen,
) -> Result<(), Failure> {
    let refuse = |what: &str| fail(EXIT_INPUT, format!("destination index {index} is not fresh: {what}"));
    if u64::from(index) >= window {
        return Err(refuse(&format!(
            "the server was asked about the destination's first {window} addresses only: read the facts and scan \
             again with a larger gap limit, the same for both"
        )));
    }
    let definite =
        destination.at_derivation_index(index).map_err(|error| fail(EXIT_INPUT, format!("index {index}: {error}")))?;
    let mut forms: Vec<ScriptBuf> = keys.iter().flat_map(key_forms).collect();
    // `tr()` has no explicit script, and a script that is its own output has no wrapped form.
    let wrapped = definite.explicit_script().ok().filter(|inner| *inner != definite.script_pubkey());
    if let Some(inner) = wrapped {
        forms.extend(script_forms(&inner));
    }
    if let Some(form) = forms.iter().find(|form| seen.scripts.contains(*form)) {
        return Err(refuse(&format!(
            "another form of its key or script ({}) has a transaction the server listed",
            form.to_hex_string()
        )));
    }
    if keys.iter().any(|key| seen.in_transactions_x.contains(key)) {
        return Err(refuse("its key appears in a transaction the server listed"));
    }
    Ok(())
}

/// One transaction of a plan file, as the later commands need it.
pub struct PlannedTx {
    /// The unsigned transaction.
    pub unsigned: Transaction,
    /// Each input: the output it spends, that output, and the descriptor that gives its script.
    pub inputs: Vec<(OutPoint, TxOut, Descriptor<DefiniteDescriptorKey>)>,
    /// The destination's derivation index of each output.
    pub output_indexes: Vec<u32>,
    /// The fee.
    pub fee: Amount,
}

/// One input of a planned transaction: the output it spends, that output, and the descriptor that
/// gives its script.
type PlannedTxInput = (OutPoint, TxOut, Descriptor<DefiniteDescriptorKey>);

/// A plan file: its JSON, its transactions, its destination and its cap.
pub struct PlanFile {
    /// The plan's JSON.
    pub value: Value,
    /// Its transactions, in order.
    pub txs: Vec<PlannedTx>,
    /// The destination descriptor.
    pub destination: Descriptor<DescriptorPublicKey>,
    /// The fee cap of each transaction.
    pub max_fee: Amount,
    /// The network its context names, one the kit knows (BMK-BCAST-10).
    pub network: Network,
}

/// The refusal of a plan, saying `what` in it does not hold.
fn plan_refused(what: &str) -> Failure {
    fail(EXIT_INPUT, format!("plan refused: {what}"))
}

/// Reads a plan's JSON (`migration-plan/1`): its digest checked, every transaction decoded, every
/// input's descriptor giving its script, every amount and the sums of each transaction's inputs and
/// outputs within the 21 million bitcoin there are, every output index a derivation index.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn read_plan(value: Value) -> Result<PlanFile, Failure> {
    if value["format"] != "migration-plan/1" {
        return Err(plan_refused("not a migration-plan/1 file"));
    }
    if !bmk_plan::digest_holds(&value) {
        return Err(plan_refused("its digest is not the SHA-256 of its content: it was changed after it was made"));
    }
    let destination_text = value["context"]["destination"].as_str().unwrap_or_default();
    let destination = Descriptor::<DescriptorPublicKey>::from_str(destination_text)
        .map_err(|_| plan_refused("no destination in its context (made by bmk plan?)"))?;
    let max_fee_sats =
        value["context"]["max_fee_sats"].as_u64().ok_or_else(|| plan_refused("no fee cap in its context"))?;
    let max_fee = Amount::from_sat(max_fee_sats);
    let network = value["context"]["network"]
        .as_str()
        .and_then(parse_network)
        .ok_or_else(|| plan_refused("its context names no network the kit knows"))?;
    let mut txs = Vec::new();
    for listed in value["transactions"].as_array().into_iter().flatten() {
        txs.push(planned_tx(listed, &destination)?);
    }
    Ok(PlanFile { value, txs, destination, max_fee, network })
}

/// One transaction of a plan file, read and held to its unsigned transaction and to the destination.
fn planned_tx(listed: &Value, destination: &Descriptor<DescriptorPublicKey>) -> Result<PlannedTx, Failure> {
    let unsigned: Transaction = deserialize_hex(listed["unsigned_tx"].as_str().unwrap_or_default())
        .map_err(|_| plan_refused("an unsigned transaction that does not decode"))?;
    let inputs = planned_inputs(listed, &unsigned)?;
    let output_indexes = planned_output_indexes(listed, &unsigned, destination)?;
    let fee_sats = listed["fee_sats"].as_u64().ok_or_else(|| plan_refused("a transaction without its fee"))?;
    Ok(PlannedTx { unsigned, inputs, output_indexes, fee: Amount::from_sat(fee_sats) })
}

/// The inputs a plan lists for a transaction, each the one its unsigned transaction spends at its
/// place, and every one it spends.
fn planned_inputs(listed: &Value, unsigned: &Transaction) -> Result<Vec<PlannedTxInput>, Failure> {
    let mut inputs = Vec::new();
    // No amount above the bitcoin there are, nor a sum of them: the sums made later (the fee
    // of `bmk_finalize`) cannot overflow.
    let mut sum_in = Amount::ZERO;
    for (position, entry) in listed["inputs"].as_array().into_iter().flatten().enumerate() {
        let outpoint = OutPoint::from_str(entry["outpoint"].as_str().unwrap_or_default())
            .map_err(|_| plan_refused("an outpoint"))?;
        let spent_there = unsigned.input.get(position).map(|input| input.previous_output);
        if spent_there != Some(outpoint) {
            return Err(plan_refused("its inputs are not those of its unsigned transaction"));
        }
        let value = Amount::from_sat(entry["value_sats"].as_u64().ok_or_else(|| plan_refused("an input value"))?);
        if value > Amount::MAX_MONEY {
            return Err(plan_refused("an input of more than the 21 million bitcoin there are"));
        }
        sum_in = sum_in
            .checked_add(value)
            .filter(|sum| *sum <= Amount::MAX_MONEY)
            .ok_or_else(|| plan_refused("inputs that add up to more than the 21 million bitcoin there are"))?;
        let script_bytes = Vec::<u8>::from_hex(entry["script_pubkey"].as_str().unwrap_or_default())
            .map_err(|_| plan_refused("an input script"))?;
        let prevout = TxOut { value, script_pubkey: ScriptBuf::from_bytes(script_bytes) };
        let descriptor = input_descriptor(entry, &prevout)?;
        inputs.push((outpoint, prevout, descriptor));
    }
    // Every input the transaction spends is one the plan lists: an input left out would be
    // signed and spent with no amount stated, all of it fee.
    if inputs.len() != unsigned.input.len() {
        return Err(plan_refused("its inputs are not those of its unsigned transaction"));
    }
    Ok(inputs)
}

/// The descriptor of a planned input, which must give the script of the output it spends.
fn input_descriptor(entry: &Value, prevout: &TxOut) -> Result<Descriptor<DefiniteDescriptorKey>, Failure> {
    let descriptor = Descriptor::<DescriptorPublicKey>::from_str(entry["descriptor"].as_str().unwrap_or_default())
        .ok()
        .and_then(|descriptor| descriptor.at_derivation_index(0).ok())
        .ok_or_else(|| plan_refused("an input without its descriptor"))?;
    if descriptor.script_pubkey() != prevout.script_pubkey {
        return Err(plan_refused("an input whose descriptor does not give its script"));
    }
    Ok(descriptor)
}

/// The destination index of each output a plan lists for a transaction, each output of its
/// unsigned transaction paying the destination at its index, their sum within the bitcoin there are.
fn planned_output_indexes(
    listed: &Value,
    unsigned: &Transaction,
    destination: &Descriptor<DescriptorPublicKey>,
) -> Result<Vec<u32>, Failure> {
    // An index is a derivation index (below 2^32): one past it is refused, never cut to another.
    let output_indexes: Vec<u32> = listed["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|output| output["index"].as_u64().and_then(|index| u32::try_from(index).ok()))
        .collect::<Option<_>>()
        .ok_or_else(|| plan_refused("an output without its destination index"))?;
    // A PSBT tells the signer that each output is the destination's own: an output that does
    // not pay the destination at its index would be shown as the owner's.
    if output_indexes.len() != unsigned.output.len() {
        return Err(plan_refused("its outputs are not those of its unsigned transaction"));
    }
    if !outputs_within_money(unsigned) {
        return Err(plan_refused("outputs that pay more than the 21 million bitcoin there are"));
    }
    for (position, (index, output)) in output_indexes.iter().zip(&unsigned.output).enumerate() {
        let pays_destination = destination
            .at_derivation_index(*index)
            .is_ok_and(|definite| definite.script_pubkey() == output.script_pubkey);
        if !pays_destination {
            return Err(plan_refused(&format!("its output {position} does not pay the destination at index {index}")));
        }
    }
    Ok(output_indexes)
}

/// Whether every output of `unsigned`, and their sum, is within the bitcoin there are.
fn outputs_within_money(unsigned: &Transaction) -> bool {
    let sum_out = unsigned.output.iter().try_fold(Amount::ZERO, |sum, output| {
        let next = sum.checked_add(output.value)?;
        (output.value <= Amount::MAX_MONEY && next <= Amount::MAX_MONEY).then_some(next)
    });
    sum_out.is_some()
}

/// One PSBT `bmk psbt` writes: its bytes and the QR parts its signer reads.
pub struct WrittenPsbt {
    /// The PSBT, in the version the signer reads.
    pub bytes: Vec<u8>,
    /// `("ur", parts)` or `("bbqr", parts)`; none when the signer reads a file only.
    pub qr: Option<(&'static str, Vec<String>)>,
    /// How many inputs the transaction spends.
    pub inputs: usize,
    /// Why a signer that reads QR codes gets the file only (the PSBT is too large for its codes).
    pub qr_note: Option<String>,
}

/// The signer of a name, or the usage error `bmk` gives.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn signer(name: &str) -> Result<bmk_psbt::Signer, Failure> {
    bmk_psbt::Signer::from_name(name).ok_or_else(|| {
        let names: Vec<&str> = bmk_psbt::Signer::ALL.iter().map(|known| known.name()).collect();
        fail(EXIT_USAGE, format!("--signer must be one of: {}", names.join(", ")))
    })
}

/// The previous transactions a facts file lists (`transactions[]`, as `bmk-facts` writes them), as
/// [`psbts`] reads them: one hex transaction per line. Each is held to the txid the facts name it by;
/// [`psbts`] then holds each input's to the plan's outpoint, amount and script, and still needs the
/// one of every input but a Taproot one (a legacy input's proves its amount, which its signature does
/// not commit to).
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn previous_transactions_of_facts(facts: &str) -> Result<String, Failure> {
    let facts_value = crate::json_text(facts, "facts file", EXIT_FACTS)?;
    if facts_value["format"] != bmk_core::facts_json::FACTS_FORMAT {
        return Err(fail(EXIT_FACTS, "facts refused: not a chain-facts/1 file"));
    }
    let mut lines = String::new();
    for (position, listed) in facts_value["transactions"].as_array().into_iter().flatten().enumerate() {
        let refused = |what: &str| fail(EXIT_FACTS, format!("facts refused: transactions[{position}] {what}"));
        let hex = listed["hex"].as_str().ok_or_else(|| refused("has no hex"))?;
        let transaction: Transaction = deserialize_hex(hex).map_err(|_| refused("is not a transaction"))?;
        let named =
            listed["txid"].as_str().and_then(|txid| Txid::from_str(txid).ok()).ok_or_else(|| refused("has no txid"))?;
        if transaction.compute_txid() != named {
            return Err(refused("is not the transaction of the txid it names"));
        }
        lines.push_str(hex);
        lines.push('\n');
    }
    Ok(lines)
}

/// The previous transactions [`psbts`] reads: the text of a file of them (one hex transaction per
/// line), those a facts file lists ([`previous_transactions_of_facts`]), or both; none without either.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn previous_transactions(file: Option<&str>, facts: Option<&str>) -> Result<Option<String>, Failure> {
    if file.is_none() && facts.is_none() {
        return Ok(None);
    }
    let mut text = file.unwrap_or_default().to_string();
    if let Some(facts) = facts {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&previous_transactions_of_facts(facts)?);
    }
    Ok(Some(text))
}

/// The PSBT of each transaction of a plan for a signer (`bmk psbt`); `prev_txs` is the text of the
/// previous transactions file (one hex transaction per line), or those of the facts
/// ([`previous_transactions_of_facts`]), or both.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn psbts(plan: &PlanFile, prev_txs: Option<&str>, signer: bmk_psbt::Signer) -> Result<Vec<WrittenPsbt>, Failure> {
    let previous = previous_by_txid(prev_txs)?;
    check_origins(plan)?;
    let mut written = Vec::new();
    for (position, planned) in plan.txs.iter().enumerate() {
        let psbt = psbt_of(plan, position, planned, &previous)?;
        written.push(written_for_signer(plan, &psbt, signer, planned.inputs.len())?);
    }
    Ok(written)
}

/// The previous transactions given, one hex transaction per line, by txid.
fn previous_by_txid(prev_txs: Option<&str>) -> Result<BTreeMap<Txid, Transaction>, Failure> {
    let mut previous = BTreeMap::new();
    let Some(text) = prev_txs else {
        return Ok(previous);
    };
    for (position, line) in text.lines().map(str::trim).filter(|line| !line.is_empty()).enumerate() {
        let transaction: Transaction = deserialize_hex(line).map_err(|_| {
            fail(EXIT_INPUT, format!("previous transactions: line {} is not a transaction", position + 1))
        })?;
        previous.insert(transaction.compute_txid(), transaction);
    }
    Ok(previous)
}

/// Refuses, before anything is written, a key a signer could not find: one without its origin, in
/// an input or in the destination.
fn check_origins(plan: &PlanFile) -> Result<(), Failure> {
    for (position, planned) in plan.txs.iter().enumerate() {
        for (input_position, (_, _, descriptor)) in planned.inputs.iter().enumerate() {
            let with_origins =
                descriptor.for_each_key(|key| !bmk_inputs::account::without_origin(key.as_descriptor_public_key()));
            if !with_origins {
                return Err(fail(EXIT_INPUT, format!("transaction {position}, input {input_position}: {NO_ORIGIN}")));
            }
        }
    }
    if !every_key_has_origin(&plan.destination) {
        return Err(fail(EXIT_INPUT, format!("the destination: {NO_ORIGIN}")));
    }
    Ok(())
}

/// The PSBT of transaction `position` of the plan, its inputs and outputs filled from their
/// descriptors.
fn psbt_of(
    plan: &PlanFile,
    position: usize,
    planned: &PlannedTx,
    previous: &BTreeMap<Txid, Transaction>,
) -> Result<Psbt, Failure> {
    let mut psbt = Psbt::from_unsigned_tx(planned.unsigned.clone())
        .map_err(|error| fail(EXIT_INPUT, format!("plan refused: transaction {position}: {error}")))?;
    // A plan read by `read_plan` lists one input and one output index per input and output of its
    // transaction; one made otherwise may not, and is refused rather than read past its end.
    let is_listed_whole =
        planned.inputs.len() == psbt.inputs.len() && planned.output_indexes.len() == psbt.outputs.len();
    if !is_listed_whole {
        return Err(fail(
            EXIT_INPUT,
            format!("plan refused: transaction {position}: its inputs or outputs are not the ones it lists"),
        ));
    }
    for (input_position, (input, psbt_input)) in planned.inputs.iter().zip(psbt.inputs.iter_mut()).enumerate() {
        let place = format!("transaction {position}, input {input_position}");
        fill_input(psbt_input, &place, input, previous)?;
    }
    for (output_position, (index, psbt_output)) in
        planned.output_indexes.iter().zip(psbt.outputs.iter_mut()).enumerate()
    {
        let definite = plan
            .destination
            .at_derivation_index(*index)
            .map_err(|error| fail(EXIT_INPUT, format!("destination index {index}: {error}")))?;
        psbt_output
            .update_with_descriptor_unchecked(&definite)
            .map_err(|error| fail(EXIT_INPUT, format!("transaction {position}, output {output_position}: {error}")))?;
    }
    Ok(psbt)
}

/// Fills one input of a PSBT, `place` naming it in a refusal: the output it spends, its previous
/// transaction (needed for every input but a Taproot one), and what its descriptor gives.
fn fill_input(
    input: &mut bitcoin::psbt::Input,
    place: &str,
    (outpoint, prevout, descriptor): &PlannedTxInput,
    previous: &BTreeMap<Txid, Transaction>,
) -> Result<(), Failure> {
    // BIP 174: the spent output alone is for segwit inputs; a legacy input carries its full
    // previous transaction only, which is required below.
    if descriptor.desc_type().segwit_version().is_some() {
        input.witness_utxo = Some(prevout.clone());
    }
    match previous.get(&outpoint.txid) {
        Some(transaction) if holds_prevout(transaction, outpoint, prevout) => {
            input.non_witness_utxo = Some(transaction.clone());
        }
        Some(_) => {
            return Err(fail(
                EXIT_INPUT,
                format!("{place}: its previous transaction does not hold the plan's amount and script"),
            ));
        }
        None if !needs_previous_transaction(descriptor) => {}
        None => {
            return Err(fail(
                EXIT_INPUT,
                format!(
                    "{place}: its full previous transaction {} is needed: give it with --prev-txs, or give the \
                     facts that list it with --facts (prev_txs or facts in the API)",
                    outpoint.txid
                ),
            ));
        }
    }
    input
        .update_with_descriptor_unchecked(descriptor)
        .map_err(|error| fail(EXIT_INPUT, format!("{place}: {error}")))?;
    Ok(())
}

/// Whether the kit's PSBT carries the full previous transaction of an input of `descriptor`: every
/// input but a Taproot one, whose signature commits to the amounts of every input spent (BIP 341).
fn needs_previous_transaction(descriptor: &Descriptor<DefiniteDescriptorKey>) -> bool {
    descriptor.desc_type() != DescriptorType::Tr
}

/// Whether `transaction` pays `prevout` at `outpoint`'s place.
fn holds_prevout(transaction: &Transaction, outpoint: &OutPoint, prevout: &TxOut) -> bool {
    let paid = usize::try_from(outpoint.vout).ok().and_then(|vout| transaction.output.get(vout));
    paid == Some(prevout)
}

/// A PSBT in the version its signer reads, with the QR parts of the signer's format. A code too
/// large for that format leaves the file: it is written all the same, with a note saying why.
fn written_for_signer(
    plan: &PlanFile,
    psbt: &Psbt,
    signer: bmk_psbt::Signer,
    inputs: usize,
) -> Result<WrittenPsbt, Failure> {
    // A PSBT the signer's version cannot carry whole is refused, never written with a part left out.
    let written = bmk_psbt::for_signer(&psbt.serialize(), signer, bmk_psbt::Degradation::Refuse)
        .map_err(|error| fail(EXIT_INPUT, error.to_string()))?;
    let (qr, qr_note) = match qr_parts(&written.bytes, signer, plan.network) {
        Some(Ok(code)) => (Some(code), None),
        Some(Err(error)) => {
            let note =
                format!("{} bytes, too large for the signer's QR codes ({error}): carry the file", written.bytes.len());
            (None, Some(note))
        }
        None => (None, None),
    };
    Ok(WrittenPsbt { bytes: written.bytes, qr, inputs, qr_note })
}

/// The QR parts of `bytes` in the format `signer` reads, named `ur` or `bbqr`; none for a signer
/// that reads a file only.
fn qr_parts(
    bytes: &[u8],
    signer: bmk_psbt::Signer,
    network: Network,
) -> Option<Result<(&'static str, Vec<String>), bmk_transport::TransportError>> {
    match signer.qr() {
        bmk_psbt::QrPreference::UrCryptoPsbt => {
            let ur_type = bmk_transport::UrType::CryptoPsbt;
            let parts = bmk_transport::ur_encode(bytes, ur_type, UR_FRAGMENT_BYTES, UR_EXTRA_FRAMES);
            Some(parts.map(|parts| ("ur", parts)))
        }
        bmk_psbt::QrPreference::Bbqr => {
            let parts = bmk_transport::bbqr_encode(bytes, bmk_transport::BbqrEncoding::Zlib, BBQR_MAX_VERSION);
            Some(parts.map(|parts| ("bbqr", parts)))
        }
        bmk_psbt::QrPreference::UrSignRequest => {
            let coin_type = bmk_inputs::account::coin_type_of(network);
            let parts = bmk_transport::sign_request_encode(bytes, coin_type, UR_FRAGMENT_BYTES, UR_EXTRA_FRAMES);
            Some(parts.map(|parts| ("ur", parts)))
        }
        bmk_psbt::QrPreference::FileOnly => None,
    }
}

/// How many characters of an answer tell its form: `ur:` opens a UR part, `b$` a `BBQr` part.
const ANSWER_PREFIX_CHARACTERS: usize = 3;

/// A signer's answer: a PSBT (binary, base64 or hex), the transaction the signer finalized (hex or
/// binary: Coldcard's and Passport's `-final.txn`, Sparrow's `.txn`, the single QR code of a
/// Coldcard Q), or the parts of a UR (`psbt`, `crypto-psbt`, `bytes`, NGRAVE's `sign-response`) or
/// `BBQr` (`P`, `T`) code one per line. Always given back as a version 0 PSBT: a transaction as the answer of a signer that
/// finalized it ([`bmk_finalize::answer_from_transaction`]), which [`finalize`] holds to the plan
/// before it keeps any of its signatures. The error names no path.
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn answer(bytes: &[u8]) -> Result<bitcoin::psbt::Psbt, String> {
    match given_answer(bytes)? {
        bmk_transport::Answer::Psbt(psbt) => {
            // An answer that version 0 cannot carry whole is refused, never read with a part left out.
            let version_0 = bmk_psbt::convert(&psbt, bmk_psbt::PsbtVersion::V0, bmk_psbt::Degradation::Refuse)
                .map_err(|error| error.to_string())?;
            Psbt::deserialize(&version_0.bytes).map_err(|error| error.to_string())
        }
        bmk_transport::Answer::Transaction(raw) => {
            let transaction: Transaction = deserialize(&raw).map_err(|error| error.to_string())?;
            Ok(bmk_finalize::answer_from_transaction(&transaction))
        }
    }
}

/// The answer as the signer gave it: read from the parts of a UR or a `BBQr` code, or from the
/// bytes of a PSBT or a transaction.
fn given_answer(bytes: &[u8]) -> Result<bmk_transport::Answer, String> {
    let text = String::from_utf8_lossy(bytes);
    let prefix = text.trim_start().get(..ANSWER_PREFIX_CHARACTERS).unwrap_or_default().to_ascii_lowercase();
    if prefix.starts_with("ur:") {
        let mut decoder = bmk_transport::UrDecoder::for_answers();
        each_part(&text, |part| decoder.receive(part).map(|_| ()).map_err(|error| error.to_string()))?;
        let answer = decoder.answer().map_err(|error| error.to_string())?;
        return answer.ok_or_else(|| "the UR parts are incomplete".to_string());
    }
    if prefix.starts_with("b$") {
        let mut decoder = bmk_transport::BbqrDecoder::for_answers();
        each_part(&text, |part| decoder.receive(part).map(|_| ()).map_err(|error| error.to_string()))?;
        return decoder.answer().cloned().ok_or_else(|| "the BBQr parts are incomplete".to_string());
    }
    bmk_transport::read_answer(bytes).map_err(|error| error.to_string())
}

/// Gives `receive` each line of `text` that is not blank, a part of a QR code; stops at its first
/// refusal.
fn each_part(text: &str, mut receive: impl FnMut(&str) -> Result<(), String>) -> Result<(), String> {
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        receive(line)?;
    }
    Ok(())
}

/// The kit's own PSBT of transaction `transaction_index`, made again from the plan, as `bmk psbt`
/// made it: the PSBT given back (`given`, the file `bmk psbt` wrote) lends only the full previous
/// transactions it carries, each held to the plan's outpoint, amount and script. Its signatures,
/// final fields and every other field are never read: a signed answer given in its place (a
/// `-signed.psbt` file taken for the kit's) adds nothing a check did not see (BMK-PSBT-21).
fn kit_psbt(plan: &PlanFile, transaction_index: usize, planned: &PlannedTx, given: &Psbt) -> Result<Psbt, Failure> {
    if given.unsigned_tx != planned.unsigned {
        let other = bmk_finalize::FinalizeError::OtherTransaction { answer: None };
        return Err(fail(EXIT_CHECKS, format!("not finalized: {other}")));
    }
    let previous: BTreeMap<Txid, Transaction> = given
        .inputs
        .iter()
        .filter_map(|input| input.non_witness_utxo.clone())
        .map(|transaction| (transaction.compute_txid(), transaction))
        .collect();
    if let Some(input_position) = first_input_without_its_previous_transaction(planned, &previous) {
        // bmk psbt never writes a PSBT without them: the file is a signer's answer or a transaction
        // given in its place, refused as one, not sent to an option bmk finalize does not take.
        return Err(fail(
            EXIT_CHECKS,
            format!(
                "not finalized: the file given as the kit's PSBT is not the one bmk psbt wrote: the kit's PSBT \
                 carries the plan's previous output (input {input_position}), and this file carries none: give the \
                 PSBT file bmk psbt wrote, not a signer's answer"
            ),
        ));
    }
    psbt_of(plan, transaction_index, planned, &previous).map_err(|refusal| {
        fail(
            refusal.code,
            format!("the PSBT refused: it is not the one bmk psbt wrote for the plan: {}", refusal.message),
        )
    })
}

/// The position of the first input of `planned` whose full previous transaction the kit's PSBT
/// carries and `previous` lacks.
fn first_input_without_its_previous_transaction(
    planned: &PlannedTx,
    previous: &BTreeMap<Txid, Transaction>,
) -> Option<usize> {
    planned.inputs.iter().position(|(outpoint, _, descriptor)| {
        needs_previous_transaction(descriptor) && !previous.contains_key(&outpoint.txid)
    })
}

/// Verifies the signers' answers for transaction `transaction_index` of the plan and holds the
/// finalized transaction to it (`bmk finalize`). The kit's own PSBT is made again from the plan
/// as `bmk psbt` made it; `given_kit_psbt` lends it only its previous transactions.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn finalize(
    plan: &PlanFile,
    transaction_index: usize,
    given_kit_psbt: &bitcoin::psbt::Psbt,
    answers: &[bitcoin::psbt::Psbt],
) -> Result<bmk_finalize::Finalized, Failure> {
    let planned = plan
        .txs
        .get(transaction_index)
        .ok_or_else(|| fail(EXIT_USAGE, format!("the plan has no transaction {transaction_index}")))?;
    let ours = kit_psbt(plan, transaction_index, planned, given_kit_psbt)?;
    let inputs = planned
        .inputs
        .iter()
        .map(|(_, prevout, descriptor)| bmk_finalize::ExpectedInput {
            prevout: prevout.clone(),
            descriptor: descriptor.clone(),
        })
        .collect();
    let expected = bmk_finalize::Expected {
        unsigned_tx: planned.unsigned.clone(),
        inputs,
        fee: planned.fee,
        max_fee: plan.max_fee,
    };
    bmk_finalize::finalize(&ours, answers, &expected)
        .map_err(|error| fail(EXIT_CHECKS, format!("not finalized: {error}")))
}

/// The check after the migration (`bmk after`), from the reports before and after it.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn after(
    plan: &PlanFile,
    before: &Value,
    after: &Value,
    min_confirmations: u64,
) -> Result<bmk_plan::after::After, Failure> {
    after_versions(plan, &[], before, after, min_confirmations)
}

pub use bmk_plan::after::{MIN_CONFIRMATIONS, REPLACED};

/// The check after a migration whose plan was made again once a transaction was sent (a fee bump, or
/// the rest of a plan): `plan` is the newest version, made from `before`; `earlier`, the versions it
/// followed ([`read_earlier`]). The rule is [`bmk_plan::after::verify_versions`]; the reports are
/// held to the plan first ([`after_with`]).
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn after_versions(
    plan: &PlanFile,
    earlier: &[PlanFile],
    before: &Value,
    after: &Value,
    min_confirmations: u64,
) -> Result<bmk_plan::after::After, Failure> {
    after_with(&AfterRequest { plan, earlier, before, after, min_confirmations, finalized: &[], facts_after: None })
}

/// What the check after is given (`bmk after`, the API's `after`).
pub struct AfterRequest<'a> {
    /// The newest version of the plan, made from `before`.
    pub plan: &'a PlanFile,
    /// The versions it followed, newest first ([`read_earlier`]).
    pub earlier: &'a [PlanFile],
    /// The report the plan was made from.
    pub before: &'a Value,
    /// The report read after the migration.
    pub after: &'a Value,
    /// The confirmations each planned output needs ([`bmk_plan::after::MIN_CONFIRMATIONS`]).
    pub min_confirmations: u64,
    /// The finalized transactions `bmk finalize` wrote, if given: each fixes the txid of the planned
    /// transaction whose inputs it spends (one with a legacy input has none before signing).
    pub finalized: &'a [Transaction],
    /// The text of the chain facts the report after was computed from, if given: what they say of a
    /// transaction waiting in the mempool on each planned input is noted (BMK-BCAST-11).
    pub facts_after: Option<&'a str>,
}

/// The confirmations a check after may ask, or the usage error that says the range.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn check_min_confirmations(min_confirmations: u64) -> Result<(), Failure> {
    let range = MIN_CONFIRMATIONS;
    if range.contains(&min_confirmations) {
        return Ok(());
    }
    Err(fail(
        EXIT_USAGE,
        format!("the confirmations asked must be from {} to {}: {min_confirmations} given", range.start(), range.end()),
    ))
}

/// The check after the migration: the reports' digests, the plan made from `before`, every version
/// of the plan's network, both reports of that network and the report after scanning the wallet
/// scanned before (BMK-BCAST-01, 02), then the rule of [`bmk_plan::after::verify_versions`], and
/// what the facts after say of the transactions that wait.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn after_with(request: &AfterRequest) -> Result<bmk_plan::after::After, Failure> {
    check_min_confirmations(request.min_confirmations)?;
    check_report_digest(request.before, "report before")?;
    check_report_digest(request.after, "report after")?;
    if request.plan.value["context"]["report_digest"] != request.before["digest"] {
        return Err(fail(EXIT_INPUT, "report before refused: the plan was not made from it"));
    }
    check_same_network(request.plan, request.earlier)?;
    bmk_plan::after::check_reports(&request.plan.value, request.before, request.after)
        .map_err(|refusal| fail(EXIT_INPUT, refusal.to_string()))?;
    let facts_after = match request.facts_after {
        Some(facts_text) => Some(read_facts_after(facts_text, request.after)?),
        None => None,
    };
    let facts_waiting = match &facts_after {
        Some(facts) => Some(waiting_of_facts_after(facts)?),
        None => None,
    };
    let confirmed = match &facts_after {
        Some(facts) => confirmed_of_facts_after(facts)?,
        None => Vec::new(),
    };
    let earlier: Vec<&Value> = request.earlier.iter().map(|version| &version.value).collect();
    let options = bmk_plan::after::CheckOptions {
        min_confirmations: request.min_confirmations,
        finalized: request.finalized,
        confirmed: &confirmed,
    };
    let mut verdict =
        bmk_plan::after::verify_versions(&request.plan.value, &earlier, request.before, request.after, &options);
    if let Some((reads_mempool, spends)) = facts_waiting {
        verdict.notes.extend(waiting_notes(&verdict, request, reads_mempool, &spends));
    }
    Ok(verdict)
}

/// What the facts after ([`read_facts_after`]) say of the mempool: whether they read it, and the
/// planned inputs a transaction waiting there spends.
fn waiting_of_facts_after(facts: &Value) -> Result<(bool, BTreeMap<String, Waiting>), Failure> {
    let reads = reads_mempool(facts) || facts.get("mempool_spends").is_some();
    Ok((reads, mempool_spends(facts)?))
}

/// The facts after (their text) as a value, refused when they are not the facts the report after
/// was computed from: its `facts.sha256` names the SHA-256 of their text.
fn read_facts_after(facts_text: &str, after: &Value) -> Result<Value, Failure> {
    let facts_sha256 = sha256(facts_text.as_bytes()).to_lower_hex_string();
    if after["facts"]["sha256"].as_str() != Some(facts_sha256.as_str()) {
        return Err(fail(EXIT_FACTS, "facts after refused: the report after was not computed from them"));
    }
    crate::json_text(facts_text, "facts after", EXIT_FACTS)
}

/// The confirmed transactions the facts after list (`transactions[]`), each with the height of its
/// block: they show what spent a planned input even once the outputs it paid were spent in turn.
/// An entry whose hex is not a transaction, or that has no height, is refused, named by its place.
fn confirmed_of_facts_after(facts: &Value) -> Result<Vec<bmk_plan::after::ConfirmedTransaction>, Failure> {
    let listed = facts["transactions"].as_array().map(Vec::as_slice).unwrap_or_default();
    let mut confirmed = Vec::with_capacity(listed.len());
    for (position, entry) in listed.iter().enumerate() {
        let refused = |why: &str| fail(EXIT_FACTS, format!("facts after refused: transactions[{position}] {why}"));
        let hex = entry["hex"].as_str().ok_or_else(|| refused("has no hex"))?;
        let transaction: Transaction = deserialize_hex(hex).map_err(|_| refused("is not a transaction"))?;
        let height = entry["height"].as_u64().ok_or_else(|| refused("has no height"))?;
        confirmed.push(bmk_plan::after::ConfirmedTransaction { transaction, height });
    }
    Ok(confirmed)
}

/// One note per transaction of the newest version that waits (its outputs not found, its inputs
/// still there): whether the server of the facts after knows a transaction waiting that spends its
/// inputs, or knows none, which a server that acknowledged a broadcast and dropped it gives too
/// (BMK-BCAST-11).
fn waiting_notes(
    verdict: &bmk_plan::after::After,
    request: &AfterRequest,
    reads_mempool: bool,
    spends: &BTreeMap<String, Waiting>,
) -> Vec<String> {
    let mut notes = Vec::new();
    for family in verdict.families.iter().filter(|family| !family.found && family.counted.version == 0) {
        let Some(listed) = request.plan.value["transactions"].get(family.counted.index) else {
            continue;
        };
        let inputs: Vec<String> = listed["inputs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|input| input["outpoint"].as_str().map(str::to_string))
            .collect();
        let still_there = inputs.iter().any(|outpoint| {
            request.after["outputs"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|output| output["outpoint"] == outpoint.as_str())
        });
        if !still_there {
            continue;
        }
        let waiting: BTreeSet<&str> =
            inputs.iter().filter_map(|outpoint| spends.get(outpoint)).map(|spend| spend.txid.as_str()).collect();
        let transaction = family.counted;
        let note = if !waiting.is_empty() {
            format!(
                "{transaction}: the server of the facts after knows a transaction waiting in its mempool that spends its \
                 inputs ({}): wait for a block, then check again",
                waiting.into_iter().collect::<Vec<_>>().join(", ")
            )
        } else if reads_mempool {
            format!(
                "{transaction}: the server of the facts after knows no transaction waiting that spends its inputs: if \
                 it was broadcast, the server did not keep it; broadcast it again, or through another server"
            )
        } else {
            format!(
                "{transaction}: its inputs are still there, and the facts after say nothing of the mempool: whether it \
                 waits for a block is not known from them"
            )
        };
        notes.push(note);
    }
    notes
}

/// The check after as the local API answers it and `bmk after --json` writes it: whether it holds
/// and whether it is an alert, every check with its kind, transaction and outpoint, the levels, the
/// deposits, the inputs spent elsewhere, each transaction across the versions and the notes.
#[must_use]
pub fn after_json(verdict: &bmk_plan::after::After) -> Value {
    let reference_json = |reference: &bmk_plan::after::TransactionRef| json!({ "version": reference.version, "index": reference.index, "name": reference.to_string() });
    let checks: Vec<Value> = verdict
        .checks
        .iter()
        .map(|check| {
            json!({
                "name": check.name,
                "kind": check.kind.as_str(),
                "ok": check.ok,
                "detail": check.detail,
                "transaction": check.transaction.as_ref().map(reference_json),
                "outpoint": check.outpoint,
            })
        })
        .collect();
    let levels: Vec<Value> = verdict
        .levels
        .iter()
        .map(|level| {
            json!({
                "level": level.level,
                "before": { "outputs": level.before.0, "sats": level.before.1 },
                "after": { "outputs": level.after.0, "sats": level.after.1 },
            })
        })
        .collect();
    let spent_elsewhere: Vec<Value> = verdict
        .spent_elsewhere
        .iter()
        .map(|spent| {
            json!({ "transaction": reference_json(&spent.transaction), "inputs": spent.inputs, "said": spent.to_string() })
        })
        .collect();
    let families: Vec<Value> = verdict
        .families
        .iter()
        .map(|family| {
            let members: Vec<Value> = family.members.iter().map(reference_json).collect();
            let arrivals: Vec<Value> = family
                .arrivals
                .iter()
                .map(|arrival| match arrival {
                    Some(found) => json!({ "outpoint": found.outpoint, "confirmations": found.confirmations }),
                    None => Value::Null,
                })
                .collect();
            json!({
                "members": members,
                "counted": reference_json(&family.counted),
                "arrived": family.arrived,
                "found": family.found,
                "arrivals": arrivals,
            })
        })
        .collect();
    json!({
        "ok": verdict.ok(),
        "alert": verdict.alert(),
        "checks": checks,
        "levels": levels,
        "deposits_on_migrated_scripts": verdict.deposits_on_migrated_scripts,
        "spent_elsewhere": spent_elsewhere,
        "transactions": families,
        "notes": verdict.notes,
    })
}

/// Refuses an earlier version of a plan of another network than the newest's.
fn check_same_network(plan: &PlanFile, earlier: &[PlanFile]) -> Result<(), Failure> {
    for (position, earlier_plan) in earlier.iter().enumerate() {
        if earlier_plan.network != plan.network {
            return Err(other_network(&format!("earlier plan {}", position + 1), earlier_plan.network, plan.network));
        }
    }
    Ok(())
}

/// The earlier versions of a migration's plan, from their texts: each a `migration-plan/1` file that
/// holds its digest ([`read_plan`]), of the `network` given.
///
/// # Errors
///
/// A [`Failure`]: the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn read_earlier(texts: &[String], network: Network) -> Result<Vec<PlanFile>, Failure> {
    let mut earlier = Vec::new();
    for (position, text) in texts.iter().enumerate() {
        let what = format!("earlier plan {}", position + 1);
        let value = crate::json_text(text, &what, EXIT_INPUT)?;
        let file = read_plan(value).map_err(|refusal| fail(refusal.code, format!("{what}: {}", refusal.message)))?;
        if file.network != network {
            return Err(other_network(&what, file.network, network));
        }
        earlier.push(file);
    }
    Ok(earlier)
}

/// The refusal of `what` (an earlier plan), of the network `theirs` where the plan is of `ours`.
fn other_network(what: &str, theirs: Network, ours: Network) -> Failure {
    fail(
        EXIT_INPUT,
        format!("{what} refused: it is of the network {}, the plan of {}", network_name(theirs), network_name(ours)),
    )
}

/// What a refusal says of the facts digest a report names: the digest, when it is 64 hexadecimal
/// digits; else that it is none, never the text.
fn digest_named(text: Option<&str>) -> &str {
    let is_digest =
        |digest: &&str| digest.len() == SHA256_HEX_DIGITS && digest.bytes().all(|byte| byte.is_ascii_hexdigit());
    match text.filter(is_digest) {
        Some(digest) => digest,
        None => "none (or a text that is no digest, not repeated)",
    }
}

#[cfg(test)]
mod tests {
    //! The faults found while the single correction pass of the 2026-12-16 audit split this file
    //! (CUST.md, BMK-CUST-24/25): numbers from the facts or a report that made the kit panic, wrap
    //! or cut, and the clock read as time 0.

    use std::collections::BTreeMap;

    use bitcoin::Weight;
    use serde_json::json;

    use super::{
        candidate_of, least_tenths, least_value_that_holds, mempool_spends, replacement_minimum, Labels,
        MAX_BLOCK_VBYTES,
    };

    const OUTPOINT: &str = "0101010101010101010101010101010101010101010101010101010101010101:0";
    const TXID: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    fn facts_waiting(fee_sats: u64, vsize: u64) -> serde_json::Value {
        json!({ "mempool_spends": [{ "outpoint": OUTPOINT, "txid": TXID, "fee_sats": fee_sats, "vsize": vsize }] })
    }

    #[test]
    fn breaking_a_mempool_fee_above_all_the_bitcoin_there_is_or_a_size_above_a_block_is_refused() {
        let above_money = bitcoin::Amount::MAX_MONEY.to_sat() + 1;
        for facts in [facts_waiting(above_money, 200), facts_waiting(1_000, MAX_BLOCK_VBYTES + 1)] {
            let refused = mempool_spends(&facts).err().expect("refused");
            assert!(refused.message.starts_with("facts refused"), "{}", refused.message);
        }
    }

    #[test]
    fn passing_a_mempool_entry_of_a_real_fee_and_size_is_read() {
        let spends =
            mempool_spends(&facts_waiting(bitcoin::Amount::MAX_MONEY.to_sat(), MAX_BLOCK_VBYTES)).expect("read");
        let waiting = &spends[OUTPOINT];
        assert_eq!((waiting.fee, waiting.vsize), (Some(bitcoin::Amount::MAX_MONEY.to_sat()), Some(MAX_BLOCK_VBYTES)));
    }

    #[test]
    fn neutral_the_minimum_of_ordinary_fees_is_as_before() {
        // 1,000 sats for 200 vB waiting; 150 vB of its own: the fee plus 15 sats (100 sat/kvB),
        // above the 751 sats its rate gives 150 vB.
        assert_eq!(replacement_minimum(&[(1_000, 200)], 150), 1_015);
        assert_eq!(replacement_minimum(&[], 150), 15);
    }

    #[test]
    fn inverse_fees_past_what_64_bits_hold_give_the_largest_minimum_never_a_panic() {
        assert_eq!(replacement_minimum(&[(u64::MAX, 1), (u64::MAX, 1)], u64::MAX), u64::MAX);
        assert_eq!(replacement_minimum(&[(u64::MAX, 1)], 2), u64::MAX);
    }

    /// The fee a rate of `tenths` tenths of a sat/vB pays for `weight`, computed apart from the code:
    /// in 128 bits, rounded up, `u64::MAX` past what 64 bits hold (as the kit counts it).
    fn fee_paid_in_128_bits(tenths: u64, weight: Weight) -> u64 {
        let thousandths = u128::from(super::SAT_KWU_PER_TENTH_SAT_VB) * u128::from(tenths) * u128::from(weight.to_wu());
        let rate_overflows = u128::from(super::SAT_KWU_PER_TENTH_SAT_VB) * u128::from(tenths) > u128::from(u64::MAX);
        // bitcoin's fee_wu adds 999 before it divides, in 64 bits.
        let fee_overflows = thousandths + 999 > u128::from(u64::MAX);
        if rate_overflows || fee_overflows {
            return u64::MAX;
        }
        u64::try_from(thousandths.div_ceil(1_000)).expect("below u64::MAX once checked")
    }

    #[test]
    fn derived_the_least_rate_of_a_fee_near_the_largest_is_found_at_once_and_pays_it() {
        let weight = Weight::from_wu(600);
        for fee in [1, 1_000, bitcoin::Amount::MAX_MONEY.to_sat(), u64::MAX / 2, u64::MAX] {
            let tenths = least_tenths(fee, weight);
            let paid = fee_paid_in_128_bits(tenths, weight);
            assert!(paid >= fee, "{fee}: {tenths} tenths pay {paid}");
            let paid_one_tenth_less = fee_paid_in_128_bits(tenths - 1, weight);
            assert!(tenths == 1 || paid_one_tenth_less < fee, "{fee}: {tenths} tenths is not the least");
        }
    }

    #[test]
    fn passing_the_search_asks_at_most_64_times_whatever_the_value_it_finds() {
        for answer in [1, 2, 1_000, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
            let mut asked = 0_u32;
            let found = least_value_that_holds(1, u64::MAX, |value| {
                asked += 1;
                value >= answer
            });
            assert_eq!(found, answer);
            assert!(asked <= 64, "{answer}: asked {asked} times");
        }
    }

    #[test]
    fn breaking_a_condition_that_holds_nowhere_gives_the_highest_value_after_a_bounded_search() {
        let mut asked = 0_u32;
        let found = least_value_that_holds(1, u64::MAX, |_| {
            asked += 1;
            false
        });
        assert_eq!(found, u64::MAX);
        assert!(asked <= 64, "asked {asked} times");
    }

    #[test]
    fn neutral_ordinary_fees_get_the_rates_they_had() {
        // 600 weight units are 150 vB: 1,000 sats ask 6.7 sat/vB (1,005 sats), 150 sats ask 1 sat/vB.
        let weight = Weight::from_wu(600);
        assert_eq!(least_tenths(1_000, weight), 67);
        assert_eq!(least_tenths(150, weight), 10);
        assert_eq!(least_tenths(1, weight), 1);
    }

    #[test]
    fn inverse_a_condition_true_everywhere_gives_the_lowest_value() {
        assert_eq!(least_value_that_holds(1, u64::MAX, |_| true), 1);
        assert_eq!(least_value_that_holds(5, 5, |_| false), 5);
    }

    fn report_output(derivation_index: u64) -> serde_json::Value {
        json!({
            "outpoint": OUTPOINT,
            "script_pubkey": "0014".to_string() + &"11".repeat(20),
            "level": "EXPOSED_AT_REST",
            "value_sats": 10_000,
            "source": { "derivation_index": derivation_index },
        })
    }

    #[test]
    fn derived_a_derivation_index_above_32_bits_is_refused_not_cut() {
        let labels: Labels = (BTreeMap::new(), BTreeMap::new());
        let refused = candidate_of(&report_output(1 << 32), &[], &labels).expect_err("refused");
        assert!(refused.message.starts_with("report refused"), "{}", refused.message);
        assert!(candidate_of(&report_output(u64::from(u32::MAX)), &[], &labels).is_ok());
    }
}
