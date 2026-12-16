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

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash as _;
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bitcoin::{Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction};
use bmk_core::facts_json::parse_network;
use bmk_core::hashes::{hash160, p2sh_p2wpkh_hash, p2sh_p2wsh_hash, sha256};
use bmk_core::keys::six_encodings;
use bmk_core::Level;
use bmk_inputs::descriptors::{parse_descriptor, SingleDescriptor, SingleForm};
use bmk_plan::{Candidate, Destination, Grouping, Kept, KeptReason, Options};
use miniscript::descriptor::DescriptorType;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey as _};
use serde_json::{json, Value};

use crate::{fail, input_error, Failure, EXIT_CHECKS, EXIT_FACTS, EXIT_INPUT, EXIT_USAGE};

/// How far the destination's history is searched for its last used index.
const SEARCH: u32 = 1_000;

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

fn scanned_checksums(report: &Value) -> BTreeSet<String> {
    report["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|i| i["descriptor_checksums"].as_array().into_iter().flatten())
        .filter_map(|c| c.as_str().map(str::to_string))
        .collect()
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
        .filter_map(|s| match s.form {
            SingleForm::Miniscript(d) => Some(d),
            _ => None,
        })
        .collect()
}

/// The single descriptors of each descriptor given to the plan (the wallet's and the destination),
/// by its checksum: what [`partial_freshness`] reads to count once a script two inputs of the scan
/// derive, and to derive again the chains of an input that holds the destination.
fn given_singles(r: &PlanRequest, network: Network) -> BTreeMap<String, Vec<SingleDescriptor>> {
    r.descriptors
        .iter()
        .map(String::as_str)
        .chain([r.destination])
        .filter_map(|text| parse_descriptor(text, network, "descriptor").ok())
        .map(|p| (p.checksum, p.singles))
        .collect()
}

/// Scripts with any history in the facts, the x-coordinates of the keys they list as published, and
/// those the listed transactions publish (outputs, inputs, revealed scripts and leaves).
struct Seen {
    scripts: BTreeSet<ScriptBuf>,
    published_x: BTreeSet<[u8; 32]>,
    in_transactions_x: BTreeSet<[u8; 32]>,
}

fn seen_in(facts: &Value) -> Result<Seen, Failure> {
    let bad = |what: &str| fail(EXIT_FACTS, format!("facts refused: {what}"));
    let mut scripts = BTreeSet::new();
    for member in ["scripts", "utxos"] {
        for e in facts[member].as_array().into_iter().flatten() {
            let hex = e["script_pubkey"].as_str().ok_or_else(|| bad("a script without script_pubkey"))?;
            scripts
                .insert(ScriptBuf::from_bytes(Vec::<u8>::from_hex(hex).map_err(|_| bad("a script that is not hex"))?));
        }
    }
    let mut in_transactions_x = BTreeSet::new();
    for t in facts["transactions"].as_array().into_iter().flatten() {
        let raw = Vec::<u8>::from_hex(t["hex"].as_str().unwrap_or_default())
            .map_err(|_| bad("a transaction that is not hex"))?;
        let tx: Transaction = deserialize(&raw).map_err(|_| bad("a transaction that does not decode"))?;
        let mut prevouts = Vec::new();
        for p in t["prevout_scripts"].as_array().into_iter().flatten() {
            prevouts.push(match p.as_str() {
                Some(h) => {
                    Some(ScriptBuf::from_bytes(Vec::<u8>::from_hex(h).map_err(|_| bad("a script that is not hex"))?))
                }
                None => None,
            });
        }
        let refs: Vec<Option<&bitcoin::Script>> = prevouts.iter().map(|p| p.as_deref()).collect();
        // A transaction whose spent scripts the facts do not give publishes what its outputs show.
        if let Ok(e) = bmk_core::extract::extract(&tx, &refs) {
            in_transactions_x.extend(e.all_published_keys());
        }
        scripts.extend(prevouts.into_iter().flatten());
        scripts.extend(tx.output.into_iter().map(|o| o.script_pubkey));
    }
    let mut published_x = BTreeSet::new();
    for k in facts["published_keys"].as_array().into_iter().flatten() {
        let raw =
            Vec::<u8>::from_hex(k["key"].as_str().unwrap_or_default()).map_err(|_| bad("a key that is not hex"))?;
        let x = match raw.len() {
            32 => &raw[..],
            33 | 65 => &raw[1..33],
            _ => continue,
        };
        published_x.insert(x.try_into().expect("32 bytes"));
    }
    Ok(Seen { scripts, published_x, in_transactions_x })
}

/// The x-coordinates of the keys `d` uses at `index`.
fn xcoords_at(d: &Descriptor<DescriptorPublicKey>, index: u32) -> Result<Vec<[u8; 32]>, Failure> {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let definite =
        d.at_derivation_index(index).map_err(|e| fail(EXIT_INPUT, format!("destination index {index}: {e}")))?;
    let mut out = Vec::new();
    definite.for_each_key(|k| {
        out.push(k.derive_public_key(&secp).inner.x_only_public_key().0.serialize());
        true
    });
    Ok(out)
}

fn script_at(d: &Descriptor<DescriptorPublicKey>, index: u32) -> Result<ScriptBuf, Failure> {
    Ok(d.at_derivation_index(index).map_err(|e| fail(EXIT_INPUT, format!("index {index}: {e}")))?.script_pubkey())
}

/// Labels by address and by outpoint.
type Labels = (BTreeMap<String, String>, BTreeMap<String, String>);

/// The clusters of a BIP 329 labels file (JSON lines): the labels of addresses and of outputs.
/// Other kinds of label are not read.
pub fn clusters(text: &str) -> Result<Labels, Failure> {
    let (mut by_address, mut by_output) = (BTreeMap::new(), BTreeMap::new());
    for (n, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let v: Value =
            serde_json::from_str(line).map_err(|_| fail(EXIT_INPUT, format!("labels: line {} is not JSON", n + 1)))?;
        // A label written twice would be read as its last, where a person sees the first.
        if bmk_custody::member_written_twice(line).is_some() {
            return Err(fail(EXIT_INPUT, format!("labels: line {} names a member twice", n + 1)));
        }
        let (Some(kind), Some(reference), Some(label)) = (v["type"].as_str(), v["ref"].as_str(), v["label"].as_str())
        else {
            continue;
        };
        match kind {
            "addr" => by_address.insert(reference.to_string(), label.to_string()),
            "output" => by_output.insert(reference.to_string(), label.to_string()),
            _ => None,
        };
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
pub fn fee_rate(text: &str) -> Result<FeeRate, Failure> {
    let t = text.trim();
    let (whole, fraction) = match t.split_once('.') {
        Some((w, f)) if !f.is_empty() => (w, f),
        Some(_) => return Err(fail(EXIT_USAGE, FEE_RATE_FORM)),
        None => (t, ""),
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(fraction) || fraction.len() > 3 {
        return Err(fail(EXIT_USAGE, FEE_RATE_FORM));
    }
    let too_large = || fail(EXIT_USAGE, "--fee-rate is too large");
    let thousandths: u64 = format!("{fraction:0<3}").parse().expect("three digits");
    let kvb = whole
        .parse::<u64>()
        .ok()
        .and_then(|w| w.checked_mul(1_000))
        .and_then(|w| w.checked_add(thousandths))
        .ok_or_else(too_large)?;
    if kvb < MIN_FEE_RATE_SAT_KVB {
        return Err(below_min_relay());
    }
    Ok(FeeRate::from_sat_per_kwu(kvb.div_ceil(4)))
}

fn below_min_relay() -> Failure {
    fail(
        EXIT_USAGE,
        "--fee-rate must be at least 0.1 sat/vB, the lowest rate a node relays by default (Bitcoin Core's \
         minrelaytxfee since 29.1)",
    )
}

/// The rate the plan's context records, in sat/vB: a whole number as before, or a decimal.
fn rate_in_context(rate: FeeRate) -> Value {
    let kwu = rate.to_sat_per_kwu();
    if kwu.is_multiple_of(250) {
        json!(kwu / 250)
    } else {
        json!(kwu as f64 / 250.0)
    }
}

/// Checks what needs no input file: the network and the fee rate.
pub fn precheck_plan(network: &str, fee_rate: FeeRate) -> Result<Network, Failure> {
    let network = parse_network(network)
        .ok_or_else(|| fail(EXIT_USAGE, "--network must be bitcoin, testnet, testnet4, signet or regtest"))?;
    if fee_rate.to_sat_per_kwu() < MIN_FEE_RATE_SAT_KVB.div_ceil(4) {
        return Err(below_min_relay());
    }
    Ok(network)
}

/// Makes the plan as `bmk plan` makes it without `--keep-undetermined`: every output the report says
/// to migrate moves, those at `UNDETERMINED` included ([`plan_keeping`] with `keep_undetermined` false).
pub fn plan(r: &PlanRequest) -> Result<PlanResult, Failure> {
    plan_keeping(r, false)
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
pub fn plan_keeping(r: &PlanRequest, keep_undetermined: bool) -> Result<PlanResult, Failure> {
    let network = precheck_plan(r.network, r.fee_rate)?;
    let earlier = read_earlier(r.earlier_plans, &network.to_string())?;
    let report = r.report;
    if bmk_scan::canonical::report_digest(report) != report["digest"].as_str().unwrap_or_default() {
        return Err(fail(EXIT_INPUT, "report refused: its digest is not the SHA-256 of its content"));
    }
    let facts_sha256 = bmk_core::hashes::sha256(r.facts.as_bytes()).to_lower_hex_string();
    let facts = &crate::json_text(r.facts, "facts file", EXIT_FACTS)?;
    if report["facts"]["sha256"].as_str() != Some(facts_sha256.as_str()) {
        return Err(fail(
            EXIT_FACTS,
            format!(
                "facts refused: they are not those the report was computed from (the report names facts of SHA-256 {}, these are {facts_sha256})",
                digest_named(report["facts"]["sha256"].as_str())
            ),
        ));
    }
    let complete = facts["history"].as_str() == Some("complete");
    if !complete && !r.accept_partial_history {
        // The option is named where it could apply; elsewhere the refusal is the one it always was.
        let option = if by_script_source(facts) { PARTIAL_OPTION } else { "" };
        return Err(fail(EXIT_FACTS, format!("{PARTIAL_REFUSED}{option}")));
    }

    let scanned = scanned_checksums(report);
    let mut wallet = Vec::new();
    for (i, text) in r.descriptors.iter().enumerate() {
        wallet.extend(scanned_singles(text, network, &format!("descriptor {}", i + 1), &scanned)?);
    }
    // The destination the scan derived: one of the descriptors it was given, or a branch of one, the
    // receive chain `/0/*` of a wallet given as `<0;1>` (BIP 389), whose scripts the scan derived
    // under the wallet's checksum.
    let destination_singles =
        scanned_singles(r.destination, network, "destination", &scanned).or_else(|not_scanned| {
            let parsed = parse_descriptor(r.destination, network, "destination").map_err(input_error)?;
            match miniscript_singles(parsed.singles).as_slice() {
                [d] if wallet.contains(d) => Ok(vec![d.clone()]),
                _ => Err(not_scanned),
            }
        })?;
    let destination = match destination_singles.as_slice() {
        [d] if d.has_wildcard() => d.clone(),
        _ => return Err(fail(EXIT_INPUT, "the destination must be one ranged descriptor with one derivation path")),
    };
    if destination.desc_type() == DescriptorType::Tr {
        return Err(fail(EXIT_INPUT, bmk_plan::PlanError::DestinationExposedOnReceipt.to_string()));
    }
    if let Some((path, kind)) = bmk_inputs::account::off_purpose(&destination) {
        let given = bmk_inputs::account::type_name(&destination).unwrap_or("another type");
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

    if let Some((path, account)) = off_chain(&destination) {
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

    let (by_address, by_output) = match r.labels {
        Some(text) => clusters(text)?,
        None => Default::default(),
    };
    let mut candidates = Vec::new();
    for o in report["outputs"].as_array().into_iter().flatten() {
        let bad = || fail(EXIT_INPUT, "report refused: an output it lists cannot be read");
        let outpoint = OutPoint::from_str(o["outpoint"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        let script_pubkey = ScriptBuf::from_bytes(
            Vec::<u8>::from_hex(o["script_pubkey"].as_str().ok_or_else(bad)?).map_err(|_| bad())?,
        );
        let level: Level = serde_json::from_value(o["level"].clone()).map_err(|_| bad())?;
        let index = o["source"]["derivation_index"].as_u64().map(|i| i as u32);
        let derives = |d: &Descriptor<DescriptorPublicKey>| -> Option<Descriptor<_>> {
            let definite = d.at_derivation_index(if d.has_wildcard() { index? } else { 0 }).ok()?;
            (definite.script_pubkey() == script_pubkey).then_some(definite)
        };
        // Of a script written two ways, the writing that carries its keys' origins: a signer finds
        // its key by them.
        let descriptor = wallet
            .iter()
            .filter(|d| d.for_each_key(|k| !bmk_inputs::account::without_origin(k)))
            .find_map(derives)
            .or_else(|| wallet.iter().find_map(derives));
        let address = o["address"].as_str().unwrap_or_default();
        let cluster = by_output.get(&outpoint.to_string()).or_else(|| by_address.get(address)).cloned();
        candidates.push(Candidate {
            outpoint,
            value: Amount::from_sat(o["value_sats"].as_u64().ok_or_else(bad)?),
            script_pubkey,
            level,
            descriptor,
            cluster,
        });
    }

    let seen = seen_in(facts)?;
    let partial = if complete {
        None
    } else {
        let destination_checksum =
            parse_descriptor(r.destination, network, "destination").map_err(input_error)?.checksum;
        Some(partial_freshness(
            facts,
            r.facts,
            report,
            &destination,
            &destination_checksum,
            &given_singles(r, network),
        )?)
    };
    // What the server said waits in the mempool (never evidence): the outputs a waiting transaction
    // spends, and the unused scripts of the wallet one pays.
    let pending = mempool_spends(facts)?;
    let waiting_pays = mempool_pays(facts)?;
    // The wallet's descriptors that derive the destination's keys at the same indexes (the same chain
    // of keys under another script type, or a multisig that holds them): an index one of them used
    // is not new, though the destination's own script there has no history.
    let same_keys: Vec<&Descriptor<DescriptorPublicKey>> =
        wallet.iter().filter(|d| shares_keys(d, &destination)).collect();
    // The first new index: past the last one the destination's own chain used, and past the last
    // one those descriptors used, a script a transaction waiting in the mempool pays counted as used
    // unless this plan replaces that transaction (it spends an output that one spends).
    let first_new = |replaced: &BTreeSet<String>| -> Result<(u32, Option<u32>), Failure> {
        let mut used = seen.scripts.clone();
        used.extend(waiting_pays.iter().filter(|(_, t)| !replaced.contains(t)).map(|(s, _)| s.clone()));
        let own = last_used_index(&destination, &used)?;
        let mut last = own;
        for d in &same_keys {
            last = last.max(last_used_index(d, &used)?);
        }
        Ok((last.map_or(0, |u| u + 1), own))
    };
    let (mut first_fresh_index, mut own_last) = first_new(&BTreeSet::new())?;
    // The lock time of every transaction: the height of the tip the facts were read at, which every
    // facts file gives (chain-facts/1); 0 if it is not a block height, which no chain reaches.
    let tip_height = facts["tip"]["height"]
        .as_u64()
        .and_then(|h| u32::try_from(h).ok())
        .and_then(|h| bitcoin::absolute::Height::from_consensus(h).ok());
    // On the main network, a tip no chain can have reached by this computer's clock is refused: twice
    // the blocks of ten minutes since the genesis block (the chain has run at about one). No node
    // would take a transaction locked to it before that block. Read through the kit's own sources,
    // the tip's height is also read from its first transaction (BIP 34), under the work the network asks.
    if network == Network::Bitcoin {
        let genesis = u64::from(bitcoin::constants::genesis_block(network).header.time);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let reach = now.saturating_sub(genesis) / 600 * 2;
        if let Some(h) = tip_height.filter(|h| u64::from(h.to_consensus_u32()) > reach) {
            return Err(fail(
                EXIT_FACTS,
                format!(
                    "facts refused: their tip, block {h}, is beyond what the main network can have reached by this \
                     computer's clock (block {reach} at most), and the plan's lock time would keep its transactions \
                     out of every block until then: the server overstated it, or this computer's clock is wrong"
                ),
            ));
        }
    }
    let options = Options {
        fee_rate: r.fee_rate,
        max_fee: Amount::from_sat(r.max_fee),
        grouping: if r.per_cluster { Grouping::OnePerCluster } else { Grouping::OneTransaction },
        include_small: r.include_small,
        tip_height,
    };
    // A script moves whole: it stays as undetermined only when none of its outputs is at another level.
    let mut held: BTreeSet<&ScriptBuf> = if keep_undetermined {
        let elsewhere: BTreeSet<&ScriptBuf> =
            candidates.iter().filter(|c| c.level != Level::Undetermined).map(|c| &c.script_pubkey).collect();
        candidates.iter().map(|c| &c.script_pubkey).filter(|s| !elsewhere.contains(s)).collect()
    } else {
        BTreeSet::new()
    };
    // The migration's own new addresses: a transaction of an earlier version of this plan pays them.
    // Every output on one stays, whatever its level, and whichever transaction paid it.
    let ours: BTreeSet<&ScriptBuf> =
        earlier.iter().flat_map(|e| &e.txs).flat_map(|t| t.unsigned.output.iter().map(|o| &o.script_pubkey)).collect();
    held.extend(candidates.iter().map(|c| &c.script_pubkey).filter(|s| ours.contains(s)));
    let moving: Vec<Candidate> = candidates.iter().filter(|c| !held.contains(&c.script_pubkey)).cloned().collect();
    let plan_from = |first_fresh_index: u32| {
        bmk_plan::plan(&moving, &Destination { descriptor: destination.clone(), first_fresh_index }, &options)
            .map_err(|e| fail(EXIT_INPUT, format!("no plan: {e}")))
    };
    let mut planned = plan_from(first_fresh_index)?;
    // The waiting transactions this plan replaces: at most one of the two confirms, so what they pay
    // may be paid again. The outputs a plan spends do not depend on its destination indexes.
    let replaced: BTreeSet<String> = planned
        .transactions
        .iter()
        .flat_map(|t| &t.inputs)
        .filter_map(|i| pending.get(&i.candidate.outpoint.to_string()).map(|w| w.txid.clone()))
        .collect();
    if !replaced.is_empty() && !waiting_pays.is_empty() {
        let (again, own) = first_new(&replaced)?;
        if again != first_fresh_index {
            (first_fresh_index, own_last) = (again, own);
            planned = plan_from(first_fresh_index)?;
        }
    }
    // Within the gap limit of the destination's own chain: a wallet, and a restore of the seed, stop
    // looking after that many unused addresses in a row.
    let unused_before = first_fresh_index - own_last.map_or(0, |u| u + 1);
    if unused_before >= GAP_LIMIT {
        return Err(fail(
            EXIT_INPUT,
            format!(
                "the destination's first new address would be index {first_fresh_index}, with {unused_before} unused \
                 addresses before it on its chain: a wallet stops looking after {GAP_LIMIT} unused addresses in a row \
                 (BIP 44's gap limit), so neither the wallet nor a restore of the seed would see the coins. A \
                 descriptor of the wallet derives the same keys and used them up to index {}: give the destination \
                 of another account, whose keys no descriptor of the wallet uses",
                first_fresh_index - 1
            ),
        ));
    }
    if !held.is_empty() {
        // Every kept output in the report's order: the planner's own reasons, the migration's own
        // addresses, and the undetermined.
        let mut by_outpoint: BTreeMap<OutPoint, Kept> = planned.kept.drain(..).map(|k| (k.outpoint, k)).collect();
        planned.kept = candidates
            .iter()
            .filter_map(|c| {
                by_outpoint.remove(&c.outpoint).or_else(|| {
                    held.contains(&c.script_pubkey).then(|| Kept {
                        outpoint: c.outpoint,
                        reason: if ours.contains(&c.script_pubkey) {
                            KeptReason::PaidByThisMigration
                        } else {
                            KeptReason::Undetermined
                        },
                    })
                })
            })
            .collect();
    }
    let paid_while_waiting: BTreeSet<&ScriptBuf> =
        waiting_pays.iter().filter(|(_, t)| !replaced.contains(t)).map(|(s, _)| s).collect();
    for t in &planned.transactions {
        for o in &t.outputs {
            let keys = xcoords_at(&destination, o.index)?;
            let published = keys.iter().any(|x| seen.published_x.contains(x));
            if seen.scripts.contains(&o.script_pubkey) || published {
                return Err(fail(
                    EXIT_INPUT,
                    format!("destination index {} is not fresh: the facts show it used or its key published", o.index),
                ));
            }
            if paid_while_waiting.contains(&o.script_pubkey) {
                return Err(fail(
                    EXIT_INPUT,
                    format!("destination index {} is not fresh: a transaction waiting in the mempool pays it", o.index),
                ));
            }
            if let Some(window) = partial {
                partial_index_fresh(&destination, o.index, &keys, window, &seen)?;
            }
        }
    }

    let mut context = json!({
        "network": network.to_string(),
        "report_digest": report["digest"],
        "destination": destination.to_string(),
        "first_fresh_index": first_fresh_index,
        "fee_rate_sat_vb": rate_in_context(r.fee_rate),
        "max_fee_sats": r.max_fee,
        "lock_time": tip_height.map_or(0, |h| h.to_consensus_u32()),
    });
    // A plan from a complete history is written as before; one from a partial history says so.
    if partial.is_some() {
        context["freshness"] = json!(FRESH_PARTIAL);
    }
    let value = planned.to_value_with(context);
    let moving: usize = planned.transactions.iter().map(|t| t.inputs.len()).sum();
    let mut warnings: Vec<String> = planned.warnings.iter().map(ToString::to_string).collect();
    // Said to the person, and kept out of the plan's file: what a transaction tells the chain, what
    // the server said waits in the mempool, and what a transaction shows of an address it leaves.
    let candidate_of: BTreeMap<OutPoint, &Candidate> = candidates.iter().map(|c| (c.outpoint, c)).collect();
    for (t, tx) in planned.transactions.iter().enumerate() {
        let addresses: BTreeSet<&ScriptBuf> = tx.inputs.iter().map(|i| &i.candidate.script_pubkey).collect();
        if addresses.len() > 1 {
            warnings.push(links_addresses(t, addresses.len(), partial.is_some(), r.per_cluster));
        }
        let mut by_spender: BTreeMap<&str, (Vec<String>, &Waiting)> = BTreeMap::new();
        for i in &tx.inputs {
            let outpoint = i.candidate.outpoint.to_string();
            if let Some(w) = pending.get(&outpoint) {
                by_spender.entry(w.txid.as_str()).or_insert_with(|| (Vec::new(), w)).0.push(outpoint);
            }
        }
        if !by_spender.is_empty() {
            let waiting: Vec<&Waiting> = by_spender.values().map(|(_, w)| *w).collect();
            let verdict = replacement_verdict(&waiting, tx.fee.to_sat(), tx.weight);
            for (spender, (outpoints, _)) in &by_spender {
                warnings.push(spent_in_mempool(t, outpoints, spender, &verdict));
            }
        }
        let shown: Vec<String> = planned
            .kept
            .iter()
            .filter(|k| k.reason == KeptReason::Small)
            .filter_map(|k| candidate_of.get(&k.outpoint))
            .filter(|c| c.level != Level::ExposedAtRest && addresses.contains(&c.script_pubkey))
            .map(|c| c.outpoint.to_string())
            .collect();
        if !shown.is_empty() {
            warnings.push(shows_key_of_kept(t, &shown));
        }
    }
    if facts.get("mempool_spends").is_none() && facts.get("mempool_pays").is_none() && !reads_mempool(facts) {
        warnings.push(MEMPOOL_UNREAD.to_string());
    }
    Ok(PlanResult {
        value,
        transactions: planned.transactions.len(),
        moving,
        kept: planned.kept.len(),
        warnings,
        freshness: if partial.is_some() { FRESH_PARTIAL } else { FRESH_COMPLETE },
    })
}

/// What a transaction that spends several addresses tells the chain, in the words of the site's page.
/// Read through a server, no output can be shown safe to leave: every address holding coins moves.
fn links_addresses(transaction: usize, addresses: usize, partial: bool, per_cluster: bool) -> String {
    let mut s = format!(
        "transaction {transaction} spends {addresses} addresses: moving several addresses in one transaction tells \
         the chain they belong together, for anyone to see from then on"
    );
    if partial && !per_cluster {
        s.push_str(
            "; read through a server, a public one included, no output can be shown safe to leave, so every \
             address holding coins moves: the whole wallet goes together",
        );
    }
    if !per_cluster {
        s.push_str(
            "; to keep addresses apart, label them (BIP 329) and plan one transaction per label (--labels and \
             --per-cluster; labels and per_cluster in the API)",
        );
    }
    s
}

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
    let bad = || fail(EXIT_FACTS, "facts refused: an entry of mempool_spends cannot be read");
    let mut out = BTreeMap::new();
    for e in facts["mempool_spends"].as_array().into_iter().flatten() {
        let outpoint = OutPoint::from_str(e["outpoint"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        let txid = bitcoin::Txid::from_str(e["txid"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        let (fee, vsize) = (e["fee_sats"].as_u64(), e["vsize"].as_u64().filter(|v| *v > 0));
        out.insert(outpoint.to_string(), Waiting { txid: txid.to_string(), fee, vsize });
    }
    Ok(out)
}

/// The unused scripts of the wallet that a transaction waiting in the mempool pays, with that
/// transaction's txid: what the server said when the facts were read (`mempool_pays`). Not
/// evidence; a plan counts them as used when it chooses its new addresses.
fn mempool_pays(facts: &Value) -> Result<Vec<(ScriptBuf, String)>, Failure> {
    let bad = || fail(EXIT_FACTS, "facts refused: an entry of mempool_pays cannot be read");
    let mut out = Vec::new();
    for e in facts["mempool_pays"].as_array().into_iter().flatten() {
        let script = Vec::<u8>::from_hex(e["script_pubkey"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        let txid = bitcoin::Txid::from_str(e["txid"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        out.push((ScriptBuf::from_bytes(script), txid.to_string()));
    }
    Ok(out)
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
pub fn replacement_minimum(waiting: &[(u64, u64)], vsize: u64) -> u64 {
    let fees: u64 = waiting.iter().map(|(fee, _)| fee).sum();
    let own_size = (INCREMENTAL_RELAY_SAT_KVB * vsize).div_ceil(1_000);
    let higher_rate =
        waiting.iter().map(|&(fee, size)| (u128::from(fee) * u128::from(vsize) / u128::from(size.max(1))) as u64 + 1);
    higher_rate.fold(fees + own_size, u64::max)
}

/// The end of the sentence that names a waiting transaction a transaction of the plan conflicts with:
/// whether it replaces it, when the facts give the waiting fees and sizes, and what it takes otherwise.
fn replacement_verdict(waiting: &[&Waiting], fee: u64, weight: bitcoin::Weight) -> String {
    let vsize = weight.to_vbytes_ceil();
    let own_size = (INCREMENTAL_RELAY_SAT_KVB * vsize).div_ceil(1_000);
    let known: Option<Vec<(u64, u64)>> = waiting.iter().map(|w| Some((w.fee?, w.vsize?))).collect();
    let Some(known) = known else {
        return format!(
            "this plan replaces it (the fee bump) only if it pays at least the waiting transaction's fee plus \
             {own_size} sats for its own size, at a higher rate (what Bitcoin Core 32.1 asks of a replacement): a \
             smaller raise is refused"
        );
    };
    let minimum = replacement_minimum(&known, vsize);
    let fees: u64 = known.iter().map(|(f, _)| f).sum();
    if fee >= minimum {
        format!(
            "this plan replaces it (the fee bump): it pays {fee} sats, at least the {fees} sats of what it replaces \
             plus {own_size} sats for its own size, at a higher rate, as Bitcoin Core 32.1 asks of a replacement"
        )
    } else {
        format!(
            "this plan does not pay enough to replace it: Bitcoin Core 32.1 takes a replacement only if it pays at \
             least {minimum} sats here (the {fees} sats of what it replaces, plus {own_size} sats for its own size, \
             at a higher rate), and this plan pays {fee}: make it again at {} sat/vB or more",
            tenths(least_tenths(minimum, weight))
        )
    }
}

/// The least rate, in tenths of a sat/vB, at which the plan pays at least `fee` for `weight`.
fn least_tenths(fee: u64, weight: bitcoin::Weight) -> u64 {
    // A tenth of a sat/vB is 25 sats per 1,000 weight units, as `fee_rate` keeps it.
    let pays = |k: u64| FeeRate::from_sat_per_kwu(25 * k).fee_wu(weight).map_or(u64::MAX, Amount::to_sat);
    let mut k = (fee * 1_000).div_ceil(25 * weight.to_wu().max(1)).max(1);
    while k > 1 && pays(k - 1) >= fee {
        k -= 1;
    }
    while pays(k) < fee {
        k += 1;
    }
    k
}

/// A rate in tenths of a sat/vB, as a person writes it.
fn tenths(k: u64) -> String {
    if k.is_multiple_of(10) {
        (k / 10).to_string()
    } else {
        format!("{}.{}", k / 10, k % 10)
    }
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

/// The small outputs a transaction of the plan leaves on an address it spends from, whose key the
/// facts do not show yet: that transaction shows it.
fn shows_key_of_kept(transaction: usize, outpoints: &[String]) -> String {
    format!(
        "transaction {transaction} shows the key of the address that still holds {}, kept for being small (at most \
         10,000 sats: it may carry an inscription or a rune): once it confirms, they are exposed at rest; move \
         them too with --include-small (include_small in the API), or spend them on their own",
        outpoints.join(", ")
    )
}

/// The last index of the ranged descriptor `d` whose script is among `used` (those with history in
/// the facts, and those a transaction waiting in the mempool pays), searched up to [`SEARCH`]; none
/// for a descriptor without a wildcard.
fn last_used_index(d: &Descriptor<DescriptorPublicKey>, used: &BTreeSet<ScriptBuf>) -> Result<Option<u32>, Failure> {
    if !d.has_wildcard() {
        return Ok(None);
    }
    let mut last = None;
    for i in 0..SEARCH {
        if used.contains(&script_at(d, i)?) {
            last = Some(i);
        }
    }
    Ok(last)
}

/// Whether the ranged descriptor `d` derives a key of the destination's at the same index: the same
/// chain of keys under another script type, or a multisig that holds one of them.
fn shares_keys(d: &Descriptor<DescriptorPublicKey>, destination: &Descriptor<DescriptorPublicKey>) -> bool {
    d.has_wildcard()
        && match (xcoords_at(d, 0), xcoords_at(destination, 0)) {
            (Ok(a), Ok(b)) => a.iter().any(|x| b.contains(x)),
            _ => false,
        }
}

/// For a single-key destination whose key path starts with the purpose of BIP 44, 49, 84 or 86: the
/// path of its addresses, and its account's, when that path is not an account's receive or change
/// chain (m/purpose'/coin'/account'/0 or 1, then the address index), the only two chains a wallet,
/// and a restore of the seed, derive. A key without its origin names no path.
fn off_chain(d: &Descriptor<DescriptorPublicKey>) -> Option<(String, String)> {
    use bitcoin::bip32::ChildNumber;
    if !matches!(
        d.desc_type(),
        DescriptorType::Pkh | DescriptorType::Wpkh | DescriptorType::ShWpkh | DescriptorType::Tr
    ) {
        return None;
    }
    let mut out = None;
    d.for_each_key(|k| {
        let DescriptorPublicKey::XPub(x) = k else { return true };
        let mut steps: Vec<ChildNumber> = Vec::new();
        if let Some((_, p)) = &x.origin {
            steps.extend(p.into_iter().copied());
        }
        if x.xkey.depth == 0 || x.origin.is_some() {
            steps.extend(x.derivation_path.into_iter().copied());
        }
        let purpose = matches!(steps.first(), Some(ChildNumber::Hardened { index: 44 | 49 | 84 | 86 }));
        let receive_or_change = steps.len() == 4
            && steps[..3].iter().all(ChildNumber::is_hardened)
            && matches!(steps[3], ChildNumber::Normal { index: 0 | 1 })
            && x.wildcard == miniscript::descriptor::Wildcard::Unhardened;
        if purpose && !receive_or_change {
            let written = |s: &[ChildNumber]| {
                s.iter().fold(String::from("m"), |mut p, c| {
                    match c {
                        ChildNumber::Hardened { index } => p.push_str(&format!("/{index}h")),
                        ChildNumber::Normal { index } => p.push_str(&format!("/{index}")),
                    }
                    p
                })
            };
            out = Some((format!("{}/*", written(&steps)), written(&steps[..steps.len().min(3)])));
        }
        true
    });
    out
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
pub fn partial_freshness(
    facts: &Value,
    facts_text: &str,
    report: &Value,
    destination: &Descriptor<DescriptorPublicKey>,
    destination_checksum: &str,
    given: &BTreeMap<String, Vec<SingleDescriptor>>,
) -> Result<u64, Failure> {
    let refuse = |what: String| fail(EXIT_FACTS, format!("partial history refused: {what}"));
    let p = &facts["provenance"];
    if !by_script_source(facts) {
        return Err(refuse(
            "it is accepted only from a server asked about the wallet's scripts and their neighbour scripts \
             (bmk-facts light, esplora or wallet); these facts do not come from one"
                .to_string(),
        ));
    }
    let asked = p["scripts_asked"].as_u64().unwrap_or(0);
    let neighbours = p["neighbour_scripts_asked"].as_u64().unwrap_or(0);
    if neighbours == 0 {
        return Err(refuse(
            "the server was asked about no neighbour script (read without them, or no output to move): \
             read the facts again with the neighbours"
                .to_string(),
        ));
    }
    // Each input of the scan: how many scripts it derived, and its single descriptors when every
    // descriptor it names was given to the plan.
    let inputs: Vec<(u64, Option<Vec<&SingleForm>>)> = report["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|i| {
            let forms = i["descriptor_checksums"].as_array().filter(|c| !c.is_empty()).and_then(|checksums| {
                checksums.iter().try_fold(Vec::new(), |mut all, c| {
                    all.extend(given.get(c.as_str()?)?.iter().map(|s| &s.form));
                    Some(all)
                })
            });
            (i["scripts"].as_u64().unwrap_or(0), forms)
        })
        .collect();
    let distinct = report["distinct_scripts"].as_u64();
    let derived = distinct.unwrap_or_else(|| bmk_scan::scripts_counted_by_inputs(&inputs));
    if asked.checked_sub(neighbours) != Some(derived) {
        // An input of the scan whose descriptors the plan was not given: the plan cannot tell which of
        // its scripts another input derives too, and counts them all. Say so before blaming the facts.
        let not_given: Vec<&str> = report["inputs"]
            .as_array()
            .into_iter()
            .flatten()
            .zip(&inputs)
            .filter(|(i, (_, forms))| {
                forms.is_none() && i["descriptor_checksums"].as_array().is_some_and(|c| !c.is_empty())
            })
            .filter_map(|(i, _)| i["label"].as_str())
            .collect();
        if distinct.is_none() && !not_given.is_empty() {
            return Err(refuse(format!(
                "the server was asked about {} wallet scripts and the report's scan derived {derived}, counted \
                 without knowing which scripts of {} (not given to bmk plan) another input derives too: give bmk \
                 plan every descriptor, descriptor file and extended public key given to bmk scan (--descriptor, \
                 --descriptor-file, --xpub), so that it counts once a script two of them derive",
                asked.saturating_sub(neighbours),
                not_given.join(", ")
            )));
        }
        let counted = match distinct {
            Some(_) => "each counted once",
            None => "with every input of the scan given to bmk plan",
        };
        return Err(refuse(format!(
            "the server was asked about {} wallet scripts and the report's scan derived {derived}, {counted}: the \
             facts and the scan read different scripts; read the facts and scan the wallet with the same inputs and \
             the same gap limit",
            asked.saturating_sub(neighbours)
        )));
    }
    let window = report["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["descriptor_checksums"] == json!([destination_checksum]))
        .and_then(|i| i["scripts"].as_u64())
        .or_else(|| chain_window(facts_text, report, given, destination))
        .ok_or_else(|| {
            refuse(
                "the kit cannot tell which of the destination's addresses the server was asked about: give bmk \
                 plan every descriptor, descriptor file and extended public key given to bmk scan (--descriptor, \
                 --descriptor-file, --xpub), the destination among them or a chain of one of them, such as the \
                 receive chain .../0/* of a <0;1> descriptor; or scan the destination as a descriptor of its own \
                 (--descriptor, for bmk-facts and bmk scan alike)"
                    .to_string(),
            )
        })?;
    let fingerprints = destination_fingerprints(destination);
    for d in report["declarations"].as_array().into_iter().flatten() {
        if d["via"] == "extended_public_key" && d["reference"].as_str().is_some_and(|f| fingerprints.contains(f)) {
            return Err(refuse(format!(
                "the extended public key {} was declared disclosed, and the destination derives from it: \
                 whoever holds it can see and pay its addresses",
                d["reference"].as_str().unwrap_or_default()
            )));
        }
    }
    Ok(window)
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
    use bmk_core::ChainFacts as _;
    use bmk_scan::{derivation_reach, DerivationReach, ScriptUse, MAX_DERIVATION_INDEX, MAX_GAP_LIMIT};
    let facts = bmk_core::facts_json::parse_facts(facts_text).ok()?;
    // The scan's items, input by input, each descriptor's chains in their order, and what the report
    // says each input derived. No descriptor stands for a fixed script of a list that holds coins.
    let mut items: Vec<(usize, Option<&SingleDescriptor>)> = Vec::new();
    let mut recorded: Vec<u64> = Vec::new();
    for (i, input) in report["inputs"].as_array()?.iter().enumerate() {
        let checksums = input["descriptor_checksums"].as_array()?;
        for c in checksums {
            items.extend(given.get(c.as_str()?)?.iter().map(|s| (i, Some(s))));
        }
        if checksums.is_empty() {
            let holding = input["scripts_with_unspent_outputs"].as_u64()?;
            if holding > facts.meta.counts.utxos as u64 {
                return None;
            }
            items.extend((0..holding).map(|_| (i, None)));
            recorded.push(holding);
        } else {
            recorded.push(input["scripts"].as_u64()?);
        }
    }
    let target = SingleForm::Miniscript(destination.clone());
    let at: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, (_, s))| s.is_some_and(|s| s.ranged && s.form == target))
        .map(|(k, _)| k)
        .collect();
    if at.is_empty() {
        return None;
    }
    let chain = &facts.index;
    let deriver = bmk_inputs::descriptors::Deriver::default();
    let ranged: Vec<bool> = items.iter().map(|(_, s)| s.is_some_and(|s| s.ranged)).collect();
    // What the facts show of each item's scripts, derived once and kept from one gap limit to the next.
    let mut known: Vec<Vec<ScriptUse>> = vec![Vec::new(); items.len()];
    let mut reach = |gap: u32| -> Option<DerivationReach> {
        derivation_reach(&ranged, gap, MAX_DERIVATION_INDEX, &mut |k, start, end| {
            let Some(single) = items[k].1 else {
                return Ok::<_, ()>(vec![ScriptUse { used: true, holding: true }]);
            };
            while known[k].len() < end as usize {
                let d = deriver.derive(single, known[k].len() as u32, "descriptor").map_err(|_| ())?;
                known[k].push(ScriptUse {
                    used: chain.script_used(&d.script_pubkey),
                    holding: !chain.unspent_outputs(&d.script_pubkey).is_empty(),
                });
            }
            Ok::<_, ()>(known[k][start as usize..end as usize].to_vec())
        })
        .ok()
    };
    let totals = |r: &DerivationReach| {
        let mut t = vec![0u64; recorded.len()];
        for (k, (i, _)) in items.iter().enumerate() {
            t[*i] += r.scripts[k];
        }
        t
    };
    let wanted: u64 = recorded.iter().sum();
    // The smallest gap limit whose derivation reaches the report's numbers: doubled, then halved.
    let (mut below, mut gap) = (0u32, 1u32);
    while totals(&reach(gap)?).iter().sum::<u64>() < wanted {
        if gap == MAX_GAP_LIMIT {
            return None;
        }
        (below, gap) = (gap, gap.saturating_mul(2).min(MAX_GAP_LIMIT));
    }
    while gap - below > 1 {
        let mid = below + (gap - below) / 2;
        if totals(&reach(mid)?).iter().sum::<u64>() >= wanted {
            gap = mid;
        } else {
            below = mid;
        }
    }
    let r = reach(gap)?;
    (totals(&r) == recorded).then(|| at.iter().map(|&k| r.scripts[k]).max().unwrap_or(0))
}

/// Whether the facts say they come from a server asked about the wallet's scripts one by one, with
/// their neighbour scripts available: `bmk-facts` light, esplora or wallet.
fn by_script_source(facts: &Value) -> bool {
    let p = &facts["provenance"];
    p["mode"] == "light" && matches!(p["server_kind"].as_str(), Some("electrum" | "esplora" | "bitcoin-core-wallet"))
}

/// The fingerprints of the destination's extended keys, of each key along their unhardened paths,
/// of their parents, and of their origins: a declared key with one of them may derive the destination.
fn destination_fingerprints(d: &Descriptor<DescriptorPublicKey>) -> BTreeSet<String> {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let mut out = BTreeSet::new();
    d.for_each_key(|k| {
        if let DescriptorPublicKey::XPub(x) = k {
            out.insert(x.xkey.fingerprint().to_string());
            out.insert(x.xkey.parent_fingerprint.to_string());
            if let Some((fp, _)) = &x.origin {
                out.insert(fp.to_string());
            }
            let mut current = x.xkey;
            for step in x.derivation_path.into_iter().take_while(|s| s.is_normal()) {
                match current.ckd_pub(&secp, *step) {
                    Ok(next) => {
                        out.insert(next.fingerprint().to_string());
                        current = next;
                    }
                    Err(_) => break,
                }
            }
        }
        true
    });
    out
}

/// The scripts in which the key `x` would be paid or committed to by hash, other than through a
/// revealed script: P2PK and P2PKH under each of its six SEC encodings, P2WPKH and P2SH-P2WPKH under
/// the two compressed ones, and a P2TR output whose output key is `x` itself (the neighbour scripts
/// `bmk-facts` asks a server about).
fn key_forms(x: &[u8; 32]) -> Vec<ScriptBuf> {
    let mut out = Vec::new();
    if let Some(encodings) = six_encodings(x) {
        for (_, e) in encodings.iter() {
            let kh = hash160(e);
            out.push(ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array(kh)));
            let mut pk = vec![e.len() as u8];
            pk.extend_from_slice(e);
            pk.push(0xac);
            out.push(ScriptBuf::from_bytes(pk));
            if e.len() == 33 {
                out.push(ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(kh)));
                out.push(ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_byte_array(p2sh_p2wpkh_hash(&kh))));
            }
        }
    }
    let mut tr = vec![0x51, 0x20];
    tr.extend_from_slice(x);
    out.push(ScriptBuf::from_bytes(tr));
    out
}

/// The three outputs that commit to the script `s`: P2SH, P2WSH and P2SH-P2WSH.
fn script_forms(s: &bitcoin::Script) -> Vec<ScriptBuf> {
    let b = s.as_bytes();
    vec![
        ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_byte_array(hash160(b))),
        ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array(sha256(b))),
        ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_byte_array(p2sh_p2wsh_hash(b))),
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
    let refuse = |what: String| fail(EXIT_INPUT, format!("destination index {index} is not fresh: {what}"));
    if u64::from(index) >= window {
        return Err(refuse(format!(
            "the server was asked about the destination's first {window} addresses only: read the facts and scan \
             again with a larger gap limit, the same for both"
        )));
    }
    let definite =
        destination.at_derivation_index(index).map_err(|e| fail(EXIT_INPUT, format!("index {index}: {e}")))?;
    let mut forms: Vec<ScriptBuf> = keys.iter().flat_map(key_forms).collect();
    if let Ok(inner) = definite.explicit_script() {
        if inner != definite.script_pubkey() {
            forms.extend(script_forms(&inner));
        }
    }
    if let Some(s) = forms.iter().find(|s| seen.scripts.contains(*s)) {
        return Err(refuse(format!(
            "another form of its key or script ({}) has a transaction the server listed",
            s.to_hex_string()
        )));
    }
    if keys.iter().any(|x| seen.in_transactions_x.contains(x)) {
        return Err(refuse("its key appears in a transaction the server listed".to_string()));
    }
    Ok(())
}

/// One transaction of a plan file, as the later commands need it.
pub struct PlannedTx {
    /// The unsigned transaction.
    pub unsigned: bitcoin::Transaction,
    /// Each input: the output it spends, that output, and the descriptor that gives its script.
    pub inputs: Vec<(OutPoint, bitcoin::TxOut, Descriptor<miniscript::descriptor::DefiniteDescriptorKey>)>,
    /// The destination's derivation index of each output.
    pub output_indexes: Vec<u32>,
    /// The fee.
    pub fee: Amount,
}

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
}

/// Reads a plan's JSON (`migration-plan/1`): its digest checked, every transaction decoded, every
/// input's descriptor giving its script, every amount and the sums of each transaction's inputs and
/// outputs within the 21 million bitcoin there are, every output index a derivation index.
pub fn read_plan(value: Value) -> Result<PlanFile, Failure> {
    let bad = |what: &str| fail(EXIT_INPUT, format!("plan refused: {what}"));
    if value["format"] != "migration-plan/1" {
        return Err(bad("not a migration-plan/1 file"));
    }
    if !bmk_plan::digest_holds(&value) {
        return Err(bad("its digest is not the SHA-256 of its content: it was changed after it was made"));
    }
    let destination =
        Descriptor::<DescriptorPublicKey>::from_str(value["context"]["destination"].as_str().unwrap_or_default())
            .map_err(|_| bad("no destination in its context (made by bmk plan?)"))?;
    let max_fee =
        Amount::from_sat(value["context"]["max_fee_sats"].as_u64().ok_or_else(|| bad("no fee cap in its context"))?);
    let mut txs = Vec::new();
    for t in value["transactions"].as_array().into_iter().flatten() {
        let unsigned: bitcoin::Transaction =
            bitcoin::consensus::encode::deserialize_hex(t["unsigned_tx"].as_str().unwrap_or_default())
                .map_err(|_| bad("an unsigned transaction that does not decode"))?;
        let mut inputs = Vec::new();
        // No amount above the bitcoin there are, nor a sum of them: the sums made later (the fee
        // of `bmk_finalize`) cannot overflow.
        let mut sum_in = Amount::ZERO;
        for (n, i) in t["inputs"].as_array().into_iter().flatten().enumerate() {
            let outpoint =
                OutPoint::from_str(i["outpoint"].as_str().unwrap_or_default()).map_err(|_| bad("an outpoint"))?;
            if unsigned.input.get(n).map(|x| x.previous_output) != Some(outpoint) {
                return Err(bad("its inputs are not those of its unsigned transaction"));
            }
            let value = Amount::from_sat(i["value_sats"].as_u64().ok_or_else(|| bad("an input value"))?);
            if value > Amount::MAX_MONEY {
                return Err(bad("an input of more than the 21 million bitcoin there are"));
            }
            sum_in = sum_in
                .checked_add(value)
                .filter(|s| *s <= Amount::MAX_MONEY)
                .ok_or_else(|| bad("inputs that add up to more than the 21 million bitcoin there are"))?;
            let prevout = bitcoin::TxOut {
                value,
                script_pubkey: ScriptBuf::from_bytes(
                    Vec::<u8>::from_hex(i["script_pubkey"].as_str().unwrap_or_default())
                        .map_err(|_| bad("an input script"))?,
                ),
            };
            let descriptor = Descriptor::<DescriptorPublicKey>::from_str(i["descriptor"].as_str().unwrap_or_default())
                .ok()
                .and_then(|d| d.at_derivation_index(0).ok())
                .ok_or_else(|| bad("an input without its descriptor"))?;
            if descriptor.script_pubkey() != prevout.script_pubkey {
                return Err(bad("an input whose descriptor does not give its script"));
            }
            inputs.push((outpoint, prevout, descriptor));
        }
        // Every input the transaction spends is one the plan lists: an input left out would be
        // signed and spent with no amount stated, all of it fee.
        if inputs.len() != unsigned.input.len() {
            return Err(bad("its inputs are not those of its unsigned transaction"));
        }
        // An index is a derivation index (below 2^32): one past it is refused, never cut to another.
        let output_indexes: Vec<u32> = t["outputs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|o| o["index"].as_u64().and_then(|i| u32::try_from(i).ok()))
            .collect::<Option<_>>()
            .ok_or_else(|| bad("an output without its destination index"))?;
        // A PSBT tells the signer that each output is the destination's own: an output that does
        // not pay the destination at its index would be shown as the owner's.
        if output_indexes.len() != unsigned.output.len() {
            return Err(bad("its outputs are not those of its unsigned transaction"));
        }
        let sum_out = unsigned.output.iter().try_fold(Amount::ZERO, |a, o| {
            a.checked_add(o.value).filter(|s| o.value <= Amount::MAX_MONEY && *s <= Amount::MAX_MONEY)
        });
        if sum_out.is_none() {
            return Err(bad("outputs that pay more than the 21 million bitcoin there are"));
        }
        for (o, index) in output_indexes.iter().enumerate() {
            let paid = destination
                .at_derivation_index(*index)
                .map(|d| d.script_pubkey() == unsigned.output[o].script_pubkey)
                .unwrap_or(false);
            if !paid {
                return Err(bad(&format!("its output {o} does not pay the destination at index {index}")));
            }
        }
        let fee = Amount::from_sat(t["fee_sats"].as_u64().ok_or_else(|| bad("a transaction without its fee"))?);
        txs.push(PlannedTx { unsigned, inputs, output_indexes, fee });
    }
    Ok(PlanFile { value, txs, destination, max_fee })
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
pub fn signer(name: &str) -> Result<bmk_psbt::Signer, Failure> {
    bmk_psbt::Signer::from_name(name).ok_or_else(|| {
        let names: Vec<&str> = bmk_psbt::Signer::ALL.iter().map(|s| s.name()).collect();
        fail(EXIT_USAGE, format!("--signer must be one of: {}", names.join(", ")))
    })
}

/// The previous transactions a facts file lists (`transactions[]`, as `bmk-facts` writes them), as
/// [`psbts`] reads them: one hex transaction per line. Each is held to the txid the facts name it by;
/// [`psbts`] then holds each input's to the plan's outpoint, amount and script, and still needs the
/// one of every input but a Taproot one (a legacy input's proves its amount, which its signature does
/// not commit to).
pub fn previous_transactions_of_facts(facts: &str) -> Result<String, Failure> {
    let v = crate::json_text(facts, "facts file", EXIT_FACTS)?;
    if v["format"] != bmk_core::facts_json::FACTS_FORMAT {
        return Err(fail(EXIT_FACTS, "facts refused: not a chain-facts/1 file"));
    }
    let mut out = String::new();
    for (n, t) in v["transactions"].as_array().into_iter().flatten().enumerate() {
        let bad = |what: &str| fail(EXIT_FACTS, format!("facts refused: transactions[{n}] {what}"));
        let hex = t["hex"].as_str().ok_or_else(|| bad("has no hex"))?;
        let tx: Transaction =
            bitcoin::consensus::encode::deserialize_hex(hex).map_err(|_| bad("is not a transaction"))?;
        let named =
            t["txid"].as_str().and_then(|s| bitcoin::Txid::from_str(s).ok()).ok_or_else(|| bad("has no txid"))?;
        if tx.compute_txid() != named {
            return Err(bad("is not the transaction of the txid it names"));
        }
        out.push_str(hex);
        out.push('\n');
    }
    Ok(out)
}

/// The previous transactions [`psbts`] reads: the text of a file of them (one hex transaction per
/// line), those a facts file lists ([`previous_transactions_of_facts`]), or both; none without either.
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
pub fn psbts(plan: &PlanFile, prev_txs: Option<&str>, signer: bmk_psbt::Signer) -> Result<Vec<WrittenPsbt>, Failure> {
    use miniscript::psbt::{PsbtInputExt as _, PsbtOutputExt as _};
    let mut prevs: BTreeMap<bitcoin::Txid, bitcoin::Transaction> = BTreeMap::new();
    if let Some(text) = prev_txs {
        for (n, line) in text.lines().map(str::trim).filter(|l| !l.is_empty()).enumerate() {
            let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(line)
                .map_err(|_| fail(EXIT_INPUT, format!("previous transactions: line {} is not a transaction", n + 1)))?;
            prevs.insert(tx.compute_txid(), tx);
        }
    }
    // A key a signer could not find: refused before anything is written.
    for (n, t) in plan.txs.iter().enumerate() {
        for (i, (_, _, descriptor)) in t.inputs.iter().enumerate() {
            if !descriptor.for_each_key(|k| !bmk_inputs::account::without_origin(k.as_descriptor_public_key())) {
                return Err(fail(EXIT_INPUT, format!("transaction {n}, input {i}: {NO_ORIGIN}")));
            }
        }
    }
    if !plan.destination.for_each_key(|k| !bmk_inputs::account::without_origin(k)) {
        return Err(fail(EXIT_INPUT, format!("the destination: {NO_ORIGIN}")));
    }
    let mut out = Vec::new();
    for (n, t) in plan.txs.iter().enumerate() {
        let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(t.unsigned.clone())
            .map_err(|e| fail(EXIT_INPUT, format!("plan refused: transaction {n}: {e}")))?;
        for (i, (outpoint, prevout, descriptor)) in t.inputs.iter().enumerate() {
            let input = &mut psbt.inputs[i];
            // BIP 174: the spent output alone is for segwit inputs; a legacy input carries its full
            // previous transaction only, which is required below.
            if descriptor.desc_type().segwit_version().is_some() {
                input.witness_utxo = Some(prevout.clone());
            }
            match prevs.get(&outpoint.txid) {
                Some(prev) if prev.output.get(outpoint.vout as usize) == Some(prevout) => input.non_witness_utxo = Some(prev.clone()),
                Some(_) => {
                    return Err(fail(EXIT_INPUT, format!("transaction {n}, input {i}: its previous transaction does not hold the plan's amount and script")))
                }
                None if descriptor.desc_type() == DescriptorType::Tr => {}
                None => {
                    return Err(fail(EXIT_INPUT, format!("transaction {n}, input {i}: its full previous transaction {} is needed: give it with --prev-txs, or give the facts that list it with --facts (prev_txs or facts in the API)", outpoint.txid)))
                }
            }
            input
                .update_with_descriptor_unchecked(descriptor)
                .map_err(|e| fail(EXIT_INPUT, format!("transaction {n}, input {i}: {e}")))?;
        }
        for (o, index) in t.output_indexes.iter().enumerate() {
            let definite = plan
                .destination
                .at_derivation_index(*index)
                .map_err(|e| fail(EXIT_INPUT, format!("destination index {index}: {e}")))?;
            psbt.outputs[o]
                .update_with_descriptor_unchecked(&definite)
                .map_err(|e| fail(EXIT_INPUT, format!("transaction {n}, output {o}: {e}")))?;
        }
        let written =
            bmk_psbt::for_signer(&psbt.serialize(), signer, false).map_err(|e| fail(EXIT_INPUT, e.to_string()))?;
        // A code too large for the signer's QR format leaves the file: it is written all the same.
        let encoded = match signer.qr() {
            bmk_psbt::QrPreference::UrCryptoPsbt => Some(
                bmk_transport::ur_encode(&written.bytes, bmk_transport::UrType::CryptoPsbt, 120, 0)
                    .map(|parts| ("ur", parts)),
            ),
            bmk_psbt::QrPreference::Bbqr => Some(
                bmk_transport::bbqr_encode(&written.bytes, bmk_transport::BbqrEncoding::Zlib, 12)
                    .map(|parts| ("bbqr", parts)),
            ),
            bmk_psbt::QrPreference::UrSignRequest => {
                // SLIP-44: coin type 0 on Bitcoin's main network, 1 on the test networks.
                let coin_type = u32::from(plan.value["context"]["network"].as_str() != Some("bitcoin"));
                Some(bmk_transport::sign_request_encode(&written.bytes, coin_type, 120, 0).map(|parts| ("ur", parts)))
            }
            bmk_psbt::QrPreference::FileOnly => None,
        };
        let (qr, qr_note) = match encoded {
            Some(Ok(code)) => (Some(code), None),
            Some(Err(e)) => (
                None,
                Some(format!(
                    "{} bytes, too large for the signer's QR codes ({e}): carry the file",
                    written.bytes.len()
                )),
            ),
            None => (None, None),
        };
        out.push(WrittenPsbt { bytes: written.bytes, qr, inputs: t.inputs.len(), qr_note });
    }
    Ok(out)
}

/// A signer's answer: a PSBT (binary, base64 or hex), the transaction the signer finalized (hex or
/// binary: Coldcard's and Passport's `-final.txn`, Sparrow's `.txn`, the single QR code of a
/// Coldcard Q), or the parts of a UR (`psbt`, `crypto-psbt`, `bytes`, NGRAVE's `sign-response`) or
/// BBQr (`P`, `T`) code one per line. Always given back as a version 0 PSBT: a transaction as the answer of a signer that
/// finalized it ([`bmk_finalize::answer_from_transaction`]), which [`finalize`] holds to the plan
/// before it keeps any of its signatures. The error names no path.
pub fn answer(bytes: &[u8]) -> Result<bitcoin::psbt::Psbt, String> {
    let text = String::from_utf8_lossy(bytes);
    let first = text.trim_start().get(..3).unwrap_or_default().to_ascii_lowercase();
    let given = if first.starts_with("ur:") {
        let mut d = bmk_transport::UrDecoder::for_answers();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            d.receive(line).map_err(|e| e.to_string())?;
        }
        d.answer().map_err(|e| e.to_string())?.ok_or_else(|| "the UR parts are incomplete".to_string())?
    } else if first.starts_with("b$") {
        let mut d = bmk_transport::BbqrDecoder::for_answers();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            d.receive(line).map_err(|e| e.to_string())?;
        }
        d.answer().cloned().ok_or_else(|| "the BBQr parts are incomplete".to_string())?
    } else {
        bmk_transport::read_answer(bytes).map_err(|e| e.to_string())?
    };
    match given {
        bmk_transport::Answer::Psbt(psbt) => {
            let v0 = bmk_psbt::convert(&psbt, bmk_psbt::PsbtVersion::V0, false).map_err(|e| e.to_string())?;
            bitcoin::psbt::Psbt::deserialize(&v0.bytes).map_err(|e| e.to_string())
        }
        bmk_transport::Answer::Transaction(tx) => {
            let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&tx).map_err(|e| e.to_string())?;
            Ok(bmk_finalize::answer_from_transaction(&tx))
        }
    }
}

/// Verifies the signers' answers for transaction `n` of the plan and holds the finalized
/// transaction to it (`bmk finalize`).
pub fn finalize(
    plan: &PlanFile,
    n: usize,
    ours: &bitcoin::psbt::Psbt,
    answers: &[bitcoin::psbt::Psbt],
) -> Result<bmk_finalize::Finalized, Failure> {
    let t = plan.txs.get(n).ok_or_else(|| fail(EXIT_USAGE, format!("the plan has no transaction {n}")))?;
    let expected = bmk_finalize::Expected {
        unsigned_tx: t.unsigned.clone(),
        inputs: t
            .inputs
            .iter()
            .map(|(_, prevout, descriptor)| bmk_finalize::ExpectedInput {
                prevout: prevout.clone(),
                descriptor: descriptor.clone(),
            })
            .collect(),
        fee: t.fee,
        max_fee: plan.max_fee,
    };
    bmk_finalize::finalize(ours, answers, &expected).map_err(|e| fail(EXIT_CHECKS, format!("not finalized: {e}")))
}

/// The check after the migration (`bmk after`), from the reports before and after it.
pub fn after(
    plan: &PlanFile,
    before: &Value,
    after: &Value,
    min_confirmations: u64,
) -> Result<bmk_plan::after::After, Failure> {
    after_versions(plan, &[], before, after, min_confirmations)
}

/// The name of the line that says a planned output will not arrive because another version of its
/// transaction arrived in its place, its inputs spent by that one.
pub const REPLACED: &str = "a planned output was replaced";

/// The check after a migration whose plan was made again once a transaction was sent (a fee bump, or
/// the rest of a plan): `plan` is the newest version, made from `before`; `earlier`, the versions it
/// followed ([`read_earlier`]), whose texts the plan was given ([`PlanRequest::earlier_plans`]).
/// Without them it is the check of one plan ([`bmk_plan::after::verify_value`]).
///
/// The transactions of every version that spend an output in common are one transaction made again:
/// whichever of them arrived counts for it. The migration is complete when each transaction arrived,
/// in one of its versions, with the asked confirmations; when every output a version spends is gone;
/// when the outputs the newest version keeps did not move; and when nothing was paid to an address
/// a version migrated. The window holds the same rule (desktop/ui/personal.js, `holdVersions`). A
/// version replaced by one that arrived is said so, output by output, with the transaction that
/// spent its inputs. The levels are those of `before` and `after`.
pub fn after_versions(
    plan: &PlanFile,
    earlier: &[PlanFile],
    before: &Value,
    after: &Value,
    min_confirmations: u64,
) -> Result<bmk_plan::after::After, Failure> {
    use bmk_plan::after::{transactions_after, verify_value, AfterCheck, ARRIVED, GONE};
    for (r, what) in [(before, "report before"), (after, "report after")] {
        if bmk_scan::canonical::report_digest(r) != r["digest"].as_str().unwrap_or_default() {
            return Err(fail(EXIT_INPUT, format!("{what} refused: its digest is not the SHA-256 of its content")));
        }
    }
    if plan.value["context"]["report_digest"] != before["digest"] {
        return Err(fail(EXIT_INPUT, "report before refused: the plan was not made from it"));
    }
    let newest = verify_value(&plan.value, before, after, min_confirmations);
    if earlier.is_empty() {
        return Ok(newest);
    }
    let network = plan.value["context"]["network"].as_str().unwrap_or_default();
    for (n, e) in earlier.iter().enumerate() {
        let theirs = e.value["context"]["network"].as_str().unwrap_or_default();
        if theirs != network {
            return Err(other_network(&format!("earlier plan {}", n + 1), theirs, network));
        }
    }
    let versions: Vec<&PlanFile> = std::iter::once(plan).chain(earlier).collect();
    // Every transaction of every version, newest version first, each in its plan's order.
    let all: Vec<bmk_plan::after::TransactionAfter> =
        versions.iter().flat_map(|v| transactions_after(&v.value, after, min_confirmations)).collect();
    // One transaction made again: those that spend an output in common.
    let mut root: Vec<usize> = (0..all.len()).collect();
    fn top(root: &mut [usize], i: usize) -> usize {
        let mut r = i;
        while root[r] != r {
            r = root[r];
        }
        let mut j = i;
        while root[j] != r {
            (root[j], j) = (r, root[j]);
        }
        r
    }
    let mut spender: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, t) in all.iter().enumerate() {
        for input in &t.inputs {
            match spender.get(input.as_str()) {
                Some(&j) => {
                    let (a, b) = (top(&mut root, i), top(&mut root, j));
                    root[a] = b;
                }
                None => {
                    spender.insert(input, i);
                }
            }
        }
    }
    let mut families: Vec<(usize, Vec<usize>)> = Vec::new();
    for i in 0..all.len() {
        let r = top(&mut root, i);
        match families.iter_mut().find(|(x, _)| *x == r) {
            Some((_, members)) => members.push(i),
            None => families.push((r, vec![i])),
        }
    }
    let arrived = |i: usize| all[i].arrived.iter().all(|c| c.ok);
    let mut checks: Vec<AfterCheck> = newest.checks.iter().filter(|c| c.name == TIP).cloned().collect();
    for (_, members) in &families {
        // The version that arrived, confirmed enough; else one whose outputs are on the chain; else the newest.
        let pick = members
            .iter()
            .copied()
            .find(|&i| arrived(i))
            .or_else(|| members.iter().copied().find(|&i| all[i].found))
            .unwrap_or(members[0]);
        // Every output any version spends, once each, then what arrived.
        let mut gone: Vec<&AfterCheck> = Vec::new();
        for c in members.iter().flat_map(|&i| &all[i].gone) {
            if !gone.iter().any(|g| g.detail == c.detail) {
                gone.push(c);
            }
        }
        checks.extend(gone.into_iter().cloned());
        checks.extend(all[pick].arrived.iter().cloned());
        if arrived(pick) {
            let by = all[pick].txid.clone().unwrap_or_else(|| {
                let head = all[pick].arrived.first().map_or("", |c| c.detail.as_str());
                head.split([':', ' ']).next().unwrap_or_default().to_string()
            });
            for &i in members.iter().filter(|&&i| i != pick && !arrived(i)) {
                for c in &all[i].arrived {
                    let head = &c.detail[..c.detail.find(" sats").map_or(c.detail.len(), |at| at + 5)];
                    checks.push(AfterCheck {
                        name: REPLACED,
                        ok: true,
                        detail: format!("{head}, will not arrive: its inputs were spent by {by}, which replaced it"),
                    });
                }
            }
        }
    }
    checks.extend(newest.checks.iter().filter(|c| c.name != TIP && c.name != GONE && c.name != ARRIVED).cloned());
    let mut deposits: Vec<String> = Vec::new();
    for v in &versions {
        for d in verify_value(&v.value, before, after, min_confirmations).deposits_on_migrated_scripts {
            if !deposits.contains(&d) {
                deposits.push(d);
            }
        }
    }
    Ok(bmk_plan::after::After { checks, levels: newest.levels, deposits_on_migrated_scripts: deposits })
}

/// The name of the check of the tip, the first of every check after.
const TIP: &str = "the second report was read at a later tip";

/// The earlier versions of a migration's plan, from their texts: each a `migration-plan/1` file that
/// holds its digest ([`read_plan`]), of the `network` given (as a plan's context names it).
pub fn read_earlier(texts: &[String], network: &str) -> Result<Vec<PlanFile>, Failure> {
    let mut out = Vec::new();
    for (n, text) in texts.iter().enumerate() {
        let what = format!("earlier plan {}", n + 1);
        let value = crate::json_text(text, &what, EXIT_INPUT)?;
        let file = read_plan(value).map_err(|f| fail(f.code, format!("{what}: {}", f.message)))?;
        let theirs = file.value["context"]["network"].as_str().unwrap_or_default();
        if theirs != network {
            return Err(other_network(&what, theirs, network));
        }
        out.push(file);
    }
    Ok(out)
}

/// What a refusal says of a network a plan names: the name, when it is one; else that it is none,
/// never the text, which may be a secret pasted in the wrong place.
fn network_named(text: &str) -> &str {
    if parse_network(text).is_some() {
        text
    } else {
        "(a text that is no network name, not repeated)"
    }
}

/// The refusal of `what` (an earlier plan), of the network `theirs` where the plan is of `ours`.
fn other_network(what: &str, theirs: &str, ours: &str) -> Failure {
    fail(
        EXIT_INPUT,
        format!("{what} refused: it is of the network {}, the plan of {}", network_named(theirs), network_named(ours)),
    )
}

/// What a refusal says of the facts digest a report names: the digest, when it is 64 hexadecimal
/// digits; else that it is none, never the text.
fn digest_named(text: Option<&str>) -> &str {
    let is_digest = |digest: &&str| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
    match text.filter(is_digest) {
        Some(digest) => digest,
        None => "none (or a text that is no digest, not repeated)",
    }
}
