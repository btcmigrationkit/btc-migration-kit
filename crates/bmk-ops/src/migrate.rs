//! The migration on values in memory: the plan (`bmk plan`), the PSBTs for a
//! signer (`bmk psbt`), a signer's answer read in any of its forms, the finalization held to the
//! plan (`bmk finalize`) and the check after the migration (`bmk after`).
//!
//! Every check of freshness reads the facts the report was computed from: a destination must be one
//! the same scan derived (so the facts cover its window), the facts must hold the complete history,
//! and each destination index the plan takes must have no history and no published key.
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
use bmk_inputs::descriptors::{parse_descriptor, SingleForm};
use bmk_plan::{Candidate, Destination, Grouping, Kept, KeptReason, Options};
use miniscript::descriptor::DescriptorType;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey as _};
use serde_json::{json, Value};

use crate::{fail, input_error, Failure, EXIT_CHECKS, EXIT_FACTS, EXIT_INPUT, EXIT_USAGE};

/// How far the destination's history is searched for its last used index.
const SEARCH: u32 = 1_000;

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
    Ok(parsed
        .singles
        .into_iter()
        .filter_map(|s| match s.form {
            SingleForm::Miniscript(d) => Some(d),
            _ => None,
        })
        .collect())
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
    /// clusters, transactions cut by weight, a first sat that goes to the fee.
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

/// Makes the plan (`bmk plan`): every output the report says to migrate moves, those at
/// `UNDETERMINED` included ([`plan_keeping`] with `keep_undetermined` false).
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
/// API's `keep_undetermined`); `bmk plan` moves them.
pub fn plan_keeping(r: &PlanRequest, keep_undetermined: bool) -> Result<PlanResult, Failure> {
    let network = precheck_plan(r.network, r.fee_rate)?;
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
                report["facts"]["sha256"].as_str().unwrap_or("none")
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
    let destination_singles = scanned_singles(r.destination, network, "destination", &scanned)?;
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
        let descriptor = wallet.iter().find_map(|d| {
            let definite = d.at_derivation_index(if d.has_wildcard() { index? } else { 0 }).ok()?;
            (definite.script_pubkey() == script_pubkey).then_some(definite)
        });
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
        Some(partial_freshness(facts, report, &destination, &destination_checksum)?)
    };
    let mut last_used = last_used_index(&destination, &seen)?;
    if partial.is_some() {
        // Beyond every index the wallet used: the wallet's own descriptors and the destination's.
        for d in &wallet {
            last_used = last_used.max(last_used_index(d, &seen)?);
        }
    }
    let first_fresh_index = last_used.map_or(0, |u| u + 1);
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
    let held: BTreeSet<&ScriptBuf> = if keep_undetermined {
        let elsewhere: BTreeSet<&ScriptBuf> =
            candidates.iter().filter(|c| c.level != Level::Undetermined).map(|c| &c.script_pubkey).collect();
        candidates.iter().map(|c| &c.script_pubkey).filter(|s| !elsewhere.contains(s)).collect()
    } else {
        BTreeSet::new()
    };
    let moving: Vec<Candidate> = candidates.iter().filter(|c| !held.contains(&c.script_pubkey)).cloned().collect();
    let mut planned =
        bmk_plan::plan(&moving, &Destination { descriptor: destination.clone(), first_fresh_index }, &options)
            .map_err(|e| fail(EXIT_INPUT, format!("no plan: {e}")))?;
    if !held.is_empty() {
        // Every kept output in the report's order: the planner's own reasons, and the undetermined.
        let mut by_outpoint: BTreeMap<OutPoint, Kept> = planned.kept.drain(..).map(|k| (k.outpoint, k)).collect();
        planned.kept = candidates
            .iter()
            .filter_map(|c| {
                by_outpoint.remove(&c.outpoint).or_else(|| {
                    held.contains(&c.script_pubkey)
                        .then_some(Kept { outpoint: c.outpoint, reason: KeptReason::Undetermined })
                })
            })
            .collect();
    }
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
    // Said to the person, and kept out of the plan's file: what a transaction tells the chain, and
    // what the server said waits in the mempool.
    let pending = mempool_spends(facts)?;
    for (t, tx) in planned.transactions.iter().enumerate() {
        let addresses: BTreeSet<&ScriptBuf> = tx.inputs.iter().map(|i| &i.candidate.script_pubkey).collect();
        if addresses.len() > 1 {
            warnings.push(links_addresses(t, addresses.len(), partial.is_some(), r.per_cluster));
        }
        let mut by_spender: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for i in &tx.inputs {
            let outpoint = i.candidate.outpoint.to_string();
            if let Some(spender) = pending.get(&outpoint) {
                by_spender.entry(spender.as_str()).or_default().push(outpoint);
            }
        }
        for (spender, outpoints) in by_spender {
            warnings.push(spent_in_mempool(t, &outpoints, spender));
        }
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

/// The outputs a transaction waiting in the mempool already spends, by outpoint, with that
/// transaction's txid: what the server said when the facts were read (`mempool_spends`, written by
/// `bmk-facts esplora`). Not evidence: nothing proves what a mempool holds, and it changes.
fn mempool_spends(facts: &Value) -> Result<BTreeMap<String, String>, Failure> {
    let bad = || fail(EXIT_FACTS, "facts refused: an entry of mempool_spends cannot be read");
    let mut out = BTreeMap::new();
    for e in facts["mempool_spends"].as_array().into_iter().flatten() {
        let outpoint = OutPoint::from_str(e["outpoint"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        let txid = bitcoin::Txid::from_str(e["txid"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        out.insert(outpoint.to_string(), txid.to_string());
    }
    Ok(out)
}

/// The outputs of a transaction of the plan that a transaction waiting in the mempool already spends.
fn spent_in_mempool(transaction: usize, outpoints: &[String], spender: &str) -> String {
    format!(
        "transaction {transaction} spends {}, which {spender}, a transaction waiting in the mempool, already spends \
         (as the server said when the facts were read): if that is a payment you made, this plan would replace \
         it at a higher fee and the payment would not happen: wait until it confirms, then read the facts again; \
         if it is this migration's own transaction, still waiting, this plan replaces it (the fee bump)",
        outpoints.join(", ")
    )
}

/// The last index of the ranged descriptor `d` whose script has history in the facts, searched up
/// to [`SEARCH`]; none for a descriptor without a wildcard.
fn last_used_index(d: &Descriptor<DescriptorPublicKey>, seen: &Seen) -> Result<Option<u32>, Failure> {
    if !d.has_wildcard() {
        return Ok(None);
    }
    let mut last = None;
    for i in 0..SEARCH {
        if seen.scripts.contains(&script_at(d, i)?) {
            last = Some(i);
        }
    }
    Ok(last)
}

/// The conditions under which a partial history proves a destination fresh, checked before the plan
/// is made; returns how many of the destination's addresses the server was asked about.
///
/// 1. The facts come from a source that asks a server about the wallet's scripts and about their
///    neighbour scripts (the other encodings and wrappers of their keys): `bmk-facts` light,
///    esplora or wallet, with the neighbours.
/// 2. The server was asked about the scripts the report's scan derived, no fewer and no more, and
///    the destination was scanned as a descriptor of its own: the kit then knows which of its
///    addresses the server was asked about (the returned window).
/// 3. The user declared no disclosure of the destination's extended public key (`bmk scan
///    --disclosed-xpub`): a key given to a third party lets it see, or pay, every address.
///
/// Then, for each destination index the plan takes: the index is beyond
/// every index the wallet used, and within the window; the address and every other form of its
/// key have no transaction the server listed, and the key appears in none.
pub fn partial_freshness(
    facts: &Value,
    report: &Value,
    destination: &Descriptor<DescriptorPublicKey>,
    destination_checksum: &str,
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
    let derived: u64 = report["inputs"].as_array().into_iter().flatten().filter_map(|i| i["scripts"].as_u64()).sum();
    if asked.checked_sub(neighbours) != Some(derived) {
        return Err(refuse(format!(
            "the server was asked about {} wallet scripts and the report's scan derived {derived}: read the facts \
             and scan the wallet with the same descriptors and the same gap limit",
            asked.saturating_sub(neighbours)
        )));
    }
    let window = report["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["descriptor_checksums"] == json!([destination_checksum]))
        .and_then(|i| i["scripts"].as_u64())
        .ok_or_else(|| {
            refuse(
                "the destination must be scanned as a descriptor of its own (--descriptor, for bmk-facts and \
                 bmk scan alike), so that the kit knows which of its addresses the server was asked about"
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

/// One destination index under a partial history: beyond every used index (the plan starts there),
/// within the addresses the server was asked about, and neither the address, nor any other form of
/// its keys or script, nor the keys themselves in any transaction the server listed.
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
/// input's descriptor giving its script.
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
        for (n, i) in t["inputs"].as_array().into_iter().flatten().enumerate() {
            let outpoint =
                OutPoint::from_str(i["outpoint"].as_str().unwrap_or_default()).map_err(|_| bad("an outpoint"))?;
            if unsigned.input.get(n).map(|x| x.previous_output) != Some(outpoint) {
                return Err(bad("its inputs are not those of its unsigned transaction"));
            }
            let prevout = bitcoin::TxOut {
                value: Amount::from_sat(i["value_sats"].as_u64().ok_or_else(|| bad("an input value"))?),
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
        let output_indexes: Vec<u32> = t["outputs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o["index"].as_u64().map(|i| i as u32))
            .collect();
        // A PSBT tells the signer that each output is the destination's own: an output that does
        // not pay the destination at its index would be shown as the owner's.
        if output_indexes.len() != unsigned.output.len() {
            return Err(bad("its outputs are not those of its unsigned transaction"));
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
/// Coldcard Q), or the parts of a UR (`psbt`, `crypto-psbt`, `bytes`) or BBQr (`P`, `T`) code one
/// per line. Always given back as a version 0 PSBT: a transaction as the answer of a signer that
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
    for (r, what) in [(before, "report before"), (after, "report after")] {
        if bmk_scan::canonical::report_digest(r) != r["digest"].as_str().unwrap_or_default() {
            return Err(fail(EXIT_INPUT, format!("{what} refused: its digest is not the SHA-256 of its content")));
        }
    }
    if plan.value["context"]["report_digest"] != before["digest"] {
        return Err(fail(EXIT_INPUT, "report before refused: the plan was not made from it"));
    }
    Ok(bmk_plan::after::verify_value(&plan.value, before, after, min_confirmations))
}
