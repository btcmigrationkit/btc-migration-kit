//! The migration planner.
//!
//! It decides, from the classified unspent outputs of a wallet:
//!
//! * **what moves, and in what order**: outputs at `EXPOSED_AT_REST` first, then
//!   `UNDETERMINED`, scripts by value, largest first. Every output of a selected `scriptPubKey`
//!   moves in the same transaction, and change never returns to an exposed script (BIP 362,
//!   Appendix A). Outputs at `EXPOSED_ON_SPEND` stay: moving them to another hash-committed output
//!   gains nothing against an attacker who recovers keys from public keys, and costs a fee. Small
//!   outputs (at most [`SMALL_OUTPUT_SATS`], the postage ord gave an inscription by default) stay
//!   unless asked, since one may carry an inscription or a rune that a consolidation would mix
//!   with the rest or burn into the fee;
//! * **in how many transactions**: one, or one per cluster; each cut into several, in the same
//!   order, when it would weigh more once signed than a node relays ([`MAX_STANDARD_WEIGHT`]), or
//!   spend scripts holding more signature operations than a node relays in one transaction
//!   ([`MAX_STANDARD_LEGACY_SIGOPS`]). Every output of a script stays in the same transaction;
//! * **where to**: fresh, hash-committed destinations derived from a descriptor, one per
//!   migrated script. A `tr()` destination is refused, since a Taproot output shows its key as soon
//!   as it is paid. No descriptor of this version expresses a witness version 2 output, which
//!   anyone could spend on the main network until BIP 360 activates;
//! * **at what fee**: an upper bound of the weight once signed, from the descriptors (miniscript
//!   `max_weight_to_satisfy`), at the chosen rate, under a cap. The largest output pays it; what
//!   that output cannot pay and stay at its dust threshold, the next largest pays, and so on;
//! * **in what order inside a transaction**: the scripts that pay the fee come last, the largest
//!   last, and the outputs of each script smallest first. The sats of the inputs flow to the
//!   outputs in order and the fee is the last of them (ordinal theory, which inscriptions follow):
//!   so the fee is taken from the end of the largest output, and the first sat of each input
//!   (where an inscription sits) stays in a new output of the person's. When the fee is more than
//!   that output, the plan names the inputs whose first sat goes to the fee
//!   ([`Warning::FirstSatToFee`]). The destination indexes follow the plan's order, not who pays;
//! * **what it links**: an alert when one transaction spends outputs of several clusters (BIP
//!   329 labels; an output without a label belongs to no known cluster), and a mode with one
//!   transaction per cluster;
//! * **what is fixed before signing**: each unsigned transaction, its txid when every input
//!   is segwit (a P2SH-wrapped input counted with its scriptSig), its weight, fee and rate, and a
//!   digest of the whole plan;
//! * **its lock time**: the height of the chain's tip the facts were read at
//!   ([`Options::tip_height`]), as Bitcoin Core, Sparrow and Electrum set it: a miner who mines
//!   the tip again cannot take the transaction with it (fee sniping), and the transaction looks
//!   like a wallet's. It is valid from the next block. Without a tip height, 0;
//! * **what each input's script asks of the transaction**: every input is replaceable (BIP 125).
//!   An input whose descriptor has a spending path without a lock time disables relative lock
//!   times ([`SEQUENCE`]). One whose every path needs a relative lock time (`older()`) gets, in its
//!   sequence, the earliest that opens a path (BIP 68: the version 2 transaction is valid once that
//!   input has that many confirmations, or that much time). One whose every path needs an absolute
//!   lock time (`after()`) is refused: the lock time is the whole transaction's, and the plan sets
//!   it to the tip's height or to 0, never to what one input asks.
//!
//! The planner sees public data only and signs nothing. Checking that a destination is fresh needs
//! the chain facts: the caller gives the first fresh index.

pub mod after;
mod weight;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use bitcoin::absolute::LockTime;
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::transaction::Version;
use bitcoin::{absolute, relative};
use bitcoin::{Amount, FeeRate, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Weight, Witness};
use bmk_core::Level;
use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorType};
use miniscript::policy::Liftable as _;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

/// Outputs of at most this many sats stay out of a plan unless asked: an inscription or a rune
/// usually sits on an output of 330, 546 or 10,000 sats, the last the postage ord gave an
/// inscription by default for years (`TARGET_POSTAGE`).
pub const SMALL_OUTPUT_SATS: u64 = 10_000;

/// Bitcoin Core's `MAX_STANDARD_TX_WEIGHT` (policy/policy.h): a heavier transaction is neither
/// relayed nor mined by default. The upper bound of each planned transaction's signed weight stays
/// at or under it.
pub const MAX_STANDARD_WEIGHT: Weight = Weight::from_wu(400_000);

/// Bitcoin Core's `MAX_TX_LEGACY_SIGOPS` (src/policy/policy.h:46 at the tag v32.1): a transaction
/// whose inputs spend scripts holding more signature operations than this, counted as BIP 54 counts
/// them (`CheckSigopsBIP54`, src/policy/policy.cpp:170), is neither relayed nor mined by default
/// ("bad-txns-nonstandard-inputs"). Only legacy scripts hold them: P2PK and P2PKH one each, a bare
/// or P2SH multisig one per key; a witness program none. Each planned transaction stays at or under it.
pub const MAX_STANDARD_LEGACY_SIGOPS: usize = 2_500;

/// Every input replaceable (BIP 125), no relative lock time: the sequence of an input whose
/// descriptor has a spending path without a lock time. An input whose every path needs a relative
/// lock time gets that lock time instead ([`sequence_for`]).
pub const SEQUENCE: Sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;

/// An unspent output of the wallet, with its BIP 362 level.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// The outpoint.
    pub outpoint: OutPoint,
    /// Its value.
    pub value: Amount,
    /// Its `scriptPubKey`.
    pub script_pubkey: ScriptBuf,
    /// Its level.
    pub level: Level,
    /// The descriptor, at its derivation index, that produces the script: without it the input
    /// cannot be signed nor its weight bounded, and the output stays.
    pub descriptor: Option<Descriptor<DefiniteDescriptorKey>>,
    /// Its cluster: the BIP 329 label of its address or output, when the wallet exported labels.
    pub cluster: Option<String>,
}

/// Where the migrated coins go.
#[derive(Clone, Debug)]
pub struct Destination {
    /// A ranged descriptor of a hash-committed type (`wpkh`, `sh(wpkh)`, `wsh`, `sh(wsh)`, `pkh`).
    pub descriptor: Descriptor<DescriptorPublicKey>,
    /// The first index whose script has never been used and whose keys were never published:
    /// established by the caller from chain facts with a complete history.
    pub first_fresh_index: u32,
}

/// How the transactions are cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grouping {
    /// One transaction for every moving output.
    OneTransaction,
    /// One transaction per cluster (outputs without a label form their own cluster).
    OnePerCluster,
}

/// The plan's options.
#[derive(Clone, Debug)]
pub struct Options {
    /// The fee rate.
    pub fee_rate: FeeRate,
    /// The most a single transaction may pay.
    pub max_fee: Amount,
    /// How the transactions are cut.
    pub grouping: Grouping,
    /// Whether outputs of at most [`SMALL_OUTPUT_SATS`] move too.
    pub include_small: bool,
    /// The height of the chain's tip the facts were read at: the lock time (nLockTime) of every
    /// transaction, as Bitcoin Core, Sparrow and Electrum set it, so that a miner who mines the tip
    /// again cannot take the transaction with it (fee sniping) and the transaction looks like a
    /// wallet's. It is valid from the next block. `None` leaves the lock time at 0.
    pub tip_height: Option<absolute::Height>,
}

/// Why an output stays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeptReason {
    /// `EXPOSED_ON_SPEND`: it moves when it is spent (BIP 362, Appendix A), to a `NOT_EXPOSED` output
    /// once a type qualifies.
    ExposedOnSpend,
    /// `NOT_EXPOSED`.
    NotExposed,
    /// At most [`SMALL_OUTPUT_SATS`]: it may carry an inscription or a rune.
    Small,
    /// No descriptor derives it: nothing could sign it.
    NoDescriptor,
    /// `UNDETERMINED`, kept because the caller asked: read from a server's partial history, a
    /// script whose spend no server showed and whose key appears nowhere reads so, a coin just
    /// migrated included, and moving it again would only cost a fee (`bmk_ops::migrate::plan_keeping`).
    /// The planner never keeps an output for this reason by itself.
    Undetermined,
    /// On an address a transaction of an earlier version of this migration's plan pays: one of the
    /// migration's own new addresses, whose coins are already migrated, whatever level a server's
    /// partial history gives them (`bmk_ops::migrate::PlanRequest::earlier_plans`). The planner never
    /// keeps an output for this reason by itself.
    PaidByThisMigration,
}

/// An output that stays where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The outpoint.
    pub outpoint: OutPoint,
    /// Why.
    pub reason: KeptReason,
}

/// An input of a planned transaction.
#[derive(Clone, Debug)]
pub struct PlannedInput {
    /// The candidate it spends.
    pub candidate: Candidate,
    /// The upper bound of its satisfaction weight.
    pub satisfaction_weight: Weight,
}

/// An output of a planned transaction: a fresh destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedOutput {
    /// The destination index.
    pub index: u32,
    /// The script.
    pub script_pubkey: ScriptBuf,
    /// The amount.
    pub value: Amount,
    /// The migrated script whose outputs it receives.
    pub from_script: ScriptBuf,
}

/// One transaction of the plan.
#[derive(Clone, Debug)]
pub struct PlannedTransaction {
    /// The inputs, in the order of the transaction.
    pub inputs: Vec<PlannedInput>,
    /// The outputs, in the order of the transaction.
    pub outputs: Vec<PlannedOutput>,
    /// The unsigned transaction.
    pub unsigned_tx: Transaction,
    /// The upper bound of its weight once signed.
    pub weight: Weight,
    /// The fee.
    pub fee: Amount,
    /// The txid, known before signing when every input is segwit (native, or wrapped in P2SH: its
    /// scriptSig is the push of its redeem script); `None` when an input is legacy.
    pub txid: Option<Txid>,
    /// The clusters it spends together.
    pub clusters: BTreeSet<String>,
}

/// Something the person should know before signing; its text ([`fmt::Display`]) says it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Warning {
    /// A transaction spends outputs of several clusters together, which links them on the chain.
    LinksClusters {
        /// The transaction's position in the plan.
        transaction: usize,
        /// The clusters.
        clusters: Vec<String>,
    },
    /// One transaction for these outputs would weigh more once signed than a node relays
    /// ([`MAX_STANDARD_WEIGHT`]): the plan makes several, each signed and broadcast on its own.
    CutByWeight {
        /// The positions of those transactions in the plan.
        transactions: Vec<usize>,
    },
    /// One transaction for these outputs would spend scripts holding more signature operations than
    /// a node relays in one transaction ([`MAX_STANDARD_LEGACY_SIGOPS`]): the plan makes several,
    /// each signed and broadcast on its own.
    CutBySignatureOperations {
        /// The positions of those transactions in the plan.
        transactions: Vec<usize>,
    },
    /// The fee of a transaction, the last of its sats, is at least the last input it is taken
    /// from (a fee that several outputs pay, or more than the largest output of the script that
    /// pays it): the first sat of these inputs goes to the fee, and an inscription or a rune on it
    /// would be lost.
    FirstSatToFee {
        /// The transaction's position in the plan.
        transaction: usize,
        /// The inputs whose first sat goes to the fee.
        outpoints: Vec<OutPoint>,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LinksClusters { transaction, clusters } => {
                write!(f, "transaction {transaction} links the clusters {}", clusters.join(", "))
            }
            Self::CutByWeight { transactions } => write!(
                f,
                "transactions {} to {}: one transaction for these outputs would weigh more than the {} weight units \
                 a node relays, so the plan makes {} transactions, each signed and broadcast on its own",
                transactions.first().copied().unwrap_or_default(),
                transactions.last().copied().unwrap_or_default(),
                grouped(MAX_STANDARD_WEIGHT.to_wu()),
                transactions.len()
            ),
            Self::CutBySignatureOperations { transactions } => write!(
                f,
                "transactions {} to {}: one transaction for these outputs would spend scripts holding more than \
                 the {} signature operations a node relays in one transaction, so the plan makes {} transactions, \
                 each signed and broadcast on its own",
                transactions.first().copied().unwrap_or_default(),
                transactions.last().copied().unwrap_or_default(),
                grouped(MAX_STANDARD_LEGACY_SIGOPS as u64),
                transactions.len()
            ),
            Self::FirstSatToFee { transaction, outpoints } => write!(
                f,
                "transaction {transaction}: the fee is large enough that the first sat of {} goes to it; an \
                 inscription or a rune on that sat would be lost",
                outpoints.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
            ),
        }
    }
}

/// The plan.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The transactions, in the order they should be signed and broadcast.
    pub transactions: Vec<PlannedTransaction>,
    /// The outputs that stay.
    pub kept: Vec<Kept>,
    /// The warnings.
    pub warnings: Vec<Warning>,
}

/// Why no plan could be made.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanError {
    /// No output moves.
    NothingToMove,
    /// No output moves, and that many outputs exposed at rest or undetermined stay only because they
    /// are of at most [`SMALL_OUTPUT_SATS`] (found by the matrix on the main network: "nothing to
    /// move: no output is exposed at rest or undetermined" was false for them).
    OnlySmallOutputs(usize),
    /// A `tr()` destination: a Taproot output shows its key as soon as it is paid.
    DestinationExposedOnReceipt,
    /// A destination that commits to a key, not to a hash (`pk()`, bare multisig).
    DestinationNotHashCommitted,
    /// A destination descriptor that is not ranged: every migrated script needs its own address.
    DestinationNotRanged,
    /// A destination index that cannot be derived.
    Derivation(String),
    /// A candidate whose satisfaction weight cannot be bounded.
    Unsatisfiable(OutPoint),
    /// A candidate whose every spending path needs an absolute lock time (`after()`): a plan sets
    /// none, so its transaction could never be valid.
    NeedsAbsoluteLockTime(OutPoint),
    /// The fee of a transaction is above the cap.
    FeeOverCap {
        /// The transaction's position in the plan.
        transaction: usize,
        /// Its fee.
        fee: Amount,
        /// The cap.
        cap: Amount,
    },
    /// After the fee, an output would be below the dust threshold.
    Dust {
        /// The transaction's position in the plan.
        transaction: usize,
        /// The output's value after the fee.
        value: Amount,
    },
    /// The fee of a transaction is more than its outputs can pay, each kept at its dust threshold.
    FeeAboveOutputs {
        /// The transaction's position in the plan.
        transaction: usize,
        /// Its fee.
        fee: Amount,
        /// What its outputs can pay above their dust thresholds.
        payable: Amount,
    },
    /// The outputs of one script weigh more once signed than a node relays in one transaction
    /// ([`MAX_STANDARD_WEIGHT`]); every output of a script moves in the same transaction, so they
    /// cannot move.
    TooHeavy {
        /// The script.
        script: ScriptBuf,
        /// How many of its outputs move.
        outputs: usize,
        /// The upper bound of the signed weight of a transaction moving them alone.
        weight: Weight,
    },
    /// The outputs of one script hold more signature operations than a node relays in one
    /// transaction ([`MAX_STANDARD_LEGACY_SIGOPS`]); every output of a script moves in the same
    /// transaction, so they cannot move.
    TooManySignatureOperations {
        /// The script.
        script: ScriptBuf,
        /// How many of its outputs move.
        outputs: usize,
        /// The signature operations a transaction moving them alone would spend.
        sigops: usize,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NothingToMove => write!(f, "nothing to move: no output is exposed at rest or undetermined"),
            Self::OnlySmallOutputs(n) => write!(
                f,
                "nothing to move: the {n} output(s) exposed at rest or undetermined are of 10,000 sats or less, \
                 which stay unless the small outputs are included (--include-small)"
            ),
            Self::DestinationExposedOnReceipt => {
                write!(f, "a tr() destination is refused: a Taproot output shows its key as soon as it is paid")
            }
            Self::DestinationNotHashCommitted => {
                write!(f, "the destination must commit to a hash (wpkh, sh(wpkh), wsh, sh(wsh) or pkh)")
            }
            Self::DestinationNotRanged => write!(f, "the destination descriptor must be ranged (end in /*)"),
            Self::Derivation(e) => write!(f, "destination: {e}"),
            Self::Unsatisfiable(o) => write!(f, "{o}: its descriptor gives no bound of its signed weight"),
            Self::NeedsAbsoluteLockTime(o) => write!(
                f,
                "{o}: every spending path of its descriptor needs an absolute lock time (after()), which a plan \
                 does not set: its transaction could never be valid"
            ),
            Self::FeeOverCap { transaction, fee, cap } => {
                write!(
                    f,
                    "transaction {transaction}: a fee of {} sats is above the cap of {} sats",
                    fee.to_sat(),
                    cap.to_sat()
                )
            }
            Self::Dust { transaction, value } => write!(
                f,
                "transaction {transaction}: an output of {} sats after the fee is below the dust threshold",
                value.to_sat()
            ),
            Self::FeeAboveOutputs { transaction, fee, payable } => write!(
                f,
                "transaction {transaction}: a fee of {} sats is more than its outputs can pay and each stay at or \
                 above the dust threshold ({} sats)",
                fee.to_sat(),
                payable.to_sat()
            ),
            Self::TooHeavy { script, outputs, weight } => write!(
                f,
                "the {outputs} outputs of the script {} weigh up to {} weight units once signed, more than the {} a \
                 node relays in one transaction; every output of a script moves in the same transaction",
                script.to_hex_string(),
                grouped(weight.to_wu()),
                grouped(MAX_STANDARD_WEIGHT.to_wu())
            ),
            Self::TooManySignatureOperations { script, outputs, sigops } => write!(
                f,
                "the {outputs} outputs of the script {} hold {} signature operations, more than the {} a node \
                 relays in one transaction; every output of a script moves in the same transaction",
                script.to_hex_string(),
                grouped(*sigops as u64),
                grouped(MAX_STANDARD_LEGACY_SIGOPS as u64)
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// A number with its thousands grouped by commas, as the kit's texts write them (400,000).
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A migrated script and every one of its moving outputs.
type ScriptGroup<'a> = (ScriptBuf, Vec<&'a Candidate>);

fn rank(level: Level) -> Option<u8> {
    match level {
        Level::ExposedAtRest => Some(0),
        Level::Undetermined => Some(1),
        Level::ExposedOnSpend | Level::NotExposed => None,
    }
}

fn check_destination(dest: &Destination) -> Result<(), PlanError> {
    match dest.descriptor.desc_type() {
        DescriptorType::Tr => return Err(PlanError::DestinationExposedOnReceipt),
        DescriptorType::Bare => return Err(PlanError::DestinationNotHashCommitted),
        _ => {}
    }
    if !dest.descriptor.has_wildcard() {
        return Err(PlanError::DestinationNotRanged);
    }
    derive(dest, dest.first_fresh_index).map(|_| ())
}

/// The sequence of an input spending `outpoint` with `descriptor` (BIP 68).
///
/// [`SEQUENCE`] when a spending path of the descriptor needs no lock time. Otherwise the earliest
/// relative lock time among its `older()` that opens a path without an absolute lock time, blocks
/// counted as 600 seconds and units of time as 512: the input stays replaceable (BIP 125, any
/// sequence below `0xfffffffe`), and the version 2 transaction is valid once the output has that
/// many confirmations, or that much time. A descriptor whose every path needs an absolute lock
/// time is refused ([`PlanError::NeedsAbsoluteLockTime`]).
pub fn sequence_for(descriptor: &Descriptor<DefiniteDescriptorKey>, outpoint: OutPoint) -> Result<Sequence, PlanError> {
    let policy =
        descriptor.lift().map_err(|_| PlanError::Unsatisfiable(outpoint))?.at_lock_time(absolute::LockTime::ZERO);
    let opens = |age: relative::LockTime| !policy.clone().at_age(age).is_unsatisfiable();
    if opens(relative::LockTime::ZERO) {
        return Ok(SEQUENCE);
    }
    let mut ages: Vec<relative::LockTime> =
        policy.relative_timelocks().into_iter().filter_map(|n| relative::LockTime::from_consensus(n).ok()).collect();
    ages.sort_by_key(|age| match age {
        relative::LockTime::Blocks(h) => u64::from(h.value()) * 600,
        relative::LockTime::Time(t) => u64::from(t.value()) * 512,
    });
    ages.into_iter()
        .find(|&age| opens(age))
        .map(|age| age.to_sequence())
        .ok_or(PlanError::NeedsAbsoluteLockTime(outpoint))
}

fn derive(dest: &Destination, index: u32) -> Result<ScriptBuf, PlanError> {
    Ok(dest
        .descriptor
        .at_derivation_index(index)
        .map_err(|e| PlanError::Derivation(format!("index {index}: {e}")))?
        .script_pubkey())
}

/// Makes the plan.
pub fn plan(candidates: &[Candidate], dest: &Destination, options: &Options) -> Result<Plan, PlanError> {
    check_destination(dest)?;
    let mut kept = Vec::new();
    // Scripts to move, each with every one of its outputs.
    let mut scripts: BTreeMap<ScriptBuf, Vec<&Candidate>> = BTreeMap::new();
    for c in candidates {
        let reason = match c.level {
            Level::ExposedOnSpend => Some(KeptReason::ExposedOnSpend),
            Level::NotExposed => Some(KeptReason::NotExposed),
            _ if c.descriptor.is_none() => Some(KeptReason::NoDescriptor),
            _ if !options.include_small && c.value.to_sat() <= SMALL_OUTPUT_SATS => Some(KeptReason::Small),
            _ => None,
        };
        match reason {
            Some(reason) => kept.push(Kept { outpoint: c.outpoint, reason }),
            None => scripts.entry(c.script_pubkey.clone()).or_default().push(c),
        }
    }
    // An output kept for being small stays on its script; the other outputs of that script still
    // move together.
    if scripts.is_empty() {
        let small = kept.iter().filter(|k| k.reason == KeptReason::Small).count();
        return Err(if small > 0 { PlanError::OnlySmallOutputs(small) } else { PlanError::NothingToMove });
    }
    let mut ordered: Vec<ScriptGroup<'_>> = scripts.into_iter().collect();
    for (_, outs) in &mut ordered {
        // Smallest first: in a script that pays the fee, its largest output is spent last, and the
        // fee is taken from its end.
        outs.sort_by_key(|c| (c.value, c.outpoint));
    }
    ordered.sort_by_key(|(script, outs)| {
        let level = outs.iter().filter_map(|c| rank(c.level)).min().unwrap_or(u8::MAX);
        let total: u64 = outs.iter().map(|c| c.value.to_sat()).sum();
        (level, core::cmp::Reverse(total), script.clone())
    });

    // Cut into transactions.
    let mut groups: Vec<Vec<ScriptGroup<'_>>> = Vec::new();
    match options.grouping {
        Grouping::OneTransaction => groups.push(ordered),
        Grouping::OnePerCluster => {
            let mut by_cluster: Vec<(Option<String>, Vec<ScriptGroup<'_>>)> = Vec::new();
            for (script, outs) in ordered {
                let cluster = outs.iter().find_map(|c| c.cluster.clone());
                match by_cluster.iter_mut().find(|(k, _)| *k == cluster && cluster.is_some()) {
                    Some((_, v)) => v.push((script, outs)),
                    None => by_cluster.push((cluster, vec![(script, outs)])),
                }
            }
            groups.extend(by_cluster.into_iter().map(|(_, v)| v));
        }
    }

    // Every index of the destination gives a script of the same length (its type fixes it): the
    // weight of a transaction is known before its indexes are.
    let sample = derive(dest, dest.first_fresh_index)?;
    let mut next_index = dest.first_fresh_index;
    let mut transactions = Vec::new();
    let mut warnings = Vec::new();
    for group in groups {
        let moving = group.into_iter().map(prepare).collect::<Result<Vec<_>, _>>()?;
        let (cut, why) = cut_by_weight(moving, &sample)?;
        if cut.len() > 1 {
            let positions: Vec<usize> = (transactions.len()..transactions.len() + cut.len()).collect();
            if why.weight {
                warnings.push(Warning::CutByWeight { transactions: positions.clone() });
            }
            if why.sigops {
                warnings.push(Warning::CutBySignatureOperations { transactions: positions });
            }
        }
        for scripts in cut {
            let t = transactions.len();
            let (planned, first_sats_to_fee) = plan_transaction(t, scripts, dest, &sample, &mut next_index, options)?;
            if planned.clusters.len() > 1 {
                warnings.push(Warning::LinksClusters {
                    transaction: t,
                    clusters: planned.clusters.iter().cloned().collect(),
                });
            }
            if !first_sats_to_fee.is_empty() {
                warnings.push(Warning::FirstSatToFee { transaction: t, outpoints: first_sats_to_fee });
            }
            transactions.push(planned);
        }
    }
    Ok(Plan { transactions, kept, warnings })
}

/// A migrated script ready to move: its outputs in the order they are spent (smallest first), the
/// bound of each one's satisfaction weight, each one's sequence, and their total.
struct Moving {
    script: ScriptBuf,
    inputs: Vec<PlannedInput>,
    sequences: Vec<Sequence>,
    total: Amount,
    /// The legacy signature operations its inputs spend ([`MAX_STANDARD_LEGACY_SIGOPS`]).
    sigops: usize,
}

fn prepare((script, outs): ScriptGroup<'_>) -> Result<Moving, PlanError> {
    let mut m = Moving { script, inputs: Vec::new(), sequences: Vec::new(), total: Amount::ZERO, sigops: 0 };
    for c in outs {
        let descriptor = c.descriptor.as_ref().expect("candidates without a descriptor are kept");
        let satisfaction_weight =
            descriptor.max_weight_to_satisfy().map_err(|_| PlanError::Unsatisfiable(c.outpoint))?;
        m.sequences.push(sequence_for(descriptor, c.outpoint)?);
        m.sigops += weight::legacy_sigops(descriptor);
        m.total += c.value;
        m.inputs.push(PlannedInput { candidate: c.clone(), satisfaction_weight });
    }
    Ok(m)
}

/// The shape of a transaction before its destination indexes and amounts are known: its inputs, one
/// output of the destination's length per script, and the bounds of the inputs' satisfactions. Its
/// signed weight bound is the transaction's.
struct Shape {
    tx: Transaction,
    satisfactions: Vec<Weight>,
    segwit: bool,
}

impl Shape {
    fn new() -> Self {
        Shape {
            tx: Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: Vec::new(), output: Vec::new() },
            satisfactions: Vec::new(),
            segwit: false,
        }
    }

    fn push(&mut self, m: &Moving, sample: &ScriptBuf) {
        for (i, &sequence) in m.inputs.iter().zip(&m.sequences) {
            self.tx.input.push(TxIn {
                previous_output: i.candidate.outpoint,
                script_sig: ScriptBuf::new(),
                sequence,
                witness: Witness::new(),
            });
            self.satisfactions.push(i.satisfaction_weight);
            self.segwit |= weight::is_segwit(i.candidate.descriptor.as_ref().expect("planned"));
        }
        self.tx.output.push(TxOut { value: m.total, script_pubkey: sample.clone() });
    }

    fn weight(&self) -> Weight {
        weight::signed_weight(&self.tx, self.satisfactions.iter().copied(), self.segwit)
    }
}

/// Why a transaction was cut into several.
#[derive(Default)]
struct CutReasons {
    /// One would weigh more than [`MAX_STANDARD_WEIGHT`].
    weight: bool,
    /// One would spend more signature operations than [`MAX_STANDARD_LEGACY_SIGOPS`].
    sigops: bool,
}

/// Cuts the scripts of one transaction into as many as needed, in their order, so that each one's
/// signed weight bound stays at or under [`MAX_STANDARD_WEIGHT`] and the signature operations it
/// spends at or under [`MAX_STANDARD_LEGACY_SIGOPS`]; a script whose outputs alone pass either is
/// refused.
fn cut_by_weight(moving: Vec<Moving>, sample: &ScriptBuf) -> Result<(Vec<Vec<Moving>>, CutReasons), PlanError> {
    let mut cut: Vec<Vec<Moving>> = Vec::new();
    let mut why = CutReasons::default();
    let mut current: Vec<Moving> = Vec::new();
    let mut shape = Shape::new();
    let mut sigops = 0;
    for m in moving {
        shape.push(&m, sample);
        let heavy = shape.weight() > MAX_STANDARD_WEIGHT;
        let crowded = sigops + m.sigops > MAX_STANDARD_LEGACY_SIGOPS;
        if heavy || crowded {
            if !current.is_empty() {
                why.weight |= heavy;
                why.sigops |= crowded;
                cut.push(core::mem::take(&mut current));
                shape = Shape::new();
                shape.push(&m, sample);
                sigops = 0;
            }
            if shape.weight() > MAX_STANDARD_WEIGHT {
                return Err(PlanError::TooHeavy { script: m.script, outputs: m.inputs.len(), weight: shape.weight() });
            }
            if m.sigops > MAX_STANDARD_LEGACY_SIGOPS {
                return Err(PlanError::TooManySignatureOperations {
                    script: m.script,
                    outputs: m.inputs.len(),
                    sigops: m.sigops,
                });
            }
        }
        sigops += m.sigops;
        current.push(m);
    }
    if !current.is_empty() {
        cut.push(current);
    }
    Ok((cut, why))
}

/// Plans one transaction; also returns the inputs whose first sat goes to the fee.
fn plan_transaction(
    t: usize,
    scripts: Vec<Moving>,
    dest: &Destination,
    sample: &ScriptBuf,
    next_index: &mut u32,
    options: &Options,
) -> Result<(PlannedTransaction, Vec<OutPoint>), PlanError> {
    let mut shape = Shape::new();
    for m in &scripts {
        shape.push(m, sample);
    }
    let weight = shape.weight();
    let fee = options.fee_rate.fee_wu(weight).ok_or(PlanError::FeeOverCap {
        transaction: t,
        fee: Amount::MAX,
        cap: options.max_fee,
    })?;
    if fee > options.max_fee {
        return Err(PlanError::FeeOverCap { transaction: t, fee, cap: options.max_fee });
    }
    // Who pays the fee: the largest output; what it cannot pay and stay at its dust threshold, the
    // next largest; and so on.
    let floor = sample.minimal_non_dust();
    let mut by_value: Vec<usize> = (0..scripts.len()).collect();
    by_value.sort_by_key(|&i| (core::cmp::Reverse(scripts[i].total), i));
    let mut shares = vec![Amount::ZERO; scripts.len()];
    let mut payers = Vec::new();
    let mut left = fee;
    for i in by_value {
        if left == Amount::ZERO {
            break;
        }
        let share = scripts[i].total.checked_sub(floor).unwrap_or(Amount::ZERO).min(left);
        if share > Amount::ZERO {
            shares[i] = share;
            payers.push(i);
            left -= share;
        }
    }
    if left > Amount::ZERO {
        return Err(PlanError::FeeAboveOutputs { transaction: t, fee, payable: fee - left });
    }
    // The scripts that pay come last, the largest last: the fee, the last sats of the transaction,
    // is taken from the end of the largest output, and every other input's first sat stays in a
    // new output.
    let mut order: Vec<usize> = (0..scripts.len()).filter(|&i| shares[i] == Amount::ZERO).collect();
    order.extend(payers.iter().rev());
    // The destination indexes follow the plan's order, not who pays: the fee rate never changes
    // which new address receives a script's coins.
    let first_index = *next_index;
    *next_index += scripts.len() as u32;

    let mut slots: Vec<Option<Moving>> = scripts.into_iter().map(Some).collect();
    let mut inputs = Vec::new();
    let mut sequences = Vec::new();
    let mut outputs = Vec::new();
    let mut clusters = BTreeSet::new();
    for i in order {
        let m = slots[i].take().expect("each script once");
        clusters.extend(m.inputs.iter().filter_map(|p| p.candidate.cluster.clone()));
        let index = first_index + i as u32;
        outputs.push(PlannedOutput {
            index,
            script_pubkey: derive(dest, index)?,
            value: m.total - shares[i],
            from_script: m.script,
        });
        inputs.extend(m.inputs);
        sequences.extend(m.sequences);
    }
    for o in &outputs {
        if o.value < o.script_pubkey.minimal_non_dust() {
            return Err(PlanError::Dust { transaction: t, value: o.value });
        }
    }
    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: options.tip_height.map_or(LockTime::ZERO, LockTime::Blocks),
        input: inputs
            .iter()
            .zip(&sequences)
            .map(|(i, &sequence)| TxIn {
                previous_output: i.candidate.outpoint,
                script_sig: ScriptBuf::new(),
                sequence,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs.iter().map(|o| TxOut { value: o.value, script_pubkey: o.script_pubkey.clone() }).collect(),
    };
    let segwit = |i: &PlannedInput| weight::is_segwit(i.candidate.descriptor.as_ref().expect("planned"));
    debug_assert_eq!(
        weight,
        weight::signed_weight(&unsigned_tx, inputs.iter().map(|i| i.satisfaction_weight), inputs.iter().any(segwit)),
        "the shape weighs what the transaction does"
    );
    // Signing fills a segwit input's witness only, but a P2SH-wrapped one's scriptSig is the push of
    // its redeem script, known before signing: the txid counts it. A legacy input's scriptSig holds
    // its signature, so its transaction's txid is known only once signed.
    let txid = inputs.iter().all(segwit).then(|| {
        let mut shape = unsigned_tx.clone();
        for (txin, i) in shape.input.iter_mut().zip(&inputs) {
            txin.script_sig = i.candidate.descriptor.as_ref().expect("planned").unsigned_script_sig();
        }
        shape.compute_txid()
    });
    // The sats of the inputs flow to the outputs in order; what is left after the last output is
    // the fee.
    let paid: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
    let mut at = 0u64;
    let mut first_sats_to_fee = Vec::new();
    for i in &inputs {
        if at >= paid {
            first_sats_to_fee.push(i.candidate.outpoint);
        }
        at += i.candidate.value.to_sat();
    }
    Ok((PlannedTransaction { inputs, outputs, unsigned_tx, weight, fee, txid, clusters }, first_sats_to_fee))
}

impl Plan {
    /// The plan as JSON, with the SHA-256 of its canonical form (keys sorted, no spaces) as `digest`.
    pub fn to_value(&self) -> Value {
        self.to_value_with(Value::Null)
    }

    /// The plan as JSON with a `context` member (what it was made from: the report's digest, the
    /// destination, the options), covered by the digest. A null context is left out.
    pub fn to_value_with(&self, context: Value) -> Value {
        let transactions: Vec<Value> = self
            .transactions
            .iter()
            .map(|t| {
                json!({
                    "txid": t.txid.map(|id| id.to_string()),
                    "unsigned_tx": bitcoin::consensus::encode::serialize_hex(&t.unsigned_tx),
                    "weight_max": t.weight.to_wu(),
                    "vsize_max": t.weight.to_vbytes_ceil(),
                    "fee_sats": t.fee.to_sat(),
                    "inputs": t.inputs.iter().map(|i| json!({
                        "outpoint": i.candidate.outpoint.to_string(),
                        "value_sats": i.candidate.value.to_sat(),
                        "script_pubkey": i.candidate.script_pubkey.to_hex_string(),
                        "level": i.candidate.level.as_str(),
                        "descriptor": i.candidate.descriptor.as_ref().map(ToString::to_string),
                        "cluster": i.candidate.cluster,
                        "satisfaction_weight_max": i.satisfaction_weight.to_wu(),
                    })).collect::<Vec<_>>(),
                    "outputs": t.outputs.iter().map(|o| json!({
                        "index": o.index,
                        "script_pubkey": o.script_pubkey.to_hex_string(),
                        "value_sats": o.value.to_sat(),
                        "from_script": o.from_script.to_hex_string(),
                    })).collect::<Vec<_>>(),
                    "clusters": t.clusters,
                })
            })
            .collect();
        let kept: Vec<Value> = self
            .kept
            .iter()
            .map(|k| {
                let reason = match k.reason {
                    KeptReason::ExposedOnSpend => "exposed_on_spend",
                    KeptReason::NotExposed => "not_exposed",
                    KeptReason::Small => "small",
                    KeptReason::NoDescriptor => "no_descriptor",
                    KeptReason::Undetermined => "undetermined",
                    KeptReason::PaidByThisMigration => "paid_by_this_migration",
                };
                json!({ "outpoint": k.outpoint.to_string(), "reason": reason })
            })
            .collect();
        let warnings: Vec<Value> = self
            .warnings
            .iter()
            .map(|w| match w {
                Warning::LinksClusters { transaction, clusters } => {
                    json!({ "links_clusters": { "transaction": transaction, "clusters": clusters } })
                }
                Warning::CutByWeight { transactions } => json!({ "cut_by_weight": {
                    "transactions": transactions,
                    "max_weight": MAX_STANDARD_WEIGHT.to_wu(),
                } }),
                Warning::CutBySignatureOperations { transactions } => json!({ "cut_by_signature_operations": {
                    "transactions": transactions,
                    "max_sigops": MAX_STANDARD_LEGACY_SIGOPS,
                } }),
                Warning::FirstSatToFee { transaction, outpoints } => json!({ "first_sat_to_fee": {
                    "transaction": transaction,
                    "outpoints": outpoints.iter().map(ToString::to_string).collect::<Vec<_>>(),
                } }),
            })
            .collect();
        let mut value = json!({
            "format": "migration-plan/1",
            "transactions": transactions,
            "kept": kept,
            "warnings": warnings,
        });
        if !context.is_null() {
            value["context"] = context;
        }
        let digest = sha256::Hash::hash(canonical(&value).as_bytes()).to_string();
        value["digest"] = Value::String(digest);
        value
    }
}

/// Whether a plan's JSON still has the digest of its content: the SHA-256 of its canonical form
/// without the `digest` member. A plan changed after it was made fails.
pub fn digest_holds(plan: &Value) -> bool {
    let Some(stated) = plan.get("digest").and_then(Value::as_str) else { return false };
    let mut content = plan.clone();
    if let Some(m) = content.as_object_mut() {
        m.remove("digest");
    }
    sha256::Hash::hash(canonical(&content).as_bytes()).to_string() == stated
}

/// JSON with object keys sorted and no white space.
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let body: Vec<String> =
                keys.iter().map(|k| format!("{}:{}", Value::String((*k).clone()), canonical(&m[*k]))).collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}
