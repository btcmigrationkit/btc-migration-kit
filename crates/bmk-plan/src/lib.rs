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
//! the chain facts: the caller gives the first fresh index, and the planner refuses any destination
//! index whose script is one of the outputs' it is given ([`PlanError::DestinationNotFresh`]). What
//! the outputs say of the chain is checked before anything else: each given once, their values
//! together within the 21,000,000 bitcoin, one level per script.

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

/// A fee above `1 / LARGE_FEE_SHARE_DENOMINATOR` of what a transaction moves is named before signing
/// ([`Warning::FeeLargeShare`]): half, the "absurd fee" guard of the kit's checklist (8.4) beside the
/// absolute cap, so that a high rate or `include_small` never lets the fee take all but the dust
/// unsaid.
pub const LARGE_FEE_SHARE_DENOMINATOR: u64 = 2;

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
    /// established by the caller from chain facts with a complete history. An index whose script is
    /// one of the candidates' is refused ([`PlanError::DestinationNotFresh`]).
    pub first_fresh_index: u32,
}

/// How the transactions are cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grouping {
    /// One transaction for every moving output.
    OneTransaction,
    /// One transaction per cluster. A script without a label belongs to no known cluster and is a
    /// transaction of its own: two unlabelled scripts are never spent together.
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
    /// The fee of a transaction is more than `1 / LARGE_FEE_SHARE_DENOMINATOR` of what it moves
    /// ([`LARGE_FEE_SHARE_DENOMINATOR`]), under the cap all the same.
    FeeLargeShare {
        /// The transaction's position in the plan.
        transaction: usize,
        /// Its fee.
        fee: Amount,
        /// What it moves: the sum of the outputs it spends.
        moved: Amount,
    },
    /// A transaction spends from an address whose small outputs the plan keeps (at most
    /// [`SMALL_OUTPUT_SATS`], kept for an inscription or a rune they may carry) and whose key the
    /// facts do not show yet: once it confirms, the key is on the chain and they are exposed at rest.
    ShowsKeyOfKept {
        /// The transaction's position in the plan.
        transaction: usize,
        /// The small outputs kept on the addresses it spends from.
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
                grouped(MAX_STANDARD_LEGACY_SIGOPS),
                transactions.len()
            ),
            Self::FirstSatToFee { transaction, outpoints } => write!(
                f,
                "transaction {transaction}: the fee is large enough that the first sat of {} goes to it; an \
                 inscription or a rune on that sat would be lost",
                outpoints.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
            ),
            Self::FeeLargeShare { transaction, fee, moved } => write!(
                f,
                "transaction {transaction}: its fee of {} sats is more than half of the {} sats it moves; check the \
                 fee rate before signing",
                grouped(fee.to_sat()),
                grouped(moved.to_sat())
            ),
            Self::ShowsKeyOfKept { transaction, outpoints } => write!(
                f,
                "transaction {transaction} shows the key of the address that still holds {}, kept for being small (at \
                 most 10,000 sats: it may carry an inscription or a rune): once it confirms, they are exposed at rest; \
                 move them too with --include-small (include_small in the API), or spend them on their own",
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
    /// The outputs given, up to this one, hold more than the 21,000,000 bitcoin there will ever be
    /// ([`Amount::MAX_MONEY`]): no chain has them, and their sum could not be computed.
    ValueAboveSupply(OutPoint),
    /// The outputs of one script come at several levels: the classifier gives one level per script,
    /// and moving some of its outputs would show the key of those that stay.
    ScriptAtSeveralLevels(ScriptBuf),
    /// The destination's script at this index is one of the scripts given: its coins would go back
    /// to an address of the wallet being migrated. The first fresh index given is wrong.
    DestinationNotFresh(u32),
    /// The same output given twice: a transaction cannot spend it twice.
    OutputGivenTwice(OutPoint),
    /// The fee of a transaction is too large to be computed in sats (the rate times the weight).
    FeeNotComputable {
        /// The transaction's position in the plan.
        transaction: usize,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NothingToMove => write!(f, "nothing to move: no output is exposed at rest or undetermined"),
            Self::OnlySmallOutputs(count) => write!(
                f,
                "nothing to move: the {count} output(s) exposed at rest or undetermined are of {} sats or less, \
                 which stay unless the small outputs are included (--include-small)",
                grouped(SMALL_OUTPUT_SATS)
            ),
            Self::DestinationExposedOnReceipt => {
                write!(f, "a tr() destination is refused: a Taproot output shows its key as soon as it is paid")
            }
            Self::DestinationNotHashCommitted => {
                write!(f, "the destination must commit to a hash (wpkh, sh(wpkh), wsh, sh(wsh) or pkh)")
            }
            Self::DestinationNotRanged => write!(f, "the destination descriptor must be ranged (end in /*)"),
            Self::Derivation(reason) => write!(f, "destination: {reason}"),
            Self::Unsatisfiable(outpoint) => {
                write!(f, "{outpoint}: its descriptor gives no bound of its signed weight")
            }
            Self::NeedsAbsoluteLockTime(outpoint) => write!(
                f,
                "{outpoint}: every spending path of its descriptor needs an absolute lock time (after()), which a plan \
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
                grouped(*sigops),
                grouped(MAX_STANDARD_LEGACY_SIGOPS)
            ),
            Self::ValueAboveSupply(outpoint) => write!(
                f,
                "{outpoint}: the outputs given, up to this one, hold more than the {} bitcoin there will ever be: \
                 they are not outputs of the chain",
                grouped(Amount::MAX_MONEY.to_sat() / Amount::ONE_BTC.to_sat())
            ),
            Self::ScriptAtSeveralLevels(script) => write!(
                f,
                "the outputs of the script {} come at several levels, where a scan gives one level per script: \
                 moving some of them would show the key of the others",
                script.to_hex_string()
            ),
            Self::DestinationNotFresh(index) => write!(
                f,
                "the destination's address at index {index} is one of the wallet's own scripts given to the plan: \
                 its coins would go back to an address of the wallet being migrated"
            ),
            Self::OutputGivenTwice(outpoint) => {
                write!(f, "{outpoint}: the same output is given twice, and a transaction cannot spend it twice")
            }
            Self::FeeNotComputable { transaction } => write!(
                f,
                "transaction {transaction}: its fee, the rate times its weight, is too large to be counted in sats"
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// A number with its thousands grouped by commas, as the kit's texts write them (400,000).
fn grouped(number: impl ToString) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (position, digit) in digits.chars().enumerate() {
        let starts_a_group = position > 0 && (digits.len() - position).is_multiple_of(3);
        if starts_a_group {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// A migrated script and every one of its moving outputs.
type ScriptGroup<'a> = (ScriptBuf, Vec<&'a Candidate>);

/// The order in which the levels move: `EXPOSED_AT_REST` first, then `UNDETERMINED`; the levels
/// that stay have none.
fn urgency(level: Level) -> Option<u8> {
    match level {
        Level::ExposedAtRest => Some(0),
        Level::Undetermined => Some(1),
        Level::ExposedOnSpend | Level::NotExposed => None,
    }
}

/// Refuses a destination that shows its key when paid (`tr()`), commits to no hash (bare), or gives
/// one address only (not ranged), and one whose first fresh index cannot be derived.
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

/// Checks what the candidates say of the chain before any of it is used: each output given once,
/// their values together within the supply (so that no sum of them can overflow), and one level
/// per script (the classifier gives one).
fn check_candidates(candidates: &[Candidate]) -> Result<(), PlanError> {
    let mut total = Amount::ZERO;
    let mut outpoints = BTreeSet::new();
    let mut level_of_script: BTreeMap<&ScriptBuf, Level> = BTreeMap::new();
    for candidate in candidates {
        let within_supply = total.checked_add(candidate.value).filter(|sum| *sum <= Amount::MAX_MONEY);
        total = within_supply.ok_or(PlanError::ValueAboveSupply(candidate.outpoint))?;
        if !outpoints.insert(candidate.outpoint) {
            return Err(PlanError::OutputGivenTwice(candidate.outpoint));
        }
        let first_level = *level_of_script.entry(&candidate.script_pubkey).or_insert(candidate.level);
        if first_level != candidate.level {
            return Err(PlanError::ScriptAtSeveralLevels(candidate.script_pubkey.clone()));
        }
    }
    Ok(())
}

/// Seconds a block counts for when a relative lock time in blocks is compared with one in time:
/// the ten minutes the network targets between blocks.
const SECONDS_PER_BLOCK: u64 = 600;

/// Seconds of one unit of a relative lock time in time (BIP 68: units of 512 seconds).
const SECONDS_PER_TIME_UNIT: u64 = 512;

/// About how long a relative lock time lasts, in seconds, to compare one in blocks with one in time.
fn approximate_seconds(age: relative::LockTime) -> u64 {
    match age {
        relative::LockTime::Blocks(blocks) => u64::from(blocks.value()) * SECONDS_PER_BLOCK,
        relative::LockTime::Time(time) => u64::from(time.value()) * SECONDS_PER_TIME_UNIT,
    }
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
    let lifted = descriptor.lift().map_err(|_| PlanError::Unsatisfiable(outpoint))?;
    let policy = lifted.at_lock_time(absolute::LockTime::ZERO);
    let opens_a_path = |age: relative::LockTime| !policy.clone().at_age(age).is_unsatisfiable();
    if opens_a_path(relative::LockTime::ZERO) {
        return Ok(SEQUENCE);
    }
    let mut ages: Vec<relative::LockTime> = Vec::new();
    for consensus in policy.relative_timelocks() {
        // miniscript holds every `older()` to a valid relative lock time; one that were not would
        // open no path, and is passed over.
        if let Ok(age) = relative::LockTime::from_consensus(consensus) {
            ages.push(age);
        }
    }
    ages.sort_by_key(|age| approximate_seconds(*age));
    let earliest = ages.into_iter().find(|&age| opens_a_path(age));
    earliest.map(|age| age.to_sequence()).ok_or(PlanError::NeedsAbsoluteLockTime(outpoint))
}

/// The destination's script at `index`; a hardened index, which a public key cannot derive, is refused.
fn derive(dest: &Destination, index: u32) -> Result<ScriptBuf, PlanError> {
    let definite = dest
        .descriptor
        .at_derivation_index(index)
        .map_err(|error| PlanError::Derivation(format!("index {index}: {error}")))?;
    Ok(definite.script_pubkey())
}

/// Makes the plan.
pub fn plan(candidates: &[Candidate], dest: &Destination, options: &Options) -> Result<Plan, PlanError> {
    check_destination(dest)?;
    check_candidates(candidates)?;
    let (moving, kept) = select(candidates, options);
    if moving.is_empty() {
        let small = kept.iter().filter(|output| output.reason == KeptReason::Small).count();
        return Err(if small > 0 { PlanError::OnlySmallOutputs(small) } else { PlanError::NothingToMove });
    }
    let groups = group(order(moving), options.grouping);
    let mut builder = Builder {
        dest,
        options,
        // Every index of the destination gives a script of the same length (its type fixes it):
        // the weight of a transaction is known before its indexes are.
        sample: derive(dest, dest.first_fresh_index)?,
        wallet_scripts: candidates.iter().map(|candidate| &candidate.script_pubkey).collect(),
        next_index: dest.first_fresh_index,
    };
    let mut transactions = Vec::new();
    let mut warnings = Vec::new();
    for scripts in groups {
        let prepared = scripts.into_iter().map(prepare).collect::<Result<Vec<_>, _>>()?;
        let (cut, reasons) = cut_by_weight(prepared, &builder.sample)?;
        if cut.len() > 1 {
            let positions: Vec<usize> = (transactions.len()..transactions.len() + cut.len()).collect();
            warnings.extend(reasons.warnings(&positions));
        }
        for transaction_scripts in cut {
            let position = transactions.len();
            let (planned, first_sats_to_fee) = builder.build(position, transaction_scripts)?;
            if planned.clusters.len() > 1 {
                let clusters = planned.clusters.iter().cloned().collect();
                warnings.push(Warning::LinksClusters { transaction: position, clusters });
            }
            if !first_sats_to_fee.is_empty() {
                warnings.push(Warning::FirstSatToFee { transaction: position, outpoints: first_sats_to_fee });
            }
            warnings.extend(fee_large_share(position, &planned));
            transactions.push(planned);
        }
    }
    for (position, transaction) in transactions.iter().enumerate() {
        warnings.extend(shows_key_of_kept(position, transaction, &kept, candidates));
    }
    Ok(Plan { transactions, kept, warnings })
}

/// [`Warning::FeeLargeShare`] for transaction `position`, when its fee is more than
/// `1 / LARGE_FEE_SHARE_DENOMINATOR` of what it moves.
fn fee_large_share(position: usize, planned: &PlannedTransaction) -> Option<Warning> {
    // The inputs are within the supply (check_candidates): their sum and the fee times two fit.
    let moved: Amount = planned.inputs.iter().map(|input| input.candidate.value).sum();
    let fee_scaled = planned.fee.to_sat().checked_mul(LARGE_FEE_SHARE_DENOMINATOR)?;
    let is_large_share = fee_scaled > moved.to_sat();
    is_large_share.then_some(Warning::FeeLargeShare { transaction: position, fee: planned.fee, moved })
}

/// [`Warning::ShowsKeyOfKept`] for transaction `position`: the small outputs kept on an address it
/// spends from, whose key the facts do not show yet (one already exposed at rest loses nothing).
fn shows_key_of_kept(
    position: usize,
    transaction: &PlannedTransaction,
    kept: &[Kept],
    candidates: &[Candidate],
) -> Option<Warning> {
    let spent_scripts: BTreeSet<&ScriptBuf> =
        transaction.inputs.iter().map(|input| &input.candidate.script_pubkey).collect();
    let candidate_of: BTreeMap<OutPoint, &Candidate> =
        candidates.iter().map(|candidate| (candidate.outpoint, candidate)).collect();
    // In the order of the outpoints, not of the candidates given: the order in which a wallet lists
    // its outputs changes no plan.
    let outpoints: BTreeSet<OutPoint> = kept
        .iter()
        .filter(|kept_output| kept_output.reason == KeptReason::Small)
        .filter_map(|kept_output| candidate_of.get(&kept_output.outpoint))
        .filter(|candidate| candidate.level != Level::ExposedAtRest && spent_scripts.contains(&candidate.script_pubkey))
        .map(|candidate| candidate.outpoint)
        .collect();
    if outpoints.is_empty() {
        return None;
    }
    Some(Warning::ShowsKeyOfKept { transaction: position, outpoints: outpoints.into_iter().collect() })
}

/// Why a candidate stays, if it does: its level, no descriptor to sign it, or its small value.
fn kept_reason(candidate: &Candidate, options: &Options) -> Option<KeptReason> {
    match candidate.level {
        Level::ExposedOnSpend => return Some(KeptReason::ExposedOnSpend),
        Level::NotExposed => return Some(KeptReason::NotExposed),
        Level::ExposedAtRest | Level::Undetermined => {}
    }
    if candidate.descriptor.is_none() {
        return Some(KeptReason::NoDescriptor);
    }
    let is_small = candidate.value.to_sat() <= SMALL_OUTPUT_SATS;
    if is_small && !options.include_small {
        return Some(KeptReason::Small);
    }
    None
}

/// The scripts to move, each with every one of its moving outputs, and the outputs that stay. An
/// output kept for being small stays on its script; the other outputs of that script still move
/// together.
fn select<'a>(candidates: &'a [Candidate], options: &Options) -> (BTreeMap<ScriptBuf, Vec<&'a Candidate>>, Vec<Kept>) {
    let mut moving: BTreeMap<ScriptBuf, Vec<&Candidate>> = BTreeMap::new();
    let mut kept = Vec::new();
    for candidate in candidates {
        match kept_reason(candidate, options) {
            Some(reason) => kept.push(Kept { outpoint: candidate.outpoint, reason }),
            None => moving.entry(candidate.script_pubkey.clone()).or_default().push(candidate),
        }
    }
    (moving, kept)
}

/// The scripts in the order they move: by level (at rest first), then by value, largest first; the
/// outputs of each smallest first, so that in a script that pays the fee its largest output is
/// spent last, and the fee is taken from its end. Every sum is within the supply
/// ([`check_candidates`]).
fn order(moving: BTreeMap<ScriptBuf, Vec<&Candidate>>) -> Vec<ScriptGroup<'_>> {
    let mut ordered: Vec<ScriptGroup<'_>> = moving.into_iter().collect();
    for (_, outputs) in &mut ordered {
        outputs.sort_by_key(|candidate| (candidate.value, candidate.outpoint));
    }
    ordered.sort_by_key(|(script, outputs)| {
        let most_urgent = outputs.iter().filter_map(|candidate| urgency(candidate.level)).min().unwrap_or(u8::MAX);
        let total: Amount = outputs.iter().map(|candidate| candidate.value).sum();
        (most_urgent, core::cmp::Reverse(total), script.clone())
    });
    ordered
}

/// The scripts of each transaction before any is cut by weight: all of them in one, or one
/// transaction per cluster.
fn group(ordered: Vec<ScriptGroup<'_>>, grouping: Grouping) -> Vec<Vec<ScriptGroup<'_>>> {
    match grouping {
        Grouping::OneTransaction => vec![ordered],
        Grouping::OnePerCluster => group_by_cluster(ordered),
    }
}

/// One transaction per cluster, in the order the clusters first come. A script's cluster is the
/// first label among its outputs; a script without a label belongs to no known cluster and is a
/// transaction of its own.
fn group_by_cluster(ordered: Vec<ScriptGroup<'_>>) -> Vec<Vec<ScriptGroup<'_>>> {
    let mut by_cluster: Vec<(Option<String>, Vec<ScriptGroup<'_>>)> = Vec::new();
    for (script, outputs) in ordered {
        let cluster = outputs.iter().find_map(|candidate| candidate.cluster.clone());
        let known =
            cluster.as_ref().and_then(|label| by_cluster.iter().position(|(other, _)| other.as_ref() == Some(label)));
        match known {
            Some(position) => by_cluster[position].1.push((script, outputs)),
            None => by_cluster.push((cluster, vec![(script, outputs)])),
        }
    }
    by_cluster.into_iter().map(|(_, scripts)| scripts).collect()
}

/// What a planned input asks of its transaction, known from its descriptor before signing.
struct InputShape {
    /// Its sequence ([`sequence_for`]).
    sequence: Sequence,
    /// Whether spending it puts a witness in the input.
    is_segwit: bool,
    /// Its scriptSig before signing: the push of its redeem script for a P2SH-wrapped segwit input,
    /// empty for a native one.
    unsigned_script_sig: ScriptBuf,
}

/// A migrated script ready to move: its outputs in the order they are spent (smallest first), the
/// bound of each one's satisfaction weight, what each asks of the transaction, and their total.
struct Moving {
    script: ScriptBuf,
    inputs: Vec<PlannedInput>,
    shapes: Vec<InputShape>,
    total: Amount,
    /// The legacy signature operations its inputs spend ([`MAX_STANDARD_LEGACY_SIGOPS`]).
    sigops: usize,
}

/// A script and its moving outputs, with what each input asks of the transaction and weighs once
/// signed.
fn prepare((script, outputs): ScriptGroup<'_>) -> Result<Moving, PlanError> {
    let mut moving = Moving { script, inputs: Vec::new(), shapes: Vec::new(), total: Amount::ZERO, sigops: 0 };
    for candidate in outputs {
        // A candidate without a descriptor is kept ([`kept_reason`]): none reaches this point.
        let Some(descriptor) = candidate.descriptor.as_ref() else {
            return Err(PlanError::Unsatisfiable(candidate.outpoint));
        };
        let satisfaction_weight =
            descriptor.max_weight_to_satisfy().map_err(|_| PlanError::Unsatisfiable(candidate.outpoint))?;
        moving.shapes.push(InputShape {
            sequence: sequence_for(descriptor, candidate.outpoint)?,
            is_segwit: weight::is_segwit(descriptor),
            unsigned_script_sig: descriptor.unsigned_script_sig(),
        });
        moving.sigops += weight::legacy_sigops(descriptor);
        moving.total += candidate.value;
        moving.inputs.push(PlannedInput { candidate: candidate.clone(), satisfaction_weight });
    }
    Ok(moving)
}

/// The inputs of a transaction for `inputs` and their shapes, unsigned, in their order.
fn unsigned_inputs(inputs: &[PlannedInput], shapes: &[InputShape]) -> Vec<TxIn> {
    let mut unsigned = Vec::with_capacity(inputs.len());
    for (input, shape) in inputs.iter().zip(shapes) {
        unsigned.push(TxIn {
            previous_output: input.candidate.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: shape.sequence,
            witness: Witness::new(),
        });
    }
    unsigned
}

/// The shape of a transaction before its destination indexes and amounts are known: its inputs, one
/// output of the destination's length per script, and the bounds of the inputs' satisfactions. Its
/// signed weight bound is the transaction's.
struct Shape {
    tx: Transaction,
    satisfactions: Vec<Weight>,
    any_segwit: bool,
}

impl Shape {
    fn new() -> Self {
        Shape {
            tx: Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: Vec::new(), output: Vec::new() },
            satisfactions: Vec::new(),
            any_segwit: false,
        }
    }

    fn of(scripts: &[Moving], sample: &ScriptBuf) -> Self {
        let mut shape = Shape::new();
        for moving in scripts {
            shape.push(moving, sample);
        }
        shape
    }

    fn push(&mut self, moving: &Moving, sample: &ScriptBuf) {
        self.tx.input.extend(unsigned_inputs(&moving.inputs, &moving.shapes));
        self.satisfactions.extend(moving.inputs.iter().map(|input| input.satisfaction_weight));
        self.any_segwit |= moving.shapes.iter().any(|shape| shape.is_segwit);
        self.tx.output.push(TxOut { value: moving.total, script_pubkey: sample.clone() });
    }

    fn weight(&self) -> Weight {
        weight::signed_weight(&self.tx, self.satisfactions.iter().copied(), self.any_segwit)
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

impl CutReasons {
    /// The warnings of a cut into the transactions at `positions`, weight first.
    fn warnings(&self, positions: &[usize]) -> Vec<Warning> {
        let mut warnings = Vec::new();
        if self.weight {
            warnings.push(Warning::CutByWeight { transactions: positions.to_vec() });
        }
        if self.sigops {
            warnings.push(Warning::CutBySignatureOperations { transactions: positions.to_vec() });
        }
        warnings
    }
}

/// Cuts the scripts of one transaction into as many as needed, in their order, so that each one's
/// signed weight bound stays at or under [`MAX_STANDARD_WEIGHT`] and the signature operations it
/// spends at or under [`MAX_STANDARD_LEGACY_SIGOPS`]; a script whose outputs alone pass either is
/// refused.
fn cut_by_weight(scripts: Vec<Moving>, sample: &ScriptBuf) -> Result<(Vec<Vec<Moving>>, CutReasons), PlanError> {
    let mut cut: Vec<Vec<Moving>> = Vec::new();
    let mut reasons = CutReasons::default();
    let mut current: Vec<Moving> = Vec::new();
    let mut shape = Shape::new();
    let mut current_sigops = 0;
    for moving in scripts {
        shape.push(&moving, sample);
        let is_heavy = shape.weight() > MAX_STANDARD_WEIGHT;
        let is_crowded = current_sigops + moving.sigops > MAX_STANDARD_LEGACY_SIGOPS;
        if is_heavy || is_crowded {
            if !current.is_empty() {
                reasons.weight |= is_heavy;
                reasons.sigops |= is_crowded;
                cut.push(core::mem::take(&mut current));
                shape = Shape::new();
                shape.push(&moving, sample);
                current_sigops = 0;
            }
            refuse_alone(&moving, &shape)?;
        }
        current_sigops += moving.sigops;
        current.push(moving);
    }
    if !current.is_empty() {
        cut.push(current);
    }
    Ok((cut, reasons))
}

/// Refuses a script whose outputs, alone in `shape`, weigh more or hold more signature operations
/// than a node relays in one transaction.
fn refuse_alone(moving: &Moving, shape: &Shape) -> Result<(), PlanError> {
    let weight = shape.weight();
    if weight > MAX_STANDARD_WEIGHT {
        return Err(PlanError::TooHeavy { script: moving.script.clone(), outputs: moving.inputs.len(), weight });
    }
    if moving.sigops > MAX_STANDARD_LEGACY_SIGOPS {
        return Err(PlanError::TooManySignatureOperations {
            script: moving.script.clone(),
            outputs: moving.inputs.len(),
            sigops: moving.sigops,
        });
    }
    Ok(())
}

/// What each script of a transaction pays of its fee: the largest output pays; what it cannot pay
/// and stay at the destination's dust threshold `floor`, the next largest; and so on. Also the
/// scripts that pay, in that order.
fn fee_shares(
    position: usize,
    scripts: &[Moving],
    fee: Amount,
    floor: Amount,
) -> Result<(Vec<Amount>, Vec<usize>), PlanError> {
    let mut by_value: Vec<usize> = (0..scripts.len()).collect();
    by_value.sort_by_key(|&script| (core::cmp::Reverse(scripts[script].total), script));
    let mut shares = vec![Amount::ZERO; scripts.len()];
    let mut payers = Vec::new();
    let mut left = fee;
    for script in by_value {
        if left == Amount::ZERO {
            break;
        }
        // A script at or under the threshold pays nothing.
        let above_dust = scripts[script].total.checked_sub(floor).unwrap_or(Amount::ZERO);
        let share = above_dust.min(left);
        if share > Amount::ZERO {
            shares[script] = share;
            payers.push(script);
            left -= share;
        }
    }
    if left > Amount::ZERO {
        return Err(PlanError::FeeAboveOutputs { transaction: position, fee, payable: fee - left });
    }
    Ok((shares, payers))
}

/// The scripts in the order a transaction spends them: those that pay none of the fee first, then
/// those that pay, the largest last. The fee, the last sats of the transaction, is taken from the
/// end of the largest output, and every other input's first sat stays in a new output. Each
/// script's rank, by its position among `shares`.
fn spending_ranks(shares: &[Amount], payers: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..shares.len()).filter(|&script| shares[script] == Amount::ZERO).collect();
    order.extend(payers.iter().rev());
    let mut ranks = vec![0; shares.len()];
    for (rank, &script) in order.iter().enumerate() {
        ranks[script] = rank;
    }
    ranks
}

/// The inputs whose first sat goes to the fee: the sats of the inputs flow to the outputs in order,
/// and what is left after the last output is the fee. Every sum is within the supply.
fn first_sats_to_fee(inputs: &[PlannedInput], outputs: &[PlannedOutput]) -> Vec<OutPoint> {
    let paid: Amount = outputs.iter().map(|output| output.value).sum();
    let mut first_sat = Amount::ZERO;
    let mut to_fee = Vec::new();
    for input in inputs {
        if first_sat >= paid {
            to_fee.push(input.candidate.outpoint);
        }
        first_sat += input.candidate.value;
    }
    to_fee
}

/// What every transaction of a plan is built with: the destination and its first index not yet
/// given, a script of its length, the options, and the wallet's own scripts, which no destination
/// index may be.
struct Builder<'a> {
    dest: &'a Destination,
    options: &'a Options,
    sample: ScriptBuf,
    wallet_scripts: BTreeSet<&'a ScriptBuf>,
    next_index: u32,
}

impl Builder<'_> {
    /// The fee of a transaction of `weight` at the plan's rate, under its cap: the rate times its
    /// virtual size rounded up (BIP 141), so that the fee over the `vsize_max` the plan states is never
    /// under the rate stated per virtual byte (BMK-PLAN-14).
    fn fee(&self, position: usize, weight: Weight) -> Result<Amount, PlanError> {
        let virtual_size = weight.to_vbytes_ceil();
        let fee =
            self.options.fee_rate.fee_vb(virtual_size).ok_or(PlanError::FeeNotComputable { transaction: position })?;
        if fee > self.options.max_fee {
            return Err(PlanError::FeeOverCap { transaction: position, fee, cap: self.options.max_fee });
        }
        Ok(fee)
    }

    /// The next `count` destination indexes, in the plan's order.
    fn take_indexes(&mut self, count: usize) -> Result<Vec<u32>, PlanError> {
        let first = self.next_index;
        let past_the_last =
            || PlanError::Derivation(format!("index {first} and the {count} after it: past the last index"));
        let count_u32 = u32::try_from(count).map_err(|_| past_the_last())?;
        self.next_index = first.checked_add(count_u32).ok_or_else(past_the_last)?;
        Ok((first..self.next_index).collect())
    }

    /// The destination's script at `index`, which must not be one of the wallet's scripts.
    fn fresh_script(&self, index: u32) -> Result<ScriptBuf, PlanError> {
        let script = derive(self.dest, index)?;
        if self.wallet_scripts.contains(&script) {
            return Err(PlanError::DestinationNotFresh(index));
        }
        Ok(script)
    }

    /// Plans one transaction, the `position`th of the plan; also returns the inputs whose first sat
    /// goes to the fee.
    fn build(
        &mut self,
        position: usize,
        scripts: Vec<Moving>,
    ) -> Result<(PlannedTransaction, Vec<OutPoint>), PlanError> {
        let weight = Shape::of(&scripts, &self.sample).weight();
        let fee = self.fee(position, weight)?;
        let (shares, payers) = fee_shares(position, &scripts, fee, self.sample.minimal_non_dust())?;
        let ranks = spending_ranks(&shares, &payers);
        // The destination indexes follow the plan's order, not who pays: the fee rate never changes
        // which new address receives a script's coins.
        let indexes = self.take_indexes(scripts.len())?;
        let mut in_spending_order: Vec<(usize, Moving)> = scripts.into_iter().enumerate().collect();
        in_spending_order.sort_by_key(|(script, _)| ranks[*script]);

        let mut inputs = Vec::new();
        let mut shapes = Vec::new();
        let mut outputs = Vec::new();
        let mut clusters = BTreeSet::new();
        for (script, moving) in in_spending_order {
            clusters.extend(moving.inputs.iter().filter_map(|input| input.candidate.cluster.clone()));
            let index = indexes[script];
            outputs.push(PlannedOutput {
                index,
                script_pubkey: self.fresh_script(index)?,
                value: moving.total - shares[script],
                from_script: moving.script,
            });
            inputs.extend(moving.inputs);
            shapes.extend(moving.shapes);
        }
        for output in &outputs {
            if output.value < output.script_pubkey.minimal_non_dust() {
                return Err(PlanError::Dust { transaction: position, value: output.value });
            }
        }
        let unsigned_tx = Transaction {
            version: Version::TWO,
            lock_time: self.options.tip_height.map_or(LockTime::ZERO, LockTime::Blocks),
            input: unsigned_inputs(&inputs, &shapes),
            output: outputs
                .iter()
                .map(|output| TxOut { value: output.value, script_pubkey: output.script_pubkey.clone() })
                .collect(),
        };
        let any_segwit = shapes.iter().any(|shape| shape.is_segwit);
        debug_assert_eq!(
            weight,
            weight::signed_weight(&unsigned_tx, inputs.iter().map(|input| input.satisfaction_weight), any_segwit),
            "the shape weighs what the transaction does"
        );
        let txid = txid_before_signing(&unsigned_tx, &shapes);
        let first_sats_to_fee = first_sats_to_fee(&inputs, &outputs);
        let planned = PlannedTransaction { inputs, outputs, unsigned_tx, weight, fee, txid, clusters };
        Ok((planned, first_sats_to_fee))
    }
}

/// The txid of `unsigned_tx` once signed, when signing cannot change it: every input segwit.
/// Signing fills a segwit input's witness only, but a P2SH-wrapped one's scriptSig is the push of
/// its redeem script, known before signing: the txid counts it. A legacy input's scriptSig holds its
/// signature, so its transaction's txid is known only once signed.
fn txid_before_signing(unsigned_tx: &Transaction, shapes: &[InputShape]) -> Option<Txid> {
    if !shapes.iter().all(|shape| shape.is_segwit) {
        return None;
    }
    let mut with_script_sigs = unsigned_tx.clone();
    for (input, shape) in with_script_sigs.input.iter_mut().zip(shapes) {
        input.script_sig = shape.unsigned_script_sig.clone();
    }
    Some(with_script_sigs.compute_txid())
}

impl Plan {
    /// The plan as JSON, with the SHA-256 of its canonical form (keys sorted, no spaces) as `digest`.
    pub fn to_value(&self) -> Value {
        self.to_value_with(Value::Null)
    }

    /// The plan as JSON with a `context` member (what it was made from: the report's digest, the
    /// destination, the options), covered by the digest. A null context is left out.
    pub fn to_value_with(&self, context: Value) -> Value {
        let transactions: Vec<Value> = self.transactions.iter().map(transaction_value).collect();
        let kept: Vec<Value> = self.kept.iter().map(kept_value).collect();
        let warnings: Vec<Value> = self.warnings.iter().map(warning_value).collect();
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

/// One kept output as the plan's JSON writes it.
fn kept_value(kept_output: &Kept) -> Value {
    let reason = match kept_output.reason {
        KeptReason::ExposedOnSpend => "exposed_on_spend",
        KeptReason::NotExposed => "not_exposed",
        KeptReason::Small => "small",
        KeptReason::NoDescriptor => "no_descriptor",
        KeptReason::Undetermined => "undetermined",
        KeptReason::PaidByThisMigration => "paid_by_this_migration",
    };
    json!({ "outpoint": kept_output.outpoint.to_string(), "reason": reason })
}

/// One warning as the plan's JSON writes it.
fn warning_value(warning: &Warning) -> Value {
    match warning {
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
        Warning::FirstSatToFee { transaction, outpoints } => {
            let outpoints: Vec<String> = outpoints.iter().map(ToString::to_string).collect();
            json!({ "first_sat_to_fee": { "transaction": transaction, "outpoints": outpoints } })
        }
        Warning::FeeLargeShare { transaction, fee, moved } => json!({ "fee_large_share": {
            "transaction": transaction,
            "fee_sats": fee.to_sat(),
            "moved_sats": moved.to_sat(),
        } }),
        Warning::ShowsKeyOfKept { transaction, outpoints } => {
            let outpoints: Vec<String> = outpoints.iter().map(ToString::to_string).collect();
            json!({ "shows_key_of_kept": { "transaction": transaction, "outpoints": outpoints } })
        }
    }
}

/// Whether a plan's JSON still has the digest of its content: the SHA-256 of its canonical form
/// without the `digest` member. A plan changed after it was made fails.
pub fn digest_holds(plan: &Value) -> bool {
    let Some(stated) = plan.get("digest").and_then(Value::as_str) else { return false };
    let mut content = plan.clone();
    if let Some(members) = content.as_object_mut() {
        members.remove("digest");
    }
    sha256::Hash::hash(canonical(&content).as_bytes()).to_string() == stated
}

/// JSON with object keys sorted and no white space.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            names.sort();
            let mut written = Vec::with_capacity(names.len());
            for name in names {
                let quoted_name = Value::String(name.clone());
                written.push(format!("{quoted_name}:{}", canonical(&members[name])));
            }
            format!("{{{}}}", written.join(","))
        }
        Value::Array(items) => {
            let written: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", written.join(","))
        }
        other => other.to_string(),
    }
}

/// One planned transaction as the plan's JSON writes it.
fn transaction_value(transaction: &PlannedTransaction) -> Value {
    let inputs: Vec<Value> = transaction
        .inputs
        .iter()
        .map(|input| {
            json!({
                "outpoint": input.candidate.outpoint.to_string(),
                "value_sats": input.candidate.value.to_sat(),
                "script_pubkey": input.candidate.script_pubkey.to_hex_string(),
                "level": input.candidate.level.as_str(),
                "descriptor": input.candidate.descriptor.as_ref().map(ToString::to_string),
                "cluster": input.candidate.cluster,
                "satisfaction_weight_max": input.satisfaction_weight.to_wu(),
            })
        })
        .collect();
    let outputs: Vec<Value> = transaction
        .outputs
        .iter()
        .map(|output| {
            json!({
                "index": output.index,
                "script_pubkey": output.script_pubkey.to_hex_string(),
                "value_sats": output.value.to_sat(),
                "from_script": output.from_script.to_hex_string(),
            })
        })
        .collect();
    json!({
        "txid": transaction.txid.map(|txid| txid.to_string()),
        "unsigned_tx": bitcoin::consensus::encode::serialize_hex(&transaction.unsigned_tx),
        "weight_max": transaction.weight.to_wu(),
        "vsize_max": transaction.weight.to_vbytes_ceil(),
        "fee_sats": transaction.fee.to_sat(),
        "inputs": inputs,
        "outputs": outputs,
        "clusters": transaction.clusters,
    })
}
