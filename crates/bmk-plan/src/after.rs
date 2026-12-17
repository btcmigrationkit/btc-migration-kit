//! After the migration, from two exposure reports of the same
//! wallet, read before the plan and after its transactions confirmed (`exposure-report/1`, as
//! `bmk scan` writes them):
//!
//! * **the reports**: both of the plan's network, and the report after scans at least every input
//!   the report before scanned ([`check_reports`]): a report after that does not look at the migrated
//!   scripts would make "a spent output is gone" hold for nothing and hide a deposit;
//! * **the outputs**: every planned output is there, with its script and amount, with at least the asked
//!   confirmations; every spent output is gone; the kept outputs did not move and kept their level,
//!   but for one the plan itself exposes: an output kept on an address the plan's transaction spends
//!   from (a small one, which may carry an inscription) is at `EXPOSED_AT_REST` once that transaction
//!   shows the address's key, as the plan said before signing. A planned transaction whose spent
//!   outputs are all gone while none of its own is at the tip read will not arrive (another
//!   transaction spent them): its outputs say so ([`transactions_after`]), and when no version of the
//!   plan made that transaction and nothing pays its addresses, it is an alert ([`SpentElsewhere`]).
//!   The confirmed transactions of the facts after ([`ConfirmedTransaction`]) tell the two apart: a
//!   planned transaction found confirmed there arrived at its block, even once the outputs it paid
//!   were spent in turn and are no longer at the tip read;
//! * **the versions**: a plan made again once a transaction was sent (a fee bump, or the rest of a
//!   plan) is checked across its versions ([`verify_versions`]): the transactions of every version
//!   that spend an output in common are one transaction made again, and whichever of them arrived
//!   counts for it. The command line, the local API, the custodian's export and the window all read
//!   this one rule;
//! * **the levels**: the totals per level, before and after;
//! * **the deposits**: any output found on a migrated script, other than the plan's own inputs and the
//!   outputs it kept there, is an alert: a deposit to an address the plan left, which is exposed.
//!   Running the check again later watches those scripts. A planned input still there means its
//!   transaction has not confirmed (the check "a spent output is gone" fails), not that coins were
//!   paid to it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::RangeInclusive;

use bitcoin::Transaction;
use serde_json::Value;

use crate::Plan;

/// The confirmations a check after may ask of each planned output: at least one (an output at no
/// height is not on the chain), at most 10,000 (some 69 days of blocks: a number above it is a slip,
/// and a check that can never hold). The command line, the local API, the custodian's export and
/// the window hold the same range.
pub const MIN_CONFIRMATIONS: RangeInclusive<u64> = 1..=10_000;

/// Which check a line of the verification is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckKind {
    /// The second report was read at a later tip than the first.
    LaterTip,
    /// An output a planned transaction spends is gone.
    Gone,
    /// A planned output arrived, with its script and amount, confirmed enough.
    Arrived,
    /// A planned output will not arrive: another version of its transaction arrived in its place.
    Replaced,
    /// A kept output did not move and kept its level.
    Kept,
    /// A kept output did not move, and the plan's transaction showed its address's key.
    KeptShownByThePlan,
}

impl CheckKind {
    /// The kind as the local API writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LaterTip => "later_tip",
            Self::Gone => "gone",
            Self::Arrived => "arrived",
            Self::Replaced => "replaced",
            Self::Kept => "kept",
            Self::KeptShownByThePlan => "kept_shown_by_the_plan",
        }
    }
}

/// A transaction of one version of a plan: `version` 0 is the newest plan, 1 the first earlier plan
/// given, and so on; `index` its place in that version (`tx-N`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransactionRef {
    /// The version of the plan: 0 the newest, then the earlier plans in the order given.
    pub version: usize,
    /// Its place in that version's plan.
    pub index: usize,
}

impl fmt::Display for TransactionRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.version == 0 {
            write!(formatter, "tx-{}", self.index)
        } else {
            write!(formatter, "tx-{} of earlier plan {}", self.index, self.version)
        }
    }
}

/// One check of the verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AfterCheck {
    /// What was checked, in words.
    pub name: &'static str,
    /// Which check it is.
    pub kind: CheckKind,
    /// Whether it held.
    pub ok: bool,
    /// For which output, and with what value.
    pub detail: String,
    /// The planned transaction it is of; none for the tip and the kept outputs.
    pub transaction: Option<TransactionRef>,
    /// The outpoint it is of (`<txid>:<vout>`), when one is known.
    pub outpoint: Option<String>,
}

/// Count and value of the outputs at one level, before and after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelChange {
    /// The level, as the report names it.
    pub level: String,
    /// `(outputs, sats)` before.
    pub before: (u64, u64),
    /// `(outputs, sats)` after.
    pub after: (u64, u64),
}

/// A planned transaction whose inputs are all gone while no version of the plan arrived and nothing
/// pays its addresses: a transaction the plan did not make spent coins of the person's. The residual
/// risk of the threat model: between broadcast and confirmation the keys are in the mempool, and
/// someone who can sign confirms another transaction on the same inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpentElsewhere {
    /// The transaction of the newest version that names them.
    pub transaction: TransactionRef,
    /// The outputs it spends, all gone.
    pub inputs: Vec<String>,
}

impl fmt::Display for SpentElsewhere {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: {} left by a transaction no version of the plan made, and nothing pays its new addresses: coins of \
             yours went to an address the plan does not know; check who else can sign for them",
            self.transaction,
            self.inputs.join(", ")
        )
    }
}

/// The versions of one planned transaction (every transaction of every version that spends an
/// output in common), and the one that counts for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Family {
    /// Its members, newest version first, each in its plan's order.
    pub members: Vec<TransactionRef>,
    /// The version that counts: the one that arrived, confirmed enough; else one whose outputs are
    /// on the chain; else the newest.
    pub counted: TransactionRef,
    /// Whether the counted version arrived, confirmed enough.
    pub arrived: bool,
    /// Whether every output of the counted version is among the outputs after, confirmed or not.
    pub found: bool,
    /// Each output of the counted version, in its order: where it arrived and how deep, if it did,
    /// read from the outputs after or, for one spent since, from the confirmed transaction given.
    pub arrivals: Vec<Option<Arrival>>,
}

/// The verification.
#[derive(Clone, Debug)]
pub struct After {
    /// Every check, in order.
    pub checks: Vec<AfterCheck>,
    /// The totals per level.
    pub levels: Vec<LevelChange>,
    /// Outputs found on a migrated script (`<txid>:<vout>`), the plan's own inputs aside.
    pub deposits_on_migrated_scripts: Vec<String>,
    /// Planned inputs a transaction no version of the plan made spent ([`SpentElsewhere`]).
    pub spent_elsewhere: Vec<SpentElsewhere>,
    /// Each planned transaction across the versions, and the version that counts for it.
    pub families: Vec<Family>,
    /// What the check holds only as far as its report knows (a partial history), and what the facts
    /// after say of a transaction that waits; never a check.
    pub notes: Vec<String>,
}

impl After {
    /// Whether every check held, no deposit reached a migrated script and no planned input was spent
    /// elsewhere.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|check| check.ok) && !self.alert()
    }

    /// Whether the verification calls for action now rather than for a later run: a deposit on a
    /// migrated script, or planned inputs spent by a transaction the plan did not make.
    #[must_use]
    pub fn alert(&self) -> bool {
        !self.deposits_on_migrated_scripts.is_empty() || !self.spent_elsewhere.is_empty()
    }
}

/// What the check is given beside the plan and the two reports.
#[derive(Clone, Copy, Debug)]
pub struct CheckOptions<'a> {
    /// The confirmations each planned output needs ([`MIN_CONFIRMATIONS`]).
    pub min_confirmations: u64,
    /// The finalized transactions `bmk finalize` wrote, if given: each fixes the txid of the planned
    /// transaction whose inputs it spends, which a transaction with a legacy input has no other way
    /// to know before signing.
    pub finalized: &'a [Transaction],
    /// The confirmed transactions of the facts the report after was computed from, if given: a
    /// planned transaction found among them arrived at its block, even when the outputs it paid were
    /// spent since and are no longer at the tip read.
    pub confirmed: &'a [ConfirmedTransaction],
}

impl CheckOptions<'_> {
    /// The options of a check given the confirmations only.
    #[must_use]
    pub fn confirmations(min_confirmations: u64) -> CheckOptions<'static> {
        CheckOptions { min_confirmations, finalized: &[], confirmed: &[] }
    }
}

/// A transaction confirmed on the chain, as the facts the report after was computed from list it
/// (`transactions[]` of `chain-facts/1`): the report after holds only the outputs unspent at its
/// tip, the facts every confirmed transaction of the wallet's scripts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedTransaction {
    /// The transaction.
    pub transaction: Transaction,
    /// The height of the block that confirmed it.
    pub height: u64,
}

/// The levels of a report, in the order the check lists them.
const LEVELS: [&str; 4] = ["EXPOSED_AT_REST", "UNDETERMINED", "EXPOSED_ON_SPEND", "NOT_EXPOSED"];

/// The height of the tip a report was read at; `None` when the report does not say.
fn tip(report: &Value) -> Option<u64> {
    report["facts"]["tip"]["height"].as_u64()
}

/// The outputs of a report, by their outpoint (`<txid>:<vout>`); an output without one is no output.
fn outputs(report: &Value) -> BTreeMap<String, &Value> {
    let mut by_outpoint = BTreeMap::new();
    for output in report["outputs"].as_array().into_iter().flatten() {
        if let Some(outpoint) = output["outpoint"].as_str() {
            by_outpoint.insert(outpoint.to_string(), output);
        }
    }
    by_outpoint
}

/// `(outputs, sats)` at `level` in a report's summary; zeros for a level it does not list.
fn totals(report: &Value, level: &str) -> (u64, u64) {
    let at_level = &report["summary"]["by_level"][level];
    (at_level["outputs"].as_u64().unwrap_or(0), at_level["value_sats"].as_u64().unwrap_or(0))
}

/// The members of a JSON array, none for anything else.
fn list(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}

/// The outpoint a planned input names; empty when the plan names none, which no check takes as gone.
fn input_outpoint(input: &Value) -> String {
    input["outpoint"].as_str().unwrap_or_default().to_string()
}

/// What a refusal says of a network a plan or a report names: the name, when it is one; else that
/// it is none, never the text, which may be a secret pasted in the wrong place.
#[must_use]
pub fn network_named(text: &str) -> &str {
    if bmk_core::facts_json::parse_network(text).is_some() {
        text
    } else {
        "(a text that is no network name, not repeated)"
    }
}

/// Which report a refusal is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhichReport {
    /// The report the plan was made from.
    Before,
    /// The report read after the migration.
    After,
}

impl fmt::Display for WhichReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Before => "report before",
            Self::After => "report after",
        })
    }
}

/// Why a plan and two reports do not make one check after.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportsRefused {
    /// A report of another network than the plan's (BMK-BCAST-02).
    OtherNetwork {
        /// Which report.
        report: WhichReport,
        /// The network it names, as it names it.
        network: String,
        /// The plan's network, as its context names it.
        plan_network: String,
    },
    /// The report after does not scan an input the report before scanned (BMK-BCAST-01): named by
    /// its descriptor's checksum, or by the SHA-256 of its address list.
    NarrowerScan {
        /// What it misses, in words.
        missing: String,
    },
}

impl fmt::Display for ReportsRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OtherNetwork { report, network, plan_network } => write!(
                formatter,
                "{report} refused: it is of the network {}, the plan of {}",
                network_named(network),
                network_named(plan_network)
            ),
            Self::NarrowerScan { missing } => write!(
                formatter,
                "report after refused: it does not scan {missing}, which the report before scanned: scan the same \
                 wallet after the migration, every descriptor, key and address list given before and the \
                 destination, or a deposit on a migrated address goes unseen"
            ),
        }
    }
}

impl std::error::Error for ReportsRefused {}

/// What a report scanned, input by input: each descriptor by its checksum, each address list by
/// its file's SHA-256, written as a refusal names them.
fn scanned_inputs(report: &Value) -> BTreeSet<String> {
    let mut scanned = BTreeSet::new();
    for input in report["inputs"].as_array().into_iter().flatten() {
        let checksums = input["descriptor_checksums"].as_array().into_iter().flatten();
        for checksum in checksums.filter_map(Value::as_str) {
            scanned.insert(format!("the descriptor of checksum {checksum}"));
        }
        if input["kind"] == "address_list" {
            if let Some(file_sha256) = input["file_sha256"].as_str() {
                scanned.insert(format!("the address list of SHA-256 {file_sha256}"));
            }
        }
    }
    scanned
}

/// Holds a plan and its two reports to one check (BMK-BCAST-01, 02): both reports of the plan's
/// network, and the report after scanning at least every input the report before scanned, so that
/// "a spent output is gone" and the deposit watch read the migrated scripts. The digests and the
/// plan's own report are the caller's to check first.
///
/// # Errors
///
/// [`ReportsRefused::OtherNetwork`] for a report of another network than the plan's;
/// [`ReportsRefused::NarrowerScan`] for a report after that misses an input of the report before.
pub fn check_reports(plan: &Value, before: &Value, after: &Value) -> Result<(), ReportsRefused> {
    let plan_network = plan["context"]["network"].as_str().unwrap_or_default();
    for (report, which) in [(before, WhichReport::Before), (after, WhichReport::After)] {
        let network = report["network"].as_str().unwrap_or_default();
        if network != plan_network {
            return Err(ReportsRefused::OtherNetwork {
                report: which,
                network: network.to_string(),
                plan_network: plan_network.to_string(),
            });
        }
    }
    let scanned_after = scanned_inputs(after);
    let missing = scanned_inputs(before).into_iter().find(|input| !scanned_after.contains(input));
    match missing {
        Some(missing) => Err(ReportsRefused::NarrowerScan { missing }),
        None => Ok(()),
    }
}

/// Verifies the migration of `plan` from the reports `before` and `after`.
#[must_use]
pub fn verify(plan: &Plan, before: &Value, after: &Value, min_confirmations: u64) -> After {
    verify_value(&plan.to_value(), before, after, min_confirmations)
}

/// Where a planned output was found after, and how deep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrival {
    /// The outpoint it was found at (`<txid>:<vout>`).
    pub outpoint: String,
    /// Its confirmations at the tip of the report after; 0 while unconfirmed.
    pub confirmations: u64,
}

/// One planned transaction as the check after finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionAfter {
    /// Which transaction of which version.
    pub reference: TransactionRef,
    /// The txid the plan fixed before signing, or that a finalized transaction given fixed; none
    /// for a transaction with a legacy input given without it.
    pub txid: Option<String>,
    /// The outputs it spends (`<txid>:<vout>`), in its order; empty for an input the plan names
    /// without its outpoint.
    pub inputs: Vec<String>,
    /// "a spent output is gone", one for each output it spends, in its order.
    pub gone: Vec<AfterCheck>,
    /// "a planned output arrived, script and amount, confirmed enough", one for each output it pays.
    pub arrived: Vec<AfterCheck>,
    /// Each output it pays: its outpoint (its place, when no txid is known) and its amount.
    pub outputs: Vec<(String, u64)>,
    /// Each output it pays: where it was found after with its script and amount, if it was.
    pub arrivals: Vec<Option<Arrival>>,
    /// Whether every output it pays is among the outputs after, by script and amount, confirmed or not,
    /// or it is among the confirmed transactions given, its outputs spent since.
    pub found: bool,
    /// Whether every output it spends is gone while none of its own is at the tip read.
    pub spent_elsewhere: bool,
    /// Whether an output after, other than its own, pays one of its addresses: a transaction made
    /// in its place, such as a replacement of the person's own.
    pub paid_in_place: bool,
}

/// The check that the output a planned transaction spends at `outpoint` is gone after. An input the
/// plan names without its outpoint fails: nothing shows it gone.
fn gone_check(outpoint: &str, reference: TransactionRef, outputs_after: &BTreeMap<String, &Value>) -> AfterCheck {
    if outpoint.is_empty() {
        return AfterCheck {
            name: GONE,
            kind: CheckKind::Gone,
            ok: false,
            detail: "an input the plan names without its outpoint".to_string(),
            transaction: Some(reference),
            outpoint: None,
        };
    }
    AfterCheck {
        name: GONE,
        kind: CheckKind::Gone,
        ok: !outputs_after.contains_key(outpoint),
        detail: outpoint.to_string(),
        transaction: Some(reference),
        outpoint: Some(outpoint.to_string()),
    }
}

/// The txid a planned transaction is known by after: the one the plan fixed before signing, else
/// that of a finalized transaction given that spends exactly its inputs, in its order.
fn known_txid(transaction: &Value, inputs: &[String], finalized: &[Transaction]) -> Option<(String, TxidSource)> {
    if let Some(fixed) = transaction["txid"].as_str() {
        return Some((fixed.to_string(), TxidSource::Plan));
    }
    finalized
        .iter()
        .find(|candidate| {
            let spent: Vec<String> = candidate.input.iter().map(|input| input.previous_output.to_string()).collect();
            !spent.is_empty() && spent == inputs
        })
        .map(|candidate| (candidate.compute_txid().to_string(), TxidSource::Finalized))
}

/// The confirmed transaction of the facts after that is the planned one: it spends exactly the
/// planned inputs, in their order, and pays exactly the planned outputs, script and amount at each
/// place; when the txid is known, it is that txid.
fn confirmed_planned_transaction<'a>(
    inputs: &[String],
    planned: &[Value],
    known_txid: Option<&str>,
    confirmed: &'a [ConfirmedTransaction],
) -> Option<&'a ConfirmedTransaction> {
    if inputs.is_empty() {
        return None;
    }
    confirmed.iter().find(|candidate| {
        let spent: Vec<String> =
            candidate.transaction.input.iter().map(|input| input.previous_output.to_string()).collect();
        if spent != inputs {
            return false;
        }
        if let Some(txid) = known_txid {
            if candidate.transaction.compute_txid().to_string() != txid {
                return false;
            }
        }
        pays_every_planned_output(&candidate.transaction, planned)
    })
}

/// Whether `transaction` pays exactly the planned outputs: as many, each with its script and amount
/// at its place.
fn pays_every_planned_output(transaction: &Transaction, planned: &[Value]) -> bool {
    if transaction.output.len() != planned.len() {
        return false;
    }
    transaction.output.iter().zip(planned).all(|(output, planned_output)| {
        let script_hex = output.script_pubkey.to_hex_string();
        let same_script = planned_output["script_pubkey"].as_str() == Some(script_hex.as_str());
        let same_amount = planned_output["value_sats"].as_u64() == Some(output.value.to_sat());
        same_script && same_amount
    })
}

/// The confirmations of a transaction confirmed at `height`, at the tip of the report after.
fn confirmations_at(height: u64, tip_after: u64) -> u64 {
    if height == 0 || height > tip_after {
        return 0;
    }
    tip_after - height + 1
}

/// The check that a planned output arrived, for one whose transaction is confirmed in the facts after
/// while the output is no longer at the tip read: it arrived at that block and was spent since.
fn spent_since_check(
    outpoint: &str,
    planned_output: &Value,
    confirmed_planned: &ConfirmedTransaction,
    tip_after: u64,
    options: &CheckOptions,
    reference: TransactionRef,
) -> (AfterCheck, Arrival) {
    let want_value = planned_output["value_sats"].as_u64().unwrap_or(0);
    let confirmed = confirmations_at(confirmed_planned.height, tip_after);
    let min_confirmations = options.min_confirmations;
    let block = confirmed_planned.height;
    let check = AfterCheck {
        name: ARRIVED,
        kind: CheckKind::Arrived,
        ok: confirmed >= min_confirmations,
        detail: format!(
            "{outpoint}: {want_value} sats, arrived at block {block}, {confirmed} confirmation(s), \
             {min_confirmations} asked; spent since, so no longer at the tip read"
        ),
        transaction: Some(reference),
        outpoint: Some(outpoint.to_string()),
    };
    (check, Arrival { outpoint: outpoint.to_string(), confirmations: confirmed })
}

/// Where the txid of a planned transaction comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxidSource {
    /// The plan fixed it before signing.
    Plan,
    /// The finalized transaction given fixed it.
    Finalized,
    /// A confirmed transaction of the facts after that spends its inputs and pays its outputs.
    Confirmed,
}

/// Where the planned outputs of a transaction stand after, each with the output found there: at
/// `<txid>:<vout>` when the txid is known; else, for a transaction with a legacy input given without
/// its finalized transaction, the one transaction after that pays every planned output, with its
/// script and amount, at its planned place (BMK-BCAST-03): outputs spread over several transactions,
/// or at other places, never arrive.
fn locate<'a>(
    known: Option<&(String, TxidSource)>,
    planned: &[Value],
    outputs_after: &BTreeMap<String, &'a Value>,
) -> Vec<(String, Option<&'a Value>)> {
    if let Some((txid, source)) = known {
        return (0..planned.len())
            .map(|vout| {
                let outpoint = format!("{txid}:{vout}");
                let found = outputs_after.get(&outpoint).copied();
                let shown = match source {
                    TxidSource::Plan => outpoint,
                    TxidSource::Finalized => format!("{outpoint} (the txid of the finalized transaction given)"),
                    TxidSource::Confirmed => {
                        format!("{outpoint} (the txid of the transaction confirmed in the facts after)")
                    }
                };
                (shown, found)
            })
            .collect();
    }
    let pays = |planned_output: &Value, output: &Value| {
        output["script_pubkey"] == planned_output["script_pubkey"]
            && output["value_sats"] == planned_output["value_sats"]
    };
    // The txids after that pay every planned output at its place.
    let mut paying_every_output: Option<BTreeSet<&str>> = None;
    for (vout, planned_output) in planned.iter().enumerate() {
        let paying_this_output: BTreeSet<&str> = outputs_after
            .iter()
            .filter(|(outpoint, output)| {
                let at_its_place = outpoint.rsplit_once(':').is_some_and(|(_, place)| place == vout.to_string());
                at_its_place && pays(planned_output, output)
            })
            .filter_map(|(outpoint, _)| outpoint.rsplit_once(':').map(|(txid, _)| txid))
            .collect();
        paying_every_output = Some(match paying_every_output {
            None => paying_this_output,
            Some(earlier) => earlier.intersection(&paying_this_output).copied().collect(),
        });
    }
    let paying: Vec<&str> = paying_every_output.unwrap_or_default().into_iter().collect();
    (0..planned.len())
        .map(|vout| match paying.as_slice() {
            [txid] => {
                let outpoint = format!("{txid}:{vout}");
                let found = outputs_after.get(&outpoint).copied();
                (format!("{outpoint} (found by script and amount at its place: no txid before signing)"), found)
            }
            [] => (
                format!(
                    "output {vout} (no txid before signing; no one transaction pays every planned output, by script \
                     and amount, at its place)"
                ),
                None,
            ),
            _ => {
                (format!("output {vout} (no txid before signing; several transactions pay every planned output)"), None)
            }
        })
        .collect()
}

/// The confirmations of `output` at the tip `tip_after`: none while unconfirmed or past the tip read.
fn confirmations(output: Option<&Value>, tip_after: u64) -> u64 {
    let height = output.and_then(|found| found["height"].as_u64()).unwrap_or(0);
    confirmations_at(height, tip_after)
}

/// Each planned transaction of `plan` (`migration-plan/1`), version `version` of a migration,
/// against the report `after`: the outputs it spends are gone, and the outputs it pays arrived, with
/// their script and amount, at least `options.min_confirmations` deep. A transaction whose spent
/// outputs are all gone while none of its own is at the tip read will not arrive (another
/// transaction spent them, such as a replacement): its outputs say so, and name a transaction that
/// pays the same address in their place, if the report shows one, instead of counting confirmations
/// as for a transaction that waits for a block.
#[must_use]
pub fn transactions_after(
    plan: &Value,
    version: usize,
    after: &Value,
    options: &CheckOptions,
) -> Vec<TransactionAfter> {
    // A report without its tip shows no confirmation.
    let tip_after = tip(after).unwrap_or(0);
    let outputs_after = outputs(after);
    let mut found_transactions = Vec::new();
    for (index, transaction) in list(&plan["transactions"]).iter().enumerate() {
        let reference = TransactionRef { version, index };
        let inputs: Vec<String> = list(&transaction["inputs"]).iter().map(input_outpoint).collect();
        let gone: Vec<AfterCheck> =
            inputs.iter().map(|outpoint| gone_check(outpoint, reference, &outputs_after)).collect();
        let planned = list(&transaction["outputs"]);
        let known_before = known_txid(transaction, &inputs, options.finalized);
        let known_before_txid = known_before.as_ref().map(|(txid, _)| txid.as_str());
        let confirmed_planned = confirmed_planned_transaction(&inputs, &planned, known_before_txid, options.confirmed);
        let known = known_before.or_else(|| {
            confirmed_planned.map(|found| (found.transaction.compute_txid().to_string(), TxidSource::Confirmed))
        });
        let located = locate(known.as_ref(), &planned, &outputs_after);
        let none_at_the_tip = located.iter().all(|(_, found)| found.is_none());
        let spent_elsewhere =
            !inputs.is_empty() && gone.iter().all(|check| check.ok) && none_at_the_tip && confirmed_planned.is_none();
        let paid_in_place = planned.iter().any(|planned_output| {
            planned_output["script_pubkey"].is_string()
                && outputs_after.values().any(|output| output["script_pubkey"] == planned_output["script_pubkey"])
        });
        let mut arrived = Vec::new();
        let mut arrivals = Vec::new();
        for (vout, ((outpoint, found), planned_output)) in located.iter().zip(&planned).enumerate() {
            if let (None, Some(confirmed_transaction)) = (found, confirmed_planned) {
                let spent_outpoint = format!("{}:{vout}", confirmed_transaction.transaction.compute_txid());
                let (check, arrival) = spent_since_check(
                    &spent_outpoint,
                    planned_output,
                    confirmed_transaction,
                    tip_after,
                    options,
                    reference,
                );
                arrived.push(check);
                arrivals.push(Some(arrival));
                continue;
            }
            let want_value = planned_output["value_sats"].as_u64().unwrap_or(0);
            let confirmed = confirmations(*found, tip_after);
            let min_confirmations = options.min_confirmations;
            let detail = if spent_elsewhere {
                will_not_arrive(outpoint, want_value, planned_output, &outputs_after)
            } else {
                format!("{outpoint}: {want_value} sats, {confirmed} confirmation(s), {min_confirmations} asked")
            };
            let script_ok =
                found.and_then(|output| output["script_pubkey"].as_str()) == planned_output["script_pubkey"].as_str();
            let value_ok = found.and_then(|output| output["value_sats"].as_u64()) == Some(want_value);
            let found_outpoint = found.and_then(|output| output["outpoint"].as_str()).map(str::to_string);
            arrived.push(AfterCheck {
                name: ARRIVED,
                kind: CheckKind::Arrived,
                ok: script_ok && value_ok && confirmed >= min_confirmations,
                detail,
                transaction: Some(reference),
                outpoint: found_outpoint.clone(),
            });
            arrivals.push(found_outpoint.map(|outpoint| Arrival { outpoint, confirmations: confirmed }));
        }
        let found_at_the_tip = planned.iter().all(|planned_output| {
            outputs_after.values().any(|output| {
                output["script_pubkey"] == planned_output["script_pubkey"]
                    && output["value_sats"] == planned_output["value_sats"]
            })
        });
        let found = found_at_the_tip || confirmed_planned.is_some();
        let txid = known.map(|(txid, _)| txid);
        let outputs = located
            .into_iter()
            .zip(&planned)
            .map(|((outpoint, _), planned_output)| (outpoint, planned_output["value_sats"].as_u64().unwrap_or(0)))
            .collect();
        found_transactions.push(TransactionAfter {
            reference,
            txid,
            inputs,
            gone,
            arrived,
            outputs,
            arrivals,
            found,
            spent_elsewhere,
            paid_in_place,
        });
    }
    found_transactions
}

/// What a planned output of a transaction spent elsewhere says: it will not arrive, and which
/// transaction pays its address in its place, if the report shows one.
fn will_not_arrive(
    outpoint: &str,
    want_value: u64,
    planned: &Value,
    outputs_after: &BTreeMap<String, &Value>,
) -> String {
    let instead = outputs_after.iter().find(|(other, output)| {
        other.as_str() != outpoint
            && planned["script_pubkey"].is_string()
            && output["script_pubkey"] == planned["script_pubkey"]
    });
    match instead {
        Some((other, _)) => format!(
            "{outpoint}: {want_value} sats, will not arrive: the outputs its transaction spends are gone, and {} pays \
             this address in its place",
            other.split(':').next().unwrap_or_default()
        ),
        None => format!(
            "{outpoint}: {want_value} sats, will not arrive: the outputs its transaction spends are gone, and it is \
             not at the tip read"
        ),
    }
}

/// The name of the check that an output a planned transaction spends is gone.
pub const GONE: &str = "a spent output is gone";
/// The name of the check that a planned output arrived.
pub const ARRIVED: &str = "a planned output arrived, script and amount, confirmed enough";
/// The name of the line that says a planned output will not arrive because another version of its
/// transaction arrived in its place, its inputs spent by that one.
pub const REPLACED: &str = "a planned output was replaced";
/// The name of the check that the second report was read later than the first, the first of every
/// check after.
pub const LATER_TIP: &str = "the second report was read at a later tip";

/// The check that `after` was read at a later tip than `before`; it fails when either does not say
/// its tip.
fn later_tip_check(before: &Value, after: &Value) -> AfterCheck {
    let written = |height: Option<u64>| height.map_or_else(|| "no tip".to_string(), |known| known.to_string());
    let (tip_before, tip_after) = (tip(before), tip(after));
    let ok = matches!((tip_before, tip_after), (Some(earlier), Some(later)) if later > earlier);
    AfterCheck {
        name: LATER_TIP,
        kind: CheckKind::LaterTip,
        ok,
        detail: format!("{} then {}", written(tip_before), written(tip_after)),
        transaction: None,
        outpoint: None,
    }
}

/// The check of one output the plan kept: it did not move and kept its level, but for one on an
/// address the plan spends from, whose key the plan's transaction showed.
fn kept_check(
    outpoint: &str,
    outputs_before: &BTreeMap<String, &Value>,
    outputs_after: &BTreeMap<String, &Value>,
    spent_scripts: &BTreeSet<String>,
) -> AfterCheck {
    let level_before = outputs_before.get(outpoint).and_then(|output| output["level"].as_str());
    let level_after = outputs_after.get(outpoint).and_then(|output| output["level"].as_str());
    // Kept on an address the plan spends from: the plan's own transaction shows its key.
    let shown_by_the_plan = level_after == Some("EXPOSED_AT_REST")
        && outputs_before
            .get(outpoint)
            .and_then(|output| output["script_pubkey"].as_str())
            .is_some_and(|script| spent_scripts.contains(script));
    let named_outpoint = Some(outpoint.to_string());
    match (level_before, level_after) {
        (Some(before), Some(after)) if after != before && shown_by_the_plan => AfterCheck {
            name: "a kept output did not move, and the plan's transaction showed its address's key",
            kind: CheckKind::KeptShownByThePlan,
            ok: true,
            detail: format!(
                "{outpoint}: {before} before, {after} after, as the plan said: its transaction spends from the same \
                 address"
            ),
            transaction: None,
            outpoint: named_outpoint,
        },
        _ => AfterCheck {
            name: "a kept output did not move and kept its level",
            kind: CheckKind::Kept,
            ok: level_before.is_some() && level_before == level_after,
            detail: match (level_before, level_after) {
                (Some(before), Some(after)) if after == before => format!("{outpoint}: {after}"),
                (Some(before), Some(after)) => format!("{outpoint}: {before} before, {after} after"),
                (Some(before), None) => format!("{outpoint}: {before} before, gone after"),
                (None, _) => format!("{outpoint}: not in the report before"),
            },
            transaction: None,
            outpoint: named_outpoint,
        },
    }
}

/// Verifies the migration of a plan given as the JSON [`Plan::to_value`] writes (`migration-plan/1`).
#[must_use]
pub fn verify_value(plan: &Value, before: &Value, after: &Value, min_confirmations: u64) -> After {
    verify_versions(plan, &[], before, after, &CheckOptions::confirmations(min_confirmations))
}

/// Sets of elements, joined two by two: the transactions of a migration that spend an output in
/// common, one transaction made again.
struct DisjointSets {
    /// Each element's parent: itself for the representative of its set.
    parent: Vec<usize>,
}

impl DisjointSets {
    /// `size` elements, each in a set of its own.
    fn new(size: usize) -> Self {
        Self { parent: (0..size).collect() }
    }

    /// The representative of `element`'s set; every element on the way is pointed straight at it,
    /// so that the next search is short.
    fn representative(&mut self, element: usize) -> usize {
        let mut representative = element;
        while self.parent[representative] != representative {
            representative = self.parent[representative];
        }
        let mut current = element;
        while self.parent[current] != representative {
            let next = self.parent[current];
            self.parent[current] = representative;
            current = next;
        }
        representative
    }

    /// Joins the sets of `first` and `second`.
    fn join(&mut self, first: usize, second: usize) {
        let first_representative = self.representative(first);
        let second_representative = self.representative(second);
        self.parent[first_representative] = second_representative;
    }
}

/// The transactions that spend an output in common, one transaction made again: each family's
/// places in `transactions`, in order, the families in the order of their first member.
fn families_of(transactions: &[TransactionAfter]) -> Vec<Vec<usize>> {
    let mut sets = DisjointSets::new(transactions.len());
    let mut first_spender: BTreeMap<&str, usize> = BTreeMap::new();
    for (position, transaction) in transactions.iter().enumerate() {
        for input in transaction.inputs.iter().filter(|input| !input.is_empty()) {
            match first_spender.get(input.as_str()) {
                Some(&other) => sets.join(position, other),
                None => {
                    first_spender.insert(input.as_str(), position);
                }
            }
        }
    }
    let mut families: Vec<(usize, Vec<usize>)> = Vec::new();
    for position in 0..transactions.len() {
        let representative = sets.representative(position);
        match families.iter_mut().find(|(family, _)| *family == representative) {
            Some((_, members)) => members.push(position),
            None => families.push((representative, vec![position])),
        }
    }
    families.into_iter().map(|(_, members)| members).collect()
}

/// Whether every output of `transaction` arrived, confirmed enough.
fn all_arrived(transaction: &TransactionAfter) -> bool {
    transaction.arrived.iter().all(|check| check.ok)
}

/// The version of a family that counts: the one that arrived, confirmed enough; else one whose
/// outputs are on the chain; else the newest.
fn counted_member(members: &[usize], transactions: &[TransactionAfter]) -> usize {
    members
        .iter()
        .copied()
        .find(|&member| all_arrived(&transactions[member]))
        .or_else(|| members.iter().copied().find(|&member| transactions[member].found))
        .unwrap_or(members[0])
}

/// The checks of one family of versions of a transaction: the outputs the counted version spends,
/// and those another version spends that the newest version does not keep (an output the newest
/// keeps is no longer due to leave once a version arrived: BMK-BCAST-04), each once; then the
/// outputs of the counted version; then the versions it replaced.
fn family_checks(
    members: &[usize],
    counted: usize,
    transactions: &[TransactionAfter],
    kept_by_newest: &BTreeSet<String>,
) -> Vec<AfterCheck> {
    let counted_inputs: BTreeSet<&str> = transactions[counted].inputs.iter().map(String::as_str).collect();
    let mut gone: Vec<&AfterCheck> = Vec::new();
    for check in members.iter().flat_map(|&member| &transactions[member].gone) {
        let spent_by_the_counted = check.outpoint.as_deref().is_some_and(|outpoint| counted_inputs.contains(outpoint));
        let kept_now = check.outpoint.as_ref().is_some_and(|outpoint| kept_by_newest.contains(outpoint));
        let due_to_leave = spent_by_the_counted || !kept_now;
        // Two versions spend the same output: it is said once. An input named without its outpoint
        // is said each time, as one that nothing shows gone.
        let listed = check.outpoint.is_some() && gone.iter().any(|listed| listed.outpoint == check.outpoint);
        if due_to_leave && !listed {
            gone.push(check);
        }
    }
    let mut checks: Vec<AfterCheck> = gone.into_iter().cloned().collect();
    checks.extend(transactions[counted].arrived.iter().cloned());
    if all_arrived(&transactions[counted]) {
        checks.extend(replaced_checks(members, counted, transactions));
    }
    checks
}

/// One line per output of each version of the family that did not arrive, replaced by the version
/// `counted`, which did.
fn replaced_checks(members: &[usize], counted: usize, transactions: &[TransactionAfter]) -> Vec<AfterCheck> {
    let replacement = &transactions[counted];
    // A version without a txid known (a legacy input given without its finalized transaction) is
    // named by the txid its outputs were found at.
    let found_txid = replacement
        .arrivals
        .iter()
        .flatten()
        .find_map(|arrival| arrival.outpoint.rsplit_once(':').map(|(txid, _)| txid.to_string()));
    let by = replacement.txid.clone().or(found_txid).unwrap_or_default();
    let mut checks = Vec::new();
    for &member in members.iter().filter(|&&member| member != counted && !all_arrived(&transactions[member])) {
        let replaced = &transactions[member];
        for (outpoint, value_sats) in &replaced.outputs {
            checks.push(AfterCheck {
                name: REPLACED,
                kind: CheckKind::Replaced,
                ok: true,
                detail: format!(
                    "{outpoint}: {value_sats} sats, will not arrive: its inputs were spent by {by}, which replaced it"
                ),
                transaction: Some(replaced.reference),
                outpoint: None,
            });
        }
    }
    checks
}

/// The outputs found on a script any version migrated, other than the inputs of every version (still
/// there while a transaction waits, which "a spent output is gone" says) and the outputs the newest
/// keeps, once each, in the order of the report after.
fn deposits_of_versions(versions: &[&Value], kept: &BTreeSet<String>, after: &BTreeMap<String, &Value>) -> Vec<String> {
    let mut migrated = BTreeSet::new();
    let mut planned_inputs = BTreeSet::new();
    for version in versions {
        for transaction in list(&version["transactions"]) {
            planned_inputs.extend(list(&transaction["inputs"]).iter().map(input_outpoint));
            let planned_outputs = list(&transaction["outputs"]);
            let from_scripts = planned_outputs.iter().filter_map(|output| output["from_script"].as_str());
            migrated.extend(from_scripts.map(str::to_string));
        }
    }
    after
        .iter()
        .filter(|(outpoint, output)| {
            !planned_inputs.contains(*outpoint)
                && !kept.contains(*outpoint)
                && output["script_pubkey"].as_str().is_some_and(|script| migrated.contains(script))
        })
        .map(|(outpoint, _)| outpoint.clone())
        .collect()
}

/// What the check holds only as far as its report knows: a report after read from a server's
/// partial history sees a deposit, and an output gone, only as far as that server does
/// (BMK-BCAST-14).
fn partial_history_notes(after: &Value) -> Vec<String> {
    let facts = &after["facts"];
    if facts["history"].as_str() == Some("complete") {
        return Vec::new();
    }
    let server = facts["provenance"]["server"].as_str().unwrap_or("the source of its facts");
    vec![format!(
        "the report after reads a partial history, from {server}: no deposit, and each output gone, hold only as far \
         as it knows; a server can leave a transaction out"
    )]
}

/// The check after a migration whose plan may have been made again once a transaction was sent (a
/// fee bump, or the rest of a plan): `newest` is the newest version, made from `before`; `earlier`,
/// the versions it followed, newest first. Without them it is the check of one plan.
///
/// The transactions of every version that spend an output in common are one transaction made again:
/// whichever of them arrived counts for it ([`Family`]). The migration is complete when each
/// transaction arrived, in one of its versions, with the asked confirmations; when every output the
/// counted version spends is gone, and every output another version spends that the newest does not
/// keep; when the outputs the newest version keeps did not move; when nothing was paid to an address
/// a version migrated; and when no planned input left by a transaction no version made. A version
/// replaced by one that arrived is said so, output by output, with the transaction that spent its
/// inputs. The levels are those of `before` and `after`.
#[must_use]
pub fn verify_versions(
    newest: &Value,
    earlier: &[&Value],
    before: &Value,
    after: &Value,
    options: &CheckOptions,
) -> After {
    let versions: Vec<&Value> = std::iter::once(newest).chain(earlier.iter().copied()).collect();
    let outputs_before = outputs(before);
    let outputs_after = outputs(after);
    // Every transaction of every version, newest version first, each in its plan's order.
    let transactions: Vec<TransactionAfter> = versions
        .iter()
        .enumerate()
        .flat_map(|(version, plan)| transactions_after(plan, version, after, options))
        .collect();
    let kept_by_newest: BTreeSet<String> = list(&newest["kept"]).iter().map(input_outpoint).collect();

    let mut checks = vec![later_tip_check(before, after)];
    let mut families = Vec::new();
    let mut spent_elsewhere = Vec::new();
    // The outputs the counted version of each transaction spends: checked gone, never kept, even
    // when the newest version keeps one an earlier version that arrived spent (BMK-BCAST-04).
    let mut spent_by_counted: BTreeSet<String> = BTreeSet::new();
    for members in families_of(&transactions) {
        let counted = counted_member(&members, &transactions);
        spent_by_counted.extend(transactions[counted].inputs.iter().cloned());
        checks.extend(family_checks(&members, counted, &transactions, &kept_by_newest));
        let none_arrived = members.iter().all(|&member| !all_arrived(&transactions[member]));
        let all_spent_elsewhere =
            members.iter().all(|&member| transactions[member].spent_elsewhere && !transactions[member].paid_in_place);
        if none_arrived && all_spent_elsewhere {
            let first = &transactions[members[0]];
            spent_elsewhere.push(SpentElsewhere { transaction: first.reference, inputs: first.inputs.clone() });
        }
        families.push(Family {
            members: members.iter().map(|&member| transactions[member].reference).collect(),
            counted: transactions[counted].reference,
            arrived: all_arrived(&transactions[counted]),
            found: transactions[counted].found,
            arrivals: transactions[counted].arrivals.clone(),
        });
    }

    // The scripts the newest version's transactions spend from: once one confirms, the key of each
    // is on the chain.
    let spent_scripts: BTreeSet<String> = list(&newest["transactions"])
        .iter()
        .flat_map(|transaction| list(&transaction["inputs"]))
        .filter_map(|input| input["script_pubkey"].as_str().map(str::to_string))
        .collect();
    for kept_output in list(&newest["kept"]) {
        let outpoint = input_outpoint(&kept_output);
        if spent_by_counted.contains(&outpoint) {
            continue;
        }
        checks.push(kept_check(&outpoint, &outputs_before, &outputs_after, &spent_scripts));
    }

    let levels = LEVELS
        .iter()
        .map(|level| LevelChange {
            level: (*level).to_string(),
            before: totals(before, level),
            after: totals(after, level),
        })
        .collect();
    After {
        checks,
        levels,
        deposits_on_migrated_scripts: deposits_of_versions(&versions, &kept_by_newest, &outputs_after),
        spent_elsewhere,
        families,
        notes: partial_history_notes(after),
    }
}
