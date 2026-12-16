//! After the migration, from two exposure reports of the same
//! wallet, read before the plan and after its transactions confirmed (`exposure-report/1`, as
//! `bmk scan` writes them):
//!
//! * **the outputs**: every planned output is there, with its script and amount, with at least the asked
//!   confirmations; every spent output is gone; the kept outputs did not move and kept their level,
//!   but for one the plan itself exposes: an output kept on an address the plan's transaction spends
//!   from (a small one, which may carry an inscription) is at `EXPOSED_AT_REST` once that transaction
//!   shows the address's key, as the plan said before signing. A planned transaction whose spent
//!   outputs are all gone while none of its own is at the tip read will not arrive (another
//!   transaction spent them): its outputs say so ([`transactions_after`]). The check of a migration
//!   whose plan was made again, across its versions, is `bmk_ops::migrate::after_versions`;
//! * **the levels**: the totals per level, before and after;
//! * **the deposits**: any output found on a migrated script, other than the plan's own inputs and the
//!   outputs it kept there, is an alert: a deposit to an address the plan left, which is exposed.
//!   Running the check again later watches those scripts. A planned input still there means its
//!   transaction has not confirmed (the check "a spent output is gone" fails), not that coins were
//!   paid to it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::Plan;

/// One check of the verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AfterCheck {
    /// What was checked.
    pub name: &'static str,
    /// Whether it held.
    pub ok: bool,
    /// For which output, and with what value.
    pub detail: String,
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

/// The verification.
#[derive(Clone, Debug)]
pub struct After {
    /// Every check, in order.
    pub checks: Vec<AfterCheck>,
    /// The totals per level.
    pub levels: Vec<LevelChange>,
    /// Outputs found on a migrated script (`<txid>:<vout>`), the plan's own inputs aside.
    pub deposits_on_migrated_scripts: Vec<String>,
}

impl After {
    /// Whether every check held and no deposit reached a migrated script.
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|check| check.ok) && self.deposits_on_migrated_scripts.is_empty()
    }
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

/// Verifies the migration of `plan` from the reports `before` and `after`.
pub fn verify(plan: &Plan, before: &Value, after: &Value, min_confirmations: u64) -> After {
    verify_value(&plan.to_value(), before, after, min_confirmations)
}

/// One planned transaction as the check after finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionAfter {
    /// The txid the plan fixed before signing; none for a transaction with a legacy input.
    pub txid: Option<String>,
    /// The outputs it spends (`<txid>:<vout>`), in its order; empty for an input the plan names
    /// without its outpoint.
    pub inputs: Vec<String>,
    /// "a spent output is gone", one for each output it spends, in its order.
    pub gone: Vec<AfterCheck>,
    /// "a planned output arrived, script and amount, confirmed enough", one for each output it pays.
    pub arrived: Vec<AfterCheck>,
    /// Each output it pays: its outpoint (its place, when no txid was fixed) and its amount.
    pub outputs: Vec<(String, u64)>,
    /// Whether every output it pays is among the outputs after, by script and amount, confirmed or not.
    pub found: bool,
}

/// The check that the output a planned transaction spends at `outpoint` is gone after. An input the
/// plan names without its outpoint fails: nothing shows it gone.
fn gone_check(outpoint: &str, outputs_after: &BTreeMap<String, &Value>) -> AfterCheck {
    if outpoint.is_empty() {
        return AfterCheck {
            name: GONE,
            ok: false,
            detail: "an input the plan names without its outpoint".to_string(),
        };
    }
    AfterCheck { name: GONE, ok: !outputs_after.contains_key(outpoint), detail: outpoint.to_string() }
}

/// Where planned output `vout` stands after, and the output found there: at `<txid>:<vout>` when the
/// plan fixed the txid; else the one output after with its script and amount, if exactly one has.
fn locate<'a>(
    txid: Option<&str>,
    vout: usize,
    planned: &Value,
    want_value: u64,
    outputs_after: &BTreeMap<String, &'a Value>,
) -> (String, Option<&'a Value>) {
    if let Some(known_txid) = txid {
        let outpoint = format!("{known_txid}:{vout}");
        let found = outputs_after.get(&outpoint).copied();
        return (outpoint, found);
    }
    let same: Vec<(&String, &&Value)> = outputs_after
        .iter()
        .filter(|(_, output)| {
            output["script_pubkey"] == planned["script_pubkey"] && output["value_sats"].as_u64() == Some(want_value)
        })
        .collect();
    match same.as_slice() {
        [(outpoint, output)] => {
            (format!("{outpoint} (found by script and amount: no txid before signing)"), Some(**output))
        }
        [] => (format!("output {vout} (no txid before signing; none found by script and amount)"), None),
        _ => (format!("output {vout} (no txid before signing; several found by script and amount)"), None),
    }
}

/// The confirmations of `output` at the tip `tip_after`: none while unconfirmed or past the tip read.
fn confirmations(output: Option<&Value>, tip_after: u64) -> u64 {
    let height = output.and_then(|found| found["height"].as_u64()).unwrap_or(0);
    if height == 0 || height > tip_after {
        return 0;
    }
    tip_after - height + 1
}

/// Each planned transaction of `plan` (`migration-plan/1`) against the report `after`: the outputs it
/// spends are gone, and the outputs it pays arrived, with their script and amount, at least
/// `min_confirmations` deep. A transaction whose spent outputs are all gone while none of its own
/// is at the tip read will not arrive (another transaction spent them, such as a replacement): its
/// outputs say so, and name a transaction that pays the same address in their place, if the report
/// shows one, instead of counting confirmations as for a transaction that waits for a block.
pub fn transactions_after(plan: &Value, after: &Value, min_confirmations: u64) -> Vec<TransactionAfter> {
    // A report without its tip shows no confirmation.
    let tip_after = tip(after).unwrap_or(0);
    let outputs_after = outputs(after);
    let mut found_transactions = Vec::new();
    for transaction in list(&plan["transactions"]) {
        // The txid the plan fixed before signing; without one (a legacy input, whose scriptSig
        // holds its signature), a planned output is found by its script, fresh when planned, and
        // its exact amount.
        let txid = transaction["txid"].as_str().map(str::to_string);
        let inputs: Vec<String> = list(&transaction["inputs"]).iter().map(input_outpoint).collect();
        let gone: Vec<AfterCheck> = inputs.iter().map(|outpoint| gone_check(outpoint, &outputs_after)).collect();
        let planned = list(&transaction["outputs"]);
        let mut seen = Vec::new();
        for (vout, planned_output) in planned.iter().enumerate() {
            let want_value = planned_output["value_sats"].as_u64().unwrap_or(0);
            let (outpoint, found) = locate(txid.as_deref(), vout, planned_output, want_value, &outputs_after);
            seen.push((outpoint, found, want_value));
        }
        // Spent elsewhere: every output it spends is gone, and none of its own is at the tip read.
        let spent_elsewhere =
            !inputs.is_empty() && gone.iter().all(|check| check.ok) && seen.iter().all(|(_, found, _)| found.is_none());
        let mut arrived = Vec::new();
        for ((outpoint, found, want_value), planned_output) in seen.iter().zip(&planned) {
            let confirmed = confirmations(*found, tip_after);
            let detail = if spent_elsewhere {
                will_not_arrive(outpoint, *want_value, planned_output, &outputs_after)
            } else {
                format!("{outpoint}: {want_value} sats, {confirmed} confirmation(s), {min_confirmations} asked")
            };
            let script_ok =
                found.and_then(|output| output["script_pubkey"].as_str()) == planned_output["script_pubkey"].as_str();
            let value_ok = found.and_then(|output| output["value_sats"].as_u64()) == Some(*want_value);
            arrived.push(AfterCheck {
                name: ARRIVED,
                ok: script_ok && value_ok && confirmed >= min_confirmations,
                detail,
            });
        }
        let found = planned.iter().all(|planned_output| {
            outputs_after.values().any(|output| {
                output["script_pubkey"] == planned_output["script_pubkey"]
                    && output["value_sats"] == planned_output["value_sats"]
            })
        });
        let outputs = seen.into_iter().map(|(outpoint, _, value)| (outpoint, value)).collect();
        found_transactions.push(TransactionAfter { txid, inputs, gone, arrived, outputs, found });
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

/// The name of the check that the second report was read later than the first.
const LATER_TIP: &str = "the second report was read at a later tip";

/// The check that `after` was read at a later tip than `before`; it fails when either does not say
/// its tip.
fn later_tip_check(before: &Value, after: &Value) -> AfterCheck {
    let written = |height: Option<u64>| height.map_or_else(|| "no tip".to_string(), |known| known.to_string());
    let (tip_before, tip_after) = (tip(before), tip(after));
    let ok = matches!((tip_before, tip_after), (Some(earlier), Some(later)) if later > earlier);
    AfterCheck { name: LATER_TIP, ok, detail: format!("{} then {}", written(tip_before), written(tip_after)) }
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
    match (level_before, level_after) {
        (Some(before), Some(after)) if after != before && shown_by_the_plan => AfterCheck {
            name: "a kept output did not move, and the plan's transaction showed its address's key",
            ok: true,
            detail: format!(
                "{outpoint}: {before} before, {after} after, as the plan said: its transaction spends from the same \
                 address"
            ),
        },
        _ => AfterCheck {
            name: "a kept output did not move and kept its level",
            ok: level_before.is_some() && level_before == level_after,
            detail: match (level_before, level_after) {
                (Some(before), Some(after)) if after == before => format!("{outpoint}: {after}"),
                (Some(before), Some(after)) => format!("{outpoint}: {before} before, {after} after"),
                (Some(before), None) => format!("{outpoint}: {before} before, gone after"),
                (None, _) => format!("{outpoint}: not in the report before"),
            },
        },
    }
}

/// Verifies the migration of a plan given as the JSON [`Plan::to_value`] writes (`migration-plan/1`).
pub fn verify_value(plan: &Value, before: &Value, after: &Value, min_confirmations: u64) -> After {
    let mut checks = vec![later_tip_check(before, after)];
    let outputs_before = outputs(before);
    let outputs_after = outputs(after);

    let mut migrated = BTreeSet::new();
    // The plan's own inputs: still there while its transaction waits for a block, which the check
    // "a spent output is gone" says; never a deposit.
    let mut planned_inputs = BTreeSet::new();
    // The scripts the plan's transactions spend from: once one confirms, the key of each is on the chain.
    let mut spent_scripts = BTreeSet::new();
    let transactions = list(&plan["transactions"]);
    for (transaction, found) in transactions.iter().zip(transactions_after(plan, after, min_confirmations)) {
        checks.extend(found.gone);
        checks.extend(found.arrived);
        for input in list(&transaction["inputs"]) {
            planned_inputs.insert(input_outpoint(&input));
            if let Some(script) = input["script_pubkey"].as_str() {
                spent_scripts.insert(script.to_string());
            }
        }
        for output in list(&transaction["outputs"]) {
            if let Some(from) = output["from_script"].as_str() {
                migrated.insert(from.to_string());
            }
        }
    }
    let mut kept = BTreeSet::new();
    for kept_output in list(&plan["kept"]) {
        let outpoint = input_outpoint(&kept_output);
        checks.push(kept_check(&outpoint, &outputs_before, &outputs_after, &spent_scripts));
        kept.insert(outpoint);
    }

    let deposits_on_migrated_scripts = outputs_after
        .iter()
        .filter(|(outpoint, output)| {
            !planned_inputs.contains(*outpoint)
                && !kept.contains(*outpoint)
                && output["script_pubkey"].as_str().is_some_and(|script| migrated.contains(script))
        })
        .map(|(outpoint, _)| outpoint.clone())
        .collect();
    let levels = LEVELS
        .iter()
        .map(|level| LevelChange {
            level: (*level).to_string(),
            before: totals(before, level),
            after: totals(after, level),
        })
        .collect();
    After { checks, levels, deposits_on_migrated_scripts }
}
