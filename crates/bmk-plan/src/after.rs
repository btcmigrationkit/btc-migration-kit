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
        self.checks.iter().all(|c| c.ok) && self.deposits_on_migrated_scripts.is_empty()
    }
}

const LEVELS: [&str; 4] = ["EXPOSED_AT_REST", "UNDETERMINED", "EXPOSED_ON_SPEND", "NOT_EXPOSED"];

fn tip(report: &Value) -> u64 {
    report["facts"]["tip"]["height"].as_u64().unwrap_or(0)
}

fn outputs(report: &Value) -> BTreeMap<String, &Value> {
    report["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| Some((o["outpoint"].as_str()?.to_string(), o)))
        .collect()
}

fn totals(report: &Value, level: &str) -> (u64, u64) {
    let t = &report["summary"]["by_level"][level];
    (t["outputs"].as_u64().unwrap_or(0), t["value_sats"].as_u64().unwrap_or(0))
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
    /// The outputs it spends (`<txid>:<vout>`), in its order.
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

/// Each planned transaction of `plan` (`migration-plan/1`) against the report `after`: the outputs it
/// spends are gone, and the outputs it pays arrived, with their script and amount, at least
/// `min_confirmations` deep. A transaction whose spent outputs are all gone while none of its own
/// is at the tip read will not arrive (another transaction spent them, such as a replacement): its
/// outputs say so, and name a transaction that pays the same address in their place, if the report
/// shows one, instead of counting confirmations as for a transaction that waits for a block.
pub fn transactions_after(plan: &Value, after: &Value, min_confirmations: u64) -> Vec<TransactionAfter> {
    let tip_after = tip(after);
    let outs_after = outputs(after);
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for t in list(&plan["transactions"]) {
        // The txid the plan fixed before signing; without one (a legacy input, whose scriptSig
        // holds its signature), a planned output is found by its script, fresh when planned, and
        // its exact amount.
        let txid = t["txid"].as_str().map(str::to_string);
        let inputs: Vec<String> =
            list(&t["inputs"]).iter().map(|i| i["outpoint"].as_str().unwrap_or_default().to_string()).collect();
        let gone: Vec<AfterCheck> = inputs
            .iter()
            .map(|op| AfterCheck { name: GONE, ok: !outs_after.contains_key(op), detail: op.clone() })
            .collect();
        let planned = list(&t["outputs"]);
        let mut seen = Vec::new();
        for (vout, o) in planned.iter().enumerate() {
            let want_value = o["value_sats"].as_u64().unwrap_or(0);
            let (op, got) = match &txid {
                Some(id) => {
                    let op = format!("{id}:{vout}");
                    let got = outs_after.get(&op).copied();
                    (op, got)
                }
                None => {
                    let found: Vec<(&String, &&Value)> = outs_after
                        .iter()
                        .filter(|(_, g)| {
                            g["script_pubkey"] == o["script_pubkey"] && g["value_sats"].as_u64() == Some(want_value)
                        })
                        .collect();
                    match found.as_slice() {
                        [(op, g)] => (format!("{op} (found by script and amount: no txid before signing)"), Some(**g)),
                        [] => {
                            (format!("output {vout} (no txid before signing; none found by script and amount)"), None)
                        }
                        _ => (
                            format!("output {vout} (no txid before signing; several found by script and amount)"),
                            None,
                        ),
                    }
                }
            };
            seen.push((op, got, want_value));
        }
        // Spent elsewhere: every output it spends is gone, and none of its own is at the tip read.
        let elsewhere = !inputs.is_empty() && gone.iter().all(|c| c.ok) && seen.iter().all(|(_, g, _)| g.is_none());
        let mut arrived = Vec::new();
        for ((op, got, want_value), o) in seen.iter().zip(&planned) {
            let height = got.and_then(|g| g["height"].as_u64()).unwrap_or(0);
            let confirmations = if height == 0 || height > tip_after { 0 } else { tip_after - height + 1 };
            let detail = if elsewhere {
                let instead = outs_after.iter().find(|(other, g)| {
                    other.as_str() != op.as_str()
                        && o["script_pubkey"].is_string()
                        && g["script_pubkey"] == o["script_pubkey"]
                });
                match instead {
                    Some((other, _)) => format!(
                        "{op}: {want_value} sats, will not arrive: the outputs its transaction spends are gone, and {} \
                         pays this address in its place",
                        other.split(':').next().unwrap_or_default()
                    ),
                    None => format!(
                        "{op}: {want_value} sats, will not arrive: the outputs its transaction spends are gone, and it \
                         is not at the tip read"
                    ),
                }
            } else {
                format!("{op}: {want_value} sats, {confirmations} confirmation(s), {min_confirmations} asked")
            };
            let script_ok = got.and_then(|g| g["script_pubkey"].as_str()) == o["script_pubkey"].as_str();
            let value_ok = got.and_then(|g| g["value_sats"].as_u64()) == Some(*want_value);
            arrived.push(AfterCheck {
                name: ARRIVED,
                ok: script_ok && value_ok && confirmations >= min_confirmations,
                detail,
            });
        }
        let found = planned.iter().all(|o| {
            outs_after.values().any(|g| g["script_pubkey"] == o["script_pubkey"] && g["value_sats"] == o["value_sats"])
        });
        let outputs = seen.into_iter().map(|(op, _, v)| (op, v)).collect();
        out.push(TransactionAfter { txid, inputs, gone, arrived, outputs, found });
    }
    out
}

/// The name of the check that an output a planned transaction spends is gone.
pub const GONE: &str = "a spent output is gone";
/// The name of the check that a planned output arrived.
pub const ARRIVED: &str = "a planned output arrived, script and amount, confirmed enough";

/// Verifies the migration of a plan given as the JSON [`Plan::to_value`] writes (`migration-plan/1`).
pub fn verify_value(plan: &Value, before: &Value, after: &Value, min_confirmations: u64) -> After {
    let mut checks = Vec::new();
    let mut add = |name: &'static str, ok: bool, detail: String| checks.push(AfterCheck { name, ok, detail });
    let (tip_before, tip_after) = (tip(before), tip(after));
    add("the second report was read at a later tip", tip_after > tip_before, format!("{tip_before} then {tip_after}"));
    let outs_before = outputs(before);
    let outs_after = outputs(after);
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();

    let mut migrated = BTreeSet::new();
    // The plan's own inputs: still there while its transaction waits for a block, which the check
    // "a spent output is gone" says; never a deposit.
    let mut planned_inputs = BTreeSet::new();
    // The scripts the plan's transactions spend from: once one confirms, the key of each is on the chain.
    let mut spent_scripts = BTreeSet::new();
    for (t, found) in list(&plan["transactions"]).iter().zip(transactions_after(plan, after, min_confirmations)) {
        for c in found.gone.into_iter().chain(found.arrived) {
            add(c.name, c.ok, c.detail);
        }
        for i in list(&t["inputs"]) {
            planned_inputs.insert(i["outpoint"].as_str().unwrap_or_default().to_string());
            if let Some(s) = i["script_pubkey"].as_str() {
                spent_scripts.insert(s.to_string());
            }
        }
        for o in list(&t["outputs"]) {
            if let Some(from) = o["from_script"].as_str() {
                migrated.insert(from.to_string());
            }
        }
    }
    let mut kept = BTreeSet::new();
    for k in list(&plan["kept"]) {
        let op = k["outpoint"].as_str().unwrap_or_default().to_string();
        let level_before = outs_before.get(&op).and_then(|o| o["level"].as_str());
        let level_after = outs_after.get(&op).and_then(|o| o["level"].as_str());
        // Kept on an address the plan spends from: the plan's own transaction shows its key.
        let shown_by_the_plan = level_after == Some("EXPOSED_AT_REST")
            && outs_before
                .get(&op)
                .and_then(|o| o["script_pubkey"].as_str())
                .is_some_and(|s| spent_scripts.contains(s));
        match (level_before, level_after) {
            (Some(b), Some(a)) if a != b && shown_by_the_plan => add(
                "a kept output did not move, and the plan's transaction showed its address's key",
                true,
                format!("{op}: {b} before, {a} after, as the plan said: its transaction spends from the same address"),
            ),
            _ => add(
                "a kept output did not move and kept its level",
                level_before.is_some() && level_before == level_after,
                match (level_before, level_after) {
                    (Some(b), Some(a)) if a == b => format!("{op}: {a}"),
                    (Some(b), Some(a)) => format!("{op}: {b} before, {a} after"),
                    (Some(b), None) => format!("{op}: {b} before, gone after"),
                    (None, _) => format!("{op}: not in the report before"),
                },
            ),
        }
        kept.insert(op);
    }

    let deposits_on_migrated_scripts = outs_after
        .iter()
        .filter(|(op, o)| {
            !planned_inputs.contains(*op)
                && !kept.contains(*op)
                && o["script_pubkey"].as_str().is_some_and(|s| migrated.contains(s))
        })
        .map(|(op, _)| op.clone())
        .collect();
    let levels = LEVELS
        .iter()
        .map(|l| LevelChange { level: (*l).to_string(), before: totals(before, l), after: totals(after, l) })
        .collect();
    After { checks, levels, deposits_on_migrated_scripts }
}
