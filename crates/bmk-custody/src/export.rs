//! Exports for reporting: one batch, the plan with the reports before it and, once
//! its transactions are confirmed, after it, written as JSON (`custody-export/1`) and as CSV, each
//! tied to the head of the audit log.
//!
//! The JSON holds the batch transaction by transaction (each output moved, its level before, the
//! destination it went to and, with the report after, where it arrived and with how many
//! confirmations), the outputs kept and why, the totals per level before and after, the check after
//! the migration, the digests of the policy, the plan and the reports, the head of the log (which
//! must verify) and its own digest, the SHA-256 of its canonical form. The CSV has one row per
//! output, moved or kept, with the plan's digest and the log's head on every row, so that a row
//! copied into another sheet still says where it comes from.

use std::collections::BTreeMap;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use serde_json::{json, Value};

use bmk_plan::after::{Arrival, CheckOptions, TransactionRef};

use crate::log;
use crate::policy::Policy;

/// The format name of an export's JSON.
pub const FORMAT: &str = "custody-export/1";
const LEVELS: [&str; 4] = ["EXPOSED_AT_REST", "UNDETERMINED", "EXPOSED_ON_SPEND", "NOT_EXPOSED"];

/// What an export is made from.
pub struct ExportInput<'a> {
    /// The plan (`migration-plan/1`).
    pub plan: &'a Value,
    /// The report the plan was made from (`exposure-report/1`).
    pub before: &'a Value,
    /// The report after the migration, and the confirmations each planned output needs.
    pub after: Option<(&'a Value, u64)>,
    /// The policy in force.
    pub policy: &'a Policy,
    /// The text of the audit log, which must verify.
    pub log_text: &'a str,
    /// The Unix time of the export.
    pub at: u64,
}

/// An export: its JSON (with its digest) and its CSV.
#[derive(Clone, Debug, PartialEq)]
pub struct Export {
    /// The export as JSON (`custody-export/1`), its digest included.
    pub json: Value,
    /// The export as CSV, one row per output.
    pub csv: String,
}

fn report_holds(report: &Value) -> bool {
    bmk_scan::canonical::report_digest(report) == report["digest"].as_str().unwrap_or_default()
}

/// The outputs and their value per exposure level of a report's summary, every level named.
fn totals(report: &Value) -> Value {
    let by_level = &report["summary"]["by_level"];
    let mut levels = serde_json::Map::new();
    for level in LEVELS {
        let level_totals = &by_level[level];
        let outputs = level_totals["outputs"].as_u64().unwrap_or(0);
        let value_sats = level_totals["value_sats"].as_u64().unwrap_or(0);
        levels.insert(level.to_string(), json!({ "outputs": outputs, "value_sats": value_sats }));
    }
    Value::Object(levels)
}

/// A CSV field, never read by a spreadsheet as a formula: one that starts with a character that
/// opens a formula (`=`, `+`, `-`, `@`, a tab or a carriage return, the list of OWASP's "CSV
/// Injection"), or with white space before one, starts with an apostrophe; and one that holds a
/// separator a spreadsheet may split at (a comma, or the semicolon of many locales, or a tab), a
/// quote or a line break is quoted, so that no cell starts inside it.
#[must_use]
pub fn csv_field(text: &str) -> String {
    let opens_formula = |field: &str| field.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let after_white_space = text.trim_start_matches([' ', '\t', '\r', '\n']);
    let field =
        if opens_formula(text) || opens_formula(after_white_space) { format!("'{text}") } else { text.to_string() };
    let needs_quotes = field.contains([',', ';', '\t', '"', '\n', '\r']);
    if needs_quotes {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field
    }
}

/// The header of the CSV: one column per field of a row.
const CSV_HEADER: &str = "kind,transaction,txid,outpoint,value_sats,level_before,address,destination_index,\
destination_script,arrived_outpoint,confirmations,plan_digest,log_head";

/// One row of the CSV, its fields made safe ([`csv_field`]).
fn csv_row(fields: &[String]) -> String {
    let safe_fields: Vec<String> = fields.iter().map(|field| csv_field(field)).collect();
    safe_fields.join(",")
}

/// What every row of the export names: the plan and the head of the log.
struct Provenance {
    plan_digest: String,
    log_head: String,
}

/// Where each output the newest plan moves arrived, as the check after counts it: by the planned
/// transaction of the newest plan (its place) and the script the output came from, the arrival of
/// the output of the version that counts for that transaction (BMK-BCAST-12: the outpoint and the
/// confirmations the check after counted, never a second rule).
type Arrivals = BTreeMap<(usize, String), Arrival>;

/// The arrivals of the check after of `versions` (the newest plan first) against `after`.
fn arrivals_of(
    versions: &[&Value],
    after: &Value,
    options: &CheckOptions,
    verdict: &bmk_plan::after::After,
) -> Arrivals {
    let transactions: Vec<bmk_plan::after::TransactionAfter> = versions
        .iter()
        .enumerate()
        .flat_map(|(version, plan)| bmk_plan::after::transactions_after(plan, version, after, options))
        .collect();
    let of_reference = |reference: TransactionRef| transactions.iter().find(|found| found.reference == reference);
    let mut arrivals = Arrivals::new();
    for family in &verdict.families {
        let Some(counted) = of_reference(family.counted) else { continue };
        let counted_outputs = &versions[family.counted.version]["transactions"][family.counted.index]["outputs"];
        for member in family.members.iter().filter(|member| member.version == 0) {
            for (position, arrival) in counted.arrivals.iter().enumerate() {
                let from_script = counted_outputs[position]["from_script"].as_str().unwrap_or_default();
                if let Some(arrival) = arrival {
                    arrivals.insert((member.index, from_script.to_string()), arrival.clone());
                }
            }
        }
    }
    arrivals
}

/// Makes the export of a plan made once. Refused when the plan or a report was changed after it was
/// made, when the plan was not made from the report before, or when the log does not verify against
/// the policy.
///
/// # Errors
///
/// The refusal, in words: those of [`export_versions`].
pub fn export(input: &ExportInput) -> Result<Export, String> {
    export_versions(input, &[])
}

/// Makes the export of a plan made again once a transaction was sent (a fee bump): `earlier`, the
/// versions the plan followed, newest first, as `bmk after --earlier-plan` takes them; each
/// transaction is counted in whichever version of it arrived. Refused as [`export`] is, and for an
/// earlier plan changed after it was made or of another network than the plan's.
///
/// # Errors
///
/// The refusal, in words.
pub fn export_versions(input: &ExportInput, earlier: &[Value]) -> Result<Export, String> {
    let plan_digest = check_inputs(input)?;
    check_earlier(input.plan, earlier)?;
    let log = log::verify(input.log_text, &input.policy.approvers);
    if !log.ok() {
        return Err(format!("the log does not hold, no export: {}", log.problems[0]));
    }
    let provenance =
        Provenance { plan_digest: plan_digest.to_lower_hex_string(), log_head: log.head.to_lower_hex_string() };
    let before_outputs: BTreeMap<&str, &Value> = input.before["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|output| Some((output["outpoint"].as_str()?, output)))
        .collect();
    let versions: Vec<&Value> = std::iter::once(input.plan).chain(earlier).collect();
    let checked = input.after.map(|(report, min_confirmations)| {
        let options = CheckOptions::confirmations(min_confirmations);
        let verdict = bmk_plan::after::verify_versions(input.plan, &versions[1..], input.before, report, &options);
        let arrivals = arrivals_of(&versions, report, &options, &verdict);
        (verdict, arrivals)
    });
    let arrivals = checked.as_ref().map(|(_, arrivals)| arrivals.clone()).unwrap_or_default();
    let mut rows = vec![CSV_HEADER.to_string()];
    let transactions = moved_transactions(input.plan, &before_outputs, &arrivals, &provenance, &mut rows);
    let kept = kept_outputs(input.plan, &before_outputs, &provenance, &mut rows);
    let after_check = checked.as_ref().map(|(verdict, _)| after_check_json(verdict));
    let mut document = json!({
        "format": FORMAT,
        "time": input.at,
        "network": input.policy.network.to_string(),
        "policy_digest": input.policy.digest.to_lower_hex_string(),
        "log": { "head": provenance.log_head, "entries": log.entries, "checkpoints": log.checkpoints.len() },
        "plan_digest": provenance.plan_digest,
        "report_before_digest": input.before["digest"],
        "report_after_digest": input.after.map(|(report, _)| report["digest"].clone()),
        "transactions": transactions,
        "kept": kept,
        "exposure": { "before": totals(input.before), "after": input.after.map(|(report, _)| totals(report)) },
        "after_check": after_check,
    });
    let digest = sha256::Hash::hash(bmk_scan::canonical::canonical_json(&document).as_bytes()).to_string();
    document["digest"] = Value::String(digest);
    let mut csv = rows.join("\n");
    csv.push('\n');
    Ok(Export { json: document, csv })
}

/// The plan's digest, once the plan and the reports are found to be what they say, the plan made
/// from the report before and for the policy's network.
fn check_inputs(input: &ExportInput) -> Result<[u8; 32], String> {
    let plan_digest = crate::engine::plan_digest(input.plan).map_err(|problem| format!("plan refused: {problem}"))?;
    if !report_holds(input.before) {
        return Err("report before refused: its digest is not the SHA-256 of its content".to_string());
    }
    if input.plan["context"]["report_digest"] != input.before["digest"] {
        return Err("report before refused: the plan was not made from it".to_string());
    }
    // The export names the plan's network: one the policy's, never a text it repeats unread.
    if input.plan["context"]["network"].as_str() != Some(input.policy.network.to_string().as_str()) {
        return Err("plan refused: it is not for the policy's network".to_string());
    }
    if let Some((after, min_confirmations)) = input.after {
        if !report_holds(after) {
            return Err("report after refused: its digest is not the SHA-256 of its content".to_string());
        }
        // The same reports and the same confirmations as `bmk after` takes (BMK-BCAST-01, 02, 07).
        bmk_plan::after::check_reports(input.plan, input.before, after).map_err(|refusal| refusal.to_string())?;
        let range = bmk_plan::after::MIN_CONFIRMATIONS;
        if !range.contains(&min_confirmations) {
            return Err(format!(
                "the confirmations asked must be from {} to {}: {min_confirmations} given",
                range.start(),
                range.end()
            ));
        }
    }
    Ok(plan_digest)
}

/// Refuses an earlier version of the plan changed after it was made, or of another network.
fn check_earlier(plan: &Value, earlier: &[Value]) -> Result<(), String> {
    for (position, earlier_plan) in earlier.iter().enumerate() {
        let what = format!("earlier plan {}", position + 1);
        crate::engine::plan_digest(earlier_plan).map_err(|problem| format!("{what} refused: {problem}"))?;
        if earlier_plan["context"]["network"] != plan["context"]["network"] {
            return Err(format!("{what} refused: it is not of the plan's network"));
        }
    }
    Ok(())
}

/// The check after the migration, as the export holds it.
fn after_check_json(verdict: &bmk_plan::after::After) -> Value {
    let checks: Vec<Value> = verdict
        .checks
        .iter()
        .map(|check| json!({ "name": check.name, "ok": check.ok, "detail": check.detail }))
        .collect();
    let spent_elsewhere: Vec<String> = verdict.spent_elsewhere.iter().map(ToString::to_string).collect();
    json!({
        "ok": verdict.ok(),
        "checks": checks,
        "deposits_on_migrated_scripts": verdict.deposits_on_migrated_scripts,
        "spent_elsewhere": spent_elsewhere,
    })
}

/// The plan's transactions, each with the outputs it moves, as JSON; a CSV row is added to `rows`
/// for each output moved.
fn moved_transactions(
    plan: &Value,
    before_outputs: &BTreeMap<&str, &Value>,
    arrivals: &Arrivals,
    provenance: &Provenance,
    rows: &mut Vec<String>,
) -> Vec<Value> {
    let mut transactions = Vec::new();
    for (index, transaction) in plan["transactions"].as_array().into_iter().flatten().enumerate() {
        let txid = transaction["txid"].as_str().unwrap_or_default();
        let mut moved = Vec::new();
        for input in transaction["inputs"].as_array().into_iter().flatten() {
            let output_moved = moved_output(index, transaction, input, before_outputs, arrivals);
            rows.push(csv_row(&[
                "moved".to_string(),
                index.to_string(),
                txid.to_string(),
                output_moved.outpoint.to_string(),
                output_moved.value_sats.to_string(),
                output_moved.level.to_string(),
                output_moved.address.to_string(),
                output_moved.destination_index.map(|number| number.to_string()).unwrap_or_default(),
                output_moved.destination_script.to_string(),
                output_moved.arrived_outpoint.clone().unwrap_or_default(),
                output_moved.confirmations.map(|count| count.to_string()).unwrap_or_default(),
                provenance.plan_digest.clone(),
                provenance.log_head.clone(),
            ]));
            moved.push(json!({
                "outpoint": output_moved.outpoint,
                "value_sats": output_moved.value_sats,
                "level_before": output_moved.level,
                "address": output_moved.address,
                "destination_index": output_moved.destination_index,
                "destination_script": output_moved.destination_script,
                "arrived_outpoint": output_moved.arrived_outpoint,
                "confirmations": output_moved.confirmations,
            }));
        }
        transactions.push(json!({
            "index": index,
            "txid": transaction["txid"],
            "fee_sats": transaction["fee_sats"],
            "moved": moved,
        }));
    }
    transactions
}

/// One output a transaction of the plan moves, where it went and where it arrived.
struct MovedOutput<'a> {
    outpoint: &'a str,
    value_sats: u64,
    level: &'a str,
    address: &'a str,
    destination_index: Option<u64>,
    destination_script: &'a str,
    arrived_outpoint: Option<String>,
    confirmations: Option<u64>,
}

/// The output that input `input` of transaction `index` moves: where it went, and where the check
/// after found it arrived ([`Arrivals`]).
fn moved_output<'a>(
    index: usize,
    transaction: &'a Value,
    input: &'a Value,
    before_outputs: &BTreeMap<&str, &'a Value>,
    arrivals: &Arrivals,
) -> MovedOutput<'a> {
    let outpoint = input["outpoint"].as_str().unwrap_or_default();
    let script = input["script_pubkey"].as_str().unwrap_or_default();
    let destination_output =
        transaction["outputs"].as_array().into_iter().flatten().find(|output| output["from_script"] == script);
    let destination_script = destination_output.and_then(|output| output["script_pubkey"].as_str()).unwrap_or_default();
    let arrival = arrivals.get(&(index, script.to_string()));
    MovedOutput {
        outpoint,
        value_sats: input["value_sats"].as_u64().unwrap_or(0),
        level: input["level"].as_str().unwrap_or_default(),
        address: before_outputs.get(outpoint).and_then(|output| output["address"].as_str()).unwrap_or_default(),
        destination_index: destination_output.and_then(|output| output["index"].as_u64()),
        destination_script,
        arrived_outpoint: arrival.map(|found| found.outpoint.clone()),
        // An output found but not yet in a block has no confirmation to write, as before.
        confirmations: arrival.map(|found| found.confirmations).filter(|count| *count > 0),
    }
}

/// The outputs the plan keeps, and why, as JSON; a CSV row is added to `rows` for each.
fn kept_outputs(
    plan: &Value,
    before_outputs: &BTreeMap<&str, &Value>,
    provenance: &Provenance,
    rows: &mut Vec<String>,
) -> Vec<Value> {
    let mut kept = Vec::new();
    for kept_output in plan["kept"].as_array().into_iter().flatten() {
        let outpoint = kept_output["outpoint"].as_str().unwrap_or_default();
        let before = before_outputs.get(outpoint);
        let value_sats = before.and_then(|output| output["value_sats"].as_u64()).unwrap_or(0);
        let level = before.and_then(|output| output["level"].as_str()).unwrap_or_default();
        let address = before.and_then(|output| output["address"].as_str()).unwrap_or_default();
        let reason = kept_output["reason"].as_str().unwrap_or_default();
        rows.push(csv_row(&[
            format!("kept: {reason}"),
            String::new(),
            String::new(),
            outpoint.to_string(),
            value_sats.to_string(),
            level.to_string(),
            address.to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            provenance.plan_digest.clone(),
            provenance.log_head.clone(),
        ]));
        kept.push(json!({
            "outpoint": outpoint,
            "value_sats": value_sats,
            "level": level,
            "address": address,
            "reason": reason,
        }));
    }
    kept
}

/// Whether an export's JSON still has the digest of its content.
#[must_use]
pub fn digest_holds(document: &Value) -> bool {
    let mut content = document.clone();
    let Some(digest) = content.as_object_mut().and_then(|members| members.remove("digest")) else { return false };
    let content_digest = sha256::Hash::hash(bmk_scan::canonical::canonical_json(&content).as_bytes()).to_string();
    digest.as_str() == Some(content_digest.as_str())
}
