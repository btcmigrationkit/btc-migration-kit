//! A plan held to a policy, before its PSBTs are written and before its transactions are
//! broadcast. Every check is reported, held or not; the plan passes only when all hold.
//!
//! The limits are read from what the plan states (its context's destination, each transaction's
//! inputs, outputs and fee), and one check holds those statements to the transactions themselves:
//! a plan whose unsigned transaction pays another script than its destination, or spends or pays
//! other amounts than it lists, is refused, digest or not. The fee rate is the one each transaction
//! pays, its fee over the most it can weigh once signed, not the number the plan's context states:
//! that number is held to the limit too, and named.

use std::str::FromStr as _;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{FeeRate, Transaction, Weight};
use miniscript::descriptor::DescriptorType;
use miniscript::{DefiniteDescriptorKey, Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

use crate::approval::{quorum, Approval, Quorum, Subject};
use crate::policy::{in_window, normalize_descriptor, Policy};

/// One check of a plan against the policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// What was checked.
    pub name: &'static str,
    /// Whether it held.
    pub ok: bool,
    /// What was found, in words.
    pub detail: String,
}

/// The evaluation of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    /// Every check, in order, held or not.
    pub checks: Vec<Check>,
    /// The approvers of the policy in force.
    pub policy_quorum: Quorum,
    /// The approvers of the plan.
    pub plan_quorum: Quorum,
    /// The plan's digest, hex.
    pub plan_digest: String,
}

impl Evaluation {
    /// Whether the plan passes: every check holds and both quorums are met.
    #[must_use]
    pub fn ok(&self) -> bool {
        let every_check_holds = self.checks.iter().all(|check| check.ok);
        every_check_holds && self.policy_quorum.met() && self.plan_quorum.met()
    }
}

/// The 32 bytes of a plan's `digest` member, after checking it is the digest of the plan's content.
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn plan_digest(plan: &Value) -> Result<[u8; 32], String> {
    if plan["format"] != "migration-plan/1" {
        return Err("not a migration-plan/1 file".to_string());
    }
    if !bmk_plan::digest_holds(plan) {
        return Err("its digest is not the SHA-256 of its content: it was changed after it was made".to_string());
    }
    <[u8; 32]>::from_hex(plan["digest"].as_str().unwrap_or_default())
        .map_err(|_| "its digest is not 32 bytes of hex".to_string())
}

/// The checks of a plan, in the order they are made.
struct Checks(Vec<Check>);

impl Checks {
    fn add(&mut self, name: &'static str, ok: bool, detail: String) {
        self.0.push(Check { name, ok, detail });
    }
}

/// Holds `plan` to `policy` at the Unix time `at`, with the approvals given for the policy and the
/// plan.
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn evaluate(policy: &Policy, approvals: &[Approval], plan: &Value, at: u64) -> Result<Evaluation, String> {
    let digest = plan_digest(plan).map_err(|problem| format!("plan refused: {problem}"))?;
    let context = &plan["context"];
    let destination = context["destination"].as_str().unwrap_or_default();
    let mut checks = Checks(Vec::new());
    check_network(&mut checks, context, policy);
    check_destination(&mut checks, destination, policy);
    check_fee_rate(&mut checks, context, plan, policy);
    check_amounts_and_fees(&mut checks, plan, policy);
    check_transactions_as_stated(&mut checks, plan, destination);
    check_hours(&mut checks, policy, at);
    let policy_quorum = quorum(&Subject::Policy(policy.digest), approvals, &policy.approvers, policy.policy_quorum);
    let plan_quorum = quorum(&Subject::Plan(digest), approvals, &policy.approvers, policy.plan_quorum);
    Ok(Evaluation { checks: checks.0, policy_quorum, plan_quorum, plan_digest: digest.to_lower_hex_string() })
}

// A detail names what the plan holds only once it is read as what it should be: a text that is no
// network name, or no descriptor, is not repeated (it may hold a key or a recovery phrase).

fn check_network(checks: &mut Checks, context: &Value, policy: &Policy) {
    let network = context["network"].as_str().unwrap_or_default();
    let detail = match bitcoin::Network::from_str(network) {
        Ok(named) => named.to_string(),
        Err(_) => "not a network name (not repeated)".to_string(),
    };
    checks.add("the plan is for the policy's network", network == policy.network.to_string(), detail);
}

fn check_destination(checks: &mut Checks, destination: &str, policy: &Policy) {
    let normal = normalize_descriptor(destination, policy.network);
    let is_allowed = normal.as_ref().is_ok_and(|descriptor| policy.allowed_destinations.contains(descriptor));
    let detail = match normal {
        Ok(descriptor) => descriptor,
        Err(problem) if problem.starts_with("not a descriptor") => "not a descriptor (not repeated)".to_string(),
        Err(problem) => problem,
    };
    checks.add("the destination is one the policy allows", is_allowed, detail);
}

/// A whole number of sat/vB, or a decimal (0.5): a plan's rate may be below 1 sat/vB. The rate the
/// context states and the one each transaction pays are both held to the limit.
fn check_fee_rate(checks: &mut Checks, context: &Value, plan: &Value, policy: &Policy) {
    let stated = context["fee_rate_sat_vb"].as_f64().filter(|rate| rate.is_finite() && *rate >= 0.0);
    let (rate_ok, rate_detail) = rate_check(stated, &paid(plan), policy.limits.max_feerate_sat_vb);
    checks.add("the fee rate is under the policy's", rate_ok, rate_detail);
}

fn check_amounts_and_fees(checks: &mut Checks, plan: &Value, policy: &Policy) {
    let limits = &policy.limits;
    let mut batch_sats: u64 = 0;
    for (index, transaction) in plan["transactions"].as_array().into_iter().flatten().enumerate() {
        // A missing value counts as the most there is: the limit then fails, never passes unread.
        let moved_sats: u64 = transaction["inputs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|input| input["value_sats"].as_u64().unwrap_or(u64::MAX))
            .fold(0, u64::saturating_add);
        batch_sats = batch_sats.saturating_add(moved_sats);
        checks.add(
            "a transaction moves no more than the policy's limit",
            moved_sats <= limits.max_sats_per_tx,
            format!("transaction {index}: {moved_sats} sats, at most {}", limits.max_sats_per_tx),
        );
        let fee_sats = transaction["fee_sats"].as_u64().unwrap_or(u64::MAX);
        checks.add(
            "a transaction pays no more fee than the policy's limit",
            fee_sats <= limits.max_fee_sats_per_tx,
            format!("transaction {index}: {fee_sats} sats, at most {}", limits.max_fee_sats_per_tx),
        );
    }
    checks.add(
        "the plan moves no more than the policy's limit per batch",
        batch_sats <= limits.max_sats_per_batch,
        format!("{batch_sats} sats, at most {}", limits.max_sats_per_batch),
    );
}

fn check_transactions_as_stated(checks: &mut Checks, plan: &Value, destination: &str) {
    let stated = transactions_as_stated(plan, destination);
    let detail = match &stated {
        Ok(count) => format!("{count} transactions, each paying the destination at the indexes the plan lists"),
        Err(problem) => problem.clone(),
    };
    checks.add(TRANSACTIONS_AS_STATED, stated.is_ok(), detail);
}

fn check_hours(checks: &mut Checks, policy: &Policy, at: u64) {
    let windows = &policy.limits.windows;
    let is_within_hours = windows.is_empty() || windows.iter().any(|window| in_window(window, at));
    checks.add("the time is within the policy's hours", is_within_hours, format!("Unix time {at}"));
}

/// The name of the check that holds a plan's statements to its transactions.
pub const TRANSACTIONS_AS_STATED: &str = "the transactions are the ones the plan states, paying its destination";

/// Holds each transaction of `plan` to what the plan states of it: its inputs are the outpoints the
/// plan lists, in order; each output pays `destination` at the index the plan lists, with the script
/// and amount the plan lists; its fee is the sum of the inputs' stated values less its outputs. The
/// number of transactions, or the first difference found.
fn transactions_as_stated(plan: &Value, destination: &str) -> Result<usize, String> {
    let descriptor = Descriptor::<DescriptorPublicKey>::from_str(destination)
        .map_err(|_| "the plan's destination is not a descriptor".to_string())?;
    let transactions = plan["transactions"].as_array().ok_or("the plan lists no transactions")?;
    for (index, listed) in transactions.iter().enumerate() {
        transaction_as_stated(index, listed, &descriptor)?;
    }
    Ok(transactions.len())
}

/// Holds transaction `index` of a plan, `listed` as the plan states it, to its unsigned transaction.
fn transaction_as_stated(
    index: usize,
    listed: &Value,
    destination: &Descriptor<DescriptorPublicKey>,
) -> Result<(), String> {
    let at = |what: &str| format!("transaction {index}: {what}");
    let transaction: Transaction = deserialize_hex(listed["unsigned_tx"].as_str().unwrap_or_default())
        .map_err(|_| at("its unsigned transaction does not decode"))?;
    let inputs = listed["inputs"].as_array().ok_or_else(|| at("it lists no inputs"))?;
    if inputs.len() != transaction.input.len() {
        return Err(at("it spends other outputs than it lists"));
    }
    let mut inputs_sats: u64 = 0;
    for (listed_input, input) in inputs.iter().zip(&transaction.input) {
        if listed_input["outpoint"].as_str() != Some(input.previous_output.to_string().as_str()) {
            return Err(at("it spends other outputs than it lists"));
        }
        let value_sats = listed_input["value_sats"].as_u64().ok_or_else(|| at("an input without its value"))?;
        inputs_sats = inputs_sats.checked_add(value_sats).ok_or_else(|| at("its inputs' values overflow"))?;
    }
    let outputs = listed["outputs"].as_array().ok_or_else(|| at("it lists no outputs"))?;
    if outputs.len() != transaction.output.len() {
        return Err(at("it pays other outputs than it lists"));
    }
    for (output_index, (listed_output, output)) in outputs.iter().zip(&transaction.output).enumerate() {
        let destination_index = listed_output["index"]
            .as_u64()
            .and_then(|index| u32::try_from(index).ok())
            .ok_or_else(|| at("an output without its destination index"))?;
        let script = destination
            .at_derivation_index(destination_index)
            .map_err(|_| at("a destination index that cannot be derived"))?
            .script_pubkey();
        if output.script_pubkey != script {
            return Err(format!(
                "transaction {index}, output {output_index}: it does not pay the destination at index {destination_index}"
            ));
        }
        let is_script_listed = listed_output["script_pubkey"].as_str() == Some(script.to_hex_string().as_str());
        let is_value_listed = listed_output["value_sats"].as_u64() == Some(output.value.to_sat());
        if !is_script_listed || !is_value_listed {
            return Err(format!("transaction {index}, output {output_index}: it is not the output the plan lists"));
        }
    }
    let outputs_sats = sum_of_outputs(&transaction);
    let fee_sats = outputs_sats.and_then(|paid_sats| inputs_sats.checked_sub(paid_sats));
    if fee_sats != listed["fee_sats"].as_u64() {
        return Err(at("its fee is not the one the plan states"));
    }
    Ok(())
}

/// What the outputs of `transaction` pay in all, in sats; `None` past what 64 bits hold.
fn sum_of_outputs(transaction: &Transaction) -> Option<u64> {
    transaction.output.iter().try_fold(0u64, |sum, output| sum.checked_add(output.value.to_sat()))
}

/// What one transaction of a plan pays.
struct Paid {
    /// Its place in the plan.
    index: usize,
    /// Its fee, in sats: what its inputs bring, as the plan lists them, less what its outputs pay.
    fee_sats: u64,
    /// The most it can weigh once signed, in weight units.
    weight_wu: u64,
}

/// The weight units a segwit transaction spends on its marker and its flag (BIP 144).
const SEGWIT_MARKER_AND_FLAG_WU: u64 = 2;

/// Each transaction's fee, and the most it can weigh once signed: its unsigned transaction's weight,
/// each input's largest satisfaction by the descriptor the plan lists for it (held to the input's
/// script, which a signature then holds to the output it spends) and, when an input is segwit, the
/// marker, the flag and the witness item count of every input. It is the bound `bmk plan` sets the
/// fee by (bmk-plan's `signed_weight`), so a plan that pays the rate it states is found to pay it
/// here. Or why that cannot be known.
fn paid(plan: &Value) -> Result<Vec<Paid>, String> {
    let transactions = plan["transactions"].as_array().ok_or("the plan lists no transactions")?;
    let mut paid_by_each = Vec::with_capacity(transactions.len());
    for (index, listed) in transactions.iter().enumerate() {
        paid_by_each.push(paid_by(index, listed)?);
    }
    Ok(paid_by_each)
}

/// What transaction `index` of a plan, `listed` as the plan states it, pays.
fn paid_by(index: usize, listed: &Value) -> Result<Paid, String> {
    let at = |what: String| format!("transaction {index}: {what}");
    let transaction: Transaction = deserialize_hex(listed["unsigned_tx"].as_str().unwrap_or_default())
        .map_err(|_| at("its unsigned transaction does not decode".to_string()))?;
    let inputs = listed["inputs"]
        .as_array()
        .filter(|inputs| inputs.len() == transaction.input.len())
        .ok_or_else(|| at("it does not list every input it spends".to_string()))?;
    let mut inputs_sats = 0u64;
    let mut satisfaction_wu = 0u64;
    let mut has_segwit_input = false;
    for (input_index, input) in inputs.iter().enumerate() {
        let value_sats =
            input["value_sats"].as_u64().ok_or_else(|| at(format!("input {input_index} without its value")))?;
        inputs_sats =
            inputs_sats.checked_add(value_sats).ok_or_else(|| at("its inputs' values overflow".to_string()))?;
        let descriptor = input_descriptor(input)
            .ok_or_else(|| at(format!("input {input_index} without a descriptor that gives its script")))?;
        let input_satisfaction = descriptor
            .max_weight_to_satisfy()
            .map_err(|_| at(format!("input {input_index}: its descriptor gives no bound of its weight once signed")))?;
        satisfaction_wu = satisfaction_wu
            .checked_add(input_satisfaction.to_wu())
            .ok_or_else(|| at("its weight overflows".to_string()))?;
        has_segwit_input |= is_segwit(&descriptor);
    }
    let fee_sats = sum_of_outputs(&transaction)
        .and_then(|outputs_sats| inputs_sats.checked_sub(outputs_sats))
        .ok_or_else(|| at("its outputs pay more than its inputs bring".to_string()))?;
    // Each input of a segwit transaction has a witness item count of one byte, of one weight unit.
    let input_count = u64::try_from(transaction.input.len()).map_err(|_| at("its weight overflows".to_string()))?;
    let segwit_overhead_wu = if has_segwit_input { SEGWIT_MARKER_AND_FLAG_WU + input_count } else { 0 };
    let weight_wu = transaction
        .weight()
        .to_wu()
        .checked_add(satisfaction_wu)
        .and_then(|weight| weight.checked_add(segwit_overhead_wu))
        .ok_or_else(|| at("its weight overflows".to_string()))?;
    Ok(Paid { index, fee_sats, weight_wu })
}

/// The descriptor a plan lists for an input, at its derivation index 0, when it gives the input's
/// script.
fn input_descriptor(input: &Value) -> Option<Descriptor<DefiniteDescriptorKey>> {
    let script = Vec::<u8>::from_hex(input["script_pubkey"].as_str().unwrap_or_default()).ok();
    let descriptor =
        Descriptor::<DescriptorPublicKey>::from_str(input["descriptor"].as_str().unwrap_or_default()).ok()?;
    let definite = descriptor.at_derivation_index(0).ok()?;
    let gives_script = script.as_deref() == Some(definite.script_pubkey().as_bytes());
    if gives_script {
        Some(definite)
    } else {
        None
    }
}

/// Whether an input spent by `descriptor` is a segwit one (its witness is not empty).
fn is_segwit(descriptor: &Descriptor<DefiniteDescriptorKey>) -> bool {
    let is_legacy = matches!(
        descriptor.desc_type(),
        DescriptorType::Bare | DescriptorType::Sh | DescriptorType::Pkh | DescriptorType::ShSortedMulti
    );
    !is_legacy
}

/// The fee a rate of `rate_sat_per_kwu` sats per 1,000 weight units gives a transaction of
/// `weight_wu` weight units, as `bmk plan` sets it: the rate times the virtual size rounded up
/// (BIP 141), rounded up to the sat (BMK-PLAN-14); `None` past what 64 bits hold.
fn fee_at(rate_sat_per_kwu: u64, weight_wu: u64) -> Option<u64> {
    let virtual_size = Weight::from_wu(weight_wu).to_vbytes_ceil();
    let fee = FeeRate::from_sat_per_kwu(rate_sat_per_kwu).fee_vb(virtual_size)?;
    Some(fee.to_sat())
}

/// `rate` with three decimals at most, its trailing zeros left out.
fn decimal(rate: f64) -> String {
    let with_three_decimals = format!("{rate:.3}");
    with_three_decimals.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Weight units in a virtual byte (BIP 141).
const WU_PER_VBYTE: u64 = 4;
/// Thousandths of a sat in one sat: `bmk plan` reads a fee rate to the thousandth of a sat/vB.
const THOUSANDTHS_PER_SAT: f64 = 1000.0;
/// Sats per 1,000 weight units that one sat/vB is: 1,000 weight units are 250 vbytes.
const SAT_PER_KWU_PER_SAT_PER_VB: u64 = 1000 / WU_PER_VBYTE;

/// The check of the fee rate against the policy's `max` sat/vB: held when the rate the plan's
/// context states is at most `max` and no transaction pays more fee than `max` gives the most it
/// can weigh once signed (the fee `bmk plan` would set at `max`, so that a plan made at the limit
/// passes). The detail is the stated rate when every transaction pays it, as `bmk plan` makes them;
/// else it names a transaction that pays another rate, the first above the limit if there is one.
fn rate_check(stated: Option<f64>, paid: &Result<Vec<Paid>, String>, max: u64) -> (bool, String) {
    let Some(stated) = stated else {
        return (false, format!("no fee rate in the plan's context, at most {max}"));
    };
    let paid = match paid {
        Ok(paid) => paid,
        Err(problem) => return (false, format!("{problem}: the rate it pays is not known, at most {max}")),
    };
    let allowed_fee = |each: &Paid| {
        let max_sat_per_kwu = max.checked_mul(SAT_PER_KWU_PER_SAT_PER_VB);
        max_sat_per_kwu.and_then(|rate| fee_at(rate, each.weight_wu)).unwrap_or(u64::MAX)
    };
    let is_over = |each: &&Paid| each.fee_sats > allowed_fee(each);
    let stated_sat_per_kwu = stated_rate_sat_per_kwu(stated);
    let pays_stated =
        |each: &&Paid| stated_sat_per_kwu.and_then(|rate| fee_at(rate, each.weight_wu)) == Some(each.fee_sats);
    // A policy's limit is a whole number of sat/vB, far below 2^53: exact as a float.
    #[allow(clippy::cast_precision_loss)]
    let is_stated_within_max = stated <= max as f64;
    let ok = is_stated_within_max && !paid.iter().any(|each| is_over(&each));
    let paying_other_rate = paid.iter().filter(|each| !pays_stated(each));
    let first_over = paying_other_rate.clone().find(is_over);
    let named =
        first_over.or_else(|| paying_other_rate.max_by(|first, second| rate_paid(first).total_cmp(&rate_paid(second))));
    let detail = match named {
        None => format!("{stated} sat/vB, at most {max}"),
        Some(each) => format!(
            "transaction {} pays {} sat/vB, {} sats of fee for {} weight units at most once signed, where {max} sat/vB \
             allow {}; the plan states {stated}",
            each.index,
            decimal(rate_paid(each)),
            each.fee_sats,
            each.weight_wu,
            allowed_fee(each),
        ),
    };
    (ok, detail)
}

/// The stated rate as `bmk plan` reads it (`bmk_ops::migrate::fee_rate`): thousandths of a sat per
/// vbyte, then sats per 1,000 weight units rounded up; `None` past what 64 bits hold.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
fn stated_rate_sat_per_kwu(stated: f64) -> Option<u64> {
    let thousandths = (stated * THOUSANDTHS_PER_SAT).round();
    // `stated` is finite and not negative (read so by the caller), and below 2^64 here: the cast
    // is exact for the whole number `round` gives.
    let fits = thousandths < u64::MAX as f64;
    if !fits {
        return None;
    }
    let thousandths = thousandths as u64;
    // Thousandths of a sat per vbyte are sats per 1,000 vbytes, which are 4,000 weight units.
    Some(thousandths.div_ceil(WU_PER_VBYTE))
}

/// The rate `each` pays, in sat/vB, for a person to read: its fee over its virtual size rounded up,
/// the `vsize_max` the plan states and the size `bmk plan` pays the rate on (BMK-PLAN-14), so that a
/// plan made at 2 sat/vB reads 2, not 2.005 over a weight that is not a multiple of 4.
#[allow(clippy::cast_precision_loss)]
fn rate_paid(each: &Paid) -> f64 {
    let virtual_size_max = Weight::from_wu(each.weight_wu).to_vbytes_ceil().max(1);
    // A float for a detail only: the check itself compares whole sats.
    each.fee_sats as f64 / virtual_size_max as f64
}

/// The audit log's event for an evaluation made at `step` (`check`, `psbt` or `finalize`): the same
/// from `bmk`, `bmk-custody` and the local API.
#[must_use]
pub fn checked_event(evaluation: &Evaluation, step: &str) -> Value {
    let failed: Vec<&str> = evaluation.checks.iter().filter(|check| !check.ok).map(|check| check.name).collect();
    json!({
        "kind": "plan-checked",
        "step": step,
        "plan": evaluation.plan_digest,
        "ok": evaluation.ok(),
        "approved_by": evaluation.plan_quorum.approved_by,
        "failed": failed,
    })
}

/// The mark a line of a check or a quorum starts with: held, or not.
fn mark(held: bool) -> &'static str {
    if held {
        "ok  "
    } else {
        "FAIL"
    }
}

/// The lines `bmk-custody check`, `bmk psbt` and `bmk finalize` print for an evaluation: every
/// check, held or not, then the two quorums ([`quorum_lines`]).
#[must_use]
pub fn check_lines(evaluation: &Evaluation) -> Vec<String> {
    let mut lines: Vec<String> =
        evaluation.checks.iter().map(|check| format!("{} {}: {}", mark(check.ok), check.name, check.detail)).collect();
    lines.extend(quorum_lines(evaluation));
    lines
}

/// The two quorums, the policy's and the plan's, held or not, each with the signatures that do not
/// hold and those by keys the policy does not list: the one text of the command line and of the
/// local API.
#[must_use]
pub fn quorum_lines(evaluation: &Evaluation) -> Vec<String> {
    [("policy", &evaluation.policy_quorum), ("plan", &evaluation.plan_quorum)]
        .into_iter()
        .map(|(subject, quorum)| quorum_line(subject, quorum))
        .collect()
}

fn quorum_line(subject: &str, quorum: &Quorum) -> String {
    let mut not_counted = Vec::new();
    if quorum.invalid > 0 {
        not_counted.push(format!(", {} signature(s) that do not hold", quorum.invalid));
    }
    if quorum.unknown_keys > 0 {
        not_counted.push(format!(", {} by keys the policy does not list", quorum.unknown_keys));
    }
    let not_counted = not_counted.concat();
    format!(
        "{} {subject} approved by {} of {} needed{not_counted}: {}",
        mark(quorum.met()),
        quorum.approved_by.len(),
        quorum.needed,
        quorum.approved_by.join(", ")
    )
}
