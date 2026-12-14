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
use miniscript::{Descriptor, DescriptorPublicKey};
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
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok) && self.policy_quorum.met() && self.plan_quorum.met()
    }
}

/// The 32 bytes of a plan's `digest` member, after checking it is the digest of the plan's content.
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

/// Holds `plan` to `policy` at the Unix time `at`, with the approvals given for the policy and the
/// plan.
pub fn evaluate(policy: &Policy, approvals: &[Approval], plan: &Value, at: u64) -> Result<Evaluation, String> {
    let digest = plan_digest(plan).map_err(|e| format!("plan refused: {e}"))?;
    let mut checks = Vec::new();
    let mut add = |name: &'static str, ok: bool, detail: String| checks.push(Check { name, ok, detail });
    let ctx = &plan["context"];

    // A detail names what the plan holds only once it is read as what it should be: a text that is
    // no network name, or no descriptor, is not repeated (it may hold a key or a recovery phrase).
    let network = ctx["network"].as_str().unwrap_or_default();
    add(
        "the plan is for the policy's network",
        network == policy.network.to_string(),
        match bitcoin::Network::from_str(network) {
            Ok(n) => n.to_string(),
            Err(_) => "not a network name (not repeated)".to_string(),
        },
    );

    let destination = ctx["destination"].as_str().unwrap_or_default();
    let normal = normalize_descriptor(destination, policy.network);
    let allowed = normal.as_ref().is_ok_and(|d| policy.allowed_destinations.contains(d));
    add(
        "the destination is one the policy allows",
        allowed,
        match &normal {
            Ok(d) => d.clone(),
            Err(e) if e.starts_with("not a descriptor") => "not a descriptor (not repeated)".to_string(),
            Err(e) => e.clone(),
        },
    );

    // A whole number of sat/vB, or a decimal (0.5): a plan's rate may be below 1 sat/vB. The rate
    // the context states and the one each transaction pays are both held to the limit.
    let stated = ctx["fee_rate_sat_vb"].as_f64().filter(|r| r.is_finite() && *r >= 0.0);
    let (rate_ok, rate_detail) = rate_check(stated, &paid(plan), policy.limits.max_feerate_sat_vb);
    add("the fee rate is under the policy's", rate_ok, rate_detail);

    let mut batch: u64 = 0;
    for (n, t) in plan["transactions"].as_array().into_iter().flatten().enumerate() {
        let moved: u64 = t["inputs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|i| i["value_sats"].as_u64().unwrap_or(u64::MAX))
            .fold(0, u64::saturating_add);
        batch = batch.saturating_add(moved);
        add(
            "a transaction moves no more than the policy's limit",
            moved <= policy.limits.max_sats_per_tx,
            format!("transaction {n}: {moved} sats, at most {}", policy.limits.max_sats_per_tx),
        );
        let fee = t["fee_sats"].as_u64().unwrap_or(u64::MAX);
        add(
            "a transaction pays no more fee than the policy's limit",
            fee <= policy.limits.max_fee_sats_per_tx,
            format!("transaction {n}: {fee} sats, at most {}", policy.limits.max_fee_sats_per_tx),
        );
    }
    add(
        "the plan moves no more than the policy's limit per batch",
        batch <= policy.limits.max_sats_per_batch,
        format!("{batch} sats, at most {}", policy.limits.max_sats_per_batch),
    );

    let stated = transactions_as_stated(plan, destination);
    add(
        TRANSACTIONS_AS_STATED,
        stated.is_ok(),
        match &stated {
            Ok(n) => format!("{n} transactions, each paying the destination at the indexes the plan lists"),
            Err(e) => e.clone(),
        },
    );

    let windows = &policy.limits.windows;
    add(
        "the time is within the policy's hours",
        windows.is_empty() || windows.iter().any(|w| in_window(w, at)),
        format!("Unix time {at}"),
    );

    let policy_quorum = quorum(&Subject::Policy(policy.digest), approvals, &policy.approvers, policy.policy_quorum);
    let plan_quorum = quorum(&Subject::Plan(digest), approvals, &policy.approvers, policy.plan_quorum);
    Ok(Evaluation { checks, policy_quorum, plan_quorum, plan_digest: digest.to_lower_hex_string() })
}

/// The name of the check that holds a plan's statements to its transactions.
pub const TRANSACTIONS_AS_STATED: &str = "the transactions are the ones the plan states, paying its destination";

/// Holds each transaction of `plan` to what the plan states of it: its inputs are the outpoints the
/// plan lists, in order; each output pays `destination` at the index the plan lists, with the script
/// and amount the plan lists; its fee is the sum of the inputs' stated values less its outputs. The
/// number of transactions, or the first difference found.
fn transactions_as_stated(plan: &Value, destination: &str) -> Result<usize, String> {
    let d = Descriptor::<DescriptorPublicKey>::from_str(destination)
        .map_err(|_| "the plan's destination is not a descriptor".to_string())?;
    let txs = plan["transactions"].as_array().ok_or("the plan lists no transactions")?;
    for (n, t) in txs.iter().enumerate() {
        let at = |what: &str| format!("transaction {n}: {what}");
        let tx: Transaction = deserialize_hex(t["unsigned_tx"].as_str().unwrap_or_default())
            .map_err(|_| at("its unsigned transaction does not decode"))?;
        let inputs = t["inputs"].as_array().ok_or_else(|| at("it lists no inputs"))?;
        if inputs.len() != tx.input.len() {
            return Err(at("it spends other outputs than it lists"));
        }
        let mut sum_in: u64 = 0;
        for (listed, txin) in inputs.iter().zip(&tx.input) {
            if listed["outpoint"].as_str() != Some(txin.previous_output.to_string().as_str()) {
                return Err(at("it spends other outputs than it lists"));
            }
            let value = listed["value_sats"].as_u64().ok_or_else(|| at("an input without its value"))?;
            sum_in = sum_in.checked_add(value).ok_or_else(|| at("its inputs' values overflow"))?;
        }
        let outputs = t["outputs"].as_array().ok_or_else(|| at("it lists no outputs"))?;
        if outputs.len() != tx.output.len() {
            return Err(at("it pays other outputs than it lists"));
        }
        for (o, (listed, out)) in outputs.iter().zip(&tx.output).enumerate() {
            let index = listed["index"]
                .as_u64()
                .and_then(|i| u32::try_from(i).ok())
                .ok_or_else(|| at("an output without its destination index"))?;
            let script = d
                .at_derivation_index(index)
                .map_err(|_| at("a destination index that cannot be derived"))?
                .script_pubkey();
            if out.script_pubkey != script {
                return Err(format!("transaction {n}, output {o}: it does not pay the destination at index {index}"));
            }
            if listed["script_pubkey"].as_str() != Some(script.to_hex_string().as_str())
                || listed["value_sats"].as_u64() != Some(out.value.to_sat())
            {
                return Err(format!("transaction {n}, output {o}: it is not the output the plan lists"));
            }
        }
        let sum_out = tx.output.iter().try_fold(0u64, |a, o| a.checked_add(o.value.to_sat()));
        if sum_out.and_then(|s| sum_in.checked_sub(s)) != t["fee_sats"].as_u64() {
            return Err(at("its fee is not the one the plan states"));
        }
    }
    Ok(txs.len())
}

/// What one transaction of a plan pays.
struct Paid {
    /// Its place in the plan.
    n: usize,
    /// Its fee, in sats: what its inputs bring, as the plan lists them, less what its outputs pay.
    fee: u64,
    /// The most it can weigh once signed, in weight units.
    weight: u64,
}

/// Each transaction's fee, and the most it can weigh once signed: its unsigned transaction's weight,
/// each input's largest satisfaction by the descriptor the plan lists for it (held to the input's
/// script, which a signature then holds to the output it spends) and, when an input is segwit, the
/// marker, the flag and the witness item count of every input. It is the bound `bmk plan` sets the
/// fee by (bmk-plan's `signed_weight`), so a plan that pays the rate it states is found to pay it
/// here. Or why that cannot be known.
fn paid(plan: &Value) -> Result<Vec<Paid>, String> {
    let txs = plan["transactions"].as_array().ok_or("the plan lists no transactions")?;
    let mut out = Vec::with_capacity(txs.len());
    for (n, t) in txs.iter().enumerate() {
        let at = |what: String| format!("transaction {n}: {what}");
        let tx: Transaction = deserialize_hex(t["unsigned_tx"].as_str().unwrap_or_default())
            .map_err(|_| at("its unsigned transaction does not decode".to_string()))?;
        let inputs = t["inputs"]
            .as_array()
            .filter(|i| i.len() == tx.input.len())
            .ok_or_else(|| at("it does not list every input it spends".to_string()))?;
        let (mut sum_in, mut satisfied, mut segwit) = (0u64, 0u64, false);
        for (i, input) in inputs.iter().enumerate() {
            let value = input["value_sats"].as_u64().ok_or_else(|| at(format!("input {i} without its value")))?;
            sum_in = sum_in.checked_add(value).ok_or_else(|| at("its inputs' values overflow".to_string()))?;
            let script = Vec::<u8>::from_hex(input["script_pubkey"].as_str().unwrap_or_default()).ok();
            let d = Descriptor::<DescriptorPublicKey>::from_str(input["descriptor"].as_str().unwrap_or_default())
                .ok()
                .and_then(|d| d.at_derivation_index(0).ok())
                .filter(|d| script.as_deref() == Some(d.script_pubkey().as_bytes()))
                .ok_or_else(|| at(format!("input {i} without a descriptor that gives its script")))?;
            let w = d
                .max_weight_to_satisfy()
                .map_err(|_| at(format!("input {i}: its descriptor gives no bound of its weight once signed")))?;
            satisfied = satisfied.checked_add(w.to_wu()).ok_or_else(|| at("its weight overflows".to_string()))?;
            segwit |= !matches!(
                d.desc_type(),
                DescriptorType::Bare | DescriptorType::Sh | DescriptorType::Pkh | DescriptorType::ShSortedMulti
            );
        }
        let sum_out = tx.output.iter().try_fold(0u64, |a, o| a.checked_add(o.value.to_sat()));
        let fee = sum_out
            .and_then(|s| sum_in.checked_sub(s))
            .ok_or_else(|| at("its outputs pay more than its inputs bring".to_string()))?;
        let overhead = if segwit { 2 + tx.input.len() as u64 } else { 0 };
        let weight = tx
            .weight()
            .to_wu()
            .checked_add(satisfied)
            .and_then(|w| w.checked_add(overhead))
            .ok_or_else(|| at("its weight overflows".to_string()))?;
        out.push(Paid { n, fee, weight });
    }
    Ok(out)
}

/// The fee a rate of `kwu` sats per 1,000 weight units gives `weight` weight units, rounded up to
/// the sat as `bmk plan` rounds it; `None` past what 64 bits hold.
fn fee_at(kwu: u64, weight: u64) -> Option<u64> {
    FeeRate::from_sat_per_kwu(kwu).fee_wu(Weight::from_wu(weight)).map(|a| a.to_sat())
}

/// `r` with three decimals at most, its trailing zeros left out.
fn decimal(r: f64) -> String {
    let s = format!("{r:.3}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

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
        Ok(p) => p,
        Err(e) => return (false, format!("{e}: the rate it pays is not known, at most {max}")),
    };
    // A vbyte is 4 weight units: `max` sat/vB is 250 * `max` sats per 1,000 of them.
    let allowed = |p: &Paid| max.checked_mul(250).and_then(|kwu| fee_at(kwu, p.weight)).unwrap_or(u64::MAX);
    let over = |p: &&Paid| p.fee > allowed(p);
    // The stated rate as `bmk plan` reads it (`bmk_ops::migrate::fee_rate`): thousandths of a sat
    // per vbyte, then sats per 1,000 weight units rounded up.
    let thousandths = (stated * 1000.0).round();
    let stated_kwu = (thousandths < u64::MAX as f64).then(|| (thousandths as u64).div_ceil(4));
    let pays_stated = |p: &&Paid| stated_kwu.and_then(|kwu| fee_at(kwu, p.weight)) == Some(p.fee);
    let rate = |p: &Paid| p.fee as f64 * 4.0 / p.weight.max(1) as f64;
    let ok = stated <= max as f64 && !paid.iter().any(|p| over(&p));
    let other = paid.iter().filter(|p| !pays_stated(p));
    let named = other.clone().find(over).or_else(|| other.max_by(|a, b| rate(a).total_cmp(&rate(b))));
    let detail = match named {
        None => format!("{stated} sat/vB, at most {max}"),
        Some(p) => format!(
            "transaction {} pays {} sat/vB, {} sats of fee for {} weight units at most once signed, where {max} sat/vB \
             allow {}; the plan states {stated}",
            p.n,
            decimal(rate(p)),
            p.fee,
            p.weight,
            allowed(p),
        ),
    };
    (ok, detail)
}

/// The audit log's event for an evaluation made at `step` (`check`, `psbt` or `finalize`): the same
/// from `bmk`, `bmk-custody` and the local API.
pub fn checked_event(e: &Evaluation, step: &str) -> Value {
    json!({
        "kind": "plan-checked",
        "step": step,
        "plan": e.plan_digest,
        "ok": e.ok(),
        "approved_by": e.plan_quorum.approved_by,
        "failed": e.checks.iter().filter(|k| !k.ok).map(|k| k.name).collect::<Vec<_>>(),
    })
}
