//! A plan held to a policy, before its PSBTs are written and before its transactions are
//! broadcast. Every check is reported, held or not; the plan passes only when all hold.
//!
//! The limits are read from what the plan states (its context's destination, each transaction's
//! inputs, outputs and fee), and one check holds those statements to the transactions themselves:
//! a plan whose unsigned transaction pays another script than its destination, or spends or pays
//! other amounts than it lists, is refused, digest or not.

use std::str::FromStr as _;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::Transaction;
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

    // A whole number of sat/vB, or a decimal (0.5): a plan's rate may be below 1 sat/vB.
    let rate = ctx["fee_rate_sat_vb"].as_f64().filter(|r| r.is_finite() && *r >= 0.0);
    add(
        "the fee rate is under the policy's",
        rate.is_some_and(|r| r <= policy.limits.max_feerate_sat_vb as f64),
        match rate {
            Some(r) => format!("{r} sat/vB, at most {}", policy.limits.max_feerate_sat_vb),
            None => format!("no fee rate in the plan's context, at most {}", policy.limits.max_feerate_sat_vb),
        },
    );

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
