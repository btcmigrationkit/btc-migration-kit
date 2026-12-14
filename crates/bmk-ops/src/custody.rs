//! The custodian's check: a plan held to a policy, with the approvals given, at a time.

use bmk_custody::engine::Evaluation;
use bmk_custody::policy::Policy;
use serde_json::Value;

use crate::{fail, Failure, EXIT_INPUT};

/// The policy read from its file's bytes, and the evaluation of the plan at the Unix time `at`.
pub fn check(policy: &[u8], approvals: &str, plan: &Value, at: u64) -> Result<(Policy, Evaluation), Failure> {
    let policy = bmk_custody::policy::parse(policy).map_err(|e| fail(EXIT_INPUT, e))?;
    let approvals = bmk_custody::approval::parse_file(approvals).map_err(|e| fail(EXIT_INPUT, e))?;
    let evaluation = bmk_custody::engine::evaluate(&policy, &approvals, plan, at).map_err(|e| fail(EXIT_INPUT, e))?;
    Ok((policy, evaluation))
}

/// The log event of a check, made at `step` (psbt, finalize or check).
pub use bmk_custody::engine::checked_event;

/// The lines of a refusal, which the local API's error gives: the failed checks, then the two
/// quorums.
pub fn report_lines(e: &Evaluation) -> Vec<String> {
    let mut out: Vec<String> =
        e.checks.iter().filter(|k| !k.ok).map(|k| format!("FAIL {}: {}", k.name, k.detail)).collect();
    out.extend(quorum_lines(e));
    out
}

/// The lines `bmk psbt` and `bmk finalize` print for an evaluation, as `bmk-custody check` prints
/// them: every check, held or not, then the two quorums.
pub fn check_lines(e: &Evaluation) -> Vec<String> {
    let mut out: Vec<String> =
        e.checks.iter().map(|k| format!("{} {}: {}", if k.ok { "ok  " } else { "FAIL" }, k.name, k.detail)).collect();
    out.extend(quorum_lines(e));
    out
}

/// The two quorums, the policy's and the plan's, held or not.
fn quorum_lines(e: &Evaluation) -> Vec<String> {
    [("policy", &e.policy_quorum), ("plan", &e.plan_quorum)]
        .into_iter()
        .map(|(what, q)| {
            format!(
                "{} {what} approved by {} of {} needed: {}",
                if q.met() { "ok  " } else { "FAIL" },
                q.approved_by.len(),
                q.needed,
                q.approved_by.join(", ")
            )
        })
        .collect()
}
