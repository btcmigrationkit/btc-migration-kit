//! The custodian's check: a plan held to a policy, with the approvals given, at a time.

use bmk_custody::engine::Evaluation;
use bmk_custody::policy::Policy;
use serde_json::Value;

use crate::{fail, Failure, EXIT_INPUT};

/// The policy read from its file's bytes, and the evaluation of the plan at the Unix time `at`.
///
/// # Errors
///
/// A [`Failure`](crate::Failure): the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn check(policy: &[u8], approvals: &str, plan: &Value, at: u64) -> Result<(Policy, Evaluation), Failure> {
    let refused = |problem: String| fail(EXIT_INPUT, problem);
    let policy = bmk_custody::policy::parse(policy).map_err(refused)?;
    let approvals = bmk_custody::approval::parse_file(approvals).map_err(refused)?;
    let evaluation = bmk_custody::engine::evaluate(&policy, &approvals, plan, at).map_err(refused)?;
    Ok((policy, evaluation))
}

/// The log event of a check, made at `step` (psbt, finalize or check).
pub use bmk_custody::engine::checked_event;

/// The lines `bmk psbt` and `bmk finalize` print for an evaluation, as `bmk-custody check` prints
/// them: every check, held or not, then the two quorums. One function for the three programs.
pub use bmk_custody::engine::check_lines;

/// The lines of a refusal, which the local API's error gives: the failed checks, then the two
/// quorums, in the words of [`check_lines`].
#[must_use]
pub fn report_lines(evaluation: &Evaluation) -> Vec<String> {
    let mut lines: Vec<String> = evaluation
        .checks
        .iter()
        .filter(|check| !check.ok)
        .map(|check| format!("FAIL {}: {}", check.name, check.detail))
        .collect();
    lines.extend(bmk_custody::engine::quorum_lines(evaluation));
    lines
}
