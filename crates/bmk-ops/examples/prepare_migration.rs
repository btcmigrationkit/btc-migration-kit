//! A wallet prepares a migration with the kit: from the report of its scan, the plan (which outputs
//! move, to which unused address of its destination, at what fee), the unsigned PSBT for its signer
//! with the QR codes that signer reads, then the signer's answer: its signatures verified and the
//! transaction held to the plan, ready for the wallet to broadcast. Once it is confirmed, the check
//! that every planned output arrived. The kit holds no key, signs nothing and broadcasts nothing.
//!
//! The data are the migration vector `wpkh-at-rest` of the repository (`vectors/migration/`), copied
//! in `examples/data/wpkh-at-rest.json`: the signer's answer is the one the vector holds, signed
//! with a test key on regtest.
//!
//! ```text
//! cargo run -p bmk-ops --example prepare_migration
//! ```

use bmk_ops::migrate::{after, answer, fee_rate, finalize, plan, psbts, read_plan, signer, PlanRequest};
use bmk_ops::scan::ScanRequest;
use serde_json::Value;

/// The migration vector `wpkh-at-rest`.
const CASE: &str = include_str!("data/wpkh-at-rest.json");

/// A text of the example's data.
fn text<'a>(value: &'a Value, what: &str) -> Result<&'a str, String> {
    value.as_str().ok_or_else(|| format!("no {what} in the data"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let case: Value = serde_json::from_str(CASE)?;
    let wallet = vec![text(&case["descriptors"][0], "descriptor")?.to_string()];
    let destination = text(&case["destination"], "destination")?.to_string();
    let facts_document = text(&case["facts"], "facts")?;
    let signer_answer = text(&case["answers"][0][0], "answer")?;
    let report_after_confirmation = text(&case["after"]["report"], "report after")?;
    let previous_transactions: String = case["prev_txs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|tx| format!("{tx}\n"))
        .collect();

    // The scan of the wallet and of its destination, as in the example classify_wallet.
    let request = ScanRequest {
        network: "regtest".to_string(),
        descriptors: vec![wallet[0].clone(), destination.clone()],
        gap_limit: 20,
        facts: facts_document.as_bytes().to_vec(),
        ..ScanRequest::default()
    };
    let report = bmk_ops::scan::run(&request)?.to_value();

    // The plan: the outputs whose key is on the chain move to the first index of the destination
    // that the facts show unused; the outputs that only need care when spent stay.
    let planned = plan(&PlanRequest {
        network: "regtest",
        report: &report,
        // The facts' exact text: its SHA-256 must be the one the report records.
        facts: facts_document,
        descriptors: &wallet,
        destination: &destination,
        fee_rate: fee_rate("2")?, // sat/vB, as a person writes it (0.5 too)
        max_fee: 10_000,          // sats, per transaction
        per_cluster: false,
        include_small: false,
        labels: None,
        // A complete history here; facts read from a server need the person's acceptance.
        accept_partial_history: false,
        earlier_plans: &[],
    })?;
    println!(
        "plan: {} transaction(s), {} output(s) moving, {} kept",
        planned.transactions, planned.moving, planned.kept
    );
    let plan_file = read_plan(planned.value)?;

    // The unsigned PSBT for the wallet's signer, here a Jade, which reads animated UR codes. A
    // legacy or segwit v0 input needs its full previous transaction: one per line, in hex.
    let written = psbts(&plan_file, Some(previous_transactions.as_str()), signer("jade")?)?;
    let psbt = &written[0];
    if let Some((kind, parts)) = &psbt.qr {
        println!(
            "transaction 0: {} input(s), {} bytes, shown as {} {kind} frames",
            psbt.inputs,
            psbt.bytes.len(),
            parts.len()
        );
    }

    // The signer's answer comes back as a file, a paste, or its QR parts one per line. Only its
    // signatures are kept, each one verified, and the transaction is held to the plan.
    let ours = answer(&psbt.bytes)?;
    let signed = answer(signer_answer.as_bytes())?;
    let finalized = finalize(&plan_file, 0, &ours, &[signed])?;
    let txid = finalized.tx.compute_txid();
    println!("finalized: {txid}, {} checks held; the wallet broadcasts it", finalized.checks.len());

    // Once the transaction is confirmed: a new scan, and the check that every planned output arrived.
    let report_after: Value = serde_json::from_str(report_after_confirmation)?;
    let check = after(&plan_file, &report, &report_after, 6)?;
    println!("after: {}", if check.ok() { "every check held" } else { "a check failed" });

    // The same PSBT and transaction as the migration vector; the UR frames read back give the PSBT.
    assert_eq!(bmk_transport::to_base64(&psbt.bytes), text(&case["psbts"][0]["base64"], "PSBT")?);
    let (_, frames) = psbt.qr.as_ref().ok_or("no QR frames for a Jade")?;
    assert_eq!(answer(frames.join("\n").as_bytes())?, ours);
    assert_eq!(txid.to_string(), text(&case["finalized"][0]["txid"], "txid")?);
    assert!(check.ok());
    Ok(())
}
