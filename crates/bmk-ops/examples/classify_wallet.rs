//! A wallet classifies its outputs with the kit: its public descriptors and a chain facts document
//! in, the BIP 362 level of each unspent output out, in the report the `bmk scan` command writes.
//!
//! The data are the migration vector `wpkh-at-rest` of the repository (`vectors/migration/`), copied
//! in `examples/data/wpkh-at-rest.json`: test keys on regtest, and synthetic facts.
//!
//! ```text
//! cargo run -p bmk-ops --example classify_wallet
//! ```

use bmk_ops::scan::ScanRequest;
use serde_json::Value;

/// The migration vector `wpkh-at-rest`.
const CASE: &str = include_str!("data/wpkh-at-rest.json");

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let case: Value = serde_json::from_str(CASE)?;
    let wallet_descriptor = case["descriptors"][0].as_str().ok_or("no descriptor in the data")?.to_string();
    let destination_descriptor = case["destination"].as_str().ok_or("no destination in the data")?.to_string();
    let facts_document = case["facts"].as_str().ok_or("no facts in the data")?.to_string();

    let request = ScanRequest {
        network: "regtest".to_string(),
        // The wallet's public descriptors. A wallet about to migrate adds the descriptor it will
        // receive on, so that the same scan proves its first addresses unused.
        descriptors: vec![wallet_descriptor, destination_descriptor],
        gap_limit: 20,
        // The facts document's exact bytes: the report records their SHA-256.
        facts: facts_document.into_bytes(),
        ..ScanRequest::default()
    };
    let report = bmk_ops::scan::run(&request)?;
    for output in &report.outputs {
        println!(
            "{}  {:>9} sats  {:<16}  {}",
            output.outpoint,
            output.value_sats,
            output.level.as_str(),
            output.action.as_str()
        );
    }

    // The report is the one `bmk scan` writes for the same inputs, byte for byte.
    assert_eq!(report.to_json_pretty(), case["report"].as_str().ok_or("no report in the data")?);
    Ok(())
}
