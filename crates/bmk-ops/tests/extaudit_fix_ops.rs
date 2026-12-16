//! The single correction pass of the 2026-12-16 audit (CUST.md, BMK-CUST-24/25, the split of
//! `migrate.rs`): a plan built by hand whose transaction lists fewer inputs or outputs than it has
//! is refused by `psbts`, where the PSBT was read past its end (a panic).

use std::path::Path;

use bmk_ops::migrate::{psbts, read_plan, signer};
use serde_json::Value;

fn case(id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("JSON");
    vectors["cases"].as_array().expect("cases").iter().find(|each| each["id"] == id).expect(id).clone()
}

fn previous_transactions(migration: &Value) -> String {
    let listed = migration["prev_txs"].as_array().expect("previous");
    listed.iter().map(|hex| format!("{}\n", hex.as_str().expect("hex"))).collect()
}

fn plan_file(migration: &Value) -> bmk_ops::migrate::PlanFile {
    let value: Value = serde_json::from_str(migration["plan"]["text"].as_str().expect("plan")).expect("plan");
    read_plan(value).expect("a plan of the vectors")
}

#[test]
fn passing_the_plan_read_gives_its_psbts_as_the_vectors_hold_them() {
    let migration = case("wpkh-at-rest");
    let signer = signer(migration["signer"].as_str().expect("signer")).expect("signer");
    let written = psbts(&plan_file(&migration), Some(&previous_transactions(&migration)), signer).expect("PSBTs");
    let base64 =
        bitcoin::base64::Engine::encode(&bitcoin::base64::engine::general_purpose::STANDARD, &written[0].bytes);
    assert_eq!(base64, migration["psbts"][0]["base64"].as_str().expect("base64"));
}

#[test]
fn breaking_a_plan_whose_lists_do_not_match_its_transaction_is_refused_never_a_panic() {
    let migration = case("wpkh-at-rest");
    let signer = signer(migration["signer"].as_str().expect("signer")).expect("signer");
    let previous = previous_transactions(&migration);
    let mut extra_output = plan_file(&migration);
    extra_output.txs[0].output_indexes.push(0);
    let refused = psbts(&extra_output, Some(&previous), signer).err().expect("refused");
    assert!(refused.message.contains("are not the ones it lists"), "{}", refused.message);
    let mut no_input = plan_file(&migration);
    no_input.txs[0].inputs.clear();
    assert!(psbts(&no_input, Some(&previous), signer).is_err());
}
