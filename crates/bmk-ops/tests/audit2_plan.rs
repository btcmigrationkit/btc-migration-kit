//! Security audit of 2026-12-13 (second): a plan file read by `bmk psbt`, `bmk finalize` and the API.
//! Five test classes.
//!
//! `read_plan` held each input the plan lists to its unsigned transaction, in order, but not the
//! number of them: a transaction spending one more output than the plan lists was read, the extra
//! input signed by a signer that owns it, and its whole amount paid as fee, since the fee check
//! adds the amounts of the listed inputs only. The custodian's gate refused such a plan; a run
//! without `--policy` did not. Was RED on 0.1.1 (bmk-ops), fixed.

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::{OutPoint, Transaction, TxIn, Txid};
use serde_json::{json, Value};

fn vectors() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON")
}

fn plans() -> Vec<(String, Value)> {
    vectors()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter_map(|c| {
            let text = c["plan"]["text"].as_str()?;
            Some((c["id"].as_str().expect("id").to_string(), serde_json::from_str(text).expect("plan")))
        })
        .collect()
}

/// JSON with object keys sorted and no white space: the form a plan's digest is taken of.
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let body: Vec<String> =
                keys.iter().map(|k| format!("{}:{}", Value::String((*k).clone()), canonical(&m[*k]))).collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

/// `plan` with its first transaction changed by `change`, its digest made again: what anyone who can
/// write the plan file can do.
fn rewritten(plan: &Value, change: impl Fn(&mut Transaction, &mut Value)) -> Value {
    let mut v = plan.clone();
    let mut tx: Transaction = deserialize_hex(v["transactions"][0]["unsigned_tx"].as_str().expect("tx")).expect("tx");
    change(&mut tx, &mut v["transactions"][0]);
    v["transactions"][0]["unsigned_tx"] = json!(serialize_hex(&tx));
    v.as_object_mut().expect("object").remove("digest");
    let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&v).as_bytes()).to_string();
    v["digest"] = json!(digest);
    v
}

fn extra_input(tx: &mut Transaction, _: &mut Value) {
    tx.input.push(TxIn {
        previous_output: OutPoint { txid: Txid::from_byte_array([0x42; 32]), vout: 7 },
        sequence: tx.input[0].sequence,
        ..TxIn::default()
    });
}

#[test]
fn passing_every_plan_of_the_vectors_reads_and_lists_every_input_it_spends() {
    let all = plans();
    assert!(all.len() >= 8);
    for (id, plan) in all {
        let p = bmk_ops::migrate::read_plan(plan).unwrap_or_else(|e| panic!("{id}: {e}"));
        for t in &p.txs {
            assert_eq!(t.inputs.len(), t.unsigned.input.len(), "{id}");
        }
    }
}

#[test]
fn breaking_a_plan_whose_transaction_spends_an_input_it_does_not_list_is_refused() {
    for (id, plan) in plans() {
        let spoiled = rewritten(&plan, extra_input);
        let e = bmk_ops::migrate::read_plan(spoiled).err().unwrap_or_else(|| panic!("{id}: read"));
        assert_eq!(e.code, bmk_ops::EXIT_INPUT, "{id}");
        assert_eq!(e.message, "plan refused: its inputs are not those of its unsigned transaction", "{id}");
    }
}

#[test]
fn neutral_a_plan_rewritten_without_changing_its_transaction_reads_the_same() {
    let (_, plan) = plans().remove(0);
    let same = rewritten(&plan, |_, _| {});
    assert_eq!(same, plan, "the digest made again is the plan's own");
    let a = bmk_ops::migrate::read_plan(plan).expect("read");
    let b = bmk_ops::migrate::read_plan(same).expect("read");
    assert_eq!(a.txs[0].unsigned, b.txs[0].unsigned);
    assert_eq!(a.txs[0].fee, b.txs[0].fee);
}

#[test]
fn inverse_a_plan_that_lists_an_input_its_transaction_does_not_spend_is_refused_too() {
    let (_, plan) = plans().remove(0);
    let spoiled = rewritten(&plan, |_, t| {
        let mut inputs = t["inputs"].as_array().expect("inputs").clone();
        inputs.push(inputs[0].clone());
        t["inputs"] = json!(inputs);
    });
    let e = bmk_ops::migrate::read_plan(spoiled).err().expect("refused");
    assert!(e.message.contains("its inputs are not those of its unsigned transaction"), "{}", e.message);
}

/// The custodian's gate refused the same plan already: the two now agree.
#[test]
fn derived_the_custodian_s_gate_and_the_plan_reader_refuse_the_same_extra_input() {
    let (_, plan) = plans().into_iter().find(|(id, _)| id == "wpkh-at-rest").expect("case");
    let spoiled = rewritten(&plan, extra_input);
    assert!(bmk_ops::migrate::read_plan(spoiled.clone()).is_err());
    let policy = bmk_custody::policy::parse(
        serde_json::to_string(&json!({
            "format": "custody-policy/1",
            "network": "regtest",
            "limits": { "max_sats_per_tx": 1_000_000_000, "max_sats_per_batch": 1_000_000_000, "max_feerate_sat_vb": 1_000,
                        "max_fee_sats_per_tx": 1_000_000, "windows_utc": [] },
            "destinations": { "allowed_descriptors": [spoiled["context"]["destination"]] },
            "approvals": { "policy_quorum": 1, "plan_quorum": 1,
                           "approvers": [{ "name": "A", "key": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" }] },
        }))
        .expect("policy")
        .as_bytes(),
    )
    .expect("policy");
    let e = bmk_custody::engine::evaluate(&policy, &[], &spoiled, 0).expect("evaluated");
    let stated = e.checks.iter().find(|c| c.name == bmk_custody::engine::TRANSACTIONS_AS_STATED).expect("check");
    assert!(!stated.ok && stated.detail.contains("spends other outputs than it lists"), "{stated:?}");
}
