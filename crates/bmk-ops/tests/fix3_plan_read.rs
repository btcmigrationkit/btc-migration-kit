//! Correction of audit 3 (decoders), n° 14: `read_plan` holds every amount, and the sums of each
//! transaction's inputs and outputs, to the 21 million bitcoin there are, and an output index to a
//! derivation index (one past 2^32 was cut to another). The audit's own test is
//! `audit3_plan_read.rs::breaking_a_plan_that_states_an_input_of_more_than_21_million_btc_is_refused`;
//! the checked sum of `bmk_finalize` is held in `crates/bmk-finalize/tests/fix3_fee_sum.rs`.
//!
//!   PASSING   a plan whose inputs add up to exactly the bitcoin there are is read
//!   BREAKING  an output index past 2^32, inputs that add up past the bitcoin there are, and an
//!             output above them are refused, each by name
//!   NEUTRAL   every plan of the vectors is read with the amounts and indexes it states
//!   INVERSE   the same changes without the digest made again are refused by the digest
//!   DERIVED   whatever plan is read, among 2,000 of amounts drawn up to 2^64, each transaction's
//!             inputs and outputs add up within the bitcoin there are

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::{Amount, Transaction};
use bmk_ops::migrate::read_plan;
use serde_json::{json, Value};

/// The 21 million bitcoin there are, in sats (`Amount::MAX_MONEY`, held equal below).
const MAX: u64 = 21_000_000 * 100_000_000;

fn plans() -> Vec<(String, Value)> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON");
    v["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter_map(|c| {
            let text = c["plan"]["text"].as_str()?;
            Some((c["id"].as_str().expect("id").to_string(), serde_json::from_str(text).expect("plan")))
        })
        .collect()
}

/// A plan of two inputs or more in its first transaction (the first such plan of the vectors).
fn two_inputs() -> Value {
    plans()
        .into_iter()
        .map(|(_, p)| p)
        .find(|p| p["transactions"][0]["inputs"].as_array().is_some_and(|i| i.len() >= 2))
        .expect("a plan of two inputs")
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

fn redigested(mut v: Value) -> Value {
    v.as_object_mut().expect("object").remove("digest");
    let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&v).as_bytes()).to_string();
    v["digest"] = json!(digest);
    v
}

/// `plan` with the values of its first transaction's first two inputs set to `values`.
fn with_inputs(plan: &Value, values: [u64; 2]) -> Value {
    let mut v = plan.clone();
    for (i, value) in values.iter().enumerate() {
        v["transactions"][0]["inputs"][i]["value_sats"] = json!(value);
    }
    v
}

/// `plan` with its first transaction's first output paying `value` sats (its script kept).
fn with_output(plan: &Value, value: u64) -> Value {
    let mut v = plan.clone();
    let mut tx: Transaction =
        deserialize_hex(v["transactions"][0]["unsigned_tx"].as_str().expect("tx")).expect("transaction");
    tx.output[0].value = Amount::from_sat(value);
    v["transactions"][0]["unsigned_tx"] = json!(serialize_hex(&tx));
    v
}

/// `plan` with its first transaction's first output's index moved by 2^32.
fn with_index_past(plan: &Value) -> Value {
    let mut v = plan.clone();
    let index = v["transactions"][0]["outputs"][0]["index"].as_u64().expect("index");
    v["transactions"][0]["outputs"][0]["index"] = json!(index + (1u64 << 32));
    v
}

fn refusal(plan: Value) -> String {
    match read_plan(plan) {
        Ok(_) => panic!("read"),
        Err(e) => e.message,
    }
}

#[test]
fn passing_a_plan_whose_inputs_add_up_to_exactly_the_bitcoin_there_are_is_read() {
    assert_eq!(Amount::MAX_MONEY.to_sat(), MAX);
    let read = read_plan(redigested(with_inputs(&two_inputs(), [MAX - 1, 1]))).expect("read");
    let values: Vec<u64> = read.txs[0].inputs.iter().take(2).map(|(_, prevout, _)| prevout.value.to_sat()).collect();
    assert_eq!(values, [MAX - 1, 1]);
}

#[test]
fn breaking_an_index_past_2_32_inputs_past_the_bitcoin_there_are_and_an_output_above_them_are_refused() {
    let plan = two_inputs();
    for (what, changed, message) in [
        ("an index past 2^32", with_index_past(&plan), "plan refused: an output without its destination index"),
        (
            "one input above",
            with_inputs(&plan, [MAX + 1, 1]),
            "plan refused: an input of more than the 21 million bitcoin there are",
        ),
        (
            "two that add up past",
            with_inputs(&plan, [MAX, 1]),
            "plan refused: inputs that add up to more than the 21 million bitcoin there are",
        ),
        (
            "an output above",
            with_output(&plan, MAX + 1),
            "plan refused: outputs that pay more than the 21 million bitcoin there are",
        ),
    ] {
        assert_eq!(refusal(redigested(changed)), message, "{what}");
    }
}

#[test]
fn neutral_every_plan_of_the_vectors_is_read_with_the_amounts_and_indexes_it_states() {
    let all = plans();
    assert!(all.len() >= 10, "{} plans", all.len());
    for (id, plan) in all {
        let read = read_plan(plan.clone()).unwrap_or_else(|e| panic!("{id}: {}", e.message));
        for (t, tx) in read.txs.iter().enumerate() {
            let stated = &plan["transactions"][t];
            let values: Vec<u64> = tx.inputs.iter().map(|(_, prevout, _)| prevout.value.to_sat()).collect();
            let listed: Vec<u64> = stated["inputs"]
                .as_array()
                .expect("inputs")
                .iter()
                .map(|i| i["value_sats"].as_u64().expect("v"))
                .collect();
            assert_eq!(values, listed, "{id}");
            let indexes: Vec<u64> = stated["outputs"]
                .as_array()
                .expect("outputs")
                .iter()
                .map(|o| o["index"].as_u64().expect("i"))
                .collect();
            assert_eq!(tx.output_indexes.iter().map(|i| u64::from(*i)).collect::<Vec<_>>(), indexes, "{id}");
            assert_eq!(Some(tx.fee.to_sat()), stated["fee_sats"].as_u64(), "{id}");
        }
    }
}

#[test]
fn inverse_the_same_changes_without_the_digest_made_again_are_refused_by_the_digest() {
    let plan = two_inputs();
    for changed in [with_index_past(&plan), with_inputs(&plan, [MAX, 1]), with_output(&plan, MAX + 1)] {
        assert_eq!(
            refusal(changed),
            "plan refused: its digest is not the SHA-256 of its content: it was changed after it was made"
        );
    }
}

#[test]
fn derived_whatever_plan_is_read_adds_up_within_the_bitcoin_there_are() {
    let plan = two_inputs();
    let mut x: u64 = 0x00f1_c3d0_de00_0014;
    let mut next = || {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    let (mut read, mut refused) = (0, 0);
    for _ in 0..2_000 {
        let mut draw = || match next() % 8 {
            0 => 0,
            1 => 1,
            2 => MAX / 2,
            3 => MAX - 1,
            4 => MAX,
            5 => MAX + 1,
            6 => u64::MAX,
            _ => next() % (MAX + 2),
        };
        let (a, b, out) = (draw(), draw(), draw());
        let changed = with_output(&with_inputs(&plan, [a, b]), out);
        match read_plan(redigested(changed)) {
            Ok(p) => {
                read += 1;
                for tx in &p.txs {
                    let sum_in =
                        tx.inputs.iter().try_fold(0u64, |s, (_, prevout, _)| s.checked_add(prevout.value.to_sat()));
                    let sum_out = tx.unsigned.output.iter().try_fold(0u64, |s, o| s.checked_add(o.value.to_sat()));
                    assert!(sum_in.is_some_and(|s| s <= MAX) && sum_out.is_some_and(|s| s <= MAX), "{a} {b} {out}");
                }
            }
            Err(_) => refused += 1,
        }
    }
    assert!(read > 100 && refused > 100, "{read} read, {refused} refused");
}
