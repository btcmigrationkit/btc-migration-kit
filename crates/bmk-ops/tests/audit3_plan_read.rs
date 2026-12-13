//! Audit 3 (decoders): a plan file as whoever can write it makes it, read by `bmk psbt`,
//! `bmk finalize` and the API. A plan's digest is no signature: every change below is made with the
//! digest made again.
//!
//!   PASSING   every plan of the vectors is read, and the PSBTs written for it carry its transactions
//!   BREAKING  a plan that states an input of more than 21 million BTC is refused (RED)
//!   NEUTRAL   plans of arbitrary content are refused or read, never a panic
//!   INVERSE   the same changes without the digest made again are all refused by the digest
//!   DERIVED   whatever plan is read, the PSBTs written for it carry its transactions and no other

use bitcoin::hashes::Hash as _;
use bmk_ops::migrate::{psbts, read_plan, signer};
use serde_json::{json, Value};

fn vectors() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON")
}

/// The plans of the vectors with what `bmk psbt` reads beside them: (id, plan, previous
/// transactions, signer).
fn cases() -> Vec<(String, Value, String, String)> {
    vectors()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|c| c["psbts"].is_array())
        .map(|c| {
            let plan = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
            let prev: String = c["prev_txs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|t| format!("{t}\n"))
                .collect();
            (c["id"].as_str().expect("id").to_string(), plan, prev, c["signer"].as_str().expect("signer").to_string())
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

fn redigested(mut v: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.remove("digest");
        let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&v).as_bytes()).to_string();
        v["digest"] = json!(digest);
    }
    v
}

/// The transactions of the PSBTs `bmk psbt` writes for `plan`, when it writes them.
fn written(plan: &bmk_ops::migrate::PlanFile, prev: &str, signer_name: &str) -> Option<Vec<bitcoin::Transaction>> {
    let out = psbts(plan, Some(prev), signer(signer_name).ok()?).ok()?;
    Some(
        out.iter()
            .map(|w| {
                let v0 = bmk_psbt::convert(&w.bytes, bmk_psbt::PsbtVersion::V0, true).expect("version 0");
                bitcoin::psbt::Psbt::deserialize(&v0.bytes).expect("PSBT").unsigned_tx
            })
            .collect(),
    )
}

#[test]
fn passing_every_plan_of_the_vectors_is_read_and_its_psbts_carry_its_transactions() {
    let cases = cases();
    assert!(cases.len() >= 8, "{}", cases.len());
    for (id, plan, prev, signer_name) in &cases {
        let read = read_plan(plan.clone()).unwrap_or_else(|e| panic!("{id}: {}", e.message));
        let txs = written(&read, prev, signer_name).unwrap_or_else(|| panic!("{id}: no PSBT"));
        assert_eq!(txs, read.txs.iter().map(|t| t.unsigned.clone()).collect::<Vec<_>>(), "{id}");
        // The plan made again from its own content reads the same.
        assert_eq!(redigested(plan.clone()), *plan, "{id}");
    }
}

// RED: `read_plan` takes any number of 64 bits for an input's `value_sats` (and holds neither one
// value nor their sum to the 21 million BTC there are), where the facts' reader refuses a value or
// a total above it (bmk-core facts_json.rs:615-620). The values then reach sums that are not
// checked: `bmk_finalize`'s fee is `Amount::sum` of them (bitcoin-units 0.1.102, amount.rs:1204: a
// plain `u64` sum), which panics in a build that checks overflows and wraps in the release build,
// whose profile does not ask for the check (bmk-custody/tests/audit3_custody.rs,
// `derived_the_release_profile_checks_integer_overflows`).
// Severity: LOW (no wrong transaction found to pass: a signature commits to its input's amount, a
// legacy input's amount is proven by its previous transaction since audit 2, and the custodian's
// gate adds with checks).
// Proposed fix: in `read_plan`, refuse an input or an output above `Amount::MAX_MONEY`, and a
// transaction whose inputs add up to more; use `checked_add` for the fee in `bmk_finalize`.
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_a_plan_that_states_an_input_of_more_than_21_million_btc_is_refused() {
    let (_, plan, _, _) = cases().remove(0);
    let mut accepted = Vec::new();
    for value in [2_100_000_000_000_001u64, 1 << 63, u64::MAX] {
        let mut v = plan.clone();
        v["transactions"][0]["inputs"][0]["value_sats"] = json!(value);
        v["transactions"][0]["inputs"][1]["value_sats"] = json!(value);
        if let Ok(read) = read_plan(redigested(v)) {
            let stated: Vec<u64> = read.txs[0].inputs.iter().map(|(_, prevout, _)| prevout.value.to_sat()).collect();
            accepted.push(format!("{stated:?}"));
        }
    }
    assert!(accepted.is_empty(), "plans read with inputs of: {}", accepted.join("; "));
}

/// A small generator of the tests' arbitrary inputs (xorshift64*): the same on every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Every place of `v` that holds a text or a number, as the path to it.
fn leaves(v: &Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                at.push(k.clone());
                leaves(x, at, out);
                at.pop();
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                at.push(i.to_string());
                leaves(x, at, out);
                at.pop();
            }
        }
        _ => out.push(at.clone()),
    }
}

fn place<'a>(v: &'a mut Value, path: &[String]) -> &'a mut Value {
    path.iter().fold(v, |v, k| match k.parse::<usize>() {
        Ok(i) if v.is_array() => &mut v[i],
        _ => &mut v[k.as_str()],
    })
}

/// `plan` with one to three of its texts and numbers changed, or a member moved, removed or
/// repeated from another place.
fn changed(plan: &Value, r: &mut Random) -> Value {
    const NUMBERS: [u64; 9] = [0, 1, 545, 546, 4_294_967_295, 4_294_967_296, 2_100_000_000_000_000, 1 << 63, u64::MAX];
    let mut v = plan.clone();
    for _ in 0..1 + r.below(3) {
        let mut all = Vec::new();
        leaves(&v, &mut Vec::new(), &mut all);
        let path = all[r.below(all.len())].clone();
        let other = all[r.below(all.len())].clone();
        let other_value = place(&mut v, &other).clone();
        let leaf = place(&mut v, &path);
        *leaf = match (&*leaf, r.below(6)) {
            (_, 0) => other_value,
            (_, 1) => Value::Null,
            (Value::String(s), 2) if !s.is_empty() => {
                // A hex or text change of one character: another transaction, script or outpoint.
                let mut b = s.clone().into_bytes();
                let at = r.below(b.len());
                b[at] = b"0123456789abcdef:,)(/*h'"[r.below(24)];
                json!(String::from_utf8_lossy(&b))
            }
            (Value::String(s), 3) => json!(s[..s.char_indices().nth(r.below(s.len() + 1)).map_or(s.len(), |c| c.0)]),
            (Value::String(s), _) => json!(format!("{s}{s}")),
            (_, 2) => json!(-1),
            (_, 3) => json!(0.5),
            _ => json!(NUMBERS[r.below(NUMBERS.len())]),
        };
    }
    v
}

#[test]
fn neutral_plans_of_arbitrary_content_are_refused_or_read_and_what_is_read_gives_psbts_of_its_own_transactions() {
    let cases = cases();
    let mut r = Random(0x00a3_d1c0_de00_0003);
    let (mut read, mut refused, mut psbts_written, mut by_digest) = (0u32, 0u32, 0u32, 0u32);
    for round in 0..3_000 {
        let (id, plan, prev, signer_name) = &cases[r.below(cases.len())];
        let v = changed(plan, &mut r);
        // INVERSE: the change alone, its digest left as it was, never passes (unless it changed nothing).
        if v != *plan {
            assert!(read_plan(v.clone()).is_err(), "round {round}, {id}: a changed plan read under its old digest");
            by_digest += 1;
        }
        let v = redigested(v);
        let outcome = std::panic::catch_unwind(|| match read_plan(v.clone()) {
            Err(_) => None,
            Ok(p) => {
                // DERIVED: what the signer is given is the transactions the plan read holds.
                let txs = written(&p, prev, signer_name);
                if let Some(txs) = &txs {
                    assert_eq!(*txs, p.txs.iter().map(|t| t.unsigned.clone()).collect::<Vec<_>>());
                    for (tx, planned) in txs.iter().zip(&p.txs) {
                        assert_eq!(tx.input.len(), planned.inputs.len());
                        for (o, index) in tx.output.iter().zip(&planned.output_indexes) {
                            let script = p.destination.at_derivation_index(*index).expect("index").script_pubkey();
                            assert_eq!(o.script_pubkey, script, "an output that does not pay the destination");
                        }
                    }
                }
                Some(txs.is_some())
            }
        });
        match outcome {
            Ok(None) => refused += 1,
            Ok(Some(wrote)) => {
                read += 1;
                psbts_written += u32::from(wrote);
            }
            Err(_) => {
                panic!("round {round}, {id}: a panic, or a PSBT that is not the plan's, on: {:.800}", v.to_string())
            }
        }
    }
    // The generator reaches every side: plans refused, plans read, PSBTs written.
    assert!(read > 150 && refused > 500 && psbts_written > 50 && by_digest > 2_500, "{read} {refused} {psbts_written}");
}
