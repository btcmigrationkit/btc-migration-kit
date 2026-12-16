//! Correction of audit 3 (decoders), n° 1: the custodian's gate holds to `max_feerate_sat_vb` the
//! rate each transaction pays, its fee over the most it can weigh once signed, and the rate the
//! plan's context states. The audit's own test is
//! `audit3_custody.rs::breaking_a_plan_that_states_a_low_fee_rate_and_pays_a_high_one_is_refused_for_its_rate`.
//!
//!   PASSING   every plan of the vectors pays the rate it states, by the gate's own reckoning
//!   BREAKING  a plan whose input has no descriptor that gives its script has no known rate: refused
//!   NEUTRAL   plans made at the limit, of every kind of input, pass in the words of before
//!   INVERSE   a plan that states more than it pays is refused for what it states; one that states
//!             less than it pays, within the limit, passes with what it pays named
//!   DERIVED   the bound is exact to the sat and to the planner's weight: one sat of fee more than
//!             the limit gives that weight is refused, by that check alone

use std::str::FromStr;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Transaction, Txid};
use bmk_core::Level;
use bmk_custody::approval::{Approval, Subject};
use bmk_custody::engine::{evaluate, plan_digest, Evaluation};
use bmk_custody::policy::parse;
use bmk_plan::{Candidate, Destination, Grouping, Options};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const RATE: &str = "the fee rate is under the policy's";

fn secret(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).expect("key")
}

fn xonly(i: u8) -> String {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(i)).x_only_public_key().0.serialize().to_lower_hex_string()
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

fn destination() -> String {
    format!("wpkh({}/0/*)", tpub(2))
}

/// A policy at any time for `network` and `destination`: a million sats a transaction, `max`
/// sat/vB, 250,000 sats of fee at most, one approver (key 11) for the policy and for a plan.
fn policy_bytes(network: &str, destination: &str, max: u64) -> Vec<u8> {
    let v = json!({
        "format": "custody-policy/1",
        "network": network,
        "limits": {
            "max_sats_per_tx": 1_000_000_000,
            "max_sats_per_batch": 1_000_000_000,
            "max_feerate_sat_vb": max,
            "max_fee_sats_per_tx": 250_000,
            "windows_utc": [],
        },
        "destinations": { "allowed_descriptors": [destination] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "Treasury", "key": xonly(11) }] },
    });
    (serde_json::to_string_pretty(&v).expect("json") + "\n").into_bytes()
}

/// The plan held to the policy, both approved by key 11.
fn gate(policy: &[u8], plan: &Value) -> Evaluation {
    let p = parse(policy).expect("policy");
    let approvals = [
        Approval::sign(Subject::Policy(bmk_custody::sha256(policy)), &secret(11)),
        Approval::sign(Subject::Plan(plan_digest(plan).expect("digest")), &secret(11)),
    ];
    evaluate(&p, &approvals, plan, 0).expect("evaluation")
}

fn rate_check(e: &Evaluation) -> (bool, String) {
    let c = e.checks.iter().find(|c| c.name == RATE).expect("the rate's check");
    (c.ok, c.detail.clone())
}

fn failed(e: &Evaluation) -> Vec<&'static str> {
    e.checks.iter().filter(|c| !c.ok).map(|c| c.name).collect()
}

/// A plan of the planner moving one 100,000-sat output of each wallet in `wallets` (the `i`-th at
/// index `i`) in one transaction, at `kwu` sats per 1,000 weight units, whose context states
/// `stated` sat/vB.
fn plan_of(wallets: &[String], kwu: u64, stated: Value) -> Value {
    let candidates: Vec<Candidate> = wallets
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let d = Descriptor::<DescriptorPublicKey>::from_str(w)
                .expect("wallet")
                .at_derivation_index(i as u32)
                .expect("i");
            Candidate {
                outpoint: OutPoint { txid: Txid::from_byte_array([i as u8 + 1; 32]), vout: 0 },
                value: Amount::from_sat(100_000),
                script_pubkey: d.script_pubkey(),
                level: Level::ExposedAtRest,
                descriptor: Some(d),
                cluster: Some(format!("c{i}")),
            }
        })
        .collect();
    let dest = Descriptor::<DescriptorPublicKey>::from_str(&destination()).expect("destination");
    let options = Options {
        fee_rate: FeeRate::from_sat_per_kwu(kwu),
        max_fee: Amount::from_sat(1_000_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    };
    bmk_plan::plan(&candidates, &Destination { descriptor: dest.clone(), first_fresh_index: 0 }, &options)
        .expect("plan")
        .to_value_with(json!({
            "network": "regtest",
            "report_digest": "sha256:00",
            "destination": dest.to_string(),
            "first_fresh_index": 0,
            "fee_rate_sat_vb": stated,
            "max_fee_sats": 1_000_000,
        }))
}

/// One wallet of each kind of input the planner moves.
fn wallets() -> Vec<String> {
    vec![
        format!("wpkh({}/0/*)", tpub(1)),
        format!("sh(wpkh({}/0/*))", tpub(3)),
        format!("wsh(multi(2,{}/0/*,{}/0/*))", tpub(4), tpub(5)),
        format!("tr({}/0/*)", tpub(6)),
        format!("pkh({}/0/*)", tpub(7)),
    ]
}

/// Two outputs of one single-key wallet (seed 1, indexes 0 and 1), as the audit's plans move.
fn two() -> Vec<String> {
    vec![format!("wpkh({}/0/*)", tpub(1)); 2]
}

/// `plan` rewritten by `change`, with the digest of its new content: what anyone can write.
fn rewritten(plan: &Value, change: impl FnOnce(&mut Value)) -> Value {
    let mut p = plan.clone();
    p.as_object_mut().expect("object").remove("digest");
    change(&mut p);
    let digest = sha256::Hash::hash(serde_json::to_string(&p).expect("json").as_bytes()).to_string();
    p["digest"] = json!(digest);
    assert!(bmk_plan::digest_holds(&p), "the rewritten plan carries the digest of its content");
    p
}

fn vectors() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON")
}

#[test]
fn passing_every_plan_of_the_vectors_pays_the_rate_it_states_by_the_gate_s_own_reckoning() {
    let mut seen = 0;
    for c in vectors()["cases"].as_array().expect("cases") {
        let Some(text) = c["plan"]["text"].as_str() else { continue };
        let plan: Value = serde_json::from_str(text).expect("plan");
        let ctx = &plan["context"];
        let policy = policy_bytes(
            ctx["network"].as_str().expect("network"),
            ctx["destination"].as_str().expect("destination"),
            1_000,
        );
        let e = gate(&policy, &plan);
        let stated = ctx["fee_rate_sat_vb"].as_f64().expect("rate");
        assert_eq!(rate_check(&e), (true, format!("{stated} sat/vB, at most 1000")), "{}", c["id"]);
        seen += 1;
    }
    assert!(seen >= 10, "{seen} plans");
}

#[test]
fn breaking_a_plan_whose_input_has_no_descriptor_that_gives_its_script_has_no_known_rate() {
    let policy = policy_bytes("regtest", &destination(), 50);
    let honest = plan_of(&two(), 500, json!(2));
    assert!(gate(&policy, &honest).ok(), "{:?}", gate(&policy, &honest).checks);
    let other = Descriptor::<DescriptorPublicKey>::from_str(&format!("wsh(multi(1,{}/0/*))", tpub(9)))
        .expect("d")
        .at_derivation_index(0)
        .expect("0")
        .to_string();
    for (what, descriptor) in [("another script's descriptor", json!(other)), ("no descriptor", Value::Null)] {
        let forged = rewritten(&honest, |p| p["transactions"][0]["inputs"][0]["descriptor"] = descriptor.clone());
        let e = gate(&policy, &forged);
        assert_eq!(failed(&e), vec![RATE], "{what}: {:?}", e.checks);
        let (_, detail) = rate_check(&e);
        assert_eq!(
            detail,
            "transaction 0: input 0 without a descriptor that gives its script: the rate it pays is not known, at most 50",
            "{what}"
        );
    }
}

#[test]
fn neutral_plans_made_at_the_limit_of_every_kind_of_input_pass_in_the_words_of_before() {
    let policy = policy_bytes("regtest", &destination(), 50);
    let all = wallets();
    let mut plans: Vec<(String, Value)> = all
        .iter()
        .map(|w| (w.split('(').next().expect("kind").to_string(), plan_of(std::slice::from_ref(w), 12_500, json!(50))))
        .collect();
    plans.push(("every kind in one transaction".to_string(), plan_of(&all, 12_500, json!(50))));
    for (kind, plan) in &plans {
        let e = gate(&policy, plan);
        assert!(e.ok(), "{kind}: {:?}", e.checks);
        assert_eq!(rate_check(&e), (true, "50 sat/vB, at most 50".to_string()), "{kind}");
    }
}

#[test]
fn inverse_a_plan_that_states_more_than_it_pays_is_refused_and_one_that_states_less_names_what_it_pays() {
    let policy = policy_bytes("regtest", &destination(), 50);
    // Made at 2 sat/vB, stated 60: the statement is above the limit, refused as before.
    let e = gate(&policy, &plan_of(&two(), 500, json!(60)));
    let (ok, detail) = rate_check(&e);
    assert!(!ok && failed(&e) == vec![RATE], "{:?}", e.checks);
    assert!(
        detail.starts_with("transaction 0 pays 2 sat/vB, ") && detail.ends_with("; the plan states 60"),
        "{detail}"
    );
    // Made at 40 sat/vB, stated 2: within the limit, held, and what it pays is named.
    let e = gate(&policy, &plan_of(&two(), 10_000, json!(2)));
    let (ok, detail) = rate_check(&e);
    assert!(ok && e.ok(), "{:?}", e.checks);
    assert!(
        detail.starts_with("transaction 0 pays 40 sat/vB, ") && detail.ends_with("; the plan states 2"),
        "{detail}"
    );
}

#[test]
fn derived_one_sat_of_fee_more_than_the_limit_gives_the_planner_s_weight_is_refused_by_that_check_alone() {
    let policy = policy_bytes("regtest", &destination(), 50);
    let at_limit = plan_of(&two(), 12_500, json!(50));
    assert!(gate(&policy, &at_limit).ok(), "{:?}", gate(&policy, &at_limit).checks);
    let t = &at_limit["transactions"][0];
    let weight = t["weight_max"].as_u64().expect("the planner's weight");
    let fee = t["fee_sats"].as_u64().expect("fee");
    // BMK-PLAN-14: 50 sat/vB on the virtual size rounded up, as the planner pays it.
    let virtual_size_max = weight.div_ceil(4);
    let allowed = 50 * virtual_size_max;
    assert_eq!(fee, allowed, "made at the limit");
    // One sat taken from the first output: the fee it states and the list of outputs follow, so
    // the transaction is the one the plan states, and only its rate is above the limit.
    let over = rewritten(&at_limit, |p| {
        let mut tx: Transaction =
            deserialize_hex(p["transactions"][0]["unsigned_tx"].as_str().expect("tx")).expect("tx");
        tx.output[0].value -= Amount::from_sat(1);
        p["transactions"][0]["unsigned_tx"] = json!(serialize_hex(&tx));
        p["transactions"][0]["outputs"][0]["value_sats"] = json!(tx.output[0].value.to_sat());
        p["transactions"][0]["fee_sats"] = json!(fee + 1);
    });
    let e = gate(&policy, &over);
    assert_eq!(failed(&e), vec![RATE], "{:?}", e.checks);
    let (_, detail) = rate_check(&e);
    assert!(
        detail.contains(&format!("{} sats of fee for {weight} weight units at most once signed", fee + 1))
            && detail.contains(&format!("where 50 sat/vB allow {allowed}; the plan states 50")),
        "{detail}"
    );
}
