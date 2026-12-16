//! External audit of 2026-12-16, custodian part (BMK-CUST), the finding of `bmk-ops`: the report is
//! `locker-audit-notes/audit-externe-kit-2026-12-16/sections/CUST.md`.
//!
//!   BMK-CUST-06  a refusal repeated texts of a plan or a report it had not read as what they should
//!                be: the network of an earlier plan (and of the plan, in the local API's `after`), and
//!                the facts digest a report names, where a secret pasted by mistake would be repeated
//!
//!   PASSING   an earlier plan of another network is refused with that network named
//!   BREAKING  an earlier plan, a plan and a report whose texts hold an extended private key are
//!             refused without repeating it
//!   NEUTRAL   an earlier plan of the plan's own network is read as before
//!   INVERSE   the plan's side of the comparison (the network the API reads from the plan) is held to
//!             the same rule as the earlier plan's side
//!   DERIVED   whatever text a plan names as its network, a refusal repeats it only when it is a
//!             network name

use bitcoin::hashes::Hash as _;
use bitcoin::Network;
use bmk_ops::migrate::{plan, read_earlier, read_plan, PlanRequest};
use serde_json::{json, Value};

/// BIP 32's first test vector's master key: a text no refusal may repeat.
const SECRET: &str =
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";

fn vector_case(id: &str) -> Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("JSON");
    vectors["cases"].as_array().expect("cases").iter().find(|case| case["id"] == id).expect(id).clone()
}

fn vector_plan() -> Value {
    serde_json::from_str(vector_case("wpkh-at-rest")["plan"]["text"].as_str().expect("plan")).expect("JSON")
}

/// JSON with object keys sorted and no white space: the form a plan's digest is taken of.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(members) => {
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort();
            let written: Vec<String> = keys
                .iter()
                .map(|key| format!("{}:{}", Value::String((*key).clone()), canonical(&members[*key])))
                .collect();
            format!("{{{}}}", written.join(","))
        }
        Value::Array(items) => format!("[{}]", items.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

/// `plan` with its network set to `network` and its digest made again, as text.
fn plan_of_network(network: &str) -> String {
    let mut changed = vector_plan();
    changed["context"]["network"] = json!(network);
    changed.as_object_mut().expect("object").remove("digest");
    let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&changed).as_bytes()).to_string();
    changed["digest"] = json!(digest);
    changed.to_string()
}

#[test]
fn breaking_an_earlier_plan_whose_network_holds_a_secret_is_refused_without_repeating_it() {
    // Since the cross-crate step (BMK-BCAST-10) a plan's network is read with the plan: one that
    // names no network the kit knows is refused there, still without repeating it.
    let refused = read_earlier(&[plan_of_network(SECRET)], Network::Regtest).err().expect("refused");
    assert!(
        refused.message.starts_with("earlier plan 1: plan refused: its context names no network"),
        "{}",
        refused.message
    );
    assert!(!refused.message.contains(SECRET), "{}", refused.message);
    assert!(!refused.message.contains("xprv"), "{}", refused.message);
}

#[test]
fn inverse_the_plan_s_own_network_is_held_to_the_same_rule() {
    // The local API's `after` reads the network it compares with from the plan's context, typed by
    // read_plan (BMK-BCAST-10): a plan whose own network holds a secret is refused, not repeated.
    let value: Value = serde_json::from_str(&plan_of_network(SECRET)).expect("JSON");
    let refused = read_plan(value).err().expect("refused");
    assert_eq!(refused.message, "plan refused: its context names no network the kit knows");
    assert!(!refused.message.contains("xprv"), "{}", refused.message);
}

#[test]
fn breaking_a_report_naming_facts_of_a_secret_digest_is_refused_without_repeating_it() {
    let case = vector_case("wpkh-at-rest");
    let mut report: Value = serde_json::from_str(case["report"].as_str().expect("report")).expect("JSON");
    report["facts"]["sha256"] = json!(SECRET);
    report["digest"] = json!(bmk_scan::canonical::report_digest(&report));
    let descriptors: Vec<String> = case["descriptors"]
        .as_array()
        .expect("descriptors")
        .iter()
        .map(|d| d.as_str().expect("text").to_string())
        .collect();
    let fee_rate = bmk_ops::migrate::fee_rate(&case["plan_args"]["fee_rate_sat_vb"].to_string()).expect("rate");
    let request = PlanRequest {
        network: "regtest",
        report: &report,
        facts: case["facts"].as_str().expect("facts"),
        descriptors: &descriptors,
        destination: case["destination"].as_str().expect("destination"),
        fee_rate,
        max_fee: case["plan_args"]["max_fee_sats"].as_u64().expect("max fee"),
        per_cluster: false,
        include_small: false,
        labels: None,
        accept_partial_history: false,
        earlier_plans: &[],
    };
    let refused = plan(&request).err().expect("refused");
    assert!(refused.message.starts_with("facts refused"), "{}", refused.message);
    assert!(!refused.message.contains("xprv"), "{}", refused.message);
}

#[test]
fn passing_an_earlier_plan_of_another_network_is_refused_with_both_networks_named() {
    let refused = read_earlier(&[plan_of_network("testnet")], Network::Regtest).err().expect("refused");
    assert_eq!(refused.message, "earlier plan 1 refused: it is of the network testnet, the plan of regtest");
}

#[test]
fn neutral_an_earlier_plan_of_the_plan_s_network_is_read_as_before() {
    let earlier = read_earlier(&[vector_plan().to_string()], Network::Regtest).expect("read");
    assert_eq!(earlier.len(), 1);
    assert_eq!(earlier[0].value, vector_plan());
}

#[test]
fn derived_a_refusal_repeats_a_plan_s_network_only_when_it_is_a_network_name() {
    let names = ["bitcoin", "testnet", "testnet4", "signet"];
    let others = ["", "main", "Bitcoin", "regtest ", "e\u{301}", "abandon abandon abandon", SECRET];
    for network in names.iter().chain(others.iter()) {
        let refused = read_earlier(&[plan_of_network(network)], Network::Regtest).err().expect("refused");
        let is_name = names.contains(network);
        let repeated = !network.trim().is_empty() && refused.message.contains(&format!("network {network},"));
        assert_eq!(repeated, is_name, "{network:?}: {}", refused.message);
    }
}
