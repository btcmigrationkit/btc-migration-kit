//! The gaps the migration through the local API found on the main network (the matrix's M5, its
//! files in `examples/mainnet-matrix-2026-12/local-api/`), held in the five classes on those files:
//!
//! * a plan made again once a transaction was sent knows the versions before it of the same
//!   migration (`earlier_plans`, `bmk plan --earlier-plan`): the outputs the migration itself paid,
//!   `UNDETERMINED` like any other on a server's partial history, stay where they are;
//! * the check after holds the versions together (`bmk after --earlier-plan`): complete when each
//!   transaction arrived in one of its versions, every output a version spends is gone, and nothing
//!   else moved, the rule of the window (`holdVersions`, desktop/dev/fix3-m5.test.mjs holds both to
//!   the same verdict);
//! * a planned transaction whose inputs another transaction spent says it will not arrive.
//!
//! In the five classes:
//!
//!   PASSING   the second and the third plan made again with the plans before them move no output of
//!             the migration: each is its one transaction that was sent, to the byte, the first
//!             plan's output kept; the check after of the three versions says complete;
//!   BREAKING  an earlier plan changed after it was made, or of another network, is refused by the
//!             plan and by the check after, through the library, the local API and the command line;
//!   NEUTRAL   without earlier plans, each plan is the one the migration made, to the byte, and the
//!             check after of one plan is the one-plan check;
//!   INVERSE   on the chain read after, an output the migration paid stays, and so does an output of
//!             another transaction on the same address, while an output on another address moves;
//!   DERIVED   the outputs of a transaction replaced, or never sent while its inputs were spent,
//!             say they will not arrive, naming what pays their address in their place; across the
//!             versions, each is named with the transaction that replaced it.
//!
//! Public data only: the account's public descriptors, chain data, reports and plans.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bmk_ops::migrate::{
    after, after_versions, fee_rate, plan_keeping, read_plan, PlanFile, PlanRequest, PlanResult, REPLACED,
};
use bmk_ops::{Failure, EXIT_INPUT};
use bmk_plan::after::{After, ARRIVED};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

fn at(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/mainnet-matrix-2026-12/local-api").join(file)
}

fn read(file: &str) -> String {
    std::fs::read_to_string(at(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).expect("JSON")
}

fn descriptors() -> Vec<String> {
    read("descriptors.txt").lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

/// The account's receive chain, the migration's destination.
fn receive() -> String {
    descriptors()[0].clone()
}

fn script_at(index: u32) -> String {
    Descriptor::<DescriptorPublicKey>::from_str(&receive())
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
        .to_hex_string()
}

/// The three plans of the migration, as it made them: (folder, rate, fee cap).
const STEPS: [(&str, &str, u64); 3] = [("1-first", "1", 250), ("2-rest", "0.1", 40), ("3-raised", "1.1", 260)];

/// The plan of `step`, from its report and its facts, as the local API made it (one transaction per
/// label, the small outputs too, the server's partial history accepted), knowing `earlier`.
fn plan_of(step: &str, earlier: &[String]) -> Result<PlanResult, Failure> {
    let (_, rate, cap) = STEPS.iter().find(|(s, ..)| *s == step).expect("a step");
    plan_with(&read(&format!("{step}/report.json")), &read(&format!("{step}/facts.json")), rate, *cap, earlier)
}

fn plan_with(report: &str, facts: &str, rate: &str, cap: u64, earlier: &[String]) -> Result<PlanResult, Failure> {
    let labels = read("labels.jsonl");
    plan_keeping(
        &PlanRequest {
            network: "bitcoin",
            report: &json_of(report),
            facts,
            descriptors: &descriptors(),
            destination: &receive(),
            fee_rate: fee_rate(rate).expect("rate"),
            max_fee: cap,
            per_cluster: true,
            include_small: true,
            labels: Some(&labels),
            accept_partial_history: true,
            earlier_plans: earlier,
        },
        false,
    )
}

/// A plan's text, as the local API and `bmk plan` write it.
fn text(p: &PlanResult) -> String {
    let mut t = serde_json::to_string_pretty(&p.value).expect("plan");
    t.push('\n');
    t
}

fn file(plan: &str) -> PlanFile {
    read_plan(json_of(plan)).expect("a plan")
}

fn unsigned(plan: &Value, n: usize) -> Value {
    plan["transactions"][n]["unsigned_tx"].clone()
}

fn txid(plan: &Value, n: usize) -> String {
    plan["transactions"][n]["txid"].as_str().expect("txid").to_string()
}

/// The plans made again the way the fix makes them: the second knowing the first, the third knowing
/// both (the second as made again).
fn made_again() -> (String, String, String) {
    let first = read("1-first/plan.json");
    let second = text(&plan_of("2-rest", std::slice::from_ref(&first)).expect("the second plan"));
    let third = text(&plan_of("3-raised", &[second.clone(), first.clone()]).expect("the third plan"));
    (first, second, third)
}

fn failed(a: &After) -> Vec<String> {
    a.checks.iter().filter(|c| !c.ok).map(|c| format!("{}: {}", c.name, c.detail)).collect()
}

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk")
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bmk-fix3-m5-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// PASSING. Made again with the plans before them, the second and the third plan hold only the
/// transaction the migration sent from each (T2, then T2' which replaced it), to the byte: the first
/// plan's output (T1's, on `/0/6`) stays, kept as the migration's own. The check after of the three
/// versions, from the report the third was made from and the report after, says complete.
#[test]
fn passing_the_plans_made_again_with_the_earlier_ones_move_no_output_of_the_migration_and_the_versions_check_complete()
{
    let (first, second, third) = made_again();
    let first_output = format!("{}:0", txid(&json_of(&first), 1));
    for (made, step) in [(&second, "2-rest"), (&third, "3-raised")] {
        let (made, was) = (json_of(made), json_of(&read(&format!("{step}/plan.json"))));
        assert_eq!(made["transactions"].as_array().expect("transactions").len(), 1, "{step}: one transaction");
        assert_eq!(unsigned(&made, 0), unsigned(&was, 0), "{step}: the transaction the migration sent");
        assert_eq!(made["kept"], json!([{ "outpoint": first_output, "reason": "paid_by_this_migration" }]), "{step}");
    }
    let check = after_versions(
        &file(&third),
        &[file(&second), file(&first)],
        &json_of(&read("3-raised/report.json")),
        &json_of(&read("after/report-after.json")),
        6,
    )
    .expect("the check after");
    assert!(check.ok(), "{:?}", failed(&check));
    // T1 and T2' each arrived, six confirmations deep or more; every output of M1 is gone.
    let arrived: Vec<&str> =
        check.checks.iter().filter(|c| c.name == ARRIVED).map(|c| c.detail.split(':').next().unwrap_or("")).collect();
    assert_eq!(arrived, [txid(&json_of(&third), 0), txid(&json_of(&third), 0), txid(&json_of(&first), 1)]);
}

/// BREAKING. An earlier plan changed after it was made (a fee written over), or a plan of another
/// network (the migration vectors' plan, on regtest), is refused, by the plan and by the check after,
/// through the library, the local API and the command line, and nothing is written.
#[test]
fn breaking_an_earlier_plan_changed_or_of_another_network_is_refused_by_the_plan_and_the_check_after() {
    let first = read("1-first/plan.json");
    let mut changed = json_of(&first);
    changed["transactions"][0]["fee_sats"] = json!(changed["transactions"][0]["fee_sats"].as_u64().unwrap() + 1);
    let changed = serde_json::to_string_pretty(&changed).unwrap() + "\n";
    let vectors: Value =
        json_of(&std::fs::read_to_string(at("../../../vectors/migration/migration-vectors-1.json")).expect("vectors"));
    let regtest = vectors["cases"].as_array().unwrap().iter().find(|c| c["id"] == "wpkh-at-rest").expect("a case")
        ["plan"]["text"]
        .as_str()
        .expect("its plan")
        .to_string();
    for (earlier, says) in [
        (&changed, "earlier plan 1: plan refused: its digest is not the SHA-256 of its content"),
        (&regtest, "earlier plan 1 refused: it is of the network regtest, the plan of bitcoin"),
    ] {
        let e = plan_of("2-rest", std::slice::from_ref(earlier)).err().expect("refused");
        assert_eq!((e.code, e.message.starts_with(says)), (EXIT_INPUT, true), "{}", e.message);
        let api = bmk_api::call(
            "after",
            &json!({ "plan": read("2-rest/plan.json"), "before": read("2-rest/report.json"),
                     "after": read("after/report-after.json"), "earlier_plans": [earlier] }),
            &bmk_api::Server::default(),
        )
        .result
        .expect_err("refused");
        assert!(api.message.starts_with(says), "{}", api.message);
        let d = scratch("breaking");
        std::fs::write(d.join("earlier.json"), earlier).unwrap();
        let out = d.join("plan.json");
        let (s, ds) = (|p: &Path| p.to_str().unwrap().to_string(), descriptors());
        let o = bmk(&[
            "plan",
            "--report",
            &s(&at("2-rest/report.json")),
            "--facts",
            &s(&at("2-rest/facts.json")),
            "--network",
            "bitcoin",
            "--descriptor",
            &ds[0],
            "--descriptor",
            &ds[1],
            "--destination",
            &receive(),
            "--fee-rate",
            "0.1",
            "--max-fee",
            "40",
            "--per-cluster",
            "--include-small",
            "--labels",
            &s(&at("labels.jsonl")),
            "--accept-partial-history",
            "--earlier-plan",
            &s(&d.join("earlier.json")),
            "--out",
            &s(&out),
        ]);
        assert_eq!(o.status.code(), Some(3), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stderr).contains(says), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(!out.exists(), "no plan written");
        let o = bmk(&[
            "after",
            "--plan",
            &s(&at("2-rest/plan.json")),
            "--earlier-plan",
            &s(&d.join("earlier.json")),
            "--before",
            &s(&at("2-rest/report.json")),
            "--after",
            &s(&at("after/report-after.json")),
        ]);
        assert_eq!(o.status.code(), Some(3), "{}", String::from_utf8_lossy(&o.stderr));
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// NEUTRAL. Without earlier plans, each of the three plans is the one the migration made, to the byte,
/// through the library and the local API alike; and the check after of one plan, with no earlier
/// plan, is the one-plan check, check for check.
#[test]
fn neutral_without_earlier_plans_each_plan_is_the_migration_s_own_and_the_check_after_the_one_plan_check() {
    for (step, rate, cap) in STEPS {
        let made = plan_of(step, &[]).expect("the plan");
        assert_eq!(text(&made), read(&format!("{step}/plan.json")), "{step}");
        let api = bmk_api::call(
            "plan",
            &json!({ "network": "bitcoin", "report": read(&format!("{step}/report.json")),
                     "facts": read(&format!("{step}/facts.json")), "descriptors": descriptors(),
                     "destination": receive(), "fee_rate": json_of(rate), "max_fee": cap, "per_cluster": true,
                     "include_small": true, "labels": read("labels.jsonl"), "accept_partial_history": true,
                     "earlier_plans": [] }),
            &bmk_api::Server::default(),
        )
        .result
        .expect("the API's plan");
        assert_eq!(api["plan"].as_str(), Some(read(&format!("{step}/plan.json")).as_str()), "{step}: the API");
        let (plan, before, report_after) = (
            file(&read(&format!("{step}/plan.json"))),
            json_of(&read(&format!("{step}/report.json"))),
            json_of(&read("after/report-after.json")),
        );
        let alone = after(&plan, &before, &report_after, 6).expect("after");
        let versions = after_versions(&plan, &[], &before, &report_after, 6).expect("after");
        let one = bmk_plan::after::verify_value(&plan.value, &before, &report_after, 6);
        assert_eq!(
            (alone.checks.clone(), alone.deposits_on_migrated_scripts.clone()),
            (one.checks.clone(), one.deposits_on_migrated_scripts.clone()),
            "{step}"
        );
        assert_eq!(
            (versions.checks, versions.deposits_on_migrated_scripts),
            (one.checks, one.deposits_on_migrated_scripts),
            "{step}"
        );
    }
}

/// INVERSE. On the chain read after, with two outputs more (facts written here from the migration's
/// own): someone pays `/0/6` again, the address T1 paid, and `/0/1`, an address of the account the
/// migration emptied. Made with the three versions before it, the plan keeps every output on the
/// migration's addresses, T1's, the new one on the same address, and T2''s two, and moves the output
/// on `/0/1` alone.
#[test]
fn inverse_an_output_the_migration_paid_stays_and_so_does_another_on_the_same_address_while_another_address_moves() {
    let (first, second, third) = made_again();
    let mut facts = json_of(&read("after/facts-after.json"));
    let tip = facts["tip"]["height"].clone();
    let again = format!("{}:0", "ab".repeat(32));
    let elsewhere = format!("{}:0", "cd".repeat(32));
    let utxos = facts["utxos"].as_array_mut().expect("utxos");
    utxos.push(json!({ "outpoint": again, "script_pubkey": script_at(6), "value_sats": 5_000, "height": tip }));
    utxos.push(json!({ "outpoint": elsewhere, "script_pubkey": script_at(1), "value_sats": 20_000, "height": tip }));
    facts["source"] = json!(
        "the facts read after the migration through the local API, with two outputs more \
                             written by a test of the kit (not chain data)"
    );
    let facts = serde_json::to_string_pretty(&facts).unwrap() + "\n";
    let report = bmk_ops::scan::run(&bmk_ops::scan::ScanRequest {
        network: "bitcoin".to_string(),
        descriptors: descriptors(),
        gap_limit: 20,
        facts: facts.as_bytes().to_vec(),
        ..Default::default()
    })
    .expect("the scan")
    .to_value();
    let report = serde_json::to_string(&report).unwrap();
    let p = plan_with(&report, &facts, "1", 1_000, &[third.clone(), second, first.clone()]).expect("a plan");
    let ours: Vec<(String, String)> = p.value["kept"]
        .as_array()
        .expect("kept")
        .iter()
        .map(|k| (k["outpoint"].as_str().unwrap().to_string(), k["reason"].as_str().unwrap().to_string()))
        .filter(|(_, r)| r == "paid_by_this_migration")
        .collect();
    let mut kept: Vec<String> = ours.into_iter().map(|(o, _)| o).collect();
    kept.sort();
    let mut want = vec![
        again,
        format!("{}:0", txid(&json_of(&first), 1)),
        format!("{}:0", txid(&json_of(&third), 0)),
        format!("{}:1", txid(&json_of(&third), 0)),
    ];
    want.sort();
    assert_eq!(kept, want);
    let moved: Vec<&str> = p.value["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .flat_map(|t| t["inputs"].as_array().unwrap().iter().map(|i| i["outpoint"].as_str().unwrap()))
        .collect();
    assert_eq!(moved, [elsewhere.as_str()]);
}

/// DERIVED. Checked alone, the second plan's transaction 0 (T2, which T2' replaced) says that each of
/// its outputs will not arrive and that T2' pays the same address; the first plan's transaction 0,
/// never sent, whose inputs T2' spent, says it will not arrive, its address paid by none; a
/// transaction whose input is still there (the second plan's transaction 1, never signed) waits as
/// before. Across the versions, each output of a version replaced by one that arrived is named with
/// the transaction that spent its inputs.
#[test]
fn derived_a_replaced_planned_output_says_it_will_not_arrive_and_the_versions_name_what_replaced_it() {
    let report_after = json_of(&read("after/report-after.json"));
    let (first, second) = (json_of(&read("1-first/plan.json")), json_of(&read("2-rest/plan.json")));
    let raise = txid(&json_of(&read("3-raised/plan.json")), 0);
    let gone = "will not arrive: the outputs its transaction spends are gone";
    let details = |plan: &str, step: &str| -> Vec<String> {
        let p = file(&read(&format!("{plan}/plan.json")));
        let a = after(&p, &json_of(&read(&format!("{step}/report.json"))), &report_after, 6).expect("after");
        a.checks.iter().filter(|c| c.name == ARRIVED && !c.ok).map(|c| c.detail.clone()).collect()
    };
    let (t2, never) = (txid(&second, 0), txid(&first, 0));
    let v = |plan: &Value, n: usize, k: usize| plan["transactions"][n]["outputs"][k]["value_sats"].as_u64().unwrap();
    assert_eq!(
        details("2-rest", "2-rest"),
        [
            format!("{t2}:0: {} sats, {gone}, and {raise} pays this address in its place", v(&second, 0, 0)),
            format!("{t2}:1: {} sats, {gone}, and {raise} pays this address in its place", v(&second, 0, 1)),
            format!("{}:0: {} sats, 0 confirmation(s), 6 asked", txid(&second, 1), v(&second, 1, 0)),
        ]
    );
    assert_eq!(
        details("1-first", "1-first"),
        [
            format!("{never}:0: {} sats, {gone}, and it is not at the tip read", v(&first, 0, 0)),
            format!("{never}:1: {} sats, {gone}, and it is not at the tip read", v(&first, 0, 1)),
        ]
    );
    let (first_text, second_text, third_text) = made_again();
    let check = after_versions(
        &file(&third_text),
        &[file(&second_text), file(&first_text)],
        &json_of(&read("3-raised/report.json")),
        &report_after,
        6,
    )
    .expect("after");
    let replaced: Vec<String> = check.checks.iter().filter(|c| c.name == REPLACED).map(|c| c.detail.clone()).collect();
    let named = |t: &str, k: usize, sats: u64| {
        format!("{t}:{k}: {sats} sats, will not arrive: its inputs were spent by {raise}, which replaced it")
    };
    assert_eq!(
        replaced,
        [
            named(&t2, 0, v(&second, 0, 0)),
            named(&t2, 1, v(&second, 0, 1)),
            named(&never, 0, v(&first, 0, 0)),
            named(&never, 1, v(&first, 0, 1))
        ]
    );
    assert!(check.checks.iter().filter(|c| c.name == REPLACED).all(|c| c.ok), "said, not failed");
}
