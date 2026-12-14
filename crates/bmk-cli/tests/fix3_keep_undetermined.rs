//! `bmk plan --keep-undetermined`: on a server's partial history, the command line keeps the outputs at
//! `UNDETERMINED` where they are and moves those whose key the facts show, as the local API's
//! `keep_undetermined` and the window's default do (`bmk_ops::migrate::plan_keeping`). The facts are
//! the migration vectors' (`vectors/migration/migration-vectors-1.json`): the case `partial-history`,
//! given the provenance of a server asked about the wallet's scripts and their neighbours (what
//! `--accept-partial-history` asks of them), and the case `wpkh-at-rest`, a complete history.
//!
//!   PASSING   with the option, on the partial history, the plan moves the outputs at EXPOSED_AT_REST
//!             and keeps the one at UNDETERMINED, to the byte the plan of the local API asked the same;
//!   BREAKING  on a complete history, where no output is UNDETERMINED for want of a server's word, the
//!             option changes nothing: the plan is the vector's, to the byte;
//!   NEUTRAL   without the option, the plan is the one `bmk plan` made before it (the library's `plan`),
//!             to the byte, the output at UNDETERMINED moving with the others;
//!   INVERSE   the same request through the local API, with and without `keep_undetermined`, gives the
//!             command line's plans, to the byte;
//!   DERIVED   the plan's list of kept outputs names the output at UNDETERMINED with the reason
//!             `undetermined`, in the report's order, beside the small one, and the command line counts
//!             them.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bmk_ops::migrate::{fee_rate, plan, PlanRequest};
use serde_json::{json, Value};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const NEIGHBOURS: u64 = 17;

fn case(id: &str) -> Value {
    let text =
        std::fs::read_to_string(Path::new(ROOT).join("vectors/migration/migration-vectors-1.json")).expect("vectors");
    let all: Value = serde_json::from_str(&text).expect("JSON");
    all["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect("a case").clone()
}

/// The wallet's descriptors and the destination, each scanned as a descriptor of its own.
fn descriptors(c: &Value) -> (Vec<String>, String) {
    let wallet =
        c["descriptors"].as_array().expect("descriptors").iter().map(|d| d.as_str().unwrap().to_string()).collect();
    (wallet, c["destination"].as_str().expect("destination").to_string())
}

fn scanned(c: &Value, facts: &str) -> String {
    let (mut all, destination) = descriptors(c);
    all.push(destination);
    bmk_ops::scan::run(&bmk_ops::scan::ScanRequest {
        network: "regtest".to_string(),
        descriptors: all,
        gap_limit: 20,
        facts: facts.as_bytes().to_vec(),
        ..Default::default()
    })
    .expect("the scan")
    .to_json_pretty()
}

/// The case `partial-history` read through a server: its facts, with the provenance of an Esplora
/// server asked about the scripts the scan derives and their neighbours, and their report.
fn partial() -> (Value, String, String) {
    let c = case("partial-history");
    let derived: u64 = serde_json::from_str::<Value>(c["report"].as_str().unwrap()).unwrap()["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["scripts"].as_u64().unwrap())
        .sum();
    let mut facts: Value = serde_json::from_str(c["facts"].as_str().unwrap()).unwrap();
    facts["provenance"] = json!({
        "mode": "light", "server_kind": "esplora", "server": "http://127.0.0.1:3002", "software": null,
        "remote": false, "scripts_asked": derived + NEIGHBOURS, "neighbour_scripts_asked": NEIGHBOURS,
        "merkle_proofs_checked": 0, "unconfirmed_ignored": 0,
    });
    let facts = serde_json::to_string_pretty(&facts).unwrap() + "\n";
    let report = scanned(&c, &facts);
    (c, facts, report)
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bmk-fix3-keep-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// `bmk plan` of the case, from `facts` and `report`, with `extra` options: its run and the plan written.
fn cli(name: &str, c: &Value, facts: &str, report: &str, extra: &[&str]) -> (Output, String) {
    let d = dir(name);
    let (f, r, out) = (d.join("facts.json"), d.join("report.json"), d.join("plan.json"));
    std::fs::write(&f, facts).unwrap();
    std::fs::write(&r, report).unwrap();
    let (wallet, destination) = descriptors(c);
    let s = |p: &Path| p.to_str().unwrap().to_string();
    let mut args = vec![
        "plan".to_string(),
        "--report".into(),
        s(&r),
        "--facts".into(),
        s(&f),
        "--network".into(),
        "regtest".into(),
    ];
    for w in &wallet {
        args.extend(["--descriptor".to_string(), w.clone()]);
    }
    args.extend([
        "--destination".to_string(),
        destination,
        "--fee-rate".into(),
        c["plan_args"]["fee_rate_sat_vb"].to_string(),
        "--max-fee".into(),
        c["plan_args"]["max_fee_sats"].to_string(),
        "--out".into(),
        s(&out),
    ]);
    args.extend(extra.iter().map(|e| (*e).to_string()));
    let o = Command::new(env!("CARGO_BIN_EXE_bmk")).args(&args).output().expect("bmk");
    let plan = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&d);
    (o, plan)
}

fn ran(o: &Output) {
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
}

/// The local API's plan of the same request, `keep_undetermined` as given.
fn api(c: &Value, facts: &str, report: &str, keep: bool, partial: bool) -> String {
    let (wallet, destination) = descriptors(c);
    bmk_api::call(
        "plan",
        &json!({ "network": "regtest", "report": report, "facts": facts, "descriptors": wallet,
                 "destination": destination, "fee_rate": c["plan_args"]["fee_rate_sat_vb"],
                 "max_fee": c["plan_args"]["max_fee_sats"], "accept_partial_history": partial,
                 "keep_undetermined": keep }),
        &bmk_api::Server::default(),
    )
    .result
    .unwrap_or_else(|e| panic!("the API: {}", e.message))["plan"]
        .as_str()
        .expect("its plan")
        .to_string()
}

/// The outputs of the report at `level`, of more than 10,000 sats (`large`) or of that much or less.
fn at_level(report: &str, level: &str, large: bool) -> Vec<String> {
    let v: Value = serde_json::from_str(report).unwrap();
    v["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["level"] == level && (o["value_sats"].as_u64().unwrap() > 10_000) == large)
        .map(|o| o["outpoint"].as_str().unwrap().to_string())
        .collect()
}

fn moving(plan: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(plan).unwrap();
    v["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|t| t["inputs"].as_array().unwrap().iter().map(|i| i["outpoint"].as_str().unwrap().to_string()))
        .collect()
}

/// PASSING. With `--keep-undetermined`, on the server's partial history, the outputs at EXPOSED_AT_REST
/// (the 30,000 and 20,000 sats of index 0) move, the one at UNDETERMINED (index 1) stays, and the plan is
/// the local API's for the same request with `keep_undetermined`, to the byte.
#[test]
fn passing_with_the_option_the_plan_moves_the_outputs_at_rest_and_keeps_the_undetermined_one_as_the_api_does() {
    let (c, facts, report) = partial();
    let (o, kept) = cli("passing", &c, &facts, &report, &["--accept-partial-history", "--keep-undetermined"]);
    ran(&o);
    let mut moved = moving(&kept);
    moved.sort();
    let mut at_rest = at_level(&report, "EXPOSED_AT_REST", true);
    at_rest.sort();
    assert_eq!(moved, at_rest, "the outputs whose key the facts show, the small one aside");
    for op in at_level(&report, "UNDETERMINED", true) {
        assert!(!moved.contains(&op), "{op} stays");
    }
    assert_eq!(kept, api(&c, &facts, &report, true, true));
}

/// BREAKING. On a complete history no output is UNDETERMINED for want of a server's word: the option
/// changes nothing, and the plan is the vector's, to the byte.
#[test]
fn breaking_on_a_complete_history_the_option_changes_nothing() {
    let c = case("wpkh-at-rest");
    let (facts, report) = (c["facts"].as_str().unwrap(), c["report"].as_str().unwrap());
    assert!(at_level(report, "UNDETERMINED", true).is_empty() && at_level(report, "UNDETERMINED", false).is_empty());
    let (o, with) = cli("breaking-with", &c, facts, report, &["--keep-undetermined"]);
    ran(&o);
    let (o, without) = cli("breaking-without", &c, facts, report, &[]);
    ran(&o);
    assert_eq!(with, without);
    assert_eq!(with, c["plan"]["text"].as_str().unwrap(), "the vector's plan");
}

/// NEUTRAL. Without the option, `bmk plan` makes the plan it made before it existed (the library's
/// `plan`, which moves the outputs at UNDETERMINED too), to the byte.
#[test]
fn neutral_without_the_option_the_plan_is_the_one_bmk_plan_made_before() {
    let (c, facts, report) = partial();
    let (o, made) = cli("neutral", &c, &facts, &report, &["--accept-partial-history"]);
    ran(&o);
    let (wallet, destination) = descriptors(&c);
    let before = plan(&PlanRequest {
        network: "regtest",
        report: &serde_json::from_str(&report).unwrap(),
        facts: &facts,
        descriptors: &wallet,
        destination: &destination,
        fee_rate: fee_rate(&c["plan_args"]["fee_rate_sat_vb"].to_string()).unwrap(),
        max_fee: c["plan_args"]["max_fee_sats"].as_u64().unwrap(),
        per_cluster: false,
        include_small: false,
        labels: None,
        accept_partial_history: true,
        earlier_plans: &[],
    })
    .expect("the plan");
    assert_eq!(made, serde_json::to_string_pretty(&before.value).unwrap() + "\n");
    for op in at_level(&report, "UNDETERMINED", true) {
        assert!(moving(&made).contains(&op), "{op} moves without the option");
    }
}

/// INVERSE. The same request through the local API gives the command line's plans, to the byte, with
/// `keep_undetermined` as with `--keep-undetermined`, and without it as without.
#[test]
fn inverse_the_local_api_gives_the_command_line_s_plans_with_and_without_the_option() {
    let (c, facts, report) = partial();
    let (o, kept) = cli("inverse-kept", &c, &facts, &report, &["--accept-partial-history", "--keep-undetermined"]);
    ran(&o);
    let (o, moved) = cli("inverse-moved", &c, &facts, &report, &["--accept-partial-history"]);
    ran(&o);
    assert_eq!(api(&c, &facts, &report, true, true), kept);
    assert_eq!(api(&c, &facts, &report, false, true), moved);
    assert_ne!(kept, moved, "the option changes the plan here");
}

/// DERIVED. The plan's kept outputs, in the report's order: the one at UNDETERMINED with the reason
/// `undetermined`, the small one with `small`; the command line counts them.
#[test]
fn derived_the_kept_outputs_carry_the_reason_undetermined_and_the_command_line_counts_them() {
    let (c, facts, report) = partial();
    let (o, kept) = cli("derived", &c, &facts, &report, &["--accept-partial-history", "--keep-undetermined"]);
    ran(&o);
    let undetermined = at_level(&report, "UNDETERMINED", true);
    assert_eq!(undetermined.len(), 1);
    let small = at_level(&report, "EXPOSED_AT_REST", false);
    assert_eq!(small.len(), 1);
    let plan: Value = serde_json::from_str(&kept).unwrap();
    assert_eq!(
        plan["kept"],
        json!([{ "outpoint": undetermined[0], "reason": "undetermined" }, { "outpoint": small[0], "reason": "small" }])
    );
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(said.contains("plan: 1 transaction(s), 2 output(s) moving, 2 kept;"), "{said}");
}
