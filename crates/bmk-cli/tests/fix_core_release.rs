//! The fixes of the completeness audit of 2026-12-13 for the core and the command line (lot
//! fix-core-release), on the side of the local API and of the facts file: the same plan, the same
//! sentences and the same PSBTs through the API's JSON as through `bmk`, on the data of the
//! migration vectors (`vectors/migration/`), which do not change.
//!
//! The command line's side, against a fake Esplora server, is in
//! `crates/bmk-sources/tests/audit_gaps_journey.rs`; the custodian's gate, which reads a decimal rate,
//! in `crates/bmk-custody/tests/custody.rs`.
//!
//!   PASSING   A5: the vectors' plans are made again through the API with their rate as a JSON
//!             number, byte for byte;
//!   BREAKING  A7: a facts file whose mempool_spends names no unspent output, names one twice, or
//!             gives no txid, is refused at its location;
//!   NEUTRAL   I3: a transaction that spends one address, or one per label, says nothing of a link,
//!             through the API as through the command line;
//!   INVERSE   I3: the API's JSON says the link as `bmk plan` says it, a complete history without the
//!             server's whole-wallet sentence; A2: the API's psbt takes the facts as `bmk psbt --facts`
//!             does, to the vectors' PSBT, and refuses a transaction that is not its txid; A5: the API
//!             takes 0.5 as a JSON number and makes the command line's plan, and refuses a text or a
//!             rate below 0.1; A7: the API's JSON names an output a waiting transaction spends, as
//!             `bmk plan` does;
//!   DERIVED   A7: an output named in mempool_spends changes no level of the report and no output of
//!             the plan.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::Transaction;
use serde_json::{json, Value};

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bmk-fix-core-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn vectors() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON")
}

fn case(id: &str) -> Value {
    vectors()["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect(id).clone()
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

fn call(method: &str, params: Value) -> Result<Value, bmk_api::RpcError> {
    bmk_api::call(method, &params, &bmk_api::Server::default()).result
}

/// The API's plan parameters of a vector case, with `facts` and `report` given and the rate as `rate`.
fn plan_params(c: &Value, facts: &str, report: &str, rate: Value) -> Value {
    json!({
        "network": "regtest",
        "report": report,
        "facts": facts,
        "descriptors": c["descriptors"],
        "destination": c["destination"],
        "fee_rate": rate,
        "max_fee": c["plan_args"]["max_fee_sats"],
        "per_cluster": c["plan_args"]["per_cluster"],
        "include_small": c["plan_args"]["include_small"],
        "labels": c["plan_args"]["labels"],
    })
}

/// `bmk plan` on the files of a vector case written in `d`, at `rate`: the output and the plan's path.
fn cli_plan(d: &Path, c: &Value, facts: &str, report: &str, rate: &str) -> (Output, PathBuf) {
    let (f, r, out) = (d.join("facts.json"), d.join("report.json"), d.join(format!("plan-{rate}.json")));
    std::fs::write(&f, facts).expect("facts");
    std::fs::write(&r, report).expect("report");
    let mut args: Vec<String> = ["plan", "--report", &r.display().to_string(), "--facts", &f.display().to_string()]
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.extend(["--network".into(), "regtest".into()]);
    for desc in texts(&c["descriptors"]) {
        args.extend(["--descriptor".into(), desc]);
    }
    args.extend(["--destination".into(), c["destination"].as_str().expect("destination").to_string()]);
    args.extend(["--fee-rate".into(), rate.into(), "--max-fee".into(), c["plan_args"]["max_fee_sats"].to_string()]);
    if c["plan_args"]["per_cluster"] == true {
        args.push("--per-cluster".into());
    }
    if c["plan_args"]["include_small"] == true {
        args.push("--include-small".into());
    }
    if let Some(labels) = c["plan_args"]["labels"].as_str() {
        let l = d.join("labels.jsonl");
        std::fs::write(&l, labels).expect("labels");
        args.extend(["--labels".into(), l.display().to_string()]);
    }
    args.extend(["--out".into(), out.display().to_string()]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    (bmk(&refs), out)
}

/// The report of `facts` for a vector case, through the API's scan (the wallet and its destination).
fn report_of(c: &Value, facts: &str) -> String {
    let mut descriptors = texts(&c["descriptors"]);
    descriptors.push(c["destination"].as_str().expect("destination").to_string());
    let r = call("scan", json!({ "network": "regtest", "descriptors": descriptors, "facts": facts })).expect("scan");
    r["report"].as_str().expect("report").to_string()
}

/// A vector case's facts with `mempool_spends` added, as their text.
fn with_mempool(c: &Value, spends: Value) -> String {
    let mut f: Value = serde_json::from_str(c["facts"].as_str().expect("facts")).expect("facts");
    f["mempool_spends"] = spends;
    serde_json::to_string_pretty(&f).expect("json") + "\n"
}

/// A vector case's facts listing its previous transactions (`transactions[]`, as a server's facts
/// list them), as their text.
fn with_previous_transactions(c: &Value) -> String {
    let mut f: Value = serde_json::from_str(c["facts"].as_str().expect("facts")).expect("facts");
    let listed: Vec<Value> = texts(&c["prev_txs"])
        .iter()
        .map(|hex| {
            let tx: Transaction = deserialize_hex(hex).expect("tx");
            let height = f["utxos"]
                .as_array()
                .expect("utxos")
                .iter()
                .find(|u| u["outpoint"].as_str().is_some_and(|o| o.starts_with(&tx.compute_txid().to_string())))
                .and_then(|u| u["height"].as_u64())
                .expect("a listed output");
            json!({ "txid": tx.compute_txid().to_string(), "height": height, "hex": hex,
                    "prevout_scripts": tx.input.iter().map(|_| json!("51")).collect::<Vec<_>>() })
        })
        .collect();
    f["transactions"] = json!(listed);
    serde_json::to_string_pretty(&f).expect("json") + "\n"
}

fn warnings(answer: &Value) -> Vec<String> {
    texts(&answer["warnings"])
}

// ---- PASSING

#[test]
fn passing_the_vectors_plans_are_made_again_through_the_api_with_their_rate_as_a_json_number_byte_for_byte() {
    for c in vectors()["cases"].as_array().expect("cases") {
        let Some(text) = c["plan"]["text"].as_str() else { continue };
        let (facts, report) = (c["facts"].as_str().expect("facts"), c["report"].as_str().expect("report"));
        let rate = c["plan_args"]["fee_rate_sat_vb"].as_u64().expect("a whole rate");
        for given in [json!(rate), json!(rate as f64)] {
            let a = call("plan", plan_params(c, facts, report, given.clone())).expect("plan");
            assert_eq!(a["plan"], text, "{}: rate {given}", c["id"]);
        }
    }
}

// ---- BREAKING

#[test]
fn breaking_a_mempool_spend_that_names_no_unspent_output_names_one_twice_or_gives_no_txid_is_refused_at_its_location() {
    let c = case("wpkh-at-rest");
    let f: Value = serde_json::from_str(c["facts"].as_str().expect("facts")).expect("facts");
    let held = f["utxos"][0]["outpoint"].as_str().expect("outpoint").to_string();
    let spender = "11".repeat(32);
    let other = format!("{}:7", "22".repeat(32));
    for (spends, at, what) in [
        (json!([{ "outpoint": other, "txid": spender }]), "mempool_spends[0].outpoint", "names no output of utxos[]"),
        (
            json!([{ "outpoint": held, "txid": spender }, { "outpoint": held, "txid": spender }]),
            "mempool_spends[1].outpoint",
            "listed twice",
        ),
        (json!([{ "outpoint": held, "txid": "beef" }]), "mempool_spends[0].txid", "64 hexadecimal characters"),
        (json!([{ "outpoint": held }]), "mempool_spends[0].txid", "missing"),
        (json!([{ "outpoint": held, "txid": spender, "fee": 1 }]), "mempool_spends[0].fee", "unknown member"),
    ] {
        let e = bmk_core::facts_json::parse_facts(&with_mempool(&c, spends)).expect_err("refused");
        assert_eq!(e.at, at, "{e}");
        assert!(e.message.contains(what), "{e}");
    }
    // Through the API's scan, the same refusal, with nothing of the file repeated.
    let mut descriptors = texts(&c["descriptors"]);
    descriptors.push(c["destination"].as_str().expect("destination").to_string());
    let facts = with_mempool(&c, json!([{ "outpoint": other, "txid": spender }]));
    let e =
        call("scan", json!({ "network": "regtest", "descriptors": descriptors, "facts": facts })).expect_err("scan");
    assert!(e.message.contains("mempool_spends[0].outpoint") && !e.message.contains(&"22".repeat(32)), "{}", e.message);
}

// ---- NEUTRAL

#[test]
fn neutral_a_transaction_that_spends_one_address_or_one_per_label_says_nothing_of_a_link() {
    for id in ["wpkh-at-rest", "wpkh-per-cluster", "multisig-2-of-3"] {
        let c = case(id);
        let (facts, report) = (c["facts"].as_str().expect("facts"), c["report"].as_str().expect("report"));
        let a = call("plan", plan_params(&c, facts, report, c["plan_args"]["fee_rate_sat_vb"].clone())).expect("plan");
        assert!(!warnings(&a).iter().any(|w| w.contains("belong together")), "{id}: {:?}", warnings(&a));
        let (o, _) = cli_plan(&dir(&format!("neutral-{id}")), &c, facts, report, "2");
        assert_eq!(code(&o), 0, "{id}: {}", stderr(&o));
        assert!(!stderr(&o).contains("belong together"), "{id}: {}", stderr(&o));
    }
}

// ---- INVERSE

#[test]
fn inverse_the_api_s_json_says_the_link_as_bmk_plan_does_and_a_complete_history_without_the_server_s_sentence() {
    let c = case("mixed-script-types");
    let (facts, report) = (c["facts"].as_str().expect("facts"), c["report"].as_str().expect("report"));
    let a = call("plan", plan_params(&c, facts, report, json!(3))).expect("plan");
    assert_eq!(a["plan"], c["plan"]["text"], "the plan's file holds no sentence: the vector, byte for byte");
    let said = warnings(&a);
    let link = said.iter().find(|w| w.contains("belong together")).expect("the link, in the JSON");
    assert!(
        link.starts_with("transaction 0 spends 3 addresses: moving several addresses in one transaction"),
        "{link}"
    );
    assert!(!link.contains("whole wallet"), "a complete history: no server's sentence: {link}");
    assert!(link.contains("--per-cluster") && link.contains("per_cluster in the API"), "{link}");
    let (o, _) = cli_plan(&dir("inverse-link"), &c, facts, report, "3");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("warning: {link}\n")), "the command line says the same: {}", stderr(&o));
}

#[test]
fn inverse_the_api_s_psbt_takes_the_facts_as_bmk_psbt_does_to_the_vector_s_psbt_and_refuses_a_transaction_not_its_txid()
{
    let c = case("wpkh-at-rest");
    let facts = with_previous_transactions(&c);
    let plan = c["plan"]["text"].as_str().expect("plan");
    let a = call("psbt", json!({ "plan": plan, "facts": facts, "signer": c["signer"] })).expect("psbt");
    assert_eq!(a["psbts"][0]["base64"], c["psbts"][0]["base64"], "the vector's PSBT, from the facts");
    let d = dir("inverse-psbt");
    let (p, f, out) = (d.join("plan.json"), d.join("facts.json"), d.join("psbt"));
    std::fs::write(&p, plan).expect("plan");
    std::fs::write(&f, &facts).expect("facts");
    let signer = c["signer"].as_str().expect("signer");
    let o = bmk(&[
        "psbt",
        "--plan",
        p.to_str().expect("p"),
        "--facts",
        f.to_str().expect("f"),
        "--signer",
        signer,
        "--out-dir",
        out.to_str().expect("o"),
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let txt = std::fs::read_to_string(out.join("tx-0.psbt.txt")).expect("psbt");
    assert_eq!(txt.trim(), c["psbts"][0]["base64"].as_str().expect("base64"));
    // A transaction under another one's txid: refused by both, as facts.
    let mut lying: Value = serde_json::from_str(&facts).expect("facts");
    let other: Transaction = deserialize_hex(&texts(&case("mixed-script-types")["prev_txs"])[0]).expect("tx");
    lying["transactions"][0]["hex"] = json!(serialize_hex(&other));
    let e =
        call("psbt", json!({ "plan": plan, "facts": lying.to_string(), "signer": c["signer"] })).expect_err("lying");
    assert_eq!(e.code, -32004, "{}", e.message);
    assert!(e.message.contains("transactions[0] is not the transaction of the txid it names"), "{}", e.message);
    // Facts that list none (a node's full mode lists none): the previous transaction is still needed.
    let e = call("psbt", json!({ "plan": plan, "facts": c["facts"], "signer": c["signer"] })).expect_err("none listed");
    assert!(e.message.contains("is needed") && e.message.contains("facts in the API"), "{}", e.message);
}

#[test]
fn inverse_the_api_takes_0_5_as_a_json_number_and_makes_the_command_line_s_plan_and_refuses_a_text_or_a_rate_below_0_1()
{
    let c = case("mixed-script-types");
    let (facts, report) = (c["facts"].as_str().expect("facts"), c["report"].as_str().expect("report"));
    let a = call("plan", plan_params(&c, facts, report, json!(0.5))).expect("plan");
    let (o, out) = cli_plan(&dir("inverse-rate"), &c, facts, report, "0.5");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(a["plan"], std::fs::read_to_string(&out).expect("plan"), "the command line's plan, to the byte");
    let plan: Value = serde_json::from_str(a["plan"].as_str().expect("plan")).expect("plan");
    assert_eq!(plan["context"]["fee_rate_sat_vb"], json!(0.5));
    let refused = |rate: Value| call("plan", plan_params(&c, facts, report, rate)).expect_err("refused");
    let e = refused(json!("0.5"));
    assert_eq!((e.code, e.message.as_str()), (bmk_api::INVALID_PARAMS, "fee_rate must be a number of sat/vB"));
    for low in [json!(0.05), json!(0), json!(0.099)] {
        let e = refused(low.clone());
        assert_eq!(e.code, -32002, "{low}: {}", e.message);
        assert!(e.message.contains("at least 0.1 sat/vB"), "{low}: {}", e.message);
    }
    let e = refused(json!(0.1234));
    assert!(e.message.contains("at most three places"), "{}", e.message);
    let e = refused(Value::Null);
    assert_eq!(e.message, "fee_rate is required, as a number");
}

#[test]
fn inverse_the_api_s_json_names_an_output_a_waiting_transaction_spends_as_bmk_plan_does() {
    let c = case("mixed-script-types");
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let spent = plan["transactions"][0]["inputs"][1]["outpoint"].as_str().expect("outpoint").to_string();
    let waiting = "ab".repeat(32);
    let facts = with_mempool(&c, json!([{ "outpoint": spent, "txid": waiting }]));
    let report = report_of(&c, &facts);
    let a = call("plan", plan_params(&c, &facts, &report, json!(3))).expect("plan");
    let named: Vec<String> = warnings(&a).into_iter().filter(|w| w.contains("mempool")).collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(
        named[0].starts_with(&format!(
            "transaction 0 spends {spent}, which {waiting}, a transaction waiting in the mempool"
        )),
        "{}",
        named[0]
    );
    assert!(named[0].contains("payment") && named[0].contains("fee bump"), "{}", named[0]);
    let (o, _) = cli_plan(&dir("inverse-mempool"), &c, &facts, &report, "3");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("warning: {}\n", named[0])), "{}", stderr(&o));
}

// ---- DERIVED

#[test]
fn derived_an_output_named_in_mempool_spends_changes_no_level_of_the_report_and_no_output_of_the_plan() {
    let c = case("mixed-script-types");
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let spent = plan["transactions"][0]["inputs"][0]["outpoint"].as_str().expect("outpoint").to_string();
    let facts = with_mempool(&c, json!([{ "outpoint": spent, "txid": "cd".repeat(32) }]));
    let report = report_of(&c, &facts);
    let levels = |r: &str| -> Vec<(String, String)> {
        let v: Value = serde_json::from_str(r).expect("report");
        v["outputs"]
            .as_array()
            .expect("outputs")
            .iter()
            .map(|o| (o["outpoint"].as_str().expect("op").into(), o["level"].as_str().expect("level").into()))
            .collect()
    };
    assert_eq!(levels(&report), levels(c["report"].as_str().expect("report")), "the same levels");
    let a = call("plan", plan_params(&c, &facts, &report, json!(3))).expect("plan");
    let mine: Value = serde_json::from_str(a["plan"].as_str().expect("plan")).expect("plan");
    // The plan differs only by the report's digest it names: the same transactions, the same outputs kept.
    assert_eq!(mine["transactions"], plan["transactions"]);
    assert_eq!(mine["kept"], plan["kept"]);
    assert_eq!(mine["warnings"], plan["warnings"]);
    let parsed = bmk_core::facts_json::parse_facts(&facts).expect("facts");
    assert_eq!(parsed.meta.counts.mempool_spends, 1);
}
