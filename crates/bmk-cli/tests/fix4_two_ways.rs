//! One script written two ways, on the pieces of Sparrow's run on the main network
//! (`tests/fix4_sparrow/`): an address list beside the descriptor that derives its addresses, an
//! `addr()` of one of them, a chain written with and without its key origin. A source of facts asks
//! each script once; `bmk scan` counted it once per writing, and `bmk plan --accept-partial-history`
//! refused what had been given the same inputs. The scan now counts the distinct scripts too, and
//! writes their number in the report (`distinct_scripts`) when the inputs' numbers, as the plan
//! counts them, give another one; an output goes to the input whose descriptor can spend it.
//!
//!   PASSING   the exports and a list of two of their addresses are planned as the migration sent,
//!             the destination a chain of an export, to its txid;
//!   BREAKING  a list with an address the server was not asked about is still refused, and a report
//!             whose number was changed too;
//!   NEUTRAL   where nothing is written twice the report gets no new member, and a list changes no
//!             output, level or total;
//!   INVERSE   the other writing given first (an `addr()`, the chain without its origin) leaves the
//!             plan the export's descriptor; the local API makes the command line's report and plan;
//!   DERIVED   the number is the one the server was asked, the report matches its schema and is the
//!             same bytes each time.
//!
//! Public data only: extended public keys, addresses, chain facts, a plan.

#[path = "../../bmk-scan/tests/schema_check/mod.rs"]
mod schema_check;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

/// The txid of the migration Sparrow signed.
const SENT: &str = "31045ab4402fdc24f4118b31c4eb4cb1fd632f2de104e38394ddbb5ad6eb6623";
/// The first receive address of the Taproot wallet, which holds the output migrated.
const TAPROOT: &str = "bc1pwj43prwc3kcfu4g7ajqp0kmw0233cgxq75d80ddn6n4a8ex507xqnwf7gj";
/// The first receive address of the SegWit wallet, which the migration pays.
const SEGWIT: &str = "bc1qllxttqre48mujjyg352729w4x97emrc788eu4r";
/// An address neither wallet derives (BIP 84's test vector).
const STRANGER: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

const EXPORTS: [&str; 2] = ["export-taproot.txt", "export-segwit.txt"];
const SCHEMA: &str = include_str!("../../../schema/exposure-report-1.schema.json");

/// Options of `bmk`, each with its value.
type Inputs = Vec<(&'static str, String)>;

fn at(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fix4_sparrow").join(file)
}

fn read(file: &str) -> String {
    std::fs::read_to_string(at(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).expect("JSON")
}

fn s(p: &Path) -> String {
    p.to_str().expect("path").to_string()
}

fn bmk(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bmk-fix4-two-ways-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn exports() -> Inputs {
    EXPORTS.iter().map(|f| ("--descriptor-file", s(&at(f)))).collect()
}

/// The receive line of an export, without its checksum.
fn receive(export: &str) -> String {
    let text = read(export);
    let line = text.lines().skip_while(|l| !l.starts_with("# Receive descriptor")).nth(1).expect("the receive line");
    line.split('#').next().expect("a descriptor").to_string()
}

/// The destination of the run: the SegWit wallet's receive chain.
fn destination() -> String {
    receive("export-segwit.txt")
}

fn list_of(addresses: &[&str]) -> String {
    addresses.iter().map(|a| format!("{a}\n")).collect()
}

/// `bmk scan` of `inputs`, and of an address list when one is given, over the run's facts: the report.
fn scan(name: &str, inputs: &Inputs, list: Option<&str>) -> String {
    let d = dir(name);
    let out = d.join("report.json");
    let mut args: Vec<String> = ["scan", "--network", "bitcoin", "--facts", &s(&at("facts.json")), "--out", &s(&out)]
        .map(str::to_string)
        .to_vec();
    for (option, value) in inputs {
        args.extend([option.to_string(), value.clone()]);
    }
    if let Some(list) = list {
        std::fs::write(d.join("addresses.txt"), list).expect("write");
        args.extend(["--addresses".to_string(), s(&d.join("addresses.txt"))]);
    }
    let o = bmk(&args);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let written = std::fs::read_to_string(&out).expect("a report");
    let _ = std::fs::remove_dir_all(&d);
    written
}

/// `bmk plan` of a report with the descriptors and files of `inputs`, the destination a chain of an
/// export, under the facts' partial history: its run and the plan written.
fn plan(name: &str, report: &str, inputs: &Inputs) -> (Output, Option<String>) {
    let d = dir(name);
    let (from, out) = (d.join("report.json"), d.join("plan.json"));
    std::fs::write(&from, report).expect("write");
    let mut args: Vec<String> =
        ["plan", "--report", &s(&from), "--facts", &s(&at("facts.json")), "--network", "bitcoin"]
            .map(str::to_string)
            .to_vec();
    for (option, value) in inputs {
        args.extend([option.to_string(), value.clone()]);
    }
    args.extend(["--destination".to_string(), destination()]);
    args.extend(
        ["--fee-rate", "1", "--max-fee", "300", "--include-small", "--accept-partial-history", "--out", &s(&out)]
            .map(str::to_string),
    );
    let o = bmk(&args);
    let written = std::fs::read_to_string(&out).ok();
    let _ = std::fs::remove_dir_all(&d);
    (o, written)
}

/// The plan's transactions are those of the migration sent.
fn assert_sent(o: &Output, written: Option<String>) {
    assert_eq!(o.status.code(), Some(0), "{}", stderr(o));
    let plan = json_of(&written.expect("a plan"));
    assert_eq!(plan["transactions"], json_of(&read("plan.json"))["transactions"]);
    assert_eq!(plan["transactions"][0]["txid"], SENT);
}

/// Each input of a report: its scripts, and those holding unspent outputs.
fn counts(report: &Value) -> Vec<(u64, u64)> {
    report["inputs"]
        .as_array()
        .expect("inputs")
        .iter()
        .map(|i| (i["scripts"].as_u64().unwrap(), i["scripts_with_unspent_outputs"].as_u64().unwrap()))
        .collect()
}

// ---- PASSING ---------------------------------------------------------------------------------------

/// The exports and a list of two of their addresses: 83 scripts input by input, 81 distinct, written;
/// the plan takes the destination, a chain of the SegWit export, and is the migration sent.
#[test]
fn passing_an_address_list_beside_its_descriptors_is_counted_once_and_planned() {
    let written = scan("passing-scan", &exports(), Some(&list_of(&[TAPROOT, SEGWIT])));
    let report = json_of(&written);
    assert_eq!(counts(&report), [(41, 1), (40, 0), (2, 1)]);
    assert_eq!(report["distinct_scripts"], 81);
    let (o, planned) = plan("passing-plan", &written, &exports());
    assert_sent(&o, planned);
}

// ---- BREAKING --------------------------------------------------------------------------------------

/// The count still holds the facts to the scan: a listed address the server was not asked about makes
/// 82 distinct scripts, and no plan is written.
#[test]
fn breaking_a_list_with_an_address_the_server_was_not_asked_about_is_still_refused() {
    let written = scan("breaking-scan", &exports(), Some(&list_of(&[TAPROOT, STRANGER])));
    assert_eq!(json_of(&written)["distinct_scripts"], 82);
    let (o, planned) = plan("breaking-plan", &written, &exports());
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("asked about 81 wallet scripts and the report's scan derived 82, each counted once"),
        "{}",
        stderr(&o)
    );
    assert!(planned.is_none(), "nothing written");
}

/// The number is under the report's digest: changed, the report is refused.
#[test]
fn breaking_a_report_whose_distinct_number_was_changed_is_refused() {
    let written = scan("changed-scan", &exports(), Some(&list_of(&[TAPROOT, STRANGER])));
    let changed = written.replace("\"distinct_scripts\": 82", "\"distinct_scripts\": 81");
    assert_ne!(changed, written);
    let (o, planned) = plan("changed-plan", &changed, &exports());
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("digest"), "{}", stderr(&o));
    assert!(planned.is_none());
}

// ---- NEUTRAL ---------------------------------------------------------------------------------------

/// No new member where the inputs' numbers already give the distinct ones: the exports alone, the
/// destination given beside them, a list of another address. A list of the wallet's addresses changes
/// no output (each stays its descriptor's) and no total.
#[test]
fn neutral_without_a_script_written_twice_the_report_gets_no_member_and_a_list_changes_no_output() {
    let alone = json_of(&scan("neutral-alone", &exports(), None));
    assert!(alone.get("distinct_scripts").is_none());
    let mut beside = exports();
    beside.push(("--descriptor", destination()));
    assert!(json_of(&scan("neutral-beside", &beside, None)).get("distinct_scripts").is_none());
    let stranger = json_of(&scan("neutral-stranger", &exports(), Some(&list_of(&[STRANGER]))));
    assert!(stranger.get("distinct_scripts").is_none());
    let listed = json_of(&scan("neutral-listed", &exports(), Some(&list_of(&[TAPROOT, SEGWIT]))));
    assert_eq!(listed["outputs"], alone["outputs"]);
    assert_eq!(listed["summary"], alone["summary"]);
}

// ---- INVERSE ---------------------------------------------------------------------------------------

/// The other writing given before the export, as `--descriptor`: an `addr()` of the output's address,
/// which spends nothing, leaves the output to the export; the chain without its key origin is passed
/// over by the plan for the writing that names the origin a signer needs. Each counted once, each
/// plan the migration sent.
#[test]
fn inverse_an_addr_or_a_chain_without_its_origin_given_first_leaves_the_plan_the_export_s_descriptor() {
    let chain = receive("export-taproot.txt");
    let (start, end) = (chain.find('[').expect("an origin"), chain.find(']').expect("an origin"));
    let without_origin = format!("{}{}", &chain[..start], &chain[end + 1..]);
    for (name, other, input) in [("addr", format!("addr({TAPROOT})"), 1), ("origin", without_origin, 0)] {
        let mut inputs = vec![("--descriptor", other)];
        inputs.extend(exports());
        let written = scan(&format!("inverse-{name}-scan"), &inputs, None);
        let report = json_of(&written);
        assert_eq!(report["distinct_scripts"], 81, "{name}");
        assert_eq!(report["outputs"][0]["source"], json!({ "input": input, "derivation_index": 0 }), "{name}");
        let (o, planned) = plan(&format!("inverse-{name}-plan"), &written, &inputs);
        assert_sent(&o, planned);
    }
}

/// The local API, given the exports' texts and the list's, writes the command line's report and, given
/// the descriptors the scan read, its plan.
#[test]
fn inverse_the_local_api_given_the_list_makes_the_command_line_s_report_and_plan() {
    let list = list_of(&[TAPROOT, SEGWIT]);
    let written = scan("api-scan", &exports(), Some(&list));
    let server = bmk_api::Server::default();
    let api = bmk_api::call(
        "scan",
        &json!({ "network": "bitcoin", "descriptor_files": EXPORTS.map(read), "address_lists": [list],
                 "facts": read("facts.json") }),
        &server,
    )
    .result
    .unwrap_or_else(|e| panic!("the API: {}", e.message));
    assert_eq!(api["report"].as_str(), Some(written.as_str()));
    let request = bmk_ops::scan::ScanRequest {
        network: "bitcoin".to_string(),
        descriptor_files: EXPORTS.map(read).to_vec(),
        gap_limit: 20,
        ..Default::default()
    };
    let texts: Vec<String> =
        bmk_ops::scan::descriptors_read(&request).expect("read").into_iter().map(|d| d.text).collect();
    let (o, cli) = plan("api-plan", &written, &exports());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let api = bmk_api::call(
        "plan",
        &json!({ "network": "bitcoin", "report": written, "facts": read("facts.json"), "descriptors": texts,
                 "destination": destination(), "fee_rate": 1, "max_fee": 300, "include_small": true,
                 "accept_partial_history": true }),
        &server,
    )
    .result
    .unwrap_or_else(|e| panic!("the API: {}", e.message));
    assert_eq!(api["plan"].as_str(), cli.as_deref());
}

// ---- DERIVED ---------------------------------------------------------------------------------------

/// The distinct number is the server's: the wallet scripts it was asked about. The report that carries
/// it matches the schema, which takes a count only, and the same scan writes the same bytes.
#[test]
fn derived_the_number_is_the_server_s_matches_the_schema_and_is_the_same_each_time() {
    let list = list_of(&[TAPROOT, SEGWIT]);
    let written = scan("derived-scan", &exports(), Some(&list));
    let report = json_of(&written);
    let asked = json_of(&read("facts.json"))["provenance"].clone();
    assert_eq!(
        report["distinct_scripts"].as_u64().unwrap(),
        asked["scripts_asked"].as_u64().unwrap() - asked["neighbour_scripts_asked"].as_u64().unwrap()
    );
    let schema = json_of(SCHEMA);
    assert!(schema_check::errors(&schema, &report).is_empty(), "{:?}", schema_check::errors(&schema, &report));
    let mut wrong = report.clone();
    wrong["distinct_scripts"] = json!("81");
    assert!(!schema_check::errors(&schema, &wrong).is_empty());
    assert_eq!(scan("derived-again", &exports(), Some(&list)), written);
}
