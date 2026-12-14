//! Sparrow 2.5.7's "Output Descriptor" export on the main network (14/12/2026; its public pieces in
//! `tests/fix4_sparrow/`). The export writes its wallet as `<0;1>` and then each chain again, `/0/*`
//! and `/1/*`: `bmk-facts` asked each script once, 81 of them, `bmk scan` derived each twice, 162,
//! and `bmk plan --accept-partial-history` refused what had been given the same files. A descriptor
//! of a file that only writes again what others of the file write is now passed over: a script
//! described twice is one script.
//!
//! The pieces: the two exports as Sparrow wrote them (`export-*.txt`), the same without their `<0;1>`
//! line (`chains-*.txt`, what the run gave the kit to get past the refusal), the facts read before
//! and after the migration (`facts*.json`), and the report and plan of the run (`report.json`,
//! `plan.json`), whose transaction was signed in Sparrow and confirmed.
//!
//!   PASSING   the command of the run, on the exports as written, makes the plan of the migration
//!             sent: the same transaction, to its txid;
//!   BREAKING  a repeat with a wrong checksum is still refused by its line, and facts that asked the
//!             repeats (162 scripts) do not fit the scan;
//!   NEUTRAL   files without a repeat give the report the run wrote, and descriptors that give other
//!             scripts are all kept;
//!   INVERSE   the repeats written before the `<0;1>` line, or in a `listdescriptors` answer, read the
//!             same; the local API makes the command line's report and plan, to the byte;
//!   DERIVED   passing over a repeat loses no script and keeps none twice, the report's scripts are
//!             those the server was asked about, the scan is the same bytes each time, and the check
//!             after reads the exports as written.
//!
//! Public data only: two exports of extended public keys, chain facts, a report, a plan.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::Network;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file, ParsedDescriptor, SingleDescriptor};
use serde_json::{json, Value};

/// The txid of the migration Sparrow signed, confirmed in block 980,154.
const SENT: &str = "31045ab4402fdc24f4118b31c4eb4cb1fd632f2de104e38394ddbb5ad6eb6623";

const EXPORTS: [&str; 2] = ["export-taproot.txt", "export-segwit.txt"];
const CHAINS: [&str; 2] = ["chains-taproot.txt", "chains-segwit.txt"];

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
    let d = std::env::temp_dir().join(format!("bmk-fix4-sparrow-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// The descriptor lines of a file, its comments and blank lines aside.
fn lines(file: &str) -> Vec<String> {
    read(file).lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect()
}

/// The destination of the run: the line under `# Receive descriptor:` of the SegWit wallet's export,
/// without its checksum.
fn destination() -> String {
    let text = read("export-segwit.txt");
    let line = text.lines().skip_while(|l| !l.starts_with("# Receive descriptor")).nth(1).expect("the receive line");
    line.split('#').next().expect("a descriptor").to_string()
}

/// `bmk scan` of the descriptor files (paths) and the destination over `facts`: its run and the
/// report written.
fn scan(name: &str, facts: &Path, files: &[PathBuf]) -> (Output, Option<String>) {
    let d = dir(name);
    let out = d.join("report.json");
    let mut args: Vec<String> =
        ["scan", "--network", "bitcoin", "--facts", &s(facts), "--out", &s(&out)].map(str::to_string).to_vec();
    for f in files {
        args.extend(["--descriptor-file".to_string(), s(f)]);
    }
    args.extend(["--descriptor".to_string(), destination()]);
    let o = bmk(&args);
    let written = std::fs::read_to_string(&out).ok();
    let _ = std::fs::remove_dir_all(&d);
    (o, written)
}

/// The report of a scan that succeeds, over one of the fixtures' facts.
fn report(name: &str, facts: &str, files: &[&str]) -> String {
    let (o, written) = scan(name, &at(facts), &files.iter().map(|f| at(f)).collect::<Vec<_>>());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    written.expect("a report")
}

/// The command of the run (`bmk plan`) on a report and its facts, with the exports as written, and
/// the plan it writes.
fn plan(name: &str, report: &str, facts: &Path) -> (Output, Option<String>) {
    let d = dir(name);
    let (from, out) = (d.join("report.json"), d.join("plan.json"));
    std::fs::write(&from, report).expect("write");
    let mut args: Vec<String> =
        ["plan", "--report", &s(&from), "--facts", &s(facts), "--network", "bitcoin"].map(str::to_string).to_vec();
    for f in EXPORTS {
        args.extend(["--descriptor-file".to_string(), s(&at(f))]);
    }
    args.extend(["--descriptor".to_string(), destination(), "--destination".to_string(), destination()]);
    args.extend(
        ["--fee-rate", "1", "--max-fee", "300", "--include-small", "--accept-partial-history", "--out", &s(&out)]
            .map(str::to_string),
    );
    let o = bmk(&args);
    let written = std::fs::read_to_string(&out).ok();
    let _ = std::fs::remove_dir_all(&d);
    (o, written)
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

fn checksums(report: &Value) -> Vec<Value> {
    report["inputs"].as_array().expect("inputs").iter().map(|i| i["descriptor_checksums"].clone()).collect()
}

/// A report but for the version that wrote it, and the digest that covers it.
fn but_the_version(mut report: Value) -> Value {
    let o = report.as_object_mut().expect("a report");
    o.remove("tool");
    o.remove("digest");
    report
}

fn file_descriptors(text: &str) -> Vec<ParsedDescriptor> {
    parse_descriptor_file(text, Network::Bitcoin, "descriptor file 1").expect("a descriptor file")
}

fn singles(descriptors: &[ParsedDescriptor]) -> Vec<SingleDescriptor> {
    descriptors.iter().flat_map(|d| d.singles.clone()).collect()
}

// ---- PASSING ---------------------------------------------------------------------------------------

/// The run's command on the exports as Sparrow wrote them: 20 scripts for the destination, 41 and 40
/// for the two wallets, and the plan of the migration Sparrow signed, to its txid.
#[test]
fn passing_sparrow_s_export_as_written_is_counted_once_and_planned_as_the_migration_sent() {
    let written = report("passing-scan", "facts.json", &EXPORTS);
    assert_eq!(counts(&json_of(&written)), [(20, 0), (41, 1), (40, 0)]);
    let (o, plan) = plan("passing-plan", &written, &at("facts.json"));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let (plan, sent) = (json_of(&plan.expect("a plan")), json_of(&read("plan.json")));
    assert_eq!(plan["transactions"], sent["transactions"]);
    assert_eq!(plan["kept"], sent["kept"]);
    assert_eq!(plan["transactions"][0]["txid"], SENT);
    assert_eq!(plan["context"]["freshness"], "server index, partial history, accepted by the user");
}

// ---- BREAKING --------------------------------------------------------------------------------------

/// A repeat is read before it is passed over: one whose checksum is wrong refuses the file, by its
/// line, and no report is written.
#[test]
fn breaking_a_repeated_line_with_a_wrong_checksum_is_still_refused_by_its_line() {
    let d = dir("breaking-checksum");
    let repeat = lines("export-taproot.txt")[1].clone();
    let last = if repeat.ends_with('q') { "p" } else { "q" };
    let wrong = format!("{}{last}", &repeat[..repeat.len() - 1]);
    std::fs::write(d.join("export.txt"), read("export-taproot.txt").replace(&repeat, &wrong)).expect("write");
    let (o, written) = scan("breaking-checksum-scan", &at("facts.json"), &[d.join("export.txt")]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("descriptor file 2, line 6: its checksum does not match"), "{}", stderr(&o));
    assert!(written.is_none());
    let _ = std::fs::remove_dir_all(&d);
}

/// The count still holds the facts to the scan: facts that say the server was asked about each
/// repeat too, 162 wallet scripts, are refused, and no plan is written.
#[test]
fn breaking_facts_that_asked_the_repeats_do_not_fit_the_scan_and_are_refused() {
    let d = dir("breaking-count");
    let mut facts = json_of(&read("facts.json"));
    facts["provenance"]["scripts_asked"] = json!(162 + 17);
    std::fs::write(d.join("facts.json"), facts.to_string()).expect("write");
    let exports: Vec<PathBuf> = EXPORTS.iter().map(|f| at(f)).collect();
    let (o, written) = scan("breaking-count-scan", &d.join("facts.json"), &exports);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let (o, plan) = plan("breaking-count-plan", &written.expect("a report"), &d.join("facts.json"));
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(stderr(&o).contains("asked about 162 wallet scripts and the report's scan derived 81"), "{}", stderr(&o));
    assert!(plan.is_none(), "nothing written");
    let _ = std::fs::remove_dir_all(&d);
}

// ---- NEUTRAL ---------------------------------------------------------------------------------------

/// The exports without their `<0;1>` line hold no repeat: their report is the one the run wrote,
/// but for the version that writes it. Both chains are kept, and so are two types of one key.
#[test]
fn neutral_files_without_a_repeat_read_as_before_and_other_scripts_are_all_kept() {
    let written = report("neutral", "facts.json", &CHAINS);
    assert_eq!(but_the_version(json_of(&written)), but_the_version(json_of(&read("report.json"))));
    assert_eq!(file_descriptors(&read("chains-segwit.txt")).len(), 2);
    let receive = destination();
    let legacy = receive.replacen("wpkh(", "pkh(", 1);
    assert_eq!(file_descriptors(&format!("{receive}\n{legacy}\n")).len(), 2);
}

// ---- INVERSE ---------------------------------------------------------------------------------------

/// The repeats first and the `<0;1>` line last, as lines or as `listdescriptors` writes them: the
/// wallet is still its `<0;1>` descriptor, once.
#[test]
fn inverse_the_repeats_written_first_or_in_listdescriptors_read_the_same() {
    let as_written = json_of(&report("inverse-written", "facts.json", &EXPORTS));
    let d = dir("inverse-order");
    let mut files = Vec::new();
    for (name, export) in [("taproot.txt", EXPORTS[0]), ("segwit.json", EXPORTS[1])] {
        let mut reversed = lines(export);
        reversed.reverse();
        let text = if name.ends_with(".json") {
            json!({ "descriptors": reversed.iter().map(|d| json!({ "desc": d })).collect::<Vec<_>>() }).to_string()
        } else {
            reversed.join("\n")
        };
        let file = file_descriptors(&text);
        assert_eq!(file.len(), 1, "{name}");
        assert_eq!(file[0].singles.len(), 2, "{name}");
        std::fs::write(d.join(name), text).expect("write");
        files.push(d.join(name));
    }
    let (o, written) = scan("inverse-order-scan", &at("facts.json"), &files);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let reversed = json_of(&written.expect("a report"));
    assert_eq!(reversed["outputs"], as_written["outputs"]);
    assert_eq!(counts(&reversed), counts(&as_written));
    assert_eq!(checksums(&reversed), checksums(&as_written));
    let _ = std::fs::remove_dir_all(&d);
}

/// The local API, given the exports' texts, writes the command line's report, and, given the
/// descriptors the scan read, its plan.
#[test]
fn inverse_the_local_api_reads_the_export_as_the_command_line_does() {
    let written = report("inverse-api-scan", "facts.json", &EXPORTS);
    let server = bmk_api::Server::default();
    let api = bmk_api::call(
        "scan",
        &json!({ "network": "bitcoin", "descriptors": [destination()],
                 "descriptor_files": EXPORTS.map(read), "facts": read("facts.json") }),
        &server,
    )
    .result
    .unwrap_or_else(|e| panic!("the API: {}", e.message));
    assert_eq!(api["report"].as_str(), Some(written.as_str()));
    let request = bmk_ops::scan::ScanRequest {
        network: "bitcoin".to_string(),
        descriptors: vec![destination()],
        descriptor_files: EXPORTS.map(read).to_vec(),
        gap_limit: 20,
        ..Default::default()
    };
    let texts: Vec<String> =
        bmk_ops::scan::descriptors_read(&request).expect("read").into_iter().map(|d| d.text).collect();
    assert_eq!(texts.len(), 3, "the destination and each wallet, once");
    let (o, cli) = plan("inverse-api-plan", &written, &at("facts.json"));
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

/// What is read holds every derivation path the lines write, and none twice, whatever form repeats
/// one: a line again, an address and its script, a key's `combo()` and one of its scripts.
#[test]
fn derived_passing_over_a_repeat_loses_no_script_and_keeps_none_twice() {
    for export in EXPORTS {
        let written: Vec<SingleDescriptor> = lines(export)
            .iter()
            .flat_map(|l| parse_descriptor(l, Network::Bitcoin, export).expect("a line").singles)
            .collect();
        assert_eq!(written.len(), 4, "{export}: each chain twice");
        let kept = singles(&file_descriptors(&read(export)));
        assert_eq!(kept.len(), 2, "{export}");
        assert!(written.iter().all(|w| kept.contains(w)), "{export}");
    }
    let segwit = "addr(bc1qllxttqre48mujjyg352729w4x97emrc788eu4r)";
    let script = "raw(0014ffccb58079a9f7c948888d15e515d5317d9d8f1e)";
    let taproot = "addr(bc1pwj43prwc3kcfu4g7ajqp0kmw0233cgxq75d80ddn6n4a8ex507xqnwf7gj)";
    assert_eq!(file_descriptors(&format!("{segwit}\n{script}\n{segwit}\n")).len(), 1);
    assert_eq!(file_descriptors(&format!("{segwit}\n{taproot}\n{script}\n")).len(), 2);
    let receive = destination();
    let key = receive.strip_prefix("wpkh(").and_then(|k| k.strip_suffix(')')).expect("a wpkh line");
    let file = file_descriptors(&format!("{receive}\ncombo({key})\n"));
    assert_eq!(file.len(), 1);
    assert!(file[0].text.starts_with("combo("), "{}", file[0].text);
}

/// The report's scripts of the two wallets are those the server was asked about, the neighbours
/// aside (the destination's are the SegWit wallet's receive chain, counted there), and the same
/// scan writes the same bytes.
#[test]
fn derived_the_scripts_counted_are_those_the_server_was_asked_about_each_time_the_same() {
    for (facts, wallet) in [("facts.json", 81), ("facts-after.json", 82)] {
        let written = report("derived-count", facts, &EXPORTS);
        let asked = json_of(&read(facts))["provenance"].clone();
        let asked_of_the_wallet =
            asked["scripts_asked"].as_u64().unwrap() - asked["neighbour_scripts_asked"].as_u64().unwrap();
        let wallets: u64 = counts(&json_of(&written)).iter().skip(1).map(|(scripts, _)| scripts).sum();
        assert_eq!((wallets, asked_of_the_wallet), (wallet, wallet), "{facts}");
        assert_eq!(report("derived-again", facts, &EXPORTS), written, "{facts}");
    }
}

/// The check after the migration, from scans of the exports as written before and after it: the
/// spent output gone, the planned one arrived.
#[test]
fn derived_the_check_after_reads_the_exports_as_written_and_finds_the_migration_complete() {
    let before = report("derived-before", "facts.json", &EXPORTS);
    let (o, planned) = plan("derived-plan", &before, &at("facts.json"));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let after = report("derived-after", "facts-after.json", &EXPORTS);
    let d = dir("derived-check");
    let paths = [("plan.json", planned.expect("a plan")), ("before.json", before), ("after.json", after)];
    for (name, text) in &paths {
        std::fs::write(d.join(name), text).expect("write");
    }
    let [p, b, a] = paths.map(|(name, _)| s(&d.join(name)));
    let o =
        bmk(&["after", "--plan", &p, "--before", &b, "--after", &a, "--min-confirmations", "1"].map(str::to_string));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(!stderr(&o).contains("FAIL"), "{}", stderr(&o));
    let _ = std::fs::remove_dir_all(&d);
}
