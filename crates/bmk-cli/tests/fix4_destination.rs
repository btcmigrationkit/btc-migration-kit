//! A wallet read from a device's export, on the main network (the emulators of Blockstream Jade and of
//! the Keystone 3 Pro, 14/12/2026; their public pieces in `tests/fix4_destination/`):
//!
//! * J1 (K3): read through a server, the destination `/0/*` of an account read as `<0;1>` was refused
//!   ("the destination must be scanned as a descriptor of its own"), though its scripts were asked: the
//!   report counts each input's scripts, not each chain's. The plan now derives the chains again, by
//!   the scan's rule, from the descriptors and files given to it and the facts, at the gap limit that
//!   gives the report's numbers, and takes the destination within what the server was asked about;
//! * J2: `bmk scan` never wrote the descriptors it read from an export, which shows neither its keys
//!   nor its descriptors: the person could not write `--destination`. It now writes each, whole, and
//!   each chain of a `<0;1>` one, in its lines; the report does not change.
//!
//! The cases:
//!
//!   J1 PASSING   the command of the reproduction, the two exports and the receive chain of the SegWit
//!                one as the destination, makes the plan: the Taproot output to the destination's index
//!                0, on the server's word;
//!   J1 BREAKING  without one of the files the scan was given, the plan cannot count, and refuses saying
//!                what to give; a destination no scan derived is refused as before;
//!   J1 NEUTRAL   the counting changes no report: the scan of the same pieces writes the report of the
//!                reproduction, to the byte but for the version that writes it;
//!   J1 INVERSE   the local API, given the descriptors the scan wrote, makes the command line's plan, to
//!                the byte;
//!   J1 DERIVED   the chains the plan derives again hold the report's numbers: 21 and 20 scripts for the
//!                Taproot account, 20 and 20 for the SegWit one, at a gap limit of 20;
//!   J2 PASSING   `bmk scan` writes each descriptor of the two exports, whole, with its checksum, and its
//!                receive and change chains;
//!   J2 BREAKING  an export missing a part is refused as before, and nothing of it is written;
//!   J2 NEUTRAL   the descriptors are written in the scan's lines only: the report keeps their checksums;
//!   J2 INVERSE   the descriptors written, given back to `bmk scan` as `--descriptor`, scan the same
//!                outputs under the same checksums;
//!   J2 DERIVED   Keystone's four descriptors are written with their receive chains, the SegWit one the
//!                destination the reproduction gave, and every checksum written is the descriptor's.
//!
//! Public data only: the devices' exports of their accounts (extended public keys), chain facts, a
//! report.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bmk_ops::scan::{descriptors_read, ScanRequest};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

fn at(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fix4_destination").join(file)
}

fn read(file: &str) -> String {
    std::fs::read_to_string(at(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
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
    let d = std::env::temp_dir().join(format!("bmk-fix4-destination-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn descriptor(text: &str) -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(text.split('#').next().expect("text").trim()).expect("a descriptor")
}

/// A report of the run, made by 0.1.3, as this version of the kit writes it from the same facts: the
/// same text, but for the tool's version it names and the digest over its content, computed as the
/// kit computes it.
fn report_at_this_version(report: &str) -> String {
    let was: Value = serde_json::from_str(report).expect("JSON");
    assert_eq!(was["tool"]["version"], "0.1.3", "the run's report names the version that made it");
    let old = was["digest"].as_str().expect("digest");
    assert_eq!(bmk_scan::canonical::report_digest(&was), old, "the run's report holds its digest");
    let named = "\"name\": \"btc-migration-kit\",\n    \"version\": \"0.1.3\"";
    assert_eq!(report.matches(named).count(), 1, "the tool named once");
    let text = report.replace(named, &named.replace("0.1.3", env!("CARGO_PKG_VERSION")));
    let digest = bmk_scan::canonical::report_digest(&serde_json::from_str(&text).expect("JSON"));
    text.replace(old, &digest)
}

/// The destination of the reproduction: the receive chain of Jade's SegWit account.
fn destination() -> String {
    read("jade/destination.txt").trim().to_string()
}

/// The command of the reproduction (Jade's TROUS.md, J1), with `files` given to `bmk plan`, and the
/// plan it writes.
fn plan(name: &str, files: &[&str], destination: &str) -> (Output, Option<String>) {
    let d = dir(name);
    let out = d.join("plan.json");
    let mut args: Vec<String> =
        ["plan", "--report", &s(&at("jade/report-1.json")), "--facts", &s(&at("jade/facts-1.json"))]
            .map(str::to_string)
            .to_vec();
    args.extend(["--accept-partial-history", "--network", "bitcoin"].map(str::to_string));
    for f in files {
        args.extend(["--descriptor-file".to_string(), s(&at(f))]);
    }
    args.extend(
        ["--destination", destination, "--fee-rate", "1", "--max-fee", "150", "--include-small", "--out", &s(&out)]
            .map(str::to_string),
    );
    let o = bmk(&args);
    let written = std::fs::read_to_string(&out).ok();
    let _ = std::fs::remove_dir_all(&d);
    (o, written)
}

const EXPORTS: [&str; 2] = ["jade/export-tr.ur.txt", "jade/export-wpkh.ur.txt"];

/// `bmk scan` of `inputs` (each `--descriptor-file` or `--descriptor` with its value) over `facts`:
/// its run and the report written.
fn scan(name: &str, facts: &str, inputs: &[(&str, String)]) -> (Output, Option<String>) {
    let d = dir(name);
    let out = d.join("report.json");
    let mut args: Vec<String> =
        ["scan", "--network", "bitcoin", "--facts", &s(&at(facts)), "--out", &s(&out)].map(str::to_string).to_vec();
    for (option, value) in inputs {
        args.extend([option.to_string(), value.clone()]);
    }
    let o = bmk(&args);
    let written = std::fs::read_to_string(&out).ok();
    let _ = std::fs::remove_dir_all(&d);
    (o, written)
}

fn files(paths: &[&str]) -> Vec<(&'static str, String)> {
    paths.iter().map(|p| ("--descriptor-file", s(&at(p)))).collect()
}

/// The lines `bmk scan` writes of the descriptors it read: `read: ...`, then their chains.
fn read_lines(o: &Output) -> Vec<String> {
    stderr(o)
        .lines()
        .filter(|l| ["read: ", "  receive chain: ", "  change chain: ", "  chain "].iter().any(|p| l.starts_with(p)))
        .map(str::to_string)
        .collect()
}

// ---- J1: the destination, a chain of an account read as <0;1> -----------------------------------------

/// J1 PASSING. The command of the reproduction makes the plan: the Taproot output, 1,500 sats at rest,
/// moves to index 0 of the SegWit account's receive chain, taken on the server's word.
#[test]
fn passing_the_receive_chain_of_an_account_read_from_an_export_is_taken_as_the_destination_on_a_server_s_word() {
    let (o, written) = plan("j1-passing", &EXPORTS, &destination());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let p: Value = serde_json::from_str(&written.expect("a plan")).expect("JSON");
    assert_eq!(p["context"]["freshness"], "server index, partial history, accepted by the user");
    let t = &p["transactions"][0];
    assert_eq!((t["inputs"][0]["value_sats"].clone(), t["outputs"][0]["index"].clone()), (json!(1_500), json!(0)));
    let paid = descriptor(&destination()).at_derivation_index(0).expect("index 0").script_pubkey();
    assert_eq!(t["outputs"][0]["script_pubkey"], paid.to_hex_string());
}

/// J1 BREAKING. Given only the SegWit export, the plan cannot derive the scan's Taproot chains, so it
/// cannot count which of the destination's addresses the server was asked about: refused, saying
/// what to give, and nothing written. A destination of a key no scan derived is refused as before.
#[test]
fn breaking_without_every_file_the_scan_was_given_or_with_a_destination_no_scan_derived_the_plan_is_refused() {
    let (o, written) = plan("j1-breaking", &["jade/export-wpkh.ur.txt"], &destination());
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(written.is_none(), "nothing written");
    let said = stderr(&o);
    assert!(
        said.contains("give bmk plan every descriptor, descriptor file and extended public key given to bmk scan")
            && said.contains("or scan the destination as a descriptor of its own"),
        "{said}"
    );
    // Keystone's SegWit account: a key the scan of Jade's exports never derived.
    let other = read("keystone/destination.txt").trim().to_string();
    let (o, written) = plan("j1-breaking-other", &EXPORTS, &other);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("is not one the report's scan derived"), "{}", stderr(&o));
    assert!(written.is_none());
}

/// J1 NEUTRAL. Counting the chains again changes no report: the scan of the same exports over the same
/// facts writes the report of the reproduction, to the byte but for the version that writes it.
#[test]
fn neutral_the_scan_of_the_same_pieces_writes_the_report_of_the_reproduction_to_the_byte() {
    let (o, written) = scan("j1-neutral", "jade/facts-1.json", &files(&EXPORTS));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(written.expect("a report"), report_at_this_version(&read("jade/report-1.json")));
}

/// J1 INVERSE. The local API, given as descriptors the texts the scan writes of the two exports, makes
/// the command line's plan, to the byte.
#[test]
fn inverse_the_local_api_given_the_descriptors_the_scan_wrote_makes_the_same_plan() {
    let (o, written) = plan("j1-inverse", &EXPORTS, &destination());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let request = ScanRequest {
        network: "bitcoin".to_string(),
        descriptor_files: EXPORTS.iter().map(|f| read(f)).collect(),
        gap_limit: 20,
        ..Default::default()
    };
    let texts: Vec<String> = descriptors_read(&request).expect("read").into_iter().map(|d| d.text).collect();
    let api = bmk_api::call(
        "plan",
        &json!({ "network": "bitcoin", "report": read("jade/report-1.json"), "facts": read("jade/facts-1.json"),
                 "descriptors": texts, "destination": destination(), "fee_rate": 1, "max_fee": 150,
                 "include_small": true, "accept_partial_history": true }),
        &bmk_api::Server::default(),
    )
    .result
    .unwrap_or_else(|e| panic!("the API: {}", e.message));
    assert_eq!(api["plan"].as_str(), written.as_deref());
}

/// J1 DERIVED. The chains the plan counts again are the scan's: by the scan's rule over the facts, a gap
/// limit of 20 gives 21 and 20 scripts to the Taproot account (its receive chain used at index 0) and
/// 20 and 20 to the SegWit one, the report's 41 and 40, and the server was asked about those 81 wallet
/// scripts and 17 neighbours.
#[test]
fn derived_the_chains_counted_again_hold_the_report_s_numbers_and_the_server_s() {
    let report: Value = serde_json::from_str(&read("jade/report-1.json")).unwrap();
    let scripts: Vec<u64> =
        report["inputs"].as_array().unwrap().iter().map(|i| i["scripts"].as_u64().unwrap()).collect();
    assert_eq!(scripts, [41, 40]);
    let facts: Value = serde_json::from_str(&read("jade/facts-1.json")).unwrap();
    assert_eq!(
        (facts["provenance"]["scripts_asked"].clone(), facts["provenance"]["neighbour_scripts_asked"].clone()),
        (json!(98), json!(17))
    );
    // The rule itself, over the facts: the Taproot receive chain holds the one output, at index 0.
    let parsed = bmk_core::facts_json::parse_facts(&read("jade/facts-1.json")).expect("facts");
    use bmk_core::ChainFacts as _;
    let request = ScanRequest {
        network: "bitcoin".to_string(),
        descriptor_files: EXPORTS.iter().map(|f| read(f)).collect(),
        gap_limit: 20,
        ..Default::default()
    };
    let read_back = descriptors_read(&request).expect("read");
    let chains: Vec<Descriptor<DescriptorPublicKey>> =
        read_back.iter().flat_map(|d| d.chains.iter().map(|(_, t)| descriptor(t))).collect();
    let ranged = vec![true; chains.len()];
    let reach = bmk_scan::derivation_reach(&ranged, 20, bmk_scan::MAX_DERIVATION_INDEX, &mut |k, start, end| {
        Ok::<_, ()>(
            (start..end)
                .map(|i| {
                    let script = chains[k].at_derivation_index(i).unwrap().script_pubkey();
                    bmk_scan::ScriptUse {
                        used: parsed.index.script_used(&script),
                        holding: !parsed.index.unspent_outputs(&script).is_empty(),
                    }
                })
                .collect(),
        )
    })
    .expect("the rule");
    assert_eq!(reach.scripts, [21, 20, 20, 20]);
    assert_eq!(descriptor(&destination()), chains[2], "the destination is the SegWit receive chain");
}

// ---- J2: the descriptors the scan read --------------------------------------------------------------

/// J2 PASSING. `bmk scan` writes each descriptor of the two exports, whole, under the checksum the
/// report records, then its receive and change chains, each with its own checksum.
#[test]
fn passing_bmk_scan_writes_each_descriptor_of_the_exports_whole_with_its_chains() {
    let (o, _) = scan("j2-passing", "jade/facts-1.json", &files(&EXPORTS));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let lines = read_lines(&o);
    assert_eq!(lines.len(), 6, "{lines:?}");
    assert!(lines[0].starts_with("read: descriptor file 1, descriptor 1: tr([4edc6216/86"), "{}", lines[0]);
    assert!(lines[0].ends_with("/<0;1>/*)#993p6y3m"), "{}", lines[0]);
    assert!(lines[3].starts_with("read: descriptor file 2, descriptor 1: wpkh([4edc6216/84"), "{}", lines[3]);
    assert!(lines[3].ends_with("/<0;1>/*)#mqe0x2fp"), "{}", lines[3]);
    for (line, which) in [(1, "receive"), (2, "change"), (4, "receive"), (5, "change")] {
        assert!(lines[line].starts_with(&format!("  {which} chain: ")), "{}", lines[line]);
    }
    let written = lines[4].trim_start().strip_prefix("receive chain: ").expect("the receive chain");
    assert_eq!(descriptor(written), descriptor(&destination()), "the destination of the reproduction");
}

/// J2 BREAKING. An export missing one of its parts is refused as before, and nothing of it is written.
#[test]
fn breaking_an_export_missing_a_part_is_refused_and_nothing_of_it_is_written() {
    let d = dir("j2-breaking");
    let short: String = read("jade/export-wpkh.ur.txt").lines().skip(1).map(|l| format!("{l}\n")).collect();
    std::fs::write(d.join("short.ur.txt"), short).unwrap();
    let (o, written) =
        scan("j2-breaking-scan", "jade/facts-1.json", &[("--descriptor-file", s(&d.join("short.ur.txt")))]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    // 0.1.4: the parts left are read as parts of the fountain code, and say what they rebuild.
    let said = stderr(&o);
    assert!(said.contains("rebuild 4 of the code's 5 fragments") && said.contains("give more of its parts"), "{said}");
    assert!(read_lines(&o).is_empty() && written.is_none(), "{}", stderr(&o));
    let _ = std::fs::remove_dir_all(&d);
}

/// J2 NEUTRAL. The descriptors are written in the scan's lines, never in its report: the report keeps
/// each input's checksums alone, as the reproduction's.
#[test]
fn neutral_the_report_keeps_the_checksums_alone_and_no_descriptor_text() {
    let (o, written) = scan("j2-neutral", "jade/facts-1.json", &files(&EXPORTS));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let report = written.expect("a report");
    let inputs: Vec<Value> = serde_json::from_str::<Value>(&report).unwrap()["inputs"].as_array().unwrap().clone();
    assert_eq!(
        inputs.iter().map(|i| i["descriptor_checksums"].clone()).collect::<Vec<_>>(),
        [json!(["993p6y3m"]), json!(["mqe0x2fp"])]
    );
    assert!(!report.contains("xpub"), "no extended key in the report");
}

/// J2 INVERSE. The texts written, given back to `bmk scan` as `--descriptor`, scan the same outputs
/// under the same checksums: what the scan writes is what the kit reads.
#[test]
fn inverse_the_descriptors_written_given_back_scan_the_same_outputs_under_the_same_checksums() {
    let (o, from_files) = scan("j2-inverse-files", "jade/facts-1.json", &files(&EXPORTS));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let texts: Vec<String> = read_lines(&o)
        .iter()
        .filter_map(|l| l.strip_prefix("read: ").and_then(|l| l.split_once(": ")).map(|(_, t)| t.to_string()))
        .collect();
    assert_eq!(texts.len(), 2);
    let given: Vec<(&str, String)> = texts.iter().map(|t| ("--descriptor", t.clone())).collect();
    let (o, from_texts) = scan("j2-inverse-texts", "jade/facts-1.json", &given);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let of = |r: &str| -> (Value, Vec<Value>) {
        let v: Value = serde_json::from_str(r).unwrap();
        (
            v["outputs"].clone(),
            v["inputs"].as_array().unwrap().iter().map(|i| i["descriptor_checksums"].clone()).collect(),
        )
    };
    assert_eq!(of(&from_texts.expect("a report")), of(&from_files.expect("a report")));
}

/// J2 DERIVED. Keystone's four descriptors (its export, read as Sparrow reads it) are written, each
/// with its receive chain; the SegWit receive chain is the destination its reproduction gave; and the
/// checksum written after each text is the one the kit computes of it.
#[test]
fn derived_keystone_s_four_descriptors_are_written_with_their_chains_and_their_own_checksums() {
    let (o, _) = scan("j2-derived", "jade/facts-0.json", &files(&["keystone/descriptors.txt"]));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let lines = read_lines(&o);
    let reads: Vec<&String> = lines.iter().filter(|l| l.starts_with("read: ")).collect();
    assert_eq!(reads.len(), 4, "{lines:?}");
    for (n, l) in reads.iter().enumerate() {
        assert!(l.starts_with(&format!("read: descriptor file 1, descriptor {}: ", n + 1)), "{l}");
    }
    let receive: Vec<String> =
        lines.iter().filter_map(|l| l.trim_start().strip_prefix("receive chain: ").map(str::to_string)).collect();
    assert_eq!(receive.len(), 4);
    assert!(receive.iter().any(|t| descriptor(t) == descriptor(read("keystone/destination.txt").trim())));
    for text in lines.iter().filter_map(|l| l.rsplit_once(": ").map(|(_, t)| t.to_string())) {
        let (body, sum) = text.split_once('#').expect("a checksum");
        let parsed =
            bmk_inputs::descriptors::parse_descriptor(body, bitcoin::Network::Bitcoin, "d").expect("read back");
        assert_eq!(parsed.checksum, sum, "{text}");
    }
}
