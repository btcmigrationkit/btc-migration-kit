//! Found by the emulators of Krux, SeedSigner and Passport, played end to end on the main network
//! (14/12/2026; their public pieces in `tests/fix4_devices/`, from the matrix's runs):
//!
//! * D1: `bmk plan` took no `--xpub`. After `bmk scan --xpub` (Krux), the plan given the destination
//!   as a descriptor of its own refused, and blamed the facts and the scan ("read the facts and scan
//!   the wallet with the same descriptors"), which had the same inputs. The plan now reads `--xpub` as
//!   `bmk scan` reads it, and a count it cannot make for want of an input names that input;
//! * D2: a plain `xpub` with its origin (`[fp/86h/0h/0h]xpub...`) was read as four script types: 335
//!   scripts sent to the server for Krux, 98 for SeedSigner's two accounts of the same types given as
//!   descriptors. The purpose of the origin (44h, 49h, 84h, 86h) now names the type the key is read
//!   as; without an origin, or under another purpose, nothing changes;
//! * D3: SeedSigner shows the pure parts of its `ur:crypto-account` code only at the start of the
//!   animation, and the reader refused a reading begun later. The fountain decoder (the Keystone's lot
//!   of 0.1.4) rebuilds it from SeedSigner's own mixed parts;
//! * D4: the Passport's file (Coldcard's generic JSON format) was called a "Coldcard export" in the
//!   warnings: it is now named by its format.
//!
//! The cases:
//!
//!   D1 PASSING   bmk plan given Krux's two keys, as bmk scan was, makes the plan of the run to the byte;
//!   D1 BREAKING  given the destination alone (the run's first try), the refusal names the keys it was
//!                not given and says to give them; a key no scan read is refused by its key;
//!   D1 NEUTRAL   the destination given as a descriptor too, or the eight descriptors the run gave
//!                instead of the keys, make the same plan;
//!   D1 INVERSE   given every key, over facts read by 0.1.3's four types, the refusal blames the facts;
//!   D1 DERIVED   the plan from the keys gives the PSBT Krux signed, to the byte;
//!   D2 PASSING   Krux's keys are read as the types their purposes name, one descriptor each;
//!   D2 BREAKING  no origin, another purpose, an unhardened one, or a version that names a type keep
//!                their reading; a multisig version is refused under any purpose;
//!   D2 NEUTRAL   no output changes level: Krux's report keeps its outputs, and every case of the
//!                migration vectors, its wallet given as keys read as one type or as four, finds its
//!                outputs at the same levels; the vectors' own scans write their reports;
//!   D2 INVERSE   (crates/bmk-sources/tests/fix4_devices.rs) the types the purpose leaves out stay
//!                neighbour scripts, as the servers counted them;
//!   D2 DERIVED   Krux's keys derive what SeedSigner's descriptors derive: 20, 41 and 40 scripts;
//!   D3 PASSING   a reading begun after the pure parts rebuilds SeedSigner's two accounts, and bmk scan
//!                finds the run's output with them;
//!   D3 BREAKING  too few mixed parts, or one miscopied, are refused saying what to do, and nothing of
//!                the code is repeated;
//!   D3 NEUTRAL   a reading from the start writes the report of the run, to the byte but for its version;
//!   D3 INVERSE   bmk plan reads the late parts as bmk scan does: the plan of the run, to the byte;
//!   D3 DERIVED   the late reading changes the report by the files' digests alone, in any order;
//!   D4 PASSING   bmk scan names the Passport's file by its format in its warning, and no "Coldcard
//!                export" is left;
//!   D4 BREAKING  a multisig section whose fingerprint lies is refused before any warning;
//!   D4 NEUTRAL   the Passport's report changes by that warning alone;
//!   D4 INVERSE   (crates/bmk-sources/tests/fix4_devices.rs) bmk-facts names the file as bmk scan does;
//!   D4 DERIVED   the plan from the new report is the run's but for the report's digest it names.
//!
//! Public data only: the devices' extended public keys, their export files, chain facts, reports,
//! plans and the PSBT the run wrote.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::bip32::{ChildNumber, Fingerprint, Xpub};
use bitcoin::hex::DisplayHex as _;
use bitcoin::Network;
use bmk_inputs::ur_account::crypto_account_descriptors;
use bmk_inputs::xpub::{parse_xpub, parse_xpub_every_type, XpubInput};
use bmk_ops::scan::ScanRequest;
use serde_json::{json, Value};

fn at(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fix4_devices").join(file)
}

fn read(file: &str) -> String {
    std::fs::read_to_string(at(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).expect("JSON")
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
    let d = std::env::temp_dir().join(format!("bmk-fix4-devices-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// `bmk scan` over `facts` with `inputs` (each option with its value): its run and the report written.
fn scan(name: &str, facts: &Path, inputs: &[(&str, String)]) -> (Output, Option<String>) {
    let d = dir(name);
    let out = d.join("report.json");
    let mut args: Vec<String> =
        ["scan", "--network", "bitcoin", "--facts", &s(facts), "--out", &s(&out)].map(str::to_string).to_vec();
    for (option, value) in inputs {
        args.extend([option.to_string(), value.clone()]);
    }
    let o = bmk(&args);
    let written = std::fs::read_to_string(&out).ok();
    let _ = std::fs::remove_dir_all(&d);
    (o, written)
}

/// `bmk plan` as the run made it (kit-c.sh: 1.1 sat/vB, at most 300 sats, the small outputs too, a
/// partial history accepted) from `report` and `facts`, with `inputs` and `destination`: its run and
/// the plan written.
fn plan(
    name: &str,
    report: &Path,
    facts: &Path,
    inputs: &[(&str, String)],
    destination: &str,
) -> (Output, Option<String>) {
    let d = dir(name);
    let out = d.join("plan.json");
    let mut args: Vec<String> =
        ["plan", "--report", &s(report), "--facts", &s(facts), "--network", "bitcoin"].map(str::to_string).to_vec();
    for (option, value) in inputs {
        args.extend([option.to_string(), value.clone()]);
    }
    args.extend(
        [
            "--destination",
            destination,
            "--fee-rate",
            "1.1",
            "--max-fee",
            "300",
            "--include-small",
            "--accept-partial-history",
            "--out",
            &s(&out),
        ]
        .map(str::to_string),
    );
    let o = bmk(&args);
    let written = std::fs::read_to_string(&out).ok();
    let _ = std::fs::remove_dir_all(&d);
    (o, written)
}

/// A report written to a file of its own, for a plan to read: the directory and the file.
fn kept(name: &str, report: &str) -> (PathBuf, PathBuf) {
    let d = dir(name);
    let path = d.join("report.json");
    std::fs::write(&path, report).expect("write the report");
    (d, path)
}

fn names(x: &XpubInput) -> Vec<&'static str> {
    x.descriptors.iter().map(|(name, _)| *name).collect()
}

// ---- Krux: its two extended public keys with their origins ---------------------------------------------

const KRUX_KEYS: [&str; 2] = ["krux/krux-tr-xpub.txt", "krux/krux-wpkh-xpub.txt"];

fn key(file: &str) -> String {
    read(file).trim().to_string()
}

/// The destination of the run: the receive chain of Krux's SegWit account.
fn krux_destination() -> String {
    format!("wpkh({}/0/*)", key(KRUX_KEYS[1]))
}

/// Krux's keys, as `--xpub`.
fn krux_keys() -> Vec<(&'static str, String)> {
    KRUX_KEYS.iter().map(|k| ("--xpub", key(k))).collect()
}

/// What the run gave `bmk-facts` and `bmk scan`: the two keys and the destination (kit-c.sh).
fn krux_scan_inputs() -> Vec<(&'static str, String)> {
    let mut inputs = krux_keys();
    inputs.push(("--descriptor", krux_destination()));
    inputs
}

fn krux_plan(name: &str, inputs: &[(&str, String)]) -> (Output, Option<String>) {
    plan(name, &at("krux/report.json"), &at("krux/facts.json"), inputs, &krux_destination())
}

// ---- D1: bmk plan --xpub ------------------------------------------------------------------------------

/// D1 PASSING. Krux's two keys given to `bmk plan` as they were to `bmk scan`, and the receive chain
/// of the SegWit one as the destination, make the plan of the run (made by the eight descriptors the
/// run gave instead), to the byte: the report of 0.1.3 read each key as four types, and records it.
#[test]
fn passing_bmk_plan_given_krux_s_keys_as_the_scan_was_makes_the_plan_of_the_run() {
    let (o, written) = krux_plan("d1-passing", &krux_keys());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(written.as_deref(), Some(read("krux/plan.json").as_str()));
    assert!(stderr(&o).contains("partial history, accepted by the user"), "{}", stderr(&o));
}

/// D1 BREAKING. The run's first try: the destination alone, as a descriptor of its own, as the guide
/// of 0.1.3 said. The plan cannot count once the scripts the keys and the destination both derive,
/// and its refusal now names the keys it was not given and says to give them, instead of blaming the
/// facts. A key no scan read (SeedSigner's) is refused by its key.
#[test]
fn breaking_without_the_keys_the_refusal_names_them_and_a_key_no_scan_read_is_refused() {
    let (o, written) = krux_plan("d1-breaking", &[("--descriptor", krux_destination())]);
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(written.is_none(), "nothing written");
    let said = stderr(&o);
    assert!(said.contains("the server was asked about 321 wallet scripts and the report's scan derived 341"), "{said}");
    assert!(
        said.contains("extended public key 2, extended public key 3 (not given to bmk plan)")
            && said.contains("(--descriptor, --descriptor-file, --xpub)"),
        "{said}"
    );
    assert!(!said.contains("read the facts"), "the facts are not blamed: {said}");

    let other = read("seedsigner/destination.txt");
    let other = other.trim().trim_start_matches("wpkh(").trim_end_matches("/0/*)").to_string();
    let (o, written) = krux_plan("d1-breaking-other", &[("--xpub", key(KRUX_KEYS[0])), ("--xpub", other)]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(written.is_none());
    let said = stderr(&o);
    assert!(
        said.contains("extended public key 2: its wpkh descriptor (checksum ")
            && said.contains("is not one the report's scan derived"),
        "{said}"
    );
}

/// D1 NEUTRAL. The destination given as a descriptor of its own beside the keys, as the run gave it
/// to all three commands, and the eight descriptors the run gave `bmk plan` instead of the keys (each
/// key's pkh, sh(wpkh), wpkh and tr), make the same plan, to the byte.
#[test]
fn neutral_the_destination_given_too_or_the_eight_descriptors_of_the_run_make_the_same_plan() {
    let expected = read("krux/plan.json");
    let mut with_destination = krux_keys();
    with_destination.push(("--descriptor", krux_destination()));
    let mut eight = Vec::new();
    for file in KRUX_KEYS {
        let k = key(file);
        for (open, close) in [("pkh(", ")"), ("sh(wpkh(", "))"), ("wpkh(", ")"), ("tr(", ")")] {
            eight.push(("--descriptor", format!("{open}{k}/<0;1>/*{close}")));
        }
    }
    eight.push(("--descriptor", krux_destination()));
    for (name, inputs) in [("keys-and-destination", with_destination), ("eight", eight)] {
        let (o, written) = krux_plan(&format!("d1-neutral-{name}"), &inputs);
        assert_eq!(o.status.code(), Some(0), "{name}: {}", stderr(&o));
        assert_eq!(written.as_deref(), Some(expected.as_str()), "{name}");
    }
}

/// D1 INVERSE. The other side of the refusal: Krux's facts were read by 0.1.3, each key as four types
/// (321 wallet scripts). Scanned again now, each key as its type, the report derives 81: given every
/// key, the plan cannot blame a missing input, and says the facts and the scan read different
/// scripts, to be read again.
#[test]
fn inverse_given_every_key_over_facts_read_another_way_the_refusal_blames_the_facts() {
    let (o, report) = scan("d1-inverse-scan", &at("krux/facts.json"), &krux_scan_inputs());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let (d, report) = kept("d1-inverse-report", &report.expect("a report"));
    let (o, written) = plan("d1-inverse", &report, &at("krux/facts.json"), &krux_keys(), &krux_destination());
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(written.is_none());
    let said = stderr(&o);
    assert!(
        said.contains(
            "the server was asked about 321 wallet scripts and the report's scan derived 81, with every input of the \
             scan given to bmk plan: the facts and the scan read different scripts; read the facts and scan the \
             wallet with the same inputs and the same gap limit"
        ),
        "{said}"
    );
    assert!(!said.contains("not given to bmk plan"), "{said}");
}

/// D1 DERIVED. The plan made from the keys is the one Krux signed: its transaction is the one sent and
/// confirmed (772cf613..., block 980,149), its input carries the key's origin (the device finds its key
/// by it), and `bmk psbt --signer krux` writes from it the PSBT of the run, to the byte.
#[test]
fn derived_the_plan_from_the_keys_gives_the_psbt_krux_signed() {
    let (o, written) = krux_plan("d1-derived", &krux_keys());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let text = written.expect("a plan");
    let p = json_of(&text);
    let tx = &p["transactions"][0];
    assert_eq!(tx["txid"], "772cf613ae1c93bfd1b17196a00bf1feea1577444895d3f0de66289c632ff6d8");
    assert_eq!(tx["inputs"][0]["outpoint"], "b16e738fb992359561a401a4b1fc09346668b1778f06d207a9bbbd7ae0a0ba41:0");
    let descriptor = tx["inputs"][0]["descriptor"].as_str().expect("descriptor");
    assert!(descriptor.starts_with("tr([a8b0e5f9/86'/0'/0']") && descriptor.contains("/0/0)#"), "{descriptor}");
    assert_eq!(tx["outputs"][0]["script_pubkey"], "0014d35c8922b47113d030a5e1786be909f7fa27edca");
    assert_eq!(tx["fee_sats"], 110);

    let d = dir("d1-derived-psbt");
    let plan_path = d.join("plan.json");
    std::fs::write(&plan_path, &text).expect("write the plan");
    let out = d.join("psbts");
    let o = bmk(&[
        "psbt".to_string(),
        "--plan".into(),
        s(&plan_path),
        "--facts".into(),
        s(&at("krux/facts.json")),
        "--signer".into(),
        "krux".into(),
        "--out-dir".into(),
        s(&out),
    ]);
    let psbt = std::fs::read(out.join("tx-0.psbt")).ok();
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(psbt, Some(std::fs::read(at("krux/tx-0.psbt")).expect("the run's PSBT")));
}

// ---- D2: a key read by the purpose of its origin -----------------------------------------------------------

/// D2 PASSING. Krux's Taproot key (`[a8b0e5f9/86h/0h/0h]`) is read as `tr` only, its SegWit key
/// (`/84h/`) as `wpkh` only; `bmk scan` writes one descriptor under each, and finds the run's output.
#[test]
fn passing_krux_s_keys_are_read_as_the_types_their_purposes_name() {
    let tr = parse_xpub(&key(KRUX_KEYS[0]), Network::Bitcoin, "key").expect("Krux's Taproot key");
    let wpkh = parse_xpub(&key(KRUX_KEYS[1]), Network::Bitcoin, "key").expect("Krux's SegWit key");
    assert_eq!(names(&tr), ["tr"]);
    assert_eq!(names(&wpkh), ["wpkh"]);

    let (o, report) = scan("d2-passing", &at("krux/facts.json"), &krux_scan_inputs());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let r = json_of(&report.expect("a report"));
    let checksums: Vec<Value> =
        r["inputs"].as_array().expect("inputs").iter().map(|i| i["descriptor_checksums"].clone()).collect();
    assert_eq!(checksums[1], json!([tr.descriptors[0].1.checksum]));
    assert_eq!(checksums[2], json!([wpkh.descriptors[0].1.checksum]));
    let read: Vec<String> =
        stderr(&o).lines().filter(|l| l.starts_with("read: extended public key")).map(str::to_string).collect();
    assert_eq!(read.len(), 2, "{read:?}");
    assert!(read[0].starts_with("read: extended public key 2 (tr): tr([a8b0e5f9/86'/0'/0']"), "{read:?}");
    assert!(read[1].starts_with("read: extended public key 3 (wpkh): wpkh([a8b0e5f9/84'/0'/0']"), "{read:?}");
    assert_eq!(r["outputs"].as_array().map(Vec::len), Some(1));
    assert_eq!(r["outputs"][0]["level"], "EXPOSED_AT_REST");
}

/// `key_text` (an extended public key) written again at `depth`, with `child_number` as its last
/// step: the same public key and chain code, so the same scripts below it, under an origin of that
/// many steps that ends with that step, which BIP 380 asks of an origin (the kit refuses an origin
/// its key contradicts: more steps than its depth, another last step, or with no step another
/// fingerprint than its own). A key of depth 0 is a master's: no parent, child number 0.
fn at_depth(key_text: &str, depth: u8, child_number: ChildNumber) -> Xpub {
    let key = Xpub::from_str(key_text).expect("an extended public key");
    let is_master = depth == 0;
    Xpub {
        depth,
        child_number: if is_master { ChildNumber::Normal { index: 0 } } else { child_number },
        parent_fingerprint: if is_master { Fingerprint::default() } else { key.parent_fingerprint },
        ..key
    }
}

/// D2 BREAKING. What the purpose does not name keeps its reading: the key without its origin, under
/// a multisig purpose (48h), an unhardened 86, or an origin of a fingerprint alone, is read as the four
/// types; a version that names a type (zpub) keeps it whatever the purpose; a multisig version is
/// refused under any purpose, by the library and by `bmk scan`.
#[test]
fn breaking_no_origin_another_purpose_or_a_named_version_keep_their_reading_and_multisig_is_refused() {
    let four = ["pkh", "sh_wpkh", "wpkh", "tr"];
    let with_origin = key(KRUX_KEYS[0]);
    let bare = with_origin.split(']').nth(1).expect("the key").to_string();
    // Each origin describes its key (BIP 380): the multisig cosigner's key is Krux's key material at
    // the depth of m/48h/0h/0h/2h, the origin of a fingerprint alone names a master key's own.
    let cosigner = at_depth(&bare, 4, ChildNumber::Hardened { index: 2 });
    let master = at_depth(&bare, 0, ChildNumber::Normal { index: 0 });
    for text in [
        bare.clone(),
        format!("[a8b0e5f9/48h/0h/0h/2h]{cosigner}"),
        format!("[a8b0e5f9/86/0h/0h]{bare}"),
        format!("[{}]{master}", master.fingerprint()),
    ] {
        assert_eq!(names(&parse_xpub(&text, Network::Bitcoin, "key").expect("read")), four, "{text}");
    }
    // The kit of 0.1.3 read the key with its origin as four types too: the plan matches such a report.
    assert_eq!(names(&parse_xpub_every_type(&with_origin, Network::Bitcoin, "key").expect("read")), four);

    let mut data = bitcoin::base58::decode_check(&bare).expect("base58");
    data[..4].copy_from_slice(&[0x04, 0xb2, 0x47, 0x46]);
    let zpub = bitcoin::base58::encode_check(&data);
    assert_eq!(
        names(&parse_xpub(&format!("[a8b0e5f9/86h/0h/0h]{zpub}"), Network::Bitcoin, "key").expect("read")),
        ["wpkh"]
    );

    data[..4].copy_from_slice(&[0x02, 0xaa, 0x7e, 0xd3]);
    let multisig = format!("[a8b0e5f9/84h/0h/0h]{}", bitcoin::base58::encode_check(&data));
    let e = parse_xpub(&multisig, Network::Bitcoin, "key").expect_err("refused");
    assert!(e.message.contains("multisig"), "{e}");
    let (o, report) = scan("d2-breaking", &at("krux/facts.json"), &[("--xpub", multisig)]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(report.is_none());
    assert!(stderr(&o).contains("multisig"), "{}", stderr(&o));
}

/// The outputs of a report, each without the input it came from (the same wallet given in another
/// form is another input).
fn outputs_without_input(report: &Value) -> Value {
    let mut outputs = report["outputs"].clone();
    for o in outputs.as_array_mut().expect("outputs") {
        if let Some(source) = o["source"].as_object_mut() {
            source.remove("input");
        }
    }
    outputs
}

/// A single-key descriptor of the vectors (`wpkh(tpub.../0/*)`): the purpose of its type and its key.
fn single_key(descriptor: &str) -> Option<(u32, &str)> {
    let (purpose, rest) = [("sh(wpkh(", 49), ("wpkh(", 84), ("pkh(", 44), ("tr(", 86)]
        .iter()
        .find_map(|(open, purpose)| descriptor.strip_prefix(open).map(|rest| (*purpose, rest)))?;
    Some((purpose, rest.split_once("/0/*")?.0))
}

fn scan_vector(case: &Value, descriptors: Vec<String>, xpubs: Vec<String>) -> Value {
    let request = ScanRequest {
        network: "regtest".to_string(),
        descriptors,
        xpubs,
        gap_limit: 20,
        facts: case["facts"].as_str().expect("facts").as_bytes().to_vec(),
        ..Default::default()
    };
    let report = bmk_ops::scan::run(&request).unwrap_or_else(|e| panic!("{}: {}", case["id"], e.message));
    json_of(&report.to_json_pretty())
}

/// D2 NEUTRAL. No output changes level. Krux's facts scanned now, each key as its type, keep the
/// outputs and the summary of the run's report (each key as four types): only the scripts derived
/// change. Every case of the migration vectors scans to its report as before; and its wallet given as
/// extended public keys, with the origin its type's purpose names (one type each) or with none (four
/// types each), finds every output of its report at the same level, with the same evidence and action.
#[test]
fn neutral_no_output_changes_level_on_krux_s_pieces_or_on_the_migration_vectors() {
    let (o, report) = scan("d2-neutral", &at("krux/facts.json"), &krux_scan_inputs());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let now = json_of(&report.expect("a report"));
    let then = json_of(&read("krux/report.json"));
    assert_eq!(now["outputs"], then["outputs"]);
    assert_eq!(now["summary"], then["summary"]);
    assert_ne!(now["inputs"], then["inputs"]);

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let vectors =
        json_of(&std::fs::read_to_string(root.join("vectors/migration/migration-vectors-1.json")).expect("vectors"));
    let mut keys_read = 0;
    for case in vectors["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let report = json_of(case["report"].as_str().expect("report"));
        let destination = case["destination"].as_str().expect("destination").to_string();
        let wallet: Vec<String> = case["descriptors"]
            .as_array()
            .expect("descriptors")
            .iter()
            .map(|d| d.as_str().expect("text").to_string())
            .collect();
        // As the vector gives them: its report, unmoved.
        let own = scan_vector(case, wallet.iter().cloned().chain([destination.clone()]).collect(), Vec::new());
        assert_eq!(own, report, "{id}: the vector's own scan");
        for with_origin in [true, false] {
            let mut descriptors = vec![destination.clone()];
            let mut xpubs = Vec::new();
            for d in &wallet {
                match single_key(d) {
                    Some((purpose, k)) => {
                        let fingerprint = Xpub::from_str(k).expect("tpub").fingerprint();
                        // The vector's master key material at the depth of its account's path
                        // (m/purpose'/1'/0'), so that the origin describes the key it is given with,
                        // and the scripts below it are the vector's.
                        let account_key = at_depth(k, 3, ChildNumber::Hardened { index: 0 });
                        xpubs.push(if with_origin {
                            format!("[{fingerprint}/{purpose}h/1h/0h]{account_key}")
                        } else {
                            k.to_string()
                        });
                    }
                    None => descriptors.push(d.clone()),
                }
            }
            keys_read += xpubs.len();
            let r = scan_vector(case, descriptors, xpubs);
            assert_eq!(outputs_without_input(&r), outputs_without_input(&report), "{id}, origin: {with_origin}");
            assert_eq!(r["summary"], report["summary"], "{id}, origin: {with_origin}");
        }
    }
    assert!(keys_read > 20, "the vectors' single-key wallets were read as keys: {keys_read}");
}

/// D2 DERIVED. Krux's keys read by their purposes derive what SeedSigner's two accounts, given as
/// descriptors, derive: 20 scripts for the destination, 41 for the Taproot account (its receive chain
/// used at index 0) and 40 for the SegWit one, against 161 and 160 when each key was read as four
/// types. SeedSigner's facts asked a server about 81 of them and 17 neighbours (98), Krux's about 321
/// and 14 (335).
#[test]
fn derived_krux_s_keys_derive_what_seedsigner_s_descriptors_derive() {
    let counts = |r: &Value| -> Vec<u64> {
        r["inputs"].as_array().expect("inputs").iter().map(|i| i["scripts"].as_u64().expect("scripts")).collect()
    };
    let (o, report) = scan("d2-derived", &at("krux/facts.json"), &krux_scan_inputs());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let now = json_of(&report.expect("a report"));
    assert_eq!(counts(&now), [20, 41, 40]);
    assert_eq!(counts(&now), counts(&json_of(&read("seedsigner/report.json"))));
    assert_eq!(counts(&json_of(&read("krux/report.json"))), [20, 161, 160]);
    let asked = |file: &str| {
        let p = json_of(&read(file))["provenance"].clone();
        (p["scripts_asked"].as_u64().expect("asked"), p["neighbour_scripts_asked"].as_u64().expect("neighbours"))
    };
    assert_eq!(asked("seedsigner/facts.json"), (98, 17));
    assert_eq!(asked("krux/facts.json"), (335, 14));
}

// ---- D3: SeedSigner's code read late ---------------------------------------------------------------------

/// SeedSigner's two codes: read once their pure parts went by (the run's first try), and read from the
/// start (the run's pieces).
const SEEDSIGNER: [(&str, &str); 2] = [
    ("seedsigner/seedsigner-tr.late.ur.txt", "seedsigner/seedsigner-tr.ur.txt"),
    ("seedsigner/seedsigner-wpkh.late.ur.txt", "seedsigner/seedsigner-wpkh.ur.txt"),
];

fn seedsigner_destination() -> String {
    read("seedsigner/destination.txt").trim().to_string()
}

/// What the run gave its three commands (kit-c.sh): the two codes, each as a file, and the destination.
fn seedsigner_inputs(late: bool) -> Vec<(&'static str, String)> {
    let mut inputs: Vec<(&'static str, String)> =
        SEEDSIGNER.iter().map(|(l, w)| ("--descriptor-file", s(&at(if late { l } else { w })))).collect();
    inputs.push(("--descriptor", seedsigner_destination()));
    inputs
}

/// The number of a part (`UR:CRYPTO-ACCOUNT/6-4/...` is 6).
fn part_number(line: &str) -> u32 {
    let lower = line.to_ascii_lowercase();
    let rest = lower.strip_prefix("ur:crypto-account/").expect("a part");
    rest.split('-').next().and_then(|n| n.parse().ok()).expect("a number")
}

/// D3 PASSING. Read once its pure parts (1 to 4 of 4) went by, each code holds mixed parts only, from
/// 5 on: the reader rebuilds each account from them, the same descriptors as a reading from the start,
/// and `bmk scan` finds the run's output with them.
#[test]
fn passing_a_reading_begun_after_the_pure_parts_rebuilds_seedsigner_s_accounts() {
    for (late, whole) in SEEDSIGNER {
        let text = read(late);
        assert!(text.lines().all(|l| part_number(l) > 4), "{late}: mixed parts only");
        assert_eq!(
            crypto_account_descriptors(&text, Network::Bitcoin, "late").expect("rebuilt"),
            crypto_account_descriptors(&read(whole), Network::Bitcoin, "whole").expect("read"),
            "{late}"
        );
    }
    let (o, report) = scan("d3-passing", &at("seedsigner/facts.json"), &seedsigner_inputs(true));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let now = json_of(&report.expect("a report"));
    assert_eq!(now["outputs"], json_of(&read("seedsigner/report.json"))["outputs"]);
    assert_eq!(now["outputs"][0]["level"], "EXPOSED_AT_REST");
}

/// D3 BREAKING. The first three mixed parts of the Taproot code rebuild three of its four fragments,
/// the first two of the SegWit code two: refused, saying to let the code run and give more parts,
/// and nothing of the code repeated. A part miscopied is refused as a part, saying to copy it again;
/// `bmk scan` writes nothing.
#[test]
fn breaking_too_few_mixed_parts_or_one_miscopied_are_refused_saying_what_to_do() {
    for (file, taken) in [(SEEDSIGNER[0].0, 3), (SEEDSIGNER[1].0, 2)] {
        let text: String = read(file).lines().take(taken).map(|l| format!("{l}\n")).collect();
        let said = crypto_account_descriptors(&text, Network::Bitcoin, "code").expect_err("refused").to_string();
        assert!(
            said.contains(&format!("the parts given rebuild {taken} of the code's 4 fragments"))
                && said.contains("let the animated code run and give more of its parts"),
            "{file}: {said}"
        );
        for line in text.lines() {
            assert!(!said.contains(&line[line.len() - 16..]), "{file}: a piece of the code repeated: {said}");
        }
    }
    let mut lines: Vec<String> = read(SEEDSIGNER[0].0).lines().map(str::to_string).collect();
    let at_letter = lines[0].len() - 6;
    let letter = if &lines[0][at_letter..=at_letter] == "A" { "Z" } else { "A" };
    lines[0].replace_range(at_letter..=at_letter, letter);
    let text = lines.join("\n");
    let said = crypto_account_descriptors(&text, Network::Bitcoin, "code").expect_err("refused").to_string();
    assert!(said.contains("line 1") && said.contains("copy it again"), "{said}");

    let d = dir("d3-breaking");
    let file = d.join("miscopied.ur.txt");
    std::fs::write(&file, &text).expect("write");
    let (o, report) = scan("d3-breaking-scan", &at("seedsigner/facts.json"), &[("--descriptor-file", s(&file))]);
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(report.is_none());
}

/// D3 NEUTRAL. A reading from the start, as the run gave it, writes the report of the run, to the byte
/// but for the version that writes it.
#[test]
fn neutral_a_reading_from_the_start_writes_the_report_of_the_run_to_the_byte() {
    let (o, report) = scan("d3-neutral", &at("seedsigner/facts.json"), &seedsigner_inputs(false));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(report.as_deref(), Some(report_at_this_version(&read("seedsigner/report.json")).as_str()));
}

/// D3 INVERSE. `bmk plan` reads the late codes with the reader `bmk scan` reads them with: given them
/// with the run's report, it makes the plan of the run, to the byte.
#[test]
fn inverse_bmk_plan_reads_the_late_parts_and_makes_the_plan_of_the_run() {
    let (o, written) = plan(
        "d3-inverse",
        &at("seedsigner/report.json"),
        &at("seedsigner/facts.json"),
        &seedsigner_inputs(true),
        &seedsigner_destination(),
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(written.as_deref(), Some(read("seedsigner/plan.json").as_str()));
}

/// D3 DERIVED. The late reading changes the report by the files it reads alone: each file's SHA-256
/// is the late file's, and the report's digest follows; every other member is the run's. The parts in
/// any order give the same accounts.
#[test]
fn derived_the_late_reading_changes_the_report_by_the_files_digests_alone_in_any_order() {
    let (o, report) = scan("d3-derived", &at("seedsigner/facts.json"), &seedsigner_inputs(true));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let mut now = json_of(&report.expect("a report"));
    let mut expected = json_of(&report_at_this_version(&read("seedsigner/report.json")));
    for (i, (late, _)) in SEEDSIGNER.iter().enumerate() {
        let digest = bmk_core::hashes::sha256(read(late).as_bytes()).to_lower_hex_string();
        assert_ne!(expected["inputs"][i + 1]["file_sha256"], json!(digest));
        expected["inputs"][i + 1]["file_sha256"] = json!(digest);
    }
    assert_ne!(now["digest"], expected["digest"]);
    now.as_object_mut().expect("report").remove("digest");
    expected.as_object_mut().expect("report").remove("digest");
    assert_eq!(now, expected);

    for (late, _) in SEEDSIGNER {
        let text = read(late);
        let lines: Vec<&str> = text.lines().rev().collect();
        assert_eq!(
            crypto_account_descriptors(&lines.join("\n"), Network::Bitcoin, "reversed").expect("rebuilt"),
            crypto_account_descriptors(&text, Network::Bitcoin, "late").expect("rebuilt"),
            "{late}"
        );
    }
}

// ---- D4: the Passport's file, named by its format ---------------------------------------------------------

const PASSPORT_WARNING: &str = "descriptor file 2: the multisig section(s) bip48_1, bip48_2 of the generic JSON \
     export (Coldcard's format, which a Passport writes too) name one cosigner's key, not a wallet, and were not \
     scanned; give the wallet's multisig setup file or its descriptor";

fn passport_destination() -> String {
    read("passport/destination.txt").trim().to_string()
}

/// What the run gave its three commands (kit-c.sh): the file of the Passport's microSD and the
/// destination.
fn passport_inputs(file: &Path) -> Vec<(&'static str, String)> {
    vec![("--descriptor-file", s(file)), ("--descriptor", passport_destination())]
}

/// D4 PASSING. `bmk scan` of the run's pieces names the Passport's file by its format, in its warning
/// and in the report, and calls it a "Coldcard export" nowhere.
#[test]
fn passing_the_passport_s_file_is_named_by_its_format_in_the_scan_s_warning() {
    let (o, report) =
        scan("d4-passing", &at("passport/facts.json"), &passport_inputs(&at("passport/passport-sparrow.json")));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let report = report.expect("a report");
    assert!(stderr(&o).contains(&format!("warning: {PASSPORT_WARNING}\n")), "{}", stderr(&o));
    assert_eq!(json_of(&report)["warnings"][0], PASSPORT_WARNING);
    assert!(!stderr(&o).contains("Coldcard export") && !report.contains("Coldcard export"));
}

/// D4 BREAKING. A multisig section whose fingerprint is not its key's (`xfp` changed in the
/// Passport's file) is refused, by its section, before any warning: nothing is passed over, nothing
/// written.
#[test]
fn breaking_a_multisig_section_whose_fingerprint_lies_is_refused_before_any_warning() {
    let mut file = json_of(&read("passport/passport-sparrow.json"));
    file["bip48_2"]["xfp"] = json!("00000000");
    let d = dir("d4-breaking");
    let path = d.join("passport.json");
    std::fs::write(&path, file.to_string()).expect("write");
    let (o, report) = scan("d4-breaking-scan", &at("passport/facts.json"), &passport_inputs(&path));
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(report.is_none());
    let said = stderr(&o);
    assert!(said.contains("section bip48_2") && said.contains("is not the fingerprint of its \"xpub\""), "{said}");
    assert!(!said.contains("warning:"), "{said}");
}

/// D4 NEUTRAL. The Passport's report changes by that warning alone (and its digest): its inputs, its
/// outputs, its other warnings and its summary are the run's.
#[test]
fn neutral_the_passport_s_report_changes_by_its_warning_alone() {
    let (o, report) =
        scan("d4-neutral", &at("passport/facts.json"), &passport_inputs(&at("passport/passport-sparrow.json")));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let mut now = json_of(&report.expect("a report"));
    let mut expected = json_of(&report_at_this_version(&read("passport/report.json")));
    assert!(expected["warnings"][0].as_str().expect("warning").contains("of the Coldcard export"));
    expected["warnings"][0] = json!(PASSPORT_WARNING);
    now.as_object_mut().expect("report").remove("digest");
    expected.as_object_mut().expect("report").remove("digest");
    assert_eq!(now, expected);
}

/// D4 DERIVED. The plan made from the new report is the run's, but for the digest of the report it
/// names (and its own): the same transaction, the same destination index.
#[test]
fn derived_the_plan_from_the_new_report_is_the_run_s_but_for_the_report_s_digest() {
    let file = at("passport/passport-sparrow.json");
    let (o, report) = scan("d4-derived-scan", &at("passport/facts.json"), &passport_inputs(&file));
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let report = report.expect("a report");
    let digest = json_of(&report)["digest"].clone();
    let (d, path) = kept("d4-derived-report", &report);
    let (o, written) =
        plan("d4-derived", &path, &at("passport/facts.json"), &passport_inputs(&file), &passport_destination());
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let mut now = json_of(&written.expect("a plan"));
    let mut then = json_of(&read("passport/plan.json"));
    assert_eq!(now["context"]["report_digest"], digest);
    assert_ne!(now["context"]["report_digest"], then["context"]["report_digest"]);
    for p in [&mut now, &mut then] {
        p.as_object_mut().expect("plan").remove("digest");
        p["context"].as_object_mut().expect("context").remove("report_digest");
    }
    assert_eq!(now, then);
}
