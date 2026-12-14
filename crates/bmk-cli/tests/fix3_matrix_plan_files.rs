//! The matrix of 0.1.3 on the main network (M4, Locker Vault), its first hole: `bmk scan` took the
//! wallet as a file (`--descriptor-file`: the parts of Locker Vault's `ur:crypto-account` code), and
//! `bmk plan` took `--descriptor` only, "as given to bmk scan": a person who gave a file to the scan
//! could not give the same to the plan. `bmk plan` now takes `--descriptor-file` too, read by the reader
//! `bmk scan` reads it with, and passes each of its descriptors on in the public form the kit writes.
//!
//!   PASSING   the parts of Locker Vault's code given to the scan and to the plan: planned from a
//!             complete history; and from a partial one with the destination as a descriptor of its own
//!             beside the file, as the documentation writes it, or with the file alone, its chains
//!             derived again (0.1.4)
//!   BREAKING  a file the scan was not given, a damaged file, a file holding a private key: refused by
//!             the file, nothing written; under a partial history, the file alone over facts of a server
//!             asked about one script fewer: refused
//!   NEUTRAL   the plan from the file is the plan from the account's four chains given one by one
//!   INVERSE   the scan given the account's descriptors and the plan the file, and the other way: the same
//!             plan
//!   DERIVED   the public form a file's descriptor is passed on in reads back to the same descriptor, for
//!             each kind of file; the order of the file and of the destination changes nothing
//!
//! The account is the one of the public test phrase of BIP 84 and BIP 86 (crates/bmk-ops/tests/fix3_vault),
//! its code as Locker Vault's own code drew it (crates/bmk-inputs/tests/fix3_vault). The facts are
//! synthetic, not chain data.

#[path = "../../bmk-ops/tests/fix3_vault/case.rs"]
mod case;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::bip32::Xpriv;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::{Amount, Network, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file_noting};
use bmk_inputs::secrets::Secret;
use bmk_inputs::ur_account::crypto_account_descriptors;
use serde_json::{json, Value};

/// The parts of Locker Vault's code of the account, as its screen draws them.
const PARTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../bmk-inputs/tests/fix3_vault/vault-account.ur.txt");
/// The parts of another account's code (the test vector of BCR-2020-015).
const OTHER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../bmk-inputs/tests/fix3_vault/bcr-2020-015.ur.txt");
/// The scripts the scan derives for the account under the partial facts: each chain to the gap (20),
/// the ordinals receive chain one further (its index 0 used); the payment receive chain, given again as
/// the destination, counted once.
const DISTINCT: u64 = 20 + 20 + 21 + 20;
const NEIGHBOURS: u64 = 17;

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn dir(name: &str) -> PathBuf {
    let d =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-fix3-plan-files-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

/// The partial facts of a server asked about the account's scripts: one payment of 60,000 sats to its
/// first ordinals address, in the shape bmk-facts light writes.
fn partial_facts() -> String {
    let paid = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([0x44; 32]), vout: 0 },
            ..Default::default()
        }],
        output: vec![TxOut { value: Amount::from_sat(60_000), script_pubkey: case::script(&case::ordinals(0), 0) }],
    };
    let stranger = ScriptBuf::from_hex(&format!("0014{}", "88".repeat(20))).expect("script");
    serde_json::to_string_pretty(&json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": case::TIP, "hash": format!("{:064x}", case::TIP) },
        "history": "partial",
        "bip360_active": false,
        "source": "synthetic facts of the matrix's hole M4-1, in the shape bmk-facts light writes, not chain data",
        "utxos": [{ "outpoint": format!("{}:0", paid.compute_txid()), "script_pubkey": paid.output[0].script_pubkey.to_hex_string(),
                    "value_sats": 60_000, "height": 900_000 }],
        "transactions": [{ "txid": paid.compute_txid().to_string(), "height": 900_000, "hex": serialize_hex(&paid),
                           "prevout_scripts": [stranger.to_hex_string()] }],
        "provenance": {
            "mode": "light", "server_kind": "electrum", "server": "127.0.0.1:50001", "software": null,
            "remote": false, "scripts_asked": DISTINCT + NEIGHBOURS, "neighbour_scripts_asked": NEIGHBOURS,
            "merkle_proofs_checked": 1, "unconfirmed_ignored": 0,
        },
    }))
    .expect("facts")
}

/// The wallet's inputs as the command line takes them: `--descriptor D` or `--descriptor-file F`.
#[derive(Clone)]
enum Given {
    Descriptor(String),
    File(String),
}

fn args_of(given: &[Given]) -> Vec<String> {
    given
        .iter()
        .flat_map(|g| match g {
            Given::Descriptor(d) => ["--descriptor".to_string(), d.clone()],
            Given::File(f) => ["--descriptor-file".to_string(), f.clone()],
        })
        .collect()
}

/// `facts` written in a directory of its own and scanned with `given`: (dir, facts, report).
fn scanned(name: &str, facts: &str, given: &[Given]) -> (PathBuf, String, String) {
    let d = dir(name);
    let (f, r) = (d.join("facts.json"), d.join("report.json"));
    std::fs::write(&f, facts).expect("facts");
    let mut args =
        vec!["scan".to_string(), "--network".into(), "bitcoin".into(), "--facts".into(), s(&f), "--out".into(), s(&r)];
    args.extend(args_of(given));
    let o = bmk(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(o.status.success(), "scan: {}", stderr(&o));
    (d, s(&f), s(&r))
}

/// `bmk plan` of the report with the wallet `given`, to `destination`, with `extra`.
fn plan(d: &Path, facts: &str, report: &str, given: &[Given], destination: &str, extra: &[&str]) -> (Output, PathBuf) {
    let out = d.join("plan.json");
    let _ = std::fs::remove_file(&out);
    let mut args = vec!["plan".to_string(), "--report".into(), report.into(), "--facts".into(), facts.into()];
    args.extend(["--network".to_string(), "bitcoin".into()]);
    args.extend(args_of(given));
    args.extend(["--destination".to_string(), destination.into(), "--fee-rate".into(), "2".into()]);
    args.extend(["--max-fee".to_string(), "20000".into(), "--out".into(), s(&out)]);
    args.extend(extra.iter().map(|a| a.to_string()));
    (bmk(&args.iter().map(String::as_str).collect::<Vec<_>>()), out)
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("plan")).expect("JSON")
}

/// The unsigned transactions of a plan, and the destination indexes they pay.
fn transactions(plan: &Value) -> Vec<(String, Vec<u64>)> {
    plan["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|t| {
            let indexes =
                t["outputs"].as_array().expect("outputs").iter().map(|o| o["index"].as_u64().expect("index")).collect();
            (t["unsigned_tx"].as_str().expect("tx").to_string(), indexes)
        })
        .collect()
}

/// The plan of the complete facts with the account given as `given` to the scan and as `to_plan` to the plan.
fn complete(name: &str, given: &[Given], to_plan: &[Given]) -> Value {
    let (d, f, r) = scanned(name, &case::facts(), given);
    let (o, out) = plan(&d, &f, &r, to_plan, &case::destination(), &[]);
    assert!(o.status.success(), "plan: {}", stderr(&o));
    read(&out)
}

fn file() -> Given {
    Given::File(PARTS.to_string())
}

fn destination() -> Given {
    Given::Descriptor(case::destination())
}

const ACCEPT: &[&str] = &["--accept-partial-history"];

// ---- PASSING --------------------------------------------------------------------------------------

#[test]
fn passing_the_parts_of_locker_vaults_code_given_to_the_scan_and_to_the_plan_plan_the_account() {
    let planned = complete("passing-complete", &[file()], &[file()]);
    let txs = transactions(&planned);
    assert_eq!(txs.len(), 1, "{planned}");
    let mut indexes = txs[0].1.clone();
    indexes.sort_unstable();
    assert_eq!(indexes, [5, 6, 7], "the three scripts holding coins, to fresh receive indexes past index 4");
    // As the documentation writes it, from a partial history: the destination beside the file.
    let (d, f, r) = scanned("passing-partial", &partial_facts(), &[file(), destination()]);
    let (o, out) = plan(&d, &f, &r, &[file(), destination()], &case::destination(), ACCEPT);
    assert!(o.status.success(), "plan: {}", stderr(&o));
    let txs = transactions(&read(&out));
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].1, [0], "index 0 of the receive chain, never used");
    // The file alone: the destination is a chain of it, which the plan derives again as the scan did.
    let (d, f, r) = scanned("passing-partial-file", &partial_facts(), &[file()]);
    let (o, out) = plan(&d, &f, &r, &[file()], &case::destination(), ACCEPT);
    assert!(o.status.success(), "plan: {}", stderr(&o));
    assert_eq!(transactions(&read(&out)), txs);
}

// ---- BREAKING -------------------------------------------------------------------------------------

#[test]
fn breaking_a_file_the_scan_was_not_given_a_damaged_file_or_a_private_key_is_refused_by_the_file() {
    let (d, f, r) = scanned("breaking", &case::facts(), &[file()]);
    // Another account's code: the scan was not given it.
    let (o, out) = plan(&d, &f, &r, &[Given::File(OTHER.to_string())], &case::destination(), &[]);
    assert_eq!(o.status.code(), Some(3));
    assert!(stderr(&o).contains("descriptor file 1: its descriptor 1 (checksum "), "{}", stderr(&o));
    assert!(stderr(&o).contains(
        "is not one the report's scan derived: give bmk plan the descriptors and the files given to bmk scan"
    ));
    assert!(!out.exists(), "nothing written");
    // The account's code, one letter of its second part changed.
    let parts = std::fs::read_to_string(PARTS).expect("parts");
    let mut lines: Vec<String> = parts.lines().map(str::to_string).collect();
    let at = lines[1].len() - 10;
    let letter = if lines[1].as_bytes()[at] == b'a' { "e" } else { "a" };
    lines[1].replace_range(at..=at, letter);
    let damaged = d.join("damaged.ur.txt");
    std::fs::write(&damaged, lines.join("\n")).expect("damaged");
    let (o, _) = plan(&d, &f, &r, &[Given::File(s(&damaged))], &case::destination(), &[]);
    assert_eq!(o.status.code(), Some(3));
    assert!(
        stderr(&o).contains("descriptor file 1, line 2: a part whose words or checksum do not read"),
        "{}",
        stderr(&o)
    );
    assert!(!stderr(&o).contains(&lines[1][20..40]), "the part is not repeated");
    // A file holding a private key: refused as a secret, the key never repeated.
    let xprv = Xpriv::new_master(NetworkKind::Main, &[7; 32]).expect("master").to_string();
    let secret = d.join("secret.txt");
    std::fs::write(&secret, format!("wpkh({xprv}/0/*)\n")).expect("secret");
    let (o, _) = plan(&d, &f, &r, &[Given::File(s(&secret))], &case::destination(), &[]);
    assert_eq!(o.status.code(), Some(3));
    assert!(stderr(&o).contains(Secret::PrivateKey.refusal()), "{}", stderr(&o));
    assert!(!stderr(&o).contains(&xprv[4..40]), "the key is not repeated");
    // Under a partial history, the file alone is held as its chains are: facts of a server asked about
    // one script fewer than the scan derives are refused.
    let mut fewer: Value = serde_json::from_str(&partial_facts()).expect("facts");
    fewer["provenance"]["scripts_asked"] = json!(DISTINCT + NEIGHBOURS - 1);
    let (d, f, r) = scanned("breaking-partial", &fewer.to_string(), &[file()]);
    let (o, out) = plan(&d, &f, &r, &[file()], &case::destination(), ACCEPT);
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    let said = format!("asked about {} wallet scripts and the report's scan derived {DISTINCT}", DISTINCT - 1);
    assert!(stderr(&o).contains(&said), "{}", stderr(&o));
    assert!(!out.exists());
}

// ---- NEUTRAL --------------------------------------------------------------------------------------

#[test]
fn neutral_the_plan_from_the_file_is_the_plan_from_the_accounts_four_chains_given_one_by_one() {
    let chains: Vec<Given> = case::descriptors().into_iter().map(Given::Descriptor).collect();
    let by_chains = complete("neutral-chains", &chains, &chains);
    let by_file = complete("neutral-file", &[file()], &[file()]);
    assert_eq!(transactions(&by_file), transactions(&by_chains));
    // And the plan the kit's operations make from the same facts, as bmk-ops' own test of the case does.
    let api = case::plan();
    assert_eq!(transactions(&by_file)[0].0, serialize_hex(&api.txs[0].unsigned));
    // The help names both ways.
    let help = String::from_utf8_lossy(&bmk(&["plan", "--help"]).stdout).into_owned();
    assert!(help.contains("--descriptor <DESCRIPTOR>") && help.contains("--descriptor-file <PATH>"), "{help}");
}

// ---- INVERSE --------------------------------------------------------------------------------------

#[test]
fn inverse_the_scan_given_the_descriptors_and_the_plan_the_file_and_the_other_way_plan_the_same() {
    let parts = std::fs::read_to_string(PARTS).expect("parts");
    let read_out: Vec<Given> = crypto_account_descriptors(&parts, Network::Bitcoin, "parts")
        .expect("read")
        .into_iter()
        .map(Given::Descriptor)
        .collect();
    let file_then_descriptors = complete("inverse-a", &[file()], &read_out);
    let descriptors_then_file = complete("inverse-b", &read_out, &[file()]);
    let file_both = complete("inverse-c", &[file()], &[file()]);
    assert_eq!(transactions(&file_then_descriptors), transactions(&file_both));
    assert_eq!(transactions(&descriptors_then_file), transactions(&file_both));
}

// ---- DERIVED --------------------------------------------------------------------------------------

#[test]
fn derived_a_file_descriptor_s_public_form_reads_back_to_the_same_descriptor_and_the_order_changes_nothing() {
    let parts = std::fs::read_to_string(PARTS).expect("parts");
    let listed = case::descriptors().join("\n");
    let core = json!({ "descriptors": case::descriptors().iter().map(|d| json!({ "desc": d })).collect::<Vec<_>>() })
        .to_string();
    let own = "# addresses and scripts of their own\naddr(bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu)\nraw(0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2)\n";
    for (name, text) in
        [("code", parts.as_str()), ("lines", listed.as_str()), ("listdescriptors", core.as_str()), ("own forms", own)]
    {
        let file = parse_descriptor_file_noting(text, Network::Bitcoin, name).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!file.descriptors.is_empty(), "{name}");
        for d in &file.descriptors {
            let again = parse_descriptor(&d.text, Network::Bitcoin, name).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                (&again.checksum, &again.fingerprints, &again.singles),
                (&d.checksum, &d.fingerprints, &d.singles),
                "{name}: {}",
                d.text
            );
            assert_eq!(again.text, d.text, "{name}: one public form");
        }
    }
    // The file and the destination in either order, under a partial history: the same plan.
    let (d, f, r) = scanned("derived-order", &partial_facts(), &[destination(), file()]);
    let (o, out) = plan(&d, &f, &r, &[destination(), file()], &case::destination(), ACCEPT);
    assert!(o.status.success(), "plan: {}", stderr(&o));
    let one = transactions(&read(&out));
    let (o, out) = plan(&d, &f, &r, &[file(), destination()], &case::destination(), ACCEPT);
    assert!(o.status.success(), "plan: {}", stderr(&o));
    assert_eq!(transactions(&read(&out)), one);
}
