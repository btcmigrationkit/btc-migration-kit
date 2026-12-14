//! A wallet given as one `<0;1>` descriptor (BIP 389, as Sparrow and others export it) migrates to its
//! own receive chain, `.../0/*`, as `docs/command-line/reference/bmk.md` says. Found on the main
//! network by the matrix of 0.1.3 (M3, a 2-of-3 multisig): the destination was refused as "not one
//! the report's scan derived", and once given to `bmk-facts` and `bmk scan` as the documentation
//! asks, a partial history was refused because the scan counted the receive chain's scripts twice
//! (62) where the server had been asked about each once (41).
//!
//!   PASSING   the wallet `<0;1>` and its receive chain given to the scan: planned from a server's
//!             partial history, to the first unused receive index
//!   BREAKING  a server asked about one script fewer than the scan derives, and a destination of
//!             another wallet, are still refused, by name
//!   NEUTRAL   the wallet given as its two branches plans the same transaction
//!   INVERSE   the wallet `<0;1>` alone: the receive chain is one the scan derived; planned from a
//!             complete history, and under a partial one refused only for its window
//!   DERIVED   the order of the descriptors, and a descriptor given twice, change nothing
//!
//! Test keys only, from fixed seeds; the partial facts are synthetic, in the shape `bmk-facts` light
//! and esplora write, not chain data.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const WALLET: u8 = 7;
const GAP: u64 = 20;
const NEIGHBOURS: u64 = 17;
/// The wallet's scripts the scan derives: the receive chain to its used index 0 and GAP more, the
/// change chain GAP; each once, as the server is asked about it.
const DISTINCT: u64 = 1 + GAP + GAP;

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn dir(name: &str) -> PathBuf {
    let d =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-fix3-multipath-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

/// The wallet as one descriptor of both chains, its receive chain, and its change chain.
fn wallet() -> String {
    format!("wpkh({}/<0;1>/*)", tpub(WALLET))
}

fn receive() -> String {
    format!("wpkh({}/0/*)", tpub(WALLET))
}

fn change() -> String {
    format!("wpkh({}/1/*)", tpub(WALLET))
}

fn script(descriptor: &str, index: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
}

/// The confirmed transaction that paid the wallet's receive index 0 (its input is made up).
fn funding() -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([0x51; 32]), vout: 0 },
            ..Default::default()
        }],
        output: vec![TxOut { value: Amount::from_sat(82_000), script_pubkey: script(&receive(), 0) }],
    }
}

/// Facts of a partial history from a server asked about `asked` wallet scripts and NEIGHBOURS
/// neighbour scripts.
fn partial_facts(asked: u64) -> Value {
    let f = funding();
    let stranger = script(&format!("wpkh({}/0/*)", tpub(9)), 0);
    json!({
        "format": "chain-facts/1",
        "network": "regtest",
        "tip": { "height": 300, "hash": format!("{}{}", "00".repeat(30), "012c") },
        "history": "partial",
        "bip360_active": false,
        "source": "synthetic regtest facts in the shape bmk-facts light writes, not chain data",
        "utxos": [{ "outpoint": format!("{}:0", f.compute_txid()), "script_pubkey": script(&receive(), 0).to_hex_string(),
                    "value_sats": 82_000, "height": 150 }],
        "transactions": [{ "txid": f.compute_txid().to_string(), "height": 150,
                           "hex": bitcoin::consensus::encode::serialize_hex(&f),
                           "prevout_scripts": [stranger.to_hex_string()] }],
        "provenance": {
            "mode": "light", "server_kind": "electrum", "server": "127.0.0.1:50001", "software": null,
            "remote": false, "scripts_asked": asked + NEIGHBOURS, "neighbour_scripts_asked": NEIGHBOURS,
            "merkle_proofs_checked": 1, "unconfirmed_ignored": 0,
        },
    })
}

/// `facts` written in a directory of its own and scanned with `descriptors`: (dir, facts, report).
fn scanned(name: &str, facts: &Value, descriptors: &[String]) -> (PathBuf, String, String) {
    let d = dir(name);
    let (f, r) = (d.join("facts.json"), d.join("report.json"));
    std::fs::write(&f, serde_json::to_string_pretty(facts).expect("facts")).expect("facts");
    let mut args =
        vec!["scan".to_string(), "--network".into(), "regtest".into(), "--facts".into(), s(&f), "--out".into(), s(&r)];
    for desc in descriptors {
        args.extend(["--descriptor".to_string(), desc.clone()]);
    }
    let o = bmk(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(o.status.success(), "scan: {}", stderr(&o));
    (d, s(&f), s(&r))
}

/// `bmk plan` of the report, the wallet's `descriptors`, to `destination`, with `extra`.
fn plan(
    d: &Path,
    facts: &str,
    report: &str,
    descriptors: &[String],
    destination: &str,
    extra: &[&str],
) -> (Output, PathBuf) {
    let out = d.join("plan.json");
    let mut args = vec!["plan".to_string(), "--report".into(), report.into(), "--facts".into(), facts.into()];
    args.extend(["--network".to_string(), "regtest".into()]);
    for desc in descriptors {
        args.extend(["--descriptor".to_string(), desc.clone()]);
    }
    args.extend(["--destination".to_string(), destination.into(), "--fee-rate".into(), "2".into()]);
    args.extend(["--max-fee".to_string(), "2000".into(), "--out".into(), s(&out)]);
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

const ACCEPT: &[&str] = &["--accept-partial-history"];

/// The plan of the documentation's way: the wallet `<0;1>` and its receive chain, given to the scan.
fn documented(name: &str) -> (Output, PathBuf) {
    let (d, f, r) = scanned(name, &partial_facts(DISTINCT), &[wallet(), receive()]);
    plan(&d, &f, &r, &[wallet()], &receive(), ACCEPT)
}

#[test]
fn passing_the_wallet_and_its_receive_chain_given_to_the_scan_plan_from_a_partial_history() {
    let (o, out) = documented("passing");
    assert!(o.status.success(), "{}", stderr(&o));
    let p = read(&out);
    // Index 0 of the receive chain holds the coins: the first unused one is 1.
    assert_eq!(transactions(&p).iter().map(|(_, i)| i.clone()).collect::<Vec<_>>(), [vec![1]]);
    assert_eq!(p["transactions"][0]["outputs"][0]["script_pubkey"], script(&receive(), 1).to_hex_string());
    assert_eq!(p["context"]["first_fresh_index"], 1);
    assert!(stderr(&o).contains("partial history, accepted by the user"), "{}", stderr(&o));
}

#[test]
fn breaking_a_server_asked_about_one_script_fewer_or_a_destination_of_another_wallet_is_refused() {
    let (d, f, r) = scanned("breaking-fewer", &partial_facts(DISTINCT - 1), &[wallet(), receive()]);
    let (o, out) = plan(&d, &f, &r, &[wallet()], &receive(), ACCEPT);
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(
        stderr(&o).contains(&format!(
            "the server was asked about {} wallet scripts and the report's scan derived {DISTINCT}",
            DISTINCT - 1
        )),
        "the scripts the scan derives counted once: {}",
        stderr(&o)
    );
    assert!(!out.exists());
    let other = format!("wpkh({}/0/*)", tpub(8));
    let (d, f, r) = scanned("breaking-other", &partial_facts(DISTINCT), &[wallet(), receive()]);
    let (o, out) = plan(&d, &f, &r, &[wallet()], &other, ACCEPT);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("is not one the report's scan derived"), "{}", stderr(&o));
    assert!(!out.exists());
}

#[test]
fn neutral_the_wallet_given_as_its_two_branches_plans_the_same_transaction() {
    let (o, out) = documented("neutral-multipath");
    assert!(o.status.success(), "{}", stderr(&o));
    let (d, f, r) = scanned("neutral-branches", &partial_facts(DISTINCT), &[receive(), change()]);
    let (o2, out2) = plan(&d, &f, &r, &[receive(), change()], &receive(), ACCEPT);
    assert!(o2.status.success(), "{}", stderr(&o2));
    assert_eq!(transactions(&read(&out)), transactions(&read(&out2)));
}

#[test]
fn inverse_the_wallet_alone_derives_its_receive_chain_planned_from_a_complete_history_refused_for_its_window_under_a_partial_one(
) {
    // Under a partial history, the receive chain is one the scan derived; what is missing is the
    // number of its addresses the server was asked about, which only a descriptor of its own gives.
    let (d, f, r) = scanned("inverse-partial", &partial_facts(DISTINCT), &[wallet()]);
    let (o, out) = plan(&d, &f, &r, &[wallet()], &receive(), ACCEPT);
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(!stderr(&o).contains("is not one the report's scan derived"), "{}", stderr(&o));
    assert!(stderr(&o).contains("the destination must be scanned as a descriptor of its own"), "{}", stderr(&o));
    assert!(!out.exists());

    // Under a complete history (the migration vector wpkh-at-rest, its wallet given as `<0;1>`), the
    // receive chain alone is planned, past its last used index.
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON");
    let c = v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case");
    let chain = c["descriptors"][0].as_str().expect("descriptor").to_string();
    assert!(chain.ends_with("/0/*)"), "{chain}");
    let both = chain.replace("/0/*", "/<0;1>/*");
    let facts: Value = serde_json::from_str(c["facts"].as_str().expect("facts")).expect("facts");
    assert_eq!(facts["history"], "complete");
    let (d, f, r) = scanned("inverse-complete", &facts, std::slice::from_ref(&both));
    let (o, out) = plan(&d, &f, &r, &[both], &chain, &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let report: Value = serde_json::from_str(&std::fs::read_to_string(&r).expect("report")).expect("report");
    let last_used = report["outputs"]
        .as_array()
        .expect("outputs")
        .iter()
        .filter_map(|o| o["source"]["derivation_index"].as_u64())
        .max()
        .expect("an output of the receive chain");
    let planned = transactions(&read(&out));
    assert!(planned.iter().flat_map(|(_, i)| i).all(|i| *i > last_used), "{planned:?} after {last_used}");
}

#[test]
fn derived_the_order_of_the_descriptors_and_a_descriptor_given_twice_change_nothing() {
    let (o, out) = documented("derived-documented");
    assert!(o.status.success(), "{}", stderr(&o));
    let expected = transactions(&read(&out));
    for (name, given) in
        [("derived-receive-first", vec![receive(), wallet()]), ("derived-twice", vec![wallet(), wallet(), receive()])]
    {
        let (d, f, r) = scanned(name, &partial_facts(DISTINCT), &given);
        let (o, out) = plan(&d, &f, &r, &[wallet()], &receive(), ACCEPT);
        assert!(o.status.success(), "{name}: {}", stderr(&o));
        assert_eq!(transactions(&read(&out)), expected, "{name}");
    }
}
