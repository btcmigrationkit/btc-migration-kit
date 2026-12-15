//! The watch-only wallet source of `bmk-facts` on signet (lot M2h, `examples/signet-wallet-2026-12/`):
//! the five addresses of POC-K0 read on 2026-12-15 by a pruned Bitcoin Core 32.1 signet node, from a
//! watch-only wallet rescanned from the birthday 2026-09-16, and by the public Esplora of
//! mempool.space, both at block 335,271. The two facts documents were the same but for their source;
//! the record keeps what they listed (`listed.txt`, one line per unspent output and per transaction,
//! each transaction by the SHA-256 of its bytes and of the scripts it spends), the levels, and the
//! wallet's facts reduced to the transactions the evidence names (`facts-evidence.json`). Replayed
//! here offline, in the five classes.
//!
//!   PASSING   the reduced facts give the record's levels and evidence rules, output by output, and
//!             each of their transactions and unspent outputs is a line of `listed.txt`;
//!   BREAKING  a transaction with one byte changed, or facts read as another network's, are refused,
//!             nothing written; without the transaction that publishes their key, the outputs it
//!             exposed fall to UNDETERMINED, never to a safer level;
//!   NEUTRAL   the two sources agree in the record on everything but what names them: the tip, what
//!             they listed, the facts without their source, and the levels;
//!   INVERSE   from the levels back to the addresses: every recorded output is an unspent output of
//!             `listed.txt` paying one of the five addresses, and each address's POC-K0 tag gives
//!             its level (taproot structural, the reused key published, the funded-only one
//!             UNDETERMINED); each source says what it is;
//!   DERIVED   the addresses are POC-K0's, the birthday precedes the first listed block by Bitcoin
//!             Core's two hours and the node's first kept block precedes it, `listed.txt` is sorted
//!             and has the record's digest and counts, the README cites the record's numbers, and
//!             the folder's SHA256SUMS holds.
//!
//! Public chain data only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::hex::FromHex as _;
use bitcoin::{Address, Network};
use serde_json::Value;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
/// Bitcoin Core rescans from two hours before a descriptor's timestamp (`TIMESTAMP_WINDOW`).
const TIMESTAMP_WINDOW: u64 = 7200;

fn record_dir() -> PathBuf {
    Path::new(ROOT).join("examples/signet-wallet-2026-12")
}

fn file(name: &str) -> PathBuf {
    record_dir().join(name)
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn json(path: &Path) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn record() -> Value {
    json(&file("record.json"))
}

fn s(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A fresh directory for one test's files.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bmk-signet-wallet-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `bmk scan` of facts on the record's addresses.
fn scan(facts: &Path, network: &str, out: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk"))
        .args(["scan", "--facts", &s(facts), "--network", network, "--addresses"])
        .arg(file("addresses.txt"))
        .args(["--out", &s(out)])
        .output()
        .unwrap()
}

fn sha_hex(bytes: &[u8]) -> String {
    sha256::Hash::hash(bytes).to_string()
}

/// The lines of `listed.txt` for facts: `utxo <outpoint> <script> <value> <height>` and `tx <txid>
/// <height> <SHA-256 of its bytes> <SHA-256 of its spent scripts joined by ,>`, sorted bytewise.
fn listed_lines(facts: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    for u in facts["utxos"].as_array().unwrap() {
        lines.push(format!(
            "utxo {} {} {} {}",
            u["outpoint"].as_str().unwrap(),
            u["script_pubkey"].as_str().unwrap(),
            u["value_sats"],
            u["height"]
        ));
    }
    for t in facts["transactions"].as_array().unwrap() {
        let bytes = Vec::<u8>::from_hex(t["hex"].as_str().unwrap()).unwrap();
        let spent: Vec<&str> = t["prevout_scripts"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
        lines.push(format!(
            "tx {} {} {} {}",
            t["txid"].as_str().unwrap(),
            t["height"],
            sha_hex(&bytes),
            sha_hex(spent.join(",").as_bytes())
        ));
    }
    lines.sort();
    lines
}

fn recorded_lines() -> Vec<String> {
    read(&file("listed.txt")).lines().map(str::to_string).collect()
}

/// Each output of a report: its outpoint, level and evidence rules, in outpoint order.
fn levels(report: &Value) -> Vec<Value> {
    let mut out: Vec<Value> = report["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            let rules: Vec<Value> = o["evidence"].as_array().unwrap().iter().map(|e| e["rule"].clone()).collect();
            serde_json::json!({"outpoint": o["outpoint"], "level": o["level"], "rules": rules})
        })
        .collect();
    out.sort_by(|a, b| a["outpoint"].as_str().cmp(&b["outpoint"].as_str()));
    out
}

/// The five addresses and their POC-K0 tags, in the file's order.
fn addresses() -> Vec<(String, String)> {
    read(&file("addresses.txt"))
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let mut w = l.split_whitespace();
            let address = w.next().unwrap().to_string();
            assert_eq!(w.next(), Some("#"), "{l}");
            (address, w.next().unwrap().to_string())
        })
        .collect()
}

fn script_of(address: &str) -> String {
    Address::from_str(address).unwrap().require_network(Network::Signet).unwrap().script_pubkey().to_hex_string()
}

#[test]
fn passing_the_reduced_facts_give_the_recorded_levels_and_are_lines_of_the_listing() {
    let dir = scratch("passing");
    let rec = record();
    let o = scan(&file("facts-evidence.json"), "signet", &dir.join("report.json"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(Value::Array(levels(&json(&dir.join("report.json")))), rec["levels"]);

    let facts = json(&file("facts-evidence.json"));
    let all: BTreeSet<String> = recorded_lines().into_iter().collect();
    for line in listed_lines(&facts) {
        assert!(all.contains(&line), "not in listed.txt: {line}");
    }
    let txids: Vec<&str> =
        facts["transactions"].as_array().unwrap().iter().map(|t| t["txid"].as_str().unwrap()).collect();
    let named: Vec<&str> =
        rec["evidence_transactions"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
    assert_eq!(txids.iter().copied().collect::<BTreeSet<_>>(), named.iter().copied().collect::<BTreeSet<_>>());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn breaking_a_changed_transaction_or_another_network_is_refused_and_a_missing_spend_only_leaves_undetermined() {
    let dir = scratch("breaking");

    // One byte of a transaction changed (its version's low byte): it no longer hashes to its txid.
    let mut facts = json(&file("facts-evidence.json"));
    let hex = facts["transactions"][0]["hex"].as_str().unwrap().to_string();
    let first = if &hex[..2] == "02" { "03" } else { "00" };
    facts["transactions"][0]["hex"] = Value::from(format!("{first}{}", &hex[2..]));
    std::fs::write(dir.join("changed.json"), serde_json::to_string(&facts).unwrap()).unwrap();
    let o = scan(&dir.join("changed.json"), "signet", &dir.join("r1.json"));
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(stderr(&o).contains("does not match the transaction"), "{}", stderr(&o));
    assert!(!dir.join("r1.json").exists(), "no report written");

    // The same facts read as another network's: refused.
    let o = scan(&file("facts-evidence.json"), "testnet4", &dir.join("r2.json"));
    assert_ne!(code(&o), 0, "{}", stderr(&o));
    assert!(!dir.join("r2.json").exists(), "no report written");

    // Without the spend that publishes the reused key, its outputs are UNDETERMINED: a missing
    // transaction never makes an output look safer than it is.
    let rec = record();
    let mut facts = json(&file("facts-evidence.json"));
    let o = scan(&file("facts-evidence.json"), "signet", &dir.join("r3.json"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let key_spend = json(&dir.join("r3.json"))["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|o| o["evidence"].as_array().unwrap().iter())
        .find(|e| e["rule"] == "own_spend_count")
        .and_then(|e| e["txid"].as_str().map(str::to_string))
        .expect("a reused key's spend in the record");
    facts["transactions"].as_array_mut().unwrap().retain(|t| t["txid"] != key_spend.as_str());
    std::fs::write(dir.join("without.json"), serde_json::to_string(&facts).unwrap()).unwrap();
    let o = scan(&dir.join("without.json"), "signet", &dir.join("r4.json"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let before: BTreeMap<String, String> = rec["levels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (l["outpoint"].as_str().unwrap().to_string(), l["level"].as_str().unwrap().to_string()))
        .collect();
    let after = levels(&json(&dir.join("r4.json")));
    let mut fell = 0;
    for l in &after {
        let was = &before[l["outpoint"].as_str().unwrap()];
        let now = l["level"].as_str().unwrap();
        assert!(now == was || now == "UNDETERMINED", "{}: {was} became {now}", l["outpoint"]);
        fell += usize::from(now != was);
    }
    assert!(fell > 0, "the outputs exposed by {key_spend} did not change");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn neutral_the_two_sources_agree_on_everything_but_what_names_them() {
    let rec = record();
    let (w, e) = (&rec["wallet"], &rec["esplora"]);
    for key in [
        "tip",
        "transactions",
        "utxos",
        "merkle_proofs_checked",
        "listed_sha256",
        "facts_sha256_without_source",
        "levels_sha256",
    ] {
        assert_eq!(w[key], e[key], "{key}");
    }
    assert_eq!(w["listed_sha256"], rec["listed_sha256"]);
    assert_eq!(w["tip"], rec["tip"]);
    let levels = serde_json::to_string(&rec["levels"]).unwrap();
    assert_eq!(sha_hex(levels.as_bytes()), w["levels_sha256"].as_str().unwrap());
    // What names them differs, and only that.
    for key in ["server", "server_kind", "remote"] {
        assert_ne!(w[key], e[key], "{key}");
    }
    // The reduction kept the wallet's unspent outputs, tip and provenance as read.
    let facts = json(&file("facts-evidence.json"));
    assert_eq!(facts["tip"], rec["tip"]);
    assert_eq!(facts["utxos"].as_array().unwrap().len() as u64, rec["utxos"].as_u64().unwrap());
    assert_eq!(facts["provenance"]["merkle_proofs_checked"], w["merkle_proofs_checked"]);
}

#[test]
fn inverse_from_the_levels_back_to_the_addresses_and_each_source_says_what_it_is() {
    let rec = record();
    let by_script: BTreeMap<String, String> = addresses().into_iter().map(|(a, tag)| (script_of(&a), tag)).collect();
    let utxos: BTreeMap<String, String> = recorded_lines()
        .iter()
        .filter_map(|l| l.strip_prefix("utxo "))
        .map(|l| {
            let mut w = l.split(' ');
            (w.next().unwrap().to_string(), w.next().unwrap().to_string())
        })
        .collect();
    assert_eq!(utxos.len() as u64, rec["utxos"].as_u64().unwrap());
    let mut tags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for l in rec["levels"].as_array().unwrap() {
        let script = &utxos[l["outpoint"].as_str().unwrap()];
        let tag = by_script.get(script).unwrap_or_else(|| panic!("{script} is none of the five addresses"));
        tags.entry(tag.clone()).or_default().insert(l["level"].as_str().unwrap().to_string());
    }
    let one = |t: &str| tags[t].iter().cloned().collect::<Vec<_>>();
    assert_eq!(one("taproot"), ["EXPOSED_AT_REST"]);
    assert_eq!(one("spent-p2wpkh"), ["EXPOSED_AT_REST"]);
    assert_eq!(one("spent-p2wsh"), ["EXPOSED_AT_REST"]);
    assert_eq!(one("derived-only"), ["EXPOSED_AT_REST"]);
    assert_eq!(one("never-spent-p2wpkh"), ["UNDETERMINED"]);

    let p = &json(&file("facts-evidence.json"))["provenance"];
    assert_eq!((p["server_kind"].as_str(), p["remote"].as_bool()), (Some("bitcoin-core-wallet"), Some(false)));
    assert_eq!(p["server_kind"], rec["wallet"]["server_kind"]);
    assert_eq!(rec["esplora"]["server_kind"], "esplora");
    assert_eq!(rec["esplora"]["remote"], true);
    assert_eq!(rec["esplora"]["server"], "https://mempool.space/signet/api");
}

#[test]
fn derived_the_addresses_birthday_listing_readme_and_sums_hold() {
    let rec = record();
    let ours: Vec<String> = addresses().into_iter().map(|(a, _)| a).collect();
    let k0: Vec<String> = read(&Path::new(ROOT).join("pocs/poc-k0/addresses-signet.txt"))
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect();
    assert_eq!(ours, k0);
    assert_eq!(ours.len(), 5);

    // The birthday precedes the first listed block by the rescan's two hours, and the node still
    // held the blocks from before it.
    let birthday = rec["birthday_unix"].as_u64().unwrap();
    assert_eq!(birthday % 86_400, 0);
    assert!(birthday + TIMESTAMP_WINDOW <= rec["first_block_time"].as_u64().unwrap());
    assert!(rec["wallet"]["pruneheight_time"].as_u64().unwrap() + TIMESTAMP_WINDOW <= birthday);
    assert!(rec["wallet"]["pruneheight"].as_u64().unwrap() < rec["first_height"].as_u64().unwrap());

    // listed.txt: sorted, one line each, the record's digest and counts, the first height its lowest.
    let text = read(&file("listed.txt"));
    assert_eq!(sha_hex(text.as_bytes()), rec["listed_sha256"].as_str().unwrap());
    let lines = recorded_lines();
    let mut sorted = lines.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, lines);
    let txs: Vec<&String> = lines.iter().filter(|l| l.starts_with("tx ")).collect();
    assert_eq!(txs.len() as u64, rec["transactions"].as_u64().unwrap());
    assert_eq!(lines.len() as u64 - txs.len() as u64, rec["utxos"].as_u64().unwrap());
    let first = txs.iter().map(|l| l.split(' ').nth(2).unwrap().parse::<u64>().unwrap()).min();
    assert_eq!(first, rec["first_height"].as_u64());

    // The README cites the record's numbers.
    let readme = read(&file("README.md"));
    for needle in [
        rec["birthday"].as_str().unwrap().to_string(),
        rec["tip"]["hash"].as_str().unwrap().to_string(),
        rec["listed_sha256"].as_str().unwrap().to_string(),
        format!("{} transactions", rec["transactions"]),
        format!("{} unspent outputs", rec["utxos"]),
        format!("block {}", rec["tip"]["height"]),
        format!("block {}", rec["wallet"]["pruneheight"]),
        format!("{} requests", rec["esplora"]["requests"]),
    ] {
        assert!(readme.contains(&needle), "README.md does not cite {needle}");
    }

    // The folder's SHA256SUMS holds, and lists every file but itself.
    let mut listed = BTreeSet::new();
    for line in read(&file("SHA256SUMS")).lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        assert_eq!(sha_hex(&std::fs::read(file(name)).unwrap()), sum, "{name}");
        listed.insert(name.to_string());
    }
    let present: BTreeSet<String> = std::fs::read_dir(record_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n != "SHA256SUMS")
        .collect();
    assert_eq!(listed, present);
}
