//! The proof on the main network of 2026-12-13 (`examples/mainnet-proof-2026-12/`): a real output of
//! 32,445 sats on a Taproot address, whose key the chain shows, moved with the app 0.1.2 to a new
//! address of the same wallet, the chain read through mempool.space, the transactions signed by an
//! offline Bitcoin Core wallet. Replayed here offline with the kit, from the files the app wrote, in
//! the five classes:
//!
//!   PASSING   the facts give the report, the report and the facts each plan, each plan its PSBT,
//!             and each signed PSBT finalizes into the transaction that was broadcast, every one to
//!             the byte; the facts read after give the report after, and the migration is complete
//!             with the transaction that confirmed;
//!   BREAKING  an altered piece is refused: a signature changed in the signer's answer, facts that
//!             are not the report's, a plan whose fee was rewritten; nothing is written;
//!   NEUTRAL   the published vectors are those of the tag v0.1.2, byte for byte;
//!   INVERSE   each finalized transaction gives back its txid, spends the Taproot output and pays the
//!             plan's address, and only that;
//!   DERIVED   the guide's page on the proof and the folder's README cite exactly these txids, each
//!             linked to mempool.space; the folder's SHA256SUMS holds.
//!
//! Public data only: the wallet's public descriptors, chain data, PSBTs and transactions.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt::Psbt;
use bitcoin::Transaction;
use serde_json::Value;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn proof(file: &str) -> PathBuf {
    Path::new(ROOT).join("examples/mainnet-proof-2026-12").join(file)
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn json(path: &Path) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn s(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

fn bmk(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A fresh directory for one test's files.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bmk-mainnet-proof-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn txids() -> Value {
    json(&proof("txids.json"))
}

/// The transactions of the proof: their folder and their txid, in the order they were made.
fn transactions() -> Vec<(String, String)> {
    txids()["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| (t["dir"].as_str().unwrap().to_string(), t["txid"].as_str().unwrap().to_string()))
        .collect()
}

/// `--descriptor D` for each descriptor the window read (descriptors.txt), in its order.
fn descriptors() -> Vec<String> {
    read(&proof("descriptors.txt"))
        .lines()
        .filter(|l| !l.trim().is_empty())
        .flat_map(|l| ["--descriptor".to_string(), l.trim().to_string()])
        .collect()
}

fn scan(facts: &Path, out: &Path) -> Output {
    let mut a = vec!["scan".into(), "--facts".into(), s(facts), "--network".into(), "bitcoin".into()];
    a.extend(descriptors());
    a.extend(["--out".into(), s(out)]);
    bmk(&a)
}

/// `bmk plan` as the window called it: the destination its third descriptor (SegWit, receive), the
/// rate and the ceiling the plan's context records.
fn plan(report: &Path, facts: &Path, like: &Value, out: &Path) -> Output {
    let ctx = &like["context"];
    let mut a = vec![
        "plan".into(),
        "--report".into(),
        s(report),
        "--facts".into(),
        s(facts),
        "--accept-partial-history".into(),
        "--network".into(),
        "bitcoin".into(),
    ];
    a.extend(descriptors());
    let destination = read(&proof("descriptors.txt")).lines().nth(2).unwrap().trim().to_string();
    a.extend([
        "--destination".into(),
        destination,
        "--fee-rate".into(),
        ctx["fee_rate_sat_vb"].to_string(),
        "--max-fee".into(),
        ctx["max_fee_sats"].to_string(),
        "--out".into(),
        s(out),
    ]);
    bmk(&a)
}

fn finalize(plan: &Path, psbt: &Path, answer: &Path, out: &Path) -> Output {
    bmk(&[
        "finalize".into(),
        "--plan".into(),
        s(plan),
        "--psbt".into(),
        s(psbt),
        "--answer".into(),
        s(answer),
        "--out".into(),
        s(out),
    ])
}

#[test]
fn passing_every_piece_of_the_proof_is_made_again_to_the_byte_and_the_migration_is_complete() {
    let dir = scratch("passing");
    let o = scan(&proof("facts.json"), &dir.join("report.json"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(read(&dir.join("report.json")), read(&proof("report.json")), "the report");

    for (sub, txid) in transactions() {
        let at = |f: &str| proof(&format!("{sub}/{f}"));
        let made = dir.join(&sub);
        std::fs::create_dir_all(&made).unwrap();
        let o = plan(&proof("report.json"), &proof("facts.json"), &json(&at("plan.json")), &made.join("plan.json"));
        assert_eq!(code(&o), 0, "{sub}: {}", stderr(&o));
        assert_eq!(read(&made.join("plan.json")), read(&at("plan.json")), "{sub}: the plan");

        let o = bmk(&[
            "psbt".into(),
            "--plan".into(),
            s(&at("plan.json")),
            "--facts".into(),
            s(&proof("facts.json")),
            "--signer".into(),
            "bitcoin-core".into(),
            "--out-dir".into(),
            s(&made),
        ]);
        assert_eq!(code(&o), 0, "{sub}: {}", stderr(&o));
        assert_eq!(read(&made.join("tx-0.psbt.txt")), read(&at("tx-1.psbt.txt")), "{sub}: the PSBT");

        let o = finalize(&at("plan.json"), &at("tx-1.psbt.txt"), &at("tx-1.signed.psbt.txt"), &made.join("tx.hex"));
        assert_eq!(code(&o), 0, "{sub}: {}", stderr(&o));
        assert_eq!(read(&made.join("tx.hex")), read(&at("tx-1.hex")), "{sub}: the finalized transaction");
        assert!(stderr(&o).contains(&format!("finalized: txid {txid}")), "{sub}: {}", stderr(&o));
    }

    let o = scan(&proof("after/facts-after.json"), &dir.join("report-after.json"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(read(&dir.join("report-after.json")), read(&proof("after/report-after.json")), "the report after");
    let confirmed = txids()["confirmed"].as_str().unwrap().to_string();
    let o = bmk(&[
        "after".into(),
        "--plan".into(),
        s(&proof(&format!("{confirmed}/plan.json"))),
        "--before".into(),
        s(&proof("report.json")),
        "--after".into(),
        s(&proof("after/report-after.json")),
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn breaking_an_altered_signature_facts_that_are_not_the_reports_or_a_rewritten_plan_are_refused() {
    let dir = scratch("breaking");
    let (sub, _) = transactions().remove(0);
    let at = |f: &str| proof(&format!("{sub}/{f}"));

    // The signer's answer with one bit of its Schnorr signature flipped.
    let mut answer = Psbt::from_str(read(&at("tx-1.signed.psbt.txt")).trim()).unwrap();
    let witness = answer.inputs[0].final_script_witness.take().expect("Bitcoin Core finalized its answer");
    let mut items: Vec<Vec<u8>> = witness.iter().map(<[u8]>::to_vec).collect();
    items[0][10] ^= 1;
    answer.inputs[0].final_script_witness = Some(bitcoin::Witness::from_slice(&items));
    std::fs::write(dir.join("altered.psbt.txt"), format!("{answer}\n")).unwrap();
    let o = finalize(&at("plan.json"), &at("tx-1.psbt.txt"), &dir.join("altered.psbt.txt"), &dir.join("tx.hex"));
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(!dir.join("tx.hex").exists(), "no transaction written");

    // Facts other than those the report was computed from: one more request counted.
    let facts = read(&proof("facts.json"));
    let changed = facts.replacen("requests", "requests ", 1);
    assert_ne!(changed, facts);
    std::fs::write(dir.join("facts.json"), changed).unwrap();
    let o = plan(&proof("report.json"), &dir.join("facts.json"), &json(&at("plan.json")), &dir.join("plan.json"));
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(stderr(&o).contains("facts refused"), "{}", stderr(&o));
    assert!(!dir.join("plan.json").exists(), "no plan written");

    // The plan with its fee rewritten (one sat less to the new address, one more to the miners).
    let mut rewritten = json(&at("plan.json"));
    let t = &mut rewritten["transactions"][0];
    t["fee_sats"] = Value::from(t["fee_sats"].as_u64().unwrap() + 1);
    t["outputs"][0]["value_sats"] = Value::from(t["outputs"][0]["value_sats"].as_u64().unwrap() - 1);
    std::fs::write(dir.join("rewritten.json"), serde_json::to_string_pretty(&rewritten).unwrap()).unwrap();
    let o =
        finalize(&dir.join("rewritten.json"), &at("tx-1.psbt.txt"), &at("tx-1.signed.psbt.txt"), &dir.join("tx.hex"));
    assert_ne!(code(&o), 0, "{}", stderr(&o));
    assert!(!dir.join("tx.hex").exists(), "no transaction written");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn neutral_the_published_vectors_are_those_of_the_tag() {
    for (file, sum) in [
        ("vectors/bip362-0.8.1-text.json", "9700c17deb0d856b7f5ae4b8192dbb035a7aac519196fc5c9d62a1230f18982c"),
        (
            "vectors/migration/migration-vectors-1.json",
            "62641fec2df722f987fdd961ce91783ff72b8c93a8603aed9d035da19e16a8d0",
        ),
        ("vectors/reference/test_vectors.json", "c9966ddf631f66039f925f6a858a0bd71373739c78b3bb8f640135e4df4883ca"),
    ] {
        let bytes = std::fs::read(Path::new(ROOT).join(file)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), sum, "{file}");
    }
}

#[test]
fn inverse_each_transaction_gives_back_its_txid_spends_the_taproot_output_and_pays_the_new_address() {
    let ids = txids();
    let funding = format!("{}:{}", ids["funding"]["txid"].as_str().unwrap(), ids["funding"]["vout"]);
    let report = json(&proof("report.json"));
    let source = &report["outputs"][0];
    assert_eq!(
        (source["outpoint"].as_str(), source["level"].as_str()),
        (Some(funding.as_str()), Some("EXPOSED_AT_REST"))
    );
    for (sub, txid) in transactions() {
        let hex = read(&proof(&format!("{sub}/tx-1.hex")));
        let tx: Transaction = deserialize_hex(hex.trim()).unwrap();
        assert_eq!(tx.compute_txid().to_string(), txid, "{sub}");
        let plan = json(&proof(&format!("{sub}/plan.json")));
        assert_eq!(
            tx.compute_txid().to_string(),
            plan["transactions"][0]["txid"].as_str().unwrap(),
            "{sub}: the plan's txid"
        );
        assert_eq!(
            tx.input.iter().map(|i| i.previous_output.to_string()).collect::<Vec<_>>(),
            std::slice::from_ref(&funding),
            "{sub}"
        );
        let pays: Vec<(String, u64)> =
            tx.output.iter().map(|o| (o.script_pubkey.as_bytes().to_lower_hex_string(), o.value.to_sat())).collect();
        let planned = &plan["transactions"][0]["outputs"][0];
        assert_eq!(
            pays,
            [(planned["script_pubkey"].as_str().unwrap().to_string(), planned["value_sats"].as_u64().unwrap())],
            "{sub}"
        );
        assert_eq!(
            source["value_sats"].as_u64().unwrap() - pays[0].1,
            plan["transactions"][0]["fee_sats"].as_u64().unwrap(),
            "{sub}: the fee"
        );
    }
}

/// The 64-hex words of a text, as a set.
fn hex64(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .filter(|w| w.len() == 64 && w.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)))
        .map(str::to_string)
        .collect()
}

#[test]
fn derived_the_guide_and_the_readme_cite_exactly_these_txids_and_the_sums_hold() {
    let ids = txids();
    let mut want: BTreeSet<String> = transactions().into_iter().map(|(_, t)| t).collect();
    want.insert(ids["funding"]["txid"].as_str().unwrap().to_string());
    for page in ["docs/guide/mainnet-proof.md", "examples/mainnet-proof-2026-12/README.md"] {
        let text = read(&Path::new(ROOT).join(page));
        // Plan digests are 64 hex too: only those not named as a plan count as txids.
        let digests: BTreeSet<String> = transactions()
            .iter()
            .map(|(sub, _)| json(&proof(&format!("{sub}/plan.json")))["digest"].as_str().unwrap().to_string())
            .collect();
        let cited: BTreeSet<String> = hex64(&text).into_iter().filter(|h| !digests.contains(h)).collect();
        assert_eq!(cited, want, "{page}");
        for t in &want {
            assert!(text.contains(&format!("https://mempool.space/tx/{t}")), "{page}: {t} not linked to mempool.space");
        }
    }
    for line in read(&proof("SHA256SUMS")).lines() {
        let (sum, file) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(proof(file)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), sum, "{file}");
    }
}
