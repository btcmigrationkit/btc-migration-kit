//! The proof on the main network of 2026-12-13 (`examples/mainnet-proof-2026-12/`): a real output of
//! 32,445 sats on a Taproot address, whose key the chain shows, moved with the app 0.1.2 to a new
//! address of the same wallet, the chain read through mempool.space, the transactions signed by an
//! offline Bitcoin Core wallet. Replayed here offline with the kit as it is now, from the files the
//! app wrote, in the five classes. The files are 0.1.2's and stay so: a later version takes the same
//! decisions on the same facts, but where a fix changed a rule, and only what follows from its own
//! version and from that rule may differ, as in the migration vectors (commit 3e1e106).
//!
//!   PASSING   the facts give the report, the report and the facts each plan, each plan its PSBT,
//!             and each signed PSBT finalizes into the transaction that was broadcast; the facts
//!             read after give the report after, and the migration is complete with the transaction
//!             that confirmed. The PSBTs and the transactions are the proof's to the byte; the
//!             reports are, but for the tool's version and the digest over it; the plans are, but for
//!             the new address: index 0 of the SegWit receive path, the first of the destination's own
//!             chain, which the wallet had not used (the third security audit's rule, 0.1.3), where
//!             0.1.2 took index 1, past the Taproot index 0 the wallet had used, and what follows
//!             from it (the output's script, the unsigned transaction, its txid, the plan's digest);
//!   BREAKING  an altered piece is refused: a signature changed in the signer's answer, facts that
//!             are not the report's, a plan whose fee was rewritten; nothing is written;
//!   NEUTRAL   the published vectors are those of the tag v0.1.2, but for the tool's version their
//!             reports name and the digests that follow from it, each of which holds;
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

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt::Psbt;
use bitcoin::{ScriptBuf, Transaction};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::Value;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// The version of the app and of the command line that made the proof's files.
const PROOF_VERSION: &str = "0.1.2";
/// This version of the kit.
const KIT_VERSION: &str = env!("CARGO_PKG_VERSION");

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

/// A report of the proof as this version of the kit writes it from the same facts: the same text, but
/// for the tool's version it names and the digest over its content, computed as the kit computes it.
fn report_at_this_version(report: &str) -> String {
    let was: Value = serde_json::from_str(report).unwrap();
    assert_eq!(was["tool"]["version"], PROOF_VERSION, "the proof's report names the version that made it");
    let old = was["digest"].as_str().unwrap();
    assert_eq!(bmk_scan::canonical::report_digest(&was), old, "the proof's report holds its digest");
    let named = format!("\"name\": \"btc-migration-kit\",\n    \"version\": \"{PROOF_VERSION}\"");
    assert_eq!(report.matches(&named).count(), 1, "the tool named once");
    let text = report.replace(&named, &named.replace(PROOF_VERSION, KIT_VERSION));
    let digest = bmk_scan::canonical::report_digest(&serde_json::from_str(&text).unwrap());
    assert_eq!(text.matches(old).count(), 1, "the digest written once");
    text.replace(old, &digest)
}

/// The script of the destination (the third descriptor the window read: SegWit, receive) at `index`.
fn destination_script(index: u32) -> ScriptBuf {
    let destination = read(&proof("descriptors.txt")).lines().nth(2).unwrap().trim().to_string();
    Descriptor::<DescriptorPublicKey>::from_str(&destination)
        .unwrap()
        .at_derivation_index(index)
        .unwrap()
        .script_pubkey()
}

/// A plan of the proof as this version makes it from the same report and facts, its digest aside: the
/// same in every decision but the new address. 0.1.2 gave it the index after the highest one any chain
/// of the wallet had used, 1, past the Taproot index 0; since the third security audit (0.1.3), the new
/// addresses follow the last index the destination's own chain used, so that a wallet looking 20
/// unused addresses past it finds them: that chain had used none, and the index is 0. The output's
/// script, the unsigned transaction and its txid follow from that index, and nothing else changes.
fn plan_at_this_version(plan: &Value) -> Value {
    let mut want = plan.clone();
    assert_eq!(want["context"]["first_fresh_index"], 1, "0.1.2's first new index");
    want["context"]["first_fresh_index"] = Value::from(0);
    let new = destination_script(0);
    {
        let output = &mut want["transactions"][0]["outputs"][0];
        assert_eq!(output["index"], 1, "0.1.2's new address");
        assert_eq!(
            output["script_pubkey"].as_str(),
            Some(destination_script(1).as_bytes().to_lower_hex_string().as_str())
        );
        output["index"] = Value::from(0);
        output["script_pubkey"] = Value::from(new.as_bytes().to_lower_hex_string());
    }
    let mut tx: Transaction = deserialize_hex(want["transactions"][0]["unsigned_tx"].as_str().unwrap()).unwrap();
    assert_eq!(tx.output.len(), 1, "one output, to the new address");
    tx.output[0].script_pubkey = new;
    want["transactions"][0]["unsigned_tx"] = Value::from(serialize_hex(&tx));
    want["transactions"][0]["txid"] = Value::from(tx.compute_txid().to_string());
    want
}

/// `text` with what follows each `needle` replaced by what `with` gives for the rest of the text (the
/// new words, and how many bytes they stand for); left as it is where `with` gives nothing.
fn replace_after(text: &str, needle: &str, with: impl Fn(&str) -> Option<(String, usize)>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(needle) {
        let after = at + needle.len();
        out.push_str(&rest[..after]);
        rest = &rest[after..];
        if let Some((words, len)) = with(rest) {
            out.push_str(&words);
            rest = &rest[len..];
        }
    }
    out.push_str(rest);
    out
}

/// The migration vectors' text with what follows from the tool's version set aside: the version each
/// report names, and the digests that cover it (each report's, each plan's `report_digest`, each plan's
/// own). The vectors hold their reports and plans as JSON strings, their quotes written `\"` and their
/// line breaks `\n`.
fn version_set_aside(text: &str) -> String {
    let q = "\\\"";
    let tool = format!("{q}name{q}: {q}btc-migration-kit{q},\\n    {q}version{q}: {q}");
    let mut out = replace_after(text, &tool, |rest| rest.find(q).map(|end| ("VERSION".to_string(), end)));
    let hex = |rest: &str| {
        let h = rest.get(..64)?;
        h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)).then(|| ("D".repeat(64), 64))
    };
    for needle in
        [format!("{q}report_digest{q}: {q}sha256:"), format!("{q}digest{q}: {q}sha256:"), format!("{q}digest{q}: {q}")]
    {
        out = replace_after(&out, &needle, hex);
    }
    out
}

/// Every string of a JSON document that is itself a JSON object, at any depth.
fn embedded(v: &Value, out: &mut Vec<Value>) {
    match v {
        Value::String(s) => {
            if let Ok(inner @ Value::Object(_)) = serde_json::from_str::<Value>(s) {
                embedded(&inner, out);
                out.push(inner);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| embedded(x, out)),
        Value::Object(m) => m.values().for_each(|x| embedded(x, out)),
        _ => {}
    }
}

#[test]
fn passing_the_proof_made_again_has_its_transactions_to_the_byte_and_its_report_and_plans_but_for_version_and_index() {
    let dir = scratch("passing");
    let o = scan(&proof("facts.json"), &dir.join("report.json"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(read(&dir.join("report.json")), report_at_this_version(&read(&proof("report.json"))), "the report");

    for (sub, txid) in transactions() {
        let at = |f: &str| proof(&format!("{sub}/{f}"));
        let made = dir.join(&sub);
        std::fs::create_dir_all(&made).unwrap();
        // The plan, made again from the proof's report and facts: every decision of 0.1.2 but the new
        // address, its digest the SHA-256 of its content.
        let o = plan(&proof("report.json"), &proof("facts.json"), &json(&at("plan.json")), &made.join("plan.json"));
        assert_eq!(code(&o), 0, "{sub}: {}", stderr(&o));
        let again = json(&made.join("plan.json"));
        assert!(bmk_plan::digest_holds(&again), "{sub}: the plan's digest is not its content's");
        let mut want = plan_at_this_version(&json(&at("plan.json")));
        want["digest"] = again["digest"].clone();
        assert_eq!(again, want, "{sub}: the plan, but for the new address");
        // That plan is one the next step reads: its PSBT carries its transaction.
        let next = made.join("again");
        std::fs::create_dir_all(&next).unwrap();
        let o = bmk(&[
            "psbt".into(),
            "--plan".into(),
            s(&made.join("plan.json")),
            "--facts".into(),
            s(&proof("facts.json")),
            "--signer".into(),
            "bitcoin-core".into(),
            "--out-dir".into(),
            s(&next),
        ]);
        assert_eq!(code(&o), 0, "{sub}: {}", stderr(&o));
        let psbt = Psbt::from_str(read(&next.join("tx-0.psbt.txt")).trim()).unwrap();
        assert_eq!(
            serialize_hex(&psbt.unsigned_tx),
            again["transactions"][0]["unsigned_tx"].as_str().unwrap(),
            "{sub}"
        );

        // From the proof's own plan, the PSBT and the transaction it finalized, to the byte.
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
    assert_eq!(
        read(&dir.join("report-after.json")),
        report_at_this_version(&read(&proof("after/report-after.json"))),
        "the report after"
    );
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
fn neutral_the_published_vectors_are_those_the_audit_made_again_but_for_the_version_and_the_digests_over_it() {
    // No version enters these two: the tag's files, byte for byte.
    for (file, sum) in [
        ("vectors/bip362-0.8.1-text.json", "9700c17deb0d856b7f5ae4b8192dbb035a7aac519196fc5c9d62a1230f18982c"),
        ("vectors/reference/test_vectors.json", "c9966ddf631f66039f925f6a858a0bd71373739c78b3bb8f640135e4df4883ca"),
    ] {
        let bytes = std::fs::read(Path::new(ROOT).join(file)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), sum, "{file}");
    }
    // The migration vectors with the version and the digests set aside by version_set_aside have the
    // SHA-256 below; so do this version's, every report naming this version, every digest the one of
    // its content and every plan the digest of its report. From the tag v0.1.2 (SHA-256
    // 62641fec...19e16a8d0) to 0.1.5 the sum was 777d6739...521db9ec; the external audit of
    // 2026-12-16 made them again in 0a1f061, on purpose: fees on the virtual size rounded up
    // (BMK-PLAN-14), so other PSBTs, answers and txids; each line of the check after naming its
    // transaction and an alert exiting 8 (BMK-BCAST-05/06); the broadcast advice naming the file
    // written (BMK-BCAST-08); more checks counted by finalize (BMK-PSBT-21). Nothing else moved.
    let text = read(&Path::new(ROOT).join("vectors/migration/migration-vectors-1.json"));
    let set_aside = version_set_aside(&text);
    assert_eq!(
        sha256::Hash::hash(set_aside.as_bytes()).to_string(),
        "bd90c199690fd0a2cec01961d6ba09dcb0545c75667d12f23bb39f8b71727134",
        "the vectors are not those the audit made again, the version and its digests set aside"
    );
    let mut inner = Vec::new();
    embedded(&serde_json::from_str(&text).unwrap(), &mut inner);
    let reports: Vec<&Value> = inner.iter().filter(|v| v["format"] == "exposure-report/1").collect();
    let plans: Vec<&Value> = inner.iter().filter(|v| v["format"] == "migration-plan/1").collect();
    assert_eq!((reports.len(), plans.len()), (21, 10));
    assert_eq!(set_aside.matches("VERSION").count(), reports.len());
    assert_eq!(set_aside.matches(&"D".repeat(64)).count(), reports.len() + 2 * plans.len());
    let digests: BTreeSet<String> = reports.iter().map(|r| r["digest"].as_str().unwrap().to_string()).collect();
    for r in &reports {
        assert_eq!(r["tool"]["version"], KIT_VERSION);
        assert_eq!(bmk_scan::canonical::report_digest(r), r["digest"].as_str().unwrap());
    }
    for p in &plans {
        assert!(bmk_plan::digest_holds(p));
        assert!(digests.contains(p["context"]["report_digest"].as_str().unwrap()), "a plan of a report of the vectors");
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
