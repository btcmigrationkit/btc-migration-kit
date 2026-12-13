//! Audit of 2026-12-13: the migration (`bmk plan`, `bmk psbt`, `bmk finalize`) on cases the
//! end-to-end vectors do not hold. Five test classes.
//!
//! Test keys only, from fixed seeds: anyone can recompute them. The facts are synthetic, not chain
//! data. Four cases were RED on the code of 0.1.0, and all four are fixed: three in bmk-ops (the
//! facts held to the report's SHA-256, every output of a plan held to its destination, a PSBT too
//! large for QR codes written as a file), and the relative lock time in bmk-plan (the plan sets the
//! sequence the path needs).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, NetworkKind, Transaction};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("run bmk")
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bmk-audit-migration-{name}"));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn s(p: &Path) -> String {
    p.to_str().expect("path").to_string()
}

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master")
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &xpriv(seed))
}

fn script(descriptor: &str, index: u32) -> bitcoin::ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
}

fn destination() -> String {
    format!("wpkh({}/0/*)", tpub(2))
}

/// The transaction that funds index 0 of each wallet descriptor (its input is made up).
fn funding(wallet: &[String], value: u64) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([0x66; 32]), vout: 0 },
            ..Default::default()
        }],
        output: wallet
            .iter()
            .map(|d| bitcoin::TxOut { value: Amount::from_sat(value), script_pubkey: script(d, 0) })
            .collect(),
    }
}

/// Complete-history facts: each wallet script holds its funded output and was spent from once
/// before (`EXPOSED_AT_REST` by the spend count, or structural for `tr`); `dest_used` destination
/// indexes have history.
fn facts(wallet: &[String], value: u64, dest_used: u32) -> Value {
    let f = funding(wallet, value);
    let txid = f.compute_txid();
    let utxos: Vec<Value> = wallet
        .iter()
        .enumerate()
        .map(|(n, d)| json!({ "outpoint": format!("{txid}:{n}"), "script_pubkey": script(d, 0).to_hex_string(), "value_sats": value, "height": 150 }))
        .collect();
    let mut scripts: Vec<Value> = wallet
        .iter()
        .filter(|d| !d.starts_with("tr("))
        .map(|d| json!({ "script_pubkey": script(d, 0).to_hex_string(), "tx_count": 2, "spend_count": 1 }))
        .collect();
    for i in 0..dest_used {
        scripts.push(
            json!({ "script_pubkey": script(&destination(), i).to_hex_string(), "tx_count": 1, "spend_count": 0 }),
        );
    }
    json!({
        "format": "chain-facts/1",
        "network": "regtest",
        "tip": { "height": 300, "hash": format!("{}{}", "00".repeat(30), "012c") },
        "history": "complete",
        "bip360_active": false,
        "source": "synthetic regtest example, not chain data",
        "utxos": utxos,
        "scripts": scripts,
    })
}

/// Writes the facts, scans the wallet and the destination: (dir, facts path, report path).
fn scanned(name: &str, wallet: &[String], facts_value: &Value) -> (PathBuf, String, String) {
    let d = dir(name);
    let f = d.join("facts.json");
    std::fs::write(&f, serde_json::to_string_pretty(facts_value).expect("json")).expect("write");
    let r = d.join("report.json");
    let mut args = vec!["scan".to_string(), "--network".into(), "regtest".into(), "--facts".into(), s(&f)];
    for w in wallet.iter().chain([&destination()]) {
        args.extend(["--descriptor".to_string(), w.clone()]);
    }
    args.extend(["--out".to_string(), s(&r)]);
    let o = bmk(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(code(&o), 0, "scan: {}", stderr(&o));
    (d, s(&f), s(&r))
}

fn plan(wallet: &[String], facts: &str, report: &str, out: &str, rate: &str) -> Output {
    let mut args: Vec<String> =
        ["plan", "--report", report, "--facts", facts, "--network", "regtest"].iter().map(|a| a.to_string()).collect();
    for w in wallet {
        args.extend(["--descriptor".to_string(), w.clone()]);
    }
    args.extend(["--destination".to_string(), destination(), "--fee-rate".into(), rate.into()]);
    args.extend(["--max-fee".to_string(), "100000".into(), "--out".into(), out.into()]);
    bmk(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

fn read(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("json")
}

/// `plan` rewritten by `change`, with the digest of its new content (what anyone can write).
fn rewritten(plan: &Value, change: impl FnOnce(&mut Value)) -> Value {
    let mut p = plan.clone();
    p.as_object_mut().expect("object").remove("digest");
    change(&mut p);
    p["digest"] = json!(sha256::Hash::hash(serde_json::to_string(&p).expect("json").as_bytes()).to_string());
    assert!(bmk_plan::digest_holds(&p));
    p
}

/// Was RED on 0.1.0 (bmk-ops), fixed: `bmk plan` read the facts it was given without checking that
/// they are those the report was computed from, which the report records by their SHA-256. Here the report's
/// facts show the destination's index 0 used; other facts, where it is not, make the plan pay it.
#[test]
fn breaking_a_plan_from_facts_other_than_the_report_s_is_refused() {
    let wallet = vec![format!("wpkh({}/0/*)", tpub(1))];
    let (d, f, r) = scanned("other-facts", &wallet, &facts(&wallet, 50_000, 1));
    assert_eq!(read(&r)["facts"]["sha256"].as_str().map(str::len), Some(64), "the report names its facts");
    let honest = d.join("plan.json");
    let o = plan(&wallet, &f, &r, &s(&honest), "2");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(read(&s(&honest))["transactions"][0]["outputs"][0]["index"], 1, "index 0 is used in the report's facts");

    let other = d.join("other-facts.json");
    std::fs::write(&other, serde_json::to_string_pretty(&facts(&wallet, 50_000, 0)).expect("json")).expect("write");
    let o = plan(&wallet, &s(&other), &r, &s(&d.join("plan-other.json")), "2");
    assert_ne!(
        code(&o),
        0,
        "a plan was made from facts that are not the report's: it pays destination index {}",
        read(&s(&d.join("plan-other.json")))["transactions"][0]["outputs"][0]["index"]
    );
    assert!(stderr(&o).contains("facts"), "{}", stderr(&o));
}

/// Red on 0.1.0 (bmk-plan), fixed: every planned input had the sequence 0xfffffffd, which disables
/// relative lock times (BIP 68), and the lock time 0. A wallet whose only spending path needs
/// `older(144)` got a plan that no signature could ever make valid. The plan now sets, in that
/// input's sequence, the lock time the path needs.
#[test]
fn breaking_a_wallet_whose_only_path_needs_a_relative_lock_time_gets_no_unspendable_plan() {
    let wallet = vec![format!("wsh(and_v(v:pk({}/0/*),older(144)))", tpub(1))];
    let (d, f, r) = scanned("older", &wallet, &facts(&wallet, 50_000, 0));
    let out = d.join("plan.json");
    let o = plan(&wallet, &f, &r, &s(&out), "2");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let tx: Transaction =
        deserialize_hex(read(&s(&out))["transactions"][0]["unsigned_tx"].as_str().expect("tx")).expect("tx");
    let seq = tx.input[0].sequence;
    assert!(
        seq.is_relative_lock_time() && seq.to_consensus_u32() & 0xffff >= 144,
        "the plan's input has the sequence {seq:#x}: older(144) can never be satisfied"
    );
}

/// The other end of the fix: the plan of a wallet whose only path needs `older(144)` goes through
/// `bmk psbt`, a signature and `bmk finalize`, which refused it before: the signed transaction keeps
/// the plan's sequence, 144 blocks, still replaceable, and its txid is the one the plan fixed.
#[test]
fn derived_a_wallet_whose_only_path_needs_older_144_signs_and_finalizes_with_the_plan_s_sequence() {
    let wallet = vec![format!("wsh(and_v(v:pk({}/0/*),older(144)))", tpub(1))];
    let (d, f, r) = scanned("older-finalized", &wallet, &facts(&wallet, 50_000, 0));
    let p = d.join("plan.json");
    let o = plan(&wallet, &f, &r, &s(&p), "2");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let planned = read(&s(&p));
    let prev = d.join("prev.txt");
    std::fs::write(&prev, format!("{}\n", serialize_hex(&funding(&wallet, 50_000)))).expect("write");
    let out = d.join("psbt");
    let o =
        bmk(&["psbt", "--plan", &s(&p), "--prev-txs", &s(&prev), "--signer", "bitcoin-core", "--out-dir", &s(&out)]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let ours = out.join("tx-0.psbt");
    let mut psbt = Psbt::deserialize(&std::fs::read(&ours).expect("psbt")).expect("psbt");
    let _ = psbt.sign(&xpriv(1), &Secp256k1::new());
    let answer = d.join("answer.psbt");
    std::fs::write(&answer, psbt.serialize()).expect("write");
    let tx_hex = d.join("tx.hex");
    let o = bmk(&["finalize", "--plan", &s(&p), "--psbt", &s(&ours), "--answer", &s(&answer), "--out", &s(&tx_hex)]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let tx: Transaction = deserialize_hex(std::fs::read_to_string(&tx_hex).expect("tx").trim()).expect("tx");
    assert_eq!(tx.input[0].sequence, bitcoin::Sequence::from_height(144));
    assert!(tx.input[0].sequence.is_rbf());
    assert_eq!(planned["transactions"][0]["txid"].as_str(), Some(tx.compute_txid().to_string().as_str()));
}

/// Was RED on 0.1.0 (bmk-ops), fixed: `bmk psbt` wrote the destination's derivation on each output
/// without checking that the output pays that destination (`update_with_descriptor_unchecked`); a
/// plan whose output does not pay its destination at its index is now refused when it is read. A plan
/// rewritten with its digest that pays another script gets a PSBT that tells the signer the output
/// is the owner's own.
#[test]
fn breaking_a_psbt_never_marks_as_the_destination_an_output_that_does_not_pay_it() {
    let wallet = vec![format!("wpkh({}/0/*)", tpub(1))];
    let (d, f, r) = scanned("unchecked-output", &wallet, &facts(&wallet, 50_000, 0));
    let p = d.join("plan.json");
    assert_eq!(code(&plan(&wallet, &f, &r, &s(&p), "2")), 0);
    let theirs = script(&format!("wpkh({}/0/*)", tpub(9)), 0);
    let forged = rewritten(&read(&s(&p)), |v| {
        let mut tx: Transaction =
            deserialize_hex(v["transactions"][0]["unsigned_tx"].as_str().expect("tx")).expect("tx");
        tx.output[0].script_pubkey = theirs.clone();
        v["transactions"][0]["unsigned_tx"] = json!(serialize_hex(&tx));
        v["transactions"][0]["outputs"][0]["script_pubkey"] = json!(theirs.to_hex_string());
    });
    let fp = d.join("forged.json");
    std::fs::write(&fp, serde_json::to_string_pretty(&forged).expect("json")).expect("write");
    let prev = d.join("prev.txt");
    std::fs::write(&prev, format!("{}\n", serialize_hex(&funding(&wallet, 50_000)))).expect("write");
    let out = d.join("psbt");
    let o =
        bmk(&["psbt", "--plan", &s(&fp), "--prev-txs", &s(&prev), "--signer", "bitcoin-core", "--out-dir", &s(&out)]);
    if code(&o) == 0 {
        let psbt = Psbt::deserialize(&std::fs::read(out.join("tx-0.psbt")).expect("psbt")).expect("psbt");
        assert!(
            psbt.outputs[0].bip32_derivation.is_empty(),
            "the PSBT marks an output paying another script as the destination's own"
        );
    }
}

/// README and MIGRATING: "The fee is computed on an upper bound of the signed weight". Five input
/// types, signed by test keys and finalized: the transaction weighs no more than the plan's bound,
/// so it pays at least the rate asked.
#[test]
fn derived_the_signed_transaction_weighs_no_more_than_the_plan_s_bound_for_five_input_types() {
    let wallet = vec![
        format!("wpkh({}/0/*)", tpub(1)),
        format!("pkh({}/1/*)", tpub(1)),
        format!("sh(wpkh({}/2/*))", tpub(1)),
        format!("tr({}/3/*)", tpub(1)),
        format!("wsh(sortedmulti(2,{}/4/*,{}/4/*))", tpub(1), tpub(3)),
    ];
    let (d, f, r) = scanned("weight", &wallet, &facts(&wallet, 60_000, 0));
    let p = d.join("plan.json");
    let o = plan(&wallet, &f, &r, &s(&p), "10");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let planned = read(&s(&p));
    assert_eq!(planned["transactions"][0]["inputs"].as_array().map(Vec::len), Some(5));
    let prev = d.join("prev.txt");
    std::fs::write(&prev, format!("{}\n", serialize_hex(&funding(&wallet, 60_000)))).expect("write");
    let out = d.join("psbt");
    let o =
        bmk(&["psbt", "--plan", &s(&p), "--prev-txs", &s(&prev), "--signer", "bitcoin-core", "--out-dir", &s(&out)]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let ours = out.join("tx-0.psbt");
    let mut answers = Vec::new();
    for seed in [1u8, 3] {
        let mut psbt = Psbt::deserialize(&std::fs::read(&ours).expect("psbt")).expect("psbt");
        let _ = psbt.sign(&xpriv(seed), &Secp256k1::new());
        let a = d.join(format!("answer-{seed}.psbt"));
        std::fs::write(&a, psbt.serialize()).expect("write");
        answers.push(a);
    }
    let tx_hex = d.join("tx.hex");
    let o = bmk(&[
        "finalize",
        "--plan",
        &s(&p),
        "--psbt",
        &s(&ours),
        "--answer",
        &s(&answers[0]),
        "--answer",
        &s(&answers[1]),
        "--out",
        &s(&tx_hex),
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let tx: Transaction = deserialize_hex(std::fs::read_to_string(&tx_hex).expect("tx").trim()).expect("tx");
    let bound = planned["transactions"][0]["weight_max"].as_u64().expect("weight_max");
    assert!(tx.weight().to_wu() <= bound, "signed {} WU above the bound {bound}", tx.weight().to_wu());
    let fee = planned["transactions"][0]["fee_sats"].as_u64().expect("fee");
    assert!(fee >= 10 * tx.vsize() as u64, "a fee of {fee} sats under 10 sat/vB for {} vB", tx.vsize());
    // The bound is not loose either: within 10 % of the signed weight.
    assert!(bound * 100 <= tx.weight().to_wu() * 110, "bound {bound}, signed {}", tx.weight().to_wu());
}

/// Was RED on 0.1.0 (bmk-ops), fixed (the file is written, the QR parts are not, and a warning says
/// so): a UR code carries at most 10,000 fragments, 1.2 MB at the kit's 120-byte
/// fragments, and a BBQr code at most 1,295 parts of a QR code of version 12. A migration of many
/// outputs carries every input's previous transaction; past those sizes `bmk psbt` writes nothing at
/// all, not even the PSBT file the signer could read from a card. Here 14 outputs of one funding
/// transaction of about 95 kB (under the standard size): a PSBT of about 1.3 MB.
#[test]
fn breaking_a_psbt_too_large_for_the_signer_s_qr_codes_is_still_written_as_a_file() {
    let wallet = format!("wpkh({}/0/*)", tpub(1));
    // Incompressible padding, so that zlib does not shrink the BBQr form below its cap.
    let mut padding = Vec::with_capacity(95_000);
    let mut block = sha256::Hash::hash(b"audit padding").to_byte_array();
    while padding.len() < 95_000 {
        padding.extend_from_slice(&block);
        block = sha256::Hash::hash(&block).to_byte_array();
    }
    padding.truncate(95_000);
    let mut funding = funding(&[], 0);
    funding.output = (0..14)
        .map(|i| bitcoin::TxOut { value: Amount::from_sat(20_000), script_pubkey: script(&wallet, i) })
        .chain([bitcoin::TxOut { value: Amount::ZERO, script_pubkey: bitcoin::ScriptBuf::from_bytes(padding) }])
        .collect();
    let txid = funding.compute_txid();
    let utxos: Vec<Value> = (0..14u32)
        .map(|i| json!({ "outpoint": format!("{txid}:{i}"), "script_pubkey": script(&wallet, i).to_hex_string(), "value_sats": 20_000, "height": 150 }))
        .collect();
    let scripts: Vec<Value> = (0..14u32)
        .map(|i| json!({ "script_pubkey": script(&wallet, i).to_hex_string(), "tx_count": 2, "spend_count": 1 }))
        .collect();
    let facts_value = json!({
        "format": "chain-facts/1", "network": "regtest",
        "tip": { "height": 300, "hash": format!("{}{}", "00".repeat(30), "012c") },
        "history": "complete", "bip360_active": false, "utxos": utxos, "scripts": scripts,
    });
    let wallet = vec![wallet];
    let (d, f, r) = scanned("large", &wallet, &facts_value);
    let p = d.join("plan.json");
    let o = plan(&wallet, &f, &r, &s(&p), "2");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let prev = d.join("prev.txt");
    std::fs::write(&prev, format!("{}\n", serialize_hex(&funding))).expect("write");
    let size = 14 * serialize_hex(&funding).len() / 2;
    assert!(size > 1_250_000, "the previous transactions alone weigh {size} bytes");
    let mut over = b"psbt\xff".to_vec();
    over.resize(1_250_005, 0);
    assert!(
        bmk_transport::ur_encode(&over, bmk_transport::UrType::CryptoPsbt, 120, 0).is_err(),
        "UR at 120-byte fragments stops at 1.2 MB"
    );
    for signer in ["keystone-3-pro", "coldcard-q"] {
        let out = d.join(format!("psbt-{signer}"));
        let o = bmk(&["psbt", "--plan", &s(&p), "--prev-txs", &s(&prev), "--signer", signer, "--out-dir", &s(&out)]);
        assert!(
            out.join("tx-0.psbt").exists(),
            "{signer}: no PSBT file written (exit {}): {}",
            code(&o),
            stderr(&o).lines().last().unwrap_or_default()
        );
    }
}
