//! Audit 3, scope "classification": an exposure the report could understate. Each test gives the
//! scan facts that show (or do not show) a public key, and reads the level the report gives to the
//! other outputs of the same key.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, Network, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bmk_core::facts_json::parse_facts;
use bmk_core::{Action, Level};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::parse_descriptor;
use bmk_scan::report::{EvidenceReport, Report};
use bmk_scan::{scan, Declarations, FactsInfo, ScanInput, ScanOptions};
use serde_json::{json, Value};

const NET: Network = Network::Bitcoin;
const TIP_HASH: &str = "00000000000000000001aa00000000000000000000000000000000000000beef";

fn key(n: u8) -> PublicKey {
    PublicKey::new(SecretKey::from_slice(&[n; 32]).expect("key").public_key(&Secp256k1::new()))
}

fn uncompressed(n: u8) -> PublicKey {
    PublicKey::new_uncompressed(key(n).inner)
}

fn p2pkh(k: &PublicKey) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&k.pubkey_hash())
}

fn p2wpkh(k: &PublicKey) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&k.wpubkey_hash().expect("compressed"))
}

fn p2sh_p2wpkh(k: &PublicKey) -> ScriptBuf {
    ScriptBuf::new_p2sh(&p2wpkh(k).script_hash())
}

fn bare_multisig(keys: &[PublicKey]) -> ScriptBuf {
    let mut b = bitcoin::script::Builder::new().push_int(1);
    for k in keys {
        b = b.push_key(k);
    }
    b.push_int(keys.len() as i64).push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG).into_script()
}

fn outpoint(n: u8) -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 0 }
}

fn utxo(at: OutPoint, script: &ScriptBuf, value: u64, height: u32) -> Value {
    json!({ "outpoint": at.to_string(), "script_pubkey": script.to_hex_string(), "value_sats": value, "height": height })
}

/// A transaction of one input and the given outputs, as a facts document lists it.
fn listed(input: TxIn, prevout: &ScriptBuf, outputs: &[(&ScriptBuf, u64)], height: u32) -> (Transaction, Value) {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![input],
        output: outputs
            .iter()
            .map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: (*s).clone() })
            .collect(),
    };
    let doc = json!({ "txid": tx.compute_txid().to_string(), "height": height, "hex": serialize_hex(&tx),
                      "prevout_scripts": [prevout.to_hex_string()] });
    (tx, doc)
}

fn spend(at: OutPoint, script_sig: ScriptBuf, witness: &[Vec<u8>]) -> TxIn {
    TxIn { previous_output: at, script_sig, sequence: Sequence::MAX, witness: Witness::from_slice(witness) }
}

fn facts(history: &str, utxos: Vec<Value>, extra: Value) -> String {
    let mut v = json!({
        "format": "chain-facts/1", "network": "bitcoin", "tip": { "height": 975019, "hash": TIP_HASH },
        "history": history, "bip360_active": false, "utxos": utxos
    });
    for (k, val) in extra.as_object().cloned().unwrap_or_default() {
        v[k] = val;
    }
    serde_json::to_string_pretty(&v).expect("JSON")
}

fn addresses(scripts: &[&ScriptBuf]) -> ScanInput {
    let list: String =
        scripts.iter().map(|s| format!("{}\n", Address::from_script(s, NET).expect("address"))).collect();
    let entries = parse_address_list(&list, NET, "address list 1").expect("addresses");
    ScanInput::Addresses { entries, file_sha256: bmk_core::hashes::sha256(list.as_bytes()).to_lower_hex_string() }
}

fn descriptor(text: &str) -> ScanInput {
    ScanInput::Descriptor {
        parsed: parse_descriptor(text, NET, "descriptor 1").unwrap_or_else(|e| panic!("{text}: {e}")),
    }
}

fn run(inputs: &[ScanInput], facts_text: &str) -> Report {
    let parsed = parse_facts(facts_text).unwrap_or_else(|e| panic!("facts: {e}"));
    let info =
        FactsInfo::new(parsed.meta.clone(), bmk_core::hashes::sha256(facts_text.as_bytes()).to_lower_hex_string());
    scan(inputs, &Declarations::default(), &parsed.index, &info, &ScanOptions::new(NET, 20)).expect("scan")
}

fn level_of(report: &Report, script: &ScriptBuf) -> Level {
    let hex = script.to_hex_string();
    let own: Vec<Level> = report.outputs.iter().filter(|o| o.script_pubkey == hex).map(|o| o.level).collect();
    assert_eq!(own.len(), 1, "one output of {hex} in the report");
    own[0]
}

fn sig() -> Vec<u8> {
    [vec![0x30], vec![0x11; 70]].concat()
}

#[test]
fn passing_a_key_published_by_the_spend_of_one_script_type_shows_the_outputs_of_its_other_types() {
    // The P2PKH address of key 7 was spent once; the same key holds coins behind a P2WPKH script, a
    // P2SH-P2WPKH script and the P2PKH script of its uncompressed encoding, none ever spent.
    let k = key(7);
    let script_sig = bitcoin::script::Builder::new()
        .push_slice(<&bitcoin::script::PushBytes>::try_from(&sig()[..]).unwrap())
        .push_key(&k)
        .into_script();
    let other = p2wpkh(&key(8));
    let (tx, doc) = listed(spend(outpoint(1), script_sig, &[]), &p2pkh(&k), &[(&other, 1000)], 900_000);
    let held = [p2wpkh(&k), p2sh_p2wpkh(&k), p2pkh(&uncompressed(7))];
    for history in ["partial", "complete"] {
        let utxos = held.iter().enumerate().map(|(i, s)| utxo(outpoint(10 + i as u8), s, 50_000, 910_000)).collect();
        let report = run(
            &[addresses(&held.iter().collect::<Vec<_>>())],
            &facts(history, utxos, json!({ "transactions": [doc] })),
        );
        for script in &held {
            assert_eq!(level_of(&report, script), Level::ExposedAtRest, "{history}: {script}");
        }
        // The evidence names the transaction that published the key.
        let txid = tx.compute_txid().to_string();
        for o in &report.outputs {
            assert_eq!(o.action, Action::Migrate);
            assert!(
                o.evidence
                    .iter()
                    .any(|e| matches!(e, EvidenceReport::DerivedPublishedKey { txid: Some(t), .. } if *t == txid)),
                "{history}: {:?}",
                o.evidence
            );
        }
    }
}

#[test]
fn passing_a_key_in_a_listed_p2pk_or_bare_multisig_output_shows_the_hash_outputs_of_the_same_key() {
    // A listed transaction pays to P2PK (key 9) and to a bare 1-of-2 multisig (keys 10 and 11).
    let (k9, k10, k11) = (key(9), key(10), key(11));
    let (pk, ms) = (ScriptBuf::new_p2pk(&k9), bare_multisig(&[k10, k11]));
    let (tx, doc) = listed(
        spend(outpoint(2), ScriptBuf::new(), &[sig(), key(12).to_bytes()]),
        &p2wpkh(&key(12)),
        &[(&pk, 5000), (&ms, 6000)],
        800_000,
    );
    let held = [p2wpkh(&k9), p2pkh(&k10), p2sh_p2wpkh(&k11)];
    let mut utxos: Vec<Value> =
        held.iter().enumerate().map(|(i, s)| utxo(outpoint(20 + i as u8), s, 70_000, 810_000)).collect();
    utxos.push(utxo(OutPoint { txid: tx.compute_txid(), vout: 0 }, &pk, 5000, 800_000));
    let report =
        run(&[addresses(&held.iter().collect::<Vec<_>>())], &facts("partial", utxos, json!({ "transactions": [doc] })));
    for script in &held {
        assert_eq!(level_of(&report, script), Level::ExposedAtRest, "{script}");
    }
}

// RED: an unspent P2PK or bare multisig output listed in the facts shows its public key (BIP 362:
// "Published: included in a confirmed transaction, in a scriptPubKey"), and the report says so for
// that output (EXPOSED_AT_REST, structural). But the key is not counted as published unless the
// transaction that created the output is listed too: under facts that say "complete", the P2WPKH,
// P2PKH and P2SH-P2WPKH outputs of the same key, in the same report, are EXPOSED_ON_SPEND ("no
// exposure found on chain"). This is the wallet of `combo(KEY)`, or of a Bitcoin Core legacy
// wallet, whose one key holds coins under several script types.
// Severity: MOYENNE. The kit's own sources list the funding transactions or scan every block
// (bmk-sources), so that the key is then published by the transaction; a facts document written
// by another tool, or by hand, as docs/FACTS-FORMAT.md lets one do, is understated.
// Proposed fix: in `parse_facts` (bmk-core/src/facts_json.rs), publish the keys the scriptPubKey
// of every listed unspent output shows (the pushed SEC keys of P2PK and bare multisig, the output
// key of P2TR), at the output's height, as `extract` does for the outputs of a listed transaction.
// Vectors (`vectors/migration/`): to replay; they change only if a case holds such an output beside
// a hash-committed output of the same key. API of bmk-core: unchanged (no new item).
#[test]
fn breaking_a_key_shown_by_an_unspent_p2pk_or_bare_multisig_output_of_the_facts_shows_its_hash_outputs() {
    let mut understated = Vec::new();
    // combo(key 13): P2PK, P2PKH, P2WPKH and P2SH-P2WPKH of one key.
    let k = key(13);
    let pk = ScriptBuf::new_p2pk(&k);
    let combo = [pk.clone(), p2pkh(&k), p2wpkh(&k), p2sh_p2wpkh(&k)];
    let utxos = combo.iter().enumerate().map(|(i, s)| utxo(outpoint(30 + i as u8), s, 40_000, 700_000)).collect();
    let report = run(&[descriptor(&format!("combo({k})"))], &facts("complete", utxos, json!({})));
    assert_eq!(level_of(&report, &pk), Level::ExposedAtRest, "the P2PK output itself");
    for script in &combo[1..] {
        let level = level_of(&report, script);
        if level != Level::ExposedAtRest {
            understated.push(format!("combo: {script} is {level}, beside the P2PK output of its key"));
        }
    }
    // A bare 1-of-2 multisig of keys 14 and 15, and the P2WPKH address of key 14.
    let (k14, k15) = (key(14), key(15));
    let ms = bare_multisig(&[k14, k15]);
    let single = p2wpkh(&k14);
    let utxos = vec![utxo(outpoint(40), &ms, 1000, 600_000), utxo(outpoint(41), &single, 90_000, 650_000)];
    let report = run(
        &[descriptor(&format!("multi(1,{k14},{k15})")), addresses(&[&single])],
        &facts("complete", utxos, json!({})),
    );
    assert_eq!(level_of(&report, &ms), Level::ExposedAtRest, "the bare multisig output itself");
    let level = level_of(&report, &single);
    if level != Level::ExposedAtRest {
        understated.push(format!("bare multisig: {single} is {level}, beside the multisig output that shows its key"));
    }
    assert!(understated.is_empty(), "{} output(s) understated:\n{}", understated.len(), understated.join("\n"));
}

#[test]
fn inverse_the_outputs_of_a_key_the_facts_do_not_show_are_not_raised() {
    // The facts of the first test, and coins of another key (16) under the same three script types.
    let k = key(7);
    let script_sig = bitcoin::script::Builder::new()
        .push_slice(<&bitcoin::script::PushBytes>::try_from(&sig()[..]).unwrap())
        .push_key(&k)
        .into_script();
    let (_, doc) = listed(spend(outpoint(1), script_sig, &[]), &p2pkh(&k), &[(&p2wpkh(&key(8)), 1000)], 900_000);
    let held = [p2wpkh(&key(16)), p2sh_p2wpkh(&key(16)), p2pkh(&uncompressed(16))];
    for (history, expected) in [("partial", Level::Undetermined), ("complete", Level::ExposedOnSpend)] {
        let utxos = held.iter().enumerate().map(|(i, s)| utxo(outpoint(50 + i as u8), s, 50_000, 910_000)).collect();
        let report = run(
            &[addresses(&held.iter().collect::<Vec<_>>())],
            &facts(history, utxos, json!({ "transactions": [doc.clone()] })),
        );
        for script in &held {
            assert_eq!(level_of(&report, script), expected, "{history}: {script}");
        }
    }
}

#[test]
fn neutral_a_script_never_revealed_stays_visible_on_spend_even_when_its_only_key_is_published() {
    // BIP 362, "EXPOSED_AT_REST": "no script is rebuilt from published keys: any other script that
    // has not been revealed does not match, even when every key it needs is published". The kit
    // follows the text: wsh(pk(KEY)) with KEY published is EXPOSED_ON_SPEND under complete history,
    // although its witness script is KEY and OP_CHECKSIG, which anyone can write from the key.
    let k = key(17);
    let witness_script = ScriptBuf::new_p2pk(&k);
    let wsh = ScriptBuf::new_p2wsh(&witness_script.wscript_hash());
    let published =
        json!({ "published_keys": [{ "key": k.to_string(), "txid": format!("{:064x}", 7), "height": 500_000 }] });
    let report = run(
        &[descriptor(&format!("wsh(pk({k}))"))],
        &facts("complete", vec![utxo(outpoint(60), &wsh, 80_000, 700_000)], published),
    );
    assert_eq!(level_of(&report, &wsh), Level::ExposedOnSpend);
    // Once a spend has revealed the script, every output of it is visible.
    let revealed = json!({ "revealed_scripts": [{ "script": witness_script.to_hex_string(), "txid": format!("{:064x}", 8), "height": 500_001 }] });
    let report = run(
        &[descriptor(&format!("wsh(pk({k}))"))],
        &facts("complete", vec![utxo(outpoint(60), &wsh, 80_000, 700_000)], revealed),
    );
    assert_eq!(level_of(&report, &wsh), Level::ExposedAtRest);
}

#[test]
fn derived_every_level_of_the_report_carries_the_action_of_appendix_a_and_the_summary_adds_up() {
    let k = key(7);
    let script_sig = bitcoin::script::Builder::new()
        .push_slice(<&bitcoin::script::PushBytes>::try_from(&sig()[..]).unwrap())
        .push_key(&k)
        .into_script();
    let (_, doc) = listed(spend(outpoint(1), script_sig, &[]), &p2pkh(&k), &[(&p2wpkh(&key(8)), 1000)], 900_000);
    let held = [
        p2wpkh(&k),
        p2wpkh(&key(16)),
        ScriptBuf::new_p2tr_tweaked(bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
            key(18).inner.x_only_public_key().0,
        )),
    ];
    for history in ["partial", "complete"] {
        let utxos = held
            .iter()
            .enumerate()
            .map(|(i, s)| utxo(outpoint(70 + i as u8), s, 10_000 * (i as u64 + 1), 910_000))
            .collect();
        let report = run(
            &[addresses(&held.iter().collect::<Vec<_>>())],
            &facts(history, utxos, json!({ "transactions": [doc.clone()] })),
        );
        assert_eq!(report.outputs.len(), 3);
        for o in &report.outputs {
            let expected = match o.level {
                Level::ExposedAtRest | Level::Undetermined => Action::Migrate,
                Level::ExposedOnSpend => Action::SweepWhenSpending,
                Level::NotExposed => Action::NoAction,
            };
            assert_eq!(o.action, expected, "{history}: {}", o.level);
        }
        let s = &report.summary;
        assert_eq!(s.by_level.values().map(|t| t.outputs).sum::<u64>(), 3, "{history}");
        assert_eq!(s.by_level.values().map(|t| t.value_sats).sum::<u64>(), 60_000, "{history}");
        assert_eq!((s.total.outputs, s.total.value_sats), (3, 60_000), "{history}");
        assert_eq!(
            s.by_level["EXPOSED_AT_REST"].outputs, 2,
            "{history}: the published key's output and the Taproot output"
        );
    }
}
