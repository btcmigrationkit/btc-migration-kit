//! Audit 3, scope "classification": one report, whatever the surface. The command line and the local
//! API scan the same two texts (an address of every kind an address list can hold, and facts that
//! put them at the three levels) into the same bytes; `scripts/audit3-parity.test.mjs` holds the
//! WebAssembly module to the same bytes for the same two files.
//!
//! The two files are made here from fixed keys and committed in `audit3_parity/`:
//!
//!   AUDIT3_WRITE_PARITY=1 cargo test -p bmk-cli --test audit3_parity
//!
//! writes them again.

use std::path::{Path, PathBuf};
use std::process::Command;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{Address, Network, OutPoint, PublicKey, ScriptBuf, Txid};
use serde_json::{json, Value};

const NET: Network = Network::Bitcoin;

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/audit3_parity").join(name)
}

fn key(n: u8) -> PublicKey {
    PublicKey::new(SecretKey::from_slice(&[n; 32]).expect("key").public_key(&Secp256k1::new()))
}

fn address(script: &ScriptBuf) -> String {
    Address::from_script(script, NET).expect("address").to_string()
}

/// The address list and the facts, as texts.
fn inputs() -> (String, String) {
    let multisig = bitcoin::script::Builder::new()
        .push_int(1)
        .push_key(&key(6))
        .push_key(&key(7))
        .push_int(2)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
        .into_script();
    let p2wpkh = |n: u8| ScriptBuf::new_p2wpkh(&key(n).wpubkey_hash().expect("compressed"));
    let scripts = [
        ScriptBuf::new_p2pkh(&key(1).pubkey_hash()),
        ScriptBuf::new_p2sh(&p2wpkh(2).script_hash()),
        p2wpkh(3),
        p2wpkh(5),
        ScriptBuf::new_p2wsh(&multisig.wscript_hash()),
        ScriptBuf::new_p2tr_tweaked(bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
            key(4).inner.x_only_public_key().0,
        )),
        ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]),
        ScriptBuf::from_bytes([&[0x52, 0x20][..], &[0x99; 32]].concat()),
    ];
    let a: Vec<String> = scripts.iter().map(address).collect();
    let list = format!(
        "# audit 3: an address of every kind a list can hold\n{}\n{}   # wrapped\n{}\n\n{}\n{}\n{}\n{}\n{}\n{}\n",
        a[0],
        a[1],
        a[2],
        a[3].to_uppercase(),
        a[4],
        a[5],
        a[6],
        a[7],
        a[2],
    );
    let utxos: Vec<Value> = scripts
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let at = OutPoint { txid: Txid::from_byte_array([i as u8 + 1; 32]), vout: i as u32 };
            json!({ "outpoint": at.to_string(), "script_pubkey": s.to_hex_string(), "value_sats": 10_000 * (i as u64 + 1), "height": 800_000 + i as u32 })
        })
        .collect();
    let facts = json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": 975019, "hash": "0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6" },
        "history": "partial",
        "bip360_active": false,
        "source": "audit 3: made by crates/bmk-cli/tests/audit3_parity.rs",
        "utxos": utxos,
        "scripts": [{ "script_pubkey": scripts[0].to_hex_string(), "tx_count": 3, "spend_count": 2 }],
        "published_keys": [{ "key": key(3).to_string(), "txid": format!("{:064x}", 0xabc), "height": 900_000 }],
        "revealed_scripts": [{ "script": multisig.to_hex_string(), "txid": format!("{:064x}", 0xdef), "height": 900_001 }],
    });
    (list, format!("{}\n", serde_json::to_string_pretty(&facts).expect("JSON")))
}

fn committed() -> (String, String) {
    let (list, facts) = inputs();
    if std::env::var("AUDIT3_WRITE_PARITY").is_ok() {
        std::fs::write(data("addresses.txt"), &list).expect("addresses.txt");
        std::fs::write(data("facts.json"), &facts).expect("facts.json");
    }
    let read = |name: &str| std::fs::read_to_string(data(name)).expect("committed input");
    assert_eq!(
        (read("addresses.txt"), read("facts.json")),
        (list.clone(), facts.clone()),
        "the committed files are the ones made here"
    );
    (list, facts)
}

fn by_command_line() -> Vec<u8> {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk"))
        .args(["scan", "--network", "bitcoin", "--facts"])
        .arg(data("facts.json"))
        .arg("--addresses")
        .arg(data("addresses.txt"))
        .output()
        .expect("run bmk");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    o.stdout
}

fn by_api(list: &str, facts: &str) -> String {
    let server = bmk_api::Server { writes_log: false, log_text: None, now: 1_797_000_000 };
    let a = bmk_api::call("scan", &json!({ "network": "bitcoin", "address_lists": [list], "facts": facts }), &server);
    a.result.unwrap_or_else(|e| panic!("{}", e.message))["report"].as_str().expect("report").to_string()
}

#[test]
fn passing_the_command_line_and_the_local_api_write_the_same_report_byte_for_byte() {
    let (list, facts) = committed();
    let cli = by_command_line();
    assert_eq!(String::from_utf8(cli).expect("UTF-8"), by_api(&list, &facts));
}

#[test]
fn derived_the_report_reaches_the_three_levels_and_names_each_address_in_its_canonical_form() {
    let (list, facts) = committed();
    let report: Value = serde_json::from_str(&by_api(&list, &facts)).expect("report");
    let outputs = report["outputs"].as_array().expect("outputs");
    // Nine lines, one of them a repeat: eight outputs.
    assert_eq!(outputs.len(), 8);
    let level = |script_type: &str| -> Vec<&str> {
        outputs
            .iter()
            .filter(|o| o["script_type"] == script_type)
            .map(|o| o["level"].as_str().expect("level"))
            .collect()
    };
    assert_eq!(level("p2pkh"), ["EXPOSED_AT_REST"], "a positive spend count");
    assert_eq!(level("p2sh"), ["UNDETERMINED"], "partial history, nothing known");
    let mut wpkh = level("p2wpkh");
    wpkh.sort_unstable();
    assert_eq!(wpkh, ["EXPOSED_AT_REST", "UNDETERMINED"], "the published key's address, and the other");
    assert_eq!(level("p2wsh"), ["EXPOSED_AT_REST"], "its script was revealed");
    assert_eq!(level("p2tr"), ["EXPOSED_AT_REST"]);
    assert_eq!(level("p2mr"), ["UNDETERMINED"]);
    assert_eq!(level("witness_unknown"), ["UNDETERMINED"], "pay-to-anchor");
    assert!(outputs.iter().all(|o| o["level"] != "EXPOSED_ON_SPEND"), "never from a partial history");
    // The address typed in capitals is named in lowercase, as every other bech32 address.
    let bech32: Vec<&str> = outputs
        .iter()
        .map(|o| o["address"].as_str().expect("address"))
        .filter(|a| a.to_lowercase().starts_with("bc1"))
        .collect();
    assert_eq!(bech32.len(), 6);
    assert!(bech32.iter().all(|a| *a == a.to_lowercase()), "{bech32:?}");
}

#[test]
fn neutral_the_same_inputs_give_the_same_bytes_twice() {
    committed();
    assert_eq!(by_command_line(), by_command_line());
}
