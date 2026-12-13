//! The migration on its normal path, in the five classes: the facts and the previous transactions
//! from a public server, the transaction broadcast through one, a node of one's own an option (the
//! owner's rule of 2026-12-13: nobody is asked to run a node); and a signer's answer as Bitcoin Core
//! writes it by default, finalized (`walletprocesspsbt` without `finalize=false`).
//!
//! Test keys only, from fixed seeds: anyone can recompute them. The facts are synthetic, not chain
//! data.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::NetworkKind;
use miniscript::psbt::PsbtExt as _;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::json;

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn s(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

/// A migration of one wallet on `network`: its key at index 0 published, two outputs there; the
/// destination another wallet of the same person.
struct Flow {
    network: &'static str,
    kind: NetworkKind,
    dir: PathBuf,
}

const WALLET: u8 = 21;
const DEST: u8 = 22;

impl Flow {
    fn new(name: &str, network: &'static str) -> Flow {
        let dir = std::env::temp_dir().join(format!("bmk-server-path-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kind = if network == "bitcoin" { NetworkKind::Main } else { NetworkKind::Test };
        Flow { network, kind, dir }
    }

    fn xpriv(&self, seed: u8) -> Xpriv {
        Xpriv::new_master(self.kind, &[seed; 32]).unwrap()
    }

    fn wpkh(&self, seed: u8) -> String {
        format!("wpkh({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &self.xpriv(seed)))
    }

    fn script(&self, seed: u8, index: u32) -> bitcoin::ScriptBuf {
        Descriptor::<DescriptorPublicKey>::from_str(&self.wpkh(seed))
            .unwrap()
            .at_derivation_index(index)
            .unwrap()
            .script_pubkey()
    }

    fn funding(&self) -> bitcoin::Transaction {
        let out =
            |v: u64| bitcoin::TxOut { value: bitcoin::Amount::from_sat(v), script_pubkey: self.script(WALLET, 0) };
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([0x77; 32]), vout: 0 },
                ..Default::default()
            }],
            output: vec![out(30_000), out(20_000)],
        }
    }

    /// Scan, plan and PSBT for Bitcoin Core; returns the plan's path and the PSBT's.
    fn planned(&self) -> (String, PathBuf) {
        let path = DerivationPath::from_str("m/0/0").unwrap();
        let child = self.xpriv(WALLET).derive_priv(&Secp256k1::new(), &path).unwrap();
        let key = child.private_key.public_key(&Secp256k1::new()).serialize().to_lower_hex_string();
        let txid = self.funding().compute_txid();
        let utxo = |n: u32, v: u64| json!({ "outpoint": format!("{txid}:{n}"), "script_pubkey": self.script(WALLET, 0).to_hex_string(), "value_sats": v, "height": 150 });
        let facts = json!({
            "format": "chain-facts/1",
            "network": self.network,
            "tip": { "height": 300, "hash": format!("{}{}", "00".repeat(30), "012c") },
            "history": "complete",
            "bip360_active": false,
            "source": "synthetic example, not chain data",
            "utxos": [utxo(0, 30_000), utxo(1, 20_000)],
            "scripts": [],
            "published_keys": [{ "key": key }],
        });
        let f = self.dir.join("facts.json");
        std::fs::write(&f, serde_json::to_string_pretty(&facts).unwrap()).unwrap();
        let r = self.dir.join("report.json");
        let (w, d) = (self.wpkh(WALLET), self.wpkh(DEST));
        let o = bmk(&[
            "scan",
            "--network",
            self.network,
            "--facts",
            &s(&f),
            "--descriptor",
            &w,
            "--descriptor",
            &d,
            "--out",
            &s(&r),
        ]);
        assert_eq!(code(&o), 0, "scan: {}", stderr(&o));
        let p = s(&self.dir.join("plan.json"));
        let o = bmk(&[
            "plan",
            "--report",
            &s(&r),
            "--facts",
            &s(&f),
            "--network",
            self.network,
            "--descriptor",
            &w,
            "--destination",
            &d,
            "--fee-rate",
            "2",
            "--max-fee",
            "10000",
            "--out",
            &p,
        ]);
        assert_eq!(code(&o), 0, "plan: {}", stderr(&o));
        let prev = self.dir.join("prev.txt");
        std::fs::write(&prev, format!("{}\n", bitcoin::consensus::encode::serialize_hex(&self.funding()))).unwrap();
        let out = self.dir.join("psbt");
        let o =
            bmk(&["psbt", "--plan", &p, "--prev-txs", &s(&prev), "--signer", "bitcoin-core", "--out-dir", &s(&out)]);
        assert_eq!(code(&o), 0, "psbt: {}", stderr(&o));
        (p, out.join("tx-0.psbt"))
    }

    /// The wallet's signer's answer, finalized as Bitcoin Core does by default or not.
    fn answer(&self, psbt: &Path, finalized: bool, name: &str) -> PathBuf {
        let mut answer = Psbt::deserialize(&std::fs::read(psbt).unwrap()).unwrap();
        answer.sign(&self.xpriv(WALLET), &Secp256k1::new()).expect("signed");
        if finalized {
            answer.finalize_mut(&Secp256k1::new()).expect("finalized");
            assert!(answer.inputs.iter().all(|i| i.partial_sigs.is_empty() && i.final_script_witness.is_some()));
        }
        let path = self.dir.join(name);
        std::fs::write(&path, answer.serialize()).unwrap();
        path
    }

    fn finalize(&self, plan: &str, psbt: &Path, answer: &Path, out: &str) -> (Output, PathBuf) {
        let tx = self.dir.join(out);
        let o = bmk(&["finalize", "--plan", plan, "--psbt", &s(psbt), "--answer", &s(answer), "--out", &s(&tx)]);
        (o, tx)
    }
}

#[test]
fn passing_an_answer_bitcoin_core_finalized_gives_the_plan_s_transaction() {
    let flow = Flow::new("passing", "regtest");
    let (plan, psbt) = flow.planned();
    let answer = flow.answer(&psbt, true, "finalized.psbt");
    let (o, tx) = flow.finalize(&plan, &psbt, &answer, "tx.hex");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let tx: bitcoin::Transaction =
        bitcoin::consensus::encode::deserialize_hex(std::fs::read_to_string(&tx).unwrap().trim()).unwrap();
    let planned: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&plan).unwrap()).unwrap();
    assert_eq!(tx.compute_txid().to_string(), planned["transactions"][0]["txid"].as_str().unwrap());
    assert!(stderr(&o).contains("2 signature(s) kept"), "{}", stderr(&o));
    assert!(stderr(&o).contains("ignored: answer 0, input 0: finalized by the signer"), "{}", stderr(&o));
}

#[test]
fn breaking_a_finalized_answer_whose_signature_was_changed_is_refused_and_nothing_is_written() {
    let flow = Flow::new("breaking", "regtest");
    let (plan, psbt) = flow.planned();
    let path = flow.answer(&psbt, true, "finalized.psbt");
    let mut answer = Psbt::deserialize(&std::fs::read(&path).unwrap()).unwrap();
    let mut elements = answer.inputs[1].final_script_witness.as_ref().unwrap().to_vec();
    let len = elements[0].len();
    elements[0][len - 3] ^= 1;
    answer.inputs[1].final_script_witness = Some(bitcoin::Witness::from_slice(&elements));
    std::fs::write(&path, answer.serialize()).unwrap();
    let (o, tx) = flow.finalize(&plan, &psbt, &path, "tx.hex");
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("a signature of the signer's finalization verifies under a key of the script (input 1)"),
        "{}",
        stderr(&o)
    );
    assert!(!tx.exists(), "nothing written when refused");
}

#[test]
fn neutral_finalized_by_the_signer_or_not_the_transaction_written_is_the_same_byte_for_byte() {
    let flow = Flow::new("neutral", "regtest");
    let (plan, psbt) = flow.planned();
    let (a, tx_a) = flow.finalize(&plan, &psbt, &flow.answer(&psbt, true, "finalized.psbt"), "a.hex");
    let (b, tx_b) = flow.finalize(&plan, &psbt, &flow.answer(&psbt, false, "partial.psbt"), "b.hex");
    assert_eq!((code(&a), code(&b)), (0, 0), "{} {}", stderr(&a), stderr(&b));
    assert_eq!(std::fs::read(tx_a).unwrap(), std::fs::read(tx_b).unwrap());
}

#[test]
fn inverse_the_broadcast_goes_through_the_network_s_public_server_and_regtest_names_its_node() {
    for (network, page) in [
        ("bitcoin", "paste the hex on https://mempool.space/tx/push"),
        ("signet", "paste the hex on https://mempool.space/signet/tx/push"),
        ("regtest", "regtest has no public server: broadcast it from your regtest node"),
    ] {
        let flow = Flow::new(&format!("inverse-{network}"), network);
        let (plan, psbt) = flow.planned();
        let (o, _) = flow.finalize(&plan, &psbt, &flow.answer(&psbt, false, "partial.psbt"), "tx.hex");
        assert_eq!(code(&o), 0, "{network}: {}", stderr(&o));
        let next = stderr(&o).lines().last().unwrap_or_default().to_string();
        assert!(next.starts_with("next: ") && next.contains(page), "{network}: {next}");
        assert!(next.contains("bitcoin-cli testmempoolaccept, then sendrawtransaction"), "{network}: {next}");
        if network != "regtest" {
            assert!(next.contains("or, from a node of your own"), "a node is an option: {next}");
        }
    }
}

#[test]
fn derived_the_help_reads_the_previous_transactions_from_the_public_server_a_node_an_option() {
    let o = bmk(&["psbt", "--help"]);
    assert_eq!(code(&o), 0);
    let help = String::from_utf8_lossy(&o.stdout).split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        help.contains(
            "read from the same public server as the facts (`https://mempool.space/api/tx/TXID/hex`, for one)"
        ),
        "{help}"
    );
    assert!(help.contains("or from a node of your own (`bitcoin-cli getrawtransaction TXID`)"), "{help}");
    let o = bmk(&["finalize", "--help"]);
    let help = String::from_utf8_lossy(&o.stdout).split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(help.contains("to broadcast through a public server or from a node of your own"), "{help}");
}
