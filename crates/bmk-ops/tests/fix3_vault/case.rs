//! The Locker Vault case of the third audit's correction (0.1.3), from public data only: the account
//! of the public test phrase of BIP 84 and BIP 86 ("abandon" eleven times, then "about"), whose two
//! account keys Locker Vault's watch-only export shows (master fingerprint 73c5da0a, m/84'/0'/0' and
//! m/86'/0'/0', the xpubs below, as BIP 84 and BIP 86 list them), and synthetic main-network facts in
//! the shape bmk-facts writes: three outputs to move, one at each kind of address Locker Vault signs.
//!
//! * the first ordinals address (m/86'/0'/0'/0/0), which Locker Vault stores and signs by its address;
//! * an ordinals change address (m/86'/0'/0'/1/2), which it signs by the derivation the PSBT gives;
//! * a payment address (m/84'/0'/0'/0/4) whose key a spend published, signed the same way.
//!
//! Shared by tests/fix3_vault_signer.rs and, once, by the one-off program that wrote the PSBT
//! Locker Vault signed for tests/fix3_vault/answer.json (each uses part of it).
#![allow(dead_code)]

use std::str::FromStr as _;

use bitcoin::bip32::{ChildNumber, Xpub};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{absolute, transaction, Amount, FeeRate, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_ops::migrate::{
    plan_keeping, previous_transactions_of_facts, psbts, read_plan, PlanFile, PlanRequest, WrittenPsbt,
};
use bmk_ops::scan::{run, ScanRequest};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::json;

/// The master key fingerprint of the phrase, as Locker Vault writes it.
pub const FINGERPRINT: &str = "73c5da0a";
/// The account key m/84'/0'/0' (payment, P2WPKH).
pub const PAYMENT_XPUB: &str =
    "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
/// The account key m/86'/0'/0' (ordinals, P2TR).
pub const ORDINALS_XPUB: &str =
    "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
/// The first payment and ordinals addresses, the two Locker Vault stores (BIP 84's and BIP 86's
/// first receive addresses).
pub const STORED_PAYMENT: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
pub const STORED_ORDINALS: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
/// The facts' tip: its height is the plan's lock time.
pub const TIP: u64 = 930_000;
/// The fee rate (2 sat/vB) and the cap of the plan.
pub const FEE_RATE_SAT_KWU: u64 = 500;
pub const MAX_FEE: u64 = 20_000;

/// The payment account's chain `chain` (0 receives, 1 takes the change), as a descriptor.
pub fn payment(chain: u32) -> String {
    format!("wpkh([{FINGERPRINT}/84h/0h/0h]{PAYMENT_XPUB}/{chain}/*)")
}

/// The ordinals account's chain `chain`, as a descriptor.
pub fn ordinals(chain: u32) -> String {
    format!("tr([{FINGERPRINT}/86h/0h/0h]{ORDINALS_XPUB}/{chain}/*)")
}

/// The wallet's descriptors, one per chain, as the window gives them to the kit.
pub fn descriptors() -> Vec<String> {
    vec![payment(0), payment(1), ordinals(0), ordinals(1)]
}

/// The destination: the payment account's receive chain.
pub fn destination() -> String {
    payment(0)
}

/// The script of index `index` of `descriptor`.
pub fn script(descriptor: &str, index: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
}

/// The compressed key of the payment account at `chain`/`index`.
pub fn payment_key(chain: u32, index: u32) -> [u8; 33] {
    let account = Xpub::from_str(PAYMENT_XPUB).expect("xpub");
    let path =
        [ChildNumber::from_normal_idx(chain).expect("chain"), ChildNumber::from_normal_idx(index).expect("index")];
    account.derive_pub(&Secp256k1::new(), &path).expect("derivation").public_key.serialize()
}

/// A script of no one in the case.
fn foreign() -> ScriptBuf {
    ScriptBuf::from_hex(&format!("0014{}", "99".repeat(20))).expect("script")
}

fn transaction(spent: OutPoint, witness: Witness, outputs: Vec<(u64, ScriptBuf)>) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: spent, witness, ..Default::default() }],
        output: outputs
            .into_iter()
            .map(|(value, script_pubkey)| TxOut { value: Amount::from_sat(value), script_pubkey })
            .collect(),
    }
}

/// The three transactions of the facts: a first payment to m/84'/0'/0'/0/4, its spend (which
/// publishes the key, a placeholder signature beside it), and the payment of the three outputs.
pub fn transactions() -> [Transaction; 3] {
    let first = transaction(
        OutPoint { txid: Txid::from_byte_array([0x22; 32]), vout: 0 },
        Witness::new(),
        vec![(12_000, script(&payment(0), 4))],
    );
    let mut signature = vec![0x30, 0x44, 0x02, 0x20];
    signature.extend([0x01; 32]);
    signature.extend([0x02, 0x20]);
    signature.extend([0x02; 32]);
    signature.push(0x01);
    let spend = transaction(
        OutPoint { txid: first.compute_txid(), vout: 0 },
        Witness::from_slice(&[signature, payment_key(0, 4).to_vec()]),
        vec![(9_000, foreign())],
    );
    let paid = transaction(
        OutPoint { txid: Txid::from_byte_array([0x33; 32]), vout: 0 },
        Witness::new(),
        vec![(60_000, script(&ordinals(0), 0)), (45_000, script(&ordinals(1), 2)), (30_000, script(&payment(0), 4))],
    );
    [first, spend, paid]
}

/// The chain facts (`chain-facts/1`), complete, on the main network.
pub fn facts() -> String {
    let [first, spend, paid] = transactions();
    let entry = |tx: &Transaction, height: u64, prevout: ScriptBuf| {
        json!({ "txid": tx.compute_txid().to_string(), "height": height, "hex": serialize_hex(tx),
                "prevout_scripts": [prevout.to_hex_string()] })
    };
    let utxo = |vout: u32| {
        let out = &paid.output[vout as usize];
        json!({ "outpoint": format!("{}:{vout}", paid.compute_txid()), "script_pubkey": out.script_pubkey.to_hex_string(),
                "value_sats": out.value.to_sat(), "height": 900_000 })
    };
    serde_json::to_string_pretty(&json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": TIP, "hash": format!("{TIP:064x}") },
        "history": "complete",
        "bip360_active": false,
        "source": "synthetic facts of the Locker Vault case of the third audit's correction, in the shape bmk-facts writes",
        "utxos": [utxo(0), utxo(1), utxo(2)],
        "transactions": [
            entry(&first, 898_000, foreign()),
            entry(&spend, 899_000, script(&payment(0), 4)),
            entry(&paid, 900_000, foreign()),
        ],
    }))
    .expect("facts")
}

/// The plan of the case, as `bmk plan` writes it, then read as `bmk psbt` and `bmk finalize` read it.
pub fn plan() -> PlanFile {
    plan_at(FEE_RATE_SAT_KWU)
}

/// The same plan at another fee rate, in sat/kWU.
pub fn plan_at(fee_rate_sat_kwu: u64) -> PlanFile {
    let facts = facts();
    let descriptors = descriptors();
    let destination = destination();
    let report = run(&ScanRequest {
        network: "bitcoin".to_string(),
        descriptors: descriptors.clone(),
        gap_limit: 20,
        facts: facts.as_bytes().to_vec(),
        ..Default::default()
    })
    .unwrap_or_else(|f| panic!("scan: {f}"))
    .to_value();
    let plan = plan_keeping(
        &PlanRequest {
            network: "bitcoin",
            report: &report,
            facts: &facts,
            descriptors: &descriptors,
            destination: &destination,
            fee_rate: FeeRate::from_sat_per_kwu(fee_rate_sat_kwu),
            max_fee: MAX_FEE,
            per_cluster: false,
            include_small: false,
            labels: None,
            accept_partial_history: false,
            earlier_plans: &[],
        },
        false,
    )
    .unwrap_or_else(|f| panic!("plan: {f}"));
    read_plan(plan.value).unwrap_or_else(|f| panic!("plan read: {f}"))
}

/// The PSBT `bmk psbt` writes for `signer`, for the plan's one transaction.
pub fn written(plan: &PlanFile, signer: bmk_psbt::Signer) -> WrittenPsbt {
    let previous = previous_transactions_of_facts(&facts()).unwrap_or_else(|f| panic!("previous transactions: {f}"));
    let mut written = psbts(plan, Some(previous.as_str()), signer).unwrap_or_else(|f| panic!("psbt: {f}"));
    assert_eq!(written.len(), 1, "one transaction");
    written.remove(0)
}
