//! The third audit's correction (0.1.3), "serveur" finding 5 and "fonds" finding 7: the lock time of a plan's
//! transactions is the height of the facts' tip, and on the main network a tip no chain can have
//! reached by this computer's clock (twice the blocks of ten minutes since the genesis block) is
//! refused before any plan, so no transaction is signed locked for years. The test networks are left
//! as they were: the kit's sources check their tips against the server's own chain.

use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, FeeRate, Network, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use bmk_core::facts_json::network_name;
use bmk_ops::migrate::{plan_keeping, PlanRequest, PlanResult};
use bmk_ops::scan::{run, ScanRequest};
use bmk_ops::{Failure, EXIT_FACTS};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::json;

fn key(network: Network, seed: u8) -> Xpub {
    let kind = if network == Network::Bitcoin { NetworkKind::Main } else { NetworkKind::Test };
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(kind, &[seed; 32]).expect("master"))
}

fn script(descriptor: &str) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(0)
        .expect("index")
        .script_pubkey()
}

/// A plan of a wallet whose first address holds 82,000 sats since block 100, from complete facts
/// whose tip is block `tip`.
fn plan_at_tip(network: Network, tip: u64) -> Result<PlanResult, Failure> {
    let (source, destination) = (format!("tr({}/0/*)", key(network, 56)), format!("wpkh({}/0/*)", key(network, 57)));
    let paid = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 },
            ..Default::default()
        }],
        output: vec![TxOut { value: Amount::from_sat(82_000), script_pubkey: script(&source) }],
    };
    let facts = serde_json::to_string_pretty(&json!({
        "format": "chain-facts/1",
        "network": network_name(network),
        "tip": { "height": tip, "hash": format!("{tip:064x}") },
        "history": "complete",
        "bip360_active": false,
        "source": "synthetic facts of the correction of the third audit, in the shape bmk-facts writes",
        "utxos": [{ "outpoint": format!("{}:0", paid.compute_txid()), "script_pubkey": script(&source).to_hex_string(),
                    "value_sats": 82_000, "height": 100 }],
        "transactions": [{ "txid": paid.compute_txid().to_string(), "height": 100, "hex": serialize_hex(&paid),
                           "prevout_scripts": [script(&format!("wpkh({}/0/*)", key(network, 99))).to_hex_string()] }],
    }))
    .expect("facts");
    let descriptors = vec![source, destination.clone()];
    let report = run(&ScanRequest {
        network: network_name(network).to_string(),
        descriptors: descriptors.clone(),
        gap_limit: 20,
        facts: facts.as_bytes().to_vec(),
        ..Default::default()
    })
    .unwrap_or_else(|f| panic!("scan: {f}"))
    .to_value();
    plan_keeping(
        &PlanRequest {
            network: network_name(network),
            report: &report,
            facts: &facts,
            descriptors: &descriptors,
            destination: &destination,
            fee_rate: FeeRate::from_sat_per_kwu(250),
            max_fee: 20_000,
            per_cluster: false,
            include_small: false,
            labels: None,
            accept_partial_history: false,
            earlier_plans: &[],
        },
        false,
    )
}

fn lock_time(p: &PlanResult) -> u32 {
    let tx: Transaction =
        deserialize_hex(p.value["transactions"][0]["unsigned_tx"].as_str().expect("hex")).expect("transaction");
    let context = p.value["context"]["lock_time"].as_u64().expect("lock time");
    assert_eq!(u64::from(tx.lock_time.to_consensus_u32()), context, "the plan's context and its transaction agree");
    tx.lock_time.to_consensus_u32()
}

/// The highest tip the rule takes now: twice the blocks of ten minutes since the genesis block.
fn reach_now() -> u64 {
    let genesis = u64::from(bitcoin::constants::genesis_block(Network::Bitcoin).header.time);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
    (now - genesis) / 600 * 2
}

#[test]
fn passing_a_main_network_tip_the_clock_allows_becomes_the_lock_time() {
    let p = plan_at_tip(Network::Bitcoin, 980_050).expect("a plan");
    assert_eq!(lock_time(&p), 980_050);
}

#[test]
fn breaking_a_main_network_tip_beyond_the_clock_is_refused_before_any_plan() {
    for tip in [400_000_000, 2_000_000, reach_now() + 1_000] {
        let f = plan_at_tip(Network::Bitcoin, tip).err().unwrap_or_else(|| panic!("a plan locked until block {tip}"));
        assert_eq!(f.code, EXIT_FACTS, "{tip}");
        assert!(
            f.message.contains(&format!("their tip, block {tip}, is beyond what the main network can have reached")),
            "{tip}: {}",
            f.message
        );
    }
}

#[test]
fn inverse_just_under_the_bound_the_clock_gives_the_tip_is_taken() {
    let tip = reach_now() - 100;
    let p = plan_at_tip(Network::Bitcoin, tip).unwrap_or_else(|f| panic!("{tip}: {f}"));
    assert_eq!(u64::from(lock_time(&p)), tip);
}

#[test]
fn neutral_a_test_network_s_tip_is_left_as_it_was() {
    for network in [Network::Regtest, Network::Testnet4, Network::Signet, Network::Testnet] {
        let p = plan_at_tip(network, 2_000_000).unwrap_or_else(|f| panic!("{network}: {f}"));
        assert_eq!(lock_time(&p), 2_000_000, "{network}");
    }
}

#[test]
fn derived_the_refusal_names_the_bound_and_a_tip_that_is_not_a_height_still_locks_nothing() {
    let f = plan_at_tip(Network::Bitcoin, 400_000_000).err().expect("refused");
    let reach = reach_now();
    assert!(
        f.message.contains(&format!("(block {reach} at most)"))
            || f.message.contains(&format!("(block {} at most)", reach - 2))
    );
    assert!(f.message.contains("this computer's clock"), "{}", f.message);
    // 500,000,000 and above is a time, not a height: the lock time stays 0, as before.
    let p = plan_at_tip(Network::Bitcoin, 600_000_000).expect("a plan");
    assert_eq!(lock_time(&p), 0);
}
