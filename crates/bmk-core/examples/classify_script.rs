//! A wallet that keeps its own view of the chain feeds the classifier directly: an
//! `EvidenceIndex` filled with what the wallet has seen, then `classify` for each of its output
//! scripts. A wallet without such a view reads a `chain-facts/1` document with
//! `bmk_core::facts_json::parse_facts`, which gives the same index.
//!
//! ```text
//! cargo run -p bmk-core --example classify_script
//! ```

use bitcoin::hashes::Hash as _;
use bitcoin::hex::FromHex as _;
use bitcoin::{BlockHash, CompressedPublicKey, Network, ScriptBuf, Txid};
use bmk_core::keys::KeyForms;
use bmk_core::{classify, ChainTip, EvidenceIndex, History, Level, TxRef};

/// Two public keys of the wallet: the generator point of secp256k1 and its double, test values
/// whose private keys everyone knows. Never send coins to them.
const SPENT_FROM: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const NEVER_SPENT_FROM: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let spent_from = CompressedPublicKey::from_slice(&Vec::<u8>::from_hex(SPENT_FROM)?)?;
    let never_spent_from = CompressedPublicKey::from_slice(&Vec::<u8>::from_hex(NEVER_SPENT_FROM)?)?;

    // The chain as the wallet has seen it, up to its tip, every confirmed transaction examined.
    let tip = ChainTip { height: 300, hash: BlockHash::all_zeros() };
    let mut index = EvidenceIndex::new(Network::Regtest, tip, History::Complete, false);
    // A spend signed by the first key put that key on the chain, at height 100.
    let spend = TxRef { txid: Txid::all_zeros(), height: 100 };
    assert!(index.publish_key(&spent_from.to_bytes(), KeyForms::Sec, Some(spend)));

    let p2wpkh_spent_from = ScriptBuf::new_p2wpkh(&spent_from.wpubkey_hash());
    let p2wpkh_never_spent_from = ScriptBuf::new_p2wpkh(&never_spent_from.wpubkey_hash());
    // A Taproot output shows its key in its own script: no spend is needed to expose it.
    let mut p2tr = vec![0x51, 0x20];
    p2tr.extend_from_slice(&never_spent_from.to_bytes()[1..]);
    let p2tr = ScriptBuf::from_bytes(p2tr);

    for (what, script, expected) in [
        ("P2WPKH, key spent from", &p2wpkh_spent_from, Level::ExposedAtRest),
        ("P2WPKH, key never spent from", &p2wpkh_never_spent_from, Level::ExposedOnSpend),
        ("P2TR", &p2tr, Level::ExposedAtRest),
    ] {
        let classification = classify(script, &index);
        println!(
            "{what}: {} ({}), {} piece(s) of evidence",
            classification.level.as_str(),
            classification.action().as_str(),
            classification.evidence.len()
        );
        assert_eq!(classification.level, expected, "{what}");
    }
    Ok(())
}
