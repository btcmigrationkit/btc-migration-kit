//! Correction of audit 3, lot "secrets", n° 13: the keys the scriptPubKey of an unspent output of
//! the facts shows (P2PK, bare multisig, the output key of P2TR) are published by the transaction
//! that created it, at its height, whether or not that transaction is listed (BIP 362, "Published:
//! included in a confirmed transaction, in a scriptPubKey"). Five families.

mod common;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, ScriptBuf, Txid};
use bmk_core::facts_json::parse_facts;
use bmk_core::{classify, Classification, DerivedVia, Evidence, Level, TxRef};
use common::*;
use serde_json::{json, Value};

const TIP_HASH: &str = "000000000000000000000000000000000000000000000000000000000000beef";

fn txid_of(n: u8) -> Txid {
    Txid::from_byte_array([n; 32])
}

fn utxo(n: u8, script: &ScriptBuf, height: u32) -> Value {
    json!({ "outpoint": format!("{}:0", txid_of(n)), "script_pubkey": script.to_hex_string(), "value_sats": 10_000, "height": height })
}

fn facts(history: &str, utxos: &[Value], extra: Value) -> String {
    let mut doc = json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": 1000, "hash": TIP_HASH },
        "history": history,
        "bip360_active": false,
        "utxos": utxos,
    });
    for (k, v) in extra.as_object().expect("object") {
        doc[k] = v.clone();
    }
    doc.to_string()
}

fn classified(script: &ScriptBuf, text: &str) -> Classification {
    let parsed = parse_facts(text).unwrap_or_else(|e| panic!("facts: {e}"));
    classify(script, &parsed.index)
}

/// Where the evidence that raises `script` was published, when a published key raises it.
fn published_at(c: &Classification) -> Option<TxRef> {
    c.evidence.iter().find_map(|e| match e {
        Evidence::Derived { via: DerivedVia::PublishedKeyHash | DerivedVia::P2shP2wpkh, sighting } => sighting.at,
        _ => None,
    })
}

/// The structural outputs that show `key` (compressed, even y) and its x-coordinate.
fn showing(key: &[u8]) -> Vec<(&'static str, ScriptBuf)> {
    let mut x = [0u8; 32];
    x.copy_from_slice(&key[1..33]);
    vec![("P2PK", p2pk(key)), ("bare multisig", spk(multisig(1, &[key, &key02(G3_X)]))), ("P2TR", p2tr(&x))]
}

/// The hash-committed outputs of `key`.
fn hashed(key: &[u8]) -> Vec<(&'static str, ScriptBuf)> {
    vec![("P2PKH", p2pkh(key)), ("P2WPKH", p2wpkh(key)), ("P2SH-P2WPKH", p2sh(p2wpkh(key).as_bytes()))]
}

#[test]
fn passing_the_key_an_unspent_output_shows_raises_the_hash_outputs_of_that_key_at_its_height() {
    for x in [G_X, G2_X] {
        let key = key02(x);
        for (shown_name, shown) in showing(&key) {
            for (name, other) in hashed(&key) {
                let text = facts("complete", &[utxo(1, &shown, 500), utxo(2, &other, 600)], json!({}));
                let c = classified(&other, &text);
                assert_eq!(c.level, Level::ExposedAtRest, "{name} beside {shown_name}");
                assert_eq!(
                    published_at(&c),
                    Some(TxRef { txid: txid_of(1), height: 500 }),
                    "{name} beside {shown_name}"
                );
            }
        }
    }
    // An uncompressed key in a P2PK output (the genesis block's form): its P2PKH is raised too.
    let genesis = h(GENESIS_KEY);
    let text = facts("partial", &[utxo(3, &p2pk(&genesis), 0), utxo(4, &p2pkh(&genesis), 700)], json!({}));
    assert_eq!(classified(&p2pkh(&genesis), &text).level, Level::ExposedAtRest);
}

#[test]
fn breaking_a_shown_key_that_is_not_a_point_publishes_nothing_and_a_utxo_above_the_tip_is_still_refused() {
    // The first x-coordinate from 1 up that no point has.
    let off = (1u8..=255)
        .map(|n| {
            let mut k = vec![0x02];
            k.extend([0u8; 31]);
            k.push(n);
            k
        })
        .find(|k| PublicKey::from_slice(k).is_err())
        .expect("an x-coordinate off the curve");
    let shown = p2pk(&off);
    let other = p2wpkh(&off);
    let text = facts("complete", &[utxo(5, &shown, 500), utxo(6, &other, 600)], json!({}));
    assert_eq!(classified(&shown, &text).level, Level::Undetermined, "no valid key in it");
    assert_eq!(classified(&other, &text).level, Level::ExposedOnSpend, "nothing published");
    let text = facts("complete", &[utxo(7, &p2pk(&key02(G_X)), 1001)], json!({}));
    let e = parse_facts(&text).expect_err("above the tip");
    assert!(e.to_string().contains("utxos[0].height"), "{e}");
}

#[test]
fn neutral_listed_or_not_the_funding_transaction_gives_the_same_evidence_and_the_same_counts() {
    let key = key02(G2_X);
    let shown = p2pk(&key);
    let other = p2wpkh(&key);
    let prev = p2wpkh(&key02(G3_X));
    let funding = tx(
        vec![input_from(OutPoint { txid: txid_of(9), vout: 0 }, Vec::new(), vec![vec![0x30; 71], key02(G3_X)])],
        vec![output(shown.clone())],
    );
    let at = OutPoint { txid: funding.compute_txid(), vout: 0 };
    let unspent = json!({ "outpoint": at.to_string(), "script_pubkey": shown.to_hex_string(), "value_sats": 1000, "height": 400 });
    let rest = utxo(8, &other, 650);
    let listed = facts(
        "complete",
        &[unspent.clone(), rest.clone()],
        json!({ "transactions": [tx_entry(&funding, 400, &[Some(&prev)])] }),
    );
    let alone = facts("complete", &[unspent, rest], json!({}));
    let (a, b) = (classified(&other, &listed), classified(&other, &alone));
    assert_eq!(a, b, "the same classification, listed or not");
    assert_eq!(published_at(&a), Some(TxRef { txid: funding.compute_txid(), height: 400 }));
    // The document's own counts are its own: an unspent output adds no published key entry.
    for text in [&listed, &alone] {
        let parsed = parse_facts(text).expect("facts");
        assert_eq!((parsed.meta.counts.published_keys, parsed.meta.counts.ignored_keys), (0, 0));
    }
}

#[test]
fn inverse_the_earliest_publication_of_a_key_is_the_one_named_whichever_shows_it() {
    let key = key02(G_X);
    let shown = p2pk(&key);
    let other = p2wpkh(&key);
    for (published, expected) in [(100u32, 100u32), (900, 500)] {
        let extra = json!({ "published_keys": [{ "key": bitcoin::hex::DisplayHex::to_lower_hex_string(&key[..]), "txid": txid_of(20).to_string(), "height": published }] });
        let text = facts("complete", &[utxo(21, &shown, 500), utxo(22, &other, 950)], extra);
        let c = classified(&other, &text);
        assert_eq!(c.level, Level::ExposedAtRest);
        assert_eq!(published_at(&c).map(|t| t.height), Some(expected), "published at {published}, shown at 500");
    }
    // Without the unspent output that shows it, the key of another output is not raised.
    let text = facts("complete", &[utxo(23, &other, 950)], json!({}));
    assert_eq!(classified(&other, &text).level, Level::ExposedOnSpend);
}

#[test]
fn derived_the_classification_does_not_depend_on_the_order_the_unspent_outputs_are_listed_in() {
    for x in [G_X, G2_X, G3_X] {
        let key = key02(x);
        let shows = showing(&key);
        let hashes = hashed(&key);
        let mut utxos: Vec<Value> =
            shows.iter().enumerate().map(|(i, (_, s))| utxo(30 + i as u8, s, 300 + i as u32)).collect();
        utxos.extend(hashes.iter().enumerate().map(|(i, (_, s))| utxo(40 + i as u8, s, 800)));
        let forward = facts("partial", &utxos, json!({}));
        utxos.reverse();
        let backward = facts("partial", &utxos, json!({}));
        for (name, script) in hashes.iter().chain(shows.iter()) {
            let (a, b) = (classified(script, &forward), classified(script, &backward));
            assert_eq!(a, b, "{x}: {name}");
            assert_eq!(a.level, Level::ExposedAtRest, "{x}: {name}");
        }
        // The earliest output that shows the key names the publication.
        assert_eq!(published_at(&classified(&hashes[0].1, &forward)), Some(TxRef { txid: txid_of(30), height: 300 }));
    }
}
