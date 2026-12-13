//! Audit of 2026-12-13: the classifier on cases beyond the 145 reference vectors and the vectors of
//! the BIP's text (odd witness programs, anchors, keys off the curve, P2MR, annexes, keys published
//! in another encoding), each through the facts document a scan reads. Five test classes.
//!
//! Every hash here comes from rust-bitcoin, not from the kit's own helpers.

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_core::classify::{DerivedVia, Evidence};
use bmk_core::extract::extract;
use bmk_core::facts_json::{parse_facts, ParsedFacts};
use bmk_core::{classify, Level};
use serde_json::{json, Value};

/// The generator G: its x-coordinate, and its uncompressed encoding (its y is even).
const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const G_UNCOMPRESSED: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
/// The x-coordinate of 2G.
const G2_X: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

fn h(s: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(s).expect("hex")
}

fn spk(bytes: Vec<u8>) -> ScriptBuf {
    ScriptBuf::from_bytes(bytes)
}

fn g_compressed() -> PublicKey {
    PublicKey::from_slice(&[&[0x02][..], &h(G_X)].concat()).expect("G")
}

/// A transaction spending made-up outpoints with the given scriptSigs and witnesses, paying `outputs`.
fn tx(inputs: Vec<(ScriptBuf, Vec<Vec<u8>>)>, outputs: Vec<ScriptBuf>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: inputs
            .into_iter()
            .enumerate()
            .map(|(n, (script_sig, witness))| TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([0x40 + n as u8; 32]), vout: 0 },
                script_sig,
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&witness),
            })
            .collect(),
        output: outputs.into_iter().map(|s| TxOut { value: Amount::from_sat(1_000), script_pubkey: s }).collect(),
    }
}

/// Facts at a tip of height 200: each script of `utxos` holds one output; `txs` are listed with the
/// scripts their inputs spend; `scripts` are per-script counts.
fn facts(
    history: &str,
    utxos: &[ScriptBuf],
    txs: &[(Transaction, Vec<ScriptBuf>)],
    scripts: Vec<Value>,
) -> ParsedFacts {
    let utxos: Vec<Value> = utxos
        .iter()
        .enumerate()
        .map(|(n, s)| {
            json!({ "outpoint": format!("{}:0", Txid::from_byte_array([0xa0 + n as u8; 32])), "script_pubkey": s.to_hex_string(), "value_sats": 10_000, "height": 100 })
        })
        .collect();
    let transactions: Vec<Value> = txs
        .iter()
        .map(|(t, prev)| {
            json!({
                "txid": t.compute_txid().to_string(),
                "height": 150,
                "hex": serialize_hex(t),
                "prevout_scripts": prev.iter().map(|p| p.to_hex_string()).collect::<Vec<_>>(),
            })
        })
        .collect();
    let v = json!({
        "format": "chain-facts/1",
        "network": "regtest",
        "tip": { "height": 200, "hash": "00".repeat(31) + "c8" },
        "history": history,
        "bip360_active": false,
        "utxos": utxos,
        "transactions": transactions,
        "scripts": scripts,
    });
    parse_facts(&v.to_string()).unwrap_or_else(|e| panic!("facts refused: {e}"))
}

fn level(s: &ScriptBuf, f: &ParsedFacts) -> Level {
    classify(s, &f.index).level
}

/// A one-leaf tapscript `<x> OP_CHECKSIG` and the P2MR output whose root is its leaf hash.
fn leaf_and_p2mr(x: &str) -> (ScriptBuf, ScriptBuf) {
    let leaf = spk([&[0x20][..], &h(x), &[0xac]].concat());
    let root = TapLeafHash::from_script(&leaf, LeafVersion::TapScript).to_byte_array();
    (leaf, spk([&[0x52, 0x20][..], &root].concat()))
}

#[test]
fn passing_a_p2mr_output_is_exposed_at_rest_once_a_spend_of_its_root_reveals_its_leaf() {
    let (leaf, p2mr) = leaf_and_p2mr(G_X);
    // BIP 360: the control block is one byte (leaf version 0xc0, lowest bit set) and no path.
    let spend = tx(vec![(ScriptBuf::new(), vec![vec![0x01; 64], leaf.to_bytes(), vec![0xc1]])], vec![spk(h("51"))]);
    let f = facts("partial", std::slice::from_ref(&p2mr), &[(spend.clone(), vec![p2mr.clone()])], vec![]);
    let c = classify(&p2mr, &f.index);
    assert_eq!(c.level, Level::ExposedAtRest);
    assert!(
        c.evidence.iter().any(|e| matches!(e, Evidence::Derived { via: DerivedVia::RevealedLeafPath, .. })),
        "{:?}",
        c.evidence
    );
    assert!(c.p2mr_pre_activation, "BIP 360 is not active in these facts");
}

#[test]
fn breaking_odd_witness_programs_anchors_and_op_return_are_undetermined_even_with_complete_history() {
    let odd = [
        spk([&[0x00, 0x15][..], &[0x11; 21]].concat()),   // version 0, 21 bytes
        spk([&[0x51, 0x21][..], &[0x02; 33]].concat()),   // version 1, 33 bytes
        spk(h("51024e73")),                               // pay-to-anchor (version 1, 2 bytes)
        spk([&[0x60, 0x20][..], &[0x33; 32]].concat()),   // version 16, 32 bytes
        spk([&[0x6a, 0x21, 0x02][..], &h(G_X)].concat()), // OP_RETURN pushing a valid key
        spk(h("4c05aabb")),                               // a push cut short
        spk([&[0x00, 0x14][..], &[0x22; 20], &[0x00]].concat()), // a 20-byte program with a byte after it
    ];
    let f = facts("complete", &odd, &[], vec![]);
    for s in &odd {
        let c = classify(s, &f.index);
        assert_eq!(c.level, Level::Undetermined, "{}", s.to_hex_string());
        assert_eq!(c.evidence, vec![Evidence::UnrecognizedScript], "{}", s.to_hex_string());
    }
}

#[test]
fn breaking_a_key_off_the_curve_or_of_the_wrong_parity_is_undetermined_never_lower() {
    let mut hybrid_odd = h(G_UNCOMPRESSED);
    hybrid_odd[0] = 0x07; // G's y is even: 07 is the wrong parity
    let scripts = [
        spk([&[0x51, 0x20][..], &[0xff; 32]].concat()), // P2TR, x above the field size
        spk([&[0x41][..], &hybrid_odd, &[0xac]].concat()), // P2PK, hybrid of the wrong parity
        spk([&[0x51, 0x21, 0x02][..], &[0xff; 32], &[0x51, 0xae]].concat()), // 1-of-1 bare multisig, x above the field
    ];
    let f = facts("complete", &scripts, &[], vec![]);
    for s in &scripts {
        let c = classify(s, &f.index);
        assert_eq!(c.level, Level::Undetermined, "{}", s.to_hex_string());
        assert_eq!(c.evidence, vec![Evidence::NoValidPublicKey], "{}", s.to_hex_string());
    }
}

#[test]
fn neutral_an_annex_does_not_hide_the_leaf_or_the_internal_key_of_a_script_path_spend() {
    let (leaf, _) = leaf_and_p2mr(G2_X);
    let p2tr = spk([&[0x51, 0x20][..], &h(G2_X)].concat());
    let control = [&[0xc0][..], &h(G_X)].concat();
    let plain = tx(vec![(ScriptBuf::new(), vec![vec![0x01; 64], leaf.to_bytes(), control.clone()])], vec![]);
    let annexed =
        tx(vec![(ScriptBuf::new(), vec![vec![0x01; 64], leaf.to_bytes(), control, vec![0x50, 0x07, 0x07]])], vec![]);
    let a = extract(&plain, &[Some(&p2tr)]).expect("extract");
    let b = extract(&annexed, &[Some(&p2tr)]).expect("extract");
    assert_eq!(a, b);
    assert_eq!(a.revealed_leaves.len(), 1);
    assert_eq!(a.revealed_leaves[0].script(), leaf.as_bytes());
    let g = <[u8; 32]>::from_hex(G_X).expect("x");
    assert!(a.direct_keys.contains(&g), "the control block's internal key is published");
}

#[test]
fn inverse_a_key_path_spend_with_an_annex_and_a_p2mr_control_block_with_its_low_bit_clear_reveal_no_leaf() {
    let p2tr = spk([&[0x51, 0x20][..], &h(G2_X)].concat());
    let key_path = tx(vec![(ScriptBuf::new(), vec![vec![0x01; 64], vec![0x50, 0x01, 0x02]])], vec![]);
    let e = extract(&key_path, &[Some(&p2tr)]).expect("extract");
    assert!(e.revealed_leaves.is_empty() && e.direct_keys.is_empty(), "{e:?}");

    let (leaf, p2mr) = leaf_and_p2mr(G_X);
    let even = tx(vec![(ScriptBuf::new(), vec![vec![0x01; 64], leaf.to_bytes(), vec![0xc0]])], vec![spk(h("51"))]);
    assert!(extract(&even, &[Some(&p2mr)]).expect("extract").revealed_leaves.is_empty());
    // And the P2MR output stays without evidence: partial history, so UNDETERMINED.
    let f = facts("partial", std::slice::from_ref(&p2mr), &[(even, vec![p2mr.clone()])], vec![]);
    assert_eq!(level(&p2mr, &f), Level::Undetermined);

    // The push opcode of a P2PK key does not matter (the reference implementation's convention).
    let pushdata1 = spk([&[0x4c, 0x21, 0x02][..], &h(G_X), &[0xac]].concat());
    assert_eq!(
        level(&pushdata1, &facts("partial", std::slice::from_ref(&pushdata1), &[], vec![])),
        Level::ExposedAtRest
    );
}

#[test]
fn inverse_without_evidence_partial_history_never_gives_exposed_on_spend_and_complete_history_does() {
    let g = g_compressed();
    let wpkh = g.wpubkey_hash().expect("compressed");
    let witness_script = spk(h("51"));
    let (_, p2mr) = leaf_and_p2mr(G2_X);
    let hash_committed = [
        ScriptBuf::new_p2pkh(&g.pubkey_hash()),
        ScriptBuf::new_p2wpkh(&wpkh),
        ScriptBuf::new_p2sh(&ScriptBuf::new_p2wpkh(&wpkh).script_hash()),
        ScriptBuf::new_p2wsh(&witness_script.wscript_hash()),
        p2mr,
    ];
    let partial = facts("partial", &hash_committed, &[], vec![]);
    let complete = facts("complete", &hash_committed, &[], vec![]);
    for s in &hash_committed {
        assert_eq!(level(s, &partial), Level::Undetermined, "{}", s.to_hex_string());
        assert_eq!(level(s, &complete), Level::ExposedOnSpend, "{}", s.to_hex_string());
    }
}

#[test]
fn derived_a_key_published_uncompressed_exposes_every_hash_of_its_compressed_form() {
    // BIP 362, "Terminology": a key counts in any of its encodings; the derived condition matches the
    // six SEC encodings of the two points with its x-coordinate.
    let uncompressed = PublicKey::from_slice(&h(G_UNCOMPRESSED)).expect("G");
    assert!(!uncompressed.compressed);
    let spent = ScriptBuf::new_p2pkh(&uncompressed.pubkey_hash());
    let publish =
        tx(vec![(spk([&[0x47][..], &[0x30; 71], &[0x41], &h(G_UNCOMPRESSED)].concat()), vec![])], vec![spk(h("51"))]);
    let g = g_compressed();
    let wpkh = g.wpubkey_hash().expect("compressed");
    let exposed = [
        ScriptBuf::new_p2pkh(&g.pubkey_hash()),
        ScriptBuf::new_p2wpkh(&wpkh),
        ScriptBuf::new_p2sh(&ScriptBuf::new_p2wpkh(&wpkh).script_hash()),
    ];
    let f = facts("partial", &exposed, &[(publish, vec![spent])], vec![]);
    for s in &exposed {
        let c = classify(s, &f.index);
        assert_eq!(c.level, Level::ExposedAtRest, "{}", s.to_hex_string());
        assert!(c.evidence.iter().any(|e| matches!(e, Evidence::Derived { .. })), "{:?}", c.evidence);
    }
}

#[test]
fn derived_a_spend_count_suffices_for_four_hash_committed_types_and_never_for_p2mr() {
    // BIP 362, "Classification Under Partial History": a positive count of confirmed spends of the
    // same scriptPubKey establishes EXPOSED_AT_REST for P2PKH, P2WPKH, P2SH and P2WSH, not for P2MR.
    let g = g_compressed();
    let wpkh = g.wpubkey_hash().expect("compressed");
    let (_, p2mr) = leaf_and_p2mr(G2_X);
    let four = [
        ScriptBuf::new_p2pkh(&g.pubkey_hash()),
        ScriptBuf::new_p2wpkh(&wpkh),
        ScriptBuf::new_p2sh(&ScriptBuf::new_p2wpkh(&wpkh).script_hash()),
        ScriptBuf::new_p2wsh(&spk(h("51")).wscript_hash()),
    ];
    let all: Vec<ScriptBuf> = four.iter().cloned().chain([p2mr.clone()]).collect();
    let counts: Vec<Value> =
        all.iter().map(|s| json!({ "script_pubkey": s.to_hex_string(), "tx_count": 2, "spend_count": 1 })).collect();
    let f = facts("complete", &all, &[], counts);
    for s in &four {
        let c = classify(s, &f.index);
        assert_eq!(c.level, Level::ExposedAtRest, "{}", s.to_hex_string());
        assert!(matches!(c.evidence[0], Evidence::OwnSpendCount { count: 1, .. }), "{:?}", c.evidence);
    }
    assert_eq!(level(&p2mr, &f), Level::ExposedOnSpend, "a spend count never suffices for P2MR");
}
