# bmk-core

Output public key exposure classification, as specified by BIP 362 version 0.8.1 ("Output Public Key
Exposure Classification"). Every unspent output gets one of four levels:

* `EXPOSED_AT_REST`: a public key the output depends on is on the chain;
* `EXPOSED_ON_SPEND`: the output commits only to a hash, and the chain was checked up to its tip
  without finding the key;
* `NOT_EXPOSED`: reserved for output types whose every spending path needs a signature scheme other
  than ECDSA or Schnorr over secp256k1; no output type known today qualifies, so this crate never
  assigns it;
* `UNDETERMINED`: the data do not establish another level.

A level describes only what the chain shows. The crate holds the rules, the extraction of the
evidence from transactions, the `ChainFacts` trait with an in-memory index (`EvidenceIndex`), the
parser of the `chain-facts/1` document, and the runners of the BIP 362 vectors. It performs no I/O,
opens no connection and has no unsafe code. It is the core of
[btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit).

## Example

A wallet that keeps its own view of the chain fills an index with what it has seen, then classifies
each of its scripts:

<!-- snippet: crates/bmk-core/examples/classify_script.rs -->
```rust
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
```

The whole example: `cargo run -p bmk-core --example classify_script` in a checkout of the
repository. A wallet without its own view reads a facts document instead
(`bmk_core::facts_json::parse_facts`); the [integration
guide](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/INTEGRATING.md) shows
both.

What a release of this crate may change without breaking its users is set out, type by type, in [API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
