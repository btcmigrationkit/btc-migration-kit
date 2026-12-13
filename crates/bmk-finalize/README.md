# bmk-finalize

From a signer's answer to a transaction that can be broadcast, for
[btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit). Nothing of the answer is
trusted but its signatures, and each one only once verified: by a key of the input's descriptor, of
sighash type `ALL`, against a sighash recomputed from the plan (BIP 143 for segwit version 0, the
legacy algorithm otherwise, BIP 341 and 342 for Taproot). The finalized transaction is then held to
the plan before anything is broadcast: its inputs, sequences, outputs, version and lock time, its
txid when every input is segwit, and its fee under the cap. Any difference blocks. No I/O.

An answer may be a PSBT, signed, finalized or not, or the transaction a signer finalized once its
signatures were complete (a Coldcard gives it back that way): `answer_from_transaction` makes it an
answer like the others, and only its verified signatures are kept.

The examples of [`bmk-ops`](https://crates.io/crates/bmk-ops), `classify_wallet` and
`prepare_migration`, use this crate through the kit's operations; the [integration
guide](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/INTEGRATING.md) walks
through them.

This crate makes no promise of stability yet: a `0.y` release may change its interface ([API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md)).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
