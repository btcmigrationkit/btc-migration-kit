# bmk-scan

The BIP 362 exposure scan: derives the scripts of the inputs read by
[`bmk-inputs`](https://crates.io/crates/bmk-inputs), finds their unspent outputs in the chain facts,
classifies each one with [`bmk-core`](https://crates.io/crates/bmk-core), attaches the attributes
that never change a level, and builds the report (`exposure-report/1`, with the SHA-256 of its
canonical JSON) and its PDF. The same report, byte for byte, as the `bmk scan` command of
[btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit) writes for the same
inputs. No I/O, no network.

The examples of [`bmk-ops`](https://crates.io/crates/bmk-ops), `classify_wallet` and
`prepare_migration`, use this crate through the kit's operations; the [integration
guide](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/INTEGRATING.md) walks
through them.

What a release of this crate may change without breaking its users is set out, type by type, in [API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
