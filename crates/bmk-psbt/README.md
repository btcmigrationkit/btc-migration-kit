# bmk-psbt

PSBT versions for [btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit): reads
versions 0 (BIP 174) and 2 (BIP 370), writes version 0 by default since part of the signers in
service read only that one, converts for the signer in use, and keeps the fields it does not know. A
conversion to version 0 says what it loses, and is refused unless the caller allows the loss. The
crate also holds what each signer the kit prepares PSBTs for reads (PSBT version, QR format), with
where each fact comes from. No I/O.

The examples of [`bmk-ops`](https://crates.io/crates/bmk-ops), `classify_wallet` and
`prepare_migration`, use this crate through the kit's operations; the [integration
guide](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/INTEGRATING.md) walks
through them.

This crate makes no promise of stability yet: a `0.y` release may change its interface ([API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md)).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
