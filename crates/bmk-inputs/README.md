# bmk-inputs

What an exposure scan reads, as text the caller has already read: output descriptors (BIP 380 to
386, multipath included), extended public keys (BIP 32 and the SLIP-132 forms), address lists,
Bitcoin Core `listdescriptors` exports, the Coldcard generic export and multisig setup file, an
account exported as the parts of a `ur:crypto-account` code (BCR-2020-015, as Locker Vault shows it
to a watch-only wallet) or of NGRAVE's `ur:detailed-account` and `ur:portfolio` codes (NBCR-2023-002,
as an NGRAVE ZERO shows its accounts), and two kinds of disclosure off the chain that a person declares (an
extended public key given to a third party, a published BIP 137 signed message).

Nothing here accepts a secret: an input that carries private key material, or what looks like a
recovery phrase where public data is expected, is refused before it is parsed. Error messages are
fixed texts that name the input and at most a position in it, never the input itself. No network,
and no I/O but one module, `files`: the writer of a whole file that the kit's programs share. Part of [btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit).

The examples of [`bmk-ops`](https://crates.io/crates/bmk-ops), `classify_wallet` and
`prepare_migration`, use this crate through the kit's operations; the [integration
guide](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/INTEGRATING.md) walks
through them.

What a release of this crate may change without breaking its users is set out, type by type, in [API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
