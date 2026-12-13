# bmk-plan

The migration planner of [btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit):
from the classified unspent outputs of a wallet, which outputs move and in what order
(`EXPOSED_AT_REST` first, then `UNDETERMINED`; every output of a script in the same transaction), to
which fresh hash-committed destinations (a `tr()` destination is refused, since a Taproot output
shows its key as soon as it is paid), at what fee (an upper bound of the signed weight, under a
cap, paid by the largest outputs, which come last so that the first sat of each input stays in a
new output), in how many transactions (each within the 400,000 weight units a node relays), with
what lock time (the height of the chain's tip, as wallets set it), and what each transaction links
(BIP 329 labels, with one transaction per cluster on request).
Also the check after the migration (`bmk_plan::after`), from the reports before and after it. It
sees public data only and signs nothing. No I/O.

The examples of [`bmk-ops`](https://crates.io/crates/bmk-ops), `classify_wallet` and
`prepare_migration`, use this crate through the kit's operations; the [integration
guide](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/INTEGRATING.md) walks
through them.

This crate makes no promise of stability yet: a `0.y` release may change its interface ([API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md)).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
