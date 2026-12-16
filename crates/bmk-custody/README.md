# bmk-custody

The custodian mode of [btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit): a
policy (`custody-policy/1`: limits per transaction and per batch, fee caps, the hours a plan may
run, the destinations allowed, the approvers and their quorums) that counts only once a quorum of
its own approvers has signed it; BIP 340 approvals of a policy or a plan, with domain separation;
each plan held to the policy check by check, before its PSBTs and before its broadcast; an audit log
of JSON lines whose alteration is detectable (not unalterable: whoever holds the file can rewrite it
whole, and only the checkpoints signed by others show it); and exports of a batch as JSON and CSV.

The library opens no file: it reads an audit log only through a reader its caller opened, up to the
limit every program of the kit holds a log to, and performs no other I/O. The crate also builds the
`bmk-custody` command, which signs approvals with an approver's key, never a wallet's. The
[custodian's guide](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/CUSTODY.md)
shows the whole procedure.

This crate makes no promise of stability yet: a `0.y` release may change its interface ([API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md)).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
