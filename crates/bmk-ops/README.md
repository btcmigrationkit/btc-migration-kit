# bmk-ops

The operations of [btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit) on
values in memory, the simplest way into the kit from Rust: the scan, the plan, the PSBTs for a
signer, a signer's answer read in any of its forms, the finalization, the check after the migration,
and the custodian's check. They are the functions the `bmk` command and the local API call, so all
three give the same results. Every input is a text or a value, every output a value; a refusal
carries the exit code `bmk` gives it and a message that names no path and repeats no input. No I/O.

## Classify a wallet's outputs

<!-- snippet: crates/bmk-ops/examples/classify_wallet.rs -->
```rust
let request = ScanRequest {
    network: "regtest".to_string(),
    // The wallet's public descriptors. A wallet about to migrate adds the descriptor it will
    // receive on, so that the same scan proves its first addresses unused.
    descriptors: vec![wallet_descriptor, destination_descriptor],
    gap_limit: 20,
    // The facts document's exact bytes: the report records their SHA-256.
    facts: facts_document.into_bytes(),
    ..ScanRequest::default()
};
let report = bmk_ops::scan::run(&request)?;
for output in &report.outputs {
    println!(
        "{}  {:>9} sats  {:<16}  {}",
        output.outpoint,
        output.value_sats,
        output.level.as_str(),
        output.action.as_str()
    );
}
```

## Prepare a migration

<!-- snippet: crates/bmk-ops/examples/prepare_migration.rs -->
```rust
// The plan: the outputs whose key is on the chain move to the first index of the destination
// that the facts show unused; the outputs that only need care when spent stay.
let planned = plan(&PlanRequest {
    network: "regtest",
    report: &report,
    // The facts' exact text: its SHA-256 must be the one the report records.
    facts: facts_document,
    descriptors: &wallet,
    destination: &destination,
    fee_rate: fee_rate("2")?, // sat/vB, as a person writes it (0.5 too)
    max_fee: 10_000,          // sats, per transaction
    per_cluster: false,
    include_small: false,
    labels: None,
    // A complete history here; facts read from a server need the person's acceptance.
    accept_partial_history: false,
    earlier_plans: &[],
})?;
```

Then the PSBTs for the wallet's signer (`psbts`), its answer verified and the transaction held to
the plan (`answer`, `finalize`), and the check once it is confirmed (`after`). The two examples run
as they stand, on the data of one of the kit's migration vectors:
`cargo run -p bmk-ops --example classify_wallet` and `--example prepare_migration` in a checkout of
the repository. The [integration
guide](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/INTEGRATING.md) walks
through them.

This crate makes no promise of stability yet: a `0.y` release may change its interface ([API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md)).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
