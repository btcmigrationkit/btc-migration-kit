# btc-migration-kit 0.2.0

The seventh release of BTC Migration Kit. It fixes the 135 findings of the audit of 2026-12-16: seven
reports, one for each part of the kit (its core, its sources of facts, the plan, the PSBTs, the
custodian mode and the local API, the outer surfaces, the check after the broadcast), and a
cross-check with pq-exposure. One finding was High, seven Medium, 54 Low and 73 Informational; each
is fixed with the test that shows it. Some public items of the library crates change, so the version
is 0.2.0: the section for wallet makers says what to change. The full list is in
[CHANGELOG.md](../CHANGELOG.md).

The files carry no developer certificate yet: macOS and Windows warn the first time they are opened,
and [RELEASING.md](RELEASING.md) says what that looks like. GitHub attests the provenance of every
file, which `gh attestation verify <file> --repo btcmigrationkit/btc-migration-kit` checks, and the
maintainer's two signatures of `SHA256SUMS`, made once the release is out, are checked with the keys
of [keys/](../keys/README.md).

## Security

* **`bmk finalize` checks the signatures the kit's own PSBT carries** (High). The PSBT given with
  `--psbt`, or as the local API's `psbt`, was taken as it was, and only the answers' signatures were
  checked: a signer's answer given there by mistake, signed `SIGHASH_NONE`, gave a transaction whose
  outputs anyone could change. Every signature now passes the same checks wherever it comes from,
  and the kit's PSBT is made again from the plan. The fault needed a signer's answer, signed with
  another sighash than `ALL`, given in place of the kit's PSBT.
* **The planner refuses what would give a wrong plan** (Medium): output values whose sum overflows or
  passes the 21 million bitcoin, the same output given twice, and a destination that derives a
  script the plan spends or keeps.
* **A server can no longer stop a reading by a panic** (Medium): the amounts of a waiting
  transaction are summed with a check, and an Esplora chunk size at the end of the address space is
  refused.
* **The check after is tied to the wallet and the network of the plan** (Medium): a report after
  that does not scan every input the report before scanned, or of another network, is refused. A
  report of the new wallet alone made "a spent output is gone" hold for nothing, and hid a deposit
  on a migrated address.

## What changes for a person

* **The check after says more, and exits 8 on an alert**: a payment to a migrated script, or planned
  inputs spent by a transaction no version of the plan made. Exit 7 now means "not complete yet, run
  it again later". Each line names its transaction, and `--json` writes the local API's object.
* **A migration checked after you spent the new coins is complete**, not an alert: the window, and
  `bmk after --facts-after`, find the migration's transaction confirmed in the chain read again and
  count its outputs as arrived at its block, even once they were spent since.
* **A plan warns of a fee above half of what a transaction moves**, and of a small output kept on
  an address the transaction spends from; the window says both.
* **The fee is the rate times the virtual size rounded up**, never under the rate the plan states: a
  transaction whose weight is no multiple of four pays a sat or so more. The plans recorded on the
  main network are unchanged.
* **`bmk-facts esplora` reads a script of more than 100,000 transactions** at the tip, from the
  server's counts of it, and says that its history was not read. A script given as `raw()` or
  `addr()` has the other forms of its key asked too, so a key published through a sibling script is
  found.
* **The window saves each file whole or not at all**, as `bmk` writes them, and the address-check
  pages say the module failed after a trap instead of calling an address invalid.

## For wallet makers: the library

Code written for 0.1.5 needs these changes, each listed in the [CHANGELOG](../CHANGELOG.md):

* `bmk-core`: `keys::key_x` and `EvidenceIndex::publish_key` take `KeyForms::{Sec, SecOrXOnly}`
  where they took a boolean; `Disclosure::PublishedKey { x, .. }` is `{ x_coordinate, .. }`.
* `bmk-scan`: `derivation_reach` returns `ReachError<E>`, and refuses a callback that answers another
  number of scripts than asked, where it panicked.
* `bmk-psbt`: `write`, `convert` and `for_signer` take `Degradation::{Refuse, Allow}` where they took
  a boolean.
* `bmk-plan`: the check after carries its kind, transaction and outpoint, and holds the versions of
  a plan itself (`verify_versions`, `check_reports`); new plan warnings `FeeLargeShare` and
  `ShowsKeyOfKept`.
* `bmk-ops`: `PlanFile` carries its network, typed; `read_earlier` takes a `bitcoin::Network`.
* `bmk-inputs`: `files::write_whole` and the account path functions are public.

The report's JSON (`exposure-report/1`) and the facts (`chain-facts/1`) keep their format names. The
local API adds members to `after` and parameters to `after` and
`custody_export` (schema/bmk-api-1.json, [the local API](API.md)). The migration vectors are made
again: other fees, so other PSBTs, answers and transaction ids.

## Known limits

* **A reading paced for a public server is slow**: one request a second. A wallet with a long
  history is read faster from your own server.
* **The hardware signers** are those of 0.1.4: run on the main network from their makers' source
  without the device, none has been tried on the device itself, and the NGRAVE ZERO not at all.
* **Signatures.** No file carries a developer certificate: macOS and Windows warn at the first
  launch ([RELEASING.md](RELEASING.md)).
