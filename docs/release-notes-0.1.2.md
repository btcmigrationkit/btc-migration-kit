# btc-migration-kit 0.1.2

The third release of btc-migration-kit. It answers three audits of 0.1.1 made on 2026-12-13: one of
completeness, which followed a person without a node migrating real coins; one of comprehension,
which followed an ordinary holder through the app, the site and the guide; and a second security
audit. Every finding they held by a test now passes. The full list is in
[CHANGELOG.md](../CHANGELOG.md).

These files are not signed yet: macOS and Windows warn the first time they are opened, and
[RELEASING.md](RELEASING.md) says what that looks like and how to check each file against
`SHA256SUMS`. From this release on, GitHub attests the provenance of every file.

## For a person who migrates

* **Six blockers lifted.** The completeness audit found six ways a migration stopped or went wrong,
  each now fixed and held by a test:
  * a wallet with more than about twenty addresses to move, or whose change chain went further than
    its receive chain, got no plan from a public server: every chain is now read as far as the plan
    needs, and the app sets the gap limit;
  * an extended public key pasted without its origin gave a transaction that a signer holding the
    seed could not sign: it is refused when the wallet is read, with what to give instead (the
    descriptor the wallet exports, or the key with its `[fingerprint/path]`);
  * a destination of another script type than its account's path sent the coins where the wallet
    does not look: it is refused, and the app proposes the type the coins are on;
  * the answer of the app's default signer was refused (see below);
  * a fee larger than the coins of the largest address gave no plan: the next addresses now pay what
    it cannot;
  * a large wallet got one transaction too heavy for a node to relay: transactions are cut to stay
    under the standard weight of 400,000 units.
* **The signers' answers.** Once its signatures are complete, a Coldcard (Q and Mk4) gives back the
  finalized transaction, not a PSBT, and so do Passport on microSD and Sparrow. The kit now reads
  that transaction, in hex or binary, as BBQr parts of type `T` or as `ur:bytes`, and holds it to
  the plan: it must be the plan's transaction once its signatures are set aside, and only its
  signatures, each verified, are kept. Keystone, Jade, SeedSigner and Krux give back a PSBT.
  [MIGRATING.md](MIGRATING.md) gives what each signer gives back, with its source.
* **The app, for a holder without a node.** A migration read through a public server now ends: the
  outputs the server cannot vouch for (Not known) read Optional and stay unless the person asks to
  move them, so the coins just moved are not offered again. A list of addresses is said at the
  first step to be checked, not moved, with what to give instead and where each wallet shows it.
  Every refusal says what to do, a busy server offers Try again, and the levels carry the site's
  names.
* **Fees.** The app proposes the rate from the server's own estimates (Slow, Normal, Fast) and
  warns of a rate far from them. A rate may be a decimal, down to 0.1 sat/vB, the lowest Bitcoin
  Core relays by default since its version 29.1, in the app and on the command line.
* **Raise the fee.** For a sent transaction that waits, the app makes the plan again at a higher
  rate: the same coins to the same new address, replacing the first (BIP 125). `bmk plan` names an
  output that a transaction waiting in the mempool already spends, so that a payment is not replaced
  by mistake.
* **6 confirmations.** The app calls a migration complete after 6 confirmations, as `bmk after`
  counts them, not after 1.
* **Inscriptions.** Outputs of 10,000 sats or less stay unless asked (the line was 1,000), and the
  fee is taken so that the first sat of each input stays in a new output; the plan names any input
  whose first sat would go to the fee.
* **nLockTime.** Every transaction's lock time is the height of the chain's tip, as Bitcoin Core,
  Sparrow and Electrum set it, instead of 0: a miner who mines the tip again cannot take the
  transaction with it, and the kit's transactions no longer stand out.
* **Linked addresses.** `bmk plan` and the app say when one transaction spends several addresses,
  which tells the chain they belong together, and how to keep groups apart.

## Security

The second security audit found sixteen defects in 0.1.1, none critical: five of medium severity
and eleven low. All are fixed in this release, each held by a test, among which:

* `bmk finalize` proves a legacy input's amount by its full previous transaction: a plan rewritten
  to understate it passed every check and gave the difference to the miners;
* the local API checks the cookie before it reads a body, compares it in constant time, and gives a
  connection 60 seconds for its whole request;
* an approver's key is wiped from memory once used;
* the UR decoder bounds each frame before it keeps anything, and assembles the message once;
* the release workflow gives its token only to the steps that run `gh`, and builds the window with
  no signing secret within reach, signing it in a later step that compiles nothing.

What the kit defends and what it does not is set out in [THREAT-MODEL.md](../THREAT-MODEL.md).

## For wallet makers: the library

`bmk-core`, `bmk-inputs` and `bmk-scan`, the crates [API-STABILITY.md](API-STABILITY.md) covers,
only add: `bmk_inputs::account`, `bmk_scan::derivation_reach` with `ScriptUse` and
`DerivationReach`, and a count of `mempool_spends` in `FactsCounts`. Code written for 0.1.1 builds
unchanged. The scan now reads a wallet with many used addresses further than before, by the rule
the sources of facts follow too.

The other crates make no promise yet; what to change in code that uses them:

* `bmk-plan`: `Options` has a new field, `tip_height` (a literal adds it); `KeptReason` has
  `Undetermined`; `Warning` is `#[non_exhaustive]` (a `match` needs a `_` arm) and implements
  `Display`, with `CutByWeight` and `FirstSatToFee`; `PlanError` has `FeeAboveOutputs` and
  `TooHeavy`; `SMALL_OUTPUT_SATS` is 10,000 and `MAX_STANDARD_WEIGHT` is new.
* `bmk-ops`: `PlanRequest::fee_rate` and `precheck_plan` take a `bitcoin::FeeRate`, read from a
  person's text by `migrate::fee_rate`; `plan_keeping` keeps the Not known outputs;
  `previous_transactions` and `previous_transactions_of_facts` take the previous transactions from
  the facts.
* `bmk-transport`: `read_answer` and `Answer` read a signer's answer, a PSBT or a transaction
  (`MAX_TX_BYTES`), and `UrDecoder::for_answers` and `BbqrDecoder::for_answers` read one from QR
  codes; `new` still reads a PSBT only. `TransportError` has new variants.
* `bmk-finalize`: `answer_from_transaction` turns a finalized transaction into an answer.
* `bmk-custody`: `key::ApproverKey` holds an approver's key and wipes it.
* The local API: `plan` takes `fee_rate` as a decimal and `keep_undetermined`; `psbt` takes `facts`.
* The facts format (`chain-facts/1`) has an optional member, `mempool_spends`, never evidence,
  which `bmk-facts esplora` writes only when a waiting transaction spends an output; the parser of
  0.1.1, which refuses unknown members, refuses such a file.

The crates and `@btcmigrationkit/wasm` go to crates.io and npm from this release's tag, as
[PUBLISHING.md](PUBLISHING.md) describes; [INTEGRATING.md](INTEGRATING.md) is the guide.

## Publication

* **Provenance.** GitHub attests every file of the release and `SHA256SUMS` (through Sigstore):
  `gh attestation verify <file> --repo btcmigrationkit/btc-migration-kit` checks a download.
* **Signing, ready and not active yet.** The release workflow signs the macOS and Windows files as
  soon as the signing settings exist; they do not yet, so these files are not signed.
  [CODE-SIGNING-POLICY.md](../CODE-SIGNING-POLICY.md) says who signs what, and how.

## What it never does

It never asks for, derives or prints a wallet's private key or recovery phrase, and never signs a
transaction. The command line never broadcasts; the app broadcasts a transaction only once the
person confirms it, through the server they chose. The scanner opens no network connection. It gives
no score and claims nothing beyond what the chain shows.

## Known limits

The files are not signed. The hardware signers have not been tried on the devices themselves: what
each gives back is read from its own code. The whole migration has been played end to end on
testnet4 (with 0.1.1, on 2026-12-13), not yet on the main chain. A server's facts prove a
destination fresh only as far as that server knows; a full node's complete history remains the
stronger proof.
