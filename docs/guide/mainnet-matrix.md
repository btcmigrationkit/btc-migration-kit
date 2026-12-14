# The matrix on the main network

Before its release, version 0.1.3 moved real bitcoin on Bitcoin's main network in several
migrations, each a different path through the kit: other address types, a 2-of-3 multisig, a Locker
Vault account, three chain sources, four ways to use the kit (the command line, the local API, the
window, the custodian's mode) and two kinds of signer. The
[proof of 0.1.2](mainnet-proof.md) had taken one path: one Taproot output, one server, one signer,
the window. Every gap a path showed became a test, then a fix in 0.1.3, listed below.

Every public file of these migrations (the descriptors given, the facts read, the reports, the
plans, the PSBTs, the signers' answers, the transactions, the checks after) is in the repository, in
[examples/mainnet-matrix-2026-12](https://github.com/btcmigrationkit/btc-migration-kit/tree/main/examples/mainnet-matrix-2026-12),
and `crates/bmk-cli/tests/mainnet_matrix.rs` replays them offline with the kit as released.

## The wallets and the coins

| What | Detail |
| --- | --- |
| The money | 32,335 sats, the coins of the proof of 0.1.2, sent from its wallet to the matrix's wallets in [e9a29cc6...e346](https://mempool.space/tx/e9a29cc6e73e95e38ebd6b091310c48021f08f96e1a280230069690a1ff2e346) (27 outputs, 2,000 sats of fee); for the last migration in the window, 17,328 sats more from the same wallet in [4fb40a77...b212](https://mempool.space/tx/4fb40a77d690581c0c6e2128b6adf332ad12ff0934b58f9e2529d6a6151ab212) (200 sats of fee) |
| The wallets | Bitcoin Core 32.1 descriptor wallets in a container started with no network: one wallet with legacy (`m/44h`), nested SegWit (`m/49h`), SegWit (`m/84h`, two accounts) and Taproot (`m/86h`) addresses; three wallets holding the keys of a 2-of-3 multisig (`wsh(sortedmulti)`, `m/48h/0h/0h/2h`); and a Locker Vault account |
| Keys made visible | Each address that would be migrated as "Key already visible" spent once first, so that the chain shows its key: [849537c8...eab2](https://mempool.space/tx/849537c83e7e3300650f25d3174e219be51eca6b98e8a5171b1f8a6bb0feeab2) (legacy, nested SegWit, SegWit) and [76be2ab9...8e00](https://mempool.space/tx/76be2ab933f1d1ef5ca63acc842a9f49496d4b69399a87a8bca0774216e58e00) (the multisig). A Taproot output shows its key as soon as it is paid |
| Amounts | 500 to 3,000 sats an output: each migration ticked "Move outputs of 10,000 sats or less too" (`--include-small`) |

## The migrations

| | What moved | To | Chain read through | Signed by | Through | Transactions |
| --- | --- | --- | --- | --- | --- | --- |
| Three address types | 3 outputs whose key the chain shows: legacy, nested SegWit, SegWit (8,400 sats) | 3 new SegWit addresses of the same account | mempool.space | Bitcoin Core | the local API (`bmk-api`), then the command line: the same report, plan, PSBT and transaction, byte for byte | [ce374f91...5832](https://mempool.space/tx/ce374f91b2f5e005e398c8bf9fa51be862f7ad28f7009a2dba1cfeb1dd0d5832), 617 sats of fee, block 980,080 |
| Small Taproot outputs | 21 Taproot outputs of 500 sats | a new SegWit account (`m/84h/0h/1h`), from its index 0 | blockstream.info | Bitcoin Core | the window: two transactions, one per BIP 329 label, the second sent at 0.1 sat/vB then replaced with **Raise the fee** | [42eaa305...9d03](https://mempool.space/tx/42eaa305b5bac50141cf570a449ef21188e3323155967783d190df239b629d03) (block 980,086); 37693d9f...3dac, replaced by [632d087d...968c](https://mempool.space/tx/632d087dc518ff75d13d9fe97b050ac651d8b0b0910d1396be7fb06b78e6968c) (block 980,100); 2,469 sats of fee |
| A multisig | the 2-of-3 multisig's output whose keys the chain shows (2,750 sats) | a new address of the same multisig | a public Electrum server (Fulcrum 2.1.3), every transaction it relied on proved by its Merkle path | two Bitcoin Core wallets | the custodian's mode: a policy approved by two approvers, the gate, the signed log, the export | [4e9023a7...105b](https://mempool.space/tx/4e9023a7257384fb1abff759bf984ada4ec64b53e6d548957cdc47810395105b), 158 sats of fee, block 980,079 |
| Locker Vault | the Taproot output of a Locker Vault account (3,000 sats) | the account's own SegWit receive chain, index 0 | mempool.space | Locker Vault: the PSBT shown to its camera as 14 animated parts, its answer read back the same way | the command line, the wallet given as the account's watch-only code (`ur:crypto-account`) | [0fcf87e0...7b12](https://mempool.space/tx/0fcf87e00c0aafc405b601583c965af743fafd4bc3d24d37ae5ebccd71247b12), 100 sats of fee, block 980,082 |
| The local API | the three outputs the first migration left on the account's SegWit chain (7,783 sats), in two groups of BIP 329 labels | new addresses of the same account | mempool.space | Bitcoin Core | the local API (`bmk-api`): the report, the plans, the PSBTs, the finalization and the check after; the second transaction sent at 0.1 sat/vB, then replaced by a plan made again at 1.1 | [51400a3c...9c09](https://mempool.space/tx/51400a3cbce9ca51d000be537cdcd13a541a7a41ca63b4e03461c1e72f989c09) (block 980,108); 81dcf7a0...f603, replaced by [7e8c19af...29c3](https://mempool.space/tx/7e8c19af17033c5107106f6eb6c2575f3bd0b1d6f7ccc79080d2c629639429c3) (block 980,109); 340 sats of fee |
| The window, last | a Taproot output of 17,328 sats, its key shown by its address | a new SegWit address of the proof's wallet, index 3 of its receive chain | mempool.space | Bitcoin Core | the window, on the code of this release before its last fixes: the first transaction sent at 0.1 sat/vB, then replaced with **Raise the fee** at 1.1, as in the proof of 0.1.2 | fbe4daf2...84cf, replaced by [7f32af0d...eca6](https://mempool.space/tx/7f32af0d57e85fd9bf493fadfca5b200e306bdcabec3564dd19a506b8893eca6) (block 980,116); 110 sats of fee |

Before each transaction was sent, every output was checked to belong to the wallet it was planned
for (Bitcoin Core's `getaddressinfo`), the fee to stay under the plan's cap, and the kit's checks at
finalization to hold. Each transaction was sent once. After it, the check after (`bmk after`, or the
window's step 7) said the migration complete: the old outputs spent, every planned output arrived,
nothing else moved.

What the migrations left went back to the proof's wallet in one transaction made with Bitcoin Core
alone, not with the kit: [46eec1b1...0275](https://mempool.space/tx/46eec1b1abfc7394eb200884357f091ac29974c2a2cd7d1c52220a852b350275)
(23 outputs, 12,693 sats to index 2 of the proof wallet's SegWit receive chain, 830 sats of fee).

## What the matrix found

Each of these is fixed in 0.1.3, with its tests in the five classes:

* **`bmk finalize` named the wrong file** (three address types): a PSBT given with `--psbt` that it could not open was
  called "the answer". It now names the PSBT, and the answer only for `--answer`
  (`crates/bmk-cli/tests/fix3_matrix_finalize_names.rs`).
* **A wallet given as one `<0;1>` descriptor could not migrate to its own receive chain** under a
  partial history (the multisig read from an Electrum server, and Locker Vault's code), though the
  guide said it could: the receive chain was refused as "not one the report's scan derived", then
  the history as partial, since the scan counted the receive chain twice. A branch of a `<0;1>`
  descriptor the scan derived is now one it derived, and each script is counted once.
* **"Every check is printed" was not true under `--policy`** (the multisig): `bmk psbt` and `bmk finalize`
  printed the failed checks of the custodian's gate and its two quorums only. They now print every
  check, held or not, as `bmk-custody check` does.
* **`bmk plan` did not take `--descriptor-file`** (Locker Vault): a wallet given to `bmk scan` as a file, such
  as Locker Vault's `ur:crypto-account` code or a wallet's export, had to be given to the plan another
  way. The plan now reads the same file the same way.
* **The advice to send the transaction did not work on mempool.space** (Locker Vault): `bmk finalize` advised
  posting `tx.hex` as a file, whose final line break mempool.space refuses. It now advises posting the
  hex alone: `curl -s --data "$(cat tx.hex)" https://mempool.space/api/tx`.
* **"Nothing to move" gave the wrong reason** (Locker Vault): when every output whose key shows, or whose key
  is not known, held 10,000 sats or less, the plan said that no output was exposed. It now says that
  they stay for being small, and names `--include-small`; the window names its tick box.

* **A plan per label without the labels** (small Taproot outputs): reopened, the window keeps "One transaction per
  BIP 329 label" ticked, but not the labels, which are not public data and are not kept. The plan
  made again then put each address in its own transaction, ten instead of one, without a word. The
  window now refuses to plan per label until the labels are open, in the custodian's mode too.
* **The rest of a plan was made as a raise** (small Taproot outputs): once the first transaction confirmed, the only way
  to send the second at another rate was **Raise the fee**, whose banner announced a raise from 1.5
  to 2.5 sat/vB while the plan was made at 0.1, replacing nothing. When nothing that waits was sent,
  the window now offers **Plan what was not sent**, at any rate; a raise names only the transactions
  sent, and refuses a rate that does not beat theirs.
* **Texts of the window** (small Taproot outputs): "The new address" for eleven; the fee's share,
  27% of what moved in the first transaction, nowhere; a reopened migration said "0 answers" and "Add the signer's answer"
  above a transaction already sent; Bitcoin Core's answer, finalized as it signs by default, raised
  the same warning once per input, eleven times. The window now writes the plural, says the fee's
  share from 10%, says under the small outputs' box that each keeps its own new address and pays its
  own fee, shows a sent transaction as sent, and tells a finalized answer once, as information.
* **A server that refuses for load** (small Taproot outputs): blockstream.info allows 700 requests an hour to one
  computer, and a reading asks about five for each key of the wallet (its own address and the other
  encodings of the same key). The window said "Try again in a minute", cut the server's own words
  before the limit they gave, and the check after could only read the server of the migration. The
  window now says to try again later with up to 300 characters of the server's words; the source
  reads `Retry-After`, waits what it asks up to a minute or stops at once and says the wait, and
  spaces its next requests after a refusal; and step 7 offers **Choose another server**, with its
  agreement.
* **A tip the server could not find** (small Taproot outputs): blockstream.info named a block as its tip, then answered
  "Block not found" for it, and the window took that for a final refusal, with no **Try again**. The
  source now asks again, as for a refusal for load, and the window offers **Try again** and
  **Choose another server**.

* **A plan made again moved the migration's own new outputs** (the local API): read through a
  public server, the outputs a migration has just paid are "Not known" like the others, and the plans
  made again to send the rest and to raise its fee planned to move the first transaction's output
  once more. A plan now takes the earlier plans of the same migration (`earlier_plans` in the API,
  `--earlier-plan` on the command line; the window gives its own) and leaves where they are the
  outputs they paid.
* **No check after held a migration made of several plans** (the local API): the check after took
  one plan, while the first transaction came from the first plan and the replacement from the third.
  It now takes the earlier plans too, and says complete when each transaction arrived in one of its
  versions, as the window already did.
* **A replaced output read as waiting** (the local API): "0 confirmation(s), 6 asked" for an output
  whose inputs another transaction had spent. The check after now says that it will not arrive, and
  which transaction spent its inputs.

* **One refusal slowed the whole reading** (the window, last): after a server refused for load, the
  source spaced every following request by a second until the reading ended. With three refusals,
  239 requests took eleven minutes, and a check after 24, while the window said "This can take a
  minute". The spacing now ends after 30 answers without a refusal, and the window says that a
  reading through a public server can take several minutes.
* **Texts** (the window, last): the sources wrote "1 unspent outputs"; the line under "Or a file from
  your wallet" was cut at 1,280 pixels; a typed rate left the chosen speed lit, and "Below the slow
  estimate" waited for **Make the plan**; and the plan of a raise asked whether the transaction
  waiting was "a payment you made", though the window had sent it. Each now says what is so.

## What the matrix does not show

* **Hardware signers.** No Coldcard, Jade, Keystone, Passport, SeedSigner, Krux or NGRAVE ZERO took
  part; their formats are held by the kit's tests and vectors, not by a device on the main network.
* **A node of one's own** as the chain source (Bitcoin Core's RPC, block files): played on testnet4
  and in the tests, not here.
* **The window** was the kit's development bench, which runs the window's own page and commands in a
  browser, as for the proof of 0.1.2; its pictures in the guide and on the download page come from
  the last migration in the window, those its last fixes changed taken again from the same files.
* **Large wallets.** The outputs were small and the transactions few; a plan cut into several
  transactions by weight is held by the migration vectors.

## Fees

6,844 sats in all for the migrations, the two fundings and the transactions that made keys visible,
and 830 sats for the return: most of it for the 21 Taproot outputs of 500 sats, each of which keeps
its own new output, so that its first sat stays the person's.
