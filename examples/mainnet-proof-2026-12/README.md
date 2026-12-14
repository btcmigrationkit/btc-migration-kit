# The proof on the main network, 2026-12-13

The files of a real migration of real bitcoin, made with version 0.1.2 of the app on Bitcoin's main
network: one output of 32,445 sats on a Taproot address, whose key the chain shows, moved to a fresh
SegWit address of the same wallet. The guide shows every screen of it:
[The proof on the main network](../../docs/guide/mainnet-proof.md).

Public data only: the wallet's public descriptors (they give its addresses, never a key), chain data
read from mempool.space, the plans, the PSBTs, the signer's answers and the transactions. No private
key, recovery phrase or private descriptor was ever given to the app, and none is here.

## Who did what

* **The wallet.** A Bitcoin Core 32.1 descriptor wallet (master fingerprint `5a190c70`), made by the
  kit's maintainers in a container started with no network, where it stayed: it signed, and connected
  to nothing. Its private keys never left it. They funded its first Taproot receive address,
  `bc1p6c77z94u2gynsmgn8n20nhla9ypa636njncv8y92x327prz5gmtsnkl820`, with 32,445 sats in
  [06c589763ed97049c6af583e50dee59c40558cb33b994981a24e42ab93f7a04e](https://mempool.space/tx/06c589763ed97049c6af583e50dee59c40558cb33b994981a24e42ab93f7a04e)
  (block 980,032).
* **The app, version 0.1.2**, built from the tag `v0.1.2`, in the window's development bench
  (`desktop/dev`: the window's page, the kit's API and the window's native commands, in a headless
  Chrome): it read the four public descriptors (`wallet-input.txt`), read the chain through
  mempool.space once the agreement was given (`facts.json`), wrote the report (`report.json`), the
  plan (`1-first/plan.json`, at 0.1 sat/vB, at most 500 sats of fee) and the PSBT for Bitcoin Core
  (`1-first/tx-1.psbt.txt`), checked the signer's answer against the plan and finalized it
  (`1-first/tx-1.hex`), sent it through mempool.space after the question, and, the transaction
  waiting two blocks, made the plan again with **Raise the fee** at 1.1 sat/vB (`2-raised/`), checked
  and sent the replacement, and called the migration complete after six confirmations
  (`after/`).
* **Bitcoin Core** decoded each PSBT (`signer-decodepsbt.json`: the output, the amount and the fee
  it would sign) and signed it with `walletprocesspsbt`, its default options: its answer is
  `tx-1.signed.psbt.txt`, finalized by Bitcoin Core, which the app reads. Before each transaction was
  sent, the wallet confirmed that the new address was its own (`getaddressinfo`: `ismine`, path
  `m/84h/0h/0h/0/1`).
* **mempool.space** served the chain data, received both transactions, and replaced the first with
  the second (BIP 125).
* **The command line of the release** (`bmk` 0.1.2 for macOS on Apple silicon, downloaded, its
  SHA-256 checked against the release's `SHA256SUMS`, not built again) made every file again from the
  files it came from, byte for byte: `replay.sh`.

## The transactions

| | txid | Rate | Fee | Outcome |
| --- | --- | --- | --- | --- |
| Received | [06c589763ed97049c6af583e50dee59c40558cb33b994981a24e42ab93f7a04e](https://mempool.space/tx/06c589763ed97049c6af583e50dee59c40558cb33b994981a24e42ab93f7a04e) | | | 32,445 sats to the Taproot address, block 980,032 |
| First migration | [9019c4cac4336dbc1a9e938baed3963ea0e0fc75acc79f6cebcbb996e7324153](https://mempool.space/tx/9019c4cac4336dbc1a9e938baed3963ea0e0fc75acc79f6cebcbb996e7324153) | 0.1 sat/vB | 10 sats | waited, replaced (never confirmed: its fee was never paid) |
| Replacement | [3f64a19b029c907735a6ece222fc58676dae832955a9e5c9cf4b89e29664d1e8](https://mempool.space/tx/3f64a19b029c907735a6ece222fc58676dae832955a9e5c9cf4b89e29664d1e8) | 1.1 sat/vB | 110 sats | confirmed in block 980,038; 32,335 sats to `bc1qh8djgs082hdzvj74kzrf6clwdpv78jarjqty6a` |

A replaced transaction leaves mempool.space's mempool, and its page there may no longer show it: its
hex is `1-first/tx-1.hex`. `txids.json` holds the same, for programs.

## The files

| File | What it is |
| --- | --- |
| `wallet-input.txt` | What was pasted on the Wallet step: the four public descriptors, as Bitcoin Core's `listdescriptors` gives them |
| `descriptors.txt` | The same four, as the app read them (its notation and checksums), given to `bmk scan` and `bmk plan` |
| `facts.json` | The chain facts the app read through mempool.space at block 980,035 (`chain-facts/1`, partial history) |
| `report.json` | The exposure report: the Taproot output, Key already visible (`EXPOSED_AT_REST`) |
| `1-first/plan.json` | The plan at 0.1 sat/vB |
| `1-first/tx-1.psbt.txt` | Its PSBT for Bitcoin Core (base64) |
| `1-first/signer-decodepsbt.json` | What Bitcoin Core's `decodepsbt` read in it |
| `1-first/tx-1.signed.psbt.txt` | Bitcoin Core's answer (`walletprocesspsbt`) |
| `1-first/tx-1.hex` | The transaction the app finalized and sent |
| `2-raised/...` | The same for the replacement, at 1.1 sat/vB |
| `after/facts-after.json` | The chain facts read again by the app once the replacement had six confirmations |
| `after/report-after.json` | The report after |
| `txids.json` | The txids, their outcome and their block |
| `replay.sh` | Every file made again with the command line, and compared |
| `SHA256SUMS` | The SHA-256 of every file above |

## Check it yourself

* Each txid on mempool.space.
* With the command line of the release 0.1.2:
  `BMK=/path/to/bmk sh examples/mainnet-proof-2026-12/replay.sh`. It writes the report, both plans,
  both PSBTs, both transactions and the report after again, offline, compares each with the file
  here, then runs `bmk after`: every file the same, the migration complete.
* From the source as it is now: `cargo test -p bmk-cli --test mainnet_proof` replays the same steps,
  and checks that an altered signature, facts that are not the report's and a rewritten plan are
  refused. A later version writes the same PSBTs from these plans and the same transactions from these
  answers, byte for byte; its reports differ only by the version they name and the digest over it,
  and its plans only by the new address: from 0.1.3, index 0 of the SegWit receive path, the first
  unused one of the destination's own chain, where 0.1.2 took index 1.
* `shasum -a 256 -c SHA256SUMS`, in this folder.
