# The proof on the main network

On 2026-12-13, version 0.1.2 of the app moved real bitcoin on Bitcoin's main network: one output of
32,445 sats held on a Taproot address, whose key the chain shows, to a fresh SegWit address of the
same wallet. No node was used: the chain was read through mempool.space. The signer was a Bitcoin
Core wallet in a container with no network at all. The first transaction was sent at a fee rate low
enough to wait, then replaced with **Raise the fee**; the replacement confirmed, and the app called
the migration complete after six confirmations.

Every picture below is a screen of the app's window, in the order a person meets them (taken in the
kit's development bench, which runs the window's own page and commands: see the limits below).
Every file of the migration (the facts read, the report, the plans, the PSBTs, the signer's answers,
the transactions) is in the repository, in
[examples/mainnet-proof-2026-12](https://github.com/btcmigrationkit/btc-migration-kit/tree/main/examples/mainnet-proof-2026-12),
and the command line of the release 0.1.2 made each of them again, byte for byte.

Before 0.1.3, [the matrix on the main network](mainnet-matrix.md) took the other paths: other
address types, a multisig, a Locker Vault account, other servers and signers, the command line, the
local API and the custodian's mode.

## What was done

| What | Detail |
| --- | --- |
| The coins | 32,445 sats on `bc1p6c77z94u2gynsmgn8n20nhla9ypa636njncv8y92x327prz5gmtsnkl820`, received in transaction [06c58976...a04e](https://mempool.space/tx/06c589763ed97049c6af583e50dee59c40558cb33b994981a24e42ab93f7a04e), block 980,032 |
| The wallet | A Bitcoin Core 32.1 descriptor wallet, master fingerprint `5a190c70`, in a container started with no network: it signed, and connected to nothing |
| What the app was given | The wallet's public descriptors: Taproot (`m/86h/0h/0h`) and SegWit (`m/84h/0h/0h`), receive and change |
| The chain | mempool.space, agreed in the app before it asked anything |
| The new address | `bc1qh8djgs082hdzvj74kzrf6clwdpv78jarjqty6a`, index 1 of the SegWit receive path (`m/84h/0h/0h/0/1`), found in the Bitcoin Core wallet before anything was sent |
| First transaction | [9019c4ca...4153](https://mempool.space/tx/9019c4cac4336dbc1a9e938baed3963ea0e0fc75acc79f6cebcbb996e7324153), 0.1 sat/vB, 10 sats of fee: sent, waited two blocks, replaced |
| Replacement | [3f64a19b...d1e8](https://mempool.space/tx/3f64a19b029c907735a6ece222fc58676dae832955a9e5c9cf4b89e29664d1e8), 1.1 sat/vB, 110 sats of fee: confirmed in block 980,038 |
| Fee paid | 110 sats: the first transaction never confirmed, so its fee was never paid |
| Arrived | 32,335 sats at the new address, complete with six confirmations at block 980,043 |

The rate of the first transaction, 0.1 sat/vB, the lowest the kit takes, was chosen below what the
blocks of that evening paid (about 0.14 sat/vB), so that it would wait and **Raise the fee** could be
shown. A person would take a rate that confirms within the hours they can wait, as the app proposes
from the server's estimates.

## Step by step

### 1. Wallet

![The first screen: Migrate a wallet, or Custodian mode](images/mainnet-proof/mainnet-00-start.png)

*The first screen of version 0.1.2: Migrate a wallet, for a person, or Custodian mode.*

![The Wallet step, empty, on the Bitcoin network](images/mainnet-proof/mainnet-01-wallet-empty.png)

*The Wallet step, Bitcoin chosen: the field for the wallet's public data.*

![The four public descriptors read, two of them can receive](images/mainnet-proof/mainnet-02-wallet-read.png)

*The four public descriptors read on this computer, nothing sent: the Taproot ones, which held the
coins, cannot receive them; the SegWit ones can.*

### 2. Chain data

![mempool.space will see the addresses of this wallet](images/mainnet-proof/mainnet-03-chain-consent.png)

*Before anything is asked: mempool.space will see the addresses of this wallet and can link them.
Nothing was read before Agree and read.*

![Reading the chain](images/mainnet-proof/mainnet-04-chain-reading.png)

*Reading: each address asked in turn, each transaction checked against its block.*

![The chain read at block 980,035: one unspent output of 32,445 sats](images/mainnet-proof/mainnet-05-chain-read.png)

*Read at block 980,035: 81 scripts of the wallet and 17 neighbour scripts asked, one transaction
checked by its Merkle proof, one unspent output of 32,445 sats.*

### 3. Report

![The report: 32,445 sats Key already visible](images/mainnet-proof/mainnet-06-report.png)

*The output on the Taproot address is Key already visible (`EXPOSED_AT_REST`): a Taproot address
carries its key, so the chain shows it. To move.*

### 4. Plan

![The Plan step before the plan is made](images/mainnet-proof/mainnet-07-plan-form.png)

*The new address is proposed on the SegWit receive path. "No estimate from the server": version 0.1.2
did not read mempool.space's fee estimates (see the limits below), so the rate was typed: 0.1 sat/vB,
with at most 500 sats of fee for the transaction.*

![The plan: 32,435 sats to a new address, 10 sats of fee](images/mainnet-proof/mainnet-08-plan.png)

*The plan: one transaction, 32,435 sats to index 1 of the SegWit receive path, 10 sats of fee at
0.1 sat/vB.*

### 5. Sign

![The Sign step: choose the signer](images/mainnet-proof/mainnet-09-sign-signers.png)

*Nine signers by name; each reads its own kind of file or code.*

![The PSBT for Bitcoin Core, and what the signer must show](images/mainnet-proof/mainnet-10-sign-psbt.png)

*Bitcoin Core chosen: it reads the file. Beside it, what the signer must show.*

![Your signer must show: 32,435 sats to bc1qh8dj...jqty6a and 10 sats of fee](images/mainnet-proof/mainnet-10b-signer-must-show.png)

*What the signer must show before it signs. Bitcoin Core's `decodepsbt` showed the same output and
amount, and a fee of 10 sats; the address was the wallet's own (`getaddressinfo`: `ismine`, path
`m/84h/0h/0h/0/1`). Then `walletprocesspsbt` signed, with no network.*

![The signer's answer pasted](images/mainnet-proof/mainnet-11-sign-answer-pasted.png)

*The answer of the offline Bitcoin Core wallet, pasted back.*

![The answer added](images/mainnet-proof/mainnet-12-sign-answer-added.png)

*The answer added, ready to be checked.*

### 6. Finalize and send

![The Finalize step before the check](images/mainnet-proof/mainnet-13-finalize-before.png)

*One answer, not checked yet.*

![Finalized and held to the plan](images/mainnet-proof/mainnet-14-finalized.png)

*Ten checks held, one signature kept: the transaction is the plan's, its input, its output, its fee.
Bitcoin Core had finalized its answer; the app took the signature out, checked it, and rebuilt the
witness itself.*

![Send this transaction through mempool.space now?](images/mainnet-proof/mainnet-15-send-confirm.png)

*Nothing leaves this computer before the question.*

![Sent through mempool.space](images/mainnet-proof/mainnet-16-sent.png)

*Sent: mempool.space answered the transaction's own id. Raise the fee is offered from here on.*

### 7. After, and Raise the fee

![The After step](images/mainnet-proof/mainnet-17-after-form.png)

*Six confirmations, as the command line counts them; the chain is read again from mempool.space.*

![Not complete yet: the transaction waits for a block](images/mainnet-proof/mainnet-18-after-waiting.png)

*Two blocks later, the transaction at 0.1 sat/vB still waits: not complete, with Raise the fee.
Version 0.1.2 also showed "Paid to a migrated address" for the output being spent: a false alarm,
since nothing was paid to it, and fixed since (see the limits below).*

![Raising the fee: 0.1 to 1.1 sat/vB](images/mainnet-proof/mainnet-19-raise-plan-form.png)

*Raise the fee: the plan made again from the same chain data, at 1.1 sat/vB, one sat/vB more.*

![The plan made again: 32,335 sats to the same address, 110 sats of fee](images/mainnet-proof/mainnet-20-raise-plan.png)

*The same coin, the same new address, 110 sats of fee.*

![The replacement's PSBT for Bitcoin Core](images/mainnet-proof/mainnet-21-raise-sign.png)

*The replacement's PSBT, signed by the same offline wallet.*

![Your signer must show: 32,335 sats to the same address and 110 sats of fee](images/mainnet-proof/mainnet-21b-raise-signer-must-show.png)

*What the signer must show for the replacement: the same address, 100 sats less, the fee.*

![The replacement's answer added](images/mainnet-proof/mainnet-22-raise-answer-added.png)

*The signer's answer for the replacement, added.*

![The replacement finalized and held to the plan](images/mainnet-proof/mainnet-23-raise-finalized.png)

*The replacement finalized: ten checks held.*

![Send the replacement through mempool.space now?](images/mainnet-proof/mainnet-24-raise-send-confirm.png)

*The question again, with the new fee.*

![The replacement sent](images/mainnet-proof/mainnet-25-raise-sent.png)

*Sent: mempool.space took the replacement in place of the first transaction (BIP 125).*

![Not complete yet: 2 of 6 confirmations](images/mainnet-proof/mainnet-26-after-confirming.png)

*The replacement confirmed in block 980,038: the coins arrived, 2 of 6 confirmations. The new
address reads Not known, as every address read through a server does; the app says why.*

![The migration is complete](images/mainnet-proof/mainnet-27-after-complete.png)

*Six confirmations: the migration is complete. The old output is spent, the coins arrived, nothing
else moved.*

## The transactions

* Received: [06c589763ed97049c6af583e50dee59c40558cb33b994981a24e42ab93f7a04e](https://mempool.space/tx/06c589763ed97049c6af583e50dee59c40558cb33b994981a24e42ab93f7a04e),
  32,445 sats to the Taproot address, block 980,032.
* First migration, replaced:
  [9019c4cac4336dbc1a9e938baed3963ea0e0fc75acc79f6cebcbb996e7324153](https://mempool.space/tx/9019c4cac4336dbc1a9e938baed3963ea0e0fc75acc79f6cebcbb996e7324153),
  0.1 sat/vB. mempool.space may no longer show it: a replaced transaction leaves its mempool. Its
  hex is in the repository.
* Replacement, confirmed:
  [3f64a19b029c907735a6ece222fc58676dae832955a9e5c9cf4b89e29664d1e8](https://mempool.space/tx/3f64a19b029c907735a6ece222fc58676dae832955a9e5c9cf4b89e29664d1e8),
  1.1 sat/vB, 32,335 sats to `bc1qh8djgs082hdzvj74kzrf6clwdpv78jarjqty6a`, block 980,038.

## Checked with the command line of the release

The command line downloaded from the release (`bmk` 0.1.2 for macOS on Apple silicon, its SHA-256
checked against `SHA256SUMS`), not built again, was given the same facts, the same descriptors and
the same rates, before each transaction was sent. It wrote the same report, the same two plans (the
plan digests `924f36b9...5e331682` and `f00dd783...518f74dd`), the same PSBTs and the same finalized
transactions, byte for byte; after the six confirmations, the same report after, and its check after
held. The folder of the proof carries the commands, in `replay.sh`:

```
BMK=/path/to/bmk sh examples/mainnet-proof-2026-12/replay.sh
```

It runs `bmk scan`, `bmk plan` (at 0.1, then 1.1 sat/vB), `bmk psbt`, `bmk finalize` and `bmk after`
on the files of the folder, offline, and compares each file written with the one the app wrote;
`BMK` is the `bmk` of the release 0.1.2. The kit's test `cargo test -p bmk-cli --test mainnet_proof`
replays the same steps with the source as it is now, and checks that an altered signature, facts that
are not the report's and a rewritten plan are refused. A later version takes the same decisions on
these facts but where a fix changed a rule: from the proof's plans it writes the same PSBTs, and from
the signer's answers the same transactions, byte for byte; its reports differ only by the version
they name and the digest over it; its plans only by the new address. From 0.1.3, the first new
address is the first unused one of the destination's own chain, index 0 of the SegWit receive path,
where 0.1.2 took index 1, past the Taproot index 0 the wallet had used: the third security audit's
fix, so that a wallet looking 20 unused addresses past the last one its chain used finds them.

## What this proof does not show

* **A hardware signer.** The signer was Bitcoin Core, a software wallet, kept off the network in a
  container: the file path. No device read the PSBT, and no QR code was scanned.
* **More than one output.** One output, of one type (Taproot), moved to one SegWit address. A wallet
  with many addresses, several transactions or a label grouping was not part of it.
* **A complete history.** The chain was read through mempool.space, a partial history: the new
  address is fresh as far as mempool.space knows, and it reads Not known after the move, as the app
  says.
* **The packaged app's window.** The pictures were taken in the kit's development bench
  (`desktop/dev`): the window's own page and its native commands, built from the tag `v0.1.2`, in a
  headless Chrome at 1,280 by 800, not in the window of the downloaded app. The page, the kit's API
  and the native commands are the same; the browser around them is not.
* **Two defects of 0.1.2, found here and fixed in 0.1.3**: mempool.space answers its
  fee estimates with the status 203, which version 0.1.2 refused, so the app proposed no rate from the
  server; and while a transaction waited, the check after reported the output being spent as "Paid to
  a migrated address". Neither touched the coins: the rate was typed, and nothing was paid to the old
  address.

## Check it yourself

* Each transaction on mempool.space, from the links above.
* The files, in
  [examples/mainnet-proof-2026-12](https://github.com/btcmigrationkit/btc-migration-kit/tree/main/examples/mainnet-proof-2026-12):
  their `README.md` says what each one is and how it was made; `SHA256SUMS` lists them.
* With the command line of the release 0.1.2, the commands above; with the source, the test
  `cargo test -p bmk-cli --test mainnet_proof`.
