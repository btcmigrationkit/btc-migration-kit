# The command line

The kit's four programs do everything the app does, from a terminal, and can be scripted:

| Program | What it does | Connections |
| --- | --- | --- |
| `bmk-facts` | reads the chain from the source you choose and writes a facts file | only the server you name |
| `bmk` | scans a wallet, writes the report and its PDF, plans the move, writes the PSBTs, verifies the signers' answers, checks the result | none: local files only |
| `bmk-custody` | a custodian's approvals, policy check, audit log and exports | none |
| `bmk-api` | the same operations as JSON-RPC, for software on the same machine | listens on this machine only |

None of them asks for a private key or a recovery phrase, and none signs a transaction.

## Get the tools

Download the archive for your system from the
[latest release](https://github.com/btcmigrationkit/btc-migration-kit/releases/latest), check its
SHA-256 sum against `SHA256SUMS`, unpack it and put the four programs on your `PATH`. The
[guide's Install page](../guide/install.md) gives the commands for macOS, Linux and Windows. Then:

```
bmk vectors
```

## A migration in six commands

With a public server, nothing else to install:

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin --xpub zpub... --out facts.json
bmk scan --network bitcoin --facts facts.json --xpub zpub... --out report.json
bmk plan --report report.json --facts facts.json --network bitcoin --descriptor 'wpkh(...)' --destination 'wpkh(...)' --fee-rate 4 --max-fee 20000 --accept-partial-history --out plan.json
bmk psbt --plan plan.json --facts facts.json --signer coldcard-q --out-dir psbt/
bmk finalize --plan plan.json --psbt psbt/tx-0.psbt --answer signed.psbt --out tx.hex
bmk after --plan plan.json --before report.json --after report-after.json
```

With facts from a public server, `bmk plan` takes the server's index as the proof that the
destination is fresh when you add `--accept-partial-history`; facts from a node of your own in the
`full` mode need no option. `bmk psbt --facts` takes the previous transactions from the server's
facts, each checked against its txid (`--prev-txs` gives them in a file instead).
Each step is explained in the guides:

* [Checking your addresses](../GUIDE.md): the wallet's public data, the source of the chain, the
  report;
* [Migrating your outputs](../MIGRATING.md): the plan, the PSBTs, the signature, the broadcast and
  the check after;
* [Custodian mode](../CUSTODY.md): the same under a written policy, with approvals, an audit log
  and exports;
* [Tutorial on regtest](tutorial-regtest.md): every command of a migration on a test chain of your
  own, with what each one prints;
* the reference of every command and option: [bmk](reference/bmk.md),
  [bmk-facts](reference/bmk-facts.md), [bmk-custody](reference/bmk-custody.md) and
  [bmk-api](reference/bmk-api.md).
