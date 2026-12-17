# bmk

`bmk` reads local files only: it opens no network connection and runs no other program. It scans
a wallet, writes the report's PDF, plans the migration, writes the PSBTs, verifies the signers'
answers and checks the result once confirmed. Each section below holds the help the command prints
(`bmk <command> --help`), as this version of `bmk` prints it, then what to know beyond it.

Every command that writes a file writes it whole or not at all. Error messages are fixed texts that
name the input and at most a position in it; they never repeat what you gave.

## `bmk`

```text
Classifies Bitcoin outputs under BIP 362 (output public key exposure). Offline: reads local files only.

Usage: bmk <COMMAND>

Commands:
  scan        Classify the unspent outputs of descriptors, extended public keys or address lists
  vectors     Run the BIP 362 test vectors
  report-pdf  Write the PDF of a report (the same report always gives the same bytes; a report whose digest does not match is refused)
  plan        Plan the migration of the exposed outputs of a report to fresh hash-committed destinations
  psbt        Write the PSBT of each transaction of a plan for a signer, with its QR parts
  finalize    Verify the signers' answers and hold the finalized transaction to the plan before broadcast
  after       Verify on chain, from a report before and a report after, that the migration happened
  help        Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version

Exit codes: 0 report written, 1 internal error, 2 usage error, 3 input refused, 4 facts refused or for another network, 5 report not written, 6 a test vector failed, 7 a check before or after broadcast failed (after it: not complete yet, run it again later), 8 after: an alert to act on now.
```

The order of a migration: `bmk-facts` writes the facts, `bmk scan` the report, `bmk plan` the plan,
`bmk psbt` the PSBTs, your signer signs, `bmk finalize` the transaction, you broadcast it, then
`bmk-facts` and `bmk scan` again and `bmk after`.

## `bmk scan`

```text
Classify the unspent outputs of descriptors, extended public keys or address lists

Usage: bmk scan [OPTIONS] --facts <PATH> --network <NETWORK>

Options:
      --facts <PATH>             Chain facts file (format chain-facts/1, see docs/FACTS-FORMAT.md)
      --network <NETWORK>        Network: bitcoin, testnet, testnet4, signet or regtest
      --descriptor <DESCRIPTOR>  A public output descriptor (repeatable)
      --descriptor-file <PATH>   A file of descriptors, one per line, or Bitcoin Core listdescriptors output (repeatable)
      --xpub <KEY>               An extended public key, BIP 32 or SLIP-132, optionally with a [fingerprint/path] origin whose purpose names its script type (repeatable)
      --addresses <PATH>         A file of addresses, one per line (repeatable)
      --gap-limit <N>            Consecutive unused scripts to derive past the last used one, per ranged descriptor (1 to 100000) [default: 20]
      --disclosed-xpub <KEY>     Declare an extended public key as given to a third party (repeatable)
      --signed-message <PATH>    Declare a published BIP 137 signed message, armored (repeatable)
      --out <PATH>               Where to write the JSON report; standard output when absent or "-"
  -h, --help                     Print help
```

Give the wallet the same way you gave it to `bmk-facts`: the facts cover the scripts it derived, up
to the same gap limit. `--descriptor-file` reads one descriptor per line, Bitcoin Core's
`listdescriptors` output, a generic JSON export (Coldcard's format, which a Passport writes too) or a
multisig setup file. A plain `xpub` with an origin is scanned as the script type the purpose of its
origin names (BIP 43: `44h` `pkh`, `49h` `sh(wpkh)`, `84h` `wpkh`, `86h` `tr`), as the wallet that
exported it uses it: `[fp/86h/0h/0h]xpub...` as `tr` only. Without an origin, or under another
purpose, it is scanned as the four usual single-key types; a `zpub` or a `ypub` as its own. The other
forms of each key stay neighbour scripts, asked as proofs that the key was shown, not scanned as
scripts of the wallet.

```
bmk scan --network bitcoin --facts facts.json --xpub zpub... --out report.json
bmk scan --network bitcoin --facts facts.json --descriptor-file wallet.json --disclosed-xpub zpub... --out report.json
```

A short summary goes to standard error: the facts' tip and history, each descriptor read, whole, as
`bmk plan` reads it back (`read: descriptor file 1, descriptor 1: wpkh([fp/84h/0h/0h]xpub.../<0;1>/*)#...`,
then `receive chain:` and `change chain:` for a `<0;1>` one: a device's export shows neither its keys
nor its descriptors, and the destination of `bmk plan` is copied from here), then the outputs and
sats per level (the report keeps only each descriptor's checksum). The report ([its schema](../../../schema/exposure-report-1.schema.json))
gives each output its level, its action and the evidence behind it, and ends with its own digest,
which every later command checks. `--disclosed-xpub` and `--signed-message` mark the outputs they
concern without changing their level.

## `bmk report-pdf`

```text
Write the PDF of a report (the same report always gives the same bytes; a report whose digest does not match is refused)

Usage: bmk report-pdf --report <PATH> --out <PATH>

Options:
      --report <PATH>  The JSON report written by `bmk scan`
      --out <PATH>     Where to write the PDF
  -h, --help           Print help
```

```
bmk report-pdf --report report.json --out report.pdf
```

## `bmk plan`

```text
Plan the migration of the exposed outputs of a report to fresh hash-committed destinations

Usage: bmk plan [OPTIONS] --report <PATH> --facts <PATH> --network <NETWORK> --destination <DESCRIPTOR> --fee-rate <SAT_PER_VB> --max-fee <SATS> --out <PATH>

Options:
      --report <PATH>             The JSON report `bmk scan` wrote for the wallet (its digest is checked)
      --facts <PATH>              The chain facts that report was computed from (their SHA-256 is checked against the report's); a complete history proves a destination fresh
      --accept-partial-history    Accept facts with a partial history (bmk-facts light, esplora or wallet, with the neighbour scripts) as proof that the destination is fresh: the server's index says its address and the other forms of its key have no transaction, and its index is past the last one its chain used. A server can leave a transaction out: the destination is then fresh only as far as it knows
      --keep-undetermined         Keep where they are the outputs at UNDETERMINED (every output of a script all of whose outputs are at that level), each listed among the kept with the reason undetermined: read from a server's partial history, an output whose spend no server showed reads so, those of the destination's own chain included. The outputs whose key the facts show (EXPOSED_AT_REST) move either way, as in the app by default
      --network <NETWORK>         Network: bitcoin, testnet, testnet4, signet or regtest
      --descriptor <DESCRIPTOR>   A public descriptor of the wallet, as given to `bmk scan` (repeatable)
      --descriptor-file <PATH>    A file of the wallet's descriptors, as given to `bmk scan` and read as it reads it (repeatable): one descriptor per line, Bitcoin Core's listdescriptors export, a generic JSON export (Coldcard, Passport), or the parts of an account's ur:crypto-account code
      --xpub <KEY>                An extended public key of the wallet, as given to `bmk scan` and read as it reads it (repeatable): with an origin whose purpose names a script type (44h pkh, 49h sh(wpkh), 84h wpkh, 86h tr), that type, else every single-key type its version allows
      --destination <DESCRIPTOR>  The destination: a ranged, hash-committed descriptor (wpkh, sh(wpkh), wsh, sh(wsh), pkh) that the same scan derived, or the receive chain of one given as <0;1>: bmk scan writes each descriptor it read and each of its chains (lines read: and receive chain:), a device's export included. tr() is refused
      --fee-rate <SAT_PER_VB>     The fee rate, in sat/vB: a whole number or a decimal of at most three places (4, 0.5), at least 0.1, the lowest rate a node relays by default (Bitcoin Core's minrelaytxfee since 29.1)
      --max-fee <SATS>            The most one transaction may pay, in sats
      --per-cluster               One transaction per BIP 329 cluster, instead of one for every output
      --include-small             Move outputs of 10,000 sats or less too (they may carry an inscription or a rune)
      --labels <PATH>             BIP 329 labels (JSON lines): the label of an address or of an output is its cluster
      --earlier-plan <PATH>       A plan of this migration made before, when it is made again once a transaction was sent (a fee bump, or the rest of a plan): every output on an address one of its transactions pays stays where it is (repeatable, one per earlier plan)
      --out <PATH>                Where to write the plan (JSON)
  -h, --help                      Print help
```

What moves: outputs at `EXPOSED_AT_REST` first, then `UNDETERMINED`, every output of one script
together. What stays: outputs at `EXPOSED_ON_SPEND`, outputs of 10,000 sats or less unless
`--include-small`, and outputs no descriptor derives. Each migrated script gets its own fresh index
of the destination. A wallet too large for one transaction a node relays (400,000 weight units) gets
several, and the command says so. Each transaction's lock time is the height of the facts' tip, as
wallets set it. The plan is a JSON file with its own digest; every later step refuses a plan that
was changed.

Read through a server, every output whose spend no server showed is `UNDETERMINED`, the coins
already on the destination's own chain included: `bmk plan` moves them with the others, and with
`--keep-undetermined` keeps them where they are, each listed among the kept with the reason
`undetermined`, and moves only the outputs whose key the facts show, as the app does by default (the
local API's `keep_undetermined`). On a complete history, no output is `UNDETERMINED` for that reason,
and the option changes nothing.

A plan made again once one of its transactions was sent (a fee bump, or the rest of a plan) takes
the plans made before with `--earlier-plan` (one each). Read from a server's partial history, the
outputs the migration itself paid are `UNDETERMINED` like any other: without the earlier plans the
new plan would move them again. With them, every output on an address a transaction of those plans
pays stays where it is, listed among the kept with the reason `paid_by_this_migration`. Each earlier
plan must hold its digest and be of the same network.

```
bmk plan --report report.json --facts facts.json --network bitcoin \
  --descriptor 'wpkh([fp/84h/0h/0h]xpub.../<0;1>/*)' \
  --destination 'wpkh([fp/84h/0h/1h]xpub.../0/*)' --fee-rate 4 --max-fee 20000 --out plan.json
```

The destination is one ranged descriptor with one derivation path (not `<0;1>`): another account of
the wallet, or the receive chain (`.../0/*`) of the wallet's own `<0;1>` descriptor, as Sparrow and
other wallets export it. It must be one the same scan derived, so that the facts cover its window: a
descriptor given to `bmk scan`, or a branch of one. `bmk scan` writes each descriptor it read, whole
(`read:`), and each chain of a `<0;1>` one (`receive chain:`, `change chain:`), those of a file or a
device's export included: copy the destination from there. With a partial history
(`--accept-partial-history`), the kit must know which of its addresses the server was asked about:
those of a descriptor scanned on its own, or, for a chain of a descriptor given to `bmk scan`, those
the plan derives again from the descriptors and the files given to `bmk plan`, as the scan derived
them; give `bmk plan` all of them. A script the wallet's `<0;1>` descriptor and the destination both
derive is counted once.

The wallet is given to `bmk plan` as it was given to `bmk scan`: each `--descriptor`, each file
with `--descriptor-file` and each extended public key with `--xpub`, read as `bmk scan` reads them
(one descriptor per line, Bitcoin Core's `listdescriptors` export, a generic JSON export, or the parts
of an account's `ur:crypto-account` code, one per line, as Locker Vault shows it to a watch-only
wallet; a key by the purpose of its origin). A descriptor of a file or of a key the scan was not given
is refused, by its file or its key. A report written by `bmk scan` before 0.1.4 read a plain `xpub`
as the four single-key types whatever its origin: `bmk plan` reads the key as the report records it. With the parts of a Locker Vault code in `vault.ur.txt`, and the
payment descriptor it shows beside its code as the destination:

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin \
  --descriptor-file vault.ur.txt --descriptor 'wpkh([fp/84h/0h/0h]xpub.../0/*)' --out facts.json
bmk scan --network bitcoin --facts facts.json \
  --descriptor-file vault.ur.txt --descriptor 'wpkh([fp/84h/0h/0h]xpub.../0/*)' --out report.json
bmk plan --report report.json --facts facts.json --network bitcoin --accept-partial-history \
  --descriptor-file vault.ur.txt --descriptor 'wpkh([fp/84h/0h/0h]xpub.../0/*)' \
  --destination 'wpkh([fp/84h/0h/0h]xpub.../0/*)' --fee-rate 2 --max-fee 2000 --out plan.json
```

With a device that shows its accounts as extended public keys with their origins (Krux, for one),
the keys go to all three commands, and the destination is the receive chain of the SegWit one, as
`bmk scan` writes it (`receive chain:`):

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin \
  --xpub '[fp/86h/0h/0h]xpub...' --xpub '[fp/84h/0h/0h]xpub...' --out facts.json
bmk scan --network bitcoin --facts facts.json \
  --xpub '[fp/86h/0h/0h]xpub...' --xpub '[fp/84h/0h/0h]xpub...' --out report.json
bmk plan --report report.json --facts facts.json --network bitcoin --accept-partial-history \
  --xpub '[fp/86h/0h/0h]xpub...' --xpub '[fp/84h/0h/0h]xpub...' \
  --destination 'wpkh([fp/84h/0h/0h]xpub.../0/*)' --fee-rate 2 --max-fee 2000 --out plan.json
```

## `bmk psbt`

```text
Write the PSBT of each transaction of a plan for a signer, with its QR parts

Usage: bmk psbt [OPTIONS] --plan <PATH> --signer <NAME> --out-dir <PATH>

Options:
      --plan <PATH>       The plan written by `bmk plan`
      --prev-txs <PATH>   The full previous transactions of the plan's inputs, one hex transaction per line, read from the same public server as the facts (`https://mempool.space/api/tx/TXID/hex`, for one) or from a node of your own (`bitcoin-cli getrawtransaction TXID`). Every input but a Taproot one needs its own: a signer proves the amount of a segwit v0 input only with it
      --facts <PATH>      The chain facts the plan was made from: the previous transactions they list are taken from them (those of bmk-facts esplora, light or wallet list every one), each held to its txid. With --prev-txs too, both are read
      --signer <NAME>     The signer: coldcard-q, coldcard-mk4, keystone-3-pro, passport, jade, seedsigner, krux, ngrave-zero, sparrow, bitcoin-core or locker-vault. It decides the PSBT version and the QR code written
      --out-dir <PATH>    The directory to write tx-N.psbt (binary), tx-N.psbt.txt (base64) and the QR parts in
      --policy <PATH>     A custodian's policy (custody-policy/1): the plan must hold to it, the policy and the plan each approved by their quorum, before anything is written
      --approvals <PATH>  The approvals of the policy and of the plan (lines written by bmk-custody approve)
      --log <PATH>        The custodian's audit log: each check and each step is appended to it
  -h, --help              Print help
```

The previous transactions come from the same server as the facts, or from a node of your own: see
[Migrating your outputs](../../MIGRATING.md). With `--policy`,
`--approvals` and `--log`, nothing is written unless the plan holds to the custodian's policy
([Custodian mode](../../CUSTODY.md)).

```
bmk psbt --plan plan.json --prev-txs prev.txt --signer coldcard-q --out-dir psbt/
```

| `--signer` | What it reads |
| --- | --- |
| `coldcard-q`, `krux` | BBQr parts (`tx-N.bbqr.txt`) |
| `keystone-3-pro`, `passport`, `jade`, `seedsigner`, `sparrow`, `locker-vault` | UR `crypto-psbt` parts (`tx-N.ur.txt`) |
| `ngrave-zero` | UR `sign-request` parts (`tx-N.ur.txt`), the PSBT in NGRAVE's signing request |
| `coldcard-mk4`, `bitcoin-core` | the file |

## `bmk finalize`

```text
Verify the signers' answers and hold the finalized transaction to the plan before broadcast

Usage: bmk finalize [OPTIONS] --plan <PATH> --psbt <PATH> --out <PATH>

Options:
      --plan <PATH>       The plan written by `bmk plan`
      --transaction <N>   Which transaction of the plan (tx-N) [default: 0]
      --psbt <PATH>       The PSBT `bmk psbt` wrote for it (tx-N.psbt)
      --answer <PATH>     A signer's answer (repeatable, one per cosigner): a PSBT file, base64 or hex, the transaction the signer finalized in hex or binary (a Coldcard's -final.txn), or UR or BBQr parts one per line
      --out <PATH>        Where to write the finalized transaction (hex), to broadcast through a public server or from a node of your own
      --policy <PATH>     A custodian's policy (custody-policy/1): the plan must hold to it, the policy and the plan each approved by their quorum, before anything is written
      --approvals <PATH>  The approvals of the policy and of the plan (lines written by bmk-custody approve)
      --log <PATH>        The custodian's audit log: each check and each step is appended to it
  -h, --help              Print help
```

Only the signatures of an answer are kept, each verified against a sighash the kit computes from
the plan; the transaction is then held to the plan (inputs, sequences, outputs, fee under the cap,
and the txid the plan fixed when every input is segwit). Any difference refuses it, and nothing is
written. An answer the signer finalized, as Bitcoin Core does unless told not to, is taken too: the
signatures of its final scriptSig and witness are taken out and verified like the others, and the
final fields themselves are rebuilt by the kit from its own PSBT. So is the transaction a signer
gives back once its signatures are complete (a Coldcard's `-final.txn`, the hex of a Coldcard Q's QR
code, Sparrow's `.txn`): it must be the plan's once its scriptSigs and witnesses are set aside, and
only its verified signatures are kept. The kit's own PSBT (`--psbt`) is made again from the plan:
the file lends only the previous transactions it carries, each held to the plan's outpoint, amount
and script, and any signature or final field in it is never read, so that a signed answer given in
its place adds nothing a check did not see.

The last line says where to broadcast the transaction: through a public server (its broadcast page,
`https://mempool.space/tx/push` on bitcoin, or its API, with the command that posts the file
`--out` wrote, quoted for the shell), or from a node of your own; it names the transaction when the
plan has several, and says that the server answers the txid printed above, any other answer, or
none, meaning that it was not sent.

```
bmk finalize --plan plan.json --psbt psbt/tx-0.psbt --answer signed.psbt --out tx.hex
```

## `bmk after`

```text
Verify on chain, from a report before and a report after, that the migration happened

Usage: bmk after [OPTIONS] --plan <PATH> --before <PATH> --after <PATH>

Options:
      --plan <PATH>            The plan written by `bmk plan`
      --before <PATH>          The report `bmk scan` wrote before the migration (the one the plan was made from)
      --after <PATH>           A report `bmk scan` wrote after the migration's transactions confirmed, of the same wallet: every descriptor, key and address list scanned before, and the destination
      --min-confirmations <N>  The confirmations each planned output needs, from 1 to 10,000 [default: 6]
      --earlier-plan <PATH>    A plan this one was made again from (repeatable, newest first): the migration is then checked across its versions, each transaction counted in whichever version of it arrived
      --finalized <PATH>       A transaction `bmk finalize` wrote (repeatable): it fixes the txid of the planned transaction whose inputs it spends, which a transaction with a legacy input has no other way to know
      --facts-after <PATH>     The chain facts the report after was computed from: the check then says, for a transaction still waiting, whether their server knows it in its mempool, and counts as arrived a planned transaction they show confirmed whose outputs were spent since
      --json                   Write the check as JSON on the standard output, as the local API answers it
  -h, --help                   Print help
```

Read the facts again once the transactions have confirmations, scan the same wallet (every input
scanned before, and the destination), then:

```
bmk after --plan plan.json --before report.json --after report-after.json --min-confirmations 6
```

One line per check (`ok` or not), each naming its transaction (`tx-N`), then the outputs and sats per
level before and after. A report after of another network than the plan's, or that does not scan an
input the report before scanned, is refused (exit 3). A payment to a script the plan migrated raises
an alert: that address shows its key, move what it receives too. A planned transaction whose inputs
another transaction spent will not arrive: its outputs say so, instead of counting their
confirmations; when no version of the plan made that transaction and nothing pays its addresses, an
`ALERT:` line names its inputs. A report read from a partial history adds a `note:` line. Exit 0 when
complete, 7 when not complete yet (run it again later), 8 on an alert (act now).

`--finalized` gives the transactions `bmk finalize` wrote: a transaction with a legacy input is then
found at its txid; without it, its outputs must be paid by one transaction at their planned places.
`--facts-after` gives the facts the report after was read from: for a transaction still waiting, it
says whether their server knows it in its mempool. `--json` writes the check on the standard output
as the local API's `after` answers it.

When the plan was made again from earlier plans (`bmk plan --earlier-plan`), give them here too,
newest first, with the plan last made and the report it was made from: each transaction counts in
whichever of its versions arrived; the outputs it spends must be gone, and those another version
spends unless the newest plan keeps them; and the migration is complete when each transaction arrived
in one of its versions, confirmed enough, and nothing else moved. The versions replaced by one that arrived are named, output by output.

```
bmk after --plan plan-3.json --earlier-plan plan-2.json --earlier-plan plan-1.json \
  --before report-3.json --after report-after.json
```

## `bmk vectors`

```text
Run the BIP 362 test vectors

Usage: bmk vectors [OPTIONS]

Options:
      --reference <PATH>  Path to test_vectors.json of the BIP 362 reference implementation
  -h, --help              Print help
```

Without `--reference`, it runs the vectors of the BIP 362 text and the 145 vectors of the reference
implementation that the program carries, and says how many ran and failed: a quick check of a
download or a build.

```
bmk vectors
```
