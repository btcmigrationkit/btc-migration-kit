# Migrating your outputs

This guide takes you from a report of `bmk scan` (see [GUIDE.md](GUIDE.md)) to outputs moved to
fresh addresses and checked on chain, on the command line. The kit plans the transactions, writes
them unsigned for your own signer, checks what the signer returns, and checks the result once
confirmed. It never holds a key and never signs: you sign on your signer. Nothing to install but the
kit: the chain is read through a public server, the Esplora of mempool.space by default, which sees
your wallet's addresses; a node of your own is an option, for privacy. The command line never
broadcasts: you send the transaction through that server, or from your node. The app
([Migrate a wallet](guide/migrate-a-wallet.md)) takes you through the same steps, and sends the
transaction for you once you confirm.

Moving an output to a fresh address puts it behind a key the chain has never shown: until it is
spent, the chain shows only a hash of that key. What this does not do: the old key stays shown, and
the fresh address shows its own key the day it is spent.

## 1. What you need

* The report of your wallet, and the facts file it was read from: by default from a public server
  (`bmk-facts esplora`, below), or from a server or a node of your own. The plan proves each
  destination fresh from those facts (see below).
* A destination: a ranged descriptor of your wallet that hides its key behind a hash (`wpkh`,
  `sh(wpkh)`, `wsh`, `sh(wsh)` or `pkh`), scanned in the same report so that the facts cover its
  window: another account, or the receive chain (`.../0/*`) of the wallet's own `<0;1>` descriptor,
  given on its own beside it (the scripts both derive are counted once). `tr()` is refused: a Taproot
  output shows its key as soon as it is paid.
* The full previous transaction of each output to move, except for Taproot outputs: a signer proves
  each amount with it. The same server gives it (section 3); so does a node of your own.

## 2. Plan

Read the facts from the public server, then scan the same wallet, each descriptor given on its own
(the destination too):

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin \
  --descriptor 'tr([fp/86h/0h/0h]xpub.../0/*)' --descriptor 'wpkh([fp/84h/0h/0h]xpub.../0/*)' \
  --out facts.json
bmk scan --network bitcoin --facts facts.json \
  --descriptor 'tr([fp/86h/0h/0h]xpub.../0/*)' --descriptor 'wpkh([fp/84h/0h/0h]xpub.../0/*)' \
  --out report.json
```

The server sees the addresses of the wallet and can link them (`--allow-remote` says you accept
that). Then the plan:

```
bmk plan --report report.json --facts facts.json --network bitcoin \
  --descriptor 'tr([fp/86h/0h/0h]xpub.../0/*)' \
  --destination 'wpkh([fp/84h/0h/0h]xpub.../0/*)' --fee-rate 4 --max-fee 20000 \
  --accept-partial-history --out plan.json
```

A wallet given as a file (`--descriptor-file`: one descriptor per line, Bitcoin Core's
`listdescriptors` export, a generic JSON export as a Coldcard or a Passport writes it, or the parts of
an account's `ur:crypto-account` code as Locker Vault, Jade, Keystone or SeedSigner shows it, one per
line; one file per code) is given the same way to all three commands, and
[Where do I find my descriptor or xpub?](guide/find-your-public-data.md) gives each device's way;
`bmk plan` reads the file as `bmk scan` does. A device's export shows neither its keys nor its
descriptors: `bmk scan` writes each descriptor it read, whole (`read:`), and each chain of a `<0;1>`
one (`receive chain:`, `change chain:`). The destination is one of them, or the receive chain written
under one, of a type that commits to a hash (not `tr`); with a partial history, a chain of a
descriptor of the file needs no `--descriptor` of its own, the plan counts its addresses again from
the file and the facts:

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin \
  --descriptor-file vault.ur.txt --out facts.json
bmk scan --network bitcoin --facts facts.json --descriptor-file vault.ur.txt --out report.json
bmk plan --report report.json --facts facts.json --network bitcoin \
  --descriptor-file vault.ur.txt \
  --destination 'wpkh([fp/84h/0h/0h]xpub.../0/*)' --fee-rate 2 --max-fee 2000 \
  --accept-partial-history --out plan.json
```

A wallet given as extended public keys (`--xpub`, as Krux shows them, with their origins) is given the
same way to all three commands too, and `bmk plan` reads each key as `bmk scan` does: a key whose
origin's purpose names a script type (`44h` `pkh`, `49h` `sh(wpkh)`, `84h` `wpkh`, `86h` `tr`) as
that type only, so the server is asked about those scripts and their neighbours, not about four types.
The destination is the receive chain `bmk scan` writes under the SegWit key:

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin \
  --xpub '[fp/86h/0h/0h]xpub...' --xpub '[fp/84h/0h/0h]xpub...' --out facts.json
bmk scan --network bitcoin --facts facts.json \
  --xpub '[fp/86h/0h/0h]xpub...' --xpub '[fp/84h/0h/0h]xpub...' --out report.json
bmk plan --report report.json --facts facts.json --network bitcoin \
  --xpub '[fp/86h/0h/0h]xpub...' --xpub '[fp/84h/0h/0h]xpub...' \
  --destination 'wpkh([fp/84h/0h/0h]xpub.../0/*)' --fee-rate 2 --max-fee 2000 \
  --accept-partial-history --out plan.json
```

The fee rate is in sat/vB, a whole number or a decimal (`--fee-rate 0.5`), at least 0.1: Bitcoin
Core relays from 0.1 sat/vB by default since its version 29.1 (`minrelaytxfee`, 100 sat/kvB). A
node that keeps the older default does not relay a transaction below 1 sat/vB, and a miner may not
take it.

How the destination is proven fresh depends on the facts. A server's facts hold a partial history:
the plan takes the server's index as proof when you add `--accept-partial-history`, and only when the
server was asked about each script of the wallet and its neighbour scripts, about exactly the
scripts the scan derived, and no extended public key of the destination was declared disclosed. The
destination index is then past the last index its own chain used, and neither its address, nor another
form of its key, nor the key itself, appears in a transaction the server listed. The risk you accept:
a server can leave a transaction out, so the destination is new as far as that server knows. The
plan records which proof it used. Facts read from a node of your own in the `full` mode hold the
complete history: the destination is then checked against the whole chain, with no option to add.

The facts and the scan read each chain far enough for the plan: past the wallet's highest used index,
one address for each script that holds coins, whatever the gap limit. A plan that still needs an
address the server was not asked about is refused: read the facts and scan again with a larger
`--gap-limit`, the same for both.

Whatever the history, the new addresses follow the last one the destination's own chain used, so a
wallet that reads 20 unused addresses past the last used one (BIP 44's gap limit, what most wallets
and a restore of the seed do) finds them. An index that another descriptor of the wallet used with
the same keys (the same chain under another script type) is not new either: the plan goes past it,
and refuses a destination whose first new address would then have 20 unused ones or more before it
on its chain. An address that a transaction waiting in the mempool pays is not new either (see
below).

The destination is of the script type its account's path names: `pkh` on `m/44h/...`, `sh(wpkh)` on
`m/49h/...`, `wpkh` on `m/84h/...`. Another type on that path is refused, since neither the wallet
nor a restore of the seed looks for it there; take a descriptor of the account's own type, or of
another account of the wallet. So is a destination whose origin names one of these purposes off its
account's receive or change chain (`[fingerprint/84h/0h/0h]xpub/*` one level short, or `/7/*`): a
wallet derives `m/84h/0h/0h/0/*` and `m/84h/0h/0h/1/*` only.

What moves and in what order: outputs at `EXPOSED_AT_REST` first, then `UNDETERMINED`, every output
of one script together (spending one shows the key of the others). What stays: outputs at
`EXPOSED_ON_SPEND`, outputs of 10,000 sats or less (they may carry an inscription; `--include-small`
moves them) and outputs no descriptor derives. Read through a server, every output whose spend no
server showed is `UNDETERMINED`, the coins already on your destination's own chain included:
`--keep-undetermined` keeps them where they are, each listed among the kept with the reason
`undetermined`, and moves only the outputs whose key the facts show, as the app does by default.
A small output left on an address whose other outputs move is exposed at rest once the transaction shows the address's key: `bmk plan` names it when the
facts do not show that key yet, and `bmk after` expects that level for it. Each migrated script gets
its own fresh destination index, checked in the facts: no history and no published key. The fee is computed on an upper bound
of the signed weight, and no transaction pays more than `--max-fee`. The largest output pays it;
what that output cannot pay and stay at or above the dust threshold, the next largest pays. The
outputs that pay come last in the transaction, so that the first sat of each input, where an
inscription sits, stays in a new output; when the fee is too large for that, `bmk plan` names the
inputs whose first sat goes to the fee.

A wallet with many addresses may need more than one transaction: one for everything would weigh
more than the 400,000 weight units a node relays, or spend scripts holding more than the 2,500
signature operations a node relays in one transaction (Bitcoin Core's `MAX_TX_LEGACY_SIGOPS`: one
for each P2PK or P2PKH output, one per key of a bare or P2SH multisig), and no node would take it.
The plan then makes several, in order, each within both limits, every output of a script in the same
one; `bmk plan` says how many and why. Sign, finalize and broadcast each one (`tx-0`, `tx-1`, ...); `bmk after`
checks them all.

Each transaction's lock time is the height of the facts' tip, as Bitcoin Core, Sparrow and Electrum
set it: the transaction is valid from the next block, and a miner who mines the tip again cannot
take it with it. The plan's context records it (`lock_time`).

Moving several addresses in one transaction tells the chain they belong together, for anyone to see
from then on: `bmk plan` says so for each transaction that spends more than one address. Read
through a server, a public one included, no output can be shown safe to leave, so every address that
holds coins moves and the whole wallet goes together. With BIP 329 labels (`--labels
labels.jsonl`), a transaction that spends outputs of several labels links them: the plan warns, and
`--per-cluster` makes one transaction per label instead.

Facts read through an Esplora or an Electrum server also name the outputs that a transaction
waiting in the server's mempool already spends (`mempool_spends`), and `bmk plan` says which of them
it spends again. A payment you made that still waits would be replaced by the plan at a higher fee,
and would not happen: wait until it confirms, then read the facts again. The migration's own
transaction, still waiting, is replaced on purpose by a plan made again at a higher rate, but only if
that plan pays at least the waiting transaction's fee plus 0.1 sat/vB of its own size, at a higher
rate: what Bitcoin Core 32.1 asks of a replacement (rules 3 and 4 of `src/policy/rbf.cpp`; a node
older than 29.1 asks 1 sat/vB). When the facts give the waiting fee and size (the server's waiting
transaction spends the wallet's outputs only), `bmk plan` says whether it replaces it, and the rate
that would; otherwise it gives the rule. A transaction waiting that spends the outputs of the one
replaced would ask its fee too.

Those facts also name the unused addresses of each chain that a transaction waiting in the mempool
pays (`mempool_pays`): a migration made earlier and not confirmed yet, or a payment to you. The plan
counts them as used, so two plans made one after the other to the same destination never pay the
same address, unless the second replaces the first. Facts read from a node's blocks (`bmk-facts
full`), or by a wallet of Bitcoin Core (`bmk-facts wallet`), say nothing of the mempool: `bmk plan`
says so, and a migration still waiting must confirm before the next plan.

Making the plan again once one of its transactions was sent (to raise the fee of one that waits, or
to plan the rest when only part of a plan was signed), give it the plans made before, one
`--earlier-plan` each (`earlier_plans` in the API; the app passes every version it made). Read
through a server, the outputs the migration itself paid are `UNDETERMINED` like any other, and
without the earlier plans the new plan would move them again, at a fee, linking the new addresses.
With them, every output on an address a transaction of the earlier plans pays stays where it is,
listed among the kept with the reason `paid_by_this_migration`, whichever transaction paid it; the
rest is planned as always, a replacement at the addresses of the transaction it replaces. Each
earlier plan must hold its digest and be of the same network.

The plan is a JSON file with its own digest: a changed plan is refused by every later step. Read it
before going on: the outputs moved, the outputs kept and why, each fee.

## 3. Write the PSBTs for your signer

```
bmk psbt --plan plan.json --facts facts.json --signer coldcard-q --out-dir psbt/
```

Every input but a Taproot one needs its full previous transaction: a signer proves a segwit v0
input's amount with it, and the kit proves a legacy input's. `--facts` takes them from the facts the
plan was made from, each checked against its txid; the facts of `bmk-facts esplora`, `light` and
`wallet` list every one. Otherwise, give them in a file, one hex transaction per line, here read
from a public server (with a node of your own, `bitcoin-cli getrawtransaction` gives each one):

```
for t in $(jq -r '.transactions[].inputs[].outpoint | split(":")[0]' plan.json | sort -u); do
  curl -s "https://mempool.space/api/tx/$t/hex"; echo
done > prev.txt
bmk psbt --plan plan.json --prev-txs prev.txt --signer coldcard-q --out-dir psbt/
```

For each transaction of the plan, `psbt/` receives `tx-N.psbt` (binary), `tx-N.psbt.txt` (base64) and, for a
signer that reads QR codes, the parts to show it:

| `--signer` | What it reads |
| --- | --- |
| `coldcard-q`, `krux` | BBQr parts (`tx-N.bbqr.txt`) |
| `keystone-3-pro`, `passport`, `jade`, `seedsigner`, `sparrow`, `locker-vault` | UR `crypto-psbt` parts (`tx-N.ur.txt`) |
| `ngrave-zero` | UR `sign-request` parts (`tx-N.ur.txt`), the PSBT in NGRAVE's signing request |
| `coldcard-mk4`, `bitcoin-core` | the file |

Every PSBT is version 0 (Bitcoin Core writes version 2, which part of the signers do not read), with
the derivations of the inputs and of the destination, so that the signer can recognise the change
as yours. Those derivations start at the master key's fingerprint: an extended key below the master
given without its origin `[fingerprint/path]` (a `zpub` pasted alone) is refused before anything is
written, since a signer that holds the seed would find no key of its own and sign nothing. Give the
descriptor your wallet exports, which carries the origin, then scan and plan again (the facts stay
valid). For Keystone, Passport, Jade and SeedSigner the QR format is the vendors' documented one,
for the NGRAVE ZERO the one NGRAVE publishes (NBCR-2023-003: the PSBT in a `sign-request`, the coin
identity secp256k1 and SLIP-44 type 0, or 1 on a test network, a request-id made of the PSBT's
SHA-256, no derivation path, since the PSBT carries each input's), and for Locker Vault the one its
code reads (not published); none has yet been tried on the devices themselves.

Locker Vault signs on Bitcoin's main network only, for the accounts `m/84h/0h/0h` (P2WPKH) and
`m/86h/0h/0h` (P2TR) of its recovery phrase: the first address of each by its address alone, and any
other address of their receive and change chains, up to index 999, by the derivation the PSBT gives
for it, as the kit writes it. It reads the PSBT only as the parts of a UR code, shown to its camera
(Sign, then Start QR Scanner): no file.

## 4. Sign, then finalize

Sign `tx-N.psbt` on your signer, and bring its answer back: a file, base64, hex, or the UR or BBQr
parts it shows, one per line, as the signer wrote it: finalized or not. Bitcoin Core, for one,
finalizes unless asked not to (`walletprocesspsbt` with `finalize=false`); the kit then takes the
signatures out of the final witness and verifies each one like the others. A signer that completes
the signatures may give back the transaction itself rather than a PSBT: a Coldcard does, by QR code
and as `-final.txn` on its card. That is an answer too, in hex or binary, as one QR code of hex, or
as BBQr parts of type `T` or UR parts of type `bytes`, or NGRAVE's `sign-response`, whose signature
is the PSBT or the transaction. Then:

```
bmk finalize --plan plan.json --psbt psbt/tx-0.psbt --answer signed.psbt --out tx.hex
```

What each signer gives back, as its own code shows it (read on 2026-12-13; not yet tried on the
devices themselves):

| `--signer` | What it gives back | Source |
| --- | --- | --- |
| `coldcard-q` | Once the signatures are complete, the transaction: by QR, one code of hex up to 920 bytes, else BBQr parts of type `T`; on microSD, `-final.txn` in hex beside `-signed.psbt`, or `<txid>.txn` alone when it deletes the PSBTs. Short of complete (a first cosigner), the PSBT: one code of hex, or BBQr parts of type `P` | [Coldcard firmware](https://github.com/Coldcard/firmware/blob/182bcbcf5425afc5b2a2e4ca2af40fa75e0b2573/shared/auth.py), `shared/auth.py` (`done_signing`, `_save_to_disk`) and `shared/utils.py` (`HexWriter`) |
| `coldcard-mk4` | The same files on microSD, and no QR code; by NFC, the transaction in binary | the same, and `shared/nfc.py` (`share_signed_txn`) |
| `keystone-3-pro` | The signed PSBT, UR `crypto-psbt`, never finalized | [keystone3-firmware](https://github.com/KeystoneHQ/keystone3-firmware/blob/4237f81bccaf325daf3cb682d938aa76869ac14f/rust/rust_c/src/bitcoin/psbt.rs), `rust/rust_c/src/bitcoin/psbt.rs` (`btc_sign_psbt_dynamic`) |
| `passport` | By QR, the signed PSBT, UR `crypto-psbt`; on microSD, `-signed.psbt` and, once the signatures are complete, `-final.txn` in hex | [passport2 v2.4.0](https://github.com/Foundation-Devices/passport2/tree/v2.4.0/ports/stm32/boards/Passport/modules/flows), `sign_psbt_qr_flow.py` and `sign_psbt_microsd_flow.py` |
| `jade` | The signed PSBT, UR `crypto-psbt`, never finalized | [Jade 1.0.42](https://github.com/Blockstream/Jade/blob/1.0.42/main/qrmode.c), `main/qrmode.c` (`parse_sign_display_bcur_psbt_qr`) |
| `seedsigner` | The signed PSBT cut down to its signatures, UR `crypto-psbt`; a Taproot input comes back with its final witness | [SeedSigner 0.8.8](https://github.com/SeedSigner/seedsigner/blob/0.8.8/src/seedsigner/models/psbt_parser.py), `models/psbt_parser.py` (`trim`) and `models/encode_qr.py` |
| `krux` | The signed PSBT in the form it read (BBQr `P`, UR `crypto-psbt`, base64); on SD, `-signed.psbt` | [Krux v26.11.0](https://github.com/selfcustody/krux/blob/v26.11.0/src/krux/psbt.py), `src/krux/psbt.py` (`sign`, `psbt_qr`) |
| `sparrow` | Once the signatures are complete, the transaction: by QR, UR `bytes` (its default), BBQr `T` or hex; as a file, `.txn` in hex. Before, the PSBT, UR `crypto-psbt` | [Sparrow 2.5.7](https://github.com/sparrowwallet/sparrow/blob/2.5.7/src/main/java/com/sparrowwallet/sparrow/transaction/HeadersController.java), `HeadersController.java` (`showTransaction`, `saveFinalTransaction`) |
| `bitcoin-core` | `walletprocesspsbt`: the PSBT, finalized unless `finalize=false`, and from version 26 the transaction's `hex` once complete | [Bitcoin Core 26.0 release notes](https://github.com/bitcoin/bitcoin/blob/master/doc/release-notes/release-notes-26.0.md), `src/wallet/rpc/spend.cpp` |
| `ngrave-zero` | A UR `sign-response`, its signature the signed PSBT; NGRAVE's own example of a Bitcoin answer carries the finalized transaction there instead | [NBCR-2023-003](https://github.com/ngraveio/Research/blob/main/papers/nbcr-2023-003-sign.md), section III-1, and [ur-registry](https://github.com/ngraveio/ur-registry/tree/main/ur-packages/sign-request-response) (`SignResponse.ts`), read on 2026-12-14; the device's firmware is not published |
| `locker-vault` | The signed PSBT, every field of the request kept and its signatures added, never finalized: UR `crypto-psbt`, its parts shown in a loop | Locker Vault's code (not published), read on 2026-12-14 |

The kit reads every one of these forms. A transaction is decoded only as one whole transaction of at
most 4,000,000 bytes; it must be the plan's once its scriptSigs and witnesses are set aside, and only
its signatures are kept, each verified as below.

Nothing of the answer is kept but its signatures, and each one is verified against a sighash the kit
computes from the plan; with several cosigners, give one `--answer` each. The transaction is then
held to the plan: its inputs, sequences and outputs are the plan's, its fee is under the cap, and,
when every input is segwit, its txid is the one the plan fixed before signing. Any difference
refuses it, and nothing is written.

## 5. Broadcast

Send the transaction through the same server: it answers with the transaction's id, which must be
the txid `bmk finalize` printed; any other answer, or none, means it was not sent. `bmk finalize`
prints this command with the file it wrote (`--out`), quoted for the shell, and names the transaction
when the plan has several; `-sS` keeps curl quiet but for its own errors, so that a failed connection
is not read as an empty answer.

```
curl -sS --data "$(cat tx.hex)" https://mempool.space/api/tx
```

The page [mempool.space/tx/push](https://mempool.space/tx/push) takes the same hex, pasted. From a
node of your own, test it first, then send it:

```
bitcoin-cli testmempoolaccept "[\"$(cat tx.hex)\"]"
bitcoin-cli sendrawtransaction "$(cat tx.hex)"
```

## 6. Check after the migration

Once the transactions have confirmations, read the facts again from the same source, scan the same
wallet (every descriptor, key and address list scanned before, and the destination), and compare:

```
bmk after --plan plan.json --before report.json --after report-after.json --min-confirmations 6 \
  --finalized tx.hex --facts-after facts-after.json
```

A report after of another network than the plan's, or one that does not scan every input the report
before scanned, is refused (exit 3): a report that never looked at the migrated scripts would show
them empty and hide a deposit. `--min-confirmations` takes 1 to 10,000. `--finalized` (repeatable)
gives the transactions `bmk finalize` wrote: for a transaction with a legacy input, whose txid is
known only once signed, it fixes where its outputs must arrive; without it, they must be paid by one
transaction at their planned places. `--facts-after` gives the facts the report after was read
from: for a transaction still waiting, the check says whether the server knows it in its mempool,
or knows none (broadcast it again, or through another server); and a planned transaction they show
confirmed counts as arrived at its block even once you spent its outputs, which the report after,
holding only what is unspent, no longer shows. Give them when you check after spending the migrated
coins: without them, the check cannot tell your own later spend from a transaction that took the
old outputs elsewhere, and alerts. `--json` writes the check as the local API answers it.

The exit code tells what to do: 0 complete; 7 not complete yet (a transaction waits for a block or
for more confirmations: run the check again later); 8 an alert, to act on now (a payment to a
migrated script, or planned inputs spent by a transaction no version of the plan made, which the
check names with `ALERT:`). Each line names its transaction (`tx-N`). A report after read from a
partial history adds a `note:` line: no deposit, and each output gone, hold only as far as its
server knows.

It checks that each planned output arrived with its script and amount and enough confirmations,
that each spent output is gone, that each kept output did not move and kept its level, gives the
totals per level before and after, and raises an alert for any payment to a script the plan
migrated: that address shows its key, move what it receives too. Run it again later to watch those
scripts. A planned transaction whose inputs another transaction spent will not arrive: its outputs
say so, and name a transaction that pays the same address in their place when the report shows
one, instead of counting confirmations.

A migration whose plan was made again is checked across its versions: give the plan last made with
the report it was made from, and the plans before it with `--earlier-plan`, newest first (as the
app does with every version it made):

```
bmk after --plan plan-3.json --earlier-plan plan-2.json --earlier-plan plan-1.json \
  --before report-3.json --after report-after.json
```

Each transaction counts in whichever of its versions arrived; the outputs that version spends must
be gone, and those another version spends unless the newest plan keeps them; and the migration is
complete when each transaction arrived in one of its versions, with enough confirmations, and nothing
else moved. A version replaced by one that arrived is named, output
by output, with the transaction that spent its inputs.

## Trying it on test data

The kit's end-to-end vectors ([vectors/migration/](../vectors/migration/README.md)) hold thirteen
complete migrations on synthetic facts with test keys, each step's inputs and outputs: replay one by
hand to see every file the commands read and write.
