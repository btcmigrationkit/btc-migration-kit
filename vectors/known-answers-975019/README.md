# Known answers at block 975,019

Real outputs of Bitcoin's main network, each with the level BIP 362 (version 0.8.1) gives it at
block 975,019 (`0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6`, 2026-11-08
04:25:07 UTC). That block is the block of the exposure census the site shows
(`web/data/exposure-census.json`), taken from the UTXO set at that block joined to the tables of
[btc-exposure-index](https://github.com/duncan0k/btc-exposure-index), published under CC0-1.0.

The census counts; it names no output. This set names some: 103 outputs of 40 scripts, chosen to cover every output
type and every level the chain can show, reused scripts, scripts spent and paid again, and outputs
spent only after the block. It is small on purpose: it shows that the kit judges real outputs as
BIP 362 says, it does not measure the chain.

## The files

| File | What it holds |
| --- | --- |
| `selection.json` | The scripts chosen, each with why it is in the set. |
| `facts-975019-mempool.space.json` | The facts (`chain-facts/1`) of every kept script, read from mempool.space as the chain stood at block 975,019. |
| `facts-975019-blockstream.info.json` | The same, read from blockstream.info. The two differ only in their `source` and `provenance`. |
| `index-975019.json` | Each hash-committed script looked up in btc-exposure-index. |
| `known-answers.json` | Every output unspent at the block, with its type, value, height, level, the level if the history were complete, the census's bucket, and the block of its first spend since, as read on the day of the reading; then the scripts with the grounds of their level, and the scripts left out, with why. |
| `refetch.mjs` | Reads everything again from the chain (below). |
| `refetch.test.mjs` | Its parts that need no network, run by the CI. |
| `SHA256SUMS` | The SHA-256 of every other file. |

`crates/bmk-sources/tests/known_answers_975019.rs` replays the set offline: from the facts of either
server, the kit must give every output its known level, and, the history taken as complete, the
level a complete history would give.

## What the set covers

| Type (kit's name) | Scripts | Outputs | `EXPOSED_AT_REST` | `UNDETERMINED` | `EXPOSED_ON_SPEND` if the history were complete | Spent since the block |
| --- | --- | --- | --- | --- | --- | --- |
| P2PK (`p2pk`) | 6 | 8 | 6 | 2 | 0 | 0 |
| Bare multisig (`p2ms`) | 2 | 2 | 1 | 1 | 0 | 0 |
| P2PKH (`p2pkh`) | 8 | 20 | 16 | 4 | 2 | 4 |
| P2SH (`p2sh`) | 3 | 5 | 2 | 3 | 3 | 0 |
| P2WPKH (`p2wpkh`) | 8 | 9 | 1 | 8 | 4 | 4 |
| P2WSH (`p2wsh`) | 4 | 5 | 2 | 3 | 1 | 2 |
| P2TR (`p2tr`) | 5 | 19 | 7 | 12 | 0 | 1 |
| Other witness versions (`witness_unknown`) | 3 | 12 | 0 | 12 | 0 | 7 |
| No standard form (`nonstandard`) | 1 | 23 | 0 | 23 | 0 | 0 |
| **All** | **40** | **103** | **35** | **68** | **10** | **18** |

Among them: reused scripts (spent at or below the block and holding a later payment), scripts spent
and paid again, outputs created in block 975,019 itself, outputs spent only after the block, a P2PKH
script exposed through another output type (the key of block 7, shown by its coinbase's P2PK
output), the one P2PK output of the UTXO set whose key is hybrid and valid, P2PK and bare multisig
outputs without a valid key, a Taproot output key that is not a point, BIP 173's examples of witness
versions 1, 2 and 16, and the 23 outputs of the malformed P2PKH script of 2011. `selection.json` says
why each script is in.

`NOT_EXPOSED` is in no row: BIP 362 keeps it for output types that ask, on every spending path, for a
signature scheme other than ECDSA or Schnorr over secp256k1, and no such type exists on the chain.

## How each level was established

`refetch.mjs` writes the rules itself, without the kit's code, so that the kit is held to answers it
did not compute:

* P2PK, bare multisig and P2TR: `EXPOSED_AT_REST` when the output script holds a valid public key
  (an SEC key on the curve, a hybrid key only with the parity of y in its prefix; an x-only key of
  a point), `UNDETERMINED` when it holds none.
* Other witness versions and lengths, and scripts of no standard form: `UNDETERMINED`.
* P2PKH, P2WPKH, P2SH and P2WSH: `EXPOSED_AT_REST` when the facts show, at or below the block, a
  spend of the script itself or a key it commits to (read from P2PK and bare multisig outputs, whole
  `scriptSig` pushes and whole witness items); otherwise `UNDETERMINED`, as BIP 362 asks when the
  history is partial, and an Esplora server's history is partial: it is indexed by script.
* `level_if_history_complete` is the level the same facts give when their history is complete:
  `EXPOSED_ON_SPEND` for a hash-committed output without evidence, but only where btc-exposure-index
  holds no record for its script (below); `null` where that is not established.
* `census` is the bucket of the census the site shows: `visible`, `spend` or `unknown`. It follows
  the level, but for the P2PK output whose key is hybrid and valid: BIP 362 counts that key, the
  census's curve check, which takes the prefixes 02, 03 and 04 only, does not.

## Judged as the chain stood at the block

An Esplora server answers for its tip, not for a block. The kit reads each script's whole confirmed
history, entry by entry with its block, and `bmk-facts esplora --height 975019` leaves out every
entry above block 975,019, as it leaves out one above the tip: the transactions kept are those of
the chain up to that block, and an output spent later is unspent in the facts. The block's hash is
checked against both servers and against the census. `refetch.mjs` then checks that the unspent
outputs the kit lists follow from the transactions it lists, and asks mempool.space, output by
output, whether each was spent since and in which block (`later_spend_height`): never at or below
the block. Of the witness version 1, 2 and 16 outputs of the set, BIP 173's examples, seven were
taken since by one transaction of 24,313 inputs in block 980,010; read at the block, they are
unspent, and that transaction is not in the facts.

## The two servers

Both servers were read with the kit's own Esplora reader, each transaction checked against its txid
and by a Merkle proof against its block header. A script is kept only when both give the same
transactions and the same unspent outputs, to the byte. On 2026-12-15, both servers gave the same facts for all 40 scripts: none was left out, and `excluded` in `known-answers.json` is empty. The facts of block 975,019 were read in 705 requests from each server.

## btc-exposure-index

The census was computed from the snapshot of btc-exposure-index at block 975,019, an archive of
33.6 GB. This set does not use the archive: it asks the index's public lookup service
(`https://data.ark0.si/lookup/script/<scriptPubKey>`, one request a second), which answers at its
latest height, above the block (block 980,287 when read). So:

* a script the index holds no record for had no key or script disclosed through that height, so none
  through block 975,019 either, within the limits the index documents (section 11.2 of its
  `docs/extraction-rules.md`): that is what `EXPOSED_ON_SPEND` under a complete history rests on;
* a script the index holds a record for is kept only when the facts explain it: a disclosure at or
  below the block, or the script's own spend after it; then the level under a complete history is
  left `null`, as a disclosure elsewhere at or below the block is not ruled out;
* a script with a disclosure at or below the block in the facts and no record in the index would be
  left out as a disagreement.

## Read it again

From the root of the repository, with node 20 or later and curl:

```
cargo build --locked --release -p bmk-sources --bin bmk-facts
node vectors/known-answers-975019/refetch.mjs
```

It reads both servers side by side, one request a second to mempool.space and one every six seconds
to blockstream.info, which serves 700 requests an hour to a client without a key, so a reading takes
about two hours, most of it on blockstream.info. It writes what it read into `target/known-answers-975019/` and compares it
with the files here: exit 0 when the facts, the outputs and the levels are the same, 1 when one
differs (the later spends and the day of the reading are not compared: they change), 4 when a
server failed. `--write` writes the files here instead, and `--sums` writes `SHA256SUMS` again.

One script by hand, read and scanned with the kit, for example the coinbase of block 1:

```
bmk-facts esplora --esplora https://mempool.space/api --network bitcoin --height 975019 \
    --allow-remote --no-neighbours --request-interval 1000 \
    --descriptor 'raw(410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac)' \
    --out facts.json
bmk scan --network bitcoin --facts facts.json \
    --descriptor 'raw(410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac)' \
    --out report.json
```

## Limits

* A sample, not a measure: the outputs were chosen to cover types and cases, not drawn at random.
  The census's figures are not checked by it.
* The history is partial: no hash-committed output is `EXPOSED_ON_SPEND` from these facts alone.
  That level is given for a complete history, and rests on the index's absence of a record, within
  the index's own limits; a full reading of the chain at the block (`bmk-facts full`) would establish
  it.
* The rules of `refetch.mjs` find a key published by another output type only among the
  transactions of the set's scripts: the P2PKH script of block 7's key is exposed by the coinbase of
  block 7 because that P2PK output is in the set too.
* Some cases the chain holds are not in the set: a P2PK output with a compressed key, a bare multisig
  with several valid keys, a P2SH-P2WPKH or a P2WSH script whose key or script was disclosed by
  another script only.
* Both servers saw every script asked. They are public outputs of the chain; the set says nothing of
  who holds them.
