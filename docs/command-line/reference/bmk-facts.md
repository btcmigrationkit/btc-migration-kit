# bmk-facts

`bmk-facts` writes the chain facts that `bmk scan` reads (format `chain-facts/1`, see
[FACTS-FORMAT.md](../../FACTS-FORMAT.md)). It is the kit's only program that opens a connection, and
it connects only to the address you give it. Below is its help (`bmk-facts --help`), as this
version prints it, then each mode.

## `bmk-facts`

```text
bmk-facts: writes the chain facts that `bmk scan` reads, from the source you choose: a public server, or your own node or server.

  bmk-facts light  --electrum HOST:PORT --network N INPUTS --out PATH
                   [--gap-limit N] [--no-neighbours] [--wait-tip HASH] [--allow-remote]
                   [--time-limit MINUTES] [--request-interval MS] [--batch-size N]
                   [--max-prevout-fetches N]
      An Electrum server (electrs, Fulcrum, ElectrumX). Partial history: outputs without evidence
      come out UNDETERMINED. Every listed transaction is checked by a Merkle proof against its block
      header; on the main network every header must carry the work the network asks (a floor pinned
      in the kit), and the tip's height is read from its first transaction (BIP 34). A server not
      on this machine is asked 10 calls a batch and one request a second, and at most 2000 previous
      transactions are fetched for the scripts the listed transactions spend; one on this machine
      100 calls a batch, unspaced, every one fetched. --batch-size N (1 to 100), --request-interval
      MS and --max-prevout-fetches N set them. A transaction that would need more previous
      transactions than the bound is left out of the facts, which say so: what it alone shows
      is not evidence, and outputs come out UNDETERMINED for it, never at a lower level.
  bmk-facts esplora --esplora http(s)://HOST[:PORT][/PREFIX] --network N INPUTS --out PATH
                   [--gap-limit N] [--no-neighbours] [--allow-remote] [--time-limit MINUTES]
                   [--request-interval MS] [--height H] [--max-prevout-fetches N]
      An Esplora server (electrs in its Esplora flavour, a mempool backend: give its API path,
      for example http://127.0.0.1:8999/api). The same partial history as light, read page by
      page to the end, each transaction checked by a Merkle proof against its block header, the
      headers and the tip checked as light does. An
      https:// address is read through the system's curl (the kit holds no TLS code). A public
      instance needs --allow-remote: it sees every script asked and can link them.
      --request-interval MS starts each request at least MS milliseconds after the one before
      (1000 keeps to one request a second, as a public server may ask). --height H reads the
      chain as it stood at block H of the server's best chain: entries above it are left out; on
      the main network H is 227931 or later (BIP 34: an older block does not state its height).
      A script with more than 100000 transactions is counted by the server at its tip (its spends,
      which show its key) and its unspent outputs listed, its history not read; with --height,
      refused.
      --max-prevout-fetches N bounds the previous transactions fetched as for light (2000 by
      default for a server not on this machine, no bound on this one).
  bmk-facts wallet --rpc http://HOST:PORT --rpc-cookie FILE --network N INPUTS --birthday DATE
                   --out PATH [--wallet NAME] [--gap-limit N] [--no-neighbours] [--allow-remote]
      A watch-only wallet of your Bitcoin Core (25 or later), named NAME (bmk-facts-watch by
      default; created without private keys if absent, kept on the node). Each script is imported
      with the birthday (genesis, YYYY-MM-DD or a Unix time) and the node rescans from it
      (-blockfilterindex=1 makes it fast). Partial history: nothing before the birthday is seen.
      No transaction index needed; blocks from the birthday must not be pruned.
  bmk-facts full   --rest http://HOST:PORT --index-dir DIR --network N INPUTS --out PATH
                   [--gap-limit N] [--allow-remote]
      Bitcoin Core with -rest=1 (30 or later): a local index of every block of the best chain,
      complete history, reorganisations dropped. The node is never asked about a script.
  bmk-facts index-sync --rest http://HOST:PORT --index-dir DIR [--allow-remote]
  bmk-facts index-tables --index-dir DIR --network N --out DIR [--height H]
      Writes the tables of a chain-wide index, in the format of btc-exposure-index, from the local
      index of index-sync: every key hash and script hash published or revealed on the indexed
      chain and funded there as the matching type, read from the outputs each input really spends.
      At the index's tip, or at height H of its chain. DIR must be new or empty; SHA256SUMS is
      written last. `tables` reads them back.
  bmk-facts filter-build --index-dir DIR --network N --out FILE [--from F] [--height H] [--fp-bits 8|16]
      Writes the compact filter of the same commitments, from block 0 to the index's tip or to H:
      a binary fuse filter whose cells hold a fingerprint (8 bits by default) and the height of a
      block that publishes the commitment, with every block hash. No false negative; a false
      positive (one in 256 with 8 bits) is shown by reading that one block. FILE must not exist.
      With --from F, an update: the commitments held from block F on (published and funded as
      the matching type), anchored on block F-1, to follow the file that ends there.
  bmk-facts filter-manifest --dir DIR --file NAME... --secret-key-file PATH
      Signs the list of a filter set's files (base first, then its updates, checked to form one
      chain): DIR/manifest.json and DIR/manifest.json.sig, a BIP 340 signature by the key in PATH
      (32 bytes of hex, in a file only its owner can read; never printed).
  bmk-facts filter (--filter FILE... | --manifest PATH --publisher-key KEY) --facts PATH --need
  bmk-facts filter (--filter FILE... | --manifest PATH --publisher-key KEY) --facts PATH
                   (--blocks-dir DIR | --rest http://HOST:PORT) --out PATH
      Looks up the facts' unspent outputs in a compact filter, here, and confirms each hit by
      reading the one block the filter names; the key, script or leaf that block publishes is
      added to the facts. --need prints the blocks to read ("<height> <hash>"); fetch each into
      DIR/<hash>.bin by any means (a public Esplora's /block/<hash>/raw): only block hashes leave
      this machine. The facts must be read at or above the filter's last block. --filter takes
      a base file and its updates in order; --manifest takes a signed manifest, checked against
      the publisher's x-only KEY before any file it lists is read.
  bmk-facts utxos  --rpc http://HOST:PORT --rpc-cookie FILE --network N INPUTS --out PATH
                   [--gap-limit N] [--allow-remote]
      Bitcoin Core's UTXO set (scantxoutset, with the node's cookie file): the unspent outputs at
      the node's tip, fast, without history. Partial: hash-committed outputs come out UNDETERMINED.
      The cookie is read only for the request header, never shown.
  bmk-facts tables --tables DIR --facts PATH --out PATH
      Adds the records of a chain-wide index (tables of btc-exposure-index, checked against their
      SHA256SUMS first) to facts read at the tables' height.
  bmk-facts electrum-tip --electrum HOST:PORT [--wait-hash HASH] [--timeout SECS] [--allow-remote]

INPUTS (repeatable): --descriptor D, --descriptor-file F, --xpub K, --addresses F.

Only the address given is contacted, and only on this machine unless --allow-remote is given: a
remote server sees every script asked, and the facts and the report then say so.
A request that times out or fails in passing is tried again four times, waiting 1, 2, 4 and 8
seconds (a call that starts a rescan or a scan of the node is made once). A long reading says where
it is on the error output every 15 seconds. light and esplora stop after 4 hours and write
nothing; --time-limit MINUTES sets another limit.
Exit codes: 0 written, 2 usage, 3 input refused, 4 source failed or disagreed, 5 not written.
```

Every mode takes the wallet's public data the same way as `bmk scan` (`--descriptor`,
`--descriptor-file`, `--xpub`, `--addresses`, each repeatable, `--gap-limit` for ranged inputs):
give both programs the same inputs. Both derive the same scripts: each ranged descriptor up to its
gap limit, then at least up to the wallet's highest used index, plus one, plus one per script holding
unspent outputs, so that a migration plan finds its new addresses among the scripts read. A server that is not on this machine is contacted only with
`--allow-remote`; it then sees every script asked, and the facts and the report say so.

Which mode to choose: a public Esplora server is the usual one, with nothing to install. A server or
node of your own keeps your addresses to yourself, and `full` alone reads the complete history.

| Mode | Source | History | What it changes in the report |
| --- | --- | --- | --- |
| `esplora` | an Esplora server: mempool.space, blockstream.info, or your own | partial | outputs without evidence come out `UNDETERMINED` |
| `light` | an Electrum server (electrs, Fulcrum, ElectrumX) | partial | the same |
| `wallet` | your Bitcoin Core, a watch-only wallet rescanned from a birthday | partial | the same |
| `utxos` | your Bitcoin Core's UTXO set | none | hash-committed outputs come out `UNDETERMINED` |
| `full` | your Bitcoin Core with `-rest=1`, a local index of every block | complete | every level, `EXPOSED_ON_SPEND` included |
| `tables`, `filter` | the tables or the signed compact filter of a chain-wide index | adds evidence to facts read elsewhere | evidence where the index holds a record |

## `bmk-facts esplora`

An Esplora server, read page by page to the end, each transaction checked by a Merkle proof against
its block header. The public servers of mempool.space and blockstream.info need nothing installed:

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin --xpub zpub... --out facts.json
bmk-facts esplora --esplora https://blockstream.info/api --allow-remote --network bitcoin --descriptor-file wallet.json --out facts.json
bmk-facts esplora --esplora https://mempool.space/testnet4/api --allow-remote --network testnet4 --addresses my-addresses.txt --out facts.json
```

The server sees the addresses of your wallet, and of their neighbour scripts (the other encodings
of the same keys; `--no-neighbours` leaves them out), and can link them. A public server may refuse
you for load after a few hundred requests: the kit waits and asks again four times (or the wait the
server asks in `Retry-After`, a minute at most; more, and it stops at once and says it), then stops
and writes nothing; after a refusal it spaces its requests by a second, until 30 answers in a row
come without one. `--request-interval MS` spaces every request by MS milliseconds from the start,
from 1 to 60,000 (`1000` keeps to one request a second, the rate a public server may ask of a long
reading); it changes nothing in the facts. `--height H` reads the chain as it stood at block H
of the server's best chain, below its tip: every history entry above that block is left out, as one
above the tip is, the mempool is not asked, and the facts are those of block H (the known answers at
block 975,019 were read so). An `https://` address is read through your system's `curl`. Your own Esplora (for
example electrs in its Esplora flavour) is read the same way, without `--allow-remote` when it is on
this machine:

```
bmk-facts esplora --esplora http://127.0.0.1:3000 --network bitcoin --xpub zpub... --out facts.json
```

A request that gets no whole answer within 2 minutes, a connection cut, or a gateway's error (HTTP
502, 504 and the like) is tried again the same way, four times at most, and what was read is kept: a
failure in passing does not end the reading, and changes nothing in the facts. A long reading says
on the error output what was answered and what is left of the step under way, and stops after 4
hours unless `--time-limit` says otherwise, writing nothing.

## `bmk-facts light`

An Electrum server, each listed transaction checked by a Merkle proof. `--wait-tip HASH` waits until
the server's tip is that block.

```
bmk-facts light --electrum 127.0.0.1:50001 --network bitcoin --descriptor-file wallet.json --out facts.json
```

A public server (a Fulcrum or an ElectrumX of the community) is read with `--allow-remote`, and
politely by default: 10 calls a batch, one request a second at most (the rate at which Fulcrum's
default throttle lets a client's calls through to its node), and at most 2,000 previous
transactions fetched for the scripts the listed transactions spend, which takes a little over three
minutes. `--batch-size N` (1 to 100), `--request-interval MS` (1 to 60,000) and
`--max-prevout-fetches N` (1 to 10,000,000) set them otherwise; your own server on another machine
of your network reads fast with `--batch-size 100 --request-interval 1`. A server on this machine is
read as before: 100 calls a batch, unspaced, every previous transaction fetched. The pace changes no
evidence in the facts; the bound may, as below. For example:

```
bmk-facts light --electrum electrum.example.org:50001 --allow-remote --network bitcoin --xpub zpub... --out facts.json
```

One transaction can spend tens of thousands of outputs, and each needs its previous transaction:
some scripts are spent by a transaction of 24,313 inputs, hours of requests at that pace. The kit
completes first the transactions that need the fewest; one that would pass the bound is left out of
the facts, and the facts' `source` text and the error output say how many were left out and how
many previous transactions they would have needed. What such a transaction alone shows is not
evidence: an output it alone would show exposed comes out `UNDETERMINED`, the fail-closed level of a
partial history, never a lower one. The unspent outputs are those of a whole reading. `esplora`
takes `--max-prevout-fetches` the same way.

## `bmk-facts wallet`

A watch-only wallet of your Bitcoin Core (25 or later), with no private key, kept on the node
(`bmk-facts-watch` unless `--wallet NAME`). Give the day the wallet was created, or an earlier one:
nothing before the birthday is seen. The first reading rescans the chain from that day.

```
bmk-facts wallet --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --xpub zpub... --birthday 2021-06-01 --out facts.json
```

## `bmk-facts utxos`

Bitcoin Core's UTXO set (`scantxoutset`): fast, the unspent outputs at the node's tip, no history.

```
bmk-facts utxos --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --xpub zpub... --out facts.json
```

## `bmk-facts full`

Bitcoin Core with `-rest=1` (30 or later): a local index of every block of the best chain, in
`--index-dir`, kept between readings. The node is never asked about a script. The only complete
history, so the only mode that gives `EXPOSED_ON_SPEND`.

```
bmk-facts full --rest http://127.0.0.1:8332 --index-dir index/ --network bitcoin --xpub zpub... --out facts.json
```

## `bmk-facts index-sync`

Brings the local index of `full` to the node's tip, without reading a wallet.

```
bmk-facts index-sync --rest http://127.0.0.1:8332 --index-dir index/
```

## `bmk-facts index-tables`

Writes, from the local index, the tables of a chain-wide index in the format of btc-exposure-index:
every key hash and script hash published or revealed on the chain and funded there as the matching
type. `tables` reads them back.

```
bmk-facts index-tables --index-dir index/ --network bitcoin --out tables/
```

## `bmk-facts tables`

Adds the records of such tables (checked against their `SHA256SUMS` first) to facts read at the
tables' height.

```
bmk-facts tables --tables btc-exposure-index-975019/ --facts facts-at-975019.json --out facts.json
```

## `bmk-facts filter-build`

Writes the compact filter of the same commitments, for a person without the index: a binary fuse
filter, with no false negative.

```
bmk-facts filter-build --index-dir index/ --network bitcoin --out filter.bmkbf
```

## `bmk-facts filter-manifest`

Signs the list of a filter set's files with the publisher's key (32 bytes of hex, in a file only its
owner can read; never printed).

```
bmk-facts filter-manifest --dir published/ --file filter.bmkbf --secret-key-file publisher.key
```

## `bmk-facts filter`

Looks up the facts' unspent outputs in a compact filter, on this machine, then confirms each hit by
reading the one block the filter names. Only block hashes leave the machine. `--need` prints the
blocks to read; fetch each one into the blocks folder, by any means:

```
bmk-facts filter --manifest published/manifest.json --publisher-key KEY --facts facts.json --need > blocks.txt
while read height hash; do curl -s -o "blocks/$hash.bin" "https://mempool.space/api/block/$hash/raw"; done < blocks.txt
bmk-facts filter --manifest published/manifest.json --publisher-key KEY --facts facts.json --blocks-dir blocks/ --out facts-filter.json
```

`KEY` is the publisher's key, obtained from the publisher, never from the manifest itself. A hit
makes the output `EXPOSED_AT_REST`; no hit changes nothing.

## `bmk-facts electrum-tip`

Prints an Electrum server's tip, or waits for a given block (`--wait-hash`, at most `--timeout`
seconds).

```
bmk-facts electrum-tip --electrum 127.0.0.1:50001
```
