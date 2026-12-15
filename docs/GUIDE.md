# Checking your addresses

This guide takes you from your wallet's public data to a report that says, for each unspent output
of your wallet, whether the chain already shows the public key it depends on, on the command line.
The window does the same in a few clicks: see [Migrate a wallet](guide/migrate-a-wallet.md). It
uses two programs:

* `bmk-facts` reads the chain from a source **you choose** and writes a facts file;
* `bmk scan` reads that file and your wallet's public data, and writes the report. It opens no
  connection at all.

Nothing here ever asks for a private key, an extended private key or a recovery phrase: give one
by mistake and the input is refused before it is parsed, without being repeated.

## 1. Install

Download the command-line tools for your system and check their SHA-256 sums, or build them from
source: see [Install](guide/install.md). Check them with the BIP 362 vectors:

```
bmk vectors
```

## 2. Gather your wallet's public data

`bmk scan` and `bmk-facts` take the same inputs, each option repeatable:

* `--descriptor 'wpkh([fingerprint/84h/0h/0h]xpub.../<0;1>/*)'`: an output descriptor;
* `--descriptor-file FILE`: Bitcoin Core's `listdescriptors` export, a Coldcard generic export, a
  Coldcard multisig setup file, or the parts of an account's `ur:crypto-account` code one per line
  (BCR-2020-015, as Locker Vault shows it for a watch-only wallet: read as the account's descriptors,
  receive and change);
* `--xpub zpub...`: an extended public key (a plain `xpub` scans the type the purpose of its origin
  names, `[fp/84h/0h/0h]xpub...` as `wpkh`, and the four usual single-key types without an origin);
* `--addresses FILE`: one address per line, `#` starts a comment.

Ranged inputs are derived up to the gap limit (`--gap-limit`, default 20), then at least as far as a
migration plan needs: past the wallet's highest used index, one address per script holding coins.
Give `bmk-facts` and `bmk scan` the same gap limit.

An extended public key needs its key origin, `[fingerprint/path]` before it, as your wallet exports
it in its descriptor: a signer that holds the recovery phrase finds its keys by that origin, and
`bmk psbt` refuses a key below the master that comes without it. A master key (depth 0) needs none.

## 3. Read the chain

The usual source is a public Esplora server, with nothing to install: mempool.space, or
blockstream.info as a second one. That server sees your wallet's addresses, and can link them; the
facts file and the report say that a remote server saw them.

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin --xpub zpub... --out facts.json
bmk-facts esplora --esplora https://blockstream.info/api --allow-remote --network bitcoin --xpub zpub... --out facts.json
```

A public server gives a partial history: it lists the transactions of the addresses it is asked
about, and the kit checks each one against its block header by a Merkle proof and, on the main
network, each header against the work the network asks, but a server can leave a transaction out
(and one with mining hardware could still make up a block). Outputs without evidence then come out `UNDETERMINED`, and the plan moves
them too.

For more privacy, read the chain from a server or a node of your own: nothing then leaves your
machine. Each mode of `bmk-facts` contacts **only the address you give it**, and only on this
machine unless you add `--allow-remote`. The table says what each mode sends, and what you get back.

| Mode | Source | What it sends | History | What it gives |
| --- | --- | --- | --- | --- |
| `esplora` | an Esplora server: a public one (mempool.space, blockstream.info), or your own (electrs in its Esplora flavour, a mempool instance) | the hash of every script of your wallet, which names its address, and of its neighbour scripts (other encodings of the same keys; `--no-neighbours` to skip them); an `https://` address goes through your system's `curl` | partial | outputs without evidence come out `UNDETERMINED` |
| `light` | an Electrum server (electrs, Fulcrum, ElectrumX) | the hash of every script of your wallet, and of its neighbour scripts | partial | the same as `esplora` |
| `wallet` | your Bitcoin Core over RPC: a watch-only wallet it keeps, rescanned from a birthday | every script of your wallet, to your own node, kept in that wallet | partial: nothing before the birthday | the same as `esplora` |
| `utxos` | your Bitcoin Core over RPC (`scantxoutset`, with the node's cookie file) | every script of your wallet, to your own node | none | hash-committed outputs come out `UNDETERMINED` |
| `full` | your Bitcoin Core with `-rest=1` | block requests only: the node is never asked about a script | complete | every level, including `EXPOSED_ON_SPEND` |
| `tables` | the tables of a chain-wide index, on disk | nothing: the files are read locally, after checking their `SHA256SUMS` | adds index records to facts read at the tables' height | evidence where the index holds a record |

`bmk-facts index-tables --index-dir index/ --network bitcoin --out tables/` writes such tables
yourself, from the local index of `full`, in the format of btc-exposure-index (`--height H` for a
height of the indexed chain); `tables` then reads them like the published ones.
`bmk-facts filter-build --index-dir index/ --network bitcoin --out filter.bmkbf` writes the compact
filter of the same commitments, for a person without a node. Such a person then runs:

```
bmk-facts esplora --esplora https://mempool.space/api --allow-remote --network bitcoin --descriptor-file wallet.json --out facts.json
bmk-facts filter --manifest published/manifest.json --publisher-key KEY --facts facts.json --need > blocks.txt
while read height hash; do curl -s -o "blocks/$hash.bin" "https://mempool.space/api/block/$hash/raw"; done < blocks.txt
bmk-facts filter --manifest published/manifest.json --publisher-key KEY --facts facts.json \
    --blocks-dir blocks/ --out facts-filter.json
bmk scan --network bitcoin --facts facts-filter.json --descriptor-file wallet.json --out report.json
```

`published/` holds the publisher's manifest, its signature and the files it lists, downloaded from
wherever they are offered; `KEY` is the publisher's key, obtained from the publisher, never from the
manifest itself. The filter is looked up on your machine; the server that gives the blocks learns
which blocks you asked for, never an address. A key or script found that way makes the output `EXPOSED_AT_REST`; the
absence of a hit changes nothing, so outputs without other evidence stay `UNDETERMINED`.

Examples, with a server or a node of your own:

```
bmk-facts full  --rest http://127.0.0.1:8332 --index-dir index/ --network bitcoin --xpub zpub... --out facts.json
bmk-facts light --electrum 127.0.0.1:50001 --network bitcoin --addresses my-addresses.txt --out facts.json
bmk-facts esplora --esplora http://127.0.0.1:8999/api --network bitcoin --addresses my-addresses.txt --out facts.json
bmk-facts wallet --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --xpub zpub... --birthday 2021-06-01 --out facts.json
bmk-facts utxos --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --xpub zpub... --out facts.json
bmk-facts tables --tables btc-exposure-index-975019/ --facts facts-at-975019.json --out facts.json
```

For `wallet`, give the day the wallet was created, or an earlier one: a transaction before the
birthday is not seen. The first reading rescans the chain from that day once per batch of scripts
the scan asks about (each pass takes minutes with `-blockfilterindex=1`, much longer without, and a
wallet of several descriptors makes tens of them); later readings import only new scripts. The node keeps
the scripts in its wallet (`bmk-facts-watch` by default, `--wallet NAME` to choose); it holds no
private key, and you can delete its folder from the node's `wallets` directory.

Pointed at a server that is not on this machine, `light`, `esplora`, `utxos` and `wallet` need
`--allow-remote`, and print a warning that the server will see every script of the wallet. A public
Esplora may refuse you for load after a few hundred requests (the kit waits and asks again four
times, or waits what the server asks when that is a minute or less, then stops and writes nothing;
after a refusal it spaces its requests by a second, until 30 answers in a row come without one;
blockstream.info's free use is limited by the hour). A public Electrum server is asked politely by
default: 10 calls a batch and one request a second, and at most 2,000 previous transactions are
fetched for the scripts your transactions spend (`--batch-size`, `--request-interval` and
`--max-prevout-fetches` set them otherwise; `esplora` takes the last too). A transaction that would
need more is left out of the facts, which say so, as the error output does: an output only it would
show exposed comes out `UNDETERMINED`. A server can also leave a transaction out: a
Merkle proof shows that a transaction is in a block, never that no other one is. Only `full` closes
that.

The facts format is described in [FACTS-FORMAT.md](FACTS-FORMAT.md).

## 4. Scan

```
bmk scan --network bitcoin --facts facts.json --xpub zpub... --out report.json
bmk report-pdf --report report.json --out report.pdf
```

`bmk scan` reads local files only. A short summary goes to standard error, with each descriptor it
read written whole, and each chain of a `<0;1>` one (from a file or a device's export too, which
shows neither its keys nor its descriptors: the destination of `bmk plan` is copied from there); the
report is a JSON
document ([its schema](../schema/exposure-report-1.schema.json)), and `bmk report-pdf` writes a
PDF whose bytes depend on the report alone.

To try it on synthetic data, from a checkout of the repository, scan the example shipped with the
kit:

```
bmk scan --network regtest \
    --facts examples/regtest-facts.json \
    --addresses examples/regtest-addresses.txt \
    --out report.json
```

## 5. Read the report

Each unspent output gets one level of BIP 362, with the action key of its Appendix A and the
evidence behind it:

| Level | What it means | Action |
| --- | --- | --- |
| `EXPOSED_AT_REST` | the chain shows a public key this output depends on, or its script, or a spend of the same script | `MIGRATE` |
| `EXPOSED_ON_SPEND` | complete history was checked up to the tip: no exposure found on chain | `SWEEP_WHEN_SPENDING` |
| `NOT_EXPOSED` | reserved by BIP 362 for output types no current type qualifies for: never assigned | `NONE` |
| `UNDETERMINED` | the facts establish no other level (partial history, unknown type, invalid key) | `MIGRATE` |

What the levels do not say: `EXPOSED_ON_SPEND` means "no exposure found on chain", nothing more.
A key given to a third party with an extended public key, or seen in an unconfirmed or replaced
transaction, or on a fork, is outside what any facts file shows. You can declare such disclosures
(`--disclosed-xpub`, `--signed-message`): the report marks the outputs concerned without changing
their level. See [THREAT-MODEL.md](../THREAT-MODEL.md).

## 6. What to do next

The report is a list of outputs and their levels; it moves no funds. Read the evidence of each
`EXPOSED_AT_REST` output (the rule, and the transaction and height where the key was published or
the script revealed) before you decide anything. To move them, see [MIGRATING.md](MIGRATING.md);
a custodian, [CUSTODY.md](CUSTODY.md).
