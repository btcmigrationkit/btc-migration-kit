# Scanning and chain facts in detail

What `bmk scan` reads and writes, and every source `bmk-facts` can read the chain from. The guide
for a first scan is [Checking your addresses](../GUIDE.md).

## Scanning

* Reads public wallet data: output descriptors (BIP 380 to 386, multipath `<0;1>` included, and
  the top-level `addr()`, `raw()` (BIP 385), `combo()` (BIP 384) and `rawtr()` (BIP 394) that
  watch-only and migrated wallets hold), extended public keys (BIP 32, or SLIP-132 `ypub`, `zpub`
  and their testnet forms), address lists, Bitcoin Core `listdescriptors` exports, the Coldcard
  generic export, and the Coldcard multisig setup file. From the generic export, each single-key
  section (`bip44`, `bip49`, `bip84`, `bip86`) is checked against what it states (its key's
  fingerprint, its `desc`, its first address); its multisig sections (`bip45`, `bip48_1`,
  `bip48_2`) give only the device's cosigner key, so a multisig setup file given with it supplies
  the wallet (a `sortedmulti` descriptor, checked against its policy, format and paths) and must
  list that same key for the device, or the input is refused; without one, the report warns that
  the section was not scanned. Ranged descriptors are derived up to a gap limit.
* Reads the chain facts from a JSON file that states the tip it was read at
  ([docs/FACTS-FORMAT.md](../FACTS-FORMAT.md)).
* Gives each unspent output one of the four BIP 362 levels, with the action key of BIP 362
  Appendix A, the evidence that established the level (the rule, and the transaction id and height
  where the key was published or the script revealed), and attributes that never change the
  level: an off-chain disclosure declared by the user, and the flag of a witness version 2 output
  before BIP 360 activates.
* Writes a JSON report ([schema/exposure-report-1.schema.json](../../schema/exposure-report-1.schema.json))
  with totals per level (count and value), the facts' tip, the tool version and a digest; and,
  from that report once its digest is checked, a PDF whose bytes depend on the report alone
  (`bmk report-pdf`).

| Level | When | Action |
| --- | --- | --- |
| `EXPOSED_AT_REST` | A public key the output depends on is on the chain: in its `scriptPubKey` (P2PK, bare multisig, P2TR), or published elsewhere under a hash the output commits to, or its script was revealed, or the same `scriptPubKey` was spent from. | `MIGRATE` |
| `EXPOSED_ON_SPEND` | The output commits only to a hash, and the facts were checked against every confirmed transaction up to the tip: no exposure found on chain. | `SWEEP_WHEN_SPENDING` |
| `NOT_EXPOSED` | Reserved for output types that require, on every spending path, a signature scheme other than ECDSA or Schnorr over secp256k1. No type qualifies today, so it is never assigned. | `NONE` |
| `UNDETERMINED` | The data establish no other level (partial history, unknown output type, invalid key). | `MIGRATE` |

## Build and scan

Rust 1.92 or later. Each input option of `bmk scan` can be repeated.

Build the four programs.

```
cargo build --release
```

Scan the example wallet of the repository.

```
target/release/bmk scan --network regtest \
    --facts examples/regtest-facts.json \
    --addresses examples/regtest-addresses.txt \
    --out report.json
```

Scan a descriptor.

```
bmk scan --network bitcoin --facts facts.json --descriptor "wpkh([d34db33f/84h/0h/0h]xpub.../<0;1>/*)"
```

Scan an extended public key, with a gap limit.

```
bmk scan --network bitcoin --facts facts.json --xpub zpub... --gap-limit 20
```

Scan a Bitcoin Core `listdescriptors` export.

```
bmk scan --network bitcoin --facts facts.json --descriptor-file listdescriptors.json
```

Declare an extended public key given to a third party, and a signed message.

```
bmk scan --network bitcoin --facts facts.json --xpub xpub... \
    --disclosed-xpub xpub... --signed-message message.txt
```

Scan a Coldcard generic export with its multisig setup file.

```
bmk scan --network bitcoin --facts facts.json --descriptor-file coldcard-export.json \
    --descriptor-file coldcard-multisig.txt
```

Write the PDF of a report.

```
bmk report-pdf --report report.json --out report.pdf
```

Run the test vectors.

```
bmk vectors
```

## Facts from a source you choose

Facts from the source you choose, a public server or your own node or server (inputs as for `bmk scan`).

### A public Esplora server

It needs `--allow-remote`.

```
bmk-facts esplora --esplora https://mempool.space/api --network bitcoin --descriptor-file wallet.json --allow-remote --out facts.json
```

### `full`: your own Bitcoin Core, every block

Complete history, from the node's REST interface.

```
bmk-facts full  --rest http://127.0.0.1:8332 --index-dir index/ --network bitcoin --xpub zpub... --out facts.json
```

`full`: Bitcoin Core 30 or later with `-rest=1`. A local index of every block of the best chain
(`/rest/block`, `/rest/spenttxouts`), kept in `--index-dir`; complete history, every confirmed
spend counted; blocks reorganised away are dropped at each run. The node is never asked about a
script.

### `light`: an Electrum server

Partial history.

```
bmk-facts light --electrum 127.0.0.1:50001 --network bitcoin --descriptor-file wallet.json --out facts.json
```

`light`: an Electrum server (electrs, Fulcrum, ElectrumX). Partial history. Every listed
transaction is checked against its block header by a Merkle proof; a 64-byte transaction is
refused, and so is a transaction placed in a block its lock time keeps it out of; the server's
genesis block must be the network's, and its tip the block its chain holds at that height; on
the main network every header must carry the work the network asks (a floor pinned in the kit),
a listed block from the kit's checkpoint on counts only with the five blocks above it linked to
it, and the tip's height is read from its first transaction (BIP 34); the neighbour scripts (other encodings and wrappers of the same keys and
scripts) are asked too (`--no-neighbours` to skip them). Unconfirmed history is never a fact.
A server that is not on this machine is asked 10 calls a batch and one request a second at most,
every connection of the reading keeping to the same clock (`electrum::Pace`), and at most 2,000
previous transactions are fetched (`script_scan::scan_bounded`): the listed transactions that need
the fewest come first, by txid among equals, and one that would pass the bound is left out of the
facts, its count said in their `source` text and on the error output. The unspent outputs and the
Merkle proofs are those of a whole reading; only evidence is lost, and the history being partial,
an output without it comes out `UNDETERMINED`. `--batch-size`, `--request-interval` and
`--max-prevout-fetches` set them; a server on this machine is read as before.

### `esplora`: an Esplora server

The same light mode, here from a server on this machine.

```
bmk-facts esplora --esplora http://127.0.0.1:3000 --network bitcoin --descriptor-file wallet.json --out facts.json
```

`esplora`: the same light mode from an Esplora server (electrs in its Esplora flavour, the backend
of a mempool instance: give its API path, such as `http://127.0.0.1:8999/api`). Each script is
asked by its script hash, so no address is formed; its confirmed history is read page by page
until a page comes back empty; every listed transaction is fetched raw, checked against its
txid and against its block header by a Merkle proof (`/tx/<txid>/merkle-proof`, the header read
by height and checked against its hash), the headers and the tip checked as in `light`; the tip
is read again at the end, and a block added on top meanwhile changes nothing, while a chain that
changed at or below the first tip fails the reading. An `http://` address
is read with the standard library's sockets; the kit holds no TLS code, so an `https://` address
is read by the system's `curl` (run without a shell, `-q` so that no `.curlrc` applies, no
redirect, every answer bounded, the address the kit checked pinned with `--resolve`). A public
instance needs `--allow-remote`: it sees every script asked, and its operator can link them. On
the regtest scenarios, its facts are those electrs gives, byte for byte in what they list.
`--request-interval MS` starts every request at least MS milliseconds after the one before, for a
public server that asks for a rate; `--max-prevout-fetches N` bounds the previous transactions as
in `light`, 2,000 by default for a server not on this machine. `--height H` reads the chain as it stood at block H of the
server's best chain: the server's tip is checked as usual, block H's header and first transaction
as a tip's are (but for the kit's checkpoint, which an older block is below), every history entry
above H is left out as one above the tip is, and the mempool is not asked. The known answers of
`vectors/known-answers-975019/` were read so.

### `wallet`: a watch-only wallet of your Bitcoin Core

Rescanned from a birthday.

```
bmk-facts wallet --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --descriptor-file wallet.json --birthday 2021-06-01 --out facts.json
```

`wallet`: the same light mode from a watch-only wallet of your own Bitcoin Core (25 or later),
rescanned from a birthday (`genesis`, a date or a Unix time). Each batch of scripts the scan asks
about is imported into a wallet without private keys (`--wallet`, `bmk-facts-watch` by default;
created if absent, a wallet holding keys is refused) as `raw()` descriptors with the birthday as
timestamp, and the node rescans from it (`-blockfilterindex=1` makes that fast); a script already
in the wallet with that birthday or an earlier one is not imported again. That is one rescan per
batch the scan asks about: 24 on the first reading of the regtest scenarios' 19 descriptors, none
on the second; importing ranged descriptors whole, for one rescan, is left for later. The histories come from
the wallet's transactions, the spent outputs' scripts from the node's undo data
(`getrawtransaction` with verbosity 2), each transaction is checked by the node's Merkle proof
(`gettxoutproof`): no transaction index needed, but the blocks from the birthday must not be
pruned. A birthday after the node's tip is refused (Bitcoin Core would not apply it). Partial
history: nothing before the birthday is seen. The wallet stays on the node. On the regtest
scenarios, its facts are those electrs gives.

### `utxos`: the UTXO set of your Bitcoin Core

Unspent outputs only, no history.

```
bmk-facts utxos --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --xpub zpub... --out facts.json
```

`utxos`: Bitcoin Core's UTXO set (`scantxoutset` over RPC, with the node's cookie file, which is
read only for the request header and never shown). The unspent outputs at the node's tip, in
one pass over the UTXO set per batch of scripts, without an index; no history, so hash-committed
outputs come out `UNDETERMINED`. A script counts as used when it holds an unspent output.

### `tables`: a chain-wide index

Adds the records of the index to facts already read.

```
bmk-facts tables --tables btc-exposure-index-975019/ --facts facts-at-975019.json --out facts.json
```

`tables`: adds the records of a chain-wide index to facts read at the tables' height, after
checking each table against the `SHA256SUMS` of its directory.

### `index-tables`: write those tables

From the local index of `full`.

```
bmk-facts index-tables --index-dir index/ --network bitcoin --out tables/ [--height H]
```

`index-tables`: writes, from the local index of `full`, the three tables of a chain-wide index in
the format of [btc-exposure-index](https://github.com/duncan0k/btc-exposure-index) (section 5 of
its extraction rules), at the index's tip or at `--height`, with their `SHA256SUMS`: every key
hash and script hash published or revealed on the indexed chain and funded there as the matching
type, read from the outputs each input really spends. `tables` reads them as it reads the
published ones. On a regtest chain with a reorganisation, the three files are byte for byte those
of btc-exposure-index's scanner (`regtest/tables-diff.sh`). btc-exposure-index stays the reference
for its snapshot at block 975,019; a mainnet rebuild with this command has not been compared yet.

### `filter-build`: write a compact filter

A filter from block 0, then an update from block F.

```
bmk-facts filter-build --index-dir index/ --network bitcoin --out filter.bmkbf [--height H] [--fp-bits 8|16]
```

```
bmk-facts filter-build --index-dir index/ --network bitcoin --from F --out update.bmkbf
```

`filter-build`: writes the compact filter of the same commitments, from block 0 to the index's
tip or to `--height`, for a person without a node: a binary fuse filter (Graf and Lemire, 2022)
whose cells hold an 8-bit (or 16-bit) fingerprint and the height of a block that publishes the
commitment, with every block hash so that the block read to confirm a hit can be checked. No
false negative; a false positive (one in 256 with 8 bits) is shown by reading that one block.
The format is described in `crates/bmk-sources/src/filter.rs`. It also holds the leaf and
branch hashes funded as P2MR roots, which the tables' format leaves out.

### `filter`: look up outputs in a filter

Print the blocks to read.

```
bmk-facts filter --filter filter.bmkbf --facts facts.json --need
```

Confirm each hit with the blocks fetched.

```
bmk-facts filter --filter filter.bmkbf --facts facts.json --blocks-dir blocks/ --out facts-filter.json
```

`filter`: looks up the unspent outputs of facts (from `light` or `utxos`) in a compact filter, on
this machine, and confirms each hit by reading the one block the filter names; the key, script or
leaf that block publishes is added to the facts, with its transaction. `--need` prints the blocks
to read (`<height> <hash>`), to fetch into `--blocks-dir` by any means, for example
`curl -o blocks/<hash>.bin https://mempool.space/api/block/<hash>/raw`: only block hashes leave
the machine, and the kit opens no connection of its own (`--rest` reads them from a node). A block
is used only if it hashes to the filter's hash, has the filter's parent, and its Merkle root and
witness commitment hold. A false positive adds nothing.

### A publisher's signed manifest

Sign the list of a base and its updates.

```
bmk-facts filter-manifest --dir published/ --file base.bmkbf --file update.bmkbf --secret-key-file key.hex
```

Check the signature, then look up.

```
bmk-facts filter --manifest published/manifest.json --publisher-key KEY --facts facts.json --need
```

Updates and the publisher's signature: `filter-build --from F` writes an update, the commitments
held from block F on (published and funded as the matching type), anchored on the hash of block
F-1; a commitment published long before the output that pays it enters the update of that
payment, with the height of the block that published it. `filter-manifest` lists a base and its
updates (each file's range, last block hash, size and SHA-256) in `manifest.json` and signs it
with a BIP 340 key (`manifest.json.sig`; the key file must be readable by its owner only, and the
key is never printed). `filter --manifest ... --publisher-key KEY` checks the signature against
the key given, then each file's size and SHA-256, then each header against the manifest, then that
the files form one chain (base from block 0, each update anchored on the file before it), before
any lookup. After a reorganisation, a publisher signs a new manifest with new updates from the
fork point; an update of a replaced block does not chain. `--filter` also takes a base and its
updates, unsigned, in order.

## Inputs, gap limit and disclosures

* `--xpub` with a plain `xpub` scans the script type the purpose of its origin names (`44h` `pkh`,
  `49h` `sh(wpkh)`, `84h` `wpkh`, `86h` `tr`: `[fp/86h/0h/0h]xpub...` scans `tr` only), and, without
  an origin or under another purpose, the four usual single-key types (`pkh`, `sh(wpkh)`, `wpkh`,
  `tr`); a `ypub` scans `sh(wpkh)` and a `zpub` scans `wpkh`; each covers the receive and change
  chains. The other forms of the key stay neighbour scripts, proofs that the key was shown. Multisig keys (`Ypub`, `Zpub`) need the wallet's descriptor.
* `--gap-limit` (default 20, at most 100,000) is the number of consecutive unused scripts derived
  after the last used one; "used" means the facts show an unspent output or some history for the
  script. Then every ranged descriptor is derived at least up to the wallet's highest used index,
  plus one, plus one per script holding unspent outputs: a migration plan gives each script it
  moves a new address past the last one its destination's chain used, and finds them all among the
  scripts read.
  `bmk-facts` follows the same rule (`bmk_scan::derivation_reach`), so its facts cover exactly the
  scripts the scan looks up. Derivation stops at the last unhardened index, with a warning. Only the
  scripts that hold unspent outputs are kept in memory.
* `--disclosed-xpub` declares an extended public key as given to a third party: outputs whose keys
  are its non-hardened descendants get an `out_of_band_disclosure` attribute. The match is made on
  the extended keys of descriptor and `--xpub` inputs. A key given alone (a descriptor with a plain
  public key) or an address carries no derivation, so its outputs are marked only when the same
  script is also derived from an extended key input of the scan. A script that several inputs yield
  is reported once, under the first of them, with the declarations of all of them.
  `--signed-message` reads an armored BIP 137 signed message, recovers its key, checks it against
  the stated address, and marks the outputs that commit to that key. Neither changes a level.
* The report goes to standard output when `--out` is absent or `-`; a short summary goes to
  standard error.

Exit codes: 0 report written; 1 internal error; 2 usage error; 3 an input was refused; 4 the
facts file was refused or describes another network; 5 the report could not be written; 6
(`vectors`) a test vector failed; 7 (`psbt`, `finalize`, `after`) a check before or after the
broadcast failed.

## Example

`examples/` holds a synthetic regtest wallet of six outputs, each meeting one rule: a P2WPKH output
whose key was published by spending a P2PKH output of the same key (`EXPOSED_AT_REST`, by the
derived condition), a P2WPKH output with nothing found (`EXPOSED_ON_SPEND`), a P2PKH output already
spent from (`EXPOSED_AT_REST`, by the spend count), a P2TR output (`EXPOSED_AT_REST`, structural),
a P2MR output before BIP 360 activation (`EXPOSED_ON_SPEND`, with the pre-activation flag), and a
P2WSH output whose witness script was revealed by a P2SH-P2WSH spend of the same script
(`EXPOSED_AT_REST`). A test regenerates these files from code and checks that they are current
(`BMK_WRITE_EXAMPLES=1 cargo test -p bmk-cli` rewrites them).
