# The watch-only wallet source on signet, 2026-12-15

`bmk-facts wallet` read on signet, against the public Esplora of mempool.space, on the five signet
addresses of the kit's first proof of concept (`addresses.txt`, copied from
`pocs/poc-k0/addresses-signet.txt` with their tags). Both sources gave the same facts and the same levels.

## The run

* **The node.** Bitcoin Core 32.1 (`bitcoin/bitcoin:32.1`), signet, synced from zero on 2026-12-15,
  pruned by hand (`-prune=1`, then `pruneblockchain 320000`): its first block kept is
  block 319426 (2026-08-26), before the birthday. No transaction index, no block filter index. Its
  network was then switched off (`setnetworkactive false`, then `-networkactive=0`), so its tip stayed
  at block 335271 (`00000010135e1ad8610acaa15f4f809a20478b37d843d74589b1ae6d70b0c70d`) for both
  readings; mempool.space named the same tip when its reading started.
* **The wallet reading.** `bmk-facts wallet --rpc http://127.0.0.1:38442 --rpc-cookie FILE --network
  signet --addresses addresses.txt --birthday 2026-09-16 --wallet bmk-m2h-signet`: the five scripts
  imported as `raw()` descriptors into a new watch-only wallet, 5 rescans from 2026-09-16, 390 calls,
  every transaction checked by the node's own Merkle proof (`gettxoutproof`), the spent scripts from
  the node's undo data.
* **The Esplora reading.** `bmk-facts esplora --esplora https://mempool.space/signet/api
  --allow-remote --network signet --addresses addresses.txt`, each request started at least 1.05 s
  after the previous one (a wrapper around the system's curl): 773 requests in about 18 minutes.
* **The birthday.** 2026-09-16 (midnight UTC). The first transaction of the five addresses is in
  block 322484 (2026-09-17 10:39 UTC), more than Bitcoin Core's two-hour window later.

## The result

Both readings: tip block 335271, 83 transactions, 16 unspent outputs, every transaction checked by a
Merkle proof. The two facts documents are the same once their `source` and `provenance` are set aside
(SHA-256 of `jq -cS 'del(.provenance, .source)'`:
`9c7121cc77a537d4e2096b557fef98309791dc819b958b878df105e249efdb9c` for both). `bmk scan` gives
the same level and the same evidence rules for every output from either: 15 `EXPOSED_AT_REST`
(the Taproot output, the outputs of the spent P2WPKH and P2WSH addresses, and the three outputs of the
"derived-only" address, whose key the reveal `233effae...` that funds it publishes) and one
`UNDETERMINED` (the never-spent P2WPKH). No difference, so no defect to fix.

## The files

| File | What it is |
| --- | --- |
| `addresses.txt` | The five signet addresses of the first proof of concept and their tags |
| `listed.txt` | What both sources listed, one line each, sorted: `utxo <outpoint> <script> <value> <height>` and `tx <txid> <height> <SHA-256 of its bytes> <SHA-256 of its spent scripts joined by ,>`; SHA-256 `f2627c562732d05eeb68843e1d7e6f1b9e3c3d1931fb4264ca4371cee6404ca1` |
| `facts-evidence.json` | The wallet reading's facts, reduced to the 4 transactions the report's evidence names (the 83 are 2 MB); the unspent outputs, tip and provenance as read |
| `record.json` | The run: birthday, first block, tip, the node's first kept block, each source's counts and digests, and the 16 levels |
| `SHA256SUMS` | The SHA-256 of every other file |

`crates/bmk-cli/tests/signet_wallet.rs` replays it offline, in the five test classes: the reduced
facts give the recorded levels, a changed transaction and another network are refused, a missing
spend only lowers a level to `UNDETERMINED`, the two sources agree in the record, the levels lead
back to the five addresses' tags, and the README, the listing and the sums hold.
