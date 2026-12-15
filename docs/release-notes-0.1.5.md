# btc-migration-kit 0.1.5

The sixth release of BTC Migration Kit. It reads the chain with more care and holds the kit to the
main network: `bmk-facts light` asks a public Electrum server politely and bounds what it fetches,
`bmk-facts esplora` reads the chain as it stood at a block, the kit is held to known answers for
real outputs at block 975,019, and the watch-only wallet of your own Bitcoin Core is proven on
signet. The site has a page on BIP 362, a presentation video, and names the kit as the engines and
the registries should list it. The full list is in [CHANGELOG.md](../CHANGELOG.md).

The files carry no developer certificate yet: macOS and Windows warn the first time they are opened,
and [RELEASING.md](RELEASING.md) says what that looks like. GitHub attests the provenance of every
file, which `gh attestation verify <file> --repo btcmigrationkit/btc-migration-kit` checks, and the
maintainer's two signatures of `SHA256SUMS`, made once the release is out, are checked with the keys
of [keys/](../keys/README.md).

## Known answers at block 975,019

`vectors/known-answers-975019/` holds 103 real outputs of 40 scripts of Bitcoin's main network,
chosen to cover every output type (P2PK, bare multisig, P2PKH, P2SH, P2WPKH, P2WSH, P2TR, other
witness versions and a script of no standard form), reused scripts, scripts spent and paid again,
and outputs spent only after the block. Block 975,019 is the block of the exposure census the site
shows. Each output carries the level BIP 362 gives it there:

* its facts were read twice, from mempool.space and from blockstream.info, with the kit's own
  reader pinned at the block (`bmk-facts esplora --height 975019`), and the two agree to the byte
  for all 40 scripts;
* each level was established by rules written apart from the kit's code, and checked against the
  lookups of btc-exposure-index for the level a complete history would give.

The kit's tests replay the set offline from the facts of either server
(`crates/bmk-sources/tests/known_answers_975019.rs`), and `refetch.mjs` reads it all again from the
chain; its parts that need no network run in the CI. See the set's
[README](../vectors/known-answers-975019/README.md).

## Reading the chain

* **`bmk-facts esplora --height H`** reads the chain as it stood at block H of the server's best
  chain: block H's header and first transaction are checked as a tip's are, every history entry
  above it is left out, and the mempool is not asked. **`--request-interval MS`** starts every
  request at least MS milliseconds after the one before, for a public server that asks for one
  request a second. Neither changes the facts of a reading at the tip.
* **`bmk-facts light` paces a server not on this machine.** A public Fulcrum read with the kit got
  batches of 100 calls at once, and one transaction of 24,313 inputs made the reading fetch some
  24,460 previous transactions, for hours, without a word. A server not on this machine is now
  asked 10 calls a batch (`--batch-size N`, 1 to 100) and one request a second at most
  (`--request-interval MS`), and at most 2,000 previous transactions are fetched
  (`--max-prevout-fetches N`, which `esplora` takes too). A transaction that would need more is left
  out of the facts, which say so, as does the error output: what it alone would show is not
  evidence, and an output comes out `UNDETERMINED` for it, never at a lower level. Your own server on
  another machine of your network reads fast with `--batch-size 100 --request-interval 1`; a server
  on this machine is read as before. `light` now warns, as `esplora` does, that a server not on this
  machine sees every script of the wallet.
* **Your own Bitcoin Core, proven on signet.** `bmk-facts wallet`, the watch-only wallet of your
  own node, was proven on regtest only. The five signet addresses of the kit's first proof of
  concept, read by a pruned Bitcoin Core 32.1 node rescanned from 2026-09-16 and by mempool.space's
  Esplora at the same block 335,271, gave the same 83 transactions, the same 16 unspent outputs and
  the same levels. The run is recorded in
  [examples/signet-wallet-2026-12](../examples/signet-wallet-2026-12/README.md) and replayed offline
  by the tests.

## The site

* **A page on BIP 362**, [btcmigrationkit.com/bip-362/](https://btcmigrationkit.com/bip-362/), in
  the 16 languages: an address or a `scriptPubKey` classified in your browser, pay-to-public-key and
  bare multisig outputs included, its history read from a public server only once you choose one,
  the BIP's table of output types, and its script vectors as samples.
* **Learn pages on the proposals around BIP 362**: P2MR explained and compared with Taproot, BIP 361
  explained, BIP 360, BIP 361 and BIP 362 compared, and "do you have to wait for BIP 360?".
* **The presentation video**, in the home page's hero: the site's own picture of it until you click,
  then YouTube's player (youtube-nocookie.com) in a window of the page. Nothing is asked of YouTube
  before the click, as the privacy section says.
* **The kit's name, for the engines and the directories.** Every page's structured data names the
  kit "BTC Migration Kit", with `btcmigrationkit` and `btcmigrationkit.com` as its other spellings,
  and points to its pages on GitHub, crates.io and npm. The card text link previews show describes
  the whole kit in the 16 languages. The site holds an IndexNow key file, so that Bing and the other
  engines that take the protocol can be told of its new pages.
* **Your language**: arriving on a page in a language your browser does not put first, you are
  offered yours, in it, and taken to the same page. Nothing is kept on your device.

## For wallet makers: the library

No published crate's code changes: code written for 0.1.4 builds unchanged, and a report is the
same but for the tool's version. What crates.io and npm show changes: each description names the
kit "BTC Migration Kit", and the keywords are the words people search by (`bip362` on every crate
that names BIP 362 and on `bmk-custody` and `bmk-finalize`, `exposure`, `quantum`; on the npm
package, thirteen keywords instead of five, `bip-362`, `public-key-exposure` and `taproot` among
them). The WebAssembly module of `@btcmigrationkit/wasm` changes only by the version it states.

## Known limits

* **The known answers are a sample**, 103 outputs chosen to cover each type and level: they show
  that the kit judges real outputs as BIP 362 says, they do not measure the chain.
* **A reading paced for a public server is slow**: one request a second. A wallet with a long
  history is read faster from your own server, on this machine or with the options above.
* **A transaction left out by the bound** costs its evidence: its outputs come out `UNDETERMINED`
  where the whole history might give another level. Raise `--max-prevout-fetches`, or read from your
  own server.
* **The hardware signers** are those of 0.1.4: run on the main network from their makers' source
  without the device, none has been tried on the device itself, and the NGRAVE ZERO not at all.
* **Signatures.** No file carries a developer certificate: macOS and Windows warn at the first
  launch ([RELEASING.md](RELEASING.md)).
