# btc-migration-kit 0.1.0

The first release of btc-migration-kit: open-source tools that tell, for each Bitcoin output,
whether its public key is already on the chain, following BIP 362 version 0.8.1, and that move the
outputs whose key is visible to fresh addresses with the signer their owner already uses.

This release is built from source. It is not signed; the first signed, reproducible release is
planned. The full list is in [CHANGELOG.md](../CHANGELOG.md).

## What it does

* `bmk scan` gives each unspent output of a wallet one of the four BIP 362 levels, with the
  evidence behind it, from public wallet data and a file of chain facts, in a JSON report and a PDF.
* `bmk-facts` reads those facts from a source you choose: your own Bitcoin Core node (its REST
  interface, a watch-only wallet or its UTXO set), an Electrum or Esplora server, the tables of
  btc-exposure-index, or a signed compact filter.
* `bmk plan`, `bmk psbt`, `bmk finalize` and `bmk after` move the outputs whose key is visible:
  unsigned PSBTs for your signer, its signatures verified and the transaction held to the plan
  before you broadcast it from your own node, then a check on chain.
* `bmk-custody` adds, for a custodian, a policy signed by a quorum of approvers, approvals of each
  plan, an audit log whose alteration is detectable, and exports; `bmk-api` serves the same
  operations on this machine; `desktop/` is a window over them.
* btcmigrationkit.com runs the classification in a browser (nothing is sent unless you pick a public
  server) and explains public keys and the BIP 362 levels in 16 languages.

## Build

Rust 1.92 or later, from a checkout of this release:

```
cargo build --release --locked
target/release/bmk scan --network regtest \
    --facts examples/regtest-facts.json \
    --addresses examples/regtest-addresses.txt \
    --out report.json
```

## Verify

```
target/release/bmk vectors                    # the BIP 362 vectors and the 145 reference vectors
scripts/ci.sh                                 # the CI's steps, as GitHub runs them
node wasm/build.mjs --check                   # the WebAssembly module, rebuilt byte for byte
node web/build.mjs --check                    # the site, built twice and compared byte for byte
```

`scripts/ci.sh vectors` also runs the differential bench against the reference implementation of
BIP 362 (`KIT_REFERENCE_DIR` names its checkout), and `node wasm/build.mjs --check` needs the
pinned tools listed in `wasm/pkg/manifest.json`. The site's files can be compared with the
`manifest.json` it serves.

## What it never does

It never asks for, derives or prints a wallet's private key or recovery phrase, never signs a
transaction and never broadcasts one. The scanner opens no network connection; `bmk-facts` connects
only to the server you name. It gives no score and claims nothing beyond what the chain shows. What
it defends and what it does not is set out in [THREAT-MODEL.md](../THREAT-MODEL.md).

## Known limits

The QR formats of Keystone, Passport, Jade and SeedSigner have not been tried on the devices
themselves; the full mode's index suits a test chain more than the main chain for now; no
reproducible build of the command-line tools or of the window is published yet.
