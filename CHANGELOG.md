# Changelog

## Unreleased

### The library, ready for wallet makers

* **Nine crates ready for crates.io** (`bmk-core`, `bmk-inputs`, `bmk-scan`, `bmk-plan`,
  `bmk-psbt`, `bmk-transport`, `bmk-finalize`, `bmk-custody`, `bmk-ops`), not published yet: each
  with its description, licence files, repository, documentation link, keywords, categories and
  README, every public item documented (`missing_docs`), and examples the CI compiles and runs.
  `bmk-sources`, `bmk-api`, `bmk-cli` and `bmk-wasm` stay in the repository.
  [docs/PUBLISHING.md](docs/PUBLISHING.md) says why, in what order the nine go out, and with which
  commands; the CI's `build` step packages them as crates.io would receive them (`cargo package`)
  and builds their documentation with warnings refused (`cargo doc`), which found an ambiguous link
  in `bmk-psbt`, now fixed.
* **The npm package `@btcmigrationkit/wasm`** (`wasm/`), not published yet: the WebAssembly module
  unchanged, an entry for Node.js that instantiates it at import, TypeScript declarations of the
  functions and of the JSON they return, a README, and an example for Node.js and one for a page,
  held by `wasm/package.test.mjs`.
* **The integration guide** ([docs/INTEGRATING.md](docs/INTEGRATING.md)) shows how a wallet
  classifies its outputs and prepares a migration with the library, from JavaScript and from Rust;
  every snippet of the guide and of the READMEs is part of an example the CI runs, and a test holds
  them to it.
* `bmk_ops::Failure` implements `std::error::Error`.

### Fixed

* **A server whose name gives several addresses is read at the first one that can be reached.**
  The sources tried only the first address the resolver gave: a public Esplora with two of its
  sixteen addresses down failed whenever one of those came first, and a local server bound to
  127.0.0.1 and named `localhost` failed where `localhost` gives `::1` first. Each address is now
  tried in turn when no connection could be made there; a request that reached a server is never
  sent again to another address. Under the local-only default, a name is refused when any of its
  addresses is not on this machine.
* **A wallet whose every spending path needs a relative lock time gets a plan it can sign.** Every
  planned input had the sequence `0xfffffffd`, which disables relative lock times: a wallet whose
  only path needs `older(144)` got a plan no signature could make valid, and `bmk finalize` refused
  it. Such an input now carries, in its sequence, the earliest `older()` that opens a path (BIP 68),
  still replaceable; an input whose every path needs an absolute lock time (`after()`) is refused by
  name, since a plan leaves the lock time at 0.
* **A recovery phrase written one word per line is named as one.** An address list or a descriptor
  file holding a phrase across its lines (numbered or not, or a few words per line) was refused at
  its first line as "not a valid Bitcoin address" or "not a descriptor"; it is now refused as a
  recovery phrase before any line is read, still without repeating it, by the command line and by
  the WebAssembly module, rebuilt.
* **`wasm/module.test.mjs` runs the `bmk` cargo built.** With `CARGO_TARGET_DIR` set, it ran the
  repository's `target/debug/bmk` instead; it now reads `CARGO_TARGET_DIR` as `scripts/ci.sh` does.

## 0.1.0 (2026-12-12)

The first release. It is built from source and not signed; the first signed, reproducible release
is planned. Release notes: [docs/release-notes-0.1.0.md](docs/release-notes-0.1.0.md).

### What it contains

* **The exposure scanner** (`bmk scan`): BIP 362 version 0.8.1, the four levels with the action key
  of its Appendix A and the evidence behind each level, from public wallet data (output
  descriptors, extended public keys, address lists, Bitcoin Core `listdescriptors` exports, the
  Coldcard generic export and multisig setup file) and a file of chain facts. A JSON report with its
  digest, and a PDF drawn from the report alone. P2MR follows BIP 360 version 0.13.0. No network
  connection.
* **The sources of chain facts** (`bmk-facts`): a local index of every block read from Bitcoin Core's
  REST interface (the only complete history), an Electrum server, an Esplora server, a watch-only
  wallet of Bitcoin Core, Bitcoin Core's UTXO set, the tables of btc-exposure-index, and a compact
  filter signed by its publisher, for a person without a node.
* **The migration** (`bmk plan`, `bmk psbt`, `bmk finalize`, `bmk after`): the outputs whose key is
  visible planned to fresh hash-committed addresses (never Taproot), unsigned PSBTs as files or as
  the QR parts the signer reads (BBQr or UR), the signatures verified and the transaction held to the
  plan before anything is broadcast, and the check on chain after it.
* **The custodian mode** (`bmk-custody`): a policy signed by a quorum of its approvers, approvals of
  each plan by quorum, no PSBT and no transaction outside the policy, an audit log whose alteration
  is detectable, and exports of a batch as JSON and CSV.
* **The local API** (`bmk-api`): the same operations as JSON-RPC 2.0, on a loopback address or a
  Unix socket, with a cookie.
* **The custodian's window** (`desktop/`): the custodian mode step by step in a desktop window, every
  step a call of the local API.
* **The WebAssembly module** (`wasm/pkg/`, rebuilt byte for byte by `node wasm/build.mjs --check`)
  and **the site** (`web/`, btcmigrationkit.com): an address check that runs the module in the
  browser and sends nothing unless the visitor picks a public server, and 12 articles, both in 16
  languages.
* **Vectors and checks**: every vector of BIP 362 and the 145 vectors of its reference
  implementation; thirteen end-to-end migration vectors, checked against the reference
  implementation and against Bitcoin Core; the differential bench; tests in five classes; the CI of
  `scripts/ci.sh`.

### Known limits

* Not signed, and no reproducible build of the command-line tools or of the window is published
  yet.
* The QR formats of Keystone, Passport, Jade and SeedSigner follow the vendors' documentation and
  have not been tried on the devices themselves.
* The full mode's index replays the stored chain in memory at each query: fine on a test chain, not
  yet on the main chain. A main-chain rebuild of the index tables has not been compared with
  btc-exposure-index yet.
* Not yet: `musig()` key expressions (BIP 390), BIP 322 signed messages, the speed target for
  100,000 addresses.
* Which public types of the library crates may change is set out in
  [docs/API-STABILITY.md](docs/API-STABILITY.md); the threat model is
  [THREAT-MODEL.md](THREAT-MODEL.md).
