# Changelog

## Unreleased

### A person's whole migration, in the app

* **"Migrate a wallet", in the window** (`desktop/`, the app BTC Migration Kit), beside "Custodian
  mode": a person's whole migration with nothing else to install and no node of their own. The
  wallet's public data (descriptors, extended public keys, a Coldcard export, Bitcoin Core's
  `listdescriptors` or addresses; a recovery phrase or a private key refused before reading, the
  field emptied, the text never repeated); the chain read through a public Esplora server after one
  agreement (mempool.space first, blockstream.info second), one's own server or a facts file as
  options; the report as JSON and PDF; the plan; the PSBT as a file or animated QR codes; the
  answer pasted or opened, finalized and held to the plan; the transaction sent through the same
  server only once the person confirms it; the check after. Played end to end on testnet4 on
  2026-12-13 (transaction f80b3322...5bb66e, block 166,254). The custodian mode still connects
  nowhere; "Migrate a wallet" connects only to the server chosen.
* **`bmk plan --accept-partial-history`** (`accept_partial_history` in the API): a server's index
  proves a destination fresh only when the facts come from a server asked about each script and its
  neighbours, about exactly the scripts the scan derived, no extended public key of the destination
  declared disclosed, and the index taken past every index used and within the addresses asked
  about; the plan records that proof (`freshness`) under its digest.
* **Downloadable builds** (`.github/workflows/release.yml`, [docs/RELEASING.md](docs/RELEASING.md)):
  the app for macOS (universal .dmg), Windows (NSIS installer) and Linux (AppImage and .deb), the
  command line for four targets, and `SHA256SUMS`, attached to the release of each tag; not signed
  yet.
* **The documentation site**, https://docs.btcmigrationkit.com: `docs/` published as three GitBook
  spaces by `scripts/publish-docs.mjs`, the app step by step with pictures, every command and option
  held to its help; the guides read the chain through a public server, a node being an option.
* **The download page** of the site (`/download/`, in 16 languages), and the exposure counters of the
  whole chain on the home page and the download page, from the public census of btc-exposure-index
  (CC0-1.0) at block 975,019.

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

* **A plan from other facts than the report's is refused**: the report records the SHA-256 of its
  facts, and `bmk plan` now compares it. A plan whose outputs do not pay its destination is refused
  when read, so `bmk psbt` never marks such an output as the destination; a PSBT too large for the
  signer's QR codes is still written as a file, with a warning.
* **The local API reads each connection in its own thread** (at most 32, 60 seconds each), the calls
  still one at a time: a client without the cookie no longer holds up the owner's calls. `bmk-api
  --help` answers, and cargo-deny reads the window's lock file.
* **The custodian's gate is checked against the plan's transactions.** It read the destination,
  the amounts and the fees in what the plan declares, never in the unsigned transactions: a plan
  rewritten with its digest recomputed, paying another script, passed the gate with a quorum of
  one, as did fees declared too low or an input taken out of the list. Each transaction is now held
  to the plan before the policy is evaluated.
* **A recovery phrase in a Coldcard file is refused.** A phrase in the multisig configuration or in a
  member of a generic export was skipped and the file accepted; it is now refused without being
  repeated.
* `bmk-custody --help` prints its whole help and exits 0.
* **A pasted PSBT text whose tenth byte falls inside a character is refused.** `read_psbt` sliced
  the text at its tenth byte to look for the hex magic and panicked there; it now compares bytes.
  Found by fuzzing the QR decoders.
* The README lists exit code 7 (`psbt`, `finalize`, `after`: a check before or after the broadcast
  failed).
* `scripts/ci.sh` follows `CARGO_TARGET_DIR` for the steps that run the binaries it built.
* **A server whose name gives several addresses is read at the first one that can be reached.**
  The sources tried only the first address the resolver gave: a public Esplora with two of its
  sixteen addresses down failed whenever one of those came first, and a local server bound to
  127.0.0.1 and named `localhost` failed where `localhost` gives `::1` first. Each address is now
  tried in turn when no connection could be made there; a request that reached a server is never
  sent again to another address. Under the local-only default, a name is refused when any of its
  addresses is not on this machine.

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
