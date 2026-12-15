# Layout of the repository

Where each part lives.

* The nine library crates published on crates.io (see [docs/PUBLISHING.md](../PUBLISHING.md))
  each have a README and, for `bmk-core`, `bmk-transport` and `bmk-ops`, examples (`examples/`) that the
  `test` step of `scripts/ci.sh` runs.
* `crates/bmk-core`: BIP 362 levels, key encodings, script recognition, evidence extraction from
  transactions, the `ChainFacts` trait, an in-memory index, the JSON facts parser, the classifier,
  the vector runners. No I/O, no network, `#![forbid(unsafe_code)]`.
* `crates/bmk-inputs`: descriptors (with `addr()`, `raw()`, `rawtr()` and `combo()`), extended
  public keys, address lists, `listdescriptors` exports, declared disclosures, detection of private
  keys and recovery phrases. No I/O.
* `crates/bmk-scan`: the scan (gap limit, matching, attributes) and the report, with its canonical
  JSON digest. No I/O.
* `crates/bmk-cli`: the `bmk` command. It reads and writes files, and opens no connection.
* `crates/bmk-plan`, `crates/bmk-psbt`, `crates/bmk-transport`, `crates/bmk-finalize`: the
  migration (the plan and the check after it, PSBT versions, files and QR codes,
  signatures and the checks before broadcast). No I/O.
* `crates/bmk-ops`: the operations of the command line on values in memory (scan, plan, PSBTs,
  finalization, the check after, the custodian's check), shared by `bmk` and the local API. No I/O.
* `crates/bmk-api`: the local API's methods (no I/O but the audit log's module, `local`, which
  reads and appends that one file) and its server, `bmk-api`, which listens on this machine only.
* `desktop/`: the window (a person's migration and the custodian mode): its page (`desktop/ui`, no framework, no CDN), its
  native side (`desktop/src-tauri`, a Cargo workspace of its own, since Tauri brings an async
  runtime and a web view the kit's workspace refuses), and its development server and proofs
  (`desktop/dev`).
* `crates/bmk-custody`: the custodian mode (policy, approvals, the gate's engine, the audit log),
  its library without I/O, and the `bmk-custody` command, which signs with an approver's key.
* `crates/bmk-sources`: the `bmk-facts` command and its sources (Electrum, Esplora, Bitcoin Core
  REST, RPC and watch-only wallet, index tables, compact filters); the only crate that connects to
  a server, and the only one that runs `curl` (for an `https://` Esplora).
* `crates/bmk-wasm` and `wasm/`: the classification core (bmk-core, bmk-inputs, bmk-scan) as a
  WebAssembly module for a browser page: an address list scanned against a facts document, the
  report byte for byte the one `bmk scan` writes. `wasm/` is also the npm package
  `@btcmigrationkit/wasm` ([wasm/README.md](../../wasm/README.md)): an entry for Node.js, TypeScript
  declarations, and an example for Node.js and one for a page (`wasm/examples/`), held by
  `node --test wasm/package.test.mjs`. `node wasm/build.mjs` checks the pinned tools
  (rustc 1.92.0 with `wasm32-unknown-unknown`, the wasm-bindgen CLI 0.2.130 and wasm-opt 117 of
  wasm-pack's cache, and for libsecp256k1, built with its small tables, the clang of the official
  LLVM 23.1.2 release, which `wasm/fetch-llvm.sh` fetches and checks by its SHA-256), builds with every source root remapped, refuses a module that names a path of the
  machine, and writes `wasm/pkg/` with `manifest.json` (each artifact's size and SHA-256);
  `node wasm/build.mjs --check` rebuilds from a copy of the sources in a temporary folder and
  compares byte for byte. The same command builds and checks `wasm/pkg-page/`, the module with the
  export `classify_script` that the site's page on BIP 362 alone loads (it is in no package); `node --test wasm/module.test.mjs` holds the module to `bmk scan`. The
  crate is a member of the workspace on purpose: built by a path from outside it, the module would
  change with the folder it is built in.
* `regtest/`: scenarios played on Bitcoin Core (its index, its UTXO set and a
  watch-only wallet), electrs and an Esplora server in containers, and the
  comparison of `index-tables` with btc-exposure-index's scanner on the same chain.
* `web/`: the kit's site, the address-check page, a static page that runs the WebAssembly module
  in the browser, and the learn pages (see [The address-check page](site.md)).
* `bench/differential/`: the kit against the reference implementation of BIP 362.
* `keys/`: the two public keys that sign each release's `SHA256SUMS` (Ed25519 and SLH-DSA);
  `scripts/sign-sums.mjs` makes both signatures.
* `fuzz/`: libFuzzer targets (nightly, outside the workspace).
* `schema/`, `vectors/` (`reference/`: the 145 vectors of the reference implementation;
  `migration/`: the end-to-end migration vectors; `known-answers-975019/`: real outputs of the
  main network with their level at block 975,019, and how to read them again),
  `examples/`, `docs/` (`API-STABILITY.md`: which public types may grow without a breaking release,
  and why the others may not).
