# btc-migration-kit 0.1.1

The second release of btc-migration-kit. A person can now make their whole migration in the app,
with nothing else to install and no node of their own; the app and the command line are
downloadable for macOS, Windows and Linux; the library is ready for wallet makers; the
documentation has its own site; and an audit of the whole kit, every verdict held by a test, is
answered. The full list is in [CHANGELOG.md](../CHANGELOG.md).

These files are not signed yet: macOS and Windows warn the first time they are opened, and
[RELEASING.md](RELEASING.md) says what that looks like and how to check each file against
`SHA256SUMS`. The first signed, reproducible release is planned.

## What is new

* **Migrate a wallet, in the app.** The app BTC Migration Kit takes a person through the whole
  migration: the chain read through a public server (the Esplora of mempool.space by default,
  blockstream.info as a second), which sees the wallet's addresses, a server of their own being an
  option; the report; the plan; the PSBTs for their signer, as a file or QR codes; the signatures
  checked and the transaction held to the plan; the transaction sent through the same server once
  they confirm it; and the check after. It was played end to end on testnet4 on 2026-12-13: one
  output of 82,000 sats moved for a fee of 199 sats in transaction
  `f80b3322f89f07cc71aaa668ebe5e1249a75e98535933451b69cd2dde45bb66e`, confirmed in block 166,254.
  The custodian mode keeps its own path in the same app.
* **A plan from a server's facts** (`bmk plan --accept-partial-history`). A server gives a partial
  history; the plan takes its index as the proof that a destination is fresh only when the person
  accepts it, only when the server was asked about every script of the wallet and its neighbours,
  and it records that choice under its digest.
* **Downloads.** The app for macOS (universal), Windows and Linux (AppImage and .deb), and the
  command line for macOS, Linux and Windows, built by `.github/workflows/release.yml` from this tag,
  with `SHA256SUMS`. https://btcmigrationkit.com/download/
* **The library.** Nine crates for wallet makers (`bmk-core` to `bmk-ops`) and the WebAssembly
  module as the npm package `@btcmigrationkit/wasm`, ready for crates.io and the npm registry but not
  published yet ([PUBLISHING.md](PUBLISHING.md)): until they are, they are used from the repository,
  as the integration guide shows, whose every snippet is part of an example the CI runs
  ([INTEGRATING.md](INTEGRATING.md)).
* **The documentation site**, https://docs.btcmigrationkit.com: the app step by step with pictures of
  the testnet4 migration, the command line with every command and option held to its help, and the
  pages for developers.

## Fixed

The audit of 2026-12-13 gave 67 verdicts, each held by a test in this repository; what it found is
fixed in this release, among which:

* the custodian's gate is checked against the transactions of the plan, not only what the plan
  declares;
* a plan made from other facts than the report's is refused;
* a PSBT never marks as the destination an output that does not pay it;
* a PSBT too large for the signer's QR codes is still written as a file;
* a client without the cookie no longer holds up the owner's calls to the local API;
* a recovery phrase is named as such wherever it is pasted, including one word per line, and refused
  in a Coldcard file;
* a pasted PSBT text whose tenth byte falls inside a character is refused instead of stopping the
  program (found by fuzzing);
* a server whose name gives several addresses is read at the first one that answers.

And, beyond the audit: `bmk finalize` accepts an answer the signer has already finalized (Bitcoin
Core does by default), its signatures checked like any other against the plan; no step of the
migration asks for a node any more (the previous transactions are read from the same server, and the
command line ends on a public server's broadcast page, one's own node an option); and the app says a
server that does not answer in plain words, with a way to try again or choose another server.

## What it never does

It never asks for, derives or prints a wallet's private key or recovery phrase, and never signs a
transaction. The command line never broadcasts; the app broadcasts a transaction only once the
person confirms it, through the server they chose. The scanner opens no network connection. It gives
no score and claims nothing beyond what the chain shows. What it defends and what it does not is set
out in [THREAT-MODEL.md](../THREAT-MODEL.md).

## Known limits

The files are not signed; the QR formats of Keystone, Passport, Jade and SeedSigner have not been
tried on the devices themselves; a server's facts prove a destination fresh only as far as that
server knows (a full node's complete history remains the stronger proof); the full mode's index
suits a test chain more than the main chain for now.
