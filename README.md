<div align="center">

<img src="web/logo.svg" width="112" height="112" alt="The BTC Migration Kit logo: a bitcoin coin and an arrow">

# BTC Migration Kit

**Find the bitcoin whose public key is already on the chain, and move it with your own signer.**

[Website](https://btcmigrationkit.com/) · [Download](https://btcmigrationkit.com/download/) · [Documentation](https://docs.btcmigrationkit.com) · [Learn](https://btcmigrationkit.com/learn/)

[![build](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=build&label=build)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)
[![test](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=test&label=test)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)
[![clippy](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=clippy&label=clippy)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)
[![fmt](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=fmt&label=fmt)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)
[![deny](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=deny&label=deny)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)
[![vectors](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=vectors&label=vectors)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)
[![wasm](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=wasm&label=wasm)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)
[![web](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=web&label=web)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)
[![desktop on Linux](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=desktop%20%28ubuntu-24.04%29&label=desktop%20Linux)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/desktop.yml?query=branch%3Amain)
[![desktop on macOS](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=desktop%20%28macos-15%29&label=desktop%20macOS)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/desktop.yml?query=branch%3Amain)
[![repo](https://img.shields.io/github/check-runs/btcmigrationkit/btc-migration-kit/main?nameFilter=repo&label=repo)](https://github.com/btcmigrationkit/btc-migration-kit/actions/workflows/ci.yml?query=branch%3Amain)

[![latest release](https://img.shields.io/github/v/release/btcmigrationkit/btc-migration-kit?label=release)](https://github.com/btcmigrationkit/btc-migration-kit/releases/latest)
[![crates.io](https://img.shields.io/crates/v/bmk-core?label=crates.io)](https://crates.io/crates/bmk-core)
[![npm](https://img.shields.io/npm/v/%40btcmigrationkit%2Fwasm?label=npm)](https://www.npmjs.com/package/@btcmigrationkit/wasm)
[![licence: MIT or Apache-2.0](https://img.shields.io/badge/licence-MIT%20or%20Apache--2.0-blue)](#licence)

</div>

## Contents

* [What it is](#what-it-is)
* [The four levels](#the-four-levels)
* [Quick start](#quick-start)
  * [Download](#download)
  * [Checking a download](#checking-a-download)
  * [Run](#run)
  * [Build and run](#build-and-run)
  * [Example](#example)
* [How it works](#how-it-works)
* [What it never does](#what-it-never-does)
* [Read more](#read-more)
* [Licence](#licence)

## What it is

Open-source tools for Bitcoin wallets. For each unspent output, they tell whether the chain already
shows the public key that output depends on. The outputs whose key is visible can then be moved to
fresh addresses, with the signer you already use.

The levels follow BIP 362 version 0.8.1,
["Output Public Key Exposure Classification"](https://github.com/bitcoin/bips/pull/2294).

It comes as an app for macOS, Windows and Linux, a command line, a local API, a library (Rust crates
and a WebAssembly module) and a web page that checks addresses.

The kit holds no wallet key and signs no transaction. Only its window broadcasts one, once you
confirm it, through the server you chose.

![The app's report step: the unspent outputs of a wallet, their BIP 362 level and what to do](web/shots/migrate-report.webp)

Status: version 0.1.5, with its [CHANGELOG.md](CHANGELOG.md). The app and the command line can be
downloaded or built from source. A release signed with certificates, and reproducible builds, are
planned.

[Back to top](#btc-migration-kit)

## The four levels

| Level | Code | When | Action |
| --- | --- | --- | --- |
| Key already visible | `EXPOSED_AT_REST` | the chain shows a public key the output depends on | `MIGRATE` |
| Visible when spent | `EXPOSED_ON_SPEND` | a complete history was checked: no exposure found on chain | `SWEEP_WHEN_SPENDING` |
| Not known | `UNDETERMINED` | the data establish no other level | `MIGRATE` |
| Not exposed | `NOT_EXPOSED` | reserved by BIP 362; no type qualifies today | `NONE` |

Read through a public server, an output with no evidence against it stays **Not known**, and the app
keeps it unless you ask to move it. [What the levels mean](docs/guide/levels.md).

[Back to top](#btc-migration-kit)

## Quick start

To check a few addresses without installing anything, use
[btcmigrationkit.com](https://btcmigrationkit.com/). The check runs in your browser, and nothing is
sent unless you pick a public server.

### Download

Get the app or the command line from the
[download page](https://btcmigrationkit.com/download/) or the
[latest release](https://github.com/btcmigrationkit/btc-migration-kit/releases/latest). The
[Install guide](docs/guide/install.md) goes through it, system by system.

### Checking a download

No file is signed with a developer certificate yet, so check what you downloaded. Put `SHA256SUMS`
in the same folder as the file.

**Its SHA-256**, on macOS:

```
shasum -a 256 -c SHA256SUMS --ignore-missing
```

On Linux:

```
sha256sum -c SHA256SUMS --ignore-missing
```

On Windows, then compare the result with the file's line in `SHA256SUMS`:

```
Get-FileHash <file>
```

**Its provenance**, for the releases after 0.1.1. GitHub attests each file and `SHA256SUMS` when the
release workflow builds them. The GitHub CLI says whether a file was built by this repository's
workflow, and from which commit:

```
gh attestation verify <file> --repo btcmigrationkit/btc-migration-kit
```

**The maintainer's signatures** of `SHA256SUMS`, from 0.1.2 (the first release signed). The two
public keys are in [keys/](keys/README.md), and either one checked is enough.

The Ed25519 signature, `SHA256SUMS.minisig` (key `keys/minisign.pub`, `9B21A5EE7AD201FF`), with any
minisign:

```
minisign -Vm SHA256SUMS -p minisign.pub
```

The SLH-DSA signature (hash-based), `SHA256SUMS.minisig2` (key `keys/minisign2.pub`,
`3122616FB16070E1`), with minisign 2.0 or later:

```
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -p minisign2.pub
```

The release workflow is ready to sign the macOS files (Developer ID and notarization) and the
Windows ones (Authenticode) once their settings exist. Who signs what, and under which rules: the
[Code signing policy](CODE-SIGNING-POLICY.md).

### Run

In the app, choose **Migrate a wallet** or **Custodian mode**:
[the migration, step by step](docs/guide/migrate-a-wallet.md).

With the command line, first check the tools against the test vectors of BIP 362:

```
bmk vectors
```

Then follow [a migration in six commands](docs/command-line/README.md).

### Build and run

Rust 1.92 or later.

Build the four programs:

```
cargo build --release
```

Scan the example wallet of the repository:

```
target/release/bmk scan --network regtest \
    --facts examples/regtest-facts.json \
    --addresses examples/regtest-addresses.txt \
    --out report.json
```

Every input and option: [Scanning and chain facts](docs/developers/scanning.md).

### Example

`examples/` holds the synthetic regtest wallet scanned above: six outputs, each meeting one rule
([what each one shows](docs/developers/scanning.md)).

[Back to top](#btc-migration-kit)

## How it works

1. **Read your wallet's public data:** output descriptors, extended public keys, Bitcoin Core and
   Coldcard exports, or a list of addresses (which can be checked, not moved).
2. **Read the chain** from the source you choose: a public server, which then sees your addresses, or
   your own node or server.
3. **Give each unspent output a level**, with the evidence behind it, in a JSON report and a PDF.
4. **Plan the move** and write unsigned transactions (PSBTs) for your signer, as files or QR codes.
5. **Check what the signer returns**, signature by signature, and hold the transaction to the plan
   before it is broadcast.
6. **Check the result** on chain, once it is confirmed.

Custodians run the same steps under a written policy, with approvals and an audit log:
[Custodian mode](docs/CUSTODY.md).

[Back to top](#btc-migration-kit)

## What it never does

* **No keys.** It never asks for, derives or prints a wallet's private key or recovery phrase.
  Private key material, or what looks like a recovery phrase where public data is expected, is
  refused before parsing and never repeated.
* **No signing of a transaction.** Your signer signs; the kit verifies what it returns.
* **No network in the scan.** `bmk scan` opens no connection: no node, no server, no telemetry.
* **No score.** It claims nothing beyond what the chain shows: when nothing is found, it says
  "no exposure found on chain".

The full list, with what proves each point:
[What the kit does, and what it does not](docs/developers/what-it-does.md).

[Back to top](#btc-migration-kit)

## Read more

The documentation site, [docs.btcmigrationkit.com](https://docs.btcmigrationkit.com), holds the app step by
step, the command line and the pages for developers. It is built from `docs/` by
`scripts/publish-docs.mjs` ([docs/README.md](docs/README.md)).

| To | Read |
| --- | --- |
| check your addresses on the command line | [Checking your addresses](docs/GUIDE.md) |
| move your coins with your own signer | [Migrating your outputs](docs/MIGRATING.md) |
| run a migration under a policy | [Custodian mode](docs/CUSTODY.md) |
| put the kit in a wallet or a service | [Integrating the kit](docs/INTEGRATING.md), [local API](docs/API.md) |
| know the file formats and what may change | [Facts format](docs/FACTS-FORMAT.md), [API stability](docs/API-STABILITY.md) |
| see every part of the kit in detail | [What it does](docs/developers/what-it-does.md), [scanning](docs/developers/scanning.md), [migration](docs/developers/migration.md), [the site](docs/developers/site.md) |
| check the BIP 362 version, vectors and tests | [Version, vectors and tests](docs/developers/verification.md) |
| find your way in the repository | [Layout](docs/developers/layout.md), [building](docs/developers/building.md) |
| know what the kit defends | [Threat model](THREAT-MODEL.md) |
| report a vulnerability | [Security policy](SECURITY.md) |
| contribute | [Contributing](CONTRIBUTING.md) |
| know how a release is made and published | [Releasing](docs/RELEASING.md), [publishing](docs/PUBLISHING.md) |
| know what the programs send and keep | [Privacy policy](PRIVACY.md) |
| see the components of other projects | [Third-party notices](THIRD-PARTY-NOTICES.md) |

[Back to top](#btc-migration-kit)

## Licence

Licensed under either of the MIT licence ([LICENSE-MIT](LICENSE-MIT)) or the Apache License,
Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in
the Apache-2.0 licence, shall be dual licensed as above, without any additional terms or
conditions.

`vectors/bip362-0.8.1-text.json` reproduces test vectors of BIP 362, available under BSD-2-Clause
OR CC0-1.0 (the vectors additionally under CC0-1.0).

[Back to top](#btc-migration-kit)
