# Developers

For wallets, services and contributors: the kit's code as a library, its local API, its file
formats, and how it is built and released. The kit is open source, under the MIT or the Apache 2.0
licence, at your choice: [github.com/btcmigrationkit/btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit).

* [Integrating the kit](../INTEGRATING.md): the WebAssembly module, the Rust crates and what each
  holds, the local API, and the vectors to hold an integration to.
* [The local API](../API.md): `bmk-api`, JSON-RPC 2.0 on this machine, every method and its
  parameters.
* [API stability of the library crates](../API-STABILITY.md): what a release may change without
  breaking you.
* [Chain facts format](../FACTS-FORMAT.md): the `chain-facts/1` file that `bmk-facts` writes and
  `bmk scan` reads.
* [Building from source](building.md): the tools, the app, the checks of the CI.
* [What the kit does, and what it does not](what-it-does.md), piece by piece.
* [Scanning and chain facts in detail](scanning.md): every input, source and option.
* [Migration and custodian mode in detail](migration.md): what each step checks.
* [The address-check page and the site](site.md).
* [BIP 362 version, test vectors and tests](verification.md).
* [Layout of the repository](layout.md).
* [Publishing the library](../PUBLISHING.md): the crates on crates.io and the npm package.
* [Release notes 0.2.0](../release-notes-0.2.0.md), [0.1.5](../release-notes-0.1.5.md), [0.1.4](../release-notes-0.1.4.md), [0.1.3](../release-notes-0.1.3.md),
  [0.1.2](../release-notes-0.1.2.md), [0.1.1](../release-notes-0.1.1.md), [0.1.0](../release-notes-0.1.0.md).
* [The threat model](../../THREAT-MODEL.md):
  what the kit defends, and what it does not.

Report a vulnerability privately, never in a public issue:
[SECURITY.md](../../SECURITY.md).
