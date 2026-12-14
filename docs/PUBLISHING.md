# Publishing the library

How the kit's library goes out: nine Rust crates on crates.io, and the WebAssembly module as the npm
package `@btcmigrationkit/wasm`. Nothing is published until a maintainer runs the commands at the
end of this page, from a release commit. Version 0.1.1 went out on 2026-12-13, from its tag: the
nine crates on crates.io and the package on npm.

## What is published, and why

| Crate | crates.io | Why |
| --- | --- | --- |
| `bmk-core` | yes | the BIP 362 rules and the facts format: what every integration needs |
| `bmk-inputs` | yes | what a wallet gives the scan, and the refusal of secrets |
| `bmk-scan` | yes | the scan and its report, the format other tools read |
| `bmk-plan` | yes | the migration plan and the check after it |
| `bmk-psbt` | yes | the PSBT versions each signer reads |
| `bmk-transport` | yes | the texts and QR codes a PSBT travels in |
| `bmk-finalize` | yes | the signatures verified and the transaction held to the plan |
| `bmk-custody` | yes | the custodian's mode; `bmk-ops` depends on it, and a crate on crates.io can only depend on crates there |
| `bmk-ops` | yes | the operations on values in memory, the shortest way in from Rust |
| `bmk-sources` | no | the only crate that opens sockets and runs a program (`curl`): it serves the `bmk-facts` command, and no published crate links it; a wallet brings its own chain data as a facts document ([FACTS-FORMAT.md](FACTS-FORMAT.md)) |
| `bmk-api` | no | the local API's server: a program that listens on this machine, used through its JSON-RPC interface ([API.md](API.md)), not as a library |
| `bmk-cli` | no | the `bmk` command, not a library: the commands come with the kit's releases |
| `bmk-wasm` | no | its product is the npm package below, built by `wasm/build.mjs` with pinned tools so that the module is the same byte for byte; built from crates.io with other tools it would differ; Rust users depend on `bmk-core`, `bmk-inputs` and `bmk-scan` themselves |

A crate is internal unless its own `Cargo.toml` says `publish = true` (the workspace's default is
`publish = false`). Each published crate carries its description, the licence `MIT OR Apache-2.0`
with both licence files, the repository, the site, its page on docs.rs, its README, keywords and
categories; it packages its sources, its examples, its README and the licences, and leaves its tests
in the repository, since they read the repository's vectors and documents. Every public item is
documented: the crates warn on `missing_docs`, and the CI refuses a warning.
`scripts/repo-checks.mjs` holds every crate to this page, and the step `build` of `scripts/ci.sh`
packages the nine as crates.io would receive them (`cargo package`), each one then built from its
package alone (it warns that each test is left out of its package, which is the intent), then builds
their documentation as docs.rs will, refusing any warning (`cargo doc`).

## Order

A crate can be published only once every crate it depends on is on crates.io, the crates its tests
use included:

1. `bmk-core`
2. `bmk-inputs`, which uses `bmk-core`
3. `bmk-scan`, which uses `bmk-core` and `bmk-inputs`
4. `bmk-plan`, which uses `bmk-core`
5. `bmk-psbt`
6. `bmk-transport`
7. `bmk-finalize`
8. `bmk-custody`, which uses `bmk-inputs`, `bmk-plan` and `bmk-scan`, and `bmk-core` in its tests
9. `bmk-ops`, which uses the eight others

The npm package depends on no crate: it carries the compiled module.

## The npm package

`@btcmigrationkit/wasm` is the folder `wasm/`: the module, its glue and declarations and the
manifest of their SHA-256 (`wasm/pkg/`), an entry for Node.js (`wasm/node.js`), the declarations of
what the functions return (`wasm/index.d.ts`), its [README](../wasm/README.md) and the two licence
files; `npm pack --dry-run` in `wasm/` lists exactly that, and `wasm/package.test.mjs` holds it. Its
version is the kit's. The scope `@btcmigrationkit` is an organisation of the npm registry, which
must exist before the first publication.

## Before publishing

1. A release: the section Unreleased of the [changelog](../CHANGELOG.md) becomes the entry of the
   new version, the version is stated everywhere `scripts/repo-checks.mjs` names
   (`wasm/package.json` among them), and the module is rebuilt (`node wasm/build.mjs`), since it
   states the version.
2. `scripts/ci.sh` passes on that commit, every step, and so does the CI.
3. The account that publishes holds the names: on crates.io the first publication of each crate
   creates it; on npm, the organisation `btcmigrationkit` exists.

## Commands

From a clean checkout of the release commit, in this order:

```
cargo publish --locked -p bmk-core
cargo publish --locked -p bmk-inputs
cargo publish --locked -p bmk-scan
cargo publish --locked -p bmk-plan
cargo publish --locked -p bmk-psbt
cargo publish --locked -p bmk-transport
cargo publish --locked -p bmk-finalize
cargo publish --locked -p bmk-custody
cargo publish --locked -p bmk-ops
cd wasm && npm publish
```

Each `cargo publish` returns once the crate is in the index, so the next one finds it. The package's
`publishConfig` makes it public. To check without publishing, `scripts/ci.sh build` packages the
nine crates, and `npm pack --dry-run` in `wasm/` lists the package.
