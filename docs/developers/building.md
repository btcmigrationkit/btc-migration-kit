# Building from source

Everything the releases hold can be built from a checkout of the repository. The builds are not
reproducible yet: a binary you build will not have the bytes of the release's.

## The command-line tools

Rust 1.92 or later:

```
git clone https://github.com/btcmigrationkit/btc-migration-kit
cd btc-migration-kit
cargo build --release --locked
```

The four programs are then in `target/release/`: `bmk`, `bmk-facts`, `bmk-custody` and `bmk-api`.
Check them with the BIP 362 vectors:

```
target/release/bmk vectors
```

## The app

The window is a Cargo workspace of its own, in `desktop/src-tauri`, because Tauri brings an async
runtime and a web view that the kit's workspace refuses. To run it:

```
cd desktop/src-tauri
cargo run --release
```

On Linux the window needs the WebKitGTK and GTK development packages first (on Debian and Ubuntu:
`libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev`). Its page also runs in a browser, against the
real kit, for development: see
[desktop/README.md](../../desktop/README.md).

## The checks of the continuous integration

One script runs the same steps as the CI, on your machine:

```
scripts/ci.sh --list
scripts/ci.sh fmt clippy test
scripts/ci.sh
```

The `vectors` step needs a checkout of the reference implementation of BIP 362
(`KIT_REFERENCE_DIR`), and the `wasm` step the pinned tools that `wasm/build.mjs` names. Before a
pull request, read
[CONTRIBUTING.md](../../CONTRIBUTING.md):
one topic per pull request, and tests in the kit's five classes.

## The WebAssembly module and the site

The module the address-check page runs is rebuilt from a copy of the sources and compared byte for
byte with the one the repository holds; the site is built twice and compared the same way:

```
node wasm/build.mjs --check
node web/build.mjs --check
```

## This documentation

The pages are in `docs/` of the repository. `scripts/publish-docs.mjs` writes from them the tree of
the documentation site, three spaces (the guide, the command line, the developers), each with its
pages, its pictures and its table of contents:

```
node scripts/publish-docs.mjs --out ../docs-site
```

The command reference holds each tool's help as the tool prints it; after a change of a tool's help,
`BMK_WRITE_DOCS=1 cargo test -p bmk-cli --test docs` writes it again.
