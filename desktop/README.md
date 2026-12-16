# The kit's window

BTC Migration Kit in a desktop window, two ways through it:

* **Migrate a wallet**, for a person: the wallet's public descriptors (or an extended public key
  with its origin, a Coldcard export, Bitcoin Core's `listdescriptors`; an address list can be
  checked, not migrated), the chain read through a public server with nothing to install, the
  exposure report (BIP 362, its levels named as the site names them), the plan to a new address of
  the same wallet at a rate from the server's fee estimates, the PSBT for the person's signer (file
  or animated QR code) with what the signer must show, the signer's answer checked against the plan,
  the broadcast, "Raise the fee" for a transaction that waits, and the check after six
  confirmations, as the command line counts them. Read through a public server, the outputs whose
  key was never seen read Not known and stay unless the person asks: a coin just migrated reads so
  too. Every refusal says what to do in the window, the kit's own words folded under Details
  (`ui/plain.js`). [docs/MIGRATING.md](../docs/MIGRATING.md) says the same with the command line.
* **Custodian mode**, for a custodian ([docs/CUSTODY.md](../docs/CUSTODY.md)): policy, plan,
  signers, finalize, after, export, audit log.

Every step of the kit is a call of its local API ([docs/API.md](../docs/API.md)), answered in the
window's own process. The window holds no key and never asks for one: what looks like a private key
or a recovery phrase is refused before it is read.

## What it connects to

The custodian mode connects nowhere. In "Migrate a wallet" the window connects to one server, the
one the person chooses for the facts of their wallet:

* by default a public Esplora server: mempool.space (blockstream.info as the second choice), for
  Bitcoin, Testnet4, Testnet3 and Signet. The window says first, in one sentence, that this server
  will see the addresses of the wallet and can link them; it is asked nothing until the person
  agrees, with one button. It sees no key and cannot move the coins.
* or, for more privacy, the person's own Esplora (`http://` or `https://`) or Electrum (plain TCP)
  server, on this computer by default; one on another machine only once the person agrees too;
* or nothing at all: a facts file written by `bmk-facts` (from a full node, for instance) is opened
  instead, and the window then shows the commands that send the transaction from a node.

The facts are read by the kit's own sources (`bmk-sources`, as `bmk-facts esplora` and
`bmk-facts light` read them, with the neighbour scripts): every listed transaction checked against
its block by a Merkle proof. A finalized transaction is sent only to that same server, only once
the person confirms it in the window (through the system's `curl` for Esplora, the server's
broadcast method for Electrum), and the txid the server answers must be the transaction's own.
Just before, the server's tip is read again: a transaction whose lock time, the tip the plan was
made at and which the plan shows, is above it is not sent, and the window names both blocks.
The new address of the plan is checked by the server's index (`bmk plan --accept-partial-history`):
past every address the wallet used, with no transaction the server knows of, its key in none. A
server can leave a transaction out: the address is new as far as that server knows; see
[THREAT-MODEL.md](../THREAT-MODEL.md).

## Layout

* `ui/`: the page. Plain HTML, CSS and JavaScript modules (`app.js`, the window and the custodian
  mode; `personal.js`, "Migrate a wallet"; `plain.js`, the levels' names and the kit's refusals in
  plain words), no framework and nothing loaded from another origin: the
  Inter font, the Lucide icons (`icons.js`) and the QR code generator
  (`vendor/qrcode-generator-2.0.4.mjs`, MIT, SHA-256 `ea91d711...`) are carried here with their
  licences. Its CSP allows its own files and the window's commands only, and no style attribute.
* `src-tauri/`: the native side (Tauri 2), a Cargo workspace of its own: Tauri brings an async
  runtime and a web view that the kit's workspace refuses. The kit's crates come in by path,
  unchanged, at the versions of the kit's lock. Its commands: `rpc` (a call of the API, with the
  audit log chosen), `choose_log` (open an audit log or start one), `save_text` and `save_bytes`
  (save what the kit wrote, where the person says, whole or not at all: `src/saving.rs`), and for a person's migration (`src/personal.rs`)
  `wallet`, `facts`, `fees` (the fee estimates of the server the facts came from, and of no other),
  `addresses`, `report_pdf` and `broadcast` (`src/broadcast.rs`, the one file that runs a program:
  `curl`).
* `dev/`: the page in a browser, for development and for its proofs. `serve.mjs` serves `ui/` on
  a loopback address, passes the API's calls to a `bmk-api` it starts (with a cookie, and the
  custodian's audit log when `--log` names one: the kit then writes PSBTs and finalizes only under a
  policy; without it, no log, as the person's own window) and the window's own commands to `bmk-window-native` (the same functions, built only with
  the `dev-native` feature, never bundled); `demo.mjs` writes a demo's files from the migration
  vectors, with test keys.

## Run

```
cd desktop/src-tauri
cargo run
```

On Linux, the WebKitGTK and GTK development packages are needed first (on Debian and Ubuntu:
`libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev`). The downloadable builds are made by
`.github/workflows/release.yml` ([docs/RELEASING.md](../docs/RELEASING.md)).

In a browser, on the real kit, with the demo's files:

```
cargo build -p bmk-api -p bmk-custody
(cd desktop/src-tauri && cargo build --features dev-native --bin bmk-window-native)
node desktop/dev/demo.mjs --custody target/debug/bmk-custody --out /tmp/demo
node desktop/dev/serve.mjs --api target/debug/bmk-api --log /tmp/demo/audit.log \
  --native desktop/src-tauri/target/debug/bmk-window-native
```

The demo's keys are test keys (32 times 0x11, 0x22 and 0x33): never send coins to its descriptors.

## Proofs

* `node --test desktop/dev/window.test.mjs`: the development server, the page's helpers and the
  window's own commands against the real `bmk-api` (five classes);
* `node --test desktop/dev/audit-ux.test.mjs`: the findings of the comprehension audit of
  2026-12-13, each held on the pages the window draws from the real kit's answers;
* `node --test desktop/dev/fix-window.test.mjs`: what that audit and the completeness audit asked of
  "Migrate a wallet" (fee estimates, Not known kept unless asked, Raise the fee, refusals in plain
  words, six confirmations), the window's own calls reaching the real kit (five classes);
* `cd desktop/src-tauri && cargo test`: the native side on Tauri's mock runtime, the page's calls
  as the window sends them, with and without an audit log, the window's configuration held to its
  page, and a whole migration through the window's commands against a fake Esplora server on this
  machine, from the wallet to the broadcast and the check after (five classes);
* `CHROME_BIN=... node desktop/dev/smoke.mjs`: a person's walk through "Migrate a wallet" and a
  custodian's through the custodian mode, in a headless Chrome, refusals included (five classes;
  `SMOKE_SHOTS=dir` saves a picture of each state: `migrate-00-start.png` to
  `migrate-13-after.png`, then `01-policy-empty.png` to `16-plan-made.png`). Not part of
  `scripts/ci.sh`: it needs a browser.

`scripts/ci.sh desktop` runs all but the last.
