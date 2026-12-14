# BTC Migration Kit

BTC Migration Kit tells you, for each unspent output of your Bitcoin wallet, whether the chain
already shows the public key that output depends on, and moves the outputs whose key is shown to
fresh addresses of the same wallet, signed by the signer you already use. It follows
[BIP 362](https://github.com/bitcoin/bips/pull/2294), "Output Public Key Exposure Classification"
(version 0.8.1). It is open source, under the MIT or the Apache 2.0 licence, at your choice.

Nothing to install but the app: it reads the chain through a public server (the Esplora servers of
mempool.space or blockstream.info), and that server sees your wallet's addresses. A server or node
of your own is an option, for more privacy; it is never required.

## Who it is for

* **A person with a wallet.** Give the app your wallet's public data
  ([where to find it](guide/find-your-public-data.md)), read the report, and move what it says to
  move, with your own signer: [Migrate a wallet](guide/migrate-a-wallet.md).
* **A custodian.** The same migration under a written policy, approved by named people, with an
  audit log and exports for reporting: [Custodian mode](guide/custodian-mode.md).
* **A wallet or a service.** The WebAssembly module, the Rust crates and the local API: see
  [Developers](developers/README.md).

## What it does

* It reads your wallet's **public** data: output descriptors, extended public keys, the exports of
  Bitcoin Core and Coldcard, or a list of addresses, which can be checked, not moved.
* It reads the chain from the source you choose, and writes a facts file.
* It gives each unspent output one of the four levels of BIP 362, with the evidence behind it, in a
  JSON report and a PDF: [what the levels mean](guide/levels.md).
* It plans the move: which outputs, in what order, to which fresh addresses of your wallet, at what
  fee, and with a ceiling on the fee.
* It writes the unsigned transactions (PSBTs) for your signer, as a file or as the animated QR code
  the signer reads (BBQr or UR); eleven signers are known by name.
* It verifies what the signer gives back, signature by signature, and holds the transaction to the
  plan before it is broadcast.
* Once the transaction confirms, it checks on chain that the move happened as planned.

## What it never does

* It never asks for, holds, derives or shows a private key or a recovery phrase. Give one by
  mistake and the input is refused before it is read, and never repeated.
* It never signs a transaction: your signer does.
* It gives no score and claims nothing beyond what the chain shows. When it finds nothing, it says
  "no exposure found on chain", nothing more.

## Three ways to use it

1. **The app**, BTC Migration Kit, for macOS, Windows and Linux: [Install](guide/install.md), then
   [Migrate a wallet](guide/migrate-a-wallet.md) or [Custodian mode](guide/custodian-mode.md).
2. **The command line**: `bmk`, `bmk-facts`, `bmk-custody` and `bmk-api`, every command and
   option documented: see [The command line](command-line/README.md).
3. **The local API**: `bmk-api` serves the same operations to software on the same machine,
   JSON-RPC 2.0 with a cookie, as Bitcoin Core does: see [Developers](developers/README.md).

## Try one address first

The site [btcmigrationkit.com](https://btcmigrationkit.com/) checks addresses in your browser, with
the kit's own code compiled to WebAssembly. By default nothing is sent: an address that shows its
key by its type alone is named at once. If you pick one of the public servers it lists, and tick
that it will see the addresses, the page reads their history and classifies them as the app would.

## Read next

* [Install](guide/install.md): download, check the SHA-256 sums, first launch.
* [Where do I find my descriptor or xpub?](guide/find-your-public-data.md): in Sparrow, Electrum,
  Bitcoin Core, Coldcard, Ledger Wallet and Trezor Suite.
* [Migrate a wallet](guide/migrate-a-wallet.md): the app, step by step, from your wallet to the
  check after the move.
* [The proof on the main network](guide/mainnet-proof.md): a migration of real bitcoin made with
  the app, every screen, every transaction and every file.
* [The matrix on the main network](guide/mainnet-matrix.md): the migrations of real bitcoin made
  before 0.1.3, each a different path through the kit, and what they found.
* [What the levels mean](guide/levels.md) and [Questions](guide/questions.md).
