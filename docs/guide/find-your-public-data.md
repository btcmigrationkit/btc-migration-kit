# Where do I find my descriptor or xpub?

The app's first step asks for your wallet's public data: what shows its addresses, never what can
spend them. Your wallet software shows it, each in its own menu: the six below were checked against
their makers' documentation on 2026-12-13. Never give a recovery phrase or a private key instead:
the app refuses them, and needs neither.

## What to give

* **The wallet's output descriptors, or its full export.** A descriptor names the type of the
  addresses and the key they come from, with that key's origin between brackets before it: the
  fingerprint of the master key and the path to the account, as in
  `wpkh([d34db33f/84h/0h/0h]xpub.../<0;1>/*)`. The exports of Sparrow, Bitcoin Core and Coldcard
  below carry the origin.
* **An extended public key alone (`xpub`, `ypub`, `zpub`) is not enough to sign.** It shows the
  addresses, not where its key comes from: without that origin, the transaction prepared for your
  signer does not say which of the signer's keys signs each input, and a signing device does not
  sign it. When your wallet shows the master fingerprint and the derivation path beside the key,
  write them before it, between brackets, the path without its leading `m/`:
  `[d34db33f/84h/0h/0h]zpub...` (an `h` or a `'` both mark a hardened step). When it does not, use a
  way below that gives them.
* **A list of addresses can be checked, not moved.** The app reads the coins of each address and
  gives each one its level, but it moves coins to a new address of the same wallet, and a list of
  addresses gives none.

Whoever holds this data can see every address of the wallet, its balance and its whole history; it
cannot move a coin. The app reads it on this computer and sends it nowhere; the server you read the
chain from then sees the addresses.

## Sparrow

<!-- Source, checked on 2026-12-13. Sparrow's Quick Start, https://sparrowwallet.com/docs/quick-start.html:
the Settings screen of a wallet shows, for each keystore, "Master fingerprint", "Derivation" and "xpub".
Sparrow's release notes, https://github.com/sparrowwallet/sparrow/releases/tag/1.5.2 ("Import and export
a wallet as an output descriptor in a text file") and
https://github.com/sparrowwallet/sparrow/releases/tag/1.8.1 ("the Export Wallet > Output Descriptor
option"). The item "Export Wallet..." of the File menu in Sparrow's source,
https://github.com/sparrowwallet/sparrow/blob/master/src/main/resources/com/sparrowwallet/sparrow/app.fxml -->

Open the wallet, then **File**, **Export Wallet...**, and the **Output Descriptor** line: Sparrow
writes a text file of the wallet's descriptors, with their origin. Open that file in the app's Wallet
step, or paste its lines: the app skips the lines that start with `#`.

The wallet's **Settings** tab shows the same parts one by one: for each keystore, its master
fingerprint, its derivation path and its xpub.

## Electrum

<!-- Source, checked on 2026-12-13. Electrum's documentation, Cold Storage,
https://electrum.readthedocs.io/en/latest/coldstorage.html: "go to Wallet -> Information", "The Master
Public Key of your wallet is the string shown in this popup window". The fields of that window in
Electrum's source, electrum/gui/qt/wallet_info_dialog.py, https://github.com/spesmilo/electrum:
"Master Public Key", "Derivation path", "BIP32 root fingerprint". -->

**Wallet**, then **Information**: the window shows the wallet's **Master Public Key** (an `xpub`, or
a `zpub` for a SegWit wallet), with its **Derivation path** and its **BIP32 root fingerprint**. Give
the three together: for the fingerprint `d34db33f` and the path `m/84h/0h/0h`, paste
`[d34db33f/84h/0h/0h]zpub...`, the key written in full.

## Bitcoin Core

<!-- Source, checked on 2026-12-13. Bitcoin Core's RPC reference, listdescriptors,
https://bitcoincore.org/en/doc/28.0.0/rpc/wallet/listdescriptors/: "List descriptors imported into a
descriptor-enabled wallet", its argument private "(boolean, optional, default=false) Show private
descriptors". The Window menu and its Console tab, and the console's Wallet list, in Bitcoin Core's
source, https://github.com/bitcoin/bitcoin: src/qt/bitcoingui.cpp and src/qt/forms/debugwindow.ui. -->

In the window: **Window**, then **Console**; with several wallets open, choose yours in the console's
**Wallet** list. Type `listdescriptors`. From a terminal: `bitcoin-cli -rpcwallet=NAME listdescriptors`.
Paste the whole answer into the app, or save it in a file and open that: the app reads Bitcoin Core's
export as it is, each descriptor with its origin.

Never add `true` after `listdescriptors`: it then shows the private keys, which the app refuses.

## Coldcard

<!-- Source, checked on 2026-12-13. COLDCARD documentation, Advanced/Tools menu,
https://coldcard.com/docs/advanced/: Export Wallet, "Generic JSON: Saves JSON file with XPUB values
that are needed to watch typical single-signer UTXO associated with the COLDCARD", "Descriptor: This
saves a ranged XPUB descriptor". The format of the generic export, with the master fingerprint (XFP)
and the account number, https://github.com/Coldcard/firmware/blob/master/docs/generic-wallet-export.md
("Advanced/Tools > Export Wallet > Generic JSON"). The file's name, coldcard-export.json, in Sparrow's
guide https://sparrowwallet.com/docs/airgapped-wallet-sdcard.html. -->

**Advanced/Tools**, then **Export Wallet**, then **Generic JSON**; for the account number, keep 0
unless your coins are on another account. The Coldcard writes `coldcard-export.json` on its card.
Open that file in the app: it carries the master fingerprint and the descriptor of each type of
address, so nothing needs to be added.

## Ledger Wallet (formerly Ledger Live)

<!-- Source, checked on 2026-12-13. Ledger, "Understanding Crypto Addresses and Derivation Paths in
Ledger Live", https://www.ledger.com/blog/understanding-crypto-addresses-and-derivation-paths: "Ledger
Wallet, previously referred to as Ledger Live", "every account has a unique xpub that can be found in
the Edit account page", "Edit account -> ADVANCED -> freshAddressPath". Sparrow's guide to a connected
hardware wallet, https://sparrowwallet.com/docs/connected-wallet.html: "Sparrow supports the Trezor,
Ledger, Coldcard, BitBox02, Blockstream Jade, KeepKey and OneKey", "Connected Hardware Wallet",
"Scan...", "Import Keystore". The item "New Wallet" of Sparrow's File menu, in its source (app.fxml,
above). -->

Open the Bitcoin account, then **Edit account**, then **Advanced**: it shows the account's `xpub` and
the path of its addresses (`freshAddressPath`), not the fingerprint of the master key. The xpub alone
is not enough for the Ledger to sign.

To get the full descriptor, connect the Ledger to Sparrow: **File**, **New Wallet**, then **Connected
Hardware Wallet**, **Scan...** and **Import Keystore**. Sparrow reads the master fingerprint from the
device; export the descriptor from Sparrow as above, and sign through Sparrow too, which the app
lists among the signers.

## Trezor Suite

<!-- Source, checked on 2026-12-13. Trezor, "What is a public key (XPUB)?",
https://trezor.io/learn/supported-assets/bitcoin/what-is-a-public-key-xpub: "Select the desired account
from the sidebar menu", "select the the Details tab, and click on Show public key". Sparrow's guide to a
connected hardware wallet, https://sparrowwallet.com/docs/connected-wallet.html, written with a Trezor. -->

Connect the Trezor, open Trezor Suite, select the account in the sidebar, then the **Details** tab,
and click **Show public key**: the Trezor and Trezor Suite show the account's xpub, without the
fingerprint of the master key. As with Ledger, the xpub alone is not enough for the Trezor to sign.
Connect it to Sparrow (**File**, **New Wallet**, **Connected Hardware Wallet**, **Scan...**,
**Import Keystore**), which reads its master fingerprint, and export the descriptor from there.

## Another wallet

Look in its documentation for its output descriptor, its wallet export, or its extended public key
with the master fingerprint and the derivation path. Then paste or open it in the app's first step:
see [Migrate a wallet](migrate-a-wallet.md).
