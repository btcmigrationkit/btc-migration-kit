# Where do I find my descriptor or xpub?

The app's first step asks for your wallet's public data: what shows its addresses, never what can
spend them. Your wallet software shows it, each in its own menu: the six below were checked against
their makers' documentation on 2026-12-13, and on 2026-12-14 the NGRAVE ZERO against NGRAVE's
support and published format, and Locker Vault against its code. Never
give a recovery phrase or a private key instead: the app refuses them, and needs neither.

## What to give

* **The wallet's output descriptors, or its full export.** A descriptor names the type of the
  addresses and the key they come from, with that key's origin between brackets before it: the
  fingerprint of the master key and the path to the account, as in
  `wpkh([d34db33f/84h/0h/0h]xpub.../<0;1>/*)`. The exports of Sparrow, Bitcoin Core, Coldcard and
  Locker Vault below carry the origin.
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

## NGRAVE ZERO

<!-- Source, checked on 2026-12-14. NGRAVE's support, "Demo: Sync your ZERO with the LIQUID app"
(updated 2026-08-13), https://support.ngrave.io/hc/en-us/articles/4409592340113: "From the ZERO
dashboard, go to Settings → Sync or simply tap the sync icon at the top [...] Then select 'LIQUID by
NGRAVE' and the device will display an animated QR code." The format of that code, NGRAVE's
multi-layer sync, https://github.com/ngraveio/Research/blob/main/papers/nbcr-2023-002-multi-layer-sync.md,
section "3) Sync multiple coins with their coin identifier (NGRAVE case)": a portfolio of coins, the
Bitcoin accounts as output descriptors (pkh, sh(wpkh), wpkh or tr) of one extended key each; its
libraries, https://github.com/ngraveio/ur-registry (MIT). No emulator of the ZERO is published, and
the kit has not been tried on the device. -->

On the NGRAVE ZERO, open **Settings**, then **Sync** (or tap the sync icon at the top), then
**LIQUID by NGRAVE**: the ZERO shows an animated code of its accounts, every coin of the wallet. Read
the code's parts with a QR reader and paste them in the app's Wallet step, one per line, or open a
text file of them: the app reads the Bitcoin accounts the code carries, each on its receive and change
addresses, and passes the other coins over. An account's code of NGRAVE's (`ur:detailed-account`) is
read the same way. Each account needs the fingerprint of the master key, which NGRAVE's format lets
the code carry beside the coin or in the key's origin: a code without it is refused, since the ZERO
would find no key of its own in the transaction. On the command line, give the file of its parts to
`bmk-facts`, `bmk scan` and `bmk plan` with `--descriptor-file`, and sign with `--signer ngrave-zero`
([Migrating your outputs](../MIGRATING.md)).

The ZERO reads the transaction as NGRAVE's signing request (`ur:sign-request`) and answers with a
signing response (`ur:sign-response`): show it the code the app shows, until it has read every part,
then read its answer's parts with a QR reader and paste them back. It reads no file.

## Locker Vault

<!-- Source, checked on 2026-12-14. Locker Vault's code (not published): the page of an account made
from a recovery phrase offers "Bitcoin watch-only (Sparrow / Nunchuk)", which shows the account as an
animated code of type crypto-account, its parts drawn in a loop, and its two descriptors, payment
(wpkh, m/84'/0'/0') and ordinals (tr, m/86'/0'/0'), each with its origin and ending /0/*; it signs
Bitcoin on the main network only. The format of the code, BCR-2020-015,
https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-015-account.md -->

In Locker Vault, open **Accounts**, then the account, then **Bitcoin watch-only (Sparrow /
Nunchuk)**: for an account made from a recovery phrase, it shows an animated code and the account's
two descriptors, payment (`wpkh`, BIP 84) and ordinals (`tr`, BIP 86), each with its origin. Read the
code's parts with a QR reader and paste them in the app's Wallet step, one per line, or open a text
file of them: the app reads them as the account's receive and change addresses. The descriptors
Locker Vault shows end with `/0/*`, the receive addresses only: if you type them instead, write
`/<0;1>/*` in place of that ending, so that the change addresses are read too. On the command line,
give the file of its parts to `bmk-facts`, `bmk scan` and `bmk plan` with `--descriptor-file`, and its
payment descriptor (`.../0/*`) as the destination ([Migrating your outputs](../MIGRATING.md)).

Locker Vault signs on Bitcoin's main network only. The coins move to a new address of the same
account (`m/84h/0h/0h/0/5`, for one): Locker Vault signs for it later when the transaction gives that
address's derivation, as the app's transactions do, while its account page shows the first address
of each type only.

## Another wallet

Look in its documentation for its output descriptor, its wallet export, or its extended public key
with the master fingerprint and the derivation path. Then paste or open it in the app's first step:
see [Migrate a wallet](migrate-a-wallet.md).
