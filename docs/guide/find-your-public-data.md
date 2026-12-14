# Where do I find my descriptor or xpub?

The app's first step asks for your wallet's public data: what shows its addresses, never what can
spend them. Your wallet software shows it, each in its own menu. The signers come first, in the
order the app lists them, then the wallets it does not list among its signers. Sparrow, Electrum,
Bitcoin Core, Ledger Wallet and Trezor Suite were checked against their makers' documentation on
2026-12-13; on 2026-12-14, the Coldcard, the Keystone 3 Pro, the Passport, the Jade, SeedSigner and
the Krux against their makers' source, run without the device to try the kit with each on
Bitcoin's main network, the NGRAVE ZERO against NGRAVE's support and published format, and Locker
Vault against its code. Never give a recovery phrase or a private key instead: the app refuses
them, and needs neither.

## What to give

* **The wallet's output descriptors, or its full export.** A descriptor names the type of the
  addresses and the key they come from, with that key's origin between brackets before it: the
  fingerprint of the master key and the path to the account, as in
  `wpkh([d34db33f/84h/0h/0h]xpub.../<0;1>/*)`. The exports of the Coldcard, the Keystone 3 Pro, the
  Passport, the Jade, SeedSigner, the Krux, Sparrow, Bitcoin Core and Locker Vault below carry the
  origin.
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

## Coldcard

<!-- Source, checked on 2026-12-14. COLDCARD documentation, Advanced/Tools menu,
https://coldcard.com/docs/advanced/: Export Wallet, "Generic JSON: Saves JSON file with XPUB values
that are needed to watch typical single-signer UTXO associated with the COLDCARD", "Descriptor: This
saves a ranged XPUB descriptor". The format of the generic export, with the master fingerprint (XFP)
and the account number, https://github.com/Coldcard/firmware/blob/master/docs/generic-wallet-export.md
("Advanced/Tools > Export Wallet > Generic JSON"). The file's name, coldcard-export.json, in Sparrow's
guide https://sparrowwallet.com/docs/airgapped-wallet-sdcard.html. Tried on Bitcoin's main network
with Coinkite's simulators of the Q and the Mk4, built from https://github.com/Coldcard/firmware at
commit 182bcbc (2026-12-08, after the releases 1.5.3Q and 5.6.3): the same menus, the file read by
the kit, and on signing "Consolidating ... within wallet." and "Change back:" (shared/auth.py). -->

**Advanced/Tools**, then **Export Wallet**, then **Generic JSON**; for the account number, keep 0
unless your coins are on another account. The Coldcard writes `coldcard-export.json` on its card.
Open that file in the app: it carries the master fingerprint and the descriptor of each type of
address, so nothing needs to be added. The file also holds the device's keys for a multisig wallet:
the kit says it does not read them, which changes nothing for a wallet of one key. On the command
line, give the file to `bmk-facts`, `bmk scan` and `bmk plan` with `--descriptor-file`, give
`bmk plan` as `--destination` the receive chain `bmk scan` writes under its SegWit (`wpkh`)
descriptor (one chain, ending `/0/*`: a `<0;1>` descriptor is refused there), and sign with
`--signer coldcard-q` or `--signer coldcard-mk4` ([Migrating your outputs](../MIGRATING.md)).

The Q reads the transaction from the app's code (**Scan Any QR Code**), the Mk4 from the file
`tx-N.psbt` on its card (**Ready To Sign**). Since the coins move to a new address of the same
wallet, the Coldcard says it is **Consolidating** the amount **within wallet**, and shows that
address under **Change back**: nothing leaves the wallet but the fee. The Q answers with the signed
transaction as a code, the Mk4 with a file on its card (`-final.txn`); give either back to the app.
Checked with the simulators of the Q and the Mk4, built from Coinkite's source after the releases
1.5.3Q and 5.6.3, on Bitcoin's main network; not yet on the devices themselves.

## Keystone 3 Pro

<!-- Source, checked on 2026-12-14. Keystone 3 Pro firmware 4.0.2 (Bitcoin only), its source
https://github.com/KeystoneHQ/keystone3-firmware at commit 4237f81 and its simulator
(docs/SIMULATOR.md), tried on Bitcoin's main network: "Connect Software Wallet", then Sparrow,
shows an animated code of type crypto-account with four descriptors, pkh (m/44'/0'/0'), sh(wpkh)
(m/49'/0'/0'), wpkh (m/84'/0'/0') and tr (m/86'/0'/0'), each with the master fingerprint; "Show/Export
xPub" shows the key and its path without it; on signing, "Confirm Transaction", the amount, the
fee and the network (src/ui/lv_i18n/data.csv). The format of the code, BCR-2020-015,
https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-015-account.md -->

On the Keystone's home screen, open its menu (**...**), then **Connect Software Wallet**, then
**Sparrow**: the Keystone shows an animated code of its account, four types of address, each with
the fingerprint of the master key. Read the code's parts with a QR reader and paste them in the
app's Wallet step, one per line, or open a text file of them. Not **Show/Export xPub**: it shows the
key and its path without that fingerprint, which is not enough to sign. On the command line, give
the file of its parts to `bmk-facts`, `bmk scan` and `bmk plan` with `--descriptor-file`, take as
the destination the receive chain `bmk scan` writes under its SegWit (`wpkh`) descriptor, and sign
with `--signer keystone-3-pro` ([Migrating your outputs](../MIGRATING.md)).

Scan the app's code with the Keystone until it has read every part. It shows **Confirm Transaction**
with an amount of 0 BTC: the coins come back to a new address of the same wallet, so nothing is sent
away, and only the fee, shown next, is spent; then the network, **Bitcoin Mainnet**. Once you
confirm, it answers with an animated code, the signed PSBT: read its parts and paste them back.
Checked with the Keystone's simulator, firmware 4.0.2 (Bitcoin only), on Bitcoin's main network; not
yet on the device itself.

## Passport

<!-- Source, checked on 2026-12-14. Passport firmware v2.4.0, its source
https://github.com/Foundation-Devices/passport2/tree/v2.4.0 and its simulator, tried on Bitcoin's main
network: Manage Account, then Connect Wallet, Sparrow, Single-sig and microSD write
<fingerprint>-sparrow.json, with the master fingerprint, the sections bip44, bip49, bip84 and bip86,
and the multisig sections bip48_1 and bip48_2; the QR Code way shows the same file as a UR code of
type bytes (ports/stm32/boards/Passport/modules/menus.py, wallets/sparrow.py,
wallets/generic_json_wallet.py). On signing, "Self-Send" when every output comes back to the wallet,
and "Big Fee" when the fee is 5% or more of the amount (modules/psbt.py,
flows/sign_psbt_common_flow.py). -->

On the Passport, in the account, open **Manage Account**, then **Connect Wallet**, **Sparrow**,
**Single-sig** and **microSD**: the Passport writes on its card a file named after the master
fingerprint, `<fingerprint>-sparrow.json`. Open that file in the app: it carries the master
fingerprint and the descriptor of each type of address, in the form of a Coldcard's export, and the
kit reads it as one, its multisig keys left aside as for the Coldcard. Take **microSD**, not
**QR Code**: that code is the same file packed as bytes, which the app does not read. On the command
line, give the file to `bmk-facts`, `bmk scan` and `bmk plan` with `--descriptor-file`, take as the
destination the receive chain `bmk scan` writes under its SegWit (`wpkh`) descriptor, and sign with
`--signer passport` ([Migrating your outputs](../MIGRATING.md)).

**Sign with QR Code** reads the app's animated code; **Sign with microSD** reads `tx-N.psbt` from
the card. The Passport shows the migration as a **Self-Send**: the coins come back to a new address
of its own wallet. When the fee is 5% or more of the amount moved, as for a small output, it warns
**Big Fee**: check that fee against the one the app planned. It answers with an animated code, or
with a file on its card (`-signed.psbt`); give either back to the app. Checked with the Passport's
simulator, firmware v2.4.0, on Bitcoin's main network; not yet on the device itself.

## Jade

<!-- Source, checked on 2026-12-14. Blockstream Jade's source, https://github.com/Blockstream/Jade at
commit f68906d (after the release 1.0.42), run in its QEMU emulator (Dockerfile.qemu) and tried on
Bitcoin's main network: Options, Wallet, Export Xpub shows an animated code of type crypto-account
for one type of address, Native Segwit at first, Taproot by the screen's Options, Script
(main/ui/dashboard.c, main/qrmode.c); on signing, an output of the wallet is marked "Verified wallet
output" (main/ui/sign_tx.c). The format of the code, BCR-2020-015,
https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-015-account.md -->

On the unlocked Jade, open **Options**, then **Wallet**, then **Export Xpub**: the Jade shows an
animated code of one account of one type of address, with the fingerprint of the master key. It
starts with **Native Segwit** (`wpkh`, BIP 84), Singlesig, account 0; the screen's **Options**, then
**Script**, turn it to **Taproot** (`tr`, BIP 86). Take a code for each type of address your coins
are on, and the Native Segwit one in any case: a Taproot code alone gives the app no new address to
move the coins to, since a Taproot address shows its key as soon as it is paid. Read each code's
parts with a QR reader, save them in a text file of their own, and open the files in the app's
Wallet step. On the command line, give each file to `bmk-facts`, `bmk scan` and `bmk plan` with its
own `--descriptor-file`, take as the destination the receive chain `bmk scan` writes under the
Native Segwit one, and sign with `--signer jade` ([Migrating your outputs](../MIGRATING.md)).

Scan the app's code with the Jade until it has read every part. It shows the output, its address and
its amount, marked **Verified wallet output**: the Jade has found that address in its own wallet.
Then the fee. It answers with an animated code, the signed PSBT: read its parts and paste them back.
Checked with the Jade's emulator, built from its source after the release 1.0.42, on Bitcoin's main
network; not yet on the device itself.

## SeedSigner

<!-- Source, checked on 2026-12-14. SeedSigner 0.8.8, https://github.com/SeedSigner/seedsigner/tree/0.8.8,
its own code run without the device (its camera, screen and buttons replaced, none of its files
changed) and tried on Bitcoin's main network: the seed's "Export xpub", Single Sig, Native Segwit or
Taproot, and the format "Animated (default)", a crypto-account code of that type, or "Static", the
key alone with its origin (src/seedsigner/views/seed_views.py, models/settings_definition.py,
models/encode_qr.py); on signing, "Full Spend!" when no output is change, and "Will Send"
(views/psbt_views.py). -->

With your seed loaded, open **Seeds**, the seed by its fingerprint, **Export xpub**, **Single Sig**,
then the type of address, **Native Segwit** or **Taproot**, and the format **Animated (default)**:
SeedSigner shows an animated code of that account, with the fingerprint of the master key. Not
**Static**: for Taproot it is the key alone, which does not say its type, and the kit then reads
every type of address from it. Take a code for each type of address your coins are on, and the
Native Segwit one in any case, as for the Jade above. Read each code's parts with a QR reader, save
them in a text file of their own, and open the files in the app's Wallet step. On the command line,
give each file to `bmk-facts`, `bmk scan` and `bmk plan` with its own `--descriptor-file`, take as
the destination the receive chain `bmk scan` writes under the Native Segwit one, and sign with
`--signer seedsigner` ([Migrating your outputs](../MIGRATING.md)).

Open **Scan** and show SeedSigner the app's code until it has read every part. When the coins leave
a Taproot address for the new SegWit one, SeedSigner warns **Full Spend!** ("No change is coming
back to your wallet") and shows the amount under **Will Send**, to that new address: it is an
address of your own wallet, of another type than the one the coins leave, which SeedSigner does not
count as change. Check it against the address the app shows. It answers with an animated code of the
signatures, which the app puts in place: read its parts and paste them back. Checked with SeedSigner
0.8.8, its own code run without the device, on Bitcoin's main network; not yet on the device itself.

## Krux

<!-- Source, checked on 2026-12-14. Krux v26.11.0, https://github.com/selfcustody/krux/tree/v26.11.0,
and its simulator (simulator/simulator.py), tried on Bitcoin's main network: the home menu's
"Extended Public Key", then "XPUB - QR Code", shows the key with its origin, [fingerprint/path]xpub,
of the script type the wallet is loaded with, Native Segwit - 84 by default, changed by Wallet,
Customize, Script Type (src/krux/pages/home_pages/home.py, pub_key_view.py,
src/krux/pages/wallet_settings.py); Sign, PSBT, Load from camera; on signing, "Path mismatch" when the
loaded wallet's path is not the inputs', and an output of another type than the inputs listed
under "Spend" (src/krux/psbt.py, path_mismatch and _classify_output). -->

On the Krux, choose the type of address with **Wallet**, **Customize**, **Script Type**:
**Native Segwit - 84** at first, or **Taproot - 86**. Then, on its home menu,
**Extended Public Key**, then **XPUB - QR Code**: the Krux shows the account's key with its origin,
`[fingerprint/path]xpub...`. Read it with a QR reader and paste it in the app's Wallet step, once
for each type of address your coins are on, and the Native Segwit one in any case, as for the Jade
above. Not **XPUB - Text**: the same key, to copy by hand, where one wrong letter breaks it. The
path of the key's origin names its type, `84h` Native Segwit and `86h` Taproot, and the app reads
that type only. On the command line, give the keys with `--xpub` to `bmk-facts`, `bmk scan` and
`bmk plan` (or the descriptors `bmk scan` writes for them, with `--descriptor`), and as the
destination the receive chain `bmk scan` writes under the Native Segwit key (`.../0/*`), as
[Migrating your outputs](../MIGRATING.md) shows; sign with `--signer krux`.

Open **Sign**, **PSBT**, then **Load from camera**, and show the Krux the app's code. When the
wallet loaded is not of the type the coins leave, as when Taproot outputs move with the Native
Segwit wallet loaded, it first warns **Path mismatch**, with both paths, and asks **Proceed?**: the
keys are the same seed's, and it signs. It lists the new address under **Spend** when its type is
not the one the coins leave: it is your own address all the same, the one the app shows. Then
**Sign to QR code**: it answers with an animated code, the signed PSBT; read its parts and paste
them back. Checked with the Krux simulator, v26.11.0, on Bitcoin's main network; not yet on the
device itself.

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
step, or paste its lines: the app skips the lines that start with `#`. The file writes the wallet
twice, as `<0;1>` and as `/0/*` and `/1/*`: the kit reads it once. On the command line, give the file
to `bmk-facts`, `bmk scan` and `bmk plan` with `--descriptor-file`, give `bmk plan` as
`--destination` the line under `# Receive descriptor:` of a Native SegWit wallet's file (one chain,
ending `/0/*`: the `<0;1>` line is refused there), and sign with `--signer sparrow`
([Migrating your outputs](../MIGRATING.md)). A Sparrow wallet has one type of address: for coins on a
Taproot wallet, export a Native SegWit wallet of yours too, and give both files.

The wallet's **Settings** tab shows the same parts one by one: for each keystore, its master
fingerprint, its derivation path and its xpub.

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
