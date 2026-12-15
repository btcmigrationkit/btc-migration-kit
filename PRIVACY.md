# Privacy policy

This policy covers the BTC Migration Kit as this repository releases it: the window (the app "BTC
Migration Kit"), the command-line programs `bmk`, `bmk-facts`, `bmk-custody` and `bmk-api`, the
WebAssembly module, and the address-check page of btcmigrationkit.com.

In short: this program will not transfer any information to other networked systems unless
specifically requested by the user or the person installing or operating it. The kit has no
account, collects no telemetry, sends no report of any kind and never checks for an update. It
never holds or asks for a wallet's keys. The only server it talks to is the one the person chooses
to read the chain from, after the person agrees that this server will see the wallet's addresses;
a transaction is sent only once the person confirms it, and only through that same server.

## What is sent, and to whom

### The window

* **The custodian mode** connects to nothing.
* **"Migrate a wallet"** reads the chain through one server the person chooses: a public Esplora
  server (mempool.space is proposed first, blockstream.info second), an Esplora or Electrum server
  the person runs, or no server at all (a facts file written by `bmk-facts`). Before a public server
  is asked anything, the window says that this server will see the wallet's addresses and can link
  them together, and asks nothing until the person presses "Agree and read". A server of the
  person's own that is not on this computer is asked only once the person agrees to the same.
* **What that server receives**: for each script of the wallet (up to the gap limit, 20 by default,
  and the other forms of the same keys), its script hash, which designates the address as surely as
  the address itself; the identifiers (txids) of the transactions to fetch and check; block heights
  and hashes; a request for fee estimates; and, only when the person confirms that a transaction be
  sent now, a request for the block its chain is at, then the signed transaction. The requests name
  the software as `btc-migration-kit`. The server also sees the computer's IP address.
* **Nothing else leaves the window.** Its page loads nothing from another server (its content
  security policy allows no address outside the app), its fonts and icons are part of the app, and
  it has no updater.

### The command line

* `bmk` and `bmk-custody` open no connection.
* `bmk-api` listens on this computer only (a loopback address or a Unix socket) and connects to
  nothing.
* `bmk-facts` connects only to the server named on its command line; there is none by default. A
  server that is not on this computer is refused unless `--allow-remote` is given, and the facts it
  writes then say that a remote server saw the wallet's scripts. It sends the scripts' hashes, the
  txids and the block heights and hashes it needs to an Electrum or Esplora server; to the person's
  own Bitcoin Core, the scripts of the wallet (to scan its UTXO set, or to import them into a
  watch-only wallet on that node), the txids and the block hashes it needs. It never sends a
  transaction.
* `bmk-custody` reads one key: a custodian approver's key file, to sign an approval. The key stays
  on the computer, and the program connects to nothing. Before refusing a remote server, the system resolves
  the server's name: that query goes to the computer's DNS resolver, as for any name.

### The WebAssembly module

The module reads and writes nothing and opens no connection: it classifies the addresses it is
given against the facts it is given.

### The address-check page of btcmigrationkit.com

By default the page checks addresses on the visitor's device and sends nothing. If the visitor
chooses to read the chain, the page asks the public server the visitor picks, with the addresses in
the requests, only once the visitor has ticked "I understand that this server will see these
addresses, together". The page sets no cookie and has no analytics. It is hosted by GitHub Pages,
which receives each visit as any web host does. The home page shows a presentation video, played by
YouTube: the page asks YouTube for nothing until the visitor clicks the video; then YouTube's player
(from youtube-nocookie.com) opens in the page and receives that visit, as any web host does, under
Google's own policy (https://policies.google.com/privacy).

### The servers' own policies

A server the person chooses sees the addresses, scripts and transactions it is asked about, and the
requester's IP address; what it keeps is governed by its own policy: mempool.space
(https://mempool.space/privacy-policy), Blockstream for blockstream.info
(https://blockstream.com/privacy). A server the person runs keeps what its own software keeps.

On Windows the window draws its page with Microsoft Edge WebView2, a component of Windows. If it is
missing, the installer downloads Microsoft's WebView2 installer from Microsoft, and WebView2 then
follows Windows' own privacy settings.

## What the kit does not do

* No telemetry, no analytics, no crash report, no usage statistics.
* No account, no sign-in, no identifier of the person or of the computer.
* No automatic update check: the window has no updater, and no program asks anyone for a version.
  A new version is downloaded by the person, from the repository's releases.
* No advertising, and nothing sold or shared: the kit's authors receive nothing from the programs.

## Files on this computer

* **The window** writes a file only where the person saves one (a plan, a report, a transaction,
  an export) and the custodian's audit log where the custodian chooses it. It keeps the rest in
  memory and forgets it when it closes, with one exception: once it has sent a transaction of a
  person's migration, and until its check after says that migration is complete, it keeps the
  migration in the web view's storage of the app, so that closing the window does not lose what
  checks the arrival and raises the fee. What it keeps is public data only, what the plan and
  report files hold: the network, the wallet's public descriptors, the server read from and the
  person's agreement to it, the chain data and reports read, the plans and the transactions sent;
  never a key, nor any other answer of the signer. It erases it once the check after says complete,
  or at once with "Forget it" (on its first page, and on its Wallet step), and on nothing else: until
  then it reads no other wallet, and a reading of the chain is that migration's check after.
  The system's web view keeps its own data for the app, this storage included, under
  the app's identifier `com.btcmigrationkit.kit`: in `%LOCALAPPDATA%\com.btcmigrationkit.kit` on
  Windows, in `~/.local/share/com.btcmigrationkit.kit` on Linux, and in macOS's WebKit folders
  (`~/Library/WebKit/com.btcmigrationkit.kit`, `~/Library/Caches/com.btcmigrationkit.kit`).
* **The command-line programs** write only the files named on their command lines (reports, facts,
  plans, transactions, logs, a cookie file for `bmk-api`); they keep no settings, cache or log of
  their own anywhere else. `bmk-facts` in its `wallet` mode leaves a watch-only wallet on the
  person's own Bitcoin Core node (`bmk-facts-watch` by default).

## Removing everything

* **Windows**: Settings, Apps, Installed apps, "BTC Migration Kit", Uninstall (or `uninstall.exe` in
  the installation folder, `%LOCALAPPDATA%\BTC Migration Kit`). Tick "Delete the application data"
  to remove `%APPDATA%\com.btcmigrationkit.kit` and `%LOCALAPPDATA%\com.btcmigrationkit.kit` too.
  The uninstaller also removes the Start menu entry and the uninstall entry.
* **macOS**: move "BTC Migration Kit" from Applications to the bin; then delete
  `~/Library/WebKit/com.btcmigrationkit.kit` and `~/Library/Caches/com.btcmigrationkit.kit` if they
  exist.
* **Linux**: `sudo apt remove btc-migration-kit` for the `.deb`, or delete the `.AppImage`; then
  delete `~/.local/share/com.btcmigrationkit.kit` if it exists.
* **The command line**: delete the four programs, and the files written where the person told them
  to write; with `bmk-facts wallet`, unload or delete the watch-only wallet on the node.

The files the person saved (plans, reports, transactions, logs) stay where they were saved until
the person deletes them.

## Changes

This policy changes only with the repository, in the open: its history is the history of this file.
Questions: an issue on https://github.com/btcmigrationkit/btc-migration-kit or the contact in
[SECURITY.md](SECURITY.md).
