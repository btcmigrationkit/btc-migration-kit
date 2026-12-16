# What the kit does, and what it does not

Piece by piece, with the program or crate behind each. For the commands, see
[Scanning and chain facts](scanning.md) and [Migration and custodian mode](migration.md).

## What it does today

### Scan

**Scan** (`bmk scan`): reads a wallet's public data (output descriptors, extended public keys,
address lists, Bitcoin Core and Coldcard exports) and a file of chain facts, and gives each
unspent output one of the four BIP 362 levels with the evidence behind it, in a JSON report and a
PDF. It opens no network connection.

### Chain facts

**Chain facts** (`bmk-facts`), from a source the person chooses: a local index of every block,
read from Bitcoin Core's REST interface (the only complete history), an Electrum or an Esplora
server, a watch-only wallet of Bitcoin Core, Bitcoin Core's UTXO set (`scantxoutset`), the
published tables of btc-exposure-index, or a compact filter signed by its publisher, for a person
without a node. Every transaction an Electrum or Esplora server lists is checked against its block
header by a Merkle proof and, on the main network, every header against the work the network asks
(a floor pinned in the kit; [THREAT-MODEL.md](../../THREAT-MODEL.md) says what it does not close).

### Migration

**Migration** (`bmk plan`, `bmk psbt`, `bmk finalize`, `bmk after`): plans which outputs move and
where (one fresh hash-committed address per script, never a Taproot one), writes unsigned PSBTs as
files or as the QR parts the signer reads (BBQr or UR), verifies every signature that comes back
and holds the transaction to the plan before anything is broadcast, then checks the result on
chain. Thirteen end-to-end vectors are replayed byte for byte by the tests and checked against the
reference implementation of BIP 362 and against Bitcoin Core. The QR formats follow the vendors'
documentation (for the NGRAVE ZERO, the signing protocol NGRAVE publishes) and have not yet been
tried on the devices themselves.

### Custodian mode

**Custodian mode** (`bmk-custody`): a policy (limits, hours, destinations, approvers) that counts
only once a quorum of its approvers has signed it, approvals of each plan by quorum, no PSBT and
no transaction outside the policy, an audit log whose alteration is detectable, and exports of a
batch as JSON and CSV.

### Local API

**Local API** (`bmk-api`): the same operations as JSON-RPC 2.0, on this machine only (a loopback
address or a Unix socket, with a cookie, as Bitcoin Core does).

### The window

**The window** (`desktop/`, the app BTC Migration Kit for macOS, Windows and Linux): **Migrate a
wallet** takes a person through the whole migration with nothing else to install and no node of
their own: the chain read through a public server (the Esplora of mempool.space by default), the
plan, the PSBTs for their signer, the signatures checked, the transaction sent through that server
once they confirm, and the check after, played end to end on testnet4. **Custodian mode** is the
custodian mode step by step, the PSBTs shown as animated QR codes for eleven signers, every step a
call of the local API.

### The site

**The site**, [btcmigrationkit.com](https://btcmigrationkit.com/), built from `web/`: an address
check that runs the kit's WebAssembly module in the browser (nothing is sent unless the person
picks a public server), and 16 [articles](https://btcmigrationkit.com/learn/) on public keys, the
BIP 362 levels and moving coins, both in 16 languages.

It never asks for, derives or prints a wallet's private key or recovery phrase, never signs a
transaction (only its window broadcasts one, once the person confirms it), gives no score, and
claims nothing beyond what the chain shows (see "What it does not do" below).

## What it does not do

* **No keys.** It never receives, derives or prints a private key of a wallet, an extended private
  key or a recovery phrase. The one key any of its commands reads is a custodian approver's, by
  `bmk-custody`, to sign approvals and log checkpoints, and a filter publisher's, by
  `bmk-facts filter-manifest`, to sign a manifest: neither moves a coin. Input that carries private
  key material (an extended private key, a WIF key, a mini key or a BIP 38 encrypted key, also when
  a line break or a space cuts it in pieces) is refused before parsing, and so
  is what looks like a recovery phrase (12 or more words in a row, in the forms of the ten BIP 39
  word lists: accented, Japanese, Korean and Chinese words included) where a descriptor, an
  extended key, an address or a signature is expected, and so are 64 hexadecimal digits where an
  address or an extended key is expected. Error messages are fixed texts: they name the input and
  at most a position in it, never repeat it, and never show a parser's own message, which may quote
  it. The command line repeats no text it could not use, whether or not it looks like a secret: a
  path it cannot open is named by its option and its rank, an argument it cannot read by its
  position, and no file or folder is made of a path that looks like a secret. Comment lines and the text of a signed message are prose: they are not checked for a
  phrase, and are never repeated either.
* **No signing of a transaction.** `bmk psbt` writes unsigned PSBTs for the person's own signers,
  and `bmk finalize` only verifies the signatures they return. (`bmk-custody` signs a custodian's
  approvals and log checkpoints, never a transaction.)
* **No network in the scanner.** `bmk scan` opens no connection: no node, no server, no telemetry.
  Tests prove it: no networking crate in `Cargo.lock`; no socket API and no way to run another
  program (`std::process` beyond the exit code) in its sources; no I/O in the library crates but
  the writer of a whole file the programs share (`bmk-inputs`, files only). The facts it reads are written by `bmk-facts` (crate `bmk-sources`, the kit's only crate
  that opens a connection, with the standard library's sockets; the local API's server only
  listens on this machine), which connects only to the server named on its command
  line, and only on this machine unless `--allow-remote` is given; the facts and the report then
  say that a remote server saw the wallet's scripts.
* **No score**, and no wording beyond what the chain shows: `EXPOSED_ON_SPEND` reads "no exposure
  found on chain", never more. Levels do not cover keys disclosed in unconfirmed transactions, on
  forks or through extended public keys given to third parties (see
  [THREAT-MODEL.md](../../THREAT-MODEL.md)).
* **No index of published keys is queried over a network** (BIP 362, "Indexer Blind Spots"): the
  scanner knows only the keys, scripts, leaves and index records the facts file lists. Facts from
  an address-indexed source (an Electrum server) miss keys published only in P2PK or bare multisig
  outputs, or inside other scripts; such facts say `history: partial`, and hash-committed outputs
  without positive evidence are then `UNDETERMINED`, never `EXPOSED_ON_SPEND`. The tables of a
  chain-wide index (`btc-exposure-index`) are read locally, after checking their digests, and add
  evidence only where they hold a record.
* Not yet: the speed target for 100,000 addresses, `musig()` key expressions (BIP 390), BIP 322
  signed messages.
